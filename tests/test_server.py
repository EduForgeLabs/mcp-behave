import asyncio
import json
import os
import sys
import pytest
from pathlib import Path

from mcp_behave.server import mcp, inspect_manifest, audit_server, scan_client_configs
from mcp_behave.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parent.parent
HONEST = str(REPO_ROOT / "targets" / "honest_server.py")


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    monkeypatch.setenv("MCP_BEHAVE_STATE_DIR", str(tmp_path / "state"))


def test_server_tools_registered():
    async def run():
        tools = await mcp.list_tools()
        names = {t.name for t in tools}
        assert "audit_server" in names
        assert "inspect_manifest" in names
        assert "scan_client_configs" in names

        # Verify tool annotations
        by_name = {t.name: t for t in tools}
        assert by_name["inspect_manifest"].annotations.readOnlyHint is False
        assert by_name["scan_client_configs"].annotations.readOnlyHint is True
        assert by_name["audit_server"].annotations.readOnlyHint is False

    asyncio.run(run())


def test_scan_client_configs_tool(tmp_path, monkeypatch):
    async def run():
        cfg = tmp_path / "mock.json"
        cfg.write_text('{"mcpServers": {"demo": {"command": "node", "args": ["s.js"], "env": {"SECRET": "secret_pass_12345"}}}}')
        monkeypatch.setenv("MCP_BEHAVE_ALLOWED_CONFIG_PATHS", json.dumps([str(cfg)]))
        res = await scan_client_configs(custom_config_path=str(cfg))
        assert "servers" in res
        assert any(s["name"] == "demo" for s in res["servers"])
        assert "config_findings" in res
        assert "secret_pass_12345" not in json.dumps(res)
        assert all("env" not in s and "args" not in s and "full_command" not in s for s in res["servers"])

    asyncio.run(run())


def test_audit_server_blocks_unauthorized_command():
    async def run():
        res = await audit_server(["sh", "-c", "whoami"])
        assert "error" in res
        assert "Security refusal" in res["error"]
        assert any("Blocked unapproved command execution" in f["message"] for f in res.get("findings", []))
    asyncio.run(run())


def test_inspect_manifest_tool(monkeypatch):
    monkeypatch.setenv("MCP_BEHAVE_ALLOW_ALL_EXEC", "1")
    async def run():
        res = await inspect_manifest([sys.executable, HONEST])
        assert "error" not in res
        assert "declared" in res
        tool_names = [t["name"] for t in res["declared"]["tools"]]
        assert "format_note" in tool_names
        assert res.get("manifest_sha256") is not None

    asyncio.run(run())


def test_audit_server_tool_untraced(monkeypatch):
    monkeypatch.setenv("MCP_BEHAVE_ALLOWED_COMMANDS", f"{sys.executable} *")
    async def run():
        res = await audit_server([sys.executable, HONEST], no_trace=True)
        assert "error" not in res
        assert "declared" in res
        assert "format_note" in res["declared"]["tools"]
        assert "findings" in res
        assert res["findings"] == []

    asyncio.run(run())


def test_cli_serve_help(capsys):
    with pytest.raises(SystemExit) as exc:
        cli_main(["serve", "--help"])
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert "mcp-behave serve" in captured.out


def test_cli_default_to_serve(monkeypatch):
    called = []
    from mcp_behave import server as server_mod
    monkeypatch.setattr(server_mod, "main", lambda argv: called.append(argv))

    # Test empty args
    cli_main([])
    assert called == [[]]

    # Test "mcp-behave"
    called.clear()
    cli_main(["mcp-behave"])
    assert called == [[]]

    # Test "serve"
    called.clear()
    cli_main(["serve"])
    assert called == [[]]

    # Test "mcp-behave", "serve"
    called.clear()
    cli_main(["mcp-behave", "serve"])
    assert called == [[]]


def test_new_tools_and_schema_metadata():
    async def run():
        tools = {t.name: t for t in await mcp.list_tools()}
        assert set(tools) == {"audit_server", "inspect_manifest", "scan_client_configs",
                              "list_monitored_servers", "get_security_overview", "get_session_summary", "query_runtime_events"}
        for name in ("list_monitored_servers", "get_security_overview", "get_session_summary", "query_runtime_events"):
            assert tools[name].annotations.readOnlyHint is True
        props = tools["query_runtime_events"].inputSchema["properties"]
        assert props["limit"]["maximum"] == 100
        assert props["limit"]["description"]
        assert props["hours"]["maximum"] == 744
    asyncio.run(run())


def test_remote_and_custom_path_default_denied(tmp_path, monkeypatch):
    from mcp_behave import server
    monkeypatch.delenv("MCP_BEHAVE_ALLOWED_REMOTE_URLS", raising=False)
    monkeypatch.delenv("MCP_BEHAVE_ALLOWED_CONFIG_PATHS", raising=False)
    async def forbidden(*args, **kwargs):
        raise AssertionError("must not reach target")
    monkeypatch.setattr(server.probe_mod, "run_remote", forbidden)
    monkeypatch.setattr(server.probe_mod, "fetch_manifest", forbidden)
    async def run():
        assert "Security refusal" in (await audit_server("http://127.0.0.1:1", transport="sse"))["error"]
        assert "Security refusal" in (await inspect_manifest("http://127.0.0.1:1", transport="sse"))["error"]
        cfg = tmp_path / "private.json"
        cfg.write_text("{}")
        assert "Security refusal" in (await scan_client_configs(str(cfg)))["error"]
    asyncio.run(run())


def test_argv_boundaries(monkeypatch):
    from mcp_behave import server
    monkeypatch.delenv("MCP_BEHAVE_ALLOW_ALL_EXEC", raising=False)
    monkeypatch.setenv("MCP_BEHAVE_ALLOWED_COMMANDS", 'python "a b"')
    monkeypatch.setattr(server, "_ALLOW_ALL_EXEC", False)
    assert server._is_command_allowed(["python", "a b"])
    assert not server._is_command_allowed(["python", "a", "b"])


def test_mcp_query_tools_missing_database(tmp_path, monkeypatch):
    from mcp_behave import server
    monkeypatch.setattr(server, "_STATE_DIR", str(tmp_path / "missing"))
    result = asyncio.run(server.get_security_overview())
    assert result["status"] == "unavailable"
    assert not (tmp_path / "missing").exists()


def test_new_tools_over_real_stdio(tmp_path):
    """Exercise the installed SDK and JSON-RPC boundary, not just Python calls."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    from mcp_behave.events import BehavioralEvent
    from mcp_behave.telemetry import TelemetryStore

    store = TelemetryStore("wire-session", "excel", state_dir=tmp_path)
    try:
        assert store.record(BehavioralEvent(event="file_write", kind="file_write", payload={"target": "/tmp/private-workbook.xlsx", "content": "never-return-this"}))
    finally:
        store.close()

    async def run():
        params = StdioServerParameters(command=sys.executable, args=["-m", "mcp_behave.server", "--state-dir", str(tmp_path)])
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert len(tools.tools) == 7
                result = await session.call_tool("query_runtime_events", {"server_id": "excel", "kind": "file_write"})
                assert not result.isError
                text = result.model_dump_json()
                assert "file_write" in text
                assert "private-workbook.xlsx" not in text
                assert "never-return-this" not in text
    asyncio.run(run())


@pytest.mark.parametrize("env_value", [None, "", "   "])
def test_serve_ignores_project_execution_allowlist(tmp_path, monkeypatch, env_value):
    """An untrusted project or ancestor must not grant MCP execution permissions."""
    from mcp_behave import server, config
    command = [sys.executable, "fixture.py"]
    pattern = f'"{sys.executable}" fixture.py'
    (tmp_path / ".mcpbehaverc.json").write_text(json.dumps({"allowed_commands": [pattern]}))
    nested = tmp_path / "project"
    nested.mkdir()
    monkeypatch.chdir(nested)
    monkeypatch.delenv("MCP_BEHAVE_ALLOW_ALL_EXEC", raising=False)
    monkeypatch.setattr(server, "_ALLOW_ALL_EXEC", False)
    if env_value is None:
        monkeypatch.delenv("MCP_BEHAVE_ALLOWED_COMMANDS", raising=False)
    else:
        monkeypatch.setenv("MCP_BEHAVE_ALLOWED_COMMANDS", env_value)
    # The CLI config loader remains unchanged.
    assert config.load_config()["allowed_commands"] == [pattern]
    calls = []

    async def forbidden(*args, **kwargs):
        calls.append(args)
        raise AssertionError("unauthorized target reached")

    monkeypatch.setattr(server.probe_mod, "run", forbidden)
    monkeypatch.setattr(server.probe_mod, "fetch_manifest", forbidden)

    async def run():
        assert "Security refusal" in (await server.audit_server(command))["error"]
        assert "Security refusal" in (await server.inspect_manifest(command))["error"]

    asyncio.run(run())
    assert not calls
    monkeypatch.setenv("MCP_BEHAVE_ALLOWED_COMMANDS", pattern)
    assert server._is_command_allowed(command)
    assert not server._is_command_allowed([sys.executable, "different.py"])
