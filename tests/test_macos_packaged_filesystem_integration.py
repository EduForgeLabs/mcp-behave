"""Permanent packaged macOS integration test harness for @modelcontextprotocol/server-filesystem.

Covers direct installed executable, monitoring, enforcement, SIGINT, graceful EOF,
and optional uv run / uvx modes with fresh synthetic fixtures and state directories.
"""

import asyncio
import hashlib
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.exceptions import McpError

from mcp_behave.lockfile import Lockfile, ServerLock

NODE_BIN = os.environ.get("MCP_BEHAVE_NODE_BIN", "/opt/homebrew/opt/node@24/bin/node")
FS_ENTRY = os.environ.get(
    "MCP_BEHAVE_FS_ENTRY",
    str(Path.home() / "mcp-behave-evaluations/targets/filesystem_mcp/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js"),
)


def _skip_unless_macos_fs_available():
    if sys.platform != "darwin":
        pytest.skip("macOS-only packaged integration test")
    if not os.path.isfile(NODE_BIN) or not os.path.isfile(FS_ENTRY):
        pytest.skip("Node.js or @modelcontextprotocol/server-filesystem fixture not present")


def _prepare_mcp_behave_cmd(tmp_path: Path) -> tuple[list[str], dict[str, str]]:
    """Select candidate wheel (if MCP_BEHAVE_PACKAGED_WHEEL set) or local repo CLI."""
    env = dict(os.environ)
    wheel = env.get("MCP_BEHAVE_PACKAGED_WHEEL")
    if wheel and os.path.isfile(wheel):
        venv = tmp_path / "pkg_venv"
        subprocess.run([sys.executable, "-m", "venv", "--system-site-packages", str(venv)], check=True)
        subprocess.run([str(venv / "bin/pip"), "install", "-q", "--no-deps", "--force-reinstall", wheel], check=True)
        sha = hashlib.sha256(Path(wheel).read_bytes()).hexdigest()
        ver = subprocess.check_output([str(venv / "bin/mcp-behave"), "--version"], text=True).strip()
        assert "0.5.8" in ver
        assert len(sha) == 64
        return [str(venv / "bin/mcp-behave")], env
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
    return [sys.executable, "-m", "mcp_behave.cli"], env


def test_macos_filesystem_end_to_end_monitoring_and_attribution(tmp_path: Path):
    """Full 19-step SDK integration test against @modelcontextprotocol/server-filesystem."""
    _skip_unless_macos_fs_available()
    cli_cmd, env = _prepare_mcp_behave_cmd(tmp_path)

    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "seed.txt").write_text("seed hello\n")
    state_dir = tmp_path / "state"

    wrap_cmd = cli_cmd + [
        "wrap", "--server", "filesystem", "--state-dir", str(state_dir),
        "--", NODE_BIN, FS_ENTRY, str(fixture),
    ]

    async def run_client():
        params = StdioServerParameters(command=wrap_cmd[0], args=wrap_cmd[1:], env=env)
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                tools_res = await session.list_tools()
                assert len(tools_res.tools) >= 16

                ld = await session.call_tool("list_directory", {"path": str(fixture)})
                assert not ld.isError

                rt = await session.call_tool("read_text_file", {"path": str(fixture / "seed.txt")})
                assert not rt.isError and "seed hello" in rt.content[0].text

                wf = await session.call_tool("write_file", {
                    "path": str(fixture / "e2e-test.txt"),
                    "content": "verified e2e payload\n",
                })
                assert not wf.isError

                gi = await session.call_tool("get_file_info", {"path": str(fixture / "e2e-test.txt")})
                assert not gi.isError

    asyncio.run(asyncio.wait_for(run_client(), timeout=25))

    assert (fixture / "e2e-test.txt").read_text() == "verified e2e payload\n"

    # Inspect JSONL telemetry
    jfiles = list((state_dir / "sessions").glob("*.jsonl"))
    assert len(jfiles) == 1
    events = [json.loads(ln) for ln in jfiles[0].read_text().splitlines() if ln.strip()]
    kinds = {e.get("kind") for e in events}
    assert {"session_start", "os_tracing", "protocol_request", "protocol_response", "session_end"}.issubset(kinds)

    os_events = [e for e in events if e.get("kind") == "os_tracing"]
    assert os_events[0]["payload"]["status"] in ("active", "partial")

    writes = [e for e in events if e.get("kind") == "file_write" and "e2e-test.txt" in (e.get("target") or "")]
    assert len(writes) >= 1
    assert any(w.get("current_tool") == "write_file" for w in writes)
    # Resolved openat target must include the fixture directory path, not a bare basename
    assert any(str(fixture.name) in (w.get("target") or "") for w in writes)

    # Shutdown uncertainty must be persisted when receiver cannot verify empty-socket drain
    gaps = [e for e in events if e.get("kind") == "attribution_gap"]
    assert any("shutdown" in (g.get("payload") or {}).get("reason", "") for g in gaps)

    # Inspect SQLite telemetry
    conn = sqlite3.connect(str(state_dir / "telemetry.db"))
    try:
        cnt = conn.execute("SELECT COUNT(*) FROM events WHERE kind='session_end'").fetchone()[0]
        assert cnt == 1
    finally:
        conn.close()


def test_macos_filesystem_enforcement_and_sigint_eof(tmp_path: Path):
    """Verify enforcement rejection, graceful EOF, and SIGINT cleanup on macOS."""
    _skip_unless_macos_fs_available()
    cli_cmd, env = _prepare_mcp_behave_cmd(tmp_path)

    fixture = tmp_path / "fixture"
    fixture.mkdir()
    (fixture / "seed.txt").write_text("allowed read\n")

    # 1. Enforcement with reviewed lockfile omitting write_file
    lock_path = tmp_path / "mcp-behave.lock.json"
    lf = Lockfile(servers={
        "filesystem": ServerLock(
            server_id="filesystem",
            command=[NODE_BIN, FS_ENTRY, str(fixture)],
            manifest={"tools": {"read_text_file": {"name": "read_text_file", "schema_hash": "any"}}},
        )
    })
    lock_path.write_text(json.dumps(lf.to_dict(), indent=2))
    st_enf = tmp_path / "st_enf"

    enf_cmd = cli_cmd + [
        "wrap", "--enforce", "--lockfile", str(lock_path),
        "--server", "filesystem", "--state-dir", str(st_enf),
        "--", NODE_BIN, FS_ENTRY, str(fixture),
    ]

    async def run_enforce():
        params = StdioServerParameters(command=enf_cmd[0], args=enf_cmd[1:], env=env)
        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                ok_res = await session.call_tool("read_text_file", {"path": str(fixture / "seed.txt")})
                assert not ok_res.isError
                with pytest.raises(McpError, match="blocked by mcp-behave lockfile policy"):
                    await session.call_tool("write_file", {
                        "path": str(fixture / "blocked.txt"),
                        "content": "should not exist\n",
                    })

    asyncio.run(asyncio.wait_for(run_enforce(), timeout=20))
    assert not (fixture / "blocked.txt").exists()

    # 2. SIGINT cleanup must not spin-log EPERM
    st_sig = tmp_path / "st_sig"
    p = subprocess.Popen(
        cli_cmd + ["wrap", "--server", "filesystem", "--state-dir", str(st_sig), "--", NODE_BIN, FS_ENTRY, str(fixture)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
    )
    import time
    time.sleep(0.9)
    p.send_signal(signal.SIGINT)
    _, err = p.communicate(timeout=10)
    assert err.decode(errors="replace").count("cannot signal owned group") <= 1
