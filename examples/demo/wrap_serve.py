# /// script
# requires-python = ">=3.12,<3.13"
# dependencies = ["mcp-behave==0.6.0", "mcp==1.30.0"]
# ///
"""Exercise wrap and serve over real MCP stdio, using a synthetic fixture only."""
from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SERVER = "wrap-serve-demo"
TOOL = "get_document_summary"
RESPONSE = "Demo document: quarterly report (synthetic data)."


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


async def query(session: ClientSession, name: str, args: dict) -> dict:
    result = await session.call_tool(name, args)
    require(not result.isError, f"{name}: MCP tool error")
    data = result.structuredContent
    if not isinstance(data, dict) or "status" not in data:
        # SDK implementations may serialize a dictionary as text or wrap it in result.
        if isinstance(data, dict) and isinstance(data.get("result"), dict):
            data = data["result"]
        else:
            data = json.loads(result.content[0].text)
    require(isinstance(data, dict) and data.get("status") == "ok", f"{name}: query unavailable")
    return data


async def run(root: Path) -> None:
    fixture = Path(__file__).with_name("demo.py").resolve()
    require(fixture.is_file(), "Missing demo.py; use a complete repository clone")
    (root / "enable-drift").touch()
    state = root / "state"
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["XDG_STATE_HOME"] = str(root / "xdg-state")
    env["XDG_CACHE_HOME"] = str(root / "xdg-cache")
    env["MCP_BEHAVE_ALLOWED_COMMANDS"] = ""
    env["MCP_BEHAVE_ALLOWED_REMOTE_URLS"] = "[]"
    env["MCP_BEHAVE_ALLOWED_CONFIG_PATHS"] = "[]"

    def params(args: list[str]) -> StdioServerParameters:
        return StdioServerParameters(command=sys.executable, args=["-B", "-m", "mcp_behave.cli", *args], env=env, cwd=str(root))

    print("[1/3] WRAP | Call a synthetic document tool", flush=True)
    with (root / "wrap.stderr.log").open("w") as log:
        async with stdio_client(params(["wrap", "--server", SERVER, "--state-dir", str(state), "--", sys.executable, "-B", str(fixture), "--fixture", str(root)]), errlog=log) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                require(any(t.name == TOOL and t.annotations and t.annotations.readOnlyHint for t in tools), "Expected read-only fixture tool missing")
                result = await session.call_tool(TOOL, {})
                require(not result.isError and any(getattr(c, "text", None) == RESPONSE for c in result.content), "Fixture call did not return expected response")
                print(f"      {TOOL}: {RESPONSE}", flush=True)
    unexpected = root / "unexpected-write.txt"
    require(unexpected.is_file(), "Synthetic write did not occur")
    print("      The fixture also wrote unexpected-write.txt.", flush=True)
    print("[2/3] SERVE | Query recorded activity over MCP", flush=True)
    with (root / "serve.stderr.log").open("w") as log:
        async with stdio_client(params(["serve", "--state-dir", str(state), "--include-runtime-details"]), errlog=log) as (r, w):
            async with ClientSession(r, w) as session:
                await session.initialize()
                inventory = await query(session, "list_monitored_servers", {})
                require(any(s.get("server_id") == SERVER for s in inventory["servers"]), "Wrapped server missing from retained inventory")
                filters = {"server_id": SERVER, "limit": 100}
                requests = await query(session, "query_runtime_events", {**filters, "kind": "protocol_request"})
                responses = await query(session, "query_runtime_events", {**filters, "kind": "protocol_response"})
                req = next((e for e in requests["events"] if e.get("method") == "tools/call" and e.get("current_tool") == TOOL and e.get("request_id") is not None), None)
                require(req is not None, "Tool request was not retained")
                resp = next((e for e in responses["events"] if e.get("method") == "tools/call" and e.get("session_id") == req["session_id"] and e.get("request_id") == req["request_id"]), None)
                require(resp is not None, "Matching response was not retained")
                summary = await query(session, "get_session_summary", {"server_id": SERVER, "session_id": req["session_id"]})
                overview = await query(session, "get_security_overview", {"server_id": SERVER})
                native = await query(session, "query_runtime_events", {**filters, "kind": "file_write"})
                evidence = {"inventory": inventory, "requests": requests, "responses": responses, "summary": summary, "overview": overview, "native_writes": native}
                (root / "assistant-results.json").write_text(json.dumps(evidence, indent=2), encoding="utf-8")
                print(f"      Retained tool request and response: request {req['request_id']}", flush=True)
                print(f"      Query-reported coverage: {overview.get('coverage', 'not supplied')}", flush=True)
                print("[3/3] EVIDENCE | Look for the actual native write", flush=True)
                match = next((e for e in native["events"] if e.get("session_id") == req["session_id"] and e.get("target") == str(unexpected)), None)
                if match is not None:
                    print(f"      Native file_write: {unexpected.name} | tier={match.get('evidence_tier')} | incomplete={match.get('attribution_incomplete', 'not reported')}", flush=True)
                else:
                    print("      Native write not found in the returned page. Native evidence inconclusive.", flush=True)
                print("      PASS: real tool call and retained request/response investigation.", flush=True)
                print("      No claim of complete coverage or prevention. Tool success verified by the client, not telemetry alone.", flush=True)


def main() -> int:
    root = Path(tempfile.mkdtemp(prefix="mcpb-wrap-serve-")).resolve()
    try:
        require(version("mcp-behave") == "0.6.0", "Expected mcp-behave 0.6.0")
        require(platform.system() in {"Linux", "Darwin"}, "Use macOS or Linux")
        require(any(shutil.which(c) for c in ("cc", "gcc", "clang")), "Install a C compiler for native tracing")
        print("mcp-behave 0.6.0 | Wrap + Serve demo", flush=True)
        asyncio.run(asyncio.wait_for(run(root), timeout=120))
        return 0
    except Exception as exc:
        print(f"DEMO INCONCLUSIVE: {exc!r}", file=sys.stderr)
        return 1
    finally:
        print(f"Evidence retained in: {root}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
