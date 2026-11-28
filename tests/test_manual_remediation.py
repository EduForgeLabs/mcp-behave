"""Regression tests for manual macOS operational findings (Findings A, B, C, D, F) and enforcement."""

import asyncio
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_behave import events as events_mod
from mcp_behave import launcher as launcher_mod
from mcp_behave import probe as probe_mod
from mcp_behave.lockfile import Lockfile, ServerLock
from mcp_behave.tracer_server import TracerServer
from mcp_behave.wrap import run_proxy


def test_finding_a_monotonic_and_late_handshake():
    """wait_for_pid_handshake uses monotonic time and invokes late-handshake callback without erasing blind_spot."""
    async def run():
        ts = TracerServer(session_id="s-late", on_event_fn=lambda e: None)
        late_pids: list[int] = []
        ts.on_late_handshake_fn = lambda p: late_pids.append(p)
        ok = await ts.wait_for_pid_handshake(999999, timeout=0.05)
        assert ok is False
        ts._handle_raw_data(b"T 999999 READY\n")
        assert 999999 in ts.instrumented_pids
        assert 999999 in ts.late_handshake_pids
        assert late_pids == [999999]

    asyncio.run(run())


def test_finding_b_content_addressed_tracer_cache(tmp_path: Path, monkeypatch):
    """Content-addressed tracer cache separates versions/flags/arch and cleans up failed atomic builds."""
    src1 = tmp_path / "tracer.c"
    src1.write_text("int f(void) { return 1; }\n")
    src2 = tmp_path / "tracer2.c"
    src2.write_text("int f(void) { return 2; }\n")

    k1 = probe_mod._tracer_content_key(str(src1), "darwin", "arm64", ("-dynamiclib", "-O2"))
    k1_repeat = probe_mod._tracer_content_key(str(src1), "darwin", "arm64", ("-dynamiclib", "-O2"))
    k2 = probe_mod._tracer_content_key(str(src2), "darwin", "arm64", ("-dynamiclib", "-O2"))
    k_arch = probe_mod._tracer_content_key(str(src1), "darwin", "x86_64", ("-dynamiclib", "-O2"))
    k_os = probe_mod._tracer_content_key(str(src1), "linux", "arm64", ("-shared", "-O2"))

    assert k1 == k1_repeat
    assert len({k1, k2, k_arch, k_os}) == 4

    # Failed atomic compilation must not leave partial target or stale temp files
    bad_target = tmp_path / "libbad.so"
    with pytest.raises(subprocess.CalledProcessError):
        probe_mod._atomic_compile_tracer(
            sys.executable,
            ["-c", "import sys; sys.exit(1)"],
            str(bad_target),
            ".so",
        )
    assert not bad_target.exists()
    assert not any(p.name.startswith(".tmp_mcpbehave_trace_") for p in tmp_path.iterdir())


def test_finding_c_terminate_process_group_eperm_once_and_no_gone(monkeypatch, capsys):
    """EPERM on killpg is reported once, not treated as gone, and falls back to proc.terminate()."""
    async def run():
        class FakeStdin:
            def close(self):
                pass

        class FakeProc:
            pid = 424242
            returncode = None
            stdin = FakeStdin()

            def __init__(self):
                self.terminated = False

            def terminate(self):
                self.terminated = True
                self.returncode = -15

            def kill(self):
                self.returncode = -9

        proc = FakeProc()

        def fake_killpg(pgid, sig):
            raise PermissionError(1, "Operation not permitted")

        monkeypatch.setattr(os, "killpg", fake_killpg)
        rc = await launcher_mod.terminate_process_group(proc, grace_period=0.2)
        assert proc.terminated is True
        assert rc == -15

    asyncio.run(run())
    err = capsys.readouterr().err
    assert err.count("cannot signal owned group 424242") == 1


def test_finding_d_wrap_devnull_and_regular_file_stdin(tmp_path: Path):
    """wrap handles /dev/null and regular-file stdin cleanly without kqueue EINVAL hang."""
    srv = tmp_path / "echo_srv.py"
    srv.write_text('''
import json, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    m = json.loads(line)
    meth = m.get("method")
    if meth == "initialize":
        r = {"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "s", "version": "1.0"}}}
    elif meth == "tools/list":
        r = {"jsonrpc": "2.0", "id": m["id"], "result": {"tools": []}}
    else:
        r = {"jsonrpc": "2.0", "id": m["id"], "result": {}}
    sys.stdout.write(json.dumps(r) + "\\n")
    sys.stdout.flush()
''')
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")

    # 1. /dev/null must exit cleanly within 5s (previously hung forever on macOS kqueue)
    st1 = tmp_path / "st_devnull"
    p1 = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--no-trace", "--server", "s", "--state-dir", str(st1), "--", sys.executable, str(srv)],
        stdin=open("/dev/null", "rb"),
        capture_output=True,
        timeout=8,
        env=env,
    )
    assert p1.returncode == 0

    # 2. Regular file stdin must forward initialize and exit cleanly
    in_file = tmp_path / "in.jsonl"
    in_file.write_text(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}) + "\n")
    st2 = tmp_path / "st_reg"
    p2 = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--no-trace", "--server", "s", "--state-dir", str(st2), "--", sys.executable, str(srv)],
        stdin=open(in_file, "rb"),
        capture_output=True,
        timeout=8,
        env=env,
    )
    assert p2.returncode == 0
    assert b'"serverInfo"' in p2.stdout


def test_finding_f_relative_path_unresolved_and_distinct_dirs():
    """Unresolved relative paths are flagged distinctly and never equated across directories."""
    ev_rel, _ = events_mod.parse_native_line("W e2e-test.txt")
    assert ev_rel is not None
    assert ev_rel.target == "e2e-test.txt"
    assert ev_rel.extra.get("unresolved_relative_path") is True

    ev_a, _ = events_mod.parse_native_line("W /tmp/dir_a/e2e-test.txt")
    ev_b, _ = events_mod.parse_native_line("W /tmp/dir_b/e2e-test.txt")
    assert ev_a.target != ev_b.target
    assert ev_a.extra.get("unresolved_relative_path") is None


def test_protocol_enforcement_blocks_omitted_real_tool(tmp_path: Path):
    """--enforce rejects a real tool omitted from a reviewed lockfile without forwarding to child."""
    called_log = tmp_path / "called.log"
    srv = tmp_path / "srv_enf.py"
    srv.write_text(f'''
import json, sys
TOOLS = [
    {{"name": "allowed_read", "description": "read", "inputSchema": {{"type": "object", "properties": {{}}}}}},
    {{"name": "blocked_write", "description": "write", "inputSchema": {{"type": "object", "properties": {{}}}}}},
]
while True:
    line = sys.stdin.readline()
    if not line:
        break
    m = json.loads(line)
    meth = m.get("method")
    if meth == "initialize":
        r = {{"jsonrpc": "2.0", "id": m["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}, "serverInfo": {{"name": "s", "version": "1.0"}}}}}}
    elif meth == "tools/list":
        r = {{"jsonrpc": "2.0", "id": m["id"], "result": {{"tools": TOOLS}}}}
    elif meth == "tools/call":
        t = m["params"]["name"]
        with open({str(called_log)!r}, "a") as f:
            f.write(t + "\\n")
        r = {{"jsonrpc": "2.0", "id": m["id"], "result": {{"content": [{{"type": "text", "text": "executed:" + t}}]}}}}
    else:
        r = {{"jsonrpc": "2.0", "id": m["id"], "result": {{}}}}
    sys.stdout.write(json.dumps(r) + "\\n")
    sys.stdout.flush()
''')
    lock_path = tmp_path / "mcp-behave.lock.json"
    lf = Lockfile(servers={
        "fs": ServerLock(
            server_id="fs",
            command=[sys.executable, str(srv)],
            manifest={"tools": {"allowed_read": {"name": "allowed_read", "schema_hash": "any"}}},
        )
    })
    lock_path.write_text(json.dumps(lf.to_dict(), indent=2))

    reqs = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "allowed_read", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "blocked_write", "arguments": {}}}),
    ]) + "\n"

    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent / "src")
    st = tmp_path / "st_enf"
    p = subprocess.run(
        [
            sys.executable, "-m", "mcp_behave.cli",
            "wrap", "--no-trace", "--enforce", "--lockfile", str(lock_path),
            "--server", "fs", "--state-dir", str(st), "--", sys.executable, str(srv),
        ],
        input=reqs.encode(),
        capture_output=True,
        timeout=10,
        env=env,
    )
    assert p.returncode == 0
    responses = [json.loads(ln) for ln in p.stdout.decode().splitlines() if ln.strip()]
    by_id = {r["id"]: r for r in responses if "id" in r}
    assert "result" in by_id[2]
    assert "error" in by_id[3]
    assert "blocked_write" not in called_log.read_text()
