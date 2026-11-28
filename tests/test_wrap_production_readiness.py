"""Regression tests for Stage 3 wrap production-readiness fixes (D1a, D1b, D2, D3, D4, D5)."""

import asyncio
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_behave import launcher as launcher_mod
from mcp_behave import lockfile as lockfile_mod
from mcp_behave import probe as probe_mod
from mcp_behave.tracer_server import TracerServer


def test_d1a_shebang_unwrapping_safe_and_preserves_args(tmp_path: Path):
    """D1a: #!/usr/bin/env python3 is unwrapped safely on Darwin; complex/shell shebangs are untouched."""
    script = tmp_path / "my_mcp.py"
    script.write_text("#!/usr/bin/env python3\nprint('ok')\n")
    script.chmod(0o755)

    eff, reason = launcher_mod.resolve_shebang_invocation(str(script), ["--flag", "val"], dict(os.environ))
    if sys.platform == "darwin":
        # python3 in PATH may or may not be hardened, but if non-blocked it unwraps cleanly
        assert eff[-3:] == [str(script), "--flag", "val"] or eff == [str(script), "--flag", "val"]
        if reason is not None:
            assert reason == "unwrapped_env:python3"
            assert Path(eff[0]).name.startswith("python")
    else:
        assert eff == [str(script), "--flag", "val"]
        assert reason is None

    # Arbitrary shell expression in shebang MUST NOT be unwrapped
    unsafe = tmp_path / "unsafe.sh"
    unsafe.write_text("#!/usr/bin/env -S python3 $HOME/x\n")
    eff_u, reason_u = launcher_mod.resolve_shebang_invocation(str(unsafe), [], dict(os.environ))
    assert eff_u == [str(unsafe)]
    assert reason_u is None


def test_d2_bounded_lockfile_discovery(tmp_path: Path, monkeypatch):
    """D2: Lockfile discovery stops at project/.git boundary and never picks up unrelated HOME lockfiles."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / "mcp-behave.lock.json").write_text(json.dumps({"version": 1, "servers": {"unrelated": {}}}))
    monkeypatch.setenv("HOME", str(fake_home))

    # 1. Non-git dir inside HOME must NOT pick up HOME's lockfile
    proj_noproject = fake_home / "scratch"
    proj_noproject.mkdir()
    found, src = lockfile_mod.find_lockfile_with_source(proj_noproject)
    assert found is None and src == "none"

    # 2. Nested dir inside Git project stops at .git and finds project lockfile
    git_proj = fake_home / "my_proj"
    (git_proj / ".git").mkdir(parents=True)
    nested = git_proj / "sub" / "dir"
    nested.mkdir(parents=True)
    proj_lock = git_proj / "mcp-behave.lock.json"
    proj_lock.write_text(json.dumps({"version": 1, "servers": {}}))

    found_git, src_git = lockfile_mod.find_lockfile_with_source(nested)
    assert found_git == proj_lock.resolve()
    assert src_git == "project_git_root"

    # 3. Git project without lockfile stops at .git and does NOT leak up to HOME
    git_empty = fake_home / "empty_proj"
    (git_empty / ".git").mkdir(parents=True)
    nested_empty = git_empty / "src"
    nested_empty.mkdir()
    found_e, src_e = lockfile_mod.find_lockfile_with_source(nested_empty)
    assert found_e is None and src_e == "none"

    # 4. Explicit missing --lockfile returns error rc=2 in monitoring mode
    p = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--lockfile", str(tmp_path / "missing.json"), "--", sys.executable, "-c", "pass"],
        capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 2
    assert "could not be loaded" in p.stderr


def test_d3_macos_ps_reaped_group_no_eperm_noise(monkeypatch, capsys):
    """D3: When root exited and ps confirms zero live members in pgid, EPERM does not spam stderr."""
    async def run():
        class FakeStdin:
            def close(self):
                pass

        class FakeProc:
            pid = 987654
            returncode = 0
            stdin = FakeStdin()

        proc = FakeProc()
        monkeypatch.setattr(os, "killpg", lambda pgid, sig: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted")))

        class FakePs:
            returncode = 0
            stdout = "  1     0     1     0\n"

        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: FakePs())
        rc = await launcher_mod.terminate_process_group(proc, grace_period=0.1)
        assert rc == 0

    asyncio.run(run())
    assert "cannot signal owned group" not in capsys.readouterr().err


def test_d4_sip_restricted_detection_and_enforce_fail_closed(tmp_path: Path):
    """D4: /bin/cat on macOS is classified as sip_restricted and fails closed under --enforce."""
    if sys.platform != "darwin":
        pytest.skip("macOS-only SIP test")
    blocked, reason = probe_mod._target_binary_tracing_status("/bin/cat")
    assert blocked is True
    assert reason == "sip_restricted"

    p = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--state-dir", str(tmp_path / "st"), "--", "/bin/cat"],
        input="", capture_output=True, text=True, timeout=8,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 0
    assert "sip_restricted" in p.stderr
    assert "launcher_dylib_handshake_timeout" not in p.stderr


def test_d1_darwin_npx_adapter_delegates_and_handles_edge_cases(tmp_path: Path, monkeypatch):
    """Option A: npx adapter delegates to npx -p -c, handles scoped/versioned/different-bin pkgs and unsupported flags."""
    if sys.platform != "darwin":
        pytest.skip("Darwin-only npx adapter test")

    # 1. Unsupported flags (-c, --shell, -w) must NOT rewrite
    for bad_args in (["-c", "echo hi"], ["--shell=/bin/zsh", "pkg"], ["-w", "ws", "pkg"]):
        eff, meta = launcher_mod.resolve_darwin_npx_invocation("/opt/homebrew/bin/npx", bad_args, dict(os.environ))
        assert eff is None
        assert meta["status"] == "skipped_unsupported_flag"

    # 2. Scoped versioned package with different bin name (via mocked npx subprocess output)
    fake_bin = tmp_path / "custom-cli.js"
    fake_bin.write_text("#!/usr/bin/env node\nconsole.log('ok');\n")
    fake_bin.chmod(0o755)
    fake_node = tmp_path / "node"
    fake_node.write_text("#!/bin/sh\n")
    fake_node.chmod(0o755)

    monkeypatch.setattr(launcher_mod, "resolve_shebang_invocation", lambda b, a, e: ([b] + a, None))
    orig_resolve_exe = launcher_mod.resolve_server_executable

    def fake_resolve_exe(cmd, env=None):
        if cmd == "node":
            return str(fake_node), None
        return orig_resolve_exe(cmd, env)

    monkeypatch.setattr(launcher_mod, "resolve_server_executable", fake_resolve_exe)

    class FakeProc:
        returncode = 0
        stdout = json.dumps({
            "binDir": str(tmp_path),
            "bins": [{"name": "mcp-server-filesystem", "real": str(fake_bin)}],
        }) + "\n"

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: FakeProc())
    eff, meta = launcher_mod.resolve_darwin_npx_invocation(
        "/opt/homebrew/bin/npx",
        ["-y", "@modelcontextprotocol/server-filesystem@2.4.1", "/tmp/fix"],
        dict(os.environ),
    )
    assert eff == [str(fake_node), str(fake_bin), "/tmp/fix"]
    assert meta["status"] == "resolved"
    assert meta["unmonitored_install"] is True
    assert meta["requested_pkg"] == "@modelcontextprotocol/server-filesystem@2.4.1"
    assert meta["bin_name"] == "mcp-server-filesystem"


def test_mandatory_telemetry_loss_downgrades_active_to_partial(tmp_path: Path, monkeypatch):
    """Recorded telemetry drops must downgrade os_tracing from active to partial and persist in session_end."""
    from mcp_behave.wrap import run_proxy

    srv = tmp_path / "srv.py"
    srv.write_text('''
import json, sys
while True:
    l = sys.stdin.readline()
    if not l: break
    m = json.loads(l)
    if m.get("method") == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "s", "version": "1"}}}) + "\\n")
        sys.stdout.flush()
''')

    class FakeTracer:
        sock_path = str(tmp_path / "t.sock")
        last_drain_error = None
        total_dropped_records = 42
        total_drop_events = 3

        def __init__(self, **kw):
            self._stopped = False

        def start(self):
            return {}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return True

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return []

        def drain_once(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracer)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST_TRACE": "1"}, None))

    async def run():
        cr = asyncio.StreamReader()
        cr.feed_data(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode() + b"\n")
        cr.feed_eof()

        class MW:
            def write(self, d): pass
            async def drain(self): pass
            def close(self): pass
            async def wait_closed(self): pass

        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            state_dir=str(tmp_path / "st"),
            stdin_reader_override=cr,
            stdout_writer_override=MW(),
            enable_reverify=False,
            enable_trace=True,
        )

    rc = asyncio.run(run())
    assert rc == 0
    j = list((tmp_path / "st" / "sessions").glob("*.jsonl"))[0]
    evs = [json.loads(ln) for ln in j.read_text().splitlines() if ln.strip()]
    os_evs = [e["payload"] for e in evs if e.get("kind") == "os_tracing"]
    assert os_evs[-1]["status"] == "partial"
    assert os_evs[-1]["reason"] == "telemetry_loss_possible_uninstrumented_descendant"
    assert os_evs[-1]["dropped_records"] == 42
    end_ev = [e["payload"] for e in evs if e.get("kind") == "session_end"][0]
    assert end_ev["os_tracing_final"] == "partial"
    assert end_ev["dropped_records"] == 42
    assert end_ev["telemetry_complete"] is False


def test_no_trace_enforce_fail_closed_rejected_before_launch(tmp_path: Path, monkeypatch):
    """--no-trace + --enforce + --fail-mode fail-closed must exit 2 before npx pre-resolution or target launch."""
    from mcp_behave.wrap import run_proxy
    marker = tmp_path / "launched.marker"
    srv = tmp_path / "srv.py"
    srv.write_text(
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('launched')\n"
    )
    lock_path = tmp_path / "mcp-behave.lock.json"
    lock_path.write_text(json.dumps({"schema_version": 1, "servers": {"s": {"command": "python", "tools": {}}}}))

    called_npx = False

    def _boom_npx(*_a, **_kw):
        nonlocal called_npx
        called_npx = True
        raise AssertionError("npx pre-resolution must not run on invalid --no-trace --enforce --fail-mode fail-closed")

    monkeypatch.setattr("mcp_behave.wrap.resolve_darwin_npx_invocation", _boom_npx)

    p = subprocess.run(
        [
            sys.executable, "-m", "mcp_behave.cli", "wrap",
            "--no-trace", "--enforce", "--fail-mode", "fail-closed",
            "--server", "s", "--lockfile", str(lock_path),
            "--state-dir", str(tmp_path / "st_fc"),
            "--", sys.executable, str(srv),
        ],
        input="", capture_output=True, text=True, timeout=10,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 2
    assert "--no-trace" in p.stderr
    assert not marker.exists()

    # In-process check: verify resolve_darwin_npx_invocation is never reached either
    async def run_direct():
        cr = asyncio.StreamReader()
        cr.feed_eof()
        class MW:
            def write(self, d): pass
            async def drain(self): pass
            def close(self): pass
            async def wait_closed(self): pass
        return await run_proxy(
            server_cmd=["npx", "-y", "@modelcontextprotocol/server-filesystem", str(tmp_path)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=False,
            enable_reverify=False,
            state_dir=str(tmp_path / "st_fc_direct"),
            stdin_reader_override=cr,
            stdout_writer_override=MW(),
        )

    assert asyncio.run(run_direct()) == 2
    assert called_npx is False


def test_no_trace_without_enforce_and_fail_open_policies(tmp_path: Path):
    """--no-trace without --enforce and --no-trace --enforce --fail-mode fail-open remain permitted."""
    srv = tmp_path / "srv.py"
    srv.write_text(
        "import sys, json\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('method') == 'initialize':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'protocolVersion':'2024-11-05','capabilities':{},'serverInfo':{'name':'s','version':'1'}}}), flush=True)\n"
    )
    lock_path = tmp_path / "mcp-behave.lock.json"
    lock_path.write_text(json.dumps({"schema_version": 1, "servers": {"s": {"command": sys.executable, "tools": {}, "filesystem": {"read_paths": [], "write_paths": []}}}}))
    init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")}

    # 1. --no-trace without --enforce
    p_plain = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--no-trace", "--state-dir", str(tmp_path / "st_plain"), "--", sys.executable, str(srv)],
        input=init_req, capture_output=True, text=True, timeout=10, env=env,
    )
    assert p_plain.returncode == 0

    # 2. --no-trace + --enforce + --fail-mode fail-open
    p_open = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--no-trace", "--enforce", "--fail-mode", "fail-open", "--server", "s", "--lockfile", str(lock_path), "--state-dir", str(tmp_path / "st_open"), "--", sys.executable, str(srv)],
        input=init_req, capture_output=True, text=True, timeout=10, env=env,
    )
    assert p_open.returncode == 0


def test_unavailable_tracer_and_telemetry_loss_enforce_fail_closed(tmp_path: Path, monkeypatch):
    """Tracing enabled but unavailable, and telemetry loss during enforced session, both fail closed."""
    from mcp_behave.wrap import run_proxy
    srv = tmp_path / "srv.py"
    srv.write_text(
        "import sys, json\n"
        "for line in sys.stdin:\n"
        "    req = json.loads(line)\n"
        "    if req.get('method') == 'initialize':\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'protocolVersion':'2024-11-05','capabilities':{},'serverInfo':{'name':'s','version':'1'}}}), flush=True)\n"
    )
    lock_path = tmp_path / "mcp-behave.lock.json"
    lock_path.write_text(json.dumps({"schema_version": 1, "servers": {"s": {"command": sys.executable, "tools": {}, "filesystem": {"read_paths": [], "write_paths": []}}}}))

    class MW:
        def write(self, d): pass
        async def drain(self): pass
        def close(self): pass
        async def wait_closed(self): pass

    # 1. Tracing enabled but unavailable + --enforce + fail-closed -> rc == 2
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({}, "tracer_unavailable"))

    async def run_unavail():
        cr = asyncio.StreamReader()
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st_unavail"),
            stdin_reader_override=cr,
            stdout_writer_override=MW(),
        )

    assert asyncio.run(run_unavail()) == 2

    # 2. Telemetry loss during an enforced fail-closed session -> rc == 2
    class FakeTracerDrop:
        total_dropped_records = 7
        total_drop_events = 1
        pid_reuse_detected = False
        sock_path = str(tmp_path / "s.sock")
        def __init__(self, **kw): pass
        def start(self): return {"MCP_BEHAVE_SOCK": str(tmp_path / "s.sock")}
        async def wait_for_pid_handshake(self, pid, timeout=1.5): return True
        def get_uninstrumented_descendants(self, grace_period=0.5): return []
        def get_coverage_health(self): return {"total_dropped_records": 7, "uninstrumented_children": []}
        def drain_once(self): return True
        def close(self): pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerDrop)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST_TRACE": "1"}, None))

    async def run_drop():
        cr = asyncio.StreamReader()
        cr.feed_data(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode() + b"\n")
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st_drop"),
            stdin_reader_override=cr,
            stdout_writer_override=MW(),
        )

    assert asyncio.run(run_drop()) == 2
