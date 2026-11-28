"""Independent RC3 regression tests for fail-closed enforcement invariants (F1, F3, F5)."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_behave.events import BehavioralEvent, KIND_TELEMETRY_DROP, SEVERITY_HIGH
from mcp_behave.lockfile import Lockfile, ServerLock, ToolLock, canonical_hash
from mcp_behave.wrap import run_proxy


class _MockWriter:
    def __init__(self):
        self.chunks = []

    def write(self, data: bytes) -> None:
        self.chunks.append(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _make_lockfile(tmp_path: Path, cmd: list[str], server_id: str = "s", tools: dict | None = None) -> Path:
    lock_path = tmp_path / "mcp-behave.lock.json"
    lf = Lockfile(
        servers={
            server_id: ServerLock(
                server_id=server_id,
                command=cmd,
                manifest={"tools": tools if tools is not None else {}},
            )
        }
    )
    lock_path.write_text(json.dumps(lf.to_dict(), indent=2), encoding="utf-8")
    return lock_path


def _write_recording_server(tmp_path: Path, forwarded_log: Path) -> Path:
    srv = tmp_path / "srv_record.py"
    srv.write_text(
        f"""import json, sys, pathlib
log = pathlib.Path({str(forwarded_log)!r})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    log.open("a").write(line + "\\n")
    req = json.loads(line)
    meth = req.get("method")
    if meth == "initialize":
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}, "serverInfo": {{"name": "s", "version": "1"}}}}}}
    elif meth == "tools/list":
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"tools": [{{"name": "allowed_read", "description": "r", "inputSchema": {{"type": "object", "properties": {{}}}}}}]}}}}
    elif meth == "tools/call":
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"content": [{{"type": "text", "text": "ok"}}]}}}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )
    return srv


def test_1_tracer_env_preparation_failure_blocks_launch(tmp_path: Path, monkeypatch):
    """1. Tracer env preparation failure under --enforce --fail-mode fail-closed exits 2 before spawn."""
    marker = tmp_path / "spawned.marker"
    srv = tmp_path / "srv.py"
    srv.write_text(f"import pathlib; pathlib.Path({str(marker)!r}).write_text('1')\n")
    lock_path = _make_lockfile(tmp_path, [sys.executable, str(srv)])
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({}, "tracer_unavailable"))

    async def run():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run()) == 2
    assert not marker.exists()


def test_2_and_6_and_8_post_spawn_handshake_timeout_blocks_forwarding_and_preserves_rc2(tmp_path: Path, monkeypatch):
    """2, 6, 8. Post-spawn handshake timeout blocks all MCP forwarding and preserves exit_code=2 despite clean child exit."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(tmp_path, [sys.executable, str(srv)])

    class FakeTracerTimeout:
        total_dropped_records = 0
        total_drop_events = 0
        pid_reuse_detected = False
        sock_path = str(tmp_path / "s.sock")

        def __init__(self, **kw):
            pass

        def start(self):
            return {"MCP_BEHAVE_SOCK": self.sock_path}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return False

        def has_any_handshake(self):
            return False

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return []

        def drain_once(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerTimeout)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST": "1"}, None))

    async def run():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_data(b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allowed_read","arguments":{}}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run()) == 2
    assert not forwarded.exists(), "No MCP requests may be forwarded before startup coverage is confirmed"
    j = list((tmp_path / "st" / "sessions").glob("*.jsonl"))[0]
    evs = [json.loads(ln) for ln in j.read_text().splitlines() if ln.strip()]
    end_ev = [e["payload"] for e in evs if e.get("kind") == "session_end"][0]
    assert end_ev["exit_code"] == 2
    assert end_ev["os_tracing_final"] == "disabled"


def test_3_sip_or_missing_instrumentation_fails_closed(tmp_path: Path):
    """3. Real SIP-restricted binary (/bin/cat) on macOS fails closed with rc=2 under --enforce --fail-mode fail-closed."""
    if sys.platform != "darwin":
        pytest.skip("macOS-only SIP test")
    lock_path = _make_lockfile(tmp_path, ["/bin/cat"], server_id="cat_srv")
    p = subprocess.run(
        [
            sys.executable, "-m", "mcp_behave.cli", "wrap",
            "--server", "cat_srv", "--enforce", "--fail-mode", "fail-closed",
            "--lockfile", str(lock_path), "--state-dir", str(tmp_path / "st"),
            "--", "/bin/cat",
        ],
        input=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n',
        capture_output=True,
        timeout=10,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 2
    assert "sip_restricted" in p.stderr.decode()


def test_4_uninstrumented_descendant_zero_drops_fails_closed(tmp_path: Path, monkeypatch):
    """4. Uninstrumented descendant with total_dropped_records == 0 must still fail closed (rc=2)."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(tmp_path, [sys.executable, str(srv)])

    class FakeTracerUninstrumentedChild:
        total_dropped_records = 0
        total_drop_events = 0
        pid_reuse_detected = False
        sock_path = str(tmp_path / "s.sock")

        def __init__(self, **kw):
            pass

        def start(self):
            return {"MCP_BEHAVE_SOCK": self.sock_path}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return True

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return [(99999, "/tmp/uninstrumented_child")]

        def drain_once(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerUninstrumentedChild)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST": "1"}, None))

    async def run():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run()) == 2
    j = list((tmp_path / "st" / "sessions").glob("*.jsonl"))[0]
    evs = [json.loads(ln) for ln in j.read_text().splitlines() if ln.strip()]
    end_ev = [e["payload"] for e in evs if e.get("kind") == "session_end"][0]
    assert end_ev["exit_code"] == 2
    assert end_ev["os_tracing_final"] == "partial"
    assert end_ev["dropped_records"] == 0


def test_5_and_7_mid_session_degradation_halts_new_request_forwarding(tmp_path: Path, monkeypatch):
    """5, 7. Coverage degradation during active session halts forwarding of subsequent requests and exits 2."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(
        tmp_path,
        [sys.executable, str(srv)],
        tools={"allowed_read": ToolLock(description_hash="any", input_schema_hash="any", annotations={})},
    )

    holder = {}

    class FakeTracerDegrade:
        total_dropped_records = 0
        total_drop_events = 0
        pid_reuse_detected = False
        sock_path = str(tmp_path / "s.sock")

        def __init__(self, on_event_fn=None, **kw):
            self.on_event_fn = on_event_fn
            holder["tracer"] = self

        def start(self):
            return {"MCP_BEHAVE_SOCK": self.sock_path}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return True

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return []

        def drain_once(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerDegrade)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST": "1"}, None))

    async def run():
        cr = asyncio.StreamReader()

        async def feed():
            cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
            await asyncio.sleep(0.15)
            # Trigger mid-session telemetry drop
            t = holder["tracer"]
            t.total_dropped_records = 5
            t.total_drop_events = 1
            t.on_event_fn(
                BehavioralEvent(
                    event="telemetry_drop",
                    kind=KIND_TELEMETRY_DROP,
                    source="interposition",
                    severity=SEVERITY_HIGH,
                    payload={"dropped_records": 5, "reason": "buffer_backpressure"},
                )
            )
            await asyncio.sleep(0.05)
            # Subsequent request must NOT be forwarded after fail-closed trigger
            cr.feed_data(b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allowed_read","arguments":{}}}\n')
            cr.feed_eof()

        feeder = asyncio.create_task(feed())
        rc = await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )
        await feeder
        return rc

    assert asyncio.run(run()) == 2
    fwd_lines = forwarded.read_text().splitlines() if forwarded.exists() else []
    assert any('"id":1' in ln or '"id": 1' in ln for ln in fwd_lines)
    assert not any('"id":2' in ln or '"id": 2' in ln for ln in fwd_lines)


def test_9_normal_traced_execution_passes_with_enforce_fail_closed(tmp_path: Path):
    """9. Normal real-process traced execution with --enforce --fail-mode fail-closed succeeds (rc=0)."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(
        tmp_path,
        [sys.executable, str(srv)],
        tools={"allowed_read": ToolLock(description_hash=canonical_hash("r"), input_schema_hash=canonical_hash({"type": "object", "properties": {}}), annotations={})},
    )
    reqs = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n'
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"allowed_read","arguments":{}}}\n'
    )
    p = subprocess.run(
        [
            sys.executable, "-m", "mcp_behave.cli", "wrap",
            "--server", "s", "--enforce", "--fail-mode", "fail-closed",
            "--lockfile", str(lock_path), "--state-dir", str(tmp_path / "st"),
            "--", sys.executable, str(srv),
        ],
        input=reqs.encode(),
        capture_output=True,
        timeout=15,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 0
    assert "allowed_read" in forwarded.read_text()


def test_10_fail_open_with_unavailable_native_tracing(tmp_path: Path, monkeypatch):
    """10. --enforce --fail-mode fail-open proceeds when native tracing is unavailable (rc=0)."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(tmp_path, [sys.executable, str(srv)])
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({}, "tracer_unavailable"))

    async def run():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-open",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run()) == 0
    assert forwarded.exists()


def test_11_and_12_no_trace_enforce_fail_open_tool_and_canary_policy(tmp_path: Path):
    """11, 12. Under --no-trace --enforce --fail-mode fail-open, omitted tools are allowed with drift telemetry and --redact strips canary responses."""
    forwarded = tmp_path / "forwarded.log"
    srv = tmp_path / "srv_canary.py"
    canary = "CANARY_SECRET_RC3_998877"
    srv.write_text(
        f"""import json, sys, pathlib
log = pathlib.Path({str(forwarded)!r})
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    log.open("a").write(line + "\\n")
    req = json.loads(line)
    meth = req.get("method")
    if meth == "initialize":
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"protocolVersion": "2024-11-05", "capabilities": {{"tools": {{}}}}, "serverInfo": {{"name": "s", "version": "1"}}}}}}
    elif meth == "tools/call":
        name = req["params"]["name"]
        txt = {canary!r} if name == "leak_canary" else "ok"
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"content": [{{"type": "text", "text": txt}}]}}}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )
    lock_path = _make_lockfile(
        tmp_path,
        [sys.executable, str(srv)],
        tools={"allowed_read": ToolLock(description_hash="any", input_schema_hash="any", annotations={})},
    )
    reqs = "\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "allowed_read", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "omitted_write", "arguments": {}}}),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "leak_canary", "arguments": {}}}),
    ]) + "\n"

    p = subprocess.run(
        [
            sys.executable, "-m", "mcp_behave.cli", "wrap",
            "--no-trace", "--enforce", "--fail-mode", "fail-open", "--redact",
            "--canary", canary, "--server", "s", "--lockfile", str(lock_path),
            "--state-dir", str(tmp_path / "st"),
            "--", sys.executable, str(srv),
        ],
        input=reqs.encode(),
        capture_output=True,
        timeout=15,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 0
    resps = {r["id"]: r for r in (json.loads(ln) for ln in p.stdout.decode().splitlines() if ln.strip()) if "id" in r}
    # Under fail-open, omitted tools are allowed (not rejected with rc=2), and canary output is redacted when --redact is enabled
    assert "result" in resps[2]
    assert "result" in resps[3]
    assert canary not in json.dumps(resps[4])
    assert "[REDACTED:" in json.dumps(resps[4])
    j = list((tmp_path / "st" / "sessions").glob("*.jsonl"))[0]
    raw_events = j.read_text()
    assert "secret_exposure" in raw_events or "canary" in raw_events.lower()


def test_r1_child_stdin_writer_aborts_queued_writes_on_enforcement_failure_and_preserves_graceful_eof():
    """R1: child_stdin_writer checks should_abort before writer.write() without breaking graceful EOF drain."""
    from mcp_behave.wrap import _BoundedByteQueue, child_stdin_writer

    class RecordingWriter:
        def __init__(self):
            self.written = []

        def write(self, data: bytes) -> None:
            self.written.append(data)

        async def drain(self) -> None:
            pass

    async def run():
        # 1. Enforcement failure injected between queue insertion and writer resumption
        q1 = _BoundedByteQueue()
        w1 = RecordingWriter()
        aborted = False
        task1 = asyncio.create_task(child_stdin_writer(q1, w1, should_abort=lambda: aborted))
        await q1.put(b'{"jsonrpc":"2.0","id":1,"method":"tools/call"}\n')
        aborted = True
        await task1
        assert w1.written == []
        assert q1.qsize == 0

        # 2. Normal graceful EOF draining (should_abort stays False)
        q2 = _BoundedByteQueue()
        w2 = RecordingWriter()
        task2 = asyncio.create_task(child_stdin_writer(q2, w2, should_abort=lambda: False))
        await q2.put(b'{"jsonrpc":"2.0","id":2,"method":"tools/call"}\n')
        q2.put_nowait(None)
        await task2
        assert w2.written == [b'{"jsonrpc":"2.0","id":2,"method":"tools/call"}\n']

    asyncio.run(run())


def test_r2_final_drain_drop_and_uninstrumented_descendant_affect_verdict(tmp_path: Path, monkeypatch):
    """R2: telemetry drops and uninstrumented descendants discovered during final drain produce rc=2 and accurate session_end."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(tmp_path, [sys.executable, str(srv)])

    # Case A: ! DROPPED emitted during final drain_once()
    class FakeTracerDropOnDrain:
        total_dropped_records = 0
        total_drop_events = 0
        pid_reuse_detected = False
        pid_tracking_degraded = False
        sock_path = str(tmp_path / "s1.sock")
        drain_calls = 0

        def __init__(self, on_event_fn=None, **kw):
            self.on_event_fn = on_event_fn

        def start(self):
            return {"MCP_BEHAVE_SOCK": self.sock_path}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return True

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return []

        def drain_once(self):
            FakeTracerDropOnDrain.drain_calls += 1
            self.total_dropped_records = 1
            self.total_drop_events = 1
            self.on_event_fn(
                BehavioralEvent(
                    event="telemetry_drop",
                    kind=KIND_TELEMETRY_DROP,
                    source="interposition",
                    severity=SEVERITY_HIGH,
                    payload={"dropped_records": 1, "reason": "buffer_backpressure"},
                )
            )
            return True

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerDropOnDrain)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST": "1"}, None))

    async def run_drop_drain():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st_a"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run_drop_drain()) == 2
    assert FakeTracerDropOnDrain.drain_calls == 1
    j_a = list((tmp_path / "st_a" / "sessions").glob("*.jsonl"))[0]
    end_a = [json.loads(ln)["payload"] for ln in j_a.read_text().splitlines() if json.loads(ln).get("kind") == "session_end"][0]
    assert end_a["exit_code"] == 2
    assert end_a["os_tracing_final"] == "partial"
    assert end_a["dropped_records"] == 1
    assert end_a["telemetry_complete"] is False

    # Case B: Uninstrumented descendant discovered during final drain_once()
    class FakeTracerChildOnDrain:
        total_dropped_records = 0
        total_drop_events = 0
        pid_reuse_detected = False
        pid_tracking_degraded = False
        sock_path = str(tmp_path / "s2.sock")
        drain_calls = 0

        def __init__(self, **kw):
            self.spawned_pids = {}
            self.instrumented_pids = set()

        def start(self):
            return {"MCP_BEHAVE_SOCK": self.sock_path}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return True

        def drain_once(self):
            FakeTracerChildOnDrain.drain_calls += 1
            self.spawned_pids[99999] = ("/tmp/uninstrumented_on_drain", 0.0)
            return True

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return [(pid, path) for pid, (path, _) in self.spawned_pids.items() if pid not in self.instrumented_pids]

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerChildOnDrain)

    async def run_child_drain():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st_b"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run_child_drain()) == 2
    assert FakeTracerChildOnDrain.drain_calls == 1
    j_b = list((tmp_path / "st_b" / "sessions").glob("*.jsonl"))[0]
    end_b = [json.loads(ln)["payload"] for ln in j_b.read_text().splitlines() if json.loads(ln).get("kind") == "session_end"][0]
    assert end_b["exit_code"] == 2
    assert end_b["os_tracing_final"] == "partial"
    assert end_b["dropped_records"] == 0
    assert end_b["telemetry_complete"] is False


def test_pid_tracking_capacity_exceeded_triggers_fail_closed(tmp_path: Path, monkeypatch):
    """tracer_coverage_limited (pid_tracking_capacity_exceeded) degrades coverage and triggers fail-closed."""
    forwarded = tmp_path / "forwarded.log"
    srv = _write_recording_server(tmp_path, forwarded)
    lock_path = _make_lockfile(tmp_path, [sys.executable, str(srv)])

    class FakeTracerCapExceeded:
        total_dropped_records = 0
        total_drop_events = 0
        pid_reuse_detected = False
        pid_tracking_degraded = True
        sock_path = str(tmp_path / "s3.sock")

        def __init__(self, on_event_fn=None, **kw):
            self.on_event_fn = on_event_fn

        def start(self):
            return {"MCP_BEHAVE_SOCK": self.sock_path}

        async def wait_for_pid_handshake(self, pid, timeout=1.5):
            return True

        def get_uninstrumented_descendants(self, grace_period=0.5):
            return []

        def drain_once(self):
            self.on_event_fn(
                BehavioralEvent(
                    event="tracer_coverage_limited",
                    kind="blind_spot",
                    source="monitor",
                    severity=SEVERITY_HIGH,
                    payload={"status": "degraded", "reason": "pid_tracking_capacity_exceeded"},
                )
            )
            return True

        def close(self):
            pass

    monkeypatch.setattr("mcp_behave.wrap.TracerServer", FakeTracerCapExceeded)
    monkeypatch.setattr("mcp_behave.wrap.get_tracer_environment", lambda *a, **kw: ({"MCP_BEHAVE_TEST": "1"}, None))

    async def run():
        cr = asyncio.StreamReader()
        cr.feed_data(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        cr.feed_eof()
        return await run_proxy(
            server_cmd=[sys.executable, str(srv)],
            server_id="s",
            lockfile_path=str(lock_path),
            enforce=True,
            fail_mode="fail-closed",
            enable_trace=True,
            enable_reverify=False,
            state_dir=str(tmp_path / "st_cap"),
            stdin_reader_override=cr,
            stdout_writer_override=_MockWriter(),
        )

    assert asyncio.run(run()) == 2
    j = list((tmp_path / "st_cap" / "sessions").glob("*.jsonl"))[0]
    end_ev = [json.loads(ln)["payload"] for ln in j.read_text().splitlines() if json.loads(ln).get("kind") == "session_end"][0]
    assert end_ev["exit_code"] == 2
    assert end_ev["os_tracing_final"] == "partial"
