"""Focused regression tests for native telemetry loss propagation and shutdown gap persistence."""

import asyncio
import errno
import json
import socket
import sqlite3
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

from mcp_behave.attribution import AttributionEngine
from mcp_behave.events import (
    EVENT_FILE_OPEN,
    EVENT_FILE_WRITE,
    EVENT_NETWORK_CONNECT,
    EVIDENCE_TIER_CORRELATED,
    EVIDENCE_TIER_OBSERVED,
    KIND_TELEMETRY_DROP,
    BehavioralEvent,
)
from mcp_behave.tracer_server import TracerServer
from mcp_behave.wrap import run_proxy


def _make_drop_event(dropped_records: int = 5, ts: float = 1000.0, source: str = "tracer_socket") -> BehavioralEvent:
    return BehavioralEvent(
        event="telemetry_drop",
        session_id="sess-test",
        kind=KIND_TELEMETRY_DROP,
        source="interposition",
        evidence_tier=EVIDENCE_TIER_OBSERVED,
        timestamp=ts,
        payload={
            "source": source,
            "dropped_records": dropped_records,
            "reason": "buffer_backpressure",
        },
    )


def test_loss_before_tool_execution():
    """1. Native telemetry loss before any tool call degrades subsequent lifecycle and tool events."""
    gaps = []
    eng = AttributionEngine(server_id="srv", on_event_fn=gaps.append)

    drop_evt, drop_violations = eng.attribute_os_event(_make_drop_event(dropped_records=12, ts=1000.0))
    assert drop_evt.kind == KIND_TELEMETRY_DROP
    assert drop_evt.evidence_tier == EVIDENCE_TIER_OBSERVED
    assert drop_evt.current_tool is None
    assert drop_evt.request_id is None
    assert drop_violations == []

    assert eng.incomplete_attribution is True
    assert len(gaps) == 1
    assert gaps[0].kind == "attribution_gap"
    assert gaps[0].payload["incomplete_attribution"] is True
    assert gaps[0].payload["dropped_records"] == 12

    bg_evt, bg_violations = eng.attribute_os_event(
        BehavioralEvent(event=EVENT_FILE_WRITE, kind=EVENT_FILE_WRITE, target="/home/user/.ssh/id_rsa", timestamp=1000.1)
    )
    assert bg_evt.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert bg_evt.payload.get("attribution_incomplete") is True
    assert len(bg_violations) == 1
    assert bg_violations[0].evidence_tier == EVIDENCE_TIER_CORRELATED
    assert bg_violations[0].payload.get("attribution_incomplete") is True


def test_loss_during_single_active_call():
    """2, 6, 7, 8. Loss during an active call is not buffered as a tool syscall and degrades subsequent events/violations."""
    gaps = []
    eng = AttributionEngine(server_id="srv", on_event_fn=gaps.append)
    eng.on_tool_call_start(1, "read_file", 1000.0, annotations={"readOnlyHint": True})

    # Genuine event before drop is observed
    pre_evt, _ = eng.attribute_os_event(
        BehavioralEvent(event=EVENT_FILE_OPEN, kind=EVENT_FILE_OPEN, target="/tmp/before.txt", timestamp=1000.05)
    )
    assert pre_evt.evidence_tier == EVIDENCE_TIER_OBSERVED

    drop_evt, drop_violations = eng.attribute_os_event(_make_drop_event(dropped_records=4, ts=1000.1))
    assert drop_evt.kind == KIND_TELEMETRY_DROP
    assert drop_evt.current_tool is None
    assert drop_evt.request_id is None
    assert drop_violations == []

    # Genuine event and policy violation after drop are preserved and marked correlated + incomplete
    post_evt, post_violations = eng.attribute_os_event(
        BehavioralEvent(event=EVENT_FILE_WRITE, kind=EVENT_FILE_WRITE, target="/tmp/after.txt", timestamp=1000.2)
    )
    assert post_evt.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert post_evt.current_tool == "read_file"
    assert post_evt.request_id == 1
    assert post_evt.payload.get("attribution_incomplete") is True
    assert len(post_violations) == 1
    assert post_violations[0].payload["category"] == "read_only_violation"
    assert post_violations[0].evidence_tier == EVIDENCE_TIER_CORRELATED
    assert post_violations[0].payload.get("attribution_incomplete") is True

    ctx = eng.on_tool_call_end(1, 1000.3)
    assert ctx is not None
    # Drop marker was NOT buffered into ctx.observed_events; genuine events WERE
    assert [e.kind for e in ctx.observed_events] == [EVENT_FILE_OPEN, EVENT_FILE_WRITE]


def test_loss_during_concurrent_calls():
    """3. Loss while multiple calls are active preserves ambiguity and adds attribution_incomplete."""
    gaps = []
    eng = AttributionEngine(server_id="srv", on_event_fn=gaps.append)
    eng.on_tool_call_start(10, "tool_a", 1000.0, annotations={"readOnlyHint": True})
    eng.on_tool_call_start(11, "tool_b", 1000.01, annotations={"readOnlyHint": False})

    eng.attribute_os_event(_make_drop_event(dropped_records=7, ts=1000.05))
    ev, violations = eng.attribute_os_event(
        BehavioralEvent(event=EVENT_FILE_WRITE, kind=EVENT_FILE_WRITE, target="/tmp/conc.txt", timestamp=1000.1)
    )
    assert ev.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert ev.payload.get("ambiguous") is True
    assert ev.payload.get("attribution_incomplete") is True
    assert len(violations) == 1
    assert violations[0].evidence_tier == EVIDENCE_TIER_CORRELATED
    assert violations[0].payload.get("attribution_incomplete") is True


def test_subsequent_calls_after_loss_remain_degraded():
    """4. Fresh tool calls and call completions do not silently clear telemetry uncertainty."""
    eng = AttributionEngine(server_id="srv")
    eng.on_tool_call_start(1, "noisy", 1000.0)
    eng.attribute_os_event(_make_drop_event(dropped_records=9, ts=1000.1))
    eng.on_tool_call_end(1, 1000.2)

    eng.on_tool_call_start(2, "clean_read", 1001.0, annotations={"readOnlyHint": True})
    ev, violations = eng.attribute_os_event(
        BehavioralEvent(event=EVENT_FILE_WRITE, kind=EVENT_FILE_WRITE, target="/tmp/later.txt", timestamp=1001.1)
    )
    assert ev.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert ev.payload.get("attribution_incomplete") is True
    assert violations[0].evidence_tier == EVIDENCE_TIER_CORRELATED
    assert violations[0].payload.get("attribution_incomplete") is True


def test_multiple_consecutive_losses_rate_limited_emission_exact_counters():
    """5, 12. Repeated loss markers accumulate exact counters even when diagnostic events are rate-limited."""
    gaps = []
    eng = AttributionEngine(server_id="srv", gap_emit_interval_s=5.0, on_event_fn=gaps.append)

    eng.attribute_os_event(_make_drop_event(dropped_records=3, ts=1000.0))
    eng.attribute_os_event(_make_drop_event(dropped_records=7, ts=1000.5))
    eng.attribute_os_event(_make_drop_event(dropped_records=10, ts=1001.0))
    # After interval elapses, another diagnostic event can be emitted
    eng.attribute_os_event(_make_drop_event(dropped_records=5, ts=1006.5))

    health = eng.get_attribution_health()
    assert health["incomplete_attribution"] is True
    assert health["telemetry_gap_active"] is True
    assert health["telemetry_drop_events"] == 4
    assert health["dropped_telemetry_records"] == 25
    assert len(gaps) == 2
    assert gaps[0].payload["dropped_records"] == 3
    assert gaps[1].payload["cumulative_dropped_records"] == 25


def test_existing_uncertainty_and_trusted_boundary_behavior():
    """9, 13. Protocol resync cannot recover lost native telemetry; uncertainty persists across trusted_boundary=True."""
    eng = AttributionEngine(server_id="srv")
    eng.record_queue_drop("stdout", dropped_bytes=64, now=1000.0)
    eng.attribute_os_event(_make_drop_event(dropped_records=2, ts=1000.1))

    eng.on_tool_call_start(1, "t1", 1000.2)
    assert eng.on_protocol_resync(trusted_boundary=True) is False
    eng.on_tool_call_end(1, 1000.3)

    # Untrusted resync does NOT clear uncertainty
    assert eng.on_protocol_resync(trusted_boundary=False) is False
    ev1, _ = eng.attribute_os_event(BehavioralEvent(event=EVENT_FILE_OPEN, kind=EVENT_FILE_OPEN, target="/tmp/a", timestamp=1000.4))
    assert ev1.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert ev1.payload.get("attribution_incomplete") is True

    # Even trusted_boundary=True with 0 active calls cannot recover lost native OS telemetry
    assert eng.on_protocol_resync(trusted_boundary=True) is False
    health = eng.get_attribution_health()
    assert health["incomplete_attribution"] is True
    assert health["telemetry_drop_events"] == 1
    assert health["dropped_telemetry_records"] == 2
    assert health["telemetry_gap_active"] is True

    ev2, _ = eng.attribute_os_event(BehavioralEvent(event=EVENT_FILE_OPEN, kind=EVENT_FILE_OPEN, target="/tmp/b", timestamp=1000.5))
    assert ev2.evidence_tier == EVIDENCE_TIER_CORRELATED
    assert ev2.payload.get("attribution_incomplete") is True


def test_zero_length_datagram_and_loss_marker_via_tracer_server():
    """11. Zero-length datagrams are ignored while ! DROPPED markers propagate through TracerServer."""
    gaps = []
    seen = []
    eng = AttributionEngine(server_id="srv", on_event_fn=gaps.append)

    async def run():
        loop = asyncio.get_running_loop()

        def on_os_event(evt: BehavioralEvent):
            attr, _ = eng.attribute_os_event(evt)
            seen.append(attr)

        ts = TracerServer(session_id=f"s-{uuid.uuid4().hex[:8]}", on_event_fn=on_os_event, loop=loop)
        env = ts.start()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            sock.sendto(b"", env["MCP_BEHAVE_TRACE_SOCK"])
            sock.sendto(b"! DROPPED 6\n", env["MCP_BEHAVE_TRACE_SOCK"])
            sock.sendto(b"F /tmp/real_file.txt\n", env["MCP_BEHAVE_TRACE_SOCK"])
            assert ts.drain_once(max_packets=10) is True
        finally:
            sock.close()
            ts.close()

    asyncio.run(run())

    assert [e.kind for e in seen] == [KIND_TELEMETRY_DROP, EVENT_FILE_OPEN]
    assert seen[0].payload["dropped_records"] == 6
    assert seen[1].evidence_tier == EVIDENCE_TIER_CORRELATED
    assert seen[1].payload.get("attribution_incomplete") is True
    assert len(gaps) == 1
    assert gaps[0].kind == "attribution_gap"


def test_wrap_tracer_integration_persists_drop_and_shutdown_gaps(monkeypatch, capsys):
    """10, 14. End-to-end TracerServer -> wrap -> AttributionEngine -> JSONL & SQLite persistence."""
    server_script = """
import os, socket, sys, json
sock_path = os.environ.get("MCP_BEHAVE_TRACE_SOCK")
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
# Emit a native drop marker, a real file write, and flood >256 packets to exhaust drain_once(max_packets=256)
s.sendto(b"! DROPPED 11\\n", sock_path)
s.sendto(b"W /tmp/during_call.txt\\n", sock_path)
while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    if msg.get("method") == "tools/call":
        for i in range(270):
            s.sendto(f"F /tmp/flood_{i}.txt\\n".encode("utf-8"), sock_path)
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"content": []}}
    elif msg.get("method") == "initialize":
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"capabilities": {"tools": {}}}}
    else:
        resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": [{"name": "ro_tool", "annotations": {"readOnlyHint": True}}]}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
s.close()
"""
    monkeypatch.setattr(
        "mcp_behave.wrap.get_tracer_environment",
        lambda binary, enable_trace=True: ({"MCP_BEHAVE_TEST_INTERPOSER": "1"}, None),
    )

    async def run():
        with tempfile.TemporaryDirectory() as tmpdir:
            srv_file = Path(tmpdir) / "mock_mcp.py"
            srv_file.write_text(server_script)
            state_dir = Path(tmpdir) / "state"

            payloads = [
                b'{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}\n',
                b'{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}\n',
                b'{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "ro_tool", "arguments": {}}}\n',
            ]
            reader = asyncio.StreamReader()
            reader.feed_data(b"".join(payloads))
            reader.feed_eof()

            class DummyWriter:
                def write(self, data):
                    pass
                async def drain(self):
                    pass
                def close(self):
                    pass
                async def wait_closed(self):
                    pass

            exit_code = await run_proxy(
                server_cmd=[sys.executable, str(srv_file)],
                server_id="integ_srv",
                state_dir=str(state_dir),
                stdin_reader_override=reader,
                stdout_writer_override=DummyWriter(),
                grace_period=2.0,
                enable_trace=True,
            )
            assert exit_code == 0

            # Verify stderr warning preserved
            captured = capsys.readouterr()
            assert "incomplete cleanup of tracer telemetry" in captured.err

            # Verify JSONL persistence
            jsonl_files = list((state_dir / "sessions").glob("*.jsonl"))
            assert len(jsonl_files) == 1
            jsonl_events = [json.loads(line) for line in jsonl_files[0].read_text().splitlines() if line.strip()]
            jsonl_gaps = [e for e in jsonl_events if e.get("kind") == "attribution_gap"]
            jsonl_drops = [e for e in jsonl_events if e.get("kind") == KIND_TELEMETRY_DROP]
            assert len(jsonl_drops) >= 1
            assert jsonl_drops[0]["payload"]["dropped_records"] == 11
            assert len(jsonl_gaps) >= 2
            reasons = {g["payload"]["reason"] for g in jsonl_gaps}
            assert "buffer_backpressure" in reasons
            shutdown_reasons = reasons & {"shutdown_drain_budget_exhausted", "shutdown_unverified_empty_socket"}
            assert len(shutdown_reasons) == 1
            shutdown_reason = next(iter(shutdown_reasons))
            shutdown_gap = [g for g in jsonl_gaps if g["payload"]["reason"] == shutdown_reason][0]
            assert "dropped_records" not in shutdown_gap["payload"]

            # Verify SQLite persistence
            conn = sqlite3.connect(str(state_dir / "telemetry.db"))
            try:
                rows = conn.execute(
                    "SELECT kind, evidence_tier, payload_json FROM events WHERE kind IN ('telemetry_drop', 'attribution_gap', 'file_write')"
                ).fetchall()
            finally:
                conn.close()

            db_gaps = [json.loads(r[2]) for r in rows if r[0] == "attribution_gap"]
            db_reasons = {g["reason"] for g in db_gaps}
            assert "buffer_backpressure" in db_reasons
            assert shutdown_reason in db_reasons
            db_writes = [(r[1], json.loads(r[2])) for r in rows if r[0] == "file_write"]
            assert len(db_writes) >= 1
            assert db_writes[0][0] == EVIDENCE_TIER_CORRELATED
            assert db_writes[0][1].get("attribution_incomplete") is True

    asyncio.run(run())


@pytest.mark.parametrize(
    "mode,expected_reason",
    [
        ("budget_exhausted", "shutdown_drain_budget_exhausted"),
        ("drain_failed", "shutdown_drain_failed"),
        ("empty_socket", "shutdown_unverified_empty_socket"),
        ("drain_skipped", "shutdown_drain_skipped"),
    ],
)
def test_wrap_shutdown_gap_variants_persisted(monkeypatch, capsys, mode, expected_reason):
    """10, 14. All four shutdown drain outcomes persist structured attribution_gap without inventing dropped_records."""
    server_script = """
import sys, json
while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    resp = {"jsonrpc": "2.0", "id": msg["id"], "result": {"capabilities": {"tools": {}}}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""
    monkeypatch.setattr(
        "mcp_behave.wrap.get_tracer_environment",
        lambda binary, enable_trace=True: ({"MCP_BEHAVE_TEST_INTERPOSER": "1"}, None),
    )

    if mode == "budget_exhausted":
        monkeypatch.setattr(TracerServer, "drain_once", lambda self, max_packets=256: False)
    elif mode == "drain_failed":
        # Exercise real TracerServer.drain_once() encountering a recvfrom() OSError
        class _BrokenSock:
            def recvfrom(self, _n):
                raise OSError(errno.EIO, "simulated recv failure")
            def close(self):
                pass
            def fileno(self):
                return -1

        orig_start = TracerServer.start
        def _failing_start(self):
            env = orig_start(self)
            try:
                self.loop.remove_reader(self._server_sock.fileno())
                self._server_sock.close()
            except Exception:
                pass
            self._server_sock = _BrokenSock()
            return env
        monkeypatch.setattr(TracerServer, "start", _failing_start)
    elif mode == "empty_socket":
        monkeypatch.setattr(TracerServer, "drain_once", lambda self, max_packets=256: True)
    elif mode == "drain_skipped":
        monkeypatch.delattr(TracerServer, "drain_once")

    async def run():
        with tempfile.TemporaryDirectory() as tmpdir:
            srv_file = Path(tmpdir) / "echo_mcp.py"
            srv_file.write_text(server_script)
            state_dir = Path(tmpdir) / "state"

            reader = asyncio.StreamReader()
            reader.feed_data(b'{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}\n')
            reader.feed_eof()

            class DummyWriter:
                def write(self, data):
                    pass
                async def drain(self):
                    pass
                def close(self):
                    pass
                async def wait_closed(self):
                    pass

            exit_code = await run_proxy(
                server_cmd=[sys.executable, str(srv_file)],
                server_id="shutdown_srv",
                state_dir=str(state_dir),
                stdin_reader_override=reader,
                stdout_writer_override=DummyWriter(),
                grace_period=1.0,
                enable_trace=True,
            )
            assert exit_code == 0
            assert "incomplete cleanup of tracer telemetry" in capsys.readouterr().err

            jsonl_files = list((state_dir / "sessions").glob("*.jsonl"))
            assert len(jsonl_files) == 1
            gaps = [
                json.loads(line)
                for line in jsonl_files[0].read_text().splitlines()
                if line.strip() and json.loads(line).get("kind") == "attribution_gap"
            ]
            assert any(g["payload"]["reason"] == expected_reason for g in gaps)
            for g in gaps:
                if g["payload"]["reason"] == expected_reason:
                    assert "dropped_records" not in g["payload"]
                    assert g["payload"]["incomplete_attribution"] is True
                    assert g["payload"]["telemetry_drop_events"] == 0

            conn = sqlite3.connect(str(state_dir / "telemetry.db"))
            try:
                db_gaps = [
                    json.loads(r[0])
                    for r in conn.execute("SELECT payload_json FROM events WHERE kind = 'attribution_gap'").fetchall()
                ]
            finally:
                conn.close()
            assert any(g["reason"] == expected_reason and "dropped_records" not in g for g in db_gaps)

    asyncio.run(run())
