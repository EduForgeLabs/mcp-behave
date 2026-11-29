"""Regression tests using the actual v0.5.8 writer, not a duplicate schema."""
import json
import sqlite3
import time
from pathlib import Path

import pytest

from mcp_behave.events import BehavioralEvent
from mcp_behave.telemetry import TelemetryStore
from mcp_behave.telemetry_query import TelemetryQuery, QueryUnavailable


@pytest.fixture
def state(tmp_path):
    store = TelemetryStore("s1", "excel", state_dir=tmp_path)
    events = [
        ("session_start", {"server_cmd": ["secret-argument"]}, None),
        ("os_tracing", {"status": "active"}, None),
        ("protocol_request", {"method": "tools/call", "tool_name": "write_range", "params": {"password": "arbitrary-private-value"}}, "1"),
        ("file_write", {"target": "/tmp/budget.xlsx", "current_tool": "write_range"}, "1"),
        ("protocol_response", {"method": "tools/call", "is_error": False, "duration_ms": 12.5, "tool_name": "write_range", "content": "arbitrary-private-value"}, "1"),
        ("policy_violation", {"message": "arbitrary-private-value", "target": "/tmp/budget.xlsx"}, "1"),
        ("attribution_gap", {"reason": "shutdown_unverified_empty_socket"}, None),
        ("session_end", {"telemetry_complete": False, "dropped_records": 0, "os_tracing_final": "active", "exit_code": 0}, None),
    ]
    for kind, payload, request in events:
        assert store.record(BehavioralEvent(event=kind, kind=kind, evidence_tier="observed", request_id=request, payload=payload))
    store.close()
    other = TelemetryStore("s2", "filesystem", state_dir=tmp_path)
    assert other.record(BehavioralEvent(event="file_open", kind="file_open", payload={"target": "/tmp/other"}))
    other.close()
    return tmp_path


def test_missing_db_never_created(tmp_path):
    q = TelemetryQuery(tmp_path / "missing")
    with pytest.raises(QueryUnavailable):
        q.get_security_overview()
    assert not (tmp_path / "missing").exists()


def test_inventory_and_counts(state):
    q = TelemetryQuery(state)
    assert {s["server_id"] for s in q.list_monitored_servers()["servers"]} == {"excel", "filesystem"}
    assert q.list_monitored_servers(limit=1)["truncated"]
    overview = q.get_security_overview(server_id="excel")
    assert overview["total_events"] == 8
    assert overview["recorded_alert_events"] == 1
    assert overview["recorded_gap_events"] == 1
    assert overview["coverage"] == "unverified"
    assert q.get_security_overview()["total_events"] == 9


def test_session_end_never_proves_completeness(state):
    q = TelemetryQuery(state)
    result = q.get_session_summary("excel", "s1")
    assert result["found"] and result["session_end_recorded"]
    assert result["coverage"] == "unverified"
    assert result["latest_lifecycle_event"]["tracing_status"] == "active"
    assert result["latest_lifecycle_event"]["telemetry_complete"] is False
    assert result["latest_lifecycle_event"]["dropped_records"] == 0
    assert not q.get_session_summary("filesystem", "s1")["found"]


def test_pagination_and_filters(state):
    q = TelemetryQuery(state)
    first = q.query_runtime_events(server_id="excel", limit=3)
    assert first["next_before_id"]
    ids = [e["id"] for e in first["events"]]
    next_id = first["next_before_id"]
    while next_id:
        page = q.query_runtime_events(server_id="excel", limit=3, before_id=next_id, end_ts=first["end_ts"])
        ids.extend(e["id"] for e in page["events"])
        next_id = page["next_before_id"]
    assert len(ids) == len(set(ids)) == 8
    assert ids == sorted(ids, reverse=True)
    assert len(q.query_runtime_events(kind="file_write")["events"]) == 1
    assert not q.query_runtime_events(server_id="excel' OR 1=1 --")["events"]
    with pytest.raises(ValueError):
        q.query_runtime_events(before_id=2)
    for bad in (0, 101, True):
        with pytest.raises(ValueError):
            q.query_runtime_events(limit=bad)


def test_payloads_are_omitted_even_with_details(state):
    for details in (False, True):
        q = TelemetryQuery(state, include_details=details)
        page = q.query_runtime_events(server_id="excel")
        serialized = json.dumps(page)
        assert "arbitrary-private-value" not in serialized
        assert "secret-argument" not in serialized
        assert "payload_json" not in serialized
        event = next(e for e in page["events"] if e["kind"] == "file_write")
        if details:
            assert event["target"] == "/tmp/budget.xlsx"
            assert event["current_tool"] == "write_range"
        else:
            assert "target" not in event and "current_tool" not in event


def test_large_invalid_and_secret_payloads(state):
    with sqlite3.connect(state / "telemetry.db") as c:
        for payload in ("not json", json.dumps({"target": "x" * 70000}), json.dumps({"target": "ghp_" + "A" * 36})):
            c.execute("INSERT INTO events(ts, session_id, server_id, kind, payload_json) VALUES(?,?,?,?,?)", (time.time(), "s3", "test", "file_write", payload))
    q = TelemetryQuery(state, include_details=True)
    page = q.query_runtime_events(server_id="test")
    assert len(page["events"]) == 3
    assert page["events"][0]["target"] == "[REDACTED]"
    assert page["events"][1]["target"] is None
    assert page["events"][2]["target"] is None


def test_read_only_connection_and_retained_row_counts(state):
    q = TelemetryQuery(state)
    with q._read() as c:
        with pytest.raises(sqlite3.OperationalError):
            c.execute("DELETE FROM events")
    assert q.get_security_overview()["total_events"] == 9


def test_invalid_db_is_unavailable(tmp_path):
    (tmp_path / "telemetry.db").write_text("not sqlite")
    with pytest.raises(QueryUnavailable):
        TelemetryQuery(tmp_path).get_security_overview()


@pytest.mark.parametrize("log_content", [False, True])
def test_actual_protocol_monitor_distinguishes_envelope_from_tool_outcome(tmp_path, log_content):
    """Use the real recorder, including both valid envelopes and JSON-RPC errors."""
    import asyncio
    from mcp_behave.bus import EventBus
    from mcp_behave.protocol import ProtocolMonitor

    store = TelemetryStore("wire", "fixture", state_dir=tmp_path)
    monitor = ProtocolMonitor("wire", "fixture", EventBus(), store,
                              log_content=log_content, enable_reverify=False,
                              enable_content_scan=False)

    async def run():
        responses = [
            {"result": {"isError": True, "content": [{"type": "text", "text": "synthetic tool failure"}]}},
            {"result": {"content": [{"type": "text", "text": "synthetic result"}]}},
            {"error": {"code": -32603, "message": "synthetic protocol error"}},
        ]
        for request_id, response in enumerate(responses, 1):
            request = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                       "params": {"name": "fixture_read", "arguments": {}}}
            await monitor.process_line(json.dumps(request).encode() + b"\n", "client_to_server", sync=True)
            await monitor.process_line(json.dumps({"jsonrpc": "2.0", "id": request_id, **response}).encode() + b"\n", "server_to_client", sync=True)

    try:
        asyncio.run(run())
    finally:
        monitor.close()
        store.close()
    q = TelemetryQuery(tmp_path, include_details=True)
    rows = q.query_runtime_events(kind="protocol_response")["events"]
    assert len(rows) == 3
    by_id = {r["request_id"]: r for r in rows}
    assert by_id["1"]["jsonrpc_error"] is False
    assert by_id["2"]["jsonrpc_error"] is False
    assert by_id["3"]["jsonrpc_error"] is True
    assert all(r["tool_outcome"] == "unknown" and "is_error" not in r for r in rows)
    assert "synthetic tool failure" not in json.dumps(rows)
    assert all("tool_outcome" not in r and "jsonrpc_error" not in r for r in q.query_runtime_events(kind="protocol_request")["events"])


def test_invalid_or_missing_error_flag_remains_unknown(tmp_path):
    store = TelemetryStore("s", "fixture", state_dir=tmp_path)
    try:
        for payload in ({"method": "tools/call"}, {"method": "tools/call", "is_error": 0},
                        {"method": "initialize", "is_error": False}):
            assert store.record(BehavioralEvent(event="protocol_response", kind="protocol_response", payload=payload))
    finally:
        store.close()
    rows = TelemetryQuery(tmp_path).query_runtime_events(kind="protocol_response")["events"]
    assert rows[0]["jsonrpc_error"] is False and "tool_outcome" not in rows[0]
    assert all(r["jsonrpc_error"] is None and r["tool_outcome"] == "unknown" for r in rows[1:])
