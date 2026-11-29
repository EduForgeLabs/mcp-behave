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
