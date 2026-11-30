"""Bounded read-only views of the existing v0.5.8 SQLite telemetry.

This module never creates a TelemetryStore, reads raw JSONL, or changes policy.
SQLite v0.5.8 does not persist the top-level event severity; do not infer it.
All counts describe retained rows, not complete runtime history.
"""
from __future__ import annotations

import json
import math
import sqlite3
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from .telemetry import get_default_state_dir
from .scanner import SECRET_RULES

EventKind = Literal[
    "file_open", "file_write", "file_unlink", "file_rename", "network_connect",
    "unix_socket_connect", "process_exec", "process_fork", "process_exit",
    "protocol_request", "protocol_response", "protocol_notification",
    "protocol_anomaly", "stdout_pollution", "os_tracing", "telemetry_drop",
    "session_start", "session_end", "blind_spot", "attribution_gap",
    "manifest_baseline", "manifest_drift", "cross_session_drift", "secret_leak",
    "secret_exposure", "canary_exfiltration", "indirect_injection", "argument_heuristic",
    "lockfile_drift", "package_drift", "package_tamper", "enforcement_action",
    "sandbox_status", "policy_violation",
]
from typing import get_args

KINDS = get_args(EventKind)
ALERT_KINDS = frozenset({
    "protocol_anomaly", "stdout_pollution", "manifest_drift", "cross_session_drift",
    "secret_leak", "secret_exposure", "canary_exfiltration", "indirect_injection",
    "argument_heuristic", "lockfile_drift", "package_drift", "package_tamper",
    "policy_violation", "enforcement_action",
})
GAP_KINDS = frozenset({"blind_spot", "telemetry_drop", "attribution_gap"})
TIERS = {"observed", "correlated", "structural", "heuristic", "informational"}
TRACING = {"active", "partial", "disabled"}
MAX_PAYLOAD_BYTES = 65536
MAX_LIMIT = 100
MAX_HOURS = 744

NOTE = (
    "Retained SQLite rows only; recording may be delayed, dropped or pruned. "
    "No recorded alert is not proof of safety. SQLite does not retain top-level severity. "
    "Counts are event records, not unique incidents or successful tool calls. "
    "jsonrpc_error describes the JSON-RPC envelope only; tool_outcome is unknown for tools/call responses."
)


class QueryUnavailable(Exception):
    """Database absent, inaccessible, corrupt, busy or query budget exhausted."""


def safe_text(value: object, limit: int = 256) -> str | None:
    """Best-effort display filter, NOT a general secret or prompt-injection detector."""
    if not isinstance(value, str):
        return None
    # Drop the whole field on a known match; do not expose prefixes of secrets.
    if len(value) > 4096 or any(p.search(value) for _, p, _, _ in SECRET_RULES):
        return "[REDACTED]"
    return "".join(c for c in value if unicodedata.category(c)[0] != "C")[:limit]


def _validate_id(value: str | None) -> None:
    if value is not None and (not isinstance(value, str) or not 1 <= len(value) <= 256
                              or any(unicodedata.category(c)[0] == "C" for c in value)):
        raise ValueError("Invalid server or session identifier")


def _integer(value: object, lo: int, hi: int) -> int:
    if type(value) is not int or not lo <= value <= hi:
        raise ValueError("Integer argument outside permitted bounds")
    return value


def _payload(raw: object) -> dict:
    if not isinstance(raw, str):
        return {}
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else {}
    except (ValueError, RecursionError):
        return {}


def _enum(value: object, choices) -> str | None:
    return value if isinstance(value, str) and value in choices else None


def _number(value: object) -> float | int | None:
    if type(value) in (int, float) and abs(value) <= 10**15 and math.isfinite(value):
        return value
    return None


def _boolean(value: object) -> bool | None:
    return value if type(value) is bool else None


def _public_event(row: sqlite3.Row, details: bool) -> dict:
    p = _payload(row["payload_json"])
    kind = _enum(row["kind"], KINDS) or "other"
    result = {
        "id": row["id"], "timestamp": row["ts"],
        "server_id": safe_text(row["server_id"]), "session_id": safe_text(row["session_id"]),
        "kind": kind, "evidence_tier": _enum(row["evidence_tier"], TIERS),
    }
    # Fixed, typed allowlist. No previews, hashes/prefixes, arbitrary messages,
    # arguments, results, commands, environment values or manifest bodies.
    if kind == "os_tracing":
        result["tracing_status"] = _enum(p.get("status"), TRACING)
    if kind == "session_end":
        result.update(exit_code=_number(p.get("exit_code")),
                      tracing_status=_enum(p.get("os_tracing_final"), TRACING),
                      telemetry_complete=_boolean(p.get("telemetry_complete")),
                      dropped_records=_number(p.get("dropped_records")))
    if kind in {"protocol_request", "protocol_response"}:
        result["method"] = _enum(p.get("method"), {
            "initialize", "tools/list", "tools/call", "resources/list", "resources/read",
            "prompts/list", "prompts/get", "ping", "resources/templates/list",
        })
        if kind == "protocol_response":
            # v0.5.8 records only the JSON-RPC envelope error, not MCP result.isError.
            # Do not infer a successful operation from a valid response envelope.
            result["jsonrpc_error"] = _boolean(p.get("is_error"))
            result["duration_ms"] = _number(p.get("duration_ms"))
            if result["method"] == "tools/call":
                result["tool_outcome"] = "unknown"
    if kind in GAP_KINDS:
        result["attribution_incomplete"] = True
    elif p.get("attribution_incomplete") is True:
        result["attribution_incomplete"] = True
    if details:
        # Operator opt-in: these fields may contain private data or untrusted text.
        result["request_id"] = safe_text(row["request_id"])
        result["current_tool"] = safe_text(p.get("current_tool") or p.get("tool_name") or p.get("tool"))
        if kind in {"file_open", "file_write", "file_unlink", "file_rename", "process_exec",
                    "network_connect", "unix_socket_connect", "policy_violation"}:
            result["target"] = safe_text(p.get("target"))
            result["destination_ip"] = safe_text(p.get("destination_ip"))
            result["destination_port"] = _number(p.get("destination_port"))
    return result


class TelemetryQuery:
    def __init__(self, state_dir: Path | str | None = None, *, include_details: bool = False):
        self.db_path = (Path(state_dir) if state_dir is not None else get_default_state_dir()) / "telemetry.db"
        self.include_details = include_details

    @contextmanager
    def _read(self):
        conn = None
        try:
            # mode=ro is essential: sqlite3.connect(path) would create a missing DB.
            conn = sqlite3.connect(self.db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.25)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA trusted_schema=OFF")
            deadline = time.monotonic() + 2.0
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            conn.execute("BEGIN")  # consistent snapshot across the statements of this call
            yield conn
        except (sqlite3.Error, OSError, RuntimeError) as exc:
            raise QueryUnavailable("Telemetry unavailable or query budget exceeded") from exc
        finally:
            if conn is not None:
                conn.close()

    @staticmethod
    def _window(hours: int, server_id: str | None = None, *, end_ts: float | None = None):
        _integer(hours, 1, MAX_HOURS)
        _validate_id(server_id)
        end = time.time() if end_ts is None else end_ts
        if type(end) not in (int, float) or not math.isfinite(end) or not 0 <= end <= time.time() + 60:
            raise ValueError("Invalid end timestamp")
        start = end - hours * 3600
        where, params = "ts >= ? AND ts <= ?", [start, end]
        if server_id is not None:
            where += " AND server_id = ?"
            params.append(server_id)
        return where, params, start, end

    @staticmethod
    def _counts(conn, where, params):
        # Bound the number of result groups even if a database contains unexpected kinds.
        rows = conn.execute(f"SELECT kind, COUNT(*) AS n FROM events WHERE {where} GROUP BY kind", params)
        counts = {}
        for row in rows:
            kind = _enum(row["kind"], KINDS) or "other"
            counts[kind] = counts.get(kind, 0) + row["n"]
        return counts

    @staticmethod
    def _summary(counts):
        return dict(event_counts=counts, total_events=sum(counts.values()),
                    recorded_alert_events=sum(counts.get(k, 0) for k in ALERT_KINDS),
                    recorded_gap_events=sum(counts.get(k, 0) for k in GAP_KINDS),
                    coverage="unverified", note=NOTE)

    def list_monitored_servers(self, hours: int = 24, limit: int = 20) -> dict:
        _integer(limit, 1, MAX_LIMIT)
        where, params, start, end = self._window(hours)
        with self._read() as conn:
            rows = conn.execute(f"""SELECT server_id, COUNT(*) AS event_count,
                COUNT(DISTINCT session_id) AS session_count, MAX(ts) AS last_seen
                FROM events WHERE {where} GROUP BY server_id
                ORDER BY last_seen DESC, server_id LIMIT ?""", [*params, limit + 1]).fetchall()
        servers = [dict(server_id=safe_text(r["server_id"]), event_count=r["event_count"],
                        session_count=r["session_count"], last_seen=r["last_seen"]) for r in rows[:limit]]
        return dict(servers=servers, truncated=len(rows) > limit, start_ts=start, end_ts=end,
                    note=NOTE + " Server inventory is based on recorded activity, not live process status.")

    def get_security_overview(self, hours: int = 24, server_id: str | None = None) -> dict:
        where, params, start, end = self._window(hours, server_id)
        with self._read() as conn:
            counts = self._counts(conn, where, params)
            row = conn.execute(f"SELECT COUNT(DISTINCT server_id), COUNT(DISTINCT session_id) FROM events WHERE {where}", params).fetchone()
        return dict(**self._summary(counts), server_count=row[0], session_count=row[1], start_ts=start, end_ts=end)

    def get_session_summary(self, server_id: str, session_id: str) -> dict:
        _validate_id(server_id)
        _validate_id(session_id)
        if server_id is None or session_id is None:
            raise ValueError("Server and session identifiers required")
        where, params = "server_id = ? AND session_id = ?", [server_id, session_id]
        with self._read() as conn:
            counts = self._counts(conn, where, params)
            times = conn.execute(f"SELECT MIN(ts), MAX(ts) FROM events WHERE {where}", params).fetchone()
            rows = conn.execute(f"""SELECT id, ts, server_id, session_id, kind, evidence_tier, request_id,
                    CASE WHEN length(CAST(payload_json AS BLOB)) <= ? THEN payload_json END AS payload_json
                    FROM events WHERE {where} AND kind IN ('os_tracing','session_end')
                    ORDER BY id DESC LIMIT 1""", [MAX_PAYLOAD_BYTES, *params]).fetchone()
        latest = _public_event(rows, False) if rows is not None else None
        return dict(**self._summary(counts), found=bool(counts), server_id=safe_text(server_id),
                    session_id=safe_text(session_id), first_recorded_ts=times[0], last_recorded_ts=times[1],
                    session_end_recorded=bool(counts.get("session_end")), latest_lifecycle_event=latest)

    def query_runtime_events(self, server_id: str | None = None, session_id: str | None = None,
                             kind: EventKind | None = None, hours: int = 24, limit: int = 20,
                             before_id: int | None = None, end_ts: float | None = None) -> dict:
        _validate_id(session_id)
        _integer(limit, 1, MAX_LIMIT)
        if kind is not None and kind not in KINDS:
            raise ValueError("Unsupported event kind")
        if before_id is not None:
            _integer(before_id, 1, 2**63 - 1)
            if end_ts is None:
                raise ValueError("Reuse end_ts from the previous page when paginating")
        where, params, start, end = self._window(hours, server_id, end_ts=end_ts)
        for col, value in (("session_id", session_id), ("kind", kind)):
            if value is not None:
                where += f" AND {col} = ?"
                params.append(value)
        if before_id is not None:
            where += " AND id < ?"
            params.append(before_id)
        with self._read() as conn:
            rows = conn.execute(f"""SELECT id, ts, server_id, session_id, kind, evidence_tier, request_id,
                CASE WHEN length(CAST(payload_json AS BLOB)) <= ? THEN payload_json END AS payload_json
                FROM events WHERE {where} ORDER BY id DESC LIMIT ?""",
                [MAX_PAYLOAD_BYTES, *params, limit + 1]).fetchall()
        return dict(events=[_public_event(r, self.include_details) for r in rows[:limit]],
                    next_before_id=rows[limit-1]["id"] if len(rows) > limit else None,
                    start_ts=start, end_ts=end, note=NOTE + " Pagination is not a cross-call database snapshot.")
