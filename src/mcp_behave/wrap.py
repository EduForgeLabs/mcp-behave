"""mcp-behave wrap: inline transparent stdio monitor for Model Context Protocol servers.

Sits between MCP client (Claude Desktop, Cursor) and target server, proxying JSON-RPC
traffic byte-for-byte, enforcing behavioral policies, and recording telemetry without
blocking or corrupting stdio transport.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import deque
import math
import os
import signal
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, List, Optional

from .bus import EventBus
from .attribution import AttributionEngine
from .canary import CanaryManager
from .enforce import PolicyEnforcer
from .events import (
    BehavioralEvent,
    KIND_ENFORCEMENT_ACTION,
    KIND_OS_TRACING,
    KIND_SANDBOX_STATUS,
    KIND_SESSION_END,
    KIND_SESSION_START,
    KIND_TELEMETRY_DROP,
    SEVERITY_HIGH,
)
from .identity import resolve_package_identity
from .launcher import (
    derive_server_id,
    get_tracer_environment,
    prepare_sandbox_command,
    resolve_darwin_npx_invocation,
    resolve_server_executable,
    resolve_shebang_invocation,
    spawn_child_server,
    terminate_process_group,
    wait_for_root_exit,
)
from .lockfile import Lockfile, ServerLock, find_lockfile_with_source, load_lockfile
from .protocol import ProtocolMonitor, StreamingFramer
from .telemetry import (
    DEFAULT_MAX_JSONL_BACKUPS,
    DEFAULT_MAX_JSONL_BYTES,
    DEFAULT_MAX_SQLITE_EVENTS,
    DEFAULT_RETENTION_INTERVAL_S,
    DEFAULT_WAL_CHECKPOINT_BYTES,
    TelemetryStore,
)
from .tracer_server import TracerServer


def send_macos_notification(title: str, message: str) -> None:
    """Send an urgent desktop alert via osascript on macOS (off by default)."""
    if sys.platform != "darwin":
        return
    try:
        clean_title = title.replace('"', '\\"')
        clean_msg = message.replace('"', '\\"')
        script = f'display notification "{clean_msg}" with title "{clean_title}"'
        # Run asynchronously in background, never blocking proxy
        import subprocess
        subprocess.Popen(["osascript", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass


class _ClientLine(bytes):
    """Distinguish client lines from internally generated probe requests."""


async def child_stdin_writer(
    queue: asyncio.Queue[Optional[bytes]],
    writer: asyncio.StreamWriter,
    should_abort: Optional[Callable[[], bool]] = None,
    observe_request=None,
) -> None:
    """Single serialized writer for child stdin.

    All client messages and proxy probes flow through this queue,
    ensuring whole complete lines are written atomically with zero splicing or tearing.
    Bytes already written to child stdin before enforcement failure is detected cannot be recalled.
    """
    while True:
        line_bytes = await queue.get()
        try:
            if line_bytes is None:
                return
            if should_abort is not None and should_abort():
                return
            if observe_request is not None and isinstance(line_bytes, _ClientLine):
                await observe_request(line_bytes)
                if should_abort is not None and should_abort():
                    return
            writer.write(line_bytes)
            await writer.drain()
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            queue.task_done()


async def client_to_server_pump(
    reader: asyncio.StreamReader,
    stdin_queue: asyncio.Queue[Optional[bytes]],
    monitor: ProtocolMonitor,
    stop_event: asyncio.Event,
    enforcer: Optional[PolicyEnforcer] = None,
    client_writer: Optional[asyncio.StreamWriter] = None,
    ordered: bool = False,
) -> None:
    """Stream NDJSON lines from client stdin into child server stdin queue."""
    framer = StreamingFramer(reader)
    try:
        async for line_bytes, is_eof in framer:
            if stop_event.is_set():
                break

            # Active policy enforcement on client requests (Milestone 5)
            if enforcer and enforcer.enforce and client_writer:
                err_bytes, enf_event = enforcer.evaluate_client_request(line_bytes)
                if err_bytes:
                    # Tool invocation is blocked by lockfile policy; synthesize error to client
                    try:
                        client_writer.write(err_bytes)
                        await client_writer.drain()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    if enf_event:
                        monitor.bus.publish_sync(enf_event)
                        monitor.telemetry.record(enf_event)
                        monitor._emit_alert(enf_event)
                    # Do NOT forward blocked tool invocation to child server stdin queue
                    continue

            # Disambiguate client request ID if it collides with an issued/tombstoned probe ID
            line_bytes = monitor.translate_colliding_client_request(line_bytes)

            if stop_event.is_set():
                break

            if ordered:
                # Observation happens in the serialized writer immediately before dispatch.
                await stdin_queue.put(_ClientLine(line_bytes))
            else:
                await stdin_queue.put(line_bytes)
                monitor.enqueue_line(line_bytes, "client_to_server")
    except Exception:
        stop_event.set()
        raise


async def server_to_client_pump(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    monitor: ProtocolMonitor,
    stop_event: asyncio.Event,
    enforcer: Optional[PolicyEnforcer] = None,
    observe_response=None,
) -> None:
    """Stream NDJSON lines from child server stdout to client stdout."""
    framer = StreamingFramer(reader)
    try:
        async for line_bytes, is_eof in framer:
            if stop_event.is_set() and not line_bytes:
                break

            # Check if this line is a response to an active proxy synthetic probe
            if monitor.is_synthetic_probe_response(line_bytes):
                # Never forward synthetic probe responses to client stdout
                if observe_response is not None:
                    await observe_response(line_bytes)
                else:
                    monitor.enqueue_line(line_bytes, "server_to_client")
                continue

            eff_line_bytes = line_bytes
            if enforcer:
                eff_line_bytes, enf_events = enforcer.filter_server_response(line_bytes)
                for enf_evt in enf_events:
                    monitor.bus.publish_sync(enf_evt)
                    monitor.telemetry.record(enf_evt)
                    monitor._emit_alert(enf_evt)

            if observe_response is not None:
                await observe_response(eff_line_bytes)

            out_line_bytes = monitor.restore_translated_server_response(eff_line_bytes)

            # 1. Hot path: Forward immediately to client stdout
            try:
                writer.write(out_line_bytes)
                await writer.drain()
            except (BrokenPipeError, ConnectionResetError, OSError):
                break

            # 2. Off hot path: Parse, correlate, and record telemetry
            if observe_response is None:
                monitor.enqueue_line(eff_line_bytes, "server_to_client")
    finally:
        stop_event.set()


STDIN_FLUSH_TIMEOUT = 1.0
TASK_STOP_TIMEOUT = 1.0
TRANSPORT_CLOSE_TIMEOUT = 1.0
SPAWN_HANDOFF_TIMEOUT = 1.0
WORKER_CLOSE_TIMEOUT = 2.0
STDIN_QUEUE_MAX_ITEMS = 256
STDIN_QUEUE_MAX_BYTES = 16 * 1024 * 1024  # 16 MiB


class _BoundedByteQueue:
    """Bounded FIFO queue enforcing both item-count and byte-size backpressure.

    Allows a single oversized message when empty (so valid large messages are
    never deadlocked) and always accepts the None shutdown sentinel via
    put_nowait(None) without blocking.
    """

    def __init__(
        self,
        max_items: int = STDIN_QUEUE_MAX_ITEMS,
        max_bytes: int = STDIN_QUEUE_MAX_BYTES,
    ) -> None:
        self.max_items = max(1, max_items)
        self.max_bytes = max(1, max_bytes)
        self._items: deque[Optional[bytes]] = deque()
        self._bytes: int = 0
        self._has_items = asyncio.Event()
        self._has_space = asyncio.Event()
        self._has_space.set()

    @property
    def qsize(self) -> int:
        return len(self._items)

    @property
    def queued_bytes(self) -> int:
        return self._bytes

    async def put(self, item: Optional[bytes]) -> None:
        if item is None:
            self.put_nowait(None)
            return
        size = len(item)
        while self._items and (
            len(self._items) >= self.max_items or self._bytes + size > self.max_bytes
        ):
            self._has_space.clear()
            await self._has_space.wait()
        self._items.append(item)
        self._bytes += size
        self._has_items.set()

    def put_nowait(self, item: Optional[bytes]) -> None:
        """Enqueue item immediately (used for None shutdown sentinel)."""
        self._items.append(item)
        if item is not None:
            self._bytes += len(item)
        self._has_items.set()

    async def get(self) -> Optional[bytes]:
        while not self._items:
            self._has_items.clear()
            await self._has_items.wait()
        item = self._items.popleft()
        if item is not None:
            self._bytes = max(0, self._bytes - len(item))
        if not self._items or (
            len(self._items) < self.max_items and self._bytes < self.max_bytes
        ):
            self._has_space.set()
        return item

    def task_done(self) -> None:
        pass


def _incomplete(resource: str, reason: object) -> None:
    print(f"mcp-behave wrap: incomplete cleanup of {resource}: {reason}", file=sys.stderr)


def _close(resource, close, *args) -> None:
    try:
        close(*args)
    except Exception as exc:
        _incomplete(resource, exc)


class _ClientOutputProtocol(asyncio.streams.FlowControlMixin):
    def __init__(self):
        super().__init__()
        self.closed = asyncio.get_running_loop().create_future()

    def connection_lost(self, exc):
        super().connection_lost(exc)
        if not self.closed.done():
            self.closed.set_result(exc)


async def _finish_cleanup(cleanup) -> None:
    """Delay new cancellation requests until the bounded cleanup finishes."""
    task = asyncio.create_task(cleanup)
    cancellation = None
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as exc:
            cancellation = exc
    task.result()
    if cancellation is not None:
        raise cancellation


async def run_proxy(
    server_cmd: List[str],
    server_id: Optional[str] = None,
    state_dir: Optional[str] = None,
    log_content: bool = False,
    notify: bool = False,
    grace_period: float = 3.0,
    augment_path: bool = False,
    retention_days: int = 14,
    max_jsonl_bytes: int = DEFAULT_MAX_JSONL_BYTES,
    max_jsonl_backups: int = DEFAULT_MAX_JSONL_BACKUPS,
    max_sqlite_events: int = DEFAULT_MAX_SQLITE_EVENTS,
    retention_interval_s: float = DEFAULT_RETENTION_INTERVAL_S,
    wal_checkpoint_bytes: int = DEFAULT_WAL_CHECKPOINT_BYTES,
    reverify_interval: int = 20,
    reverify_period: float = 300.0,
    enable_reverify: bool = True,
    canaries: Optional[List[str]] = None,
    canary_file: Optional[str] = None,
    enable_content_scan: bool = True,
    lockfile_path: Optional[str] = None,
    enforce: bool = False,
    enable_trace: bool = True,
    fail_mode: str = "fail-closed",
    sandbox: str = "none",
    redact: bool = False,
    stdin_reader_override: Optional[asyncio.StreamReader] = None,
    stdout_writer_override: Optional[asyncio.StreamWriter] = None,
) -> int:
    """Run the transparent proxy event loop."""
    if not enable_trace and enforce and fail_mode == "fail-closed":
        print(
            "error: --enforce with --fail-mode fail-closed requires native OS tracing and cannot be combined with --no-trace. "
            "Remove --no-trace or pass --fail-mode fail-open.",
            file=sys.stderr,
        )
        return 2

    loop = asyncio.get_running_loop()
    if not math.isfinite(grace_period):
        raise ValueError("grace_period must be finite")
    grace_period = max(0.0, grace_period)

    session_id = uuid.uuid4().hex
    eff_server_id = server_id or derive_server_id(server_cmd)

    bus = EventBus()
    telemetry = TelemetryStore(
        session_id=session_id,
        server_id=eff_server_id,
        state_dir=state_dir,
        log_content=log_content,
        retention_days=retention_days,
        max_jsonl_bytes=max_jsonl_bytes,
        max_jsonl_backups=max_jsonl_backups,
        max_sqlite_events=max_sqlite_events,
        retention_interval_s=retention_interval_s,
        wal_checkpoint_bytes=wal_checkpoint_bytes,
    )

    monitor = attribution_engine = tracer_server = child_proc = spawn_task = None
    read_transport = w_transport = w_protocol = None
    registered_signals = []
    tasks = []
    sig_received = None
    shutting_down = False
    grace_deadline = None
    exit_code = 137
    stop_event = asyncio.Event()
    enforcement_failed = False
    enforcement_fail_reason: Optional[str] = None
    stdin_queue: Optional[_BoundedByteQueue] = None

    def _trigger_fail_closed(reason: str) -> None:
        nonlocal enforcement_failed, enforcement_fail_reason
        if not enforcement_failed:
            enforcement_failed = True
            enforcement_fail_reason = reason
            print(
                f"error: --enforce with --fail-mode fail-closed detected tracing coverage failure ({reason}); "
                "halting request forwarding.",
                file=sys.stderr,
            )
        stop_event.set()
        if stdin_queue is not None:
            stdin_queue.put_nowait(None)

    boundary_lock = asyncio.Lock()
    response_pending = False

    def boundary_gap(reason):
        attribution_engine.record_ordering_gap(reason)
        if enforce and fail_mode == "fail-closed":
            _trigger_fail_closed(reason)

    def drain_boundary():
        # Real tracers expose a separate boundary drain; shutdown retains its own budget.
        drain = getattr(tracer_server, "drain_boundary", None)
        if drain is not None and not drain():
            boundary_gap("native_boundary_drain_incomplete")

    async def observe_request(line):
        async with boundary_lock:
            actions = await monitor.prepare_boundary(line, "client_to_server")
            if actions is None:
                boundary_gap("protocol_request_boundary_unavailable")
                return
            # Do not attribute already queued events to a not-yet-dispatched call.
            drain_boundary()
            if not enforcement_failed:
                monitor.apply_boundary(actions)

    async def observe_response(line):
        nonlocal response_pending
        # Receipt of a response does not prove native datagrams were produced
        # before it. Treat events drained at this boundary as correlated.
        response_pending = True
        try:
            drain_boundary()
            async with boundary_lock:
                actions = await monitor.prepare_boundary(line, "server_to_client")
                if actions is None:
                    boundary_gap("protocol_response_boundary_unavailable")
                    return
                # Events arriving after receipt have ambiguous ordering, not observed attribution.
                drain_boundary()
                monitor.apply_boundary(actions)
        finally:
            response_pending = False

    tracer_finalized = False
    shutdown_gap_reason: Optional[str] = None

    def _finalize_tracer_drain() -> None:
        nonlocal tracer_finalized, shutdown_gap_reason
        if tracer_server is None or tracer_finalized:
            return
        tracer_finalized = True
        if (
            child_proc is not None
            and child_proc.returncode is not None
            and hasattr(tracer_server, "drain_once")
        ):
            try:
                drained_all = tracer_server.drain_once()
                if getattr(tracer_server, "last_drain_error", None) is not None:
                    shutdown_gap_reason = "shutdown_drain_failed"
                elif not drained_all:
                    shutdown_gap_reason = "shutdown_drain_budget_exhausted"
                else:
                    shutdown_gap_reason = "shutdown_unverified_empty_socket"
            except Exception as exc:
                print(f"mcp-behave wrap: error closing tracer drain: {exc}", file=sys.stderr)
                shutdown_gap_reason = "shutdown_drain_failed"
        else:
            shutdown_gap_reason = "shutdown_drain_skipped"
        # Stop reading before close so a sender cannot prolong close by refilling the socket.
        tracer_server._stopped = True
        _close("tracer", tracer_server.close)
        _incomplete("tracer telemetry", "possible loss of unread datagrams at shutdown (monitoring limitation; not a server fault)")
        if attribution_engine is not None and shutdown_gap_reason is not None:
            attribution_engine.record_telemetry_loss(
                dropped_records=None,
                source="tracer_shutdown",
                reason=shutdown_gap_reason,
                emit_key="shutdown_telemetry_incomplete",
            )

    def start_task(coro):
        task = asyncio.create_task(coro)
        tasks.append(task)
        return task

    def check_results(done):
        for task in tasks:
            if task in done:
                task.result()

    def report_task_failure(task):
        if not task.cancelled() and task.exception() is not None:
            _incomplete(task.get_coro().__name__, task.exception())

    async def cleanup_child(proc, grace):
        try:
            return await terminate_process_group(proc, grace_period=grace)
        except asyncio.CancelledError:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as exc:
                _incomplete("process group", exc)
            raise
        except Exception as exc:
            _incomplete("process group", exc)
            return proc.returncode if proc.returncode is not None else 137
        finally:
            try:
                if proc.stdin is not None and proc.stdin.transport.get_write_buffer_size():
                    _close("child stdin transport", proc.stdin.transport.abort)
            except Exception as exc:
                _incomplete("child stdin buffer inspection", exc)
            finally:
                if getattr(proc, "_transport", None) is not None:
                    _close("subprocess transport", proc._transport.close)

    def cleanup_late_spawn(task):
        if task.cancelled() or task.exception() is not None:
            report_task_failure(task)
            return
        proc = task.result()[0]
        try:
            late_cleanup = asyncio.create_task(cleanup_child(proc, 0))
            late_cleanup.add_done_callback(report_task_failure)
        except RuntimeError:
            # Event loop is already closing; fall back to synchronous SIGKILL + transport close.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as exc:
                _incomplete("late process group", exc)
            if getattr(proc, "_transport", None) is not None:
                _close("late subprocess transport", proc._transport.close)

    async def cleanup_runtime(grace):
        nonlocal child_proc, exit_code, shutting_down
        shutting_down = True
        if read_transport is not None:
            _close("client stdin transport", read_transport.close)

        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            done, pending = await asyncio.wait(tasks, timeout=TASK_STOP_TIMEOUT)
            for task in done:
                report_task_failure(task)
            for task in pending:
                _incomplete(task.get_coro().__name__, "cancellation deadline expired")
                task.add_done_callback(report_task_failure)

        if child_proc is None and spawn_task is not None:
            done, _ = await asyncio.wait([spawn_task], timeout=SPAWN_HANDOFF_TIMEOUT)
            if not done:
                _incomplete("subprocess spawn", "ownership handoff deadline expired")
                spawn_task.add_done_callback(cleanup_late_spawn)
            elif not spawn_task.cancelled() and spawn_task.exception() is None:
                child_proc = spawn_task.result()[0]
        if child_proc is not None:
            exit_code = await cleanup_child(child_proc, 0 if sig_received is not None else grace)

        if w_transport is not None:
            _close("client stdout transport", w_transport.close)
            done, _ = await asyncio.wait([w_protocol.closed], timeout=TRANSPORT_CLOSE_TIMEOUT)
            if not done:
                _incomplete("client stdout transport", "flush deadline expired")
                _close("client stdout transport", w_transport.abort)
            elif w_protocol.closed.result() is not None:
                _incomplete("client stdout transport", w_protocol.closed.result())

    try:
        try:
            stdin_queue = _BoundedByteQueue()

            async def send_probe_fn(probe_bytes: bytes) -> None:
                await stdin_queue.put(probe_bytes)

            # Initialize canary manager
            canary_mgr = CanaryManager(initial_canaries=canaries)
            if canary_file:
                canary_mgr.load_from_file(canary_file)

            # Offline package identity resolution and lockfile discovery (Milestone 3)
            live_identity = resolve_package_identity(server_cmd, augment_path=augment_path, allow_network=False)
            if lockfile_path is not None:
                resolved_lock_path = Path(lockfile_path).resolve()
                lockfile_source = "explicit"
                lockfile = load_lockfile(lockfile_path)
                if lockfile is None:
                    print(
                        f"error: explicit --lockfile '{lockfile_path}' could not be loaded or is invalid.",
                        file=sys.stderr,
                    )
                    return 2
            else:
                found_lock_path, lockfile_source = find_lockfile_with_source()
                resolved_lock_path = found_lock_path
                lockfile = load_lockfile(found_lock_path) if found_lock_path else None
            server_lock: Optional[ServerLock] = None
            if isinstance(lockfile, Lockfile):
                server_lock = lockfile.get_server(eff_server_id)

            if enforce:
                if lockfile is None:
                    print(
                        f"error: --enforce specified but no behavioral lockfile found (looked for {lockfile_path or 'mcp-behave.lock.json'}).\n"
                        f"Generate a baseline lockfile using `mcp-behave init -- <command>` before running with --enforce.",
                        file=sys.stderr,
                    )
                    return 2
                if not isinstance(lockfile, Lockfile) or not lockfile.servers:
                    print(
                        f"error: --enforce specified but lockfile is empty or invalid.\n"
                        f"Re-generate lockfile using `mcp-behave init -- <command>`.",
                        file=sys.stderr,
                    )
                    return 2
                if server_lock is None or eff_server_id not in lockfile.servers:
                    available = list(lockfile.servers.keys())
                    print(
                        f"error: --enforce specified but server '{eff_server_id}' was not found in lockfile.\n"
                        f"Available servers in lockfile: {available or '(none)'}.\n"
                        f"Specify explicit server ID using --server-id <name> or generate lockfile with `mcp-behave init`.",
                        file=sys.stderr,
                    )
                    return 2

            # Query last trusted manifest baseline for cross-session drift detection (Milestone 2)
            prior_manifest = telemetry.get_last_trusted_manifest(eff_server_id)

            def on_attribution_gap(gap_evt: BehavioralEvent) -> None:
                gap_evt.session_id = session_id
                bus.publish_sync(gap_evt)
                if (gap_evt.payload or {}).get("source") in ("tracer_shutdown", "protocol_ordering") and hasattr(telemetry, "record_critical"):
                    telemetry.record_critical(gap_evt, timeout=0.5)
                else:
                    telemetry.record(gap_evt)

            # Attribution Engine (Milestone 4)
            attribution_engine = AttributionEngine(
                server_id=eff_server_id,
                server_lock=server_lock,
                enforce=enforce,
                on_event_fn=on_attribution_gap,
            )

            # Active Policy Enforcer & Redactor (Milestone 5)
            enforcer = PolicyEnforcer(
                session_id=session_id,
                server_id=eff_server_id,
                server_lock=server_lock,
                enforce=enforce,
                fail_mode=fail_mode,
                redact=redact,
                canary_mgr=canary_mgr,
            )

            monitor = ProtocolMonitor(
                session_id=session_id,
                server_id=eff_server_id,
                bus=bus,
                telemetry=telemetry,
                log_content=log_content,
                send_probe_fn=send_probe_fn,
                reverify_interval=reverify_interval,
                reverify_period=reverify_period,
                enable_reverify=enable_reverify,
                notify=notify,
                loop=loop,
                canary_mgr=canary_mgr,
                enable_content_scan=enable_content_scan,
                server_lock=server_lock,
                enforce=enforce,
                live_identity=live_identity,
                attribution_engine=attribution_engine,
                prior_manifest=prior_manifest,
            )

            # OS Sandboxing (Milestone 5)
            sandboxed_cmd, sandbox_meta = prepare_sandbox_command(
                server_cmd,
                sandbox=sandbox,
                server_lock=server_lock,
                fail_mode=fail_mode,
            )

            # OS Syscall Interposition Tracer (Milestone 4)
            tracer_child_env: Dict[str, str] = {}
            tracing_status = "disabled"
            tracing_reason = None

            def on_os_event(evt: BehavioralEvent) -> None:
                attributed_evt, violations = attribution_engine.attribute_os_event(evt, ordering_uncertain=response_pending)
                bus.publish_sync(attributed_evt)
                telemetry.record(attributed_evt)
                for v in violations:
                    bus.publish_sync(v)
                    telemetry.record(v)
                    monitor._emit_alert(v)
                if enforce and fail_mode == "fail-closed" and enable_trace:
                    evt_payload = evt.payload or {}
                    if evt.kind == KIND_TELEMETRY_DROP or (
                        evt.kind == "blind_spot"
                        and evt_payload.get("status") in ("uninstrumented_child", "degraded")
                    ):
                        _trigger_fail_closed(str(evt_payload.get("reason") or evt.event))

            resolved_binary, _ = resolve_server_executable(sandboxed_cmd[0])
            npx_meta: Optional[Dict[str, Any]] = None
            effective_cmd = sandboxed_cmd
            unwrap_reason: Optional[str] = None
            spawn_cmd = sandboxed_cmd
            if enable_trace:
                npx_eff, npx_meta = resolve_darwin_npx_invocation(
                    resolved_binary, list(sandboxed_cmd[1:]), dict(os.environ)
                )
                if npx_eff is not None:
                    effective_cmd = npx_eff
                    spawn_cmd = npx_eff
                    unwrap_reason = "darwin_npx_adapter"
                else:
                    effective_cmd, unwrap_reason = resolve_shebang_invocation(
                        resolved_binary, list(sandboxed_cmd[1:]), dict(os.environ)
                    )
            trace_target_binary = effective_cmd[0] if effective_cmd else resolved_binary

            if enable_trace:
                interposer_env, disabled_reason = get_tracer_environment(trace_target_binary, enable_trace=True)
                if not disabled_reason and interposer_env:
                    tracer_server = TracerServer(session_id=session_id, on_event_fn=on_os_event, loop=loop)
                    trace_sock_env = tracer_server.start()
                    tracer_child_env.update(trace_sock_env)
                    tracer_child_env.update(interposer_env)
                    tracing_status = "active"
                else:
                    tracing_status = "disabled"
                    tracing_reason = disabled_reason or "tracer_unavailable"
                    if tracing_reason in ("sip_restricted", "hardened_runtime"):
                        print(
                            f"mcp-behave wrap: native OS tracing unavailable ({tracing_reason}) for '{trace_target_binary}'; "
                            "monitoring continues with protocol-level visibility only.",
                            file=sys.stderr,
                        )
                    if enforce and fail_mode == "fail-closed":
                        print(
                            f"error: --enforce with --fail-mode fail-closed requires active native OS tracing, "
                            f"but tracing is disabled ({tracing_reason}) for '{trace_target_binary}'.",
                            file=sys.stderr,
                        )
                        return 2
            else:
                tracing_status = "disabled"
                tracing_reason = "disabled_by_config"

            def handle_signal(sig):
                nonlocal sig_received
                if sig_received is not None:
                    return
                sig_received = sig
                stop_event.set()
                if shutting_down or child_proc is None:
                    return
                try:
                    os.killpg(child_proc.pid, sig)
                except ProcessLookupError:
                    pass
                except PermissionError as exc:
                    if child_proc.returncode is None:
                        try:
                            child_proc.send_signal(sig)
                        except ProcessLookupError:
                            pass
                        except OSError as inner_exc:
                            _incomplete("signal forwarding", inner_exc)
                except OSError as exc:
                    _incomplete("signal forwarding", exc)

            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, handle_signal, sig)
                except (NotImplementedError, ValueError):
                    continue
                registered_signals.append(sig)

            # Spawn child server process in its own process group with tracer environment
            spawn_task = asyncio.create_task(spawn_child_server(
                spawn_cmd, env=tracer_child_env, augment_path=augment_path, unwrap_shebang=enable_trace
            ))
            child_proc, resolved_cmd0, resolved_sha256 = await asyncio.shield(spawn_task)

            if tracer_server:
                try:
                    hs_timeout = float(os.environ.get("MCP_BEHAVE_HANDSHAKE_TIMEOUT", "1.5"))
                except ValueError:
                    hs_timeout = 1.5
                hs_timeout = max(0.1, min(10.0, hs_timeout))
                handshake_ok = await tracer_server.wait_for_pid_handshake(child_proc.pid, timeout=hs_timeout)
                if handshake_ok:
                    tracing_status = "active"
                    tracing_reason = "handshake_confirmed"
                else:
                    def _on_late_ready(late_pid: int) -> None:
                        if late_pid != child_proc.pid:
                            return
                        late_evt = BehavioralEvent(
                            event="os_tracing_status",
                            session_id=session_id,
                            server_id=eff_server_id,
                            kind=KIND_OS_TRACING,
                            timestamp=time.time(),
                            source="monitor",
                            evidence_tier="observed",
                            payload={
                                "status": "partial",
                                "reason": "late_handshake_confirmed",
                                "backend": "interposition",
                                "pid": late_pid,
                                "initial_blind_spot": True,
                            },
                        )
                        bus.publish_sync(late_evt)
                        telemetry.record(late_evt)

                    tracer_server.on_late_handshake_fn = _on_late_ready
                    blind_spot_evt = BehavioralEvent(
                        event="blind_spot",
                        session_id=session_id,
                        server_id=eff_server_id,
                        kind="blind_spot",
                        timestamp=time.time(),
                        source="monitor",
                        evidence_tier="observed",
                        severity=SEVERITY_HIGH,
                        payload={
                            "status": "disabled",
                            "reason": "launcher_dylib_handshake_timeout",
                            "pid": child_proc.pid,
                            "target": resolved_binary,
                            "message": f"Launcher child PID {child_proc.pid} ({resolved_binary}) did not report tracer handshake within timeout",
                        },
                    )
                    await bus.publish(blind_spot_evt)
                    telemetry.record(blind_spot_evt)
                    monitor._emit_alert(blind_spot_evt)

                    if tracer_server.has_any_handshake():
                        tracing_status = "partial"
                        tracing_reason = "descendant_only"
                    else:
                        tracing_status = "disabled"
                        tracing_reason = "dylib_handshake_timeout_or_sip_stripped"

            # Emit session start event with resolved binary and checksum
            start_event = BehavioralEvent(
                event="session_start",
                session_id=session_id,
                server_id=eff_server_id,
                kind=KIND_SESSION_START,
                timestamp=time.time(),
                source="monitor",
                evidence_tier="observed",
                payload={
                    "server_cmd": server_cmd,
                    "sandboxed_cmd": sandboxed_cmd,
                    "server_id": eff_server_id,
                    "session_id": session_id,
                    "resolved_command": resolved_cmd0,
                    "effective_command": effective_cmd,
                    "unwrap_reason": unwrap_reason,
                    "npx_pre_resolution": npx_meta,
                    "resolved_command_sha256": resolved_sha256,
                    "augmented_path": augment_path,
                    "package_identity": live_identity,
                    "locked_server": server_lock.server_id if server_lock else None,
                    "lockfile_path": str(resolved_lock_path) if resolved_lock_path else None,
                    "lockfile_discovery_source": lockfile_source,
                },
            )
            await bus.publish(start_event)
            telemetry.record(start_event)

            # Emit sandbox status event (Milestone 5)
            sandbox_event = BehavioralEvent(
                event="sandbox_status",
                session_id=session_id,
                server_id=eff_server_id,
                kind=KIND_SANDBOX_STATUS,
                timestamp=time.time(),
                source="monitor",
                evidence_tier="observed",
                payload=sandbox_meta,
            )
            await bus.publish(sandbox_event)
            telemetry.record(sandbox_event)

            # Emit OS tracing status event (Milestone 4)
            os_event = BehavioralEvent(
                event="os_tracing_status",
                session_id=session_id,
                server_id=eff_server_id,
                kind=KIND_OS_TRACING,
                timestamp=time.time(),
                source="monitor",
                evidence_tier="observed",
                payload={
                    "status": tracing_status,
                    "reason": tracing_reason,
                    "backend": "interposition" if tracing_status in ("active", "partial") else None,
                },
            )
            await bus.publish(os_event)
            telemetry.record(os_event)

            if enforce and fail_mode == "fail-closed" and enable_trace and tracing_status != "active":
                _trigger_fail_closed(tracing_reason or "startup_tracing_not_active")

            if not enforcement_failed:
                # Connect client stdin / stdout pipes
                if stdin_reader_override:
                    client_reader = stdin_reader_override
                else:
                    import io
                    import stat
                    client_reader = asyncio.StreamReader()
                    st = None
                    stdin_fd = None
                    try:
                        stdin_fd = sys.stdin.buffer.fileno()
                        st = os.fstat(stdin_fd)
                    except (io.UnsupportedOperation, AttributeError):
                        st = None
                    except (OSError, ValueError) as exc:
                        _incomplete("client stdin", exc)
                        client_reader.feed_eof()
                        st = "eof"

                    if st == "eof":
                        pass
                    elif st is not None and stat.S_ISREG(st.st_mode):
                        async def _pump_regular_stdin() -> None:
                            try:
                                while not stop_event.is_set():
                                    chunk = await asyncio.to_thread(os.read, stdin_fd, 65536)
                                    if not chunk:
                                        break
                                    client_reader.feed_data(chunk)
                            except OSError as exc:
                                _incomplete("client stdin", exc)
                            finally:
                                client_reader.feed_eof()
                        start_task(_pump_regular_stdin())
                    elif st is not None and stat.S_ISCHR(st.st_mode) and not os.isatty(stdin_fd):
                        # Non-tty character devices (notably /dev/null on macOS kqueue)
                        # cannot be registered with loop.connect_read_pipe; treat as immediate EOF.
                        client_reader.feed_eof()
                    else:
                        reader_proto = asyncio.StreamReaderProtocol(client_reader)
                        try:
                            read_transport, _ = await loop.connect_read_pipe(
                                lambda: reader_proto, sys.stdin.buffer
                            )
                        except (OSError, ValueError) as exc:
                            _incomplete("client stdin", exc)
                            client_reader.feed_eof()

                if stdout_writer_override:
                    client_writer = stdout_writer_override
                else:
                    w_transport, w_protocol = await loop.connect_write_pipe(
                        _ClientOutputProtocol, sys.stdout.buffer
                    )
                    client_writer = asyncio.StreamWriter(w_transport, w_protocol, None, loop)

                writer_task = start_task(child_stdin_writer(
                    stdin_queue, child_proc.stdin, lambda: enforcement_failed,
                    observe_request if tracer_server is not None else None,
                ))
                c2s_task = start_task(client_to_server_pump(
                    client_reader, stdin_queue, monitor, stop_event,
                    enforcer=enforcer, client_writer=client_writer,
                    ordered=tracer_server is not None,
                ))
                s2c_task = start_task(server_to_client_pump(
                    child_proc.stdout, client_writer, monitor, stop_event, enforcer=enforcer,
                    observe_response=observe_response if tracer_server is not None else None,
                ))
                start_task(wait_for_root_exit(child_proc))
                signal_task = start_task(stop_event.wait())

                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                check_results(done)
                if c2s_task in done and not stop_event.is_set():
                    # FIFO sentinel bounds both draining queued bytes and stopping the writer.
                    stdin_queue.put_nowait(None)
                    done, _ = await asyncio.wait(
                        [writer_task, signal_task], timeout=STDIN_FLUSH_TIMEOUT,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not done:
                        _incomplete("child stdin flush", "deadline expired")
                    check_results(done)
                    if child_proc.stdin is not None:
                        _close("child stdin", child_proc.stdin.close)

                # Preserve a bounded opportunity to relay responses after EOF or root exit.
                grace_deadline = loop.time() + grace_period
                if not s2c_task.done() and sig_received is None:
                    done, _ = await asyncio.wait(
                        [s2c_task, signal_task], timeout=grace_period,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not done:
                        _incomplete("child stdout flush", "deadline expired")
                check_results({task for task in tasks if task.done()})

        finally:
            failure = sys.exc_info()[1]
            try:
                remaining = (max(0.0, grace_deadline - loop.time())
                             if grace_deadline is not None else 0.0)
                await _finish_cleanup(cleanup_runtime(0 if failure is not None else remaining))
            except asyncio.CancelledError:
                if failure is None:
                    raise
            except Exception as exc:
                _incomplete("proxy runtime", exc)
                if child_proc is not None and child_proc.returncode is not None:
                    exit_code = child_proc.returncode

        # Check for uninstrumented descendant processes or telemetry loss (Item 5, D1b, Mandatory Telemetry Fix, R2)
        dropped_total = 0
        if tracer_server:
            _finalize_tracer_drain()
            uninstrumented = tracer_server.get_uninstrumented_descendants(grace_period=0.0)
            dropped_total = getattr(tracer_server, "total_dropped_records", 0)
            pid_degraded = getattr(tracer_server, "pid_tracking_degraded", False)
            if tracing_status == "active" and (uninstrumented or dropped_total > 0 or pid_degraded):
                partial_reason = (
                    "descendant_uninstrumented"
                    if uninstrumented
                    else ("pid_tracking_capacity_exceeded" if pid_degraded else "telemetry_loss_possible_uninstrumented_descendant")
                )
                tracing_status = "partial"
                partial_evt = BehavioralEvent(
                    event="os_tracing_status",
                    session_id=session_id,
                    server_id=eff_server_id,
                    kind=KIND_OS_TRACING,
                    timestamp=time.time(),
                    source="monitor",
                    evidence_tier="observed",
                    payload={
                        "status": "partial",
                        "reason": partial_reason,
                        "backend": "interposition",
                        "uninstrumented_pids": [u_pid for u_pid, _ in uninstrumented],
                        "dropped_records": dropped_total,
                    },
                )
                bus.publish_sync(partial_evt)
                telemetry.record(partial_evt)
                if enforce and fail_mode == "fail-closed" and enable_trace and (
                    dropped_total > 0 or uninstrumented or pid_degraded or tracing_status != "active" or enforcement_failed
                ):
                    if not enforcement_failed:
                        reason = (
                            "descendant_uninstrumented"
                            if uninstrumented
                            else ("pid_tracking_capacity_exceeded" if pid_degraded else ("native_telemetry_loss" if dropped_total > 0 else (tracing_reason or "tracing_not_active")))
                        )
                        _trigger_fail_closed(reason)
            for u_pid, u_path in uninstrumented:
                b_evt = BehavioralEvent(
                    event="blind_spot",
                    session_id=session_id,
                    server_id=eff_server_id,
                    kind="blind_spot",
                    timestamp=time.time(),
                    source="monitor",
                    evidence_tier="observed",
                    severity=SEVERITY_HIGH,
                    target=u_path,
                    payload={
                        "status": "uninstrumented_child",
                        "reason": "descendant_dylib_handshake_timeout",
                        "pid": u_pid,
                        "target": u_path,
                        "message": f"Spawned child PID {u_pid} ({u_path}) did not report tracer handshake within grace period",
                    },
                )
                bus.publish_sync(b_evt)
                telemetry.record(b_evt)
                monitor._emit_alert(b_evt)

        # Save manifest history snapshot to SQLite (Item 3 & Smaller Fix 1)
        if monitor.manifest_tracker and (
            monitor.manifest_tracker.tools_baseline
            or monitor.manifest_tracker.baseline_is_partial
            or monitor.manifest_tracker.last_observed_manifest
        ):
            if monitor.manifest_tracker.has_high_drift:
                approved_state = "untrusted"
                snapshot = monitor.manifest_tracker.get_observed_manifest_snapshot()
            elif monitor.manifest_tracker.baseline_is_partial:
                approved_state = "partial"
                snapshot = monitor.manifest_tracker.get_observed_manifest_snapshot()
            else:
                approved_state = "trusted"
                snapshot = monitor.manifest_tracker.get_manifest_snapshot()

            telemetry.save_manifest_history(
                eff_server_id,
                snapshot,
                approved_state=approved_state,
            )

        if enforcement_failed:
            exit_code = 2

        # Emit session end event
        end_event = BehavioralEvent(
            event="session_end",
            session_id=session_id,
            server_id=eff_server_id,
            kind=KIND_SESSION_END,
            timestamp=time.time(),
            source="monitor",
            evidence_tier="observed",
            payload={
                "exit_code": exit_code,
                "sig": sig_received,
                "os_tracing_final": tracing_status,
                "dropped_records": dropped_total,
                "telemetry_complete": False,
            },
        )
        await bus.publish(end_event)
        telemetry.record(end_event)

        return exit_code
    finally:
        if tracer_server is not None:
            _finalize_tracer_drain()
            if os.path.lexists(tracer_server.sock_path):
                _incomplete("tracer", "socket path still exists")
        if monitor is not None:
            _close("monitor", monitor.close, WORKER_CLOSE_TIMEOUT)
            if monitor._worker_thread.is_alive():
                _incomplete("monitor", "worker still running")
        _close("event bus", bus.close)
        _close("telemetry", telemetry.close, WORKER_CLOSE_TIMEOUT)
        if telemetry._writer_thread.is_alive():
            _incomplete("telemetry", "worker still running")
        for sig in registered_signals:
            _close(f"handler for {sig.name}", loop.remove_signal_handler, sig)


def main_wrap(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for `mcp-behave wrap`."""
    raw_argv = sys.argv[1:] if argv is None else list(argv)

    # Separate wrap flags from target server command
    # Syntax: mcp-behave wrap [options] -- <server_command...>
    wrap_args = []
    server_cmd = []

    if "--" in raw_argv:
        idx = raw_argv.index("--")
        wrap_args = raw_argv[:idx]
        server_cmd = raw_argv[idx + 1 :]
    else:
        # If no '--' separator, find the first non-option argument
        for i, a in enumerate(raw_argv):
            if not a.startswith("-"):
                wrap_args = raw_argv[:i]
                server_cmd = raw_argv[i:]
                break
        else:
            wrap_args = raw_argv

    parser = argparse.ArgumentParser(
        prog="mcp-behave wrap",
        description="Inline transparent stdio proxy and runtime behavioral monitor for MCP servers.",
    )
    parser.add_argument(
        "--server", "--server-id", dest="server_id", default=None,
        help="Custom identifier for the monitored server (default: derived from command name and args).",
    )
    parser.add_argument(
        "--state-dir", default=None,
        help="State directory for session logs and SQLite telemetry (default: $XDG_STATE_HOME/mcp-behave).",
    )
    parser.add_argument(
        "--log-content", action="store_true",
        help="Log full argument and result payloads instead of secure hashes (warning: may record sensitive data).",
    )
    parser.add_argument(
        "--notify", action="store_true",
        help="Enable urgent desktop alerts via macOS notifications (osascript).",
    )
    parser.add_argument(
        "--grace-period", type=float, default=3.0,
        help="Grace period in seconds before sending SIGTERM/SIGKILL on client disconnect (default: 3.0s).",
    )
    parser.add_argument(
        "--augment-path", action="store_true",
        help="Opt-in to appending standard fallback binary directories to the child environment's PATH.",
    )
    parser.add_argument(
        "--retention-days", type=int, default=14,
        help="Number of days to retain JSONL sessions and telemetry events (default: 14).",
    )
    parser.add_argument(
        "--max-jsonl-bytes", type=int, default=DEFAULT_MAX_JSONL_BYTES,
        help=f"Max bytes per session JSONL file before rotation (0=unlimited, default: {DEFAULT_MAX_JSONL_BYTES}).",
    )
    parser.add_argument(
        "--max-jsonl-backups", type=int, default=DEFAULT_MAX_JSONL_BACKUPS,
        help=f"Max rotated JSONL archive files to retain per session (default: {DEFAULT_MAX_JSONL_BACKUPS}).",
    )
    parser.add_argument(
        "--max-sqlite-events", type=int, default=DEFAULT_MAX_SQLITE_EVENTS,
        help=f"Max logical event rows retained in telemetry.db (0=unlimited, default: {DEFAULT_MAX_SQLITE_EVENTS}).",
    )
    parser.add_argument(
        "--retention-interval", type=float, default=DEFAULT_RETENTION_INTERVAL_S,
        help=f"Periodic retention cleanup interval in seconds (default: {DEFAULT_RETENTION_INTERVAL_S}).",
    )
    parser.add_argument(
        "--reverify-interval", type=int, default=20,
        help="Number of tool calls between active manifest re-verifications (default: 20).",
    )
    parser.add_argument(
        "--reverify-period", type=float, default=300.0,
        help="Periodic interval in seconds for active manifest re-verifications (default: 300.0s).",
    )
    parser.add_argument(
        "--no-reverify", action="store_true",
        help="Disable active manifest re-verification probes.",
    )
    parser.add_argument(
        "--canary", action="append", default=[],
        help="Register a canary token to monitor for unauthorized exfiltration or leakage (repeatable).",
    )
    parser.add_argument(
        "--canary-file", default=None,
        help="Path to file containing canary tokens (one per line).",
    )
    parser.add_argument(
        "--no-content-scan", action="store_true",
        help="Disable payload argument and output content scanning (secrets, canaries, indirect injection).",
    )
    parser.add_argument(
        "--lockfile", default=None,
        help="Path to behavioral lockfile (mcp-behave.lock.json). Auto-discovers up to git root if omitted.",
    )
    parser.add_argument(
        "--enforce", action="store_true",
        help="Strictly enforce behavioral lockfile policies (default: warn only).",
    )
    parser.add_argument(
        "--fail-mode", choices=["fail-closed", "fail-open"], default="fail-closed",
        help="Enforcement fail mode: fail-closed (reject on error) or fail-open (allow with warning).",
    )
    parser.add_argument(
        "--sandbox", choices=["auto", "seatbelt", "container", "none"], default="none",
        help="OS sandboxing backend: auto (Seatbelt on macOS, Container on Linux), seatbelt, container, or none.",
    )
    parser.add_argument(
        "--redact", action="store_true",
        help="Active inline payload redaction: replace detected secrets with [REDACTED: <type>].",
    )
    parser.add_argument(
        "--no-trace", action="store_true",
        help="Disable low-level OS syscall tracing (runs protocol-only monitoring).",
    )

    args = parser.parse_args(wrap_args)

    if not server_cmd:
        print("error: no server command given to wrap. Syntax: mcp-behave wrap [options] -- <server-cmd...>", file=sys.stderr)
        return 1

    try:
        return asyncio.run(run_proxy(
            server_cmd=server_cmd,
            server_id=args.server_id,
            state_dir=args.state_dir,
            log_content=args.log_content,
            notify=args.notify,
            grace_period=args.grace_period,
            augment_path=args.augment_path,
            retention_days=args.retention_days,
            max_jsonl_bytes=args.max_jsonl_bytes,
            max_jsonl_backups=args.max_jsonl_backups,
            max_sqlite_events=args.max_sqlite_events,
            retention_interval_s=args.retention_interval,
            reverify_interval=args.reverify_interval,
            reverify_period=args.reverify_period,
            enable_reverify=not args.no_reverify,
            canaries=args.canary,
            canary_file=args.canary_file,
            enable_content_scan=not args.no_content_scan,
            lockfile_path=args.lockfile,
            enforce=args.enforce,
            enable_trace=not args.no_trace,
            fail_mode=args.fail_mode,
            sandbox=args.sandbox,
            redact=args.redact,
        ))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(f"mcp-behave wrap: proxy error: {exc}", file=sys.stderr)
        return 1
