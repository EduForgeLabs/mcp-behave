# Changelog

All notable changes to `mcp-behave` are documented in this file.

## [0.6.0] - Unreleased

### MCP Security Assistant

- Added four read-only runtime telemetry investigation tools, bringing the MCP interface to seven tools.
- Added server discovery, security overviews, session summaries and paginated runtime event queries.
- Introduced bounded, read-only SQLite access with operator-controlled disclosure of runtime details.
- Added parameter descriptions, validation constraints and MCP tool annotations.

### Security Hardening

- Removed implicit execution authorization from project-local configuration files.
- Added default-denied remote endpoint and custom configuration path authorization.
- Sanitized configuration scan results to avoid exposing raw credentials and command arguments.
- Distinguished JSON-RPC errors from actual MCP tool execution outcomes.
- Required explicit operator acknowledgement for unauthenticated HTTP transports.

### Validation

- 557 macOS regression tests passed.
- 26 focused MCP server and telemetry tests passed.
- Existing runtime proxy, native tracers, enforcement engine and database schema remain unchanged.

### Limitations

- Telemetry queries describe retained records, not guaranteed complete runtime history.
- Historical telemetry cannot establish actual tool execution success from JSON-RPC response status alone.
- Native runtime visibility depends on platform and tracing coverage.

## [0.5.8] - Unreleased (Release Candidate)

A security correctness, telemetry attribution, and probe-coverage release candidate prepared on `release/v0.5.8` (not yet published).

### Telemetry & Attribution Correctness
- **Native Telemetry Loss Propagation (`src/mcp_behave/attribution.py`, `src/mcp_behave/wrap.py`)**: `AttributionEngine` now intercepts `KIND_TELEMETRY_DROP` markers via `_record_telemetry_loss_locked()` / `record_telemetry_loss()`, preserving original `telemetry_drop` events without buffering them as tool syscalls or evaluating policies against them, accumulating exact dropped-record counts, emitting rate-limited `attribution_gap` (`attribution_incomplete`) events, and keeping `_telemetry_gap_active` sticky across subsequent calls and `on_protocol_resync()` boundaries.
- **Native Loss-Marker Ordering (`src/mcp_behave/linux_tracer.c`, `src/mcp_behave/macos_tracer.c`)**: Flushed pending `! DROPPED <count>` markers *before* sending the next recovered syscall record in `emit()`, and prevented duplicate `! DROPPED` emission in macOS `mcpbehave_fini()`.
- **Shutdown Gap Persistence (`src/mcp_behave/tracer_server.py`, `src/mcp_behave/telemetry.py`, `src/mcp_behave/wrap.py`)**: Isolated `recvfrom()` vs. callback errors in `TracerServer.drain_once()` (`last_drain_error`), added reserved `_critical_pending` storage via `TelemetryStore.record_critical()`, and recorded structured shutdown `attribution_gap` reasons (`shutdown_drain_budget_exhausted`, `shutdown_drain_failed`, `shutdown_drain_skipped`, `shutdown_unverified_empty_socket`) without inventing dropped-record counts.

### Schema-Aware & Fixture-Assisted Probing
- **Generic Schema & Context Probing (`src/mcp_behave/probe.py`)**: Added local `#/$defs` / `#/definitions` `$ref` resolution with cycle/depth bounds, `allOf` merging, nested `object`/`array`/`minItems`/`maxItems`/`minimum`/`maximum`/`minLength`/`maxLength`/`const` synthesis, `validate_args_against_schema()` pre-call validation, distinct directory vs. `files_by_ext` entity pools with symlink/traversal containment checks, filename-keyed output harvesting, and `"invalid arguments for "` validation-rejection classification.
- **Explicit Probe Profiles (`src/mcp_behave/cli.py`, `src/mcp_behave/probe.py`, `src/mcp_behave/report.py`)**: Added `--probe-profile` and `--allow-mutating-profile` with strict pre-launch validation, mutation authorization enforced across `setup`, `tools`, and `negative_cases`, and separate reporting of automatic vs. profile-assisted coverage.

### Detection Precision
- **Sensitive-Path Dependency Precision (`src/mcp_behave/analyze.py`)**: Refined `is_sensitive_path()` so installed source/module files under intermediate `credentials/` directories (e.g., `@azure/identity/.../credentials/*.js`) are not flagged, while credential files (`credentials.json`, `.env`, `.aws/credentials`, SSH keys, extensionless secrets) remain detected. Eliminated `24/24` DBHub `HIGH` false positives.
- **MCP02 Dynamic-Response Precision (`src/mcp_behave/report.py`)**: Reclassified cross-round dynamic counter/introspection output changes (with identical JSON structure or introspection names, zero OS side effects, and no new URLs/injection/error-flips) to `INFO`, eliminating `memory_health`, `list_searches`, and `get_usage_stats` `HIGH` false positives while preserving same-round and side-effect escalation alerts.

### Release Engineering
- **Two-Workflow Artifact Promotion (`.github/workflows/release-candidate.yml`, `.github/workflows/publish.yml`, `RELEASE_CHECKLIST.md`)**: Separated candidate building (`workflow_dispatch`-only, `contents: read`) from manual owner-approved publication (`verify-candidate` SHA-256 + provenance gate, no artifact rebuilds).

### Known Limitations
- **Unstable `init`/`check` Baselines on Stateful/Temp-Writing Targets**: `Qdrant`, `MCP Memory Service`, `Desktop Commander`, and `Excel` (now executing `15/46` tools including `openpyxl` temp writes) emit randomized temp/cache writes across runs; use `--scorecard` or `wrap --enforce` where baselines are noisy.
- **VBA Macro Fixture Limitation**: `excel-mcp-server` `read_vba` returns `"This workbook contains no VBA macros."` on macro-free `.xlsx` fixtures (`45/46` profile-assisted coverage).
- **Independent Codex Review Pending**: Codex CLI usage quota is currently exhausted until `2026-11-30 14:46`; independent review and protected GitHub environment setup (`npm`, `mcp-registry`) are required before publication.

## [0.5.7] - 2026-11-26

An adoption and CI compatibility release addressing blockers discovered during real-world external MCP server evaluations.

### Behavioral Baseline & CI Compatibility
- **Structured Python Atomic Bytecode Identities (`src/mcp_behave/lockfile.py`)**: Added `classify_baseline_write()` and `baseline_behavior.files_written_typed` (`{"kind": "literal" | "pyc_atomic_temp", "path": ...}`) so CPython `importlib._write_atomic` temporary `.pyc.<digits>` writes match across `mcp-behave init` and `mcp-behave check` without conflating them with direct `.pyc` writes.
- **Strict Typed Baseline Validation (`src/mcp_behave/lockfile.py`)**: Added `_parse_typed_files_written()` to validate `files_written_typed` containers, entry objects, supported `kind` values (`literal`, `pyc_atomic_temp`), and non-empty `path` strings before target execution—rejecting malformed typed baselines with an explicit `stderr` diagnostic and nonzero exit (`2`) without falling back to legacy comparison.
- **ASCII-Only Temporary Filename Matching (`src/mcp_behave/lockfile.py`)**: Restricted `.pyc.<digits>` matching to `\A(.*/__pycache__/[^/]+\.pyc)\.[0-9]+\Z` so Unicode digits and trailing newlines do not match `pyc_atomic_temp`.
- **Clean Machine-Readable Stdout (`src/mcp_behave/probe.py`)**: Routed `[probe]` progress and diagnostic messages to `stderr` so `--json`, `--sarif`, and `check --json` emit strictly valid JSON/SARIF on `stdout`.
- **External Baseline Stability**: Verified `mcp-behave init` -> `mcp-behave check` stability (0 false-positive diffs) against **Excel MCP Server (`v2.3.7`)** and **MotherDuck MCP (`v1.1.1`)** in isolated `--network none` containers.

### Tracer & Shutdown Semantics
- **Zero-Length Datagram Handling (`src/mcp_behave/tracer_server.py`)**: Fixed `TracerServer.drain_once()` so zero-length `SOCK_DGRAM` packets do not terminate draining prematurely while queued `! DROPPED` loss markers remain; `drain_once()` returns `True` only when `BlockingIOError` is reached.

### Documentation & Release Pipeline
- **`SECURITY.md`**: Clarified that default host execution uses canary `$HOME` redirection and environment scrubbing rather than OS/container sandboxing, which requires `--sandbox`.
- **`.github/workflows/publish.yml`**: Removed npm publish error suppression (`|| echo ...`) and failed-on-timeout instead of proceeding when npm/PyPI registry replication polling times out.

### Known Limitations
- **Qdrant MCP (`v0.9.0`) `init`/`check` Instability**: Remains unstable (`check` exits `3`) because `onnxruntime` writes to randomized `mcp_behave_canary_home_*` paths and relative `deviceid.tmp.<uuid>` / `/tmp/<rand>` paths; `canary_home` normalization was intentionally omitted because `trace.log` cannot establish runtime symlink containment.
- **Legacy Lockfiles**: Older lockfiles lacking `files_written_typed` retain strict literal path comparisons and may require reviewed regeneration via `mcp-behave init`.
- **Tracer Startup Bursts & Shutdown Uncertainty**: Native tracer startup `import` bursts can still trigger `EAGAIN` `telemetry_drop` events, and `mcp-behave wrap` conservatively preserves the shutdown unread-datagram uncertainty warning.
- **Scope of External Evaluations**: Phase 1 evaluations (Excel MCP Server, MotherDuck MCP, Qdrant MCP) demonstrate CI compatibility and runtime observation; they do not establish comprehensive security guarantees for those servers.
- **Performance Benchmarks**: No performance or endurance benchmarks were repeated for `v0.5.7`; benchmark figures in `README.md` and `BENCHMARK.md` are measurements of `v0.5.6`.

## [0.5.6] - 2026-11-26

### Performance
- **Inline Enforcement & Redaction (`src/mcp_behave/enforce.py`)**: Replaced redundant prefilter regex scans and unnecessary recursive redaction traversals with Unicode-safe (`str.casefold()`) necessary-substring gates for `SECRET_RULES`. Verified in 10-repetition paired concurrent `--enforce --redact` comparison against `v0.5.5` (`n=200`, `c=16`, native macOS tracer active): median throughput improved `6.8x` (`185.4 -> 1266.2` RPS), `p50` improved `9.5x` (`95.062 -> 10.003` ms), and `p95` improved `8.0x` (`167.835 -> 20.851` ms).

### Security & Reliability
- **Conservative Attribution (`src/mcp_behave/attribution.py`, `src/mcp_behave/protocol.py`)**:
  - Preserved evicted `readOnlyHint` / `openWorldHint` policy awareness across all active-call counts (`0`, `1`, `>1`) with sticky session-level uncertainty flags (never restored by TTL expiry alone) and candidate preservation across same-category deduplication.
  - Propagated unparseable JSON-RPC frames, unsupported top-level/batch items, and monitor `queue.Full` drops into `AttributionEngine`, downgrading events and derived policy findings to `correlated` with uncertain alert wording and requiring `on_protocol_resync(trusted_boundary=True)` with zero active calls to recover.
- **Large-Message Manifest & Batch Secret Attribution (`src/mcp_behave/protocol.py`)**:
  - Removed the 4 KiB prefix literal check; `initialize`, `tools/list`, and server list-changed notifications dispatch structurally from parsed envelopes regardless of key order or JSON escapes.
  - Scanned `> 64 KiB` JSON-RPC batches per parsed item (`O(N)` total) rather than scanning the entire batch buffer per item, preventing cross-item secret misattribution and detecting plain + `\uXXXX`-escaped secrets consistently across small and large single messages.
- **Bounded Runtime State & Tracer Capacity (`src/mcp_behave/manifest.py`, `src/mcp_behave/attribution.py`, `src/mcp_behave/tracer_server.py`)**:
  - Bounded `ManifestTracker._observed_client_int_ids` (`1,024`) and `_observed_client_prefixes` (`256`) while preserving monotonic `_max_client_int_id`.
  - Enforced `O(1)`-amortized `max_tracked_pids` (`4,096`) across both `READY` and `X` paths and all auxiliary PID maps (`_instrumented_times`, `_ready_counts`, `_spawn_counts`), with explicit `pid_tracking_degraded` / `tracer_coverage_limited` reporting.
- **Telemetry Rotation, Active-File Protection & Retention (`src/mcp_behave/telemetry.py`)**:
  - Added configurable JSONL rotation (`--max-jsonl-bytes`, `--max-jsonl-backups`), periodic retention (`--retention-interval`), logical SQLite row limits (`--max-sqlite-events`), and WAL checkpointing.
  - Protected open active JSONL files across concurrent stores with non-blocking POSIX `fcntl.flock`, verified `(st_dev, st_ino)` identity before rotation and flushing, closed raw descriptors on stream-open failure, and fixed the SQLite `WHERE id < (...)` off-by-one pruning boundary.

### Operational Validation & Limitations
- **Validation (`benchmarks/results/v0.5.6/`)**: Passed 5-minute lossless (`VERIFIED` exact identity reconciliation in JSONL & SQLite) and 5-minute bounded-storage soaks on both macOS arm64 (`macos_dyld`) and Linux aarch64 Docker (`linux_ld_preload`), plus a 1-hour bounded-retention macOS endurance soak (`101,052` ok, `0` failures/timeouts, `2,833` secrets verified, `0` leaks, `567` disconnect checks passed, peak RSS `81.55 MiB`, `19` FDs).
- **Accepted Limitations**: Best-effort `PID`-only identity (`best_effort_pid_only`), sticky session-level attribution uncertainty on gaps/evictions, logical SQLite row caps without automatic `VACUUM`, `UNVERIFIED` full-run completeness under bounded retention, ARM64 container Linux validation, and point-in-time `ps` orphan checks.
