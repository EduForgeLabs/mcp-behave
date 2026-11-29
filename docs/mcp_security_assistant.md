# MCP security assistant — proposed v0.6.0 interface

This candidate is based on the released v0.5.8 source (`f3f506b2cf8c73f20f0cee7299fc5285ab60eedd`). It adds four read-only telemetry tools to the existing three tools. No version number has been changed. Do not publish it as v0.5.8 or v0.6.0 before review.

## Get started locally

Install this source checkout in an isolated development environment (`python -m pip install -e '.[test]'`). Use a controlled fixture and synthetic data. Wrap writes telemetry; the MCP server reads the retained SQLite records. Both processes must use the same state directory. For example, create a fixture directory and use this command as the *MCP client launch command*, not an interactive shell:

```bash
mkdir -p /tmp/mcpb-fixture
mcp-behave wrap --server filesystem --state-dir /tmp/mcpb-logs -- \
  npx -y @modelcontextprotocol/server-filesystem@2.4.1 /tmp/mcpb-fixture
```

Configure a separate MCP server entry for the security assistant. Replace the executable with an absolute path to the **local development installation** (not the published uvx version):

```json
{
  "mcpServers": {
    "mcp-behave-security": {
      "command": "/absolute/path/to/.venv/bin/mcp-behave",
      "args": ["serve", "--state-dir", "/tmp/mcpb-logs"]
    }
  }
}
```

Restart the client, use its wrapped filesystem tools and then ask: “Review the recorded security activity in the last 24 hours, find the latest filesystem session, and explain any coverage gaps.” Use the client configuration syntax appropriate to your client. With no explicit state directory, both wrap and serve use the existing XDG state directory helper (`$XDG_STATE_HOME/mcp-behave` or `~/.local/state/mcp-behave`).

For a private, trusted local client only, the operator can add `--include-runtime-details` to the assistant's launch args. This enables bounded display of selected tool names, request IDs, file targets and destinations; such fields can themselves contain private data or adversarial text. Known secret patterns and control characters are filtered on a best-effort basis; unknown credentials and prompt injection cannot be reliably removed. By default these details are omitted. Even default server/session identifiers are metadata that the operator should treat as potentially private. Never configure the assistant with real secret values as identifiers.

## Tool contract

| Tool | Inputs | Result |
|---|---|---|
| `list_monitored_servers` | `hours=24`, `limit=20` | Recorded server IDs, session/event counts and last-seen timestamps; does not imply live status |
| `get_security_overview` | `hours=24`, optional `server_id` | Counts by event kind; recorded alert/gap counts; unverified coverage |
| `get_session_summary` | Exact `server_id`, `session_id` | Retained session counts, first/last recorded timestamp, latest recorded tracing/session-end event |
| `query_runtime_events` | Optional `server_id`, `session_id`, `kind`; `hours=24`, `limit=20`, optional `before_id`, `end_ts` | Page of typed allowlisted event fields (JSON dictionary), exclusive row cursor and time bounds |
| `audit_server` | Existing arguments | Active audit of an operator-approved target; may invoke mutating tools |
| `inspect_manifest` | Existing arguments | Discovery and historical manifest comparison; launches/connects to target and can write history |
| `scan_client_configs` | Optional operator-approved custom path | Sanitized server metadata and fixed-category configuration findings |

Read-only tool responses include `status: ok`, `unavailable`, or `invalid_request`. A missing database is unavailable, not a clean report. A zero count is a zero count of **retained rows**, never a security guarantee. Find session IDs using `query_runtime_events`, then call `get_session_summary` with both identifiers. Query pages return at most 100 rows, use UTC epoch timestamps and accept a lookback of 1–744 hours. Pass back `next_before_id` and `end_ts` with identical filters and hours. Concurrent writes/retention mean pagination is not a cross-call snapshot. Individual queries use read-only SQLite mode, parameterized SQL, a short lock timeout, a progress-handler deadline, and a 64 KiB payload projection limit. SQLite may use WAL/shared-memory sidecars even for a read-only reader. The database and its directory must be trusted local operator-controlled files.

The v0.5.8 SQLite schema does **not** retain the top-level event severity or all top-level JSONL fields. The new tools do not pretend to reconstruct these. Alert counts count selected event categories (not unique incidents, harm or severity), and coverage is always `unverified`. The raw `payload_json`, commands, environment data, previews, content hashes/prefixes and arbitrary payload messages are never returned by the four new tools. Unknown event kinds are represented as `other`. Oversized/malformed payloads yield metadata without details. The system does not reconcile JSONL with SQLite or recover pruned rows. Protocol response rows expose `jsonrpc_error` (the historical payload field `is_error`, renamed at the query boundary) and `duration_ms`. For `tools/call`, `tool_outcome` is always `unknown`: a successful JSON-RPC envelope may carry an MCP tool result with `isError: true`. Do not count `jsonrpc_error: false` as a successful tool execution. Request rows do not report response outcomes. This is a deliberate query-response contract change from the initial development candidate; the database format and proxy are unchanged.

## Security and compatibility changes to the original tools

- Config scans return only metadata, fixed categories and severities, and error counts. Raw command/argument/environment values, configuration paths, findings text and errors are omitted. The config finding key now refers to the returned `server-N` identifier; `configs_found` is a count. This is a deliberate response-contract change. The existing CLI scanner is unchanged.
- A custom config path must be an existing file and explicitly allowed in the operator's `MCP_BEHAVE_ALLOWED_CONFIG_PATHS` JSON array of absolute paths. Known client configs are still scanned. This is not a filesystem sandbox or a defense against a malicious local actor racing path changes.
- Remote audit and discovery are denied unless the initial URL exactly matches `MCP_BEHAVE_ALLOWED_REMOTE_URLS` (JSON string array). URL userinfo, query strings and fragments are disallowed. This is not comprehensive SSRF protection: redirects, DNS resolution and secondary requests are not constrained by the initial URL check. Keep remote execution disabled unless the environment has independent network controls.
- Stdio execution in serve mode is denied unless authorized by the operator via `MCP_BEHAVE_ALLOWED_COMMANDS` (existing comma/colon-separated command patterns) or the explicit unsafe overrides. Automatic `.mcpbehaverc.json` discovery no longer grants serve-mode command execution, even if the environment variable is unset or empty. Set the allowlist in the MCP client launch environment, not the project being investigated. Matching is by argv tokens, with explicit globs confined to individual tokens and equal argument counts. Exact argv approval is recommended; interpreter/package arguments, globs, relative executable paths and `--allow-all-exec` can still grant arbitrary code execution. A lone `*` no longer approves arbitrary argument lists. The operator must use absolute trusted paths and a trusted environment. CLI behavior outside `serve` is unchanged.
- `audit_server` now defaults to `resolve_dns=False`. Audit/manifest responses omit `server_cmd` and avoid returning raw exception messages; known secret patterns are filtered from legacy report content on a best-effort basis. Legacy metadata, report fields and observed paths may still contain arbitrary secrets, personal data or prompt injection. Only permit these tools for explicitly approved synthetic/controlled targets. They do not gain an OS sandbox in this change. The audit timeout is per-call, not a total execution deadline; discovery timeout behavior remains inherited from the original probe implementation.
- `inspect_manifest` is no longer annotated read-only/idempotent because target startup can have side effects and the existing rug-pull check persists history. Both legacy execution tools are annotated conservatively.
- Serving over SSE or Streamable HTTP now requires `--allow-unauthenticated-http` as an explicit operator acknowledgement; the flag does not add authentication or network isolation. Prefer local stdio; do not expose this candidate to an untrusted network or multi-tenant callers.
- Pydantic parameter descriptions, examples and bounds are added. Response dictionaries retain flexible structures; fully typed output schemas are deferred until actual SDK compatibility tests are complete.

## Review and acceptance

Run from the repository root after installing the package and dependencies:

```bash
python -m pytest -q tests/test_telemetry_query.py tests/test_server.py
python -m pytest -q
```

Run on macOS and Linux. Review actual `tools/list` schemas and the real stdio test. Exercise live concurrent wrap writes and retention, missing/corrupt/busy databases, synthetic credentials in all config fields, malformed payloads, and the default-denied authorization paths. Check that no changes are needed to the runtime engine. Run the repository's existing release gate separately. This candidate must not be treated as a reviewed security release yet.
