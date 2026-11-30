# Wrap + Serve: investigate a real MCP tool call

This companion demo launches a synthetic fixture through `wrap`, calls its read-only document tool using the MCP Python SDK, then launches `serve` and queries the retained telemetry through MCP. It needs no AI client, API key or real data. It uses the existing `demo.py` fixture and a private temporary state directory. Native tracing is platform-dependent; a missing native write is reported as inconclusive, not proof of safety. The script verifies the actual client result separately from the recorded JSON-RPC envelope. It does not enable enforcement.

```bash
uv run --managed-python --script examples/demo/wrap_serve.py
```

Requirements: uv, compatible macOS/Linux, C compiler. First run may download Python and dependencies. The script opts into runtime details only for its synthetic data. It retains the actual assistant results and stderr logs in the printed temporary directory; remove that directory when finished. This is a direct MCP client harness, not a language-model conversation.

## Record a terminal GIF

Run the demo once outside recording. If it reports an inconclusive protocol check, diagnose the retained logs before recording. If native evidence is missing, do not present the run as proof of native file-write detection.

```bash
brew install asciinema agg
asciinema rec -c 'uv run --managed-python --script examples/demo/wrap_serve.py' /tmp/mcpb-wrap-serve.cast
agg --font-size 18 --speed 0.6 --last-frame-duration 5 /tmp/mcpb-wrap-serve.cast assets/wrap-serve.gif
```

Use a compact terminal window, around 100 columns. Inspect the GIF before committing, and add `![Wrap and Serve demonstration](assets/wrap-serve.gif)` below the assistant section of the root README only after the real recording exists. Do not share private logs or credentials.

## Record a real AI client (optional, 45–60 seconds)

Use a trusted local MCP client and the synthetic filesystem example in the root README. Add both the wrapped filesystem server and the assistant, using the same state directory. Enable `--include-runtime-details` on **the assistant only** if recording selected paths or tool names; do not use production telemetry. Restart the client.

| Time | Show |
| --- | --- |
| 0–10 seconds | The `wrap` launch configuration; explain that it sits between the client and server. |
| 10–25 seconds | Ask the filesystem tool to create a harmless test file under `/tmp/mcpb-demo-files`. |
| 25–45 seconds | Ask the assistant to list recorded servers, investigate the latest `filesystem-demo` session, and explain any native file writes and coverage gaps. |
| 45–60 seconds | Show actual returned evidence and its confidence. Invite viewers to try the quick start and report friction. |

Keep the video honest about missing data. Do not imply monitoring blocked the write, that all native actions were observed, or that an absence of alerts means the server is safe. Remove the test configuration entries and synthetic data after recording.
