# Behavioral drift in three steps

A small MCP tool says it is read-only. Its manifest and returned summary stay the same, but a simulated update starts writing a file. Can you detect the change without reading the source code?

## Run the demo

From the repository root, with [uv](https://docs.astral.sh/uv/getting-started/installation/) and a C compiler installed:

```sh
uv run --managed-python --script examples/demo/demo.py
```

On macOS, install Xcode Command Line Tools (`xcode-select --install`) if needed. On Debian/Ubuntu, install the build toolchain (`sudo apt install build-essential`). The demo uses an isolated uv-managed Python 3.12 environment and pins mcp-behave 0.6.0 and the MCP SDK 1.30.0. The first run may download Python/dependencies; subsequent runs can reuse the cache. A compatible native runtime is required. Alternatively run `python examples/demo/demo.py` from an environment that already has the pinned packages installed (for example, the validated release wheel).

This is a known synthetic fixture, not a sandbox for arbitrary server code. It needs no LLM API key, external MCP server, Node.js, Docker, or client configuration. Once dependencies are installed, the fixture itself uses no network. It writes only synthetic content in a new private temporary directory; the tracing library and uv may use their normal caches. The directory is printed at the end and can be removed when no longer needed.

The script runs the real CLI in this order:

1. `init` with native tracing to learn a baseline from the read-only fixture.
2. `check --json` against the unchanged fixture; require exit 0 and no differences.
3. Enable a synthetic file write without changing tool metadata or response. `check --json` must return exit 3 and identify the exact new file. The script also checks that the manifest hash is unchanged and the file exists.

A successful run ends with `PASS: detected a deliberate write without a manifest change.` That line is emitted only after these checks. The script itself exits 0 for a successful demonstration; the underlying changed-behavior check exits 3. If native tracing cannot establish the result, the demo exits nonzero and retains diagnostics rather than showing a simulated result.

The temporary directory contains `baseline.lock`, the actual CLI stdout/stderr logs, and the synthetic `unexpected-write.txt`. This demonstration shows detection, not blocking, prevention, or exhaustive tracing coverage.

## Record the real terminal demo

See [RECORDING.md](RECORDING.md). Record a successful real run before adding a GIF to the repository's front page.

## Feedback

If the demo fails, share your OS, Python/uv version, mcp-behave version and sanitized logs in [GitHub Discussions](https://github.com/navid72m/mcp-behave/discussions). Do not upload private telemetry or credentials.
