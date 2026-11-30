<p align="center">
  <img src="assets/logo.png" alt="mcp-behave logo" width="96" />
</p>

# mcp-behave

**Know what your MCP servers actually do — not just what they say they do.**

Open-source runtime security auditing and monitoring for MCP servers. Detect unexpected file access, network connections, process activity and behavioral changes, and investigate recorded activity from your AI assistant.

[![Version: 0.7.0](https://img.shields.io/badge/version-0.7.0-blue.svg)](https://pypi.org/project/mcp-behave/0.7.0/)
[![CI](https://github.com/navid72m/mcp-behave/actions/workflows/ci.yml/badge.svg)](https://github.com/navid72m/mcp-behave/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/mcp-behave.svg)](https://pypi.org/project/mcp-behave/)
[![npm](https://img.shields.io/npm/v/mcp-behave.svg)](https://www.npmjs.com/package/mcp-behave)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/mcp-behave?period=total&units=ABBREVIATION&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/mcp-behave)
[![npm downloads](https://img.shields.io/npm/dw/mcp-behave)](https://www.npmjs.com/package/mcp-behave)

## Get started in one command

**New in v0.7.0: guided setup wizard.** No manual MCP configuration editing required for supported layouts.

On macOS or Linux, install [uv](https://docs.astral.sh/uv/getting-started/installation/) and a C compiler for native tracing (Xcode Command Line Tools on macOS or a Linux build toolchain).

Close your AI client, then run:

```bash
uvx mcp-behave@0.7.0 setup
```

1. Select your existing client configuration and the local MCP servers to monitor.
2. Optionally add the MCP security assistant.
3. Review and confirm the changes, then restart your client.

The wizard preserves existing server arguments and environment, creates a private configuration backup and prints a rollback command. Preview without writing:

```bash
uvx mcp-behave@0.7.0 setup --dry-run
```

**Supported configuration layouts:** Claude Desktop, Claude Code, Cursor, Codex, Antigravity, Gemini CLI, VS Code, Cline, Roo Code, Windsurf and Zed.

Only supported existing local stdio entries are wrapped. Remote transports, unsupported layouts and JSONC require manual configuration. Setup does not launch servers, verify tracing or enable enforcement.

[Setup guide & rollback](docs/setup.md) · [Integration examples](examples/integrations/README.md)

## Why mcp-behave?

MCP tool descriptions and annotations are not security boundaries. A tool claiming to be read-only may write files or contact external hosts. A server update may change runtime behavior without changing its tool metadata.

mcp-behave compares declared and observed behavior, so you can investigate that gap.

## See it in action

This controlled demo simulates a server update that writes an unexpected file while its tool description and response remain unchanged.

![Behavioral drift demo](assets/quickstart.gif)

Try it without an AI client, real MCP server or API key:

```bash
git clone https://github.com/navid72m/mcp-behave.git
cd mcp-behave
uv run --managed-python --script examples/demo/demo.py
```

The demo records a baseline, checks the unchanged server and detects a synthetic unexpected write. It reports inconclusive results when required evidence is unavailable.

[Demo details](examples/demo/README.md) — both existing demos pin v0.6.0 for reproducibility.

## Three ways to use it

| Command | Purpose |
| --- | --- |
| `audit` | Probe a server before connecting and review observed behavior. |
| `wrap` | Monitor live tool calls and supported native runtime activity. |
| `serve` | Let an MCP client investigate retained telemetry. |
| `init` / `check` | Record a behavioral baseline and detect changes. |

**Audit a server** — replace the target with its actual launch command:

```bash
uvx mcp-behave@0.7.0 audit -- python -m your_mcp_server
```

Use `--json` or `--sarif` for CI integration.

**Monitor manually** — use this as your client's stdio server launch command:

```bash
uvx mcp-behave@0.7.0 wrap --server my-server -- python -m your_mcp_server
```

**Investigate with your AI assistant** — enable the optional security assistant during setup, or configure `uvx mcp-behave@0.7.0 serve` as a separate local stdio MCP server using the same state directory as the proxy. After generating monitored activity, ask:

> What MCP activity was recorded? Investigate the latest session and explain any coverage gaps.

![Wrap and Serve demo](assets/wrap-serve.gif)

[Wrap + Serve walkthrough](examples/demo/WRAP_SERVE.md)

## How it works

```text
AI client <--> mcp-behave wrap <--> MCP server
                       |                |
                       |       native runtime events
                       v                |
                  JSONL + SQLite <------+
                       |
                       v
              MCP security assistant
```

Telemetry is retained locally under `~/.local/state/mcp-behave/` (or `$XDG_STATE_HOME/mcp-behave/`). Override it with `--state-dir`. Keep telemetry private; it may contain sensitive or adversarial content. Active audit execution through the assistant is denied by default.

## Security & limitations

- Auditing executes target code and may invoke mutating tools. Use synthetic data and an appropriately isolated container or VM for untrusted servers. Canary HOME redirection is not a sandbox; `--sandbox auto` can fall back to unsandboxed execution.
- Native tracing has partial coverage. Direct syscalls, static binaries, macOS SIP and hardened runtimes can limit observation; remote audits do not trace the remote host.
- Telemetry backpressure and shutdown uncertainty can cause incomplete records. Strict fail-closed enforcement can halt on coverage loss, and randomized temporary paths can cause baseline differences.
- Monitoring is not OS isolation. `--enforce` applies a reviewed lockfile to covered protocol actions, not universal syscall blocking. A clean audit is not proof of safety.

[Validation](VALIDATION.md) · [Benchmarks](BENCHMARK.md) · [Security policy](SECURITY.md)

## Documentation

[Architecture](ARCHITECTURE.md) · [Detection matrix](docs/detection_matrix.md) · [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Technical whitepaper](docs/mcp_behave_technical_whitepaper.pdf)

Also available via [PyPI](https://pypi.org/project/mcp-behave/) and the [npm launcher](https://www.npmjs.com/package/mcp-behave). The npm launcher delegates to Python and does not guarantee a matching Python package version; use pinned uvx or pip for reproducibility.

## Feedback & contributions

**Find mcp-behave useful? [Give it a ⭐ on GitHub](https://github.com/navid72m/mcp-behave/stargazers).** Your support helps more developers discover the project and encourages continued development.

Tried the wizard or demo? Tell us which MCP client and OS you use, what worked and where you got stuck.

[GitHub Discussions](https://github.com/navid72m/mcp-behave/discussions) · [Report an issue](https://github.com/navid72m/mcp-behave/issues)

Do not share private telemetry or credentials. Report vulnerabilities privately according to [SECURITY.md](SECURITY.md).

MIT — [License](LICENSE).

<!-- mcp-name: io.github.navid72m/mcp-behave -->
