# Guided setup (development preview)

The `setup` command configures monitoring for selected existing local stdio MCP servers and optionally adds the local security assistant in the same client configuration. It is a configuration wizard, not a native tracing test, an active audit or a sandbox. No server is started during setup.

## Try the wizard from a checkout

On macOS or Linux, install [uv](https://docs.astral.sh/uv/getting-started/installation/) and the native tracer prerequisites described in the README. From the repository root:

```bash
uv run mcp-behave setup --dry-run
uv run mcp-behave setup
```

The first command previews changes without writing files. The second asks you to select a configuration, select individual servers, opt into the security assistant and confirm the write. Close the client before applying changes. Restart it once, invoke a controlled tool call, and ask the assistant:

> What MCP activity was recorded? Investigate the latest session and explain any coverage gaps.

Check recorded evidence before trusting findings. Configuration success does not imply the target launched successfully or native tracing was available. The wizard only checks whether a compiler is discoverable; it does not build or inject a tracer. GUI clients can have a different PATH from your terminal. You may need to use absolute target executable paths or configure the client's PATH manually.

The published `uvx mcp-behave setup` command will work only once a version containing the wizard is released. Until then use the checkout command above. New client entries prefer the absolute path to `uvx` with the current package version pinned; that version must be publicly available and compatible. When `uvx` is not found, the wizard uses the current Python interpreter with `-m mcp_behave.cli`; keep that installation and virtual environment available. Known ephemeral uv cache interpreters are refused when uvx is not discoverable.

## Explicit selections

One existing config file per invocation. Setup supports the following local client configuration layouts. Only existing files are shown; user/project scope, profile precedence and client trust rules are controlled by the client, not by setup. Select the exact file with `--config PATH` if more than one candidate exists.

| Client (`--client`) | User configuration (defaults) | Project configuration |
| --- | --- | --- |
| `claude` | Claude Desktop config | — |
| `cursor` | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| `claude-code` | `~/.claude/mcp.json`, `~/.claude.json` (top-level only) | — |
| `codex` | `~/.codex/config.toml` (or `$CODEX_HOME/config.toml`) | `.codex/config.toml` |
| `antigravity` / `agy` | `~/.gemini/config/mcp_config.json` (or `$GEMINI_HOME/config/mcp_config.json`); legacy IDE path also checked | `.agents/mcp_config.json` |
| `gemini` | `~/.gemini/settings.json` | `.gemini/settings.json` |
| `vscode` | VS Code `User/mcp.json` and Copilot `~/.copilot/mcp-config.json` | `.vscode/mcp.json`, `.mcp.json` |
| `cline` | VS Code Cline extension storage | — |
| `roo` | VS Code Roo extension storage | `.roo/mcp.json` |
| `windsurf` | `~/.codeium/windsurf/mcp_config.json` | — |
| `zed` | `~/.config/zed/settings.json` (or `$XDG_CONFIG_HOME/zed/settings.json`) | `.zed/settings.json` |

References: [Codex MCP](https://developers.openai.com/codex/mcp), [Antigravity MCP](https://antigravity.google/docs/cli/mcp/), [Gemini CLI MCP](https://geminicli.com/docs/tools/mcp-server/), [VS Code MCP configuration](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [Zed MCP](https://zed.dev/docs/ai/mcp).

JSON configurations must be strict UTF-8 JSON with exactly one existing `mcpServers`, `servers`, or `context_servers` object. JSONC (comments/trailing commas), nested Claude Code project definitions, other editor profiles, managed/plugin configs, and remote transports are not automatically migrated. Open the client's MCP settings to find the exact file; use `--config` for a supported layout, or configure manually. Do not convert a JSONC settings file just to use setup. Codex TOML may omit `mcp_servers` if adding only the assistant. TOML uses `tomlkit` for minimal edits and verifies a semantic round trip. Changes are restricted to launcher fields and an explicitly requested new assistant entry; unrelated TOML settings and comments are retained where possible. Rollback restores original bytes.

```bash
uv run mcp-behave setup --client codex --dry-run
uv run mcp-behave setup --client agy --dry-run
# Or use a specific existing configuration file:
uv run mcp-behave setup --config ~/.codex/config.toml --dry-run
```

```bash
uv run mcp-behave setup --client claude --server filesystem --assistant --dry-run
uv run mcp-behave setup --client claude --server filesystem --assistant
```

If several matching config files exist, select the exact one with `--config PATH`. For non-interactive use, review the dry run first, then repeat the explicit selection with `--yes`. Repeat `--server` for additional targets. Use `--no-assistant` to suppress the assistant prompt. An assistant-only setup is supported with `--assistant` and no selected servers.

Newly wrapped servers and the new assistant receive the same absolute state directory. It defaults to the wizard's `$XDG_STATE_HOME/mcp-behave` or `~/.local/state/mcp-behave`; override with `--state-dir`. Existing integrations are left intact, including existing enforcement options and state directories. An existing assistant with different settings is never replaced automatically. If you use the same state directory across clients, distinguish servers with unique configured names. Remote, disabled, malformed and recognized mcp-behave entries are excluded from new wrapping; only server names consisting of letters, digits, dots, underscores or hyphens (up to 128 characters) are supported. Review scripts or shell wrappers manually if they hide nested launchers.

The wizard preserves unrelated configuration values and original server arguments and environment. JSON formatting is normalized; comments, duplicate keys and non-finite numbers are rejected. TOML edits use a formatting-aware parser. Both `disabled: true` and `enabled: false` entries are skipped. New monitoring is not enforcement or OS isolation. The assistant uses local stdio, omits detailed runtime fields by default and explicitly sets the existing active-execution allowlist variables to deny execution (subject to the client's handling of environment variables). The wizard does not print target argv or environment values. Config paths and server names are displayed; don't put credentials in those fields.

## Recovery

The wizard creates a fresh adjacent backup with mode 0600 before replacing a configuration. The updated configuration is also private (0600). Use the rollback command printed after setup, with the same setup-enabled installation:

```bash
uv run mcp-behave setup --config /path/to/client.json --rollback /path/to/exact-backup.bak --dry-run
uv run mcp-behave setup --config /path/to/client.json --rollback /path/to/exact-backup.bak
```

Rollback restores original file bytes and refuses if the current config no longer matches the post-setup snapshot. If the client changed the file, merge the backup manually rather than overwriting unrelated edits. Backups can contain secrets: keep them private and remove them when no longer required. Rollback does not delete telemetry. Setup operates on trusted user-owned local files and uses an atomic replacement plus stale-file checks; these are not a defense against a malicious concurrent local process. Close the client before applying or restoring changes.

## Validate before releasing

Refresh the dependency lock with `uv lock` and run the tests with project dependencies installed. The new adapters are configuration-level integrations; real client startup and tracing must be verified separately:

```bash
uv run --extra test pytest -q tests/test_setup.py tests/test_setup_clients.py tests/test_install.py
uv run --extra test pytest -q
```

Exercise actual Claude Desktop and Cursor configurations with synthetic fixtures on macOS and Linux. Confirm client launch, a real wrapped tool call, retained telemetry, assistant query, no nested wrappers, a repeat setup and byte-exact rollback. Verify both a published uvx installation and a persistent Python installation, including GUI PATH resolution. Do not claim native tracing is available from setup alone.
