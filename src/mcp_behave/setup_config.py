"""Configuration adapters for the opt-in setup wizard (not the legacy installer)."""
from __future__ import annotations

import json
import math
import os
import platform
from pathlib import Path

from .install import ConfigTarget, get_client_config_targets


class SetupError(Exception):
    """A configuration was not safely eligible for setup."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SetupError("Duplicate JSON keys; refusing to rewrite configuration.")
        result[key] = value
    return result


def _invalid_constant(_):
    raise SetupError("Non-standard JSON constant; refusing to rewrite configuration.")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise SetupError("Non-finite JSON number; refusing to rewrite configuration.")
    return number


class JsonAdapter:
    def parse(self, raw: bytes) -> tuple[dict, str]:
        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_pairs,
                              parse_constant=_invalid_constant, parse_float=_finite_float)
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise SetupError("Expected strict UTF-8 JSON; JSONC/comments are not supported. Use a dedicated strict JSON MCP config or configure manually.") from exc
        if not isinstance(data, dict):
            raise SetupError("Expected a JSON object.")
        keys = [k for k in ("mcpServers", "servers", "context_servers") if k in data]
        if len(keys) != 1 or not isinstance(data[keys[0]], dict):
            raise SetupError("Expected exactly one top-level mcpServers, servers or context_servers object.")
        return data, keys[0]

    def render(self, raw: bytes, updated: dict, key: str, wrapped: list[str], assistant: str | None) -> bytes:
        return (json.dumps(updated, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


class TomlAdapter:
    @staticmethod
    def _document(raw: bytes):
        try:
            import tomlkit
        except ImportError as exc:
            raise SetupError("Codex TOML support requires tomlkit; sync the project dependencies with uv sync.") from exc
        try:
            return tomlkit.parse(raw.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError, tomlkit.exceptions.TOMLKitError) as exc:
            raise SetupError("Invalid UTF-8 TOML; refusing to rewrite configuration.") from exc

    def parse(self, raw: bytes) -> tuple[dict, str]:
        data = self._document(raw).unwrap()
        # A valid existing Codex config can have no MCP table yet. Only an
        # explicit assistant addition will create that table.
        if "mcp_servers" in data and not isinstance(data["mcp_servers"], dict):
            raise SetupError("Expected mcp_servers to be a TOML table.")
        data.setdefault("mcp_servers", {})
        return data, "mcp_servers"

    def render(self, raw: bytes, updated: dict, key: str, wrapped: list[str], assistant: str | None) -> bytes:
        import tomlkit
        doc = self._document(raw)
        try:
            if key not in doc:
                doc[key] = tomlkit.table()
            for name in wrapped:
                entry = doc[key][name]
                # Change only launcher fields, preserving all other TOML items,
                # including comments, cwd, environment, timeouts, tool policies.
                for field in ("command", "args"):
                    entry[field] = updated[key][name][field]
            if assistant:
                doc[key][assistant] = updated[key][assistant]
            output = doc.as_string().encode("utf-8")
            actual, _ = self.parse(output)
            if actual != updated:
                raise SetupError("TOML round-trip changed unrelated values; refusing to write.")
            return output
        except (KeyError, TypeError, ValueError, RecursionError, tomlkit.exceptions.TOMLKitError) as exc:
            raise SetupError("Unsupported TOML layout; refusing to rewrite configuration.") from exc


def adapter_for(path: Path | None = None):
    if path is not None and path.suffix.lower() == ".toml":
        return TomlAdapter()
    # Preserve existing --config support for extensionless strict JSON files.
    return JsonAdapter()


CLIENTS = ("claude", "cursor", "claude-code", "codex", "antigravity", "agy",
           "gemini", "vscode", "cline", "roo", "windsurf", "zed")


def discover_targets(client: str = "all", *, home: Path | None = None,
                     workspace: Path | None = None) -> list[ConfigTarget]:
    """Known user/workspace locations; caller filters to existing ordinary files.

    Do not recursively scan projects, plugin caches, OAuth stores or managed
    enterprise configuration. The legacy install/status commands remain unchanged.
    """
    home = home or Path.home()
    workspace = workspace or Path.cwd()
    client = "antigravity" if client == "agy" else client
    result = []
    if client in ("all", "claude", "cursor", "claude-code"):
        result.extend(get_client_config_targets(client_filter=client, workspace=workspace))

    def add(client_id, label, path, key="mcpServers"):
        if client in ("all", client_id):
            result.append(ConfigTarget(client_id, label, path, key))

    def env_path(name, default):
        return Path(os.environ.get(name) or default).expanduser().absolute()

    xdg = env_path("XDG_CONFIG_HOME", home / ".config")
    codex_home = env_path("CODEX_HOME", home / ".codex")
    gemini_home = env_path("GEMINI_HOME", home / ".gemini")
    add("codex", "Codex (user)", codex_home / "config.toml", "mcp_servers")
    add("codex", "Codex (project)", workspace / ".codex/config.toml", "mcp_servers")
    add("antigravity", "Antigravity / AGY (user)", gemini_home / "config/mcp_config.json")
    add("antigravity", "Antigravity / AGY (project)", workspace / ".agents/mcp_config.json")
    add("antigravity", "Antigravity (legacy IDE)", home / ".gemini/antigravity/mcp_config.json")
    add("gemini", "Gemini CLI (user)", home / ".gemini/settings.json")
    add("gemini", "Gemini CLI (project)", workspace / ".gemini/settings.json")
    code_user = ((home / "Library/Application Support") if platform.system() == "Darwin" else xdg) / "Code/User"
    add("vscode", "VS Code (user)", code_user / "mcp.json", "servers")
    add("vscode", "VS Code (project)", workspace / ".vscode/mcp.json", "servers")
    add("vscode", "Copilot (user)", env_path("COPILOT_HOME", home / ".copilot") / "mcp-config.json")
    add("vscode", "Copilot (project)", workspace / ".mcp.json")
    storage = code_user / "globalStorage"
    add("cline", "Cline (VS Code)", storage / "saoudrizwan.claude-dev/settings/cline_mcp_settings.json")
    add("roo", "Roo Code (VS Code)", storage / "rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json")
    add("roo", "Roo Code (project)", workspace / ".roo/mcp.json")
    add("windsurf", "Windsurf", home / ".codeium/windsurf/mcp_config.json")
    add("zed", "Zed (user)", xdg / "zed/settings.json", "context_servers")
    add("zed", "Zed (project)", workspace / ".zed/settings.json", "context_servers")
    return result
