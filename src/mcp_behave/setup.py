"""Opt-in, single-configuration MCP monitoring setup. No targets are executed."""
from __future__ import annotations

import argparse
import copy
import hashlib
import os
import platform
import re
import shlex
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .install import ConfigTarget, is_server_wrapped, wrap_server_definition
from .setup_config import CLIENTS, SetupError, adapter_for, discover_targets
from .telemetry import get_default_state_dir

ASSISTANT = "mcp-behave-security"
MAX_CONFIG = 8 * 1024 * 1024
SAFE_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")


def _read(path: Path) -> bytes:
    # Existing, owned, ordinary local files only. Never follow a final symlink.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
            raise SetupError("Configuration/backup must be a regular file owned by the current user.")
        raw = handle.read(MAX_CONFIG + 1)
    if len(raw) > MAX_CONFIG:
        raise SetupError("Configuration/backup exceeds 8 MiB.")
    return raw


def _parse(raw: bytes, path: Path | None = None) -> tuple[dict, str]:
    return adapter_for(path).parse(raw)


@dataclass(frozen=True)
class Launcher:
    command: str
    prefix: tuple[str, ...]

    def args(self, *args: str) -> list[str]:
        return [*self.prefix, *args]


def rollback_command(launcher: Launcher, path: Path, backup: Path) -> str:
    return shlex.join([launcher.command, *launcher.args('setup', '--config', str(path), '--rollback', str(backup))])


def choose_launcher() -> Launcher:
    # uvx environments may be evicted; do not persist their interpreter paths.
    uvx = shutil.which("uvx")
    if uvx:
        return Launcher(os.path.abspath(uvx), (f"mcp-behave@{__version__}",))
    executable = os.path.abspath(sys.executable)
    # Do not resolve a venv's Python symlink to its base interpreter.
    if not sys.executable or not os.path.isfile(executable):
        raise SetupError("No persistent Python launcher found. Install uv or use a persistent virtualenv.")
    # Refuse known ephemeral uv cache paths when uvx is not discoverable.
    if "archive-v0" in Path(executable).parts or "uv" in Path(executable).parts and "cache" in Path(executable).parts:
        raise SetupError("uvx not found on PATH; cannot persist a temporary Python launcher.")
    return Launcher(executable, ("-m", "mcp_behave.cli"))


def _behave_entry(definition: dict) -> bool:
    if is_server_wrapped(definition):
        return True
    command = definition.get("command", "")
    args = definition.get("args", [])
    if not isinstance(command, str) or not isinstance(args, list):
        return False
    # Never wrap a security assistant or a recognized alternative invocation.
    if Path(command).name.lower() in {"mcp-behave", "mcp-behave-server"}:
        return True
    return any(isinstance(arg, str) and (arg in {"mcp-behave", "mcp_behave.cli", "mcp_behave.server", "mcp-behave-server"}
               or arg.startswith("mcp-behave@") or arg.startswith("mcp-behave==")) for arg in args)


def skip_reason(name: str, definition: object) -> str | None:
    if name == ASSISTANT:
        return "reserved assistant entry"
    if not SAFE_ID.fullmatch(name):
        return "unsupported server identifier"
    if not isinstance(definition, dict):
        return "invalid server definition"
    if definition.get("disabled", False) is not False or definition.get("enabled", True) is not True:
        return "disabled server"
    if (any(k in definition for k in ("url", "serverUrl", "httpUrl", "server_url", "http_url", "headers", "http_headers", "env_http_headers", "bearer_token_env_var"))
            or definition.get("type", "stdio") != "stdio" or definition.get("transport", "stdio") != "stdio"):
        return "not a local stdio server"
    command, args = definition.get("command"), definition.get("args", [])
    if (not isinstance(command, str) or not command or command.strip() != command or "\x00" in command
            or not isinstance(args, list) or not all(isinstance(a, str) and "\x00" not in a for a in args)):
        return "invalid command or arguments"
    if _behave_entry(definition):
        return "existing mcp-behave integration (left unchanged)"
    return None


@dataclass
class Plan:
    path: Path
    before: bytes
    after: bytes
    wrapped: tuple[str, ...]
    assistant_added: bool
    state_dir: Path

    @property
    def changed(self):
        return self.before != self.after


def make_plan(path: Path, before: bytes, selected: list[str], assistant: bool,
              launcher: Launcher, state_dir: Path) -> Plan:
    data, key = _parse(before, path)
    updated = copy.deepcopy(data)
    servers = updated[key]
    if not state_dir.is_absolute():
        raise SetupError("State directory must be absolute.")
    wrapped = []
    for name in dict.fromkeys(selected):
        if name not in servers:
            raise SetupError(f"Unknown server: {ascii(name)}")
        reason = skip_reason(name, servers[name])
        if reason:
            if reason == "existing mcp-behave integration (left unchanged)":
                continue
            raise SetupError(f"Cannot select {ascii(name)}: {reason}.")
        entry = wrap_server_definition(servers[name])
        entry["command"] = launcher.command
        entry["args"] = launcher.args("wrap", "--server", name, "--state-dir", str(state_dir), *entry["args"][1:])
        servers[name] = entry
        wrapped.append(name)
    if assistant:
        # Never replace an existing entry. Explicitly deny active execution even if
        # the launching client happens to inherit operator allowlists.
        entry = {"command": launcher.command, "args": launcher.args("serve", "--state-dir", str(state_dir)),
                 "env": {"MCP_BEHAVE_ALLOW_ALL_EXEC": "0", "MCP_BEHAVE_ALLOWED_COMMANDS": "",
                         "MCP_BEHAVE_ALLOWED_REMOTE_URLS": "[]", "MCP_BEHAVE_ALLOWED_CONFIG_PATHS": "[]"}}
        if key == "servers":
            entry["type"] = "stdio"
        if ASSISTANT in servers:
            if servers[ASSISTANT] != entry:
                raise SetupError("Assistant name already exists with different settings; refusing to replace it.")
            assistant = False
        else:
            servers[ASSISTANT] = entry
    after = adapter_for(path).render(before, updated, key, wrapped, ASSISTANT if assistant else None) if wrapped or assistant else before
    if len(after) > MAX_CONFIG:
        raise SetupError("Resulting configuration exceeds 8 MiB.")
    return Plan(path, before, after, tuple(wrapped), assistant, state_dir)


def _digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _write_temp(path: Path, raw: bytes, prefix: str, suffix: str = "") -> Path:
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=prefix, suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    return Path(name)


def _replace_if_unchanged(path: Path, expected: bytes, replacement: bytes):
    tmp = _write_temp(path, replacement, ".mcp-behave-setup-tmp-")
    try:
        if _read(path) != expected:
            raise SetupError("Configuration changed after preview; rerun setup with the client closed.")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def apply_plan(plan: Plan) -> Path | None:
    if not plan.changed:
        return None
    if _read(plan.path) != plan.before:
        raise SetupError("Configuration changed after preview; rerun setup.")
    # A fresh private backup is mandatory for every mutation. Filename binds the
    # backup to the post-setup bytes, so rollback cannot clobber later edits.
    backup = _write_temp(plan.path, plan.before,
                         f"{plan.path.name}.mcp-behave-setup-{_digest(plan.after)}-", ".bak")
    try:
        _replace_if_unchanged(plan.path, plan.before, plan.after)
    except BaseException:
        # Keep the recovery copy; never conceal its location on failure.
        print(f"Recovery backup: {ascii(str(backup))}", file=sys.stderr)
        raise
    return backup


def rollback(path: Path, backup: Path, *, dry_run: bool = False):
    pattern = re.escape(path.name) + r"\.mcp-behave-setup-([0-9a-f]{64})-[A-Za-z0-9_-]+\.bak"
    match = re.fullmatch(pattern, backup.name)
    if backup.parent.resolve() != path.parent.resolve() or not match:
        raise SetupError("Choose the exact adjacent backup produced by setup.")
    original = _read(backup)
    _parse(original, path)
    current = _read(path)
    if _digest(current) != match.group(1):
        raise SetupError("Configuration no longer matches the post-setup snapshot; refusing rollback. Merge changes manually.")
    if not dry_run:
        _replace_if_unchanged(path, current, original)


def _choose_targets(args) -> list[ConfigTarget]:
    if args.config:
        return [ConfigTarget("custom", "Custom Config", Path(args.config).expanduser().absolute())]
    targets = discover_targets(args.client or "all")
    seen = set()
    result = []
    for target in targets:
        if target.path.is_file() and target.path.resolve() not in seen:
            seen.add(target.path.resolve())
            result.append(target)
    return result


def _pick_index(value: str, length: int) -> int:
    try:
        index = int(value) - 1
    except ValueError as exc:
        raise SetupError("Enter a number from the displayed choices.") from exc
    if not 0 <= index < length:
        raise SetupError("Selection out of range.")
    return index


def _confirm(prompt: str) -> bool:
    return input(prompt).strip().lower() in {"y", "yes"}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-behave setup", description="Preview and configure local MCP monitoring; no target execution.")
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--client", choices=CLIENTS)
    where.add_argument("--config", metavar="PATH", help="Existing trusted JSON or Codex TOML client configuration")
    parser.add_argument("--server", action="append", default=[], help="Select a local server by exact name (repeatable)")
    assistant = parser.add_mutually_exclusive_group()
    assistant.add_argument("--assistant", action="store_true", help="Add local security assistant")
    assistant.add_argument("--no-assistant", action="store_true", help="Do not prompt to add assistant")
    parser.add_argument("--state-dir", help="Shared absolute state directory for new entries")
    parser.add_argument("--dry-run", action="store_true", help="Preview only; no files written")
    parser.add_argument("--yes", action="store_true", help="Apply explicit selections without prompting")
    parser.add_argument("--rollback", metavar="BACKUP", help="Restore an exact setup backup; requires --config")
    args = parser.parse_args(argv)
    interactive = sys.stdin.isatty()
    try:
        if platform.system() not in {"Darwin", "Linux"}:
            raise SetupError("Setup currently supports macOS and Linux only.")
        if args.rollback:
            if not args.config or args.server or args.assistant or args.no_assistant or args.state_dir:
                raise SetupError("Rollback requires --config and --rollback only (plus --dry-run or --yes).")
            path = Path(args.config).expanduser().absolute()
            backup = Path(args.rollback).expanduser().absolute()
            rollback(path, backup, dry_run=True)
            print(f"Restore {ascii(str(path))} from {ascii(str(backup))}.")
            if args.dry_run:
                print("Dry run: no files changed.")
                return 0
            if not args.yes and (not interactive or not _confirm("Restore configuration? [y/N] ")):
                print("Cancelled; no files changed.")
                return 0 if interactive else 2
            rollback(path, backup)
            print("Configuration restored. Restart the client; telemetry has not been deleted.")
            return 0
        if args.yes and not (args.server or args.assistant):
            raise SetupError("--yes requires explicit --server or --assistant selection.")
        if not interactive and not (args.server or args.assistant):
            raise SetupError("Non-interactive setup needs explicit --server or --assistant selection.")
        targets = _choose_targets(args)
        if not targets:
            raise SetupError("No existing client config found. Use --config PATH for a trusted existing JSON or Codex TOML file.")
        print(f"mcp-behave {__version__} | Monitoring setup")
        if len(targets) > 1:
            for index, target in enumerate(targets, 1):
                print(f"  {index}. {target.display_name}: {ascii(str(target.path))}")
            if not interactive or args.yes:
                raise SetupError("Multiple configurations found. Select one with --config PATH.")
            target = targets[_pick_index(input("Select one configuration: "), len(targets))]
        else:
            target = targets[0]
        path = target.path
        before = _read(path)
        data, key = _parse(before, path)
        print(f"Configuration: {ascii(str(path))}")
        eligible = []
        for name, definition in data[key].items():
            reason = skip_reason(name, definition)
            if reason:
                print(f"  - {ascii(name)}: skipped ({reason})")
            else:
                eligible.append(name)
                print(f"  {len(eligible)}. {ascii(name)}")
        selected = args.server
        if not selected and interactive and not args.yes and not args.assistant and eligible:
            choice = input("Select servers (comma-separated numbers; blank for none): ").strip()
            selected = [eligible[_pick_index(value.strip(), len(eligible))] for value in choice.split(",")] if choice else []
        add_assistant = args.assistant
        if interactive and not args.yes and not args.assistant and not args.no_assistant:
            add_assistant = _confirm("Add local security assistant? [y/N] ")
        launcher = choose_launcher()
        state_dir = Path(args.state_dir).expanduser().absolute() if args.state_dir else get_default_state_dir().absolute()
        plan = make_plan(path, before, selected, add_assistant, launcher, state_dir)
        print("\nPreview (server names only; credentials and original arguments omitted):")
        for name in plan.wrapped:
            print(f"  Wrap {ascii(name)} in monitoring mode (no enforcement or isolation)")
        if plan.assistant_added:
            print(f"  Add {ASSISTANT} (local stdio; active execution disabled)")
        print(f"  Shared state directory: {ascii(str(state_dir))}")
        print("  Existing wrappers are unchanged and may use other state directories.")
        print("  Runtime tracing: NOT verified; setup does not execute servers.")
        if not shutil.which("cc") and not shutil.which("gcc") and not shutil.which("clang"):
            print("  Warning: no C compiler found on PATH; native tracing may require one.")
        if not plan.changed:
            print("No changes selected; configuration unchanged.")
            return 0
        if args.dry_run:
            print("Dry run: no files changed.")
            return 0
        if not args.yes:
            if not interactive:
                raise SetupError("Non-interactive writes require --yes after reviewing --dry-run.")
            if not _confirm("Close the client first. Apply changes and create a private backup? [y/N] "):
                print("Cancelled; no files changed.")
                return 0
        backup = apply_plan(plan)
        print("Configuration updated. Restart your client and make a controlled tool call.")
        print("If enabled, ask the security assistant: What MCP activity was recorded? Explain coverage gaps.")
        print("Setup is not proof of runtime coverage. Review retained telemetry before trusting findings.")
        print("Rollback (only if config has not changed since setup):")
        print(f"  {rollback_command(launcher, path, backup)}")
        return 0
    except (SetupError, OSError, EOFError, KeyboardInterrupt) as exc:
        # OS exceptions can include path details, but never dump the configuration.
        message = str(exc) if isinstance(exc, SetupError) else "Setup cancelled or local file operation failed."
        print(f"Setup stopped: {message}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
