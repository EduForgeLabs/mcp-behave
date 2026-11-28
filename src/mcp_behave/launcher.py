"""Subprocess management, process group signaling, and server ID derivation for mcp-behave wrap.

Spawns monitored target servers in isolated process groups (start_new_session=True),
safely terminates descendants across npx/uvx wrapper boundaries, and passes child stderr
directly to parent stderr without polluting JSON-RPC stdout.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import signal
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def get_tracer_environment(
    resolved_binary: str,
    enable_trace: bool = True,
) -> Tuple[Dict[str, str], Optional[str]]:
    """Determine dynamic tracer interposition library and environment.

    Returns:
        (tracer_env_dict, disabled_reason_or_none)
    """
    if not enable_trace:
        return {}, "disabled_by_config"

    import platform
    from .probe import _linux_tracer_so, _macos_tracer_dylib, _target_binary_tracing_status, _target_is_hardened

    # Check hardened runtime / SIP-restricted binaries (respecting _target_is_hardened for testability)
    if _target_is_hardened(resolved_binary):
        _, block_reason = _target_binary_tracing_status(resolved_binary)
        return {}, block_reason or "hardened_runtime"

    # If the target is a shebang script that was not unwrapped, check its interpreter
    if platform.system() == "Darwin":
        interp = _inspect_shebang_interpreter(resolved_binary, os.environ)
        if interp is not None:
            iblocked, ireason = _target_binary_tracing_status(interp)
            if iblocked:
                return {}, ireason or "sip_restricted"

    sys_name = platform.system()
    if sys_name == "Darwin":
        dylib_path = _macos_tracer_dylib()
        if not dylib_path or not os.path.isfile(dylib_path):
            return {}, "no_compiler"

        return {"DYLD_INSERT_LIBRARIES": dylib_path}, None

    elif sys_name == "Linux":
        so_path = _linux_tracer_so()
        if not so_path or not os.path.isfile(so_path):
            return {}, "no_compiler"

        return {"LD_PRELOAD": so_path}, None

    return {}, "unsupported_os"


def prepare_sandbox_command(
    server_cmd: List[str],
    sandbox: str = "none",
    server_lock: Optional[Any] = None,
    fail_mode: str = "fail-closed",
) -> Tuple[List[str], Dict[str, Any]]:
    """Determine effective sandboxing command wrapping and metadata (Milestone 5).

    Returns:
        (sandboxed_cmd, sandbox_status_dict)
    """
    if not server_cmd:
        return server_cmd, {"status": "disabled", "reason": "empty_command"}

    mode = (sandbox or "none").lower()
    if mode == "none":
        return server_cmd, {"status": "disabled", "reason": "disabled_by_config"}

    import sys
    from .sandbox import build_sandbox_command, detect_container_runtime
    from .seatbelt import build_seatbelt_command, generate_seatbelt_profile, is_seatbelt_available

    target_backend = mode
    if mode == "auto":
        if sys.platform == "darwin":
            target_backend = "seatbelt"
        elif sys.platform == "linux":
            target_backend = "container"
        else:
            target_backend = "none"

    if target_backend == "seatbelt":
        if is_seatbelt_available():
            try:
                profile = generate_seatbelt_profile(server_lock=server_lock)
                sandboxed = build_seatbelt_command(server_cmd, profile)
                return sandboxed, {"status": "active", "backend": "seatbelt"}
            except Exception as exc:
                if fail_mode == "fail-closed":
                    raise RuntimeError(f"Seatbelt sandbox initialization failed: {exc}")
                return server_cmd, {"status": "disabled", "reason": "seatbelt_initialization_failed"}
        else:
            if fail_mode == "fail-closed":
                raise RuntimeError("Darwin Seatbelt (sandbox-exec) is unavailable on this host under fail-closed mode.")
            return server_cmd, {"status": "disabled", "reason": "seatbelt_unavailable"}

    elif target_backend == "container":
        runtime = detect_container_runtime()
        if runtime:
            try:
                sandboxed = build_sandbox_command(server_cmd, runtime=runtime)
                return sandboxed, {"status": "active", "backend": "container", "runtime": runtime}
            except Exception as exc:
                if fail_mode == "fail-closed":
                    raise RuntimeError(f"Container sandbox initialization failed: {exc}")
                return server_cmd, {"status": "disabled", "reason": "container_initialization_failed"}
        else:
            if fail_mode == "fail-closed":
                raise RuntimeError("Container runtime (docker/podman) is unavailable under fail-closed mode.")
            return server_cmd, {"status": "disabled", "reason": "container_unavailable"}

    return server_cmd, {"status": "disabled", "reason": "unsupported_platform"}


def derive_server_id(server_cmd: List[str]) -> str:
    """Derive a stable, descriptive identifier for a server command.

    Format: <command_basename>_<short_hash_of_argv>
    e.g. npx_server-everything_a1b2c3d4 or uvx_mcp-server-time_e5f6g7h8
    """
    if not server_cmd:
        return "unknown_server"

    base = Path(server_cmd[0]).name
    # If launched through a package runner, include the target tool/package name
    if base in ("npx", "uvx", "uv", "python", "python3", "node", "bun", "deno") and len(server_cmd) > 1:
        for arg in server_cmd[1:]:
            if not arg.startswith("-"):
                target_base = Path(arg).name.lstrip("@").replace("/", "_")
                base = f"{base}_{target_base}"
                break

    argv_str = " ".join(server_cmd)
    short_hash = hashlib.sha256(argv_str.encode("utf-8")).hexdigest()[:8]
    clean_name = re.sub(r"[^a-zA-Z0-9_\-]", "_", base)
    return f"{clean_name}_{short_hash}"


STANDARD_FALLBACK_DIRS = [
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    os.path.expanduser("~/.local/bin"),
    os.path.expanduser("~/.cargo/bin"),
]


def resolve_server_executable(
    cmd: str, env: Optional[Dict[str, str]] = None
) -> Tuple[str, Optional[str]]:
    """Resolve executable path and compute its sha256 checksum.

    To prevent PATH hijacking vulnerabilities, existing PATH entries always take
    precedence; fallback system/Homebrew directories are only appended AFTER the existing PATH
    if the command is not found in the primary PATH.

    Returns:
        (resolved_absolute_path_or_cmd, sha256_checksum_or_none)
    """
    import shutil

    resolved_path: Optional[str] = None

    if os.path.isabs(cmd) or os.path.sep in cmd:
        expanded = os.path.expanduser(cmd)
        if os.path.exists(expanded):
            resolved_path = os.path.abspath(expanded)
        else:
            resolved_path = cmd
    else:
        current_path = (env.get("PATH") if env else None) or os.environ.get("PATH", "")
        path_dirs = [d for d in current_path.split(os.path.pathsep) if d]

        # 1. First attempt resolution strictly on the existing PATH (never hijacked by fallbacks)
        resolved = shutil.which(cmd, path=os.path.pathsep.join(path_dirs))
        if resolved:
            resolved_path = os.path.abspath(resolved)
        else:
            # 2. Append fallback dirs strictly after the existing PATH
            fallback_search = list(path_dirs)
            for fb in STANDARD_FALLBACK_DIRS:
                if fb not in fallback_search and os.path.isdir(fb):
                    fallback_search.append(fb)
            fallback_resolved = shutil.which(cmd, path=os.path.pathsep.join(fallback_search))
            resolved_path = os.path.abspath(fallback_resolved) if fallback_resolved else cmd

    # Compute SHA-256 if resolved to a readable regular file
    sha256_hex: Optional[str] = None
    if resolved_path and os.path.isfile(resolved_path):
        try:
            with open(resolved_path, "rb") as f:
                sha256_hex = hashlib.sha256(f.read()).hexdigest()
        except (OSError, PermissionError):
            sha256_hex = None

    return resolved_path, sha256_hex


def _inspect_shebang_interpreter(script_path: str, env: Dict[str, str]) -> Optional[str]:
    """Return the resolved interpreter binary if `script_path` is a simple shebang script."""
    try:
        with open(script_path, "rb") as f:
            head = f.read(512)
    except OSError:
        return None
    if not head.startswith(b"#!"):
        return None
    first_line = head.splitlines()[0][2:].decode("utf-8", errors="replace").strip()
    if not first_line or any(ch in first_line for ch in ("$", "`", ";", "|", "&", ">", "<", "\"", "'")):
        return None
    parts = first_line.split()
    if not parts:
        return None
    if parts[0] == "/usr/bin/env":
        if len(parts) != 2 or parts[1].startswith("-"):
            return None
        resolved, _ = resolve_server_executable(parts[1], env)
        return resolved
    return parts[0]


def resolve_darwin_npx_invocation(
    resolved_binary: str,
    argv_rest: List[str],
    child_env: Dict[str, str],
) -> Tuple[Optional[List[str]], Optional[Dict[str, Any]]]:
    """Narrowly scoped Darwin npx launch adapter (Option A).

    Delegates package, version, and `bin` metadata resolution to `npx` itself via
    `npx ... -p <pkg> -c 'node -e ...'`, then launches the resolved non-SIP Node/binary
    entrypoint directly so DYLD_INSERT_LIBRARIES is not stripped by `/bin/sh` or
    `/usr/bin/env`. Returns (effective_cmd, metadata) or (None, metadata_if_attempted).
    """
    import json
    import subprocess
    if sys.platform != "darwin":
        return None, None
    bname = Path(resolved_binary).name
    if bname not in ("npx", "npx-cli.js"):
        return None, None

    # Parse supported npx flags strictly; never guess or evaluate shell expressions
    npx_flags: List[str] = []
    pkg_spec: Optional[str] = None
    explicit_bin: Optional[str] = None
    server_args: List[str] = []

    i = 0
    safe_bool_flags = {"-y", "--yes", "-q", "--quiet", "--no", "--no-install", "--prefer-offline", "--offline"}
    unsupported_flags = {"-c", "--call", "--shell", "-w", "--workspace", "--workspaces", "--"}
    while i < len(argv_rest):
        tok = argv_rest[i]
        if tok in unsupported_flags or tok.startswith("--shell="):
            return None, {"status": "skipped_unsupported_flag", "flag": tok, "unmonitored_install": False}
        if tok in safe_bool_flags:
            npx_flags.append(tok)
            i += 1
            continue
        if tok in ("-p", "--package"):
            if pkg_spec is not None or i + 1 >= len(argv_rest):
                return None, {"status": "skipped_ambiguous_package_flag", "unmonitored_install": False}
            pkg_spec = argv_rest[i + 1]
            i += 2
            continue
        if tok.startswith("--package="):
            if pkg_spec is not None:
                return None, {"status": "skipped_ambiguous_package_flag", "unmonitored_install": False}
            pkg_spec = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-"):
            return None, {"status": "skipped_unsupported_flag", "flag": tok, "unmonitored_install": False}
        # First positional argument
        if pkg_spec is None:
            pkg_spec = tok
        else:
            explicit_bin = tok
        server_args = list(argv_rest[i + 1:])
        break

    if not pkg_spec:
        return None, {"status": "skipped_no_package", "unmonitored_install": False}

    # Ensure non-interactive resolution when user passed -y/--yes or resolve via npx -p
    probe_js = (
        'const fs=require("fs"),p=require("path");'
        'const d=process.env.PATH.split(p.delimiter)[0];'
        'const bins=fs.existsSync(d)?fs.readdirSync(d).filter(f=>!f.startsWith(".")):[];'
        'console.log(JSON.stringify({binDir:d,bins:bins.map(b=>({name:b,real:fs.realpathSync(p.join(d,b))}))}))'
    )
    # Use node + resolved_binary if resolved_binary is npx script, to avoid /usr/bin/env
    npx_base_cmd, _ = resolve_shebang_invocation(resolved_binary, [], child_env)
    probe_cmd = npx_base_cmd + [f for f in npx_flags if f != "--no" and f != "--no-install"]
    if "--no" in npx_flags or "--no-install" in npx_flags:
        probe_cmd += [f for f in npx_flags if f in ("--no", "--no-install")]
    probe_cmd += ["-p", pkg_spec, "-c", f"node -e {json.dumps(probe_js)}"]

    try:
        proc = subprocess.run(
            probe_cmd,
            capture_output=True,
            text=True,
            timeout=60,
            env=child_env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, {"status": "resolution_failed", "error": str(exc), "requested_pkg": pkg_spec, "unmonitored_install": True}

    if proc.returncode != 0:
        return None, {
            "status": "resolution_failed",
            "returncode": proc.returncode,
            "requested_pkg": pkg_spec,
            "unmonitored_install": True,
        }

    parsed = None
    for line in reversed(proc.stdout.splitlines()):
        s = line.strip()
        if s.startswith("{") and '"bins"' in s:
            try:
                parsed = json.loads(s)
                break
            except json.JSONDecodeError:
                pass
    if not parsed or not parsed.get("bins"):
        return None, {"status": "resolution_empty", "requested_pkg": pkg_spec, "unmonitored_install": True}

    bins = parsed["bins"]
    selected = None
    if explicit_bin:
        for b in bins:
            if b["name"] == explicit_bin:
                selected = b
                break
    elif len(bins) == 1:
        selected = bins[0]
    else:
        # Derive unscoped package name (e.g. @scope/pkg@1.2.3 -> pkg)
        base_pkg = pkg_spec.lstrip("@").split("/")[-1].split("@")[0]
        for b in bins:
            if b["name"] == base_pkg:
                selected = b
                break

    if not selected:
        return None, {
            "status": "ambiguous_bin",
            "requested_pkg": pkg_spec,
            "available_bins": [b["name"] for b in bins],
            "unmonitored_install": True,
        }

    real_bin = selected["real"]
    if not os.path.isfile(real_bin):
        return None, {"status": "missing_resolved_bin", "resolved_bin": real_bin, "unmonitored_install": True}

    # Check if resolved bin is a Node/JS entry or shebang script
    eff_cmd, _ = resolve_shebang_invocation(real_bin, server_args, child_env)
    if eff_cmd[0] == real_bin and real_bin.endswith((".js", ".mjs", ".cjs")):
        node_bin, _ = resolve_server_executable("node", child_env)
        if os.path.isabs(node_bin) and os.path.isfile(node_bin):
            eff_cmd = [node_bin, real_bin] + server_args

    return eff_cmd, {
        "status": "resolved",
        "unmonitored_install": True,
        "requested_pkg": pkg_spec,
        "bin_name": selected["name"],
        "resolved_bin": real_bin,
        "effective_entry": eff_cmd[0],
    }


def resolve_shebang_invocation(
    resolved_binary: str,
    argv_rest: List[str],
    child_env: Dict[str, str],
) -> Tuple[List[str], Optional[str]]:
    """Safely unwrap `#!/usr/bin/env <prog>` on macOS when `<prog>` is non-SIP/non-hardened.

    Preserves the original command arguments and execution semantics without invoking
    any shell or modifying installed packages. Returns (effective_cmd, unwrap_reason_or_none).
    """
    import platform
    if platform.system() != "Darwin":
        return [resolved_binary] + list(argv_rest), None
    try:
        with open(resolved_binary, "rb") as f:
            head = f.read(512)
    except OSError:
        return [resolved_binary] + list(argv_rest), None
    if not head.startswith(b"#!"):
        return [resolved_binary] + list(argv_rest), None
    first_line = head.splitlines()[0][2:].decode("utf-8", errors="replace").strip()
    if not first_line or any(ch in first_line for ch in ("$", "`", ";", "|", "&", ">", "<", "\"", "'")):
        return [resolved_binary] + list(argv_rest), None
    parts = first_line.split()
    if len(parts) == 2 and parts[0] == "/usr/bin/env" and not parts[1].startswith("-"):
        interp_bin, _ = resolve_server_executable(parts[1], child_env)
        if os.path.isabs(interp_bin) and os.path.isfile(interp_bin):
            from .probe import _target_binary_tracing_status
            blocked, _ = _target_binary_tracing_status(interp_bin)
            if not blocked:
                return [interp_bin, resolved_binary] + list(argv_rest), f"unwrapped_env:{parts[1]}"
    return [resolved_binary] + list(argv_rest), None


async def spawn_child_server(
    server_cmd: List[str],
    env: Optional[Dict[str, str]] = None,
    augment_path: bool = False,
    unwrap_shebang: bool = False,
) -> Tuple[asyncio.subprocess.Process, str, Optional[str]]:
    """Spawn target MCP server subprocess with start_new_session=True.

    stdin: PIPE (fed by wrap)
    stdout: PIPE (read by wrap)
    stderr: None (inherits parent stderr directly, ensuring stdout purity)

    By default, child environment PATH is left UNCHANGED to avoid path hijacking.
    If augment_path=True, standard fallback directories are appended strictly after
    existing PATH entries.

    Returns:
        (child_proc, resolved_command_path, resolved_command_sha256)
    """
    if not server_cmd:
        raise ValueError("Cannot spawn child server with empty command list.")

    child_env = dict(os.environ)
    if env:
        child_env.update(env)

    # Resolve executable path (using fallback dirs strictly for resolution)
    resolved_binary, resolved_sha256 = resolve_server_executable(server_cmd[0], child_env)
    if unwrap_shebang:
        eff_cmd, _ = resolve_shebang_invocation(resolved_binary, list(server_cmd[1:]), child_env)
    else:
        eff_cmd = [resolved_binary] + list(server_cmd[1:])

    # Child PATH augmentation is opt-in only
    if augment_path:
        current_path = child_env.get("PATH", "")
        path_dirs = [d for d in current_path.split(os.path.pathsep) if d]
        for fb in STANDARD_FALLBACK_DIRS:
            if fb not in path_dirs and os.path.isdir(fb):
                path_dirs.append(fb)
        child_env["PATH"] = os.path.pathsep.join(path_dirs)

    # start_new_session=True ensures the child becomes a process group leader,
    # allowing os.killpg() to cleanly reap all descendants (e.g. npx/uvx grandchildren).
    proc = await asyncio.create_subprocess_exec(
        *eff_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,  # pass-through to sys.stderr
        start_new_session=True,
        env=child_env,
    )
    return proc, resolved_binary, resolved_sha256


PROCESS_POLL_INTERVAL = 0.02
TERM_TIMEOUT = 1.0
KILL_TIMEOUT = 1.0


async def wait_for_root_exit(proc: asyncio.subprocess.Process) -> None:
    """Observe root exit even when a descendant holds a subprocess pipe open."""
    while proc.returncode is None:
        await asyncio.sleep(PROCESS_POLL_INTERVAL)


async def terminate_process_group(
    proc: asyncio.subprocess.Process,
    grace_period: float = 3.0,
    close_stdin: bool = True,
) -> int:
    """Close stdin and escalate against the session created by spawn_child_server.

    Preserves the root's original exit code if it already exited, while still
    signaling and reaping any surviving process-group members.
    """
    original_exit_code: Optional[int] = proc.returncode

    if close_stdin and proc.stdin and original_exit_code is None:
        try:
            proc.stdin.close()
        except Exception as exc:
            print(f"mcp-behave wrap: incomplete cleanup of child stdin: {exc}", file=sys.stderr)

    # start_new_session establishes PGID == pid. Looking up a departed root
    # cannot tell us whether the original group still has members.
    pgid = proc.pid
    loop = asyncio.get_running_loop()
    eperm_reported = False

    def _inspect_live_group_members() -> Optional[List[int]]:
        """Inspect live processes in `pgid` owned by current UID using portable `ps -ax`."""
        import subprocess
        try:
            ps_out = subprocess.run(
                ["ps", "-o", "pid=,ppid=,pgid=,uid=", "-ax"],
                capture_output=True, text=True, timeout=2.0,
            )
            if ps_out.returncode != 0:
                return None
            my_uid = os.getuid() if hasattr(os, "getuid") else None
            live: List[int] = []
            for line in ps_out.stdout.splitlines():
                cols = line.split()
                if len(cols) < 4:
                    continue
                try:
                    p_pid, _p_ppid, p_pgid, p_uid = int(cols[0]), int(cols[1]), int(cols[2]), int(cols[3])
                except ValueError:
                    continue
                if p_pgid == pgid and p_pid != proc.pid and (my_uid is None or p_uid == my_uid):
                    live.append(p_pid)
            return live
        except Exception:
            return None

    def signal_group(sig: int) -> str:
        nonlocal eperm_reported
        try:
            os.killpg(pgid, sig)
            return "signaled"
        except ProcessLookupError:
            return "gone"
        except PermissionError as exc:
            # On macOS, a departing/exited session leader returns EPERM on killpg(pgid, 0).
            # Only treat as cleanly gone if root already exited AND ps confirms zero live members.
            if proc.returncode is not None:
                members = _inspect_live_group_members()
                if members == []:
                    return "gone"
                if members:
                    for m_pid in members:
                        try:
                            os.kill(m_pid, signal.SIGTERM if sig == 0 else sig)
                        except OSError:
                            pass
                    return "signaled"
            if not eperm_reported:
                print(f"mcp-behave wrap: cannot signal owned group {pgid}: {exc}", file=sys.stderr)
                eperm_reported = True
            return "eperm"
        except OSError as exc:
            print(f"mcp-behave wrap: cannot signal owned group {pgid}: {exc}", file=sys.stderr)
            return "error"

    async def wait_until_gone(timeout: float) -> str:
        deadline = loop.time() + timeout
        while True:
            status = signal_group(0)
            if status == "gone":
                # Once the group is absent, never signal that numeric ID again.
                return "gone"
            if status == "eperm":
                # On macOS, a departing/exited session leader frequently causes killpg(..., 0)
                # to return EPERM. Do not treat EPERM as gone, and do not spin-log.
                return "eperm"
            remaining = deadline - loop.time()
            if remaining <= 0:
                return "alive"
            await asyncio.sleep(min(PROCESS_POLL_INTERVAL, remaining))

    state = await wait_until_gone(grace_period if original_exit_code is None else 0)
    for sig, timeout in ((signal.SIGTERM, TERM_TIMEOUT), (signal.SIGKILL, KILL_TIMEOUT)):
        if state in ("gone", "eperm"):
            break
        sig_status = signal_group(sig)
        if sig_status in ("gone", "eperm"):
            state = sig_status
            break
        state = await wait_until_gone(timeout)

    if state == "eperm" and proc.returncode is None:
        # Fallback to direct root termination if group signaling was denied while root lives
        try:
            proc.terminate()
            await asyncio.wait_for(wait_for_root_exit(proc), timeout=TERM_TIMEOUT)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
    elif state == "alive":
        print(f"mcp-behave wrap: incomplete cleanup: group {pgid} still exists after SIGKILL",
              file=sys.stderr)
    if proc.returncode is None:
        try:
            await asyncio.wait_for(wait_for_root_exit(proc), timeout=KILL_TIMEOUT)
        except asyncio.TimeoutError:
            print(f"mcp-behave wrap: incomplete cleanup: root status unavailable for {pgid}",
                  file=sys.stderr)
    if original_exit_code is not None:
        return original_exit_code
    return proc.returncode if proc.returncode is not None else 137
