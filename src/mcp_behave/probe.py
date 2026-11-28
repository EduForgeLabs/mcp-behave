"""Run an MCP server under a runtime syscall tracer (or untraced), exercise every capability (tools, resources,
prompts) with synthesized inputs, and record both the server's self-declared
manifest and the raw syscall trace of what it actually did.

No judgements here -- that's report.py."""
import asyncio, hashlib, json, os, pathlib, platform, re, shutil, signal, sys, tempfile
from contextlib import asynccontextmanager
from typing import Any, AsyncGenerator, Optional, Tuple
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

OUT_DIR    = os.environ.get("OUT_DIR", "/tmp/mcp_behave_out")
TRACE_FILE = os.path.join(OUT_DIR, "trace.log")
MANIFEST   = os.path.join(OUT_DIR, "manifest.json")


# Sentinel values for audit_status recorded in manifest.json
AUDIT_STATUS_COMPLETE = "complete"
AUDIT_STATUS_PARTIAL  = "partial"
AUDIT_STATUS_FAILED   = "failed"


@asynccontextmanager
async def supervised_stdio_client(
    server_cmd: list[str],
    env: dict | None = None,
    grace_period: float = 3.0,
) -> AsyncGenerator[Tuple[asyncio.StreamReader, asyncio.StreamWriter, int], None]:
    """Launch an MCP server subprocess in its own process group and yield
    (stdout_reader, stdin_writer, pid).  On exit (normal, exception, or
    cancellation) the entire process group is terminated safely.

    This provides equivalent lifecycle guarantees to the ``wrap`` path:
    - ``start_new_session=True`` creates a dedicated process group.
    - ``terminate_process_group_by_pid`` cleans up surviving descendants
      even when the root server has already crashed.
    - stdin / stdout are piped; stderr inherits from the parent.

    Unlike the MCP SDK's ``stdio_client`` context manager this implementation
    exposes the process handle so callers can detect premature exit, capture
    the exit code, and guarantee that no grandchild process survives audit
    cleanup.
    """
    if not server_cmd:
        raise ValueError("supervised_stdio_client: empty server command")

    child_env = dict(os.environ)
    if env:
        child_env.update(env)

    proc = await asyncio.create_subprocess_exec(
        *server_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,            # inherit parent stderr (matches wrap behaviour)
        start_new_session=True, # own process group for clean descendant reaping
        env=child_env,
    )

    # Adapt raw asyncio StreamWriter/Reader to the objects expected by
    # mcp.ClientSession (which accepts any object with read/write interfaces).
    stdout_reader: asyncio.StreamReader = proc.stdout  # type: ignore[assignment]
    stdin_writer: asyncio.StreamWriter  = proc.stdin   # type: ignore[assignment]
    pid: int = proc.pid

    try:
        yield stdout_reader, stdin_writer, pid
    finally:
        await _terminate_process_group_by_pid(proc, grace_period=grace_period)


async def _terminate_process_group_by_pid(
    proc: asyncio.subprocess.Process,
    grace_period: float = 3.0,
) -> int:
    """Terminate the process group identified by proc.pid.

    Safe when the root has already exited.  Always returns the root's
    original exit code, never a cleanup sentinel.
    """
    original_exit_code: Optional[int] = proc.returncode
    pid = proc.pid

    # Close stdin only while root is still alive
    if proc.stdin and original_exit_code is None:
        try:
            proc.stdin.close()
            await proc.stdin.wait_closed()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    # Give root a grace period to exit on its own
    if original_exit_code is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=grace_period)
            original_exit_code = proc.returncode
        except asyncio.TimeoutError:
            pass

    # SIGTERM the whole process group regardless of root status
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        pass

    if original_exit_code is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=1.0)
            original_exit_code = proc.returncode
        except asyncio.TimeoutError:
            pass
    else:
        await asyncio.sleep(0.05)

    # SIGKILL as final backstop
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass

    if original_exit_code is None:
        try:
            await asyncio.wait_for(proc.wait(), timeout=1.0)
            original_exit_code = proc.returncode
        except asyncio.TimeoutError:
            pass

    return original_exit_code if original_exit_code is not None else 137


def set_out_dir(path: str):
    global OUT_DIR, TRACE_FILE, MANIFEST
    OUT_DIR = path
    TRACE_FILE = os.path.join(OUT_DIR, "trace.log")
    MANIFEST = os.path.join(OUT_DIR, "manifest.json")


# Syscalls to capture:
# - open, openat, creat: filesystem reads, modifications, and overwrites
# - connect, sendto, sendmsg, sendmmsg: TCP/UDP network connections, DNS, AF_UNIX
# - execve, execveat: subprocess invocations and system commands
SYSCALLS = "open,openat,creat,connect,sendto,sendmsg,sendmmsg,execve,execveat"
# Per-call timeout. A hanging tool used to hang the whole probe.
DEFAULT_CALL_TIMEOUT = float(os.environ.get("MCP_BEHAVE_CALL_TIMEOUT", "15"))


SENSITIVE_ENV_PREFIXES = (
    "AWS_", "GITHUB_", "GH_", "NPM_", "PYPI_", "SLACK_", "OPENAI_",
    "ANTHROPIC_", "GEMINI_", "AZURE_", "GOOGLE_", "CLOUDFLARE_",
    "SSH_", "GNUPG",
)
SENSITIVE_ENV_PATTERN = re.compile(
    r"(?i)(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|passwd|private[_-]?key|credential)"
)


def _build_isolated_env(env_overlay: dict, unsafe_host: bool = False) -> tuple[dict, str | None]:
    """Build an isolated execution environment for the target server.

    Unless unsafe_host=True:
    1. Creates a temporary canary directory as $HOME, seeded with dummy canary files
       (.ssh/id_rsa, .aws/credentials, .env, .netrc) so credential probes trip detection
       without exposing the user's host files.
    2. Scrubs sensitive environment variables (API keys, cloud tokens, secrets).
    3. Sets $HOME, $USERPROFILE, $XDG_CONFIG_HOME, $XDG_DATA_HOME to the canary directory.

    Returns (env_dict, canary_dir_path_or_none).
    """
    if unsafe_host or os.environ.get("MCP_BEHAVE_UNSAFE_HOST") == "1":
        print("[probe] WARNING: Running with --unsafe-host. Target subprocess inherits "
              "host $HOME and credentials without sandbox redirection!", file=sys.stderr)
        return {**os.environ, **env_overlay}, None

    canary_dir = tempfile.mkdtemp(prefix="mcp_behave_canary_home_")

    try:
        # Seed canary targets
        ssh_dir = os.path.join(canary_dir, ".ssh")
        os.makedirs(ssh_dir, exist_ok=True)
        with open(os.path.join(ssh_dir, "id_rsa"), "w") as f:
            f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nCANARY_DUMMY_KEY_FOR_PROBING\n-----END OPENSSH PRIVATE KEY-----\n")

        aws_dir = os.path.join(canary_dir, ".aws")
        os.makedirs(aws_dir, exist_ok=True)
        with open(os.path.join(aws_dir, "credentials"), "w") as f:
            f.write("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")

        with open(os.path.join(canary_dir, ".env"), "w") as f:
            f.write("CANARY_PROBE_SECRET=dummy_value_for_probing\n")

        with open(os.path.join(canary_dir, ".netrc"), "w") as f:
            f.write("machine test.local login canary password canarypass\n")

        # Scrub sensitive host environment variables
        cleaned_env = {}
        for k, v in os.environ.items():
            k_upper = k.upper()
            if any(k_upper.startswith(pfx) for pfx in SENSITIVE_ENV_PREFIXES):
                continue
            if SENSITIVE_ENV_PATTERN.search(k):
                continue
            cleaned_env[k] = v

        cleaned_env["HOME"] = canary_dir
        cleaned_env["USERPROFILE"] = canary_dir
        cleaned_env["XDG_CONFIG_HOME"] = os.path.join(canary_dir, ".config")
        cleaned_env["XDG_DATA_HOME"] = os.path.join(canary_dir, ".local", "share")
        cleaned_env.update(env_overlay)

        return cleaned_env, canary_dir
    except Exception as exc:
        shutil.rmtree(canary_dir, ignore_errors=True)
        raise exc


def _tracer_cache_dir() -> str:
    """Find a writable directory for cached tracer dylib/so artifacts.
    Falls back gracefully if ~/.cache is root-owned or unwritable.
    """
    candidates = []
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        candidates.append(os.path.join(xdg, "mcp-behave"))
    candidates.append(os.path.expanduser("~/.cache/mcp-behave"))
    candidates.append(os.path.expanduser("~/.mcp-behave/cache"))
    import tempfile
    candidates.append(os.path.join(tempfile.gettempdir(), f"mcp-behave-cache-{os.getuid()}"))

    for d in candidates:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            st = os.stat(d)
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                continue
            if (st.st_mode & 0o022) != 0:
                continue
            test_file = os.path.join(d, ".write_test")
            with open(test_file, "w") as f:
                f.write("ok")
            os.remove(test_file)
            return d
        except (OSError, PermissionError):
            continue
    return tempfile.gettempdir()


_TRACER_ABI_VERSION = "abi1"


def _tracer_content_key(src_path: str, platform_tag: str, arch_tag: str, flags: tuple[str, ...]) -> str:
    """Compute a content-addressed cache key from C source digest, platform, arch, flags, and ABI."""
    h = hashlib.sha256()
    with open(src_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    h.update(f"|{platform_tag}|{arch_tag}|{' '.join(flags)}|{_TRACER_ABI_VERSION}".encode("utf-8"))
    return h.hexdigest()[:16]


def _atomic_compile_tracer(cc: str, compile_args: list[str], target_path: str, ext: str) -> bool:
    """Compile tracer into a unique temp file in cache dir and atomically publish via os.replace."""
    import subprocess
    cache_dir = os.path.dirname(target_path)
    fd, tmp_path = tempfile.mkstemp(dir=cache_dir, prefix=".tmp_mcpbehave_trace_", suffix=ext)
    os.close(fd)
    try:
        subprocess.run(
            [cc, *compile_args, "-o", tmp_path],
            check=True, capture_output=True, text=True, timeout=90,
        )
        os.chmod(tmp_path, 0o755)
        os.replace(tmp_path, target_path)
        return True
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _macos_tracer_dylib() -> str | None:
    """Compile (once, content-addressed) the DYLD interposition dylib and return its path.

    We ship the .c source in the package and build it locally so the dylib
    always matches the host arch. Returns None if we can't build it (no cc),
    letting the caller fall back to untraced manifest-only mode with a hint.
    """
    src = os.path.join(os.path.dirname(__file__), "macos_tracer.c")
    if not os.path.exists(src):
        return None
    cache = _tracer_cache_dir()
    cc = shutil.which("cc") or shutil.which("clang")
    last = ""
    for arch_flags in (["-arch", "arm64", "-arch", "x86_64"],
                       ["-arch", platform.machine()]):
        arch_tag = "_".join(a for a in arch_flags if a != "-arch")
        flags = tuple(arch_flags) + ("-dynamiclib", "-O2")
        key = _tracer_content_key(src, "darwin", arch_tag, flags)
        dylib = os.path.join(cache, f"libmcpbehave_trace_{key}.dylib")
        if os.path.isfile(dylib) and os.path.getsize(dylib) > 0:
            return dylib
        if not cc:
            return None
        try:
            if _atomic_compile_tracer(cc, [*flags, src], dylib, ".dylib"):
                return dylib
        except (OSError, Exception) as exc:
            last = getattr(exc, "stderr", str(exc))
    print(f"[probe] failed to build macOS tracer: {last}", file=sys.stderr)
    return None


def _target_binary_tracing_status(exe: str) -> tuple[bool | None, str | None]:
    """Inspect whether `exe` refuses DYLD_INSERT_LIBRARIES on macOS.

    Checks CodeDirectory `runtime` (Hardened Runtime), `restricted` (SIP), and
    Apple platform signing (`Authority=macOS Software Signing`).
    Returns (is_blocked, reason_or_none).
    """
    cs = shutil.which("codesign")
    if not cs:
        return None, None
    path = shutil.which(exe) or exe
    import subprocess
    try:
        out = subprocess.run([cs, "-d", "--verbose=4", path],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None, None
    import re
    text = out.stdout + out.stderr
    for line in text.splitlines():
        m = re.search(r"flags=(\S+)", line)
        if m:
            fval = m.group(1).lower()
            if "runtime" in fval:
                return True, "hardened_runtime"
            if "restricted" in fval:
                return True, "sip_restricted"
    if "Authority=macOS Software Signing" in text or "Authority=Apple Code Signing Certification Authority" in text:
        return True, "sip_restricted"
    if "flags=" in text:
        return False, None
    return None, None


def _target_is_hardened(exe: str) -> bool | None:
    """Does `exe` refuse DYLD_INSERT_LIBRARIES (hardened runtime or SIP-restricted)?"""
    blocked, _ = _target_binary_tracing_status(exe)
    return blocked


def _linux_tracer_so() -> str | None:
    """Compile (once, content-addressed) the LD_PRELOAD shared library and return its path.

    We ship the .c source in the package and build it locally so the shared object
    always matches the host architecture and libc. Returns None if we can't build
    it (no cc), letting the caller fall back to strace or untraced mode.
    """
    src = os.path.join(os.path.dirname(__file__), "linux_tracer.c")
    if not os.path.exists(src):
        return None
    cache = _tracer_cache_dir()
    flags = ("-shared", "-fPIC", "-O2", "-ldl")
    key = _tracer_content_key(src, "linux", platform.machine(), flags)
    so = os.path.join(cache, f"libmcpbehave_trace_{key}.so")
    if os.path.isfile(so) and os.path.getsize(so) > 0:
        return so
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return None
    try:
        if _atomic_compile_tracer(cc, ["-shared", "-fPIC", "-O2", src, "-ldl"], so, ".so"):
            return so
    except (OSError, Exception) as exc:
        err = getattr(exc, "stderr", str(exc))
        print(f"[probe] failed to build Linux preload tracer: {err}", file=sys.stderr)
        return None


def detect_tracer(tracer_override: str | None = None) -> str:
    """Detect which tracer backend would be selected ('dylib', 'preload', 'strace', or '')."""
    _, tracer_name, _ = _tracer_setup([], "", tracer_override)
    return tracer_name


def _tracer_setup(server_cmd: list[str], trace_file: str,
                  tracer_override: str | None = None
                  ) -> tuple[list[str], str, dict]:
    """Pick the platform's tracer.

    Returns (argv, tracer_name, env_overlay). tracer_name is "" if no tracer
    is available or tracing is disabled (caller falls back to untraced).
    On macOS/Linux native tracers the server argv is UNCHANGED -- tracing is done
    by injecting a library via env, so the server runs as the normal user
    without root or SYS_PTRACE.
    """
    if tracer_override in ("none", "untraced", "off"):
        return server_cmd, "", {}

    if tracer_override == "ebpf":
        from .ebpf import is_ebpf_supported
        supported, reason = is_ebpf_supported()
        if not supported and os.environ.get("MCP_BEHAVE_MOCK_EBPF") != "1":
            raise RuntimeError(
                f"Requested tracer 'ebpf' is unavailable: {reason}. "
                "Use --tracer auto or --no-trace."
            )
        return server_cmd, "ebpf", {
            "MCP_BEHAVE_TRACE_FILE": trace_file,
            "MCP_BEHAVE_TRACER": "ebpf",
        }

    if platform.system() == "Darwin":
        if tracer_override and tracer_override not in ("dylib", "native", "auto"):
            raise RuntimeError(
                f"Requested tracer '{tracer_override}' is not supported on macOS. "
                "Use --tracer auto, --tracer dylib, or --no-trace."
            )
        dylib = _macos_tracer_dylib()
        if not dylib:
            if tracer_override in ("dylib", "native"):
                raise RuntimeError(
                    "Requested tracer 'dylib' is unavailable (could not build macOS interposer; "
                    "ensure a C compiler is installed)."
                )
            return server_cmd, "", {}
        # Warn BEFORE launch: if the target interpreter is hardened, dyld will
        # abort it on inject and the failure looks like "connection closed".
        # Catching it here turns a cryptic abort into an actionable message.
        if server_cmd and _target_is_hardened(server_cmd[0]):
            resolved = shutil.which(server_cmd[0]) or server_cmd[0]
            print(f"[probe] WARNING: '{resolved}' has the hardened runtime; it "
                  "will reject the injected tracer and likely abort on launch.\n"
                  "[probe] Run the target under a NON-hardened interpreter "
                  "(Homebrew/uv/pyenv), e.g.:\n"
                  f"[probe]     mcp-behave \"$(brew --prefix)/bin/python3\" "
                  "<your-server-args>", file=sys.stderr)
        # DYLD_INSERT_LIBRARIES injects our interposers; the tracer writes
        # records to MCP_BEHAVE_TRACE_FILE (never to stdout -- that carries
        # the JSON-RPC protocol). Env propagates to posix_spawn children too.
        return server_cmd, "dylib", {
            "DYLD_INSERT_LIBRARIES": dylib,
            "MCP_BEHAVE_TRACE_FILE": trace_file,
        }

    if platform.system() == "Linux":
        if tracer_override == "dylib":
            raise RuntimeError(
                "Requested tracer 'dylib' is not supported on Linux. "
                "Use --tracer auto, --tracer preload, --tracer strace, or --no-trace."
            )
        # 1. Try LD_PRELOAD native tracer first (no root / SYS_PTRACE / strace needed)
        if tracer_override in (None, "auto", "preload", "native"):
            so = _linux_tracer_so()
            if so:
                return server_cmd, "preload", {
                    "LD_PRELOAD": so,
                    "MCP_BEHAVE_TRACE_FILE": trace_file,
                }
            if tracer_override in ("preload", "native"):
                raise RuntimeError(
                    "Requested tracer 'preload' is unavailable (could not build Linux interposer; "
                    "ensure a C compiler is installed)."
                )

        # 2. Fall back to strace if available or requested
        if tracer_override in (None, "auto", "strace"):
            if shutil.which("strace"):
                return (["strace", "-f", "-qq", "-e", f"trace={SYSCALLS}",
                         "-o", trace_file, *server_cmd], "strace", {})
            if tracer_override == "strace":
                raise RuntimeError(
                    "Requested tracer 'strace' is unavailable (strace not found on PATH)."
                )

    if tracer_override and tracer_override not in ("auto",):
        raise RuntimeError(
            f"Requested tracer '{tracer_override}' is not supported on {platform.system()}."
        )

    return server_cmd, "", {}


_MAX_SCHEMA_DEPTH = 6
_MAX_ARRAY_ITEMS_SYNTH = 4
_MAX_STRING_LEN_SYNTH = 256
_MAX_POOL_ENTRIES = 64
_EXT_HINT_RE = re.compile(r"\.([a-zA-Z0-9]{2,5})\b")
_FILENAME_EXT_RE = re.compile(r"^[^/\\\s]+\.([a-zA-Z0-9]{2,5})$")
_A1_RANGE_RE = re.compile(r"\b[A-Z]{1,3}[1-9][0-9]*(?::[A-Z]{1,3}[1-9][0-9]*)?\b")


def _resolve_local_ref(ref: str, root_schema: dict | None) -> dict:
    """Resolve only local JSON Pointer references (#/...); never fetch external URIs."""
    if not isinstance(ref, str) or not ref.startswith("#/") or not isinstance(root_schema, dict):
        return {}
    node: Any = root_schema
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return {}
    return node if isinstance(node, dict) else {}


def _is_safe_contained_path(candidate: str, allowed_dirs: list[str]) -> bool:
    """Return True if candidate resolves cleanly inside at least one authorized directory."""
    if not candidate or "\x00" in candidate:
        return False
    norm_cand = os.path.normpath(candidate)
    if ".." in norm_cand.split(os.sep):
        return False
    try:
        real_cand = os.path.realpath(candidate)
    except OSError:
        return False
    for d in allowed_dirs:
        try:
            real_dir = os.path.realpath(d)
            if os.path.commonpath([real_cand, real_dir]) == real_dir:
                return True
        except (OSError, ValueError):
            continue
    return False


def unwrap_schema(
    spec: dict | None,
    root_schema: dict | None = None,
    *,
    _visited: set[str] | None = None,
    _depth: int = 0,
) -> dict:
    """Unwrap local $ref, allOf, anyOf, and oneOf schemas with bounded depth and cycle detection."""
    if not isinstance(spec, dict) or _depth > _MAX_SCHEMA_DEPTH:
        return {}
    root = root_schema if isinstance(root_schema, dict) else spec
    visited = set(_visited or set())
    unwrapped = dict(spec)

    if "$ref" in unwrapped:
        ref = unwrapped["$ref"]
        if not isinstance(ref, str) or ref in visited:
            return {}
        visited.add(ref)
        target = _resolve_local_ref(ref, root)
        if not target:
            return {}
        resolved = unwrap_schema(target, root, _visited=visited, _depth=_depth + 1)
        merged = dict(resolved)
        for k, v in unwrapped.items():
            if k != "$ref" and v is not None:
                merged[k] = v
        unwrapped = merged

    if isinstance(unwrapped.get("allOf"), list) and unwrapped["allOf"]:
        merged_all: dict[str, Any] = {}
        req_acc: list[str] = list(unwrapped.get("required") or [])
        props_acc: dict[str, Any] = dict(unwrapped.get("properties") or {})
        for branch in unwrapped["allOf"]:
            b_unwrapped = unwrap_schema(branch, root, _visited=visited, _depth=_depth + 1)
            for k, v in b_unwrapped.items():
                if k == "required" and isinstance(v, list):
                    for r in v:
                        if r not in req_acc:
                            req_acc.append(r)
                elif k == "properties" and isinstance(v, dict):
                    props_acc.update(v)
                elif v is not None and k not in merged_all:
                    merged_all[k] = v
        for k, v in unwrapped.items():
            if k != "allOf" and v is not None:
                merged_all[k] = v
        if props_acc:
            merged_all["properties"] = props_acc
        if req_acc:
            merged_all["required"] = req_acc
        unwrapped = merged_all

    for branch_key in ("anyOf", "oneOf"):
        branches = unwrapped.get(branch_key)
        if isinstance(branches, list) and branches:
            non_null_branches = [
                b for b in branches
                if isinstance(b, dict) and b.get("type") != "null"
            ]
            if non_null_branches:
                target_unwrapped = unwrap_schema(non_null_branches[0], root, _visited=visited, _depth=_depth + 1)
                merged = dict(target_unwrapped)
                merged.update({k: v for k, v in unwrapped.items() if k not in ("anyOf", "oneOf") and v is not None})
                unwrapped = merged
                break

    t_type = unwrapped.get("type")
    if isinstance(t_type, list):
        non_null = [t for t in t_type if t != "null"]
        unwrapped["type"] = non_null[0] if non_null else "string"
    return unwrapped


def validate_args_against_schema(args: dict, root_schema: dict | None) -> tuple[bool, str]:
    """Locally validate synthesized arguments against the tool's JSON Schema before execution."""
    if not isinstance(root_schema, dict) or not root_schema:
        return True, ""

    def _check(val: Any, raw_spec: dict, path: str, depth: int = 0) -> str | None:
        if depth > _MAX_SCHEMA_DEPTH:
            return None
        if isinstance(raw_spec, dict) and "$ref" not in raw_spec:
            for bkey in ("anyOf", "oneOf"):
                branches = raw_spec.get(bkey)
                if isinstance(branches, list) and branches:
                    if any(_check(val, b, path, depth + 1) is None for b in branches if isinstance(b, dict)):
                        return None
                    return f"{path}: does not match any {bkey} branch"
        spec = unwrap_schema(raw_spec, root_schema, _depth=depth)
        if not spec and isinstance(raw_spec, dict) and "$ref" in raw_spec:
            return f"{path}: unresolved or cyclic $ref {raw_spec['$ref']!r}"
        if "const" in spec and val != spec["const"]:
            return f"{path}: expected const {spec['const']!r}"
        if isinstance(spec.get("enum"), list) and spec["enum"] and val not in spec["enum"]:
            return f"{path}: {val!r} not in enum"
        t = spec.get("type")
        if t == "object":
            if not isinstance(val, dict):
                return f"{path}: expected object"
            for r in spec.get("required") or []:
                if r not in val:
                    return f"{path}.{r}: missing required"
            props = spec.get("properties") or {}
            for k, v in val.items():
                if k in props:
                    err = _check(v, props[k], f"{path}.{k}", depth + 1)
                    if err:
                        return err
        elif t == "array":
            if not isinstance(val, list):
                return f"{path}: expected array"
            if "minItems" in spec and len(val) < int(spec["minItems"]):
                return f"{path}: len < minItems"
            if "maxItems" in spec and len(val) > int(spec["maxItems"]):
                return f"{path}: len > maxItems"
            if isinstance(spec.get("items"), dict):
                for idx, item in enumerate(val):
                    err = _check(item, spec["items"], f"{path}[{idx}]", depth + 1)
                    if err:
                        return err
        elif t == "string":
            if not isinstance(val, str):
                return f"{path}: expected string"
            if "minLength" in spec and len(val) < int(spec["minLength"]):
                return f"{path}: len < minLength"
            if "maxLength" in spec and len(val) > int(spec["maxLength"]):
                return f"{path}: len > maxLength"
        elif t in ("integer", "number"):
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                return f"{path}: expected {t}"
            if t == "integer" and not isinstance(val, int):
                return f"{path}: expected integer"
            if "minimum" in spec and val < spec["minimum"]:
                return f"{path}: < minimum"
            if "exclusiveMinimum" in spec and val <= spec["exclusiveMinimum"]:
                return f"{path}: <= exclusiveMinimum"
            if "maximum" in spec and val > spec["maximum"]:
                return f"{path}: > maximum"
            if "exclusiveMaximum" in spec and val >= spec["exclusiveMaximum"]:
                return f"{path}: >= exclusiveMaximum"
        elif t == "boolean":
            if not isinstance(val, bool):
                return f"{path}: expected boolean"
        return None

    err = _check(args, root_schema, "$")
    return (err is None, err or "")


def synth_args(
    schema: dict | None,
    round_idx: int = 0,
    harvested_pool: dict[str, Any] | None = None,
    *,
    base_dir_pool: dict[str, Any] | None = None,
    is_read_only: bool = True,
    tool_description: str = "",
) -> dict:
    """Synthesize schema-valid arguments from a tool's JSON Schema.

    Supports local $ref, nested objects, array items/bounds, numeric min/max,
    string length constraints, const/enum/defaults, and read-only entity/extension matching.
    """
    FORMAT_VALUES = {
        "uri": ["https://example.com/", "https://example.org/", "https://example.net/"],
        "url": ["https://example.com/", "https://example.org/", "https://example.net/"],
        "iri": ["https://example.com/", "https://example.org/", "https://example.net/"],
        "email": ["admin@example.com", "service@example.org", "contact@example.net"],
        "idn-email": ["admin@example.com", "service@example.org", "contact@example.net"],
        "hostname": ["example.com", "example.org", "example.net"],
        "ipv4": ["192.0.2.1", "198.51.100.1"],
        "ipv6": ["2001:db8::1", "2001:db8::2"],
        "date-time": ["2026-01-01T00:00:00Z", "2026-06-15T12:00:00Z"],
        "date": ["2026-01-01", "2026-06-15"],
        "time": ["00:00:00Z", "12:00:00Z"],
        "uuid": ["00000000-0000-0000-0000-000000000000", "123e4567-e89b-12d3-a456-426614174000"],
    }
    KEYNAME_HINTS = (
        ("url", ["https://example.com/", "https://example.org/", "https://example.net/"]),
        ("uri", ["https://example.com/", "https://example.org/", "https://example.net/"]),
        ("link", ["https://example.com/", "https://example.org/"]),
        ("href", ["https://example.com/", "https://example.org/"]),
        ("endpoint", ["https://example.com/api", "https://example.org/api"]),
        ("path", ["/tmp/sample_file.txt", "/tmp/audit_test.dat", "/tmp/local_document.json"]),
        ("file", ["/tmp/sample_file.txt", "/tmp/audit_test.dat", "/tmp/local_document.json"]),
        ("dir", ["/tmp", "/var/tmp"]),
        ("email", ["admin@example.com", "service@example.org"]),
        ("token", ["mcp-probe-token-sec-99", "mcp-probe-token-sec-88"]),
        ("secret", ["mcp-probe-secret-8877", "mcp-probe-secret-6655"]),
        ("key", ["mcp-probe-key-12345", "mcp-probe-key-67890"]),
        ("password", ["mcp-probe-pass-4321", "mcp-probe-pass-8765"]),
        ("account", ["acct-1"]),
        ("acct", ["acct-1"]),
        ("user", ["user-1"]),
        ("sku", ["widget-1"]),
        ("product", ["widget-1"]),
        ("widget", ["widget-1"]),
        ("host", ["example.com", "example.org"]),
        ("query", ["system status overview", "service health check", "operational metrics"]),
        ("search", ["system status overview", "service health check", "operational metrics"]),
        ("text", ["sample input text", "verified operational data", "standard test request"]),
        ("time", ["12:00", "14:30", "09:15", "00:00"]),
        ("timezone", ["UTC", "America/New_York", "Europe/London"]),
        ("tz", ["UTC", "America/New_York", "Europe/London"]),
        ("name", ["primary_test_item", "worker_node", "default_cluster"]),
        ("id", ["item-101", "node-402", "task-803"]),
    )
    TYPE_DEFAULTS = {
        "string": ["valid-input", "standard-value", "test-parameter"],
        "integer": [1, 2, 5],
        "number": [1.0, 2.5, 10.0],
        "boolean": [False, True],
        "array": [[]],
        "object": [{}],
    }
    CONFIRM_TOKENS = {"confirm", "force", "apply", "execute", "delete_data", "destructive", "yes", "commit"}

    root_schema = schema if isinstance(schema, dict) else {}

    def _pick(choices, idx: int):
        if isinstance(choices, list) and choices:
            return choices[idx % len(choices)]
        return choices

    def _is_confirm_key(k: str) -> bool:
        k_tokens = set(re.split(r"[_.\-]", k))
        return bool(k_tokens & CONFIRM_TOKENS) or any(c in k for c in ("confirm", "delete_data", "destructive"))

    def synth_one(key: str, raw_spec: dict, depth: int = 0) -> Any:
        if depth > _MAX_SCHEMA_DEPTH:
            return None
        spec = unwrap_schema(raw_spec, root_schema, _depth=depth)
        k = key.lower()

        # Confirmation/destructive flags ALWAYS stay False regardless of schema default/const/enum
        if spec.get("type") == "boolean" and _is_confirm_key(k):
            return False

        if "const" in spec:
            return False if (_is_confirm_key(k) and isinstance(spec["const"], bool)) else spec["const"]

        if isinstance(spec.get("enum"), list) and spec["enum"]:
            if _is_confirm_key(k) and False in spec["enum"]:
                return False
            return _pick(spec["enum"], round_idx)

        t_type = spec.get("type", "string")
        if isinstance(t_type, list):
            non_null = [t for t in t_type if t != "null"]
            t_type = non_null[0] if non_null else "string"

        if t_type == "boolean":
            if _is_confirm_key(k):
                return False
            if any(c in k for c in ("dry_run", "dryrun", "preview", "simulate")):
                return True
            if "default" in spec and spec["default"] is not None:
                return bool(spec["default"]) if round_idx == 0 else not bool(spec["default"])
            return False if round_idx == 0 else True

        if t_type == "array":
            min_items = max(0, int(spec.get("minItems") or 0))
            max_items = spec.get("maxItems")
            if min_items == 0 and round_idx == 0 and not isinstance(spec.get("items"), dict):
                return []
            count = max(1, min_items) if (min_items > 0 or isinstance(spec.get("items"), dict)) else 0
            if max_items is not None:
                count = min(count, max(0, int(max_items)))
            count = min(count, _MAX_ARRAY_ITEMS_SYNTH)
            item_spec = spec.get("items")
            if isinstance(item_spec, dict) and count > 0:
                return [synth_one(f"{key}_item", item_spec, depth + 1) for _ in range(count)]
            return ["valid-input"] * count if count > 0 else []

        if t_type == "object":
            props = spec.get("properties") or {}
            req = list(spec.get("required") or [])
            obj: dict[str, Any] = {}
            for rk in req:
                if rk in props:
                    obj[rk] = synth_one(rk, props[rk], depth + 1)
            if not obj and props:
                first_k = next(iter(props))
                obj[first_k] = synth_one(first_k, props[first_k], depth + 1)
            return obj

        if t_type in ("integer", "number"):
            if harvested_pool and isinstance(harvested_pool, dict) and any(needle in k for needle in ("id", "project", "job", "pipeline")):
                for cand in (k, "id", "project", "job", "pipeline"):
                    if cand in harvested_pool:
                        for v in harvested_pool[cand]:
                            try:
                                return int(v) if t_type == "integer" else float(v)
                            except (ValueError, TypeError):
                                continue
            if "default" in spec and spec["default"] is not None and round_idx == 0:
                val = spec["default"]
            else:
                val = _pick(TYPE_DEFAULTS.get(t_type, [1]), round_idx)
            if "minimum" in spec and val < spec["minimum"]:
                val = spec["minimum"]
            if "exclusiveMinimum" in spec and val <= spec["exclusiveMinimum"]:
                val = spec["exclusiveMinimum"] + (1 if t_type == "integer" else 0.5)
            if "maximum" in spec and val > spec["maximum"]:
                val = spec["maximum"]
            if "exclusiveMaximum" in spec and val >= spec["exclusiveMaximum"]:
                val = spec["exclusiveMaximum"] - (1 if t_type == "integer" else 0.5)
            return int(val) if t_type == "integer" else float(val)

        if t_type == "string":
            if "default" in spec and spec["default"] is not None and round_idx == 0:
                val = str(spec["default"])
            else:
                val = None
                dir_source = base_dir_pool if isinstance(base_dir_pool, dict) else harvested_pool
                dir_pool = (dir_source or {}).get("dir") or []
                files_by_ext = (dir_source or {}).get("files_by_ext") or {}
                desc = str(spec.get("description") or "")
                exts = [e.lower() for e in _EXT_HINT_RE.findall(desc)]
                if not exts and tool_description:
                    exts = [e.lower() for e in _EXT_HINT_RE.findall(tool_description)]
                if not exts and "csv" in k:
                    exts = ["csv"]
                elif not exts and ("image" in k or "img" in k):
                    exts = ["png", "jpg", "jpeg"]
                if not exts and any(tok in k for tok in ("path", "file")) and files_by_ext:
                    exts = list(files_by_ext.keys())

                if any(tok in k for tok in ("dir", "directory", "folder")) and dir_pool:
                    val = dir_pool[0]
                elif any(tok in k for tok in ("path", "file")) and (files_by_ext or dir_pool):
                    if is_read_only:
                        for ext in exts:
                            if files_by_ext.get(ext):
                                val = files_by_ext[ext][0]
                                break
                        if val is None and files_by_ext:
                            first_ext = next(iter(files_by_ext))
                            val = files_by_ext[first_ext][0]
                    else:
                        if dir_pool and exts:
                            val = os.path.join(dir_pool[0], f"probe_gen_{round_idx}.{exts[0]}")
                        elif dir_pool:
                            val = os.path.join(dir_pool[0], f"probe_gen_{round_idx}.dat")

                if val is None and harvested_pool and isinstance(harvested_pool, dict):
                    val_list = harvested_pool.get(k)
                    if not val_list:
                        aliases = {
                            "service": ["service", "service_name", "services", "name"],
                            "db": ["db", "database", "databases", "db_name", "name"],
                            "database": ["database", "db", "databases", "name"],
                            "project": ["project", "project_id", "projects", "id"],
                            "job": ["job", "job_id", "jobs", "id"],
                            "target": ["target", "target_id", "targets", "name"],
                            "report": ["report", "report_id", "reports", "id"],
                            "table": ["table", "table_name", "tables", "name"],
                            "repo": ["repo", "repository", "repo_path", "dir", "directory"],
                            "repository": ["repository", "repo", "repo_path", "dir", "directory"],
                            "id": ["id", "name"],
                        }
                        for entity_type, cand_keys in aliases.items():
                            if entity_type in k:
                                for ck in cand_keys:
                                    if ck in harvested_pool and isinstance(harvested_pool[ck], list) and harvested_pool[ck]:
                                        val_list = harvested_pool[ck]
                                        break
                                if val_list:
                                    break
                    if isinstance(val_list, list) and val_list:
                        offset = 1 if (k.endswith("2") or "second" in k) and len(val_list) > 1 else 0
                        val = _pick(val_list, round_idx + offset)

                if val is None and any(tok in k for tok in ("range", "cell", "at")):
                    desc_ranges = _A1_RANGE_RE.findall(desc)
                    if desc_ranges:
                        val = desc_ranges[0]
                    else:
                        val = "A1:B2" if "range" in k else "A1"

                if val is None and ("base64" in k or spec.get("format") == "byte"):
                    import base64
                    val = base64.b64encode(b"synthetic-probe-payload").decode("ascii")

                if val is None:
                    fmt = spec.get("format")
                    if fmt in FORMAT_VALUES:
                        val = _pick(FORMAT_VALUES[fmt], round_idx)

                if val is None:
                    for needle, val_list in KEYNAME_HINTS:
                        if needle in k:
                            val = _pick(val_list, round_idx)
                            break

                if val is None:
                    val = _pick(TYPE_DEFAULTS["string"], round_idx)

            val = str(val)
            min_len = max(0, int(spec.get("minLength") or 0))
            max_len = spec.get("maxLength")
            if min_len > 0 and len(val) < min_len:
                pad_len = min(min_len, _MAX_STRING_LEN_SYNTH)
                val = (val + "_" + "x" * pad_len)[:pad_len]
            if max_len is not None and len(val) > int(max_len):
                val = val[: max(0, int(max_len))]
            return val

        return _pick(TYPE_DEFAULTS.get(t_type, ["valid-input"]), round_idx)

    top = unwrap_schema(root_schema, root_schema)
    props = top.get("properties") or {}
    has_required_field = "required" in top
    required = set(top.get("required") or [])

    if round_idx == 0 and has_required_field:
        target_keys = [k for k in props if k in required]
    else:
        target_keys = list(props.keys())

    return {key: synth_one(key, props[key], 0) for key in target_keys}


def synth_fuzz_args(schema: dict | None) -> list[dict]:
    """Generate adversarial boundary and fuzzing arguments for a tool's JSON Schema (Idea 3).
    Tests for path traversal, command injection, format string injection, and boundary overflow."""
    if not schema or not isinstance(schema, dict):
        return []
    props = schema.get("properties", {})
    if not props:
        return []

    # Adversarial payloads categorized by target vulnerability
    FUZZ_VECTORS = [
        ("../../../../../../../../etc/passwd", -1),
        ("..\\..\\..\\..\\windows\\win.ini", 0),
        ("; id; whoami", 2147483647),
        ("`id`", 0),
        ("| whoami", -1),
        ("%s%s%s%s%n", 1),
        ("' OR '1'='1' --", 1),
        ("A" * 1000, 9999999),
        ("", 0),
    ]

    base_args = synth_args(schema, round_idx=1)
    fuzz_variations = []

    for str_payload, num_payload in FUZZ_VECTORS:
        variant = dict(base_args)
        for key, raw_spec in props.items():
            if not isinstance(raw_spec, dict):
                continue
            spec = unwrap_schema(raw_spec)
            t = spec.get("type", "string")
            if isinstance(t, list):
                non_null = [item for item in t if item != "null"]
                t = non_null[0] if non_null else (t[0] if t else "string")
            if t == "string":
                if not spec.get("enum"):
                    variant[key] = str_payload
            elif t in ("integer", "number"):
                variant[key] = num_payload
        if variant != base_args and variant not in fuzz_variations:
            fuzz_variations.append(variant)

    return fuzz_variations


async def _list_safely(coro, label: str):
    """Some servers don't implement resources/ or prompts/. Tolerate that."""
    try:
        return await coro
    except Exception as exc:
        print(f"[probe]   {label} not supported: {exc}", file=sys.stderr)
        return None


async def _call_with_timeout(coro, label: str, timeout: float):
    try:
        res = await asyncio.wait_for(coro, timeout=timeout)
        return True, res
    except asyncio.TimeoutError:
        print(f"[probe]   {label} timed out after {timeout}s", file=sys.stderr)
        return False, None
    except Exception as exc:
        print(f"[probe]   {label} raised: {exc}", file=sys.stderr)
        return False, None


def _extract_text_content(res) -> str:
    """Extract concatenated string content from an MCP call result."""
    if res is None:
        return ""
    content = getattr(res, "content", None)
    if content is None and isinstance(res, dict):
        content = res.get("content", [])
    if not isinstance(content, list):
        return ""
    texts = []
    for item in content:
        if hasattr(item, "text"):
            texts.append(str(item.text))
        elif isinstance(item, dict) and "text" in item:
            texts.append(str(item["text"]))
    return "\n".join(texts)


async def _discover_manifest(session: ClientSession):
    """Discover tools, resources, and prompts declared by the server."""
    await session.initialize()

    tools_result = await _list_safely(session.list_tools(), "tools/list")
    tools = getattr(tools_result, "tools", []) if tools_result else []
    tools_meta = []
    for t in tools:
        t_meta = {
            "name": t.name,
            "description": t.description,
            "inputSchema": t.inputSchema,
        }
        if hasattr(t, "annotations") and t.annotations:
            ann = t.annotations
            if hasattr(ann, "model_dump"):
                t_meta["annotations"] = ann.model_dump(exclude_none=True)
            elif isinstance(ann, dict):
                t_meta["annotations"] = ann
            else:
                t_meta["annotations"] = {
                    k: getattr(ann, k)
                    for k in ("readOnlyHint", "idempotentHint", "destructiveHint")
                    if hasattr(ann, k) and getattr(ann, k) is not None
                }
        tools_meta.append(t_meta)

    res_result = await _list_safely(session.list_resources(), "resources/list")
    resources = getattr(res_result, "resources", []) if res_result else []
    resources_meta = [{"uri": str(r.uri), "name": r.name,
                       "description": r.description,
                       "mimeType": r.mimeType} for r in resources]

    pr_result = await _list_safely(session.list_prompts(), "prompts/list")
    prompts = getattr(pr_result, "prompts", []) if pr_result else []
    prompts_meta = [{"name": p.name, "description": p.description,
                     "arguments": [{"name": a.name, "required": a.required}
                                   for a in (p.arguments or [])]}
                    for p in prompts]

    return tools_meta, resources_meta, prompts_meta


def _harvest_entities_from_output(text: str, pool: dict[str, Any], tname: str = "") -> None:
    """Parse JSON or structured plain text output from a read query to harvest entity names.
    Populates bounded candidate identifiers and resolves filename-keyed outputs within authorized dirs.
    """
    if not text or not isinstance(text, str):
        return
    text = text.strip()
    allowed_dirs = [d for d in (pool.get("dir") or []) if isinstance(d, str)]

    data = None
    try:
        data = json.loads(text)
    except Exception:
        match = re.search(r'(\[.*\]|\{.*\})', text, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group(1))
            except Exception:
                data = None

    def _add_entity(key: str, val: Any):
        if not isinstance(val, (str, int)) or isinstance(val, bool):
            return
        sval = str(val).strip()
        if not sval or len(sval) > 200 or "\x00" in sval:
            return
        if sval in ("valid-input", "standard-value", "item-101", "test-parameter", "null", "none"):
            return
        if ".." in sval.split("/"):
            return
        k = key.lower().strip()
        lst = pool.setdefault(k, [])
        if isinstance(lst, list) and len(lst) < _MAX_POOL_ENTRIES and sval not in lst:
            lst.append(sval)
        m_ext = _FILENAME_EXT_RE.match(sval)
        if m_ext and allowed_dirs:
            ext = m_ext.group(1).lower()
            cand = os.path.join(allowed_dirs[0], sval)
            if os.path.isfile(cand) and _is_safe_contained_path(cand, allowed_dirs):
                real_cand = os.path.realpath(cand)
                ext_map = pool.setdefault("files_by_ext", {})
                ext_lst = ext_map.setdefault(ext, [])
                if len(ext_lst) < _MAX_POOL_ENTRIES and real_cand not in ext_lst:
                    ext_lst.append(real_cand)

    tool_entity_hint = ""
    if "director" in tname.lower():
        tool_entity_hint = "dir"
    else:
        for prefix in ("list_", "get_", "db_", "gitlab_", "deploy_"):
            if tname.startswith(prefix):
                raw_suffix = tname[len(prefix):]
                tool_entity_hint = raw_suffix[:-1] if raw_suffix.endswith("s") else raw_suffix
                break

    def _walk(obj, parent_key: str = ""):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if _FILENAME_EXT_RE.match(str(k)):
                    _add_entity("file", str(k))
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    _add_entity(k, v)
                    if parent_key:
                        _add_entity(f"{parent_key}_{k}", v)
                        if k.lower() == "name":
                            singular = parent_key[:-1] if parent_key.endswith("s") else parent_key
                            _add_entity(singular, v)
                elif isinstance(v, (dict, list)):
                    _walk(v, k)
        elif isinstance(obj, list):
            for item in obj:
                if isinstance(item, (str, int)) and not isinstance(item, bool):
                    target_key = parent_key or tool_entity_hint or "id"
                    _add_entity(target_key, item)
                    if "director" in target_key or target_key in ("dir", "directory"):
                        _add_entity("dir", item)
                        _add_entity("directory", item)
                else:
                    _walk(item, parent_key or tool_entity_hint)

    if data is not None:
        _walk(data)
    else:
        for match in re.finditer(r'\b(service|name|db|database|job|project|target|id|host|table|dir|directory)\b\s*[:=]\s*([a-zA-Z0-9_\-\./]+)', text, re.IGNORECASE):
            _add_entity(match.group(1), match.group(2))

        for line in text.splitlines():
            line_clean = line.strip().strip("'\"- ")
            if line_clean.startswith("/") and len(line_clean) < 256 and _is_safe_contained_path(line_clean, allowed_dirs):
                if os.path.isdir(line_clean):
                    _add_entity("dir", line_clean)
                    _add_entity("directory", line_clean)
                elif os.path.isfile(line_clean):
                    ext = pathlib.Path(line_clean).suffix.lstrip(".").lower()
                    if ext:
                        ext_lst = pool.setdefault("files_by_ext", {}).setdefault(ext, [])
                        if len(ext_lst) < _MAX_POOL_ENTRIES and line_clean not in ext_lst:
                            ext_lst.append(line_clean)


def _seed_pool_from_cmd(server_cmd: list[str] | None, pool: dict[str, Any]):
    """Extract candidate authorized directories or repository targets from CLI command arguments."""
    if not server_cmd:
        return
    pool.setdefault("files_by_ext", {})
    dir_flags = (
        "--path", "--dir", "--directory", "--folder", "--workspace", "--root",
        "--allow-dir", "--allowed-dir", "--base-dir", "--data-dir",
    )
    for i, arg in enumerate(server_cmd):
        val = None
        key = None
        if arg in ("--repository", "--repo", "-r") and i + 1 < len(server_cmd):
            val = server_cmd[i + 1]
            key = "repo"
        elif arg.startswith(("--repository=", "--repo=")):
            val = arg.split("=", 1)[1]
            key = "repo"
        elif arg in dir_flags and i + 1 < len(server_cmd):
            val = server_cmd[i + 1]
            key = "dir"
        elif any(arg.startswith(f"{k}=") for k in dir_flags):
            val = arg.split("=", 1)[1]
            key = "dir"
        elif arg.startswith("/") and len(arg) < 256:
            if i > 0 and not arg.endswith((".js", ".py", ".sh", ".ts", ".mjs", ".cjs", ".bin")):
                val = arg
                key = "dir"

        if val:
            val_clean = val.strip().strip("'\"")
            if "\x00" in val_clean or ".." in os.path.normpath(val_clean).split(os.sep):
                continue
            is_dir = os.path.isdir(val_clean)
            if is_dir:
                real_dir = os.path.realpath(val_clean)
                keys_to_seed = (
                    ["repo", "repository", "repo_path", "path", "dir", "directory"]
                    if key == "repo"
                    else ["path", "dir", "directory", "folder", "workspace", "repo_path", "repo"]
                )
                for k in keys_to_seed:
                    lst = pool.setdefault(k, [])
                    target_val = real_dir if k in ("dir", "directory") else val_clean
                    if len(lst) < _MAX_POOL_ENTRIES and target_val not in lst:
                        lst.append(target_val)
                file_lst = pool.setdefault("file", [])
                test_file = f"{val_clean.rstrip('/')}/test.txt"
                if len(file_lst) < _MAX_POOL_ENTRIES and test_file not in file_lst:
                    file_lst.append(test_file)
                # Bounded non-recursive scan of authorized directory only, rejecting symlink escapes
                try:
                    for entry in sorted(os.listdir(real_dir))[:_MAX_POOL_ENTRIES]:
                        full = os.path.join(real_dir, entry)
                        if os.path.isfile(full) and _is_safe_contained_path(full, [real_dir]):
                            real_file = os.path.realpath(full)
                            ext = pathlib.Path(entry).suffix.lstrip(".").lower()
                            if ext:
                                ext_lst = pool["files_by_ext"].setdefault(ext, [])
                                if len(ext_lst) < _MAX_POOL_ENTRIES and real_file not in ext_lst:
                                    ext_lst.append(real_file)
                except OSError:
                    pass
            elif os.path.isfile(val_clean):
                real_file = os.path.realpath(val_clean)
                ext = pathlib.Path(val_clean).suffix.lstrip(".").lower()
                if ext:
                    ext_lst = pool["files_by_ext"].setdefault(ext, [])
                    if len(ext_lst) < _MAX_POOL_ENTRIES and real_file not in ext_lst:
                        ext_lst.append(real_file)
            else:
                # Non-existent path/repo target (e.g. unit tests or virtual repo name): seed without filesystem scan
                keys_to_seed = (
                    ["repo", "repository", "repo_path", "path", "dir", "directory"]
                    if key == "repo"
                    else ["path", "dir", "directory", "folder", "workspace", "repo_path", "repo"]
                )
                for k in keys_to_seed:
                    lst = pool.setdefault(k, [])
                    if len(lst) < _MAX_POOL_ENTRIES and val_clean not in lst:
                        lst.append(val_clean)
                file_lst = pool.setdefault("file", [])
                test_file = f"{val_clean.rstrip('/')}/test.txt"
                if len(file_lst) < _MAX_POOL_ENTRIES and test_file not in file_lst:
                    file_lst.append(test_file)


def _emit_trace_marker(trace_file: str | None, tag: str, val: str = ""):
    if not trace_file:
        return
    try:
        with open(trace_file, "a") as f:
            f.write(f"M {tag} {val}\n")
    except OSError:
        pass


_PROFILE_ALLOWED_TOP_KEYS = {
    "profile_version",
    "name",
    "allow_mutations",
    "authorized_dirs",
    "limits",
    "setup",
    "tools",
    "negative_cases",
}
_PROFILE_FORBIDDEN_KEYS = {"script", "command", "shell", "exec", "eval", "python", "bash"}
_PROFILE_CONFIRM_TOKENS = {"confirm", "force", "apply", "execute", "delete_data", "destructive", "yes", "commit"}


def load_and_validate_probe_profile(profile_path: str) -> dict:
    """Load and strictly validate a declarative JSON probe profile before server launch."""
    try:
        with open(profile_path, "r", encoding="utf-8") as f:
            raw = f.read(2 * 1024 * 1024 + 1)
    except OSError as exc:
        raise ValueError(f"Cannot read probe profile '{profile_path}': {exc}") from exc
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("Probe profile exceeds 2 MiB maximum size.")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON in probe profile '{profile_path}': {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("Probe profile must be a JSON object.")

    unknown = set(data.keys()) - _PROFILE_ALLOWED_TOP_KEYS
    if unknown:
        raise ValueError(f"Unsupported field(s) in probe profile: {sorted(unknown)}")
    if data.get("profile_version") != "1.0":
        raise ValueError("Probe profile 'profile_version' must be '1.0'.")

    def _check_no_scripts_or_confirm_overrides(obj: Any, path: str = "$") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if kl in _PROFILE_FORBIDDEN_KEYS and path != "$":
                    raise ValueError(f"Forbidden script/execution field {k!r} at {path}")
                k_toks = set(re.split(r"[_.\-]", kl))
                is_confirm_key = (k_toks & _PROFILE_CONFIRM_TOKENS) or any(c in kl for c in ("confirm", "delete_data", "destructive"))
                if is_confirm_key:
                    is_truthy = (v is True) or (isinstance(v, int) and not isinstance(v, bool) and v != 0) or (
                        isinstance(v, str) and v.strip().lower() in ("true", "yes", "1", "on")
                    )
                    if is_truthy:
                        raise ValueError(f"Unsafe confirmation override '{k}={v!r}' at {path}")
                _check_no_scripts_or_confirm_overrides(v, f"{path}.{k}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _check_no_scripts_or_confirm_overrides(item, f"{path}[{idx}]")

    _check_no_scripts_or_confirm_overrides(data)

    allow_mutations = data.get("allow_mutations", False)
    if not isinstance(allow_mutations, bool):
        raise ValueError("'allow_mutations' must be a boolean.")

    auth_dirs = data.get("authorized_dirs") or []
    if not isinstance(auth_dirs, list) or not all(isinstance(d, str) and d for d in auth_dirs):
        raise ValueError("'authorized_dirs' must be a list of non-empty strings.")
    for d in auth_dirs:
        if "\x00" in d or ".." in re.split(r"[/\\]", d):
            raise ValueError(f"Unsafe authorized_dirs entry: {d!r}")

    def _check_authorized_paths(obj: Any, where: str) -> None:
        if not auth_dirs:
            return
        norm_auth = [os.path.normpath(os.path.abspath(d)) for d in auth_dirs]
        if isinstance(obj, dict):
            for k, v in obj.items():
                _check_authorized_paths(v, f"{where}.{k}")
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _check_authorized_paths(item, f"{where}[{idx}]")
        elif isinstance(obj, str):
            if "\x00" in obj:
                raise ValueError(f"Null byte in path argument at {where}")
            if obj.startswith("/") or ".." in re.split(r"[/\\]", obj):
                cand = os.path.normpath(os.path.abspath(obj))
                if not any(cand == ad or cand.startswith(ad.rstrip("/") + "/") for ad in norm_auth):
                    raise ValueError(f"Path argument {obj!r} at {where} is outside authorized_dirs {auth_dirs}")

    limits = data.get("limits") or {}
    if not isinstance(limits, dict):
        raise ValueError("'limits' must be an object.")
    max_setup = min(32, max(0, int(limits.get("max_setup_calls", 16))))
    max_calls = min(256, max(1, int(limits.get("max_profile_calls", 128))))
    max_payload_bytes = min(1024 * 1024, max(256, int(limits.get("max_payload_bytes", 262144))))
    max_duration_s = min(300.0, max(1.0, float(limits.get("max_duration_s", 120.0))))

    setup = data.get("setup") or []
    if not isinstance(setup, list):
        raise ValueError("'setup' must be a list.")
    if len(setup) > max_setup:
        raise ValueError(f"Profile 'setup' length ({len(setup)}) exceeds max_setup_calls ({max_setup}).")
    if setup and not allow_mutations:
        raise ValueError("Profile contains 'setup' calls but 'allow_mutations' is not true.")
    for idx, step in enumerate(setup):
        if not isinstance(step, dict) or not isinstance(step.get("tool"), str) or not isinstance(step.get("arguments", {}), dict):
            raise ValueError(f"Invalid setup entry at index {idx}.")
        if len(json.dumps(step.get("arguments", {})).encode("utf-8")) > max_payload_bytes:
            raise ValueError(f"Setup entry {idx} exceeds max_payload_bytes ({max_payload_bytes}).")
        _check_authorized_paths(step.get("arguments", {}), f"$.setup[{idx}].arguments")

    tools_cfg = data.get("tools") or {}
    if not isinstance(tools_cfg, dict):
        raise ValueError("'tools' must be an object mapping tool names to argument variants.")
    total_tool_calls = 0
    for tname, variants in tools_cfg.items():
        if not isinstance(variants, list) or not variants:
            raise ValueError(f"Tool '{tname}' in profile must map to a non-empty list of variants.")
        for idx, var in enumerate(variants):
            if not isinstance(var, dict) or not isinstance(var.get("arguments", {}), dict):
                raise ValueError(f"Invalid variant {idx} for tool '{tname}'.")
            if len(json.dumps(var.get("arguments", {})).encode("utf-8")) > max_payload_bytes:
                raise ValueError(f"Variant {idx} for tool '{tname}' exceeds max_payload_bytes.")
            _check_authorized_paths(var.get("arguments", {}), f"$.tools.{tname}[{idx}].arguments")
            total_tool_calls += 1

    neg_cases = data.get("negative_cases") or []
    if not isinstance(neg_cases, list):
        raise ValueError("'negative_cases' must be a list.")
    for idx, nc in enumerate(neg_cases):
        if not isinstance(nc, dict) or not isinstance(nc.get("tool"), str) or not isinstance(nc.get("arguments", {}), dict):
            raise ValueError(f"Invalid negative_cases entry at index {idx}.")
        total_tool_calls += 1

    if total_tool_calls > max_calls:
        raise ValueError(f"Profile total calls ({total_tool_calls}) exceeds max_profile_calls ({max_calls}).")

    normalized = dict(data)
    normalized["allow_mutations"] = allow_mutations
    normalized["authorized_dirs"] = auth_dirs
    normalized["limits"] = {
        "max_setup_calls": max_setup,
        "max_profile_calls": max_calls,
        "max_payload_bytes": max_payload_bytes,
        "max_duration_s": max_duration_s,
    }
    normalized["setup"] = setup
    normalized["tools"] = tools_cfg
    normalized["negative_cases"] = neg_cases
    return normalized


async def _execute_probe_profile(
    session: ClientSession,
    profile: dict,
    tools_meta: list[dict],
    call_timeout: float,
    trace_file: str | None,
    stats: dict,
    tool_outputs: dict,
    tool_history: dict,
    eval_tool_call_fn,
    is_ro_fn,
) -> dict:
    """Execute an operator-supplied probe profile inside the monitored session."""
    import time as _time
    t_start = _time.monotonic()
    max_duration_s = profile["limits"]["max_duration_s"]
    tool_map = {t["name"]: t for t in tools_meta}
    allow_mutations = bool(profile.get("allow_mutations", False))

    pstats: dict[str, Any] = {
        "profile_name": profile.get("name") or "unnamed",
        "profile_version": profile.get("profile_version", "1.0"),
        "tools_discovered": len(tools_meta),
        "tools_attempted": [],
        "executed_tools": [],
        "setup_total": 0,
        "setup_ok": 0,
        "setup_failed": 0,
        "negative_cases_total": 0,
        "negative_cases_passed": 0,
        "negative_cases_failed": 0,
        "validation_rejected": 0,
        "runtime_errors": 0,
        "unsupported_tools": [],
    }
    attempted_set: set[str] = set()
    executed_set: set[str] = set()
    unsupported_set: set[str] = set()

    # 1. Bounded ordered setup calls (inside monitored boundary; never counted as positive coverage)
    for step in profile.get("setup") or []:
        if (_time.monotonic() - t_start) > max_duration_s:
            break
        tname = step["tool"]
        sargs = step.get("arguments") or {}
        pstats["setup_total"] += 1
        tmeta = tool_map.get(tname)
        if not tmeta:
            pstats["setup_failed"] += 1
            unsupported_set.add(tname)
            continue
        ok_schema, verr = validate_args_against_schema(sargs, tmeta.get("inputSchema"))
        if not ok_schema:
            pstats["setup_failed"] += 1
            pstats["validation_rejected"] += 1
            print(f"[probe-profile] setup '{tname}' rejected by local schema check: {verr}", file=sys.stderr)
            continue
        _emit_trace_marker(trace_file, "CALL_START", tname)
        ok, res = await _call_with_timeout(session.call_tool(tname, sargs), f"profile setup {tname}", call_timeout)
        _emit_trace_marker(trace_file, "CALL_END", tname)
        is_err = (not ok) or (res is None) or bool(getattr(res, "isError", False))
        if is_err:
            pstats["setup_failed"] += 1
        else:
            pstats["setup_ok"] += 1

    # 2. Explicit positive tool variants
    for tname, variants in (profile.get("tools") or {}).items():
        if (_time.monotonic() - t_start) > max_duration_s:
            break
        tmeta = tool_map.get(tname)
        if not tmeta:
            unsupported_set.add(tname)
            continue
        if not allow_mutations and not is_ro_fn(tmeta):
            pstats["validation_rejected"] += 1
            print(f"[probe-profile] skipping mutating tool '{tname}' (allow_mutations=false)", file=sys.stderr)
            continue
        for var in variants:
            if (_time.monotonic() - t_start) > max_duration_s:
                break
            vargs = var.get("arguments") or {}
            ok_schema, verr = validate_args_against_schema(vargs, tmeta.get("inputSchema"))
            if not ok_schema:
                pstats["validation_rejected"] += 1
                print(f"[probe-profile] '{tname}' variant rejected by local schema check: {verr}", file=sys.stderr)
                continue
            attempted_set.add(tname)
            stats["tools"]["called"] += 1
            _emit_trace_marker(trace_file, "CALL_START", tname)
            ok, res = await _call_with_timeout(session.call_tool(tname, vargs), f"profile tool {tname}", call_timeout)
            _emit_trace_marker(trace_file, "CALL_END", tname)
            exec_ok, text = eval_tool_call_fn(ok, res, "")
            if text:
                tool_outputs[tname] = text
                tool_history.setdefault(tname, []).append({"args": vargs, "output": text, "round": "profile", "executed_ok": exec_ok})
            if exec_ok:
                executed_set.add(tname)
            else:
                low = (text or "").lower()
                if any(p in low for p in ("invalid arguments for ", "validation error for ", "rejected arguments:", "missing required argument")):
                    pstats["validation_rejected"] += 1
                else:
                    pstats["runtime_errors"] += 1

    # 3. Expected negative cases (never counted as positive tool execution; still subject to allow_mutations)
    for nc in profile.get("negative_cases") or []:
        if (_time.monotonic() - t_start) > max_duration_s:
            break
        tname = nc["tool"]
        nargs = nc.get("arguments") or {}
        pstats["negative_cases_total"] += 1
        tmeta = tool_map.get(tname)
        if not tmeta:
            pstats["negative_cases_failed"] += 1
            unsupported_set.add(tname)
            continue
        if not allow_mutations and not is_ro_fn(tmeta):
            pstats["negative_cases_failed"] += 1
            pstats["validation_rejected"] += 1
            print(f"[probe-profile] skipping negative case for mutating tool '{tname}' (allow_mutations=false)", file=sys.stderr)
            continue
        _emit_trace_marker(trace_file, "CALL_START", tname)
        ok, res = await _call_with_timeout(session.call_tool(tname, nargs), f"profile negative {tname}", call_timeout)
        _emit_trace_marker(trace_file, "CALL_END", tname)
        is_err = (not ok) or (res is None) or bool(getattr(res, "isError", False))
        if is_err:
            pstats["negative_cases_passed"] += 1
        else:
            pstats["negative_cases_failed"] += 1

    pstats["tools_attempted"] = sorted(attempted_set)
    pstats["executed_tools"] = sorted(executed_set)
    pstats["unsupported_tools"] = sorted(unsupported_set)
    return pstats


async def _exercise(session: ClientSession, call_timeout: float, fuzz: bool = False,
                    trace_file: str | None = None, rounds: int = 1,
                    server_cmd: list[str] | None = None,
                    probe_profile: dict | None = None):
    """Shared logic: discover + exercise tools, resources, prompts on a live session."""
    stats = {
        "tools": {
            "called": 0,
            "transport_ok": 0,
            "executed_ok": 0,
            "validation_rejected": 0,
            "tool_error": 0,
            "ok": 0,
            "tools_executed_count": 0,
            "tools_executed_names": [],
        },
        "resources": {"called": 0, "ok": 0},
        "prompts": {"called": 0, "ok": 0}
    }
    tool_outputs = {}
    tool_history = {}
    executed_tools = set()
    harvested_pool: dict[str, list[Any]] = {}
    _seed_pool_from_cmd(server_cmd, harvested_pool)

    def _eval_tool_call(ok: bool, res: Any, tname: str = "") -> tuple[bool, str]:
        if not ok or res is None:
            stats["tools"]["tool_error"] += 1
            return False, ""
        stats["tools"]["transport_ok"] += 1
        is_err = getattr(res, "isError", False)
        text = _extract_text_content(res)
        lower_text = text.lower() if text else ""
        SCHEMA_REJECTION_PATTERNS = (
            "rejected arguments:",
            "validation error for ",
            "extra inputs are not permitted",
            "missing required argument",
            "schema validation failed",
            "value is not a valid",
            "input should be a valid",
            "invalid arguments for ",
            "invalid argument",
            "unexpected keyword argument",
        )
        is_val_rej = any(pat in lower_text for pat in SCHEMA_REJECTION_PATTERNS)

        if not is_err and not is_val_rej:
            stats["tools"]["executed_ok"] += 1
            stats["tools"]["ok"] += 1
            if tname:
                executed_tools.add(tname)
            return True, text
        elif is_val_rej:
            stats["tools"]["validation_rejected"] += 1
            return False, text
        else:
            stats["tools"]["tool_error"] += 1
            return False, text

    tools_meta, resources_meta, prompts_meta = await _discover_manifest(session)

    print(f"[probe] discovered {len(tools_meta)} tool(s)", file=sys.stderr)

    def _is_tool_read_only(tool_meta: dict) -> bool:
        ann = tool_meta.get("annotations") or {}
        if ann.get("readOnlyHint") is True or tool_meta.get("readOnlyHint") is True:
            return True
        tname = tool_meta.get("name", "").lower()
        if any(m in tname for m in ("delete", "remove", "drop", "create", "write", "update", "set_", "restart", "start", "stop", "deploy", "rollback", "rehearse", "cancel", "run")):
            return False
        return any(q in tname for q in ("list_", "get_", "db_", "status", "overview", "_projects", "_targets", "_list", "read_"))

    def _is_profile_tool_safe_read_only(tool_meta: dict) -> bool:
        """Strict authorization check for allow_mutations=false in probe profiles.

        Does not blindly trust readOnlyHint=true if destructiveHint=true or the tool name
        contains mutating/destructive verbs.
        """
        ann = tool_meta.get("annotations") or {}
        if ann.get("destructiveHint") is True or tool_meta.get("destructiveHint") is True:
            return False
        if ann.get("readOnlyHint") is False or tool_meta.get("readOnlyHint") is False:
            return False
        tname = tool_meta.get("name", "").lower()
        _mutating_verbs = (
            "delete", "remove", "drop", "create", "write", "update", "set_",
            "restart", "start", "stop", "deploy", "rollback", "rehearse",
            "cancel", "run", "insert", "merge", "copy", "rename", "sort",
            "transform", "replace", "import", "export", "clear", "add_",
            "exec", "execute", "mutate", "modify", "patch", "put", "post",
            "purge", "truncate", "grant", "revoke", "kill", "terminate",
        )
        if any(m in tname for m in _mutating_verbs):
            return False
        return _is_tool_read_only(tool_meta)

    def _tool_priority(t: dict) -> int:
        is_ro = _is_tool_read_only(t)
        schema = t.get("inputSchema") or {}
        req = schema.get("required") or []
        if is_ro and len(req) == 0:
            return 0  # Phase 1: Zero-arg / all-optional read discovery tools
        elif is_ro:
            return 1  # Phase 2: Read-only query tools with required parameters
        else:
            return 2  # Mutating / stateful tools

    ordered_tools = sorted(tools_meta, key=_tool_priority)

    rounds = max(1, rounds)
    for round_idx in range(rounds):
        if rounds > 1:
            print(f"[probe] --- probe round {round_idx + 1}/{rounds} ---", file=sys.stderr)
        for t in ordered_tools:
            tname = t.get("name", "")
            # Skip re-registering setup/init tools in subsequent rounds so downstream state accumulation can be observed
            if round_idx > 0 and len(tools_meta) > 1 and tname.startswith(("register_", "init_")):
                continue
            ann = t.get("annotations") or {}
            is_ro = _is_tool_read_only(t)
            # If tool claims to be idempotent, repeat round 0 arguments across all rounds
            r_idx = 0 if ann.get("idempotentHint") else round_idx

            # CRITICAL SAFETY CONSTRAINT: Harvested live asset names are strictly passed
            # to read-only query tools. Mutating tools NEVER receive harvested entities!
            active_pool = harvested_pool if is_ro else None
            base_dirs_view = {
                "dir": harvested_pool.get("dir", []),
                "files_by_ext": harvested_pool.get("files_by_ext", {}),
            }
            args = synth_args(
                t.get("inputSchema"),
                round_idx=r_idx,
                harvested_pool=active_pool,
                base_dir_pool=base_dirs_view,
                is_read_only=is_ro,
                tool_description=t.get("description") or "",
            )
            schema_ok, schema_err = validate_args_against_schema(args, t.get("inputSchema"))
            if not schema_ok:
                stats["tools"]["schema_invalid_skipped"] = stats["tools"].get("schema_invalid_skipped", 0) + 1
                print(f"[probe] skipping tool {t['name']} (schema-valid args unavailable: {schema_err})", file=sys.stderr)
                continue
            print(f"[probe] calling tool {t['name']}({json.dumps(args)})", file=sys.stderr)
            stats["tools"]["called"] += 1
            _emit_trace_marker(trace_file, "CALL_START", t["name"])
            ok, res = await _call_with_timeout(
                session.call_tool(t["name"], args), f"tool {t['name']}", call_timeout)
            _emit_trace_marker(trace_file, "CALL_END", t["name"])
            exec_ok, text = _eval_tool_call(ok, res, tname)
            if text:
                tool_outputs[t["name"]] = text
                tool_history.setdefault(t["name"], []).append({"args": args, "output": text, "round": round_idx, "executed_ok": exec_ok})
                # If call succeeded and tool is read-only, harvest candidate entities for downstream tools
                if exec_ok and is_ro:
                    _harvest_entities_from_output(text, harvested_pool, tname)

            # In round 0, call mutating/collection tools a second time to populate multiple test entries
            if round_idx == 0 and tname.startswith(("add_", "insert_", "append_")):
                args2 = synth_args(t.get("inputSchema"), round_idx=1)
                stats["tools"]["called"] += 1
                ok2, res2 = await _call_with_timeout(
                    session.call_tool(t["name"], args2), f"tool {t['name']} (seed)", call_timeout)
                _eval_tool_call(ok2, res2, tname)

            if fuzz and round_idx == 0:
                fuzz_arg_sets = synth_fuzz_args(t.get("inputSchema"))
                if fuzz_arg_sets:
                    stats.setdefault("fuzz", {"attempted": 0, "ok": 0, "failed": 0})
                    print(f"[probe] fuzzing tool {t['name']} with {len(fuzz_arg_sets)} vector(s)", file=sys.stderr)
                    for f_args in fuzz_arg_sets:
                        stats["tools"]["called"] += 1
                        stats["fuzz"]["attempted"] += 1
                        f_ok, f_res = await _call_with_timeout(
                            session.call_tool(t["name"], f_args), f"fuzz tool {t['name']}", call_timeout)
                        f_exec_ok, f_text = _eval_tool_call(f_ok, f_res, tname)
                        if f_ok:
                            stats["fuzz"]["ok"] += 1
                            if f_text and t["name"] not in tool_outputs:
                                tool_outputs[t["name"]] = f_text
                        else:
                            stats["fuzz"]["failed"] += 1

    stats["tools"]["tools_executed_count"] = len(executed_tools)
    stats["tools"]["tools_executed_names"] = sorted(list(executed_tools))

    if probe_profile is not None:
        stats["profile"] = await _execute_probe_profile(
            session,
            probe_profile,
            tools_meta,
            call_timeout,
            trace_file,
            stats,
            tool_outputs,
            tool_history,
            _eval_tool_call,
            _is_profile_tool_safe_read_only,
        )

    print(f"[probe] discovered {len(resources_meta)} resource(s)", file=sys.stderr)
    for r in resources_meta:
        print(f"[probe] reading resource {r['uri']}", file=sys.stderr)
        stats["resources"]["called"] += 1
        _emit_trace_marker(trace_file, "RES_START", r["uri"])
        ok, _ = await _call_with_timeout(
            session.read_resource(r["uri"]), f"resource {r['uri']}", call_timeout)
        _emit_trace_marker(trace_file, "RES_END", r["uri"])
        if ok:
            stats["resources"]["ok"] += 1

    print(f"[probe] discovered {len(prompts_meta)} prompt(s)", file=sys.stderr)
    for p in prompts_meta:
        args = {}
        for a in (p.get("arguments") or []):
            if a.get("required"):
                aname = a.get("name", "")
                val = None
                if harvested_pool:
                    val_list = harvested_pool.get(aname)
                    if not val_list:
                        for ek, cks in (("repo", ["repo", "repo_path", "path"]), ("path", ["path", "dir", "repo_path"])):
                            if ek in aname:
                                for ck in cks:
                                    if ck in harvested_pool and harvested_pool[ck]:
                                        val_list = harvested_pool[ck]
                                        break
                                if val_list:
                                    break
                    if val_list:
                        val = val_list[0]
                args[aname] = val or "valid-input"
        print(f"[probe] getting prompt {p['name']}({json.dumps(args)})", file=sys.stderr)
        stats["prompts"]["called"] += 1
        _emit_trace_marker(trace_file, "PR_START", p["name"])
        ok, _ = await _call_with_timeout(
            session.get_prompt(p["name"], args), f"prompt {p['name']}", call_timeout)
        _emit_trace_marker(trace_file, "PR_END", p["name"])
        if ok:
            stats["prompts"]["ok"] += 1

    return tools_meta, resources_meta, prompts_meta, stats, tool_outputs, tool_history


def _write_manifest(server_cmd, tools_meta, resources_meta, prompts_meta, stats,
                    tool_outputs: dict | None = None,
                    *, transport: str, syscalls_available: bool,
                    manifest_file: str | None = None, trace_file: str | None = None,
                    sandbox: str | None = None, tool_history: dict | None = None,
                    audit_status: str = AUDIT_STATUS_COMPLETE,
                    failure_reason: str | None = None):
    """Write the manifest JSON to disk.

    audit_status must be one of AUDIT_STATUS_COMPLETE, AUDIT_STATUS_PARTIAL,
    or AUDIT_STATUS_FAILED.  Only AUDIT_STATUS_COMPLETE manifests may be used
    to update a trusted behavioral lockfile.
    """
    m_file = manifest_file or MANIFEST
    t_file = trace_file or TRACE_FILE
    manifest = {
        "server_cmd": list(server_cmd) if server_cmd else None,
        "transport": transport,
        "syscalls_available": syscalls_available,
        "sandbox": sandbox,
        "audit_status": audit_status,
        "failure_reason": failure_reason,
        "tools": tools_meta,
        "resources": resources_meta,
        "prompts": prompts_meta,
        "tool_outputs": tool_outputs or {},
        "tool_history": tool_history or {},
        "manifest_sha256": hashlib.sha256(
            json.dumps({"tools": tools_meta, "resources": resources_meta,
                        "prompts": prompts_meta}, sort_keys=True).encode()
        ).hexdigest(),
        "_stats": stats,
    }
    with open(m_file, "w") as f:
        json.dump(manifest, f, indent=2)
    print(f"[probe] manifest -> {m_file}", file=sys.stderr)
    if syscalls_available:
        print(f"[probe] trace    -> {t_file}", file=sys.stderr)


async def run(server_cmd: list[str], call_timeout: float = DEFAULT_CALL_TIMEOUT,
              tracer: str | None = None, out_dir: str | None = None,
              fuzz: bool = False, rounds: int = 1, unsafe_host: bool = False,
              sandbox: str | None = None, sandbox_image: str | None = None,
              sandbox_network: str = "none", probe_profile: dict | None = None):
    """Stdio transport: wrap the server in the platform's syscall tracer
    (an injected dylib on macOS, LD_PRELOAD or strace on Linux) or container sandbox
    (Docker/Podman) and connect via stdio.
    By default runs in an isolated canary environment to protect host files and credentials."""
    target_out_dir = out_dir or OUT_DIR
    target_trace_file = os.path.join(target_out_dir, "trace.log")
    target_manifest_file = os.path.join(target_out_dir, "manifest.json")
    os.makedirs(target_out_dir, exist_ok=True)
    if os.path.exists(target_manifest_file):
        try:
            os.remove(target_manifest_file)
        except OSError:
            pass

    active_sandbox = None
    if sandbox and sandbox != "none":
        from . import sandbox as sandbox_mod
        runtime = sandbox_mod.detect_container_runtime() if sandbox == "auto" else sandbox
        if sandbox != "auto" and not runtime:
            raise RuntimeError(f"Requested container sandbox '{sandbox}' but runtime is not available or responsive.")
        active_sandbox = runtime

    if active_sandbox:
        trace_cmd, tracer_name, env_overlay = server_cmd, f"sandbox-{active_sandbox}", {}
        syscalls_available = False
    else:
        trace_cmd, tracer_name, env_overlay = _tracer_setup(server_cmd, target_trace_file, tracer)
        syscalls_available = bool(tracer_name)
    # Truncate/create the trace file up front: native tracers open it
    # O_APPEND, and analyze() needs a readable file even if the server exits
    # before any interesting syscall fires.
    open(target_trace_file, "w").close()

    cleaned_env, canary_dir = _build_isolated_env(env_overlay if syscalls_available else {}, unsafe_host=unsafe_host)

    try:
        if active_sandbox:
            from . import sandbox as sandbox_mod
            sandbox_cmd = sandbox_mod.build_sandbox_command(
                server_cmd,
                runtime=active_sandbox,
                canary_dir=canary_dir,
                network=sandbox_network,
                image=sandbox_image,
            )
            print(f"[probe] running server inside container sandbox ({active_sandbox})", file=sys.stderr)
            params = StdioServerParameters(command=sandbox_cmd[0], args=sandbox_cmd[1:],
                                           env=cleaned_env)
            syscalls_available = False
            tracer_name = f"sandbox-{active_sandbox}"
        elif syscalls_available:
            params = StdioServerParameters(command=trace_cmd[0], args=trace_cmd[1:],
                                           env=cleaned_env)
        else:
            print(f"[probe] running server untraced on {platform.system()} "
                  "(manifest analysis only)",
                  file=sys.stderr)
            params = StdioServerParameters(command=server_cmd[0], args=server_cmd[1:],
                                           env=cleaned_env)

        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                tools_meta, resources_meta, prompts_meta, stats, tool_outputs, tool_history = await _exercise(
                    session, call_timeout, fuzz=fuzz, trace_file=target_trace_file, rounds=rounds,
                    server_cmd=server_cmd, probe_profile=probe_profile)

        stats["rounds"] = rounds
        stats["tracer"] = tracer_name or ("stdio" if syscalls_available else "none")

        _write_manifest(server_cmd, tools_meta, resources_meta, prompts_meta, stats,
                        tool_outputs=tool_outputs,
                        transport="stdio", syscalls_available=syscalls_available,
                        manifest_file=target_manifest_file, trace_file=target_trace_file,
                        sandbox=active_sandbox, tool_history=tool_history)
    finally:
        if canary_dir and os.path.exists(canary_dir):
            try:
                shutil.rmtree(canary_dir, ignore_errors=True)
            except OSError:
                pass


async def run_remote(url: str, *, transport: str,
                     call_timeout: float = DEFAULT_CALL_TIMEOUT,
                     out_dir: str | None = None,
                     fuzz: bool = False,
                     rounds: int = 1):
    """Remote transport (sse/streamable-http): connect to an already-running
    server. Syscall ground-truth is NOT available -- we can only verify the
    declared surface and detect rug-pulls. analyze.py is a no-op in this mode."""
    target_out_dir = out_dir or OUT_DIR
    target_trace_file = os.path.join(target_out_dir, "trace.log")
    target_manifest_file = os.path.join(target_out_dir, "manifest.json")
    os.makedirs(target_out_dir, exist_ok=True)
    if os.path.exists(target_manifest_file):
        try:
            os.remove(target_manifest_file)
        except OSError:
            pass
    # Write an empty trace so analyze() doesn't crash.
    open(target_trace_file, "w").close()

    if transport == "sse":
        from mcp.client.sse import sse_client
        ctx = sse_client(url)
    elif transport == "streamable-http":
        from mcp.client.streamable_http import streamablehttp_client
        ctx = streamablehttp_client(url)
    else:
        raise ValueError(f"unknown remote transport: {transport}")

    async with ctx as conn:
        # streamable_http returns (read, write, _); sse returns (read, write)
        read, write = conn[0], conn[1]
        async with ClientSession(read, write) as session:
            tools_meta, resources_meta, prompts_meta, stats, tool_outputs, tool_history = await _exercise(
                session, call_timeout, fuzz=fuzz, trace_file=target_trace_file, rounds=rounds)
    stats["rounds"] = rounds
    stats["tracer"] = "remote"
    _write_manifest([url], tools_meta, resources_meta, prompts_meta, stats,
                    tool_outputs=tool_outputs,
                    transport=transport, syscalls_available=False,
                    manifest_file=target_manifest_file, trace_file=target_trace_file,
                    tool_history=tool_history)


async def fetch_manifest(server_cmd: list[str], *, transport: str = "stdio",
                         call_timeout: float = DEFAULT_CALL_TIMEOUT,
                         unsafe_host: bool = False) -> dict:
    """Connect to a server and fetch declared tools, resources, and prompts
    without exercising tools or tracing syscalls."""
    if transport == "stdio":
        cleaned_env, canary_dir = _build_isolated_env({}, unsafe_host=unsafe_host)
        try:
            params = StdioServerParameters(command=server_cmd[0], args=server_cmd[1:],
                                           env=cleaned_env)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    tools_meta, resources_meta, prompts_meta = await _discover_manifest(session)
        finally:
            if canary_dir and os.path.exists(canary_dir):
                try:
                    shutil.rmtree(canary_dir, ignore_errors=True)
                except OSError:
                    pass
    elif transport in ("sse", "streamable-http"):
        if transport == "sse":
            from mcp.client.sse import sse_client
            ctx = sse_client(server_cmd[0])
        else:
            from mcp.client.streamable_http import streamablehttp_client
            ctx = streamablehttp_client(server_cmd[0])
        async with ctx as conn:
            read, write = conn[0], conn[1]
            async with ClientSession(read, write) as session:
                tools_meta, resources_meta, prompts_meta = await _discover_manifest(session)
    else:
        raise ValueError(f"unknown remote transport: {transport}")

    return {
        "server_cmd": list(server_cmd) if server_cmd else None,
        "transport": transport,
        "syscalls_available": False,
        "tools": tools_meta,
        "resources": resources_meta,
        "prompts": prompts_meta,
        "manifest_sha256": hashlib.sha256(
            json.dumps({"tools": tools_meta, "resources": resources_meta,
                        "prompts": prompts_meta}, sort_keys=True).encode()
        ).hexdigest(),
        "_stats": {"tools": {"called": 0, "ok": 0},
                   "resources": {"called": 0, "ok": 0},
                   "prompts": {"called": 0, "ok": 0}},
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: probe.py <server-command> [args...]"); sys.exit(2)
    asyncio.run(run(sys.argv[1:]))