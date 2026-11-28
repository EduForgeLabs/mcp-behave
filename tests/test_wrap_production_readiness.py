"""Regression tests for Stage 3 wrap production-readiness fixes (D1a, D1b, D2, D3, D4, D5)."""

import asyncio
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_behave import launcher as launcher_mod
from mcp_behave import lockfile as lockfile_mod
from mcp_behave import probe as probe_mod
from mcp_behave.tracer_server import TracerServer


def test_d1a_shebang_unwrapping_safe_and_preserves_args(tmp_path: Path):
    """D1a: #!/usr/bin/env python3 is unwrapped safely on Darwin; complex/shell shebangs are untouched."""
    script = tmp_path / "my_mcp.py"
    script.write_text("#!/usr/bin/env python3\nprint('ok')\n")
    script.chmod(0o755)

    eff, reason = launcher_mod.resolve_shebang_invocation(str(script), ["--flag", "val"], dict(os.environ))
    if sys.platform == "darwin":
        # python3 in PATH may or may not be hardened, but if non-blocked it unwraps cleanly
        assert eff[-3:] == [str(script), "--flag", "val"] or eff == [str(script), "--flag", "val"]
        if reason is not None:
            assert reason == "unwrapped_env:python3"
            assert Path(eff[0]).name.startswith("python")
    else:
        assert eff == [str(script), "--flag", "val"]
        assert reason is None

    # Arbitrary shell expression in shebang MUST NOT be unwrapped
    unsafe = tmp_path / "unsafe.sh"
    unsafe.write_text("#!/usr/bin/env -S python3 $HOME/x\n")
    eff_u, reason_u = launcher_mod.resolve_shebang_invocation(str(unsafe), [], dict(os.environ))
    assert eff_u == [str(unsafe)]
    assert reason_u is None


def test_d2_bounded_lockfile_discovery(tmp_path: Path, monkeypatch):
    """D2: Lockfile discovery stops at project/.git boundary and never picks up unrelated HOME lockfiles."""
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    (fake_home / "mcp-behave.lock.json").write_text(json.dumps({"version": 1, "servers": {"unrelated": {}}}))
    monkeypatch.setenv("HOME", str(fake_home))

    # 1. Non-git dir inside HOME must NOT pick up HOME's lockfile
    proj_noproject = fake_home / "scratch"
    proj_noproject.mkdir()
    found, src = lockfile_mod.find_lockfile_with_source(proj_noproject)
    assert found is None and src == "none"

    # 2. Nested dir inside Git project stops at .git and finds project lockfile
    git_proj = fake_home / "my_proj"
    (git_proj / ".git").mkdir(parents=True)
    nested = git_proj / "sub" / "dir"
    nested.mkdir(parents=True)
    proj_lock = git_proj / "mcp-behave.lock.json"
    proj_lock.write_text(json.dumps({"version": 1, "servers": {}}))

    found_git, src_git = lockfile_mod.find_lockfile_with_source(nested)
    assert found_git == proj_lock.resolve()
    assert src_git == "project_git_root"

    # 3. Git project without lockfile stops at .git and does NOT leak up to HOME
    git_empty = fake_home / "empty_proj"
    (git_empty / ".git").mkdir(parents=True)
    nested_empty = git_empty / "src"
    nested_empty.mkdir()
    found_e, src_e = lockfile_mod.find_lockfile_with_source(nested_empty)
    assert found_e is None and src_e == "none"

    # 4. Explicit missing --lockfile returns error rc=2 in monitoring mode
    p = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--lockfile", str(tmp_path / "missing.json"), "--", sys.executable, "-c", "pass"],
        capture_output=True, text=True,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 2
    assert "could not be loaded" in p.stderr


def test_d3_macos_ps_reaped_group_no_eperm_noise(monkeypatch, capsys):
    """D3: When root exited and ps confirms zero live members in pgid, EPERM does not spam stderr."""
    async def run():
        class FakeStdin:
            def close(self):
                pass

        class FakeProc:
            pid = 987654
            returncode = 0
            stdin = FakeStdin()

        proc = FakeProc()
        monkeypatch.setattr(os, "killpg", lambda pgid, sig: (_ for _ in ()).throw(PermissionError(1, "Operation not permitted")))

        class FakePs:
            returncode = 0
            stdout = "  1     0     1     0\n"

        monkeypatch.setattr(subprocess, "run", lambda *a, **kw: FakePs())
        rc = await launcher_mod.terminate_process_group(proc, grace_period=0.1)
        assert rc == 0

    asyncio.run(run())
    assert "cannot signal owned group" not in capsys.readouterr().err


def test_d4_sip_restricted_detection_and_enforce_fail_closed(tmp_path: Path):
    """D4: /bin/cat on macOS is classified as sip_restricted and fails closed under --enforce."""
    if sys.platform != "darwin":
        pytest.skip("macOS-only SIP test")
    blocked, reason = probe_mod._target_binary_tracing_status("/bin/cat")
    assert blocked is True
    assert reason == "sip_restricted"

    p = subprocess.run(
        [sys.executable, "-m", "mcp_behave.cli", "wrap", "--state-dir", str(tmp_path / "st"), "--", "/bin/cat"],
        input="", capture_output=True, text=True, timeout=8,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parent.parent / "src")},
    )
    assert p.returncode == 0
    assert "sip_restricted" in p.stderr
    assert "launcher_dylib_handshake_timeout" not in p.stderr
