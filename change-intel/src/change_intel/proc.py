"""Running caller-supplied commands the same way on Linux and Windows (CI runs both)."""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path


def split_cmd(cmd: str) -> list[str]:
    """Split a command line. POSIX rules on Linux/macOS; on Windows backslashes are kept (paths) and one level of
    surrounding quotes is removed, so `"C:\\py\\python.exe" -c "print(1)"` works on both."""
    if os.name != "nt":
        return shlex.split(cmd)
    parts = shlex.split(cmd, posix=False)
    return [p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]


# Never handed to a project's own commands (install / build / test stages, the merge test run): those run the
# project's code and its dependencies, which must not read a model key or a token.
SECRET_ENV = re.compile(r"(?i)(API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_?KEY)")
SECRET_ENV_KEEP = {"PYTHONDONTWRITEBYTECODE"}


def project_env(extra: dict | None = None) -> dict:
    """os.environ without secrets (any variable whose name looks like a key, token or password), plus `extra`."""
    env = {k: v for k, v in os.environ.items() if k in SECRET_ENV_KEEP or not SECRET_ENV.search(k)}
    return {**env, **(extra or {})}


def run_cmd(cmd: list[str], cwd: Path, timeout: int, env: dict | None = None) -> tuple[int, str]:
    """(exit code, stdout+stderr). 124 = timeout, 127 = could not start. A project command always runs with
    project_env(): no model key, token or password from this process reaches it. `env` is added on top.

    With CHANGE_INTEL_PROJECT_USER set (Linux), it also runs as that user, through `sudo -n -u`: a key kept out of
    its environment could still be read from this process's /proc/<pid>/environ by the same user, and a hosted
    runner gives its own user passwordless sudo. The sandbox user owns the working copy only while it runs."""
    user = os.environ.get("CHANGE_INTEL_PROJECT_USER", "").strip()
    full_env = project_env(env)
    if user and os.name != "nt":
        return _run_as(user, cmd, Path(cwd), timeout, full_env)
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, env=full_env)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except OSError as exc:
        return 127, str(exc)


SANDBOX_CACHES = ("UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR", "UV_TOOL_DIR", "PIP_CACHE_DIR", "npm_config_cache",
                  "XDG_CACHE_HOME")


def _run_as(user: str, cmd: list[str], cwd: Path, timeout: int, env: dict) -> tuple[int, str]:
    import pwd
    try:
        home = pwd.getpwnam(user).pw_dir
    except KeyError:
        return 127, f"sandbox user {user!r} does not exist (CHANGE_INTEL_PROJECT_USER)"
    me = f"{os.getuid()}:{os.getgid()}"
    top = _worktree_top(cwd)
    # the sandbox user may pass through (not list) the folders above the working copy that this process owns
    for p in top.resolve().parents:
        try:
            st = p.stat()
            if st.st_uid == os.getuid():
                os.chmod(p, st.st_mode | 0o001)
        except OSError:
            pass
    sudo = ["sudo", "-n"]
    subprocess.run([*sudo, "chown", "-R", f"{user}:", str(top)], capture_output=True, timeout=300)
    try:
        # caches the runner user set up (setup-uv's UV_CACHE_DIR ...) are not writable for the sandbox user
        caches = {k: f"{home}/.cache/{k.lower()}" for k in SANDBOX_CACHES}
        envs = [f"{k}={v}" for k, v in {**env, **caches}.items() if k not in ("HOME", "USER", "LOGNAME")]
        r = subprocess.run([*sudo, "-u", user, "--", "env", "-i", *envs, f"HOME={home}", f"USER={user}",
                            f"LOGNAME={user}", *cmd], cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        subprocess.run([*sudo, "pkill", "-KILL", "-u", user], capture_output=True, timeout=60)
        return 124, f"timed out after {timeout}s"
    except OSError as exc:
        return 127, str(exc)
    finally:
        subprocess.run([*sudo, "chown", "-R", me, str(top)], capture_output=True, timeout=300)


def _worktree_top(cwd: Path) -> Path:
    """The working copy to hand over: the git worktree root holding `cwd` (or `cwd` itself)."""
    r = subprocess.run(["git", "-C", str(cwd), "rev-parse", "--show-toplevel"], capture_output=True, text=True)
    top = Path(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else Path(cwd)
    return top if Path(cwd).resolve().is_relative_to(top.resolve()) else Path(cwd)


def git(cwd: Path, *args: str, check: bool = True, env: dict | None = None, input: str | None = None,
        error: type[Exception] = RuntimeError) -> subprocess.CompletedProcess:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env={**os.environ, **(env or {})}, input=input)
    if check and r.returncode != 0:
        raise error(f"git {' '.join(args[:3])} failed: {r.stderr.strip()[:300]}")
    return r


BOT_IDENTITY = {"GIT_AUTHOR_NAME": "change-intel", "GIT_AUTHOR_EMAIL": "change-intel@localhost",
                "GIT_COMMITTER_NAME": "change-intel", "GIT_COMMITTER_EMAIL": "change-intel@localhost"}
