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
    project_env(): no model key, token or password from this process reaches it. `env` is added on top."""
    try:
        r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, env=project_env(env))
        return r.returncode, r.stdout + r.stderr
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except OSError as exc:
        return 127, str(exc)


def git(cwd: Path, *args: str, check: bool = True, env: dict | None = None, input: str | None = None,
        error: type[Exception] = RuntimeError) -> subprocess.CompletedProcess:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env={**os.environ, **(env or {})}, input=input)
    if check and r.returncode != 0:
        raise error(f"git {' '.join(args[:3])} failed: {r.stderr.strip()[:300]}")
    return r


BOT_IDENTITY = {"GIT_AUTHOR_NAME": "change-intel", "GIT_AUTHOR_EMAIL": "change-intel@localhost",
                "GIT_COMMITTER_NAME": "change-intel", "GIT_COMMITTER_EMAIL": "change-intel@localhost"}
