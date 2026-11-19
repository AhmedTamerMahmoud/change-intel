"""Stage commands for the depfix cases of the M3 suite. depfix runs them with the throw-away checkout as cwd.

    python m3_stage.py install <worktree> pypi <python-version>   # uv venv (outside the checkout) + install manifest
    python m3_stage.py install <worktree> npm
    python m3_stage.py test    <worktree> pypi|npm
    python m3_stage.py scan    <worktree> pypi|npm <package>       # OSV: the installed version has no advisory

The virtual environment lives outside the checkout (keyed by its path), so it never shows up as a changed file.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(os.environ.get("M3_VENVS") or Path(tempfile.gettempdir()) / "change-intel-m3-venvs")


def venv_dir(wt: Path) -> Path:
    return ROOT / hashlib.sha1(str(wt.resolve()).lower().encode()).hexdigest()[:16]


def venv_python(wt: Path) -> Path:
    v = venv_dir(wt)
    return v / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def run(cmd: list[str], cwd: Path) -> int:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=cwd).returncode


def npm() -> str:
    return shutil.which("npm") or shutil.which("npm.cmd") or "npm"


def install(wt: Path, eco: str, py: str = "3.9") -> int:
    if eco == "npm":
        return run([npm(), "install", "--no-audit", "--no-fund", "--loglevel=error"], wt)
    v = venv_dir(wt)
    if not venv_python(wt).exists():
        rc = run(["uv", "venv", "-q", "--python", py, str(v)], wt)
        if rc:
            return rc
    manifest = "pyproject.toml" if (wt / "pyproject.toml").exists() else "requirements.txt"
    return run(["uv", "pip", "install", "-q", "--python", str(venv_python(wt)), "-r", manifest, "pytest"], wt)


def test(wt: Path, eco: str) -> int:
    if eco == "npm":
        return run(["node", "test.js"], wt)
    return run([str(venv_python(wt)), "-m", "pytest", "-q", "-p", "no:cacheprovider"], wt)


def installed_version(wt: Path, eco: str, pkg: str) -> str | None:
    if eco == "npm":
        p = wt / "node_modules" / pkg / "package.json"
        return json.loads(p.read_text(encoding="utf-8"))["version"] if p.exists() else None
    r = subprocess.run([str(venv_python(wt)), "-c", f"import importlib.metadata as m; print(m.version({pkg!r}))"],
                       capture_output=True, text=True)
    return r.stdout.strip() or None


def scan(wt: Path, eco: str, pkg: str) -> int:
    ver = installed_version(wt, eco, pkg)
    if not ver:
        print(f"scan: {pkg} is not installed")
        return 2
    body = json.dumps({"package": {"name": pkg, "ecosystem": "npm" if eco == "npm" else "PyPI"},
                       "version": ver}).encode()
    req = urllib.request.Request("https://api.osv.dev/v1/query", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        vulns = json.load(r).get("vulns", [])
    print(f"scan: {pkg} {ver}: {len(vulns)} known advisories", *[v["id"] for v in vulns[:10]])
    return 1 if vulns else 0


def main(argv: list[str]) -> int:
    what, wt, eco = argv[0], Path(argv[1]), argv[2]
    if what == "install":
        return install(wt, eco, *(argv[3:4]))
    if what == "test":
        return test(wt, eco)
    if what == "scan":
        return scan(wt, eco, argv[3])
    if what == "exploit":          # a proof-of-concept script: exit 0 = the attack failed
        script = argv[3]
        return run(["node", script] if eco == "npm" else [str(venv_python(wt)), script], wt)
    print("unknown stage", what)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
