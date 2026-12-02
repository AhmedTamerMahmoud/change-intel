"""Install pinned scanners from ci/tools.lock.toml, verifying SHA-256 before anything runs.

    python ci/install_tools.py --dest "$RUNNER_TEMP/ci-tools" [--github-path "$GITHUB_PATH"] TOOL...
    python ci/install_tools.py --dest DIR --for-test sca_trivy [--for-test ...]
    python ci/install_tools.py --list

binary  download to a temp file, compare SHA-256 with the lock file, then extract `member`
        (tar.gz) or copy the file to DEST/<tool>, chmod +x. A mismatch aborts with exit 1.
pypi    `uv tool install <package>==<version>` (exact version pin).
docker  `docker pull <image@sha256:...>` (digest pin).

DEST is added to $GITHUB_PATH when --github-path is given. Linux x86_64 binaries only.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import DEFAULT_TOOLS_LOCK, load_catalogue  # noqa: E402

CHUNK = 1 << 16


class InstallError(RuntimeError):
    pass


def load_lock(path: str | Path | None = None) -> dict[str, dict]:
    with open(Path(path) if path else DEFAULT_TOOLS_LOCK, "rb") as f:
        data = tomllib.load(f)
    return dict(data.get("tools", {}))


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def download(url: str, to: Path) -> None:
    if not url.startswith(("https://", "file:")):
        raise InstallError(f"refusing non-https URL: {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "change-intel-ci"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(to, "wb") as f:  # noqa: S310 (scheme checked)
        shutil.copyfileobj(resp, f, CHUNK)


def safe_extract_member(archive: Path, member: str, dest: Path) -> None:
    """Extract exactly one regular file by name (no paths, no links) from a tar.gz."""
    with tarfile.open(archive, "r:gz") as tar:
        for m in tar.getmembers():
            if m.name.lstrip("./") == member:
                if not m.isreg():
                    raise InstallError(f"{member} in {archive.name} is not a regular file")
                src = tar.extractfile(m)
                if src is None:
                    raise InstallError(f"cannot read {member} from {archive.name}")
                with src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out, CHUNK)
                return
    raise InstallError(f"{member} not found in {archive.name}")


def install_binary(name: str, spec: dict, dest_dir: Path) -> Path:
    for key in ("url", "sha256"):
        if not spec.get(key):
            raise InstallError(f"{name}: lock entry needs {key}")
    target = dest_dir / name
    if target.is_file() and spec.get("archive") is None and sha256_of(target) == spec["sha256"]:
        return target  # same verified binary already there
    with tempfile.TemporaryDirectory() as tmp:
        tmp_file = Path(tmp) / "download"
        download(spec["url"], tmp_file)
        got = sha256_of(tmp_file)
        if got != spec["sha256"].lower():
            raise InstallError(f"{name}: SHA-256 mismatch for {spec['url']}\n  expected {spec['sha256']}\n  got      {got}")
        part = dest_dir / f".{name}.part"
        if spec.get("archive") == "tar.gz":
            safe_extract_member(tmp_file, spec.get("member", name), part)
        elif spec.get("archive"):
            raise InstallError(f"{name}: unsupported archive {spec['archive']!r}")
        else:
            shutil.copyfile(tmp_file, part)
        part.chmod(part.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        os.replace(part, target)
    return target


def install_pypi(name: str, spec: dict, runner=subprocess.run) -> None:
    pkg, ver = spec.get("package", name), spec.get("version")
    if not ver:
        raise InstallError(f"{name}: lock entry needs an exact version")
    runner(["uv", "tool", "install", "--force", f"{pkg}=={ver}"], check=True)


def install_docker(name: str, spec: dict, runner=subprocess.run) -> None:
    image = spec.get("image", "")
    if "@sha256:" not in image:
        raise InstallError(f"{name}: docker image must be pinned by digest")
    runner(["docker", "pull", "--quiet", image], check=True)


def tools_for_tests(test_ids: list[str], catalogue: str | None = None) -> list[str]:
    if not test_ids:  # tools named directly need no catalogue (the image publish job checks out ci/ only)
        return []
    cat = load_catalogue(catalogue)
    out: list[str] = []
    for tid in test_ids:
        if tid not in cat.tests:
            raise InstallError(f"unknown test id {tid!r}")
        for t in cat.tests[tid].needs:
            if t not in out:
                out.append(t)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Install pinned scanners (SHA-256 verified)")
    ap.add_argument("tools", nargs="*")
    ap.add_argument("--for-test", action="append", default=[], help="install what this catalogue test needs")
    ap.add_argument("--dest", default=os.path.join(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()), "ci-tools"))
    ap.add_argument("--lock")
    ap.add_argument("--catalogue")
    ap.add_argument("--github-path", help="append DEST to this file ($GITHUB_PATH)")
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args(argv)

    lock = load_lock(args.lock)
    if args.list:
        for name, spec in lock.items():
            print(f"{name:12} {spec.get('kind'):7} {spec.get('version')}")
        return 0
    try:
        names = list(args.tools) + [t for t in tools_for_tests(args.for_test, args.catalogue) if t not in args.tools]
        dest = Path(args.dest)
        dest.mkdir(parents=True, exist_ok=True)
        for name in names:
            spec = lock.get(name)
            if spec is None:
                raise InstallError(f"{name}: not in tools.lock.toml")
            kind = spec.get("kind")
            if kind == "binary":
                path = install_binary(name, spec, dest)
                print(f"installed {name} {spec.get('version')} -> {path} (sha256 ok)")
            elif kind == "pypi":
                install_pypi(name, spec)
                print(f"installed {name} {spec.get('version')} (uv tool)")
            elif kind == "docker":
                install_docker(name, spec)
                print(f"pulled {name} {spec.get('image')}")
            else:
                raise InstallError(f"{name}: unknown kind {kind!r}")
    except (InstallError, OSError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.github_path:
        with open(args.github_path, "a", encoding="utf-8") as f:
            f.write(str(dest.resolve()) + "\n")
    if not names:
        print("nothing to install")
    return 0


if __name__ == "__main__":
    sys.exit(main())
