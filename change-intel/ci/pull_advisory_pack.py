"""Refresh the offline advisory pack on a client's runner (roadmap D3; docs/m3-merge-check-and-depfix.md section 3).

    python3 pull_advisory_pack.py --dest /srv/change-intel/advisory-pack --engine-image ghcr.io/...change-intel@sha256:...
                                  [--image ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack:latest]
                                  [--identity URL] [--allow-older]

Needs docker and cosign on the machine (or a registry mirror that serves the image). Steps, each one fatal:

  1. pull the pack image (`/pack` only: no shell, no code) and take its digest;
  2. `cosign verify` that digest: signed by this repository's advisory-pack workflow on `main` (keyless);
  3. copy `/pack` out of the image into `<dest>.new`;
  4. check every file against the manifest's SHA-256 with the engine image the client already pins
     (`change-intel advisory-pack verify`);
  5. refuse a pack built before the one in `<dest>` (a stale or replayed `latest`), unless --allow-older;
  6. swap it in: `<dest>` -> `<dest>.old`, `<dest>.new` -> `<dest>`, remove `<dest>.old`.

The folder is never half-written: the dependency job sees the old pack, the new one, or (for the instant between the
two renames) none, which fails that job closed. Standard library only; the script runs on the runner, not in a container.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import uuid
from datetime import datetime
from pathlib import Path

IMAGE = "ghcr.io/ahmedtamermahmoud/change-intel-advisory-pack:latest"
IDENTITY = "https://github.com/AhmedTamerMahmoud/change-intel/.github/workflows/advisory-pack.yml@refs/heads/main"
ISSUER = "https://token.actions.githubusercontent.com"
_DIGEST_REF = re.compile(r"^[a-z0-9.\-:/_]+@sha256:[0-9a-f]{64}$")


class PullError(Exception):
    pass


def run(cmd: list[str], *, capture: bool = False) -> str:
    """Run a command; any failure is fatal. Overridden in tests."""
    try:
        r = subprocess.run(cmd, capture_output=capture, text=True)
    except OSError as exc:
        raise PullError(f"{cmd[0]}: {exc}") from None
    if r.returncode != 0:
        detail = (r.stderr or "").strip().splitlines()[-1:] if capture else []
        raise PullError(f"{' '.join(cmd[:2])} failed (exit {r.returncode}){': ' + detail[0] if detail else ''}")
    return r.stdout if capture else ""


def built(folder: Path) -> datetime | None:
    try:
        b = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))["built"]
        return datetime.fromisoformat(str(b).replace("Z", "+00:00"))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def pull(dest: Path, *, image: str, engine_image: str, identity: str, allow_older: bool = False) -> str:
    if not _DIGEST_REF.match(engine_image):
        raise PullError("--engine-image must be pinned by digest (…/change-intel@sha256:…)")
    dest = dest.absolute()
    new, old = dest.with_name(dest.name + ".new"), dest.with_name(dest.name + ".old")

    run(["docker", "pull", "-q", image])
    repo = image.split("@")[0]
    if ":" in repo.rsplit("/", 1)[-1]:                 # drop a tag, not a registry port (host:5000/name)
        repo = repo.rsplit(":", 1)[0]
    digests = run(["docker", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", image], capture=True)
    ref = next((d.strip() for d in digests.splitlines() if d.strip().startswith(repo + "@sha256:")), "")
    if not _DIGEST_REF.match(ref):
        raise PullError(f"no registry digest for {image}")
    run(["cosign", "verify", ref, "--certificate-identity", identity, "--certificate-oidc-issuer", ISSUER],
        capture=True)

    shutil.rmtree(new, ignore_errors=True)
    new.parent.mkdir(parents=True, exist_ok=True)     # docker cp wants the parent folder to exist
    box = f"change-intel-pack-{uuid.uuid4().hex[:12]}"
    run(["docker", "create", "--name", box, ref, "none"], capture=True)
    try:
        run(["docker", "cp", f"{box}:/pack", str(new)])
    finally:
        try:
            run(["docker", "rm", box], capture=True)
        except PullError:
            pass
    try:
        if not (new / "manifest.json").is_file():
            raise PullError(f"{ref} holds no /pack/manifest.json")
        run(["docker", "run", "--rm", "-v", f"{new}:/pack:ro", engine_image, "advisory-pack", "verify",
             "--pack", "/pack"])
        got, have = built(new), built(dest)
        if got is None:
            raise PullError("the new pack's manifest has no build time")
        if have is not None and got < have and not allow_older:
            raise PullError(f"the new pack ({got:%Y-%m-%d %H:%M}) is older than the one in place "
                            f"({have:%Y-%m-%d %H:%M}); --allow-older to take it anyway")
    except BaseException:
        shutil.rmtree(new, ignore_errors=True)
        raise

    shutil.rmtree(old, ignore_errors=True)
    if dest.exists():
        dest.rename(old)
    new.rename(dest)
    shutil.rmtree(old, ignore_errors=True)
    return f"{dest}: advisory pack built {got:%Y-%m-%d %H:%M} UTC from {ref}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dest", required=True, help="the folder CHANGE_INTEL_ADVISORY_PACK names (absolute)")
    ap.add_argument("--engine-image", required=True, help="the change-intel image the pipeline pins (by digest)")
    ap.add_argument("--image", default=IMAGE, help=f"the pack image (default {IMAGE})")
    ap.add_argument("--identity", default=IDENTITY, help="the signing workflow cosign must see")
    ap.add_argument("--allow-older", action="store_true", help="take a pack built before the one in place")
    args = ap.parse_args(argv)
    if not Path(args.dest).is_absolute():
        print("error: --dest must be an absolute path", file=sys.stderr)
        return 2
    try:
        print(pull(Path(args.dest), image=args.image, engine_image=args.engine_image, identity=args.identity,
                   allow_older=args.allow_older))
        return 0
    except PullError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
