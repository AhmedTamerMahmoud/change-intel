"""Create a stand-alone demo repository: the Notes app, the CI workflows, and 3 demo PR branches.

    python demo/setup_demo_repo.py DEST [--engine-repository AhmedTamerMahmoud/appsec-agent]
                                        [--engine-ref main] [--app-url http://127.0.0.1:5000]

DEST must not exist (or be empty). Result:

    DEST/
      app.py requirements.txt templates/ Dockerfile        the demo app (from demo/app/)
      .change-intel/authz.toml                             users + checks for the two-user harness
      .github/workflows/change-intel.yml                   reusable workflow (from ci/github/)
      .github/workflows/security.yml                       caller (from ci/github/example-caller.yml)
      README.md
    branches: main, demo/01-benign, demo/02-dependency-bump, demo/03-authz-removal, demo/04-dockerfile-change,
              demo/05-new-endpoint

Nothing is pushed: the script prints the commands to publish the repo and open the 5 PRs.
Public code only (this is our own demo app), so a public GitHub repo is fine.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

DEMO = Path(__file__).resolve().parent
PROJECT = DEMO.parent
GIT_ID = ["-c", "user.name=change-intel-demo", "-c", "user.email=demo@change-intel.invalid",
          "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"]

README = """# Notes: change-intel demo target

A tiny multi-user notes app used to demo the **Security Change Intelligence Engine**
(AppSec AI Hackathon 2026). Every pull request runs the mandatory baseline scans; the engine
explains the change's security impact and adds targeted tests; risky changes need a reviewer.

Demo pull requests (branches):

| Branch | Change | Expected |
|---|---|---|
| `demo/01-benign` | page title and empty-state text | risk none, baseline only, fast path |
| `demo/02-dependency-bump` | Flask/Werkzeug/MarkupSafe bump, new PyJWT | dependencies: OSV-Scanner + full Trivy SCA |
| `demo/03-authz-removal` | removes `@login_required` and the owner check from delete | high: two-user authz harness fails (IDOR), human review |
| `demo/04-dockerfile-change` | full Python base image, curl, non-root user removed | containers: image rebuilt + Trivy image scan, hadolint, Trivy config |
| `demo/05-new-endpoint` | new `GET /api/notes/search`, documented in `openapi.yaml` | routes + API definition: ZAP baseline and ZAP API scan of every documented endpoint |

Run locally: `pip install -r requirements.txt && python app.py` (users alice / bob, see
`.change-intel/authz.toml`).
"""


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *GIT_ID, *args], cwd=cwd, check=True, text=True, capture_output=True).stdout.strip()


def caller_yaml(engine_repo: str, engine_ref: str, app_url: str) -> str:
    text = (PROJECT / "ci" / "github" / "example-caller.yml").read_text(encoding="utf-8")
    text = re.sub(r"(?m)^(\s+engine-repository:).*$", rf"\1 {engine_repo}", text)
    text = re.sub(r"(?m)^(\s+engine-ref:).*$", rf"\1 {engine_ref}", text)
    text = re.sub(r'(?m)^(\s+app-url:).*$', rf'\1 "{app_url}"', text)
    return text


def build(dest: Path, engine_repo: str, engine_ref: str, app_url: str) -> list[str]:
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"error: {dest} exists and is not empty")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", engine_repo):
        raise SystemExit("error: --engine-repository must look like owner/repo")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", engine_ref):
        raise SystemExit("error: bad --engine-ref")
    shutil.copytree(DEMO / "app", dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    wf = dest / ".github" / "workflows"
    wf.mkdir(parents=True)
    shutil.copyfile(PROJECT / "ci" / "github" / "change-intel.yml", wf / "change-intel.yml")
    (wf / "security.yml").write_text(caller_yaml(engine_repo, engine_ref, app_url), encoding="utf-8")
    (dest / "README.md").write_text(README, encoding="utf-8")
    (dest / ".gitignore").write_text("__pycache__/\n*.pyc\n*.db\nreports/\n", encoding="utf-8")
    git(dest, "init", "-q", "-b", "main")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "Notes demo app with change-intel CI")
    branches = []
    for patch in sorted((DEMO / "patches").glob("*.patch")):
        branch = f"demo/{patch.stem}"
        git(dest, "checkout", "-q", "-b", branch, "main")
        git(dest, "am", "-q", "--keep-cr", str(patch))
        branches.append(branch)
    git(dest, "checkout", "-q", "main")
    return branches


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Create the stand-alone change-intel demo repository")
    ap.add_argument("dest")
    ap.add_argument("--engine-repository", default="AhmedTamerMahmoud/appsec-agent")
    ap.add_argument("--engine-ref", default="main")
    ap.add_argument("--app-url", default="http://127.0.0.1:5000")
    args = ap.parse_args(argv)
    dest = Path(args.dest).resolve()
    branches = build(dest, args.engine_repository, args.engine_ref, args.app_url)
    print(f"demo repository ready: {dest}")
    print("branches: main, " + ", ".join(branches))
    print("\nNext steps (GitHub CLI):")
    print(f"  cd {dest}")
    print("  gh repo create change-intel-demo --public --source . --push")
    print("  git push origin " + " ".join(branches))
    print("  # Settings -> Environments -> security-review -> add required reviewers")
    print("  # Settings -> Secrets: ENGINE_TOKEN (read access to the engine repo, if private), ANTHROPIC_API_KEY (optional)")
    for b in branches:
        print(f"  gh pr create --base main --head {b} --fill")
    return 0


if __name__ == "__main__":
    sys.exit(main())
