"""Create a stand-alone demo repository: the Notes app, the CI workflows, and the demo PR branches.

    python demo/setup_demo_repo.py DEST [--engine-repository AhmedTamerMahmoud/change-intel]
                                        [--engine-ref main] [--app-url http://127.0.0.1:5000]
                                        [--vendor-engine] [--m3]

DEST must not exist (or be empty). Result:

    DEST/
      app.py requirements.txt templates/ Dockerfile        the demo app (from demo/app/)
      .change-intel/authz.toml                             users + checks for the two-user harness
      .github/workflows/change-intel.yml                   reusable workflow (from ci/github/)
      .github/workflows/security.yml                       caller (from ci/github/example-caller.yml)
      .github/workflows/change-intel-depfix.yml            nightly dependency fixes + caller security-depfix.yml
      .github/workflows/change-intel-nightly.yml           nightly full scan + caller security-nightly.yml
      tests/                                               the app's own tests (the dependency fixes run them)
      change-intel/                                        with --vendor-engine: a copy of the engine
      README.md
    branches: main, demo/01-benign, demo/02-dependency-bump, demo/03-authz-removal, demo/04-dockerfile-change,
              demo/05-new-endpoint
              with --m3 also: demo/06-yaml-import, demo/07-duplicate-note, demo/08-csrf-rollout

--vendor-engine copies the engine (src, rules, policy, CI scripts; no tests, fixtures or secrets) into
DEST/change-intel/ and points the workflow at this repository itself: the engine then comes from the base branch
(main as it is when the PR's checks run), so the demo repository needs no token for the (private) engine
repository and a PR cannot change the engine it is judged by.

--m3 adds the merge-check and dependency-check scenarios (demo/m3/):
  06 imports notes with PyYAML 5.3.1's FullLoader (a known advisory, reachable): the dependency check asks for review;
  07 adds POST /api/notes/<id>/duplicate without @csrf_protect;
  08 rolls @csrf_protect out over the existing write routes.
07 and 08 merge without a git conflict, but merged, the new route is the only write route without the CSRF check:
the merge check flags it on whichever PR runs while the other is open or already merged.

--client --engine-image REF builds the decision-maker demo instead (docs/decision-maker-integration.md): the client's
own security jobs (the app's tests, Gitleaks, Bandit, OSV-Scanner; demo/client/jobs.yml) spliced into
ci/github/client-pipeline-example.yml with change-intel's decide / human-review / gate jobs, the client catalogue
(demo/client/catalogue.toml) and branches demo/01-benign, 03-authz-removal, 05-new-endpoint, 06-yaml-import.

--refresh updates the engine copy and the workflows of an existing --vendor-engine demo repo (one commit on its
current branch, for example main after an engine change).

Nothing is pushed: the script prints the commands to publish the repo and open the PRs.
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
# what the CI workflow needs from the engine; never tests, fixtures, results, caches or local secrets (.env)
ENGINE_PARTS = ("pyproject.toml", "uv.lock", "README.md", "SPEC.md", "src", "rules", "policy", "ci")
ENGINE_SKIP = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", ".env", ".env.*", "*.db",
                                     "tests", "fixtures", "selftest", "results", "measure")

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
"""

README_M3 = """| `demo/06-yaml-import` | YAML note import, pins PyYAML 5.3.1 and calls `yaml.load(..., FullLoader)` | dependency check: a dependency this PR adds has advisories and is reachable (`app.py`), human review |
| `demo/07-duplicate-note` | new `POST /api/notes/<id>/duplicate` (login + owner check) | merge check: once `08` is open or merged, the new route is the only write route without `@csrf_protect` (no git conflict), human review |
| `demo/08-csrf-rollout` | `@csrf_protect` on create / update / delete | merge check: flags the open PRs that add a write route without it |
"""

README_END = """
Run locally: `pip install -r requirements.txt && python app.py` (users alice / bob, see
`.change-intel/authz.toml`).
"""

README_VENDOR = """
`change-intel/` is a copy of the engine. The workflow runs it from `main` as it is when a PR's checks run (a PR
cannot change the engine or the test policy it is judged by).
"""

README_IMAGE = """
There is no copy of the engine here: the workflow takes it from its container image, pinned by digest
(`engine-image` in `.github/workflows/security.yml`; see the engine repository's `docs/engine-image.md`). A PR
cannot change the engine or the test policy it is judged by.
"""

IMAGE_REF = re.compile(r"[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}")

# --client: the client's own jobs with change-intel as decision maker (docs/decision-maker-integration.md)
CLIENT = DEMO / "client"
CLIENT_PATCHES = ("patches/01-benign.patch", "patches/03-authz-removal.patch", "patches/05-new-endpoint.patch")
CLIENT_YAML_PATCH = "m3/06-yaml-import.patch"   # app.py applied as is; its requirements line appended (see below)
# OSV lists advisories for flask 3.1.2 and werkzeug 3.1.8 (Dec 2026), which would fail every client PR's OSV job:
# the client demo starts from the fixed versions (demo/02-dependency-bump's), so only a PR's own change is found.
CLIENT_REQUIREMENTS = {"flask": "3.1.3", "werkzeug": "3.1.9", "markupsafe": "3.0.4"}
CLIENT_HEADER = """# The client's own security workflow, with change-intel as the decision maker (advisory mode).
# Set up from change-intel's ci/github/client-pipeline-example.yml; catalogue: .change-intel/catalogue.toml.
#
# The client's jobs are real tools: the app's tests, Gitleaks, Bandit and OSV-Scanner (pinned versions, downloads
# checked by SHA-256). change-intel adds three jobs: decide, human-review and gate. Branch protection requires only
# the `change-intel gate` check.
#
# ADVISORY MODE: choosing among the client's jobs is change-intel's accuracy-plan step 14 and is not switched on,
# so decide puts every catalogue job in `run`.

"""
_JOBS_MARK = "  # ---------------------------------------------------------------------------------------------- the client's jobs"
_GATE_MARK = "  # ---------------------------------------------------------------------------------------------- review + gate"
_IMAGE_LINE = re.compile(r"(?m)^(  CHANGE_INTEL_IMAGE: )\S+$")


def git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *GIT_ID, *args], cwd=cwd, check=True, text=True, capture_output=True).stdout.strip()


def caller_yaml(engine_repo: str, engine_ref: str, app_url: str, image: str = "") -> str:
    text = (PROJECT / "ci" / "github" / "example-caller.yml").read_text(encoding="utf-8")
    repo = engine_repo or '""'
    ref = engine_ref or '""'
    text = re.sub(r"(?m)^(\s+engine-repository:).*$", lambda m: f"{m.group(1)} {repo}", text)
    text = re.sub(r"(?m)^(\s+engine-ref:).*$", lambda m: f"{m.group(1)} {ref}", text)
    text = re.sub(r'(?m)^(\s+app-url:).*$', lambda m: f'{m.group(1)} "{app_url}"', text)
    if image:
        text, n = re.subn(r"(?m)^(\s+)# engine-image:.*$", lambda m: f"{m.group(1)}engine-image: {image}", text)
        if n != 1:
            raise SystemExit("error: ci/github/example-caller.yml has no commented engine-image line")
    return text


def to_lf(path: Path) -> None:
    """LF line endings in every text file under `path`, as the engine repository stores them (a Windows checkout
    with core.autocrlf has CRLF in its working tree, and the demo repository must not inherit them)."""
    for f in [path] if path.is_file() else sorted(path.rglob("*")):
        if f.is_file():
            data = f.read_bytes()
            if b"\r\n" in data and b"\0" not in data:
                f.write_bytes(data.replace(b"\r\n", b"\n"))


APP_START = "python3 -m pip install --quiet -r requirements.txt && python3 app.py"
WORKFLOWS = ("change-intel.yml", "change-intel-depfix.yml", "change-intel-nightly.yml")


def _set(text: str, key: str, value: str) -> str:
    """Set `key: value` (every occurrence, keeping indentation and any trailing comment out)."""
    return re.sub(rf"(?m)^(\s+{re.escape(key)}:).*$", lambda m: f"{m.group(1)} {value}", text)


def depfix_caller_yaml(engine_repo: str, engine_ref: str) -> str:
    text = (PROJECT / "ci" / "github" / "example-depfix-caller.yml").read_text(encoding="utf-8")
    text = _set(text, "engine-repository", engine_repo or '""')
    return _set(text, "engine-ref", engine_ref or '""')


def nightly_caller_yaml(app_url: str) -> str:
    text = (PROJECT / "ci" / "github" / "example-nightly-caller.yml").read_text(encoding="utf-8")
    text = _set(text, "app-start", f'"{APP_START}"')
    return _set(text, "app-url", f'"{app_url}"')


def install_workflows(dest: Path, engine_repo: str, engine_ref: str, app_url: str, image: str = "") -> None:
    """The three reusable workflows and their callers: PR checks, nightly dependency fixes, nightly full scan."""
    wf = dest / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    for name in WORKFLOWS:
        shutil.copyfile(PROJECT / "ci" / "github" / name, wf / name)
        to_lf(wf / name)
    for name, text in (("security.yml", caller_yaml(engine_repo, engine_ref, app_url, image)),
                       ("security-depfix.yml", depfix_caller_yaml(engine_repo, engine_ref)),
                       ("security-nightly.yml", nightly_caller_yaml(app_url))):
        (wf / name).write_text(text, encoding="utf-8", newline="\n")


def copy_app_tests(dest: Path) -> None:
    """The app's own tests (new files only: the demo PRs change the app, never its tests)."""
    src = DEMO / "app" / "tests"
    shutil.copytree(src, dest / "tests", dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    to_lf(dest / "tests")


def vendor_engine(dest: Path) -> None:
    target = dest / "change-intel"
    target.mkdir()
    for part in ENGINE_PARTS:
        src = PROJECT / part
        if src.is_dir():
            shutil.copytree(src, target / part, ignore=ENGINE_SKIP)
        elif src.is_file():
            shutil.copyfile(src, target / part)
    to_lf(target)


def refresh(dest: Path, app_url: str) -> bool:
    """Bring the engine copy and the workflows of an existing --vendor-engine demo repo up to date, as one new
    commit on its current branch. Returns False when nothing changed."""
    if not (dest / ".git").is_dir() or not (dest / "change-intel" / "pyproject.toml").is_file():
        raise SystemExit(f"error: {dest} is not a demo repository made with --vendor-engine")
    shutil.rmtree(dest / "change-intel")
    vendor_engine(dest)
    install_workflows(dest, "", "", app_url)
    copy_app_tests(dest)
    git(dest, "add", "-A", "change-intel", ".github", "tests")
    if not git(dest, "status", "--porcelain"):
        return False
    git(dest, "commit", "-q", "-m", "Update the change-intel engine and workflows")
    return True


def build(dest: Path, engine_repo: str, engine_ref: str, app_url: str, *, vendor: bool = False,
          m3: bool = False, image: str = "") -> list[str]:
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"error: {dest} exists and is not empty")
    if image and vendor:
        raise SystemExit("error: --engine-image and --vendor-engine exclude each other")
    if image and not IMAGE_REF.fullmatch(image):
        raise SystemExit("error: --engine-image must be pinned by digest: registry/name@sha256:<64 hex digits>")
    if vendor or image:
        engine_repo, engine_ref = "", ""     # vendored: this repository, its base branch now; image: not used
    elif not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", engine_repo):
        raise SystemExit("error: --engine-repository must look like owner/repo")
    if engine_ref and not re.fullmatch(r"[A-Za-z0-9_./-]+", engine_ref):
        raise SystemExit("error: bad --engine-ref")
    shutil.copytree(DEMO / "app", dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    install_workflows(dest, engine_repo, engine_ref, app_url, image)
    readme = (README + (README_M3 if m3 else "") + README_END + (README_VENDOR if vendor else "")
              + (README_IMAGE if image else ""))
    (dest / "README.md").write_text(readme, encoding="utf-8", newline="\n")
    (dest / ".gitignore").write_text("__pycache__/\n*.pyc\n*.db\nreports/\n.env\n", encoding="utf-8", newline="\n")
    if vendor:
        vendor_engine(dest)
    git(dest, "init", "-q", "-b", "main")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", "Notes demo app with change-intel CI")
    patches = sorted((DEMO / "patches").glob("*.patch"))
    if m3:
        patches += sorted((DEMO / "m3").glob("*.patch"))
    branches = []
    for patch in patches:
        branch = f"demo/{patch.stem}"
        git(dest, "checkout", "-q", "-b", branch, "main")
        git(dest, "am", "-q", "--keep-cr", str(patch))
        branches.append(branch)
    git(dest, "checkout", "-q", "main")
    return branches


def client_workflow_yaml(image: str) -> str:
    """ci/github/client-pipeline-example.yml with the demo's real jobs (client/jobs.yml) in place of its placeholder
    jobs, the engine image pinned, and the gate waiting for every job in client/catalogue.toml."""
    import tomllib
    text = (PROJECT / "ci" / "github" / "client-pipeline-example.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
    jobs = (CLIENT / "jobs.yml").read_text(encoding="utf-8").replace("\r\n", "\n")
    jobs = jobs[jobs.index(_JOBS_MARK):]
    ids = list(tomllib.loads((CLIENT / "catalogue.toml").read_text(encoding="utf-8"))["jobs"])
    try:
        a, b = text.index(_JOBS_MARK), text.index(_GATE_MARK)
        body = text[text.index("name: security"):a] + jobs.rstrip("\n") + "\n\n" + text[b:]
    except ValueError:
        raise SystemExit("error: ci/github/client-pipeline-example.yml lost its section markers") from None
    body, n = _IMAGE_LINE.subn(lambda m: m.group(1) + image, body)
    if n != 1:
        raise SystemExit("error: ci/github/client-pipeline-example.yml has no `CHANGE_INTEL_IMAGE:` line")
    body, n = re.subn(r"(?m)^(    needs: )\[decide, [^\]]*human-review\]", lambda m: m.group(1) + "[" + ", ".join(
        ["decide", "change-intel-merge", "change-intel-deps", *ids, "human-review"]) + "]", body)
    if n != 1:
        raise SystemExit("error: ci/github/client-pipeline-example.yml: no gate `needs: [decide, ...]` line")
    body = re.sub(r"(?m)^(    needs: )\[decide, [^\]]*human-review, gate, change-intel-comment\]", lambda m: m.group(1) + "[" + ", ".join(
        ["decide", "change-intel-merge", "change-intel-deps", *ids, "human-review", "gate", "change-intel-comment"]) + "]", body)
    missing = [j for j in ids if not re.search(rf"(?m)^  {re.escape(j)}:$", body)]
    if missing:
        raise SystemExit(f"error: demo/client/jobs.yml has no job for {missing}")
    return CLIENT_HEADER + body


def _pin(requirements: str, pins: dict[str, str]) -> str:
    out = []
    for line in requirements.splitlines():
        name = line.split("==", 1)[0].strip().lower()
        out.append(f"{name}=={pins[name]}" if name in pins and "==" in line else line)
    return "\n".join(out) + "\n"


def build_client(dest: Path, image: str) -> list[str]:
    """The Notes app with the client's own security jobs (tests, Gitleaks, Bandit, OSV-Scanner) and change-intel's
    decide / human-review / gate jobs, advisory mode; four PR branches."""
    if dest.exists() and any(dest.iterdir()):
        raise SystemExit(f"error: {dest} exists and is not empty")
    if not IMAGE_REF.fullmatch(image or ""):
        raise SystemExit("error: --client needs --engine-image pinned by digest: registry/name@sha256:<64 hex digits>")
    workflow = client_workflow_yaml(image)
    # .change-intel/authz.toml is the two-user harness of the change-intel pipeline: not used here
    shutil.copytree(DEMO / "app", dest, dirs_exist_ok=True,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db", ".change-intel"))
    to_lf(dest)
    req = dest / "requirements.txt"
    req.write_text(_pin(req.read_text(encoding="utf-8"), CLIENT_REQUIREMENTS), encoding="utf-8", newline="\n")
    (dest / ".github" / "workflows").mkdir(parents=True)
    (dest / ".github" / "workflows" / "security.yml").write_text(workflow, encoding="utf-8", newline="\n")
    (dest / ".change-intel").mkdir()
    shutil.copyfile(CLIENT / "catalogue.toml", dest / ".change-intel" / "catalogue.toml")
    shutil.copyfile(CLIENT / "README.md", dest / "README.md")
    to_lf(dest / ".change-intel")
    to_lf(dest / "README.md")
    (dest / ".gitignore").write_text("__pycache__/\n*.pyc\n*.db\n.env\n", encoding="utf-8", newline="\n")
    git(dest, "init", "-q", "-b", "main")
    git(dest, "config", "core.autocrlf", "false")
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m",
        "Notes app with the client's security pipeline and change-intel as decision maker (advisory mode)")
    branches = []
    for rel in CLIENT_PATCHES:
        branch = f"demo/{Path(rel).stem}"
        git(dest, "checkout", "-q", "-b", branch, "main")
        git(dest, "am", "-q", "--keep-cr", str(DEMO / rel))
        branches.append(branch)
    # 06 as in the M3 demo, but its requirements hunk has the old pins as context: add its new lines to ours
    patch = DEMO / CLIENT_YAML_PATCH
    text = patch.read_text(encoding="utf-8")
    branch = f"demo/{patch.stem}"
    git(dest, "checkout", "-q", "-b", branch, "main")
    git(dest, "apply", "--include=app.py", str(patch))
    req_hunk = text[text.index("+++ b/requirements.txt"):].splitlines()[1:]
    added = [ln[1:] for ln in req_hunk if ln.startswith("+") and ln[1:].strip()]
    with open(req, "a", encoding="utf-8", newline="\n") as f:
        f.write("".join(a + "\n" for a in added))
    git(dest, "add", "-A")
    git(dest, "commit", "-q", "-m", re.search(r"(?m)^Subject: \[PATCH\] (.+)$", text).group(1).strip())
    branches.append(branch)
    git(dest, "checkout", "-q", "main")
    return branches


def print_client_steps(dest: Path, branches: list[str]) -> None:
    print(f"client demo repository ready: {dest}")
    print("branches: main, " + ", ".join(branches))
    print("\nNext steps (GitHub CLI; a public repo, so the review environment can have required reviewers):")
    print(f"  cd {dest}")
    print("  gh repo create change-intel-client-demo --public --source . --push")
    print("  git push origin " + " ".join(branches))
    print("  # Settings -> Environments -> security-review -> required reviewers (not the PRs' author: their own")
    print("  # approval does not count); Branches -> protect main, require the `change-intel gate` check")
    print("  # Optional: gh secret set CHANGE_INTEL_MODEL_KEY (OpenRouter key; without it: rules only)")
    print("  # The engine image must be pullable without a token (public package)")
    for b in branches:
        print(f"  gh pr create --base main --head {b} --fill")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Create the stand-alone change-intel demo repository")
    ap.add_argument("dest")
    ap.add_argument("--engine-repository", default="AhmedTamerMahmoud/change-intel")
    ap.add_argument("--engine-ref", default="main")
    ap.add_argument("--app-url", default="http://127.0.0.1:5000")
    ap.add_argument("--vendor-engine", action="store_true",
                    help="copy the engine into the demo repo (no token needed for a private engine repo)")
    ap.add_argument("--engine-image", default="", metavar="REGISTRY/NAME@sha256:DIGEST",
                    help="take the engine from this container image instead (no engine copy, no engine token)")
    ap.add_argument("--m3", action="store_true", help="add the merge-check and dependency-check PR branches")
    ap.add_argument("--refresh", action="store_true",
                    help="update the engine copy and workflows of an existing --vendor-engine demo repo (one commit "
                         "on its current branch; push it yourself)")
    ap.add_argument("--client", action="store_true",
                    help="the client's own security jobs with change-intel as decision maker (advisory mode); "
                         "needs --engine-image")
    args = ap.parse_args(argv)
    dest = Path(args.dest).resolve()
    if args.client:
        if args.vendor_engine or args.m3 or args.refresh:
            raise SystemExit("error: --client goes with --engine-image only")
        print_client_steps(dest, build_client(dest, args.engine_image))
        return 0
    if args.refresh:
        print("committed an update" if refresh(dest, args.app_url) else "already up to date")
        return 0
    branches = build(dest, args.engine_repository, args.engine_ref, args.app_url, vendor=args.vendor_engine,
                     m3=args.m3, image=args.engine_image)
    first = [b for b in branches if not b.endswith(("07-duplicate-note", "08-csrf-rollout"))]
    print(f"demo repository ready: {dest}")
    print("branches: main, " + ", ".join(branches))
    print("\nNext steps (GitHub CLI):")
    print(f"  cd {dest}")
    print("  gh repo create change-intel-demo --private --source . --push")
    print("  git push origin " + " ".join(branches))
    print("  # Settings -> Environments -> security-review -> add required reviewers")
    if args.engine_image:
        print("  # the image must be pullable: public, or Secrets -> ENGINE_TOKEN (read:packages for ghcr.io)")
    elif not args.vendor_engine:
        print("  # Settings -> Secrets: ENGINE_TOKEN (read access to the engine repo, if private)")
    print("  # Optional secrets: OPENROUTER_API_KEY or ANTHROPIC_API_KEY (model assessment; without: rules only)")
    for b in first:
        print(f"  gh pr create --base main --head {b} --fill")
    if args.m3:
        print("  # merge check: open 08 and 07 together (07 is flagged against the open 08), then merge 08 and")
        print("  # push to 07 again (now flagged against the base branch)")
        print("  gh pr create --base main --head demo/08-csrf-rollout --fill")
        print("  gh pr create --base main --head demo/07-duplicate-note --fill")
    return 0


if __name__ == "__main__":
    sys.exit(main())
