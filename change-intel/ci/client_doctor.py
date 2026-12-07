"""change-intel doctor: check that a client repository's GitHub settings let the gate do its job.

    python ci/client_doctor.py --repo OWNER/NAME [--branch main] [--environment security-review]
                               [--pack DIR] [--report doctor.md]

The pipeline can be right and the settings still let a pull request past it: on the client demo an administrator
merged twice past a failing gate because branch protection did not bind admins. This reads the repository's settings
through the GitHub API (read only; it changes nothing) and reports, each with how to fix it:

    gate-required     the default branch requires the `change-intel gate` check (branch protection or a ruleset)   fail
    no-bypass         administrators cannot merge past it (enforce_admins; a ruleset with no bypass list)          fail
    reviewers         the review environment exists and has required reviewers                                     fail
                      only one reviewer (their own PRs can never be approved), self-review allowed, admins bypass  warn
    catalogue         .change-intel/catalogue.toml on the default branch exists and validates                      fail
    workflow          a workflow runs the gate on `pull_request` (not pull_request_target), the engine image is
                      pinned by digest, decide checks out with fetch-depth 0                                     fail
                      --require-fingerprints missing, the image is not the release this version pins              warn
    codeowners        CODEOWNERS covers .change-intel/ and .github/workflows/, and code owner review is required  warn
    model-key         the CHANGE_INTEL_MODEL_KEY secret exists (without it the assessment is rules only)          warn
    pack              (--pack DIR, on an air-gapped runner) the offline advisory pack's age                       warn

The pack's age is shown, never enforced (deciding when a pack is too old changes the review rule: a plan step).
Some settings need an admin token to read (branch protection, secrets); without one the check says it could not
read them (warn), never that they are fine. Token: GH_TOKEN, GITHUB_TOKEN or `gh auth token`; GITHUB_API_URL for
GitHub Enterprise Server. Exit 0 when nothing fails, 1 when a check fails, 2 when the repository cannot be read.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import safe_console  # noqa: E402
import client_catalogue  # noqa: E402

GATE_CHECK = "change-intel gate"
EXAMPLE = Path(__file__).resolve().parent / "github" / "client-pipeline-example.yml"
DIGEST = re.compile(r"CHANGE_INTEL_IMAGE:\s*(\S+@sha256:[0-9a-f]{64})")
IMAGE_LINE = re.compile(r"CHANGE_INTEL_IMAGE:\s*(\S+)")
CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")

Api = Callable[[str], tuple[int, object]]     # path -> (HTTP status, parsed JSON or None)


@dataclass
class Finding:
    check: str
    level: str          # ok | warn | fail
    message: str
    fix: str = ""


# ------------------------------------------------------------------------------------------------- GitHub API

def token() -> str:
    for name in ("GH_TOKEN", "GITHUB_TOKEN"):
        if os.environ.get(name):
            return os.environ[name]
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, timeout=20)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def github_api(tok: str, base: str | None = None) -> Api:
    base = (base or os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")

    def call(path: str) -> tuple[int, object]:
        req = urllib.request.Request(f"{base}/{path.lstrip('/')}", headers={
            "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "change-intel-doctor", **({"Authorization": f"Bearer {tok}"} if tok else {})})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode("utf-8") or "null")
        except urllib.error.HTTPError as e:
            return e.code, None
        except (urllib.error.URLError, TimeoutError, ValueError):
            return 0, None
    return call


def file_text(api: Api, repo: str, path: str, ref: str) -> str | None:
    st, data = api(f"repos/{repo}/contents/{urllib.parse.quote(path)}?ref={urllib.parse.quote(ref)}")
    if st != 200 or not isinstance(data, dict) or data.get("encoding") != "base64":
        return None
    try:
        return base64.b64decode(data.get("content", "")).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


# ------------------------------------------------------------------------------------------------- checks

def check_protection(api: Api, repo: str, branch: str) -> list[Finding]:
    """gate-required and no-bypass, from classic branch protection and from rulesets."""
    out: list[Finding] = []
    b = urllib.parse.quote(branch, safe="")
    # GET branches/{b} is readable with read access and shows classic protection's required checks and whether they
    # bind admins (enforcement_level "everyone" vs "non_admins"); GET .../protection needs admin (404 otherwise)
    classic_checks: set[str] = set()
    classic_admins = None
    st_b, br = api(f"repos/{repo}/branches/{b}")
    rsc = ((br.get("protection") or {}).get("required_status_checks") or {}) if st_b == 200 and isinstance(br, dict)         else {}
    st, prot = api(f"repos/{repo}/branches/{b}/protection")
    if st == 200 and isinstance(prot, dict):
        rsc = prot.get("required_status_checks") or rsc
        classic_admins = bool((prot.get("enforce_admins") or {}).get("enabled"))
    elif rsc.get("enforcement_level") in ("everyone", "non_admins"):
        classic_admins = rsc["enforcement_level"] == "everyone"
    classic_checks = set(rsc.get("contexts") or []) | {c.get("context") for c in rsc.get("checks") or []
                                                       if isinstance(c, dict)}
    classic_unreadable = st_b != 200 and st in (401, 403, 404)

    st_r, rules = api(f"repos/{repo}/rules/branches/{b}")
    ruleset_ids: set[int] = set()
    if st_r == 200 and isinstance(rules, list):
        for r in rules:
            if not isinstance(r, dict) or r.get("type") != "required_status_checks":
                continue
            ctx = {c.get("context") for c in (r.get("parameters") or {}).get("required_status_checks") or []
                   if isinstance(c, dict)}
            if GATE_CHECK in ctx and r.get("ruleset_id") is not None:
                ruleset_ids.add(r["ruleset_id"])

    in_classic = GATE_CHECK in classic_checks
    if not in_classic and not ruleset_ids:
        if classic_unreadable:
            out.append(Finding("gate-required", "warn", f"no ruleset on `{branch}` requires `{GATE_CHECK}`, and "
                               "branch protection could not be read (it needs an admin token)",
                               "run the doctor with an admin's token to check branch protection"))
        else:
            out.append(Finding("gate-required", "fail", f"`{branch}` does not require the `{GATE_CHECK}` check: a "
                               "pull request can merge with the gate failing",
                               f"Settings -> Branches (or Rules -> Rulesets) -> require status check `{GATE_CHECK}`"))
        return out
    where = " and ".join(([f"branch protection"] if in_classic else []) +
                         ([f"ruleset {', '.join(str(i) for i in sorted(ruleset_ids))}"] if ruleset_ids else []))
    out.append(Finding("gate-required", "ok", f"`{branch}` requires `{GATE_CHECK}` ({where})"))

    # no-bypass: every place that requires the gate must bind admins / have no bypass list
    bypass: list[str] = []
    unknown: list[str] = []
    if in_classic and classic_admins is False:
        bypass.append("branch protection does not include administrators (enforce_admins is off)")
    elif in_classic and classic_admins is None:     # neither .../protection nor the branch said: never "ok"
        unknown.append("whether branch protection includes administrators")
    for rid in sorted(ruleset_ids):
        st_s, rs = api(f"repos/{repo}/rulesets/{rid}")
        if st_s != 200 or not isinstance(rs, dict):
            unknown.append(f"ruleset {rid}")
            continue
        if rs.get("enforcement") != "active":
            bypass.append(f"ruleset {rid} is not active ({rs.get('enforcement')})")
        actors = rs.get("bypass_actors")
        if actors is None:
            unknown.append(f"ruleset {rid}'s bypass list")
        elif actors:
            names = ", ".join(f"{a.get('actor_type')} {a.get('actor_id') or ''}".strip() for a in actors
                              if isinstance(a, dict))
            bypass.append(f"ruleset {rid} lets {names} bypass it")
    if bypass:
        out.append(Finding("no-bypass", "fail", "an administrator can merge past the gate: " + "; ".join(bypass),
                           "branch protection: tick \"Do not allow bypassing the above settings\"; ruleset: empty "
                           "its bypass list"))
    elif unknown:
        out.append(Finding("no-bypass", "warn", "could not read " + ", ".join(unknown) + " (needs an admin token)",
                           "run the doctor with an admin's token"))
    else:
        out.append(Finding("no-bypass", "ok", "nobody can merge past the gate, administrators included"))
    return out


def check_reviewers(api: Api, repo: str, env: str) -> list[Finding]:
    st, data = api(f"repos/{repo}/environments/{urllib.parse.quote(env, safe='')}")
    fix = f"Settings -> Environments -> `{env}` -> Required reviewers: at least two people (or a team)"
    if st == 404:
        return [Finding("reviewers", "fail", f"there is no `{env}` environment: the human-review job starts by "
                        "itself and then fails, so every PR that needs review is blocked", fix)]
    if st != 200 or not isinstance(data, dict):
        return [Finding("reviewers", "warn", f"could not read the `{env}` environment (HTTP {st})")]
    rules = [r for r in data.get("protection_rules") or [] if isinstance(r, dict)]
    req = next((r for r in rules if r.get("type") == "required_reviewers"), None)
    if not req or not req.get("reviewers"):
        return [Finding("reviewers", "fail", f"`{env}` has no required reviewers: nobody is asked to approve", fix)]
    people = [r for r in req["reviewers"] if isinstance(r, dict)]
    teams = [r for r in people if r.get("type") == "Team"]
    out = []
    names = ", ".join(str((r.get("reviewer") or {}).get("login") or (r.get("reviewer") or {}).get("slug") or "?")
                      for r in people)
    if len(people) == 1 and not teams:
        out.append(Finding("reviewers", "warn", f"`{env}` has one reviewer ({names}): their own pull requests can "
                           "never be approved (the author never counts)", fix))
    else:
        out.append(Finding("reviewers", "ok", f"`{env}` reviewers: {names}"))
    if not req.get("prevent_self_review"):
        out.append(Finding("reviewers", "warn", f"`{env}` lets a reviewer approve a run they triggered (the "
                           "human-review job still ignores the PR author's approval)",
                           f"`{env}` -> tick \"Prevent self-review\""))
    if data.get("can_admins_bypass"):
        out.append(Finding("reviewers", "warn", f"administrators can skip `{env}`'s reviewers (the human-review "
                           "job then fails, since nobody approved, so the gate still holds)",
                           f"`{env}` -> untick \"Allow administrators to bypass configured protection rules\""))
    return out


def check_catalogue(text: str | None, branch: str) -> list[Finding]:
    if text is None:
        return [Finding("catalogue", "fail", f".change-intel/catalogue.toml is not on `{branch}`: decide and the "
                        "gate read it from the base branch, so every run fails",
                        "run `ci/client_init.py --repo . --write` and merge the catalogue")]
    try:
        cat = client_catalogue.parse(tomllib.loads(text), ".change-intel/catalogue.toml")
    except tomllib.TOMLDecodeError as e:
        return [Finding("catalogue", "fail", f"the catalogue is not valid TOML: {e}")]
    if cat.errors:
        return [Finding("catalogue", "fail", "the catalogue has errors: " + "; ".join(cat.errors[:5]),
                        "python ci/client_catalogue.py --catalogue .change-intel/catalogue.toml")]
    return [Finding("catalogue", "ok", f"catalogue: {len(cat.jobs)} jobs, baseline {', '.join(cat.baseline) or '-'}")]


def check_workflows(workflows: dict[str, str], example: Path = EXAMPLE) -> list[Finding]:
    gate = {p: t for p, t in workflows.items() if "client_gate.py" in t}
    if not gate:
        return [Finding("workflow", "fail", "no workflow on the default branch runs the gate (ci/client_gate.py)",
                        "run `ci/client_init.py --repo . --write`, or copy ci/github/client-pipeline-example.yml")]
    out = []
    for path, text in gate.items():
        if re.search(r"(?m)^\s*pull_request_target\s*:", text) or re.search(r"(?m)^on:\s*\[?.*pull_request_target",
                                                                                text):
            out.append(Finding("workflow", "fail", f"{path} runs on `pull_request_target`: the PR's code would run "
                               "with the base repository's secrets and write token", "use `on: pull_request`"))
        images = IMAGE_LINE.findall(text)
        pinned = DIGEST.findall(text)
        if not images or len(pinned) != len(images):
            out.append(Finding("workflow", "fail", f"{path}: the engine image is not pinned by digest (a tag can be "
                               "moved to another image)", "pin `CHANGE_INTEL_IMAGE: ...@sha256:<digest>` (docs/engine-"
                               "image.md, Releases) after `cosign verify`"))
        else:
            want = DIGEST.findall(example.read_text(encoding="utf-8")) if example.is_file() else []
            if want and any(p != want[0] for p in pinned):
                out.append(Finding("workflow", "warn", f"{path} pins {pinned[0].split('@')[1][:19]}…, not the "
                                   f"release this version of change-intel pins ({want[0].split('@')[1][:19]}…)",
                                   "docs/engine-image.md, Releases: verify and pin the newer digest"))
        if "fetch-depth: 0" not in text:
            out.append(Finding("workflow", "fail", f"{path}: no checkout with `fetch-depth: 0`: decide needs the "
                               "history to find where the PR branched off", "set `fetch-depth: 0` on decide's checkout"))
        if "--require-fingerprints" not in text:
            out.append(Finding("workflow", "warn", f"{path}: the gate runs without `--require-fingerprints`: a job "
                               "running the PR's code could replace another job's result unnoticed",
                               "add `--require-fingerprints` and the fingerprint steps of the example"))
        if not any(f.level == "fail" and f.message.startswith(path) for f in out):
            out.append(Finding("workflow", "ok", f"{path} runs the gate"))
    return out


def codeowners_covers(text: str, path: str) -> bool:
    """Is folder `path` (ending in /) owned by someone? CODEOWNERS semantics for simple patterns: the last matching
    line wins, and a matching line with no owner removes ownership. A pattern covers the folder when it is `*` / `**`
    or names the folder or one of its parents (`/.github/`, `.github`, `/.github/workflows/**`); anything else (globs,
    file patterns, a mere prefix such as `/.c`) is not counted, so this can under-report coverage, never over-report it."""
    owned = False
    for line in text.splitlines():
        parts = line.split("#", 1)[0].split()
        if not parts:
            continue
        pat = parts[0]
        folder = pat.lstrip("/")
        for suffix in ("/**", "/*", "**"):
            if folder.endswith(suffix):
                folder = folder[: -len(suffix)]
                break
        folder = folder.rstrip("/")
        if pat in ("*", "/*", "**", "/**") or (folder and not any(c in folder for c in "*?[")
                                               and path.startswith(folder + "/")):
            owned = len(parts) >= 2
    return owned


def check_codeowners(text: str | None, require_owner_review: bool | None) -> list[Finding]:
    fix = ("a CODEOWNERS file with `/.change-intel/ @your-security-team` and `/.github/workflows/ "
           "@your-security-team`, and \"Require review from Code Owners\" on the branch")
    if text is None:
        return [Finding("codeowners", "warn", "no CODEOWNERS file: a PR that edits the catalogue or the workflow "
                        "needs no security owner's review (it only takes effect after merging)", fix)]
    missing = [p for p in (".change-intel/", ".github/workflows/") if not codeowners_covers(text, p)]
    out = []
    if missing:
        out.append(Finding("codeowners", "warn", "CODEOWNERS does not cover " + ", ".join(missing), fix))
    if require_owner_review is False:
        out.append(Finding("codeowners", "warn", "the branch does not require code owners' review", fix))
    if not out:
        out.append(Finding("codeowners", "ok", "CODEOWNERS covers the catalogue and the workflows"))
    return out


def check_model_key(api: Api, repo: str) -> list[Finding]:
    st, _ = api(f"repos/{repo}/actions/secrets/CHANGE_INTEL_MODEL_KEY")
    if st == 200:
        return [Finding("model-key", "ok", "the CHANGE_INTEL_MODEL_KEY secret is set")]
    if st == 404:
        return [Finding("model-key", "warn", "no CHANGE_INTEL_MODEL_KEY secret: decide assesses with rules only "
                        "(no model)", "Settings -> Secrets and variables -> Actions -> CHANGE_INTEL_MODEL_KEY")]
    return [Finding("model-key", "warn", f"could not read the repository's secrets (HTTP {st}; needs an admin "
                    "token)")]


def check_pack(folder: Path, now: datetime | None = None) -> list[Finding]:
    m = folder / "manifest.json"
    try:
        built = str(json.loads(m.read_text(encoding="utf-8")).get("built", ""))
        t = datetime.fromisoformat(built.replace("Z", "+00:00"))
    except (OSError, ValueError, AttributeError):
        return [Finding("pack", "fail", f"no readable advisory pack at {folder} (manifest.json)",
                        "ci/pull_advisory_pack.py, or `change-intel advisory-pack verify`")]
    age = ((now or datetime.now(timezone.utc)) - t).total_seconds() / 86400
    level = "warn" if age > 14 else "ok"
    return [Finding("pack", level, f"offline advisory pack built {built} ({age:.0f} days ago; the age is shown, "
                    "not enforced)", "pull this week's pack: ci/pull_advisory_pack.py" if level == "warn" else "")]


# ------------------------------------------------------------------------------------------------- run

def run(api: Api, repo: str, *, branch: str | None = None, env: str = "security-review",
        pack: Path | None = None) -> tuple[list[Finding], str]:
    st, info = api(f"repos/{repo}")
    if st != 200 or not isinstance(info, dict):
        raise LookupError(f"cannot read {repo} (HTTP {st})")
    branch = branch or info.get("default_branch") or "main"
    out = check_protection(api, repo, branch)
    out += check_reviewers(api, repo, env)
    out += check_catalogue(file_text(api, repo, ".change-intel/catalogue.toml", branch), branch)
    workflows: dict[str, str] = {}
    st_w, items = api(f"repos/{repo}/contents/.github/workflows?ref={urllib.parse.quote(branch)}")
    for it in items if st_w == 200 and isinstance(items, list) else []:
        if isinstance(it, dict) and str(it.get("name", "")).endswith((".yml", ".yaml")):
            text = file_text(api, repo, it.get("path", ""), branch)
            if text is not None:
                workflows[it["path"]] = text
    out += check_workflows(workflows)
    owners = next((t for t in (file_text(api, repo, p, branch) for p in CODEOWNERS_PATHS) if t is not None), None)
    st_p, prot = api(f"repos/{repo}/branches/{urllib.parse.quote(branch, safe='')}/protection")
    req_owner = None
    if st_p == 200 and isinstance(prot, dict):
        req_owner = bool((prot.get("required_pull_request_reviews") or {}).get("require_code_owner_reviews"))
    out += check_codeowners(owners, req_owner)
    out += check_model_key(api, repo)
    if pack is not None:
        out += check_pack(pack)
    return out, branch


ICON = {"ok": "✅", "warn": "⚠️", "fail": "❌"}


def render(repo: str, branch: str, findings: list[Finding]) -> str:
    fails = sum(f.level == "fail" for f in findings)
    warns = sum(f.level == "warn" for f in findings)
    lines = [f"## change-intel doctor: {repo} (`{branch}`)", "",
             f"{fails} problem(s) to fix, {warns} warning(s)." if fails or warns else "Everything checked is set up.",
             "", "| | Check | Finding | How to fix |", "|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: {"fail": 0, "warn": 1, "ok": 2}[f.level]):
        lines.append(f"| {ICON[f.level]} | {f.check} | {f.message.replace('|', '/')} | {f.fix.replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, api: Api | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Check a client repository's settings for the change-intel gate")
    ap.add_argument("--repo", required=True, help="OWNER/NAME")
    ap.add_argument("--branch", help="default: the repository's default branch")
    ap.add_argument("--environment", default="security-review")
    ap.add_argument("--pack", help="an offline advisory pack folder on this machine (air-gapped runners)")
    ap.add_argument("--report", help="also write the report (markdown) here")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repo):
        print("error: --repo must be OWNER/NAME")
        return 2
    api = api or github_api(token())
    try:
        findings, branch = run(api, args.repo, branch=args.branch, env=args.environment,
                               pack=Path(args.pack) if args.pack else None)
    except LookupError as e:
        print(f"error: {e}")
        return 2
    text = render(args.repo, branch, findings)
    print(text)
    if args.report:
        Path(args.report).write_text(text, encoding="utf-8")
    return 1 if any(f.level == "fail" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
