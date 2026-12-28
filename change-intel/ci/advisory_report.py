"""Advisory-mode report: over a client's real pull requests, which jobs the selection rule would have skipped, and
whether a skipped job found something (what enforcement would have missed).

    python ci/advisory_report.py --repo OWNER/NAME --catalogue .change-intel/catalogue.toml
                                 [--workflow security.yml] [--limit 100] [--out report.md] [--json report.json]

In advisory mode (`selection = "advisory"`, every job runs; the default before plan step 14.4) decide records in
decision.json what the selection rule *would* have run (`would_run`). So each past run already holds the answer to the
question 14.4 asks: had the rule been enforced, which jobs would not have run, how much time would that have saved,
and did any of those jobs find something? 14.3 answered it on a replay of our benchmark; this answers it on the
client's own pull requests.
With `selection = "enforce"` (the default since v0.3.1) skipped jobs leave no result, so the report needs the
advisory runs of a trust period.

Reads, for each pull request run of the workflow (GitHub API through `gh`, read only): the `change-intel-decision`
artifact (decision.json, changes.diff), each job's `change-intel-result-<id>` artifact and the run's job list
(conclusions, durations). Counting follows the gate: a SARIF / JUnit job's findings (only new ones when the catalogue
says findings = "new" and the run has its diff), an `exit` job's failure. Runs whose artifacts expired (90 days by
default) or that have no decision are counted as not readable. Zip members are read in memory by name, never
extracted. This reports; it decides nothing (whether to enforce is the team's call in 14.4).
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import re
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load  # noqa: E402
from client_results import count_findings, load_changed_lines  # noqa: E402
import client_init  # noqa: E402

MAX_MEMBER = 64 * 1024 * 1024
Gh = Callable[[list[str]], bytes]     # gh arguments -> stdout bytes (raises on failure)


@dataclass
class JobOutcome:
    id: str
    would_run: bool
    reason: str = ""
    found: int | None = None          # findings that count (None: no readable result)
    failed: bool = False              # exit-format job failed, or the job errored
    minutes: float = 0.0
    unknown: str = ""                 # why we cannot tell whether it found something (never counted as clean)

    @property
    def flagged(self) -> bool:
        return bool(self.found) or self.failed


@dataclass
class RunOutcome:
    run_id: int
    pr: int | None
    url: str
    branch: str = ""                  # the PR's head branch (GitHub leaves pull_requests empty on some runs)
    risk: str = ""
    jobs: list[JobOutcome] = field(default_factory=list)
    problem: str = ""


def gh_cli(args: list[str]) -> bytes:
    p = subprocess.run(["gh", *args], capture_output=True, timeout=300)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode("utf-8", "replace").strip()[:300] or f"gh exited {p.returncode}")
    return p.stdout


def api_json(gh: Gh, path: str):
    return json.loads(gh(["api", path]).decode("utf-8") or "null")


def read_zip(data: bytes, name: str) -> bytes | None:
    """One member of an artifact zip, by its base name, in memory; None when absent or too large."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if PurePosixPath(info.filename).name == name and not info.is_dir():
                    return z.read(info) if info.file_size <= MAX_MEMBER else None
    except zipfile.BadZipFile:
        return None
    return None


def minutes(job: dict) -> float:
    try:
        a = datetime.fromisoformat(str(job["started_at"]).replace("Z", "+00:00"))
        b = datetime.fromisoformat(str(job["completed_at"]).replace("Z", "+00:00"))
        return max(0.0, (b - a).total_seconds() / 60)
    except (KeyError, TypeError, ValueError):
        return 0.0


def workflow_job_names(text: str) -> dict[str, str]:
    """Job key -> display name (`name:`) of a workflow file. The runs API names jobs by their display name; the
    catalogue's `job` and the gate's `needs` use the key. Keys without `name:` are left out (display name = key)."""
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "wf.yml"
        p.write_text(text, encoding="utf-8")
        wf = client_init.read_workflow(p)
    out: dict[str, str] = {}
    for job in wf.jobs if wf else []:
        i = client_init.job_keys(wf, job).get("name")
        if i is None:
            continue
        v = wf.lines[i].split(":", 1)[1].split(" #", 1)[0].strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        if v:
            out[job.id] = v
    return out


def matching_jobs(display: str, jobs: list[dict]) -> list[dict]:
    """The API jobs of one workflow job: its display name exactly, a matrix leg (`name (a, b)`), a reusable workflow's
    jobs (`name / inner`), or, for a name with an expression (`Test ${{ matrix.os }}`), the text before it."""
    fixed = display.split("${{", 1)[0].rstrip() if "${{" in display else ""
    out = []
    for j in jobs:
        n = str(j.get("name", ""))
        if (n == display or n.startswith(display + " (") or n.startswith(display + " / ")
                or (fixed and n.startswith(fixed))):
            out.append(j)
    return out


def combined(matched: list[dict]) -> tuple[str | None, float]:
    """One conclusion and the minutes of every matched API job: None while any is unfinished (or none matched),
    failure when any failed, success when all succeeded, else the first other conclusion (cancelled, skipped, ...)."""
    concl = [j.get("conclusion") for j in matched]
    mins = sum(minutes(j) for j in matched)
    if not matched or any(c is None for c in concl):
        return None, mins
    if "failure" in concl:
        return "failure", mins
    if all(c == "success" for c in concl):
        return "success", mins
    return next(str(c) for c in concl if c != "success"), mins


def analyse_run(cat: ClientCatalogue, run: dict, artifacts: dict[str, bytes], jobs: list[dict],
                names: dict[str, str] | None = None) -> RunOutcome:
    """One run -> its outcome. `artifacts`: artifact name -> zip bytes; `jobs`: the run's job list from the API;
    `names`: job key -> display name from the run's workflow file (workflow_job_names)."""
    prs = run.get("pull_requests") or []
    out = RunOutcome(int(run.get("id", 0)), prs[0].get("number") if prs and isinstance(prs[0], dict) else None,
                     str(run.get("html_url", "")), str(run.get("head_branch") or ""))
    raw = read_zip(artifacts.get("change-intel-decision", b""), "decision.json")
    try:
        decision = json.loads(raw) if raw else None
    except ValueError:
        decision = None
    if not isinstance(decision, dict) or not isinstance(decision.get("would_run"), dict):
        out.problem = "no decision.json (artifact expired, or decide did not run)"
        return out
    if decision.get("problems"):
        out.problem = "decide had problems (every job ran by rule): not counted"
        return out
    out.risk = str(decision.get("risk", ""))
    changed = None
    diff = read_zip(artifacts["change-intel-decision"], "changes.diff")
    if diff is not None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "changes.diff"
            p.write_bytes(diff)
            changed, _ = load_changed_lines(p)
    names = names or {}
    jobs = [j for j in jobs if isinstance(j, dict)]
    would = decision["would_run"]
    for jid, job in cat.jobs.items():
        concl, mins = combined(matching_jobs(names.get(job.job, job.job), jobs))
        o = JobOutcome(jid, jid in would, str(would.get(jid, "")), minutes=mins)
        if concl is None:
            o.unknown = "job not found in the run, or not finished"
        elif job.format == "exit":
            if concl in ("success", "failure"):
                o.failed = concl == "failure"
            else:
                o.unknown = f"job {concl}"
        else:
            data = read_zip(artifacts.get(f"change-intel-result-{jid}", b""), PurePosixPath(job.results).name)
            if data is not None:
                with tempfile.TemporaryDirectory() as d:
                    p = Path(d) / PurePosixPath(job.results).name
                    p.write_bytes(data)
                    new_only = cat.counts_new_only(job) and changed is not None
                    n, problem = count_findings(p, job.format, changed if new_only else None)
                if not problem:
                    o.found = n[1] if new_only else n
            o.failed = o.found is None and concl == "failure"
            if o.found is None and not o.failed:
                o.unknown = "no readable result" if concl == "success" else f"job {concl}, no readable result"
        out.jobs.append(o)
    return out


def names_at(gh: Gh, repo: str, run: dict, cache: dict) -> dict[str, str]:
    """Job key -> display name from the run's own workflow file at its commit. Unreadable: {} (keys as names; a job
    with its own `name:` then matches nothing and is counted as unknown, never as clean)."""
    path, sha = str(run.get("path") or ""), str(run.get("head_sha") or "")
    if not re.fullmatch(r"\.github/workflows/[\w.-]+\.ya?ml", path) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        return {}
    if (path, sha) not in cache:
        try:
            data = api_json(gh, f"repos/{repo}/contents/{path}?ref={sha}")
            cache[(path, sha)] = workflow_job_names(base64.b64decode(data["content"]).decode("utf-8"))
        except (RuntimeError, ValueError, KeyError, TypeError, UnicodeDecodeError):
            cache[(path, sha)] = {}
    return cache[(path, sha)]


def collect(gh: Gh, repo: str, workflow: str, cat: ClientCatalogue, limit: int) -> list[RunOutcome]:
    runs: list[dict] = []
    page = 1
    while len(runs) < limit and page <= 10:
        # every status: a run waiting for its reviewer (human-review) has finished its scans
        data = api_json(gh, f"repos/{repo}/actions/workflows/{workflow}/runs?event=pull_request"
                            f"&per_page=100&page={page}")
        batch = (data or {}).get("workflow_runs") or []
        runs += batch
        if len(batch) < 100:
            break
        page += 1
    out = []
    name_cache: dict[tuple[str, str], dict[str, str]] = {}
    for run in runs[:limit]:
        rid = run.get("id")
        try:
            arts = api_json(gh, f"repos/{repo}/actions/runs/{rid}/artifacts?per_page=100").get("artifacts") or []
            wanted = {a["name"]: a for a in arts if isinstance(a, dict) and not a.get("expired")
                      and (a.get("name") == "change-intel-decision"
                           or str(a.get("name", "")).startswith("change-intel-result-"))}
            blobs = {n: gh(["api", f"repos/{repo}/actions/artifacts/{a['id']}/zip"]) for n, a in wanted.items()}
            jobs = api_json(gh, f"repos/{repo}/actions/runs/{rid}/jobs?per_page=100").get("jobs") or []
        except (RuntimeError, ValueError, KeyError, AttributeError) as e:
            out.append(RunOutcome(int(rid or 0), None, str(run.get("html_url", "")), problem=f"not readable: {e}"))
            continue
        out.append(analyse_run(cat, run, blobs, jobs, names_at(gh, repo, run, name_cache)))
    return out


def summarise(cat: ClientCatalogue, runs: list[RunOutcome]) -> dict:
    ok = [r for r in runs if not r.problem]
    per_job = {}
    for jid in cat.jobs:
        rows = [j for r in ok for j in r.jobs if j.id == jid]
        skipped = [j for j in rows if not j.would_run]
        per_job[jid] = {"runs": len(rows), "would_skip": len(skipped),
                        "missed": sum(j.flagged for j in skipped),
                        "unknown_when_skipped": sum(bool(j.unknown) and not j.flagged for j in skipped),
                        "found_when_run": sum(j.flagged for j in rows if j.would_run),
                        "minutes_saved": round(sum(j.minutes for j in skipped), 1),
                        "baseline": jid in cat.baseline}
    misses = [{"run": r.run_id, "pr": r.pr or r.branch, "url": r.url, "risk": r.risk, "job": j.id,
               "found": j.found, "failed": j.failed} for r in ok for j in r.jobs if not j.would_run and j.flagged]
    unknown = [{"run": r.run_id, "pr": r.pr or r.branch, "url": r.url, "job": j.id, "why": j.unknown}
               for r in ok for j in r.jobs if not j.would_run and j.unknown and not j.flagged]
    return {"runs": len(runs), "readable": len(ok), "prs": len({r.pr or r.branch for r in ok if r.pr or r.branch}),
            "jobs": per_job, "misses": misses, "unknown": unknown,
            "minutes_total": round(sum(j.minutes for r in ok for j in r.jobs), 1),
            "minutes_saved": round(sum(v["minutes_saved"] for v in per_job.values()), 1),
            "not_readable": [{"run": r.run_id, "why": r.problem} for r in runs if r.problem]}


def render(repo: str, s: dict) -> str:
    lines = [f"## Advisory-mode report: {repo}", "",
             f"{s['readable']} of {s['runs']} pull request runs readable ({s['prs']} pull requests or branches). Had the selection "
             f"rule been enforced: **{s['minutes_saved']} of {s['minutes_total']} job-minutes saved**, "
             + (f"**{len(s['misses'])} finding(s) missed**" if s["misses"] else
                "**nothing missed**" if not s["unknown"] else "**nothing missed among the results that could be read**")
             + (f", **{len(s['unknown'])} skipped job run(s) with no readable result** (not counted as clean)"
                if s["unknown"] else "") + ".", "",
             "| Job | Kind | Runs | Would skip | Skipped and found something | Skipped, result unknown "
             "| Found when it would run | Minutes saved |",
             "|---|---|---|---|---|---|---|---|"]
    for jid, v in s["jobs"].items():
        lines.append(f"| `{jid}` | {'baseline' if v['baseline'] else 'optional'} | {v['runs']} | {v['would_skip']} | "
                     f"{'❌ ' if v['missed'] else ''}{v['missed']} | {'⚠️ ' if v['unknown_when_skipped'] else ''}"
                     f"{v['unknown_when_skipped']} | {v['found_when_run']} | {v['minutes_saved']} |")
    if s["misses"]:
        lines += ["", "### What enforcement would have missed", "", "| PR | Risk | Job | What it found | Run |",
                  "|---|---|---|---|---|"]
        for m in s["misses"]:
            what = f"{m['found']} finding(s)" if m["found"] else "job failed"
            url = m["url"] if re.fullmatch(r"https://[A-Za-z0-9._/-]+", m["url"] or "") else ""
            lines.append(f"| {str(m['pr'] or '?').replace('|', '/')[:60]} | {m['risk']} | `{m['job']}` | {what} | "
                         + (f"[run]({url})" if url else str(m["run"])) + " |")
    if s["unknown"]:
        lines += ["", f"<details><summary>{len(s['unknown'])} skipped job run(s) with no readable result</summary>", ""]
        lines += [f"- run {u['run']} ({str(u['pr'] or '?')[:60]}): `{u['job']}`, {u['why']}" for u in s["unknown"][:50]]
        lines += ["", "</details>"]
    if s["not_readable"]:
        lines += ["", f"<details><summary>{len(s['not_readable'])} run(s) not readable</summary>", ""]
        lines += [f"- {n['run']}: {n['why']}" for n in s["not_readable"][:50]] + ["", "</details>"]
    lines += ["", "This is evidence for plan step 14.4, not a decision: one miss on a baseline-worthy job is a reason "
              "to widen the rule or the baseline before enforcing."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, gh: Gh | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Advisory-mode report: what enforcing the selection rule would change")
    ap.add_argument("--repo", required=True, help="OWNER/NAME")
    ap.add_argument("--catalogue", required=True, help="the client's catalogue (.change-intel/catalogue.toml)")
    ap.add_argument("--workflow", default="security.yml", help="the PR workflow's file name")
    ap.add_argument("--limit", type=int, default=100, help="most recent pull request runs to read (max 1000)")
    ap.add_argument("--out", help="write the report (markdown) here")
    ap.add_argument("--json", help="write the numbers (JSON) here")
    args = ap.parse_args(argv)
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", args.repo) or not re.fullmatch(r"[\w.-]+\.ya?ml", args.workflow):
        print("error: --repo must be OWNER/NAME and --workflow a file name like security.yml")
        return 2
    cat = load(args.catalogue)
    if cat.errors:
        print("error: catalogue: " + "; ".join(cat.errors))
        return 2
    try:
        runs = collect(gh or gh_cli, args.repo, args.workflow, cat, max(1, min(args.limit, 1000)))
    except (RuntimeError, ValueError, OSError) as e:
        print(f"error: {e}")
        return 2
    s = summarise(cat, runs)
    text = render(args.repo, s)
    print(text)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps({**s, "detail": [asdict(r) for r in runs]}, indent=2) + "\n",
                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
