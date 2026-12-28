"""GitLab CI adapter for the client pipeline: the gate's inputs read from GitLab, and one merge request note.

    python ci/gitlab_client.py gate --catalogue CATALOGUE --work DIR
                                    [--decide-job change-intel-decide] [--check JOB=FILE ...]
                                    [--reviewers alice,bob] [--note] [--jobs-trigger security-jobs]
    python ci/gitlab_client.py child --catalogue CATALOGUE [--decision decision.json] --jobs-file FILE --out child.yml

Runs in the gate job of ci/gitlab/client-pipeline-example.yml (stage `.post`, so every other job of the pipeline has
finished). The decision and the checks are ci/decide.py and ci/client_gate.py, unchanged; this script only does what
GitHub Actions does for them through `needs`:

    job results      the pipeline's jobs from the API (latest attempt of each name): success -> success,
                     failed -> failure, canceled -> cancelled, skipped -> skipped, anything else (manual,
                     running, ...) as it is, which the gate treats as not run (fail)
    result files     each catalogue job's `results` file, taken from **that job's own** artifacts archive by the API
                     and put where the gate looks (DIR/results/change-intel-result-<id>/<file>). Another job's
                     archive is never read for it, and a job cannot change another job's artifacts, so GitLab needs
                     no fingerprints (on GitHub any job can re-upload another's artifact: client_gate.py docstring)
    the assessment   change-intel-decision/assessment.json and changes.diff from the decide job's archive
    check reports    `--check JOB=FILE`: FILE from job JOB's archive (the dependency check: ci/run_deps.py)
    human review     the merge request's approvals: approved by someone who is not its author (and, with
                     --reviewers or CHANGE_INTEL_REVIEWERS, one of those usernames), after the last push -> the
                     review "job" succeeded.
                     The gate runs before anyone approves: after approving, retry the gate job

**Choosing jobs (`child`, plan step 14.4).** GitLab fixes `rules:` when a pipeline is created, before anything is decided.
So the client's security jobs live in a file of their own, and a trigger job starts them as a child pipeline: `child`
writes that pipeline (it includes the jobs file and turns off each job decide did not choose). Without a readable
decision, or when decide had a problem, nothing is turned off. The gate with `--jobs-trigger` reads the child pipeline
the trigger job started (same project only) and re-derives the choice itself; without `--jobs-trigger` the jobs are in
this pipeline, all of them run, and the gate expects all of them.

Needs a project access token in the CI/CD variable CHANGE_INTEL_GITLAB_TOKEN (masked; role Reporter; scope
`read_api`, or `api` for --note). Without it the gate cannot read anything and fails. The token is sent only to
CI_API_V4_URL's scheme and host: a redirect elsewhere (artifacts in object storage), or from https to http, is
followed without it.

The token is NOT secret from the merge request: the variable has to be unprotected (merge request pipelines run on
unprotected branches), so every job of the pipeline gets it, including jobs that run the merge request's own code,
and anyone who can push a branch can print it. What it can do decides the risk. With `read_api` it reads the
project; the gate's inputs stay safe, since a Reporter cannot approve, change job results or replace artifacts. With
`api` (for --note) it can also edit notes, so a merge request could rewrite the change-intel note to say the gate
passed while the gate job failed (the gate itself still blocks). So: `read_api` and no --note unless the team
accepts that; never a role above Reporter; an expiry date, and rotate it when someone leaves.

--note writes the decision and the gate's table as one merge request note, updated in place (marker below); it never
changes the gate's result. Exit: the gate's (0 pass, 1 fail); 2 when GitLab cannot be read.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import load_assessment, safe_console  # noqa: E402
from client_catalogue import ClientCatalogue, load, result_path  # noqa: E402

MARKER = "<!-- change-intel:client-mr-note -->"
DECISION_DIR = "change-intel-decision"
REVIEW_JOB = "human-review"
MAX_ARCHIVE = 200 * 1024 * 1024
MAX_MEMBER = 50 * 1024 * 1024
STATES = {"success": "success", "failed": "failure", "canceled": "cancelled", "skipped": "skipped"}


class GitLabError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):          # handled by Api.request, so the token is never forwarded
        return None


class Api:
    """The GitLab REST API v4 with a token. `opener` is replaceable for tests (it gets a urllib Request)."""

    def __init__(self, base: str, token: str, opener=None):
        self.base = base.rstrip("/")
        u = urllib.parse.urlsplit(self.base)
        self.origin = (u.scheme.lower(), u.netloc.lower())    # scheme too: a redirect https -> http keeps no token
        self.token = token
        self.open = opener or urllib.request.build_opener(_NoRedirect).open

    def request(self, method: str, path: str, data: dict | None = None, limit: int = MAX_ARCHIVE) -> bytes:
        url = path if path.startswith(("http://", "https://")) else f"{self.base}/{path.lstrip('/')}"
        body = json.dumps(data).encode() if data is not None else None
        for _ in range(5):
            headers = {"Accept": "application/json"}
            u = urllib.parse.urlsplit(url)
            if (u.scheme.lower(), u.netloc.lower()) == self.origin:
                headers["PRIVATE-TOKEN"] = self.token
            if body is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with self.open(req, timeout=60) as resp:
                    out = resp.read(limit + 1)
            except urllib.error.HTTPError as exc:
                loc = exc.headers.get("Location") if exc.code in (301, 302, 303, 307, 308) else None
                if loc and method == "GET":
                    url = urllib.parse.urljoin(url, loc)
                    continue
                raise GitLabError(f"{method} {path}: HTTP {exc.code}") from None
            except (urllib.error.URLError, OSError) as exc:
                raise GitLabError(f"{method} {path}: {exc}"[:300]) from None
            if len(out) > limit:
                raise GitLabError(f"{method} {path}: response larger than {limit} bytes")
            return out
        raise GitLabError(f"{method} {path}: too many redirects")

    def json(self, method: str, path: str, data: dict | None = None):
        raw = self.request(method, path, data, limit=MAX_MEMBER)
        try:
            return json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, ValueError):
            raise GitLabError(f"{method} {path}: not JSON") from None

    def pages(self, path: str, max_pages: int = 50) -> list:
        out: list = []
        sep = "&" if "?" in path else "?"
        for page in range(1, max_pages + 1):
            got = self.json("GET", f"{path}{sep}per_page=100&page={page}")
            if not isinstance(got, list):
                raise GitLabError(f"GET {path}: not a list")
            out += got
            if len(got) < 100:
                return out
        raise GitLabError(f"GET {path}: more than {max_pages} pages")


def latest_jobs(jobs: list) -> dict[str, dict]:
    """Job name -> the newest attempt (highest id) of that name."""
    out: dict[str, dict] = {}
    for j in jobs:
        if isinstance(j, dict) and isinstance(j.get("name"), str) and isinstance(j.get("id"), int):
            if j["name"] not in out or j["id"] > out[j["name"]]["id"]:
                out[j["name"]] = j
    return out


def needs_from_jobs(jobs: dict[str, dict], skip: str = "") -> dict:
    """The gate's `needs` (GitHub's shape): {name: {"result": state, "outputs": {}}}."""
    return {name: {"result": STATES.get(str(j.get("status")), str(j.get("status") or "missing")), "outputs": {}}
            for name, j in jobs.items() if name != skip}


def child_pipeline(cat: ClientCatalogue, decision: dict | None, jobs_file: str) -> str:
    """The child pipeline as YAML (written as JSON, which YAML contains: names need no quoting rules). A job is turned
    off only when a decision without problems leaves it out; the baseline never is."""
    d = decision if isinstance(decision, dict) else {}
    run = d.get("run")
    usable = isinstance(run, list) and d.get("mode") == "enforce" and not d.get("problems") and not cat.errors
    off = [cat.jobs[j].job for j in cat.optional if j not in run] if usable else []
    out: dict = {"include": [{"local": "/" + jobs_file.lstrip("/")}], "workflow": {"rules": [{"when": "always"}]}}
    out |= {name: {"rules": [{"when": "never"}]} for name in off}
    return json.dumps(out, indent=2) + "\n"


def child_jobs(api: Api, pid: str, pipeline: int, trigger: str) -> tuple[list, str]:
    """(jobs of the child pipeline the trigger job started, note). Another project's pipeline is never read."""
    bridge = latest_jobs(api.pages(f"projects/{pid}/pipelines/{pipeline}/bridges")).get(trigger)
    down = bridge.get("downstream_pipeline") if bridge else None
    if not isinstance(down, dict) or not isinstance(down.get("id"), int):
        return [], f"job {trigger} started no child pipeline: every chosen job counts as missing"
    if str(down.get("project_id")) != urllib.parse.unquote(pid):
        return [], f"job {trigger} started a pipeline of another project: not read"
    return api.pages(f"projects/{pid}/pipelines/{down['id']}/jobs"), f"security jobs read from child pipeline {down['id']}"


def member(archive: bytes | None, name: str) -> bytes | None:
    """One file of an artifacts archive, by its exact path; never extracts anything else."""
    if not archive:
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            for info in z.infolist():
                if info.filename == name and not info.is_dir():
                    if info.file_size > MAX_MEMBER:
                        return None
                    return z.read(info)[: MAX_MEMBER + 1]
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return None
    return None


def when(text) -> datetime | None:
    try:
        t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
        return t if t.tzinfo else None
    except ValueError:
        return None


def review_state(mr: dict | None, approvals: dict | None, reviewers: set[str], pushed: str = "") -> tuple[str, str]:
    """(state for the review job, why). Approved by someone other than the author, in `reviewers` if given, and not
    before the last push (`pushed`): GitLab Free keeps an approval when commits are added. An approval without a time
    (older GitLab) counts, as before."""
    if not isinstance(mr, dict):
        return "missing", "not a merge request pipeline"
    author = ((mr.get("author") or {}).get("username") or "") if isinstance(mr.get("author"), dict) else ""
    names, old = [], set()
    for a in (approvals or {}).get("approved_by") or [] if isinstance(approvals, dict) else []:
        u = a.get("user") if isinstance(a, dict) else None
        if isinstance(u, dict) and isinstance(u.get("username"), str):
            names.append(u["username"])
            at, last = when(a.get("approved_at")), when(pushed)
            if at and last and at < last:
                old.add(u["username"])
    ok = [n for n in names if n != author and (not reviewers or n in reviewers)]
    fresh = [n for n in ok if n not in old]
    if fresh:
        return "success", "approved by " + ", ".join(fresh)
    if ok:
        return "waiting for approval", "approved before the last push: approve again, then retry the gate job"
    if names:
        return "waiting for approval", "approvals so far do not count (the author, or not a listed reviewer)"
    return "waiting for approval", "no approval yet (approve the merge request, then retry the gate job)"


def collect(api: Api, env: dict, cat: ClientCatalogue, work: Path, decide_job: str, checks: list[str],
            reviewers: set[str], trigger: str = "") -> tuple[dict, list[str], list[str]]:
    """Read the pipeline into `work` -> (needs, gate --check args, notes)."""
    pid = urllib.parse.quote(str(env["CI_PROJECT_ID"]), safe="")
    jobs = latest_jobs(api.pages(f"projects/{pid}/pipelines/{int(env['CI_PIPELINE_ID'])}/jobs"))
    notes: list[str] = []
    if trigger:       # the catalogue's jobs count only from the child pipeline, change-intel's own only from this one
        client = {j.job for j in cat.jobs.values()}
        got, note = child_jobs(api, pid, int(env["CI_PIPELINE_ID"]), trigger)
        notes.append(note)
        jobs = {n: j for n, j in jobs.items() if n not in client} | {n: j for n, j in latest_jobs(got).items() if n in client}
    needs = needs_from_jobs(jobs, skip=env.get("CI_JOB_NAME", ""))
    cache: dict[str, bytes | None] = {}

    def archive(name: str) -> bytes | None:
        if name not in cache:
            j = jobs.get(name)
            cache[name] = None
            if j and j.get("artifacts_file"):
                try:
                    cache[name] = api.request("GET", f"projects/{pid}/jobs/{int(j['id'])}/artifacts")
                except GitLabError as exc:
                    notes.append(f"artifacts of job {name}: {exc}")
        return cache[name]

    for old in ("results", "checks", DECISION_DIR):       # a file left from an earlier run is never this run's
        shutil.rmtree(work / old, ignore_errors=True)
    dec = work / DECISION_DIR
    dec.mkdir(parents=True, exist_ok=True)
    prints = []       # the decide job's own archive vouches for its files, as its `handover` output does on GitHub
    for f in ("assessment.json", "changes.diff", "shadow.json"):
        data = member(archive(decide_job), f"{DECISION_DIR}/{f}")
        if data is not None:
            (dec / f).write_bytes(data)
            prints.append(f"{f}={hashlib.sha256(data).hexdigest()}")
    if decide_job in needs:
        needs[decide_job]["outputs"]["handover"] = " ".join(prints)
    for job in cat.jobs.values():
        if job.format == "exit" or not job.results:
            continue
        data = member(archive(job.job), job.results)
        if data is not None:
            dest = result_path(work / "results", job)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    check_args = []
    for item in checks:
        name, _, path = item.partition("=")
        name, path = name.strip(), path.strip()
        dest = work / "checks" / re.sub(r"[^A-Za-z0-9._-]", "_", name) / PurePosixPath(path or "report.json").name
        dest.parent.mkdir(parents=True, exist_ok=True)
        data = member(archive(name), path) if name and path else None
        if data is not None:
            dest.write_bytes(data)
        check_args.append(f"{name}={dest}")

    iid = env.get("CI_MERGE_REQUEST_IID", "")
    mr = approvals = None
    pushed = ""
    if iid.isdigit():
        mr = api.json("GET", f"projects/{pid}/merge_requests/{iid}")
        approvals = api.json("GET", f"projects/{pid}/merge_requests/{iid}/approvals")
        versions = api.json("GET", f"projects/{pid}/merge_requests/{iid}/versions")
        if isinstance(versions, list):                 # one per push
            pushed = max((str(v.get("created_at") or "") for v in versions if isinstance(v, dict)), default="")
    state, why = review_state(mr, approvals, reviewers, pushed)
    needs[REVIEW_JOB] = {"result": state, "outputs": {}}
    notes.append(f"human review: {why}")
    return needs, check_args, notes


def fence(text: str) -> str:
    """Untrusted text as a code block whose fence no line of it can close."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    f = "`" * max(3, longest + 1)
    return f"{f}text\n{text.rstrip()}\n{f}"


def note_body(decision_md: str, gate_text: str, passed: bool) -> str:
    return "\n".join([MARKER, decision_md.rstrip(), "",
                      f"### Gate: {'✅ passed' if passed else '❌ failed'}", "",
                      "Job names, states and reasons as the gate printed them:", "", fence(gate_text), "",
                      "<sub>This note is information only: the `change-intel-gate` job's result is what counts. "
                      "Anyone holding the API token can edit it.</sub>", ""])


def post_note(api: Api, env: dict, body: str) -> str:
    pid = urllib.parse.quote(str(env["CI_PROJECT_ID"]), safe="")
    iid = env.get("CI_MERGE_REQUEST_IID", "")
    if not iid.isdigit():
        return "not a merge request pipeline: no note"
    me = api.json("GET", "user")
    my_id = me.get("id") if isinstance(me, dict) else None
    for n in api.pages(f"projects/{pid}/merge_requests/{iid}/notes?sort=asc"):
        if (isinstance(n, dict) and str(n.get("body", "")).startswith(MARKER)
                and isinstance(n.get("author"), dict) and n["author"].get("id") == my_id):
            api.json("PUT", f"projects/{pid}/merge_requests/{iid}/notes/{int(n['id'])}", {"body": body})
            return "note updated"
    api.json("POST", f"projects/{pid}/merge_requests/{iid}/notes", {"body": body})
    return "note posted"


def run_gate(args, env: dict, api: Api) -> int:
    import client_gate
    from decide import decide, render
    cat = load(args.catalogue)
    work = Path(args.work)
    reviewers = {r.strip() for r in (args.reviewers or env.get("CHANGE_INTEL_REVIEWERS", "")).split(",") if r.strip()}
    try:
        needs, check_args, notes = collect(api, env, cat, work, args.decide_job, args.check, reviewers,
                                           args.jobs_trigger)
    except (GitLabError, KeyError, ValueError) as exc:
        print(f"❌ cannot read the pipeline from GitLab: {exc}")
        return 2
    for n in notes:
        print(f"- {n}")
    a_path, d_path = work / DECISION_DIR / "assessment.json", work / DECISION_DIR / "changes.diff"
    argv = ["--catalogue", args.catalogue, "--assessment", str(a_path), "--results", str(work / "results"),
            "--needs-json", json.dumps(needs), "--decide-job", args.decide_job, "--review-job", REVIEW_JOB]
    if not args.jobs_trigger:
        argv.append("--advisory")      # the jobs are in this pipeline, so all of them run
    if d_path.is_file():
        argv += ["--diff", str(d_path)]
    for c in check_args:
        argv += ["--check", c]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = client_gate.main(argv)
    gate_text = buf.getvalue()
    # the GitHub-only hint about fingerprints does not apply: GitLab jobs cannot replace each other's artifacts
    gate_text = "\n".join(ln for ln in gate_text.splitlines() if "is not fingerprinted" not in ln) + "\n"
    print(gate_text)
    assessment, a_problems = load_assessment(a_path)
    answers = client_gate.trusted_answers(a_path, needs, args.decide_job)
    decision_md = render(decide(cat, assessment, a_problems, None if args.jobs_trigger else "advisory", answers), cat)
    (work / "gate.md").write_text(note_body(decision_md, gate_text, code == 0), encoding="utf-8")
    if args.note:
        try:
            print(post_note(api, env, note_body(decision_md, gate_text, code == 0)))
        except GitLabError as exc:
            print(f"⚠️ merge request note not written: {exc}")
    return code


def main(argv: list[str] | None = None, env: dict | None = None, opener=None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="change-intel client pipeline on GitLab CI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gate", help="read the pipeline from GitLab and run the gate")
    g.add_argument("--catalogue", required=True)
    g.add_argument("--work", required=True, help="folder for the downloaded files and gate.md")
    g.add_argument("--decide-job", default="change-intel-decide")
    g.add_argument("--check", action="append", default=[], metavar="JOB=FILE",
                   help="report FILE (path inside job JOB's artifacts) of a change-intel check; repeatable")
    g.add_argument("--reviewers", default="", help="comma-separated usernames whose approval counts (default: anyone "
                                                   "but the author; or CHANGE_INTEL_REVIEWERS)")
    g.add_argument("--note", action="store_true", help="write one merge request note, updated in place")
    g.add_argument("--jobs-trigger", default="", metavar="JOB",
                   help="the trigger job that started the child pipeline with the chosen security jobs")
    c = sub.add_parser("child", help="write the child pipeline with only the chosen security jobs")
    c.add_argument("--catalogue", required=True)
    c.add_argument("--decision", default="", help="decide.py's decision.json; missing or with problems: every job runs")
    c.add_argument("--jobs-file", required=True, help="the repository file with the client's security jobs")
    c.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "child":
        try:
            decision = json.loads(Path(args.decision).read_text(encoding="utf-8")) if args.decision else None
        except (OSError, ValueError):
            decision = None
        Path(args.out).write_text(child_pipeline(load(args.catalogue), decision, args.jobs_file), encoding="utf-8")
        return 0
    env = dict(os.environ) if env is None else env
    token = env.get("CHANGE_INTEL_GITLAB_TOKEN", "")
    missing = [k for k in ("CI_API_V4_URL", "CI_PROJECT_ID", "CI_PIPELINE_ID") if not env.get(k)]
    if not token or missing:
        print("❌ the gate cannot read the pipeline: " + ("set the CI/CD variable CHANGE_INTEL_GITLAB_TOKEN "
              "(project access token, Reporter, read_api)" if not token else "missing " + ", ".join(missing)))
        return 2
    return run_gate(args, env, Api(env["CI_API_V4_URL"], token, opener))


if __name__ == "__main__":
    sys.exit(main())
