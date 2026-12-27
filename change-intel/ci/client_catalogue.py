"""The client catalogue: the client's OWN security jobs, which the agent decides on (docs/decision-maker-integration.md).

    python ci/client_catalogue.py --catalogue .change-intel/catalogue.toml      # validate, exit 1 on problems

Standard library only, like every script in ci/. Format (.change-intel/catalogue.toml in the client's repository,
always read from the base branch, never from the pull request):

    schema = 1

    [settings]
    baseline         = ["gitleaks", "semgrep"]   # always run; nothing the agent says can remove them
    fail_on_findings = true                      # findings in a chosen job fail the gate
    findings         = "new"                     # "all" (default) | "new": count only findings the PR introduced
    review_risk      = "high"                    # at or above this risk a human must approve
    pentest          = "advise"                  # "advise" (default): the PR comment names manual-pentest hotspots;
                                                 # "require_signoff": a "required" pentest also requires the review
                                                 # (plan step 17.4)
    selection        = "enforce"                 # "enforce" (default since v0.3.1, plan step 14.4): only the chosen
                                                 # jobs run; "advisory": every job runs, the choice is only reported
    contracts        = "choose"                  # "choose" (default, plan step 22.5): choose an optional job only when this
                                                 # change could make it report something new (ci/shadow.py); "show": only
                                                 # report that. Counts for jobs with findings = "new" and a tool contract;
                                                 # set "show" when that tool runs custom rules or plugins

    [jobs.snyk]
    profile    = "snyk-open-source" # optional: defaults for format, categories, min_risk and triggers from the tool
                                    # knowledge base (policy/tool_profiles.toml, plan step 14.1); fields below win
    job        = "snyk"            # the job id in the client's workflow (default: the table name)
    results    = "snyk.sarif"      # the file the job hands to the gate (artifact change-intel-result-<id>)
    format     = "sarif"           # sarif | junit | exit (exit: only the job's own result counts)
    categories = ["dependencies"]  # used for selection only (plan step 14); validated now
    min_risk   = "low"
    triggers   = ["deps.changed"]
    findings   = "all"             # optional: this job's own setting (SARIF jobs only)

`findings = "new"` counts a SARIF finding only when it is on a line or in a file the pull request changed
(ci/client_results.py: anything that cannot be placed counts). Findings that were already there are left to a full
scan of the default branch. JUnit and exit jobs always count everything.

Selection over these jobs is accuracy-plan step 14, enforced since 14.4 (team decision, 13 Dec 2026; release v0.3.1):
ci/decide.py runs the baseline and the jobs its rule chooses from `categories`, `min_risk`, `triggers` and the
profile. An optional job with none of these can never be chosen, so it always runs. `selection = "advisory"` keeps
every job running (the choice is only reported); the GitLab adapter is always advisory (no child pipeline yet).
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import CATEGORIES, RISKS, risk_rank, safe_console  # noqa: E402
import tool_profiles  # noqa: E402

SCHEMA = 1
FORMATS = ("sarif", "junit", "exit")
FINDINGS = ("all", "new")
PENTEST = ("advise", "require_signoff")
SELECTION = ("enforce", "advisory")
CONTRACTS = ("show", "choose")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
JOB_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,99}$")     # a GitHub Actions job id
RESULT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")         # one file name, no folders
RESERVED_JOBS = {"decide", "human-review", "gate"}


@dataclass
class ClientJob:
    id: str
    job: str
    results: str = ""
    format: str = "exit"
    categories: list[str] = field(default_factory=list)
    min_risk: str = "none"
    triggers: list[str] = field(default_factory=list)
    findings: str = ""            # "" = settings.findings
    profile: str = ""             # tool knowledge base profile the defaults came from


@dataclass
class ClientCatalogue:
    baseline: list[str]
    jobs: dict[str, ClientJob]
    fail_on_findings: bool = True
    review_risk: str = "high"
    findings: str = "all"
    path: str = ""
    errors: list[str] = field(default_factory=list)
    pentest: str = "advise"
    selection: str = "enforce"
    contracts: str = "choose"

    @property
    def optional(self) -> list[str]:
        return [j for j in self.jobs if j not in self.baseline]

    def counts_new_only(self, job: ClientJob) -> bool:
        return job.format == "sarif" and (job.findings or self.findings) == "new"


def _str_list(v, where: str, errors: list[str]) -> list[str]:
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        errors.append(f"{where} must be a list of strings")
        return []
    return list(v)


def parse(data: dict, path: str = "", profiles: dict | None = None) -> ClientCatalogue:
    """`profiles`: the tool knowledge base (default: policy/tool_profiles.toml, loaded only when a job names one)."""
    errors: list[str] = []
    if data.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA}, got {data.get('schema')!r}")
    settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
    if not isinstance(data.get("settings"), dict):
        errors.append("[settings] is missing")

    jobs: dict[str, ClientJob] = {}
    raw_jobs = data.get("jobs")
    if not isinstance(raw_jobs, dict) or not raw_jobs:
        errors.append("[jobs.<id>] tables are missing")
        raw_jobs = {}
    seen_job_names: dict[str, str] = {}
    for jid, spec in raw_jobs.items():
        where = f"jobs.{jid}"
        if not ID_RE.match(jid):
            errors.append(f"{where}: id must be lower-case letters, digits, '_' or '-'")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{where}: not a table")
            continue
        prof_id = spec.get("profile", "")
        if prof_id:
            if profiles is None:
                profiles, perr = tool_profiles.load()
                errors += [f"tool knowledge base: {e}" for e in perr]
            prof = profiles.get(prof_id) if isinstance(prof_id, str) else None
            if prof is None:
                errors.append(f"{where}: unknown profile {prof_id!r} (policy/tool_profiles.toml)")
            else:
                spec = {"format": prof.format, "categories": prof.categories, "min_risk": prof.min_risk,
                        "triggers": prof.triggers, **spec}
        unknown = set(spec) - {"job", "results", "format", "categories", "min_risk", "triggers", "profile",
                               "description", "findings"}
        if unknown:
            errors.append(f"{where}: unknown field(s) {sorted(unknown)}")
        job = spec.get("job", jid)
        if not isinstance(job, str) or not JOB_RE.match(job):
            errors.append(f"{where}: job must be a workflow job id, got {job!r}")
            job = jid
        if job in RESERVED_JOBS:
            errors.append(f"{where}: job {job!r} is reserved for change-intel")
        if job in seen_job_names:
            errors.append(f"{where}: job {job!r} is also used by jobs.{seen_job_names[job]}")
        seen_job_names[job] = jid
        fmt = spec.get("format", "sarif" if spec.get("results") else "exit")
        if fmt not in FORMATS:
            errors.append(f"{where}: format must be one of {list(FORMATS)}, got {fmt!r}")
            fmt = "exit"
        results = spec.get("results", "")
        if not isinstance(results, str) or (results and (not RESULT_RE.match(results) or results in (".", ".."))):
            errors.append(f"{where}: results must be one file name (no folders), got {results!r}")
            results = ""
        if fmt != "exit" and not results:
            errors.append(f"{where}: format {fmt!r} needs a results file")
        cats = _str_list(spec.get("categories"), f"{where}.categories", errors)
        for c in cats:
            if c not in CATEGORIES:
                errors.append(f"{where}: unknown category {c!r}")
        mr = spec.get("min_risk", "none")
        if risk_rank(mr) < 0:
            errors.append(f"{where}: unknown min_risk {mr!r}")
            mr = "none"
        trig = _str_list(spec.get("triggers"), f"{where}.triggers", errors)
        jf = spec.get("findings", "")
        if jf != "" and jf not in FINDINGS:
            errors.append(f"{where}: findings must be one of {list(FINDINGS)}, got {jf!r}")
            jf = "all"
        if jf == "new" and fmt != "sarif":
            errors.append(f"{where}: findings = \"new\" needs format \"sarif\" (a {fmt} result has no locations)")
            jf = "all"
        jobs[jid] = ClientJob(jid, job, results, fmt, [c for c in cats if c in CATEGORIES], mr, trig, jf,
                              prof_id if isinstance(prof_id, str) else "")

    baseline = _str_list(settings.get("baseline"), "settings.baseline", errors)
    if not baseline:
        errors.append("settings.baseline must name at least one job (the client's minimum)")
    for b in baseline:
        if b not in jobs:
            errors.append(f"settings.baseline: {b!r} has no [jobs.{b}] table")
    fof = settings.get("fail_on_findings", True)
    if not isinstance(fof, bool):
        errors.append("settings.fail_on_findings must be true or false")
        fof = True
    rr = settings.get("review_risk", "high")
    if rr not in RISKS or rr == "none":
        errors.append(f"settings.review_risk must be one of {RISKS[1:]}, got {rr!r}")
        rr = "high"
    fnd = settings.get("findings", "all")
    if fnd not in FINDINGS:
        errors.append(f"settings.findings must be one of {list(FINDINGS)}, got {fnd!r}")
        fnd = "all"
    pt = settings.get("pentest", "advise")
    if pt not in PENTEST:
        errors.append(f"settings.pentest must be one of {list(PENTEST)}, got {pt!r}")
        pt = "advise"
    sel = settings.get("selection", "enforce")
    if sel not in SELECTION:
        errors.append(f"settings.selection must be one of {list(SELECTION)}, got {sel!r}")
        sel = "advisory"
    con = settings.get("contracts", "choose")
    if con not in CONTRACTS:
        errors.append(f"settings.contracts must be one of {list(CONTRACTS)}, got {con!r}")
        con = "show"
    return ClientCatalogue(baseline, jobs, fof, rr, fnd, path, errors, pt, sel, con)


def load(path: str | Path, profiles: dict | None = None) -> ClientCatalogue:
    """Load and validate. An unreadable file is a catalogue with one error (callers fail closed on errors)."""
    p = Path(path)
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return ClientCatalogue([], {}, path=str(p), errors=[f"cannot read {p}: {exc}"[:300]])
    return parse(data, str(p), profiles)


def result_path(results_dir: str | Path, job: ClientJob) -> Path:
    """Where the gate looks for a job's result: <dir>/change-intel-result-<id>/<results>. Only this exact path
    counts, so one job's upload cannot stand in for another's."""
    return Path(results_dir) / f"change-intel-result-{job.id}" / PurePosixPath(job.results).name


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Validate a client catalogue")
    ap.add_argument("--catalogue", required=True)
    args = ap.parse_args(argv)
    cat = load(args.catalogue)
    for e in cat.errors:
        print(f"error: {e}")
    if cat.errors:
        return 1
    print(f"ok: {len(cat.jobs)} jobs, baseline {cat.baseline}, review at {cat.review_risk} or above, "
          f"{cat.findings} findings count")
    return 0


if __name__ == "__main__":
    sys.exit(main())
