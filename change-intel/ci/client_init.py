"""Onboarding for a client pipeline (docs/decision-maker-integration.md section 8, step 2): `change-intel init`.

    python ci/client_init.py --repo PATH [--workflow .github/workflows/security.yml] [--write] [--report init.md]

Reads the client's GitHub Actions workflows, finds the jobs that run a known security tool (the tools of the knowledge
base, policy/tool_profiles.toml), and drafts:

  * .change-intel/catalogue.toml: one catalogue job per tool job, `profile = "<id>"`, `findings = "new"`, the result
    file the job already writes (SARIF), a suggested baseline;
  * the workflow, wired in: `needs: decide` and the run condition on each tool job, the steps that hand its SARIF file
    to the gate (its SHA-256 as the job output `result-sha256`, the file as an artifact), and the `decide`,
    `human-review` and `gate` jobs of ci/github/client-pipeline-example.yml, with change-intel's own merge check and
    dependency check (`change-intel-merge`, `change-intel-deps`).

Without --write it changes nothing and prints what it would do. It never removes or rewrites a scan step, and it leaves
a job alone (and says so) where an automatic edit could change what the job does: a job-level `if:`, a matrix job's
upload. The result is a draft for the client to review in a pull request. The catalogue it writes enforces job
selection (plan step 14.4); set `selection = "advisory"` there for a trust period in which every job runs.

Standard library only (the engine image has no YAML library): the workflow is read as text, by indentation.
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import safe_console  # noqa: E402
import client_catalogue  # noqa: E402
import tool_profiles  # noqa: E402

EXAMPLE = Path(__file__).resolve().parent / "github" / "client-pipeline-example.yml"
CHECK_JOBS = ("change-intel-merge", "change-intel-deps")    # change-intel's own checks (ci/client_gate.py --check)
COMMENT_JOBS = ("change-intel-comment", "change-intel-comment-final")    # the PR comment (ci/client_comment.py)
OUR_JOBS = ("decide", *CHECK_JOBS, "review-marker", "human-review", "gate", *COMMENT_JOBS)
KEY_RE = re.compile(r"^( *)([A-Za-z_][A-Za-z0-9_-]*)\s*:(.*)$")
SARIF_RE = re.compile(r"""(?<![\w$./-])((?:[\w.-]+/)*[\w.-]+\.sarif)(?![\w-])""")

# (profile id, pattern) in priority order: the first match names the job's tool. Lower-case job text.
DETECT: list[tuple[str, str]] = [
    ("codeql", r"github/codeql-action/(analyze|init)"),
    ("semgrep", r"\bsemgrep\b"),
    ("sonarqube", r"sonarsource/|sonar-scanner|sonarqube|sonarcloud"),
    ("fortify-sast", r"\bsourceanalyzer\b|fortify/github-action|\bfcli\b"),
    ("checkmarx-sast", r"checkmarx/|\bcx scan\b"),
    ("gosec", r"\bgosec\b"),
    ("bandit", r"\bbandit\b"),
    ("spotbugs-findsecbugs", r"findsecbugs|spotbugs"),
    ("snyk-container", r"snyk container|snyk/actions/docker"),
    ("snyk-open-source", r"\bsnyk test\b|snyk/actions/"),
    ("osv-scanner", r"osv-scanner"),
    ("owasp-dependency-check", r"dependency-check"),
    ("github-dependency-review", r"actions/dependency-review-action"),
    ("gitleaks", r"\bgitleaks\b"),
    ("trufflehog", r"trufflehog"),
    ("checkov", r"\bcheckov\b"),
    ("kics", r"\bkics\b"),
    ("kube-linter", r"kube-linter"),
    ("hadolint", r"\bhadolint\b"),
    ("grype", r"\bgrype\b|anchore/scan-action"),
    ("zap-full-scan", r"zaproxy/action-full-scan|zap-full-scan"),
    ("zap-api-scan", r"zaproxy/action-api-scan|zap-api-scan"),
    ("zap-baseline", r"zaproxy/action-baseline|zap-baseline"),
    ("zizmor", r"\bzizmor\b"),
    ("trivy", r"\btrivy\b|aquasecurity/trivy-action"),          # resolved to trivy-fs / -config / -image below
]


@dataclass
class Job:
    id: str
    start: int                 # index of the `<id>:` line
    end: int                   # index after the job's last line
    indent: int                # indentation of the job's own keys
    profile: str = ""
    other_tools: list[str] = field(default_factory=list)
    sarif: str = ""            # the SARIF path the job writes, as written in the workflow
    notes: list[str] = field(default_factory=list)


@dataclass
class Workflow:
    path: Path
    lines: list[str]
    newline: str
    jobs_line: int
    job_indent: int
    jobs: list[Job]
    name: str = ""                # the path shown in the report (relative to the repository)


# ------------------------------------------------------------------------------------------------- reading

def _content(line: str) -> bool:
    s = line.strip()
    return bool(s) and not s.startswith("#")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def read_workflow(path: Path) -> Workflow | None:
    raw = path.read_bytes().decode("utf-8", "replace")
    newline = "\r\n" if "\r\n" in raw else "\n"
    lines = raw.replace("\r\n", "\n").split("\n")
    jobs_line = next((i for i, ln in enumerate(lines) if re.match(r"^jobs\s*:\s*(#.*)?$", ln)), None)
    if jobs_line is None:
        return None
    end_all = next((i for i in range(jobs_line + 1, len(lines)) if _content(lines[i]) and _indent(lines[i]) == 0),
                   len(lines))
    first = next((i for i in range(jobs_line + 1, end_all) if _content(lines[i])), None)
    if first is None:
        return Workflow(path, lines, newline, jobs_line, 2, [])
    ji = _indent(lines[first])
    starts = [i for i in range(jobs_line + 1, end_all) if _content(lines[i]) and _indent(lines[i]) == ji
              and KEY_RE.match(lines[i])]
    jobs = []
    for n, s in enumerate(starts):
        e = starts[n + 1] if n + 1 < len(starts) else end_all
        while e > s + 1 and not _content(lines[e - 1]):
            e -= 1
        child = next((_indent(lines[i]) for i in range(s + 1, e) if _content(lines[i])), ji + 2)
        jobs.append(Job(KEY_RE.match(lines[s]).group(2), s, e, child))
    return Workflow(path, lines, newline, jobs_line, ji, jobs)


def job_keys(wf: Workflow, job: Job) -> dict[str, int]:
    """The job's own keys (needs, if, steps, strategy, uses, ...) -> line index."""
    out = {}
    for i in range(job.start + 1, job.end):
        ln = wf.lines[i]
        if _content(ln) and _indent(ln) == job.indent:
            m = KEY_RE.match(ln)
            if m:
                out[m.group(2)] = i
    return out


RUNS_RE = re.compile(r"^( *)(?:- +)?(uses|run|image|args|entrypoint|scan-type)\s*:\s*(.*)$")


def _tool_text(wf: Workflow, job: Job) -> str:
    """What the job runs: `uses:` actions, `run:` commands (with their block lines), container images and action
    arguments. Names, conditions and comments are left out: a job whose `if:` names the repository
    (`github.repository == 'google/osv-scanner'`) does not run OSV-Scanner."""
    out, i = [], job.start + 1
    while i < job.end:
        ln = wf.lines[i]
        m = RUNS_RE.match(ln) if _content(ln) else None
        i += 1
        if not m:
            continue
        value = m.group(3).split(" #", 1)[0].strip()
        out.append(value)
        if m.group(2) == "run" or value[:1] in ("|", ">") or not value:
            key_col = len(m.group(1)) + (len(ln) - len(ln.lstrip(" -")) - len(m.group(1)))
            while i < job.end and (not wf.lines[i].strip() or _indent(wf.lines[i]) > key_col):
                if not wf.lines[i].strip().startswith("#"):
                    out.append(wf.lines[i].strip())
                i += 1
    return "\n".join(out).lower()


def detect(wf: Workflow, job: Job) -> None:
    text = "\n".join(wf.lines[job.start:job.end])
    low = _tool_text(wf, job)
    hits = [pid for pid, pat in DETECT if re.search(pat, low)]
    if not hits:
        return
    pid = hits[0]
    if pid == "trivy":
        low = "\n".join(ln for ln in text.lower().split("\n") if not ln.strip().startswith("#"))
        if re.search(r"trivy\s+(config|misconfig)|scan-type:\s*['\"]?config", low):
            pid = "trivy-config"
        elif re.search(r"trivy\s+(fs|filesystem|repo)|scan-type:\s*['\"]?(fs|repo)", low):
            pid = "trivy-fs"
        else:
            pid = "trivy-image"                      # trivy-action's default scan type
    job.profile = pid
    job.other_tools = [h for h in hits[1:] if h != "trivy"]
    sarifs = list(dict.fromkeys(m.group(1) for m in SARIF_RE.finditer(text)))
    if sarifs:
        job.sarif = sarifs[0]
        if len(sarifs) > 1:
            job.notes.append(f"writes more than one SARIF file ({', '.join(sarifs)}); the gate reads {sarifs[0]}")


# ------------------------------------------------------------------------------------------------- the draft

def catalogue_id(job_id: str, taken: set[str]) -> str:
    cid = re.sub(r"[^a-z0-9_-]", "-", job_id.lower()).lstrip("_-") or "job"
    cid = cid[:64]
    base, n = cid, 2
    while cid in taken:
        cid = f"{base[:60]}-{n}"
        n += 1
    taken.add(cid)
    return cid


@dataclass
class Plan:
    workflow: Workflow
    entries: list[dict]                       # one per wired job: id, job, profile, format, results, sarif_path, ...
    baseline: list[str]
    skipped: list[str]                        # tool jobs left out, with the reason
    manual: list[str]                         # what the client must do by hand
    other_workflows: list[str]


def make_plan(wf: Workflow, profiles: dict, other_workflows: list[str] | None = None) -> Plan:
    entries, skipped, manual, taken = [], [], [], set(OUR_JOBS)
    for job in wf.jobs:
        detect(wf, job)
        if not job.profile:
            continue
        prof = profiles.get(job.profile)
        if prof is None:
            skipped.append(f"`{job.id}`: profile {job.profile!r} is not in the knowledge base")
            continue
        keys = job_keys(wf, job)
        cid = catalogue_id(job.id, taken)
        fmt, results = prof.format, ""
        upload = False
        if fmt == "sarif":
            if "uses" in keys:
                fmt = "exit"
                job.notes.append("calls a reusable workflow: no step can be added, so only the job result counts "
                                 "(format exit)")
            elif "strategy" in keys:
                fmt = "exit"
                job.notes.append("matrix job: its legs would upload under one artifact name, so only the job result "
                                 "counts (format exit); give each leg its own catalogue job to count findings")
            elif not job.sarif:
                fmt = "exit"
                job.notes.append("writes no SARIF file this workflow names, so only the job result counts (format "
                                 "exit); make the tool write SARIF and set `results` and `format = \"sarif\"`")
            else:
                results = PurePosixPath(job.sarif).name
                upload = True
        if job.other_tools:
            job.notes.append(f"also matches {', '.join(job.other_tools)}: one catalogue job per tool job; split the "
                             "job to count each tool")
        entries.append({"id": cid, "job": job.id, "profile": job.profile, "tool": prof.tool, "format": fmt,
                        "results": results, "sarif_path": job.sarif if upload else "", "upload": upload,
                        "baseline_profile": prof.baseline, "kind": prof.kind, "notes": list(job.notes),
                        "has_if": "if" in keys, "obj": job})
        if "if" in keys:
            manual.append(f"`{job.id}` has its own `if:`: add the change-intel condition to it by hand "
                          "(ci/github/client-pipeline-example.yml shows it)")
    baseline = [e["id"] for e in entries if e["baseline_profile"]]
    if not baseline:
        baseline = [e["id"] for e in entries if e["kind"] in ("sast", "secrets")] or [e["id"] for e in entries]
    return Plan(wf, entries, baseline, skipped, manual, other_workflows or [])


def render_catalogue(plan: Plan) -> str:
    out = ["# change-intel client catalogue, drafted by `change-intel init` (ci/client_init.py) from",
           f"# {plan.workflow.name or plan.workflow.path.as_posix()}.",
           "# Review it: the baseline is a suggestion, and every profile comes from change-intel's tool knowledge base",
           "# (policy/tool_profiles.toml). Format: ci/client_catalogue.py.",
           "# Read from the base branch, so a pull request cannot change its own policy.",
           "#",
           "# Job selection is on: the baseline and the jobs chosen for each change run (\"advisory\": every job runs,",
           "# for a trust period; the decision still shows which jobs the rule would run).",
           "", "schema = 1", "", "[settings]",
           f"baseline = [{', '.join(f'{b!r}'.replace(chr(39), chr(34)) for b in plan.baseline)}]   # always run",
           "fail_on_findings = true",
           'selection = "enforce"        # or "advisory": every job runs',
           'findings = "new"                   # only findings the pull request introduced fail the gate',
           'review_risk = "high"', ""]
    for e in plan.entries:
        out.append(f"# {e['tool']}")
        for n in e["notes"]:
            out.append(f"# NOTE: {n}")
        out.append(f"[jobs.{e['id']}]")
        if e["job"] != e["id"]:
            out.append(f'job = "{e["job"]}"')
        out.append(f'profile = "{e["profile"]}"')
        if e["format"] == "sarif":
            out.append(f'results = "{e["results"]}"')
        else:
            out.append('format = "exit"')
        out.append("")
    return "\n".join(out)


# ------------------------------------------------------------------------------------------------- the workflow

def _template() -> tuple[list[str], list[str], str]:
    """(decide job lines, human-review + gate job lines, pinned image) from the example workflow, 2-space indent."""
    lines = EXAMPLE.read_text(encoding="utf-8").split("\n")
    mark = [i for i, ln in enumerate(lines) if ln.strip().startswith("# ----") and ln.strip().endswith(
        ("change-intel", "the client's jobs", "review + gate"))]
    if len(mark) != 3:
        raise RuntimeError(f"{EXAMPLE}: section markers not found")
    image = next((ln.split(":", 1)[1].strip() for ln in lines if ln.strip().startswith("CHANGE_INTEL_IMAGE:")), "")
    decide = lines[mark[0] + 1:mark[1]]
    rest = lines[mark[2] + 1:]
    while decide and not decide[-1].strip():
        decide.pop()
    while rest and not rest[-1].strip():
        rest.pop()
    return decide, rest, image


def _reindent(block: list[str], job_indent: int) -> list[str]:
    """Move the template's jobs (keys at 2 spaces) to the workflow's job indentation. A shift, not a scale: YAML lets
    every nested block have its own indentation, and scaling would break `- key:` items (their keys sit 2 past the
    dash whatever the unit)."""
    shift = job_indent - 2
    if shift == 0:
        return list(block)
    return [(" " * shift + ln if shift > 0 else ln[-shift:]) if ln.strip() else ln for ln in block]


def _with_image(block: list[str], image: str) -> list[str]:
    """Job-level env with the pinned image, after each job's key line (the example sets it workflow-wide)."""
    out = []
    for ln in block:
        out.append(ln)
        if re.match(r"^  [A-Za-z_][\w-]*:\s*$", ln) and ln.strip()[:-1] in ("decide", *CHECK_JOBS, "gate", *COMMENT_JOBS):
            out += ["    env:", f"      CHANGE_INTEL_IMAGE: {image}"]
    return out


def _needs_edit(wf: Workflow, job: Job, keys: dict[str, int]) -> list[tuple[int, list[str], int]]:
    """Edits (line index, new lines, lines replaced) that make the job need `decide`."""
    pad = " " * job.indent
    if "needs" not in keys:
        return [(job.start + 1, [f"{pad}needs: decide"], 0)]
    i = keys["needs"]
    ln = wf.lines[i]
    val = ln.split(":", 1)[1]
    body, _, comment = val.partition("#")
    body = body.strip()
    tail = f"  #{comment}" if comment else ""
    if body.startswith("[") and body.endswith("]"):
        items = [x.strip() for x in body[1:-1].split(",") if x.strip()]
        if "decide" in items:
            return []
        return [(i, [f"{pad}needs: [{', '.join(['decide'] + items)}]{tail}"], 1)]
    if body:
        if body == "decide":
            return []
        return [(i, [f"{pad}needs: [decide, {body}]{tail}"], 1)]
    item = next((j for j in range(i + 1, job.end) if _content(wf.lines[j])), None)
    if item is not None and wf.lines[item].lstrip().startswith("- "):
        return [(item, [" " * _indent(wf.lines[item]) + "- decide"], 0)]
    return [(i, [f"{pad}needs: decide"], 1)]


def _steps_end(wf: Workflow, job: Job, keys: dict[str, int]) -> tuple[int, int] | None:
    """(index after the last line of the steps list, indentation of its `- ` items)."""
    s = keys.get("steps")
    if s is None:
        return None
    item_indent = None
    end = s + 1
    for i in range(s + 1, job.end):
        ln = wf.lines[i]
        if not _content(ln):
            continue
        if _indent(ln) <= job.indent:
            break
        if item_indent is None and ln.lstrip().startswith("- "):
            item_indent = _indent(ln)
        end = i + 1
    return (end, item_indent) if item_indent is not None else None


FP_STEP = "change-intel-fingerprint"     # the step that outputs the result file's SHA-256
FP_OUTPUT = "result-sha256"              # the job output the gate checks (ci/client_gate.py RESULT_OUTPUT)


def _outputs_edit(wf: Workflow, job: Job, keys: dict[str, int]) -> tuple[int, list[str], int] | None:
    """The edit that adds `result-sha256` to the job's outputs (a new `outputs:` mapping when it has none). None when
    the job's `outputs:` is written inline (`outputs: {...}`): left to the client."""
    pad = " " * job.indent
    line = f"{FP_OUTPUT}: ${{{{ steps.{FP_STEP}.outputs.sha256 }}}}"
    if "outputs" not in keys:
        return (job.start + 1, [f"{pad}outputs:", f"{pad}  {line}"], 0)
    i = keys["outputs"]
    if wf.lines[i].split(":", 1)[1].split("#", 1)[0].strip():
        return None
    child = next((_indent(wf.lines[j]) for j in range(i + 1, job.end) if _content(wf.lines[j])), None)
    if child is None or child <= job.indent:
        child = job.indent + 2
    return (i + 1, [" " * child + line], 0)


def patch_workflow(plan: Plan) -> str:
    wf = plan.workflow
    decide_t, gate_t, image = _template()
    edits: list[tuple[int, list[str], int]] = []
    for e in plan.entries:
        job: Job = e["obj"]
        keys = job_keys(wf, job)
        edits += _needs_edit(wf, job, keys)
        pad = " " * job.indent
        if not e["has_if"]:
            cond = ("${{ !cancelled() }}" if e["id"] in plan.baseline else
                    "${{ !cancelled() && (needs.decide.result != 'success' || "
                    f"contains(needs.decide.outputs.run, '\"{e['id']}\"')) }}}}")
            edits.append((job.start + 1, [f"{pad}if: {cond}"], 0))
        if e["upload"]:
            se = _steps_end(wf, job, keys)
            if se is None:
                e["notes"].append("steps not found: add the upload step by hand")
                plan.manual.append(f"`{job.id}`: add the step that uploads {e['sarif_path']} as artifact "
                                   f"`change-intel-result-{e['id']}`")
                continue
            end, ii = se
            ip = " " * ii
            out_edit = _outputs_edit(wf, job, keys)
            if out_edit is None:
                e["notes"].append("`outputs:` is written inline: add `result-sha256` by hand")
                plan.manual.append(f"`{job.id}`: add the job output `{FP_OUTPUT}: ${{{{ steps.{FP_STEP}.outputs.sha256 "
                                   "}}` (its `outputs:` is written inline)")
            else:
                edits.append(out_edit)
            q = e["sarif_path"]
            edits.append((end, [
                f"{ip}- name: Fingerprint the result for the change-intel gate",
                f"{ip}  id: {FP_STEP}",
                f"{ip}  if: ${{{{ !cancelled() }}}}",
                f'{ip}  run: if [ -f "{q}" ]; then echo "sha256=$(sha256sum "{q}" | cut -d\' \' -f1)" >> '
                '"$GITHUB_OUTPUT"; fi',
                f"{ip}- name: Hand the result to the change-intel gate",
                f"{ip}  if: ${{{{ !cancelled() }}}}",
                f"{ip}  uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
                f"{ip}  with:",
                f"{ip}    name: change-intel-result-{e['id']}",
                f"{ip}    path: {e['sarif_path']}",
                f"{ip}    if-no-files-found: ignore",
            ], 0))
    lines = list(wf.lines)
    for idx, new, replaced in sorted(edits, key=lambda x: x[0], reverse=True):
        lines[idx:idx + replaced] = new
    gate_needs = ["decide", *CHECK_JOBS] + [e["job"] for e in plan.entries] + ["human-review"]
    # the gate's `needs` is the one that ends with human-review (human-review's own starts with decide too)
    gate_t = [re.sub(r"^(\s*)needs: \[.*$", lambda m: f"{m.group(1)}needs: [{', '.join(gate_needs)}]"
                     "  # and every job in the catalogue", ln)
              if ln.strip().startswith("needs: [decide,") and "human-review]" in ln else ln for ln in gate_t]
    # the final PR comment needs what the gate needs, plus the gate and the first comment (ci/client_comment.py)
    final_needs = ", ".join(gate_needs + ["gate", COMMENT_JOBS[0]])
    gate_t = [re.sub(r"^(\s*)needs: \[.*$", lambda m: f"{m.group(1)}needs: [{final_needs}]", ln)
              if ln.strip().startswith("needs: [decide,") and "human-review, gate, change-intel-comment]" in ln else ln
              for ln in gate_t]
    ours = (["  # --------------------------------------------- change-intel (added by change-intel init)"]
            + decide_t + [""] + ["  # --------------------------------------------- review + gate (added by change-intel init)"]
            + gate_t)
    ours = _reindent(_with_image(ours, image), wf.job_indent)
    # insert before the first job, so `decide` reads first; job order does not matter to GitHub
    first = wf.jobs[0].start if wf.jobs else wf.jobs_line + 1
    # the edits above only touched lines at or after the first job, so the index is unchanged
    lines[first:first] = ours + [""]
    return wf.newline.join(lines)


# ------------------------------------------------------------------------------------------------- main

def find_workflows(repo: Path) -> list[Path]:
    d = repo / ".github" / "workflows"
    return sorted(p for p in d.glob("*") if p.suffix in (".yml", ".yaml") and p.is_file()) if d.is_dir() else []


def report(plan: Plan, catalogue_path: Path, wrote: bool) -> str:
    wf = plan.workflow
    out = ["## change-intel init", "", f"Workflow: `{wf.name or wf.path.as_posix()}`", "",
           "| Job | Tool (profile) | Gate reads | Baseline |", "|---|---|---|---|"]
    for e in plan.entries:
        reads = f"`{e['results']}` (SARIF, new findings)" if e["format"] == "sarif" else "job result"
        out.append(f"| `{e['job']}` | {e['tool']} (`{e['profile']}`) | {reads} | "
                   f"{'yes' if e['id'] in plan.baseline else ''} |")
    out.append("")
    for e in plan.entries:
        out += [f"- `{e['job']}`: {n}" for n in e["notes"]]
    out += [f"- not wired: {s}" for s in plan.skipped]
    out += [f"- security jobs in another workflow, not wired (`needs` works within one workflow): {w}"
            for w in plan.other_workflows]
    out += ["", "**To do by hand:**",
            *[f"- {m}" for m in plan.manual],
            "- `on:` must include `pull_request`; the catalogue is read from the base branch, so merge it first or "
            "in the same pull request.",
            "- Environment `security-review` with required reviewers (Settings -> Environments).",
            "- Branch protection: require only the `change-intel gate` check, and for administrators too (\"Do not "
            "allow bypassing the above settings\"; rulesets: no bypass list), or an admin merges past the gate.",
            "- Optional secret `CHANGE_INTEL_MODEL_KEY` (OpenRouter) for the model pair; without it, rules only.",
            "- change-intel's own checks run on every pull request, rules only: `change-intel-merge` (lists the "
            "open pull requests: `pull-requests: read`) and `change-intel-deps` (reads OSV, GitHub and the package "
            "registries). To leave one out, delete its job, its `needs` entries and its `--check` line in the gate.",
            "- No internet for the dependency check? Set variables (or secrets, when the address carries a token) "
            "`CHANGE_INTEL_OSV_URL`, `CHANGE_INTEL_PYPI_URL`, `CHANGE_INTEL_NPM_REGISTRY`, `CHANGE_INTEL_GITHUB_URL` to "
            "your mirrors, or `CHANGE_INTEL_ADVISORY_PACK` to an offline advisory pack on a self-hosted runner "
            "(docs/m3-merge-check-and-depfix.md section 3).",
            "- CODEOWNERS on `.github/workflows/` and `.change-intel/` (docs/decision-maker-integration.md section 7)."]
    out += ["", f"{'Wrote' if wrote else 'Would write'} `{catalogue_path.as_posix()}` and "
            f"`{wf.name or wf.path.as_posix()}`." + ("" if wrote else " Run again with --write.")]
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Draft the change-intel client catalogue and wire it into a workflow")
    ap.add_argument("--repo", required=True, help="the client repository (a local checkout)")
    ap.add_argument("--workflow", help="the workflow to wire in (default: the one with the most security jobs)")
    ap.add_argument("--write", action="store_true", help="write the catalogue and the workflow (default: dry run)")
    ap.add_argument("--report", help="also write the report (markdown) to this file")
    args = ap.parse_args(argv)
    repo = Path(args.repo)
    profiles, perr = tool_profiles.load()
    if perr:
        print("error: tool knowledge base: " + "; ".join(perr))
        return 2
    paths = [repo / args.workflow] if args.workflow else find_workflows(repo)
    plans = []
    for p in paths:
        if not p.is_file():
            print(f"error: {p} not found")
            return 2
        wf = read_workflow(p)
        if wf is None:
            continue
        try:
            wf.name = p.resolve().relative_to(repo.resolve()).as_posix()
        except ValueError:
            wf.name = p.as_posix()
        taken = {j.id for j in wf.jobs} & set(OUR_JOBS)
        plan = make_plan(wf, profiles)
        if taken and plan.entries:
            print(f"error: {p.as_posix()} already has job(s) {sorted(taken)}: change-intel looks set up already")
            return 2
        plans.append(plan)
    plans = [pl for pl in plans if pl.entries]
    if not plans:
        print("error: no job that runs a known security tool was found"
              + ("" if paths else " (no .github/workflows/*.yml)"))
        return 1
    plans.sort(key=lambda pl: len(pl.entries), reverse=True)
    plan = plans[0]
    plan.other_workflows = [f"`{pl.workflow.name}` ({', '.join(e['job'] for e in pl.entries)})"
                            for pl in plans[1:]]
    cat_text = render_catalogue(plan)
    import tomllib
    cat = client_catalogue.parse(tomllib.loads(cat_text), "draft", profiles)
    if cat.errors:
        print("error: the drafted catalogue does not validate: " + "; ".join(cat.errors))
        return 2
    wf_text = patch_workflow(plan)
    cat_path = repo / ".change-intel" / "catalogue.toml"
    if args.write:
        if cat_path.exists():
            print(f"error: {cat_path.as_posix()} exists: not overwritten")
            return 2
        cat_path.parent.mkdir(parents=True, exist_ok=True)
        cat_path.write_text(cat_text, encoding="utf-8", newline="\n")
        plan.workflow.path.write_bytes(wf_text.encode("utf-8"))
    text = report(plan, cat_path, args.write)
    print(text)
    if not args.write:
        print("--- .change-intel/catalogue.toml (draft) ---\n" + cat_text)
    if args.report:
        Path(args.report).write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
