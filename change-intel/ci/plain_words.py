"""change-intel's own terms in words a person reads without a manual. Only fixed phrases of this project are translated;
anything else comes back as it is (the caller escapes it), so nothing is hidden or reworded by guessing."""

from __future__ import annotations

import re

AREAS = {"authentication": "login and sessions", "authorization": "who may do what", "data_access": "access to stored data",
         "input_handling": "handling of user input", "crypto_secrets": "encryption and secrets",
         "dependencies": "third-party packages", "infrastructure_iac": "infrastructure setup", "containers": "containers",
         "ci_cd_pipeline": "the build pipeline", "security_config": "security settings", "logging_errors": "logs and error messages"}
TRIGGERS = {"deps.changed": "the dependencies changed", "deps.added": "a package was added", "routes": "an endpoint changed",
            "templates": "a page template changed", "openapi": "the API description changed",
            "policy.changed": "the pipeline's own rules changed", "checks.access": "an access check changed",
            "checks.path_guard": "a path check changed", "docker": "the container setup changed", "iac": "infrastructure files changed",
            "ci": "the build pipeline changed"}
_AREA_RE = re.compile(r"\b(" + "|".join(AREAS) + r")\b")


def area(name) -> str:
    return AREAS.get(str(name), str(name).replace("_", " "))


def cap(text: str) -> str:
    return text[:1].upper() + text[1:]


def _joined(items: list[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def job_reason(why: str) -> str:
    """decide's reason for one job (ci/decide.py `choose`)."""
    out = []
    for part in [p.strip() for p in str(why or "").split("; ") if p.strip()]:
        if part == "baseline":
            out.append("runs on every change")
        elif m := re.fullmatch(r"trigger: (.+)", part):
            names = m[1].split(", ")
            out.append(_joined([TRIGGERS.get(n, f"{n[5:]} code changed" if n.startswith("lang:") else f"the change matches {n}")
                                for n in names]))
        elif m := re.fullmatch(r"(policy|precaution): (.+?)(?: \(unconfirmed\))? at risk (\w+)", part):
            what = _joined([area(x) for x in m[2].split(", ")])
            out.append(f"the change {'touches' if m[1] == 'policy' else 'may touch'} {what} ({m[3]} risk)")
        elif m := re.fullmatch(r"(\d+) rule\(s\) could match the changed code: (.+)", part):
            one = m[1] == "1"
            out.append(f"its {'rule' if one else 'rules'} {m[2]} could find something in the changed code")
        elif part.startswith("always: no categories"):
            out.append("the catalogue does not say when it is needed, so it always runs")
        elif part in ("problems: every job", "no assessment: every job"):
            out.append("something went wrong, so every check runs")
        elif m := re.fullmatch(r"engine pick: (.+)", part):
            out.append("the assessment asked for this kind of check")
        else:
            out.append(part)
    return cap("; ".join(out))


def review_reasons(reasons: list[str]) -> list[str]:
    """Why a person must approve. The bare "the assessment requires human review" is said only when it is the only reason."""
    out = []
    for r in reasons:
        if m := re.fullmatch(r"risk (\w+) is at or above the review level (\w+)", r):
            out.append(f"The risk is {m[1]}. This project asks for a second pair of eyes from {m[2]} risk up."
                       if m[1] != m[2] else f"The risk is {m[1]}, and this project asks for a second pair of eyes at that level.")
        elif r == "the catalogue or the assessment has problems":
            out.append("The assessment could not be trusted or read, so a person has to decide.")
        elif r != "the assessment requires human review":
            out.append(cap(r))
    return out or (["The assessment asks for it."] if reasons else [])


def _check_or_same(reason: str) -> str:
    """A check's reason is `<job>: <reason>`; the others are already plain."""
    plain = check_reason(reason)
    return plain if ": " in reason and plain != cap(reason.partition(": ")[2]) else reason


def problem(text: str, why: bool = False) -> str:
    """One reason why the gate stops the merge (ci/client_gate.py `evaluate`). `why`: also say why an approval is needed
    (the PR comment already says it in its own section)."""
    if m := re.fullmatch(r"job (\S+): (\d+) (new )?finding\(s\)", text):
        n = int(m[2])
        return f"`{m[1]}` found {n} {m[3] or ''}{'problem' if n == 1 else 'problems'}. Open its report and fix {'it' if n == 1 else 'them'}."
    if m := re.fullmatch(r"job (\S+) failed", text):
        return f"`{m[1]}` failed. Open the job's log to see why."
    if m := re.fullmatch(r"human review required \((.*)\) but job (\S+) is '(\w+)'", text, re.S):
        reasons = " ".join(r if r.endswith(".") else r + "." for r in map(_check_or_same, review_reasons(m[1].split("; "))))
        return f"A reviewer has not approved the change yet (`{m[2]}`: {m[3]})." + (f" Why it is needed: {reasons}" if why else "")
    if m := re.fullmatch(r"job (\S+) is '(\w+)'", text):
        return f"`{m[1]}` did not finish ({m[2]}), and the merge needs its result."
    if m := re.fullmatch(r"job (\S+?): (.+)", text, re.S):
        return f"`{m[1]}`: {m[2]}"
    return text


STATUS = {"passed": "passed", "findings": "found problems", "error": "failed", "no result": "no readable result",
          "untrusted result": "result not trusted", "missing": "did not run", "skipped": "did not run", "cancelled": "was cancelled"}


def check_reason(text: str) -> str:
    """A review asked for by a check, as client_gate.read_checks gives it: `<job>: <reason>`."""
    _job, _, reason = text.partition(": ")
    return cap(dependency_reason(merge_reason(reason or text)))


VERDICTS = {"reachable": "yes", "not_imported": "no: never imported", "imported_not_affected": "no: the vulnerable part is not used",
            "test_only": "only in tests", "unknown": "could not tell"}
MERGE_KINDS = {"control_gap": "missing protection", "removed_symbol_used": "uses something that was removed",
               "signature_mismatch": "calls a function the old way", "duplicate_definition": "defined twice",
               "emergent_risk": "riskier together", "tests_fail_after_merge": "tests fail together",
               "stale_reference": "uses something that is gone", "syntax_error": "the merged code does not parse"}


def merge_kind(kind) -> str:
    return MERGE_KINDS.get(str(kind), str(kind).replace("_", " "))


def side(label) -> str:
    """The other side of a merge check: `base branch now`, `pr-7`."""
    s = str(label)
    m = re.fullmatch(r"pr-(\d+)", s)
    return "the main branch" if s == "base branch now" else f"pull request {m[1]}" if m else s


def merge_sides(text, label) -> str:
    """merge_check calls the two sides A (the other one) and B (this pull request); code in backticks stays as it is."""
    parts = str(text or "").split("`")
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"\b(on|which) (A|B)\b",
                          lambda m: f"{m[1]} {'this pull request' if m[2] == 'B' else side(label)}", parts[i])
    return "`".join(parts)


def merge_reason(text: str) -> str:
    """ci/run_merge.py `decide`: `<side>: [<severity>] <kind>: <title>`."""
    m = re.fullmatch(r"(.+?): \[(\w+)\] (\w+): (.+)", text, re.S)
    if not m:
        return text
    return f"With {side(m[1])}, {m[2]} risk, {merge_kind(m[3])}: {merge_sides(m[4], m[1])}"


def dependency_reason(text: str) -> str:
    m = re.fullmatch(r"(\S+) (\S+) \((\S+)\): added or changed here, (\d+) known advisor(?:y|ies), (\w+)", text)
    if not m:
        return text
    n = int(m[4])
    use = {"reachable": "and your code uses the vulnerable part", "unknown": "and it is not clear whether your code uses the vulnerable part"}
    return f"This change brings in {m[1]} {m[2]}, which has {n} known {'vulnerability' if n == 1 else 'vulnerabilities'}, " \
           f"{use.get(m[5], 'status: ' + m[5])}."
