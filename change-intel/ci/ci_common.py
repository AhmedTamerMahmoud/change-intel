"""Shared helpers for the CI scripts: the test catalogue, assessment.json checks and test selection.

Standard library only (Python 3.11+), so every script in ci/ runs with a bare `python` on a CI
runner, on Windows and on Linux, without `uv sync`.

The selection rule is the guard from SPEC.md, applied again here on the CI side (defence in depth:
even if the engine forgot a test, CI adds it):

    final = baseline
          ∪ {catalogue tests whose categories intersect the assessed categories
             and whose min_risk <= risk_level}
          ∪ {tests listed in assessment.tests.added that exist in the catalogue}

Unknown test ids are dropped and reported, never invented. Nothing in an assessment can remove a
baseline test.
"""

from __future__ import annotations

import json
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
PROJECT_DIR = CI_DIR.parent  # change-intel/
DEFAULT_CATALOGUE = PROJECT_DIR / "policy" / "tests.toml"
DEFAULT_TOOLS_LOCK = CI_DIR / "tools.lock.toml"

RISKS = ["none", "low", "medium", "high", "critical"]
CATEGORIES = [
    "authentication", "authorization", "data_access", "input_handling", "crypto_secrets",
    "dependencies", "infrastructure_iac", "containers", "ci_cd_pipeline", "security_config",
    "logging_errors",
]
RUNNERS = {"cmd", "each", "image", "zap", "authz"}
SCHEMA_VERSION = 1


def safe_console() -> None:
    """Never crash on printing: a Windows console (cp1252) cannot encode the status icons or non-ASCII file names
    from the change, and an UnicodeEncodeError would turn a passing gate into a failure."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


def risk_rank(level: object) -> int:
    """Position of a risk level; unknown values rank as -1."""
    return RISKS.index(level) if isinstance(level, str) and level in RISKS else -1


# --------------------------------------------------------------------------------------------
# Catalogue
# --------------------------------------------------------------------------------------------

@dataclass
class Test:
    __test__ = False  # not a pytest class
    id: str
    tool: str
    categories: list[str]
    min_risk: str
    description: str
    runner: str
    raw: dict = field(default_factory=dict)

    @property
    def needs(self) -> list[str]:
        return list(self.raw.get("needs", []))

    @property
    def needs_app(self) -> bool:
        return bool(self.raw.get("needs_app", False))

    @property
    def needs_history(self) -> bool:
        return bool(self.raw.get("needs_history", False))

    @property
    def nightly(self) -> bool:
        """False for a test whose question only exists for a change (e.g. vetting the packages a PR adds): the
        nightly full scan leaves it out."""
        return bool(self.raw.get("nightly", True))

    @property
    def timeout_minutes(self) -> int:
        return int(self.raw.get("timeout_minutes", 15))


@dataclass
class Catalogue:
    baseline: list[str]
    tests: dict[str, Test]
    path: str = ""
    errors: list[str] = field(default_factory=list)

    @property
    def added_ids(self) -> list[str]:
        return [t for t in self.tests if t not in self.baseline]


def load_catalogue(path: str | Path | None = None) -> Catalogue:
    """Load and validate policy/tests.toml. Problems go to `errors`; callers decide if they are fatal."""
    p = Path(path) if path else DEFAULT_CATALOGUE
    with open(p, "rb") as f:
        data = tomllib.load(f)
    errors: list[str] = []
    tests: dict[str, Test] = {}
    for tid, spec in (data.get("tests") or {}).items():
        if not isinstance(spec, dict):
            errors.append(f"tests.{tid}: not a table")
            continue
        cats = spec.get("categories", [])
        if not isinstance(cats, list):
            errors.append(f"tests.{tid}: categories must be a list")
            cats = []
        for c in cats:
            if c not in CATEGORIES:
                errors.append(f"tests.{tid}: unknown category {c!r}")
        risk = spec.get("min_risk", "low")
        if risk_rank(risk) < 0:
            errors.append(f"tests.{tid}: unknown min_risk {risk!r}")
        runner = spec.get("runner", "")
        if runner not in RUNNERS:
            errors.append(f"tests.{tid}: runner must be one of {sorted(RUNNERS)}, got {runner!r}")
        tests[tid] = Test(
            id=tid,
            tool=str(spec.get("tool", "")),
            categories=[c for c in cats if c in CATEGORIES],
            min_risk=risk if risk_rank(risk) >= 0 else "low",
            description=str(spec.get("description", "")),
            runner=str(runner),
            raw=spec,
        )
    baseline = data.get("baseline")
    if not isinstance(baseline, list) or not baseline:
        errors.append("baseline must be a non-empty list")
        baseline = []
    baseline = [str(b) for b in baseline]
    for b in baseline:
        if b not in tests:
            errors.append(f"baseline test {b!r} has no [tests.{b}] entry")
        elif tests[b].categories:
            errors.append(f"baseline test {b!r} must have categories = [] (it always runs)")
    return Catalogue(baseline, tests, str(p), errors)


# --------------------------------------------------------------------------------------------
# assessment.json
# --------------------------------------------------------------------------------------------

def validate_assessment(a: object) -> list[str]:
    """Structural check of an assessment against the SPEC schema. Returns a list of problems."""
    if not isinstance(a, dict):
        return ["assessment is not a JSON object"]
    errs: list[str] = []
    if a.get("schema") != SCHEMA_VERSION:
        errs.append(f"schema must be {SCHEMA_VERSION}, got {a.get('schema')!r}")
    for key in ("risk_level", "deterministic_floor"):
        if risk_rank(a.get(key)) < 0:
            errs.append(f"{key} must be one of {RISKS}, got {a.get(key)!r}")
    if risk_rank(a.get("risk_level")) >= 0 and risk_rank(a.get("deterministic_floor")) >= 0:
        if risk_rank(a["risk_level"]) < risk_rank(a["deterministic_floor"]):
            errs.append("risk_level is below deterministic_floor (the AI may only raise risk)")
    if not isinstance(a.get("security_relevant"), bool):
        errs.append("security_relevant must be true/false")
    if not isinstance(a.get("human_review"), bool):
        errs.append("human_review must be true/false")
    cats = a.get("categories")
    if not isinstance(cats, list):
        errs.append("categories must be a list")
    else:
        for c in cats:
            if not isinstance(c, dict) or c.get("name") not in CATEGORIES:
                errs.append(f"unknown category entry: {c!r}"[:200])
    unc = a.get("unconfirmed_areas")
    if unc is not None:
        if not isinstance(unc, list):
            errs.append("unconfirmed_areas must be a list")
        else:
            for u in unc:
                if not isinstance(u, dict) or u.get("name") not in CATEGORIES:
                    errs.append(f"unknown unconfirmed_areas entry: {u!r}"[:200])
                elif u.get("source") not in ("model", "path"):
                    errs.append(f"unconfirmed_areas {u.get('name')}: source must be 'model' or 'path'")
    if not isinstance(a.get("signals", []), list):
        errs.append("signals must be a list")
    tests = a.get("tests")
    if not isinstance(tests, dict):
        errs.append("tests must be an object with baseline and added")
    else:
        if not isinstance(tests.get("baseline"), list):
            errs.append("tests.baseline must be a list")
        if not isinstance(tests.get("added", []), list):
            errs.append("tests.added must be a list")
    if not isinstance(a.get("explanation", ""), str):
        errs.append("explanation must be a string")
    if not isinstance(a.get("errors", []), list):
        errs.append("errors must be a list")
    return errs


def load_assessment(path: str | Path) -> tuple[dict | None, list[str]]:
    """(assessment, problems). assessment is None when the file is unreadable or not JSON."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return None, [f"cannot read {path}: {exc}"]
    try:
        a = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, [f"{path} is not valid JSON: {exc}"]
    return a, validate_assessment(a)


def category_names(assessment: dict) -> list[str]:
    out: list[str] = []
    for c in assessment.get("categories") or []:
        name = c.get("name") if isinstance(c, dict) else c
        if name in CATEGORIES and name not in out:
            out.append(name)
    # Categories found by firm deterministic signals always count, even if the model dropped them.
    # Hint signals (structural path rules) count as unconfirmed areas, see unconfirmed_names.
    for s in assessment.get("signals") or []:
        if (isinstance(s, dict) and not s.get("hint")
                and s.get("category") in CATEGORIES and s["category"] not in out):
            out.append(s["category"])
    return out


def unconfirmed_names(assessment: dict) -> list[str]:
    """Areas the engine checked as a precaution (`unconfirmed_areas`, plus hint-signal categories), minus
    the asserted categories. They select policy tests exactly like categories."""
    have = set(category_names(assessment))
    out: list[str] = []
    entries = [u.get("name") for u in assessment.get("unconfirmed_areas") or [] if isinstance(u, dict)]
    entries += [s.get("category") for s in assessment.get("signals") or []
                if isinstance(s, dict) and s.get("hint")]
    for name in entries:
        if name in CATEGORIES and name not in have and name not in out:
            out.append(name)
    return out


def effective_risk(assessment: dict) -> str:
    """risk_level, but never below the deterministic floor or any signal's min_risk."""
    best = max(0, risk_rank(assessment.get("risk_level")), risk_rank(assessment.get("deterministic_floor")))
    for s in assessment.get("signals") or []:
        if isinstance(s, dict):
            best = max(best, risk_rank(s.get("min_risk")))
    return RISKS[best]


# --------------------------------------------------------------------------------------------
# Selection (the guard, CI side)
# --------------------------------------------------------------------------------------------

@dataclass
class Selection:
    baseline: list[str]
    added: list[str]
    reasons: dict[str, str]
    dropped: list[str]
    risk: str
    categories: list[str]

    @property
    def all(self) -> list[str]:
        return self.baseline + self.added


def policy_matches(cat: Catalogue, categories: list[str], risk: str) -> list[str]:
    """Catalogue tests whose categories intersect `categories` and whose min_risk <= risk."""
    if risk_rank(risk) <= 0:
        return []
    names = set(categories)
    return [t.id for t in cat.tests.values()
            if t.id not in cat.baseline and names & set(t.categories)
            and risk_rank(t.min_risk) <= risk_rank(risk)]


def trigger_matches(cat: Catalogue, flags) -> dict[str, list[str]]:
    """Catalogue tests whose `triggers` match the change facts' flags (same rule as the engine's policy.py)."""
    have = {f for f in flags or [] if isinstance(f, str)}
    out = {}
    for t in cat.tests.values():
        trig = t.raw.get("triggers") or []
        hit = [f for f in trig if f in have] if isinstance(trig, list) else []
        if hit and t.id not in cat.baseline:
            out[t.id] = hit
    return out


def select_tests(cat: Catalogue, assessment: dict | None) -> Selection:
    """Baseline always; then tests triggered by the change facts; then policy matches; then
    engine/model-listed tests that exist."""
    if not isinstance(assessment, dict):
        assessment = {}
    risk = effective_risk(assessment)
    cats = category_names(assessment)
    unconfirmed = unconfirmed_names(assessment)
    reasons: dict[str, str] = {}
    added: list[str] = []
    facts = assessment.get("facts") if isinstance(assessment.get("facts"), dict) else {}
    for tid, hit in trigger_matches(cat, facts.get("flags")).items():
        reasons[tid] = "trigger: " + ", ".join(hit)
        added.append(tid)
    for tid in policy_matches(cat, cats + unconfirmed, risk):
        if tid in added:
            continue
        t = cat.tests[tid]
        hit = ", ".join(c for c in t.categories if c in cats)
        if hit:
            reasons[tid] = f"policy: {hit} at risk {risk}"
        else:
            hit = ", ".join(c for c in t.categories if c in unconfirmed)
            reasons[tid] = f"precaution: {hit} (unconfirmed) at risk {risk}"
        added.append(tid)
    dropped: list[str] = []
    listed = (assessment.get("tests") or {}).get("added") if isinstance(assessment.get("tests"), dict) else None
    for entry in listed or []:
        tid = entry.get("id") if isinstance(entry, dict) else entry
        if not isinstance(tid, str):
            dropped.append(repr(tid)[:80])
            continue
        if tid not in cat.tests:
            dropped.append(tid[:80])
            continue
        if tid in cat.baseline or tid in added:
            continue
        reason = entry.get("reason") if isinstance(entry, dict) else ""
        reasons[tid] = str(reason or "selected by the engine")[:300]
        added.append(tid)
    order = list(cat.tests)
    added.sort(key=order.index)
    return Selection(list(cat.baseline), added, reasons, dropped, risk, cats)


def write_github_output(pairs: dict[str, str], path: str | None) -> None:
    """Append name=value lines to $GITHUB_OUTPUT (values must be single-line)."""
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        for k, v in pairs.items():
            if "\n" in v or "\r" in v:
                raise ValueError(f"output {k} must be a single line")
            f.write(f"{k}={v}\n")
