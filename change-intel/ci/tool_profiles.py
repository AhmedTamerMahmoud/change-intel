"""The tool knowledge base (accuracy-plan step 14.1): policy/tool_profiles.toml.

    python ci/tool_profiles.py [--profiles policy/tool_profiles.toml] [--tests policy/tests.toml]   # validate

A profile gives a well-known tool's result format, categories, min_risk, triggers and the tests of our own catalogue
it stands in for, each with a reason from the tool's documentation. A client catalogue job names one with
`profile = "<id>"` (ci/client_catalogue.py) and gets those values as defaults. Standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ci_common import CATEGORIES, risk_rank, safe_console  # noqa: E402

POLICY_DIR = Path(__file__).resolve().parent.parent / "policy"
DEFAULT_PROFILES = POLICY_DIR / "tool_profiles.toml"
DEFAULT_TESTS = POLICY_DIR / "tests.toml"
SCHEMA = 1
KINDS = ("sast", "sca", "secrets", "iac", "container", "dast", "ci")
FORMATS = ("sarif", "junit", "exit")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
TRIGGER_RE = re.compile(r"^(lang:[a-z]+|[a-z_]+(\.[a-z_]+)?)$")
FIELDS = {"tool", "kind", "docs", "format", "categories", "min_risk", "triggers", "stands_in_for", "baseline",
          "why_format", "why_categories", "why_min_risk", "why_triggers", "why_baseline"}


@dataclass
class Profile:
    id: str
    tool: str
    kind: str
    docs: str
    format: str
    categories: list[str]
    min_risk: str
    triggers: list[str]
    stands_in_for: dict[str, str] = field(default_factory=dict)
    baseline: bool = False


def _text(v) -> bool:
    return isinstance(v, str) and v.strip() != ""


def parse(data: dict, test_ids: set[str] | None = None) -> tuple[dict[str, Profile], list[str]]:
    errors: list[str] = []
    if data.get("schema") != SCHEMA:
        errors.append(f"schema must be {SCHEMA}, got {data.get('schema')!r}")
    raw = data.get("profiles")
    if not isinstance(raw, dict) or not raw:
        return {}, errors + ["no [profiles.<id>] tables"]
    out: dict[str, Profile] = {}
    for pid, spec in raw.items():
        w = f"profiles.{pid}"
        if not ID_RE.match(pid):
            errors.append(f"{w}: id must be lower-case letters, digits and '-'")
            continue
        if not isinstance(spec, dict):
            errors.append(f"{w}: not a table")
            continue
        unknown = set(spec) - FIELDS
        if unknown:
            errors.append(f"{w}: unknown field(s) {sorted(unknown)}")
        for f in ("tool", "kind", "docs", "format", "min_risk", "why_format", "why_categories", "why_min_risk",
                  "why_triggers"):
            if not _text(spec.get(f)):
                errors.append(f"{w}: {f} is missing")
        if spec.get("kind") not in KINDS:
            errors.append(f"{w}: kind must be one of {list(KINDS)}")
        if spec.get("format") not in FORMATS:
            errors.append(f"{w}: format must be one of {list(FORMATS)}")
        if not str(spec.get("docs", "")).startswith("https://"):
            errors.append(f"{w}: docs must be an https:// link")
        cats = spec.get("categories", [])
        if not isinstance(cats, list) or any(c not in CATEGORIES for c in cats):
            errors.append(f"{w}: categories must be SPEC categories, got {cats!r}")
            cats = []
        if risk_rank(spec.get("min_risk", "")) < 0:
            errors.append(f"{w}: unknown min_risk {spec.get('min_risk')!r}")
        trig = spec.get("triggers", [])
        if not isinstance(trig, list) or any(not isinstance(t, str) or not TRIGGER_RE.match(t) for t in trig):
            errors.append(f"{w}: triggers must be change-fact names, got {trig!r}")
            trig = []
        if not cats and not trig:
            errors.append(f"{w}: neither categories nor triggers: nothing would ever select it")
        sif = spec.get("stands_in_for", {})
        if not isinstance(sif, dict) or not sif:
            errors.append(f"{w}: stands_in_for must name at least one test of policy/tests.toml, each with a reason")
            sif = {}
        for tid, why in sif.items():
            if not _text(why):
                errors.append(f"{w}: stands_in_for.{tid} has no reason")
            if test_ids is not None and tid not in test_ids:
                errors.append(f"{w}: stands_in_for.{tid} is not a test in policy/tests.toml")
        base = spec.get("baseline", False)
        if not isinstance(base, bool):
            errors.append(f"{w}: baseline must be true or false")
            base = False
        if base and not _text(spec.get("why_baseline")):
            errors.append(f"{w}: baseline = true needs why_baseline")
        out[pid] = Profile(pid, str(spec.get("tool", "")), str(spec.get("kind", "")), str(spec.get("docs", "")),
                           str(spec.get("format", "exit")), list(cats), str(spec.get("min_risk", "none")),
                           list(trig), {k: str(v) for k, v in sif.items()}, base)
    return out, errors


def test_ids(tests: str | Path = DEFAULT_TESTS) -> set[str]:
    data = tomllib.loads(Path(tests).read_text(encoding="utf-8"))
    return set((data.get("tests") or {}).keys())


@lru_cache(maxsize=4)
def _load(path: str, tests: str | None) -> tuple[dict[str, Profile], tuple[str, ...]]:
    p = Path(path)
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return {}, (f"cannot read {p}: {exc}"[:300],)
    ids = None
    if tests:
        try:
            ids = test_ids(tests)
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            return {}, (f"cannot read {tests}: {exc}"[:300],)
    profiles, errors = parse(data, ids)
    return profiles, tuple(errors)


def load(path: str | Path = DEFAULT_PROFILES, tests: str | Path | None = None) -> tuple[dict[str, Profile], list[str]]:
    """Profiles and errors. `tests` also checks every stands_in_for id against our catalogue."""
    profiles, errors = _load(str(path), str(tests) if tests else None)
    return profiles, list(errors)


def main(argv: list[str] | None = None) -> int:
    safe_console()
    ap = argparse.ArgumentParser(description="Validate the tool knowledge base")
    ap.add_argument("--profiles", default=str(DEFAULT_PROFILES))
    ap.add_argument("--tests", default=str(DEFAULT_TESTS))
    args = ap.parse_args(argv)
    profiles, errors = load(args.profiles, args.tests)
    for e in errors:
        print(f"error: {e}")
    if errors:
        return 1
    kinds = {k: sum(1 for p in profiles.values() if p.kind == k) for k in KINDS}
    print(f"ok: {len(profiles)} profiles ({', '.join(f'{k} {n}' for k, n in kinds.items() if n)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
