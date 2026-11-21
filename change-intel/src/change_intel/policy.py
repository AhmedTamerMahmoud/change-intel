"""The test catalogue (policy/tests.toml, owned by workstream C): baseline tests and tests per category."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .config import RISKS, risk_rank

# Used only when policy/tests.toml is missing, so the engine still returns the SPEC baseline.
DEFAULT_BASELINE = ("sast_semgrep", "sca_trivy", "secrets_gitleaks")


@dataclass(frozen=True)
class TestSpec:
    __test__ = False  # not a pytest class
    id: str
    categories: tuple[str, ...]
    min_risk: str
    description: str = ""
    triggers: tuple[str, ...] = ()   # change facts (facts.py flags) that add this test whatever the risk
    est_minutes: float = 0.0         # estimated runtime on a hosted runner (an estimate, not measured)
    measured_minutes: float | None = None   # median job time measured on GitHub (policy/measured_minutes.toml)

    @property
    def runtime_minutes(self) -> float:
        """The measured median when there is one (plan step 5.1), else the estimate."""
        return self.est_minutes if self.measured_minutes is None else self.measured_minutes


@dataclass
class Catalogue:
    baseline: tuple[str, ...]
    tests: dict[str, TestSpec] = field(default_factory=dict)
    source: str = ""

    def minutes(self, ids) -> float:
        """Runtime of these tests run one after another: measured medians where known, else estimates (unknown ids
        count as 0)."""
        return round(sum(self.tests[i].runtime_minutes for i in set(ids) if i in self.tests), 2)

    def measured(self) -> list[str]:
        """Ids of the tests whose runtime is measured, not estimated."""
        return sorted(t.id for t in self.tests.values() if t.measured_minutes is not None)

    def all_minutes(self) -> float:
        """Estimated runtime of every test in the catalogue: the cost of running everything on every change."""
        return self.minutes(self.tests)

    def selected_for(self, categories, risk: str) -> list[str]:
        """Tests the catalogue adds for these categories at this risk level (baseline excluded)."""
        cats = set(categories)
        return sorted(t.id for t in self.tests.values()
                      if t.id not in self.baseline and cats & set(t.categories)
                      and risk_rank(t.min_risk) <= risk_rank(risk))

    def triggered_by(self, flags) -> dict[str, list[str]]:
        """{test id: [matching flags]} for tests whose triggers match the change facts (baseline excluded)."""
        have = set(flags)
        out = {}
        for t in self.tests.values():
            hit = [f for f in t.triggers if f in have]
            if hit and t.id not in self.baseline:
                out[t.id] = hit
        return dict(sorted(out.items()))

    def addable(self) -> list[TestSpec]:
        return [t for t in self.tests.values() if t.id not in self.baseline]


MEASURED_FILE = "measured_minutes.toml"


def load_measured(path: Path) -> dict[str, float]:
    """{test id: measured median minutes} from policy/measured_minutes.toml (ci/measure/durations.py); {} without it
    or when it does not parse (the estimates then stand)."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    out = {}
    for tid, spec in (data.get("tests") or {}).items():
        try:
            v = float(spec.get("minutes"))
        except (TypeError, ValueError):
            continue
        if v >= 0:
            out[tid] = v
    return out


def load_catalogue(path: Path) -> Catalogue:
    if not path.is_file():
        return Catalogue(DEFAULT_BASELINE, {b: TestSpec(b, (), "none") for b in DEFAULT_BASELINE},
                         f"built-in default (missing {path})")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    measured = load_measured(path.parent / MEASURED_FILE)
    tests = {}
    for tid, spec in (data.get("tests") or {}).items():
        mr = spec.get("min_risk", "none")
        tests[tid] = TestSpec(tid, tuple(spec.get("categories", ())), mr if mr in RISKS else "none",
                              str(spec.get("description", "")), tuple(spec.get("triggers", ())),
                              max(0.0, float(spec.get("est_minutes", 0.0) or 0.0)), measured.get(tid))
    baseline = tuple(data.get("baseline", DEFAULT_BASELINE))
    for b in baseline:
        tests.setdefault(b, TestSpec(b, (), "none"))
    return Catalogue(baseline, tests, str(path))
