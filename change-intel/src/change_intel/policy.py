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


@dataclass
class Catalogue:
    baseline: tuple[str, ...]
    tests: dict[str, TestSpec] = field(default_factory=dict)
    source: str = ""

    def selected_for(self, categories, risk: str) -> list[str]:
        """Tests the catalogue adds for these categories at this risk level (baseline excluded)."""
        cats = set(categories)
        return sorted(t.id for t in self.tests.values()
                      if t.id not in self.baseline and cats & set(t.categories)
                      and risk_rank(t.min_risk) <= risk_rank(risk))

    def addable(self) -> list[TestSpec]:
        return [t for t in self.tests.values() if t.id not in self.baseline]


def load_catalogue(path: Path) -> Catalogue:
    if not path.is_file():
        return Catalogue(DEFAULT_BASELINE, {b: TestSpec(b, (), "none") for b in DEFAULT_BASELINE},
                         f"built-in default (missing {path})")
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    tests = {}
    for tid, spec in (data.get("tests") or {}).items():
        mr = spec.get("min_risk", "none")
        tests[tid] = TestSpec(tid, tuple(spec.get("categories", ())), mr if mr in RISKS else "none",
                              str(spec.get("description", "")))
    baseline = tuple(data.get("baseline", DEFAULT_BASELINE))
    for b in baseline:
        tests.setdefault(b, TestSpec(b, (), "none"))
    return Catalogue(baseline, tests, str(path))
