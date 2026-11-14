"""Shared pytest setup for the CI scripts (standard library + pytest; PyYAML optional)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

CI_DIR = Path(__file__).resolve().parents[1]
PROJECT_DIR = CI_DIR.parent
FIXTURES = CI_DIR / "fixtures"
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture
def catalogue():
    from ci_common import load_catalogue
    return load_catalogue()


@pytest.fixture
def write_json(tmp_path):
    def _write(data, name="assessment.json") -> Path:
        p = tmp_path / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return p
    return _write
