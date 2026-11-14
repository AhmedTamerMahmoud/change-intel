"""rules/semgrep/*.yml pass their annotated tests (`# ruleid:` / `# ok:` in tests/rules/semgrep_targets/).

Skipped when semgrep is not installed (it is optional for the engine too). Install it with
`uv tool install semgrep` and run `uv run pytest tests/rules -k semgrep`.
"""

import shutil
import subprocess

import pytest
from pathlib import Path

from rules_helpers import RULES_DIR

SEMGREP = shutil.which("semgrep")
SEMGREP_DIR = RULES_DIR / "semgrep"
TEST_FILES = {p.stem: p for p in (Path(__file__).parent / "semgrep_targets").iterdir() if p.is_file()}


def test_every_rule_file_has_a_test_file():
    assert {p.stem for p in SEMGREP_DIR.glob("*.yml")} == set(TEST_FILES)


@pytest.mark.skipif(SEMGREP is None, reason="semgrep not installed")
@pytest.mark.parametrize("name", sorted(TEST_FILES))
def test_semgrep_rules(name):
    r = subprocess.run(
        [SEMGREP, "--test", "--metrics=off", "--config", str(SEMGREP_DIR / f"{name}.yml"), str(TEST_FILES[name])],
        capture_output=True, text=True, encoding="utf-8", timeout=600,
    )
    out = r.stdout + r.stderr
    assert r.returncode == 0 and "All tests passed" in out, out[-3000:]
