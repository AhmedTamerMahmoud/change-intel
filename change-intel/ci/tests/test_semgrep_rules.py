"""policy/semgrep/*.yml rules pass their own test files (semgrep --test), when semgrep is installed."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from conftest import PROJECT_DIR

ENV = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0", "SEMGREP_SEND_METRICS": "off"}


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_semgrep_rule_tests():
    proc = subprocess.run(["semgrep", "--test", "--metrics", "off", str(PROJECT_DIR / "policy" / "semgrep")],
                          capture_output=True, text=True, timeout=600, env=ENV)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
    assert "All tests passed" in proc.stdout + proc.stderr


@pytest.mark.skipif(shutil.which("semgrep") is None, reason="semgrep not installed")
def test_demo_app_is_clean_for_our_rules():
    proc = subprocess.run(["semgrep", "scan", "--metrics", "off", "--error", "--quiet",
                           "--config", str(PROJECT_DIR / "policy" / "semgrep" / "logging-errors.yml"),
                           "--config", str(PROJECT_DIR / "policy" / "semgrep" / "security-config.yml"),
                           str(PROJECT_DIR / "demo" / "app")], capture_output=True, text=True, timeout=600, env=ENV)
    assert proc.returncode == 0, proc.stdout + proc.stderr
