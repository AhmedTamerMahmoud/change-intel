"""Fixtures for the rule tests (helpers live in rules_helpers.py)."""

import pytest
from rules_helpers import RULES_DIR, check_module


@pytest.fixture(scope="session")
def check():
    return check_module


@pytest.fixture(scope="session")
def rules():
    return check_module.load_rules(RULES_DIR)
