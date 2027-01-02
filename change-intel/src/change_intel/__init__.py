"""Security Change Intelligence Engine.

    from change_intel import assess, assess_with_meta
    a = assess({"diff": "change.patch", "id": "pr-42", "description": "PR title"}, model="none")
"""

__version__ = "1.0.0"   # the release this code goes into; keep equal to pyproject.toml, raise it with each tag

from .engine import assess, assess_change, assess_with_meta  # noqa: E402,F401
