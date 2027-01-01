"""Engine test defaults."""

import pytest


@pytest.fixture(autouse=True)
def _no_qa_question(request, monkeypatch):
    """The manual QA model question (plan step 20.4: on by default) is one more model request after the security
    assessment. Tests of the security flow count requests and script replies exactly, so it is skipped here;
    tests/engine/test_qa_model.py tests it."""
    if request.module.__name__.endswith(("test_qa_model", "test_qa_senior", "test_qa_scores")):
        return
    from change_intel import engine
    monkeypatch.setattr(engine, "_qa_model", lambda provider, change, signals, mq, *a, **k: mq)
