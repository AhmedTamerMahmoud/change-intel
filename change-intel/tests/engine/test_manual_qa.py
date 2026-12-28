"""Plan step 19.3: manual QA hotspots (src/change_intel/manual_qa.py, policy/manual_qa.toml)."""

from __future__ import annotations

import pytest

from change_intel import manual_qa
from change_intel.change import Change
from change_intel.engine import assess_change


def diff(path: str, removed=(), added=(), start=10) -> str:
    body = "".join(f"-{x}\n" for x in removed) + "".join(f"+{x}\n" for x in added)
    return (f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n"
            f"@@ -{start},{len(removed) + 1} +{start},{len(added) + 1} @@ def handler():\n ctx\n{body}")


def qa(text: str, flags=()) -> dict:
    return manual_qa.triage({"facts": {"flags": list(flags)}}, Change.from_text(text))


def test_the_policy_loads():
    pol = manual_qa.load_policy()
    assert pol and {r.label for r in pol.rules} >= {"R1", "R2", "R3", "R4", "R5", "R6", "C1", "C2", "C3", "C4", "C5", "C6"}
    assert all(r.template in pol.templates for r in pol.rules)


def test_checkout_calculation_is_required_with_a_journey_and_scenarios():
    mq = qa(diff("shop/checkout/summary.py", ["    total = subtotal"], ["    total = subtotal - discount * qty"]))
    assert mq["level"] == "required"
    h = mq["hotspots"][0]
    assert h["file"] == "shop/checkout/summary.py" and h["journey"] == "Customer completes an order"
    assert h["lines"] == "11" and h["what_to_test"] and all(s["scenario"] and s["expected"] for s in h["what_to_test"])
    assert {r["label"] for r in mq["reasons"]} >= {"R1", "R3"}


def test_a_path_alone_never_fires():
    """Behaviour beats filenames: a comment or text edit in checkout.py is not a QA hotspot."""
    assert qa(diff("shop/checkout.py", ["# old note"], ["# new note"]))["level"] == "none"
    assert qa(diff("shop/checkout.py", ['    title = "Your basket"'], ['    title = "Your cart"']))["level"] == "none"


def test_docs_tests_ci_and_lockfiles_are_ignored():
    for path in ("docs/checkout.md", "tests/test_checkout.py", ".github/workflows/ci.yml", "package-lock.json"):
        assert qa(diff(path, [], ["total = price * qty"]))["level"] == "none", path


def test_a_data_migration_is_required_and_an_additive_one_is_not():
    conv = diff("app/migrations/0042_prices.py", [], ["    migrations.RunPython(cents_to_decimal),"])
    assert qa(conv)["level"] == "required"
    add = diff("app/migrations/0043_note.py", [], ["    migrations.AddField('order', 'note', models.TextField(null=True)),"])
    assert qa(add)["level"] == "none"


def test_a_removed_line_counts_too():
    """Removing a validation rule changes behaviour as much as adding one."""
    mq = qa(diff("profile/forms.py", ["    email = forms.EmailField(required=True)"], []))
    assert mq["level"] == "consider" and mq["reasons"][0]["label"] == "C2"


@pytest.mark.parametrize("path, added, label", [
    ("web/templates/profile.html", ['<a href="/settings">Settings</a>'], "C1"),
    ("api/serializers.py", ["    fields = ['id', 'name', 'email']"], "C3"),
    ("config/settings.py", ["FEATURE_NEW_SEARCH = True"], "C4"),
    ("web/views/list.py", ["    items = items.order_by('-created')"], "C5"),
])
def test_consider_rules(path, added, label):
    mq = qa(diff(path, [], added))
    assert mq["level"] == "consider" and label in {r["label"] for r in mq["reasons"]}, mq


def test_a_substantial_form_change_is_required():
    lines = ['<form method="post">', '<input name="street">', '<input name="city">', '<button type="submit">Save</button>']
    mq = qa(diff("web/templates/address.html", [], lines))
    assert mq["level"] == "required" and "R5" in {r["label"] for r in mq["reasons"]}


def test_a_route_fact_from_the_assessment_is_an_api_change():
    mq = qa(diff("app/views.py", [], ["def list_items(request):", "    return render(request, 'x.html')"]), ["routes"])
    assert mq["level"] == "consider" and "C3" in {r["label"] for r in mq["reasons"]}


def test_security_output_is_never_read():
    """A high-risk security assessment of a docs-like change gives no QA level; the QA result of a change does not
    depend on the security risk, categories or change type."""
    text = diff("shop/checkout/summary.py", [], ["    total = subtotal - discount"])
    plain = manual_qa.triage({}, Change.from_text(text))
    loud = manual_qa.triage({"risk_level": "critical", "change_type": "weakens_control",
                             "categories": [{"name": "authorization"}]}, Change.from_text(text))
    assert plain == loud
    assert manual_qa.triage({"risk_level": "critical"}, Change.from_text(diff("README.md", [], ["x"])))["level"] == "none"


def test_major_dependency_change_is_consider_and_minor_is_not():
    major = diff("package.json", ['    "react": "^17.0.2",'], ['    "react": "^18.2.0",'], start=5)
    minor = diff("package.json", ['    "react": "^18.2.0",'], ['    "react": "^18.3.1",'], start=5)
    assert qa(major)["level"] == "consider" and qa(minor)["level"] == "none"


def test_hotspots_are_ranked_before_the_cap_and_deduplicated():
    files = "".join(diff(f"shop/orders/f{i}.py", [], ["    total = price * qty"]) for i in range(12))
    mq = qa(files)
    assert len(mq["hotspots"]) == manual_qa.MAX_HOTSPOTS
    assert len({(h["file"], h["journey"]) for h in mq["hotspots"]}) == len(mq["hotspots"])


@pytest.mark.parametrize("body, why", [
    ('[[rule]]\nid = "a"\nlevel = "required"\nall_facts = ["qa.nope"]\n', "unknown facts"),
    ('[[rule]]\nid = "a"\nlevel = "required"\n', "no condition"),
    ('[[rule]]\nid = "a"\nlevel = "required"\nall_facts = "qa.workflow"\n', "must be a list"),
    ('[[rule]]\nid = "a"\nlevel = "maybe"\nall_facts = ["qa.workflow"]\n', "needs an id and level"),
    ('[[rule]]\nid = "a"\nlevel = "required"\nall_facts = ["qa.workflow"]\ntemplate = "x"\n', "unknown template"),
    ('[[rule]]\nid = "a"\nlevel = "required"\nall_facts = ["qa.workflow"]\n[[rule]]\nid = "a"\nlevel = "consider"\n'
     'all_facts = ["qa.workflow"]\n', "twice"),
])
def test_policy_mistakes_are_refused(tmp_path, body, why):
    p = tmp_path / "q.toml"
    p.write_text("schema = 1\n" + body, encoding="utf-8")
    with pytest.raises(manual_qa.ManualQAPolicyError, match=why):
        manual_qa.load_policy(p)


def test_no_policy_means_no_field(tmp_path):
    assert manual_qa.load_policy(tmp_path / "missing.toml") is None


def test_the_engine_adds_manual_qa_and_nothing_else_changes(monkeypatch):
    text = diff("shop/checkout/summary.py", [], ["    total = subtotal - discount"])
    a, _ = assess_change(Change.from_text(text, "x"), "none")
    assert a["manual_qa"]["level"] == "required"
    monkeypatch.setattr("change_intel.engine.qa_triage", lambda *x: None)
    b, _ = assess_change(Change.from_text(text, "x"), "none")
    a.pop("manual_qa")
    assert a == b


def test_filtering_by_a_status_is_not_a_workflow_change():
    """19.5: a list filtered by status (`notIn: [Status.DRAFT]`) is ordering / filtering (C5), not R2."""
    mq = qa(diff("server/find-inbox.ts", [], ["      notIn: [DocumentStatus.DRAFT, DocumentStatus.CANCELLED],"]))
    assert mq["level"] == "consider" and {r["label"] for r in mq["reasons"]} == {"C5"}
    mq = qa(diff("server/orders.py", [], ["    order.status = OrderStatus.SHIPPED", "    order.state = 'paid'"]))
    assert "R2" in {r["label"] for r in mq["reasons"]}


def test_words_inside_strings_are_not_behaviour():
    """19.5: `get-store-credit-account-query` in a query name is not a calculation; an HTTP status code is not a status."""
    mq = qa(diff("plugins/loyalty/refresh-cart.ts", [], ['  }).config({ name: "get-store-credit-account-query" });',
                                                         "  if (err.statusCode === 500) {"]))
    assert mq["level"] == "none"


def test_a_ui_screen_change_is_consider():
    lines = ["  const label = row.name.trim();", "  return <Text>{label}</Text>;"]
    mq = qa(diff("src/components/Sidebar.tsx", [], lines))
    assert mq["level"] == "consider" and "C1" in {r["label"] for r in mq["reasons"]}
