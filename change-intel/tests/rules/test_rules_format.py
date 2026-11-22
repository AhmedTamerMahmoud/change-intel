"""Rule files are well-formed and every rule's examples behave as declared."""

import re

import pytest
from rules_helpers import CHANGE_INTEL, RULES_DIR, check_module, example_diff, example_path

RULES = check_module.load_rules(RULES_DIR)
ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _spec_section(title: str) -> str:
    text = (CHANGE_INTEL / "SPEC.md").read_text(encoding="utf-8")
    start = text.index(title)
    return text[start : text.index("\n## ", start + 1)]


def test_categories_match_spec_enum(check):
    section = _spec_section("## Categories (fixed enum)")
    spec_cats = set(re.findall(r"`([a-z_]+)`", section.split("Risk levels")[0]))
    assert spec_cats == set(check.CATEGORIES)


def test_risk_levels_match_spec(check):
    section = _spec_section("## Categories (fixed enum)")
    line = next(ln for ln in section.splitlines() if ln.startswith("Risk levels"))
    assert tuple(re.findall(r"`([a-z]+)`", line)) == check.RISKS


def test_rules_load_and_ids_unique(rules):
    ids = [r.id for r in rules.path_rules] + [r.id for r in rules.content_rules]
    assert len(ids) == len(set(ids))
    assert len(rules.path_rules) >= 30
    assert len(rules.content_rules) >= 80


@pytest.mark.parametrize("rule", RULES.path_rules + RULES.content_rules, ids=lambda r: r.id)
def test_rule_fields(rule, check):
    assert ID_RE.match(rule.id), rule.id
    assert rule.category in check.CATEGORIES
    assert rule.min_risk in check.RISKS and rule.min_risk != "none"
    assert rule.message.strip()
    assert rule.example_hit, "every rule needs example_hit"
    assert rule.example_safe, "every rule needs example_safe"


@pytest.mark.parametrize("rule", RULES.path_rules, ids=lambda r: r.id)
def test_path_rule_ids_and_risk(rule):
    assert rule.id.startswith("path-")
    # path-only hits show where risk may be, not that it is
    assert rule.min_risk in ("low", "medium")


@pytest.mark.parametrize("rule", RULES.content_rules, ids=lambda r: r.id)
def test_content_rule_has_file_filter(rule):
    assert rule.file_globs
    assert rule.on in ("added", "removed")


@pytest.mark.parametrize("rule", RULES.path_rules, ids=lambda r: r.id)
def test_path_examples(rule):
    for p in rule.example_hit:
        assert rule.matches(p), f"{rule.id} should match {p}"
    for p in rule.example_safe:
        assert not rule.matches(p), f"{rule.id} should not match {p}"


@pytest.mark.parametrize("rule", RULES.content_rules, ids=lambda r: r.id)
def test_content_examples(rule, check):
    assert rule.applies_to(example_path(rule)), f"{rule.id}: example path not covered by its filter"
    for text in rule.example_hit:
        sig = check.scan_content_rule(example_diff(check, rule, text), rule)
        assert sig, f"{rule.id} should fire on: {text!r}"
        assert sig[0]["id"] == rule.id
    for text in rule.example_safe:
        sig = check.scan_content_rule(example_diff(check, rule, text), rule)
        assert not sig, f"{rule.id} should not fire on: {text!r}"


@pytest.mark.parametrize("rule", [r for r in RULES.content_rules if r.on == "removed"], ids=lambda r: r.id)
def test_removed_rules_ignore_moves(rule, check):
    """A line removed and re-added unchanged (moved code) is not a removal."""
    text = rule.example_hit[0]
    f = example_diff(check, rule, text)
    for ln in text.split("\n"):
        f.lines.append(check.Line("+", ln, None, 99))
    assert not check.scan_content_rule(f, rule)


def test_semgrep_rule_metadata(check, rules):
    """Semgrep rules carry the same category / min_risk vocabulary as the TOML rules."""
    yaml_files = sorted((RULES_DIR / "semgrep").glob("*.yml"))
    assert yaml_files, "rules/semgrep/*.yml missing"
    toml_ids = {r.id for r in rules.path_rules} | {r.id for r in rules.content_rules}
    all_ids = []
    for path in yaml_files:
        text = path.read_text(encoding="utf-8")
        ids = re.findall(r"^  - id:\s*(\S+)", text, re.M)
        metas = re.findall(r"^    metadata:\s*\{([^}]*)\}", text, re.M)
        assert ids, path.name
        assert len(metas) == len(ids), f"{path.name}: every rule needs an inline metadata: {{...}}"
        for rid, meta in zip(ids, metas):
            cat = re.search(r"category:\s*([a-z_]+)", meta)
            risk = re.search(r"min_risk:\s*([a-z]+)", meta)
            assert cat and cat.group(1) in check.CATEGORIES, f"{path.name} {rid}"
            assert risk and risk.group(1) in check.RISKS, f"{path.name} {rid}"
            assert rid.startswith("sg-") and ID_RE.match(rid), rid
        all_ids += ids
    assert len(all_ids) == len(set(all_ids))
    assert not set(all_ids) & toml_ids


def test_rule_files_are_ascii():
    """Messages are printed by the CLI; keep them safe for any Windows console encoding."""
    for path in [RULES_DIR / "paths.toml", RULES_DIR / "content.toml", *sorted((RULES_DIR / "semgrep").glob("*.yml"))]:
        text = path.read_text(encoding="utf-8")
        bad = [i for i, ln in enumerate(text.splitlines(), 1) if not ln.isascii()]
        assert not bad, f"{path.name}: non-ASCII on lines {bad}"


HINT_IDS = {"path-routes", "path-config-node", "path-config-python-web", "path-config-jvm", "path-config-dotnet",
            "path-config-php-ruby", "path-middleware", "path-data-access", "path-db-migration",
            "path-input-surface"}   # plan step 2.1: a file-name keyword is structural


def test_hint_is_a_bool_on_every_path_rule(rules):
    assert all(isinstance(r.hint, bool) for r in rules.path_rules)


def test_exactly_the_structural_path_rules_are_hints(rules):
    assert {r.id for r in rules.path_rules if r.hint} == HINT_IDS


def test_no_content_rule_is_a_hint(rules):
    assert not any(getattr(r, "hint", False) for r in rules.content_rules)


def test_hint_rules_stay_low(rules):
    assert all(r.min_risk == "low" for r in rules.path_rules if r.hint)


def test_hint_flag_on_signals_only_when_set(rules, check):
    hit = check.scan_path_rules([_file("app/routes.py")], rules)
    assert hit and all(s.get("hint") is True for s in hit if s["id"] == "path-routes")
    firm = check.scan_path_rules([_file("requirements.txt")], rules)
    assert firm and all("hint" not in s for s in firm)


def _file(path):
    return check_module.parse_diff(f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n")[0]


def test_hint_must_be_bool(check, tmp_path):
    import shutil
    for f in ("paths.toml", "content.toml"):
        shutil.copy(RULES_DIR / f, tmp_path / f)
    (tmp_path / "paths.toml").write_text((RULES_DIR / "paths.toml").read_text(encoding="utf-8")
                                         + '\n[[rule]]\nid = "x-hint"\ncategory = "dependencies"\nmin_risk = "low"\n'
                                           'hint = "yes"\nmessage = "m"\npatterns = ["*.x"]\n', encoding="utf-8")
    with pytest.raises(check.RuleError, match="x-hint"):
        check.load_rules(tmp_path)


def test_dependency_path_rules_are_hint_unless_alone(rules):
    # plan step 2.1: a manifest edited next to code is a hint, a dependency-only change stays firm
    deps = {r.id for r in rules.path_rules if r.category == "dependencies"}
    # 7.2: review / hook configuration (CODEOWNERS, pre-commit) edited next to code is a hint too
    assert deps and deps | {"path-ci-review-controls"} == {r.id for r in rules.path_rules if r.hint_unless_alone}
    assert not any(r.hint and r.hint_unless_alone for r in rules.path_rules)
