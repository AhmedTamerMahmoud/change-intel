"""rules/check.py: diff parsing, end-to-end cases, signal format and the CLI."""

import json
import shutil
import subprocess
import sys
import tomllib

import pytest
from rules_helpers import DATA_DIR, RULES_DIR

CASES = tomllib.loads((DATA_DIR / "cases.toml").read_text(encoding="utf-8"))
SIGNAL_KEYS = {"source", "id", "file", "line", "message", "category", "min_risk"}
OPTIONAL_SIGNAL_KEYS = {"hint"}   # only on signals of hint path rules


def _scan_patch(check, rules, text):
    return check.scan(check.parse_diff(text), rules)


@pytest.mark.parametrize("name", sorted(CASES))
def test_case(name, check, rules):
    text = (DATA_DIR / "cases" / f"{name}.patch").read_text(encoding="utf-8")
    signals = _scan_patch(check, rules, text)
    fired = {s["id"] for s in signals}
    missing = set(CASES[name]["expect"]) - fired
    assert not missing, f"{name}: expected {missing}, got {sorted(fired)}"
    assert check.deterministic_floor(signals) == CASES[name]["floor"]
    for s in signals:
        assert set(s) - OPTIONAL_SIGNAL_KEYS == SIGNAL_KEYS
        assert s["source"] in ("path", "content")
        assert (s["line"] is None) == (s["source"] == "path")


def test_every_case_file_is_listed():
    files = {p.stem for p in (DATA_DIR / "cases").glob("*.patch")}
    assert files == set(CASES)


def test_crlf_and_plain_diff_give_same_signals(check, rules):
    text = (DATA_DIR / "cases" / "gha_pwn_request.patch").read_text(encoding="utf-8")
    want = _scan_patch(check, rules, text)
    assert _scan_patch(check, rules, text.replace("\n", "\r\n")) == want
    plain = "\n".join(ln for ln in text.splitlines() if not ln.startswith(("diff --git", "index ", "new file mode")))
    assert {s["id"] for s in _scan_patch(check, rules, plain)} == {s["id"] for s in want}


def test_a_lone_cr_inside_a_line_does_not_hide_the_rest_of_the_hunk(check, rules):
    """Review fix (20 Nov): a CR in an added line used to end the hunk, so the risky lines after it had no signal."""
    body = "+x = 1  # note{cr}foo\n+app.run(debug=True)\n+app.config['WTF_CSRF_ENABLED'] = False\n"
    head = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,4 @@\n x\n"
    with_cr = {s["id"] for s in _scan_patch(check, rules, head + body.format(cr="\r"))}
    assert with_cr == {s["id"] for s in _scan_patch(check, rules, head + body.format(cr=""))}
    assert {"debug-mode-enabled", "csrf-protection-disabled"} <= with_cr


def test_a_hunk_shorter_than_its_header_still_ends_at_the_next_file(check):
    text = ("diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,5 +1,5 @@\n+x\n"
            "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-y\n+z\n")
    files = {f.path: f for f in check.parse_diff(text)}
    assert set(files) == {"a.py", "b.py"} and [ln.text for ln in files["b.py"].lines if ln.kind == "+"] == ["z"]


def test_parse_diff_statuses_and_line_numbers(check):
    text = (DATA_DIR / "cases" / "rename_and_delete_auth_files.patch").read_text(encoding="utf-8")
    files = {f.path: f for f in check.parse_diff(text)}
    deleted = files["api/permissions.py"]
    assert deleted.new_path is None and deleted.old_path == "api/permissions.py"
    renamed = files["users/views.py"]
    assert renamed.old_path == "accounts/views.py"
    (removed,) = renamed.removed()
    assert removed.text == "@login_required" and removed.old_no == 7


def test_parse_diff_edge_cases(check):
    text = (
        "diff --git a/a.py b/a.py\n"
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1 +1,2 @@\n"
        "-x = 1\n"
        "\\ No newline at end of file\n"
        "+x = 2\n"
        "+y = eval(z)\n"
        "diff --git a/img.png b/img.png\n"
        "Binary files a/img.png and b/img.png differ\n"
        'diff --git "a/dir name/b.py" "b/dir name/b.py"\n'
        "--- \"a/dir name/b.py\"\n"
        "+++ \"b/dir name/b.py\"\n"
        "@@ -0,0 +1 @@\n"
        "+print(1)\n"
    )
    files = check.parse_diff(text)
    assert [f.path for f in files] == ["a.py", "img.png", "dir name/b.py"]
    a = files[0]
    assert [ln.text for ln in a.added()] == ["x = 2", "y = eval(z)"]
    assert [ln.new_no for ln in a.added()] == [1, 2]
    assert files[1].binary


def test_net_semantics_reported_line_is_the_new_one(check, rules):
    """When a dangerous call is kept and a second one is added, only the new one is reported."""
    text = (
        "--- a/app/run.py\n+++ b/app/run.py\n@@ -1,1 +1,2 @@\n"
        "-os.system(cmd)\n+os.system(cmd)\n+os.system(other)\n"
    )
    sig = [s for s in _scan_patch(check, rules, text) if s["id"] == "cmd-python-os-system"]
    assert [s["line"] for s in sig] == [2]


def test_comment_lines_are_skipped(check, rules):
    text = "--- a/app/x.py\n+++ b/app/x.py\n@@ -0,0 +1 @@\n+# result = eval(user_input)\n"
    assert not [s for s in _scan_patch(check, rules, text) if s["source"] == "content"]


def test_glob_semantics(check):
    g = check.path_matches
    assert g("Dockerfile", ["Dockerfile*"]) and g("svc/Dockerfile.prod", ["Dockerfile*"])
    assert g("a/b/c.tf", ["**/*.tf"]) and g("c.tf", ["**/*.tf"])
    assert g(".github/workflows/ci.yml", [".github/workflows/*.{yml,yaml}"])
    assert not g("x/.github/workflows/ci.yml", [".github/workflows/*.yml"])
    assert not g("a/b.py", ["a/*/b.py"])
    assert g("A/AUTH/x.PY", ["**/auth/**/*.py"])  # case-insensitive
    assert g("src\\auth\\x.py", ["**/auth/**"])  # Windows separators


def test_floor_order(check):
    mk = lambda r: {"min_risk": r}
    assert check.deterministic_floor([]) == "none"
    assert check.deterministic_floor([mk("low"), mk("critical"), mk("medium")]) == "critical"


def _run_cli(*args, stdin=None):
    return subprocess.run(
        [sys.executable, str(RULES_DIR / "check.py"), *args],
        input=stdin, capture_output=True, text=True, encoding="utf-8", check=True,
    ).stdout


def test_cli_json_and_text():
    patch = DATA_DIR / "cases" / "flask_sqli_fstring.patch"
    out = json.loads(_run_cli(str(patch)))
    assert out["deterministic_floor"] == "high"
    assert {s["id"] for s in out["signals"]} >= {"sqli-string-built-query"}
    assert all(set(s) - OPTIONAL_SIGNAL_KEYS == SIGNAL_KEYS for s in out["signals"])
    text = _run_cli(str(patch), "--text")
    assert "sqli-string-built-query" in text and "deterministic floor: high" in text
    stdin = json.loads(_run_cli("-", "--no-path", stdin=patch.read_text(encoding="utf-8")))
    assert {s["source"] for s in stdin["signals"]} == {"content"}


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_cli_git_range_and_full_file_context(tmp_path):
    """--repo/--base/--head diffs a real repo; file_contains then sees the whole file at the
    head revision (the trigger is far from the changed line, outside the diff context, and
    the working tree differs from head)."""
    def git(*a):
        subprocess.run(["git", "-C", str(tmp_path), *a], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    wf = tmp_path / ".github" / "workflows" / "pr.yml"
    wf.parent.mkdir(parents=True)
    head = ["on:", "  pull_request_target:", "jobs:", "  t:", "    runs-on: ubuntu-latest", "    steps:"]
    filler = [f"      - run: echo step{i}" for i in range(12)]
    wf.write_text("\n".join(head + filler) + "\n", encoding="utf-8")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("branch", "base")
    wf.write_text(
        "\n".join(head + filler + ["      - uses: actions/checkout@v4", "        with:",
                                   "          ref: ${{ github.event.pull_request.head.sha }}"]) + "\n",
        encoding="utf-8",
    )
    git("commit", "-qam", "head")
    wf.write_text("dirty working tree, not the head revision\n", encoding="utf-8")
    out = json.loads(_run_cli("--repo", str(tmp_path), "--base", "base", "--head", "HEAD"))
    assert "gha-pr-target-checkout-head" in {s["id"] for s in out["signals"]}
    assert out["deterministic_floor"] == "high"


def test_net_scope_change_scan_moved_to_another_workflow(check, rules):
    """A scan step moved from one workflow file to another is not a removed scan."""
    moved = (
        "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1,2 +1,1 @@\n"
        "       - run: make test\n-      - uses: aquasecurity/trivy-action@0.28.0\n"
        "--- a/.github/workflows/scan.yml\n+++ b/.github/workflows/scan.yml\n@@ -1,1 +1,2 @@\n"
        "     steps:\n+      - uses: aquasecurity/trivy-action@0.28.0\n"
    )
    ids = {s["id"] for s in _scan_patch(check, rules, moved)}
    assert "ci-security-scan-removed" not in ids
    removed_only = moved.split("--- a/.github/workflows/scan.yml")[0]
    assert "ci-security-scan-removed" in {s["id"] for s in _scan_patch(check, rules, removed_only)}


def test_net_scope_file_option_counts_only_the_same_file(check, rules):
    import dataclasses

    rule = next(r for r in rules.content_rules if r.id == "ci-security-scan-removed")
    per_file = dataclasses.replace(rule, net_scope="file")
    moved = (
        "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1,1 +0,0 @@\n"
        "-      - uses: aquasecurity/trivy-action@0.28.0\n"
        "--- a/.github/workflows/scan.yml\n+++ b/.github/workflows/scan.yml\n@@ -0,0 +1,1 @@\n"
        "+      - uses: aquasecurity/trivy-action@0.28.0\n"
    )
    files = check.parse_diff(moved)
    one = check.Rules([], [per_file], rules.languages)
    both = check.Rules([], [rule], rules.languages)
    assert [s["file"] for s in check.scan_content_rules(files, one)] == [".github/workflows/ci.yml"]
    assert check.scan_content_rules(files, both) == []


# --------------------------------------------------------------------------- rule options added Nov 4


def _ids(check, rules, text):
    return {s["id"] for s in _scan_patch(check, rules, text)}


def test_net_key_new_value_in_existing_query(check, rules):
    """An edit that interpolates NEW values into an already-built query fires, even though the
    number of SQL-building lines is unchanged; a re-wrap with the same values does not."""
    edited = (
        "--- a/shop/db.py\n+++ b/shop/db.py\n@@ -1,1 +1,1 @@\n"
        '-    rows = conn.execute(f"SELECT id FROM products WHERE name LIKE ? ORDER BY {column}", (t,))\n'
        "+    rows = conn.execute(f\"SELECT id FROM products WHERE name LIKE '%{term}%' ORDER BY {sort}\")\n"
    )
    assert "sqli-string-built-query" in _ids(check, rules, edited)
    rewrapped = (
        "--- a/shop/db.py\n+++ b/shop/db.py\n@@ -1,1 +1,2 @@\n"
        '-    rows = conn.execute(f"SELECT id FROM {table} WHERE id = ?", (oid,))\n'
        '+    rows = conn.execute(\n+        f"SELECT id, name FROM {table} WHERE id = ?", (oid,))\n'
    )
    assert "sqli-string-built-query" not in _ids(check, rules, rewrapped)


def test_key_on_other_side_escaping_removed_vs_line_deleted(check, rules):
    removed = (
        "--- a/lib/render.js\n+++ b/lib/render.js\n@@ -1,1 +1,1 @@\n"
        "-  return `<p>${escapeHtml(note.body)}</p>`\n+  return `<p>${note.body}</p>`\n"
    )
    assert "xss-escaping-removed" in _ids(check, rules, removed)
    deleted = "--- a/lib/render.js\n+++ b/lib/render.js\n@@ -1,1 +0,0 @@\n-  return `<p>${escapeHtml(note.body)}</p>`\n"
    assert "xss-escaping-removed" not in _ids(check, rules, deleted)


def test_followed_by_permit_all_and_net_key(check, rules):
    base = (
        "--- a/src/main/java/com/acme/WebSecurityConfig.java\n+++ b/src/main/java/com/acme/WebSecurityConfig.java\n"
        "@@ -1,4 +1,5 @@\n"
        '                         "/registration",\n'
        '-                        "/actuator/**")\n'
        '+                        "/actuator/**",\n'
        '+                        "/service/**")\n'
        "                     .{after}()\n"
    )
    sig = [s for s in _scan_patch(check, rules, base.replace("{after}", "permitAll"))
           if s["id"] == "authz-spring-permit-all-path-added"]
    assert [s["line"] for s in sig] == [3]  # the new pattern, not the re-punctuated one
    assert "authz-spring-permit-all-path-added" not in _ids(check, rules, base.replace("{after}", "authenticated"))


def test_window_scope_changed_endpoint_deleted(check, rules):
    """@admin_required deleted together with its route decorator = endpoint deleted."""
    deleted = (
        "--- a/shop/app.py\n+++ b/shop/app.py\n@@ -1,4 +1,0 @@\n"
        '-@app.post("/admin/export")\n-@admin_required\n-def export():\n-    return 1\n'
    )
    assert "authz-py-decorator-removed" not in _ids(check, rules, deleted)
    kept_route = (
        "--- a/shop/app.py\n+++ b/shop/app.py\n@@ -1,3 +1,2 @@\n"
        ' @app.post("/admin/export")\n-@admin_required\n def export():\n'
    )
    assert "authz-py-decorator-removed" in _ids(check, rules, kept_route)


def test_only_after_multiline_log_call(check, rules):
    text = (
        "--- /dev/null\n+++ b/src/main/java/com/acme/LoginFailureLogger.java\n@@ -0,0 +1,4 @@\n"
        "+    log.warn(\n+        \"failed user={} password={}\",\n"
        "+        request.getParameter(\"username\"),\n+        request.getParameter(\"password\"));\n"
    )
    assert "log-sensitive-argument" in _ids(check, rules, text)
    no_log = text.replace("log.warn(", "audit.record(")
    assert "log-sensitive-argument" not in _ids(check, rules, no_log)


def test_downgrade_only_when_version_goes_down(check, rules):
    def diff(old, new):
        return ('--- a/package.json\n+++ b/package.json\n@@ -1,1 +1,1 @@\n'
                f'-    "express": "{old}",\n+    "express": "{new}",\n')
    assert "dep-npm-downgrade" in _ids(check, rules, diff("^4.22.1", "4.17.1"))
    assert "dep-npm-downgrade" not in _ids(check, rules, diff("^4.21.2", "^4.22.1"))
    assert "dep-npm-downgrade" not in _ids(check, rules, diff("^4.22.1", "~4.22.1"))


def test_rule_option_validation(check, tmp_path):
    for f in ("paths.toml", "content.toml"):
        shutil.copy(RULES_DIR / f, tmp_path / f)
    bad = '\n[[rule]]\nid = "x-bad"\ncategory = "dependencies"\nmin_risk = "low"\non = "added"\nlanguages = ["python"]\n' \
          'pattern = "(?P<key>a)"\ndowngrade = true\nmessage = "m"\n'
    (tmp_path / "content.toml").write_text((RULES_DIR / "content.toml").read_text() + bad)
    with pytest.raises(check.RuleError, match="x-bad"):
        check.load_rules(tmp_path)


DEPS_BUMP = """diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1 +1 @@
-flask==3.0.2
+flask==3.0.3
"""
CODE_EDIT = """diff --git a/app/views.py b/app/views.py
--- a/app/views.py
+++ b/app/views.py
@@ -1 +1 @@
-x = 1
+x = 2
"""


def _deps(check, rules, text):
    return [s for s in check.scan(check.parse_diff(text), rules) if s["category"] == "dependencies"]


def test_dependency_only_change_is_a_firm_signal(check, rules):
    sigs = _deps(check, rules, DEPS_BUMP)
    assert sigs and not any(s.get("hint") for s in sigs)


def test_manifest_next_to_code_is_a_hint_with_the_same_floor(check, rules):
    alone = _deps(check, rules, DEPS_BUMP)
    mixed = _deps(check, rules, DEPS_BUMP + CODE_EDIT)
    assert mixed and all(s.get("hint") is True for s in mixed)
    assert [s["min_risk"] for s in mixed] == [s["min_risk"] for s in alone]


def test_manifest_and_lockfile_together_stay_firm(check, rules):
    lock = DEPS_BUMP.replace("requirements.txt", "poetry.lock")
    sigs = _deps(check, rules, DEPS_BUMP + lock)
    assert len(sigs) == 2 and not any(s.get("hint") for s in sigs)
