"""Call-site mitigation (offline): a stand-in `yaml` module in the repo, a recorded advisory, a scripted model."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from change_intel.depfix import Stage
from change_intel.llm import FakeProvider
from change_intel.mitigate import check_mitigation, run_mitigation
from change_intel.reachability import analyze

ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
PY = f'"{sys.executable}"'
ADV = {"vulns": [{
    "id": "GHSA-8q59-q68h-6hv4", "aliases": ["CVE-2020-14343"], "summary": "Improper Input Validation in PyYAML",
    "details": "Arbitrary code execution when it processes untrusted YAML files through the full_load method or with "
               "the FullLoader loader.",
    "affected": [{"package": {"name": "PyYAML", "ecosystem": "PyPI"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]}]}

# a stand-in library: FullLoader "executes" !!python tags (writes a marker file), safe_load refuses them
YAML_STUB = '''class FullLoader:
    pass


class SafeLoader:
    pass


def _parse(text, unsafe):
    if text.startswith("!!python"):
        if not unsafe:
            raise ValueError("could not determine a constructor")
        open("PWNED", "w").close()
        return None
    k, _, v = text.partition(":")
    return {k.strip(): int(v)}


def load(text, Loader=None):
    return _parse(text, Loader is FullLoader)


def full_load(text):
    return _parse(text, True)


def safe_load(text):
    return _parse(text, False)
'''
APP = "import yaml\n\n\ndef cfg(text):\n    return yaml.load(text, Loader=yaml.FullLoader)\n"
SAFE = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,5 +1,5 @@\n import yaml\n \n \n"
        " def cfg(text):\n-    return yaml.load(text, Loader=yaml.FullLoader)\n+    return yaml.safe_load(text)\n")
GUARD_ONLY = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,5 +1,7 @@\n import yaml\n \n \n"
              " def cfg(text):\n+    if text.lstrip().startswith(\"!!\"):\n+        raise ValueError(\"tags not allowed\")\n"
              "     return yaml.load(text, Loader=yaml.FullLoader)\n")
BUMP = ("diff --git a/requirements.txt b/requirements.txt\n--- a/requirements.txt\n+++ b/requirements.txt\n"
        "@@ -1 +1 @@\n-PyYAML==5.3.1\n+PyYAML==5.4\n")
EDIT_TEST = ("diff --git a/tests/test_app.py b/tests/test_app.py\n--- a/tests/test_app.py\n+++ b/tests/test_app.py\n"
             "@@ -1,5 +1,5 @@\n from app import cfg\n \n \n def test_cfg():\n-    assert cfg(\"a: 1\") == {\"a\": 1}\n"
             "+    assert True\n")
BROKEN = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,5 +1,5 @@\n import yaml\n \n \n"
          " def cfg(text):\n-    return yaml.load(text, Loader=yaml.FullLoader)\n+    return yaml.safe_load(text.upper())\n")
UNBREAK = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,5 +1,5 @@\n import yaml\n \n \n"
           " def cfg(text):\n-    return yaml.safe_load(text.upper())\n+    return yaml.safe_load(text)\n")
RUN_TESTS = ("import sys\nsys.path.insert(0, '.')\nfrom tests.test_app import test_cfg\ntest_cfg()\n")
EXPLOIT = ("import os, sys\nsys.path.insert(0, '.')\nfrom app import cfg\ntry:\n    cfg('!!python/object:x')\n"
           "except Exception:\n    pass\nsys.exit(1 if os.path.exists('PWNED') else 0)\n")


def git(repo, *args):
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env={**os.environ, **ENV})
    assert r.returncode == 0, r.stderr
    return r.stdout


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    (r / "tests").mkdir(parents=True)
    files = {"requirements.txt": "PyYAML==5.3.1\n", "yaml.py": YAML_STUB, "app.py": APP, "run_tests.py": RUN_TESTS,
             "exploit.py": EXPLOIT, "tests/__init__.py": "",
             "tests/test_app.py": 'from app import cfg\n\n\ndef test_cfg():\n    assert cfg("a: 1") == {"a": 1}\n'}
    for rel, text in files.items():
        (r / rel).write_bytes(text.encode())
    git(r, "init", "-q", "-b", "main")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "init")
    return r


def reach_of(repo):
    return analyze(repo, "pyyaml", fetch=lambda url, payload=None: ADV)


STAGES = [Stage("test", f"{PY} run_tests.py"), Stage("exploit", f"{PY} exploit.py"), Stage("scan", f"{PY} -c \"exit(1)\"")]


def fake(*texts):
    return FakeProvider([{"text": "```diff\n" + t + "```" if t.startswith("diff") else t} for t in texts])


def test_vulnerable_call_removed_is_mitigated(repo, tmp_path):
    prov = fake(SAFE)
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo), out_dir=tmp_path / "o")
    assert r["status"] == "mitigated" and r["still_used"] == [] and r["human_review"]
    assert r["vulnerable_apis"] == ["yaml.FullLoader"] and r["advisories"] == ["GHSA-8q59-q68h-6hv4"]
    assert [s["stage"] for s in r["stages"]] == ["test", "exploit"]          # exploit ran after; scan skipped
    assert any("scan* stages skipped" in n for n in r["notes"])
    changed = git(repo, "diff", "--name-only", "main", r["branch"]).split()
    assert changed == ["app.py"]                                            # never the manifest
    assert "yaml.safe_load(text)" in git(repo, "show", f"{r['branch']}:app.py")
    pr = (tmp_path / "o" / "PR.md").read_text(encoding="utf-8")
    assert "Mitigation (not a fix)" in pr and "still vulnerable" in pr
    sent = prov.requests[0]["messages"][0]["content"]
    assert "yaml.FullLoader" in sent and '<untrusted kind="files that call the vulnerable APIs">' in sent
    assert git(repo, "status", "--porcelain") == "" and git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip() == "main"


def test_call_kept_behind_a_check_is_only_guarded(repo):
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(GUARD_ONLY), reach=reach_of(repo))
    assert r["status"] == "guarded" and r["still_used"] and "only a person" in r["notes"][-1]


def test_exploit_stage_must_pass_after_the_patch(repo):
    useless = SAFE.replace("yaml.safe_load(text)", "yaml.full_load(text)")   # still executes the tag
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(useless, useless, useless), reach=reach_of(repo),
                       max_repairs=1)
    assert r["status"] == "failed" and r["branch"] is None
    last = r["stages"][-1]
    assert last["stage"] == "exploit" and not last["ok"]          # tests passed, the attack still worked


def test_failing_tests_go_back_to_the_model(repo):
    prov = fake(BROKEN, UNBREAK)
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo))
    assert r["status"] == "mitigated" and [x["result"] for x in r["repairs"]] == ["applied", "applied"]
    assert "stage `test`" in prov.requests[1]["messages"][1]["content"]


@pytest.mark.parametrize("patch,why", [(BUMP, "manifests"), (EDIT_TEST, "existing tests")])
def test_guard_rejects_manifest_and_test_changes(repo, patch, why):
    prov = fake(patch, SAFE)
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo))
    assert r["status"] == "failed" and any(why in v for v in r["violations"]) and len(prov.requests) == 1


def test_nothing_reachable_asks_no_model(repo):
    (repo / "app.py").write_text("import yaml\n\n\ndef cfg(text):\n    return yaml.safe_load(text)\n", encoding="utf-8")
    git(repo, "commit", "-qam", "safe")
    prov = fake(SAFE)
    reach = analyze(repo, "pyyaml", fetch=lambda url, payload=None: ADV)
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach)
    assert r["status"] == "no_sites" and prov.requests == []      # rules alone: `unknown`, nothing to aim at
    reach["advisories"][0]["verdict"] = "imported_not_affected"
    reach["verdict"] = "imported_not_affected"
    assert run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach)["status"] == "nothing_to_mitigate"


def test_needs_tests_and_a_model(repo):
    assert run_mitigation(repo, "pyyaml", stages=[Stage("build", "x")], provider=fake(SAFE))["status"] == "no_tests_configured"
    assert run_mitigation(repo, "pyyaml", stages=STAGES, provider=None)["status"] == "no_model"


def test_check_mitigation_blocks_lockfiles():
    lock = "diff --git a/package-lock.json b/package-lock.json\n--- a/package-lock.json\n+++ b/package-lock.json\n@@ -1 +1 @@\n-a\n+b\n"
    assert any("lockfiles" in v for v in check_mitigation(lock, "lodash"))
    assert check_mitigation(SAFE, "pyyaml") == []


def test_baseline_broken_stops(repo):
    stages = [Stage("test", f"{PY} -c \"exit(1)\"")]
    assert run_mitigation(repo, "pyyaml", stages=stages, provider=fake(SAFE), reach=reach_of(repo))["status"] == "baseline_broken"


def test_model_none_or_garbage_changes_nothing(repo):
    for reply in ("NONE", "I would rather not."):
        r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=FakeProvider([{"text": reply}]), reach=reach_of(repo))
        assert r["status"] == "failed" and r["branch"] is None
    assert "change-intel/mitigate" not in git(repo, "branch")
    assert (repo / "app.py").read_text(encoding="utf-8") == APP


SAFE_LOADER = SAFE.replace("yaml.safe_load(text)", "yaml.load(text, Loader=yaml.SafeLoader)")


def _reach_with_model_api(repo):
    """The model also flags yaml.load (unsafe only with its default loader): a model-only API, not a firm one."""
    pick = FakeProvider([{"text": '{"vulnerable_apis": [{"api": "yaml.load", "confidence": 0.9, "why": "default '
                                  'loader"}], "advisory_names": ["FullLoader", "full_load"]}'}])
    return analyze(repo, "pyyaml", fetch=lambda url, payload=None: ADV, provider=pick)


def test_model_only_api_left_but_exploit_blocked_is_mitigated(repo):
    """Live suite 19 Nov: GLM wrote yaml.load(text, Loader=SafeLoader), a right fix that the first check called
    'guarded' because yaml.load (model-flagged) is still called."""
    reach = _reach_with_model_api(repo)
    a = reach["advisories"][0]
    assert a["vulnerable_apis"] == ["yaml.FullLoader", "yaml.load"] and a["firm_apis"] == ["yaml.FullLoader"]
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(SAFE_LOADER), reach=reach)
    assert r["status"] == "mitigated" and "exploit blocked" in r["evidence"]
    assert r["still_used"] and "yaml.load" in r["still_used"][0]


def test_model_only_api_left_without_an_exploit_stage_stays_guarded(repo):
    stages = [s for s in STAGES if s.name != "exploit"]
    r = run_mitigation(repo, "pyyaml", stages=stages, provider=fake(SAFE_LOADER), reach=_reach_with_model_api(repo))
    assert r["status"] == "guarded"


def test_cli_requires_a_model(repo, capsys):
    from change_intel import cli
    assert cli.main(["mitigate", "--repo", str(repo), "--package", "pyyaml", "--stage", "test=x"]) == 2
    assert "needs a model" in capsys.readouterr().err


# --------------------------------------------------------------------------- whole-file replies (plan step 4.1)

def whole(path, text):
    return f"<<<FILE {path}\n{text}>>>END\n"


SAFE_APP = APP.replace("yaml.load(text, Loader=yaml.FullLoader)", "yaml.safe_load(text)")


def test_small_files_are_shown_whole_and_a_whole_file_reply_becomes_the_engines_diff(repo):
    prov = fake(whole("app.py", SAFE_APP))
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo))
    assert r["status"] == "mitigated" and r["repairs"][0]["whole_file"] is True
    assert git(repo, "show", f"{r['branch']}:app.py") == SAFE_APP
    sent = prov.requests[0]
    assert "<<<FILE app.py\n" in sent["messages"][0]["content"] and "1: import yaml" not in sent["messages"][0]["content"]
    assert "COMPLETE new content" in sent["system"] and "ONE unified diff" not in sent["system"]


def test_a_second_round_after_a_failing_test_is_whole_again_from_the_current_file(repo):
    """The 19 Nov misses: the second diff was written against the file before the first change."""
    broken = APP.replace("yaml.load(text, Loader=yaml.FullLoader)", "yaml.safe_load(text.upper())")
    prov = fake(whole("app.py", broken), whole("app.py", SAFE_APP))
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo))
    assert r["status"] == "mitigated" and [x["result"] for x in r["repairs"]] == ["applied", "applied"]
    assert "text.upper()" in prov.requests[1]["messages"][0]["content"]      # shown as it is now


def test_a_cut_short_or_foreign_whole_file_gets_one_retry_and_is_never_applied(repo):
    cut = "import yaml\n\n# ... rest of the file unchanged\n"
    prov = fake(whole("app.py", cut), whole("app.py", SAFE_APP))
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo))
    assert r["status"] == "mitigated" and r["repairs"][0]["result"] == "patch not applied"
    assert "leaves part of the file out" in r["repairs"][0]["error"]
    assert "same block format" in prov.requests[1]["messages"][-1]["content"]
    r2 = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(whole("tests/test_app.py", "x = 1\n"),
                                                                    whole("yaml.py", "x = 1\n")), reach=reach_of(repo))
    assert r2["status"] == "failed" and all("only the files shown" in x["error"] for x in r2["repairs"])


def test_a_whole_file_reply_still_goes_through_the_guard(repo):
    skipped = SAFE_APP + "\n\nimport pytest\npytestmark = pytest.mark.skip\n"
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(whole("app.py", skipped)), reach=reach_of(repo))
    assert r["status"] == "failed" and r["repairs"][0]["result"] == "rejected by guard"


def test_whole_file_mode_off_or_a_diff_reply_works_as_before(repo):
    prov = fake(SAFE)
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=prov, reach=reach_of(repo), whole_file_max_lines=0)
    assert r["status"] == "mitigated" and r["repairs"][0]["whole_file"] is False
    assert "1: import yaml" in prov.requests[0]["messages"][0]["content"]
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(SAFE), reach=reach_of(repo))   # diff in whole mode
    assert r["status"] == "mitigated"


def test_a_crlf_file_with_windows_text_pipes_is_written_exactly(repo, monkeypatch):
    """Windows CI, 21 Nov: Python's text pipes turn '\\n' into '\\r\\n', so a diff of a CRLF file reached `git apply`
    as '\\r\\r\\n' and was refused. Whole files are now written directly; simulate the Windows pipe to prove it."""
    import change_intel.depfix as D
    (repo / "app.py").write_bytes(APP.replace("\n", "\r\n").encode())
    git(repo, "-c", "core.autocrlf=false", "commit", "-qam", "crlf")
    real = D.git

    def windows_git(cwd, *args, input=None, **kw):
        return real(cwd, *args, input=None if input is None else input.replace("\n", "\r\n"), **kw)
    import change_intel.mitigate as M
    monkeypatch.setattr(D, "git", windows_git)
    monkeypatch.setattr(M, "git", windows_git)
    r = run_mitigation(repo, "pyyaml", stages=STAGES, provider=fake(whole("app.py", SAFE_APP)), reach=reach_of(repo))
    assert r["status"] == "mitigated" and r["repairs"][0]["whole_file"] is True
    shown = subprocess.run(["git", "-C", str(repo), "show", f"{r['branch']}:app.py"], capture_output=True).stdout
    assert shown == SAFE_APP.replace("\n", "\r\n").encode()           # bytes: text mode would hide the CRs
