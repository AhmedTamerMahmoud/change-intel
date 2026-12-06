"""change-intel init (ci/client_init.py): drafts the client catalogue and wires decide / gate into a workflow."""

from __future__ import annotations

import tomllib

import pytest
import yaml

import client_catalogue
import client_init

WORKFLOW = """\
name: security
on:
  pull_request:
  push:
    branches: [main]

permissions: {}

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: ruff check .

  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Gitleaks
        run: gitleaks dir --report-format sarif --report-path gitleaks.sarif .
    services:
      redis:
        image: redis

  bandit:
    needs: lint
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          pip install bandit
          bandit -r . -f sarif -o reports/bandit.sarif

  codeql:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        language: [python, javascript]
    steps:
      - uses: github/codeql-action/init@v3
      - uses: github/codeql-action/analyze@v3

  osv:
    if: github.actor != 'dependabot[bot]'
    needs:
      - lint
    runs-on: ubuntu-latest
    steps:
      - run: osv-scanner scan --format sarif --output osv.sarif .

  zap:
    runs-on: ubuntu-latest
    steps:
      - uses: zaproxy/action-baseline@v0.14.0
        with:
          target: http://localhost:5000
"""


@pytest.fixture
def repo(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "security.yml").write_text(WORKFLOW, encoding="utf-8")
    (wf / "release.yml").write_text("on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
                                    "      - run: make\n", encoding="utf-8")
    return tmp_path


def _plan(repo):
    profiles, errors = client_init.tool_profiles.load()
    assert not errors
    wf = client_init.read_workflow(repo / ".github" / "workflows" / "security.yml")
    return client_init.make_plan(wf, profiles), profiles


def test_detects_the_security_jobs(repo):
    plan, _ = _plan(repo)
    got = {e["job"]: (e["profile"], e["format"], e["results"]) for e in plan.entries}
    assert got == {
        "gitleaks": ("gitleaks", "sarif", "gitleaks.sarif"),
        "bandit": ("bandit", "sarif", "bandit.sarif"),
        "codeql": ("codeql", "exit", ""),              # matrix: one artifact name per job, so the job result only
        "osv": ("osv-scanner", "sarif", "osv.sarif"),
        "zap": ("zap-baseline", "exit", ""),
    }
    assert plan.baseline == ["gitleaks"]               # the knowledge base suggests secrets scanning for every change
    assert any("own `if:`" in m and "osv" in m for m in plan.manual)


def test_drafted_catalogue_validates(repo):
    plan, profiles = _plan(repo)
    cat = client_catalogue.parse(tomllib.loads(client_init.render_catalogue(plan)), "draft", profiles)
    assert cat.errors == []
    assert cat.findings == "new" and cat.baseline == ["gitleaks"]
    assert cat.jobs["bandit"].results == "bandit.sarif" and cat.jobs["bandit"].profile == "bandit"
    assert cat.jobs["codeql"].format == "exit"


def test_patched_workflow_is_valid_and_wired(repo):
    plan, _ = _plan(repo)
    doc = yaml.safe_load(client_init.patch_workflow(plan))
    jobs = doc["jobs"]
    assert set(jobs) >= {"lint", "gitleaks", "bandit", "codeql", "osv", "zap", "decide", "human-review", "gate"}
    assert "needs" not in jobs["lint"]                                      # not a security job: untouched
    assert jobs["gitleaks"]["needs"] == "decide" and jobs["gitleaks"]["if"] == "${{ !cancelled() }}"
    assert jobs["gitleaks"]["services"] == {"redis": {"image": "redis"}}  # keys after steps survive
    assert jobs["bandit"]["needs"] == ["decide", "lint"]
    assert "contains(needs.decide.outputs.run, '\"bandit\"')" in jobs["bandit"]["if"]
    assert "needs.decide.result != 'success'" in jobs["bandit"]["if"]       # fail safe: runs when decide failed
    assert jobs["osv"]["needs"] == ["decide", "lint"]
    assert jobs["osv"]["if"] == "github.actor != 'dependabot[bot]'"        # theirs, left for the client to merge

    def upload(job):
        return [s for s in jobs[job]["steps"] if "upload-artifact" in str(s.get("uses", ""))]
    assert upload("bandit")[0]["with"] == {"name": "change-intel-result-bandit", "path": "reports/bandit.sarif",
                                           "if-no-files-found": "ignore"}
    assert upload("gitleaks")[0]["with"]["name"] == "change-intel-result-gitleaks"
    assert upload("codeql") == [] and upload("zap") == []
    # the fingerprint the gate checks: a step before the upload, and the job output that carries it
    for job, path in (("bandit", "reports/bandit.sarif"), ("gitleaks", "gitleaks.sarif"), ("osv", "osv.sarif")):
        steps = jobs[job]["steps"]
        fp = [s for s in steps if s.get("id") == "change-intel-fingerprint"]
        assert fp and f'sha256sum "{path}"' in fp[0]["run"], job
        assert steps.index(fp[0]) == steps.index(upload(job)[0]) - 1, job
        assert jobs[job]["outputs"] == {"result-sha256": "${{ steps.change-intel-fingerprint.outputs.sha256 }}"}
    assert "outputs" not in jobs["codeql"] and "outputs" not in jobs["zap"]
    assert jobs["decide"]["outputs"]["handover"] == "${{ steps.fingerprint.outputs.files }}"
    assert "--require-fingerprints" in jobs["gate"]["steps"][-1]["run"]
    assert jobs["gate"]["needs"] == ["decide", "change-intel-merge", "change-intel-deps", "gitleaks", "bandit",
                                     "codeql", "osv", "zap", "human-review"]
    # the PR comment (ci/client_comment.py): early after decide and the checks, final after the gate
    assert jobs["change-intel-comment"]["needs"] == ["decide", "change-intel-merge", "change-intel-deps"]
    assert jobs["change-intel-comment-final"]["needs"] == jobs["gate"]["needs"] + ["gate", "change-intel-comment"]
    for job in ("change-intel-comment", "change-intel-comment-final"):
        assert jobs[job]["permissions"] == {"contents": "read", "pull-requests": "write"}
        assert jobs[job]["env"]["CHANGE_INTEL_IMAGE"].startswith("ghcr.io/")
        assert "head.repo.full_name == github.repository" in jobs[job]["if"]
    # change-intel's own checks: their jobs with the pinned image, their review to human-review, reports to the gate
    for job in ("change-intel-merge", "change-intel-deps"):
        assert jobs[job]["env"] == jobs["decide"]["env"], job
        assert job in jobs["human-review"]["needs"] and f"needs.{job}.outputs.review" in jobs["human-review"]["if"]
        assert f'--check "{job}=' in jobs["gate"]["steps"][-1]["run"], job
    assert jobs["decide"]["env"]["CHANGE_INTEL_IMAGE"].startswith("ghcr.io/") and "@sha256:" in \
        jobs["decide"]["env"]["CHANGE_INTEL_IMAGE"]
    assert jobs["gate"]["env"] == jobs["decide"]["env"]
    assert jobs["human-review"]["environment"] == "security-review"
    # D3: the dependency job takes mirrors / an offline pack from the client's variables or secrets
    deps_env = next(s for s in jobs["change-intel-deps"]["steps"] if s.get("id") == "deps")["env"]
    assert deps_env["CHANGE_INTEL_OSV_URL"] == "${{ secrets.CHANGE_INTEL_OSV_URL || vars.CHANGE_INTEL_OSV_URL }}"
    assert deps_env["CHANGE_INTEL_ADVISORY_PACK"] == "${{ vars.CHANGE_INTEL_ADVISORY_PACK }}"


def test_four_space_indent_and_crlf(repo):
    p = repo / ".github" / "workflows" / "security.yml"
    four = ("on: pull_request\njobs:\n    lint:\n        runs-on: ubuntu-latest\n        steps:\n"
            "            - run: ruff check .\n    gitleaks:\n        runs-on: ubuntu-latest\n        steps:\n"
            "            -   name: Gitleaks\n                run: gitleaks dir --report-format sarif -r g.sarif .\n"
            "    bandit:\n        needs: lint\n        runs-on: ubuntu-latest\n        steps:\n"
            "            - run: bandit -r . -f sarif -o bandit.sarif\n")
    assert yaml.safe_load(four)
    p.write_bytes(four.replace("\n", "\r\n").encode("utf-8"))
    plan, _ = _plan(repo)
    text = client_init.patch_workflow(plan)
    assert "\r\n" in text and "\n" not in text.replace("\r\n", "")
    jobs = yaml.safe_load(text)["jobs"]
    assert jobs["bandit"]["needs"] == ["decide", "lint"] and "decide" in jobs and "gate" in jobs
    assert jobs["decide"]["runs-on"] == "ubuntu-latest"


def test_cli_dry_run_writes_nothing(repo, capsys):
    before = (repo / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert client_init.main(["--repo", str(repo)]) == 0
    out = capsys.readouterr().out
    assert "Would write" in out and "[jobs.bandit]" in out
    assert "`CHANGE_INTEL_ADVISORY_PACK`" in out                  # how to run without internet
    assert (repo / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8") == before
    assert not (repo / ".change-intel").exists()


def test_cli_write_then_refuses_a_second_run(repo, capsys):
    assert client_init.main(["--repo", str(repo), "--write"]) == 0
    cat = client_catalogue.load(repo / ".change-intel" / "catalogue.toml")
    assert cat.errors == [] and set(cat.jobs) == {"gitleaks", "bandit", "codeql", "osv", "zap"}
    assert client_init.main(["--repo", str(repo), "--write"]) == 2
    assert "already" in capsys.readouterr().out


def test_no_security_job(tmp_path, capsys):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text("on: pull_request\njobs:\n  test:\n    runs-on: x\n    steps:\n      - run: pytest\n",
                               encoding="utf-8")
    assert client_init.main(["--repo", str(tmp_path)]) == 1
    assert "no job" in capsys.readouterr().out


@pytest.mark.parametrize("text, profile", [
    ("      - uses: aquasecurity/trivy-action@v0\n        with:\n          scan-type: fs\n", "trivy-fs"),
    ("      - uses: aquasecurity/trivy-action@v0\n        with:\n          scan-type: 'config'\n", "trivy-config"),
    ("      - uses: aquasecurity/trivy-action@v0\n        with:\n          image-ref: app:1\n", "trivy-image"),
    ("      - run: semgrep scan --sarif -o semgrep.sarif\n", "semgrep"),
    ("      - uses: snyk/actions/docker@v1\n", "snyk-container"),
    ("      - uses: snyk/actions/python@v1\n", "snyk-open-source"),
    ("      - uses: actions/dependency-review-action@v4\n", "github-dependency-review"),
    ("      # gitleaks is planned here\n      - run: make\n", ""),              # a comment is not a tool
    ("      - name: Run bandit later\n        run: pytest\n", ""),             # a step name is not a tool
    ("      - run: |\n          pip install x\n          bandit -r . -f sarif -o b.sarif\n", "bandit"),
])
def test_tool_detection(tmp_path, text, profile):
    p = tmp_path / "w.yml"
    p.write_text("on: pull_request\njobs:\n  scan:\n    runs-on: x\n    steps:\n" + text, encoding="utf-8")
    wf = client_init.read_workflow(p)
    client_init.detect(wf, wf.jobs[0])
    assert wf.jobs[0].profile == profile


def test_a_condition_naming_a_tool_is_not_the_tool(tmp_path):
    # osv-scanner's own repository: `if: github.repository == 'google/osv-scanner'` on jobs that run tests
    p = tmp_path / "w.yml"
    p.write_text("on: pull_request\njobs:\n  tests:\n    if: github.repository == 'google/osv-scanner'\n"
                 "    name: osv-scanner tests\n    runs-on: x\n    steps:\n      - run: go test ./...\n",
                 encoding="utf-8")
    wf = client_init.read_workflow(p)
    client_init.detect(wf, wf.jobs[0])
    assert wf.jobs[0].profile == ""


@pytest.mark.parametrize("text, profile", [
    ("      - run: semgrep ci\n", "semgrep"),
])
def test_semgrep_ci_detection(tmp_path, text, profile):
    p = tmp_path / "w.yml"
    p.write_text("on: pull_request\njobs:\n  scan:\n    runs-on: x\n    steps:\n" + text, encoding="utf-8")
    wf = client_init.read_workflow(p)
    client_init.detect(wf, wf.jobs[0])
    assert wf.jobs[0].profile == profile


def test_existing_job_outputs_are_kept(tmp_path):
    p = tmp_path / "w.yml"
    p.write_text("on: pull_request\njobs:\n  secrets:\n    runs-on: x\n    outputs:\n        leaks: ${{ steps.g.outputs.n }}\n"
                 "    steps:\n      - id: g\n        run: gitleaks dir --report-format sarif --report-path g.sarif .\n"
                 "  inline:\n    runs-on: x\n    outputs: {count: '1'}\n    steps:\n"
                 "      - run: bandit -r . -f sarif -o b.sarif\n", encoding="utf-8")
    profiles, _ = client_init.tool_profiles.load()
    plan = client_init.make_plan(client_init.read_workflow(p), profiles)
    jobs = yaml.safe_load(client_init.patch_workflow(plan))["jobs"]
    assert jobs["secrets"]["outputs"] == {"result-sha256": "${{ steps.change-intel-fingerprint.outputs.sha256 }}",
                                          "leaks": "${{ steps.g.outputs.n }}"}
    assert jobs["inline"]["outputs"] == {"count": "1"}                       # inline: left to the client
    assert any("inline" in m and "result-sha256" in m for m in plan.manual)


def test_job_ids_that_are_not_catalogue_ids(tmp_path):
    p = tmp_path / "w.yml"
    p.write_text("on: pull_request\njobs:\n  Bandit_Scan:\n    runs-on: x\n    steps:\n"
                 "      - run: bandit -r . -f sarif -o b.sarif\n"
                 "  secrets:\n    runs-on: x\n    steps:\n      - run: gitleaks dir .\n", encoding="utf-8")
    profiles, _ = client_init.tool_profiles.load()
    plan =client_init.make_plan(client_init.read_workflow(p), profiles)
    cat = client_catalogue.parse(tomllib.loads(client_init.render_catalogue(plan)), "draft", profiles)
    assert cat.errors == [] and cat.jobs["bandit_scan"].job == "Bandit_Scan"
    jobs = yaml.safe_load(client_init.patch_workflow(plan))["jobs"]
    assert "'\"bandit_scan\"'" in jobs["Bandit_Scan"]["if"] and "Bandit_Scan" in jobs["gate"]["needs"]
