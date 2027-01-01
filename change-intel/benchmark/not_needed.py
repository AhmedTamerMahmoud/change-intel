"""Propose `not_needed_tests` labels (plan step 5.2): catalogue tests a change clearly gives nothing to check.

    uv run python benchmark/not_needed.py --split dev            # show the proposals and why
    uv run python benchmark/not_needed.py --split dev --write    # write them into each case.toml

A test is "not needed" only when it is clearly useless for the change; anything debatable is left out (neither
required nor not needed), so the label measures waste, never a judgement call. Two kinds of rules, both from facts a
person can check in a minute:

  file rules     tests that scan a kind of file: not needed when the patch has no such file
                 (language SAST packs, IaC, containers, CI workflows, dependency scans, ZAP on an app that the change
                 does not touch: docs / tests / CI workflow / IaC files only)
  area rules     tests tied to security areas: not needed when the case's labelled categories include none of the
                 test's areas (e.g. the two-user test for a change labelled only `input_handling`); the full ZAP
                 active scan also when the labelled risk is below high

Never: a baseline test (it always runs), a test in the case's `required_tests`, or a test of the right kind of file
or area. The rules are the labelling guide (benchmark/README.md); a person reviews every proposal before it is kept.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parent))
from benchlib import load_cases, load_catalogue  # noqa: E402

LANG_TESTS = {"sast_lang_python": {"python"}, "sast_bandit": {"python"},
              "sast_lang_javascript": {"javascript", "typescript"}, "sast_lang_java": {"java", "kotlin"},
              "sast_lang_go": {"go"}, "sast_lang_php": {"php"}}
EXT = {".py": "python", ".pyi": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
       ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
       ".vue": "javascript", ".svelte": "javascript", ".java": "java", ".kt": "kotlin", ".kts": "kotlin",
       ".go": "go", ".php": "php"}
# tests tied to areas: not needed when the labelled categories include none of these
AREA_TESTS = {"authz_two_user_tests": {"authorization", "authentication"},
              "authn_session_tests": {"authentication"},
              "sast_semgrep_deep": {"input_handling", "data_access", "crypto_secrets", "authentication",
                                    "security_config"},
              "secrets_gitleaks_history": {"crypto_secrets"},
              "sast_semgrep_crypto": {"crypto_secrets"},
              "sast_semgrep_framework": {"security_config"},
              "sast_semgrep_logging": {"logging_errors"}}
MANIFEST = re.compile(r"(^|/)(requirements[^/]*\.(txt|in)|constraints[^/]*\.txt|pyproject\.toml|setup\.py|setup\.cfg|"
                      r"Pipfile(\.lock)?|poetry\.lock|uv\.lock|package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|"
                      r"pnpm-lock\.yaml|go\.(mod|sum)|pom\.xml|build\.gradle(\.kts)?|gradle\.lockfile|composer\.(json|lock)|"
                      r"Gemfile(\.lock)?|Cargo\.(toml|lock))$")
DOCKER = re.compile(r"(^|/)(Dockerfile[^/]*|[^/]*\.dockerfile|Containerfile)$", re.I)
WORKFLOW = re.compile(r"^\.github/(workflows/[^/]+\.ya?ml|actions/.*action\.ya?ml)$")
TF = re.compile(r"\.(tf|tfvars|bicep|hcl)$")
DOCS = re.compile(r"(\.(md|rst|txt|adoc)$|(^|/)(docs?|CHANGELOG|LICENSE|NEWS)(/|$))", re.I)
TEST = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|testing)/|(^|/)(test_[^/]+|[^/]+_test\.\w+|[^/]+\.(test|spec)\.\w+)$")
OPENAPI = re.compile(r"(^|/)(openapi|swagger)[^/]*\.(ya?ml|json)$", re.I)
TEMPLATE = re.compile(r"\.(html?|jinja2?|j2|ejs|hbs|pug|erb|twig|jsp|cshtml|vue|svelte)$", re.I)


def patch_files(text: str) -> dict[str, str]:
    """{path: added + removed lines} of a unified diff (new path; old path for a deletion)."""
    files: dict[str, list[str]] = {}
    cur = None
    for ln in text.splitlines():
        m = re.match(r"^diff --git a/(.+?) b/(.+)$", ln)
        if m:
            cur = m.group(2)
            files[cur] = []
            continue
        if cur is None:
            continue
        if ln.startswith("+++ ") or ln.startswith("--- "):
            continue
        if ln[:1] in ("+", "-"):
            files[cur].append(ln[1:])
    return {p: "\n".join(v) for p, v in files.items()}


def file_facts(files: dict[str, str]) -> dict:
    langs = {EXT[PurePosixPath(p).suffix.lower()] for p in files if PurePosixPath(p).suffix.lower() in EXT}
    yaml_k8s = any(p.endswith((".yaml", ".yml")) and re.search(r"^\s*apiVersion:", t, re.M)
                   and re.search(r"^\s*kind:", t, re.M) for p, t in files.items())
    helm = any(PurePosixPath(p).name == "Chart.yaml" or "/templates/" in p and p.endswith((".yaml", ".yml", ".tpl"))
               for p in files)
    cfn = any("AWSTemplateFormatVersion" in t for t in files.values())
    iac = any(TF.search(p) for p in files) or yaml_k8s or helm or cfn
    # files that cannot change the app a DAST scan runs: docs, tests, CI workflows, IaC (a dependency or base image
    # change does change the running app, so it is not in this list)
    other = [p for p in files if not (DOCS.search(p) or TEST.search(p) or WORKFLOW.search(p) or TF.search(p)
                                      or (p.endswith((".yaml", ".yml")) and (yaml_k8s or helm or cfn)))]
    return {"langs": langs, "iac": iac, "kube": yaml_k8s or helm, "docker": any(DOCKER.search(p) for p in files),
            "workflow": any(WORKFLOW.search(p) for p in files), "deps": any(MANIFEST.search(p) for p in files),
            "app": bool(other), "web": any(OPENAPI.search(p) or TEMPLATE.search(p) for p in files)}


def propose(case, catalogue) -> dict[str, str]:
    """{test id: why it is not needed} for one case."""
    f = file_facts(patch_files(case.patch_text()))
    cats = set(case.categories)
    why: dict[str, str] = {}
    for t, langs in LANG_TESTS.items():
        if not f["langs"] & langs:
            why[t] = f"no {'/'.join(sorted(langs))} file changed"
    if not f["iac"]:
        why["iac_checkov"] = "no Terraform / Kubernetes / Helm / CloudFormation file changed"
    if not f["kube"]:
        why["iac_kube_linter"] = "no Kubernetes manifest or Helm chart changed"
    if not f["iac"] and not f["docker"]:
        why["iac_trivy_config"] = "no IaC file or Dockerfile changed"
    if not f["docker"]:
        why["container_trivy_hadolint"] = "no Dockerfile changed"
        if not f["deps"]:
            why["container_trivy_image"] = "no Dockerfile and no dependency file changed"
    if not f["workflow"]:
        why["ci_actionlint_zizmor"] = "no GitHub workflow or action changed"
    if not f["deps"]:
        for t in ("sca_osv_scanner", "sca_trivy_all", "sca_new_packages"):
            why[t] = "no dependency manifest or lockfile changed"
    if not f["app"] and not f["web"]:
        for t in ("dast_zap_baseline", "dast_zap_api", "dast_zap_full"):
            why[t] = "only docs / tests / CI workflow / IaC files changed: the running app is the same"
    if "dast_zap_full" not in why and (case.risk_level not in ("high", "critical") or "input_handling" not in cats):
        why["dast_zap_full"] = "the full active scan is for high-risk input handling; labelled " \
                               f"{case.risk_level}, {', '.join(sorted(cats)) or 'no area'}"
    for t, areas in AREA_TESTS.items():
        if not cats & areas:
            why.setdefault(t, f"labelled areas ({', '.join(sorted(cats)) or 'none'}) include none of "
                              f"{', '.join(sorted(areas))}")
    keep = set(catalogue.tests) - set(catalogue.baseline) - set(case.required_tests)
    return {t: w for t, w in sorted(why.items()) if t in keep}


def write(case, tests: list[str]) -> None:
    """Put `not_needed_tests = [...]` right after `required_tests` in [labels] (replacing an old one)."""
    path = case.dir / "case.toml"
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"^not_needed_tests\s*=\s*\[[^\]]*\]\n", "", text, flags=re.M)
    line = "not_needed_tests = [" + ", ".join(f'"{t}"' for t in tests) + "]\n"
    new, n = re.subn(r"^(required_tests\s*=\s*\[[^\]]*\]\n)", lambda m: m.group(1) + line, text, count=1, flags=re.M)
    if n != 1:
        raise SystemExit(f"{path}: no single-line required_tests to put the label after")
    path.write_text(new, encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--split", default="dev", choices=["dev", "holdout", "holdout2", "holdout3", "holdout4", "holdout5", "holdout6", "holdout7",
                                                              "holdout8", "holdout9", "dev_open", "dev_open2", "all"])
    ap.add_argument("--case", action="append", default=[])
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)
    cat = load_catalogue()
    cases = load_cases(split=None if a.split == "all" else a.split, ids=a.case or None)
    for c in cases:
        nn = propose(c, cat)
        if not a.quiet:
            print(f"{c.id} [{c.kind}, {c.risk_level}, {', '.join(c.categories) or '-'}]: {len(nn)} not needed")
            for t, w in nn.items():
                print(f"    {t}: {w}")
        if a.write:
            write(c, list(nn))
    print(f"{len(cases)} cases", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
