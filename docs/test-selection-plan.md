# Plan: precise test selection per change

Status: proposed, 14 Nov 2026. Owners: Abdelrahman (catalogue + CI jobs), Ahmed Ibrahim (benchmark
labels + self-test cases), Ahmed Tamer (change facts + trigger logic in the engine).

## Goal

Make the pipeline's test phase smaller and smarter: on every push or merge request, run the mandatory
baseline plus **only the security tests the change actually needs**: for example a Trivy image scan
when the Dockerfile changes, language-specific SAST rules for the code that changed, a dependency scan
only when dependencies change, DAST only when routes or pages change.

**The hard rule stays:** the baseline always runs, and the AI can only add tests or raise risk.

## Where we are

`change-intel/policy/tests.toml` has 19 tests (3 baseline + 16 added), and `ci/` already turns an
assessment into a GitHub Actions matrix and runs each test. **Today tests are selected only by
security category and risk level**, which is coarse: e.g. any `dependencies` change triggers the same
SCA tests, whether a package was added, upgraded or only the README of the manifest folder changed.

## 1. Change facts (deterministic, no AI)

A fast step before test selection lists exactly what the change touched:

| Fact | Examples | Source |
|---|---|---|
| Languages / frameworks | python+flask, java+spring, js+express | file extensions, imports, manifests |
| Dependencies | **added**, upgraded, downgraded, removed packages (name, old → new version) | diff of `package.json`, lock files, `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `pom.xml`, `build.gradle`, `go.mod`/`go.sum` |
| Containers | Dockerfile changed, base image changed, compose changed | paths + `FROM` lines |
| Infrastructure | Terraform, Kubernetes manifests, Helm charts | paths + file content |
| CI | GitHub Actions / GitLab CI files changed | paths |
| App surface | routes/endpoints, templates, security headers, OpenAPI file, auth/permission code | rules + signals we already have |

Output: a `facts` block in `assessment.json`, e.g.
`{"languages": ["python"], "deps": {"added": ["pyjwt"], "upgraded": ["flask"]}, "dockerfile": true, ...}`.

## 2. Test library with triggers

Each test in `tests.toml` gets:
- `triggers`: the facts that start it (e.g. `deps.added`, `dockerfile`, `language = "python"`);
- `scope`: `changed` (changed files / new findings only) or `repo` (whole repository);
- existing fields stay: `categories`, `min_risk`, `expected_runtime`, `needs`, `applies_to`.

| Family | Tools | Runs when |
|---|---|---|
| Container image | hadolint, Trivy config, **Trivy image scan** (build the image, scan it) | Dockerfile, base image or app dependencies changed |
| SAST per language | Semgrep packs per language/framework; Bandit (Python), gosec (Go), njsscan / eslint-plugin-security (JS/TS), SpotBugs + FindSecBugs (Java) | code in that language changed; changed files, new findings only |
| SAST specific rules | our Semgrep rules and targeted packs (SQLi, JWT, crypto, deserialization, SSRF, …) | rules or the model flagged that risk type |
| SAST deep | CodeQL | high or critical risk only (slow) |
| Dependencies | osv-scanner, Trivy, license check; **new-package check** (typosquatting, install scripts, package age, maintainers, deps.dev / OpenSSF Scorecard) | only when dependencies changed; new-package check only for added packages |
| DAST | ZAP baseline (passive), ZAP API scan from the OpenAPI file, ZAP full scan, two-user authz harness | routes/templates/headers changed and the app can start; full scan only at high risk |
| IaC | Checkov, Trivy config, kube-linter / kubescape | Terraform / Kubernetes / Helm changed |
| CI pipeline | actionlint, zizmor | workflow files changed |
| Secrets | Gitleaks on the change (baseline); full history at high risk | always / high risk |

All tools free and open source, versions pinned in `ci/tools.lock.toml`.

## 3. Selection logic

1. **Baseline always runs**, kept small and fast: secrets on the change, quick SAST on changed files,
   SCA check.
2. **Triggers add tests from the facts** (deterministic, explainable: "added because PyJWT was added").
3. **The model may add more** catalogue tests, each with a reason; unknown ids are dropped (as today).
4. **Whole-repo scans move to a nightly job**; on a push, scans are scoped to the change. This is where
   pipeline time is saved.
5. **Fail closed:** if facts or the engine fail, run every test (CI already has this fallback).

## 4. Proving it works

- **Self-test per test:** a small planted case each test must catch (like `demo/patches/03`), run in CI,
  so we know every tool is wired correctly.
- **Benchmark labels:** add `not_needed_tests` per case to measure over-selection, next to the existing
  `required_tests` (test recall).
- **Minutes saved:** expected runtime of selected tests vs running every test, per change and in total.
  Main number for the presentation.

## 5. Phases

| Phase | Work | Done when |
|---|---|---|
| 1 | Change facts + dependency triggers (SCA and new-package check only when dependencies change) | facts in `assessment.json`; dependency cases select the right tests; tests + benchmark updated |
| 2 | Per-language SAST packs and native tools, changed files only | Python, JS/TS, Java covered first; self-test per tool |
| 3 | Containers and IaC: image build + Trivy image scan, Kubernetes checks | demo Dockerfile change triggers the image scan |
| 4 | DAST variants: ZAP API scan from OpenAPI, baseline vs full by risk | demo routes change triggers the right scan |
| 5 | Minutes-saved metric, `not_needed_tests` labels, nightly full scan workflow | metric in the benchmark report |

First languages: Python, JavaScript/TypeScript, Java (best covered by the benchmark). Confirm with the
team.
