# Plan: precise test selection per change

Status: phases 1 (14 Nov 2026), 2 (15 Nov 2026) and 3 (16 Nov 2026, PR pending) done; phases 4-5 proposed. Owners: Abdelrahman (catalogue + CI jobs), Ahmed Ibrahim (benchmark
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
| 1 | Change facts + dependency triggers (SCA and new-package check only when dependencies change) | **Done (14 Nov)**: `src/change_intel/facts.py`, `triggers` in `tests.toml`, `ci/deps/new_packages.py` (`sca_new_packages`) |
| 2 | Per-language SAST packs and native tools, changed files only | **Done (15 Nov)**: Semgrep packs for Python, JS/TS, Java/Kotlin, Go, PHP + Bandit; self-test per test (`ci/selftest/`) |
| 3 | Containers and IaC: image build + Trivy image scan, Kubernetes checks | **Done (16 Nov)**: demo patch `04-dockerfile-change` triggers the image scan; image builds scoped to changed build contexts; `iac_kube_linter`; self-test per container/IaC test |
| 4 | DAST variants: ZAP API scan from OpenAPI, baseline vs full by risk | demo routes change triggers the right scan |
| 5 | Minutes-saved metric, `not_needed_tests` labels, nightly full scan workflow | metric in the benchmark report |

First languages: Python, JavaScript/TypeScript, Java (best covered by the benchmark). Confirm with the
team.

## Phase 1 result (14 Nov)

- **Change facts** (`src/change_intel/facts.py`): languages; dependencies added / upgraded / downgraded /
  removed for requirements, pyproject, package.json, composer.json, go.mod, pom.xml, Gradle, Gemfile,
  Cargo.toml; lock files; Dockerfile and base image; compose; Terraform / Kubernetes / Helm; GitHub
  Actions / GitLab / other CI; OpenAPI. Stored in `assessment.json` as `facts` and shown to the model.
- **Triggers** in `policy/tests.toml`: `sca_osv_scanner` (deps.changed), `sca_trivy_all` (deps.added,
  deps.downgraded), `sca_new_packages` (deps.added/upgraded/downgraded), hadolint + image scan
  (dockerfile; image scan also on deps.changed), IaC scanners (iac), actionlint + zizmor
  (ci.github_actions). Triggered tests are deterministic: the guard asserts them and CI re-applies them.
- **New test `sca_new_packages`** (`ci/deps/new_packages.py`, deps.dev + npm registry, no key): fails on
  packages missing from the registry (typosquat / dependency confusion), known advisories on the chosen
  version, packages first published < 30 days ago; warns on npm install scripts, versions < 7 days old,
  deprecated versions, no source repo, OpenSSF Scorecard < 4.
- **Benchmark (dev, rules only):** unchanged scores (test recall 82.6%, false alarms 0%); triggers fired
  on 43 tests in planted / CVE / decoy cases and never on benign commits. The remaining missed tests are
  code-level (`sast_semgrep_deep`, `dast_zap_baseline`, `authz_two_user_tests` on CVE fixes): phase 2
  (per-language triggers) and the model address those.

## Phase 2 result (15 Nov)

- **Six new trigger-only tests** in `policy/tests.toml` (`categories = []`, `min_risk = "low"`, git history):
  `sast_lang_python` (`lang:python`), `sast_lang_javascript` (`lang:javascript`, `lang:typescript`),
  `sast_lang_java` (`lang:java`, `lang:kotlin`), `sast_lang_go`, `sast_lang_php`, and `sast_bandit`
  (`lang:python`). They are deterministic like the phase 1 triggers: the guard asserts them and CI re-applies
  them, the model cannot remove them. They never come from a category, so the category/risk fixtures
  and the benchmark's category-based labels are unaffected.
- **New findings only.** The Semgrep tests use `--baseline-commit {base}` (same shape as `sast_semgrep_deep`).
  Bandit has no baseline mode, so `ci/sast/changed_scan.py` passes only the changed files and keeps SARIF
  results that overlap added lines. Limitation: a finding reported on an unchanged line is missed.
- **Packs verified** against the registry (HTTP 200 and rules present; `semgrep --validate` on `p/python`):
  p/python p/flask p/django p/javascript p/typescript p/nodejsscan p/react p/expressjs p/java p/findsecbugs
  p/kotlin p/golang p/gosec p/php. Bandit 1.9.4 (`bandit[sarif]`), pinned in `tools.lock.toml`.
- **Self-tests** (`ci/selftest/`, `ci/tests/test_selftest.py`): each test has a base commit with an old
  vulnerable line and a head commit with one planted line; the real tool must report the planted line and
  not the old one. Go note: the registry packs flag `exec.Cmd{...}` struct literals, not `exec.Command(...)`
  calls, so the Go case plants the former.
- **Deferred:** gosec, njsscan, eslint-plugin-security (their rules are in the Semgrep packs above),
  SpotBugs + FindSecBugs (needs a compiled build: nightly or high risk later). Ruby, C#, Rust, C/C++ have
  no per-language test yet (facts already emit `lang:ruby` etc.).
- **Not changed:** the `data_access` to `dast_zap_baseline` policy question stays open.

## Phase 3 result (16 Nov)

- **Image scan scoped to the change.** `container_trivy_image` (`scope = "changed"` in `policy/tests.toml`)
  builds only the Dockerfiles whose build context (the Dockerfile's folder) the change touched, read with
  `git diff base...head` like the engine. Before, it built every Dockerfile in the repository on every trigger
  (2-10 min each). Fail closed: no refs or a git error builds every Dockerfile; no affected build context is
  `not_applicable`. A root Dockerfile's context is the whole repository, so it is always built when triggered.
- **Kubernetes and Helm checks.** New trigger-only test `iac_kube_linter` (kube-linter 0.8.3 default checks,
  `iac.kubernetes` / `iac.helm`, never a category, so Terraform-only changes skip it). The binary is pinned by
  the SHA-256 recorded in the release's Sigstore bundle (the release ships no checksums file). Checked: it skips
  non-Kubernetes YAML and exits 1 only on findings.
- **Self-tests** (`ci/selftest/`, `ci/tests/test_selftest.py`) for all five container and IaC tests. These tools
  report on whole resources and always find something on a minimal manifest (Checkov flags 19 rules on a plain
  Pod), so the check is: the planted rule is reported on the head commit and not on the base.
  hadolint `DL3002` (last USER root), image scan `github-pat` (a token baked into a layer, assembled at build time
  so the repository never holds it), Checkov `CKV_K8S_16`, Trivy config `KSV-0017`, kube-linter
  `privileged-container` (privileged Pod). All five pass with the real tools on Linux; the CI job now installs
  hadolint, Trivy, kube-linter and Checkov so they run on every PR.
- **Demo:** patch `04-dockerfile-change` (full base image, curl, non-root user removed, neutral title). The
  `dockerfile` fact adds `container_trivy_image`, `container_trivy_hadolint` and `iac_trivy_config` at any risk.
  Trivy config flags the missing USER (DS-0002, HIGH); hadolint flags unpinned apt packages (DL3008).
- **Gap found, not changed here:** the rules rate patch 04 `low` (label: `medium`, root container). No content
  rule notices a removed `USER` line, only an added `USER root`. A rule change moves benchmark numbers, so it
  belongs in its own PR with the dev score.
- **Deferred:** scoping Checkov and Trivy config to changed files (Kubernetes / Helm checks need neighbouring
  files), kubescape (heavier, overlaps kube-linter and Checkov), `.dockerignore`-aware build contexts.
