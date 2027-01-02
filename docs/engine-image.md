# Engine container image

`change-intel/` builds into one container image, so a repository that uses the agent needs **no copy of the
engine** and no checkout of this repository: the pipeline takes everything from the image, pinned by digest.

## What is in it

| Target | Size | Contents |
|---|---|---|
| `engine` (default) | about 814 MB on disk, 175 MB to download (v0.2.7, linux/amd64; 380 MB / 87 MB before Semgrep) | Python 3.12, git, the engine with its locked dependencies (`uv.lock`, incl. the Anthropic extra) in `/opt/change-intel/.venv`, `src/`, `rules/`, `policy/` and `ci/` (the pipeline scripts), and Semgrep (since v0.2.7) for the engine's own AST rules. Runs as user 10001. Entry point: `change-intel`. |
| `full` | about 1.3 GB (measured before v0.2.7; this workflow does not build `full`, so it is not re-measured) | `engine` plus every scanner of `ci/tools.lock.toml` at its pinned version and SHA-256 (Semgrep, Trivy, Gitleaks, OSV-Scanner, hadolint, kube-linter, actionlint, Checkov, Bandit, zizmor). For CI systems other than GitHub Actions. ZAP stays its own image. |

Benchmark, tests, feature pack, live suite and demo are not in the image (`change-intel/.dockerignore` is
deny-by-default). Base images are pinned by digest in `change-intel/Dockerfile`.

**Where the download goes (v0.2.7, compressed):** Semgrep 88 MB (half), the Python base 43 MB, git and the OS packages
35 MB, the engine itself with its dependencies 9 MB. Semgrep is there only for the engine's own AST rules; a client's
Semgrep job, if it has one, uses its own image. An outside review (12 Dec) found the size normal for a Python tool that
bundles Semgrep and advised against stripping Semgrep, distroless or removing its bundled `mcp` package.

**Git trusts no repository by default (since 12 Dec):** the image no longer sets `safe.directory '*'`, so git refuses a
checkout owned by another user (a repository's own config can otherwise run commands, e.g. `core.fsmonitor`). Run the
container as the checkout's owner, as every GitHub example does (`docker run -u "$(id -u):$(id -g)" ...`), or trust
exactly one path first: `git config --global --add safe.directory "$CI_PROJECT_DIR"` (the GitLab example's
`before_script`; `HOME` must be writable). The image workflow's smoke test checks both: refused as the image's own
user, accepted after that one line.

**Vulnerabilities (since 12 Dec):** the image workflow fails on any fixable HIGH or CRITICAL finding (Trivy) that is not
accepted in `change-intel/.trivyignore.yaml`, where each accepted finding has a reason and an end date (after it, the
build fails again). Unfixed findings are listed in the run summary but do not fail. The engine stage runs
`apt-get upgrade`, so a rebuild picks up Debian's security fixes; when a base image falls behind, bump its digest in the
Dockerfile. Accepted now: CVE-2026-115563 in the `mcp` package Semgrep bundles (until 31 Jan 2027). Before 12 Dec the
scan was report-only and v0.2.8 carries 9 fixable Debian HIGH (glibc, openssl, zstd); fixed in v0.2.9.

**Publishing:** only `main` and `v1.2.3` tags publish and sign. A run started by hand (`workflow_dispatch`) from any
other branch builds, tests and scans but publishes nothing (since 12 Dec; before, any non-pull-request run published).

## How the PR pipeline uses it

Set the `engine-image` input of `ci/github/change-intel.yml` (the caller in `ci/github/example-caller.yml` shows
it). Then, in every job that used to check out the engine:

1. **Take the engine from the image:** `docker pull` the pinned digest (logging in to its registry with the
   `engine-token` secret when one is given), and copy `ci/`, `policy/`, `rules/` and `src/` out of it. The pipeline
   scripts (matrix, gate, test runner, comment) run from that copy, exactly as from a checkout.
2. **Run the engine inside the image:** `assess`, `merge-check` and `reach` go through the scripts'
   `--engine-cmd` option as `docker run --rm -u <runner user> -v $GITHUB_WORKSPACE:$GITHUB_WORKSPACE
   -v $RUNNER_TEMP:$RUNNER_TEMP -w $PWD <image>`: the same paths inside and outside (the scripts pass absolute
   paths), files written as the runner's user, `TMPDIR` on the mounted temp folder. Only the assess container
   gets the model keys (`-e ANTHROPIC_API_KEY -e OPENROUTER_API_KEY`); no container gets the Docker socket or
   host networking.
3. **Tests run as before:** baseline and added tests still run on the runner (they start the app, ZAP and image
   builds need the runner's Docker), with tools from `ci/install_tools.py`.

The plan job refuses an image that is not pinned by digest (`registry/name@sha256:<64 hex>`): a tag can be moved
after review, a digest names exactly one engine.

Checked on 25 Nov 2026 with the demo's pull requests, the engine running in the image through the pipeline's own
scripts, on a Linux runner set-up with the same-path mounts: PR #3 assess `high` with the same added tests as the
engine run directly; PR #8 vs PR #7 merge check `block`, `control_gap` (`duplicate_note` lacks `@csrf_protect`);
PR #6 dependencies `pyyaml 5.3.1`, 2 advisories, reachable at `app.py:182`; one model run with the OpenRouter key
passed into the container ($0.002).

**On GitHub, 25 Nov 2026:** [BRHM1/change-intel-demo-image](https://github.com/BRHM1/change-intel-demo-image), the
management demo rebuilt with `setup_demo_repo.py --m3 --engine-image ghcr.io/brhm1/change-intel@sha256:163fdb63…`
(image from this branch, pushed by hand while the publish workflow is unmerged): same app, same 8 PR diffs (byte for
byte), no `change-intel/` folder, every job took the engine from the image. Against the original demo
(`BRHM1/change-intel-demo`, vendored engine): PRs #1, #3, #5, #7 identical in every field; the deterministic results
(floor, merge-check findings incl. #6's import route vs #7, dependency review) identical on all 8. Differences: #4 high
instead of medium, #6 one more area, #8 one optional test fewer (the models vary between runs: the first image run
gave #4, #7 and #8 exactly as the original); #2 / #4 / #6 image scan finds CVE-2026-124851 (libzstd1, fixed upstream
after the original rehearsal: the original would report it today). Found and fixed on the way: the copy out of the
image lacked `README.md`, which `uv run --project` needs to build the copy (`sast_bandit`, `sca_new_packages`).

## Publishing

`.github/workflows/engine-image.yml`:

- **pull requests** that touch the image's inputs: build, test (a rules-only assessment of a benchmark case, the
  CI scripts inside the image, no development files) and scan (Trivy, HIGH/CRITICAL, report only);
- **main and `v*` tags**: the same, then a separate `publish` job pushes the tested image to
  `ghcr.io/<owner>/change-intel` (tags `sha-<12>`, `main`, `vX.Y.Z`), signs the digest with cosign (keyless,
  GitHub's OIDC identity) and attaches a CycloneDX SBOM as an attestation. The job summary prints the line to paste:
  `engine-image: ghcr.io/<owner>/change-intel@sha256:...`.

The build / test job has read-only permissions: on a pull request it runs the PR's own code, so it must hold no
token that can push or sign. Only the `publish` job, which never runs for a pull request, gets `packages: write` and
`id-token: write`; it takes the image the first job tested (`docker save` -> artifact -> `docker load`), not a rebuild.

No third-party setup actions: Docker is on the runner; Trivy and cosign come from `ci/install_tools.py` with their
SHA-256 checked (`ci/tools.lock.toml`).

Verify a published image before you pin it:

```bash
cosign verify ghcr.io/<owner>/change-intel@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/<owner>/change-intel/.github/workflows/engine-image.yml@refs/(heads/main|tags/v[0-9]+\.[0-9]+\.[0-9]+)$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Anchor the identity to this repository and to `main` or a version tag. A looser pattern (`.*/engine-image.yml@.*`)
also accepts a signature made by a workflow of that name in any other repository, or from a pull request's ref.

## Releases

Pin a release's digest, not `main`'s: `main` gets a new digest on every merge. Each release is signed by this repository's
workflow from its `vX.Y.Z` tag (verify as above) and carries its CycloneDX SBOM. A digest exists only after the build, so a
release's tag, and the `ci/` folder inside its image, still pin the release before it: take
`ci/github/client-pipeline-example.yml` from `main`, and run `ci/client_init.py` from `main`.

| Release | Date | Commit | Image (pin this) |
|---|---|---|---|
| v1.0.0 | 2 Jan 2027 | 09ac805 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:b47ba6e5cebd535ee22bd21ffa65785eefecaeeb246ba0c93bcb44c132823d5a` |
| v0.3.5 | 28 Dec 2026 | f5a0e42 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:88b8af4ffbcaf1155f18d2f63ceb38b4d42aa5928fc6e239017968d79d264a80` |
| v0.3.4 | 27 Dec 2026 | b56c88a | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:0132615e24f12bfdf1d0304048605757dfd4a5206e936dd771990cdbf5dc5abb` |
| v0.3.3 | 14 Dec 2026 | c47801b | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:d1f6e14a119350539d34f49fb15d7bb133a2bca274d7e9f1a0c502a9f3d96a88` |
| v0.3.2 | 14 Dec 2026 | ec72c58 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:d5d7d8ab047e55de5170535c083efb1e5ff41a3d828f24dfd840d4bbe35ffbf3` |
| v0.3.1 | 14 Dec 2026 | 4dfc08e | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:e7093726091d25700d50d18ede379dd4c318ee0c7b6536248e5f8ee318b1420d` |
| v0.3.0 | 13 Dec 2026 | 2b450c6 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:01b342e390027a1deff43964b54aa700ed51e40944ce4a252d203b734ff84775` |
| v0.2.9 | 13 Dec 2026 | f6407c8 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:5a5e58b66848a39407a800c057ea947829ac1553ffc4eb50868f46d99f34eced` |
| v0.2.8 | 12 Dec 2026 | 8973e79 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:4a48e5fd7765d5dc5a78ff3f961a2ff2cb95a5c3d0281ff558a87f740460a3c3` |
| v0.2.7 | 10 Dec 2026 | 594d163 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:b1938590de5d0ee280f0c6444fd0ce3d6b858b807aaf914693a656e051dc2427` |
| v0.2.6 | 7 Dec 2026 | d56a9ea | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:4c0336b01af7f80c8e1dd1574522f46c7e3bfa62e59438ed286633cbefd9661e` |
| v0.2.5 | 7 Dec 2026 | ba28f3c | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:8182fde2ca122863485a7c90b6a253a8f2d133b05fd88b8f020a1c8a68d3322e` |
| v0.2.4 | 4 Dec 2026 | 228c261 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:92e45c9fa28c0ddc7e39803da75f0fd72e6d318fa9ae2acbdf781fd2f40415ed` |
| v0.2.3 | 3 Dec 2026 | bd5c51f | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:42e96bfe68eee716b87adb91649e42412381612cae8dd0f8a784b3d7782655a4` |
| v0.2.2 | 3 Dec 2026 | b344a28 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:02cfd668e62e73b44391da53a69f148883a97ae4910a0eef16fbd08a62e818b1` |
| v0.2.1 | 3 Dec 2026 | 9b35f6e | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:439511e42029ea7b282585778e8da8d13ee68808636bc390e7cbc8d90b54356e` |
| v0.2.0 | 3 Dec 2026 | 2987bd0 | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:85ea06b0775b829a4cc491761148411c7af31a1b9749318533b9b616236326f4` |
| v0.1.0 | 2 Dec 2026 | b56915b | `ghcr.io/ahmedtamermahmoud/change-intel@sha256:0929bcaa33e5d3519318ddcf40b8574ba506d074d1e3f428da4fdcbd607383b7` |

v0.1.0: the engine with the client integration in advisory mode (`ci/decide.py`, `ci/client_gate.py`,
`ci/client_catalogue.py`; docs/decision-maker-integration.md); the example pinned it until v0.2.0;
for the PR pipeline, put it in the caller's `engine-image` input.

v0.2.0: the client gate can count only the findings a pull request introduced (`settings.findings = "new"`,
`client_gate.py --diff`; PR #60). It passes `--diff`, which v0.1.0 does not accept. **Do not use it with `findings = "new"`:**
its diff reader can be fooled by lines the pull request writes into counting new findings as old (fixed in v0.2.1).

v0.2.1: the gate's diff reader consumes each hunk by its line counts and ends lines at LF only, so no line a pull
request wrote can pose as a diff header (PR #67); the example pinned it until v0.2.2.

v0.2.2: the gate trusts the hand-over (`assessment.json`, `changes.diff`) and each job's result file only when its
SHA-256 matches the fingerprint in the jobs' outputs (`client_gate.py --require-fingerprints`, PR #71): a job that runs
the pull request's code can replace the run's artifacts, not another job's outputs. The example passes the flag, which
v0.2.1 does not accept. The example pinned it until v0.2.3.

v0.2.3: the gate reads change-intel's own merge check and dependency check reports (`client_gate.py --check
JOB=PATH`, PR #75), fingerprinted like result files; a report that asks for review makes the review job required.
The example's `change-intel-merge` and `change-intel-deps` jobs pass it, which v0.2.2 does not accept.

v0.2.4: the dependency check can use a client's mirrors (`CHANGE_INTEL_OSV_URL`, `_PYPI_URL`, `_NPM_REGISTRY`,
`_GITHUB_URL`) and an offline advisory pack (`CHANGE_INTEL_ADVISORY_PACK`, `change-intel advisory-pack`; PR #77); the
example's dependency job passes them (PR #80). On v0.2.3 they are ignored and the public services are used. The
`change-intel init` inside it still writes the merge-check fetch step that fails with no other open PR (fixed in
PR #79): run `init` from `main`. The example pinned it until v0.2.5.

v0.2.5: the client pipeline's tools around the gate, none of which changes a decision: one PR comment updated in
place (`ci/client_comment.py`, PR #86), `change-intel doctor` for a repository's settings (`ci/client_doctor.py`, #87),
the nightly full scan of every catalogue job (`ci/client_nightly.py` + `github/client-nightly-example.yml`, #88), the
advisory-mode report from past runs, evidence for plan step 14.4 (`ci/advisory_report.py`, #90), the client's own model
server (`CHANGE_INTEL_MODEL` / `_URL` in the example, #89) and the GitLab CI adapter (`ci/gitlab_client.py` +
`gitlab/client-pipeline-example.yml`, #92). On v0.2.4 the comment job posts nothing, the nightly summary and the
GitLab gate fail (no such script). The examples pinned it until v0.2.6.

v0.2.6: the nightly summary lists each finding of a SARIF job under its table: rule, level, `file:line`, message, at
most 20 per job, escaped (`client_results.sarif_finding_list`, PR #95); on v0.2.5 it shows only the count. Nothing
else changed. The examples pinned it until v0.2.7.

v0.2.7: the image includes Semgrep 1.183.0, so the 48 AST rules (`rules/semgrep/`) run in client pipelines; v0.1.0 to
v0.2.6 skipped them silently and only the text rules set the minimum risk (PR #99). New assessment field `ast_rules`
(`ran` / `off` / `not installed` / ...; informational) and a PR-comment note when they did not run. Image about 814 MB
uncompressed (was 380 MB). One more HIGH in the scan: CVE-2026-115563 in the `mcp` package Semgrep bundles for its MCP
server, which `semgrep scan` never starts; accepted until a Semgrep release moves to `mcp` 1.30 or later. The GitHub,
nightly and GitLab examples pinned it until v0.2.8.

v0.2.8: plan steps 16-17 (the AST rules read the head file and skip tests / docs; six AST twins; the text-and-AST
pairing ships off; a "Manual penetration test" section in the PR comment, advice only), plan step 18 (the model never
sees the change id), the seven fixes of the 12 Dec review (repair retries showed the model an empty previous answer,
`check` asks every model of a pair, a client-gate KeyError, the no-signal explanation, the Qwen fallback price, version
0.2.8, the pack date without a zone) and **no global git trust**: run the image as the checkout's owner (every GitHub
example does) or trust the one checkout path first (the GitLab example's `before_script`; a GitLab pipeline copied before
12 Dec needs that line). The examples pinned it until v0.2.9.

v0.2.9: the refreshed `python:3.12-slim` base plus `apt-get upgrade`: the 9 Debian HIGH of v0.2.8 (glibc, openssl, zstd)
are fixed, and the image build now fails on any fixable HIGH or CRITICAL not accepted in `.trivyignore.yaml` (one
accepted: the `mcp` package Semgrep bundles, until 31 Jan 2027). Nothing else changed. The examples pinned it until v0.3.0.

v0.3.0: plan step 17 complete, the manual penetration-test hotspots: a weakened control in a Dockerfile, workflow or IaC
file now gets a hotspot (it had none), any change to authentication mechanics needs a pentest whatever its risk, and the
triage policy is checked strictly on load. On `holdout5` (unseen): 90.5% of the changes labelled `required` flagged, none
of the harmless ones. The client setting `pentest = "require_signoff"` is tested on GitHub and GitLab. Pipelines need no
change. The examples pinned it until v0.3.1.

v0.3.1: **client job selection is on** (plan step 14.4): `decide` runs the baseline and the jobs chosen for the change, the
others are skipped by their condition, and the gate checks every chosen job. Any problem runs every job; a job the rule
cannot choose always runs; `selection = "advisory"` in the catalogue keeps every job running. GitLab stays advisory (add
`--advisory` to the decide step, as the example does). Also the **Manual QA** section in the PR comment (plan step 19:
journeys and scenarios for a human tester, advice only). The examples pinned it until v0.3.2.

v0.3.2: the AI model in manual QA is on by default (plan step 20): one extra question after the security assessment,
only when a model runs (about $0.001 per change with the default pair). It only adds to the rules' QA triage, capped at
`consider`, and every model hotspot must quote a changed line; it changes no risk, test, review or gate result. On the
sealed `qa_holdout2` the right file is among the first three QA hotspots in 92-96% of the changes that need QA (rules
only: 56%). `qa_model = false` under `[agent]` in `config.toml` turns it off. The examples pinned it until v0.3.3.

v0.3.3: fixes from the 14 Dec client simulation. A pull request that changes the pipeline's own policy (change-intel's
catalogue, a CI workflow, CODEOWNERS) requires human review whatever its risk. The merge check against the base branch
now also checks the head alone (plan step 21.1): a new line using a name that no longer exists, or a new write route
missing a control the other write routes have, after another pull request merged first. Pentest and QA hotspots name
the right function and point where a fact fired (21.2). Pipelines need no change. The examples pinned it until v0.3.4.

v0.3.4: **a job is chosen by what the change could make it find** (plan steps 22.2, 22.4, 22.5). For an optional job with
`profile = "bandit"` and `findings = "new"`, `decide` asks whether the change could make Bandit report something new, chooses
it only then, and gives the reason; the PR comment shows it next to what the job found. On by default;
`settings.contracts = "show"` turns it off, and a client whose Bandit runs custom rules or plugins must do that. Every
other job is chosen as before. **A GitHub pipeline copied before v0.3.4 needs the new step "What each job could find in this
change" and `shadow.json` in the fingerprint step** (copy both from the example); without them Bandit is chosen as before.
GitLab: not wired. Also, the model's claim is withdrawn when code proves that a Python change alters only the form of a
refusal (22.3). The examples pinned it until v0.3.5.

v0.3.5: **job choice on GitLab** (plan step 14.4). Copy the new `ci/gitlab/client-pipeline-example.yml` and move
the security jobs to `.gitlab/security-jobs.yml`; it needs this image. Also for GitLab: the dependency check
completes (it got `HEAD` instead of a commit id and always asked for review), and an approval given before the last push
no longer counts. GitHub pipelines need no change. The examples pinned it until v1.0.0.

v1.0.0: accuracy-plan steps 23 and 25-30. **Three models** assess a change (`google/gemma-4-31b-it`, `qwen/qwen3.8-27b`,
`qwen/qwen4-35b-a3b`; plan step 26.3) and the third is also asked three times who could attack the change (27-29). Manual QA scores
each change first and writes test steps only when a person is needed (25). The attacker question runs only when the third
model is named. The PR comment and every summary are in plain words (26.9), the merge check reads Django (26.4), the dependency check reads
templates and loaded modules (26.5). **A pipeline copied before v1.0.0 still names two models:** move the pin and the `model=` line
together, and on GitHub and GitLab copy the lines that set `CHANGE_INTEL_QA_PR_TEXT` (the pull request's own words, for
manual QA only). The GitHub, nightly and GitLab examples pin it.

## Use it elsewhere

```bash
docker build -t change-intel change-intel/                    # or pull the published image
docker run --rm -v "$PWD:/src" -w /src change-intel assess --repo . --base origin/main --head HEAD --text
docker run --rm -v "$PWD:/src" -w /src change-intel reach --repo . --all
docker run --rm -e OPENROUTER_API_KEY -v "$PWD:/src" -w /src change-intel assess --repo . --base origin/main \
  --head HEAD --model openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b
```

On GitLab CI or Jenkins, the `full` image can be the job image itself (`image: .../change-intel:<digest>-full`
built with `--target full`): engine and scanners in one place.

## Limits

- **The pipeline file still lives in the target repository** (`.github/workflows/change-intel.yml` plus the small
  caller), unless it is called from this repository (`uses: owner/change-intel/.github/workflows/...@sha`), which
  GitHub allows only within one organization (or one account) with access turned on. Org-level required
  workflows / rulesets remove even the caller.
- **Linux runners with Docker** only (GitHub-hosted `ubuntu-*` have it). Without `engine-image` the pipeline works
  as before, on any runner.
- **`merge-test-command` runs inside the engine image** in image mode, where the project's own dependencies are
  not installed. Leave it empty with `engine-image`, or install what it needs inside the command.
- **Each job pulls the image** (about 175 MB compressed since v0.2.7; a few seconds to tens of seconds on GitHub-hosted
  runners, not yet measured). Self-hosted runners keep it.
- **A private image needs a pull token** (`engine-token`): the token problem moves from the engine repository to
  the registry; an internal company registry solves it.
- **Updates are releases:** a rule or prompt change reaches a repository when its `engine-image` digest is bumped,
  not on the next PR. Roll back by pinning the previous digest.
- **The nightly workflows** (`change-intel-depfix.yml`, `change-intel-nightly.yml`) still check out the engine; they
  can take the same `engine-image` input in a follow-up.
- **A PR's run uses its merge commit as GitHub last computed it.** After changing the pipeline on `main`, closing and
  reopening a PR can still run the old file; read the PR (`gh api repos/<repo>/pulls/<n>`) until its
  `merge_commit_sha` has the new file, then reopen, or push to the PR branch.
