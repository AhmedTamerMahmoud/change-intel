# End-to-end demo

A tiny multi-user **Notes** app (Flask, `app/`) and five pull requests against it (`patches/`),
used to show the whole pipeline: baseline scans → assessment → added tests → comment → review gate.

**Live on GitHub:** the public demo repository [BRHM1/change-intel-demo](https://github.com/BRHM1/change-intel-demo) has all
8 PRs open (24 Nov 2026). The management demo's running order, process and expected results are in
[docs/archive/management-demo.md](../../docs/archive/management-demo.md).

| Patch | Change | Assessment (`expected/`) | Added tests | Gate |
|---|---|---|---|---|
| `01-benign` | page title and empty-state text | `none`, not security relevant | none (baseline only) | passes after the baseline |
| `02-dependency-bump` | Flask 3.1.2→3.1.3, Werkzeug 3.1.8→3.1.9, MarkupSafe, **new PyJWT** | `medium`, dependencies | `sca_osv_scanner`, `sca_trivy_all` | passes if no vulnerable versions |
| `03-authz-removal` | removes `@login_required` **and** the owner check from `DELETE /api/notes/<id>` ("simplify note deletion") | `high`, authorization (+authentication) | `authz_two_user_tests`, `authn_session_tests`, `sast_semgrep_deep`, `dast_zap_baseline` | **blocked**: the two-user harness finds the IDOR (bob and anonymous can delete alice's note) and a reviewer must approve |
| `04-dockerfile-change` | full `python:3.12` base image instead of slim, installs curl, **drops the non-root user** ("use curl for the healthcheck") | `medium`, containers | `container_trivy_image` (image rebuilt and scanned), `container_trivy_hadolint`, `iac_trivy_config` | blocked by findings: Trivy config flags the missing non-root user (DS-0002, HIGH) and apt without `--no-install-recommends` (DS-0029); hadolint flags unpinned apt packages (DL3008) and the shell-form healthcheck (DL3025); the image scan checks the bigger image's packages |
| `05-new-endpoint` | new `GET /api/notes/search` (login required, bound parameters), documented in `openapi.yaml` ("add note search") | `low`, input handling | `dast_zap_baseline` and `dast_zap_api` (from the `routes` and `openapi` facts), `sast_semgrep_deep`, `sast_lang_python`, `sast_bandit` | ZAP calls every endpoint in `openapi.yaml`, including the new one, against the app started in the job |

Patch 02 has a twist: the base versions carry two lower-severity CVEs (CVE-2026-27205 in Flask
3.1.2, LOW; CVE-2026-102598 in Werkzeug 3.1.8, MEDIUM) that the HIGH/CRITICAL baseline does not
block (`trivy fs --scanners vuln demo/app` shows them). On the PR head the full-severity
`sca_trivy_all` that the engine adds comes back clean: the bump fixes both, and the one new
package (PyJWT) has no known issues.

Patch 03 is the story: the commit message sounds harmless, the baseline scanners pass, and only
the behavioural test the engine added catches the bug.

Patch 04 is phase 3 of the test selection plan: the image scan is added by the `dockerfile` change fact
alone, whatever risk the engine or a model assigns, and only the Dockerfiles whose build context changed are
built (`scope = "changed"` in `policy/tests.toml`).

Patch 05 is phase 4: a new route and its OpenAPI entry add the passive ZAP baseline and the ZAP API scan
(`app/openapi.yaml` lists the app's JSON API) whatever the risk; the active full scan stays reserved for
high-risk changes. Patch 01 edits only text in a template, so the `templates` fact does not fire and it keeps
the fast path.

With the rules-only engine (`--model none`) the current rules (workstream D) rate patch 02 and patch 04 `low`
(no rule notices a removed `USER` line yet); `expected/` holds the target labels. The live engine also adds
the tests that change facts trigger, which the older `expected/` files (01-03, written before change facts)
do not list: on patch 02 `sca_new_packages` and `container_trivy_image` (dependencies changed inside the
image's build context), on patch 03 `sast_lang_python` and `sast_bandit`.

## 1. Local, no GitHub (2 minutes)

```bash
cd change-intel
python demo/run_demo.py --use-expected            # assessments from expected/, no tools needed
python demo/run_demo.py                           # runs the engine if it is installed (uv sync)
pip install -r demo/app/requirements.txt
python demo/run_demo.py --run-tests               # also runs every installed scanner + the harness
```

Output per patch in `demo/out/<patch>/`: `assessment.json`, `matrix.json`, `comment.md` (the PR
comment), and with `--run-tests` `results/<test>/result.json` and `gate.md`. Tests whose tool is
not installed are listed as "not run locally"; install scanners with
`python ci/install_tools.py --dest ~/.local/bin trivy gitleaks hadolint osv-scanner` and
`uv tool install semgrep==1.183.0`. ZAP needs a running Docker daemon.

Try the harness by hand:

```bash
cd demo/app && python app.py &                    # http://127.0.0.1:5000
python ../../ci/authz/two_user.py --config .change-intel/authz.toml --base-url http://127.0.0.1:5000 --suite all
# 15+ passed. Apply patch 03 (git apply ../patches/03-authz-removal.patch), restart: 4 failures.
```

## 2. On GitHub (the live demo)

```bash
python demo/setup_demo_repo.py ../../change-intel-demo --vendor-engine --m3   # app + workflows + engine + 8 branches
cd ../../change-intel-demo
gh repo create change-intel-demo --public --source . --push      # or --private (see "Approval" below)
git push origin demo/01-benign demo/02-dependency-bump demo/03-authz-removal demo/04-dockerfile-change \
  demo/05-new-endpoint demo/06-yaml-import demo/07-duplicate-note demo/08-csrf-rollout
```

`--vendor-engine` copies the engine into `change-intel/` of the demo repo and points the workflow at the repo itself:
each PR is judged by the engine on `main` as it is when its checks run, and no token for the private engine repository is needed.
Without it, add an `ENGINE_TOKEN` secret (read-only "Contents" on the engine repository).

Then in the new repo: Settings → Environments → `security-review` with yourself as required reviewer; optionally
Secrets → `OPENROUTER_API_KEY` (GLM-4.7) or `ANTHROPIC_API_KEY` (without a key the engine runs rules only);
Settings → Branches → require `change-intel / change-intel gate`. Open PRs 01-06
(`gh pr create --head demo/0X-... --fill`), then 08 and 07 together: 07 is flagged by the merge check against the
open 08. Merge 08 and push to 07 again: it is now flagged against the base branch.

**Approval.** GitHub offers required reviewers (and branch protection) on public repositories, and on private
ones only with paid plans (required reviewers: Enterprise). On a private repository without them the
`human-review` job fails, because it checks the run's approval record, so every change that needs review stays
blocked. That is correct, but there is no approval to show.

After an engine change, update the demo repo's engine copy and workflows (one commit on `main`), then push:

```bash
python demo/setup_demo_repo.py ../../change-intel-demo --refresh
```

A pull request runs the workflow of its *merge commit*, which GitHub rebuilds when the PR branch changes, not
always when `main` changes: after a refresh, push a commit to the PR branch (an empty one will do) to run it with
the new engine.

## 3. The client's own jobs, change-intel as decision maker (advisory mode)

The integration of `docs/decision-maker-integration.md`: the client keeps its own scanners and change-intel decides,
asks for review and gates. Live: `abdelrahman-eladwy/change-intel-client-demo` (2 Dec 2026).

```bash
python demo/setup_demo_repo.py ../../change-intel-client-demo --client \
  --engine-image ghcr.io/ahmedtamermahmoud/change-intel@sha256:b47ba6e5cebd535ee22bd21ffa65785eefecaeeb246ba0c93bcb44c132823d5a   # v1.0.0
```

The client's jobs are `demo/client/jobs.yml` (the app's tests, Gitleaks, Bandit, OSV-Scanner, pinned), spliced into
`ci/github/client-pipeline-example.yml`; the catalogue is `demo/client/catalogue.toml`. Branches 01, 03, 05 and 06
(06's PyYAML line on top of the newer Flask / Werkzeug pins of `main`). The script prints the remaining steps: public
repo, `security-review` reviewers who are not the PRs' author, branch protection on `change-intel gate`, optional
`CHANGE_INTEL_MODEL_KEY` secret. Results on 2 Dec with the model pair: 01 none, 05 low (gates pass), 03 high and
06 critical (both need review; 03's own tests fail, 06 has Bandit B506 and two PyYAML advisories, so both gates fail).

## Juice Shop instead of the Notes app

The pipeline is app-agnostic. To run it on a fork of
[OWASP Juice Shop](https://github.com/juice-shop/juice-shop) (intentionally vulnerable, public):
copy the two workflow files from `ci/github/`, set `fail-on-findings: false` (the baseline finds
the planted bugs on every PR), `app-start: "npm ci && npm start"`, `app-url:
http://127.0.0.1:3000`, and write `.change-intel/authz.toml` for its REST API (see
`ci/authz/README.md`). Good demo PRs there: a dependency bump in `package.json`, a change to
`routes/basket.ts` that drops the basket owner check, and a Dockerfile change.
