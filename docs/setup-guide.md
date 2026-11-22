# Setup guide

Two ways to use the engine: on your machine (try it on a change, run the benchmark) and in GitHub Actions (every pull
request). About 10 minutes for the first, 20 for the second.

## 1. On your machine

Needs Python 3.12, git and [uv](https://docs.astral.sh/uv/). Optional: Semgrep (`uv tool install semgrep`) for the Semgrep
rules.

```bash
git clone https://github.com/AhmedTamerMahmoud/change-intel.git
cd change-intel/change-intel
uv sync
```

**Rules only** (free, no key, about 0.1 s per change):

```bash
uv run change-intel assess --diff benchmark/cases/planted-express-cors-reflect/change.patch --text
```

**With the AI.** Get an [OpenRouter](https://openrouter.ai) key with loaded credit and put it in `change-intel/.env`
(git-ignored; never commit it):

```
OPENROUTER_API_KEY=...
```

```bash
uv run change-intel check --model openrouter:google/gemma-4-31b-it
uv run change-intel assess --diff benchmark/cases/planted-express-cors-reflect/change.patch --text \
  --model "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b"
```

A change in a local git repository:

```bash
uv run change-intel assess --repo ../my-repo --base main --head my-branch \
  --model "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b" \
  --out assessment.json --summary summary.md
```

`assessment.json` holds the risk, the security areas with file:line evidence, the tests to run and whether a person must
review. Other commands: `change-intel merge-check` (two branches), `change-intel reach --repo . --all` (which vulnerable
dependencies the code reaches), `change-intel depfix` / `mitigate` (verified upgrade or call-site patch on a new branch).

**Models:** `none` (rules only), any `openrouter:<vendor/model>`, two joined by `+` (both assess, answers merge, adds
only), a local [Ollama](https://ollama.com) model such as `qwen3:8b`, or `claude-*` with an Anthropic key.

**Benchmark and tests:**

```bash
uv run python benchmark/score.py --model none --split dev                     # rules only, free
uv run python benchmark/score.py --split dev --repeat 3 \
  --model "openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b"      # about $1.20
uv run pytest                                                                  # engine tests
uv run --with pytest --with pyyaml --with flask==3.1.2 python -m pytest ci/tests demo/tests
```

## 2. In GitHub Actions (every pull request)

In the repository you want to protect:

1. **Copy two files** from `change-intel/ci/github/`:
   - `change-intel.yml` → `.github/workflows/change-intel.yml`
   - `example-caller.yml` → `.github/workflows/security.yml`

   In `security.yml` set `engine-repository: AhmedTamerMahmoud/change-intel` and `engine-ref` (a branch, or better a
   commit SHA). If ZAP and the two-user access test should run, set `app-start` (the command that starts your app) and
   `app-url`; otherwise leave them empty and set `allow-skipped: true`.
2. **Add the model key:** Settings → Secrets and variables → Actions → `OPENROUTER_API_KEY`. Without it the engine runs
   rules only. The default models are Gemma-4-31B + Qwen3.8-27B; another model (or one) via the `openrouter-model` input.
3. **Add the reviewers:** Settings → Environments → new environment `security-review` → required reviewers (your AppSec
   team). GitHub offers this on public repositories, and on private ones only with GitHub Enterprise. Without reviewers a
   change that needs review cannot pass.
4. **Require the gate:** Settings → Branches → protect `main` → required status check `change-intel / change-intel gate`.
5. **Optional, two-user access test:** add `.change-intel/authz.toml` (users, login, objects, checks); example in
   `change-intel/demo/app/.change-intel/authz.toml`.

Every pull request then gets: the baseline scans, the assessment, the merge check, the dependency check, one PR comment
with the reasons and file:line evidence, the added tests, a reviewer approval when the risk is high, and one pass / fail
gate.

**Nightly jobs (optional):**
- Dependency fixes: copy `change-intel-depfix.yml` and `example-depfix-caller.yml` (as `security-depfix.yml`); set
  `install-command` and `test-command`. Opens draft pull requests only; never merges.
- Full scan: copy `change-intel-nightly.yml` and `example-nightly-caller.yml` (as `security-nightly.yml`). Runs every test
  once a night on the whole default branch.

**Security notes:** the engine and the policy always come from the base branch or a pinned engine repository, never from
the pull request, so a PR cannot weaken the checks that judge it. Fork PRs get no secrets and run rules only. No
`pull_request_target`; every action is pinned to a commit SHA.

Full reference (every input, every script): `change-intel/ci/README.md`. A ready demo: `change-intel/demo/setup_demo_repo.py`
and `change-intel/demo/REHEARSAL.md`.

## 3. Changing what runs

- **Tests per area and risk:** `change-intel/policy/tests.toml` (the catalogue). The baseline list there always runs.
- **Rules:** `change-intel/rules/paths.toml`, `content.toml`, `semgrep/`. Rerun
  `uv run python benchmark/score.py --model none --split dev` after a rule change.
- **Settings** (timeouts, model options): `change-intel/config.toml`, see `src/change_intel/config.py`.
