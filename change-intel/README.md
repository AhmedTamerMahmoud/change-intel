# change-intel

**Security Change Intelligence Engine**: our AppSec AI Hackathon 2026 entry. It reads a merge/pull request,
explains its security impact, and selects security tests to run **on top of** the mandatory baseline scans.

**Hard rule, enforced in code (`guard.py`) and re-checked by the benchmark and by CI: the AI can only add
tests or raise risk.** It never removes a baseline test and never lowers the deterministic risk floor.

Contract between the workstreams: [SPEC.md](SPEC.md).

## How it works

```
change (git base..head, or a .patch)
  │
  ├─ deterministic signals ── rules/paths.toml, rules/content.toml (rules/check.py), rules/semgrep on changed files
  │        └─ floor = highest min_risk of any signal
  │
  ├─ AI risk assessor (optional) ── verdict validated; invalid → one retry → rules-only fallback
  │        local models (Ollama), direct mode: the engine feeds the diff (ranked, in parts when long) and the
  │          model answers once in JSON forced to the verdict schema; a "security fix" label that alone
  │          would raise the risk gets one narrow second question before it counts
  │        hosted models, tool loop: list_changed_files, get_diff, read_file, search_repo, get_signals
  │          → submit_assessment
  │
  └─ policy guard ── risk = max(floor, model) · categories = signals ∪ model · tests = baseline ∪ catalogue
           matches ∪ known model suggestions · human_review at high+ or when the model failed
                └─ assessment.json (+ meta.json: tokens, cost, trace · summary.md for the CI job page)
```

| Module | What |
|---|---|
| `src/change_intel/change.py` | Change input: diff split per file, added-line numbers, read-only head-revision access (`git show`, or a checkout on disk; no path traversal) |
| `signals.py` | Loads `rules/check.py` as a library (one implementation for CLI and engine); runs Semgrep on changed files and keeps findings on added lines only |
| `policy.py` | Reads the test catalogue `policy/tests.toml` |
| `agent.py` | System prompt, direct mode (ranked diff parts, JSON verdict), read-only tools and tool loop, second look at fix labels, verdict validation; diff, file contents and PR text are wrapped as `<untrusted>` data |
| `llm.py` | Providers: `ollama` (local), `openrouter` (hosted open-weight models such as GLM-4.7 / Qwen3-235B), `anthropic` (Claude API via the official SDK), `fake` (tests) |
| `guard.py` | Builds the final assessment; asserts the invariants before anything is written |
| `cli.py` | `change-intel assess` / `change-intel check` |

## Run it

From `change-intel/`:

```bash
uv sync
```

```bash
uv run change-intel assess --diff benchmark/cases/<case>/change.patch --text
```

```bash
uv run change-intel assess --repo ../some-repo --base main --head feature-x --model qwen3:8b --out assessment.json --summary summary.md --meta meta.json
```

Models (`--model`):

| Value | Runs | Notes |
|---|---|---|
| `none` (default) | rules only | deterministic, free, no network |
| `qwen3:8b` (any Ollama name, or `ollama:<name>`) | local Ollama | settings in `config.toml` `[ollama]`; 4K context on a 6 GB GPU; direct mode (no tool loop), see SPEC.md |
| `openrouter:<vendor/model>` e.g. `openrouter:z-ai/glm-4.7` | OpenRouter | key from `OPENROUTER_API_KEY` or `change-intel/.env` (git-ignored); reasoning off; exact USD cost per case in the results |
| `claude-sonnet-5-5` (any `claude-*`) | Claude API | `uv sync --extra anthropic`; key from `ANTHROPIC_API_KEY`; tokens and USD cost in `meta.json` |

`uv run change-intel check --model qwen3:8b` checks that a model answers.

Optional `config.toml` (next to this README) overrides any setting in `src/change_intel/config.py`, e.g.:

```toml
[ollama]
num_ctx = 8192

[agent]
direct_verdict = false      # local models: use the tool loop instead of direct mode
confirm_fix_label = false   # skip the second question on "security fix" labels

[anthropic]
effort = "high"

[agent]
max_steps = 10
```

## Web platform

A local web app on top of the engine: assess a pasted, uploaded or sample diff, see the risk with the evidence
marked on the diff and the tests that will run, approve or request changes on high-risk changes, try the test
policy ("what would run?"), and read the benchmark results. Every number on it comes from the engine or the
benchmark result files.

```bash
uv sync --extra web
uv run change-intel serve                      # http://127.0.0.1:8000, rules + Semgrep only
uv run change-intel serve --models qwen3:8b    # also offer a model as the assessor
```

Three pages: **Changes** (home, with the assess form), one **change**, and **Policy & accuracy**. Assessments are
stored in `.web/changes.db` (git-ignored). CI can call it: `POST /api/assess` with `{"diff": "...", "title": "..."}`
returns the assessment; set `CHANGE_INTEL_WEB_TOKEN` to require `Authorization: Bearer <token>`.
The server binds to 127.0.0.1, forms use CSRF tokens, pages send a strict CSP, and diffs are capped at 2 MB.

## Library API (used by the benchmark scorer)

```python
from change_intel import assess, assess_with_meta
a, meta = assess_with_meta({"diff": "change.patch", "id": "case-1", "description": "PR title"}, model="none")
```

`{"repo", "base", "head"}` works instead of `"diff"`. Model failures never raise: they fall back to the
rules-only assessment with `human_review: true` and the error in `errors`.

## Tests

```bash
uv run pytest
```

Runs `tests/` (engine + rules). The benchmark and CI suites import their own `conftest` helpers, so run them
on their own: `uv run pytest benchmark/tests`, and `ci/tests` as in `ci/README.md`.
