# Engine guide

For people who run or change the engine. New here? Start with the [project README](../README.md); to add it to a pipeline,
use the [setup guide](../docs/setup-guide.md). The contract between the parts is [SPEC.md](SPEC.md).

**The AI can only add tests or raise risk.** `guard.py` enforces it, and the benchmark and CI check it again. It never removes a
baseline test and never lowers the risk set by the rules.

## How it works

```
change (git base..head, or a .patch)
  ├─ rules      path rules, text rules and Semgrep on the added lines  → the minimum risk ("floor")
  ├─ models     optional: read the change as untrusted data and answer in a checked format
  │             invalid answer → one retry → rules only, and a person reviews
  └─ guard      risk  = the higher of floor and model
                tests = baseline + catalogue matches + known model suggestions
                → assessment.json, plus summary.md and meta.json (tokens, cost)
```

| Module (`src/change_intel/`) | What it does |
|---|---|
| `cli.py`, `engine.py` | command line and library API; runs the steps in order |
| `change.py`, `facts.py`, `signals.py` | read the change safely, extract facts from it, run the rules |
| `agent.py`, `llm.py`, `ensemble.py` | prompts and answer checks, model providers, several models together |
| `guard.py`, `policy.py`, `effect.py` | final assessment and its invariants, test catalogue, proof that a change only alters a refusal's form |
| `pentest.py`, `pentest_model.py` | where a penetration tester should look, and the attacker question |
| `manual_qa.py`, `qa_model.py`, `qa_context.py` | whether a person should test the change, where and how |
| `merge_check.py`, `merge_django.py`, `merge_js.py` | bugs that appear only when two branches meet |
| `reachability.py`, `fixsym.py`, `lockfiles.py` | does the code reach the vulnerable part of a dependency |
| `depfix.py`, `mitigate.py` | tested dependency upgrades, or a patch where the code calls the vulnerable part |
| `sources.py`, `advisory_pack.py` | a client's own mirrors and the offline advisory pack |
| `tool_contracts.py` | could this change make a given scanner report something new |
| `config.py` | every setting and its default |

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
| `openrouter:<vendor/model>` | OpenRouter | key from `OPENROUTER_API_KEY` or `change-intel/.env` (git-ignored); exact cost in the results. Join models with `+` to let them assess together |
| `claude-sonnet-5-5` (any `claude-*`) | Claude API | `uv sync --extra anthropic`; key from `ANTHROPIC_API_KEY`; tokens and USD cost in `meta.json` |

The pipelines use three models together, and the latest results are for these:
`openrouter:google/gemma-4-31b-it+openrouter:qwen/qwen3.8-27b+openrouter:qwen/qwen4-35b-a3b`.

`uv run change-intel check --model qwen3:8b` checks that a model answers. Every command: `uv run change-intel --help`.

Optional `config.toml` (next to this README) overrides any setting in `src/change_intel/config.py`, e.g.:

```toml
[ollama]
num_ctx = 8192

[agent]
qa_model = false            # manual QA from the rules only
confirm_fix_label = false   # skip the second question on "security fix" labels

[anthropic]
effort = "high"
```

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
