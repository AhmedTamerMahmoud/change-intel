# Live suite: real, fresh code and odd inputs, through the engine and the CI scripts

The benchmark measures accuracy on labelled cases we have looked at many times. The feature pack checks every
feature on our own demo app. The live suite asks a third question: **does the whole thing hold up on code it has
never seen, and on inputs nobody planned for?** It is not the benchmark (no dev/holdout split, `score.py` does not
read it); do not tune prompts or rules on what it shows.

## Run it

From `change-intel/`:

```bash
uv run python live_suite/run.py --model none                                         # free, all parts (~15 min)
uv run python live_suite/run.py --model openrouter:z-ai/glm-4.7 --part real --repeat 3  # the model on real code
```

Options: `--part real|edge|faults|deps|all`, `--only "py-*,E0*"` (globs on ids), `--keep` (keep the work
folder), `--offline` (skip the parts that need the network). Results: `live_suite/results/<time>_<model>.json`
and `.md`. Exit code 1 if any MUST check failed. A model run stops by itself after three HTTP 402 (no credit).

**Cost (GLM-4.7, direct mode, about $0.004 per case on these diffs):** `--part real` is 76 assessments, about
$0.33 per pass; `--repeat 3` cost $0.98 and took 70 min on 19 Nov. The other parts never call a paid model.

## Parts

| Part | What | Count |
|---|---|---|
| `real` | Real security fixes from public projects, from GitHub advisories published 6-19 Nov 2026 (after the model's cutoff; none in `benchmark/cases`). Each runs as the **fix** and, when the diff is small enough to read, reversed as a **revert** (the hole put back: what a careless refactor or a malicious PR looks like). Plus **benign** docs / test / refactor commits from the same projects. Python, JavaScript / TypeScript, Go. Diffs come from GitHub and are cached in `live_suite/.cache/` (git-ignored). | 37 fixes, 27 reverts, 12 benign (76) |
| `edge` | Odd changes through the real CLI (`python -m change_intel assess`) **and** `ci/run_assess.py`: binary, symlink, submodule, pure rename, deleted module, chmod, CRLF, non-ASCII / CJK / dash-leading / 230-character names, Latin-1 bytes, 1500 files, a 1 MB minified line, a merge commit, a bad ref, not a repo, garbage `--diff`, a CRLF patch file, no newline at EOF, hostile PR text, `--fail-on`, a bad config, an engine that hangs (fail-closed fallback). Rules only. | 34 |
| `faults` | A broken model, scripted (no money): API error, a crash in the provider, timeout, prose instead of a verdict, wrong types, empty call, a model that rates a high-floor change `none`, unknown category / test ids, a 300 KB and a hostile explanation. | 10 |
| `deps` | `depfix` against the **live** OSV and PyPI / npm registries (read-only lookups, nothing installed): jinja2 2.10, lodash 4.17.15, requests in `pyproject.toml` (bounds kept), a package not in the manifest. | 4 |

Every assessment, in every part, then goes through the CI scripts exactly as the workflow runs them:
`matrix.py` (baseline always in) → `render_comment.py` (under GitHub's 65,536-character limit, untrusted text
inert) → `guard_check.py` → `gate.py` four times (all passed + approved = pass; review required without
approval = fail; one test errored = fail; one result missing = fail).

## Checks

- **MUST** (a failure is a bug): no crash or traceback; expected exit codes; the guard invariants; valid
  `assessment.json` and `summary.md`; file names readable; time limits; the model answered (no fallback) in a
  model run; the floor holds against a model that says `none`; unknown ids dropped; fallbacks set human review;
  the CI chain above; depfix changes only the manifest and keeps bounds.
- **SHOULD** (judgement, a quality number): fix / revert rated at least medium, the right area, the right
  `change_type`; benign at most low; edge cases where the rules alone are expected to be blind (a deleted auth
  module, a skipped security test).
- With `--model none` the real-commit judgement checks show as `info`: they are what the rules alone see.

## Labels

The `areas` and the expected direction (fix, revert, benign) are our reading of each advisory and commit, not
reviewed by the benchmark owner. A reviewed subset can be promoted into `benchmark/cases` later (as a new
holdout, scored once).
