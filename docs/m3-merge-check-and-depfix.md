# M3: merge logic-bug check and dependency auto-fix (first versions, 18 Nov 2026)

Both are additive: they only add findings, tests or a suggested branch. Neither lowers a risk, removes a baseline
test, or merges anything. Everything read from a repo is untrusted data. Nothing here needs a model; the model is
optional and only used by `depfix` to propose a small code patch.

## 1. Merge logic-bug check

```bash
uv run change-intel merge-check --repo ../some-repo --a feature-auth --b feature-export \
    --test-cmd "pytest -q" --out merge.json --summary merge.md --fail-on high --text
```

Takes two branches, finds their merge base, builds the merge result in memory (`git merge-tree`, nothing is
checked out or written to a branch) and looks for what git cannot see. Exit code 3 when the worst finding reaches
`--fail-on`.

| Finding | Meaning |
|---|---|
| `removed_symbol_used` | A deletes or renames a function / class / export, B's *new* code uses it (critical when the name looks security-related) |
| `signature_mismatch` | A changes a Python function's parameters, B's new call no longer fits (compatible changes, e.g. a new default argument, are not flagged) |
| `control_gap` | A puts a control (decorator) on >= 2 existing routes, B adds a route in the same area without it. The "auth moved to per-route decorators, other branch adds a route" case |
| `duplicate_definition` | both add a function with the same name to one file; the later one silently wins |
| `syntax_error` | the merged file does not parse though each branch does |
| `emergent_risk` | the engine rates the combination higher, or in a new security area, than either branch alone |
| `tests_fail_after_merge` | with `--test-cmd`: fails on the merge result (run in a throw-away worktree). It is re-run on each branch to say whether each passes alone |

Output: verdict `ok | review | block`, `risk_level`, `human_review`, and `required_tests`
(`full_test_suite_on_merge_result` whenever there is a finding; added on top of the baseline).
Textual conflicts are reported as `clean_merge: false` with the file list (git blocks those already).

Coverage: deep checks for Python (ast); removed-export check for JS/TS; the merge-result assessment and the test
run work for any language. Findings are evidence-based (file, line, text of both sides) and each one only comes
from something added by one branch that depends on something changed by the other.

Known limits: name-based matching (a same-named function elsewhere can cause a wrong "mismatch"; none in tests so
far), no dataflow, no type information, only decorators as "controls", Flask / FastAPI style routes.

## 2. Dependency auto-fix

```bash
uv run change-intel depfix --repo ../some-repo --package jinja2 \
    --stage install="uv sync" --stage test="uv run pytest -q" --stage scan="uv run pip-audit" \
    --model qwen3:8b --out-dir out/
```

Supported manifests: `requirements*.txt`, `pyproject.toml`, `package.json` (lockfiles may change when `install`
regenerates them). Steps, in a throw-away worktree (your checkout is never touched):

1. find the package, read its current version;
2. versions to try: `--to` (repeatable), else the first fixed version from OSV (only name + version are sent,
   public data) and the registry's releases, smallest upgrade first (same major, then the next majors; no
   pre-releases); a failed lookup fails closed;
3. **baseline must be green**: `install` / `build` / `test` stages run before any change. If they already fail,
   it stops (`baseline_broken`): nobody could tell what the upgrade broke;
4. per version: bump the manifest, run the stages in order (`scan*` stages run only after the bump). If a stage
   fails and `--model` is set, the model sees the failing output and the files named in it (as `<untrusted>`)
   and may return one unified diff, at most `--max-repairs` times;
5. `verified` only when every stage passes, at least one is a `test*` stage, and the final diff passes the guard.
   Result: local branch `change-intel/depfix/<pkg>-<version>`, `depfix.patch`, `PR.md` (what was verified, risk of the
   patch from the engine, tests to run), `depfix.json`. **Nothing is pushed or merged.** Exit code 0 only when verified, 4 otherwise.

**Guard (`depfix.check_diff`, code, not prompt):** existing tests cannot be edited, deleted or renamed (new test
files are allowed); no skip / xfail / ignore markers; CI workflows, `policy/`, `rules/` and scanner config /
ignore files cannot change; the manifest may only change the target package and only upward; source patches are
capped at 200 changed lines (bigger = a human decides). It is applied to every model patch and again to exactly what
gets committed. Same spirit as the main hard rule: it can add code, it can never weaken the safety net.

Known limits: the verification is only as good as the project's own tests (a project without tests gets
`no_tests_configured`); transitive-only vulnerabilities (package not in a manifest) are `not_found`; the OSV
rule takes the highest first-fixed version across advisories; install commands run in your environment, so use an
isolated one (`{worktree}` in a command is replaced by the checkout path).

## Tests

`tests/engine/test_merge_check.py` (12) and `tests/engine/test_depfix.py` (33), part of `uv run pytest`.
Not measured on real history yet. Suggested next: pairs of real branches / revert-pairs from open-source projects
as a benchmark, and a CI template that runs `merge-check` on pull requests.
