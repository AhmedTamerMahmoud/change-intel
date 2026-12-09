#!/usr/bin/env bash
# Rehearse the client demo locally with a local Ollama model (no OpenRouter, no token spend):
# assess, decide, the app's tests, Bandit, change-intel's dependency check, the gate and the PR comment.
# Gitleaks and OSV-Scanner are reported as "not run locally"; human review as "not approved".
#
# Usage (from anywhere, Git Bash or Linux):
#   CLIENT_REPO=../change-intel-client-demo MODEL=gemma4:26b-a4b-it-qat \
#     bash change-intel/demo/client/run_local.sh 01-benign=441ae2f 03-authz-removal=441ae2f \
#       05-new-endpoint=441ae2f 06-yaml-import-v023=8c8a6d7
# Each argument is <demo branch name>=<base commit>; the head is origin/demo/<name>.
# Output: $OUT/<model>/<name>/ (assessment.json, gate.md, comment.md, meta.json, logs, deps/).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
E="$(cd "$HERE/../.." && pwd)"                      # the change-intel engine project
CI="$E/ci"
CLIENT_REPO="$(cd "${CLIENT_REPO:?set CLIENT_REPO to a clone of change-intel-client-demo}" && pwd)"
CAT="$CLIENT_REPO/.change-intel/catalogue.toml"      # the base branch's catalogue
MODEL="${MODEL:-qwen3:8b}"
OUT="${OUT:-$E/demo/client/out}"
WORK="${WORK:-$OUT/worktrees}"
export PYTHONIOENCODING=utf-8
git -C "$CLIENT_REPO" fetch -q origin

st() { [ "$1" = 0 ] && echo success || echo failure; }

for arg in "$@"; do
  b="${arg%%=*}"; base_ref="${arg#*=}"
  W="$WORK/$b"; O="$OUT/${MODEL//:/-}/$b"; R="$O/results"
  rm -rf "$O"; mkdir -p "$R" "$WORK"
  git -C "$CLIENT_REPO" worktree remove --force "$W" 2>/dev/null
  git -C "$CLIENT_REPO" worktree add -q --detach "$W" "origin/demo/$b" || { echo "no branch demo/$b"; continue; }
  base=$(git -C "$W" rev-parse "$base_ref")
  echo "=================== $b (base ${base:0:7}, model $MODEL)"
  t0=$(date +%s)
  uv run --project "$E" --frozen change-intel assess --repo "$W" --base "$base" --head HEAD --model "$MODEL" \
    --out "$O/assessment.json" --summary "$O/summary.md" --meta "$O/meta.json" > "$O/assess.log" 2>&1
  echo "assess exit $? in $(( $(date +%s) - t0 )) s"
  uv run --project "$E" --frozen python "$CI/decide.py" --catalogue "$CAT" --assessment "$O/assessment.json" \
    --out "$O/decision.json" --summary "$O/decision.md" > /dev/null 2>&1; dec=$?
  git -C "$W" -c core.quotePath=false diff -U0 -M --no-color --no-ext-diff "$base" HEAD > "$O/changes.diff"

  # the client's jobs
  (cd "$W" && uv run --no-project --python 3.12 --with-requirements requirements.txt --with pytest==8.4.2 \
     python -m pytest -q tests > "$O/tests.log" 2>&1); tests=$?
  mkdir -p "$R/change-intel-result-bandit"
  (cd "$W" && uvx -q --from "bandit[sarif]==1.9.4" bandit -q -r . -x ./tests -f sarif \
     -o "$R/change-intel-result-bandit/bandit.sarif" > "$O/bandit.log" 2>&1); bandit=$?
  uv run --project "$E" --frozen python "$CI/run_deps.py" --repo "$W" --base "$base" \
    --head "$(git -C "$W" rev-parse HEAD)" --out-dir "$O/deps" --engine-dir "$E" > "$O/deps.log" 2>&1; deps=$?

  needs=$(printf '{"decide":{"result":"%s"},"tests":{"result":"%s"},"bandit":{"result":"%s"},"gitleaks":{"result":"not run locally"},"osv":{"result":"not run locally"},"change-intel-deps":{"result":"%s"},"human-review":{"result":"not approved"}}' \
    "$(st $dec)" "$(st $tests)" "$(st $bandit)" "$(st $deps)")
  uv run --project "$E" --frozen python "$CI/client_gate.py" --catalogue "$CAT" --assessment "$O/assessment.json" \
    --results "$R" --needs-json "$needs" --diff "$O/changes.diff" --check "change-intel-deps=$O/deps/dependencies.json" \
    > "$O/gate.md" 2>&1; gate=$?
  needs_final=$(echo "$needs" | sed "s/}\$/,\"gate\":{\"result\":\"$(st $gate)\"}}/")
  uv run --project "$E" --frozen python "$CI/client_comment.py" --catalogue "$CAT" --assessment "$O/assessment.json" \
    --needs-json "$needs_final" --results "$R" --diff "$O/changes.diff" \
    --check "change-intel-deps=$O/deps/dependencies.json" --out "$O/comment.md" > /dev/null 2>&1
  python - "$O/assessment.json" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1], encoding="utf-8"))
print("risk", a.get("risk_level"), "| review", a.get("human_review"), "| categories",
      [c.get("name") if isinstance(c, dict) else c for c in a.get("categories", [])])
EOF
  echo "decide=$dec tests=$tests bandit=$bandit deps=$deps gate=$gate"
  git -C "$CLIENT_REPO" worktree remove --force "$W"
done
