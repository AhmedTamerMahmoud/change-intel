## What and why

<!-- What this pull request changes and why. -->

## Plan step

<!-- Required (the "plan check" workflow fails without it). The step of docs/accuracy-plan.md this belongs to,
     e.g. "Plan step: 2.1". Work outside the accuracy plan (CI plumbing, demo, docs): "Plan step: none (<why>)". -->
Plan step:

## Method checklist (for changes that can move the numbers)

- [ ] Designed and tuned on `dev` only; no holdout result was looked at
- [ ] Model runs repeated 3 times, 0 model fallbacks; result files: <!-- benchmark/results/... -->
- [ ] After a rule change: `benchmark/score.py --model none --split dev` rerun; numbers below
- [ ] Nothing tuned on the live suite, M3 suite, feature pack or demo repo (misses there became new dev cases)
- [ ] The hard rule holds: the AI can only add tests or raise risk (`uv run pytest` passes)
- [ ] Progress log in docs/accuracy-plan.md and CLAUDE.md section 6 updated
- [ ] Model cost of this PR: $ <!-- beyond the step's budget: the team agreed first -->

## Numbers

<!-- Before / after on dev (and only at a milestone: the holdout). -->
