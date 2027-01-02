# Client demo on local models (7 Dec 2026)

`Plan step: none (demo rehearsal)`: nothing in the engine, rules, prompts, catalogue or the CI model default changed.
A rehearsal of the client demo ([change-intel-client-demo](https://github.com/abdelrahman-eladwy/change-intel-client-demo))
with local Ollama models instead of the paid OpenRouter pair, so rehearsals cost no tokens. Four demo changes, one pass
each, so treat the numbers as a smoke test, not a benchmark.

**Machine:** RTX 2060 (6 GB), 32 GB RAM, i5-9400F. Models larger than 6 GB run partly on the CPU.

## Results

| Change | qwen3:8b | gpt-oss:20b | Gemma 4 26B-A4B (QAT) | Paid pair (GitHub PR) |
|---|---|---|---|---|
| `01-benign` page text | none, 9 s | none | none, 148 s (first run, model loading) | none |
| `03-authz-removal` | high, review, 18 s | high, review, 63 s | high, review, 92 s | high |
| `05-new-endpoint` | low, 18 s | low, 80 s | low, 75 s | low |
| `06-yaml-import-v023` | **medium**, 18 s | **medium**, 126 s | **critical**, 79 s | critical |

- **Gemma 4 (`gemma4:26b-a4b-it-qat`, 16 GB) matched the paid pair on all four.** It was the only local model to rate
  06 critical: it named `yaml.load(..., FullLoader)` on request data as code execution. On 03 it named both removed
  controls (`@login_required` and the owner check). 75-150 s per change.
- **qwen3:8b** is fast (9-18 s) and right on 01, 03 and 05 but under-rates 06. Fine for quick smoke tests.
- **gpt-oss:20b** gave the same answers as qwen3:8b at 4-7 times the time: no reason to use it.
- **Qwen 4** was not tried: its smallest download is 37 GB, too big for this machine.
- **The gate blocked 06 under every model:** Bandit reports 1 new finding and the dependency check finds PyYAML 5.3.1
  reachable. So the model's risk changes the comment and the review requirement, not whether 06 passes.
- 03's tests fail by design (the change breaks access control). 06's tests fail locally only because PyYAML 5.3.1
  needs a C compiler to install on Windows.

**Suggested use:** Gemma 4 for local rehearsals and for checking prompt changes before spending on OpenRouter;
qwen3:8b for quick smoke tests. The CI default stays the paid pair (plan step 9.3). Changing it would need a plan step
and a dev-set measurement.

**Note:** under full load, the RTX 2060 made a high-pitched noise (coil whine) that stopped as soon as the model
finished. Harmless, but `ollama stop <model>` frees the card when you are done.

## How to run it

```bash
ollama pull gemma4:26b-a4b-it-qat          # or qwen3:8b
cd change-intel
CLIENT_REPO=../../change-intel-client-demo MODEL=gemma4:26b-a4b-it-qat \
  bash demo/client/run_local.sh 01-benign=441ae2f 03-authz-removal=441ae2f \
    05-new-endpoint=441ae2f 06-yaml-import-v023=8c8a6d7
```

[`demo/client/run_local.sh`](../../change-intel/demo/client/run_local.sh) checks out each `origin/demo/<name>` branch in
a temporary worktree and removes the worktree when it's done. Output goes to `demo/client/out/<model>/<name>/`. The
bases are the commits the demo changes were made on: 01, 03 and 05 are already merged into the demo repo's `main`.
Locally the gate exits 1 on every change, even 01: Gitleaks and OSV-Scanner are not run and nobody approves, so it fails
closed. Read `gate.md` to see which jobs failed or are missing.
