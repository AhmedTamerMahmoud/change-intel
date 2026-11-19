# M3 suite: openrouter:z-ai/glm-4.7 (20261119-152520, 3 repeat(s))

MUST checks: **77/77** passed (any failure is a bug)  
SHOULD checks: **14/15** passed  
Model fallbacks: **0** · cost $0.0222 · 333 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **93.3% (14/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 20.9 | 0.0010 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 19.6 | 0.0009 |
| MT03-lodash-zipobjectdeep | 1 | mitigated | src/form.js | 3 | - | 6/6 | 1/1 | 29.5 | 0.0031 |
| MT04-pyyaml-nothing-to-do | 1 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 4.0 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 1 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 24.6 | 0.0023 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 17.5 | 0.0008 |
| MT02-pyyaml-default-loader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 16.2 | 0.0008 |
| MT03-lodash-zipobjectdeep | 2 | mitigated | src/form.js | 3 | - | 6/6 | 1/1 | 35.6 | 0.0022 |
| MT04-pyyaml-nothing-to-do | 2 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 4.0 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 2 | mitigated | app/config.py | 3 | app/config.py:15 yaml.load | 6/6 | 1/1 | 26.6 | 0.0032 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | app/config.py:12 yaml.load | 6/6 | 1/1 | 17.2 | 0.0011 |
| MT02-pyyaml-default-loader | 3 | mitigated | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 17.1 | 0.0008 |
| MT03-lodash-zipobjectdeep | 3 | failed | - | 4 | - | 4/4 | 0/1 | 45.8 | 0.0030 |
| MT04-pyyaml-nothing-to-do | 3 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 6.0 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 3 | failed | - | 3 | - | 4/4 | 1/1 | 21.6 | 0.0024 |

## Failed checks

- **SHOULD** MT03-lodash-zipobjectdeep (run 3): status in mitigated/guarded (failed)
