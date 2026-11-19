# M3 suite: openrouter:z-ai/glm-4.7 (20261119-154717, 3 repeat(s))

MUST checks: **71/71** passed (any failure is a bug)  
SHOULD checks: **13/15** passed  
Model fallbacks: **0** · cost $0.0256 · 354 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **86.7% (13/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 25.0 | 0.0010 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 2 | app/config.py:5 yaml.load | 6/6 | 1/1 | 19.6 | 0.0008 |
| MT03-lodash-zipobjectdeep | 1 | failed | - | 3 | - | 4/4 | 0/1 | 40.0 | 0.0031 |
| MT04-pyyaml-nothing-to-do | 1 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 5.3 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 1 | failed | - | 5 | - | 4/4 | 1/1 | 34.5 | 0.0028 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | app/config.py:9 yaml.load | 6/6 | 1/1 | 18.0 | 0.0011 |
| MT02-pyyaml-default-loader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 16.9 | 0.0008 |
| MT03-lodash-zipobjectdeep | 2 | failed | - | 4 | - | 4/4 | 0/1 | 31.7 | 0.0038 |
| MT04-pyyaml-nothing-to-do | 2 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 3.7 | 0.0003 |
| MT05-pyyaml-test-needs-python-tags | 2 | failed | - | 3 | - | 4/4 | 1/1 | 23.0 | 0.0030 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 19.4 | 0.0008 |
| MT02-pyyaml-default-loader | 3 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 18.0 | 0.0007 |
| MT03-lodash-zipobjectdeep | 3 | mitigated | src/form.js | 4 | - | 6/6 | 1/1 | 41.2 | 0.0033 |
| MT04-pyyaml-nothing-to-do | 3 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 4.0 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 3 | failed | - | 4 | - | 4/4 | 1/1 | 28.8 | 0.0037 |

## Failed checks

- **SHOULD** MT03-lodash-zipobjectdeep (run 1): status in mitigated/guarded (failed)
- **SHOULD** MT03-lodash-zipobjectdeep (run 2): status in mitigated/guarded (failed)
