# M3 suite: openrouter:z-ai/glm-4.7 (20261121-080705, 3 repeat(s))

MUST checks: **81/81** passed (any failure is a bug)  
SHOULD checks: **15/15** passed  
Model fallbacks: **0** · cost $0.0158 · 300 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **100.0% (15/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 31.9 | 0.0010 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 13.1 | 0.0008 |
| MT03-lodash-zipobjectdeep | 1 | mitigated | src/form.js | 1 | - | 6/6 | 1/1 | 28.0 | 0.0017 |
| MT04-pyyaml-nothing-to-do | 1 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 4.8 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 1 | guarded | app/config.py | 2 | app/config.py:10 yaml.load | 6/6 | 1/1 | 30.7 | 0.0017 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 18.8 | 0.0009 |
| MT02-pyyaml-default-loader | 2 | guarded | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 19.1 | 0.0009 |
| MT03-lodash-zipobjectdeep | 2 | mitigated | src/form.js | 1 | - | 6/6 | 1/1 | 23.9 | 0.0017 |
| MT04-pyyaml-nothing-to-do | 2 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 8.3 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 2 | guarded | app/config.py | 2 | app/config.py:10 yaml.load | 6/6 | 1/1 | 22.8 | 0.0018 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 21.7 | 0.0009 |
| MT02-pyyaml-default-loader | 3 | guarded | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 17.2 | 0.0008 |
| MT03-lodash-zipobjectdeep | 3 | mitigated | src/form.js | 1 | - | 6/6 | 1/1 | 24.4 | 0.0014 |
| MT04-pyyaml-nothing-to-do | 3 | nothing_to_mitigate | - | 0 | - | 3/3 | 1/1 | 4.9 | 0.0002 |
| MT05-pyyaml-test-needs-python-tags | 3 | guarded | app/config.py | 2 | app/config.py:10 yaml.load | 6/6 | 1/1 | 19.0 | 0.0017 |

