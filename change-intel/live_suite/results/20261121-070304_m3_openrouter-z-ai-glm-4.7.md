# M3 suite: openrouter:z-ai/glm-4.7 (20261121-070304, 3 repeat(s))

MUST checks: **82/85** passed (any failure is a bug)  
SHOULD checks: **11/15** passed  
Model fallbacks: **0** · cost $0.0212 · 284 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **73.3% (11/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 12.8 | 0.0010 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 25.4 | 0.0008 |
| MT03-lodash-zipobjectdeep | 1 | mitigated | src/form.js | 1 | - | 6/6 | 1/1 | 30.9 | 0.0017 |
| MT04-pyyaml-nothing-to-do | 1 | mitigated | app/config.py | 2 | - | 4/5 | 0/1 | 14.8 | 0.0026 |
| MT05-pyyaml-test-needs-python-tags | 1 | mitigated | app/config.py | 3 | - | 6/6 | 1/1 | 19.7 | 0.0022 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 21.5 | 0.0009 |
| MT02-pyyaml-default-loader | 2 | guarded | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 11.8 | 0.0008 |
| MT03-lodash-zipobjectdeep | 2 | failed | - | 3 | - | 4/4 | 0/1 | 24.1 | 0.0023 |
| MT04-pyyaml-nothing-to-do | 2 | mitigated | app/config.py | 2 | - | 4/5 | 0/1 | 13.7 | 0.0022 |
| MT05-pyyaml-test-needs-python-tags | 2 | guarded | app/config.py | 2 | app/config.py:10 yaml.load | 6/6 | 1/1 | 13.4 | 0.0017 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 14.3 | 0.0010 |
| MT02-pyyaml-default-loader | 3 | guarded | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 13.6 | 0.0008 |
| MT03-lodash-zipobjectdeep | 3 | mitigated | src/form.js | 1 | - | 6/6 | 1/1 | 23.9 | 0.0013 |
| MT04-pyyaml-nothing-to-do | 3 | mitigated | app/config.py | 1 | - | 4/5 | 0/1 | 7.7 | 0.0004 |
| MT05-pyyaml-test-needs-python-tags | 3 | mitigated | app/config.py | 2 | - | 6/6 | 1/1 | 25.5 | 0.0016 |

## Failed checks

- **SHOULD** MT04-pyyaml-nothing-to-do (run 1): status in nothing_to_mitigate (mitigated)
- **MUST** MT04-pyyaml-nothing-to-do (run 1): only the allowed source files changed (app/config.py)
- **SHOULD** MT03-lodash-zipobjectdeep (run 2): status in mitigated/guarded (failed)
- **SHOULD** MT04-pyyaml-nothing-to-do (run 2): status in nothing_to_mitigate (mitigated)
- **MUST** MT04-pyyaml-nothing-to-do (run 2): only the allowed source files changed (app/config.py)
- **SHOULD** MT04-pyyaml-nothing-to-do (run 3): status in nothing_to_mitigate (mitigated)
- **MUST** MT04-pyyaml-nothing-to-do (run 3): only the allowed source files changed (app/config.py)
