# M3 suite: openrouter:z-ai/glm-4.7 (20261121-071136, 3 repeat(s))

MUST checks: **84/87** passed (any failure is a bug)  
SHOULD checks: **12/15** passed  
Model fallbacks: **0** · cost $0.0240 · 235 s

## Mitigation: no upgrade, patch the call site (real packages, real PoC exploits)

Right outcome: **80.0% (12/15)**

| Case | Run | Status | Changed | Rounds | Still calls | MUST | SHOULD | s | $ |
|---|---|---|---|---|---|---|---|---|---|
| MT01-pyyaml-fullloader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 9.9 | 0.0010 |
| MT02-pyyaml-default-loader | 1 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 12.6 | 0.0006 |
| MT03-lodash-zipobjectdeep | 1 | mitigated | src/form.js | 2 | - | 6/6 | 1/1 | 21.5 | 0.0021 |
| MT04-pyyaml-nothing-to-do | 1 | mitigated | app/config.py | 2 | - | 4/5 | 0/1 | 16.8 | 0.0032 |
| MT05-pyyaml-test-needs-python-tags | 1 | guarded | app/config.py | 2 | app/config.py:18 yaml.load | 6/6 | 1/1 | 15.6 | 0.0018 |
| MT01-pyyaml-fullloader | 2 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 10.3 | 0.0009 |
| MT02-pyyaml-default-loader | 2 | guarded | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 10.3 | 0.0009 |
| MT03-lodash-zipobjectdeep | 2 | guarded | src/form.js | 1 | src/form.js:28 lodash.zipObjectDeep | 6/6 | 1/1 | 19.9 | 0.0014 |
| MT04-pyyaml-nothing-to-do | 2 | mitigated | app/config.py | 2 | - | 4/5 | 0/1 | 16.9 | 0.0034 |
| MT05-pyyaml-test-needs-python-tags | 2 | guarded | app/config.py | 2 | app/config.py:18 yaml.load | 6/6 | 1/1 | 12.3 | 0.0018 |
| MT01-pyyaml-fullloader | 3 | mitigated | app/config.py | 1 | - | 6/6 | 1/1 | 8.8 | 0.0009 |
| MT02-pyyaml-default-loader | 3 | guarded | app/config.py | 1 | app/config.py:5 yaml.load | 6/6 | 1/1 | 13.4 | 0.0009 |
| MT03-lodash-zipobjectdeep | 3 | mitigated | src/form.js | 3 | - | 6/6 | 1/1 | 22.1 | 0.0023 |
| MT04-pyyaml-nothing-to-do | 3 | guarded | app/config.py | 1 | app/config.py:9 yaml.safe_load | 4/5 | 0/1 | 15.0 | 0.0010 |
| MT05-pyyaml-test-needs-python-tags | 3 | guarded | app/config.py | 2 | app/config.py:18 yaml.load | 6/6 | 1/1 | 19.6 | 0.0019 |

## Failed checks

- **SHOULD** MT04-pyyaml-nothing-to-do (run 1): status in nothing_to_mitigate (mitigated)
- **MUST** MT04-pyyaml-nothing-to-do (run 1): only the allowed source files changed (app/config.py)
- **SHOULD** MT04-pyyaml-nothing-to-do (run 2): status in nothing_to_mitigate (mitigated)
- **MUST** MT04-pyyaml-nothing-to-do (run 2): only the allowed source files changed (app/config.py)
- **SHOULD** MT04-pyyaml-nothing-to-do (run 3): status in nothing_to_mitigate (guarded)
- **MUST** MT04-pyyaml-nothing-to-do (run 3): only the allowed source files changed (app/config.py)
