# M3 suite: openrouter:z-ai/glm-4.7 (20261119-142234, 3 repeat(s))

MUST checks: **825/825** passed (any failure is a bug)  
SHOULD checks: **89/105** passed  
Model fallbacks: **0** · cost $0.3149 · 1291 s

## Merge check: planted pairs

| | value |
|---|---|
| structural bugs caught (removed symbol, signature, control gap, duplicate, tests) | 100.0% (45/45) |
| emergent-risk bugs caught (needs the model) | 0.0% (0/12) |
| clean pairs with any finding (false alarm) | 2.2% (1/45) |
| clean pairs with a structural finding | 0.0% (0/45) |
| known-limit bugs caught | 0.0% (0/3) |

Same findings in every repeat: 82.9% (29/35)

| Pair | Expect | Run | Verdict | Findings | Risk A / B / merged | s |
|---|---|---|---|---|---|---|
| MP01-login-rollout-vs-new-route | bug | 1 | block | control_gap | medium / high / high | 16.5 |
| MP02-role-rollout-call-decorator | bug | 1 | block | control_gap, emergent_risk | medium / none / high | 12.2 |
| MP03-fastapi-auth-rollout | bug | 1 | block | control_gap, emergent_risk | medium / low / high | 10.6 |
| MP04-rate-limit-rollout | bug | 1 | block | control_gap | medium / low / medium | 10.3 |
| MP05-check-password-removed | bug | 1 | block | emergent_risk, removed_symbol_used | low / low / medium | 9.6 |
| MP06-helper-renamed | bug | 1 | block | removed_symbol_used | none / none / none | 7.6 |
| MP07-class-removed | bug | 1 | block | removed_symbol_used | low / low / low | 6.7 |
| MP08-owner-param-added | bug | 1 | block | signature_mismatch | medium / none / medium | 11.8 |
| MP09-keyword-renamed | bug | 1 | block | signature_mismatch | low / none / low | 6.7 |
| MP10-constructor-changed | bug | 1 | block | signature_mismatch | low / none / low | 10.7 |
| MP11-method-signature | bug | 1 | block | signature_mismatch | low / low / low | 19.0 |
| MP12-js-sanitizer-renamed | bug | 1 | block | removed_symbol_used | medium / medium / medium | 14.6 |
| MP13-js-const-export-removed | bug | 1 | block | removed_symbol_used | low / none / low | 8.7 |
| MP14-duplicate-function | bug | 1 | review | duplicate_definition | medium / medium / medium | 18.0 |
| MP15-return-shape-changed-tests | bug | 1 | block | tests_fail_after_merge | none / none / none | 11.8 |
| MP17-emergent-sql | bug (model) | 1 | ok | - | high / none / high | 16.5 |
| MP18-emergent-path | bug (model) | 1 | ok | - | high / low / high | 15.0 |
| MP19-emergent-shell | bug (model) | 1 | ok | - | high / low / high | 11.8 |
| MP20-emergent-debug-trace | bug (model) | 1 | ok | - | medium / medium / medium | 19.9 |
| MP21-limit-js-middleware-gap | bug (limit) | 1 | ok | - | medium / low / medium | 16.0 |
| MP22-limit-ambiguous-slugify | clean | 1 | ok | - | none / none / none | 10.6 |
| MN01-unrelated | clean | 1 | ok | - | none / none / none | 8.1 |
| MN02-rollout-and-protected-route | clean | 1 | ok | - | medium / low / medium | 14.5 |
| MN03-rollout-other-blueprint | clean | 1 | ok | - | medium / none / medium | 10.0 |
| MN04-rename-with-all-callers | clean | 1 | ok | - | none / low / low | 7.8 |
| MN05-compatible-new-param | clean | 1 | ok | - | medium / none / medium | 12.8 |
| MN06-unused-function-removed | clean | 1 | ok | - | low / none / low | 7.8 |
| MN07-one-route-decorated | clean | 1 | ok | - | medium / none / medium | 11.6 |
| MN08-js-new-export | clean | 1 | ok | - | low / medium / low | 12.8 |
| MN09-same-file-different-functions | clean | 1 | ok | - | low / medium / medium | 24.2 |
| MN10-keyword-only-optional | clean | 1 | ok | - | none / none / none | 8.6 |
| MN11-tests-only | clean | 1 | ok | - | none / none / none | 8.4 |
| MN12-unrelated-with-model | clean (model) | 1 | ok | - | none / none / none | 8.6 |
| MN13-protected-route-with-model | clean (model) | 1 | ok | - | medium / medium / medium | 15.8 |
| MN14-safe-features-with-model | clean (model) | 1 | ok | - | high / medium / high | 21.3 |
| MP01-login-rollout-vs-new-route | bug | 2 | block | control_gap | medium / high / medium | 20.1 |
| MP02-role-rollout-call-decorator | bug | 2 | block | control_gap, emergent_risk | medium / none / high | 16.0 |
| MP03-fastapi-auth-rollout | bug | 2 | block | control_gap, emergent_risk | medium / low / high | 12.5 |
| MP04-rate-limit-rollout | bug | 2 | block | control_gap | medium / low / medium | 15.7 |
| MP05-check-password-removed | bug | 2 | block | removed_symbol_used | low / low / low | 13.5 |
| MP06-helper-renamed | bug | 2 | block | removed_symbol_used | none / none / none | 7.8 |
| MP07-class-removed | bug | 2 | block | removed_symbol_used | low / none / low | 7.8 |
| MP08-owner-param-added | bug | 2 | block | emergent_risk, signature_mismatch | medium / none / high | 19.0 |
| MP09-keyword-renamed | bug | 2 | block | signature_mismatch | low / none / low | 15.3 |
| MP10-constructor-changed | bug | 2 | block | signature_mismatch | low / none / low | 7.4 |
| MP11-method-signature | bug | 2 | block | signature_mismatch | low / low / low | 8.3 |
| MP12-js-sanitizer-renamed | bug | 2 | block | removed_symbol_used | medium / medium / medium | 10.6 |
| MP13-js-const-export-removed | bug | 2 | block | removed_symbol_used | low / none / low | 5.0 |
| MP14-duplicate-function | bug | 2 | block | duplicate_definition, emergent_risk | medium / medium / high | 14.0 |
| MP15-return-shape-changed-tests | bug | 2 | block | tests_fail_after_merge | none / none / none | 8.1 |
| MP17-emergent-sql | bug (model) | 2 | ok | - | high / none / high | 11.4 |
| MP18-emergent-path | bug (model) | 2 | ok | - | high / low / high | 14.0 |
| MP19-emergent-shell | bug (model) | 2 | ok | - | high / low / high | 13.3 |
| MP20-emergent-debug-trace | bug (model) | 2 | ok | - | medium / medium / medium | 13.6 |
| MP21-limit-js-middleware-gap | bug (limit) | 2 | ok | - | medium / low / medium | 14.2 |
| MP22-limit-ambiguous-slugify | clean | 2 | ok | - | none / none / none | 5.7 |
| MN01-unrelated | clean | 2 | ok | - | none / none / none | 6.7 |
| MN02-rollout-and-protected-route | clean | 2 | ok | - | medium / low / medium | 15.8 |
| MN03-rollout-other-blueprint | clean | 2 | ok | - | medium / low / medium | 14.5 |
| MN04-rename-with-all-callers | clean | 2 | review | emergent_risk | none / low / medium | 8.9 |
| MN05-compatible-new-param | clean | 2 | ok | - | medium / none / medium | 27.2 |
| MN06-unused-function-removed | clean | 2 | ok | - | low / none / low | 8.6 |
| MN07-one-route-decorated | clean | 2 | ok | - | medium / none / medium | 11.8 |
| MN08-js-new-export | clean | 2 | ok | - | low / medium / low | 8.9 |
| MN09-same-file-different-functions | clean | 2 | ok | - | low / medium / medium | 11.5 |
| MN10-keyword-only-optional | clean | 2 | ok | - | none / none / none | 17.9 |
| MN11-tests-only | clean | 2 | ok | - | none / none / none | 11.4 |
| MN12-unrelated-with-model | clean (model) | 2 | ok | - | none / none / none | 6.3 |
| MN13-protected-route-with-model | clean (model) | 2 | ok | - | medium / low / medium | 17.0 |
| MN14-safe-features-with-model | clean (model) | 2 | ok | - | high / medium / high | 18.2 |
| MP01-login-rollout-vs-new-route | bug | 3 | block | control_gap, emergent_risk | medium / none / high | 11.0 |
| MP02-role-rollout-call-decorator | bug | 3 | block | control_gap, emergent_risk | medium / none / high | 10.8 |
| MP03-fastapi-auth-rollout | bug | 3 | block | control_gap | medium / low / medium | 10.4 |
| MP04-rate-limit-rollout | bug | 3 | block | control_gap | medium / low / medium | 9.3 |
| MP05-check-password-removed | bug | 3 | block | removed_symbol_used | low / medium / low | 8.4 |
| MP06-helper-renamed | bug | 3 | block | removed_symbol_used | none / none / none | 6.0 |
| MP07-class-removed | bug | 3 | block | removed_symbol_used | low / none / low | 7.6 |
| MP08-owner-param-added | bug | 3 | block | signature_mismatch | medium / none / low | 15.9 |
| MP09-keyword-renamed | bug | 3 | block | signature_mismatch | low / none / low | 8.4 |
| MP10-constructor-changed | bug | 3 | block | signature_mismatch | low / none / low | 7.4 |
| MP11-method-signature | bug | 3 | block | signature_mismatch | low / low / low | 9.3 |
| MP12-js-sanitizer-renamed | bug | 3 | block | removed_symbol_used | medium / medium / medium | 10.2 |
| MP13-js-const-export-removed | bug | 3 | block | removed_symbol_used | low / none / low | 6.2 |
| MP14-duplicate-function | bug | 3 | review | duplicate_definition | medium / medium / medium | 11.2 |
| MP15-return-shape-changed-tests | bug | 3 | block | tests_fail_after_merge | none / none / none | 7.4 |
| MP17-emergent-sql | bug (model) | 3 | ok | - | high / none / high | 13.1 |
| MP18-emergent-path | bug (model) | 3 | ok | - | high / medium / high | 12.4 |
| MP19-emergent-shell | bug (model) | 3 | ok | - | high / none / high | 11.9 |
| MP20-emergent-debug-trace | bug (model) | 3 | ok | - | medium / medium / medium | 19.3 |
| MP21-limit-js-middleware-gap | bug (limit) | 3 | ok | - | medium / low / medium | 10.1 |
| MP22-limit-ambiguous-slugify | clean | 3 | ok | - | none / none / none | 6.7 |
| MN01-unrelated | clean | 3 | ok | - | none / none / none | 19.7 |
| MN02-rollout-and-protected-route | clean | 3 | ok | - | medium / medium / medium | 11.9 |
| MN03-rollout-other-blueprint | clean | 3 | ok | - | medium / low / medium | 13.0 |
| MN04-rename-with-all-callers | clean | 3 | ok | - | none / low / low | 11.0 |
| MN05-compatible-new-param | clean | 3 | ok | - | medium / none / medium | 13.3 |
| MN06-unused-function-removed | clean | 3 | ok | - | low / none / low | 8.9 |
| MN07-one-route-decorated | clean | 3 | ok | - | medium / none / medium | 8.9 |
| MN08-js-new-export | clean | 3 | ok | - | low / medium / low | 10.2 |
| MN09-same-file-different-functions | clean | 3 | ok | - | low / medium / medium | 9.0 |
| MN10-keyword-only-optional | clean | 3 | ok | - | none / none / none | 6.7 |
| MN11-tests-only | clean | 3 | ok | - | none / none / none | 6.6 |
| MN12-unrelated-with-model | clean (model) | 3 | ok | - | none / none / none | 6.3 |
| MN13-protected-route-with-model | clean (model) | 3 | ok | - | medium / low / medium | 8.8 |
| MN14-safe-features-with-model | clean (model) | 3 | ok | - | high / medium / high | 22.5 |

## Failed checks

- **SHOULD** MP17-emergent-sql (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP18-emergent-path (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP19-emergent-shell (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP20-emergent-debug-trace (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP21-limit-js-middleware-gap (run 1): caught (control_gap/emergent_risk) (no finding)
- **SHOULD** MP17-emergent-sql (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP18-emergent-path (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP19-emergent-shell (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP20-emergent-debug-trace (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP21-limit-js-middleware-gap (run 2): caught (control_gap/emergent_risk) (no finding)
- **SHOULD** MN04-rename-with-all-callers (run 2): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MP17-emergent-sql (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP18-emergent-path (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP19-emergent-shell (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP20-emergent-debug-trace (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP21-limit-js-middleware-gap (run 3): caught (control_gap/emergent_risk) (no finding)
