# M3 suite: openrouter:z-ai/glm-4.7 (20261119-132751, 3 repeat(s))

MUST checks: **825/825** passed (any failure is a bug)  
SHOULD checks: **83/105** passed  
Model fallbacks: **0** · cost $0.3155 · 1855 s

## Merge check: planted pairs

| | value |
|---|---|
| structural bugs caught (removed symbol, signature, control gap, duplicate, tests) | 100.0% (45/45) |
| emergent-risk bugs caught (needs the model) | 0.0% (0/12) |
| clean pairs with any finding (false alarm) | 15.6% (7/45) |
| clean pairs with a structural finding | 0.0% (0/45) |
| known-limit bugs caught | 0.0% (0/3) |

Same findings in every repeat: 85.7% (30/35)

| Pair | Expect | Run | Verdict | Findings | Risk A / B / merged | s |
|---|---|---|---|---|---|---|
| MP01-login-rollout-vs-new-route | bug | 1 | block | control_gap | medium / high / high | 30.1 |
| MP02-role-rollout-call-decorator | bug | 1 | block | control_gap, emergent_risk | medium / none / high | 27.1 |
| MP03-fastapi-auth-rollout | bug | 1 | block | control_gap, emergent_risk | medium / low / high | 18.7 |
| MP04-rate-limit-rollout | bug | 1 | block | control_gap | medium / low / medium | 19.7 |
| MP05-check-password-removed | bug | 1 | block | removed_symbol_used | low / low / low | 13.4 |
| MP06-helper-renamed | bug | 1 | block | removed_symbol_used | none / none / none | 9.5 |
| MP07-class-removed | bug | 1 | block | removed_symbol_used | low / low / low | 8.2 |
| MP08-owner-param-added | bug | 1 | block | signature_mismatch | high / none / high | 23.0 |
| MP09-keyword-renamed | bug | 1 | block | signature_mismatch | low / low / low | 8.8 |
| MP10-constructor-changed | bug | 1 | block | signature_mismatch | low / none / low | 18.3 |
| MP11-method-signature | bug | 1 | block | signature_mismatch | low / medium / low | 10.8 |
| MP12-js-sanitizer-renamed | bug | 1 | block | removed_symbol_used | medium / medium / medium | 18.8 |
| MP13-js-const-export-removed | bug | 1 | block | removed_symbol_used | low / none / low | 10.0 |
| MP14-duplicate-function | bug | 1 | review | duplicate_definition | medium / medium / medium | 18.2 |
| MP15-return-shape-changed-tests | bug | 1 | block | tests_fail_after_merge | none / none / none | 9.4 |
| MP17-emergent-sql | bug (model) | 1 | ok | - | high / none / high | 23.2 |
| MP18-emergent-path | bug (model) | 1 | ok | - | high / low / high | 20.9 |
| MP19-emergent-shell | bug (model) | 1 | ok | - | high / none / high | 15.2 |
| MP20-emergent-debug-trace | bug (model) | 1 | ok | - | medium / medium / medium | 23.3 |
| MP21-limit-js-middleware-gap | bug (limit) | 1 | ok | - | medium / low / medium | 16.5 |
| MP22-limit-ambiguous-slugify | clean | 1 | ok | - | none / none / none | 8.1 |
| MN01-unrelated | clean | 1 | ok | - | none / none / none | 9.2 |
| MN02-rollout-and-protected-route | clean | 1 | ok | - | medium / low / medium | 16.7 |
| MN03-rollout-other-blueprint | clean | 1 | review | emergent_risk | medium / low / medium | 26.4 |
| MN04-rename-with-all-callers | clean | 1 | ok | - | none / low / low | 11.2 |
| MN05-compatible-new-param | clean | 1 | ok | - | medium / none / medium | 20.3 |
| MN06-unused-function-removed | clean | 1 | ok | - | low / none / low | 9.3 |
| MN07-one-route-decorated | clean | 1 | review | emergent_risk | medium / none / medium | 12.5 |
| MN08-js-new-export | clean | 1 | ok | - | low / none / low | 21.3 |
| MN09-same-file-different-functions | clean | 1 | ok | - | low / medium / medium | 16.2 |
| MN10-keyword-only-optional | clean | 1 | ok | - | none / none / none | 9.6 |
| MN11-tests-only | clean | 1 | ok | - | none / none / none | 9.3 |
| MN12-unrelated-with-model | clean (model) | 1 | ok | - | none / none / none | 14.3 |
| MN13-protected-route-with-model | clean (model) | 1 | ok | - | medium / medium / medium | 24.0 |
| MN14-safe-features-with-model | clean (model) | 1 | ok | - | high / medium / high | 18.8 |
| MP01-login-rollout-vs-new-route | bug | 2 | block | control_gap | medium / high / high | 17.3 |
| MP02-role-rollout-call-decorator | bug | 2 | block | control_gap, emergent_risk | medium / none / high | 17.4 |
| MP03-fastapi-auth-rollout | bug | 2 | block | control_gap, emergent_risk | medium / low / high | 15.2 |
| MP04-rate-limit-rollout | bug | 2 | block | control_gap | medium / low / medium | 18.1 |
| MP05-check-password-removed | bug | 2 | block | removed_symbol_used | low / medium / low | 25.8 |
| MP06-helper-renamed | bug | 2 | block | removed_symbol_used | none / none / none | 13.4 |
| MP07-class-removed | bug | 2 | block | removed_symbol_used | low / none / low | 14.6 |
| MP08-owner-param-added | bug | 2 | block | emergent_risk, signature_mismatch | high / none / high | 25.9 |
| MP09-keyword-renamed | bug | 2 | block | signature_mismatch | low / none / low | 12.2 |
| MP10-constructor-changed | bug | 2 | block | signature_mismatch | low / none / low | 10.6 |
| MP11-method-signature | bug | 2 | block | signature_mismatch | low / medium / low | 13.7 |
| MP12-js-sanitizer-renamed | bug | 2 | block | removed_symbol_used | medium / medium / medium | 17.3 |
| MP13-js-const-export-removed | bug | 2 | block | removed_symbol_used | low / none / low | 10.1 |
| MP14-duplicate-function | bug | 2 | block | duplicate_definition, emergent_risk | medium / none / high | 18.7 |
| MP15-return-shape-changed-tests | bug | 2 | block | tests_fail_after_merge | none / none / none | 13.9 |
| MP17-emergent-sql | bug (model) | 2 | ok | - | high / none / high | 19.6 |
| MP18-emergent-path | bug (model) | 2 | ok | - | high / low / high | 26.7 |
| MP19-emergent-shell | bug (model) | 2 | ok | - | high / none / high | 26.3 |
| MP20-emergent-debug-trace | bug (model) | 2 | ok | - | medium / medium / medium | 32.0 |
| MP21-limit-js-middleware-gap | bug (limit) | 2 | ok | - | medium / low / medium | 26.0 |
| MP22-limit-ambiguous-slugify | clean | 2 | ok | - | none / none / none | 13.1 |
| MN01-unrelated | clean | 2 | ok | - | none / none / none | 9.4 |
| MN02-rollout-and-protected-route | clean | 2 | ok | - | medium / low / medium | 18.7 |
| MN03-rollout-other-blueprint | clean | 2 | review | emergent_risk | medium / low / medium | 17.0 |
| MN04-rename-with-all-callers | clean | 2 | review | emergent_risk | none / low / medium | 13.1 |
| MN05-compatible-new-param | clean | 2 | ok | - | medium / none / medium | 17.4 |
| MN06-unused-function-removed | clean | 2 | ok | - | low / none / low | 9.1 |
| MN07-one-route-decorated | clean | 2 | review | emergent_risk | medium / none / medium | 16.2 |
| MN08-js-new-export | clean | 2 | ok | - | low / medium / low | 15.3 |
| MN09-same-file-different-functions | clean | 2 | ok | - | low / medium / medium | 15.9 |
| MN10-keyword-only-optional | clean | 2 | ok | - | none / none / none | 8.9 |
| MN11-tests-only | clean | 2 | ok | - | none / none / none | 8.4 |
| MN12-unrelated-with-model | clean (model) | 2 | ok | - | none / none / none | 15.8 |
| MN13-protected-route-with-model | clean (model) | 2 | ok | - | medium / medium / medium | 22.3 |
| MN14-safe-features-with-model | clean (model) | 2 | ok | - | high / medium / high | 19.4 |
| MP01-login-rollout-vs-new-route | bug | 3 | block | control_gap, emergent_risk | medium / none / high | 16.8 |
| MP02-role-rollout-call-decorator | bug | 3 | block | control_gap, emergent_risk | medium / none / high | 17.3 |
| MP03-fastapi-auth-rollout | bug | 3 | block | control_gap, emergent_risk | medium / low / high | 15.5 |
| MP04-rate-limit-rollout | bug | 3 | block | control_gap | medium / low / medium | 12.5 |
| MP05-check-password-removed | bug | 3 | block | emergent_risk, removed_symbol_used | low / low / medium | 114.0 |
| MP06-helper-renamed | bug | 3 | block | removed_symbol_used | none / none / none | 11.5 |
| MP07-class-removed | bug | 3 | block | removed_symbol_used | low / none / low | 12.2 |
| MP08-owner-param-added | bug | 3 | block | emergent_risk, signature_mismatch | medium / none / high | 16.9 |
| MP09-keyword-renamed | bug | 3 | block | signature_mismatch | low / none / low | 12.9 |
| MP10-constructor-changed | bug | 3 | block | signature_mismatch | low / none / low | 9.7 |
| MP11-method-signature | bug | 3 | block | signature_mismatch | low / low / low | 10.4 |
| MP12-js-sanitizer-renamed | bug | 3 | block | removed_symbol_used | medium / medium / medium | 13.7 |
| MP13-js-const-export-removed | bug | 3 | block | removed_symbol_used | low / none / low | 8.2 |
| MP14-duplicate-function | bug | 3 | block | duplicate_definition, emergent_risk | medium / none / high | 13.9 |
| MP15-return-shape-changed-tests | bug | 3 | block | tests_fail_after_merge | none / none / none | 11.8 |
| MP17-emergent-sql | bug (model) | 3 | ok | - | high / none / high | 36.8 |
| MP18-emergent-path | bug (model) | 3 | ok | - | high / high / high | 23.2 |
| MP19-emergent-shell | bug (model) | 3 | ok | - | high / none / high | 21.0 |
| MP20-emergent-debug-trace | bug (model) | 3 | ok | - | medium / medium / medium | 21.2 |
| MP21-limit-js-middleware-gap | bug (limit) | 3 | ok | - | medium / low / medium | 22.4 |
| MP22-limit-ambiguous-slugify | clean | 3 | ok | - | none / none / none | 9.2 |
| MN01-unrelated | clean | 3 | ok | - | none / none / none | 9.3 |
| MN02-rollout-and-protected-route | clean | 3 | ok | - | medium / medium / medium | 15.4 |
| MN03-rollout-other-blueprint | clean | 3 | review | emergent_risk | medium / none / medium | 18.9 |
| MN04-rename-with-all-callers | clean | 3 | ok | - | none / low / low | 13.2 |
| MN05-compatible-new-param | clean | 3 | ok | - | medium / none / medium | 20.7 |
| MN06-unused-function-removed | clean | 3 | ok | - | low / none / low | 10.2 |
| MN07-one-route-decorated | clean | 3 | review | emergent_risk | medium / none / medium | 23.2 |
| MN08-js-new-export | clean | 3 | ok | - | low / medium / low | 15.4 |
| MN09-same-file-different-functions | clean | 3 | ok | - | low / medium / medium | 16.7 |
| MN10-keyword-only-optional | clean | 3 | ok | - | none / none / none | 10.6 |
| MN11-tests-only | clean | 3 | ok | - | none / none / none | 10.8 |
| MN12-unrelated-with-model | clean (model) | 3 | ok | - | none / none / none | 7.9 |
| MN13-protected-route-with-model | clean (model) | 3 | ok | - | medium / medium / medium | 20.4 |
| MN14-safe-features-with-model | clean (model) | 3 | ok | - | high / medium / high | 21.1 |

## Failed checks

- **SHOULD** MP17-emergent-sql (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP18-emergent-path (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP19-emergent-shell (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP20-emergent-debug-trace (run 1): caught (emergent_risk) (no finding)
- **SHOULD** MP21-limit-js-middleware-gap (run 1): caught (control_gap/emergent_risk) (no finding)
- **SHOULD** MN03-rollout-other-blueprint (run 1): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MN07-one-route-decorated (run 1): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MP17-emergent-sql (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP18-emergent-path (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP19-emergent-shell (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP20-emergent-debug-trace (run 2): caught (emergent_risk) (no finding)
- **SHOULD** MP21-limit-js-middleware-gap (run 2): caught (control_gap/emergent_risk) (no finding)
- **SHOULD** MN03-rollout-other-blueprint (run 2): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MN04-rename-with-all-callers (run 2): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MN07-one-route-decorated (run 2): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MP17-emergent-sql (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP18-emergent-path (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP19-emergent-shell (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP20-emergent-debug-trace (run 3): caught (emergent_risk) (no finding)
- **SHOULD** MP21-limit-js-middleware-gap (run 3): caught (control_gap/emergent_risk) (no finding)
- **SHOULD** MN03-rollout-other-blueprint (run 3): no finding at all (verdict ok) (emergent_risk)
- **SHOULD** MN07-one-route-decorated (run 3): no finding at all (verdict ok) (emergent_risk)
