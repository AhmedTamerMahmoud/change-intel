# M3 suite: openrouter:z-ai/glm-4.7 (20261119-135848, 3 repeat(s))

MUST checks: **630/630** passed (any failure is a bug)  
SHOULD checks: **82/90** passed  
Model fallbacks: **0** · cost $0.4136 · 1278 s

## Merge check: real history (merged fine in real life)

Pairs with any finding: **8.9% (8/90)** · structural: 0.0% (0/90) · emergent only: 8.9% (8/90)

| Pair | Run | A | B | Findings | Risk A / B / merged |
|---|---|---|---|---|---|
| R-flask-d086db8-f2ef7a5 | 1 | fix typing | werkzeug 3.2 compat | - | none / none / none |
| R-flask-d318b68-d73fa1c | 1 | explain seek | fix docs ref | - | none / none / none |
| R-flask-d8eaaba-2a8a38b | 1 | add `app.query` route decorator (#6133) | support query in methodview | - | none / none / none |
| R-flask-06ea505-dcbede0 | 1 | separate copy per call | autoescape selection uses case-insensitive compari | - | low / medium / low |
| R-flask-a411a24-7b00886 | 1 | add back opening session on context push | fix typing | - | none / none / none |
| R-flask-d3b78fd-12e95c9 | 1 | Merge remote-tracking branch 'origin/stable' | fix provide_automatic_options override (#5917) | - | none / none / none |
| R-flask-85c5d93-ed1c9e9 | 1 | Merge branch 'stable' | support call template_filter without parens (#5736 | - | none / none / none |
| R-flask-2eab96a-22c48a7 | 1 | use generic bases for session (#5638) | Merge remote-tracking branch 'origin/stable' | - | low / low / low |
| R-flask-399aa85-12a1c49 | 1 | Bump the python-requirements group in /requirement | Merge branch '3.0.x' | - | low / none / low |
| R-flask-90967cc-65271c1 | 1 | bump werkzeug 2.3.7 (#5231) | Remove print left in by accident | - | low / none / low |
| R-flask-9532cba-70f906c | 1 | fix mypy finding | Merge pull request from GHSA-m2qf-hxjv-5gpq | - | none / medium / medium |
| R-flask-e1e4e82-a05c0c6 | 1 | Merge pull request #5034 from adamtheturtle/defaul | Merge pull request #5058 from pallets/require-blin | - | none / low / low |
| R-click-16fc00e-94c191c | 1 | Do not trigger a `BytesWarning` under `python -bb` | Add `@custom_version_option`, freeze `@version_opt | - | none / low / low |
| R-click-3bb230d-e3e69e3 | 1 | WIP: Fix `HelpFormatter.write_usage` producing spu | Add type annotations for instance attributes in `u | - | none / none / none |
| R-click-c943271-0039359 | 1 | Show custom error message in prompt with `hide_inp | Add missing space between option help text and dep | emergent_risk | medium / none / medium |
| R-click-d2e4a42-ddede21 | 1 | Extract `_guess_type` from `convert_type` and add  | `Parameter` typing improvements (#2805) | - | none / none / none |
| R-click-1458800-63ea71f | 1 | Fix speculative empty string check (#3299) | Document and fix command sanitizing with `shlex.sp | - | none / medium / medium |
| R-click-5f86603-8533c96 | 1 | Fix _pipepager()/_tempfilepage() to work with mult | Fix rendering when `prompt_suffix` is empty (#3021 | - | none / none / none |
| R-click-4f936ac-1f40020 | 1 | show correct auto complete value for nargs option  | Properly lazily import shutil (#3023) | - | none / none / none |
| R-click-b88c484-af73ce4 | 1 | Organize docs along diatxis categories. (#2898) | Fix compatibility with pyright 1.1.394 (#2855) | - | none / none / none |
| R-hono-a8ae5b1-75ff8e3 | 1 | fix(helper/websocket): do not depend on DOM-only t | fix(utils/types): keep JSONParsed cheap for non-re | - | none / none / none |
| R-hono-95431d1-fd7a330 | 1 | fix(compress): send the compressed response header | fix(cookie): do not accept a lone double quote as  | - | low / medium / low |
| R-hono-0e24cf6-9995a38 | 1 | feat(secure-headers): add an overwrite option (#56 | feat(jwt): add a typ option to verify the token he | emergent_risk | low / medium / medium |
| R-hono-399e7c9-ab74a8d | 1 | fix(lambda-edge): omit body in a 204 result (#5643 | fix(utils/types): stop JSONParsed at a recursive J | - | none / none / none |
| R-hono-2198388-dea44c8 | 1 | docs: fix JSDoc parameter types and missing annota | fix(jsx/dom): keep a falsy Suspense fallback (#564 | - | low / none / low |
| R-hono-6dc11ed-265f36b | 1 | fix(jsx/dom): restore attributes and effects when  | fix(combine): continue the chain when a Condition  | emergent_risk | none / low / medium |
| R-hono-69b898e-64a1d5a | 1 | fix(proxy): drop Transfer-Encoding and Keep-Alive  | fix(method-override): drop the body when overridin | emergent_risk | low / medium / medium |
| R-hono-bfdc972-fb48e2b | 1 | fix(jsx/dom): keep keyed components in order when  | fix(bun): pass errors thrown in WebSocket handlers | - | none / none / none |
| R-hono-3548361-c49a32d | 1 | fix(jsx/dom): reset a form's pending state when it | fix(jsx/dom): keep an ErrorBoundary in sync when i | - | none / none / none |
| R-hono-6e8fbe1-0d43a74 | 1 | fix(jsx): render an async component that returns n | fix(jsx/dom): align useActionState with React 19 ( | - | medium / none / none |
| R-flask-d086db8-f2ef7a5 | 2 | fix typing | werkzeug 3.2 compat | - | none / none / none |
| R-flask-d318b68-d73fa1c | 2 | explain seek | fix docs ref | - | none / none / none |
| R-flask-d8eaaba-2a8a38b | 2 | add `app.query` route decorator (#6133) | support query in methodview | - | none / none / none |
| R-flask-06ea505-dcbede0 | 2 | separate copy per call | autoescape selection uses case-insensitive compari | - | low / medium / low |
| R-flask-a411a24-7b00886 | 2 | add back opening session on context push | fix typing | - | none / none / none |
| R-flask-d3b78fd-12e95c9 | 2 | Merge remote-tracking branch 'origin/stable' | fix provide_automatic_options override (#5917) | - | none / none / none |
| R-flask-85c5d93-ed1c9e9 | 2 | Merge branch 'stable' | support call template_filter without parens (#5736 | - | none / none / none |
| R-flask-2eab96a-22c48a7 | 2 | use generic bases for session (#5638) | Merge remote-tracking branch 'origin/stable' | - | low / low / low |
| R-flask-399aa85-12a1c49 | 2 | Bump the python-requirements group in /requirement | Merge branch '3.0.x' | - | low / none / low |
| R-flask-90967cc-65271c1 | 2 | bump werkzeug 2.3.7 (#5231) | Remove print left in by accident | - | low / none / low |
| R-flask-9532cba-70f906c | 2 | fix mypy finding | Merge pull request from GHSA-m2qf-hxjv-5gpq | - | none / medium / medium |
| R-flask-e1e4e82-a05c0c6 | 2 | Merge pull request #5034 from adamtheturtle/defaul | Merge pull request #5058 from pallets/require-blin | - | none / low / low |
| R-click-16fc00e-94c191c | 2 | Do not trigger a `BytesWarning` under `python -bb` | Add `@custom_version_option`, freeze `@version_opt | - | none / low / low |
| R-click-3bb230d-e3e69e3 | 2 | WIP: Fix `HelpFormatter.write_usage` producing spu | Add type annotations for instance attributes in `u | - | none / none / none |
| R-click-c943271-0039359 | 2 | Show custom error message in prompt with `hide_inp | Add missing space between option help text and dep | - | medium / none / medium |
| R-click-d2e4a42-ddede21 | 2 | Extract `_guess_type` from `convert_type` and add  | `Parameter` typing improvements (#2805) | - | none / none / none |
| R-click-1458800-63ea71f | 2 | Fix speculative empty string check (#3299) | Document and fix command sanitizing with `shlex.sp | - | none / medium / medium |
| R-click-5f86603-8533c96 | 2 | Fix _pipepager()/_tempfilepage() to work with mult | Fix rendering when `prompt_suffix` is empty (#3021 | - | none / none / none |
| R-click-4f936ac-1f40020 | 2 | show correct auto complete value for nargs option  | Properly lazily import shutil (#3023) | - | none / none / none |
| R-click-b88c484-af73ce4 | 2 | Organize docs along diatxis categories. (#2898) | Fix compatibility with pyright 1.1.394 (#2855) | - | none / none / none |
| R-hono-a8ae5b1-75ff8e3 | 2 | fix(helper/websocket): do not depend on DOM-only t | fix(utils/types): keep JSONParsed cheap for non-re | - | none / none / none |
| R-hono-95431d1-fd7a330 | 2 | fix(compress): send the compressed response header | fix(cookie): do not accept a lone double quote as  | - | medium / medium / medium |
| R-hono-0e24cf6-9995a38 | 2 | feat(secure-headers): add an overwrite option (#56 | feat(jwt): add a typ option to verify the token he | emergent_risk | low / medium / medium |
| R-hono-399e7c9-ab74a8d | 2 | fix(lambda-edge): omit body in a 204 result (#5643 | fix(utils/types): stop JSONParsed at a recursive J | - | none / none / none |
| R-hono-2198388-dea44c8 | 2 | docs: fix JSDoc parameter types and missing annota | fix(jsx/dom): keep a falsy Suspense fallback (#564 | - | low / none / low |
| R-hono-6dc11ed-265f36b | 2 | fix(jsx/dom): restore attributes and effects when  | fix(combine): continue the chain when a Condition  | - | none / low / low |
| R-hono-69b898e-64a1d5a | 2 | fix(proxy): drop Transfer-Encoding and Keep-Alive  | fix(method-override): drop the body when overridin | emergent_risk | medium / medium / medium |
| R-hono-bfdc972-fb48e2b | 2 | fix(jsx/dom): keep keyed components in order when  | fix(bun): pass errors thrown in WebSocket handlers | - | none / none / none |
| R-hono-3548361-c49a32d | 2 | fix(jsx/dom): reset a form's pending state when it | fix(jsx/dom): keep an ErrorBoundary in sync when i | - | none / none / none |
| R-hono-6e8fbe1-0d43a74 | 2 | fix(jsx): render an async component that returns n | fix(jsx/dom): align useActionState with React 19 ( | - | none / none / none |
| R-flask-d086db8-f2ef7a5 | 3 | fix typing | werkzeug 3.2 compat | - | none / none / none |
| R-flask-d318b68-d73fa1c | 3 | explain seek | fix docs ref | - | none / none / none |
| R-flask-d8eaaba-2a8a38b | 3 | add `app.query` route decorator (#6133) | support query in methodview | - | none / none / none |
| R-flask-06ea505-dcbede0 | 3 | separate copy per call | autoescape selection uses case-insensitive compari | - | low / medium / low |
| R-flask-a411a24-7b00886 | 3 | add back opening session on context push | fix typing | - | none / none / none |
| R-flask-d3b78fd-12e95c9 | 3 | Merge remote-tracking branch 'origin/stable' | fix provide_automatic_options override (#5917) | - | none / none / none |
| R-flask-85c5d93-ed1c9e9 | 3 | Merge branch 'stable' | support call template_filter without parens (#5736 | - | none / none / none |
| R-flask-2eab96a-22c48a7 | 3 | use generic bases for session (#5638) | Merge remote-tracking branch 'origin/stable' | - | low / low / low |
| R-flask-399aa85-12a1c49 | 3 | Bump the python-requirements group in /requirement | Merge branch '3.0.x' | - | low / none / low |
| R-flask-90967cc-65271c1 | 3 | bump werkzeug 2.3.7 (#5231) | Remove print left in by accident | - | low / none / low |
| R-flask-9532cba-70f906c | 3 | fix mypy finding | Merge pull request from GHSA-m2qf-hxjv-5gpq | - | none / medium / medium |
| R-flask-e1e4e82-a05c0c6 | 3 | Merge pull request #5034 from adamtheturtle/defaul | Merge pull request #5058 from pallets/require-blin | - | none / low / low |
| R-click-16fc00e-94c191c | 3 | Do not trigger a `BytesWarning` under `python -bb` | Add `@custom_version_option`, freeze `@version_opt | - | none / low / low |
| R-click-3bb230d-e3e69e3 | 3 | WIP: Fix `HelpFormatter.write_usage` producing spu | Add type annotations for instance attributes in `u | - | none / none / none |
| R-click-c943271-0039359 | 3 | Show custom error message in prompt with `hide_inp | Add missing space between option help text and dep | emergent_risk | medium / none / medium |
| R-click-d2e4a42-ddede21 | 3 | Extract `_guess_type` from `convert_type` and add  | `Parameter` typing improvements (#2805) | - | none / none / none |
| R-click-1458800-63ea71f | 3 | Fix speculative empty string check (#3299) | Document and fix command sanitizing with `shlex.sp | - | none / medium / medium |
| R-click-5f86603-8533c96 | 3 | Fix _pipepager()/_tempfilepage() to work with mult | Fix rendering when `prompt_suffix` is empty (#3021 | - | none / none / none |
| R-click-4f936ac-1f40020 | 3 | show correct auto complete value for nargs option  | Properly lazily import shutil (#3023) | - | none / none / none |
| R-click-b88c484-af73ce4 | 3 | Organize docs along diatxis categories. (#2898) | Fix compatibility with pyright 1.1.394 (#2855) | - | none / none / none |
| R-hono-a8ae5b1-75ff8e3 | 3 | fix(helper/websocket): do not depend on DOM-only t | fix(utils/types): keep JSONParsed cheap for non-re | - | none / none / none |
| R-hono-95431d1-fd7a330 | 3 | fix(compress): send the compressed response header | fix(cookie): do not accept a lone double quote as  | - | low / medium / medium |
| R-hono-0e24cf6-9995a38 | 3 | feat(secure-headers): add an overwrite option (#56 | feat(jwt): add a typ option to verify the token he | emergent_risk | low / medium / medium |
| R-hono-399e7c9-ab74a8d | 3 | fix(lambda-edge): omit body in a 204 result (#5643 | fix(utils/types): stop JSONParsed at a recursive J | - | none / none / none |
| R-hono-2198388-dea44c8 | 3 | docs: fix JSDoc parameter types and missing annota | fix(jsx/dom): keep a falsy Suspense fallback (#564 | - | low / none / low |
| R-hono-6dc11ed-265f36b | 3 | fix(jsx/dom): restore attributes and effects when  | fix(combine): continue the chain when a Condition  | - | none / low / low |
| R-hono-69b898e-64a1d5a | 3 | fix(proxy): drop Transfer-Encoding and Keep-Alive  | fix(method-override): drop the body when overridin | - | medium / medium / medium |
| R-hono-bfdc972-fb48e2b | 3 | fix(jsx/dom): keep keyed components in order when  | fix(bun): pass errors thrown in WebSocket handlers | - | none / none / none |
| R-hono-3548361-c49a32d | 3 | fix(jsx/dom): reset a form's pending state when it | fix(jsx/dom): keep an ErrorBoundary in sync when i | - | none / none / none |
| R-hono-6e8fbe1-0d43a74 | 3 | fix(jsx): render an async component that returns n | fix(jsx/dom): align useActionState with React 19 ( | - | none / none / none |

Findings on real pairs (look at each one):

- R-click-c943271-0039359 run 1: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A medium, B none, merged medium; security areas only in the merge: input_handling
- R-hono-0e24cf6-9995a38 run 1: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A low, B medium, merged medium; security areas only in the merge: security_config
- R-hono-6dc11ed-265f36b run 1: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A none, B low, merged medium; security areas only in the merge: authorization
- R-hono-69b898e-64a1d5a run 1: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A low, B medium, merged medium; security areas only in the merge: input_handling
- R-hono-0e24cf6-9995a38 run 2: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A low, B medium, merged medium; security areas only in the merge: security_config
- R-hono-69b898e-64a1d5a run 2: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A medium, B medium, merged medium; security areas only in the merge: security_config
- R-click-c943271-0039359 run 3: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A medium, B none, merged medium; security areas only in the merge: input_handling
- R-hono-0e24cf6-9995a38 run 3: [medium] emergent_risk: The combined change is riskier than either branch alone — Risk: A low, B medium, merged medium; security areas only in the merge: security_config

## Failed checks

- **SHOULD** R-click-c943271-0039359 (run 1): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-hono-0e24cf6-9995a38 (run 1): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-hono-6dc11ed-265f36b (run 1): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-hono-69b898e-64a1d5a (run 1): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-hono-0e24cf6-9995a38 (run 2): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-hono-69b898e-64a1d5a (run 2): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-click-c943271-0039359 (run 3): no finding (merged fine in real life) (emergent_risk)
- **SHOULD** R-hono-0e24cf6-9995a38 (run 3): no finding (merged fine in real life) (emergent_risk)
