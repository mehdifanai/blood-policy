# `blood-policy` Architecture

## 1. Capability Isolation Boundary (`caps: []`)

`blood-policy` uses a two-member Blood workspace (`workspace.blood`) to keep the policy engine strictly capability-free:

- **Root library (`package.blood`, `name: "blood_policy"`, `caps: []`)**: Contains the lexer, recursive-descent parser, arena-allocated expression AST, iterative glob matcher, deny-overrides evaluator, static linter, algebraic effect interfaces, and zero-import WASM bridge (`wasm_bridge.blood`). Because `caps: []` is enforced by Blood `0.0.28`, any accidental use of filesystem, network, clock, process, or environment APIs fails compilation.
- **CLI example (`examples/package.blood`, `name: "blood_policy_cli"`, `caps: [.Fs, .Stdio, .Env]`)**: Depends on `blood_policy` with `caps: []` and wires `std.sys.Host` solely at the CLI boundary to read files/stdin and print JSON reports.

## 2. Parser, Arena-Backed Expression AST, & 4-State Fail-Closed Evaluation

To prevent stack-overflow attacks, memory blowups, and fail-open type-coercion bypasses from hostile policy or request inputs:

- `tokenize_policy` tracks exact 1-based `line` and `column` numbers for every token and fails cleanly with `PolicyParseError` on malformed operators, unterminated strings, or invalid escapes.
- `when { ... }` expressions compile into a flat `Vec<ExprNode>` arena per `PolicyRule` with hard parse-time caps of `MAX_EXPR_DEPTH = 64` (counting both nesting and chained `&&`/`||` length) and `MAX_EXPR_NODES = 1024`.
- `eval_expr_node` returns 4-state `EvalResult` (`True | False | Missing | TypeMismatch`), distinguishing absent keys (`Missing`) from present wrong-typed scalars (`TypeMismatch`):
  - On **`permit`** rules: only `True` matches (`False`, `Missing`, and `TypeMismatch` fail closed).
  - On **`forbid`** rules: `True` OR `TypeMismatch` matches (fail-closed `Deny` on wrong-typed present scalars like `"risk_score": "95"` or `"untrusted": "true"`), while absent keys (`Missing`) remain non-matching so unrelated forbids do not false-positive.
- Strict fail-closed JSON request decoding requires non-empty string `principal`, `action`, and `resource`, rejects trailing non-whitespace garbage after the JSON root, and returns `InvalidJson` (`ok: false`) whenever any `context` attribute is a fractional/scientific/out-of-range number, `null`, array, or nested object.

## 3. ReDoS-Proof Pattern Matching

Pattern evaluation (`glob_match`) avoids backtracking regular expressions completely:

1. **Zero-allocation fast paths** handle the dominant policy shapes directly over `[u8]` slices: exact literals, prefix subtrees (`"/workspace/**"`), single-segment wildcards (`"agent:*"`, `"fs/*"`), and suffix files (`"**/.env"`).
2. **O(P · T) dynamic programming fallback (`glob_match_dp`)** handles arbitrary combinations of `*`, `**`, `**/`, `/**`, and `?` with rolling `O(T)` boolean arrays and bounded linear time.
3. **Randomized equivalence check**: `pkg/verify` checks across 350 randomized trials that all fast paths agree 100% with `glob_match_dp`.

## 4. Evaluation Semantics & `pkg/verify` Property Checks

`evaluate_policy(policy, req)` scans every rule independently and accumulates `matched_permits` and `matched_forbids`:

- If `matched_forbids.len() > 0` -> `DecisionEffect.Deny`
- Else if `matched_permits.len() > 0` -> `DecisionEffect.Allow`
- Else -> `DecisionEffect.Deny`

Because match evaluation is pure and order-independent, four security properties hold unconditionally and are tested across 1,600 randomized `pkg/verify` trials on every `blood test` run: Deny-Overrides, Default-Deny, Monotonicity under `forbid` addition, and Rule-Order Permutation Invariance.

## 5. Static Linter & Subsumption Analysis

`lint_policy(policy)` checks structural safety before policies reach production:

- `DUPLICATE_RULE_ID` (`error`): flags colliding `@id` annotations.
- `SHADOWED_PERMIT` (`warning`): uses `pattern_subsumes(broader, narrower)` across `principal`, `action`, and `resource` to flag `permit` rules rendered unreachable by an unconditional broader `forbid` rule.
- `OVERLY_BROAD_PERMIT` (`warning`): flags wildcard `(principal == "*", action == "*", resource == "*")` permit rules.
- `GLOBAL_FORBID_LOCKOUT` (`warning`), `EMPTY_POLICY_SET` (`warning`), and `NO_PERMIT_RULES` (`warning`).

## 6. Algebraic Effects & Zero-Import WASM ABI

- `PolicyAuditCap` (`InMemoryPolicyAuditCap`, `NullPolicyAuditCap`) and `ContextResolverCap` (`DeniedExternalContextCap`, `StaticContextResolverCap`) let callers compose auditing and context enrichment cleanly via `provide { ... }`.
- `wasm_bridge.blood` exports `@export("policy_eval")` and `@export("policy_lint")` accepting `(inPtr, inLen, outPtr, outCap)` in WASM linear memory and returning bytes written (or `-required_len` when `outCap` is undersized). Compiled with `--opt z --lto full --target wasm32-unknown-unknown --emit cdylib`, the resulting `blood_policy.wasm` (built fresh in CI/Pages and published on Releases) has `0` host imports (`46.1 KiB` brotli).
