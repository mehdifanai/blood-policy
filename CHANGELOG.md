# Changelog

All notable changes to `blood-policy` are documented in this file.

## [0.9.1] - 2026-12-31

### Changed
- Removed committed `docs/blood_policy.wasm` from git history going forward and ignored `.blood-db/` and `*.wasm` in `.gitignore` so no compiled binaries live in the source tree.
- Rebuilt and verified `blood_policy.wasm` fresh from source during GitHub Pages deployment (`_site/blood_policy.wasm`), CI (`$RUNNER_TEMP/blood_policy.wasm`), and Release builds.
- Unified `.github/workflows/release.yml` into a SHA-pinned two-job release pipeline publishing `linux-x64`, `macos-arm64`, `blood_policy.wasm`, and per-platform `SHA256SUMS` files directly to GitHub Releases.
- Added standard status badges (`Release`, `Blood 0.0.28`, `CI`, `Blood Scan`, `WASM 0 host imports`, `MIT`) to `README.md` and updated build/prose references to `blood_policy.wasm`.

## [0.9.0] - 2026-12-31

### Added
- **Pure-Blood zero-capability core (`caps: []`, Blood `0.0.28`):**
  - Cedar-inspired policy lexer and recursive-descent parser with `//` comments, `@id("...")` annotations, `permit`/`forbid` rules, scope matchers (`principal`, `action`, `resource`), `when { ... }` predicates (`==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `starts_with`, `&&`, `||`, `!`), hard AST depth/node caps (`64` depth, `1024` nodes), and 1-based line/column `PolicyParseError` diagnostics.
  - Strict 4-state (`True | False | Missing | TypeMismatch`) fail-closed `when` evaluation (`permit` requires `True`; `forbid` triggers on `True` OR `TypeMismatch` so wrong-typed scalars like `"risk_score": "95"` or `"untrusted": "true"` never bypass forbids, while absent keys remain `Missing`), paired with strict fail-closed JSON decoding rejecting fractional/out-of-range numbers, `null`, arrays, nested objects, empty `principal`/`action`/`resource`, and trailing garbage.
  - ReDoS-proof iterative O(P·T) glob matcher with zero-allocation fast paths for exact literals, `<lit>/**`, `<lit>*`, and `**/<lit>`.
  - Deterministic deny-overrides evaluator (`evaluate_policy`) returning `DecisionReport` with `Allow | Deny`, `matched_permits`, `matched_forbids`, `reason`, and `rules_evaluated`.
  - Static policy linter (`lint_policy`) detecting `EMPTY_POLICY_SET`, `NO_PERMIT_RULES`, `DUPLICATE_RULE_ID`, `SHADOWED_PERMIT`, `OVERLY_BROAD_PERMIT`, and `GLOBAL_FORBID_LOCKOUT`.
  - Compile-time algebraic effects `PolicyAuditCap` (`InMemoryPolicyAuditCap`, `NullPolicyAuditCap`) and `ContextResolverCap` (`DeniedExternalContextCap`, `StaticContextResolverCap`).
  - Built-in `blood-acp` Agent Tool-Firewall preset covering `FsReadCap`, `FsWriteCap`, and `TerminalCap` (strict `/workspace` boundary + `cwd` traversal forbid).
- **Randomized `pkg/verify` security property checks & test suite (`33/33` tests, `2,250` property trials):**
  - Deny-Overrides, Default-Deny, Forbid Monotonicity, Rule-Order Permutation Invariance, Prefix Isolation, and Glob Fast-Path Equivalence, plus regression tests for fail-closed permit/forbid type-mismatch handling, strict JSON context validation, AST bounds, and `cwd` traversal isolation.
- **Zero-import WebAssembly (`docs/blood_policy.wasm`):**
  - Exports `policy_eval` and `policy_lint` with `0` host imports (`135.2 KiB` raw, `55.6 KiB` gzip, `46.1 KiB` brotli).
- **Runnable CLI (`examples/policy_cli.blood` in isolated workspace member `examples/package.blood`)** with `eval`, `eval-stdin`, `lint`, `preset`, and `bench` subcommands.
- **Fair peer benchmarks (`bench/`)** comparing Blood Native, Blood WASM, Node.js (`peer_node.mjs`), and Python (`peer_py.py`) on the identical 25-rule policy.
- **Interactive Browser Playground (`docs/`)** with live `policy_eval` & `policy_lint`, 5 presets, decision trace ledger, live browser benchmark, and Dark/Light themes.
