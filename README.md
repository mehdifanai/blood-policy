<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
    <img alt="blood-policy — Declarative Policy-as-Code & AI Agent Tool Firewall in Blood" src="docs/assets/logo-dark.svg" width="430" />
  </picture>
</p>

<p align="center">
  <strong>Zero-capability (<code>caps: []</code>) Cedar-inspired Policy-as-Code &amp; AI Agent Tool-Firewall engine in pure Blood (<code>v0.0.28</code>).</strong><br />
  Strict default-deny · Explicit <code>forbid</code>-overrides-<code>permit</code> · 4-state fail-closed logic · Static shadowing linter · Randomized <code>pkg/verify</code> security property checks · 0-import WASM.
</p>

<p align="center">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/Release-v0.9.1-c81634" alt="Release v0.9.1" /></a>
  <a href="https://blood-lang.org"><img src="https://img.shields.io/badge/Blood-0.0.28-c81634" alt="Blood 0.0.28" /></a>
  <a href="https://github.com/mehdifanai/blood-policy/actions/workflows/ci.yml"><img src="https://github.com/mehdifanai/blood-policy/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="https://github.com/mehdifanai/blood-policy/actions/workflows/blood-scan.yml"><img src="https://github.com/mehdifanai/blood-policy/actions/workflows/blood-scan.yml/badge.svg?branch=main" alt="Blood Scan" /></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/WASM-0_host_imports-141312?labelColor=c81634" alt="Zero-import WASM" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-141312" alt="MIT License" /></a>
</p>

---

## Why `blood-policy`?

AI coding agents and multi-tenant services execute high-privilege tool calls (`fs/read_text_file`, `fs/write_text_file`, `terminal/create`). Evaluating authorization rules inside a **zero-capability** Blood library (`caps: []`) guarantees at compile time that the policy engine cannot read files, open sockets, inspect environment variables, or leak secrets—even when evaluating untrusted policies or request contexts.

| Property | `blood-policy` v0.9.1 |
|---|---|
| **Host capabilities** | `caps: []` (enforced by Blood compiler; CLI isolated in `examples/`) |
| **Evaluation semantics** | Deterministic default-deny + explicit `forbid`-overrides-`permit` + 4-state (`True \| False \| Missing \| TypeMismatch`) fail-closed `when` logic |
| **Native throughput (25 rules)** | **1.32M evals/s** Forbid (`739 ns`) · **1.22M evals/s** Allow (`778 ns`) · **4.4 MiB RSS** |
| **Peer speedup (Windows x64)** | **3.4×** faster than Node.js v24 · **22–23×** faster than Python 3.15 |
| **Property checks (`pkg/verify`)** | **6 randomized security property checks** across **2,250 trials** (`33/33` tests green) |
| **WebAssembly artifact** | **46.1 KiB brotli** (`55.6 KiB` gzip · `135.2 KiB` raw) · **`0` host imports** |
| **Static linter** | Detects duplicate `@id`s, shadowed/unreachable permits, overly broad wildcards, lockouts, empty sets |

## Declarative Policy Language

```text
// Built-in blood-acp Agent Tool-Firewall preset excerpt
@id("allow-fs-read-workspace")
permit (
  principal == "agent:*",
  action == "fs/read_text_file",
  resource == "/workspace/**"
);

@id("allow-fs-write-workspace")
permit (
  principal == "agent:*",
  action == "fs/write_text_file",
  resource == "/workspace/**"
) when {
  !context.readonly && context.bytes <= 65536
};

@id("allow-terminal-blood")
permit (
  principal == "agent:*",
  action == "terminal/create",
  resource == "blood"
) when {
  context.cwd == "/workspace" || context.cwd starts_with "/workspace/"
};

@id("forbid-dotenv-secrets")
forbid (
  principal == "*",
  action == "fs/*",
  resource == "**/.env"
);

@id("forbid-terminal-cwd-traversal")
forbid (
  principal == "*",
  action == "terminal/*",
  resource == "*"
) when {
  context.cwd contains ".."
};
```

**Supported features:**
- Comments (`// ...`), `@id("rule-name")` annotations, `permit` and `forbid` rules
- Scope matchers on `principal`, `action`, `resource`: exact strings, `*`, `**`, `**/`, `/**`, `?` (ReDoS-proof O(P·T) DP with zero-allocation fast paths)
- `when { ... }` condition expressions: `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `starts_with` (both infix and `.contains(...)` / `.starts_with(...)` method syntax), `&&`, `||`, `!`, parentheses, exact 64-bit integers (fractional JSON floats never truncate to `i64`), booleans, and dotted `context.*` attributes
- Strict 4-state (`True | False | Missing | TypeMismatch`) fail-closed evaluation: `permit` matches only on `True`, while `forbid` triggers on `True` OR `TypeMismatch` (so wrong-typed present scalars like `"risk_score": "95"` or `"untrusted": "true"` can never bypass a `forbid` rule, while absent keys remain `Missing` and do not falsely fire unrelated forbids)
- Strict fail-closed JSON request decoding rejecting missing/empty `principal`/`action`/`resource`, fractional/out-of-range numbers, `null`, arrays, nested objects in `context`, and trailing non-whitespace garbage
- Hard parse-time AST caps (`MAX_EXPR_DEPTH = 64`, `MAX_EXPR_NODES = 1024`) with 1-based `line` / `column` `PolicyParseError` diagnostics

## Compile-Time Algebraic Effects

`blood-policy` models decision auditing and external attribute lookup as pure algebraic effects without introducing any host capability into `package.blood`:

- `service PolicyAuditCap` — records every `DecisionReport` trace; ships with zero-I/O `InMemoryPolicyAuditCap` and `NullPolicyAuditCap`.
- `service ContextResolverCap` — enriches missing attributes on demand; ships with fail-closed `DeniedExternalContextCap` and deterministic `StaticContextResolverCap`.

```blood
provide { blood_policy.InMemoryPolicyAuditCap } {
    let pol = blood_policy.blood_acp_firewall_policy()?
    let report = blood_policy.evaluate_policy_audited(pol, req)
    let trace = blood_policy.PolicyAuditCap.snapshot()
}
```

## Randomized `pkg/verify` Security Property Checks

Every `blood test --release` run executes 33 tests including 6 randomized `pkg/verify` security property checks (`2,250` total trials):

1. **Deny-Overrides Property (400 trials):** Any matching `forbid` rule always forces `Deny`, regardless of how many `permit` rules match.
2. **Default-Deny Property (400 trials):** If zero `permit` rules match, `evaluate_policy` always returns `Deny`.
3. **Forbid Monotonicity (400 trials):** Appending any `forbid` rule to any policy set never flips a `Deny` into an `Allow`.
4. **Rule-Order Permutation Invariance (400 trials):** Reversing or Fisher-Yates shuffling rules always yields the identical `Allow | Deny` decision and match counts.
5. **Prefix Isolation (300 trials):** `/workspace/**` matches `/workspace/...` and never matches sibling `/workspace-evil/...`.
6. **Glob Fast-Path Equivalence (350 trials):** Zero-allocation glob fast paths match the general ReDoS-proof DP matcher on every case.

## Benchmarks (Windows x64, 25-Rule Agent Firewall)

<p align="center">
  <img src="docs/assets/benchmarks.svg" alt="blood-policy v0.9.0 benchmarks" width="900" />
</p>

| Engine (25 rules, pre-parsed AST) | Allow | Forbid-Override | Speedup (Allow / Forbid) |
|---|---:|---:|---:|
| **Blood Native (`-O3 --lto full`)** | **0.82 µs** (1.22M/s) | **0.75 µs** (1.32M/s) | **1.00× / 1.00×** |
| **Node.js Peer (`v24.24.0`)** | 2.79 µs (358k/s) | 2.54 µs (393k/s) | **3.39× / 3.37× faster** |
| **Python Peer (`3.15.3`)** | 18.92 µs (53k/s) | 16.53 µs (61k/s) | **23.0× / 21.9× faster** |

See [bench/README.md](bench/README.md) for full `blood bench` numbers, zero-import WASM round-trip metrics (`0.51 ms` p50 cold start, `50.7 µs` p50 JSON+parse+eval), and reproduction commands.

## Quickstart

```bash
# Type-check, lint (0 findings), and run all 33 tests + 2,250 pkg/verify trials
blood check
blood lint
blood test --release

# Build zero-import WASM module (exports policy_eval and policy_lint)
blood build --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o blood_policy.wasm

# Build runnable CLI example (isolated host caps in examples/package.blood)
blood build policy_cli.main --release --opt 3 --lto full -o policy_cli
./policy_cli preset
```

## Documentation & Live Playground

- **Interactive Browser Playground:** [Live WASM Playground](https://mehdifanai.github.io/blood-policy/) / [docs/index.html](docs/index.html) (loads `blood_policy.wasm`, built fresh from source in CI/Pages and published on [GitHub Releases](https://github.com/mehdifanai/blood-policy/releases), with `0` host imports)
- **Architecture & Threat Model:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Benchmarks & Methodology:** [bench/README.md](bench/README.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)

## License

MIT — Copyright (c) 2026 Mehdi Fanai. See [LICENSE](LICENSE).
