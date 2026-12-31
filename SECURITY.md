# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.9.x` | Yes |

## Security Design Guarantees

- Root `blood_policy` package declares `caps: []`, enforced statically by the Blood `0.0.28` compiler.
- Policy evaluation is strict default-deny with explicit `forbid`-overrides-`permit`.
- Expression nesting is capped (`64` levels) and glob matching uses O(P·T) iterative dynamic programming (ReDoS-proof).
- WebAssembly builds (`blood_policy.wasm`, built fresh in CI/Pages and published on Releases) declare `0` host imports.

## Reporting a Vulnerability

Please report suspected security issues privately via GitHub Security Advisories on `mehdifanai/blood-policy` rather than opening a public issue. Include a minimal policy/request reproduction and expected vs. observed decision.
