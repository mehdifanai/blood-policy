# Contributing to `blood-policy`

Thank you for your interest in contributing to `blood-policy`.

## Prerequisites

- Blood `v0.0.28` (`blood --version`)
- Node.js 22+ (for WASM verification and peer benchmarks)
- Python 3.10+ (for Python peer benchmark parity)

## Development Workflow

1. Create a feature branch off `main`.
2. Preserve `caps: []` in root `package.blood` — host I/O belongs strictly in `examples/`.
3. Add deterministic unit tests and, for security invariants, `pkg/verify` property tests in `verify_tests.blood`.
4. Verify locally before opening a pull request:
   ```bash
   blood check
   blood lint
   blood test --release
   blood build --opt z --lto full --target wasm32-unknown-unknown --emit cdylib -o docs/blood_policy.wasm
   node bench/bench_wasm.mjs docs/blood_policy.wasm 1000
   ```
5. Open a pull request against `main` with a clear summary of the change and test verification.
