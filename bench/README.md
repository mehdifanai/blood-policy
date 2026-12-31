# `blood-policy` v0.9.0 Benchmarks

Fair peer benchmarks comparing `blood-policy` (`blood 0.0.28`, `caps: []`) against idiomatic Node.js (`bench/peer_node.mjs`) and Python (`bench/peer_py.py`) declarative policy evaluators on the **exact same 25-rule `blood-acp` agent-firewall policy**, identical Kleene 3-valued fail-closed predicate logic, identical glob fast paths + ReDoS-proof DP fallback, and identical Allow and Forbid-Override requests.

All measurements were recorded on **Windows x64** (`blood 0.0.28`, Node v24.24.0, Python 3.15.3).

## 1. Pre-Parsed 25-Rule Policy Evaluation (Apples-to-Apples)

Every peer parses the exact same 25-rule policy once, warms up, and evaluates two canonical requests:
- **Allow path:** `agent:coder` reading `/workspace/src/lib.blood` (`fs/read_text_file`, `risk_score: 15`, `readonly: false`, `untrusted: false`).
- **Forbid-Override path:** `agent:coder` reading `/workspace/.env` (`allow-fs-read-workspace` matches, overridden by `forbid-dotenv-secrets`).

| Engine | Allow Latency | Allow Throughput | Forbid-Override Latency | Forbid-Override Throughput | Speedup vs Peer (Allow / Forbid) |
|---|---:|---:|---:|---:|---:|
| **Blood Native (`-O3 --lto full`)** | **0.82 µs** | **1,215,102 evals/s** | **0.75 µs** | **1,324,507 evals/s** | **1.00× / 1.00×** |
| **Node.js Peer (V8 JIT, v24.24.0)** | 2.79 µs | 357,943 evals/s | 2.54 µs | 393,350 evals/s | **3.39× / 3.37× faster** |
| **Python Peer (CPython 3.15.3)** | 18.92 µs | 52,846 evals/s | 16.53 µs | 60,505 evals/s | **23.0× / 21.9× faster** |

## 2. Built-In `blood bench` (`-O3`, 15 Samples)

| Benchmark | Median | p95 | Peak RSS |
|---|---:|---:|---:|
| `blood_policy.bench_eval_allow_25_rules` | **778.3 ns/iter** | 801.6 ns/iter | 4.4 MiB |
| `blood_policy.bench_eval_forbid_override_25_rules` | **739.3 ns/iter** | 759.4 ns/iter | 4.4 MiB |
| `blood_policy.bench_lint_25_rules` | **11.89 µs/iter** | 12.04 µs/iter | 4.4 MiB |
| `blood_policy.bench_parse_25_rules` | **16.94 µs/iter** | 33.41 µs/iter | 4.6 MiB |

## 3. Zero-Import WebAssembly (`blood_policy.wasm`, `--opt z --lto full`, built fresh in CI/Pages & published on Releases)

- **Artifact size:** `138,463 B` raw (**135.2 KiB**) · `56,900 B` gzip (**55.6 KiB**) · `47,183 B` brotli (**46.1 KiB**)
- **Host imports:** **`0`** (100% pure deterministic computation — zero WASI, zero JS imports)
- **Exports:** `policy_eval`, `policy_lint`, `blood_alloc`, `blood_free`
- **Cold start (15-run p50 compile + instantiate + first 25-rule eval):** **0.51 ms**

Note on scope: Each WASM call in `bench/bench_wasm.mjs` performs the full stateless round-trip across WASM linear memory (UTF-8 encode -> `blood_alloc` -> JSON decode -> full 25-rule DSL parse -> evaluate/lint -> JSON encode -> UTF-8 decode -> `blood_free`).

| WASM Operation (End-to-End JSON + Parse + Run) | Mean | p50 | p95 | Throughput |
|---|---:|---:|---:|---:|
| `policy_eval` (25 rules, Allow) | 53.23 µs | 51.4 µs | 57.5 µs | 18,787 ops/s |
| `policy_eval` (25 rules, Forbid-Override) | 52.35 µs | 50.7 µs | 57.0 µs | 19,102 ops/s |
| `policy_lint` (25 rules, full subsumption check) | 64.52 µs | 62.8 µs | 71.4 µs | 15,499 ops/s |

## 4. Reproduce Locally

```bash
# Built-in Blood microbenchmarks
blood bench --samples 15

# Native Blood CLI benchmark (25 rules, 50k iterations)
blood build policy_cli.main --release --opt 3 --lto full -o bench/policy_cli_blood
./bench/policy_cli_blood bench 50000

# Fair peer evaluators (identical 25-rule policy, Kleene tri-state logic, & glob semantics)
node bench/peer_node.mjs 50000
python3 bench/peer_py.py 25000

# Zero-import WASM conformance & benchmark
node bench/bench_wasm.mjs blood_policy.wasm 3000
```
