// Zero-import WASM verifier & benchmark for docs/blood_policy.wasm
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { performance } from "node:perf_hooks";
import { BENCH_25_RULE_POLICY } from "./peer_node.mjs";

const wasmPath = path.resolve(process.argv[2] || "docs/blood_policy.wasm");
const iterations = Number(process.argv[3] || 5000);
const wasmBytes = fs.readFileSync(wasmPath);
const gzipBytes = zlib.gzipSync(wasmBytes, { level: 9 });
const brotliBytes = zlib.brotliCompressSync(wasmBytes);

const tCompileStart = performance.now();
const mod = await WebAssembly.compile(wasmBytes);
const compileMs = performance.now() - tCompileStart;
const imports = WebAssembly.Module.imports(mod);
const exportsList = WebAssembly.Module.exports(mod).map((e) => e.name);

if (imports.length !== 0) {
  throw new Error(`Expected 0 host imports, got ${imports.length}: ${JSON.stringify(imports)}`);
}
if (!exportsList.includes("policy_eval") || !exportsList.includes("policy_lint")) {
  throw new Error(`Missing required exports policy_eval/policy_lint: ${JSON.stringify(exportsList)}`);
}

const tInstStart = performance.now();
const inst = await WebAssembly.instantiate(mod, {});
if (inst.exports.__wasm_call_ctors) inst.exports.__wasm_call_ctors();
const instantiateMs = performance.now() - tInstStart;

const { memory, blood_alloc, blood_free, policy_eval, policy_lint } = inst.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();

function callWasm(fn, text) {
  const inBytes = enc.encode(text);
  const inPtr = blood_alloc(inBytes.length || 1, 16) >>> 0;
  let outCap = 8192;
  let outPtr = blood_alloc(outCap, 16) >>> 0;
  try {
    new Uint8Array(memory.buffer).set(inBytes, inPtr);
    let ret = fn(inPtr, inBytes.length, outPtr, outCap);
    if (ret < 0) {
      blood_free(outPtr, outCap);
      outCap = -ret + 16;
      outPtr = blood_alloc(outCap, 16) >>> 0;
      ret = fn(inPtr, inBytes.length, outPtr, outCap);
    }
    if (ret <= 0) return "";
    return dec.decode(new Uint8Array(memory.buffer, outPtr, ret));
  } finally {
    blood_free(inPtr, inBytes.length || 1);
    blood_free(outPtr, outCap);
  }
}

const allowPayload = JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: {
    principal: "agent:coder",
    action: "fs/read_text_file",
    resource: "/workspace/src/lib.blood",
    context: { env: "dev", risk_score: 15, readonly: false, untrusted: false },
  },
});

const forbidPayload = JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: {
    principal: "agent:coder",
    action: "fs/read_text_file",
    resource: "/workspace/.env",
    context: { env: "dev", risk_score: 10, untrusted: false },
  },
});

const rmPayload = JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: {
    principal: "agent:coder",
    action: "terminal/create",
    resource: "rm",
    context: { cwd: "/workspace", args: "-rf /" },
  },
});

const shadowLintPolicy = `
@id("forbid-secrets")
forbid (principal == "*", action == "fs/*", resource == "/secrets/**");
@id("dead-permit")
permit (principal == "agent:coder", action == "fs/read_text_file", resource == "/secrets/token.txt");
@id("wide")
permit (principal == "*", action == "*", resource == "*");
`;

// Conformance checks over WASM ABI
const rAllow = JSON.parse(callWasm(policy_eval, allowPayload));
if (!rAllow.ok || rAllow.effect !== "Allow" || rAllow.rules_evaluated !== 25) {
  throw new Error(`WASM allow check failed: ${JSON.stringify(rAllow)}`);
}
const rForbid = JSON.parse(callWasm(policy_eval, forbidPayload));
if (!rForbid.ok || rForbid.effect !== "Deny" || !rForbid.matched_forbids.includes("forbid-dotenv-secrets")) {
  throw new Error(`WASM forbid-override check failed: ${JSON.stringify(rForbid)}`);
}
const rRm = JSON.parse(callWasm(policy_eval, rmPayload));
if (!rRm.ok || rRm.effect !== "Deny" || !rRm.matched_forbids.includes("forbid-terminal-rm")) {
  throw new Error(`WASM rm forbid check failed: ${JSON.stringify(rRm)}`);
}
const rLintClean = JSON.parse(callWasm(policy_lint, BENCH_25_RULE_POLICY));
if (!rLintClean.ok || rLintClean.rule_count !== 25 || rLintClean.findings.length !== 0) {
  throw new Error(`WASM clean lint check failed: ${JSON.stringify(rLintClean)}`);
}
const rLintShadow = JSON.parse(callWasm(policy_lint, shadowLintPolicy));
if (!rLintShadow.ok || !rLintShadow.findings.some((f) => f.code === "SHADOWED_PERMIT") || !rLintShadow.findings.some((f) => f.code === "OVERLY_BROAD_PERMIT")) {
  throw new Error(`WASM shadowed lint check failed: ${JSON.stringify(rLintShadow)}`);
}
const rBad = JSON.parse(callWasm(policy_eval, JSON.stringify({ policy: 'permit (principal = "bad");', request: { principal: "a", action: "b", resource: "c" } })));
if (rBad.ok !== false || rBad.error?.kind !== "parse" || rBad.error?.line !== 1) {
  throw new Error(`WASM parse diagnostic check failed: ${JSON.stringify(rBad)}`);
}
// Regression conformance checks over WASM ABI:
// 7. JSON null, fractional float (95.5), array args, nested object, and trailing garbage rejected fail-closed (ok:false)
const rTriNull = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "fs/write_text_file", resource: "/workspace/a.txt", context: { readonly: null, bytes: 100 } },
})));
if (rTriNull.ok !== false || rTriNull.error?.kind !== "json") {
  throw new Error(`WASM fail-closed null check failed: ${JSON.stringify(rTriNull)}`);
}
// 8. Fractional JSON float 95.5 rejected fail-closed (ok:false)
const rFloat = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "fs/read_text_file", resource: "/workspace/lib.blood", context: { risk_score: 95.5 } },
})));
if (rFloat.ok !== false || rFloat.error?.kind !== "json") {
  throw new Error(`WASM fractional float rejection failed: ${JSON.stringify(rFloat)}`);
}
// 9. Array & nested object context values rejected fail-closed (ok:false)
const rArr = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "terminal/create", resource: "blood", context: { cwd: "/workspace", args: [";", "rm -rf /"] } },
})));
const rNested = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "fs/read_text_file", resource: "/workspace/lib.blood", context: { meta: { bad: true } } },
})));
const rTrail = JSON.parse(callWasm(policy_eval, allowPayload + " trailing"));
if (rArr.ok !== false || rNested.ok !== false || rTrail.ok !== false) {
  throw new Error(`WASM array/nested/trailing fail-closed check failed: arr=${JSON.stringify(rArr)} nested=${JSON.stringify(rNested)} trail=${JSON.stringify(rTrail)}`);
}
// 10. Wrong-typed scalars on forbid rules (risk_score: "95", untrusted: "true") trigger forbid-high-risk fail-closed!
const rForbidStrRisk = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "fs/read_text_file", resource: "/workspace/lib.blood", context: { risk_score: "95", untrusted: false } },
})));
const rForbidStrUntrusted = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "fs/read_text_file", resource: "/workspace/lib.blood", context: { risk_score: 10, untrusted: "true" } },
})));
if (!rForbidStrRisk.ok || rForbidStrRisk.effect !== "Deny" || !rForbidStrRisk.matched_forbids.includes("forbid-high-risk")) {
  throw new Error(`WASM forbid-side string risk_score check failed: ${JSON.stringify(rForbidStrRisk)}`);
}
if (!rForbidStrUntrusted.ok || rForbidStrUntrusted.effect !== "Deny" || !rForbidStrUntrusted.matched_forbids.includes("forbid-high-risk")) {
  throw new Error(`WASM forbid-side string untrusted check failed: ${JSON.stringify(rForbidStrUntrusted)}`);
}
// 11. Long chained when expression rejected cleanly at parse time
const longChain = '@id("c") permit (principal == "*", action == "*", resource == "*") when { ' + Array(120).fill("false").join(" || ") + " };";
const rChain = JSON.parse(callWasm(policy_eval, JSON.stringify({ policy: longChain, request: { principal: "a", action: "b", resource: "c" } })));
if (rChain.ok !== false || rChain.error?.kind !== "parse") {
  throw new Error(`WASM long chain rejection failed: ${JSON.stringify(rChain)}`);
}
// 12. Sibling /workspace-evil and traversal /workspace/../etc rejected on terminal/create
const rEvilCwd = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "terminal/create", resource: "blood", context: { cwd: "/workspace-evil" } },
})));
const rTravCwd = JSON.parse(callWasm(policy_eval, JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: { principal: "agent:coder", action: "terminal/create", resource: "blood", context: { cwd: "/workspace/../etc" } },
})));
if (!rEvilCwd.ok || rEvilCwd.effect !== "Deny" || !rTravCwd.ok || rTravCwd.effect !== "Deny" || !rTravCwd.matched_forbids.includes("forbid-terminal-cwd-traversal")) {
  throw new Error(`WASM cwd boundary check failed: evil=${JSON.stringify(rEvilCwd)} trav=${JSON.stringify(rTravCwd)}`);
}
// 13. Duplicate JSON keys (including Unicode-escaped keys) rejected fail-closed across eval & lint
const dupCtxRaw = `{"policy":${JSON.stringify(BENCH_25_RULE_POLICY)},"request":{"principal":"agent:coder","action":"fs/read_text_file","resource":"/workspace/lib.blood","context":{"risk_score":10,"risk_score":95}}}`;
const dupEscRaw = `{"policy":${JSON.stringify(BENCH_25_RULE_POLICY)},"request":{"principal":"agent:coder","action":"fs/read_text_file","\\u0072esource":"/workspace/lib.blood","resource":"/workspace/.env"}}`;
const dupLintRaw = `{"policy":"@id(\\"p\\") permit (principal == \\"a\\", action == \\"b\\", resource == \\"c\\");","\\u0070olicy":""}`;
const rDupCtx = JSON.parse(callWasm(policy_eval, dupCtxRaw));
const rDupEsc = JSON.parse(callWasm(policy_eval, dupEscRaw));
const rDupLint = JSON.parse(callWasm(policy_lint, dupLintRaw));
if (rDupCtx.ok !== false || !rDupCtx.error?.message?.includes("duplicate JSON key")) {
  throw new Error(`WASM duplicate context key check failed: ${JSON.stringify(rDupCtx)}`);
}
if (rDupEsc.ok !== false || !rDupEsc.error?.message?.includes("duplicate JSON key")) {
  throw new Error(`WASM Unicode-escaped duplicate key check failed: ${JSON.stringify(rDupEsc)}`);
}
if (rDupLint.ok !== false || !rDupLint.error?.message?.includes("duplicate JSON key")) {
  throw new Error(`WASM duplicate lint payload key check failed: ${JSON.stringify(rDupLint)}`);
}

// Cold-start measurement (15 runs)
const coldSamples = [];
for (let r = 0; r < 16; r++) {
  const t0 = performance.now();
  const m = await WebAssembly.compile(wasmBytes);
  const ins = await WebAssembly.instantiate(m, {});
  if (ins.exports.__wasm_call_ctors) ins.exports.__wasm_call_ctors();
  const ex = ins.exports;
  const ib = enc.encode(allowPayload);
  const ip = ex.blood_alloc(ib.length, 16) >>> 0;
  const op = ex.blood_alloc(4096, 16) >>> 0;
  new Uint8Array(ex.memory.buffer).set(ib, ip);
  const n = ex.policy_eval(ip, ib.length, op, 4096);
  const rep = JSON.parse(dec.decode(new Uint8Array(ex.memory.buffer, op, n)));
  ex.blood_free(ip, ib.length);
  ex.blood_free(op, 4096);
  const dt = performance.now() - t0;
  if (!rep.ok || rep.effect !== "Allow") throw new Error("cold start reply mismatch");
  if (r > 0) coldSamples.push(dt);
}
coldSamples.sort((a, b) => a - b);

// Warmup
for (let w = 0; w < 300; w++) {
  callWasm(policy_eval, allowPayload);
  callWasm(policy_eval, forbidPayload);
  callWasm(policy_lint, BENCH_25_RULE_POLICY);
}

function measure(name, fn, payload) {
  const lats = new Float64Array(iterations);
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    const a = performance.now();
    const out = callWasm(fn, payload);
    lats[i] = (performance.now() - a) * 1000;
    if (!out) throw new Error(`empty output for ${name}`);
  }
  const totalMs = performance.now() - t0;
  lats.sort();
  return {
    iterations,
    total_ms: Number(totalMs.toFixed(2)),
    ops_per_sec: Math.round(iterations / (totalMs / 1000)),
    mean_us: Number(((totalMs * 1000) / iterations).toFixed(2)),
    p50_us: Number(lats[Math.floor(iterations * 0.5)].toFixed(2)),
    p95_us: Number(lats[Math.floor(iterations * 0.95)].toFixed(2)),
    p99_us: Number(lats[Math.floor(iterations * 0.99)].toFixed(2)),
  };
}

const results = {
  wasm_file: path.basename(wasmPath),
  raw_bytes: wasmBytes.length,
  raw_kib: Number((wasmBytes.length / 1024).toFixed(1)),
  gzip_bytes: gzipBytes.length,
  gzip_kib: Number((gzipBytes.length / 1024).toFixed(1)),
  brotli_bytes: brotliBytes.length,
  brotli_kib: Number((brotliBytes.length / 1024).toFixed(1)),
  host_imports: imports.length,
  exports: exportsList.filter((x) => !x.startsWith("__") && x !== "memory"),
  compile_ms: Number(compileMs.toFixed(2)),
  instantiate_ms: Number(instantiateMs.toFixed(2)),
  cold_start_p50_ms: Number(coldSamples[Math.floor(coldSamples.length * 0.5)].toFixed(2)),
  conformance_checks_passed: 13,
  benchmarks: {
    eval_allow_25_rules_parse_and_eval_json: measure("allow", policy_eval, allowPayload),
    eval_forbid_25_rules_parse_and_eval_json: measure("forbid", policy_eval, forbidPayload),
    lint_25_rules_parse_and_lint_json: measure("lint", policy_lint, BENCH_25_RULE_POLICY),
  },
};

console.log(JSON.stringify(results, null, 2));
