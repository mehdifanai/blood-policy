// End-to-end CLI smoke test verifying fail-closed exit codes for `policy_cli eval-stdin` and `preset`.
import { spawnSync } from "node:child_process";
import path from "node:path";
import { BENCH_25_RULE_POLICY } from "./peer_node.mjs";

const binPath = path.resolve(process.argv[2] || "policy_cli");

function runCli(args, stdinText) {
  const res = spawnSync(binPath, args, {
    input: stdinText,
    encoding: "utf8",
    timeout: 15000,
  });
  if (res.error) throw res.error;
  return res;
}

// 1. preset -> exit 0
const rPreset = runCli(["preset"]);
if (rPreset.status !== 0 || !rPreset.stdout.includes("allow-fs-read-workspace") || !rPreset.stdout.includes("forbid-terminal-cwd-traversal")) {
  throw new Error(`preset failed: status=${rPreset.status} stdout=${rPreset.stdout} stderr=${rPreset.stderr}`);
}

// 2. eval-stdin Allow -> exit 0
const allowInput = JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: {
    principal: "agent:coder",
    action: "fs/read_text_file",
    resource: "/workspace/src/lib.blood",
    context: { env: "dev", risk_score: 15, readonly: false, untrusted: false },
  },
});
const rAllow = runCli(["eval-stdin"], allowInput);
const jAllow = JSON.parse(rAllow.stdout);
if (rAllow.status !== 0 || !jAllow.ok || jAllow.effect !== "Allow") {
  throw new Error(`eval-stdin Allow expected exit 0: status=${rAllow.status} out=${rAllow.stdout}`);
}

// 3. eval-stdin Deny (forbid .env override) -> exit 1 (fail-closed)
const denyInput = JSON.stringify({
  policy: BENCH_25_RULE_POLICY,
  request: {
    principal: "agent:coder",
    action: "fs/read_text_file",
    resource: "/workspace/.env",
    context: { env: "dev", risk_score: 10, untrusted: false },
  },
});
const rDeny = runCli(["eval-stdin"], denyInput);
const jDeny = JSON.parse(rDeny.stdout);
if (rDeny.status !== 1 || !jDeny.ok || jDeny.effect !== "Deny" || !jDeny.matched_forbids.includes("forbid-dotenv-secrets")) {
  throw new Error(`eval-stdin Deny expected exit 1: status=${rDeny.status} out=${rDeny.stdout}`);
}

// 4. eval-stdin duplicate context key JSON -> exit 1 & ok:false
const dupCtxInput = `{"policy":${JSON.stringify(BENCH_25_RULE_POLICY)},"request":{"principal":"agent:coder","action":"fs/read_text_file","resource":"/workspace/lib.blood","context":{"risk_score":10,"risk_score":95}}}`;
const rDupCtx = runCli(["eval-stdin"], dupCtxInput);
const jDupCtx = JSON.parse(rDupCtx.stdout);
if (rDupCtx.status !== 1 || jDupCtx.ok !== false || jDupCtx.error?.kind !== "json" || !jDupCtx.error?.message?.includes("duplicate JSON key")) {
  throw new Error(`eval-stdin dup context key expected exit 1: status=${rDupCtx.status} out=${rDupCtx.stdout}`);
}

// 5. eval-stdin Unicode-escaped duplicate top-level key -> exit 1 & ok:false
const dupEscInput = `{"policy":${JSON.stringify(BENCH_25_RULE_POLICY)},"request":{"principal":"agent:coder","action":"fs/read_text_file","\\u0072esource":"/workspace/lib.blood","resource":"/workspace/.env"}}`;
const rDupEsc = runCli(["eval-stdin"], dupEscInput);
const jDupEsc = JSON.parse(rDupEsc.stdout);
if (rDupEsc.status !== 1 || jDupEsc.ok !== false || jDupEsc.error?.kind !== "json" || !jDupEsc.error?.message?.includes("duplicate JSON key")) {
  throw new Error(`eval-stdin escaped dup key expected exit 1: status=${rDupEsc.status} out=${rDupEsc.stdout}`);
}

// 6. eval-stdin malformed policy DSL -> exit 1 & ok:false
const badDslInput = JSON.stringify({
  policy: 'permit (principal = "bad");',
  request: { principal: "a", action: "b", resource: "c" },
});
const rBadDsl = runCli(["eval-stdin"], badDslInput);
const jBadDsl = JSON.parse(rBadDsl.stdout);
if (rBadDsl.status !== 1 || jBadDsl.ok !== false || jBadDsl.error?.kind !== "parse") {
  throw new Error(`eval-stdin malformed policy expected exit 1: status=${rBadDsl.status} out=${rBadDsl.stdout}`);
}

console.log(JSON.stringify({ ok: true, cli_smoke_checks_passed: 6, binary: path.basename(binPath) }));
