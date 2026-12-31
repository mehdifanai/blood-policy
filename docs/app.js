const BLOOD_ACP_POLICY = `// blood-policy v0.9.0 — Built-In blood-acp Agent Tool-Firewall Preset
// Enforces strict default-deny + explicit forbid-overrides-permit across FsReadCap, FsWriteCap, and TerminalCap.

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

@id("allow-terminal-git")
permit (
  principal == "agent:*",
  action == "terminal/create",
  resource == "git"
) when {
  context.cwd == "/workspace" || context.cwd starts_with "/workspace/"
};

@id("forbid-dotenv-secrets")
forbid (
  principal == "*",
  action == "fs/*",
  resource == "**/.env"
);

@id("forbid-dotenv-variants")
forbid (
  principal == "*",
  action == "fs/*",
  resource == "**/.env.*"
);

@id("forbid-git-internals")
forbid (
  principal == "*",
  action == "fs/*",
  resource == "**/.git/**"
);

@id("forbid-path-traversal")
forbid (
  principal == "*",
  action == "fs/*",
  resource == "*"
) when {
  resource contains ".."
};

@id("forbid-terminal-cwd-traversal")
forbid (
  principal == "*",
  action == "terminal/*",
  resource == "*"
) when {
  context.cwd contains ".."
};

@id("forbid-terminal-rm")
forbid (
  principal == "*",
  action == "terminal/*",
  resource == "rm"
);

@id("forbid-terminal-curl")
forbid (
  principal == "*",
  action == "terminal/*",
  resource == "curl"
);

@id("forbid-shell-injection-args")
forbid (
  principal == "*",
  action == "terminal/*",
  resource == "*"
) when {
  context.args contains "rm -rf" || context.args contains ";" || context.args contains "|"
};`;

const RBAC_POLICY = `// Multi-Tenant API RBAC Policy
@id("allow-tenant-read")
permit (
  principal == "user:*",
  action == "api/read",
  resource == "/tenants/**"
) when {
  resource starts_with context.tenant_prefix && context.mfa_verified
};

@id("allow-tenant-write")
permit (
  principal == "user:*",
  action == "api/write",
  resource == "/tenants/**"
) when {
  resource starts_with context.tenant_prefix &&
  context.role == "editor" &&
  context.risk_score <= 40
};

@id("forbid-suspended-account")
forbid (
  principal == "user:*",
  action == "*",
  resource == "*"
) when {
  context.suspended
};`;

const LINT_SHADOW_POLICY = `// Static Linter Demo: Duplicate ID, Shadowed Permit, & Overly Broad Permit
@id("forbid-all-secrets")
forbid (
  principal == "*",
  action == "fs/*",
  resource == "/secrets/**"
);

@id("dead-secret-permit")
permit (
  principal == "agent:coder",
  action == "fs/read_text_file",
  resource == "/secrets/api.key"
);

@id("wildcard-admin")
permit (
  principal == "*",
  action == "*",
  resource == "*"
);

@id("wildcard-admin")
permit (
  principal == "agent:ops",
  action == "fs/read_text_file",
  resource == "/workspace/**"
);`;

const PRESETS = {
  acp_allow: {
    mode: "eval",
    policy: BLOOD_ACP_POLICY,
    request: {
      principal: "agent:coder",
      action: "fs/read_text_file",
      resource: "/workspace/lib.blood",
      context: { env: "dev", risk_score: 12, readonly: false },
    },
  },
  acp_forbid_env: {
    mode: "eval",
    policy: BLOOD_ACP_POLICY,
    request: {
      principal: "agent:coder",
      action: "fs/read_text_file",
      resource: "/workspace/.env",
      context: { env: "dev", risk_score: 10 },
    },
  },
  acp_forbid_rm: {
    mode: "eval",
    policy: BLOOD_ACP_POLICY,
    request: {
      principal: "agent:coder",
      action: "terminal/create",
      resource: "rm",
      context: { cwd: "/workspace", args: "-rf /" },
    },
  },
  rbac_tenant: {
    mode: "eval",
    policy: RBAC_POLICY,
    request: {
      principal: "user:alice",
      action: "api/write",
      resource: "/tenants/acme/policies/v1",
      context: {
        tenant_prefix: "/tenants/acme/",
        role: "editor",
        risk_score: 25,
        mfa_verified: true,
        suspended: false,
      },
    },
  },
  lint_shadow: {
    mode: "lint",
    policy: LINT_SHADOW_POLICY,
    request: {
      principal: "agent:coder",
      action: "fs/read_text_file",
      resource: "/secrets/api.key",
      context: {},
    },
  },
};

const enc = new TextEncoder();
const dec = new TextDecoder();
let wasm = null;
let currentPreset = "acp_allow";
let traceRows = [];

const $ = (id) => document.getElementById(id);

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  const btn = $("theme-toggle");
  if (btn) btn.textContent = theme === "dark" ? "Light" : "Dark";
  try { localStorage.setItem("blood-policy-theme", theme); } catch (_) {}
}

function callWasm(fn, text) {
  if (!wasm) throw new Error("WASM module not loaded yet");
  const { memory, blood_alloc, blood_free } = wasm;
  const inBytes = enc.encode(text);
  const inPtr = blood_alloc(inBytes.length || 1, 16) >>> 0;
  let outCap = 8192;
  let outPtr = blood_alloc(outCap, 16) >>> 0;
  try {
    new Uint8Array(memory.buffer).set(inBytes, inPtr);
    let ret = fn(inPtr, inBytes.length, outPtr, outCap);
    if (ret < 0) {
      blood_free(outPtr, outCap);
      outCap = -ret + 32;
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

function updateByteCounts() {
  $("policy-bytes").textContent = `${enc.encode($("policy-input").value).length} bytes`;
  $("request-bytes").textContent = `${enc.encode($("request-input").value).length} bytes`;
}

function setPill(el, kind, label) {
  el.className = kind;
  el.textContent = label;
}

function addTrace(entry) {
  traceRows.unshift(entry);
  if (traceRows.length > 25) traceRows.pop();
  const tbody = $("trace-body");
  tbody.innerHTML = "";
  for (const row of traceRows) {
    const tr = document.createElement("tr");
    const cells = [
      ["#", String(row.idx)],
      ["Decision", row.badge],
      ["Request", row.target],
      ["Permits", row.permits],
      ["Forbids", row.forbids],
      ["Reason", row.reason],
      ["Time", row.time],
    ];
    cells.forEach(([label, val], idx) => {
      const td = document.createElement("td");
      td.setAttribute("data-label", label);
      if (idx === 1) {
        const span = document.createElement("span");
        span.className = row.pillClass;
        span.textContent = val;
        td.appendChild(span);
      } else {
        td.textContent = val;
        if (idx === 0 || idx === 6) td.className = "tabular mono-dim";
      }
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  }
  $("trace-count").textContent = `${traceRows.length} evaluation${traceRows.length === 1 ? "" : "s"}`;
}

function runEval() {
  if (!wasm) return;
  const policyText = $("policy-input").value;
  let reqObj;
  try {
    reqObj = JSON.parse($("request-input").value);
  } catch (err) {
    setPill($("decision-pill"), "pill-deny", "JSON ERROR");
    $("decision-reason").textContent = `Invalid request JSON: ${err.message}`;
    $("decision-latency").textContent = "—";
    $("raw-output").textContent = JSON.stringify({ ok: false, error: { kind: "json", message: err.message } }, null, 2);
    return;
  }

  const payload = JSON.stringify({ policy: policyText, request: reqObj });
  const t0 = performance.now();
  const raw = callWasm(wasm.policy_eval, payload);
  const dtMs = performance.now() - t0;
  const parsed = JSON.parse(raw);

  $("raw-output").textContent = JSON.stringify(parsed, null, 2);
  $("decision-latency").textContent = `${(dtMs * 1000).toFixed(0)} µs`;

  if (!parsed.ok) {
    setPill($("decision-pill"), "pill-deny", "PARSE ERROR");
    const e = parsed.error || {};
    $("decision-reason").textContent = `Line ${e.line || 1}:${e.column || 1} — ${e.message || "error"}`;
    $("meta-permits").textContent = "—";
    $("meta-forbids").textContent = "—";
    $("meta-rules").textContent = "0";
    return;
  }

  const isAllow = parsed.effect === "Allow";
  setPill($("decision-pill"), isAllow ? "pill-ok" : "pill-deny", isAllow ? "ALLOW" : "DENY");
  $("decision-reason").textContent = parsed.reason;
  $("meta-permits").textContent = parsed.matched_permits.length ? parsed.matched_permits.join(", ") : "none";
  $("meta-forbids").textContent = parsed.matched_forbids.length ? parsed.matched_forbids.join(", ") : "none";
  $("meta-rules").textContent = String(parsed.rules_evaluated);

  addTrace({
    idx: traceRows.length + 1,
    badge: isAllow ? "ALLOW" : "DENY",
    pillClass: isAllow ? "pill-ok" : "pill-deny",
    target: `${reqObj.principal} -> ${reqObj.action} -> ${reqObj.resource}`,
    permits: parsed.matched_permits.length ? parsed.matched_permits.join(", ") : "—",
    forbids: parsed.matched_forbids.length ? parsed.matched_forbids.join(", ") : "—",
    reason: parsed.reason,
    time: `${(dtMs * 1000).toFixed(0)} µs`,
  });
}

function runLint() {
  if (!wasm) return;
  const policyText = $("policy-input").value;
  const t0 = performance.now();
  const raw = callWasm(wasm.policy_lint, policyText);
  const dtMs = performance.now() - t0;
  const parsed = JSON.parse(raw);

  $("raw-output").textContent = JSON.stringify(parsed, null, 2);
  $("decision-latency").textContent = `${(dtMs * 1000).toFixed(0)} µs`;

  if (!parsed.ok) {
    setPill($("decision-pill"), "pill-deny", "PARSE ERROR");
    const e = parsed.error || {};
    $("decision-reason").textContent = `Line ${e.line || 1}:${e.column || 1} — ${e.message || "error"}`;
    $("meta-permits").textContent = "—";
    $("meta-forbids").textContent = "—";
    $("meta-rules").textContent = "0";
    return;
  }

  const count = parsed.findings.length;
  const pillKind = parsed.has_errors ? "pill-deny" : parsed.has_warnings ? "pill-warn" : "pill-ok";
  const pillText = parsed.has_errors ? `LINT: ${count} ISSUES` : parsed.has_warnings ? `LINT: ${count} WARN` : "LINT: CLEAN";
  setPill($("decision-pill"), pillKind, pillText);
  $("decision-reason").textContent =
    count === 0
      ? `0 findings across ${parsed.rule_count} rules (${parsed.permit_count} permit, ${parsed.forbid_count} forbid).`
      : parsed.findings.map((f) => `[${f.code}] ${f.message}`).join(" | ");
  $("meta-permits").textContent = `${parsed.permit_count} permit rules`;
  $("meta-forbids").textContent = `${parsed.forbid_count} forbid rules`;
  $("meta-rules").textContent = String(parsed.rule_count);

  addTrace({
    idx: traceRows.length + 1,
    badge: count === 0 ? "CLEAN" : `${count} FINDING${count === 1 ? "" : "S"}`,
    pillClass: pillKind,
    target: `policy_lint (${parsed.rule_count} rules)`,
    permits: `${parsed.permit_count} rules`,
    forbids: `${parsed.forbid_count} rules`,
    reason: count === 0 ? "0 static conflicts or shadowed rules" : parsed.findings.map((f) => f.code).join(", "),
    time: `${(dtMs * 1000).toFixed(0)} µs`,
  });
}

function loadPreset(key, autoRun = true) {
  const p = PRESETS[key];
  if (!p) return;
  currentPreset = key;
  $("policy-input").value = p.policy;
  $("request-input").value = JSON.stringify(p.request, null, 2);
  updateByteCounts();
  document.querySelectorAll(".preset").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.preset === key);
  });
  if (autoRun && wasm) {
    if (p.mode === "lint") runLint();
    else runEval();
  }
}

function runBrowserBenchmark() {
  if (!wasm) return;
  const btn = $("bench-btn");
  btn.disabled = true;
  btn.textContent = "Benchmarking…";

  setTimeout(() => {
    try {
      const iters = 400;
      const allowPayload = JSON.stringify({
        policy: BLOOD_ACP_POLICY,
        request: PRESETS.acp_allow.request,
      });
      const forbidPayload = JSON.stringify({
        policy: BLOOD_ACP_POLICY,
        request: PRESETS.acp_forbid_env.request,
      });

      const runOne = (fn, payload) => {
        for (let w = 0; w < 40; w++) callWasm(fn, payload);
        const lats = [];
        const t0 = performance.now();
        for (let i = 0; i < iters; i++) {
          const a = performance.now();
          callWasm(fn, payload);
          lats.push((performance.now() - a) * 1000);
        }
        const totalMs = performance.now() - t0;
        lats.sort((x, y) => x - y);
        return {
          ops: Math.round(iters / (totalMs / 1000)),
          p50: lats[Math.floor(iters * 0.5)],
        };
      };

      const rAllow = runOne(wasm.policy_eval, allowPayload);
      const rForbid = runOne(wasm.policy_eval, forbidPayload);
      const rLint = runOne(wasm.policy_lint, BLOOD_ACP_POLICY);
      const maxOps = Math.max(rAllow.ops, rForbid.ops, rLint.ops, 1);

      $("bar-allow").style.width = `${Math.max(12, Math.round((rAllow.ops / maxOps) * 100))}%`;
      $("bar-forbid").style.width = `${Math.max(12, Math.round((rForbid.ops / maxOps) * 100))}%`;
      $("bar-lint").style.width = `${Math.max(12, Math.round((rLint.ops / maxOps) * 100))}%`;

      $("num-allow").innerHTML = `<strong>${rAllow.ops.toLocaleString()}</strong> ops/s · ${rAllow.p50.toFixed(1)} µs p50`;
      $("num-forbid").innerHTML = `<strong>${rForbid.ops.toLocaleString()}</strong> ops/s · ${rForbid.p50.toFixed(1)} µs p50`;
      $("num-lint").innerHTML = `<strong>${rLint.ops.toLocaleString()}</strong> ops/s · ${rLint.p50.toFixed(1)} µs p50`;
      $("bench-note").textContent = `Live in-browser benchmark complete (${iters} iterations/op inside blood_policy.wasm with 0 host imports).`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Live Browser Benchmark";
    }
  }, 20);
}

async function init() {
  const saved = (() => { try { return localStorage.getItem("blood-policy-theme"); } catch (_) { return null; } })();
  if (saved === "light" || saved === "dark") setTheme(saved);

  $("theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    setTheme(cur === "dark" ? "light" : "dark");
  });

  $("policy-input").addEventListener("input", updateByteCounts);
  $("request-input").addEventListener("input", updateByteCounts);
  $("eval-btn").addEventListener("click", runEval);
  $("lint-btn").addEventListener("click", runLint);
  $("reset-btn").addEventListener("click", () => loadPreset(currentPreset, true));
  $("clear-trace-btn").addEventListener("click", () => {
    traceRows = [];
    $("trace-body").innerHTML = '<tr class="empty-row"><td colspan="7">No evaluations yet.</td></tr>';
    $("trace-count").textContent = "0 evaluations";
  });
  $("bench-btn").addEventListener("click", runBrowserBenchmark);

  document.querySelectorAll(".preset").forEach((btn) => {
    btn.addEventListener("click", () => loadPreset(btn.dataset.preset, true));
  });

  const wireCopy = (btnId, srcId, label) => {
    const btn = $(btnId);
    btn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText($(srcId).textContent.trim());
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = label; }, 1500);
      } catch (_) {}
    });
  };
  wireCopy("copy-cli-btn", "cli-snippet", "Copy build");
  wireCopy("copy-embed-btn", "embed-code", "Copy JS embed");

  loadPreset("acp_allow", false);

  try {
    const t0 = performance.now();
    const resp = await fetch("blood_policy.wasm");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const bytes = await resp.arrayBuffer();
    const mod = await WebAssembly.compile(bytes);
    const imports = WebAssembly.Module.imports(mod);
    const inst = await WebAssembly.instantiate(mod, {});
    if (inst.exports.__wasm_call_ctors) inst.exports.__wasm_call_ctors();
    wasm = inst.exports;
    const ms = (performance.now() - t0).toFixed(1);
    $("wasm-status").textContent = `ready (${ms} ms · ${imports.length} host imports)`;
    runEval();
  } catch (err) {
    $("wasm-status").textContent = `load error: ${err.message}`;
    setPill($("decision-pill"), "pill-deny", "WASM ERROR");
    $("decision-reason").textContent = `Failed to load blood_policy.wasm: ${err.message}`;
  }
}

document.addEventListener("DOMContentLoaded", init);
