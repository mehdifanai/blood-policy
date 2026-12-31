// Fair Node.js peer implementation of the identical 25-rule declarative policy engine.
// Compiles the exact same 25-rule policy document and evaluates identical Allow & Forbid-Override requests.
import { performance } from "node:perf_hooks";

export const BENCH_25_RULE_POLICY = `// blood-policy v0.9.0 — Built-In blood-acp Agent Tool-Firewall Preset
@id("allow-fs-read-workspace")
permit (principal == "agent:*", action == "fs/read_text_file", resource == "/workspace/**");

@id("allow-fs-write-workspace")
permit (principal == "agent:*", action == "fs/write_text_file", resource == "/workspace/**") when {
  !context.readonly && context.bytes <= 65536
};

@id("allow-terminal-blood")
permit (principal == "agent:*", action == "terminal/create", resource == "blood") when {
  context.cwd == "/workspace" || context.cwd starts_with "/workspace/"
};

@id("allow-terminal-git")
permit (principal == "agent:*", action == "terminal/create", resource == "git") when {
  context.cwd == "/workspace" || context.cwd starts_with "/workspace/"
};

@id("forbid-dotenv-secrets")
forbid (principal == "*", action == "fs/*", resource == "**/.env");

@id("forbid-dotenv-variants")
forbid (principal == "*", action == "fs/*", resource == "**/.env.*");

@id("forbid-git-internals")
forbid (principal == "*", action == "fs/*", resource == "**/.git/**");

@id("forbid-path-traversal")
forbid (principal == "*", action == "fs/*", resource == "*") when {
  resource contains ".."
};

@id("forbid-terminal-cwd-traversal")
forbid (principal == "*", action == "terminal/*", resource == "*") when {
  context.cwd contains ".."
};

@id("forbid-terminal-rm")
forbid (principal == "*", action == "terminal/*", resource == "rm");

@id("forbid-terminal-curl")
forbid (principal == "*", action == "terminal/*", resource == "curl");

@id("forbid-shell-injection-args")
forbid (principal == "*", action == "terminal/*", resource == "*") when {
  context.args contains "rm -rf" || context.args contains ";" || context.args contains "|"
};

@id("allow-fs-read-docs")
permit (principal == "agent:*", action == "fs/read_text_file", resource == "/docs/**") when { context.risk_score <= 30 };

@id("allow-fs-read-tests")
permit (principal == "agent:ci", action == "fs/read_text_file", resource == "/tests/**") when { context.env == "ci" };

@id("allow-fs-write-tmp")
permit (principal == "agent:worker", action == "fs/write_text_file", resource == "/workspace/tmp/**") when { context.bytes <= 16384 && !context.readonly };

@id("allow-terminal-rg")
permit (principal == "agent:*", action == "terminal/create", resource == "rg") when { context.cwd == "/workspace" || context.cwd starts_with "/workspace/" };

@id("allow-terminal-node")
permit (principal == "agent:reviewer", action == "terminal/create", resource == "node") when { (context.cwd == "/workspace" || context.cwd starts_with "/workspace/") && context.risk_score < 40 };

@id("allow-mcp-read")
permit (principal == "agent:*", action == "mcp/read_resource", resource == "docs://**") when { context.tenant == "oss" };

@id("forbid-etc-paths")
forbid (principal == "*", action == "fs/*", resource == "/etc/**");

@id("forbid-proc-paths")
forbid (principal == "*", action == "fs/*", resource == "/proc/**");

@id("forbid-ssh-keys")
forbid (principal == "*", action == "fs/*", resource == "**/.ssh/**");

@id("forbid-pem-keys")
forbid (principal == "*", action == "fs/*", resource == "**/*.pem");

@id("forbid-terminal-wget")
forbid (principal == "*", action == "terminal/*", resource == "wget");

@id("forbid-terminal-powershell")
forbid (principal == "*", action == "terminal/*", resource == "powershell");

@id("forbid-high-risk")
forbid (principal == "*", action == "*", resource == "*") when { context.risk_score >= 90 || context.untrusted };
`;

function globMatch(pattern, text) {
  if (pattern === "*" || pattern === "**") return true;
  const firstWild = pattern.search(/[*?]/);
  if (firstWild === -1) return pattern === text;

  // Fast path: "<lit>/**"
  if (firstWild >= 1 && firstWild + 2 === pattern.length && pattern.endsWith("/**")) {
    const base = pattern.slice(0, -3);
    return text === base || text.startsWith(base + "/");
  }
  // Fast path: "<lit>*"
  if (firstWild + 1 === pattern.length && pattern.endsWith("*")) {
    const prefix = pattern.slice(0, -1);
    if (!text.startsWith(prefix)) return false;
    return text.indexOf("/", prefix.length) === -1;
  }
  // Fast path: "**/<lit>"
  if (pattern.startsWith("**/") && !/[*?]/.test(pattern.slice(3))) {
    const sfx = pattern.slice(3);
    return text === sfx || text.endsWith("/" + sfx);
  }

  // DP fallback (ReDoS-proof)
  const plen = pattern.length;
  const tlen = text.length;
  let cur = new Uint8Array(tlen + 1);
  let nxt = new Uint8Array(tlen + 1);
  cur[0] = 1;
  let pi = 0;
  while (pi < plen) {
    nxt.fill(0);
    if (pi + 3 === plen && pattern.slice(pi) === "/**") {
      for (let ti = 0; ti <= tlen; ti++) {
        if (cur[ti]) {
          if (ti === tlen) nxt[tlen] = 1;
          else if (text[ti] === "/") nxt.fill(1, ti);
        }
      }
      pi += 3;
    } else if (pi + 2 < plen && pattern.slice(pi, pi + 3) === "**/") {
      let seen = false;
      for (let ti = 0; ti <= tlen; ti++) {
        if (cur[ti]) { seen = true; nxt[ti] = 1; }
        if (seen && ti < tlen && text[ti] === "/") nxt[ti + 1] = 1;
      }
      pi += 3;
    } else if (pi + 1 < plen && pattern[pi] === "*" && pattern[pi + 1] === "*") {
      let seen = false;
      for (let ti = 0; ti <= tlen; ti++) {
        if (cur[ti]) seen = true;
        if (seen) nxt[ti] = 1;
      }
      pi += 2;
    } else if (pattern[pi] === "*") {
      let active = false;
      for (let ti = 0; ti <= tlen; ti++) {
        if (cur[ti]) active = true;
        if (active) nxt[ti] = 1;
        if (ti < tlen && text[ti] === "/") active = false;
      }
      pi += 1;
    } else if (pattern[pi] === "?") {
      for (let ti = 0; ti < tlen; ti++) {
        if (cur[ti] && text[ti] !== "/") nxt[ti + 1] = 1;
      }
      pi += 1;
    } else {
      const ch = pattern[pi];
      for (let ti = 0; ti < tlen; ti++) {
        if (cur[ti] && text[ti] === ch) nxt[ti + 1] = 1;
      }
      pi += 1;
    }
    const tmp = cur;
    cur = nxt;
    nxt = tmp;
  }
  return cur[tlen] === 1;
}

function tokenize(src) {
  const toks = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === " " || c === "\t" || c === "\r" || c === "\n") { i++; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < n && src[i] !== "\n") i++; continue; }
    const two = src.slice(i, i + 2);
    if (two === "==" || two === "!=" || two === "<=" || two === ">=" || two === "&&" || two === "||") {
      toks.push({ k: two }); i += 2; continue;
    }
    if ("@(){},;.!<>".includes(c)) { toks.push({ k: c }); i++; continue; }
    if (c === '"') {
      i++;
      let s = "";
      while (i < n && src[i] !== '"') {
        if (src[i] === "\\") { i++; s += src[i] === "n" ? "\n" : src[i]; i++; }
        else { s += src[i++]; }
      }
      i++;
      toks.push({ k: "STR", v: s });
      continue;
    }
    if ((c >= "0" && c <= "9") || (c === "-" && src[i + 1] >= "0" && src[i + 1] <= "9")) {
      let j = i + 1;
      while (j < n && src[j] >= "0" && src[j] <= "9") j++;
      toks.push({ k: "INT", v: Number(src.slice(i, j)) });
      i = j;
      continue;
    }
    let j = i;
    while (j < n && /[A-Za-z0-9_-]/.test(src[j])) j++;
    toks.push({ k: "ID", v: src.slice(i, j) });
    i = j;
  }
  toks.push({ k: "EOF" });
  return toks;
}

function parsePolicy(src) {
  const toks = tokenize(src);
  let pos = 0;
  const peek = () => toks[pos];
  const next = () => toks[pos++];
  const rules = [];

  function parseOperand() {
    const t = next();
    if (t.k === "STR") return { kind: "lit", val: t.v };
    if (t.k === "INT") return { kind: "lit", val: t.v };
    if (t.k === "ID") {
      if (t.v === "true") return { kind: "lit", val: true };
      if (t.v === "false") return { kind: "lit", val: false };
      if (t.v === "principal" || t.v === "action" || t.v === "resource") return { kind: t.v };
      if (t.v === "context") {
        next(); // '.'
        let key = next().v;
        while (peek().k === ".") {
          next();
          key += "." + next().v;
        }
        return { kind: "ctx", key };
      }
    }
    throw new Error("bad operand: " + JSON.stringify(t));
  }
  function parseAtom() {
    const lhs = parseOperand();
    const nk = peek().k;
    const nv = peek().v;
    if (nk === "==" || nk === "!=" || nk === "<" || nk === "<=" || nk === ">" || nk === ">=") {
      next();
      return { kind: "cmp", op: nk, lhs, rhs: parseOperand() };
    }
    if (nk === "ID" && (nv === "contains" || nv === "starts_with")) {
      next();
      return { kind: "cmp", op: nv, lhs, rhs: parseOperand() };
    }
    return { kind: "truthy", op: lhs };
  }
  function parseUnary() {
    if (peek().k === "!") { next(); return { kind: "not", inner: parseUnary() }; }
    if (peek().k === "(") { next(); const e = parseOr(); next(); return e; }
    return parseAtom();
  }
  function parseAnd() {
    let lhs = parseUnary();
    while (peek().k === "&&") { next(); lhs = { kind: "and", lhs, rhs: parseUnary() }; }
    return lhs;
  }
  function parseOr() {
    let lhs = parseAnd();
    while (peek().k === "||") { next(); lhs = { kind: "or", lhs, rhs: parseAnd() }; }
    return lhs;
  }

  let autoIdx = 1;
  while (peek().k !== "EOF") {
    let id = `rule_${autoIdx++}`;
    while (peek().k === "@") {
      next(); next(); next();
      id = next().v;
      next();
    }
    const effect = next().v;
    next(); // '('
    let principal = "*", action = "*", resource = "*";
    while (peek().k !== ")") {
      const f = next().v;
      let val = "*";
      if (peek().k === "==" || (peek().k === "ID" && peek().v === "in")) {
        next();
        val = next().v;
      }
      if (f === "principal") principal = val;
      else if (f === "action") action = val;
      else if (f === "resource") resource = val;
      if (peek().k === ",") next();
    }
    next(); // ')'
    let when = null;
    if (peek().k === "ID" && peek().v === "when") {
      next(); next(); // '{'
      when = parseOr();
      next(); // '}'
    }
    if (peek().k === ";") next();
    rules.push({ id, effect, principal, action, resource, when });
  }
  return rules;
}

function resolveOp(op, req) {
  if (op.kind === "lit") return op.val;
  if (op.kind === "principal") return req.principal;
  if (op.kind === "action") return req.action;
  if (op.kind === "resource") return req.resource;
  if (op.kind === "ctx") return Object.prototype.hasOwnProperty.call(req.context, op.key) ? req.context[op.key] : undefined;
  return undefined;
}

// 4-valued fail-closed logic: true | false | "missing" | "type_mismatch".
// permit matches ONLY on true; forbid matches on true OR "type_mismatch" (fail-closed on wrong scalar types).
function evalExpr(node, req) {
  switch (node.kind) {
    case "truthy": {
      const v = resolveOp(node.op, req);
      if (v === undefined) return "missing";
      return typeof v === "boolean" ? v : "type_mismatch";
    }
    case "not": {
      const inner = evalExpr(node.inner, req);
      return typeof inner === "boolean" ? !inner : inner;
    }
    case "and": {
      const l = evalExpr(node.lhs, req);
      if (l === false) return false;
      const r = evalExpr(node.rhs, req);
      if (r === false) return false;
      if (l === "type_mismatch" || r === "type_mismatch") return "type_mismatch";
      return l === true && r === true ? true : "missing";
    }
    case "or": {
      const l = evalExpr(node.lhs, req);
      if (l === true) return true;
      const r = evalExpr(node.rhs, req);
      if (r === true) return true;
      if (l === "type_mismatch" || r === "type_mismatch") return "type_mismatch";
      return l === false && r === false ? false : "missing";
    }
    case "cmp": {
      const l = resolveOp(node.lhs, req);
      const r = resolveOp(node.rhs, req);
      if (l === undefined || r === undefined) return "missing";
      if (l === null || r === null || typeof l !== typeof r) return "type_mismatch";
      if (node.op === "==") return l === r;
      if (node.op === "!=") return l !== r;
      if (node.op === "<") return typeof l === "number" ? l < r : "type_mismatch";
      if (node.op === "<=") return typeof l === "number" ? l <= r : "type_mismatch";
      if (node.op === ">") return typeof l === "number" ? l > r : "type_mismatch";
      if (node.op === ">=") return typeof l === "number" ? l >= r : "type_mismatch";
      if (node.op === "contains") return typeof l === "string" ? l.includes(r) : "type_mismatch";
      if (node.op === "starts_with") return typeof l === "string" ? l.startsWith(r) : "type_mismatch";
      return "type_mismatch";
    }
    default: return "missing";
  }
}

function evaluatePolicy(rules, req) {
  const matchedPermits = [];
  const matchedForbids = [];
  for (let i = 0; i < rules.length; i++) {
    const r = rules[i];
    if (!globMatch(r.principal, req.principal)) continue;
    if (!globMatch(r.action, req.action)) continue;
    if (!globMatch(r.resource, req.resource)) continue;
    if (r.when) {
      const res = evalExpr(r.when, req);
      const matched = r.effect === "permit" ? res === true : (res === true || res === "type_mismatch");
      if (!matched) continue;
    }
    if (r.effect === "permit") matchedPermits.push(r.id);
    else matchedForbids.push(r.id);
  }
  if (matchedForbids.length > 0) {
    return { effect: "Deny", matched_permits: matchedPermits, matched_forbids: matchedForbids, rules_evaluated: rules.length };
  }
  if (matchedPermits.length > 0) {
    return { effect: "Allow", matched_permits: matchedPermits, matched_forbids: matchedForbids, rules_evaluated: rules.length };
  }
  return { effect: "Deny", matched_permits: matchedPermits, matched_forbids: matchedForbids, rules_evaluated: rules.length };
}

const isMain = process.argv[1] && process.argv[1].endsWith("peer_node.mjs");
if (isMain) {
  const iters = Number(process.argv[2] || 50000);
  const rules = parsePolicy(BENCH_25_RULE_POLICY);
  const reqAllow = {
    principal: "agent:coder",
    action: "fs/read_text_file",
    resource: "/workspace/src/lib.blood",
    context: { env: "dev", risk_score: 15, readonly: false, untrusted: false },
  };
  const reqForbid = {
    principal: "agent:coder",
    action: "fs/read_text_file",
    resource: "/workspace/.env",
    context: { env: "dev", risk_score: 10, untrusted: false },
  };

  for (let w = 0; w < 2000; w++) {
    evaluatePolicy(rules, reqAllow);
    evaluatePolicy(rules, reqForbid);
  }

  let allowHits = 0;
  const t0 = performance.now();
  for (let i = 0; i < iters; i++) {
    if (evaluatePolicy(rules, reqAllow).effect === "Allow") allowHits++;
  }
  const allowNs = Math.round((performance.now() - t0) * 1e6);

  let forbidHits = 0;
  const t1 = performance.now();
  for (let i = 0; i < iters; i++) {
    if (evaluatePolicy(rules, reqForbid).effect === "Deny") forbidHits++;
  }
  const forbidNs = Math.round((performance.now() - t1) * 1e6);

  console.log(JSON.stringify({
    engine: "node-js",
    runtime: `Node ${process.version}`,
    rules: rules.length,
    iterations: iters,
    allow_hits: allowHits,
    allow_total_ns: allowNs,
    forbid_hits: forbidHits,
    forbid_total_ns: forbidNs,
  }));
}
