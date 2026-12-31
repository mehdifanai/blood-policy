"""Fair Python 3 peer implementation of the identical 25-rule declarative policy engine."""

import json
import re
import sys
import time

BENCH_25_RULE_POLICY = """// blood-policy v0.9.0 — Built-In blood-acp Agent Tool-Firewall Preset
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
"""


def glob_match(pattern: str, text: str) -> bool:
    if pattern == "*" or pattern == "**":
        return True
    star = pattern.find("*")
    qmark = pattern.find("?")
    if star == -1 and qmark == -1:
        return pattern == text
    first = star if (qmark == -1 or (star != -1 and star < qmark)) else qmark

    # Fast path: "<lit>/**"
    if first >= 1 and first + 2 == len(pattern) and pattern.endswith("/**"):
        base = pattern[:-3]
        return text == base or text.startswith(base + "/")
    # Fast path: "<lit>*"
    if first + 1 == len(pattern) and pattern.endswith("*"):
        prefix = pattern[:-1]
        return text.startswith(prefix) and ("/" not in text[len(prefix):])
    # Fast path: "**/<lit>"
    if pattern.startswith("**/") and ("*" not in pattern[3:]) and ("?" not in pattern[3:]):
        sfx = pattern[3:]
        return text == sfx or text.endswith("/" + sfx)

    # DP fallback (ReDoS-proof)
    plen, tlen = len(pattern), len(text)
    cur = [False] * (tlen + 1)
    cur[0] = True
    pi = 0
    while pi < plen:
        nxt = [False] * (tlen + 1)
        if pi + 3 == plen and pattern[pi:] == "/**":
            for ti in range(tlen + 1):
                if cur[ti]:
                    if ti == tlen:
                        nxt[tlen] = True
                    elif text[ti] == "/":
                        for k in range(ti, tlen + 1):
                            nxt[k] = True
            pi += 3
        elif pi + 2 < plen and pattern[pi : pi + 3] == "**/":
            seen = False
            for ti in range(tlen + 1):
                if cur[ti]:
                    seen = True
                    nxt[ti] = True
                if seen and ti < tlen and text[ti] == "/":
                    nxt[ti + 1] = True
            pi += 3
        elif pi + 1 < plen and pattern[pi : pi + 2] == "**":
            seen = False
            for ti in range(tlen + 1):
                if cur[ti]:
                    seen = True
                if seen:
                    nxt[ti] = True
            pi += 2
        elif pattern[pi] == "*":
            active = False
            for ti in range(tlen + 1):
                if cur[ti]:
                    active = True
                if active:
                    nxt[ti] = True
                if ti < tlen and text[ti] == "/":
                    active = False
            pi += 1
        elif pattern[pi] == "?":
            for ti in range(tlen):
                if cur[ti] and text[ti] != "/":
                    nxt[ti + 1] = True
            pi += 1
        else:
            ch = pattern[pi]
            for ti in range(tlen):
                if cur[ti] and text[ti] == ch:
                    nxt[ti + 1] = True
            pi += 1
        cur = nxt
    return cur[tlen]


TOKEN_RE = re.compile(
    r'\s+|//[^\n]*|==|!=|<=|>=|&&|\|\||"([^"\\]|\\.)*"|-?\d+|[A-Za-z_][A-Za-z0-9_-]*|[@(){},;.!<>]'
)


def tokenize(src: str):
    toks = []
    for m in TOKEN_RE.finditer(src):
        s = m.group(0)
        if s[0].isspace() or s.startswith("//"):
            continue
        if s.startswith('"'):
            toks.append(("STR", s[1:-1]))
        elif s[0].isdigit() or (s[0] == "-" and len(s) > 1):
            toks.append(("INT", int(s)))
        elif s[0].isalpha() or s[0] == "_":
            toks.append(("ID", s))
        else:
            toks.append((s, s))
    toks.append(("EOF", ""))
    return toks


def parse_policy(src: str):
    toks = tokenize(src)
    pos = 0

    def peek():
        return toks[pos]

    def nxt():
        nonlocal pos
        t = toks[pos]
        pos += 1
        return t

    def parse_operand():
        k, v = nxt()
        if k in ("STR", "INT"):
            return ("lit", v)
        if k == "ID":
            if v == "true":
                return ("lit", True)
            if v == "false":
                return ("lit", False)
            if v in ("principal", "action", "resource"):
                return (v, None)
            if v == "context":
                nxt()  # '.'
                key = nxt()[1]
                while peek()[0] == ".":
                    nxt()
                    key += "." + nxt()[1]
                return ("ctx", key)
        raise ValueError(f"unexpected operand {k}:{v}")

    def parse_atom():
        lhs = parse_operand()
        nk, nv = peek()
        if nk in ("==", "!=", "<", "<=", ">", ">="):
            nxt()
            return ("cmp", nk, lhs, parse_operand())
        if nk == "ID" and nv in ("contains", "starts_with"):
            nxt()
            return ("cmp", nv, lhs, parse_operand())
        return ("truthy", lhs)

    def parse_unary():
        if peek()[0] == "!":
            nxt()
            return ("not", parse_unary())
        if peek()[0] == "(":
            nxt()
            e = parse_or()
            nxt()
            return e
        return parse_atom()

    def parse_and():
        lhs = parse_unary()
        while peek()[0] == "&&":
            nxt()
            lhs = ("and", lhs, parse_unary())
        return lhs

    def parse_or():
        lhs = parse_and()
        while peek()[0] == "||":
            nxt()
            lhs = ("or", lhs, parse_and())
        return lhs

    rules = []
    auto_idx = 1
    while peek()[0] != "EOF":
        rid = f"rule_{auto_idx}"
        auto_idx += 1
        while peek()[0] == "@":
            nxt()
            nxt()
            nxt()
            rid = nxt()[1]
            nxt()
        eff = nxt()[1]
        nxt()  # '('
        principal = action = resource = "*"
        while peek()[0] != ")":
            field = nxt()[1]
            val = "*"
            if peek()[0] == "==" or (peek()[0] == "ID" and peek()[1] == "in"):
                nxt()
                val = nxt()[1]
            if field == "principal":
                principal = val
            elif field == "action":
                action = val
            elif field == "resource":
                resource = val
            if peek()[0] == ",":
                nxt()
        nxt()  # ')'
        when = None
        if peek()[0] == "ID" and peek()[1] == "when":
            nxt()
            nxt()  # '{'
            when = parse_or()
            nxt()  # '}'
        if peek()[0] == ";":
            nxt()
        rules.append((rid, eff, principal, action, resource, when))
    return rules


def resolve_op(op, req):
    k, v = op
    if k == "lit":
        return v
    if k == "principal":
        return req["principal"]
    if k == "action":
        return req["action"]
    if k == "resource":
        return req["resource"]
    if k == "ctx":
        return req["context"].get(v, None)
    return None


def eval_expr(node, req):
    """4-valued fail-closed logic: True | False | 'missing' | 'type_mismatch'."""
    k = node[0]
    if k == "truthy":
        v = resolve_op(node[1], req)
        if v is None:
            return "missing"
        return v if type(v) is bool else "type_mismatch"
    if k == "not":
        inner = eval_expr(node[1], req)
        return (not inner) if type(inner) is bool else inner
    if k == "and":
        l = eval_expr(node[1], req)
        if l is False:
            return False
        r = eval_expr(node[2], req)
        if r is False:
            return False
        if l == "type_mismatch" or r == "type_mismatch":
            return "type_mismatch"
        return True if (l is True and r is True) else "missing"
    if k == "or":
        l = eval_expr(node[1], req)
        if l is True:
            return True
        r = eval_expr(node[2], req)
        if r is True:
            return True
        if l == "type_mismatch" or r == "type_mismatch":
            return "type_mismatch"
        return False if (l is False and r is False) else "missing"
    if k == "cmp":
        _, op, lhs, rhs = node
        l = resolve_op(lhs, req)
        r = resolve_op(rhs, req)
        if l is None or r is None:
            return "missing"
        if type(l) is not type(r):
            return "type_mismatch"
        if op == "==":
            return l == r
        if op == "!=":
            return l != r
        if op == "<":
            return (l < r) if type(l) is int else "type_mismatch"
        if op == "<=":
            return (l <= r) if type(l) is int else "type_mismatch"
        if op == ">":
            return (l > r) if type(l) is int else "type_mismatch"
        if op == ">=":
            return (l >= r) if type(l) is int else "type_mismatch"
        if op == "contains":
            return (r in l) if type(l) is str else "type_mismatch"
        if op == "starts_with":
            return l.startswith(r) if type(l) is str else "type_mismatch"
    return "missing"


def evaluate_policy(rules, req):
    permits = []
    forbids = []
    p, a, res = req["principal"], req["action"], req["resource"]
    for rid, eff, rp, ra, rr, when in rules:
        if not glob_match(rp, p):
            continue
        if not glob_match(ra, a):
            continue
        if not glob_match(rr, res):
            continue
        if when is not None:
            ev = eval_expr(when, req)
            matched = (ev is True) if eff == "permit" else (ev is True or ev == "type_mismatch")
            if not matched:
                continue
        if eff == "permit":
            permits.append(rid)
        else:
            forbids.append(rid)
    if forbids:
        return "Deny"
    if permits:
        return "Allow"
    return "Deny"


def main():
    iters = int(sys.argv[1]) if len(sys.argv) > 1 else 25000
    rules = parse_policy(BENCH_25_RULE_POLICY)
    req_allow = {
        "principal": "agent:coder",
        "action": "fs/read_text_file",
        "resource": "/workspace/src/lib.blood",
        "context": {"env": "dev", "risk_score": 15, "readonly": False, "untrusted": False},
    }
    req_forbid = {
        "principal": "agent:coder",
        "action": "fs/read_text_file",
        "resource": "/workspace/.env",
        "context": {"env": "dev", "risk_score": 10, "untrusted": False},
    }

    for _ in range(1000):
        evaluate_policy(rules, req_allow)
        evaluate_policy(rules, req_forbid)

    allow_hits = 0
    t0 = time.perf_counter_ns()
    for _ in range(iters):
        if evaluate_policy(rules, req_allow) == "Allow":
            allow_hits += 1
    allow_ns = time.perf_counter_ns() - t0

    forbid_hits = 0
    t1 = time.perf_counter_ns()
    for _ in range(iters):
        if evaluate_policy(rules, req_forbid) == "Deny":
            forbid_hits += 1
    forbid_ns = time.perf_counter_ns() - t1

    print(
        json.dumps(
            {
                "engine": "python",
                "runtime": f"Python {sys.version.split()[0]}",
                "rules": len(rules),
                "iterations": iters,
                "allow_hits": allow_hits,
                "allow_total_ns": allow_ns,
                "forbid_hits": forbid_hits,
                "forbid_total_ns": forbid_ns,
            }
        )
    )


if __name__ == "__main__":
    main()
