#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Messages a browser user sees name no internal path, setting, key file or product (n22c). No database, no service:
the source is read (ast for Python, the Caddyfile text for the front door), nothing is imported or run.
1. app.py _database_unavailable: the 503 message (JSON under /api/, denied.html on pages) is plain words; the reason
   (which setting, which address) stays in the service log line only;
2. api_errors.py KEY_DAMAGED and findings.py KEY_DAMAGED (a damaged people-code key): no file name;
3. deploy/caddy_front.sh: the public line when Looking Glass is down names no product, path or command;
4. static/js/glossary.js: the People codes entry (shown in the browser) names no key file.
Negative mode: N22C_NEG=1 (or --neg) runs the same checks against the unchanged copies (N22C_ROOT, else
../live_before beside this file in the stage) and must FAIL.
Run: .venv/bin/python -I -B tests/check_n22c_messages.py"""
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NEG = os.environ.get("N22C_NEG") == "1" or "--neg" in sys.argv[1:]
ROOT = os.environ.get("N22C_ROOT") or (os.path.join(os.path.dirname(HERE), "live_before") if NEG else os.path.dirname(HERE))
# what a browser user must never read: paths, env setting names, key or config files, tools, the database's product and
# address, the front door's product names
INTERNAL = re.compile(r"[/\\]|\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b|\.(key|env|sh|py|json|service|pem)\b|person_code|envcheck|"
                      r"MongoDB|Mongo|Caddy|gunicorn|journalctl|systemctl|\b\d{1,3}(\.\d{1,3}){3}\b|:\d{2,5}\b")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


def src(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def strings(node, names):
    """Every text a str expression can give: constants, f-string parts, and the texts of local names it interpolates."""
    out = []
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            out.append(n.value)
        elif isinstance(n, ast.FormattedValue):
            v = n.value
            if isinstance(v, ast.Name) and v.id in names:
                out.extend(names[v.id])
            else:
                out.append("{" + ast.unparse(v) + "}")     # anything else interpolated: shown as code, which fails
    return out


def module_const(rel, name):
    for n in ast.parse(src(rel)).body:
        if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
            return " ".join(strings(n.value, {}))
    return None


print(f"n22c visible messages ({'NEGATIVE: the unchanged copies, must FAIL' if NEG else 'the staged copies'}), root {ROOT}")

print("1. app.py: the report database cannot be read")
fn = next((n for n in ast.walk(ast.parse(src("app.py")))
           if isinstance(n, ast.FunctionDef) and n.name == "_database_unavailable"), None)
ok("_database_unavailable is in app.py", fn is not None)
if fn is not None:
    assigns = [n for n in ast.walk(fn)
               if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)]
    local = {}
    for _ in range(2):                         # twice: a name set inside an if (why) is known before msg uses it
        known, local = local, {}
        for a in assigns:
            local.setdefault(a.targets[0].id, []).extend(strings(a.value, known))
    msg = " ".join(local.get("msg", []))
    ok("the message shown (JSON error / denied.html) is plain words", "report database cannot be read" in msg, msg)
    bad = INTERNAL.search(msg)
    ok("...naming no setting, file, tool, address or database product", msg and not bad, bad and (bad.group(0), msg))
    logs = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and ast.unparse(n.func).endswith("logger.error")]
    ok("the reason (why) still goes to the service log", any("why" in ast.unparse(c) for c in logs),
       [ast.unparse(c)[:120] for c in logs])
    shown = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and ast.unparse(n.func) in ("jsonify", "render_template")]
    ok("...and only msg is shown (jsonify / render_template carry msg, never why)",
       shown and all("msg" in ast.unparse(c) and "why" not in ast.unparse(c) for c in shown), [ast.unparse(c) for c in shown])

print("2. A damaged people-code key: the words to the person")
for rel in ("api_errors.py", "findings.py"):
    kd = module_const(rel, "KEY_DAMAGED")
    ok(f"{rel} KEY_DAMAGED says the people codes cannot be read", bool(kd) and "people codes cannot be read" in kd, kd)
    bad = INTERNAL.search(kd or "")
    ok("...naming no key file or path", kd and not bad, bad and (bad.group(0), kd))

print("3. deploy/caddy_front.sh: the public front door when the service is down")
cf = src(os.path.join("deploy", "caddy_front.sh"))
m = re.search(r'respond @down "([^"]*)" 503', cf)
door = m.group(1) if m else ""
ok("the @down answer is there (502/503/504)", bool(door) and "@down expression" in cf, door)
bad = re.search(INTERNAL.pattern + r"|looking.glass", door, re.I)
ok("...naming no product, path, file, unit or command", door and not bad, bad and (bad.group(0), door))

print("4. static/js/glossary.js: the People codes entry (Glossary tab and hovers)")
gl = src(os.path.join("static", "js", "glossary.js"))
m = re.search(r'\{\s*key:\s*"person_code",\s*term:\s*"People codes",\s*def:\s*"([^"]*)"', gl)
gdef = m.group(1) if m else ""
ok("the People codes entry is there", bool(gdef), gdef)
bad = INTERNAL.search(gdef)
ok("...naming no key file or path", gdef and not bad, bad and (bad.group(0), gdef))

print(f"\n{checks - len(fails)} of {checks} n22c visible-message checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
