#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""switches.py: the on/off settings of .env that switch a protection are read by one rule. Every plain value works as
before, a value that is neither on nor off counts as the setting's safe side and is named (never its text), and no
module reads one of these settings past it. Made-up values only; no .env is read.
Run: tests/check_switches.py   (its own #! line: compiled files kept away from the code)"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import switches as S  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


print("1. One file")
pipe = next((p for p in (os.environ.get("LG_TEST_PIPELINE_SRC") or "", os.path.join(REPO, "database"), os.path.join(REPO, "shadowserver"))
             if p and os.path.isfile(os.path.join(p, "shadowserver_pipeline.py"))), "")
ok("the pipeline is beside the platform", bool(pipe))
if pipe:
    same = [open(os.path.join(d, "switches.py"), "rb").read() for d in (HERE, pipe)]
    ok("its switches.py is the platform's, byte for byte", same[0] == same[1])

print("2. Every plain value as before (the rules the modules had until 2026-12-21)")
is1, not0 = (lambda v: v == "1"), (lambda v: v is None or v != "0")
BEFORE = {n: is1 for n in ("PUBLIC_DEMO", "TRUST_PROXY", "ALLOW_INSECURE_REMOTE_LOGIN", "CSP_REPORT_ONLY",
                           "HSTS_INCLUDE_SUBDOMAINS", "HSTS_PRELOAD", "ABUSE_LOCK", "ACTIVITY_BELL")}
BEFORE.update({n: not0 for n in ("MFA_REQUIRED", "REGISTRATION", "DATA_ACCESS_LOG")})
BEFORE["DBSC"] = lambda v: (v or "on").strip().lower() not in ("off", "0", "false", "no")
BEFORE["IMAP_VERIFY_TLS"] = lambda v: ("true" if v is None else v).strip().lower() in ("1", "true", "yes", "on")
ok("every setting has its earlier rule here", set(BEFORE) == set(S.SWITCHES), set(BEFORE) ^ set(S.SWITCHES))
words = [f(w) for w in S.ON + S.OFF for f in (str, str.upper, str.title)]
VALUES = [None, "", " "] + words + [f" {w} " for w in words] + [f"{w}   # x" for w in words] + ["maybe", "2", "ture", "enabled", "-1"]
# the values whose meaning changed, each from the less safe side to what was written, or to the safe side
CHANGED = {("REGISTRATION", "off"), ("PUBLIC_DEMO", "on"), ("TRUST_PROXY", "on")}
for n, (unset, safe, on_words, off_words) in S.SWITCHES.items():
    odd = []
    for v in VALUES:
        now, clear = S.read(n, v)
        if now != BEFORE[n](v) and now != safe:
            odd.append(v)                                       # a change is only ever towards the safe side
        if clear and now != BEFORE[n](v) and (n, "on" if now else "off") not in CHANGED \
                and not (n == "IMAP_VERIFY_TLS" and not (v or "").strip()):
            odd.append(v)
        if not clear and now != safe:
            odd.append(v)
    ok(f"{n}: plain values as before, any change towards the safe side ({'on' if safe else 'off'})", not odd, odd)
ok("the words the documentation gives: exactly as before", all(
    S.read(n, v)[0] == BEFORE[n](v) and S.read(n, v)[1] for n in S.SWITCHES for v in
    (("true", "false") if n == "IMAP_VERIFY_TLS" else ("on", "off") if n == "DBSC" else ("1", "0"))))

app = open(os.path.join(HERE, "app.py"), encoding="utf-8").read()
ok("the audit portal's evidence counts the proxy as HTTPS only when TRUST_PROXY is written as on (the rule itself: unclear is on)",
   [S.plainly_on("TRUST_PROXY", {"TRUST_PROXY": v}) for v in ("1", "yes", "1   # x", "maybe", "0", "")] == [True, True] + [False] * 4
   and not S.plainly_on("TRUST_PROXY", {}) and S.on("TRUST_PROXY", {"TRUST_PROXY": "maybe"})
   and re.search(r'"tls": lambda: .* or switches\.plainly_on\("TRUST_PROXY"\)', app))

print("3. MAIL_AUTH")
old = lambda v: (lambda x: "off" if x in ("off", "0", "false", "no") else "enforce" if x in ("enforce", "block", "on") else "log")((v or "log").strip().lower())  # noqa: E731
plain = [f(w) for w in ("log", "enforce", "block", "on", "off", "0", "false", "no") for f in (str, str.upper, lambda x: f" {x} ")] + [None, ""]
ok("its words mean what they meant", all(S.mail_auth(v) == (old(v), True) for v in plain), [v for v in plain if S.mail_auth(v) != (old(v), True)])
ok("anything else counts as enforce and is named", all(S.mail_auth(v) == ("enforce", False)
   for v in ("enforce   # x", "off   # x", "lgo", "logs", "# log", "1", "true")))
ok("log with a comment behind it stays log and is named", all(S.mail_auth(v) == ("log", False) for v in ("log # x", "LOG   # off", "log\t#")))

print("4. What is said")
env = {"IMAP_VERIFY_TLS": "true   # secret-words", "MAIL_AUTH": "log   # secret-words", "REGISTRATION": "secret-words", "MFA_REQUIRED": "1"}
said = S.problems(S.PIPELINE + S.PLATFORM, env)
ok("one sentence for each unclear setting, with what it counts as and what to write", len(said) == 3
   and any(x.startswith("IMAP_VERIFY_TLS is neither on nor off, so it counts as on: remove the line or write IMAP_VERIFY_TLS=true") for x in said)
   and "IMAP_VERIFY_TLS=false" not in str(said)
   and any(x.startswith("REGISTRATION is neither on nor off, so it counts as off: write REGISTRATION=1 or") for x in said), said)
ok("...MAIL_AUTH with the mode it counts as", "MAIL_AUTH is neither log, enforce nor off, so it counts as log: write one of the three" in said, said)
ok("never the value itself", "secret-words" not in str(said))
ok("a mailbox read over Google's or Microsoft's API has no certificate setting to name",
   not S.problems(("IMAP_VERIFY_TLS",), dict(env, MAIL_PROVIDER="gmail_api")))

print("5. Nobody reads one of these settings past switches.py")
rx = re.compile(r"""(?:(?:environ|env|penv)(?:\.get\(|\[)|\b(?:getenv|_env)\()\s*["'](%s)["']""" % "|".join(list(S.SWITCHES) + ["MAIL_AUTH"]))
# a value handed straight to switches.py, or to worker_settings.eff_auth, which asks it
through = re.compile(r"""\b(?:switches\.|eff_)\w+\((?:["']\w+["'],\s*)?(?:os\.environ|p?env)\.get\(["']\w+["']\)\)""")


def reads_past(ln):
    return bool(rx.search(through.sub("", ln)))


FOUND = ('if os.environ.get("MFA_REQUIRED") == "1":', 'x = os.environ["TRUST_PROXY"]', "x = penv.get('IMAP_VERIFY_TLS')",
         'if os.getenv("MFA_REQUIRED") == "1":', 'x = _env("IMAP_VERIFY_TLS") == "true"', 'x = env.get("MAIL_AUTH")  # not switches.on',
         'x = eff_auth(env.get("MAIL_AUTH")) or env.get("MAIL_AUTH")')
LEFT = ('x = switches.on("MFA_REQUIRED")', 'x = switches.mail_auth(env.get("MAIL_AUTH"))[0]', 'x = eff_auth(env.get("MAIL_AUTH"))',
        'x = switches.read("TRUST_PROXY", os.environ.get("TRUST_PROXY"))', 'x = os.getenv("MFA_REQUIRED_NOTE")', 'x = _env("IMAP_SERVER")')
ok("planted: each way of reading one past it is found", all(map(reads_past, FOUND)), [ln for ln in FOUND if not reads_past(ln)])
ok("planted: a reader that goes through it, and another setting, are left alone", not any(map(reads_past, LEFT)),
   [ln for ln in LEFT if reads_past(ln)])
past = []
for d in filter(None, (HERE, pipe)):
    for top, dirs, files in os.walk(d):
        dirs[:] = [x for x in dirs if x not in ("tests", ".venv", ".venvs", "__pycache__", "data", "node_modules", "shared", "backups")]
        for f in files:
            if f.endswith(".py") and f != "switches.py":
                with open(os.path.join(top, f), encoding="utf-8") as fh:
                    past += [f"{f}:{i}" for i, ln in enumerate(fh, 1) if reads_past(ln)]
ok("every reader goes through it", not past, past)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
