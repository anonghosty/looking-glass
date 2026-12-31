#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The docs, the tutorial and the glossary say what the code does, for the texts that were held back from their
features (heldfix): the auditor's Sign-up conflicts tab, the password reset request's 7 days, the settings read from
.env and the Configuration warning, the public front door's line, the two "cannot be read just now" messages and the
data folder's bell item. Static: the source is read (ast for Python), nothing is imported, run or written.
1. Sign-up conflicts: the keeping time's default and range, the 200 cap, the audit events and the tab's period come
   from signup_conflicts.py / signup_conflicts_audit.py / audit_portal.py, and every text that describes the tab gives
   them; no text still says the auditor does not see what was typed, or a fixed 90 days for the tab; no text, the
   product's own (config_page.py, audit.html, signup-conflicts-audit.js) included, says backups hold entries "until
   they age out" (no backup aging exists): "until those backups are removed".
2. The password reset request: RESET_REQUEST_DAYS from auth.py is in the "Ask an administrator" bullet of both
   USER_GUIDE.md and both SECURITY.md copies.
3. CONFIGURATION.md (both copies): the four settings read at first use and the NOT-in-use words as the code has them.
   AUDIT_LOG_PROOF.md: when an audit entry is on the disk, as audit_disk.py's WAITS has it.
4. TROUBLESHOOTING.md: a heading for the front door's line (deploy/caddy_front.sh), for each of the two "cannot be read
   just now" messages (app.py, api_errors.py), and for the data folder's bell title (data_mode_check.py); the journal
   words and the command named exist in the code; both people-codes key titles of the bell (short, unreadable) are
   named as person_code.py has them.
5. CHANGELOG.md: the auditor's line and the two Fixed lines are in it, wherever their release's part stands; one taken
   out is found.
Negative mode: HELD_DOCS_ROOT=<a tree without heldfix> must FAIL.
Run: .venv/bin/python -I -B tests/check_held_docs_truth.py"""
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("HELD_DOCS_ROOT") or os.path.dirname(HERE)
REL = os.path.join("tools", "release_root")
sys.path.insert(0, HERE)
import lg_guides  # noqa: E402
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


def src(rel):
    # a guide named as in the maintainer's copy is read where a release ships it (lg_guides: ../docs/, ../CHANGELOG.md)
    try:
        with open(os.path.join(ROOT, lg_guides.guide(ROOT, rel)), encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def flat(text):
    """Text with line breaks and runs of spaces made one space (docs wrap at any word)."""
    return " ".join(text.split())


def consts(rel):
    """Module-level NAME = constant (and A, B = c, d) of a Python file, by ast."""
    out = {}
    try:
        tree = ast.parse(src(rel))
    except SyntaxError:
        return out
    for n in tree.body:
        if not isinstance(n, ast.Assign):
            continue
        for t in n.targets:
            if isinstance(t, ast.Name) and isinstance(n.value, ast.Constant):
                out[t.id] = n.value.value
            elif isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple):
                for a, b in zip(t.elts, n.value.elts):
                    if isinstance(a, ast.Name) and isinstance(b, ast.Constant):
                        out[a.id] = b.value
    return out


def pair(rel):
    """(docs/<rel>, tools/release_root/docs/<rel>) texts, flattened."""
    return flat(src(os.path.join("docs", rel))), flat(src(os.path.join(REL, "docs", rel)))


def section(text, start, stop_rx=r"\n#{2,3} "):
    i = text.find(start)
    if i < 0:
        return ""
    m = re.search(stop_rx, text[i + len(start):])
    return text[i:i + len(start) + (m.start() if m else len(text))]


print(f"held docs say what the code does, root {ROOT}")

print("1. Sign-up conflicts: the auditor's tab")
sc = consts("signup_conflicts.py")
d, lo, hi, cap = sc.get("KEEP_DAYS_DEFAULT"), sc.get("KEEP_DAYS_MIN"), sc.get("KEEP_DAYS_MAX"), sc.get("KEEP")
purge = sc.get("PURGE_EVENT")
ok("signup_conflicts.py: the keeping time's default, range and cap are read", None not in (d, lo, hi, cap, purge), sc)
view = consts("signup_conflicts_audit.py").get("VIEW_EVENT")
ok("signup_conflicts_audit.py: the view event is read", bool(view))
audit_src = src("signup_conflicts_audit.py")
ok("the tab's period is the keeping time (keep_days(), not DAYS)", "days = signup_conflicts.keep_days()" in audit_src)
ok("audit_portal.py labels both events", f'LABEL["{view}"]' in src("audit_portal.py") and f'LABEL["{purge}"]' in src("audit_portal.py"))
rng = f"{lo} to {hi}"
cfg_d, cfg_r = pair("CONFIGURATION.md")
for name, t in (("docs", cfg_d), ("release", cfg_r)):
    row = next((ln for ln in src(os.path.join("docs", "CONFIGURATION.md") if name == "docs"
                                 else os.path.join(REL, "docs", "CONFIGURATION.md")).splitlines()
                if ln.startswith("| `SIGNUP_CONFLICT_KEEP_DAYS` |")), "")
    ok(f"CONFIGURATION.md ({name}): the row gives the default, the range, the 200 cap, every removal and read only",
       f"| `{d}` |" in row and rng in row and f"newest {cap}" in row and "on every new one" in row
       and "once a day" in row and "quarterly purge" in row and "read only" in row and "no usable time is kept" in row, row)
gd, gr = pair("USER_GUIDE.md")
for name, t in (("docs", gd), ("release", gr)):
    s = flat(section(src(os.path.join("docs", "USER_GUIDE.md") if name == "docs" else os.path.join(REL, "docs", "USER_GUIDE.md")),
                     "- **Sign-up conflicts:**", r"\n- \*\*"))
    ok(f"USER_GUIDE.md ({name}): the Audit portal's Sign-up conflicts item shows what was typed, the keeping time and the logged view",
       "with what was typed" in s and "`SIGNUP_CONFLICT_KEEP_DAYS`" in s and f"({d} days by default, {rng})" in s
       and f"beyond the newest {cap}" in s and "`DATA_ACCESS_LOG=0`" in s and "time unknown" in s
       and "no matching audit entry" in s, s[:200])
for name, rel in (("docs", os.path.join("docs", "TECHNICAL_REFERENCE.md")), ("release", os.path.join(REL, "docs", "TECHNICAL_REFERENCE.md"))):
    s = flat(section(src(rel), "- `signup_conflicts_audit.py`:", r"\n- `"))
    ok(f"TECHNICAL_REFERENCE.md ({name}): signup_conflicts_audit.py gives the period, the join key, both events and the cap",
       "over the last `SIGNUP_CONFLICT_KEEP_DAYS` days" in s and "`ref`" in s and f"`{view}`" in s and f"`{purge}`" in s
       and f"newest {cap}" in s and f"default {d}, {rng}" in s, s[:200])
arch = flat(src(os.path.join(REL, "docs", "ARCHITECTURE.md")))
ok("ARCHITECTURE.md: the auditor gets the keeping time, with what was typed, the view logged",
   f"`SIGNUP_CONFLICT_KEEP_DAYS` days ({d} by default, {rng})" in arch and f"`{view}`" in arch and f"`{purge}`" in arch
   and f"newest {cap} on every new one" in arch)
for rel in (os.path.join("security_testing", "SECURITY.md"), os.path.join(REL, "docs", "SECURITY.md")):
    s = flat(src(rel))
    ok(f"{rel}: what was typed, who sees it, the logged view, the removals",
       f"for `SIGNUP_CONFLICT_KEEP_DAYS` days (default {d}, {rng})" in s and "permission `audit`" in s
       and "`DATA_ACCESS_LOG=0` does not turn it off" in s and f"beyond the newest {cap} on every new one" in s)
gl = flat(src(os.path.join(REL, "docs", "GLOSSARY.md")))
gjs = src(os.path.join("static", "js", "glossary.js"))
m = re.search(r'\{\s*key:\s*"signup_conflict",[^\n]*?def:\s*"([^"]*)"', gjs)
gdef = m.group(1) if m else ""
want = f"The auditor sees them too, with what was typed, in the Audit portal's Sign-up conflicts tab: what was typed is kept for SIGNUP_CONFLICT_KEEP_DAYS days ({d} by default)"
ok("GLOSSARY.md: the auditor sees them too, for the keeping time", want in gl)
ok("glossary.js (signup_conflict): the same words", want in gdef, gdef[-200:])
tour = src(os.path.join("static", "js", "tour.js"))
m = re.search(r'\["#pane-signups", "Sign-up conflicts", "([^"]*)"\]', tour)
step = m.group(1) if m else ""
ok("tour.js #pane-signups: the keeping time, what was typed, the view logged",
   f"over the keeping time (SIGNUP_CONFLICT_KEEP_DAYS, {d} days by default)" in step and "what was typed (full name" in step
   and "in the audit log" in step, step)
stale = ("What was typed stays with the administrators", "never what was typed, and names","is not shown here: it stays with the",
         "What was typed is not read", "from the audit log over the last 90 days", "gives the auditor 90 days",
         "always over the last 90 days", "entries of the audit log over the last 90 days", "older entries are removed daily |")
texts = {r: flat(src(r)) for r in (os.path.join("docs", "USER_GUIDE.md"), os.path.join(REL, "docs", "USER_GUIDE.md"),
                                   os.path.join("docs", "TECHNICAL_REFERENCE.md"), os.path.join(REL, "docs", "TECHNICAL_REFERENCE.md"),
                                   os.path.join("docs", "CONFIGURATION.md"), os.path.join(REL, "docs", "CONFIGURATION.md"),
                                   os.path.join(REL, "docs", "ARCHITECTURE.md"), os.path.join(REL, "docs", "GLOSSARY.md"),
                                   os.path.join("security_testing", "SECURITY.md"), os.path.join(REL, "docs", "SECURITY.md"),
                                   os.path.join("static", "js", "tour.js"), os.path.join("static", "js", "glossary.js"))}
left = [(r, w) for r, t in texts.items() for w in stale if w in t]
ok("no text still says the auditor does not see what was typed, or a fixed 90 days for the tab", not left, left)
# backups: no backup aging exists in the code (manage/backup.sh keeps what it made), so every text says "until those
# backups are removed", the product's own words too (the lead's decision 4, heldfix 2026-12-10)
product = {r: re.sub(r'"\s+"', "", flat(src(r))) for r in ("config_page.py",os.path.join("templates", "audit.html"),
                                     os.path.join("static", "js", "signup-conflicts-audit.js"))}
aged = [r for r, t in {**texts, **product}.items() if "age out" in t]
ok("no text says backups hold the entries 'until they age out'", not aged, aged)
ok("…the product's three texts say 'until those backups are removed'",
   all("until those backups are removed" in t for t in product.values()), [r for r, t in product.items()
                                                                          if "until those backups are removed" not in t])

print("2. The password reset request")
days = consts("auth.py").get("RESET_REQUEST_DAYS")
ok("auth.py: RESET_REQUEST_DAYS is read", isinstance(days, int), days)
for rel in (os.path.join("docs", "USER_GUIDE.md"), os.path.join(REL, "docs", "USER_GUIDE.md"),
            os.path.join("security_testing", "SECURITY.md"), os.path.join(REL, "docs", "SECURITY.md")):
    b = flat(section(src(rel), "- **Ask an administrator:**", r"\n(- |\n)"))
    ok(f"{rel}: the Ask an administrator bullet gives the {days} days", f"for {days} days" in b, b)

print("3. CONFIGURATION.md: .env in every start mode, and kept settings NOT in use")
title = re.search(r'"title": "(Settings kept on Configuration are NOT in use)"', src("system_alerts.py"))
banner = "Settings kept on this page are NOT in use" in src(os.path.join("static", "js", "config-page.js"))
journal = "Settings → Configuration NOT applied at start" in src("gunicorn.conf.py")
ok("the code has the bell title, the page's banner and the journal words", bool(title) and banner and journal)
four = {"GEO_CACHE_MAX": "geo.py", "SETTLE_MAX_SECONDS": "respcache.py", "COUNT_EVERY_SECONDS": "load_stamps.py",
        "DAY_MAX_AGE_SECONDS": "services.py"}
ok("each of the four settings logs 'is not a whole number' in its module",
   all("is not a whole number" in src(f) and k in src(f) for k, f in four.items()))
for name, t in (("docs", cfg_d), ("release", cfg_r)):
    ok(f"CONFIGURATION.md ({name}): every start mode, the four settings, the bell title, the banner, the journal words",
       "no setting is read before `.env` is loaded" in t and all(f"`{k}`" in t for k in four)
       and '"Settings kept on Configuration are NOT in use"' in t and '"Settings kept on this page are NOT in use"' in t
       and "`Settings → Configuration NOT applied at start`" in t)

print("3b. AUDIT_LOG_PROOF.md: what a power cut can take, as the switch in audit_disk.py has it")
SAID = {True: "are on the disk before they are answered. A power cut can take about the last second of the others",
        False: "A power cut can take about the last second of entries"}
waits, proof = consts("audit_disk.py").get("WAITS"), flat(src(os.path.join("docs", "AUDIT_LOG_PROOF.md")))
ok("the guide says it for the switch as it is, and not the other way", waits in SAID and [k for k, words in SAID.items() if words in proof] == [waits], waits)

print("4. TROUBLESHOOTING.md: the messages a person sees, and the data folder")
tr = src(os.path.join(REL, "docs", "TROUBLESHOOTING.md"))
heads = re.findall(r"^### (.*)$", tr, re.M)
door = re.search(r'respond @down "([^"]*)" 503', src(os.path.join("deploy", "caddy_front.sh")))
door = door.group(1).rstrip(".") if door else ""
ok("the front door's line has its heading", bool(door) and any(f'"{door}"' in h for h in heads), door)
ok("no heading still quotes the old front-door line", not any("Looking Glass is not running" in h for h in heads))
db = re.search(r'msg = "(The report database cannot be read just now)\.', src("app.py"))
ok("app.py's database message has its heading", bool(db) and any(f'"{db.group(1)}"' in h for h in heads))
kd = re.search(r'KEY_DAMAGED = \("(The people codes cannot be read just now),', src("api_errors.py"))
ok("api_errors.py's people-codes message has its heading", bool(kd) and any(f'"{kd.group(1)}"' in h for h in heads))
dm = re.search(r'"title": "([^"]*)"', src("data_mode_check.py"))
ok("data_mode_check.py's bell title has its heading", bool(dm) and any(f'"{dm.group(1)}"' in h for h in heads),
   dm and dm.group(1))
ft = flat(tr)
ok("…the journal words and the command named exist in the code",
   "Report database unavailable" in src("app.py") and os.path.isfile(os.path.join(ROOT, "tools", "envcheck.sh"))
   and "`platform/tools/envcheck.sh`" in ft and "chmod 700 data" in src("data_mode_check.py") and "`chmod 700 data`" in ft
   and '"The key for the people codes is damaged"' in ft and "The key for the people codes is damaged" in src("person_code.py"))
ok("…both key titles of the bell are named, as person_code.py has them (short, and unreadable)",
   '"The key for the people codes cannot be read"' in ft
   and '"title": "The key for the people codes cannot be read"' in src("person_code.py"))
pc = src("person_code.py")
tr_key = [r for r in ("docs/TECHNICAL_REFERENCE.md", "tools/release_root/docs/TECHNICAL_REFERENCE.md")
          if not all(w in flat(src(r)) for w in ('"The key for the people codes is damaged"',
                                                 '"The key for the people codes cannot be read"', "at most once a minute",
                                                 "tests/check_person_key_unreadable.py"))]
ok("TECHNICAL_REFERENCE (both copies) names the damaged-key bell titles, the log line once a minute and the test; the "
   "code has the minute (LOG_EVERY = 60) and logs at error", not tr_key and "LOG_EVERY = 60" in pc
   and ".error(" in pc and "The key for the people codes is damaged" in pc, tr_key)

print("5. CHANGELOG.md")
cl = flat(src(os.path.join(REL, "CHANGELOG.md")))
LINES = ("**The auditor sees what was typed at sign-ups that made no account.**",
         "**Settings read from `.env` in every start mode:**", "**Settings → Configuration says when its values are not in use**")


def lacking(text):
    """The sentences the changelog does not have. The whole file: the part they stand in moves down with each release."""
    return [w for w in LINES if w not in text]


ok("the auditor's line, and the two Fixed lines", not lacking(cl), lacking(cl))
ok("...found also under Older releases; each one taken out is missed", lacking("## Older releases " + " ".join(LINES)) == []
   and all(lacking(" ".join(LINES).replace(w, "")) == [w] for w in LINES))

print(f"\n{checks - len(fails)} of {checks} held-docs checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
