#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A link the pages build from data opens only an http(s) address; anything else (javascript:, data:, vbscript:) is
shown as plain text, never as a link.

1. The guards run under node: httpUrl() of mp-cards.js (the map's, shared since lgolink3d), intelligence.js, kb-services.js, beacon-unknown.js, advisory.js,
   services.js and acode.js (where a page of this site, "/intel/...", counts as http(s)) on made-up addresses.
2. Gate, over every static/js file (the held copy when there is one): each `X.href = <value>` whose value is not a
   fixed address ("/...", "#...", "https://...") has an http(s) check (httpUrl(, safe(, .protocol) on that line or
   the five lines before it. Page moves (location.href = ...) and downloads (URL.createObjectURL) are not links;
   two small helpers whose every caller passes a page of this site are listed by name and their callers checked.

Without node part 1 skips (77); with LG_NO_SKIP=1 it fails instead. Run: .venv/bin/python tests/check_js_link_schemes.py"""
import glob
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info and not cond else ""), flush=True)


held = os.environ.get("LG_HELD_DIR", "")
pick = lambda name: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                     else os.path.join(PF, "static", "js", name))
NAMES = sorted(os.path.basename(f) for f in glob.glob(os.path.join(PF, "static", "js", "*.js")))
SRC = {n: open(pick(n), encoding="utf-8").read() for n in NAMES}

print("1. The guards run")
GUARD = re.compile(r"^ *(?:const httpUrl = \(u\) => \{.*?\};|function httpUrl\(u\) \{.*?\})$", re.M)
BAD = ["javascript:alert(1)", "JaVaScRiPt:alert(1)", " javascript:alert(1)", "data:text/html,x", "vbscript:x", "", None, 5]
GOOD = ["https://www.shadowserver.org/what-we-do/network-reporting/", "http://203.0.113.7/x"]
node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
    else:
        print("SKIPPED: node is not installed here (CI runs this check)")
        sys.exit(77)
else:
    # app.js's httpUrl() moved with the name cards to mp-cards.js (lgolink3d); app.js takes it from there
    for name in ("mp-cards.js", "intelligence.js", "kb-services.js", "beacon-unknown.js", "advisory.js", "services.js", "acode.js"):
        m = GUARD.search(SRC[name])
        ok(f"{name}: has httpUrl()", bool(m))
        if not m:
            continue
        prog = ("globalThis.location = { href: 'https://lg.example.org/intel/LG-A-1' };\n" + m.group(0).strip()
                + f"\nconst B = {json.dumps(BAD)}, G = {json.dumps(GOOD)};"
                + "\nconsole.log(JSON.stringify({ bad: B.map(httpUrl), good: G.map(httpUrl), page: httpUrl('/intel/LG-A-2') }));")
        r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
        try:
            out = json.loads(r.stdout)
        except ValueError:
            ok(f"{name}: httpUrl() runs", False, r.stdout + r.stderr)
            continue
        ok(f"{name}: javascript:, data:, vbscript:, empty and non-text are never a link", not any(out["bad"]), out["bad"])
        ok(f"{name}: http and https addresses are", all(out["good"]), out["good"])
        if name == "acode.js":
            ok("acode.js: a page of this site (/intel/...) is a link", out["page"] is True, out)

print("\n2. Gate: every link built from data is checked")
HREF = re.compile(r"(\b[\w.$]+)\.href\s*=\s*([^;]+)")
FIXED = re.compile(r"""^[`"'](/|#|https://)""")
CHECK = re.compile(r"httpUrl\(|\bsafe\(|\.protocol")
# helpers whose callers are all pages of this site: (file, the helper's line, how each caller passes the address)
HELPERS = {("advisory-portal.js", "const link = (href, text) =>"): re.compile(r"\blink\(`/"),
           ("findings.js", "const link = (label, href, title) =>"): re.compile(r"\blink\([^\n]*?, `/")}
# one of two pages of this site, chosen on a line of its own: both addresses are fixed there
PICKED = re.compile(r'const \[(\w+), \w+\] = [^;?]+ \? \["/(?![/\\])[^"]*", "[^"]*"\] : \["/(?![/\\])[^"]*", "[^"]*"\];')
picked = lambda value, before: any(m and m[1] == value for m in map(PICKED.search, before))  # noqa: E731
unchecked = []
for name in NAMES:
    lines = SRC[name].split("\n")
    for i, line in enumerate(lines):
        for m in HREF.finditer(line):
            target, value = m.group(1), m.group(2).strip()
            if target.endswith("location") or FIXED.match(value) or value.startswith("URL.createObjectURL("):
                continue
            if any(CHECK.search(x) for x in lines[max(0, i - 5):i + 1]) or picked(value, lines[max(0, i - 5):i]):
                continue
            helper = next(((k, rx) for k, rx in HELPERS.items() if k[0] == name and k[1] in line), None)
            if helper:
                calls = len(re.findall(r"\blink\(", SRC[name]))
                good = len(helper[1].findall(SRC[name]))
                if calls == good:
                    continue
            unchecked.append(f"{name}:{i + 1}: {value[:60]}")
PAIR = 'const [to, words] = home ? ["/account", "Your account"] : ["/", "Overview"];'
ok("a link to one of two fixed pages of this site is none built from data", picked("to", [PAIR]))
ok("NEGATIVE: ...a javascript: address, another site or data in the pair, or another name, is", not any(picked("to", [PAIR.replace('"/account"', x)]) for x in ('"javascript:x"', '"//example.org"', '"/\\example.org"', "page"))
   and not picked("other", [PAIR]))
ok(f"every link built from data has an http(s) check ({len(NAMES)} files)", not unchecked, "; ".join(unchecked))

print("\n3. Every page whose script asks the shared function loads it")
PAGES = {os.path.basename(f): open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(PF, "templates", "*.html"))}
loads = lambda page, name: f"js/{name}.js" in page or f'"{name}"' in page  # noqa: E731
ASK = {n[:-3] for n, s in SRC.items() if re.search(r"window\.LGMp\.(httpUrl|extLink)\(", s)}


def without(pages):
    return sorted(p for p, text in pages.items() if any(loads(text, n) for n in ASK) and not loads(text, "mp-cards"))


ok("mp-cards.js is on each of them", ASK >= {"location-data", "outside-sources", "visitor-report-kit"} and not without(PAGES), (sorted(ASK), without(PAGES)))
ok("NEGATIVE: a page without it is named", without({"x.html": "filename='js/location-data.js'"}) == ["x.html"])

print("\n4. A host's address never takes the place of its reference: that would put it into an address")
INSTEAD = re.compile(r"\b(?:\w+_)?ref\b\s*(?:\|\||\?\?|\?[^.?:][^:\n]*:)\s*[\w.?]*ip\b")
instead = lambda sources: [f"{n}: {m.group(0)}" for n, s in sources.items() for m in INSTEAD.finditer(s)]  # noqa: E731
ok(f"no script does ({len(NAMES)} files)", not instead(SRC), "; ".join(instead(SRC)))
PLANTED = ("ev.src_ref || ev.src_ip", "h.ref || h.ip", "h.ref ?? h.ip", "e.ip_ref ? e.ip_ref : e.ip")
ok("NEGATIVE: each way to do it is found; the reference alone is not", all(instead({"x.js": x}) for x in PLANTED) and not instead({"x.js": 'drillTo(d, h.ref, h.ip); a.ref || ""'}), [x for x in PLANTED if not instead({"x.js": x})])

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
