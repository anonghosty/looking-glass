#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Processing held-back reports (Settings -> Workers, static/js/pipeline-settings.js, the held copy when there is one)
asks in the page's own dialog (confirm-list.js), never the browser's confirm():

1. The button's handler runs under node with made-up held reports (one with a long name that is not a Shadowserver
   report name): the dialog's text starts with the warning, one row per file name, each name cut to 120 characters
   (saying how many more), the count of reports in the title; Cancel sends nothing, Process sends exactly the ids.
2. Gate: templates/settings.html loads confirm-list.js before pipeline-settings.js, and the handler calls no confirm().

Without node part 1 skips (77); with LG_NO_SKIP=1 it fails instead. Run: .venv/bin/python tests/check_held_release_dialog.py"""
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
pick = lambda name, sub: (os.path.join(held, name + ".new") if held and os.path.isfile(os.path.join(held, name + ".new"))
                          else os.path.join(PF, sub, name))
src = open(pick("pipeline-settings.js", "static/js"), encoding="utf-8").read()
tpl = open(pick("settings.html", "templates"), encoding="utf-8").read()
h = re.search(r"^    go\.addEventListener\(\"click\", async \(\) => \{\n      const chosen = .*?^    \}\);\n", src, re.M | re.S)
ok("the Process button's handler is found", bool(h))

print("1. The handler runs")
node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
    else:
        print("SKIPPED: node is not installed here (CI runs this check)")
        sys.exit(77)
elif h:
    LONG = "report-" + "x" * 300 + ".csv"
    held_rows = [{"id": "h1", "result": "fail", "reason": "no DKIM signature", "names": [
                     {"file": "2026-11-30-scan_http-example-asn.csv", "shadowserver": True, "label": "HTTP", "date": "2026-11-30"},
                     {"file": LONG, "shadowserver": False}]},
                 {"id": "h2", "result": "fail", "reason": "unknown sender", "names": [], "files": 1}]
    prog = r"""
let handler = null, confirmed = 0, sent = null, asked = [];
const go = { disabled: false, addEventListener: (e, f) => { handler = f; } };
const d = { held: %s };
const boxes = [{ checked: true, value: "h1" }, { checked: true, value: "h2" }];
const S = { unlocked: true };
const say = () => {}, askPassword = () => {}, showHeld = () => {}, sync = () => {};
const names = (h) => (h.names || []).map((n) => n.file).join(", ") || `${h.files} file(s)`;
const api = async (url, body) => { sent = { url, body }; return { note: "" }; };
globalThis.confirm = () => { confirmed++; return true; };
let answer = false;
globalThis.window = { LGConfirmList: { open: async (o) => { asked.push(o); return answer; } }, LGLoader: { errorText: (e) => String(e) }, LGShare: { count: (n, one) => `${n} ${one}${n === 1 ? "" : "s"}` } };
""" % json.dumps(held_rows) + h.group(0) + r"""
(async () => {
  await handler(); const cancelSent = sent;
  answer = true; await handler();
  console.log(JSON.stringify({ confirmed, asked, cancelSent, sent }));
})();
"""
    r = subprocess.run([node, "-e", prog], capture_output=True, text=True, timeout=30)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        out = None
        ok("the handler runs", False, r.stdout + r.stderr)
    if out:
        ok("the browser's confirm() is never used", out["confirmed"] == 0, out["confirmed"])
        ok("the page's own dialog asks (LGConfirmList)", len(out["asked"]) == 2, len(out["asked"]))
        if out["asked"]:
            o = out["asked"][0]
            ok("the warning comes first: the dialog's text opens with it", (o.get("intro") or "").startswith("Some files do NOT have Shadowserver report names"), o.get("intro"))
            ok("the title gives the count of reports", "these 2 held-back reports" in o.get("title", ""), o.get("title"))
            rows = o.get("rows") or []
            ok("one row per file name (3: two files and one report without a named file)", len(rows) == 3, [x.get("title", "")[:40] for x in rows])
            ok("a report without a named file: '1 file', never 'file(s)'", rows[-1:] and rows[-1]["title"] == "1 file", rows[-1:])
            ok("every name is cut to 120 characters, saying how many more", all(len(x["title"]) <= 120 + 30 for x in rows)
               and any(x["title"].endswith(f"[{len(LONG) - 120} more characters]") for x in rows), [len(x["title"]) for x in rows])
            ok("the file that is not a Shadowserver report name is marked in its row", any(x["sub"].startswith("NOT a Shadowserver report name") for x in rows), rows)
        ok("Cancel sends nothing", out["cancelSent"] is None, out["cancelSent"])
        ok("Process sends exactly the chosen ids", out["sent"] == {"url": "/api/pipeline/release", "body": {"ids": ["h1", "h2"]}}, out["sent"])

print("\n2. Gate")
a, b = tpl.find("js/confirm-list.js"), tpl.find("js/pipeline-settings.js")
ok("settings.html loads confirm-list.js before pipeline-settings.js", 0 <= a < b, (a, b))
ok("the handler calls no confirm()", bool(h) and not re.search(r"(?<![\w.])confirm\(", h.group(0)))

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
