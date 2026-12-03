#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The map's hover text (static/js/app.js geoTooltip, the held copy when there is one) shows every value as text.

1. geoTooltip() runs under node with made-up values that hold markup (<img ...>, <b>) in the report day, the event's
   time and every name: the HTML it returns has no tag but its own (b, br, div), and the values read as &lt;...&gt;.
2. Gate: inside geoTooltip no value is put in as it is (${name} or ${a.b}); only CLICK_HINT, fromTxt (itself built
   with esc) and n()'s word may be, so every value goes through esc(), n() or fmt().

Without node part 1 skips (77); with LG_NO_SKIP=1 it fails instead. Run: .venv/bin/python tests/check_map_tooltip_text.py"""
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
path = os.path.join(held, "app.js.new") if held and os.path.isfile(os.path.join(held, "app.js.new")) else os.path.join(PF, "static", "js", "app.js")
src = open(path, encoding="utf-8").read()
fn = re.search(r"^  function geoTooltip\(.*?^  \}\n", src, re.M | re.S)
consts = "".join(m.group(0) + "\n" for m in (re.search(r"^  const " + k + r" = .*;$", src, re.M) for k in ("placeName", "esc", "CLICK_HINT")) if m)
ok("geoTooltip() and its helpers are found in app.js", bool(fn) and consts.count("const ") == 3)

print("1. geoTooltip() runs")
node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
if not node:
    if os.environ.get("LG_NO_SKIP") == "1":
        ok("node is installed (LG_NO_SKIP=1)", False, "no node")
    else:
        print("SKIPPED: node is not installed here (CI runs this check)")
        sys.exit(77)
elif fn:
    X = "<img src=x onerror=alert(1)>"
    harness = r"""
const fmt = (n) => Math.round(n).toLocaleString("en-US");
const titleCase = (s) => String(s || ""), countryName = (cc) => String(cc || "");
const infName = (ev) => ev.infection || ev.family || ev.tag || "unknown";
const LT = () => ({ also: (d) => " " + String(d || "") });
const X = %s;
const state = { geo: { day: X } };
""" % json.dumps(X) + consts + fn.group(0) + r"""
const place = { city: X, region: X, cc: X };
const ev = { id: "e1", infection: X, attack_class: X, src_ip: X, src_city: X, src_geo: X, dst_ip: X, dst_city: X, dst_geo: X, dst_port: X,
  extracted_date: "2026-11-30T12:00:00" + X };
const out = [
  geoTooltip({ src_name: place, dst_name: place, count: 3, class: X }, { id: "all-flows" }),
  geoTooltip({ ...place, count: 3, hosts: 2, class: X }, { id: "all-src" }),
  geoTooltip({ ...place, count: 3, class: X }, { id: "all-dst" }),
  geoTooltip({ ev }, { id: "arcs" }),
  geoTooltip({ ev: { ...ev, src_ip: "" } }, { id: "pinned" }),
].map((t) => t && t.html);
console.log(JSON.stringify(out));
"""
    r = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=30)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        out = None
        ok("geoTooltip() runs", False, r.stdout + r.stderr)
    if out is not None:
        ok("every kind of drawing has hover text (5)", all(out), out)
        for i, h in enumerate(out):
            tags = set(re.findall(r"<\s*/?\s*([a-zA-Z]+)", h or ""))
            ok(f"hover {i + 1}: only its own tags ({', '.join(sorted(tags))}), no markup from the values", tags <= {"b", "br", "div"}, h)
        ok("the report day and the event's time read as text (&lt;img ...&gt;)", "&lt;img src=x" in out[0] and "&lt;img src=x" in out[3], out[3])

print("\n2. Gate: every value in the hover HTML goes through esc()")
raw = []
if fn:
    # a value put in as it is: ${name} or ${a.b}; only the helper's own pieces may be (the hint, the text built with
    # esc(), and n()'s word, which the code itself passes)
    for x in re.finditer(r"\$\{\s*([A-Za-z_$][\w$.]*)\s*\}", fn.group(0)):
        if x.group(1) not in ("CLICK_HINT", "fromTxt", "w"):
            raw.append(x.group(1))
ok("no value goes into the hover HTML without esc()", bool(fn) and not raw, raw)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
