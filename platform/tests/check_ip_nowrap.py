#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Host tables never break an IP address, a time or a count mid-value (2026-12-08). Source checks, no data.
Page files are read from the held copies ($LG_HELD_DIR/<name>.new) when there is one, else from the installed files.
1. app.css: `.hosts td.nw` keeps its cell on one line, and comes after the "text shows in full" rule that makes
   every `.hosts td` wrap anywhere (same selector weight would lose otherwise; this one is heavier and later).
   `.drill-table td` keeps words whole (break-word, later than that rule), so "Sinkhole" never shows as "Sinkhol e".
2. The tables these cells sit in scroll sideways (.table-wrap, .drill-wrap) instead of squeezing the columns.
3. app.js and services.js: the drill tables mark ip / dst / first / last and numbers "nw"; domains, intervals and
   ports keep wrapping; the top-hosts tables mark the IP, the count and the times "nw"; no IP cell is plain "mono".
4. The other host tables keep their own rule: Abused or Compromised (.it-table td.c-ip) and the advisory (.av-ips).
5. combos.css: a code in the Combinations page's help (LG-C-...) stays on one line.
Run: .venv/bin/python tests/check_ip_nowrap.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = os.environ.get("LG_HELD_DIR", "")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def page(name):
    held = os.path.join(HELD, name + ".new") if HELD else ""
    if held and os.path.exists(held):
        return open(held, encoding="utf-8").read()
    sub = os.path.join("static", "js") if name.endswith(".js") else os.path.join("static", "css")
    return open(os.path.join(HERE, sub, name), encoding="utf-8").read()


def nocomments(css):
    return re.sub(r"/\*.*?\*/", "", css, flags=re.S)


def rules(css, selector):
    """(position, body) of every rule whose selector list contains `selector` exactly."""
    out = []
    for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", nocomments(css)):
        sels = [re.sub(r"\s+", " ", s.strip()) for s in m.group(1).split(",")]
        if selector in sels:
            out.append((m.start(), m.group(2)))
    return out


print("1. app.css: the nowrap cell rule, after the wrap-anywhere rule")
app = page("app.css")
nw, wrap = rules(app, ".hosts td.nw"), rules(app, ".hosts td")
ok("app.css has a .hosts td.nw rule", bool(nw))
ok(".hosts td.nw: white-space: nowrap and overflow-wrap: normal",
   nw and all(re.search(r"white-space:\s*nowrap", b) and re.search(r"overflow-wrap:\s*normal", b) for _, b in nw))
last_wrap = max((p for p, b in wrap if "overflow-wrap: anywhere" in b), default=-1)
ok(".hosts td.nw comes after the last .hosts td wrap-anywhere rule", nw and last_wrap >= 0 and min(p for p, _ in nw) > last_wrap,
   f"nw at {[p for p, _ in nw]}, wrap at {last_wrap}")
dt = rules(app, ".drill-table td")
ok(".drill-table td: words stay whole (overflow-wrap: break-word), after the wrap-anywhere rule",
   dt and any(re.search(r"overflow-wrap:\s*break-word", b) and p > last_wrap for p, b in dt), [p for p, _ in dt])

print("2. the tables scroll sideways")
ok(".table-wrap scrolls sideways", any(re.search(r"overflow(-x)?:\s*auto", b) for _, b in rules(app, ".table-wrap")))
ok(".drill-wrap scrolls (overflow: auto)", any(re.search(r"overflow:\s*auto", b) for _, b in rules(app, ".drill-wrap")))

print("3. the cells marked nw in the page scripts")
js, svc = page("app.js"), page("services.js")
ok("app.js drill: ip, dst, first, last and numbers are 'mono nw'",
   re.search(r'const nw = \["ip", "dst", "first", "last"\]\.includes\(key\) \|\| typeof v === "number";', js)
   and 'el("td", nw ? "mono nw" :' in js)
ok("app.js drill: domain, interval and ports stay 'mono' (they wrap)", '["domain", "interval", "ports"].includes(key) ? "mono" : null' in js)
ok("services.js drill: ip, first, last and numbers are 'mono nw'",
   '["ip", "first", "last"].includes(key) || typeof v === "number" ? "mono nw" : null' in svc)
for n, src, cells in (("app.js", js, ('el("td", "mono nw", h.ip)', 'el("td", "mono nw", fmt(h.count))',
                                      'el("td", "mono nw", t(h.first))', 'el("td", "mono nw", t(h.last))')),
                      ("services.js", svc, ('el("td", "mono nw", h.ip)', 'el("td", "mono nw", fmt(h.events))',
                                            'el("td", "mono nw", (h.last || "").slice(11, 19))'))):
    for c in cells:
        ok(f"{n} top hosts: {c}", c in src)
for n, src in (("app.js", js), ("services.js", svc)):
    plain = re.findall(r'el\("td", "mono", [\w.]*\bip\b\)', src)
    ok(f"{n}: no IP cell left plain 'mono'", not plain, plain[:3])

print("4. the other host tables keep their own rule")
ok("intelligence.css: .it-table td.c-ip nowrap",
   any("nowrap" in b for _, b in rules(page("intelligence.css"), ".it-table td.c-ip")))
ok("advisory.css: .av-ips td:nth-child(1) (the IP column) nowrap",
   any("nowrap" in b for _, b in rules(page("advisory.css"), ".av-ips td:nth-child(1)")))

print("5. the codes in the Combinations page's help")
ok("combos.css: .cb-hero code nowrap: a code never breaks after \"LG-\"",
   any(re.search(r"white-space:\s*nowrap", b) for _, b in rules(page("combos.css"), ".cb-hero code")))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
