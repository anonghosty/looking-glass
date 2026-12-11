#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pattern windows' deep drill-down (2026-12-11, the user: a Known pattern's issues showed "0 records", "the
organisations listed are also useless", "these have to be tickable for every combo code type for organisations", and
the review page's Executive had no platform switch). Read from the source, read-only:

  1. hostpat_intel: PID_RX takes LG-KP (10 hex), refuses a short one; window_base has a Known pattern branch on the
     row's day (combos_pattern.hosts_on, hostpat_more.KP_KEY) and one organisation's part of an LG-XO (no Match);
     the KP item route keeps the floor for a researcher ("fewer");
  2. org-patterns.js: a Known pattern with its code asks the per-item and across routes; every organisation of an
     LG-XO or LG-KP window opens its own part (?org=);
  3. intel.js: the organisation pane carries the drill-down button and a way back; an Across reports with every
     device in one report says so, not "0 combinations";
  4. combos-enrich.js + combo_review.py: a pattern search's infections, CVEs/issues and across-report patterns are
     tickable and sent (codes), with no download lock (needs_review off for patterns), a whole-pattern send allowed;
  5. management.css: the review page's embedded Executive keeps its platform switch.
Each rule is also run on a planted copy that breaks it (it must FAIL there). Run: python3 -B tests/check_pattern_org_drill.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {str(detail)[:300]}" if detail else ""))


def src(rel):
    with open(os.path.join(PF, rel), encoding="utf-8") as f:
        return f.read()


HI, OP, IJ = src("hostpat_intel.py"), src("static/js/org-patterns.js"), src("static/js/intel.js")
CE, CR, MC = src("static/js/combos-enrich.js"), src("combo_review.py"), src("static/css/management.css")

# 1. the routes
m = re.search(r'PID_RX = re\.compile\(r"(.+?)"\)', HI)
rx = re.compile(m.group(1)) if m else None
ok("1 PID_RX takes LG-KP-<10 hex>", bool(rx and rx.match("LG-KP-8C6D353D0B")))
ok("1 PID_RX refuses LG-KP-<8 hex> (planted)", bool(rx) and not rx.match("LG-KP-8C6D353D"))


def kp_branch(text):
    return bool(re.search(r'if code\.startswith\("LG-KP-"\):.*?KP_KEY.*?CP\.hosts_on\(res, entry\)', text, re.S))


ok("1 window_base: Known pattern hosts on the row's day", kp_branch(HI))
ok("1 window_base rule fails without hosts_on (planted)", not kp_branch(HI.replace("CP.hosts_on(res, entry)", "set()")))
ok("1 LG-XO: one organisation's part, no Match", '"match": None, "items": want' in HI and "if org not in {str(a) for a in orgs}" in HI)
ok("1 KP item: the floor kept (fewer)", bool(re.search(r'startswith\("LG-KP-"\):.*?state="fewer"', HI[HI.index("def api_pattern_intel"):], re.S)))

# 2. the page's openers


def kp_urls(text):
    return "intelUrl: kp ? (k) => pv(`/api/intel/patterns/${encodeURIComponent(kp)}/intel" in text and "acrossUrl: kp ?" in text


ok("2 Known pattern asks per-item + across", kp_urls(OP))
ok("2 rule fails with intelUrl null (planted)", not kp_urls(OP.replace("intelUrl: kp ? (k) =>", "intelUrl: null, x: (k) =>")))
ok("2 an organisation's part asks ?org=", "function openOrgPart(" in OP and "org=${encodeURIComponent(x.asn)}" in OP)
ok("2 LG-XO and LG-KP organisations open their part", OP.count("openOrgPart(") >= 3)

# 3. the window
ok("3 organisation pane: drill-down button", "Drill down into ${x.label}" in IJ and "o.orgOpen(x)" in IJ)
ok("3 a way back to the whole pattern", "The whole pattern" in IJ and "o.backTo()" in IJ)
ok("3 one report only is said", "in one report only:" in IJ)

# 4. ticks on pattern searches


def pattern_ticks(ce, cr):
    return ("draw(out, d.enrich, pat || undefined, pat)" in ce and "codes: pat ? [...ticked] : []" in ce
            and 'job["needs_review"] = not pattern and' in cr and '.get("kind") != "p" and not (codes' in cr)


ok("4 pattern search: ticks drawn, sent, no lock", pattern_ticks(CE, CR))
ok("4 rule fails when codes are not sent (planted)", not pattern_ticks(CE.replace("codes: pat ? [...ticked] : []", "codes: []"), CR))
ok("4 sent: ticks locked", "locked = true" in CE and "cb.disabled = locked" in CE)

# 5. the review page's switch


def switch_shown(css):
    return not re.search(r"\.mg-embed \.mg-switch[^{]*\{[^}]*display:\s*none", css)


ok("5 embedded Executive keeps its platform switch", switch_shown(MC))
ok("5 rule fails on the old hiding rule (planted)", not switch_shown(MC + "\n.mg-embed .mg-switch { display: none !important; }"))

# 6. the review page's switch shows each platform's own drill-down code (the user's screenshot: the services LG-A on
# Infections & attacks read 0)
RJ, MJ = src("static/js/review.js"), src("static/js/management.js")


def alt_used(rj, mj):
    return ("&alt=${encodeURIComponent(alt)}" in rj and "v[6]" in rj
            and "const code = hasAlt ? ALT[b.dataset.plat]" in mj and "b.disabled = true" in mj)


ok("6 the review passes each platform's LG-A; the switch uses it", alt_used(RJ, MJ))
ok("6 rule fails when the switch carries the shown code (planted)",
   not alt_used(RJ, MJ.replace("const code = hasAlt ? ALT[b.dataset.plat]", "const code = (state.filters[state.plat] || {}).code; void")))

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
