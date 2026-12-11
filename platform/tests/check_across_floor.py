#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""lgolink3d (the user on live, LG-XO-4F44499F, Across reports: "3 exact patterns among the 4 devices", then "No exact
pattern to show"; the lead's spec 2026-12-10): in the exact pattern windows (LG-XO and A-, hostpat_intel lifted()) the
combinations and the sets of reports are listed at ANY count (n >= 1), so what a window counts is what it shows; LG-O and
P- windows keep the floor (SI.MIN_HOSTS) for every role. The lead's condition: the lowered floor only ever shows items
(issue, infection and CVE names) and counts, never an address, hostname or other host-identifying value.

1. across() (Across reports) and services_item() (a services issue's combinations) on made-up data, 2 + 2 hosts in two
   organisations, at n = 1, 2, 3, 4 hosts: lifted (min_hosts 1), every counted combination and set of reports is a row
   (cross_combos_total == rows, report_sets_total == rows, combinations_small == 0); a CVE name under the value floor
   is named; the planted host-unique value (a banner hostname on ONE host) and every address never appear.
   NEGATIVE: the floor put back (min_hosts None) counts rows it does not show (the live bug), so the rule can fail.
2. Outside Across unchanged: services_item() with no min_hosts gives byte-identical JSON to the live code (base/, by
   --base). Across itself is lifted in EVERY window since the user's "5 host rule for across reports should also be
   lifted its across reports" (tests/check_across_lift.py has its value groups).
3. The route and the whole file: the item route lifts only through lifted(code) (LG-XO / LG-AB), never through the role;
   across() lists from svc_patterns.ACROSS_MIN_DEVICES; in hostpat_intel.py every "_total" comes from the same `least`
   rule as its rows (no row skipped against SI.MIN_HOSTS directly). NEGATIVE: the guard flags the old skip put back.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
checks, fails = 0, []
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
PLANTED = "uniq-host-b2.example"


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


# ---------------------------------------------------------------- the made-up index (documentation addresses)
A = ["192.0.2.11", "192.0.2.12"]                 # organisation A: 2 hosts
B = ["198.51.100.21", "198.51.100.22"]           # organisation B: 2 hosts
HOSTS = A + B
VER, CVE, BAN = ("Version", "OpenSSH 9.6"), ("CVE", "CVE-2023-48795"), ("Banner", PLANTED)


def fixture():
    """The services index shape (ServicesIntel.index) for scan_ssh / scan_http, a sinkhole report; the three first
    hosts carry one cross-report pattern, the fourth another (scan_ssl too) and the planted banner."""
    hr = {h: ("scan_http", "scan_ssh") for h in HOSTS[:3]}
    hr[HOSTS[3]] = ("scan_http", "scan_ssh", "scan_ssl")
    items = {h: {"scan_ssh": [VER, CVE]} for h in HOSTS}
    items[HOSTS[3]]["scan_ssh"] = [VER, CVE, BAN]
    vals = {"scan_ssh": {VER: {h: 1 for h in HOSTS}, CVE: {h: 1 for h in HOSTS}, BAN: {HOSTS[3]: 1}}}
    combos = {"scan_ssh": {(VER, CVE): {h: 1 for h in HOSTS[:3]}, (VER, CVE, BAN): {HOSTS[3]: 1}}}
    return {"host_reports": hr, "host_items": items, "sink_rep": {h: {"Sinkhole HTTP": ["examplebot"]} for h in HOSTS},
            "showable": {"scan_ssh": {VER}}, "vals": vals, "combo_hosts": combos,
            "hosts": {"scan_ssh": set(HOSTS)}, "fields": {"scan_ssh": [{"label": "Version", "kind": "exact", "field": "version"},
                                                                     {"label": "CVE", "kind": "exact", "field": "cve"},
                                                                     {"label": "Banner", "kind": "template", "field": "banner"}]},
            "host_issues": {h: {"ssh-weak": 1} for h in HOSTS}, "host_cves": {h: {"CVE-2023-48795"} for h in HOSTS},
            "infected": {h: {"examplebot"} for h in HOSTS}, "days": ["2026-12-09"]}


RUN = r"""
import json, sys
sys.path.insert(0, sys.argv[1]); sys.path.insert(1, sys.argv[2])
import services_intel as SI, hostpat_intel as HI
import check_across_floor as T
class Sv:
    ctx = {}
    def __init__(s, d): s.d = d
    def index(s): return s.d
    def carried(s, hosts, data): return SI.ServicesIntel.carried(None, hosts, data)
mode = sys.argv[3]
out = {}
for n in (1, 2, 3, 4):
    hs = set(T.HOSTS[:n]); kw = {"1": {"min_hosts": 1}, "0": {}, "5": {"min_hosts": 5}}[mode]
    sv = Sv(T.fixture())
    out[n] = {"across": HI.across(sv, hs, False, **kw), "item": HI.services_item(sv, "scan_ssh", hs, False, **kw)}
print(json.dumps(out, sort_keys=True, default=sorted))
"""


def run(tree, lift):
    """across() and services_item() of one tree (plat or live's base), in its own interpreter (the modules by name).
    lift: True (min_hosts 1), False (none given), "5" (the old floor put back)."""
    p = subprocess.run([sys.executable, "-I", "-B", "-c", RUN, tree, os.path.dirname(os.path.abspath(__file__)),
                        "5" if lift == "5" else "1" if lift else "0"],
                       capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise SystemExit(f"run failed ({tree}): {p.stderr[-800:]}")
    return p.stdout


def agree(a, i):
    """[] when what each part counts is what it shows (up to the cut)."""
    bad = []
    if a["cross_combos_total"] != len(a["cross_combos"]):
        bad.append(f"across: {a['cross_combos_total']} combinations counted, {len(a['cross_combos'])} shown")
    if a["report_sets_total"] != len(a["report_sets"]):
        bad.append(f"across: {a['report_sets_total']} sets of reports counted, {len(a['report_sets'])} shown")
    if a["multi_devices"] and not a["cross_combos"]:
        bad.append("across: devices in more than one report, no combination shown")
    if i and (i["combinations_small"] or i["combinations_total"] != len(i["combinations"])):
        bad.append(f"item: {i['combinations_total']} counted, {len(i['combinations'])} shown, {i['combinations_small']} held")
    return bad


def main():
    print("1. Lifted (LG-XO / A-): counted = shown at 1, 2, 3, 4 hosts; items and counts only")
    lifted = json.loads(run(ROOT, True))
    for n in ("1", "2", "3", "4"):
        a, i = lifted[n]["across"], lifted[n]["item"]
        ok(f"n={n}: the counts and the rows agree", not agree(a, i), agree(a, i))
        txt = json.dumps(lifted[n])
        ok(f"n={n}: no address, no planted host-unique value (the banner on one host)", not IPV4.search(txt) and PLANTED not in txt,
           (IPV4.findall(txt)[:3], PLANTED in txt))
    four = lifted["4"]
    ok("n=4 (2+2): both cross-report combinations listed (3 devices and 1), every set of reports listed",
       sorted(x["devices"] for x in four["across"]["cross_combos"]) == [1, 3] and len(four["across"]["report_sets"]) == 2,
       four["across"])
    rows4 = four["item"]["combinations"] + ([four["item"]["single"]] if four["item"]["single"] else [])
    its4 = [it for c in rows4 for it in c["items"]]
    ok("n=4, services_item (outside Across): the CVE name under the value floor is named; a field value under it "
       "(the version on 4 hosts) and the banner stay held, as before",
       "CVE: CVE-2023-48795" in its4 and not any("OpenSSH" in x or "Banner" in x for x in its4), rows4)

    print("1a. Every window's Across (no min_hosts given): counted = shown at 1, 2, 3, 4 hosts")
    plain = json.loads(run(ROOT, False))
    for n in ("1", "2", "3", "4"):
        ok(f"n={n}, no min_hosts (an LG-O / P- window): Across counts what it shows", not agree(plain[n]["across"], None), plain[n]["across"])
    print("1b. NEGATIVE: the floor put back counts rows it does not show")
    floored = json.loads(run(ROOT, "5"))
    neg = agree(floored["4"]["across"], floored["4"]["item"])
    ok("NEGATIVE: min_hosts 5 (the old floor), 4 devices: the check catches counted-but-not-shown", bool(neg), floored["4"]["across"])

    print("2. Outside Across: services_item() byte-identical to the live code")
    BASE = next((sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--base"), os.path.join(ROOT, "..", "base"))
    if os.path.isfile(os.path.join(BASE, "hostpat_intel.py")):
        mine, live = json.loads(run(ROOT, False)), json.loads(run(os.path.abspath(BASE), False))
        ok("services_item() without min_hosts: the same JSON as live's code",
           all(json.dumps(mine[n]["item"], sort_keys=True) == json.dumps(live[n]["item"], sort_keys=True) for n in mine))
    else:
        print(f"  (no live copy at {BASE}: the byte check is run where base/ is; the floored answers above stand)")

    print("3. The route and the whole file")
    src = open(os.path.join(ROOT, "hostpat_intel.py"), encoding="utf-8").read()
    ok("the across route asks across() with no floor of its own (svc_patterns.ACROSS_MIN_DEVICES, never the role)",
       'across(sv, hosts, sees_hosts(), need=None if pid.startswith(("LG-AB-", "LG-KP-")) else need)}' in src
       and "least = SP.ACROSS_MIN_DEVICES if min_hosts is None" in src)
    ok("the item route lifts services_item through lifted(the window's code) only",
       'min_hosts=1 if lifted(str(out.get("pattern") or "")) else None' in src)


    def total_guard(text):
        """[] when no row of a counted list is skipped against SI.MIN_HOSTS directly (every *_total and its rows from `least`)."""
        return [ln.strip() for ln in text.splitlines()
                if re.search(r"(n|len\(ch\))\s*(<|>=)\s*SI\.MIN_HOSTS", ln)]


    ok("whole file: every _total and its rows from the one `least` rule", not total_guard(src), total_guard(src))
    ok("NEGATIVE: the guard flags the old skip put back", bool(total_guard(src.replace("if n < least:", "if n < SI.MIN_HOSTS:"))))

    print(f"\n{checks - len(fails)} of {checks} Across floor checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
