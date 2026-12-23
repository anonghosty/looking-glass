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
   lifted its across reports" (tests/check_across_lift.py has its value groups). With no earlier code beside this one
   (an installation, a release): the lasting form of the same rule, as tests/check_across_lift.py does: without
   min_hosts, services_item() keeps the floor (no value or combination under SI.MIN_HOSTS hosts shown, the held ones
   counted) on the made-up data, and its code sets least = SI.MIN_HOSTS when min_hosts is None and keeps the one show
   rule whole. NEGATIVE: the rule flags the lifted answer, the floor taken out of the code and the show rule widened.
   Always, over the floor (6 hosts): the value the report allows is shown, the one it does not is held.
3. The route and the whole file: the item route lifts only through lifted(code) (LG-XO / LG-AB), never through the role;
   across() lists from svc_patterns.ACROSS_MIN_DEVICES; in hostpat_intel.py every "_total" comes from the same `least`
   rule as its rows (no row skipped against SI.MIN_HOSTS directly). NEGATIVE: the guard flags the old skip put back.
"""
import ast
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


# over the floor: 6 hosts in two organisations, a value the report allows (VER) and one it does not (PROD) on all six
HOSTS6 = ["192.0.2.31", "192.0.2.32", "192.0.2.33", "198.51.100.41", "198.51.100.42", "198.51.100.43"]
PROD = ("Product", "ExampleServer 1.0")


def fixture6():
    """The same index shape for scan_ssh on HOSTS6: VER (showable) and PROD (not showable) on every host, one exact set."""
    return {"host_reports": {h: ("scan_ssh",) for h in HOSTS6}, "host_items": {h: {"scan_ssh": [VER, PROD]} for h in HOSTS6},
            "sink_rep": {}, "showable": {"scan_ssh": {VER}},
            "vals": {"scan_ssh": {VER: {h: 1 for h in HOSTS6}, PROD: {h: 1 for h in HOSTS6}}},
            "combo_hosts": {"scan_ssh": {(VER, PROD): {h: 1 for h in HOSTS6}}}, "hosts": {"scan_ssh": set(HOSTS6)},
            "fields": {"scan_ssh": [{"label": "Version", "kind": "exact", "field": "version"},
                                    {"label": "Product", "kind": "exact", "field": "product"}]},
            "host_issues": {}, "host_cves": {}, "infected": {}, "days": ["2026-12-09"]}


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
if mode == "6":        # services_item() with no min_hosts on the 6-host index
    print(json.dumps(HI.services_item(Sv(T.fixture6()), "scan_ssh", set(T.HOSTS6), False), sort_keys=True, default=sorted))
    raise SystemExit(0)
out = {}
for n in (1, 2, 3, 4):
    hs = set(T.HOSTS[:n]); kw = {"1": {"min_hosts": 1}, "0": {}, "5": {"min_hosts": 5}}[mode]
    sv = Sv(T.fixture())
    out[n] = {"across": HI.across(sv, hs, False, **kw), "item": HI.services_item(sv, "scan_ssh", hs, False, **kw)}
print(json.dumps(out, sort_keys=True, default=sorted))
"""


def run(tree, lift):
    """across() and services_item() of one tree (plat or live's base), in its own interpreter (the modules by name).
    lift: True (min_hosts 1), False (none given), "5" (the old floor put back), "6" (the 6-host index, none given)."""
    p = subprocess.run([sys.executable, "-I", "-B", "-c", RUN, tree, os.path.dirname(os.path.abspath(__file__)),
                        lift if lift in ("5", "6") else "1" if lift else "0"],
                       capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise SystemExit(f"run failed ({tree}): {p.stderr[-800:]}")
    return p.stdout


def agree(a, i):
    """[] when what each part counts is what it shows, with the groups it names as not listed (2026-12-21: the total is
    every group, no longer only the rows; a remainder under a floor has no number and never makes up the difference)."""
    bad = []
    if a["cross_combos_total"] != len(a["cross_combos"]) + (a["cross_combos_smaller"]["groups"] or 0):
        bad.append(f"across: {a['cross_combos_total']} combinations counted, {len(a['cross_combos'])} shown")
    if a["tally"]["groups_total"] != len(a["tally"]["groups"]) + (a["tally"]["smaller"]["groups"] or 0) or a["report_sets_total"] != len(a["report_sets"]):
        bad.append(f"across: {a['report_sets_total']} sets of reports counted, {len(a['report_sets'])} shown")
    if a["multi_devices"] and not a["cross_combos"]:
        bad.append("across: devices in more than one report, no combination shown")
    if i and (i["combinations_small"] or i["combinations_total"] != len(i["combinations"])):
        bad.append(f"item: {i['combinations_total']} counted, {len(i['combinations'])} shown, {i['combinations_small']} held")
    return bad


def floor_kept(answer, floor):
    """[] when services_item() kept the floor in every n of an answer of run(): no combination and no value on fewer
    than `floor` hosts shown, and something held (else the made-up data tests nothing)."""
    bad, held = [], 0
    for n, part in sorted(answer.items()):
        i = part["item"]
        if not i:
            continue
        rows = i["combinations"] + ([i["single"]] if i["single"] else [])
        bad += [f"n={n}: a combination on {c['hosts']} host(s) shown" for c in rows if c["hosts"] < floor]
        bad += [f"n={n}: a {k['kind']} value on {v['hosts']} host(s) shown" for k in i["indicators"] for v in k["values"]
                if v["hosts"] < floor]
        held += i["combinations_small"] + sum(k["hidden"] for k in i["indicators"])
    if not held:
        bad.append("nothing held at 1 to 4 hosts: the made-up data tests nothing")
    return bad


FLOOR_CODE = ("least = SI.MIN_HOSTS if min_hosts is None else max(1, int(min_hosts))", "lifted = least < SI.MIN_HOSTS")
SHOW_RULE = "it in allowed and len(c) >= SI.MIN_HOSTS or (lifted and bool(SI.CVE_NAME.match(str(it[1]))))"


def floor_code(text):
    """[] when services_item() in this hostpat_intel.py text keeps the floor unless min_hosts is given, each statement
    whole as Python reads it (ast.unparse: comments and layout apart, nothing added to a line): FLOOR_CODE, the one
    condition of the `show` set equal to SHOW_RULE, and `if len(ch) < least:`; else what is missing."""
    fn = next((n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef) and n.name == "services_item"), None)
    if fn is None:
        return ["no services_item() in hostpat_intel.py"]
    assigns = [n for n in ast.walk(fn) if isinstance(n, ast.Assign)]
    missing = [x for x in FLOOR_CODE if x not in {ast.unparse(n) for n in assigns}]
    shows = [n.value for n in assigns if [ast.unparse(t) for t in n.targets] == ["show"]]
    conds = [ast.unparse(g.ifs[0]) for v in shows if isinstance(v, ast.SetComp) for g in v.generators if len(g.ifs) == 1]
    if conds != [SHOW_RULE]:
        missing.append(f"show = {{... if {SHOW_RULE}}} (found {conds})")
    if not any(isinstance(n, ast.If) and ast.unparse(n.test) == "len(ch) < least" for n in ast.walk(fn)):
        missing.append("if len(ch) < least:")
    return missing


def floor_at6(i):
    """[] when services_item() with no min_hosts on the 6-host index (over the floor) shows the value the report
    allows (VER) and holds, and counts, the one it does not (PROD), in the values and in the exact set alike."""
    bad6 = []
    if not i:
        return ["no answer for the 6 hosts"]
    vals = {(k["kind"], v["value"]) for k in i["indicators"] for v in k["values"]}
    items = [x for c in i["combinations"] + ([i["single"]] if i["single"] else []) for x in c["items"]]
    if VER not in vals or not any(VER[1] in x for x in items):
        bad6.append(f"the allowed value on 6 hosts is not shown ({sorted(vals)}, {items})")
    if PROD in vals or any(PROD[1] in x for x in items):
        bad6.append(f"the value the report does not allow is shown ({sorted(vals)}, {items})")
    if not any(k["kind"] == PROD[0] and k["hidden"] for k in i["indicators"]):
        bad6.append("the value the report does not allow is not counted as held")
    return bad6


def floor_of(tree):
    """SI.MIN_HOSTS as services_intel of this tree has it (its own interpreter, as run())."""
    p = subprocess.run([sys.executable, "-I", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
                        "import services_intel as SI; print(int(SI.MIN_HOSTS))", tree], capture_output=True, text=True, timeout=120)
    if p.returncode:
        raise SystemExit(f"run failed ({tree}): {p.stderr[-800:]}")
    return int(p.stdout.strip())


def across_call(text):
    """[] when the across route (api_pattern_across) asks across() once, for the hosts it was given and with no floor of
    its own; else what is wrong. Read from the parsed call, so a further argument such as base= changes nothing here."""
    route = [n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef) and n.name == "api_pattern_across"]
    calls = [c for r in route for c in ast.walk(r)
             if isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "across"]
    if len(route) != 1 or len(calls) != 1:
        return [f"{len(route)} api_pattern_across, {len(calls)} across() calls in it: one of each expected"]
    named = {k.arg: ast.unparse(k.value) for k in calls[0].keywords}          # None: a ** argument, which can hide a floor
    need = ast.unparse(ast.parse('None if pid.startswith(("LG-AB-", "LG-KP-")) else need', mode="eval"))
    bad = [f"across() is given {k or '**'}" for k in named if k in (None, "min_hosts")]
    if [ast.unparse(a) for a in calls[0].args] != ["sv", "hosts", "sees_hosts()"]:
        bad.append(f"other positional arguments: {[ast.unparse(a) for a in calls[0].args]}")
    if named.get("need") != need:
        bad.append(f"need={named.get('need')}")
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

    print("2. Outside Across: services_item() as the live code (base/), or the floor kept (no earlier code here)")
    given = next((sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--base"), None)
    BASE = given or os.path.join(ROOT, "..", "base")
    six = json.loads(run(ROOT, "6"))
    ok("no min_hosts, 6 hosts (over the floor): the value the report allows is shown, the one it does not is held and "
       "counted (values and the exact set)", not floor_at6(six), floor_at6(six))
    ok("NEGATIVE: the 6-host rule flags an answer that shows nothing",
       bool(floor_at6(dict(six or {}, indicators=[], combinations=[], single=None))))
    if os.path.isfile(os.path.join(BASE, "hostpat_intel.py")):
        mine, live = json.loads(run(ROOT, False)), json.loads(run(os.path.abspath(BASE), False))
        ok("services_item() without min_hosts: the same JSON as live's code",
           all(json.dumps(mine[n]["item"], sort_keys=True) == json.dumps(live[n]["item"], sort_keys=True) for n in mine))
    elif given:                                   # a copy named on purpose that is not there: never a silent pass
        ok(f"--base {given}: live's code is there to compare with (hostpat_intel.py)", False, given)
    else:
        # no earlier code beside this one (an installation, a release, the suite's throwaway build): the lasting form
        # of the same rule (as tests/check_across_lift.py), read from the answer and from the code itself
        floor = floor_of(ROOT)
        hp = open(os.path.join(ROOT, "hostpat_intel.py"), encoding="utf-8").read()
        ok(f"no min_hosts (an LG-O / P- window), 1 to 4 hosts: services_item() shows no combination and no value under "
           f"{floor} hosts, and counts the held ones", not floor_kept(plain, floor), floor_kept(plain, floor))
        ok("the code: services_item() keeps SI.MIN_HOSTS unless min_hosts is given (values and combinations)",
           not floor_code(hp), floor_code(hp))
        ok("NEGATIVE: the rule flags the lifted answer (min_hosts 1: a CVE name and combinations under the floor)",
           bool(floor_kept(lifted, floor)))
        ok("NEGATIVE: the rule flags the floor taken out of the code",
           bool(floor_code(hp.replace("least = SI.MIN_HOSTS if min_hosts is None", "least = 1 if min_hosts is None"))))
        ok("NEGATIVE: the rule flags the show rule widened (a value shown at the floor whatever the report allows)",
           bool(floor_code(hp.replace("or (lifted and bool(SI.CVE_NAME", "or len(c) >= SI.MIN_HOSTS or (lifted and bool(SI.CVE_NAME"))))

    print("3. The route and the whole file")
    src = open(os.path.join(ROOT, "hostpat_intel.py"), encoding="utf-8").read()
    ok("the across route asks across() with no floor of its own (svc_patterns.ACROSS_MIN_DEVICES, never the role)",
       not across_call(src) and "least = SP.ACROSS_MIN_DEVICES if min_hosts is None" in src, across_call(src))
    asked = "across(sv, hosts, sees_hosts(), need=None if pid"
    for what, other in (("min_hosts=1 added to that call", "across(sv, hosts, sees_hosts(), min_hosts=1, need=None if pid"),
                        ("a further positional argument", "across(sv, hosts, sees_hosts(), True, need=None if pid"),
                        ("need= turned round", "across(sv, hosts, sees_hosts(), need=None if not pid")):
        ok(f"NEGATIVE: the rule flags {what}", src.count(asked) == 1 and bool(across_call(src.replace(asked, other))))
    ok("the item route lifts services_item through lifted(the window's code) only",
       'min_hosts=1 if lifted(str(out.get("pattern") or "")) else None' in src)


    tally = open(os.path.join(ROOT, "across_tally.py"), encoding="utf-8").read()       # where the rows are listed or skipped


    def total_guard(text):
        """[] when no row of a counted list is skipped against MIN_HOSTS directly (every *_total and its rows from `least`)."""
        return [ln.strip() for ln in text.splitlines()
                if re.search(r"(n|len\(ch\)|kv\[1\])\s*(<|>=)\s*(SI\.)?MIN_HOSTS", ln)]


    for name, text in (("hostpat_intel.py", src), ("across_tally.py", tally)):
        ok(f"{name}, the whole file: every _total and its rows from the one `least` rule", not total_guard(text), total_guard(text))
    ok("NEGATIVE: the guard flags the old skip put back in hostpat_intel.py", bool(total_guard(src + "\n        if n < SI.MIN_HOSTS:\n")))
    ok("across_tally.split() lists its rows by `least`, and the guard flags it on the old floor instead",
       tally.count("if kv[1] >= least]") == 1 and bool(total_guard(tally.replace("if kv[1] >= least]", "if kv[1] >= SI.MIN_HOSTS]"))))

    print(f"\n{checks - len(fails)} of {checks} Across floor checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
