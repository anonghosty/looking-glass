#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Host patterns (hostpat_detect.py; the Security Architect's design, the maintainer 2026-12-08), on made-up records:
- classification: a shared address (12+ hours, a new source port on 80%+ of its events), a host with many issues, a
  host with one; the week rule (signs on 3 of 7 days); shared addresses stay out of the hosts and the patterns;
- the issue set: infection names, one item per services report the same day, CVE ids from the tag;
- patterns: exact sets, similar sets (Jaccard >= 0.7) grouped largest first, the core common to all;
- a network's report holds only its own hosts; "also seen" only when 2+ OTHER networks are at the floor, never a
  number; a one-network pattern makes no cross lead; a thin pattern is analysts' only;
- the researcher view: no host field, no address, no cell under the floor; a drill-down under the floor is "fewer than
  5" and nothing else, and items 1-4 hosts carry are never listed (the Architect, 2026-12-08, F1/F2);
- retention: a closed finding is removed 31 days after it was last seen (F4); the worker writes no .pyc (F3).
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat.py
"""
import ipaddress
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import hostpat_detect as hp  # noqa: E402

HOST_FIELDS = {"src_ip", "ip", "src_ref", "ip_ref", "hostname", "src_hostname"}     # acodes.HOST_FIELDS
checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


CFG = {"shared_hours": 12, "shared_port_share": 0.8, "shared_names": 5, "possible_names": 3, "shared_days": 3,
       "similar": 0.7, "floor": 5,
       "quiet_days": 7}
DAY = "2026-12-01"
NET = iter(ipaddress.ip_network("198.51.100.0/24"))      # documentation addresses only
next(NET)


def ip():
    return str(next(NET))


def comms(d, addr, asn, infection, hour=10, port=40000, tag=""):
    d.add(addr, asn, "comms", "botnet_drone",
          {"timestamp": f"{DAY} {hour:02d}:15:00", "src_port": port, "infection": infection, "tag": tag})


def svc(d, addr, asn, report, tag=""):
    d.add(addr, asn, "services", report, {"timestamp": f"{DAY} 03:00:00", "tag": tag})


print("== classification")
d = hp.Day(DAY)
shared = ip()
for h in range(14):                                      # 14 hours, a new port on every event, 12 names
    for k in range(3):
        comms(d, shared, "64500", f"name{(h * 3 + k) % 12}", hour=h, port=30000 + h * 10 + k)
quiet_nat = ip()
for h in range(14):                                      # many hours but the same port: one machine, not shared
    comms(d, quiet_nat, "64500", "mirai", hour=h, port=5555)
busybot = ip()
for h in range(14):                                      # hours + a new port each time, one name: one busy bot
    for k in range(3):
        comms(d, busybot, "64500", "mirai", hour=h, port=31000 + h * 10 + k)
maybe = ip()
for h in range(14):                                      # hours + ports with 4 names: possibly shared, still a host
    for k in range(3):
        comms(d, maybe, "64500", f"fam{(h + k) % 4}", hour=h, port=32000 + h * 10 + k)
# lgolink3c (the user: "ten it should start from 5 infections"; the lead: "3. "Raised issue count" stays for 3-4
# names (automatic, no overlap)."): 5 names with the hours and ports is abnormal, 2 names is neither
five = ip()
for h in range(14):
    for k in range(3):
        comms(d, five, "64500", f"five{(h + k) % 5}", hour=h, port=33000 + h * 10 + k)
svc(d, five, "64500", "scan_telnet", tag="CVE-2023-1389")
two = ip()
for h in range(14):
    for k in range(3):
        comms(d, two, "64500", f"two{(h + k) % 2}", hour=h, port=34000 + h * 10 + k)
many = ip()
comms(d, many, "64500", "mirai")
comms(d, many, "64500", "gafgyt", hour=11)
svc(d, many, "64500", "scan_telnet", tag="CVE-2023-1389;iot")
one = ip()
comms(d, one, "64500", "mirai")
r = hp.analyse(d, [], CFG)
ok("12+ hours and a new port on 80%+ of events: shared", shared in [s["ip"] for s in r["shared"]], r["shared"])
srow = next(s for s in r["shared"] if s["ip"] == shared)
ok("...with its many names (each with its records), hours, port spread and busiest ports for the analyst",
   len(srow["names"]) == 12 and sum(srow["names"].values()) == 42 and srow["hours"] == 14 and srow["port_share"] == 1.0
   and srow["ports"] == 42 and len(srow["top_ports"]) == hp.PORTS_SHOWN and not srow["from_week"], srow)
ok("many hours, one port: not shared", quiet_nat not in [s["ip"] for s in r["shared"]])
ok("hours + ports with one name (a busy bot): not shared, no label",
   busybot not in [s["ip"] for s in r["shared"]] and busybot not in r["possibly_shared"])
ok("the default cut-off is 5 names (HOSTPAT_SHARED_NAMES), the raised band from 3 (HOSTPAT_POSSIBLE_NAMES)",
   hp.config()["shared_names"] == 5 and hp.config()["possible_names"] == 3, hp.config())
ok("hours + ports with 4 names: labelled raised (possibly shared), not shared",
   maybe in r["possibly_shared"] and maybe not in [s["ip"] for s in r["shared"]])
fiverow = next((s for s in r["shared"] if s["ip"] == five), None)
ok("hours + ports with 5 names: abnormal (shared), not raised", fiverow is not None and five not in r["possibly_shared"])
ok("...its row states its full set: the 5 infections plus its services issue and CVE",
   fiverow is not None and fiverow["items"] == sorted([f"inf:five{k}" for k in range(5)] + ["rep:scan_telnet", "cve:CVE-2023-1389"]),
   fiverow)
ok("hours + ports with 2 names: neither shared nor raised",
   two not in [s["ip"] for s in r["shared"]] and two not in r["possibly_shared"])
ok("...and it stays a host in the patterns", any(maybe in p["hosts"] for p in r["patterns"]))
ok("a shared address is in no pattern and no lead",
   all(shared not in p["hosts"] for p in r["patterns"]) and shared not in r["leads"])
ok("the issue set: infections + a services report + the CVE from the tag",
   any(p["hosts"] == [many] and p["items"] == sorted({"inf:mirai", "inf:gafgyt", "rep:scan_telnet", "cve:CVE-2023-1389"})
       for p in r["patterns"]), r["patterns"])
ok("a host with infections and a CVE or issue is an analyst lead", many in r["leads"] and one not in r["leads"])
ok("a host with one item counts as single", r["counts"]["single"] >= 1 and all(one not in p["hosts"] for p in r["patterns"]))
d2 = hp.Day(DAY)
comms(d2, shared, "64500", "mirai")                      # quiet today, signs on 3 of the 7 days before
r2 = hp.analyse(d2, [{shared}, {shared}, set(), {shared}], CFG)
ok("signs on 3 of 7 days: shared today too", shared in [s["ip"] for s in r2["shared"]])
r3 = hp.analyse(d2, [{shared}, set(), set(), set()], CFG)
ok("signs on 2 of 7 days: not shared", shared not in [s["ip"] for s in r3["shared"]])
ok("the shared words name many users, not one machine",
   "many users" in hp.SHARED_WORDS and "may belong to different devices behind this address, not to one machine." in hp.SHARED_WORDS and "source port" in hp.SHARED_ADVICE)

print("== patterns and reports")
d = hp.Day(DAY)
A = ["inf:mirai", "rep:scan_telnet", "cve:CVE-2023-1389"]
nets = {"64501": 7, "64502": 6, "64503": 5, "64504": 2}   # three networks at the floor, one under
addr_net = {}
for net, n in nets.items():
    for _ in range(n):
        a = ip()
        addr_net[a] = net
        comms(d, a, net, "mirai")
        svc(d, a, net, "scan_telnet", tag="CVE-2023-1389")
near = ip()                                              # the same three plus one more: Jaccard 3/4 = 0.75
addr_net[near] = "64501"
comms(d, near, "64501", "mirai")
comms(d, near, "64501", "gafgyt")
svc(d, near, "64501", "scan_telnet", tag="CVE-2023-1389")
lone = []                                                 # a pattern in one network only
for _ in range(6):
    a = ip()
    lone.append(a)
    comms(d, a, "64510", "qsnatch")
    svc(d, a, "64510", "scan_smb")
thinset = []                                              # 6 hosts over 3 networks, under 5 in each
for k in range(6):
    a = ip()
    thinset.append(a)
    comms(d, a, f"6452{k % 3}", "andromeda")
    svc(d, a, f"6452{k % 3}", "scan_rdp")
r = hp.analyse(d, [], CFG)
big = next(p for p in r["patterns"] if set(p["items"]) == set(A))
ok("the similar set joins the exact pattern (0.75 >= 0.7)", near in big["hosts"] and big["sets"] == 2, big)
ok("the core is what every set has", set(big["core"]) == set(A))
ok("a network's report holds only its own hosts",
   all(all(addr_net.get(h) == o["network"] for h in o["hosts"]) for o in r["operator"] if o["pattern"] == big["id"]))
ok("no report for a network under the floor", not any(o["network"] == "64504" for o in r["operator"]))
rep1 = next(o for o in r["operator"] if o["network"] == "64501" and o["pattern"] == big["id"])
ok("2+ other networks at the floor: the also-seen sentence", rep1["also_seen"]
   and hp.ALSO_SEEN in hp.operator_text(rep1, big))
txt = hp.operator_text(rep1, big)
ok("...with no number but its own count, no network name",
   not any(n in txt for n in nets) and sum(ch.isdigit() for ch in txt.replace("CVE-2023-1389", "")) == len(str(len(rep1["hosts"]))), txt)
d4 = hp.Day(DAY)
for net in ("64501", "64502"):
    for _ in range(5):
        a = ip()
        comms(d4, a, net, "mirai")
        svc(d4, a, net, "scan_telnet")
r4 = hp.analyse(d4, [], CFG)
ok("only 1 other network at the floor: no also-seen sentence", r4["operator"] and not any(o["also_seen"] for o in r4["operator"]))
ok("two networks at the floor: one cross lead", len(r4["cross"]) == 1)
lp = next(p for p in r["patterns"] if set(lone) == set(p["hosts"]))
ok("a one-network pattern makes no cross lead", not any(c["pattern"] == lp["id"] for c in r["cross"]))
tp = next(p for p in r["patterns"] if set(thinset) == set(p["hosts"]))
ok("5+ in all, under 5 in every network: a thin lead, no report",
   any(t["pattern"] == tp["id"] for t in r["thin"]) and not any(o["pattern"] == tp["id"] for o in r["operator"]))

print("== the researcher view")
rv = hp.researcher_view(r, CFG)
flat = repr(rv)
ok("no address anywhere", not any(a in flat for a in list(addr_net) + lone + thinset))
ok("no host field", not any(f'"{k}"' in flat or f"'{k}'" in flat for k in HOST_FIELDS))
cells = [c for row in rv["patterns"] for c in list((row.get("networks") or {}).values()) + [row.get("other_networks")]
         if isinstance(c, int) and c]
ok("no cell under the floor", all(c >= 5 for c in cells), cells)
ok("a thin pattern as a total only", all("networks" not in row for row in rv["patterns"] if row["thin"]))
ok("each pattern carries its LG-O code", all(hp.PATTERN_CODE_RX.match(row["code"]) for row in rv["patterns"]))

print("== shared addresses for researchers: counts only, per network at the floor (the maintainer, 2026-12-08)")
IPV4 = __import__("re").compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


def shared_day(per_net):
    """A day with shared addresses in these networks ({asn: how many}): each with all three signs."""
    dd = hp.Day(DAY)
    made = []
    for net, n in per_net.items():
        for _ in range(n):
            a = ip()
            made.append(a)
            for h in range(13):
                for k in range(2):
                    comms(dd, a, net, f"name{(h * 2 + k) % 11}", hour=h, port=20000 + h * 10 + k)
    return hp.analyse(dd, [], CFG), made


def no_small(o):
    """Every number in a researcher's answer (outside days and the floor itself) is 0 or at the floor."""
    bad = []

    def walk(x, key=""):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
        elif isinstance(x, int) and not isinstance(x, bool) and key not in ("floor",) and 0 < x < 5:
            bad.append((key, x))
    walk(o)
    return bad


# lgolink3c (the user: "i said that 5 or more should be lifted for the two so it can show one host in each organisation
# that has that category for both"): the Abnormal issue counts tab's figures are exact for a researcher, every network
# named; never an address. The floor stays on the Organisational tab and the day view's patterns (below)
LIFTED = ("shared_addresses", "shared_combinations", "cross_rows")
for per_net in ({"64501": 7, "64502": 2, "64503": 1}, {"64501": 3}, {"64501": 5, "64502": 5, "64503": 4}, {}):
    rs, made = shared_day(per_net)
    sv = hp.researcher_view(rs, CFG)
    sa = sv["shared_addresses"]
    flat = repr(sv)
    label = ", ".join(f"{k}:{v}" for k, v in per_net.items()) or "none"
    ok(f"[{label}] the analyst's day holds every shared address", len(rs["shared"]) == sum(per_net.values()))
    ok(f"[{label}] the researcher's answer holds no address", not IPV4.search(flat) and not any(a in flat for a in made), flat[:200])
    ok(f"[{label}] ...no per-address label (no list of shared addresses, no S: key, no host field)",
       isinstance(sa, dict) and set(sa) == {"total", "networks", "other_networks"} and "S:" not in flat
       and not any(f"'{k}'" in flat for k in HOST_FIELDS), sa)
    ok(f"[{label}] ...exact: the total, every network named with its own count (the floor lifted)",
       sa == {"total": sum(per_net.values()), "networks": dict(per_net), "other_networks": 0}, sa)
    rows = sv["shared_combinations"]["rows"]
    ok(f"[{label}] ...the combination rows: exact address counts, every organisation named, no other combinations",
       sum(x["hosts"] for x in rows) == sum(per_net.values()) and sv["shared_combinations"]["other_combinations"] == 0
       and all(not o.get("other") for x in rows for o in x["organisations_affected"]), rows)
    ok(f"[{label}] ...outside the two lifted tabs, no count under 5", not no_small({k: v for k, v in sv.items() if k not in LIFTED}),
       no_small({k: v for k, v in sv.items() if k not in LIFTED}))
rs, _ = shared_day({"64501": 1})
sv = hp.researcher_view(rs, CFG)
ok("one abnormal address: its combination row reads 1 with its organisation named (64501: 1)",
   [(x["hosts"], x["organisations_affected"]) for x in sv["shared_combinations"]["rows"]] == [(1, [{"asn": "64501", "hosts": 1}])],
   sv["shared_combinations"])

print("== D1: the total never gives a small rest away by subtraction (the maintainer, 2026-12-08)")
ok("coarse_total: 12 with 6 + 5 named reads \"10 or more\"", hp.coarse_total(12, 11, 5) == "10 or more")
ok("...the rest 0 or 5+: exact", hp.coarse_total(11, 11, 5) == 11 and hp.coarse_total(20, 11, 5) == 20)
sub_bad = []
for named in ([6, 5], [5], [9, 6], [5, 5, 5], [7]):
    for rest in range(0, 12):
        n = sum(named) + rest
        dd = {"days": {"2026-12-01": [f"h{k}" for k in range(n)]}, "total": n, "items": {"inf:all": n},
              "networks": dict({str(64500 + i): c for i, c in enumerate(named)}, **({"64599": rest} if rest else {}))}
        for view in (hp.researcher_drill(dd, 5),):
            if rest and rest < 5:
                # the networks are exact, so any exact number equal to the total would give the rest away
                exact = [v for v in [view["total"], *view["per_day"].values(), *view["items"].values()] if isinstance(v, int)]
                if n in exact or not str(view["total"]).endswith("or more"):
                    sub_bad.append((named, rest, view))
            elif view["total"] != n:
                sub_bad.append((named, rest, "exact expected", view["total"]))
ok("every named mix with a rest of 1-4: no exact total anywhere (total, one-day count, an item all carry); else exact",
   not sub_bad, sub_bad[:3])


def more_n(v):
    return int(v.split()[0]) if isinstance(v, str) and v.endswith("or more") else None


above = []
for named in ([6, 5, 4], [7, 2, 1], [9, 1, 1, 1, 1], [6, 5], [5], [9, 6], [5, 5, 5], [7], [12, 6]):
    big_ = [c for c in named if c >= 5]
    for extra in range(0, 12):
        n = sum(named) + extra
        dd = {"days": {"2026-12-01": [f"h{k}" for k in range(n)]}, "total": n, "items": {"inf:all": n, "inf:most": max(n - 1, 0)},
              "networks": dict({str(64500 + i): c for i, c in enumerate(named)}, **({"64599": extra} if extra else {}))}
        view = hp.researcher_drill(dd, 5)
        t = more_n(view["total"])
        if t is None:
            continue
        xs = [more_n(v) for v in [*view["per_day"].values(), *view["items"].values()]]
        above += [(named, extra, view) for x in xs if x is not None and x > t]
        above += [(named, extra, "a count shown exact beside a coarsened total", view)
                  for v in [*view["per_day"].values(), *view["items"].values()] if isinstance(v, int) and v]
ok("a coarsened total: no day or item reads \"X or more\" above the total's own X, and none reads exact "
   "(the Architect's probes 6+5+4, 7+2+1, 9+1+1+1+1 among them)", not above, above[:3])
pr = hp.researcher_drill({"days": {"d": [f"h{k}" for k in range(15)]}, "total": 15, "items": {"inf:all": 15},
                          "networks": {"64500": 6, "64501": 5, "64502": 4}}, 5)
ok("6 + 5 + 4 on one day: total, day and item all read \"10 or more\"",
   pr["total"] == pr["per_day"]["d"] == pr["items"]["all"] == "10 or more", pr)
pv = {"day": DAY, "config": CFG, "shared": [], "patterns": [
    {"id": "P-0000000001", "n": 12, "networks": {"64500": 6, "64501": 5, "64502": 1}, "items": ["inf:a"], "core": ["inf:a"]}]}
row = hp.researcher_view(pv, CFG)["patterns"][0]
ok("the day view's pattern row: 12 with 6 + 5 named reads \"10 or more\"", row["total"] == "10 or more"
   and row["other_networks"] == "fewer than 5", row)
rs, _ = shared_day({})
ok("none at all: 0 stays 0", hp.researcher_view(rs, CFG)["shared_addresses"] == {"total": 0, "networks": {}, "other_networks": 0})
ok("the whole researcher view of the patterns day outside the two lifted tabs: no count under 5",
   not no_small({k: v for k, v in rv.items() if k not in LIFTED}), no_small({k: v for k, v in rv.items() if k not in LIFTED}))

print("== one finding per pattern, across reports and days")


def day_of(dname, n, report, extra=None, start=0):
    dd = hp.Day(dname)
    addrs = [f"203.0.113.{start + k + 1}" for k in range(n)]
    for a in addrs:
        dd.add(a, "64501", "comms", report, {"timestamp": f"{dname} 10:00:00", "src_port": 1, "infection": "mirai"})
        dd.add(a, "64501", "services", "scan_telnet", {"timestamp": f"{dname} 03:00:00", "tag": "CVE-2023-1389"})
        if extra:
            dd.add(a, "64501", "comms", report, {"timestamp": f"{dname} 11:00:00", "src_port": 2, "infection": extra})
    return hp.analyse(dd, [], CFG), addrs


ra, ha = day_of("2026-12-01", 6, "botnet_drone")
rb, _ = day_of("2026-12-02", 7, "sinkhole_http", start=20)          # the same set, another day, another report
ok("the same set on two days and from two reports: the same id", ra["patterns"][0]["id"] == rb["patterns"][0]["id"])
st = hp.update_findings({}, ra, CFG)
hp.update_findings(st, rb, CFG)
pf = [f for f in st["findings"].values() if f["kind"] == "pattern"]
ok("...one finding, seen on both days", len(pf) == 1 and pf[0]["days"] == ["2026-12-01", "2026-12-02"], pf)
ok("the hosts ticked at creation stay as they were", pf[0]["ticked"] == sorted(ha))
ok("the daily update keeps one finding per lead host",
   len([k for k in st["findings"] if k.startswith("H:")]) == len(set(ra["leads"]) | set(rb["leads"])))
rc, _ = day_of("2026-12-03", 6, "botnet_drone", extra="gafgyt", start=40)   # a similar set (3/4) seen alone
pc = rc["patterns"][0]
hp.update_findings(st, rc, CFG)
ok("a similar set's own id differs", pc["id"] != pf[0]["key"])
st2 = hp.update_findings({}, ra, CFG)
mix = hp.Day("2026-12-04")
for a, ex in [(f"203.0.113.{60 + k}", None) for k in range(6)] + [(f"203.0.113.{80 + k}", "gafgyt") for k in range(2)]:
    mix.add(a, "64501", "comms", "botnet_drone", {"timestamp": "2026-12-04 10:00:00", "src_port": 1, "infection": "mirai"})
    mix.add(a, "64501", "services", "scan_telnet", {"timestamp": "2026-12-04 03:00:00", "tag": "CVE-2023-1389"})
    if ex:
        mix.add(a, "64501", "comms", "botnet_drone", {"timestamp": "2026-12-04 11:00:00", "src_port": 2, "infection": ex})
rm = hp.analyse(mix, [], CFG)
hp.update_findings(st2, rm, CFG)
ok("a similar set joined to the exact one maps to its finding",
   len([f for f in st2["findings"].values() if f["kind"] == "pattern"]) == 1
   and st2["alias"].get(hp.pattern_id(rc["patterns"][0]["items"])) == ra["patterns"][0]["id"], st2["alias"])
quiet = hp.analyse(hp.Day("2026-12-11"), [], CFG)
hp.update_findings(st2, quiet, CFG)
ok("quiet for 7 days: closed", st2["findings"][ra["patterns"][0]["id"]]["status"] == "closed")
rd, _ = day_of("2026-12-12", 5, "botnet_drone", start=100)
hp.update_findings(st2, rd, CFG)
f = st2["findings"][ra["patterns"][0]["id"]]
ok("seen again: the same finding reopens", f["status"] == "open" and f["reopened"] == 1
   and len([x for x in st2["findings"].values() if x["kind"] == "pattern"]) == 1)

fake = {"findings": {
    "big-new": {"key": "big-new", "kind": "pattern", "days": ["2026-12-12"], "n": 90, "last": "2026-12-12", "status": "open"},
    "small-old": {"key": "small-old", "kind": "pattern", "days": ["2026-12-10", "2026-12-11", "2026-12-12"], "n": 6,
                  "last": "2026-12-12", "status": "open"},
    "mid-old": {"key": "mid-old", "kind": "pattern", "days": ["2026-12-09", "2026-12-10", "2026-12-11"], "n": 20,
                "last": "2026-12-11", "status": "open"},
    "gone": {"key": "gone", "kind": "pattern", "days": ["2026-12-01"] * 5, "n": 99, "last": "2026-12-01", "status": "closed"},
    "a-host": {"key": "a-host", "kind": "host", "days": ["2026-12-12"], "n": 1, "last": "2026-12-12", "status": "open"}}}
ok("ranked: persistent (3+ days) first, then the most hosts; closed and other kinds left out",
   [f["key"] for f in hp.ranked(fake, "pattern")] == ["mid-old", "small-old", "big-new"])

import copy  # noqa: E402
before = copy.deepcopy(st2)
hp.update_findings(st2, ra, CFG)
hp.update_findings(st2, rd, CFG)
ok("a rerun of days already applied changes nothing", st2 == before)

print("== data-scale guards")
G = {"shared_max_share": 0.01, "sets_min": 300, "sets_max": 3000, "in2_min": 0.9, "cross_min": 15, "cross_max": 150,
     "move": 0.5}
base = {"addresses": 50000, "shared": 17, "multi": 16000, "multi_in_2plus": 15600, "distinct_sets": 1100,
        "patterns_floor": 170, "leads": 180, "cross": 50}
ok("a measured day: no alarm", hp.guards(base, [base] * 5, g=G) == [])
names = lambda c, h=(), p=False: {n for n, _ in hp.guards(c, h, p, G)}  # noqa: E731
ok("shared over 1% of addresses: alarm", "shared_share" in names(dict(base, shared=600)))
ok("no shared address on a full day: alarm", "shared_zero" in names(dict(base, shared=0)))
ok("...but not on a partial day", "shared_zero" not in names(dict(base, shared=0), p=True))
ok("distinct sets far from ~1,100: alarm", "sets" in names(dict(base, distinct_sets=50)))
ok("under 90% in a 2+ pattern: alarm", "in2plus" in names(dict(base, multi_in_2plus=8000)))
ok("cross leads out of band: alarm", "cross" in names(dict(base, cross=400)))
ok("a large move against the usual: alarm", "move_leads" in names(dict(base, leads=600), [base] * 5))

print("== the tie-break: the same grouping on every run, in any order")
S1 = frozenset({"inf:a", "inf:b", "rep:x"})               # two sets of the same size, each alike to a third
S2 = frozenset({"inf:a", "inf:c", "rep:x"})
S3 = frozenset({"inf:a", "inf:b", "inf:c", "rep:x"})      # 0.75 to both: it joins whichever seed comes first
hosts_t = {}
for k in range(5):
    hosts_t[f"h1-{k}"] = ("64501", S1)
    hosts_t[f"h2-{k}"] = ("64501", S2)
hosts_t["h3"] = ("64501", S3)
import random  # noqa: E402
shapes = set()
for seed in range(12):
    order = list(hosts_t.items())
    random.Random(seed).shuffle(order)
    gs = hp.group(dict(order), CFG)
    shapes.add(tuple((g["id"], tuple(sorted(g["hosts"]))) for g in gs))
ok("equal-sized sets: the grouping is the same in every input order", len(shapes) == 1, len(shapes))
first = hp.group(hosts_t, CFG)
ok("...the tie goes to the set whose sorted items come first", "h3" in next(g for g in first if g["seed"] == S1)["hosts"])

print("== pattern codes and the drill-down")
import itertools  # noqa: E402
ok("a pattern code is LG-O- and 8 hex", bool(hp.PATTERN_CODE_RX.match(hp.pattern_code(A))))
ok("...the same for the same items in any order, on any day", hp.pattern_code(A) == hp.pattern_code(list(reversed(A))))
ok("...and another for other items", hp.pattern_code(A) != hp.pattern_code(A + ["inf:gafgyt"]))
# a built pattern over two days: 9 hosts in 64501, 6 in 64502, 3 in 64503; some carry a fourth or fifth item
days_res = []
for dn, extra_n in (("2026-12-01", 0), ("2026-12-02", 3)):
    dd = hp.Day(dn)
    k = 0
    for net, n in (("64501", 9), ("64502", 6), ("64503", 3)):
        for j in range(n):
            k += 1
            a = f"192.0.2.{k}"
            dd.add(a, net, "comms", "botnet_drone", {"timestamp": f"{dn} 10:00:00", "src_port": 1, "infection": "mirai"})
            dd.add(a, net, "services", "scan_telnet", {"timestamp": f"{dn} 03:00:00", "tag": "CVE-2023-1389"})
            if j < 4:
                dd.add(a, net, "services", "scan_ssh", {"timestamp": f"{dn} 03:00:00"})
            if j < extra_n:
                dd.add(a, net, "comms", "botnet_drone", {"timestamp": f"{dn} 11:00:00", "src_port": 2, "infection": "gafgyt"})
    days_res.append(hp.analyse(dd, [], CFG))
stp = {}
for r_ in days_res:
    hp.update_findings(stp, r_, CFG)
AL = stp["alias"]
pid = AL[days_res[0]["patterns"][0]["id"]]
ok("the day-2 pattern (another seed) links to the day-1 finding", AL[days_res[1]["patterns"][0]["id"]] == pid, AL)
# lgolink3c, the lead's decision (1): "drill() uses the exact-set base, so the header, table, code and CSV agree. The
# tick boxes show only the set's own items."
whole = hp.drill(days_res, pid, alias=AL)
pats = [hp._pattern_of(r_, pid, AL) for r_ in days_res]
# lgolink3c E1 (the lead: "the exact count, the window, the table, the code and the CSV all use the set the row SHOWS
# (the core when 2+ items, else the seed)"): each day's hosts with exactly that day's SHOWN set (hp.shown_keys)
shown_d = {r_["day"]: hp.shown_keys(p_) for r_, p_ in zip(days_res, pats) if p_}
exact_d = {r_["day"]: sorted(hp.exact_hosts(r_, p_, keys=hp.shown_keys(p_))) for r_, p_ in zip(days_res, pats) if p_}
exact_u = {ip for v_ in exact_d.values() for ip in v_}
group_u = {ip for p_ in pats if p_ for ip in p_["hosts"]}
seed_u = {ip for r_, p_ in zip(days_res, pats) if p_ for ip in hp.exact_hosts(r_, p_)}
print(f"  (the fixture: shown sets {shown_d}; exact on the shown set {len(exact_u)}, on the seed {len(seed_u)}, the group {len(group_u)})")
ok("the fixture: the day-1 pattern shows its core, not its seed (the E1 case)",
   any(hp.shown_keys(p_) != sorted(p_["items"]) for p_ in pats if p_), [(p_["items"], p_["core"]) for p_ in pats if p_])
ok(f"nothing ticked: each day's hosts with exactly that day's shown set ({len(exact_u)}, of the group's {len(group_u)})",
   whole["total"] == len(exact_u) > 0 and len(group_u) == 18 and len(exact_u) < len(group_u)
   and {d: sorted(x) for d, x in whole["days"].items()} == exact_d, whole)
ok("NEGATIVE: no host in the drill whose set is not exactly that day's shown set (a similar or a seed-set host)",
   all(sorted(days_res[i]["items_of"][ip]) == shown_d[r_["day"]] for i, r_ in enumerate(days_res) for ip in whole["days"].get(r_["day"], [])),
   whole["days"])
ok("the tick boxes are the shown sets' own items only", set(whole["items"]) <= {i for v_ in shown_d.values() for i in v_}, sorted(whole["items"]))
own1 = shown_d["2026-12-01"][0]
t1 = hp.drill(days_res, pid, [own1], AL)
ok(f"a tick of a shown item ({own1}) on both days keeps every exact host it is in",
   t1["total"] == sum(1 for d, v_ in exact_d.items() if own1 in shown_d[d] for _ in v_), t1)
outside = sorted({i for p_ in pats if p_ for i in p_["items"]} - set(shown_d["2026-12-01"]) - set(shown_d["2026-12-02"]))
t2 = hp.drill(days_res, pid, outside[:1] or ["inf:none"], AL)
ok(f"NEGATIVE: a tick of a seed item the shown sets lack ({outside[:1]}) finds no host", t2["total"] == 0, t2)
all_items = sorted({i for r in days_res for its in r["items_of"].values() for i in its})
bad, addr_seen = [], False
for n in (1, 2):
    for ticks in itertools.combinations(all_items, n):
        rv = hp.researcher_drill(hp.drill(days_res, pid, ticks, AL), 5)
        flat = repr(rv)
        addr_seen |= "192.0.2." in flat
        nums = [rv["total"], rv.get("other_networks"), *rv.get("per_day", {}).values(), *rv.get("items", {}).values(),
                *rv.get("networks", {}).values()]
        bad += [(ticks, x) for x in nums if isinstance(x, int) and 0 < x < 5]
ok("every single and pair tick: no count under 5 anywhere (total, days, items, networks)", not bad, bad[:5])
ok("...and no address", not addr_seen)
rv = hp.researcher_drill(whole, 5)
ok("a count of 1-4 reads \"fewer than 5\"; none at all stays 0", hp.floored(3, 5) == "fewer than 5" and hp.floored(0, 5) == 0
   and all(v_ == hp.floored(len(exact_d[d]), 5) or isinstance(v_, str) for d, v_ in rv.get("per_day", {}).items())
   and whole["total"] >= 5, rv)
small = {"days": {"2026-12-01": ["x1", "x2", "x3"]}, "items": {"inf:mirai": 3}, "networks": {"64501": 3}, "total": 3}
rs = hp.researcher_drill(small, 5)
ok("a small selection: \"fewer than 5\" and nothing else (no item, day or network)", rs == {"total": "fewer than 5"}, rs)
ok("a network under the floor is never named", "64503" not in repr(hp.researcher_drill(whole, 5)))

print("== the researcher's drill-down under the floor (the Architect, 2026-12-08, F1/F2)")
# 12 hosts in one pattern; one host alone has scan_rare and two CVEs, three carry beta
rare = {"days": {"2026-12-01": [f"h{k}" for k in range(12)]}, "networks": {"64500": 6, "64501": 6}, "total": 12,
        "items": {"inf:mirai": 12, "rep:scan_x": 12, "inf:beta": 3, "rep:scan_rare": 1, "cve:CVE-2020-0001": 1,
                  "cve:CVE-2020-0002": 1, "inf:alpha": 11}}
rr = hp.researcher_drill(rare, 5)
ok("unticked: items 1-4 hosts carry are neither listed nor in item_keys",
   rr["item_keys"] == ["inf:alpha", "inf:mirai", "rep:scan_x"] and set(rr["items"]) == {"alpha", "mirai", "In report scan_x"}, rr)
ok("...researcher_items gives the same list (what may be ticked)", hp.researcher_items(rare, 5) == rr["item_keys"])
one = {"days": {"2026-12-01": ["h0"]}, "networks": {"64500": 1}, "total": 1,
       "items": {"inf:mirai": 1, "rep:scan_x": 1, "rep:scan_rare": 1, "cve:CVE-2020-0001": 1, "cve:CVE-2020-0002": 1}}
r1 = hp.researcher_drill(one, 5)
ok("ticked down to one host: no item list, no item_keys, no day, no network", r1 == {"total": "fewer than 5"}, r1)
ok("ticked down to none: 0 and nothing else", hp.researcher_drill({"days": {}, "networks": {}, "total": 0, "items": {}}, 5)
   == {"total": 0})

print("== retention: closed findings removed after 31 days (the Architect, 2026-12-08, F4)")
ret = {"through": "2026-12-01", "alias": {"P-OLD-SET": "old-closed", "P-KEEP-SET": "kept-closed"}, "findings": {
    "old-closed": {"key": "old-closed", "kind": "pattern", "days": ["2026-10-31"], "n": 6, "last": "2026-10-31",
                   "status": "closed", "ticked": ["203.0.113.9"], "reopened": 0},
    "S:203.0.113.7": {"key": "S:203.0.113.7", "kind": "shared", "days": ["2026-10-30"], "n": 1, "last": "2026-10-30",
                      "status": "closed", "ticked": ["203.0.113.7"], "reopened": 0},
    "kept-closed": {"key": "kept-closed", "kind": "pattern", "days": ["2026-11-01"], "n": 6, "last": "2026-11-01",
                    "status": "closed", "ticked": ["203.0.113.8"], "reopened": 0}}}
hp.update_findings(ret, hp.analyse(hp.Day("2026-12-02"), [], CFG), CFG)
ok("closed and last seen 32-33 days ago: removed, with its addresses", "old-closed" not in ret["findings"]
   and "S:203.0.113.7" not in ret["findings"] and "203.0.113.9" not in repr(ret) and "203.0.113.7" not in repr(ret), ret)
ok("closed 31 days ago: still kept (the last 31 days are kept)", "kept-closed" in ret["findings"])
ok("the pattern ids that pointed to a removed finding are gone too", ret["alias"] == {"P-KEEP-SET": "kept-closed"}, ret["alias"])
import quarterly  # noqa: E402
os.environ["HOSTPAT_KEEP_CLOSED_DAYS"] = "400"
longer = hp.config()["keep_closed_days"]
os.environ.pop("HOSTPAT_KEEP_CLOSED_DAYS")
ok("the rule is the retention purge's: 31 days (quarterly.KEEP_DAYS), never longer even when set so",
   hp.config()["keep_closed_days"] == quarterly.KEEP_DAYS == 31 and longer == 31, (hp.config()["keep_closed_days"], longer))

print("== retention: an open finding keeps host addresses at most 31 days (the maintainer, 2026-12-08)")
import hmac as _hmac  # noqa: E402
_K = b"k" * 32


def _rk(k):
    return k[0] + "#" + _hmac.new(_K, k[2:].encode(), "sha256").hexdigest()[:24]


def _old(first, kind="pattern", key=None, hosts=("203.0.113.50", "203.0.113.51")):
    return {"key": key, "kind": kind, "first": first, "last": "2026-12-01", "days": [first, "2026-12-01"], "n": len(hosts),
            "status": "open", "ticked": list(hosts), "reopened": 0}


hold = {"through": "2026-12-01", "alias": {}, "findings": {
    "P-OPEN-OLD": _old("2026-10-31", key="P-OPEN-OLD"),
    "P-OPEN-31": _old("2026-11-01", key="P-OPEN-31", hosts=("203.0.113.60",)),
    "S:198.51.100.7": _old("2026-10-30", "shared", "S:198.51.100.7", ("198.51.100.7",)),
    "H:198.51.100.8": _old("2026-10-30", "host", "H:198.51.100.8", ("198.51.100.8",))}}
hp.update_findings(hold, hp.analyse(hp.Day("2026-12-02"), [], CFG), CFG, _rk)
fo = hold["findings"].get("P-OPEN-OLD") or {}
ok("open and made 32 days ago: the host list is gone, the count stays, the day noted",
   "ticked" not in fo and fo.get("ticked_n") == 2 and fo.get("hosts_dropped") == "2026-12-02" and fo.get("status") == "open", fo)
ok("made 31 days ago: its host list is still kept", hold["findings"]["P-OPEN-31"].get("ticked") == ["203.0.113.60"])
ok("a shared address or lead host past the limit: keyed by a keyed hash, no address in the store",
   _rk("S:198.51.100.7") in hold["findings"] and _rk("H:198.51.100.8") in hold["findings"]
   and "198.51.100.7" not in repr(hold) and "198.51.100.8" not in repr(hold) and "203.0.113.50" not in repr(hold), hold)
ok("...and the words for the analyst are the approved ones", hp.NOT_KEPT == "host list no longer kept")
# the same shared address seen again: the same finding continues, still without its address
again = hp.Day("2026-12-03")
for h_ in range(14):
    for k_ in range(10):
        again.add("198.51.100.7", "64501", "comms", "botnet_drone",
                  {"timestamp": f"2026-12-03 {h_:02d}:00:00", "src_port": 1000 + h_ * 10 + k_, "infection": f"n{k_}"})
ra2 = hp.analyse(again, [], CFG)
hp.update_findings(hold, ra2, CFG, _rk)
fs_ = hold["findings"][_rk("S:198.51.100.7")]
ok("the same address seen again continues its finding (no new one with the address)",
   "198.51.100.7" in [s["ip"] for s in ra2["shared"]] and "S:198.51.100.7" not in hold["findings"]
   and "2026-12-03" in fs_["days"] and "198.51.100.7" not in repr(hold), fs_)
nokey = {"through": "2026-12-01", "alias": {}, "findings": {
    "S:198.51.100.9": _old("2026-10-30", "shared", "S:198.51.100.9", ("198.51.100.9",))}}
hp.update_findings(nokey, hp.analyse(hp.Day("2026-12-02"), [], CFG), CFG, None)
ok("no retention key: the finding that holds an address past the limit is removed (fail closed)",
   nokey["findings"] == {} and "198.51.100.9" not in repr(nokey), nokey)
quiet_st = {"through": "2026-12-01", "alias": {}, "findings": {"P-Q": _old("2026-10-20", key="P-Q")}}
n_ = hp.drop_hosts(quiet_st, "2026-12-05", CFG, _rk)
ok("no new report day for weeks: the run's own date still drops them (the worker calls drop_hosts with today)",
   n_ == 1 and "ticked" not in quiet_st["findings"]["P-Q"] and "drop_hosts(store, today.isoformat()" in
   open(os.path.join(ROOT, "hostpat_worker.py"), encoding="utf-8").read())
os.environ["HOSTPAT_KEEP_HOSTS_DAYS"] = "400"
longer_h = hp.config()["keep_hosts_days"]
os.environ.pop("HOSTPAT_KEEP_HOSTS_DAYS")
ok("31 days, never longer even when set so", hp.config()["keep_hosts_days"] == 31 and longer_h == 31, longer_h)

print("== the retention key: the installation's own, 0600, made once")
import importlib.util as _ilu  # noqa: E402
import stat as _stat  # noqa: E402
import tempfile  # noqa: E402
_spec = _ilu.spec_from_file_location("hp_worker_check", os.path.join(ROOT, "hostpat_worker.py"))
_w = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(_w)
with tempfile.TemporaryDirectory() as td:
    d_ = os.path.join(td, "hostpat")
    r1 = _w.rekey_for(d_)
    kp = os.path.join(d_, _w.KEY_NAME)
    mode = _stat.S_IMODE(os.stat(kp).st_mode)
    key1 = open(kp, "rb").read()
    r2 = _w.rekey_for(d_)
    ok("made once: 32 bytes, mode 0600; read again, not replaced; the same address gives the same key",
       len(key1) == 32 and mode == 0o600 and open(kp, "rb").read() == key1 and r1("S:192.0.2.1") == r2("S:192.0.2.1"),
       (len(key1), oct(mode)))
    ok("the keyed hash holds no address and keeps the kind", r1("S:192.0.2.1").startswith("S#")
       and r1("H:192.0.2.1").startswith("H#") and "192.0.2.1" not in r1("S:192.0.2.1")
       and r1("S:192.0.2.1")[2:] != r1("S:192.0.2.2")[2:])
    open(kp, "wb").write(b"short")
    ok("a damaged key: no rekey (the caller then removes, fail closed)", _w.rekey_for(d_) is None)
    d2 = os.path.join(td, "other", "hostpat")
    ok("another installation: another key, so its hashes differ", _w.rekey_for(d2)("S:192.0.2.1") != r1("S:192.0.2.1"))

print("== the worker writes no compiled file beside the code (the Architect, 2026-12-08, F3)")
import subprocess  # noqa: E402
src =open(os.path.join(ROOT, "hostpat_worker.py"), encoding="utf-8").read()
code_lines = [x for x in src.split('"""', 2)[2].splitlines() if x.strip() and not x.lstrip().startswith("#")]
ok("sys.dont_write_bytecode = True before any other import",
   code_lines[0].strip() == "import sys" and code_lines[1].split("#")[0].strip() == "sys.dont_write_bytecode = True", code_lines[:2])
with tempfile.TemporaryDirectory() as td:
    head = src.split("import datetime as dt", 1)[0]
    open(os.path.join(td, "hostpat_detect.py"), "w").write(open(os.path.join(ROOT, "hostpat_detect.py"), encoding="utf-8").read())
    # op1217: hostpat_detect imports issue_tags (the platform's one issue rule): beside it, as on an installation
    open(os.path.join(td, "issue_tags.py"), "w").write(open(os.path.join(ROOT, "issue_tags.py"), encoding="utf-8").read())
    open(os.path.join(td, "w.py"), "w").write(head + "import hostpat_detect  # noqa\n")
    r = subprocess.run([sys.executable, "w.py"], cwd=td, capture_output=True, text=True, timeout=60,
                       env={k: v for k, v in os.environ.items() if k not in ("PYTHONDONTWRITEBYTECODE", "PYTHONPYCACHEPREFIX")})
    made = [f for _, _, fs_ in os.walk(td) for f in fs_ if f.endswith(".pyc")]
    ok("run by hand with a plain python: its imports write no .pyc", r.returncode == 0 and not made, (r.returncode, r.stderr[-300:], made))

print(f"\n{checks - len(fails)}/{checks} host pattern checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
