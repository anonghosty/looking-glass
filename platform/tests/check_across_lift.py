#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Across reports lift in all three places (lgolink3d). The user: "5 host rule for across reports should also be
lifted its across reports" and "so cut across them intel.py, services.py, hostpat_intel.py will it be done". The lead,
under the user's rule "researchers never see host identities": R1 "KEEP the floor for sha256_fingerprint,
server_host_key_sha256 and Web page hash in Across"; R2 "KEEP the floor for template free text"; R3 "MIN_NETWORKS stays
for template text"; beacons "LIFT format, operator, version and OS for everyone". Each group flips with one constant in
svc_patterns.py (ACROSS_*). Made-up data (documentation addresses), no server, no database.

1. hostpat_intel.across() and ServicesIntel.gathered()'s across, at n = 1: a rare product, a vendor and a tag (group a)
   are named; a planted machine-name banner ("FINANCE-WS ready"), a certificate hash and an SSH host key never appear;
   neither do an address, a host name or a MAC planted in the raw values (they pass the existing value masking,
   svc_patterns.Patterns.value / hostmask, first); rows shown = rows counted. The same values for a viewer who sees
   hosts and one who does not (every role below unmasked): the role only decides the codes.
2. intel.Intel._across: a rare product and a JARM shared by two reports at 1 device are listed; the certificate hash and
   the certificate name stay held; a decoded beacon's operator is listed for a viewer who does not see hosts.
3. NEGATIVES: each constant flipped shows that the checks catch it (the hash, the banner shown; the product, the beacon
   held).
4. Outside Across unchanged: ServicesIntel.gathered() without its "across" is byte-identical to live's code; in intel.py
   every function but _across and the new held_across is as in live's code (base/ or LIVE_DIR).
Run from the platform's folder: python3 tests/check_across_lift.py [--base <live copy>]
"""
import ast
import collections
import json
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
checks, fails = 0, []
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
MAC = re.compile(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b")


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


H = ["192.0.2.31", "192.0.2.32", "192.0.2.33"]
CERT = "AB" * 32
SSHKEY = "SHA256:Zm9yLWNoZWNrLW9ubHktbm90LWEtcmVhbC1rZXk"
PLANTED_HOST = "gw1.constit-check.example"
PLANTED_MAC = "00:11:22:33:44:55"
FIELDS = [{"label": "Server", "kind": "product", "field": "server"},
          {"label": "Device vendor", "kind": "exact", "field": "device_vendor"},
          {"label": "Banner", "kind": "template", "field": "banner"},
          {"label": "Certificate SHA-256", "kind": "exact", "field": "sha256_fingerprint"},
          {"label": "SSH host key", "kind": "exact", "field": "server_host_key_sha256"},
          {"label": "Tag", "kind": "tags", "field": "tag"}]
RAW = {   # host -> raw report values (what a record carries before the existing masking)
    H[0]: {"server": "ExampleSrv 1.2", "device_vendor": "ExampleVendor", "banner": "FINANCE-WS ready",
           "sha256_fingerprint": CERT, "server_host_key_sha256": SSHKEY, "tag": "iot"},
    H[1]: {"server": "ExampleSrv 1.2", "banner": f"Welcome {PLANTED_HOST} on 192.0.2.32", "tag": "iot"},
    H[2]: {"banner": f"eth0 {PLANTED_MAC} up", "tag": "iot"},
}


def fixture():
    """The services index shape (ServicesIntel.index) for scan_http, every value through Patterns.value (the existing
    masking); each host also calls a sinkhole report, so each has a cross-report pattern."""
    import svc_patterns as SP
    pat = SP.Patterns(tempfile.mkdtemp(prefix="lg-across-lift-"))
    items = {}
    for h, raw in RAW.items():
        its = []
        for f in FIELDS:
            if f["field"] not in raw:
                continue
            if f["kind"] == "product":
                vs = [raw[f["field"]]]                    # the product rule's answer (rules live in reference/)
            elif f["field"] in SP.HOST_FINGERPRINT_FIELDS:
                # the masking drops a long hex as an ID today (checked below); here the value is kept as if it had
                # passed, so the Across rule itself (R1) is what is tested
                vs = [raw[f["field"]]]
            else:
                vs = pat.value(f["kind"], raw[f["field"]])
            its += [(f["label"] if f["kind"] != "tags" else "Tag", v) for v in vs]
        items[h] = its
    vals = collections.defaultdict(collections.Counter)
    combos, combo_hosts = collections.Counter(), collections.defaultdict(collections.Counter)
    for h, its in items.items():
        for it in its:
            vals[it][h] += 1
        combos[tuple(sorted(its))] += 1
        combo_hosts[tuple(sorted(its))][h] += 1
    return {"host_reports": {h: {"scan_http"} for h in H}, "host_items": {h: {"scan_http": set(items[h])} for h in H},
            "sink_rep": {h: {"Sinkhole HTTP": {"examplebot"}} for h in H}, "showable": {"scan_http": set()},
            "wide": {"scan_http": set()}, "vals": {"scan_http": {k: dict(v) for k, v in vals.items()}},
            "combos": {"scan_http": combos}, "combo_hosts": {"scan_http": combo_hosts}, "hosts": {"scan_http": set(H)},
            "fields": {"scan_http": FIELDS}, "records": {"scan_http": len(H)}, "host_issues": {}, "host_cves": {},
            "infected": {h: {"examplebot"} for h in H}, "host_levels": {}, "days": ["2026-12-09"]}


def run_all(sees):
    import hostpat_intel as HI
    import services_intel as SI
    data = fixture()

    class Sv:
        ctx = {}

        def index(self, *a, **k):
            return data

        def carried(self, hosts, d=None):
            return SI.ServicesIntel.carried(None, hosts, d or data)
    si = SI.ServicesIntel({})
    si.index = lambda *a, **k: data
    si.title_of, si.kind_of = (lambda n: n), (lambda n: "services")
    a = HI.across(Sv(), set(H), sees)
    g = si.gathered("scan_http")["across"]
    return a, g


def shown_items(a, g):
    return sorted({str(v) for x in a["cross_combos"] for p in x["parts"] for v in p["items"]}
                  | {str(v) for x in g["cross_patterns"] for p in x["parts"] for v in p["items"]})


def leaks(text):
    """The planted host identifiers in an answer's text."""
    out = [w for w in ("FINANCE-WS", CERT, SSHKEY, PLANTED_HOST, PLANTED_MAC) if w in text]
    return out + IPV4.findall(text) + MAC.findall(text)


import svc_patterns as SP  # noqa: E402
print("1. hostpat_intel.across and ServicesIntel.gathered's across at n = 1")
a, g = run_all(False)
its = shown_items(a, g)
txt = json.dumps([a, g], default=sorted)
ok("a rare product (1 host) is named", "Server: ExampleSrv 1.2" in its, its)
ok("a rare vendor and a tag (group a) are named", "Device vendor: ExampleVendor" in its and "Tag: iot" in its, its)
ok("the machine-name banner, the certificate hash, the SSH host key, a host name, an address and a MAC never appear",
   not leaks(txt), leaks(txt))
ok("the existing masking already drops a certificate hash as a long ID (Patterns.value, kind exact): R1 is a second wall",
   SP.Patterns(ROOT).value("exact", CERT) == [], SP.Patterns(ROOT).value("exact", CERT))
NEVER = ("ip", "hostname", "src_hostname", "mac_address", "serial_number", "cert_serial_number", "machine_name", "src_ip")
ok("group (b): the shipped list refuses every host identifier as a pattern field (Patterns.never)",
   all(SP.Patterns(ROOT).never(f) for f in NEVER), [f for f in NEVER if not SP.Patterns(ROOT).never(f)])
ok("across(): rows shown + groups named as not listed = groups counted", a["cross_combos_total"] == len(a["cross_combos"]) + (a["cross_combos_smaller"]["groups"] or 0) and a["report_sets_total"] == len(a["report_sets"]), a)
ok("gathered(): every host's combination is a row at n = 1 (3 hosts, 3 combinations)", sum(x["hosts"] for x in g["cross_patterns"]) == 3, g)
a2, g2 = run_all(True)
ok("a viewer who sees hosts gets the same values (the role decides only the codes)", shown_items(a2, g2) == its)

print("2. intel.Intel._across")
import intel as I  # noqa: E402


def slot(pairs):
    k = collections.defaultdict(collections.Counter)
    vh = {}
    for kind, v in pairs:
        k[kind][v] += 1
        vh[(kind, v)] = {"192.0.2.41"}
    return {"kinds": k, "vh": vh}


SVC_PAIRS = [("Product", "ExampleSrv 1.2"), ("TLS fingerprint (JARM)", "2ad2ad0002ad2ad"), ("Certificate SHA-256", CERT),
             ("Certificate name", "FINANCE-WS")]
key = ("issues", "CVE-2099-0001")
idata = {"sets": {key: collections.Counter({("scan_http", "scan_ssl"): 1})}, "by": {key: {"scan_http": slot(SVC_PAIRS), "scan_ssl": slot(SVC_PAIRS)}},
         "xcombos": {}, "xhosts": {}}
BKIND = sorted(I.BEACON_KINDS - I.BEACON_NO_MATCH)[0] if I.BEACON_KINDS - I.BEACON_NO_MATCH else sorted(I.BEACON_KINDS)[0]
bkey = ("infections", "examplebot")
bdata = {"sets": {bkey: collections.Counter({("Sinkhole HTTP", "Sinkhole DNS"): 1})},
         "by": {bkey: {"Sinkhole HTTP": slot([(BKIND, "op-check-1")]), "Sinkhole DNS": slot([(BKIND, "op-check-1")])}}, "xcombos": {}, "xhosts": {}}


def intel_shared(full=False):
    import small_codes
    real = small_codes.viewer_sees_hosts
    small_codes.viewer_sees_hosts = lambda: full
    try:
        s = I.Intel._across(idata, key, "cve-2099-0001")["shared"]
        b = I.Intel._across(bdata, bkey, "examplebot")["shared"]
    finally:
        small_codes.viewer_sees_hosts = real
    return {x["value"] for x in s}, {x["value"] for x in b}


sv_, bv_ = intel_shared()
ok("a rare product and a JARM shared by two reports at 1 device are listed", {"ExampleSrv 1.2", "2ad2ad0002ad2ad"} <= sv_, sv_)
ok("the certificate hash (R1) and the certificate name (free text, R2) stay held", CERT not in sv_ and "FINANCE-WS" not in sv_, sv_)
ok(f"a decoded beacon's part ({BKIND}) at 1 device is listed for a viewer who does not see hosts", "op-check-1" in bv_, bv_)

print("3. NEGATIVES: each constant flipped is caught")


def flipped(name, value):
    old = getattr(SP, name)
    setattr(SP, name, value)
    try:
        a_, g_ = run_all(False)
        return shown_items(a_, g_), json.dumps([a_, g_], default=sorted), intel_shared()
    finally:
        setattr(SP, name, old)


its_f, txt_f, (sv_f, _) = flipped("ACROSS_SHOW_HOST_FINGERPRINTS", True)
ok("NEGATIVE: ACROSS_SHOW_HOST_FINGERPRINTS = True shows the certificate hash and the SSH host key (caught)",
   CERT in txt_f and SSHKEY in txt_f and CERT in sv_f)
its_t, txt_t, (sv_t, _) = flipped("ACROSS_SHOW_FREE_TEXT", True)
ok("NEGATIVE: ACROSS_SHOW_FREE_TEXT = True still needs MIN_NETWORKS (R3): the banner stays out while it is in one network",
   "FINANCE-WS" not in txt_t)
ok("NEGATIVE: ACROSS_SHOW_FREE_TEXT = True shows intel's certificate name (caught)", "FINANCE-WS" in sv_t, sv_t)
its_v, _, (sv_v, _) = flipped("ACROSS_SHOW_VALUES", False)
ok("NEGATIVE: ACROSS_SHOW_VALUES = False holds the rare product again (caught)", "Server: ExampleSrv 1.2" not in its_v and "ExampleSrv 1.2" not in sv_v)
_, _, (_, bv_b) = flipped("ACROSS_SHOW_BEACONS", False)
ok("NEGATIVE: ACROSS_SHOW_BEACONS = False holds the beacon part again (caught)", "op-check-1" not in bv_b, bv_b)
ok("NEGATIVE: the leak check finds a planted machine name", leaks("x FINANCE-WS ready") == ["FINANCE-WS"])

print("4. Outside Across: unchanged against live's code")
BASE = next((sys.argv[i + 1] for i, x in enumerate(sys.argv) if x == "--base"), os.environ.get("LIVE_DIR") or os.path.join(ROOT, "..", "base"))
if os.path.isfile(os.path.join(BASE, "intel.py")) and os.path.isfile(os.path.join(BASE, "services_intel.py")):
    def funcs(path):
        tree = ast.parse(open(path, encoding="utf-8").read())
        out = {}
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out[n.name] = ast.dump(n)
        return out
    mine, live = funcs(os.path.join(ROOT, "intel.py")), funcs(os.path.join(BASE, "intel.py"))
    changed = sorted(k for k in set(mine) | set(live) if mine.get(k) != live.get(k))
    ok("intel.py: only _across changed and held_across added (every other function as in live's code)",
       set(changed) <= {"_across", "held_across"} and "_across" in changed, changed)

    p =[subprocess.run([sys.executable, "-I", "-B", "-c",
                         "import sys, json\nsys.path.insert(0, sys.argv[1]); sys.argv = [sys.argv[0]]\n"
                         "import services_intel as SI\n"
                         f"exec(open({os.path.abspath(__file__)!r}).read().split('# --8' + '<-- fixture')[-1].split('# --8' + '<-- end')[0])\n"
                         "si = SI.ServicesIntel({}); d = fixture(); si.index = lambda *a, **k: d\n"
                         "si.title_of, si.kind_of = (lambda n: n), (lambda n: 'services')\n"
                         "g = si.gathered('scan_http'); g.pop('across')\n"
                         "print(json.dumps(g, sort_keys=True, default=sorted))", t],
                        capture_output=True, text=True, timeout=120) for t in (ROOT, os.path.abspath(BASE))]
    ok("ServicesIntel.gathered() without its across: byte-identical to live's code",
       p[0].returncode == 0 and p[1].returncode == 0 and p[0].stdout == p[1].stdout and p[0].stdout,
       (p[0].stderr[-300:], p[1].stderr[-300:]))
else:
    # no earlier code beside this one (a release, or the suite's throwaway build): the lasting form of the same rule,
    # read from the code itself: the lifted rules are reached only from the Across views
    def users(path, needle):
        tree = ast.parse(open(path, encoding="utf-8").read())
        out = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and needle in ast.unparse(node):
                out.add(node.name)
        return out
    u1 = users(os.path.join(ROOT, "intel.py"), "held_across(")
    u2 = users(os.path.join(ROOT, "services_intel.py"), "lifted=True") | users(os.path.join(ROOT, "hostpat_intel.py"), "lifted=True")
    u3 = (users(os.path.join(ROOT, "services_intel.py"), "across_shows(") | users(os.path.join(ROOT, "hostpat_intel.py"), "across_shows(")
          | users(os.path.join(ROOT, "intel.py"), "across_shows("))
    ok("intel.py: held_across is called only from _across (no earlier code here to compare with)", u1 <= {"_across", "held_across"} and "_across" in u1, sorted(u1))
    ok("services_intel / hostpat_intel: the lifted value rule (lifted=True) only in the Across views (gathered, across)",
       u2 and u2 <= {"gathered", "across", "pattern_route", "host_pattern"}, sorted(u2))
    # lgxmask (landed 2026-12-10) made the one rule a function, services_intel.item_shown, asked by host_pattern's lifted
    # ok() and by answer_items (a stored code's items, as an Across view names them); suitefix2 follows it here
    u4 = users(os.path.join(ROOT, "services_intel.py"), "item_shown(") | users(os.path.join(ROOT, "hostpat_intel.py"), "item_shown(") \
        | users(os.path.join(ROOT, "intel.py"), "item_shown(")
    ok("svc_patterns.across_shows is asked only through services_intel.item_shown (the one place that names Across values)",
       u3 <= {"item_shown", "host_pattern", "ok"} and bool(u3), sorted(u3))
    # more_values (2026-12-21) counts the values a list outside the Across views does not name: part 5 holds it to a number.
    # seen_of (2026-12-21) hands a search such a value in a tuple of its own, so that it is counted: part 6 holds it to that
    ok("…and item_shown only by host_pattern (lifted), answer_items (a stored code's answer), more_values (a count) and seen_of (counted)",
       u4 <= {"item_shown", "host_pattern", "ok", "answer_items", "more_values", "seen_of"} and "host_pattern" in u4, sorted(u4))

print("5. Outside Across a value few devices carry is counted, never named")
import services_intel as SI  # noqa: E402
REFUSED = {"Banner", "Certificate SHA-256", "SSH host key"}
COUNTED = {H[0]: 3, H[1]: 2, H[2]: 1}                      # product, vendor and tag; product and tag; tag


def counted(d):
    return {h: SI.more_values(d, h) for h in H}


five = fixture()
five["host_items"][H[0]]["scan_http"].add(("Banner", "FINANCE-WS ready"))      # in one network, whatever the masking does with it
n5 = counted(five)
ok("more_values() returns a number and nothing else", all(type(n) is int for n in n5.values()), n5)
ok("...and counts only what item_shown allows: the certificate hash, the SSH host key and the one-network banner add nothing",
   n5 == COUNTED and REFUSED <= {lab for its5 in five["host_items"].values() for lab, _v in its5["scan_http"]}, n5)
SP.ACROSS_SHOW_HOST_FINGERPRINTS = True
try:
    n5f = counted(fixture())
finally:
    SP.ACROSS_SHOW_HOST_FINGERPRINTS = False
ok("NEGATIVE: a refused value that is counted changes the number (caught)", n5f == dict(COUNTED, **{H[0]: 5}), n5f)
si5 = SI.ServicesIntel({})
si5.index = lambda *a_, **k_: five
si5.title_of, si5.kind_of = (lambda n: n), (lambda n: "services")
NAMES5 = ("ExampleSrv", "ExampleVendor", "Tag: iot")
o5 = si5.for_hosts(set(H), hold_small=True)
t5 = json.dumps(o5, default=sorted)
ok("for_hosts(), the list outside Across: it says that its devices carry more values, and names none of them",
   [x["split"] for x in o5["cross"]] == ["3 devices: each with more values that few devices carry"]
   and not [w for w in NAMES5 if w in t5] and not leaks(t5), o5["cross"])
o5a = si5.for_hosts(set(H), with_hosts=True)
ok("...the analysts' form too: per device a number, never the values",
   [x["more"] for x in o5a["cross"]] == [COUNTED] and not [w for w in NAMES5 if w in json.dumps(o5a, default=sorted)], o5a["cross"])
ok("NEGATIVE: the same three values are named inside the Across views, so the rows above look for the right words",
   all(w in txt for w in NAMES5), its)

print("6. A search holds a value few devices carry in a tuple of its own (seen_of): it is counted, and nothing reads it to name it")
import inspect  # noqa: E402
import combos as CB  # noqa: E402
NAMED6 = {"Tag: iot", "Infection: examplebot"}             # the tag is shared here, an infection's name is never held back
FEW6 = {H[0]: 2, H[1]: 1, H[2]: 0}                         # product and vendor; product; none


def searched(seen_of):
    """({device: the values its reports are compared by}, {device: how many are counted beside them}) of a searched day, read
    as a search's report reads them; and the day itself."""
    d = fixture()
    d["host_items"][H[0]]["scan_http"].add(("Banner", "FINANCE-WS ready"))
    d["showable"]["scan_http"] = {("Tag", "iot")}
    seen = seen_of(d, H)
    names, few = collections.defaultdict(set), collections.Counter({h: 0 for h in H})
    for e in CB.Around(SI.fold(None, SI.as_day(d, "2026-12-09", seen, {}))):
        keep, n = CB._shared(CB.marked_items(None, "services", e))
        names[e["ip"]] |= set(keep)
        few[e["ip"]] += n
    return dict(names), dict(few), seen, d


names6, few6, seen6, day6 = searched(SI.seen_of)
ok("by name: only what MIN_HOSTS hosts share, and the infections", names6 == {h: NAMED6 for h in H}, names6)
ok("...the others are a number, the one more_values() gives", few6 == FEW6 == {h: SI.more_values(day6, h) for h in H}, few6)
inside6 = {i[0] for per in seen6.values() for its6 in per.values() for i in its6 if isinstance(i, tuple)}
ok("...and what item_shown refuses is not even in a tuple: no certificate hash, SSH host key or one-network banner",
   inside6 == {"Server: ExampleSrv 1.2", "Device vendor: ExampleVendor"} and not leaks(repr(list(seen6.values()))), inside6)
want6 = {r: {i if isinstance(i, str) else i[0] for i in its6} for r, its6 in seen6[H[0]].items()}
ok("a code compared with a device's values answers with a number or None", (CB._beside(seen6[H[0]], want6), CB._beside(seen6[H[0]], {})) == (0, None))
source6, planted6 = inspect.getsource(SI.seen_of), dict(vars(SI))
ok("the line the next row changes is there once", source6.count("(_label(i),)") == 1)
exec(source6.replace("(_label(i),)", "_label(i)"), planted6)
names6n, few6n, *_ = searched(planted6["seen_of"])
ok("NEGATIVE: such a value written as a shared one is named and no longer counted (caught)", "Server: ExampleSrv 1.2" in names6n[H[0]] and few6n != FEW6, names6n)
SP.ACROSS_SHOW_HOST_FINGERPRINTS = True
try:
    few6f = searched(SI.seen_of)[1]
finally:
    SP.ACROSS_SHOW_HOST_FINGERPRINTS = False
ok("NEGATIVE: a refused value in a tuple changes the number (caught)", few6f == dict(FEW6, **{H[0]: 4}), few6f)

# who holds the tuples on their way: every function of the platform that names one of these, by its own name.
# activity_patterns.py has a _shared of its own: it groups the web log's rows for LG Activity and reads no report and no value group
WAY6 = {"seen_of": {"services_intel.py:facts"}, "'best'": {"services_intel.py:as_day", "services_intel.py:fold", "services_intel.py:_put", "combos.py:__init__"},
        "'_marked'": {"combos.py:__iter__", "combos.py:marked_items", "combo_review.py:kept_records"},
        "marked_items": {"combos.py:across", "combo_review.py:kept_records"}, "_shared": {"combos.py:_beside", "combos.py:across", "activity_patterns.py:found"}, "_beside": {"combos.py:across"}}


def on_the_way(sources):
    """{a name of WAY6: the functions that use it}; quoted: as a key or as a keyword."""
    out = collections.defaultdict(set)

    def walk(node, where):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            where = f"{where.split(':')[0]}:{node.name}"
        said = (repr(node.value) if isinstance(node, ast.Constant) and isinstance(node.value, str) else repr(node.arg) if isinstance(node, ast.keyword)
                else node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None)
        if said in WAY6:
            out[said].add(where)
        for child in ast.iter_child_nodes(node):
            walk(child, where)
    for name, text in sources.items():
        walk(ast.parse(text), name)
    return dict(out)


sources6 = {f: open(os.path.join(ROOT, f), encoding="utf-8").read() for f in sorted(os.listdir(ROOT)) if f.endswith(".py")}
way6 = on_the_way(sources6)
ok("the tuples are read only on the way to that count: a new reader is judged here first", way6 == WAY6,
   {k: sorted(way6.get(k, set()) ^ v) for k, v in WAY6.items() if way6.get(k) != v})
planted6 = dict(sources6, **{"combo_pdf.py": sources6["combo_pdf.py"] + "\n\ndef planted(e):\n    return [str(i) for i in e['_marked']]\n"})
ok("NEGATIVE: a PDF that reads them is caught", "combo_pdf.py:planted" in on_the_way(planted6)["'_marked'"])

print(f"\n{checks - len(fails)}/{checks} Across lift checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
# --8<-- fixture
import collections  # noqa: E401,E402
H = ["192.0.2.31", "192.0.2.32", "192.0.2.33"]
FIELDS = [{"label": "Server", "kind": "product", "field": "server"}, {"label": "Tag", "kind": "tags", "field": "tag"}]


def fixture():  # noqa: F811  (the snippet between the --8<-- marks, after sys.exit: never run here)
    items = {H[0]: [("Server", "ExampleSrv 1.2"), ("Tag", "iot")], H[1]: [("Server", "ExampleSrv 1.2"), ("Tag", "iot")], H[2]: [("Tag", "iot")]}
    vals = collections.defaultdict(collections.Counter)
    combos, combo_hosts = collections.Counter(), collections.defaultdict(collections.Counter)
    for h, its in items.items():
        for it in its:
            vals[it][h] += 1
        combos[tuple(sorted(its))] += 1
        combo_hosts[tuple(sorted(its))][h] += 1
    return {"host_reports": {h: {"scan_http"} for h in H}, "host_items": {h: {"scan_http": set(items[h])} for h in H},
            "sink_rep": {h: {"Sinkhole HTTP": {"examplebot"}} for h in H}, "showable": {"scan_http": {("Tag", "iot")}},
            "vals": {"scan_http": {k: dict(v) for k, v in vals.items()}}, "combos": {"scan_http": combos},
            "combo_hosts": {"scan_http": combo_hosts}, "hosts": {"scan_http": set(H)}, "fields": {"scan_http": FIELDS},
            "records": {"scan_http": 3}, "host_issues": {}, "host_cves": {}, "infected": {h: {"examplebot"} for h in H},
            "host_levels": {}, "days": ["2026-12-09"]}
# --8<-- end
