#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The checks against MongoDB decide "is a constituency set, and which records are in it" as the service does
(2026-12-15, B29-1..3). No service, no database: made-up folders, made-up records, stand-in sockets.
1. tests/_constituency.py: CONSTITUENT_ASNS / CIDRS from .env count when there is no data/settings.json; a saved
   settings.json wins over .env (also an empty one); a settings.json without "cidrs" is read, never a KeyError.
2. The verify scripts that compare whole-country totals (8) take that decision, none reads data/settings.json itself.
3. verify_constituency's check() counts a record when its AS number OR its address is in the constituency, in every
   report layout, record for record as the platform's own rule (sources.normalise + settings.in_scope) keeps them;
   sides() reads the same fields as normalise (wrong-field records and an AS number 0 included).
4. tests/no_outside/sitecustomize.py: with MONGO_HOST a host NAME, the address the program's own look-up gave may be
   connected to on MONGO_PORT only, with no look-up of the guard's own; a literal address likewise (IPv6 in any
   spelling); a connection never names the database's NAME; a reserved name (example.com too) never reaches the
   resolver; gethostbyname_ex, gethostbyaddr and datagrams (sendto) follow the same rules.
5. verify_services.py with a constituency set (stand-in service, no database, also none set): the counts are left
   to verify_constituency, its demo-mode check still runs and still fails on an address shown.
Run: .venv/bin/python tests/check_verify_constituency_rule.py"""
import ast
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(1, ROOT)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


ENV_KEYS = ("CONSTITUENT_ASNS", "CONSTITUENT_CIDRS", "COUNTRY", "TIMEZONE", "OPS_START", "OPS_MISSING")
T = tempfile.mkdtemp(prefix="lg-verify-constituency-")
try:
    print("1. the service's own decision (tests/_constituency.py)")
    try:
        import _constituency
    except ImportError as e:
        _constituency = None
        ok("tests/_constituency.py is there", False, e)

    def case(name, env_lines, settings_json):
        root = os.path.join(T, name)
        os.makedirs(os.path.join(root, "data"))
        if env_lines is not None:
            with open(os.path.join(root, ".env"), "w", encoding="utf-8") as fh:
                fh.write("".join(f"{x}\n" for x in env_lines))
        if settings_json is not None:
            with open(os.path.join(root, "data", "settings.json"), "w", encoding="utf-8") as fh:
                fh.write(settings_json)
        with mock.patch.dict(os.environ):
            for k in ENV_KEYS:
                os.environ.pop(k, None)
            before = dict(os.environ)
            s = _constituency.scope(root)
            same = dict(os.environ) == before
        return s, same

    if _constituency is not None:
        s, same = case("env-asns", ["CONSTITUENT_ASNS=AS64500,64501"], None)
        ok(".env CONSTITUENT_ASNS, no settings.json: set (was: not set, every check compared the whole country)",
           s.restricted and s.asns == {"64500", "64501"}, (s.restricted, s.asns))
        ok("...and this process's environment is left as it was", same)
        s, _ = case("env-cidrs", ["CONSTITUENT_CIDRS=192.0.2.0/24"], None)
        ok(".env CONSTITUENT_CIDRS only: set, an address in the range is in it",
           s.restricted and s.in_scope(None, "192.0.2.7") and not s.in_scope("1", "198.51.100.1"), s.nets)
        s, _ = case("file-wins", ["CONSTITUENT_ASNS=64500"], '{"networks": [], "cidrs": []}')
        ok("a saved settings.json with no constituency wins over .env: not set", not s.restricted, (s.asns, s.nets))
        s, _ = case("no-cidrs-key", None, '{"networks": ["64500"]}')
        ok('settings.json without "cidrs": read (no KeyError), set', s.restricted and s.asns == {"64500"}, s.asns)
        s, _ = case("nothing", None, None)
        ok("NEGATIVE: no .env, no settings.json: not set", not s.restricted)
        r = subprocess.run([sys.executable, "-B", "-c", "import sys, _constituency; _constituency.skip_if_set(sys.argv[1])",
                            os.path.join(T, "env-asns")],
            cwd=HERE, capture_output=True, text=True, timeout=120,
            env={k: v for k, v in os.environ.items() if k not in ENV_KEYS} | {"PYTHONPATH": HERE})
        ok("skip_if_set: exit 77 with SKIPPED when .env sets it", r.returncode == 77 and "SKIPPED" in r.stdout,
           (r.returncode, r.stdout[-100:], r.stderr[-250:]))
        r = subprocess.run([sys.executable, "-B", "-c", "import sys, _constituency; _constituency.skip_if_set(sys.argv[1]); "
                            "print('GOES ON')", os.path.join(T, "nothing")], cwd=HERE, capture_output=True, text=True,
                           timeout=120, env={k: v for k, v in os.environ.items() if k not in ENV_KEYS} | {"PYTHONPATH": HERE})
        ok("NEGATIVE: skip_if_set goes on when nothing is set", r.returncode == 0 and "GOES ON" in r.stdout,
           (r.returncode, r.stderr[-250:]))

    print("2. every whole-country verify script takes that decision")
    for f in ("verify_totals.py", "verify_replayed.py", "verify_stats.py", "verify_svc_stats.py", "verify_intelligence.py",
              "verify_management.py", "verify_services.py"):
        src = open(os.path.join(HERE, f), encoding="utf-8").read()
        want = "scope" if f == "verify_services.py" else "skip_if_set"     # verify_services: its demo check still runs
        calls = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and getattr(n.func.value, "id", "") == "_constituency" and n.func.attr == want]
        ok(f"{f}: _constituency.{want}(), and no settings.json read of its own",
           len(calls) == 1 and "settings.json" not in src, (len(calls), "settings.json" in src))
    VC = open(os.path.join(HERE, "verify_constituency.py"), encoding="utf-8").read()
    ok("verify_constituency.py: _constituency.scope(ROOT) in both parts, no json.load of settings.json",
       VC.count("_constituency.scope(ROOT)") == 2 and "json.load(open(SETTINGS))" not in VC)
    g = VC.index('LG_LEAD_RESTART_OK") != "1"')
    ok("verify_constituency.py: its lead-only refusal still comes before _constituency is imported",
       g < VC.index("import _constituency") if "import _constituency" in VC else False)

    print("3. verify_constituency's check(): AS number OR address, every layout, as the platform keeps records")
    import settings as P
    import sources
    DAY = datetime(2026, 12, 1, tzinfo=timezone.utc)
    ED = DAY + timedelta(hours=9)
    n = [0]

    def doc(**k):
        n[0] += 1
        return {"extracted_date": ED, "filename": f"2026-12-01-x-{n[0]}.csv", "line_hash": f"h{n[0]}", **k}

    COMMS = {   # report -> (layout, records); IN = in the constituency by the platform's rule below, OUT = not
        "event4_std": ("standard", [doc(src_asn="64500", src_ip="198.51.100.1"),           # IN by AS number
                                    doc(src_asn="1", src_ip="192.0.2.5", dst_asn="2"),     # IN by address (was missed)
                                    doc(src_asn="1", src_ip="198.51.100.2", dst_asn=2, dst_ip="203.0.113.9"),  # OUT
                                    doc(src_asn="1", src_ip="198.51.100.3", dst_network="192.0.2.128/25"),    # IN
                                    # OUT: in-scope values only in fields this layout does not read (asn/ip), and a
                                    # dst_network that is not used because dst_ip is given
                                    doc(src_asn="1", src_ip="198.51.100.20", asn=64500, ip="192.0.2.20",
                                        dst_ip="198.51.100.21", dst_network="192.0.2.0/25")]),
        "legacy_rep": ("legacy", [doc(asn=64500, ip="198.51.100.4"), doc(asn="3", ip="198.51.100.5"),
                                  # OUT: legacy reads the source from asn/ip, not src_asn/src_ip
                                  doc(asn="3", ip="198.51.100.22", src_asn="64500", src_ip="192.0.2.22")]),
        "referer_rep": ("referer", [doc(http_referer_asn="4", http_referer_ip="192.0.2.77"),
                                    # OUT: referer reads the source from http_referer_*, not src_*
                                    doc(http_referer_asn="4", http_referer_ip="198.51.100.23", src_asn="64500",
                                        src_ip="192.0.2.23")]),
        "inbound_rep": ("inbound", [doc(src_ip="198.51.100.6", src_asn="5", ip="192.0.2.99", asn="6"),
                                    doc(src_ip="198.51.100.7", src_asn="5", ip="203.0.113.1", asn="6"),
                                    # OUT: dst_* first; asn/ip only when dst_* is empty
                                    doc(src_ip="198.51.100.8", src_asn="5", dst_asn="7", dst_ip="198.51.100.24",
                                        asn="64500", ip="192.0.2.24"),
                                    # OUT: an AS number 0 is "0" to the platform (kept), never the asn fallback
                                    doc(src_ip="198.51.100.9", src_asn="5", dst_asn=0, dst_ip="198.51.100.25",
                                        asn="64500")]),
    }
    SVC = {"scan_x": [doc(asn="1", ip="192.0.2.9"), doc(asn=64500, ip="198.51.100.8"), doc(asn="3", ip="198.51.100.9")]}
    scope_file = os.path.join(T, "scope.json")
    with open(scope_file, "w", encoding="utf-8") as fh:
        json.dump({"networks": ["64500"], "cidrs": ["192.0.2.0/24"]}, fh)
    with mock.patch.dict(os.environ):
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        SC = P.Settings(scope_file)
    want_comms = 0
    for name, (lay, docs) in COMMS.items():
        for d in docs:     # the platform's own rule: sources.normalise, then the app's filter (app.py)
            e = sources.normalise(d, {"name": name, "layout": lay, "label": name, "class": "x"})
            want_comms += SC.in_scope(e["src_asn"], e["src_ip"]) or SC.in_scope(e["dst_asn"], e["dst_ip"])
    want_svc = sum(SC.in_scope(d["asn"], d["ip"]) for docs in SVC.values() for d in docs)
    ok("the made-up records hold IN and OUT ones on both platforms", 0 < want_comms < sum(len(v[1]) for v in COMMS.values())
       and 0 < want_svc < 3, (want_comms, want_svc))

    class Coll:
        def __init__(self, docs):
            self.docs = docs

        def find(self, _q, proj):     # only the fields asked for, as MongoDB returns them
            return [{k: v for k, v in d.items() if k in proj} for d in self.docs]

    DB = {**{k: Coll(v[1]) for k, v in COMMS.items()}, **{k: Coll(v) for k, v in SVC.items()}}

    def answers(comms_total, svc_total):
        def get(p):
            if p.startswith("/api/sources"):
                return {"sources": [{"name": k, "layout": v[0]} for k, v in COMMS.items()]}
            if p.startswith("/api/stats"):
                return {"total": comms_total}
            if p.startswith("/api/svc/facets"):
                return {"reports": [{"name": k} for k in SVC]}
            if p.startswith("/api/svc/stats"):
                return {"total": svc_total, "breakdowns": {"network": []}}
            raise AssertionError(p)
        return get

    import mongo_derive
    tree = ast.parse(VC)
    keep = [x for x in tree.body if (isinstance(x, ast.FunctionDef) and x.name in ("in_day", "sides", "check"))
            or (isinstance(x, ast.Assign) and any(getattr(t, "id", "") in ("ROW", "SIDES") for t in x.targets))]

    def run_check(scope, comms_total, svc_total):
        ns = {"datetime": datetime, "timezone": timezone, "mongo_derive": mongo_derive, "db": DB, "at": "x",
              "q": lambda: {}, "start": DAY, "end": DAY + timedelta(days=1), "get": answers(comms_total, svc_total)}
        exec(compile(ast.Module(body=keep, type_ignores=[]), "verify_constituency.py", "exec"), ns)
        try:
            return ns["check"](scope)
        except Exception as e:   # noqa: BLE001  the old check() on a constituency object
            return f"{type(e).__name__}: {e}"

    ns = {}
    exec(compile(ast.Module(body=keep, type_ignores=[]), "verify_constituency.py", "exec"), ns)
    differ = []
    for name, (lay, docs) in COMMS.items():
        for d in docs:
            e = sources.normalise(d, {"name": name, "layout": lay, "label": name, "class": "x"})
            want = ((e["src_asn"], e["src_ip"]), (e["dst_asn"], e["dst_ip"]))
            got = ns["sides"](lay, d) if "sides" in ns else None
            if got != want:
                differ.append((lay, d["line_hash"], got, want))
    ok("sides() reads each side's AS number and address exactly as sources.normalise does, every made-up record "
       "(the wrong-field and AS-number-0 records included)", not differ, differ[:3])
    r = run_check(SC, want_comms, want_svc)
    ok(f"the platform's own counts ({want_comms} communications, {want_svc} services) match: 0 platforms differ", r == 0, r)
    r = run_check(SC, want_comms + 1, want_svc)
    ok("NEGATIVE: one record more on the platform is reported (1 differs)", r == 1, r)
    r = run_check(SC, want_comms, want_svc + 1)
    ok("NEGATIVE: one services record more on the platform is reported (1 differs)", r == 1, r)
    total = sum(len(v[1]) for v in COMMS.values()), sum(len(v) for v in SVC.values())
    r = run_check(None, *total)
    ok("no constituency: every record counts", r == 0, r)
finally:
    shutil.rmtree(T, ignore_errors=True)

print("4. the outside-connection guard with MONGO_HOST a host name")
PROBE = r'''
import importlib.util, json, os, socket, sys
# stand-ins for everything that would reach the network, put in BEFORE the guard wraps them: nothing leaves here,
# old code or new
seen = {"gai": 0, "ghbn_ex": 0, "ghba": 0, "sent": []}
real_gai = socket.getaddrinfo
NAMES = {"mongo-db.lan": "192.0.2.10", "db.test": "192.0.2.30", "www.example.com": "192.0.2.99",
         "outside-host.lan": "192.0.2.98", "tw-db.lan": "192.0.2.41"}   # made-up names, answered by the stand-in only
def fake_gai(host, *a, **k):
    if host == "box.test":                                      # this computer's own (made-up) name: IPv6 first
        fam = a[1] if len(a) > 1 else k.get("family", 0)
        v4 = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.60", 0))
        return [v4] if fam == socket.AF_INET else [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::60", 0, 0, 0)), v4]
    if host == "loopbox":                                       # as Debian's /etc/hosts gives the computer's name
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.1.1", 0))]
    if host == "mixbox":                                        # an own name: loopback AND a LAN address
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.1.1", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.61", 0))]
    if host == "failbox":                                       # an own name whose look-up fails
        raise socket.gaierror(socket.EAI_NONAME, "made-up failure")
    if host == "emptybox":                                      # an own name whose look-up answers nothing
        return []
    if host in NAMES:
        seen["gai"] += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (NAMES[host], 0))]
    return real_gai(host, *a, **k)
OWN = os.environ.get("PROBE_OWN_NAME") or "box.test"           # loopbox: an own name that resolves to 127.0.1.1
socket.gethostname = lambda: OWN
socket.gethostbyname = lambda h: "not-wrapped"                  # the old guard did not wrap it: no real look-up here
def fake_ghbn_ex(h):
    seen["ghbn_ex"] += 1
    return (h, [], ["192.0.2.98"])
def fake_ghba(h):
    seen["ghba"] += 1
    return ("x", [], [h])
socket.getaddrinfo, socket.gethostbyname_ex, socket.gethostbyaddr = fake_gai, fake_ghbn_ex, fake_ghba
socket.socket.connect = lambda self, addr: None
socket.socket.connect_ex = lambda self, addr: 0
socket.socket.sendto = lambda self, data, *a: seen["sent"].append(["to", a[-1][0]]) or len(data)
socket.socket.sendmsg = lambda self, bufs, *a: seen["sent"].append(["msg", a[2][0]]) or 1
spec = importlib.util.spec_from_file_location("no_outside_probe", sys.argv[1])
spec.loader.exec_module(importlib.util.module_from_spec(spec))
def call(f, *a):
    try:
        f(*a)
        return True
    except OSError:                                             # socket.gaierror and socket.herror included
        return False
def tries(addr):
    with socket.socket() as s:
        return call(s.connect, addr)
def tries_ex(addr):
    with socket.socket() as s:
        return s.connect_ex(addr) == 0
host, port = sys.argv[2], int(sys.argv[3])
addr = sys.argv[4] if len(sys.argv) > 4 else NAMES.get(host, host)
out = {}
if host in NAMES or host == "box.test":
    out["name"] = call(socket.getaddrinfo, host, port)          # the program's own look-up (as the driver does)
out["resolved"] = [tries((addr, port)) for _ in range(3)]
out["lookups"] = seen["gai"]                                    # every look-up of the name, the program's own included
out["other_port"] = tries((addr, port + 1))
out["other"] = tries(("192.0.2.11", port))
out["loopback"] = tries(("127.0.0.1", 9))
if host in NAMES:                                               # a connection that names the database's NAME
    out["by_name"] = [tries((host, port)), tries_ex((host, port)), tries((host, port + 1)), tries_ex((host, port + 1))]
    out["ghba_db_name"] = call(socket.gethostbyaddr, host)     # a reverse look-up of the database's NAME
out["example"] = call(socket.getaddrinfo, "www.example.com", 80)
out["outside_ex"] = call(socket.gethostbyname_ex, "outside-host.lan")
out["outside_addr"] = call(socket.gethostbyaddr, "192.0.2.53")
out["local_addr"] = call(socket.gethostbyaddr, "127.0.0.1")
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
    out["udp_out"] = call(u.sendto, b"x", ("192.0.2.53", 53))
    out["udp_local"] = call(u.sendto, b"x", ("127.0.0.1", 9))
    out["udp_stub_dns"] = call(u.sendto, b"x", ("127.0.0.53", 53))   # the local stub resolver: passed on outside
    out["msg_out"] = call(u.sendmsg, [b"x"], [], 0, ("192.0.2.54", 9))
    out["msg_local"] = call(u.sendmsg, [b"x"], [], 0, ("127.0.0.1", 9))
out["tcp_dns"] = [tries(("127.0.0.1", 53)), tries_ex(("127.0.0.1", 53))]
tw = os.environ.get("LG_THROWAWAY_MONGO", "")
if tw:
    th, _, tp = tw.rpartition(":")
    th = th.strip("[]")
    if th in NAMES:                                             # a NAME: the program looks it up, then connects by address
        out["tw_lookup"] = call(socket.getaddrinfo, th, int(tp))
        th = NAMES[th]
    out["tw"] = [tries((th, int(tp))), tries_ex((th, int(tp))), tries((th, int(tp) + 1))]
out["own_test_name"] = call(socket.getaddrinfo, "box.test", 80)
try:
    out["ghbn"] = socket.gethostbyname("box.test")
except OSError:                                                 # box.test is not this computer's name (loopbox)
    out["ghbn"] = None
out["ghba_own"] = call(socket.gethostbyaddr, OWN)              # a reverse look-up of this computer's own name
out["sent"] = seen["sent"]
log = open(os.environ["LG_NO_OUTSIDE"], encoding="utf-8").read() if os.path.exists(os.environ["LG_NO_OUTSIDE"]) else ""
out["example_noted"] = "example.com" in log
out["udp_noted"] = "192.0.2.53:53" in log
out["dns_noted"] = ["127.0.0.53:53" in log, "127.0.0.1:53" in log, "192.0.2.54:9" in log]
out["ghba_noted"] = json.dumps({"kind": "dns", "dest": host})[:-1] in log
out["own_noted"] = json.dumps({"kind": "dns", "dest": OWN})[:-1] in log
print("RESULT " + json.dumps(out))
'''
L = tempfile.mkdtemp(prefix="lg-no-outside-")


def probe(host, port, mongo_port, connect_to=None, throwaway="", own=""):
    env = {k: v for k, v in os.environ.items()
           if k not in ("PYTHONPATH", "LG_NO_OUTSIDE_DB", "MONGO_PORT", "LG_THROWAWAY_MONGO", "PROBE_OWN_NAME")}
    env.update(LG_NO_OUTSIDE=os.path.join(L, f"log-{len(os.listdir(L))}.jsonl"), MONGO_HOST=host)
    if own:
        env["PROBE_OWN_NAME"] = own
    if throwaway:
        env["LG_THROWAWAY_MONGO"] = throwaway
    if mongo_port:
        env["MONGO_PORT"] = str(mongo_port)
    p = subprocess.run([sys.executable, "-B", "-c", PROBE, os.path.join(HERE, "no_outside", "sitecustomize.py"), host,
                        str(port)] + ([connect_to] if connect_to else []), capture_output=True, text=True, timeout=60,
                       env=env, cwd=L)
    line = next((x for x in p.stdout.splitlines() if x.startswith("RESULT ")), None)
    return (json.loads(line[7:]) if line else {}), (p.stdout + p.stderr)[-300:]


try:
    res, why = probe("mongo-db.lan", 27017, 27017)
    ok("a host name: the name itself may be looked up", res.get("name") is True, why)
    ok("the address MONGO_HOST resolves to may be connected to on MONGO_PORT (was refused)", res.get("resolved") == [True] * 3, res)
    ok("no look-up of its own: the name is looked up only by the program (1, for 3 connections)", res.get("lookups") == 1, res)
    ok("NEGATIVE: another port on the database's address is refused", res.get("other_port") is False, res)
    ok("NEGATIVE: another address is still refused", res.get("other") is False, res)
    ok("this computer (127.0.0.1) is still allowed", res.get("loopback") is True, res)
    ok("NEGATIVE: a connection naming the database's NAME is refused, on MONGO_PORT and another port, connect and "
       "connect_ex alike (the name passes only through a look-up)", res.get("by_name") == [False] * 4, res)
    ok("NEGATIVE: an example.com name is refused before any look-up and not written down",
       res.get("example") is False and res.get("example_noted") is False, res)
    ok("NEGATIVE: gethostbyname_ex of an outside name is refused", res.get("outside_ex") is False, res)
    ok("NEGATIVE: gethostbyaddr of an outside address is refused; of 127.0.0.1 allowed",
       res.get("outside_addr") is False and res.get("local_addr") is True, res)
    ok("NEGATIVE: a datagram (sendto) to an outside address is refused and written down; to 127.0.0.1 sent",
       res.get("udp_out") is False and res.get("udp_noted") is True and res.get("udp_local") is True
       and ["to", "127.0.0.1"] in (res.get("sent") or []), res)
    ok("NEGATIVE: sendmsg to an outside address is refused and written down; to 127.0.0.1 sent",
       res.get("msg_out") is False and (res.get("dns_noted") or [0, 0, 0])[2] is True and res.get("msg_local") is True
       and ["msg", "127.0.0.1"] in (res.get("sent") or []), res)
    ok("NEGATIVE: DNS to the local stub resolver (UDP sendto 127.0.0.53:53) is refused and written down",
       res.get("udp_stub_dns") is False and (res.get("dns_noted") or [0])[0] is True, res)
    ok("NEGATIVE: a TCP connection to 127.0.0.1:53 is refused (connect and connect_ex) and written down",
       res.get("tcp_dns") == [False, False] and (res.get("dns_noted") or [0, 0])[1] is True, res)
    ok("NEGATIVE: gethostbyaddr of MONGO_HOST's NAME (mongo-db.lan) is refused and written down",
       res.get("ghba_db_name") is False and res.get("ghba_noted") is True, res)
    ok("NEGATIVE: gethostbyaddr of this computer's own name resolving to a LAN address (box.test, 192.0.2.60) is "
       "refused (its PTR would ask DNS)", res.get("ghba_own") is False, res)
    ok("this computer's own name under .test (box.test) is still looked up (own names before reserved names)",
       res.get("own_test_name") is True, res)
    ok("gethostbyname answers IPv4 only (192.0.2.60), as the real one does, though the look-up gives IPv6 first",
       res.get("ghbn") == "192.0.2.60", res)
    res, why = probe("mongo-db.lan", 27017, 27017, throwaway="192.0.2.40:27190")
    ok("the throwaway MongoDB (LG_THROWAWAY_MONGO 192.0.2.40:27190, not this computer): exactly that host:port allowed "
       "(connect and connect_ex), another port refused", res.get("tw") == [True, True, False], (res, why))
    res, why = probe("mongo-db.lan", 27017, 27017, throwaway="tw-db.lan:27190")
    ok("the throwaway MongoDB by NAME (tw-db.lan:27190): the look-up is allowed, the address it resolved to is allowed "
       "on 27190 (connect and connect_ex), 27191 refused",
       res.get("tw_lookup") is True and res.get("tw") == [True, True, False], (res, why))
    res, why = probe("mongo-db.lan", 27017, 27017, throwaway="[2001:db8::40]:27190")
    ok("the throwaway MongoDB in brackets ([2001:db8::40]:27190): 2001:db8::40 on 27190 allowed (connect and "
       "connect_ex), 27191 refused", res.get("tw") == [True, True, False], (res, why))
    res, why = probe("mongo-db.lan", 27017, 27017, own="loopbox")
    ok("gethostbyaddr of this computer's own name resolving only to 127.0.1.1 (loopbox) is allowed",
       res.get("ghba_own") is True, (res, why))
    res, why = probe("mongo-db.lan", 27017, 27017, own="mixbox")
    ok("NEGATIVE: gethostbyaddr of an own name resolving to 127.0.1.1 AND 192.0.2.61 (mixbox) is refused (all, not "
       "any, must be loopback)", res.get("ghba_own") is False, (res, why))
    res, why = probe("mongo-db.lan", 27017, 27017, own="failbox")
    ok("NEGATIVE: gethostbyaddr of an own name whose look-up fails (failbox) is refused and written down (kind dns)",
       res.get("ghba_own") is False and res.get("own_noted") is True, (res, why))
    res, why = probe("mongo-db.lan", 27017, 27017, own="emptybox")
    ok("NEGATIVE: gethostbyaddr of an own name whose look-up answers nothing (emptybox) is refused",
       res.get("ghba_own") is False, (res, why))
    res, why = probe("box.test", 27019, 27019, connect_to="192.0.2.60")
    ok("this computer's own name as MONGO_HOST (box.test, under .test) resolving to a LAN address: after the "
       "program's look-up, that address is allowed on MONGO_PORT (was refused: the reserved check came first)",
       res.get("name") is True and res.get("resolved") == [True] * 3 and res.get("other_port") is False, (res, why))
    res, why = probe("192.0.2.20", 27019, 27019)
    ok("a literal MONGO_HOST address: allowed on MONGO_PORT (27019)", res.get("resolved") == [True] * 3 and res.get("lookups") == 0,
       (res, why))
    ok("NEGATIVE: ...and refused on another port", res.get("other_port") is False, res)
    res, why = probe("2001:db8:0:0:0:0:0:1", 27017, 27017, "2001:db8::1")
    ok("a literal IPv6 MONGO_HOST in another spelling (2001:db8:0:0:0:0:0:1) matches its one form 2001:db8::1",
       res.get("resolved") == [True] * 3, (res, why))
    res, why = probe("db.test", 27017, 27017)
    ok("NEGATIVE: a reserved name (.test) as MONGO_HOST never reaches the resolver (0 look-ups), is not the database, "
       "and a connection naming it is refused (connect and connect_ex)",
       res.get("name") is False and res.get("lookups") == 0 and res.get("resolved") == [False] * 3
       and res.get("by_name") == [False] * 4, (res, why))
finally:
    shutil.rmtree(L, ignore_errors=True)

print("5. verify_services with a constituency set still runs its demo-mode check (stand-in service, no database)")

EVENTS = {"now": []}


class Stand(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        p = self.path.split("?", 1)[0]
        body = {"/healthz": {"ok": True},
                "/api/svc/facets": {"day": "2026-12-01", "reports": [{"name": "scan_x", "rows": 3}]},
                "/api/svc/stats": {"total": 3, "hosts": 2},
                "/api/svc/events": {"events": EVENTS["now"]}}.get(p)
        data = json.dumps(body).encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


V = tempfile.mkdtemp(prefix="lg-verify-services-")
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stand)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    plat = os.path.join(V, "platform")
    os.makedirs(plat)
    for name in os.listdir(ROOT):        # a copy: tests/ copied, every other entry a link, its own data/ and .env
        if name in (".env", "data", "logs", "backups") or name.startswith(".env"):
            continue
        if name == "tests":
            shutil.copytree(os.path.join(ROOT, name), os.path.join(plat, name), symlinks=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
        else:
            os.symlink(os.path.join(ROOT, name), os.path.join(plat, name))
    os.makedirs(os.path.join(plat, "data"))
    with open(os.path.join(plat, ".env"), "w", encoding="utf-8") as fh:
        fh.write("CONSTITUENT_ASNS=64500\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MONGO_", "LG_PORT", "LG_BASE", "LG_TEST_SYSTEM",
                                                                       "LG_LIVE_READONLY", "CONSTITUENT_"))}
    env.update(LG_BASE=f"http://127.0.0.1:{srv.server_address[1]}", MONGO_HOST="127.0.0.1", MONGO_PORT="9",
               MONGO_DB="lg_none")

    def run_vs(events, no_db=False):
        EVENTS["now"] = events
        e = {k: v for k, v in env.items() if not k.startswith("MONGO_")} if no_db else env
        p = subprocess.run([sys.executable, "-B", os.path.join("tests", "verify_services.py"), "2026-12-01"], cwd=plat,
                           env=e, capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    rc, out = run_vs([])
    ok("NEGATIVE: 0 records in the demo-mode window compared nothing: SKIPPED, exit 77 (never ALL MATCH)",
       rc == 77 and "SKIPPED" in out and "demo-mode window" in out and "ALL MATCH" not in out, (rc, out[-400:]))
    rc, out = run_vs([{"ip": "192.0.2.1"}, {"ip": "Host a1b2"}], no_db=True)
    ok("no database set at all (no MONGO_HOST/PORT/DB): the demo-mode check still runs and finds the address (exit 1)",
       rc == 1 and "addresses shown: 1" in out, (rc, out[-400:]))

    rc, out = run_vs([{"ip": "192.0.2.1"}, {"ip": "Host a1b2"}])
    ok("an address shown in demo mode is found with a constituency set (exit 1, 'addresses shown: 1'; was a skip, 77)",
       rc == 1 and "addresses shown: 1" in out and "counts: not compared here" in out, (rc, out[-400:]))
    rc, out = run_vs([{"ip": "Host a1b2"}, {"ip": "Host c3d4"}])
    ok("NEGATIVE: host labels only: ALL MATCH (exit 0), the counts left to verify_constituency",
       rc == 0 and "ALL MATCH" in out and "addresses shown: 0" in out, (rc, out[-400:]))
finally:
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(V, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
