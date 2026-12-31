#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The NEVER-MASK report fields (field_classes.py, the list in tests/field_classes.json) as every masked viewer gets
them: as reported, hidden only when a value holds an address (every spelling, a hardware address too) or an e-mail
address; ports, AS numbers, countries and NAICS codes only in their own form:
1. one value at a time, for management, advisors, external accounts and researchers (privacy.kept_value), the
   quarterly report's readers (quarterly.shown_kept), a report's own fields (masked_fields) and an event
   (privacy.mask_event): place names, hyphenated and machine-shaped names, dotted threat names shown; addresses in
   every spelling, hardware and e-mail addresses hidden; the shape guards; every e-mail form (user@localhost, a
   full-width at sign, a name in any script), .in-addr.arpa and .ip6.arpa names, short-group hardware addresses and
   dashed IPv6 hidden; the accepted limits (6-6 and bare twelve hex, 32 hex, 192.519) and real versions shown;
2. the C2 rule both ways: in a listed sinkhole report http_host is shown as reported to researchers and management,
   in any other report (and to external accounts) it stays masked;
3. for researchers, a cipher list, an algorithm list or a time in these free-text fields is never shown as <ip>:
   available_ciphers, available_kex, available_mac, selected_kex, clock, reftime, association_group, capabilities;
4. the gate: field_classes.py and tests/field_classes.json hold the same lists; every NEVER-MASK field is a closed
   vocabulary or a geolocation output; the list file carries no example value;
5. a made-up fixture shaped like the live data (the value shapes the reviewer's counts found in these fields, no live
   value) with planted addresses and e-mail addresses: every planted value hidden, nothing else;
6. the configured database (the demo data; read only): no NEVER-MASK field holds an address or an e-mail address, the
   share of their records hidden is about 0 (BOUND), 0 for each masked role (privacy.kept_value), every two-number
   value of http, http_response_type, serverid_version and min_amplification shown to each role, and the Executive portal (management) and the quarterly report
   show the regions and infections of a real-shaped day with about 0 under "hidden".
Run: .venv/bin/python tests/check_never_mask.py"""
import copy
import json
import os
import re
import sys
from datetime import timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path[:0] = [HERE, PLATFORM]
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
BOUND = 0.005                    # at most 0.5% of the records of a NEVER-MASK field hidden on the data
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


# the data guard's two modes, as tests/check_field_classes.py defines them (its FROZEN_DEMO_DBHASH, read from that
# file; the shapes from field_classes.DATA_GUARD_SHAPES): the parts that judge the configured database's content are hard only on the
# frozen demo; elsewhere report-only (counts per field and shape, never a value, a results file, no failure)
def _from_field_classes_check(name):
    import ast
    src = open(os.path.join(HERE, "check_field_classes.py"), encoding="utf-8").read()
    for n in ast.parse(src).body:
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == name for t in n.targets):
            return ast.literal_eval(n.value)
    raise LookupError(name)


FROZEN_DEMO_DBHASH = _from_field_classes_check("FROZEN_DEMO_DBHASH")
SHAPES = ()                    # field_classes.DATA_GUARD_SHAPES, set once the platform copy is made (below)
MODE = "hard"
DATA_TRIPS = []


def data_ok(label, cond, info="", trips=()):
    """A check of the configured database's content: hard on the frozen demo, report-only elsewhere."""
    global checks
    for f, s, n in trips:
        assert s in SHAPES, s
        DATA_TRIPS.append((f, s, int(n)))
    if cond or MODE == "hard":
        ok(label, cond, info)
    else:
        print(f"  note {label}  [report-only: {sum(int(n) for _, _, n in trips):,} counted]", flush=True)


def write_results(mode):
    """{version, written_at, database, trips} to LG_DATA_GUARD_OUT (a folder; else the temporary folder; never data/)."""
    import datetime
    import tempfile
    d = os.environ.get("LG_DATA_GUARD_OUT") or tempfile.gettempdir()
    if os.path.realpath(d).startswith(os.path.realpath(os.path.join(PLATFORM, "data"))):
        d = tempfile.gettempdir()
    path = os.path.join(d, "data_guard_check_never_mask.json")
    doc = {"version": 1, "written_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "database": "frozen-demo" if mode == "hard" else "other",
           "trips": [{"field": f, "shape": s, "count": n} for f, s, n in DATA_TRIPS]}
    os.makedirs(d, exist_ok=True)
    with open(path + ".tmp", "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
    os.replace(path + ".tmp", path)
    return path


import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-never-mask")
try:
    os.remove(os.path.join(PLAT, "data", "geocache.json"))          # no geocoder cache: nothing depends on it
except OSError:
    pass
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import field_classes as FC  # noqa: E402
SHAPES = getattr(FC, "DATA_GUARD_SHAPES", ())                     # the one list of trip shapes
import masked_fields  # noqa: E402
import privacy  # noqa: E402
import quarterly  # noqa: E402
import sources  # noqa: E402

V = {"management": {"perms": frozenset({"management"}), "role": "management", "demo": False},
     "advisor": {"perms": frozenset({"advisory"}), "role": "advisor", "demo": False},
     "external": {"perms": frozenset({"view"}), "role": "external", "demo": True},
     "researcher": {"perms": frozenset({"view", "definitions"}), "role": "researcher", "demo": False}}
H = privacy.HIDDEN
# every spelling the masker reads as an address (a bare decimal or 0x number is not one: the maintainer's decision,
# 2026-12-01, ip_find.BARE_NUMBERS_OFF; tests/check_bare_numbers.py holds it to the data)
ADDRESSES = ("192.0.2.10", "192-0-2-10", "2001:db8::5", "::ffff:192.0.2.9", "00:1a:2b:3c:4d:5e", "001a.2b3c.4d5e",
             "someone@example.net", "NAIROBI 192.0.2.10")
SHOWN = {"src_region": ("NAIROBI", "ELGEYO-MARAKWET", "Upper Hills", "FILESRV01", "UASIN GISHU"),
         "dst_region": ("NORDRHEIN-WESTFALEN", "EUROPE (UNKNOWN COUNTRY)"), "src_city": ("Embakasi", "Murang'a"),
         "infection": ("android.vo1d", "lumma-stealer-beacon", "smb-scan"), "family": ("android.midnight-mimosa", "Amadey"),
         "tag": ("iot;mikrotik;winbox", "ssl;ssl-poodle"), "device_type": ("router", "MADE-UP-NVR"),
         "src_sector": ("Communications, Service Provider, and Hosting Service",), "severity": ("critical",),
         "protocol": ("tcp",), "application": ("ssh",)}

print("1. One value at a time: shown as reported, hidden only for an address or an e-mail")
bad = []
for who, viewer in V.items():
    for f, vals in SHOWN.items():
        for v in vals:
            out = privacy.kept_value(f, v, viewer)
            if out != v:
                bad.append((who, f, v, out))
ok("place, hyphenated, machine-shaped and dotted threat names: shown as reported to every masked viewer", not bad, bad[:8])
bad = [(who, f, v, privacy.kept_value(f, v, viewer)) for who, viewer in V.items() for f in SHOWN for v in ADDRESSES
       if privacy.kept_value(f, v, viewer) == v or (isinstance(privacy.kept_value(f, v, viewer), str) and v in privacy.kept_value(f, v, viewer))]
ok("an address in every spelling, a hardware address, an e-mail address: never shown", not bad, bad[:8])
ok("a bare decimal or 0x number is shown (the maintainer's decision: not an address)",
   privacy.kept_value("src_region", "3221226010", V["management"]) == "3221226010" and FC.shown("infection", "0xc000020a"))
ok("a value holding the masker's placeholder characters is hidden", not FC.shown("ssl_cipher", "agent \ue000 end"))
ok("the quarterly report's readers: Upper Hills and FILESRV01 shown, an address hidden",
   quarterly.shown_kept("src_region", "Upper Hills") == "Upper Hills" and quarterly.shown_kept("src_region", "FILESRV01") == "FILESRV01"
   and quarterly.shown_kept("src_region", "192.0.2.10") == H)
ok("a threat name in a list (privacy.kept_name): dotted shown, an address masked",
   privacy.kept_name("android.vo1d", V["management"]) == "android.vo1d" and "192.0.2.10" not in privacy.kept_name("bot 192.0.2.10", V["management"]))
for f, good, badv in (("dst_port", "443", "443a"), ("src_asn", "64500", "AS64500"), ("dst_geo", "KE", "Kenya"),
                      ("src_naics", "517111", "51-71")):
    ok(f"{f}: {good} shown, {badv} hidden (its own form)", FC.shown(f, good) and not FC.shown(f, badv))
shown, _ = masked_fields.service_extras({"http_code": "200", "cert_valid": "true", "ssl_version": "TLSv1.2",
                                         "target_vendor": "MadeUpVendor", "state": "open", "client_ssl": "1"}, V["external"])
ok("a report's own NEVER-MASK fields are shown as reported (http_code, cert_valid, ssl_version, target_vendor...)",
   shown == {"http_code": "200", "cert_valid": "true", "ssl_version": "TLSv1.2", "target_vendor": "MadeUpVendor",
             "state": "open", "client_ssl": "1"}, shown)
shown, _ = masked_fields.service_extras({"target_vendor": "192.0.2.10", "state": "x@example.net"}, V["external"])
ok("...an address or an e-mail address there: hidden", shown == {"target_vendor": H, "state": H}, shown)


class _Asn:
    def alias(self, a):
        return f"Network {a}"


ev = {"source": "scan_http", "src_ip": "192.0.2.10", "application": "ssh", "device_type": "MADE-UP-NVR",
      "src_region": "ELGEYO-MARAKWET", "infection": "android.vo1d", "http_host": "files.example.org"}
m = privacy.mask_event(ev, _Asn(), V["management"])
ok("an event: application, device type, region and infection as reported",
   (m.get("application"), m.get("device_type"), m.get("src_region"), m.get("infection")) == ("ssh", "MADE-UP-NVR", "ELGEYO-MARAKWET", "android.vo1d"), m)
m = privacy.mask_event(dict(ev, application="192.0.2.77"), _Asn(), V["management"])
ok("...an address in such a field: hidden", m.get("application") == H, m.get("application"))

print("1b. The spellings hidden in every NEVER-MASK field, and the accepted limits shown (field_classes.md)")
# hidden: every e-mail form (an @ or a full-width one, then a name), the reverse-lookup names, a hardware address in
# short groups, an IPv6 address written with dashes
HIDDEN_FORMS = ("user@localhost", "user@example", "user@пример.рф",
                "user@xn--e1afmkfd.xn--p1ai", "a＠example.org", "seen by someone@example.net today",
                ".".join(reversed("192.0.2.7".split("."))) + ".in-addr.arpa", "10.2.0.192.IN-ADDR.ARPA.",
                "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
                "0:1a:2b:3c:4d:5e", "0-1a-2b-3c-4d-5e", "a:b:c:d:e:f", "2001-db8--7", "2001-db8-0-0-0-0-0-7", "fe80--1")
bad = [(f, v) for f in ("src_city", "src_region", "infection", "application", "serverid_version", "state")
       for v in HIDDEN_FORMS if FC.shown(f, v)]
ok("every e-mail form, .in-addr.arpa and .ip6.arpa names, short-group hardware addresses and dashed IPv6: hidden",
   not bad, bad[:8])
bad = [(who, v, privacy.kept_value("src_region", v, viewer)) for who, viewer in V.items() for v in HIDDEN_FORMS
       if privacy.kept_value("src_region", v, viewer) == v]
ok("...for management, advisors, external accounts and researchers alike", not bad, bad[:8])
# the accepted limits: shown as reported, each for its reason in field_classes.md (an id, an MD5, a version)
LIMITS = ("001a2b-3c4d5e", "001A2B3C4D5E", "20010db8000000000000000000000007", "192.519", "192.0.519")
bad = [v for v in LIMITS if not FC.shown("application", v)]
ok("the accepted limits are shown: 6-6 hex, bare 12 hex, 32 hex, 192.519, 192.0.519", not bad, bad)
bad = [v for v in LIMITS if FC.holds_address(v)]
ok("field_classes.holds_address() does not read the accepted limits as addresses (192.519, 192.0.519, bare 12 hex, "
   "6-6 hex, 32 hex)", not bad, bad)
VERSIONS = {"serverid_version": ("1.1", "2.0", "1.99", "10.0.19045"), "application": ("3.25204", "1.1"),
            "ssl_version": ("TLSv1.2", "2"), "vulnerability_id": ("CVE-2026-00001",), "selected_cipher": ("aes128-ctr",)}
bad = [(f, v) for f, vals in VERSIONS.items() for v in vals if not FC.shown(f, v)]
ok("a real version (1.1, 10.0.19045), a CVE id or a cipher is never hidden", not bad, bad)

print("2. The C2 rule both ways")
c2 = sorted(FC.C2_HTTP_HOST_REPORTS)[0]
for who in ("management", "researcher"):
    m = privacy.mask_event(dict(ev, source=c2, http_host="c2.example.net"), _Asn(), V[who])
    ok(f"{who}: a listed sinkhole report ({c2}) shows its http_host as reported", m.get("http_host") == "c2.example.net", m.get("http_host"))
    m = privacy.mask_event(dict(ev, source="scan_http", http_host="files.example.org"), _Asn(), V[who])
    ok(f"{who}: any other report's http_host stays masked", m.get("http_host") != "files.example.org", m.get("http_host"))
m = privacy.mask_event(dict(ev, source=c2, http_host="c2.example.net"), _Asn(), V["external"])
ok("external accounts: masked even in a sinkhole report", m.get("http_host") != "c2.example.net", m.get("http_host"))
m = privacy.mask_event(dict(ev, source="event4_made_up_new_report", http_host="c2.example.net"), _Asn(), V["management"])
ok("a report type not on the list (a new one): masked", m.get("http_host") != "c2.example.net", m.get("http_host"))
m = privacy.mask_event(dict(ev, source=c2, http_host="192.0.2.10"), _Asn(), V["researcher"])
ok("an address as a sinkhole report's http_host: still masked", "192.0.2.10" not in str(m.get("http_host")), m.get("http_host"))
# the two meanings of "source": sources.normalise sets the event's "source" to the platform's report name (the
# collection) and keeps the report's own source column in the event's extras
REG = {"name": "scan_http", "label": "Made-up HTTP scan", "class": "Scan", "layout": "standard"}
raw = {"src_ip": "192.0.2.10", "http_host": "c2.example.net", "infection": "made-up-beacon", "source": c2}
nev = sources.normalise(raw, REG)
ok("the event's source is the platform's report name; the report's own source column is in its extras",
   nev.get("source") == "scan_http" and (nev.get("extras") or {}).get("source") == c2, (nev.get("source"), nev.get("extras")))
for who in ("management", "researcher"):
    m = privacy.mask_event(nev, _Asn(), V[who])
    ok(f"{who}: a report column equal to a C2 report name ({c2}) does not turn the C2 rule on",
       m.get("http_host") != "c2.example.net" and (m.get("extras") or {}).get("source") == c2,
       (m.get("http_host"), (m.get("extras") or {}).get("source")))
m = privacy.mask_event(sources.normalise(dict(raw, source="made up list"), dict(REG, name=c2)), _Asn(), V["management"])
ok("...while the platform's own report name in the list turns it on (management)", m.get("http_host") == "c2.example.net",
   m.get("http_host"))
bad = []
for p in ("192.0.2.55", "planted@example.org", "2001-db8--9", "0:1a:2b:3c:4d:5e", "seen by 0-1a-2b-3c-4d-5e"):
    for who, viewer in V.items():
        got = (privacy.mask_event(sources.normalise(dict(raw, source=p), REG), _Asn(), viewer).get("extras") or {}).get("source")
        if got != H:
            bad.append((who, p, got))
ok("the report's own source column: an address, an e-mail, a dashed IPv6, a short-group MAC hidden for every masked role",
   not bad, bad[:8])
PROVIDER = "blocklist.example - made up list"
bad = [(who, got) for who, viewer in V.items()
       for got in [(privacy.mask_event(sources.normalise(dict(raw, source=PROVIDER), REG), _Asn(), viewer).get("extras") or {}).get("source")]
       if got != PROVIDER]
ok(f"...a provider name with a dot ({PROVIDER}) is shown to every masked role", not bad, bad)

print("3. Researchers: a cipher list, an algorithm list or a time is never shown as <ip>")
R8 = {"available_ciphers": "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256,ECDHE-RSA-AES128-GCM-SHA256",
      "available_kex": "curve25519-sha256,diffie-hellman-group14-sha256,ecdh-sha2-nistp256",
      "available_mac": "hmac-sha2-256,hmac-sha1,umac-64-etm", "selected_kex": "curve25519-sha256",
      "clock": "2026-11-28 10:11:12.345", "reftime": "e8f3a1b2.1c2d3e4f", "association_group": "0x00012345",
      "capabilities": "1.2.3.4.5"}
bad = []
for k, v in R8.items():
    for out in (masked_fields._value(v, k, V["researcher"]), (masked_fields.service_extras({k: v}, V["researcher"])[0]).get(k)):
        if isinstance(out, str) and "<ip>" in out:
            bad.append((k, v, out))
ok("none of the eight is shown as <ip>", not bad, bad)

print("4. The gate: one list, every field of a stated kind, no example value in the list")
ok("the data guard's frozen-demo hash is read from tests/check_field_classes.py, its shapes from "
   "field_classes.DATA_GUARD_SHAPES",
   re.fullmatch(r"[0-9a-f]{32}", FROZEN_DEMO_DBHASH) is not None and {"address", "email", "hidden_for_role"} <= set(SHAPES))
T = json.load(open(os.path.join(HERE, "field_classes.json"), encoding="utf-8"))
nm = {f for f, c in T["fields"].items() if c["class"] == "NEVER-MASK"}
ok("field_classes.py holds the list's NEVER-MASK fields, no more, no less", nm == set(FC.NEVER_MASK),
   (sorted(nm - set(FC.NEVER_MASK))[:8], sorted(set(FC.NEVER_MASK) - nm)[:8]))
ok("...and the list's C2 reports", set(T["c2_http_host_reports"]) == set(FC.C2_HTTP_HOST_REPORTS))
ok("every NEVER-MASK field is a closed vocabulary or a geolocation output",
   all(T["fields"][f].get("kind") in ("closed vocabulary", "geolocation output") for f in nm))
raw = open(os.path.join(HERE, "field_classes.json"), encoding="utf-8").read()
ok("the list carries no example value (no address, no e-mail address)", not FC.holds_address(raw))

print("5. A fixture shaped like the live data, with planted addresses")
# the value shapes the reviewer's counts found in these fields (no live value): plain words, machine-shaped and
# hyphenated names, numbers, lists and codes; every value made up
FIXTURE = {"region": ["EXAMPLE PROVINCE", "MADE-UP-WEST"], "dst_region": ["MADE-UP-LAND", "SAMPLE"],
           "city": ["Example Town"], "device_type": ["MADE-UP-DVR", "camera"], "family": ["madeup.bot", "Sample-Family"],
           "infection": ["made-up-beacon", "madeup.worm"], "tag": ["iot;made-up", "made-up-tag"],
           "application": ["made-up", "8080"], "sector": ["Made Up, Example, and Sample Services"],
           "threat_tactic_id": ["TA0001"], "threat_technique_id": ["T1190"], "vulnerability_id": ["CVE-2026-00001"],
           "asn": ["64500"], "port": ["2000"], "naics": ["517111"], "geo": ["KE"]}
PLANT = ["192.0.2.33", "198-51-100-7", "2001:db8::9", "::ffff:198.51.100.8", "0a:1b:2c:3d:4e:5f", "planted@example.org"]
wrong = [(f, v) for f, vals in FIXTURE.items() for v in vals if not FC.shown(f, v)]
leaked = [(f, p) for f in FIXTURE for p in PLANT if FC.shown(f, p) and not f.endswith(("asn", "port", "naics", "geo"))]
ok("every live-shaped made-up value is shown (0 hidden)", not wrong, wrong)
ok("every planted address or e-mail address is hidden, in every field", not leaked, leaked[:8])



def require_problem(require, mode):
    """LG_DATA_GUARD_REQUIRE=hard: the one line why the check fails when its final mode is not hard ("" = none)."""
    if (require or "").strip().lower() == "hard" and mode != "hard":
        return ("FAIL data guard: LG_DATA_GUARD_REQUIRE=hard, but the database is not the frozen demo (mode "
                f"{mode}): the data-content checks did not run hard")
    return ""


ok("LG_DATA_GUARD_REQUIRE=hard fails a run that is not hard; the demo passes; without it report-only stays exit 0",
   bool(require_problem("hard", "report-only")) and require_problem("hard", "hard") == ""
   and require_problem(None, "report-only") == "")
import tempfile  # noqa: E402
import db_target  # noqa: E402
_tmp_base = tempfile.mkdtemp()                    # a platform folder with no .env
_saved_db = {k: os.environ.pop(k) for k in ("MONGO_HOST", "MONGO_PORT") if k in os.environ}
_none = db_target.mongo(need=False, base=_tmp_base)
os.environ.update(_saved_db)
os.rmdir(_tmp_base)
ok("nothing set (no MONGO_HOST/MONGO_PORT in the environment or .env): tests/db_target.py gives no database, so the "
   "database part exits 77 and connects to nothing", _none is None, _none)
ok("this check's own source holds no database write call (db_target.writes_in: read-only under LG_LIVE_READONLY=1)",
   not db_target.writes_in(os.path.abspath(__file__)), db_target.writes_in(os.path.abspath(__file__)))

print("6. The configured database (read only): the NEVER-MASK fields at scale")
REQUIRE = os.environ.get("LG_DATA_GUARD_REQUIRE")
_target = db_target.mongo(need=False)             # never a default; a refused live port stops here (exit 3)
if _target is None:
    _rp = require_problem(REQUIRE, "none")
    if _rp:
        print(_rp)
    print(f"\n{checks - len(fails)} of {checks} never-mask checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.stdout.flush()
    if fails or _rp:
        os._exit(1)
    print(f"SKIPPED: {db_target.NOT_SET_DB}")
    sys.stdout.flush()
    os._exit(77)
import needs_db  # noqa: E402
needs_db.require()
from dotenv import dotenv_values  # noqa: E402
from pymongo import MongoClient  # noqa: E402
import db_connect  # noqa: E402
E = {**dotenv_values(os.path.join(PLATFORM, ".env")), **os.environ}
_kw = dict(db_connect.kwargs(E.get), host=_target[0], port=_target[1])    # host and port from db_target, TLS as set
db = MongoClient(**_kw, username=E.get("MONGO_USER") or None, password=E.get("MONGO_PASSWORD") or None,
                 authSource=E.get("MONGO_AUTH_SOURCE") or "admin", serverSelectionTimeoutMS=8000)[E.get("MONGO_DB") or "shadowserver"]
try:
    DB_HASH = db.command("dbHash").get("md5")
except Exception as exc:                          # noqa: BLE001  (no right to read the hash: not known to be the demo)
    DB_HASH = None
    print(f"   the database's hash could not be read ({type(exc).__name__}): not known to be the frozen demo")
MODE = "hard" if DB_HASH == FROZEN_DEMO_DBHASH else "report-only"
print(f"   data guard mode: {MODE} (database hash {str(DB_HASH)[:12]})")
colls = [c for c in db.list_collection_names() if not c.startswith(("system.", "files_", "discovered_fields_", "lg_"))]
tot = hid = 0
per, addr, mail = {}, {}, {}
# per masked role (privacy.kept_value, the lists every portal shows): records not shown as reported; and the
# two-number values (1.1, 2.0) of the version-like fields, every one of which must stay shown
TWO_FIELDS = ("http", "http_response_type", "serverid_version", "min_amplification")
TWO = re.compile(r"\d+\.\d+")


def shown_as_event(f, v, viewer):
    """A report column's value as a masked viewer gets it, by where sources.normalise puts it: a standard event field
    (sources.STD_FIELDS) through privacy.kept_value, every other column (the report's own source among them: the
    event's "source" is the platform's report name) in the event's extras, through masked_fields.event_extras."""
    if f in sources.STD_FIELDS:
        return privacy.kept_value(f, v, viewer)
    return masked_fields.event_extras({f: v}, viewer)[0].get(f, H)


role_hid = {w: 0 for w in V}
role_per = {w: {} for w in V}
two_rec, two_vals, two_hid, two_f = 0, set(), {w: 0 for w in V}, {}
for f in sorted(FC.NEVER_MASK):
    for c in colls:
        for r in db[c].aggregate([{"$match": {f: {"$exists": True}}}, {"$group": {"_id": "$" + f, "n": {"$sum": 1}}},
                                  {"$limit": 20000}]):
            v = "" if r["_id"] is None else str(r["_id"])
            tot += r["n"]
            if not FC.shown(f, v):
                hid += r["n"]
                per[f] = per.get(f, 0) + r["n"]
            if FC.holds_email(v):
                mail[f] = mail.get(f, 0) + r["n"]
            elif FC.holds_address(v, literal=f in FC.LITERAL_ADDRESS_FIELDS):   # a label field: the label rule (2026-12-02)
                addr[f] = addr.get(f, 0) + r["n"]
            two =f in TWO_FIELDS and bool(TWO.fullmatch(v.strip()))
            if two:
                two_rec += r["n"]
                two_vals.add((f, v))
            if r["_id"] is None or isinstance(r["_id"], (list, dict)):
                continue
            for who, viewer in V.items():
                if shown_as_event(f, r["_id"], viewer) != r["_id"]:
                    role_hid[who] += r["n"]
                    role_per[who][f] = role_per[who].get(f, 0) + r["n"]
                    if two:
                        two_hid[who] += r["n"]
                        two_f[(who, f)] = two_f.get((who, f), 0) + r["n"]
if not tot:
    print("FAIL the database holds no report records: needs loaded report data (the demo seed: tests/ci_seed.py)")
    sys.exit(1)
print(f"   NEVER-MASK values: {tot:,} records, {hid:,} hidden ({hid / tot:.3%})" + (f"; hidden by field: {per}" if per else ""))
data_ok("no NEVER-MASK field holds an address or an e-mail address in the data", not addr and not mail,
        {"address": addr, "email": mail},
        [(f, "address", n) for f, n in sorted(addr.items())] + [(f, "email", n) for f, n in sorted(mail.items())])
data_ok(f"under {BOUND:.1%} of their records hidden ({hid / tot:.3%})", hid / tot < BOUND, per,
        [(f, "hidden", n) for f, n in sorted(per.items())])
for who in V:
    print(f"   {who}: {role_hid[who]:,} of {tot:,} NEVER-MASK records not shown as reported ({role_hid[who] / tot:.3%})"
          + (f"; by field: {role_per[who]}" if role_per[who] else ""))
_rf = {}
for w in V:
    for f, n in role_per[w].items():
        _rf[f] = max(_rf.get(f, 0), n)
data_ok("every masked role (management, advisor, external, researcher): 0 NEVER-MASK records hidden in the data",
        not any(role_hid.values()), {w: role_per[w] for w in V if role_hid[w]},
        [(f, "hidden_for_role", n) for f, n in sorted(_rf.items())])
print(f"   two-number values in {', '.join(TWO_FIELDS)}: {two_rec:,} records, {len(two_vals):,} distinct; not shown as "
      "reported: " + ", ".join(f"{w} {n:,}" for w, n in two_hid.items()))
data_ok("...every two-number value (1.1, 2.0) there is shown to every masked role",
        two_rec > 0 and not any(two_hid.values()), (two_rec, two_hid),
        [(f, "two_number_hidden", max(n for (w2, f2), n in two_f.items() if f2 == f))
         for f in sorted({f2 for _, f2 in two_f})])

import app as A  # noqa: E402
import management  # noqa: E402
day = None
now = A.utcnow()
for back in range(0, 21):
    full = A.store._load(A.day_start(now - timedelta(days=back)))
    if full.events:
        day = full
        break
if day is None:
    print("FAIL no day with records in the last 21 days: needs loaded report data (the demo seed: tests/ci_seed.py)")
    sys.exit(1)
print(f"   day {day.start.date()}: {len(day.events):,} records")
with A.app.test_request_context("/"):
    d = A._mgmt["internals"]["comms"]({}, False, day=day)
    g = management.guard_answer(copy.deepcopy(d))


def share(raw, guarded):
    t = sum(int(r.get("count") or 0) for r in raw or ())
    h = [(r0.get("value") or r0.get("label"), int(r0.get("count") or 0)) for r0, r1 in zip(raw or (), guarded or ())
         if (r1.get("value") or r1.get("label")) == H]
    return (sum(n for _, n in h) / t if t else 0.0), t, h


for key, what in (("regions", "region"), ("infections", "infection")):
    s, t, h = share(d.get(key), g.get(key))
    print(f"   Executive portal (management), {what}: {s:.2%} of {t:,} records under 'hidden'"
          + (f"; {h[:6]}" if h and MODE == "hard" else f"; {len(h)} values" if h else ""))
    data_ok(f"Executive portal: about 0 of the day's records under 'hidden' by {what} ({s:.2%})", t > 0 and s < BOUND,
            h[:6], [(what, "hidden_in_portal", sum(n for _, n in h))] if h else [])
t = sum(int(r.get("count") or 0) for r in d.get("regions") or ())
qh = [(r.get("label"), int(r.get("count") or 0)) for r in d.get("regions") or () if quarterly.shown_kept("src_region", r.get("label")) == H]
qs = sum(n for _, n in qh) / t if t else 0.0
print(f"   quarterly report, region: {qs:.2%} of {t:,} records under 'hidden'")
data_ok(f"quarterly report: about 0 under 'hidden' by region ({qs:.2%})", t > 0 and qs < BOUND, qh[:6],
        [("region", "hidden_in_portal", sum(n for _, n in qh))] if qh else [])
rh = [(r.get("value") or r.get("label")) for r in d.get("regions") or ()
      if privacy.kept_value("src_region", r.get("value") or r.get("label"), V["researcher"]) == H]
data_ok("researchers: no region of the day hidden", not rh, rh[:6], [("src_region", "hidden_for_role", len(rh))] if rh else [])

print(f"data guard: hard (frozen demo {FROZEN_DEMO_DBHASH[:8]}…)" if MODE == "hard" else
      f"data guard: report-only, database is not the frozen demo, {sum(n for _, _, n in DATA_TRIPS)} trips")
_rp = write_results(MODE)
print(f"   results file: {_rp} ({len(DATA_TRIPS)} trip lines)")
_doc = json.load(open(_rp, encoding="utf-8"))
_known = set(json.load(open(os.path.join(HERE, "field_classes.json"), encoding="utf-8"))["fields"])
ok("the results file: version 1, written_at, database, trips; every shape in field_classes.DATA_GUARD_SHAPES, every "
   "field a listed one, every count an integer", set(_doc) == {"version", "written_at", "database", "trips"}
   and _doc["version"] == 1 and _doc["database"] == ("frozen-demo" if MODE == "hard" else "other")
   and all(set(t) == {"field", "shape", "count"} and t["shape"] in SHAPES and t["field"] in _known
           and type(t["count"]) is int for t in _doc["trips"]), _doc["trips"][:5])
_req = require_problem(REQUIRE, MODE)
if _req:
    print(_req)
print(f"\n{checks - len(fails)} of {checks} never-mask checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails or _req else 0)
