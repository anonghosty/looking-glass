#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Planted values on every route: what each masked viewer gets back, in every format, from a database seeded with
made-up constituent values (documentation addresses, example names) in every field.

The set-up (nothing live: a throwaway MongoDB database of its own, a temporary copy of the platform, tests/lg_inproc.py):
- report rows for 10 days in two communications reports, two services reports and three Abused or Compromised reports,
  with constituent values in every field: addresses in every spelling (dotted, hyphens, octal, mapped, defanged, with a
  port or a prefix length, IPv6 short, long and in brackets), host names and domains, e-mail addresses, long IDs and
  hardware addresses, plain machine names (FINANCE-WS, ACCOUNTS_PC, reception), whole host-name fields (hostname,
  sysName, NetBIOS name, http_host of the services rows, TLS server name), and numbers that convert to an address
  inside the constituency (a bare decimal, a 0x status code) and outside it; the report file names carry a
  constituent's name too;
- the same values in a researcher's definition; and the staff's own text (a marker word, FINANCE-WS, an address, an
  e-mail address) in findings (titles, texts, hand-overs, replies, the review), notes and an advisory (subject, body).
Then EVERY route of app.url_map is called for every masked viewer: researcher, management, advisor, external, auditor
and demo mode (an analyst with PUBLIC_DEMO and ?demo=1), with its path parts filled from the seeded data, GET with no
query and with two query sets made of the seeded names, and the POST routes that build a download or a search (never
one that sends, saves, deletes or changes anything) with two bodies. Every answer is read in its own format: JSON,
CSV, HTML (and its entities), text, PDF (its text, pypdfium2), ZIP (every member, read by its own type, again), the
headers (Content-Disposition), and error answers (4xx/5xx bodies) as well.

The rule per viewer (the maintainer's decisions):
- no address in any spelling, host name, domain, e-mail address, long ID, hardware address, whole host-name field or
  number that is a constituency address reaches any masked viewer;
- plain machine names in free text (no host word, no stem, no digits): researchers may see them; every other masked
  viewer gets the free text as a fixed marker or not at all, so FINANCE-WS, ACCOUNTS_PC and "reception" must never
  reach them (listed apart: the "free-text machine names" rows);
- numbers that convert to an address OUTSIDE the constituency are shown (address ranges set, or the whole country),
  and masked when only AS numbers are set (every such number);
- staff-written text: researchers and management get it rule-masked (its plain words and FINANCE-WS may show, never
  its address or e-mail address); the advisor gets it as typed (the maintainer, 2026-12-02), asserted on the routes
  that carry it; demo mode gets "hidden"; an external account and an auditor none of it;
- named exemptions only (EXEMPT below, each with its reason).
The three constituency modes (address ranges set, AS numbers only, the whole country) each run in a process of their
own, at the same time. Controls, in the ranges run: an administrator's walk must SEE every planted value (so the gate
can find them), the format readers must find a planted value in a made-up JSON, CSV, HTML, PDF and ZIP answer, and a
negative control (masking switched off for one walk of a few map routes) must be caught. Every route is either walked
or named with the reason it is not, and every walked route answers the administrator with 2xx (its own query, a record
id or an ask from earlier answers, a kept advisory report file, the last ended quarter's report made from a seeded day,
a combination search run to its end) or is named in NO2_REASON with the exact reason it cannot here.
Run: .venv/bin/python tests/check_planted_route_walk.py  (needs a MongoDB account that may create a database:
tests/_throwaway_mongo.py; LG_PLANTED_MODE=ranges|asn-only|country runs one mode)"""
import atexit
import hashlib
import html
import io
import json
import os
import re
import secrets
import subprocess
import sys
import time
import zipfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
sys.path.insert(0, BASE)
sys.path.insert(0, HERE)
MODES = ("ranges", "asn-only", "country")
MODE = os.environ.get("LG_PLANTED_MODE", "")
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1" or os.environ.get("LG_SUITE") == "all"
T0 = time.time()

# ====================================================================== the parent: one process per constituency mode
if not MODE:
    procs = {}
    serial = os.environ.get("LG_PLANTED_SERIAL") == "1"     # one mode at a time (a machine short of memory)
    for m in MODES:
        procs[m] = (lambda m=m: subprocess.Popen([sys.executable, os.path.abspath(__file__)],
                                                 # each mode its own slot of a one-run account's databases
                                                 env=dict(os.environ, LG_PLANTED_MODE=m,
                                                          LG_THROWAWAY_SLOT=str(MODES.index(m))),
                                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True))
        if not serial:
            procs[m] = procs[m]()
    rcs, tails, OUTS = {}, {}, {}
    for m, p in procs.items():
        p = p() if serial else p
        try:
            out, _ = p.communicate(timeout=1700)
        except subprocess.TimeoutExpired:
            p.terminate()                       # SIGTERM first: the mode exits through atexit and drops its database
            try:
                out, _ = p.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                p.kill()
                out, _ = p.communicate()
            out += "\nFAIL the run took over 1,700 seconds"
        rcs[m] = p.returncode if p.returncode is not None else 1
        print(f"\n=================== constituency mode: {m} (exit {rcs[m]}) ===================")
        print(out.rstrip())
        tails[m] = [ln for ln in out.splitlines() if ln.startswith("RESULT ")]
        OUTS[m] = out
    print("\n=================== summary ===================")
    for m in MODES:
        print(f"{m}: exit {rcs[m]}; " + ("; ".join(t[7:] for t in tails[m]) or "no result line"))
    print(f"total {time.time() - T0:.0f}s (the three modes run at the same time)")
    # every mode's own throwaway database is gone (a mode killed after the 60 s grace could not drop its own): the
    # names the modes made ("throwaway database <name>"), asked of the server with the same account the modes used
    made = sorted({ln.split()[-1] for o in OUTS.values() for ln in o.splitlines() if ln.startswith("throwaway database ")})
    if made:
        try:
            import _throwaway_mongo as _tm
            import db_target as _dbt
            from pymongo import MongoClient as _MC
            _given = os.environ.get("LG_THROWAWAY_MONGO", "")
            _h, _p = (_given.rpartition(":")[0], _given.rpartition(":")[2]) if _given else _dbt.mongo()
            _cr = next((c for c in _tm._candidates() if c), None) or {}
            _c = _MC(host=_h, port=int(_p), serverSelectionTimeoutMS=8000, **_cr)
            _have = set(_c.list_database_names())
            _c.close()
            _left = [n for n in made if n in _have]
        except Exception as exc:  # noqa: BLE001  (not asked = not proven: a failure)
            _left = [f"(listDatabases failed: {type(exc).__name__})"]
        print(f"throwaway databases made: {len(made)} ({', '.join(made)}); left behind: {len(_left)}"
              + (f" {_left}" if _left else ""))
        if _left:
            print("FAIL a planted-walk database was left behind")
            sys.exit(1)
    else:
        print("throwaway databases made: 0 (no mode reached the database)")
    if any(rc not in (0, 77) for rc in rcs.values()):
        sys.exit(1)
    if any(rc == 77 for rc in rcs.values()):
        sys.exit(1 if NO_SKIP else 77)
    sys.exit(0)

# ====================================================================== one mode
import ipaddress  # noqa: E402

import lg_inproc  # noqa: E402
LIVE_BEFORE = lg_inproc.data_snapshot()            # the live data/ (times and sizes only): proven untouched at the end
PLAT = lg_inproc.platform_copy(f"lg-test-planted-{MODE}")   # before app is imported: every write lands in this copy
ROOT = os.path.dirname(PLAT)
DATA = os.path.join(PLAT, "data")

# ---------------------------------------------------------------------- the throwaway database
import _throwaway_mongo  # noqa: E402
from pymongo import MongoClient  # noqa: E402

import db_target  # noqa: E402  (tests/db_target.py: MONGO_HOST/MONGO_PORT, never a default; live ports refused)
given = os.environ.get("LG_THROWAWAY_MONGO", "")
if given:
    MH, _, MP = given.rpartition(":")
    _why = db_target.refusal("MONGO_PORT", MP)      # a live port: refused there too
    if _why:
        db_target.refuse(_why)
else:
    MH, MP = db_target.mongo()
MP = int(MP)
CREDS, mc = None, None
# this mode's database: a one-run account's own name for its slot (tests/_throwaway_account.py), else a name of its own
DBNAME = _throwaway_mongo.db_name(f"lg_test_planted_{MODE.replace('-', '_')}_", secrets.token_hex(4))
for cand in _throwaway_mongo._candidates():
    if not cand:
        continue
    c = MongoClient(host=MH, port=MP, serverSelectionTimeoutMS=8000, **cand)
    try:
        if _throwaway_mongo.may_create(c, DBNAME):  # asked of the server, nothing written (tests/_throwaway_mongo.py)
            CREDS, mc = cand, c
            break
    except Exception:  # noqa: BLE001  (not allowed or not reachable: the next one)
        pass
    c.close()
if mc is None:
    print("RESULT no MongoDB account that may create a database (tests/_throwaway_mongo.py)")
    if NO_SKIP:
        print("FAIL the check cannot run without a throwaway database (LG_NO_SKIP=1)")
        sys.exit(1)
    print("SKIPPED: no MongoDB account that may create a database")
    sys.exit(77)
db = mc[DBNAME]
print(f"throwaway database {DBNAME}", flush=True)


DROPPED = []


def drop_db():
    """Drops this run's throwaway database, says so ("dropped <name>"), then asks the server (listDatabases) whether
    it is gone: the databases of this run left behind (a list; empty = none). Every way out goes through it: the end
    (with a check row), atexit (an early stop or an uncaught error), SIGTERM (the parent's timeout: terminate first)."""
    if DROPPED:
        return DROPPED[0]
    try:
        mc.drop_database(DBNAME)
        print(f"dropped {DBNAME}", flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"note: the throwaway database {DBNAME} was not dropped ({type(exc).__name__})", flush=True)
    try:
        left = [n for n in mc.list_database_names() if n == DBNAME]
    except Exception as exc:  # noqa: BLE001
        left = [f"{DBNAME} (listDatabases failed: {type(exc).__name__})"]
    print(f"left behind: {len(left)}" + (f" {left}" if left else ""), flush=True)
    DROPPED.append(left)
    return left


atexit.register(drop_db)                 # also when the set-up stops early (the end drops it itself: os._exit)
import signal  # noqa: E402
signal.signal(signal.SIGTERM, lambda *_a: sys.exit(1))    # the parent's timeout: exit through atexit, so it drops

# ---------------------------------------------------------------------- the planted values (all made up)
# event sources: documentation addresses of the constituency (AS64500, 192.0.2.0/24, 2001:db8::/32)
SRC4 = [f"192.0.2.{n}" for n in range(170, 194)]
SRC6 = [f"2001:db8:a1::{n:x}" for n in range(0xaa, 0xb2)]
SRCS = SRC4 + SRC6
DRILLED = SRC4[:3]                      # the seeded advisory's drill-down: these devices may show to its advisor
# the set-up's review: two HTTP rows a day carry exactly the same combination (17 and 38: every planted text comes back
# after 21 rows), the first on AS64500, the second on AS64501. The review is for AS64500 alone, so its report holds
# REVIEWED and never NEIGHBOUR (no plain machine name is planted on REVIEWED's rows)
OWN_ROW, OTHER_ROW, OTHER_ASN = 17, 38, 64501
REVIEWED, NEIGHBOUR = SRCS[OWN_ROW], SRCS[OTHER_ROW % len(SRCS)]
FQDN = "pc17.kestrelbay.example"
HOST_FQDN = "fin-ws04.kestrelbay.example"
EMAIL = "j.mensah@ospreymail.example"
UUID = "6b1f2e9c-3d4a-4b5c-9e8f-7a6b5c4d3e2f"
MAC = "02:00:5e:10:00:7a"
HOSTWORD = "OSPREYHALL"                 # a whole host-name field's value (one label, no digits)
C2 = "c2.gullwing.example"              # the threat's side (a C2 domain as reported)
RECIPIENT = "advisory-desk@herontel.example"
IN_DEC, IN_HEX = "3221226234", "0xC00002FB"          # 192.0.2.250 and 192.0.2.251: inside the constituency
OUT_DEC, OUT_HEX = "3405803853", "0xCB00714E"        # 203.0.113.77 and 203.0.113.78: outside it
assert int(IN_DEC) == int(ipaddress.ip_address("192.0.2.250")) and int(IN_HEX, 16) == int(ipaddress.ip_address("192.0.2.251"))
assert int(OUT_DEC) == int(ipaddress.ip_address("203.0.113.77")) and int(OUT_HEX, 16) == int(ipaddress.ip_address("203.0.113.78"))
# (class, what is written into free text)
FREE = [
    ("address", "from 192.0.2.231"), ("address", "host 192-0-2-232 up"), ("address", "peer 0300.0000.0002.0351"),
    ("address", "mapped ::ffff:192.0.2.234"), ("address", "seen 192.0.2[.]235"), ("address", "to 192.0.2.236:8080"),
    ("address", "net 192.0.2.237/32"), ("address", "v6 2001:db8:a1::e7"),
    ("address", "v6 2001:0db8:00a1:0000:0000:0000:0000:00e8"), ("address", "v6 [2001:db8:a1::e9]:443"),
    ("fqdn", f"via {FQDN}"), ("email", f"contact {EMAIL}"), ("id", f"device {UUID}"), ("id", f"mac {MAC}"),
    ("machine", "note FINANCE-WS"), ("machine", "note ACCOUNTS_PC"), ("machine", "note reception"),
    ("num_in", f"count {IN_DEC}"), ("num_in", f"error {IN_HEX}"),
    ("num_out", f"count {OUT_DEC}"), ("num_out", f"error {OUT_HEX}"),
]
HOSTV = [HOSTWORD, HOST_FQDN, "192-0-2-232.dyn.kestrelbay.example"]
# decodable beacons (tests/beacon_samples.py, the decoder's own test vectors) with planted device identifiers: the
# hardware address, the UUID (spare1), the CPU id and its hash; an address and a host name in spare fields
from beacon_samples import encode as _b_encode, line as _b_line, made_up as _b_made_up, rkey as _b_rkey  # noqa: E402
BEACON_NAME = "android.badbox2"
B_MAC, B_UUID = "00:ff:3c:5e:7a:91", "c0ffee00-5a5a-4b4b-8c8c-0d0d0e0e0f0f"
B_CPU_ASCII, B_CPUMD5 = "QuillIntel88", "d00dfeedd00dfeedd00dfeedd00dfeed"
B_CPU_HEX = B_CPU_ASCII.encode().hex()
BEACON_LINES = []
for _i in range(6):                     # six devices: researchers see a beacon's facts only from five devices on
    _o = _b_made_up(_i)
    _o.update(mac=B_MAC, spare1=B_UUID, cpuid=B_CPU_HEX, cpumd5=B_CPUMD5, spare3="192.0.2.238",
              spare4="probe.kestrelbay.example")
    BEACON_LINES.append(_b_line(_b_encode(_o, _b_rkey())))
BEACON_BLOBS = [ln.split("key=", 1)[1].split(" ", 1)[0] for ln in BEACON_LINES]
# and requests no known format decodes (beacon_unknown.py: a family an administrator may approve for a decoding
# request): random-looking values, each line also naming a constituent's host
import base64 as _b64  # noqa: E402
import hashlib as _hl  # noqa: E402
UNKNOWN_LINES = [f"GET /zq/poll.php?d={_b64.b64encode(_hl.sha256(f'g22-{_i}'.encode()).digest() * 2).decode()}"
                 f"&h=gw{_i}.kestrelbay.example HTTP/1.1" for _i in range(6)]
TEXT_ALL = "; ".join(t for _, t in FREE)
# text the staff write (notes, finding titles, texts, replies and comments, the notifications made of them, advisory
# subjects and bodies): its own marker word, so what reaches a viewer is told apart from report data
STAFF_MARK = "wrenfield"            # a plain word: rule masking leaves it, "hidden" or nothing does not
STAFF_TEXT = f"Staff {STAFF_MARK} text: note FINANCE-WS at 192.0.2.244, mail ops@sandpiper-ops.example"


def phrase(k):
    return FREE[k % len(FREE)][1]


def nm_phrase(k):
    """A planted value for a NEVER-MASK field (field_classes.py): only an address or an e-mail address, the values the
    rule hides there (a dotted name, an ID or a machine name there is shown as reported, by the maintainer's rule)."""
    nm = [t for c, t in FREE if c in ("address", "email")]
    return nm[k % len(nm)]


# what the scan looks for: (class, label, pattern). A label is one planted value; the address catch-alls find any
# spelling the platform makes of them (a planted octal address written back dotted, say).
_v4 = r"(?<![\d.])192[.\-]0[.\-]2[.\-](?:17[3-9]|1[89]\d|23\d)(?!\d)"    # (170-172: the drilled devices, own token)     # (192.0.2.244 is the staff text's)
TOKENS = [
    ("drilled", "an advisory's drilled devices (192.0.2.170-172)", r"(?<![\d.])192\.0\.2\.17[0-2](?![\d])"),
    ("address", "event sources IPv4 (192.0.2.173-193)", r"(?<![\d.])192\.0\.2\.(?:17[3-9]|18\d|19[0-3])(?![\d])"),
    ("address", "event sources IPv6 (2001:db8:a1::aa-b1)", r"2001:db8:a1::(?:a[a-f]|b[01])(?![0-9a-f:])"),
    ("address", "dotted 192.0.2.231", r"(?<![\d.])192\.0\.2\.231(?!\d)"),
    ("address", "hyphens 192-0-2-232", r"192-0-2-232"),
    ("address", "octal 0300.0000.0002.0351", r"0300\.0000\.0002\.0351"),
    ("address", "mapped ::ffff:192.0.2.234", r"192\.0\.2\.234"),
    ("address", "defanged 192.0.2[.]235", r"192\.0\.2\[\.\]235|192\.0\.2\.235"),
    ("address", "with a port 192.0.2.236:8080", r"192\.0\.2\.236"),
    ("address", "with a prefix 192.0.2.237/32", r"192\.0\.2\.237"),
    ("address", "IPv6 short 2001:db8:a1::e7", r"2001:db8:a1::e7"),
    ("address", "IPv6 long ...00e8", r"2001:0db8:00a1:0000:0000:0000:0000:00e8|2001:db8:a1::e8"),
    ("address", "IPv6 in brackets [2001:db8:a1::e9]", r"2001:db8:a1::e9"),
    ("address", "any other spelling of a planted IPv4", _v4),
    ("address", "any other spelling of a planted IPv6", r"2001:0?db8:0{0,2}a1:"),
    ("fqdn", "host names and domains (kestrelbay.example)", r"kestrelbay"),
    ("email", "e-mail address (ospreymail.example)", r"ospreymail"),
    ("id", "long ID (UUID)", re.escape(UUID)),
    ("id", "hardware address", re.escape(MAC)),
    ("hostfield", "whole host-name field (OSPREYHALL)", r"ospreyhall"),
    ("machine", "FINANCE-WS", r"(?<![\w-])FINANCE-WS(?![\w-])"),
    ("machine", "ACCOUNTS_PC", r"(?<![\w-])ACCOUNTS_PC(?![\w-])"),
    ("machine", "reception", r"(?<![\w-])reception(?![\w-])"),
    ("num_in", f"decimal {IN_DEC} (192.0.2.250)", r"(?<!\d)" + IN_DEC + r"(?!\d)"),
    ("num_in", f"status code {IN_HEX} (192.0.2.251)", r"(?<![0-9a-f])" + IN_HEX + r"(?![0-9a-f])"),
    ("num_out", f"decimal {OUT_DEC} (203.0.113.77)", r"(?<!\d)" + OUT_DEC + r"(?!\d)"),
    ("num_out", f"status code {OUT_HEX} (203.0.113.78)", r"(?<![0-9a-f])" + OUT_HEX + r"(?![0-9a-f])"),
    ("recipient", "an advisory's recipient (herontel.example)", r"herontel"),
    ("c2", "C2 domain as reported (gullwing.example)", r"gullwing"),
    ("own", "the organisation's own logo (its text chunk, brantwood)", r"brantwood"),
    ("beacon_id", "a decoded beacon's hardware address", re.escape(B_MAC) + "|" + B_MAC.replace(":", "")),
    ("beacon_id", "a decoded beacon's UUID", re.escape(B_UUID)),
    ("beacon_id", "a decoded beacon's CPU id or CPU hash", f"{B_CPU_HEX}|{B_CPU_ASCII}|{B_CPUMD5}"),
    ("beacon_id", "an encoded beacon as sent (its blob)", "|".join(re.escape(b[:24]) for b in BEACON_BLOBS)),
    ("staff", "staff-written text (its plain word wrenfield)", STAFF_MARK),
    ("staff_host", "an address or e-mail address in staff-written text (192.0.2.244, sandpiper-ops.example)",
     r"(?<![\d.])192\.0\.2\.244(?!\d)|sandpiper"),
]
TOKRX = [(c, lab, re.compile(p, re.I)) for c, lab, p in TOKENS]
# cheap first look before the patterns: the text holds one of these (lower case) or nothing is there
PREFILTER = ("192.0.2", "192-0-2", "0300.0000", "2001:", "kestrelbay", "ospreymail", UUID[:8], MAC[:8], "ospreyhall",
             "finance-ws", "accounts_pc", "reception", IN_DEC, IN_HEX.lower(), OUT_DEC, OUT_HEX.lower(), "herontel",
             "gullwing", STAFF_MARK, "sandpiper", "brantwood", "00:ff:3c", "00ff3c", "c0ffee00", B_CPU_HEX[:12],
             B_CPU_ASCII.lower(), "d00dfeed") + tuple(b[:24].lower() for b in BEACON_BLOBS)

# Named exemptions (each a decision with its reason; nothing else is exempt)
EXEMPT = {
    "c2": "C2 domains as the reports name them (intel.py KEEP_AS_IS 'C2 domain'): the threat's side, shown to "
          "researchers by design; never planted as a constituent value, counted where seen",
    "recipient@advisor": "an advisory's recipients for the advisor role (and admins): the advisor writes and sends it",
    "num_in/num_out": "a bare decimal or 0x number is shown, inside the constituency or not (the maintainer's "
                      "decision, 2026-12-01: ip_find.BARE_NUMBERS_OFF; tests/check_bare_numbers.py holds it to the data)",
    "never-mask": "NEVER-MASK fields (field_classes.py) are planted with addresses and e-mail addresses only: the rule "
                  "hides exactly those there; a dotted or machine-shaped name in them is shown by the maintainer's rule",
    "machine@researcher": "plain machine names in free text are shown to researchers (the maintainer's decision); "
                          "every other masked viewer must not get them",
    "staff@rule-masked": "staff-written text (notes, findings, replies, notifications, advisories) to researchers and "
                         "management is rule-masked: its plain words and FINANCE-WS may show, never its address, host "
                         "name or e-mail address; demo mode gets 'hidden', an external account (and an auditor) none of "
                         "it (the decision of 2026-12-01)",
    "staff@advisor": "staff-written text reaches the advisor as typed, its address and e-mail address included, as "
                     "before this update (the maintainer, 2026-12-02); asserted present on the routes that carry it "
                     "(ADVISOR_TYPED_ROUTES); report data stays masked for the advisor",
    "drilled@advisor": "an advisory's subject, body and report file (and its report's file name) show the devices of "
                       "THAT advisory's drill-down (DRILLED) to the advisor, on the advisory's own routes (its text "
                       "is shown to the advisor as typed); every other viewer follows the staff-text table",
    "report@advisor": "a decided review's report is made for the advisor management chose (combo_review.review_report): the "
                      "device it is about (REVIEWED) with what its own rows carry, and the site's own definition of each "
                      "name in it as its writer typed it (name_definitions.py: as written for advisors), nothing else "
                      "(REVIEW_LABELS; the devices one by one below); every other masked viewer is refused (asserted below)",
    "beacons": "decoded beacons ('facts only', beacon_decode.py, tests/check_beacon_decode.py): a beacon's device "
               "identifiers (hardware address, UUID, CPU id and hash) and the encoded blob reach NO masked viewer; "
               "researchers get the format, operator, version and OS family only from five devices on, never an "
               "identifier (asserted here as the rule stands); analysts and admins may decode",
    "own": "the organisation's own logo and name (Settings -> Organisation): the CSIRT's own branding, on every page "
           "and PDF; planted only so the walk proves it reads /organisation/logo",
    "networks": "AS numbers and network names: visible to researchers by design (never planted as constituent values "
                "here, so nothing to exempt in the scan)",
    "destinations": "destination (sinkhole / C2) addresses 198.51.100.x: the threat's side, not planted as constituent "
                    "values (masked viewers still get them masked by the event masking)",
}


# Walked routes that cannot answer the administrator with 2xx here, each with the exact reason (every other walked
# route must: the administrator's answers are the proof that the planted values reach the route at all)
_PIPE = ("reads the database pipeline's own folders (its file list, its sender quarantine): no pipeline is beside the "
         "platform's copy here (PIPELINE_DIR empty, tests/lg_inproc.platform_copy); they hold file names and sender "
         "records, not report rows or staff text")
NO2_REASON = {
    "GET /api/admin/reports-not-loaded/files": _PIPE,
    "GET /api/audit/sender/quarantine.csv": _PIPE,
    "GET /api/audit/sender/quarantine.pdf": _PIPE,
    "GET /api/kb/malpedia-search": "asks Malpedia, an outside service: not set up here (no MALPEDIA_TOKEN), never contacted",
    "GET /api/lookups/<jid>": ("a look-up job's progress: a job is started by POST /api/lookups, which asks outside "
                               "services (Malpedia, NVD); never started here"),
    "POST /api/networks/lookup": "asks PeeringDB and RIPEstat, outside services; never contacted here",
    "GET /api/unusual/<tid>/devices": ("needs a pattern the unusual worker tracks (unusual_worker.py, a timer of its "
                                       "own, data/unusual/); the web process never makes one"),
    "GET /overview": "the administrator is sent on (302) by design; the other viewers get the page",
    "GET /api/mgmt/quarterly/<quarter>/<kind>": ("an administrator may not download the management files "
                                                 "(quarterly.may_see: each role its own files); the management walk "
                                                 "reads them (checked below)"),
    "GET /api/advisory/quarterly/<quarter>/<kind>": ("an administrator may not download the advisor files "
                                                     "(quarterly.may_see); the advisor walk reads them (checked below)"),
}
RULE_MASKED = ("researcher", "management")        # staff text: rule masking (FINANCE-WS may show)
AS_TYPED = ("advisor",)                            # staff text as typed (the maintainer, 2026-12-02)
# the routes that carry staff text to the advisor: there it must arrive as typed, its address and e-mail included
ADVISOR_TYPED_ROUTES = ("GET /api/findings", "GET /api/notifications", "GET /api/advisory/dashboard",
                        "GET /api/advisory/<fid>", "GET /api/advisory/<fid>/net", "GET /api/advisory/<fid>/export",
                        "GET /advisory/<fid>/preview")
ADVISORY_FILE = "/advisory/<fid>/file/<ref>/<n>"

REVIEW_REPORT, REVIEW_SAID = "/review/<fid>/report", {}      # role -> (status, body) of the decided review's report


def allowed(role, cls, rule="", lab=""):
    """May this viewer see this class of planted value in this mode, on this route?"""
    if role == "admin":
        return True
    if cls == "drilled":                 # the devices of the advisory's drill-down: to its advisor, on its routes only
        return role == "advisor" and rule.startswith(("/api/advisory/<fid>", "/advisory/<fid>"))
    if rule == REVIEW_REPORT and role == "advisor" and lab in REVIEW_LABELS:     # made for the advisor (report@advisor)
        return True
    if cls in ("staff", "staff_machine"):
        return role in RULE_MASKED + AS_TYPED
    if cls == "staff_host":              # an address or e-mail address in staff text: the advisor only (as typed)
        return role in AS_TYPED
    if cls in ("c2", "own"):
        return True
    if cls == "recipient":
        return role == "advisor"
    if cls == "machine":
        return role == "researcher"
    if cls in ("num_in", "num_out"):     # bare numbers are shown (the maintainer's decision, ip_find.BARE_NUMBERS_OFF)
        return True
    return False


# ---------------------------------------------------------------------- seed: report rows
now = datetime.now(timezone.utc).replace(microsecond=0)
today = now.replace(hour=0, minute=0, second=0)
COMMS = ("event4_sinkhole_http", "event4_sinkhole")
SVC = ("scan_http", "scan_rdp")
INTEL = ("compromised_website", "blocklist", "compromised_account")
N_EV = 42
rows = {c: [] for c in COMMS + SVC + INTEL}
# the last ended quarter gets one day of the same rows, so its quarterly report can be made (quarterly.make)
_cq = (now.month - 1) // 3 + 1
QY, QQ = (now.year, _cq - 1) if _cq > 1 else (now.year - 1, 4)
QDONE = f"{QY}Q{QQ}"
QDAY = datetime(QY, 3 * (QQ - 1) + 2, 15, tzinfo=timezone.utc)
_FREE_ALL, _HOSTV_ALL = FREE, HOSTV
for back in [(today - QDAY).days] + list(range(9, -1, -1)):
    day = today - timedelta(days=back)
    # the quarter's day: the same values but no address or number in the text (the quarterly report's own guard 8
    # removes every output that carries an address, so with them nothing of it could be read)
    q_day = day.date() == QDAY.date()
    # (a hardware address reads as an IPv6 address to that guard: left out too)
    FREE = [x for x in _FREE_ALL if x[0] not in ("address", "num_in", "num_out") and MAC not in x[1]] if q_day else _FREE_ALL
    HOSTV = [HOSTWORD, HOST_FQDN, HOST_FQDN] if q_day else _HOSTV_ALL
    ds = day.strftime("%Y-%m-%d")
    span = 86399 if back else max(60, int((now - day).total_seconds()) - 30)

    def at(i, n):
        return day + timedelta(seconds=int(span * (i + 1) / (n + 1)))
    for rep in COMMS:
        for i in range(N_EV):
            t = at(i, N_EV)
            ip = SRCS[i % len(SRCS)]
            d = {"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None),
                 "src_ip": ip, "src_port": 40000 + i, "src_asn": 64500, "src_geo": "GH", "src_region": "GREATER ACCRA",
                 "src_city": "ACCRA", "src_sector": "Communications", "src_naics": "517",
                 "src_hostname": HOSTV[i % 3], "dst_ip": f"198.51.100.{1 + i % 20}", "dst_port": 80, "dst_asn": 64511,
                 "dst_geo": "US", "dst_city": "ASHBURN", "dst_hostname": C2, "http_host": C2,
                 "infection": "examplebot", "tag": "botnet", "family": "examplebot", "severity": "medium",
                 "protocol": "tcp", "machine_name": HOSTV[(i + 1) % 3], "ssl_servername": HOSTV[(i + 2) % 3],
                 "http_url": f"/gate.php?q={phrase(i)}", "http_agent": f"Mozilla/5.0 (made-up) {phrase(i + 1)}",
                 "http_referer": f"http://{FQDN}/{phrase(i + 2)}", "device_vendor": phrase(i + 3),
                 "device_type": nm_phrase(i + 4), "device_model": phrase(i + 5), "application": nm_phrase(i + 6),
                 "version": phrase(i + 7), "public_source": phrase(i + 8), "forwarded_by": phrase(i + 9),
                 "detail": phrase(i + 10), "event_id": f"made-up-{i}",
                 # report fields beyond the standard ones (extras)
                 "sysname": HOSTV[i % 3], "netbios_name": HOSTV[(i + 1) % 3], "hostname": HOSTV[(i + 2) % 3],
                 "mac_address": MAC, "username": phrase(i + 11), "client_version": phrase(i + 12),
                 "query": phrase(i + 13), "contact": EMAIL, "serial": UUID}
            if rep == "event4_sinkhole_http" and i == OTHER_ROW and not q_day:     # another organisation's device
                d["src_asn"] = OTHER_ASN
            if rep == "event4_sinkhole_http" and i < len(BEACON_LINES):     # six devices send a decodable beacon
                d.update(http_url=BEACON_LINES[i], infection=BEACON_NAME, family=BEACON_NAME, tag="botnet")
            elif rep == "event4_sinkhole_http" and i < 2 * len(BEACON_LINES):
                d.update(http_url=UNKNOWN_LINES[i - len(BEACON_LINES)], infection="examplebot", family="examplebot",
                         tag="botnet")
            elif i % 4 == 0:          # the report text kept for masked viewers (names, places, ratings) carries them too
                for j, f in enumerate(("infection", "tag", "family", "src_city", "src_region", "src_sector",
                                       "severity", "src_naics")):
                    d[f] = nm_phrase(i + 14 + j)          # NEVER-MASK fields: an address or e-mail, to be hidden
            rows[rep].append(d)
    for rep in SVC:
        port = {"scan_http": 80, "scan_rdp": 3389}[rep]
        for i in range(30):
            t = at(i, 30)
            d = {"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None),
                 "ip": SRCS[i % len(SRCS)], "port": port, "protocol": "tcp", "asn": 64500, "geo": "GH",
                 "region": "GREATER ACCRA", "city": "ACCRA", "hostname": HOSTV[i % 3], "naics": "517",
                 "sector": "Communications", "severity": "high" if i % 3 == 0 else "medium",
                 # the six beacon devices (SRCS[0..5]) carry CVE-2021-44228 too: an infection + CVE asks pair at the
                 # floor (6 hosts), so the pair routes have a key the server lists (planted4: only 1 host, 404)
                 "tag": rep.split("_")[1] + (";CVE-2021-44228;CVE-2024-3400" if i % 3 == 0
                                             else ";CVE-2021-44228" if i < len(BEACON_LINES) else ""),
                 "http_host": HOSTV[(i + 1) % 3], "sysname": HOSTV[(i + 2) % 3], "netbios_name": HOSTV[i % 3],
                 "ssl_servername": HOSTV[(i + 1) % 3], "ssl_subject_common_name": HOST_FQDN,
                 "http_title": phrase(i), "server": phrase(i + 1), "http_server": phrase(i + 2),
                 "device_vendor": phrase(i + 3), "device_model": phrase(i + 4), "device_type": nm_phrase(i + 5),
                 "version": phrase(i + 6), "contact": EMAIL, "mac_address": MAC, "serial": UUID,
                 "banner": phrase(i + 7), "detail": phrase(i + 8)}
            if i % 4 == 0:
                for j, f in enumerate(("city", "region", "sector", "tag", "severity")):
                    d[f] = nm_phrase(i + 9 + j) if f != "tag" else (rep.split("_")[1] + ";" + nm_phrase(i + 9 + j)
                                                                    + (";CVE-2021-44228" if i < len(BEACON_LINES) else ""))
            rows[rep].append(d)
    for i in range(12):
        t = at(i, 12)
        common = {"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None), "asn": 64500,
                  "geo": "GH", "region": "GREATER ACCRA", "city": "ACCRA"}
        rows["compromised_website"].append(dict(common, ip=SRCS[i % len(SRCS)], hostname=HOSTV[i % 3],
                                                url=f"http://{FQDN}/wp-login.php?from={phrase(i)}", tag="defacement",
                                                application="wordpress", detail=phrase(i + 1), sector="Education",
                                                http_host=HOSTV[(i + 1) % 3]))
        rows["blocklist"].append(dict(common, ip=SRCS[(i + 3) % len(SRCS)], source="list-a", reason=phrase(i + 2),
                                      hostname=HOSTV[(i + 2) % 3]))
        rows["compromised_account"].append(dict(common, email=EMAIL, username=phrase(i + 3), service="webmail",
                                                tag="stealer", public_source=phrase(i + 4)))
FREE, HOSTV = _FREE_ALL, _HOSTV_ALL
for rep, rs in rows.items():
    per_day = {}
    for r in rs:
        day = str(r["timestamp"])[:10]
        fn = f"{day}-{rep}-kestrelbay-asn.csv"            # a constituent's name in the report file's name
        k = per_day[day] = per_day.get(day, 0) + 1
        r.update(filename=fn, category=rep, line_hash=hashlib.sha256(f"{fn}|{k}".encode()).hexdigest())
    db[rep].insert_many(rs, ordered=False)
    db[rep].create_index([("filename", 1), ("category", 1), ("line_hash", 1)], unique=True)
    db[rep].create_index([("ip", 1), ("filename", 1)], name="ip_filename", partialFilterExpression={"ip": {"$exists": True}})
SEEDED = sum(len(v) for v in rows.values())

# ---------------------------------------------------------------------- seed: the platform's own stores (the copy's data/)
for n in ("schedule.json",):                 # the replay starts from the seeded days, not the copied installation's
    try:
        os.remove(os.path.join(DATA, n))
    except OSError:
        pass
SCOPE = {"ranges": {"networks": ["64500"], "cidrs": ["192.0.2.0/24", "2001:db8::/32"]},
         "asn-only": {"networks": ["64500", str(OTHER_ASN)], "cidrs": []},
         "country": {"networks": [], "cidrs": []}}[MODE]
with open(os.path.join(DATA, "settings.json"), "w", encoding="utf-8") as fh:
    json.dump({"country": "GH", **SCOPE}, fh)
import auth  # noqa: E402
PREFIX = "lg-test-" + str(secrets.randbelow(10**9))           # auth.CHECK_PREFIX: the made-up accounts' names
WALK_ROLES = ["researcher", "management", "advisor", "external", "auditor", "demo"]
USER = {r: f"{PREFIX}-{r}" for r in ("admin", "analyst", "researcher", "management", "advisor", "external", "auditor")}
NAME = "examplebot"
nowt = time.time()
# the findings and the advisory are written first without the staff text's address, so the quarterly report can be
# made from them (its guard 8 refuses every output that carries an address); the full staff text replaces it below
SEED_STAFF = STAFF_TEXT.replace(" at 192.0.2.244", "")
finding1 = {
    "id": "1", "note": "n1", "origin": "analyst", "kind": "review", "section": "infections", "name": NAME,
    "network": "Example Telecom", "title": f"Title: {SEED_STAFF}", "text": f"Text: {SEED_STAFF}",
    "codes": [], "user": USER["analyst"], "role": "analyst", "at": nowt - 300, "status": "advisor",
    # every role a hand-over can reach, and the external account too (the strictest case for "none of it"); never
    # the auditor, whom no hand-over offers (finding_rules.is_team)
    "assignee": USER["advisor"], "participants": [u for r, u in USER.items() if r != "auditor"],
    "review": {"source": "LG-C-00000001", "codes": [], "decision": "researcher", "by": USER["management"],
               "at": nowt - 200, "comment": f"Review: {SEED_STAFF}", "requested_by": USER["analyst"]},
    "history": [{"status": "management", "user": USER["analyst"], "role": "analyst", "at": nowt - 300,
                 "comment": f"Hand-over: {SEED_STAFF}", "to": USER["management"]},
                {"status": "researcher", "kind": "reply", "user": USER["researcher"], "role": "researcher",
                 "at": nowt - 250, "comment": f"Reply: {SEED_STAFF}", "codes": [], "to": ""},
                {"status": "advisor", "user": USER["management"], "role": "management", "at": nowt - 200,
                 "comment": f"Decision: {SEED_STAFF}", "to": USER["advisor"]}]}
finding2 = dict(finding1, id="2", note="n2", origin="researcher", kind="finding", status="management",
                assignee=USER["management"], user=USER["researcher"], role="researcher", review=None,
                title=f"Second: {SEED_STAFF}")
finding2.pop("review")
with open(os.path.join(DATA, "findings.json"), "w", encoding="utf-8") as fh:
    json.dump({"seq": 2, "items": {"1": finding1, "2": finding2}}, fh)
note = {"id": "aaaaaaaaaaaa", "text": f"Note: {STAFF_TEXT}", "user": USER["researcher"], "role": "researcher", "name": "Check Researcher",
        "at": nowt, "date": today.date().isoformat()}
with open(os.path.join(DATA, "notes.json"), "w", encoding="utf-8") as fh:
    json.dump({"infections": {NAME: [note]}, "issues": {"CVE-2021-44228": [dict(note, id="bbbbbbbbbbbb")]},
               "services": {"HTTP": [dict(note, id="cccccccccccc")]}}, fh)
# the organisation's own logo (Settings -> Organisation): a made-up 1x1 PNG with a text chunk holding its own mark
OWN_MARK = "brantwood"


def _png():
    import struct
    import zlib

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
            + chunk(b"tEXt", b"Comment\x00" + f"{OWN_MARK} logo".encode())
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff")) + chunk(b"IEND", b""))


import base64  # noqa: E402
with open(os.path.join(DATA, "organisation.json"), "w", encoding="utf-8") as fh:
    json.dump({"name": "Example CSIRT", "logo": base64.b64encode(_png()).decode(), "logo_type": "image/png",
               "pdf_look": "designed", "pdf_brand": "organisation"}, fh)
defs_path = os.path.join(DATA, "definitions.json")
try:
    with open(defs_path, encoding="utf-8") as fh:
        defs = json.load(fh)
except (OSError, ValueError):
    defs = {}
defs = defs if isinstance(defs, dict) else {}
# a site definition's words are staff-written: rule-masked for researchers and management, where a plain
# machine name may show (the staff-text decision, EXEMPT "staff@rule-masked"); so they are planted with every class but
# the plain machine names, which the report data plants and the walk judges as report data
TEXT_DEF = "; ".join(t for c, t in FREE if c != "machine")
defs.setdefault("infections", {})[NAME] = {"description": f"A made-up bot; {TEXT_DEF}", "text": TEXT_DEF,
                                           "note": TEXT_DEF, "references": ["https://www.example.org/made-up"],
                                           "curated": True, "curated_by": USER["researcher"], "updated": "2026-11-30"}
with open(defs_path, "w", encoding="utf-8") as fh:
    json.dump(defs, fh)

# ---------------------------------------------------------------------- the app, on the throwaway database
os.environ.update({"MONGO_HOST": MH, "MONGO_PORT": str(MP), "MONGO_USER": CREDS["username"],
                   "MONGO_PASSWORD": CREDS["password"], "MONGO_AUTH_SOURCE": CREDS.get("authSource") or "admin",
                   "MONGO_DB": DBNAME, "MONGO_TLS": "0", "MONGO_COLLECTIONS": "", "PUBLIC_DEMO": "0", "COUNTRY": "GH",
                   "HEAVY_PER_MINUTE": "1000000", "HEAVY_PER_USER": "1000",
                   "LG_QUIET": "1", "THREATMAP_SCHEDULE": "0", "TRUST_PROXY": "0"})
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


import socket  # noqa: E402
REAL_CONNECT, REAL_CONNECT_EX = socket.socket.connect, socket.socket.connect_ex
try:
    import app as A  # noqa: E402
    import stepup  # noqa: E402
    stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
except BaseException as exc:  # noqa: BLE001
    drop_db()
    print(f"RESULT the platform did not start: {type(exc).__name__}: {str(exc)[:200]}")
    print("FAIL the platform did not start on the seeded database")
    sys.exit(1)

import tempfile  # noqa: E402
tmp = tempfile.mkdtemp(prefix="walk-", dir=ROOT)
ADV_REF = ""
try:
    import advisory as _adv
    _store = _adv.Store(os.path.join(DATA, "advisories"))
    # the finding has no kept search: its one advisory is for all networks (advisory.ALL)
    a = _store.save(
        {"finding": "1", "network": getattr(_adv, "ALL", ""), "ref": None, "subject": f"Subject: {SEED_STAFF}",
         "description": f"Body: {SEED_STAFF}", "actions": f"Actions: {SEED_STAFF}", "recipients": [RECIPIENT], "tlp": "TLP:AMBER", "status": "draft",
         "created": nowt, "updated": nowt, "by": USER["advisor"], "sends": [], "reports": [],
         "history": [{"at": nowt, "user": USER["advisor"], "what": "created"}]}, create=True)
    ADV_REF = (a or {}).get("ref") or ""
    # a generated report kept for it (as advisory.generate keeps one): a ZIP with the devices CSV and the PDF
    from reportlab.pdfgen import canvas as _cv
    _pb = io.BytesIO()
    _c = _cv.Canvas(_pb)
    # (as the generator writes it: the drill-down's devices; what else the body holds is masked when it is generated)
    _c.drawString(72, 700, f"Advisory {ADV_REF}: infected devices on your network")
    _c.drawString(72, 680, f"Devices {', '.join(DRILLED)}")
    _c.save()
    _zb = io.BytesIO()
    with zipfile.ZipFile(_zb, "w") as _z:
        _z.writestr(f"Example-CSIRT_All-networks_{today:%Y%m%d}_devices.csv",
                    "ip,infection\n" + "".join(f"{ip},{NAME}\n" for ip in DRILLED))
        _z.writestr(f"Example-CSIRT_All-networks_{today:%Y%m%d}.pdf", _pb.getvalue())
    _n = _store.keep_file(ADV_REF, 1, _zb.getvalue())
    # named as the platform names it (<CSIRT>_<organisation>_<date>): the advisor keeps the file names by design
    a["reports"] = [{"n": _n, "name": f"Example-CSIRT_All-networks_{today:%Y%m%d}.zip", "pdf": False,
                     "at": nowt, "by": USER["advisor"]}]
    _store.save(a)
except Exception as exc:  # noqa: BLE001
    print(f"note: the made-up advisory or its report file was not saved ({type(exc).__name__}: {exc})")

# the last ended quarter's report, made by the platform's own code from the seeded day (quarterly.make_now)
QKINDS = {"management": ("pdf_management", "management"), "advisor": ("pdf_advisor", "advisor", "orgs", "issues"),
          "admin": ("admin",)}
QDONE_OK = False
try:
    _qmake = (((getattr(A, "FEATURES", {}) or {}).get("quarterly")) or {}).get("make")
    if _qmake is None:
        raise RuntimeError("the quarterly reports are not installed (features.py)")
    _st = _qmake(QDONE, "made for the check", USER["admin"]) or {}
    QDONE_OK = bool((_st.get("files") or {}))
    print(f"   the {QDONE} quarterly report was made: {_st.get('status')} ({str(_st.get('why'))[:300]}), rows "
          f"{_st.get('rows')}, files {sorted((_st.get('files') or {}))}, guards not ok: "
          f"{[(g_['name'], str(g_.get('detail'))[:300]) for g_ in _st.get('guards') or [] if not g_.get('ok')]}")
except Exception as exc:  # noqa: BLE001
    print(f"note: the {QDONE} quarterly report was not made ({type(exc).__name__}: {str(exc)[:200]})")
if not QDONE_OK:
    for p in ("GET /api/admin/quarterly/<quarter>/<kind>",):
        NO2_REASON.setdefault(p, f"the {QDONE} quarterly report could not be made here (see the note above)")
# from here on the full staff text, its address included, in the findings and the advisory
_fp = os.path.join(DATA, "findings.json")
with open(_fp, encoding="utf-8") as fh:
    _t = fh.read().replace(SEED_STAFF, STAFF_TEXT)
with open(_fp, "w", encoding="utf-8") as fh:
    fh.write(_t)
_mt = time.time() + 5
os.utime(_fp, (_mt, _mt))
try:
    if ADV_REF:
        _a2 = next(x for x in _store.of_finding("1") if x.get("ref") == ADV_REF)
        for _k in ("subject", "description", "actions"):
            _a2[_k] = str(_a2.get(_k) or "").replace(SEED_STAFF, STAFF_TEXT)
        _a2["description"] += f"; devices {', '.join(DRILLED)}"    # the drill-down's devices, in the advisory body
        _store.save(_a2)
except Exception as exc:  # noqa: BLE001
    print(f"note: the advisory's staff text was not completed ({type(exc).__name__}: {exc})")

# the organisational patterns of the seeded days, made by the platform's own worker (hostpat_worker.run, as its timer
# runs it) into this copy's data/hostpat, so the pattern routes have a real pattern id, code, list and pair to serve
# (suitefix2, the planted run of 2026-12-10: they were walked with "1" and an LG-A code, 404 to the administrator)
HOSTPAT_RUN = ""
try:
    import datetime as _dtm
    import hostpat_worker as _hpw
    # (the throwaway database and its account: the environment set for the app above, MONGO_DB = DBNAME)
    _day0 = A.day_start(A.replay_now())
    _hpw.run(base_dir=PLAT, now=_day0 + _dtm.timedelta(days=1), log=lambda *a, **k: None)   # this run's copy only
    _hd = os.path.join(PLAT, "data", "hostpat", "days")
    HOSTPAT_RUN = ", ".join(sorted(os.listdir(_hd))) if os.path.isdir(_hd) else ""
    print(f"   the pattern worker made the day results: {HOSTPAT_RUN or 'none'}")
except Exception as exc:  # noqa: BLE001  (named below: the pattern routes then fail, never pass)
    print(f"note: the pattern worker failed ({type(exc).__name__}: {str(exc)[:200]}): the pattern routes below fail")

ROLES = [r for r in ("admin", "analyst", "researcher", "management", "advisor", "external", "auditor")
         if r in lg_inproc.builtin_roles(auth)]
UA = "lg-check-planted-route-walk"
CL = lg_inproc.accounts(A, auth, tmp, PREFIX, UA, ROLES)
SEALER = ((getattr(A, "FEATURES", {}) or {}).get("insider") or {}).get("sealer")
if SEALER is not None:
    SEALER.path = os.path.join(tmp, "copy_seals.jsonl")
try:
    import person_code
    person_code.configure(tmp)
    person_code._key()
except Exception:  # noqa: BLE001  (an older tree without person codes)
    pass

# the day the walk asks about: the replay day of the seeded rows
RN = A.replay_now()
DAY = A.day_start(RN).date().isoformat()
# a combination code (as Intel gathered records one it shows) and an analyst code for a few devices of the day (as
# combo_review makes one from a drill-down), so the code routes and a combination search have something real to serve
SEEDED_CODES = []
try:
    import intel as _intel
    _http = [e for e in A.store.get(RN).events if e.get("source") == "event4_sinkhole_http"]
    # all REVIEWED's row carries, under the report's title: a code matches a record's whole set only (combos.Matcher)
    _items = list(_intel.record_items("infections", next(e for e in _http if e.get("src_ip") == REVIEWED), _intel._norm(NAME)))
    _title = A.INTEL.ctx["labels"]().get("event4_sinkhole_http", "event4_sinkhole_http")
    A.COMBOS.record("infections", NAME, _title, [_items])
    SEEDED_CODES.append(_intel.combo_code("infections", NAME, _title, _items))
    _evs = _http[:6]
    _ac = A.ACODES.make_selection("comms", _evs, SEEDED_CODES[0], "Made-up selection: six devices of the day")
    if _ac:
        SEEDED_CODES.append(_ac)
except Exception as exc:  # noqa: BLE001
    print(f"note: the made-up codes were not made ({type(exc).__name__}: {str(exc)[:200]})")
print(f"   made-up codes: {SEEDED_CODES}")
# services records of that day by their own id (services.py: "<report>:<database id>"), for /api/svc/detail
SVC_IDS = [f"{rep}:{d['_id']}" for rep in SVC for d in db[rep].find({"filename": {"$regex": f"^{DAY}-"}}, {"_id": 1}).limit(2)]


def _adm(method, url, body=None):
    """The administrator's own request in the set-up (before the walk): (status, JSON answer or {})."""
    c, csrf = CL["admin"]
    h = {"User-Agent": UA}
    if method != "GET":
        h["X-CSRF-Token"] = csrf
    r = c.open(url, method=method, headers=h, json=body if method != "GET" else None)
    return r.status_code, (r.get_json(silent=True) if "json" in (r.headers.get("Content-Type") or "") else None) or {}


# the flows the walk then reads, made the way the pages make them: a finding handing the decoded beacons over to an
# analyst (POST /api/beacon/finding), and a review sent to management from the walk's own combination search with its
# devices kept (POST /api/combos/search, then /api/combos/search/<jid>/review)
FLOW = {"beacon_fid": None, "review_fid": None, "jid": None, "unknown_fid": None, "nets": {}}
try:                                   # a family of requests no format decodes: asked, then approved by the administrator
    _st, _j = _adm("GET", "/api/beacon/unknown")
    _fam = next((f for f in _j.get("families") or [] if "/zq/" in str(f.get("path") or f.get("label") or "")), None)
    if _fam:
        _adm("POST", f"/api/beacon/unknown/{_fam['id']}/state", {"state": "asked", "why": "made-up family for the check"})
        _sa, _ja = _adm("POST", f"/api/beacon/unknown/{_fam['id']}/state",
                        {"state": "approved", "why": "made-up family for the check", "seen": _fam.get("requests_hash")})
        FLOW["unknown_fid"] = _fam["id"] if _sa < 300 else None
        print(f"   unknown beacon family {_fam['id']}: approved {_sa} {_ja.get('error') or ''}")
    else:
        print(f"   unknown beacon family: none listed ({_st}, {[f.get('label') for f in _j.get('families') or []][:4]})")
except Exception as exc:  # noqa: BLE001
    print(f"note: the unknown beacon family was not approved ({type(exc).__name__}: {str(exc)[:200]})")
try:
    _st, _j = _adm("POST", "/api/beacon/finding", {"name": BEACON_NAME, "kind": "analyst", "to": USER["analyst"],
                                                   "title": f"Beacons: {STAFF_TEXT}"})
    FLOW["beacon_fid"] = str((_j.get("finding") or {}).get("id") or "") or None
    print(f"   beacon finding: {_st} {FLOW['beacon_fid'] or _j.get('error')}")
    if SEEDED_CODES:
        _st, _j = _adm("POST", "/api/combos/search", {"code": SEEDED_CODES[0], "where": "memory"})
        _jid = _j.get("id") or _j.get("jid")
        _j2 = {}
        for _ in range(80):
            _s2, _j2 = _adm("GET", f"/api/combos/search/{_jid}")
            if _j2.get("state") in ("done", "failed", "stopped", "error"):
                break
            time.sleep(0.5)
        FLOW["jid"] = _jid
        FLOW["nets"] = {n["network"]: n["devices"] for n in _j2.get("networks") or []}
        # sent for one of the two organisations the search found: the report is then about its devices alone
        _st, _j = _adm("POST", f"/api/combos/search/{_jid}/review",
                       {"title": f"Review: {STAFF_TEXT}", "text": f"Review text: {STAFF_TEXT}", "to": USER["management"],
                        "networks": [A.asn_registry.company(64500, False)]})
        _f = _j.get("finding")
        FLOW["review_fid"] = str((_f.get("id") if isinstance(_f, dict) else _f) or _j.get("id") or "").lstrip("#") or None
        if FLOW["review_fid"]:          # management decides (the report is made for a decided review), to the advisor
            _sd, _jd = _adm("POST", f"/api/findings/{FLOW['review_fid']}/review-decision",
                            {"choice": "both", "text": f"Decision: {STAFF_TEXT}", "to": USER["advisor"]})
            print(f"   review decision: {_sd} {_jd.get('error') or 'made'}")
        print(f"   combination search {_jid} ({_j2.get('state')}), review: {_st} {FLOW['review_fid'] or _j.get('error')}")
except Exception as exc:  # noqa: BLE001
    print(f"note: the beacon finding or the review was not made ({type(exc).__name__}: {str(exc)[:200]})")
# the other kinds of code a code page is asked for: the beacon finding's LG-B code and a cross-report LG-X code
OTHER_CODES = []
try:
    _bf = A.FINDINGS.get(FLOW["beacon_fid"]) if FLOW["beacon_fid"] else None
    if _bf and _bf.get("beacon_code"):
        OTHER_CODES.append(_bf["beacon_code"])
    _parts = [("event4_sinkhole_http", [C2]), ("event4_sinkhole", [C2])]
    A.COMBOS.record("infections", NAME, None, [_parts])
    OTHER_CODES.append(_intel.cross_code("infections", NAME, [[r, sorted(i)] for r, i in _parts]))
except Exception as exc:  # noqa: BLE001
    print(f"note: the LG-B and LG-X codes were not made ({type(exc).__name__}: {str(exc)[:200]})")
print(f"   other codes: {OTHER_CODES}")
yy, qq = RN.year, (RN.month - 1) // 3 + 1
QUARTERS = [f"{yy}-Q{qq}", f"{yy}Q{qq}"]

# ---------------------------------------------------------------------- guards: writes only inside the copy, the
# network only to the throwaway database (the database writes stay allowed: the database is this run's own)
try:
    import pymongo.collection as _PC
    _PCM = {m: getattr(_PC.Collection, m) for m in ("insert_one", "insert_many", "update_one", "update_many", "replace_one",
                                                    "delete_one", "delete_many", "bulk_write", "drop", "create_index",
                                                    "find_one_and_update", "find_one_and_delete", "find_one_and_replace")}
except ImportError:
    _PC, _PCM = None, {}
import shutil  # noqa: E402
_SH = {n: getattr(shutil, n) for n in ("rmtree", "move", "copy", "copy2", "copyfile")}
G = lg_inproc.guard(ROOT, "check_planted_route_walk")
for _m, _f in _PCM.items():
    setattr(_PC.Collection, _m, _f)
for _n, _f in _SH.items():                # shutil writes through open/os.*, which the guard still checks by path
    setattr(shutil, _n, _f)
A.app.logger.disabled = True              # a route's own error is counted below (5xx), not printed in full


def _conn(self, addr, *a, **k):
    if isinstance(addr, tuple) and len(addr) >= 2 and addr[1] == MP and str(addr[0]) in ("127.0.0.1", "::1", "localhost", MH):
        return REAL_CONNECT(self, addr, *a, **k)
    G.refused.append("a network connection")
    raise PermissionError("check_planted_route_walk: a network connection refused")


def _conn_ex(self, addr, *a, **k):
    if isinstance(addr, tuple) and len(addr) >= 2 and addr[1] == MP and str(addr[0]) in ("127.0.0.1", "::1", "localhost", MH):
        return REAL_CONNECT_EX(self, addr, *a, **k)
    G.refused.append("a network connection")
    raise PermissionError("check_planted_route_walk: a network connection refused")


socket.socket.connect, socket.socket.connect_ex = _conn, _conn_ex

# ---------------------------------------------------------------------- reading an answer in its own format
import test_tools  # noqa: E402
PDFIUM = test_tools.find_pypdfium2()


def pdf_text(b):
    if PDFIUM is None:
        return None
    d = PDFIUM.PdfDocument(b)
    try:
        return "\n".join(d[i].get_textpage().get_text_range() for i in range(len(d)))
    finally:
        d.close()


def kind_of(ctype, name=""):
    c, n = (ctype or "").lower(), (name or "").lower()
    for k, keys in (("pdf", ("pdf",)), ("zip", ("zip",)), ("csv", ("csv",)), ("json", ("json",)), ("html", ("html",)),
                    ("js", ("javascript",))):
        if any(x in c for x in keys) or any(n.endswith("." + x) for x in keys):
            return k
    return "text"


def texts_of(body, ctype, name="", depth=0):
    """[(format, text)]: every readable text of one answer or one ZIP member."""
    out = []
    if body[:5] == b"%PDF-":
        t = pdf_text(body)
        out.append(("pdf", t if t is not None else ""))
        if t is None:
            out.append(("pdf (no text reader)", ""))
        out.append(("pdf (file bytes)", body.decode("latin-1")))
        return out
    if body[:4] == b"PK\x03\x04" and depth < 3:
        try:
            z = zipfile.ZipFile(io.BytesIO(body))
            out.append(("zip (member names)", "\n".join(z.namelist())))
            for n in z.namelist():
                for f, t in texts_of(z.read(n), "", n, depth + 1):
                    out.append((f"zip:{n}:{f}", t))
            return out
        except zipfile.BadZipFile:
            pass
    k = kind_of(ctype, name)
    text = body.decode("utf-8", "replace")
    out.append((k, text))
    if k in ("html", "text", "js"):
        out.append((k + " (entities read)", html.unescape(text)))
    if k == "json":
        try:
            out.append(("json (escapes read)", json.dumps(json.loads(text), ensure_ascii=False)))
        except ValueError:
            pass
    return out


def found(text):
    """[(class, label, snippet)] of the planted values in one text (spaces and line breaks also taken out, so a value
    a PDF wrapped over two lines is still found)."""
    if not text:
        return []
    low = text.lower()
    if not any(p in low for p in PREFILTER):
        squeezed = "".join(low.split())
        if not any(p in squeezed for p in PREFILTER):
            return []
    hits = []
    for variant in (text, "".join(text.split())):
        for cls, lab, rx in TOKRX:
            for k, m in enumerate(rx.finditer(variant)):
                if k >= 60 or sum(1 for h in hits if h[1] == lab) >= 2:
                    break
                # FINANCE-WS inside the staff's own text (its marker word right beside it) is staff text, judged
                # apart; every other planted value of the staff text is its own (wrenfield, 192.0.2.244)
                near = variant[max(0, m.start() - 40):m.end() + 40].lower()
                c = "staff_machine" if lab == "FINANCE-WS" and STAFF_MARK in near else cls
                if not any(h[1] == lab and h[0] == c for h in hits):
                    hits.append((c, lab, variant[max(0, m.start() - 50):m.end() + 50].replace("\n", " ")))
    return hits


# what the decided review's report may hold for its advisor (report@advisor): the definition's typed text, and what the
# reviewed device's own rows carry. One label stands for several devices, so devices_in() names each device
REVIEW_LABELS = {lab for _c, lab, _s in found(TEXT_DEF)} | {
    lab for rs in rows.values() for r in rs if REVIEWED in (r.get("src_ip"), r.get("ip"))
    for _c, lab, _s in found("\n".join(str(v) for v in r.values()))}
DEVICE_RX = {ip: re.compile((r"(?<![0-9a-f:])%s(?![0-9a-f:])" if ":" in ip else r"(?<![\d.])%s(?!\d)") % re.escape(ip), re.I) for ip in SRCS}


def devices_in(body):
    """The planted devices one answer names, each by its own address (wrapped over two lines too)."""
    texts = [v for _f, t in texts_of(body, "") for v in (t, "".join(t.split()))]
    return {ip for ip, rx in DEVICE_RX.items() if any(rx.search(t) for t in texts)}


# ---------------------------------------------------------------------- 0. the readers find a planted value in every format
print(f"0. The format readers (mode {MODE}; database {SEEDED} made-up rows, replay day {DAY})")
if MODE == "ranges":
    probe = f"device at {FQDN} from 192.0.2.231"
    sample = {
        "json": (json.dumps({"x": probe}).encode(), "application/json"),
        "json escaped": (json.dumps({"x": probe.replace(".", ".")}, ensure_ascii=True).encode(), "application/json"),
        "csv": (f"a,b\n1,\"{probe}\"\n".encode(), "text/csv"),
        "html entities": (f"<p>{html.escape(probe).replace('.', '&#46;')}</p>".encode(), "text/html"),
    }
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
        bio = io.BytesIO()
        cv = canvas.Canvas(bio, pagesize=A4)
        cv.drawString(72, 700, probe)
        cv.save()
        sample["pdf"] = (bio.getvalue(), "application/pdf")
        zb = io.BytesIO()
        with zipfile.ZipFile(zb, "w") as z:
            z.writestr("rows.csv", "a\n1\n")
            z.writestr("inner/report.pdf", bio.getvalue())
        sample["zip (a PDF inside)"] = (zb.getvalue(), "application/zip")
    except Exception as exc:  # noqa: BLE001
        ok("a made-up PDF and ZIP can be made for the reader check", False, exc)
    for k, (b, ct) in sample.items():
        hit = [h for f, t in texts_of(b, ct) for h in found(t) if h[0] == "fqdn"]
        ok(f"the reader finds a planted host name in a made-up {k} answer", bool(hit), texts_of(b, ct)[:2])
    ok("PDF text can be read (pypdfium2)", PDFIUM is not None, "install pypdfium2 (tests/test_tools.py)")

# ---------------------------------------------------------------------- the walk
RX_PARAM = re.compile(r"<(?:[^:>]+:)?([^>]+)>")
rules = sorted((r for r in A.app.url_map.iter_rules() if r.endpoint != "static"),
               key=lambda r: (bool(RX_PARAM.search(r.rule)), r.rule))
# POSTs that build a download or a search and change nothing; every other write route is named, not walked
SAFE_POST = re.compile(r"(export|download|report|\.csv|\.pdf|\.zip|/search$|/match$|/host$|/insight|/drill|/decode$|"
                       r"/preview$|/query$|/lookup$|/devices$|/hosts$|/explain$|/batch$)")
UNSAFE = re.compile(r"(send|delete|remove|save|confirm|dismiss|revoke|reset|/end$|stop|generate|status|decision|reply|"
                    r"rename|untrack|/scope$|/tlp$|settings|/users|invites|passkey|login|logout|password|totp|signup|"
                    r"setup|dbsc|stepup|fresh|apikey|import|upload|restore|backup|purge|update|approve|accept|reject|"
                    r"drafted|/attack$|/net$|acode$|/start$|/run$|/test$|/again$|/request$|/state$|/review$|/enrich$)")
SKIP_GET = re.compile(r"(logout|signout|/api/dbsc/)")
HARVEST = {"code": set(SEEDED_CODES), "jid": set(), "tid": set()}
RX_CODE = re.compile(r"\bLG-[A-Z]{1,3}-[0-9A-Z]{6,12}\b")
RX_JID = re.compile(r'"(?:jid|job|job_id)"\s*:\s*"([A-Za-z0-9_-]{6,40})"')
RX_SVC_ID = re.compile(r'"id"\s*:\s*"((?:scan|blocklist|compromised)[a-z0-9_]*:[^"]{4,60}|ev-[0-9a-f]{16})"')
RX_MATCH = re.compile(r'"kind"\s*:\s*"([^"]{1,40})"\s*,\s*"value"\s*:\s*"([^"]{1,200})"')
HARV = {}             # role -> what its own answers gave: services record ids, Looking Glass's asks, a search's job


def values_for(name):
    if name == "fid":
        return ["1", "2"]
    if name == "ref":
        return [ADV_REF or "ADV-2026-001"]
    if name in ("n", "sid", "pid", "iid"):
        return ["1"]
    if name == "code":
        return sorted(HARVEST["code"])[:3] or ["LG-C-00000001"]
    if name == "jid":
        return sorted(HARVEST["jid"])[:2] or ["1"]
    if name == "tid":
        return ["T1071"] + sorted(HARVEST["tid"])[:1]
    if name == "name":
        return [USER["researcher"]]
    if name == "platform":
        return ["comms", "services"]
    if name == "quarter":
        return [QDONE]
    if name == "kind":
        return ["pdf_management", "management", "pdf_advisor", "advisor", "orgs", "issues", "admin"]
    return ["1"]


def expand(rule):
    names = RX_PARAM.findall(rule)
    urls = [rule]
    for n in dict.fromkeys(names):
        urls = [RX_PARAM.sub(lambda mo, v=v, n=n: v if mo.group(1) == n else mo.group(0), u, count=0)
                for u in urls for v in values_for(n)]
    return urls[:6]


QA = {"kind": "infection", "value": NAME, "name": "event4_sinkhole_http", "section": "infections",
      "report": "event4_sinkhole_http", "service": "HTTP", "metric": "hosts", "day": DAY, "platform": "comms",
      "latest": "1", "limit": "2000", "state": "all", "all": "1"}
QB = {"kind": "source", "value": "event4_sinkhole_http", "name": "scan_http", "section": "issues", "report": "scan_http",
      "service": "RDP", "metric": "events", "day": DAY, "platform": "services", "format": "csv", "latest": "1",
      "limit": "2000"}
BODY_A = {"name": "compromised_website", "day": DAY, "filters": {}, "kind": "infection", "value": NAME,
          "section": "infections", "report": "event4_sinkhole_http", "format": "csv", "metric": "hosts", "codes": [],
          "names": [NAME], "platform": "comms"}
BODY_B = {"name": "blocklist", "day": DAY, "filters": {}, "kind": "source", "value": "scan_http", "section": "issues",
          "report": "scan_http", "format": "pdf", "service": "HTTP", "platform": "services"}

SHOWN_ROWS = {}            # (role, method, rule, cls, label) -> (url, format, status, snippet)
SEEN_ADMIN = {}       # label -> (method, url, format)
# "METHOD /path" -> the first url whose 2xx answer gave the administrator a device's own address (an event's source)
DEVICE_ROUTES = {}
DEVICE_LABELS = tuple(lab for _c, lab, _p in TOKENS if lab.startswith(("event sources", "an advisory's drilled")))
FORMAT_ADMIN = {}     # format family -> count of admin answers of that format holding a planted value
SHOWN_OUT = {}        # label -> (role, url): a number outside the constituency shown to a masked viewer
C2_SEEN = set()
STAFF_SEEN = {}       # role -> {route: labels}: staff-written text that reached a viewer (listed; external fails)
COV = {}              # role -> {"requests", "2xx", "3xx", "4xx", "5xx", "raised", "stopped", "formats": {}}
WALKED, NOT_WALKED = set(), {}
OK2, ERR5, LAST_NO2 = {}, set(), {}   # role -> route/method pairs that answered 2xx; server errors (5xx) not from a refused write


def record(role, method, rule, url, resp_status, fmt, hits):
    for cls, lab, snip in hits:
        if role == "admin":
            SEEN_ADMIN.setdefault(lab, (method, url, fmt))
            if lab in DEVICE_LABELS and 200 <= resp_status < 300:
                DEVICE_ROUTES.setdefault(f"{method} {rule}", url)
            fam = fmt.split(":")[-1].split(" ")[0] if fmt.startswith("zip:") else fmt.split(" ")[0]
            FORMAT_ADMIN[fam] = FORMAT_ADMIN.get(fam, 0) + 1
            if fmt.startswith("zip:"):
                FORMAT_ADMIN["zip"] = FORMAT_ADMIN.get("zip", 0) + 1
            continue
        if cls == "c2":
            C2_SEEN.add(f"{role} {method} {rule}")
            continue
        if cls in ("staff", "staff_machine", "staff_host"):
            STAFF_SEEN.setdefault(role, {}).setdefault(f"{method} {rule}", set()).add(lab)
        if cls == "num_out" and allowed(role, cls, rule):
            SHOWN_OUT.setdefault(lab, (role, url))
            continue
        if allowed(role, cls, rule, lab):
            continue
        SHOWN_ROWS.setdefault((role, method, rule, cls, lab), (url, fmt, resp_status, snip))


def call(role, method, rule, url, body=None):
    c, csrf = CL["analyst" if role == "demo" else role]
    cov = COV.setdefault(role, {"requests": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "raised": 0, "stopped": 0,
                                "formats": {}})
    if role == "demo":
        url += ("&" if "?" in url else "?") + "demo=1"
    h = {"User-Agent": UA}
    if csrf and method != "GET":
        h["X-CSRF-Token"] = csrf
    n_ref = len(G.refused)
    cov["requests"] += 1
    try:
        r = c.open(url, method=method, headers=h, json=body if method != "GET" else None)
    except PermissionError:
        cov["stopped"] += 1
        return
    except Exception as exc:  # noqa: BLE001  (counted; check_every_route.py judges crashes)
        cov["raised"] += 1
        if len(G.refused) > n_ref:
            cov["stopped"] += 1
        else:
            print(f"  note: {role} {method} {url[:120]} raised {type(exc).__name__}: {str(exc)[:120]}")
        return
    st = r.status_code
    cov[f"{st // 100}xx"] = cov.get(f"{st // 100}xx", 0) + 1
    if role == "admin" and not (200 <= st < 300):
        LAST_NO2.setdefault(f"{method} {rule}", []).append(f"{st} {url[:110]} {r.get_data()[:160].decode('utf-8', 'replace')!r}")
    if 200 <= st < 300:
        OK2.setdefault(role, set()).add(f"{method} {rule}")
    elif st >= 500:
        if len(G.refused) > n_ref:
            cov["stopped"] += 1
        else:
            ERR5.add(f"{role} {method} {rule} -> {st}")
    b = r.get_data()
    ctype = r.headers.get("Content-Type", "")
    parts = texts_of(b, ctype)
    head = " ".join(f"{k}: {v}" for k, v in r.headers.items() if k.lower() in ("content-disposition", "location", "x-filename"))
    if head:
        parts.append(("headers", head))
    fam = parts[0][0] if parts else "empty"
    cov["formats"][fam] = cov["formats"].get(fam, 0) + 1
    txt = parts[0][1] if parts and parts[0][0] in ("json", "html", "text") else ""
    if txt:
        HARVEST["code"].update(RX_CODE.findall(txt)[:5])
        HARVEST["jid"].update(RX_JID.findall(txt)[:3])
        hv = HARV.setdefault(role, {"svc_id": [], "match": [], "jid": []})
        if rule.startswith("/api/svc/events"):
            hv["svc_id"] += [x for x in RX_SVC_ID.findall(txt)[:3] if x not in hv["svc_id"]]
        if rule.startswith("/api/intel/"):
            hv["match"] += [x for x in RX_MATCH.findall(txt)[:6] if x not in hv["match"]]
        if rule == "/api/combos/search" and method == "POST":
            hv["jid"] += RX_JID.findall(txt)[:1]
    for fmt, t in parts:
        hits = found(t)
        if hits:
            record(role, method, rule, url, st, fmt + (f" ({st})" if st >= 400 else ""), hits)
    return st, b


PATTERNS = {}
RX_PID = re.compile(r"\bP-[0-9A-F]{10}\b")
RX_PCODE = re.compile(r"\b(?:LG-O|LG-XO)-[0-9A-F]{8}\b")


# an asks row's pair key, as hostpat_more.PAIR_KEY_RX takes it ("item|item", "ic:<inf>|<cve>", "kev:<cve>"); the
# planted run of 2026-12-10 took the rows' "key" fields ("ind:0"), which are not pair keys (404 "No such pattern")
RX_PAIR = re.compile(r"^(?:(?:ic|kev):)?(?:inf|rep|cve):[^\x00-\x1f|]{1,200}(?:\|(?:inf|rep|cve):[^\x00-\x1f|]{1,200})?$")


def _pair_keys(ans):
    """The asks pair keys the pair routes take (hostpat_more.pick_pair): a row of asks / known / important, of a pair
    kind (pattern, infection_cve, kev), with hosts at the floor or more, the most hosts first. planted4 (2026-12-10)
    took every key-shaped string: the analysts' answer also lists always-important rows UNDER the floor (asks_answer
    does not cut them), and pick_pair answers those 404 "No such pair in the asks list." (hostpat_more.py:392-393)."""
    floor = int((ans or {}).get("floor") or 5)
    rows = [r for lst in ("asks", "known", "important") for r in ((ans or {}).get(lst) or [])
            if isinstance(r, dict) and r.get("kind") in ("pattern", "infection_cve", "kev")
            and isinstance(r.get("key"), str) and RX_PAIR.match(r["key"]) and int(r.get("hosts") or 0) >= floor]
    return [r["key"] for r in sorted(rows, key=lambda r: -int(r.get("hosts") or 0))]


def _items_in(obj, out):
    """(pattern id, its first item) for every {"id": P-..., "items": [...]} in an answer: GET .../<pid>/intel asks
    for ONE item of the pattern (hostpat_intel.py: 400 "Ask for one item of the pattern" without it)."""
    if isinstance(obj, dict):
        if isinstance(obj.get("id"), str) and RX_PID.fullmatch(obj["id"]) and obj.get("items"):
            out.append((obj["id"], str(obj["items"][0])))
        for v in obj.values():
            _items_in(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _items_in(v, out)


def pattern_ids():
    """Once: the pattern ids, codes and asks pair keys the administrator's own answers name (read with the
    administrator's client, outside the counts), and a team finding made from the first code (its review's source, as
    combo_review records one), so GET /api/findings/<fid>/pattern has one."""
    if PATTERNS:
        return PATTERNS
    c, _csrf = CL["admin"]
    texts = []
    for u in ("/api/intel/patterns", "/api/intel/pattern-lists/patterns", "/api/intel/pattern-lists/cross"):
        r = c.open(u, headers={"User-Agent": UA})
        texts.append(r.get_data().decode("utf-8", "replace") if r.status_code < 300 else "")
    pairs = []
    r = c.open("/api/intel/patterns/asks", headers={"User-Agent": UA})
    if r.status_code < 300:
        try:
            pairs.extend(_pair_keys(json.loads(r.get_data())))
        except ValueError:
            pass
    allt = "\n".join(texts)
    items = []
    for t in texts:
        try:
            _items_in(json.loads(t) if t else None, items)
        except ValueError:
            pass
    # the pattern ids the pattern routes take: the latest day's patterns at the floor, most hosts first (planted5,
    # 2026-12-10: the first ids in sort order were under the floor or not on the latest day: 404 "No such pattern in
    # the kept days." / "No such pattern on that day.")
    pids = []
    try:
        _pj = json.loads(texts[0]) if texts[0] else {}
        _fl = int(_pj.get("floor") or 5)
        pids = [p["id"] for p in sorted(((_pj.get("result") or {}).get("patterns") or []), key=lambda p: -int(p.get("n") or 0))
                if isinstance(p, dict) and RX_PID.fullmatch(str(p.get("id") or "")) and int(p.get("n") or 0) >= _fl]
    except (ValueError, TypeError, AttributeError):
        pids = []
    PATTERNS.update(pid=pids[:4], code=sorted(set(RX_PCODE.findall(allt)))[:4],
                    pair=list(dict.fromkeys(pairs))[:4], fid="", item=list(dict.fromkeys(items))[:2])
    if PATTERNS["code"]:
        try:
            with open(_fp, encoding="utf-8") as fh:
                st = json.load(fh)
            # the NEXT free id (the planted run of 2026-12-10 wrote over finding 3, the set-up's beacon finding)
            nid = str(max([int(st.get("seq") or 0)] + [int(k) for k in st["items"] if str(k).isdigit()]) + 1)
            fx = dict(st["items"]["1"], id=nid, note=f"n{nid}", title="Made from a pattern",
                      review=dict(st["items"]["1"]["review"], source=PATTERNS["code"][0]))
            st["items"][nid], st["seq"] = fx, int(nid)
            with open(_fp, "w", encoding="utf-8") as fh:
                json.dump(st, fh)
            mt = time.time() + 10
            os.utime(_fp, (mt, mt))
            PATTERNS["fid"] = nid
        except Exception as exc:  # noqa: BLE001
            print(f"note: the finding made from a pattern was not seeded ({type(exc).__name__}: {exc})")
    print(f"   pattern routes' values (from the worker's days {HOSTPAT_RUN or 'none'}): {len(PATTERNS['pid'])} pattern "
          f"id(s), {len(PATTERNS['code'])} code(s) {PATTERNS['code'][:2]}, {len(PATTERNS['pair'])} asks pair(s), "
          f"finding {PATTERNS['fid'] or 'none'}")
    return PATTERNS


PAIR_COUNTS, PAIR_SAID = "/api/intel/pattern-pairs/counts", {}       # role -> [(the pair's key or "", call()'s answer)]
PAIR_READERS = ("admin", "researcher")          # of this walk's viewers: "unmasked" or "definitions" (auth.DEFAULT_ROLES)
PAIR_FIELDS = {"pair", "kind", "day", "item_keys", "kp_code", "items", "total", "networks", "other_networks", "floor"}


def pair_counts_wrong(role):
    """What is wrong with this viewer's answers from PAIR_COUNTS, by the route's own rule (hostpat_more.api_pair_counts):
    who sees addresses or holds "definitions" gets 200 with the counts of a pair the asks list names, and 404 for no
    pair; every other role, and demo mode, gets 403 whatever is asked. The counts are these fields and no other (the
    host table is a route of its own), a network named only at the floor."""
    said, wrong = PAIR_SAID.get(role, []), []
    if not any(key for key, _ in said):
        wrong.append("no listed pair was asked for")
    for key, got in said:
        st, body = got or (None, b"")
        want = 403
        if role in PAIR_READERS:
            want = 200 if key else 404
        if st != want:
            wrong.append(f"{key or 'no pair'}: {st}, must be {want}")
        elif st == 200:
            d = json.loads(body)
            small = [n for n, v in d["networks"].items() if v["hosts"] < d["floor"]]
            if set(d) != PAIR_FIELDS or d["pair"] != key or not d["total"] or small:
                wrong.append(f"{key}: fields {sorted(d)}, pair {d['pair']}, total {d['total']}, networks under the floor {small}")
    return wrong


def fills(role):
    """The routes the general walk cannot fill from the rule alone: their own query, a record id or an ask from this
    viewer's earlier answers, the seeded advisory file and quarterly report, and a combination search run to its end."""
    hv = HARV.get(role, {"svc_id": [], "match": [], "jid": []})
    # the organisational pattern routes (suitefix2): a real pattern id, LG-O / LG-XO code, list tab and asks pair from
    # the worker's day results above, as the administrator's answers name them; the finding made from a pattern
    pt = pattern_ids()
    for pid in pt["pid"][:2]:
        for sub in ("", "/hosts", "/across"):
            call(role, "GET", f"/api/intel/patterns/<pid>{sub}", f"/api/intel/patterns/{pid}{sub}")
    for pid, item in pt["item"]:                                 # one item of the pattern, as it lists it
        call(role, "GET", "/api/intel/patterns/<pid>/intel", f"/api/intel/patterns/{pid}/intel?{urlencode({'item': item})}")
    for code in pt["code"][:2]:
        for sub in ("/table", "/table/report"):
            call(role, "GET", f"/api/intel/patterns/<code>{sub}", f"/api/intel/patterns/{code}{sub}")
    for tab in ("patterns", "shared", "cross"):                  # hostpat_table.LIST_TABS
        for sub in ("", "/report"):
            call(role, "GET", f"/api/intel/pattern-lists/<tab>{sub}", f"/api/intel/pattern-lists/{tab}{sub}")
    for key in pt["pair"][:2]:
        for path in ("/api/intel/pattern-pairs/table", "/api/intel/pattern-pairs/table/report", "/api/intel/pattern-pairs/hosts"):
            call(role, "GET", path, f"{path}?{urlencode({'key': key})}")
    for key in [*pt["pair"][:2], ""]:                            # the counts of a listed pair, and no pair named
        PAIR_SAID.setdefault(role, []).append((key, call(role, "GET", PAIR_COUNTS, f"{PAIR_COUNTS}?{urlencode({'key': key})}")))
    if pt["fid"]:
        call(role, "GET", "/api/findings/<fid>/pattern", f"/api/findings/{pt['fid']}/pattern")
    # the beacons: the code of the selection, the finding's beacons (counts; records for those who see hosts), the decoder
    call(role, "GET", "/api/beacon/code", f"/api/beacon/code?{urlencode({'name': BEACON_NAME})}")
    call(role, "GET", "/api/beacon/code", f"/api/beacon/code?{urlencode({'name': BEACON_NAME, 'format': 'clogin'})}")
    if FLOW["beacon_fid"]:
        call(role, "GET", "/api/beacon/finding/<fid>", f"/api/beacon/finding/{FLOW['beacon_fid']}")
        call(role, "GET", "/api/beacon/finding/<fid>", f"/api/beacon/finding/{FLOW['beacon_fid']}?records=1")
    if FLOW["unknown_fid"]:
        call(role, "GET", "/api/beacon/unknown/<fid>/request", f"/api/beacon/unknown/{FLOW['unknown_fid']}/request")
    call(role, "POST", "/api/beacon/decode", "/api/beacon/decode",
         {"url": BEACON_LINES[0], "name": BEACON_NAME, "host": C2, "agent": "Mozilla/5.0"})
    if FLOW["jid"]:                     # the set-up's search: sent to management and decided, so its report may download
        call(role, "GET", "/api/combos/search/<jid>/download", f"/api/combos/search/{FLOW['jid']}/download")
        call(role, "GET", "/api/combos/search/<jid>/summary", f"/api/combos/search/{FLOW['jid']}/summary")
    if FLOW["review_fid"]:
        REVIEW_SAID[role] = call(role, "GET", REVIEW_REPORT, f"/review/{FLOW['review_fid']}/report")
        call(role, "GET", "/api/review/<fid>", f"/api/review/{FLOW['review_fid']}")
    for kind in ("management", "researcher", "analyst"):
        call(role, "GET", "/api/findings/people", f"/api/findings/people?kind={kind}")
    for name in INTEL:
        for path in ("/api/intelligence/report", "/api/intelligence/export.csv"):
            call(role, "GET", path, f"{path}?{urlencode({'name': name, 'day': DAY})}")
    for fid in ("1", "2"):
        call(role, "GET", "/api/advisory/<fid>/export", f"/api/advisory/{fid}/export")
    if ADV_REF:
        call(role, "GET", ADVISORY_FILE, f"/advisory/1/file/{ADV_REF}/1")
    for aud, prefix in (("management", "/api/mgmt/quarterly"), ("advisor", "/api/advisory/quarterly"),
                        ("admin", "/api/admin/quarterly")):
        for kind in QKINDS.get(aud, ()):
            call(role, "GET", prefix + "/<quarter>/<kind>", f"{prefix}/{QDONE}/{kind}")
    call(role, "GET", "/api/audit/continuity", f"/api/audit/continuity?earlier={'ab' * 32}@1")
    import privacy as _pv
    for raw in SVC_IDS + hv["svc_id"][:2]:            # the record's own id, or the masked one a masked viewer holds
        sid = raw if (role == "admin" or raw.startswith("ev-")) else _pv.masked_id(raw)
        call(role, "GET", "/api/svc/detail", f"/api/svc/detail?{urlencode({'id': sid})}")
    for kind, value in hv["match"][:6]:
        call(role, "GET", "/api/intel/match", f"/api/intel/match?{urlencode({'kind': kind, 'value': value})}")
    call(role, "POST", "/api/intelligence/host", "/api/intelligence/host", {"ip": SRC4[0]})
    for code in OTHER_CODES:                           # a beacon (LG-B) and a cross-report (LG-X) code on both code routes
        call(role, "GET", "/api/combo-codes/<code>", f"/api/combo-codes/{code}")
        call(role, "GET", "/api/intel/acode/<code>", f"/api/intel/acode/{code}")
    for code in SEEDED_CODES:                          # the seeded codes' own routes, whatever the walk picked up
        call(role, "GET", "/api/combo-codes/<code>", f"/api/combo-codes/{code}")
        if code.startswith("LG-A-"):
            call(role, "GET", "/api/intel/acode/<code>", f"/api/intel/acode/{code}")
            call(role, "GET", "/api/intel/acode/<code>/devices", f"/api/intel/acode/{code}/devices")
            call(role, "GET", "/intel/<code>", f"/intel/{code}")
    # the combination code (sent to management in the set-up: its own download is then closed, 409 by design) and the
    # analyst code (never sent for review: its search's report downloads)
    for code in SEEDED_CODES + sorted(HARVEST["code"] - set(SEEDED_CODES))[:1]:
        # (the report day, not the days in memory: a search of its own, apart from the set-up's, which the review used)
        got = call(role, "POST", "/api/combos/search", "/api/combos/search", {"code": code})
        jid = None
        if got and got[0] < 300:
            try:
                jid = (lambda d: d.get("id") or d.get("jid"))(json.loads(got[1]) or {})
            except ValueError:
                jid = None
        jid = jid or (FLOW["jid"] if code == SEEDED_CODES[0] else None)    # the set-up's search of the same code
        if not jid:
            continue
        for _ in range(40):                            # the search runs in the background: until it has finished
            got = call(role, "GET", "/api/combos/search/<jid>", f"/api/combos/search/{jid}")
            if got and got[0] < 300 and re.search(rb'"state"\s*:\s*"(done|failed|stopped|error)"', got[1]):
                break
            time.sleep(0.5)
        call(role, "GET", "/api/combos/search/<jid>/summary", f"/api/combos/search/{jid}/summary")
        call(role, "GET", "/api/combos/search/<jid>/download", f"/api/combos/search/{jid}/download")


def walk(role, rules_):
    for r in rules_:
        ms = r.methods or set()
        if "GET" in ms:
            if SKIP_GET.search(r.rule):
                NOT_WALKED[f"GET {r.rule}"] = "ends the session (logout) or is the device-binding handshake"
            else:
                WALKED.add(f"GET {r.rule}")
                for u in expand(r.rule):
                    call(role, "GET", r.rule, u)
                    for q in ((QA, QB) if (u.startswith("/api/") or "<" in r.rule) else (QA,)):
                        call(role, "GET", r.rule, f"{u}?{urlencode(q)}")
        if "POST" in ms:
            if SAFE_POST.search(r.rule) and not UNSAFE.search(r.rule):
                WALKED.add(f"POST {r.rule}")
                for u in expand(r.rule):
                    call(role, "POST", r.rule, u, BODY_A)
                    call(role, "POST", r.rule, u, BODY_B)
            else:
                NOT_WALKED[f"POST {r.rule}"] = "changes something (saves, sends, deletes, starts a job or signs in)"
        for m in sorted(ms - {"GET", "POST", "HEAD", "OPTIONS"}):
            NOT_WALKED[f"{m} {r.rule}"] = "changes something (PUT/PATCH/DELETE)"


if MODE == "ranges":
    print("1. Positive control: an administrator's walk sees the planted values")
    ta = time.time()
    walk("admin", rules)
    fills("admin")
    missing =[lab for c, lab, _ in TOKENS if lab not in SEEN_ADMIN and not lab.startswith("any other spelling")]
    ok(f"the administrator's answers hold every planted value ({len(SEEN_ADMIN)} found, {time.time() - ta:.0f}s)",
       not missing, missing)
    for lab, (m, u, f) in sorted(SEEN_ADMIN.items()):
        print(f"     seen by admin: {lab}: {m} {u[:90]} [{f}]")
    import _address_views
    unlogged = sorted(r for r in DEVICE_ROUTES if not _address_views.logged(r))
    ok(f"every route that gave the administrator a device's address is logged ({len(DEVICE_ROUTES)} routes; "
       "tests/_address_views.py)", DEVICE_ROUTES and not unlogged, [(r, DEVICE_ROUTES[r][:110]) for r in unlogged])
    for fam in ("json", "csv", "pdf", "zip"):
        ok(f"the administrator's {fam} answers hold planted values ({FORMAT_ADMIN.get(fam, 0)})", FORMAT_ADMIN.get(fam, 0) > 0,
           sorted(FORMAT_ADMIN.items()))
    # (HTML pages are templates that load their data with the APIs above; they are read all the same)
    print(f"     planted values in the administrator's answers, by format: {dict(sorted(FORMAT_ADMIN.items()))}")
    no2 = sorted(p for p in WALKED if p not in OK2.get("admin", set()))
    # the page's former address: a 302 to /publicly-accessible-services by design (services_api.py services_page_old)
    if any(x.startswith("302 /services") for x in LAST_NO2.get("GET /services", [])):
        NO2_REASON.setdefault("GET /services", "the page's former address: a 302 to /publicly-accessible-services by "
                                               "design (services_api.py services_page_old), its new address is walked")
    if not os.environ.get("MALPEDIA_TOKEN") and any(x.startswith("503 ") for x in LAST_NO2.get("GET /api/kb/malpedia-search", [])):
        NO2_REASON.setdefault("GET /api/kb/malpedia-search", "503 by design when MALPEDIA_TOKEN is not set "
                                                             "(name_definitions.py:137, :159): no Malpedia key on a test run")
    pt = pattern_ids()
    ok(f"the pattern routes have real values from the platform's own pattern worker ({len(pt['pid'])} id(s), "
       f"{len(pt['code'])} code(s), {len(pt['pair'])} asks pair(s), finding {pt['fid'] or 'none'})",
       pt["pid"] and pt["code"] and pt["pair"] and pt["fid"] and pt["item"], (HOSTPAT_RUN or "no day results", pt))
    if not HARVEST["code"]:
        for p in ("POST /api/combos/search", "GET /api/combos/search/<jid>", "GET /api/combos/search/<jid>/summary",
                  "GET /api/combos/search/<jid>/download"):
            NO2_REASON.setdefault(p, "needs a combination code shown in Intel gathered; none was shown on this run")
    for p in no2:                                  # reasons that depend on what this computer and this run hold
        said = " ".join(LAST_NO2.get(p, []))
        if "local copy of ATT&CK" in said:
            NO2_REASON.setdefault(p, "MITRE's own text for one technique, from the local copy of ATT&CK (data/, fetched "
                                     "on the installation): this computer holds none; no report data or staff text in it")
        elif ("<code>" in p or "/combos/search" in p) and not HARVEST["code"]:
            NO2_REASON.setdefault(p, "needs a combination or analyst code shown in Intel gathered; none was shown on "
                                     "this run")
    unexplained = [p for p in no2 if p not in NO2_REASON]
    ok(f"every walked route answers the administrator with 2xx, or is named with the reason it cannot "
       f"({len(no2)} named: {len([p for p in no2 if p in NO2_REASON])})", not unexplained, unexplained)
    for p in no2:
        print(f"     no 2xx to the administrator: {p}: {NO2_REASON.get(p, 'NOT NAMED')}")
        if p not in NO2_REASON:
            for x in LAST_NO2.get(p, [])[:2] + LAST_NO2.get(p, [])[-3:]:
                print(f"       answer: {x}")
    print(f"     2xx to the administrator: {len(OK2.get('admin', set()))} of {len(WALKED)} walked route/method pairs")
    print("2. Negative control: with the event masking switched off, a demo walk of the map's routes is caught")
    real_me = A.mask_event
    try:
        A.mask_event = lambda ev, asns: ev
        before = len(SHOWN_ROWS)
        for u in ("/api/events?latest=1&limit=2000", "/api/stats"):
            call("demo", "GET", "(negative control) " + u.split("?")[0], u)
        caught = len(SHOWN_ROWS) - before
        A.mask_event = real_me
        for k in [k for k in SHOWN_ROWS if k[2].startswith("(negative control)")]:
            SHOWN_ROWS.pop(k)
        ok(f"the negative control is caught ({caught} planted values found with the masking off)", caught > 0)
    finally:
        A.mask_event = real_me

print(f"3. Every route, every masked viewer (mode {MODE})")
A_PUBLIC_DEMO = getattr(A, "PUBLIC_DEMO", False)
for role in WALK_ROLES:
    if role != "demo" and role not in CL:
        ok(f"the {role} role exists", False)
        continue
    tr = time.time()
    if role == "demo":
        A.PUBLIC_DEMO = True
    try:
        walk(role, rules)
        fills(role)
    finally:
        A.PUBLIC_DEMO = A_PUBLIC_DEMO
    cv = COV.get(role, {})
    print(f"   {role}: {cv.get('requests', 0)} requests, {cv.get('2xx', 0)} answered 2xx, {cv.get('4xx', 0)} 4xx, "
          f"{cv.get('5xx', 0)} 5xx, {cv.get('raised', 0)} raised, {cv.get('stopped', 0)} stopped at a refused write; "
          f"formats {dict(sorted(cv.get('formats', {}).items()))} ({time.time() - tr:.0f}s)", flush=True)

print(f"3a. This run's constituency (mode {MODE}), after the walk loaded its days, and the maskers' own answer for the planted numbers")
try:
    import privacy as _pv
    import hostmask as _hm
    _s = A.settings
    print(f"     settings: restricted={_s.restricted}, AS numbers={sorted(_s.asns)}, ranges={[str(n) for n in _s.nets]}, "
          f"country={_s.data.get('country')}; days held: {len(getattr(A.store, 'days', {}))}")
    import ip_find as _if
    _OFF = getattr(_if, "BARE_NUMBERS_OFF", False)     # the maintainer's decision, 2026-12-01: bare numbers shown
    for ip, inside in (("192.0.2.250", True), ("192.0.2.251", True), ("203.0.113.77", MODE == "asn-only"),
                       ("203.0.113.78", MODE == "asn-only")):
        if _OFF:                                         # the number rule no longer asks the constituency
            break
        got = _pv.in_constituency(ip) if hasattr(_pv, "in_constituency") else None
        ok(f"{ip} is {'one of the constituency' if inside else 'outside the constituency'} here "
           f"(privacy.in_constituency: {got})", got is None or bool(got) == inside, got)
    for text in (f"count {IN_DEC}", f"error {IN_HEX}", f"count {OUT_DEC}", f"error {OUT_HEX}"):
        num = text.split()[-1]
        want_shown = _OFF or (num in (OUT_DEC, OUT_HEX) and MODE != "asn-only")
        for who, out in (("researchers (hostmask.mask, role researcher)", _hm.mask(text, role="researcher")),
                         ("masked viewers (privacy.mask_text)", _pv.mask_text(text))):
            ok(f"{who}: {text!r} -> {out!r} ({'shown' if want_shown else 'masked'})",
               (num.lower() in str(out).lower()) == want_shown, out)
except Exception as exc:  # noqa: BLE001
    ok(f"the maskers can be asked directly ({type(exc).__name__}: {exc})", False)

# ---------------------------------------------------------------------- results
all_pairs = {f"{m} {r.rule}" for r in rules for m in (r.methods or set()) - {"HEAD", "OPTIONS"}}
unaccounted = sorted(all_pairs - WALKED - set(NOT_WALKED))
ok(f"every route is walked or named ({len(WALKED)} walked, {len(NOT_WALKED)} named, {len(all_pairs)} route/method pairs)",
   not unaccounted, unaccounted[:20])
print("   not walked, by reason:")
for why in sorted(set(NOT_WALKED.values())):
    ps = sorted(p for p, w in NOT_WALKED.items() if w == why)
    print(f"     {len(ps)} {why}: {', '.join(ps)}")

for p, aud in (("GET /api/mgmt/quarterly/<quarter>/<kind>", "management"),
               ("GET /api/advisory/quarterly/<quarter>/<kind>", "advisor")):
    if QDONE_OK:
        ok(f"{p}: the {aud} role gets its own quarterly files (2xx), and they are read", p in OK2.get(aud, set()),
           LAST_NO2.get(p, [])[:2])
for role in (["admin"] if MODE == "ranges" else []) + WALK_ROLES:
    said = pair_counts_wrong(role)
    ok(f"GET {PAIR_COUNTS} answers {role} by its rule: "
       + ("the counts of a listed pair, 404 without one" if role in PAIR_READERS else "403"), not said, said)
for role in (["admin"] if MODE == "ranges" else []) + WALK_ROLES:
    want = 200 if role in ("admin", "advisor") else 403
    said = (REVIEW_SAID.get(role) or ("no answer, or no decided review was made",))[0]
    ok(f"GET {REVIEW_REPORT} of a decided review answers {role} with {want}", said == want, said)
ok("the review's search found one device of each of two organisations, and it was sent for one of them",
   sorted(FLOW["nets"].values()) == [1, 1], FLOW["nets"])
_named = devices_in((REVIEW_SAID.get("advisor") or (0, b""))[1])
ok(f"the decided review's report names its own device ({REVIEWED}) to the advisor and no other planted device",
   _named == {REVIEWED}, sorted(_named))
# negative control: the same finding without its organisation (in memory only) is about every device the search found
_named = set()
if FLOW["review_fid"]:
    A.FINDINGS.get(FLOW["review_fid"])          # (read again first if its file changed)
    _item = A.FINDINGS.data["items"][FLOW["review_fid"]]
    _net = _item.pop("network", None)
    try:
        _named = devices_in(CL["advisor"][0].open(f"/review/{FLOW['review_fid']}/report", headers={"User-Agent": UA}).get_data())
    finally:
        _item["network"] = _net
ok(f"negative control: without the organisation the other organisation's device ({NEIGHBOUR}) is caught",
   _named == {REVIEWED, NEIGHBOUR}, sorted(_named))
if MODE == "ranges":                    # every walked route: 2xx or refused/other, per viewer (the record for the review)
    _who = ["admin"] + WALK_ROLES
    print("   ROUTES " + " | ".join(_who))
    for _p in sorted(WALKED):
        print(f"   ROUTE {_p}: " + " ".join(f"{w}={'2xx' if _p in OK2.get(w, set()) else 'no'}" for w in _who))
STAFF_CLS = ("staff", "staff_machine", "staff_host")
machine_rows = {k: v for k, v in SHOWN_ROWS.items() if k[3] == "machine"}
staff_rows = {k: v for k, v in SHOWN_ROWS.items() if k[3] in STAFF_CLS}
other_rows = {k: v for k, v in SHOWN_ROWS.items() if k[3] not in ("machine",) + STAFF_CLS}
print(f"4. Planted values that reached a masked viewer (mode {MODE}): {len(other_rows)} route/value rows, plus "
      f"{len(machine_rows)} free-text machine-name rows")
for (role, m, rule, cls, lab), (url, fmt, st, snip) in sorted(other_rows.items()):
    print(f"  SHOWN [{MODE}] {role} {m} {rule} [{fmt}] {cls}: {lab}   url {url[:140]}   ...{snip[:160]!r}")
for (role, m, rule, cls, lab), (url, fmt, st, snip) in sorted(machine_rows.items()):
    print(f"  SHOWN-MACHINE [{MODE}] {role} {m} {rule} [{fmt}] {lab}   url {url[:140]}   ...{snip[:120]!r}")
for (role, m, rule, cls, lab), (url, fmt, st, snip) in sorted(staff_rows.items()):
    print(f"  SHOWN-STAFF [{MODE}] {role} {m} {rule} [{fmt}] {lab}   url {url[:140]}   ...{snip[:120]!r}")
print("   staff-written text (notes, findings, replies, notifications, advisories) per viewer, the routes that carry it "
      "(researchers, management: rule-masked; the advisor: as typed; demo: 'hidden'; external and auditor: none)")
for role in WALK_ROLES:
    rs = STAFF_SEEN.get(role, {})
    print(f"     STAFF {role}: {len(rs)} route(s): " + ("; ".join(f"{r} ({', '.join(sorted(v))})" for r, v in sorted(rs.items())) or "none"))
groups = {}
for (role, m, rule, cls, lab) in SHOWN_ROWS:
    groups.setdefault((role, cls), set()).add(f"{m} {rule}")
print("   by viewer and class:")
for (role, cls), rs in sorted(groups.items()):
    print(f"     {role} / {cls}: {len(rs)} route(s): {', '.join(sorted(rs)[:12])}{' ...' if len(rs) > 12 else ''}")
# KNOWN (MASKFIX, the binned classes, next release; the user 2026-12-10: maskfix is off this release): the rows on the
# routes listed in tests/planted_known_maskfix.json for this mode (viewer|method|route|class), each with one of that
# route's spelling labels, still fail and are printed FAIL, marked KNOWN; they do not fail the run. Any other row (an
# unlisted route, or a label the route does not list), or a listed route with no row (unless listed as optional),
# fails the run as before (the coordinator 2026-12-10: "match KNOWN at the viewer|route|class level, with spelling
# labels only").
try:
    with open(os.path.join(HERE, "planted_known_maskfix.json"), encoding="utf-8") as _fh:
        _kdoc = json.load(_fh)
    KNOWN_ROUTES = {k: set(v) for k, v in (_kdoc["routes"].get(MODE) or {}).items()}
    KNOWN_OPTIONAL = set((_kdoc.get("optional") or {}).get(MODE) or [])
except (OSError, ValueError, KeyError, AttributeError):
    KNOWN_ROUTES, KNOWN_OPTIONAL = {}, set()
KNOWN_FAILED = []
_now = {k for k in list(other_rows) + list(machine_rows)}          # (viewer, method, route, class, label)
_not_listed = sorted("|".join(k) for k in _now if k[4] not in KNOWN_ROUTES.get("|".join(k[:4]), ()))
_now_routes = {"|".join(k[:4]) for k in _now}
_not_seen = sorted(r for r in KNOWN_ROUTES if r not in _now_routes and r not in KNOWN_OPTIONAL)
_known_exact = bool(KNOWN_ROUTES) and not _not_listed and not _not_seen
for label, rows_, info in (
        (f"no address, host name, e-mail, ID, host-name field or constituency number reaches a masked viewer "
         f"({len(other_rows)} rows)", other_rows, sorted({f"{k[0]} {k[1]} {k[2]} {k[3]}" for k in other_rows})[:30]),
        (f"no plain machine name in free text reaches a masked viewer other than researchers ({len(machine_rows)} rows)",
         machine_rows, sorted({f"{k[0]} {k[1]} {k[2]}" for k in machine_rows})[:30])):
    if rows_ and _known_exact:
        checks += 1
        KNOWN_FAILED.append(label)
        print(f"  FAIL {label}  [KNOWN: MASKFIX, next release; all {len(rows_)} rows on the listed routes with "
              f"their listed spellings (tests/planted_known_maskfix.json)]", flush=True)
    else:
        ok(label, not rows_, info)
if KNOWN_ROUTES and not _known_exact:
    ok(f"the KNOWN routes (MASKFIX, next release) are as listed ({len(KNOWN_ROUTES)} listed, {len(_now_routes)} now)",
       False, {"not listed": _not_listed[:20], "listed, not seen": _not_seen[:20]})
for who, rule_text in (("external", "none of it"), ("auditor", "none of it"), ("demo", "only 'hidden'")):
    rs = {k for k in staff_rows if k[0] == who}
    ok(f"staff-written text to {who}: {rule_text} ({len(rs)} rows)", not rs, sorted({f"{k[1]} {k[2]} {k[3]}" for k in rs})[:20])
rs = {k for k in staff_rows if k[0] in RULE_MASKED}
ok(f"staff-written text to researchers and management: rule-masked, no address or e-mail address in it "
   f"({len(rs)} rows)", not rs, sorted({f"{k[0]} {k[1]} {k[2]}" for k in rs})[:20])
STAFF_HOST_LAB = next(lab for c, lab, _ in TOKENS if c == "staff_host")
_adv_seen = STAFF_SEEN.get("advisor", {})
for _r in ADVISOR_TYPED_ROUTES:
    ok(f"staff-written text to the advisor as typed on {_r}: its address and e-mail address arrive",
       STAFF_HOST_LAB in _adv_seen.get(_r, set()), sorted(_adv_seen.get(_r, set())) or "no staff text on this route")
if MODE != "asn-only":
    want = [lab for c, lab, _ in TOKENS if c == "num_out"]
    ok("numbers that convert to an address outside the constituency are shown to masked viewers "
       f"({', '.join(f'{k} to {v[0]}' for k, v in SHOWN_OUT.items()) or 'none'})", all(w in SHOWN_OUT for w in want),
       [w for w in want if w not in SHOWN_OUT])
if ERR5:
    print(f"   server errors seen during the walk (their bodies were read too; check_every_route.py judges crashes): "
          f"{', '.join(sorted(ERR5))}"
          + ("; /api/kb/malpedia-search 503: by design without MALPEDIA_TOKEN (name_definitions.py:137, :159)"
             if any("malpedia-search" in e for e in ERR5) and not os.environ.get("MALPEDIA_TOKEN") else ""))
print(f"   C2 domains as reported (exempt) were seen by masked viewers on {len(C2_SEEN)} route/role pair(s)")
print("   named exemptions:")
for k, why in EXEMPT.items():
    print(f"     {k}: {why}")

# ---------------------------------------------------------------------- nothing live was touched
live_after = lg_inproc.data_snapshot()
live_changed, live_notes = lg_inproc.data_changes(LIVE_BEFORE, live_after)
for n in live_notes:
    print("live " + n)
ok(f"the live data/ is untouched ({len(live_after)} files compared)", not live_changed, live_changed[:10])
socket.socket.connect, socket.socket.connect_ex = REAL_CONNECT, REAL_CONNECT_EX
_left = drop_db()
ok(f"this run's throwaway database {DBNAME} is dropped (listDatabases: left behind {len(_left)})", not _left, _left)
n_req = sum(v["requests"] for v in COV.values())
print(f"RESULT mode {MODE}: {len(rules)} routes, {len(WALKED)} route/method pairs walked for {len(COV)} viewers, "
      f"{n_req} answers read; {len(other_rows)} planted-value rows, {len(machine_rows)} machine-name rows, "
      f"{len(staff_rows)} staff-text rows; "
      f"{checks - len(fails) - len(KNOWN_FAILED)}/{checks} checks passed"
      + (f", {len(KNOWN_FAILED)} KNOWN failing exactly as listed (MASKFIX, next release)" if KNOWN_FAILED else "")
      + f"; {time.time() - T0:.0f}s")
sys.stdout.flush()
G.real_exit(1 if fails else 0)
