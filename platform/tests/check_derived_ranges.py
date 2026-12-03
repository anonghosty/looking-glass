#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""AS numbers only (Settings lists AS numbers, no address ranges): which numbers in report text are masked
(privacy.in_constituency, asn_prefixes.py, report_map.ReportMap._apply).

The real ReportMap, privacy and asn_prefixes in temporary folders; the network is answered here (report_map._get);
every signing key is a throwaway made here (ssh-keygen -t ed25519). Made-up values only: AS64496-AS64511, documentation
addresses.
A. No table (this release ships none): every number that converts to an address is masked; the Settings note shows.
B. A signed table: a decimal number and a 0x status code inside a listed AS number's announced range are masked; an
   address reported for a listed AS number but not in the table is masked (the union); its neighbour, reported by no
   one and in no range, is shown (exact addresses, no widening); a number in the range of an AS number that is not
   listed is shown (only the listed AS numbers count); a timestamp-like number is shown; no Settings note.
C. A range an administrator added masks a number inside it; it never removes a derived range or a reported address;
   removing it leaves both.
D. Refused, mask-all with the note: a listed AS number missing from the table; a table older than 14 days (while the
   rest of that feed is taken); a tampered feed (signature fails); a table with a prefix shorter than /8, a bad AS
   number, host bits, an IPv6 prefix shorter than /19, an unknown field or a list over the per-AS cap.
E. Offline: a fresh installation with the shipped, pinned copy uses its table with no network.
F. The rules over the code: the table's caps fit in the feed's size cap; the shape messages carry no table value; no
   table value reaches a log line, the map's status or the stored pages; only privacy.py, report_map.py, features.py
   and asn_prefixes.py read it among the platform's modules; the network aliases do not depend on it; the scope index
   is built once per table change.
G. Time: 2,000 events through mask_event with a table of 4,000 prefixes, under 4 ms per event.
Run: .venv/bin/python tests/check_derived_ranges.py"""
import glob
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


import ip_find  # noqa: E402
# the maintainer's decision, 2026-12-01: bare numbers are shown, the masking by ranges is OFF until it is removed
OFF = getattr(ip_find, "BARE_NUMBERS_OFF", False)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed")
    if fails:
        print("FAILED:\n  " + "\n  ".join(fails))
    sys.exit(1 if fails else 0)


try:
    import asn_prefixes as AP  # noqa: E402
except ImportError:
    ok("the address ranges table module is there (asn_prefixes.py)", False)
    done()
import privacy as P  # noqa: E402
import report_map as rm  # noqa: E402
import sources  # noqa: E402

KEYGEN = "/usr/bin/ssh-keygen"
if not os.path.exists(KEYGEN):
    ok("ssh-keygen is here (signs the throwaway feeds)", False)
    done()
TMP = tempfile.mkdtemp(prefix="lg-derived-ranges-")
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def run(args, timeout=30):
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         start_new_session=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return 124, "timed out"
    return p.returncode, out.decode("utf-8", "replace")


def stamp(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def newkey(name):
    p = os.path.join(TMP, "keys", name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    rc, out = run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", f"throwaway {name}", "-f", p])
    if rc:
        raise SystemExit(f"FAIL ssh-keygen could not make a throwaway key: {out}")
    line = open(p + ".pub").read().strip()
    rc, out = run([KEYGEN, "-l", "-f", p + ".pub"])
    return p, line, out.split()[1]


def sign(body, key):
    d = tempfile.mkdtemp(dir=TMP)
    f = os.path.join(d, "report_feed.json")
    open(f, "wb").write(body)
    rc, out = run([KEYGEN, "-Y", "sign", "-q", "-n", rm.FEED_SIG_NAMESPACE, "-f", key, f])
    if rc:
        raise SystemExit(f"FAIL ssh-keygen could not sign: {out}")
    return open(f + ".sig", "rb").read()


N = rm.MIN_REPORTS + 5
FACTS = {f"sample_{i}": {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["ip", "port"],
                         "name": f"Sample {i}", "url": f"{rm.SS_BASE}sample-{i}/", "title": f"Sample report {i}",
                         "severity": "medium"} for i in range(N)}
LISTED = ("64496", "64497")
TABLE = {"64496": ["192.0.2.0/25"], "64497": ["2001:db8:100::/48"], "64511": ["203.0.113.0/24"]}


def section(table=None, gen=None, **extra):
    s = {"format": AP.FORMAT, "generated": stamp(gen or NOW - timedelta(hours=1)), "table": TABLE if table is None else table,
         "attribution": "This product utilizes data provided by RouteViews (www.routeviews.org)"}
    s.update(extra)
    return s


def feed(serial, sec=None, gen=None):
    d = {"format": rm.FEED_FORMAT, "schema_commit": hashlib.sha1(str(serial).encode()).hexdigest(), "built": stamp(NOW),
         "text_included": False, "facts": FACTS, "pages": {}, "serial": serial, "generated": stamp(gen or NOW - timedelta(minutes=30))}
    if sec is not None:
        d[AP.SECTION] = sec
    return json.dumps(d, sort_keys=True).encode()


KA, LINE_A, FP_A = newkey("feed_a")
rm.FEED_SIGNERS = ((LINE_A, FP_A),)
NET = {}
LOG = []


class Grab(logging.Handler):
    def emit(self, record):
        LOG.append(record.getMessage())


log = logging.getLogger("lg-check-derived-ranges")
log.addHandler(Grab())
log.setLevel(logging.DEBUG)
logging.getLogger().addHandler(Grab())


def fake_get(url, headers=None, timeout=25, **_kw):
    v = NET.get(url)
    if v is None:
        raise OSError(f"no network for {url}")
    return v


rm._get = fake_get
rm.FEED_SHA256 = ""                   # the temporary installations ship no pinned copy unless a part gives one (E)


def install(name):
    base = os.path.join(TMP, name)
    os.makedirs(os.path.join(base, "data"))
    os.makedirs(os.path.join(base, "reference"))
    shutil.copy(os.path.join(HERE, "reference", "report_map_rules.json"), os.path.join(base, "reference"))
    return base, rm.ReportMap(base, logger=log, feed_url=f"https://feed.example.org/{name}/report_feed.json")


def download(name, body, sig=None):
    """A fresh installation that reads one signed feed (the real update_feed): (base, ReportMap, result)."""
    base, m = install(name)
    NET[m.feed_url] = (200, body, {"ETag": f'"{name}"'})
    NET[m.feed_url + rm.SIG_SUFFIX] = (200, sig if sig is not None else sign(body, KA), {})
    return base, m, m.update_feed(force=True)


class Settings:
    def __init__(self, asns, cidrs=()):
        self.restricted, self.version, self.data = True, 1, {"country": "GH"}
        self.asns, self.nets = set(asns), [ipaddress.ip_network(c) for c in cidrs]

    def in_scope(self, asn, ip):
        return str(asn) in self.asns


class Day:
    def __init__(self, serial, events):
        self.serial, self.events = serial, events


REPORTED = "198.51.100.77"            # reported for AS64496, in no range of the table
DAY = Day(1, [{"src_ip": REPORTED, "src_asn": "64496", "src_geo": "GH", "dst_ip": "198.51.100.200", "dst_asn": "64999"},
              {"src_ip": "2001:db8:999::5", "src_asn": "AS64497", "dst_ip": "", "dst_asn": ""}])


def dec(ip):
    return str(int(ipaddress.ip_address(ip)))


def hx(ip):
    return "0x%08X" % int(ipaddress.ip_address(ip))


IN_RANGE, NEIGHBOUR, UNLISTED, TIMESTAMP = "192.0.2.10", "198.51.100.78", "203.0.113.5", "1764460800"


def masked(number):
    out = P.mask_text(f"status {number} seen")
    return number not in out


def scope(base, asns=LISTED):
    st = Settings(asns)
    P.use_scope(st, lambda: [DAY], data_dir=os.path.join(base, "data"))
    return st


def mask_all(label, base, asns=LISTED):
    st = scope(base, asns)
    ok(f"{label}: a timestamp-like number is {'shown (OFF)' if OFF else 'masked (every address masked)'}", masked(TIMESTAMP) != OFF)
    ok(f"{label}: a number outside every range is {'shown (OFF)' if OFF else 'masked'}", masked(dec(UNLISTED)) != OFF)
    ok(f"{label}: the Settings note {'is gone (OFF)' if OFF else 'shows'}", P.scope_note(st) == ("" if OFF else P.SCOPE_NOTE_ASN_ONLY), P.scope_note(st))


P.HostRefs("check-derived-ranges")

print("A. No table: mask-all, with the Settings note")
base0, _m0 = install("no-table")
mask_all("no table at all", base0)
base0b, m0b, r = download("feed-without-table", feed(10))
ok(f"a signed feed without a table is taken ({r[:80]})", " report types" in r, r)
mask_all("a feed without a table", base0b)
ok("the shipped feed copy carries no table in this release (the table is not published yet)",
   AP.SECTION not in json.load(open(os.path.join(HERE, "data", rm.FEED_COPY), encoding="utf-8")))

print("B. A signed table: the union of the listed AS numbers' ranges and their reported addresses")
base1, m1, r = download("good", feed(11, section()))
ok(f"the feed is taken ({r[:80]})", " report types" in r, r)
ok("its table is kept (data/asn_prefixes.json, 0600)", os.path.exists(os.path.join(base1, "data", AP.STORE))
   and (os.stat(os.path.join(base1, "data", AP.STORE)).st_mode & 0o077) == 0)
st1 = scope(base1)
for label, number, want in (("a decimal inside a derived range", dec(IN_RANGE), True),
                            ("a 0x status code inside a derived range", hx(IN_RANGE), True),
                            ("an IPv6 address of a derived range", "2001:db8:100::9", True),
                            ("a reported host's address that is not in the table (decimal)", dec(REPORTED), True),
                            ("a reported host's address that is not in the table (status code)", hx(REPORTED), True),
                            ("its neighbour, reported by no one and in no range", dec(NEIGHBOUR), False),
                            ("a number in the range of an AS number that is not listed", dec(UNLISTED), False),
                            ("a timestamp-like number outside the ranges", TIMESTAMP, False),
                            ("a decimal just past the derived range", dec("192.0.2.200"), False)):
    ok(f"{label}: {'masked' if want else 'shown'}", masked(number) == (want and (":" in str(number) or not OFF)), P.mask_text(f"status {number} seen"))
ok("no Settings note while the table is used", P.scope_note(st1) == "", P.scope_note(st1))
ok("the scope index is built once per table change (the same index object on a second look)",
   (P._scope_index(), P._SCOPE["index"])[1] is (time.sleep(1.1), P._scope_index(), P._SCOPE["index"])[2])

print("C. Ranges an administrator adds only widen what is masked")
ok("before: a number in 203.0.113.0/25 is shown", not masked(dec(UNLISTED)))
AP._save_added(os.path.join(base1, "data"), [{"cidr": "203.0.113.0/25", "by": "lg-test-admin", "at": stamp(NOW)}])
P._SCOPE["checked"] = -10.0
ok("after adding 203.0.113.0/25: a decimal inside it is masked (shown when OFF)", masked(dec(UNLISTED)) != OFF)
ok("…and a status code inside it", masked(hx(UNLISTED)) != OFF)
ok("the derived range is still masked (shown when OFF)", masked(dec(IN_RANGE)) != OFF)
ok("the reported address is still masked (shown when OFF)", masked(dec(REPORTED)) != OFF)
AP._save_added(os.path.join(base1, "data"), [])
P._SCOPE["checked"] = -10.0
ok("removed again: its number is shown", not masked(dec(UNLISTED)))
ok("…the derived range and the reported address stay masked", (masked(dec(IN_RANGE)) and masked(dec(REPORTED))) != OFF)

print("D. Refused or not usable: mask-all with the note")
mask_all("a listed AS number missing from the table", base1, asns=LISTED + ("64498",))
base2, m2, r = download("old-table", feed(12, section(gen=NOW - timedelta(days=15))))
ok(f"a feed whose table is 15 days old: the feed itself is taken ({r[:60]})", " report types" in r, r)
ok("…its table is refused (status)", "refused" in (m2.get().get("status") or {}).get("asn_prefixes", ""),
   (m2.get().get("status") or {}).get("asn_prefixes"))
mask_all("a table older than 14 days", base2)
# an older table kept from before ages out on its own: the stored table of B is judged against a later clock
real_now = AP._now
AP._now = lambda: NOW + timedelta(days=15)
P._SCOPE["checked"] = -10.0
mask_all("a stored table that became older than 14 days", base1)
AP._now = real_now
body = feed(13, section())
sig = sign(body, KA)
tampered = body.replace(b"192.0.2.0/25", b"192.0.2.0/24")
base3, m3, r = download("tampered", tampered, sig)
ok(f"a feed whose table was changed after signing is refused ({r[:80]})", "refused" in r, r)
ok("…no table is kept", not os.path.exists(os.path.join(base3, "data", AP.STORE)))
mask_all("a tampered table", base3)
for i, (label, sec) in enumerate((
        ("a prefix shorter than /8", section(dict(TABLE, **{"64496": ["10.0.0.0/7"]}))),
        ("an AS number that is not a number", section(dict(TABLE, **{"AS64496": ["192.0.2.0/25"]}))),
        ("AS 0", section(dict(TABLE, **{"0": ["192.0.2.0/25"]}))),
        ("AS_TRANS (23456)", section(dict(TABLE, **{"23456": ["192.0.2.0/25"]}))),
        ("an AS number over 32 bits", section(dict(TABLE, **{"4294967296": ["192.0.2.0/25"]}))),
        ("host bits set", section(dict(TABLE, **{"64496": ["192.0.2.1/25"]}))),
        ("an IPv6 prefix shorter than /19", section(dict(TABLE, **{"64497": ["2001:d00::/18"]}))),
        ("an empty list", section(dict(TABLE, **{"64496": []}))),
        ("an unknown field", section(note="x")),
        ("an attribution that is not a short line", section(attribution="x" * 300)),
        ("a generated time in the future", section(gen=NOW + timedelta(hours=2))))):
    base_s, m_s, r = download(f"shape-{i}", feed(20 + i, sec))
    st_txt = (m_s.get().get("status") or {}).get("asn_prefixes", "")
    ok(f"shape: {label}: the table is refused ({st_txt[:90]})", "refused" in st_txt and
       not os.path.exists(os.path.join(base_s, "data", AP.STORE)), st_txt)
    P.use_scope(Settings(LISTED), lambda: [DAY], data_dir=os.path.join(base_s, "data"))
    ok(f"shape: {label}: mask-all (none when OFF)", masked(TIMESTAMP) != OFF)
real_cap = AP.MAX_PER_ASN
AP.MAX_PER_ASN = 2
over = AP.problems(section(dict(TABLE, **{"64496": ["192.0.2.0/27", "192.0.2.32/27", "192.0.2.64/27"]})))
ok("shape: a list over the per-AS cap is refused", any("list of 1 to 2 prefixes" in p for p in over), over)
AP.MAX_PER_ASN = real_cap
real_total = AP.MAX_TOTAL
AP.MAX_TOTAL = 2
ok("shape: a table over the total cap is refused", any("more than 2 prefixes" in p for p in AP.problems(section())))
AP.MAX_TOTAL = real_total

print("E. Offline: the shipped, pinned copy")
base4, m4 = install("offline")
shipped = feed(7, section())
open(os.path.join(base4, "data", rm.FEED_COPY), "wb").write(shipped)
real_pin = (rm.FEED_SHA256, rm.SHIPPED_FEED_SERIAL, rm.SHIPPED_FEED_GENERATED)
rm.FEED_SHA256, rm.SHIPPED_FEED_SERIAL = hashlib.sha256(shipped).hexdigest(), 7
rm.SHIPPED_FEED_GENERATED = json.loads(shipped)["generated"]
st4 = scope(base4)
ok("before any feed is read: a number inside a derived range is masked (shown when OFF)", masked(dec(IN_RANGE)) != OFF)
ok("…a timestamp-like number is shown", not masked(TIMESTAMP))
ok("…no Settings note", P.scope_note(st4) == "")
r = m4.take_installed()
ok(f"the shipped copy is taken with no network ({r[:70]})", " taken: " in r, r)
ok("…and its table kept", os.path.exists(os.path.join(base4, "data", AP.STORE)))
open(os.path.join(base4, "data", rm.FEED_COPY), "ab").write(b" ")
os.unlink(os.path.join(base4, "data", AP.STORE))
AP._CACHE.clear()
P._SCOPE["checked"] = -10.0
mask_all("a shipped copy that is not the pinned one", base4)
rm.FEED_SHA256, rm.SHIPPED_FEED_SERIAL, rm.SHIPPED_FEED_GENERATED = real_pin

print("F. The rules over the code")
ok(f"the table's cap ({AP.MAX_TABLE_BYTES}) fits in the feed's size cap ({rm.MAX_BYTES}) with room for the rest",
   AP.MAX_TABLE_BYTES <= rm.MAX_BYTES - 500_000)
bad = section(dict(TABLE, **{"64496": ["10.0.0.0/7", "192.0.2.1/25"], "AS64999": ["198.51.100.0/24"]}))
msgs = " ".join(AP.problems(bad))
ok("the shape messages name no table value", not re.search(r"\d+\.\d+\.\d+\.\d+|AS64999|64496|::", msgs), msgs)
CIDRS = [c for v in TABLE.values() for c in v] + ["192.0.2", "2001:db8:100"]
written = ""
for b in (base1, base2, base3, base4):
    for f in ("report_map.json", "shadowserver_reports.json", rm.FEED_STATE):
        p = os.path.join(b, "data", f)
        written += open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""
ok("no table value in the map, its status or the stored pages", not any(c in written for c in CIDRS),
   [c for c in CIDRS if c in written])
ok(f"no table value in a log line ({len(LOG)} lines)", not any(c in line for line in LOG for c in CIDRS),
   [line for line in LOG if any(c in line for c in CIDRS)][:3])
readers = sorted(os.path.basename(f) for f in glob.glob(os.path.join(HERE, "*.py"))
                 if re.search(r"\basn_prefixes\b", open(f, encoding="utf-8", errors="replace").read()))
ok(f"only privacy.py, report_map.py, features.py and asn_prefixes.py read the table ({readers})",
   set(readers) <= {"privacy.py", "report_map.py", "features.py", "asn_prefixes.py"}, readers)
src = open(os.path.join(HERE, "privacy.py"), encoding="utf-8").read()
reg = src[src.index("class AsnRegistry"):src.index("_NAMES = None")]
ok("the network aliases (AsnRegistry) do not depend on the table", "asn_prefixes" not in reg and "_SCOPE" not in reg)
tsrc = open(os.path.join(HERE, "asn_prefixes.py"), encoding="utf-8").read()
ok("asn_prefixes.py writes no log line", not re.search(r"\blog(ger)?\.|logging\.|(?<![\w.])print\(", tsrc))

print("G. Time: 2,000 events through mask_event with a table of 4,000 prefixes")
big = {"64496": [f"2001:db8:{i:x}::/48" for i in range(1, 3001)] + [f"192.0.2.{i}/32" for i in range(0, 250)],
       "64497": [f"198.51.100.{i}/32" for i in range(0, 250)] + [f"2001:db8:f{i:03x}:1::/64" for i in range(500)]}
base5, m5, r = download("timing", feed(40, section(big)))
ok(f"a table of {sum(len(v) for v in big.values())} prefixes is taken", os.path.exists(os.path.join(base5, "data", AP.STORE)), r)
scope(base5)
import random  # noqa: E402
rnd = random.Random(29)
WORDS = ("GET", "/index.php", "?id=", "Mozilla/5.0", "(Windows NT 10.0; Win64; x64)", "curl/8.4.0", "&q=", "login",
         "cmd=wget", "http://198.51.100.7/x.sh", "192.0.2.5", "token=3f9a2c41b07e5d1a", "1764460800", "%2F", "0xC0000201",
         "3221225985", "2001:db8:5::1", "lorem", "ipsum", "0xC6336409")


def made_up(n):
    out, size = [], 0
    while size < n:
        w = rnd.choice(WORDS) + str(rnd.randrange(100000))
        out.append(w)
        size += len(w) + 1
    return " ".join(out)


ev0 = {f: "" for f in sources.STD_FIELDS}


class Asns:
    def alias(self, a):
        return "Telco 1" if a else ""


VIEWER = {"perms": {"definitions"}, "role": "researcher", "demo": False}
events = [dict(ev0, http_url=made_up(1000), http_agent=made_up(1000), detail=made_up(1000), src_ip="192.0.2.5",
               src_asn="64496") for _ in range(2000)]
t0 = time.perf_counter()
for e in events:
    P.mask_event(e, Asns(), viewer=VIEWER)
per = (time.perf_counter() - t0) / len(events) * 1000
ok(f"under 4 ms per event ({per:.2f} ms)", per < 4.0, f"{per:.2f} ms")
P.use_scope(None, None)
shutil.rmtree(TMP, ignore_errors=True)
done()
