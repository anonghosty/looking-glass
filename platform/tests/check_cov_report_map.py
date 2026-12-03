#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The report map (report_map.py) beyond tests/check_report_map.py: its command line, the background loop, the shipped
snapshot, downloads that are too big or refused, files missing or broken. Offline: every request is
answered here with made-up report types (sample_*), and every file goes to a temporary folder (the command line is
pointed there), never this installation's data/.
- a download larger than the limit is refused; 304 is "unchanged"; any other HTTP error is raised
- a feed that is too small or of another format is refused and the last good copy kept
- the command line: --update, --arrivals (the database's unknown collections placed and flagged), --snapshot, the
  summary; --pin-feed only points to tools/pin_feed.py (exit 2); an option that is not one of these is a usage error
- the loop reads the feed and the database, survives an error, and waits ARRIVALS_EVERY between rounds
An installation takes only the feed its release pins (report_map.FEED_SHA256; tests/check_feed_pin.py): each served
feed is pinned here first.
No database needed. Run: .venv/bin/python tests/check_cov_report_map.py"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.error

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
import report_map as RM  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


TMP = tempfile.mkdtemp(prefix="lg-cov-rmap-")
BASE = os.path.join(TMP, "platform")
# the shipped rules and snapshot: reference/ (part of the code) when the release has it, else data/
SHIP = "reference" if os.path.isfile(os.path.join(HERE, "reference", "report_map_rules.json")) else "data"
os.makedirs(os.path.join(BASE, "data"))
os.makedirs(os.path.join(BASE, SHIP), exist_ok=True)
shutil.copy(os.path.join(HERE, SHIP, "report_map_rules.json"), os.path.join(BASE, SHIP, "report_map_rules.json"))
N = RM.MIN_REPORTS + 5
FACTS = {f"sample_{i}": {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["ip", "port", "tag"], "name": f"Sample {i}",
                         "url": f"{RM.SS_BASE}sample-{i}/", "title": f"Sample report {i}", "severity": "medium"} for i in range(N)}
SNAP = {"status": {"schema_commit": "1" * 40}, "facts": FACTS, "reports": RM.build(FACTS, {}),
        "events": [{"at": "2026-11-17T00:00:00Z", "text": "New report type: Sample 0"}]}
with open(os.path.join(BASE, SHIP, "report_map_snapshot.json"), "w") as f:
    json.dump(SNAP, f)


# ---------------- the one way out, answered here
class Resp:
    def __init__(self, body, status=200, headers=None):
        self.body, self.status, self.headers = body, status, headers or {}

    def read(self, n=-1):
        return self.body if n < 0 else self.body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


ROUTES = {}
SEEN = []


def fake_open(req, timeout=None):
    url = req.full_url if hasattr(req, "full_url") else req
    SEEN.append(url)
    a = ROUTES.get(url)
    if a is None:
        raise urllib.error.URLError(f"made-up: no answer for {url}")
    if isinstance(a, Exception):
        raise a
    return a


RM.https_only.open = fake_open

print("Downloads")
ROUTES["https://big.example.org/x"] = Resp(b"x" * (RM.MAX_BYTES + 10))
try:
    RM._get("https://big.example.org/x")
    ok("a download larger than the limit is refused", False)
except ValueError as e:
    ok("a download larger than the limit is refused", "larger than" in str(e))
ROUTES["https://same.example.org/x"] = urllib.error.HTTPError("https://same.example.org/x", 304, "Not Modified", {"ETag": "e1"}, None)
ok("304: unchanged, an empty body", RM._get("https://same.example.org/x")[:2] == (304, b""))
ROUTES["https://gone.example.org/x"] = urllib.error.HTTPError("https://gone.example.org/x", 404, "Not Found", {}, None)
try:
    RM._get("https://gone.example.org/x")
    ok("another HTTP error is raised", False)
except urllib.error.HTTPError as e:
    ok("another HTTP error is raised", e.code == 404)
ok("a header found whatever its case", RM._h({"etag": "v"}, "ETag") == "v" and RM._h(None, "x") == "")

print("The facts in a feed")
ok("a feed's facts with too few report types: refused", any("expected at least" in p for p in RM.check_facts({"a": {}})))
ok("…enough types but too few with a field list: refused",
   any("expected at least" in p for p in RM.check_facts({f"r{i}": {"fields": []} for i in range(N)})))
ok("…not a dict: refused", any("0 report types" in p for p in RM.check_facts(["x"])))
ok("…enough types with fields: fine", RM.check_facts(FACTS) == [])
ok("a feed body that is not JSON: refused with the reason", RM.parse_feed(b"{not json")[1][0].startswith("the feed is not JSON"))
ok("…of another format: refused", "feed format 7" in RM.parse_feed(json.dumps({"format": 7}).encode())[1][0])
ok("…of this format with good facts: read", RM.parse_feed(json.dumps({"format": RM.FEED_FORMAT, "facts": FACTS}).encode())[1] == [])
log = []


class Log:
    def warning(self, *a):
        log.append(a)


U = [f["url"] for f in FACTS.values()][:3]

print("An installation's map: files missing or broken")
rm = RM.ReportMap(BASE)
ok("the shipped snapshot until the feed was read", rm.get()["status"]["source"] == "shipped snapshot")
ok("its facts from the snapshot", len(rm._facts()[0]) == N)
os.rename(rm.paths["rules"], rm.paths["rules"] + ".away")
ok("no rules file: an empty hash", rm.rules_hash() == "")
os.rename(rm.paths["rules"] + ".away", rm.paths["rules"])
empty = RM.ReportMap(os.path.join(TMP, "nothing"))
ok("no map and no snapshot: an empty map", empty.get()["status"]["source"] == "none" and empty.get()["reports"] == {})
bad = os.path.join(TMP, "bad")
os.makedirs(os.path.join(bad, "data"))
open(os.path.join(bad, "data", "report_map.json"), "w").write("{}")
ok("a map file without reports is passed over", RM.ReportMap(bad).get()["status"]["source"] == "none")
ok("arrivals without a database: said so", rm.check_arrivals() == "no database")
rm2 = RM.ReportMap(BASE, collections=lambda: ["sample_1"], fields_of=lambda n: ["ip"])
ok("every collection known: said so", rm2.check_arrivals() == "every report collection is in the map")
rm3 = RM.ReportMap(BASE, logger=Log(), feed_url="https://feed.example.org/feed.json")
ROUTES["https://feed.example.org/feed.json"] = Resp(json.dumps({"format": 99}).encode())


def _run(args):
    """A program with an argument list, its own process group and a hard timeout (the group is stopped then)."""
    import signal
    import subprocess
    p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                         start_new_session=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()


# a throwaway feed signing key, made here for this run only (the signature rules: tests/check_feed_signed.py)
KEY = os.path.join(TMP, "throwaway_feed_key")
_run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", KEY])
_pub = open(KEY + ".pub").read().split()
import base64  # noqa: E402
RM.FEED_SIGNERS = ((f"{_pub[0]} {_pub[1]}", "SHA256:" + base64.b64encode(
    hashlib.sha256(base64.b64decode(_pub[1])).digest()).decode().rstrip("=")),)


def pin_to(body, url=None):
    """The release vouches for this feed (report_map.FEED_SHA256, set here in this process only), and it is served
    signed with the throwaway key at url + .sig."""
    RM.FEED_SHA256 = hashlib.sha256(body).hexdigest()
    f = os.path.join(TMP, "signing", "report_feed.json")
    os.makedirs(os.path.dirname(f), exist_ok=True)
    for x in (f, f + ".sig"):
        if os.path.exists(x):
            os.unlink(x)
    open(f, "wb").write(body)
    _run(["/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-n", RM.FEED_SIG_NAMESPACE, "-f", KEY, f])
    ROUTES[(url or RM.FEED_URL) + ".sig"] = Resp(open(f + ".sig", "rb").read())


pin_to(json.dumps({"format": 99}).encode(), "https://feed.example.org/feed.json")
out = rm3.update_feed(force=True)
ok("a feed of another format (signed): not read, the current map kept, logged", "feed format 99" in out
   and "the current map is kept" in out, out)
ok("…the reason in the map's status (the map written from the snapshot first)",
   "feed format 99" in str(rm3.get()["status"].get("feed_refused")) and os.path.exists(rm3.paths["map"]))
ok("read again within the day: not asked again", "already read" in rm3.update_feed())

print("The command line (pointed at the temporary folder)")
real_file = RM.__file__
RM.__file__ = os.path.join(BASE, "report_map.py")


def cli(*args):
    old = sys.argv
    sys.argv = ["report_map.py", *args]
    buf, code = io.StringIO(), None
    try:
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            RM._cli()
    except SystemExit as e:
        code = e.code
    finally:
        sys.argv = old
    return code, buf.getvalue()


code, out = cli("--snapshot")
snap = json.load(open(os.path.join(BASE, SHIP, "report_map_snapshot.json")))
ok("--snapshot writes the shipped snapshot (no description text), and the summary", code == 0 and f"snapshot: {N} report types" in out
   and snap["events"] == [] and "_about" in snap, out[:200])
FEED = {"format": RM.FEED_FORMAT, "schema_commit": "b" * 40, "built": "2026-11-17", "text_included": False, "facts": FACTS,
        "pages": {U[0]: {"title": "Sample", "hash": "h2"}}, "serial": RM.SHIPPED_FEED_SERIAL + 1,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
ROUTES[RM.FEED_URL] = Resp(json.dumps(FEED).encode(), headers={"ETag": "etag-1"})
pin_to(json.dumps(FEED).encode())
os.environ.pop("REPORT_MAP_FEED_URL", None)


class FakeDB:
    def list_collection_names(self):
        return ["sample_1", "sample_new_one", "files_x", "system.views", "Bad-Name"]

    def __getitem__(self, n):
        return type("Col", (), {"find_one": staticmethod(lambda sort=None: {"_id": 1, "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1"})})()


class FakeClient:
    def __init__(self, **kw):
        self.kw = kw

    def __getitem__(self, name):
        return FakeDB()


import pymongo  # noqa: E402
real_client = pymongo.MongoClient
pymongo.MongoClient = FakeClient
code, out = cli("--update", "--force", "--arrivals")
pymongo.MongoClient = real_client
m = json.load(open(os.path.join(BASE, "data", "report_map.json")))
ok("--update reads the feed: its commit and the number of report types", code == 0 and f"{N} report types" in out and m["status"]["schema_commit"] == "b" * 40, out[:300])
ok("…the feed's ETag kept for the next conditional request", m["status"].get("feed_etag") == "etag-1")
ok("--arrivals: the unknown collection placed from its fields and flagged (files_, system., odd names skipped)",
   "sample_new_one" in out and m["reports"]["sample_new_one"]["in_schema"] is False
   and m["reports"]["sample_new_one"]["platform"] == RM.PLATFORM_COMMS and "files_x" not in m["reports"], out[-400:])
ok("the summary: report types per section, the source, events", "source: updated here" in out and "event:" in out)
ROUTES[RM.FEED_URL] = urllib.error.HTTPError(RM.FEED_URL, 304, "Not Modified", {}, None)
code, out = cli("--update")
ok("--update again the same day: not asked", "already read" in out)
m["status"]["feed_checked"] = "2000-01-01T00:00:00Z"
json.dump(m, open(os.path.join(BASE, "data", "report_map.json"), "w"))
code, out = cli("--update")
ok("--update the next day, feed unchanged (304)", "feed unchanged" in out, out[:200])
code, out = cli("--pin-feed", os.path.join(TMP, "x.json"))
ok("--pin-feed: points to tools/pin_feed.py, pins nothing (exit 2)", code == 2 and "tools/pin_feed.py" in out, out)
code, out = cli("--no-such-option")
ok("an option the installation does not have: a usage error (exit 2)", code == 2)
RM.__file__ = real_file

print("The background loop")
naps = []


class Stop(BaseException):
    pass


def nap(s):
    naps.append(s)
    if len(naps) >= 3:
        raise Stop


RM.time.sleep = nap
os.environ["REPORT_MAP_FETCH"] = "0"
llog = []
first = {"n": 0}


def cols():
    first["n"] += 1
    if first["n"] == 1:
        raise RuntimeError("database away")
    return []


loop_map = RM.ReportMap(BASE, collections=cols, logger=type("L", (), {"warning": lambda self, *a: llog.append(a)})())
try:
    loop_map.loop()
except Stop:
    pass
ok("the loop: waits for the service, an error logged and survived, then every ARRIVALS_EVERY",
   naps == [150, RM.ARRIVALS_EVERY, RM.ARRIVALS_EVERY] and llog and "database away" in str(llog[0]), str(naps))
os.environ.pop("REPORT_MAP_FETCH", None)
def _host(u):
    from urllib.parse import urlsplit
    return (urlsplit(u).hostname or "").lower()


# the host itself, not a substring of the address (CodeQL py/incomplete-url-substring-sanitization, #43)
ALLOWED_HOSTS = ("example.org", "shadowserver.org", "github.com", "githubusercontent.com")
ok("nothing left this computer (every request answered here)",
   all(any(_host(u) == h or _host(u).endswith("." + h) for h in ALLOWED_HOSTS) for u in SEEN), str(sorted({_host(u) for u in SEEN})))

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
