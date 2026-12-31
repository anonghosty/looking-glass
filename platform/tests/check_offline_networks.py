#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The network and country of an address (offline_networks.py) and their weekly download (manage/fetch_offline_names.py),
with small made-up lists, documentation addresses and no network (every connection is refused):
1. the look-up: first and last address of a range, a gap, IPv6 on both halves, IPv4 written as IPv6, nonsense;
2. the lists: broken lines, overlapping ranges, a wrong order, too many bad lines, a formula or a script in a name;
3. the index: missing, half a file, one byte changed, too large; the one in memory stays when a new one is damaged;
4. the download: off unless switched on, the published SHA-256, the size cap, half a list, never as root, the old index
   kept each time, two hosts only, nothing but the fixed addresses asked for, its line in the crontab;
5. a label only: no module but the page's own answer asks for it.
Run from the platform's folder: .venv/bin/python tests/check_offline_networks.py"""
import ast
import atexit
import glob
import hashlib
import importlib.util
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import time
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="lg-networks-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["LG_OFFLINE_NAMES_DIR"] = TMP
os.environ["NETWORK_LISTS"] = "yes"
OUT = []


def refused(self, address):
    OUT.append(address)
    raise OSError("no network in this check")


socket.socket.connect = refused
import offline_networks as NW  # noqa: E402
spec = importlib.util.spec_from_file_location("fetch_offline_names", os.path.join(ROOT, "manage", "fetch_offline_names.py"))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


def why(fn, *a):
    """The sentence fn refuses with, "" when it does not refuse."""
    try:
        fn(*a)
    except (RuntimeError, ValueError, EOFError) as exc:
        return str(exc) or type(exc).__name__
    return ""


FILL = [f"2001:db8:f:{i:x}::,2001:db8:f:{i:x}:ffff:ffff:ffff:ffff" for i in range(400)]     # good lines around the bad ones
NET = ["192.0.2.16,192.0.2.31,64496,Example Hosting", '192.0.2.32,192.0.2.47,64497,"Example ""Two"", Ltd"',
       "198.51.100.0,198.51.100.255,64496,Example Hosting", "2001:db8::,2001:db8:0:1:7fff:ffff:ffff:ffff,64498,Example Six",
       "2001:db8:0:1:8000::,2001:db8:0:1:8000::ff,64499,Example Low"] + [f"{r},64500,Filler" for r in FILL]
COUNTRY = ["192.0.2.0,192.0.2.31,DE", "192.0.2.32,192.0.2.39,", "203.0.113.0,203.0.113.255,ZZ",
           "2001:db8::,2001:db8::ffff,GH"] + [f"{r},FR" for r in FILL]


def index(net=NET, country=COUNTRY, folder=TMP):
    parts = {"net": NW.table("net", net), "country": NW.table("country", country)}
    path = os.path.join(folder, NW.FILE)
    with open(path + ".new", "wb") as f:
        f.writelines(NW.pack(parts, "2026-12-29T04:17:00+00:00"))
    os.replace(path + ".new", path)
    return path


def settled(n):
    """The state once the background reading is over. The state alone does not say so: while a new file is read, the
    one in memory still answers and the state is "ready"."""
    n._next = 0.0
    n.status()                                  # looks at the file, and starts the reading when it changed
    end = time.monotonic() + 20
    while n._reading and time.monotonic() < end:
        time.sleep(0.01)
    return "still reading after 20 s" if n._reading else n.status()["state"]


print("1. the look-up")
n = NW.Networks(TMP)
ok("no file: nothing known, and nothing raised", n.of("192.0.2.20") == ("", "") and n.status()["state"] == "missing", n.status())
PATH = index()
ok("the file is read in the background, no restart", settled(n) == "ready", n.status())
for ip, want in (("192.0.2.16", ("AS64496 Example Hosting", "Germany")), ("192.0.2.31", ("AS64496 Example Hosting", "Germany")),
                 ("192.0.2.15", ("", "Germany")), ("192.0.2.32", ('AS64497 Example "Two", Ltd', "")),
                 ("192.0.2.47", ('AS64497 Example "Two", Ltd', "")), ("192.0.2.48", ("", "")),
                 ("198.51.100.255", ("AS64496 Example Hosting", "")), ("203.0.113.7", ("", "")),
                 ("2001:db8::", ("AS64498 Example Six", "Ghana")), ("2001:db8::1:0", ("AS64498 Example Six", "")),
                 ("2001:db8:0:1:7fff:ffff:ffff:ffff", ("AS64498 Example Six", "")),
                 ("2001:db8:0:1:8000::", ("AS64499 Example Low", "")), ("2001:db8:0:1:8000::ff", ("AS64499 Example Low", "")),
                 ("2001:db8:0:1:8000::100", ("", "")), ("2001:db8:0:2::", ("", "")),
                 ("::ffff:192.0.2.20", ("AS64496 Example Hosting", "Germany")),
                 ("", ("", "")), (None, ("", "")), ("no address", ("", "")), ("192.0.2.300", ("", ""))):
    ok(f"{ip!r}: {want}", n.of(ip) == want, n.of(ip))
ok("a name is kept once", n.held["net"]["names"].count("AS64496 Example Hosting") == 1)
ok("the page's words", NW.words(*n.of("192.0.2.20")) == "AS64496 Example Hosting · Germany (estimated)"
   and NW.words("", "Germany") == "Germany (estimated)" and NW.words(*n.of("192.0.2.48")) == "network not known")
os.environ["NETWORK_LISTS"] = "perhaps"
ok("switched off, or not plainly on: nothing is said, the file stays unread", n.of("192.0.2.20") == ("", "")
   and n.status()["state"] == "off" and n.held is None)
ok("...on only for a plain yes", [v for v in ("yes", "1", " ON ", "true", "no", "0", "", "yes # x") if NW.on({"NETWORK_LISTS": v})]
   == ["yes", "1", " ON ", "true"] and not NW.on({}))
os.environ["NETWORK_LISTS"] = "yes"
ok("...and on again it is read again", settled(n) == "ready" and n.of("192.0.2.20")[0] != "")

print("2. the lists")
three = NW.table("net", NET[:1] + ["192.0.2.40", "192.0.2.32,x,1,A", "<html>"] + NET[1:])
ok("a few broken lines are left out, the rest is used", len(three[4][0]) == 3, three[4])
t = NW.table("net", NET[:2] + ["192.0.2.40,192.0.2.60,64511,Overlap", "192.0.2.0,192.0.2.3,64511,Late"] + NET[2:])
ok("an overlapping range and one out of order are left out", not any("64511" in x for x in t["names"]), t["names"])
ok("...so the starts stay sorted and no range reaches into the next", all(t[4][1][i] < t[4][0][i + 1] for i in range(len(t[4][0]) - 1)))
for label, lines in (("a list in the wrong order", NET[::-1]), ("a page instead of a list", ["<html>", "<p>busy</p>"]),
                     ("one range over everything", ["192.0.2.0,203.0.113.255,64511,All"] + [f"192.0.2.{i},192.0.2.{i},1,A" for i in range(99)])):
    ok(f"{label} is refused whole", "not used" in why(NW.table, "net", lines), why(NW.table, "net", lines))
for bad in ("192.0.2.9,192.0.2.1,64496,Backwards", "192.0.2.1,2001:db8::1,64496,Mixed", "192.0.2.1,192.0.2.2,4294967296,Too high",
            "192.0.2.1,192.0.2.2,-1,Below", "192.0.2.1,192.0.2.2,64496", "192.0.2.1,192.0.2.2,64496," + "A" * 5 + '"',
            "192.0.2.1%eth0,192.0.2.2,64496,Zone"):
    got = NW.table("net", [*(f"{r},64500,Filler" for r in FILL), bad])
    ok(f"left out: {bad[:44]}", not got[4][0], got[4])
got = NW.table("country", [*(f"{r},FR" for r in FILL), "192.0.2.1,192.0.2.2,de", "192.0.2.3,192.0.2.4,DEU"])
ok("a country is two capital letters", not got[4][0] and got["names"] == ["FR"], got["names"])
real_rows, NW.MAX_ROWS = NW.MAX_ROWS, 100
ok("too many rows: refused", "more than 100 rows" in why(NW.table, "net", NET))
NW.MAX_ROWS = real_rows
odd = NW.table("net", ['192.0.2.1,192.0.2.1,64501,"=HYPERLINK(""x"")"', "192.0.2.2,192.0.2.2,64502,<script>alert(1)</script>",
                       "192.0.2.3,192.0.2.3,64503,A\u202eB\x07C\tD", "192.0.2.4,192.0.2.4,64504," + "L" * 400,
                       "192.0.2.5,192.0.2.5,0,Not routed"])["names"]
ok("a formula never stands first in the cell", odd[0] == 'AS64501 =HYPERLINK("x")', odd[0])
ok("no tag is left of a script", odd[1] == "AS64502 scriptalert(1)/script", odd[1])
ok("control and direction characters go, a tab is a space", odd[2] == "AS64503 ABC D", odd[2])
ok("a long name is cut", odd[3] == "AS64504 " + "L" * NW.MAX_NAME)
ok("AS 0 (not announced) gives no name", len(odd) == 4, odd)

print("3. the index")
with open(PATH, "rb") as f:
    whole = f.read()


def put(data):
    with open(PATH + ".new", "wb") as f:
        f.write(data)
    os.replace(PATH + ".new", PATH)


for label, data in (("half a file", whole[:len(whole) // 2]), ("one byte changed", whole[:-3] + b"X" + whole[-2:]),
                    ("something behind it", whole + b"x"), ("another file", b"{}"), ("an empty file", b"")):
    put(data)
    ok(f"{label}: refused", why(NW.load, PATH) != "", why(NW.load, PATH))
    ok("...the one in memory stays", settled(n) == "ready" and n.of("192.0.2.20")[1] == "Germany")
    fresh = NW.Networks(TMP)
    ok("...and after a start the network is not known", settled(fresh) == "damaged" and fresh.of("192.0.2.20") == ("", ""), fresh.status())
put(whole)
real_max, NW.MAX_INDEX = NW.MAX_INDEX, 1000
ok("too large: refused before it is read", why(NW.load, PATH) == "too large")
NW.MAX_INDEX = real_max
ok("a good file again: used", settled(fresh) == "ready" and fresh.of("192.0.2.20")[1] == "Germany")
os.remove(PATH)
ok("taken away: not known", settled(fresh) == "missing" and fresh.of("192.0.2.20") == ("", ""), fresh.status())
ok("an old list is named as old", NW._older("2020-01-01T00:00:00+00:00", NW.OLD_DAYS) and not NW._older(F._now(), NW.OLD_DAYS)
   and not NW._older("", NW.OLD_DAYS))

print("4. the download")
F.MIN_ROWS = 10
events, ASKED, SERVER = [], [], {}
F.audit = lambda by, good, detail: events.append((good, detail))
F.os.geteuid = lambda: 1000


class Answer:
    def __init__(self, url, body):
        self.url, self.body, self.headers = url, io.BytesIO(body), {}

    def geturl(self):
        return self.url

    def read(self, size=-1):
        return self.body.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def answered(req):
    ASKED.append(req)
    return Answer(req.full_url, SERVER[req.full_url])


F._open = answered
NET_URL, COUNTRY_URL = NW.SOURCES["net"], NW.SOURCES["country"]


def serve(net=NET, country=COUNTRY, wrong=False):
    for url, lines in ((NET_URL, net), (COUNTRY_URL, country)):
        body = ("\n".join(lines) + "\n").encode()
        SERVER[url] = body
        SERVER[NW.sum_url(url)] = f"{hashlib.sha256(b'x' if wrong else body).hexdigest()}  {url.rsplit('/', 1)[-1]}\n".encode()


def fetch(*argv):
    ASKED.clear()
    events.clear()
    said = io.StringIO()
    with redirect_stdout(said), redirect_stderr(said):
        rc = F.main(list(argv) or ["--only", "networks", "--force"])
    return rc, said.getvalue()


def now_held():
    with open(PATH, "rb") as f:
        return f.read()


serve()
os.environ["NETWORK_LISTS"] = "no"
rc, said = fetch()
ok("off: nothing asked, and it says how to switch it on", rc == 2 and not ASKED and "NETWORK_LISTS=yes" in said, (rc, said))
real = F.fetch_misp, F.fetch_attack, F.fetch_kev
F.fetch_misp = F.fetch_attack = F.fetch_kev = lambda: {"entries": 1}
rc, said = fetch("--force")
ok("...and the refresh of every source leaves them alone", rc == 0 and not ASKED and "etwork list" not in said, said)
os.environ["NETWORK_LISTS"] = "yes"
rc, said = fetch("--force")
ok("on: they come with the others", rc == 0 and len(ASKED) == 4 and "network lists" in said.splitlines()[-1], said[-300:])
F.fetch_misp, F.fetch_attack, F.fetch_kev = real
ok("the index is there, readable by the service's user and group only", oct(os.stat(PATH).st_mode & 0o777) == "0o640"
   and settled(n) == "ready" and n.of("192.0.2.20") == ("AS64496 Example Hosting", "Germany"))
ok("only the four fixed addresses are asked for, nothing added", {r.full_url for r in ASKED} == set(SERVER)
   and all(r.data is None and set(r.headers) <= {"User-agent", "Accept"} for r in ASKED), [(r.full_url, r.headers) for r in ASKED])
ok("each may be sent on to GitHub's two hosts only, over https", all(
    r.redirect_dict.get("https://release-assets.githubusercontent.com/x", 0) == 0 and r.redirect_dict.get("https://github.com/x", 0) == 0
    and min(r.redirect_dict.get(u, 0) for u in ("https://example.org/x", "http://github.com/x", "https://github.com.example.org/x",
                                                "https://github.com:8443/x", "file:///etc/hostname")) > 100 for r in ASKED))
good = now_held()
rc, said = fetch()
ok("the published sums are the same: the lists are not downloaded again", rc == 0 and [r.full_url for r in ASKED]
   == [NW.sum_url(NET_URL), NW.sum_url(COUNTRY_URL)] and now_held() == good, [r.full_url for r in ASKED])
put(good[:-3] + b"X" + good[-2:])
rc, said = fetch()
ok("...unless the index here is damaged: then it is made again", rc == 0 and len(ASKED) == 4 and NW.whole(PATH), said[-300:])
good = now_held()
rc, said = fetch("--only", "networks")
ok("looked at just now: nothing asked", rc == 0 and not ASKED)
with open(os.path.join(TMP, F.STATE_FILE), encoding="utf-8") as f:
    st = json.load(f)

week = (datetime.now(timezone.utc) - timedelta(days=7) + timedelta(seconds=40)).isoformat(timespec="seconds")
real_copy = F.copy_in_use
F.copy_in_use = lambda fname: {**real_copy(fname), "fetched": week}
st["sources"]["networks"].update(checked=week, fetched=week)
F.save_state(st)
rc, said = fetch("--only", "networks")
F.copy_in_use = real_copy
ok("a download that ended 40 seconds after last week's start does not make this week's job pass over", rc == 0 and len(ASKED) == 2, said)
changed = NET + ["2001:db8:ffff::,2001:db8:ffff::1,64510,New"]
half = NET[:200]
for label, setup, say in (
        ("another SHA-256 than the published one", lambda: serve(changed, wrong=True), "published SHA-256"),
        ("a published sum that is no sum", lambda: SERVER.update({NW.sum_url(NET_URL): b"<html>busy</html>"}), "could not be read"),
        ("half a list", lambda: serve(half), "far fewer"),
        ("no IPv4 at all", lambda: serve(NET[3:]), "far fewer"),
        ("a list of broken lines", lambda: serve(["x,y"] * 500), "cannot be used"),
        ("a list with one end missing", lambda: serve([x.partition(",")[2] for x in NET]), "cannot be used")):
    serve()
    setup()
    rc, said = fetch()
    ok(f"{label}: refused, the old index kept, and said", rc == 1 and now_held() == good and say in said and events and events[0][0] is False
       and "old copy kept" in events[0][1], (rc, said[-300:], events))
serve(changed)
real_list, F.MAX_LIST = F.MAX_LIST, 5000
rc, said = fetch()
ok("too large: refused, the old index kept", rc == 1 and "larger than" in said and now_held() == good, said[-300:])
F.MAX_LIST = real_list
F.os.geteuid = lambda: 0
rc, said = fetch()
ok("as root: nothing asked for, nothing read", rc == 1 and not [r for r in ASKED if r.full_url in NW.SOURCES.values()] and "root" in said
   and now_held() == good, said[-300:])
F.os.geteuid = lambda: 1000
older = n.version()
rc, said = fetch()
ok("the good new list is taken", rc == 0, said[-900:])
ok("...the index is another one", now_held() != good)
state = settled(n)
ok("...it is read", state == "ready", (state, n.problem))
ok("...and it answers", n.of("2001:db8:ffff::1")[0] == "AS64510 New", n.of("2001:db8:ffff::1"))
ok("...and who keeps answers hears of it: another version, and the same one while nothing changes", n.version() != older and n.version() == n.version(), (older, n.version()))
ok("nothing half-written is left", not glob.glob(os.path.join(TMP, "*.tmp")) + glob.glob(os.path.join(TMP, ".lg-dl-*")))
rc, said = fetch("--status")
ok("--status names them", rc == 0 and "networks: on, installed" in said and not ASKED, said)

cron, tools = os.path.join(TMP, "cron.txt"), os.path.join(TMP, "bin")
os.makedirs(tools)
with open(os.path.join(tools, "crontab"), "w", encoding="utf-8") as f:
    f.write(f'#!/bin/sh\ncase "$1" in -l) cat "{cron}" ;; -) cat > "{cron}" ;; esac\n')
os.chmod(os.path.join(tools, "crontab"), 0o755)
os.environ["PATH"] = tools + os.pathsep + os.environ["PATH"]


def scheduled(*argv):
    rc, said = fetch(*argv)
    with open(cron, encoding="utf-8") as f:
        return rc, [x for x in f.read().splitlines() if x]


with open(cron, "w", encoding="utf-8") as f:
    f.write("15 3 * * * /usr/bin/backup-job\n")
rc, lines = scheduled("--only", "networks", "--schedule")
ok("alone: the weekly line fetches these lists only, other jobs stay", rc == 0 and len(lines) == 2 and " --only networks --by schedule" in lines[1], lines)
rc, lines = scheduled("--schedule")
ok("every source: one line, for all of them", rc == 0 and len(lines) == 2 and "--only" not in lines[1], lines)
rc, lines = scheduled("--only", "networks", "--schedule")
ok("...which a later --only networks does not narrow", rc == 0 and len(lines) == 2 and "--only" not in lines[1], lines)

print("5. a label only")
ok("the countries' own list is read", NW._country_names().get("DE") == "Germany" and len(NW._country_names()) > 200, len(NW._country_names()))
here, NW.HERE = NW.HERE, os.path.join(TMP, "no-list")
os.makedirs(os.path.join(NW.HERE, "static", "data", "adm1"))
told = []
NW._no_country_names.cache_clear()
NW.log.addFilter(lambda r: bool(told.append(r.getMessage())))
for what, text in (("missing", None), ("half a file", '{"countries": {"DE"'), ("of another shape", "[]"), ("without a name", '{"countries": {"DE": {}}}')):
    if text is not None:
        with open(os.path.join(NW.HERE, "static", "data", "adm1", "index.json"), "w", encoding="utf-8") as f:
            f.write(text)
    try:
        got = NW._country_names() or NW._country_names()
    except Exception as e:  # noqa: BLE001 - said in the row
        got = repr(e)
    ok(f"...{what}: no country is known, and nothing that asks at the start breaks off", got == {}, got)
NW.log.filters.clear()
ok("...and the log says so, once for each reason however often it is asked", len(told) == 4 and all("no country is known by name" in x for x in told), told)
NW.HERE = here
# who may ask: the switch in Settings (location_data.py: the file's date alone), the page's own answer (activity.py), the region's estimate (it must agree on the country) and the download. A module that locks, allows or grants never does.
MAY = {"activity.py", "offline_regions.py", "location_data.py", "manage/fetch_offline_names.py",
       "outside_sources.py", "visitor_reports.py", "features.py"}      # LG Activity's own parts; the last joins them: the countries' names


def asks(path):
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    return any((isinstance(x, ast.Import) and any(a.name == "offline_networks" for a in x.names))
               or (isinstance(x, ast.ImportFrom) and x.module == "offline_networks") for x in ast.walk(tree))


who = {os.path.relpath(p, ROOT) for folder in ("", "manage", "deploy") for p in glob.glob(os.path.join(ROOT, folder, "*.py")) if asks(p)}
ok("no other module asks for the network or country", who <= MAY and "manage/fetch_offline_names.py" in who, sorted(who - MAY))
said = [os.path.join(ROOT, "offline_networks.py"), os.path.join(ROOT, ".env.example"), os.path.join(os.path.dirname(ROOT), "docs", "CONFIGURATION.md")]
for path in filter(os.path.exists, said):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    ok(f"{os.path.basename(path)}: the lists' licence is said whole, never as public domain alone",
       (NW.LICENCE in text or "LICENCE = (" in text) and "public domain" not in text.lower())
ok("...in the agreed words", NW.LICENCE == "published by its maker under PDDL 1.0; compiled from the registries' data and "
   "operators' geofeeds, which have their own terms", NW.LICENCE)
ok("nothing left this computer", not OUT, OUT[:3])

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
