#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Location data, one switch for DB-IP City Lite and the two network lists (location_switch.py, location_data.py,
location-data.js). No network, no
crontab of this computer, no download: each is a stand-in.
1. who decides: a line a person wrote into .env, else the choice in Settings, else the installer's own line; a damaged choice is no;
2. the download's program: these two files alone, their result in a file of their own, the names' result left as it was; the weekly
   line of one file taken out alone;
3. what Settings shows, and when the service looks by itself;
4. the route: administrators only, never in demo mode, the page's token, a fresh sign-in, the agreement; audited; one
   download at a time and one an hour;
5. the words of the terms come from the two modules; an update names neither the choice nor the download; the service's unit
   lets the download write data/ and reach the makers;
6. the card in Settings, without a browser: what it says before the press, and one request however often it is pressed.
Run from the platform's folder: .venv/bin/python tests/check_location_data.py"""
import ast
import atexit
import gzip
import http.client
import importlib.util
import io
import json
import logging
import os
import shutil
import sys
import tempfile
import time
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]
TMP = tempfile.mkdtemp(prefix="lg-location-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["LG_OFFLINE_NAMES_DIR"] = TMP
SETTINGS = ("NETWORK_LISTS", "REGION_FILE", "LOCATION_DATA_SET_BY")
for name in SETTINGS:
    os.environ.pop(name, None)

import location_data as LD  # noqa: E402
import location_switch as LS  # noqa: E402
import offline_networks as NW  # noqa: E402
import offline_regions as RG  # noqa: E402
import page_harness as H  # noqa: E402
spec = importlib.util.spec_from_file_location("fetch_offline_names", os.path.join(ROOT, "manage", "fetch_offline_names.py"))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


def put(name, text):
    path = os.path.join(TMP, name)
    if text is None:
        if os.path.exists(path):
            os.remove(path)
    else:
        with open(path, "w", encoding="utf-8") as f:
            f.write(text if isinstance(text, str) else json.dumps(text))
    LS.forget()


def got(name):
    with open(os.path.join(TMP, name), encoding="utf-8") as f:
        return json.load(f)


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


print("1. who decides")
BY = {"LOCATION_DATA_SET_BY": "installer"}
for label, kept, env, want in (
        ("nobody chose", None, {}, (False, False)),
        ("chosen in Settings: yes", {"on": True}, {}, (True, True)),
        ("chosen in Settings: no", {"on": False}, {}, (False, False)),
        ("the installer's yes, nothing chosen since", None, {"NETWORK_LISTS": "yes", "REGION_FILE": "yes", **BY}, (True, True)),
        ("the installer's yes, disabled in Settings", {"on": False}, {"NETWORK_LISTS": "yes", "REGION_FILE": "yes", **BY}, (False, False)),
        ("the installer's no, enabled in Settings", {"on": True}, {"NETWORK_LISTS": "no", "REGION_FILE": "no", **BY}, (True, True)),
        ("a person's no in .env wins over Settings", {"on": True}, {"NETWORK_LISTS": "no", "REGION_FILE": "no"}, (False, False)),
        ("a person's yes in .env wins over Settings", {"on": False}, {"NETWORK_LISTS": "yes", "REGION_FILE": "yes"}, (True, True)),
        ("one of the two in .env: the other follows Settings", {"on": True}, {"NETWORK_LISTS": "yes"}, (True, True)),
        ("...and stays off without it", None, {"NETWORK_LISTS": "yes"}, (True, False)),
        ("an unclear value is no yes", None, {"NETWORK_LISTS": "perhaps", "REGION_FILE": "yes # x"}, (False, False)),
        ("a damaged choice is no", "{", {"NETWORK_LISTS": "yes", "REGION_FILE": "yes", **BY}, (False, False)),
        ("a choice of another form is no", ["on"], {}, (False, False)),
        ("...and so is a word in place of true", {"on": "yes"}, {}, (False, False))):
    put(LS.FILE, kept)
    ok(label, (NW.on(env), RG.on(env)) == want, (NW.on(env), RG.on(env)))
put(LS.FILE, {"on": True})
ok("the service's own settings are read the same way, without a restart", NW.on() and RG.on())
put(LS.FILE, None)
ok("...and off again", not NW.on() and not RG.on())

print("2. the download's program")
events, ran = [], []
F.audit = lambda by, good, detail: events.append(("names", good, detail))
F.audit_event = lambda by, event, target, detail: events.append((event, target, detail))


def works(key):
    def fetch():
        ran.append(key)
        return {"entries": 7, "versions": {}}
    return fetch


def breaks(words):
    def fetch():
        raise RuntimeError(words)
    return fetch


REAL_REGIONS, REAL_NETWORKS = F.fetch_regions, F.fetch_networks
F.fetch_misp, F.fetch_attack, F.fetch_kev = works("misp"), works("attack"), works("kev")
F.fetch_networks, F.fetch_regions = works("networks"), works("regions")


def program(*argv):
    events.clear()
    ran.clear()
    said = io.StringIO()
    with redirect_stdout(said), redirect_stderr(said):
        try:
            rc = F.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, said.getvalue()


rc, said = program("--only", "location", "--by", "installer")
ok("off: nothing asked, exit 2, and it says where to switch it on", rc == 2 and not ran and "Settings" in said and RG.AGREEMENT in said, (rc, said))
put(LS.FILE, {"on": True})
put("names_refresh.json", {"ok": False, "message": "made up"})
rc, said = program("--only", "location", "--by", "installer")
ok("on: these two files alone", rc == 0 and ran == ["networks", "regions"], (rc, ran, said))
ok("their result is in a file of their own", {k: v["ok"] for k, v in got(LS.TRIED).items()} == {"networks": True, "regions": True})
ok("...audited under their own name", [e[0] for e in events] == ["location_data_refreshed"], events)
ok("the names' own result stays as it was", got("names_refresh.json") == {"ok": False, "message": "made up"})
F.fetch_regions = breaks("made-up reason")
rc, said = program("--only", "location")
ok("one fails: exit 3, its reason kept, the other's result too", rc == 3 and got(LS.TRIED)["regions"]["message"] == "made-up reason"
   and got(LS.TRIED)["networks"]["ok"] and events[0][0] == "location_data_refresh_failed", (rc, got(LS.TRIED), events))
put(RG.FILE, "the file from before")
F.fetch_regions, F.region_answer, CAPS, RG.CAPS = REAL_REGIONS, lambda: (RG.BASE, io.BytesIO(gzip.compress(b"a text of the far side"))), RG.CAPS, (10_000, 10_000)
rc, said = program("--only", "regions", "--force")
RG.CAPS, why = CAPS, got(LS.TRIED)["regions"]["message"]
with open(os.path.join(TMP, RG.FILE), encoding="utf-8") as f:
    ok("a small made file that is no region file: refused, the file from before is kept", rc == 1 and f.read() == "the file from before", (rc, said))
ok("...the reason in our own words: no path, nothing of the far side", why == "the region file cannot be read: not used", why)
put(RG.FILE, None)
rc, said = program("--only", "names", "--force")
ok("--only names: the other three, and nothing said of these two", rc == 0 and ran == ["misp", "attack", "kev"] and events[0][0] == "names", (rc, ran))
F.fetch_regions = works("regions")
rc, said = program("--force")
ok("the refresh of every source has them too while they are on", rc == 0 and ran == ["misp", "attack", "kev", "networks", "regions"], ran)

cron, tools = os.path.join(TMP, "cron.txt"), os.path.join(TMP, "bin")
os.makedirs(tools)
with open(os.path.join(tools, "crontab"), "w", encoding="utf-8") as f:
    f.write(f'#!/bin/sh\ncase "$1" in -l) cat "{cron}" ;; -) cat > "{cron}" ;; esac\n')
os.chmod(os.path.join(tools, "crontab"), 0o755)
os.environ["PATH"] = tools + os.pathsep + os.environ["PATH"]
put("cron.txt", "15 3 * * * /usr/bin/backup-job\n")


def scheduled(*argv):
    rc, _said = program(*argv)
    with open(cron, encoding="utf-8") as f:
        return rc, [x for x in f.read().splitlines() if x]


rc, lines = scheduled("--only", "location", "--schedule")
ok("--only location --schedule: a line for each, other jobs stay", rc == 0 and len(lines) == 3 and "--only networks" in lines[1] and "--only regions" in lines[2], lines)
rc, lines = scheduled("--only", "regions", "--unschedule")
ok("--only regions --unschedule takes its line alone", rc == 0 and len(lines) == 2 and "--only networks" in lines[1], lines)
rc, lines = scheduled("--schedule")
every = lines
rc, lines = scheduled("--only", "location", "--unschedule")
ok("--only location --unschedule leaves the line of every source", rc == 0 and lines == every and len(lines) == 2 and "--only" not in lines[1], lines)
ok("--unschedule takes that one out", scheduled("--unschedule")[1] == ["15 3 * * * /usr/bin/backup-job"])

FAR, PLACE, ANSWER, OPEN = "<b>a text of the far side</b>", "/made/up/place", F.region_answer, F._open


def fails_with(exc):
    def answer(*_a):
        raise exc
    return answer


F.fetch_networks, F.fetch_regions = REAL_NETWORKS, REAL_REGIONS
WORDS = []
for label, far, near in (("a broken answer and a path", http.client.BadStatusLine(FAR), PermissionError(13, "Permission denied", PLACE)),
                         ("a refusal in its words, a kind of Python's own", urllib.error.URLError(FAR), RecursionError(f"{FAR} {PLACE}")),
                         ("a half answer, a wrong form", http.client.IncompleteRead(FAR.encode()), ValueError(f"{FAR} {PLACE}"))):
    F._open, F.region_answer = fails_with(far), fails_with(near)
    rc, said = program("--only", "location", "--force")
    why = json.dumps(got(LS.TRIED)) + str(events)
    WORDS.append(got(LS.TRIED))
    ok(f"{label}: our own words in the result and the audit log, theirs in the refresh log alone", rc == 1 and "far side" not in why and PLACE not in why and "far side" in said,
       (rc, why, said))
F._open, F.region_answer = OPEN, ANSWER
F.fetch_networks, F.fetch_regions = works("networks"), works("regions")
put(LS.TRIED, None)
with open(os.path.join(ROOT, "manage", "fetch_offline_names.py"), encoding="utf-8") as f:
    program_text = f.read()
IN_WORDS = set()                                         # every name a sentence of ours is built with
for part in ("manage/fetch_offline_names.py", "offline_networks.py", "offline_regions.py"):
    with open(os.path.join(ROOT, part), encoding="utf-8") as f:
        calls = [c for c in ast.walk(ast.parse(f.read())) if isinstance(c, ast.Call) and getattr(c.func, "id", "") == "RuntimeError"]
    ok(f"{part}: its own sentences are found", len(calls) > 1, len(calls))
    IN_WORDS |= {x.id for c in calls for x in ast.walk(c) if isinstance(x, ast.Name)}
ok("our own sentences hold our counts, limits and fixed names alone: no address, path or text of the far side",
   IN_WORDS == {"RuntimeError", "max", "limit", "n", "old", "title", "kind", "name", "bad", "good", "MAX_ROWS"}, sorted(IN_WORDS))
ok("every run waits for the one before it, the weekly line's too", 'FileLock(os.path.join(DATA, "names_refresh.lock"))' in program_text
   and program_text.count(" refresh(") == 2 and program_text.count("in_turn(") == 3, (program_text.count(" refresh("), program_text.count("in_turn(")))

print("3. what Settings shows")


class Child:
    """A download that runs until it is given its end."""
    made = []

    def __init__(self, argv, **more):
        self.argv, self.more, self.rc = argv, more, None
        Child.made.append(self)

    def poll(self):
        return self.rc


LD.subprocess.Popen, REAL = Child, LD.subprocess.Popen
atexit.register(setattr, LD.subprocess, "Popen", REAL)
HEADS = {"networks": {}, "regions": {}}


def head(key):
    def read(_path):
        if not HEADS[key]:
            raise OSError("not there")
        return HEADS[key]
    return read


NW.head, RG.head = head("networks"), head("regions")
place = LD.LocationData(ROOT, "python-stand-in")


def shown(**heads):
    HEADS.update({"networks": {}, "regions": {}, **heads})
    return place.state()


put(LS.TRIED, None)
put(LS.FILE, None)
s = shown()
ok("off", (s["on"], s["state"], s["next"], s["fixed"]) == (False, "off", "", []) and not place.due(time.time()), s)
put(LS.FILE, {"on": True})
s = shown()
ok("on, nothing there, nothing tried: waiting, and the service asks by itself", s["state"] == "waiting" and place.due(time.time()), s)
ok("one download at a time", place.start("Settings") and not place.start("schedule") and len(Child.made) == 1)
child = Child.made[0]
ok("...these files alone, no shell, into data/", child.argv[2:] == ["--only", "location", "--by", "Settings"]
   and child.argv[1] == os.path.join(ROOT, "manage", "fetch_offline_names.py") and child.more["env"]["LG_OFFLINE_NAMES_DIR"] == TMP and "shell" not in child.more, child.argv)
ok("while it runs: downloading", shown()["state"] == "downloading")
child.rc = 1
put(LS.TRIED, {"networks": {"ok": False, "message": "the server could not be reached", "at": ago(0)}, "regions": {"ok": False, "message": "made up", "at": ago(0)}})
s = shown()
ok("it failed: said, with each file's reason in our words", s["state"] == "failed" and "Networks and countries: the server could not be reached." in s["said"], s)
ok("...and not asked again within a day", not place.due(time.time()) and place.due(time.time() + 90000))
child.rc = -15
put(LS.TRIED, None)
ok("stopped half way: said", (shown()["state"], place.state()["said"]) == ("failed", "The download stopped before it was done."))
child.rc = 0
NEW = {"networks": {"fetched": ago(1)}, "regions": {"fetched": ago(1), "date": "2026-12-01"}}
put(LS.TRIED, None)
s = shown(**NEW)
ok("both there: ready, the day of each, and the day it is looked at again at the latest", s["state"] == "ready" and [r["date"] for r in s["rows"]] == ["2026-12-01", ago(1)[:10]]
   and s["next"] == ago(-7)[:10] and not place.due(time.time()), s)
OLD = {"networks": {"fetched": ago(20)}, "regions": {"fetched": ago(20), "date": "2026-12-01"}}
shown(**OLD)
ok("20 days old and no weekly line: the service asks", place.due(time.time()))
put(LS.TRIED, {k: {"ok": True, "message": "", "at": ago(2)} for k in OLD})
ok("...not when it was found up to date 2 days ago", not place.due(time.time()))
put(LS.TRIED, {"regions": {"ok": False, "message": "made up", "at": ago(0)}})
s = shown(**OLD)
ok("a renewal that failed: the old file stays in use, its reason beside it", s["state"] == "ready" and [r["said"] for r in s["rows"]] == ["made up", ""], s)
put(LS.TRIED, "{")
ok("a damaged result: no error", shown(**OLD)["state"] == "ready")
put(LS.TRIED, None)

put(LS.STARTED, None)
os.environ["NETWORK_LISTS"] = "yes"
put(LS.FILE, None)
s = shown(**NEW)
ok("one of the two set in .env: said, and the switch is for the other", not s["on"] and not s["locked"] and s["fixed"] == ["NETWORK_LISTS"] and [r["on"] for r in s["rows"]] == [False, True], s)
put(LS.FILE, {"on": True})
ok("...enabled: both", shown(**NEW)["on"] and not place.state()["locked"])
os.environ["NETWORK_LISTS"] = "no"
s = shown(**NEW)
ok("...a no in .env: the switch is on for the other alone, and can be switched off", s["on"] and not s["locked"] and [r["on"] for r in s["rows"]] == [True, False], s)
os.environ["REGION_FILE"] = "yes"
ok("both in .env: Settings cannot change it, and says so", shown(**NEW)["locked"] and place.state()["fixed"] == ["NETWORK_LISTS", "REGION_FILE"])
for name in SETTINGS:
    os.environ.pop(name, None)

print("4. the route")
from flask import Flask, g  # noqa: E402
app, may, audited = Flask("lg-check"), {"settings": True, "token": True, "fresh": True, "demo": False}, []


class Audit:
    def add(self, event, **more):
        audited.append((event, more))


@app.before_request
def someone():
    g.user = {"user": "lg-test-admin", "perms": ()}


served = LD.install(app, {"base_dir": ROOT, "has_perm": lambda p: may.get(p, False), "csrf_ok": lambda: may["token"], "fresh": lambda: may["fresh"], "audit": Audit(),
                 "public_demo": lambda: may["demo"], "serving": False, "logger": logging.getLogger("lg-check")})
client, URL = app.test_client(), "/api/admin/location-data"


def ask(body=None, url=URL, **change):
    was = dict(may)
    may.update(change)
    audited.clear()
    Child.made.clear()
    r = client.get(url) if body is None else client.post(url, json=body)
    may.update(was)
    return r.status_code, r.get_json(silent=True) or {}


put(LS.FILE, None)
HEADS.update(networks={}, regions={})
YES = {"on": True, "agreed": True}
for label, code, body, url, change in (
        ("no administrator", 403, YES, URL, {"settings": False}), ("the public demo", 403, YES, URL, {"demo": True}),
        ("demo mode", 403, YES, URL + "?demo=1", {}), ("without the page's token", 403, YES, URL, {"token": False}),
        ("an old sign-in", 403, YES, URL, {"fresh": False}), ("without the agreement", 400, {"on": True}, URL, {}),
        ("the agreement as a word", 400, {"on": True, "agreed": "yes"}, URL, {}), ("no switch", 400, {"on": "yes", "agreed": True}, URL, {})):
    rc, d = ask(body, url, **change)
    ok(f"{label}: refused, nothing kept, started or audited", rc == code and d.get("error") and not audited and not Child.made
       and not os.path.exists(os.path.join(TMP, LS.FILE)), (rc, d))
ok("an old sign-in is asked to sign in again", ask(YES, fresh=False)[1].get("reauth") is True)
ok("the state is for administrators, and not for demo mode", ask()[0] == 200 and ask(settings=False)[0] == 403 and ask(demo=True)[0] == 403)
with open(os.path.join(ROOT, "auth.py"), encoding="utf-8") as f:
    roles = next(n.value for n in ast.parse(f.read()).body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "DEFAULT_ROLES")
others = {k.value: [p.value for p in v.elts] for k, v in zip(roles.keys, roles.values) if isinstance(v, ast.List)}
for role, perms in others.items():
    ok(f"the {role} role: refused, to look and to switch", "settings" not in perms and ask(YES, settings="settings" in perms)[0] == 403 and ask(settings="settings" in perms)[0] == 403)
ok("...every role but the administrator's was asked", len(others) >= 6 and "admin" not in others, sorted(others))
put(LS.TRIED, None)
put(LS.STARTED, None)
rc, d = ask(YES)
ok("enabled: kept, audited with the agreement, the download started apart from the request", rc == 200 and d["on"] and d["state"] == "downloading" and got(LS.FILE)["on"] is True
   and [e[0] for e in audited] == ["location_data_changed"] and "agreed" in audited[0][1]["detail"]
   and audited[0][1]["user"] == "lg-test-admin" and len(Child.made) == 1, (rc, d, audited))
ok("who pressed is in the audit log alone, not in the started program's words", "lg-test-" not in " ".join(Child.made[0].argv), Child.made[0].argv)
ok("only its owner may read what is kept, and no name is in it", oct(os.stat(os.path.join(TMP, LS.FILE)).st_mode & 0o777) == "0o600" and set(got(LS.FILE)) == {"on", "at"})
rc, d = ask(YES)
ok("pressed again while it runs: no second download", rc == 200 and not Child.made and d["state"] == "downloading", (rc, d))
served.proc.rc = 1
rc, d = ask(YES)
ok("a second start within the hour: refused, whoever presses, nothing started or audited", rc == 429 and "Try again in" in d["error"] and d["rows"] and not Child.made and not audited, (rc, d))
again = LD.LocationData(ROOT, "python-stand-in")
ok("...also after a restart of the service", again.wait(time.time()) > 3000 and not again.start("Settings"))
put(LS.STARTED, {"at": ago(0.05)})
ok("...after the hour it may be started again", ask(YES)[0] == 200 and len(Child.made) == 1)
served.proc.rc = 1
put(LS.STARTED, None)
put(LS.TRIED, {"regions": {"ok": False, "message": "made up", "at": ago(0)}})
ok("...the weekly line's own attempt counts too", ask(YES)[0] == 429)
place_file = os.path.join(TMP, RG.FILE)
put(RG.FILE, "made up")
rc, d = ask({"on": False})
ok("disabled: off at once, audited, the files stay", rc == 200 and d["state"] == "off" and not NW.on() and not RG.on() and os.path.exists(place_file)
   and "disabled" in audited[0][1]["detail"] and not Child.made, (rc, d, audited))
put(RG.FILE, None)
put(LS.FILE, {"on": True})
for words in WORDS:
    put(LS.TRIED, words)
    rc, d = ask()
    ok("a failed download in the route's answer: our own words", rc == 200 and d["state"] == "failed" and len(d["said"]) > 40 and "far side" not in json.dumps(d) and PLACE not in json.dumps(d), d)
BAD = d
put(LS.TRIED, None)
put(LS.FILE, {"on": False})
for label, env, body, names in (("a person's no in .env", {"NETWORK_LISTS": "no", "REGION_FILE": "no"}, YES, "NETWORK_LISTS and REGION_FILE are set"),
                                ("a person's yes in .env", {"NETWORK_LISTS": "yes", "REGION_FILE": "yes"}, {"on": False}, "NETWORK_LISTS and REGION_FILE are set")):
    os.environ.update(env)
    rc, d = ask(body)
    ok(f"{label}: Settings does not change it and says where it is", rc == 409 and names in d.get("error", "") and not audited, (rc, d))
    for name in env:
        os.environ.pop(name)
os.environ.update(NETWORK_LISTS="yes", REGION_FILE="yes", LOCATION_DATA_SET_BY="installer")
rc, d = ask({"on": False})
ok("the installer's yes is disabled here all the same", rc == 200 and d["state"] == "off" and d["fixed"] == [], (rc, d))
for name in SETTINGS:
    os.environ.pop(name)

print("5. the words, the update, the unit")
text = LD.question()
ok("the question says what, from where, how much, that Yes agrees, and that nothing about visitors is sent", all(x in text for x in (
    "DB-IP City Lite", "download.db-ip.com", "github.com", "about 125 MB", LD.RHYTHM, "Choosing Yes means you agree", "Nothing about your visitors is sent")), text)
ok("the terms are the modules' own words, there and in Settings", all(x in text and x in " ".join(t["text"] for t in ask()[1]["terms"]) for x in (RG.AGREEMENT, NW.LICENCE)))


def code(*rel):
    with open(os.path.join(ROOT, *rel), encoding="utf-8") as f:
        return f.read()


UPDATE = [("platform_update.py",), ("deploy", "update_run.py"), ("deploy", "update.sh")]
named = [(rel[-1], x) for rel in UPDATE for x in (*SETTINGS, "location_", "fetch_offline_names", "offline_networks", "offline_regions") if x in code(*rel)]
ok("an update names neither the choice nor the download", named == [], named)
ok("...the row sees it", [x for x in (*SETTINGS, "fetch_offline_names") if x in "manage/fetch_offline_names.py --force"] == ["fetch_offline_names"])
unit = [ln for ln in code("deploy", "looking-glass.service.template").splitlines() if not ln.startswith("#")]
ok("the service's unit: data/ may be written, no address is closed, its own programs may run", "ReadWritePaths=@PROJECT@/data" in unit
   and not [ln for ln in unit if ln.startswith(("IPAddress", "PrivateNetwork=", "SocketBind"))] and "NoExecPaths=@PROJECT@/data" in unit, unit)

print("6. the card in Settings")
LD.subprocess.Popen = REAL                              # no download from here on; Node is started with the real one
CARD = H.page_src("mp-cards.js") + H.page_src("location-data.js")
if H.NODE:
    put(LS.FILE, None)
    put(LS.TRIED, None)
    HEADS.update(networks={}, regions={})
    served.proc = None
    off = served.state()
    on = {**off, "on": True, "state": "ready", "next": "2027-01-06", "rows": [{**r, "on": True, "there": True, "date": "2026-12-29"} for r in off["rows"]]}
    card, raw = H.run(r"""
const { off, on } = JSON.parse(process.argv[1]), box = document.getElementById("locationData"), out = {}, asked = [], sent = [];
const later = window.setTimeout, tick = () => new Promise((r) => later(r, 5)), says = (t) => () => box.textContent.includes(t);
const until = async (f) => { for (let i = 0; i < 400 && !f(); i++) await tick(); await tick(); };
const press = (name) => { const b = box.querySelectorAll("button").find((x) => x.textContent === name); if (b && !b.disabled) b.click(); return Boolean(b) && !b.disabled; };
let D = off, answered = 0, answer = false, refuse = null, reply = null;
window.setTimeout = (f, ms) => later(f, ms > 1000 ? 1 : ms);
window.LGConfirmList = { ask: async (q) => { asked.push(q); await tick(); answered++; return answer; } };
window.LGLoader.errorText = (e) => e.message;
window.fetch = async (_url, o) => { if (o.method !== "POST") return { ok: true, status: 200, json: async () => D };
  sent.push(JSON.parse(o.body)); await tick(); if (reply) D = reply; return refuse ? { ok: false, status: 429, json: async () => ({ ...D, error: refuse }) } : { ok: true, status: 200, json: async () => D }; };
((fetch, setTimeout) => {""" + CARD + r"""})(window.fetch, window.setTimeout);
(async () => {
  await until(says("Off")); out.before = box.textContent; out.links = box.querySelectorAll("a").map((a) => a.href);
  press("Enable and download"); await until(() => answered === 1); out.no = sent.length; out.question = asked[0];
  answer = true; reply = { ...off, on: true, state: "downloading" };
  const b = box.querySelectorAll("button")[0]; b.click(); b.click(); b.click(); await until(says("Downloading")); out.twice = [asked.length, sent.length, sent[0]];
  out.running = [box.textContent.includes("Downloading"), box.querySelectorAll("button").every((x) => x.disabled)];
  reply = null; D = on; await until(says("is ready")); out.ready = box.textContent;
  D = { ...on, rows: on.rows.map((r) => ({ ...r, said: "made-up reason" })) }; reply = D; refuse = "made-up refusal";
  press("Disable"); await until(says("made-up refusal")); out.off = asked.at(-1); out.refused = box.textContent; out.last = sent.at(-1);
  refuse = null; reply = { ...on, on: true, locked: true, fixed: ["NETWORK_LISTS", "REGION_FILE"] }; press("Disable"); await until(says("wins over"));
  out.fixed = [box.textContent.includes("which wins over this switch: NETWORK_LISTS, REGION_FILE"), box.querySelectorAll("button").length];
  console.log(JSON.stringify(out)); process.exit(0);
})();
""", {"off": off, "on": on})
    card = card or {}
    drawn, more = H.run(r"""
window.fetch = async () => ({ ok: true, status: 200, json: async () => JSON.parse(process.argv[1]) });
((fetch) => {""" + CARD + r"""})(window.fetch);
setTimeout(() => console.log(JSON.stringify(document.getElementById("locationData").textContent)), 100);
""", BAD)
    odd, more2 = H.run(r"""
window.fetch = async () => ({ ok: true, status: 200, json: async () => JSON.parse(process.argv[1]) });
((fetch) => {""" + CARD + r"""})(window.fetch);
setTimeout(() => { const box = document.getElementById("locationData"); console.log(JSON.stringify([box.textContent, box.querySelectorAll("a").map((a) => a.href)])); }, 100);
""", {**off, "terms": [{"text": "made-up terms", "url": "javascript:alert(1)"}, *off["terms"]]})
    ok("terms whose address is no http(s) address stand as text, without a link", isinstance(odd, list) and "made-up terms" in odd[0] and odd[1] == [t["url"] for t in off["terms"]], (odd, more2[-300:]))
    ok("a failed download on the card: Failed, with our own words", isinstance(drawn, str) and "Failed" in drawn and BAD["said"] in drawn and "far side" not in drawn and PLACE not in drawn, (drawn, more[-300:]))
    q = card.get("question") or {}
    ok("before the press: what, from whom, how large, how often, nothing about visitors, and the terms with their links", all(x in card.get("before", "") for x in (
        LD.WHAT, LD.RHYTHM, LD.PRIVATE, RG.AGREEMENT, NW.LICENCE, "Off")) and card.get("links") == [t["url"] for t in LD.terms()], (card.get("before"), raw[-300:]))
    ok("the question says the same, and that yes agrees; it starts on Cancel", q.get("careful") is True and q.get("yes") == "Agree and enable" and q.get("points") == [LD.WHAT, LD.RHYTHM, LD.PRIVATE]
       and RG.AGREEMENT in q.get("text", "") and "You agree" in q["text"], q)
    ok("No sends nothing", card.get("no") == 0, card.get("no"))
    ok("pressed three times: one question, one request, with the agreement", card.get("twice") == [2, 1, {"on": True, "agreed": True}], card.get("twice"))
    ok("while it runs every button is off", card.get("running") == [True, True], card.get("running"))
    ok("done: said by itself, each file with its day", "Location data is ready." in card.get("ready", "") and "DB-IP City Lite, 2026-12-29" in card["ready"] and "By 2027-01-06 at the latest" in card["ready"], card.get("ready"))
    ok("Disable asks first, in red, and says the files stay", (card.get("off") or {}).get("danger") is True and "the files stay" in card["off"]["text"] and card.get("last") == {"on": False}, card.get("off"))
    ok("a refusal is said; a renewal that failed too, with the old file in use", "made-up refusal" in card.get("refused", "") and "Not renewed: made-up reason. The file from before stays in use." in card["refused"], card.get("refused"))
    ok("set in .env: it says that .env wins, and has no button", card.get("fixed") == [True, 0], card.get("fixed"))
else:
    H.no_node(ok, "the card's own script")
    NOT_HERE.append("the card in Settings")
page = code("templates", "settings.html")
where = page.index('id="cardLocation"')
ok("the card is for administrators only, on General", page.rindex('{% if "settings" in lg_perms %}', 0, where) > page.rindex("{% endif %}", 0, where) and page.index('id="tabWorkers"') > where)

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: a maintainer's part: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
