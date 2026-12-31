#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The automatic lock and the alerts of LG Activity, switched from the page (activity_switches.py): the lock only on, the alerts both ways.
1 the file: owner only; a second process and a start see a switch at once; damaged or gone: the last known state, after a start on
2 the settings file wins, and its state stays when its line goes; an installation where nobody switched anything has no file
3 who may: administrators alone, with the page's token, a recent sign-in and the fresh check, never in demo mode; the lock off is
  refused by the server itself; one audit entry each, with the old and the new state; where no limit is set the lock is refused in the
  words the page shows; two administrators at the same moment leave a whole file with both switches
4 the gate and the bell follow at once
5 the bell: alerts that are off after having been on stand in every administrator's bell, with since when and by whom, cannot be cleared,
  stand before everything else, and go when they are on again; who signs in later has it too; nobody else has the line;
  a file that cannot be read after a start: both on, and said every day
In-process, on a temporary copy of the platform with made-up accounts: no server, no database.
Run: .venv/bin/python -B tests/check_activity_switches.py"""
import json
import os
import random
import re
import shutil
import stat
import sys
import tempfile
import threading
import time

from flask import Flask

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-activity-switches")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
import app as A  # noqa: E402
import abuse_gate as G  # noqa: E402
import activity as C  # noqa: E402
import activity_bell as B  # noqa: E402
import activity_switches as W  # noqa: E402
import audit_portal  # noqa: E402
import auth  # noqa: E402
import stepup  # noqa: E402

checks, fails = 0, []
URL, BASE, AGENT = "/api/admin/activity/protection", "https://localhost", "lg-check-activity-switches"
LINE = "sys:activity-alerts-off:"
for _name in W.SETTING.values():                                 # whatever this computer's own settings file says
    os.environ.pop(_name, None)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def store(folder):
    """The switches as another process, or one that just started, sees them."""
    s = W.Store()
    s.open(folder)
    return s


def both(s, env=None):
    return s.on("lock", env or {}), s.on("bell", env or {})


def spoil(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def file():
    print("1. the file")
    tmp = tempfile.mkdtemp(prefix="lg-activity-switches-")
    path = os.path.join(tmp, W.FILE)
    one, two = store(tmp), store(tmp)
    ok("nobody switched anything: both off, no file, nothing to say", both(one) == (False, False) and not one.broken() and one.off_since({}) is None and not os.path.exists(path))
    ok("switched on: the second process has it at its next question", one.set("lock", True, "made-up") and both(two) == (True, False), both(two))
    ok("...and one that starts now", both(store(tmp)) == (True, False))
    ok("the file is the owner's alone", stat.S_IMODE(os.stat(path).st_mode) == 0o600)
    ok("the same again changes nothing", one.set("lock", True, "another") is False and two.kept("lock")["by"] == "made-up")
    ok("the other switch leaves it as it is", two.set("bell", True, "made-up") and both(one) == (True, True))
    good = open(path, encoding="utf-8").read()
    for text in ("{", "[]", '{"lock": {"on": 0, "at": 1, "by": ""}}', '{"lock": {"on": false, "at": NaN, "by": ""}}', '{"lock": {"on": false, "at": 1e300, "by": ""}}', '{"lock": {"on": false}}', '{"lock": {"on": false, "at": 1, "by": 5}}', "7"):
        spoil(path, text)
        fresh = store(tmp)
        ok(f"damaged ({text}): the running service keeps what it knew, one that starts has both on, and each says so", both(one) == both(fresh) == (True, True) and one.broken() and fresh.broken() and fresh.off_since({}) is None, (both(one), both(fresh)))
    spoil(path, good)
    ok("whole again: read again, nothing to say", both(one) == (True, True) and not one.broken())
    one.set("bell", False, "made-up")
    spoil(path, "{")
    ok("damaged after the alerts were switched off: they stay off for the running service", both(one) == (True, False) and one.broken(), both(one))
    os.remove(path)
    ok("gone while the service runs: the same", both(one) == (True, False) and one.broken(), both(one))
    ok("the next switch writes it whole, with both", one.set("bell", True, "made-up") and not one.broken() and both(store(tmp)) == (True, True))
    with open(os.path.join(PLAT, "tests", "check_code_readonly.py"), encoding="utf-8") as f:
        ok("the list of what the service writes names the file, with the one function that writes it", re.search(r'"findings\.py::write_json": [^\n]*data/' + re.escape(W.FILE), f.read()))
    write, W.write_json = W.write_json, lambda *_a: (_ for _ in ()).throw(OSError("made up"))
    try:
        try:
            one.set("bell", False, "made-up")
            said = False
        except OSError:
            said = True
    finally:
        W.write_json = write
    ok("a disk that takes nothing: said, and nothing changed", said and both(one) == (True, True))
    shutil.rmtree(tmp)


def settings_file():
    print("2. the settings file")
    tmp = tempfile.mkdtemp(prefix="lg-activity-switches-")

    def start(**env):
        s = store(tmp)
        s.take_over(env)
        return s
    s = start(ABUSE_LOCK="0", ACTIVITY_BELL="0")
    ok("a new installation with both written as off: no file, no line in the bell", not os.path.exists(s.path) and s.off_since({"ACTIVITY_BELL": "0"}) is None)
    s = start()
    s.set("lock", True, "made-up")
    s.set("bell", True, "made-up")
    off = {"ABUSE_LOCK": "0", "ACTIVITY_BELL": "0"}
    ok("a value there wins over the page, either way", both(s, off) == (False, False) and s.allowed(True, off)[0] == {"lock": [], "bell": []} and all(n in s.allowed(True, off)[1][w] for w, n in W.SETTING.items()), s.allowed(True, off))
    ok("an empty line is no value", both(s, {"ABUSE_LOCK": "", "ACTIVITY_BELL": " "}) == (True, True))
    s = start(**off)
    ok("ABUSE_LOCK=0 and a start: off, and it stays off when the line goes again", both(s) == both(start()) == (False, False), both(s))
    since = s.off_since(off)
    ok("the alerts switched off there after having been on: since that start, and no name", since and since["by"] == "" and abs(since["at"] - time.time()) < 60, since)
    ok("...another start keeps the time", start(**off).off_since(off)["at"] == since["at"])
    ok("then the page may switch again", s.allowed(True, {}) == ({"lock": [True], "bell": [True, False]}, {"lock": W.ON_SERVER, "bell": ""}), s.allowed(True, {}))
    ok("switched on there: on for the page as well, and no line", both(start(ABUSE_LOCK="1", ACTIVITY_BELL="1")) == (True, True) and s.off_since({}) is None)
    spoil(s.path, "{")
    s = start(ABUSE_LOCK="0")
    ok("a damaged file and a value there: written whole again at the start", not s.broken() and both(s) == (False, True), both(s))
    ok("no limit is set: nobody to lock, so the page may not switch it", s.allowed(False, {})[0] == {"lock": [], "bell": [True, False]})
    shutil.rmtree(tmp)


class Asked:
    """The real routes, with one made-up account for each role and a second administrator."""

    def __init__(self, tmp):
        self.roles = lg_inproc.builtin_roles(auth)
        self.prefix = f"lg-test-{random.randint(100000, 999999)}"
        self.cl = lg_inproc.accounts(A, auth, tmp, self.prefix, AGENT, self.roles)
        self.second = self.sign_in("second")
        self.logged = []
        A.AUTH["audit"].add = lambda ev, **k: self.logged.append((ev, k))

    def sign_in(self, short):
        """One more administrator, signed in now. Returns the sign-in name."""
        users, sessions, name = A.AUTH["users"], A.AUTH["sessions"], f"{self.prefix}-{short}"
        with open(users.path, encoding="utf-8") as f:
            d = json.load(f)
        d["users"][name] = {**d["users"][f"{self.prefix}-admin"], "profile": {"full_name": f"Check {short.title()}"}}
        with open(users.path, "w", encoding="utf-8") as f:
            json.dump(d, f)
        users.mtime = None
        shutil.copy(users.path, os.path.join(A.NOTIFS_ALERTS.data, "users.json"))      # where the bell reads the names
        token = sessions.create(name, "127.0.0.1", AGENT)
        c = A.app.test_client()
        c.set_cookie("lg_session", token)
        c.set_cookie("__Host-lg_session", token)
        self.cl[short] = (c, sessions.s[auth._h(token)]["csrf"])
        return name

    def post(self, who, url=URL, token=True, **body):
        head = {"User-Agent": AGENT, **({"X-CSRF-Token": self.cl[who][1]} if token and self.cl[who][1] else {})}
        self.logged.clear()
        r = self.cl[who][0].post(url, base_url=BASE, headers=head, json=body)
        return r.status_code, r.get_json(silent=True) or {}

    def bell(self, who):
        """(the answer's own text, the lines that the alerts are off)."""
        r = self.cl[who][0].get("/api/notifications", base_url=BASE, headers={"User-Agent": AGENT})
        return r.get_data(as_text=True), [i for i in (r.get_json(silent=True) or {}).get("items", []) if i["id"].startswith(LINE)]


def may(asked):
    print("3. who may")
    everybody = [*asked.roles, "signed out"]
    s, said = asked.post("admin", what="lock", to=True)
    ok("an administrator without the fresh check: refused, and the question for it", s == 403 and bool(said.get("stepup")) and both(W.STORE) == (False, False), (s, said))
    stepup.harness_off()
    for role in everybody:
        if role != "admin":
            got = [asked.post(role, what=w, to=to)[0] for w in W.SETTING for to in (True, False)]
            ok(f"{role}: refused, nothing changed, no entry", set(got) <= {302, 401, 403} and both(W.STORE) == (False, False) and not asked.logged, got)
    ok("without the page's token: refused", asked.post("admin", token=False, what="lock", to=True)[0] == 403 and both(W.STORE) == (False, False))
    mine = next(s for s in A.AUTH["sessions"].s.values() if s["user"] == f"{asked.prefix}-admin")
    was = {k: mine[k] for k in ("persist", "created")}
    mine.update(persist=True, created=auth._now() - 13 * 3600)
    s, said = asked.post("admin", what="lock", to=True)
    mine.update(was)
    ok("signed in 13 hours ago: a new sign-in is asked for", s == 403 and said.get("reauth") is True and both(W.STORE) == (False, False), (s, said))
    A.PUBLIC_DEMO, demo = True, A.PUBLIC_DEMO
    try:
        ok("in demo mode: refused", asked.post("admin", what="lock", to=True)[0] == 403 and both(W.STORE) == (False, False))
    finally:
        A.PUBLIC_DEMO = demo
    for body in ({}, {"what": "lock"}, {"what": "lock", "to": 1}, {"what": "lock", "to": "true"}, {"what": "other", "to": True}, {"what": ["lock"], "to": True}):
        ok(f"{body}: 400, nothing changed", asked.post("admin", **body)[0] == 400 and both(W.STORE) == (False, False) and not asked.logged)
    s, said = asked.post("admin", what="lock", to=True)
    ok("the lock on: done, one entry with the old and the new state", s == 200 and said["on"] is True and both(W.STORE) == (True, False)
       and [(e, k["detail"], k["user"]) for e, k in asked.logged] == [("activity_switched", "Automatic lock: off to on", f"{asked.prefix}-admin")], (s, said, asked.logged))
    ok("...the same again: no second entry", asked.post("admin", what="lock", to=True)[0] == 200 and not asked.logged)
    s, said = asked.post("admin", what="lock", to=False)
    ok("the lock off: the server itself refuses it, says where, and that it was asked is an entry", s == 403 and said["error"] == W.ON_SERVER and both(W.STORE) == (True, False) and both(store(os.path.dirname(W.STORE.path))) == (True, False)
       and [(e, k["detail"]) for e, k in asked.logged] == [("activity_switch_refused", "Automatic lock: asked for off, stays on")], (s, said, asked.logged))
    os.environ["ACTIVITY_BELL"] = "0"
    s, said = asked.post("admin", what="bell", to=True)
    del os.environ["ACTIVITY_BELL"]
    ok("a value in the settings file: refused, with that reason", s == 403 and "ACTIVITY_BELL" in said["error"] and both(W.STORE) == (True, False), (s, said))
    ok("the Audit portal has words for both entries, and one is a change by an administrator", all(e in audit_portal.LABEL and audit_portal.TAB_OF.get(e) == "config" for e in ("activity_switched", "activity_switch_refused")) and "activity_switched" in audit_portal.PRIVILEGED)


def no_limit():
    """ABUSE_PER_SECOND=0, as the gate says it: no state at all, or one with 0 a second. The real route in an application of its own."""
    folder, tmp = os.path.dirname(W.STORE.path), tempfile.mkdtemp(prefix="lg-activity-switches-")
    logged, told = [], [None]
    audit = type("Audit", (), {"add": staticmethod(lambda ev, **k: logged.append((ev, k["detail"])))})
    ctx = {"has_perm": lambda _p: True, "csrf_ok": lambda: True, "fresh": lambda: True, "old_session": lambda: "", "public_demo": lambda: False, "audit": audit, "data_dir": tmp, "gate": lambda: told[0]}
    app = Flask("made-up")
    try:
        W.install(app, ctx)
        for told[0] in (None, {"per_second": 0, "lock": False}):
            may_, why = W.offered(ctx)
            r = app.test_client().post(URL, json={"what": "lock", "to": True})
            ok(f"no limit is set (the gate says {told[0]}): the route refuses the lock in the words the page shows, nothing changed", may_["lock"] == [] and r.status_code == 403 and r.get_json()["error"] == why["lock"] == W.NO_LIMIT
               and both(W.STORE) == (False, False) and logged.pop()[0] == "activity_switch_refused", (r.status_code, r.get_data(as_text=True), why))
        told[0] = {"per_second": 50, "lock": False}
        ok("...with a limit both allow it", W.offered(ctx)[0]["lock"] == [True] and app.test_client().post(URL, json={"what": "lock", "to": True}).status_code == 200 and both(W.STORE) == (True, False))
    finally:
        W.STORE.open(folder)
        shutil.rmtree(tmp)


def together(asked):
    """Two administrators press at the same moment, each another switch."""
    folder, tmp, odd = os.path.dirname(W.STORE.path), tempfile.mkdtemp(prefix="lg-activity-switches-"), []
    try:
        for n in range(20):
            here, gate, codes = os.path.join(tmp, str(n)), threading.Barrier(2), {}
            os.makedirs(here)
            W.STORE.open(here)

            def press(who, what, gate=gate, codes=codes):
                gate.wait(20)
                codes[what] = asked.post(who, what=what, to=True)[0]
            both_of = [threading.Thread(target=press, args=x) for x in (("admin", "lock"), ("second", "bell"))]
            for t in both_of:
                t.start()
            for t in both_of:
                t.join(30)
            s = store(here)
            if codes != {"lock": 200, "bell": 200} or both(s) != (True, True) or s.broken() or os.listdir(here) != [W.FILE]:
                odd.append((n, codes, both(s), os.listdir(here)))
        ok("two at the same moment, 20 times: both done, the file whole with both switches, nothing left beside it", not odd, odd)
    finally:
        W.STORE.open(folder)
        shutil.rmtree(tmp)


def follows():
    print("4. the gate and the bell follow")
    gate = G.Gate(None, {"per_second": 1, "burst": 1, "lock_over": 2}, clock=lambda: 200.0)
    for m in range(3):
        for _ in range(3):
            gate.counter.ask("192.0.2.10", 60.0 * m + 1)
    ok("the running gate hands over who went on", gate.state()["lock"] is True and [ip for ip, _s in gate.take()] == ["192.0.2.10"])
    ok("the bell of attack stories is still off", B.on() is False)


def bell(asked):
    print("5. the bell")
    ok("alerts that were never on: no line", all(asked.bell(w)[1] == [] for w in ("admin", "second")))
    ok("switched on: no line either", asked.post("admin", what="bell", to=True)[0] == 200 and B.on() and all(asked.bell(w)[1] == [] for w in ("admin", "second")))
    before = {x["key"] for x in A.NOTIFS_ALERTS.current()}
    s, _said = asked.post("admin", what="bell", to=False)
    ok("switched off: one entry", s == 200 and [(e, k["detail"]) for e, k in asked.logged] == [("activity_switched", "Alerts: on to off")] and not B.on(), asked.logged)
    now = {x["key"] for x in A.NOTIFS_ALERTS.current()}
    ok("no other message of the bell changed by it", len(now - before) == 1 and not before - now, now ^ before)
    for who in ("admin", "second"):
        text, got = asked.bell(who)
        ok(f"{who}: one line, with since when and the display name, never the sign-in name", len(got) == 1 and re.fullmatch(r"LG Activity alerts are off since \d{4}-\d\d-\d\d \d\d:\d\d UTC, switched off by Check Admin", got[0]["title"]) and got[0]["stays"] is True
           and asked.prefix not in text, got)
    first = json.loads(asked.bell("second")[0])["items"][0]
    ok("...it stands before everything else", first["id"].startswith(LINE), first["id"])
    asked.sign_in("third")
    got = asked.bell("third")[1]
    ok("an administrator who signs in only after it was switched off has the same line", [i["title"] for i in got] == [i["title"] for i in asked.bell("admin")[1]] and len(got) == 1, got)
    line = asked.bell("second")[1][0]["id"]
    for body in ({"ids": [line]}, {"all": True}):
        s, said = asked.post("second", "/api/notifications/clear", **body)
        ok(f"cleared by {next(iter(body))}: it is still there, and still counted", s == 200 and said["count"] >= 1 and len(asked.bell("second")[1]) == 1, (s, said))
    ok("...clearing it alone cleared nothing", asked.post("second", "/api/notifications/clear", ids=[line])[1].get("cleared") == 0)
    ok("...nor past the page, in the alerts themselves", A.NOTIFS_ALERTS.clear(asked.second, [line]) == 0 and len(asked.bell("second")[1]) == 1)
    import loader_gate
    busy, loader_gate.busy = loader_gate.busy, lambda: True
    try:
        ok("while report days load it is there too", len(asked.bell("second")[1]) == 1)
        asked.post("second", what="bell", to=True)
        ok("...and gone the moment another administrator switches them on", all(asked.bell(w)[1] == [] for w in ("admin", "second")))
        asked.post("second", what="bell", to=False)
        ok("...off again: back at once, with the other's name", ["Check Second" in asked.bell(w)[1][0]["title"] for w in ("admin", "second")] == [True, True])
    finally:
        loader_gate.busy = busy
    for role in [r for r in asked.roles if r != "admin"] + ["signed out"]:
        text, got = asked.bell(role)
        ok(f"{role}: nothing of it", got == [] and "alerts are off" not in text)
    folder = os.path.dirname(W.STORE.path)
    os.environ["ACTIVITY_BELL"] = "0"
    W.STORE.open(folder)
    W.STORE.take_over()
    ok("after a start, also with 0 in the settings file: the line of who switched them off stays", "Check Second" in asked.bell("admin")[1][0]["title"])
    del os.environ["ACTIVITY_BELL"]
    W.STORE.set("bell", True, asked.second)
    os.environ["ACTIVITY_BELL"] = "0"
    W.STORE.open(folder)
    W.STORE.take_over()
    title = asked.bell("admin")[1][0]["title"]
    ok("switched off in the settings file: the line says so, without a name", title.endswith("switched off in the server's settings file") and " since 2" in title, title)
    del os.environ["ACTIVITY_BELL"]
    ok("switched on again on the page: gone for everybody", asked.post("admin", what="bell", to=True)[0] == 200 and all(asked.bell(w)[1] == [] for w in ("admin", "second")))
    spoil(W.STORE.path, "{")
    text = asked.bell("admin")[0]
    ok("a damaged file: the bell says so, with what holds meanwhile", "switches of LG Activity cannot be read" in text and "the automatic lock is on and the alerts are on" in text and both(W.STORE) == (True, True), text[:300])
    W.STORE.set("bell", False, asked.second)
    spoil(W.STORE.path, "{")
    W.STORE.open(folder)                                         # a start
    now = time.time()
    said = [next((x for x in A.NOTIFS_ALERTS.current(t) if x["key"].startswith("activity-switches:")), None) for t in (now, now + 86400)]
    ok("a start with a file that cannot be read: lock and alerts are on, and the bell says so, each day anew (the user, 2026-12-29)", both(W.STORE) == (True, True) and all(said) and said[0]["key"] != said[1]["key"]
       and all("the automatic lock is on and the alerts are on" in x["text"] for x in said) and asked.bell("second")[1] == [], said)
    ok("...for administrators alone", all("switches of LG Activity" not in asked.bell(r)[0] for r in asked.roles if r != "admin"))


def main():
    tmp = tempfile.mkdtemp(prefix="lg-activity-switches-")
    try:
        file()
        settings_file()
        if "activity" not in A.FEATURES:                         # not joined yet: as features.py will call it
            A.FEATURES["activity"] = C.install(A.app, {**A.FEATURES["visitors"], **{k: A.AUTH[k] for k in ("audit", "csrf_ok", "has_perm", "fresh", "old_session")}, "host_ref": A.host_refs.mark,
                                                       "public_demo": lambda: A.PUBLIC_DEMO, "data_dir": tmp, "names": lambda: A.AUTH["users"].all()})
        W.STORE.open(tmp)
        asked = Asked(tmp)
        may(asked)
        no_limit()
        together(asked)
        follows()
        bell(asked)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


main()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
