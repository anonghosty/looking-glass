#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The code check ends, and says so when it did not. Throwaway folders with made-up files; no database, no service.

A. A name that is not UTF-8 (a folder's, a file's, a compiled file's, a second name's) is hashed and reported, in plain
   characters, by the check, the audit log, the bell and Security -> Code check; what else is new is found beside it;
   it can be kept or moved like any other. Every other name keeps the fingerprint it had.
B. A check that ends with any error leaves "could not finish" on the page and in the bell, with the time of the last
   whole one; what that one found stays listed; the next whole check takes the words away.
C. A last check older than two days is said, by the page and the bell.
D. The database pipeline's own check: the same three.
E. deploy/verify_install.py and deploy/quarantine_run.py end with such a name there; so do the update's and the
   installer's steps (deploy/stale_files.py, env_backups.py, update_run.py), and every command given moves that file.
F. The audit log: one entry when a check first is not whole, one a day while it goes on, one when it is again.
Run: .venv/bin/python -B tests/check_code_check_finishes.py"""
import hashlib
import importlib.util
import io
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import time

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [PLAT, os.path.join(PLAT, "deploy")]
os.environ.setdefault("LG_QUIET", "1")
from flask import Flask, g  # noqa: E402

import auth  # noqa: E402
import code_integrity as CI  # noqa: E402
import password_policy  # noqa: E402
import stale_files as SF  # noqa: E402
import system_alerts  # noqa: E402
import verify_install as VI  # noqa: E402

checks, fails = 0, []
COULD_NOT = "The daily code check could not run"
ODD = os.fsdecode(b"odd\xff")                  # a name the disk holds that is not UTF-8
PLAIN = "odd\\udcff"
W = tempfile.mkdtemp(prefix="lg-codefin-")
password_policy.check_own_password = lambda *_a: None       # the password has its own rows in check_code_integrity.py


def ok(label, test):
    """One row: test() is true. An error in it is a FAIL with its name, never the end of this test."""
    global checks
    checks += 1
    try:
        got, info = bool(test()), ""
    except Exception as e:                     # noqa: BLE001
        got, info = False, f"  [{type(e).__name__}]"
    if not got:
        fails.append(label)
    print(f"  {'ok  ' if got else 'FAIL'} {label}{info}", flush=True)


def put(root, rel, text="x = 1\n"):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


class Place:
    """One installation: the platform's folder with its release's lists, its audit log, bell and page."""

    def __init__(self, name):
        self.base = os.path.join(W, name, "platform")
        for r in ("app.py", "tools/helper.py", "static/js/app.js"):
            put(self.base, r)
        for f in ("stale_files.py", "verify_install.py", "quarantine_run.py"):
            put(self.base, f"deploy/{f}")
            shutil.copy2(os.path.join(PLAT, "deploy", f), os.path.join(self.base, "deploy", f))
        shutil.copy2(os.path.join(PLAT, "pipeline_link.py"), os.path.join(self.base, "pipeline_link.py"))
        SF.write_list(self.base, history=[])
        os.makedirs(os.path.join(self.base, "data"))
        self.log = os.path.join(self.base, "data", "audit.log")
        self.audit = auth.Audit(self.log)
        app = Flask(name)
        app.logger.disabled = True

        @app.before_request
        def who():
            g.user = {"user": "lg-test-ada", "perms": {"settings"}}
        self.api = CI.install(app, {"base_dir": self.base, "has_perm": lambda p: True, "csrf_ok": lambda: True,
                                    "fresh": lambda: True, "audit": self.audit, "serving": False,
                                    "people_name": lambda u: "Ada Admin", "users": 1, "throttle": 1, "client": 1})
        self.web = app.test_client()

    def check(self, now=None):
        """The check as the daily loop runs it: an error is the loop's to log."""
        try:
            self.api["check"](now)
        except Exception as e:                 # noqa: BLE001
            return e
        return None

    def keys(self):
        return {f["key"] for f in CI.state(self.base).get("findings") or []}

    def bell(self, now=None):
        out = system_alerts.Alerts(self.base, env={})._code_check(now or time.time())
        json.dumps(out, ensure_ascii=False).encode("utf-8")        # what cannot be shown is an error here
        return out

    def said(self, now=None):
        return [a for a in self.bell(now) if a["title"] == COULD_NOT]

    def audited(self):
        return [json.loads(line) for line in text_of(self.log).splitlines()] if os.path.exists(self.log) else []

    def page(self):
        r = self.web.get("/api/admin/code-check")
        json.dumps(r.json, ensure_ascii=False).encode("utf-8")
        return r.json if r.status_code == 200 else {}

    def post(self, what, **body):
        return self.web.post(f"/api/admin/code-check/{what}", json=body)


def text_of(*path):
    with open(os.path.join(*path), encoding="utf-8") as fh:
        return fh.read()


def state_set(p, **kw):
    CI._write_json(os.path.join(p.base, "data", CI.STATE), dict(CI.state(p.base), **kw))


def broken(p, error=None, now=None):
    """A check in which scan() ends with this error (a RuntimeError when none is given)."""
    was = CI.scan
    CI.scan = lambda base: (_ for _ in ()).throw(error or RuntimeError("made up"))
    try:
        return p.check(now)
    finally:
        CI.scan = was


def raises(f, *a):
    try:
        f(*a)
    except Exception:                          # noqa: BLE001
        return True
    return False


def run(*argv):
    env = dict(os.environ, LC_ALL="C.UTF-8", PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8:strict")   # as en_GB.UTF-8
    return subprocess.run(argv, capture_output=True, text=True, errors="replace", env=env, timeout=60, stdin=subprocess.DEVNULL)


try:
    os.environ["PIPELINE_DIR"] = os.path.join(W, "no-pipeline")
    print("A. A name that is not UTF-8")
    p = Place("folder")
    os.mkdir(os.path.join(p.base, ODD))
    ok("an empty folder of such a name: the check ends", lambda: p.check() is None)
    ok("...it is on the list, HIGH, by a hash of the name's own bytes", lambda: [
        (f["high"], f["sha256"]) for f in CI.state(p.base)["findings"]] == [(True, hashlib.sha256(b"folder\0odd\xff/").hexdigest())])
    ok("...the bell names it in plain characters", lambda: any(f"platform/{PLAIN}/" in a["text"] for a in p.bell()))
    ok("...the page too", lambda: [f["key"] for f in p.page()["findings"]] == [f"platform/{PLAIN}/"])
    ok("...and the audit log, once in two checks", lambda: p.check() is None and [
        r["target"] for r in p.audited()] == [f"platform/{PLAIN}/"])
    p = Place("line")
    os.mkdir(os.path.join(p.base, ODD))
    said = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors=sys.__stderr__.errors)      # as the service's own error stream
    p.audit.log = logging.Logger("lg-test-line")
    p.audit.log.addHandler(logging.StreamHandler(said))
    ok("with the service's log beside it: the check ends, the entry is written in plain characters and the log is whole", lambda: (
        p.check() is None and [r["target"] for r in p.audited()] == [f"platform/{PLAIN}/"] and p.audit.chain.verify()["ok"]
        and not p.audit.failing))
    ok("...and the service's line of it is there, in plain characters", lambda: said.flush() is None
       and f"target=platform/{PLAIN}/".encode() in said.buffer.getvalue())
    p = Place("beside")
    os.mkdir(os.path.join(p.base, ODD))
    put(p.base, "zz_new.py")
    p.check()
    ok("a new file beside such a folder is still found", lambda: "platform/zz_new.py" in p.keys())
    ok("...and in the bell", lambda: any("platform/zz_new.py" in a["text"] for a in p.bell()))
    p = Place("names")
    os.mkdir(os.path.join(p.base, "\u00f6rtlich"))
    p.check()
    ok("a folder with any other name keeps the fingerprint it had", lambda: [f["sha256"] for f in CI.state(
        p.base)["findings"]] == [hashlib.sha256(b"folder\0\xc3\xb6rtlich/").hexdigest()])

    p = Place("file")
    odd_file = put(p.base, f"tools/{ODD}.py")
    ok("a file of such a name: the check ends, with its entry in the audit log",
       lambda: p.check() is None and [r["target"] for r in p.audited()] == [f"platform/tools/{PLAIN}.py"])
    ok("...the bell names it", lambda: any(f"tools/{PLAIN}.py" in a["text"] for a in p.bell()))
    asked = {"key": f"platform/tools/{PLAIN}.py", "sha256": SF.sha256_of(odd_file), "password": "x"}
    ok("...the page names it", lambda: [f["key"] for f in p.page()["findings"]] == [asked["key"]])
    ok("...it can be kept with the name the page shows", lambda: p.post("approve", **asked).status_code == 200
       and not p.keys() and [a["key"] for a in p.page()["approved_list"]] == [asked["key"]])
    put(p.base, f"tools/{ODD}.py", "x = 2\n")
    p.check()
    asked["sha256"] = SF.sha256_of(odd_file)
    r = p.post("quarantine", **asked)
    ok("...marked not ours, and the mark taken back", lambda: r.status_code == 200
       and p.post("undo-quarantine", **asked).status_code == 200 and not CI.state(p.base)["decided"])
    p.post("quarantine-all", password="x", files={asked["key"]: asked["sha256"]})
    ok("...marked with all added files", lambda: len(CI.state(p.base)["decided"]) == 1)
    dry = run(sys.executable, os.path.join(p.base, "deploy", "quarantine_run.py"), "--dry-run")
    ok("E. quarantine_run.py --dry-run names it and ends", lambda: dry.returncode == 0 and f"tools/{PLAIN}.py" in dry.stdout)
    look = run(sys.executable, os.path.join(p.base, "deploy", "verify_install.py"), "--part", "platform")
    ok("E. verify_install.py names it, and its result", lambda: look.returncode == 1 and f"tools/{PLAIN}.py" in look.stdout
       and "Result: differences found" in look.stdout)
    moved = run("bash", "-c", (r.json or {}).get("command") or "false")
    ok("E. the command the page gives moves it, with its line in moved.log", lambda: moved.returncode == 0
       and not os.path.exists(odd_file) and f"tools/{PLAIN}.py" in moved.stdout)

    twisted = f"it's \\ \"$HOME\"\n{ODD}.py"
    p = Place("command")
    kept, gone = put(p.base, "tools/kept.py"), put(p.base, f"tools/{twisted}")
    p.check()
    ok("a name with a quote, a backslash, a line break and such a byte: listed", lambda: p.keys() == {
        "platform/tools/kept.py", f"platform/tools/{twisted}"})
    row = next((f for f in p.page().get("findings") or [] if f["key"] != "platform/tools/kept.py"), {})
    r = p.post("quarantine", key=row.get("key"), sha256=row.get("sha256"), password="x")
    moved = run("bash", "-c", (r.json or {}).get("command") or "false")
    there = [os.path.join(d, f) for d, _s, fs in os.walk(os.path.join(p.base, "backups")) for f in fs]
    ok("E. ...the command the page gives, run by bash, moves exactly that file", lambda: moved.returncode == 0
       and not os.path.exists(gone) and os.path.exists(kept) and sorted(map(os.path.basename, there)) == sorted(["moved.log", twisted]))
    ok("E. ...one line in moved.log", lambda: len(text_of(next(x for x in there if x.endswith("moved.log"))).splitlines()) == 1)
    ok("the state is written in plain characters, whatever a name holds", lambda: text_of(
        p.base, "data", CI.STATE).isascii() and "\\udcff" in text_of(p.base, "data", CI.STATE))
    away = ("away.py", "aw\\ay.py", "aw\nay.py")
    p = Place("outside")
    top = os.path.dirname(p.base)
    for name in away:
        put(top, name)
    asked = [x for name in away for x in (os.path.join(top, name), f"../{name}")]
    ok("E. a file outside the folder, by its whole path or by \"../\", with a backslash or a line break too: refused, nothing made", lambda:
       all(os.path.exists(os.path.join(p.base, x)) for x in asked)
       and [VI.quarantine(p.base, "platform", x, out=lambda *_: None) for x in asked] == [VI.NOT_CHECKED] * 6
       and all(os.path.exists(os.path.join(top, name)) for name in away) and not os.path.exists(os.path.join(p.base, "backups")))
    p = Place("kept")
    put(p.base, f"tools/{twisted}")
    p.check()
    ok("...also by a check that ends with an error, the name kept as the disk holds it", lambda: broken(p) is not None
       and CI.state(p.base)["checked"] is False and f"platform/tools/{twisted}" in p.keys())
    p = Place("start")
    put(p.base, f"{ODD}.py")
    start = run(sys.executable, os.path.join(p.base, "deploy", "verify_install.py"), "--part", "platform", "--links-only")
    fix = start.stdout.partition("Move it aside with: ")[2].partition(" ; then")[0]
    ok("E. the start check refuses a file of such a name, and the command it gives moves it", lambda: start.returncode == 4
       and run("bash", "-c", fix).returncode == 0 and not os.path.exists(os.path.join(p.base, f"{ODD}.py")))

    p = Place("compiled")
    put(p.base, f"tools/{ODD}.pyc")
    ok("a compiled file of such a name: the check ends and its list is written", lambda: p.check() is None
       and f"tools/{PLAIN}.pyc" in open(os.path.join(p.base, CI.state(p.base)["compiled_list"]["path"]), encoding="utf-8").read())
    p = Place("second")
    os.link(os.path.join(p.base, "tools", "helper.py"), os.path.join(p.base, "tools", f"{ODD}.txt"))
    ok("a second name of such a kind: the links looked at when the service starts name both", lambda: CI.start_links(p.base) == 2)
    ok("...and the check ends, both listed", lambda: p.check() is None and len(p.keys()) == 2)

    print("E. The update's and the installer's steps")
    p = Place("update")
    SF.write_list(p.base, history=["tools/old.py"])
    put(p.base, "tools/old.py")
    put(p.base, f"tools/{ODD}.py")
    put(p.base, f"tools/{ODD}.pyc")
    old = run(sys.executable, os.path.join(p.base, "deploy", "stale_files.py"), "--part", "platform", "--folder", p.base)
    logs = "".join(text_of(d, f) for d, _s, fs in os.walk(os.path.join(p.base, "backups")) for f in fs if f == "moved.log")
    ok("stale_files.py names the file it leaves and moves the old and the compiled one, each in moved.log", lambda: old.returncode == 0
       and f"tools/{PLAIN}.py" in old.stdout and f"tools/{PLAIN}.pyc\n" in logs and "tools/old.py\n" in logs
       and sorted(os.listdir(os.path.join(p.base, "tools"))) == ["helper.py", f"{ODD}.py"])
    for name in ("one", "two"):
        put(W, f"env/{name}/.env.before-{ODD}", "MONGO_USER=admin\nMONGO_PASSWORD=made-up\n")
    rec = os.path.join(W, "env", "moves.json")
    env = run(sys.executable, os.path.join(PLAT, "deploy", "env_backups.py"), "--record", rec,
              *(os.path.join(W, "env", x) for x in ("one", "two")))
    ok("env_backups.py moves such copies of .env in both folders, and records them for the bell", lambda: env.returncode == 0
       and [m["admin"] for m in json.loads(text_of(rec))["moves"]] == [[f".env.before-{ODD}"]] * 2)
    import update_run as UR  # noqa: E402
    UR.STATE = os.path.join(W, "update", "data", "update")
    step = UR.Run("update")
    ok("update_run.py: a step that prints such a name is read to its end, and logged", lambda: step.cmd(
        ["printf", r"odd\377\nlast\n"]) == (0, "odd\\xff\nlast") and "last" in text_of(UR.STATE, "log.jsonl"))
    p = Place("refused")
    put(p.base, f"{ODD}.py")

    def refused():
        step.finish("failed", UR.refusal_text([("platform", p.base, rel, why) for rel, why in SF.start_refusals(
            p.base, "platform")[0]], "v2026.01.01"))
        said = json.loads(text_of(UR.STATE, "log.jsonl").splitlines()[-1])["msg"]
        fix = said.partition("Move it aside with: ")[2].partition(". The code was not changed")[0]
        return PLAIN in said and run("bash", "-c", fix).returncode == 0 and not os.path.exists(os.path.join(p.base, f"{ODD}.py"))
    ok("...an update refused for such a file says so in its log, and its command moves it", refused)

    print("B. A check that ends with an error")
    p = Place("error")
    put(p.base, "tools/kept.py")
    day = time.time() - 86400
    p.check(day)
    ok("a whole check first: nothing is said", lambda: p.keys() == {"platform/tools/kept.py"} and not p.said()
       and p.page()["checked"])
    ok("any error: the daily loop still gets it, for its log", lambda: broken(p) is not None)
    ok("...the bell says it, with the time of the last whole check", lambda: len(p.said()) == 1
       and "could not finish" in p.said()[0]["text"] and CI._when(day) in p.said()[0]["text"])
    ok("...the page does not show the last result as a check that was done", lambda: p.page()["checked"] is False
       and "could not finish" in p.page()["problem"] and p.page()["at"] == CI._when(day))
    ok("...what the last whole check found stays listed, on the page and in the bell", lambda: [
        f["key"] for f in p.page()["findings"]] == ["platform/tools/kept.py"] and any("tools/kept.py" in a["text"] for a in p.bell()))
    was, CI.scan = CI.scan, lambda base: (_ for _ in ()).throw(KeyError("made up"))
    p.web.application.config["PROPAGATE_EXCEPTIONS"] = False
    r = p.post("run")
    marks = [p.post(w, key="platform/tools/kept.py", sha256=SF.sha256_of(os.path.join(p.base, "tools", "kept.py")),
                    password="x", files={}) for w in ("approve", "quarantine", "quarantine-all", "mark-compiled", "approve-all")]
    CI.scan = was
    ok("\"Check now\" says it too, and brings the list", lambda: r.status_code == 500 and "could not finish" in r.json["error"]
       and r.json["findings"] and r.json["checked"] is False)
    ok("nothing is kept or marked on a check that did not finish", lambda: all(
        m.status_code == 500 and "could not finish" in m.json["error"] for m in marks)
       and not CI.approved(p.base) and not CI.state(p.base).get("decided"))
    ok("the next whole check takes the words away", lambda: p.check() is None and not p.said() and p.page()["checked"]
       and not p.page()["problem"])
    p = Place("first")
    broken(p)
    ok("the very first check ends with an error: said, and that none has finished yet", lambda: len(p.said()) == 1
       and "no check has finished yet" in p.said()[0]["text"])
    state_set(p, at="yesterday", problem="")
    ok("a state the bell cannot read (code_integrity.bell() raises) is said by the bell's own item, not silence", lambda:
       raises(CI.bell, p.base) and [a["key"].partition(":")[0] for a in p.said()] == ["code-integrity-unread"])
    noon = system_alerts.day_start(time.time()) + 43200
    ok("...its time and key stay the same all day; the next day brings a new one, also for who cleared it", lambda: p.said(noon) == p.said(
        noon + 60) and p.said(noon)[0]["at"] == noon - 43200 and p.said(noon)[0]["key"] != p.said(noon + 86400)[0]["key"])
    with open(os.path.join(PLAT, "static", "js", "code-integrity.js"), encoding="utf-8") as fh:
        js = fh.read()
    pressed = js[js.find('api("/api/admin/code-check/run"'):][:500]
    ok("code-integrity.js: \"Check now\" draws the list an unfinished check brings, before its words", lambda:
       -1 < pressed.find("if (e.view) { V = e.view; keepFocus(draw, now); }") < pressed.find("errorText(e, true)"))

    print("F. The audit log")
    p = Place("audited")
    day = system_alerts.day_start(time.time()) + 3600

    def heard():
        return [r["event"] for r in p.audited() if r["event"].startswith("code_integrity_") and "finished" in r["event"]]
    p.check(day)
    ok("a whole check writes none", lambda: not heard())
    os.mkdir(os.path.join(p.base, ODD))
    broken(p, KeyError(f"tools/{ODD}"), day)
    broken(p, KeyError("made up"), day + 60)
    ok("two that end with an error on one day: one entry, with the reason", lambda: heard() == ["code_integrity_unfinished"]
       and "could not finish (KeyError)" in p.audited()[-1]["detail"])
    broken(p, KeyError("made up"), day + 86400)
    ok("...the next day one more", lambda: heard() == ["code_integrity_unfinished"] * 2)
    p.check(day + 2 * 86400)
    p.check(day + 3 * 86400)
    ok("...whole again: one entry, once", lambda: heard() == ["code_integrity_unfinished"] * 2 + ["code_integrity_finished"])
    p = Place("unwritten")
    p.check()
    p.audit.add = lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("made up"))
    put(p.base, "zz_new.py")
    ok("an entry that cannot be written: the check says so on the page and in the bell", lambda: p.check() is not None
       and len(p.said()) == 1 and p.page()["checked"] is False and "could not finish" in p.page()["problem"])
    del p.audit.add
    broken(p)
    ok("...and the next one that fails writes the entry", lambda: heard() == ["code_integrity_unfinished"])

    print("C. A last check that is too old")
    p = Place("old")
    p.check()
    now = time.time()
    CI.STARTED = now - 86400                   # the service has run for a day
    ok("a check of yesterday: nothing is said", lambda: not p.said(now + 30 * 3600))
    state_set(p, at=now - 3 * 86400)
    ok("three days old: the bell says when it was", lambda: len(p.said(now)) == 1 and CI._when(now - 3 * 86400) in p.said(now)[0]["text"])
    ok("...and the page", lambda: p.page()["checked"] is False and "3 days" in p.page()["problem"])
    CI.STARTED = now
    ok("...the bell waits for the check that follows a start", lambda: not p.said(now))
    CI.STARTED = now - 86400

    print("D. The pipeline's own check")
    spec = importlib.util.spec_from_file_location("lg_sf", os.path.join(os.path.dirname(PLAT), "database", "shared_files.py"))
    PF = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(PF)
    # whether the platform's code may be started has its own rows (database/tests/test_shared_files.py, part 8)
    def of_this_place(_pdir, env, rel="deploy/stale_files.py"):
        found = PF.Path(env["PLATFORM_DIR"]) / rel
        return (found if found.is_file() else None), ""
    PF.platform_code = of_this_place
    p = Place("pair")
    pdir = os.path.join(W, "pair", "database")
    for r in ("shadowserver_pipeline.py", "lib.py"):
        put(pdir, r)
    SF.write_list(pdir, history=[])
    os.environ["PIPELINE_DIR"] = pdir
    out = os.path.join(pdir, "shared", "code_check.json")

    def publish():
        PF.export(pdir, os.path.join(W, "pair", "none"), {"PLATFORM_DIR": p.base})
        with open(out, encoding="utf-8") as fh:
            return json.load(fh)
    publish()
    p.check()
    ok("a whole one: checked, nothing said", lambda: CI.state(p.base)["parts"]["database"]["checked"] and not p.said())
    os.mkdir(os.path.join(pdir, ODD))
    put(pdir, "zz_new.py")
    publish()
    p.check()
    ok("a folder of such a name and a new file beside it: both listed", lambda: {os.fsencode(k) for k in p.keys()} == {
        b"database/odd\xff/", b"database/zz_new.py"})
    ok("...its file is written in plain characters", lambda: text_of(out).isascii() and "\\udcff" in text_of(out))
    whole = PF.code_check
    PF.code_check = lambda *_a: (_ for _ in ()).throw(RuntimeError("made up"))
    publish()
    PF.code_check = whole
    p.check()
    ok("any error in it: the platform's bell says that the pipeline's could not finish", lambda: len(p.said()) == 1
       and "database: " in p.said()[0]["text"] and "could not finish" in p.said()[0]["text"])
    ok("F. ...and one entry in the audit log", lambda: [r["detail"][:10] for r in p.audited()
                                                       if r["event"] == "code_integrity_unfinished"] == ["database: "])
    ok("...its part is not shown as checked, and what it had found stays listed", lambda: not CI.state(
        p.base)["parts"]["database"]["checked"] and "database/zz_new.py" in p.keys())
    d = publish()
    p.check()
    ok("the next whole one takes the words away", lambda: d["checked"] and not p.said())
    CI._write_json(out, dict(d, at=int(time.time()) - 3 * 86400))
    p.check()
    ok("one that is three days old is said", lambda: len(p.said()) == 1 and "3 days" in p.said()[0]["text"])
finally:
    shutil.rmtree(os.fsencode(W), ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
