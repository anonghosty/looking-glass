#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One e-mail never stops the others, nor the run (2026-12-21):
- an e-mail that cannot be processed is held (a copy in quarantine/mail_auth/), counted and said by the bell, and the
  reports after it are sorted and loaded in the SAME run; the next run does not meet it again;
- a failure that passes (a full disk), or a copy that cannot be written, is tried again next run, never marked finished;
- the log names the message's key and the kind of the error, never its text;
- one command has the held e-mails read again; a message or a connection the mail server drops, a zip packed another way and
  an error while cleaning up never keep the other reports from being loaded; every limit lets more pass than a report needs;
- after 3 held e-mails that Shadowserver validly signed, the rest is left for the next run; nobody else can cause that;
- an e-mail whose sender check did not pass leaves nothing among the attachments, also when it fails half way;
- an attachment that is no zip is fetched again 3 times, then finished; one damaged on the way is loaded once it is whole;
- safe_filename takes any text, and gives every name it took before the same result as before, except a leading dot or
  space and a space at the cut, which it now removes.
Whole runs of main() with a made-up mailbox and folders in a temporary directory: no mailbox, no database, no DNS.
Run: .venv/bin/python tests/test_mail_one_message.py"""
import base64
import collections
import contextlib
import email
import errno
import imaplib
import io
import json
import logging
import multiprocessing
import os
import pickle
import random
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from email import policy
from email.message import EmailMessage
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fuzz_readers as fz  # noqa: E402  (its stand-in for DNS)
import mail_auth  # noqa: E402
import mail_sources as ms  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402

real_checker = mail_auth.Checker
fails, checks = [], 0
HELD = getattr(mail_auth, "HELD_MESSAGE", "held-message.eml")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def attempt(label, fn):
    """Run one group of checks; an exception (the old code has no such function) is a failed check, not the end."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        ok(f"{label}: ran to its end", False, f"{type(exc).__name__}: {exc}"[:200])


def folder():
    return tempfile.TemporaryDirectory(prefix="one-message-")


def zipped(name, text='"timestamp","ip"\n"2026-12-20 00:00:01","192.0.2.1"\n'):
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr(name.replace(".zip", ".csv"), text)
    return z.getvalue()


def mail(name, sender="autoreports@shadowserver.org", first=None, content=None):
    """A report e-mail with one zip of one report CSV; first: another attachment before it; content: instead of the zip."""
    m = EmailMessage()
    m["From"], m["Subject"] = sender, f"report {name}"
    m.set_content("see the attachment")
    if first:
        m.add_attachment(b"x", maintype="application", subtype="octet-stream", filename=first)
    m.add_attachment(zipped(name) if content is None else content(zipped(name)), maintype="application", subtype="zip", filename=name)
    return m.as_bytes()


class Box:
    def __init__(self, msgs):
        self.msgs, self.asked = msgs, []

    def describe(self):
        return "made-up mailbox"

    def list(self, days):
        return [(k, k) for k, _ in self.msgs]

    def fetch(self, items):
        self.asked = [k for k, _ in items]
        yield from ((k, raw) for k, raw in self.msgs if k in self.asked)

    def close(self):
        pass


class Checker:
    """The sender check without DNS: mail From shadowserver.org passes, any other is unsigned; "forged@shadowserver.org" is
    From it, but its signature fails."""
    expect = "shadowserver.org"

    def __init__(self, *a, **k):
        pass

    def check(self, raw):
        head = raw.split(b"\n\n")[0]
        if b"forged@shadowserver.org" in head:
            return {"result": "fail", "reason": "made up", "from_domain": self.expect, "signer": "", "signers": []}
        own = b"autoreports@shadowserver.org" in head
        return {"result": "pass" if own else "none", "reason": "made up", "from_domain": self.expect if own else "sender.example",
                "signer": self.expect if own else "", "signers": [self.expect] if own else []}


class Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, r):
        self.lines.append(r.getMessage())


def run(base, box, mode="log", load=None, requests=lambda *a, **k: None):
    """One whole run (mail, unzip, load). {"raised", "rc", "loaded": the report files there when loading began,
    "errors", "warnings", "log"}. load: instead of only looking at what there is to load; requests: instead of looking for the
    platform's. The platform beside the pipeline is not asked about here: test_shared_files.py has those rows."""
    out = {"raised": None, "rc": None, "loaded": None, "errors": {}, "warnings": {}}
    (base / ".env").write_text(f"DATA_DIR={base}\nMAIL_AUTH={mode}\n", encoding="utf-8")
    seen, real = Lines(), sp.run_problems

    def look(s, _stats):
        out["loaded"] = sorted(p.name for p in s.sorting_dir.rglob("*.csv"))

    def problems(stats):
        out["stats"] = stats
        e, w = real(stats)
        out["errors"], out["warnings"] = {x["key"]: x for x in e}, {x["key"]: x for x in w}
        return e, w
    sp.log.addHandler(seen)
    try:
        with mock.patch.dict(os.environ, {"DATA_DIR": str(base), "MAIL_AUTH": mode, "REPORT_SOURCE": "email"}), \
                mock.patch.object(sp.quarterly_purge, "RUN_LOCK", str(base / ".pipeline.lock")), \
                mock.patch.object(sp.quarterly_purge, "run_safely", lambda *a, **k: {}), \
                mock.patch.multiple(sp.shared_files, folder=lambda *a, **k: None, after_run=lambda *a, **k: None,
                                    platform_code=lambda *a, **k: (None, ""), platform_data=lambda *a, **k: (None, "")), \
                mock.patch.object(sp.web_settings, "write_safely", lambda *a, **k: None), \
                mock.patch.object(sp.worker_settings, "apply_requests", lambda *a, **k: 0), \
                mock.patch.object(sp.worker_settings, "find_platform_data", requests), \
                mock.patch.object(sp, "mongo_tls_rules", lambda *a, **k: True), \
                mock.patch.object(sp, "listed_in_mongo", lambda *a, **k: None), \
                mock.patch.object(sp, "load_into_mongo", load or look), \
                mock.patch.object(sp, "prune_sorted_backup", lambda *a, **k: None), \
                mock.patch.object(sp, "run_problems", problems), \
                mock.patch.object(sp.mail_auth, "Checker", Checker), \
                mock.patch.object(sp.mail_sources, "LEARNED", base / "secrets" / sp.mail_sources.LEARNED_NAME), \
                mock.patch.object(sp.mail_sources, "publish_state", lambda src=None: True), \
                mock.patch.object(sp.mail_sources, "make_source", lambda env=None: box):
            try:
                out["rc"] = sp.main(["--env-file", str(base / ".env")])
            except Exception as exc:  # noqa: BLE001  (what one e-mail did to the run before)
                out["raised"] = type(exc).__name__
    finally:
        sp.log.removeHandler(seen)
    out["log"] = "\n".join(seen.lines)
    return out


BAD, GOOD = "2026-12-20-scan_bad-example-geo.zip", "2026-12-20-scan_good-example-geo.zip"
GOOD_CSV = GOOD.replace(".zip", ".csv")
OWN_TEXT = "text of the e-mail"
real_name, real_write, real_problems = sp.safe_filename, sp.atomic_write, sp.run_problems


def failing(exc):
    """safe_filename raising exc for the bad e-mail's attachment (a stand-in for any failure on one message)."""
    def f(name):
        if "scan_bad" in str(name):
            raise exc
        return real_name(name)
    return f


for mode in ("off", "log", "enforce"):
    for sender in ("autoreports@shadowserver.org", "someone@sender.example"):
        ours = "shadowserver" in sender or mode == "off"
        print(f"An e-mail that cannot be processed, MAIL_AUTH={mode}, from {sender.split('@')[1]}")
        with tempfile.TemporaryDirectory(prefix="one-message-") as d:
            base = Path(d)
            box = Box([("k-bad", mail(BAD, sender)), ("k-good", mail(GOOD))])
            with mock.patch.object(sp, "safe_filename", failing(ValueError(OWN_TEXT))):
                r = run(base, box, mode)
                ok("the run goes on to the end", r["raised"] is None, str(r["raised"]))
                ok("the good report after it is there to load in the same run", r["loaded"] == [GOOD_CSV], str(r["loaded"]))
                where, key = ("errors", "emails_held") if ours else ("warnings", "emails_held_other")
                ok("it is counted and said (the bell)", (r[where].get(key) or {}).get("count") == 1, f"{r['errors']} {r['warnings']}")
                ok("the log names its key and the kind of error, never the error's text",
                   "k-bad" in r["log"] and "ValueError" in r["log"] and OWN_TEXT not in r["log"])
                q = mail_auth.quarantine_dir(base, "k-bad")
                held = q / "files" / HELD
                ok("the whole e-mail is held in quarantine", held.is_file() and held.read_bytes() == box.msgs[0][1])
                meta = json.loads((q / "meta.json").read_text()) if (q / "meta.json").exists() else {}
                ok("its record says why, and holds no text of the error", "could not be processed (ValueError)" in meta.get("reason", "")
                   and OWN_TEXT not in json.dumps(meta) and meta.get("not_ours") is (not ours), str(meta))
                if mode != "off":
                    log = mail_auth.Log(base / ".mail_state.sqlite")
                    row = log.db.execute("SELECT result, action FROM mail_auth WHERE key = 'k-bad'").fetchone()
                    log.close()
                    ok("the Sender check lists it as quarantined", row == ("permerror", "quarantined"), str(row))
                if q.exists():
                    mail_auth.request_release(q, "made up")
                    got = mail_auth.take_releases(base, base / "attachments_backup", [])
                    ok("it is never released as a report", not got and not (base / "attachments_backup" / HELD).exists(), str(got))
                r = run(base, box, mode)
                ok("the next run does not meet it again, and has nothing to say", r["raised"] is None and box.asked == []
                   and not r["errors"] and not r["warnings"], f"{r['raised']} {box.asked} {r['errors']}")

print("The platform's requests are not read: the run's log says why, and the run goes on")
with tempfile.TemporaryDirectory(prefix="one-message-") as d:
    r = run(Path(d), Box([("k-good", mail(GOOD))]), requests=lambda _dir, _env=None, say=None: say("made up") if say else None)
    ok("one line with the reason, and the report is there to load", r["raised"] is None and r["loaded"] == [GOOD_CSV]
       and r["log"].count("requests are not read this run: made up") == 1, f"{r['raised']} {r['loaded']} {r['log'][-300:]}")

print("A failure that passes: tried again, never finished before it is handled")
for label, exc in (("a full disk", OSError(errno.ENOSPC, OWN_TEXT)), ("a disk error", OSError(errno.EIO, OWN_TEXT))):
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        base = Path(d)
        box = Box([("k-bad", mail(BAD)), ("k-good", mail(GOOD))])
        with mock.patch.object(sp, "safe_filename", failing(exc)):
            r = run(base, box)
        ok(f"{label}: the good report is loaded, the other counted as to be tried again", r["raised"] is None
           and r["loaded"] == [GOOD_CSV] and (r["errors"].get("emails_retry") or {}).get("count") == 1, f"{r['raised']} {r['loaded']} {r['errors']}")
        r = run(base, box)
        ok("…the next run fetches only that one and loads its report", box.asked == ["k-bad"]
           and r["loaded"] == sorted([BAD.replace(".zip", ".csv"), GOOD_CSV]) and not r["errors"], f"{box.asked} {r['loaded']} {r['errors']}")

print("The copy cannot be written: not finished, not lost")
with tempfile.TemporaryDirectory(prefix="one-message-") as d:
    base = Path(d)
    box = Box([("k-bad", mail(BAD)), ("k-good", mail(GOOD))])

    def full(path, data):
        if Path(path).name == HELD:
            raise OSError(errno.ENOSPC, OWN_TEXT)
        real_write(path, data)
    with mock.patch.object(sp, "safe_filename", failing(ValueError(OWN_TEXT))):
        with mock.patch.object(sp, "atomic_write", full):
            r = run(base, box)
        ok("the good report is loaded; the other is not held and not marked finished", r["raised"] is None and r["loaded"] == [GOOD_CSV]
           and not (mail_auth.quarantine_dir(base, "k-bad") / "meta.json").exists() and "emails_retry" in r["errors"], str(r["errors"]))
        r = run(base, box)
        ok("…the next run, with room again, holds it", box.asked == ["k-bad"] and "emails_held" in r["errors"]
           and (mail_auth.quarantine_dir(base, "k-bad") / "files" / HELD).is_file(), f"{box.asked} {r['errors']}")

print("Three signed e-mails that cannot be processed: the rest waits for the next run")
SIGNED, FORGED, OTHER = "autoreports@shadowserver.org", "forged@shadowserver.org", "someone@sender.example"
for mode, sender, stops in (("log", SIGNED, True), ("enforce", SIGNED, True), ("log", FORGED, False), ("enforce", FORGED, False),
                            ("log", OTHER, False), ("off", SIGNED, False)):
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        base = Path(d)
        keys = [f"k-bad{i}" for i in range(4)]
        box = Box([(k, mail(BAD, sender)) for k in keys] + [("k-good", mail(GOOD))])
        held = lambda: [k for k in keys if (mail_auth.quarantine_dir(base, k) / "files" / HELD).is_file()]  # noqa: E731
        what = f"MAIL_AUTH={mode}, {sender}"
        with mock.patch.object(sp, "safe_filename", failing(ValueError(OWN_TEXT))):
            r = run(base, box, mode)
            if not stops:
                ok(f"{what}: no stop, all four held, the good report is loaded", r["raised"] is None and held() == keys
                   and r["loaded"] == [GOOD_CSV] and "emails_left" not in r["errors"], f"{r['raised']} {held()} {r['errors']}")
                continue
            left = r["errors"].get("emails_left") or {}
            ok(f"{what}: three held, the other two neither held nor read", r["raised"] is None and held() == keys[:3]
               and r["loaded"] == [], f"{r['raised']} {held()} {r['loaded']}")
            ok("…the log and the bell say so, with the number", left.get("count") == 2 and "next run" in left.get("text", "")
               and "2 e-mail(s) after them were not read" in r["log"], str(r["errors"]))
            r = run(base, box, mode)
            ok("…the next run begins with the first one left, and reaches the good report", box.asked == ["k-bad3", "k-good"]
               and held() == keys and r["loaded"] == [GOOD_CSV] and "emails_left" not in r["errors"], f"{box.asked} {r['errors']}")

print("Held e-mails read again: python3 mail_auth.py again <time>")
LONG_AGO = "2026-01-01"


def again(base, what):
    """(exit code, what it printed) of the command itself."""
    out = io.StringIO()
    with mock.patch.dict(os.environ, {"DATA_DIR": str(base), "USER": "made-up"}), mock.patch.object(sys, "stdout", out):
        rc = mail_auth.main(["mail_auth.py", "again", *what.split()])
    return rc, out.getvalue()


def numbered(i):
    return f"2026-12-20-scan_n{i}-example-geo.zip"


def csvs(*numbers):
    return {numbered(i).replace(".zip", ".csv") for i in numbers}


def failing_for(*numbers):
    """safe_filename raising for the attachments of these e-mails."""
    def f(name):
        if any(f"scan_n{i}-" in str(name) for i in numbers):
            raise ValueError(OWN_TEXT)
        return real_name(name)
    return mock.patch.object(sp, "safe_filename", f)


class Held:
    """Eight held e-mails k0 to k7: six signed ones, a stranger's (k6) and one whose signature fails (k7)."""

    def __init__(self, base):
        self.base = base
        self.box = Box([(f"k{i}", mail(numbered(i))) for i in range(6)] + [("k6", mail(numbered(6), OTHER)), ("k7", mail(numbered(7), FORGED))])
        with failing_for(*range(8)):
            for _ in range(3):                           # HELD_STOP holds three signed ones a run
                run(base, self.box)

    def places(self, key):
        q = mail_auth.quarantine_dir(self.base, key)
        return q, q.parent / "purged" / q.name

    def having(self, name):
        return [f"k{i}" for i in range(8) if any((p / name).exists() for p in self.places(f"k{i}"))]

    def asked(self):
        return self.having("READ_AGAIN")


def read_again_choice():
    with folder() as d:
        h = Held(Path(d))
        ok("six signed e-mails, a stranger's and one with a broken signature are held", len(h.having("files/" + HELD)) == 8)
        taken = [w for w in ("", "all", "7", "0", "*", "yesterday", "2026", "2026-13-01", "2026-12-21T25:00", "20261220", "2999-01-01",
                             "--help", "\u0662\u0660\u0662\u0666-12-21") if again(h.base, w)[0] != 1 or h.asked()]
        ok("no time, a wrong one or one to come is refused, never read as all", not taken, str(taken))
        meta = h.places("k0")[0] / "meta.json"
        meta.write_text(json.dumps({**json.loads(meta.read_text()), "at": "2026-02-01T00:00:00+00:00"}))
        rc, text = again(h.base, "2026-03-01 06:00")
        ok("the signed ones held since then are asked for, the two others left out and counted", rc == 0
           and h.asked() == ["k1", "k2", "k3", "k4", "k5"] and text.startswith("5 e-mail(s)") and "2 left out" in text, f"{h.asked()} {text}")


def read_again_run():
    with folder() as d:
        h = Held(Path(d))
        again(h.base, LONG_AGO)
        h.box.msgs += [("k8", mail(numbered(8))), ("k-good", mail(GOOD))]
        with failing_for(0, 1, 2, 3, 8):                 # four of them still fail, more than HELD_STOP, and a new one too
            r = run(h.base, h.box)
        ok("the next run reads exactly those and the new ones, and does not stop at the ones that still fail",
           h.box.asked == ["k0", "k1", "k2", "k3", "k4", "k5", "k8", "k-good"] and set(r["loaded"]) == csvs(4, 5) | {GOOD_CSV}
           and r["errors"]["emails_held"]["count"] == 5 and "emails_left" not in r["errors"], f"{h.box.asked} {r['loaded']} {r['errors']}")
        ok("…the log says who asked", "asked by command line (made-up)" in r["log"])
        ok("…the copies of those read are gone, the others are held again, and no request is left",
           h.having("files/" + HELD) == ["k0", "k1", "k2", "k3", "k6", "k7"] and not h.asked(), str(h.having("files/" + HELD)))
        run(h.base, h.box)
        ok("…the run after that fetches none of them", h.box.asked == [], str(h.box.asked))


def read_again_later():
    with folder() as d:
        h = Held(Path(d))
        with mock.patch.object(mail_auth, "keep_days", lambda env=None: 10):
            mail_auth.purge_quarantine(h.base, 1, now=sp.dt.datetime.now(sp.dt.timezone.utc) + sp.dt.timedelta(days=5))
        rc, text = again(h.base, LONG_AGO)
        ok("purged copies are asked for too, and counted", rc == 0 and "6 of them: the copy here was purged" in text, text)
        h.box.msgs = h.box.msgs[1:]
        r = run(h.base, h.box)
        ok("…read from the mailbox; the bell counts the one no longer there, which stays asked for", set(r["loaded"]) == csvs(1, 2, 3, 4, 5)
           and r["warnings"]["emails_again_missing"]["count"] == 1 and h.asked() == ["k0"] and not r["errors"], f"{r['warnings']} {r['errors']}")
        rc, text = again(h.base, LONG_AGO)
        ok("…one read since is not taken a second time", text.startswith("1 e-mail(s)") and h.asked() == ["k0"], text)
        old = time.time() - 11 * 86400
        os.utime(h.places("k0")[1] / "READ_AGAIN", (old, old))
        r = run(h.base, h.box)
        ok("…a request ends when it is older than the quarantine keeps", not h.asked() and "emails_again_missing" not in r["warnings"])


def read_again_one():
    keys = ["gmail:g1", "graph:id:m1", "imap:7:1"]
    with folder() as d:
        base, box = Path(d), Box([(k, mail(numbered(i))) for i, k in enumerate(keys)])
        with failing_for(0, 1, 2):
            run(base, box, "off")
        rc, text = again(base, LONG_AGO)
        ok("MAIL_AUTH=off: nothing says who sent them, so all are left out and counted", text.startswith("0 e-mail(s)") and "3 left out" in text, text)
        for k in keys:
            again(base, mail_auth.quarantine_dir(base, k).name)
        r = run(base, box, "off")
        ok("…by its folder's name each is read again, whichever provider its key is of", box.asked == keys
           and set(r["loaded"]) == csvs(0, 1, 2), f"{box.asked} {r['loaded']}")
        ok("…and not a second time", again(base, mail_auth.quarantine_dir(base, keys[0]).name)[0] == 1)


for group in (read_again_choice, read_again_run, read_again_later, read_again_one):
    attempt(group.__name__, group)

print("The sender check did not pass, and the error comes half way: nothing among the attachments")
for mode, sender in (("log", OTHER), ("enforce", OTHER), ("enforce", FORGED)):
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        base = Path(d)
        with mock.patch.object(sp, "safe_filename", failing(ValueError(OWN_TEXT))):
            r = run(base, Box([("k-bad", mail(BAD, sender, first="first.csv"))]), mode)
        there = [p.name for p in (base / "attachments_backup").rglob("*") if p.is_file()]
        ok(f"MAIL_AUTH={mode}, {sender}: its first attachment is in quarantine only", r["raised"] is None and there == []
           and (mail_auth.quarantine_dir(base, "k-bad") / "files" / "first.csv").is_file(), f"{r['raised']} {there}")

print("An attachment that cannot be unpacked: fetched again a few times, never for ever")
AGAIN = sp.mail_sources.MailState.REFETCH_MAX


def damaged(z):
    """The zip with six bytes of its compressed data changed (its listing is sound)."""
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(z)) as f, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as g:
        name = f.namelist()[0]
        g.writestr(name, f.read(name))
    raw, at = bytearray(out.getvalue()), 30 + len(name)
    raw[at:at + 6] = b"\xff" * 6
    return bytes(raw)


for label, content in (("no zip at all", lambda z: b"x"), ("a zip with damaged data", damaged)):
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        base = Path(d)
        box = Box([("k-bad", mail(BAD, content=content)), ("k-good", mail(GOOD))])
        asked, said = [], []
        for _ in range(AGAIN + 3):
            r = run(base, box)
            asked.append("k-bad" in box.asked)
            said.append("zips_bad_deleted" in r["errors"])
        want = [True] * (AGAIN + 1) + [False] * 2
        ok(f"{label}: fetched once and {AGAIN} times again, each time said, then finished", asked == want == said, f"{asked} {said}")
        ok("…and then only said by name, as given up", set(r["errors"]) == {"zips_given_up"} and BAD in r["errors"]["zips_given_up"]["text"]
           and r["loaded"] == [GOOD_CSV], f"{r['errors']} {r['loaded']}")
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        base = Path(d)
        run(base, Box([("k-bad", mail(BAD, content=content))]))
        box = Box([("k-bad", mail(BAD))])
        r = run(base, box)
        ok("…when it arrives whole the next time, its report is loaded", box.asked == ["k-bad"] and not r["errors"]
           and r["loaded"] == [BAD.replace(".zip", ".csv")], f"{box.asked} {r['errors']} {r['loaded']}")

print("A stop asked for from outside still stops the run (only failures are caught)")
with tempfile.TemporaryDirectory(prefix="one-message-") as d:
    try:
        with mock.patch.object(sp, "safe_filename", failing(KeyboardInterrupt())):
            run(Path(d), Box([("k-bad", mail(BAD)), ("k-good", mail(GOOD))]))
        stopped = False
    except KeyboardInterrupt:
        stopped = True
    ok("KeyboardInterrupt is not swallowed", stopped)

print("safe_filename takes any text")


def before(name):
    """safe_filename as it was before 2026-12-21, for the comparison."""
    name = str(name or "").replace("\x00", "").replace("\\", "/").rsplit("/", 1)[-1]
    name = sp._FILENAME_BAD.sub("_", name).strip().lstrip(".").strip()
    if len(name) > sp.FILENAME_MAX or len(name.encode("utf-8")) > 240:
        stem, dot, ext = name.rpartition(".")
        ext = (dot + ext) if dot and stem and len(ext) <= 10 else ""
        stem = name[: len(name) - len(ext)]
        while stem and (len(stem) + len(ext) > sp.FILENAME_MAX or len((stem + ext).encode("utf-8")) > 240):
            stem = stem[:-1]
        name = stem + ext
    return "" if name in ("", ".", "..") else name


rnd = random.Random(20261221)
PLAIN = list("abcXYZ019-_. ") + ["/", "\\", "\u00e9", "\u4e2d", "\U0001f600", "\u202e", "\x00", "\n", "<", '"', "..", ".csv", ".zip"]
HALF = ["\ud800", "\udbff", "\udc00", "\udfff"]
MARKS = "<>\"'\n\u202e"                   # what the cleaning replaces: none may be in a result
same = other = raised = bad = wrong = 0
for i in range(20000):
    pool = PLAIN + (HALF if i % 2 else [])
    s = "".join(rnd.choice(pool) for _ in range(rnd.choice((0, 1, 3, 12, 60, 190, 205, 260, 600))))
    try:
        new = sp.safe_filename(s)
        new.encode("utf-8")
        bad += len(new) > sp.FILENAME_MAX or len(new.encode("utf-8")) > 240 or bool(re.search(r"[/\\\x00\ud800-\udfff]", new)) or new[:1] == "." \
            or new != new.strip() or any(c in new for c in MARKS) or sp.safe_filename(new) != new
    except Exception:  # noqa: BLE001
        raised += 1
        continue
    try:
        old = before(s)
        old.encode("utf-8")
    except UnicodeEncodeError:
        continue
    if old[:1] == "." or old != old.strip():             # not a clean name before: a leading dot, a space at the cut
        wrong += 1
        continue
    same, other = same + (old == new), other + (old != new)
ok("20,000 made-up names: none raises", raised == 0, str(raised))
ok("…each is within the limits, a plain name that can be written, and cleaning it again changes nothing", bad == 0, str(bad))
ok("…every name that was clean before gives the same result", other == 0 and same > 9000, f"{same} the same, {other} not, "
   f"{wrong} not clean before")
ok("dots and spaces before a name are removed in any order",
   [sp.safe_filename(s) for s in (". .a", ".. . .. a.zip", " . ", "/. ./. .b.csv", ".\u00a0.c")] == ["a", "a.zip", "", "b.csv", "c"])
ok("only characters that cannot be written: a plain name", re.fullmatch(r"_+", sp.safe_filename("\ud800" * 500) if not raised else ""))


def best_of_five(name):
    """(the cleaned name, the shortest time): a slow pattern is slow every time, a pause of a busy computer is not"""
    times = []
    for _ in range(5):
        t0 = time.perf_counter()
        cleaned = sp.safe_filename(name)
        times.append(time.perf_counter() - t0)
    return cleaned, min(times)


long, took = best_of_five("x" * 100000 + ".csv")
ok("a very long name is cut at once, its extension kept", long == "x" * 196 + ".csv" and took < 0.05, f"{took:.3f} s")
short, took = best_of_five(". " * 100000 + "a")
ok("…also one of dots and spaces only", short == "a" and took < 0.2, f"{took:.3f} s")

print("Gmail and Microsoft: a message the service does not hand over never stops the others")


class Resp:
    def __init__(self, status=200, body=None, content=b""):
        self.status_code, self.body, self.content, self.headers = status, body, content, {}

    def json(self):
        if self.body is None:
            raise ValueError("no JSON")
        return self.body


def source(kind, answers):
    """A Gmail or Microsoft source whose messages are answered from `answers` {id: status, bytes or None (no message)}."""
    src = object.__new__(ms.GmailSource if kind == "gmail" else ms.GraphSource)
    src.user = src.mailbox = "csirt@example.org"
    src.label = src.folder = "inbox"
    src._auth = lambda: "token"

    class Http:
        def call(self, method, url, what, **kw):
            a = answers[url.split("/messages/")[1].split("/")[0]]
            if isinstance(a, int):
                return Resp(a, {})
            if kind == "gmail":
                return Resp(200, {"raw": base64.urlsafe_b64encode(a).decode().rstrip("=")} if a is not None else {})
            return Resp(200, content=a)
    src.http = Http()
    return src


def fetched(src, ids):
    try:
        return [k for k, _ in src.fetch([(i, i) for i in ids])], getattr(src, "failed", None), getattr(src, "gone", None)
    except Exception as exc:  # noqa: BLE001
        return type(exc).__name__, None, None


for kind in ("gmail", "microsoft"):
    r = fetched(source(kind, {"a": b"A", "b": 500, "c": b"C", "d": 404, "e": b"E"}), "abcde")
    ok(f"{kind}: one refused, one deleted: the others are read, each counted", r == (["a", "c", "e"], 1, 1), str(r))
    r = fetched(source(kind, {i: 403 for i in "abcdefg"}), "abcdefg")
    ok(f"{kind}: the service refuses every message: the source fails, as before", r[0] == "MailSourceError", str(r))
    r = fetched(source(kind, {"a": b"A", **{i: 500 for i in "bcdefgh"}}), "abcdefgh")
    ok(f"{kind}: five in a row after a good one: it stops, all the others counted", r == (["a"], 7, 0), str(r))
r = fetched(source("gmail", {"a": None, "b": b"B"}), "ab")
ok("gmail: an answer without a message is counted, the next is read", r == (["b"], 1, 0), str(r))

print("What one e-mail may ask for is bounded: over a limit it is held, the others are read")


def bounded(label, raw):
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        r = run(Path(d), Box([("k-bad", raw)]), "log")
        ok(f"{label}, not from Shadowserver: held, a warning, not a failed run", r["raised"] is None and not r["errors"]
           and "emails_held_other" in r["warnings"], f"{r['raised']} {r['errors']} {r['warnings']}")
    with tempfile.TemporaryDirectory(prefix="one-message-") as d:
        base = Path(d)
        t0 = time.perf_counter()
        r = run(base, Box([("k-bad", raw), ("k-good", mail(GOOD))]), "off")
        took = time.perf_counter() - t0
        on_disk = sum(p.stat().st_size for p in base.rglob("*") if p.is_file())
        ok(f"{label}: held and counted, the good report is loaded", r["raised"] is None and r["loaded"] == [GOOD_CSV]
           and "MessageOverLimit" in r["log"] and "emails_held" in r["errors"]
           and (mail_auth.quarantine_dir(base, "k-bad") / "files" / HELD).is_file(), f"{r['raised']} {r['loaded']} {r['errors']}")
        ok("…in little time and disk", took < 10 and on_disk < 12 * len(raw) + 2 ** 20, f"{took:.1f} s, {on_disk} bytes for {len(raw)}")


LIM = {k: getattr(sp, k, v) for k, v in (("HEADER_MAX", 10000), ("MAIL_PARTS_MAX", 10000), ("MAIL_NESTED_MAX", 100), ("MAIL_FILES_MAX", 500))}
MIX = b"From: a@sender.example\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
bounded("many parts", MIX + b"--b\r\n\r\nx\r\n" * (LIM["MAIL_PARTS_MAX"] + 1) + b"--b--\r\n")
bounded("many attachments", MIX + b"".join(b"--b\r\nContent-Disposition: attachment; filename=%d.txt\r\n\r\nx\r\n" % i
                                           for i in range(LIM["MAIL_FILES_MAX"] + 1)) + b"--b--\r\n")
inside = lambda n: b"From: a@sender.example\r\n" + b"".join(  # noqa: E731
    b"Content-Type: message/rfc822\r\nContent-Disposition: attachment; filename=%d.eml\r\n\r\n" % i for i in range(n))
TEXT = b"Subject: x\r\n\r\n" + (b"a" * 76 + b"\r\n") * 2000
bounded("an e-mail inside an e-mail, many times", inside(LIM["MAIL_NESTED_MAX"] + 1) + TEXT)
bounded("…fewer times, but each saved whole", inside(20) + TEXT)
ok("a value longer than a header ever is is read to its limit, at once",
   len(sp._header_text("=?utf-8?q?a?= " * 20000 if hasattr(sp, "HEADER_MAX") else "x" * 20000)) <= LIM["HEADER_MAX"])
with tempfile.TemporaryDirectory(prefix="one-message-") as d:
    fwd = EmailMessage()
    fwd["From"], fwd["Subject"] = "csirt@example.org", "Fwd: report"
    fwd.set_content("forwarded by hand")
    fwd.add_attachment(email.message_from_bytes(mail(GOOD), policy=policy.default), filename="report.eml")
    r = run(Path(d), Box([("k-fwd", fwd.as_bytes())]), "off")
    ok("a report forwarded by hand (an e-mail in an e-mail, one zip) is read as before", r["loaded"] == [GOOD_CSV]
       and not r["errors"], f"{r['raised']} {r['loaded']} {r['errors']}")

bounded("many parts, their lines ended another way", (MIX + b"--b\r\n\r\nx\r\n" * (LIM["MAIL_PARTS_MAX"] + 1)).replace(b"\r\n", b"\r"))
bounded("a very long header", b"From: a@sender.example\r\n" + b"X-Made-Up: x\r\n" * 20000 + b"\r\nx")
bounded("a very long type of a part", MIX + b"--b\r\nContent-Type: text/plain; " + b"a=b;" * LIM["HEADER_MAX"] + b"\r\n\r\nx\r\n--b--\r\n")


def genuine_mail_passes():
    """Mail that brings much more than a Shadowserver e-mail does, and is within every limit."""
    many = EmailMessage()
    many["From"], many["Subject"] = "csirt@example.org", "Fwd: 300 reports"
    many.set_content("forwarded by hand")
    for i in range(300):
        many.add_attachment(email.message_from_bytes(mail(numbered(i)), policy=policy.default), filename=f"report{i}.eml")
    words = EmailMessage()
    words["From"], words["Subject"] = "autoreports@shadowserver.org", "a report as plain text"
    words.set_content("see the attachment")
    words.add_attachment('"timestamp","ip","type"\n' + '"2026-12-20 00:00:01","192.0.2.1","multipart/mixed; message/rfc822"\n' * 5000,
                         filename=GOOD_CSV, cte="8bit")
    parts = EmailMessage()
    parts["From"], parts["Subject"] = "autoreports@shadowserver.org", "a report beside lines of dashes"
    parts.set_content("\n".join(["-- "] * (LIM["MAIL_PARTS_MAX"] - 10)))
    parts.add_attachment(zipped(GOOD), maintype="application", subtype="zip", filename=GOOD)
    for label, m, want in (("300 reports forwarded in one e-mail", many, csvs(*range(300))),
                           ("a report as text whose rows hold the words of a mail type", words, {GOOD_CSV}),
                           ("a text with nearly the most lines that can begin a part", parts, {GOOD_CSV})):
        with folder() as d:
            r = run(Path(d), Box([("k", m.as_bytes())]), "off")
            ok(f"{label}: each is loaded", set(r["loaded"]) == want and not r["errors"], f"{len(r['loaded'])} {r['errors']}")


attempt("genuine_mail_passes", genuine_mail_passes)

print("A report file with more columns than any report has")
with tempfile.TemporaryDirectory(prefix="one-message-") as d:
    most = getattr(sp, "CSV_COLUMNS_MAX", 2000)

    def read(n):
        p = Path(d) / f"{n}.csv"
        p.write_text("timestamp," + ",".join(f"c{i}" for i in range(n - 1)) + "\n2026-12-20 00:00:01,1\n", encoding="utf-8")
        try:
            return len(list(sp.iter_csv_docs(str(p), p.name, "scan_x")))
        except Exception as exc:  # noqa: BLE001
            return type(exc).__name__
    ok("at the limit it is read as before, over it nothing of it is", (read(most), read(most + 1)) == (1, "TooManyColumns"),
       f"{read(most)} {read(most + 1)}")
    e, _ = real_problems(sp.Counter(files_too_wide=1, too_wide_names=["scan_x/a.csv"]))
    ok("…it is counted and named by the bell", any(x["key"] == "files_too_wide" and "scan_x/a.csv" in x["text"] for x in e), str(e))

print("A zip whose listing holds a name that cannot be read: set aside, never tried for ever")
with tempfile.TemporaryDirectory(prefix="one-message-") as d:
    base = Path(d)
    (base / "un").mkdir()
    (base / "so").mkdir()
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("\u00e9.csv", "x")                        # stored as UTF-8: two bytes, made invalid below
    p = base / "name.zip"
    p.write_bytes(z.getvalue().replace("\u00e9".encode(), b"\xff\xff"))
    got = sp._extract_zip(p, base / "un", base / "so")
    ok("moved to quarantine with its reason", got[0] == "zips_refused" and "cannot be read" in got[1][0] and not p.exists()
       and (base / "quarantine" / "name.zip").is_file(), str(got))


def zip_methods():
    """A zip packed any way but stored or deflate is set aside before anything of it is unpacked."""
    for method, taken in ((zipfile.ZIP_STORED, True), (zipfile.ZIP_DEFLATED, True), (zipfile.ZIP_BZIP2, False), (zipfile.ZIP_LZMA, False)):
        def repacked(z, how=method):
            out = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(z)) as f, zipfile.ZipFile(out, "w", how) as g:
                for n in f.namelist():
                    g.writestr(n, f.read(n))
            return out.getvalue()
        with folder() as d:
            base, box = Path(d), Box([("k-bad", mail(BAD, content=repacked)), ("k-good", mail(GOOD))])
            r = run(base, box)
            if taken:
                ok(f"method {method}: unpacked as before", r["loaded"] == sorted([BAD.replace(".zip", ".csv"), GOOD_CSV]), str(r["loaded"]))
                continue
            ok(f"method {method}: kept in quarantine with its reason, counted, the good report is loaded", r["loaded"] == [GOOD_CSV]
               and "zips_refused" in r["errors"] and "packed in a way" in (base / "quarantine" / (BAD + ".reason.txt")).read_text(), str(r["errors"]))
            r = run(base, box)
            ok("…and not tried again", not r["errors"] and box.asked == [], str(r["errors"]))


print("Zips packed in another way")
attempt("zip_methods", zip_methods)


class ImapServer:
    """A made-up IMAP server: messages {uid: raw}, and what it does when a FETCH names one of `bad`."""

    def __init__(self, raws, bad, how):
        self.raws, self.bad, self.how, self.fetches, self.signins = raws, bad, how, 0, 0
        self.numbering = ["7"]                             # the UIDVALIDITY of each sign-in (None: it fails), then the last
        self.no_headers, self.no_number = set(), set()     # messages whose headers, or whose number, it does not hand over

    def connect(self, src):
        if src.imap is None:
            self.signins += 1
            numbering = self.numbering[min(self.signins, len(self.numbering)) - 1]
            if numbering is None or (self.how == "gone for good" and self.signins > 1):
                raise ms.MailSourceError("made up: cannot reach it")
            src.imap, src.uidvalidity = self, numbering

    def search(self, *_a):
        return "OK", [b" ".join(str(i + 1).encode() for i in range(len(self.raws)))]

    def fail(self):
        if self.how == "NO":
            return "NO", [b"made up"]
        raise {"BAD": imaplib.IMAP4.error, "silent": TimeoutError}.get(self.how, imaplib.IMAP4.abort)("made up")

    def fetch(self, ids, what):
        uids = list(self.raws)
        asked = {uids[int(i) - 1] for i in ids.split(",")}
        if asked & (self.no_headers if "HEADER" in what else self.no_number):
            return self.fail()
        if "HEADER" not in what:
            return "OK", [b"%s (UID %d)" % (i.encode(), uids[int(i) - 1]) for i in ids.split(",")]
        return "OK", [(b"%s (UID %d BODY[HEADER] {9}" % (i.encode(), uids[int(i) - 1]), b"Subject: x\r\n\r\n") for i in ids.split(",")]

    def uid(self, _cmd, ids, _what):
        self.fetches += 1
        uids = [int(u) for u in ids.split(",")]
        if self.bad.intersection(uids):
            return self.fail()
        return "OK", [(b"1 (UID %d BODY[] {9}" % u, self.raws[u]) for u in uids]

    def shutdown(self):
        pass

    logout = shutdown


def imap_run(base, server, times=1):
    """The last of `times` whole runs with an IMAP mailbox on that server, five messages a batch."""
    settings = {"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p", "IMAP_FETCH_BATCH": "5"}
    with mock.patch.object(ms.ImapSource, "_connect", lambda src: server.connect(src)):
        for _ in range(times):
            r = run(base, ms.ImapSource(settings))
    return r


def imap_one_refused():
    raws = {100 + i: mail(numbered(i)) for i in range(12)}
    for how in ("NO", "BAD", "closed", "silent"):
        with folder() as d:
            base, server = Path(d), ImapServer(raws, {103}, how)
            r = imap_run(base, server)
            ok(f"IMAP, one message the server cannot hand over ({how}): the eleven others are loaded, it is counted",
               set(r["loaded"]) == csvs(0, 1, 2, *range(4, 12)) and r["errors"]["emails_not_fetched"]["count"] == 1
               and "email_failed" not in r["errors"], f"{r['loaded']} {r['errors']}")
            before = server.fetches
            r = imap_run(base, server)
            ok("…the next run asks for that one only", server.fetches - before == 1, str(server.fetches - before))


def imap_lost():
    raws = {100 + i: mail(numbered(i)) for i in range(12)}
    with folder() as d:
        base, server = Path(d), ImapServer(raws, {107}, "gone for good")
        r = imap_run(base, server)
        ok("IMAP, a connection that cannot be made again: what came before is loaded, the rest counted", set(r["loaded"]) == csvs(*range(5))
           and r["errors"]["emails_not_fetched"]["count"] == 7, f"{r['loaded']} {r['errors']}")
        server.how, server.bad, before = "", set(), server.fetches
        r = imap_run(base, server)
        ok("…and marked as read: the next run asks for the seven others only", set(r["loaded"]) == csvs(*range(12))
           and server.fetches - before == 2 and not r["errors"], f"{server.fetches - before} {r['errors']}")


def link_mail(n):
    m = EmailMessage()
    m["From"], m["Subject"] = "autoreports@shadowserver.org", "a large report"
    m.set_content(f"https://dl.shadowserver.org/made-up-{n}")
    return m.as_bytes()


class Breaks(Box):
    """A mailbox that breaks after its first message."""

    def fetch(self, items):
        yield next(iter(super().fetch(items)))
        raise OSError("made up")


def downloads(fail=()):
    """_download_links without a network: every link is saved but those in `fail`; .asked: the links of each call."""
    def f(new, dest, _threads, stats, max_bytes=0, keep_free=0):
        f.asked.append(set(new))
        good = [u for u in new if u not in fail]
        stats["links_failed"] += len(new) - len(good)
        for u in good:
            (dest / (u.rsplit("/", 1)[1] + ".txt")).write_text("x")
        return [(u, u.rsplit("/", 1)[1] + ".txt") for u in good]
    f.asked = []
    return f


def finished_before_the_break():
    with folder() as d:
        base, get = Path(d), downloads()
        box = Breaks([("k-link", link_mail(1)), ("k-next", mail(GOOD))])
        with mock.patch.object(sp, "_download_links", get):
            r = run(base, box)
            ok("a mailbox that breaks half way: said, and the links of what was read are downloaded", "email_failed" in r["errors"]
               and get.asked == [{"https://dl.shadowserver.org/made-up-1"}], f"{r['errors']} {get.asked}")
            whole = Box(box.msgs)
            r = run(base, whole)
            ok("…and what was read is not read again", whole.asked == ["k-next"] and r["loaded"] == [GOOD_CSV], str(whole.asked))


print("A mailbox that refuses one message, or breaks")
for group in (imap_one_refused, imap_lost, finished_before_the_break):
    attempt(group.__name__, group)


def errors_while_cleaning_up():
    full = OSError(errno.ENOSPC, OWN_TEXT)
    with folder() as d:
        base = Path(d)
        box = Box([("k-bad", mail(BAD)), ("k-good", mail(GOOD))])
        real = sp._extract_zip

        def fails(zip_path, *a):
            if "scan_bad" in zip_path.name:
                raise full
            return real(zip_path, *a)
        with mock.patch.object(sp, "_extract_zip", fails):
            r = run(base, box)
        ok("an error while a zip is cleaned up: counted, the good report is loaded", r["raised"] is None and r["loaded"] == [GOOD_CSV]
           and "zips_failed" in r["errors"], f"{r['raised']} {r['errors']}")
    with folder() as d:
        base = Path(d)
        with mock.patch.object(sp.mail_sources.MailState, "mark_messages", side_effect=sqlite3.OperationalError("made up")):
            r = run(base, Box([("k-good", mail(GOOD))]))
        ok("the mail record cannot be written: said, and what was read is loaded", r["raised"] is None and r["loaded"] == [GOOD_CSV]
           and "record of the e-mails" in r["errors"]["email_failed"]["text"], f"{r['raised']} {r['errors']}")
    with folder() as d:
        base, long = Path(d), "\u00e9" * 118 + ".zip"
        for _ in range(3):
            (base / long).write_bytes(b"x")
            sp.zip_limits.quarantine(base / long, base, "made up")
        ok("a refused zip with the longest name can be kept more than once, each with its reason",
           len(list((base / "quarantine").glob("*.reason.txt"))) == 3)


print("Errors outside one e-mail or one zip never end the run before the load")
attempt("errors_while_cleaning_up", errors_while_cleaning_up)


class Service(Box):
    """Gmail or Microsoft's way of reading (mail_sources._each): the messages of `bad` are never handed over."""

    def __init__(self, msgs, bad):
        super().__init__(msgs)
        self.bad = bad

    failed = gone = 0

    def fetch(self, items):
        self.asked = []

        def get(key, _mid):
            self.asked.append(key)
            if key in self.bad:
                raise ms.MailSourceError("made up")
            return dict(self.msgs)[key]
        yield from ms._each(self, items, get)


def old_failures_never_block():
    bad = [f"k-bad{i}" for i in range(6)]
    msgs = [(k, mail(BAD)) for k in bad] + [(f"k{i}", mail(numbered(i))) for i in range(3)]
    with folder() as d:
        base = Path(d)
        r = run(base, Service(msgs, bad))
        ok("the first five messages are refused: the mailbox could not be read, as before", "email_failed" in r["errors"], str(r["errors"]))
        box = Service(msgs, bad)
        r = run(base, box)
        ok("…the next run asks for them last: the newer reports are loaded", set(r["loaded"]) == csvs(0, 1, 2) and "email_failed" not in r["errors"]
           and r["errors"]["emails_not_fetched"]["count"] == 6, f"{box.asked} {r['loaded']} {r['errors']}")
        r = run(base, Service(msgs, bad))
        ok("…with nothing new they are counted, the mailbox is not called unreadable", "email_failed" not in r["errors"]
           and r["errors"]["emails_not_fetched"]["count"] == 6, str(r["errors"]))
        r = run(base, Service(msgs, []))
        ok("…handed over at last, they are read", not r["errors"] and BAD.replace(".zip", ".csv") in r["loaded"], str(r["errors"]))


attempt("old_failures_never_block", old_failures_never_block)


def links_bounded():
    limit = getattr(sp, "MAIL_LINKS_MAX", 2000)
    for n, held in ((limit, False), (limit + 1, True)):
        m = EmailMessage()
        m["From"], m["Subject"] = "autoreports@shadowserver.org", "links"
        m.set_content("\n".join(f"https://dl.shadowserver.org/made-up-{i}" for i in range(n)))
        with folder() as d:
            base, get = Path(d), downloads()
            with mock.patch.object(sp, "_download_links", get):
                r = run(base, Box([("k-links", m.as_bytes()), ("k-good", mail(GOOD))]))
            ok(f"{n} links in one e-mail: " + ("held, none asked for" if held else "each is downloaded"), r["loaded"] == [GOOD_CSV]
               and ("emails_held" in r["errors"]) == held and sum(map(len, get.asked)) == (0 if held else n), f"{r['errors']} {len(get.asked)}")


print("The links of one e-mail are bounded")
attempt("links_bounded", links_bounded)


class Down(Box):
    def list(self, days):
        raise OSError("made up")


def released_links():
    """A held-back report that comes as a link only is released, and the mailbox or the download fails that run."""
    url = "https://dl.shadowserver.org/made-up-1"
    for label, box, fail in (("the mailbox is down", Down([]), ()), ("the download fails", Box([]), (url,))):
        with folder() as d:
            base = Path(d)
            run(base, Box([("k-link", link_mail(1).replace(SIGNED.encode(), FORGED.encode()))]), "enforce")
            mail_auth.request_release(mail_auth.quarantine_dir(base, "k-link"), "made up")
            with mock.patch.object(sp, "_download_links", downloads(fail)):
                r = run(base, box, "enforce")
            ok(f"released, and {label}: said", r["raised"] is None and bool(r["errors"]), str(r["errors"]))
            asked = []
            for _ in range(2):
                get = downloads()
                with mock.patch.object(sp, "_download_links", get):
                    run(base, Box([]), "enforce")
                asked.append(get.asked)
            ok("…the next run downloads its report, and the one after has nothing left to do", asked == [[{url}], []], str(asked))
    with folder() as d:
        base = Path(d)
        state = ms.MailState(base / ".mail_state.sqlite")
        state.want({url})
        state.db.execute("UPDATE wanted SET since = '2026-01-01T00:00:00'")
        state.db.commit()
        state.close()
        with mock.patch.object(sp, "_download_links", downloads((url,))):
            r = run(base, Box([]))
            ok("…one that fails for weeks is given up and said", "links_given_up" in r["errors"], str(r["errors"]))
            ok("…once", "links_given_up" not in run(base, Box([]))["errors"])


print("The links of a released report are kept until they are downloaded")
attempt("released_links", released_links)


class NoAnswer(Checker):
    def check(self, raw):
        raise RuntimeError(OWN_TEXT)


def small_points():
    server = ImapServer({100: mail(GOOD)}, set(), "")
    server.search = lambda *_a: ("NO", [b"made up"])
    with folder() as d:
        ok("IMAP, the listing refused: said, not taken for an empty folder", "email_failed" in imap_run(Path(d), server)["errors"])
    with folder() as d:
        base, box = Path(d), Box([("k", mail(GOOD))])
        with mock.patch(f"{__name__}.Checker", NoAnswer):
            r = run(base, box, "enforce")
        ok("blocking is on and the check gives no result: nothing taken, said", not r["loaded"] and "sender_not_run" in r["errors"],
           f"{r['loaded']} {r['errors']}")
        ok("…the log has the kind of the error, not its text", "RuntimeError" in r["log"] and OWN_TEXT not in r["log"])
        ok("…read on the next run", run(base, box, "enforce")["loaded"] == [GOOD_CSV])


attempt("small_points", small_points)


class Rows:
    """One made-up MongoDB collection: what the loader uses, with its unique index on file, report and row hash."""

    def __init__(self):
        self.docs = []

    def create_index(self, *_a, **_k):
        return "made-up"

    def distinct(self, field):
        return sorted({d[field] for d in self.docs})

    def find(self, *_a):
        return list(self.docs)

    def count_documents(self, flt):
        ids = set(flt["_id"]["$in"])
        return sum(d.get("_id") in ids for d in self.docs)

    def bulk_write(self, *_a, **_k):
        return None

    update_one = bulk_write

    def insert_many(self, docs, ordered=False):
        from pymongo.errors import BulkWriteError
        errors = []
        for i, doc in enumerate(docs):
            row = (doc.get("filename"), doc.get("line_hash"))
            if any(row == (d.get("filename"), d.get("line_hash")) for d in self.docs):
                errors.append({"index": i, "code": 11000, "errmsg": "made up"})
            else:
                self.docs.append(dict(doc))
        if errors:
            raise BulkWriteError({"writeErrors": errors, "nInserted": len(docs) - len(errors)})
        return mock.Mock(inserted_ids=[None] * len(docs))


class Mongo(collections.defaultdict):
    """The made-up MongoDB: {collection: Rows}."""

    def __init__(self):
        super().__init__(Rows)

    def client(self, *_a, **_k):
        return mock.MagicMock(__getitem__=lambda _c, _name: self)

    def stored(self):
        return sorted(d["filename"] for rows in self.values() for d in rows.docs if "line_hash" in d)


def run_loading(base, box, mongo, mode="log"):
    """run() with the real loader, into the made-up MongoDB, its worker processes as threads."""
    def worker(*_a):
        sp._WORKER_DB = mongo
    with mock.patch.object(sp, "mongo_client", mongo.client), mock.patch.object(sp, "ProcessPoolExecutor", ThreadPoolExecutor), \
            mock.patch.object(sp, "_init_worker", worker):
        return run(base, box, mode, load=sp.load_into_mongo)


def loaded_for_real():
    wide = '"timestamp",' + ",".join(f'"c{i}"' for i in range(sp.CSV_COLUMNS_MAX)) + '\n"2026-12-20 00:00:01"\n'
    with folder() as d:
        base, mongo = Path(d), Mongo()
        two = email.message_from_bytes(mail(numbered(1)), policy=policy.default)
        two.add_attachment(zipped(numbered(2)), maintype="application", subtype="zip", filename=numbered(2))
        box = Box([("k-wide", mail(BAD, content=lambda _z: zipped(BAD, wide))), ("k-half", two.as_bytes()), ("k-good", mail(GOOD))])
        with failing_for(2):
            r = run_loading(base, box, mongo)
        ok("with the real loader: the rows of the good report and of the held e-mail's first one are stored, once",
           mongo.stored() == sorted([GOOD_CSV, *csvs(1)]) and "emails_held" in r["errors"], f"{r['raised']} {mongo.stored()} {r['errors']}")
        aside = [p for p in (base / "quarantine" / "loader").rglob("*scan_bad*") if p.is_file()]
        ok("…the file with too many columns is in quarantine/loader/ with its reason, said", len(aside) == 2 and "files_too_wide" in r["errors"], str(aside))
        r = run_loading(base, box, mongo)
        ok("…and finished: the next run has nothing to load and nothing to say", not r["errors"] and len(mongo.stored()) == 2, str(r["errors"]))
        again(base, LONG_AGO)
        r = run_loading(base, box, mongo)
        ok("…the held e-mail read again: its second report is stored, no row twice", mongo.stored() == sorted([GOOD_CSV, *csvs(1, 2)])
           and not r["errors"], f"{r['raised']} {mongo.stored()} {r['errors']}")


print("The same with the real loader, into a made-up MongoDB")
attempt("loaded_for_real", loaded_for_real)


def mail_record_not_shared():
    with folder() as d:
        base = Path(d)
        (base / "shared").mkdir()
        state = ms.MailState(base / ".mail_state.sqlite")
        state.want({"https://dl.shadowserver.org/made-up-1"})
        state.close()
        with mock.patch.object(sp.shared_files, "folder", lambda *_a: base / "shared"):
            sp.shared_files.copy_sqlite(base, base / ".mail_state.sqlite")
        db = sqlite3.connect(base / "shared" / "mail_state.sqlite")
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
        db.close()
        ok("none of the mailbox reader's tables is in the copy the platform reads", tables == [], str(tables))


attempt("mail_record_not_shared", mail_record_not_shared)


class Fails(Box):
    """A mailbox with an error of a kind no one expected: after its first message, or in its listing."""

    def __init__(self, msgs, listing=False):
        super().__init__(msgs)
        self.listing = listing

    def list(self, days):
        if self.listing:
            raise KeyError(OWN_TEXT)
        return super().list(days)

    def fetch(self, items):
        yield next(iter(super().fetch(items)))
        raise ValueError(OWN_TEXT)


def unexpected_mailbox_error():
    with folder() as d:
        base = Path(d)
        r = run(base, Fails([("k-good", mail(GOOD)), ("k-next", mail(numbered(1)))]))
        ok("a mailbox that fails in an unexpected way after one good e-mail: its report is loaded, the run says the mailbox failed",
           r["raised"] is None and r["loaded"] == [GOOD_CSV] and "email_failed" in r["errors"], f"{r['raised']} {r['loaded']} {r['errors']}")
        ok("…the log has the kind of the error, not its text", "ValueError" in r["log"] and OWN_TEXT not in r["log"])
        r = run(base, Fails([], listing=True))
        ok("…the same in its listing", r["raised"] is None and r["loaded"] == [GOOD_CSV] and "email_failed" in r["errors"]
           and OWN_TEXT not in r["log"], f"{r['raised']} {r['loaded']} {r['errors']}")


attempt("unexpected_mailbox_error", unexpected_mailbox_error)

ok("the name of the request to read an e-mail again is reserved, in any case",
   mail_auth.unsafe_names(["READ_AGAIN", "read_again", "r.csv"]) == ["READ_AGAIN", "read_again"])


def forked(**settings):
    """The real pool of the loader. fork: the worker processes take over the made-up MongoDB, each its own copy."""
    return ProcessPoolExecutor(mp_context=multiprocessing.get_context("fork"), **settings)


def too_wide_through_processes():
    wide = '"timestamp",' + ",".join(f'"c{i}"' for i in range(sp.CSV_COLUMNS_MAX)) + '\n"2026-12-20 00:00:01"\n'
    exc = pickle.loads(pickle.dumps(sp.TooManyColumns("made up")))
    ok("the error of a too wide file keeps its kind and text between processes", type(exc) is sp.TooManyColumns and str(exc) == "made up")
    with folder() as d:
        base = Path(d)
        box = Box([("k-wide", mail(BAD, content=lambda _z: zipped(BAD, wide))), ("k-1", mail(numbered(1))), ("k-good", mail(GOOD))])
        with mock.patch.object(sp, "mongo_client", Mongo().client), mock.patch.object(sp, "ProcessPoolExecutor", forked):
            r = run(base, box, load=sp.load_into_mongo)
        name = BAD.replace(".zip", ".csv")
        ok("a too wide file read by a worker process: counted and named, no other error", set(r["errors"]) == {"files_too_wide"}
           and name in r["errors"]["files_too_wide"]["text"], f"{r['raised']} {r['errors']}")
        aside = sorted(p.name for p in (base / "quarantine" / "loader").rglob("*") if p.is_file())
        ok("…it is in quarantine/loader/ with its reason", aside == [name, f"{name}.reason.txt"], str(aside))
        ok("…the two other files are loaded", (r["stats"]["files_loaded"], r["stats"]["rows_inserted"]) == (2, 2), str(r["stats"]))


attempt("too_wide_through_processes", too_wide_through_processes)


def came_again():
    """A report attachment that comes again under a name that is there: said when its content is another."""
    def packed_anew(_z):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f, zipfile.ZipFile(io.BytesIO(zipped(GOOD))) as g:
            f.writestr(zipfile.ZipInfo(GOOD_CSV, (2026, 1, 1, 0, 0, 0)), g.read(GOOD_CSV))
        return z.getvalue()
    corrected = '"timestamp","ip"\n"2026-12-20 00:00:01","192.0.2.99"\n'
    with folder() as d:
        base = Path(d)
        run(base, Box([("k1", mail(GOOD))]))
        r = run(base, Box([("k2", mail(GOOD)), ("k3", mail(GOOD, content=packed_anew))]))
        ok("the same report again, also packed anew: nothing to say", not r["errors"] and "attachments_differ" not in r["warnings"], str(r["warnings"]))
        r = run(base, Box([("k4", mail(GOOD, content=lambda _z: zipped(GOOD, corrected)))]))
        said = r["warnings"].get("attachments_differ", {"count": 0, "text": ""})
        ok("with other content: a warning that counts and names it, also in the log", not r["errors"] and said["count"] == 1
           and GOOD in said["text"] and "came again with other content" in r["log"], f"{r['errors']} {r['warnings']}")
        ok("…the first one stays, as before", all("192.0.2.99" not in p.read_text() for p in base.rglob(GOOD_CSV)))


attempt("came_again", came_again)


def zip_downloads(contents):
    """_download_links without a network: a link gives GOOD with the next of `contents`; .asked counts the downloads."""
    def f(new, dest, _threads, _stats, max_bytes=0, keep_free=0):
        f.asked += len(new)
        (dest / GOOD).write_bytes(next(contents))
        return [(u, GOOD) for u in new]
    f.asked = 0
    return f


def broken_link():
    """A report that comes as a link only, its zip damaged: once, or every time; from an e-mail, or from a released one."""
    held_back = link_mail(1).replace(SIGNED.encode(), FORGED.encode())
    for released in (False, True):
        who = "a released e-mail's link" if released else "a link"
        for times in (1, 99):
            get = zip_downloads(b"PK no zip" if i < times else zipped(GOOD) for i in range(100))
            with folder() as d, mock.patch.object(sp, "_download_links", get):
                base = Path(d)
                box = Box([("k-link", held_back if released else link_mail(1))])
                first = run(base, box, "enforce")
                if released:
                    mail_auth.request_release(mail_auth.quarantine_dir(base, "k-link"), "made up")
                    first = run(base, box, "enforce")
                ok(f"{who}, its zip damaged: said", "zips_bad_deleted" in first["errors"], str(first["errors"]))
                for _ in range(6):
                    r = run(base, box, "enforce")
                if times == 1:
                    ok("…downloaded again on the next run, and loaded", get.asked == 2 and r["loaded"] == [GOOD_CSV] and not r["errors"],
                       f"{get.asked} {r['loaded']} {r['errors']}")
                else:
                    ok("…damaged every time: downloaded again three times, then left, and every run says so by name", get.asked == 4
                       and set(r["errors"]) == {"zips_given_up"} and GOOD in r["errors"]["zips_given_up"]["text"], f"{get.asked} {r['errors']}")


attempt("broken_link", broken_link)


LONG = "2026-12-20-" + "\u00e9" * 109 + "-ke-geo.csv"          # a report's pattern, no usable report name, 240 bytes


def loose_mail(name):
    m = EmailMessage()
    m["From"], m["Subject"] = SIGNED, "a report as a plain file"
    m.set_content("see the attachment")
    m.add_attachment('"timestamp","ip"\n"2026-12-20 00:00:01","192.0.2.1"\n', filename=name)
    return m.as_bytes()


def loose_files():
    with folder() as d:
        base = Path(d)
        for i in range(4):
            r = run(base, Box([(f"k{i}", loose_mail(LONG)), (f"k-good{i}", mail(numbered(i)))]))
            ok(f"a report file with an unusable long name, time {i + 1}: moved to quarantine, the good report is loaded", r["raised"] is None
               and numbered(i).replace(".zip", ".csv") in (r["loaded"] or []) and set(r["errors"]) == {"reports_quarantined"}, f"{r['raised']} {r['errors']}")
        kept = [p.name for p in (base / "quarantine" / "report-names").iterdir()]
        ok("…each kept with its own note, no name over 255 bytes", len(kept) == 8 and sum(n.endswith(".reason.txt") for n in kept) == 4
           and all(len(n.encode()) <= 255 for n in kept), str([len(n.encode()) for n in kept]))
    with folder() as d:
        base, real = Path(d), sp.move_replace

        def fails(src, dst):
            if "scan_bad" in str(src):
                raise OSError(errno.ENOSPC, OWN_TEXT)
            return real(src, dst)
        bad = BAD.replace(".zip", ".csv")
        with mock.patch.object(sp, "move_replace", fails):
            r = run(base, Box([("k-bad", loose_mail(bad)), ("k-good", loose_mail(GOOD_CSV))]))
        ok("a loose file that cannot be moved: counted, the next one is loaded", r["raised"] is None and r["loaded"] == [GOOD_CSV]
           and set(r["errors"]) == {"file_errors"}, f"{r['raised']} {r['loaded']} {r['errors']}")
        r = run(base, Box([]))
        ok("…and it is loaded on the next run", sorted(r["loaded"]) == sorted([GOOD_CSV, bad]) and not r["errors"], f"{r['loaded']} {r['errors']}")
    names = [LONG, "x" * 300, "a." + "\u00e9" * 200, "." * 3 + "b" * 250 + ".csv", "r.csv"]
    with folder() as d:
        fine = []
        for name in names * 3:
            kept = sp.report_names.free_path(Path(d), name)
            note = Path(f"{kept}.reason.txt")
            fine.append(not kept.exists() and not note.exists())
            kept.write_text("x")
            note.write_text("x")
        ok("a quarantine's name is always free, and never too long for its note", all(fine))
    with folder() as d:
        src = Path(d) / "r.csv"
        src.write_text("x")
        with mock.patch.object(sp.report_names.shutil, "move", side_effect=OSError(errno.ENOSPC, "made up")):
            try:
                sp.report_names.quarantine(src, Path(d), "r")
            except OSError:
                pass
        ok("a file that cannot be moved to quarantine stays, and leaves no note behind", src.exists() and not list(Path(d).rglob("*.reason.txt")))


attempt("loose_files", loose_files)


def imap_listing():
    """The headers of one message cannot be had: with its number they are not needed, without it that one is counted."""
    raws = {100 + i: mail(numbered(i)) for i in range(12)}
    for how in ("NO", "BAD", "closed", "silent"):
        for no_number in (False, True):
            with folder() as d:
                base, server = Path(d), ImapServer(raws, {103}, how)
                server.no_headers, server.no_number = {103}, {103} if no_number else set()
                r = imap_run(base, server)
                ok(f"IMAP, the headers of one message are refused ({how}{', its number too' if no_number else ''}): the others are loaded, it is counted",
                   set(r["loaded"] or []) == csvs(0, 1, 2, *range(4, 12)) and r["errors"]["emails_not_fetched"]["count"] == 1
                   and "email_failed" not in r["errors"], f"{r['raised']} {r['loaded']} {r['errors']}")
                server.no_headers, server.no_number, server.bad = set(), set(), set()
                r = imap_run(base, server)
                ok("…once it is handed over it is loaded too, and nothing is read twice", set(r["loaded"]) == csvs(*range(12))
                   and r["stats"]["emails"] == 1 and not r["errors"], f"{r['stats']['emails']} {r['errors']}")
    with folder() as d:
        base, server = Path(d), ImapServer(raws, set(), "gone for good")
        server.no_headers = {106}
        with mock.patch.object(ms.ImapSource, "LIST_BATCH", 5):
            r = imap_run(base, server)
        ok("IMAP, the connection is lost during the listing: said, and what was not listed is counted", r["raised"] is None
           and "email_failed" in r["errors"] and r["errors"]["emails_not_fetched"]["count"] == 7, f"{r['raised']} {r['loaded']} {r['errors']}")
        r = imap_run(base, ImapServer(raws, set(), ""))
        ok("…and all are loaded on the next run", set(r["loaded"]) == csvs(*range(12)) and not r["errors"], str(r["errors"]))
    with folder() as d:
        base, server = Path(d), ImapServer(raws, set(), "NO")
        server.no_headers = server.no_number = {111}
        with failing_for(0, 1, 2):
            r = imap_run(base, server)
        ok("IMAP, one not listed and three held: how many were left unread is right", r["errors"].get("emails_left", {}).get("count") == 8, str(r["errors"]))


attempt("imap_listing", imap_listing)


class Leaves(ImapServer):
    """It answers OK, but for one message with NIL or {0} in place of its headers or its content, or with nothing."""

    def __init__(self, raws, uid, where, answer):
        super().__init__(raws, set(), "NO")
        self.uid_, self.where, self.answer = uid, where, answer

    def left(self, data, there):
        out = []
        for item in data:
            if b"UID %d" % self.uid_ not in (item[0] if isinstance(item, tuple) else item) or not there:
                out.append(item)
            elif self.answer == "NIL":
                out.append(b"4 (UID %d BODY[] NIL)" % self.uid_)
            elif self.answer == "{0}":
                out.append((b"4 (UID %d BODY[] {0}" % self.uid_, b""))
        return out

    def fetch(self, ids, what):
        typ, data = super().fetch(ids, what)
        return typ, self.left(data, self.where == "headers" and ("HEADER" in what or self.answer == "nothing at all")) if typ == "OK" else data

    def uid(self, cmd, ids, what):
        typ, data = super().uid(cmd, ids, what)
        return typ, self.left(data, self.where == "content")


def imap_left_out():
    """An answer the server calls OK leaves one message out: it was dropped without a word, or called deleted."""
    raws = {100 + i: mail(numbered(i)) for i in range(12)}
    for answer in ("NIL", "nothing"):
        with folder() as d:
            r = imap_run(Path(d), Leaves(raws, 103, "headers", answer))
            ok(f"IMAP, {answer} in place of one message's headers: it is listed by its number and loaded with the others, each once",
               set(r["loaded"] or []) == csvs(*range(12)) and r["stats"]["emails"] == 12 and not r["errors"] and not r["warnings"]
               and "1 e-mail(s) are listed by their number alone" in r["log"], f"{r['raised']} {r['loaded']} {r['errors']} {r['warnings']}")
    others = csvs(0, 1, 2, *range(4, 12))
    with folder() as d:
        r = imap_run(Path(d), Leaves(raws, 103, "headers", "nothing at all"))
        ok("IMAP, one message the server lists no more: the others are loaded, it is said as deleted", set(r["loaded"] or []) == others
           and not r["errors"] and r["warnings"]["emails_gone"]["count"] == 1, f"{r['raised']} {r['loaded']} {r['errors']} {r['warnings']}")
    with folder() as d:
        server = Leaves(raws, 103, "headers", "NIL")
        server.no_number = {103}
        r = imap_run(Path(d), server)
        ok("IMAP, its number refused too: the others are loaded, it is counted", set(r["loaded"] or []) == others
           and r["errors"]["emails_not_fetched"]["count"] == 1, f"{r['raised']} {r['loaded']} {r['errors']}")
    for answer in ("NIL", "{0}"):
        with folder() as d:
            base, server, said, asked = Path(d), Leaves(raws, 103, "content", answer), [], []
            for _ in range(3):
                before = server.fetches
                r = imap_run(base, server)
                asked.append(server.fetches - before)
                said.append((r["errors"].get("emails_not_fetched", {}).get("count"), "emails_gone" in r["warnings"], r["stats"]["sender_quarantined"]))
            ok(f"IMAP, {answer} in place of one message's content: the others are loaded, it is neither called deleted nor held",
               set(r["loaded"] or []) == others and said[0] == (1, False, 0), str(said))
            ok("…asked for once more by every run while it is in the days looked back, and each of the 3 runs says it was not fetched",
               asked == [3, 1, 1] and said == [(1, False, 0)] * 3, f"{asked} {said}")
            r = imap_run(base, ImapServer(raws, set(), ""))
            ok("…handed over at last, that one only is read", set(r["loaded"]) == csvs(*range(12)) and r["stats"]["emails"] == 1 and not r["errors"], str(r["errors"]))

    class NoUid:
        """A server that sends no UID: its messages are asked for by their sequence number."""

        def fetch(self, _ids, _what):
            return "OK", [(b"1 (BODY[] {0}", b""), b")", (b"2 (BODY[] {9}", b"Subject: x"), b")"]
    src = ms.ImapSource({"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p"})
    src.imap = NoUid()
    got = [k for k, _ in src.fetch([("imap:one", b"1"), ("imap:two", b"2")])]
    ok("IMAP, asked for by sequence number: the empty one is counted as not fetched, the other is read", (got, src.failed, src.gone)
       == (["imap:two"], 1, 0), f"{got} {src.failed} {src.gone}")
    for kind in ("gmail", "microsoft"):
        r = fetched(source(kind, {"a": b"", "b": b"B"}), "ab")
        ok(f"{kind}: the same", r == (["b"], 1, 0), str(r))

    class LeavesTwo(Leaves):
        """107 is left out too, and its number is refused."""

        def fetch(self, ids, what):
            typ, data = super().fetch(ids, what)
            return typ, [x for x in data if not (typ == "OK" and "HEADER" in what and b"UID 107" in x[0])]
    with folder() as d:
        server = LeavesTwo(raws, 103, "headers", "nothing")
        server.no_number = {107}
        r = imap_run(Path(d), server)
        ok("IMAP, two left out and the number of one refused: the other is listed and loaded, only that one is counted",
           set(r["loaded"] or []) == csvs(*range(7), *range(8, 12)) and r["errors"]["emails_not_fetched"]["count"] == 1
           and not r["warnings"], f"{r['raised']} {r['loaded']} {r['errors']} {r['warnings']}")
    # the connection breaks over their numbers and is not made again at once: while they are asked for one by one, then
    # also at the next batch. A guard: the code before counted the same
    for batch, numbering, there, count in ((200, ["7", None, "7"], (0, 1, 2, 4, 5, 6, 8, 9, 10, 11), 2), (5, ["7", None, None, "7"], (0, 1, 2, 4), 8)):
        with folder() as d:
            base, server = Path(d), LeavesTwo(raws, 103, "headers", "nothing")
            server.how, server.no_number, server.numbering = "closed", {103, 107}, numbering
            with mock.patch.object(ms.ImapSource, "LIST_BATCH", batch):
                r = imap_run(base, server)
            ok(f"IMAP, some headers found, then the connection is lost one by one ({batch} a batch): those are loaded, the {count} others "
               "counted as not fetched, never as deleted", set(r["loaded"] or []) == csvs(*there) and server.signins == len(numbering)
               and r["errors"].get("emails_not_fetched", {}).get("count") == count and "email_failed" not in r["errors"]
               and not r["warnings"], f"{r['raised']} {r['loaded']} {r['errors']} {r['warnings']} {server.signins}")
            r = imap_run(base, ImapServer(raws, set(), ""))
            ok("…the next run reads the others only", set(r["loaded"] or []) == csvs(*range(12)) and r["stats"]["emails"] == count
               and not r["errors"], f"{r['stats']['emails']} {r['errors']}")


attempt("imap_left_out", imap_left_out)


class Headers(ImapServer):
    """It hands over the headers asked for as they stand in each message; numbers: with the UID, or without it."""

    def __init__(self, raws, numbers=True):
        super().__init__(raws, set(), "")
        self.numbers = numbers

    def fetch(self, ids, what):
        out = []
        for i in ids.split(","):
            uid = list(self.raws)[int(i) - 1]
            text = self.raws[uid].replace(b"\r\n", b"\n")
            if "HEADER" in what:
                text = b"\n".join(x for x in text.split(b"\n\n", 1)[0].split(b"\n")
                                  if x.lower().startswith((b"message-id:", b"date:", b"subject:", b"from:"))) + b"\n\n"
            out.append((b"%s (%sBODY[] {9}" % (i.encode(), b"UID %d " % uid if self.numbers else b""), text))
        return "OK", out


def with_id(raw, name):
    return b"Message-ID: <%s@example.org>\n" % name + raw


# a line break of its own in the Subject: the parser takes the rest of the line for a header field
ODD = b"Subject: x\rContent-Type: multipart/x; b*=a; b*1=c\nFrom: %s\n\nx"
real_parser = email.message_from_bytes


def cannot_read(raw, *a, **k):
    """Python's parser on a version that fails on ODD."""
    if b"b*=a; b*1=c" in raw:
        raise TypeError(OWN_TEXT)
    return real_parser(raw, *a, **k)


def parser_that_fails():
    """A mail Python's parser fails on is held by itself; the reports beside it are read, on this run and on the next."""
    try:
        parsers, _ = [cannot_read], real_parser(ODD)
    except Exception:  # noqa: BLE001  (this Python's own parser fails: both)
        parsers = [cannot_read, real_parser]
    for parser in parsers:
        how = "a stand-in for the parser" if parser is cannot_read else "this Python's own parser"
        with mock.patch.object(email, "message_from_bytes", parser), mock.patch.dict(globals(), Checker=lambda *_a: real_checker(resolver=fz.dns)):
            for sender, kept in ((b"autoreports@shadowserver.org", "errors"), (b"someone@example.org", "warnings")):
                with folder() as d:
                    r = run(Path(d), Box([("odd", ODD % sender), ("good", mail(numbered(0)))]))
                    key = {"errors": "emails_held", "warnings": "emails_held_other"}[kept]
                    q = mail_auth.files_dir(mail_auth.quarantine_dir(Path(d), "odd")) / HELD
                    ok(f"a mail from {sender.decode()} the parser fails on ({how}) is held whole and called what it is; the next one is loaded",
                       r["loaded"] == sorted(csvs(0)) and r[kept].get(key, {}).get("count") == 1 and q.is_file() and q.read_bytes() == ODD % sender,
                       f"{r['raised']} {r['loaded']} {r['errors']} {r['warnings']}")
            for numbers in (True, False):
                with folder() as d:
                    base, raws = Path(d), {101: ODD % b"autoreports@shadowserver.org", 102: with_id(mail(numbered(0)), b"r0")}
                    first = imap_run(base, Headers(raws, numbers))
                    raws[103] = with_id(mail(numbered(1)), b"r1")
                    second = imap_run(base, Headers(raws, numbers))
                    ok(f"IMAP {'with' if numbers else 'without'} the UID, a header the parser fails on ({how}): that mail is held, the report is loaded",
                       set(first["loaded"] or []) == csvs(0) and first["errors"].keys() == {"emails_held"}, f"{first['loaded']} {first['errors']}")
                    ok("…the next run, that mail still in the mailbox, reads the new report and nothing twice",
                       set(second["loaded"] or []) == csvs(0, 1) and second["stats"]["emails"] == 1 and not second["errors"],
                       f"{second['loaded']} {second['stats']['emails']} {second['errors']}")


attempt("parser_that_fails", parser_that_fails)


def same_message_id():
    """What another mail with a coming report's Message-ID does to that report."""
    stranger = b"Subject: x\rMessage-ID: <r0@example.org>\nFrom: someone@example.org\nMessage-ID: <own@example.org>\n\nx"
    for numbers in (True, False):
        with folder() as d:
            base, raws = Path(d), {101: stranger}
            first = imap_run(base, Headers(raws, numbers))
            raws[102] = with_id(mail(numbered(0)), b"r0")
            second = imap_run(base, Headers(raws, numbers))
            read = (first["stats"]["emails"], second["stats"]["emails"], set(second["loaded"] or []))
            if numbers:
                ok("IMAP with the UID: a stranger's mail that also carries the report's Message-ID never keeps the report from being read",
                   read == (1, 1, csvs(0)), str(read))
            else:
                ok("IMAP without the UID: the Message-ID is the key, so a second mail with the same one counts as read (known, and wanted as it is)",
                   read == (1, 0, set()), str(read))


attempt("same_message_id", same_message_id)


def forged(n):
    return link_mail(n).replace(SIGNED.encode(), FORGED.encode())


def releases_that_fail():
    """Three released reports that come as links only; the mail record cannot be written the first time, or the second."""
    urls = [f"https://dl.shadowserver.org/made-up-{n}" for n in (1, 2, 3)]
    real_want = ms.MailState.want
    for label, bad in (("every one", {1, 2, 3}), ("the second", {2})):
        with folder() as d:
            base = Path(d)
            run(base, Box([(f"k{n}", forged(n)) for n in (1, 2, 3)]), "enforce")
            for n in (1, 2, 3):
                mail_auth.request_release(mail_auth.quarantine_dir(base, f"k{n}"), "made up")
            calls = []

            def want(self, links):
                calls.append(1)
                if len(calls) in bad:
                    raise sqlite3.OperationalError(OWN_TEXT)
                return real_want(self, links)
            first, then = downloads(), downloads()
            with mock.patch.object(ms.MailState, "want", want), mock.patch.object(sp, "_download_links", first):
                r = run(base, Box([]), "enforce")
            ok(f"released, the mail record fails for {label}: said on the bell, not its text",
               r["errors"].get("releases_failed", {}).get("count") == len(bad) and OWN_TEXT not in r["log"], f"{r['raised']} {r['errors']}")
            with mock.patch.object(sp, "_download_links", then):
                r = run(base, Box([]), "enforce")
            got = sorted(u for call in first.asked + then.asked for u in call)
            ok("…and after the next run every report was downloaded, once", got == urls and not r["errors"], f"{got} {r['errors']}")
    with folder() as d:
        base, seen, real_move = Path(d), [], shutil.move
        run(base, Box([("k1", forged(1)), ("k-zip", mail(GOOD, FORGED))]), "enforce")
        for key in ("k1", "k-zip"):
            mail_auth.request_release(mail_auth.quarantine_dir(base, key), "made up")

        def move(src, dst):
            seen.append("moved")
            return real_move(src, dst)
        with mock.patch.object(shutil, "move", move):
            mail_auth.take_releases(base, base / "attachments_backup", [], lambda links: seen.append(len(links)))
        ok("a folder's links are kept before anything of it moves", seen in ([1, "moved", 0, "moved", "moved"], [0, "moved", "moved", 1, "moved"]), str(seen))
    with folder() as d:
        base = Path(d)
        run(base, Box([("k1", mail(numbered(1), FORGED)), ("k2", mail(numbered(2), FORGED))]), "enforce")
        for key in ("k1", "k2"):
            mail_auth.request_release(mail_auth.quarantine_dir(base, key), "made up")
        real_move = shutil.move

        def one_fails(src, dst):
            if "scan_n1-" in str(src):
                raise OSError(errno.ENOSPC, OWN_TEXT)
            return real_move(src, dst)
        with mock.patch.object(shutil, "move", one_fails):
            r = run(base, Box([]), "enforce")
        ok("one released report cannot be moved: said, the other is loaded", set(r["loaded"]) == csvs(2) and "releases_failed" in r["errors"],
           f"{r['loaded']} {r['errors']}")
        r = run(base, Box([]), "enforce")
        ok("…and it is loaded on the next run", set(r["loaded"]) == csvs(1, 2) and not r["errors"], f"{r['loaded']} {r['errors']}")


attempt("releases_that_fail", releases_that_fail)


def asked_then_purged():
    """Asked to be read again, and only then old enough for the purge, which runs first in every run."""
    for days, kept in ((3, True), (11, False)):
        with folder() as d:
            h = Held(Path(d))
            again(h.base, LONG_AGO)
            asked = time.time() - days * 86400
            for key in h.asked():
                q = h.places(key)[0]
                os.utime(q / "READ_AGAIN", (asked, asked))
                meta = json.loads((q / "meta.json").read_text(encoding="utf-8"))
                meta["at"] = "2026-01-01T00:00:00+00:00"
                (q / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
            said = Lines()
            logging.getLogger("mail_auth").addHandler(said)
            try:
                r = run(h.base, h.box)
            finally:
                logging.getLogger("mail_auth").removeHandler(said)
            if kept:
                ok("asked, then past the quarantine's days: still read on the next run", set(r["loaded"]) == csvs(*range(6)) and not r["errors"]
                   and not h.asked(), f"{r['loaded']} {r['errors']} {h.asked()}")
            else:
                ok("a request older than the quarantine keeps is dropped, and the log says so", not r["loaded"] and not h.asked()
                   and sum("was not met" in line for line in said.lines) == 6, str(said.lines)[-600:])


attempt("asked_then_purged", asked_then_purged)


def shut_folders():
    """Quarantine folders the pipeline's account may not open, as each Python version says so."""
    real_list, real_read = os.listdir, Path.read_text

    def no_list(p="."):
        if str(p).endswith("mail_auth"):
            raise PermissionError(errno.EACCES, OWN_TEXT)
        return real_list(p)

    def no_read(self, *a, **k):
        if self.name == "meta.json":
            raise PermissionError(errno.EACCES, OWN_TEXT)
        return real_read(self, *a, **k)

    def no_stat(self, **_k):
        if "mail_auth" in str(self):
            raise PermissionError(errno.EACCES, OWN_TEXT)
        return os.path.exists(self)
    cases = (("the quarantine", (mock.patch.object(os, "listdir", no_list), mock.patch.object(Path, "read_text", no_read))),
             ("the quarantine, Python 3.12", (mock.patch.object(os, "listdir", no_list), mock.patch.object(Path, "read_text", no_read),
                                             mock.patch.object(Path, "exists", no_stat))),
             ("a folder in it", (mock.patch.object(Path, "read_text", no_read),)))
    for label, patches in cases:
        with folder() as d:
            base = Path(d)
            run(base, Box([("k-other", mail(BAD, OTHER))]), "enforce")
            with contextlib.ExitStack() as shut:
                for p in patches:
                    shut.enter_context(p)
                r = run(base, Box([("k-1", mail(numbered(1))), ("k-2", mail(numbered(2)))]), "enforce")
            ok(f"{label} cannot be opened: the reports are loaded, the bell and the log say it", r["raised"] is None
               and set(r["loaded"]) == csvs(1, 2) and set(r["errors"]) == {"quarantine_errors"} and "PermissionError" in r["log"]
               and OWN_TEXT not in r["log"], f"{r['raised']} {r['loaded']} {r['errors']}")


attempt("shut_folders", shut_folders)


def only_its_own_records():
    """Which records a run opens: not every one kept for ever."""
    real_read, opened = Path.read_text, []

    def counting(self, *a, **k):
        text = real_read(self, *a, **k)
        if self.name == "meta.json":
            opened.append(self.parent.name)
        return text
    with folder() as d:
        h = Held(Path(d))
        with mock.patch.object(Path, "read_text", counting):
            mail_auth.asked_again(h.base)
            ok("nobody asked: no record is opened", not opened, str(opened))
            ok("whether one e-mail was held: its own record only", mail_auth.was_held(h.base, "k2")
               and set(opened) == {h.places("k2")[0].name}, str(opened))
            opened.clear()
            ok("…and none for one never held", not mail_auth.was_held(h.base, "k-new") and not opened, str(opened))
            again(h.base, h.places("k3")[0].name)
            opened.clear()
            ok("one was asked for: its record only", list(mail_auth.asked_again(h.base)) == ["k3"] and opened == [h.places("k3")[0].name], str(opened))


attempt("only_its_own_records", only_its_own_records)


def broken_zip_kept():
    """A broken zip while the mail record cannot be written: neither the zip nor its e-mail is lost."""
    with folder() as d:
        base, box = Path(d), Box([("k-bad", mail(GOOD, content=lambda _z: b"PK no zip"))])
        with mock.patch.object(ms.MailState, "forget_file", side_effect=sqlite3.OperationalError(OWN_TEXT)):
            r = run(base, box)
        ok("a broken zip, the mail record cannot be written: the zip stays, said", (base / "attachments_backup" / GOOD).exists()
           and set(r["errors"]) == {"zips_failed"} and OWN_TEXT not in r["log"], f"{r['raised']} {r['errors']}")
        r = run(base, box)
        ok("…on the next run its e-mail is reopened and the zip deleted", not (base / "attachments_backup" / GOOD).exists()
           and set(r["errors"]) == {"zips_bad_deleted"}, str(r["errors"]))
        r = run(base, Box([("k-bad", mail(GOOD))]))
        ok("…and the report, sent whole, is loaded", r["loaded"] == [GOOD_CSV] and not r["errors"], f"{r['loaded']} {r['errors']}")


attempt("broken_zip_kept", broken_zip_kept)


def journal_that_fails():
    """A file to set aside while the loader's journal cannot be written: the others still load."""
    wide = '"timestamp",' + ",".join(f'"c{i}"' for i in range(sp.CSV_COLUMNS_MAX)) + '\n"2026-12-20 00:00:01"\n'
    name = BAD.replace(".zip", ".csv")

    def failing_step(real):
        def f(*args):
            if name in str(args):
                raise sqlite3.OperationalError(OWN_TEXT)
            return real(*args)
        return f
    for owner, step in ((sp.Journal, "remember"), (sp.Journal, "forget_crashes"), (sp.Journal, "done"), (sp, "_quarantine_loader")):
        with folder() as d:
            base, mongo = Path(d), Mongo()
            box = Box([("k-wide", mail(BAD, content=lambda _z: zipped(BAD, wide))), ("k-1", mail(numbered(1))), ("k-good", mail(GOOD))])
            with mock.patch.object(owner, step, failing_step(getattr(owner, step))):
                r = run_loading(base, box, mongo)
            ok(f"a file to set aside, {step} fails: it stays, counted, and the two others are loaded", r["raised"] is None
               and mongo.stored() == sorted([GOOD_CSV, *csvs(1)]) and set(r["errors"]) == {"file_errors"} and OWN_TEXT not in r["log"]
               and any((base / "sorting_backup").rglob(name)), f"{r['raised']} {mongo.stored()} {r['errors']}")
            r = run_loading(base, box, mongo)
            ok("…and it is set aside on the next run", set(r["errors"]) == {"files_too_wide"} and any((base / "quarantine" / "loader").rglob(name)),
               str(r["errors"]))


attempt("journal_that_fails", journal_that_fails)


def both_commands():
    """The two ways of `again`, each up to the loaded report: one e-mail by its folder name, then all since a time."""
    with folder() as d:
        h = Held(Path(d))
        name = h.places("k3")[0].name
        rc, text = again(h.base, name)
        r = run(h.base, h.box)
        ok("one e-mail by its name: only that one is read, and its report loaded", rc == 0 and text.startswith("1 e-mail(s)")
           and h.box.asked == ["k3"] and set(r["loaded"]) == csvs(3) and not r["errors"], f"{text} {h.box.asked} {r['loaded']} {r['errors']}")
        ok("…it is no longer held, and cannot be asked for again", "k3" not in h.having("files/" + HELD) and again(h.base, name)[0] == 1)
        rc, text = again(h.base, "2026-01-01T00:00")
        r = run(h.base, h.box)
        ok("all since a time: the five others are read and loaded", rc == 0 and text.startswith("5 e-mail(s)")
           and h.box.asked == ["k0", "k1", "k2", "k4", "k5"] and set(r["loaded"]) == csvs(*range(6)) and not r["errors"],
           f"{text} {h.box.asked} {r['loaded']} {r['errors']}")
        run(h.base, h.box)
        ok("…and nothing is left to do", h.box.asked == [], str(h.box.asked))


attempt("both_commands", both_commands)


def one_api_report():
    """The report API: an entry that is no report, and a report that cannot be saved, among good ones."""
    listed = ["made up", None, *({"file": n.replace(".zip", ".csv"), "id": f"made-up-{i}"} for i, n in enumerate((BAD, GOOD)))]

    def save(it, dest, *_a, keep_free=0):
        if "scan_bad" in it["file"]:
            raise PermissionError(errno.EACCES, OWN_TEXT)
        (dest / it["file"]).write_text("x")
        return dest / it["file"], 1, "0" * 64
    api, stats, said = sp.report_api, collections.Counter(), Lines()
    logger = logging.getLogger("made-up-api")
    logger.propagate = False
    logger.addHandler(said)
    with folder() as d, mock.patch.object(api, "creds", lambda env: ("k", "s")), mock.patch.object(api, "call", lambda *_a: list(listed)), \
            mock.patch.object(api, "_download", save):
        new = api.pull(Path(d), Path(d) / "attachments_backup", 1, 2, stats, logger, env={})
    ok("the API: one report that cannot be saved is counted, the other is there", new == 1 and stats["api_failed"] == 1 and stats["api_bad_items"] > 0, str(stats))
    ok("…its log line has the kind of the error, not its text", any("PermissionError" in x for x in said.lines) and OWN_TEXT not in " ".join(said.lines))


attempt("one_api_report", one_api_report)


def release_cut_short():
    """A release that fails after some of it was taken: what is loaded is never called held, and the next run finishes it."""
    def action(base):
        db = sqlite3.connect(base / ".mail_state.sqlite")
        try:
            return db.execute("SELECT action FROM mail_auth WHERE key = 'k'").fetchone()[0]
        finally:
            db.close()
    two = email.message_from_bytes(mail(numbered(1), FORGED), policy=policy.default)
    two.add_attachment(zipped(numbered(2)), maintype="application", subtype="zip", filename=numbered(2))
    real_move = shutil.move
    # what cannot be moved, what is loaded that run, and what the sender log then says
    cases = (("the folder itself, last", lambda src, name: src.endswith(name), csvs(1, 2), "released"),
             ("the second of two files", lambda src, _name: "scan_n2-" in src, csvs(1), "released"),
             ("the first file", lambda src, _name: "scan_n1-" in src, set(), "quarantined"))
    for label, stuck, loaded, said in cases:
        with folder() as d:
            base = Path(d)
            run(base, Box([("k", two.as_bytes())]), "enforce")
            q = mail_auth.quarantine_dir(base, "k")
            mail_auth.request_release(q, "made up")

            def move(src, dst, stuck=stuck, name=q.name):
                if stuck(str(src), name):
                    raise OSError(errno.EACCES, OWN_TEXT)
                return real_move(src, dst)
            for time_ in ("", ", again"):
                with mock.patch.object(shutil, "move", move):
                    r = run(base, Box([]), "enforce")
                ok(f"a release fails at {label}{time_}: said, and the record tells what is loaded", set(r["loaded"]) == loaded
                   and r["errors"].get("releases_failed", {}).get("count") == 1 and action(base) == said
                   and len(mail_auth.held(base)) == (0 if loaded else 1), f"{r['loaded']} {r['errors']} {action(base)}")
            r = run(base, Box([]), "enforce")
            ok("…the next run finishes it", set(r["loaded"]) == csvs(1, 2) and not r["errors"] and action(base) == "released"
               and not q.exists() and (q.parent / "released" / q.name).is_dir(), f"{r['loaded']} {r['errors']} {action(base)}")


attempt("release_cut_short", release_cut_short)


def given_up_ends():
    """How long a report given up is said: until it is there whole, or for GIVEN_UP_DAYS."""
    broken = b"PK no zip"
    for label in ("it arrives whole", "the days are over"):
        with folder() as d:
            base = Path(d)
            (base / "attachments_backup").mkdir()
            (base / "attachments_backup" / GOOD).write_bytes(broken)          # brought by nothing in the mail record
            for time_ in ("", ", and on the next run"):
                r = run(base, Box([]))
                ok(f"a broken zip that no e-mail brought: said as given up{time_}", "zips_given_up" in r["errors"], str(r["errors"]))
            if "whole" in label:
                r = run(base, Box([("k-good", mail(GOOD))]))
            else:
                db = sqlite3.connect(base / ".mail_state.sqlite")
                db.execute("UPDATE refetched SET last_at = '2026-01-01T00:00:00'")
                db.commit()
                db.close()
                r = run(base, Box([]))
            ok(f"…no longer once {label}", not r["errors"], str(r["errors"]))


attempt("given_up_ends", given_up_ends)


def mail_record_mode():
    """The mail record a run makes, also when the account's own umask would let others read it."""
    with folder() as d:
        old = os.umask(0o022)
        try:
            run(Path(d), Box([]))
        finally:
            os.umask(old)
        mode = (Path(d) / ".mail_state.sqlite").stat().st_mode & 0o777
        ok("the mail record a run makes is for its own account only (0600)", mode == 0o600, oct(mode))


attempt("mail_record_mode", mail_record_mode)


def not_given_up():
    """Never called given up: a report still being fetched, and one that is there by another way."""
    two = email.message_from_bytes(mail(numbered(1), content=lambda _z: b"x"), policy=policy.default)
    two.add_attachment(b"x", maintype="application", subtype="zip", filename=numbered(2))
    with folder() as d:
        r = run(Path(d), Box([("k", two.as_bytes())]))
        ok("two broken zips in one e-mail: it is read again, neither is given up", set(r["errors"]) == {"zips_bad_deleted"}, str(r["errors"]))
        r = run(Path(d), Box([("k", mail(numbered(1)))]))
        ok("…the next run reads it", r["loaded"] == sorted(csvs(1)) and not r["errors"], f"{r['loaded']} {r['errors']}")

    def not_saved(path, data):
        if path.name == "first.txt":
            raise OSError(errno.EACCES, OWN_TEXT)
        return real_write(path, data)
    with folder() as d:
        base, box, said = Path(d), Box([("k", mail(BAD, first="first.txt", content=lambda _z: b"x"))]), []
        with mock.patch.object(sp, "atomic_write", not_saved):
            for _ in range(AGAIN + 3):
                r = run(base, box)
                said.append((box.asked, sorted(r["errors"])))
        ok("a broken zip whose e-mail is read again for another file that cannot be saved: not given up while it is",
           said == [(["k"], ["attachments_failed", "zips_bad_deleted"])] * (AGAIN + 3), str(said))
        for _ in range(2):
            r = run(base, box)
        ok("…given up once that file is saved and nothing reads the e-mail again", box.asked == [] and set(r["errors"]) == {"zips_given_up"},
           f"{box.asked} {r['errors']}")
    with folder() as d:
        base = Path(d)
        (base / "attachments_backup").mkdir()
        (base / "attachments_backup" / GOOD).write_bytes(b"x")
        r = run(base, Box([]))
        ok("a broken zip that nothing brought is given up", set(r["errors"]) == {"zips_bad_deleted", "zips_given_up"}, str(r["errors"]))
        (base / "attachments_backup" / GOOD_CSV).write_text('"timestamp","ip"\n"2026-12-20 00:00:01","192.0.2.1"\n')   # as the API saves it
        r = run(base, Box([]))
        ok("…its report comes as a CSV, as the API gives it: loaded, and not said on that run", r["loaded"] == [GOOD_CSV] and not r["errors"],
           f"{r['loaded']} {r['errors']}")
        for p in (base / "sorting_backup").rglob(GOOD_CSV):
            p.unlink()                                   # as SORTED_KEEP_DAYS does once it is loaded
        r = run(base, Box([]))
        ok("…nor once its sorted copy is removed", not r["errors"], str(r["errors"]))


attempt("not_given_up", not_given_up)


def later(base, days):
    """Lets `days` days go by for the mail record's broken files and wanted links."""
    db = sqlite3.connect(base / ".mail_state.sqlite")
    for read, write in (("SELECT last_at, file FROM refetched", "UPDATE refetched SET last_at = ? WHERE file = ?"),
                        ("SELECT since, url FROM wanted", "UPDATE wanted SET since = ? WHERE url = ?")):
        for then, name in db.execute(read).fetchall():
            db.execute(write, ((sp.dt.datetime.fromisoformat(then) - sp.dt.timedelta(days=days)).isoformat(), name))
    db.commit()
    db.close()


class Recent(Box):
    """A mailbox whose e-mails are `age` days old: listed only when the run looks back that far."""
    age = 0

    def list(self, days):
        return super().list(days) if self.age <= days else []


class Aged(Recent):
    """Recent, with ids that last: a message is handed over by its id also when it is no longer listed. `gone`: deleted."""
    KEY, gone_keys, failed, gone = "", (), 0, 0
    lasting, again = (getattr(getattr(ms, "_ById", None), n, None) for n in ("lasting", "again"))

    def fetch(self, items):
        self.asked, self.failed, self.gone = [], 0, 0

        def get(key, _mid):
            self.asked.append(key)
            if key in self.gone_keys:
                error = ms.MailSourceError("made up")
                error.status = 404
                raise error
            return dict(self.msgs)[key]
        yield from ms._each(self, items, get)


def disk(free_mb):
    """The disk has so much free: 1024 MB of it must stay so (ZIP_KEEP_FREE_MB)."""
    return mock.patch.object(sp.zip_limits.shutil, "disk_usage", lambda _p: collections.namedtuple("Usage", "free")(free_mb * 2**20))


def waits(base):
    """The rows of the mail record's table of e-mails that wait for room."""
    with contextlib.closing(sqlite3.connect(base / ".mail_state.sqlite")) as db:
        return db.execute("SELECT * FROM waiting ORDER BY rowid").fetchall()


def waited_since(base, days):
    """The e-mails noted as waiting have waited for so many days."""
    with contextlib.closing(sqlite3.connect(base / ".mail_state.sqlite")) as db:
        db.execute("UPDATE waiting SET since = ?", ((sp.dt.datetime.now() - sp.dt.timedelta(days=days)).isoformat(timespec="seconds"),))
        db.commit()


def waited_for_room():
    """An attachment that found no room is saved once there is, also when its e-mail is older than the days a run lists."""
    with folder() as d:
        base, box = Path(d), Aged([("k-old", mail(GOOD))])
        with disk(1000):
            r = run(base, box)
        ok("no room on the disk: the attachment is not saved, said", r["loaded"] == [] and "attachments_failed" in r["errors"], str(r["errors"]))
        rows = waits(base)
        ok("…what is noted of the e-mail is the mailbox's id for it and a time", len(rows) == 1 and rows[0][:2] == ("k-old", "k-old")
           and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", rows[0][2]) and len(rows[0]) == 3, str(rows))
        box.age = 40
        with disk(1000):
            r = run(base, box)
        ok("…too old to be listed and still no room: not asked for, the log says it waits", box.asked == [] and "still wait for room" in r["log"], r["log"][-300:])
        r = run(base, box)
        ok("…with room: read, its report is loaded", box.asked == ["k-old"] and r["loaded"] == [GOOD_CSV] and not r["errors"], f"{box.asked} {r['errors']}")
        run(base, box)
        ok("…and then it is finished", box.asked == [] and waits(base) == [], str(box.asked))


def waited_is_checked():
    """What is asked for again is checked as any other e-mail: the mark of one that waited is no way past the sender check."""
    with folder() as d:
        base, box = Path(d), Aged([("k-old", mail(GOOD))])
        with disk(1000):
            run(base, box, "enforce")
        box.age, box.msgs = 40, [("k-old", mail(GOOD, FORGED))]
        r = run(base, box, "enforce")
        ok("an e-mail asked for again whose signature fails: held back, nothing of it loaded", box.asked == ["k-old"] and r["loaded"] == []
           and len(mail_auth.held(base)) == 1 and not (base / "attachments_backup" / GOOD).exists(), f"{box.asked} {r['loaded']}")
    with folder() as d:
        base, box = Path(d), Aged([("k-old", mail(GOOD))])
        with disk(1000):
            run(base, box)
        box.age = 40
        with disk(1024):                                  # enough to ask for it, not for the file itself
            r = run(base, box)
        ok("…and the disk is asked again before its file is written", box.asked == ["k-old"] and r["loaded"] == [] and len(waits(base)) == 1,
           f"{box.asked} {r['loaded']}")


def waited_and_gone():
    with folder() as d:
        base, box = Path(d), Aged([("k-old", mail(GOOD))])
        with disk(1000):
            run(base, box)
        box.age, box.gone_keys = 40, ("k-old",)
        r = run(base, box)
        ok("an e-mail that waited and was deleted: said, asked for once", box.asked == ["k-old"] and "emails_gone" in r["warnings"]
           and waits(base) == [], f"{box.asked} {r['warnings']}")


def waited_nearly_too_long():
    """Up to the last of the 60 days an e-mail is read by itself, however old it is, and the guide says so."""
    with folder() as d:
        base, box = Path(d), Aged([("k-old", mail(GOOD))])
        with disk(1000):
            run(base, box)
        waited_since(base, 59)
        box.age = 70
        r = run(base, box)
        ok("an e-mail that waited 59 days, no longer listed: read by itself, its report is loaded, nothing said", box.asked == ["k-old"]
           and r["loaded"] == [GOOD_CSV] and not r["errors"] and "emails_waited_out" not in r["warnings"], f"{box.asked} {r['errors']} {r['warnings']}")
    guide = " ".join((Path(sp.__file__).parent / "README.md").read_text(encoding="utf-8").split())
    ok("…README.md says so, with the days the code has", f"for up to {ms.MailState.WAITING_DAYS} days, also when it is older than `EMAIL_DAYS`" in guide)


def waited_too_long():
    """After 60 days an e-mail is no longer asked for, and that is said: once, and only of one that is lost."""
    said = "1 e-mail(s) waited 60 days for room on the disk and are no longer asked for; load them with shadowserver run --days N"
    for label, age, read, lost in (("no longer listed: not asked for, and said by the log and the bell", 70, False, True),
                                   ("still listed: read as any other, nothing said", 0, False, False),
                                   ("read meanwhile: nothing said", 70, True, False)):
        with folder() as d:
            base, box = Path(d), Aged([("k-old", mail(GOOD))])
            with disk(1000):
                run(base, box)
            waited_since(base, 61)
            if read:
                with contextlib.closing(sqlite3.connect(base / ".mail_state.sqlite")) as db:
                    db.execute("INSERT INTO messages VALUES ('k-old', ?)", (sp.dt.datetime.now().isoformat(),))
                    db.commit()
            box.age = age
            r = run(base, box)
            ok(f"an e-mail that waited over 60 days, {label}", box.asked == ([] if age else ["k-old"]) and waits(base) == []
               and r["log"].count(said) == lost and ("emails_waited_out" in r["warnings"]) == lost, f"{box.asked} {r['warnings']}")
            ok("…and the next run says nothing of it", said not in run(base, box)["log"])


def many_wait():
    """Very many large e-mails on a full disk: how many are noted has a ceiling, the first ones stay."""
    with folder() as d, mock.patch.object(ms.MailState, "WAITING_MAX", 5):
        base, box = Path(d), Aged([(f"k{i}", mail(numbered(i))) for i in range(12)])
        with disk(1000):
            r = run(base, box)
        ok("twelve e-mails without room, at most five noted: the first five, the log says how many more",
           [w[0] for w in waits(base)] == [f"k{i}" for i in range(5)] and "7 more e-mail(s) wait" in r["log"], str(waits(base)))
        said = r["warnings"].get("emails_not_noted", {})
        ok("…and so does the bell, with what to run", said.get("count") == 7 and "shadowserver run --days N" in said.get("text", ""), str(said))
        r = run(base, box)
        ok("…nothing of it once there is room", "emails_not_noted" not in r["warnings"], str(r["warnings"]))
        ok("…the others are still listed: with room all twelve are loaded", set(r["loaded"]) == csvs(*range(12)) and not r["errors"], str(r["errors"]))
    with folder() as d:
        st = ms.MailState(Path(d) / "s.sqlite")
        t0 = time.monotonic()
        over = [st.wait_for_room([(f"k{n}-{i}", "1") for i in range(20000)]) for n in range(2)]
        left, took = st.waiting(), time.monotonic() - t0
        st.close()
        ok("forty thousand e-mails without room: the first thousand are noted", over == [19000, 20000] and len(left) == ms.MailState.WAITING_MAX == 1000
           and left[0] == ("k0-0", "1") and took < 20, f"{over} {len(left)} {took:.1f}")


def waiting_table_damaged():
    """The table is missing, or is not what it should be: none waits, and the run goes on."""
    for label, broken in (("missing", "DROP TABLE waiting"), ("another one", "ALTER TABLE waiting RENAME COLUMN since TO x")):
        with folder() as d:
            base, box = Path(d), Aged([("k-good", mail(GOOD))])
            real = ms.MailState.__init__

            def damaged(self, path, _real=real, _sql=broken):
                _real(self, path)
                with contextlib.suppress(sqlite3.OperationalError):         # already so since the run before
                    self.db.execute(_sql)
            with mock.patch.object(ms.MailState, "__init__", damaged):
                with disk(1000):
                    r = run(base, box)
                said = "could not be looked up" in r["log"] and "could not be noted" in r["log"]
                ok(f"the table of those that wait is {label}, no room: the run ends as usual, said in the log",
                   r["raised"] is None and set(r["errors"]) == {"attachments_failed"} and said, f"{r['raised']} {r['errors']}")
                r = run(base, box)
                ok("…with room the e-mail, still listed, is loaded", r["loaded"] == [GOOD_CSV] and not r["errors"], str(r["errors"]))


def link_waited():
    """A report that comes as a link and finds no room: its e-mail waits too."""
    with folder() as d:
        base, box = Path(d), Aged([("k-link", link_mail(1))])
        content = zipped(GOOD)
        with mock.patch("requests.Session", lambda: OneDownload(content, {})):
            with disk(1000):
                r = run(base, box)
            ok("a link's report without room: said, its e-mail is noted", "links_failed" in r["errors"] and [w[0] for w in waits(base)] == ["k-link"], str(r["errors"]))
            box.age = 40
            r = run(base, box)
        ok("…with room, too old to be listed: downloaded and loaded", box.asked == ["k-link"] and r["loaded"] == [GOOD_CSV] and not r["errors"],
           f"{box.asked} {r['errors']}")


def imap_waited():
    """IMAP: asked for by its UID, and only while the folder is numbered as it was."""
    raws = {100: mail(GOOD)}
    for numbering, label, read in (("7", "the folder is numbered as before: read by its UID", True), ("8", "it is numbered anew: not asked for", False)):
        with folder() as d:
            base, server = Path(d), ImapServer(raws, set(), "")
            with disk(1000):
                imap_run(base, server)
            server.numbering, server.search, before = [numbering], lambda *_a: ("OK", [b""]), server.fetches
            r = imap_run(base, server)
            ok(f"IMAP, an e-mail that waited, no longer listed, {label}", (server.fetches - before, r["loaded"]) == ((1, [GOOD_CSV]) if read else (0, [])),
               f"{server.fetches - before} {r['loaded']} {r['errors']}")
    for source, key, theirs in ((ms.GmailSource, "gmail:a1", "graph:id:a1"), (ms.GraphSource, "graph:id:a1", "gmail:a1")):
        src = source.__new__(source)
        ok(f"{source.__name__}: asks for its own message by its id, never for another mailbox's", src.again(key, "a1") == (key, "a1")
           and src.lasting(key, "a1") == "a1" and src.again(theirs, "a1") is None)
    src = ms.ImapSource.__new__(ms.ImapSource)
    src.uidvalidity, src.uids = "7", {}
    ok("IMAP: only a number is taken for a UID", src.again("imap:7:1:*", "1:*") is None and src.lasting("imap:7:102", b"1") == "" and src.uids == {})


print("An e-mail whose files found no room on the disk")
for group in (waited_for_room, waited_is_checked, waited_and_gone, waited_nearly_too_long, waited_too_long, many_wait, waiting_table_damaged, imap_waited):
    attempt(group.__name__, group)


def old_env_copy():
    """A platform folder not in use still has a copy of .env with the administrator password: its name is said, nothing of the copy."""
    old_word, account = "Made-Up-Old-Password-2", "madeup_admin"
    text = f"MONGO_USER={account}\nMONGO_PASSWORD={old_word}\n"
    for where, content, said in (("", text, True), ("data", text, True), ("env_backups", text, True), ("linked", text, False),
                                 ("env_backups", text.replace(old_word, ""), False)):
        with folder() as d:
            base = Path(d)
            used, old = base / "in-use", base / "platform"
            for p in (used, old):
                (p / "deploy").mkdir(parents=True)
                (p / "app.py").touch()
                (p / "deploy" / "stale_files.py").touch()
            (old / where).mkdir(exist_ok=True)
            copy = old / where / ".env.before-made-up"
            copy.write_text(content)
            if where == "linked":
                (old / ".env.before-link").symlink_to(copy)
                (old / "env_backups").symlink_to(old / "linked")
            with mock.patch.object(sp, "PROJECT_DIR", base / "database"), mock.patch.dict(os.environ, {"PLATFORM_DIR": str(used)}):
                r = run(base, Box([]))
            warning = r["warnings"].get("env_copy", {"count": 0, "text": ""})
            status = (base / "pipeline_status.json").read_text()
            ok(f"an old copy of .env in {where or 'the folder itself'}, {'said by the folder' if said else 'nothing to say'}",
               r["raised"] is None and warning["count"] == said and ("password: platform (" in warning["text"]) == said
               and ("env_copy" in status) == said, f"{r['raised']} {warning}")
            everything = r["log"] + status + str(r["warnings"]) + str(r["errors"])
            ok("…nothing of the copy is in the log or the status, and it is as it was", not any(x in everything for x in (old_word, account, "before-made-up"))
               and copy.read_text() == content)


print("An old copy of .env in a platform folder not in use")
attempt("old_env_copy", old_env_copy)


def not_brought_again():
    """A broken zip's e-mail is read again; what it does not bring again within a day is said by name."""
    broken, whole = [("k", mail(BAD, content=lambda _z: b"x"))], [("k", mail(BAD))]
    bad_csv, once, given = BAD.replace(".zip", ".csv"), {"zips_bad_deleted"}, {"zips_given_up"}

    def first(base, box=None):
        r = run(base, box or Box(broken))
        ok("a broken zip: said, not given up", set(r["errors"]) == once, str(r["errors"]))
    with folder() as d:
        base = Path(d)
        first(base)
        r = run(base, Box([]))
        ok("its e-mail was deleted: nothing more on the next run", not r["errors"], str(r["errors"]))
        later(base, 2)
        said = [run(base, Box([]))["errors"] for _ in range(2)]
        ok("…after a day named on every run", all(set(e) == given and BAD in e["zips_given_up"]["text"] for e in said), str(said))
        later(base, 8)
        r = run(base, Box([]))
        ok("…for 7 days", not r["errors"], str(r["errors"]))
    with folder() as d:
        base, box = Path(d), Recent(broken)
        first(base, box)
        later(base, 2)
        box.age = 8
        r = run(base, box)
        ok("its e-mail is older than the days a run looks back: named", box.asked == [] and set(r["errors"]) == given, f"{box.asked} {r['errors']}")
    with folder() as d:
        base, box = Path(d), Box([("k", mail(BAD, FORGED, content=lambda _z: b"x"))])
        run(base, box, "enforce")
        mail_auth.request_release(mail_auth.quarantine_dir(base, "k"), "made up")
        r = run(base, box, "enforce")
        ok("a released e-mail's broken zip: said, not given up", set(r["errors"]) == once, str(r["errors"]))
        r = run(base, box, "enforce")
        ok("…the e-mail is read again and held back again", box.asked == ["k"] and len(mail_auth.held(base)) == 1 and not r["errors"], str(r["errors"]))
        later(base, 2)
        r = run(base, box, "enforce")
        ok("…after a day named, with what to do", set(r["errors"]) == given and "release their e-mail again" in r["errors"]["zips_given_up"]["text"], str(r["errors"]))
    for label, days in (("half an hour", 0.02), ("two days, the computer was off", 2)):
        with folder() as d:
            base = Path(d)
            first(base)
            later(base, days)
            r = run(base, Box(whole))
            ok(f"the next run after {label}, and it comes whole: loaded, nothing said", r["loaded"] == [bad_csv] and not r["errors"], f"{r['loaded']} {r['errors']}")
            later(base, 2)
            r = run(base, Box(whole))
            ok("…nor two days later", not r["errors"], str(r["errors"]))
    with folder() as d:
        base = Path(d)
        first(base)
        later(base, 2)
        first(base)                                      # read again after two days, and broken again: tried once more
    for label, box, loaded, errors in (("it comes whole", Box(whole), [bad_csv], set()), ("its e-mail is gone", Box([]), [], given)):
        with folder() as d:
            base = Path(d)
            first(base)
            said = []
            for days in (2, 8):
                later(base, days)
                said.append(set(run(base, Down([]))["errors"]))
            ok("the mailbox cannot be read for days: that is said, the report is not given up", said == [{"email_failed"}] * 2, str(said))
            r = run(base, box)
            ok(f"…read again, {label}: {'named' if errors else 'loaded, nothing said'}", r["loaded"] == loaded and set(r["errors"]) == errors,
               f"{r['loaded']} {r['errors']}")
    with folder() as d:
        base, box = Path(d), Box([("k", link_mail(1))])
        with mock.patch.object(sp, "_download_links", zip_downloads(iter([b"x"]))):
            first(base, box)
        later(base, 2)
        with mock.patch.object(sp, "_download_links", downloads(fail={"https://dl.shadowserver.org/made-up-1"})):
            r = run(base, box)
        ok("a link's broken zip, the link failing for days: said as a link still tried, not given up", set(r["errors"]) == {"links_failed"}, str(r["errors"]))
        with mock.patch.object(sp, "_download_links", zip_downloads(iter([zipped(GOOD)]))):
            r = run(base, box)
        ok("…and loaded once it is there", r["loaded"] == [GOOD_CSV] and not r["errors"], f"{r['loaded']} {r['errors']}")


attempt("not_brought_again", not_brought_again)


def given_up_order():
    """Two broken zips of one e-mail, the one with no try left first; and a report folder that cannot be opened."""
    with folder() as d:
        base = Path(d)
        st = ms.MailState(base / ".mail_state.sqlite")
        for _ in range(AGAIN):                           # a.zip has used its tries, b.zip has not
            st.mark_files([("a.zip", "k")])
            st.mark_messages(["k"])
            st.forget_file("a.zip")
        st.mark_files([("a.zip", "k"), ("b.zip", "k")])
        st.mark_messages(["k"])
        ok("the first has no try left, the second opens their e-mail again", (st.forget_file("a.zip"), st.forget_file("b.zip")) == (-1, 1))
        ok("…so the first may still come: not named", st.given_up(7) == [], str(st.given_up(7)))
        later(base, 2)
        ok("…named after a day", st.given_up(7) == ["a.zip"], str(st.given_up(7)))
        st.close()
    with folder() as d:
        base, real = Path(d), os.stat
        s = mock.Mock(attachments_dir=base / "attachments_backup", sorting_dir=base / "sorting_backup")
        for name in ("locked", "scan_good"):
            (s.sorting_dir / name).mkdir(parents=True)
        (s.sorting_dir / "scan_good" / GOOD_CSV).write_text("x")

        def refused(path, *a, **k):
            if "locked" in str(path):
                raise PermissionError(errno.EACCES, "made up")
            return real(path, *a, **k)
        with mock.patch.object(os, "stat", refused):
            found = [sp._is_there(s, name) for name in (GOOD, BAD)]
        ok("a report folder that cannot be opened: the others are still looked in", found == [True, False], str(found))


attempt("given_up_order", given_up_order)


def moved_back():
    """A file kept in quarantine under another name: its note gives the way back, and that way no row is stored twice."""
    name = GOOD_CSV
    with folder() as d:
        base, mongo = Path(d), Mongo()
        run_loading(base, Box([("k", mail(GOOD))]), mongo)
        home = next((base / "sorting_backup").rglob(name))
        for _ in range(2):
            text = home.read_text()
            where = base / sp._quarantine_loader(str(home), base, home.parent.name, "a test")
            home.write_text(text)
        note = Path(f"{where}.reason.txt").read_text()
        ok("the second one of a name: the number stands at the end, and the note gives its own name and place",
           re.fullmatch(re.escape(name[:-4]) + r"-\d+\.csv", where.name) and f"its own name, {name}" in note
           and str(home.relative_to(base)) in note, f"{where.name} {note}")
        before = len(mongo.stored())
        journal = sp.Journal(base / ".pipeline_state.sqlite")
        journal.remember([(home.parent.name, name, -1, -1, sp.QUARANTINED_PART)])      # as the loader marks one it sets aside
        journal.close()
        shutil.move(where, home)
        r = run_loading(base, Box([]), mongo)
        ok("…moved back that way it is read again, and no row is stored twice", len(mongo.stored()) == before and r["stats"]["rows_duplicates"] == before
           and not r["errors"], f"{mongo.stored()} {r['errors']} {r['stats']}")


attempt("moved_back", moved_back)


def released_three_times():
    """The same e-mail, held back and released again and again (shadowserver run --all)."""
    with folder() as d:
        base, box = Path(d), Box([("k", mail(GOOD, FORGED))])
        q = mail_auth.quarantine_dir(base, "k")
        for time_ in ("first", "second", "third"):
            state = ms.MailState(base / ".mail_state.sqlite")
            state.db.execute("DELETE FROM messages")          # as --all: read as if never read
            state.db.commit()
            state.close()
            run(base, box, "enforce")
            held_ = q.is_dir()
            mail_auth.request_release(q, "made up")
            r = run(base, Box([]), "enforce")
            done = q.parent / "released" / q.name
            ok(f"the {time_} release of one e-mail goes through", held_ and not r["errors"] and not q.exists()
               and (done / "meta.json").is_file() and not (done / q.name).exists(), str(r["errors"]))


attempt("released_three_times", released_three_times)


def imap_numbered_anew():
    """The connection breaks during the listing, and the server numbers its messages anew: no old number is asked for."""
    raws = {100 + i: mail(numbered(i)) for i in range(12)}
    for label, numbering in (("at once", ["7", "8"]), ("after it was away", ["7", None, "8"])):
        with folder() as d:
            base, server = Path(d), ImapServer(raws, set(), "closed")
            server.no_headers, server.numbering = {106}, numbering
            with mock.patch.object(ms.ImapSource, "LIST_BATCH", 5):
                r = imap_run(base, server)
            ok(f"IMAP, numbered anew during the listing, {label}: said, and nothing read under an old number", r["raised"] is None
               and "email_failed" in r["errors"] and server.fetches == 0 and not r["loaded"], f"{server.fetches} {r['loaded']} {r['errors']}")
            server = ImapServer(raws, set(), "")
            server.numbering = ["8"]
            r = imap_run(base, server)
            ok("…and all are loaded on the next run", set(r["loaded"]) == csvs(*range(12)) and not r["errors"], str(r["errors"]))
    with folder() as d:
        server = ImapServer(raws, set(), "closed")
        server.no_headers, server.no_number, server.numbering = {106}, {108}, ["7", "7", "7", "8"]
        with mock.patch.object(ms.ImapSource, "LIST_BATCH", 5):
            r = imap_run(Path(d), server)
        ok("IMAP, numbered anew while a batch is listed one by one: the same", "email_failed" in r["errors"] and server.fetches == 0
           and not r["loaded"], f"{r['raised']} {server.fetches} {r['loaded']} {r['errors']}")


attempt("imap_numbered_anew", imap_numbered_anew)


class SignIns(ImapServer):
    """The same server behind the real _connect(): sign-in number 2 is refused, or its folder is not there."""

    def __init__(self, raws, second):
        super().__init__(raws, set(), "closed")
        self.second, self.no_headers = second, {106}

    def login(self, *_a):
        self.signins += 1
        if self.signins == 2 and self.second == "sign-in":
            raise imaplib.IMAP4.error("made up")

    def select(self, *_a, **_k):
        self.there = self.signins != 2 or self.second != "folder"
        return ("OK" if self.there else "NO"), [b"made up"]

    def response(self, _what):
        return "OK", [b"7" if self.there else None]


def imap_sign_in_refused_once():
    """The connection breaks during the listing and the next sign-in does not go through: what is listed is read all the same."""
    raws = {100 + i: mail(numbered(i)) for i in range(12)}
    for second in ("sign-in", "folder"):
        with folder() as d:
            base, server = Path(d), SignIns(raws, second)
            settings = {"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p"}
            with mock.patch.object(ms.ImapSource, "LIST_BATCH", 5), mock.patch("imaplib.IMAP4_SSL", lambda *_a, **_k: server):
                r = run(base, ms.ImapSource(settings))
            ok(f"IMAP, the second {second} is refused during the listing: the five listed are loaded, the rest is counted",
               set(r["loaded"] or []) == csvs(*range(5)) and "email_failed" not in r["errors"]
               and r["errors"]["emails_not_fetched"]["count"] == 7 and server.signins == 3, f"{r['raised']} {r['loaded']} {r['errors']} {server.signins}")
            r = imap_run(base, ImapServer(raws, set(), ""))
            ok("…the next run reads the seven others only", set(r["loaded"]) == csvs(*range(12)) and r["stats"]["emails"] == 7
               and not r["errors"], f"{r['stats']['emails']} {r['errors']}")
    with folder() as d:
        base = Path(d)
        with failing_for(10):
            imap_run(base, ImapServer(raws, set(), ""))
        again(base, LONG_AGO)
        server = SignIns(raws, "sign-in")
        with mock.patch.object(ms.ImapSource, "LIST_BATCH", 5), mock.patch("imaplib.IMAP4_SSL", lambda *_a, **_k: server):
            r = run(base, ms.ImapSource(settings))
        text = r["warnings"].get("emails_again_missing", {}).get("text", "")
        ok("IMAP, a held e-mail asked for again was not listed because the listing broke off: said so, not called older or gone",
           "7 e-mail(s) could not be listed" in text and "older" not in text and "no longer" not in text, f"{text} {r['errors']}")
        r = imap_run(base, ImapServer(raws, set(), ""))
        ok("…its request stays: the next run reads it", numbered(10).replace(".zip", ".csv") in r["loaded"] and not r["errors"]
           and "emails_again_missing" not in r["warnings"], f"{r['errors']} {r['warnings']}")


attempt("imap_sign_in_refused_once", imap_sign_in_refused_once)


def numbers_that_are_none():
    """A number of .env with a comment behind it, or 0: before, most of these ended the run with no status, none was named."""
    for name in sp.worker_settings.NUMBERS:
        for value in ("7 # made-up-words", "0", ""):
            # WORKERS 0: as many as the processor cores; MONGO_CACHE_GB: read as mongod.conf reads it, the comment left out
            named = bool(value) and (name, value) not in (("WORKERS", "0"), ("MONGO_CACHE_GB", "7 # made-up-words"))
            with folder() as d, mock.patch.dict(os.environ, {name: value, "MAIL_PROVIDER": "imap"}):
                r = run(Path(d), Box([("k-good", mail(GOOD))]))
                said = r["warnings"].get("bad_numbers", {"count": 0, "text": ""})
                ok(f"{name}={value}: the report is loaded, {'the log and the status name the setting, never its value' if named else 'nothing to say'}",
                   r["raised"] is None and r["loaded"] == [GOOD_CSV] and not r["errors"] and said["count"] == named
                   and (name in said["text"]) == named and (f"[SETTINGS] {name}" in r["log"]) == named and "made-up-words" not in r["log"],
                   f"{r['raised']} {r['loaded']} {r['errors']} {said}")
                status = Path(d) / "pipeline_status.json"
                ok("…the run's status is written, and says so", status.is_file() and ("bad_numbers" in status.read_text()) == named)


attempt("numbers_that_are_none", numbers_that_are_none)


class Killed(BaseException):
    """The run is ended from outside: nothing after it is done."""


def release_killed():
    """A run killed after the released files moved and before their folder did."""
    real_move = shutil.move
    with folder() as d:
        base = Path(d)
        run(base, Box([("k", mail(GOOD, FORGED))]), "enforce")
        q = mail_auth.quarantine_dir(base, "k")
        mail_auth.request_release(q, "made up")

        def move(src, dst):
            if str(src).endswith(q.name):
                raise Killed
            return real_move(src, dst)
        try:
            with mock.patch.object(shutil, "move", move):
                mail_auth.take_releases(base, base / "attachments_backup")
        except Killed:
            pass
        ok("a release killed half way: its file is out, its folder is not, and it is not called held", (base / "attachments_backup" / GOOD).is_file()
           and q.is_dir() and not mail_auth.held(base))
        said = Lines()
        logging.getLogger("mail_auth").addHandler(said)
        try:
            r = run(base, Box([]), "enforce")
        finally:
            logging.getLogger("mail_auth").removeHandler(said)
        ok("…the next run finishes it, and never says it was not released", r["loaded"] == [GOOD_CSV] and not r["errors"] and not q.exists()
           and "RELEASED by" in r["log"] and not said.lines, f"{r['loaded']} {r['errors']} {said.lines}")


attempt("release_killed", release_killed)


class OneDownload:
    """requests.Session for one link: a file of this name and content, its size announced or not."""

    def __init__(self, content, headers):
        self.content, self.status_code = content, 200
        self.headers = {"Content-Disposition": f'attachment; filename="{GOOD}"', **headers}

    def get(self, *_a, **_k):
        return contextlib.nullcontext(self)

    def mount(self, *_a):
        pass

    close = mount

    def iter_content(self, chunk_size=0):
        return [self.content]


def came_again_elsewhere():
    """Another content under a name that is there: a released e-mail's file, and a link's."""
    corrected = zipped(GOOD, '"timestamp","ip"\n"2026-12-20 00:00:01","192.0.2.99"\n"2026-12-20 00:00:02","192.0.2.98"\n')
    for label, content, count in (("the same", zipped(GOOD), 0), ("another", corrected, 1)):
        with folder() as d:
            base = Path(d)
            run(base, Box([("k-first", mail(GOOD)), ("k", mail(GOOD, FORGED, content=lambda _z, c=content: c))]), "enforce")
            mail_auth.request_release(mail_auth.quarantine_dir(base, "k"), "made up")
            r = run(base, Box([]), "enforce")
            ok(f"a released report whose name is there with {label} content: {'said' if count else 'nothing to say'}", not r["errors"]
               and r["warnings"].get("attachments_differ", {"count": 0})["count"] == count, f"{r['errors']} {r['warnings']}")
        size = {"Content-Length": str(len(content))}
        for how, headers, said in (("its size announced", size, count), ("no size announced", {}, 0),
                                   ("packed on the way", {**size, "Content-Encoding": "gzip"}, 0)):
            with folder() as d:
                stats = collections.Counter()
                (Path(d) / GOOD).write_bytes(zipped(GOOD))
                with mock.patch("requests.Session", lambda c=content, h=headers: OneDownload(c, h)):
                    got = sp._download_links({"https://dl.shadowserver.org/made-up-1"}, Path(d), 1, stats)
                ok(f"a link's report whose name is there with {label} content, {how}: {'said' if said else 'nothing to say'}",
                   stats["attachments_differ"] == said and [n for _, n in got] == [GOOD] and stats["links_skipped"] == 1, str(stats))


attempt("came_again_elsewhere", came_again_elsewhere)
attempt("link_waited", link_waited)


def true_texts():
    with folder() as d:
        base, box = Path(d), Box([("k-bad", mail(GOOD, content=lambda _z: b"PK no zip"))])
        real_unlink = Path.unlink

        def unlink(self, *a, **k):
            if self.name == GOOD:
                raise PermissionError(errno.EACCES, OWN_TEXT)
            return real_unlink(self, *a, **k)
        with mock.patch.object(Path, "unlink", unlink):
            r = run(base, box)
        ok("a broken zip that cannot be deleted: the log names that too", "or the zip not deleted: PermissionError" in r["log"]
           and set(r["errors"]) == {"zips_failed"}, str(r["errors"]))
    text = sp.run_problems(collections.Counter(links_given_up=1))[0][0]["text"]
    ok("links given up: not only those of released e-mails", "released" not in text and "ask Shadowserver" in text, text)


attempt("true_texts", true_texts)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
