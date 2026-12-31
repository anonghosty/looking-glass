#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache -I
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The second computer: keeps a copy of what happens in Looking Glass, and its encrypted backups, where somebody who breaks into the
server cannot reach them. One file, Python's own library only (docs/AFTER_A_BREAK_IN.md). On the second computer:
  sudo python3 -B lg_keep.py setup       asks for the server's line and for mail, and prints the line for the server
  sudo lg-keep show [--from T] [--to T] [--ip A] [--account CODE] [--event NAME] [--web]      what is kept, in the order of time
  sudo lg-keep check FOLDER           a copy of the server's audit log (audit.log, audit_archive/) against what is kept here
  sudo lg-keep settled                you looked into an alarm that the log does not fit: it is not repeated
On a clean computer, with the private backup key:
  python3 -B lg_keep.py open FOLDER KEY  the whole entries (FOLDER: a copy of /var/lib/lg-keep/events)
For the server's connection and for systemd: take, watch.

take: the one program that the server's key can start. It adds; it never reads out, changes or removes an entry. Every byte that
comes is a stranger's: fixed kinds of lines, fixed fields, nothing sent becomes a name or a path. Whoever stole the server's key can send
false new entries, but not change, shorten or remove what is kept: files only grow, and what goes, goes by its age on
this computer's clock; `outlived` says what a newer backup can and cannot do (tests/check_lg_keep.py, parts 6 and 9)."""
import argparse
import base64
import binascii
import collections
import datetime
import fcntl
import getpass
import gzip
import hashlib
import ipaddress
import json
import math
import os
import pwd
import re
import shutil
import signal
import smtplib
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import zlib
from email.message import EmailMessage

HOME, ETC, KEYS, USER = "/var/lib/lg-keep", "/etc/lg-keep", "/etc/ssh/lg-keep", "lg-keep"
PROGRAM, COMMAND = "/usr/local/lib/lg-keep/lg_keep.py", "/usr/local/sbin/lg-keep"
SSHD = "/etc/ssh/sshd_config.d/10-lg-keep.conf"
SSHD_RUN = "/run/sshd"
UNIT = "/etc/systemd/system/lg-keep-watch"
RUN = "/usr/bin/python3 -I -X pycache_prefix=/dev/null/looking-glass-no-pycache " + PROGRAM
GUIDE = "https://docs.p-l-g.org/AFTER_A_BREAK_IN/"
LINE_MAX, BATCH_LINES, BATCH_BYTES = 65536, 5000, 8 << 20
DAY_MAX, BEAT_ROOM = 100 << 20, 5 << 20      # a day's entries, and the same for the web's lines; heartbeats fit in after that
FREE = 1 << 30                               # room that a backup never takes
LAST = 16 << 20                              # and that no entry takes: this program's own notes and mails go on
BACKUPS_A_DAY, BACKUP_MAX = 2, 1 << 41
NO_ENTRY = 48 * 3600                         # a server with a daily signed backup writes an entry each day, also when nobody signs in
SILENT, NO_BACKUP, REPEAT, AGAIN, NOTE_EVERY = 900, 26 * 3600, 86400, 3600, 600
NOTES = ("full", "web_full", "refused", "backup_day", "backup_room", "backup_sum")      # what happened once; all else in a mail is still so
ONCE = ("quiet",)                            # still so, and told once until it is over; Monday's mail says it again
KEEP_EVENTS, KEEP_PART = 400, 3              # days
KINDS = {"platform": ".tar.gz", "db": ".archive.gz"}
DAY_FILE = re.compile(r"\d{4}-\d\d-\d\d\.jsonl")
BACKUP_FILE = re.compile(r"(platform|db)-(\d{4}-\d\d-\d\d)-([0-9a-f]{64})\.(?:tar|archive)\.gz\.(?:age|gpg)")
ASKED = re.compile(r"backup (platform|db) (\d{1,13}) ([0-9a-f]{64})")
SENDER = re.compile(r"lg-evidence v1 (ssh-ed25519 [A-Za-z0-9+/]{60,100}={0,2})")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")


# ---------------------------------------------------------------- what may come
def _text(most, pattern=None):
    return lambda v: isinstance(v, str) and len(v) <= most and v.isascii() and (not v or v.isprintable()) and (not pattern or bool(re.fullmatch(pattern, v)))


def _number(low, high, whole=False):
    return lambda v: isinstance(v, int if whole else (int, float)) and not isinstance(v, bool) and low <= v <= high


def _address(v):
    try:
        return isinstance(v, str) and "%" not in v and bool(ipaddress.ip_address(v))      # never compared as text: Python versions write one differently
    except ValueError:
        return False


HASH, WHEN = _text(64, r"[0-9a-f]{64}"), _number(0, 4102444800)
FIELDS = {
    "audit": {"h": HASH, "p": HASH, "t": WHEN, "e": _text(60, r"[a-z0-9_]+"), "u": _text(16, r"[0-9a-f]*"), "ip": lambda v: v == "" or _address(v)},
    "sealed": {"a": HASH, "b": HASH, "i": _number(0, 999, True), "n": _number(1, 1000, True), "d": _text(60000, r"[A-Za-z0-9+/]+={0,2}")},
    "web": {"t": WHEN, "ip": _address, "m": _text(210), "u": _text(600), "s": _number(0, 1999, True)},
    "beat": {"t": WHEN, "head": _text(64, r"(?:[0-9a-f]{64})?"), "rel": _text(40), "code": HASH, "bk": _text(64, r"(?:[0-9a-f]{64})?")},
    "end": {},
}


def parse(raw):
    """The line as a row, or None: too long, no JSON, another kind, a field too many or of another kind."""
    if len(raw) > LINE_MAX or not raw.endswith(b"\n"):
        return None
    try:
        row = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    fields = FIELDS.get(row.get("k")) if isinstance(row, dict) and isinstance(row.get("k"), str) else None
    if fields is None or set(row) != {"k", *fields} or not all(good(row[name]) for name, good in fields.items()):
        return None
    return row


# ---------------------------------------------------------------- files
def day(t):
    return time.strftime("%Y-%m-%d", time.gmtime(t))


def clock(t):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(t))


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            found = json.load(f)
        return found if isinstance(found, type(default)) else default
    except (OSError, ValueError):
        return default


def write_json(path, value):
    part = f"{path}.part"
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as f:
        json.dump(value, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(part, path)


def add(path, data):
    """At the end of the file, and on the disk before this returns."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with open(fd, "ab") as f:
        f.write(data)
        f.flush()
        os.fsync(fd)


def size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def rows_in(path, start=0):
    """The rows of a file of this program from this byte on; one that a stop cut is left out."""
    try:
        with open(path, "rb") as f:
            f.seek(start)
            for raw in f:
                try:
                    row = json.loads(raw)
                except ValueError:
                    continue
                if isinstance(row, dict):
                    yield row
    except FileNotFoundError:
        return


def day_files(folder):
    try:
        return sorted(n for n in os.listdir(folder) if DAY_FILE.fullmatch(n))
    except FileNotFoundError:
        return []


def lock(base, name, wait):
    """The open lock file, or None when another connection holds it for longer than `wait` seconds."""
    f = open(os.path.join(base, name), "ab")
    for left in range(wait, -1, -1):
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return f
        except OSError:
            time.sleep(1 if left else 0)
    f.close()
    return None


def stored(row, now, **more):
    """A row as it is kept: with the time it came, by this computer's clock."""
    return json.dumps({"at": round(now, 3), **row, **more}).encode() + b"\n"


# ---------------------------------------------------------------- take: the server's connection
class Keeper:
    def __init__(self, base, now=time.time):
        self.base, self.now = base, now
        for name in ("events", "web", "backups"):
            os.makedirs(os.path.join(base, name), 0o700, exist_ok=True)
        self.path = os.path.join(base, "state.json")
        self.state = {"head": "", "web": 0, "day": "", "size": 0, "heard": 0, "broken": 0, "full": "", "web_full": "", "left_out": 0,
                      "entry": 0, "came": {}, **read_json(self.path, {})}

    def note(self, kind, text):
        """For the mail of `watch`; a kind that comes again and again is written once in ten minutes."""
        path, now = os.path.join(self.base, "notes.jsonl"), self.now()
        last = self.state.setdefault("noted", {})
        if not 0 <= now - last.get(kind, 0) < NOTE_EVERY:
            last[kind] = now
            add(path, json.dumps({"at": now, "kind": kind, "text": text}).encode() + b"\n")

    def arrived(self, on, at, much):
        """How many entries came on which day, for the weekly mail: 15 days are enough. By this computer's clock, never a time that was sent."""
        came = self.state["came"]
        came[on] = came.get(on, 0) + much
        self.state.update(entry=at, came={d: came[d] for d in sorted(came)[-15:]})

    def catch_up(self):
        """What was written but not yet noted when this program was last stopped is not asked for again."""
        folder = os.path.join(self.base, "events")
        for name in day_files(folder):
            if name[:10] < self.state["day"]:
                continue
            path = os.path.join(folder, name)
            start = self.state["size"] if name[:10] == self.state["day"] else 0
            if size(path) > start:
                with open(path, "rb") as f:
                    f.seek(-1, os.SEEK_END)
                    whole = f.read(1) == b"\n"
                if not whole:
                    add(path, b"\n")
                for row in rows_in(path, start):
                    if row.get("k") == "audit":
                        self.state["head"] = row["h"]
                        self.arrived(name[:10], row["at"], 1)
                        if "after" in row:
                            self.state["broken"] = row["at"]
            self.state.update(day=name[:10], size=size(path))

    def hello(self):
        held = [{"sha256": b["sha256"], "bytes": b["bytes"]} for b in kept_backups(self.base)[-10:]]
        parts = [n for n in os.listdir(os.path.join(self.base, "backups")) if n.endswith(".part")]
        held += [{"sha256": n[-69:-5], "bytes": size(os.path.join(self.base, "backups", n))} for n in parts]
        return {"v": 1, "head": self.state["head"], "web": self.state["web"], "broken": broken(self.base, self.state), "backups": held}

    def batch(self, rows):
        """Writes what came, says what is held now."""
        now, st = self.now(), self.state
        today = day(now)
        events, web = (os.path.join(self.base, x, f"{today}.jsonl") for x in ("events", "web"))
        entries = [r for r in rows if r["k"] in ("audit", "sealed")]
        out, head, last_break = [], st["head"], None
        for r in entries:
            more = {}
            if r["k"] == "audit":
                if head and r["p"] != head:
                    last_break, more = r, {"after": head}         # both links stay readable: the one held, the one that came
                head = r["h"]
            out.append(stored(r, now, **more))
        data = b"".join(out)
        room = shutil.disk_usage(self.base).free > LAST
        full = bool(data) and not (room and size(events) + len(data) <= DAY_MAX)
        if full:
            st["full"] = today
            self.note("full", f"Today's limit for audit entries ({DAY_MAX >> 20} MB) is reached, or the disk is full. "
                              "What is kept stays; the server sends the rest once there is room, or from midnight UTC on.")
        else:
            if data:
                add(events, data)
            if new := sum(r["k"] == "audit" for r in entries):
                self.arrived(today, now, new)
            st["head"] = head
            if last_break:
                st["broken"] = now
        beats = [r for r in rows if r["k"] == "beat"]
        if beats and room and size(events) < DAY_MAX + BEAT_ROOM:
            add(events, b"".join(stored(r, now, held=st["head"]) for r in beats))
            if beats[-1]["head"] != st["head"] and st["full"] not in (today, day(now - SILENT)):      # full: it holds entries back
                st["broken"] = now
        self._web([r for r in rows if r["k"] == "web"], web, today, now)
        st.update(day=today, size=size(events), heard=now)
        write_json(self.path, st)
        return {"ok": len(rows), "head": st["head"], "full": full}

    def _web(self, rows, path, today, now):
        if not rows:
            return
        st, data = self.state, b"".join(stored(r, now) for r in rows)
        if size(path) + len(data) > DAY_MAX or shutil.disk_usage(self.base).free < FREE // 4:
            st["left_out"] = (st["left_out"] if st["web_full"] == today else 0) + len(rows)
            st["web_full"] = today
            self.note("web_full", "Today's limit for web requests is reached, or the disk is nearly full. Further requests are counted, not kept. "
                                  "Audit entries and heartbeats still come in.")
        else:
            add(path, data)
        st["web"] = min(now, max(st["web"], *(r["t"] for r in rows)))      # a time to come would keep all others out

    def refuse(self, why):
        self.note("refused", f"The server sent something that this program does not take ({why}). A new version on one side only, or somebody tries.")
        write_json(self.path, self.state)
        return {"no": why}

    def events(self, inp, out):
        held = lock(self.base, "events.lock", 20)
        if held is None:
            say(out, {"no": "another connection is open"})
            return 1
        with held:
            self.state.update(read_json(self.path, {}))
            self.catch_up()
            write_json(self.path, self.state)
            say(out, self.hello())
            rows, much = [], 0
            while raw := inp.readline(LINE_MAX + 1):
                row = parse(raw)
                much += len(raw)
                if row is None or len(rows) >= BATCH_LINES or much > BATCH_BYTES:
                    say(out, self.refuse("a line" if row is None else "too much at once"))
                    return 1
                if row["k"] == "end":
                    say(out, self.batch(rows))
                    rows, much = [], 0
                else:
                    rows.append(row)
        return 0

    def backup(self, kind, whole, sha, inp, out):
        held = lock(self.base, "backup.lock", 0)
        if held is None:
            say(out, {"no": "another backup is on its way"})
            return 1
        with held:
            answer = self._backup(kind, whole, sha, inp, out)
            say(out, answer)
            if answer.get("no") in ("day", "room", "sum"):       # another connection may write the state: only the note is ours
                self.state["noted"] = read_json(os.path.join(self.base, "backup_noted.json"), {})
                self.note(f"backup_{answer['no']}", {
                    "day": f"A third backup ({kind}) came today and was not taken.",
                    "room": f"No room for the backup ({kind}, {whole / 1e9:.1f} GB): {FREE >> 30} GB stay free for the entries.",
                    "sum": f"A backup ({kind}) arrived damaged and was not kept: its checksum differs."}[answer["no"]])
                write_json(os.path.join(self.base, "backup_noted.json"), self.state["noted"])
        return 1 if "no" in answer else 0

    def _backup(self, kind, whole, sha, inp, out):
        folder, today = os.path.join(self.base, "backups"), day(self.now())
        kept = kept_backups(self.base)
        if any(b["sha256"] == sha for b in kept):
            return {"have": True}
        if not 0 < whole <= BACKUP_MAX:
            return {"no": "size"}
        if sum(b["kind"] == kind and b["day"] == today for b in kept) >= BACKUPS_A_DAY:
            return {"no": "day"}
        part = os.path.join(folder, f"{kind}-{sha}.part")
        for name in os.listdir(folder):                          # one unfinished backup of each kind: the newest
            if name.startswith(f"{kind}-") and name.endswith(".part") and name != os.path.basename(part):
                os.remove(os.path.join(folder, name))
        there = size(part)
        if there > whole:
            os.remove(part)
            there = 0
        if shutil.disk_usage(folder).free - (whole - there) < FREE:
            return {"no": "room"}
        say(out, {"from": there})
        with open(os.open(part, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600), "ab") as f:
            while there < whole and (piece := inp.read(min(1 << 20, whole - there))):
                f.write(piece)
                there += len(piece)
            f.flush()
            os.fsync(f.fileno())
        if there < whole:
            return {"no": "cut"}
        if file_sum(part) != sha:
            os.remove(part)
            return {"no": "sum"}
        with open(part, "rb") as f:
            ending = ".age" if is_age(f.read(60)) else ".gpg"
        os.chmod(part, 0o400)
        os.link(part, os.path.join(folder, f"{kind}-{today}-{sha}{KINDS[kind]}{ending}"))      # the day it came, never a day it says; never over another file
        os.remove(part)
        return {"ok": True}


def say(out, answer):
    out.write(json.dumps(answer).encode() + b"\n")
    out.flush()


def is_age(start):
    return start.startswith(b"age-encryption.org/") or b"BEGIN AGE ENCRYPTED" in start


def file_sum(path):
    total = hashlib.sha256()
    with open(path, "rb") as f:
        while piece := f.read(1 << 20):
            total.update(piece)
    return total.hexdigest()


def kept_backups(base):
    """The backups that are whole, oldest arrival first."""
    out = []
    folder = os.path.join(base, "backups")
    for name in os.listdir(folder) if os.path.isdir(folder) else ():
        if m := BACKUP_FILE.fullmatch(name):
            st = os.stat(os.path.join(folder, name))
            out.append({"name": name, "kind": m[1], "day": m[2], "sha256": m[3], "bytes": st.st_size, "at": st.st_mtime})
    return sorted(out, key=lambda b: (b["day"], b["at"]))


def broken(base, state):
    """Did the log stop fitting what is kept here, and nobody said since that they looked into it?"""
    return bool(state.get("broken")) and state["broken"] > read_json(os.path.join(base, "settled.json"), {}).get("at", 0)


def take(asked, inp, out, base=HOME):
    keeper = Keeper(base)
    if asked == "events":
        return keeper.events(inp, out)
    if m := ASKED.fullmatch(asked):
        return keeper.backup(m[1], int(m[2]), m[3], inp, out)
    say(out, {"no": "events or backup only"})
    return 1


# ---------------------------------------------------------------- watch: every minute
def troubles(base, now):
    """{kind: what is wrong now}, in words for the mail."""
    st, out = read_json(os.path.join(base, "state.json"), {}), {}
    heard = st.get("heard", 0)
    if heard and now - heard > SILENT:
        out["silent"] = f"Nothing was heard from the Looking Glass server since {clock(heard)} UTC. It is down, cut off, or somebody stopped the sending."
    if broken(base, st):
        out["broken"] = (f"The server's audit log did not fit the copy here at {clock(st['broken'])} UTC. Entries were removed or changed, or an older "
                         "backup was restored. Compare them: sudo lg-keep check FOLDER. Once you know why: sudo lg-keep settled.")
    since = st.get("entry") or first_heard(base, now)
    if heard and now - heard <= SILENT and now - since > NO_ENTRY:
        out["quiet"] = (f"The server answers, but no new entry has arrived since {clock(since)} UTC. Compare with its audit log. "
                        "With a daily backup it writes at least one a day.")
    by = collections.defaultdict(list)
    for b in kept_backups(base):
        by[b["kind"]].append(b)
    for kind, found in by.items():
        if now - found[-1]["at"] > NO_BACKUP:
            out[f"old_{kind}"] = f"The last backup ({kind}) came at {clock(found[-1]['at'])} UTC, more than 26 hours ago."
        elif len(found) > 1 and found[-1]["bytes"] < found[-2]["bytes"] / 2:
            out[f"small_{kind}"] = (f"The last backup ({kind}) is much smaller than the one before: {found[-1]['bytes'] / 1e6:.1f} MB "
                                    f"after {found[-2]['bytes'] / 1e6:.1f} MB.")
    if heard and not by and now - first_heard(base, now) > NO_BACKUP:
        out["old_none"] = "No backup has come here yet."
    free = shutil.disk_usage(base).free
    if free < 2 * FREE:
        out["disk"] = f"The disk of the second computer is nearly full: {free / 1e9:.1f} GB are free."
    return out


def first_heard(base, now):
    first = next((r for n in day_files(os.path.join(base, "events"))[:1] for r in rows_in(os.path.join(base, "events", n))), {})
    return first.get("at", now)


def due(known, base, now):
    """The mails to send now: [(subject, text, kinds)]. known: what watch.json remembers."""
    wrong, sent = troubles(base, now), known.setdefault("sent", {})
    path, waiting = os.path.join(base, "notes.jsonl"), known.setdefault("waiting", {})
    for row in rows_in(path, known.get("read", 0)):
        waiting[row["kind"]] = f"{clock(row['at'])} UTC: {row['text']}"
    known["read"] = size(path)
    for kind in [k for k in sent if k not in wrong and k not in waiting and now - sent[k] >= (REPEAT if k in NOTES else AGAIN)]:
        del sent[kind]                                           # over: the next time is told at once
    now_due = {k: text for k, text in {**waiting, **wrong}.items() if not (k in sent if k in ONCE else 0 <= now - sent.get(k, 0) < REPEAT)}
    out = []
    if now_due:
        out.append(("Looking Glass: the second computer reports a problem", "\n\n".join(now_due.values()), list(now_due)))
    today = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    week = "{}-{}".format(*today.isocalendar()[:2])
    if today.weekday() == 0 and today.hour >= 6 and known.get("week") != week:
        text = "\n\n".join(["Not all is well:", *wrong.values(), summary(base, now)]) if wrong else "All is well. " + summary(base, now)
        out.append(("Looking Glass: the second computer, this week", f"{text}\n\nThis mail comes every Monday. If it does not, look at the second computer.", [week]))
    return out


def summary(base, now):
    """For Monday's mail and `show`: what a person can compare with what they expect."""
    st, kept = read_json(os.path.join(base, "state.json"), {}), kept_backups(base)
    last = f"the last one came at {clock(kept[-1]['at'])} UTC" if kept else "none has come yet"
    came = st.get("came", {})
    week, before = (sum(came.get(day(now - n * 86400), 0) for n in range(a, a + 7)) for a in (1, 8))
    newest = f"The newest entry came at {clock(st['entry'])} UTC" if st.get("entry") else "No entry has come yet"
    return (f"Last heard from the server: {clock(st.get('heard', 0))} UTC. {newest}; in the 7 days before today {week} came, in the 7 before those {before}. "
            f"Backups kept: {len(kept)}, {last}.")


def send(conf, password, subject, text):
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = conf["from"], ", ".join(conf["to"]), subject
    mail.set_content(f"{text}\n\nWhat to do: {GUIDE}\n")
    safe = ssl.create_default_context()
    plain = conf["port"] != 465
    with (smtplib.SMTP(conf["host"], conf["port"], timeout=30) if plain else smtplib.SMTP_SSL(conf["host"], conf["port"], timeout=30, context=safe)) as server:
        if plain:
            server.starttls(context=safe)                        # never without encryption
        if conf["user"]:
            server.login(conf["user"], password)
        server.send_message(mail)


def outlived(days, today):
    """The days whose backups go: kept are 7 days, 4 weeks and 12 months, of each week and month the FIRST one. With the last one, a false
    backup sent with a stolen key would push out the true one before it. Whatever their age stay the newest one and the first ones of
    the newest 12 months that have any: the store never empties itself, and an old month goes only once 12 newer ones are there."""
    ages = {d: (today - datetime.date.fromisoformat(d)).days for d in days}
    stay = {d for d, age in ages.items() if age < 7}
    weeks, months = {}, {}
    for d in sorted(ages):
        months.setdefault(d[:7], d)
        if ages[d] < 28:
            weeks.setdefault(datetime.date.fromisoformat(d).isocalendar()[:2], d)
    firsts = list(months.values())                               # oldest first
    stay |= {*weeks.values(), *(d for d in firsts if ages[d] < 366), *firsts[-12:], *sorted(ages)[-1:]}
    return set(days) - stay


def clean(base, now):
    today = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date()
    oldest = (today - datetime.timedelta(days=KEEP_EVENTS)).isoformat()
    for folder in ("events", "web"):
        for name in day_files(os.path.join(base, folder)):
            if name[:10] < oldest:
                os.remove(os.path.join(base, folder, name))
    kept = kept_backups(base)
    for kind in KINDS:
        mine = [b for b in kept if b["kind"] == kind]
        gone = outlived({b["day"] for b in mine}, today)
        for b in mine:
            if b["day"] in gone:
                os.remove(os.path.join(base, "backups", b["name"]))
    for name in os.listdir(os.path.join(base, "backups")) if os.path.isdir(os.path.join(base, "backups")) else ():
        path = os.path.join(base, "backups", name)
        if name.endswith(".part") and now - os.stat(path).st_mtime > KEEP_PART * 86400:
            os.remove(path)


def watch(base=HOME, now=None, post=send):
    now = time.time() if now is None else now
    path = os.path.join(base, "watch.json")
    known, failed = read_json(path, {}), 0
    conf = read_json(os.path.join(ETC, "mail.json"), {})
    try:
        with open(os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", ETC), "mail_password"), encoding="utf-8") as f:
            password = f.read().rstrip("\n")
    except OSError:
        password = ""
    for subject, text, kinds in due(known, base, now):
        try:
            post(conf, password, subject, text)
        except (OSError, smtplib.SMTPException, KeyError, ValueError) as e:
            print(f"mail not sent, tried again in a minute: {type(e).__name__}: {e}")
            failed = 1
            continue
        for kind in kinds:
            known["waiting"].pop(kind, None)
            if "-" in kind:
                known["week"] = kind
            else:
                known["sent"][kind] = now
    clean(base, now)
    write_json(path, known)
    return failed


# ---------------------------------------------------------------- to look at it
def plain(text):
    """A stranger's text for a terminal: nothing in it can steer the terminal."""
    return "".join(c if " " <= c <= "~" else f"<U+{ord(c):04X}>" for c in str(text))


def moment(text):
    for shape in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.datetime.strptime(text, shape).replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
    raise argparse.ArgumentTypeError("a time in UTC, such as 2026-01-31 or '2026-01-31 14:05'")


def shown(row):
    if row["k"] == "web":
        return f"{clock(row['t'])}  {row['ip']:<39}  web    {plain(row['m'])} {plain(row['u'])}  -> {row['s']}"
    if row["k"] == "beat":
        return f"{clock(row['t'])}  {'-':<39}  code   the server's program files are now {row['code'][:12]} (release {row['rel'] or '-'})"
    text = f"{clock(row['t'])}  {row['ip'] or '-':<39}  entry  {plain(row['e'])}  account {row['u'] or '-'}  {row['h'][:12]}"
    return text + ("   DOES NOT FIT the entry before it" if "after" in row else "")


def show(base, args):
    now = time.time()
    print(summary(base, now) if os.path.exists(os.path.join(base, "state.json")) else "Nothing has come yet.")
    for text in troubles(base, now).values():
        print(f"PROBLEM: {text}")
    found, code = [], ""
    for folder in ("events", "web") if args.web else ("events",):
        for name in day_files(os.path.join(base, folder)):
            for row in rows_in(os.path.join(base, folder, name)):
                if row.get("k") in ("audit", "web") and args.since <= row["t"] <= args.until and (not args.ip or row["ip"] == args.ip) \
                        and (not args.account or row.get("u") == args.account and row["k"] == "audit") and (not args.event or row.get("e") == args.event):
                    found.append(row)
                elif row.get("k") == "beat" and row["code"] != code:      # an update, or somebody
                    code = row["code"]
                    if args.since <= row["t"] <= args.until and not (args.ip or args.account or args.event):
                        found.append(row)
    for row in sorted(found, key=lambda r: r["t"]):
        print(shown(row))
    print(f"{len(found)} lines. Times are UTC, as the server said them.")
    return 0


def log_files(folder):
    """The files of a copied audit log, oldest first: [(name, bytes)]."""
    archive = os.path.join(folder, "audit_archive")
    names = sorted(n for n in os.listdir(archive) if n.startswith("audit-") and n.endswith(".log.gz")) if os.path.isdir(archive) else []
    out = []
    for path in [os.path.join(archive, n) for n in names] + [os.path.join(folder, "audit.log")]:
        try:
            with open(path, "rb") as f:
                out.append((os.path.basename(path), f.read()))
        except FileNotFoundError:
            print(f"{plain(path)} is not there.")
    return out


def log_lines(files):
    """Their lines, as the server hashes them."""
    for name, data in files:
        try:
            data = gzip.decompress(data) if name.endswith(".gz") else data
        except (OSError, EOFError, zlib.error) as e:
            print(f"{plain(name)} is damaged and is left out: {type(e).__name__}")
            continue
        yield from (raw for raw in data.split(b"\n") if raw.strip(b" \t\r\v\f"))


def check(base, files):
    """Is every entry that is kept here still in the server's log, unchanged? The log may begin later: old archives go by age."""
    first, there = None, set()
    for raw in log_lines(files):
        there.add(hashlib.sha256(raw).hexdigest())
        if first is None:
            try:
                t = json.loads(raw)["t"]
                first = t if isinstance(t, (int, float)) and math.isfinite(t) else None
            except (ValueError, KeyError, TypeError, RecursionError):
                pass
    if not there:
        print("No entries: give the folder that holds audit.log and audit_archive.")
        return 2
    kept = [r for n in day_files(os.path.join(base, "events")) for r in rows_in(os.path.join(base, "events", n)) if r.get("k") == "audit"]
    missing = [r for r in kept if r["h"] not in there and r["t"] >= (first or 0)]
    older = sum(r["h"] not in there for r in kept) - len(missing)
    print(f"Kept here: {len(kept)} entries. In that log: {len(there)}.")
    if older:
        print(f"{older} entries kept here are older than that log: its archives went by age, or were removed. Compare their number with the last check.")
    for row in missing:
        print("NOT IN THAT LOG: " + shown(row))
    print(f"{len(missing)} entries were changed or removed on the server. This copy counts." if missing
          else "Every entry kept here since that log begins is in it, unchanged.")
    return 1 if missing else 0


# ==== the same lines in backup_gpg.py and deploy/lg_keep.py: begin
CV25519, ED25519 = bytes.fromhex("2b060104019755010501"), bytes.fromhex("2b06010401da470f01")
ECDH, EDDSA = 18, 22                                               # OpenPGP's numbers
KEY_BYTES, PACKETS = 1 << 20, 1000                                 # more than any exported key
BARE = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/"}       # gpg-agent's refusals move with what it is told
# of the keyring's path: with GnuPG 2.4.8 of Ubuntu 26.04 none was refused, by no key without a passphrase
# (49 keys with sudo and at a terminal, 10 of them in six more environments); with a passphrase each of them can be
LENGTHS = (31, 28, 35, 25, 38, 33, 56, 72, 85)
BAD_KEY, SLIP = "Bad secret key", "Bad passphrase"                 # the refusal's words: for a key without and with a passphrase
TYPED = []                                                         # the passphrase, for the next sealed part


class NotOpened(Exception):
    """Not opened here, and gpg's or age's own words."""


class NotMine(Exception):
    """A key for gpg's own import. Its text says nothing of the key."""


class Locked(NotMine):
    """The default kind, with a passphrase."""


def dearmored(text):
    lines = [x.strip() for x in text.strip().split(b"\n")]
    if len(text) > KEY_BYTES or lines[0] != b"-----BEGIN PGP PRIVATE KEY BLOCK-----" or lines[-1] != b"-----END PGP PRIVATE KEY BLOCK-----" or b"" not in lines:
        raise NotMine("not one armored private key")
    inside = lines[lines.index(b"") + 1:-1]
    if inside and inside[-1].startswith(b"="):
        inside.pop()                                               # the armor's own sum: the secret has one, and gpg checks the signatures
    try:
        return base64.b64decode(b"".join(inside), validate=True)
    except binascii.Error:
        raise NotMine("not base64") from None


def packets(raw):
    """[(kind, body)] of an OpenPGP file."""
    found, at = [], 0
    while at < len(raw):
        head, first = raw[at], raw[at + 1]
        if len(found) == PACKETS or not head & 0x80:
            raise NotMine("not a packet, or too many")
        if not head & 0x40:
            kind, wide = (head >> 2) & 15, (1, 2, 4, 0)[head & 3]
            at, size = at + 1 + wide, int.from_bytes(raw[at + 1:at + 1 + wide], "big")
        elif first < 192:
            kind, at, size = head & 63, at + 2, first
        elif first < 224:
            kind, at, size = head & 63, at + 3, ((first - 192) << 8) + raw[at + 2] + 192
        else:
            kind, at, size = head & 63, at + 6, int.from_bytes(raw[at + 2:at + 6], "big") if first == 255 else 0
        if not 0 < size <= len(raw) - at:
            raise NotMine("a packet of a strange length")
        found.append((kind, raw[at:at + size]))
        at += size
    return found


def number(body, at, size):
    """(an OpenPGP number of exactly this many bytes, where it ends)."""
    end = at + 2 + size
    if (int.from_bytes(body[at:at + 2], "big") + 7) // 8 != size or end > len(body):
        raise NotMine("a number of another length")
    return body[at + 2:end], end


def halves(body):
    """(the public half of a key's packet, (q, d) of an encryption key, or None for one that only signs: its secret is not read)."""
    kind, at = body[5], 7 + body[6]
    if body[0] != 4 or (kind, body[7:at]) not in ((EDDSA, ED25519), (ECDH, CV25519)):
        raise NotMine("another kind of key")
    q, at = number(body, at, 33)
    if kind == EDDSA:
        return body[:at], None
    if q[0] != 0x40 or body[at] != 3:
        raise NotMine("another form of the key")
    at += 4
    if body[at] in (254, 255) and body[at + 2] in (0, 1, 3):
        raise Locked("it has a passphrase")
    d, end = number(body, at + 1, 32)
    if body[at] != 0 or body[end:] != (sum(body[at + 1:end]) & 0xFFFF).to_bytes(2, "big"):
        raise NotMine("the secret is locked in another way, or damaged")
    return body[:at], (q, d)


def default_key(text):
    """(the public key, {fingerprint: (q, d)}) of a private key of the default kind without a passphrase; else NotMine."""
    public, secrets = b"", {}
    try:
        found = packets(dearmored(text))
        if [kind for kind, _body in found].count(5) != 1 or found[0][0] != 5:
            raise NotMine("not one key")
        for kind, body in found:
            if kind in (5, 7):
                body, secret = halves(body)
                kind = {5: 6, 7: 14}[kind]
                if secret:
                    secrets[hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False).hexdigest().upper()] = secret    # OpenPGP's fingerprint
            elif kind not in (2, 13, 17):                          # signature, name, picture
                raise NotMine("a packet of another kind")
            public += bytes((0xC0 | kind, 255)) + len(body).to_bytes(4, "big") + body
    except IndexError:
        raise NotMine("cut") from None
    if not secrets:
        raise NotMine("no encryption key")
    return public, secrets


def kept(q, d):
    """The secret as gpg-agent keeps it: (private-key(ecc(curve Curve25519)(flags djb-tweak)(q ..)(d ..)))."""
    d = b"\0" + d if d[0] & 0x80 else d                            # a number, never a negative one
    return b"(11:private-key(3:ecc(5:curve10:Curve25519)(5:flags9:djb-tweak)(1:q%d:%b)(1:d%d:%b)))" % (len(q), q, len(d), d)


def take_in(run, ring, key, mine):
    """The key into the keyring: by gpg's own import, or mine: the public half by gpg and the secret beside it. gpg's words."""
    if not mine:
        return run("--batch", "--no-tty", "--import", key).stderr
    said = run("--batch", "--no-tty", "--import", input=mine[0]).stderr
    listed = run("--batch", "--no-tty", "--with-colons", "--with-fingerprint", "--with-fingerprint", "--with-keygrip", "--list-keys").stdout
    folder, mark = os.path.join(ring, "private-keys-v1.d"), ""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for row in (x.split(":") for x in listed.decode("utf-8", "replace").split("\n")):
        if row[0] == "fpr":
            mark = row[9]
        elif row[0] == "grp" and mark in mine[1] and row[9].isalnum():
            with open(os.open(os.path.join(folder, f"{row[9]}.key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(kept(*mine[1][mark]))
    return said


def one_try(gpg, place, copy, key, mine=None, word=None, target=None):
    """(gpg's exit code, the text of a copy given as bytes, gpg's words) in a new keyring. place: (its folder, the length of its path).
    A copy given as a file is opened twice, first to nowhere: nothing of it comes out before all of it has opened once."""
    top, length = place
    with tempfile.TemporaryDirectory(prefix="r" * (length - len(top) - 9), dir=top) as ring:
        def run(*words, **more):
            if "input" not in more:
                more["stdin"] = subprocess.DEVNULL                 # never the terminal: gpg tells gpg-agent of it, and the refusals move
            return subprocess.run([gpg, "--homedir", ring, "--quiet", *words], stdout=more.pop("stdout", subprocess.PIPE), stderr=subprocess.PIPE, check=False, env=BARE, **more)

        def opening(**more):
            if word is None:
                return run("--pinentry-mode", "loopback", "--decrypt", *source, **more)
            read, write = os.pipe()
            try:
                os.write(write, word + b"\n")
                os.close(write)
                return run("--batch", "--pinentry-mode", "loopback", "--passphrase-fd", str(read), "--decrypt", *source, pass_fds=(read,), **more)
            finally:
                os.close(read)
        try:
            said = take_in(run, ring, key, mine)
            if isinstance(copy, bytes):
                source = ()
                r = opening(input=copy)
                return r.returncode, r.stdout, said + r.stderr
            source = (copy,)
            r = opening(stdout=subprocess.DEVNULL)
            if r.returncode == 0:
                r = opening(stdout=target)
                if r.returncode:                                   # some of it may be out: not a second start
                    raise NotOpened(f"it opened once, and then not again: {own_words(r.stderr)}")
            return r.returncode, b"", said + r.stderr
        finally:
            for end in (("--kill", "gpg-agent"), ("--remove-socketdir",)):
                subprocess.run(["gpgconf", "--homedir", ring, *end], check=False, capture_output=True)


def places():
    """Where the keyrings go: /tmp, else where Python finds room (TMPDIR first), there with a longer path only when no short one fits."""
    top = "/tmp" if os.access("/tmp", os.W_OK | os.X_OK) else tempfile.gettempdir()  # nosec B108: only the parent; each keyring gets a new folder of its own, 0700, with a random name
    fit = [n for n in LENGTHS if n >= len(top) + 9]
    return [(top, n) for n in fit or range(len(top) + 9, len(top) + 13)]


def by_import(gpg, copy, key, word, target):
    """gpg's own import, again in another keyring after its two known words, and only these. The words it was refused with, or the text."""
    rings = places()
    for turn, place in enumerate(rings, 1):
        code, out, said = one_try(gpg, place, copy, key, None, word, target)
        text = own_words(said)
        if code == 0:
            if turn > 1:
                print(f"opened at try {turn} of {len(rings)}", file=sys.stderr)
            return out
        if BAD_KEY not in text and (word is None or SLIP not in text):
            break
    if SLIP in text:
        text += '. That can be a slip, or a fault of GnuPG on Ubuntu 26.04, which may refuse the right passphrase too'
    if place[1] > 86 and ("too long" in text or "No agent running" in text):
        text += f". The path of the folder {place[0]} is too long for gpg: start this again with a short one, TMPDIR=/var/tmp"
    raise NotOpened(f"gpg on this computer refused, at try {turn} of {len(rings)}: {text}")


def asked_passphrase():
    try:
        os.close(os.open("/dev/tty", os.O_RDWR))
        return getpass.getpass("Enter passphrase of the private key: ").encode("utf-8", "surrogateescape")
    except (OSError, EOFError):
        raise NotOpened("the private key has a passphrase, which is asked on a terminal: start this on one") from None


def open_copy(copy, key, target=None):
    """Opens a copy (a file's name: into target; bytes: given back) with an exported private key, or NotOpened."""
    gpg = shutil.which("gpg")
    if not gpg:
        raise NotOpened("gpg is not installed (sudo apt install gnupg)")
    with open(key, "rb") as f:
        text = f.read(KEY_BYTES + 1)
    try:
        code, out, _said = one_try(gpg, places()[0], copy, key, default_key(text), None, target)
        return out if code == 0 else by_import(gpg, copy, key, None, target)
    except Locked:
        pass
    except NotMine:
        return by_import(gpg, copy, key, None, target)
    if not TYPED:
        TYPED.append(asked_passphrase())
    try:
        return by_import(gpg, copy, key, TYPED[0], target)
    except NotOpened as e:
        if SLIP not in str(e):
            raise
    print(f'gpg said "{SLIP}". Once more:', file=sys.stderr)
    TYPED[0] = asked_passphrase()
    return by_import(gpg, copy, key, TYPED[0], target)


def own_words(said):
    """What gpg or age said, in one line that cannot steer a terminal."""
    lines = (x.strip() for x in said.decode("utf-8", "replace").split("\n"))
    return " | ".join("".join(c if c.isprintable() else "?" for c in x) for x in lines if x)[-1500:]


def leave_clean():
    """Stopped by a signal: the keyring goes all the same."""
    stops = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def leave(*_):
        for s in stops:
            signal.signal(s, signal.SIG_IGN)                       # a second one does not stop the tidying
        sys.exit(130)
    for s in stops:
        signal.signal(s, leave)
# ==== the same lines in backup_gpg.py and deploy/lg_keep.py: end


def unseal(data, key):
    """The lines of one sealed part. key: the private backup key, an age key file or an exported GnuPG key."""
    if not is_age(data[:60]):
        return open_copy(data, key)
    r = subprocess.run(["age", "-d", "-i", key], input=data, capture_output=True, check=False)
    if r.returncode:
        raise NotOpened(f"age: {own_words(r.stderr)}")
    return r.stdout


def open_(folder, key):
    codes, parts, good, bad = {}, collections.defaultdict(list), 0, 0
    for name in day_files(folder):
        for row in rows_in(os.path.join(folder, name)):
            if row.get("k") == "audit":
                codes.setdefault(row["h"], row["u"])             # the first word counts: a later one cannot replace it
            elif row.get("k") == "sealed":
                came = parts[row["a"], row["b"], row["n"]]       # each time it came by itself: a later one replaces nothing
                if row["i"] == 0:
                    came.append([])
                if came and row["i"] == len(came[-1]):
                    came[-1].append(row["d"])
    for found, n in [(x, n) for (_a, _b, n), came in parts.items() for x in [x for x in came if len(x) == n] or [[]]]:
        try:
            if not found:
                raise ValueError("not all of it came")
            data = unseal(base64.b64decode("".join(found)), key)
        except (ValueError, OSError, NotOpened) as e:
            print(f"A sealed part was not opened. {e}", file=sys.stderr)
            bad += 1
            continue
        good += 1
        for raw in data.split(b"\n"):
            if raw.strip():
                h = hashlib.sha256(raw).hexdigest()
                print(f"{'account ' + (codes[h] or '-') if h in codes else 'NOT AMONG THE ENTRIES THAT CAME'}  {plain(raw.decode('utf-8', 'replace'))}")
    if bad:
        print(f"{bad} of {bad + good} sealed parts were not opened: their entries are MISSING above. This alone does not say that they are damaged. Keep the folder. "
              "Next: is it the private key of this server's backups? Then copy the folder to where that key was made and open it there.", file=sys.stderr)
    if not parts:
        print(f"No sealed entries in {plain(folder)}: give a copy of the folder events.", file=sys.stderr)
    return 1 if bad or not parts else 0


# ---------------------------------------------------------------- setup
MATCH = f"""# Looking Glass, the second computer (lg_keep.py setup): the server's key can start one program and nothing else
Match User {USER}
  AuthorizedKeysFile {KEYS}/keys
  AuthenticationMethods publickey
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  ForceCommand {RUN} take
  DisableForwarding yes
  PermitTTY no
  PermitUserRC no
  ClientAliveInterval 30
  ClientAliveCountMax 4
"""
SERVICE = f"""[Unit]
Description=The second computer of Looking Glass: looks for silence and problems, sends the mails, removes what is too old
After=network-online.target
[Service]
Type=oneshot
User={USER}
LoadCredential=mail_password:{ETC}/mail_password
ExecStart={RUN} watch
TimeoutStartSec=5min
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={HOME}
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
"""
TIMER = """[Unit]
Description=The second computer of Looking Glass: every minute
[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=10s
[Install]
WantedBy=timers.target
"""


def ask(question, good, default=""):
    while True:
        said = input(f"{question}{f' [{default}]' if default else ''}: ").strip() or default
        if good(said):
            return said
        print("  That does not fit. Again:")


def do(*cmd):
    subprocess.run(cmd, check=True)


def put(path, text, mode=0o644, group=0):
    """root's file, in one step."""
    part = f"{path}.part"
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as f:
        f.write(text)
        os.fchown(f.fileno(), 0, group)
        os.fchmod(f.fileno(), mode)
    os.replace(part, path)


def ask_mail():
    address = r"[^\s@,<>]{1,64}@[A-Za-z0-9.-]{1,190}"
    print("Mail: this computer writes to you when something is wrong. Use a mailbox that does not depend on the Looking Glass server.")
    conf = {"host": ask("Mail server (name)", HOST.fullmatch), "port": int(ask("Its port (465 or 587)", {"465", "587"}.__contains__, "587"))}
    conf["from"] = ask("From which address", lambda v: re.fullmatch(address, v))
    conf["to"] = re.split(r"[\s,]+", ask("To which addresses (a comma between them)", lambda v: all(re.fullmatch(address, a) for a in re.split(r"[\s,]+", v))))
    conf["user"] = ask("Name to sign in with", lambda v: v.isprintable(), conf["from"])
    return conf, getpass.getpass("Its password (not shown): ")


def sshd_folder(path=SSHD_RUN):
    """sshd refuses `-t` and `-T` without this empty folder of root's. ssh.service makes it only when it starts, and where ssh.socket waits for the
    first connection it may not have started yet. So it is made here as Debian's own start script makes it, and stays like there: /run is
    emptied at each start of the computer. The SSH server is not started for it. What is wrong with it in words, or ""."""
    try:
        os.mkdir(path)
        os.chmod(path, 0o755)  # nosec B103: whatever the umask says; root's empty folder, open to read as Debian makes it
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        return f"{path} is a link, no folder, or not root's alone. The SSH server needs an empty folder of root's there: look who made it."
    return ""


def setup():
    if os.geteuid():
        sys.exit("start it with sudo")
    if not os.path.isdir(os.path.dirname(SSHD)) or not os.path.isdir("/run/systemd/system"):
        sys.exit("STOP: this needs Ubuntu or Debian with its SSH server (package openssh-server) and systemd.")
    with open(os.path.abspath(__file__), "rb") as f:
        me = f.read()
    print(f"This program's SHA-256 is\n  {hashlib.sha256(me).hexdigest()}\nIt must be the one on the release's page. If it is not, stop here (Ctrl-C).\n")
    key = SENDER.fullmatch(ask("The server's line (sudo deploy/evidence_feed.sh key prints it)", SENDER.fullmatch))[1]
    host = ask("The name or address under which the server reaches this computer", HOST.fullmatch)
    conf, password = ask_mail()
    if wrong := sshd_folder():
        sys.exit(f"STOP: {wrong} Nothing was changed.")
    try:
        account = pwd.getpwnam(USER)
    except KeyError:
        do("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/bin/sh", USER)     # sshd starts the program by the shell
        account = pwd.getpwnam(USER)
    for folder, mode, owner, group in ((os.path.dirname(PROGRAM), 0o755, 0, 0), (KEYS, 0o755, 0, 0), (ETC, 0o750, 0, account.pw_gid),
                                       (HOME, 0o700, account.pw_uid, account.pw_gid)):
        os.makedirs(folder, exist_ok=True)
        os.chown(folder, owner, group)
        os.chmod(folder, mode)
    put(PROGRAM, me.decode(), 0o755)
    put(COMMAND, f'#!/bin/sh\nexec {RUN} "$@"\n', 0o755)
    put(f"{ETC}/mail.json", json.dumps(conf), 0o640, account.pw_gid)
    put(f"{ETC}/mail_password", password + "\n", 0o600)
    put(f"{KEYS}/keys", f'restrict,command="{RUN} take" {key}\n')
    put(f"{UNIT}.service", SERVICE)
    put(f"{UNIT}.timer", TIMER)
    put(SSHD, MATCH)
    if subprocess.run(["sshd", "-t"], check=False).returncode:
        os.remove(SSHD)
        sys.exit("STOP: the SSH server does not take the settings (above). They are taken away again; nothing runs.")
    do("systemctl", "reload-or-restart", "ssh")
    said = subprocess.run(["sshd", "-T", "-C", f"user={USER},host=x,addr=192.0.2.1"], capture_output=True, text=True, check=True).stdout.splitlines()
    for want in (f"authorizedkeysfile {KEYS}/keys", f"forcecommand {RUN} take", "passwordauthentication no", "disableforwarding yes", "permittty no"):
        if want not in said:
            os.remove(SSHD)
            os.remove(f"{KEYS}/keys")
            do("systemctl", "reload-or-restart", "ssh")
            sys.exit(f"STOP: this computer's own SSH settings overrule '{want}'. The server's key is taken away again.")
    port = next((x.split()[1] for x in said if x.startswith("port ")), "22")
    send(conf, password, "Looking Glass: the second computer is set up", "This is the test mail. From now on this computer writes when something is wrong, and every Monday.")
    do("systemctl", "daemon-reload")
    do("systemctl", "enable", "--now", "lg-keep-watch.timer")
    with open("/etc/ssh/ssh_host_ed25519_key.pub", encoding="utf-8") as f:
        mine = " ".join(f.read().split()[:2])
    print(f"\nA test mail was sent: go on once it has arrived.\nThe line for the server (sudo deploy/evidence_feed.sh install asks for it):\n\nlg-keep v1 {host} {port} {mine}\n")


def become():
    """The rest needs no root: it goes on as the account that keeps the copy."""
    if os.geteuid() == 0:
        account = pwd.getpwnam(USER)
        os.setgroups([])
        os.setgid(account.pw_gid)
        os.setuid(account.pw_uid)
    elif pwd.getpwuid(os.geteuid()).pw_name != USER:
        sys.exit("start it with sudo")


def main(argv):
    os.umask(0o077)
    ways = argparse.ArgumentParser(prog="lg-keep", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = ways.add_subparsers(dest="what", required=True)
    for name in ("setup", "take", "watch", "settled"):
        what.add_parser(name)
    look = what.add_parser("show")
    look.add_argument("--from", dest="since", type=moment, default=0)
    look.add_argument("--to", dest="until", type=moment, default=math.inf)
    for name in ("--ip", "--account", "--event"):
        look.add_argument(name, default="")
    look.add_argument("--web", action="store_true")
    what.add_parser("check").add_argument("folder")
    unlock = what.add_parser("open")
    unlock.add_argument("folder")
    unlock.add_argument("key")
    args = ways.parse_args(argv)
    if args.what == "setup":
        return setup()
    if args.what == "open":
        leave_clean()
        return open_(args.folder, args.key)
    files = log_files(args.folder) if args.what == "check" else []      # the copied log may be root's: it is read before the rights go
    become()
    if args.what == "check":
        return check(HOME, files)
    if args.what == "take":
        return take(os.environ.get("SSH_ORIGINAL_COMMAND", ""), sys.stdin.buffer, sys.stdout.buffer)
    if args.what == "watch":
        return watch()
    if args.what == "settled":
        write_json(os.path.join(HOME, "settled.json"), {"at": time.time()})
        print("Noted. The next alarm of this kind is a new one.")
        return 0
    return show(HOME, args)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (BrokenPipeError, KeyboardInterrupt):
        sys.exit(1)
