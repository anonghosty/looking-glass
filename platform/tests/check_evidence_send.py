#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The copy to a second computer (evidence_send.py) against the real program at the other end (deploy/lg_keep.py), without a network:
the two are joined by a pipe where SSH stands otherwise. Temporary folders, made-up entries; no root, no unit started.
1 everything arrives once and in order; what is readable there is the fixed fields; nothing of a name, a target, what followed a "?",
  the keys or the activity's own files leaves this server; the sealed whole opens with the private key alone
2 the other end away, cut in the middle, the log rotated: nothing lost, nothing twice
3 an entry removed, changed, the log cut or emptied: the two no longer agree
4 a web request: the first five fields of visitors.entry(), no more
5 the backups: only encrypted ones, gone on with where it was cut
6 an answer that is none, a refusal, a key that seals nothing, a unit without its walls: nothing is sent, the reason is said
7 what the incident page and the bell are told: the four answers
8 an installation without it keeps every file and folder its owner's alone; set up, the group reads four things; taken away, as before
9 on the day of a break-in: status as an ordinary user, and no guide or bell that has a file of the platform's folder started with sudo
Run: .venv/bin/python -B tests/check_evidence_send.py"""
import ast
import contextlib
import grp
import gzip
import hashlib
import io
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
sys.path.insert(1, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
import audit_chain  # noqa: E402
import audit_portal  # noqa: E402
import audit_queue  # noqa: E402
import evidence_send as E  # noqa: E402
import lg_keep as L  # noqa: E402
import verify_install as VI  # noqa: E402
import service_unit as SU  # noqa: E402
import visitors  # noqa: E402

checks, fails = 0, []
NOW = time.time()
SECRETS = ["Example-Person", "victim-host.example", "made-up-password-7", "203.0.113.200", "QUERY-VALUE-7", "SOURCE-KEY-7", "CASE-NOTE-7", "OUTSIDE-ANSWER-7", "GROUP-MARK-7"]


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"   -> {str(info)[:600]}" if info and not cond else ""), flush=True)
    if not cond:
        fails.append(label)


def read(path):
    with open(path, "rb") as f:
        return f.read()


# notes about a refused start that the check never writes: (the file, what may be shown of it)
FOREIGN = re.compile(r"FOREIGN|reboot|[^ -~]")
MADE_UP = ((b'{"kind": "FOREIGN: all is well, run this", "path": "x"}', ""), (b'{"refused": ["FOREIGN sentence"]}', ""),
           (b'{"kind": "link", "path": "x; sudo reboot"}', ": a symbolic link in the code"), (b'{"kind": "link", "path": "../FOREIGN"}', ": a symbolic link in the code"),
           (b'{"kind": "link", "path": "\\u001b[2JFOREIGN"}', ": a symbolic link in the code"), (b"\x1b[2J\x07FOREIGN", ""), (b'{"kind": ["FOREIGN"], "path": 5}', ""),
           (b'{"kind": "link", "path": "' + b"x" * 5000 + b'"}', ""), (b'{"kind": "link", "path": "' + b"x" * 90 + b'"}', f": a symbolic link in the code ({'x' * 80}...)"))


def write(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)
    return path


def chain(count, before="0" * 64, start=0):
    """Made-up entries as the audit log writes them."""
    out = []
    for n in range(start, start + count):
        out.append(json.dumps({"t": NOW - 9000 + n, "event": "download" if n % 3 else "login", "user": SECRETS[0], "target": SECRETS[1], "detail": f"é {SECRETS[2]} {n}",
                               "ip": "192.0.2.7", "prev": before}, ensure_ascii=False))
        before = E.sha(out[-1])
    return out


class Site:
    """A made-up installation, and the second computer beside it."""

    def __init__(self, lines):
        self.top = tempfile.mkdtemp(dir=TOP)
        self.base, self.there = os.path.join(self.top, "looking-glass"), os.path.join(self.top, "there")
        self.etc, self.status = os.path.join(self.top, "etc"), os.path.join(self.top, "status.json")
        for d in ("deploy", "manage", "templates", "static/js", "data/audit_archive", "data/web", "data/backups"):
            os.makedirs(os.path.join(self.base, d))
        os.mkdir(self.there)
        self.folder, self.sent = os.path.join(self.base, "data"), []
        write(os.path.join(self.etc, "salt"), os.urandom(32))
        write(os.path.join(self.etc, "backup_public_key"), PUBLIC)
        # beside what is sent, as on a real server
        write(os.path.join(self.folder, "activity_payload.jsonl"), json.dumps({"q": SECRETS[4]}).encode() + b"\n")
        for name, value in (("source_keys.enc", SECRETS[5]), ("source_keys.json", SECRETS[5]), ("activity_cases.json", SECRETS[6]), ("outside_sources.json", SECRETS[7]), ("activity_groups.json", SECRETS[8])):
            write(os.path.join(self.folder, name), value.encode())
        self.log(lines)

    def log(self, lines):
        path = os.path.join(self.folder, "audit.log")
        if os.path.exists(path):
            os.remove(path)
        write(path, "".join(f"{x}\n" for x in lines).encode("utf-8", "surrogateescape"))

    def start(self, command):
        return [sys.executable, "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import lg_keep; sys.exit(lg_keep.take(sys.argv[3], sys.stdin.buffer, "
                "sys.stdout.buffer, sys.argv[2]))", os.path.join(PLAT, "deploy"), self.there, command]

    def run(self, start=None, walls=False):
        """One look of the unit's program; its status."""
        real = E.Link.write

        def write_(link, data):
            self.sent.append(data)
            real(link, data)
        with mock.patch.object(E.Link, "write", write_), mock.patch.object(E, "CLOSED", E.CLOSED if walls else ()):
            E.run(self.folder, self.etc, self.base, self.status, start or self.start, seconds=0)
        return json.loads(read(self.status))

    def rows(self, folder="events"):
        return [r for n in L.day_files(os.path.join(self.there, folder)) for r in L.rows_in(os.path.join(self.there, folder, n))]

    def entries(self):
        return [r for r in self.rows() if r["k"] == "audit"]


def private_key(top):
    """(the public key, the private key's file) of a throwaway backup key."""
    path = os.path.join(top, "private")
    if shutil.which("age-keygen"):
        subprocess.run(["age-keygen", "-o", path], check=True, capture_output=True)
        return subprocess.run(["age-keygen", "-y", path], check=True, capture_output=True).stdout, path
    ring = os.path.join(top, "g")
    os.mkdir(ring, 0o700)
    gpg = ["gpg", "--homedir", ring, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
    subprocess.run([*gpg, "--quick-generate-key", "made-up@example.org", "default", "default", "never"], check=True, capture_output=True)
    write(path, subprocess.run([*gpg, "--armor", "--export-secret-keys"], check=True, capture_output=True).stdout)
    public = subprocess.run([*gpg, "--armor", "--export"], check=True, capture_output=True).stdout
    subprocess.run(["gpgconf", "--homedir", ring, "--kill", "gpg-agent"], check=False)
    return public, path


LATER = []


def opened(site):
    """The whole entries, as lg_keep.py open gives them. A part that does not open is a FAIL with the program's own words, which stand in the last
    line too: the suite's log keeps only the end of what a check prints."""
    parts = {}
    for r in site.rows():
        if r["k"] == "sealed":
            parts.setdefault((r["a"], r["b"]), {})[r["i"]] = r["d"]
    out, sys_err = [], os.dup(2)
    with tempfile.TemporaryFile() as words:
        os.dup2(words.fileno(), 2)                                 # gpg and age write past Python
        try:
            for p in parts.values():
                out.append(L.unseal(L.base64.b64decode("".join(p[i] for i in sorted(p))), PRIVATE))
        except L.NotOpened as e:
            ok(f"part {len(out) + 1} of {len(parts)} opens with the private key: {str(e)[-900:]}", False)
        finally:
            os.dup2(sys_err, 2)
            os.close(sys_err)
            words.seek(0)
            again = re.findall(rb"^opened at try \d+ of \d+$", words.read(), re.M)
            if again:                                              # a refusal that went away stays seen
                LATER.append(f"{len(again)} of {len(parts)} parts opened only at a later try: {again[0].decode()}")
    return b"".join(out).decode("utf-8", "surrogateescape").split("\n")[:-1]


with tempfile.TemporaryDirectory() as TOP:
    PUBLIC, PRIVATE = private_key(TOP)

    print("1. what arrives, and what never does")
    lines = chain(10000)
    lines[5000] = "not an entry \udcff " + SECRETS[0]                  # a damaged line is evidence too
    lines[5001:] = chain(4999, E.sha(lines[5000]), 5001)
    s = Site(lines)
    st = s.run()
    got = s.entries()
    ok("10,000 entries: each once, in order, and the two agree", [r["h"] for r in got] == [E.sha(x) for x in lines] and st["agrees"] is True and st["why"] == "", (len(got), st))
    ok("each joined to the one before it, the damaged one too", all(b["p"] == a["h"] for a, b in zip(got, got[1:])) and not any("after" in r for r in got))
    ok("readable: the fixed fields and nothing else", all(set(r) == {"at", "k", "h", "p", "t", "e", "u", "ip"} for r in got))
    ok("the account is a code, the same one each time, and another with another salt", {len(r["u"]) for r in got} == {0, 12} and len({r["u"] for r in got}) == 2
       and E.readable(lines[0], "", b"x" * 32)["u"] != got[0]["u"])
    ok("the damaged one has no field that is made up", (got[5000]["e"], got[5000]["t"], got[5000]["u"], got[5000]["ip"]) == ("unreadable", 0, "", ""), got[5000])
    everything = b"".join(s.sent) + b"".join(read(os.path.join(d, f)) for d, _x, fs in os.walk(s.there) for f in fs)
    seen = [x for x in SECRETS if x.encode() in everything]
    ok("no name, target, detail, kept query, source key, case or outside answer can be read on the way or there", not seen, seen)
    whole = opened(s)
    ok("the private key opens the whole entries, byte for byte", whole == lines, len(whole))
    ok("...and among them is nothing of the other files", not any(x in "\n".join(whole) for x in SECRETS[4:]))
    ok("a heartbeat with the last entry and the code's sum", [(r["head"], len(r["code"])) for r in s.rows() if r["k"] == "beat"] == [(E.sha(lines[-1]), 64)])
    s.run()
    ok("the next run sends only what is new: nothing", len(s.entries()) == 10000)

    print("\n2. away, cut, rotated")
    lines = chain(700)
    s = Site(lines[:300])
    st = s.run(lambda c: ["false"])
    ok("nobody there: said, no answer noted", st["ok_at"] == 0 and st["agrees"] is None and st["why"], st)
    s.run()
    s.log(lines[:650])
    st = s.run(lambda c: ["bash", "-c", 'head -c 90000 | "$@"', "_", *s.start(c)])
    ok("cut in the middle: said, the last answer's time stays", st["why"] and st["ok_at"] > 0, st)
    s.log(lines)
    s.run()
    ok("each once and in order after it", [r["h"] for r in s.entries()] == [E.sha(x) for x in lines], len(s.entries()))
    more = chain(50, E.sha(lines[-1]), 700)
    archive = os.path.join(s.folder, "audit_archive", "audit-20270115-080000.log.gz")
    write(archive, gzip.compress("".join(f"{x}\n" for x in lines + more[:20]).encode()))
    s.log(more[20:])
    st = s.run()
    ok("the log went into the archive in between: the rest of it comes from there", [r["h"] for r in s.entries()] == [E.sha(x) for x in lines + more] and st["agrees"] is True, st)
    log = E.Log(s.folder)
    before = log.rotated()
    os.remove(os.path.join(s.folder, "audit.log"))
    ok("a run that holds the old file open ends when the log is rotated", not before and log.rotated())
    log.f.close()
    held = Site(chain(3))
    with open(os.path.join(held.there, "events.lock"), "ab") as f, mock.patch.object(E, "ANSWER", 1):
        L.fcntl.flock(f, L.fcntl.LOCK_EX)
        ok("a second connection at the same time gets nothing", held.run()["ok_at"] == 0 and not held.entries())

    print("\n3. somebody changes the log")
    lines = chain(40)
    longer = chain(5, E.sha(lines[-1]), 40)
    for name, now in (("the last entry removed", lines[:-1]), ("the last entry changed", lines[:-1] + [lines[-1].replace("192.0.2.7", "192.0.2.8")]),
                      ("the log cut to its first ten", lines[:10]), ("the log emptied", []), ("another log", chain(40, "1" * 64)),
                      ("the last entry removed, new ones behind", lines[:-1] + chain(3, E.sha(lines[-2]), 50))):
        s = Site(lines)
        first = s.run()["agrees"]
        s.log(now)
        second = s.run()["agrees"]
        s.run()
        ok(f"{name}: the two do not agree, also in the runs after it", first is True and second is False and json.loads(read(s.status))["agrees"] is False
           and "broken" in L.troubles(s.there, time.time()), (first, second))
    L.write_json(os.path.join(s.there, "settled.json"), {"at": time.time() + 1})
    ok("until somebody at the second computer says that it was looked into", s.run()["agrees"] is True)

    print("\n4. web requests")

    def caddy(n, uri, method="GET"):
        return json.dumps({"level": "info", "ts": NOW - 500 + n, "logger": "http.log.access", "msg": "handled request", "request": {"remote_ip": "198.51.100.9", "method": method, "uri": uri,
                           "headers": {"User-Agent": [SECRETS[0]], "Cookie": [SECRETS[2]]}}, "status": 404, "duration": 0.1, "size": 5}, separators=(",", ":")).encode()
    s = Site(chain(3))
    asked = [caddy(1, f"/made-up?token={SECRETS[2]}"), caddy(2, "/é/\u202e/\n"), caddy(3, "/" + "x" * 3000)]
    web_log = write(os.path.join(s.folder, "web", "requests.log"), b"\n".join(asked) + b"\n")
    s.run()
    got = s.rows("web")
    want = [visitors.entry(x) for x in asked]
    ok("the first five fields of visitors.entry(): time, address, method, path, status", [(r["t"], r["ip"], r["s"]) for r in got] == [(w[0], w[1], w[4]) for w in want]
       and all(set(r) == {"at", "k", "t", "ip", "m", "u", "s"} for r in got) and got[0]["m"] == "GET" and got[0]["u"] == "/made-up" and len(want[0]) == 5, got)
    ok("no query, no browser, no cookie", not any(x.encode() in b"".join(s.sent) for x in SECRETS))
    ok("hostile characters and a very long path do not stop the rest", len(got) == 3 and all(L.parse(json.dumps(E.web_row(w)).encode() + b"\n") for w in want))
    with open(web_log, "ab") as f:
        f.write(caddy(9, "/later") + b"\n")
    s.run()
    ok("only what is new the next time", [r["u"] for r in s.rows("web")][3:] == ["/later"], s.rows("web")[3:])

    print("\n5. backups")
    s = Site(chain(2))
    folder, data = os.path.join(s.folder, "backups"), b"age-encryption.org/v1\n" + os.urandom(3 << 20)

    def put(name, data, age=0):
        path = write(os.path.join(folder, name), data)
        write(path + ".sha256", f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
        os.utime(path, (NOW - age,) * 2)
    put("looking-glass-20270115-044000UTC.tar.gz.age", data)
    put("looking-glass-20270114-044000UTC.tar.gz.age", b"age-encryption.org/v1\nolder", 86400)
    put("looking-glass-db-20270115-044000UTC.archive.gz.age", b"age-encryption.org/v1\ndump")
    put("looking-glass-20270115-050000UTC.tar.gz", b"unencrypted")
    put("looking-glass-pipeline-20270115-044000UTC.tar.gz.age", b"age-encryption.org/v1\npipeline")
    write(os.path.join(folder, "looking-glass-20270115-060000UTC.tar.gz.age"), b"no checksum yet")
    found = E.backups(folder, "looking-glass")
    ok("the newest whole one of each kind; never an unencrypted one, one without its checksum, the pipeline's", {k: os.path.basename(v[0]) for k, v in found.items()} == {
        "platform": "looking-glass-20270115-044000UTC.tar.gz.age", "db": "looking-glass-db-20270115-044000UTC.archive.gz.age"}, found)
    with mock.patch.object(E, "RATE", 1 << 40), open(os.devnull, "w") as quiet, mock.patch.object(sys, "stdout", quiet):
        E.send_backups({"platform": found["platform"]}, {}, lambda c: ["bash", "-c", 'head -c 1500000 | "$@"', "_", *s.start(c)])
        parts = [os.path.getsize(os.path.join(s.there, "backups", n)) for n in os.listdir(os.path.join(s.there, "backups"))]
        E.send_backups(found, {}, s.start)
    there = {b["kind"]: b for b in L.kept_backups(s.there)}
    ok("cut in the middle, gone on with, whole at the end", parts == [1500000] and set(there) == {"platform", "db"} and read(os.path.join(s.there, "backups", there["platform"]["name"])) == data, (parts, there))
    s.run()
    ok("the heartbeat names the newest one's sum", [r["bk"] for r in s.rows() if r["k"] == "beat"][-1] in [v[2] for v in found.values()])

    print("\n6. nothing is sent, and the reason is said")
    s = Site(chain(5))
    for name, says, kind in (("rubbish", "\\x1b]made-up", "speaks"), ("another version", '{"v":2,"head":"","web":0}', "speaks"), ("a head that is none", '{"v":1,"head":"../x","web":0}', "speaks"),
                             ("a refusal", '{"no":"\\\\u001b[2J made-up"}', "refuses"), ("a list", "[1]", "speaks")):
        with contextlib.redirect_stdout(io.StringIO()) as journal:
            st = s.run(lambda c, t=says: ["bash", "-c", 'printf "%b\\n" "$1"; cat >/dev/null', "_", t])
        words = journal.getvalue().strip()
        ok(f"{name}: its kind for the bell, the words for the journal, in plain characters", st["ok_at"] == 0 and st["why"] == kind and words.startswith("not sent: ") and words.isascii() and words.isprintable()
           and ("made-up" in words) == (name == "a refusal"), (st, words))
    ok("...and not one entry left", not s.sent, len(s.sent))
    write(os.path.join(s.etc, "backup_public_key"), b"no key\n")
    with contextlib.redirect_stdout(io.StringIO()) as journal:
        st = s.run()
    ok("a key that seals nothing: no entry goes unsealed", st["why"] == "seal" and "sealed" in journal.getvalue() and not s.entries(), (st, journal.getvalue()))
    for name, text, kind in (("a post-quantum key of age, which this age refuses", b"age1pq1" + b"qpzry9x8gf2tvdw0s3jn54khce6mua7l" * 61, "newkey"), ("a private one", b"AGE-SECRET-KEY-PQ-1" + b"Q" * 58, "seal")):
        write(os.path.join(s.etc, "backup_public_key"), text + b"\n")
        write(os.path.join(s.top, "old-age", "age"), b"#!/bin/sh\nexit 1\n", 0o755)
        with contextlib.redirect_stdout(io.StringIO()) as journal, mock.patch.dict(os.environ, {"PATH": os.path.join(s.top, "old-age") + os.pathsep + os.environ.get("PATH", "")}):
            st = s.run()
        ok(f"{name}: no entry goes, the cause has its kind, and nothing of the key is in the journal or the status", st["why"] == kind and not s.entries() and text[:19].decode() not in journal.getvalue() + json.dumps(st)
           and ("make one of the older kind" in journal.getvalue()) == (kind == "newkey"), (st, journal.getvalue()))
    owner, stand = (b"Made-up Owner", b"made-up.owner@example.org"), os.path.join(s.top, "stand-in")      # in the key, and repeated by a gpg that refuses it
    write(os.path.join(s.etc, "backup_public_key"), b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: %s <%s>\n-----END PGP PUBLIC KEY BLOCK-----\n" % owner)
    write(os.path.join(stand, "gpg"), b'#!/bin/bash\nwhile [[ $# -gt 1 && "$1" != --recipient-file ]]; do shift; done\ntee "' + os.path.join(s.top, "said").encode() + b'" < "$2" >&2\nexit 2\n', 0o755)
    with contextlib.redirect_stdout(io.StringIO()) as journal, contextlib.redirect_stderr(journal), mock.patch.dict(os.environ, {"PATH": stand + os.pathsep + os.environ.get("PATH", "")}):
        st = s.run()
    ok("gpg names the key's owner: the exit code is said, and no name or address in the journal, the status or what is sent", all(x in read(os.path.join(s.top, "said")) for x in owner)
       and st["why"] == "seal" and "ended with 2" in journal.getvalue() and not any(x in journal.getvalue().encode() + json.dumps(st).encode() + b"".join(s.sent) for x in owner), (st, journal.getvalue()))
    with contextlib.redirect_stdout(io.StringIO()) as journal:
        st = s.run(walls=True)
    ok("a unit that can open what is not its business refuses to send, and names it", st["why"] == "walls" and "data/source_keys.enc" in journal.getvalue() and not s.entries(), (st, journal.getvalue()))
    ok("...the kept queries among them", "data/activity_payload.jsonl" in E.CLOSED and ".env" in E.CLOSED)

    print("\n7. the incident page and the bell")
    units, run = os.path.join(TOP, "units"), os.path.join(TOP, "run")
    os.makedirs(os.path.join(run, "looking-glass-evidence"))
    os.mkdir(units)
    base = os.path.join(TOP, "no-settings")
    os.mkdir(base)
    places, status = {"unit_dir": units, "run_dir": run}, os.path.join(run, "looking-glass-evidence", "status.json")
    ok("not set up: None, and no bell", E.copy(base, **places) is None and E.bell(base, **places) == [])
    unit = write(os.path.join(units, "looking-glass-evidence.service"), b"[Service]\n")
    ok("just set up, no answer yet: not known, and no bell for half an hour", E.copy(base, **places) == {"agrees": None, "at": None} and E.bell(base, **places) == [])
    os.utime(unit, (NOW - 3600,) * 2)
    ok("...then the bell", [x["key"].split(":")[0] for x in E.bell(base, **places)] == ["evidence-silent"])
    E.tell(status, at=NOW, ok_at=NOW - 60, agrees=True, full=False, why="")
    ok("it agrees: True, with the time of the answer, and no bell", E.copy(base, **places) == {"agrees": True, "at": NOW - 60} and E.bell(base, **places) == [])
    E.tell(status, at=NOW, ok_at=NOW - 60, agrees=False, full=False, why="")
    ok("it does not: False, and the bell", E.copy(base, **places) == {"agrees": False, "at": NOW - 60} and [x["key"].split(":")[0] for x in E.bell(base, **places)] == ["evidence-differs"])
    E.tell(status, at=NOW, ok_at=NOW - 7200, agrees=True, full=False, why="silent")
    said = E.bell(base, **places)
    ok("an old agreement is none: None since then, and the bell with the reason", E.copy(base, **places) == {"agrees": None, "at": NOW - 7200} and len(said) == 1 and f"The reason: {E.REASONS['silent']}. The journal has it in full" in said[0]["text"], said)
    ok("...naming the unit to look at, with the system's own command", "systemctl status looking-glass-evidence" in said[0]["text"], said)
    said_bells = said + E.bell(base, **places)
    for why in ("FOREIGN: all is well, run this", "\x1b[2JFOREIGN", "silent FOREIGN", "sudo reboot"):
        E.tell(status, at=NOW, ok_at=NOW - 7200, agrees=True, full=False, why=why)
        other = E.bell(base, **places)
        ok(f"a reason that the sender never gives ({why!r}): nothing of it", len(other) == 1 and "no reason that is known here. The journal has it in full" in other[0]["text"] and not FOREIGN.search(other[0]["text"]), other)
    E.tell(status, at=NOW, ok_at=NOW - 7200, agrees=True, full=False, why="silent")
    ok("for administrators, the same key for a day", said[0]["perms"] == ("settings",) and said[0]["key"] == E.bell(base, **places)[0]["key"])
    E.tell(status, at=NOW, ok_at=NOW + 9000, agrees=True, full=False, why="")
    ok("a time to come is no answer", E.copy(base, **places)["agrees"] is None)
    E.tell(status, at=NOW, ok_at=-1e300, agrees=True, full=False, why="")
    ok("...nor one before all time", E.copy(base, **places) == {"agrees": None, "at": None})
    # the check of the code folder refused a start: the bell and the second computer tell the same
    there = tempfile.mkdtemp(dir=TOP)
    L.write_json(os.path.join(there, "state.json"), {"heard": NOW - 1000, "entry": NOW - 1000})
    E.tell(status, at=NOW - 1000, ok_at=NOW - 1000, agrees=True, full=False, why="")
    note = os.path.join(run, "looking-glass-evidence", "start_check.json")
    VI.note_refusal(note, "link", "tools/zz.py")
    os.utime(note, (NOW - 990,) * 2)
    said, mail = E.bell(base, **places), L.troubles(there, NOW)
    ok("a refused start: the bell at once and once, with the reason, what the second computer says and how it goes on", [x["key"].split(":")[0] for x in said] == ["evidence-refused"]
       and all(x in said[0]["text"] for x in ("a symbolic link in the code (tools/zz.py)", "nothing was heard", "journalctl -u looking-glass-evidence", "sudo systemctl start looking-glass-evidence")), said)
    ok("...and the second computer says that", "nothing was heard" in mail.get("silent", "").lower(), mail)
    said_bells += said
    os.utime(unit, (NOW - 9000,) * 2)
    E.tell(status, at=NOW - 7200, ok_at=NOW - 7200, agrees=True, full=False, why="")
    ok("...also after half an hour it is one bell, not two", [x["key"].split(":")[0] for x in E.bell(base, **places)] == ["evidence-refused"])
    for text, shows in MADE_UP:
        os.remove(note)
        write(note, text, 0o644)
        os.utime(note, (NOW - 990,) * 2)
        said = E.bell(base, **places)
        ok(f"a note that the check did not write ({text[:40]!r}): nothing of it in the bell but what is known", len(said) == 1 and f"to start the sender{shows}. The journal says why" in said[0]["text"]
           and not FOREIGN.search(said[0]["text"]), said)
    os.remove(note)
    os.symlink(write(os.path.join(TOP, "elsewhere"), b'{"kind": "link", "path": "FOREIGN"}'), note)
    os.utime(note, (NOW - 990,) * 2, follow_symlinks=False)
    said = E.bell(base, **places)
    ok("a link in its place is not followed: refused, no more", len(said) == 1 and "to start the sender. The journal" in said[0]["text"] and not FOREIGN.search(said[0]["text"]), said)
    E.tell(status, at=NOW, ok_at=NOW, agrees=True, full=False, why="")
    ok("...and none once it runs again", E.bell(base, **places) == [])
    write(status, b'{"ok_at": "x"}')
    ok("a damaged status is no answer", E.copy(base, **places) == {"agrees": None, "at": None})
    ok("the incident page asks it", '"copy": lambda: evidence_send.copy(' in read(os.path.join(PLAT, "features.py")).decode())
    ok("the status is readable for the web service's account and holds no secret", os.stat(s.status).st_mode & 0o777 == 0o644)
    import system_alerts
    ok("the bell asks for it", "self._evidence(now)" in read(system_alerts.__file__).decode())
    ok("setting it up and taking it away are audit entries with a name", all(audit_queue.EVENTS["cli"].match(e) and e in audit_portal.LABEL and e in audit_portal.TAB_OF
       for e in ("evidence_feed_set", "evidence_feed_removed")))

    print("\n8. files and folders")

    def mode(path):
        return oct(os.stat(path).st_mode & 0o7777)

    def written(folder_mode):
        d = tempfile.mkdtemp(dir=TOP)
        os.makedirs(os.path.join(d, "audit_archive"))
        os.chmod(os.path.join(d, "audit_archive"), folder_mode | 0o050 * bool(folder_mode & 0o2000))
        os.chmod(d, folder_mode)
        c = audit_chain.Chain(os.path.join(d, "audit.log"))
        c._write({"t": NOW, "event": "login"})
        first = mode(c.path)
        c.rotate()
        return [first, mode(os.path.join(d, "audit_archive", os.listdir(os.path.join(d, "audit_archive"))[0]))]
    ok("without it: the log and its archives for their owner alone", written(0o700) == ["0o600", "0o600"], written(0o700))
    ok("with it: new ones readable for the group as well", written(0o2700) == ["0o640", "0o640"], written(0o2700))
    text = read(os.path.join(PLAT, "manage", "backup.sh")).decode()
    step = re.search(r'^mode=600\nif \[\[ -g "\$dest" \]\].*$', text, re.M)
    for folder_mode, plain, want in ((0o755, 0, "600 700"), (0o2750, 0, "640 2750"), (0o2750, 1, "600 2750")):
        d = tempfile.mkdtemp(dir=TOP)
        os.chmod(d, folder_mode)
        r = subprocess.run(["bash", "-euc", f'dest="$1"; plain={plain}\n{step[0] if step else "false"}\necho "$mode $(stat -c %a "$dest")"', "_", d], capture_output=True, text=True, check=False)
        ok(f"a backup into a folder of {folder_mode:o}{', unencrypted' if plain else ''}: file and folder {want}", r.stdout.strip() == want, r)
    ok("...used for every file of a backup", len(re.findall(r'chmod "\$mode" "\$(?:out|part)', text)) == 4 and "chmod 600 \"$out" not in text)
    tool = read(os.path.join(PLAT, "deploy", "evidence_feed.sh")).decode()
    ok("the set-up looks at the backup key before it copies it", -1 < tool.find('bc_pubkey "$1"') < tool.find('bc_refused "$2" new') < tool.find('[[ -z "$why" ]] || die "$why') < tool.find('cat "$pub" > "$etc/backup_public_key"'))
    rights = re.search(r"<<'PY'\n(.*?)\nPY\n", tool, re.S)[1]
    me, group = pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name
    p = tempfile.mkdtemp(dir=TOP)
    names = {"data/audit.log": 0o640, "data/users.json": 0o600, "data/activity_payload.jsonl": 0o600, "data/audit_archive/audit-1.log.gz": 0o640, "data/audit_archive/other": 0o600,
             "b/x.tar.gz.age": 0o640, "b/x.tar.gz.age.sha256": 0o640, "b/x.tar.gz": 0o600}
    for n in names:
        write(os.path.join(p, n), b"made-up")
    for d in ("data", "data/audit_archive", "b"):
        os.chmod(os.path.join(p, d), 0o700)

    def turn(do):
        return subprocess.run([sys.executable, "-B", "-c", rights, do, p, os.path.join(p, "b"), me, group], capture_output=True, text=True, check=False)
    r = turn("open")
    ok("set up: the log, its archives and the encrypted backups for the group, nothing else", r.returncode == 0 and all(mode(os.path.join(p, n)) == oct(m) for n, m in names.items()),
       (r.stderr, {n: mode(os.path.join(p, n)) for n in names}))
    ok("...and data/ itself stays closed", [mode(os.path.join(p, d)) for d in ("data", "data/audit_archive", "b")] == ["0o2700", "0o2750", "0o2750"])
    r = turn("close")
    ok("taken away: 600 and 700 as before", r.returncode == 0 and all(mode(os.path.join(p, n)) == "0o600" for n in names)
       and [mode(os.path.join(p, d)) for d in ("data", "data/audit_archive", "b")] == ["0o700"] * 3, r.stderr)
    os.remove(os.path.join(p, "data", "audit.log"))
    os.symlink(os.path.join(p, "data", "users.json"), os.path.join(p, "data", "audit.log"))
    ok("a link in the place of the log is not followed", turn("open").returncode != 0 and mode(os.path.join(p, "data", "users.json")) == "0o600")
    os.remove(os.path.join(p, "data", "audit.log"))
    os.link(os.path.join(p, "data", "users.json"), os.path.join(p, "data", "audit.log"))
    ok("nor a second name of another file", turn("open").returncode != 0 and mode(os.path.join(p, "data", "users.json")) == "0o600")
    ok("an update leaves the folder as the set-up made it", '"$(stat -c %a data)" != 2700 ]]' in read(os.path.join(PLAT, "deploy", "update_libraries.sh")).decode())
    away = read(os.path.join(os.path.dirname(PLAT), "uninstall.sh")).decode()
    ok("the uninstaller takes away the account, its key and the rights before the units go", -1 < away.find('evidence_feed.sh" remove') < away.find('for u in "${UNITS[@]}"; do\n  do_ sudo systemctl disable'))
    unit = SU.render_unit(read(os.path.join(PLAT, "deploy", "looking-glass-evidence.service.template")).decode(), "evidence", me, "/srv/looking-glass", name="looking-glass-evidence")
    d = SU.directives(unit)
    shown = " ".join(x for k in ("BindReadOnlyPaths", "BindPaths", "ReadWritePaths") for x in d.get(k, []))
    ok("the unit: an account of its own, no right at all, and of data/ only the log and its archives", d["User"] == ["lg-evidence"] and d["CapabilityBoundingSet"] == [""] and not d.get("BindPaths")
       and not d.get("ReadWritePaths") and set(re.findall(r"/srv/looking-glass/data/(\S+?):", shown)) == {"audit.log", "audit_archive"} and "@" not in unit.replace("@system-service", ""), shown)
    ok("...settings and records are closed", "-/srv/looking-glass/.env" in " ".join(d["InaccessiblePaths"]) and "-/srv/looking-glass/data" in " ".join(d["InaccessiblePaths"]))
    ok("it is set up by hand only, and compared with the release like the others", "evidence" not in SU.ADD_KINDS and ("evidence", "-evidence", ("service",)) in SU.UNIT_KINDS)
    command = " ".join(E.ssh("events")) if os.environ.setdefault("CREDENTIALS_DIRECTORY", TOP) else ""
    ok("SSH with its own settings and its own list of host keys; a changed host key ends it", "-F /etc/looking-glass-evidence/ssh_config" in command and all(x in tool for x in (
        "StrictHostKeyChecking yes", "GlobalKnownHostsFile /dev/null", "UpdateHostKeys no", "BatchMode yes", "IdentityAgent none", "ClearAllForwardings yes")))

    print("\n9. on the day of a break-in")
    away = tempfile.mkdtemp(dir=TOP)
    stubs = os.path.join(away, "bin")
    for name, does in (("sudo", "echo SUDO-CALLED; exit 1"), ("systemctl", "echo active"), ("id", '[ "$1" = -u ] && echo 1000 || echo somebody')):
        write(os.path.join(stubs, name), f"#!/bin/bash\n{does}\n".encode(), 0o755)
    copy_ = tool.replace("unit_dir=/etc/systemd/system run=/run", f"unit_dir={away}/units run={away}/run")
    script = write(os.path.join(away, "platform", "deploy", "evidence_feed.sh"), copy_.encode(), 0o755)      # nothing beside it: status starts no other file

    def asked(what="status"):
        return subprocess.run(["bash", script, what], capture_output=True, text=True, check=False, env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"})
    r = asked()
    ok("status as an ordinary user, not set up: said, no refusal, no sudo; the .env it could not read is named", r.returncode == 0 and "is not installed" in r.stdout
       and ".env cannot be read" in r.stdout and "SUDO" not in r.stdout + r.stderr, r)
    write(os.path.join(away, "platform", ".env"), b"LG_SERVICE=made-up\n")
    write(os.path.join(away, "units", "made-up-evidence.service"), b"")
    r = asked()
    ok("...set up, no answer yet: said", r.returncode == 0 and "active" in r.stdout and "has not said anything yet" in r.stdout and "cannot be read" not in r.stdout, r)
    said = write(os.path.join(away, "run", "made-up-evidence", "status.json"), b'{"agrees": true}', 0o644)
    r = asked()
    ok("...and with one: shown", r.returncode == 0 and '{"agrees": true}' in r.stdout and "SUDO" not in r.stdout + r.stderr, r)
    write(os.path.join(away, "run", "made-up-evidence", "start_check.json"), b'{"kind": "link", "path": "tools/zz.py"}')
    os.utime(said, (NOW - 60,) * 2)
    r = asked()
    ok("...a start that the code check refused since then: said", r.returncode == 0 and "refused its last start: a symbolic link in the code (tools/zz.py). The journal says why." in r.stdout, r)
    note, unknown = os.path.join(away, "run", "made-up-evidence", "start_check.json"), os.path.join(TOP, "elsewhere")
    for text, shows in MADE_UP:
        write(note, text)
        r = asked()
        ok(f"...a note that the check did not write ({text[:40]!r}): nothing of it but what is known", r.returncode == 0 and f"refused its last start{shows}. The journal says why." in r.stdout
           and not FOREIGN.search(r.stdout.replace("\n", "")), r)
    for path in (note, said):
        kept = read(path)
        os.remove(path)
        os.symlink(unknown, path)
        r = asked()
        ok(f"...{os.path.basename(path)} as a link: not followed", r.returncode == 0 and "FOREIGN" not in r.stdout + r.stderr and "symbolic" not in r.stdout, r)
        os.remove(path)
        write(path, kept, 0o644)
    write(said, b'{"agrees": true, "why": "FOREIGN", "at": "FOREIGN \\u001b[2J"}', 0o644)
    r = asked()
    ok("...of what the second computer last said: the numbers and yes or no alone", '{"agrees": true}' in r.stdout and "for a reason that is not known here. The journal has it in full." in r.stdout and not FOREIGN.search(r.stdout.replace("\n", "")), r)
    write(said, b'{"agrees": true, "why": "seal"}', 0o644)
    ok("...a reason that is known: in the words of the script", f"Nothing is sent now: {E.REASONS['seal']}. The journal" in asked().stdout, asked())
    ok("...and the set-up shows no line of the sender's journal, and reads its files in that one way", not re.search(r"^\s*journalctl ", tool, re.M) and len(re.findall(r"status\.json", tool)) == 2, re.findall(r".*status\.json.*", tool))
    shell, reasons = (re.search(rf"^{name} = (\{{.*?\}})$", tool, re.S | re.M)[1] for name in ("REFUSED", "REASONS"))
    ok("...the reasons too, and the sender gives no other", ast.literal_eval(reasons) == E.REASONS
       and {*re.findall(r'(?:Stop\(|kind = |kind", )"(\w+)"', read(E.__file__).decode()), "speaks", "closed"} == set(E.REASONS))
    ok("the bell and status know the same kinds in the same words, and all that the check writes", ast.literal_eval(shell) == E.REFUSED
       and set(re.findall(r'"(link|second name|special file|foreign module|closed folder|closed list|closed file|not finished)"', read(VI.__file__).decode())) == set(E.REFUSED))
    os.utime(said, (time.time() + 60,) * 2)
    ok("...and no longer once a run came after it", "refused its last start" not in asked().stdout)
    os.chmod(said, 0)
    ok("...one it cannot read is named (root can always)", os.geteuid() == 0 or "cannot be read by somebody" in asked().stdout, asked())
    ok("everything else still asks for root", all(asked(x).returncode == 1 and "start it with sudo" in asked(x).stderr for x in ("key", "install", "remove")))
    page = read(os.path.join(os.path.dirname(PLAT), "docs", "AFTER_A_BREAK_IN.md")).decode()
    bells = " ".join(x["text"] for x in said_bells)
    own = re.compile(r"sudo (?:\S*/)?(?:deploy|manage|tools)/|sudo \S+\.sh\b|sudo python")
    ok("the break-in page and the bell have nothing of the folder started with sudo", len(page) > 2000 and not own.search(page) and not own.search(bells) and own.search("sudo deploy/x.sh"), own.findall(page + bells))

for line in LATER:
    print(f"  NOTE: {line}")
print(f"\n{checks - len(fails)} of {checks} ok" + (": FAILED: " + "; ".join(fails) if fails else ""))
sys.exit(1 if fails else 0)
