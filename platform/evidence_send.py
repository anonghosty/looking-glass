#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Evidence after a break-in: sends what happens here to a second computer (deploy/lg_keep.py), a few seconds after it happens, and the
encrypted backups. Off until an administrator of the server sets it up (deploy/evidence_feed.sh; docs/OPERATIONS.md, "A second computer").

It runs as an account of its own (deploy/looking-glass-evidence.service.template) that sees the audit log, its archives, the backup
folder, Caddy's log and this code, read only, and nothing else of data/. The audit log itself is the queue: the second computer says
which entry it holds last, and the sending goes on behind it.
Readable there: an entry's time, event, hash, the hash before it, a code for the account and the visitor's address; of a web request
the first five fields of visitors.entry(). Everything else of an entry (names, targets, details) only sealed to the backup key.
What followed the "?" of a request (data/activity_payload.jsonl) is not sent, and this account cannot open it.

The web service uses only verdict(), bell() and copy(): what the sender last wrote to /run.
  evidence_send.py run                         the unit's program: ten minutes, then systemd starts it anew, with new code
  evidence_send.py note set|removed [WHERE]    the audit entry of the set-up (as the installation's account)"""
import base64
import glob
import hashlib
import hmac
import json
import os
import re
import select
import subprocess
import sys
import threading
import time

if __name__ == "__main__":                   # started with python -I, which leaves its folder off the path
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_queue  # noqa: E402
import audit_verifier  # noqa: E402
import backup_fresh  # noqa: E402
import visitors  # noqa: E402

BASE = os.path.dirname(os.path.abspath(__file__))
IN, ETC, UNIT_DIR = "/mnt/lg", "/etc/looking-glass-evidence", "/etc/systemd/system"      # IN: where the unit binds what may be read
LOOK, RUN_FOR, BEAT, ANSWER = 3, 600, 300, 60          # seconds
NO_ANSWER = 1800                                       # the bell
BATCH, BATCH_BYTES, PIECE, WEB_LINES = 300, 1 << 20, 60000, 2000
WEB_LOOK = 1 << 20
RATE = 8 << 20                                         # bytes a second for a backup: the website keeps its line
ARCHIVES = 40                                          # searched for the entry that the second computer holds last
HASH = re.compile(r"[0-9a-f]{64}")
EVENT = re.compile(r"[a-z0-9_]{1,60}")
# why nothing is sent, as the status and the bell say it (the same list in evidence_feed.sh). The words of the cause go to the journal alone:
# the sender's account writes the status, and nothing it chooses stands in the bell
REASONS = {"walls": "the sender's unit can open what must be closed to it", "log": "the audit log became shorter while it was read",
           "seal": "entries could not be encrypted to the backup key", "newkey": "this system's age cannot seal to the backup key, a post-quantum key of age. Looking Glass does not support these yet: make one of the older kind",
           "salt": "the salt for the account codes is not whole: set up again",
           "broke": "the connection broke off", "silent": "the second computer does not answer", "closed": "the second computer closed the connection or cannot be reached",
           "speaks": "the second computer does not speak as expected, or has another version", "refuses": "the second computer refuses what is sent",
           "system": "a file or a program on this server could not be used"}
# why the check of the code folder refused to start the sender (deploy/verify_install.py note_refusal; the same list in evidence_feed.sh status)
REFUSED = {"link": "a symbolic link in the code", "second name": "a code file with a second name", "special file": "an entry that is neither a file nor a folder",
           "foreign module": "a module that the release does not ship", "closed folder": "a folder that the sender's account cannot look into",
           "closed list": "a list of the release that the sender's account cannot read", "closed file": "a file that the sender's account cannot read",
           "not finished": "the check could not finish"}
PLACE = re.compile(r"(?!.*\.\.)[A-Za-z0-9_.][A-Za-z0-9_./-]{0,199}")
CLOSED = (".env", "data/users.json", "data/source_keys.enc", "data/activity_payload.jsonl")      # opened here: the unit's walls are not there
sha = audit_verifier.sha


class Stop(Exception):
    """This run ends; the reason is for the journal and the bell. The next run starts in a few seconds.
    kind: one of REASONS, for the bell; words: for the journal."""

    def __init__(self, kind, words):
        super().__init__(words)
        self.kind = kind


# ---------------------------------------------------------------- what is sent
def readable(line, before, salt):
    """What may be read on the second computer of one audit entry. before: the line before it, "" when there is none here."""
    rec = audit_verifier.entry(line) or {}
    t, event, user, link = (rec.get(k) for k in ("t", "event", "user", "prev"))
    if not isinstance(link, str) or not HASH.fullmatch(link) or (before and link in audit_verifier.ends(before)):      # ends: older versions linked a cut line in another way
        link = sha(before) if before else audit_verifier.ZERO
    return {"k": "audit", "h": sha(line), "p": link,
            "t": t if visitors._number(t) and 0 <= t < 4102444800 else 0,
            "e": event if isinstance(event, str) and EVENT.fullmatch(event) else "unreadable",
            "u": hmac.new(salt, str(user).encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:12] if user else "",
            "ip": visitors.address(rec.get("ip"))}


def seal(lines, key):
    """The whole lines, encrypted to the backup's public key, as rows that fit a line of the connection."""
    data = "".join(f"{ln}\n" for ln in lines).encode("utf-8", "surrogateescape")
    r = subprocess.run(["/bin/bash", "-c", '. "$1" && bc_encrypt "$2"', "_", os.path.join(BASE, "manage", "backup_crypt.sh"), key],
                       input=data, capture_output=True, timeout=120, check=False)
    if r.returncode == 4:                                          # backup_crypt.sh: a post-quantum key, and this age refuses it
        raise Stop("newkey", REASONS["newkey"])
    if r.returncode or not r.stdout:
        # not the tool's own words: they can name the key's owner, and this goes to the journal
        raise Stop("seal", f"entries could not be sealed: the encryption to the backup key ended with {r.returncode}. manage/backup.sh, started by hand on a terminal, shows its words")
    text = base64.b64encode(r.stdout).decode()
    parts = [text[i:i + PIECE] for i in range(0, len(text), PIECE)]
    return [{"k": "sealed", "a": sha(lines[0]), "b": sha(lines[-1]), "i": i, "n": len(parts), "d": part} for i, part in enumerate(parts)]


def web_row(e):
    """The first five fields of visitors.entry(): time, address, method, path without what followed "?", status."""
    t, ip, method, path, status = e
    method, path = ("".join(c if " " <= c <= "~" else "?" for c in x.replace("…", "...")) for x in (method, path))
    return {"k": "web", "t": t, "ip": ip, "m": method, "u": path, "s": status}


def web_after(t, folder):
    """The requests in Caddy's log later than t, in the order of time; [] without Caddy in front."""
    for most in (WEB_LOOK, visitors.READ_MAX):
        try:
            parts, older, _ = visitors.lines(folder, most)
        except OSError:
            return []
        rows = [r for part in parts for r in part[0]]
        if not older or any((visitors.started(r) or t + 1) <= t for r in rows[:1000]):      # nothing between t and what was read is left out
            break
    found = [e for r in rows if (visitors.started(r) or 0) > t and (e := visitors.entry(r))]
    return [web_row(e) for e in sorted(found, key=lambda e: e[0])]


class Log:
    """audit.log as the unit binds it: the same file until the log is rotated, then this run ends."""

    def __init__(self, folder):
        self.f, self.at = open(os.path.join(folder, "audit.log"), "rb"), 0

    def new(self):
        """The whole lines since the last call."""
        st = os.fstat(self.f.fileno())
        if st.st_size < self.at:
            raise Stop("log", "the audit log became shorter")
        self.f.seek(self.at)
        data = self.f.read()
        data = data[:data.rfind(b"\n") + 1]
        self.at += len(data)
        return audit_verifier.split(data)

    def rotated(self):
        return os.fstat(self.f.fileno()).st_nlink == 0


def behind(head, lines):
    """The place after the line with this hash, or None."""
    return next((i + 1 for i in range(len(lines) - 1, -1, -1) if sha(lines[i]) == head), None)


def rows_after(folder, head, lines):
    """(the line before, the lines after the entry with this hash, was it found). lines: audit.log's. An entry that is not found
    was removed or changed here, or an older backup was restored: then the current log goes, and the second computer sees the break."""
    if not head:                                       # first contact: the current file
        return "", lines, True
    at = behind(head, lines)
    if at is not None:
        return lines[at - 1], lines[at:], True
    after = lines
    for path in sorted(glob.glob(os.path.join(folder, "audit_archive", "audit-*.log.gz")), reverse=True)[:ARCHIVES]:
        try:
            part = audit_verifier._lines(path)
        except audit_verifier.Damaged:
            continue
        if part == lines:                              # stopped between making the archive and removing the file
            continue
        at = behind(head, part)
        if at is not None:
            return part[at - 1], part[at:] + after, True
        after = part + after
    return "", lines, False


def fingerprint(base):
    """One hash over the code files as they are now: (that, the same over the release's own list)."""
    total = hashlib.sha256()
    for top in ("", "deploy", "manage", "templates", "static/js"):
        for name in sorted(os.listdir(os.path.join(base, top))):
            path = os.path.join(base, top, name)
            if name.endswith((".py", ".sh", ".html", ".js", ".template")) and os.path.isfile(path):
                total.update(f"{top}/{name} {audit_verifier.file_sha(path)}\n".encode("utf-8", "surrogateescape"))
    release = os.path.join(base, ".release_fingerprints")
    return total.hexdigest(), audit_verifier.file_sha(release)[:16] if os.path.isfile(release) else ""


def backups(folder, name):
    """{kind: (path, size, its SHA-256)}: the newest whole backup of each kind. Only encrypted ones have such a name."""
    stamp, out = r"-\d{8}-\d{6}UTC(?:-\d+)?", {}
    for kind, shape in (("platform", rf"{re.escape(name)}{stamp}\.tar\.gz\.(?:age|gpg)"), ("db", rf"{re.escape(name)}-db{stamp}\.archive\.gz\.(?:age|gpg)")):
        found = [n for n in os.listdir(folder) if re.fullmatch(shape, n) and os.path.isfile(os.path.join(folder, n + ".sha256"))]
        if found:
            path = os.path.join(folder, max(found, key=lambda n: os.stat(os.path.join(folder, n)).st_mtime))
            with open(path + ".sha256", encoding="utf-8", errors="replace") as f:
                total = f.read(200).split(" ")[0]
            if HASH.fullmatch(total):
                out[kind] = (path, os.path.getsize(path), total)
    return out


# ---------------------------------------------------------------- the connection
def ssh(command):
    """One program at the other end, its own settings and its own list of host keys: nothing of this computer's ssh settings counts."""
    return ["/usr/bin/ssh", "-F", f"{ETC}/ssh_config", "-i", os.path.join(os.environ["CREDENTIALS_DIRECTORY"], "key"), "keeper", command]


class Link:
    def __init__(self, command, start=ssh):
        self.p, self.left = subprocess.Popen(start(command), stdin=subprocess.PIPE, stdout=subprocess.PIPE), b""

    def write(self, data):
        try:
            self.p.stdin.write(data)
            self.p.stdin.flush()
        except OSError as e:
            raise Stop("broke", f"the connection broke off: {type(e).__name__}") from None

    def answer(self, wait=ANSWER):
        """The next line of the second computer: a stranger's too."""
        until = time.monotonic() + wait
        while b"\n" not in self.left:
            ready = select.select([self.p.stdout], [], [], max(0, until - time.monotonic()))[0]
            data = os.read(self.p.stdout.fileno(), 65536) if ready else b""
            if not data or len(self.left) > 65536:
                kind = "silent"
                if ready:
                    kind = "speaks" if data else "closed"
                raise Stop(kind, REASONS[kind])
            self.left += data
        line, self.left = self.left.split(b"\n", 1)
        try:
            said = json.loads(line)
        except (ValueError, RecursionError):
            said = None
        if not isinstance(said, dict):
            raise Stop("speaks", "the second computer does not speak as expected")
        if "no" in said:
            raise Stop("refuses", f"the second computer refuses: {visitors.plain(said['no'], 100)}")
        return said

    def batch(self, rows):
        self.write(b"".join(json.dumps(r).encode() + b"\n" for r in (*rows, {"k": "end"})))
        said = self.answer()
        if said.get("ok") != len(rows):
            raise Stop("refuses", "the second computer did not take all")
        return said

    def close(self):
        for f in (self.p.stdin, self.p.stdout):
            try:
                f.close()
            except OSError:
                pass
        try:
            self.p.wait(10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


def send_backup(kind, path, size, total, start=ssh):
    """One backup, from the byte on that the second computer asks for. What it says at the end, in words."""
    link = Link(f"backup {kind} {size} {total}", start)
    try:
        said = link.answer()
        if said.get("have"):
            return "is there"
        at = said.get("from")
        if not isinstance(at, int) or isinstance(at, bool) or not 0 <= at <= size:
            raise Stop("speaks", "the second computer does not speak as expected")
        with open(path, "rb") as f:
            f.seek(at)
            while piece := f.read(1 << 20):
                link.write(piece)
                time.sleep(len(piece) / RATE)
        link.answer(wait=900)                          # it compares the whole file first
        return "arrived whole"
    finally:
        link.close()


def send_backups(found, held, start=ssh):
    for kind, (path, size, total) in found.items():
        if held.get(total) == size:
            continue
        try:
            print(f"backup ({kind}): {send_backup(kind, path, size, total, start)}", flush=True)
        except (Stop, OSError) as e:
            print(f"backup ({kind}) not sent, tried again at the next run: {visitors.plain(e, 2000)}", flush=True)


# ---------------------------------------------------------------- the unit's program
class Sender:
    def __init__(self, folder, etc, base, start=ssh):
        self.folder, self.key, self.start, self.base = folder, os.path.join(etc, "backup_public_key"), start, base
        with open(os.path.join(etc, "salt"), "rb") as f:
            self.salt = f.read()
        if len(self.salt) < 32:
            raise Stop("salt", "the salt for the account codes is not whole: set up again")
        self.agrees, self.full, self.beaten = None, False, -BEAT
        self.code = self.release = ""

    def connect(self):
        self.log = Log(self.folder)
        lines = self.log.new()
        self.link = Link("events", self.start)
        said = self.link.answer()
        head, self.web = said.get("head"), said.get("web")
        if said.get("v") != 1 or not isinstance(head, str) or (head and not HASH.fullmatch(head)) or not visitors._number(self.web):
            raise Stop("speaks", "the second computer does not speak as expected, or has another version")
        self.held = {b["sha256"]: b.get("bytes") for b in said.get("backups") or () if isinstance(b, dict) and isinstance(b.get("sha256"), str)}
        self.before, self.waiting, found = rows_after(self.folder, head, lines)
        self.head = sha(lines[-1]) if lines else head if found else ""
        self.agrees = found and not said.get("broken")

    def entries(self):
        """What the log holds more, first: the web's lines never keep an entry waiting."""
        while self.waiting and not self.full:
            batch, much = [], 0
            while self.waiting[len(batch):] and len(batch) < BATCH and much < BATCH_BYTES:
                much += len(self.waiting[len(batch)])
                batch.append(self.waiting[len(batch)])
            rows = [readable(ln, before, self.salt) for before, ln in zip([self.before, *batch], batch)]
            said = self.link.batch(rows + seal(batch, self.key))
            if said.get("full") is True:               # its limit for today: heartbeats and the web's lines go on
                self.full = True
                return
            if said.get("head") != rows[-1]["h"]:
                self.agrees = False
            self.before, self.waiting = batch[-1], self.waiting[len(batch):]

    def round(self, now):
        """One look. True when the second computer answered."""
        more = self.log.new()
        if more:
            self.waiting, self.head = self.waiting + more, sha(more[-1])
        asked = bool(self.waiting) and not self.full
        self.entries()
        web = web_after(self.web, os.path.join(self.folder, "web"))[:WEB_LINES]
        if web:
            self.web = web[-1]["t"]
        beat = []
        if now - self.beaten >= BEAT:
            self.beaten = now
            newest = max(self.backups().values(), key=lambda b: os.stat(b[0]).st_mtime, default=("", 0, ""))
            beat = [{"k": "beat", "t": round(time.time(), 3), "head": self.head, "rel": self.release, "code": self.code, "bk": newest[2]}]
        if web or beat:
            self.link.batch(beat + web)
        return asked or bool(web or beat)

    def backups(self):
        try:
            return backups(os.path.join(self.folder, "backups"), os.path.basename(self.base))
        except OSError:
            return {}


def walls(base):
    """The unit must not be able to open what it has no business with: then something is wrong with it, and nothing is sent."""
    for name in CLOSED:
        try:
            os.close(os.open(os.path.join(base, name), os.O_RDONLY | os.O_CLOEXEC))
        except OSError:
            continue
        raise Stop("walls", f"this unit can open {name}: its protection is not in force. docs/OPERATIONS.md, 'A second computer'")


def tell(path, **what):
    """The status for the bell: readable for the web service, nothing secret in it."""
    part = f"{path}.part"
    with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w", encoding="utf-8") as f:
        json.dump(what, f)
        os.fchmod(f.fileno(), 0o644)
    os.replace(part, path)


def run(folder=IN, etc=ETC, base=BASE, status="", start=ssh, seconds=RUN_FOR):
    status = status or os.path.join(os.environ["RUNTIME_DIRECTORY"], "status.json")
    last = read_status(status)
    ok_at, agrees, sender = last.get("ok_at", 0), last.get("agrees"), None
    try:
        walls(base)
        sender = Sender(folder, etc, base, start)
        sender.connect()
        sender.code, sender.release = fingerprint(base)
        threading.Thread(target=send_backups, args=(sender.backups(), sender.held, start), daemon=True).start()
        end = time.monotonic() + seconds
        while True:
            if sender.round(time.monotonic()):
                ok_at, agrees = time.time(), sender.agrees
                tell(status, at=ok_at, ok_at=ok_at, agrees=agrees, full=sender.full, why="")
            if sender.log.rotated() or time.monotonic() >= end:
                return 0
            time.sleep(LOOK)
    except (Stop, OSError, subprocess.SubprocessError) as e:
        print(f"not sent: {visitors.plain(e, 2000)}", flush=True)
        tell(status, at=time.time(), ok_at=ok_at, agrees=agrees, full=False, why=getattr(e, "kind", "system"))
        return 0                                       # the bell says it. A unit that "failed" would make an update of Looking Glass go back
    finally:
        if sender is not None and hasattr(sender, "link"):
            sender.link.close()


# ---------------------------------------------------------------- for the web service
def service(base):
    return backup_fresh.timer_name(base)[:-len("-backup.timer")] + "-evidence"


def small(path):
    """What the sender's account left in a small file, or {}: no link is followed."""
    try:
        with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), encoding="utf-8") as f:
            what = json.loads(f.read(4096))
    except (OSError, ValueError, RecursionError):
        return {}
    return what if isinstance(what, dict) else {}


def read_status(path):
    """What the sender last said, or {}."""
    st = small(path)
    good = visitors._number(st.get("ok_at")) and st.get("agrees") in (True, False, None) and isinstance(st.get("why"), str)
    return st if good else {}


def refusal(folder, last, now):
    """Why the check of the code folder refused to start the sender, in words of this program; "" when a run came after it. last: when a
    run last said something. Of the note only a known kind and a path of the platform's own shape count: the sender's account wrote it."""
    path = os.path.join(folder, "start_check.json")
    try:
        if not last < os.lstat(path).st_mtime <= now + backup_fresh.FUTURE_SLACK_S:
            return ""
    except OSError:
        return ""
    no = small(path)
    kind, place = (x if isinstance(x, str) else "" for x in (no.get("kind"), no.get("path")))
    if kind not in REFUSED:
        return "The check of the code folder refused to start the sender."
    short = place[:80] + ("..." if place[80:] else "")
    where = f" ({short})" if PLACE.fullmatch(place) else ""
    return f"The check of the code folder refused to start the sender: {REFUSED[kind]}{where}."


def verdict(base, now=None, unit_dir=UNIT_DIR, run_dir="/run"):
    """None when it is not set up, else {"agrees": does the second computer's copy fit the log here (None: not known now), "at": when it
    last answered (None: never), "why", "full", "silent", "refused"}."""
    now, name = time.time() if now is None else now, service(base)
    try:
        since = os.stat(os.path.join(unit_dir, f"{name}.service")).st_mtime
    except OSError:
        return None
    st = read_status(os.path.join(run_dir, name, "status.json"))
    said_at = st.get("at") if visitors._number(st.get("at")) else 0
    at = st.get("ok_at") or None
    if at and not 0 < at <= now + backup_fresh.FUTURE_SLACK_S:     # a clock that was set back: no answer that counts
        at = None
    fresh = at is not None and now - at <= NO_ANSWER
    return {"agrees": st.get("agrees") if fresh or st.get("agrees") is False else None, "at": at, "why": st.get("why", ""), "full": st.get("full") is True,
            "refused": refusal(os.path.join(run_dir, name), said_at, now), "silent": not fresh and now - max(since, at or 0) > NO_ANSWER}


def copy(base, **places):
    """For the page about an incident (incident_page.install, ctx["copy"]): {"agrees", "at"}, or None when it is not set up."""
    v = verdict(base, **places)
    return v and {"agrees": v["agrees"], "at": v["at"]}


def bell(base, now=None, **places):
    """The administrators' bell: the second computer does not answer, its copy does not fit the log here, or the sender was not started. A new one every day while it lasts."""
    now = time.time() if now is None else now
    v = verdict(base, now, **places)
    if v is None:
        return []
    day, out = time.strftime("%Y-%m-%d", time.gmtime(now)), []
    common = {"problem": True, "at": now, "link": "/settings#monitor", "perms": ("settings",)}
    if v["agrees"] is False:
        out.append({"key": f"evidence-differs:{day}", "title": "The second computer's copy does not fit the audit log",
                    "text": "Entries of the audit log were removed or changed here, or an older backup was restored. If nobody restored one, treat it as a "
                            "break-in: docs/AFTER_A_BREAK_IN.md. On the second computer: sudo lg-keep show, sudo lg-keep check.", **common})
    if v["refused"]:
        out.append({"key": f"evidence-refused:{day}", "title": "Nothing goes to the second computer: the code check stopped the sender",
                    "text": f"{v['refused']} The journal says why: sudo journalctl -u {service(base)} -n 20. Once that is put right: sudo systemctl start "
                            f"{service(base)}. Until then the second computer reports that nothing was heard. Nothing is lost: what is missing is sent then.", **common})
    elif v["silent"]:
        why = f"The reason: {REASONS[v['why']]}." if v["why"] in REASONS else "The sender gave no reason that is known here."
        out.append({"key": f"evidence-silent:{day}", "title": "The second computer does not answer",
                    "text": f"No copy of the audit log and no backup reaches it. {why} The journal has it in full: sudo journalctl -u {service(base)} -n 20. Is it running: "
                            f"systemctl status {service(base)}. Nothing is lost: what is missing is sent once it answers again.", **common})
    return out


def note(what, where=""):
    event = {"set": "evidence_feed_set", "removed": "evidence_feed_removed"}[what]
    return 0 if audit_queue.enqueue(os.path.join(BASE, "data"), "cli", event, target=where, detail="deploy/evidence_feed.sh, as root on the server") else 1


def main(argv):
    if argv[1:] == ["run"]:
        return run()
    if argv[1:2] == ["note"] and argv[2:3] in (["set"], ["removed"]) and len(argv) < 5:
        return note(*argv[2:])
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
