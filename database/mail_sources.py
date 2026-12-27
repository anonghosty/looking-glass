# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where the Shadowserver report e-mails come from.

MAIL_PROVIDER in .env chooses the source:

  imap             any mail server over IMAP (also Gmail / Google Workspace with an app password)
                   IMAP_SERVER, IMAP_USER, IMAP_PASSWORD, IMAP_FOLDER, IMAP_TLS_CA_FILE, IMAP_ACCEPT_EXPIRED_CERT
  gmail_api        Google Workspace through the Gmail API, with a service account and domain-wide delegation
                   (no mailbox password stored)      GMAIL_SERVICE_ACCOUNT_FILE, GMAIL_USER, GMAIL_LABEL
  microsoft_graph  Microsoft 365 / Exchange Online through Microsoft Graph, with an app registration
                   (Mail.Read application permission) MS_TENANT_ID, MS_CLIENT_ID, MS_CLIENT_SECRET, MS_MAILBOX, MS_FOLDER

Every source only reads: messages are never marked read, moved or deleted. Each yields the raw message (RFC 822 bytes)
of the messages received in the last N days, under a stable key, so the pipeline can skip messages it has already
handled (MailState). How to create the credentials: docs/MAIL_SETUP.md.
"""
from __future__ import annotations

import base64
import datetime as dt
import email
import hashlib
import imaplib
import json
import os
import re
import socket
import sqlite3
import ssl
import stat
import time
from collections import namedtuple
from pathlib import Path
from urllib.parse import quote

import switches

try:
    import worker_settings           # the numbers of .env, one rule for all who read them
except ImportError:                  # loaded by its path alone: the file beside this one
    import importlib.util
    _spec = importlib.util.spec_from_file_location("worker_settings", str(Path(__file__).resolve().parent / "worker_settings.py"))
    worker_settings = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(worker_settings)

PROVIDERS = ("imap", "gmail_api", "microsoft_graph")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


# how the files of a held e-mail that was kept without them are had again, by kind of mailbox: the next run must meet it as
# new. A moved e-mail gets another number (IMAP) or id (Microsoft Graph); Gmail's stays the same whatever its label
BACK_BY_MOVE = ("To get them, make room (QUARANTINE_MAX_MB, free disk), then move the e-mail to another folder of the mailbox and "
                "back: the next run holds it again, with its files (received over EMAIL_DAYS ago: shadowserver run --days N)")
BACK_BY_ALL = ("To get them, make room (QUARANTINE_MAX_MB, free disk), then run once: shadowserver run --all --days N. It reads "
               "every e-mail of the last N days again and holds this one again, with its files")


class MailSourceError(OSError):
    """A clear, user-facing reason why the mailbox cannot be read (wrong password, missing permission...).
    reason: the same in a few words, with no account name or password in it, for the administrators' bell
    (pipeline_status.json, 2026-11-26: the bell said only "the mailbox could not be read")."""

    status = 0                                    # the HTTP status of the answer that was refused, when there was one

    def __init__(self, message, reason=""):
        super().__init__(message)
        self.reason = reason


class SourceLost(MailSourceError):
    """The connection broke and could not be made again: what was not read yet waits for the next run."""


# IMAP_VERIFY_TLS=false still stands in .env (at most 300 characters: shadowserver check cuts there)
CHECK_OFF = ("IMAP_VERIFY_TLS is off in .env, but that setting is gone: the mail server's certificate is always checked. No "
             "connection was made, nothing was sent. For a server with its own certificate, name its file (PEM, from "
             "whoever runs it) in IMAP_TLS_CA_FILE; then remove the line (docs/MAIL_SETUP.md, D)")

# the certificate problems an administrator can act on, by OpenSSL's verify code: what it means and what to do
CERT_PROBLEMS = {
    10: ("the mail server's certificate has expired",
         "has expired ({msg}): ask whoever runs that mail server to renew it. Reports are read again on the first run "
         "after that"),
    9: ("the mail server's certificate is not valid yet",
        "is not valid yet ({msg}): check the clock of this computer and of the mail server"),
    18: ("the mail server's certificate is self-signed: name its file in IMAP_TLS_CA_FILE",
         "is self-signed ({msg}): if that server is meant to use its own certificate, get the certificate's file from "
         "whoever runs it and name it in IMAP_TLS_CA_FILE"),
    19: ("the mail server's certificate is signed by an authority this computer does not know: IMAP_TLS_CA_FILE",
         "is signed by an authority this computer does not know ({msg}): install the organisation's root certificate "
         "on this computer, or name its file in IMAP_TLS_CA_FILE"),
    62: ("the mail server's certificate is for another name",
         "is for another name ({msg}): type the mail server's name as its certificate gives it (IMAP_SERVER)"),
    92: ("the mail server's authority is refused by this computer's newer Python: name the server's own certificate in IMAP_TLS_CA_FILE",
         "comes from an authority this computer's Python does not accept any more ({msg}): name the server's own certificate, "
         "not the authority's, in IMAP_TLS_CA_FILE (docs/MAIL_SETUP.md, D), and again when the server gets a new one; whoever "
         "runs that mail server has the file"),
}


EXPIRED = 10                                  # OpenSSL's verify code; issuer and name are checked before the dates
NO_CHECK_TIME = 0x200000                      # OpenSSL's X509_V_FLAG_NO_CHECK_TIME: the ssl module has no name for it
ACCEPT_EXPIRED = "IMAP_ACCEPT_EXPIRED_CERT"
ACCEPT_DAYS = 90                              # no expired certificate is accepted longer than this after its own last day
WARN_DAYS = 14                                # the bell warns this long before the last day, or a third of its life when that is shorter
LEARNED_NAME = "mail_certificate.json"
LEARNED = Path(__file__).resolve().parent / "secrets" / LEARNED_NAME      # secrets/: hidden from the web service
STATE_NAME = "mail_cert_state.json"           # shared/: what Settings and the bell show of it
FILE_MAX = 65536
# what the pipeline remembers. servers: {"name:port": {sha256, on}}, seen while good; spent: IMAP_ACCEPT_EXPIRED_CERT is used up;
# armed: the expired one an administrator verified in Settings {server, sha256, since, serial}; off: the day it turned itself off
NOTHING = {"servers": {}, "spent": False, "armed": {}, "off": ""}
# seen: when a run or a request last saw a certificate, whatever became of it; warn_from: the day the bell warns of a good one's end
STATE = {"state": "", "sha256": "", "expires": "", "on_since": "", "off_on": "", "seen_good": False, "seen": "", "warn_from": "",
         "known_since": "", "armed": False, "serial": "", "last": {"word": "", "at": ""}}
CONFIRMED, NOT_COMPARED = "confirmed", "not compared"
_SHA256, _DAY, _TIME = r"[0-9a-f]{64}", r"\d{4}-\d\d-\d\d", r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
Shown = namedtuple("Shown", "sha256 days expires serial")      # an expired certificate; days: whole ones since its last day
# why an expired certificate is not accepted: for the log and the mailbox check, and in a few words for the bell
REFUSED = {
    "record": (f"secrets/{LEARNED_NAME}, what the pipeline knew of it, cannot be used (damaged, or not a plain file of this "
               "account with mode 600)", "what the pipeline knew of it cannot be used"),
    "old": (f"it expired more than {ACCEPT_DAYS} days ago", f"more than {ACCEPT_DAYS} days ago"),
    "other": ("it is not the one the pipeline knew", "it is not the one the pipeline knew"),
    "spent": (f"{ACCEPT_EXPIRED} is used up, because the certificate was good while it was set: take the line out for one run",
              f"{ACCEPT_EXPIRED} is used up"),
    "unverified": (f"the pipeline never saw it while it was good, so {ACCEPT_EXPIRED} is not enough: Settings, Workers",
                   "the pipeline never saw it while it was good"),
    "off": ("nobody switched that on", "nobody switched that on"),
}


def accepts_expired(env):
    """(on, clear) of IMAP_ACCEPT_EXPIRED_CERT, by the words of switches.py: off when not set, and off when the value is
    none of them, a fingerprint for example: which certificate is accepted is never written by anyone."""
    v = str(env.get(ACCEPT_EXPIRED) or "").strip().lower()
    return v in switches.ON, not v or v in switches.ON + switches.OFF


def setting_problems(env) -> list:
    """What to say about IMAP_ACCEPT_EXPIRED_CERT when its value is not clear (never the value itself)."""
    if (env.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap" or accepts_expired(env)[1]:
        return []
    return [f"{ACCEPT_EXPIRED} is neither yes nor no, so it counts as off: remove the line (a fingerprint is never taken from it)"]


def _utc(form: str) -> str:
    return time.strftime(form, time.gmtime())


def _fits(value, shape) -> bool:
    """Whether value is a dict with exactly these keys, each a text of its form."""
    return isinstance(value, dict) and set(value) == set(shape) and all(
        isinstance(value[k], str) and re.fullmatch(rx, value[k]) for k, rx in shape.items())


def _sound(record) -> bool:
    """Whether this is what _write_learned writes, and nothing else."""
    if not isinstance(record, dict) or set(record) != set(NOTHING) or not isinstance(record["spent"], bool) \
            or not isinstance(record["servers"], dict):
        return False
    armed = {"server": r".+", "sha256": _SHA256, "since": _TIME, "serial": f"{CONFIRMED}|{NOT_COMPARED}"}
    return all(_fits(known, {"sha256": _SHA256, "on": _DAY}) for known in record["servers"].values()) \
        and (record["armed"] == {} or _fits(record["armed"], armed)) and _fits({"off": record["off"]}, {"off": f"({_DAY})?"})


def _read_learned():
    """(what the pipeline remembers, usable). No file: nothing. A file that is not a plain one of this account with mode 600,
    or that does not hold what _write_learned writes, is not usable, which is never the same as nothing."""
    try:
        if LEARNED.parent.is_symlink():
            return NOTHING, False
        fd = os.open(LEARNED, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return NOTHING, True
    except OSError:
        return NOTHING, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_uid != os.getuid() or st.st_nlink != 1 \
                or st.st_size > FILE_MAX:
            return NOTHING, False
        with os.fdopen(fd, "rb", closefd=False) as f:
            record = json.loads(f.read(FILE_MAX).decode("utf-8"))
        return (record, True) if _sound(record) else (NOTHING, False)
    except (OSError, ValueError, RecursionError):
        return NOTHING, False
    finally:
        os.close(fd)


def _write_learned(record) -> None:
    """The file whole or not at all, mode 600 from its first byte, never through a link."""
    import env_backups                        # beside this file; makes secrets/ (700) and refuses a link in its place
    folder = env_backups.folder_of(str(LEARNED.parent.parent), LEARNED.parent.name)
    tmp = os.path.join(folder, LEARNED_NAME + ".tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(fd, 0o600)
        json.dump(record, f)
        f.flush()
        os.fsync(fd)
    os.replace(tmp, LEARNED)


def _kept(record, before) -> bool:
    """Whether record is what the file holds now, written when it differs from before."""
    try:
        if record != before:
            _write_learned(record)
        return True
    except (OSError, ValueError):
        return False


def _read_state() -> dict:
    """shared/mail_cert_state.json as it stands; anything that is not of its form counts as empty."""
    out = dict(STATE)
    try:
        fd = os.open(LEARNED.parent.parent / "shared" / STATE_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            got = json.loads(f.read(FILE_MAX).decode("utf-8"))
    except (OSError, ValueError, RecursionError):
        return out
    if isinstance(got, dict):
        out.update({k: got[k] for k in STATE if type(got.get(k)) is type(STATE[k])})
    if not _fits(out["last"], {"word": "[a-z_]{0,20}", "at": ".{0,20}"}):
        out["last"] = STATE["last"]
    return out


def _write_state(state) -> bool:
    """armed: whether one verified in Settings stands in the record, whatever the state, so that it can be switched off."""
    import shared_files                       # beside this file: whole or not at all, with the mode of the other shared files
    try:
        shared_files.write_json(LEARNED.parent.parent, STATE_NAME, {**state, "armed": bool(_read_learned()[0]["armed"])})
        return True
    except (OSError, ValueError):
        return False


def publish_state(src=None) -> bool:
    """After a connection of src: what Settings and the bell show of the certificate. None: the reports do not come over IMAP.
    The last answer to a request stays; so do the last day of the certificate seen last and when that was, while no other one
    is seen. False when it could not be written."""
    state, before = {"state": "unused"} if src is None else src.certificate_state(), _read_state()
    if state and not state.get("seen"):
        state = {**state, "expires": before["expires"], "seen": before["seen"], "warn_from": before["warn_from"] if src else ""}
    return not state or _write_state({**STATE, **state, "last": before["last"]})


def note_request(word, at) -> bool:
    """The answer to the last request from Settings, and when it was given (UTC, YYYY-MM-DDTHH:MM:SSZ)."""
    return _write_state({**_read_state(), "last": {"word": str(word)[:20], "at": str(at)[:20]}})


def arm_certificate(env, sha256, serial=""):
    """An administrator verified this fingerprint in Settings: from now on that one expired certificate is accepted, when the
    server shows exactly it on a connection made here. (word, note); word: on, good (it passes every check: nothing to accept),
    changed (another one, or more is wrong than its date), old, other (not the one seen while good), serial, own_file
    (IMAP_TLS_CA_FILE), record, unsaved, or away (no answer from the server, or no mailbox over IMAP to ask). It never signs in."""
    try:
        src = make_source(env)
    except MailSourceError:
        return "away", ""
    if not isinstance(src, ImapSource):
        return "away", ""
    src.learns = True
    word = src.arm(str(sha256), str(serial or "").strip())
    publish_state(src)
    if word != "on":
        return word, ""
    if src.learned["armed"]["serial"] == CONFIRMED:
        return word, "serial number confirmed"
    return word, "known while good" if src.certificate_state()["seen_good"] else NOT_COMPARED


def disarm_certificate(env) -> bool:
    """Off: no expired certificate is accepted from now on, also not by an IMAP_ACCEPT_EXPIRED_CERT line that still stands
    (it counts as used up until a run has seen it gone). No connection. False when that could not be kept."""
    record, usable = _read_learned()
    if not usable or not _kept({**record, "armed": {}, "spent": record["spent"] or accepts_expired(env)[0]}, record):
        return False
    state = _read_state()
    _write_state({**state, "state": "expired" if state["state"] == "on" else state["state"], "on_since": "", "serial": ""})
    return True


def _same_serial(typed, shown) -> bool:
    """The serial number as someone typed it, compared as hex: colons, spaces, case and leading zeros do not count."""
    a, b = (re.sub(r"[:\s]", "", x).lower().lstrip("0") for x in (typed, shown))
    return bool(a) and a == b


def _last_days(imap) -> tuple:
    """(last day, day from which the bell warns) of the good certificate of this connection, YYYY-MM-DD; both empty
    when its dates cannot be read: a warning never stops the mail."""
    sock = getattr(imap, "sock", None)
    if not isinstance(sock, ssl.SSLSocket):
        return "", ""
    cert = sock.getpeercert()
    try:
        begin, until = ssl.cert_time_to_seconds(cert["notBefore"]), ssl.cert_time_to_seconds(cert["notAfter"])
        early = min(WARN_DAYS * 86400, (until - begin) // 3)
        return tuple(time.strftime("%Y-%m-%d", time.gmtime(t)) for t in (until, until - early))
    except (KeyError, TypeError, ValueError, OverflowError):
        return "", ""


def _without_dates(ctx, judge):
    """ctx, which checks everything but the dates from here on. judge(Shown) is called as soon as the server has proven its
    certificate and before anything is sent; it raises to refuse, which closes the connection. The days are below 0 while
    the certificate has not expired."""
    class Judged(ssl.SSLSocket):
        def do_handshake(self, block=False):
            super().do_handshake(block)
            cert = self.getpeercert()
            until = ssl.cert_time_to_seconds(cert["notAfter"])
            judge(Shown(hashlib.sha256(self.getpeercert(True)).hexdigest(), int((time.time() - until) // 86400),
                        time.strftime("%Y-%m-%d", time.gmtime(until)), cert["serialNumber"]))
    ctx.verify_flags |= NO_CHECK_TIME
    ctx.sslsocket_class = Judged
    return ctx


def since_date(days: int) -> dt.date:
    return dt.date.today() - dt.timedelta(days=days)


def _batched(seq, n):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


def _uid_in(data, i):
    """The UID (bytes) the server sent with the FETCH answer data[i] (a (prefix, literal) tuple), or None. RFC 3501 does
    not fix the order of a FETCH answer's items: the UID may come before the literal (in the prefix) or after it, and then
    imaplib puts it in the next element, plain bytes such as b' UID 102)' (review r2). The literal itself is never read."""
    m = re.search(rb"\bUID (\d+)", data[i][0])
    if not m and i + 1 < len(data) and isinstance(data[i + 1], bytes):
        m = re.search(rb"\bUID (\d+)", data[i + 1])
    return m.group(1) if m else None


def _has_content(item) -> bool:
    """An element of a FETCH answer that carries a message: a (prefix, literal) tuple."""
    return isinstance(item, tuple) and len(item) > 1


# one line of a FETCH answer without a message in it: its sequence number and UID
_NUMBERED = re.compile(rb"(\d+) \(.*\bUID (\d+)")


# --------------------------------------------------------------------------------------------------------- IMAP
def imap_quote(name: str) -> str:
    """A folder name as an IMAP quoted string, so names with spaces or quotes work ("Shadow Reports").
    imaplib sends arguments as they are; an unquoted name with a space is refused by the server."""
    if len(name) > 1 and name.startswith('"') and name.endswith('"'):
        return name
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


class ImapSource:
    back = BACK_BY_MOVE
    kind = "imap"

    def __init__(self, env):
        if not switches.on("IMAP_VERIFY_TLS", env):       # refused before anything is opened or sent
            raise MailSourceError(CHECK_OFF, "IMAP_VERIFY_TLS (off) is gone: remove it; a server's own certificate goes in "
                                  "IMAP_TLS_CA_FILE")
        self.server = env.get("IMAP_SERVER", "")
        self.user = env.get("IMAP_USER", "")
        self.password = env.get("IMAP_PASSWORD", "")
        self.folder = env.get("IMAP_FOLDER", "inbox") or "inbox"
        self.ca_file = (env.get("IMAP_TLS_CA_FILE") or "").strip()
        self.accept, self.accept_clear = accepts_expired(env)
        self.learns = False         # set by a run and by arm_certificate alone: a check writes nothing
        self.cert = ""              # what became of the server's certificate: good, expired (refused) or accepted
        self.refused = ""           # why an expired one was refused (REFUSED), or "more": not its date alone
        self.shown = None           # the expired certificate the server shows (Shown)
        self.seen = ""              # when the server's certificate was judged, "" before that
        self.days = "", ""          # a good one's last day, and from when the bell warns (_last_days)
        self.unsaved = False        # what the pipeline knows of it could not be kept
        self.changed = ()           # a good one was remembered: (first letters of the one before or "", of this one)
        self.learned, self.usable = NOTHING, True
        self.batch = worker_settings.number("IMAP_FETCH_BATCH", env.get("IMAP_FETCH_BATCH"))[0]
        self.timeout = worker_settings.number("MAIL_TIMEOUT", env.get("MAIL_TIMEOUT"))[0]
        self.imap = None
        self.failed = 0             # messages listed or asked for that the server did not hand over (counted by the run)
        self.gone = 0               # messages deleted from the mailbox between the listing and the fetch (a warning)
        self.uids = {}              # key -> UID, as list() found it
        self.empty = set()          # keys of messages the server answered for without their content: still there
        self.uidvalidity = "0"      # the server's numbering of the folder, as _connect() finds it
        self.reconnected = False    # the connection was made again since list(): its sequence numbers may have moved
        missing = [k for k, v in (("IMAP_SERVER", self.server), ("IMAP_USER", self.user), ("IMAP_PASSWORD", self.password)) if not v]
        if missing:
            raise MailSourceError(", ".join(missing) + " missing in .env")

    def describe(self) -> str:
        return f"IMAP {self.user} on {self.server}, folder '{self.folder}'"

    def _tls_context(self):
        """How the server's certificate is checked: against this computer's authorities, or, with IMAP_TLS_CA_FILE,
        against the certificate or authority in that file alone; its name and dates always. A file that cannot be used
        stops here: there is no unchecked connection."""
        if not self.ca_file:
            return ssl.create_default_context()
        p = Path(self.ca_file)
        try:
            p = p.expanduser()
            if not p.is_absolute():
                p = Path(__file__).resolve().parent / p
            ctx = ssl.create_default_context(cafile=str(p))
        except FileNotFoundError as exc:
            raise MailSourceError(f"IMAP_TLS_CA_FILE {p} does not exist", "IMAP_TLS_CA_FILE does not exist") from exc
        except (OSError, RuntimeError) as exc:        # ssl.SSLError: no certificate in it; RuntimeError: ~nosuchuser
            raise MailSourceError(f"IMAP_TLS_CA_FILE {p} could not be read as a certificate (PEM)",
                                  "IMAP_TLS_CA_FILE could not be read as a certificate") from exc
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN      # the server's own certificate is enough, without its issuer
        return ctx

    def _dial(self, ctx):
        return imaplib.IMAP4_SSL(self.server, ssl_context=ctx, timeout=self.timeout)

    def _open(self, ctx):
        """The connection, every check on; a certificate that passes them is remembered. Only when its date is all that is
        wrong, a second one that checks everything but the dates, which shows the certificate and goes on only when it is
        the accepted one (_verdict). Never with IMAP_TLS_CA_FILE: whoever has the file puts the new one there."""
        self.learned, self.usable = _read_learned()
        self.refused, self.shown, self.unsaved = "", None, False
        if self.learns and not self.accept:                    # a run has seen the line gone: it can be set anew
            self._keep({**self.learned, "spent": False})
        try:
            imap = self._dial(ctx)
            self.cert, self.seen, self.days = "good", _utc("%Y-%m-%dT%H:%M:%SZ"), _last_days(imap)
            self._learn_good(imap)
            return imap
        except ssl.SSLCertVerificationError as exc:
            if getattr(exc, "verify_code", None) != EXPIRED:
                raise
            self.cert, self.seen, self.days, first = "expired", _utc("%Y-%m-%dT%H:%M:%SZ"), ("", ""), exc
            if self.ca_file:
                raise
        try:
            imap = self._dial(_without_dates(self._tls_context(), self._only_the_accepted))
        except ssl.SSLCertVerificationError:
            self.refused = "more"
            raise
        except MailSourceError:
            if self.refused == "off":
                raise first from None
            raise
        except OSError:                                        # it broke between the two: that it has expired is what is known
            raise first from None
        self.cert = "accepted"
        return imap

    def _server_port(self) -> str:
        return f"{self.server.strip().lower()}:{imaplib.IMAP4_SSL_PORT}"

    def _seen_good(self) -> str:
        """The fingerprint of this server's certificate as last seen while it was good, or ""."""
        return self.learned["servers"].get(self._server_port(), {}).get("sha256", "")

    def _armed(self) -> dict:
        armed = self.learned["armed"]
        return armed if armed and armed["server"] == self._server_port() else {}

    def _keep(self, record) -> bool:
        """Whether record is kept; never over a file that cannot be used."""
        if self.usable and _kept(record, self.learned):
            self.learned = record
            return True
        self.unsaved = self.usable
        return False

    def _learn_good(self, imap) -> None:
        """The certificate passed every check: it is this server's now, what was switched on in Settings turns itself off, and
        IMAP_ACCEPT_EXPIRED_CERT is used up: neither can be set beforehand. A failed write never stops the mail."""
        sock, record = getattr(imap, "sock", None), dict(self.learned)
        if not self.learns or not isinstance(sock, ssl.SSLSocket):
            return
        fingerprint, before = hashlib.sha256(sock.getpeercert(True)).hexdigest(), self._seen_good()
        new = not self.ca_file and before != fingerprint       # the same one again keeps its first day
        if new:
            record["servers"] = {**record["servers"], self._server_port(): {"sha256": fingerprint, "on": _utc("%Y-%m-%d")}}
        if record["armed"]:
            record.update(armed={}, off=_utc("%Y-%m-%d"))
        if self._keep({**record, "spent": record["spent"] or self.accept}) and new:
            self.changed = before[:8], fingerprint[:8]

    def _verdict(self, shown) -> str:
        """Whether a connection takes an expired certificate whose issuer and name have passed: "" (accepted) or why not
        (REFUSED). Accepted is the one verified in Settings, or with IMAP_ACCEPT_EXPIRED_CERT the one seen while good."""
        good, armed = self._seen_good(), self._armed()
        if not self.usable:
            return "record"
        if shown.days > ACCEPT_DAYS:
            return "old"
        if (good and good != shown.sha256) or (armed and armed["sha256"] != shown.sha256):
            return "other"
        if armed:
            return ""
        if not self.accept:
            return "off"
        if self.learned["spent"]:
            return "spent"
        return "" if good else "unverified"

    def _only_the_accepted(self, shown) -> None:
        """Judges the expired certificate before a byte is sent (_without_dates)."""
        if shown.days < 0:
            self.refused = "more"
            why = "an authority above the mail server's certificate has expired"
            raise MailSourceError(f"{why}: ask whoever runs that mail server to renew it. Nothing was sent", why)
        self.shown, self.refused = shown, self._verdict(shown)
        if self.refused:
            why, short = REFUSED[self.refused]
            raise MailSourceError(f"the mail server's certificate has expired and is not accepted: {why}. Ask whoever runs "
                                  "that mail server to renew it. Nothing was sent",
                                  f"the mail server's certificate has expired; {short}")

    def arm(self, sha256, serial) -> str:
        """arm_certificate's word, in the order of its checks."""
        self.learned, self.usable = _read_learned()
        if self.ca_file or not self.usable:
            return "own_file" if self.ca_file else "record"
        try:
            self.imap = self._open(self._tls_context())
            self._drop()
        except ssl.SSLCertVerificationError:
            if self.cert != "expired":
                return "changed"
        except (OSError, imaplib.IMAP4.error):
            if self.cert != "expired":
                return "away"
        if self.cert == "good":
            return "good"
        if not self.shown:
            return "changed" if self.refused == "more" else "away"
        if self.shown.days > ACCEPT_DAYS:
            return "old"
        if self.shown.sha256 != sha256:
            return "changed"
        if self._seen_good() not in ("", sha256):
            return "other"
        if serial and not _same_serial(serial, self.shown.serial):
            return "serial"
        armed = {"server": self._server_port(), "sha256": sha256, "since": _utc("%Y-%m-%dT%H:%M:%SZ"),
                 "serial": CONFIRMED if serial else NOT_COMPARED}
        if not self._keep({**self.learned, "armed": armed, "off": ""}):
            return "unsaved"
        self.cert, self.refused = "accepted", ""
        return "on"

    def certificate_state(self) -> dict:
        """What Settings and the bell show after this connection (STATE without "last"); {} when no certificate was judged."""
        if not self.usable:
            state = "record"
        elif self.cert == "good":
            state = "unsaved" if self.unsaved else "good"
        elif self.cert == "accepted":
            state = "on"
        elif self.cert == "expired":
            state = "own_file" if self.ca_file else self.refused if self.refused in ("old", "other") else "expired"
        else:
            return {}
        armed, shown = self._armed(), self.shown or Shown("", 0, "", "")
        known = self.learned["servers"].get(self._server_port(), {})
        same = shown.sha256 == known.get("sha256") or (state == "good" and not self.ca_file)
        return {"state": state, "sha256": shown.sha256, "expires": shown.expires or self.days[0], "seen": self.seen,
                "warn_from": self.days[1], "on_since": armed.get("since", ""),
                "off_on": self.learned["off"], "seen_good": bool(known), "serial": armed.get("serial", ""),
                "known_since": known.get("on", "") if same else ""}

    def cert_note(self) -> str:
        """For the bell: "good_set" while the certificate is good and an IMAP_ACCEPT_EXPIRED_CERT line still stands, else ""."""
        return "good_set" if self.cert == "good" and (self.accept or not self.accept_clear) else ""

    def accepted_how(self) -> str:
        """For the log: who let the expired certificate in, "" when none was."""
        if self.cert != "accepted":
            return ""
        armed = self._armed()
        if armed:
            return f"switched on in Settings, fingerprint {armed['sha256'][:8]}..."
        return f"{ACCEPT_EXPIRED}, seen while it was good"

    def certificate_lines(self) -> list:
        """For the mailbox check, never for the log: the expired certificate the server shows, and the one the pipeline
        knows, for the person who runs it."""
        out, armed, known = [], self._armed(), self.learned["servers"].get(self._server_port())
        if self.shown:
            out.append(f"CERTIFICATE SHOWN sha256={self.shown.sha256} expired_days={self.shown.days}")
        if known and not self.ca_file:
            out.append(f"CERTIFICATE LEARNED sha256={known['sha256']} how=while_good on={known['on']}")
        elif armed and not self.ca_file:
            out.append(f"CERTIFICATE LEARNED sha256={armed['sha256']} how=verified on={armed['since'][:10]}")
        return out

    def short_time_advice(self) -> str:
        """For the mailbox check: what can be done about the expired certificate just refused; "" when there is none."""
        if self.cert != "expired" or not self.shown:
            return ""
        what = f"It cannot be accepted meanwhile: {REFUSED[self.refused][0]}"
        if self.refused == "off":
            what = "If that cannot wait (not recommended): Settings, Workers, The mail server's certificate" + (
                f"; for a pipeline on another computer {ACCEPT_EXPIRED}=yes" if self._seen_good() else "")
        return f"the mail server's certificate has expired: ask whoever runs that server to renew it. {what}"

    def _connect(self):
        if self.imap:
            return
        ctx = self._tls_context()
        try:
            self.imap = self._open(ctx)
        except MailSourceError:                       # _only_the_accepted
            raise
        except socket.gaierror as exc:
            raise MailSourceError(f"the mail server name '{self.server}' does not exist (check the spelling; "
                                  "type only the name, e.g. mail.example.org)", "the mail server's name does not exist") from exc
        except ssl.SSLCertVerificationError as exc:
            # the advice follows the problem (2026-11-26: an EXPIRED certificate was told to switch checking off)
            code = getattr(exc, "verify_code", None)
            known = CERT_PROBLEMS.get(code)
            if self.ca_file and code not in (9, 10, 62):
                # the file does not fit the server, or Python refuses the authority in it (an authority made without the
                # key usage extension: code 92): the server's own certificate always works, so that is the advice
                raise MailSourceError(f"the certificate of {self.server} is not trusted by the file in IMAP_TLS_CA_FILE "
                                      f"({exc.verify_message}): name the server's own certificate there instead (ask "
                                      "whoever runs that mail server for its file)",
                                      "the certificate in IMAP_TLS_CA_FILE does not fit the mail server: name the "
                                      "server's own certificate") from exc
            if known:
                raise MailSourceError(f"the certificate of {self.server} " + known[1].format(msg=exc.verify_message),
                                      known[0]) from exc
            raise MailSourceError(f"the certificate of {self.server} is not trusted ({exc.verify_message}): ask whoever "
                                  "runs that mail server; if it uses its own certificate or authority, name that "
                                  "certificate's file in IMAP_TLS_CA_FILE",
                                  "the mail server's certificate is not trusted: IMAP_TLS_CA_FILE") from exc
        except OSError as exc:
            raise MailSourceError(f"cannot reach {self.server} on port 993 ({exc})", "the mail server could not be reached") from exc
        try:
            self.imap.login(self.user, self.password)
        except imaplib.IMAP4.error as exc:
            text = str(exc)
            hint = ""
            if "gmail" in self.server.lower() or "google" in self.server.lower():
                hint = " (Gmail needs an app password, not the account password: docs/MAIL_SETUP.md)"
            elif "outlook" in self.server.lower() or "office365" in self.server.lower():
                hint = " (Microsoft 365 no longer accepts passwords over IMAP: use MAIL_PROVIDER=microsoft_graph)"
            raise MailSourceError(f"login refused for {self.user}: {text}{hint}", "the mailbox refused the sign-in") from exc
        except UnicodeEncodeError:                    # its text shows a letter of the password: never passed on
            why = f"{'IMAP_USER' if self.password.isascii() else 'IMAP_PASSWORD'} has a letter IMAP cannot send (an accent, for example)"
            raise MailSourceError(f"{why}: use one with plain letters, digits and signs only", why) from None
        try:
            typ, _ = self.imap.select(imap_quote(self.folder), readonly=True)
        except imaplib.IMAP4.error as exc:
            raise MailSourceError(f"the mail server refused the folder '{self.folder}' ({exc})",
                                  "the mail server refused the reports folder") from exc
        except UnicodeEncodeError:
            why = "IMAP_FOLDER has a letter IMAP cannot send (an accent, for example)"
            raise MailSourceError(f"{why}: rename the folder with plain letters, or write its name as IMAP does "
                                  "(modified UTF-7, docs/MAIL_SETUP.md)", why) from None
        try:                                          # the server's own numbering of this folder (with UID: the message key)
            _, dat = self.imap.response("UIDVALIDITY")
            self.uidvalidity = (dat[0].decode() if dat and dat[0] else "0").strip()
        except Exception:  # noqa: BLE001
            self.uidvalidity = "0"
        if typ != "OK":
            raise MailSourceError(f"folder '{self.folder}' not found in {self.user}", "the reports folder was not found")

    def list(self, days: int):
        """[(key, seq id)] for messages since the date, newest last. The key is the SERVER's identity of the message
        (UIDVALIDITY and UID), never its Message-ID header, which the sender writes: a forged mail reusing a coming
        report's Message-ID could get that report skipped as already handled (external review, 2026-11-12).
        self.legacy maps each key to the Message-ID key earlier versions used, so mail already handled is not
        handled again after the update."""
        self._connect()
        d = since_date(days)
        typ, data = self.imap.search(None, f'SINCE "{d.day:02d}-{_MONTHS[d.month - 1]}-{d.year}"')
        if typ != "OK":                                      # it looked like an empty folder (2026-12-21)
            raise MailSourceError(f"{self.server} refused to list the messages")
        ids = data[0].split() if data and data[0] else []
        out, self.legacy = [], {}
        self.headers_refused = 0
        # the keys that hold the server's UID, as list() found it: fetch() fetches those by UID. A flag, never read back
        # from the key's text: a forged Message-ID such as "7:102" gives the old-form key "imap:7:102" (review r2)
        self.uids = {}
        numbering = self.uidvalidity
        for at in range(0, len(ids), self.LIST_BATCH):
            before = self.failed
            try:
                found = self._headers(ids[at:at + self.LIST_BATCH])
            except SourceLost:
                if not out or self.uidvalidity != numbering:
                    raise
                self.failed = before + len(ids) - at      # what is listed is read; the rest is listed again next run
                break
            if self.uidvalidity != numbering:             # what is listed is no longer true
                raise SourceLost(f"{self.server} numbers the messages anew since the connection broke")
            for seq, uid, head in found:
                if uid and not head:                      # listed by its number alone (_headers)
                    key = f"imap:{self.uidvalidity}:{uid.decode()}"
                    self.uids[key] = uid
                    out.append((key, seq))
                    continue
                # str(): an 8-bit Message-ID comes back as an email.header.Header, and .strip() on it stopped the whole
                # listing, so no report was fetched while that one mail stayed in the window (review N1, 30 Nov). Such an
                # id was never stored (it crashed), so its old-form key is the hash, as for a mail with no Message-ID
                try:
                    mid = str(email.message_from_bytes(head).get("Message-ID") or "").strip()
                except Exception:  # noqa: BLE001  (headers the parser fails on: as without a Message-ID, never the end of the listing)
                    mid = ""
                if not mid.isascii():
                    mid = ""
                old = "imap:" + (mid or hashlib.sha1(head, usedforsecurity=False).hexdigest())
                key = f"imap:{self.uidvalidity}:{uid.decode()}" if uid else old
                if uid:
                    self.uids[key] = uid
                self.legacy[key] = old
                out.append((key, seq))
        return out

    LIST_BATCH = 200                # messages listed with one question

    def _headers(self, chunk) -> list:
        """[(seq id, UID or None, header bytes)] of one batch of the listing. Those whose headers the server refuses,
        breaks over or leaves out are listed by their numbers alone (UID), which needs nothing of a message; when it refuses
        that too, one by one. So a message it cannot hand over never hides the others (2026-12-21)."""
        found = []
        try:
            data = self._answer(lambda: self.imap.fetch(b",".join(chunk).decode(),
                                                        "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)])"))
            found = [(item[0].split()[0], _uid_in(data, i), item[1]) for i, item in enumerate(data) if _has_content(item)]
        except SourceLost:
            raise
        except MailSourceError:
            pass
        have = {seq for seq, _, _ in found}
        left = [seq for seq in chunk if seq not in have]
        if not left:
            return found
        try:
            listed = list({f[0]: f for f in self._numbers(left) if f[0] in left}.values())
            self.gone += len(left) - len(listed)           # not listed either: deleted meanwhile
        except SourceLost:
            raise
        except MailSourceError:
            try:
                listed = [f for _, f in _each(self, [(seq, seq) for seq in left], self._number)]
            except MailSourceError as exc:                 # none of them: counted by _each
                if self.imap is None and not found:        # the connection broke each time: not over one message
                    raise SourceLost(str(exc), getattr(exc, "reason", "")) from exc
                listed = []
        self.headers_refused += len(listed)
        return sorted(found + listed, key=lambda f: int(f[0]))

    def _numbers(self, chunk) -> list:
        data = self._answer(lambda: self.imap.fetch(b",".join(chunk).decode(), "(UID)"))
        found = [_NUMBERED.match(item) for item in data if isinstance(item, bytes)]
        return [(m.group(1), m.group(2), b"") for m in found if m]

    def _number(self, _key, seq):
        found = self._numbers([seq])
        if not found:
            raise MailSourceError("the mail server did not list a message")
        return found[0]

    def fetch(self, items):
        """yield (key, raw bytes) for [(key, seq id)]. A message is fetched by its UID, which its key holds
        (imap:<UIDVALIDITY>:<UID>), and its content is matched to its key by the UID the server sends back: a sequence
        number shifts when another client expunges a message, which handed one message's content over under another
        one's key (audit 2026-11-27). A key of an older form, without a UID, is fetched by its sequence number as before.
        A batch the server refuses, or whose connection breaks, is asked for again one message at a time, so one message
        never keeps the others from being read (2026-12-21); one still not handed over is counted in self.failed: it is
        not marked done, so it is tried again next run. One a UID FETCH answered OK says nothing of was deleted
        from the mailbox after the listing: there is nothing to try again, so it is counted in self.gone (a warning of the
        run, review r2), not in self.failed."""
        self._connect_again()
        items = list(items)
        yield from _each(self, items, _ImapBatches(self, items))

    def lasting(self, key, _seq) -> str:
        """The UID this message can be asked for by on a later run, "" when list() found none."""
        return self.uids.get(key, b"").decode()

    def again(self, key, ref):
        """(key, UID) for fetch() of a message a run before noted (lasting); None when the folder is numbered anew since, or it
        is not one of this mailbox. After list(), which finds the numbering."""
        if not (ref.isascii() and ref.isdigit() and key == f"imap:{self.uidvalidity}:{ref}"):
            return None
        self.uids[key] = ref.encode()
        return key, self.uids[key]

    def ask(self, chunk) -> dict:
        """{key: raw bytes} of the messages of one batch [(key, seq id)] the server hands over (_answer)."""
        self._connect_again()
        by_uid = {self.uids[key]: key for key, _ in chunk if key in self.uids}       # listed with its UID by list()
        by_seq = {seq: key for key, seq in chunk if key not in self.uids}
        if by_seq and self.reconnected:
            raise MailSourceError("the mail server gave no lasting number for a message, and the connection was made again")
        return {**self._by_uid(by_uid), **self._by_seq(by_seq)}

    def _by_uid(self, by_uid) -> dict:
        if not by_uid:
            return {}
        data = self._answer(lambda: self.imap.uid("FETCH", b",".join(by_uid).decode(), "(UID BODY.PEEK[])"))
        found = [(by_uid.get(_uid_in(data, i)), item[1]) for i, item in enumerate(data) if _has_content(item)]
        lines = [_NUMBERED.match(item) for item in data if isinstance(item, bytes)]
        self.empty.update(by_uid[m.group(2)] for m in lines if m and m.group(2) in by_uid)
        return {key: raw for key, raw in reversed(found) if key}      # not one that was not asked for; the first of two

    def _by_seq(self, by_seq) -> dict:
        if not by_seq:
            return {}
        data = self._answer(lambda: self.imap.fetch(b",".join(by_seq).decode(), "(BODY.PEEK[])"))
        found = [(by_seq.get(item[0].split()[0]), item[1]) for item in data if _has_content(item)]
        return {key: raw for key, raw in found if key}

    def _answer(self, send) -> list:
        """What the server answers to one question; send() asks it. MailSourceError: it refused, or the connection broke
        (the next question makes it again; SourceLost when that fails)."""
        self._connect_again()
        try:
            typ, data = send()
        except (imaplib.IMAP4.abort, OSError) as exc:
            self._drop()
            raise MailSourceError(f"the connection to {self.server} broke while reading ({type(exc).__name__})") from exc
        except imaplib.IMAP4.error as exc:
            raise MailSourceError(f"{self.server} did not hand over what was asked ({type(exc).__name__})") from exc
        if typ != "OK":
            raise MailSourceError(f"{self.server} refused to hand over what was asked")
        return data or []

    def _connect_again(self):
        if self.imap:
            return
        before = self.uidvalidity
        try:
            self._connect()
        except (OSError, imaplib.IMAP4.error) as exc:
            self._drop()                                  # connected but not signed in, or no folder: not usable
            self.uidvalidity = before                     # what the next try is compared with
            raise SourceLost(f"the connection to {self.server} broke and could not be made again: {exc}",
                             getattr(exc, "reason", "")) from exc
        if self.uidvalidity != before:
            raise SourceLost(f"{self.server} numbers the messages anew since the connection broke")
        self.reconnected = True

    def _drop(self):
        """Give up a broken connection, without the sign-off that would wait for its answer."""
        try:
            self.imap.shutdown()
        except (OSError, AttributeError):
            pass
        self.imap = None

    def close(self):
        if self.imap:
            try:
                self.imap.logout()
            except Exception:  # noqa: BLE001
                pass
            self.imap = None


class _ImapBatches:
    """Hands over one message at a time (for _each), asked for a batch at a time; of a batch that failed, one by one."""

    def __init__(self, src, items):
        self.src = src
        self.chunk_of = {key: chunk for chunk in _batched(items, src.batch) for key, _ in chunk}
        self.ready, self.answered, self.alone = {}, set(), set()

    def __call__(self, key, seq):
        if key not in self.answered and key not in self.alone:
            self._batch(self.chunk_of[key])
        if key in self.alone:
            self.ready.update(self.src.ask([(key, seq)]))
        if key in self.ready:
            return self.ready.pop(key)
        if key in self.src.uids and key not in self.src.empty:
            raise _refused("deleted from the mailbox since the listing", 410)
        raise MailSourceError("the mail server did not hand over a message")

    def _batch(self, chunk):
        keys = [key for key, _ in chunk]
        try:
            self.ready.update(self.src.ask(chunk))
            self.answered.update(keys)
        except SourceLost:
            raise
        except MailSourceError:
            if len(chunk) == 1:
                raise
            self.alone.update(keys)


# --------------------------------------------------------------------------------------------------------- HTTP helper
def _retry_after(value, default):
    """Seconds to wait from a Retry-After header: a number of seconds, or an HTTP date (review 2026-11-13: a date
    crashed the download); anything else, the default. Never more than a minute."""
    v = (value or "").strip()
    if v.isdigit():
        return min(60, int(v)) or default
    if v:
        try:
            from email.utils import parsedate_to_datetime
            secs = (parsedate_to_datetime(v) - dt.datetime.now(dt.timezone.utc)).total_seconds()
            return min(60, max(1, int(secs))) if secs > 0 else default
        except (TypeError, ValueError, OverflowError):
            pass
    return min(60, default)


class _Http:
    def __init__(self):
        import requests
        self.requests = requests
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "shadowserver-pipeline"

    def call(self, method, url, what, **kw):
        for attempt in range(5):
            try:
                r = self.s.request(method, url, timeout=(20, 120), **kw)
            except self.requests.RequestException as exc:
                raise MailSourceError(f"{what}: cannot reach {url.split('/')[2]} ({exc.__class__.__name__})") from exc
            if r.status_code in (429, 503, 504) and attempt < 4:
                time.sleep(_retry_after(r.headers.get("Retry-After"), 2 ** (attempt + 1)))
                continue
            return r
        return r


def _api_error(r) -> str:
    try:
        j = r.json()
    except ValueError:
        return f"HTTP {r.status_code}"
    e = j.get("error")
    if isinstance(e, dict):
        return f"HTTP {r.status_code} {e.get('code') or e.get('status') or ''}: {e.get('message', '')}".strip()
    return f"HTTP {r.status_code} {e or ''}: {j.get('error_description', '')}".strip()


def _refused(text, status) -> MailSourceError:
    exc = MailSourceError(text)
    exc.status = status
    return exc


IN_A_ROW = 5               # messages refused one after another: the service, not the messages


def _as_source_error(exc) -> MailSourceError:
    if isinstance(exc, MailSourceError):
        return exc
    return MailSourceError(f"the mail service's answers could not be read ({type(exc).__name__})")


def _each(src, items, get):
    """yield (key, raw bytes) of each message get(key, id) hands over, for every kind of mailbox. One it does not is counted
    and the others go on (2026-12-21: it ended the reading): src.gone (404, 410: deleted since the listing) or src.failed
    (tried again next run). After IN_A_ROW failures in a row, or a connection that cannot be made again, the rest is left
    for the next run, counted; when nothing at all came by then, it is the source that fails, as before. src.refused:
    the keys not handed over, asked for last by the next run, so old ones never use up the IN_A_ROW before newer ones.
    src.missing: the keys of those deleted."""
    src.refused, src.missing = set(), set()
    items, got, row = list(items), False, 0
    for at, (key, mid) in enumerate(items, 1):
        try:
            raw = get(key, mid)
            if not raw:                                   # an empty answer, BODY[] {0} for one, is no e-mail: as NIL
                raise MailSourceError("the mail server handed over a message without its content")
        except (MailSourceError, ValueError, KeyError, TypeError) as exc:      # refused, or an answer that is no message
            if getattr(exc, "status", 0) in (404, 410):
                src.gone += 1
                src.missing.add(key)
                continue
            src.failed += 1
            row += 1
            src.refused.add(key)
            if row < IN_A_ROW and not isinstance(exc, SourceLost):
                continue
            src.failed += len(items) - at
            if got:
                return
            raise _as_source_error(exc) from None
        got, row = True, 0
        yield key, raw


class _ById:
    """A mailbox that names each message by one id that stays the same: KEY and that id are its key."""
    KEY = ""

    def lasting(self, _key, mid) -> str:
        """The id this message can be asked for by on a later run."""
        return mid

    def again(self, key, ref):
        """(key, id) for fetch() of a message a run before noted (lasting); None when it is not one of this mailbox."""
        return (key, ref) if key == self.KEY + ref else None


# --------------------------------------------------------------------------------------------------------- Gmail API
class GmailSource(_ById):
    KEY = "gmail:"
    kind = "gmail_api"
    back = BACK_BY_ALL
    failed = gone = 0               # as ImapSource
    SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
    API = "https://gmail.googleapis.com/gmail/v1/users/"

    def __init__(self, env):
        self.key_file = env.get("GMAIL_SERVICE_ACCOUNT_FILE", "")
        self.user = env.get("GMAIL_USER", "")
        self.label = env.get("GMAIL_LABEL", "INBOX") or "INBOX"
        if not (self.key_file and self.user):
            raise MailSourceError("GMAIL_SERVICE_ACCOUNT_FILE and GMAIL_USER must be set in .env")
        p = Path(self.key_file).expanduser()
        if not p.is_absolute():
            p = Path(__file__).resolve().parent / p
        try:
            self.sa = json.loads(p.read_text(encoding="utf-8"))
            self.sa["client_email"], self.sa["private_key"]
        except (OSError, ValueError, KeyError) as exc:
            raise MailSourceError(f"cannot read the service account key {p} ({exc.__class__.__name__}); "
                                  "it must be the JSON key file downloaded from Google Cloud") from exc
        self.http = _Http()
        self.token = None
        self.label_id = None

    def describe(self) -> str:
        return f"Gmail API {self.user}, label '{self.label}' (service account {self.sa['client_email']})"

    def _auth(self):
        if self.token and self.token[1] > time.time() + 60:
            return self.token[0]
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        def b64(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=")
        now = int(time.time())
        uri = self.sa.get("token_uri", "https://oauth2.googleapis.com/token")
        claims = {"iss": self.sa["client_email"], "sub": self.user, "scope": self.SCOPE, "aud": uri,
                  "iat": now, "exp": now + 3600}
        signing = b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + b"." + b64(json.dumps(claims).encode())
        key = serialization.load_pem_private_key(self.sa["private_key"].encode(), password=None)
        jwt = signing + b"." + b64(key.sign(signing, padding.PKCS1v15(), hashes.SHA256()))
        r = self.http.call("POST", uri, "Google sign-in", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": jwt.decode()})
        if r.status_code != 200:
            msg = _api_error(r)
            if "unauthorized_client" in msg:
                msg += (" - domain-wide delegation is missing: in admin.google.com add the service account's client ID "
                        f"with the scope {self.SCOPE}")
            elif "invalid_grant" in msg:
                msg += f" - check GMAIL_USER ({self.user}) is a mailbox of your Google Workspace domain"
            raise MailSourceError(f"Google refused the service account: {msg}")
        j = r.json()
        self.token = (j["access_token"], time.time() + int(j.get("expires_in", 3600)))
        return self.token[0]

    def _get(self, path, what, **params):
        r = self.http.call("GET", self.API + quote(self.user) + path, what,
                           headers={"Authorization": "Bearer " + self._auth()}, params=params)
        if r.status_code != 200:
            msg = _api_error(r)
            if r.status_code == 403 and ("has not been used" in msg or "disabled" in msg):
                msg += " - enable the Gmail API in the service account's Google Cloud project"
            raise _refused(f"{what}: {msg}", r.status_code)
        return r

    def _label(self):
        if self.label_id:
            return self.label_id
        labels = self._get("/labels", "Gmail labels").json().get("labels", [])
        for lb in labels:
            if lb["id"].lower() == self.label.lower() or lb["name"].lower() == self.label.lower():
                self.label_id = lb["id"]
                return self.label_id
        raise MailSourceError(f"label '{self.label}' not found in {self.user}")

    def list(self, days: int):
        d = since_date(days)
        after = int(dt.datetime(d.year, d.month, d.day).timestamp())
        out, token = [], None
        label = self._label()
        while True:
            params = {"q": f"after:{after}", "labelIds": label, "maxResults": 500}
            if token:
                params["pageToken"] = token
            j = self._get("/messages", "Gmail message list", **params).json()
            out += [(self.KEY + m["id"], m["id"]) for m in j.get("messages", [])]
            token = j.get("nextPageToken")
            if not token:
                break
        return list(reversed(out))

    def fetch(self, items):
        def get(_key, mid):
            raw = self._get(f"/messages/{mid}", "Gmail message", format="raw").json()["raw"]
            return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        yield from _each(self, items, get)

    def close(self):
        pass


# --------------------------------------------------------------------------------------------------------- Microsoft Graph
class GraphSource(_ById):
    KEY = "graph:id:"
    back = BACK_BY_MOVE
    kind = "microsoft_graph"
    failed = gone = 0               # as ImapSource
    API = "https://graph.microsoft.com/v1.0/users/"
    WELL_KNOWN = {"inbox", "archive", "junkemail", "deleteditems", "sentitems", "drafts"}

    def __init__(self, env):
        self.tenant = env.get("MS_TENANT_ID", "")
        self.client = env.get("MS_CLIENT_ID", "")
        self.secret = env.get("MS_CLIENT_SECRET", "")
        self.mailbox = env.get("MS_MAILBOX", "")
        self.folder = env.get("MS_FOLDER", "inbox") or "inbox"
        missing = [k for k, v in (("MS_TENANT_ID", self.tenant), ("MS_CLIENT_ID", self.client),
                                  ("MS_CLIENT_SECRET", self.secret), ("MS_MAILBOX", self.mailbox)) if not v]
        if missing:
            raise MailSourceError(", ".join(missing) + " missing in .env")
        self.http = _Http()
        self.token = None
        self.folder_id = None

    def describe(self) -> str:
        return f"Microsoft Graph {self.mailbox}, folder '{self.folder}'"

    def _auth(self):
        if self.token and self.token[1] > time.time() + 60:
            return self.token[0]
        r = self.http.call("POST", f"https://login.microsoftonline.com/{quote(self.tenant)}/oauth2/v2.0/token",
                           "Microsoft sign-in", data={
                               "client_id": self.client, "client_secret": self.secret, "grant_type": "client_credentials",
                               "scope": "https://graph.microsoft.com/.default"})
        if r.status_code != 200:
            msg = _api_error(r)
            hint = ""
            if "AADSTS7000215" in msg:
                hint = " - the client secret is wrong (copy its Value, not its Secret ID)"
            elif "AADSTS7000222" in msg:
                hint = " - the client secret has expired: create a new one"
            elif "AADSTS700016" in msg:
                hint = " - no app with this client ID in this tenant"
            elif "AADSTS90002" in msg or "AADSTS900023" in msg:
                hint = " - the tenant ID is wrong"
            elif "AADSTS53003" in msg:
                hint = (" - a Conditional Access policy of your tenant blocks this app: ask the Entra admin to exclude it "
                        "(workload identity) or allow this server's address")
            elif "AADSTS700026" in msg:
                hint = " - this app has no client secret: create one under Certificates & secrets"
            raise MailSourceError(f"Microsoft refused the app: {msg.splitlines()[0][:300]}{hint}")
        j = r.json()
        self.token = (j["access_token"], time.time() + int(j.get("expires_in", 3600)))
        return self.token[0]

    def _get(self, url, what, params=None, raw=False):
        if not url.startswith("https://"):
            url = self.API + quote(self.mailbox) + url
        r = self.http.call("GET", url, what, headers={"Authorization": "Bearer " + self._auth()}, params=params)
        if r.status_code != 200:
            msg = _api_error(r)
            if r.status_code == 403 or "AccessDenied" in msg or "ErrorAccessDenied" in msg:
                msg += (" - give the app the Microsoft Graph application permission Mail.Read and grant admin consent; "
                        "if mailbox access is restricted (application access policy / RBAC), include this mailbox")
            elif r.status_code == 404:
                msg += f" - mailbox {self.mailbox} or folder '{self.folder}' not found"
            raise _refused(f"{what}: {msg}", r.status_code)
        return r if raw else r.json()

    def _folder(self):
        if self.folder_id:
            return self.folder_id
        if self.folder.lower() in self.WELL_KNOWN:
            self.folder_id = self.folder.lower()
            self._get(f"/mailFolders/{self.folder_id}", "Mail folder")
            return self.folder_id
        name = self.folder.replace("'", "''")
        for base in ("/mailFolders", "/mailFolders/inbox/childFolders"):
            hits = self._get(base, "Mail folders", params={"$filter": f"displayName eq '{name}'"}).get("value", [])
            if hits:
                self.folder_id = hits[0]["id"]
                return self.folder_id
        raise MailSourceError(f"folder '{self.folder}' not found in {self.mailbox}")

    def list(self, days: int):
        d = since_date(days)
        params = {"$filter": f"receivedDateTime ge {d.isoformat()}T00:00:00Z", "$select": "id,internetMessageId",
                  "$orderby": "receivedDateTime asc", "$top": "100"}
        url, out = f"/mailFolders/{self._folder()}/messages", []
        self.legacy = {}
        while url:
            j = self._get(url, "Message list", params=params)
            for m in j.get("value", []):
                # the mailbox's own id, never the sender-written internetMessageId (external review, 2026-11-12)
                key = self.KEY + m["id"]
                self.legacy[key] = "graph:" + (m.get("internetMessageId") or m["id"])
                out.append((key, m["id"]))
            url, params = j.get("@odata.nextLink"), None
        return out

    def fetch(self, items):
        yield from _each(self, items, lambda _key, mid: self._get(f"/messages/{mid}/$value", "Message", raw=True).content)

    def close(self):
        pass


# --------------------------------------------------------------------------------------------------------- factory, test
def make_source(env=None):
    env = os.environ if env is None else env
    kind = (env.get("MAIL_PROVIDER") or "imap").strip().lower()
    if kind == "imap":
        return ImapSource(env)
    if kind in ("gmail_api", "gmail", "google"):
        return GmailSource(env)
    if kind in ("microsoft_graph", "graph", "microsoft", "m365"):
        return GraphSource(env)
    raise MailSourceError(f"MAIL_PROVIDER must be one of {', '.join(PROVIDERS)}, not '{kind}'")



def test_source(env=None, days: int = 1, say=None) -> str:
    """Log in and count the messages of the last `days` days. Returns a summary; raises MailSourceError. Before that, each
    line about the mail server's certificate (ImapSource.certificate_lines) goes to say()."""
    src = make_source(env)

    def tell():
        for line in src.certificate_lines() if say and isinstance(src, ImapSource) else ():
            say(line)
    try:
        n = len(src.list(days))
        tell()
        return f"{src.describe()}: login OK, {n} message(s) in the last {days} day(s)"
    except MailSourceError as exc:
        tell()
        advice = src.short_time_advice() if isinstance(src, ImapSource) else ""
        if advice:
            raise MailSourceError(advice, exc.reason) from exc
        raise
    finally:
        src.close()


class MailState:
    """Messages fully handled (attachments saved, all links downloaded) and links downloaded, so frequent runs
    (every 30 minutes) only fetch what is new."""

    def __init__(self, path: Path):
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS messages (key TEXT PRIMARY KEY, done_at TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS links (url TEXT PRIMARY KEY, file TEXT, done_at TEXT)")
        # which message each saved attachment came from, so a file found broken later (corrupt zip) sends its
        # message back for a fresh download instead of being lost
        self.db.execute("CREATE TABLE IF NOT EXISTS files (file TEXT PRIMARY KEY, key TEXT, done_at TEXT)")
        # how often each broken file was fetched again (review 2026-11-13: a file that arrives broken every time was
        # deleted and fetched again on every run, for ever)
        self.db.execute("CREATE TABLE IF NOT EXISTS refetched (file TEXT PRIMARY KEY, times INTEGER, last_at TEXT)")
        # messages the mailbox did not hand over on an earlier run (2026-12-21): asked for after all the others
        # links of released messages (2026-12-21): the message itself is not read again, so they are kept until downloaded
        self.db.execute("CREATE TABLE IF NOT EXISTS wanted (url TEXT PRIMARY KEY, since TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS refused (key TEXT PRIMARY KEY, done_at TEXT)")
        # e-mails whose files found no room on the disk: only the mailbox's id for each and since when
        self.db.execute("CREATE TABLE IF NOT EXISTS waiting (key TEXT PRIMARY KEY, ref TEXT, since TEXT)")
        self.db.commit()

    REFETCH_MAX = 3            # fresh downloads of one broken file; after that it is left alone (the log says so)

    def mark_files(self, items) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO files VALUES (?, ?, ?)", [(f, k, now) for f, k in items])
        self.db.commit()

    def forget_file(self, name: str) -> int:
        """A saved file turned out broken and was deleted: fetch it again on the next run (its message and any
        link that gave it are no longer marked done). Returns how many records are open again; 0: none brought it; -1: it
        was already fetched again REFETCH_MAX times and still arrived broken: it stays as done, so it stops. After 0 and
        -1 nothing fetches it again: noted for given_up(). An e-mail not marked done (another of its files is broken too,
        or one could not be saved) is read again anyway: open, never 0 or -1."""
        now = dt.datetime.now().isoformat(timespec="microseconds")     # late() finds this file's link in `wanted` by it
        row = self.db.execute("SELECT times FROM refetched WHERE file = ?", (name,)).fetchone()
        times = max(0, row[0]) if row else 0
        waiting = self.db.execute("SELECT COUNT(*) FROM files WHERE file = ? AND key NOT IN (SELECT key FROM messages)",
                                  (name,)).fetchone()[0]
        if times >= self.REFETCH_MAX and not waiting:
            self._note_broken(name, self.REFETCH_MAX + 1, now)
            self.db.commit()
            return -1
        n = waiting + self.db.execute("DELETE FROM messages WHERE key IN (SELECT key FROM files WHERE file = ?)",
                                      (name,)).rowcount
        # a link's e-mail stays done, so the link itself is wanted again (2026-12-21: it was forgotten, never fetched)
        self.db.execute("INSERT OR IGNORE INTO wanted SELECT url, ? FROM links WHERE file = ?",
                        (now, name))
        n += self.db.execute("DELETE FROM links WHERE file = ?", (name,)).rowcount
        self.db.execute("DELETE FROM files WHERE file = ?", (name,))
        self._note_broken(name, min(times + 1, self.REFETCH_MAX) if n else self.UNKNOWN, now)
        self.db.commit()
        return n

    UNKNOWN = -1               # refetched.times of a broken file that no e-mail or link in the record brings (again)

    def _note_broken(self, name: str, times: int, now: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO refetched VALUES (?, ?, ?)", (name, times, now))

    def given_up(self, days: int) -> list:
        """The broken files of the last `days` days that nothing fetches again. One whose e-mail is open once more, for another
        broken file of it, may still come: named only after a day."""
        now = dt.datetime.now()
        cut, day = ((now - dt.timedelta(days=d)).isoformat() for d in (days, 1))
        return [r[0] for r in self.db.execute(
            "SELECT file FROM refetched WHERE last_at >= ? AND (times > ? OR times = ?) AND (last_at < ? OR file NOT IN "
            "(SELECT file FROM files WHERE key NOT IN (SELECT key FROM messages))) ORDER BY file",
            (cut, self.REFETCH_MAX, self.UNKNOWN, day))]

    def late(self, days: int) -> list:
        """The broken files of the last `days` days that were to be fetched again and did not come within a day. Not those of
        a link: it stays in `wanted`, since the same moment, and is tried and counted there."""
        now = dt.datetime.now()
        cut, day = ((now - dt.timedelta(days=d)).isoformat() for d in (days, 1))
        return [r[0] for r in self.db.execute(
            "SELECT file FROM refetched WHERE last_at >= ? AND last_at < ? AND times BETWEEN 1 AND ? "
            "AND last_at NOT IN (SELECT since FROM wanted) ORDER BY file", (cut, day, self.REFETCH_MAX))]

    def give_up(self, names) -> None:
        """These did not come again: given_up() names them from now on."""
        now = dt.datetime.now().isoformat(timespec="seconds")
        for f in names:
            self._note_broken(f, self.UNKNOWN, now)
        self.db.commit()

    def arrived(self, names) -> None:
        """These broken files are there whole after all, whichever way they came: no longer given up."""
        self.db.executemany("DELETE FROM refetched WHERE file = ?", [(f,) for f in names])
        self.db.commit()

    def want(self, urls) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR IGNORE INTO wanted VALUES (?, ?)", [(u, now) for u in urls])
        self.db.commit()

    def wanted(self) -> set:
        """The links of released messages not downloaded yet."""
        self.db.execute("DELETE FROM wanted WHERE url IN (SELECT url FROM links)")
        self.db.commit()
        return {r[0] for r in self.db.execute("SELECT url FROM wanted")}

    def give_up_wanted(self, days: int) -> int:
        """Drops the links wanted for longer than `days` days; how many."""
        cut = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
        n = self.db.execute("DELETE FROM wanted WHERE since < ?", (cut,)).rowcount
        self.db.commit()
        return n

    WAITING_DAYS = 60          # how long an e-mail waits for room on the disk
    WAITING_MAX = 1000         # e-mails that wait at once: the first ones stay, they leave the days a run lists first

    def wait_for_room(self, items, gone=()) -> int:
        """Notes the e-mails [(key, the mailbox's id)] whose files found no room, each since its first time, and forgets those
        gone from the mailbox. How many were over WAITING_MAX and not noted."""
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("DELETE FROM waiting WHERE key = ?", [(k,) for k in gone])
        self.db.executemany("INSERT OR IGNORE INTO waiting VALUES (?, ?, ?)", [(k, ref, now) for k, ref in items])
        over = self.db.execute("DELETE FROM waiting WHERE key NOT IN (SELECT key FROM waiting ORDER BY since, rowid LIMIT ?)",
                               (self.WAITING_MAX,)).rowcount
        self.db.commit()
        return over

    def waiting(self) -> list:
        """[(key, the mailbox's id)] of the e-mails that still wait for room, the first one first."""
        self.db.execute("DELETE FROM waiting WHERE key IN (SELECT key FROM messages)")
        self.db.commit()
        return [(str(k), str(ref)) for k, ref in self.db.execute("SELECT key, ref FROM waiting ORDER BY since, rowid")]

    def give_up_waiting(self) -> set:
        """Drops the e-mails that have waited for longer than WAITING_DAYS and were not read since; their keys."""
        cut = (dt.datetime.now() - dt.timedelta(days=self.WAITING_DAYS)).isoformat(timespec="seconds")
        old = {str(r[0]) for r in self.db.execute("SELECT key FROM waiting WHERE since < ? AND key NOT IN (SELECT key FROM messages)", (cut,))}
        self.db.execute("DELETE FROM waiting WHERE since < ?", (cut,))
        self.db.commit()
        return old

    def refused_before(self) -> set:
        return {r[0] for r in self.db.execute("SELECT key FROM refused")}

    def mark_refused(self, keys) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO refused VALUES (?, ?)", [(k, now) for k in keys])
        self.db.commit()

    def done_messages(self) -> set:
        return {r[0] for r in self.db.execute("SELECT key FROM messages")}

    def done_links(self) -> set:
        return {r[0] for r in self.db.execute("SELECT url FROM links")}

    def mark_messages(self, keys) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO messages VALUES (?, ?)", [(k, now) for k in keys])
        self.db.commit()

    def mark_links(self, items) -> None:
        now = dt.datetime.now().isoformat(timespec="seconds")
        self.db.executemany("INSERT OR REPLACE INTO links VALUES (?, ?, ?)", [(u, f, now) for u, f in items])
        self.db.commit()

    def forget_older_than(self, days: int) -> None:
        cut = (dt.datetime.now() - dt.timedelta(days=days)).isoformat(timespec="seconds")
        self.db.execute("DELETE FROM messages WHERE done_at < ?", (cut,))
        self.db.execute("DELETE FROM links WHERE done_at < ?", (cut,))
        self.db.execute("DELETE FROM files WHERE done_at < ?", (cut,))
        self.db.execute("DELETE FROM refused WHERE done_at < ?", (cut,))
        self.db.commit()

    def close(self) -> None:
        self.db.close()


__all__ = ["PROVIDERS", "MailSourceError", "make_source", "test_source", "MailState", "since_date", "imap_quote"]
