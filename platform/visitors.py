# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, Access locks -> Visitors: who asked the front door for what, from the log Caddy keeps (deploy/caddy_front.sh writes its
settings; the user, 2026-12-25). Also what never reached Looking Glass: refused by Caddy, or while the platform was down.

Every line of that log is a stranger's text, and its folder belongs to the account that faces the internet. So: only plain
files with Caddy's own names are opened, never through a link; a line that is too long, no JSON, or holds a field of another
kind is counted and passed over; a text reaches a page cut, every character that is not plain ASCII written as its number.

The signs ("Worth a look") are counts with their reason in words: no lock, no bell, no level.
Not fed to the check on hosts viewed (much_viewed.py): these are visitors, not devices of a report.

API, permission 'audit' (the auditor role and administrators), read only, refused in demo mode:
GET  /api/audit/visitors                 one line per address, those with signs first
POST /api/audit/visitors/requests {ip}   the newest requests of one address; in the body, as a web address ends in logs
Each view is one audit entry (visitors_viewed): counts, and for one address its reference, never the address.
Installed from features.py: install(app, ctx)."""
import collections
import hashlib
import ipaddress
import json
import math
import os
import re
import stat
import threading
import time
from datetime import datetime, timezone

from flask import abort, g, jsonify, request
from werkzeug.exceptions import HTTPException, NotFound

import auth
import caddy_watch
import reqjson

FOLDER = "/var/log/looking-glass-caddy"      # LOGS in deploy/caddy_front.sh
FILES = re.compile(r"(requests|tls-refused)(-[0-9A-Za-z.-]{1,60})?\.log")      # the running file and the rolled ones
READ_MAX = 20 * 1024 * 1024                  # the newest part of the log that is read
LINE_MAX = 16 * 1024
# A time the log could not be read for is told apart from one in which nobody came. Caddy begins a line with its time, and names a full
# file by the moment it put it aside: the next file begins with the very line that did not fit, so later means that something is missing
STARTED = re.compile(rb'\{"level": ?"[a-z]{1,9}", ?"ts": ?(\d{1,10}(?:\.\d{1,12})?),')
NOT_A_VISITOR = re.compile(rb'\{[^{}]{0,99}"logger": ?"http\.stdlib",.*\}', re.S)      # a whole line of Go's server about something else
PUT_ASIDE = re.compile(r"-(\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d\.\d{3})[.-]")
SEAM = 60                                    # seconds: closer together they are one
UNREAD_MAX = 50                              # the longest; of the others the number
KEEP_READ = 60                               # seconds one reading serves everybody: each view adds lines to the log itself
ROWS_MAX, REQUESTS_MAX, TEXT_MAX = 300, 200, 200
VIEW_EVENT = "visitors_viewed"
KEPT = 512                                   # of a page's address or a reason; the page shows TEXT_MAX of it
SHAPE_MAX = 120
MISSING, REFUSED, UNSAID = 10, 20, 10        # from here on a sign
SLOWED = 429                                 # "wait a moment": heavy views, sign-ins and too many requests get it; no sign
REFUSALS = frozenset((400, 401, 403, 413))
# files of other systems, and copies of settings or code: Looking Glass has none of them, a scanner asks for them
OTHERS = re.compile(r"\.(php|asp|aspx|jsp|cgi|env|sql|bak|old|ini|ya?ml|git|zip|tar|gz)(/|$)"
                    r"|/(\.env|\.git|\.aws|\.ssh|\.svn|\.ds_store|wp-|wordpress|phpmyadmin|pma/|cgi-bin|actuator|solr|jenkins|"
                    r"manager/html|vendor/|owa/|autodiscover|boaform|hnap1|geoserver|druid)", re.I)
# What browsers, phones and search engines ask a website for by themselves: nobody typed it and nobody hunts with it
ASKED_BY_BROWSERS = re.compile("|".join((
    r"/favicon[\w-]*\.(?:ico|png|svg)",                # every browser: the tab's icon, in several forms and sizes
    r"/apple-touch-icon[\w-]*\.png",                   # iPhone and iPad: the home screen's icon, also with a size or "-precomposed"
    r"/robots\.txt|/sitemap\.xml",                     # search engines
    r"/\.well-known/.*",                               # RFC 8615: a password manager's change-password, app links, security.txt, Chrome's traffic-advice
    r"/apple-app-site-association",                    # iPhone and iPad: app links, where older ones look
    r"/(?:site|manifest)\.webmanifest|/manifest\.json",      # a phone that puts the page on its home screen
    r"/browserconfig\.xml",                            # Internet Explorer 11 and the first Edge: a pinned page
    r"/(?:sw|service-worker)\.js",                     # any browser: looks again for the helper another website under this name once gave it
    r"/.*\.(?:m?js|css)\.map")))                       # any browser with its developer tools open: source maps
LEFT, OTHER_NAME = 1000, 1001                # stand for Caddy's status 0 (no answer has them): the visitor went away first; asked under another host name
GONE = frozenset((LEFT, 499))                # 499: Caddy's number for a visitor who left while Looking Glass was at work
CUT_BY_CADDY = ("/api/host/", "/api/admin/users/")      # Caddy leaves out what follows (caddy_front.sh)
RESULT = {**dict.fromkeys(GONE, "the visitor left before the answer"), OTHER_NAME: "an empty page: asked under another host name"}
TLS_LINE = re.compile(r"(?:http: TLS handshake error from|http2: server: error reading preface from client) (\S+):\d+: (.*)", re.S)
Event = collections.namedtuple("Event", "t ip method path status ms size ua tls query came", defaults=("",))
CAME = frozenset(("led", "alone"))           # the one word Caddy writes on how a request came (caddy_front.sh), never the visitor's own; "": not said

# Why a connection ended before a request: Caddy 2.11, Go 1.24 to 1.27. kind: (class, plain words), one table for the pages and
# for what is remembered (visitor_memory.py). clear: no browser does it; weak: an old device or a careless program can;
# harmless: says nothing about the visitor; new: not in the table.
TLS_KINDS = {
    "dead": ("clear", "offered only protocols that no browser uses any more"),
    "nottls": ("clear", "spoke something other than HTTPS"),
    "broken": ("clear", "sent what no browser sends while HTTPS begins"),
    "greeting": ("clear", "agreed on HTTP/2, then spoke something else"),
    "badname": ("clear", "asked for a host name that cannot exist"),
    "old": ("weak", "offered only old encryption"),
    "number": ("weak", "came by number, not by name"),
    "plain": ("weak", "spoke plain HTTP where HTTPS is spoken"),
    "halfplain": ("weak", "spoke plain HTTP where HTTPS is spoken, and got no redirect"),
    "suites": ("weak", "offered no cipher that this server accepts"),
    "protocols": ("weak", "offered only protocols of other services"),
    "othername": ("weak", "asked for another host name"),
    "oddname": ("weak", "asked for a host name that is not allowed"),
    "acme": ("weak", "asked for the proof that a certificate authority asks for"),
    "settings": ("weak", "asked for settings that this server does not take"),
    "garbled": ("weak", "sent something that could not be read"),
    "declined": ("weak", "did not take this server's settings"),
    "ended": ("harmless", "the connection ended before a request"),
    "silent": ("harmless", "said nothing until the time was up"),
    "distrust": ("harmless", "did not accept this server's certificate"),
    "ours": ("harmless", "ended by this server itself or by its settings"),
    "new": ("new", "a new kind"),
}
TLS_TEXTS = {text: kind for kind, texts in {
    "ended": ("EOF", "unexpected EOF", "remote error: tls: user canceled"),
    "ours": ("context canceled", "no certificates configured", "no certificates available", "local error: tls: internal error"),
    "nottls": ("first record does not look like a TLS handshake", "unsupported SSLv2 handshake received"),
    "broken": ("local error: tls: unexpected message", "too many ignored records"),
    "plain": ("redirected HTTP request on HTTPS port",),
    "halfplain": ("client sent an HTTP request to an HTTPS server", "couldn't read HTTP request", "couldn't write HTTP->HTTPS redirect"),
    "settings": (
        "no key exchanges supported by both client and server", "client offered only incompatible point formats",
        "peer doesn't support any of the certificate's signature algorithms", "missing signature_algorithms from TLS 1.2 peer",
        "local error: tls: missing extension", "client using inappropriate protocol fallback", "client does not support uncompressed connections",
        "TLS 1.3 client supports illegal compression methods", "initial handshake had non-empty renegotiation extension",
        "client sent unexpected early data", "client sent an unexpected quic_transport_parameters extension", "invalid client key share",
        "invalid X25519MLKEM768 client key share", "client didn't send one key share in second ClientHello",
        "client sent unexpected key share in second ClientHello", "client indicated early data in second ClientHello",
        "client illegally modified second ClientHello", "handshake buffer not empty before HelloRetryRequest",
        "handshake buffer not empty before setting read traffic secret", "invalid or missing PSK binders", "invalid PSK binder",
        "client sent invalid encrypted_client_hello extension"),
    "garbled": ("local error: tls: error decoding message", "local error: tls: bad record MAC", "local error: tls: record overflow",
                "invalid ClientKeyExchange message", "client's Finished message is incorrect", "invalid client finished hash"),
    "distrust": [f"remote error: tls: {x}" for x in (
        "unknown certificate", "bad certificate", "unknown certificate authority", "expired certificate", "revoked certificate",
        "unsupported certificate", "bad certificate status response", "certificate unobtainable", "bad certificate hash value")],
    "declined": [f"remote error: tls: {x}" for x in (
        "protocol version not supported", "handshake failure", "insufficient security level", "illegal parameter", "no application protocol",
        "inappropriate fallback", "unrecognized name", "missing extension", "unsupported extension")],
}.items() for text in texts}
DEAD = ("http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq")      # no browser offers these together
DEAD_FROM = 4
QUOTED = r'"(?:[^"\\]|\\.)*+"'
NOT_IN_NAMES = frozenset(("0022", "0027", "002A", "002F", "003A", "003C"))      # " ' * / : <
SHAPE_WORDS = frozenset(w.strip(":;,.").lower() for t in TLS_TEXTS for w in t.split() if w.isalpha() or w[-1] == ":") | frozenset(
    "tls http2 idna a and be before by cannot certificates challenge change cipher clienthello closed closing connection copy curve dropping encrypted error "
    "expected expecting failed for found has hello identifier in invalid is length load long malformed matching more name new none not number of on open "
    "order out parse peer policy private public read reset seen sent set shared short size state stream suite the timed to type unknown unsupported "
    "used verify version waiting was when while with write wrong".split())
ODD = re.compile(r"[^ -~]")
HIDDEN = re.compile(r'"(?:[^"\\]|\\.)*+"?|(?<!\S)\'[^\']*+\'?|[\[({][^\])}]*+[\])}]?')
WHY = {"none": "No Caddy set up by Looking Glass stands in front of this installation, so there is no log of visitors.",
       "update": "Caddy does not keep its log yet. An administrator of the server runs once: sudo deploy/caddy_front.sh update",
       "closed": "Caddy keeps its log, but this installation's account may not read it: other accounts are in its group, or the "
                 "installation belongs to root. On the server: sudo less /var/log/looking-glass-caddy/requests.log",
       "empty": "Caddy's log is there and holds no request yet."}


def cut(s, most=TEXT_MAX):
    return s if len(s) <= most else s[:most] + "…"


def plain(v, most=TEXT_MAX):
    """A stranger's text for the page: cut, and every character but plain ASCII as its number (also the invisible ones and
    those that turn the writing direction)."""
    return cut(ODD.sub(lambda m: f"<U+{ord(m[0]):04X}>", str(v)[:most + 1]), most)


def address(v):
    """The address in its usual form; "" for anything else."""
    try:
        return str(ipaddress.ip_address(v.split("%", 1)[0])) if isinstance(v, str) else ""
    except ValueError:
        return ""


def listed(numbers):
    """The numbers of a visitor's list in one order, each once, without the filler values that browsers mix in."""
    found = sorted({int(x, 16) for x in numbers.split()}, reverse=True)
    return " ".join(f"{v:x}" for v in found if not (v & 0x0F0F == 0x0A0A and v >> 8 == v & 0xFF))


def _mark(numbers):
    """A short mark that tells one list from another: a list can have thousands of numbers."""
    return hashlib.sha256(numbers.encode()).hexdigest()[:16]


def _versions(m):
    numbers = listed(m[1])
    return "old", numbers if len(numbers) <= 60 else _mark(numbers)


def _protocols(m):
    names = {x[1:-1] for x in re.findall(QUOTED, m[1])}
    if names & {"h2", "http/1.1"}:                               # this server speaks both
        return "ours", ""
    return ("dead" if sum(p in names for p in DEAD) >= DEAD_FROM else "protocols"), ""


def _named(m):
    if address(m[1]):                                            # Caddy names what was asked for: the bare address when no name was sent
        return "number", ""
    return ("othername" if m[1] else "new"), ""


# the texts with a changing part: each pattern takes the whole reason and never goes back over what it has read (*+)
_WAY = r"(?:read|write) tcp [0-9A-Za-z.:\[\]%-]{3,80}->[0-9A-Za-z.:\[\]%-]{3,80}: (?:(?:read|write): )?"
_HEX = r"[0-9a-f]{1,4}(?: [0-9a-f]{1,4})*+"
TLS_PATTERNS = [(re.compile(p, re.A), f) for p, f in (
    (_WAY + r"i/o timeout", lambda _m: ("silent", "")),
    (_WAY + r"(?:connection reset by peer|broken pipe|connection timed out|no route to host|network is unreachable|software caused connection abort)",
     lambda _m: ("ended", "")),
    (_WAY + r"use of closed network connection", lambda _m: ("ours", "")),
    (r"no certificate available for '([0-9A-Za-z.:%-]{0,300})'", _named),
    (rf"client offered only unsupported versions: \[((?:{_HEX})?)\]", _versions),
    (rf"client requested unsupported application protocols \(\[({QUOTED}(?: {QUOTED})*+)\]\)", _protocols),
    (rf"no cipher suite supported by both client and server(?:; client offered: \[((?:{_HEX})?)\])?", lambda m: ("suites", _mark(listed(m[1] or "")))),
    (rf"bogus greeting {QUOTED}", lambda _m: ("greeting", "")),
    (r"idna: disallowed rune U\+([0-9A-F]{4,6})", lambda m: ("badname" if m[1] in NOT_IN_NAMES else "oddname", "")),
    (rf"idna: invalid label {QUOTED}", lambda _m: ("oddname", "")),
    (r"no active ACME challenge: no information found to solve challenge for identifier: \S{0,300}", lambda _m: ("acme", "")),
    (r"received unexpected handshake message of type \*tls\.\w{1,60} when waiting for \*tls\.\w{1,60}", lambda _m: ("broken", "")),
    (r"handshake message of length [0-9]{1,20} bytes exceeds maximum of [0-9]{1,20} bytes", lambda _m: ("broken", "")),
    (r"oversized record received with length [0-9]{1,20}|received record with version [0-9a-f]{1,8} when expecting version [0-9a-f]{1,8}",
     lambda _m: ("garbled", "")))]


class Judged(str):
    """The first KEPT characters of a longer reason, with the (kind, list) that the whole of it has."""
    __slots__ = ("judged",)


def _reason(text):
    """A reason as it is kept: judged whole, then cut."""
    whole = plain(text, LINE_MAX)
    if len(whole) <= KEPT:
        return whole
    short = Judged(cut(whole, KEPT))
    short.judged = tls_kind(whole)
    return short


def tls_kind(reason):
    """(kind, its list of numbers, a mark of it, or "") of the reason of a connection that ended before a request; a kind is a
    word of TLS_KINDS."""
    if isinstance(reason, Judged):
        return reason.judged
    reason = reason[:LINE_MAX].removeprefix("tls: ")
    if reason in TLS_TEXTS:
        return TLS_TEXTS[reason], ""
    return next((f(m) for p, f in TLS_PATTERNS if (m := p.fullmatch(reason))), ("new", ""))


def tls_class(reason):
    """(class, plain words) of such a reason: "clear", "weak", "harmless" or "new"."""
    return TLS_KINDS[tls_kind(reason)[0]]


def tls_shape(reason):
    """A reason of a new kind without the visitor's part: words of SHAPE_WORDS stay, a word with a digit is N, all else is …"""
    out = []
    for w in HIDDEN.sub(" … ", reason[:KEPT]).split():
        bare = w.strip(":;,.").lower()
        part = bare if bare in SHAPE_WORDS else "N" if any(c.isdigit() for c in bare) else "…"
        if part.isalnum() and part != "N" or part not in out[-1:]:
            out.append(part)
    return " ".join(out)[:SHAPE_MAX]


def kind(e, exists=None):
    """One word for one event: page, tls, file, missing, refused or left. exists(path): the platform's own list of pages
    (Visitors.exists); without it only a 404 is a page that does not exist."""
    path, status = e[3], e[4]
    if not status:
        return "tls"
    if status in GONE:
        return "left"
    if status in REFUSALS or status == SLOWED:
        return "refused"
    if exists(path) if exists else status != 404:
        return "page"
    return "file" if OTHERS.search(path) else "missing"


def clock(t):
    """For a column whose title says (UTC)."""
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def when(t):
    return clock(t) + " UTC"


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _amount(v):
    return v if _number(v) and v >= 0 else None


def _own(x, *names):
    """What Caddy was told to add to the line (log_append in caddy_front.sh); "" from a log without it."""
    return " ".join(plain(x[n]) for n in names if isinstance(x.get(n), str) and x[n])


def event(raw):
    """The Event of one line, status 0 with the reason as path for a connection that ended before a request; None for a line that is
    not one of the two. ms and size: None when the line has none; ua, tls and came: "" when it has none; query: "", Caddy leaves
    it out; read() fills it where Looking Glass kept it (activity_payload.py)."""
    if len(raw) > LINE_MAX:
        return None
    try:
        x = json.loads(raw)
        t = x["ts"]
        if not _number(t) or not 0 < t < 4102444800:             # up to the year 2100: a day that can be written
            return None
        if x.get("logger") == "http.stdlib":
            m = TLS_LINE.fullmatch(x["msg"])
            ip = address(m[1].strip("[]")) if m else ""
            return Event(t, ip, "", _reason(m[2]), 0, None, None, "", "", "") if ip else None
        q, status = x["request"], x["status"]
        ip = address(q["remote_ip"])
        if not ip or not isinstance(status, int) or isinstance(status, bool) or not 0 <= status <= 999:
            return None
        if not isinstance(q["method"], str) or not isinstance(q["uri"], str):
            return None
        took = _amount(x.get("duration"))                        # seconds
        return Event(t, ip, plain(q["method"]), plain(q["uri"].split("?", 1)[0], KEPT), status or (OTHER_NAME if x.get("msg") == "NOP" else LEFT),
                     None if took is None else round(took * 1000, 1), _amount(x.get("size")), _own(x, "ua"), _own(x, "tls_version", "tls_cipher", "tls_proto"), "",
                     next((w for w in CAME if x.get("came") == w), ""))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        return None


def entry(raw):
    """The first five fields of event(raw), or None."""
    e = event(raw)
    return e and e[:5]


def _open(name, at):
    """A plain file of that folder, never through a link nor a second name of another file; None otherwise."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=at)
    except FileNotFoundError:                                    # rolled away since the folder was listed
        return None
    except OSError as e:
        if isinstance(e, PermissionError):
            raise
        return None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        return None
    return os.fdopen(fd, "rb"), st


def started(raw):
    """The time a line begins with, also when the rest of it is cut or too long; None without one."""
    m = STARTED.match(raw)
    return t if m and 0 < (t := float(m[1])) < 4102444800 else None


def put_aside(name):
    """When Caddy put this file aside; None for the running one, and for a name without a time."""
    m = PUT_ASIDE.search(name)
    try:
        return datetime.strptime(m[1], "%Y-%m-%dT%H-%M-%S.%f").replace(tzinfo=timezone.utc).timestamp() if m else None
    except ValueError:
        return None


def absent(files, now):
    """[(from, to)] between two files of one log that do not meet. files: [(name, its first time or None)]."""
    out = []
    for log in ("requests", "tls-refused"):
        aside = sorted((t, first) for n, first in files if n.startswith(log) and (t := put_aside(n)) is not None)
        running = next((first for n, first in files if n == f"{log}.log"), now)
        for (end, _), begins in zip(aside, [first for _, first in aside[1:]] + [running]):
            if begins is not None and begins - end > SEAM:
                out.append((end, begins))
    return out


def joined(unread):
    """(the longest of them in the order of time, how many more). A beginning that nothing tells (None) is the end."""
    out = []
    for a, b in sorted((b, b) if a is None else (min(a, b), max(a, b)) for a, b in unread):
        if out and a - out[-1][1] <= SEAM:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    longest = sorted(out, key=lambda x: x[0] - x[1])[:UNREAD_MAX]
    return sorted(longest), len(out) - len(longest)


def lines(folder=FOLDER, most=READ_MAX):
    """([(the lines, its first time, its last time) of each file] for the newest `most` bytes, whether older ones were left out,
    [(from, to)] not read). PermissionError and FileNotFoundError are the caller's: they say why there is nothing."""
    at = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        found = [(n, *x) for n in sorted(os.listdir(at)) if FILES.fullmatch(n) and (x := _open(n, at))]
    finally:
        os.close(at)
    out, left, older, files, unread = [], most, False, [], []
    for name, f, st in sorted(found, key=lambda x: x[2].st_mtime, reverse=True):
        with f:
            first = started(f.read(100)) if st.st_size else st.st_mtime      # an empty one: when it was emptied
            start = max(0, st.st_size - left)
            f.seek(start)
            part = f.read(min(left, st.st_size))
        left -= len(part)
        rows = part.split(b"\n")
        rows = [r for r in (rows[1:] if start else rows) if r.strip()]
        end = put_aside(name) or st.st_mtime
        if start:
            older = True
            unread.append((first, next((t for r in rows if (t := started(r)) is not None), end)))
        files.append((name, first))
        out.append((rows, first, end))
    return out, older, unread + absent(files, time.time())


def _sorted_in(rows, last, end, by):
    """The events of one file (lines) put into `by`; (how many lines were passed over, [(from, to)] of those that may tell of a visitor)."""
    bad, unread, untimed = 0, [], False                          # untimed: a line that does not say when, so somewhere between its neighbours
    for r in rows:
        e = event(r)
        if e:
            if untimed:
                unread.append((last, e.t))
            by[e.ip].append(e)
            last, untimed = e.t, False
            continue
        bad += 1
        t = started(r)
        if t is None:
            untimed = True
        elif len(r) > LINE_MAX or not NOT_A_VISITOR.fullmatch(r):
            unread.append((t, t))
    if untimed:
        unread.append((last, end))
    return bad, unread


class Visitors:
    """One reading for everybody, made again when it is older than KEEP_READ seconds."""

    def __init__(self, exists, folder=FOLDER, conf=caddy_watch.CONF):
        self.exists, self.folder, self.conf = exists, folder, conf
        self.lock, self.at, self.got = threading.RLock(), None, None
        self.followed = None                                     # activity_payload.Store.join, once LG Activity is installed: fills query

    def _why_none(self):
        return "update" if caddy_watch.managed(self.conf) else "none"

    def _make(self):
        try:
            parts, older, unread = lines(self.folder)
        except PermissionError:
            return {"state": "closed"}
        except OSError:                                          # no such folder, or a link in its place
            return {"state": self._why_none()}
        by, bad = collections.defaultdict(list), 0
        for part in parts:
            passed, missed = _sorted_in(*part, by)
            bad += passed
            unread += missed
        for v in by.values():
            v.sort(key=lambda e: e[0])
        unread, more = joined(unread)
        return {"state": "ok" if by else "empty", "by": dict(by), "bad": bad, "older": older, "unread": unread, "unread_more": more}

    def read(self, now=None):
        with self.lock:                                          # a second asker waits and gets the same reading
            now = time.monotonic() if now is None else now
            if self.at is None or now - self.at >= KEEP_READ or self.got["state"] in ("update", "none", "closed"):      # nothing was read: asked again
                t = time.time()                                  # before the reading: a later line is in the next one
                got = self._make()
                if self.followed and got.get("by"):
                    got.update(self.followed(got["by"], t))
                self.got, self.at = {**got, "read": when(t), "t": t}, now
            return self.got

    def row(self, ip, es, signed_in):
        asked = [e for e in es if e[4]]
        paths = {e[3] for e in asked if e[4] not in GONE and e[4] != SLOWED}
        missing = {p for p in paths if not self.exists(p)}
        others = {p for p in missing if OTHERS.search(p)}
        # an open page of somebody whose session ended asks on and gets 401: no sign where somebody signed in from there
        refused = sum(1 for e in asked if e[4] in REFUSALS and not (signed_in and e[4] == 401))
        unsaid = len(es) - len(asked)
        signs = [f"asked for {len(others)} {'file' if len(others) == 1 else 'files'} of other systems"] if others else []
        signs += [f"asked for {len(missing)} pages that do not exist"] if len(missing) >= MISSING else []
        signs += [f"refused {refused} times"] if refused >= REFUSED else []
        signs += [f"connected {unsaid} times without a request"] if unsaid >= UNSAID else []
        return {"ip": ip, "first": when(es[0][0]), "last": when(es[-1][0]), "last_t": es[-1][0], "requests": len(asked), "refused": refused,
                "missing": len(missing), "others": len(others), "unsaid": unsaid, "signed_in": signed_in, "signs": signs}

    def view(self, signed_in):
        """The list, worked out once for each reading. signed_in(first time): the addresses an account signed in from since then."""
        with self.lock:
            got = self.read()
            if "view" not in got:
                got["view"] = self._view(got, signed_in)
            return got["view"]

    def _view(self, got, signed_in):
        if got["state"] != "ok":
            return {"state": got["state"], "why": WHY[got["state"]], "read": got["read"]}
        first = min(es[0][0] for es in got["by"].values())
        known = signed_in(first)
        rows = [self.row(ip, es, ip in known) for ip, es in got["by"].items()]
        rows.sort(key=lambda r: (len(r["signs"]), r["last_t"]), reverse=True)
        for r in rows:
            del r["last_t"]
        return {"state": "ok", "read": got["read"], "from": when(first), "older": got["older"], "passed_over": got["bad"],
                "addresses": len(rows), "requests": sum(r["requests"] for r in rows), "unsaid": sum(r["unsaid"] for r in rows),
                "with_signs": sum(1 for r in rows if r["signs"]), "rows": rows[:ROWS_MAX], "cut": len(rows) > ROWS_MAX}

    def of(self, ip):
        es = (self.read().get("by") or {}).get(ip) or []
        return {"ip": ip, "total": len(es), "rows": [
            {"when": clock(t), "method": m, "path": cut(p) if s else "", "status": s,
             "result": RESULT.get(s) or (f"HTTP {s}" if s else f"no request: {said(p)}")}
            for t, _ip, m, p, s in (e[:5] for e in reversed(es[-REQUESTS_MAX:]))]}


def said(reason):
    """A reason in plain words; of a new kind with Caddy's own."""
    group, words = tls_class(reason)
    return f"{words}: {cut(reason)}" if group == "new" else words


def no_page(path):
    """What browsers and programs ask for by themselves, and paths Caddy cut: no sign of a scanner, and no page opened either."""
    return path.startswith(CUT_BY_CADDY) or bool(ASKED_BY_BROWSERS.fullmatch(path))


def install(app, ctx):
    """ctx: has_perm, csrf_ok, audit (auth's Audit), host_ref (an address's reference), public_demo (), and for checks folder, conf."""
    hp, audit = ctx["has_perm"], ctx["audit"]

    def exists(path):
        if no_page(path):
            return True
        try:
            app.url_map.bind("").match(path)
        except NotFound:
            return False
        except HTTPException:                                    # another method, or the same page with or without a "/"
            return True
        return True

    seen = Visitors(exists, **{k: ctx[k] for k in ("folder", "conf") if k in ctx})

    def signed_in(since):
        return {address(r.get("ip")) for r in audit.records() if isinstance(r, dict) and r.get("event") == "login"
                and _number(r.get("t")) and r["t"] >= since}

    def refused():
        if not hp("audit"):
            return jsonify(error="The Audit portal is for the auditor role and administrators (permission 'audit')."), 403
        if ctx["public_demo"]() or request.args.get("demo") == "1":
            return jsonify(error="The visitors are not shown in demo mode."), 403
        return None

    def note(detail):
        who = (getattr(g, "user", None) or {}).get("user", "")
        if who and not who.startswith(auth.TEST_PREFIX):
            audit.add(VIEW_EVENT, user=who, target="LG Activity, Visitors", detail=detail)

    @app.route("/api/audit/visitors")
    def api_audit_visitors():
        if (no := refused()) is not None:
            return no
        out = seen.view(signed_in)
        note(f"{len(out.get('rows', ()))} addresses shown")
        return jsonify(out)

    @app.route("/api/audit/visitors/requests", methods=["POST"])
    def api_audit_visitors_requests():
        if (no := refused()) is not None:
            return no
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            abort(403)
        ip = address(reqjson.body().get("ip"))
        if not ip:
            return jsonify(error="Not an address."), 400
        out = seen.of(ip)
        note(f"{len(out['rows'])} requests of host {ctx['host_ref'](ip)} shown")
        return jsonify(out)

    return {"visitors": seen, "signed_in": signed_in, "refused": refused}
