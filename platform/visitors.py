# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal -> Visitors: who asked the front door for what, from the log Caddy keeps (deploy/caddy_front.sh writes its
settings; the user, 2026-12-25). Also what never reached Looking Glass: refused by Caddy, or while the platform was down.

Every line of that log is a stranger's text, and its folder belongs to the account that faces the internet. So: only plain
files with Caddy's own names are opened, never through a link; a line that is too long, no JSON, or holds a field of another
kind is counted and passed over; a text leaves here cut, every character that is not plain ASCII written as its number.

The signs ("Worth a look") are counts with their reason in words: no lock, no bell, no level.
Not fed to the check on hosts viewed (much_viewed.py): these are visitors, not devices of a report.

API, permission 'audit' (the auditor role and administrators), read only, refused in demo mode:
GET /api/audit/visitors               one line per address, those with signs first
GET /api/audit/visitors/requests?ip=  the newest requests of one address
Each view is one audit entry (visitors_viewed): counts, and for one address its reference, never the address.
Installed from features.py: install(app, ctx)."""
import collections
import ipaddress
import json
import math
import os
import re
import stat
import threading
import time
from datetime import datetime, timezone

from flask import g, jsonify, request
from werkzeug.exceptions import HTTPException, NotFound

import caddy_watch

FOLDER = "/var/log/looking-glass-caddy"      # LOGS in deploy/caddy_front.sh
FILES = re.compile(r"(requests|tls-refused)(-[0-9A-Za-z.-]{1,60})?\.log")      # the running file and the rolled ones
READ_MAX = 20 * 1024 * 1024                  # the newest part of the log that is read
LINE_MAX = 16 * 1024
KEEP_READ = 60                               # seconds one reading serves everybody: each view adds lines to the log itself
ROWS_MAX, REQUESTS_MAX, TEXT_MAX = 300, 200, 200
VIEW_EVENT = "visitors_viewed"
MISSING, REFUSED, UNSAID = 10, 20, 10        # from here on a sign
REFUSALS = frozenset((400, 401, 403, 413, 429))
# files of other systems, and copies of settings or code: Looking Glass has none of them, a scanner asks for them
OTHERS = re.compile(r"\.(php|asp|aspx|jsp|cgi|env|sql|bak|old|ini|ya?ml|git|zip|tar|gz)(/|$)"
                    r"|/(\.env|\.git|\.aws|\.ssh|\.svn|\.ds_store|wp-|wordpress|phpmyadmin|pma/|cgi-bin|actuator|solr|jenkins|"
                    r"manager/html|vendor/|owa/|autodiscover|boaform|hnap1|geoserver|druid)", re.I)
ASKED_BY_BROWSERS = re.compile(r"/(favicon\.ico|robots\.txt|apple-touch-icon[\w-]*\.png|\.well-known/.*)")
LEFT, OTHER_NAME = 1000, 1001                # stand for Caddy's status 0 (no answer has them): the visitor went away first; asked under another host name
CUT_BY_CADDY = ("/api/host/", "/api/admin/users/")      # Caddy leaves out what follows (caddy_front.sh)
RESULT = {LEFT: "the visitor left before the answer", OTHER_NAME: "an empty page: asked under another host name"}
TLS_LINE = re.compile(r"http: TLS handshake error from (\S+):\d+: (.*)", re.S)
WHY = {"none": "No Caddy set up by Looking Glass stands in front of this installation, so there is no log of visitors.",
       "update": "Caddy does not keep its log yet. An administrator of the server runs once: sudo deploy/caddy_front.sh update",
       "closed": "Caddy keeps its log, but this installation's account may not read it: other accounts are in its group, or the "
                 "installation belongs to root. On the server: sudo less /var/log/looking-glass-caddy/requests.log",
       "empty": "Caddy's log is there and holds no request yet."}


def plain(v):
    """A stranger's text for the page: cut, and every character but plain ASCII as its number (also the invisible ones and
    those that turn the writing direction)."""
    s = "".join(c if " " <= c <= "~" else f"<U+{ord(c):04X}>" for c in str(v)[:TEXT_MAX + 1])
    return s if len(s) <= TEXT_MAX else s[:TEXT_MAX] + "…"


def address(v):
    """The address in its usual form; "" for anything else."""
    try:
        return str(ipaddress.ip_address(v.split("%", 1)[0])) if isinstance(v, str) else ""
    except ValueError:
        return ""


def when(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def entry(raw):
    """(time, address, method, path, status) of one line, status 0 with the reason as path for a connection that ended before a
    request; None for a line that is not one of the two."""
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
            return (t, ip, "", plain(m[2]), 0) if ip else None
        q, status = x["request"], x["status"]
        ip = address(q["remote_ip"])
        if not ip or not isinstance(status, int) or isinstance(status, bool) or not 0 <= status <= 999:
            return None
        if not isinstance(q["method"], str) or not isinstance(q["uri"], str):
            return None
        return t, ip, plain(q["method"]), plain(q["uri"].split("?", 1)[0]), status or (OTHER_NAME if x.get("msg") == "NOP" else LEFT)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        return None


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


def lines(folder=FOLDER, most=READ_MAX):
    """(the lines of the newest `most` bytes, whether older ones were left out). PermissionError and FileNotFoundError are the
    caller's: they say why there is nothing."""
    at = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        found = [x for x in (_open(n, at) for n in sorted(os.listdir(at)) if FILES.fullmatch(n)) if x]
    finally:
        os.close(at)
    out, left, older = [], most, False
    for f, st in sorted(found, key=lambda x: x[1].st_mtime, reverse=True):
        with f:
            start = max(0, st.st_size - left)
            f.seek(start)
            part = f.read(min(left, st.st_size))
        left -= len(part)
        older = older or start > 0
        rows = part.split(b"\n")
        out += [r for r in (rows[1:] if start else rows) if r.strip()]
    return out, older


class Visitors:
    """One reading for everybody, made again when it is older than KEEP_READ seconds."""

    def __init__(self, exists, folder=FOLDER, conf=caddy_watch.CONF):
        self.exists, self.folder, self.conf = exists, folder, conf
        self.lock, self.at, self.got = threading.RLock(), None, None

    def _why_none(self):
        return "update" if caddy_watch.managed(self.conf) else "none"

    def _make(self):
        try:
            raw, older = lines(self.folder)
        except PermissionError:
            return {"state": "closed"}
        except OSError:                                          # no such folder, or a link in its place
            return {"state": self._why_none()}
        by, bad = collections.defaultdict(list), 0
        for r in raw:
            e = entry(r)
            if e:
                by[e[1]].append(e)
            else:
                bad += 1
        for v in by.values():
            v.sort(key=lambda e: e[0])
        return {"state": "ok" if by else "empty", "by": dict(by), "bad": bad, "older": older}

    def read(self, now=None):
        with self.lock:                                          # a second asker waits and gets the same reading
            now = time.monotonic() if now is None else now
            if self.at is None or now - self.at >= KEEP_READ or self.got["state"] in ("update", "none", "closed"):      # nothing was read: asked again
                t = time.time()                                  # before the reading: a later line is in the next one
                self.got, self.at = {**self._make(), "read": when(t), "t": t}, now
            return self.got

    def row(self, ip, es, signed_in):
        asked = [e for e in es if e[4]]
        paths = {e[3] for e in asked}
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
            {"when": when(t), "method": m, "path": p if s else "", "status": s,
             "result": RESULT.get(s) or (f"HTTP {s}" if s else f"no request: {p}")}
            for t, _ip, m, p, s in reversed(es[-REQUESTS_MAX:])]}


def no_page(path):
    """What browsers and programs ask for by themselves, and paths Caddy cut: no sign of a scanner, and no page opened either."""
    return path.startswith(CUT_BY_CADDY) or bool(ASKED_BY_BROWSERS.fullmatch(path))


def install(app, ctx):
    """ctx: has_perm, audit (auth's Audit), host_ref (an address's reference), public_demo (), and for checks folder, conf."""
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
        if who and not who.startswith("lg-selftest"):
            audit.add(VIEW_EVENT, user=who, target="Audit portal, Visitors", detail=detail)

    @app.route("/api/audit/visitors")
    def api_audit_visitors():
        if (no := refused()) is not None:
            return no
        out = seen.view(signed_in)
        note(f"{len(out.get('rows', ()))} addresses shown")
        return jsonify(out)

    @app.route("/api/audit/visitors/requests")
    def api_audit_visitors_requests():
        if (no := refused()) is not None:
            return no
        ip = address(request.args.get("ip", ""))
        if not ip:
            return jsonify(error="Not an address."), 400
        out = seen.of(ip)
        note(f"{len(out['rows'])} requests of host {ctx['host_ref'](ip)} shown")
        return jsonify(out)

    return {"visitors": seen, "signed_in": signed_in, "refused": refused}
