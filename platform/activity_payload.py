# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: what followed the "?" of a request for a page that does not exist (the user, 2026-12-29).

Caddy's log leaves it out for everybody and goes on doing so. It is kept here, by Looking Glass itself, only
* for a path that is no page of ours, whatever the method and with or without a "/" at its end,
* when nobody was signed in: the answer was "no such page", or the sign-in that stands in front of it for such a visitor,
* when it came through Caddy: the visitor's address is the one Caddy gives.
Never a body, a cookie or another header. A part named like a password, token, key, code or session is taken out first.

data/activity_payload.jsonl, for the owner alone, one line each: [time, address, path, what followed] or [time, how many more were
not kept]. After KEEP it is gone. It is in no backup. Each most is there so that a flood fills no disk and slows no answer:
MINUTE and MINUTE_HOST for each worker, HOST_MOST and SIZE_MAX for the file.

join() finds the log's entry it belongs to by address, path and time, and visitors.Visitors.read() puts it there as it was sent: without
the "?", percent signs and all. So whatever reads the log's entries has it. Installed by activity.py."""
import bisect
import collections
import contextlib
import fcntl
import json
import logging
import os
import re
import threading
import time
from urllib.parse import quote, unquote, unquote_plus

from flask import g, request

import visitor_memory
import visitors

FILE = "activity_payload.jsonl"
HOUR = 3600
KEEP = 7 * 24 * HOUR
EVERY = 600                                  # seconds between two looks for what is over
MINUTE, MINUTE_HOST = 120, 30                # kept in one minute: of all, of one host (an IPv6 /64 is one)
HOST_MOST = 2000                             # of one host in the file
SIZE_MAX = 8 * 1024 * 1024                   # of the file; the counts of what was not kept may go COUNTS over it
COUNTS = 512 * 1024
RAW_MAX = 8192                               # characters looked at
# Caddy writes its line when the answer is out and says how long it took: Looking Glass answered in between, by the same clock
TOLERANCE = 0.02                             # seconds
LONGEST = 10                                 # seconds a request may have taken
ANSWERS = frozenset((302, 401, 404))         # "no such page", and the sign-in in front of it
IN_LOG = ANSWERS | {visitors.LEFT}
OUT = "(removed)"
SECRET = (r"(?:pass|pwd|token|key(?!word)|code|sess|secret|credential|cookie|csrf|jwt|auth(?!or)|signature|nonce|ticket"
          r"|(?<![a-z])(?:pin|otp|totp|sid|pw|sig)(?![a-z]))")
NAMED = re.compile(SECRET, re.I)
GIVEN = re.compile(SECRET + r"[\w\]\[\"'\s.-]{0,40}[=:]", re.I)      # such a name inside a longer text, with its value behind it


def _plainly(s):
    """Without its percent signs, however often they were put on; None when there seems no end to it."""
    for _ in range(5):
        t = unquote_plus(s)
        if t == s:
            return s
        s = t
    return None


def _without(part):
    name, eq, value = part.partition("=")
    name_is, value_is = _plainly(name), _plainly(value)
    if name_is is None or GIVEN.search(name_is):
        return OUT
    if eq and (value_is is None or NAMED.search(name_is) or GIVEN.search(value_is)):
        return f"{name}={OUT}"
    return part


def without_secrets(query):
    return "".join(x if x in ("&", ";") else _without(x) for x in re.split("([&;])", query[:RAW_MAX]))


def _text(v):
    """What the web server read byte by byte, as Caddy writes it."""
    return v.encode("latin-1", "replace").decode("utf-8", "replace")


def _row(line):
    """A line of the file, or None."""
    try:
        r = json.loads(line)
        return r if [type(x) for x in r] in ([float, str, str, str], [int, int]) else None
    except (ValueError, TypeError, RecursionError):
        return None


class Store:
    def __init__(self, folder):
        self.path = os.path.join(folder, FILE)
        self.lock = threading.Lock()
        self.minute, self.n, self.by, self.more = 0, 0, collections.Counter(), 0
        self.held = collections.Counter()                        # {host: how many in the file}

    @contextlib.contextmanager
    def _alone(self):
        """One worker at a time, whichever process it is in."""
        fd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _append(self, row, most=SIZE_MAX):
        """Whether it was written."""
        with self._alone():
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                if os.fstat(fd).st_size >= most:
                    return False
                os.write(fd, (json.dumps(row, separators=(",", ":")) + "\n").encode("ascii"))
                return True
            finally:
                os.close(fd)

    def _count(self, minute):
        """A minute that is over: how many were not kept in it goes into the file."""
        if minute != self.minute:
            more, was = self.more, self.minute
            self.minute, self.n, self.by, self.more = minute, 0, collections.Counter(), 0
            if more:
                self._append([was * 60, more], SIZE_MAX + COUNTS)

    def note(self, t, ip, path, query):
        """One request. path as it was sent; query: all that followed the "?"."""
        host = visitor_memory.key(ip)
        with self.lock:
            self._count(int(t // 60))
            self.more += 1                                       # until it is written
            if self.n >= MINUTE or self.by[host] >= MINUTE_HOST or self.held[host] >= HOST_MOST:
                return
            self.n += 1
            self.by[host] += 1
            if self._append([float(round(t, 4)), ip, visitors.plain(path, visitors.KEPT), visitors.plain(without_secrets(query), visitors.KEPT)]):
                self.held[host] += 1
                self.more -= 1

    def _rows(self, now):
        """(what the file holds, how many of its lines are over or damaged). A file that cannot be read to its end is said
        in the service log and counts as nothing read: tend() must not write a part of it over the whole."""
        out, over = [], 0
        try:
            with open(self.path, encoding="ascii", errors="replace") as f:
                for x in f:
                    row = _row(x)
                    if row and now - KEEP <= row[0] <= now + HOUR:
                        out.append(row)
                    else:
                        over += 1
        except FileNotFoundError:
            pass
        except OSError:
            logging.getLogger("looking-glass").exception("LG Activity: %s could not be read", FILE)
            return [], 0
        return out, over

    def tend(self, now):
        """Takes out what is over: an hour early and at once, so that nothing gets older than KEEP."""
        with self.lock:
            self._count(int(now // 60))
        with self._alone():
            rows, over = self._rows(now)
            if over or any(r[0] < now - KEEP + 2 * EVERY for r in rows):
                rows = [r for r in rows if r[0] >= now - KEEP + HOUR]
                self._replace(rows)
        held = collections.Counter(visitor_memory.key(r[1]) for r in rows if len(r) == 4)
        with self.lock:
            self.held = held

    def _replace(self, rows):
        new = self.path + ".tmp"
        with contextlib.suppress(FileNotFoundError):             # what a stopped run left
            os.unlink(new)
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.writelines(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
        os.replace(new, self.path)

    def join(self, by, now):
        """What a reading gets, by: {address: [Event]}. {"by": the same with query filled, "unsure": {(address, time, path): [each it could
        be]}, "not_kept": {minute: how many more}}. An entry is sure only when one request fits it and that request fits no other."""
        kept, more = collections.defaultdict(lambda: collections.defaultdict(list)), collections.Counter()
        for r in self._rows(now)[0]:
            if len(r) == 2:
                more[int(r[0] // 60)] += r[1]
            elif r[1] in by:
                kept[r[1]][unquote(r[2])].append((r[0], r[3]))
        sure, unsure = {}, {}
        for ip, paths in kept.items():
            asked = collections.defaultdict(list)
            for e in by[ip]:
                if e.status in IN_LOG and unquote(e.path) in paths:
                    asked[unquote(e.path)].append(e)
            for path, es in asked.items():
                self._pair(ip, es, paths[path], sure, unsure)
        out = dict(by)
        for ip in {k[0] for k in sure}:
            out[ip] = [e._replace(query=sure.get((ip, e.t, e.path), "")) if e.status in IN_LOG else e for e in by[ip]]
        return {"by": out, "unsure": unsure, "not_kept": more}

    @staticmethod
    def _pair(ip, es, notes, sure, unsure):
        es.sort(key=lambda e: e.t)
        ends, fits, shared = [e.t for e in es], collections.defaultdict(list), set()
        for t, query in notes:
            a, b = bisect.bisect_left(ends, t - TOLERANCE), bisect.bisect_right(ends, t + TOLERANCE + LONGEST)
            mine = [i for i in range(a, b) if ends[i] - (es[i].ms or 0) / 1000 - TOLERANCE <= t]
            for i in mine:
                fits[i].append(query)
            if len(mine) > 1:
                shared.update(mine)
        for i, queries in fits.items():
            key = (ip, es[i].t, es[i].path)
            if len(queries) == 1 and i not in shared:
                sure[key] = queries[0]
            else:
                unsure[key] = queries


def install(app, ctx):
    """ctx: visitors (visitors.Visitors), came (whether a request came through Caddy), public_demo, data_dir, serving."""
    store, exists = Store(ctx["data_dir"]), ctx["visitors"].exists
    ctx["visitors"].followed = store.join

    def a_page(path):
        return any(map(exists, (path, path.rstrip("/") or "/", path + "/")))

    @app.after_request
    def what_followed(response):
        query = request.environ.get("QUERY_STRING")
        if (query and response.status_code in ANSWERS and "user" in g and not g.user and ctx["came"](request.environ)
                and not ctx["public_demo"]() and not a_page(request.path)):
            try:
                sent = request.environ.get("RAW_URI") or quote(request.path)
                store.note(time.time(), visitors.address(request.remote_addr), _text(sent.split("?", 1)[0]), _text(query))
            except Exception:                                    # noqa: BLE001  the visitor's answer goes out all the same
                app.logger.exception("LG Activity: what followed the \"?\" could not be kept")
        return response

    def loop():
        while True:
            try:
                store.tend(time.time())
            except Exception:                                    # noqa: BLE001  the next round tries again
                app.logger.exception("LG Activity: what followed the \"?\" could not be cleared")
            time.sleep(EVERY)

    if ctx["serving"]:
        threading.Thread(target=loop, daemon=True, name="activity-payload").start()
    return store
