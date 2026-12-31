# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Too many requests from one address: slowed down before anything else is worked out for them (2026-12-29).

Every address has an allowance: ABUSE_BURST requests at once, refilled by ABUSE_PER_SECOND. Above it the answer is 429
with Retry-After at once; the waiting happens in the visitor's browser (static/js/loader.js), never in a thread here. A
refused request takes nothing, so whoever waits a second is served again. It is the same for everybody and for every
path; only the server itself is not a visitor. IPv6 counts by its /64 (signin_watch.addr_key).

The address is REMOTE_ADDR as proxy_guard.py and ProxyFix leave it; no header is read for it here. Requests that another
website started in a visitor's browser have a tenth of the allowance, apart from the rest, so that no website can use up
the allowance of the people behind that address. What is refused there counts for the address all the same.

An address refused ABUSE_LOCK_OVER times a minute, three minutes running, would be locked: 1 hour, then 1 day, then 7
days (STEPS). This module only counts it. With the automatic lock on (activity_switches.py: LG Activity, or ABUSE_LOCK)
take() hands it to visitor_memory.py, whose rules on who is never locked come first.

The audit log has one entry for each slowed address and hour at most (record), with a number, never an address.

Memory has a fixed size: MOST addresses in the table, BOOK in each of the other books. Where it stands among the
wrappers: security.install."""
import collections
import functools
import ipaddress
import logging
import os
import threading
import time

import activity_switches
import signin_watch

PER_SECOND, BURST, LOCK_OVER = 50, 1500, 600
PART = 10                                    # requests other websites start have this part of the allowance
MOST, BOOK = 10000, 1000                     # addresses in the table; in each of the other books
MINUTES = 3                                  # so many minutes running above ABUSE_LOCK_OVER
STEPS = (3600, 86400, 7 * 86400)             # a lock for this alone, longer each time
HOUR, NAMED = 3600, 50                      # the audit log: seconds between two entries on one address; entries of their own in that time
TELL_EVERY = 60                              # seconds between two lines in the log while requests are refused
MARK = "lg.abuse_gate.refused"               # in the environ of a refused request: gunicorn.conf.py leaves its line out
CROSS = "other website "                     # before the address in the table
WORDS = "Too many requests from your network just now."
_log = logging.getLogger("looking-glass.abuse")


def _env_int(name, default, low, high):
    try:
        return min(high, max(low, int(os.environ.get(name, "") or default)))
    except ValueError:
        return default


def settings():
    return {"per_second": _env_int("ABUSE_PER_SECOND", PER_SECOND, 0, 10000), "burst": _env_int("ABUSE_BURST", BURST, 100, 100000),
            "lock_over": _env_int("ABUSE_LOCK_OVER", LOCK_OVER, 60, 100000)}


def locks():
    """Whether the automatic lock is on, asked each time: it holds from the moment it is switched."""
    return activity_switches.STORE.on("lock")


@functools.lru_cache(4096)
def visitor(ip):
    """What this address is counted under; "" for the server itself."""
    k = str(signin_watch.addr_key(ip))[:64]
    try:
        return "" if ipaddress.ip_address(k).is_loopback else k
    except ValueError:                       # no address: all the same counted
        return k or "no address"


class Counter:
    """The allowances and the two books. It knows no clock: every call brings its time in seconds, so replay() asks the
    same rule about an old log. Not safe for several threads by itself (Gate holds a lock)."""

    def __init__(self, per_second, burst, lock_over):
        self.sizes = tuple((1 / r, (n - 0.5) / r)                # half a request of room: sums of fractions are never exact
                           for r, n in ((per_second, burst), (max(1, per_second / PART), max(1, burst // PART))))
        self.lock_over = lock_over
        self.table = {}                                          # address: when its allowance is whole again
        self.over = {}                                           # address: {minute, n: refused in it, run: minutes above before it}
        self.floods = {}                                         # address: {ip, step, at, until}: would be locked
        self.new = collections.deque(maxlen=BOOK)                # (address as it came, seconds) of new ones, for take()
        self.refused = 0

    def ask(self, ip, now, cross=False):
        """True when this request is refused. cross: another website started it."""
        who = visitor(ip)
        if not who:
            return False
        step, room = self.sizes[cross]
        k = CROSS + who if cross else who
        whole = max(self.table.get(k, now), now)
        if whole - now > room:
            self.refused += 1
            self._note(who, ip, now)
            return True
        if k not in self.table and len(self.table) >= MOST:
            self._sweep(now)
        self.table[k] = whole + step
        return False

    def _sweep(self, now):
        """An allowance that is whole again needs no entry. When all still count, the quietest tenth goes, never the loudest."""
        self.table = {k: t for k, t in self.table.items() if t > now}
        if len(self.table) >= MOST:
            for k in sorted(self.table, key=self.table.get)[:MOST // 10]:
                del self.table[k]

    @staticmethod
    def _room(book, by):
        if len(book) >= BOOK:
            for k in sorted(book, key=lambda k: book[k][by])[:BOOK // 10]:
                del book[k]

    def _note(self, who, ip, now):
        minute, o = now // 60, self.over.get(who)
        if o is None:
            self._room(self.over, "n")
            o = self.over[who] = {"minute": minute, "n": 0, "run": 0}
        elif o["minute"] != minute:
            follows = o["n"] >= self.lock_over and minute == o["minute"] + 1
            o.update(minute=minute, n=0, run=o["run"] + 1 if follows else 0)
        o["n"] += 1
        if o["n"] == self.lock_over and o["run"] >= MINUTES - 1:
            self._flood(who, ip, now)

    def _flood(self, who, ip, now):
        f = self.floods.get(who)
        if f and now < f["until"]:
            return
        if f is None:
            self._room(self.floods, "until")
        step = min((f["step"] if f else 0) + 1, len(STEPS))
        self.floods[who] = {"ip": ip, "step": step, "at": now, "until": now + STEPS[step - 1]}
        self.new.append((ip, STEPS[step - 1]))


def _answer(path, method, https, hsts):
    """(headers, body) of the refusal: fixed texts, nothing of the request. A second is always enough, as nobody's
    allowance grows by less than one a second."""
    if path.startswith("/api/"):
        kind, body = "application/json", f'{{"error": "{WORDS} Wait a moment and try again."}}\n'
    else:
        read = method in ("GET", "HEAD", "OPTIONS")
        kind = "text/html; charset=utf-8"
        body = ("<!doctype html><meta charset=\"utf-8\">" + ("<meta http-equiv=\"refresh\" content=\"3\">" if read else "")
                + f"<title>Too Many Requests</title><p><font face=\"sans-serif\">{WORDS} "
                + ("This page opens by itself in a moment." if read else "Nothing was done. Go back and try again in a moment.") + "</font></p>")
    if method == "OPTIONS":                  # HEAD tells the length of what GET gets; after any other a client waits for so many bytes
        body = ""
    headers = [("Content-Type", kind), ("Content-Length", str(len(body))), ("Retry-After", "1"), ("Cache-Control", "no-store"),
               ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
               ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")]
    if https and hsts:
        headers.append(("Strict-Transport-Security", hsts))
    return headers, b"" if method == "HEAD" else body.encode()


class Gate:
    def __init__(self, wsgi_app, conf, hsts="", clock=time.monotonic):
        self.inner, self.conf, self.hsts, self.clock = wsgi_app, conf, hsts, clock
        self.counter = Counter(conf["per_second"], conf["burst"], conf["lock_over"])
        self.audit = lambda _ip, _n: None                        # record()
        self.lock = threading.Lock()
        self.handing = locks()                                   # whether the last take() handed over
        self.untold, self.untold_from, self.telling = 0, set(), False
        self.slowed = {}                                         # address: {ip, n: not in the audit log yet, told: when it had its entry}
        self.others = 0                                          # requests of addresses without an entry of their own
        self.others_told = self.hour = float("-inf")
        self.named = 0

    def __call__(self, environ, start_response):
        ip = environ.get("REMOTE_ADDR") or ""
        cross = environ.get("HTTP_SEC_FETCH_SITE") == "cross-site"
        with self.lock:
            refused = self.counter.ask(ip, self.clock(), cross)
            first = refused and self._count(ip)
        if not refused:
            return self.inner(environ, start_response)
        if first:
            self._later()
        environ[MARK] = True
        headers, body = _answer(environ.get("PATH_INFO") or "", environ.get("REQUEST_METHOD"), environ.get("wsgi.url_scheme") == "https", self.hsts)
        start_response("429 Too Many Requests", headers)
        return [body]

    def _later(self):
        later = threading.Timer(TELL_EVERY, self.tell)
        later.daemon = True
        later.start()

    def _count(self, ip):
        """Counts one refusal for the two logs; True when nobody is on the way to write them."""
        who = visitor(ip)
        self.untold += 1
        if len(self.untold_from) < BOOK:
            self.untold_from.add(who)
        if who not in self.slowed and len(self.slowed) < BOOK:
            self.slowed[who] = {"ip": ip, "n": 0, "told": float("-inf")}
        if who in self.slowed:
            self.slowed[who]["n"] += 1
        else:
            self.others += 1
        first, self.telling = not self.telling, True
        return first

    def _due(self, now):
        """[(address or "" for all others, refused requests)] for the audit log. Each refusal is in one entry, sooner or later."""
        if now - self.hour >= HOUR:
            self.hour, self.named = now, 0
        out = []
        for s in sorted((s for s in self.slowed.values() if s["n"] and now - s["told"] >= HOUR), key=lambda s: -s["n"]):
            if self.named < NAMED:
                self.named += 1
                out.append((s["ip"], s["n"]))
            else:
                self.others += s["n"]
            s.update(n=0, told=now)
        if self.others and now - self.others_told >= HOUR:
            out.append(("", self.others))
            self.others, self.others_told = 0, now
        self.slowed = {k: s for k, s in self.slowed.items() if s["n"] or now - s["told"] < HOUR}
        return out

    def tell(self):
        """Once a minute while there is something to say: one line in the log for all that was refused since the last one, whatever
        their number, and what is due in the audit log. No address, nothing of a request."""
        with self.lock:
            n, of = self.untold, len(self.untold_from)
            self.untold, self.untold_from = 0, set()
            due = self._due(self.clock())
            self.telling = again = bool(self.others or any(s["n"] for s in self.slowed.values()))
        if again:
            self._later()
        if n:
            _log.warning("too many requests at once (ABUSE_PER_SECOND, ABUSE_BURST): %d answered 429 in the last minute; different addresses: %s",
                         n, f"{of} or more" if of >= BOOK else of)
        for ip, refused in due:
            self.audit(ip, refused)

    def take(self):
        """[(address, seconds)] to lock, each once, for visitor_memory.py; always empty while the automatic lock is off."""
        on = locks()
        with self.lock:
            if on and not self.handing:      # until now it was only counted: who still goes on is counted anew, and locked within minutes, not
                self.counter.floods.clear()  # when the lock that never was would have ended
                self.counter.new.clear()
            self.handing = on
            new = list(self.counter.new) if on else []
            self.counter.new.clear()
        return new

    def state(self):
        """For the pages: the settings, the numbers since the start, and who would be locked (or was handed over), newest first."""
        on = locks()
        with self.lock:
            now, c = self.clock(), self.counter
            return {**self.conf, "lock": on, "refused": c.refused, "table": len(c.table),
                    "slowed": sum(1 for o in c.over.values() if o["minute"] >= now // 60 - 1),      # in this minute or the one before
                    "floods": [{"ip": f["ip"], "step": f["step"], "ago": round(now - f["at"]), "left": max(0, round(f["until"] - now))}
                               for f in sorted(c.floods.values(), key=lambda f: -f["at"])]}


def replay(events, per_second=0, burst=0, lock_over=0, spared=None):
    """What these limits would have done to the requests of a log (visitors.Event), by the same rule. spared(address) gives
    the reason why no rule may lock it, or "". Caddy notes when a request ended, and which website started it is not in its
    log; a browser would have waited: the numbers are close, a little high."""
    from visitors import OTHER_NAME
    conf = {"per_second": per_second or PER_SECOND, "burst": burst or BURST, "lock_over": lock_over or LOCK_OVER}
    c = Counter(**conf)
    asked = sorted((e for e in events if e.status and e.status != OTHER_NAME), key=lambda e: e.t)      # the others never came to us
    rows = {}
    for e in asked:
        c.new.clear()
        if not c.ask(e.ip, e.t):
            continue
        r = rows.setdefault(visitor(e.ip), {"ip": e.ip, "refused": 0, "first": e.t, "last": e.t, "locks": 0, "step": 0, "spared": ""})
        r["refused"] += 1
        r["last"] = e.t
        r["locks"] += len(c.new)
    for k, r in rows.items():
        r["step"] = c.floods[k]["step"] if k in c.floods else 0
        r["spared"] = (spared(r["ip"]) if spared and r["locks"] else "") or ""
    return {**conf, "from": asked[0].t if asked else None, "to": asked[-1].t if asked else None, "asked": len(asked), "refused": c.refused,
            "slowed": len(rows), "locked": sum(1 for r in rows.values() if r["locks"] and not r["spared"]),
            "rows": sorted(rows.values(), key=lambda r: -r["refused"])}


def install(app, hsts=""):
    """Wrap the app: outside HeadAsGet, inside ProxyFix (security.install). ABUSE_PER_SECOND=0: nothing changes."""
    conf = settings()
    if not conf["per_second"]:
        return None
    app.wsgi_app = app.extensions["abuse_gate"] = Gate(app.wsgi_app, conf, hsts)
    return app.wsgi_app


def record(app, audit, host_ref):
    """The audit log: visitor_slowed, one entry for each address and hour at most. host_ref: privacy.HostRefs.mark."""
    if gate := app.extensions.get("abuse_gate"):
        gate.audit = lambda ip, n: audit.add("visitor_slowed", user="", target="LG Activity, Visitors",
                                             detail=f"{'host ' + host_ref(visitor(ip)) if ip else 'other addresses'}: {n} refused, too many requests at once")


def numbers(app):
    """The Task monitor's part: numbers only, who it is stays on the audit pages. None: no limit is set."""
    gate = app.extensions.get("abuse_gate")
    if not gate:
        return None
    st = gate.state()
    return {**{k: st[k] for k in ("per_second", "burst", "lock", "refused", "slowed")}, "went_on": len(st["floods"])}
