# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The names of an attack on the sign-in, for "Suspicious" on the Audit portal (signin_watch.py).

The audit log never holds a name that is no account: people type their password into the name box, and the log cannot
forget. So the names are kept here, where they can be removed again, and only for what looks like an attack:
* note(): auth.py hands over each try at a name that is no account, in memory only. A text that does not have the shape of
  an account's name, or that meets the password rules, comes as "" and is only counted (auth.listable_name). Of the
  password it comes with, only whether it breaks the rules is counted, never anything made from it.
* tend(): the bell's thread writes an address's list to data/tried_names.json (owner only) once it tried LEAST different
  names, and only when nobody signed in from its network (an IPv4 /24, an IPv6 /64) in AUDIT_FAMILIAR_DAYS.
* shape(): how many kinds of request came from the address, told apart by what a browser or tool sends anyway. The kinds and
  the browser names each gave are kept as hashes in memory only, under a key made at every start; the file gets counts.
  Anybody can send any of it: a hint on a finding, never a reason for one, never a lock.
* a list goes after KEEP_S, or at once when an administrator removes it. It is in no export, no bell message, no backup.
The service is one process, so one memory; a normal stop writes what is due (at_stop), a crash forgets it."""
import atexit
import collections
import hashlib
import json
import os
import secrets
import threading
import time

from flask import g, jsonify, request

import findings
import kept_aside
import reqjson
import signin_watch

FILE = "tried_names.json"
KEEP_S = 30 * 86400
LEAST = 5              # different names from one address before its list is written
NAMES = 200            # names kept for one address; further ones are only counted
ADDRESSES = 200        # addresses held in memory, and lists kept in the file: the oldest goes first
EVERY = 300            # seconds between two reads of the audit log for this
SHOWN = ("id", "ip", "first", "last", "names", "more", "hidden", "tries", "weak")
SHAPES, AGENTS = 20, 50        # kinds of request counted for one address, browser names counted for one kind
CLUES = 20000                  # browser names held for all addresses together: past it nothing new is counted
# never part of a kind: they follow the page, the visit or the server in front, not the program
LEFT_OUT = frozenset(("COOKIE", "CONTENT_LENGTH", "CONTENT_TYPE", "HOST", "ORIGIN", "REFERER", "CONNECTION", "TRANSFER_ENCODING",
                      "FORWARDED", "VIA", "X_FORWARDED_FOR", "X_FORWARDED_PROTO", "X_FORWARDED_HOST", "X_FORWARDED_PORT",
                      "X_REAL_IP", "X_STEP", "USER_AGENT"))
_KEY = secrets.token_bytes(16)


def _hash(what):
    return hashlib.blake2b(what.encode("utf-8", "replace"), digest_size=8, key=_KEY).digest()


def shape(environ, front):
    """(the kind of this request, its browser name), both hashed: which headers came, in their order, and on our own HTTPS the
    version and ciphers. front: a server stands in front of this one (TRUST_PROXY); it sends the headers in an order and over
    HTTPS of its own, so there only which came counts. None when that cannot be told."""
    try:
        names = [k[5:] for k in environ if k.startswith("HTTP_") and k[5:] not in LEFT_OUT][:64]
        secured = getattr(None if front else environ.get("gunicorn.socket"), "shared_ciphers", None)
        ciphers = [c[0] for c in secured() or ()] if secured else []
        kind = (sorted(names) if front else names, environ["gunicorn.socket"].version() if secured else "", ciphers)
        return _hash(repr(kind)[:8192]), _hash(environ.get("HTTP_USER_AGENT", "")[:512])
    except (OSError, ValueError, TypeError):
        return None


class Store:
    def __init__(self):
        self.held, self.memory, self.disk, self.read_at = collections.OrderedDict(), threading.Lock(), threading.Lock(), 0.0
        self.clues = 0

    def _drop(self, key):
        self.clues -= sum(map(len, self.held.pop(key)["seen"].values()))

    def _count(self, h, seen):
        """This request's kind and browser name, within the limits. seen: shape()'s answer."""
        kind, agent = seen
        agents = h["seen"].get(kind, ())
        if agent in agents or self.clues >= CLUES or len(agents) >= AGENTS or (not agents and len(h["seen"]) >= SHAPES):
            return
        h["seen"].setdefault(kind, set()).add(agent)
        self.clues += 1
        h["shapes"], h["agents"] = len(h["seen"]), max(map(len, h["seen"].values()))

    def note(self, ip, name, weak=None, now=None, seen=None):
        """One try at a name that is no account. name: "" when it may not be shown. weak: whether the password sent with
        it breaks the password rules, None when none was sent. seen: shape()'s answer. Memory only: nothing here waits for the
        disk."""
        now, key = now or time.time(), signin_watch.addr_key(ip)
        if not key:
            return
        with self.memory:
            h = self.held.get(key)
            if h and now - h["last"] > signin_watch.config()["window"]:
                self._drop(key)
                h = None
            if h is None:
                h = self.held[key] = {"id": secrets.token_hex(8), "ip": key, "first": now, "names": {}, "more": 0, "hidden": 0, "tries": 0,
                                      "weak": 0, "seen": {}, "shapes": 0, "agents": 0}
            self.held.move_to_end(key)
            while len(self.held) > ADDRESSES:
                self._drop(next(iter(self.held)))
            if seen:
                self._count(h, seen)
            h["last"], h["new"] = now, True
            if not name:
                h["hidden"] += 1
            elif name.lower() not in h["names"]:
                if len(h["names"]) < NAMES:
                    h["names"][name.lower()] = name
                else:
                    h["more"] += 1
            if weak is not None:
                h["tries"] += 1
                h["weak"] += bool(weak)

    def _ripe(self, now):
        """The lists to write, copied; what is over and has nothing to write is dropped."""
        window = signin_watch.config()["window"]
        with self.memory:
            for key in [k for k, h in self.held.items() if now - h["last"] > window and not (h["new"] and len(h["names"]) >= LEAST)]:
                self._drop(key)
            return [{**{k: h[k] for k in (*SHOWN, "shapes", "agents")}, "names": list(h["names"].values())}
                    for h in self.held.values() if h["new"] and len(h["names"]) >= LEAST]

    def _written(self, rows):
        with self.memory:
            for r in rows:
                h = self.held.get(r["ip"])
                if h and h["id"] == r["id"] and h["last"] == r["last"]:
                    h["new"] = False

    @staticmethod
    def _rows(data):
        return [r for r in data["lists"] if set(SHOWN) <= set(r)]

    def _load(self, path):
        try:
            with open(path, encoding="utf-8") as f:
                return self._rows(json.load(f))
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def lists(self, data_dir, now=None):
        now = now or time.time()
        return [r for r in self._load(os.path.join(data_dir, FILE)) if now - r["last"] < KEEP_S]

    def tend(self, audit, log=None, now=None):
        """Every minute, in the bell's thread. Never raises."""
        now = now or time.time()
        data_dir = os.path.dirname(audit.chain.path)
        try:
            with self.disk:
                self._expire(data_dir, now)
                rows = self._ripe(now)
                if not rows or now - self.read_at < EVERY:
                    return
                self.read_at = now
                known = _familiar(audit, now)
                if known is None:                          # the log could not be read in full: asked again later
                    return
                new = [r for r in rows if signin_watch._network(r["ip"]) not in known]
                if new:
                    kept_aside.before_write(os.path.join(data_dir, FILE), self._rows)
                    ids = {r["id"] for r in new}
                    kept = [r for r in self.lists(data_dir, now) if r["id"] not in ids]
                    findings.write_json(os.path.join(data_dir, FILE), {"lists": [*kept, *new][-ADDRESSES:]})
                self._written(rows)
        except Exception:                                  # noqa: BLE001  said in the service log, without a name
            if log:
                log.error("The names tried at the sign-in could not be kept")

    def at_stop(self, audit, log=None):
        """A normal stop: what tend() would write within EVERY, by the same rules, now. Nothing due: nothing is read."""
        if self._ripe(time.time()):
            self.read_at = 0.0
            self.tend(audit, log)

    def _expire(self, data_dir, now):
        path = os.path.join(data_dir, FILE)
        kept = self.lists(data_dir, now)
        if len(kept) < len(self._load(path)):
            findings.write_json(path, {"lists": kept})

    def remove(self, data_dir, ident):
        """Take one list off the disk and out of memory. The list, or None when there is none."""
        with self.disk:
            rows = self._load(os.path.join(data_dir, FILE))
            gone = next((r for r in rows if r["id"] == ident), None)
            if gone:
                findings.write_json(os.path.join(data_dir, FILE), {"lists": [r for r in rows if r is not gone]})
                with self.memory:
                    if self.held.get(gone["ip"], {}).get("id") == ident:
                        self._drop(gone["ip"])
            return gone


def _familiar(audit, now):
    """The networks somebody signed in from in the days the check looks back; None when the log was not read in full."""
    unread, known, since = [], set(), now - signin_watch.config()["familiar"]
    for line in audit.chain.lines(unread, hold=False):
        if '"login"' not in line:                          # cheap, whatever the spacing; the parsed entry decides
            continue
        r = signin_watch._entry(line)
        if r and r.get("event") == "login" and signin_watch._t(r) >= since and not audit.is_selftest(r):
            known.add(signin_watch._network(str(r.get("ip") or "")))
    return None if unread else known


def near(lists, where):
    """The lists of one finding. where: (its addresses, its first and its last try)."""
    ips, first, last = where
    return [r for r in lists if r["ip"] in ips and r["first"] <= last + 60 and r["last"] >= first - 60]


STORE = Store()


def install(app, ctx):
    """ctx: has_perm, csrf_ok, fresh, old_session, audit. The Audit portal shows the lists (audit_portal.py) and changes
    nothing; removing one is on LG Activity, Access locks."""
    atexit.register(STORE.at_stop, ctx["audit"], app.logger)

    def allowed():
        return ctx["has_perm"]("audit") and ctx["has_perm"]("users")

    @app.route("/api/admin/tried-names")
    def api_admin_tried_names():
        if not allowed():
            return jsonify(error="The names tried at the sign-in are for administrators."), 403
        rows = STORE.lists(os.path.dirname(ctx["audit"].chain.path))
        return jsonify(lists=sorted(rows, key=lambda r: -r["last"]))

    @app.route("/api/admin/tried-names/remove", methods=["POST"])
    def api_admin_tried_names_remove():
        if not allowed():
            return jsonify(error="Removing a list of names is for administrators."), 403
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            return jsonify(error="Reload the page and try again."), 403
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        audit, ident = ctx["audit"], reqjson.body().get("id")
        gone = STORE.remove(os.path.dirname(audit.chain.path), ident) if isinstance(ident, str) else None
        if not gone:
            return jsonify(error="That list is no longer there."), 404
        audit.add("tried_names_removed", user=(getattr(g, "user", None) or {}).get("user", ""),
                  detail=f"the list of {len(gone['names'])} names tried from {gone['ip']}")
        return jsonify(ok=True)
