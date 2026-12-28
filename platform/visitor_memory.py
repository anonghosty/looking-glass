# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal -> Visitors: the memory of how visitors behave (the user, 2026-12-28). visitors.py reads Caddy's log; this
module remembers, per address, which signs it showed and when, and judges them by the rules below.

It locks nobody itself: it writes the addresses to lock into LOCKS, and a separate program of the server's administrator may
act on that list. Without that program the page says who would be locked.

Never locked by a rule: an address somebody signed in from, one that is not public, an exception of an administrator, and a
scanner of Shadowserver (its name ends in shadowserver.org and leads back to the same address; asked only before a lock).
IPv6 is remembered by its /64: one customer owns all of it."""
import ipaddress
import json
import os
import re
import socket
import threading
import time

from flask import abort, g, jsonify, make_response, request

import lockouts
import reqjson
import visitors
from findings import write_json

STORE, LOCKS = "visitor_memory.json", "visitor_locks.txt"
DAY = 86400
KEEP = 30 * DAY                              # a watched address is forgotten this long after its last sign
STEPS = (DAY, 7 * DAY, 30 * DAY)             # a lock for a time, longer each time
MOST, NAMES, EXCEPTIONS = 5000, 20, 200
LOCKS_MOST = 2000                            # locks in all: then nobody new is locked, and it is said
LOOKUPS, WAIT, SILENT = 50, 5, 5             # names asked for in one round, so the most new locks of it; seconds for all of them; rounds without an answer, then the rule goes on
NAME_KEPT = DAY                              # an answer of the name service serves this long
TOLD = 3600                                  # seconds between two audit entries on new locks
EVERY = 60                                   # seconds between two rounds
SETTLED = 5                                  # seconds: a line this close to the reading is left for the next round
FILES_LOCK = 3                               # different files of other systems
MANY = 5                                     # connections by number or in plain HTTP from an address that never opened a page (the user, 2026-12-28)
DEAD = ("http/0.9", "http/1.0", "spdy/1", "spdy/2", "spdy/3", "h2c", "hq")      # no browser offers these together
DEAD_FROM = 4
OLD = re.compile(r"client offered only unsupported versions: (\[[0-9a-f ]*\])")
NAMED = re.compile(r"no certificate available for '([^']*)'")
WORDS = {"dead": "offered only protocols that no browser uses any more", "old": "offered only old encryption",
         "number": "came by number, not by name", "plain": "spoke plain HTTP where HTTPS is spoken", "file": "asked for files of other systems",
         "missing": "asked for pages that do not exist", "refused": "was refused"}


def key(ip):
    """The address, or for IPv6 its /64."""
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network((a, 64), strict=False)) if a.version == 6 else str(a)


def public(ip):
    return ipaddress.ip_address(ip).is_global


NOT_ADDED = ("Not an address or a range, such as 192.0.2.7 or 192.0.2.0/24.", "That range is too wide.",
             "That address or range is on the list already.", f"The list is full ({EXCEPTIONS}).")


def network(text):
    """The range an administrator typed, in its usual form; ValueError with the reason otherwise."""
    try:
        n = ipaddress.ip_network(str(text).strip(), strict=False)
    except ValueError:
        raise ValueError(NOT_ADDED[0]) from None
    if n.prefixlen < (8 if n.version == 4 else 19):
        raise ValueError(NOT_ADDED[1])
    return str(n)


def sign(e, exists):
    """(kind, what exactly) of one line of the log, or None. A kind is a word of WORDS."""
    _t, _ip, _method, path, status = e
    if status:
        if status in visitors.REFUSALS:
            return "refused", str(status)
        if exists(path):
            return None
        return ("file" if visitors.OTHERS.search(path) else "missing"), path
    if "unsupported application protocols" in path:
        return ("dead", "") if sum(f'"{p}"' in path for p in DEAD) >= DEAD_FROM else None
    if m := OLD.search(path):
        return "old", m[1]
    if path.startswith("redirected HTTP request on HTTPS port"):
        return "plain", ""
    m = NAMED.search(path)                       # Caddy names what was asked for: the bare address when no name was sent
    return ("number", "") if m and visitors.address(m[1]) else None


def judge(signs):
    """("good" | "time" | "watch", the kinds that decided). signs: {kind: {"n": how often, "what": [different ones]}}; the kind
    "page" is no sign: this address opened a page."""
    n = {k: signs[k]["n"] if k in signs else 0 for k in WORDS}
    kinds = {k: len(signs[k]["what"]) if k in signs else 0 for k in WORDS}
    if n["dead"]:
        return "good", ["dead"]
    if kinds["old"] >= 3 or (kinds["old"] >= 2 and n["number"]):
        return "good", [k for k in ("old", "number") if n[k]]
    if kinds["old"] >= 2:                        # an old browser may try twice: for a time only
        return "time", ["old"]
    if kinds["file"] >= FILES_LOCK:
        return "time", ["file"]
    if n["file"] and (n["number"] or n["old"] or kinds["missing"] >= visitors.MISSING):
        return "time", [k for k in ("file", "number", "old", "missing") if n[k]]
    if kinds["missing"] >= visitors.MISSING and n["refused"] >= visitors.REFUSED:
        return "time", ["missing", "refused"]
    if n["number"] + n["plain"] >= MANY and "page" not in signs:
        return "time", [k for k in ("number", "plain") if n[k]]
    return "watch", [k for k in WORDS if n[k]]


def shadowserver(ip, by_addr=socket.gethostbyaddr, by_name=socket.getaddrinfo):
    """True for a scanner of Shadowserver, False for another; None when the name service did not answer (ask again later)."""
    try:
        name = by_addr(ip)[0].rstrip(".").lower()
        if not name.endswith(".shadowserver.org"):
            return False
        return any(ipaddress.ip_address(x[4][0]) == ipaddress.ip_address(ip) for x in by_name(name, None))
    except socket.herror as e:
        return False if e.errno in (1, 4) else None              # no such name; a name without an address
    except socket.gaierror as e:
        return False if e.errno == socket.EAI_NONAME else None
    except (OSError, UnicodeError):                              # also a name that is none
        return None


def names_work():
    """Whether the name service answers at all. Only then does its silence on an address count against the address, whose
    holder can make it silent."""
    try:
        return bool(socket.getaddrinfo("shadowserver.org", None))
    except OSError:
        return False


class Damaged(Exception):
    """The file of the memory cannot be read: never taken for an empty one."""


class Memory:
    """What is remembered, in one file of the data folder. Every change is written before it counts."""

    def __init__(self, folder, exists, signed_in, scanner=shadowserver, works=names_work):
        self.path, self.locks = os.path.join(folder, STORE), os.path.join(folder, LOCKS)
        self.exists, self.signed_in, self.scanner, self.works = exists, signed_in, scanner, works
        self.lock = threading.RLock()                            # never held while the name service is asked

    def read(self):
        """The memory; an empty one when there is none yet."""
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError:
            return {"upto": 0, "by": {}, "exceptions": []}
        except ValueError as e:
            raise Damaged("the memory of visitors is damaged") from e
        if not (isinstance(d, dict) and isinstance(d.get("by"), dict) and isinstance(d.get("exceptions"), list)):
            raise Damaged("the memory of visitors is damaged")
        return d

    def _write(self, d, now):
        d["wrote"] = now
        write_json(self.path, d)
        rows = [f"{k} {int(r['until'])}" for k, r in sorted(d["by"].items()) if self.locked(r, now)]
        tmp = f"{self.locks}.{os.getpid()}.tmp"
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="ascii") as f:
            f.write("".join(r + "\n" for r in rows))
        os.replace(tmp, self.locks)

    def _behind(self):
        """True when the list of locks is not that of the memory: it is written second, and that can fail."""
        try:
            return os.stat(self.locks).st_mtime_ns < os.stat(self.path).st_mtime_ns
        except FileNotFoundError:
            return os.path.exists(self.path)

    @staticmethod
    def locked(r, now):
        return r["state"] == "good" or (r["state"] == "time" and r["until"] > now)

    @staticmethod
    def excepted(k, d):
        """The exception that covers this address, or None."""
        mine = ipaddress.ip_network(k)
        for x in d["exceptions"]:
            n = ipaddress.ip_network(x["net"])
            if n.version == mine.version and (mine.subnet_of(n) or n.subnet_of(mine)):
                return x
        return None

    def spared(self, k, d, known):
        """Why no rule may lock this address, as far as this server knows by itself; "" when it may."""
        ip = k.split("/", 1)[0]
        if not public(ip):
            return "not a public address"
        if x := self.excepted(k, d):
            return f"exception: {x['note'] or x['net']}"
        if k in known:
            return "somebody signed in from it"
        return ""

    def _ask(self, ips):
        """{address: True | False | None} for those the name service answered within WAIT seconds; None for silence that counts.
        An address without an entry is asked again next round, and that does not count."""
        got = {}

        def ask(what, f, *a):
            got[what] = f(*a)
        threads = [threading.Thread(target=ask, args=("", self.works), daemon=True)]
        threads += [threading.Thread(target=ask, args=(ip, self.scanner, ip), daemon=True) for ip in ips]
        for t in threads:
            t.start()
        end = time.monotonic() + WAIT
        for t in threads:
            t.join(max(0, end - time.monotonic()))
        said = dict(got)
        silent = {ip: None for ip in ips if said.get(ip) is None} if said.get("") else {}
        return {**{ip: v for ip, v in said.items() if ip and v is not None}, **silent}

    def learn(self, entries, read_at, now=None):
        """Take in the lines since the last round and judge every address that showed something new. read_at: when the log
        was read; what came later is not among the entries. Returns the new locks."""
        now = time.time() if now is None else now
        with self.lock:
            d = self.read()
            since, upto = d["upto"], read_at - SETTLED
            touched = set()
            for e in sorted(entries):
                if not since < e[0] <= upto or not (s := sign(e, self.exists)):
                    continue
                k = key(e[1])
                r = d["by"].setdefault(k, {"last": e[0], "signs": {}, "state": "watch", "until": 0, "step": 0, "why": [], "spared": ""})
                x = r["signs"].setdefault(s[0], {"n": 0, "what": []})
                x["n"] += 1
                if s[1] not in x["what"] and len(x["what"]) < NAMES:
                    x["what"].append(s[1])
                r["last"], r["ip"] = e[0], e[1]
                touched.add(k)
            waiting = touched | {k for k, r in d["by"].items() if r.get("ask")}
            known = {key(ip) for ip in self.signed_in(now - KEEP) if ip} if waiting else set()
            opened = self._pages(entries, {k: r["signs"] for k, r in d["by"].items()})
            for k in waiting:
                self._judge(k, d["by"][k], d, known, now)
            d["upto"] = max(since, upto)
            ended = any(r["state"] == "time" and d.get("wrote", 0) < r["until"] <= now for r in d["by"].values())
            ended = ended or bool(d.get("full") and not waiting and d.pop("full"))      # nobody waits for room any more
            if self._forget(d, now) or waiting or opened or ended or self._behind():      # a quiet minute writes nothing
                self._write(d, now)
            todo = sorted((k for k, r in d["by"].items() if r.get("ask")), key=lambda k: -d["by"][k].get("silent", 0))[:LOOKUPS]
            ips = {k: d["by"][k]["ip"] for k in todo}
            kept = {k: d["by"][k]["name"][1] for k in todo if (n := d["by"][k].get("name")) and n[0] == ips[k] and n[2] > now - NAME_KEPT}
        if not todo:
            return []
        said = self._ask([ip for k, ip in ips.items() if k not in kept])
        with self.lock:
            d = self.read()
            new = self._settle(d, {k: kept.get(k, said.get(ip, "")) for k, ip in ips.items()}, ips, known, now)
            self._write(d, now)
        return new

    def _pages(self, entries, signs):
        """Notes who opened a page, in all of the log that is there; from the first connection that MANY counts, for the
        page's line can leave the log before the last one comes. True when somebody new did."""
        ask = {k: s for k, s in signs.items() if "page" not in s and ("number" in s or "plain" in s)}
        for _t, ip, _method, path, status in entries if ask else ():
            if 0 < status < 400 and (k := key(ip)) in ask and self.exists(path) and not visitors.no_page(path):
                ask[k]["page"] = {"n": 1, "what": []}
        return any("page" in s for s in ask.values())

    def _judge(self, k, r, d, known, now):
        """What the rules say of one address, short of the question whose scanner it is ("ask")."""
        what, why = judge(r["signs"])
        r.pop("ask", None)
        if r["state"] == "good":                                 # stays until a person unlocks it
            return
        if what == "watch":
            if not self.locked(r, now):                          # a page opened meanwhile: the lock runs on, with its own reason
                r["why"] = why
            return
        r["spared"] = self.spared(k, d, known)
        if r["spared"]:
            r.update(state="watch", why=why, until=0)
        else:
            r["ask"] = True

    def _settle(self, d, answers, ips, known, now):
        """Locks those that are nobody's we know, within the limits. answers: True, False, None (silent) or "" (not to be counted).
        Meanwhile a person may have unlocked one or added an exception: then "ask" is gone. Returns the new locks."""
        new, locks = [], sum(self.locked(r, now) for r in d["by"].values())
        d.pop("full", None)
        for k, theirs in answers.items():
            r = d["by"].get(k)
            if not r or not r.get("ask") or theirs == "":
                continue
            if theirs is None:
                r["silent"] = r.get("silent", 0) + 1
                if r["silent"] < SILENT:
                    continue
            r["name"] = [ips[k], bool(theirs), now]
            r.pop("silent", None)
            if theirs:
                r.pop("ask")
                r.update(state="watch", why=judge(r["signs"])[1], until=0, spared="a scanner of Shadowserver")
                continue
            if not self.locked(r, now) and locks >= LOCKS_MOST:
                d["full"] = True
                continue                                         # waits: locked when there is room
            self._judge(k, r, d, known, now)
            if r.pop("ask", None) and self._lock(r, now):
                new.append(k)
                locks += 1
        return new

    def _lock(self, r, now):
        """True for a new lock, False for one that goes on."""
        what, why = judge(r["signs"])
        was = self.locked(r, now)
        if what == "good":
            r.update(state="good", until=0, why=why)
        else:
            r["step"] = r["step"] if was else min(r["step"] + 1, len(STEPS))
            r.update(state="time", until=now + STEPS[r["step"] - 1], why=why)
        return not was

    @staticmethod
    def _forget(d, now):
        """True when somebody was forgotten."""
        by, before = d["by"], len(d["by"])
        for k in [k for k, r in by.items() if r["state"] != "good" and r["last"] < now - KEEP and r["until"] < now]:
            del by[k]
        watched = sorted((k for k, r in by.items() if not Memory.locked(r, now)), key=lambda k: ("ask" in by[k], by[k]["last"]))      # who waits for a lock goes last
        for k in watched[:max(0, len(by) - MOST)]:
            del by[k]
        return len(by) < before

    def unlock(self, k, now=None):
        """A person takes a lock away. What was seen before no longer counts; a new sign does. False: nothing was locked."""
        now = time.time() if now is None else now
        with self.lock:
            d = self.read()
            r = d["by"].get(k)
            if not r or not self.locked(r, now):
                return False
            r.update(state="watch", until=0, signs={w: s for w, s in r["signs"].items() if w == "page"}, why=[], spared="", step=0)
            r.pop("ask", None)
            r.pop("silent", None)
            self._write(d, now)
            return True

    def add_exception(self, text, note, now=None):
        """An address or range that may scan. Locks inside it are taken away. Returns (the range, how many locks ended)."""
        now, net = time.time() if now is None else now, network(text)
        with self.lock:
            d = self.read()
            if any(x["net"] == net for x in d["exceptions"]):
                raise ValueError(NOT_ADDED[2])
            if len(d["exceptions"]) >= EXCEPTIONS:
                raise ValueError(NOT_ADDED[3])
            d["exceptions"].append({"net": net, "at": now,
                                    "note": "".join(c for c in note if c.isprintable()).strip()[:80]})      # an administrator's words: no control or direction signs
            ended = 0
            for k, r in d["by"].items():
                if self.excepted(k, d):
                    ended += self.locked(r, now)
                    r.update(state="watch", until=0, spared=self.spared(k, d, set()))
                    r.pop("ask", None)
            self._write(d, now)
            return net, ended

    def remove_exception(self, net, now=None):
        now = time.time() if now is None else now
        with self.lock:
            d = self.read()
            left = [x for x in d["exceptions"] if x["net"] != net]
            if len(left) == len(d["exceptions"]):
                return False
            d["exceptions"] = left
            for k, r in d["by"].items():
                if r["spared"].startswith("exception:"):         # another one may still cover it
                    r["spared"] = self.spared(k, d, set())
            self._write(d, now)
            return True


def shown(d, now):
    """The memory as the pages show it: every locked one, for each has its Unlock, then the newest up to ROWS_MAX."""
    by = sorted(d["by"].items(), key=lambda x: (Memory.locked(x[1], now), x[1]["last"]), reverse=True)
    locked = sum(Memory.locked(r, now) for _k, r in by)
    rows = [{"key": k, "state": r["state"] if Memory.locked(r, now) else "watch", "until": visitors.when(r["until"]) if r["until"] > now else "",
             "why": [f"{WORDS[w]} ({r['signs'][w]['n']})" for w in r["why"] if w in r["signs"]], "spared": r["spared"],
             "last": visitors.when(r["last"])} for k, r in by[:max(visitors.ROWS_MAX, locked)]]
    return {"rows": rows, "addresses": len(by), "locked": locked, "full": LOCKS_MOST if d.get("full") else 0,
            "exceptions": [{"net": x["net"], "note": x["note"], "at": visitors.when(x["at"])} for x in d["exceptions"]]}


def install(app, ctx):
    """ctx: has_perm, audit, csrf_ok, fresh, throttle, host_ref, public_demo, data_dir, serving, logger, and of visitors.install
    visitors, signed_in, refused.
    GET  /api/audit/visitors/memory      permission 'audit'
    POST /api/admin/visitors/unlock      {key}                     permission 'settings', a recent sign-in
    POST /api/admin/visitors/exceptions  {add, note} or {remove}   the same
    The Audit portal itself only reads (its check LG-05), so the changes are administrators' routes."""
    hp, audit, seen = ctx["has_perm"], ctx["audit"], ctx["visitors"]
    mem = Memory(ctx["data_dir"], seen.exists, ctx["signed_in"])

    @app.errorhandler(Damaged)
    def damaged(_e):
        return jsonify(error="What is remembered about visitors cannot be read: its file is damaged. Restore data/visitor_memory.json from a backup."), 500

    def change():
        """The body of a change, after every check; ends the request itself otherwise."""
        if not hp("settings"):
            abort(make_response(jsonify(error="Only administrators change locks and exceptions (the 'settings' permission)."), 403))
        if ctx["public_demo"]():
            abort(make_response(jsonify(error="Nothing is changed in demo mode."), 403))
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            abort(403)
        if not ctx["fresh"]():
            abort(make_response(jsonify(error=lockouts.old_session(ctx.get("throttle"), request.remote_addr or ""), reauth=True), 403))
        body = reqjson.parsed()
        if not isinstance(body, dict):
            abort(make_response(jsonify(error="Nothing was sent."), 400))
        return body

    def who():
        return (getattr(g, "user", None) or {}).get("user", "")

    @app.route("/api/audit/visitors/memory")
    def api_audit_visitors_memory():
        if (no := ctx["refused"]()) is not None:
            return no
        return jsonify(shown(mem.read(), time.time()))

    @app.route("/api/admin/visitors/unlock", methods=["POST"])
    def api_admin_visitors_unlock():
        k = str(change().get("key", ""))
        if not mem.unlock(k):
            return jsonify(error="That address is not locked."), 404
        audit.add("visitor_unlocked", user=who(), target="Audit portal, Visitors", detail=f"host {ctx['host_ref'](k.split('/', 1)[0])}")
        return jsonify(ok=True)

    @app.route("/api/admin/visitors/exceptions", methods=["POST"])
    def api_admin_visitors_exceptions():
        body = change()
        if "remove" in body:
            if not mem.remove_exception(str(body["remove"])):
                return jsonify(error="That exception is not on the list."), 404
            audit.add("visitor_exception_removed", user=who(), target="Audit portal, Visitors", detail="one address or range")
            return jsonify(ok=True)
        try:
            net, ended = mem.add_exception(body.get("add", ""), str(body.get("note", "")))
        except ValueError as e:
            return jsonify(error=next((w for w in NOT_ADDED if w == str(e)), NOT_ADDED[0])), 400     # our own words, never an error's
        size = ipaddress.ip_network(net).num_addresses
        audit.add("visitor_exception_added", user=who(), target="Audit portal, Visitors",
                  detail=f"{'one address' if size == 1 else 'a range'}; {ended} locks ended")
        return jsonify(ok=True, ended=ended)

    untold = {"locks": 0, "full": False, "at": -TOLD}

    def round_():
        got = seen.read()
        if got["state"] != "ok":
            return
        untold["locks"] += len(mem.learn([e for es in got["by"].values() for e in es], got["t"]))
        full = bool(mem.read().get("full"))
        if full and not untold["full"]:
            audit.add("visitor_locks_full", user="", target="Audit portal, Visitors", detail=f"{LOCKS_MOST} locks: nobody new is locked until some end")
        untold["full"] = full
        if untold["locks"] and time.monotonic() - untold["at"] >= TOLD:      # a steady scan is one entry an hour, not one a minute
            audit.add("visitor_locked", user="", target="Audit portal, Visitors", detail=f"{untold['locks']} by rule")
            untold.update(locks=0, at=time.monotonic())

    def loop():
        while True:
            try:
                round_()
            except Exception:                                    # the next round tries again; the page shows the last memory
                ctx["logger"].exception("the memory of visitors could not be brought up to date")
            time.sleep(EVERY)

    if ctx["serving"]:
        threading.Thread(target=loop, daemon=True, name="visitor-memory").start()
    return {"memory": mem, "round": round_}
