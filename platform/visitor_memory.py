# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, Access locks -> Visitors: the memory of how visitors behave (the user, 2026-12-28). visitors.py reads Caddy's log; this
module remembers, per address, which signs it showed and when, and judges them by the rules below.

It locks nobody itself: it writes the addresses to lock into LOCKS, and the door (deploy/door.py), which the server's
administrator may set up, closes the website to them. Without it the page says who would be locked.

Never locked by a rule: an address somebody signed in from, one that is not public, an exception of an administrator, and a
scanner of Shadowserver (its name ends in shadowserver.org and leads back to the same address; asked only before a lock).
IPv6 is remembered by its /64: one customer owns all of it."""
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
from urllib.parse import unquote

from flask import abort, g, jsonify, make_response, request

import lockouts
import reqjson
import visitors
from abuse_gate import STEPS as FLOOD_STEPS      # a lock for too many requests alone: shorter, for many people can share an address
from findings import write_json

STORE, LOCKS = "visitor_memory.json", "visitor_locks.txt"
DAY = 86400
KEEP = 30 * DAY                              # a watched address is forgotten this long after its last sign
STEPS = (DAY, 7 * DAY, 30 * DAY)             # a lock for a time, longer each time
MOST, NAMES, EXCEPTIONS = 5000, 20, 200      # MOST: watched addresses, beside the locks
LOCKS_MOST = 20_000                          # locks in all, as the door's MOST: then a new one takes the place of the one that was quiet longest, and it is said
LOOKUPS, WAIT, SILENT = 50, 5, 5             # names asked for in one round, so the most new locks of it; seconds for all of them; rounds without an answer, then the rule goes on
NAME_KEPT = DAY                              # an answer of the name service serves this long
TOLD = 3600                                  # seconds between two audit entries on new locks
EVERY = 60                                   # seconds between two rounds
SETTLED = 5                                  # seconds: a line this close to the reading is left for the next round
FILES_LOCK = 3                               # different files of other systems
PAGES_LOCK, PAGES_WITHIN = 3, DAY            # different pages that do not exist (the user, 2026-12-29), or that do but not without signing in (2026-12-31),
                                             # asked for by a program within this time: for good. Counted together: a lock must not tell the two apart
PAGES = ("file", "missing", "closed")        # the signs that count for it
# what everybody may ask for without signing in: "/" and auth.PUBLIC_PATHS (tests/check_visitor_memory.py compares them)
OPEN = frozenset(("/", "/login", "/login/passkey-options", "/register", "/forgot", "/logout", "/healthz", "/favicon.ico"))
# One request is enough for these names, in any folder, when a program asked by itself (alone(); the user, 2026-12-29): "env" for good, the
# others for a time. Only names that Looking Glass never had, no browser asks for by itself and nobody types by mistake
AT_ONCE = {kind: re.compile(r"(?:^|/)(?:" + "|".join(names) + (r")(?:/|$)" if kind == "breakin" else r")/*$"), re.I | re.A) for kind, names in {
    "env": (                                 # an application's settings with its passwords, and its copies; not the empty samples
        r"\.env\d*(?!\.(?:example|sample|template|dist)/*$)(?:[._~-][\w.~-]*)?",),
    "secret": (                              # other files that hold passwords or keys, or often do
        r"(?:runtime-|firebase-)?config\.json|env\.json",      # the settings of web applications
        r"\.git/config|\.git-credentials",   # Git: the address of the source, often with a password; stored passwords
        r"\.aws/credentials",                # Amazon's keys
        r"\.ssh/id_(?:rsa|dsa|ecdsa|ed25519)",      # private keys
        r"\.htpasswd",                       # Apache's and nginx's accounts
        r"\.npmrc|\.pypirc",                 # the keys of npm and PyPI
        r"\.netrc",                          # curl's and ftp's passwords
        r"\.?wp-config(?!-sample)[._-][\w.~-]+"),      # WordPress: the database's password, and its copies
    "breakin": (                             # entry pages of other systems that programs look for to break in
        r"wp-login\.php|wp-admin|xmlrpc\.php",      # WordPress
        r"phpmyadmin|pma",                   # phpMyAdmin
        r"cgi-bin",                          # programs of old web servers and routers
        r"actuator",                         # Spring Boot
        r"vendor/phpunit",                   # PHPUnit, left on a website
        r"boaform|goform|hnap1",             # home routers
        r"manager/html",                     # Apache Tomcat
        r"_ignition",                        # Laravel
        r"setupwizard\.aspx",                # ConnectWise ScreenConnect
        r"webinterface",                     # CrushFTP
        r"tmui")}.items()}                   # F5 BIG-IP
GOOD = frozenset(("env", *PAGES))             # "hit" of these is for good: "env" of AT_ONCE, the others of PAGES_LOCK
# Mail programs, calendars and phones look for their own server under any name: no sign for PAGES_LOCK
ASKED_BY_PROGRAMS = re.compile(r"/(?:autodiscover|microsoft-server-activesync|owa|ews|mapi|principals|caldav|carddav|dav)(?:/|$)|/autodiscover\.", re.I)
# Who may fetch a picture for a page or a mail without saying so: mail and office programs, apps on phones, and browsers from before the
# makers sent Sec-Fetch-Site (Chrome 76, Firefox 90, Safari 16.4). A newer browser that does not send it is none
MAIL_OR_APP = re.compile(r"ms-?office|microsoft office|outlook|thunderbird|lotus|cfnetwork|dalvik|okhttp", re.I)
BROWSER = re.compile(r"msie |trident/|presto/|opera|applewebkit|gecko/", re.I)
SAYS_FROM = {"Chrome": 80, "Firefox": 90, "Version": 17}      # "Version" is Safari's
MANY = 5                                     # connections by number or in plain HTTP from an address that never opened a page (the user, 2026-12-28)
# Shadowserver's own networks (ARIN and RIPE, 2026-12-28): here the name service's silence does not count (the same list as deploy/door.py)
SCANNERS_FROM = [ipaddress.ip_network(n) for n in (
    "64.62.148.96/30", "64.62.156.0/24", "64.62.195.136/30", "64.62.195.152/29", "64.62.197.0/24", "64.62.200.232/29", "64.62.202.96/27",
    "64.71.131.152/29", "64.71.137.248/29", "64.71.138.160/29", "64.71.145.204/30", "64.71.153.68/30", "64.71.165.224/29", "64.71.166.48/29",
    "64.71.188.176/29", "65.49.1.0/24", "65.49.20.64/26", "65.49.51.32/27", "66.160.133.128/29", "66.220.2.184/30", "66.220.6.192/27",
    "66.220.10.136/30", "66.220.11.96/29", "66.220.13.248/30", "66.220.23.112/29", "72.52.106.100/30", "72.52.116.48/29", "74.82.47.0/26",
    "162.249.64.0/22", "162.249.68.0/22", "184.105.76.248/29", "184.105.139.64/26", "184.105.143.128/26", "184.105.184.208/29",
    "184.105.192.0/29", "184.105.237.192/26", "184.105.247.160/29", "184.105.247.192/26", "199.165.159.0/24", "216.218.135.112/29",
    "216.218.135.208/29", "216.218.185.160/29", "216.218.196.12/30", "216.218.206.64/26", "216.218.207.16/29", "216.218.208.112/29",
    "216.218.214.208/29", "216.218.224.88/29", "216.218.229.0/27", "216.218.244.248/30", "2001:470:1:1ad::/64", "2001:470:1:332::/64",
    "2001:470:1:456::/64", "2001:470:1:89::/64", "2001:470:1:c11::/64", "2001:470:1:c84::/64", "2001:470:1:fb4::/64", "2001:470:1:fb5::/64",
    "2001:470:2cc::/48", "2001:470:3f6::/48", "2620:24:c040::/44", "2a02:1668:1034::/48")]
DOOR, DOOR_LATE = "/run/lg-door/status.json", 180      # what the door on the server says of itself (deploy/door.py); seconds until it counts as not running
# Judged and shown, but no reason to lock yet: kind: how many different ones would be one
NOT_YET = {"nottls": 1, "broken": 1, "greeting": 1, "badname": 1, "suites": 3}
STEPS_DOWN = frozenset(("[302 301]", "[301]", "[]"))      # what an old browser offers when it tries again with less each time
SENT_TO_SIGNIN = 302                         # the one answer for who is not signed in (page_asked.py)
NEW_MOST, NEW_EACH = 50, 3                   # shapes of new kinds in all, and from one address in a day; the rest is counted
WORDS = {**{k: visitors.TLS_KINDS[k][1] for k in ("dead", "old", "number", "plain", *NOT_YET)}, "env": "asked for an application's file of passwords",
         "secret": "asked for a file that holds passwords or keys", "breakin": "asked for a page that attackers look for", "file": "asked for files of other systems",
         "missing": "asked for pages that do not exist", "closed": "asked for pages without signing in", "refused": "was refused", "flood": "kept asking after it was slowed down"}
# the same kinds as the lists of LG Activity name them
LOCK_WORDS = {"dead": "Obsolete protocols only", "old": "Outdated TLS version", "number": "Connection by IP address, not by name", "plain": "Plain HTTP on the HTTPS port",
              "nottls": "Non-TLS traffic", "broken": "Non-browser protocol behaviour", "greeting": "Protocol changed after negotiation", "badname": "Invalid server name",
              "suites": "No shared cipher", "env": "Password file probing", "secret": "Credential file probing", "breakin": "Known attack target probing",
              "file": "Foreign resource probing", "missing": "Requests for resources not found", "closed": "Pages requested without signing in", "refused": "Repeatedly refused",
              "flood": "Exceeded rate limit repeatedly"}
REASONS = sorted(((k, w) for k, w in LOCK_WORDS.items() if k not in NOT_YET), key=lambda x: x[1])      # what can be a lock's reason
PAGE, FIND_MOST = 50, 80                     # locked visitors on one page, so the most one press unlocks; signs of a search
NO_RANGE = "This is not a network range. Write it like 198.51.100.0/24."


def key(ip):
    """The address, or for IPv6 its /64."""
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network((a, 64), strict=False)) if a.version == 6 else str(a)


def is_key(k):
    """Whether this is an address as the memory writes it: one of IPv4, or the /64 of IPv6."""
    try:
        return isinstance(k, str) and k == key(k.split("/", 1)[0])
    except ValueError:
        return False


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
    """(kind, what exactly) of one line of the log, or None. A kind is a word of WORDS; "new" with its shape is no sign."""
    path, status = e[3], e[4]
    if status == visitors.SLOWED:
        return None
    kind = visitors.kind(e, exists)
    if kind == "refused":
        return kind, str(status)
    if kind in ("file", "missing"):
        return kind, visitors.cut(path)
    if kind == "page" and status == SENT_TO_SIGNIN and path not in OPEN and not path.startswith("/static/") and not visitors.no_page(path):
        return "closed", visitors.cut(path)
    return _tls_sign(path) if kind == "tls" else None


def looked_for(path):
    """The kind of AT_ONCE this path belongs to, or "". Also written with percent signs, once or twice."""
    path = unquote(unquote(path)).split("?", 1)[0].replace("\\", "/")
    return next((kind for kind, names in AT_ONCE.items() if names.search(path)), "")


def may_be_quiet(ua):
    """Whether a program with this name may fetch what a page or a mail names without saying that it was led there."""
    if MAIL_OR_APP.search(ua):
        return True
    return bool(BROWSER.search(ua)) and not any(int(v) >= SAYS_FROM[n] for n, v in re.findall(r"(Chrome|Firefox|Version)/(\d{1,4})", ua))


def alone(e):
    """True when a program asked by itself, as far as the log tells. Anybody can put a picture into a mail or a website that points here:
    whoever opens it must not be locked for it. So False when the browser said that it was led here or that a person opened the address, for who
    may be quiet about it, and for a line without Caddy's word (settings of an earlier release, another proxy)."""
    return getattr(e, "came", "") == "alone" and not may_be_quiet(e.ua)


def _tls_sign(reason):
    kind, numbers = visitors.tls_kind(reason)
    if kind == "new":
        return kind, visitors.tls_shape(reason)
    if kind == "old":
        return kind, f"[{numbers}]"
    return (kind, numbers) if kind in WORDS else None


def judge(signs):
    """("good" | "time" | "watch", the kinds that decided). signs: {kind: {"n": how often, "what": [different ones]}}; the kind
    "page" is no sign: this address opened a page."""
    n = {k: signs[k]["n"] if k in signs else 0 for k in WORDS}
    kinds = {k: len(signs[k]["what"]) if k in signs else 0 for k in WORDS}
    many = kinds["missing"] + kinds["closed"] >= visitors.MISSING      # together, as for PAGES_LOCK: a lock must not tell which pages are real
    if n["dead"]:
        return "good", ["dead"]
    if kinds["old"] >= (2 if n["number"] else 3) and not STEPS_DOWN.issuperset(signs["old"]["what"]):
        return "good", [k for k in ("old", "number") if n[k]]
    if kinds["old"] >= 2:                        # an old browser may try again: for a time only
        return "time", ["old"]
    if kinds["file"] >= FILES_LOCK:
        return "time", ["file"]
    if n["file"] and (n["number"] or n["old"] or many):
        return "time", [k for k in ("file", "number", "old", "missing", "closed") if n[k]]
    if many and n["refused"] >= visitors.REFUSED:
        return "time", [k for k in ("missing", "closed", "refused") if n[k]]
    if n["number"] + n["plain"] >= MANY and "page" not in signs:
        return "time", [k for k in ("number", "plain") if n[k]]
    return "watch", [k for k in WORDS if n[k]]


def would(signs):
    """The kinds of NOT_YET that would lock this address if they counted; none where it opened a page."""
    if "page" in signs or "opened" in signs:
        return []
    return [k for k, most in NOT_YET.items() if k in signs and len(signs[k]["what"]) >= most]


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


def from_there(ip):
    return any(ipaddress.ip_address(ip) in n for n in SCANNERS_FROM)


def names_work():
    """Whether the name service answers at all. Only then does its silence on an address count against the address, whose
    holder can make it silent."""
    try:
        return bool(socket.getaddrinfo("shadowserver.org", None))
    except OSError:
        return False


class Damaged(Exception):
    """The file of the memory cannot be read, or is gone: never taken for an empty one."""


class Memory:
    """What is remembered, in one file of the data folder. Every change is written before it counts."""

    def __init__(self, folder, exists, signed_in, scanner=shadowserver, works=names_work):
        self.path, self.locks = os.path.join(folder, STORE), os.path.join(folder, LOCKS)
        self.exists, self.signed_in, self.scanner, self.works = exists, signed_in, scanner, works
        self.again = (0, 0)                                      # locked for good by the old rule: judged again in the last round, still locked
        self.early = 0                                           # locks that ended to make room, not yet in the audit log
        self.full = False                                        # as the last round left it: the list has no room
        self.lock = threading.RLock()                            # never held while the name service is asked
        self.wrote = None                                        # the times of both files after our last write

    def read(self):
        """The memory; an empty one when there is none yet. Gone while the list still holds locks: Damaged, or the next write would end them all."""
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError as e:
            if os.path.exists(self.locks) and os.path.getsize(self.locks):
                raise Damaged("the memory of visitors is missing") from e
            return {"upto": 0, "by": {}, "exceptions": []}
        except ValueError as e:
            raise Damaged("the memory of visitors is damaged") from e
        if not (isinstance(d, dict) and isinstance(d.get("by"), dict) and isinstance(d.get("exceptions"), list)):
            raise Damaged("the memory of visitors is damaged")
        return d

    def _write(self, d, now):
        d["wrote"] = now
        write_json(self.path, d, None)
        rows = [f"{k} {int(r['until'])}" + (f" {r['ip']}" if "/" in k else "") for k, r in sorted(d["by"].items()) if self.locked(r, now)]
        tmp = f"{self.locks}.{os.getpid()}.tmp"
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="ascii") as f:
            f.write("".join(r + "\n" for r in rows))
        os.replace(tmp, self.locks)
        self.wrote = self._times()

    def _times(self):
        return [os.stat(p).st_mtime_ns if os.path.exists(p) else None for p in (self.path, self.locks)]

    def _behind(self):
        """True when the list of locks may not be that of the memory: it is written second, and that can fail; or one of them was put
        back from a backup, whatever its time says. So also once after a start."""
        now = self._times()
        return now[0] is not None and now != self.wrote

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

    def learn(self, entries, read_at, now=None, floods=()):
        """Take in the lines since the last round and judge every address that showed something new. read_at: when the log
        was read; what came later is not among the entries. floods: addresses that went on after they were slowed down
        (abuse_gate.Gate.take). Returns the new locks."""
        now = time.time() if now is None else now
        with self.lock:
            d = self.read()
            known = self._bring(d, entries, read_at, floods, now)
            todo = sorted((k for k, r in d["by"].items() if r.get("ask")),
                          key=lambda k: (from_there(d["by"][k]["ip"]), -d["by"][k].get("silent", 0)))[:LOOKUPS]      # those whose silence has no end go last
            ips = {k: d["by"][k]["ip"] for k in todo}
            kept = {k: d["by"][k]["name"][1] for k in todo if (n := d["by"][k].get("name")) and n[0] == ips[k] and n[2] > now - NAME_KEPT}
            self.full = bool(d.get("full"))
        if not todo:
            return []
        said = self._ask([ip for k, ip in ips.items() if k not in kept])
        with self.lock:
            d = self.read()
            new = self._settle(d, {k: kept.get(k, said.get(ip, "")) for k, ip in ips.items()}, ips, known, now)
            self._write(d, now)
            self.full = bool(d.get("full"))
        return new

    def _bring(self, d, entries, read_at, floods, now):
        """The first half of a round: the new signs, and what the rules say of them. Returns the addresses somebody signed in from."""
        since, upto = d["upto"], read_at - SETTLED
        # _old_counts and _wrong put right what v2026.12.28 and older wrote: they may go after v2026.12.30, the first release that has them
        self._old_counts(d)
        wrong = self._wrong(d)
        touched, shown_only, news = self._take(d, [e for e in entries if since < e[0] <= upto])
        waiting = touched | self._flooded(d, floods, now) | {k for k, r in d["by"].items() if r.get("ask")}
        known = {key(ip) for ip in self.signed_in(now - KEEP) if ip} if waiting or shown_only or wrong else set()
        opened = self._pages(entries, {k: r["signs"] for k, r in d["by"].items()})
        for k in wrong:
            self._again(k, d["by"][k], d, known)
        self.again = len(wrong), sum(self.locked(d["by"][k], now) for k in wrong)
        for k in shown_only:
            self._note(k, d["by"][k], known, now)
        for k in waiting:
            self._judge(k, d["by"][k], d, known, now)
        d["upto"] = max(since, upto)
        ended = any(r["state"] == "time" and d.get("wrote", 0) < r["until"] <= now for r in d["by"].values())
        ended = ended or bool(d.get("full") and sum(self.locked(r, now) for r in d["by"].values()) < LOCKS_MOST and d.pop("full"))      # there is room again
        if self._forget(d, now) or waiting or shown_only or news or opened or wrong or ended or self._behind():      # a quiet minute writes nothing
            self._write(d, now)
        return known

    @staticmethod
    def _wrong(d):
        """Those a release before this one locked for good as an old browser, where the rule of today does not."""
        found = []
        for k, r in d["by"].items():
            if r["state"] == "good" and "old" in r["why"] and "old" in r["signs"]:
                old = r["signs"]["old"]
                old["what"] = sorted({f"[{visitors.listed(w.strip('[]'))}]" for w in old["what"]})      # as sign() writes a list today
                if judge(r["signs"])[0] != "good":
                    found.append(k)
        return found

    def _again(self, k, r, d, known):
        """The first lock for a time, counted from its last sign, as today's rule would have given it; none for who is never locked."""
        what, why = judge(r["signs"])
        r.update(state="watch", until=0, why=why, spared=self.spared(k, d, known))
        if what == "time" and not r["spared"]:
            r.update(state="time", step=1, until=r["last"] + STEPS[0])

    def _flooded(self, d, floods, now):
        """Notes who went on after being slowed down; who is locked already stays as he is. Returns their keys, to judge."""
        found = set()
        for ip, _seconds in floods:                              # the steps are counted here: they outlast a restart
            try:
                a = ipaddress.ip_address(ip.split("%", 1)[0])
            except ValueError:
                continue
            ip = str(getattr(a, "ipv4_mapped", None) or a)
            k = key(ip)
            r = d["by"].setdefault(k, self._new(now))
            r["signs"].setdefault("flood", {"n": 0, "what": []})["n"] += 1
            r["last"], r["ip"] = now, ip
            if not self.locked(r, now):
                r["flood"] = True
                found.add(k)
        return found

    @staticmethod
    def _new(t):
        return {"last": t, "signs": {}, "state": "watch", "until": 0, "step": 0, "why": [], "spared": ""}

    @staticmethod
    def _verdict(r):
        """judge(), and what counts once, when it comes, never again beside a later sign, for an address can have another holder by then: "hit"
        (AT_ONCE, PAGES_LOCK), and "flood" where nothing else locks."""
        what, why = judge(r["signs"])
        hit = r.get("hit")
        if hit and what != "good" and GOOD.issuperset(hit):
            return "good", hit
        if what != "watch":
            return what, why
        return ("time", hit) if hit else ("flood", ["flood"]) if r.get("flood") else (what, why)

    def _once(self, e):
        """The kind of AT_ONCE that this line alone is a lock for, or "". Whatever the answer was: the name is enough. 404: not even a page of ours
        with a part that can be anything has it."""
        kind = looked_for(e[3]) if e[4] and alone(e) else ""
        return kind if kind and (e[4] == 404 or not self.exists(e[3])) else ""

    @staticmethod
    def _hit(r, kinds):
        if not r.get("hit") or not GOOD.issuperset(r["hit"]) or kinds == ["env"]:      # the strongest one stays
            r["hit"] = kinds

    def _late(self, r, e):
        """Notes a page of PAGES, asked for by a program: PAGES_LOCK different ones within PAGES_WITHIN are a lock for good."""
        late = r["late"] = {p: t for p, t in r.get("late", {}).items() if t > e[0] - PAGES_WITHIN}
        late[visitors.cut(e[3])] = e[0]
        if len(late) > NAMES:
            del late[min(late, key=late.get)]
        if len(late) >= PAGES_LOCK:
            self._hit(r, [k for k in PAGES if k in r["signs"]])

    @staticmethod
    def _old_counts(d):
        """A release before this one counted an answer 429 as a refusal: those counts go, once."""
        for r in d["by"].values():
            if str(visitors.SLOWED) in r["signs"].get("refused", {}).get("what", ()):
                del r["signs"]["refused"]

    def _take(self, d, entries):
        """Adds the signs of these lines. Returns the addresses to judge, those with a sign of NOT_YET, and whether a new kind came."""
        touched, shown_only, news = set(), set(), False
        for e in sorted(entries, key=lambda e: e[0]):
            s, once = sign(e, self.exists), self._once(e)
            if not s and not once:
                continue
            k = key(e[1])
            if s and s[0] == "new":
                self._new_kind(d, s[1], k, e[0])
                news = True
                continue
            r = d["by"].setdefault(k, self._new(e[0]))
            if s:
                self._add(r, *s)
            if once:
                self._add(r, once, visitors.cut(e[3]))
                self._hit(r, [once])
            elif s[0] in PAGES and alone(e) and not ASKED_BY_PROGRAMS.match(e[3]):
                self._late(r, e)
            r["last"], r["ip"] = e[0], e[1]
            (shown_only if s and s[0] in NOT_YET else touched).add(k)
        return touched, shown_only, news

    @staticmethod
    def _add(r, kind, what):
        x = r["signs"].setdefault(kind, {"n": 0, "what": []})
        x["n"] += 1
        if what not in x["what"] and len(x["what"]) < NAMES:
            x["what"].append(what)

    @staticmethod
    def _new_kind(d, shape, k, t):
        """Counts a reason that is not in the table, by its shape, apart from the addresses: it is judged by nobody but a person."""
        kinds = d.setdefault("new", {})
        x = kinds.get(shape)
        if not x:
            if len(kinds) >= NEW_MOST or sum(k in v["from"] and v["first"] > t - DAY for v in kinds.values()) >= NEW_EACH:
                d["new_rest"] = d.get("new_rest", 0) + 1
                return
            x = kinds[shape] = {"n": 0, "first": t, "last": t, "from": {}}
        x["n"] += 1
        x["last"] = t
        if k in x["from"] or len(x["from"]) < NAMES:
            x["from"][k] = t

    def _note(self, k, r, known, now):
        """An address with a sign that is no reason to lock yet: said on the page, and whether somebody signed in from there."""
        r["known"] = k in known
        what, why = judge(r["signs"])
        if what == "watch" and not self.locked(r, now):
            r["why"] = why

    def _pages(self, entries, signs):
        """Notes who opened a page, in all of the log that is there; from the first connection that MANY counts, for the
        page's line can leave the log before the last one comes. "opened" is the same for the signs of NOT_YET, apart, so that
        it changes no rule. True when somebody new did."""
        ask = {}
        for k, s in signs.items():
            word = "page" if "number" in s or "plain" in s else "opened" if any(w in s for w in NOT_YET) else ""
            if word and word not in s:
                ask[k] = s, word
        for e in entries if ask else ():
            if 0 < e[4] < 400 and (k := key(e[1])) in ask and self.exists(e[3]) and not visitors.no_page(e[3]):
                s, word = ask[k]
                s[word] = {"n": 1, "what": []}
        return any(word in s for s, word in ask.values())

    def _judge(self, k, r, d, known, now):
        """What the rules say of one address, short of the question whose scanner it is ("ask")."""
        what, why = self._verdict(r)
        r.pop("ask", None)
        if r["state"] == "good":                                 # stays until a person unlocks it
            return
        if what == "watch":
            if not self.locked(r, now):                          # a page opened meanwhile: the lock runs on, with its own reason
                r["why"] = why
            return
        r["spared"] = self.spared(k, d, known)
        if r["spared"]:
            self._spent(r)
            r.update(state="watch", why=why, until=0)
        else:
            r["ask"] = True

    def _settle(self, d, answers, ips, known, now):
        """Locks those that are nobody's we know. answers: True, False, None (silent) or "" (not to be counted).
        Meanwhile a person may have unlocked one or added an exception: then "ask" is gone. Returns the new locks."""
        new, locks = [], sum(self.locked(r, now) for r in d["by"].values())
        d.pop("full", None)
        for k, theirs in answers.items():
            r = d["by"].get(k)
            if not r or not r.get("ask") or theirs == "":
                continue
            if theirs is None:
                if from_there(ips[k]):
                    continue                                     # asked again until it answers
                r["silent"] = r.get("silent", 0) + 1
                if r["silent"] < SILENT:
                    continue
            r["name"] = [ips[k], bool(theirs), now]
            r.pop("silent", None)
            if theirs:
                r.pop("ask")
                self._spent(r)
                r.update(state="watch", why=judge(r["signs"])[1], until=0, spared="a scanner of Shadowserver")
                continue
            self._judge(k, r, d, known, now)
            if r.pop("ask", None):
                if not self.locked(r, now) and locks >= LOCKS_MOST:
                    quiet = min((x for x in d["by"].values() if self.locked(x, now)), key=lambda x: x["last"])
                    quiet.update(state="watch", until=0)
                    self._spent(quiet)
                    d["early"] = {"n": d.get("early", {"n": 0})["n"] + 1, "at": now}
                    self.early += 1
                    locks -= 1
                if self._lock(r, now):
                    new.append(k)
                    locks += 1
        if locks >= LOCKS_MOST:
            d["full"] = True
        return new

    def _lock(self, r, now):
        """True for a new lock, False for one that goes on."""
        what, why = self._verdict(r)
        was = self.locked(r, now)
        self._spent(r)
        if not was:
            r["since"] = now
        if what == "good":
            r.update(state="good", until=0, why=why)
        else:
            if what == "flood":
                r["flood_step"] = min(r.get("flood_step", 0) + 1, len(FLOOD_STEPS))
                until = now + FLOOD_STEPS[r["flood_step"] - 1]
            else:
                r["step"] = max(1, r["step"]) if was else min(r["step"] + 1, len(STEPS))
                until = now + STEPS[r["step"] - 1]
            if not was or until > r["until"]:                    # a later, smaller sign never makes a lock shorter
                r.update(state="time", until=until, why=why)
        return not was

    @staticmethod
    def _spent(r):
        """What counts once has counted."""
        for w in ("flood", "hit", "late"):
            r.pop(w, None)

    @staticmethod
    def _forget(d, now):
        """True when somebody was forgotten, or a new kind."""
        kinds = d.get("new", {})
        by, before = d["by"], len(d["by"]) + len(kinds)
        for shape in [s for s, x in kinds.items() if x["last"] < now - KEEP]:
            del kinds[shape]
        for x in kinds.values():
            x["from"] = {k: t for k, t in x["from"].items() if t >= now - KEEP}
        for k in [k for k, r in by.items() if r["state"] != "good" and r["last"] < now - KEEP and r["until"] < now]:
            del by[k]
        watched = sorted((k for k, r in by.items() if not Memory.locked(r, now)), key=lambda k: ("ask" in by[k], by[k]["last"]))      # who waits for a lock goes last
        for k in watched[:max(0, len(watched) - MOST)]:
            del by[k]
        return len(by) + len(kinds) < before

    def unlock(self, k, now=None):
        """One address, as unlock_all. False: it was not locked."""
        return bool(self.unlock_all([k], now))

    def unlock_all(self, keys, now=None):
        """A person takes locks away, all in one write. What was seen before no longer counts; a new sign does. Returns those that were locked."""
        now = time.time() if now is None else now
        with self.lock:
            d = self.read()
            done = [k for k in dict.fromkeys(keys) if k in d["by"] and self.locked(d["by"][k], now)]
            for k in done:
                r = d["by"][k]
                r.update(state="watch", until=0, signs={w: s for w, s in r["signs"].items() if w == "page"}, why=[], spared="", step=0)
                self._spent(r)
                for w in ("ask", "silent", "flood_step", "since"):
                    r.pop(w, None)
            if done:
                d.pop("full", None)                              # there is room again
                self._write(d, now)
            return done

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
                    self._spent(r)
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


def door(now, path=DOOR):
    """What the door on this server says of itself, for the pages: {} when it is not set up; late when it no longer looks, or its file is
    damaged: who was shut out may still be."""
    try:
        with open(path, encoding="utf-8") as f:
            d = json.loads(f.read(4096))
        if not 0 <= now - d["at"] < DOOR_LATE:
            return {"late": True, "at": visitors.when(d["at"])}
        ours = os.path.join(os.path.dirname(os.path.abspath(__file__)), "deploy", "door.py")
        newer = False
        if os.path.isfile(ours):
            with open(ours, "rb") as f:
                newer = hashlib.sha256(f.read()).hexdigest() != d["sha256"]
        return {"out": int(d["out"]), "at": visitors.when(d["at"]), "said": str(d["said"]), "newer": newer}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return {"late": True, "at": ""}


def not_yet(d, now):
    """{kind: how many addresses more it would lock} for the signs of NOT_YET, "all": how many addresses. Not counted: who is locked,
    opened a page, or is never locked, as far as that is known without asking the name service."""
    out = {"all": 0}
    for k, r in d["by"].items():
        kinds = would(r["signs"])
        if not kinds or Memory.locked(r, now) or r.get("known") or r["spared"] or from_there(r["ip"]) or not public(r["ip"]) or Memory.excepted(k, d):
            continue
        out["all"] += 1
        for w in kinds:
            out[w] = out.get(w, 0) + 1
    return out


def new_kinds(d):
    """The reasons that are in no table, the newest first: their shape, never the visitor's own words, and from how many addresses (counted up to NAMES)."""
    return [{"shape": s, "n": x["n"], "addresses": len(x["from"]), "first": visitors.when(x["first"]), "last": visitors.when(x["last"])}
            for s, x in sorted(d.get("new", {}).items(), key=lambda x: x[1]["last"], reverse=True)]


def _of_all(d, now):
    """What both lists say of the whole memory."""
    early = d.get("early")
    return {"locked": sum(Memory.locked(r, now) for r in d["by"].values()), "full": LOCKS_MOST if d.get("full") else 0,
            "early": {"n": early["n"], "at": visitors.when(early["at"])} if early else None,
            "exceptions": [{"net": x["net"], "note": x["note"], "at": visitors.when(x["at"])} for x in d["exceptions"]]}


def shown(d, now):
    """The memory as Visitors shows it: the locked ones first, then the newest, up to ROWS_MAX. Every locked one: locks()."""
    by = sorted(d["by"].items(), key=lambda x: (Memory.locked(x[1], now), x[1]["last"]), reverse=True)
    rows = [{"key": k, "state": r["state"] if Memory.locked(r, now) else "watch", "until": visitors.when(r["until"]) if r["until"] > now else "",
             "why": [f"{WORDS[w]} ({r['signs'][w]['n']})" for w in r["why"] if w in r["signs"]], "spared": r["spared"],
             "last": visitors.when(r["last"])} for k, r in by[:visitors.ROWS_MAX]]
    return {**_of_all(d, now), "rows": rows, "addresses": len(by), "would": not_yet(d, now), "new_kinds": new_kinds(d), "new_rest": d.get("new_rest", 0)}


def reason(r):
    return "; ".join(LOCK_WORDS.get(w, w) for w in r["why"])


def wanted(words):
    """A search's words: (which lock fits, by its key and its entry, or None for each; what to say when they make no sense)."""
    q = words.strip().lower()
    if not q:
        return None, ""
    try:
        net = ipaddress.ip_network(q, strict=False)
    except ValueError:
        if re.fullmatch(r"[0-9.:a-f]+/.*", q):
            return (lambda _k, _r: False), NO_RANGE
        if ":" in q or re.fullmatch(r"[0-9.]+", q):
            return (lambda k, _r: k.startswith(q)), ""
        return (lambda _k, r: q in reason(r).lower()), ""
    if net.version == 6 and net.prefixlen > 64:                  # a lock of IPv6 is its /64
        net = net.supernet(new_prefix=64)
    first, last, six = int(net.network_address), int(net.broadcast_address), net.version == 6
    return (lambda k, _r: (":" in k) == six and first <= int(ipaddress.ip_address(k.split("/", 1)[0])) <= last), ""


def locks(d, now, find="", why="", term="", oldest=False, page=0):
    """One page of the locked visitors, by the time each was last seen: those that fit the search, the reason and how long. Times in
    seconds; since 0: not noted, a lock of an earlier release; until 0: for good."""
    fits, wrong = wanted(find)
    found = [(k, r) for k, r in d["by"].items() if Memory.locked(r, now) and (not why or why in r["why"]) and (not term or term == r["state"]) and (fits is None or fits(k, r))]
    found.sort(key=lambda x: (x[1]["last"], x[0]), reverse=not oldest)
    page = min(page, max(0, len(found) - 1) // PAGE)
    return {**_of_all(d, now), "found": len(found), "page": page, "each": PAGE, "wrong": wrong, "reasons": REASONS,
            "rows": [{"key": k, "why": reason(r), "since": int(r.get("since", 0)), "until": int(r["until"]), "last": int(r["last"])}
                     for k, r in found[page * PAGE:(page + 1) * PAGE]]}


def asked_for(b):
    """The body of a question to locks() as its arguments, or None when it is none."""
    q = {w: b.get(w, "") for w in ("find", "why", "term", "order")}
    page = b.get("page", 0)
    if not all(isinstance(x, str) for x in q.values()) or type(page) is not int or page < 0 or len(q["find"]) > FIND_MOST:
        return None
    if q["why"] not in ("", *dict(REASONS)) or q["term"] not in ("", "good", "time") or q["order"] not in ("", "oldest"):
        return None
    return {"find": q["find"], "why": q["why"], "term": q["term"], "oldest": bool(q["order"]), "page": page}


def install(app, ctx):
    """ctx: has_perm, audit, csrf_ok, fresh, throttle, host_ref, public_demo, data_dir, serving, logger, sessions (auth's), and of
    visitors.install visitors, signed_in, refused.
    GET  /api/audit/visitors/memory      permission 'audit'
    POST /api/audit/visitors/locks       {find, why, term, order, page}   the same; in the body, as a web address ends in logs
    POST /api/admin/visitors/unlock      {keys} or {key}           permission 'settings', a recent sign-in
    POST /api/admin/visitors/exceptions  {add, note} or {remove}   the same
    The Audit portal itself only reads (its check LG-05), so the changes are administrators' routes."""
    hp, audit, seen = ctx["has_perm"], ctx["audit"], ctx["visitors"]
    held = ctx.get("sessions")

    def signed_in(since):
        """Who signed in since then, and who holds a session: it can move to another address without a new sign-in (dbsc.py)."""
        return ctx["signed_in"](since) | ({visitors.address(s["ip"]) for s in held.list()} if held else set())
    mem = Memory(ctx["data_dir"], seen.exists, signed_in)

    @app.errorhandler(Damaged)
    def damaged(_e):
        return jsonify(error="What is remembered about visitors cannot be read: its file is damaged or missing. Restore data/visitor_memory.json from a backup."), 500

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
        return jsonify({**shown(mem.read(), time.time()), "door": door(time.time())})

    @app.route("/api/audit/visitors/locks", methods=["POST"])
    def api_audit_visitors_locks():
        if (no := ctx["refused"]()) is not None:
            return no
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            abort(403)
        q = asked_for(reqjson.body())
        if q is None:
            return jsonify(error="This list cannot be asked that."), 400
        now = time.time()
        return jsonify({**locks(mem.read(), now, **q), "door": door(now)})

    @app.route("/api/admin/visitors/unlock", methods=["POST"])
    def api_admin_visitors_unlock():
        body = change()
        keys = body.get("keys", [body.get("key")])
        if not isinstance(keys, list) or not keys or not all(is_key(k) for k in keys):
            return jsonify(error="Not an address of this list."), 400
        if len(keys) > PAGE:
            return jsonify(error=f"At most {PAGE} addresses at a time."), 400
        done = mem.unlock_all(keys)
        if not done:
            return jsonify(error="That address is not locked." if len(keys) == 1 else "None of these addresses is locked any more."), 404
        for k in done:
            audit.add("visitor_unlocked", user=who(), target="LG Activity, Visitors", detail=f"host {ctx['host_ref'](k.split('/', 1)[0])}")
        return jsonify(ok=True, unlocked=done, gone=[k for k in dict.fromkeys(keys) if k not in done])

    @app.route("/api/admin/visitors/exceptions", methods=["POST"])
    def api_admin_visitors_exceptions():
        body = change()
        if "remove" in body:
            if not mem.remove_exception(str(body["remove"])):
                return jsonify(error="That exception is not on the list."), 404
            audit.add("visitor_exception_removed", user=who(), target="LG Activity, Visitors", detail="one address or range")
            return jsonify(ok=True)
        try:
            net, ended = mem.add_exception(body.get("add", ""), str(body.get("note", "")))
        except ValueError as e:
            return jsonify(error=next((w for w in NOT_ADDED if w == str(e)), NOT_ADDED[0])), 400     # our own words, never an error's
        size = ipaddress.ip_network(net).num_addresses
        audit.add("visitor_exception_added", user=who(), target="LG Activity, Visitors",
                  detail=f"{'one address' if size == 1 else 'a range'}; {ended} locks ended")
        return jsonify(ok=True, ended=ended)

    untold = {"locks": 0, "full": False, "at": -TOLD, "floods": []}

    def round_():
        gate = app.extensions.get("abuse_gate")
        untold["floods"] = (untold["floods"] + (gate.take() if gate else []))[-LOCKS_MOST:]      # kept until a round took them in
        got = seen.read()                                        # without Caddy's log a round still has these
        entries = [e for es in got["by"].values() for e in es] if got["state"] == "ok" else []
        untold["locks"] += len(mem.learn(entries, got["t"] if entries else 0, floods=untold["floods"]))
        untold["floods"] = []
        if mem.again[0]:
            audit.add("visitor_judged_again", user="", target="LG Activity, Visitors",
                      detail=f"{mem.again[0]} locked for good as an old browser, judged again: {mem.again[1]} still locked, for a time")
        if mem.full and not untold["full"]:
            audit.add("visitor_locks_full", user="", target="LG Activity, Visitors", detail=f"{LOCKS_MOST} locks, also those for good: for each new one the one that was quiet longest ends")
        untold["full"] = mem.full
        if untold["locks"] and time.monotonic() - untold["at"] >= TOLD:      # a steady scan is one entry an hour, not one a minute
            audit.add("visitor_locked", user="", target="LG Activity, Visitors",
                      detail=f"{untold['locks']} by rule" + (f"; {mem.early} others ended early, for the list is full" if mem.early else ""))
            untold.update(locks=0, at=time.monotonic())
            mem.early = 0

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
