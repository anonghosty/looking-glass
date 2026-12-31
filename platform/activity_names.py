# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: one name for how a host behaved here (the user, 2026-12-29), from the web server's log alone. It says what was done, never who
did it, and no lock, score, story, alert or report reads it.

Pure: no file, no clock, no route. The rows are activity.py's (e key kind asked client hour) in the order of time, always all of a host up to
the chosen moment, never the filtered ones. Each line counts for one sign only. A page that a browser was led to, as by a picture in a mail,
is no sign (visitor_memory.alone). Who signed in lately gets no hostile name, whatever came from there: the attack stories tell of it.

    named(rows, signed_in) -> {host: Named}      told(rows, signed_in, excepted) -> the name with its signs, for the page"""
import collections
import functools

import followup_signs
import visitor_memory
import visitors
from activity_patterns import TECHNIQUES, failed_signin
from activity_profile import MANY

# ---- every number of the names and of the links between hosts that is a judgement (activity_story.py, activity_groups.py and activity.py take theirs from here)
LEAST = {"secrets": 1, "guess": MANY, "entries": 2, "files": 3, "missing": 3, "number": 2, "tls": 2}      # so many events make a sign
SURE = 3                                     # so many different files and entry pages of other systems need no second sign
OPENED = 3                                   # pages from which a host without any sign is said to have none
FAST, FAST_LEAST = 1.0, 10                   # seconds between two events in the median, of so many events: faster than a person
RARE = 5                                     # hosts: a resource that no more asked for is a rare one
LINKED, LANES, LANE_MARKS, EARLIER = 10, 8, 60, 2      # stories that are drawn, lanes of one, marks of a lane, earlier groups among the lanes
GROUPS = 1000                                # groups that are kept

DIFFERENT = frozenset(("entries", "files", "missing"))      # of these each resource counts once
NAMES = {      # name, ATT&CK technique, the signs that give it; the first that is met wins
    "secrets": ("Secrets probing", "T1595.003", ("secrets",)),
    "guess": ("Password guessing", "T1110.001", ("guess",)),
    "scan": ("Vulnerability scanning", "T1595.002", ("entries", "files", "missing")),
    "port": ("Port and TLS scanning", "T1595.001", ("number", "tls")),
    "calm": ("No hostile signs", "", ()),
    "open": ("Not yet classified", "", ())}
TEXTS = {"secrets": "Asked for files of passwords and settings", "guess": "Failed sign-ins", "entries": "Asked for entry pages of other systems",
         "files": "Asked for files of other systems", "missing": "Asked for pages that do not exist", "number": "Connected by number, not by name",
         "tls": "Connections failed before a request", "pace": "Faster than a person"}
LOOKS = {"guess": {"kind": "refused", "asked": "/login"}, "files": {"kind": "file"}, "missing": {"kind": "missing"}, "number": {"kind": "tls"}, "tls": {"kind": "tls"}}
ITEMS = 5
WHY = {"none": "No event of this host in the log.", "one": "One event is too little for a name. This is not a clean bill.",
       "few": "Too few signs for a name. This is not a clean bill.", "signed_in": "Somebody signed in from here. Hostile signs are told in the attack story.",
       "calm": "It opened pages and showed none of the signs.", "calm_signed_in": "Somebody signed in from here, and none of the signs was seen.",
       "excepted": "An exception covers this address."}

Named = collections.namedtuple("Named", "key confidence since")
OPEN = Named("open", "", None)
Said = collections.namedtuple("Said", "came ua")


@functools.lru_cache(maxsize=8192)
def _alone(came, ua):
    return visitor_memory.alone(Said(came, ua))


@functools.lru_cache(maxsize=8192)
def _place(path):
    """The sign a path is by its name alone, "" for none."""
    return {"": "", "breakin": "entries"}.get(visitor_memory.looked_for(path), "secrets")


def _sign(r):
    """The one sign a line counts for; "page": a page that exists; "led": what would be a sign, had a program asked by itself; "": nothing."""
    if not r.e.status:
        kind = visitors.tls_kind(r.e.reason)[0]
        return "" if visitors.TLS_KINDS[kind][0] not in ("clear", "weak") else "number" if kind == "number" else "tls"
    if failed_signin(r):
        return "guess"
    if r.kind == "page":
        return "page"
    sign = _place(r.e.path) or {"file": "files", "missing": "missing"}.get(r.kind, "")
    if not sign or _alone(r.e.came, r.e.ua):
        return sign
    return "" if sign == "missing" else "led"


class _Host:
    """What one host did, counted line by line."""
    __slots__ = ("led", "met", "n", "requests", "seen", "sure", "times")

    def __init__(self):
        self.n, self.seen, self.met, self.times = collections.Counter(), collections.defaultdict(set), {}, []
        self.requests, self.led, self.sure = 0, False, None

    def add(self, r, sign):
        t = r.e.t
        self.times.append(t)
        self.requests += bool(r.e.status)
        self.n[sign] += 1
        if sign == "page":
            self.led = self.led or r.e.came == "led"
        elif sign in LEAST:
            self._meets(sign, r.e.path, t)

    def _meets(self, sign, path, t):
        if sign in DIFFERENT and len(self.seen[sign]) < SURE:
            self.seen[sign].add(path)
        if sign not in self.met and (len(self.seen[sign]) if sign in DIFFERENT else self.n[sign]) >= LEAST[sign]:
            self.met[sign] = t
        if self.sure is None and len(self.seen["entries"]) + len(self.seen["files"]) >= SURE:
            self.sure = t

    def signs(self):
        """{sign: when it was met}: a failed connection counts only where no request was made at all."""
        met = {k: t for k, t in self.met.items() if not (self.requests and k in ("number", "tls"))}
        if self.sure is not None:                                # one file and two entry pages are enough together, though neither may be alone
            met.update({k: self.sure for k in ("entries", "files") if self.n[k] and k not in met})
        return met

    def fast(self):
        gap = followup_signs.rhythm(self.times)[0] if len(self.times) >= FAST_LEAST else None
        return gap is not None and gap < FAST

    def named(self, signed_in):
        met = self.signs()
        if signed_in:
            return OPEN if met else Named("calm", "", None)
        for key, (_name, _technique, own) in NAMES.items():
            if mine := [met[k] for k in own if k in met]:
                sure = key == "secrets" or (key == "scan" and self.sure is not None)
                return Named(key, "high" if sure or len(met) + self.fast() > 1 else "medium", min(mine))
        clean = not any(self.n[k] for k in (*LEAST, "led"))
        return Named("calm", "", None) if clean and self.led and self.n["page"] >= OPENED else OPEN


def named(rows, signed_in=frozenset()):
    """{host: Named}, in one pass."""
    hosts = collections.defaultdict(_Host)
    for r in rows:
        hosts[r.key].add(r, _sign(r))
    return {k: h.named(k in signed_in) for k, h in hosts.items()}


def words(n):
    """A name as each list has it."""
    return {"key": n.key, "name": NAMES[n.key][0], "confidence": n.confidence, "since": n.since}


def tiles(names):
    """How many hosts have each name; names: of each host counted. No trend: a host has the one name of now."""
    n = collections.Counter(x.key for x in names)
    return [{"id": k, "name": name, "value": n[k]} for k, (name, _t, _s) in NAMES.items()]


def _why(h, key, signed_in):
    if key not in ("calm", "open"):
        return ""
    if signed_in:
        return WHY["calm_signed_in" if key == "calm" else "signed_in"]
    return WHY["calm" if key == "calm" else {0: "none", 1: "one"}.get(len(h.times), "few")]


def _filter(want):
    return tuple(sorted(want.items()))


def _shown(sign, marked, own, totals):
    """One sign for the page. A filter is named only where it shows the lines of the sign and no other. totals: {filter: its lines}."""
    items = collections.Counter(r.asked for s, r in marked if s == sign)
    n, want = sum(items.values()), LOOKS.get(sign, {})
    return {"key": sign, "text": TEXTS[sign], "n": n, "own": own, "look": dict(want) if totals[_filter(want)] == n else {},
            "items": [{"text": x, "n": k, "look": {"asked": x} if totals[_filter({"asked": x})] == k else {}} for x, k in sorted(items.items(), key=lambda i: (-i[1], i[0]))[:ITEMS]],
            "items_more": max(0, len(items) - ITEMS)}


def told(rows, signed_in=False, excepted=False):
    """The name of one host and the signs that were met, its own first. rows: all of the host up to the moment."""
    h, marked, totals = _Host(), [(_sign(r), r) for r in rows], collections.Counter()
    for sign, r in marked:
        h.add(r, sign)
        for want in ({"kind": r.kind}, {"asked": r.asked}, {"kind": r.kind, "asked": r.asked}):
            totals[_filter(want)] += 1
    n, met = h.named(signed_in), h.signs()
    _name, technique, own = NAMES[n.key]
    signs = [_shown(k, marked, k in own, totals) for k in sorted(met, key=lambda k: (k not in own, met[k]))]
    if met and h.fast():
        signs.append({"key": "pace", "text": TEXTS["pace"], "n": len(rows), "own": False, "look": {}, "items": [], "items_more": 0})
    why = " ".join(x for x in (_why(h, n.key, signed_in), WHY["excepted"] if excepted else "") if x)
    return {**words(n), "technique": technique, "technique_name": TECHNIQUES.get(technique, ""), "why": why, "signs": signs}
