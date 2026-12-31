# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, the window of one host: another host opened the sign-in page that this one was sent to, or the other way round. A program that
changes its address between two requests looks like that, and so do a link checker and a company network with several ways out.

A clue and nothing more: worked out when somebody opens the host, kept nowhere, and read by no story, case, trace, lock, score, alert or
report. It asks for a quiet server and a whole day of the log before it, for with many visitors two strangers meet like that by chance."""
import bisect
import collections
import re
from urllib.parse import unquote

import activity_patterns
import visitor_memory
from activity_story import MANY_USE

SIGN_IN_WRITTEN = re.compile("(?:(?i:https?)://[^/]*)?/+login")      # also with the server's name before it, or more than one slash
SOONEST, SOON = 1, 5                         # seconds between the two
CLEAR = 1800                                 # seconds in which neither the first host nor a third one with that signature asks for anything
DAY = 86400
BUSY = 1000                                  # different hosts in the day before: from so many on nothing is said
NEAR = 200                                   # lines read around one moment; more of them are a flood

Reading = collections.namedtuple("Reading", "rows of began")      # rows: the lines up to the moment looked at, of: {host: its lines}, began: the first request


def followed(b, asof, host, signed):
    """{"ip": the other host, "after": seconds between the two, "first": whether `host` is the one that was sent there}, or None.
    b: a reading as activity.py has it, asof: the moment looked at, signed: the hosts somebody signed in from."""
    log = _read(b, asof)
    pairs = _pairs(log, host)
    if len(pairs) != 1:
        return None
    first, then = pairs[0]
    other = then.key if host == first.key else first.key
    if _pairs(log, other) != pairs or len(log.of[then.key]) != 1:      # one that fits, seen from either side
        return None
    if any(_at_sign_in(r.e) for r in log.of[first.key]):      # it was there itself, whenever, and whatever the answer was
        return None
    if not (_fit(b, first, then, signed) and _whole(b, log, then, asof) and _rare(log, first, then, signed)):
        return None
    return {"ip": other, "after": round(then.e.t - first.e.t), "first": host == first.key}


def _read(b, asof):
    rows = b["rows"][:bisect.bisect_right(b["ts"], asof)]
    began = next((r.e.t for r in rows if r.e.method), None)      # failed connections have a file of their own, which may reach back further
    return Reading(rows, activity_patterns.grouped(rows, lambda r: r.key), began)


def _at_sign_in(e):
    """Whether this asks for the sign-in page, however its address is written."""
    return SIGN_IN_WRITTEN.fullmatch(unquote(e.path)) is not None


def _sent(e):
    """Whether this visitor was sent to the sign-in page. Without a sign-in every redirect leads there, but for the one of the sign-in page
    itself: /login?form=register leads to /register, and the log has no query."""
    return e.method == "GET" and e.status == 302 and not _at_sign_in(e)


def _opened(e):
    return e.method == "GET" and e.status == 200 and _at_sign_in(e)


def _time(r):
    return r.e.t


def _near(log, since, until):
    """The lines of that time, none when they are a flood."""
    a, z = bisect.bisect_left(log.rows, since, key=_time), bisect.bisect_right(log.rows, until, key=_time)
    return log.rows[a:z] if z - a <= NEAR else []


def _pairs(log, host):
    """[(the line that was sent there, the line that opened the page)]: all that this host can be one half of. A line of a host that asked for
    something else shortly before or after it is none."""
    mine, out = log.of[host], []
    for n, me in enumerate(mine):
        t = me.e.t
        if any(abs(r.e.t - t) <= CLEAR for r in (*mine[max(0, n - 1):n], *mine[n + 1:n + 2])):
            continue
        if _opened(me.e):
            out += [(r, me) for r in _near(log, t - SOON, t) if r.key != host and _sent(r.e)]
        elif _sent(me.e):
            out += [(me, r) for r in _near(log, t, t + SOON) if r.key != host and _opened(r.e)]
    return out


def _signature(e):
    """As the stories compare it. Without e.tls it is none."""
    return e.ua, e.tls


def _fit(b, first, then, signed):
    """Two programs with one signature, neither of them a host that is left in peace."""
    known = any(r.key in signed or r.key in b["spared"] or b["where"][r.key].left for r in (first, then))
    return (not known and then.e.t - first.e.t >= SOONEST and visitor_memory.alone(first.e) and visitor_memory.alone(then.e)
            and first.e.tls != "" and _signature(first.e) == _signature(then.e))


def _whole(b, log, then, asof):
    """Whether the log holds the day before and the time after, without a hole: what is missing there cannot be counted. A restart of Looking
    Glass is no hole: Caddy goes on writing."""
    since, until = then.e.t - DAY, then.e.t + CLEAR
    return log.began <= since and until <= asof and not any(x <= until and y >= since for x, y, why in b["gaps"] if why != "restart")


def _rare(log, first, then, signed):
    """Whether so few hosts came, and so few have this signature, that two strangers are unlikely to meet like that."""
    day, users, pair, same = set(), set(), {first.key, then.key}, _signature(then.e)
    for r in log.rows:
        if then.e.t - DAY < r.e.t <= then.e.t:
            day.add(r.key)
            if len(day) >= BUSY:
                return False
        if _signature(r.e) == same:
            if r.key in signed or (r.key not in pair and first.e.t - CLEAR <= r.e.t <= then.e.t + CLEAR):
                return False
            users.add(r.key)
    return len(users) <= MANY_USE
