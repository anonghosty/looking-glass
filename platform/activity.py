# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, the core: one choice (network, client, kind, what was asked, host, time) gives ONE answer for the whole page,
so that every panel shows the same numbers.

Nothing is read or kept anew: the entries are those visitors.Visitors holds in memory, the sign-ins and changes are the audit
log's, the locks are visitor_memory's. The reader's lock is held only while the log is read, never while an answer is worked
out. An answer is one pass over the entries and is kept by the reading and the choice.

Every text of the log is a stranger's: plain ASCII, cut, in the JSON as in the CSV (visitors.plain, csvsafe). Whoever fills
the log fills these lists too, so each has its most, and says how many more there are ("more").

API, permission 'audit' (the auditor role and administrators), refused in demo mode. All only read; the choice comes in the
request's body (JSON, with the page's token), so no visitor's address stands in an address of ours:
POST /api/activity             the answer
POST /api/activity/live        the same from the last reading, for the open page's own questions: no use of the session (auth.py, BY_ITSELF)
POST /api/activity/profile     what a host, or the hosts of a pattern or a choice, tried (activity_profile.py)
POST /api/activity/patterns.csv  every attack pattern (activity_patterns.py), with a recent sign-in
POST /api/activity/export.csv  the chosen entries (formula-safe), with a recent sign-in
POST /api/activity/payload     {t, ip}: what was sent with one entry; what followed the "?" from activity_payload.py
POST /api/admin/activity/case  a change of a case, administrators only (activity_cases.py)
/api/admin/activity/protection the automatic lock and the alerts, administrators only (activity_switches.py)
/api/admin/activity/place      where this Looking Glass stands on the map, administrators only (activity_place.py)
The audit log gets one entry for each person and hour with the least number of views, and one each time for a host, a pattern,
an export and a payload: counts, and for a host its reference, never the address.

A gap is a restart, a stretch of the log that could not be read, or a jump of the clock. An hour that is neither in "hours" nor in
a gap had no visitor.
Installed from features.py: install(app, ctx)."""
import atexit
import bisect
import calendar
import collections
import functools
import heapq
import io
import ipaddress
import json
import logging
import math
import os
import re
import statistics
import threading
import time

from flask import Response, abort, g, jsonify, make_response, request

import abuse_gate
import activity_bell
import activity_cases
import activity_followed
import activity_groups
import activity_names
import activity_patterns
import activity_payload
import activity_place
import activity_profile
import activity_story
import activity_switches
import audit_portal
import auth
import csvsafe
import followup_signs
import offline_networks
import offline_regions
import people
import reference_data
import region_matches
import reqjson
import respcache
import shares
import signin_watch
import unusual_detect
import visitor_memory
import visitor_report
import visitors
from activity_figures import BEFORE, KIND_WORDS, baseline, headline, median_gap, metrics, on_map, one_point, source, top, whereabouts
from visitor_memory import LOCK_WORDS

HOUR, DAY = 3600, 86400
TEXT_SHOWN, TEXT_KEPT = 200, 512            # characters of a text on the page, and in the CSV
DIFFERENT = 500                              # different things asked, clients and reasons of one hour, the most frequent; the rest is "other"
HOSTS_MAX = 200                              # hosts in the list and on the map
WHERE_KEPT = 20000                           # hosts whose network and place stay in memory between readings
RANKED = 50                                  # rows of one ranking
STORIES, STEPS, STORY_HOSTS, STEP_LINES = 50, 20, 50, 200
LOG_MAX, LINES_MAX, CHANGES_MAX, GAPS_MAX = 200, 500, 50, 50
HOURS_MAX = 31 * 24                          # hours of the time line: Caddy keeps its log for 30 days
CSV_MAX = 50000
NOTES = {"signins_failed": "Authentication failures are counted from the audit log. Attack patterns count failed sign-ins from the web server log. The two numbers can differ.",
         "abuse_preview": "Worked out from the requests the web server log still holds, of all hosts, whatever is chosen on this page. The log does not say which requests "
                          "another website started; those have a smaller allowance. It notes when a request ended, and a slowed browser would have waited, so the numbers "
                          "are a little high. What the server's firewall turned away is not in the log."}
PREVIEWED = 50                               # hosts named by the abuse protection and by its preview
TOP10, ORG_SHOWN = 10, 40                    # the largest and slowest answers; characters of the organisation on the map
LIVE_EVERY, LIVE_SLOWED = 60, 300            # seconds until the page asks again by itself: as often as the log is read, and in a flood
FLOOD = 3000                                 # events in the last minute of the log from which the page slows down
SAME_LOOK, LIVE_LOOK = 60, 900               # seconds in which a second question on a host, or of an open live view, is the same look
ALIKE = 50                                   # client signatures of one host that others are compared with
USUAL_DAYS, USUAL_LEAST = 28, 3              # the usual level: from the last four weeks, and none from fewer than three days
FAMILIAR = 90 * DAY                          # finished sign-ins this far back tell the stories who is no stranger
MEDIAN_LEAST = 3                             # as followup_signs.rhythm
CLOCK = 60                                   # seconds: the audit log is written in order, so a time this much earlier than the one before is a jump
LATER = 60                                   # seconds until an answer is surely in Caddy's log
NEW_BROWSER = "this browser is known to the account now"      # auth.py's words on a sign-in with a browser the account did not know
SAME = 20                                    # entries of one address at one moment, for the payload
REGULAR, BURSTS = activity_patterns.REGULAR, 2.0                   # how much the gaps of one host vary (REGULAR as in followup_signs.signs)
LENGTHS = ((1, "under 1 s"), (10, "1 to 10 s"), (60, "10 to 60 s"), (600, "1 to 10 min"), (HOUR, "10 to 60 min"), (DAY, "1 to 24 h"),
           (float("inf"), "over a day"))
KINDS = ("page", "tls", "file", "missing", "refused", "limited", "left")
HOSTILE = frozenset(("tls", "file", "refused", "limited"))
UNKNOWN = "Unknown"
NO_REQUEST = "no request made"
CSV_HEAD = ["Time (UTC)", "Address", "Network", "Country", "Category", "Method", "Resource or reason", "Query", "Response", "Response time (ms)",
            "Data returned (bytes)", "Client signature", "Classification"]
# what the page and the CSV say for the words the code works with
RESPONSES = {**dict.fromkeys(visitors.GONE, "client disconnected before the response"), visitors.OTHER_NAME: "empty page, requested under another host name"}
STATE_WORDS = {"none": "Not available: no Caddy set up by Looking Glass runs in front of this installation, so no visitor events are recorded.",
               "update": "Not configured: Caddy does not record events yet. An administrator of the server runs once: sudo deploy/caddy_front.sh update",
               "closed": "No access: the account of this installation may not read Caddy's log. Either other accounts are in its group, or the installation "
                         "belongs to root. On the server: sudo less /var/log/looking-glass-caddy/requests.log",
               "empty": "No events recorded yet."}

Event = collections.namedtuple("Event", "t ip method path status ms size ua tls query reason came", defaults=("",))      # came: visitors.Event
Choice = collections.namedtuple("Choice", "net sig kind asked host hour start end asof country region area town story pattern with_own with_scanners behaviour")
Row = collections.namedtuple("Row", "e key kind asked client hour")
# region_key: the region in its country's map file; it, region and city are "" when not known. city_at: the city's point, one for each city,
# never where a host is. left: why its entries are left out, "own" or "scanners"; "" for all others
Where = collections.namedtuple("Where", "net country region_key region city city_at left")
EVERYTHING = Choice(*[None] * len(Choice._fields))
NOWHERE = Where(UNKNOWN, UNKNOWN, "", "", "", None, "")
OUR_REPORTS = "Shadowserver reports"         # the line of the sources that is for administrators alone
INSIDE = frozenset(("keys", "acted", "absorbed", "trace"))      # of a story, for activity_cases.py and activity_groups.py alone
NO_STORY = ("exception:", "a scanner of Shadowserver")      # visitor_memory.py: why an address is spared


def event(e):
    """An entry of visitors.py as this module has it: there the reason of a failed connection stands in the place of the path."""
    if hasattr(e, "reason"):
        return e
    return Event(*e[:10], "" if e[4] else e[3], getattr(e, "came", ""))


def kind_of(e, exists):
    """One word of KINDS for an entry: as visitors.kind() says it, with a word of its own for the answer 429."""
    return "limited" if e.status == visitors.SLOWED else visitors.kind(e, exists)


def about(e):
    """What was asked for, or why the connection failed: the text an entry is counted by."""
    return e.path if e.status else e.reason


def payload(e, query=None):
    """What was sent, as text; of what is not HTTPS there is Caddy's reason alone. query: one that this entry could have had."""
    query = query or e.query
    return f"{kept(e.method)} {kept(e.path)}{'?' + shown(query) if query else ''}" if e.status else kept(e.reason)


def as_sent(text):
    return {"text": text, "hex": text.encode().hex(" ")}


def restarts(path):
    """When Looking Glass started, from the file system_alerts.note_start writes."""
    try:
        with open(path, encoding="utf-8") as f:
            return [float(json.loads(x)["t"]) for x in f if x.strip()]
    except (OSError, ValueError, KeyError, TypeError):
        return []


def unfinished(records, now, own):
    """[(time, address, account)] of the right passwords without a second step that signin_watch.py puts on its first level."""
    rows = [records[i] for f in signin_watch.judge(records, now, own) if f["level"] == "first" for i in f["rows"]]
    return [(r["t"], ip, people.person_label(r["user"])) for r in rows if r["event"] == signin_watch.START and (ip := visitors.address(r.get("ip")))]


def with_known_browser(records, own):
    """{(time, account)} of the sign-ins with a browser the account knew: told by its cookie, never by the text a browser sends, which
    anybody can copy. auth.py names only a browser that is new, after a second step: so there must have been such a step, and an
    earlier entry that names one."""
    steps, told, out = {}, set(), set()
    for r in records:
        what, user = r.get("event"), str(r.get("user") or "")
        if what not in (signin_watch.START, "login") or own(r):
            continue
        if what == signin_watch.START:
            steps[r.get("flow")] = r.get("step")
        elif NEW_BROWSER in str(r.get("detail") or ""):
            told.add(user)
        elif user in told and r.get("flow") and steps.get(r["flow"]) in ("passkey", "code"):
            out.add((r.get("t"), people.person_label(user)))
    return out


def through_proxy(environ):
    """Whether a request came through Caddy, so that Caddy has a line of it: programs on this computer ask directly. The proxy's
    header counts only where TRUST_PROXY=1 lets it count."""
    ip = visitors.address(environ.get("REMOTE_ADDR"))
    return bool("werkzeug.proxy_fix.orig" in environ and environ.get("HTTP_X_FORWARDED_FOR") and ip) and not ipaddress.ip_address(ip).is_loopback


def without_names(text, names):
    """A person's own words without anybody's sign-in name: its reference stands there."""
    names = sorted((n for n in names if n), key=len, reverse=True)
    if not names or not text:
        return text
    return re.sub(rf"(?<![\w-])(?:{'|'.join(map(re.escape, names))})(?![\w-])", lambda m: people.person_label(m[0]), text, flags=re.I)


def kept(v):
    """A text of the log, plain whatever the reader did with it."""
    s = str(v or "")
    s = s if s.isascii() and s.isprintable() else visitors.plain(s)
    return s if len(s) <= TEXT_KEPT else s[:TEXT_KEPT] + "…"


def shown(v):
    s = kept(v)
    return s if len(s) <= TEXT_SHOWN else s[:TEXT_SHOWN] + "…"


def client(e):
    """What the visitor's program says of itself: a likeness for grouping, never a tool's name as a fact."""
    return shown(" | ".join(x for x in (e.ua, e.tls) if x))


def shown_name(v):
    """The organisation's name on the map: what an administrator typed, in one line, cut."""
    s = " ".join("".join(c if c.isprintable() else " " for c in str(v or "")).split())
    return s if len(s) <= ORG_SHOWN else s[:ORG_SHOWN] + "…"


def open_to_all(path):
    """Whether somebody who is not signed in gets this page anyway."""
    return path in ("/", *auth.PUBLIC_PATHS) or path in auth.PUBLIC_STATIC or path.startswith("/static/") or visitors.no_page(path)


def result(e):
    return RESPONSES.get(e.status) or (f"HTTP {e.status}" if e.status else "no response")


WRONG = ("Invalid text filter.", "Invalid time.", "Invalid category.", "Invalid address.", "Invalid hour of the week.", "Invalid switch.", "Invalid region or city.",
         "Invalid classification.")


def _text(v):
    if v in (None, ""):
        return None
    if not isinstance(v, str) or len(v) > TEXT_SHOWN + 1:
        raise ValueError(WRONG[0])
    return v


def _place(v, parts):
    """A chosen region (country, its key) or city (country, the region's key, its name); "" in the place of a region or city: not known."""
    if v is None:
        return None
    if not isinstance(v, list) or len(v) != parts or not all(isinstance(x, str) and len(x) <= TEXT_SHOWN for x in v) or not v[0]:
        raise ValueError(WRONG[6])
    return tuple(v)


def _moment(v):
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < 4102444800:      # NaN is refused too; up to the year 2100
        raise ValueError(WRONG[1])
    return float(v)


def _switch(v):
    """True, or None for off: what is not asked for is the same as what is switched off."""
    if v is not None and not isinstance(v, bool):
        raise ValueError(WRONG[5])
    return v or None


def parse(body):
    """The choice as it was sent, checked; ValueError with one of WRONG otherwise."""
    kind, host, hour = _text(body.get("kind")), _text(body.get("host")), body.get("hour")
    if kind and kind not in KINDS:
        raise ValueError(WRONG[2])
    behaviour = body.get("behaviour")
    if behaviour is not None and (not isinstance(behaviour, str) or behaviour not in activity_names.NAMES):
        raise ValueError(WRONG[7])
    if host:
        ip = visitors.address(host.removesuffix("/64"))
        if not ip:
            raise ValueError(WRONG[3])
        host = visitor_memory.key(ip)
    if hour is not None and (isinstance(hour, bool) or not isinstance(hour, int) or not 0 <= hour < 168):
        raise ValueError(WRONG[4])
    return Choice(_text(body.get("net")), _text(body.get("sig")), kind, _text(body.get("asked")), host, hour,
                  _moment(body.get("from")), _moment(body.get("to")), _moment(body.get("asof")),
                  *(_text(body.get(k)) for k in ("country", "region")), _place(body.get("area"), 2), _place(body.get("town"), 3),
                  *(_text(body.get(k)) for k in ("story", "pattern")), *(_switch(body.get(k)) for k in ("with_own", "with_scanners")), behaviour)


def which(body):
    """(time, address) of the entry whose payload is asked for."""
    t, ip = _moment(body.get("t")), visitors.address(body.get("ip"))
    if t is None or not ip:
        raise ValueError(WRONG[1] if ip else WRONG[3])
    return t, ip


def week_hour(hour):
    """Hours since 1970 -> the hour of the week, Monday 00:00 UTC is 0 (1 January 1970 was a Thursday)."""
    return (hour + 72) % 168


def in_time(c, t):
    """The time part of a choice. "to" itself is outside, so an hour of the time line is [from, from + 3600)."""
    return ((c.start is None or t >= c.start) and (c.end is None or t < c.end) and t <= c.asof
            and (c.hour is None or week_hour(int(t // HOUR)) == c.hour))


def times(ts):
    """The gaps between the sorted times of one host: the median and the middle half, in seconds, and the rhythm in one word."""
    med, cv = followup_signs.rhythm(ts)
    if med is None:
        return {"gap": None, "gap_low": None, "gap_high": None, "rhythm": ""}
    low, _mid, high = statistics.quantiles([b - a for a, b in zip(ts, ts[1:]) if b > a], n=4, method="inclusive")
    word = "Regular" if cv < REGULAR else "Short bursts" if cv >= BURSTS else "Irregular"
    return {"gap": round(med, 2), "gap_low": round(low, 2), "gap_high": round(high, 2), "rhythm": word}


def lengths(ts):
    """How many gaps of each length."""
    n = [0] * len(LENGTHS)
    for a, b in zip(ts, ts[1:]):
        n[next(i for i, (most, _w) in enumerate(LENGTHS) if b - a < most)] += 1
    return [[w, x] for (_most, w), x in zip(LENGTHS, n)]


def median_ms(es):
    ms = [e.ms for e in es if e.ms is not None]
    return round(statistics.median(ms), 1) if len(ms) >= MEDIAN_LEAST else None


def ranked(counts, other=0):
    """(the first RANKED rows, how many more there are and what they add up to)."""
    top = sorted(counts.items(), key=lambda x: (-x[1], x[0]))[:RANKED]
    return [list(x) for x in top], {"different": len(counts) - len(top), "n": sum(counts.values()) - sum(n for _k, n in top), "other": other}


def own_addresses(days):
    """The addresses in the Shadowserver data of these loaded days."""
    return {str(e[k]) for d in days for e in d.events for k in ("src_ip", "dst_ip", "ip") if e.get(k)}


class Tally:
    """The one pass: every count of an answer is made here, from the same entries. within: (hosts, kinds or None) of a chosen story or
    pattern; before: (length, how many) of the earlier periods whose entries are kept for the usual figures; names: {host: activity_names.Named}."""

    def __init__(self, c, where, usual_from, within=None, before=(0, 0), *, names):
        self.c, self.where, self.usual_from, self.within, self.names = c, where, usual_from, within, names
        self.length, self.before = before[0], [[] for _ in range(before[1])]
        self.left = collections.Counter()                        # own monitoring and Shadowserver's scanners, unless they are asked for
        self.rows, self.by = [], collections.defaultdict(list)
        self.peers = collections.Counter()                       # host -> entries, whatever host is chosen
        self.usual = collections.defaultdict(collections.Counter)      # hour -> kinds, whatever time is chosen
        self.hours = collections.defaultdict(collections.Counter)
        self.kinds, self.nets, self.countries = collections.Counter(), collections.Counter(), collections.Counter()
        self.texts = {k: collections.Counter() for k in ("files", "clients", "reasons")}
        self.other, self.hour, self.at = collections.Counter(), collections.defaultdict(collections.Counter), None
        self.week = [0] * 168
        self.answered = self.bytes = self.sized = 0

    def fits(self, r):
        """The choice but for host and time."""
        c, w = self.c, self.where[r.key]
        return ((c.kind is None or r.kind == c.kind) and (c.asked is None or r.asked == c.asked) and (c.sig is None or r.client == c.sig)
                and (c.net is None or w.net == c.net) and (c.country is None or w.country == c.country) and (c.region is None or w.region == c.region)
                and (c.area is None or (w.country, w.region_key) == c.area) and (c.town is None or (w.country, w.region_key, w.city) == c.town)
                and (c.behaviour is None or self.names[r.key].key == c.behaviour)
                and (self.within is None or (r.key in self.within[0] and (self.within[1] is None or r.kind in self.within[1]))))

    def leaves_out(self, r):
        """Own monitoring and Shadowserver's scanners say nothing of an attack; a chosen host is shown whoever it is."""
        why = self.where[r.key].left
        return why if why and self.c.host is None and not (self.c.with_own if why == "own" else self.c.with_scanners) else ""

    def run(self, rows):
        """All entries, in the order of time."""
        for r in rows:
            self.add(r)
        self._end_hour()
        return self

    def add(self, r):
        if not self.fits(r):
            return
        timed = in_time(self.c, r.e.t)
        if why := self.leaves_out(r):
            self.left[why] += timed
            return
        self.peers[r.key] += timed
        if self.c.host is not None and r.key != self.c.host:
            return
        if r.hour >= self.usual_from:
            self.usual[r.hour][r.kind] += 1
        if timed:
            self._count(r)
        elif self.before and r.e.t < self.c.start:
            n = math.ceil((self.c.start - r.e.t) / self.length) - 1      # a period is [from, to), as the chosen one
            if n < len(self.before):
                self.before[n].append(r)

    def _count(self, r):
        e, w = r.e, self.where[r.key]
        self.rows.append(r)
        self.by[r.key].append(r)
        self.kinds[r.kind] += 1
        self.hours[r.hour][r.kind] += 1
        self.week[week_hour(r.hour)] += 1
        self.nets[w.net] += 1
        self.countries[w.country] += 1
        if r.client:
            self._text("clients", r.client, r.hour)
        if r.kind == "tls":
            self._text("reasons", r.asked, r.hour)
        elif r.kind in ("file", "missing"):
            self._text("files", r.asked, r.hour)
        self.answered += 200 <= e.status < 300
        if e.size is not None:
            self.bytes += e.size
            self.sized += 1

    def _text(self, name, text, hour):
        if hour != self.at:
            self._end_hour()
            self.at = hour
        self.hour[name][text] += 1

    def _end_hour(self):
        """Of each hour the DIFFERENT most frequent texts stay, whenever they came: a flood of new ones hides none that comes often.
        One hour is counted at a time. While it is, its different texts have a fixed most as well: all of a reading is at most
        visitors.READ_MAX bytes of the log, whatever it holds, and one line is one text."""
        for name, n in self.hour.items():
            top = heapq.nsmallest(DIFFERENT, n.items(), key=lambda x: (-x[1], x[0]))
            self.texts[name].update(dict(top))
            self.other[name] += sum(n.values()) - sum(x for _text, x in top)
        self.hour.clear()


class Answered:
    """When Looking Glass last answered somebody through Caddy, to the minute: what tells a log that ended from a quiet hour. After a
    start of the service it is not known until somebody comes."""

    def __init__(self):
        self.times = (None, None)                                # the last one, and one a minute or more before it

    def add(self, t):
        last = self.times[0]
        if last is None or t < last or t - last >= LATER:
            self.times = (t, last)

    def before(self, t):
        """The last one that must be in a log read at t."""
        return max((x for x in self.times if x is not None and x <= t - LATER), default=None)


class Looks:
    """One audit entry for each person and hour of looking, written when the hour is over: how many choices. A stop of the service
    writes what is open."""

    def __init__(self, write):
        self.write, self.lock, self.open = write, threading.Lock(), {}
        atexit.register(self.close)

    def count(self, who, **where):
        with self.lock:
            if who not in self.open:
                t = threading.Timer(HOUR, self.tell, (who,))
                t.daemon = True
                self.open[who] = {"n": 0, "timer": t, "since": time.time(), "where": where}
                t.start()
            self.open[who]["n"] += 1

    def tell(self, who):
        with self.lock:
            x = self.open.pop(who, None)
        if x:
            x["timer"].cancel()
            self.write(who, x["n"], x["since"], x["where"])

    def close(self):
        for who in list(self.open):
            self.tell(who)


class Opened:
    """Which looks are written down already, so that one look is one entry: the profile of a host beside its answer, and a live view that
    asks again every minute. At most MOST of them are remembered; one that was forgotten is written once more."""
    MOST = 1000

    def __init__(self, clock=time.monotonic):
        self.clock, self.lock, self.at = clock, threading.Lock(), collections.OrderedDict()

    def known(self, what, within):
        """Whether this look was seen in the last `within` seconds. From now on it is."""
        with self.lock:
            now, last = self.clock(), self.at.pop(what, None)
            self.at[what] = now
            while len(self.at) > self.MOST:
                self.at.popitem(last=False)
            return last is not None and now - last <= within


def named(net):
    """A network as the page names it: the organisation, its AS number in brackets; the number alone when the name is not known."""
    m = re.fullmatch(r"(AS\d{1,10}) (.+)", net)
    return f"{m[2]} ({m[1]})" if m else net


def asn_of(net):
    """The AS number of a network as named() writes it, "" for none."""
    m = re.search(r"(?:\(|^)AS(\d{1,10})\)?$", net)
    return m[1] if m else ""


SCANNERS = activity_story.ranges(visitor_memory.SCANNERS_FROM)


def left_out(ip):
    """Why the entries of this address are left out unless they are asked for: this server's own monitoring asks from here."""
    a = ipaddress.ip_address(ip)
    if a.is_loopback:
        return "own"
    return "scanners" if activity_story.within(SCANNERS, a) else ""


def narrowed(c):
    """Whether more than a time is chosen."""
    return any(x is not None for x in (c.net, c.sig, c.kind, c.asked, c.host, c.country, c.region, c.area, c.town, c.story, c.pattern, c.behaviour))


def became(story, cases):
    """The story that this one became part of, "" when it did not."""
    to, passed = story, set()
    while (then := (cases.get(to) or {}).get("into")) in cases and then not in passed:
        passed.add(then)
        to = then
    return to if to != story else ""


def day_start(day):
    """When a loaded report day began, in seconds; None when it does not say."""
    at = getattr(day, "start", None)
    return at.timestamp() if hasattr(at, "timestamp") else at if isinstance(at, (int, float)) else None


def own_reports(days, ips, titles):
    """{address: {(report, day): records}} of these addresses in the Shadowserver data of the loaded days."""
    out = collections.defaultdict(collections.Counter)
    for d in days:
        at = day_start(d)
        day = visitors.when(at)[:10] if at else ""
        for e in d.events:
            for ip in {e.get(k) for k in ("src_ip", "dst_ip", "ip")} & ips:
                name = str(e.get("report") or e.get("source") or "")
                out[ip][str((titles.get(name) or {}).get("title") or e.get("source_label") or name or "Shadowserver report"), day] += 1
    return out


class Activity:
    """ctx: audit (auth's Audit), and where there are any memory (visitor_memory.Memory), sessions (auth's Sessions), days (the
    loaded days of both platforms), cases (activity_cases.Cases), groups (activity_groups.Groups), restarts (when Looking Glass started),
    answered (Answered.before), pages (how many routes the application has), place (activity_place.Place), organisation (its name), settings (the
    constituency), gate (abuse_gate.Gate.state), cve_card, technique (a CVE's record, a technique's name), data_dir (this
    installation's own weights)."""

    def __init__(self, seen, ctx):
        self.seen, self.ctx = seen, ctx
        self.bases = respcache.ResultCache(size=1)               # what all choices of one reading share
        self.answers = respcache.ResultCache(size=64)
        self.profiles = respcache.ResultCache(size=32)
        self.previews = respcache.ResultCache(size=1)            # one a reading: it goes through every request again
        self.own = respcache.ResultCache(size=2)
        self.places = respcache.ResultCache(size=WHERE_KEPT)     # {host: its Where}, the ones not seen for longest out first
        self.lists = None                                        # what they were looked up in
        self.unwritten = False                                   # the cases of the last reading could not be saved
        self.groups = ctx.get("groups") or activity_groups.Groups("", lambda: None, lambda: False)
        self.told_at = 0                                         # the reading the stories of the whole log were last worked out of

    # ---- what one reading holds
    def base(self, got):
        return self.bases.get(got["t"], lambda: self._base(got))

    def _lists_now(self):
        """What the answers on a host come from, as it is in use now: other files or other name matches, another value."""
        s = offline_regions.status(page=True)
        matches = region_matches.Matches(self.ctx["data_dir"]).version() if "data_dir" in self.ctx else None
        return offline_networks.version(), offline_regions.version(), s["state"], s["source"], s["date"], s["said"], matches

    def _placed(self, keys):
        """{host: its Where} of a reading. keys: {address: its host}. Only a host that was not there lately is looked up."""
        lists, out = self._lists_now(), {}
        if lists != self.lists:
            self.places.clear()
            self.lists = lists
        for ip, key in keys.items():
            if key not in out:                                   # lists in the key: another reading at the same moment may still have the old ones
                out[key] = self.places.get((lists, key), functools.partial(self._where, ip))
        return one_point(out)

    def _where(self, ip):
        net, country = offline_networks.of(ip)
        region, city, at = offline_regions.with_city(ip)         # for this page alone: never into a story, a case, the bell or a file
        return Where(named(str(net or UNKNOWN))[:TEXT_SHOWN], str(country or UNKNOWN)[:TEXT_SHOWN], region.key, (region.name or "")[:TEXT_SHOWN], (city or "")[:TEXT_SHOWN], at, left_out(ip))

    def _known_kinds(self, pages):
        """The kinds of the reading before, so that only new ones are looked up; none when a route came since. A route is never taken
        away, and nothing else decides what a page is (exists in visitors.py)."""
        with self.bases.lock:
            return next((b["kinds"] for b in self.bases.data.values() if b["pages"] == pages), {})

    def _base(self, got):
        pages = self.ctx["pages"]() if "pages" in self.ctx else None      # before the look-ups: a route that comes meanwhile counts as new
        by, known, exists = got.get("by") or {}, self._known_kinds(pages), self.seen.exists
        keys = {ip: visitor_memory.key(ip) for ip in by}
        rows, where, kinds = [], self._placed(keys), {}
        for ip, es in by.items():
            key = keys[ip]
            for raw in es:
                e = event(raw)
                what = (e.path, e.status, e.reason)
                if what not in kinds:                            # a page is looked up once, however often it was asked for
                    kinds[what] = (known[what][0] if what in known else kind_of(e, exists), shown(about(e)))
                rows.append(Row(e, key, *kinds[what], client(e), int(e.t // HOUR)))
        rows.sort(key=lambda r: r.e.t)
        ts, first = [r.e.t for r in rows], {}
        for r in rows:
            first.setdefault(r.key, r.e.t)
        facts = self._facts(ts[0] if ts else got["t"], got["t"])
        for k in facts["scanners"] & where.keys():
            where[k] = where[k]._replace(left="scanners")
        answered = self.ctx["answered"](got["t"]) if "answered" in self.ctx else None
        return {"rows": rows, "ts": ts, "where": where, "kinds": kinds, "pages": pages, "first": first, **facts, "answered": answered, "gaps": self._gaps(ts, got, facts["jumps"]),
                "unsure": got.get("unsure", {}), "not_kept": got.get("not_kept", {})}

    def _gaps(self, ts, got, jumps):
        """[(from, to, why)] in the order of time: where the log may miss something. Before a restart: from the last line on."""
        starts = self.ctx["restarts"]() if "restarts" in self.ctx else []
        before = [(ts[i - 1], t, "restart") for t in starts if (i := bisect.bisect_right(ts, t))]
        return sorted([*before, *((a, b, "unreadable") for a, b in got.get("unread", ())), *((a, b, "clock") for a, b in jumps)])

    def _signs(self, records, now):
        """What signin_watch.py and the known browsers say of the sign-ins, and a line among the sources."""
        own, half, failed = self.ctx["audit"].is_selftest, [], ""
        try:
            half = unfinished(records, now, own)
        except Exception:                                        # as on the Audit portal: it never takes the page away
            logging.getLogger("looking-glass").exception("LG Activity: the unfinished sign-ins could not be worked out")
            failed = "Not available: the analysis failed. Details are in the service log."
        return {"half": half, "usual": with_known_browser(records, own)}, source("Incomplete sign-ins", not failed, failed, now)

    def _facts(self, since, now):
        """Sign-ins, changes and tries at decoy names from the audit log since then (known: finished sign-ins before it), jumps of the
        clock, the locks and the open sessions. Accounts by their reference only."""
        records, refs, familiar = self.ctx["audit"].records(), {}, now - FAMILIAR
        signins, known, changes, decoys, lost, jumps, last = [], [], [], [], [], [], None
        for r in records:
            t, what = r.get("t"), r.get("event")
            if isinstance(t, bool) or not isinstance(t, (int, float)):
                continue
            if last is not None and last - t >= CLOCK and last >= since:
                jumps.append((t, last))
            last = t
            if t < (min(familiar, since) if what == "login" else since) or self.ctx["audit"].is_selftest(r):
                continue
            ip, user = visitors.address(r.get("ip")), str(r.get("user") or "")
            if user not in refs:
                refs[user] = people.person_label(user)
            if r.get("decoy") is True or what == "decoy_signup":
                decoys.append((t, ip))
            if what in ("login", "login_failed", "login_locked"):
                (signins if t >= since else known).append((t, ip, what == "login", refs[user]))
            elif what == "audit_write_failed":
                lost.append((t, "audit"))
            elif what in audit_portal.PRIVILEGED:
                changes.append((t, audit_portal.LABEL.get(what, what), refs[user], ip))
        signs, incomplete = self._signs(records, now)
        located = offline_regions.status(page=True)
        sessions = self.ctx.get("sessions")
        states, spared, scanners, memory = self._memory(now)
        door = visitor_memory.door(time.time())
        days = self.ctx["days"]() if "days" in self.ctx else []
        unread = getattr(records, "unread", "")
        sources = [source("Audit log", not unread, unread, last), incomplete, *(source(name, not unread, unread, last) for name in ("Failed sign-ins", "Sign-up conflicts")),
                   source("Open sessions", said="" if sessions else "Not configured.", at=now if sessions else None), *memory[:2],
                   source("Server firewall", not door.get("late"), "No current status: the last sync is overdue." if door.get("late") else "" if door else "Not configured."),
                   *memory[2:], source("Decoy accounts", not unread, unread, last), self._gate(now), *self._lists(located), self._reports(days, now)]
        return {"signins": signins, "known": known, "changes": changes, "decoys": decoys, "lost": lost, "jumps": jumps, **signs,
                "states": states, "spared": spared, "scanners": scanners, "sources": sources, "located": located, "own": self._own(days), "firewall": door.get("out"),
                "sessions": [(visitors.address(s["ip"]), people.person_label(s["user"]), s["created"], s["id"]) for s in sessions.list()] if sessions else []}

    def _memory(self, now):
        """({host: its state}, hosts that form no story, Shadowserver's scanners by name, the lines of three sources)."""
        names, memory = ("Visitor memory", "Lock register", "Exceptions"), self.ctx.get("memory")
        if memory is None:
            return {}, set(), set(), [source(name, said="Not configured.") for name in names]
        try:
            by = memory.read()["by"]
        except (visitor_memory.Damaged, OSError):
            return {}, set(), set(), [source(name, False, "Not available: the file cannot be read. Locks are not shown.") for name in names]
        states = {k: {"state": r["state"] if memory.locked(r, time.time()) else "watch", "until": r["until"], "since": r.get("since"),
                      "why": [LOCK_WORDS.get(w, w) for w in r["why"]], "spared": str(r.get("spared", ""))} for k, r in by.items()}
        why = {k: str(r.get("spared", "")) for k, r in by.items()}
        return (states, {k for k, w in why.items() if w.startswith(NO_STORY)}, {k for k, w in why.items() if w.startswith(NO_STORY[1])},
                [source(name, at=now) for name in names])

    def _gate(self, now):
        state = self.ctx["gate"]() if "gate" in self.ctx else None
        if not state:
            return source("Abuse protection", said="Not configured.")
        return source("Abuse protection", at=now) if state["per_second"] else source("Abuse protection", said="Not configured: no limit on requests is set.")

    @staticmethod
    def _lists(located):
        """The files an address is looked up in. located: what offline_regions.py says of the one of regions and cities."""
        s = offline_networks.status()
        said = {"off": "Not configured: the lists are switched off.", "missing": "The lists have not been downloaded yet.", "damaged": "The lists cannot be read.",
                "reading": "The lists are being read."}.get(s["state"], "")
        at = calendar.timegm(time.strptime(s["fetched"], "%Y-%m-%d")) if s["fetched"] else None
        cities = "" if located["state"] == "ready" else f"Countries only: {located['said'] or 'this server has no file of regions and cities'}."
        ok = s["state"] not in ("missing", "damaged")
        return source("Network lookup", ok, said, at, outdated=s["old"]), source("Location lookup", ok, said or cities, at, outdated=s["old"] or located["old"])

    @staticmethod
    def _reports(days, now):
        newest = max((t for d in days if (t := day_start(d))), default=None)
        return source(OUR_REPORTS, bool(days), "" if days else "No report day is loaded.", newest, now)

    def _own(self, days=None):
        """The addresses in our own Shadowserver data; days: those loaded now, when none are named (outside_sources.py)."""
        if days is None:
            days = self.ctx["days"]() if "days" in self.ctx else []
        return self.own.get(tuple(respcache.day_key(d) for d in days), lambda: own_addresses(days))

    # ---- one answer
    def chosen(self, c, got=None):
        """(the reading, the choice with its moment). The moment is never later than the reading. got: a reading that is there already."""
        got = got or self.seen.read()                            # its lock is free again from here on
        return got, c._replace(asof=got["t"] if c.asof is None else min(c.asof, got["t"]))

    def answer(self, c, got=None, ends=False):
        """The kept answer, and on it the cases as they are at this moment: a person changes them between two readings. ends: for somebody who
        may end sessions, so each open one has its id, the one auth.py's list and route for ending it use; nobody signs in with it."""
        got, c = self.chosen(c, got)
        whole = EVERYTHING._replace(asof=got["t"])
        if c != whole and "cases" in self.ctx:
            self._whole(got)                                     # so that each story has its case first
        out, inner = self._kept(got, c)
        found, (cases, line) = inner["stories"], self._cases()      # least: activity_story.py's limit was reached, there may be more than are counted
        into = "" if any(s["id"] == c.story for s in found) else became(c.story, cases or {})
        stories = [{**s, "case": None} for s in found] if cases is None else activity_story.with_cases(found, cases, remembered=c == whole)
        linked, kept = self._linked(got, c.asof, cases is not None)
        links, joined = self._links(got, c.asof, stories[:STORIES], cases or {}, linked), self._joined(linked)
        out = {**out, "hosts": [{**h, "link": joined.get(h["ip"])} for h in out["hosts"]], **({"host": {**out["host"], "link": joined.get(c.host)}} if "host" in out else {}),
               "groups": kept}
        if ends:
            out = {**out, "got": {**out["got"], "session_list": [{**s, "id": i} for s, i in zip(out["got"]["session_list"], inner["session_ids"], strict=True)]}}
        return {**out, "top": top(out, stories, inner["hostile"]), "map": {**out["map"], **self._here()}, "stories": [{**self._story(s), "link": links.get(s["id"])} for s in stories[:STORIES]],
                "more": {**out["more"], "stories": max(0, len(stories) - STORIES), "stories_least": inner["least"]}, "sources": [*out["sources"], *line], "abuse": self._abuse(got), "into": into, "results": activity_cases.RESULTS}

    def live(self, c, ends=False):
        """The same answer from the last reading, whoever made it: a question that asks itself again and again never has the log read. The
        rounds of visitor_memory.py read it once a minute for everybody."""
        got = self.seen.got
        if not got or "t" not in got:
            return {"state": "waiting", "asof": None, "live": {"slowed": False, "next": LIVE_EVERY}}
        ts = self.base(got)["ts"]
        slowed = len(ts) - bisect.bisect_left(ts, got["t"] - LIVE_EVERY) >= FLOOD
        return {**self.answer(c, got, ends), "live": {"slowed": slowed, "next": LIVE_SLOWED if slowed else LIVE_EVERY}}

    def ring(self):
        """The stories of the whole log for the administrators' bell, from the last reading, whoever made it (activity_bell.py). Its choice is
        everything, so own monitoring and Shadowserver's scanners are in none of them. What cannot be read changes nothing. With the bell off
        nobody is told, and they are worked out once an hour, for the cases and for the groups of linked hosts."""
        got = self.seen.got
        readable = bool(got) and got["state"] in ("ok", "empty")
        if not activity_bell.on():
            activity_bell.BELL.rest()
            if readable and self.groups.able() and got["t"] - self.told_at >= HOUR:
                self._whole(got)
            return
        if not readable:
            return
        found, cases = self._whole(got)[0], self._cases()[0]
        if cases is not None:
            activity_bell.BELL.look(activity_story.bell(found, cases), {s["id"]: s["acted"] for s in found},
                                    {**{s["id"]: 0 for s in found}, **{i: r["worse"] for i, r in cases.items()}}, activity_story.RINGS)

    def _abuse(self, got):
        """The abuse protection as it is now, and what its limits would have done to the log. rate: None where nobody can say."""
        state = self.ctx["gate"]() if "gate" in self.ctx else None
        base, floods = self.base(got), (state or {}).get("floods", [])
        may, why = activity_switches.offered(self.ctx)

        def named_host(ip):
            k = visitor_memory.key(ip)
            return {"ip": k, "net": base["where"].get(k, NOWHERE).net}
        return {"rate": bool(state and state["per_second"]) if "gate" in self.ctx else None, "lock": bool(state["lock"]) if state else False if "gate" in self.ctx else None,
                "bell": activity_bell.on(), "may": may, "why": why, "steps": list(abuse_gate.STEPS), **{k: state[k] if state else None for k in ("per_second", "burst", "lock_over", "refused", "slowed")},
                "floods": [{**f, **named_host(f["ip"])} for f in floods[:PREVIEWED]], "floods_more": max(0, len(floods) - PREVIEWED),
                "preview": self.previews.get(got["t"], lambda: self._preview(base, state, named_host, self._would_tell(got)))}

    def _would_tell(self, got):
        """Of how many attack stories in the whole log the bell would tell, had nobody taken one yet. None where no case is kept."""
        if "cases" not in self.ctx:
            return None
        return len(activity_story.bell(self._whole(got)[0]))

    @staticmethod
    def _preview(b, state, named_host, alerts):
        """abuse_gate.replay() over every request of the reading, with counters of its own: the gate itself is not touched. None: no request."""
        good = {visitor_memory.key(s[1]) for s in (*b["known"], *b["signins"]) if s[2] and s[1]}

        def spared(ip):
            k = visitor_memory.key(ip)
            why = b["states"].get(k, {}).get("spared", "")       # an exception's own words stay out: a person typed them
            return "covered by an exception" if why.startswith(NO_STORY[0]) else why or ("somebody signed in from it" if k in good else "")
        p = abuse_gate.replay((r.e for r in b["rows"]), *((state or {}).get(k, 0) for k in ("per_second", "burst", "lock_over")), spared)
        if not p["asked"]:
            return None
        return {**p, "alerts": alerts, "own_limits": bool(state and state["per_second"]), "gaps": len(b["gaps"]), "rows": [{**r, **named_host(r["ip"])} for r in p["rows"][:PREVIEWED]],
                "more": max(0, len(p["rows"]) - PREVIEWED)}

    def _here(self):
        """Our own place on the map and its label."""
        name = shown_name(self.ctx["organisation"]()) if "organisation" in self.ctx else ""
        return {"label": f"Looking Glass ({name})" if name else "Looking Glass", "home": self.ctx["place"].get() if "place" in self.ctx else None}

    def _kept(self, got, c):
        return self.answers.get((got["t"], c), lambda: self._answer(got, c))

    def _whole(self, got):
        """_stories() of the whole log as it is now, worked out once a reading for the bell, the cases and the page; none of a log that
        could not be read."""
        return self.answers.get((got["t"], "stories"), lambda: self._work_out(got)) if got["state"] in ("ok", "empty") else ([], False)

    def _work_out(self, got):
        """Without the counts of the page: the bell's round needs none of them."""
        self.told_at = got["t"]
        b, c = self.base(got), EVERYTHING._replace(asof=got["t"])
        upto = b["rows"][:bisect.bisect_right(b["ts"], c.asof)]
        rows = [r for r in upto if not b["where"][r.key].left]
        first, last = self._full_hours(b, c.asof)
        facts = {**self._narrow(b, c, {}, max(0, last - first) // 24), "answered": self._last_answered(b, len(rows) < len(upto))}
        found, least = self._stories(b, c, rows, {}, facts, self._cases()[0] or {})
        if "cases" in self.ctx:
            self._remember(found, c.asof, self._signed(b, c.asof))
        return found, least

    def _within(self, got, c):
        """(hosts, kinds or None) of the chosen story and pattern, None when neither is chosen. One that is not there has no hosts."""
        hosts, kinds = None, None
        if c.story is not None:
            found = self._kept(got, EVERYTHING._replace(asof=c.asof))[1]["stories"]
            hosts = {k for s in found if s["id"] == c.story for k in s["keys"]}
        if c.pattern is not None:
            p = self._pattern(got, c)
            mine, kinds = ({k for k, _rs in p.hosts}, {r.kind for r in p.rows}) if p else (set(), set())
            hosts = mine if hosts is None else hosts & mine
        return None if hosts is None else (hosts, kinds)

    def _pattern(self, got, c):
        """The chosen pattern as it is in the choice without it; when a place or a kind leaves too little of it to be one, as it is in the
        whole of that time."""
        whole = EVERYTHING._replace(start=c.start, end=c.end, asof=c.asof, with_own=c.with_own, with_scanners=c.with_scanners)
        return next((p for x in (c._replace(pattern=None), whole) for p in self._kept(got, x)[1]["patterns"] if p.id == c.pattern), None)

    def _cases(self):
        """(what is remembered of each story, or None when it cannot be read; its line among the sources)."""
        store = self.ctx.get("cases")
        if store is None:
            return {}, []
        try:
            cases = store.read()
        except (activity_cases.Damaged, OSError):
            return None, [source("Cases", False, "Not available: the case file cannot be read. Case status is not shown.")]
        return cases, [source("Cases", not self.unwritten, "New cases cannot be saved." if self.unwritten else "")]

    def _remember(self, found, now, signed):
        """The stories of the whole log as it is now go into the cases. Never those of a choice or of an earlier moment: they are parts,
        and would stand in the place of the whole ones. signed: _signed(). Without the cases no group is taken in: a story could get another id."""
        try:
            cases = self.ctx["cases"].update(found, now, self.ctx["audit"]) or {}
            self.unwritten = False
        except (activity_cases.Damaged, OSError):
            self.unwritten = True
            return
        here = {s["id"] for s in found}
        self.groups.update(found, now, self.ctx["audit"], [i for i, r in cases.items() if i not in here and not signed.isdisjoint(r["keys"])])

    # ---- how the hosts behaved, and which are linked
    @staticmethod
    def _signed(b, asof):
        """The hosts somebody signed in from in the month before that moment or since, or has a session open from."""
        return {visitor_memory.key(s[1]) for s in (*b["known"], *b["signins"]) if s[2] and s[1] and s[0] >= asof - activity_story.LEARN} | {visitor_memory.key(s[0]) for s in b["sessions"] if s[0]}

    def _names(self, got, asof):
        """{host: its name} at a moment, from all of its lines up to it, whatever is chosen."""
        def work_out():
            b = self.base(got)
            return activity_names.named(b["rows"][:bisect.bisect_right(b["ts"], asof)], self._signed(b, asof))
        return self.answers.get((got["t"], "names", asof), work_out)

    def _behaviour(self, b, asof, host):
        """The name of one host with its signs."""
        spared = b["states"].get(host, {}).get("spared", "")
        return activity_names.told([r for r in b["rows"][:bisect.bisect_right(b["ts"], asof)] if r.key == host], host in self._signed(b, asof), spared.startswith(NO_STORY[0]))

    def _linked(self, got, asof, known):
        """({id: (story, its earlier groups)} of the stories with a link at a moment, what the page says of the groups' file). From the whole log:
        in a part of it a common name would look like a rare one. One host alone is linked where it repeats what an earlier group did.
        known: whether the cases can be read. Without them nobody can say which group is forgotten, so none is told of."""
        def work_out():
            found = self._whole(got)[0] if asof == got["t"] else self._kept(got, EVERYTHING._replace(asof=asof))[1]["stories"]
            kept, out = self.groups.read(got["t"]), {}
            find = self.groups.finder(kept)
            for s in found:
                earlier = find(s["trace"]) if known and s["trace"] else []
                if link := s["link"] or (self.groups.alike(s["trace"], earlier[0][1]) if earlier else None):
                    out[s["id"]] = {**s, "link": link}, earlier
            return out, {k: kept[k] for k in ("state", "full", "from")}
        return self.answers.get((got["t"], "linked", asof, known), work_out)

    @staticmethod
    def _joined(linked):
        """{host: the story that links it, and how strongly}."""
        return {k: {"story": i, "strength": s["link"]["strength"]} for i, (s, _earlier) in linked.items() for k in s["trace"]["began"]}

    def _links(self, got, asof, stories, cases, linked):
        """{story: what the page tells of its linked hosts}. cases: as activity_cases.py keeps them; linked: _linked()."""
        b = self.base(got)
        mine = [s for s in stories if s["id"] in linked]
        drawn = {s["id"] for s in mine[:activity_names.LINKED]}
        hosts, rows = {k for i in drawn for k in linked[i][0]["trace"]["began"]}, {}
        if hosts:
            rows = activity_patterns.grouped((r for r in b["rows"][:bisect.bisect_right(b["ts"], asof)] if r.key in hosts), lambda r: r.key)
        still = {self.groups.mark("id", i): i for i, r in cases.items() if not r.get("into")} if any(linked[s["id"]][1] for s in mine) else {}

        def net(k):
            return "" if (name := b["where"].get(k, NOWHERE).net) == UNKNOWN else name
        return {s["id"]: activity_groups.link(linked[s["id"]][0], s["case"], [(g, still.get(i)) for i, g in linked[s["id"]][1]], rows=rows if s["id"] in drawn else None,
                                              locked=lambda k: b["states"].get(k, {}).get("state", "watch") != "watch", net=net) for s in mine}

    def _answer(self, got, c):
        """(the answer without its stories, {"stories", "least", "patterns", "session_ids", "hostile"} for what is built on it)."""
        whole = c == EVERYTHING._replace(asof=got["t"]) and got["state"] in ("ok", "empty")      # all of a log that could be read
        b, within = self.base(got), self._within(got, c)
        upto = b["rows"][:bisect.bisect_right(b["ts"], c.asof)]      # in the order of time
        sees = b["ts"][0] if b["ts"] else None
        usual_from, this_hour = self._full_hours(b, c.asof)
        start, end = self._period(c, sees)
        tally = Tally(c, b["where"], usual_from, within, self._earlier(c, start, end, sees), names=self._names(got, c.asof)).run(upto)
        gaps = [(x, min(y, c.asof), why) for x, y, why in b["gaps"] if x <= c.asof]
        usual = self._usual(tally, usual_from, this_hour, gaps)
        facts = self._narrow(b, c, tally.by, usual["days"])
        hosts, more_hosts = self._hosts(tally, b, facts)
        rankings, more = self._rankings(tally, facts)
        hours = sorted(tally.hours.items())
        longest = sorted(gaps, key=lambda x: x[0] - x[1])[:GAPS_MAX]
        changes = sorted(facts["changes"], reverse=True)
        attempts = sorted(facts["signins"], key=lambda s: s[0], reverse=True)
        if whole:
            found, least = self._whole(got)
        else:
            found, least = self._stories(b, c, tally.rows, tally.by, facts, self._cases()[0] or {}) if tally.rows else ([], False)
        patterns = activity_patterns.found(tally.rows, lambda k: b["where"][k].net, UNKNOWN)
        places, more_places = on_map(hosts, tally.by, b["where"], b["first"], c.asof, sees)
        lists = offline_networks.status()
        good = {visitor_memory.key(s[1]) for s in (*b["known"], *b["signins"]) if s[2] and s[1]}      # hosts somebody signed in from
        hostile = {k: n for k, rs in tally.by.items() if k not in good and (n := sum(1 for r in rs if r.kind in HOSTILE))}
        more.update(hosts=more_hosts, gaps=len(gaps) - len(longest) + got.get("unread_more", 0), hours=max(0, len(hours) - HOURS_MAX), changes=max(0, len(changes) - CHANGES_MAX),
                    log=max(0, len(tally.rows) - LOG_MAX), attempts=max(0, len(attempts) - LOG_MAX), sessions=max(0, len(facts["open"]) - STORY_HOSTS),
                    map=more_hosts["different"], **more_places)
        signins = sum(1 for s in facts["signins"] if s[2])
        out = {"state": got["state"], "why": STATE_WORDS.get(got["state"], ""), "asof": c.asof, "sees_from": sees, "cut": bool(got.get("older")),
               "left_out": {k: tally.left[k] for k in ("own", "scanners")}, "notes": NOTES,
               "headline": self._headline(tally, facts, hostile, good, found) if got["state"] in ("ok", "empty") else {"text": STATE_WORDS[got["state"]], "tone": "warn"},
               "metrics": self._metrics(b, c, tally, facts, start, end), "behaviours": activity_names.tiles(tally.names[k] for k in tally.by), "top10": self._top10(tally),
               "gaps": [list(x) for x in sorted(longest)], "more": more,
               "numbers": {"events": len(tally.rows), "hosts": len(tally.by), "networks": len(tally.nets.keys() - {UNKNOWN}), "kinds": {k: tally.kinds[k] for k in KINDS},
                           "signins": signins, "signins_failed": len(facts["signins"]) - signins, "decoys": len(facts["decoys"]), "locked": len(facts["locks"])},
               "hours": [[h * HOUR, dict(n)] for h, n in hours[-HOURS_MAX:]], "usual": usual,
               "week": [tally.week[d * 24:d * 24 + 24] for d in range(7)], "rankings": rankings, "ranking_facts": self._ranking_facts(tally, rankings), "hosts": hosts,
               "patterns": self._patterns(patterns, tally, b, start, end), "map": {**places, "list_date": lists["fetched"], "city_file": b["located"]["state"] == "ready", "located": b["located"]},
               "got": {"answered": tally.answered, "bytes": tally.bytes if tally.sized else None, "signed_in": signins, "sessions": facts["sessions"],
                       "session_list": [{"who": who, "ip": ip, "since": since} for ip, who, since, _id in facts["open"][:STORY_HOSTS]],
                       "half": len(facts["half"]), "found": sum(1 for r in tally.rows if r.kind == "file" and 200 <= r.e.status < 300),
                       "beyond": sum(1 for r in tally.rows if r.kind == "page" and 200 <= r.e.status < 300 and r.key not in good and not open_to_all(r.e.path))},
               "attempts": [{"t": t, "ip": ip, "ok": fine, "who": who} for t, ip, fine, who in attempts[:LOG_MAX]],
               "changes": [{"t": t, "what": what, "who": who, "ip": ip} for t, what, who, ip in changes[:CHANGES_MAX]],
               "log": [self._line(i, tally.rows[i]) for i in range(len(tally.rows) - 1, max(-1, len(tally.rows) - 1 - LOG_MAX), -1)],
               "sources": [source("Web server log", got["state"] in ("ok", "empty"), STATE_WORDS.get(got["state"], "")
                                  or (f"{shares.count(got['bad'], 'event', sep='')} could not be read." if got.get("bad") else ""), got["t"], gaps=len(gaps)), *b["sources"]]}
        if c.host is not None:
            out["host"] = {**self._host(c.host, tally, b, facts), "behaviour": self._behaviour(b, c.asof, c.host),
                           "followed": activity_followed.followed(b, c.asof, c.host, self._signed(b, c.asof))}
        return out, {"stories": found, "least": least, "patterns": patterns, "session_ids": [s[3] for s in facts["open"][:STORY_HOSTS]], "hostile": sum(hostile.values())}

    @staticmethod
    def _full_hours(b, asof):
        """(the first full hour of the log within the last USUAL_DAYS, the hour of that moment)."""
        first = max(b["ts"][0] if b["ts"] else asof, asof - USUAL_DAYS * DAY)
        return int(-(-first // HOUR)), int(asof // HOUR)

    @staticmethod
    def _period(c, sees):
        """From when to when the choice goes."""
        end = c.asof if c.end is None else min(c.end, c.asof)
        return min(end, c.start if c.start is not None else sees if sees is not None else end), end

    @staticmethod
    def _earlier(c, start, end, sees):
        """(length, how many) of the earlier periods to compare with: only whole ones that the log holds."""
        length = end - start
        if c.start is None or c.hour is not None or sees is None or length <= 0 or start <= sees:
            return 0, 0
        return length, min(BEFORE, int((start - sees) // length))

    @staticmethod
    def _last_answered(b, left):
        """When Looking Glass last answered, for the story of a log that ended. Whoever is left out of the page is in the log all the same:
        while one of them was the last, nothing is said of its end. left: whether anybody is left out."""
        t = b["answered"]
        return None if t is not None and left and t - b["ts"][-1] < activity_story.SILENT else t

    @staticmethod
    def _headline(tally, facts, hostile, good, stories):
        failed = sum(1 for s in facts["signins"] if not s[2] and (not s[1] or visitor_memory.key(s[1]) not in good))
        kinds = collections.Counter(r.kind for k in hostile for r in tally.by[k])
        return headline(len(hostile), kinds, failed, len(facts["half"]), any(s["got"].get("signed_in") for s in stories))

    def _metrics(self, b, c, tally, facts, start, end):
        keys = tally.by.keys() | {r.key for rows in tally.before for r in rows} if narrowed(c) else None
        failed = [s[0] for s in b["signins"] if not s[2] and s[0] < start and (keys is None or (s[1] and visitor_memory.key(s[1]) in keys))]
        before = [(rows, sum(1 for t in failed if start - (i + 1) * tally.length <= t < start - i * tally.length)) for i, rows in enumerate(tally.before)]
        return metrics(tally.rows, [s[0] for s in facts["signins"] if not s[2]], start, end, before, {"locks": len(facts["locks"]), "firewall": b["firewall"]})

    def _top10(self, tally):
        def most(of):
            return [self._line(i, tally.rows[i]) for i in heapq.nlargest(TOP10, (i for i, r in enumerate(tally.rows) if of(r.e)), key=lambda i: of(tally.rows[i].e))]
        return {"largest": most(lambda e: e.size), "slowest": most(lambda e: e.ms)}

    @staticmethod
    def _ranking_facts(tally, rankings):
        """For each row of a ranking: how many hosts, the last event, and how often in the usual period of the same length."""
        of = {"networks": lambda r, w: w.net, "countries": lambda r, w: w.country, "clients": lambda r, w: r.client, "reasons": lambda r, w: r.asked if r.kind == "tls" else None,
              "files": lambda r, w: r.asked if r.kind in ("file", "missing") else None}
        out = {}
        for name, text in of.items():
            hosts, last = {x[0]: set() for x in rankings[name]}, {}
            for r in tally.rows:
                if (t := text(r, tally.where[r.key])) in hosts:
                    hosts[t].add(r.key)
                    last[t] = r.e.t
            before = [collections.Counter(t for r in rows if (t := text(r, tally.where[r.key])) in hosts) for rows in tally.before]
            out[name] = [[len(hosts[t]), last.get(t), baseline([n[t] for n in before])["usual"]] for t in hosts]
        return out

    @staticmethod
    def _patterns(found, tally, b, start, end):
        before = [{p.id: len(p.rows) for p in activity_patterns.found(rows, lambda k: b["where"][k].net, UNKNOWN)} for rows in tally.before] if found else []
        return {"rows": [activity_patterns.told(p, start, end, baseline([n.get(p.id, 0) for n in before])["usual"]) for p in found[:activity_patterns.SHOWN]],
                "more": max(0, len(found) - activity_patterns.SHOWN)}

    @staticmethod
    def _usual(tally, start, end, gaps):
        """What an hour of this choice usually holds, from the whole hours before this one; hours inside a gap do not count."""
        days = max(0, end - start) // 24
        if days < USUAL_LEAST:
            return {"days": days, "hour": None, "kinds": {}}
        silent = {h for a, b, _why in gaps for h in range(max(start, int(a // HOUR) + 1), min(end, int(b // HOUR)))}
        hours = [h for h in range(start, end) if h not in silent]
        nothing = collections.Counter()
        counts = [tally.usual.get(h, nothing) for h in hours]
        if not counts:
            return {"days": days, "hour": None, "kinds": {}}

        def normal(values):
            return [round(x, 1) for x in unusual_detect.normal(values)]
        return {"days": days, "hour": normal([sum(n.values()) for n in counts]), "kinds": {k: normal([n[k] for n in counts]) for k in KINDS}}

    @staticmethod
    def _narrow(b, c, by, days):
        """The facts that belong to the choice: with nothing chosen but the time all of that time, else those of the chosen hosts (by)."""
        some, keys = narrowed(c), {}

        def ours(ip):
            if not some:
                return True
            if ip not in keys:
                keys[ip] = bool(ip) and visitor_memory.key(ip) in by
            return keys[ip]
        timed = some or any(x is not None for x in (c.hour, c.start, c.end))
        locked = {k: s for k, s in b["states"].items() if s["state"] != "watch" and (not timed or k in by)}
        return {"signins": [s for s in b["signins"] if in_time(c, s[0]) and ours(s[1])], "changes": [x for x in b["changes"] if in_time(c, x[0]) and ours(x[3])],
                "locks": locked, "decoys": [d for d in b["decoys"] if in_time(c, d[0]) and ours(d[1])], "own": b["own"], "learned_days": days,
                "spared": b["spared"], "lost": [x for x in b["lost"] if in_time(c, x[0])], "usual": b["usual"],
                "half": [x for x in b["half"] if in_time(c, x[0]) and ours(x[1])],
                "sessions": sum(1 for s in b["sessions"] if ours(s[0])), "open": [s for s in b["sessions"] if ours(s[0])]}

    @staticmethod
    def _rankings(tally, facts):
        failed = collections.Counter(visitor_memory.key(ip) for _t, ip, good, _ref in facts["signins"] if ip and not good)
        why = collections.Counter(w for s in facts["locks"].values() for w in s["why"])
        lists = {"networks": tally.nets, "countries": tally.countries, **tally.texts, "signins": failed, "locks": why}
        both = {name: ranked(n, tally.other[name]) for name, n in lists.items()}
        return {name: x[0] for name, x in both.items()}, {name: x[1] for name, x in both.items()}

    def _hosts(self, tally, b, facts):
        """Hosts for a second look: locked ones first, then by what was no page, then by how much."""
        def order(x):
            key, rs = x
            return key not in facts["locks"], -sum(1 for r in rs if r.kind not in ("page", "left")), -len(rs), key
        top = sorted(tally.by.items(), key=order)[:HOSTS_MAX]
        good = {visitor_memory.key(ip) for _t, ip, ok, _ref in facts["signins"] if ok and ip}
        return ([{**self._row(key, rs, b, good), "behaviour": activity_names.words(tally.names[key])} for key, rs in top],
                {"different": len(tally.by) - len(top), "n": len(tally.rows) - sum(len(rs) for _k, rs in top)})

    @staticmethod
    def _row(key, rs, b, good):
        es, state = [r.e for r in rs], b["states"].get(key) or {}
        w, sizes = b["where"].get(key, NOWHERE), [e.size for e in es if e.size is not None]
        return {"ip": key, "n": len(es), "first": es[0].t if es else None, "last": es[-1].t if es else None, **times([e.t for e in es]),
                "ms": median_ms(es), "different": len({r.asked for r in rs}), "state": state.get("state", ""), "why": state.get("why", []),
                "kinds": dict(collections.Counter(r.kind for r in rs)), "bytes": sum(sizes) if sizes else None, "scanner": w.left == "scanners",
                "net": w.net, **whereabouts(w), "signed_in": key in good, "own": any(ip in b["own"] for ip in {e.ip for e in es})}

    def _host(self, key, tally, b, facts):
        rs = tally.by.get(key, [])
        ts, state = [r.e.t for r in rs], b["states"].get(key) or {}
        ips, counts = sorted({r.e.ip for r in rs}), [n for n in tally.peers.values() if n]
        return {**self._row(key, rs, b, {key} if any(s[2] for s in facts["signins"]) else set()),
                "until": state.get("until"), "since": state.get("since"), "median_n": statistics.median(counts) if len(counts) >= MEDIAN_LEAST else None,
                "times": [[r.e.t, r.kind] for r in rs[-LINES_MAX:]], "times_more": max(0, len(rs) - LINES_MAX), "lengths": lengths(ts),
                "ips": ips[:STORY_HOSTS], "ips_more": max(0, len(ips) - STORY_HOSTS)}

    def _told(self, b, e):
        """The kind of an entry for the stories: one that was slowed down counts by what it asked for."""
        kind = b["kinds"][(e.path, e.status, e.reason)][0]
        return kind_of(e._replace(status=302), self.seen.exists) if kind == "limited" else kind

    def _stories(self, b, c, rows, by, facts, cases):
        """(what activity_story.py makes of the chosen entries, whether it reached its limit: then there may be more). by: the entries by host. Who signed in from where it learns from everybody, so a story that has no
        part in the choice is left out; also one of the log itself, which only the whole log can tell."""
        whole = c._replace(asof=None) == EVERYTHING
        signins = [*b["known"], *(s for s in b["signins"] if s[2] and s[0] <= c.asof), *(s for s in facts["signins"] if not s[2])]
        found = activity_story.stories([r.e for r in rows], {**facts, "signins": signins, "links": whole, "signed": self._signed(b, c.asof) if whole else ()}, c.asof if c.end is None else min(c.asof, c.end),
                                       kind=lambda e: self._told(b, e), kept=cases)
        least = len(found) >= activity_story.STORIES
        if not whole:
            found = [s for s in found if any(k in by for k in s["keys"])]
        return [{"link": None, "trace": None, **s, "networks": sorted({b["where"][k].net for k in s["ips"][:STORY_HOSTS] if k in b["where"]} - {UNKNOWN})} for s in found], least

    @staticmethod
    def _story(s):
        """A story within its limits, whatever the module that tells it did, with its case: state, by whom, when, result and note."""
        steps = [{**x, "events": x["events"][:STEP_LINES], "more": max(0, len(x["events"]) - STEP_LINES)} for x in s["steps"][:STEPS]]
        ips, case = s["ips"][:STORY_HOSTS], s["case"]
        return {**{k: v for k, v in s.items() if k not in INSIDE}, "ips": ips, "more": s["more"] + len(s["ips"]) - len(ips),
                "steps": steps, "steps_more": s.get("steps_more", 0) + max(0, len(s["steps"]) - STEPS),
                "case": case and {"state": case["state"], **{k: case.get(k, "") for k in ("by", "result", "note")}, "at": case.get("at")}}

    @staticmethod
    def _line(i, r):
        """One entry. i: its place among the chosen ones, as the steps of a story name them."""
        e = r.e
        return {"i": i, "t": e.t, "ip": e.ip, "kind": r.kind, "method": shown(e.method) if e.status else NO_REQUEST, "path": r.asked if e.status else "",
                "status": e.status, "result": result(e), "reason": "" if e.status else r.asked, "ms": e.ms, "size": e.size, "client": r.client}

    # ---- the profile of a host, or of the hosts of a pattern or a choice
    def profile(self, c, ours=True):
        """(the profile, the addresses in it), or None when the log has nothing of it. ours: for a reader who may know which hosts our own
        Shadowserver reports hold and which are the constituency's; without it the score is worked out anew, as for a stranger."""
        got, c = self.chosen(c)
        return self.profiles.get((got["t"], c, ours), lambda: self._profile(got, c, ours))

    def _profile(self, got, c, ours):
        b, p, what, beyond = self.base(got), None, "host", 0
        if c.host is not None:
            keys = [c.host]
        elif c.pattern is not None and (p := self._pattern(got, c)) is not None:
            what, keys = "pattern", [k for k, _rs in p.hosts]
        elif c.pattern is None and narrowed(c):                  # the hosts of its list, HOSTS_MAX at most
            answer = self._kept(got, c)[0]
            what, keys, beyond = "choice", [h["ip"] for h in answer["hosts"]], answer["more"]["hosts"]["different"]
        else:
            return None
        rows, chosen = b["rows"][:bisect.bisect_right(b["ts"], c.asof)], set(keys)
        by = activity_patterns.grouped((r for r in rows if r.key in chosen), lambda r: r.key)
        if not keys or not all(by.get(k) for k in keys):
            return None
        stories = self._kept(got, EVERYTHING._replace(asof=c.asof))[1]["stories"]
        reports = self._report_names()
        hosts = self._profiled(b, c, keys, by, stories, own_reports(self.ctx["days"]() if ours and "days" in self.ctx else [], {r.e.ip for k in keys for r in by[k]} & b["own"], reports))
        folder = reference_data.folder(os.path.dirname(os.path.abspath(__file__)))
        out = activity_profile.build(hosts, activity_profile.weights(folder, self.ctx.get("data_dir", "")), what=what, gap=median_gap(by), result=result, reports=reports,
                                     card=self.ctx.get("cve_card", lambda _cve: None), technique=self.ctx.get("technique", lambda _id: ""),
                                     others=self._related(rows, by[keys[0]], hosts[0], stories) if what == "host" else None)
        if not ours:
            out = activity_profile.without_reports(out)
        out.update(asof=c.asof, hosts_more=beyond)
        for x in out["exploits"]:
            x["example"] = shown(x["example"])
        if p is not None:
            start, end = self._period(c, b["ts"][0])
            out["pattern"] = activity_patterns.told(p, start, end)
        elif what == "host":
            if ours:
                out["constituent"] = self._constituent(b["where"][keys[0]].net, by[keys[0]][-1].e.ip)
            out.update(place=whereabouts(b["where"][keys[0]]), located=b["located"])
        return out, keys

    def _profiled(self, b, c, keys, by, stories, listed):
        """[activity_profile.Host] of these hosts. listed: own_reports() of their addresses."""
        def of_host(xs):
            out = collections.defaultdict(list)
            for x in xs:
                if x[1] and x[0] <= c.asof:
                    out[visitor_memory.key(x[1])].append(x)
            return out
        seen = visitor_report.rows([r.e for k in keys for r in by[k]], keys, lambda p: p if self.seen.exists(p) else "",
                                   lambda e: b["kinds"][(e.path, e.status, e.reason)][0], visitors.tls_class)
        failed, half = of_host(s for s in b["signins"] if not s[2]), of_host(b["half"])
        ips = {k: {r.e.ip for r in by[k]} for k in keys}
        return [activity_profile.Host(k, b["where"][k].net, by[k], seen[k], [(t, fine, who) for t, _ip, fine, who in failed[k]], [x[0] for x in half[k]],
                                      [s["id"] for s in stories if k in s["keys"]], b["states"].get(k, {}).get("state", "watch") != "watch",
                                      sum((listed[ip] for ip in ips[k] if ip in listed), collections.Counter())) for k in keys]

    @staticmethod
    def _related(rows, mine, h, stories):
        """{host: (its events, {what it has in common with this one})}."""
        signs = {x for x, _n in collections.Counter(r.client for r in mine if r.client and r.kind in HOSTILE).most_common(ALIKE)}
        with_it, alike, n = {k for s in stories if s["id"] in h.stories for k in s["keys"]}, set(), collections.Counter()
        for r in rows:
            n[r.key] += 1
            if r.kind in HOSTILE and r.client in signs:
                alike.add(r.key)
        return {k: (n[k], {w for w, ks in (("Same attack story", with_it), ("Same client signature", alike)) if k in ks}) for k in (with_it | alike) & n.keys()}

    def _constituent(self, net, ip):
        """Whether a host belongs to the constituency; None where none is set, for then everybody would."""
        s = self.ctx.get("settings")
        return bool(s.in_scope(asn_of(net), ip)) if s is not None and s.restricted else None

    @staticmethod
    def _report_names():
        try:
            with open(reference_data.path(os.path.dirname(os.path.abspath(__file__)), "service_reports.json"), encoding="utf-8") as f:
                return json.load(f)["reports"]
        except (OSError, ValueError, KeyError):
            return {}

    def payload(self, t, ip):
        """What the entries of this address at this moment sent: plain text, and the same text as hexadecimal. maybe: where several requests
        for one page came at the same moment, each text it could be; note: what the reader has to know, in words."""
        b = self.base(self.seen.read())
        rows = [r for r in b["rows"][bisect.bisect_left(b["ts"], t):bisect.bisect_right(b["ts"], t)] if r.e.ip == ip][:SAME]
        return [{"kind": r.kind, **as_sent(payload(r.e)), **self._followed(b, r.e)} for r in rows]

    @staticmethod
    def _followed(b, e):
        """What is known of the part after the "?" beside the text itself."""
        if found := b["unsure"].get((e.ip, e.t, e.path)):
            n = len(found)
            return {"note": f"Several requests for this page came at the same moment and cannot be told apart. {'This may have' if n == 1 else f'One of these {n} may have'} followed the \"?\".",
                    "maybe": [as_sent(payload(e, q)) for q in found[:SAME]]}
        if not e.query and e.status and (n := b["not_kept"].get(int(e.t // 60))):
            return {"note": f"Too many requests in this minute: of {n} more, what followed the \"?\" was not kept.", "maybe": []}
        return {"note": "", "maybe": []}

    def csv(self, c):
        """(the chosen entries as CSV, the newest first, how many are in it, how many there are, the moment)."""
        got, c = self.chosen(c)
        b = self.base(got)
        names = self._names(got, c.asof)
        tally = Tally(c, b["where"], float("inf"), self._within(got, c), names=names).run(b["rows"][:bisect.bisect_right(b["ts"], c.asof)])
        buf, rows = io.StringIO(), tally.rows[::-1][:CSV_MAX]
        w = csvsafe.writer(buf)
        w.writerow(CSV_HEAD)
        for r in rows:
            e = r.e
            w.writerow([visitors.when(e.t), e.ip, *b["where"][r.key][:2], KIND_WORDS[r.kind], kept(e.method) if e.status else NO_REQUEST, kept(about(e)), shown(e.query),
                        result(e), "" if e.ms is None else e.ms, "" if e.size is None else e.size, kept(" | ".join(x for x in (e.ua, e.tls) if x)), activity_names.NAMES[names[r.key].key][0]])
        if len(tally.rows) > len(rows):
            w.writerow([f"and {len(tally.rows) - len(rows)} more", *[""] * (len(CSV_HEAD) - 1)])
        w.writerow([f"Total: {shares.count(len(tally.rows), 'event', sep='')} from {shares.count(len(tally.by), 'host', sep='')}", *[""] * (len(CSV_HEAD) - 4),
                    tally.bytes if tally.sized else "", "", ""])
        return buf.getvalue().encode("utf-8-sig"), len(rows), len(tally.rows), c.asof

    def patterns_csv(self, c):
        """(every pattern of the choice as CSV, how many, the moment)."""
        got, c = self.chosen(c)
        found = self._kept(got, c)[1]["patterns"]
        buf = io.StringIO()
        w = csvsafe.writer(buf)
        w.writerow(activity_patterns.COLUMNS)
        for row in activity_patterns.table(found, visitors.when):
            w.writerow(row)
        return buf.getvalue().encode("utf-8-sig"), len(found), c.asof


def install(app, ctx):
    """ctx: has_perm, audit, csrf_ok, fresh, old_session, host_ref, public_demo, data_dir, names (the sign-in names there are), of
    visitors.install visitors and refused, secret (REF_SECRET as bytes, None where the server has none of its own), serving (whether
    this process answers visitors: only then the bell's thread runs), and what Activity takes."""
    cases = activity_cases.Cases(ctx["data_dir"])
    audit, answered, opened, place = ctx["audit"], Answered(), Opened(), activity_place.Place(ctx["data_dir"])

    def keeps():
        """Whether a group of linked hosts may be kept: "off" on the page where not. Not in a public demo, nor without a log that can be read."""
        return not ctx["public_demo"]() and (ctx["visitors"].got or {}).get("state") in ("ok", "empty")
    groups = activity_groups.Groups(ctx["data_dir"], ctx.get("secret", lambda: None), keeps)
    act = Activity(ctx["visitors"], {**ctx, "cases": cases, "groups": groups, "place": place, "restarts": lambda: restarts(os.path.join(ctx["data_dir"], "restarts.jsonl")),
                                     "answered": answered.before, "pages": lambda: sum(1 for _ in app.url_map.iter_rules())})
    activity_payload.install(app, {"visitors": ctx["visitors"], "came": through_proxy, "public_demo": ctx["public_demo"], "data_dir": ctx["data_dir"], "serving": ctx.get("serving")})

    @app.after_request
    def answered_now(response):
        if through_proxy(request.environ):
            answered.add(time.time())
        return response

    def asked(read):
        """read(the body), after every check; ends the request itself otherwise."""
        if (no := ctx["refused"]()) is not None:
            abort(make_response(no))
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            abort(403)
        try:
            return read(reqjson.body())
        except ValueError as e:
            abort(make_response(jsonify(error=next((w for w in WRONG if w == str(e)), WRONG[0])), 400))      # our own words, never an error's

    def person():
        """Who asks; "" for a self-test, whose looks are not logged."""
        who = (getattr(g, "user", None) or {}).get("user", "")
        return "" if who.startswith(auth.TEST_PREFIX) else who

    def ref(host):
        return ctx["host_ref"](host.split("/", 1)[0])

    def note(event_name, host, detail):
        if who := person():
            audit.add(event_name, user=who, target="LG Activity", detail=(f"host {ref(host)}, " if host else "") + detail)

    def seen_before(what, within):
        """Whether this person looked at it in this session just now: then it is the same look."""
        return opened.known((person(), (getattr(g, "user", None) or {}).get("key", ""), what), within)

    def looked(who, n, since, where):
        """At least: a killed service loses the count of the hour that is open."""
        audit.add(visitors.VIEW_EVENT, user=who, target="LG Activity", detail=f"at least {shares.count(n, 'view', sep='')} in the hour from {visitors.when(since)}", **where)

    looks = Looks(looked)

    def attached(data, name, asof):
        return Response(data, mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="{name}_{visitors.when(asof)[:10]}.csv"', "Cache-Control": "no-store"})

    def for_reader(out):
        """For everybody but administrators: a case without any sign-in name, also where somebody typed one, and not one word on which hosts our
        own Shadowserver reports hold. Nothing else in the answer is worked out from those reports, no order and no count."""
        names = list(ctx["names"]())

        def host(h):
            return {k: v for k, v in h.items() if k != "own"}
        return {**out, "hosts": [host(h) for h in out["hosts"]], **({"host": host(out["host"])} if "host" in out else {}),
                "sources": [s for s in out["sources"] if s["name"] != OUR_REPORTS],
                "stories": [{**s, "why": [w for w in s["why"] if not w.endswith(activity_story.LISTED)],
                             "case": s["case"] and {**s["case"], **{k: without_names(s["case"][k], names) for k in ("by", "note")}}} for s in out["stories"]]}

    def ends():
        """Whether this person gets the ids of the open sessions: an administrator, who may end one."""
        return bool(ctx["has_perm"]("settings") and ctx["has_perm"]("users"))

    @app.route("/api/activity", methods=["POST"])
    def api_activity():
        c = asked(parse)
        out = act.answer(c, ends=ends())
        if c.host:
            seen_before(c.host, SAME_LOOK)
            note(visitors.VIEW_EVENT, c.host, f"{shares.count(len(out['log']), 'event', sep='')} shown")
        elif who := person():
            looks.count(who, ip=request.remote_addr or "", ua=request.headers.get("User-Agent", ""))
        return jsonify(out if ctx["has_perm"]("settings") else for_reader(out))

    @app.route("/api/activity/live", methods=["POST"])
    def api_activity_live():
        """The question the open page asks by itself. Every check as for the page, each time; no use of the session (auth.py, BY_ITSELF)."""
        c = asked(parse)
        out = act.live(c, ends())
        if not seen_before("live", LIVE_LOOK):
            note(visitors.VIEW_EVENT, None, "live view opened")
        if c.host and not seen_before(c.host, LIVE_LOOK):
            note(visitors.VIEW_EVENT, c.host, "live view")
        return jsonify(out if ctx["has_perm"]("settings") or "stories" not in out else for_reader(out))

    @app.route("/api/activity/profile", methods=["POST"])
    def api_activity_profile():
        c = asked(parse)
        found = act.profile(c, bool(ctx["has_perm"]("settings")))
        if found is None:
            return jsonify(error="No events of this host or pattern in the event log."), 404
        out, hosts = found
        if c.host is None:
            more = f" and {len(hosts) - STORY_HOSTS} more" if len(hosts) > STORY_HOSTS else ""
            note(visitors.VIEW_EVENT, None, f"{'profile of a choice' if c.pattern is None else 'pattern profile, ' + out['pattern']['name']}: {shares.count(len(hosts), 'host', sep='')}: {', '.join(map(ref, hosts[:STORY_HOSTS]))}{more}")
        elif not seen_before(c.host, SAME_LOOK):
            note(visitors.VIEW_EVENT, c.host, "profile shown")
        return jsonify(out)

    @app.route("/api/activity/payload", methods=["POST"])
    def api_activity_payload():
        t, ip = asked(which)
        rows = act.payload(t, ip)
        if not rows:
            return jsonify(error="This event is no longer in the event log."), 404
        note(visitors.VIEW_EVENT, ip, f"payload of {shares.count(len(rows), 'event', sep='')} shown")
        return jsonify(rows=rows)

    @app.route("/api/admin/activity/case", methods=["POST"])
    def api_activity_case():
        if (no := ctx["refused"]()) is not None:
            return no
        return activity_cases.change({**{k: ctx[k] for k in ("has_perm", "csrf_ok", "public_demo", "audit", "host_ref")}, "ref": people.person_label}, cases)

    @app.route("/api/activity/export.csv", methods=["POST"])
    def api_activity_csv():
        c = asked(parse)
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        data, n, of, asof = act.csv(c)
        note("audit_export", c.host, f"csv, {n} of {shares.count(of, 'event', sep='')}")
        return attached(data, "lg_activity", asof)

    @app.route("/api/activity/patterns.csv", methods=["POST"])
    def api_activity_patterns_csv():
        c = asked(parse)
        if not ctx["fresh"]():
            return jsonify(error=ctx["old_session"](), reauth=True), 403
        data, n, asof = act.patterns_csv(c)
        note("audit_export", c.host, f"csv, {shares.count(n, 'attack pattern', sep='')}")
        return attached(data, "attack_patterns", asof)

    activity_place.install(app, ctx, place)
    activity_switches.install(app, ctx)
    activity_bell.start(act.ring, ctx["data_dir"], ctx.get("serving"))

    return {"activity": act, "looks": looks}
