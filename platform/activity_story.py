# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity, the attack stories: what belongs together in the visitors' log and the audit log, and how far somebody got.
Pure: no file, no clock, no route, nothing kept between two calls. activity.py gathers what goes in, activity_cases.py keeps
the cases, tests/check_activity_story.py measures it on made-up logs (tests/activity_made_up.py).

look(events, facts, now) -> {"stories", "left_out"}; stories(...) is its first part; with_cases() adds the state of each
case and puts the open ones first. A story causes nothing: no lock, no mail. It says "likely", never who it was: no tool, group or country is named.

"Ordinary" is learned only from addresses somebody signed in from: a stranger cannot teach it. The order is how far somebody
got (STAGES), never how many requests there were.

Signs that begin or lift a story: guess (asks for what does not exist, one after the other), list and family (the same things
asked from other addresses), aimed, spray and names (sign-ins tried under the limits), decoy, half (a right password, no second step), in and inside (got in),
change (what was changed after it), silent (a log that ended). Context, a sentence only: above the usual level, a browser that
does not fit, never seen before, a regular beat, our own Shadowserver data.

facts, beside the contract's keys, all optional: "spared" (addresses that never form a story: exceptions, known scanners),
"usual" ({(time, account)} of sign-ins with a browser the account had before), "half" ([(time, address, account)]: unfinished
sign-ins of signin_watch's first level), "answered" (when Looking Glass last answered
through Caddy), "lost" ([(time, "short" | "audit")]: a log file that became shorter, an entry that was not written), "ours"
(addresses of the constituency), "links" (whether each story gets "link", what its hosts have in common, and "trace", what
activity_groups.py makes of it), "signed" (hosts that get no link, beside those somebody signed in from), "hours" ({"all" | "miss" | "tls": {hour: n}} when more is remembered than the log holds).
"signins" reach back FAMILIAR for the finished ones, else everybody is new; a name nobody has is the account ""."""
import collections
import hashlib
import ipaddress
import math
import re
import statistics
from bisect import bisect_left, bisect_right

import shares
import signin_watch
import visitor_memory
import visitors
from activity_names import RARE
from followup_signs import rhythm
from signin_watch import _span
from unusual_detect import normal

HOUR, DAY = 3600, 86400
WEEK = 7 * DAY                               # what one story looks back, and when a quiet one is closed
LEARN, FAMILIAR = 30 * DAY, 90 * DAY         # an address teaches this long after a sign-in; an account knows it this long
PAUSE = 1800                                 # a visit ends after this many seconds without a line
TOKEN, LIST_MOST, LIST_LEAST = 80, 40, 3
PARTS = 3                                    # families whose order is compared for one slow list
WEAK_LEAST = 5                               # a list of weak signs alone: an old phone shows up to four
BOUND, P_LEAST, P_MOST = 9.2, 0.05, 0.5      # guess: ln(0.99 / 0.0001); how often our own people miss
TEACHERS, TEACH_ALONE = 5, 2                 # addresses until the people's own misses count; what one address may teach by itself
ALIKE, SAME_ORDER, FAMILIES = 0.8, 0.8, 200
MANY_USE, FAMILY_LEAST = 50, 4               # more addresses, or fewer things: a list many use
TURN_FROM, TURN_BACK, TURN_EVEN, TURN_GAPS = 4, 1.25, 0.5, 5
PLACES, PER_PLACE, ACCOUNTS, SETTLED_TRIES = 4, 3, 3, 5
HOUSE = 3                                    # an address this many of our accounts signed in from is a shared one
SILENT, SETTLED, SILENT_LINES = 300, 5, 20
LISTED = "listed in our Shadowserver reports of the loaded day."      # how the sentence on our own reports ends: activity.py leaves it out for who may not know it
QUIET, QUIET_GAPS = 1800, 3                  # stopped for now: no line for this long, and for this many of its own median gaps
LEARN_DAYS, USUAL_DAYS = 14, 28
BEAT_GAPS, BEAT_SPAN, BEAT_LEAST, BEAT = 8, 6 * HOUR, 120, 0.2
SEEN_LEAST, NEW_SHARE, SIGNATURES = 200, 0.05, 20
STORIES, STEPS, ADDRESSES, INDEXES, REASONS, RINGS = 200, 20, 50, 200, 8, 5
STAGES = ("contact", "attempted", "accounts targeted", "signed in", "changes made")
WHAT = {"guess": "resource probing", "list": "shared request list", "family": "same request list from several hosts", "aimed": "distributed attempts on one account",
        "spray": "attempts on several accounts", "names": "unknown accounts tried", "decoy": "decoy account used", "half": "valid password used", "in": "suspicious sign-in",
        "inside": "access without a recorded sign-in", "change": "change after a suspicious sign-in", "silent": "log gap", "quiet": "no traffic", "ours": "host in our constituency",
        "many": "widely used request lists"}
TITLES = (("change", "Suspicious sign-in, followed by changes"), ("in", "Suspicious sign-in after failed attempts or probing"),
          ("inside", "Protected page served without a recorded sign-in"), ("half", "Valid password used, sign-in not completed"), ("silent", "Log gap: activity in this period is unknown"),
          ("ours", "Attack activity from a host in our constituency"), ("decoy", "Decoy account used"),
          ("aimed", "Distributed sign-in attempts on one account"), ("spray", "Sign-in attempts on several accounts from one source"),
          ("names", "Distributed sign-in attempts on unknown accounts"), ("quiet", "No traffic, below baseline"),
          ("family", "Several hosts probed the same resources"), ("guess", "Resource probing"), ("many", "Widely used request lists"))
TELLING = frozenset(("miss", "clear", "weak"))
AS_ONE = {"guess": "{n} hosts probed resources that do not exist or that no browser requests", "list": "{n} hosts requested resources from the same list"}
LOST = {"short": "The access log was truncated without rotation: events are missing.",
        "audit": "An audit log entry could not be written."}
SHARED = "Addresses are shared and reassigned: this is a correlation, not proof of a common actor."
ADDRESS = re.compile(r"\[[\w:.%]*\]:\d+|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?|(?<=')[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]{0,40}(?=')")
BROWSERS = frozenset(("Edge", "Opera", "Chrome", "Firefox", "Safari"))
NOTHING = ("", "")

# what a detector says. also: the addresses, and ("account", reference), that belong to it; stage: a place in STAGES
Sign = collections.namedtuple("Sign", "what t key stage person text why technique events also", defaults=((), ()))


# ---- arithmetic
def ranges(nets):
    """{4 and 6: [(first, last)] of these networks as numbers, sorted, none in another}, for within()."""
    return {v: [(int(n[0]), int(n[-1])) for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)] for v in (4, 6)}


def within(spans, a):
    """Whether an address is in one of them, by a search: a log can hold very many addresses."""
    i = bisect_right(spans[a.version], (int(a), math.inf)) - 1
    return i >= 0 and int(a) <= spans[a.version][i][1]


def token(e, tls):
    """What one line wanted, without the address that asked."""
    return ADDRESS.sub("N", e.path)[:TOKEN] if tls else f"{e.method} {e.path}"[:TOKEN]


def careful(asked, p):
    """Wald's sequential test, never under 0; each different thing counts once. asked: [(missed, what)] in time order; p: how often
    our own people miss. (the place in asked where it speaks, or None; different misses; different pages)."""
    up, down, total, spoke, seen = math.log(0.8 / p), math.log(0.2 / (1 - p)), 0.0, None, {True: set(), False: set()}
    for n, (missed, what) in enumerate(asked):
        if what in seen[missed] or len(seen[missed]) >= LIST_MOST:
            continue
        seen[missed].add(what)
        total = max(0.0, total + (up if missed else down))
        if spoke is None and total >= BOUND:
            spoke = n
    return spoke, len(seen[True]), len(seen[False])


def alike(a, b):
    """Dice: 0 to 1, how much two lists of different things have in common."""
    return 2 * len(set(a) & set(b)) / (len(set(a)) + len(set(b))) if a or b else 0.0


def same_order(a, b, by=max):
    """The longest common subsequence, divided by the longer list (by=min: by the shorter)."""
    row = [0] * (len(b) + 1)
    for x in a:
        before = 0
        for j, y in enumerate(b, 1):
            before, row[j] = row[j], before + 1 if x == y else max(row[j], row[j - 1])
    return row[-1] / max(by(len(a), len(b)), 1)


def above_usual(x, values):
    """The usual number when x is far above it, else None."""
    if len(values) < 2:
        return None
    m, spread = normal(values)
    return m if x >= 20 and x >= 3 * m and (x - m) / spread >= 4 else None


def beat(starts):
    """The median gap of visits that come like a clock, else None. starts: sorted times."""
    gaps = [b - a for a, b in zip(starts, starts[1:]) if b > a]
    if len(gaps) < BEAT_GAPS or starts[-1] - starts[0] < BEAT_SPAN:
        return None
    middle = rhythm(starts)[0]
    if middle < BEAT_LEAST or sum(g > 1.5 * middle for g in gaps) > len(gaps) / 5:      # a missed beat or two do no harm, bursts are no beat
        return None
    return middle if normal(gaps)[1] / middle < BEAT else None


def _different(asked):
    """The first LIST_MOST different things."""
    out = {}
    for x in asked:
        out.setdefault(x[1], x)
        if len(out) == LIST_MOST:
            break
    return list(out.values())


def lists(asked, since=-math.inf):
    """The lists of one address: asked [(t, token, position, word)] in time order. A visit that shows FAMILY_LEAST different things
    is a list of its own. Smaller visits could never be compared alone: read one after the other, however uneven the pauses, they are
    one list until a week passes without one. Weak signs do not count in it: an old phone shows them day after day. Only lists
    that went on after since."""
    visits, runs, out = [], [], []
    for x in asked:
        if visits and x[0] - visits[-1][-1][0] <= PAUSE:
            visits[-1].append(x)
        else:
            visits.append([x])
    for v in visits:
        own = _different(v)
        if len(own) >= FAMILY_LEAST:
            out += [own] if v[-1][0] >= since else []
        elif runs and v[0][0] - runs[-1][-1][-1][0] <= WEEK:
            runs[-1].append(v)
        else:
            runs.append([v])
    for run in runs:
        own = _different(x for v in run for x in v if len(run) == 1 or x[3:] != ("weak",))
        if len(own) >= LIST_LEAST and run[-1][-1][0] >= since:
            out.append(own)
    return out


def _slow(xs):
    """Whether a list came over several visits."""
    return any(b[0] - a[0] > PAUSE for a, b in zip(xs, xs[1:]))


def _ordered(xs):
    """The tokens of a list; those within the same two seconds sorted, for they are logged in chance order."""
    out, start = [], None
    for x in xs:
        if start is None or x[0] - start > 2:
            start = x[0]
        out.append((start, x[1]))
    return [w for _t, w in sorted(out)]


# ---- the logs, read once
class _Read:
    """The events and facts by address; positions are those of the list that was given."""

    def __init__(self, events, facts, now, kind, tls_class):
        self.events, self.facts, self.now = events, facts, now
        self.spared, self.keys = {k if "/" in k else visitor_memory.key(k) for k in facts.get("spared") or ()}, {}
        self.scanners = ranges(visitor_memory.SCANNERS_FROM)
        self.at, self.telling, self.what = collections.defaultdict(list), set(), [NOTHING] * len(events)
        self.signatures, self.failed_hello = collections.defaultdict(collections.Counter), collections.Counter()
        self.hours, words = {"all": collections.Counter(), "miss": collections.Counter(), "tls": collections.Counter()}, {}
        self.oldest, self.newest = now, None
        for i, e in enumerate(events):
            if e.t <= now:
                self._take(i, e, words, kind, tls_class)
        self.hours = facts.get("hours") or self.hours
        self.oldest = min([self.oldest, *self.hours["all"]])
        for at in self.at.values():
            at.sort(key=self._time)
        self._signins()
        self.own, self.ours = ({self.place(ip) for ip in facts.get(name) or ()} - {None} for name in ("own", "ours"))
        self.decoys = [(t, k) for t, ip in facts.get("decoys") or () if now - WEEK <= t <= now and (k := self.place(ip))]

    def _take(self, i, e, words, kind, tls_class):
        self.oldest, self.newest = min(self.oldest, e.t), e.t if self.newest is None else max(self.newest, e.t)
        said = (e.method, e.path, e.status)
        if said not in words:
            words[said] = self._word(e, kind, tls_class)
        word, what = words[said]
        hour = e.t // HOUR * HOUR
        self.hours["all"][hour] += 1
        if (k := self.place(e.ip)) is None:
            return
        self.what[i] = words[said]
        self.at[k].append(i)
        if word in TELLING:
            self.telling.add(k)
        if word == "miss":
            self.hours["miss"][hour] += 1
        if not e.status:
            self.hours["tls"][hour] += 1
            self.failed_hello[what] += 1
        if e.tls:
            self.signatures[k][(e.ua, e.tls)] += 1

    @staticmethod
    def _word(e, kind, tls_class):
        k = kind(e)
        if k == "tls":
            c = tls_class(e.path)[0]
            return c if c in TELLING else "", token(e, True)
        if k in ("missing", "file"):
            return "miss", token(e, False)
        return "hit" if k == "page" and (200 <= e.status < 300 or e.status == 304) else "", token(e, False)

    def _time(self, i):
        return self.events[i].t

    def place(self, ip):
        """The address as it is counted (IPv6: its /64); None for one that forms no story, and for no address."""
        if ip not in self.keys:
            try:
                self.keys[ip] = k = visitor_memory.key(ip)
                if within(self.scanners, ipaddress.ip_address(ip)):
                    self.spared.add(k)
            except ValueError:
                self.keys[ip] = None
        k = self.keys[ip]
        return None if k in self.spared else k

    def _signins(self):
        self.good, self.first, self.people = collections.defaultdict(list), {}, collections.defaultdict(dict)
        self.logins, self.tries, self.unknown = [], [], collections.Counter()
        for t, ip, fine, who in sorted(self.facts.get("signins") or (), key=lambda x: x[0]):
            if t > self.now or (k := self.place(ip)) is None:
                continue
            if fine:
                self.good[(who, k)].append(t)
                self.people[k].setdefault(who, t)
                if t >= self.now - LEARN:
                    self.first.setdefault(k, t)
                if t >= self.now - WEEK:
                    self.logins.append((t, k, who))
                continue
            if not who:
                self.unknown[int((self.now - t) // DAY)] += 1
            if t >= self.now - WEEK:
                self.tries.append((t, k, who))
        often = collections.Counter((k, who) for _t, k, who in self.tries)
        self.failed, self.strange = collections.defaultdict(list), collections.defaultdict(list)
        for t, k, who in self.tries:
            if not who or self.known(who, k, t):
                continue
            self.failed[(k, who)].append(t)
            if often[(k, who)] > SETTLED_TRIES or not self._settled(who, k, t):      # else the person, who then got it right
                self.strange[k].append((t, who))

    def known(self, who, k, t):
        ts = self.good.get((who, k), ())
        n = bisect_left(ts, t)
        return n > 0 and t - ts[n - 1] <= FAMILIAR

    def _settled(self, who, k, t):
        ts = self.good.get((who, k), ())
        n = bisect_right(ts, t)
        return n < len(ts) and ts[n] - t <= HOUR

    def near(self, k, a, b):
        """The positions of an address's lines from a to b."""
        at = self.at.get(k, [])
        return at[bisect_left(at, a, key=self._time):bisect_right(at, b, key=self._time)][:INDEXES]

    def before_signin(self, k):
        """Its lines up to the first sign-in from there: after it, it is one of ours."""
        until = self.first.get(k)
        at = self.at.get(k, [])
        return at if until is None else at[:bisect_left(at, until, key=self._time)]

    def same_hours(self, series, hour):
        """That series at the same hour of the days before, workdays and weekends apart."""
        weekend, days = self._weekend(hour), int(min(USUAL_DAYS, (hour - self.oldest) // DAY))
        return [self.hours[series].get(hour - d * DAY, 0) for d in range(1, days + 1) if self._weekend(hour - d * DAY) == weekend] if days >= LEARN_DAYS else []

    @staticmethod
    def _weekend(t):
        return int(t // DAY + 3) % 7 >= 5                        # 1970-01-01 was a Thursday


# ---- what is ordinary
def _guesses(r, ordinary, p):
    """{address: (when it speaks, misses, pages, positions of the misses)} for those the test speaks of."""
    out = {}
    for k in r.telling:
        asked = [i for i in r.before_signin(k) if r.what[i][0] in ("miss", "clear", "hit") and r.what[i][1] not in ordinary]
        spoke, misses, pages = careful([(r.what[i][0] != "hit", r.what[i][1]) for i in asked], p)
        if spoke is not None:
            out[k] = r.events[asked[spoke]].t, misses, pages, [i for i in asked if r.what[i][0] != "hit"]
    return out


def _ordinary(r, doubt):
    """(what our own people ask for although it is not there, how often they miss). Only from an address somebody signed in from,
    from then on, and never one in doubt. One address alone teaches little: two must ask, or it asked for hardly anything else."""
    asked, alone, rates = collections.defaultdict(set), set(), []
    for k, since in r.first.items():
        if k in doubt:
            continue
        at = r.at.get(k, [])
        words = {r.what[i] for i in at[bisect_left(at, since, key=r._time):]}
        mine = {what for word, what in words if word in ("miss", "weak")}      # what no browser does is never ordinary
        pages = sum(word == "hit" for word, _what in words)
        for what in mine:
            asked[what].add(k)
        if len(mine) <= TEACH_ALONE:
            alone |= mine
        if mine or pages:
            rates.append(len(mine) / (len(mine) + pages))
    p = statistics.median(rates) if len(rates) >= TEACHERS else P_LEAST
    return alone | {what for what, ks in asked.items() if len(ks) > 1}, min(P_MOST, max(P_LEAST, p))


# ---- the signs
def _guess_signs(r, guesses, p):
    for k, (t, misses, pages, at) in guesses.items():
        n = f"{misses} or more" if misses >= LIST_MOST else str(misses)
        text = f"probed {n} unique resources that do not exist or that no browser requests"
        real = f"only {shares.count(pages, 'public page')}" if pages else "no public page"
        usual = f" Baseline for our users: about 1 request in {round(1 / p)} is not found." if p > P_LEAST else ""
        yield Sign("guess", t, k, 1, False, text, f"One host {text}, and requested {real}, within {_span(r.events[at[0]].t, r.events[at[-1]].t)}.{usual}",
                   "T1595.003", tuple(at[:INDEXES]))


def nearest(mine, slow, by, live):
    """The family whose list is most like this one, or None. Of two slow lists the shorter counts, when it is in the same order: the
    hosts began on different days, so one of them is further down the list. mine: the list, as _ordered() gives it; by: {word: families}."""
    words = set(mine)
    shared = collections.Counter(f for w in words for f in by.get(w, ()))
    score, f = max(((2 * c / (len(words) + len(live[f]["list"])), -f) for f, c in shared.items()), default=(0, 0))
    if score >= ALIKE:
        return -f
    if not slow:
        return None
    part = sorted(((c / min(len(words), len(live[f]["list"])), c, -f) for f, c in shared.items() if c >= FAMILY_LEAST and live[f]["slow"]), reverse=True)
    return next((-f for share, _c, f in part[:PARTS] if share >= ALIKE and same_order(live[-f]["list"], mine, min) >= SAME_ORDER), None)


def _families(r, ordinary):
    """Lists that are alike, from whatever address: [{"list": the first one's tokens, "slow": whether that one is, "fast": the
    addresses that showed theirs in one visit, "visits": [(t, address, list)]}]."""
    rows = []
    for k in r.telling:
        asked = [(r.events[i].t, r.what[i][1], i, r.what[i][0]) for i in r.before_signin(k)
                 if r.what[i][0] in TELLING and r.what[i][1] not in ordinary]
        rows += [(xs[0][0], k, xs) for xs in lists(asked, r.now - WEEK) if len(xs) >= WEAK_LEAST or any(x[3] != "weak" for x in xs)]
    live, by, done = collections.OrderedDict(), collections.defaultdict(set), []
    for n, (t, k, xs) in enumerate(sorted(rows, key=lambda x: x[:2])):
        slow = _slow(xs)
        near = nearest(_ordered(xs), slow, by, live)
        if near is not None:
            live[near]["visits"].append((t, k, xs))
            live[near]["fast"] |= set() if slow else {k}
            live.move_to_end(near)
            continue
        live[n] = {"list": _ordered(xs), "slow": slow, "fast": set() if slow else {k}, "visits": [(t, k, xs)]}
        for x in xs:
            by[x[1]].add(n)
        if len(live) > FAMILIES:                                 # one address's own list goes first, a quick one before a slow one, the longest unused
            alone = [f for f, x in live.items() if len(x["visits"]) == 1]
            old = next((f for f in alone if not live[f]["slow"]), alone[0] if alone else next(iter(live)))
            gone = live.pop(old)
            for w in gone["list"]:
                by[w].discard(old)
            done.append(gone)
    return done + list(live.values())


def _turns(visits, n):
    """(no address comes back, the median gap when they come evenly or None) of a family's visits from n addresses."""
    starts = sorted(v[0] for v in visits)
    gaps = [b - a for a, b in zip(starts, starts[1:]) if b > a]
    middle = statistics.median(gaps) if len(gaps) >= TURN_GAPS else 0
    even = middle if middle and normal(gaps)[1] / middle < TURN_EVEN else None
    return (len(visits) / n <= TURN_BACK, even) if n >= TURN_FROM else (False, None)


def _many_use(f):
    """A public tool goes through its list at once; hosts that take days for the same one are no such crowd, however many."""
    return len(f["fast"]) > MANY_USE


def _own_guesses(r, guesses, families):
    """Without those of our own people, and of addresses that asked for a list many use and hardly anything beside it."""
    common = {v[1]: len(f["list"]) for f in families if _many_use(f) for v in f["visits"]}
    return {k: g for k, g in guesses.items() if k not in r.first and g[1] > 1.25 * common.get(k, 0)}


def _family_signs(families):
    many = []
    for f in families:
        visits, keys = f["visits"], list(dict.fromkeys(v[1] for v in f["visits"]))
        n, size = len(keys), len(f["list"])
        if _many_use(f):
            many.append(visits)
            continue
        if n < 2 or size < FAMILY_LEAST:
            continue
        slow = not f["fast"]
        once, even = _turns(visits, n) if len(f["fast"]) == n else (False, None)
        ordered = all(same_order(f["list"], _ordered(v[2]), min if slow else max) >= SAME_ORDER for v in visits[:ADDRESSES])
        text = f"{n} hosts probed the same {size} resources{' in the same order' if ordered else ''}"
        text += ", in sequence, and no host returned" if once and len(visits) == n else ""
        text += f", at intervals of about {_span(0, even)}" if even else ""
        likely = "Likely one actor changing addresses." if once and even else "Either one actor changing addresses, or one tool used by several."
        if slow:
            size = max(len(v[2]) for v in visits)
            text = f"{n} hosts probed resources from the same list of {size}{' in the same order' if ordered else ''}, a few at a time over "
            text += _span(visits[0][0], max(v[2][-1][0] for v in visits))
            likely = "Likely one actor using several hosts." if ordered and n >= TURN_FROM else likely
        first = {}
        for v in visits:
            first.setdefault(v[1], v[2][min(FAMILY_LEAST, len(v[2])) - 1][0] if slow else v[0])
        t = sorted(first.values())[min(n, TURN_FROM if once or even else 2) - 1]
        yield Sign("family", t, keys[0], 1, False, text, f"{text}. {likely}", "T1595",
                   tuple(x[2] for v in visits for x in v[2])[:INDEXES], tuple(keys[1:]))
        for t, k, xs in visits:
            yield Sign("list", t, k, 1, False, f"requested {len(xs)} resources from the same list as {shares.count(n - 1, 'other host')}", "",
                       "T1595", tuple(x[2] for x in xs))
    if many:
        t = min(visits[0][0] for visits in many)
        text = f"{shares.count(len(many), 'request list')} used by more than {MANY_USE} hosts each: probably a public list built into common tools"
        yield Sign("many", t, "many", 1, False, text, text + ". This does not link the hosts.", "T1595",
                   tuple(x[2] for visits in many for v in visits for x in v[2])[:INDEXES])


def _around(r, tries):
    """The log's lines around some tries [(t, address)]."""
    return tuple(sorted({i for t, k in tries[:INDEXES] for i in r.near(k, t - SETTLED, t + SETTLED)})[:INDEXES])


def _aimed_signs(r):
    by = collections.defaultdict(lambda: collections.defaultdict(list))
    for k, xs in r.strange.items():
        for t, who in xs:
            by[who][k].append(t)
    for who, places in by.items():
        each = [len(ts) for ts in places.values()]
        if len(places) < PLACES or statistics.median(each) > PER_PLACE:
            continue
        keys = sorted(places, key=lambda k: places[k][0])
        low, high = min(each), max(each)
        text = f"sign-in attempts on one of our accounts from {len(keys)} hosts it never used, {low if low == high else f'{low} to {high}'} {'attempt' if high == 1 else 'attempts'} each"
        got = any(r.good.get((who, k)) for k in keys)
        yield Sign("aimed", places[keys[PLACES - 1]][0], keys[0], 2, True, text, f"{text[0].upper()}{text[1:]}.{'' if got else ' None of them signed in to this account.'}",
                   "T1110.003" if len(by) > 1 else "T1110.001", _around(r, sorted((t, k) for k, ts in places.items() for t in ts)),
                   (*keys[1:], ("account", who)))


def _spray_signs(r, families):
    groups = [[k] for k in r.strange] + [g for f in families if not _many_use(f) and len(g := list(dict.fromkeys(v[1] for v in f["visits"]))) > 1]
    for keys in groups:
        tries = sorted((t, k, who) for k in keys for t, who in r.strange.get(k, ()))
        first = {}
        for t, _k, who in tries:
            first.setdefault(who, t)
        if len(first) < ACCOUNTS or (len(keys) > 1 and len({k for _t, k, _who in tries}) < 2):      # one address alone has its own sign
            continue
        text = f"{shares.count(len(tries), 'sign-in attempt')} on {len(first)} accounts from {'one host' if len(keys) == 1 else 'hosts with the same request list'}"
        yield Sign("spray", sorted(first.values())[ACCOUNTS - 1], tries[0][1], 2, False, text, f"{text}. None of these accounts had signed in from there before.",
                   "T1110.003", _around(r, [(t, k) for t, k, _who in tries]), tuple(k for k in keys if k != tries[0][1]))


def _name_signs(r):
    new = [(t, k) for t, k, who in r.tries if not who and t >= r.now - DAY]
    each, days = collections.Counter(k for _t, k in new), min(USUAL_DAYS, int(r.facts.get("learned_days") or 0))
    if len(each) < PLACES or statistics.median(each.values()) > PER_PLACE or days < LEARN_DAYS:
        return
    usual = above_usual(len(new), [r.unknown[d] for d in range(1, days + 1)])
    if usual is not None:
        text = f"{len(new)} sign-in attempts on unknown accounts from {len(each)} hosts within a day; baseline {usual:g}"
        keys = list(each)
        yield Sign("names", new[0][0], keys[0], 2, False, text, f"{text}. Account names are not stored, so no further analysis is possible.",
                   "T1110.003", _around(r, new), tuple(keys[1:]))


def _decoy_signs(r):
    for t, k in r.decoys:
        yield Sign("decoy", t, k, 2, True, "a decoy account was used", "A decoy account was used. It belongs to nobody, so a single attempt is enough to raise this.",
                   "T1110.003", _around(r, [(t, k)]))


def _evidence(r, group, k, who, t, guesses):
    """What was tried in the week before a sign-in, from its address or one that belongs to it: (words, the last time) or None."""
    since = t - WEEK
    tries = [(a, w) for g in group for a, w in r.strange.get(g, ()) if since <= a < t]
    mine = [a for g in group for a in r.failed.get((g, who), ()) if since <= a < t]
    others = {w for _a, w in tries} - {who}
    shared = len(group) == 1 and sum(first < t for w, first in r.people[k].items() if w != who) >= HOUSE      # many of ours: mistakes are daily life
    enough = len(others) >= ACCOUNTS if shared else len(others) + bool(mine) >= 2 or len(mine) >= 3
    decoys = [a for a, g in r.decoys if g in group and since <= a < t]
    pages = [guesses[g][0] for g in group if g in guesses and guesses[g][0] < t]
    words, times = [], []
    if enough:
        times += [*mine, *(a for a, _w in tries)]
        words.append(f"failed sign-ins on {shares.count(len(others) + bool(mine), 'account')}")
    if decoys:
        times += decoys
        words.append("use of a decoy account")
    if pages:
        times += pages
        words.append("resource probing")
    return (" and ".join(words), max(times)) if words else None


def _half_signs(r):
    for t, ip, who in r.facts.get("half") or ():
        if r.now - WEEK <= t <= r.now and (k := r.place(ip)):
            yield Sign("half", t, k, 2, True, "valid password of one of our accounts used, sign-in not completed",
                       "The valid password of one of our accounts was used, but the sign-in was not completed. The password may be compromised: ask the account holder to change it.",
                       "T1078", _around(r, [(t, k)]), (("account", who),))


def _in_signs(r, group_of, guesses):
    for t, k, who in r.logins:
        if r.known(who, k, t):
            continue
        group = group_of(k)
        found = _evidence(r, group, k, who, t, guesses)
        if not found:
            continue
        usual = (t, who) in (r.facts.get("usual") or ())
        text = f"one of our accounts signed in from a host it never used, {_span(found[1], t)} after {found[0]}"
        text += "" if len(group) == 1 else " from this host or related hosts"
        end = " The browser is known for this account: probably the account holder." if usual else " If this was not the account holder: end the sessions and reset the password."
        yield Sign("in", t, k, 2 if usual else 3, not usual, text, f"{text[0].upper()}{text[1:]}.{end}", "T1078",
                   tuple(r.near(k, t - HOUR, t + HOUR)), (("account", who),))


def _inside_signs(r, keys):
    for k in keys:
        if k in r.people:
            continue
        at = [i for i in r.at.get(k, ()) if r.what[i][0] == "hit" and r.events[i].path not in visitor_memory.OPEN and not visitors.no_page(r.events[i].path)]
        if at:
            text = f"{shares.count(len(at), 'protected page')} served, with no recorded sign-in from this host"
            yield Sign("inside", r.events[at[0]].t, k, 3, True, text, f"{text[0].upper()}{text[1:]}. A session can move between networks: confirm with the account holder.",
                       "T1078", tuple(at[:INDEXES]))


def _change_signs(r, entered):
    changes = [(t, action, who, k) for t, action, who, ip in r.facts.get("changes") or () if t <= r.now and (k := r.place(ip))]
    enough = int(r.facts.get("learned_days") or 0) >= LEARN_DAYS
    for s in entered:
        who = s.also[0][1]
        after = [c for c in changes if c[2] == who and c[3] == s.key and s.t < c[0] <= s.t + WEEK]
        for action, n in collections.Counter(c[1] for c in after).items():
            t = min(c[0] for c in after if c[1] == action)
            new = enough and not any(c[1] == action and c[2] == who and s.t - FAMILIAR <= c[0] < s.t for c in changes)
            text = f"{str(action).replace('_', ' ')}{f' ({n})' if n > 1 else ''}{', the first time for this account in 90 days' if new else ''}"
            soft = s.stage < 3
            yield Sign("change", t, s.key, 2 if soft else 4, not soft, text, f"After that sign-in: {text}.", "T1098" if "export" not in str(action) else "",
                       tuple(r.near(s.key, t - SETTLED, t + SETTLED)))


def _silent_signs(r):
    """No technique is named: the number of "impairing defences" changed between ATT&CK's versions."""
    answered, last = r.facts.get("answered"), r.newest
    key = f"log:{int(last or 0)}"
    if answered and (last is None or (answered - last > SETTLED and max(r.now - answered, answered - last) >= SILENT)):
        ended = f"the access log ends at {visitors.when(last)}" if last else "the access log holds no events"
        text = f"Looking Glass served requests until {visitors.when(answered)}, {ended}"
        yield Sign("silent", answered, key, 2, True, text, f"{text}. Activity in between is unknown.", "")
    elif last is not None:
        yield from _quiet_signs(r, last, key)
    for t, how in r.facts.get("lost") or ():
        if how in LOST and r.now - WEEK <= t <= r.now:
            yield Sign("silent", t, f"log:{how}:{int(t)}", 2, True, LOST[how], LOST[how], "")


def _quiet_signs(r, last, key):
    start, usual = (last // HOUR + 1) * HOUR, 0
    for hour in range(int(start), int(min(r.now - HOUR, start + 2 * DAY)) + 1, HOUR):
        values = r.same_hours("all", hour)
        usual += statistics.median(values) if values else 0
    if usual >= SILENT_LINES:
        text = f"no events for {_span(last, r.now)}, baseline about {usual:g}: either no traffic, or the service is unreachable"
        yield Sign("quiet", last, key, 1, False, text, f"{text[0].upper()}{text[1:]}.", "")


# ---- from signs to stories
class _Groups:
    def __init__(self, signs):
        self.up = {}
        for s in signs:
            self.join(s.key, s.key)
            for x in s.also:
                self.join(s.key, x)

    def root(self, x):
        self.up.setdefault(x, x)
        while self.up[x] != x:
            self.up[x] = x = self.up[self.up[x]]
        return x

    def join(self, a, b):
        self.up[self.root(b)] = self.root(a)

    def all(self):
        """{root: its members}"""
        out = collections.defaultdict(list)
        for x in list(self.up):
            out[self.root(x)].append(x)
        return out


def _starts(r, keys, pause=60):
    """When the visits of some addresses began."""
    out, last = [], None
    for t in sorted(r.events[i].t for k in keys for i in r.at.get(k, ())):
        if last is None or t - last > pause:
            out.append(t)
        last = t
    return out


def _traits(r, keys, ours):
    """What two groups can have in common: networks (/24), signatures no address of ours has, the beat and when it ended."""
    starts = _starts(r, keys)
    return ({k.rsplit(".", 1)[0] for k in keys if "." in k},
            {(signin_watch.browser(ua)[0], tls) for k in keys for ua, tls in r.signatures.get(k, ())} - ours, beat(starts), starts[-1] if starts else 0)


def _two_in_common(a, b):
    beats = a[2] and b[2] and abs(a[2] - b[2]) <= 0.1 * max(a[2], b[2]) and abs(a[3] - b[3]) <= 2 * DAY
    return bool(a[0] & b[0]) + bool(a[1] & b[1]) + bool(beats) >= 2


def _join_by_two(r, groups, ours, kept):
    """One weak likeness joins nobody; two together do, but nobody new to a closed case: it would open it, or be hidden in it.
    Among the newest STORIES groups."""
    closed = {k: i for i, row in kept.items() if case_of(row)["state"] == "closed" and not row.get("into") for k in row["keys"]}
    found = []
    for root, members in groups.all().items():
        keys = [m for m in members if m in r.at and m not in r.first]
        if keys:
            found.append((root, _traits(r, keys[:ADDRESSES], ours), {closed.get(k) for k in keys} - {None}))
    found = sorted(found, key=lambda x: x[1][3], reverse=True)[:STORIES]
    joined = set()
    for n, (a, mine, of) in enumerate(found):
        for b, theirs, also in found[n + 1:]:
            if of == also and _two_in_common(mine, theirs):
                groups.join(a, b)
                joined |= {a, b}
    return joined


def _our_signatures(r):
    """How often each (browser, TLS) came from an address somebody signed in from."""
    out = collections.Counter()
    for k in r.first:
        for (ua, tls), n in r.signatures.get(k, {}).items():
            out[(signin_watch.browser(ua)[0], tls)] += n
    return out


def misfit(seen, ours):
    """Whether what a visitor says of its browser does not fit how it connects: two points or more. seen: {(User-Agent, TLS)};
    ours: _our_signatures. The TLS text is version, cipher and protocol, parted by blanks, commas or slashes."""
    named = {(signin_watch.browser(ua)[0], tls, ua) for ua, tls in seen}
    named = [x for x in named if (x[0], x[1]) not in ours]
    known = collections.Counter()
    for (b, _tls), n in ours.items():
        known[b] += n
    program = any(not ua or signin_watch.claim(ua) for _b, _tls, ua in named)
    old = any(b in BROWSERS and "h2" not in re.split(r"[\s,/]+", tls) for b, tls, _ua in named)
    unlike = any(b in BROWSERS and known[b] >= SIGNATURES for b, _tls, _ua in named)
    return program + old + unlike + (len({b for b, _tls, _ua in named} & BROWSERS) >= 3) >= 2


def _busy_hour(r, series, words, lines):
    """Whether the hour in which a story was busiest is far above that hour of other days, all visitors together."""
    if not lines:
        return
    hour = collections.Counter(r.events[i].t // HOUR * HOUR for i in lines).most_common(1)[0][0]
    x = r.hours[series].get(hour, 0)
    usual = above_usual(x, r.same_hours(series, hour))
    if usual is not None:
        yield f"{x} {words} within the hour from {visitors.when(hour)}; baseline for this hour {usual:g}."


def _context(r, keys, ours):
    """The sentences that begin no story."""
    if any(misfit(r.signatures[k], ours) for k in keys if k in r.signatures):
        yield "The user agent claims a browser, but the client signature matches no browser of our users."
    if every := beat(_starts(r, keys)):
        yield f"Regular intervals of about {_span(0, every)}: probably automated."
    total = sum(r.failed_hello.values())
    if total >= SEEN_LEAST and sum(n == 1 for n in r.failed_hello.values()) / total < NEW_SHARE:
        mine = collections.Counter(r.what[i][1] for k in keys for i in r.at.get(k, ()) if not r.events[i].status)
        if any(r.failed_hello[what] == n for what, n in mine.items()):
            yield f"One of its TLS failure patterns was seen from no other host in the {shares.count(int((r.now - r.oldest) // DAY), 'day')} on record."
    lines = [i for k in keys for i in r.at.get(k, ())]
    yield from _busy_hour(r, "miss", "requests for resources not found", [i for i in lines if r.what[i][0] == "miss"])
    yield from _busy_hour(r, "tls", "TLS failures", [i for i in lines if not r.events[i].status])
    if own := sum(k in r.own for k in keys):
        yield f"{shares.count(own, 'of its hosts is', 'of its hosts are')} {LISTED}"


def _steps(signs):
    """Facts in the order of time; the same detector on the same day is one step. (steps, how many were left out)."""
    rows = collections.defaultdict(list)
    for s in sorted(signs, key=lambda s: s.t):
        rows[(s.what, s.t // DAY)].append(s)
    out = []
    for (what, _day), xs in rows.items():
        n, texts = len({s.key for s in xs}), list(dict.fromkeys(s.text for s in xs))
        text = "; ".join(texts[:5]) + (f" and {len(texts) - 5} more" if len(texts) > 5 else "")
        text = AS_ONE[what].format(n=n) if n > 1 and what in AS_ONE else f"{n} hosts: {text}" if n > 1 and what != "family" else text
        out.append((max(s.stage for s in xs), {"t": xs[0].t, "ip": "" if xs[0].key.startswith(("log:", "many")) else xs[0].key, "what": what, "text": text,
                                               "technique": xs[0].technique, "events": sorted({i for s in xs for i in s.events})[:INDEXES]}))
    kept = sorted(out, key=lambda x: (-x[0], x[1]["t"]))[:STEPS]
    return sorted((x[1] for x in kept), key=lambda x: x["t"]), len(out) - len(kept)


def _reasons(signs, context):
    """Why, the farthest first: one sentence for guesses however many addresses guessed, at most three of any other kind."""
    out, told = [], collections.Counter()
    for s in sorted(signs, key=lambda s: (-s.stage, -len(s.events) if s.what == "guess" else s.t)):
        if s.why and s.why not in out and told[s.what] < (1 if s.what == "guess" else 3):
            told[s.what] += 1
            out.append(s.why)
    return [*out[:REASONS], *context]


def _grouped_by(whats, n, by_two):
    if n < 2:
        return "One host." if n else "Same request list only." if "many" in whats else "Logs of this server."
    how = [w for k, w in (("family", "the same resources were probed"), ("aimed", "the same account was targeted"), ("spray", "accounts were targeted in the same way"),
                          ("names", "unknown accounts were tried on the same day")) if k in whats]
    how += ["two indicators match (network, client signature or interval)"] if by_two else []
    return f"Correlated because {' and '.join(how) or 'they involve the same account'}. {SHARED}"


def _of_ours(r, strangers, signs):
    """One more sign when a device of our own constituency is among them."""
    mine = [k for k in strangers if k in r.ours]
    text = "one of these hosts belongs to our constituency"
    return [Sign("ours", min(s.t for s in signs), mine[0], 2, True, text, f"{text[0].upper()}{text[1:]}: notify its owner, who may be a victim.", "")] if mine else []


def _acted(r, keys, signs):
    """When some addresses last did something that belongs to a story: opening the first page is nothing."""
    lines = [r.events[i].t for k in keys if k not in r.first for i in r.at.get(k, ()) if r.what[i][0] in TELLING]
    mine = set(keys)
    return max([*lines, *(t for k in keys for t, _who in r.strange.get(k, ())), *(s.t for s in signs if s.key in mine)], default=0)


def _quiet(r, moments):
    """(the median gap between its visits, since when it is quiet or None). A burst counts as one visit: its seconds would make
    a visitor who comes every five hours look stopped after half an hour."""
    moments = sorted(moments)
    starts = [b for a, b in zip([-math.inf, *moments], moments) if b - a > 60]
    gap = statistics.median([b - a for a, b in zip(starts, starts[1:])]) if len(starts) > 1 else 0
    return gap, moments[-1] if r.now - moments[-1] > max(QUIET, QUIET_GAPS * gap) else None


def _story(r, members, signs, by_two, ours):
    names = [m for m in members if isinstance(m, str)]
    began = {k: r.events[r.at[k][0]].t for k in names if r.at.get(k)}
    for s in signs:
        began[s.key] = min(began.get(s.key, s.t), s.t)
    keys = sorted((k for k in names if not k.startswith(("log:", "many"))), key=lambda k: (began.get(k, r.now), k))
    strangers = [k for k in keys if k not in r.first]
    signs = signs + _of_ours(r, strangers, signs)
    whats, stage = {s.what for s in signs}, max(s.stage for s in signs)
    got_in = {s.key for s in signs if s.what == "in" and s.person and len(r.people[s.key]) < HOUSE}      # what it did inside belongs to it too
    lines = [i for k in keys if k not in r.first or k in got_in for i in r.at.get(k, ())]
    times = [s.t for s in signs] + [r.events[i].t for i in lines]
    gap, quiet = _quiet(r, times + [t for k in keys for t, _who in r.strange.get(k, ())])
    person = any(s.person for s in signs)
    turning = any(s.what == "family" and "Likely one actor" in s.why for s in signs)
    steps, cut = _steps(signs)
    why = _reasons(signs, _context(r, strangers, ours))
    if strangers and not person and stage < 3:
        why.append("No action required: only public pages were served.")
    locks = r.facts.get("locks") or {}
    return {"id": "", "title": next(words for k, words in TITLES if k in whats),
            "level": "high" if stage >= 3 or "half" in whats else "medium" if stage == 2 or turning else "low", "person": person, "why": why,
            "grouped_by": _grouped_by(whats, len(keys), by_two), "first": min(times), "last": max(times),
            "ips": keys[:ADDRESSES], "more": max(0, len(keys) - ADDRESSES), "networks": [],
            "got": {"answered": sum(r.what[i][0] == "hit" for i in lines), "bytes": sum(r.events[i].size or 0 for i in lines),
                    "signed_in": sum(s.what == "in" for s in signs)},
            "steps": steps, "steps_more": cut, "stage": stage, "needs": sorted({s.what for s in signs if s.person}), "signs": len(whats),
            "accounts": sorted({x[1] for s in signs for x in s.also if isinstance(x, tuple)}), "going": quiet is None, "gap": gap, "quiet_since": quiet,
            "locked": bool(keys) and all(_locked(locks, k, r.now) for k in keys), "news": "", "absorbed": [], "keys": keys or names,
            "password": any(s.what in ("in", "half") and s.person for s in signs), "acted": _acted(r, keys, signs) if keys else max(times)}


# ---- what the hosts of a story have in common
class _Links:
    """It describes a story that is there: no host is joined by it, and nothing else of the story comes from it. Who signed in is left out."""

    def __init__(self, r, families):
        self.r, self.signed, self.of = r, {*r.first, *r.facts.get("signed", ())}, collections.defaultdict(list)
        self.families = [f for f in families if not _many_use(f) and len(f["list"]) >= FAMILY_LEAST]
        for n, f in enumerate(self.families):
            for k in {v[1] for v in f["visits"]}:
                self.of[k].append(n)
        self.users = collections.Counter(sig for seen in r.signatures.values() for sig in seen)
        self.ours = {sig for k in self.signed for sig in r.signatures.get(k, ())}
        listed = {x[1] for f in self.families for v in f["visits"] for x in v[2]}
        self.asked = collections.Counter(w for k in r.telling for w in {r.what[i][1] for i in r.at[k]} & listed)

    def of_story(self, keys):
        """(what the page says of it or None, what is kept of it or None)."""
        hosts = [k for k in keys if k in self.r.at and k not in self.signed]
        places = collections.Counter(n for k in hosts for n in self.of.get(k, ()))
        best = max(places, key=lambda n: (places[n], len(self.families[n]["list"]), -n), default=None)
        mine = set(hosts)
        visits = [v for v in self.families[best]["visits"] if v[1] in mine] if best is not None else []
        members = list(dict.fromkeys(v[1] for v in visits))
        together = members if len(members) > 1 else hosts
        told = self._common(together, visits if len(members) > 1 else []) if len(together) > 1 else None
        if told is None:
            together = members
        if not together:
            return None, None
        lines = {k: self.r.at[k] for k in together}
        return told, {"list": _ordered(visits[0][2]) if visits else [], "slow": bool(visits) and _slow(visits[0][2]), "client": self._only(together),
                      "began": {k: self.r.events[at[0]].t for k, at in lines.items()}, "ended": {k: self.r.events[at[-1]].t for k, at in lines.items()}}

    def _common(self, hosts, visits):
        """{"strength", "same"} or None. visits: with the list they share, none where they share none."""
        (client, differ), same = self._client(hosts), []
        if visits:
            first, by = _ordered(visits[0][2]), min if any(_slow(v[2]) for v in visits) else max
            ordered = all(same_order(first, _ordered(v[2]), by) >= SAME_ORDER for v in visits[:ADDRESSES])
            same.append(("order", "Same resources in the same order") if ordered else ("list", "Same resources, in another order"))
            if self._rare(visits):
                same.append(("rare", "Same rare name"))
        if client:
            same.append(("client", "Same client signature"))
        beats = [beat(_starts(self.r, [k])) for k in hosts[:ADDRESSES]]
        if all(beats) and max(beats) - min(beats) <= 0.1 * max(beats):
            same.append(("beat", "Same pace"))
        more = len(same) - bool(visits)
        if len({k.rsplit(".", 1)[0] for k in hosts}) == 1:       # a /24; of IPv6 a host is its /64 already
            same.append(("network", "Same network"))
        if not visits and len(same) < 2:
            return None
        told = [{"key": k, "text": text, "same": True} for k, text in same] + ([{"key": "client", "text": "Different client signatures", "same": False}] if differ else [])
        return {"strength": "strong" if visits and (same[0][0] == "order" or more) else "moderate", "same": told}

    def _rare(self, visits):
        """Whether two of them asked for something that hardly anybody else in the whole log did."""
        n = collections.Counter(w for w, _k in {(x[1], v[1]) for v in visits for x in v[2]})
        return any(x > 1 and self.asked[w] <= RARE for w, x in n.items())

    def _client(self, hosts):
        """(whether all have one that none of ours has and not many use; whether they have none in common)."""
        each = [set(self.r.signatures.get(k, ())) for k in hosts]
        common = set.intersection(*each) if each and all(each) else set()
        return any(self.users[s] <= MANY_USE for s in common - self.ours), bool(each) and all(each) and not common

    def _only(self, hosts):
        """The one client signature these hosts have, None where one has none, another too, one of ours or one that many use: only so can a
        later visitor's be said to be the same or another."""
        each = [set(self.r.signatures.get(k, ())) for k in hosts]
        (first, *more) = set().union(*each) or (None,)
        return "\n".join(first) if first and not more and all(each) and first not in self.ours and self.users[first] <= MANY_USE else None


def _locked(locks, k, now):
    row = locks.get(k) or {}
    return row.get("state") == "good" or (row.get("state") == "time" and (row.get("until") or 0) > now)


def _name(found, kept):
    """Gives each story its id, the same one while it grows: that of the oldest story kept that shares an address with it. A
    second one that turns out to be the same is absorbed. kept: {id: {"first", "keys", "into"?}} (activity_cases.py)."""
    taken = set()
    for s in sorted(found, key=lambda s: (s["first"], s["keys"][0])):
        mine = set(s["keys"])
        same = sorted((x["first"], i) for i, x in kept.items() if i not in taken and not x.get("into") and not mine.isdisjoint(x["keys"]))
        s["absorbed"] = [i for _t, i in same[1:]]
        # without the address: the id stands in the bell's file
        n, new = 0, hashlib.sha256(f"{s['first']:.3f}".encode()).hexdigest()[:12]
        while not same and f"{new}-{n}" in (taken | set(kept)):
            n += 1
        s["id"] = same[0][1] if same else f"{new}-{n}"
        taken |= {s["id"], *s["absorbed"]}
    return found


def _urgent(s):
    return not s["person"], -s["stage"], s["level"] != "high", not (s["going"] and not s["locked"]), -s["signs"], -s["last"]


def look(events, facts, now, kind=None, tls_class=None, kept=None):
    """events: [visitors.Event], in any order; facts: as above; kind and tls_class: visitors.kind and visitors.tls_class; kept: the
    stories remembered. left_out: how many stories the limit of STORIES hides."""
    r = _Read(events, facts, now, kind or visitors.kind, tls_class or visitors.tls_class)
    doubt = {s.key for s in _in_signs(r, lambda k: {k}, _guesses(r, (), P_LEAST))} | {k for _t, k in r.decoys}
    ordinary, p = _ordinary(r, doubt)
    guesses, families = _guesses(r, ordinary, p), _families(r, ordinary)
    signs = [*_guess_signs(r, _own_guesses(r, guesses, families), p), *_family_signs(families), *_aimed_signs(r),
             *_spray_signs(r, families), *_name_signs(r), *_decoy_signs(r), *_half_signs(r)]
    before = {}
    for members in _Groups(signs).all().values():
        keys = frozenset(m for m in members if isinstance(m, str))
        before.update(dict.fromkeys(keys, keys))
    entered = list(_in_signs(r, lambda k: before.get(k, {k}), guesses))
    signs += [*entered, *_inside_signs(r, before), *_change_signs(r, entered), *_silent_signs(r)]
    groups, ours = _Groups(signs), _our_signatures(r)
    by_two = {groups.root(x) for x in _join_by_two(r, groups, set(ours), kept or {})}
    of = collections.defaultdict(list)
    for s in signs:
        of[groups.root(s.key)].append(s)
    found = [_story(r, members, of[root], root in by_two, ours) for root, members in groups.all().items()]
    found = _name([s for s in found if s["last"] >= now - WEEK], kept or {})
    found.sort(key=_urgent)
    if facts.get("links"):
        links = _Links(r, families)
        for s in found[:STORIES]:
            s["link"], s["trace"] = links.of_story(s["keys"])
    return {"stories": found[:STORIES], "left_out": max(0, len(found) - STORIES)}


def stories(events, facts, now, kind=None, tls_class=None, kept=None):
    """The stories, the one that most needs a person first."""
    return look(events, facts, now, kind, tls_class, kept)["stories"]


def with_cases(found, kept, remembered=True):
    """The stories with their cases, the open ones before the closed, then the most serious. A case whose lines have left the log is
    shown from what is remembered (not on a page narrowed to a choice: remembered=False). kept: what activity_cases.py keeps."""
    out = [{**s, "case": case_of(kept.get(s["id"])), "news": _news(s, kept.get(s["id"]) or {})} for s in found]
    here = {s["id"] for s in found}
    out += [_remembered(i, r) for i, r in kept.items() if remembered and i not in here and not r.get("into") and (r.get("case") or r["needs"])]
    return sorted(out, key=lambda s: (s["case"]["state"] == "closed", *_urgent(s)))


def case_of(row):
    return {"state": "new", **((row or {}).get("case") or {})}


def _news(s, row):
    case = row.get("case") or {}
    if case.get("state") == "again":
        return "Recurred: activity continued after the case was closed."
    fresh = [WHAT[w] for w in s["needs"] if w not in case.get("needs", s["needs"])]
    return f"New since assignment: {', '.join(fresh)}." if fresh and case.get("state") == "mine" else ""


def _remembered(ident, r):
    return {"id": ident, "title": r["title"], "level": r["level"], "person": bool(r["needs"]), "why": ["The events are past log retention: only the case summary is kept."],
            "grouped_by": "", "first": r["first"], "last": r["last"], "ips": r["keys"], "more": 0, "networks": [], "got": {"answered": 0, "bytes": 0, "signed_in": 0},
            "steps": [], "steps_more": 0, "stage": r["stage"], "needs": r["needs"], "signs": 0, "accounts": [], "going": False, "gap": 0, "quiet_since": r["last"],
            "locked": False, "password": r["password"], "keys": r["keys"], "absorbed": [], "case": case_of(r), "news": ""}


def bell(found, kept=None):
    """The bell's line of each story that needs a person: a case nobody took, one that went on after closing, one that got worse since
    somebody took it; not what only repeats a message there is already (signin_watch.BELL: decoys, unfinished sign-ins). No address
    and no account in it. Whether the bell is on, and how many get a line of their own: activity_bell.py."""
    due = []
    for s in found:
        row = (kept or {}).get(s["id"]) or {}
        case, worse = case_of(row), row.get("worse", 0)
        open_ = case["state"] in ("new", "again") or (case["state"] == "mine" and worse > case["worse"])
        if s["person"] and open_ and not set(s["needs"]) <= {"decoy", "half"}:
            due.append({"key": f"story:{s['id']}:{worse}", "story": s["id"], "title": s["title"], "text": _news(s, row) or f"Stage reached: {STAGES[s['stage']]}."})
    return due
