# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Made-up visitors for the checks of LG Activity: the same numbers for the same seed, each line labelled with the attack it
belongs to, or "" for an ordinary visitor. Only addresses for examples and made-up references; nothing here was read in a log.

make(per_day, days, seed, attacks) -> Logs: events (visitors.Event), labels (one for each event), facts (activity_story.py),
where ({attack: its addresses}), now. caddy(event) -> the same line as Caddy writes it, so that visitors.py can be checked with it.

Ordinary: people at home, in an office behind one address (they mistype, and ask for a page an update removed), on the road with
an address that changes and connections that break, visitors who only open the first page, old bookmarks, single odd requests.
Attacks (ATTACKS): turner, careful, spray, decoy, entered (in after many failures, and changes after it), crowd (60 machines with
one public list: no attacker), scanners (Shadowserver's own: never a story), drip (5 hosts, one request a day each). silent=True: the log ends 45 minutes early."""
import collections
import json
import random

HOUR, DAY = 3600, 86400
NOW = 1_800_000_000.0                        # Friday 2027-01-15, 08:00 UTC
Event = collections.namedtuple("Event", "t ip method path status ms size ua tls query came", defaults=("",))      # visitors.Event
Logs = collections.namedtuple("Logs", "events labels facts where now")
PAGES = ("/", "/login", "/register", "/forgot", "/healthz", "/overview", "/map", "/services", "/findings", "/settings", "/account", "/api/summary")
ASKED_BY_BROWSERS = ("/favicon.ico", "/robots.txt")
GONE = ("/old/board", "/old/weekly", "/old/help")      # an update removed them: our people have them as bookmarks
ODD = ("/.env", "/wp-login.php", "/info.php", "/owa/", "/cgi-bin/x", "/admin.asp", "/test.php", "/backup.zip")
CLEAR = 'tls: client requested unsupported application protocols (["http/0.9" "http/1.0" "spdy/1" "spdy/2" "spdy/3" "h2c" "hq"])'
OLD = "tls: client offered only unsupported versions: [302 301]"
BROKEN = ("EOF", "read tcp 192.0.2.1:443->198.51.100.9:51000: i/o timeout", "read tcp 192.0.2.1:443->198.51.100.9:51000: read: connection reset by peer")
LIST = ("/.git/config", "/.aws/credentials", "/server-status", "/console/login.do", "/v2/_catalog")      # the turner's, with CLEAR and OLD before it
PUBLIC_LIST = ("/phpinfo.php", "/wp-admin/setup.php", "/.svn/entries", "/solr/admin", "/actuator/env")
CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0 Safari/537.36"
TLS13 = "772 4865 h2"
OFFICE = "198.51.100.10"
ATTACKS = ("turner", "careful", "spray", "decoy", "entered", "crowd", "scanners", "drip")


def exists(path):
    return path in PAGES or path in ASKED_BY_BROWSERS


def kind(e):
    """visitors.kind, for the made-up pages."""
    if not e.status:
        return "tls"
    if e.status in (499, 1000):
        return "left"
    if e.status in (400, 401, 403, 413, 429):
        return "refused"
    if exists(e.path):
        return "page"
    return "file" if e.path.endswith((".php", ".asp", ".zip", ".env")) else "missing"


def tls_class(reason):
    """visitors.tls_class, for the reasons used here."""
    if "unsupported application protocols" in reason or "first record" in reason:
        return "clear", "no browser does this"
    if "unsupported versions" in reason or "certificate available" in reason or "cipher suite" in reason:
        return "weak", "an old device can do this"
    return "harmless", "the connection broke"


def caddy(e):
    """One line of Caddy's log for one event (deploy/caddy_front.sh), as bytes."""
    if not e.status:
        where = f"[{e.ip}]" if ":" in e.ip else e.ip
        return json.dumps({"level": "debug", "ts": e.t, "logger": "http.stdlib", "msg": f"http: TLS handshake error from {where}:51000: {e.path}"}).encode()
    left = e.status == 1000
    return json.dumps({"level": "info", "ts": e.t, "logger": "http.log.access", "msg": "handled request",
                       "request": {"remote_ip": e.ip, "remote_port": "51000", "client_ip": e.ip, "proto": "HTTP/2.0", "method": e.method, "host": "lg.example", "uri": e.path},
                       "bytes_read": 0, "duration": (e.ms or 0) / 1000, "size": e.size or 0, "status": 0 if left else e.status}).encode()


class _Maker:
    def __init__(self, seed, days, now):
        self.rnd, self.now, self.start = random.Random(seed), now, now - days * DAY
        self.rows, self.signins, self.changes, self.decoys = [], [], [], []
        self.where, self.nets = collections.defaultdict(set), 0

    def _add(self, label, event):
        if self.start <= event.t <= self.now:
            self.rows.append((event, label))
            if label:
                self.where[label].add(event.ip)

    def ask(self, t, ip, path, label="", method="GET", inside=False):
        """A request. Signed out, whatever is not open is sent to the sign-in page (302), there or not."""
        opened = path in PAGES[1:5] or path in ASKED_BY_BROWSERS or (inside and exists(path))
        gone = inside and not exists(path)
        status = 200 if opened else 404 if gone else 302
        browser = (CHROME, TLS13) if not label else ("", "")
        self._add(label, Event(t, ip, method, path, status, self.rnd.randint(2, 90), self.rnd.randint(300, 9000) if opened else 200, *browser, ""))

    def hello(self, t, ip, reason, label=""):
        self._add(label, Event(t, ip, "", reason, 0, None, None, "", "", ""))

    def new_net(self):
        """An address nobody had yet."""
        self.nets += 1
        return f"2001:db8:{self.nets // 65536 + 1:x}:{self.nets % 65536:x}::{self.rnd.randint(1, 65000):x}"

    def sign_in(self, t, ip, who, fails=0, label=""):
        for n in range(fails):
            self.fail(t - 40 * (fails - n), ip, who, label)
        self.ask(t, ip, "/login", label, "POST")
        if t <= self.now:
            self.signins.append((t, ip, True, who))

    def fail(self, t, ip, who, label=""):
        self.ask(t, ip, "/login", label, "POST")
        if t <= self.now:
            self.signins.append((t, ip, False, who))

    # ---- ordinary days
    def person(self, day, n, home, lines):
        """One person's working day: at home, in the office, or on the road."""
        rnd, who = self.rnd, f"acc-{n:03d}"
        place = rnd.choices(("office", "home", "road"), (6, 3, 1))[0]
        ip = {"office": OFFICE, "home": home, "road": self.new_net()}[place]
        t = day + rnd.uniform(6, 16) * HOUR
        self.ask(t - 30, ip, "/")
        self.ask(t - 25, ip, "/login")
        self.sign_in(t, ip, who, fails=rnd.choices((0, 1, 2), (90, 8, 2))[0])
        for _ in range(lines):
            t += rnd.expovariate(1 / 90)
            self.ask(t, ip, rnd.choice(GONE) if rnd.random() < 0.01 else rnd.choice(PAGES[5:]), inside=True)
            if place == "road" and rnd.random() < 0.3:
                self.hello(t + 1, ip, rnd.choice(BROKEN))

    def stranger(self, day):
        """Somebody who only looks: the first page, one to three old bookmarks, one odd request, or connections that break."""
        rnd, ip, t = self.rnd, self.new_net(), day + self.rnd.uniform(0, 24) * HOUR
        what = rnd.random()
        if what < 0.55:
            for n, path in enumerate(("/", "/login", "/favicon.ico")):
                self.ask(t + n, ip, path)
        elif what < 0.7:
            for n, path in enumerate(rnd.sample(GONE, rnd.randint(1, 3))):
                self.ask(t + n, ip, path)
            self.ask(t + 5, ip, "/login")
        elif what < 0.85:
            self.ask(t, ip, rnd.choice(ODD))
        else:
            for n in range(rnd.randint(1, 4)):
                self.hello(t + 3 * n, ip, rnd.choice(BROKEN))

    def ordinary(self, per_day, days):
        people = max(8, per_day // 150)
        homes = [f"203.0.113.{n + 1}" if n < 200 else self.new_net() for n in range(people)]
        for n, home in enumerate(homes):                         # the month before: everybody is known at home and in the office
            for d in range(days + 1, days + 30, 7):
                self.signins += [(self.now - d * DAY, home, True, f"acc-{n:03d}"), (self.now - d * DAY + HOUR, OFFICE, True, f"acc-{n:03d}")]
        first = self.start // DAY * DAY
        for d in range(days + 1):
            day = first + d * DAY
            share = 0.25 if int(day // DAY + 3) % 7 >= 5 else 1  # a weekend
            for n, home in enumerate(homes):
                if self.rnd.random() < share:
                    self.person(day, n, home, int(per_day * 0.7 / people))
            for _ in range(int(per_day * 0.3 / 2)):
                self.stranger(day)

    # ---- attacks
    def turner(self):
        """8 addresses, one burst of 6 or 7 lines each, over a day and a half."""
        rnd, t = self.rnd, self.now - 2 * DAY
        for n in range(8):
            ip, left = f"192.0.2.{11 + n}", rnd.choice((None, *LIST))
            at = t + n * 5 * HOUR + rnd.uniform(-0.12, 0.12) * 5 * HOUR
            self.hello(at, ip, CLEAR, "turner")
            self.hello(at + 0.1, ip, OLD, "turner")
            for k, path in enumerate(x for x in LIST if x != left):
                self.ask(at + 3 + 3 * k, ip, path, "turner")

    def careful(self):
        """One request every some minutes, an open page in between."""
        t = self.now - 30 * HOUR
        for n in range(40):
            t += self.rnd.uniform(4, 15) * 60
            self.ask(t, "192.0.2.30", "/login" if n % 5 == 4 else f"/{self.rnd.choice(('app', 'data', 'files'))}/part{n}", "careful")

    def spray(self):
        """6 addresses, 3 accounts, one or two tries each: under every limit. Nobody gets in."""
        for n in range(6):
            for a in range(3):
                for k in range(self.rnd.choice((1, 1, 2))):
                    self.fail(self.now - 3 * DAY + n * 2 * HOUR + a * 600 + k * 60, f"198.51.100.{61 + n}", f"acc-{a + 1:03d}", "spray")

    def decoy(self):
        t = self.now - 20 * HOUR
        self.ask(t, "192.0.2.150", "/login", "decoy", "POST")
        self.decoys.append((t, "192.0.2.150"))

    def entered(self):
        """12 failures on three accounts, then in; a role changed and a list taken along."""
        t, ip = self.now - 26 * HOUR, "192.0.2.200"
        for n in range(12):
            self.fail(t + 90 * n, ip, f"acc-{n % 3 + 4:03d}", "entered")
        self.sign_in(t + 1200, ip, "acc-006", label="entered")
        self.changes += [(t + 1800, "user_role", "acc-006", ip), (t + 2400, "audit_export", "acc-006", ip)]

    def crowd(self):
        for n in range(60):
            ip, t = self.new_net(), self.now - self.rnd.uniform(0.1, 6) * DAY
            for k, path in enumerate(PUBLIC_LIST):
                self.ask(t + k, ip, path, "crowd")

    def scanners(self):
        for n in range(8):
            ip, t = f"198.51.100.{240 + n}", self.now - 4 * DAY + n * 7 * HOUR
            for k, path in enumerate(("/scan/a", "/scan/b", "/scan/c", "/scan/d", "/scan/e", "/scan/f")):
                self.ask(t + k, ip, path, "scanners")

    def drip(self):
        """5 hosts in 5 networks go through one list, one request a day each, and began on different days."""
        for n in range(5):
            for k in range(7 - n % 3):
                t = self.now - (6.8 - n % 3 - k) * DAY + n * 2 * HOUR + self.rnd.uniform(0, 3) * HOUR
                self.ask(t, f"2001:db8:ff{n:02x}:1::1", f"/drip/{k}", "drip")


def make(per_day=300, days=7, seed=1, attacks=ATTACKS, now=NOW, silent=False):
    """per_day is what the ordinary visitors come to, within about a quarter; the attacks are on top."""
    m = _Maker(seed, days, now)
    m.ordinary(per_day, days)
    for a in attacks:
        getattr(m, a)()
    end = now - 45 * 60 if silent else now
    rows = sorted((x for x in m.rows if x[0].t <= end), key=lambda x: x[0].t)
    facts = {"signins": sorted(m.signins), "changes": sorted(m.changes), "decoys": m.decoys, "locks": {}, "own": set(), "learned_days": 30,
             "spared": {f"198.51.100.{240 + n}" for n in range(8)}, "answered": now - 20 if silent else max((x[0].t for x in rows), default=now)}
    return Logs([e for e, _label in rows], [label for _e, label in rows], facts, {a: set(m.where.get(a, ())) for a in attacks}, now)
