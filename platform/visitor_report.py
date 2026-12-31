# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Addresses seen attacking Looking Glass, made ready for a report to another CSIRT (the user, 2026-12-29). Pure: no file, no
clock, no route, no look-up, nothing sent anywhere. The caller gathers what goes in and says who may see what comes out.

One attack has one code and one part for each receiver (receivers): a country's national CSIRT, a constituent, a network whose
country is not known. What a receiver gets holds its own addresses alone and names no other address, receiver or country, nor how
many there are (for_receiver, Guard); so every limit is one address's own, never a share. Management gets no address at all (Numbers).
Every text of the log is a stranger's: plain ASCII, cut, and cleaned (Cleaner) of every other address, e-mail addresses, the names
of our own people and what followed the "?" on a page of ours. Each limit that was reached is said in the file (notes).

What an address TRIED says nothing about its own weaknesses, and a match shows what was tried, never that it worked. Whether it is
compromised or vulnerable itself is a help for the analyst, from our own data only; what our data cannot know is said."""
import collections
import hashlib
import io
import ipaddress
import json
import re
import time
import unicodedata
import zipfile
from urllib.parse import unquote

import csvsafe
import shares
import visitor_memory
import visitors
from activity_figures import KIND_WORDS
from followup_signs import rhythm

TAKEN = "[taken out]"
HOSTS = 100                                  # addresses of one attack
LINES, ROOM = 1000, 256 * 1024               # log lines of one address, and what they may take
TEXT, CUT = 512, "\N{HORIZONTAL ELLIPSIS}"      # characters of one text; how visitors.py ends a text that it cut
NAMED = 50                                   # moments given with a reason
GUESSES, BEAT_LINES, REGULAR = 3, 10, 0.5    # failed sign-ins; lines for a beat; how much its gaps may vary (as followup_signs.signs)
MATCHES, LOOKS, UNTOLD = "Matches published exploit", "Resembles exploit", "Not attributable to one vulnerability"
GRADES = (MATCHES, LOOKS, UNTOLD)
TRIED_NOTE = "This is what was tried here. It does not show that it worked, nor that the address has this weakness itself."
HELP = "A help for the analyst, not a finding: the owner may be a victim."
OUTSIDE = "not in our reports, which cover our constituency only"
NOTHING = "nothing in the reports we looked at, which does not show that it is clean"
UNKNOWN = "our reports could not be read, so nothing can be said"
PARTS = frozenset(("caddy", "flask", "gunicorn", "mongodb", "python", "werkzeug"))      # what Looking Glass itself runs on

# the attack patterns of LG Activity: {kind: (name, rule)}. Only these words go into a report: what else a pattern says counts all its hosts
PATTERNS = {"seq": ("Identical resource sequence", "Two or more hosts asked for the same resources in the same order."),
            "auth": ("Distributed authentication attempts", "Three or more hosts with failed sign-ins and the same client signature."),
            "tls": ("Repeated TLS failure", "One network, the same failure reason, ten times or more."),
            "pace": ("Regular interval", "One host at an even pace, ten connections or more."),
            "low": ("Low-rate probing", "One host that waits 20 minutes or more between probes."),
            "rate": ("Request burst", "Hosts that went over the request limit."),
            "sig": ("Shared client signature", "The same client signature from three or more networks.")}

Place = collections.namedtuple("Place", "asn org iso country ours")
Row = collections.namedtuple("Row", "e kind page words product cve grade technique")
Line = collections.namedtuple("Line", "t ip kind method asked query status size ua tls")
Try = collections.namedtuple("Try", "words product cve path proof where method never", defaults=("", "", None))


def _rx(text):
    return re.compile(text, re.I)


def _turn(*texts):
    """found(text): whether all of these stand in it, each behind the one before. The first place of each is taken
    and never given back, and no text has two open stretches, so the time grows with the length of a hostile line and no faster."""
    steps = [_rx(t) for t in texts]

    def found(text):
        at = 0
        for step in steps:
            if not (m := step.search(text, at)):
                return False
            at = m.end()
        return True
    return found


# path: where the published attack goes; proof: the part that makes it that attack, as far as a line can hold it. None: it is sent
# in the body or a header, which no log line has, so such a line never says more than "resembles". where: SENT, only the text as it was
# sent: read without its percent signs it would be another attack; CLIENT: also what the visitor's program calls itself. method: only that one. never: with it, it is another request.
# What followed the "?" is no part of Caddy's log. A line has it only where Looking Glass kept it apart (activity_payload.py: a page that does
# not exist, nobody signed in, 7 days). Without it row 9 finds nothing and row 10 a likeness at most. Every text is cut before it comes here:
# visitors.py and activity_payload.py, KEPT for the path and for that part, TEXT_MAX for the program.
SENT, CLIENT = "sent", "client"
_JNDI = _turn(r"\$\{jndi:")
_DOTS_TWICE = _turn(r"/(?:cgi-bin|icons)/", r"%%32%65")
_DOTS = _turn(r"/(?:cgi-bin|icons)/(?:\.%2e|%2e%2e)/")
_CISCO = _turn(r"/\+CSCOT\+/(?:translation-table|oem-customization)\?", r"(?<=[?&])(?:textdomain|name)=[^&]*(?:\+CSCOE\+|%2bCSCOE%2b|\.\./)")
_LUCI = r"/cgi-bin/luci/?;stok=/locale"
_COUNTRY = _turn(_LUCI + r"\?", r"(?<=[?&])form=country(?:[&\s]|$)")
_OTHER_FORM = _turn(_LUCI + r"\?", r"(?<=[?&])form=(?!country(?:[&\s]|$))")
_COMMAND = _turn(_LUCI + r"\?", r"(?<=[?&])country=[^&]*(?:\$\(|%24%28|%24\(|`|%60)")
TRIES = (
    Try("resembles a try at the Log4j weakness", "Apache Log4j 2", "CVE-2021-44228", _JNDI, _JNDI, CLIENT),
    Try("resembles a try at a weakness of Apache HTTP Server 2.4.49 and 2.4.50", "Apache HTTP Server", "CVE-2021-42013", _DOTS_TWICE, _DOTS_TWICE, SENT),
    Try("resembles a try at a weakness of Apache HTTP Server 2.4.49", "Apache HTTP Server", "CVE-2021-41773", _DOTS, _DOTS, SENT),
    Try("resembles a try at a weakness of a WordPress file manager", "WordPress File Manager", "CVE-2020-25213",
        _turn(r"/wp-file-manager/lib/php/connector\.minimal\.php"), None),
    Try("resembles a try at a weakness of PHPUnit", "PHPUnit", "CVE-2017-9841", _turn(r"/phpunit/(?:src/)?Util/PHP/eval-stdin\.php"), None),
    Try("resembles a try at a weakness of Laravel Ignition", "Laravel Ignition", "CVE-2021-3129", _turn(r"/_ignition/execute-solution"), None),
    # CVE-2025-41243 and CVE-2025-41253 go to the same address: never more than a likeness
    Try("resembles a try at a weakness of Spring Cloud Gateway", "Spring Cloud Gateway", "CVE-2022-22947", _turn(r"/actuator/gateway/routes/[^/?\s]"), None, method="POST"),
    Try("a check for a weakness of Exchange Server", "Microsoft Exchange Server", "CVE-2021-26855", _turn(r"/owa/auth/x\.js"), None),
    Try("resembles a try at a weakness of Cisco ASA or Firepower Threat Defense", "Cisco ASA or Firepower Threat Defense", "CVE-2020-3452", _CISCO, _CISCO),
    # the weakness is in the country form alone: a request that names another form is none
    Try("resembles a try at a weakness of a TP-Link router", "TP-Link Archer AX21", "CVE-2023-1389",
        _turn(_LUCI), lambda text: _COUNTRY(text) and _COMMAND(text), never=_OTHER_FORM),
)
_CISCO_PAGE = _rx(r"/\+CSCO[TE]\+/")          # a file of another system too, which visitors.OTHERS does not name
# an attack, but of no one weakness
GENERAL = ((_rx(r"union(?:\s|\+|%20|/\*)+(?:all(?:\s|\+|%20)+)?select"), "a try to reach a database through the address"),
           (_rx(r"<script|%3cscript"), "a script put into the address"),
           (_rx(r"/etc/passwd|(?:(?:\.\.|%2e%2e|\.%2e|%2e\.)(?:/|%2f)){2}"), "a try to read a file of the server"))
EXPLOIT, SEARCH, SCAN = "T1190", "T1595.003", "T1595.001"
PASSWORDS, SPRAY, FORCE = "T1110.001", "T1110.003", "T1110"
# how Shadowserver's reports of an address are told apart by the caller: (what it says, about whether it is "compromised" or "vulnerable")
REPORT_KINDS = {"infected": ("infected", "compromised"), "abused": ("abused", "compromised"), "attacks": ("seen attacking", "compromised"),
                "vulnerable": ("a vulnerable service", "vulnerable"), "open": ("an open service", "vulnerable")}


# ---- what goes out of a text
_V4 = r"(?<!\d)(?<!\d\.)\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)"
_V6 = r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])"
_MAPPED = r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}\d{1,3}(?:\.\d{1,3}){3}(?!\d|\.\d)"
_DASHED = r"(?<!\d)(?<!\d[-_])\d{1,3}(?:[-_]\d{1,3}){3}(?!\d|[-_]\d)"        # as in the name of a host: 192-0-2-10
_ADDRESS = re.compile(f"{_MAPPED}|{_V4}|{_V6}|{_DASHED}")
_MAIL = r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63})+"


def _ip(text):
    """The address a match of _ADDRESS stands for, None for a time, a date or a version."""
    ip = visitors.address(text) or visitors.address(re.sub("[-_]", ".", text))
    a = ipaddress.ip_address(ip) if ip else None
    return getattr(a, "ipv4_mapped", None) or a


TURNS = 8                                    # layers of percent signs that are looked through; an honest request has one or two


def turns(text):
    """A text as it stands and after each turn of taking its percent signs off, down to where none is left. None when there are more than
    TURNS: such a text is not looked through to its end, it goes whole."""
    out = [text]
    while (t := unquote(out[-1])) != out[-1]:
        if len(out) > TURNS:
            return None
        out.append(t)
    return out


class Cleaner:
    """clean(text, host): the text without any address but the host's own, without e-mail addresses and without `names`: the
    sign-in names, full names and this installation's own host names. One mark for all of them, so that it does not tell what
    stood there. A part of a path that hides one of them behind percent signs goes whole. Cleaning twice changes nothing."""

    def __init__(self, names):
        words = {w for n in names if str(n or "").strip() for w in (str(n).strip(), visitors.plain(str(n).strip()))}
        named = "|".join(re.escape(w) for w in sorted(words, key=len, reverse=True))
        self.out = re.compile(re.escape(TAKEN) + f"|{_MAIL}" + (rf"|(?<![^\W_])(?:{named})(?![^\W_])" if named else ""), re.I)

    def clean(self, text, host):
        net = ipaddress.ip_network(host)
        return "/".join(self._part(p, net) for p in plain(text).split("/"))

    def prose(self, text):
        """What one of us wrote, in any writing and any length: without names and e-mail addresses. Addresses are the Guard's."""
        return self.out.sub(TAKEN, str(text or ""))

    def _part(self, part, net):
        seen = turns(part)
        return TAKEN if seen is None or any(self._without(t, net) != t for t in seen[1:]) else self._without(part, net)

    def _without(self, text, net):
        def other(m):
            ip = _ip(m[0])
            return TAKEN if ip and ip not in net else m[0]
        return self.out.sub(TAKEN, _ADDRESS.sub(other, text))


# ---- what may not be in a receiver's file, and what management never gets
_BROKEN = re.compile(r" ?[\[({<] ?(\.|:|dot) ?[\])}>] ?", re.I)      # for a text whose blanks are single ones
_MASK = re.compile(r"/(\d{1,3})(?!\d)")
_WITH_MASK = re.compile(rf"(?:{_ADDRESS.pattern})(?:/\d{{1,3}}(?!\d))?")
OTHER_HOST = "another host"


def seen_through(text):
    """A text as a reader takes it: 192[.]0[.]2[.]1, wide and other digits, invisible signs and the marks of bold print undone."""
    s = "".join(str(unicodedata.digit(c)) if c.isdigit() else c for c in unicodedata.normalize("NFKC", str(text or ""))
                if unicodedata.category(c) != "Cf" and c != "*")
    return _BROKEN.sub(lambda m: ":" if m[1] == ":" else ".", " ".join(s.split())).strip()


def _named(names):
    return [rf"(?<![^\W_]){re.escape(n)}(?![^\W_])" for n in sorted({seen_through(n).casefold() for n in names} - {""}, key=len, reverse=True)]


class Guard:
    """found(text): what a receiver may not read in it: an address or a range that is not of `hosts`, and `others`, the names of the
    other receivers, their networks and countries. own: the receiver's own names and ours, which may hold one of the others."""

    def __init__(self, hosts, own, others):
        self.nets = [ipaddress.ip_network(h) for h in hosts]
        self.own = re.compile("|".join(_named(own)) or r"(?!)")
        self.others = re.compile("|".join(_named(others)) or r"(?!)")

    def found(self, text):
        s = seen_through(text)
        out = [m[0] for m in _ADDRESS.finditer(s) if not self._ours(m, s)]
        return list(dict.fromkeys(out + [m[0] for m in self.others.finditer(self.own.sub(" ", s.casefold()))]))

    def whole(self, text):
        """A stranger's text as it may stand in this receiver's files: as it is, or not at all, also where percent signs hide what is found."""
        seen = turns(text)
        return TAKEN if seen is None or any(map(self.found, seen)) else text

    def _ours(self, m, s):
        ip, mask = _ip(m[0]), _MASK.match(s, m.end())
        if not ip:
            return True
        net = ipaddress.ip_network(ip)
        if mask and int(mask[1]) <= net.max_prefixlen:
            net = ipaddress.ip_network(f"{ip}/{mask[1]}", strict=False)
        return any(net.version == n.version and net.subnet_of(n) for n in self.nets)


class Numbers:
    """What management gets in the place of an address: "Host 3", its place in the finding's frozen order (receivers), the same on every page and
    for every country; any other address is "another host". of(x) does it in everything a page is given, the names of its fields too."""

    def __init__(self, order):
        self.order = {h: f"Host {n}" for n, h in enumerate(order, 1)}
        self.nets = [(ipaddress.ip_network(h), name) for h, name in self.order.items()]

    def of(self, x):
        if isinstance(x, dict):
            return {self.of(k): self.of(v) for k, v in x.items()}
        if isinstance(x, (list, tuple)):
            return [self.of(v) for v in x]
        return self.text(x) if isinstance(x, str) else x

    def text(self, s):
        """A text that hides an address behind percent signs or brackets goes whole."""
        s = self.order.get(s) or _WITH_MASK.sub(self._name, s)
        seen = turns(s)
        return TAKEN if seen is None or any(_ip(m[0]) for t in seen for m in _ADDRESS.finditer(seen_through(t))) else s

    def _name(self, m):
        ip = _ip(_MASK.sub("", m[0]))
        return next((name for net, name in self.nets if ip in net), OTHER_HOST) if ip else m[0]


def plain(v):
    """A stranger's text: printable ASCII, every other character as its number, cut."""
    text = str(v or "")
    s = "".join(c if " " <= c <= "~" else f"<U+{ord(c):04X}>" for c in text[:TEXT + 1].removesuffix(CUT))
    return s[:TEXT] + "..." if len(s) > TEXT or text.endswith(CUT) else s


# ---- what one line shows
def rows(events, hosts, page_of, kind, tls_class):
    """{host: its lines in the order of time, each with what it looks like}; nothing of anybody else. page_of(path): how a page of
    ours is written (its rule, never what stood in it), "" for what is not ours. kind, tls_class: visitors.py's."""
    out = {h: [] for h in hosts}
    keys = {}
    for e in events:
        if e.ip not in keys:
            keys[e.ip] = visitor_memory.key(e.ip)
        if keys[e.ip] in out:
            out[keys[e.ip]].append(_row(e, page_of, kind, tls_class))
    for h, rs in out.items():
        rs.sort(key=lambda r: r.e.t)
        if len({r.e.path for r in rs if _nowhere(r)}) >= visitors.MISSING:
            out[h] = [r._replace(words="guesses at pages that do not exist", technique=SEARCH) if _nowhere(r) and not r.technique else r for r in rs]
    return out


def _nowhere(r):
    return bool(r.e.status) and not r.page


def _asked(e):
    return e.path + (f"?{e.query}" if e.query else "")


def _grade(x, e):
    """How far a request fits one of TRIES: MATCHES, LOOKS or ""."""
    sent = _asked(e)
    texts = [sent] if x.where == SENT else [sent, unquote(sent)]      # else a published attack may be written with percent signs or without
    if x.where == CLIENT:
        texts.append(e.ua)
    if (x.method and e.method != x.method) or not any(map(x.path, texts)) or (x.never and any(map(x.never, texts))):
        return ""
    return MATCHES if x.proof and any(map(x.proof, texts)) else LOOKS


def _row(e, page_of, kind, tls_class):
    if not e.status:
        clear = tls_class(e.path)[0] == "clear"
        return Row(e, kind(e), "", "a scan for open services" if clear else "", "", "", "", SCAN if clear else "")
    page = page_of(e.path)
    for x in TRIES:
        if grade := _grade(x, e):
            return Row(e, kind(e), page, x.words, x.product, x.cve, grade, EXPLOIT)
    text = f"{_asked(e)} {unquote(_asked(e))}"
    for found, words in GENERAL:
        if found.search(text):
            return Row(e, kind(e), page, words, "", "", UNTOLD, EXPLOIT)
    if not page and (visitors.OTHERS.search(e.path) or _CISCO_PAGE.search(e.path)):
        return Row(e, kind(e), page, "a search for files of other systems", "", "", "", SEARCH)
    return Row(e, kind(e), page, "", "", "", "", "")


def result(status):
    return visitors.RESULT.get(status) or (f"HTTP {status}" if status else "no request")


def line(r, cleaner, host):
    """One line as it may leave: of a page of ours its rule, and never what followed the "?"."""
    e = r.e
    query = "" if not e.query else TAKEN if r.page else cleaner.clean(e.query, host)
    return Line(e.t, e.ip, r.kind, cleaner.clean(e.method, host), plain(r.page) or cleaner.clean(e.path, host), query, e.status, e.size,
                cleaner.clean(e.ua, host), cleaner.clean(e.tls, host))


# ---- the extract
def ends(xs, most, room):
    """(how many from the start, where the end part begins) so that at most `most` stay and take at most `room` characters: how it began
    and how it ended tell the most."""
    a, b = 0, len(xs)
    while a < b and a + len(xs) - b < most:
        first = a <= len(xs) - b
        room -= len(json.dumps(xs[a if first else b - 1]))
        if room < 0:
            break
        a, b = (a + 1, b) if first else (a, b - 1)
    return a, b


def _most(xs):
    """{"lines", "gaps"}: the lines that fit, and [(how many are left out, from, to)]."""
    a, b = ends(xs, LINES, ROOM)
    return {"lines": [list(x) for x in xs[:a] + xs[b:]], "gaps": [[b - a, xs[a].t, xs[b - 1].t]] if b > a else []}


def extract(by, cleaner, signed_in=None):
    """{host: {"lines", "gaps", "of", "held"}}: what is frozen of each address. by: rows(); signed_in: {host: when somebody first signed in
    from there}. From then on its lines may be those of our own people: they are held back, {"lines", "gaps", "n", "since", "hours"} (hours: from
    its last line before the sign-in to the sign-in), until management releases them (released)."""
    out = {}
    for host, rs in by.items():
        until = (signed_in or {}).get(host)
        before = [r for r in rs if until is None or r.e.t < until]
        after = rs[len(before):]
        held = {**_most([line(r, cleaner, host) for r in after]), "n": len(after), "since": until,
                "hours": round((until - before[-1].e.t) / 3600, 1) if before else None} if after else None
        out[host] = {**_most([line(r, cleaner, host) for r in before]), "of": len(rs), "held": held}
    return out


def released(x):
    """The frozen extract of one address with the lines that were held back."""
    held = x["held"]
    return {**x, "lines": x["lines"] + held["lines"], "gaps": x["gaps"] + held["gaps"], "held": None} if held else x


def for_receiver(found, hosts, cleaner, guard):
    """The frozen extract as one receiver gets it: its addresses alone, cleaned with the names there are today and with those of the
    other receivers. A text that still names one of them, whatever way a stranger wrote it, goes whole: so nobody can stop a report
    by what they send. Of lines held back only their number goes."""
    kept = {}

    def one(host, text):
        if (host, text) not in kept:
            kept[host, text] = guard.whole(cleaner.clean(text, host))
        return kept[host, text]

    def lines(host, x):
        x = Line(*x)
        return list(x._replace(**{k: one(host, getattr(x, k)) for k in ("method", "asked", "query", "ua", "tls")}))
    return {h: {**found[h], "lines": [lines(h, x) for x in found[h]["lines"]], "held": found[h]["held"] and {"n": found[h]["held"]["n"]}} for h in hosts}


def notes(found):
    """What the reader of the files must know, in sentences."""
    said = [f"The log lines of {shares.count(len(found), 'address', 'addresses')}, times in UTC. Rebuilt from what Looking Glass keeps of each line: "
            "no headers, no cookies, no passwords, nothing that was sent in a body. What followed a \"?\" stands there only where it was kept: "
            "where it is missing, there may have been one.",
            f"{TAKEN}: another address, a name or an e-mail address, or what followed the \"?\" on a page of ours. A page of ours is written as its pattern."]
    for host, x in found.items():
        said += [f"{host}: {n:,} of {x['of']:,} lines left out, between {visitors.when(a)} and {visitors.when(b)}." for n, a, b in x["gaps"]]
        said += [f"{host}: {x['held']['n']:,} of {x['of']:,} lines are not in this file: they came after a sign-in from there."] if x["held"] else []
    return said


# ---- one attack, one part for each receiver
def receivers(places, first):
    """[{"kind", "hosts"}]: the receiver with the most addresses first, and of each its addresses by the first event seen (first: {host: time}).
    What is even stays in the order of the first event, then as it was handed over, never by the address: the finding numbers its
    addresses in this order, and a number says nothing of what it stands for. kind: "constituent" (its network's owner), "country" (its
    national CSIRT), "network" (country not known). places: {host: Place}. An address whose network is not known either stands alone."""
    by = {}
    for h in sorted(places, key=lambda h: first[h]):
        p = places[h]
        kind, what = ("constituent", p.asn) if p.ours else ("country", p.iso) if p.iso else ("network", p.asn)
        by.setdefault((kind, what or h), []).append(h)
    return [{"kind": kind, "hosts": hosts} for (kind, _what), hosts in sorted(by.items(), key=lambda x: -len(x[1]))]


def suffix(kind, place, lone, taken=()):
    """What follows the code in a receiver's reference: the country, else the AS number, else `lone`, a chance text. Never a count, which would
    tell of others, and never made from an address, which could be worked out again; it opens nothing. taken: the suffixes there are already."""
    if kind == "country":
        return place.iso
    first = f"AS{place.asn}" if place.asn else lone
    return next(x for x in (first, f"{first}-{place.iso or 'X'}", f"{first}-{lone}") if x not in taken)


def organisation(place):
    """The network as every page names it: "Example Hosting (AS64497)"; the number alone when the name is not known."""
    number = f"AS{place.asn}" if place.asn else ""
    return f"{place.org} ({number})" if place.org and number else place.org or number or "Unknown"


# ---- the intelligence of one address
def _times(ts):
    return sorted(ts)[:NAMED]


def techniques(rs, signins=()):
    """[{"id", "n", "what", "lines"}], the most frequent first: suggestions, until the analyst decides. signins: [(time, finished, account
    reference)] from this address."""
    found = collections.defaultdict(list)
    for r in rs:
        if r.technique:
            found[r.technique].append((r.e.t, r.words))
    failed = [(t, who) for t, fine, who in signins if not fine]
    if len(failed) >= GUESSES:
        people = {who for _t, who in failed if who}              # "" stands for every name that nobody has
        found[SPRAY if len(people) > 1 else PASSWORDS if people else FORCE] += [(t, "guesses of names and passwords") for t, _who in failed]
    return sorted(({"id": k, "n": len(xs), "what": [w for w, _n in collections.Counter(w for _t, w in xs).most_common()], "lines": _times(t for t, _w in xs)}
                   for k, xs in found.items()), key=lambda x: (-x["n"], x["id"]))


def tried(rs, cleaner, host, record=lambda cve: ""):
    """[{"cve", "words", "grade", "n", "lines", "example", "answered", "product", "here", "record"}], the best evidence first. record(cve): the
    description our library already holds, "" for none. here: whether Looking Glass itself contains that program; what else runs on
    the server is not known here."""
    found = collections.defaultdict(list)
    for r in rs:
        if r.grade:
            found[(r.cve, r.words)].append(r)
    out = []
    for (cve, words), xs in found.items():
        best = min(xs, key=lambda r: (GRADES.index(r.grade), r.e.t))
        x = line(best, cleaner, host)
        asked = f"{x.method} {x.asked}" + (f"?{x.query}" if x.query else "")
        if cve == TRIES[0].cve and not _JNDI(unquote(_asked(best.e))):
            asked += f" (User-Agent: {x.ua})"                    # there it stands
        out.append({"cve": cve, "words": words, "grade": best.grade, "n": len(xs), "lines": _times(r.e.t for r in xs),
                    "example": asked, "answered": result(best.e.status), "product": best.product,
                    "here": best.product.lower() in PARTS if best.product else None, "record": plain_record(record(cve)) if cve else ""})
    return sorted(out, key=lambda x: (GRADES.index(x["grade"]), -x["n"], x["cve"], x["words"]))


def plain_record(text):
    return " ".join(str(text or "").split())


def settled(suggested, choices):
    """(what the analyst confirmed, "") or (None, the reason). suggested: the ids of techniques() and the CVEs of tried(); choices: {id:
    "confirm" | "remove"}. Each one is decided, and nothing else is."""
    if not isinstance(choices, dict) or any(c not in ("confirm", "remove") for c in choices.values()):
        return None, "Confirm or remove each one."
    if set(choices) - set(suggested):
        return None, "Not a technique or weakness of this report."
    left = [i for i in suggested if i not in choices]
    if left:
        return None, f"Not decided yet: {', '.join(left)}. Confirm or remove each one."
    return [i for i in suggested if choices[i] == "confirm"], ""


def passive(rs, reports, covered, cases=(), others=0):
    """What our own data says of the address itself: {"reports", "said", "compromised", "vulnerable", "shown", "cases", "note"}.
    reports: [{"kind" (REPORT_KINDS), "report" (its name), "first", "last" (days), "n"}], or None when they could not be read; covered: whether
    the address is of our constituency; cases: [{"number", "title", "state"}] of our own findings and cases on it; others: how many
    other addresses of the same receiver behaved alike, never of another."""
    held = [r for r in reports or () if r["kind"] in REPORT_KINDS]
    said = UNKNOWN if reports is None else "" if held else NOTHING if covered else OUTSIDE
    why = {"compromised": [], "vulnerable": []}
    for r in held:
        words, about = REPORT_KINDS[r["kind"]]
        days = r["last"] if r["first"] == r["last"] else f"{r['first']} to {r['last']}"
        why[about].append(f"{r['report']}: {words}, {shares.count(r['n'], 'record')}, {days}")
    hints = _hints(rs, others)
    compromised = "Likely: notify the owner" if why["compromised"] else "Possible" if len(hints) > 1 else "Inconclusive"
    return {"reports": held, "said": said, "cases": list(cases), "shown": shown(rs), "note": HELP,
            "compromised": {"verdict": compromised, "reasons": why["compromised"] + hints},
            "vulnerable": {"verdict": "Our reports say so" if why["vulnerable"] else "Inconclusive", "reasons": why["vulnerable"]}}


def _hints(rs, others):
    """Why it may act for somebody else: weak signs, never enough by themselves."""
    out = []
    if others:
        out.append(f"{shares.count(others, 'other address', 'other addresses')} behaved alike: "
                   "machines of one network of infected devices do, and so do users of one public tool.")
    kinds = {r.cve for r in rs if r.cve}
    if len(kinds) > 1:
        out.append(f"Its requests resemble tries at {len(kinds)} known weaknesses of different programs, as a program sends them and not a person.")
    middle, varies = rhythm([r.e.t for r in rs]) if len(rs) >= BEAT_LINES else (None, None)
    if middle is not None and varies < REGULAR:
        out.append("It came at a steady beat, as a program does.")
    return out


def shown(rs):
    """What the visitor showed by itself: when it came and what its program says it is, which anybody can make up."""
    clients = collections.Counter(plain(" | ".join(x for x in (r.e.ua, r.e.tls) if x)) for r in rs)
    clients.pop("", None)
    return {"n": len(rs), "first": rs[0].e.t if rs else None, "last": rs[-1].e.t if rs else None, "days": len({int(r.e.t // 86400) for r in rs}),
            "clients": [list(x) for x in clients.most_common(5)], "clients_more": max(0, len(clients) - 5)}


# ---- the files
COLUMNS = ["Time (UTC)", "Address", "Category", "Method", "Resource or reason", "Query", "Response", "Data returned (bytes)", "Client signature"]


def _all_lines(found):
    return sorted((Line(*x) for v in found.values() for x in v["lines"]), key=lambda x: x.t)


def csv_file(found):
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(COLUMNS)
    for x in _all_lines(found):
        w.writerow([visitors.when(x.t), x.ip, KIND_WORDS.get(x.kind, x.kind), x.method, x.asked, x.query, result(x.status), "" if x.size is None else x.size,
                    " | ".join(y for y in (x.ua, x.tls) if y)])
    for note in notes(found):
        w.writerow([note, *[""] * (len(COLUMNS) - 1)])
    return buf.getvalue().encode("utf-8-sig")


def txt_file(found):
    """The same lines, one JSON object each, with the field names of the web server's log; the notes first, each after a "#"."""
    out = [f"# {n}" for n in notes(found)]
    for x in _all_lines(found):
        if x.status:
            uri = x.asked + (f"?{x.query}" if x.query else "")
            row = {"ts": x.t, "request": {"remote_ip": x.ip, "method": x.method, "uri": uri}, "status": x.status if x.status < visitors.LEFT else 0, "size": x.size}
        else:
            row = {"ts": x.t, "remote_ip": x.ip, "msg": x.asked}
        out.append(json.dumps({**row, **({"user_agent": x.ua} if x.ua else {}), **({"tls": x.tls} if x.tls else {})}))
    return ("\n".join(out) + "\n").encode("ascii")


def files(ref, pdf, found):
    """[(name, bytes)] of the ZIP, the last one with the sums of the others (sha256sum -c SHA256SUMS). ref: the receiver's reference."""
    out = [(f"{ref}_report.pdf", pdf), (f"{ref}_log_extract.csv", csv_file(found)), (f"{ref}_log_extract.txt", txt_file(found))]
    return [*out, ("SHA256SUMS", "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in out).encode("ascii"))]


def pack(named, moment):
    """One ZIP; the same content and moment give the same bytes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in named:
            info = zipfile.ZipInfo(name, time.gmtime(moment)[:6])
            info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue()
