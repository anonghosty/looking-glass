# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The network and country of an address, estimated from two public lists kept in data/ (2026-12-29).

of(ip) gives ("AS64496 Example Hosting", "Germany"), or ("", "") when it is not known; words() makes the page's sentence
of it. A label only: no rule that locks, allows or grants asks this module (tests/check_offline_networks.py).

The lists: origin-asn.csv and user-country.csv of github.com/sapics/ip-location-db; their terms: LICENCE, below.
manage/fetch_offline_names.py downloads them once a week, only with NETWORK_LISTS=yes, checks them and writes one index,
data/networks.idx. A look-up reads that index in memory: nothing about an address is sent.

The index: a line naming the form, a line of JSON (when, how many, the SHA-256 of the rest), then for IPv4 and IPv6, for
networks and countries, the sorted starts, ends and name numbers, and last the names, each once. The service reads it in
the background at the first look-up and again when the file changes; until then, and without it, the network is not known.
"""
import functools
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
import unicodedata
from array import array
from bisect import bisect_left, bisect_right

import filesig
import location_switch

log = logging.getLogger("looking-glass")
HERE = os.path.dirname(os.path.abspath(__file__))
FILE = "networks.idx"
FORM = b"looking-glass networks 1\n"
RELEASE = "https://github.com/sapics/ip-location-db/releases/download/"
SOURCES = {"net": RELEASE + "latest/origin-asn.csv", "country": RELEASE + "latest/user-country.csv"}
# said of each list wherever its licence is named, always whole (the Architect, 2026-12-29)
LICENCE = ("published by its maker under PDDL 1.0; compiled from the registries' data and "
           "operators' geofeeds, which have their own terms")
HOSTS = ("github.com", "release-assets.githubusercontent.com")    # GitHub sends a download on to the second
KINDS = tuple(SOURCES)
# per IP version the arrays of one table: starts, ends (IPv6: upper and lower half each), the name's number
ARRAYS = {4: "III", 6: "QQQQI"}
LOW = (1 << 64) - 1
MAX_INDEX = 300 * 1024 * 1024
MAX_HEAD = 4096
MAX_ROWS = 5_000_000         # rows of one list; far more than the internet has ranges today
MAX_LINE = 1000
MAX_NAME = 100
LOOK_EVERY = 60              # seconds between two looks at whether the file changed
OLD_DAYS = 45                # an index older than this: the page says its date
UNKNOWN = "network not known"
NOTHING = ("", "")
DAMAGED = (OSError, ValueError, KeyError, TypeError, EOFError, OverflowError)    # what load() answers with then

_RANGE = r'"?([0-9A-Fa-f:.]{2,45})"?,"?([0-9A-Fa-f:.]{2,45})"?,'
ROW = {"net": re.compile(_RANGE + r'"?([0-9]{1,10})"?,("(?:[^"]|"")*"|[^"]*)'),
       "country": re.compile(_RANGE + r'"?([A-Z]{2}|)"?')}


def on(env=None):
    """NETWORK_LISTS, or the choice in Settings: off unless it plainly says on (the two lists are then downloaded once a week)."""
    return location_switch.on("NETWORK_LISTS", env)


def sum_url(url):
    """Where the list's SHA-256 is published."""
    return url.replace("/latest/", "/checksum/") + ".sha256"


# ------------------------------------------------------------------------------------- the lists, read by the fetcher
def _plain(name):
    """A network's name from outside: one line, no control or direction characters, no angle brackets, not too long."""
    kept = "".join(" " if c.isspace() else c for c in name if c.isspace() or unicodedata.category(c)[0] != "C")
    return " ".join(kept.replace("<", "").replace(">", "").split())[:MAX_NAME].strip()


def _name(kind, m):
    """The name a row gives its range; "" when it gives none (AS 0 is "not announced")."""
    if kind == "country":
        return m[3]
    number, text = int(m[3]), m[4]
    if text.startswith('"'):
        text = text[1:-1].replace('""', '"')
    return f"AS{number} {_plain(text)}".strip() if number else ""


def _ends(m):
    """(version, start, end) of a row, or None when it is no range."""
    try:
        a, b = ipaddress.ip_address(m[1]), ipaddress.ip_address(m[2])
    except ValueError:
        return None
    return (a.version, int(a), int(b)) if a.version == b.version and a <= b else None


def _cells(version, start, end, number):
    return (start, end, number) if version == 4 else (start >> 64, start & LOW, end >> 64, end & LOW, number)


def table(kind, lines):
    """One list as {"names": [...], 4: arrays, 6: arrays}. A line that is not of the list's form, is no range, or does not
    start after the range before it is left out; more than one such line in a hundred: RuntimeError, the list is not used."""
    out = {"names": [], **{v: [array(c) for c in form] for v, form in ARRAYS.items()}}
    numbers, last, good, bad = {}, {4: -1, 6: -1}, 0, 0
    for line in lines:
        line = line.rstrip("\r\n")
        if not line:
            continue
        m = ROW[kind].fullmatch(line)
        ends = _ends(m) if m else None
        if ends is None or ends[1] <= last[ends[0]] or (kind == "net" and int(m[3]) >= 1 << 32):
            bad += 1
            continue
        good += 1
        if good > MAX_ROWS:
            raise RuntimeError(f"the {kind} list has more than {MAX_ROWS} rows: not used")
        last[ends[0]] = ends[2]
        name = _name(kind, m)
        if not name:
            continue
        number = numbers.setdefault(name, len(numbers))
        for column, value in zip(out[ends[0]], _cells(*ends, number), strict=True):
            column.append(value)
    if bad * 100 > good + bad:
        raise RuntimeError(f"the {kind} list has {bad} lines that cannot be used beside {good} good ones: not used")
    out["names"] = list(numbers)
    return out


def rows(parts):
    """{"net4": how many ranges, ...} of the two tables."""
    return {f"{k}{v}": len(parts[k][v][0]) for k in KINDS for v in ARRAYS}


def pack(parts, fetched):
    """The index as pieces of bytes, in the order they are written."""
    body = [column.tobytes() for k in KINDS for v in ARRAYS for column in parts[k][v]]
    body.append(json.dumps({k: parts[k]["names"] for k in KINDS}, ensure_ascii=False).encode("utf-8"))
    digest = hashlib.sha256()
    for piece in body:
        digest.update(piece)
    counts = rows(parts)
    head = {"fetched": fetched, "entries": sum(counts.values()), "rows": counts, "names": len(body[-1]),
            "order": sys.byteorder, "sha256": digest.hexdigest()}
    return [FORM, json.dumps(head).encode("ascii") + b"\n", *body]


# --------------------------------------------------------------------------------------------------- the index, read
def _head(f):
    if f.readline(len(FORM)) != FORM:
        raise ValueError("not an index of this form")
    head = json.loads(f.readline(MAX_HEAD))
    if not isinstance(head, dict):
        raise ValueError("no head")
    return head


def head(path):
    """When the index was made and how many ranges it holds; OSError or ValueError when it cannot be read."""
    with open(path, "rb") as f:
        return _head(f)


@functools.lru_cache(maxsize=None)
def _no_country_names(why):
    """Said in the log once for each reason, not at every look-up."""
    log.warning("no country is known by name: the list of countries (static/data/adm1/index.json) cannot be read (%s); restart the service once it is back", why)


def _country_names():
    """{two letters: name} of every country and territory (the maps' own list); {} when it cannot be read: a country is then not known, and the service still starts."""
    try:
        with open(os.path.join(HERE, "static", "data", "adm1", "index.json"), encoding="utf-8") as f:
            return {code: str(c["country"]) for code, c in json.load(f)["countries"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        _no_country_names(type(e).__name__)
        return {}


def load(path):
    """The index in memory, as table() makes it, countries by name; one of DAMAGED when it cannot be used."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size > MAX_INDEX:
            raise ValueError("too large")
        about = _head(f)
        # counted before anything is read: what the head says is what the file holds
        ranges = sum(about["rows"][f"{k}{v}"] * array(c).itemsize for k in KINDS for v, form in ARRAYS.items() for c in form)
        if f.tell() + ranges + about["names"] != size or min(about["names"], *about["rows"].values()) < 0:
            raise ValueError("not whole")
        if about["order"] != sys.byteorder:
            raise ValueError("made on another kind of computer")
        digest, out = hashlib.sha256(), {}
        for k in KINDS:
            out[k] = {}
            for v, form in ARRAYS.items():
                out[k][v] = [array(c) for c in form]
                for column in out[k][v]:
                    column.fromfile(f, about["rows"][f"{k}{v}"])
                    digest.update(column)
        text = f.read(about["names"])
        digest.update(text)
        if digest.hexdigest() != about["sha256"]:
            raise ValueError("changed since it was made")
    names = json.loads(text)
    known = _country_names()
    out["net"]["names"] = names["net"]
    out["country"]["names"] = [known.get(code, "") for code in names["country"]]
    for k in KINDS:
        if any(max(out[k][v][-1], default=-1) >= len(out[k]["names"]) for v in ARRAYS):
            raise ValueError("a name is missing")
    out["about"] = about
    return out


def whole(path):
    try:
        return bool(load(path))
    except DAMAGED:
        return False


def _row4(t, n):
    i = bisect_right(t[0], n) - 1
    return i if i >= 0 and n <= t[1][i] else -1


def _row6(t, n):
    high, low = n >> 64, n & LOW
    # the starts with this upper half; none at or before n among them: the range before them
    i = bisect_right(t[1], low, bisect_left(t[0], high), bisect_right(t[0], high)) - 1
    return i if i >= 0 and (high, low) <= (t[2][i], t[3][i]) else -1


def find(held, kind, version, n):
    """The name of the range that holds the address (as a number), or "": a gap between two ranges has none."""
    t = held[kind][version]
    i = _row4(t, n) if version == 4 else _row6(t, n)
    return held[kind]["names"][t[-1][i]] if i >= 0 else ""


class Networks:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, FILE)
        self.held = None             # replaced whole, never changed in place
        self.problem = ""
        self._lock = threading.Lock()
        self._sig = None             # the file last read, good or damaged
        self._next = 0.0
        self._reading = False

    def _look(self):
        """At most once a minute: has the file changed? Then it is read in the background."""
        if self._reading or time.monotonic() < self._next:
            return
        with self._lock:
            if self._reading or time.monotonic() < self._next:
                return
            self._next = time.monotonic() + LOOK_EVERY
            try:
                sig = filesig.sig(self.path)
            except OSError:
                self.held, self.problem, self._sig = None, "", None
                return
            if sig == self._sig:
                return
            self._sig, self._reading = sig, True
        threading.Thread(target=self._read, name="networks-read", daemon=True).start()

    def _read(self):
        try:
            self.held, self.problem = load(self.path), ""
        except DAMAGED as exc:
            # what is in memory stays; after a restart there is nothing until the next download
            self.problem = "the network list in data/ is damaged"
            log.warning("%s is not used: %s", FILE, exc)
        finally:
            self._reading = False

    def of(self, ip):
        """(network, country) of an address, each "" when not known. Never waits and never raises."""
        if not on():
            self.held, self._sig, self._next = None, None, 0.0
            return NOTHING
        self._look()
        held = self.held
        if held is None:
            return NOTHING
        try:
            a = ipaddress.ip_address(str(ip or "").strip())
        except ValueError:
            return NOTHING
        a = getattr(a, "ipv4_mapped", None) or a
        return tuple(find(held, k, a.version, int(a)) for k in KINDS)

    def version(self):
        """Another value whenever the list in use is another one: for who keeps answers of of(). Looks for a new file as of() does."""
        if not on():
            return "off"
        self._look()
        about = (self.held or {}).get("about") or {}
        return about.get("fetched"), about.get("entries")

    def status(self):
        """For the page: on, state ("off", "missing", "reading", "damaged", "ready"), the day the lists were downloaded,
        whether that is long ago, and how many ranges."""
        if not on():
            return {"on": False, "state": "off", "fetched": "", "old": False, "entries": 0}
        self._look()
        reading = self._reading                      # asked first: once it is over, what follows is settled
        about = (self.held or {}).get("about") or {}
        state = "ready" if about else "reading" if reading else "damaged" if self.problem else "missing"
        return {"on": True, "state": state, "fetched": str(about.get("fetched") or "")[:10],
                "old": _older(about.get("fetched"), OLD_DAYS), "entries": about.get("entries") or 0}


def _older(day, days):
    try:
        return time.time() - time.mktime(time.strptime(str(day)[:10], "%Y-%m-%d")) > days * 86400
    except (ValueError, OverflowError):
        return False


def words(network, country):
    """What the page says: "AS64496 Example Hosting · Germany (estimated)", or "network not known"."""
    found = " · ".join(x for x in (network, country) if x)
    return f"{found} (estimated)" if found else UNKNOWN


_OURS = Networks(os.path.join(HERE, "data"))
of = _OURS.of
status = _OURS.status
version = _OURS.version
