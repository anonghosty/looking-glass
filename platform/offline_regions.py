# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The region of an address, estimated from a file on this server (2026-12-29).

of(ip)         the region, for every page and report. Never a town.
with_city(ip)  region and town, for the LG Activity page alone: activity.py. Nothing it gives may be kept in a finding,
               a report, a PDF or an export (tests/check_offline_regions.py names who may ask).
Estimates: no rule, score, lock or alert asks this module. The country comes from offline_networks.py alone; where the file
names another one, or no country is known, region and town are not known. A region is one of the maps' own
(static/data/adm1), matched by name as everywhere (region_matches.resolver); when the name finds nothing, and only then, and
only in a country where this was measured to be right (reference/region_outlines.json, with the sum of the map measured), it
is the one region of the country list's country whose outline holds the position the file gives. That position stands in no
answer of of(), no log and nothing kept; with_city() gives it as the town's point, when there is a town.

Which file, one rule:
  of()         DB-IP City Lite only (dbip-city-lite.mmdb, with REGION_FILE=yes, downloaded by manage/fetch_offline_names.py);
  with_city()  the first of FILES in data/ that can be read: MaxMind's, which an administrator put there under an agreement of
               their own (GeoLite2-City.mmdb), else DB-IP City Lite. The page names it.
Nothing about an address is sent anywhere."""
import collections
import functools
import hashlib
import ipaddress
import json
import logging
import os
import threading
import time
from array import array
from contextlib import closing
from datetime import datetime, timedelta, timezone

import filesig
import location_switch
import mmdb_read
import offline_networks
import region_outlines

log = logging.getLogger("looking-glass")
HERE = os.path.dirname(os.path.abspath(__file__))
ADM1 = os.path.join(HERE, "static", "data", "adm1")
BASE = "https://download.db-ip.com/free/"        # the only host asked; no setting names another
# The largest download and the largest file it may unpack to, in bytes: (packed, unpacked). None: nothing is downloaded.
CAPS = (89232801, 187894513)      # one and a half times the trial download of 2026-12-29

Source = collections.namedtuple("Source", "name file credit url licence")
FILES = (
    Source("GeoLite2 City", "GeoLite2-City.mmdb",
           "This product includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com", "https://www.maxmind.com",
           "under this organisation's own agreement with MaxMind"),
    Source("DB-IP City Lite", "dbip-city-lite.mmdb", "IP Geolocation by DB-IP", "https://db-ip.com", "CC BY 4.0"),
)
FILE = FILES[1].file
AGREEMENT = ("Switching this on is your agreement, as administrator, to DB-IP's licence: CC BY 4.0, "
             "https://db-ip.com/db/download/ip-to-city-lite")
ESTIMATE = ("Regions are estimates. The file used is less exact than its maker's paid one, and often shows where a provider is, "
            "not where the device is. Where the map does not have the file's name for a region, the file's position decides, in "
            "countries where that was measured to be right.")
TOWN_ESTIMATE = "A town is often wrong, and its point on the map is the town's, not the host's."
UNKNOWN, CITY_UNKNOWN = "region not known", "City not known"
CITY_SHOWN = 80
# name: as the map writes it, or None. key: the region in that country's map file. why: when there is none, one of WHY
Region = collections.namedtuple("Region", "name key iso source date why")
# region: a Region. city: the town's plain name, or None. at: [longitude, latitude] of that town as the file has it, or None:
# where the town is, never where the host is
Place = collections.namedtuple("Place", "region city at")
WHY = ("no file", "country not known", "another country", "no region named", "not on the map")
LOOK_EVERY = 60              # seconds between two looks at whether a file changed
OLD_DAYS = 70                # the file is monthly
MIN_SHARE = 0.7
DAMAGED = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError)


def on(env=None):
    """REGION_FILE, or the choice in Settings: off unless it plainly says on (DB-IP City Lite is then downloaded once a month)."""
    return location_switch.on("REGION_FILE", env)


def urls(day=None):
    """This month's file and last month's (a new one is not there on the first minute of a month)."""
    this = (day or datetime.now(timezone.utc)).replace(day=1)
    return [f"{BASE}dbip-city-lite-{d:%Y-%m}.mmdb.gz" for d in (this, this - timedelta(days=1))]


def _day(epoch):
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).date().isoformat()
    except (ValueError, OverflowError, OSError):
        return ""


def _point(where):
    """[longitude, latitude] of a record's location, None when it is no place on earth."""
    at = [where.get("longitude"), where.get("latitude")]
    good = all(isinstance(x, (int, float)) and abs(x) <= most for x, most in zip(at, (180, 90), strict=True))
    return [round(float(x), 4) for x in at] if good else None


def _named(record):
    """(two letters of the country, the first region's name, the town's name, the position) of a record; "" and None for
    what it does not have."""
    record = record if isinstance(record, dict) else {}
    region = next(iter(record.get("subdivisions") or []), {})
    town = str(record.get("city", {}).get("names", {}).get("en") or "")
    town = " ".join("".join(c if c.isprintable() else " " for c in town).split())[:CITY_SHOWN]
    return (str(record.get("country", {}).get("iso_code") or ""), str(region.get("names", {}).get("en") or ""),
            town, _point(record.get("location", {})))


# --------------------------------------------------------------------------------------------- the file, for the fetcher
def head(path):
    """When the file was put here, its own date and the size of its tree; OSError or ValueError when it cannot be read."""
    put = datetime.fromtimestamp(os.stat(path).st_mtime, timezone.utc).isoformat(timespec="seconds")
    with closing(mmdb_read.Reader(path)) as reader:
        return {"fetched": put, "entries": reader.nodes, "date": _day(reader.built)}


def usable(path):
    try:
        return bool(check(path))
    except RuntimeError:
        return False


# The test look-ups, as numbers: one address in every first number of IPv4, and 63 in each registry's part of IPv6
SPREAD_4 = [(a << 24) + 257 for a in range(1, 224)]
SPREAD_6 = [(top << 112) + (n << 100) + 1 for top in (0x2400, 0x2600, 0x2800, 0x2a00, 0x2c00) for n in range(1, 64)]


def check(path, old=""):
    """What a new file must answer before it is used: its kind, and of SPREAD_4 at least half with a country and a tenth with
    a region. RuntimeError when it does not, or when it is much smaller than the file in use (old). {"nodes", "date",
    "country", "region", "ipv6"}: the last three how many answered; IPv6 is said, not asked for."""
    try:
        with closing(mmdb_read.Reader(path)) as reader:
            if "city" not in str(reader.about.get("database_type")).lower():
                raise ValueError("not a file of regions and towns")
            four = [_named(reader.get(ipaddress.IPv4Address(n))) for n in SPREAD_4]
            six = [_named(reader.get(ipaddress.IPv6Address(n))) for n in SPREAD_6]
            nodes, date = reader.nodes, _day(reader.built)
    except DAMAGED as exc:
        raise RuntimeError("the region file cannot be read: not used") from exc      # why: in the refresh log alone
    countries, regions = sum(len(x[0]) == 2 for x in four), sum(bool(x[1]) for x in four)
    if countries * 2 < len(four) or regions * 10 < len(four):
        raise RuntimeError("the region file knows too few countries or regions: not used")
    try:
        was = head(old)["entries"] if old else 0
    except (OSError, ValueError):
        was = 0
    if nodes < was * MIN_SHARE:
        raise RuntimeError("the region file is much smaller than the one in use: not used")
    return {"nodes": nodes, "date": date, "country": countries, "region": regions, "ipv6": sum(bool(x[0]) for x in six)}


# ------------------------------------------------------------------------------------------------------- the look-up
@functools.lru_cache(maxsize=1)
def _countries():
    """{two letters: name}: the maps' own list, as offline_networks.py reads it; {} when it cannot be read: no region is then known."""
    return offline_networks._country_names()


@functools.lru_cache(maxsize=1)
def _letters():
    """{name: two letters}: the other way round."""
    return {name: iso for iso, name in _countries().items()}


def _read_map(path, measured=("", {})):
    """(the country's name, {key: region without its outline}, its outlines, its other names) of a map; no regions for a
    country drawn as one area. measured: the country in region_outlines.measured(); without it, or when that was another map, there are no
    outlines and no other names. Outlines: (key, west, east, south and north end, rings) of each part; the first ring is its
    edge, the others are holes; a ring is (longitudes, latitudes)."""
    with open(path, "rb") as f:
        text = f.read()
    drawn = json.loads(text)
    shapes = {} if drawn.get("whole") or drawn.get("kind") == "whole" else drawn["regions"]
    outlines = []
    for key, shape in shapes.items():
        for part in shape.pop("polys"):
            rings = [(array("f", (p[0] for p in ring)), array("f", (p[1] for p in ring))) for ring in part]
            xs, ys = rings[0]
            outlines.append((key, min(xs), max(xs), min(ys), max(ys), rings))
    good = hashlib.sha256(text).hexdigest() == measured[0]
    return drawn.get("country"), shapes, outlines if good else [], measured[1] if good else {}


_MAPS = {}                   # {two letters: (the file's signature, what _read_map gave)}: one for each country at most


def _map(iso):
    """(the file's signature, *_read_map()), read once and again only when the file changes. One that cannot be read has no
    regions, and is not read again until then either."""
    path = os.path.join(ADM1, f"{iso}.json")
    try:
        sig = filesig.sig(path)
    except OSError:
        sig = None
    if iso not in _MAPS or _MAPS[iso][0] != sig:
        try:
            read = _read_map(path, region_outlines.measured().get(iso, ("", {})))
        except (*DAMAGED, OverflowError, RecursionError) as exc:
            log.warning("the map %s.json cannot be read (%s): its regions are not known", iso, type(exc).__name__)
            read = (None, {}, [], {})
        _MAPS[iso] = (sig, *read)
    return _MAPS[iso]


def _holds(rings, x, y):
    """Is the point within the edge and in no hole: a line from it to the east crosses the rings an odd number of times."""
    inside = False
    for xs, ys in rings:
        px, py = xs[-1], ys[-1]
        for qx, qy in zip(xs, ys, strict=True):
            if (qy > y) != (py > y) and x < (px - qx) * (y - qy) / (py - qy) + qx:
                inside = not inside
            px, py = qx, qy
    return inside


def _region_at(iso, at):
    """The key of the one region of this country that holds the position, "" for none, for more than one, without a position and
    where the outlines are not measured.
    Outlines that cross the 180th meridian go on past 180."""
    if not at:
        return ""
    lon, lat = at
    found = {key for key, west, east, south, north, rings in _map(iso)[3] if south <= lat <= north
             for x in (lon, lon + 360, lon - 360) if west <= x <= east and _holds(rings, x, lat)}
    return found.pop() if len(found) == 1 else ""


class Held:
    """One opened file, and what it said of the last ten thousand places (many addresses share one): names and regions, never
    a position. A new file starts anew."""

    def __init__(self, source, path):
        self.source, self.reader = source, mmdb_read.Reader(path)
        self.date = _day(self.reader.built)
        self.named = functools.lru_cache(maxsize=10000)(lambda place: _named(self.reader.record(place))[:3])
        self.region_at = functools.lru_cache(maxsize=10000)(lambda place, iso, _map_sig: _region_at(iso, self.position(place)))

    def position(self, place):
        return _named(self.reader.record(place))[3]


class Regions:
    def __init__(self, data_dir):
        import region_matches                    # here: the download needs this module without Flask
        self.data, self.held = data_dir, {}      # held: {file name: Held, or why it cannot be read}
        self.matches, self.resolver = region_matches.Matches(data_dir), region_matches.resolver
        self._lock, self._sigs, self._next = threading.Lock(), {}, 0.0
        self._maps = (None, {})                  # the administrator's choices they were made with, {ISO2: (the map's signature, resolver, names)}

    def _sig(self, source):
        try:
            return filesig.sig(os.path.join(self.data, source.file)) if source.file != FILE or on() else None
        except OSError:
            return None

    def _look(self):
        """At most once a minute: did a file come, go or change? Opening one reads a few kilobytes."""
        if time.monotonic() < self._next:
            return self.held
        with self._lock:
            if time.monotonic() >= self._next:
                sigs = {s.file: sig for s in FILES if (sig := self._sig(s))}
                self.held = {s.file: self.held[s.file] if sigs[s.file] == self._sigs.get(s.file) else self._open(s)
                             for s in FILES if s.file in sigs}
                self._sigs, self._next = sigs, time.monotonic() + LOOK_EVERY
        return self.held

    def _open(self, source):
        try:
            return Held(source, os.path.join(self.data, source.file))
        except (OSError, ValueError) as exc:
            log.warning("%s is not used: %s", source.file, exc)
            return f"{source.file} in data/ cannot be read"

    def _file(self, page):
        """The one rule: (the file that answers, or None; why another one does not). page: with_city() asks, else of()."""
        held = self._look()
        there = [held[s.file] for s in FILES if s.file in held and (page or s.file == FILE)]
        return next((h for h in there if isinstance(h, Held)), None), "; ".join(h for h in there if isinstance(h, str))

    def _on_map(self, iso, name, by_position=None):
        """(key, name) of the map's region for a name of the file, or None. by_position: asked for the key, with the
        map's signature, only when the name finds nothing. A country drawn as one area has no regions."""
        version, maps = self._maps
        if version != self.matches.version():    # the administrator changed a match (Settings)
            version, maps = self._maps = (self.matches.version(), {})
        sig, country, shapes, _outlines, same = _map(iso)
        if iso not in maps or maps[iso][0] != sig:
            maps[iso] = (sig, self.resolver({"regions": shapes}, self.matches.of(iso), [country], same),
                         {key: str(shape.get("name") or key) for key, shape in shapes.items()})
        _sig, find, names = maps[iso]
        key = find(name)
        if key is None and by_position:
            key = by_position(sig)
        return (key, names[key]) if key in names else None

    def _place(self, ip, page):
        held = self._file(page)[0]
        if held is None:
            return Place(Region(None, "", "", "", "", WHY[0]), None, None)

        def none(why, iso="", city=None, at=None):
            return Place(Region(None, "", iso, held.source.name, held.date, why), city or None, at)
        country = offline_networks.of(ip)[1]     # it alone decides the country
        if not country:
            return none(WHY[1])
        try:
            place = held.reader.find(ip)
            iso, name, city = held.named(place) if place is not None else ("", "", "")
            if not iso:
                return none(WHY[3])
            if iso != _letters().get(country):
                return none(WHY[2])
            at = held.position(place) if page and city else None
            if not name:
                return none(WHY[3], iso, city, at)
            found = self._on_map(iso, name, lambda sig: held.region_at(place, iso, sig))
        except DAMAGED as exc:
            log.debug("no region: %s", type(exc).__name__)
            return none(WHY[3])
        if not found:
            return none(WHY[4], iso, city, at)
        return Place(Region(found[1], found[0], iso, held.source.name, held.date, ""), city or None, at)

    def on_map(self, iso, name):
        """(key, name) of the map's region for another source's name of it, or None. Never raises."""
        try:
            return self._on_map(str(iso or "").upper(), name) if _countries().get(str(iso or "").upper()) else None
        except DAMAGED:
            return None

    def of(self, ip):
        """The Region of an address. Its name is None whenever it is not known, and why says why. Never raises."""
        return self._place(ip, False).region

    def with_city(self, ip):
        """The Place of an address, for the LG Activity page alone."""
        return self._place(ip, True)

    def per_region(self, ips):
        """For management: how many of these addresses in each region, no address: {"regions": [[country, region, n]], most first,
        "unknown": {why: n}}. Together they are all the addresses given."""
        known, unknown = collections.Counter(), collections.Counter()
        for r in map(self.of, ips):
            if r.name:
                known[_countries()[r.iso], r.name] += 1
            else:
                unknown[r.why] += 1
        return {"regions": [[*place, n] for place, n in sorted(known.items(), key=lambda x: (-x[1], x[0]))], "unknown": dict(unknown)}

    def version(self):
        """Another value whenever a file is another one (its time and size): for who keeps answers of with_city()."""
        self._look()
        return tuple(sorted(self._sigs.items()))

    def status(self, page=False):
        """For what is shown beside the answers: state ("off", "missing", "damaged", "no countries", "ready"), the file that
        answers with its date and credit, whether it is old, and in said why another file does not answer. page: True for
        with_city(). "no countries": without NETWORK_LISTS no country is known, so no region either."""
        held, said = self._file(page)
        if held is None:
            state = "damaged" if said else "missing" if on() else "off"
            return {"state": state, "said": said, "source": "", "date": "", "old": False, "credit": None}
        s = held.source
        return {"state": "ready" if offline_networks.on() else "no countries", "said": said, "source": s.name, "date": held.date,
                "old": held.date < _day(time.time() - OLD_DAYS * 86400),
                "credit": {"text": s.credit, "url": s.url, "licence": s.licence,
                           "estimate": f"{ESTIMATE} {TOWN_ESTIMATE}" if page else ESTIMATE}}

    def reference(self):
        """The credit of of()'s file as one text for a PDF's References, "" without it. Never MaxMind's: it is in no report."""
        held = self._file(False)[0]
        if held is None:
            return ""
        s = held.source
        return f"{s.credit} ({s.url}): {s.name} of {held.date}, {s.licence}. {ESTIMATE}"


@functools.lru_cache(maxsize=1)
def _ours():
    return Regions(os.path.join(HERE, "data"))


def of(ip):
    return _ours().of(ip)


def with_city(ip):
    return _ours().with_city(ip)


def on_map(iso, name):
    return _ours().on_map(iso, name)


def per_region(ips):
    return _ours().per_region(ips)


def version():
    return _ours().version()


def status(page=False):
    return _ours().status(page)


def reference():
    return _ours().reference()
