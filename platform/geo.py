# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Resolve (country ISO2, region, city) -> (lon, lat) using the Mapbox Geocoding v6 API.

Results are cached in memory and on disk (geocache.json) so each place is looked up once.
City lookups fall back to the country centroid when the city can't be resolved.
Only answers are cached: a place Mapbox does not know is stored as "no location", but a failed look-up (no network,
missing or refused token, rate limit) is not stored, so it is tried again next time instead of staying blank.
A city or region not shaped like a place name (place_shape) is never looked up. A place counts as CONFIRMED (the
masked views show it as written: privacy) only when the answer's feature type is a town's or an administrative area's
and its name is the name asked; the cache keeps those under "__confirmed__" with their type.
"""
import functools
import json
import logging
import os
import re
import threading
import time
import urllib.parse
import urllib.request

import source_keys

GEOCODE_URL = "https://api.mapbox.com/search/geocode/v6/forward"
FAILED = object()          # the look-up itself failed: do not cache
RETRY_AFTER = 300          # seconds without new look-ups after a failure (no hammering when offline)
# A place name as a report writes it: letters (any script), spaces, hyphens, apostrophes and dots, at most 64
# characters, no digits (no place name the reports carry needs one). Anything else is never looked up and is never a
# confirmed place.
PLACE_SHAPE = re.compile("^[^\\W\\d_](?:[^\\W\\d_]|[ '\u2019.\\-])*$")
PLACE_MAX = 64
# The answers that confirm a place: Mapbox's feature types for a town or an administrative area. A street, an address,
# a postcode, a neighbourhood or a point of interest does not.
PLACE_TYPES = frozenset(("place", "locality", "region", "district", "country"))
CONFIRMED = "__confirmed__"  # in the cache: {key: {"type": ..., "match": the name as asked}} for each confirmed place


def place_shape(s):
    """True when the text can be a place name (PLACE_SHAPE, PLACE_MAX)."""
    s = str(s or "").strip()
    return 0 < len(s) <= PLACE_MAX and bool(PLACE_SHAPE.match(s))


def confirmed_names(confirmed):
    """The confirmed place names in a cache's CONFIRMED map (upper case), each of a place's shape and type."""
    return frozenset(str(v.get("match") or "") for v in (confirmed or {}).values()
                     if isinstance(v, dict) and v.get("type") in PLACE_TYPES and place_shape(v.get("match")))


def _fold(s):
    return " ".join(str(s or "").replace("\u2019", "'").casefold().split())


def _env_int(name, default, lo):
    try:
        return max(lo, int(os.environ.get(name, "") or default))
    except ValueError:
        logging.getLogger("looking-glass").error(
            "%s=%r is not a whole number: %s is used instead (docs/CONFIGURATION.md)", name, os.environ.get(name), default)
        return default


@functools.lru_cache(maxsize=1)
def geo_cache_max():
    """GEO_CACHE_MAX (.env), default 200000, at least 100: places kept in memory and in geocache.json. Read at first
    use, never at import: app.py imports this module before it loads .env, so a value read at import missed .env
    whenever the app was started without gunicorn.conf.py (tracking row 20)."""
    return _env_int("GEO_CACHE_MAX", 200000, 100)


class SameHostOnly(dict):
    """The redirects urllib may follow for one request: https on the asked host and port only. urllib keeps a record of
    the addresses one request was redirected to (Request.redirect_dict) and asks it before following each redirect;
    this record answers "seen too often" for any other address, so urllib stops with an HTTPError before anything is
    sent there (the look-up then counts as failed). Set on a Request: req.redirect_dict = SameHostOnly(req.full_url)."""

    def __init__(self, url):
        super().__init__()
        s = urllib.parse.urlsplit(str(url))
        self.host, self.port = (s.hostname or "").lower(), s.port or 443

    def allowed(self, url):
        s = urllib.parse.urlsplit(str(url))
        return s.scheme.lower() == "https" and (s.hostname or "").lower() == self.host and (s.port or 443) == self.port

    def get(self, url, default=None):
        return super().get(url, default) if self.allowed(url) else 1 << 30


class Geocoder:
    def __init__(self, token, cache_path="geocache.json"):
        self._token = source_keys.live(token)
        self.cache_path = cache_path
        self.lock = threading.RLock()
        self.cache = {}
        read = False
        if os.path.exists(cache_path):
            try:
                with open(cache_path, "r", encoding="utf-8") as f:
                    self.cache = json.load(f)
                read = True
            except (OSError, ValueError):
                self.cache = {}
        self._dirty = 0 if read else 1         # no readable file yet: the first flush writes one
        self._down_until = 0.0
        self._last = threading.local()         # the last answer's feature type and name (_query), per thread
        conf = self.cache.pop(CONFIRMED, None) if isinstance(self.cache, dict) else None
        self.confirmed = conf if isinstance(conf, dict) else {}    # entries from before the type was kept: none
        # older versions cached failed look-ups as "no location": forget those once, so they are looked up again
        if any(v is None for v in self.cache.values()) and not self.cache.get("__v2__"):
            self.cache = {k: v for k, v in self.cache.items() if v is not None}
            self.cache["__v2__"] = True
            self._dirty = 1

    @property
    def token(self):
        return self._token()

    @staticmethod
    def _key(cc, region, city):
        return f"{(cc or '').upper()}|{(region or '').upper()}|{(city or '').upper()}"

    def _query(self, q, cc, types):
        """[lon, lat], None when Mapbox has no such place, or FAILED when the look-up did not work."""
        if not self.token or time.time() < self._down_until:
            return FAILED
        self._last.type = self._last.name = None
        params = {
            "q": q,
            "types": types,
            "limit": 1,
            "access_token": self.token,
        }
        if cc:
            params["country"] = cc.lower()
        url = GEOCODE_URL + "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url)
        req.redirect_dict = SameHostOnly(url)        # no redirect to another host, nor away from https
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310  # fixed https GEOCODE_URL (Mapbox)
                data = json.load(resp)
            feats = data.get("features") or []
            if feats:
                props = feats[0].get("properties") or {}
                self._last.type, self._last.name = props.get("feature_type"), props.get("name")
                lon, lat = feats[0]["geometry"]["coordinates"][:2]
                return [round(lon, 4), round(lat, 4)]
            return None
        except Exception:
            self._down_until = time.time() + RETRY_AFTER
            return FAILED

    def _country(self, cc):
        key = self._key(cc, "", "")
        if key in self.cache:
            return self.cache[key]
        coords = self._query(cc, cc, "country")
        if coords is FAILED:
            return None
        self._store(key, coords)
        return coords

    def _store(self, key, coords):
        with self.lock:
            self.cache.pop(key, None)                  # to the end: the places looked up first go first
            self.cache[key] = coords
            cap = geo_cache_max()
            if len(self.cache) > cap:
                # at most GEO_CACHE_MAX places (.env), the oldest out: a place let go is looked up again when it turns up
                for k in [k for k in self.cache if k != "__v2__"][:len(self.cache) - cap + cap // 10]:
                    del self.cache[k]
                    self.confirmed.pop(k, None)
            self._dirty += 1
            if self._dirty >= 25:
                self.flush()

    def flush(self):
        """The cache written to its file. Never raises (audit 2026-11-27: a full disk or a read-only folder made the
        map's request fail through lookup()): False when it could not be written, the places stay in memory and are
        written with the next flush. Nothing is written when no place was added since the last write (a day loaded
        again with places already known writes nothing); a write is whole or not at all (a temporary file, then
        renamed over the old one)."""
        with self.lock:
            if not self._dirty:
                return True
            tmp = self.cache_path + ".tmp"
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump({**self.cache, CONFIRMED: self.confirmed} if self.confirmed else self.cache, f)
                os.replace(tmp, self.cache_path)
            except (OSError, TypeError, ValueError):
                # a half-written .tmp is left as it is: the next flush writes it whole again
                self._dirty = 1                 # still to write; the next try after 24 more places (or app.py's flush)
                return False
            self._dirty = 0
            return True

    def _confirm(self, key, asked):
        """Record the last answer as a confirmed place when its feature type is a place's (PLACE_TYPES) and its name is
        the name asked (not a partial match on a longer query, not a street or a point of interest)."""
        t, name = getattr(self._last, "type", None), getattr(self._last, "name", None)
        if t in PLACE_TYPES and name and _fold(name) == _fold(asked):
            with self.lock:
                self.confirmed[key] = {"type": t, "match": str(asked).strip().upper()}
                self._dirty += 1

    def confirmed_places(self):
        """The place names (upper case) the geocoder confirmed (see _confirm). A name it only cached, a miss, a
        fallback to the country and every entry from before the type was kept are not among them."""
        with self.lock:
            return confirmed_names(self.confirmed)

    def lookup(self, cc, region, city):
        """Return [lon, lat] or None. Never raises. A city or region not shaped like a place name (place_shape) is
        never looked up (the region, or else the country, is used)."""
        if not cc:
            return None
        key = self._key(cc, region, city)
        if key in self.cache:
            return self.cache[key] or self._country(cc)
        city = city if place_shape(city) else ""
        region = region if place_shape(region) else ""
        coords = None
        if city:
            q = ", ".join(p for p in (city, region) if p)
            coords = self._query(q, cc, "place,locality,district,region")
            asked = city
        elif region:
            coords = self._query(region, cc, "region")
            asked = region
        if coords is None and not city and not region:
            return self._country(cc)
        if coords is FAILED:
            return self._country(cc)
        self._store(key, coords)
        if coords:
            self._confirm(key, asked)
        return coords or self._country(cc)
