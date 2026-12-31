# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""reference/region_outlines.json: the countries whose region maps were measured, and for some of them pairs of names: a name of
a region that its map does not have, and the region it is, with the page and the date it was read. Both count only while the map
is the one measured (its SHA-256). A list that is damaged gives nothing, and the log says so. The list and a map are read once,
and again only when the file changes.

measured()     for offline_regions.py: the region at a position.
same_names()   for region_matches.resolver() and static/js/regions.js: the pairs of one country, asked last.
every_same()   for the Settings answer: the pairs of all countries that have some."""
import functools
import hashlib
import json
import logging
import os

import filesig
import reference_data

log = logging.getLogger("looking-glass")
HERE = os.path.dirname(os.path.abspath(__file__))
DAMAGED = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)


def _same(country):
    """{name: region}: names of a region of the map that the map does not have, or of a part of it."""
    for pair in country.get("same", []):
        if not all(isinstance(pair[k], str) and pair[k].strip() for k in ("name", "region", "on", "read")):
            raise ValueError("a pair of names without its page or date")
    return {pair["name"]: pair["region"] for pair in country.get("same", [])}


def _sig(path):
    try:
        return filesig.sig(path)
    except OSError:
        return None


@functools.lru_cache(maxsize=1)
def _list(path, _sig_now):
    try:
        with open(path, encoding="utf-8") as f:
            return {iso: (c["map"], _same(c)) for iso, c in json.load(f)["countries"].items()}
    except DAMAGED as exc:
        log.warning("reference/region_outlines.json cannot be read (%s): no region is found by its outline or by a pair of names",
                    type(exc).__name__)
        return {}


@functools.lru_cache(maxsize=64)
def _map_sum(path, _sig_now):
    """The SHA-256 of a map, "" when it cannot be read."""
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return ""


def measured():
    """{two letters: (the SHA-256 of its map, _same())}: the countries where the outline agreed with the name (the rule stands
    in the file). A new file of addresses changes nothing here. A list that cannot be read: no country."""
    path = os.path.join(reference_data.folder(HERE), "region_outlines.json")
    return _list(path, _sig(path))


def same_names(iso, adm1):
    """{name: region} of one country; adm1: the folder of the maps. Empty without pairs, or with another map than the one measured."""
    return _of_this_map(iso, adm1, *measured().get(iso, ("", {})))


def every_same(adm1):
    """{country: its same_names()}, without the countries that have none. The list is looked at once for all: asked for each
    country of the world, every Settings answer looked at the file some 250 times (30 December 2026)."""
    return {iso: found for iso, one in measured().items() if (found := _of_this_map(iso, adm1, *one))}


def _of_this_map(iso, adm1, want, same):
    if not same:
        return {}
    path = os.path.join(adm1, f"{iso}.json")
    return same if _map_sum(path, _sig(path)) == want else {}
