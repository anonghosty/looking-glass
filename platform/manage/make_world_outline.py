#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The world as one light file for the map of LG Activity: static/data/world-outline.json, made from the region maps in
static/data/adm1 (manage/fetch_world_boundaries.py), so it has their sources and licences.

{"about": source and licence, "land": {ISO2: [name, outline, [x, y]]}}: whole tenths of a degree, east and north. The outline is
an SVG path, "" for a place too small to draw at this scale; x, y is the middle of its largest part, where the map puts its name.

Two regions of one country share the line between them: a line that comes twice is inside the country and falls away.
Usage: python3 manage/make_world_outline.py [--out FILE]     Standard library only; reads the maps, fetches nothing. The same maps
give the same file, byte for byte."""
import argparse
import collections
import json
import os

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static", "data")
ADM1, OUT = os.path.join(DATA, "adm1"), os.path.join(DATA, "world-outline.json")
SMALLEST = 30                                      # tenths of a degree, squared: the frame of an island that is still drawn
LEFT_OUT = {"AQ"}                                  # the map ends above Antarctica
ABOUT = ("Country outlines simplified from geoBoundaries gbOpen (https://www.geoboundaries.org) and Natural Earth (public domain). "
         "Each country keeps the licence named in static/data/adm1/index.json.")


def tenth(v):
    return int(v * 10 + (-0.5 if v < 0 else 0.5))


def snapped(ring):
    """A ring on the grid of tenths, without points that fall together. What lies past the 180th meridian goes to the west."""
    west = 360 if min(x for x, _y in ring) >= 180 else 0
    out = []
    for x, y in ring:
        p = (tenth(x - west), tenth(y))
        if not out or out[-1] != p:
            out.append(p)
    return out


def frame(ring):
    xs, ys = [p[0] for p in ring], [p[1] for p in ring]
    return (max(xs) - min(xs)) * (max(ys) - min(ys))


def middle(ring):
    """(twice the area, its middle)."""
    area = sx = sy = 0
    for (ax, ay), (bx, by) in zip(ring, ring[1:]):
        k = ax * by - bx * ay
        area, sx, sy = area + k, sx + (ax + bx) * k, sy + (ay + by) * k
    return (abs(area), [tenth(sx / (3 * area) / 10), tenth(sy / (3 * area) / 10)]) if area else (0, list(ring[0]))


def outline(rings):
    """The lines that belong to one region only, joined to closed rings."""
    lines = set()
    for ring in rings:
        for a, b in zip(ring, ring[1:]):
            lines ^= {(min(a, b), max(a, b))}
    beside = collections.defaultdict(list)
    for a, b in sorted(lines):
        beside[a].append(b)
        beside[b].append(a)
    out = []
    for start in sorted(beside):
        while beside[start]:
            ring, at = [start], start
            while beside[at]:
                to = min(beside[at])
                beside[at].remove(to)
                beside[to].remove(at)
                ring.append(to)
                at = to
            out.append(ring)
    return out


def path(ring):
    """One ring as an SVG path: steps, two in one direction made one; "" when it is no area."""
    steps = []
    for (ax, ay), (bx, by) in zip(ring, ring[1:]):
        x, y = bx - ax, by - ay
        if steps and steps[-1][0] * y == steps[-1][1] * x and steps[-1][0] * x + steps[-1][1] * y > 0:
            steps[-1] = (steps[-1][0] + x, steps[-1][1] + y)
        else:
            steps.append((x, y))
    text = " ".join(f"{x} {y}" for x, y in steps).replace(" -", "-")
    return f"M{ring[0][0]} {ring[0][1]}l{text}z" if len(steps) > 2 else ""


def country(shape):
    """[name, outline, middle] of one file of adm1; None when it has no area at all."""
    regions = [shape["regions"][k] for k in sorted(shape["regions"])]
    rings = [snapped(poly[0]) for r in regions for poly in r["polys"]]
    if not rings:
        return None
    big = outline([r for r in rings if len(r) > 3 and frame(r) >= SMALLEST])
    return [shape["country"], "".join(path(r) for r in big), max((middle(r) for r in big or rings), key=lambda m: m[0])[1]]


def world(folder=ADM1):
    land = {}
    for name in sorted(os.listdir(folder)):
        iso, ext = os.path.splitext(name)
        if ext == ".json" and len(iso) == 2 and iso not in LEFT_OUT:
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                got = country(json.load(f))
            if got:
                land[iso] = got
    return json.dumps({"about": ABOUT, "land": land}, sort_keys=True, separators=(",", ":")) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Makes the world outline of LG Activity's map from static/data/adm1.")
    ap.add_argument("--out", default=OUT)
    out = ap.parse_args().out
    text = world()
    with open(out, "w", encoding="ascii", newline="\n") as f:
        f.write(text)
    print(f"{os.path.normpath(out)}: {len(text)} bytes")


if __name__ == "__main__":
    main()
