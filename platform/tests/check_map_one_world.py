#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Network communications map draws one world, and nothing is drawn past its edges (static/js/app.js, the held copy
when there is one): the page's own functions run under node, with made-up connections on both sides of the date line
(New Zealand, Fiji, Alaska).

1. The map is made with renderWorldCopies: false; the opening view of every country asks for a frame inside the world.
2. arcPath() and addLine(): a line over the date line is two lines, one to each edge, meeting at the same latitude and
   height; any other line is one, and is not copied.
3. paint(): at every moment of an arc's life no line leaves the world or runs across it; the line, its trail and its
   head end on the destination, whose dot is drawn; pinned and fading arcs too, all with one hover text.
4. buildGeoLayers(): the day's connections the same, and both halves open and explain the same connection.

Skips (77) where node is not installed. Run: .venv/bin/python -B tests/check_map_one_world.py"""
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {str(detail)[:600]}" if detail else ""))


if not H.NODE:
    print("SKIPPED: node is not installed here (CI runs this check)")
    sys.exit(77)

APP = H.page_src("app.js")
MAP = re.search(r"^  const map = new mapboxgl\.Map\(\{.*?^  \}\);\n", APP, re.M | re.S)
ok("app.js makes the map in one statement", bool(MAP))
if not MAP:
    sys.exit(1)

WELLINGTON, SUVA, ANCHORAGE, LIMA = [174.78, -41.29], [178.44, -18.14], [-149.9, 61.22], [-77.04, -12.05]
ACCRA, HAGUE = [-0.19, 5.6], [4.3, 52.08]
OVER = {"New Zealand to Alaska": [WELLINGTON, ANCHORAGE], "Alaska to Fiji": [ANCHORAGE, SUVA], "Fiji to Peru": [SUVA, LIMA],
        "the date line itself to Alaska": [[180, -17], ANCHORAGE]}
INSIDE = {"Ghana to the Netherlands": [ACCRA, HAGUE], "New Zealand to Fiji": [WELLINGTON, SUVA]}
ADM1 = os.path.join(H.PF, "static", "data", "adm1")
BOXES = {}
for f in sorted(os.listdir(ADM1)):
    if re.fullmatch(r"[A-Z]{2}\.json", f):
        with open(os.path.join(ADM1, f), encoding="utf-8") as fh:
            BOXES[f[:2]] = json.load(fh).get("bbox")

STUBS = r"""
const isPhone = () => false, LITE = false, ARC_POINTS = 64, TRAVEL_MS = 1600, LOOP_MS = 2800;
const P = { glow: true, trails: true, srcPulse: true, antialias: true, pixelRatio: 1 };
const got = {};
const mapboxgl = { Map: class { constructor(o) { got.options = o; } fitBounds(b) { got.frame = b; } } };
const deck = { PathLayer: class { constructor(p) { this.props = p; this.path = true; } }, ScatterplotLayer: class { constructor(p) { this.props = p; } } };
let layers = []; const overlay = { setProps: (p) => { layers = p.layers; } };
const getComputedStyle = () => ({ getPropertyValue: () => "0" });
const state = { active: [], pins: new Map(), rowsById: new Map(), fading: [], lite: false, showAll: true };
const hexRgb = () => [1, 2, 3], classColor = () => "#010203", matchesFilters = () => true;
const fmt = String, titleCase = (s) => s || "", countryName = (c) => c || "", infName = (e) => e.infection, LT = () => ({ also: () => "" });
let geoCache = null; const flowPaths = new Map(); const geoLayers = () => geoCache || [];
"""
JS = STUBS + H.extract(APP, ["toRad", "arcPath", "cutAtDateLine", "addLine", "ease", "fitDefault", "paint", "buildGeoLayers"],
                       optional=("cutAtDateLine", "addLine")) + H.extract(APP, ["placeName", "esc", "CLICK_HINT", "geoTooltip"]) + MAP.group(0) + r"""
const { over, inside, boxes } = JSON.parse(process.argv[1]);
const out = { options: { copies: got.options.renderWorldCopies, projection: got.options.projection }, frames: [], lines: {}, paint: {}, ends: {}, geo: {} };
for (const [cc, box] of [["none", null], ...Object.entries(boxes)]) {
  state.countryBox = box; fitDefault(false);
  const [[w, s], [e, n]] = got.frame;
  if (!(w >= -180 && e <= 180 && w < e && s < n)) out.frames.push([cc, w, e]);
}
// what is wrong with a line on a map of one world ("" = nothing)
const wrong = (p) => {
  if (p.length < 2) return "one point";
  if (p.some((q) => q.length !== 3 || !q.every(Number.isFinite))) return "not a number";
  if (p.some((q) => Math.abs(q[0]) > 180 + 1e-9)) return "past the edge";
  return p.some((q, i) => i && Math.abs(q[0] - p[i - 1][0]) > 180) ? "across the whole map" : "";
};
const near = (p, q) => Math.abs(p[0] - q[0]) < 1e-6 && Math.abs(p[1] - q[1]) < 1e-6;
const add = typeof addLine === "function" ? addLine : (list, line, path) => list.push({ ...line, path });
for (const [name, [a, b]] of Object.entries({ ...over, ...inside })) {
  const path = arcPath(a, b), list = [], bad = new Set();
  add(list, { ev: 1 }, path);
  const first = list[0].path, last = list.at(-1).path, end = first.at(-1), back = last[0];
  // every piece of it, as the moving packet cuts them
  for (let i = 0; i < path.length - 1; i++) for (let j = i + 2; j <= path.length; j++) {
    const part = []; add(part, {}, path, i, j); for (const x of part) bad.add(wrong(x.path)); }
  out.lines[name] = { n: list.length, bad: [...new Set([...bad, ...list.map((x) => wrong(x.path))])].filter(Boolean), same: first === path,
    ends: near(first[0], a) && near(last.at(-1), b), meet: Math.abs(end[0]) === 180 && end[0] === -back[0] && end[1] === back[1] && end[2] === back[2],
    ev: list.every((x) => x.ev === 1) };
}
// many made-up pairs, among them places on the date line, on one meridian and near the poles: one cut is always enough
let seed = 7; const rnd = (n) => { seed = (seed * 48271) % 2147483647; return seed % n; };
const LONS = [180, -180, 179.9999, -179.9999, 0, 90, -90], LATS = [0, 89.9, -89.9, 60, -60];
const place = () => [rnd(3) ? (rnd(3600000) - 1800000) / 10000 : LONS[rnd(LONS.length)], rnd(3) ? (rnd(1780000) - 890000) / 10000 : LATS[rnd(LATS.length)]];
out.many = { cut: 0, bad: [] };
for (let k = 0; k < 20000; k++) {
  const a = place(), b = place(), list = [];
  if (a[1] === -b[1] && Math.abs(Math.abs(a[0] - b[0]) - 180) < 1e-9) continue;     // exactly opposite: no shortest way
  add(list, {}, arcPath(a, b)); if (list.length > 1) out.many.cut++;
  if (list.some((x) => wrong(x.path))) out.many.bad.push([a, b]);
}
const data = (k) => layers.find((l) => l.props.id === k).props.data;
const tip = (k, d) => (geoTooltip(d, { id: k }) || {}).html || "";
let id = 0;
for (const [name, [a, b]] of Object.entries({ ...over, ...inside })) {
  const bad = new Set(), ev = { id: ++id, infection: name, attack_class: "x", src_geo: "from", dst_geo: "to", extracted_date: "2026-12-22T10:00:00", src_coords: a, dst_coords: b }, arc = () => ({ ev, rgb: [1, 2, 3], path: arcPath(a, b), start: 0, life: 9000, phase: 0 });
  const see = () => { for (const l of layers) if (l.path) for (const d of l.props.data) { const w = wrong(l.props.getPath(d)); if (w) bad.add(`${l.props.id}: ${w}`); } };
  const seen = new Set(), heads = new Set(), tips = new Set(); let reached = true, tail = false, dot = true;
  for (const trails of [true, false]) for (let t = 20; t < 9000; t += 20) {
    P.trails = trails; state.active = [arc()]; paint(t); see();
    for (const l of layers) if (l.path && l.props.data.length) seen.add(l.props.id);
    if (data("heads").some((d) => near(d.path.at(-1), b))) heads.add(trails);
    if (data("tails").some((d) => near(d.path.at(-1), b))) tail = true;
    if (!data("dst").some((d) => near(d.pos, b))) dot = false;
    if (t > TRAVEL_MS && !near(data("arcs").at(-1).path.at(-1), b)) reached = false;
    if (t > TRAVEL_MS) for (const d of data("arcs")) tips.add(tip("arcs", d));
  }
  state.active = []; state.pins.set(ev.id, ev); state.fading = [{ ...arc(), fadeAt: Date.now() }]; paint(9000); see();
  const count = (k) => data(k).length;
  for (const k of ["pinned", "arcs"]) for (const d of data(k)) tips.add(tip(k, d));
  out.ends[name] = { reached, heads: heads.size, tail, dot, tips: [...tips],
    fade: data("arcs").length > 0 && near(data("arcs").at(-1).path.at(-1), b) && data("dst").length === 1 && near(data("dst")[0].pos, b) };
  out.paint[name] = { bad: [...bad], reached, seen: [...seen].sort(), pinned: count("pinned"), fading: count("arcs") };
  state.pins.clear(); state.fading = [];
}
const flows = Object.entries({ ...over, ...inside }).map(([name, [src, dst]], i) => ({ src, dst, count: i + 1, class: "x", src_name: { city: name }, dst_name: { city: name } }));
for (let k = 0; k < 2; k++) buildGeoLayers({ flows, sources: [], destinations: [] });     // the second time from the kept paths
const all = geoCache.find((l) => l.props.id === "all-flows").props;
for (const f of flows) {
  const mine = all.data.filter((d) => d.src_name.city === f.src_name.city);
  out.geo[f.src_name.city] = { n: mine.length, tips: [...new Set(mine.map((d) => tip("all-flows", d)))], end: near(all.getPath(mine.at(-1)).at(-1), f.dst), bad: mine.map((d) => wrong(all.getPath(d))).filter(Boolean),
    same: mine.every((d) => d.count === f.count && d.dst_name === f.dst_name && all.getWidth(d) > 0 && all.getColor(d).length === 4) };
}
console.log(JSON.stringify(out));
"""
got, raw = H.run(JS, {"over": OVER, "inside": INSIDE, "boxes": BOXES})
if got is None:
    ok("the map's functions run", False, raw)
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1)

print("1. One world")
ok("the map is made with renderWorldCopies: false (it does not repeat when dragged)", got["options"] == {"copies": False, "projection": "mercator"}, got["options"])
ok(f"the opening view stays inside the world for each of {len(BOXES)} countries, and with none chosen", len(BOXES) > 200 and not got["frames"], got["frames"])
print("2. Lines")
for name in OVER:
    r = got["lines"][name]
    ok(f"{name}: two lines, inside the world, that meet at the edge", r["n"] == 2 and not r["bad"] and r["ends"] and r["meet"] and r["ev"], r)
for name in INSIDE:
    r = got["lines"][name]
    ok(f"{name}: one line, not copied", r["n"] == 1 and not r["bad"] and r["ends"] and r["same"], r)
r = got["many"]
ok(f"20,000 made-up pairs ({r['cut']} over the date line): one cut is always enough", r["cut"] > 2000 and not r["bad"], r["bad"][:5])
print("3. The moving arcs")
for name in [*OVER, *INSIDE]:
    r, n = got["paint"][name], 2 if name in OVER else 1
    ok(f"{name}: never past the edge or across the map, and drawn to its destination", not r["bad"] and r["reached"]
       and r["seen"] == ["arcs", "arcs-glow", "heads", "tails"] and r["pinned"] == n and r["fading"] == n, r)
for name in [*OVER, *INSIDE]:
    r = got["ends"][name]
    ok(f"{name}: the finished line, its trail and its head (with and without trails) end on the destination's own place", r["reached"] and r["tail"] and r["heads"] == 2, r)
    ok(f"{name}: the dot at the destination is drawn, also while the line fades", r["dot"] and r["fade"], r)
    ok(f"{name}: one hover text for every part, live, pinned and fading", len(r["tips"]) == 1 and r["tips"][0].startswith(f"<b>{name}</b>") and "(from) → to<br>" in r["tips"][0], r)
print("4. The day's connections")
for name in [*OVER, *INSIDE]:
    r = got["geo"][name]
    ok(f"{name}: {'both halves are' if name in OVER else 'it is'} the same connection", r["n"] == (2 if name in OVER else 1) and not r["bad"] and r["same"], r)
    ok(f"{name}: drawn to its destination, with one hover text for every part", r["end"] and len(r["tips"]) == 1 and r["tips"][0].startswith(f"<b>{name} → {name}</b>"), r)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
