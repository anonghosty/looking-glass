#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Region maps for every country and territory in the world (ISO 3166-1, plus Kosovo), for Settings and the maps.

For each country, static/data/adm1/<ISO2>.json and an entry in static/data/adm1/index.json:
  * first-level regions (provinces, states, counties...) from geoBoundaries gbOpen ADM1 where it has them;
  * otherwise the country's outline as one area ("the whole country") from geoBoundaries gbOpen ADM0;
  * otherwise the outline from Natural Earth (public domain), so no country is left out.
The index carries each country's continent (Africa, Asia, Europe, North America, South America, Oceania, Antarctica)
for the two-step choice in Settings and the installer, its region count, its frame (bbox; countries that cross the
180th meridian get longitudes past 180 so they draw in one piece) and where its boundaries come from, with the licence.
Region names are then matched to ISO 3166-2 and their aliases (manage/region_aliases.py). Names a source has wrong are
corrected (CORRECTIONS, PARTS); two units of one name are never put together unless ONE_REGION has them: that country stops.

Usage: python3 manage/fetch_world_boundaries.py [--out DIR] [ISO2 ...]     (default: every country, into
       static/data/adm1). Standard library only; downloads from geoboundaries.org, github.com (geoBoundaries,
       Natural Earth) at build time. Nothing is fetched while Looking Glass runs.
The region maps are checked by the daily code check like the code. After writing into the platform's own
static/data/adm1, this records the SHA-256 of every map it wrote in <platform>/.local_fingerprints and in the audit log
(deploy/stale_files.py, record_tool_run), so the check accepts the rebuilt maps; Settings → Code check lists them.
"""
import json
import os
import sys
import unicodedata
import urllib.request
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import region_aliases  # noqa: E402

OUT = os.path.join(HERE, "..", "static", "data", "adm1")
GB_API = "https://www.geoboundaries.org/api/current/gbOpen/ALL/{level}/"
NE_URL = ("https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/"
          "ne_10m_admin_0_countries.geojson")
ISO_1 = "/usr/share/iso-codes/json/iso_3166-1.json"
SUFFIXES = (" REGION", " PROVINCE", " STATE", " GOVERNORATE", " COUNTY", " DISTRICT", " PREFECTURE", " DEPARTMENT",
            " WILAYA", " ATOLL")
CONTINENTS = ("Africa", "Asia", "Europe", "North America", "South America", "Oceania", "Antarctica")
# Natural Earth's continent names, and a few places neither source places well
NE_CONT = {"Seven seas (open ocean)": "Africa", "Antarctica": "Antarctica"}
FIXED_CONT = {"AQ": "Antarctica", "BV": "Antarctica", "HM": "Antarctica", "GS": "Antarctica", "TF": "Africa",
              "IO": "Asia", "UM": "Oceania", "SH": "Africa", "XK": "Europe", "RU": "Europe", "TR": "Asia",
              "CY": "Asia", "GE": "Asia", "AM": "Asia", "AZ": "Asia", "KZ": "Asia", "EG": "Africa",
              "SJ": "Europe", "CX": "Oceania", "CC": "Oceania"}
# Territories that Natural Earth draws inside another country's outline: their islands are taken from it by frame
# (west, south, east, north), so they are not left out
ISLANDS = {"SJ": [(10.0, 74.0, 35.0, 81.0), (-9.5, 70.7, -7.5, 71.3)],     # Svalbard, Jan Mayen
           "CX": [(105.4, -10.7, 105.9, -10.3)], "CC": [(96.7, -12.3, 97.0, -11.7)], "BV": [(3.2, -54.6, 3.6, -54.3)]}
# {country: {name in the source: (right name, what is wrong, a point that lies there)}}. Used only while the point lies in the
# unit of that name, so a source that was put right stays as it is. A name misspelt in the source stays an alias
# (region_aliases.EXTRA): a match saved in Settings may still point to it. All points read 2026-12-29:
# AR: the provinces' middles as Argentina's government gives them (apis.datos.gob.ar/georef/api/provincias, from its mapping institute IGN)
# BR: the states' middles as Brazil's statistics institute IBGE gives them (servicodados.ibge.gov.br/api/v3/malhas/estados/33/metadados and .../24/metadados)
# the others: a town each (en.wikipedia.org/wiki/Upington, /Jelgava, /Rēzekne, /Änew, /Shaoguan, /Rajshahi, /Monywa, /Mabaruma, /Dusmareb, /Siuna,
# /Sanaa: "not part of the governorate" around it, /Xgħajra: on Malta, /Xagħra: on Gozo)
CORRECTIONS = {"AR": {"Entre Rios": ("Buenos Aires", "name exchanged with Entre Ríos", (-60.5585, -36.6774)),
                      "Buenos Aires": ("Entre Ríos", "name exchanged with Buenos Aires", (-59.2013, -32.0589)),
                      "La Roja": ("La Rioja", "spelling", (-67.1818, -29.6849))},
               "BR": {"Rio de Jeneiro": ("Rio de Janeiro", "spelling", (-42.6524, -22.1885)),
                      "Rio Granda do Norte": ("Rio Grande do Norte", "spelling", (-36.6733, -5.8398))},
               "ZA": {"Nothern Cape": ("Northern Cape", "spelling", (21.25, -28.45))},
               "LV": {"Jelgavas": ("Jelgava", "the city, under the name of the county around it", (23.7139, 56.6483)),
                      "Rēzeknes": ("Rēzekne", "the city, under the name of the county around it", (27.3306, 56.5064))},
               "TM": {"Ahai": ("Ahal", "spelling", (58.533, 37.883))},
               "CN": {"Guangzhou Province": ("Guangdong Province", "named after its capital", (113.597, 24.811))},
               "BD": {"Rajshani": ("Rajshahi", "spelling", (88.6042, 24.3745))}, "MM": {"Saigang": ("Sagaing", "spelling", (95.1417, 22.1083))},
               "GY": {"Barina-Waini": ("Barima-Waini", "spelling", (-59.7833, 8.2))}, "SO": {"Galgaduud": ("Galguduud", "spelling", (46.3861, 5.535))},
               "NI": {"North Carribean Coast Autonomous Region": ("North Caribbean Coast Autonomous Region", "spelling", (-84.767, 13.733))},
               "MT": {"Xagħra": ("Xgħajra", "name exchanged with Xagħra", (14.5472, 35.8864)), "Xgħajra": ("Xagħra", "name exchanged with Xgħajra", (14.2675, 36.0503))},
               "YE": {"Sanʿaʾ": ("Sanaa City", "the city, under the name of the governorate around it", (44.2064, 15.3483))}}
# {country: {key of a region in the source: {the region its parts in this frame belong to: the frame}}}. OM: the source draws Musandam and
# the islands of two other regions as Az Zahirah (en.wikipedia.org/wiki/Madha and /Khasab: Musandam; /Masirah_Island: Ash Sharqiyah
# South; /Khuriya_Muriya_Islands: Dhofar; read 2026-12-29). IR: it draws the county of Bandar-e Gaz as Mazandaran
# (en.wikipedia.org/wiki/Bandar-e_Gaz: capital of its county, in Golestan; read 2026-12-29)
PARTS = {"OM": {"AZ ZAHIRAH": {"Musandam": (56.0, 25.2, 56.6, 26.5), "Ash Sharqiyah": (58.5, 20.1, 59.0, 20.8), "Dhofar": (55.5, 17.4, 56.4, 17.6)}},
         "IR": {"MAZANDARAN": {"Golestan": (53.8, 36.6, 54.1, 36.9)}}}
# {country: {key of a region and the city in it that has its name: the other one's key, when the source tells them apart}}: a report that
# says this name does not say which of them, so they are one region here, named after both (region_aliases.RENAME).
# en.wikipedia.org/wiki/Zagreb_County ("surrounds, but does not contain" the city), /Lima_province, /Kyiv_Oblast ("surrounds, but does not
# include" the city), /Vientiane_province, /New_Taipei_City (Taipei County until 2010, "completely encloses" Taipei), read 2026-12-29
ONE_REGION = {"KZ": {"ALMATY": ""}, "UZ": {"TASHKENT": ""}, "TW": {"HSINCHU": "", "CHIAYI": "", "TAIPEI": "NEW TAIPEI"},
              "HR": {"ZAGREB": "CITY OF ZAGREB"}, "PE": {"LIMA": "MUNICIPALIDAD METROPOLITANA DE LIMA"},
              "UA": {"KYIV": "KYIV OBLAST"}, "LA": {"VIENTIANE": "VIENTIANE CAPITAL"}, "AR": {"BUENOS AIRES": "CIUDAD AUTONOMA DE BUENOS AIRES"}}
BUDGET = 600_000      # bytes per country file; larger maps are simplified further so the browser stays quick


def get_json(url, timeout=180):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "LookingGlass/1.0 (region maps)"}),  # nosec B310  # fixed https sources
                                timeout=timeout) as r:
        return json.load(r)


def norm(name):
    n = unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode().upper().strip()
    for s in SUFFIXES:
        if n.endswith(s):
            n = n[: -len(s)].strip()
    return n


def ascii_name(name):
    return unicodedata.normalize("NFKD", name or "").encode("ascii", "ignore").decode()


def continent_of(gb, iso2):
    if iso2 in FIXED_CONT:
        return FIXED_CONT[iso2]
    c, sub = (gb or {}).get("Continent") or "", (gb or {}).get("UNSDG-subregion") or ""
    if c == "Latin America and the Caribbean":
        return "South America" if sub == "South America" else "North America"
    if c == "Northern America":
        return "North America"
    return c if c in CONTINENTS else ""


def compact(geom, step):
    if not geom:
        return []
    polys = geom["coordinates"] if geom["type"] == "MultiPolygon" else [geom["coordinates"]] if geom["type"] == "Polygon" else []
    out = []
    for poly in polys:
        rings = []
        for ring in poly:
            pts = [[round(x, 3), round(y, 3)] for x, y in ring]
            if len(pts) > 400:                       # thin very detailed rings (coastlines) for the browser
                pts = pts[::step] + [pts[-1]]
            keep = [p for i, p in enumerate(pts) if i == 0 or p != pts[i - 1]]
            if len(keep) >= 4:
                rings.append(keep)
        if rings:
            out.append(rings)
    return out


def unwrap(regions):
    """A country across the 180th meridian (Fiji, Kiribati, Russia, the United States, New Zealand...): its western
    longitudes are moved past 180 so it draws in one piece. Returns the bbox [west, south, east, north]."""
    xs = [p[0] for r in regions.values() for poly in r["polys"] for ring in poly for p in ring]
    ys = [p[1] for r in regions.values() for poly in r["polys"] for ring in poly for p in ring]
    if not xs:
        return None
    if max(xs) - min(xs) > 180 and min(xs) < -150 and max(xs) > 150:
        for r in regions.values():
            for poly in r["polys"]:
                for ring in poly:
                    for p in ring:
                        if p[0] < 0:
                            p[0] = round(p[0] + 360, 3)
        xs = [p[0] for r in regions.values() for poly in r["polys"] for ring in poly for p in ring]
    return [min(xs), min(ys), max(xs), max(ys)]


def _dp(pts, tol):
    """Douglas-Peucker line simplification (standard library), keeps the first and last point."""
    if len(pts) < 3:
        return pts
    keep = [False] * len(pts)
    keep[0] = keep[-1] = True
    stack = [(0, len(pts) - 1)]
    while stack:
        a, b = stack.pop()
        (x1, y1), (x2, y2) = pts[a], pts[b]
        dx, dy = x2 - x1, y2 - y1
        n = (dx * dx + dy * dy) ** 0.5
        best, at = -1.0, -1
        for i in range(a + 1, b):
            x, y = pts[i]
            d = abs(dy * x - dx * y + x2 * y1 - y2 * x1) / n if n else ((x - x1) ** 2 + (y - y1) ** 2) ** 0.5
            if d > best:
                best, at = d, i
        if at > 0 and best > tol:
            keep[at] = True
            stack += [(a, at), (at, b)]
    return [p for p, k in zip(pts, keep) if k]


def shrink(path, budget=BUDGET):
    """Simplifies a map file in place until it fits the budget. Islets too small to see at that detail are dropped,
    but every region keeps its largest piece (at least a triangle), so no region disappears. Returns the new size."""
    size = os.path.getsize(path)
    if size <= budget:
        return size
    data = json.load(open(path, encoding="utf-8"))
    orig = {k: [[[list(p) for p in ring] for ring in poly] for poly in r["polys"]] for k, r in data["regions"].items()}
    def area(ring):
        return abs(sum(x1 * y2 - x2 * y1 for (x1, y1), (x2, y2) in zip(ring, ring[1:]))) / 2

    tol = 0.005
    while size > budget and tol < 1:
        for k, r in data["regions"].items():
            new = []
            biggest = max(orig[k], key=lambda poly: area(poly[0]))
            for poly in orig[k]:
                if poly is not biggest and area(poly[0]) < 4 * tol * tol:
                    continue                          # an islet too small to see at this detail

                rings = []
                for ring in poly:
                    s = _dp(ring, tol)
                    if len(s) < 4:                    # tiny island: keep a triangle of it
                        s = [ring[0], ring[len(ring) // 3], ring[2 * len(ring) // 3], ring[0]]
                    rings.append([[round(x, 3), round(y, 3)] for x, y in s])
                new.append(rings)
            r["polys"] = new
        blob = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        size = len(blob.encode("utf-8"))
        tol *= 1.6
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(blob)
    return size


def framed(poly, boxes):
    """Whether a polygon lies inside one of the frames."""
    return any(all(w <= x <= e and s <= y <= n for x, y in poly[0]) for w, s, e, n in boxes)


def island_feature(ne_all, boxes):
    """The polygons of any Natural Earth country that lie inside the given frames, as one MultiPolygon feature."""
    polys = []
    for f in ne_all:
        g = f.get("geometry") or {}
        parts = g.get("coordinates", []) if g.get("type") == "MultiPolygon" else [g.get("coordinates")] if g.get("type") == "Polygon" else []
        polys += [p for p in parts if p and framed(p, boxes)]
    return {"type": "Feature", "properties": {}, "geometry": {"type": "MultiPolygon", "coordinates": polys}} if polys else None


class TwoUnits(Exception):
    """Two units of one country have the same name: which of them is right cannot be known here."""


def right_name(iso2, name, polys):
    """The name of a unit, corrected when CORRECTIONS has it and its point lies in this unit."""
    right, _why, at = CORRECTIONS.get(iso2, {}).get(name, (name, "", None))
    return right if at and any(region_aliases._inside(*at, poly) for poly in polys) else name


def take_apart(iso2, regions):
    """The parts that the source draws under another region's name (PARTS) go to their own. Returns the names of those regions."""
    given = []
    for key, places in PARTS.get(iso2, {}).items():
        for name, frame in places.items() if key in regions else ():
            polys = regions[key]["polys"]
            if parts := [poly for poly in polys if framed(poly, [frame])]:
                regions[key]["polys"] = [poly for poly in polys if poly not in parts]
                regions.setdefault(norm(name), {"name": name, "polys": []})["polys"] += parts
                given.append(name)
    return given


def regions_from(features, name_keys, step, iso2=""):
    """({key: region}, the names that were corrected). TwoUnits: two units of one name that ONE_REGION does not have."""
    regions, corrected, one = {}, [], ONE_REGION.get(iso2, {})
    for f in features:
        props = f.get("properties") or {}
        nm = next((props.get(k) for k in name_keys if props.get(k)), None) or "?"
        polys = compact(f.get("geometry"), step)
        if polys:
            right = right_name(iso2, nm, polys)
            if right != nm:
                corrected.append(right)
            key = next((region for region, city in one.items() if city == norm(right)), norm(right))
            if key in regions and key not in one:
                raise TwoUnits(f"two units are named {right}: not put together, this country's map is not written")
            regions.setdefault(key, {"name": right, "polys": []})["polys"] += polys
    return regions, sorted(corrected + take_apart(iso2, regions))


def build(task):
    iso2, iso3, name, gb1, gb0, ne_feat = task
    kind, src, lic, regions = None, "", "", {}
    try:
        if gb1:
            g = get_json(gb1["simplifiedGeometryGeoJSON"])
            regions, corrected = regions_from(g.get("features", []), ("shapeName", "shapeISO"), 2, iso2)
            kind, lic = "regions", gb1.get("boundaryLicense", "")
            src = f"geoBoundaries gbOpen ADM1 (simplified), {lic or 'open licence'}, https://www.geoboundaries.org"
            if corrected:
                src += f"; names corrected by Looking Glass: {', '.join(corrected)}"
        if not regions and gb0:
            g = get_json(gb0["simplifiedGeometryGeoJSON"])
            regions = {norm(name): {"name": name, "polys": [p for f in g.get("features", []) for p in compact(f.get("geometry"), 2)]}}
            kind, lic = "whole", gb0.get("boundaryLicense", "")
            src = f"geoBoundaries gbOpen ADM0 (simplified), {lic or 'open licence'}, https://www.geoboundaries.org"
        if not (regions and any(r["polys"] for r in regions.values())) and ne_feat:
            regions = {norm(name): {"name": name, "polys": compact(ne_feat.get("geometry"), 3 if iso2 not in ISLANDS else 1)}}
            kind, lic = "whole", "Public domain"
            src = "Natural Earth 1:10m admin 0 (public domain), https://www.naturalearthdata.com"
    except TwoUnits as e:
        return iso2, None, str(e)
    except Exception as e:  # noqa: BLE001  (one country's download fails: listed without a map, reported)
        return iso2, None, f"download failed: {type(e).__name__}: {e}"[:200]
    regions = {k: v for k, v in regions.items() if v["polys"]}
    if not regions:
        return iso2, None, "no boundaries in any source"
    bbox = unwrap(regions)
    data = {"iso2": iso2, "iso3": iso3, "country": name, "bbox": bbox, "kind": kind, "source": src, "regions": regions}
    if kind == "whole":
        data["whole"] = True                   # one area: every record of the country lands on it
    p = os.path.join(OUT, f"{iso2}.json")
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(data, fh, separators=(",", ":"), ensure_ascii=False)
    return iso2, {"iso2": iso2, "iso3": iso3, "country": name, "regions": len(regions) if kind == "regions" else 0,
                  "kind": kind, "bbox": bbox, "bytes": os.path.getsize(p), "licence": lic}, None


def main(argv):
    global OUT
    if "--out" in argv:
        i = argv.index("--out"); OUT = argv[i + 1]; argv = argv[:i] + argv[i + 2:]
    if "--shrink-only" in argv:                 # simplify the maps already in OUT, nothing downloaded
        idx_path = os.path.join(OUT, "index.json")
        index = json.load(open(idx_path, encoding="utf-8"))
        apart = shrink_all(sorted(index["countries"]), index)
        json.dump(index, open(idx_path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
        record_rebuilt(["index.json"] + [f"{c}.json" for c in index["countries"]
                                         if os.path.exists(os.path.join(OUT, f"{c}.json"))])
        return 1 if apart else 0
    want = {a.upper() for a in argv}
    os.makedirs(OUT, exist_ok=True)
    iso = json.load(open(ISO_1, encoding="utf-8"))["3166-1"]
    countries = [(r["alpha_2"], r["alpha_3"], r.get("common_name") or r["name"]) for r in iso]
    countries.append(("XK", "XKX", "Kosovo"))
    gb1 = {x["boundaryISO"]: x for x in get_json(GB_API.format(level="ADM1"))}
    gb0 = {x["boundaryISO"]: x for x in get_json(GB_API.format(level="ADM0"))}
    ne = {}
    need_ne = [c for c in countries if c[1] not in gb1 and c[1] not in gb0 and (not want or c[0] in want)]
    if need_ne:
        ne_all = get_json(NE_URL, timeout=600).get("features", [])
        for f in ne_all:
            p = f.get("properties") or {}
            for k in ("ISO_A3", "ADM0_A3", "ISO_A3_EH", "SOV_A3"):
                v = p.get(k)
                if v and v != "-99":
                    ne.setdefault(v, f)
        for i2, i3, _nm in countries:          # islands drawn inside another country's outline
            if i2 in ISLANDS and i3 not in gb1 and i3 not in gb0:
                feat = island_feature(ne_all, ISLANDS[i2])
                if feat:
                    ne[i3] = feat
    tasks = [(i2, i3, nm, gb1.get(i3), gb0.get(i3), ne.get(i3)) for i2, i3, nm in countries if not want or i2 in want]
    idx_path = os.path.join(OUT, "index.json")
    index = json.load(open(idx_path)) if os.path.exists(idx_path) and want else {"countries": {}}
    failed = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        for iso2, info, err in pool.map(build, tasks):
            if info:
                index["countries"][iso2] = info
            else:
                failed.append((iso2, err))
    for i2, i3, nm in countries:             # every country is listed, with its continent, even without a map
        gb = gb1.get(i3) or gb0.get(i3)
        neprops = (ne.get(i3) or {}).get("properties") or {}
        e = index["countries"].setdefault(i2, {"iso2": i2, "iso3": i3, "country": nm, "regions": 0, "kind": None,
                                               "bbox": None, "bytes": 0, "licence": ""})
        e["continent"] = continent_of(gb, i2) or NE_CONT.get(neprops.get("CONTINENT"), neprops.get("CONTINENT") or "")
        if e["continent"] not in CONTINENTS:
            e["continent"] = FIXED_CONT.get(i2, "Oceania" if neprops.get("REGION_UN") == "Oceania" else "Africa")
        e["names"] = sorted({nm.upper(), ascii_name(nm).upper()} - {""})   # the spellings that mean "the whole country"
    index["source"] = ("geoBoundaries gbOpen (ADM1 regions, or the ADM0 outline), https://www.geoboundaries.org, each "
                       "country under its own open licence (listed per country); Natural Earth (public domain) where "
                       "geoBoundaries has nothing")
    index["continents"] = list(CONTINENTS)
    json.dump(index, open(idx_path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    have = [c for c in index["countries"].values() if c.get("kind")]
    print(f"{len(index['countries'])} countries listed: {sum(c['kind'] == 'regions' for c in have)} with regions, "
          f"{sum(c['kind'] == 'whole' for c in have)} as one area, {len(index['countries']) - len(have)} without a map")
    for iso2, err in failed:
        print(f"  {iso2}: {err}")
    total = sum(c.get("bytes", 0) for c in have)
    print(f"total {total / 1e6:.1f} MB")
    # names, ISO codes, aliases and label points so the reports' region names land on the right regions
    region_aliases.D = OUT
    all_iso = json.load(open(region_aliases.ISO_FILE, encoding="utf-8"))["3166-2"]
    for iso2, *_ in tasks:
        p = os.path.join(OUT, f"{iso2}.json")
        if os.path.exists(p) and index["countries"].get(iso2, {}).get("kind") == "regions":
            try:
                region_aliases.process(p, all_iso)
            except Exception as e:  # noqa: BLE001
                print(f"  {iso2}: aliases not added ({type(e).__name__}: {e})")
    apart = shrink_all([iso2 for iso2, *_ in tasks], index)
    json.dump(index, open(idx_path, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    record_rebuilt(["index.json"] + [f"{iso2}.json" for iso2, *_ in tasks if os.path.exists(os.path.join(OUT, f"{iso2}.json"))])
    return 1 if failed or apart else 0


def record_rebuilt(names, tool="fetch_world_boundaries"):
    """After writing: the SHA-256 of each map written (file names in OUT) into the platform's local record
    (.local_fingerprints, deploy/stale_files.py), so the daily code check accepts them, and into the audit log. Only
    when OUT is the platform's own static/data/adm1. Returns the number of files newly recorded."""
    import importlib.util
    platform = os.path.dirname(HERE)
    spec = importlib.util.spec_from_file_location("lg_stale_files_maps", os.path.join(platform, "deploy", "stale_files.py"))
    sf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sf)
    return sf.record_tool_run(platform, OUT, names, tool)


def twin_names(path):
    """The names that two regions of one map have: which of them is right cannot be known here."""
    data = json.load(open(path, encoding="utf-8"))
    names = [norm(r.get("name")) for r in data["regions"].values()]
    return sorted({n for n in names if names.count(n) > 1})


def shrink_all(codes, index):
    """Large maps simplified to the budget; the index keeps the new sizes. Returns the countries with two regions of one
    name: somebody has to look at them."""
    apart = []
    for iso2 in codes:
        p = os.path.join(OUT, f"{iso2}.json")
        if os.path.exists(p):
            two = twin_names(p)
            if two:
                apart.append(iso2)
                print(f"  {iso2}: two regions of one name, not put together: {', '.join(two)}")
            before = os.path.getsize(p)
            after = shrink(p)
            if iso2 in index["countries"]:
                index["countries"][iso2]["bytes"] = after
            if after < before:
                print(f"  {iso2}: simplified {before // 1024} KB to {after // 1024} KB")
    have = [c for c in index["countries"].values() if c.get("kind")]
    print(f"total after simplifying {sum(c.get('bytes', 0) for c in have) / 1e6:.1f} MB")
    return apart


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
