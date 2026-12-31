#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The units of the region maps (static/data/adm1), made by manage/fetch_world_boundaries.py:
1. the maker: a name the source has wrong is corrected only while the source has it wrong; two units of one name are refused;
2. Argentina as shipped: a known point of each province lies in that province; Brazil, South Africa and Indonesia: the names and
   codes corrected, a misspelt name kept as an alias;
3. every shipped map: signs that a unit is missing, doubled or misspelt. The signs of tests/region_map_signs.json are known; a
   new one is red until it stands there; tests/region_map_sources.json: towns that show where a unit lies. Its "read" says what
   it was, with the page and the date, "fault" what is wrong beside the signs, "named" the region whose own name says that fault;
   "older": the signs that only the older list of Ubuntu 24.04 (iso-codes 4.16) shows, by its spelling of a name: with that list
   they must be there, with a newer one they are new;
   which of them keep a country off the outlines (reference/region_outlines.json): region_map_holds.py.
Run: .venv/bin/python -B tests/check_region_map_units.py [--signs]     --signs: prints region_map_signs.json as the maps are now"""
import collections
import difflib
import glob
import hashlib
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "manage"), os.path.join(ROOT, "tests")]
import fetch_world_boundaries as FW  # noqa: E402
import region_aliases as RA  # noqa: E402
from region_map_holds import holds_back  # noqa: E402

ADM1, KNOWN = os.path.join(ROOT, "static", "data", "adm1"), os.path.join(ROOT, "tests", "region_map_signs.json")
GRID = 160                       # cells across a map, to find an area that no region covers
SHARED = 10                      # points two parts of a region have in common: a border, not two islets that touch
fails = []


def ok(label, cond, info=""):
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def holders(regions, at):
    return {key for key, r in regions.items() if any(RA._inside(*at, poly) for poly in r["polys"])}


# ---- the signs of one map
def area(ring):
    return abs(sum(x1 * y2 - x2 * y1 for (x1, y1), (x2, y2) in zip(ring, ring[1:]))) / 2


def covered(polys, west, south, wide, high):
    """The cells (row, column) whose middle line lies in one of the parts; rows and columns from 1."""
    cells = set()
    for poly in polys:
        for row in range(GRID):
            y = south + (row + .5) * high
            cuts = sorted(x1 + (y - y1) * (x2 - x1) / (y2 - y1) for ring in poly for (x1, y1), (x2, y2) in zip(ring, ring[1:]) if (y1 > y) != (y2 > y))
            for a, b in zip(cuts[::2], cuts[1::2]):
                cells |= {(row + 1, column + 1) for column in range(max(0, int((a - west) / wide)), min(GRID, int((b - west) / wide) + 1))}
    return cells


def spread(start, taken):
    """The free cells that hang together with start."""
    seen, todo = {start}, [start]
    while todo:
        row, column = todo.pop()
        for cell in ((row + 1, column), (row - 1, column), (row, column + 1), (row, column - 1)):
            if cell not in seen and cell not in taken and 0 <= cell[0] <= GRID + 1 and 0 <= cell[1] <= GRID + 1:
                seen.add(cell)
                todo.append(cell)
    return seen


def gaps(regions, least):
    """The middles of the areas inside the country that no region covers, of at least this size: lakes, or a missing unit."""
    polys = [poly for r in regions.values() for poly in r["polys"]]
    points = [p for poly in polys for p in poly[0]]
    west, south = min(p[0] for p in points), min(p[1] for p in points)
    wide, high = (max(p[0] for p in points) - west) / GRID or 1, (max(p[1] for p in points) - south) / GRID or 1
    taken, found = covered(polys, west, south, wide, high), []
    done = spread((0, 0), taken)
    for cell in ((row, column) for row in range(1, GRID + 1) for column in range(1, GRID + 1)):
        if cell not in taken and cell not in done:
            part = spread(cell, taken)
            done |= part
            if len(part) * wide * high > least:
                found.append((round(west + (sum(c[1] for c in part) / len(part) - .5) * wide, 1), round(south + (sum(c[0] for c in part) / len(part) - .5) * high, 1)))
    return found


def signs(shape, iso):
    """What a map shows that a missing, doubled or misspelt unit would show too. iso: the entries of ISO 3166-2, or None."""
    regions, out, names, codes = shape["regions"], [], collections.defaultdict(list), collections.defaultdict(list)
    size = {key: sum(area(poly[0]) for poly in r["polys"]) for key, r in regions.items()}
    middle = sorted(size.values())[len(size) // 2]
    ours = {RA.norm(n) for n in FW.CORRECTIONS.get(shape["iso2"], {})}       # a misspelling we corrected and keep as an alias is no sign
    for key, r in regions.items():
        names[RA.norm(r["name"])].append(key)
        for code in r.get("iso") or ():
            codes[code].append(key)
        parts = sorted((area(poly[0]) for poly in r["polys"]), reverse=True)
        if len(parts) > 1 and parts[1] >= .25 * parts[0] and parts[1] > .1 * middle:
            out.append(f"large separate parts: {key}")
        points = [{tuple(p) for ring in poly for p in ring} for poly in r["polys"]]
        if any(len(a & b) >= SHARED for n, a in enumerate(points) for b in points[n + 1:]):
            out.append(f"parts with a border between them: {key}")           # two units of the source under one name
        near = [a for a in r.get("aliases") or () if a not in ours and RA.flat(a) != RA.flat(r["name"]) and difflib.SequenceMatcher(None, RA.flat(a), RA.flat(r["name"])).ratio() >= .84]
        if near and RA.flat(key) == RA.flat(r["name"]):
            out.append(f"spelling: {r['name']} beside {', '.join(sorted(near))}")
    out += [f"one name twice: {', '.join(sorted(keys))}" for keys in names.values() if len(keys) > 1]
    out += [f"one ISO code twice: {code}, {', '.join(sorted(keys))}" for code, keys in codes.items() if len(keys) > 1]
    out += [f"no region here: {x}, {y}" for x, y in gaps(regions, .15 * middle)]
    if iso:
        top = [e for e in RA.iso_entries(shape["iso2"], iso) if not e.get("parent")]
        there = {a for key, r in regions.items() for a in (key, *(r.get("aliases") or ()))}
        missing = sorted(e["name"] for e in top if e["code"] not in codes and RA.norm(e["name"]) not in there)
        if missing and len(regions) < len(top):
            out.append(f"{len(regions)} regions, {len(top)} in ISO 3166-2, not found: {', '.join(missing[:12])}{' ...' if len(missing) > 12 else ''}")
    return sorted(out)


def all_signs(iso):
    found = {}
    for path in sorted(glob.glob(os.path.join(ADM1, "[A-Z][A-Z].json"))):
        shape = load(path)
        if not shape.get("whole") and (seen := signs(shape, iso)):
            found[shape["iso2"]] = seen
    return found


ISO = load(RA.ISO_FILE)["3166-2"] if os.path.exists(RA.ISO_FILE) else None
if "--signs" in sys.argv:
    before = load(KNOWN) if os.path.exists(KNOWN) else {}
    seen = all_signs(ISO)
    kept = {iso2 for iso2, x in before.items() if x.get("fault")}
    print(json.dumps({iso2: {"read": "", **before.get(iso2, {}), "signs": seen.get(iso2, [])} for iso2 in sorted(kept | set(seen))}, indent=1, ensure_ascii=False))
    sys.exit(0)


print("1. the maker")


def unit(name, west, south, east, north):
    return {"properties": {"shapeName": name}, "geometry": {"type": "Polygon", "coordinates": [[[west, south], [east, south], [east, north], [west, north], [west, south]]]}}


def made(features, iso2="AR"):
    return FW.regions_from(features, ("shapeName", "shapeISO"), 2, iso2)


def refused(features, iso2="AR"):
    try:
        made(features, iso2)
    except FW.TwoUnits as exc:
        return str(exc)
    return ""


SOUTH, NORTH, RIOJA = (-63, -41, -57, -34), (-61, -34, -58, -30), (-69, -32, -66, -28)
regions, corrected = made([unit("Entre Rios", *SOUTH), unit("Buenos Aires", *NORTH), unit("La Roja", *RIOJA)])
ok("two names exchanged and one misspelt: each unit gets its own", {k: r["name"] for k, r in regions.items()} == {"BUENOS AIRES": "Buenos Aires", "ENTRE RIOS": "Entre Ríos", "LA RIOJA": "La Rioja"}
   and holders(regions, (-60, -38)) == {"BUENOS AIRES"} and holders(regions, (-59.5, -32)) == {"ENTRE RIOS"} and len(corrected) == 3, (list(regions), corrected))
regions, corrected = made([unit("Entre Ríos", *NORTH), unit("Buenos Aires", *SOUTH), unit("La Rioja", *RIOJA)])
ok("a source that is right: nothing is corrected", not corrected and holders(regions, (-60, -38)) == {"BUENOS AIRES"} and holders(regions, (-59.5, -32)) == {"ENTRE RIOS"}, corrected)
regions, corrected = made([unit("Entre Rios", *NORTH), unit("Buenos Aires", *SOUTH)])
ok("...nor when only the accent is missing", not corrected and holders(regions, (-59.5, -32)) == {"ENTRE RIOS"}, corrected)
regions, corrected = made([unit("Entre Rios", *SOUTH)], "UY")
ok("the same name in another country stays", not corrected and list(regions) == ["ENTRE RIOS"], corrected)
for iso2, bad in ((iso2, bad) for iso2, table in FW.CORRECTIONS.items() for bad in table):
    right, _why, (x, y) = FW.CORRECTIONS[iso2][bad]
    ok(f"{bad}: {right}, with the word on it", made([unit(bad, x - 1, y - 1, x + 1, y + 1)], iso2)[1] == [right])
    ok("...only while its point lies in it", made([unit(bad, x + 2, y + 2, x + 3, y + 3)], iso2)[1] == [])
regions, corrected = made([unit("Az Zahirah", 55, 21, 57, 25), unit("Dhofar", 52, 16, 55, 19)], "OM")
ok("Oman: a source that draws nothing of another region as Az Zahirah stays as it is", not corrected and list(regions) == ["AZ ZAHIRAH", "DHOFAR"], (list(regions), corrected))
several = unit("Az Zahirah", 55, 21, 57, 25)
several["geometry"] = {"type": "MultiPolygon", "coordinates": [unit("", *box)["geometry"]["coordinates"] for box in ((55, 21, 57, 25), (56.1, 25.6, 56.5, 26.4), (58.6, 20.2, 58.9, 20.7), (55.9, 17.45, 56.1, 17.55))]}
regions, corrected = made([several, unit("Dhofar", 52, 16, 55, 19)], "OM")
ok("...what it draws of Musandam, Ash Sharqiyah and Dhofar as Az Zahirah goes to each of them", {k: len(r["polys"]) for k, r in regions.items()} == {"AZ ZAHIRAH": 1, "DHOFAR": 2, "MUSANDAM": 1, "ASH SHARQIYAH": 1}
   and corrected == ["Ash Sharqiyah", "Dhofar", "Musandam"], ({k: len(r["polys"]) for k, r in regions.items()}, corrected))
several = unit("Mazandaran", 50.4, 35.8, 53.86, 36.95)
several["geometry"] = {"type": "MultiPolygon", "coordinates": [unit("", *box)["geometry"]["coordinates"] for box in ((50.4, 35.8, 53.86, 36.95), (53.87, 36.65, 54.06, 36.82))]}
regions, corrected = made([several, unit("Golestan", 54.06, 36.5, 56.3, 38.1)], "IR")
ok("Iran: the county of Bandar-e Gaz, drawn as Mazandaran, goes to Golestan", {k: len(r["polys"]) for k, r in regions.items()} == {"MAZANDARAN": 1, "GOLESTAN": 2}
   and holders(regions, (53.948, 36.774)) == {"GOLESTAN"} and corrected == ["Golestan"], ({k: len(r["polys"]) for k, r in regions.items()}, corrected))
city, county = unit("Tashkent", 69.1, 41.2, 69.4, 41.4), unit("Tashkent Region", 68.6, 40.2, 69.1, 42.3)
ok("a city and its region of one name, which a report cannot tell apart: one region where ONE_REGION says so, else refused",
   [len(r["polys"]) for r in made([city, county], "UZ")[0].values()] == [2] and bool(refused([city, county], "KG")))
around, zagreb = unit("Zagreb", 15.3, 45.5, 15.9, 46.0), unit("City of Zagreb", 15.9, 45.6, 16.2, 45.9)
ok("...a city that the source writes with an addition, too, whichever comes first; in another country it is a unit of its own",
   [[(k, len(r["polys"])) for k, r in made(some, "HR")[0].items()] for some in ([around, zagreb], [zagreb, around])] == [[("ZAGREB", 2)]] * 2 and len(made([around, zagreb], "KG")[0]) == 2)
ok("two units of one name are refused, and the name is said", "La Rioja" in refused([unit("La Rioja", *RIOJA), unit("La Rioja province", 0, 0, 1, 1)]), refused([unit("La Rioja", *RIOJA), unit("La Rioja", 0, 0, 1, 1)]))
ok("...a correction that makes two of them, too", bool(refused([unit("La Roja", *RIOJA), unit("La Rioja", 0, 0, 1, 1)])))
CITY, COUNTY = unit("Jelgavas", 23.6, 56.6, 23.8, 56.7), unit("Jelgavas", 23.8, 56.3, 24.1, 56.9)
regions, corrected = made([CITY, COUNTY], "LV")
ok("Latvia's city and the county around it, listed under one name: two regions, the city under its own", list(regions) == ["JELGAVA", "JELGAVAS"] and corrected == ["Jelgava"], (list(regions), corrected))
answers, real_json, real_out = {"swapped": [unit("Entre Rios", *SOUTH), unit("Buenos Aires", *NORTH)], "twice": [unit("Salta", *SOUTH), unit("Salta", *NORTH)]}, FW.get_json, FW.OUT
with tempfile.TemporaryDirectory(prefix="lg-map-units-") as tmp:
    FW.OUT, FW.get_json = tmp, lambda url, timeout=0: {"features": answers[url]}
    got = {url: FW.build(("AR", "ARG", "Argentina", {"simplifiedGeometryGeoJSON": url, "boundaryLicense": "a licence"}, None, None)) for url in ("swapped", "twice")}
    source = load(os.path.join(tmp, "AR.json"))["source"]
    ok("the map says that names were corrected, and which", got["swapped"][2] is None and source.endswith("names corrected by Looking Glass: Buenos Aires, Entre Ríos"), source)
    ok("two units of one name: that country's map is not written, the one there stays", got["twice"][1] is None and "Salta" in got["twice"][2] and set(load(os.path.join(tmp, "AR.json"))["regions"]) == {"BUENOS AIRES", "ENTRE RIOS"}, got["twice"])
    path = os.path.join(tmp, "LV.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"iso2": "LV", "regions": {k: {"name": n, "polys": []} for k, n in (("A", "Jelgavas"), ("B", "Jelgavas"), ("C", "Ogre"))}}, f)
    ok("two regions that got one name later are named, none is put together", FW.twin_names(path) == ["JELGAVAS"] and set(load(path)["regions"]) == {"A", "B", "C"}, FW.twin_names(path))
FW.OUT, FW.get_json = real_out, real_json

print("2. Argentina as shipped")
# the middle of each province: apis.datos.gob.ar/georef/api/provincias (Argentina's government, data of its mapping institute IGN), read
# 2026-12-29. Tierra del Fuego's middle there lies in Antarctica and Salta's in
# Jujuy, which Salta surrounds: the towns of Rio Grande and Salta instead (.../localidades?provincia=94 and 66).
PROVINCES = {"NEUQUEN": (-70.1199, -38.6420), "SAN LUIS": (-66.0252, -33.7611), "SANTA FE": (-60.9507, -30.7088), "LA RIOJA": (-67.1818, -29.6849), "CATAMARCA": (-66.9479, -27.3360),
             "TUCUMAN": (-65.3648, -26.9483), "CHACO": (-60.7651, -26.3870), "FORMOSA": (-59.9322, -24.8951), "SANTA CRUZ": (-69.9558, -48.8155), "CHUBUT": (-68.5267, -43.7886), "MENDOZA": (-68.5829, -34.6304),
             "ENTRE RIOS": (-59.2013, -32.0589), "SAN JUAN": (-68.8882, -30.8657), "JUJUY": (-65.7644, -23.3200), "SANTIAGO DEL ESTERO": (-63.2526, -27.7834), "RIO NEGRO": (-67.2297, -40.4051),
             "CORRIENTES": (-57.8011, -28.7742), "MISIONES": (-54.6516, -26.8753), "SALTA": (-65.4103, -24.7893), "CORDOBA": (-63.8020, -32.1448), "BUENOS AIRES": (-60.5585, -36.6774), "LA PAMPA": (-65.4476, -37.1351),
             "TIERRA DEL FUEGO": (-67.6963, -53.7863)}
CAPITAL = (-58.4459, -34.6144)
argentina = load(os.path.join(ADM1, "AR.json"))
wrong = {key: holders(argentina["regions"], at) for key, at in PROVINCES.items() if holders(argentina["regions"], at) != {key}}
ok("23 regions; the known point of 23 provinces lies in its own", len(argentina["regions"]) == 23 and not wrong, wrong)
ok("the capital: its point lies in no other region (the source draws the capital too far west: a known fault)", holders(argentina["regions"], CAPITAL) <= {"BUENOS AIRES"}, holders(argentina["regions"], CAPITAL))
ok("written as they are: Entre Ríos, La Rioja", (argentina["regions"].get("ENTRE RIOS") or {}).get("name") == "Entre Ríos" and (argentina["regions"].get("LA RIOJA") or {}).get("name") == "La Rioja")
ok("the map says that names were corrected", "names corrected by Looking Glass" in argentina["source"], argentina["source"])

REPORTED = {"IT": {"NORD-OVEST": "Lombardy", "NORD-EST": "Veneto", "CENTRO": "Lazio", "SUD": "Campania", "ISOLE": "Sardinia"},
            "BE": {"BRUSSELS HOOFDSTEDELIJK": "Brussels Capital", "VLAAMS GEWEST": "Flanders", "WALLONNE GEWEST": "Wallonia"},
            "SE": {"STOCKHOLMS LAN": "Stockholm", "VASTRA GOTALANDS LAN": "Västra Götaland", "HALLANDS LAN": "Halland", "DALARNAS LAN": "Dalarna"},
            "DK": {"MIDTJYLLAND": "Central Jutland", "SJLLAND": "Zealand", "SYDDANMARK": "Southern Denmark", "HOVEDSTADEN": "Capital Region of Denmark", "NORDJYLLAND": "North Denmark Region"},
            "DE": {"HESSEN": "Hesse", "BAYERN": "Bavaria", "SACHSEN": "Saxony", "SACHSEN-ANHALT": "Saxony-Anhalt", "THURINGEN": "Thuringia"}, "AT": {"WIEN": "Vienna", "KARNTEN": "Carinthia", "TIROL": "Tyrol"},
            "FI": {"NORTHERN SAVONIA": "North Savo", "FINLAND PROPER": "Varsinais-Suomi", "OSTROBOTHNIA": "Österbotten"}, "FR": {"BRETAGNE": "Brittany", "CORSE": "Corsica"},
            "CZ": {"HLAVNI MESTO PRAHA": "Prague", "PLZENSKY KRAJ": "Plzeň Region", "KRAJ VYSOCINA": "Vysočina"}, "GR": {"EGEAN": "South Aegean", "MACEDONIA-THRACE": "Central Macedonia"},
            "RS": {"BOR": "Borski okrug", "SYRMIA": "Srem", "NORTH BACKA": "Severnobački"}, "NO": {"TRNDELAG": "Trondelag"}, "IQ": {"ERBIL": "Arbīl"},
            "RU": {"SAINT PETERSBURG": "St. Petersburg", "TULA OBLAST": "Tula", "KEMEROVO OBLAST": "Kuzbass", "MOSCOW": "Moscow", "MOSCOW OBLAST": "Moscow Oblast"}, "SA": {"RIYADH": "Ar-Riyāḑ", "MAKKAH": "Mecca Region"},
            "CL": {"REGIA3N DE VALPARAASO": "Valparaíso", "REGIA3N DE LA ARAUCANAA": "Araucanía", "REGIA3N DEL MAULE": "Maule"}}
shipped = {iso2: load(os.path.join(ADM1, f"{iso2}.json")) for iso2 in {*FW.CORRECTIONS, *RA.CODES, "ME", "MC", "IR", "SC", *REPORTED, *FW.ONE_REGION}}
ok("Brazil and South Africa: Rio de Janeiro, Rio Grande do Norte and Northern Cape under their right names",
   {"RIO DE JANEIRO", "RIO GRANDE DO NORTE"} <= set(shipped["BR"]["regions"]) and "NORTHERN CAPE" in shipped["ZA"]["regions"], (sorted(shipped["BR"]["regions"]), sorted(shipped["ZA"]["regions"])))
for iso2, table in FW.CORRECTIONS.items():
    there, line = shipped[iso2]["regions"], "names corrected by Looking Glass: " + ", ".join(sorted(right for right, _why, _at in table.values()))
    ok(f"{iso2}: each corrected name is there, its point lies in it", all((there.get(RA.norm(right)) or {}).get("name") == RA.RENAME.get(iso2, {}).get(right, right) and holders(there, at) == {RA.norm(right)} for right, _why, at in table.values()), sorted(there))
    ok("...a name the map no longer has is an alias of the right one", all(RA.norm(bad) in there or RA.norm(bad) in there.get(RA.norm(right), {}).get("aliases", ()) for bad, (right, _why, _at) in table.items()))
    ok("...and the map says which names were corrected", shipped[iso2]["source"].endswith(line), shipped[iso2]["source"])
ok("Ahal and Guangdong under their right names; the cities of Jelgava and Rēzekne apart from their counties",
   "AHAL" in shipped["TM"]["regions"] and "GUANGDONG" in shipped["CN"]["regions"] and {"JELGAVA", "JELGAVAS", "REZEKNE", "REZEKNES"} <= set(shipped["LV"]["regions"]))
ok("Monaco is not named after one of its quarters", [r["name"] for r in shipped["MC"]["regions"].values()] == ["Monaco"], shipped["MC"]["regions"].keys())
wrong = {f"{iso2} {name}": code for iso2, table in RA.CODES.items() for name, code in table.items() if [r["iso"] for r in shipped[iso2]["regions"].values() if r["name"] == name] != [[code]]}
ok("every region whose code we say ourselves is on its map with that code alone", not wrong, wrong)


def found(iso2, name):
    """The regions of a shipped map that have this name of a report as their key or an alias."""
    return [key for key, r in shipped[iso2]["regions"].items() if RA.norm(name) in (key, *r["aliases"])]


NAMES = {("ME", "Budva"): "BUDVA MUNICIPALITY", ("PA", "Chiriquí"): "PROVINCIA DE CHIRIQUI", ("PA", "Guna Yala"): "COMARCA GUNA YALA", ("KZ", "Shyghys Qazaqstan oblysy"): "EAST KAZAKHSTAN",
         ("KP", "Hamkyeongnamto"): "SOUTH HAMGYONG", ("UZ", "Buxoro"): "BUKHARA", ("OM", "Masqaţ"): "MUSCAT", ("OM", "Shamāl al Bāţinah"): "AL BATINAH", ("MG", "Antsiranana"): "DIANA", ("LV", "Rēzekne"): "REZEKNE"}
wrong = {place: found(*place) for place, key in NAMES.items() if found(*place) != [key]}
ok("names of ISO 3166-2 that nothing found, or a wrong region, lead to their region", not wrong, wrong)
ok("Seychelles: Grand Anse alone, a district on Mahé and one on Praslin, leads to neither; each full name leads to its own",
   not found("SC", "Grand Anse") and not found("SC", "Grand'Anse") and [found("SC", f"Grand Anse {island}") for island in ("Mahé", "Praslin")] == [["GRAND ANSE MAHE"], ["GRAND ANSE PRASLIN"]], found("SC", "Grand Anse"))
wrong = {f"{iso2} {name}": found(iso2, name) for iso2, table in REPORTED.items() for key, name in table.items() if found(iso2, name) != [key]}
ok(f"{len(REPORTED)} countries, Italy and Germany among them: a name in English or in a language of the country leads to the region that is or holds it", not wrong, wrong)
wrong = {f"{iso2} {r['name']}": found(iso2, r["name"]) for iso2 in REPORTED for key, r in shipped[iso2]["regions"].items() if found(iso2, r["name"]) != [key]}
ok("...and the map's own name still leads there (Wien and Vienna)", not wrong, wrong)
ok("...one that can mean two regions, Altai, leads to neither", not found("RU", "Altai"), found("RU", "Altai"))
TOWNS = load(os.path.join(ROOT, "tests", "region_map_sources.json"))["towns"]
wrong = [f"{t['country']} {t['town']}: {sorted(got)}" for t in TOWNS if (got := holders(shipped[t["country"]]["regions"], t["at"])) != {t["region"]}]
ok(f"{len(TOWNS)} towns, each with the page it was read on: every one lies in the drawn region that we say", not wrong, wrong)
wrong = [f"{t['country']} {t['unit']}: {got}" for t in TOWNS if (got := found(t["country"], t["unit"])) != [t["region"]]]
ok("...and the name of its unit leads to that region alone", not wrong, wrong)
both = {(iso2, RA.norm(name)): name for iso2, table in RA.RENAME.items() for name in table.values() if " with " in name}
shown = {(t["country"], RA.norm(shipped[t["country"]]["regions"].get(t["region"], {}).get("name", ""))) for t in TOWNS}
ok(f"...{len(both)} regions are named after two units, and a town shows each of them", both.keys() <= shown, sorted(set(both.values()) - {both[k] for k in shown & both.keys()}))
ok("Naso Tjër Di, which has no town with a point: on Bocas del Toro, as its page says", found("PA", "Naso Tjër Di") == ["PROVINCIA DE BOCAS DEL TORO"], found("PA", "Naso Tjër Di"))
ok("Sanaa and the governorate around it, Musandam and Az Zahirah: regions of their own", {"SANA", "SANAA CITY"} <= set(shipped["YE"]["regions"]) and {"MUSANDAM", "AZ ZAHIRAH"} <= set(shipped["OM"]["regions"])
   and all(len(shipped[c]["regions"][k]["polys"]) == 1 for c, k in (("YE", "SANA"), ("YE", "SANAA CITY"), ("OM", "AZ ZAHIRAH"))))
# codes and names: ISO 3166-2 (en.wikipedia.org/wiki/ISO_3166-2:ID). The towns: en.wikipedia.org/wiki/Mataram_(city) and /Kupang. Read 2026-12-29
INDONESIA = {"WEST NUSA TENGGARA": ("ID-NB", "NUSA TENGGARA BARAT"), "EAST NUSA TENGGARA": ("ID-NT", "NUSA TENGGARA TIMUR"), "NORTH MALUKU": ("ID-MU", "MALUKU UTARA"),
             "WEST PAPUA": ("ID-PB", "PAPUA BARAT"), "MALUKU": ("ID-MA", "MALUKU"), "PAPUA": ("ID-PA", "PAPUA")}
there = shipped["ID"]["regions"]
wrong = {key: (there[key]["iso"], [k for k, r in there.items() if name in (k, *r["aliases"])]) for key, (code, name) in INDONESIA.items()
         if there[key]["iso"] != [code] or [k for k, r in there.items() if name in (k, *r["aliases"])] != [key]}
ok("Indonesia: each of these provinces has its own code, and its Indonesian name leads to it alone", not wrong, wrong)
ok("...Mataram lies in West Nusa Tenggara, Kupang in East", holders(there, (116.117, -8.583)) == {"WEST NUSA TENGGARA"} and holders(there, (123.6078, -10.1702)) == {"EAST NUSA TENGGARA"})

print("3. every shipped map")
known, now = load(KNOWN), all_signs(ISO)
older = bool(ISO) and any(e["name"] == "Gorod Osh" for e in ISO)
print(f"  the system's list of ISO 3166-2: {'none' if not ISO else 'the older one, of iso-codes 4.16' if older else 'a newer one than iso-codes 4.16'}")
said = {iso2: {s for s in x["signs"] + (x.get("older", []) if older else []) if ISO or "in ISO 3166-2" not in s} for iso2, x in known.items()}
new = {iso2: more for iso2, seen in now.items() if (more := sorted(set(seen) - said.get(iso2, set())))}
gone = {iso2: less for iso2, seen in said.items() if (less := sorted(seen - set(now.get(iso2, ()))))}
ok(f"no sign that is not known ({sum(map(len, now.values()))} in {len(now)} countries{'' if ISO else '; without the package iso-codes, so not compared with ISO 3166-2'})", not new, new)
ok("...and none is listed that is no longer there", not gone, gone)
twice = {iso2: [s for s in seen if s.startswith("one name twice")] for iso2, seen in now.items() if any(s.startswith("one name twice") for s in seen)}
ok("no map has two regions of one name", not twice, twice)
outlines = os.path.join(ROOT, "reference", "region_outlines.json")
listed = load(outlines)["countries"] if os.path.exists(outlines) else {}
changed = [iso2 for iso2, c in listed.items() if hashlib.sha256(open(os.path.join(ADM1, f"{iso2}.json"), "rb").read()).hexdigest() != c["map"]]
ok(f"the {len(listed)} countries on the list of outlines have the maps they were measured with", listed and not changed, changed)
unread = sorted(iso2 for iso2 in listed if iso2 in known and holds_back(known[iso2]))
ok("no country with a fault of its map, or a sign other than a spelling without its explanation, is on the list of outlines", not unread, unread)
wrong = {iso2: x["named"] for iso2, x in known.items() if "named" in x and x["named"] not in {r["name"] for r in shipped[iso2]["regions"].values()}}
ok("...a fault that the name of the region says: that name is on the map", not wrong, wrong)
spelt, other = "spelling: A beside B", ("large separate parts: A", "parts with a border between them: A", "one name twice: A, B", "one ISO code twice: X, A, B", "no region here: 1, 2", "1 regions, 2 in ISO 3166-2, not found: B")
ok("...a spelling alone holds no country back; every other sign does, beside a spelling too, until explained; a fault does until the map is cured, or the region's own name says it",
   not holds_back({"read": "", "signs": [spelt]}) and all(holds_back({"read": "", "signs": [spelt, s]}) and not holds_back({"read": "the day: an island", "signs": [s]}) for s in other)
   and holds_back({"read": "", "fault": "drawn wrong", "signs": []}) and holds_back({"read": "the day: a page", "fault": "drawn wrong", "signs": []})
   and holds_back({"read": "", "fault": "drawn wrong", "named": "A with B", "signs": []}) and not holds_back({"read": "the day: a page", "fault": "drawn wrong", "named": "A with B", "signs": []}))
old = {"iso2": "AR", "regions": {k: r for k, r in argentina["regions"].items() if k not in ("ENTRE RIOS", "LA RIOJA")} | {"LA ROJA": {**argentina["regions"]["LA RIOJA"], "name": "La Roja", "aliases": ["LA RIOJA"]}}}
seen = signs(old, ISO)
ok("Argentina as it was until now would show here", any(s.startswith("spelling: La Roja") for s in seen) and (not ISO or any("Entre Ríos" in s for s in seen)), seen)

print("\n" + (f"FAILED: {', '.join(fails)}" if fails else "all checks passed"))
sys.exit(1 if fails else 0)
