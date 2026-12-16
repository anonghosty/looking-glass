#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A place shown as written in a masked view must be one the geocoder CONFIRMED (geo.Geocoder.confirmed_places): an
answer whose feature type is a town's or an administrative area's and whose name is the name asked. Made-up values
only; the map service is a stub (no network); the cache is a temporary file.

1. A city not shaped like a place name (FILESRV01: a digit) is never looked up; FINANCE-WS (letters and a hyphen) is,
   and without an answer it is not confirmed.
2. A letters-only name (Reception) the service does not know (no answer), or answers with a street address, a point
   of interest, or a place of another name (a partial match), is not confirmed.
3. A genuine place-type answer (Accra) is confirmed, kept in the cache with its type, and read back after a restart;
   a cache from before the type was kept confirms nothing.
4. In a masked event, for the eight non-researcher viewers (src_city is NEVER-MASK, field_classes.py): a place
   (Accra) is shown, and an address or e-mail in the field is hidden (192.0.2.7, a@example.org, an address inside
   text, 2001:db8::7); FINANCE-WS and Reception shown as reported is the accepted limit of a never-mask field (a plain
   or machine-shaped word is shown), guarded in the data by tests/check_field_classes.py; researchers get the names
   masked by the rules.
5. The masker reads no place list: every place field is NEVER-MASK, field_classes.py names no place list, geocoder or
   place cache, privacy._has_shape answers NEVER-MASK before any place list; with every place list made unreadable
   none is read and every answer (8 viewers x 6 place fields x 8 values) is the same, and with a list stuffed with an
   address, an e-mail and a machine name every answer is the same too (an address or e-mail stays hidden).
Run: .venv/bin/python tests/check_place_confirmed.py"""
import atexit
import io
import json
import os
import shutil
import sys
import tempfile
import types
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import geo  # noqa: E402
import privacy as P  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


ANSWERS = {}                                          # the place asked (q) -> the made-up service's answer
ASKED = []


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def fake_urlopen(req, *a, **kw):
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url if hasattr(req, "full_url") else req).query).get("q", [""])[0]
    ASKED.append(q)
    return _Resp(json.dumps(ANSWERS.get(q, {"features": []})).encode())


def feature(kind, name, lon=-0.2, lat=5.6):
    return {"features": [{"geometry": {"coordinates": [lon, lat]}, "properties": {"feature_type": kind, "name": name}}]}


real_urlopen = urllib.request.urlopen
urllib.request.urlopen = fake_urlopen
_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

TMP = _tmp(tempfile.mkdtemp(prefix="lg-place-confirmed-"))
path = os.path.join(TMP, "geocache.json")
try:
    g = geo.Geocoder("made-up-map-key", path)
    confirmed = getattr(g, "confirmed_places", lambda: frozenset(["FINANCE-WS", "RECEPTION"]))

    print("1. A name not shaped like a place is never looked up; one shaped like a place is not confirmed without an answer")
    g.lookup("GH", "Greater Accra", "FILESRV01")
    ok("FILESRV01 (a digit) is not sent to the map service", not any("FILESRV01" in q for q in ASKED), ASKED)
    g.lookup("GH", "Greater Accra", "FINANCE-WS")                # letters and a hyphen: the shape of a place name
    ok("FINANCE-WS (no answer from the service) is not confirmed", "FINANCE-WS" not in confirmed()
       and "FILESRV01" not in confirmed())
    ok("the shape: letters, spaces, hyphens, apostrophes, dots; no digits; 64 at most",
       hasattr(geo, "place_shape") and geo.place_shape("Saint-Louis") and geo.place_shape("C\u00f4te d'Ivoire")
       and geo.place_shape("St. Kitts") and not geo.place_shape("FILESRV01") and not geo.place_shape("pc17")
       and not geo.place_shape("FINANCE_WS") and not geo.place_shape("x" * 65) and not geo.place_shape("a@b"))

    print("2. A letters-only name the service does not confirm")
    g.lookup("GH", "Region A", "Reception")                      # (a) no answer
    ok("no answer: Reception not confirmed", "RECEPTION" not in confirmed())
    ANSWERS["Reception, Region B"] = feature("address", "Reception Road 4")
    g.lookup("GH", "Region B", "Reception")                      # (b) a street address
    ok("a street-address answer: not confirmed", "RECEPTION" not in confirmed())
    ANSWERS["Reception, Region C"] = feature("poi", "Reception")
    g.lookup("GH", "Region C", "Reception")                      # a point of interest of the very name
    ok("a point of interest: not confirmed", "RECEPTION" not in confirmed())
    ANSWERS["Reception, Region D"] = feature("place", "Reception Town")
    g.lookup("GH", "Region D", "Reception")                      # a place, but another name (a partial match)
    ok("a place of another name (a partial match): not confirmed", "RECEPTION" not in confirmed())

    print("3. A genuine place")
    ANSWERS["Accra, Greater Accra"] = feature("place", "Accra")
    g.lookup("GH", "Greater Accra", "Accra")
    ok("Accra (a place-type answer of that name) is confirmed", "ACCRA" in confirmed(), sorted(confirmed()))
    g.flush()
    with open(path, encoding="utf-8") as fh:
        stored = json.load(fh)
    ok("the cache keeps the type with each confirmed place",
       any(v.get("type") == "place" and v.get("match") == "ACCRA" for v in (stored.get("__confirmed__") or {}).values()),
       stored.get("__confirmed__"))
    g2 = geo.Geocoder("made-up-map-key", path)
    ok("...read back after a restart", "ACCRA" in getattr(g2, "confirmed_places", lambda: frozenset())())
    old = os.path.join(TMP, "old.json")
    with open(old, "w", encoding="utf-8") as fh:
        json.dump({"GH||ACCRA": [-0.2, 5.6], "GH|R|RECEPTION": [-0.2, 5.6], "__v2__": True}, fh)
    ok("a cache from before the type was kept confirms nothing",
       not getattr(geo.Geocoder("k", old), "confirmed_places", lambda: {"x"})())

    # Sections 4-5 follow the maintainer's NEVER-MASK rule (field_classes.py; the architect approved it from the data on
    # 1 Dec: the city fields of live and the demo hold only places). src_city is a NEVER-MASK field: shown as reported,
    # hidden only when it is or holds an address or an e-mail address. The REQUIREMENT: a place (Accra) is shown, and an
    # address or e-mail in the field is hidden for every masked viewer. FINANCE-WS and Reception shown is the ACCEPTED
    # LIMIT, not wanted behaviour: tests/check_field_classes.py fails the day such a value appears in the data.
    LIMIT = "accepted limit of a never-mask field: a plain or machine-shaped word is shown"
    PLANTED = ("192.0.2.7", "a@example.org", "seen at 192.0.2.7", "2001:db8::7")     # made up
    print("4. A masked event: a place shown; an address or e-mail hidden, for the eight non-researcher viewers")
    fake_app = types.ModuleType("app")
    fake_app.geocoder = g
    sys.modules["app"] = fake_app
    if "names" in getattr(P, "_SHAPES", {}):
        P._SHAPES["names"]["at"] = 0.0
    VIEWERS = {"external": {"perms": {"view"}}, "management": {"perms": {"management"}},
               "advisor": {"perms": {"advisory"}}, "auditor": {"perms": {"audit"}},
               "demo": {"perms": {"view"}, "demo": True}, "researcher in demo mode": {"perms": {"definitions"}, "demo": True},
               "empty viewer": {}, "a custom role": {"perms": {"view", "export"}}}

    class Asns:
        def alias(self, a):
            return ""
    def city_of(city, viewer):
        try:
            return P.mask_event({"src_city": city, "src_region": "", "id": "x"}, Asns(), viewer=viewer)["src_city"]
        except TypeError:
            return P.mask_event({"src_city": city, "id": "x"}, Asns())["src_city"]
    for who, viewer in VIEWERS.items():
        ok(f"{who}: the place Accra is shown (the requirement)", city_of("Accra", viewer) == "Accra", city_of("Accra", viewer))
        shown = {p: city_of(p, viewer) for p in PLANTED}
        ok(f"{who}: an address or e-mail in src_city is hidden (192.0.2.7, a@example.org, inside text, 2001:db8::7)",
           all(v == "hidden" for v in shown.values()), shown)
        lim = {c: city_of(c, viewer) for c in ("FINANCE-WS", "Reception")}
        ok(f"{who}: FINANCE-WS and Reception shown as reported ({LIMIT})", lim == {"FINANCE-WS": "FINANCE-WS",
                                                                             "Reception": "Reception"}, lim)
    try:
        r = P.mask_event({"src_city": "Reception", "id": "x"}, Asns(), viewer={"perms": {"definitions"}})["src_city"]
    except TypeError:
        r = None
    ok("researcher: Reception masked by the rules, so shown (no rule finds it)", r == "Reception", r)

    print("5. The masker reads no place list: a place field's answer never depends on one")
    import ast
    import inspect
    import field_classes as FC
    PF = tuple(getattr(P, "PLACE_FIELDS", ("src_geo", "src_region", "src_city", "dst_geo", "dst_region", "dst_city")))
    ok("every place field is NEVER-MASK: decided by field_classes.shown() alone", all(f in FC.NEVER_MASK for f in PF),
       [f for f in PF if f not in FC.NEVER_MASK])
    # the source rule: field_classes.shown() and what it calls name no place list, no geocoder and no place cache; in
    # privacy._has_shape the NEVER-MASK answer comes before any place list is read
    LISTS = ("places", "_report_names", "confirmed_places", "confirmed_names", "geocache", "geocoder", "KNOWN_PLACES")
    fc_tree = ast.parse(inspect.getsource(FC))
    docs = {id(x.value) for x in ast.walk(fc_tree) if isinstance(x, ast.Expr) and isinstance(x.value, ast.Constant)}
    words = {x.id for x in ast.walk(fc_tree) if isinstance(x, ast.Name)} | \
        {x.attr for x in ast.walk(fc_tree) if isinstance(x, ast.Attribute)} | \
        {x.name for x in ast.walk(fc_tree) if isinstance(x, (ast.FunctionDef, ast.alias))} | \
        {x.value for x in ast.walk(fc_tree) if isinstance(x, ast.Constant) and isinstance(x.value, str) and id(x) not in docs}
    named = sorted({w for w in words for n in LISTS if n.lower() in str(w).lower()})
    ok("field_classes.py's code (names, calls, strings; not its comments) names no place list, geocoder or place cache",
       not named, named)
    hs = ast.get_source_segment(inspect.getsource(P), next(
        n for n in ast.walk(ast.parse(inspect.getsource(P))) if isinstance(n, ast.FunctionDef) and n.name == "_has_shape")) or ""
    i_nm, i_pl = hs.find("field_classes.NEVER_MASK"), min([hs.find(x) for x in ("_report_names", "places") if x in hs] or [len(hs)])
    ok("privacy._has_shape: the NEVER-MASK answer (field_classes.shown) before any place list", 0 <= i_nm < i_pl
       and "return field_classes.shown(" in hs[i_nm:i_pl], hs[:400])
    # behaviour: the answers with the place lists made unreadable, and with a place list stuffed with an address, an
    # e-mail and a machine name, are exactly the answers without
    VALUES = ("Accra", "Saint-Denis", "FINANCE-WS", "Reception", "FILESRV01", "192.0.2.7", "a@example.org", "2001:db8::7")

    def answers():
        out = {}
        for who, viewer in VIEWERS.items():
            for f in PF:
                for v in VALUES:
                    try:
                        out[(who, f, v)] = (P.mask_event({f: v, "id": "x"}, Asns(), viewer=viewer).get(f),
                                            P.kept_value(f, v, viewer=viewer))
                    except Exception as e:              # noqa: BLE001
                        out[(who, f, v)] = ("raised", type(e).__name__, str(e)[:80])
        return out
    if "names" in getattr(P, "_SHAPES", {}):
        P._SHAPES["names"]["at"] = 0.0
    base = answers()
    read = []
    real_rn = P._report_names
    real_cp = getattr(geo.Geocoder, "confirmed_places", None)

    def unreadable(*a, **k):
        read.append("a place list was read")
        raise AssertionError("a place list was read")
    P._report_names = unreadable
    if real_cp is not None:
        geo.Geocoder.confirmed_places = unreadable
    try:
        blind = answers()
    finally:
        P._report_names = real_rn
        if real_cp is not None:
            geo.Geocoder.confirmed_places = real_cp
    ok("with every place list unreadable: not one read, and every answer the same (8 viewers x 6 place fields x 8 values)",
       not read and blind == base, (len(read), [k for k in base if blind.get(k) != base[k]][:6]))
    if "names" in getattr(P, "_SHAPES", {}):
        import time as _t
        P._SHAPES["names"] = dict(P._SHAPES["names"], at=_t.monotonic(),
                                  places=frozenset({"192.0.2.7", "A@EXAMPLE.ORG", "FILESRV01", "2001:DB8::7"}))
    stuffed = answers()
    ok("with a place list holding an address, an e-mail and a machine name: every answer the same",
       stuffed == base, [k for k in base if stuffed.get(k) != base[k]][:6])
    ok("...so an address or an e-mail in a place field stays hidden whatever a list holds",
       all(stuffed[(w, f, v)][0] == "hidden" for w in VIEWERS for f in PF for v in ("192.0.2.7", "a@example.org", "2001:db8::7")))
    if "names" in getattr(P, "_SHAPES", {}):
        P._SHAPES["names"]["at"] = 0.0
finally:
    urllib.request.urlopen = real_urlopen
    sys.modules.pop("app", None)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
