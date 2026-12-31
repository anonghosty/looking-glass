#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The region (and, for LG Activity alone, the town) of an address: offline_regions.py, its reader mmdb_read.py and the monthly
download (manage/fetch_offline_names.py), with small made-up files, documentation addresses and no network:
1. the reader: IPv4 and IPv6, the three widths of the tree, and hostile files: cut, loops, sizes that are lies;
2. the look-up: the maps' own names, the administrator's matches, another country, no country, counts by region; the position
   when the map does not have the name: inside, outside, holes, several parts, two regions, another country's outline; the list of
   the countries where it was measured, a changed map, a damaged list, the pairs
   of names, each with its page;
3. the town: a call of its own, its point, the one rule for two files, MaxMind's never in of() or in a PDF's credit;
4. the download: off unless switched on, refused without size limits, the fixed host, no other address, a file that unpacks to
   more than the limit, half a file, too little disk space, never as root, the old file kept each time;
5. who may ask: no module that locks, scores or alerts; the town by LG Activity's page only.
Run from the platform's folder: .venv/bin/python tests/check_offline_regions.py"""
import ast
import atexit
import glob
import gzip
import hashlib
import importlib.util
import io
import ipaddress
import json
import logging
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import types
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
TMP = tempfile.mkdtemp(prefix="lg-regions-")
atexit.register(shutil.rmtree, TMP, True)
os.environ.update(LG_OFFLINE_NAMES_DIR=TMP, NETWORK_LISTS="yes", REGION_FILE="yes")
OUT = []


def refused(self, address):
    OUT.append(address)
    raise OSError("no network in this check")


socket.socket.connect = refused
import mmdb_read as MR  # noqa: E402
import offline_networks  # noqa: E402
import offline_regions as RG  # noqa: E402
spec = importlib.util.spec_from_file_location("fetch_offline_names", os.path.join(ROOT, "manage", "fetch_offline_names.py"))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


def why(fn, *a):
    """The sentence fn refuses with, "" when it does not refuse. Anything but these two kinds stops the check."""
    try:
        fn(*a)
    except (RuntimeError, ValueError) as exc:
        return str(exc) or type(exc).__name__
    return ""


# ---------------------------------------------------------------- a writer of small files, as the format describes them
class Raw(bytes):
    """Bytes put into a record as they are."""


def head_of(kind, size):
    first, more = (kind << 5, b"") if kind < 8 else (0, bytes([kind - 7]))
    if size < 29:
        return bytes([first | size]) + more
    return bytes([first | 29]) + more + bytes([size - 29])


def packed(v):
    if isinstance(v, Raw):
        return bytes(v)
    if isinstance(v, str):
        return head_of(MR.TEXT, len(v.encode())) + v.encode()
    if isinstance(v, float):
        return head_of(MR.DOUBLE, 8) + struct.pack(">d", v)
    if isinstance(v, int):
        return head_of(MR.U64, 8) + v.to_bytes(8, "big")
    if isinstance(v, list):
        return head_of(MR.ARRAY, len(v)) + b"".join(packed(x) for x in v)
    return head_of(MR.MAP, len(v)) + b"".join(packed(k) + packed(x) for k, x in v.items())


def pointer(to):
    return Raw(bytes([MR.POINTER << 5 | to >> 8, to & 255]))


def node(left, right, bits):
    if bits == 28:
        return (left & 0xffffff).to_bytes(3, "big") + bytes([left >> 24 << 4 | right >> 24]) + (right & 0xffffff).to_bytes(3, "big")
    return left.to_bytes(bits // 8, "big") + right.to_bytes(bits // 8, "big")


def made(nets, bits=24, version=6, first=b"", **about):
    """A file of (network, record); first: bytes at the start of the records, which a pointer can name."""
    nodes, data, width = [[None, None]], bytearray(first), 128 if version == 6 else 32
    for net, record in sorted(nets, key=lambda x: x[0].prefixlen + (96 if x[0].version == 4 else 0)):
        length = net.prefixlen + (width - 32 if net.version == 4 else 0)
        way = [int(net.network_address) >> (width - 1 - i) & 1 for i in range(length)]
        at = 0
        for bit in way[:-1]:
            if not isinstance(nodes[at][bit], int):
                nodes.append([nodes[at][bit]] * 2)
                nodes[at][bit] = len(nodes) - 1
            at = nodes[at][bit]
        nodes[at][way[-1]] = (len(data),)
        data += packed(record)
    n = len(nodes)
    tree = b"".join(node(*(n if x is None else x if isinstance(x, int) else n + 16 + x[0] for x in pair), bits) for pair in nodes)
    said = {"node_count": n, "record_size": bits, "ip_version": version, "build_epoch": int(time.time()), "database_type": "DBIP-City-Lite",
            "binary_format_major_version": 2, "languages": ["en"], **about}
    return tree + bytes(16) + bytes(data) + MR.MARK + packed(said)


def put(body, name=RG.FILE):
    path = os.path.join(TMP, name)
    with open(path + ".new", "wb") as f:
        f.write(body)
    os.replace(path + ".new", path)
    return path


def rec(iso, region="", city="", at=(1.25, 5.5)):
    r = {"country": {"iso_code": iso, "names": {"en": "not used"}}}
    if region:
        r["subdivisions"] = [{"names": {"en": region}}]
    if city:
        r["city"] = {"names": {"en": city}}
    return {**r, "location": {"longitude": at[0], "latitude": at[1]}}


def net(text):
    return ipaddress.ip_network(text)


FILL = [(ipaddress.IPv4Network((a << 30, 2)), rec("FR", "Filler")) for a in range(4)] + [(ipaddress.IPv6Network((2 << 124, 4)), rec("FR", "Filler"))]
LONG = "x" * 200
NETS = FILL + [(net("192.0.2.0/25"), rec("GH", "Greater Accra", "Exampletown")), (net("192.0.2.128/25"), rec("GH", "Nowhere", "Elsewhere")),
               (net("198.51.100.0/24"), rec("DE", "Bayern", "Musterstadt")), (net("203.0.113.0/25"), rec("AI", "Anguilla")),
               (net("203.0.113.128/25"), rec("GH", "", "Lonetown")), (net("2001:db8::/33"), rec("DE", "Bayern", "A\n\tB\x00 " + LONG)),
               (net("2001:db8:8000::/33"), rec("GH", "Ashanti", "Nullpoint", (999.0, 5.0)))]
ACCRA, NOWHERE, OTHER, WHOLE, BARE = "192.0.2.7", "192.0.2.200", "198.51.100.9", "203.0.113.7", "203.0.113.200"
SIX, SIX_TOO, NO_LIST = "2001:db8::1", "2001:db8:8000::1", "192.0.2.8"
LIST = {ACCRA: "Ghana", NOWHERE: "Ghana", OTHER: "Ghana", WHOLE: "Anguilla", BARE: "Ghana", SIX: "Germany", SIX_TOO: "Ghana"}
offline_networks.of = lambda ip: ("", LIST.get(ip, ""))

print("1. the reader")
for bits in (24, 28, 32):
    r = MR.Reader(put(made(NETS, bits)))
    ok(f"{bits} bits: IPv4, IPv6 and IPv4 written as IPv6", r.get(ACCRA)["city"]["names"]["en"] == "Exampletown" and r.get(SIX)["country"]["iso_code"] == "DE"
       and r.get("::ffff:" + ACCRA) == r.get(ACCRA) and r.get(OTHER)["location"]["longitude"] == 1.25)
    r.close()
r = MR.Reader(put(made([(net("192.0.2.0/24"), rec("GH"))], version=4)))
ok("a file of IPv4 only: IPv6 is not known, nor an address without a record", r.get(ACCRA) and r.get(SIX) is None and r.get(OTHER) is None)
ok("what is no address is refused", why(r.get, "no address") and why(r.get, ""))
with open(put(node(0xABCDEF1, 0x2345678, 28), "node"), "rb") as f:
    r._fd, r.bits = f.fileno(), 28
    ok("28 bits: the upper four bits of both sides", (r._step(0, 0), r._step(0, 1)) == (0xABCDEF1, 0x2345678))
r.close()
N4 = [(net("192.0.2.0/24"), Raw(packed({"a": 1})))]
whole = made(NETS)
for label, body in (("an empty file", b""), ("a page instead of a file", b"<html>busy</html>" * 99), ("its end cut off", whole[:-150]),
                    ("its middle cut out", whole[:200] + whole[whole.rfind(MR.MARK):]), ("more nodes than the file holds", made(NETS, node_count=1 << 40)),
                    ("no nodes", made(NETS, node_count=0)), ("a width no file has", made(NETS, record_size=20)),
                    ("a description that is a text", b"x" * 99 + MR.MARK + packed("no")), ("another format", made(NETS, binary_format_major_version=3)),
                    ("a description that points at itself", b"x" * 99 + MR.MARK + pointer(0))):
    ok(f"{label}: refused when it is opened", why(MR.Reader, put(body)) != "")
LOOP = head_of(MR.MAP, 1) + packed("a") + pointer(0)
WIDE = head_of(MR.ARRAY, 28) + pointer(0) * 28
for label, first, record in (("a record that holds itself", LOOP, pointer(0)), ("...28 times in every step", WIDE, pointer(0)), ("a pointer to a pointer", pointer(2), pointer(0)),
                             ("a pointer out of the file", b"", Raw(b"\x3f" + b"\xff" * 4)), ("a text of 16 million bytes", b"", Raw(b"\x5f\xff\xff\xff")),
                             ("a list of 16 million", b"", Raw(b"\x1f\x04\xff\xff\xff" + b"\x40" * 5000)), ("a name that is a number", b"", Raw(b"\xe1\xa1\x01\xa1\x01")),
                             ("a text that is none", b"", Raw(b"\x42\xff\xfe")), ("a number of 9 bytes", b"", Raw(b"\x09\x02" + bytes(9)))):
    r = MR.Reader(put(made([(net("192.0.2.0/24"), record)], first=first)))
    t = time.monotonic()
    said = why(r.get, ACCRA)
    ok(f"{label}: refused, at once", said and time.monotonic() - t < 1, said)
    r.close()
circle = bytearray(made(N4, version=4))
circle[:6] = bytes(6)                               # the first step leads to itself, for ever
r = MR.Reader(put(bytes(circle)))
ok("a tree that leads in a circle: refused after the address's bits", "without an end" in why(r.get, "0.0.0.0"))
r.close()

print("2. the look-up")
os.remove(os.path.join(TMP, RG.FILE))
g = RG.Regions(TMP)


def again():
    g._next = 0.0
    return g


ok("no file: not known, nothing raised", again().of(ACCRA) == RG.Region(None, "", "", "", "", "no file") and g.status()["state"] == "missing" and g.reference() == "")
put(whole)
got = again().of(ACCRA)
ok("the region as the map writes it, its source and date", got[:5] == ("Greater Accra Region", "GREATER ACCRA", "GH", "DB-IP City Lite", RG._day(time.time())), got)
ok("IPv6", g.of(SIX).name == "Bayern" and g.of(SIX_TOO).key == "ASHANTI", g.of(SIX_TOO))
was = g.version()
put(whole)
ok("a file replaced by one of the same date is another version; looked at again, the same one", again().version() != was and g.of(ACCRA) == got and again().version() == g.version(), was)
for label, ip, reason in (("the country list names another country", OTHER, "another country"), ("the country list knows none", NO_LIST, "country not known"),
                          ("a name the map does not have", NOWHERE, "not on the map"), ("a country drawn as one area", WHOLE, "not on the map"),
                          ("a record without a region", BARE, "no region named"), ("no address", "nonsense", "country not known"), ("nothing", None, "country not known")):
    ok(f"{label}: not known, and why", g.of(ip).name is None and g.of(ip).why == reason and reason in RG.WHY, g.of(ip))
LIST["x"] = "Ghana"
ok("...nor for what only the list takes for an address", g.of("x").name is None)
n = g.per_region([ACCRA, ACCRA, SIX, OTHER, NOWHERE, NO_LIST])
ok("management: counts only, and all of them", n == {"regions": [["Ghana", "Greater Accra Region", 2], ["Germany", "Bayern", 1]],
   "unknown": {"another country": 1, "not on the map": 1, "country not known": 1}} and "192.0.2" not in json.dumps(n), n)
with open(os.path.join(TMP, "region_matches.json"), "w", encoding="utf-8") as f:
    json.dump({"GH": {"NOWHERE": "ASHANTI"}}, f)
ok("the administrator's own match counts at once", g.of(NOWHERE).key == "ASHANTI", g.of(NOWHERE))
os.remove(os.path.join(TMP, "region_matches.json"))
ok("another source's name of a region, by the same maps; nonsense is none", g.on_map("gh", "Greater Accra") == ("GREATER ACCRA", "Greater Accra Region")
   and [g.on_map(*x) for x in (("GH", "Nowhere"), ("../GH", "Ashanti"), ("ZZ", "x"), (None, None), ("AI", "Anguilla"), ("GH", ""))] == [None] * 6)
os.environ["REGION_FILE"] = "perhaps"
ok("switched off, or not plainly on: the file is not used", again().of(ACCRA).name is None and g.status()["state"] == "off")
ok("...on only for a plain yes", [v for v in ("yes", "1", " ON ", "true", "no", "0", "", "yes # x") if RG.on({"REGION_FILE": v})] == ["yes", "1", " ON ", "true"] and not RG.on({}))
os.environ["REGION_FILE"] = "yes"
os.environ["NETWORK_LISTS"] = "no"
ok("without the country list the page says so", again().status()["state"] == "no countries")
os.environ["NETWORK_LISTS"] = "yes"
put(made(NETS, build_epoch=1))
ok("an old file is said to be old", again().status()["old"] and g.status()["date"] == "1970-01-01", g.status())
put(b"nonsense")
ok("a damaged file: not used, and said", again().of(ACCRA).name is None and g.status()["state"] == "damaged" and RG.FILE in g.status()["said"], g.status())
put(whole)
credit = again().status()["credit"]
ok("the credit and its link", credit["text"] == "IP Geolocation by DB-IP" and credit["url"] == "https://db-ip.com" and credit["licence"] == "CC BY 4.0" and not g.status()["old"])
ok("...as text for a PDF", all(x in g.reference() for x in ("IP Geolocation by DB-IP", "https://db-ip.com", "CC BY 4.0", "estimates")), g.reference())

print("2b. the position, when the map does not have the name")
MAPS = os.path.join(TMP, "adm1")
os.makedirs(MAPS)


def box(west, south, east, north):
    return [[west, south], [east, south], [east, north], [west, north], [west, south]]


def drawn(iso, country, kind="regions", **regions):
    with open(os.path.join(MAPS, f"{iso}.json"), "w", encoding="utf-8") as f:
        json.dump({"country": country, "kind": kind, "regions": {k: {"name": k.title(), "polys": v} for k, v in regions.items()}}, f)


drawn("GH", "Ghana", NORTH=[[box(0, 0, 10, 10), box(4, 4, 6, 6)], [box(20, 0, 21, 1)]], SOUTH=[[box(0, -10, 10, 0)]], LAP=[[box(8, -5, 12, -1)]],
      EAST=[[box(179, 0, 181, 1)]])
drawn("DE", "Germany", WEST=[[box(50, 50, 60, 60)]])
drawn("AI", "Anguilla", kind="whole", ANGUILLA=[[box(0, 0, 10, 10)]])
OFF_MAP = "not on the map"
# what is shown, the record's country, its region's name, its position, the region expected, why not
CASES = (("the name is on the map: it alone counts, wherever the position is", "GH", "North", (5.0, -8.0), "NORTH", ""),
         ("the name is not, the position is inside", "GH", "Nowhere", (2.0, 2.0), "NORTH", ""), ("...in the other region", "GH", "Nowhere", (2.0, -2.0), "SOUTH", ""),
         ("...in the region's second part", "GH", "Nowhere", (20.5, 0.5), "NORTH", ""), ("...in a hole", "GH", "Nowhere", (5.0, 5.0), "", OFF_MAP),
         ("...between the parts, outside every outline", "GH", "Nowhere", (15.0, 0.5), "", OFF_MAP), ("...in two regions at once", "GH", "Nowhere", (9.0, -3.0), "", OFF_MAP),
         ("...in the outline of another country", "GH", "Nowhere", (55.0, 55.0), "", OFF_MAP),
         ("the file's own country is another than the list's, the position inside it", "DE", "Nowhere", (55.0, 55.0), "", "another country"),
         ("...drawn on past the 180th meridian", "GH", "Nowhere", (-179.5, 0.5), "EAST", ""),
         ("no position in the record", "GH", "Nowhere", None, "", OFF_MAP), ("half a position", "GH", "Nowhere", (2.0, None), "", OFF_MAP),
         ("a position that is not on earth", "GH", "Nowhere", (2.0, 200.0), "", OFF_MAP), ("a position that is a text", "GH", "Nowhere", ("2", "2"), "", OFF_MAP),
         ("the name is the country's own: no region is meant", "GH", "Ghana", (2.0, 2.0), "", OFF_MAP),
         ("a country drawn as one area", "AI", "Nowhere", (2.0, 2.0), "", OFF_MAP))
nets, HOSTS = [], [f"192.0.2.{i}" for i in range(len(CASES))]
for ip, (_label, iso, name, at, _want, _why) in zip(HOSTS, CASES, strict=True):
    record = rec(iso, name)
    record["location"] = {k: v for k, v in zip(("longitude", "latitude"), at or (None, None), strict=True) if v is not None}
    if at is None:
        del record["location"]
    nets.append((net(f"{ip}/32"), record))
RG._letters()                                       # the countries' names stay the real ones
real_maps, RG.ADM1 = RG.ADM1, MAPS
RG._MAPS.clear()
REFERENCE, real_folder = os.path.join(TMP, "reference"), RG.region_outlines.reference_data.folder
os.makedirs(REFERENCE)
RG.region_outlines.reference_data.folder = lambda _base: REFERENCE


def listed(text=None, **countries):
    """The list of the countries where the outline was measured, as a release would bring it: read anew, with the maps."""
    with open(os.path.join(REFERENCE, "region_outlines.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"countries": countries}) if text is None else text)
    RG.region_outlines._list.cache_clear()
    RG._MAPS.clear()


def as_drawn(iso):
    with open(os.path.join(MAPS, f"{iso}.json"), "rb") as f:
        return {"map": hashlib.sha256(f.read()).hexdigest()}


listed(GH=as_drawn("GH"), DE=as_drawn("DE"), AI=as_drawn("AI"))
READ, real_read = [], RG._read_map


def counted(path, *measured):
    READ.append(os.path.basename(path))
    return real_read(path, *measured)


RG._read_map = counted
real_list = dict(LIST)
LIST.update({ip: "Anguilla" if case[1] == "AI" else "Ghana" for ip, case in zip(HOSTS, CASES, strict=True)})
put(made(nets))
LOGGED = []
listener = logging.Handler()
listener.emit = lambda record: LOGGED.append(record.getMessage())
RG.log.addHandler(listener)
RG.log.setLevel(logging.DEBUG)
m = RG.Regions(TMP)
for ip, (label, _iso, _name, _at, want, reason) in zip(HOSTS, CASES, strict=True):
    got = m.of(ip)
    ok(f"{label}: {want or 'not known'}", got.key == want and got.why == reason, got)
RG.log.removeHandler(listener)
ok("the position is in no answer without a town, and in no log", all(m.with_city(ip).at is None for ip in HOSTS) and not LOGGED
   and not any(isinstance(x, (float, list, tuple)) for ip in HOSTS for x in m.of(ip)), LOGGED)
ok("...and not kept: the regions are, by their place in the file", m.held[RG.FILE].region_at.cache_info().currsize > 0 and not hasattr(RG._region_at, "cache_info")
   and len(m.held[RG.FILE].named(m.held[RG.FILE].reader.find(HOSTS[1]))) == 3)
ok("each country's map is read once", sorted(READ) == ["AI.json", "GH.json"], READ)
with open(os.path.join(TMP, "region_matches.json"), "w", encoding="utf-8") as f:
    json.dump({"GH": {"NOWHERE": "__country__"}}, f)
ok("the administrator matched the name with the whole country: the position does not overrule it", m.of(HOSTS[1]).name is None, m.of(HOSTS[1]))
os.remove(os.path.join(TMP, "region_matches.json"))
RG.log.disabled = True                              # its warning is expected here
GH_MAP = os.path.join(MAPS, "GH.json")
with open(GH_MAP, encoding="utf-8") as f:
    good_map = f.read()
for label, text in (("half a file", good_map[:-99]), ("a region without an outline", '{"country": "Ghana", "regions": {"NORTH": {"name": "North"}}}'),
                    ("a list", "[]"), ("an empty outline", '{"country": "Ghana", "regions": {"NORTH": {"name": "North", "polys": [[[]]]}}}'), ("no file", None)):
    if text is None:
        os.remove(GH_MAP)
    else:
        with open(GH_MAP, "w", encoding="utf-8") as f:
            f.write(text)
    READ.clear()
    got = [m.of(HOSTS[i]) for i in (0, 1, 2, 3, 0, 1)]
    ok(f"a map that cannot be read ({label}): no regions, and read once for six addresses", READ == ["GH.json"] and {(r.name, r.why) for r in got} == {(None, OFF_MAP)}, (READ, got[0]))
with open(GH_MAP, "w", encoding="utf-8") as f:
    f.write(good_map)
READ.clear()
got = [m.of(HOSTS[i]).key for i in (0, 1, 2, 1)]
ok("...and again when the file has changed: by name and by outline, no restart", got == ["NORTH", "NORTH", "SOUTH", "NORTH"] and READ == ["GH.json"], (got, READ))
with open(GH_MAP, "w", encoding="utf-8") as f:
    f.write(good_map + "\n")
got = [m.of(HOSTS[i]) for i in (0, 1, 2)]
ok("a map that is not the one measured: by name as before, by outline no longer, no restart", [(r.key, r.why) for r in got] == [("NORTH", ""), ("", OFF_MAP), ("", OFF_MAP)], got)
with open(GH_MAP, "w", encoding="utf-8") as f:
    f.write(good_map)
one = as_drawn("GH")
for label, text, countries, want in (("on the list", None, {"GH": one}, "NORTH"), ("not on the list", None, {"DE": as_drawn("DE")}, ""), ("an empty list", None, {}, ""),
                                     ("a list cut short", json.dumps({"countries": {"GH": one}})[:-3], {}, ""), ("a list without countries", "{}", {}, ""), ("a list of another shape", "[]", {}, ""),
                                     ("one country without its map's sum: the whole list counts for nothing", json.dumps({"countries": {"GH": one, "DE": {}}}), {}, "")):
    listed(text, **countries)
    m = RG.Regions(TMP)
    by_name, by_outline = m.of(HOSTS[0]), m.of(HOSTS[1])
    ok(f"{label}: by outline {want or 'not known'}, by name as before", by_name.key == "NORTH" and by_outline.key == want and by_outline.why == ("" if want else OFF_MAP), (by_name, by_outline))
PAIR = {"name": "Nowhere", "region": "SOUTH", "on": "2026-12-30", "read": "example.org/nowhere"}
listed(GH={**one, "same": [PAIR]})
m = RG.Regions(TMP)
ok("a pair of names with its page and date: the name is that region, wherever the position is", m.of(HOSTS[1]).key == "SOUTH" and m.of(HOSTS[0]).key == "NORTH", m.of(HOSTS[1]))
with open(os.path.join(TMP, "region_matches.json"), "w", encoding="utf-8") as f:
    json.dump({"GH": {"NOWHERE": "EAST"}}, f)
ok("...the administrator's own match comes before it", m.of(HOSTS[1]).key == "EAST", m.of(HOSTS[1]))
os.remove(os.path.join(TMP, "region_matches.json"))
with open(GH_MAP, "w", encoding="utf-8") as f:
    f.write(good_map + "\n")
ok("...with another map the pair counts no longer", RG.Regions(TMP).of(HOSTS[1]).why == OFF_MAP, RG.Regions(TMP).of(HOSTS[1]))
with open(GH_MAP, "w", encoding="utf-8") as f:
    f.write(good_map)
for label, pair in (("without when", {k: v for k, v in PAIR.items() if k != "on"}), ("without where", {**PAIR, "read": ""}), ("that is no pair", "Nowhere")):
    listed(GH={**one, "same": [pair]})
    m = RG.Regions(TMP)
    ok(f"a pair {label}: the whole list counts for nothing", m.of(HOSTS[1]).why == OFF_MAP and m.of(HOSTS[2]).why == OFF_MAP and m.of(HOSTS[0]).key == "NORTH", m.of(HOSTS[1]))
listed(GH={**one, "same": [{**PAIR, "region": "ELSEWHERE"}]})
ok("a pair with a region the map does not have: not known", RG.Regions(TMP).of(HOSTS[1]).why == OFF_MAP, RG.Regions(TMP).of(HOSTS[1]))
os.remove(os.path.join(REFERENCE, "region_outlines.json"))
RG.region_outlines._list.cache_clear()
RG._MAPS.clear()
ok("no list at all: the same", RG.Regions(TMP).of(HOSTS[1]).name is None and RG.Regions(TMP).of(HOSTS[0]).key == "NORTH")
RG.log.disabled = False
RG.ADM1, RG._read_map, RG.region_outlines.reference_data.folder = real_maps, real_read, real_folder
RG.region_outlines._list.cache_clear()
RG._MAPS.clear()
with open(os.path.join(ROOT, "reference", "region_outlines.json"), encoding="utf-8") as f:
    shipped = json.load(f)
ok("the list shipped: its rule, the date of the file measured, and each country over the bar with the map that is shipped", (shipped["least"], shipped["of_100"]) == (200, 97) and shipped["countries"] and shipped["built"]
   and all(c["compared"] >= 200 and c["agreed"] * 100 >= 97 * c["compared"] and len(c["map"]) == 64 for c in shipped["countries"].values())
   and {iso: found[0] for iso, found in RG.region_outlines.measured().items()} == {iso: c["map"] for iso, c in shipped["countries"].items()}, shipped)
ok("...each pair of names leads to a region of that map", all(region in RG._map(iso)[2] for iso, (_sum, same) in RG.region_outlines.measured().items() for region in same.values())
   and all(pair.keys() == PAIR.keys() for c in shipped["countries"].values() for pair in c.get("same", [])))
changed = [iso for iso, c in shipped["countries"].items() if hashlib.sha256(open(os.path.join(RG.ADM1, f"{iso}.json"), "rb").read()).hexdigest() != c["map"]]
ok("...whose map did not change since: else measure that country again, or take it off the list", not changed, changed)
LIST.clear()
LIST.update(real_list)
put(whole)
again().status()

print("3. the town")
p = g.with_city(ACCRA)
ok("region, town and the town's own point", p == (g.of(ACCRA), "Exampletown", [1.25, 5.5]), p)
ok("of() never names a town", not any(t in repr([g.of(ip) for ip in LIST]) for t in ("Exampletown", "Elsewhere", "Musterstadt", "Lonetown", "Nullpoint")))
ok("another country, or none: no town either", g.with_city(OTHER)[1:] == (None, None) and g.with_city(NO_LIST)[1:] == (None, None))
ok("a town without a region of the map is still said", g.with_city(NOWHERE).city == "Elsewhere" and g.with_city(BARE).city == "Lonetown")
ok("a name in plain characters, cut at 80", g.with_city(SIX).city == ("A B " + LONG)[:80], g.with_city(SIX).city)
ok("a point that is not on earth is left out", g.with_city(SIX_TOO)[1:] == ("Nullpoint", None), g.with_city(SIX_TOO))
ok("no town named: none, and no point", g.with_city(WHOLE)[1:] == (None, None) and RG.CITY_UNKNOWN == "City not known")
own = [(net("192.0.2.0/25"), rec("GH", "Ashanti", "Owntown"))]
put(made(own, database_type="GeoLite2-City"), "GeoLite2-City.mmdb")
ok("both files: the administrator's own answers on the page, and is named", again().with_city(ACCRA).city == "Owntown" and g.with_city(ACCRA).region.source == "GeoLite2 City"
   and "MaxMind" in g.status(page=True)["credit"]["text"] and "town" in g.status(page=True)["credit"]["estimate"], g.with_city(ACCRA))
ok("...and nowhere else: of(), the counts and the PDF's credit stay with DB-IP", g.of(ACCRA).key == "GREATER ACCRA" and g.of(ACCRA).source == "DB-IP City Lite"
   and g.per_region([ACCRA])["regions"][0][1] == "Greater Accra Region" and "MaxMind" not in g.reference() + repr(g.status()))
os.environ["REGION_FILE"] = "no"
ok("...alone: the page has it, the reports have none", again().with_city(ACCRA).city == "Owntown" and g.of(ACCRA).name is None and g.reference() == "" and g.status()["state"] == "off")
os.environ["REGION_FILE"] = "yes"
put(b"nonsense", "GeoLite2-City.mmdb")
ok("the administrator's own is damaged: DB-IP's answers, and the page says why", again().with_city(ACCRA).city == "Exampletown" and "GeoLite2" in g.status(page=True)["said"])
os.remove(os.path.join(TMP, "GeoLite2-City.mmdb"))
os.remove(os.path.join(TMP, RG.FILE))

print("4. the download")
ASKED, OPENED, SERVER, SENT_TO, events = [], [], {}, {}, []
F.audit = lambda by, good, detail: events.append((good, detail))
F.os.geteuid = lambda: 1000
PATH = os.path.join(TMP, RG.FILE)
THIS, LAST = RG.urls()


class Answer(io.BytesIO):
    def __init__(self, url, body):
        super().__init__(body)
        self.url, self.headers = url, {}

    def geturl(self):
        return self.url


def answered(req):
    ASKED.append(req)
    if req.full_url not in SERVER:
        raise urllib.error.HTTPError(req.full_url, 404, "not found", {}, io.BytesIO())
    OPENED.append(Answer(SENT_TO.get(req.full_url, req.full_url), SERVER[req.full_url]))
    return OPENED[-1]


F._open = answered


def fetch(*argv):
    ASKED.clear()
    OPENED.clear()
    events.clear()
    said = io.StringIO()
    with redirect_stdout(said), redirect_stderr(said):
        rc = F.main(list(argv) or ["--only", "regions", "--force"])
    return rc, said.getvalue()


def held():
    if not os.path.exists(PATH):
        return b""
    with open(PATH, "rb") as f:
        return f.read()


ok("the addresses: https, the one fixed host, this month's file and last month's", RG.urls(date(2027, 1, 31)) == [
   RG.BASE + "dbip-city-lite-2027-01.mmdb.gz", RG.BASE + "dbip-city-lite-2026-12.mmdb.gz"] and RG.BASE == "https://download.db-ip.com/free/")
SERVER[THIS] = gzip.compress(whole)
os.environ["REGION_FILE"] = "no"
rc, said = fetch()
ok("off: nothing asked, and it says how to switch it on", rc == 2 and not ASKED and "REGION_FILE=yes" in said and RG.AGREEMENT in said, (rc, said))
for path in filter(os.path.exists, (os.path.join(ROOT, ".env.example"), os.path.join(os.path.dirname(ROOT), "docs", "CONFIGURATION.md"))):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    ok(f"{os.path.basename(path)}: switching it on is said to be the agreement to DB-IP's licence, with the link",
       "your agreement, as administrator, to DB-IP's licence:" in text and "https://db-ip.com/db/download/ip-to-city-lite" in text)
os.environ["REGION_FILE"] = "yes"
real_caps, RG.CAPS = RG.CAPS, None
rc, said = fetch()
ok("no size limits filled in: nothing asked, and said", rc == 1 and not ASKED and "size limits are not set" in said and not held(), said)
ok("...the release has them, from the trial of 2026-12-29", real_caps == (89232801, 187894513), real_caps)
RG.CAPS = (1 << 20, 1 << 22)
rc, said = fetch()
ok("taken, readable by the service's user and group only", rc == 0 and held() == whole and oct(os.stat(PATH).st_mode & 0o777) == "0o640"
   and again().of(ACCRA).name == "Greater Accra Region", said[-300:])
ok("only the fixed address is asked for, nothing added", [r.full_url for r in ASKED] == [THIS] and ASKED[0].data is None and set(ASKED[0].headers) <= {"User-agent", "Accept"})
ok("it may be sent on within the same host only, over https", ASKED[0].redirect_dict.get(RG.BASE + "x", 0) == 0 and min(ASKED[0].redirect_dict.get(u, 0) for u in (
   "https://example.org/x", "http://download.db-ip.com/x", "https://db-ip.com/x", "https://download.db-ip.com.example.org/x", "https://download.db-ip.com:8443/x", "file:///etc/hostname")) > 100)
rc, said = fetch("--only", "regions")
ok("looked at just now: nothing asked", rc == 0 and not ASKED, said)
before = os.stat(PATH).st_ino
rc, said = fetch()
ok("this month's is held: not downloaded again", rc == 0 and [r.full_url for r in ASKED] == [THIS] and os.stat(PATH).st_ino == before and "not modified" in said, said)
put(whole[:-150])
rc, said = fetch()
ok("...unless the one here is damaged: opened once for it", rc == 0 and held() == whole and len(OPENED) == 1 and OPENED[0].closed, (said[-300:], len(OPENED)))

big = made(NETS + [(net(f"2001:db8:{i:x}::/48"), rec("DE")) for i in range(300)])
SERVER[THIS] = gzip.compress(big)
os.remove(os.path.join(TMP, F.STATE_FILE))
rc, said = fetch()
ok("a larger file is taken", rc == 0 and held() == big, said[-300:])
bomb = gzip.compress(bytes(1 << 23))
damaged = bytearray(gzip.compress(whole))
damaged[-6] ^= 1                                    # the file's own sum
few = FILL[:1] + [(net("2001:db8::/33"), rec("DE", "Bayern"))] + [(net(f"2001:db8:{i:x}::/48"), rec("DE")) for i in range(300)]
for label, body, say in (("larger than the limit", gzip.compress(os.urandom(2 << 20)), "larger than its limit"), ("small, and unpacks to more than the limit", bomb, "unpacks to more"),
                         ("half a download", gzip.compress(big)[:-200], "not whole"), ("a wrong sum at its end", bytes(damaged), "damaged"),
                         ("a second file behind the first", gzip.compress(big) * 2, "not whole"), ("a page instead of a file", b"<html>busy</html>", "damaged"),
                         ("nothing", b"", "not whole"), ("unpacked, but no file of this kind", gzip.compress(b"x" * 9999), "cannot be read"),
                         ("its middle cut out", gzip.compress(big[:200] + big[big.rfind(MR.MARK):]), "cannot be read"),
                         ("a file of networks", gzip.compress(made(NETS, database_type="ASN")), "cannot be read"),
                         ("hardly any country", gzip.compress(made(few)), "too few"), ("much smaller than the one in use", gzip.compress(whole), "much smaller")):
    SERVER[THIS] = body
    os.utime(PATH, (1, 1))                          # so that the copy here is not taken for this month's
    rc, said = fetch()
    ok(f"{label}: refused, the old file kept, and said", rc == 1 and held() == big and say in said and events and events[0][0] is False and "old copy kept" in events[0][1],
       (rc, said[-300:], events))
SERVER[THIS] = gzip.compress(big)
SENT_TO[THIS] = "https://example.org/x"
rc, said = fetch()
ok("an answer from another host is not read", rc == 1 and "another address" in said and held() == big, said[-300:])
SENT_TO.clear()
real_usage, F.shutil.disk_usage = F.shutil.disk_usage, lambda path: types.SimpleNamespace(free=2 * RG.CAPS[1] - 1)
rc, said = fetch()
F.shutil.disk_usage = real_usage
ok("too little disk space: nothing written, and said", rc == 1 and "disk space" in said and held() == big, said[-300:])
F.os.geteuid = lambda: 0
rc, said = fetch()
F.os.geteuid = lambda: 1000
ok("as root: nothing read", rc == 1 and "as root" in said and held() == big, said[-300:])
left = os.path.join(TMP, ".lg-region-killed")
with open(left, "wb") as f:
    f.write(b"x")
os.utime(left, (1, 1))
SERVER.clear()
rc, said = fetch()
ok("neither month's file is there: said, the old file kept", rc == 1 and [r.full_url for r in ASKED][-2:] == [THIS, LAST] and held() == big and "neither" in said, said[-300:])
SERVER[LAST] = gzip.compress(big)
rc, said = fetch()
ok("this month's is not there yet: last month's is taken", rc == 0 and "saved" in said, said[-300:])
ok("nothing half-written is left, not even of a killed download", not glob.glob(os.path.join(TMP, ".lg-region-*")))
before = os.stat(PATH).st_ino
rc, said = fetch()
ok("...once", rc == 0 and os.stat(PATH).st_ino == before and "not modified" in said, said[-300:])
SERVER[THIS] = gzip.compress(big)
F.os.geteuid = lambda: 0
rc, said = fetch()
F.os.geteuid = lambda: 1000
ok("...as root: not read, and what was opened is closed", rc == 1 and "as root" in said and os.stat(PATH).st_ino == before and len(OPENED) == 1 and OPENED[0].closed, (said[-300:], len(OPENED)))
with open(os.path.join(TMP, F.STATE_FILE), encoding="utf-8") as f:
    as_before = f.read()
rc, said = fetch()
ok("...and this month's as soon as it is there, opened once", rc == 0 and os.stat(PATH).st_ino != before and len(OPENED) == 1 and OPENED[0].closed, (said[-300:], len(OPENED)))
real_unchanged = F.unchanged


def and_again(*asked):
    """As it was: what the look for news opened is closed, and the download opens it anew."""
    same = real_unchanged(*asked)
    F._CACHE.pop("regions")[1].close()
    return same


with open(os.path.join(TMP, F.STATE_FILE), "w", encoding="utf-8") as f:
    f.write(as_before.replace(json.loads(as_before)["sources"]["regions"]["fetched"], F.copy_fetched(RG.FILE)))
F.unchanged = and_again
rc, said = fetch()
F.unchanged = real_unchanged
ok("...a second opening would be seen here", rc == 0 and len(OPENED) == 2, (said[-300:], len(OPENED)))
rc, said = fetch("--status")
ok("--status names it", rc == 0 and "regions: on, installed" in said and not ASKED, said)

cron, tools = os.path.join(TMP, "cron.txt"), os.path.join(TMP, "bin")
os.makedirs(tools)
with open(os.path.join(tools, "crontab"), "w", encoding="utf-8") as f:
    f.write(f'#!/bin/sh\ncase "$1" in -l) cat "{cron}" ;; -) cat > "{cron}" ;; esac\n')
os.chmod(os.path.join(tools, "crontab"), 0o755)
os.environ["PATH"] = tools + os.pathsep + os.environ["PATH"]
with open(cron, "w", encoding="utf-8") as f:
    f.write("15 3 * * * /usr/bin/backup-job\n")


def scheduled(*argv):
    rc, _said = fetch(*argv)
    with open(cron, encoding="utf-8") as f:
        return rc, [x for x in f.read().splitlines() if x]


scheduled("--only", "networks", "--schedule")
rc, lines = scheduled("--only", "regions", "--schedule")
ok("scheduled beside the network lists' line, at its own time; other jobs stay", rc == 0 and len(lines) == 3 and " --only networks " in lines[1]
   and lines[2].startswith("47 5 ") and " --only regions --by schedule" in lines[2], lines)
ok("...twice is once", scheduled("--only", "regions", "--schedule")[1] == lines)
rc, lines = scheduled("--schedule")
ok("every source: one line, for all of them", rc == 0 and len(lines) == 2 and "--only" not in lines[1] and lines[1].startswith("17 4 "), lines)
ok("...and --unschedule takes it out", scheduled("--unschedule")[1] == lines[:1])

print("5. who may ask")
# the region: LG Activity's page, its findings and reports. A module that locks, scores, tells a story or rings the bell never does
MAY = {"activity.py", "activity_profile.py", "activity_figures.py", "activity_cases.py", "visitor_report.py", "visitor_report_pdf.py",
       "visitor_reports.py", "manage/fetch_offline_names.py", "location_data.py",      # the last: the file's date alone, for Settings
       "features.py"}      # hands it to LG Activity's parts
# the town: the page LG Activity alone (administrator and auditor)
TOWN = {"activity.py"}


def asks(text, module):
    return any((isinstance(x, ast.Import) and any(a.name == module for a in x.names)) or (isinstance(x, ast.ImportFrom) and x.module == module)
               for x in ast.walk(ast.parse(text)))


CODE = {}
for path in (p for folder in ("", "manage", "deploy") for p in glob.glob(os.path.join(ROOT, folder, "*.py"))):
    with open(path, encoding="utf-8") as f:
        CODE[os.path.relpath(path, ROOT)] = f.read()
CODE.pop("offline_regions.py")


def town(code):
    """The files that so much as name the call that gives a town, or read the file past offline_regions.py."""
    return {p for p, text in code.items() if "with_city" in text or asks(text, "mmdb_read")}


who = {p for p, text in CODE.items() if asks(text, "offline_regions")}
ok("no other module asks for the region", who <= MAY and "manage/fetch_offline_names.py" in who, sorted(who - MAY))
ok("the town: no review, finding, management, advisor, report, PDF or export code asks", town(CODE) <= TOWN, sorted(town(CODE) - TOWN))
for name in ("activity_profile.py", "activity_cases.py", "management.py", "advisor.py", "combo_pdf.py", "visitor_report.py", "visitor_report_pdf.py"):
    ok(f"...the row sees it in {name}", town({name: "import offline_regions\nx = offline_regions.with_city(ip)\n"}) - TOWN == {name}
       and town({name: "import mmdb_read\n"}) - TOWN == {name})
kept = offline_networks.HERE, RG.ADM1
offline_networks.HERE, RG.ADM1 = os.path.join(TMP, "no-maps"), os.path.join(TMP, "no-maps")
for f in (RG._countries, RG._letters):
    f.cache_clear()
RG._MAPS.clear()
try:
    got = [RG.of(ip).name for ip in sorted(LIST)[:3]] + [RG.on_map("GH", "Ashanti")]
except Exception as e:  # noqa: BLE001 - said in the row
    got = repr(e)
ok("without the maps' folder and its list of countries: no region is known, and nobody who asks breaks off", got == [None] * 4 and not RG._countries(), got)
offline_networks.HERE, RG.ADM1 = kept
for f in (RG._countries, RG._letters):
    f.cache_clear()
RG._MAPS.clear()
ok("nothing left this computer", not OUT, OUT[:3])

print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
