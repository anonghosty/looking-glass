#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every report field is in one class (tests/field_classes.json: NEVER-MASK, HOST-IDENTITY, FREE-TEXT), and what the
class says about the data holds in the data:
1. every field the shipped mapping knows (reference/report_map_snapshot.json, static/data/field_labels.json) is
   classified, none by default; each NEVER-MASK field says whether it is a closed vocabulary or a geolocation output;
   no field named for a hash or a fingerprint (md5, sha1, sha256, sha512, hash, fingerprint, jarm) is NEVER-MASK (a
   planted entry fails);
2. on the configured database (read only): every field its collections hold is classified (a new field fails here,
   so it can be neither masked nor shown by accident);
3. the data guard, on a live-shaped fixture with planted cases (each fails for its own reason) and on the same
   database, for every NEVER-MASK field over every collection holding it, nested values too (flattened as "a.b" and
   "a[]"; a path counts when its name or its last name is NEVER-MASK): no value holds twelve hex digits standing
   alone, 32 hex digits, an address in any spelling the masker knows (field_classes.holds_address), an e-mail address
   or a dotted name; in infection, tag and family a dotted value fails only when its last label is a real top-level
   domain AND it is not a known threat name (shipped names, data/malpedia_names.json, the offline name sources;
   read only); source the same, with the known list names (KNOWN_SOURCES); no exemption by field name; every trip is printed
   by field, reason and count, and the dotted threat values that pass by which condition. A closed vocabulary
   holds few distinct values (or numbers); a geolocation output holds country codes, AS numbers or place names;
4. the city fields (src_city, city, dst_city), shown as reported: at most LG_CITY_GUARD_MAX (.env, default 2,000)
   distinct values each, and none an address, an e-mail address, a dotted host name with a real top-level domain or a
   value with a digit, on a live-shaped fixture with planted cases (real places pass, host names fail) and on the
   same database.
The parts that judge the configured database's content are hard only on the frozen demo (FROZEN_DEMO_DBHASH); on any
other database they are report-only: one mode line, the trips as counts per field and shape (SHAPES), never a value,
and a results file (LG_DATA_GUARD_OUT, a folder; else the system's temporary folder; never data/). The fixture and
planted parts are hard everywhere.
Run: .venv/bin/python tests/check_field_classes.py"""
import atexit
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path[:0] = [HERE, PLATFORM]
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
GEO_UNKNOWN = re.compile(r"[A-Za-z .'-]+ \(UNKNOWN [A-Z ]+\)")   # the geolocation's own marker: EUROPE (UNKNOWN COUNTRY)
CLOSED_MAX = 500                  # a closed vocabulary of words holds at most this many distinct values
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info != "" and not cond else ""), flush=True)


# ---- the data guard's two modes (the architect, 1 Dec). The parts that judge the CONFIGURED database's content are
# HARD only when that database is the frozen demo (its dbHash is the published one, review_packets/demo_dbhash.txt);
# on any other database they are REPORT-ONLY: the trips are printed as counts per field and shape (never a value),
# written to a results file and do not fail the check. The fixture and planted-case parts are hard everywhere.
FROZEN_DEMO_DBHASH = "3fa0ff5413b89cea471a6079b8b59400"
import field_classes as _FCS  # noqa: E402
SHAPES = getattr(_FCS, "DATA_GUARD_SHAPES", ())        # the one list of trip shapes (field_classes.DATA_GUARD_SHAPES)
RESULTS_VERSION = 1


def guard_mode(db_hash):
    """"hard" when the database is the frozen demo, else "report-only"."""
    return "hard" if db_hash == FROZEN_DEMO_DBHASH else "report-only"


def judge(cond, mode):
    """What a data-content check gives: "ok", "FAIL" (hard mode) or "report" (report-only mode)."""
    return "ok" if cond else ("FAIL" if mode == "hard" else "report")


def mode_line(mode, n):
    return ("data guard: hard (frozen demo " + FROZEN_DEMO_DBHASH[:8] + "\u2026)" if mode == "hard" else
            f"data guard: report-only, database is not the frozen demo, {n} trips")


def results_file(name):
    """The results file of one check: in LG_DATA_GUARD_OUT (a folder: the suite's output), else the system's temporary
    folder; never under the platform's data/."""
    import tempfile
    d = os.environ.get("LG_DATA_GUARD_OUT") or tempfile.gettempdir()
    if os.path.realpath(d).startswith(os.path.realpath(os.path.join(PLATFORM, "data"))):
        d = tempfile.gettempdir()
    return os.path.join(d, f"data_guard_{name}.json")


def results_problems(doc, fields):
    """[] when a results document has the fixed shape: version, written_at, database, trips of {field, shape, count}
    with a known field, a shape from SHAPES and an integer count, and nothing else."""
    p = []
    if not isinstance(doc, dict) or set(doc) != {"version", "written_at", "database", "trips"}:
        return ["the keys are not version, written_at, database, trips"]
    if doc["version"] != RESULTS_VERSION or doc["database"] not in ("frozen-demo", "other"):
        p.append("version or database")
    if not isinstance(doc["written_at"], str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", doc["written_at"]):
        p.append("written_at")
    for t in doc["trips"] if isinstance(doc["trips"], list) else [None]:
        if not (isinstance(t, dict) and set(t) == {"field", "shape", "count"} and t["field"] in fields
                and t["shape"] in SHAPES and isinstance(t["count"], int) and not isinstance(t["count"], bool)):
            p.append(f"trip {t!r}"[:120])
    return p


def write_results(path, mode, trips):
    """Write {version, written_at, database, trips} (counts, shapes and field names only) to path."""
    import datetime
    doc = {"version": RESULTS_VERSION,
           "written_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "database": "frozen-demo" if mode == "hard" else "other",
           "trips": [{"field": f, "shape": s, "count": int(n)} for f, s, n in trips]}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
    os.replace(tmp, path)
    return doc


def require_problem(require, mode):
    """LG_DATA_GUARD_REQUIRE=hard: the one line why the check fails when its final mode is not hard ("" = none)."""
    if (require or "").strip().lower() == "hard" and mode != "hard":
        return ("FAIL data guard: LG_DATA_GUARD_REQUIRE=hard, but the database is not the frozen demo (mode "
                f"{mode}): the data-content checks did not run hard")
    return ""


MODE = "hard"                          # set from the database's hash before the first data-content check
DATA_TRIPS = []                        # (field, shape, count) of the data-content checks


def data_ok(label, cond, info="", trips=()):
    """A check of the configured database's content: hard on the frozen demo, report-only elsewhere."""
    global checks
    DATA_TRIPS.extend(trips)
    v = judge(cond, MODE)
    if v == "FAIL":
        checks += 1
        fails.append(label)
    elif v == "ok":
        checks += 1
    print(f"  {'ok  ' if v == 'ok' else 'FAIL' if v == 'FAIL' else 'note'} {label}"
          + (f"  [{str(info)[:1500]}]" if info != "" and v == "FAIL" else
             f"  [report-only: {sum(int(n) for _, _, n in trips):,} counted]" if v == "report" else ""), flush=True)


T = json.load(open(os.path.join(HERE, "field_classes.json"), encoding="utf-8"))
CL = T["fields"]
NM = sorted(f for f, c in CL.items() if c["class"] == "NEVER-MASK")
NMS = frozenset(NM)

print("1. The shipped mapping: every field classified, each NEVER-MASK field of a stated kind")
ok("the classes are the three", {c["class"] for c in CL.values()} <= {"NEVER-MASK", "HOST-IDENTITY", "FREE-TEXT"})
ok("each NEVER-MASK field is a closed vocabulary or a geolocation output, with its value source",
   all(CL[f].get("kind") in ("closed vocabulary", "geolocation output") and CL[f].get("source") for f in NM),
   [f for f in NM if CL[f].get("kind") not in ("closed vocabulary", "geolocation output")])
HASH_NAME = re.compile(r"md5|sha1|sha256|sha512|hash|fingerprint|jarm", re.I)


def hash_named_never_mask(fields):
    """The NEVER-MASK fields whose name says they hold a hash or a fingerprint."""
    return sorted(f for f, c in fields.items() if c.get("class") == "NEVER-MASK" and HASH_NAME.search(f))


ok("no field named for a hash or a fingerprint (md5, sha1, sha256, sha512, hash, fingerprint, jarm) is NEVER-MASK",
   not hash_named_never_mask(CL), hash_named_never_mask(CL))
PLANTED_HASH = ("made_up_md5", "made_up_sha1", "made_up_sha256", "made_up_sha512", "made_up_hash",
                "made_up_fingerprint", "made_up_jarm", "Made_Up_SHA256_FP")
planted = dict(CL, **{f: {"class": "NEVER-MASK", "kind": "closed vocabulary", "source": "made up"} for f in PLANTED_HASH})
ok("...each planted NEVER-MASK entry named for a hash fails that rule",
   hash_named_never_mask(planted) == sorted(PLANTED_HASH), hash_named_never_mask(planted))
import reference_data  # noqa: E402
mapped = set()
snap = json.load(open(reference_data.path(PLATFORM, "report_map_snapshot.json"), encoding="utf-8"))
for f in (snap.get("facts") or {}).values():
    mapped |= set(f.get("fields") or ())
mapped |= set(json.load(open(os.path.join(PLATFORM, "static", "data", "field_labels.json"), encoding="utf-8"))["labels"])
ok("the mapping's fields were read", len(mapped) > 300, len(mapped))
ok("every field of the shipped mapping is classified", not (mapped - set(CL)), sorted(mapped - set(CL))[:20])

import field_classes as _FC  # noqa: E402
import hostmask  # noqa: E402
# an older field_classes without holds_email: its holds_address alone (the checks below then say what it misses)
_holds_email = getattr(_FC, "holds_email", lambda v: False)

print("4a. The city fields' data guard (the architect, 1 Dec), on a live-shaped fixture and planted cases")
# src_city, city and dst_city are NEVER-MASK: shown as reported unless an address or e-mail. That is safe only while
# they hold places, so the data must say so: at most city_max() distinct values each, and none that is an address,
# an e-mail address, a dotted host name whose last label is a real top-level domain (pc17.example.org) or a value
# with a digit (pc17, FILESRV01, DESKTOP-AB12CD). Hyphens, dots and abbreviations of real places pass
# (Sekondi-Takoradi, St.Petersburg, Washington D.C.). The day a host name appears there, this fails.
CITY_FIELDS = ("src_city", "city", "dst_city")
CITY_MAX_DEFAULT = 2000
_DOTTED = re.compile(r"[\w-]+(?:\.[\w-]+)+")


def city_max_setting():
    """LG_CITY_GUARD_MAX as set in the environment or the platform's .env (None: not set)."""
    v = os.environ.get("LG_CITY_GUARD_MAX")
    if v is None:
        try:
            from dotenv import dotenv_values
            v = dotenv_values(os.path.join(PLATFORM, ".env")).get("LG_CITY_GUARD_MAX")
        except Exception:
            v = None
    return v


def city_max():
    """The distinct-value cap of a city field: LG_CITY_GUARD_MAX (a positive number), else CITY_MAX_DEFAULT."""
    v = city_max_setting()
    try:
        n = int(str(v).strip())
        return n if n > 0 else CITY_MAX_DEFAULT
    except (TypeError, ValueError):
        return CITY_MAX_DEFAULT


def tld_host(v):
    """True when the text holds a dotted name whose last label is a real top-level domain (hostmask.HOST_TLDS, or two
    letters that are a country's)."""
    for m in _DOTTED.finditer(v):
        last = m.group(0).rsplit(".", 1)[1].lower()
        if last in hostmask.HOST_TLDS or (len(last) == 2 and last.isalpha() and last not in hostmask.NOT_COUNTRY):
            return True
    return False


def city_problems(values, cap=None):
    """[(why, value)] for a city field's distinct values (the guard's one rule)."""
    cap = city_max() if cap is None else cap
    out = []
    vals = [str(v) for v in values if v not in (None, "")]
    if len(set(vals)) > cap:
        out.append((f"more than {cap} distinct values", len(set(vals))))
    for v in sorted(set(vals)):
        if _FC.holds_address(v) or _holds_email(v) or "@" in v or "＠" in v:
            out.append(("an address or e-mail address", v))
        elif tld_host(v):
            out.append(("a dotted host name", v))
        elif re.search(r"\d", v):
            out.append(("holds a digit", v))
    return out


CITY_FIXTURE = {"src_city": ["Accra", "Example Town", "Kumasi", "EUROPE (UNKNOWN COUNTRY)", "Murang'a"],
                "city": ["Example Town", "Saint-Denis"], "dst_city": ["Sample City", "Takoradi", "St.Petersburg"]}
ok("the live-shaped fixture's city fields pass the guard", not any(city_problems(v) for v in CITY_FIXTURE.values()),
   {f: city_problems(v) for f, v in CITY_FIXTURE.items()})
PLACES = ("Washington D.C.", "St.Petersburg", "Sekondi-Takoradi", "Saint-Denis", "Aix-en-Provence", "Baden-Baden")
held = {v: city_problems(["Accra", v]) for v in PLACES}
ok("real places pass: " + ", ".join(PLACES), not any(held.values()), held)
PLANTED_CITY = {"pc17": "holds a digit", "FILESRV01": "holds a digit", "DESKTOP-AB12CD": "holds a digit",
                "pc17.example.org": "a dotted host name", "files.example.org": "a dotted host name",
                "192.0.2.7": "an address or e-mail address", "a@example.org": "an address or e-mail address",
                "user@localhost": "an address or e-mail address", "seen at 192.0.2.7": "an address or e-mail address",
                "2001:db8::7": "an address or e-mail address", "Town ١٢": "holds a digit"}
caught = {v: [w for w, x in city_problems(["Accra", v]) if x == v] for v in PLANTED_CITY}
ok("each planted host value in a city field fails the guard, for its own reason",
   all(caught[v] == [w] for v, w in PLANTED_CITY.items()), caught)
ok(f"the distinct-value cap defaults to {CITY_MAX_DEFAULT:,} (LG_CITY_GUARD_MAX unset)",
   city_max_setting() is not None or city_max() == CITY_MAX_DEFAULT, city_max())
many = [f"Place Name {chr(65 + i // 676)}{chr(97 + i // 26 % 26)}{chr(97 + i % 26)}" for i in range(CITY_MAX_DEFAULT + 1)]
ok(f"more than {CITY_MAX_DEFAULT:,} distinct values in a city field fails the guard, {CITY_MAX_DEFAULT:,} pass",
   any(w.startswith("more than") for w, _ in city_problems(many, CITY_MAX_DEFAULT))
   and not city_problems(many[:CITY_MAX_DEFAULT], CITY_MAX_DEFAULT), city_problems(many, CITY_MAX_DEFAULT)[:2])
_saved = os.environ.get("LG_CITY_GUARD_MAX")
os.environ["LG_CITY_GUARD_MAX"] = "3"
tuned = city_max(), bool(city_problems(["Accra", "Kumasi", "Takoradi", "Tema"]))
if _saved is None:
    os.environ.pop("LG_CITY_GUARD_MAX", None)
else:
    os.environ["LG_CITY_GUARD_MAX"] = _saved
ok("the cap is tunable: LG_CITY_GUARD_MAX=3 makes four distinct places fail", tuned == (3, True), tuned)

print("3a. The NEVER-MASK data guard, on a live-shaped fixture and planted cases")
HEX12 = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{12}(?![0-9A-Za-z])")
HEX32 = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{32}(?![0-9A-Za-z])")
# a dotted name: labels joined by dots, the last one starting with a letter and at least two long (android.vo1d,
# files.example.org); a version (1.1, 10.0.19045, TLSv1.2) or an abbreviation (D.C.) is not one
NAME_DOTTED = re.compile(r"(?<![\w.-])[\w-]+(?:\.[\w-]+)*\.[^\W\d_][\w-]+(?![\w-])")
# source (the blocklist report's list names, "<provider domain> - <list>"): a dotted value fails only when its last
# label is a real top-level domain AND it is not one of the known list names below (lower case)
# (the list names the demo data holds, 1 Dec; a new list name with a real TLD fails until it is added here)
KNOWN_SOURCES = frozenset("""
blocklist.de - all|blocklist.de - courier pop3 abuse|blocklist.de - imap abuse|blocklist.de - mail abuse
blocklist.de - pop3 abuse|blocklist.de - postfix abuse|blocklist.de - ssh abuse|dataplane.org - ssh attempts
dataplane.org - ssh password attempts
""".strip().replace("\n", "|").split("|"))
THREAT_FIELDS = ("infection", "tag", "family")
EXTRA_KNOWN = set()                  # names a planted case adds for one check (never written anywhere)
_KNOWN = {}


def known_threat_names():
    """The threat names the platform knows (lower case), read only: the shipped reference names
    (hostmask.shipped_names), the Malpedia look-up record data/malpedia_names.json (a name Malpedia answered, and the
    family id it answered with), and the offline name sources in data/ (offline_names: MISP Galaxy's names and
    synonyms, MITRE ATT&CK's names)."""
    if "names" not in _KNOWN:
        names = set(hostmask.shipped_names())
        data = os.path.join(PLATFORM, "data")
        counts = {"shipped": len(names)}
        try:
            with open(os.path.join(data, "malpedia_names.json"), encoding="utf-8") as fh:
                m = json.load(fh) or {}
        except (OSError, ValueError):
            m = {}
        n0 = len(names)
        for k, x in m.items() if isinstance(m, dict) else ():
            fam = str((x or {}).get("family") or "") if isinstance(x, dict) else ""
            if fam:
                names.add(str(k).strip().lower())
                names.add(fam.split(":", 1)[-1].strip().lower())
        counts["malpedia_names.json"] = len(names) - n0
        for fname in ("names_misp_galaxy.json", "names_attack.json"):
            try:
                with open(os.path.join(data, fname), encoding="utf-8") as fh:
                    doc = json.load(fh) or {}
            except (OSError, ValueError):
                doc = {}
            n0 = len(names)
            for e in doc.get("entries") or [] if isinstance(doc, dict) else ():
                if isinstance(e, dict) and e.get("name"):
                    names.add(str(e["name"]).strip().lower())
                    names.update(str(s).strip().lower() for s in e.get("synonyms") or [] if s)
            counts[fname] = len(names) - n0
        _KNOWN["names"], _KNOWN["counts"] = frozenset(names), counts
    return _KNOWN["names"] | EXTRA_KNOWN


def threat_dotted(s):
    """infection, tag and family (the architect, 1 Dec): a dotted value fails only when its last label is a real
    top-level domain (tld_host) AND the whole value is not a known threat name."""
    return tld_host(s) and s.strip().lower() not in known_threat_names()


def leaf(path):
    """The last name of a flattened path: "a.b" -> "b", "a[]" -> "a", "a[].b" -> "b"."""
    return path.rsplit(".", 1)[-1].replace("[]", "")


def never_mask_path(path):
    return path in NMS or leaf(path) in NMS


def flatten(value, path):
    """(path, text) for every leaf value: a dict's keys as "path.key", a list's items as "path[]"."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flatten(v, f"{path}.{k}")
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from flatten(v, f"{path}[]")
    elif value is not None and not isinstance(value, bool):
        yield path, str(value)


def guard_trips(path, value):
    """The reasons a NEVER-MASK value fails the data guard ([] = it holds none of them)."""
    s = str(value).strip()
    if not s:
        return []
    f = leaf(path)
    out = []
    if _holds_email(s):
        out.append("an e-mail address")
    elif _FC.holds_address(s):
        out.append("an address")
    if HEX12.search(s):
        out.append("twelve hex digits")
    if HEX32.search(s):
        out.append("32 hex digits")
    if f in CITY_FIELDS:                                 # the city fields' own rule for dots (4a): a real TLD
        dotted = tld_host(s)
    elif f in THREAT_FIELDS:
        dotted = threat_dotted(s)
    elif f == "source":                              # the same two conditions, with the known list names
        dotted = tld_host(s) and s.strip().lower() not in (KNOWN_SOURCES | EXTRA_KNOWN)
    else:
        dotted = bool(NAME_DOTTED.search(s))
    if dotted:
        out.append("a dotted name")
    return out


def shape(v):
    """A value's shape only (letters a, digits 9, the rest kept), never the value itself."""
    return re.sub(r"\d", "9", re.sub(r"[^\W\d_]", "a", v))[:40]


def run_guard(docs):
    """{(path, reason): [records, {shapes}]} over documents (dicts), NEVER-MASK paths only."""
    trips = {}
    for d in docs:
        n = int(d.pop("__n", 1)) if isinstance(d, dict) else 1
        for k, v in d.items():
            for p, s in flatten(v, k):
                if never_mask_path(p):
                    for why in guard_trips(p, s):
                        t = trips.setdefault((p, why), [0, set()])
                        t[0] += n
                        t[1].add(shape(s))
    return trips


def show_trips(trips):
    return {f"{p}: {w}": f"{t[0]:,} records, shapes {sorted(t[1])[:3]}" for (p, w), t in sorted(trips.items())}


# shaped like the live data (the value shapes the reviewer's counts and the demo evidence give for these fields, no
# live value): numbers and codes, catalogue ids, versions, ciphers, threat names, list names; every value made up
KNOWN = next((n for n in sorted(hostmask.shipped_names()) if NAME_DOTTED.search(n)), "")
FIXTURE_DOCS = [
    {"error_code": "0", "errorcode": "2", "http_code": "200", "opcode": "5", "vendor_id": "14988",
     "major_error_code": "Cease", "protocol_error_code": "0A000", "startup_error_code": "28000",
     "threat_tactic_id": "TA0001", "threat_technique_id": "T1190", "vulnerability_id": "CVE-2026-00001",
     "vulnerability_score": "9.8", "serverid_version": "2.0", "ssl_version": "TLSv1.2", "application": "3.25204",
     "selected_cipher": "aes128-ctr", "state": "open", "tag": "iot;made-up", "infection": "made-up-beacon",
     "family": KNOWN or "Sample-Family", "source": "blocklist.example - made up list", "src_region": "MADE-UP-WEST",
     "dst_region": "EUROPE (UNKNOWN COUNTRY)", "src_city": "Washington D.C.", "sector": "Made Up, Example, and Sample",
     "asn": "64500", "port": "2000", "geo": "KE", "__n": 3},
    {"made_up_block": {"state": "1", "http_code": ["301", "404"]}, "count": "12", "device_type": "MADE-UP-NVR"},
]
EXTRA_KNOWN.add("blocklist.example - made up list")         # the fixture's list name, as a known list name
ok("the live-shaped fixture passes the data guard (0 trips)", not run_guard([dict(d) for d in FIXTURE_DOCS]),
   show_trips(run_guard([dict(d) for d in FIXTURE_DOCS])))
EXTRA_KNOWN.discard("blocklist.example - made up list")
ok("...source: a list name with a real TLD fails unless it is a known list name",
   "a dotted name" in guard_trips("source", "blocklist.example - made up list")
   and not guard_trips("source", "made up list without a domain"))
PLANTED = [  # (document, the path that must trip, its reason)
    ({"vendor_id": "001a2b3c4d5e"}, "vendor_id", "twelve hex digits"),
    ({"error_code": "0123456789abcdef0123456789ABCDEF"}, "error_code", "32 hex digits"),
    ({"opcode": "192.0.2.44"}, "opcode", "an address"),
    ({"http_code": "0:1a:2b:3c:4d:5e"}, "http_code", "an address"),
    ({"state": "2001-db8--9"}, "state", "an address"),
    ({"vulnerability_id": ".".join(reversed("192.0.2.9".split("."))) + ".in-addr.arpa"}, "vulnerability_id", "an address"),
    ({"threat_technique_id": "files.example.org"}, "threat_technique_id", "a dotted name"),
    ({"family": "host.example.org"}, "family", "a dotted name"),
    ({"source": "files.example.org"}, "source", "a dotted name"),
    ({"source": "blocklist.example - pc1.example.org"}, "source", "a dotted name"),
    ({"application": "user@localhost"}, "application", "an e-mail address"),
    ({"made_up_block": {"src_region": "planted@example.org"}}, "made_up_block.src_region", "an e-mail address"),
    ({"tag": ["iot", "001A2B3C4D5E"]}, "tag[]", "twelve hex digits"),
    ({"made_up_list": [{"vendor_id": "a＠example.org"}]}, "made_up_list[].vendor_id", "an e-mail address"),
    ({"src_city": "pc17.example.org"}, "src_city", "a dotted name"),
]
miss = []
for doc, path, why in PLANTED:
    got = run_guard([doc])
    if (path, why) not in got:
        miss.append((path, why, sorted(got)))
ok("each planted value trips the data guard for its own reason, nested values and lists too", not miss, miss)
known_threat_names()
print("   known threat names read: " + ", ".join(f"{k} {n:,}" for k, n in _KNOWN["counts"].items()))
THREAT_PASS = ("android.badbox2", "win.emotet", "elf.mirai", "android.vo1d", "win.play")
THREAT_FAIL = ("pc17.corp.example.org", "mail.lakeside-bank.example", "host.example.org")
bad = [(f, v) for f in THREAT_FIELDS for v in THREAT_PASS if guard_trips(f, v)]
ok("infection, tag, family: android.badbox2, win.emotet, elf.mirai pass (last label not a real top-level domain)",
   not bad, bad)
bad = [(f, v) for f in THREAT_FIELDS for v in THREAT_FAIL if "a dotted name" not in guard_trips(f, v)]
ok("...pc17.corp.example.org, mail.lakeside-bank.example, host.example.org fail", not bad, bad)
PLANTED_KNOWN = "win.madeup.app"                     # a made-up threat name whose last label is a real TLD (.app)
before = [f for f in THREAT_FIELDS if "a dotted name" in guard_trips(f, PLANTED_KNOWN)]
EXTRA_KNOWN.add(PLANTED_KNOWN)
during = [f for f in THREAT_FIELDS if guard_trips(f, PLANTED_KNOWN)]
EXTRA_KNOWN.discard(PLANTED_KNOWN)
after = [f for f in THREAT_FIELDS if "a dotted name" in guard_trips(f, PLANTED_KNOWN)]
ok(f"...a made-up name ending in a real TLD ({PLANTED_KNOWN}) fails unless it is in the known list, passes while it is",
   before == list(THREAT_FIELDS) and not during and after == list(THREAT_FIELDS), (before, during, after))
ok("...no exemption: 32 hex digits in a nested NEVER-MASK path (made_up.vendor_id) trip",
   ("made_up.vendor_id", "32 hex digits") in run_guard([{"made_up": {"vendor_id": "f" * 32}}]))

print("3b. The data guard's two modes and its results file")
ok("the frozen demo's hash means hard; any other hash (or none) means report-only",
   guard_mode(FROZEN_DEMO_DBHASH) == "hard" and guard_mode("0" * 32) == "report-only" and guard_mode(None) == "report-only")
ok("a trip fails in hard mode and is only reported in report-only mode; a clean result is ok in both",
   (judge(False, "hard"), judge(False, "report-only"), judge(True, "hard"), judge(True, "report-only"))
   == ("FAIL", "report", "ok", "ok"))
ok("the mode line names the mode (and in report-only mode the number of trips)",
   mode_line("hard", 0) == "data guard: hard (frozen demo 3fa0ff54…)"
   and mode_line("report-only", 7) == "data guard: report-only, database is not the frozen demo, 7 trips")
import tempfile  # noqa: E402
with tempfile.TemporaryDirectory() as _td:
    _saved_out = os.environ.get("LG_DATA_GUARD_OUT")
    os.environ["LG_DATA_GUARD_OUT"] = _td
    _p = results_file("planted")
    os.environ["LG_DATA_GUARD_OUT"] = os.path.join(PLATFORM, "data")
    _in_data = results_file("planted")
    if _saved_out is None:
        os.environ.pop("LG_DATA_GUARD_OUT", None)
    else:
        os.environ["LG_DATA_GUARD_OUT"] = _saved_out
    # planted trips from planted values: the file gets field names, shapes and counts, never the values
    _planted_vals = {"opcode": "192.0.2.44", "application": "user@localhost", "vendor_id": "001a2b3c4d5e",
                     "source": "files.example.org"}
    _tr = run_guard([{f: v} for f, v in _planted_vals.items()])
    _shape_of = {"an address": "address", "an e-mail address": "email", "twelve hex digits": "hex12",
                 "32 hex digits": "hex32", "a dotted name": "dotted_name"}
    _doc = write_results(_p, "report-only", [(leaf(p), _shape_of[w], t[0]) for (p, w), t in sorted(_tr.items())])
    _raw = open(_p, encoding="utf-8").read()
    _back = json.loads(_raw)
ok("the results file goes to LG_DATA_GUARD_OUT, never under data/", _p.startswith(_td)
   and not os.path.realpath(_in_data).startswith(os.path.realpath(os.path.join(PLATFORM, "data"))), (_p, _in_data))
ok("the results file has the fixed shape (version 1, written_at, database, trips of field, shape, count)",
   not results_problems(_back, CL) and _back["database"] == "other" and len(_back["trips"]) >= 4,
   results_problems(_back, CL) or _back)
ok("...and holds no value: none of the planted values (nor a part of one) is in it",
   not any(x in _raw for v in _planted_vals.values() for x in (v, v.split("@")[-1], v.split(".")[0] + "."))
   and "@" not in _raw, _raw[:400])
ok("...a document with a value, an unknown field or a shape not in SHAPES is refused by the shape check",
   results_problems(dict(_back, trips=[{"field": "opcode", "shape": "address", "count": 1, "value": "x"}]), CL)
   and results_problems(dict(_back, trips=[{"field": "made_up", "shape": "address", "count": 1}]), CL)
   and results_problems(dict(_back, trips=[{"field": "opcode", "shape": "an address", "count": 1}]), CL))
import contextlib  # noqa: E402
import io  # noqa: E402
_m0, _d0, _c0, _f0 = MODE, len(DATA_TRIPS), checks, list(fails)
_said = io.StringIO()
with contextlib.redirect_stdout(_said):                 # the planted lines' own output is kept out of the log
    MODE = "report-only"
    data_ok("(planted) a data-content trip in report-only mode", False, trips=[("opcode", "address", 1)])
    _report_only = (checks, list(fails)) == (_c0, _f0)
    MODE = "hard"
    data_ok("(planted) the same trip in hard mode", False, trips=[("opcode", "address", 1)])
    _hard = fails[len(_f0):] == ["(planted) the same trip in hard mode"]
MODE, checks, fails[:] = _m0, _c0, _f0
_report_only = _report_only and "report-only: 1 counted" in _said.getvalue()
del DATA_TRIPS[_d0:]
ok("data_ok: report-only counts the trip and fails nothing; hard fails it (then both planted lines are taken back)",
   _report_only and _hard)
ok("...while a planted case stays hard in either mode (the planted checks above use ok(), not data_ok())",
   ("opcode", "an address") in run_guard([{"opcode": "192.0.2.44"}]))

ok("LG_DATA_GUARD_REQUIRE=hard: a database that is not the frozen demo (or whose hash is unreadable) fails the check",
   bool(require_problem("hard", "report-only")) and bool(require_problem("HARD", guard_mode(None))))
ok("...with the frozen demo it passes; without the switch a non-demo database stays report-only (exit 0)",
   require_problem("hard", guard_mode(FROZEN_DEMO_DBHASH)) == "" and require_problem(None, "report-only") == ""
   and require_problem("", guard_mode("0" * 32)) == "")
import db_target  # noqa: E402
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

_tmp_base = _tmp(tempfile.mkdtemp(prefix="lg-field-classes-"))   # a platform folder with no .env
_saved_db = {k: os.environ.pop(k) for k in ("MONGO_HOST", "MONGO_PORT") if k in os.environ}
_none = db_target.mongo(need=False, base=_tmp_base)
os.environ.update(_saved_db)
os.rmdir(_tmp_base)
ok("nothing set (no MONGO_HOST/MONGO_PORT in the environment or .env): tests/db_target.py gives no database, so the "
   "database part exits 77 and connects to nothing", _none is None, _none)
ok("this check's own source holds no database write call (db_target.writes_in: read-only under LG_LIVE_READONLY=1)",
   not db_target.writes_in(os.path.abspath(__file__)), db_target.writes_in(os.path.abspath(__file__)))

print("2-3. The configured database (read only): every field classified, the NEVER-MASK claims hold")
REQUIRE = os.environ.get("LG_DATA_GUARD_REQUIRE")
_target = db_target.mongo(need=False)             # never a default; a refused live port stops here (exit 3)
if _target is None:
    _rp = require_problem(REQUIRE, "none")
    if _rp:
        print(_rp)
    print(f"\n{checks - len(fails)} of {checks} field class checks passed" + (f"; FAILED: {fails}" if fails else ""))
    if fails or _rp:
        sys.exit(1)
    print(f"SKIPPED: {db_target.NOT_SET_DB}")
    sys.exit(77)
import needs_db  # noqa: E402
needs_db.require()
from dotenv import dotenv_values  # noqa: E402
from pymongo import MongoClient  # noqa: E402
import db_connect  # noqa: E402
import geo  # noqa: E402
E = {**dotenv_values(os.path.join(PLATFORM, ".env")), **os.environ}
_kw = dict(db_connect.kwargs(E.get), host=_target[0], port=_target[1])    # host and port from db_target, TLS as set
db = MongoClient(**_kw, username=E.get("MONGO_USER") or None, password=E.get("MONGO_PASSWORD") or None,
                 authSource=E.get("MONGO_AUTH_SOURCE") or "admin", serverSelectionTimeoutMS=8000)[E.get("MONGO_DB") or "shadowserver"]
try:
    DB_HASH = db.command("dbHash").get("md5")
except Exception as exc:                          # noqa: BLE001  (no right to read the hash: not known to be the demo)
    DB_HASH = None
    print(f"   the database's hash could not be read ({type(exc).__name__}): not known to be the frozen demo")
MODE = guard_mode(DB_HASH)
print(f"   data guard mode: {MODE} (database hash {str(DB_HASH)[:12]})")
colls = [c for c in db.list_collection_names() if not c.startswith(("system.", "files_", "discovered_fields_", "lg_"))]
seen = {}
for c in colls:
    for r in db[c].aggregate([{"$sample": {"size": 2000}}, {"$project": {"kv": {"$objectToArray": "$$ROOT"}}},
                              {"$unwind": "$kv"}, {"$group": {"_id": "$kv.k"}}]):
        seen.setdefault(r["_id"], c)
if not seen:
    print("FAIL the database holds no report records: needs loaded report data (the demo seed: tests/ci_seed.py)")
    sys.exit(1)
print(f"   {len(colls)} collections, {len(seen)} field names")
_uncl = set(seen) - set(CL)
data_ok("every field the database holds is classified", not _uncl,
        sorted((f, seen[f]) for f in _uncl)[:20] if MODE == "hard" else "")
if _uncl:
    print(f"   unclassified field names in the data: {len(_uncl)} (not in the results file: its fields are the list's)")
GROUP_LIMIT = 20000
trips, wide, odd, capped, threat_pass, source_before, odd_n = {}, {}, {}, [], {}, {}, {}


def add_trips(found):
    for key, (n, shapes) in found.items():
        t = trips.setdefault(key, [0, set()])
        t[0] += n
        t[1] |= shapes


for f in NM:
    vals = {}
    for c in colls:
        rows = list(db[c].aggregate([{"$match": {f: {"$exists": True}}}, {"$group": {"_id": "$" + f, "n": {"$sum": 1}}},
                                     {"$limit": GROUP_LIMIT}], allowDiskUse=True))
        if len(rows) >= GROUP_LIMIT:
            capped.append((f, c))
        add_trips(run_guard([{f: r["_id"], "__n": r["n"]} for r in rows]))
        if f == "source":                            # what trips with no known list name at all
            for r in rows:
                for _p, s in flatten(r["_id"], f):
                    if tld_host(s):
                        source_before[s] = source_before.get(s, 0) + r["n"]
        if f in THREAT_FIELDS:                       # the dotted values that pass, and by which condition
            for r in rows:
                for _p, s in flatten(r["_id"], f):
                    if NAME_DOTTED.search(s) and not threat_dotted(s):
                        why = " and ".join(w for w, c in (("last label not a real top-level domain", not tld_host(s)),
                                                         ("a known threat name", s.strip().lower() in known_threat_names()))
                                           if c)
                        k = (f, why)
                        threat_pass[k] = threat_pass.get(k, 0) + r["n"]
        for r in rows:
            k = "" if r["_id"] is None else str(r["_id"])
            vals[k] = vals.get(k, 0) + r["n"]
    if not vals:
        continue
    numeric = all(v.isdigit() for v in vals if v)
    if CL[f]["kind"] == "closed vocabulary" and not numeric and len(vals) > CLOSED_MAX:
        wide[f] = len(vals)
    if CL[f]["kind"] == "geolocation output":
        if f.endswith("geo"):
            o = [v for v in vals if v and not re.fullmatch(r"[A-Z]{2}", v)]
        elif f.endswith("asn"):
            o = [v for v in vals if v and not v.isdigit()]
        else:                                     # a place name, or the geolocation's own "EUROPE (UNKNOWN COUNTRY)"
            o = [v for v in vals if v and not geo.place_shape(v) and not GEO_UNKNOWN.fullmatch(v)]
        if o:
            odd[f] = o[:5]
            odd_n[f] = len(o)
# nested values: every top-level key whose value is a document or a list, flattened, NEVER-MASK paths only
nested_keys = 0
for c in colls:
    keys = [r["_id"] for r in db[c].aggregate([{"$project": {"kv": {"$objectToArray": "$$ROOT"}}}, {"$unwind": "$kv"},
                                              {"$match": {"kv.v": {"$type": ["object", "array"]}}},
                                              {"$group": {"_id": "$kv.k"}}], allowDiskUse=True)]
    for k in keys:
        if k in NMS:                                 # read whole above (its lists and documents flattened there)
            continue
        nested_keys += 1
        add_trips(run_guard({k: d.get(k)} for d in db[c].find({k: {"$type": ["object", "array"]}}, {k: 1, "_id": 0})))
print(f"   the data guard read {len(NM)} NEVER-MASK fields in {len(colls)} collections and {nested_keys} nested keys"
      + (f"; distinct values capped at {GROUP_LIMIT:,} in {capped}" if capped else ""))
print(f"   source, with no known list name: {len(source_before)} distinct values, {sum(source_before.values()):,} records "
      f"would trip (a real top-level domain); {len(KNOWN_SOURCES)} known list names"
      + (": " + "; ".join(f"{v!r} {n:,}{' (known)' if v.strip().lower() in KNOWN_SOURCES else ''}"   # the demo's own
                          for v, n in sorted(source_before.items())) if MODE == "hard" else ""))
print("   dotted values in infection, tag and family that pass, by condition (records):"
      + ("".join(f"\n     {f}: {w} = {n:,}" for (f, w), n in sorted(threat_pass.items())) if threat_pass else " none"))
if trips:
    print("   the data guard's trips (field: reason = records):")
    for (p, w), t in sorted(trips.items(), key=lambda kv: (-kv[1][0], kv[0])):
        print(f"     {p}: {w} = {t[0]:,} records" + (f" (shapes {sorted(t[1])[:3]})" if MODE == "hard" else ""))
SHAPE_OF = {"an address": "address", "an e-mail address": "email", "twelve hex digits": "hex12",
            "32 hex digits": "hex32", "a dotted name": "dotted_name"}
_gt = {}
for (p, w), t in trips.items():
    k = (leaf(p), SHAPE_OF[w])
    _gt[k] = _gt.get(k, 0) + t[0]
data_ok("no NEVER-MASK field (nested too) holds twelve or 32 hex digits, an address, an e-mail address or a dotted name "
        "outside the known-name lists", not trips, show_trips(trips), [(f, s, n) for (f, s), n in sorted(_gt.items())])
data_ok(f"each closed vocabulary of words holds at most {CLOSED_MAX} distinct values", not wide, wide,
        [(f, "wide_vocabulary", n) for f, n in sorted(wide.items())])
data_ok("each geolocation output holds country codes, AS numbers or place names", not odd,
        odd if MODE == "hard" else "", [(f, "not_geo_shaped", n) for f, n in sorted(odd_n.items())])

print("4b. The city fields' data guard on the configured database (read only)")
city_bad, city_seen, city_trips = {}, {}, {}
for f in CITY_FIELDS:
    vals = set()
    for c in colls:
        for r in db[c].aggregate([{"$match": {f: {"$exists": True}}}, {"$group": {"_id": "$" + f}},
                                  {"$limit": GROUP_LIMIT}], allowDiskUse=True):
            if r["_id"] not in (None, ""):
                vals.add(str(r["_id"]))
    city_seen[f] = len(vals)
    probs = city_problems(vals)
    if probs:
        city_bad[f] = [(w, x if w.startswith("more than") else shape(x)) for w, x in probs[:5]]   # shapes, no value
    for w, x in probs:
        s = ("city_cap" if w.startswith("more than") else "dotted_city" if w == "a dotted host name"
             else "digit_city" if w == "holds a digit" else "email" if (_holds_email(x) or "@" in x or "＠" in x)
             else "address")
        n = x if s == "city_cap" else 1                       # distinct values (the cap: how many there are)
        city_trips[(f, s)] = city_trips.get((f, s), 0) + n
print("   distinct values: " + ", ".join(f"{f} {n}" for f, n in city_seen.items()) + f"; cap {city_max():,}")
data_ok(f"src_city, city and dst_city: at most {city_max():,} distinct values each, none an address, an e-mail address, a "
        "dotted host name or a value with a digit", not city_bad, city_bad,
        [(f, s, n) for (f, s), n in sorted(city_trips.items())])
data_ok("...and the database holds city values to judge", sum(city_seen.values()) > 0, city_seen)

ntrips = sum(int(n) for _, _, n in DATA_TRIPS)
print(mode_line(MODE, ntrips))
_out = results_file("check_field_classes")
write_results(_out, MODE, DATA_TRIPS)
print(f"   results file: {_out} ({len(DATA_TRIPS)} trip lines, {ntrips:,} counted)")
_back = json.load(open(_out, encoding="utf-8"))
ok("the results file has the fixed shape; every shape emitted is in field_classes.DATA_GUARD_SHAPES",
   not results_problems(_back, CL) and _back["database"] == ("frozen-demo" if MODE == "hard" else "other"),
   results_problems(_back, CL)[:5])
_req = require_problem(REQUIRE, MODE)
if _req:
    print(_req)
print(f"\n{checks - len(fails)} of {checks} field class checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails or _req else 0)
