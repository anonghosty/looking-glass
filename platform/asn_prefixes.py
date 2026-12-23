# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The address ranges that AS numbers announce, for installations whose Settings list AS numbers and no address ranges.

The signed daily report feed (report_map.py) can carry one generic table under the top-level key "asn_prefixes": origin
AS numbers of the global routing table with the prefixes each announces, the same for every installation. Without a
table (the feed carries none yet) every number that converts to an address is masked in this mode, as before:
  "asn_prefixes": {"format": 1, "generated": "YYYY-MM-DDTHH:MM:SSZ", "table": {"64496": ["192.0.2.0/24", ...], ...}}
It is taken only from a feed that report_map accepted (the shipped copy whose SHA-256 is FEED_SHA256, or a download
whose signature, serial and generated time passed verify_feed and check_feed_order), and only when its shape passes
problems() below. It is used for one thing: deciding which numbers in report text are masked (privacy.py). It is
never sent to a browser except the listed AS numbers' own ranges to an administrator on Settings, never written to a
log, and never part of an export; no alias or name depends on it.

The shape (problems): format 1; a generated time (UTC) no more than 10 minutes ahead; a table of at most MAX_ASNS AS
numbers, MAX_TOTAL prefixes and MAX_TABLE_BYTES of prefix text; each AS number a plain decimal 1..4294967295 other
than 23456 (AS_TRANS) and 4294967295; each list of 1..MAX_PER_ASN prefixes, each a network written in its canonical
form with no host bits, no shorter than /8 (IPv4) or /19 (IPv6).
Freshness (usable): the table's own generated time is at most MAX_AGE_S old, a shorter limit than the feed's; an older
table is not used, while the rest of the feed may be.
Files (data/): asn_prefixes.json (the table of the feed in use, written only by take()), asn_ranges_added.json (the
ranges an administrator added on Settings).
"""
import ipaddress
import json
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone

SECTION = "asn_prefixes"
FORMAT = 1
MAX_AGE_S = 14 * 86400          # the table's own limit: 14 daily feeds missed in a row, then it is not used
SKEW_S = 10 * 60
MIN_V4, MIN_V6 = 8, 19          # no prefix shorter than these
# The caps fit inside the feed's own size cap (report_map.MAX_BYTES, 4,000,000 bytes, applied to the whole feed before
# its signature is checked): the table at most 3,000,000 bytes as JSON, leaving 1,000,000 for the rest of the feed
# (about 285,000 bytes today). A larger table waits for a compact encoding and a measured size.
MAX_ASNS = 90_000               # origin AS numbers (about 75,000 in the global routing table)
MAX_TOTAL = 170_000             # prefixes in the whole table (3,000,000 bytes at about 17 bytes a prefix)
MAX_PER_ASN = 32_768            # prefixes of one AS number
MAX_TABLE_BYTES = 3_000_000     # the table as JSON
MAX_ADDED = 500                 # ranges an administrator adds on Settings (the same count as Settings' own ranges)
STORE, ADDED = "asn_prefixes.json", "asn_ranges_added.json"
ASN_MAX = 4294967295
RESERVED_ASNS = frozenset((23456, 4294967295))
SECTION_KEYS = frozenset(("format", "generated", "table", "scope", "attribution"))
TEXT_KEYS = ("scope", "attribution")    # e.g. "This product utilizes data provided by RouteViews (www.routeviews.org)"
_ASN_RX = re.compile(r"\A[1-9][0-9]{0,9}\Z")
_GEN_RX = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_CIDR_RX = re.compile(r"\A[0-9A-Fa-f:.]{2,39}/\d{1,3}\Z")


def _now():
    return datetime.now(timezone.utc)


def generated_at(stamp):
    """A generated time (YYYY-MM-DDTHH:MM:SSZ) as a UTC datetime, else None."""
    if not isinstance(stamp, str) or not _GEN_RX.match(stamp):
        return None
    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def asn_ok(k):
    """Is k an AS number as the table writes it (a plain decimal, no leading zero, not reserved)?"""
    return isinstance(k, str) and bool(_ASN_RX.match(k)) and int(k) <= ASN_MAX and int(k) not in RESERVED_ASNS


def network(s):
    """A prefix written in its canonical form with no host bits and not shorter than the floor, as a network; else
    None."""
    if not isinstance(s, str) or not _CIDR_RX.match(s):
        return None
    try:
        n = ipaddress.ip_network(s, strict=True)
    except ValueError:
        return None
    if n.prefixlen < (MIN_V4 if n.version == 4 else MIN_V6) or str(n) != s.lower():
        return None
    return n


def problems(section, now=None, check_age=False):
    """What makes this table unusable ([] when none). The messages name counts and rules, never a table value."""
    if not isinstance(section, dict):
        return ["the address ranges table is not an object"]
    probs = []
    extra = set(section) - SECTION_KEYS
    if extra:
        probs.append(f"the address ranges table has {len(extra)} unknown field(s)")
    for k in TEXT_KEYS:                       # read and ignored: plain text of at most 200 characters
        v = section.get(k)
        if v is not None and not (isinstance(v, str) and len(v) <= 200 and v.isprintable()):
            probs.append(f"the address ranges table's {k} is not a short line of text")
    if section.get("format") != FORMAT:
        probs.append(f"the address ranges table has format {str(section.get('format'))[:10]!r} (this installation reads {FORMAT})")
    gen = generated_at(section.get("generated"))
    now = now or _now()
    if gen is None:
        probs.append("the address ranges table carries no generated time (YYYY-MM-DDTHH:MM:SSZ, UTC)")
    elif gen > now + timedelta(seconds=SKEW_S):
        probs.append("the address ranges table's generated time is in the future")
    elif check_age and (now - gen).total_seconds() > MAX_AGE_S:
        probs.append(f"the address ranges table is more than {MAX_AGE_S // 86400} days old")
    table = section.get("table")
    if not isinstance(table, dict) or not table:
        return probs + ["the address ranges table holds no AS numbers"]
    if len(table) > MAX_ASNS:
        return probs + [f"the address ranges table holds more than {MAX_ASNS} AS numbers"]
    total = size = bad_asn = bad_list = bad_prefix = 0
    for k, v in table.items():
        size += len(str(k)) + 6
        if not asn_ok(k):
            bad_asn += 1
            continue
        if not isinstance(v, list) or not 0 < len(v) <= MAX_PER_ASN:
            bad_list += 1
            continue
        total += len(v)
        if total > MAX_TOTAL:
            return probs + [f"the address ranges table holds more than {MAX_TOTAL} prefixes"]
        for s in v:
            size += len(s) + 3 if isinstance(s, str) else 0
            if network(s) is None:
                bad_prefix += 1
        if size > MAX_TABLE_BYTES:
            return probs + [f"the address ranges table is larger than {MAX_TABLE_BYTES} bytes of prefixes"]
    if bad_asn:
        probs.append(f"{bad_asn} key(s) of the address ranges table are not a usable AS number")
    if bad_list:
        probs.append(f"{bad_list} AS number(s) of the address ranges table have no list of 1 to {MAX_PER_ASN} prefixes")
    if bad_prefix:
        probs.append(f"{bad_prefix} prefix(es) of the address ranges table are not a network in canonical form of at "
                     f"least /{MIN_V4} (IPv4) or /{MIN_V6} (IPv6)")
    return probs


# ------------------------------------------------------------------ taking the table of an accepted feed

def _write_private(path, data):
    """A new file (0600, never through a link) renamed into place."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        os.unlink(tmp)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def take(feed, feed_sha, data_dir, now=None):
    """Keep the table of a feed report_map has accepted (shipped and pinned, or signed and in order). Returns a short
    status line (no table values). A feed without a table, or with one that fails the shape or the freshness rule,
    leaves the stored table alone; it is not used once it is older than MAX_AGE_S (usable)."""
    section = feed.get(SECTION) if isinstance(feed, dict) else None
    if section is None:
        return "no address ranges table in the feed"
    now = now or _now()
    probs = problems(section, now, check_age=True)
    feed_gen = generated_at(feed.get("generated"))
    gen = generated_at(section.get("generated")) if isinstance(section, dict) else None
    if not probs and feed_gen and gen and gen > feed_gen + timedelta(seconds=SKEW_S):
        probs.append("the address ranges table is newer than the feed that carries it")
    if probs:
        return "address ranges table refused: " + "; ".join(probs)[:300]
    body = json.dumps({"feed_sha256": str(feed_sha or "")[:64], SECTION: section}, separators=(",", ":"),
                      sort_keys=True).encode()
    _write_private(os.path.join(data_dir, STORE), body)
    _CACHE.clear()
    return f"address ranges table of {section['generated']} taken ({len(section['table'])} AS numbers)"


# ------------------------------------------------------------------ reading it (privacy.py, Settings)

_CACHE = {}                     # at most one entry per kind ("store", "shipped", "table", "added"): _put replaces it
_LOCK = threading.Lock()


def _put(key, value):
    """Keep one entry per kind (key[0]): a new table version, file or AS number list replaces the old one."""
    for k in [k for k in _CACHE if k[0] == key[0]]:
        del _CACHE[k]
    _CACHE[key] = value


def _sig(path):
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _read_nofollow(path, cap):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    with os.fdopen(fd, "rb") as f:
        raw = f.read(cap + 1)
    return raw if len(raw) <= cap else None


def _candidates(data_dir):
    """[(generated datetime, section, source)] of the stored table and of the shipped feed copy whose SHA-256 is the
    code's pin. Read again only when a file changes."""
    import hashlib
    import report_map
    out = []
    p = os.path.join(data_dir, STORE)
    sig = _sig(p)
    if sig is not None:
        key = ("store", p, sig)
        if key not in _CACHE:
            raw = _read_nofollow(p, MAX_TABLE_BYTES + 1_000_000)
            try:
                sec = json.loads(raw.decode("utf-8")).get(SECTION) if raw else None
            except (ValueError, UnicodeDecodeError, AttributeError):
                sec = None
            _put(key, sec if isinstance(sec, dict) else None)
        if _CACHE[key] is not None:
            out.append((generated_at(_CACHE[key].get("generated")), _CACHE[key], "feed in use"))
    p = os.path.join(data_dir, report_map.FEED_COPY)
    sig = _sig(p)
    pin = report_map.code_pin()
    if sig is not None and pin:
        key = ("shipped", p, sig, pin)
        if key not in _CACHE:
            raw = _read_nofollow(p, report_map.MAX_BYTES)
            sec = None
            if raw and hashlib.sha256(raw).hexdigest() == pin:
                try:
                    sec = json.loads(raw.decode("utf-8")).get(SECTION)
                except (ValueError, UnicodeDecodeError, AttributeError):
                    sec = None
            _put(key, sec if isinstance(sec, dict) else None)
        if _CACHE[key] is not None:
            out.append((generated_at(_CACHE[key].get("generated")), _CACHE[key], "shipped copy"))
    return [c for c in out if c[0] is not None]


def current(data_dir):
    """(section, source) of the newest table available (stored or shipped), or (None, why)."""
    with _LOCK:
        cands = _candidates(data_dir)
    if not cands:
        return None, "no address ranges table"
    cands.sort(key=lambda c: c[0], reverse=True)
    return cands[0][1], cands[0][2]


def ranges_for(asns, data_dir, now=None):
    """(networks, key, why) for the listed AS numbers: their announced prefixes when the table is usable for them, else
    (None, None, why). Usable: a table is there, its shape is right (problems), it is at most MAX_AGE_S old, and EVERY
    listed AS number is in it (one missing means the table cannot say which addresses are the constituency's)."""
    asns = sorted({str(a) for a in asns or () if str(a)})
    if not asns:
        return None, None, "no AS numbers listed"
    section, src = current(data_dir)
    if section is None:
        return None, None, src
    now = now or _now()
    gen = generated_at(section.get("generated"))
    if section.get("format") != FORMAT or gen is None or gen > now + timedelta(seconds=SKEW_S):
        return None, None, "the address ranges table is not usable"
    if (now - gen).total_seconds() > MAX_AGE_S:
        return None, None, f"the address ranges table is more than {MAX_AGE_S // 86400} days old"
    table = section.get("table")
    if not isinstance(table, dict) or len(table) > MAX_ASNS:
        return None, None, "the address ranges table is not usable"
    key = ("table", section.get("generated"), src, tuple(asns))
    with _LOCK:
        hit = _CACHE.get(key)
    if hit is not None:
        return hit, key, ""
    nets = []
    for a in asns:
        v = table.get(a)
        if v is None:
            return None, None, "an AS number of the constituency is not in the address ranges table"
        if not isinstance(v, list) or not 0 < len(v) <= MAX_PER_ASN:
            return None, None, "the address ranges table is not usable"
        for s in v:
            n = network(s)
            if n is None:
                return None, None, "the address ranges table is not usable"
            nets.append(n)
    nets = tuple(nets)
    with _LOCK:
        _put(key, nets)
    return nets, key, ""


def derived_by_asn(asns, data_dir, now=None):
    """{asn: [prefix, ...] or None (not in the table)} and the table's state, for the administrators' Settings card."""
    section, src = current(data_dir)
    nets, _key, why = ranges_for(asns, data_dir, now)
    table = (section or {}).get("table") if isinstance(section, dict) else None
    out = {}
    for a in sorted({str(x) for x in asns or ()}, key=lambda x: (len(x), x)):
        v = table.get(a) if isinstance(table, dict) else None
        out[a] = [s for s in v if network(s) is not None][:MAX_PER_ASN] if isinstance(v, list) else None
    return out, {"generated": (section or {}).get("generated", "") if isinstance(section, dict) else "",
                 "used": nets is not None, "why": why}


# ------------------------------------------------------------------ ranges an administrator adds (Settings)

def fingerprint(cidr):
    """A short keyed fingerprint of a range (the first 12 hex of an HMAC-SHA256 of its normalised form, under the
    server's host-reference secret, REF_SECRET: privacy._ID_SECRET). The audit trail records this, never the range."""
    import hashlib
    import hmac
    import privacy
    return hmac.new(privacy._ID_SECRET, f"asn-range:{cidr}".encode(), hashlib.sha256).hexdigest()[:12]


def added(data_dir):
    """[{cidr, fp, by, at}] of the ranges an administrator added; [] when none or unreadable. fp: the fingerprint the
    audit entry recorded when it was added."""
    raw = _read_nofollow(os.path.join(data_dir, ADDED), 512 * 1024)
    try:
        d = json.loads(raw.decode("utf-8")) if raw else {}
    except (ValueError, UnicodeDecodeError):
        return []
    rows = d.get("ranges") if isinstance(d, dict) else None
    out = []
    for r in rows if isinstance(rows, list) else []:
        if isinstance(r, dict) and network(str(r.get("cidr") or "")) is not None:
            fp = str(r.get("fp") or "")
            out.append({"cidr": r["cidr"], "fp": fp if len(fp) == 12 and all(c in "0123456789abcdef" for c in fp)
                        else fingerprint(r["cidr"]), "by": str(r.get("by") or "")[:80], "at": str(r.get("at") or "")[:20]})
    return out[:MAX_ADDED]


def added_networks(data_dir):
    sig = _sig(os.path.join(data_dir, ADDED))
    key = ("added", data_dir, sig)
    with _LOCK:
        if key not in _CACHE:
            _put(key, tuple(network(r["cidr"]) for r in added(data_dir)))
        return _CACHE[key], sig


def _save_added(data_dir, rows):
    _write_private(os.path.join(data_dir, ADDED), json.dumps({"ranges": rows}, indent=1).encode())


def install(app, ctx):
    """Settings -> Constituency, AS numbers only: GET/POST /api/settings/asn-ranges (the 'settings' permission).
    ctx: data_dir, settings, has_perm, csrf_ok, fresh, audit, throttle (auth.Throttle, optional)."""
    from flask import abort, g, jsonify, make_response, request
    import lockouts
    import reqjson
    hp, data_dir, st = ctx["has_perm"], ctx["data_dir"], ctx["settings"]
    lock = threading.Lock()

    def who():
        return (getattr(g, "user", None) or {}).get("user", "")

    def shown(by):
        """Who added a range, as pages name people: the full name, else the person code, never the sign-in name (the
        sign-in name stays in the stored file and the audit trail; review 2026-12-15, B13-1)."""
        import people
        return people.shown(by)

    def view():
        asns = sorted(getattr(st, "asns", set()) or (), key=lambda x: (len(x), x))
        derived, state = derived_by_asn(asns, data_dir)
        return {"asns": [{"asn": a, "derived": derived.get(a), "in_table": derived.get(a) is not None} for a in asns],
                "added": [dict(r, by=shown(r["by"])) if r.get("by") else r for r in added(data_dir)], "table": state,
                "mode": "asn" if getattr(st, "restricted", False) and not list(getattr(st, "nets", []) or []) else "other",
                "max_added": MAX_ADDED, "floor": {"ipv4": MIN_V4, "ipv6": MIN_V6}}

    @app.route("/api/settings/asn-ranges", methods=["GET", "POST"])
    def api_settings_asn_ranges():
        if not hp("settings"):
            return jsonify(error="The address ranges of your AS numbers are for administrators (the 'settings' permission)."), 403
        if request.method == "GET":
            r = make_response(jsonify(view()))
            r.headers["Cache-Control"] = "no-store"
            return r
        if request.mimetype != "application/json":
            return jsonify(error="Send JSON (Content-Type: application/json)."), 415
        if not ctx["csrf_ok"]():
            abort(403)
        if not ctx["fresh"]():
            abort(make_response(jsonify(error=lockouts.old_session(ctx.get("throttle"), request.remote_addr or ""), reauth=True), 403))
        b = reqjson.parsed()
        if not isinstance(b, dict):
            return jsonify(error="Send {\"add\": \"a range\"} or {\"remove\": \"a range\"}."), 400
        add, rem = b.get("add"), b.get("remove")
        if (add is None) == (rem is None) or not isinstance(add if add is not None else rem, str):
            return jsonify(error="Send {\"add\": \"a range\"} or {\"remove\": \"a range\"}."), 400
        raw = (add if add is not None else rem).strip()
        n = None
        try:
            n = ipaddress.ip_network(raw, strict=False) if len(raw) <= 43 else None
        except ValueError:
            n = None
        if n is None or n.prefixlen < (MIN_V4 if n.version == 4 else MIN_V6):
            return jsonify(error=f"Not an address range of at least /{MIN_V4} (IPv4) or /{MIN_V6} (IPv6): "
                                 "write it as 192.0.2.0/24 or 2001:db8::/48."), 400
        cidr = str(n)
        with lock:
            rows = added(data_dir)
            have = [r for r in rows if r["cidr"] == cidr]
            if add is not None:
                if have:
                    return jsonify(ok=True, changed=0, **view())
                if len(rows) >= MAX_ADDED:
                    return jsonify(error=f"At most {MAX_ADDED} added ranges."), 400
                fp = fingerprint(cidr)
                rows.append({"cidr": cidr, "fp": fp, "by": who(), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
                _save_added(data_dir, rows)
                # the audit trail (which auditors read) records the range's fingerprint, never the range itself
                ctx["audit"].add("settings_changed", user=who(), target="address range added",
                                 detail=f"1 range (now {len(rows)} added), fingerprint {fp}")
            else:
                if not have:
                    return jsonify(error="That range is not among the added ones."), 404
                rest = [r for r in rows if r["cidr"] != cidr]
                _save_added(data_dir, rest)
                ctx["audit"].add("settings_changed", user=who(), target="address range removed",
                                 detail=f"1 range (now {len(rest)} added), fingerprint {have[0]['fp']}")
        return jsonify(ok=True, changed=1, **view())

    return {"view": view}
