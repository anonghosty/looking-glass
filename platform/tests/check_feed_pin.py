#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The shipped report feed (report_map.py): the copy a release ships is taken only when its SHA-256 is the one this
release carries in its code (report_map.FEED_SHA256); downloads are taken only when signed (tests/check_feed_signed.py).
A. The release: data/report_feed.json is in this platform folder, FEED_SHA256 is a SHA-256, the shipped copy's SHA-256
   is FEED_SHA256, and the copy is a usable feed with the serial and generated time the code names.
B. The real ReportMap, in a temporary folder, the network answered here (report_map._get), FEED_SHA256 set here for
   each case: a download with the pinned bytes but no signature is not taken (the pin is for the shipped copy only);
   FEED_SHA256 empty: the shipped copy is not used; the shipped copy is taken with no network at all (also by the loop
   with REPORT_MAP_FETCH=0); a shipped copy that does not match the pin is not used; REPORT_MAP_FEED_URL changes the
   address of the feed and its signature; a pinned copy with too few report types is still refused (check_facts).
C. The rule in the code: every download of the feed (ReportMap methods that call _get on self.feed_url) checks its
   signature (verify_feed) before it reads the bytes as JSON.
Offline. Run: .venv/bin/python tests/check_feed_pin.py"""
import ast
import hashlib
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import report_map as rm  # noqa: E402

DATA = os.path.join(HERE, "data")
COPY_P = os.path.join(DATA, "report_feed.json")
# the shipped rules and snapshot: reference/ (part of the code) when the release has it, else data/
SHIP = "reference" if os.path.isfile(os.path.join(HERE, "reference", "report_map_rules.json")) else "data"
RELEASE_PIN = getattr(rm, "FEED_SHA256", None)

print("A. The feed this release ships and its pin")
ok("data/report_feed.json ships", os.path.isfile(COPY_P))
ok("report_map.FEED_SHA256 is one SHA-256", isinstance(RELEASE_PIN, str) and len(RELEASE_PIN) == 64
   and all(c in "0123456789abcdef" for c in RELEASE_PIN), str(RELEASE_PIN)[:20])
pin = RELEASE_PIN
if os.path.isfile(COPY_P) and isinstance(pin, str):
    shipped = hashlib.sha256(open(COPY_P, "rb").read()).hexdigest()
    ok("the shipped feed's SHA-256 is FEED_SHA256 (recomputed here)", shipped == pin, f"{shipped[:12]} vs {pin[:12]}")
    probs = getattr(rm, "pin_problems", lambda d: ["report_map.pin_problems is missing"])(HERE)
    ok("report_map.pin_problems finds nothing wrong (format, facts, hash)", probs == [], "; ".join(probs))
    f = json.load(open(COPY_P, encoding="utf-8"))
    ok("the shipped feed is the one the shipped snapshot was built from (same schema commit)",
       f.get("schema_commit") == ((json.load(open(os.path.join(HERE, SHIP, "report_map_snapshot.json"))).get("status") or {}).get("schema_commit")),
       str(f.get("schema_commit"))[:7])

print("B. An installation")
N = rm.MIN_REPORTS + 5
FACTS = {f"sample_{i}": {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["ip", "port"], "name": f"Sample {i}",
                         "url": f"{rm.SS_BASE}sample-{i}/", "title": f"Sample report {i}", "severity": "medium"} for i in range(N)}
FEED = {"format": rm.FEED_FORMAT, "schema_commit": "a" * 40, "built": "2026-11-20T06:00:00Z", "text_included": False,
        "facts": FACTS, "pages": {}}
GOOD = json.dumps(FEED, sort_keys=True).encode()
CHANGED = GOOD.replace(b'"' + b"a" * 40 + b'"', b'"' + b"a" * 39 + b'b"', 1)   # one byte (the schema commit), a valid feed still
TMP = tempfile.mkdtemp(prefix="lg-feed-pin-")
NET, CALLS = {}, []


def fake_get(url, headers=None, timeout=25, **kw):
    CALLS.append(url)
    v = NET.get(url)
    if v is None:
        raise OSError(f"no network for {url}")
    return v


rm._get = fake_get


def install(name, pin_body=None, copy_body=None):
    """A temporary platform folder: the shipped rules and a made-up snapshot, a copy copy_body; FEED_SHA256 is set to
    the SHA-256 of pin_body (empty without one)."""
    rm.FEED_SHA256 = hashlib.sha256(pin_body).hexdigest() if pin_body is not None else ""
    base = os.path.join(TMP, name)
    os.makedirs(os.path.join(base, "data"))
    os.makedirs(os.path.join(base, SHIP), exist_ok=True)
    shutil.copy(os.path.join(HERE, SHIP, "report_map_rules.json"), os.path.join(base, SHIP, "report_map_rules.json"))
    snap = {"status": {"schema_commit": "1" * 40}, "facts": {k: dict(v, title="Old " + v["title"]) for k, v in FACTS.items()},
            "reports": {}, "events": []}
    snap["reports"] = rm.build(snap["facts"], {})
    json.dump(snap, open(os.path.join(base, SHIP, "report_map_snapshot.json"), "w"))
    if copy_body is not None:
        open(os.path.join(base, "data", "report_feed.json"), "wb").write(copy_body)
    return base


def title(m, k="sample_7"):
    return (m.entry(k) or {}).get("title")


try:
    os.environ.pop("REPORT_MAP_FEED_URL", None)
    # 1. the pin covers the shipped copy only: a download with the pinned bytes but no signature is not taken
    m = rm.ReportMap(install("pinned", pin_body=GOOD))
    NET[rm.FEED_URL] = (200, GOOD, {"ETag": '"g1"'})
    s = m.update_feed(force=True)
    st = m.get()["status"]
    ok("a download with the pinned SHA-256 but no signature is not taken (the shipped snapshot stays)",
       title(m) == "Old Sample report 7" and st.get("schema_commit") == "1" * 40, s)
    ok("…the status says no newer signed map is published (it names no newer serial; tests/check_feed_signed.py)",
       "no newer signed map" in str(st.get("feed_info")) and not st.get("feed_error"),
       json.dumps({k: st.get(k) for k in ("feed_info", "feed_refused", "feed_error")}))
    ok("(the changed feed differs by one byte)", len(CHANGED) == len(GOOD) and sum(a != b for a, b in zip(GOOD, CHANGED)) == 1)

    # 3. no pin in the code: fails closed
    m = rm.ReportMap(install("nopin", pin_body=None, copy_body=GOOD))
    NET[rm.FEED_URL] = (200, GOOD, {})
    s = m.update_feed(force=True)
    st = m.get()["status"]
    ok("FEED_SHA256 empty: a download is not taken (the map stays the shipped snapshot's)", title(m) == "Old Sample report 7", s)
    ok("…the shipped copy is not taken either", st.get("schema_commit") == "1" * 40 and not st.get("feed_sha"))
    ok("…the status says why", bool(st.get("feed_info") or st.get("feed_refused")) and "no feed hash" in str(m.take_installed()),
       str(st.get("feed_info")))

    # 4. the shipped copy, no network at all
    m = rm.ReportMap(install("offline", pin_body=GOOD, copy_body=GOOD))
    NET.clear()
    n = len(CALLS)
    take = getattr(m, "take_installed", lambda *a, **k: "no take_installed")
    s = take()
    ok("the shipped copy is taken with no network", title(m) == "Sample report 7" and len(CALLS) == n, s)
    ok("…recorded as the shipped copy", m.get()["status"].get("feed_source") == "shipped copy")
    ok("…and only once (the next round leaves the map alone)", "in use" in str(take()) and len(CALLS) == n)
    m2 = rm.ReportMap(install("loop", pin_body=GOOD, copy_body=GOOD))

    class Stop(BaseException):
        pass

    naps = []

    def nap(sec):
        naps.append(sec)
        if len(naps) >= 2:
            raise Stop

    real_sleep = rm.time.sleep
    rm.time.sleep = nap
    os.environ["REPORT_MAP_FETCH"] = "0"
    n = len(CALLS)
    try:
        m2.loop()
    except Stop:
        pass
    finally:
        rm.time.sleep = real_sleep
        os.environ.pop("REPORT_MAP_FETCH", None)
    ok("the loop with REPORT_MAP_FETCH=0 (no outside access) takes the shipped copy", title(m2) == "Sample report 7" and len(CALLS) == n)

    # 5. a shipped copy that does not match the pin
    m = rm.ReportMap(install("badcopy", pin_body=GOOD, copy_body=CHANGED))
    s = getattr(m, "take_installed", lambda *a, **k: "no take_installed")()
    ok("a shipped copy whose SHA-256 is not the pin is not used", title(m) == "Old Sample report 7" and "not used" in s, s)

    # 6. REPORT_MAP_FEED_URL: another address, the same pin
    os.environ["REPORT_MAP_FEED_URL"] = "https://feed.example.org/report_feed.json"
    m = rm.ReportMap(install("ownurl", pin_body=GOOD))
    NET["https://feed.example.org/report_feed.json"] = (200, CHANGED, {})
    NET["https://feed.example.org/report_feed.json.sig"] = (200, b"-----BEGIN SSH SIGNATURE-----\nx\n", {})
    n = len(CALLS)
    m.update_feed(force=True)
    ok("REPORT_MAP_FEED_URL is where the download and its signature come from",
       CALLS[n:] == ["https://feed.example.org/report_feed.json", "https://feed.example.org/report_feed.json.sig"], str(CALLS[n:]))
    ok("…and a feed there whose signature is not good is not taken", title(m) == "Old Sample report 7")
    os.environ.pop("REPORT_MAP_FEED_URL", None)

    # 7. check_facts still applies to the shipped copy
    small = json.dumps(dict(FEED, facts={"sample_0": FACTS["sample_0"]})).encode()
    m = rm.ReportMap(install("small", pin_body=small, copy_body=small))
    s = m.take_installed()
    ok("a pinned shipped copy with too few report types is still refused (check_facts)",
       title(m) == "Old Sample report 7" and "expected at least" in s, s)
finally:
    rm.FEED_SHA256 = RELEASE_PIN
    shutil.rmtree(TMP, ignore_errors=True)

print("C. The rule in the code")
src = open(os.path.join(HERE, "report_map.py"), encoding="utf-8").read()
tree = ast.parse(src)
cls = next((n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ReportMap"), None)
fetchers, unchecked = [], []
for fn in (cls.body if cls else []):
    if not isinstance(fn, ast.FunctionDef):
        continue
    calls = [c for c in ast.walk(fn) if isinstance(c, ast.Call)]
    gets = [c for c in calls if isinstance(c.func, ast.Name) and c.func.id == "_get"
            and c.args and isinstance(c.args[0], ast.Attribute) and c.args[0].attr == "feed_url"]
    if not gets:
        continue
    fetchers.append(fn.name)
    vouched = [c.lineno for c in calls if isinstance(c.func, ast.Name) and c.func.id in ("verify_feed", "verified_feed")]
    reads = [c.lineno for c in calls if (isinstance(c.func, ast.Attribute) and c.func.attr == "loads")
             or (isinstance(c.func, ast.Name) and c.func.id == "parse_feed")]
    if not vouched or any(r < min(vouched) for r in reads):
        unchecked.append(fn.name)
ok("the feed is downloaded somewhere in ReportMap (the rule has something to check)", bool(fetchers), str(fetchers))
ok("every download of the feed checks its signature (verified_feed) before reading it", not unchecked, ", ".join(unchecked))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
