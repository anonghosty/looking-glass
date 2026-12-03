#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The report feed's pin is part of the code (report_map.FEED_SHA256), never a file in data/.

The service can write data/ and nothing else; its code is read-only for it. So the SHA-256 an installation compares a
feed with lives in report_map.py, and every feed (the shipped copy in data/ or a download) is taken only when its
SHA-256 is that value.
A. The release gate: FEED_SHA256 is one SHA-256 and equals the SHA-256 of the shipped data/report_feed.json
   (report_map.pin_problems agrees); pin_problems finds a pin that no longer matches its copy.
B. With write access to data/ only: the real ReportMap in a temporary folder takes the pinned feed; then
   data/report_feed.json is changed and a data/report_feed.sha256 naming the changed copy is written. Neither the
   shipped copy, nor a download of the changed feed, nor the loop with REPORT_MAP_FETCH=0 takes it: the last good map
   stays. With FEED_SHA256 empty, a pin file and copy in data/ are not used at all.
C. The rule in the code: report_map.py names no .sha256 file and ReportMap.feed_pin reads no file; no module the
   service runs (the platform folder's top level) names data/report_feed.sha256.
D. tools/pin_feed.py (maintainers) writes the pin into report_map.py and the feed into data/report_feed.json, writes
   no pin file, and changes nothing for a feed that is not usable; report_map.py --pin-feed writes nothing.
Offline. Run: .venv/bin/python tests/check_feed_pin_code.py"""
import ast
import hashlib
import json
import os
import shutil
import subprocess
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

RELEASE_PIN = getattr(rm, "FEED_SHA256", None)
COPY_P = os.path.join(HERE, "data", "report_feed.json")
TMP = tempfile.mkdtemp(prefix="lg-feed-pin-code-")


def sha(b):
    return hashlib.sha256(b).hexdigest()


# --------------------------------------------------------------------------------------------- A. the release gate
print("A. The pin in the code equals the shipped feed")
ok("report_map.FEED_SHA256 is one SHA-256 (lowercase hex)",
   isinstance(RELEASE_PIN, str) and len(RELEASE_PIN) == 64 and all(c in "0123456789abcdef" for c in RELEASE_PIN), str(RELEASE_PIN)[:20])
shipped = sha(open(COPY_P, "rb").read()) if os.path.isfile(COPY_P) else ""
ok("data/report_feed.json ships", bool(shipped))
ok("FEED_SHA256 is the SHA-256 of data/report_feed.json (recomputed here)", bool(shipped) and shipped == RELEASE_PIN,
   f"{shipped[:12]} vs {str(RELEASE_PIN)[:12]}")
pp = getattr(rm, "pin_problems", None)
probs = pp(HERE) if pp else ["report_map.pin_problems is missing"]
ok("report_map.pin_problems(platform folder) finds nothing wrong", probs == [], "; ".join(map(str, probs)))
if pp and os.path.isfile(COPY_P) and isinstance(RELEASE_PIN, str):
    stale = os.path.join(TMP, "stale")
    os.makedirs(os.path.join(stale, "data"))
    shutil.copy(os.path.join(HERE, "report_map.py"), os.path.join(stale, "report_map.py"))
    body = open(COPY_P, "rb").read()
    open(os.path.join(stale, "data", "report_feed.json"), "wb").write(body + b"\n")      # a copy the pin does not vouch for
    sp = pp(stale)
    ok("pin_problems finds a stale pin (copy changed, FEED_SHA256 not)", any("is not FEED_SHA256" in p for p in sp), str(sp))
    open(os.path.join(stale, "data", "report_feed.sha256"), "w").write(sha(body + b"\n") + "  report_feed.json\n")
    ok("…and a pin file in data/ naming the changed copy does not make it agree", pp(stale) == sp, str(pp(stale)))
else:
    ok("pin_problems finds a stale pin (copy changed, FEED_SHA256 not)", False, "no pin_problems, copy or FEED_SHA256")

# -------------------------------------------------------------------------------- B. write access to data/ only
print("B. Someone who can write data/ only cannot change the feed that is taken")
N = rm.MIN_REPORTS + 5
FACTS = {f"sample_{i}": {"taxonomy": "vulnerable", "type": "vulnerable-system", "fields": ["ip", "port"], "name": f"Sample {i}",
                         "url": f"{rm.SS_BASE}sample-{i}/", "title": f"Sample report {i}", "severity": "medium"} for i in range(N)}
FEED = {"format": rm.FEED_FORMAT, "schema_commit": "a" * 40, "built": "2026-11-20T06:00:00Z", "text_included": False,
        "facts": FACTS, "pages": {}, "serial": 3, "generated": "2026-11-20T06:00:00Z"}
GOOD = json.dumps(FEED, sort_keys=True).encode()
OTHER_FACTS = {k: dict(v, title="Other " + v["title"]) for k, v in FACTS.items()}
OTHER = json.dumps(dict(FEED, schema_commit="c" * 40, facts=OTHER_FACTS), sort_keys=True).encode()   # a valid feed, not pinned
NET, CALLS = {}, []


def fake_get(url, headers=None, timeout=25, **kw):
    CALLS.append(url)
    v = NET.get(url)
    if v is None:
        raise OSError(f"no network for {url}")
    return v


rm._get = fake_get


# the shipped rules and snapshot: reference/ (part of the code, reference_data.NAMES)
SHIP = "reference"


def install(name, copy_body):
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


def data_writer(base, body):
    """What a process that can write data/ only can do: replace the shipped copy and write a pin file beside it."""
    open(os.path.join(base, "data", "report_feed.json"), "wb").write(body)
    open(os.path.join(base, "data", "report_feed.sha256"), "w").write(sha(body) + "  report_feed.json\n")


def title(m, k="sample_7"):
    return (m.entry(k) or {}).get("title")


def take(m, **kw):
    f = getattr(m, "take_installed", None)
    return f(**kw) if f else "no take_installed"


try:
    os.environ.pop("REPORT_MAP_FEED_URL", None)
    os.environ.pop("REPORT_MAP_FETCH", None)
    rm.FEED_SHA256 = sha(GOOD)                  # the release's pin (in the code)
    base = install("datawrite", GOOD)
    m = rm.ReportMap(base)
    NET.clear()
    s = take(m)
    ok("the pinned shipped copy is taken first (no network)", title(m) == "Sample report 7", s)
    good_reports = json.dumps(m.get().get("reports"), sort_keys=True)

    data_writer(base, OTHER)
    s = take(m, force=True)
    st = m.get().get("status") or {}
    ok("a changed data/report_feed.json with a data/report_feed.sha256 naming it: the copy is not used",
       title(m) == "Sample report 7" and json.dumps(m.get().get("reports"), sort_keys=True) == good_reports, s)
    ok("…the map still records the release's feed", st.get("schema_commit") == "a" * 40 and st.get("feed_sha") == sha(GOOD),
       json.dumps({k: st.get(k) for k in ("schema_commit", "feed_sha")}))
    ok("…the pin is still the one in the code", m.feed_pin() == sha(GOOD) if hasattr(m, "feed_pin") else False)

    NET[rm.FEED_URL] = (200, OTHER, {"ETag": '"o1"'})
    s = m.update_feed(force=True)
    st = m.get().get("status") or {}
    ok("a download of that same changed feed is not taken either: the last good map stays",
       title(m) == "Sample report 7" and json.dumps(m.get().get("reports"), sort_keys=True) == good_reports
       and st.get("schema_commit") == "a" * 40, s)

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
    try:
        m.loop()
    except Stop:
        pass
    finally:
        rm.time.sleep = real_sleep
        os.environ.pop("REPORT_MAP_FETCH", None)
    ok("the loop with REPORT_MAP_FETCH=0 keeps the last good map too", title(m) == "Sample report 7"
       and json.dumps(m.get().get("reports"), sort_keys=True) == good_reports)

    # no pin in the code: a pin file and copy in data/ are not used at all
    rm.FEED_SHA256 = ""
    base = install("nocodepin", None)
    data_writer(base, OTHER)
    m = rm.ReportMap(base)
    NET[rm.FEED_URL] = (200, OTHER, {})
    s1 = take(m)
    s2 = m.update_feed(force=True)
    st = m.get().get("status") or {}
    ok("FEED_SHA256 empty, a copy and its pin file in data/: neither the copy nor the download is taken",
       title(m) == "Old Sample report 7" and not st.get("feed_sha"), f"{s1} | {s2}")
finally:
    rm.FEED_SHA256 = RELEASE_PIN

# ------------------------------------------------------------------------------------------ C. the rule in the code
print("C. No pin is read from data/")
src = open(os.path.join(HERE, "report_map.py"), encoding="utf-8").read()
tree = ast.parse(src)
named = sorted({n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                and ".sha256" in n.value})
ok("report_map.py names no .sha256 file (no string holds '.sha256')", not named, str(named)[:200])
cls = next((n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ReportMap"), None)
fp = next((f for f in (cls.body if cls else []) if isinstance(f, ast.FunctionDef) and f.name == "feed_pin"), None)
reads = [ast.unparse(c.func) for c in ast.walk(fp) if isinstance(c, ast.Call)] if fp else []
reads = [c for c in reads if c in ("open", "_read", "read_pin", "io.open", "os.open") or c.endswith((".read", ".read_text"))]
uses_paths = fp is not None and any(isinstance(a, ast.Attribute) and a.attr == "paths" for a in ast.walk(fp))
ok("ReportMap.feed_pin exists and reads no file (no open, no self.paths)", fp is not None and not reads and not uses_paths,
   f"feed_pin={'found' if fp else 'missing'} reads={reads} paths={uses_paths}")
init = next((f for f in (cls.body if cls else []) if isinstance(f, ast.FunctionDef) and f.name == "__init__"), None)
keys = [k.value for d in ast.walk(init) if isinstance(d, ast.Dict) for k in d.keys if isinstance(k, ast.Constant)] if init else []
ok("ReportMap's paths hold no pin file", "feed_pin" not in keys, str(keys))
naming = [f for f in sorted(os.listdir(HERE)) if f.endswith(".py")
          and "report_feed.sha256" in open(os.path.join(HERE, f), encoding="utf-8", errors="replace").read()]
ok("no module the service runs names data/report_feed.sha256", not naming, ", ".join(naming))

# ----------------------------------------------------------------------------------------- D. the maintainers' tool
print("D. tools/pin_feed.py writes the pin into the code")
TOOL = os.path.join(HERE, "tools", "pin_feed.py")
ok("tools/pin_feed.py ships", os.path.isfile(TOOL))
if os.path.isfile(TOOL):
    plat = os.path.join(TMP, "maint")
    os.makedirs(plat)
    shutil.copy(os.path.join(HERE, "report_map.py"), os.path.join(plat, "report_map.py"))
    before = open(os.path.join(plat, "report_map.py"), encoding="utf-8").read()
    feed_f = os.path.join(TMP, "feed_to_ship.json")
    open(feed_f, "wb").write(GOOD)

    def run_tool(*args):
        p = subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout + p.stderr

    rc, out = run_tool(feed_f, "--platform", plat)
    after = open(os.path.join(plat, "report_map.py"), encoding="utf-8").read()
    ok("pinned (exit 0)", rc == 0 and "pinned" in out, out[-300:])
    ok("…FEED_SHA256 in report_map.py is the feed's SHA-256", f'\nFEED_SHA256 = "{sha(GOOD)}"\n' in after)
    ok("…with the feed's serial and generated time (SHIPPED_FEED_SERIAL, SHIPPED_FEED_GENERATED)",
       "\nSHIPPED_FEED_SERIAL = 3\n" in after and '\nSHIPPED_FEED_GENERATED = "2026-11-20T06:00:00Z"\n' in after)
    ok("…and only those lines changed", {a.split(" = ")[0] for a, b in zip(before.splitlines(), after.splitlines()) if a != b}
       <= {"FEED_SHA256", "SHIPPED_FEED_SERIAL", "SHIPPED_FEED_GENERATED"} and len(before.splitlines()) == len(after.splitlines()))
    nos = os.path.join(TMP, "noserial.json")
    open(nos, "wb").write(json.dumps({k: v for k, v in FEED.items() if k != "serial"}).encode())
    rc, out = run_tool(nos, "--platform", plat)
    ok("a feed without a serial: not pinned (exit 1)", rc == 1 and "serial" in out, out[-300:])
    ok("…the feed is data/report_feed.json", open(os.path.join(plat, "data", "report_feed.json"), "rb").read() == GOOD)
    ok("…no pin file written in data/", sorted(os.listdir(os.path.join(plat, "data"))) == ["report_feed.json"],
       str(os.listdir(os.path.join(plat, "data"))))
    ok("…pin_problems agrees", pp is not None and pp(plat) == [], str(pp(plat) if pp else "no pin_problems"))
    small = os.path.join(TMP, "small.json")
    open(small, "wb").write(json.dumps(dict(FEED, facts={"sample_0": FACTS["sample_0"]})).encode())
    rc, out = run_tool(small, "--platform", plat)
    ok("a feed that is not usable: not pinned (exit 1), nothing changed",
       rc == 1 and "not pinned" in out and open(os.path.join(plat, "report_map.py"), encoding="utf-8").read() == after
       and open(os.path.join(plat, "data", "report_feed.json"), "rb").read() == GOOD, out[-300:])
    open(os.path.join(plat, "report_map.py"), "w", encoding="utf-8").write(after + f'FEED_SHA256 = "{"0" * 64}"\n')
    rc, out = run_tool(feed_f, "--platform", plat)
    ok("report_map.py with two FEED_SHA256 lines: refused (exit 1)", rc == 1 and "FEED_SHA256" in out, out[-300:])
    p = subprocess.run([sys.executable, os.path.join(HERE, "report_map.py"), "--pin-feed", feed_f], capture_output=True,
                       text=True, timeout=120, cwd=plat)
    ok("report_map.py --pin-feed points to tools/pin_feed.py and writes nothing (exit 2)",
       p.returncode == 2 and "tools/pin_feed.py" in p.stdout and open(COPY_P, "rb").read() and sha(open(COPY_P, "rb").read()) == shipped,
       (p.stdout + p.stderr)[-300:])

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
