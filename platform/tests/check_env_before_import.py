#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings in .env reach the modules even when the app is started without gunicorn.conf.py (tracking row 20).

app.py imports geo, respcache, services and services_api (and through services, load_stamps) before it loads .env
(app.py, config_page.load_env_file). A setting read at import time missed .env then; only gunicorn.conf.py, which runs
config_page.apply first, hid that. Each setting is now read at first use.

Part 1, the import order of app.py without gunicorn.conf.py: none of the four settings in the environment, the modules
imported, then a made-up .env loaded the way app.py loads it; each module's own code must then use the .env value:
  GEO_CACHE_MAX          geo.Geocoder keeps at most that many places
  SETTLE_MAX_SECONDS     respcache.settled loads new rows after that many seconds
  COUNT_EVERY_SECONDS    load_stamps.skip_count counts again after that many seconds
  DAY_MAX_AGE_SECONDS    services.ServiceStore reloads a day older than that in full
Part 2, a failed config_page.apply in gunicorn.conf.py is logged as an error on stderr, and the service still starts.
Part 3, a value that is not a whole number does not stop the import: it is logged as an error and the default is used.
Part 4, the gate: app.py's imports before its .env line are run with every os.environ read recorded (names only); none
may be a setting of the platform (Settings → Configuration's list and every name in .env.example), so a new setting
read at import fails here.

No database (app.py itself is not imported: it opens a MongoClient), no network, only made-up values, everything in a
temporary folder. Run: .venv/bin/python tests/check_env_before_import.py [platform folder, default: this one]"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import types

CODE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAMES = ("GEO_CACHE_MAX", "SETTLE_MAX_SECONDS", "COUNT_EVERY_SECONDS", "DAY_MAX_AGE_SECONDS")
VALUES = {"GEO_CACHE_MAX": "137", "SETTLE_MAX_SECONDS": "47", "COUNT_EVERY_SECONDS": "73", "DAY_MAX_AGE_SECONDS": "311"}
TMP = tempfile.mkdtemp(prefix="lg-envfirst-")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def part(label, fn):
    """One part; a part that cannot run fails (never skipped)."""
    print(label, flush=True)
    try:
        fn()
    except Exception as exc:                         # noqa: BLE001
        ok(f"{label}: runs", False, f"{type(exc).__name__}: {exc}")


def clean_env():
    env = {k: v for k, v in os.environ.items() if k not in NAMES and k != "LG_CONFIG_APPLIED"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


# ---------------------------------------------------------------- part 1
def part1():
    for k in NAMES + ("LG_CONFIG_APPLIED",):
        os.environ.pop(k, None)
    ok("none of the four settings is in the environment at import (no gunicorn.conf.py)",
       not any(k in os.environ for k in NAMES) and "LG_CONFIG_APPLIED" not in os.environ)
    sys.path.insert(0, CODE)
    os.chdir(TMP)
    import geo           # app.py imports these before it loads .env
    import respcache
    import services
    import services_api  # noqa: F401
    import load_stamps
    import config_page
    env_path = os.path.join(TMP, ".env")
    with open(env_path, "w", encoding="utf-8") as f:
        f.write("".join(f"{k}={v}\n" for k, v in VALUES.items()))
    config_page.load_env_file(env_path)                  # as app.py loads .env, after the imports
    ok("the made-up .env is loaded after the imports", all(os.environ.get(k) == v for k, v in VALUES.items()))

    cap = int(VALUES["GEO_CACHE_MAX"])
    g = geo.Geocoder("made-up-token", os.path.join(TMP, "geocache.json"))
    g._query = lambda q, cc, types: [36.8, -1.3]         # no network: every place found
    for i in range(1000):
        g.lookup("KE", "Made Up Region", f"Made Up Town {i}")
    ok(f"GEO_CACHE_MAX from .env: places kept stay within {cap}", len(g.cache) <= cap + 1, f"{len(g.cache)} kept")

    settle = int(VALUES["SETTLE_MAX_SECONDS"])
    d = types.SimpleNamespace()
    first = respcache.settled(d, {"a": 1}, 1000.0)
    go = respcache.settled(d, {"a": 2}, 1000.0 + settle)
    ok(f"SETTLE_MAX_SECONDS from .env: rows still changing load after {settle} s", first is False and go is True,
       f"first={first} after {settle} s={go}")

    every = int(VALUES["COUNT_EVERY_SECONDS"])
    d = types.SimpleNamespace(pending=None, stamp=("made-up",), counted_at=1000.0)
    early = load_stamps.skip_count(d, ("made-up",), 1000.0 + every - 5)
    due = load_stamps.skip_count(d, ("made-up",), 1000.0 + every + 5)
    ok(f"COUNT_EVERY_SECONDS from .env: counts again after {every} s", early is True and due is False,
       f"skip before={early} skip after={due}")

    age = int(VALUES["DAY_MAX_AGE_SECONDS"])
    st = object.__new__(services.ServiceStore)           # no database: only the age check is used
    st.signature = lambda start: {"a": 1}
    young = types.SimpleNamespace(force=False, sig={"a": 1}, events=[1], loaded_at=time.time() - age + 60, checked_at=0)
    old = types.SimpleNamespace(force=False, sig={"a": 1}, events=[1], loaded_at=time.time() - age - 60, checked_at=0)
    kept, reloaded = st._still_same(0, young), not st._still_same(0, old)
    ok(f"DAY_MAX_AGE_SECONDS from .env: a day older than {age} s is read again in full", kept and reloaded,
       f"younger kept={kept} older reloaded={reloaded}")


# ---------------------------------------------------------------- part 2
def part2():
    folder = os.path.join(TMP, "conf")
    os.makedirs(folder)
    shutil.copy2(os.path.join(CODE, "gunicorn.conf.py"), folder)
    with open(os.path.join(folder, "config_page.py"), "w", encoding="utf-8") as f:
        f.write("def apply(base_dir, environ=None):\n    raise RuntimeError('made-up apply failure')\n")
    r = subprocess.run([sys.executable, "-I", "-B", "-c", "import runpy, sys; runpy.run_path(sys.argv[1])",
                        os.path.join(folder, "gunicorn.conf.py")], cwd=folder, env=clean_env(),
                       capture_output=True, text=True, timeout=60)
    ok("a failed apply does not stop the service (gunicorn.conf.py still loads)", r.returncode == 0, f"exit {r.returncode}")
    ok("a failed apply is logged as an error on stderr, with its cause",
       "ERROR" in r.stderr and "NOT applied" in r.stderr and "made-up apply failure" in r.stderr,
       f"stderr={r.stderr.strip()[:300]!r} stdout={r.stdout.strip()[:200]!r}")
    ok("the message says what runs instead (.env and the defaults)", ".env and the defaults" in r.stderr)


# ---------------------------------------------------------------- part 3
PROBE = """
import sys, types
sys.path.insert(0, sys.argv[1])
import geo, respcache, load_stamps, services
d = types.SimpleNamespace()
respcache.settled(d, {"a": 1}, 1000.0)
print("settle_default", respcache.settled(d, {"a": 2}, 1000.0 + 120), respcache.settled(types.SimpleNamespace(pending={"sig": {}, "since": 1000.0}), {"a": 3}, 1000.0 + 119))
d = types.SimpleNamespace(pending=None, stamp=("x",), counted_at=1000.0)
print("count_default", load_stamps.skip_count(d, ("x",), 1599.0), load_stamps.skip_count(d, ("x",), 1601.0))
g = geo.Geocoder("t", sys.argv[2])
g._query = lambda q, cc, types: [1.0, 2.0]
g.lookup("KE", "Made Up Region", "Made Up Town")
st = object.__new__(services.ServiceStore)
st.signature = lambda start: {"a": 1}
import time
print("age_default", st._still_same(0, types.SimpleNamespace(force=False, sig={"a": 1}, events=[1], loaded_at=time.time() - 3500, checked_at=0)))
"""


def part3():
    env = clean_env()
    env.update({k: "not-a-number" for k in NAMES})
    r = subprocess.run([sys.executable, "-I", "-B", "-c", PROBE, CODE, os.path.join(TMP, "geocache3.json")], cwd=TMP,
                       env=env, capture_output=True, text=True, timeout=120)
    ok("values that are not whole numbers do not stop the import or the checks", r.returncode == 0,
       f"exit {r.returncode}: {r.stderr.strip()[-300:]!r}")
    for k in NAMES:
        ok(f"{k}: a value that is not a whole number is logged as an error naming it",
           f"{k}='not-a-number' is not a whole number" in r.stderr, f"stderr={r.stderr.strip()[:300]!r}")
    out = r.stdout
    ok("the defaults are used instead (120, 600, 3600)",
       "settle_default True False" in out and "count_default True False" in out and "age_default True" in out,
       f"stdout={out.strip()!r}")


# ---------------------------------------------------------------- part 4
RECORD = """
import os, sys
code = sys.argv[1]
seen = []
cls = os.environ.__class__
get, has = cls.__getitem__, cls.__contains__
cls.__getitem__ = lambda self, k: (seen.append(k), get(self, k))[1]
cls.__contains__ = lambda self, k: (seen.append(k), has(self, k))[1]
sys.path.insert(0, code)
lines = open(os.path.join(code, "app.py"), encoding="utf-8").read().splitlines()
cut = next(i for i, l in enumerate(lines) if "load_env_file(" in l and not l.lstrip().startswith("#"))
exec(compile("\\n".join(lines[:cut]), os.path.join(code, "app.py"), "exec"),
     {"__name__": "app_head", "__file__": os.path.join(code, "app.py")})
print("\\n".join(sorted(set(k for k in seen if isinstance(k, str)))))
"""


def platform_names():
    """The platform's own setting names: Settings → Configuration's list, and every name in .env.example."""
    sys.path.insert(0, CODE)
    import config_page
    names = {row[0] for row in config_page.TUNING}
    example = os.path.join(CODE, ".env.example")
    if os.path.exists(example):
        with open(example, encoding="utf-8") as f:
            for line in f:
                s = line.strip().lstrip("#").strip()
                if "=" in s and s.split("=", 1)[0].replace("_", "").isalnum() and s.split("=", 1)[0].isupper():
                    names.add(s.split("=", 1)[0])
    return names


def part4():
    """The gate: no setting of the platform is read while app.py's own imports run, before its .env line, so a new
    module-level read fails here (os.environ reads recorded; names only, never values)."""
    env = {"PATH": "/usr/bin:/bin", "HOME": TMP, "THREATMAP_SCHEDULE": "0", "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run([sys.executable, "-I", "-B", "-c", RECORD, CODE], cwd=TMP, env=env, capture_output=True,
                       text=True, timeout=300)
    ok("app.py's imports before its .env line run without a database", r.returncode == 0,
       f"exit {r.returncode}: {r.stderr.strip()[-300:]!r}")
    known = platform_names()
    ok("the platform's setting names are known (Settings → Configuration and .env.example)", len(known) >= 20,
       f"{len(known)} names")
    early = sorted(set(r.stdout.split()) & known)
    ok("no setting of the platform is read before app.py loads .env", r.returncode == 0 and not early,
       f"read early: {', '.join(early)}")


try:
    part("Part 1: .env values reach the modules imported before .env is loaded", part1)
    part("Part 2: a failed Settings → Configuration apply is loud and not fatal", part2)
    part("Part 3: a value that is not a whole number", part3)
    part("Part 4: nothing of the platform's is read before app.py loads .env", part4)
finally:
    os.chdir("/")
    shutil.rmtree(TMP, ignore_errors=True)
print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
