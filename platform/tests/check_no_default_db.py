#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No check guesses where the database or the service is (tests/db_target.py): the checks ship to other teams, and on
a production computer a guess would reach its live database or service. No real database or service is ever reached
here: every connection to 27017, 5000 or 5001 is caught by a stand-in and stops the program.
1. Nothing set (no MONGO_HOST, MONGO_PORT or LG_PORT in the environment, no .env): each changed check, run whole in a
   temporary copy of the platform, never connects to port 27017, 5000 or 5001 (it uses no database, or is skipped);
   lg_no_db_fast, needs_db and the suite's own database probe (run_all_checks.sh) neither.
2. lg_no_db_fast with nothing set puts the stub in place even when something listens where 27017 would lead (a
   listener on a free port, with the connection to 27017 sent there), and gives the app the no-database address.
3. A source scan of tests/ (platform and database): no 27017, 5000 or 5001 fallback anywhere; each remaining mention
   is on the allow-list below with its reason (a unit file's address text, a Caddy file's text, the product's own
   default checked in check_db_connect.py...).
4. The rule for a live port (db_target.refusal, one place): an explicit MONGO_PORT=27017 or LG_PORT 5000 / 5001 is
   refused (exit 3) with the words that name the docs section, and allowed with LG_TEST_SYSTEM=1 (no connection made);
   LG_LIVE_READONLY=1: a check that can write is refused, a named read-only check (LIVE_READONLY_CHECKS) may go on, a
   named check with a write call planted in a copy is refused; the two named checks hold no write call today.
4b. Any port read from an installed platform's own .env counts as live whatever its number (27018, LG_PORT 5088):
   refused without LG_TEST_SYSTEM=1, allowed with it; the same port given in the environment is allowed; under
   LG_LIVE_READONLY=1 a named read-only check may read it, every other check is refused; the words name the file.
5. The refusal's exit code (3) is counted as a FAILURE by run_all_checks.sh (never as a skip, 77); a skip still fails
   with LG_NO_SKIP=1; lgauth with LG_PORT not set asks no service (skipped), and a request to 127.0.0.1:5000 is refused.
6. LG_LIVE_READONLY and LG_TEST_SYSTEM are switches of tests/ only (tests/check_loosening_switches.py FORBIDDEN).
7. Every test that imports the app has the database decided on an earlier line (lg_inproc.platform_copy, which is run
   here; lg_no_db_fast.apply; needs_db.require; db_target.mongo; or MONGO_PORT set to 1); a program text that imports
   the app carries it too, or its file gives the program a no-database port. Planted cases are found.
Run: .venv/bin/python tests/check_no_default_db.py"""
import ast
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
ROOT = os.path.dirname(PLAT)
sys.path.insert(0, HERE)
checks, fails = 0, []
LIVE = (27017, 5000, 5001)
DOCS = ' See "Two switches for the test suite" in docs/OPERATIONS.md.'


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


SWITCHES = ("MONGO_HOST", "MONGO_PORT", "LG_PORT", "LG_BASE", "LG_TEST_SYSTEM", "LG_LIVE_READONLY", "LG_THROWAWAY_MONGO",
            "LG_MONGO_ADMIN_FILE", "LG_SIGNED_OUT_BASE", "LG_BROWSER_BASE")


def clean_env(**extra):
    e = {k: v for k, v in os.environ.items() if k not in SWITCHES}
    e.update(extra)
    return e


W = tempfile.mkdtemp(prefix="lg-no-default-db-")
try:
    import db_target as DT
except Exception as e:                                       # noqa: BLE001
    DT = None
    print(f"  (tests/db_target.py not importable: {type(e).__name__})")

# the stand-in: any connection to a live port is written down and the program stops at once (exit 99)
TRAP = os.path.join(W, "trap")
os.makedirs(TRAP)
RECORD = os.path.join(W, "reached.txt")
with open(os.path.join(TRAP, "sitecustomize.py"), "w") as fh:
    fh.write(f"""import os, socket
_R = {RECORD!r}
def _hit(addr):
    try:
        port = int(addr[1])
    except Exception:
        return
    if port in {LIVE!r}:
        with open(_R, "a") as f:
            f.write(f"{{os.path.basename(os.environ.get('LG_TRAP_NAME', '?'))}} {{addr[0]}}:{{port}}\\n")
        os._exit(99)
_c, _cx = socket.socket.connect, socket.socket.connect_ex
def connect(self, addr, *a, **k):
    if isinstance(addr, tuple):
        _hit(addr)
    return _c(self, addr, *a, **k)
def connect_ex(self, addr, *a, **k):
    if isinstance(addr, tuple):
        _hit(addr)
    return _cx(self, addr, *a, **k)
socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
""")


def copy_platform():
    """A temporary platform: tests/ copied (so its checks find this copy, not the real folder), every other entry a
    link, no .env, empty data/, logs/ and backups/."""
    plat = os.path.join(tempfile.mkdtemp(prefix="p-", dir=W), "platform")
    os.makedirs(plat)
    for name in os.listdir(PLAT):
        if name in (".env", "data", "logs", "backups") or name.startswith(".env"):
            continue
        src = os.path.join(PLAT, name)
        if name == "tests":
            shutil.copytree(src, os.path.join(plat, "tests"), symlinks=True,
                            ignore=shutil.ignore_patterns("__pycache__"))
        else:
            os.symlink(src, os.path.join(plat, name))
    for d in ("data", "logs", "backups"):
        os.makedirs(os.path.join(plat, d))
    return plat


print("1. Nothing set: no check connects to 27017, 5000 or 5001")
CHANGED = ["verify_beacon_decode.py", "verify_constituency.py", "verify_intelligence.py", "verify_management.py",
           "verify_replayed.py", "verify_services.py", "verify_stats.py", "verify_svc_stats.py", "verify_totals.py",
           "check_reports.py", "test_new_collections.py", "test_new_service_collections.py", "ci_seed.py",
           "check_count_keys.py", "check_quarterly.py", "check_quarterly_purge_e2e.py", "e2e_test.py",
           "check_cross_filters.py", "check_planted_route_walk.py", "check_csv_safety.py",
           "check_services_consistency.py", "check_auth_offline.py"]
cp = copy_platform()
for name in CHANGED:
    if not os.path.exists(os.path.join(cp, "tests", name)):
        ok(f"{name}: in tests/", False, "missing")
        continue
    open(RECORD, "w").close()
    env = clean_env(PYTHONPATH=TRAP, LG_TRAP_NAME=name, LG_QUIET="1", THREATMAP_SCHEDULE="0")
    try:
        p = subprocess.run([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                            os.path.join("tests", name)], cwd=cp, env=env, capture_output=True, text=True, timeout=300,
                           stdin=subprocess.DEVNULL)
        rc, out = p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        rc, out = "timeout", ""
    reached = open(RECORD).read().strip()
    ok(f"{name}: nothing set, no connection to 27017, 5000 or 5001 (exit {rc})", not reached and rc not in (99, "timeout"),
       (reached, out[-300:]))

open(RECORD, "w").close()
probe = re.search(r"\$PY - <<'PY' >/dev/null 2>&1 \|\| DB_UP=0\n(.*?)\nPY\n",
                  open(os.path.join(HERE, "run_all_checks.sh"), encoding="utf-8").read(), re.S)
if probe:
    p = subprocess.run([sys.executable, "-"], input=probe.group(1), cwd=cp, text=True, capture_output=True, timeout=120,
                       env=clean_env(PYTHONPATH=TRAP, LG_TRAP_NAME="run_all_checks.sh"))
    ok("run_all_checks.sh's database probe: nothing set, no connection, the database counted as not reachable",
       not open(RECORD).read().strip() and p.returncode not in (0, 99), (p.returncode, (p.stdout + p.stderr)[-300:]))
else:
    ok("run_all_checks.sh's database probe is found", False)
for mod, code in (("lg_no_db_fast", "import lg_no_db_fast, os; r = lg_no_db_fast.apply(os.path.dirname(os.getcwd() + '/x'))\n"
                                    "print('STUB', r, os.environ.get('MONGO_HOST'), os.environ.get('MONGO_PORT'))"),
                  ("needs_db", "import needs_db; print('REACH', needs_db.reachable(1000))")):
    open(RECORD, "w").close()
    p = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, 'tests'); " + code], cwd=cp, text=True,
                       capture_output=True, timeout=120, env=clean_env(PYTHONPATH=TRAP, LG_TRAP_NAME=mod))
    out = p.stdout + p.stderr
    good = ("STUB True 127.0.0.1 1" in out) if mod == "lg_no_db_fast" else ("REACH (False" in out)
    ok(f"{mod}: nothing set, no connection; {'the stub and the no-database address' if mod == 'lg_no_db_fast' else 'not reachable, said so'}",
       not open(RECORD).read().strip() and good, out[-300:])

print("\n2. lg_no_db_fast: nothing set gives the stub even when something answers where 27017 would lead")
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(5)
FREE = srv.getsockname()[1]
stop = threading.Event()


def accept_loop():
    srv.settimeout(0.2)
    while not stop.is_set():
        try:
            c, _ = srv.accept()
            c.close()
        except OSError:
            pass


threading.Thread(target=accept_loop, daemon=True).start()
asked = []
real_cc = socket.create_connection


def redirect(addr, *a, **k):
    asked.append(tuple(addr))
    if int(addr[1]) == 27017:
        return real_cc(("127.0.0.1", FREE), *a, **k)       # what would answer on 27017 here
    return real_cc(addr, *a, **k)


saved = {k: os.environ.pop(k) for k in ("MONGO_HOST", "MONGO_PORT") if k in os.environ}
socket.create_connection = redirect
try:
    import lg_no_db_fast
    nothing = os.path.join(W, "no-env")
    os.makedirs(nothing, exist_ok=True)
    try:
        r = lg_no_db_fast.apply(nothing)
    except SystemExit as e:
        r = f"exit {e.code}"
    ok("nothing set and something listening where 27017 leads: the stub (True), 27017 never asked",
       r is True and not any(a[1] == 27017 for a in asked), (r, asked))
    ok("...and the app is given the no-database address (MONGO_HOST=127.0.0.1, MONGO_PORT=1)",
       os.environ.get("MONGO_HOST") == "127.0.0.1" and os.environ.get("MONGO_PORT") == "1",
       (os.environ.get("MONGO_HOST"), os.environ.get("MONGO_PORT")))
finally:
    socket.create_connection = real_cc
    for k in ("MONGO_HOST", "MONGO_PORT"):
        os.environ.pop(k, None)
    os.environ.update(saved)
    stop.set()
    srv.close()

print("\n3. No 27017, 5000 or 5001 fallback in tests/ (a source scan with an allow-list)")
RX = re.compile(r"""(environ\.get|getenv|_setting|setdefault|\.get)\([^)\n]*\b(27017|5000|5001)\b
   | \bor\s+["']?(27017|5000|5001)\b
   | :-["']?(27017|5000|5001)\b
   | (localhost|127\.0\.0\.1)["']?\s*[,:]\s*["']?(27017|5000|5001)\b
   | mongodb://(localhost|127\.0\.0\.1)
   | \b(PORT|port)\s*=\s*["']?(27017|5000|5001)\b
   | \b(27017|5000|5001)\b\s*$""", re.X)
# (file, a piece of the line): why that mention is not a fallback
ALLOW = [
    ("check_db_connect.py", 'nothing set: 127.0.0.1:27017', "checks the PRODUCT's own default (db_connect.py, the installer's), never connects"),
    ("lgauth.py", 'for p in ("http://127.0.0.1:5000", "http://localhost:5000")', "the placeholder URLs it maps to LG_PORT"),
    ("lgauth.py", "requests written as http://127.0.0.1:5000 or http://localhost:5000", "its docstring"),
    ("check_caddy_front.py", "reverse_proxy https://127.0.0.1:5000", "a Caddy file's text"),
    ("check_caddy_paths_run.py", "127.0.0.1:5000", "a Caddy file's text and the installer's message, in a scratch folder"),
    ("check_caddy_paths_run.py", "localhost:5000", "the installer's message"),
    ("check_code_links.py", '"127.0.0.1:5000"', "a unit file rendered as text (service_unit.render)"),
    ("check_code_readonly.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    ("check_env_backups.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    ("check_feed_received_only.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    ("check_mongo_ca_copy.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    ("check_backup_pipeline.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    ("check_backup_scripts.py", 'PORT=5000\\nCONNECTOR_KEY_SECRET', "a made-up .env in a scratch folder, no connection"),
    ("check_lg_keep.py", 'b"made-up " * 5000', "a made-up file's size, not a port"),
    ("check_offline_networks.py", "F.MAX_LIST, 5000", "a made-up size in bytes, not a port"),
    ("check_unit_home_allowlist.py", '127.0.0.1:5000', "a unit file rendered as text"),
    ("check_unit_pipeline_secrets.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    ("check_unit_sandbox.py", '"127.0.0.1:5000"', "a unit file rendered as text"),
    # suitefix 2026-12-10: two more unit files rendered as text, never asked (service_unit.render in-process; the
    # render command with --out into the check's scratch folder)
    ("check_code_integrity.py", 'SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), getpass.getuser(), base, "127.0.0.1:5001", pdir="")',
     "a unit file rendered as text (service_unit.render), only its live_edits line is read"),
    ("check_install_timers.py", '"render", "--user", ME, "--project", p, "--bind", "127.0.0.1:5000",',
     "a unit file rendered as text into the check's scratch folder (service_unit.py render --out)"),
    ("check_cov_security.py", 'localhost:5000', "a Host header sent to the in-process app"),
    ("check_cov_security.py", '[::1]:5000', "a Host header sent to the in-process app"),
    ("check_dbsc.py", '_local_host("localhost:5000")', "a host name judged as text"),
    ("check_user_words.py", '"https://localhost:5000"', "an origin judged as text"),
    ("check_fix_b08.py", '127.0.0.1:5000', "a source check that no script names it"),
    ("check_fix_b14.py", "reverse_proxy https://127.0.0.1:5001", "a Caddy file's text"),
    ("check_fix_r3.py", "127.0.0.1:5001", "a Caddy file's text and its words"),
    ("check_installer_caddy_db.py", "5000", "the installer's port choice, in a scratch folder (no connection)"),
    ("check_signin_check.py", "reverse_proxy 127.0.0.1:5000", "a Caddy file's text"),
    ("check_uninstall.py", "reverse_proxy https://127.0.0.1:5001", "a Caddy file's text, in a scratch folder"),
    ("check_service_address.py", "http://127.0.0.1:5000/api/stats", "a request sent through lgauth (mapped, or refused)"),
    ("check_reports.py", "http://127.0.0.1:5000{path}", "a request sent through lgauth (mapped to LG_PORT, or refused)"),
    ("check_csv_safety.py", "http://127.0.0.1:5000{path}", "a request sent through lgauth (mapped, or refused)"),
    ("check_services_consistency.py", "http://127.0.0.1:5000{path}", "a request sent through lgauth (mapped, or refused)"),
    ("e2e_test.py", '"http://127.0.0.1:5000/api/', "a request sent through lgauth (mapped, or refused)"),
    ("check_cut_totals_server.py", "1234 * 2 + 5000", "a made-up count, not a port"),
    ("check_ports_index_old_review.py", "port = 5000 - n * 97", "made-up port numbers for an index, no connection"),
    ("check_wrong_types.py", 'base_url="http://10.99.88.77:5000"', "a Host the in-process app must refuse (test client)"),
    ("check_wrong_types.py", 'base_url="http://evil.example.org:5000"', "a Host the in-process app must refuse"),
    ("test_throwaway_target.py", '"LG_THROWAWAY_MONGO": "127.0.0.1:27017", "LG_MONGO_ADMIN_FILE": admin, "LG_TEST_SYSTEM": "1"}, factory=good',
     "the refusal rule's own case: 27017 allowed only with LG_TEST_SYSTEM=1, through a stand-in MongoClient (factory=good): "
     "no connection is made"),
    ("test_throwaway_target.py", 'LG_THROWAWAY_MONGO="127.0.0.1:27017"',
     "a throwaway named on 27017 without LG_TEST_SYSTEM=1, to prove the test exits 3 (refused) and asks nothing"),
    ("check_feed_received_only.py", "records and BLOCKS every connection to 27017, 5000 or 5001",
     "a comment on its stand-in that blocks the live ports in the child (the B3 row), no fallback"),
    ("check_feed_received_only.py", '"or 5001 (a stand-in records and blocks them)',
     "the B3 row's label: zero attempts to the live ports, which the stand-in blocks"),
    ("db_target.py", "", "the rule itself (LIVE_PORTS)"),
    ("check_no_default_db.py", "", "this check"),
]
def test_dirs(plat):
    """The test folders to scan, in BOTH layouts (suitefix 2026-12-10: the scan named ROOT/platform/tests, the release
    layout only, so on the maintainer's tree it found 0 files): this platform's own tests/ always; the pipeline's
    tests/ beside it in a release (../database/tests), and in the maintainer's tree the pipeline named by PIPELINE_DIR
    when it is set and has tests/."""
    out = [("platform/tests", os.path.join(plat, "tests"))]
    beside = os.path.join(os.path.dirname(plat), "database", "tests")
    pipe = os.environ.get("PIPELINE_DIR") or ""
    if os.path.isdir(beside):
        out.append(("database/tests", beside))
    elif pipe and os.path.isdir(os.path.join(pipe, "tests")):
        out.append(("pipeline tests", os.path.join(pipe, "tests")))
    return out


def scan(dirs):
    """(files scanned, mentions found, mentions not on the allow-list) in these folders."""
    files, found, unlisted = 0, [], []
    for label, top in dirs:
        for dp, dn, fn in os.walk(top):
            dn[:] = [d for d in dn if d != "__pycache__"]
            for n in sorted(fn):
                if not n.endswith((".py", ".sh", ".js")):
                    continue
                files += 1
                for i, ln in enumerate(open(os.path.join(dp, n), encoding="utf-8", errors="replace"), 1):
                    if re.search(r"\b(27017|5000|5001)\b", ln) and RX.search(ln):
                        found.append((n, i, ln.strip()))
                        if not any(n == f and piece in ln for f, piece, _why in ALLOW):
                            unlisted.append(f"{label}/{os.path.relpath(os.path.join(dp, n), top)}:{i}: {ln.strip()[:140]}")
    return files, found, unlisted


DIRS = test_dirs(PLAT)
nfiles, found, unlisted = scan(DIRS)
print(f"  scanned {nfiles} files in: {', '.join(lb for lb, _ in DIRS)}")
ok("no 27017, 5000 or 5001 fallback in any test file (every mention is on the allow-list, with its reason)",
   not unlisted, unlisted[:25])
ok("...the scan finds what it is for (it sees the allowed mentions)", len(found) >= 10, len(found))
ok("...this platform's own tests/ is scanned and is not empty (never 0 files, in either layout)",
   os.path.isdir(os.path.join(PLAT, "tests")) and nfiles >= 50, nfiles)
# both layouts, made up: a planted default-database line is caught in each, and the folders are found (never 0)
PLANT = 'MONGO_PORT = int(os.environ.get("MONGO_PORT", 27017))\n'
with tempfile.TemporaryDirectory() as td:
    rel = os.path.join(td, "release", "looking-glass")           # the release package: platform/ and database/ side by side
    mnt = os.path.join(td, "maintainer", "platform-tree")            # the maintainer's tree: the platform folder alone
    for d in (os.path.join(rel, "platform", "tests"), os.path.join(rel, "database", "tests"), os.path.join(mnt, "tests")):
        os.makedirs(d)
        with open(os.path.join(d, "check_clean.py"), "w", encoding="utf-8") as fh:
            fh.write("x = 1\n")
    for layout, plat, where in (("release, platform/tests", os.path.join(rel, "platform"), os.path.join(rel, "platform", "tests")),
                                ("release, database/tests", os.path.join(rel, "platform"), os.path.join(rel, "database", "tests")),
                                ("maintainer tree, tests/", mnt, os.path.join(mnt, "tests"))):
        planted = os.path.join(where, "check_planted_default.py")
        with open(planted, "w", encoding="utf-8") as fh:
            fh.write(PLANT)
        keep = os.environ.pop("PIPELINE_DIR", None)
        try:
            nf, _fd, un = scan(test_dirs(plat))
        finally:
            if keep is not None:
                os.environ["PIPELINE_DIR"] = keep
        os.remove(planted)
        ok(f"planted: a 27017 fallback in the {layout} is caught (and the folders are found)",
           nf >= 2 and any("check_planted_default.py" in u for u in un), (nf, un))

print("\n4. The rule for a live port: one place, the words, the switches")
if DT is None:
    ok("tests/db_target.py: the one place for the rule", False, "missing")
else:
    def run_rule(env, fn, *a, **k):
        keep = {x: os.environ.get(x) for x in SWITCHES}
        for x in SWITCHES:
            os.environ.pop(x, None)
        os.environ.update(env)
        try:
            return ("ok", fn(*a, **k))
        except SystemExit as e:
            return ("exit", e.code)
        finally:
            for x, v in keep.items():
                os.environ.pop(x, None)
                if v is not None:
                    os.environ[x] = v
    nobody = os.path.join(W, "no-env")
    os.makedirs(nobody, exist_ok=True)
    plain = os.path.join(W, "check_made_up_writer.py")
    open(plain, "w").write("db = None\ndb.reports.insert_one({'x': 1})\n")
    ok("explicit MONGO_PORT=27017: refused, exit 3 (REFUSED_EXIT, a failure)",
       run_rule({"MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27017"}, DT.mongo, caller=plain, base=nobody) == ("exit", 3)
       and DT.REFUSED_EXIT == 3 and DT.REFUSED_EXIT not in (0, 77))
    ok("...with LG_TEST_SYSTEM=1: allowed (the address only; no connection is made here)",
       run_rule({"MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27017", "LG_TEST_SYSTEM": "1"}, DT.mongo, caller=plain,
                base=nobody) == ("ok", ("127.0.0.1", 27017)))
    for port in (5000, 5001):
        ok(f"explicit LG_PORT={port}: refused, exit 3; with LG_TEST_SYSTEM=1 allowed",
           run_rule({"LG_PORT": str(port)}, DT.web_port, caller=plain, base=nobody) == ("exit", 3)
           and run_rule({"LG_PORT": str(port), "LG_TEST_SYSTEM": "1"}, DT.web_port, caller=plain, base=nobody) == ("ok", port))
    ok("nothing set: mongo(need=False) and web_port(need=False) give None; mongo() and web_port() skip (77)",
       run_rule({}, DT.mongo, need=False, base=nobody) == ("ok", None) and run_rule({}, DT.web_port, need=False, base=nobody) == ("ok", None)
       and run_rule({}, DT.mongo, base=nobody) == ("exit", 77) and run_rule({}, DT.web_port, base=nobody) == ("exit", 77))
    ok("another port set explicitly (a throwaway, 27190): allowed", run_rule({"MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27190"},
                                                                          DT.mongo, base=nobody) == ("ok", ("127.0.0.1", 27190)))
    WANT = {
        "db": ("MONGO_PORT is 27017 (MongoDB's standard port, where a live database usually runs): refused. Set "
               "LG_TEST_SYSTEM=1 only on a machine that holds no live data." + DOCS),
        "web": ("LG_PORT is 5000 (Looking Glass's standard port, where a live service usually runs): refused. Set "
                "LG_TEST_SYSTEM=1 only on a machine that holds no live data." + DOCS),
    }
    got_db = run_rule({}, DT.refusal, "MONGO_PORT", 27017, caller=plain)[1]
    got_web = run_rule({}, DT.refusal, "LG_PORT", 5000, caller=plain)[1]
    ok("the database refusal, word for word, naming the docs section", got_db == WANT["db"], got_db)
    ok("the web refusal, word for word, naming the docs section", got_web == WANT["web"], got_web)
    ro_other = run_rule({"LG_LIVE_READONLY": "1"}, DT.refusal, "MONGO_PORT", 27017, caller=plain)[1]
    ok("(a) LG_LIVE_READONLY=1 on 27017, a check that is not named (and can write): refused, the words name the list "
       "and the docs", ro_other.startswith("MONGO_PORT is 27017") and "LG_LIVE_READONLY=1 is honoured only by" in ro_other
       and ro_other.endswith(DOCS)
       and run_rule({"LG_LIVE_READONLY": "1", "MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27017"}, DT.mongo, caller=plain,
                    base=nobody) == ("exit", 3), ro_other)
    rodir = os.path.join(W, "ro")
    os.makedirs(rodir)
    named = os.path.join(rodir, "check_never_mask.py")
    open(named, "w").write("rows = list(db.reports.find({}, {'_id': 0}).limit(5))\nprint(len(rows))\n")
    connects = []
    real_conn = socket.socket.connect
    socket.socket.connect = lambda self, addr, *a, **k: connects.append(addr) or real_conn(self, addr, *a, **k)
    try:
        allowed = run_rule({"LG_LIVE_READONLY": "1", "MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27017"}, DT.mongo,
                           caller=named, base=nobody)
    finally:
        socket.socket.connect = real_conn
    ok("(b) a named read-only check (check_never_mask.py, reads only) under LG_LIVE_READONLY=1 may go on (no "
       "connection made here)", allowed == ("ok", ("127.0.0.1", 27017)) and not connects, (allowed, connects))
    planted = os.path.join(W, "planted")
    os.makedirs(planted)
    real_named = [f for f in DT.LIVE_READONLY_CHECKS if os.path.exists(os.path.join(HERE, f))]
    for f in real_named:
        dst = os.path.join(planted, f)
        src = open(os.path.join(HERE, f), encoding="utf-8").read()
        open(dst, "w", encoding="utf-8").write(src + "\nif False:\n    db.reports.delete_many({})\n")
        why = run_rule({"LG_LIVE_READONLY": "1"}, DT.refusal, "MONGO_PORT", 27017, caller=dst)[1]
        ok(f"(c) {f} with a write call planted in a copy: refused under the switch, the call named",
           "holds a database write (delete_many at line" in why and why.endswith(DOCS)
           and run_rule({"LG_LIVE_READONLY": "1", "MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27017"}, DT.mongo,
                        caller=dst, base=nobody) == ("exit", 3), why)
        ok(f"{f} itself holds no database write call today", DT.writes_in(os.path.join(HERE, f)) == [],
           DT.writes_in(os.path.join(HERE, f)))
    ok("the named checks are the two data-guard checks (the r13 smoke checks are added by the go-live tooling)",
       {"check_field_classes.py", "check_never_mask.py"} <= set(DT.LIVE_READONLY_CHECKS) and len(real_named) >= 2,
       DT.LIVE_READONLY_CHECKS)
    ok("the write-call finder reads code, not comments or other names (os.rename, dict.update are not writes)",
       DT.writes_in(plain) == [("insert_one", 2)] and [n for n, _l in DT.writes_in(named)] == []
       and (open(os.path.join(W, "fp.py"), "w").write("import os\nd = {}\nd.update(x=1)\nos.rename('a', 'b')\n# db.x.drop()\n")
            and DT.writes_in(os.path.join(W, "fp.py")) == []))

print("\n4b. A port from an installed platform's own .env counts as live, whatever its number")
if DT is not None:
    envdir = os.path.join(W, "installed")
    os.makedirs(envdir, exist_ok=True)
    with open(os.path.join(envdir, ".env"), "w") as fh:
        fh.write("MONGO_HOST=127.0.0.1\nMONGO_PORT=27018\nLG_PORT=5088\n")
    ENVF = os.path.join(envdir, ".env")
    other = os.path.join(W, "check_made_up_other.py")
    open(other, "w").write("print('reads only')\n")
    ro = os.path.join(W, "ro2")
    os.makedirs(ro, exist_ok=True)
    named_ro = os.path.join(ro, "check_field_classes.py")
    open(named_ro, "w").write("rows = list(db.reports.find({}).limit(5))\n")
    for kind, fn, val in (("MONGO_PORT", DT.mongo, ("127.0.0.1", 27018)), ("LG_PORT", DT.web_port, 5088)):
        ok(f"{kind} {27018 if kind == 'MONGO_PORT' else 5088} read from a .env: refused (exit 3) without LG_TEST_SYSTEM",
           run_rule({}, fn, caller=other, base=envdir) == ("exit", 3))
        ok("...allowed with LG_TEST_SYSTEM=1", run_rule({"LG_TEST_SYSTEM": "1"}, fn, caller=other, base=envdir) == ("ok", val))
        env_given = {"MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27018"} if kind == "MONGO_PORT" else {"LG_PORT": "5088"}
        ok("...the same port given in the environment: allowed", run_rule(env_given, fn, caller=other, base=envdir) == ("ok", val))
        ok("...LG_LIVE_READONLY=1: a named read-only check may read it",
           run_rule({"LG_LIVE_READONLY": "1"}, fn, caller=named_ro, base=envdir) == ("ok", val))
        ok("...LG_LIVE_READONLY=1: every other check is refused",
           run_rule({"LG_LIVE_READONLY": "1"}, fn, caller=other, base=envdir) == ("exit", 3))
    words = run_rule({}, DT.refusal, "MONGO_PORT", 27018, other, ENVF)[1]
    want = (f"MONGO_PORT 27018 comes from {ENVF} (an installed platform's own settings, treated as live): refused. Set "
            "LG_TEST_SYSTEM=1 only on a machine that holds no live data." + DOCS)
    ok("the refusal names the file, word for word", words == want, words)
else:
    ok("tests/db_target.py: the .env rule", False, "missing")

print("\n4c. A check that reads the .env never turns its port into 'the environment' (Ponytail batch 6 M2)")
# a copy of the platform whose .env is made up: its port (27018) is no live port by number, so only the .env rule can
# refuse it. Any connection at all, to any port, is caught by a stand-in and stops the program (exit 99): nothing is
# reached here, whatever the check does.
ANY = os.path.join(W, "trap_any")
os.makedirs(ANY)
with open(os.path.join(ANY, "sitecustomize.py"), "w") as fh:
    fh.write(f"""import os, socket
_R = {RECORD!r}
def _stop(self, addr, *a, **k):
    if isinstance(addr, tuple):
        with open(_R, "a") as f:
            f.write(f"{{addr[0]}}:{{addr[1]}}\\n")
        os._exit(99)
    return _c(self, addr, *a, **k)
_c = socket.socket.connect
socket.socket.connect = _stop
socket.socket.connect_ex = _stop
""")
cpe = copy_platform()
with open(os.path.join(cpe, ".env"), "w") as fh:
    fh.write("MONGO_HOST=127.0.0.1\nMONGO_PORT=27018\nMONGO_DB=lg_made_up\nMONGO_USER=made-up\nMONGO_PASSWORD=made-up\n")
for name in ("verify_beacon_decode.py",):
    open(RECORD, "w").close()
    try:
        p = subprocess.run([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", os.path.join("tests", name)],
                           cwd=cpe, env=clean_env(PYTHONPATH=ANY, LG_QUIET="1"), capture_output=True, text=True, timeout=300,
                           stdin=subprocess.DEVNULL)
        rc, out = p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        rc, out = "timeout", ""
    reached = open(RECORD).read().strip()
    ok(f"{name}: a made-up .env with port 27018 is refused as the installation's own (exit 3), nothing connected",
       rc == 3 and "comes from" in out and ".env" in out and not reached, (rc, reached, out[-300:]))

print("\n5.The refusal counts as a failure in run_all_checks.sh; lgauth asks no service by guess")
src = open(os.path.join(HERE, "run_all_checks.sh"), encoding="utf-8").read()
m = re.search(r"^run\(\) \{\n.*?^\}\n", src, re.M | re.S)
if not m:
    ok("run_all_checks.sh's run() is found", False)
else:
    harness = ("set -u\nis_maint() { return 1; }\nrow_file() { :; }\nrun_row() { shift; \"$@\"; }\n"
               "LG_SUITE=all; ONLY=; ELSEWHERE=; maint=0; pass=0; fail=0; skip=0; failed=()\n" + m.group(0) +
               "run \"a refused row\" sh -c 'echo \"REFUSED: MONGO_PORT is 27017 (MongoDB'\"'\"'s standard port, where a "
               "live database usually runs): refused.\"; exit 3'\n"
               "run \"a skipped row\" sh -c 'echo \"SKIPPED: MONGO_HOST and MONGO_PORT are not set\"; exit 77'\n"
               "echo \"COUNTS pass=$pass fail=$fail skip=$skip\"\n")
    for nos, want in (("", "COUNTS pass=0 fail=1 skip=1"), ("1", "COUNTS pass=0 fail=2 skip=0")):
        p = subprocess.run(["bash", "-c", harness], env=dict(os.environ, DB_UP="0", LG_NO_SKIP=nos), capture_output=True,
                           text=True, timeout=60)
        ok(f"(e) exit 3 (a refusal) is FAILED{', and a skip fails too with LG_NO_SKIP=1' if nos else ', a skip is skipped'}",
           want in p.stdout and "a refused row" in p.stdout and re.search(r"a refused row\s+FAILED", p.stdout), p.stdout[-600:])
for label, code, want in (
        ("LG_PORT not set: require_server() asks nothing and skips (77)",
         "import sys; sys.path.insert(0, 'tests'); import lgauth; lgauth.require_server()", 77),
        ("LG_PORT not set: a request to http://127.0.0.1:5000 is refused (3), nothing asked",
         "import sys, urllib.request; sys.path.insert(0, 'tests'); import lgauth; urllib.request.urlopen('http://127.0.0.1:5000/healthz')", 3),
        ("LG_PORT=5001: refused at once (3)",
         "import sys; sys.path.insert(0, 'tests'); import lgauth", 3)):
    open(RECORD, "w").close()
    env = clean_env(PYTHONPATH=TRAP, LG_TRAP_NAME="lgauth", **({"LG_PORT": "5001"} if "5001" in label else {}))
    p = subprocess.run([sys.executable, "-c", code], cwd=cp, env=env, capture_output=True, text=True, timeout=60)
    ok(label, p.returncode == want and not open(RECORD).read().strip(), (p.returncode, (p.stdout + p.stderr)[-300:]))

print("\n6. The switches are the tests' own")
ls = open(os.path.join(HERE, "check_loosening_switches.py"), encoding="utf-8").read()
fb = re.search(r"FORBIDDEN = \((.*?)\)", ls, re.S)
ok("check_loosening_switches.py FORBIDDEN names LG_TEST_SYSTEM and LG_LIVE_READONLY (never read by product code)",
   fb is not None and '"LG_TEST_SYSTEM"' in fb.group(1) and '"LG_LIVE_READONLY"' in fb.group(1), fb.group(1) if fb else "")

print("\n7. Every test that imports the app decides the database first")
SAFE_CALL = {"platform_copy", "needs_db.require", "lg_no_db_fast.apply", "db_target.mongo"}
IMPORT_TEXT = re.compile(r"(?m)^\s*(?:import app\b|from app import\b)|;\s*(?:import app\b|from app import\b)")
NO_DB_PORT = re.compile(r"MONGO_PORT[\"']?\]?\s*[=:,]\s*[\"']?[19]\b")       # 1 and 9: ports where nothing answers


def undecided(src):
    """[line] of every import of the app (or program text that imports it) with no database decided before it."""
    tree = ast.parse(src)
    docs = {id(n.body[0].value) for n in ast.walk(tree)
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr)}
    safe, imports, texts = [], [], []
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) and any(a.name == "app" for a in n.names) or isinstance(n, ast.ImportFrom) and n.module == "app":
            imports.append(n.lineno)
        elif isinstance(n, ast.Call):
            name = ast.unparse(n.func)
            if name in SAFE_CALL or name.split(".")[-1] == "platform_copy":
                safe.append(n.lineno)
            elif name.split(".")[-1] in ("import_module", "__import__") and n.args and ast.unparse(n.args[0]) == "'app'":
                imports.append(n.lineno)
        elif isinstance(n, ast.Assign) and "MONGO_PORT" in ast.unparse(n.targets[0]) and "'1'" in ast.unparse(n.value):
            safe.append(n.lineno)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and IMPORT_TEXT.search(n.value):
            texts.append((n.lineno, n.value))
    first = min(safe, default=None)
    return sorted([ln for ln in imports if first is None or ln <= first]
                  + [ln for ln, t in texts if not ("platform_copy(" in t or "lg_no_db_fast.apply(" in t or NO_DB_PORT.search(src))])


bad, importing = [], 0
for name in sorted(os.listdir(HERE)):
    if name.endswith(".py") and name != os.path.basename(__file__):        # (this file holds the planted cases)
        src = open(os.path.join(HERE, name), encoding="utf-8").read()
        importing += bool(IMPORT_TEXT.search(src))
        bad += [f"{name}:{ln}" for ln in undecided(src)]
ok(f"{importing} tests import the app, each with the database decided first", not bad and importing > 80, bad or importing)
PLANTED = {"nothing decided": ("import app as A\n", [1]),
           "decided too late": ("import app\nlg_no_db_fast.apply(P)\n", [1]),
           "inside a function": ("def f():\n    from app import x\n", [2]),
           "by name": ("import importlib\nimportlib.import_module('app')\n", [2]),
           "in a program text": ("run([PY, '-c', 'import os\\nimport app'])\n", [1]),
           "live's port": ("os.environ['MONGO_PORT'] = '27017'\nimport app\n", [2]),
           "a platform copy first": ("P = lg_inproc.platform_copy('x')\nimport app\n", []),
           "the no-database port first": ("os.environ['MONGO_HOST'], os.environ['MONGO_PORT'] = '127.0.0.1', '1'\nimport app\n", []),
           "another module": ("import application\n", [])}
wrong = {k: undecided(s) for k, (s, want) in PLANTED.items() if undecided(s) != want}
ok("planted: an import before the decision, in a function, by name or in a program text is found; a safe one is not", not wrong, wrong)
for label, extra, want in (("nothing set: the no-database address", {}, (0, "PORT 127.0.0.1 1")),
                           ("live's port set: refused", {"MONGO_HOST": "127.0.0.1", "MONGO_PORT": "27017"}, (3, ""))):
    open(RECORD, "w").close()
    p = subprocess.run([sys.executable, "-B", "-c", "import os, sys; sys.path.insert(0, 'tests'); import lg_inproc; "
                        "lg_inproc.platform_copy('lg-test-decides'); print('PORT', os.environ['MONGO_HOST'], os.environ['MONGO_PORT'])"],
                       cwd=cp, env=clean_env(PYTHONPATH=TRAP, LG_TRAP_NAME="lg_inproc", **extra), capture_output=True, text=True,
                       timeout=120, stdin=subprocess.DEVNULL)
    ok(f"lg_inproc.platform_copy, {label}, nothing connected", p.returncode == want[0] and want[1] in p.stdout
       and not open(RECORD).read().strip(), (p.returncode, (p.stdout + p.stderr)[-300:]))

shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} no-default database and service checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
