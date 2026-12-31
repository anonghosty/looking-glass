#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The security retest (security_testing/security_retest.py) leaves nothing of its own behind in the installation's
records: after a whole run, the sign-up links (data/invites.json), welcome records (data/greetings.json) and tour
records (data/tour_seen.json) it made for its temporary lg-selftest-* accounts are gone, an earlier run's leftover
entries are left as they were (their clean-up is the administrator's), and data/settings.json and data/roles.json are
byte for byte as before. Its port: its own (LG_PORT, then .env, then the platform's default), never tests/lgauth.py's
or tests/db_target.py's (it is a live-server check, outside the suite's port rule).
A throwaway service: a temporary copy of the platform (tests/lg_inproc.py: its own data/), started on a free port; the
retest runs against it from that copy. Never a live installation.
1. the retest's source imports neither tests/lgauth.py nor tests/db_target.py; with LG_PORT=5000 and nothing else set,
   its own port reading gives 5000 and refuses nothing (the suite's refusal never applies to it);
2. its clean-up (RunRecords, its own code) on a made-up data/ folder: the invite, welcome and tour records the run
   added for its accounts go; an earlier run's leftovers and every person's records stay; settings.json (a Settings
   save writes a new updated_at) and roles.json (made by the run) are put back byte for byte; files written 600;
   with the platform's real Settings.validate/save and Roles.save (the service's own code: a save fills in the time
   zone and the start of work, sorts the lists): the run's own saves are put back byte for byte (a non-default time
   zone, a file without the start of work, unsorted networks; a roles file the save rewrites), also after a stop or a
   failed take-back right after its role save; an administrator's save during the run (also during one of the run's
   refused posts) is left as it is, and one made before the run's own save keeps its values; constituency_blocks.json
   (written by every accepted Settings save) is put back too; the service lines these rows copy are still in app.py
   and auth.py; every POST to Settings and roles goes through kept_post (read as Python reads it, planted too);
3. it refuses to run unless told (LG_LIVE_RETEST=1 in the environment, or --live): without it, a one-line refusal
   that names LG_LIVE_RETEST and a non-zero exit, with zero contacts (a stand-in opener, an audit hook, records any
   request, connection or file read of the installation; a stand-in listener on its port counts connections); with
   either switch it proceeds (it reaches a stand-in auth.py); in the source the switch comes before everything else;
4. a run against the throwaway service (LG_LIVE_RETEST=1, on purpose): no invite, welcome or tour record of this run's accounts remains, the
   planted leftovers of an earlier run are untouched, settings.json and roles.json are byte for byte as before; no
   session of its accounts remains, another person's stays. What the service wrote to its error file is counted by
   kind, its answers of 500 and more apart; a traceback fails. Without a database the run is stopped (SIGTERM) once it has
   saved Settings: most of its own checks need reports; the whole run is then named as not run here and this check
   exits 77 (counted as skipped), never 0. With one it goes to its end and must pass (up to 40 minutes):
   MONGO_HOST=127.0.0.1 and MONGO_PORT in the environment (never .env's, no default), LG_MONGO_ADMIN_FILE an account that
   may make a database (tests/_throwaway_mongo.py). The database is this run's own, new, with made-up reports
   (tests/ci_seed.py), and is removed at the end. MONGO_PORT 27017 or 27195 to 27199: STOP (exit 3) before anything else.
Run: .venv/bin/python tests/check_retest_records.py"""
import ast
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import atexit
import shutil
import signal
import urllib.parse
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
RETEST = os.path.join(PLAT, "security_testing", "security_retest.py")
NO_PORT = "1"                                      # MONGO_PORT not set: nothing answers there
DB_HOST, DB_PORT = os.environ.get("MONGO_HOST", "").strip(), os.environ.get("MONGO_PORT", "").strip() or NO_PORT


def never(port):
    """Why no part of this check may use a database on this port, else "" (LG_TEST_SYSTEM=1 does not lift it)."""
    if not re.fullmatch(r"[0-9]{1,5}", port):
        return "is not a port number"
    if int(port) == 27017 or 27195 <= int(port) <= 27199:
        return "is kept for databases that are not this check's"
    return ""


if never(DB_PORT):
    print(f"STOP: MONGO_PORT {DB_PORT} {never(DB_PORT)}: nothing was run", flush=True)
    sys.exit(3)
checks, fails = 0, []
# every folder and file this check makes goes in one private folder, removed at its end (B26-5c, B26-6: a port folder
# and the throwaway service's platform copy were left in /tmp, a ready-file name came from tempfile.mktemp)
SCRATCH = tempfile.mkdtemp(prefix="lg-retest-records-")
MAIN_PID = os.getpid()


@atexit.register
def _remove_scratch():
    if os.getpid() != MAIN_PID:                    # a forked child never removes its parent's folder
        return
    r = os.path.realpath(SCRATCH)
    if not os.path.islink(SCRATCH) and r.startswith(os.path.realpath(tempfile.gettempdir()) + os.sep) \
            and os.path.basename(r).startswith("lg-retest-records-"):
        shutil.rmtree(r, ignore_errors=True)


def _exit_on_stop(signum, _frame):
    """A stop (the suite's timeout sends SIGTERM; a closed terminal SIGHUP) leaves through sys.exit: part 4's finally
    stops the throwaway service, atexit removes SCRATCH (Python's default would end without either; round 6, NICE-1)."""
    sys.exit(128 + signum)


for _sig in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(_sig, _exit_on_stop)


def private(name):
    """A new file in SCRATCH, mode 600, open for writing: for a program's output (a pipe nobody reads fills up, and the
    program then waits at its next line)."""
    fd = os.open(os.path.join(SCRATCH, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" and not cond else ""), flush=True)


print("1. Its port is its own")
src = open(RETEST, encoding="utf-8").read()
tree = ast.parse(src)
imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
    {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
ok("security_retest.py imports neither lgauth nor db_target (preview-4: 'from lgauth import PORT')",
   not imported & {"lgauth", "db_target"}, sorted(imported & {"lgauth", "db_target"}))
fn = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_service_port"), None)
got = None
if fn is not None:
    ns = {"os": os, "ROOT": tempfile.mkdtemp(prefix="lg-retest-port-", dir=SCRATCH)}
    keep = os.environ.get("LG_PORT")
    os.environ["LG_PORT"] = "5000"
    try:
        exec(compile(ast.Module(body=[fn], type_ignores=[]), RETEST, "exec"), ns)       # its own function, nothing else
        got = ns["_service_port"]()
    except SystemExit as e:
        got = f"exit {e.code}"
    finally:
        if keep is None:
            os.environ.pop("LG_PORT", None)
        else:
            os.environ["LG_PORT"] = keep
ok("LG_PORT=5000 and nothing else set: its own port reading gives 5000 and refuses nothing (not applicable to "
   "preview-4, which had no refusal: there the function is missing)", got == "5000", got)

users_of = []                     # no file outside tests/ may use the tests' helpers (they refuse the live ports)
for base_dir in (PLAT, os.path.join(os.path.dirname(PLAT), "database")):
    for dp, dn, fn in os.walk(base_dir):
        dn[:] = [d for d in dn if d not in ("tests", "data", ".venv", ".venvs", "__pycache__", "node_modules", "site", ".git", "backups")]
        for n in fn:
            if not n.endswith(".py"):
                continue
            p = os.path.join(dp, n)
            try:
                t = ast.parse(open(p, encoding="utf-8").read())
            except (SyntaxError, UnicodeDecodeError, OSError):
                continue
            mods = {a.name for x in ast.walk(t) if isinstance(x, ast.Import) for a in x.names} | \
                {x.module for x in ast.walk(t) if isinstance(x, ast.ImportFrom) and x.module}
            if mods & {"lgauth", "db_target"}:
                users_of.append(os.path.relpath(p, os.path.dirname(PLAT)))
ok("no file outside tests/ (platform: tools/, security_testing/, deploy/, manage/...; database/) imports lgauth or "
   "db_target: what runs on a live server is never refused by the suite's port rule (preview-4: security_retest.py, "
   "tools/check_reports.py, tools/malpedia_check.py import lgauth)", not users_of, sorted(users_of))

for bad_port in ("27017", "27195", "27199"):
    r = subprocess.run([sys.executable, os.path.abspath(__file__)], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, MONGO_HOST="127.0.0.1", MONGO_PORT=bad_port, LG_TEST_SYSTEM="1"))
    ok(f"MONGO_PORT={bad_port}: this check stops with one STOP line before anything else, on a test system too",
       r.returncode == 3 and r.stdout.startswith(f"STOP: MONGO_PORT {bad_port} ") and len(r.stdout.splitlines()) == 1,
       (r.returncode, r.stdout[-300:]))
ok("the test systems' own ports (27018, 27190 to 27194) and no port set are not stopped",
   not any(never(x) for x in (NO_PORT, "27018", "27190", "27194")))

print("\n2. Its clean-up (RunRecords), run on a made-up data/ folder: what a run adds goes, nothing else")
WANT = {"_json_of", "_bytes_of", "_write_whole", "RunRecords", "RUN_NAMES", "_DATA"}
TAKE = WANT | {"_values", "SETTINGS_KEYS", "_settings_body", "_roles_back", "req", "SIGNED_OUT", "kept_post"}   # its helpers, taken
#                     when there (B11-2's rows below judge forget() by what it does; 2c runs its own kept_post and req)
nodes = [n for n in tree.body if (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in TAKE)
         or (isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id in TAKE for t in n.targets))]
found = {getattr(n, "name", None) or n.targets[0].id for n in nodes}
ok("security_retest.py has its clean-up of the run's records (RunRecords: snapshot at the start, forget() at the end)",
   WANT <= found and "_RUN.forget()" in src and "_RUN = RunRecords()" in src, sorted(WANT - found))
if WANT <= found:
    root = tempfile.mkdtemp(prefix="lg-retest-data-", dir=SCRATCH)
    data = os.path.join(root, "data")
    os.makedirs(data)

    def put(n, d, mode=0o600, raw=None):
        p = os.path.join(data, n)
        with open(p, "wb") as fh:
            fh.write(raw if raw is not None else json.dumps(d).encode())
        os.chmod(p, mode)

    def get(n):
        try:
            return json.load(open(os.path.join(data, n), encoding="utf-8"))
        except (OSError, ValueError):
            return None
    # before the run: an earlier run's leftovers (they stay), a person's own records (they stay), settings and roles
    put("invites.json", {"h-old": {"id": "e0e0e0e0", "by": "lg-selftest-admin", "used_by": "lg-selftest-inv"},
                         "h-person": {"id": "a1a1a1a1", "by": "made-up-admin"}})
    put("greetings.json", {"lg-selftest-admin": 1.0, "made-up-person": 2.0})
    put("tour_seen.json", {"lg-selftest-admin": {"pages": ["overview"], "never": False}, "made-up-person": {"pages": [], "never": True}})
    SET0 = b'{\n  "country": "GH",\n  "timezone": "UTC",\n  "networks": [],\n  "cidrs": [],\n  "updated_at": "2026-01-01T00:00:00Z"\n}'
    put("settings.json", None, mode=0o644, raw=SET0)
    ns = {"os": os, "json": json, "ROOT": root, "ADMIN": "lg-selftest-admin", "VIEWER": "lg-selftest-viewer",
          "urllib": urllib, "B": "http://stand-in.invalid", "OPS": {}}     # what its req() needs (2c: no network)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), RETEST, "exec"), ns)      # its own code, nothing else of it
    import contextlib

    def own_save(run, names, do, status=200):
        """One of the run's own posts as security_retest.py makes it (kept_post): do() is what the service does for it,
        status its answer. Round 4: before_save() for each file it keeps, then record_post() (judged by the answer);
        rounds 2-3: saving() around it, whatever the answer; before round 2: a bare post."""
        names = (names,) if isinstance(names, str) else tuple(names)
        mine = [n for n in names if n in run.before]
        if hasattr(run, "before_save"):
            for n in mine:
                run.before_save(n)
        if hasattr(run, "record_post"):
            def send(hold=None):                       # as req() sends it: stops held from right before the request
                if hold is not None:                   # (round 5; round 4's record_post held them itself)
                    hold.on()
                do()
                return status, {}, ""
            return run.record_post(mine, send)
        with contextlib.ExitStack() as held_:
            if hasattr(run, "saving"):
                for n in mine:
                    held_.enter_context(run.saving(n))
            do()
    run = ns["RunRecords"]()
    # the run: its accounts' records, its invite, a Settings save (a new updated_at), roles saved (the file made)
    inv = get("invites.json")
    inv["h-run"] = {"id": "b2b2b2b2", "by": "lg-selftest-admin", "used_by": "lg-selftest-inv"}
    inv["h-person-new"] = {"id": "c3c3c3c3", "by": "made-up-admin"}           # a person's, made meanwhile: stays
    put("invites.json", inv)
    put("greetings.json", dict(get("greetings.json"), **{"lg-selftest-viewer": 3.0, "lg-selftest-new": 4.0,
                                                         "made-up-other": 5.0}))
    put("tour_seen.json", dict(get("tour_seen.json"), **{"lg-selftest-viewer": {"pages": ["map"], "never": False}}))
    own_save(run, "settings.json",
             lambda: put("settings.json", None, mode=0o644, raw=SET0.replace(b"2026-01-01T00:00:00Z", b"2026-12-02T00:00:00Z")))
    own_save(run, "roles.json", lambda: put("roles.json", {"admin": ["view"], "auditor": ["view", "audit"]}))
    res = run.forget()
    ok("forget(): the run's invite, welcome and tour records counted (1, 2, 1)",
       (res.get("invites.json"), res.get("greetings.json"), res.get("tour_seen.json")) == (1, 2, 1), res)
    ok("...the run's invite is gone; the earlier run's and the persons' invites stay",
       set(get("invites.json") or {}) == {"h-old", "h-person", "h-person-new"}, sorted(get("invites.json") or {}))
    ok("...the run's welcome records are gone; the earlier run's and the persons' stay",
       get("greetings.json") == {"lg-selftest-admin": 1.0, "made-up-person": 2.0, "made-up-other": 5.0}, get("greetings.json"))
    ok("...the run's tour record is gone; the earlier run's and the person's stay",
       set(get("tour_seen.json") or {}) == {"lg-selftest-admin", "made-up-person"}, get("tour_seen.json"))
    ok("...settings.json byte for byte as before (its mode too), roles.json gone again (the run made it)",
       open(os.path.join(data, "settings.json"), "rb").read() == SET0
       and os.stat(os.path.join(data, "settings.json")).st_mode & 0o777 == 0o644
       and not os.path.exists(os.path.join(data, "roles.json")) and res.get("settings and roles as before") is True, res)
    ok("...every file it wrote is owner-only (600) and no temporary file is left",
       all(os.stat(os.path.join(data, n)).st_mode & 0o777 == 0o600 for n in ("invites.json", "greetings.json", "tour_seen.json"))
       and not [n for n in os.listdir(data) if n.endswith(".tmp")], os.listdir(data))
    # an administrator saves Settings (another country) while the run goes on: that save is left, never put back
    # (review 2026-12-15, B11-2); the run's own Settings save (only a new updated_at) is still put back
    run = ns["RunRecords"]()
    ADMIN_SAVE = SET0.replace(b'"GH"', b'"NG"').replace(b"2026-01-01T00:00:00Z", b"2026-12-03T00:00:00Z")
    put("settings.json", None, mode=0o644, raw=ADMIN_SAVE)
    own_save(run, "roles.json", lambda: put("roles.json", {"admin": ["view"], "auditor": ["view", "audit"]}))
    res = run.forget()
    ok("an administrator's Settings save made during the run is not overwritten by the clean-up (the file's bytes)",
       open(os.path.join(data, "settings.json"), "rb").read() == ADMIN_SAVE, open(os.path.join(data, "settings.json"), "rb").read()[:60])
    ok("...it is left as it is and said",
       open(os.path.join(data, "settings.json"), "rb").read() == ADMIN_SAVE
       and res.get("changed by someone else during the run, left as it is") == ["settings.json"]
       and res.get("settings and roles as before") is False, res)
    ok("...the run's own roles file still goes again", not os.path.exists(os.path.join(data, "roles.json")), res)
    # one file that cannot be written: named, and the others are still put back
    write_whole, invites = ns["_write_whole"], get("invites.json")
    for bad in ("invites.json", "settings.json"):
        run = ns["RunRecords"]()
        put("invites.json", dict(invites, **{"h-run": {"id": "b2b2b2b2", "by": "lg-selftest-admin"}}))
        own_save(run, "settings.json", lambda: put("settings.json", None, mode=0o644, raw=SET0))
        own_save(run, "roles.json", lambda: put("roles.json", {"admin": ["view"]}))

        def refused(n, *rest, bad=bad):
            if n == bad:
                raise PermissionError("made up")
            write_whole(n, *rest)
        ns["_write_whole"] = refused
        try:
            left = run.forget().get("left")
        except OSError as e:
            left = f"stopped: {e}"
        finally:
            ns["_write_whole"] = write_whole
        ok(f"data/{bad} cannot be written: it is named, the other files are still done", isinstance(left, list) and len(left) == 1
           and f"data/{bad}" in left[0] and ("h-run" in get("invites.json")) == (bad == "invites.json")
           and (ns["_bytes_of"]("settings.json") == ADMIN_SAVE) == (bad != "settings.json")
           and not os.path.exists(os.path.join(data, "roles.json")), left)
        put("invites.json", invites)
        put("settings.json", None, mode=0o644, raw=ADMIN_SAVE)

    # B11-2 round 2: the run's saves as the service really makes them (its own Settings.validate/save and Roles.save,
    # from this tree): a save fills in what the run did not send and sorts the lists, so the file's values change
    print("\n2b. The run's own saves through the service's real Settings and Roles code (this tree's settings.py, auth.py)")
    sys.path.insert(0, PLAT)
    import settings as settings_mod
    import timezones
    import auth
    SP, RP = os.path.join(data, "settings.json"), os.path.join(data, "roles.json")
    raw_of = ns["_bytes_of"]

    import address_blocks
    SNAMES = ("settings.json", "constituency_blocks.json")       # what an accepted Settings save writes
    CB = os.path.join(data, "constituency_blocks.json")

    def svc_settings_post(svc, body):
        """app.py api_settings_save, the lines that make and write the files (the start of work kept when not sent;
        the chosen blocks' networks beside settings.json). Those lines are checked to be in app.py below."""
        body = dict(body)
        for k in ("ops_start", "ops_missing"):
            body.setdefault(k, svc.data.get(k, ""))
        clean, errors = settings_mod.Settings.validate(body)
        if errors:
            raise ValueError(errors)
        svc.save(clean)
        address_blocks.remember(address_blocks.chosen_path(svc), clean["cidrs"], body.get("block_networks"))

    def run_body(svc, early):
        """What security_retest.py posts: every key a save writes, as the service has them now (_settings_body); the
        code before round 2 posted country, networks and cidrs as read once, at the start (early)."""
        return ns["_settings_body"](svc.public()) if "_settings_body" in ns else early

    def settings_case(raw_d, blocks=None):
        for n in ("settings.json", "roles.json", "constituency_blocks.json"):
            if os.path.exists(os.path.join(data, n)):
                os.unlink(os.path.join(data, n))
        put("settings.json", None, mode=0o640, raw=json.dumps(raw_d, indent=2).encode())
        if blocks is not None:                          # a chosen-blocks file as an earlier version or a person wrote it
            put("constituency_blocks.json", None, mode=0o600, raw=blocks)
        svc = settings_mod.Settings(SP)                 # the service, started before the run
        st = svc.public()
        return svc, ns["RunRecords"](), {k: st[k] for k in ("country", "networks", "cidrs")}

    # the lines svc_settings_post copies from app.py, and svc_roles_post from auth.py, are still there (round 4, N4)
    plat_src = {n: open(os.path.join(PLAT, n), encoding="utf-8").read() for n in ("app.py", "auth.py")}

    def body_of(n, fname):
        t = ast.parse(plat_src[n])
        f = next((x for x in ast.walk(t) if isinstance(x, ast.FunctionDef) and x.name == fname), None)
        return ast.get_source_segment(plat_src[n], f) if f else ""
    COPIED = {("app.py", "api_settings_save"): ('for k in ("ops_start", "ops_missing"):',
                                                'body.setdefault(k, settings.data.get(k, ""))',
                                                "clean, errors = Settings.validate(body, countries=set(_country_index()))",
                                                "settings.save(clean)",
                                                '_address_blocks.remember(_address_blocks.chosen_path(settings), clean["cidrs"], '
                                                'body.get("block_networks"))'),
              ("auth.py", "admin_roles"): ("new[r] = [p for p in ps if p in PERMS]", "roles.save(new)")}
    gone = [(n, f, line) for (n, f), lines in COPIED.items() for line in lines if line not in body_of(n, f)]
    ok("the service's lines these rows copy are still in app.py (api_settings_save) and auth.py (admin_roles)",
       not gone, gone)
    ok("the run's Settings body has every key a save writes (SETTINGS_KEYS == settings.SAVED_KEYS without updated_at)",
       set(ns.get("SETTINGS_KEYS", ())) == set(settings_mod.SAVED_KEYS) - {"updated_at"},
       (ns.get("SETTINGS_KEYS"), settings_mod.SAVED_KEYS))

    zc = next(((c, z) for c in ("GH", "NG", "US", "AU", "BR") for z in timezones.choices(c)
               if z != timezones.default_zone(c) and timezones.valid(c, z)), (None, None))
    ok("a country with a time zone that is not its usual one (the made-up installation below)", zc[0] is not None, zc)
    CASES = (("a time zone that is not the country's usual one",
              {"country": zc[0], "timezone": zc[1], "networks": ["64500"], "cidrs": [], "ops_start": "08:00",
               "ops_missing": "switch", "updated_at": "2026-01-01T00:00:00Z"}),
             ("a file saved before the start of work existed (no ops_start, no ops_missing)",
              {"country": zc[0], "timezone": timezones.default_zone(zc[0]), "networks": ["64500"], "cidrs": [],
               "updated_at": "2026-01-01T00:00:00Z"}),
             ("networks not in the order the save writes them (64501 before 64500)",
              {"country": zc[0], "timezone": timezones.default_zone(zc[0]), "networks": ["64501", "64500"], "cidrs": [],
               "ops_start": "", "ops_missing": "wait", "updated_at": "2026-01-01T00:00:00Z"}))
    for label, raw_d in CASES:
        svc, run, early = settings_case(raw_d)
        raw = raw_of("settings.json")
        changed = False
        for _ in range(2):                              # the run saves twice (Origin: null same-site, then same values)
            own_save(run, SNAMES, lambda svc=svc, early=early: svc_settings_post(svc, run_body(svc, early)))
            changed = changed or raw_of("settings.json") != raw
        res = run.forget()
        ok(f"the run's own Settings saves are put back byte for byte: {label}",
           changed and raw_of("settings.json") == raw and res.get("settings and roles as before") is True,
           (changed, res, (raw_of("settings.json") or b"")[:160]))
    # an administrator's save during the run (after the run's own): left as it is, and said
    svc, run, early = settings_case(CASES[0][1])
    for _ in range(2):
        own_save(run, SNAMES, lambda: svc_settings_post(svc, run_body(svc, early)))
    svc_settings_post(svc, dict(ns["_settings_body"](svc.public()) if "_settings_body" in ns else svc.public(),
                                ops_start="09:30"))
    admin_bytes = raw_of("settings.json")
    res = run.forget()
    ok("an administrator's Settings save after the run's own (the service's real save) is left as it is, and said",
       raw_of("settings.json") == admin_bytes and "settings.json" in res.get("changed by someone else during the run, left as it is", []),
       res)
    # an administrator's save BEFORE the run's own save: the run posts what the service has now, so the administrator's
    # network stays, and the file is left as it is at the end (SHOULD-2)
    svc, run, early = settings_case(CASES[2][1])
    svc_settings_post(svc, dict(svc.public(), networks=["64500", "64501", "64999"]))
    own_save(run, SNAMES, lambda: svc_settings_post(svc, run_body(svc, early)))
    res = run.forget()
    nets = json.loads(raw_of("settings.json") or b"{}").get("networks")
    ok("an administrator's Settings save made before the run's own keeps its values (64999 still there) and is left as it is",
       nets == ["64500", "64501", "64999"] and "settings.json" in res.get("changed by someone else during the run, left as it is", []),
       (nets, res))
    # round 4, S1: an administrator's Apply DURING one of the run's refused posts (the multi-megabyte upload, answered
    # 413): the service saved nothing for the run, so that save is someone else's and is left as it is
    svc, run, early = settings_case(CASES[0][1])
    own_save(run, SNAMES, lambda: svc_settings_post(svc, run_body(svc, early)))
    own_save(run, SNAMES, lambda: svc_settings_post(svc, dict(svc.public(), ops_start="09:30")), status=413)
    admin_bytes = raw_of("settings.json")
    res = run.forget()
    ok("an administrator's Settings save made during one of the run's refused posts (413) is left as it is, and said",
       raw_of("settings.json") == admin_bytes and "settings.json" in res.get("changed by someone else during the run, left as it is", []),
       (res, (raw_of("settings.json") or b"")[:120]))
    # round 4, N7: every accepted Settings save rewrites data/constituency_blocks.json (address_blocks.remember)
    WITH_CIDR = dict(CASES[2][1], networks=["64500"], cidrs=["10.0.0.0/24"])
    svc, run, early = settings_case(WITH_CIDR)
    own_save(run, SNAMES, lambda: svc_settings_post(svc, run_body(svc, early)))
    made = os.path.exists(CB)
    res = run.forget()
    ok("constituency_blocks.json made by the run's own Settings save goes again (it was not there before)",
       made and not os.path.exists(CB) and res.get("settings and roles as before") is True, (made, res))
    CB0 = b'{"10.0.0.0/24": "64500"}'                   # as a person or an earlier version wrote it (not indent=1)
    svc, run, early = settings_case(WITH_CIDR, blocks=CB0)
    own_save(run, SNAMES, lambda: svc_settings_post(svc, run_body(svc, early)))
    changed = raw_of("constituency_blocks.json") != CB0
    res = run.forget()
    ok("constituency_blocks.json rewritten by the run's own Settings save is put back byte for byte",
       changed and raw_of("constituency_blocks.json") == CB0 and res.get("settings and roles as before") is True,
       (changed, res))

    def svc_roles_post(roles, body):
        """auth.py admin_roles, the lines that make and write the file (Roles.save); checked to be there above."""
        roles.save({r: [p for p in ps if p in auth.PERMS] for r, ps in body.items()})

    def roles_case():
        for n in ("settings.json", "roles.json", "constituency_blocks.json"):
            if os.path.exists(os.path.join(data, n)):
                os.unlink(os.path.join(data, n))
        # a roles file as an older version or a person wrote it: admin without every permission, lists not sorted
        put("roles.json", None, mode=0o600, raw=json.dumps(
            {"admin": ["view", "users"], "analyst": ["view", "unmasked", "export", "malpedia"], "external": ["view"],
             "researcher": ["definitions", "networks"], "management": ["management"], "advisor": ["advisory"],
             "auditor": ["audit"], "night-shift": ["view", "export"]}, indent=1).encode())
        roles = auth.Roles(RP)                         # the service, started before the run
        return roles, ns["RunRecords"](), json.loads(json.dumps(roles.roles))

    def take_back(rl, now):
        return ns["_roles_back"](rl, now) if "_roles_back" in ns else rl

    roles, run, rl = roles_case()
    raw = raw_of("roles.json")
    own_save(run, "roles.json", lambda: svc_roles_post(roles, dict(roles.roles, auditor=["view", "audit"])))
    changed = raw_of("roles.json") != raw
    own_save(run, "roles.json", lambda: svc_roles_post(roles, take_back(rl, json.loads(json.dumps(roles.roles)))))
    res = run.forget()
    ok("the run's own roles saves (the service's real Roles.save rewrites the file) are put back byte for byte",
       changed and raw_of("roles.json") == raw and res.get("settings and roles as before") is True, (changed, res))
    # a stop (SIGTERM) right after the run's role save, before its take-back: the file is still the run's, put back
    roles, run, rl = roles_case()
    raw = raw_of("roles.json")

    def _stop(signum, _frame):
        raise SystemExit(128 + signum)                 # as security_retest.py's _stopped
    held = signal.signal(signal.SIGTERM, _stop)
    stopped = False
    try:
        own_save(run, "roles.json", lambda: (svc_roles_post(roles, dict(roles.roles, auditor=["view", "audit"])),
                                             os.kill(os.getpid(), signal.SIGTERM)))
    except SystemExit:
        stopped = True
    finally:
        signal.signal(signal.SIGTERM, held)
    res = run.forget()
    ok("a stop (SIGTERM) right after the run's role save, before its take-back: roles.json still put back byte for byte",
       stopped and raw_of("roles.json") == raw and res.get("settings and roles as before") is True, (stopped, res))
    # the take-back refused (a failed request): nothing written, the file is still the run's last save, put back
    roles, run, rl = roles_case()
    raw = raw_of("roles.json")
    own_save(run, "roles.json", lambda: svc_roles_post(roles, dict(roles.roles, auditor=["view", "audit"])))
    own_save(run, "roles.json", lambda: None, status=400)   # the take-back's request failed: the service wrote nothing
    res = run.forget()
    ok("a failed take-back after the run's role save: roles.json still put back byte for byte",
       raw_of("roles.json") == raw and res.get("settings and roles as before") is True, res)

    # round 5, S2 + N1: the retest's OWN kept_post and req (taken from its source), the service a stand-in for its _req
    # with the real Settings and Roles saves behind it; an administrator's save made between or during the run's posts
    print("\n2c. The retest's own kept_post and req, against a stand-in service (the real Settings and Roles saves)")
    have_kp = "kept_post" in ns and "req" in ns
    ok("security_retest.py's kept_post and req are taken from its source (the rows below run them)", have_kp,
       sorted({"kept_post", "req"} - set(ns)))
    OP = object()                                       # the run's administrator session (a stand-in)
    HJ = {"Content-Type": "application/json"}

    def stand_in(svc=None, roles=None, plan=()):
        """The service behind req(): a GET answers what it has; each POST does the next step of plan: "save" (the real
        save, 200), "save+stop" (saved, then a SIGTERM arrives), ("refuse", status, also) (nothing saved for the run;
        also(): someone else's save during that request), "stepup" (403: confirm first)."""
        plan, posts = list(plan), []

        def _req(op, path, data=None, headers=None, method=None, base=None):
            if (method or ("POST" if data is not None else "GET")).upper() == "GET":
                return 200, {}, json.dumps({"settings": svc.public()} if path == "/api/settings" else {"roles": roles.roles})
            posts.append(path)
            step = plan.pop(0) if plan else "save"
            if step == "stepup":
                return 403, {}, '{"error": "confirm it is you", "stepup": true}'
            if isinstance(step, tuple):
                if step[2] is not None:
                    step[2]()
                return step[1], {}, "{}"
            body = json.loads(data)
            if path == "/api/settings":
                svc_settings_post(svc, body)
            else:
                svc_roles_post(roles, body["roles"])
            if step == "save+stop":
                os.kill(os.getpid(), signal.SIGTERM)
            return 200, {}, "{}"
        ns["_req"] = _req
        return posts

    def kp(path, make):
        return ns["kept_post"](OP, path, make, HJ, OP)[0]

    def admin_apply(svc):
        return lambda: svc_settings_post(svc, dict(ns["_settings_body"](svc.public()), ops_start="09:30"))
    if have_kp:
        # S2: an administrator applies Settings after the run's accepted post and before its next, refused one; the
        # run then posts again (values read from the service: the administrator's) and is accepted
        svc, run, early = settings_case(CASES[0][1])
        ns["_RUN"] = run
        stand_in(svc=svc, plan=["save", ("refuse", 413, None), "save"])
        got = [kp("/api/settings", json.dumps)]
        admin_apply(svc)()
        got += [kp("/api/settings", json.dumps), kp("/api/settings", json.dumps)]
        res = run.forget()
        st = json.loads(raw_of("settings.json") or b"{}")
        ok("kept_post: an administrator's Settings save after the run's accepted post and before a refused one is left "
           "as it is (09:30 still there), and said",
           got == [200, 413, 200] and st.get("ops_start") == "09:30"
           and "settings.json" in res.get("changed by someone else during the run, left as it is", []),
           (got, st.get("ops_start"), res))
        # the 413 case: the administrator's Apply lands DURING the run's refused upload
        svc, run, early = settings_case(CASES[0][1])
        ns["_RUN"] = run
        stand_in(svc=svc, plan=["save", ("refuse", 413, admin_apply(svc))])
        got = [kp("/api/settings", json.dumps), kp("/api/settings", json.dumps)]
        admin_bytes = raw_of("settings.json")
        res = run.forget()
        ok("kept_post: an administrator's Settings save made during the run's refused post (413) is left as it is, "
           "and said", got == [200, 413] and raw_of("settings.json") == admin_bytes
           and "settings.json" in res.get("changed by someone else during the run, left as it is", []), (got, res))
        # its own posts only: put back byte for byte through the same path (the rows above are not just "never put back")
        svc, run, early = settings_case(CASES[0][1])
        raw = raw_of("settings.json")
        ns["_RUN"] = run
        stand_in(svc=svc, plan=["save", ("refuse", 413, None), "save"])
        got = [kp("/api/settings", json.dumps) for _ in range(3)]
        res = run.forget()
        ok("kept_post: the run's own Settings posts alone (200, 413, 200) are put back byte for byte",
           got == [200, 413, 200] and raw_of("settings.json") == raw and res.get("settings and roles as before") is True,
           (got, res))
        # a stop right after the service saved the run's role: req() holds it until the post is recorded
        roles, run, rl = roles_case()
        raw = raw_of("roles.json")
        ns["_RUN"] = run
        posts = stand_in(roles=roles, plan=["save+stop"])
        held = signal.signal(signal.SIGTERM, _stop)
        stopped = False
        try:
            kp("/api/admin/roles", lambda now: json.dumps({"roles": dict(now, auditor=["view", "audit"])}))
        except SystemExit:
            stopped = True
        finally:
            signal.signal(signal.SIGTERM, held)
        res = run.forget()
        ok("kept_post + req: a stop (SIGTERM) right after the service saved the run's role is held until the post is "
           "recorded: roles.json put back byte for byte", stopped and posts == ["/api/admin/roles"]
           and raw_of("roles.json") == raw and res.get("settings and roles as before") is True, (stopped, posts, res))
        # round 6, SHOULD-1: the roles post as the real service takes it (an every-time step-up: refused, confirmed,
        # sent again): a stop right after the service saved the SECOND request is held until the post is recorded
        roles, run, rl = roles_case()
        raw = raw_of("roles.json")
        ns["_RUN"] = run
        posts = stand_in(roles=roles, plan=["stepup", "save+stop"])
        ns["OPS"][id(OP)] = ("lg-selftest-admin", "stand-in")
        ns["_stepup"] = lambda op, method, path: ""      # confirmed at once (no stop in the wait)
        held = signal.signal(signal.SIGTERM, _stop)
        stopped = False
        try:
            kp("/api/admin/roles", lambda now: json.dumps({"roles": dict(now, auditor=["view", "audit"])}))
        except SystemExit:
            stopped = True
        finally:
            signal.signal(signal.SIGTERM, held)
            ns["OPS"].pop(id(OP), None)
        res = run.forget()
        ok("kept_post + req: after the step-up, a stop (SIGTERM) right after the service saved the run's role is held "
           "until the post is recorded: roles.json put back byte for byte",
           stopped and posts == ["/api/admin/roles", "/api/admin/roles"] and raw_of("roles.json") == raw
           and res.get("settings and roles as before") is True, (stopped, posts, res))
        # N1: a stop during the step-up wait (the refusal asking for it saved nothing) is acted on at once: the post
        # is never sent again; before round 5 the whole wait was held (up to 30 s), then the post went out anyway
        roles, run, rl = roles_case()
        raw = raw_of("roles.json")
        ns["_RUN"] = run
        posts = stand_in(roles=roles, plan=["stepup", "save"])
        ns["OPS"][id(OP)] = ("lg-selftest-admin", "stand-in")

        def stepup_wait(op, method, path):
            os.kill(os.getpid(), signal.SIGTERM)         # Ctrl-C or a supervisor's stop while waiting for the code
            time.sleep(0.3)
            return ""
        ns["_stepup"] = stepup_wait
        held = signal.signal(signal.SIGTERM, _stop)
        stopped = False
        try:
            kp("/api/admin/roles", lambda now: json.dumps({"roles": dict(now, auditor=["view", "audit"])}))
        except SystemExit:
            stopped = True
        finally:
            signal.signal(signal.SIGTERM, held)
            ns["OPS"].pop(id(OP), None)
        res = run.forget()
        ok("kept_post + req: a stop during the step-up wait is acted on at once (the post is not sent again), nothing "
           "of the run's is left", stopped and posts == ["/api/admin/roles"] and raw_of("roles.json") == raw
           and res.get("settings and roles as before") is True, (stopped, posts, res))

    # round 5, S1: every way of writing a POST to Settings or roles outside kept_post is found (req() posts whenever a
    # body is given; _req is the same request without the step-up; the path as a variable, f-string, with a query)
    ROUTES = ("/api/settings", "/api/admin/roles")
    TRANSPORT = ("kept_post", "req", "_req")             # the one way a post goes out, and the request itself

    def bare_posts(text):
        """Lines of req/_req calls (also as an attribute) outside kept_post whose path is (or may be) Settings or roles,
        with a query string or a trailing "/" too, and that POST: method POST (any case), or no method and a body.
        Round 6: a name is resolved in its own scope (the function or lambda around the call, then the ones around
        that, then the module); a parameter, and a name bound by with, except, import, global, nonlocal or unpacking,
        is not known; an f-string or "+" part that is not known is a wildcard. Round 7: a call with *args or **kwargs
        counts; a name bound to req or _req is req; nonlocal makes the name not known in every function around it."""
        t = ast.parse(text)
        parent = {id(ch): p for p in ast.walk(t) for ch in ast.iter_child_nodes(p)}
        SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        UNKNOWN, ANY = object(), "\x00"
        binds = {}                                       # id(scope) -> {name: [value nodes] or UNKNOWN}

        def scope_of(node):
            p = parent.get(id(node))
            while p is not None and not isinstance(p, SCOPES):
                p = parent.get(id(p))
            return t if p is None else p

        def bind(scope, name, value):
            d = binds.setdefault(id(scope), {})
            if value is UNKNOWN or d.get(name) is UNKNOWN:
                d[name] = UNKNOWN
            else:
                d.setdefault(name, []).append(value)

        def target(scope, x, value):
            if isinstance(x, ast.Name):
                bind(scope, x.id, value)
            elif isinstance(x, ast.Starred):
                target(scope, x.value, UNKNOWN)
            elif isinstance(x, (ast.Tuple, ast.List)):
                for e in x.elts:
                    target(scope, e, UNKNOWN)
        for n in ast.walk(t):
            s = scope_of(n)
            if isinstance(n, SCOPES):
                a = n.args
                for x in a.posonlyargs + a.args + a.kwonlyargs + [v for v in (a.vararg, a.kwarg) if v]:
                    bind(n, x.arg, UNKNOWN)
                if not isinstance(n, ast.Lambda):
                    bind(s, n.name, UNKNOWN)
            elif isinstance(n, ast.ClassDef):
                bind(s, n.name, UNKNOWN)
            elif isinstance(n, ast.Assign):
                for x in n.targets:
                    target(s, x, n.value)
            elif isinstance(n, ast.AnnAssign) and n.value is not None:
                target(s, n.target, n.value)
            elif isinstance(n, ast.AugAssign):
                target(s, n.target, UNKNOWN)
            elif isinstance(n, ast.NamedExpr):
                target(s, n.target, n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                for v in (n.iter.elts if isinstance(n.iter, (ast.Tuple, ast.List, ast.Set)) else [n.iter]):
                    target(s, n.target, v)
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for it in n.items:
                    if it.optional_vars is not None:
                        target(s, it.optional_vars, UNKNOWN)
            elif isinstance(n, ast.ExceptHandler) and n.name:
                bind(s, n.name, UNKNOWN)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                for al in n.names:
                    bind(s, (al.asname or al.name).split(".")[0], UNKNOWN)
            elif isinstance(n, (ast.Global, ast.Nonlocal)):
                for nm in n.names:
                    bind(s, nm, UNKNOWN)
                    bind(t, nm, UNKNOWN)
                    e = s                                # round 7, N1: nonlocal also in every function around it
                    while isinstance(n, ast.Nonlocal) and e is not t:
                        e = scope_of(e)
                        bind(e, nm, UNKNOWN)

        def lookup(name, node):
            s = scope_of(node)
            while True:
                d = binds.get(id(s), {})
                if name in d:
                    return d[name]
                if s is t:
                    return UNKNOWN
                s = scope_of(s)

        def texts(v, depth=0):
            """The strings v can be (ANY marks a part not known); None: not known at all (then taken as a match)."""
            if depth > 8:
                return None
            if isinstance(v, ast.Constant):
                return [v.value]
            if isinstance(v, ast.JoinedStr):
                outs = [""]
                for p in v.values:
                    if isinstance(p, ast.Constant):
                        parts = [str(p.value)]
                    else:
                        got = texts(p.value, depth + 1)
                        parts = [ANY] if got is None else [str(g) for g in got]
                    outs = [o + q for o in outs for q in parts][:256]
                return outs
            if isinstance(v, ast.IfExp):
                a, b = texts(v.body, depth + 1), texts(v.orelse, depth + 1)
                return None if a is None or b is None else a + b
            if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Add):
                a, b = texts(v.left, depth + 1), texts(v.right, depth + 1)
                return [f"{x}{y}" for x in (a or [ANY]) for y in (b or [ANY])][:256]
            if isinstance(v, ast.Name):
                vals = lookup(v.id, v)
                if vals is UNKNOWN:
                    return None
                out = []
                for w in vals:
                    got = texts(w, depth + 1)
                    if got is None:
                        return None
                    out += got
                return out
            return None

        def route(s):
            if not isinstance(s, str):
                return False
            p = s.split("?")[0].split("#")[0].strip().lower()
            if ANY not in p:
                p = p.rstrip("/")
                return any(p == r or p.endswith(r) for r in ROUTES)
            rx = ".*".join(re.escape(x) for x in p.split(ANY))
            return any(re.fullmatch(rx, r) or re.fullmatch(rx, r + "/") for r in ROUTES)

        def arg(c, i, kw):
            return next((k.value for k in c.keywords if k.arg == kw), c.args[i] if len(c.args) > i else None)

        def none(v):
            return v is None or (isinstance(v, ast.Constant) and v.value is None)

        def is_req(f, depth=0):
            """req / _req, also as an attribute, or a name bound to one of them (round 7, N1: r = req; r(...))."""
            if isinstance(f, ast.Attribute):
                return f.attr in ("req", "_req")
            if not isinstance(f, ast.Name) or depth > 8:
                return False
            if f.id in ("req", "_req"):
                return True
            vals = lookup(f.id, f)
            return vals is not UNKNOWN and any(is_req(v, depth + 1) for v in vals)
        inside = {id(x) for f in ast.walk(t) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and f.name in TRANSPORT for x in ast.walk(f)}
        out = []
        for c in ast.walk(t):
            if not isinstance(c, ast.Call) or id(c) in inside:
                continue
            if not is_req(c.func):
                continue
            # round 7, N1: *args or **kwargs: the path and method are not known, so it counts
            if any(isinstance(x, ast.Starred) for x in c.args) or any(k.arg is None for k in c.keywords):
                out.append(c.lineno)
                continue
            if none(arg(c, 1, "path")):
                continue
            paths = texts(arg(c, 1, "path"))
            if paths is not None and not any(route(p) for p in paths):
                continue
            m = arg(c, 4, "method")
            if not none(m):
                ms = texts(m)
                post = ms is None or any(isinstance(x, str) and (ANY in x or x.upper() == "POST") for x in ms)
            else:
                post = not none(arg(c, 2, "data"))
            if post:
                out.append(c.lineno)
        return sorted(set(out))
    PLANTED = {'s = req(aop,\n        "/api/settings",\n        body,\n        {"Content-Type": "application/json"},\n        "POST")\n': [1],
               'req(aop2, "/api/admin/roles", b, h, method="POST")\n': [1],
               'req(aop, "/api/settings", body, {"Content-Type": "application/json"})\n': [1],   # a body: req() POSTs
               '_req(aop, "/api/admin/roles", b, h, "POST")\n': [1],
               'req(aop, "/api/settings?x=1", body)\n': [1],
               'P = "/api/admin/roles"\nreq(aop, P, b, h, "POST")\n': [2],
               'req(aop, f"/api/admin/roles", b)\n': [1],
               'req(aop, f"/api/settings?u={u}", b, h)\n': [1],
               'req(aop, "/api/settings", b, h, "post")\n': [1],
               'req(aop, path="/api/settings", data=b)\n': [1],
               'req(aop, "/api/admin/roles/", b, h, "POST")\n': [1],
               'req(aop, "/api/" + "settings", b)\n': [1],
               'R.req(aop, "/api/settings", b)\n': [1],
               'def f(p):\n    return req(aop, p, b, h, "POST")\n': [2],              # a path not known: counted
               'for p in ("/api/clock", "/api/settings"):\n    req(aop, p, b)\n': [2],
               # round 6, SHOULD-2: names by scope, f-string parts resolved or wildcards
               'path = "/api/clock"\ndef post(op, path, b):\n    return req(op, path, b)\n': [3],   # a parameter
               'p = "/api/clock"\ndef g(paths):\n    for p in paths:\n        req(aop, p, b)\n': [4],  # a loop value
               'w = "settings"\nreq(aop, f"/api/{w}", b)\n': [2],
               'req(aop, f"/api/{w}", b)\n': [1],                                                  # w not known
               'm = "GET"\ndef f(m):\n    req(aop, "/api/settings", b, h, m)\n': [3],              # a method parameter
               'with open(x) as p:\n    req(aop, p, b)\n': [2],
               'p = "/api/clock"\ndef g():\n    global p\n    req(aop, p, b)\n': [4],
               # round 7, N1: *args, **kwargs, an alias of req, a nonlocal rebinding
               'a = (aop, "/api/settings", b)\nreq(*a)\n': [2],
               'kw = {"path": "/api/settings", "data": b}\nreq(aop, **kw)\n': [2],
               'r = req\nr(aop, "/api/settings", b)\n': [2],
               'r = req\nr2 = r\nr2(aop, "/api/admin/roles", b, h, "POST")\n': [3],
               'def outer():\n    p = "/api/clock"\n    def inner():\n        nonlocal p\n        p = "/api/settings"\n'
               '    inner()\n    req(aop, p, b)\n': [7],
               'r = print\nr(aop, "/api/settings", b)\n': [],
               'w = "clock"\nreq(aop, f"/api/{w}", b)\n': [],
               'def g():\n    p = "/api/clock"\n    req(aop, p, b)\n': [],
               'kept_post(aop, "/api/settings", as_now, h, aop)\n': [],
               'req(aop, "/api/settings")\n': [],
               'req(aop, "/api/settings", None, h)\n': [],
               'req(aop, "/api/settings", method="GET")\n': [],
               'req(aop, "/api/admin/users/change", b, h, "POST")\n': [],
               'req(aop, f"/api/admin/sessions/{i}/end", b"{}", h, "POST")\n': []}
    pgot = {k: bare_posts(k) for k in PLANTED}
    ok(f"planted ({len(PLANTED)}): a bare POST is caught however written (over several lines, method= or lower case, a "
       "body and no method, _req, a query string, a trailing /, a variable, an f-string, a + b, an unknown path; a "
       "parameter, loop value, with, global or nonlocal name shadowing a constant; an f-string part known or not; "
       "*args, **kwargs, an alias of req); kept_post, a GET, no body, other routes, another function and a local "
       "constant are not", pgot == PLANTED,
       [(k[:48], v, PLANTED[k]) for k, v in pgot.items() if v != PLANTED[k]])
    bare = bare_posts(src)
    ok("every POST to Settings and roles in the retest goes through kept_post (values read right before, the run's own "
       "bytes recorded)", "def kept_post(" in src and not bare and src.count('kept_post(') >= 16, bare[:12])

    # round 5, N3: the take-back's row looks at its answer (read as Python reads it, not a text search)
    def takeback_checked(text):
        for c in ast.walk(ast.parse(text)):
            if (isinstance(c, ast.Call) and isinstance(c.func, ast.Name) and c.func.id == "ok" and len(c.args) >= 2
                    and isinstance(c.args[0], ast.Constant) and "takes the role back" in str(c.args[0].value)):
                k = c.args[1]
                return (isinstance(k, ast.Compare) and len(k.ops) == 1 and isinstance(k.ops[0], ast.Eq)
                        and {type(k.left), type(k.comparators[0])} == {ast.Name, ast.Constant}
                        and {getattr(k.left, "id", None), getattr(k.comparators[0], "id", None)} >= {"s"}
                        and 200 in (getattr(k.left, "value", None), getattr(k.comparators[0], "value", None)))
        return False
    TB = {'ok("...and takes the role back (the roles as they were)", s == 200, str(s))\n': True,
          'ok("...and takes the role back (the roles as they were)", True)\n': False,
          'ok("...and takes the role back (the roles as they were)", s in (200, 400), str(s))\n': False,
          'ok("...and takes the role back (the roles as they were)", x == 200)\n': False}
    tgot = {k: takeback_checked(k) for k in TB}
    ok(f"planted ({len(TB)}): the take-back row's condition must be s == 200 (True, another name, any answer: caught)",
       tgot == TB, [(k[:70], v) for k, v in tgot.items() if v != TB[k]])
    ok("...and the take-back of its role is a checked row (its answer compared: s == 200), taken back from the roles "
       "as they are now", "_roles_back(rl, now)" in src and takeback_checked(src))

    # B26-6, B26-5c and the same in the retest: no temporary folder or name left behind
    def called(c):                                   # tempfile.mkdtemp(...) and, imported by name, mkdtemp(...)
        return c.func.attr if isinstance(c.func, ast.Attribute) else c.func.id if isinstance(c.func, ast.Name) else ""
    tmp_calls = [c.lineno for c in ast.walk(tree) if isinstance(c, ast.Call) and called(c) in ("mkdtemp", "mktemp")]
    ok("security_retest.py leaves no temporary folder behind (no tempfile.mkdtemp or mktemp; a TemporaryDirectory "
       "removes its own)", not tmp_calls, tmp_calls)
    me = ast.parse(open(os.path.abspath(__file__), encoding="utf-8").read())
    loose = [c.lineno for c in ast.walk(me) if isinstance(c, ast.Call)
             and (called(c) == "mktemp" or (called(c) == "mkdtemp" and not any(k.arg == "dir" for k in c.keywords)))]
    TMPP = {'import tempfile\nd = tempfile.mkdtemp()\n': [2], 'from tempfile import mkdtemp\nd = mkdtemp()\n': [2],
            'from tempfile import mktemp\nn = mktemp()\n': [2], 'with tempfile.TemporaryDirectory() as d:\n    pass\n': []}
    tpgot = {k: [c.lineno for c in ast.walk(ast.parse(k)) if isinstance(c, ast.Call) and called(c) in ("mkdtemp", "mktemp")]
             for k in TMPP}
    ok(f"planted ({len(TMPP)}): mkdtemp and mktemp are seen as tempfile.x() and by name (from tempfile import ...)",
       tpgot == TMPP, tpgot)
    ok("this check makes every temporary folder inside its one private folder, removed at its end (no mktemp name)",
       len(loose) == 1 and any(isinstance(f, ast.FunctionDef) and f.name == "_remove_scratch"         # registered to
                               and any(ast.unparse(d) == "atexit.register" for d in f.decorator_list)  # run at the end
                               for f in me.body), loose)
    shutil.rmtree(root, ignore_errors=True)

print("\n3. It refuses to run unless told: LG_LIVE_RETEST=1 or --live, checked before anything is read or asked")
gate = tempfile.mkdtemp(prefix="lg-retest-gate-", dir=SCRATCH)      # a made-up platform copy: the retest, a stand-in auth, data/, .env
gplat = os.path.join(gate, "platform")
os.makedirs(os.path.join(gplat, "security_testing"))
os.makedirs(os.path.join(gplat, "data", "tls"))
gtarget = os.path.join(gplat, "security_testing", "security_retest.py")
with open(RETEST, encoding="utf-8") as fh, open(gtarget, "w", encoding="utf-8") as out:
    out.write(fh.read())
with open(os.path.join(gplat, "auth.py"), "w", encoding="utf-8") as fh:       # reached only past the switch
    fh.write("print('STAND-IN AUTH REACHED', flush=True)\nraise SystemExit(0)\n")
for n, body in ((".env", "LG_PORT=1\n"), (os.path.join("data", "automation.key"), "made-up\n"),
                (os.path.join("data", "tls", "cert.pem"), "made-up\n")):
    with open(os.path.join(gplat, n), "w", encoding="utf-8") as fh:
        fh.write(body)
gsite = os.path.join(gate, "site")                     # the stand-in opener: an audit hook that records every contact
os.makedirs(gsite)
GLOG = os.path.join(gate, "contacts.log")
with open(os.path.join(gsite, "sitecustomize.py"), "w", encoding="utf-8") as fh:
    fh.write(f"""import os, sys
_fd = os.open({GLOG!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
_plat, _self = {gplat!r} + os.sep, {gtarget!r}
def _hook(ev, args):
    if ev in ('socket.connect', 'socket.getaddrinfo', 'socket.sendto', 'urllib.Request', 'http.client.connect'):
        os.write(_fd, (ev + ' ' + repr(args)[:200] + '\\n').encode())
    elif ev == 'open' and args and isinstance(args[0], str):
        p = os.path.abspath(args[0])
        if p.startswith(_plat) and p != _self:
            os.write(_fd, ('open ' + p + '\\n').encode())
sys.addaudithook(_hook)
""")
lsock = socket.socket()                                # the stand-in listener: the retest's port; counts connections
lsock.bind(("127.0.0.1", 0))
lsock.listen(8)
lsock.settimeout(0.3)
LPORT = lsock.getsockname()[1]


def gate_run(extra_env, args):
    open(GLOG, "w").close()
    genv = {k: v for k, v in os.environ.items() if k not in ("LG_LIVE_RETEST", "LG_BASE", "PYTHONPATH")}
    genv.update(PYTHONPATH=gsite, LG_PORT=str(LPORT), PYTHONDONTWRITEBYTECODE="1", MONGO_HOST="127.0.0.1", MONGO_PORT="1")
    genv.update(extra_env)
    r = subprocess.run([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", gtarget] + args,
                       cwd=gplat, env=genv, capture_output=True, text=True, timeout=120)
    conns = 0
    while True:
        try:
            c, _ = lsock.accept()
            c.close()
            conns += 1
        except (socket.timeout, OSError):
            break
    contacts = [ln for ln in open(GLOG, encoding="utf-8").read().splitlines() if ln.strip()]
    return r.returncode, (r.stdout + r.stderr).strip(), contacts, conns


try:
    rc, out, contacts, conns = gate_run({}, [])
    ok("without the switch: it exits non-zero", rc != 0, (rc, out[-300:]))
    ok("...with one line that names LG_LIVE_RETEST (and --live)", len(out.splitlines()) == 1 and out.startswith("REFUSED:")
       and "LG_LIVE_RETEST=1" in out and "--live" in out, out[-400:])
    ok("...and makes zero contacts: no request, no connection to its port, no file of the installation read "
       "(the stand-in auth, .env, data/ untouched)", not contacts and conns == 0 and "STAND-IN AUTH REACHED" not in out,
       (contacts[:6], conns))
    rc, out, contacts, conns = gate_run({"LG_LIVE_RETEST": "0"}, [])
    ok("LG_LIVE_RETEST=0 (or any value but 1) is not the switch: refused, zero contacts",
       rc != 0 and out.startswith("REFUSED:") and not contacts and conns == 0, (rc, out[-200:], contacts[:4], conns))
    rc, out, contacts, conns = gate_run({}, ["--lively"])
    ok("an argument that only looks like it (--lively) is not the switch: refused", rc != 0 and out.startswith("REFUSED:"),
       (rc, out[-200:]))
    rc, out, contacts, conns = gate_run({"LG_LIVE_RETEST": "1"}, [])
    ok("with LG_LIVE_RETEST=1: it proceeds past the switch (it reached its imports: the stand-in auth)",
       "STAND-IN AUTH REACHED" in out and "REFUSED" not in out, (rc, out[-300:]))
    rc, out, contacts, conns = gate_run({}, ["--live"])
    ok("with --live: it proceeds past the switch (it reached its imports: the stand-in auth)",
       "STAND-IN AUTH REACHED" in out and "REFUSED" not in out, (rc, out[-300:]))
finally:
    lsock.close()
    shutil.rmtree(gate, ignore_errors=True)
gsrc = src.split('"""', 2)[-1] if src.count('"""') >= 2 else src          # after the docstring
first = next((ln for ln in gsrc.splitlines() if ln.strip() and not ln.lstrip().startswith("#")), "")
gate_at = gsrc.find("LG_LIVE_RETEST")
ok("in the source, the switch is checked before any other import, port, key or file reading or request",
   first.startswith("import os as") and 0 <= gate_at < min([i for i in (gsrc.find("import html"), gsrc.find("_service_port"),
                                                                          gsrc.find("urllib.request.urlopen"), gsrc.find("open("))
                                                                if i >= 0] or [len(gsrc)]),
   (first, gate_at))

print("\n4. A run against a throwaway service")
WHOLE_S = 2400          # a whole run with a database: much of it is waiting for the next 30-second sign-in code
EARLY_S = 480           # without one: until its first save of Settings, then it is stopped
CLEAN_S = 120           # its clean-up after a stop: 10 s for the service, 30 s for the accounts' lock, and room


def no_database():
    """Why the run gets no database, "" when it gets one of its own."""
    if DB_PORT == NO_PORT:
        return "MONGO_PORT is not set in the environment"
    if DB_HOST != "127.0.0.1":
        return "MONGO_HOST is not 127.0.0.1"
    if not os.environ.get("LG_MONGO_ADMIN_FILE", "").strip():
        return "LG_MONGO_ADMIN_FILE names no account that may make a database"
    if os.environ.get("LG_THROWAWAY_MONGO", "") not in ("", f"{DB_HOST}:{DB_PORT}"):
        return "LG_THROWAWAY_MONGO names another server than MONGO_HOST and MONGO_PORT"
    return ""


def new_database():
    """(client, name, the service's settings) of a database that is not there yet. Nothing is written here."""
    import secrets
    import _throwaway_mongo
    os.environ["LG_THROWAWAY_MONGO"] = f"{DB_HOST}:{DB_PORT}"      # the address its client uses, by its own port rule
    name = _throwaway_mongo.db_name("lg_retest_records_", secrets.token_hex(4))
    client = _throwaway_mongo.client(DB_HOST, DB_PORT, name=name)
    if name in client.list_database_names():
        raise _throwaway_mongo.ThrowawayRefused(f"the database {name} is there already: it is not this run's")
    account = _throwaway_mongo._creds()
    return client, name, {"MONGO_HOST": DB_HOST, "MONGO_PORT": DB_PORT, "MONGO_DB": name, "MONGO_USER": account["username"],
                          "MONGO_PASSWORD": account["password"], "MONGO_AUTH_SOURCE": account["authSource"]}


def run_retest(target, cwd, env, saved, whole):
    """(exit code, output, whether it saved Settings). whole: until its end, at most WHOLE_S; else stopped (SIGTERM) once
    saved() says so, at most EARLY_S. Its output goes to a file, so it never waits for a reader."""
    with private("retest.out") as fh:
        p = subprocess.Popen([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", target], cwd=cwd,
                             env=env, stdout=fh, stderr=subprocess.STDOUT)
    try:
        until, did = time.monotonic() + (WHOLE_S if whole else EARLY_S), False
        while p.poll() is None and time.monotonic() < until and (whole or not did):
            time.sleep(1)
            did = did or saved()
        if p.poll() is None:
            p.send_signal(signal.SIGTERM)
        try:
            p.wait(CLEAN_S)
        except subprocess.TimeoutExpired:
            print(f"  (it did not end within {CLEAN_S} s of the stop: killed)")
    finally:                                       # also when this check itself is stopped
        if p.poll() is None:
            p.kill()
            p.wait()
    with open(os.path.join(SCRATCH, "retest.out"), encoding="utf-8", errors="replace") as fh:
        return p.returncode, fh.read(), did



def service_errors(text):
    """(its lines by kind, its tracebacks by the error they end in, its answers of 500 and more by route) of what the
    service wrote to its error file: a request's line by its answer (2xx to 5xx), else by its level, else "other"."""
    kinds, tracebacks, failed, inside = Counter(), Counter(), Counter(), False
    for ln in re.sub(r"\x1b\[[0-9;]*m", "", text).splitlines():
        asked = re.search(r'"([A-Z]+) ([^\s?"]+)[^"]*" (\d)(\d\d) ', ln)
        if ln.startswith("Traceback (most recent call last)"):
            inside = True
        elif inside:                                   # its frames are set in; the first line that is not names the error
            if ln[:1] not in ("", " "):
                tracebacks[ln.split(":")[0]] += 1
                inside = False
        elif asked:
            kinds[asked[3] + "xx"] += 1
            if asked[3] == "5":
                failed[f"{asked[1]} {asked[2]} {asked[3]}{asked[4]}"] += 1
        elif ln.strip():
            level = re.search(r"\b(DEBUG|INFO|WARNING|ERROR|CRITICAL)\b", ln)
            kinds[level[1] if level else "other"] += 1
    if inside:
        tracebacks["cut off"] += 1
    return kinds, tracebacks, failed


SAID = """[2026-12-20 10:00:00,000] WARNING in security: Access mode local
127.0.0.1 - - [20/Dec/2026 10:00:01] "GET /api/clock?a=1 HTTP/1.1" 200 -
127.0.0.1 - - [20/Dec/2026 10:00:01] "\x1b[31m\x1b[1mGET /api/none HTTP/1.1\x1b[0m" 404 -
127.0.0.1 - - [20/Dec/2026 10:00:02] "\x1b[35m\x1b[1mPOST /api/day HTTP/1.1\x1b[0m" 503 -
[2026-12-20 10:00:03,000] ERROR in app: Exception on /api/day [GET]
Traceback (most recent call last):
  File "app.py", line 1, in day
    made_up()
ValueError: a made-up error
127.0.0.1 - - [20/Dec/2026 10:00:03] "\x1b[35m\x1b[1mGET /api/day HTTP/1.1\x1b[0m" 500 -
a line of its own
"""
ok("what the service writes to its error file is counted by kind, its answers of 500 and more apart (made-up lines)", service_errors(SAID) == (
    {"WARNING": 1, "2xx": 1, "4xx": 1, "5xx": 2, "ERROR": 1, "other": 1}, {"ValueError": 1}, {"POST /api/day 503": 1, "GET /api/day 500": 1}), service_errors(SAID))
ok("...a traceback at its end is counted too, and a file without one has none", service_errors(SAID + "Traceback (most recent call last):\n  File")[1]["cut off"] == 1
   and not service_errors("a line\n")[1], service_errors("a line\n"))

ok("a stop (SIGTERM, SIGHUP) ends this check through sys.exit, so the service below is stopped and its folder removed "
   "(its handler is set)", all(signal.getsignal(x) is _exit_on_stop for x in (signal.SIGTERM, signal.SIGHUP)),
   [signal.getsignal(x) for x in (signal.SIGTERM, signal.SIGHUP)])
port = socket.socket()
port.bind(("127.0.0.1", 0))
PORT = port.getsockname()[1]
port.close()
READY = os.path.join(SCRATCH, "ready")            # inside the private folder (was tempfile.mktemp: B26-6)
SERVE = f"""
import os, sys
sys.path.insert(0, {HERE!r})
import lg_inproc
plat = lg_inproc.platform_copy('lg-retest-records')
os.makedirs(os.path.join(plat, 'security_testing'), exist_ok=True)
import app as A
import auth
from werkzeug.serving import make_server
users, sessions = A.AUTH['users'], A.AUTH['sessions']
for name in {{s['user'] for s in sessions.s.values()}}:      # what the copied data/ held of an earlier run
    if name.startswith(auth.TEST_PREFIX):
        sessions.end_user(name)
person = auth.CHECK_PREFIX + 'retest-person'                # another person, signed in during the whole run
with users.lock:
    users.all()
    users.data.setdefault('users', {{}})[person] = dict(hash='x', role='analyst', status='active', created=1)
    users.save()
sessions.create(person, '192.0.2.10', 'lg-check-retest-records', persist=True)
srv = make_server('127.0.0.1', {PORT}, A.app, threaded=True)
open({READY!r}, 'w').write(plat)
srv.serve_forever()
"""
env = dict(os.environ, MONGO_HOST="127.0.0.1", MONGO_PORT=NO_PORT, LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0",
           ACCESS_MODE="local", PYTHONDONTWRITEBYTECODE="1", TMPDIR=SCRATCH)   # its platform copy lands in SCRATCH
for k in ("LG_PORT", "LG_BASE", "SIGNIN_CHECK", "VIEWER_NETWORKS", "LG_MONGO_ADMIN_FILE", "LG_THROWAWAY_MONGO"):
    env.pop(k, None)
ERRORS = os.path.join(SCRATCH, "service.err")
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass
own, srv, without = None, None, no_database()
if not without:
    try:
        own = new_database()
    except Exception as e:  # noqa: BLE001  (asked for and not possible: a failure, never a run without it that passes)
        without = f"{type(e).__name__}: {e}"
        ok("the run gets a database of its own", False, without)
try:
    if own:
        r = subprocess.run([sys.executable, os.path.join(HERE, "ci_seed.py")], capture_output=True, text=True, timeout=600,
                           env=dict(os.environ, MONGO_DB=own[1], LG_CI_SEED="1"))
        ok(f"the run gets a database of its own ({own[1]}), new, with made-up reports", r.returncode == 0,
           (r.returncode, (r.stdout + r.stderr)[-400:]))
        env.update(own[2])
    else:
        NOT_HERE.append(f"the whole run with a database: {without}")
        print(f"  NOT RUN: the whole run with a database: {without}. The run below is stopped after its save of Settings; "
              "its clean-up is checked all the same")
    with private("service.err") as fh:
        srv = subprocess.Popen([sys.executable, "-c", SERVE], env=env, stdout=subprocess.DEVNULL, stderr=fh)
    copy = None
    for _ in range(600):
        if os.path.exists(READY):
            copy = open(READY).read().strip()
            break
        if srv.poll() is not None:
            break
        time.sleep(0.5)
    ok("the throwaway service started (a temporary copy of the platform)", bool(copy),
       (srv.poll(), open(ERRORS, encoding="utf-8", errors="replace").read()[-600:]))
    ok("the service's errors go to a file of its own (mode 600), never to a pipe nobody reads",
       srv.stderr is None and os.stat(ERRORS).st_mode & 0o777 == 0o600, oct(os.stat(ERRORS).st_mode))
    if copy:
        data = os.path.join(copy, "data")
        os.makedirs(data, exist_ok=True)

        def jload(n):
            try:
                return json.load(open(os.path.join(data, n), encoding="utf-8"))
            except (OSError, ValueError):
                return {}

        def jsave(n, d):
            with open(os.path.join(data, n), "w", encoding="utf-8") as fh:
                json.dump(d, fh)
            os.chmod(os.path.join(data, n), 0o600)
        # the copy's data/ is a copy of this tree's data/, which may already hold lg-selftest-* records (2026-12-02, the
        # staging run: lg-selftest-analyst, -external, -peace-admin, names the retest never makes, so not this run's):
        # taken out of the THROWAWAY copy first, so the only earlier-run records are the ones planted below and every
        # lg-selftest-* record found after the run is either planted or this run's
        _pre = 0
        for _n in ("invites.json", "greetings.json", "tour_seen.json"):
            _d = jload(_n)
            _keep = {k: v for k, v in _d.items() if not str(k).startswith("lg-selftest-")
                     and not (isinstance(v, dict) and str(v.get("by", "")).startswith("lg-selftest-"))}
            _pre += len(_d) - len(_keep)
            if len(_keep) != len(_d):
                jsave(_n, _keep)
        print(f"  (the copied data/ held {_pre} lg-selftest-* record(s) before the run; taken out of the throwaway copy)")
        # an earlier run's leftovers: an invite made by lg-selftest-admin, its welcome and tour records
        inv = jload("invites.json")
        # days old, not 1970: invites.py forgets a used link after 90 days, when the next one is made
        t0 = time.time()
        earlier_inv = {"id": "e0e0e0e0", "role": "analyst", "name": "an earlier run", "by": "lg-selftest-admin",
                       "at": t0 - 2 * 86400, "expires": t0 - 86400, "used_at": t0 - 1.5 * 86400, "used_by": "lg-selftest-inv"}
        inv["made-up-earlier-run-invite"] = earlier_inv
        jsave("invites.json", inv)
        gr = jload("greetings.json")
        gr["lg-selftest-admin"] = 1.0
        jsave("greetings.json", gr)
        tr = jload("tour_seen.json")
        tr["lg-selftest-admin"] = {"pages": ["overview"], "never": False}
        jsave("tour_seen.json", tr)
        before = {n: (open(os.path.join(data, n), "rb").read() if os.path.exists(os.path.join(data, n)) else None)
                  for n in ("settings.json", "roles.json", "constituency_blocks.json")}
        persons = [k for k, v in jload("sessions.json").items() if v["user"].endswith("retest-person")]
        # the retest from the copy (its ROOT is the copy: its data/ is the service's)
        target = os.path.join(copy, "security_testing", "security_retest.py")
        if os.path.islink(os.path.join(copy, "security_testing")):
            os.unlink(os.path.join(copy, "security_testing"))
            os.makedirs(os.path.join(copy, "security_testing"))
        with open(RETEST, encoding="utf-8") as fh, open(target, "w", encoding="utf-8") as out:
            out.write(fh.read())
        renv = dict({k: v for k, v in env.items() if k not in ("MONGO_USER", "MONGO_PASSWORD")},    # the service's alone
                    LG_PORT=str(PORT), LG_RETEST_NO_RESTART="1", LG_LIVE_RETEST="1")   # on purpose: a throwaway service

        def saved():
            try:
                with open(os.path.join(data, "settings.json"), "rb") as fh:
                    return fh.read() != before["settings.json"]
            except OSError:
                return False
        rc, out, did = run_retest(target, copy, renv, saved, bool(own))
        bad = [ln for ln in out.splitlines() if "FAIL" in ln or "STOPPED" in ln or "Traceback" in ln][:15]
        print("  (the retest's own failed lines, if any, and its last lines:)\n    "
              + "\n    ".join(bad + out.strip().splitlines()[-4:]))
        if own:
            ok("the whole run with a database came to its own end: every check passed, none was left out",
               rc == 0 and "ALL PASSED" in out, (rc, bad, out.strip().splitlines()[-1:]))
        inv2, gr2, tr2 = jload("invites.json"), jload("greetings.json"), jload("tour_seen.json")
        mine_inv = [k for k, v in inv2.items() if isinstance(v, dict) and str(v.get("by", "")).startswith("lg-selftest-")
                    and k != "made-up-earlier-run-invite"]
        ok("its clean-up ran at the end, also on a STOPPED run (it printed \"this run's records removed\")",
           "this run's records removed:" in out, out.strip().splitlines()[-3:])
        ok("no sign-up link this run made remains", not mine_inv, mine_inv)
        kept = jload("sessions.json")                 # as the service wrote it: asking its page would end some itself
        ended = re.search(r"temporary accounts' sessions ended: (\d+)", out)
        ok("this run's accounts had sessions, and none remains", ended and int(ended[1]) > 0
           and not [v for v in kept.values() if v["user"].startswith("lg-selftest-")],
           (ended and ended[0], sorted({v["user"] for v in kept.values()})))
        ok("another person's session stays", len(persons) == 1 and persons[0] in kept, (len(persons), len(kept)))
        ok("no welcome record of this run's accounts remains (but the earlier run's)",
           [k for k in gr2 if k.startswith("lg-selftest-")] == ["lg-selftest-admin"] and gr2.get("lg-selftest-admin") == 1.0,
           sorted(k for k in gr2 if k.startswith("lg-selftest-")))
        ok("no tour record of this run's accounts remains (but the earlier run's)",
           [k for k in tr2 if k.startswith("lg-selftest-")] == ["lg-selftest-admin"]
           and tr2.get("lg-selftest-admin") == {"pages": ["overview"], "never": False},
           sorted(k for k in tr2 if k.startswith("lg-selftest-")))
        ok("the earlier run's invite is left as it was", inv2.get("made-up-earlier-run-invite") == earlier_inv, inv2.get("made-up-earlier-run-invite"))
        for n, raw in before.items():
            now = open(os.path.join(data, n), "rb").read() if os.path.exists(os.path.join(data, n)) else None
            ok(f"{n} byte for byte as before the run", now == raw, (len(raw or b""), len(now or b"")))
        why = []
        if not did:                                                          # what the service said (its audit log)
            try:
                for ln in open(os.path.join(data, "audit.log"), encoding="utf-8").read().splitlines()[-40:]:
                    try:
                        e = json.loads(ln)
                    except ValueError:
                        continue
                    if any(w in str(e.get("event", "")) for w in ("fail", "refus", "denied", "block", "lock")):
                        why.append(f"{e.get('event')}: {str(e.get('detail', ''))[:120]}")
            except OSError:
                pass
        if did:
            print("  (the run saved Settings: the files above were put back after it)")
        else:                    # the putting back itself is proved in part 2; said, so a reader knows how far it got
            print("  (note: the run stopped before its save of Settings here; part 2 proves the putting back. "
                  "The service said: " + "; ".join(why[-6:]) + ")")
finally:
    if srv:
        srv.terminate()
        try:
            srv.wait(20)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()
        with open(ERRORS, encoding="utf-8", errors="replace") as fh:
            kinds, tracebacks, failed = service_errors(fh.read())
        listed = lambda c: ", ".join(f"{k} {n:,}" for k, n in sorted(c.items())) or "none"  # noqa: E731
        print(f"  (the service's error file, lines by kind: {listed(kinds)}; its answers of 500 and more: {listed(failed)})")
        ok("the service wrote no traceback", not tracebacks, listed(tracebacks))
    try:
        os.remove(READY)
    except OSError:
        pass
    if own:                                        # after the service: nothing writes into it any more
        own[0].drop_database(own[1])
        ok(f"the run's own database {own[1]} is removed again", own[1] not in own[0].list_database_names())
        own[0].close()
print(f"\n{checks - len(fails)} of {checks} retest record checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
