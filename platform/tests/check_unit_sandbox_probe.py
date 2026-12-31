#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The units' sandbox, tried on REAL system units. As root on a maintainer's test machine with a system systemd (the
release run's test machine, as root, LG_PROBE_USER=csirt): a throwaway copy of the release (platform/ and
database/) in that user's home, its web service, unusual-activity and connectors workers, update helper and daily backup installed
into /etc/systemd/system with deploy/service_unit.py install --all (over minimal older unit files, as an update
does), started, and then looked at:
- each unit's own sandbox self-check (data/sandbox_selfcheck.json, sandbox_selfcheck.py): every item refused;
- inside the running web service (its own mount namespace, as its user) and inside transient units with each installed
  unit's [Service] lines: ~/.ssh, ~/.gnupg, ~/.config, ~/.netrc, ~/.git-credentials, ~/.gitconfig and a file made in the
  home just now cannot be read, the home shows nothing but what is bound in; in the pipeline's folder nothing but
  shared/ (.env, env_backups/, secrets/, the report folders and a new file cannot be read), shared/ is read and a file
  renamed into it while a unit runs is read at once; the code cannot be changed, data/ can; the web service answers
  /healthz; the workers start inside their rules;
- the daily backup: of the pipeline's folder it sees shared/, .env and the one key file a setting names, read-only; a file
  in secrets/ that no setting names is not there, while the web service still cannot open .env at all;
- MONGO_TLS_CA_FILE naming a made-up file that holds a CA certificate AND a private key: the sudo step wrote the
  certificates-only copy (root's, 644), and inside the running web service that path reads certificates only, the
  key file beside it and the original file are nowhere to be found;
- the update helper: its home is its own state folder, the pipeline's .env, env_backups/ and secrets/ are hidden,
  git status works in the Looking Glass folder, and git fetches a signed tag from a LOCAL stand-in repository (a
  throwaway key; no outside contact) into a repository there and checks its signature with verify_install's git.
Every unit, unit file, state folder and file made is removed at the end. Not root, or no system manager: FAIL (never
a skip). Run on the test machine: LG_PROBE_USER=csirt .venv/bin/python tests/check_unit_sandbox_probe.py (as root)"""
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
import _system_units as SYS  # noqa: E402
import service_unit as SU  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)} of {checks} sandbox probe checks passed" + (f"; FAILED: {fails}" if fails else ""))
    SYS.record_result(os.path.basename(__file__), not fails)    # the gate: tests/check_unit_probe_gate.py
    sys.exit(1 if fails else 0)


SKIP_KEYS = {"User", "ExecStart", "ExecStartPre", "ExecCondition", "Type", "Restart", "RestartSec", "TimeoutStartSec",
             "StateDirectory", "StateDirectoryMode"}

PROBE = r'''
import json, os, sys
out = {}
for p in sys.argv[1:]:
    kind, _, path = p.partition(":")
    try:
        if kind == "read":
            with open(path, "rb") as fh:
                fh.read(1)
            out[p] = "ok"
        elif kind == "list":
            out[p] = sorted(os.listdir(path))
        elif kind == "write":
            with open(path, "w") as fh:
                fh.write("x")
            os.remove(path)
            out[p] = "ok"
        elif kind == "stat":
            os.stat(path)
            out[p] = "ok"
        elif kind == "text":
            with open(path, "rb") as fh:
                out[p] = fh.read(200000).decode("ascii", "replace")
    except OSError as e:
        out[p] = f"errno {e.errno}"
print(json.dumps(out))
'''

# inside the unit: every file under these folders (the .venv left out) with the original's device and inode, and every
# file under them that holds a private key marker; nothing is printed of the files themselves
FIND = r'''
import json, os, sys
dev, ino = int(sys.argv[1]), int(sys.argv[2])
same, keyed = [], []
for top in sys.argv[3:]:
    for dp, dn, fn in os.walk(top):
        dn[:] = [d for d in dn if d not in (".venv", ".venvs", "__pycache__", "node_modules")]
        for n in fn:
            p = os.path.join(dp, n)
            try:
                st = os.stat(p)
                if (st.st_dev, st.st_ino) == (dev, ino):
                    same.append(p)
                if st.st_size < 2_000_000 and n.endswith((".pem", ".key", ".crt")):
                    with open(p, "rb") as fh:
                        if b"PRIVATE KEY" in fh.read():
                            keyed.append(p)
            except OSError:
                pass
print(json.dumps({"same": same, "keyed": keyed}))
'''


def props(unit_text, user):
    out = []
    for k, vals in SU.directives(unit_text).items():
        if k in SKIP_KEYS:
            continue
        for v in vals:
            out += ["-p", f"{k}={v}"]
    return out + ["-p", f"User={user}"]


def SC_read(plat):
    """The throwaway installation's self-check record, read by the release's own reader (sandbox_selfcheck.read): the
    update helper writes its entry into data/update/ (its unit may write only there), the others into data/; the two are
    merged. None while there is none."""
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("lg_probe_sandbox_selfcheck", os.path.join(plat, "sandbox_selfcheck.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.read(plat)
    except (OSError, ValueError, ImportError, AttributeError):
        return None


def last_json(out):
    try:
        return json.loads(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {}


PLANTED_SECRETS = ("platform/.env", "platform/..env.swp", "platform/.env.bak", "platform/env_backups/old",
                   "platform/deploy/feed.key", "platform/keys/k", "platform/FEED.KEY", "platform/id_ed25519",
                   "platform/store.p12", "platform/.netrc", "platform/credentials.json", "database/.env",
                   "database/..env.swp", "database/secrets/s", "database/tls.pem", "database/feed_signing_ed25519")
# the pipeline's held-back reports and its mail and load state: never in the probe account's copy either
PLANTED_PIPELINE = ("database/backups/quarantine-x/r.csv", "database/.mail_state.sqlite",
                    "database/.pipeline_state.sqlite")


def copy_leaks():
    """Install.copy (the copy handed to the probe account) run on a planted made-up tree, no root needed: (the secret
    names it took, by secret_name() and by each planted path, every name it took). Review 2026-12-15, B21-1."""
    import shutil
    import tempfile
    from _secret_names import secret_name
    t = tempfile.mkdtemp(prefix="lg-check-copy-secrets-")
    real = SYS.PLAT
    try:
        for rel in ("platform/app.py", "database/worker.py") + PLANTED_SECRETS + PLANTED_PIPELINE:
            p = os.path.join(t, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("made-up\n")
        SYS.PLAT = os.path.join(t, "platform")
        i = object.__new__(SYS.Install)
        i.top = os.path.join(t, "copy")
        i.plat, i.db = os.path.join(i.top, "platform"), os.path.join(i.top, "database")
        i.copy(database=True, venv=False)
        got = sorted(os.path.relpath(os.path.join(dp, x), i.top).replace(os.sep, "/")
                     for dp, dn, fn in os.walk(i.top) for x in dn + fn)
        # each planted secret by its own path as well: the list is not its own judge
        return sorted({g for g in got if any(map(secret_name, g.split("/")))} | (set(PLANTED_SECRETS) & set(got))
                      | ((set(PLANTED_PIPELINE) | {"database/backups"}) & set(got))), got
    finally:
        SYS.PLAT = real
        shutil.rmtree(t, ignore_errors=True)


try:
    _leaked, _got = copy_leaks()
except Exception as e:                         # a failing row, never a crash: done() and its result still follow
    _leaked, _got = [f"the copy could not be tried: {type(e).__name__}: {e}"], []
ok("the probe account's copy (Install.copy, planted tree) holds no .env, no copy of it, no env_backups/, no key, "
   "not the pipeline's backups/ or mail and load state; the code is kept", not _leaked and "platform/app.py" in _got and "database/worker.py" in _got, _leaked or _got)

# every unit file deploy/service_unit.py install --all can write for an installation named NAME (UNIT_KINDS)
CLEAN_KINDS = (".service", "-unusual.service", "-unusual.timer", "-hostpat.service", "-hostpat.timer",
               "-connectors.service", "-connectors.timer", "-update.service", "-update.path",
               "-backup.service", "-backup.timer", "-evidence.service")


def clean_calls():
    """Install.clean() and left() on a made-up systemd folder with a stand-in systemctl that records its calls (no root,
    no system manager): (calls, unit files left() saw before clean(), paths left after it, unrelated paths gone, the
    file behind a linked .d gone). Every unit kind install --all writes for this installation is planted, none
    registered (as install leaves them), with a .d, a .d that is a link and a *.wants link; beside them another
    installation's lg-probe-<other id>-hostpat.timer and -update.path, an lg-probe-<id>2.service and
    looking-glass.service."""
    import shutil
    import stat
    import tempfile
    t = tempfile.mkdtemp(prefix="lg-check-clean-")
    real, path_env = SYS.SYSTEMD_DIR, os.environ.get("PATH", "")
    me, other = "lg-probe-aaaaaaaa", "lg-probe-bbbbbbbb"
    try:
        d, b, log, outside = (os.path.join(t, x) for x in ("systemd", "bin", "calls.log", "outside"))
        for x in (d, b, outside, os.path.join(d, f"{me}.service.d"), os.path.join(d, "timers.target.wants")):
            os.makedirs(x)
        mine = tuple(me + k for k in CLEAN_KINDS) + (f"{me}.service.d/x.conf",)
        unrelated = (f"{other}-hostpat.timer", f"{other}-update.path", f"{me}2.service", "looking-glass.service")
        for n in mine + unrelated + ("../outside/keep.conf",):
            with open(os.path.join(d, n), "w", encoding="utf-8") as fh:
                fh.write("[Unit]\n")
        os.symlink(outside, os.path.join(d, f"{me}-unusual.timer.d"))
        os.symlink(os.path.join(d, f"{me}-hostpat.timer"), os.path.join(d, "timers.target.wants", f"{me}-hostpat.timer"))
        os.symlink(os.path.join(d, f"{other}-hostpat.timer"), os.path.join(d, "timers.target.wants", f"{other}-hostpat.timer"))
        sc = os.path.join(b, "systemctl")
        with open(sc, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$LG_FAKE_SYSTEMCTL_LOG"\n')
        os.chmod(sc, stat.S_IRWXU)
        SYS.SYSTEMD_DIR = d
        os.environ["PATH"], os.environ["LG_FAKE_SYSTEMCTL_LOG"] = b + os.pathsep + path_env, log
        i = object.__new__(SYS.Install)
        i.name, i.top = me, os.path.join(t, "top")
        i.units, i.names, i.extra = [], [], []
        before = [os.path.basename(p) for p in i.left() if os.path.dirname(p) == d]
        i.clean()
        after = i.left()
        calls = open(log, encoding="utf-8").read().splitlines() if os.path.exists(log) else []
        gone = [n for n in unrelated if not os.path.exists(os.path.join(d, n))]
        if not os.path.lexists(os.path.join(d, "timers.target.wants", f"{other}-hostpat.timer")):
            gone.append(f"timers.target.wants/{other}-hostpat.timer")
        return calls, before, after, gone, not os.path.exists(os.path.join(outside, "keep.conf"))
    finally:
        SYS.SYSTEMD_DIR = real
        os.environ["PATH"] = path_env
        os.environ.pop("LG_FAKE_SYSTEMCTL_LOG", None)
        shutil.rmtree(t, ignore_errors=True)


try:
    _calls, _before, _after, _gone, _through = clean_calls()
except Exception as e:                         # a failing row, never a crash
    _calls, _before, _after, _gone, _through = [f"clean() could not be tried: {type(e).__name__}: {e}"], [], ["?"], [], True
_me = "lg-probe-aaaaaaaa"
_mine = {_me + k for k in CLEAN_KINDS}
_stops = [c.split(" ", 1)[1] for c in _calls if c.startswith("stop ")]
_dis = [c.split(" ", 1)[1] for c in _calls if c.startswith("disable ")]
_named = {w for c in _calls for w in c.split()[1:]}
_trig = [i for i, u in enumerate(_stops) if u.endswith((".timer", ".path"))]
_svc = [i for i, u in enumerate(_stops) if u.endswith(".service")]
ok("clean()'s unit kinds are deploy/service_unit.py's UNIT_KINDS, and CLEAN_KINDS here names every unit file of them",
   hasattr(SYS, "unit_kinds") and tuple(SYS.unit_kinds()) == tuple(SU.UNIT_KINDS)
   and set(CLEAN_KINDS) == {f"{sfx}.{ext}" for _k, sfx, exts in SU.UNIT_KINDS for ext in exts},
   (SYS.unit_kinds() if hasattr(SYS, "unit_kinds") else "no unit_kinds() in _system_units", SU.UNIT_KINDS))
ok("clean() on a made-up systemd folder: left() sees every unit install --all wrote and nobody registered (the web, "
   "unusual, hostpat, connectors and update units, timers and path); clean() stops (timers and paths before services) "
   "and disables exactly these, removes their files, .d folders and *.wants links (a linked .d as a link only), "
   "reloads; another installation's units, an lg-probe-<id>2 unit and looking-glass.service are untouched",
   set(_before) >= _mine and set(_stops) == _mine and set(_dis) == _mine and len(_stops) == len(_mine)
   and _trig and _svc and max(_trig) < min(_svc) and _named <= _mine and "daemon-reload" in _calls
   and not _after and not _gone and not _through,
   {"calls": _calls, "before": _before, "after": _after, "unrelated gone": _gone, "through the link": _through})

good, why = SYS.need_system()
ok("root with a running system manager (real system units can be installed here)", good, why)
if not good:
    done()
try:
    inst = SYS.Install("probe")
except (ValueError, KeyError) as e:
    ok("an ordinary user to run the units as (LG_PROBE_USER)", False, e)
    done()
user, home = inst.user, inst.home
plat, db, top = inst.plat, inst.db, inst.top
ca_dir = f"/etc/{inst.name}-ca"
planted = None
transient = []
try:
    print(f"0. A throwaway installation in {home} ({inst.name}), its units installed with deploy/service_unit.py install --all")
    inst.copy(database=True, venv=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # the made-up CA file: a CA certificate and a private key in one file, and the key alone beside it
    sys.path.insert(0, HERE)
    import _mongo_tls_certs as MC
    k = MC.new_key("ec")
    bundle = inst.write("ca/bundle.pem", MC.pem_cert(MC.new_cert(k, "lg-probe-ca.example")) + MC.pem_key(k), 0o644)
    key_only = inst.write("ca/key_only.pem", MC.pem_key(k), 0o600)
    inst.write("platform/.env", f"ACCESS_MODE=local\nMONGO_HOST=127.0.0.1\nMONGO_PORT=9\nLG_SERVICE={inst.name}\n"
               f"MONGO_TLS_CA_FILE={bundle}\nBACKUP_DIR={top}/kept-here\n")
    os.makedirs(os.path.join(top, "kept-here"), mode=0o700)      # the backup unit binds it: it must be there
    for rel, text in (("database/.env", "IMAP_PASSWORD=made-up-pass\nGMAIL_SERVICE_ACCOUNT_FILE=secrets/named.json\n"), ("database/secrets/named.json", "{}"), ("database/env_backups/.env.before-x", "MONGO_PASSWORD=made-up\n"),
                      ("database/secrets/key.json", "{}"), ("database/sorting_backup/scan_x/a.csv", "ip\n")):
        inst.write(rel, text)
    sys.path.insert(0, db)
    import shared_files  # noqa: E402
    shared_files.folder(db)
    shared_files.write_json(db, "web_settings.json", {"values": {"MAIL_AUTH": "log"}, "api_key_set": False, "v": 1})
    sys.path.insert(0, os.path.join(plat, "deploy"))
    import stale_files as SF  # noqa: E402
    SF.write_list(plat, history=[])
    # a git repository at the top, as an installation's folder is (the update helper's git status)
    inst.write("database/.gitignore", ".env\nenv_backups/\nsecrets/\nsorting_backup/\nshared/\n", 0o644)
    inst.own()
    for cmd in (["git", "init", "-q", top], ["git", "-C", top, "add", "-A", "database/.gitignore", "platform/app.py"],
                ["git", "-C", top, "-c", "user.name=lg-probe", "-c", "user.email=lg-probe@example.org", "commit", "-q", "-m", "x"]):
        inst.as_user(cmd, 120)
    inst.pre_install(("", "-unusual", "-connectors", "-update", "-backup"), f"127.0.0.1:{port}")
    inst.extra += [f"/var/lib/{inst.name}-update"]
    rc, out, err = inst.service_unit(["install", "--all", "--name", inst.name, "--yes"], ca_dir)
    ok("deploy/service_unit.py install --all: every unit written and the web service restarted (exit 0)", rc == 0,
       (rc, out[-1500:], err[-500:]))
    # --as-user: it ran as the installation's user; root ran only the sudo steps (install, reload, restart, ca-copy)
    ok("...and nothing under the installation's folder belongs to root (data/, backups/, deploy/, the venv)",
       not inst.root_owned(), inst.root_owned()[:10])
    texts = {k: inst.unit_text(f"{inst.name}{sfx}.service") for k, sfx in
             (("web", ""), ("unusual", "-unusual"), ("connectors", "-connectors"), ("update", "-update"), ("backup", "-backup"))}
    ok("the installed files are this release's (each has the start check; the workers and the update helper the "
       "self-check first)", all("verify_install.py --links-only" in t for t in texts.values())
       and all("sandbox_selfcheck.py run --kind " + k in texts[k] for k in ("unusual", "connectors", "update", "backup")), texts["update"][:300])

    print("1. The web service starts, answers, and its own self-check finds every item refused")
    code = None
    for _ in range(60):
        time.sleep(1)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as resp:
                code = resp.status
        except urllib.error.HTTPError as e:
            code = e.code
        except OSError:
            continue
        break
    j = SYS.run(["journalctl", "-u", inst.name, "--no-pager", "-o", "cat", "-n", "40"], 60)[1]
    whole = SYS.run(["journalctl", "-u", inst.name, "--no-pager", "-o", "cat"], 60)[1] if code is None else ""
    at = whole.find("Exception in worker process")          # why it did not start, not what another thread said last
    ok("the installed web service starts inside its rules and /healthz answers", code is not None, whole[at:at + 4000] if at >= 0 else j[-800:])
    ok("...without a refused read or write of its own files", "PermissionError" not in j and "Read-only file system" not in j, j[-800:])
    rec = {}
    for _ in range(30):
        rec = (SC_read(plat) or {}).get("units") or {}
        if "web" in rec:
            break
        time.sleep(1)
    web = rec.get("web") or {}
    ok("web: its self-check entry names its unit and every item is refused", web.get("ok") is True
       and web.get("unit") == f"{inst.name}.service" and all(i.get("result") == "refused" for i in web.get("items") or [None]),
       web)
    try:
        st = os.stat(os.path.join(plat, "data", "sandbox_selfcheck.json"))
        st = (st.st_uid, st.st_mode & 0o777)
    except OSError as e:
        st = (None, str(e))
    ok("data/sandbox_selfcheck.json: the service user's, mode 600", st == (inst.uid, 0o600), st)

    print("2. The workers, the update helper and the daily backup: their own self-checks")
    # (the backup makes no archive here: there is no public key, and it says so)
    for kind in ("unusual", "connectors", "update", "backup"):
        SYS.run(["systemctl", "start", "--no-block", f"{inst.name}-{kind}.service"], 60)
        e = {}
        for _ in range(90):
            time.sleep(1)
            e = (((SC_read(plat) or {}).get("units") or {}).get(kind)) or {}
            if e:
                break
        want = {"refused"} if kind != "update" else {"refused", "not tried"}
        ok(f"{kind}: its unit ran the self-check first (ExecStartPre) and every item is refused"
           + (" (code_write: not tried, it installs the code)" if kind == "update" else ""),
           e.get("ok") is True and e.get("unit") == f"{inst.name}-{kind}.service"
           and {i.get("result") for i in e.get("items") or [{}]} <= want, e)
        time.sleep(2)
        j = SYS.run(["journalctl", "-u", f"{inst.name}-{kind}.service", "--no-pager", "-o", "cat", "-n", "60"], 60)[1]
        ok(f"{kind}: its journal has the self-check's line, and no refused read or write of its own files",
           f"sandbox self-check: {kind}" in j and "PermissionError" not in j and "Read-only file system" not in j, j[-700:])
    upd_state = f"/var/lib/{inst.name}-update"

    print("3. Inside: what each unit's rules let it see")
    pid = SYS.run(["systemctl", "show", "-p", "MainPID", "--value", inst.name], 30)[1].strip()
    inside_web = ["nsenter", f"--target={pid}", "--mount", f"--setuid={inst.uid}", f"--setgid={inst.gid}", "--"]
    planted = os.path.join(home, f"lg-probe-{uuid.uuid4().hex[:8]}")
    open(planted, "w").write("made-up\n")
    new_in_db = os.path.join(db, f"made-up-{uuid.uuid4().hex[:6]}.pem")
    open(new_in_db, "w").write("made-up\n")
    hidden_home = [os.path.join(home, n) for n in (".ssh", ".gnupg", ".config", ".netrc", ".git-credentials", ".gitconfig")] + [planted]
    hidden_db = [os.path.join(db, n) for n in (".env", "env_backups/.env.before-x", "secrets/key.json", "secrets/named.json",
                                               "sorting_backup/scan_x/a.csv", "shadowserver_pipeline.py")] + [new_in_db]
    args = [f"stat:{p}" for p in hidden_home] + [f"read:{p}" for p in hidden_db] + [
        f"list:{home}", f"read:{db}/shared/web_settings.json", f"read:{plat}/app.py", f"write:{plat}/probe-new.txt",
        f"write:{plat}/data/probe-new.txt", f"list:{db}"]
    runs = {"web (the running service)": SYS.run(inside_web + ["/usr/bin/python3", "-I", "-c", PROBE, *args], 120)}
    for kind in ("unusual", "connectors"):
        runs[kind] = SYS.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props(texts[kind], user)
                             + [f"{plat}/.venv/bin/python", "-I", "-c", PROBE, *args], 180)
    for k, (rc, out, err) in runs.items():
        res = last_json(out)
        ok(f"{k}: the probe ran", bool(res), (rc, out[-300:], err[-300:]))
        bad = {p: v for p, v in res.items() if p.startswith(("stat:", "read:")) and p.split(":", 1)[1] in hidden_home + hidden_db
               and not str(v).startswith("errno")}
        ok(f"{k}: nothing of the home and nothing of the pipeline's folder but shared/ can be read", not bad, bad)
        bound = {p[len(home) + 1:].split("/")[0] for p in SU.paths_of(SU.directives(texts["web"]), "BindReadOnlyPaths")
                 if p.split(":")[-1].startswith(home + "/")} | {os.path.basename(top)}
        seen = res.get(f"list:{home}")
        ok(f"{k}: the home shows nothing but the installation and the named files bound in", seen == "errno 2"
           or (isinstance(seen, list) and set(seen) <= bound), (seen, bound))
        ok(f"{k}: the pipeline's folder shows shared/ only", res.get(f"list:{db}") == ["shared"], res.get(f"list:{db}"))
        ok(f"{k}: shared/ is read", res.get(f"read:{db}/shared/web_settings.json") == "ok", res)
        ok(f"{k}: the code is read, not changed; data/ is written", res.get(f"read:{plat}/app.py") == "ok"
           and str(res.get(f"write:{plat}/probe-new.txt")).startswith("errno") and res.get(f"write:{plat}/data/probe-new.txt") == "ok", res)

    print("3b. The daily backup: of the pipeline's folder the named files only; the web service none of them")
    env_file, named, unnamed = (os.path.join(db, *n) for n in ((".env",), ("secrets", "named.json"), ("secrets", "key.json")))
    ok("the three files are there outside the units, the installation's user's own", all(os.path.isfile(p) and os.stat(p).st_uid == inst.uid
                                                                                   for p in (env_file, named, unnamed)))
    rc, out, err = SYS.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props(texts["backup"], user)
                           + [f"{plat}/.venv/bin/python", "-I", "-c", PROBE, f"read:{env_file}", f"read:{named}", f"stat:{unnamed}", f"read:{unnamed}",
                              f"list:{db}", f"list:{db}/secrets", f"list:{db}/env_backups", f"write:{db}/secrets/probe-new.txt", f"write:{named}"], 180)
    res = last_json(out)
    ok("backup: .env and the key file a setting names are read (the rows below are no accident of an empty folder)",
       res.get(f"read:{env_file}") == "ok" and res.get(f"read:{named}") == "ok", (rc, res, err[-300:]))
    ok("backup: a file in secrets/ that no setting names is NOT there (ENOENT), and secrets/ shows the named one alone",
       res.get(f"stat:{unnamed}") == "errno 2" and res.get(f"read:{unnamed}") == "errno 2" and res.get(f"list:{db}/secrets") == ["named.json"], res)
    ok("backup: the pipeline's folder shows .env, secrets/ and shared/ only; env_backups/ cannot be listed",
       res.get(f"list:{db}") == [".env", "secrets", "shared"] and str(res.get(f"list:{db}/env_backups")).startswith("errno"), res)
    ok("backup: nothing there can be written", all(str(res.get(f"write:{p}")).startswith("errno") for p in (f"{db}/secrets/probe-new.txt", named)), res)
    rc, out, err = SYS.run(inside_web + ["/usr/bin/python3", "-I", "-c", PROBE, f"read:{env_file}", f"write:{env_file}", f"read:{named}", f"stat:{unnamed}"], 60)
    res = last_json(out)
    ok("the running web service still cannot open the pipeline's .env at all (reading, writing), nor either key file",
       len(res) == 4 and all(str(v).startswith("errno") for v in res.values()), (rc, res, err[-300:]))

    print("4. shared/ stays current: a file renamed into it while the web service runs is read at once")
    shared_files.write_json(db, "web_settings.json", {"values": {"MAIL_AUTH": "enforce"}, "api_key_set": False, "v": 2})
    res = last_json(SYS.run(inside_web + ["/usr/bin/python3", "-I", "-c", PROBE, f"text:{db}/shared/web_settings.json"], 60)[1])
    ok("the running service reads the new web_settings.json (renamed over the old one after it started)",
       '"v": 2' in str(res.get(f"text:{db}/shared/web_settings.json")), res)

    print("5. The CA file that holds a private key: the units see the certificates-only copy")
    copy = os.path.join(ca_dir, os.path.basename(SU.ca_copy_dir(plat)), SU.CA_COPY_NAME)    # the installation's own
    cst = os.stat(copy) if os.path.exists(copy) else None
    ok("the sudo step wrote the copy (root's, 644) in its own folder", cst is not None and cst.st_uid == 0
       and (cst.st_mode & 0o777) == 0o644, cst)
    ok("the web unit binds the copy over the original path", f"BindReadOnlyPaths={copy}:{bundle}" in texts["web"],
       [ln for ln in texts["web"].splitlines() if "Bind" in ln])
    res = last_json(SYS.run(inside_web + ["/usr/bin/python3", "-I", "-c", PROBE, f"text:{bundle}", f"read:{key_only}",
                                          f"list:{os.path.dirname(bundle)}", f"list:{ca_dir}"], 60)[1])
    body = str(res.get(f"text:{bundle}"))
    ok("inside the running web service, the original path reads CERTIFICATE blocks only, no key",
       "-----BEGIN CERTIFICATE-----" in body and "PRIVATE KEY" not in body and body.count("BEGIN ") == body.count("BEGIN CERTIFICATE"), body[:200])
    ok("...the same bytes as the copy", body == open(copy, encoding="ascii").read(), "")
    ok("...the key file beside it cannot be read, and the folder shows the bound file only",
       str(res.get(f"read:{key_only}")).startswith("errno") and res.get(f"list:{os.path.dirname(bundle)}") == ["bundle.pem"], res)
    ost = os.stat(bundle)
    res = last_json(SYS.run(inside_web + ["/usr/bin/python3", "-I", "-c", FIND, str(ost.st_dev), str(ost.st_ino), home,
                                          ca_dir, "/etc/ssl", "/tmp", "/var/tmp", "/run"], 300)[1])
    ok("...and the original file (with its key) is nowhere in the unit: no file with its device and inode, no .pem with a "
       "private key, in the home, the copy's folder, /etc/ssl, /tmp, /var/tmp or /run", res == {"same": [], "keyed": []}, res)

    print("6. The update helper: its own home, the pipeline's secrets hidden, git works, a signed release is fetched")
    upd_text = texts["update"].replace(f"%S/{inst.name}-update", upd_state)
    rc, out, err = SYS.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props(upd_text, user)
                           + ["-p", f"WorkingDirectory={plat}", "/usr/bin/python3", "-I", "-c", PROBE]
                           + [f"stat:{p}" for p in hidden_home] + [f"read:{db}/.env", f"list:{db}/env_backups",
                                                                   f"list:{db}/secrets", f"write:{db}/probe-new.txt"], 180)
    res = last_json(out)
    ok("update: nothing of the home can be read", res and all(str(v).startswith("errno") for p, v in res.items()
                                                              if p.startswith("stat:")), res)
    ok("update: the pipeline's .env, env_backups/ and secrets/ cannot be read; its code folder is written",
       all(str(res.get(x)).startswith("errno") for x in (f"read:{db}/.env", f"list:{db}/env_backups", f"list:{db}/secrets"))
       and res.get(f"write:{db}/probe-new.txt") == "ok", res)
    rc, out, err = SYS.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props(upd_text, user)
                           + ["-p", f"WorkingDirectory={plat}", "/usr/bin/git", "-C", top, "status", "--porcelain"], 120)
    ok("update: git status works in the Looking Glass folder with those hidden (no error)", rc == 0
       and "Permission denied" not in err and "fatal" not in err, (rc, out[-300:], err[-300:]))
    # No outside connection (tests make none): a LOCAL bare repository made here as the user stands in for the public
    # one, with a release-like tag signed by a THROWAWAY ssh key; the update unit fetches it and verify_install's git
    # (VI.git) checks the signature against an allowed-signers file naming only that key. It proves the same two things
    # inside the unit's rules: a repository inside the Looking Glass folder can be written and fetched into, and a tag
    # signature verifies. (Reaching GitHub with the published key is verify_install.py --fetch on the release run.)
    repo, src, origin = os.path.join(top, "probe-repo"), os.path.join(top, "probe-src"), os.path.join(top, "probe-origin.git")
    key, allowed, tag = os.path.join(top, "probe-signing-key"), os.path.join(top, "probe-allowed-signers"), "v9.9.9-probe"
    gid = ["-c", "user.name=probe", "-c", "user.email=probe@example.org"]
    rc0, o0, e0 = inst.as_user(["/bin/sh", "-c",
        f"ssh-keygen -q -t ed25519 -N '' -C probe -f '{key}' && git init -q '{src}' && "
        f"git -C '{src}' {' '.join(gid)} commit -q --allow-empty -m probe && "
        f"git -C '{src}' {' '.join(gid)} -c gpg.format=ssh -c user.signingkey='{key}.pub' tag -s {tag} -m probe && "
        f"git clone -q --bare '{src}' '{origin}' && "
        f"printf 'probe@example.org namespaces=\"git\" %s\\n' \"$(cat '{key}.pub')\" > '{allowed}'"], 120)
    ok("update: a local signed stand-in for the public repository was made (throwaway key, no outside contact)", rc0 == 0,
       (rc0, o0[-200:], e0[-300:]))
    script = (f"import sys, os, subprocess; sys.path.insert(0, {os.path.join(plat, 'deploy')!r}); import update_run as UR; "
              "VI = UR.VI; print('HOME', os.environ.get('HOME')); "
              f"r = VI.git(['ls-remote', '--tags', '--refs', 'file://{origin}']); print('TAG', '{tag}' in r.stdout); "
              f"subprocess.run(['git', 'init', '-q', {repo!r}], check=True); "
              f"f = VI.git(['-C', {repo!r}, 'fetch', '-q', '--no-tags', 'file://{origin}', 'refs/tags/{tag}:refs/tags/{tag}'], timeout=300); "
              "print('FETCH', f.returncode); "
              f"v = VI.git(['-C', {repo!r}, '-c', 'gpg.ssh.allowedSignersFile={allowed}', 'verify-tag', 'refs/tags/{tag}']); "
              "s = v.stderr + v.stdout; print('VERIFY', v.returncode, 'Good \"git\" signature' in s)")
    # IPAddressDeny=any: the transient unit can reach no address at all, so the step cannot make an outside contact
    rc, out, err = SYS.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props(upd_text, user)
                           + ["-p", f"WorkingDirectory={plat}", "-p", "IPAddressDeny=any",
                              "/usr/bin/python3", "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", "-c", script], 600)
    ok("update: git's home is its own state folder, not the user's", f"HOME {upd_state}" in out, out[-400:] + err[-300:])
    ok("update: the stand-in repository's tag is listed", "TAG True" in out, out[-400:] + err[-300:])
    ok("update: the tag is fetched into a repository inside the Looking Glass folder", "FETCH 0" in out, out[-400:] + err[-300:])
    ok("update: its signature is good (checked against the allowed signers, as verify_install does)", "VERIFY 0 True" in out,
       out[-400:] + err[-300:])

    # 7. RELEASE RUN ONLY (LG_PROBE_REACH=1; the lead, 1 Dec, option (a)): the SHIPPED update unit's rules, exactly as
    # rendered (no IPAddressDeny), let an update reach its source: the newest release tag listed, fetched SHALLOW
    # (--depth 1, that one tag) and verified with the maintainer's published key, as verify_install.py --fetch does.
    # Once per release run, not on probe reruns; recorded on its own (check_update_unit_reach) for the gate. A network
    # failure is "waiting for network", never a pass.
    if os.environ.get("LG_PROBE_REACH") == "1":
        print("7. Release run: the shipped update unit reaches its source (shallow fetch, the published key)")
        repo2 = os.path.join(top, "probe-reach")
        reach = (f"import sys, os, subprocess, tempfile; sys.path.insert(0, {os.path.join(plat, 'deploy')!r}); import update_run as UR; "
                 "VI = UR.VI; r = VI.git(['ls-remote', '--tags', '--refs', VI.REPO], timeout=120); "
                 "tags = [l.split('refs/tags/')[1] for l in r.stdout.splitlines() if 'refs/tags/v' in l]; "
                 "print('LIST', r.returncode, len(tags)); tag = sorted(tags, key=UR.version_key)[-1] if tags else ''; "
                 f"subprocess.run(['git', 'init', '-q', {repo2!r}], check=True); "
                 f"f = VI.git(['-C', {repo2!r}, 'fetch', '-q', '--depth', '1', '--no-tags', VI.REPO, "
                 "f'refs/tags/{tag}:refs/tags/{tag}'], timeout=300) if tag else None; print('FETCH', f.returncode if f else 'none'); "
                 "d = tempfile.mkdtemp(); a = os.path.join(d, 'allowed'); VI.signers_file(VI.github_keys(), VI.KEY_FINGERPRINT, a); "
                 f"v = VI.git(['-C', {repo2!r}, '-c', 'gpg.ssh.allowedSignersFile=' + a, 'verify-tag', f'refs/tags/{{tag}}']); "
                 "s = v.stderr + v.stdout; print('VERIFY', v.returncode, 'Good \"git\" signature' in s and VI.KEY_FINGERPRINT in s)")
        rc, out, err = SYS.run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props(upd_text, user)
                               + ["-p", f"WorkingDirectory={plat}", "/usr/bin/python3", "-I", "-X",
                                  "pycache_prefix=/dev/null/looking-glass-no-pycache", "-c", reach], 600)
        listed = any(ln.startswith("LIST 0 ") and not ln.endswith(" 0") for ln in out.splitlines())
        net_down = not listed and any(w in (out + err) for w in ("Could not resolve host", "Failed to connect",
                                                                 "Network is unreachable", "timed out", "TimeoutExpired"))
        reached = listed and "FETCH 0" in out and "VERIFY 0 True" in out
        if net_down:
            print("  waiting for network: the update unit's reach cannot be judged now (recorded as waiting, never a pass)")
        ok("release run: the shipped update unit lists, fetches (shallow) and verifies a release tag with the published key",
           reached, out[-500:] + err[-300:])
        SYS.record_result("check_update_unit_reach", None if net_down else reached)
except Exception as _e:                    # noqa: BLE001  (any exception in the probe is a FAIL line, with why)
    ok(f"the probe ran to its end ({type(_e).__name__}: {_e})", False)
finally:
    if planted:
        try:
            os.remove(planted)
        except OSError:
            pass
    inst.clean()
    left = inst.left()
    ok("every unit, unit file, state folder, the CA copy and the throwaway installation are removed", not left, left)
    rc, out, _ = SYS.run(["systemctl", "list-units", "--all", "--no-legend", f"{inst.name}*"], 30)
    import glob
    on_disk = sorted(glob.glob(os.path.join(SYS.SYSTEMD_DIR, glob.escape(inst.name) + "*"))
                     + glob.glob(os.path.join(SYS.SYSTEMD_DIR, "*.wants", glob.escape(inst.name) + "*")))
    ok(f"...and no unit of it ({inst.name}*: web, unusual, hostpat, connectors, update; services, timers, path) is "
       "loaded any more (list-units --all) or on disk", not out.strip() and not on_disk, (out, on_disk))
done()
