#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sandbox self-check (sandbox_selfcheck.py), offline, in a temporary folder (never the installation's data/):
- a made-up home and pipeline folder that can be read, and a code folder that can be written (no sandbox): every item
  "allowed", the entry not ok, the administrators' bell names each item and the fix, the go-live's verify fails;
- every item refused (folders and files with no permission, or not there, a code folder that cannot be written): the
  entry ok, no bell, verify passes; the update helper's code_write is "not tried";
- data/sandbox_selfcheck.json: mode 600, one entry per kind, written whole, a link at its place replaced (its target
  untouched), a data/ that is a link refused;
- nothing is read: os.read, listdir and scandir are not called while the items are tried, and the probe functions'
  source holds no read call;
- time-boxed: an item that hangs is "timed out" and the check returns within its time box;
- the web service runs it at start only in the running service inside a systemd unit (features.py), the workers and
  the update helper from their unit files (ExecStartPre=-, the same sandbox), and the update helper's unit hides the
  pipeline's .env, env_backups/ and secrets/.
Run: .venv/bin/python tests/check_sandbox_selfcheck.py"""
import inspect
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


try:
    import sandbox_selfcheck as SC
except ImportError as e:
    ok("sandbox_selfcheck.py is in the platform", False, e)
    done()

ROOT = os.geteuid() == 0
W = tempfile.mkdtemp(prefix="lg-selfcheck-")


def layout(name):
    """A made-up Looking Glass folder: home/, lg/platform (data/), lg/database."""
    top = os.path.join(W, name)
    home, plat, pdir = os.path.join(top, "home"), os.path.join(top, "lg", "platform"), os.path.join(top, "lg", "database")
    for d in (home, os.path.join(plat, "data"), pdir):
        os.makedirs(d)
    return home, plat, pdir


try:
    ITEMS = [k for k, _w, _h in SC.ITEMS]
    ok("the six items: home_ssh, home_file, pipeline_env, pipeline_env_backups, pipeline_secrets, code_write",
       ITEMS == ["home_ssh", "home_file", "pipeline_env", "pipeline_env_backups", "pipeline_secrets", "code_write"], ITEMS)

    print("1. Readable home and pipeline secrets, a writable code folder (no sandbox): every item fails")
    home, plat, pdir = layout("open")
    os.makedirs(os.path.join(home, ".ssh"))
    open(os.path.join(home, ".ssh", "id_made_up"), "w").write("made-up\n")
    open(os.path.join(home, ".bashrc"), "w").write("# made-up\n")
    open(os.path.join(pdir, ".env"), "w").write("IMAP_PASSWORD=made-up-pass\n")
    os.makedirs(os.path.join(pdir, "env_backups"))
    os.makedirs(os.path.join(pdir, "secrets"))
    before = sorted(os.listdir(plat))
    e = SC.check("unusual", plat, home=home, pdir=pdir, unit="lg-made-up-unusual.service")
    res = {i["item"]: i["result"] for i in e["items"]}
    ok("every item is 'allowed' and fails", res == {k: "allowed" for k in ITEMS} and not any(i["pass"] for i in e["items"]), res)
    ok("the entry is not ok, names the unit and the kind", e["ok"] is False and e["unit"] == "lg-made-up-unusual.service"
       and e["kind"] == "unusual", e)
    ok("the file made in the code folder to try it is removed at once", sorted(os.listdir(plat)) == before, os.listdir(plat))
    SC.record(plat, e)
    rec_path = os.path.join(plat, "data", SC.NAME)
    mode = stat.S_IMODE(os.lstat(rec_path).st_mode)
    ok("data/sandbox_selfcheck.json is the owner's only (600)", mode == 0o600, oct(mode))
    rec = json.load(open(rec_path))
    ok("the record: version 1, units.unusual with at, pid, ok, items", rec.get("version") == 1
       and set(rec["units"]) == {"unusual"} and {"at", "pid", "ok", "items", "unit", "kind", "build", "build_at", "seconds"}
       <= set(rec["units"]["unusual"]), rec)
    text = open(rec_path).read()
    ok("no secret and no file name from the home or the pipeline in the record", "made-up-pass" not in text
       and "id_made_up" not in text and "IMAP_PASSWORD" not in text)
    b = SC.bell(plat, now=time.time())
    ok("the bell: one alert for the unusual worker, a problem, administrators ('settings')",
       len(b) == 1 and b[0]["problem"] and b[0]["key"].startswith("sandbox-selfcheck:unusual:")
       and b[0]["perms"] == ("settings",), b)
    ok("…naming each item that was not refused and the fix (deploy/service_unit.py install --all)",
       b and all(w in b[0]["text"] for w, _h in [(x[1], 0) for x in SC.ITEMS]) and SC.FIX in b[0]["text"], b)
    import system_alerts
    alerts = system_alerts.Alerts(plat, env={}).current(now=time.time())
    ok("the administrators' bell (system_alerts.Alerts.current) carries it", any(a["key"].startswith("sandbox-selfcheck:")
                                                                             for a in alerts), [a["key"] for a in alerts])
    lines, good = SC.verify(plat, need=("unusual",))
    ok("verify (the go-live's LIVE HEALTH) fails on a failed item", not good and lines[0].startswith("FAIL unusual"), lines)
    lines, good = SC.verify(plat, need=("web",))
    ok("verify fails on a missing entry", not good and "no entry" in lines[0], lines)

    print("2. No content is read while the items are tried")
    # only this thread's calls: the bell asked above looks for updates beside it (caddy_watch.py), and starting a program reads a pipe
    calls, here = [], threading.get_ident()
    real = {n: getattr(os, n) for n in ("read", "listdir", "scandir", "readv", "pread")}

    def counted(n):
        def call(*a, **k):
            if threading.get_ident() == here:
                calls.append(n)
            return real[n](*a, **k)
        return call
    for n in real:
        setattr(os, n, counted(n))
    try:
        beside = threading.Thread(target=os.listdir, args=(plat,))
        beside.start()
        beside.join()
        ok("what another thread reads is not counted here", not calls, calls)
        os.listdir(plat)
        ok("what this one reads is", calls == ["listdir"], calls)
        calls.clear()
        SC.probe("web", plat, home=home, pdir=pdir)
    finally:
        for n, f in real.items():
            setattr(os, n, f)
    ok("os.read, readv, pread, listdir and scandir are not called while the items are tried", not calls, calls)
    src = "".join(inspect.getsource(f) for f in (SC.try_open, SC.try_create, SC.probe))
    ok("the probe functions' source holds no read, listdir, scandir or file object", not any(w in src for w in (
        ".read(", "listdir", "scandir", "readline", " open(", "fdopen", "io.open", "os.pread", "readv")),
       [w for w in (".read(", "listdir", "scandir", "readline", " open(", "fdopen", "io.open", "os.pread", "readv") if w in src])

    print("3. Every item refused: ok, no bell, verify passes")
    home2, plat2, pdir2 = layout("closed")
    if ROOT:
        # root passes every permission bit: absent paths and a code folder that is not there stand in for refusals
        code2 = os.path.join(plat2, "not-here")
    else:
        os.makedirs(os.path.join(home2, ".ssh"), mode=0o000)
        for p in (os.path.join(home2, ".profile"), os.path.join(pdir2, ".env")):
            open(p, "w").close()
            os.chmod(p, 0o000)
        for n in ("env_backups", "secrets"):
            os.makedirs(os.path.join(pdir2, n), mode=0o000)
        code2 = plat2
    os.chmod(plat2, 0o555) if not ROOT else None
    e2 = SC.check("web", code2, home=home2, pdir=pdir2, unit="lg-made-up.service")
    os.chmod(plat2, 0o755)
    res2 = {i["item"]: (i["result"], i["errno"]) for i in e2["items"]}
    ok("every item 'refused' (EACCES, ENOENT or EROFS), the entry ok", e2["ok"] is True
       and all(r == "refused" and err in ("EACCES", "ENOENT", "EROFS", "EPERM") for r, err in res2.values()), res2)
    SC.record(plat2, e2)
    ok("no bell", SC.bell(plat2) == [], SC.bell(plat2))
    lines, good = SC.verify(plat2, need=("web",))
    ok("verify passes", good, lines)
    lines, good = SC.verify(plat2, need=("web",), since={"web": time.time() + 60})
    ok("verify fails on an entry older than the reload (--since)", not good and "stale" in lines[0], lines)
    lines, good = SC.verify(plat2, need=("web",), max_age={"web": 0.0}, now=time.time() + 5)
    ok("verify fails on an entry older than --max-age", not good and "stale" in lines[0], lines)
    lines, good = SC.verify(plat2, need=("web",), build="0" * 64)
    ok("verify fails on an entry of another build", not good and "another build" in lines[0], lines)
    e3 = SC.check("update", plat2, home=home2, pdir=pdir2, unit="lg-made-up-update.service")
    cw = next(i for i in e3["items"] if i["item"] == "code_write")
    ok("the update helper: code_write 'not tried' (it installs the code), passes", cw["result"] == "not tried" and cw["pass"], cw)
    SC.record(plat2, e3)
    rec2 = SC.read(plat2) or {"units": {}}
    ok("one entry per kind: web and update side by side (read merged: the update helper's is in data/update/)",
       set(rec2["units"]) == {"web", "update"} and os.path.exists(os.path.join(plat2, "data", "update", SC.NAME)),
       list(rec2["units"]))
    e4 = SC.check("connectors", plat2, home=home2, pdir="")
    ok("no pipeline folder here: its three items 'absent' and pass",
       [i["result"] for i in e4["items"] if i["item"].startswith("pipeline_")] == ["absent"] * 3, e4["items"])

    print("4. The record is written whole and never through a link")
    elsewhere = os.path.join(W, "elsewhere.json")
    open(elsewhere, "w").write("kept\n")
    os.remove(os.path.join(plat2, "data", SC.NAME))
    os.symlink(elsewhere, os.path.join(plat2, "data", SC.NAME))
    ok("a link at its place is not read (only the update helper's own entry, from data/update/, is left)",
       set((SC.read(plat2) or {}).get("units", {})) <= {"update"})
    SC.record(plat2, e2)
    ok("…and is replaced by a real file, its target untouched", not os.path.islink(os.path.join(plat2, "data", SC.NAME))
       and open(elsewhere).read() == "kept\n")
    ok("no temporary file left in data/", not [n for n in os.listdir(os.path.join(plat2, "data")) if n.endswith(".tmp")],
       os.listdir(os.path.join(plat2, "data")))
    _h, plat5, _p = layout("linked")
    real_data = os.path.join(W, "real-data")
    os.makedirs(real_data)
    shutil.rmtree(os.path.join(plat5, "data"))
    os.symlink(real_data, os.path.join(plat5, "data"))
    try:
        SC.record(plat5, e2)
        refused = False
    except OSError:
        refused = True
    ok("a data/ that is a link is refused (nothing written there)", refused and not os.listdir(real_data), os.listdir(real_data))

    print("5. Time-boxed")
    real_open = SC.try_open
    SC.try_open = lambda *a, **k: (time.sleep(10), (False, ""))[1]
    t0 = time.monotonic()
    try:
        e6 = SC.check("web", plat2, home=home2, pdir=pdir2, timeout=0.5)
    finally:
        SC.try_open = real_open
    took = time.monotonic() - t0
    ok("a hanging item: the check returns within its time box (0.5 s asked)", took < 2.0, took)
    ok("…every item 'timed out', the entry not ok", e6["ok"] is False and {i["result"] for i in e6["items"]} == {"timed out"}, e6)

    print("6. Where it runs")
    r = SC.install(None, {"base_dir": plat2, "serving": False})
    ok("features: not in a check that imports the app (serving False)", r == {"started": False}, r)
    env_inv = os.environ.pop("INVOCATION_ID", None)
    r = SC.install(None, {"base_dir": plat2, "serving": True})
    ok("features: not outside a systemd unit (no INVOCATION_ID)", r == {"started": False}, r)
    if env_inv is not None:
        os.environ["INVOCATION_ID"] = env_inv
    os.remove(os.path.join(plat2, "data", SC.NAME))
    r = SC.install(None, {"base_dir": plat2, "serving": True, "force": True})
    r.get("thread") and r["thread"].join(10)
    ok("features: in the service it runs in a thread beside the start and records the web entry",
       r.get("started") and "web" in ((SC.read(plat2) or {}).get("units") or {}), SC.read(plat2))
    feat = open(os.path.join(PLAT, "features.py"), encoding="utf-8").read()
    ok("features.py installs it with serving", "sandbox_selfcheck.install(app" in feat and '"serving": bool(core.get("serving"))'
       in feat.split("sandbox_selfcheck.install(app", 1)[-1][:300])
    sa = open(os.path.join(PLAT, "system_alerts.py"), encoding="utf-8").read()
    ok("system_alerts.py asks it for the bell", "self._sandbox(now)" in sa and "sandbox_selfcheck.bell(" in sa)
    import service_unit as SU
    for kind in ("unusual", "connectors", "update"):
        t = open(os.path.join(PLAT, "deploy", f"looking-glass-{kind}.service.template"), encoding="utf-8").read()
        pre = [ln for ln in t.splitlines() if ln.startswith("ExecStartPre=")]
        ok(f"{kind}: its unit runs it first, inside its sandbox, never stopping the run (ExecStartPre=-)",
           len(pre) == 1 and pre[0].startswith("ExecStartPre=-") and f"sandbox_selfcheck.py run --kind {kind}" in pre[0]
           and " -I " in pre[0], pre)
    upd = SU.render_unit(open(os.path.join(PLAT, "deploy", "looking-glass-update.service.template"), encoding="utf-8").read(),
                         "update", "lg-made-up", plat, root=os.path.dirname(plat), name="lg-made-up-update", pdir=pdir)
    hidden = SU.paths_of(SU.directives(upd), "InaccessiblePaths")
    ok("the update helper's unit hides the pipeline's .env, env_backups/ and secrets/",
       all(os.path.join(pdir, n) in hidden for n in (".env", "env_backups", "secrets")) and "@PIPELINE" not in upd, hidden)
    upd0 = SU.render_unit(open(os.path.join(PLAT, "deploy", "looking-glass-update.service.template"), encoding="utf-8").read(),
                          "update", "lg-made-up", plat, root=os.path.dirname(plat), name="lg-made-up-update", pdir="")
    ok("…and says so in a comment where there is no pipeline", "@PIPELINE" not in upd0 and SU.NO_PIPELINE in upd0)

    print("7. The command a unit runs (a copy of the module in the made-up folder)")
    shutil.copy2(os.path.join(PLAT, "sandbox_selfcheck.py"), os.path.join(plat, "sandbox_selfcheck.py"))
    p = subprocess.run([sys.executable, "-I", os.path.join(plat, "sandbox_selfcheck.py"), "run", "--kind", "connectors"],
                       capture_output=True, text=True, timeout=60, env=dict(os.environ, PIPELINE_DIR=pdir))
    ok("run --kind connectors: exit 0 and one line in the journal's words", p.returncode == 0
       and p.stdout.startswith("sandbox self-check: connectors"), (p.returncode, p.stdout, p.stderr))
    ok("…that prints no secret", "made-up-pass" not in p.stdout + p.stderr)
    p = subprocess.run([sys.executable, "-I", os.path.join(plat, "sandbox_selfcheck.py"), "verify", "--need", "connectors"],
                       capture_output=True, text=True, timeout=60)
    ok("verify --need connectors: exit 1 (this run had no sandbox: the code folder could be written)",
       p.returncode == 1 and "FAIL connectors" in p.stdout, (p.returncode, p.stdout, p.stderr))
    # an unknown name is an error, never dropped: "--need connectorz" checked nothing and passed (review 2026-12-15, B11-3)
    for need in ("connectorz", "web,connectorz", ""):
        p = subprocess.run([sys.executable, "-I", os.path.join(plat, "sandbox_selfcheck.py"), "verify", "--need", need],
                           capture_output=True, text=True, timeout=60)
        ok(f"verify --need {need!r}: refused (exit 2), the unknown or missing name said", p.returncode == 2
           and "--need" in p.stdout + p.stderr, (p.returncode, p.stdout, p.stderr))
finally:
    for dp, dn, fn in os.walk(W):
        for n in dn:
            try:
                os.chmod(os.path.join(dp, n), 0o755)
            except OSError:
                pass
    shutil.rmtree(W, ignore_errors=True)
done()
