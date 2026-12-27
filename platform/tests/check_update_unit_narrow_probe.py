#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The update helper's unit with data/ read-only (deploy/looking-glass-update.service.template), on a REAL system unit.

As root on a maintainer's test machine with a system systemd (LG_PROBE_USER=csirt): a throwaway copy of the release
in that user's home, its update unit rendered from the template (deploy/service_unit.py render-unit) and installed into
/etc/systemd/system, its ExecStart replaced (a drop-in) by this file's --inside part, which does inside the unit's
sandbox every kind of write an update makes, and tries the ones it must not:
- allowed: the code folders (git's checkout writes, at the top and in platform/) and data/update/ (its state, its
  audit entries queued for the web service: audit_queue.py, manage/backup.sh's status, the unit's own start check:
  sandbox_selfcheck.py run --kind update, data/update/sandbox_selfcheck.json);
- refused: every other part of data/: data/users.json, data/sessions.json, the audit log (data/audit.log, and the
  chain written directly), data/findings.json, data/backup_status.json, data/audit_signing/, a new file or folder.
Each result is written to data/update/narrow_probe.json and read back here. Not root, or no system manager: FAIL.
Run: LG_PROBE_USER=csirt .venv/bin/python tests/check_update_unit_narrow_probe.py (as root)"""
import json
import os
import sys
import time


def inside(plat):
    """In the unit's sandbox, as the installation's user: every write, and what happened."""
    data = os.path.join(plat, "data")
    out = {}

    def tryit(name, fn):
        try:
            fn()
            out[name] = "allowed"
        except OSError as e:
            out[name] = f"refused ({e.errno})"

    def new_file(p):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        os.unlink(p)

    def replace_in(folder, name):
        tmp = os.path.join(folder, f".{name}.{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.write(fd, b"{}")
        os.close(fd)
        os.replace(tmp, os.path.join(folder, name))

    sys.path.insert(0, plat)
    tryit("code: a file at the top (git checkout)", lambda: new_file(os.path.join(os.path.dirname(plat), ".probe-top")))
    tryit("code: a file in platform/ (git checkout)", lambda: new_file(os.path.join(plat, ".probe-plat")))
    tryit("data/update: its state", lambda: replace_in(os.path.join(data, "update"), "probe_state.json"))

    def queued():
        import audit_queue
        if not audit_queue.enqueue(data, "update", "update_checked", "probe", "the narrowed unit's probe"):
            raise OSError(13, "not queued")
    tryit("its audit entries: queued in data/update/audit_queue.jsonl", queued)
    tryit("data/update/backup_status.json (manage/backup.sh)", lambda: replace_in(os.path.join(data, "update"), "backup_status.json"))
    tryit("REFUSE: data/users.json (the accounts)", lambda: open(os.path.join(data, "users.json"), "a").close())
    tryit("REFUSE: data/sessions.json (the sessions)", lambda: open(os.path.join(data, "sessions.json"), "a").close())
    tryit("REFUSE: data/audit.log (the audit log), opened to add a line", lambda: open(os.path.join(data, "audit.log"), "a").close())
    tryit("REFUSE: data/findings.json replaced", lambda: replace_in(data, "findings.json"))
    tryit("REFUSE: data/audit_signing/ (the signing key's folder)", lambda: new_file(os.path.join(data, "audit_signing", ".probe")))

    def chain_direct():
        import audit_chain
        audit_chain.Chain(os.path.join(data, "audit.log")).append(
            {"t": round(time.time(), 3), "event": "update_checked", "user": "lg-test-probe", "target": "", "detail": "probe",
             "ip": "", "location": "", "ua": ""})
    tryit("REFUSE: writing the audit chain directly (only the web service writes it)", chain_direct)
    tryit("REFUSE: data/backup_status.json (the old place)", lambda: replace_in(data, "backup_status.json"))
    tryit("REFUSE: a new file elsewhere in data/", lambda: new_file(os.path.join(data, ".probe-elsewhere")))
    tryit("REFUSE: a new folder in data/", lambda: os.mkdir(os.path.join(data, "legacy-probe")))
    with open(os.path.join(data, "update", "narrow_probe.json"), "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    return 0


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == "--inside":
    sys.exit(inside(sys.argv[2]))

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _system_units as SU  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info != "" and not cond else ""), flush=True)


def stopped_probe(sig):
    """A child makes an Install (tests/_system_units.py) whose copy and outside folder are made-up, with a stand-in
    systemctl and systemd folder (no root, nothing real), and waits in try/finally: clean(); here it gets SIG.
    (exit code, copy left, outside folder left)."""
    import shutil
    import signal
    import subprocess
    import tempfile
    t = tempfile.mkdtemp(prefix="lg-check-stopped-")
    try:
        b, sysd, top, extra = (os.path.join(t, x) for x in ("bin", "systemd", "top", "lg-stopped-0123abcd-update"))
        for d in (b, sysd, top, extra):
            os.makedirs(d)
        with open(os.path.join(b, "systemctl"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(b, "systemctl"), 0o700)
        code = ("import os, signal, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"       # as a probe is started, also where this runs under nohup
                "signal.signal(signal.SIGHUP, signal.SIG_DFL)\n"
                f"sys.path.insert(0, {HERE!r})\n"
                "import _system_units as SU\n"
                f"SU.SYSTEMD_DIR = {sysd!r}\n"
                "i = SU.Install('stopped')\n"
                f"i.top, i.extra = {top!r}, [{extra!r}]\n"
                "try:\n"
                "    print('ready', flush=True)\n"
                "    time.sleep(60)\n"
                "finally:\n"
                "    i.clean()\n")
        env = dict(os.environ, PATH=b + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
                   LG_PROBE_USER=os.environ.get("LG_PROBE_USER") or pwd_name())
        p = subprocess.Popen([sys.executable, "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", "-c", code],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             env=env, start_new_session=True)
        line = p.stdout.readline().strip()
        if line != "ready":
            p.kill()
            return ("did not start", p.communicate()[1][-300:]), True, True
        p.send_signal(sig)
        try:
            p.wait(60)
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
        return p.returncode, os.path.exists(top), os.path.exists(extra)
    finally:
        shutil.rmtree(t, ignore_errors=True)


def pwd_name():
    """The ordinary user this runs as, or the one owning the platform folder (root: LG_PROBE_USER is set)."""
    import pwd
    u = pwd.getpwuid(os.getuid())
    return u.pw_name if u.pw_uid != 0 else pwd.getpwuid(os.stat(SU.PLAT).st_uid).pw_name


def made_up_leftovers():
    """earlier_leftovers() on a made-up /etc, /var/lib, /home and systemd folder: (found, planted)."""
    import shutil
    import tempfile
    t = tempfile.mkdtemp(prefix="lg-check-leftovers-")
    try:
        etc, var_lib, home, sysd = (os.path.join(t, x) for x in ("etc", "var_lib", "home", "systemd"))
        planted = [os.path.join(etc, "lg-probe-5629772b-ca"), os.path.join(var_lib, "lg-probe-5629772b-update"),
                   os.path.join(home, "csirt", "lg-skip-0a1b2c3d"), os.path.join(sysd, "lg-probe-5629772b.service"),
                   os.path.join(sysd, "lg-probe-5629772b-update.path"), os.path.join(sysd, "lg-probe-5629772b.service.d"),
                   os.path.join(sysd, "timers.target.wants", "lg-updnarrow-deadbeef-unusual.timer")]
        decoys = [os.path.join(etc, "looking-glass-ca"), os.path.join(etc, "lg-probe-5629772-ca"),
                  os.path.join(var_lib, "lg-probe-5629772bx-update"), os.path.join(home, "csirt", "looking-glass"),
                  os.path.join(home, "csirt", "lg-probe-results"), os.path.join(sysd, "looking-glass.service"),
                  os.path.join(sysd, "looking-glass-update.path"), os.path.join(sysd, "lg-probe-feedface.service")]
        for p in planted + decoys:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            if p.endswith((".d", "-ca", "-update")) or os.path.basename(p) in ("lg-skip-0a1b2c3d", "looking-glass", "lg-probe-results"):
                os.makedirs(p, exist_ok=True)
            else:
                open(p, "w").close()
        found = SU.earlier_leftovers((etc, var_lib, home, sysd), exclude=("lg-probe-feedface",))
        return found, sorted(planted)
    finally:
        shutil.rmtree(t, ignore_errors=True)


def unregistered_outside():
    """An Install (made-up /var/lib, /etc and systemd folder, a stand-in systemctl) whose update unit's state folder
    (systemd's StateDirectory=@NAME@: /var/lib/<name>-update) and CA copy (/etc/<name>-ca) exist but were never put
    in extra, as this probe's update unit leaves them: (left() before clean(), left() after clean(), expected)."""
    import shutil
    import tempfile
    t = tempfile.mkdtemp(prefix="lg-check-outside-")
    old = (SU.VAR_LIB if hasattr(SU, "VAR_LIB") else None, SU.ETC if hasattr(SU, "ETC") else None, SU.SYSTEMD_DIR,
           os.environ.get("PATH", ""))
    try:
        var_lib, etc, sysd, b = (os.path.join(t, x) for x in ("var_lib", "etc", "systemd", "bin"))
        for d in (var_lib, etc, sysd, b):
            os.makedirs(d)
        with open(os.path.join(b, "systemctl"), "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(b, "systemctl"), 0o700)
        SU.VAR_LIB, SU.ETC, SU.SYSTEMD_DIR = var_lib, etc, sysd
        os.environ["PATH"] = b + os.pathsep + old[3]
        i = SU.Install("outside")
        i.top = os.path.join(t, "top")
        os.makedirs(i.top)
        unit = f"{i.name}-update.service"
        open(os.path.join(sysd, unit), "w").close()
        i.units.append(os.path.join(sysd, unit))
        i.names.append(unit)
        want = sorted([os.path.join(var_lib, f"{i.name}-update"), os.path.join(etc, f"{i.name}-ca")])
        for p in want:
            os.makedirs(p)
        open(os.path.join(want[1], "mongo_ca.pem"), "w").close()
        before = [p for p in i.left() if p in want]
        i.clean()
        return before, [p for p in want if os.path.lexists(p)], want
    finally:
        if old[0] is not None:
            SU.VAR_LIB = old[0]
        if old[1] is not None:
            SU.ETC = old[1]
        SU.SYSTEMD_DIR = old[2]
        os.environ["PATH"] = old[3]
        shutil.rmtree(t, ignore_errors=True)


print("0. The probes' own clean-up (tests/_system_units.py; no root needed here)")
try:
    _b, _a, _w = unregistered_outside()
except Exception as e:                     # noqa: BLE001
    _b, _a, _w = [f"{type(e).__name__}: {e}"], ["?"], []
ok("left() sees the update unit's /var/lib/<name>-update (systemd's StateDirectory=) and /etc/<name>-ca though no "
   "check registered them, and clean() removes both", _b == _w and _a == [], {"seen": _b, "left after clean": _a, "made": _w})
import signal as _signal  # noqa: E402
for _sig, _nm in ((_signal.SIGTERM, "SIGTERM (the runner's timeout, systemctl stop)"), (_signal.SIGHUP, "SIGHUP")):
    try:
        _res = stopped_probe(_sig)
    except Exception as e:                 # noqa: BLE001  (a failing row, never a crash)
        _res = (f"{type(e).__name__}: {e}", True, True)
    ok(f"a probe stopped by {_nm} still runs its clean-up: its copy and its folder outside it are removed, exit 128+signal",
       _res[0] == 128 + _sig and not _res[1] and not _res[2], {"exit": _res[0], "copy left": _res[1], "outside folder left": _res[2]})
try:
    _found, _planted = made_up_leftovers()
except Exception as e:                     # noqa: BLE001
    _found, _planted = [f"{type(e).__name__}: {e}"], []
ok("earlier_leftovers() names what an earlier run left (/etc/<run>-ca, /var/lib/<run>-update, the home copy, its unit "
   "files, .d and *.wants links) and nothing else (the installation's own, a near name, the run excluded)",
   _found == _planted, {"found": _found, "planted": _planted})


def made_up_feed_sandbox():
    """earlier_leftovers() on a made-up /home: check_feed_verify_sandbox.py's lg-feed-sandbox-<8 hex> (a hyphenated
    tag) is found; near names are not. (found, planted)."""
    import shutil
    import tempfile
    t = tempfile.mkdtemp(prefix="lg-check-feedsandbox-")
    try:
        empty, home = os.path.join(t, "empty"), os.path.join(t, "home")
        os.makedirs(empty)
        planted = [os.path.join(home, "csirt", "lg-feed-sandbox-0a1b2c3d")]
        decoys = [os.path.join(home, "csirt", n) for n in ("lg-feed-sandboxx-0a1b2c3d", "lg-feed-other-0a1b2c3d",
                                                            "lg-feed-sandbox-0a1b2c3", "lg-feed-sandbox-0a1b2c3dz")]
        for p in planted + decoys:
            os.makedirs(p)
        return SU.earlier_leftovers((empty, empty, home, empty)), planted
    finally:
        shutil.rmtree(t, ignore_errors=True)


try:
    _found, _planted = made_up_feed_sandbox()
except Exception as e:                     # noqa: BLE001
    _found, _planted = [f"{type(e).__name__}: {e}"], []
ok("earlier_leftovers() finds a planted /home/<user>/lg-feed-sandbox-<8 hex> (check_feed_verify_sandbox.py's copy, a "
   "hyphenated tag) and no near name (lg-feed-sandboxx-, lg-feed-other-, 7 or 9 characters of id)",
   _found == _planted, {"found": _found, "planted": _planted})

can, why = SU.need_system()
ok("root with a running system manager", can, why)
if not can:
    print(f"\n{checks - len(fails)} of {checks} narrowed update unit checks passed; FAILED: {fails}")
    sys.exit(1)
_left = SU.earlier_leftovers()
ok("no earlier probe run left anything on this machine (its CA copy, state folder, copy or units; remove them first)",
   not _left, _left)
inst = SU.Install("updnarrow")
try:
    inst.copy(database=True, venv=True)
    plat = inst.plat
    tpl = open(os.path.join(plat, "deploy", "looking-glass-update.service.template"), encoding="utf-8").read()
    ok("the template carries the narrowed data/ (ReadOnlyPaths=@PROJECT@/data)", "ReadOnlyPaths=@PROJECT@/data" in tpl)
    for d in ("audit_signing", "update"):
        os.makedirs(os.path.join(plat, "data", d), exist_ok=True)
    for n in ("users.json", "sessions.json", "audit.log", "findings.json"):
        open(os.path.join(plat, "data", n), "a").close()
    inst.own()
    unit = f"{inst.name}-update.service"
    path = os.path.join(SU.SYSTEMD_DIR, unit)
    # rendered as the installation's user (service_unit.py --as-user: root only runs the sudo steps), into the copy;
    # the harness, root, installs it into the systemd folder, as an installation's sudo step does
    staged = os.path.join(plat, "deploy", unit)
    rc, so, se = SU.run([os.path.join(plat, ".venv", "bin", "python"), "-I", "-X",
                         "pycache_prefix=/dev/null/looking-glass-no-pycache", os.path.join(plat, "deploy", "service_unit.py"),
                         "render-unit", "--kind", "update", "--part", "service", "--user", inst.user, "--project", plat,
                         "--name", f"{inst.name}-update", "--out", staged,
                         "--as-user", inst.user], 120, cwd=plat)
    if rc == 0 and os.path.exists(staged):
        rc, so2, se2 = SU.run(["install", "-m", "644", staged, path], 60)
        so, se = so + so2, se + se2
    inst.units.append(path)
    inst.names.append(unit)
    ok("the update unit rendered from the template (as the user) and installed (by root)", rc == 0 and os.path.exists(path),
       se or so)
    os.makedirs(path + ".d", exist_ok=True)
    with open(os.path.join(path + ".d", "probe.conf"), "w", encoding="utf-8") as fh:
        fh.write("[Service]\nExecCondition=\nExecStart=\n"
                 f"ExecStart={os.path.join(plat, '.venv', 'bin', 'python')} -I {os.path.abspath(__file__).replace(SU.PLAT, plat)} --inside {plat}\n")
    SU.run(["systemctl", "daemon-reload"], 60)
    t0 = time.time()
    rc, so, se = SU.run(["systemctl", "start", unit], 600)
    ok("the unit ran (oneshot)", rc == 0, se or so)
    try:
        res = json.load(open(os.path.join(plat, "data", "update", "narrow_probe.json"), encoding="utf-8"))
    except (OSError, ValueError) as e:
        res = {"error": str(e)}
    for k, v in sorted(res.items()):
        want = "refused" if k.startswith("REFUSE") else "allowed"
        ok(f"{k}: {want}", str(v).startswith(want), v)
    sc = os.path.join(plat, "data", "update", "sandbox_selfcheck.json")
    ok("its own start check wrote data/update/sandbox_selfcheck.json (sandbox_selfcheck.py run --kind update)",
       os.path.exists(sc) and os.path.getmtime(sc) >= t0 - 1)
except Exception as _e:                    # noqa: BLE001  (any exception in the probe is a FAIL line, with why)
    ok(f"the probe ran to its end ({type(_e).__name__}: {_e})", False)
finally:
    inst.clean()
    ok("nothing left behind", inst.left() == [], inst.left())

print(f"\n{checks - len(fails)} of {checks} narrowed update unit checks passed" + (f"; FAILED: {fails}" if fails else ""))
SU.record_result(os.path.basename(__file__), not fails)       # the gate: tests/check_unit_probe_gate.py
sys.stdout.flush()
os._exit(1 if fails else 0)
