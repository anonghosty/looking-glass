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


can, why = SU.need_system()
ok("root with a running system manager", can, why)
if not can:
    print(f"\n{checks - len(fails)} of {checks} narrowed update unit checks passed; FAILED: {fails}")
    sys.exit(1)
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
                         "--root", inst.top, "--name", f"{inst.name}-update", "--out", staged,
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
