#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every Looking Glass unit file at once: deploy/service_unit.py check --all names each installed unit (the web
service, the unusual-activity and connectors workers with their timers, the update helper with its path unit) that is
out of date and writes data/units_state.json; the administrators' bell (system_alerts.py, unit_check.py) and
Security -> Service files then name them and the one command; install --all shows every change, asks once, keeps the
old files, and runs ONE sudo that copies them in, reloads systemd and restarts the web service (its file changed) and
the timers and path unit that changed, never a worker's or the update helper's own .service; --dry-run changes
nothing; health reports a unit its start check refused ("skipped due to exec condition", ConditionResult=no) as an
ERROR. Gates: the update runs check --all; reload.sh and the installer report a refused start as an ERROR;
TROUBLESHOOTING.md quotes systemd's line; Updating gives install --all. F: a unit kind that is not installed (the
organisational patterns timer on an updated installation) is left out by check --all and never added by install --all;
Updating and TROUBLESHOOTING give its one sudo step.
No sudo and no real systemd: a temporary unit folder (LG_SYSTEMD_DIR) and stand-ins for sudo and systemctl that only
write what they were asked.
Run: .venv/bin/python tests/check_units_install_all.py"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(os.path.dirname(PLAT), "docs")
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


def read(p):
    try:
        with open(p, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


W = tempfile.mkdtemp(prefix="lg-units-")
try:
    plat = os.path.join(W, "lg", "platform")
    os.makedirs(os.path.join(plat, "data"))
    shutil.copytree(os.path.join(PLAT, "deploy"), os.path.join(plat, "deploy"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.service", "*.timer", "*.path"))
    sysd, fake = os.path.join(W, "systemd"), os.path.join(W, "bin")
    os.makedirs(sysd)
    os.makedirs(fake)
    log, mode = os.path.join(W, "calls.log"), os.path.join(W, "show.mode")
    with open(os.path.join(fake, "sudo"), "w") as fh:
        fh.write(f'#!/bin/sh\necho "sudo $*" >> {log}\nexec "$@"\n')
    with open(os.path.join(fake, "systemctl"), "w") as fh:
        fh.write(f'#!/bin/sh\necho "systemctl $*" >> {log}\n'
                 f'if [ "$1" = show ]; then if [ -f {mode} ]; then cat {mode}; else printf "LoadState=loaded\\nActiveState=active\\n'
                 f'SubState=running\\nResult=success\\nNRestarts=0\\nConditionResult=yes\\n'
                 # a timer's and the path unit's health (service_unit.py unit_started): enabled, a next run
                 f'UnitFileState=enabled\\nNextElapseUSecRealtime=Thu 2026-12-10 06:00:00 UTC\\n"; fi; fi\nexit 0\n')
    with open(os.path.join(fake, "journalctl"), "w") as fh:
        fh.write("#!/bin/sh\necho 'Looking Glass not started: a code file links to a writable place: platform/evil.py -> /tmp/x'\n")
    for n in ("sudo", "systemctl", "journalctl"):
        os.chmod(os.path.join(fake, n), 0o755)
    env = dict(os.environ, LG_SYSTEMD_DIR=sysd, PATH=fake + os.pathsep + "/usr/bin:/bin", PIPELINE_DIR=os.path.join(W, "none"))
    env.pop("LG_SYSTEMD_USER", None)
    su = os.path.join(plat, "deploy", "service_unit.py")
    user = os.environ.get("USER") or "nobody"

    def modes(folder, names):
        return {n: oct(stat.S_IMODE(os.stat(os.path.join(folder, n)).st_mode)) for n in names}

    def su_run(*args, umask=-1):
        p = subprocess.run([sys.executable, su, *args], capture_output=True, text=True, env=env,
                           stdin=subprocess.DEVNULL, timeout=120, umask=umask)
        return p.returncode, p.stdout + p.stderr

    # the units as an older release wrote them: this release's, each with one difference
    sys.path.insert(0, os.path.join(plat, "deploy"))
    import service_unit as SU  # noqa: E402  (the copy in the throwaway folder: PROJECT is that folder)
    if SU.PROJECT != plat:
        import importlib.util
        spec = importlib.util.spec_from_file_location("lg_su_copy", su)
        SU = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(SU)
    web_new = SU.render(read(SU.TEMPLATE), user, plat, "127.0.0.1:8443", pdir="")
    olds = {
        "looking-glass.service": "\n".join(ln for ln in web_new.splitlines() if not ln.startswith("ExecCondition=")) + "\n",
    }
    for kind, part in (("unusual", "service"), ("unusual", "timer"), ("connectors", "service"), ("connectors", "timer"),
                       ("update", "service"), ("update", "path"), ("hostpat", "service"), ("hostpat", "timer")):
        name = f"looking-glass-{kind}"
        new = SU.render_unit(read(os.path.join(plat, "deploy", f"{SU.HELPER_TEMPLATES[kind]}.{part}.template")), kind, user,
                             plat, SU._helper_root(plat) if kind == "update" else None, name, pdir="")
        if (kind, part) in (("unusual", "service"), ("connectors", "service")):
            new = "\n".join(ln for ln in new.splitlines() if not ln.startswith("ExecCondition=")) + "\n"
        elif (kind, part) == ("unusual", "timer"):
            new = new.replace("OnUnitActiveSec=1h", "OnUnitActiveSec=2h")
        olds[f"{name}.{part}"] = new
    for n, text in olds.items():
        with open(os.path.join(sysd, n), "w", encoding="utf-8") as fh:
            fh.write(text)
    old_ones = {"looking-glass.service", "looking-glass-unusual.service", "looking-glass-unusual.timer",
                "looking-glass-connectors.service"}

    print("A. check --all")
    rc, out = su_run("check", "--all")
    named = {ln.split()[0] for ln in out.splitlines() if "OUT OF DATE" in ln}
    ok("exit 3; exactly the four changed units named OUT OF DATE; the others up to date",
       rc == 3 and named == old_ones and out.count("up to date") >= 3, (rc, out[-1500:]))
    ok("...and the one command given: deploy/service_unit.py install --all", "deploy/service_unit.py install --all" in out, out[-400:])
    st = json.loads(read(os.path.join(plat, "data", "units_state.json")) or "{}")
    ok("data/units_state.json: the units out of date, no unit text", set(st.get("out_of_date") or []) == old_ones
       and "ExecCondition" not in json.dumps(st), st)

    print("\nB. the bell and Settings")
    import unit_check
    b = unit_check.bell(plat)
    ok("the bell: one problem alert for the administrators naming the units and install --all, linking to Settings",
       len(b) == 1 and b[0]["problem"] and b[0]["perms"] == ("settings",) and "install --all" in b[0]["text"]
       and all(u in b[0]["text"] for u in old_ones) and b[0]["link"] == "/security#cardUnits", b)
    try:
        import system_alerts
        cur = system_alerts.Alerts(plat).current()
        ok("system_alerts: the alert is among the bell's", any(a.get("key", "").startswith("units-out-of-date:") for a in cur),
           [a.get("key") for a in cur])
    except Exception as e:                                   # noqa: BLE001
        ok("system_alerts: the alert is among the bell's", False, f"{type(e).__name__}: {e}")
    v = unit_check.view(plat)
    html = read(os.path.join(PLAT, "templates", "security.html"))     # the card is on the Security page (item 8 phase 1)
    ok("Security -> Service files: a card for administrators with the units, what changed, the command and health",
       'id="cardUnits"' in html and "lg_units()" in html and "u.out_of_date" in html and "u.command" in html
       and "service_unit.py health" in html and set(v["out_of_date"]) == old_ones and v["command"].endswith("install --all"), v)
    try:
        import jinja2
        start = html.index("{% if \"settings\" in lg_perms and lg_units is defined %}")
        block = html[start:html.index("{% endif %}", html.index("</section>", start)) + len("{% endif %}")]
        page = jinja2.Environment(autoescape=True).from_string(block).render(lg_perms=["settings"], lg_units=lambda: v)
        ok("...the card as drawn names every out-of-date unit and the command",
           all(u in page for u in old_ones) and "deploy/service_unit.py install --all" in page, page[-600:])
        page2 = jinja2.Environment(autoescape=True).from_string(block).render(lg_perms=["view"], lg_units=lambda: v)
        ok("...and is not drawn for an account without the Settings permission", "cardUnits" not in page2)
    except (ImportError, ValueError) as e:
        ok("the card's block can be drawn on its own", False, e)
    feat = read(os.path.join(PLAT, "features.py"))
    ok("features.py installs unit_check (the Settings card's facts)", "unit_check.install(app" in feat)

    print("\nC. install --all")
    before = {n: read(os.path.join(sysd, n)) for n in olds}
    rc, out = su_run("install", "--all", "--dry-run")
    ok("--dry-run: shows each change, exit 3, writes nothing, no sudo",
       rc == 3 and "+ExecCondition=" in out and "Dry run" in out and not os.path.exists(log)
       and before == {n: read(os.path.join(sysd, n)) for n in olds}, (rc, out[-500:]))
    rc, out = su_run("install", "--all")
    ok("without --yes and no terminal: nothing changed, the steps shown, exit 3", rc == 3 and not os.path.exists(log)
       and "systemctl daemon-reload" in out
       and before == {n: read(os.path.join(sysd, n)) for n in olds}, (rc, out[-300:]))
    rc, out = su_run("install", "--all", "--yes")
    calls = read(log).splitlines()
    sudos = [c for c in calls if c.startswith("sudo ")]
    ok("--yes: exit 0, ONE sudo for every step", rc == 0 and len(sudos) == 1, (rc, out[-800:], calls))
    now = {n: read(os.path.join(sysd, n)) for n in olds}
    ok("every out-of-date unit now holds this release's file; the up-to-date ones untouched",
       all(now[n] != before[n] for n in old_ones) and all(now[n] == before[n] for n in olds if n not in old_ones)
       and "ExecCondition=" in now["looking-glass.service"] and "OnUnitActiveSec=1h" in now["looking-glass-unusual.timer"], now)
    ok("systemd reloaded; the web service and the changed timer restarted",
       "systemctl daemon-reload" in calls and "systemctl restart looking-glass.service" in calls
       and "systemctl restart looking-glass-unusual.timer" in calls, calls)
    ok("...never a worker's or the update helper's own .service restarted or started",
       not any(c.startswith("systemctl restart") and c.split()[-1] in ("looking-glass-unusual.service",
               "looking-glass-connectors.service", "looking-glass-update.service", "looking-glass-hostpat.service")
               for c in calls)
       and not any(c.startswith("systemctl start") for c in calls), calls)
    kept = [d for d in os.listdir(os.path.join(plat, "backups")) if d.startswith("service-")]
    ok("the old files kept in backups/service-<time>/", len(kept) == 1 and sorted(os.listdir(os.path.join(plat, "backups", kept[0])))
       == sorted(old_ones) and read(os.path.join(plat, "backups", kept[0], "looking-glass.service")) == before["looking-glass.service"], kept)
    st = json.loads(read(os.path.join(plat, "data", "units_state.json")) or "{}")
    ok("the state written again: nothing out of date, so the bell is empty", st.get("out_of_date") == [] and not unit_check.bell(plat), st)
    os.remove(log)
    rc, out = su_run("install", "--all", "--yes")
    ok("run again: 'up to date', exit 0, no sudo", rc == 0 and "up to date" in out and not os.path.exists(log), (rc, out[-300:]))

    # the file made in deploy/ keeps the user's own mode; the installed unit is 644 all the same
    staged = os.path.join(plat, "deploy")
    for args, names in ((("install", "--all", "--yes"), sorted(old_ones)), (("install", "--yes"), ["looking-glass.service"])):
        for n in names:
            os.remove(os.path.join(staged, n))
            with open(os.path.join(sysd, n), "w", encoding="utf-8") as fh:
                fh.write(olds[n])
        rc, out = su_run(*args, umask=0o077)
        got = modes(staged, names), modes(sysd, names)
        ok(f"{' '.join(args)} with umask 077: 600 in deploy/, 644 where systemd reads it",
           rc == 0 and got == (dict.fromkeys(names, "0o600"), dict.fromkeys(names, "0o644")), (rc, got, out[-400:]))
    made = ["web.service", "unusual.timer"]
    who = ("--user", user, "--project", plat)
    rcs = [su_run("render", *who, "--bind", "127.0.0.1:8443", "--out", os.path.join(W, made[0]), umask=0o077),
           su_run("render-unit", "--kind", "unusual", "--part", "timer", *who, "--out", os.path.join(W, made[1]), umask=0o077)]
    ok("render and render-unit with umask 077: the file is its owner's alone (600)",
       [r[0] for r in rcs] == [0, 0] and modes(W, made) == dict.fromkeys(made, "0o600"), rcs)

    print("\nD. health: a unit its start check refused is an ERROR")
    rc, out = su_run("health")
    ok("every unit active (the stand-in): exit 0, each 'ok'", rc == 0 and "ERROR" not in out and out.count("ok") >= 4, out)
    with open(mode, "w") as fh:
        fh.write("LoadState=loaded\nActiveState=inactive\nSubState=dead\nResult=success\nNRestarts=0\nConditionResult=no\n")
    rc, out = su_run("health")
    ok("ConditionResult=no and inactive: ERROR 'skipped due to exec condition', the check's journal line, exit 5",
       rc == 5 and "ERROR" in out and "skipped due to exec condition" in out and "Looking Glass not started" in out
       and "TROUBLESHOOTING" in out, out)

    print("\nE. gates: the update, reload.sh, the installer, the docs")
    upd = read(os.path.join(PLAT, "deploy", "update_libraries.sh"))
    ok("every update runs service_unit.py check --all (names out-of-date units, writes the state)", "service_unit.py check --all" in upd)
    rl = read(os.path.join(PLAT, "deploy", "reload.sh"))
    ok("reload.sh (the update's health check): ConditionResult=no is 'ERROR: ... skipped due to exec condition', exit 1",
       "ConditionResult" in rl and "ERROR: $svc was skipped due to exec condition" in rl)
    inst = read(os.path.join(os.path.dirname(PLAT), "install.sh"))
    ok("install.sh: a refused start is an ERROR 'skipped due to exec condition'",
       "ConditionResult" in inst and "skipped due to exec condition" in inst, "install.sh" if inst else "install.sh not found")
    for sh in ("unusual_timer.sh", "connectors_timer.sh", "update_helper.sh"):
        ok(f"deploy/{sh} status reports through service_unit.py health", "service_unit.py\" health" in read(os.path.join(PLAT, "deploy", sh)))
    tr = read(os.path.join(DOCS, "TROUBLESHOOTING.md"))
    ok("docs/TROUBLESHOOTING.md quotes systemd's \"Skipped due to 'exec-condition'\" with the cause and the fix",
       "Skipped due to 'exec-condition'." in tr and "### Skipped due to exec condition" in tr and "--quarantine" in tr
       and "install --all" in tr, "TROUBLESHOOTING.md" if tr else "not found")
    ins = read(os.path.join(DOCS, "INSTALLATION.md"))
    at = ins.find("\n## Updating")
    end = ins.find("\n## ", at + 5) if at >= 0 else -1
    upd_part = ins[at:end if end > 0 else len(ins)] if at >= 0 else ""
    ok("docs/INSTALLATION.md, Updating: the install --all step", "service_unit.py install --all" in upd_part)
    ok("no em dash in the new troubleshooting page", chr(0x2014) not in tr)

    print("\nF. a unit kind not installed (the organisational patterns timer on an updated installation): REQUIRED now")
    # (reversed 2026-12-09, hostpat_inst part B: install and every update set up every unit the product ships)
    if os.path.exists(mode):
        os.remove(mode)
    hp = ("looking-glass-hostpat.service", "looking-glass-hostpat.timer")
    for n in hp:
        os.remove(os.path.join(sysd, n))
    if os.path.exists(log):
        os.remove(log)
    rc, out = su_run("check", "--all")
    ok("check --all: both hostpat units named MISSING, exit 3, with the one command (install --all)",
       rc == 3 and all(f"{n}" in out for n in hp) and out.count("MISSING") >= 2 and "install --all" in out, (rc, out[-600:]))
    st = json.loads(read(os.path.join(plat, "data", "units_state.json")) or "{}")
    ok("data/units_state.json: missing = the two, also named for the bell (out_of_date)",
       sorted(st.get("missing") or []) == sorted(hp) and set(hp) <= set(st.get("out_of_date") or []), st)
    rc, out = su_run("install", "--all", "--yes")
    calls = read(log).splitlines()
    sudos = [c for c in calls if c.startswith("sudo ")]
    ok("install --all ADDS them: exit 0, ONE sudo, both files written as this release renders them",
       rc == 0 and len(sudos) == 1 and all(os.path.isfile(os.path.join(sysd, n)) for n in hp)
       and "OnUnitActiveSec=1h" in read(os.path.join(sysd, "looking-glass-hostpat.timer")), (rc, out[-600:], calls))
    # (every hour since 2026-12-11, Start of work: it was a daily OnCalendar= before)
    ok("...the timer enabled and started (enable --now), its worker's .service never started or enabled by name",
       "systemctl enable --now looking-glass-hostpat.timer" in calls
       and not any(("start" in c or "enable" in c) and c.split()[-1] == "looking-glass-hostpat.service" for c in calls), calls)
    os.remove(log)
    rc, out = su_run("install", "--all", "--yes")
    ok("run again: up to date, exit 0, no sudo", rc == 0 and "up to date" in out and not os.path.exists(log), (rc, out[-300:]))
    for n in hp:
        os.remove(os.path.join(sysd, n))
    with open(os.path.join(plat, ".env"), "w") as fh:
        fh.write("LG_SKIP_UNITS=hostpat\n")
    rc, out = su_run("check", "--all")
    ok("LG_SKIP_UNITS=hostpat: check --all says skipped, not MISSING (exit 0)",
       rc == 0 and "skipped (LG_SKIP_UNITS)" in out and "MISSING" not in out, (rc, out[-400:]))
    rc, out = su_run("install", "--all", "--yes")
    ok("...and install --all adds nothing: no sudo, no hostpat file", rc == 0 and not os.path.exists(log)
       and not any("hostpat" in n for n in os.listdir(sysd)), (rc, out[-300:]))
    os.remove(os.path.join(plat, ".env"))
    ok("docs/INSTALLATION.md, Updating: one command (deploy/update.sh), the skip switches, no manual hostpat step",
       "deploy/update.sh" in upd_part and "LG_SKIP_UNITS" in upd_part and "never adds a new one" not in upd_part)
    ok("docs/TROUBLESHOOTING.md: 'No pattern day yet' gives deploy/update.sh --units-only",
       "### No pattern day yet" in tr and "deploy/update.sh --units-only" in tr.split("### No pattern day yet", 1)[-1][:1500])
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
