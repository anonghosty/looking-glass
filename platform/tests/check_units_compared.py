#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/service_unit.py check --all says "up to date" only of what it compared, and exits 0 only when every installed
Looking Glass unit was compared and is up to date:
1. every unit file here runs another folder (nothing compared): exit 5, "Nothing was compared", never "Every Looking
   Glass unit is up to date";
2. the web service is this folder's and current, the helpers run another folder: exit 5, the count up to date and the
   count not compared;
3. every unit is this folder's and current: exit 0, "Every Looking Glass unit is up to date" (as before);
4. no unit installed: exit 4 (as before); one out of date: exit 3 (as before);
5. the source rule: cmd_check_all returns 0 only after the not-compared rows were looked at.
No sudo and no real systemd: a temporary unit folder (LG_SYSTEMD_DIR) and stand-ins for sudo and systemctl.
Run: .venv/bin/python tests/check_units_compared.py"""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


def read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


W = tempfile.mkdtemp(prefix="lg-units-compared-")
try:
    plat = os.path.join(W, "lg", "platform")
    other = os.path.join(W, "elsewhere", "platform")             # another installation's folder (made-up)
    for p in (plat, other):
        os.makedirs(os.path.join(p, "data"))
    shutil.copytree(os.path.join(PLAT, "deploy"), os.path.join(plat, "deploy"),
                    ignore=shutil.ignore_patterns("__pycache__", "*.service", "*.timer", "*.path"))
    sysd, fake = os.path.join(W, "systemd"), os.path.join(W, "bin")
    os.makedirs(sysd)
    os.makedirs(fake)
    for n in ("sudo", "systemctl", "journalctl"):
        with open(os.path.join(fake, n), "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(os.path.join(fake, n), 0o755)
    env = dict(os.environ, LG_SYSTEMD_DIR=sysd, PATH=fake + os.pathsep + "/usr/bin:/bin", PIPELINE_DIR=os.path.join(W, "none"))
    env.pop("LG_SYSTEMD_USER", None)
    su = os.path.join(plat, "deploy", "service_unit.py")
    spec = importlib.util.spec_from_file_location("lg_su_compared", su)
    SU = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(SU)
    user = os.environ.get("USER") or "nobody"

    def units(project):
        # every kind service_unit.py knows (UNIT_KINDS), not a fixed list (suitefix 2026-12-10: hostpat_a/b added the
        # hostpat kind; a fixed list left its two units MISSING, exit 3, in rows 2 and 3)
        out = {"looking-glass.service": SU.render(read(SU.TEMPLATE), user, project, "127.0.0.1:8443", pdir="")}
        for kind, part in ((k, p) for k, _sfx, parts in SU.UNIT_KINDS if k != "web" for p in parts):
            out[f"looking-glass-{kind}.{part}"] = SU.render_unit(
                read(os.path.join(plat, "deploy", f"{SU.HELPER_TEMPLATES[kind]}.{part}.template")), kind, user, project,
                SU._helper_root(project) if kind == "update" else None, f"looking-glass-{kind}", pdir="")
        return out

    def install(texts):
        for n in os.listdir(sysd):
            os.remove(os.path.join(sysd, n))
        for n, t in texts.items():
            with open(os.path.join(sysd, n), "w", encoding="utf-8") as fh:
                fh.write(t)

    def check_all():
        p = subprocess.run([sys.executable, su, "check", "--all"], capture_output=True, text=True, env=env,
                           stdin=subprocess.DEVNULL, timeout=120)
        return p.returncode, p.stdout + p.stderr

    mine, theirs = units(plat), units(other)
    kinds = {k for k, _s, _p in SU.UNIT_KINDS}
    ok("the made-up units cover every unit kind service_unit.py knows (UNIT_KINDS), each part",
       len(mine) == sum(len(p) for _k, _s, p in SU.UNIT_KINDS) and all(any(f"looking-glass-{k}." in n for n in mine) for k in kinds - {"web"}),
       sorted(mine))

    print("1. Every unit here runs another folder: nothing compared")
    install(theirs)
    rc, out = check_all()
    ok("exit 5 (not confirmed), 'Nothing was compared', never 'Every Looking Glass unit is up to date'",
       rc == 5 and "Nothing was compared" in out and "Every Looking Glass unit is up to date" not in out, (rc, out[-1200:]))
    ok("...each unit named as not compared", out.count("not compared") >= len(theirs), out[-1200:])

    print("2. The web service compared and current, the helpers another folder's")
    install(dict(theirs, **{"looking-glass.service": mine["looking-glass.service"]}))
    rc, out = check_all()
    ok(f"exit 5, the one up to date and the {len(theirs) - 1} not compared counted, never 'Every ... up to date'",
       rc == 5 and "1 unit file(s) up to date" in out and f"{len(theirs) - 1} Looking Glass unit file(s) here were not compared" in out
       and "Every Looking Glass unit is up to date" not in out, (rc, out[-1200:]))

    print("3. Every unit this folder's and current")
    install(mine)
    rc, out = check_all()
    ok("exit 0, 'Every Looking Glass unit is up to date' (as before)", rc == 0 and "Every Looking Glass unit is up to date" in out,
       (rc, out[-1200:]))

    print("4. As before: none installed, one out of date")
    install({})
    rc, out = check_all()
    ok("no unit: exit 4", rc == 4, (rc, out[-600:]))
    install(dict(mine, **{"looking-glass-unusual.timer": mine["looking-glass-unusual.timer"].replace("OnUnitActiveSec=1h",
                                                                                                    "OnUnitActiveSec=2h")}))
    rc, out = check_all()
    ok("one out of date: exit 3, named OUT OF DATE", rc == 3 and "OUT OF DATE" in out, (rc, out[-600:]))

    print("5. The rule in the source")
    src = read(os.path.join(PLAT, "deploy", "service_unit.py"))
    body = re.search(r"def cmd_check_all\(.*?(?=\ndef )", src, re.S)
    b = body.group(0) if body else ""
    ok("cmd_check_all: 'up to date' (return 0) only after the rows not compared were looked at",
       "return 5" in b and b.find("return 5") < b.find("Every Looking Glass unit is up to date"), b[:300])
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} unit comparison checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
