#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The web service's unit keeps the database pipeline's .env and the installer's copies of it out of the service's
reach (deploy/looking-glass.service.template @PIPELINE_SECRETS@, filled by deploy/service_unit.py render):
- with a pipeline beside the platform (../database or ../shadowserver holding shadowserver_pipeline.py), or named by
  PIPELINE_DIR in the platform's .env: InaccessiblePaths=-<pipeline>/.env -<pipeline>/env_backups
- with none: a comment, never an empty InaccessiblePaths= (which would clear the list before it)
- every other InaccessiblePaths line of the template is still there; no @...@ placeholder is left
- a folder name a unit file cannot carry (a space) is refused, never written
- `service_unit.py check` (compare) reports an installed unit without the line as out of date, the line in its diff
- the installer keeps its copies of database/.env in database/env_backups/ (mode 700), never beside .env
Throwaway folders only; no systemd, no sudo. Run: .venv/bin/python tests/check_unit_pipeline_secrets.py"""
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
import service_unit as SU  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


TEMPLATE = open(SU.TEMPLATE, encoding="utf-8").read()


def lines_of(text, key):
    return [ln for ln in text.splitlines() if ln.startswith(key + "=")]


def render(project, **kw):
    try:
        return SU.render(TEMPLATE, "lgcheck", project, "127.0.0.1:5000", **kw)
    except (TypeError, ValueError) as e:
        return f"ERROR {type(e).__name__}: {e}"


root = tempfile.mkdtemp(prefix="lg-unit-secrets-")
try:
    print("== the template asks for the line")
    ok("the template has the @PIPELINE_SECRETS@ line, after the other InaccessiblePaths",
       "\n@PIPELINE_SECRETS@\n" in TEMPLATE and TEMPLATE.find("@PIPELINE_SECRETS@") > TEMPLATE.find("InaccessiblePaths="))

    print("== a pipeline beside the platform")
    plat, db = os.path.join(root, "a", "platform"), os.path.join(root, "a", "database")
    os.makedirs(plat); os.makedirs(db)
    open(os.path.join(db, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
    u = render(plat)
    want = f"InaccessiblePaths=-{os.path.realpath(db)}/.env -{os.path.realpath(db)}/env_backups -{os.path.realpath(db)}/secrets"
    ok("the pipeline's .env and env_backups/ are hidden from the service", want in u.splitlines(), lines_of(u, "InaccessiblePaths"))
    ok("…the template's own InaccessiblePaths line stays", any("/run/dbus" in ln and ".ssh" in ln for ln in lines_of(u, "InaccessiblePaths")))
    ok("…no placeholder left", not re.search(r"@[A-Z_]+@", u), re.findall(r"@[A-Z_]+@", u))
    ok("…every InaccessiblePaths line names paths (none is empty, which would clear the list)",
       all(ln.split("=", 1)[1].strip() for ln in lines_of(u, "InaccessiblePaths")))
    ok("…and its paths are what systemd reads (paths_of)", {f"{os.path.realpath(db)}/.env", f"{os.path.realpath(db)}/env_backups"}
       <= set(SU.paths_of(SU.directives(u), "InaccessiblePaths")))

    print("== named by PIPELINE_DIR in the platform's .env")
    plat2, other = os.path.join(root, "b", "platform"), os.path.join(root, "elsewhere", "pipe")
    os.makedirs(plat2); os.makedirs(other)
    open(os.path.join(other, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
    open(os.path.join(plat2, ".env"), "w").write(f"ACCESS_MODE=local\nPIPELINE_DIR={other}\n")
    u = render(plat2)
    ok("PIPELINE_DIR's folder is the one hidden", f"InaccessiblePaths=-{os.path.realpath(other)}/.env "
       f"-{os.path.realpath(other)}/env_backups -{os.path.realpath(other)}/secrets" in u.splitlines(), lines_of(u, "InaccessiblePaths"))

    print("== no pipeline on this computer")
    plat3 = os.path.join(root, "c", "platform"); os.makedirs(plat3)
    u = render(plat3)
    ok("a comment in its place, no InaccessiblePaths line for it", SU.NO_PIPELINE in u.splitlines()
       and all(p.startswith(plat3 + "/") or not p.endswith(("/.env", "/env_backups"))
               for p in SU.paths_of(SU.directives(u), "InaccessiblePaths")), lines_of(u, "InaccessiblePaths"))
    ok("…never an empty InaccessiblePaths=", "\nInaccessiblePaths=\n" not in "\n" + u + "\n")
    u = render(plat, pdir="")
    ok("render(pdir='') says none too", SU.NO_PIPELINE in u.splitlines())

    print("== a folder name a unit file cannot carry")
    bad = os.path.join(root, "with space", "database"); os.makedirs(bad)
    open(os.path.join(bad, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
    u = render(plat, pdir=bad)
    ok("refused (ValueError), nothing written", u.startswith("ERROR ValueError"), u[:200])

    print("== service_unit.py check: an installed unit without the line is out of date")
    sysd = os.path.join(root, "systemd"); os.makedirs(sysd)
    new = SU.render(TEMPLATE, "lgcheck", SU.PROJECT, "127.0.0.1:5000")
    line = next((ln for ln in new.splitlines() if ("InaccessiblePaths=-" in ln and "/.env " in ln)
                 or ln == SU.NO_PIPELINE), "")
    old = "\n".join(ln for ln in new.splitlines() if ln != line) + "\n"
    open(os.path.join(sysd, "lg-check-unit.service"), "w").write(old)
    keep = SU.SYSTEMD_DIR
    SU.SYSTEMD_DIR = sysd
    try:
        state, cur, rendered, _ = SU.compare("lg-check-unit")
    finally:
        SU.SYSTEMD_DIR = keep
    ok("compare says 'old', and the new text holds the line", state == "old" and line and line in rendered.splitlines(),
       (state, line))

    print("== the installer keeps its copies of database/.env in env_backups/")
    inst = open(os.path.join(os.path.dirname(PLAT), "install.sh"), encoding="utf-8").read() \
        if os.path.isfile(os.path.join(os.path.dirname(PLAT), "install.sh")) else ""
    ok("install.sh makes database/env_backups (700) and copies .env there through env_backups.py --keep, never beside it",
       'install -d -m 700 "$DB_DIR/env_backups"' in inst
       and re.search(r'python3 -I (-X "\$\{LG_PYX[^}]*\}" )?"\$DB_DIR/env_backups\.py" --keep "\$DB_DIR/\.env" "\.env\.before-install-', inst)
       and '"$DB_DIR/.env.before-install-$(date' not in inst, "install.sh not found beside the platform" if not inst else "")
    # the launch may carry the no-cache option (R9: -X "${LG_PYX:-...}") between -I and the script
    ws = re.search(r'-I (-X "\$\{LG_PYX[^}]*\}" )?web_settings\.py', inst)
    ok("…and writes database/web_settings.json after database/.env", bool(ws)
       and ws.start() > inst.find('env_set "$DB_DIR/.env"'))
finally:
    shutil.rmtree(root, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} unit pipeline-secret checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
