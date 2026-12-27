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
- a pipeline's folder that a further account could change, or could have put there (service_unit.py pipeline_place,
  pipeline_code): nothing of it is shown to the services, started or updated; with one account all is as it was
- the installer keeps its copies of database/.env in database/env_backups/ (mode 700), never beside .env
Throwaway folders only; no systemd, no sudo. Run: .venv/bin/python tests/check_unit_pipeline_secrets.py"""
import contextlib
import io
import os
import re
import shutil
import sys
import tempfile
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(PLAT, "deploy"), HERE, PLAT]
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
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

    print("== a pipeline's folder that a further account could change")
    me, top = os.geteuid(), os.path.realpath(os.path.join(root, "a"))
    db, name = os.path.realpath(db), "shadowserver_pipeline.py"
    for n in ("shared", "bin"):
        os.mkdir(os.path.join(db, n), 0o700)
    for n in ("run.sh", "bin/tool"):
        open(os.path.join(db, n), "w").close()
    bind = f"BindReadOnlyPaths=-{db}/shared"

    def owned(owners):
        real = os.stat

        def stat_(path, *a, **kw):
            st = real(path, *a, **kw)
            if not isinstance(path, (str, os.PathLike)) or os.fspath(path) not in owners:
                return st
            return SimpleNamespace(**{**{k: getattr(st, k) for k in dir(st) if k.startswith("st_")}, "st_uid": owners[os.fspath(path)]})
        return mock.patch.object(os, "stat", stat_)

    def answers():
        """(what pipeline_place says, what pipeline_code says, is shared/ shown in the unit, is the rest of the folder hidden)."""
        lines = render(plat).splitlines()
        none = lambda *_a: ("nothing answers this", "")                # noqa: E731  (an older release)
        return (getattr(SU, "pipeline_place", none)(plat), getattr(SU, "pipeline_code", none)(plat, name), bind in lines,
                f"TemporaryFileSystem={db}:ro" in lines and want in lines)
    yes = ((db, ""), (os.path.join(db, name), ""), True, True)
    ok("one account: the services see shared/ alone, and the pipeline's code may be started", answers() == yes, answers())
    for rel, place in (("", True), ("shared", True), (name, False), ("run.sh", False), ("bin/tool", False)):
        x = os.path.join(db, rel).rstrip("/")
        was = os.stat(x).st_mode & 0o7777
        os.chmod(x, was | 0o002)
        got = answers()
        os.chmod(x, was)
        ok(f"every account can write {os.path.relpath(x, top)}: nothing there is started, with its path"
           + ("; the services see nothing of the folder" if place else "; shared/ is still shown"),
           got[1][0] is None and f"can change {x}" in got[1][1] and (got[0][0] is None) == place and got[2] == (not place) and got[3], got)
    os.rename(os.path.join(db, "shared"), os.path.join(top, "else"))
    os.symlink(os.path.join(top, "else"), os.path.join(db, "shared"))
    got = answers()
    ok("shared/ is a link: the same", got[0][0] is None and "is a link" in got[0][1] and not got[2] and got[3], got)
    os.remove(os.path.join(db, "shared"))
    os.rename(os.path.join(top, "else"), os.path.join(db, "shared"))
    os.chmod(top, 0o1777)
    ok("in a folder where every account may write (sticky), of this account: as before", answers() == yes, answers())
    with owned({db: me + 1}):
        got = answers()
    ok("…of another account there: no, whoever comes first makes such a folder", got[0][0] is None and "could be another account's" in got[0][1]
       and got[1][0] is None and not got[2] and got[3], got)
    os.chmod(top, 0o755)
    with owned({db: me + 1, os.path.join(db, "shared"): me + 1}):
        got = answers()
    ok("two accounts, in a folder of the platform's: yes", got == yes, got)
    env_file = os.path.join(plat, ".env")
    open(env_file, "w").write(f"PIPELINE_DIR={other}\n")
    with owned({db: me + 1}):
        why = getattr(SU, "pipeline_code", lambda *_a: ("nothing answers this", ""))(plat, name, db)
    ok("PIPELINE_DIR names another folder: the one beside, of another account, is not started", why[0] is None
       and "names another folder than" in why[1], why)
    os.remove(env_file)
    got = []
    with mock.patch.object(SU, "PROJECT", plat), mock.patch.object(os, "geteuid", lambda: 0), contextlib.redirect_stdout(io.StringIO()) as said:
        for folder, mode in ((db, 0o755), (db, 0o777), (os.path.join(root, "none"), None)):
            if mode:
                os.chmod(folder, mode)
            got.append(SU.main(["pipeline-code", name, "--folder", folder]))
    ok("the command the shell scripts ask with, also as root: 0 with the path, 5 with the reason, 6 when there is none", got == [0, 5, 6]
       and said.getvalue().splitlines()[0] == os.path.join(db, name) and f"can change {db}" in said.getvalue().splitlines()[1], (got, said.getvalue()))
    roots, out = [], os.path.join(root, "helper.service")
    for mode in (0o755, 0o777):
        os.chmod(db, mode)
        with contextlib.redirect_stdout(io.StringIO()) as said:
            rc = SU.main(["render-unit", "--kind", "update", "--part", "service", "--user", "lgcheck", "--project", plat, "--out", out])
        roots.append((rc, SU._helper_root(plat), "WARNING: updates from Settings can change the platform's folder only" in said.getvalue()))
    ok("an update from Settings may change the folder above the platform only when the pipeline there is its own; else that is said",
       roots == [(0, os.path.dirname(plat), False), (0, plat, True)], roots)
    text = render(plat, pdir=db)
    os.makedirs(os.path.join(root, "systemd2"))
    open(os.path.join(root, "systemd2", "lg-check-unit.service"), "w").write(text)
    with mock.patch.multiple(SU, SYSTEMD_DIR=os.path.join(root, "systemd2"), PROJECT=plat):
        state, _cur, rendered, _ = SU.compare("lg-check-unit")
    ok("a unit written before, with shared/ in it: out of date while the folder is not used", bind in text.splitlines() and state == "old"
       and bind not in rendered.splitlines(), (state, lines_of(rendered or "", "BindReadOnlyPaths")))
    os.chmod(db, 0o755)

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
