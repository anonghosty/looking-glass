#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Symbolic links and second names (hard links) in the installation's folders. No database, no service: a throwaway
installation with made-up files only.

Fail closed: no symbolic link anywhere in the platform's or the pipeline's folder (any name, any depth, files and
folders; inside the libraries only links that stay in their environment or lead to no writable place; a link INSIDE a
data folder is reported and does not stop the start: tests/check_data_folder_links.py; stale_files.LINK_ALLOW is
empty) and no code file with a second name (outside data/, logs/, backups/; its other names found by inode). Each is HIGH at the start, in the daily check and
in verify_install.py (section I: the reviewer's folder link with a free name and hard link, and variants).

Python's imports, Flask's templates and static files and the web server follow a symbolic link, so the daily code check
(code_integrity.py) and deploy/verify_install.py report every link in a code folder, anywhere in the platform's static/
(static/data included), on the way to one of them (a linked static/, templates/ or database/tests/) and the module-like
names at the top, whatever it points to, also when it points to a file the release lists. A link that resolves into
data/, a unit's ReadWritePaths, /tmp, /var/tmp, /dev/shm, the home folder outside the installation or a folder every
account may write is HIGH: "a code file links to a writable place", with its own bell alert. An approval never keeps a
link; verify_install.py (plain compare and --fetch) names it CHANGED, moves it to quarantine (the link itself, never its
target) and --links-only exits 4 on a HIGH one; a fingerprint list that is a link is refused. At the start of the
service the links alone are looked at (start_links) in well under a second.
Before every start the unit runs verify_install.py --links-only with python -I as an ExecCondition: a normal
installation with its venv starts; a link to no writable place starts with one line; a link to a writable place exits
4 with one journal line (the link, its target, the --quarantine command); a linked verify_install.py or stale_files.py
is not run; an older unit is named out of date after an update and service_unit.py install writes the new one.
Gates: the walks in stale_files.py, code_integrity.py and verify_install.py never list files without the links beside
them (checked_files() always with checked_links()), never follow a link; this tree itself holds no such link.
Guard: verify_install.py never reads the administrators' kept files (data/code_approved.json): a file kept there is
still CHANGED for it, plain and with --fetch.
Run: .venv/bin/python tests/check_code_links.py"""
import ast
import builtins
import json
import os
import re
import shutil
import sys
import tempfile
import time

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(root, rel, text=None):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text is not None else f"content of {rel}\n")
    return p


def link(target, at):
    os.makedirs(os.path.dirname(at), exist_ok=True)
    os.symlink(target, at)
    return at


def unlink(p):
    if os.path.islink(p):
        os.remove(p)


import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402
import code_integrity as CI  # noqa: E402

W = tempfile.mkdtemp(prefix="lg-links-")
OLD_HOME = os.environ.get("HOME", "")
try:
    root = os.path.join(W, "lg")
    plat, db = os.path.join(root, "platform"), os.path.join(root, "database")
    SHIPPED = ["app.py", "auth.py", "run.sh", "templates/index.html", "templates/part/head.html", "static/js/a.js",
               "static/css/a.css", "static/data/field_labels.json", "static/fonts/f.txt", "tools/t.py", "tests/x.py",
               "manage/m.py"]
    for r in SHIPPED:
        put(plat, r)
    os.makedirs(os.path.join(plat, "deploy"))
    for n in ("stale_files.py", "looking-glass.service.template"):
        shutil.copy2(os.path.join(PLAT, "deploy", n), os.path.join(plat, "deploy", n))
    put(plat, "deploy/lg-extra.service.template", "[Service]\nReadOnlyPaths=@PROJECT@\nReadWritePaths=@PROJECT@/spool\n")
    SF.write_list(plat, history=[])
    os.makedirs(os.path.join(plat, "data"))
    os.makedirs(os.path.join(plat, "spool"))
    for r in ("shadowserver_pipeline.py", "run.sh", "tests/test_x.py", "bin/shadowserver"):
        put(db, r)
    SF.write_list(db, history=[])
    os.environ["PIPELINE_DIR"] = db
    home = os.path.join(W, "home")
    os.makedirs(home)
    os.environ["HOME"] = home                          # the home folder outside the installation, for this check
    outside = tempfile.mkdtemp(prefix="lg-links-out-", dir="/tmp")   # outside the installation, in /tmp itself
    put(outside, "b.js")
    put(outside, "dir/inner.py")
    put(plat, "data/drop/evil.py", "print('made up')\n")
    put(plat, "data/x.json", "{}\n")
    put(home, "h.py")
    listed = SF.read_fingerprints(plat)

    def findings():
        res = CI.scan(plat)
        return {f["key"]: f for f in res["findings"]}, res

    def one(key, high=None, where=""):
        fs, _ = findings()
        f = fs.get(key)
        good = bool(f) and f.get("kind") == "link" and (high is None or bool(f.get("high")) == high) \
            and where in str(f.get("where", ""))
        return good, fs

    print("A. every link where code is looked for is reported, whatever it points to")
    fs, res0 = findings()
    # spool/ (a unit's ReadWritePaths for the writable-place cases) is an unlisted top-level folder: reported as such
    # (tests/check_working_copy_checked.py), and nothing else
    ok("the clean installation: checked, no finding", res0["checked"] and set(fs) <= {"platform/spool/"}, fs)
    cases = [
        ("a top-level module linked into data/ (platform/evil.py -> data/drop/evil.py): HIGH",
         "platform/evil.py", os.path.join(plat, "data", "drop", "evil.py"), os.path.join(plat, "evil.py"), True, "data"),
        ("a file in static/js linked outside the installation, in the temporary folder: HIGH",
         "platform/static/js/b.js", os.path.join(outside, "b.js"), os.path.join(plat, "static", "js", "b.js"), True, ""),
        ("a file in static/data linked into data/: HIGH",
         "platform/static/data/x.json", os.path.join(plat, "data", "x.json"), os.path.join(plat, "static", "data", "x.json"), True, "data"),
        ("a file in static/fonts (static/ outside the code folders) linked into data/: HIGH",
         "platform/static/fonts/g.txt", os.path.join(plat, "data", "x.json"), os.path.join(plat, "static", "fonts", "g.txt"), True, "data"),
        ("a folder link inside a code folder (tools/linked_dir -> outside)",
         "platform/tools/linked_dir", os.path.join(outside, "dir"), os.path.join(plat, "tools", "linked_dir"), None, ""),
        ("a script linked to /dev/shm (dangling): HIGH, a place every account may write",
         "platform/x.sh", "/dev/shm/lg-links-none", os.path.join(plat, "x.sh"), True, ""),
        ("a file in database/bin linked to /var/tmp (dangling): HIGH",
         "database/bin/extra", "/var/tmp/lg-links-none", os.path.join(db, "bin", "extra"), True, ""),
        ("a tool linked into the home folder outside the installation: HIGH, named so",
         "platform/tools/h.py", os.path.join(home, "h.py"), os.path.join(plat, "tools", "h.py"), True, "home folder"),
        ("a top-level __pycache__ linked into data/: HIGH",
         "platform/__pycache__", os.path.join(plat, "data"), os.path.join(plat, "__pycache__"), True, "data"),
        ("a top-level .venv linked into data/ (not into .venvs): HIGH",
         "platform/.venv", os.path.join(plat, "data"), os.path.join(plat, ".venv"), True, "data"),
        ("a link into a unit's ReadWritePaths (@PROJECT@/spool of a *.service.template): HIGH, that place named",
         "platform/manage/s.py", os.path.join(plat, "spool", "s.py"), os.path.join(plat, "manage", "s.py"), True, "spool"),
        ("a link to a file inside the installation (not a writable place): HIGH all the same (no link is allowed)",
         "platform/tests/y.py", os.path.join(plat, "app.py"), os.path.join(plat, "tests", "y.py"), True, ""),
    ]
    for label, key, target, at, high, where in cases:
        link(target, at)
        good, fs = one(key, high, where)
        ok(label, good, fs.get(key) or sorted(fs))
        unlink(at)
    os.makedirs(os.path.join(plat, ".venvs", "v1"))
    link(os.path.join(plat, ".venvs", "v1"), os.path.join(plat, ".venv"))
    fs, _ = findings()
    ok("a top-level .venv linked into its own .venvs/ (what the installer makes): not reported", "platform/.venv" not in fs, fs)
    unlink(os.path.join(plat, ".venv"))

    # a listed file replaced by a link to another listed file
    os.rename(os.path.join(plat, "auth.py"), os.path.join(W, "auth.py.real"))
    link("app.py", os.path.join(plat, "auth.py"))
    good, fs = one("platform/auth.py", True)
    ok("a listed file replaced by a link to another listed file (auth.py -> app.py): reported as changed, the release's "
       "SHA-256 named", good and fs["platform/auth.py"].get("expected") == listed["auth.py"], fs.get("platform/auth.py"))

    print("\nB. links above the checked folders")
    above = [("platform/templates", os.path.join(plat, "templates"), "templates"),
             ("platform/static", os.path.join(plat, "static"), "static"),
             ("database/tests", os.path.join(db, "tests"), "dbtests")]
    for key, at, name in above:
        moved = os.path.join(W, name)
        os.rename(at, moved)
        link(moved, at)
        good, fs = one(key)
        ok(f"{key} itself a link to a folder elsewhere: reported, the release's files there named as a folder",
           good and fs[key].get("expected") == "a folder of the release", fs.get(key) or sorted(fs))
        unlink(at)
        os.rename(moved, at)
    inside = os.path.join(root, "tpl_copy")
    shutil.copytree(os.path.join(plat, "templates"), inside)
    os.rename(os.path.join(plat, "templates"), os.path.join(W, "templates"))
    link("../tpl_copy", os.path.join(plat, "templates"))
    good, fs = one("platform/templates", True)
    ok("platform/templates linked to an identical copy inside the installation: still reported, HIGH", good, fs)

    print("\nC. the HIGH alert, the audit log, approvals")
    link(os.path.join(plat, "data", "drop", "evil.py"), os.path.join(plat, "evil.py"))
    AUD = []

    class Audit:
        def add(self, event, user="", target="", detail="", **_k):
            AUD.append((event, target, detail))
    st = CI.check(plat, Audit())
    high = [a for a in AUD if a[1] == "platform/evil.py"]
    ok("audit: one entry for the link, HIGH, 'a code file links to a writable place: <path> -> <target>'",
       len(high) == 1 and high[0][0] == "code_integrity_finding" and "HIGH" in high[0][2]
       and "a code file links to a writable place: platform/evil.py -> " in high[0][2], AUD)
    bell = CI.bell(plat)
    hb = [b for b in bell if "writable place" in (b.get("title", "") + b.get("text", ""))]
    ok("the bell: its own HIGH alert naming the link and its target, for the Settings permission",
       len(hb) == 1 and "HIGH" in hb[0]["title"] and "platform/evil.py -> " in hb[0]["text"]
       and hb[0].get("perms") == ("settings",) and hb[0].get("problem"), bell)
    ok("...and the links are counted as changed in the code check's own alert",
       any("changed:" in b.get("text", "") and "platform/auth.py" in b.get("text", "") for b in bell), bell)
    f = {x["key"]: x for x in st["findings"]}.get("platform/evil.py") or {}
    with open(os.path.join(plat, "data", CI.APPROVED), "w", encoding="utf-8") as fh:
        json.dump({"platform/evil.py": f.get("sha256", "0" * 64), "platform/auth.py":
                   ({x["key"]: x for x in st["findings"]}.get("platform/auth.py") or {}).get("sha256", "0" * 64)}, fh)
    fs, _ = findings()
    ok("an approval in data/code_approved.json never keeps a link (both still reported)",
       "platform/evil.py" in fs and "platform/auth.py" in fs, sorted(fs))
    os.remove(os.path.join(plat, "data", CI.APPROVED))

    print("\nD. verify_install.py: plain compare, --fetch, quarantine, --links-only")
    lines = []
    code = VI.run(plat, "platform", out=lines.append)
    text = "\n".join(lines)
    ok("plain compare: a link where the release has a file is CHANGED (auth.py), exit 1",
       code == VI.DIFFERENT and any(ln.split()[:2] == ["CHANGED", "auth.py"] and "symbolic link" in ln for ln in lines), text)
    ok("...a link where the release has a folder is CHANGED (templates)",
       any(ln.split()[:2] == ["CHANGED", "templates"] for ln in lines), text)
    ok("...and the HIGH one is named so: 'a code file links to a writable place: platform/evil.py -> ...'",
       "a code file links to a writable place: platform/evil.py -> " in text, text)
    empty = put(W, "signers", "")
    real_signed = VI.signed_list
    VI.signed_list = lambda tag, part, repo, keys, want_fp, out=print: dict(listed)   # the signed release's list
    try:
        lines = []
        code = VI.run(plat, "platform", fetch=True, tag="v2099.1.1", signers=empty, out=lines.append)
    finally:
        VI.signed_list = real_signed
    text = "\n".join(lines)
    ok("--fetch (the signed release's list): the same links CHANGED, exit 1",
       code == VI.DIFFERENT and any(ln.split()[:2] == ["CHANGED", "auth.py"] for ln in lines)
       and "a code file links to a writable place: platform/evil.py -> " in text, text)
    lines = []
    try:
        code = VI.main(["--folder", plat, "--part", "platform", "--links-only"])
    except SystemExit as e:
        code = e.code
    ok("--links-only: exit 4 with a link to a writable place", code == 4, code)
    lines = []
    code = VI.quarantine(plat, "platform", "evil.py", out=lines.append)
    qdirs = [d for d in os.listdir(os.path.join(plat, "backups"))] if os.path.isdir(os.path.join(plat, "backups")) else []
    mlog = os.path.join(plat, "backups", qdirs[0], "moved.log") if len(qdirs) == 1 else ""
    ok("--quarantine takes the link out of the tree, its target written in moved.log (the target in data/ untouched, "
       "no link left in backups/)",
       code == VI.OK and not os.path.lexists(os.path.join(plat, "evil.py")) and len(qdirs) == 1
       and os.path.isfile(mlog) and "evil.py -> " + os.path.join(plat, "data", "drop", "evil.py") in open(mlog).read()
       and not any(os.path.islink(os.path.join(t, x)) for t, ds, fs_ in os.walk(os.path.join(plat, "backups")) for x in ds + fs_)
       and os.path.isfile(os.path.join(plat, "data", "drop", "evil.py")), (code, lines, qdirs))
    try:
        code = VI.main(["--folder", plat, "--part", "platform", "--links-only"])
    except SystemExit as e:
        code = e.code
    ok("--links-only: still exit 4 while any link is left (auth.py, templates: no link is allowed)", code == 4, code)

    print("\nE. a fingerprint list that is a link; the start of the service")
    fp = os.path.join(db, SF.FINGERPRINTS_NAME)
    os.rename(fp, fp + ".real")
    link(SF.FINGERPRINTS_NAME + ".real", fp)
    _, res = findings()
    ok("a fingerprint list that is a symbolic link is refused (the check says it cannot be trusted)",
       "database" in res["problem"] and "link" in res["problem"], res["problem"])
    unlink(fp)
    os.rename(fp + ".real", fp)
    unlink(os.path.join(plat, "evil.py"))                # (still there when the quarantine above did not move it)
    link(os.path.join(plat, "data", "drop", "evil.py"), os.path.join(plat, "evil.py"))

    class Log:
        def __init__(self):
            self.lines = []

        def error(self, msg, *a):
            self.lines.append(("error", msg % a))

        def warning(self, msg, *a):
            self.lines.append(("warning", msg % a))
    lg = Log()
    n = getattr(CI, "start_links", lambda *a: 0)(plat, lg)
    ok("start_links(): the links found at the start, a HIGH one logged as an error naming it",
       n >= 2 and any(k == "error" and "a code file links to a writable place: platform/evil.py -> " in m for k, m in lg.lines),
       lg.lines)
    src_ci = open(os.path.join(PLAT, "code_integrity.py"), encoding="utf-8").read()
    ok("install(): start_links() runs when serving, and a link found makes the full check run at once",
       "first = 0 if start_links(base, log) else FIRST_AFTER\n" in src_ci and "pipeline_checked_at(base), first, log)" in src_ci)
    t0 = time.monotonic()
    for _ in range(3):
        getattr(CI, "scan_links", lambda b: None)(PLAT)
    took = (time.monotonic() - t0) / 3
    ok(f"the links of this whole platform folder are looked at in well under a second ({took:.3f} s)", took < 0.5, took)

    print("\nF. gates: the walks never leave a link out unreported; this tree holds none")
    sf_src = open(os.path.join(PLAT, "deploy", "stale_files.py"), encoding="utf-8").read()
    tree = ast.parse(sf_src)
    walkers = set()
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
        for c in ast.walk(fn):
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in ("walk", "listdir", "scandir") \
                    and isinstance(c.func.value, ast.Name) and c.func.value.id == "os":
                walkers.add(fn.name)
                if any(k.arg == "followlinks" for k in c.keywords):
                    walkers.add(f"{fn.name} (followlinks)")
    known = {"write_list", "code_files", "_files_in", "checked_links", "_unit_writable", "unlisted_entries", "_walk_files",
             "importable_names", "compiled_files", "start_refusals", "nested_code", "unit_templates_sha", "out_of_sight"}
    ok("stale_files.py: only the known walks list folders, none follows a link", walkers <= known and "checked_links" in walkers,
       sorted(walkers - known))
    for name in ("code_integrity.py", "deploy/verify_install.py"):
        src = open(os.path.join(PLAT, *name.split("/")), encoding="utf-8").read()
        t = ast.parse(src)
        bad = []
        for fn in [n for n in ast.walk(t) if isinstance(n, ast.FunctionDef)]:
            calls = {c.func.attr for c in ast.walk(fn) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)}
            if calls & {"checked_files", "code_files"} and "checked_links" not in calls:
                bad.append(f"{fn.name}: lists files without the links")
            for c in ast.walk(fn):
                if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr in ("walk", "listdir", "scandir", "glob", "iglob"):
                    bad.append(f"{fn.name}: its own folder walk ({c.func.attr})")
        ok(f"{name}: every listing of files has the links beside it (checked_links), and no walk of its own", not bad, bad)
    mine = SF.checked_links(PLAT, "platform") if hasattr(SF, "checked_links") else None
    ok("this platform folder holds no symbolic link where code is looked for", mine == [], mine)
    dbdir = os.path.join(os.path.dirname(PLAT), "database")
    if os.path.isdir(dbdir) and os.path.isfile(os.path.join(dbdir, "shadowserver_pipeline.py")):
        mine = SF.checked_links(dbdir, "database") if hasattr(SF, "checked_links") else None
        ok("...nor the database pipeline's folder beside it", mine == [], mine)

    print("\nG. guard: verify_install.py never reads the administrators' kept files")
    for r in ("auth.py", "templates", "evil.py"):
        unlink(os.path.join(plat, r))
    os.rename(os.path.join(W, "auth.py.real"), os.path.join(plat, "auth.py"))
    os.rename(os.path.join(W, "templates"), os.path.join(plat, "templates"))
    put(plat, "tools/t.py", "changed here\n")
    with open(os.path.join(plat, "data", "code_approved.json"), "w", encoding="utf-8") as fh:
        json.dump({"platform/tools/t.py": SF.sha256_of(os.path.join(plat, "tools", "t.py"))}, fh)
    fs, _ = findings()
    ok("(the daily check accepts the kept file, as designed)", "platform/tools/t.py" not in fs, sorted(fs))
    opened = []
    real_open, real_osopen = builtins.open, os.open
    builtins.open = lambda p, *a, **k: (opened.append(str(p)), real_open(p, *a, **k))[1]
    os.open = lambda p, *a, **k: (opened.append(str(p)), real_osopen(p, *a, **k))[1]
    VI.signed_list = lambda tag, part, repo, keys, want_fp, out=print: dict(listed)
    try:
        l1, l2 = [], []
        c1 = VI.run(plat, "platform", out=l1.append)
        c2 = VI.run(plat, "platform", fetch=True, tag="v2099.1.1", signers=empty, out=l2.append)
    finally:
        builtins.open, os.open, VI.signed_list = real_open, real_osopen, real_signed
    ok("guard: a file kept in data/code_approved.json is still CHANGED for verify_install.py, plain and --fetch",
       c1 == VI.DIFFERENT and c2 == VI.DIFFERENT and any(ln.split()[:2] == ["CHANGED", "tools/t.py"] for ln in l1)
       and any(ln.split()[:2] == ["CHANGED", "tools/t.py"] for ln in l2), (l1, l2))
    ok("guard: neither run opened data/code_approved.json", not any(p.endswith("code_approved.json") for p in opened),
       [p for p in opened if "approved" in p])
    vsrc = open(os.path.join(PLAT, "deploy", "verify_install.py"), encoding="utf-8").read()
    local = [n.names[0].name for n in ast.walk(ast.parse(vsrc)) if isinstance(n, ast.Import)
             if os.path.isfile(os.path.join(PLAT, "deploy", n.names[0].name + ".py"))]
    named = [m for m in ["verify_install"] + local
             if any(w in open(os.path.join(PLAT, "deploy", m + ".py"), encoding="utf-8").read()
                    for w in ("code_approved", "APPROVED"))]
    ok(f"guard: verify_install.py and what it imports from deploy/ ({', '.join(local)}) never name the kept-files list",
       "stale_files" in local and not named, named)

    print("\nH. before every start: the service unit's ExecCondition")
    import subprocess
    import service_unit as SU
    tmpl = open(SU.TEMPLATE, encoding="utf-8").read()
    unit = SU.render(tmpl, "csirt", plat, "127.0.0.1:5000")         # its pipeline: ../database, as installed
    d = SU.directives(unit)
    cond = (d.get("ExecCondition") or [""])[0]
    ok("the unit runs the link check before every start, with python -I, as an ExecCondition (a refusal is not "
       "restarted; a failing ExecStartPre would be, every RestartSec)",
       cond == f"{plat}/.venv/bin/python -I -X pycache_prefix=%t/%N-pycache {plat}/deploy/verify_install.py --links-only --part platform"
       and not any("verify_install" in v for v in d.get("ExecStartPre", [])), d.get("ExecCondition"))
    for wname, py in (("looking-glass-unusual", "@PROJECT@/.venv/bin/python"), ("looking-glass-connectors", "@PROJECT@/.venv/bin/python"),
                      ("looking-glass-update", "/usr/bin/python3")):
        wt = open(os.path.join(PLAT, "deploy", wname + ".service.template"), encoding="utf-8").read()
        ok(f"{wname}.service (it runs platform code) has the same check before every run",
           f"ExecCondition={py} -I -X pycache_prefix=%t/%N-pycache @PROJECT@/deploy/verify_install.py --links-only --part platform" in wt.splitlines())
    # every unit of the release, also one that comes later. An account of its own (not @USER@) may be unable to look at a part of the
    # code: its line says so, and where the bell reads a refusal
    line = re.compile(r"ExecCondition=(?:@PROJECT@/\.venv/bin/python|/usr/bin/python3) -I -X pycache_prefix=\S+ @PROJECT@/deploy/verify_install\.py "
                      r"--links-only --part platform( --own-account %t/%N/start_check\.json)?")

    def asks(text):
        found = [line.fullmatch(ln) for ln in text.splitlines() if ln.startswith("ExecCondition=")]
        return len(found) == 1 and bool(found[0]) and bool(found[0][1]) != ("\nUser=@USER@\n" in text)
    units = {n: open(os.path.join(PLAT, "deploy", n), encoding="utf-8").read() for n in sorted(os.listdir(os.path.join(PLAT, "deploy")))
             if n.endswith(".service.template")}
    ok(f"every service template ({len(units)}) asks for the check before each start", len(units) >= 7 and all(map(asks, units.values())),
       [n for n, text in units.items() if not asks(text)])
    ok("...and that rule sees one without it, one that ignores it and one that only mentions it", not any(asks(text.replace("ExecCondition=", new))
       for text in units.values() for new in ("ExecStartPre=", "ExecCondition=-", "# ExecCondition=")))
    shutil.copy2(os.path.join(PLAT, "deploy", "verify_install.py"), os.path.join(plat, "deploy", "verify_install.py"))
    # a normal installation: .venv -> .venvs/<one>, whose inside is full of links (python, lib64)
    v = os.path.join(plat, ".venvs", "venv-1")
    os.makedirs(os.path.join(v, "bin"))
    os.makedirs(os.path.join(v, "lib", "python3", "site-packages"))
    # the interpreter a real installation links to: the system one (GitHub's runner Python lies under a folder every
    # account may write, /opt/hostedtoolcache, which the start rightly refuses)
    os.symlink("/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable, os.path.join(v, "bin", "python"))
    os.symlink("lib", os.path.join(v, "lib64"))
    # (a link inside the libraries that leads into data/ refuses the start: tests/check_venv_links.py)
    unlink(os.path.join(plat, ".venv"))
    os.symlink(os.path.relpath(v, plat), os.path.join(plat, ".venv"))
    for r in ("evil.py", "tests/y.py"):
        unlink(os.path.join(plat, *r.split("/")))

    def start(*more):
        if not cond:
            return None, ["the unit has no ExecCondition"]
        # systemd's specifiers as it fills them in: %t the runtime folder, %N the unit's name
        argv = [a.replace("%t", os.path.join(W, "run")).replace("%N", "looking-glass") for a in cond.split()] + list(more)
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60, cwd=plat,
                           env={"PATH": "/usr/bin:/bin", "HOME": home})
        # spool/ (this check's own unlisted folder, a unit's ReadWritePaths) is named at every start: left out here
        return p.returncode, [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip()
                              and "at the top of platform/ that the release does not ship: spool/." not in ln]
    rc, lines = start()
    ok("(1) a normal installation with its venv (its own links inside .venvs/): starts, exit 0, nothing said",
       rc == 0 and not lines, (rc, lines))
    # the evidence feed's account: data/ and the settings are closed to it, and a part of the code may be
    told = os.path.join(W, "told", "start_check.json")
    os.makedirs(os.path.dirname(told))
    put(plat, ".env", "MADE_UP=1\n")

    def closed(*rels):
        """The start with these closed: (exit, its lines, what the bell gets to read)."""
        modes = {p: os.stat(p).st_mode & 0o7777 for p in (os.path.join(plat, *r.split("/")) for r in ("data", ".env", *rels))}
        if os.path.exists(told):
            os.remove(told)
        try:
            for p in modes:
                os.chmod(p, 0)
            got = start("--own-account", told)
        finally:
            for p, mode in modes.items():
                os.chmod(p, mode)
        return *got, json.load(open(told, encoding="utf-8")) if os.path.exists(told) else {}
    if os.geteuid():                                           # nothing is closed to root
        rc, lines, said = closed()
        ok("an account of its own, data/ and .env closed to it: starts, neither is asked for", rc == 0 and not said
           and not any("not started" in ln for ln in lines), (rc, lines, said))
        for what, kind in (("tools", "folder"), ("static/js", "folder"), ("manage/m.py", "file"), (".release_fingerprints", "list"), (".release_files", "list"), (".venvs/venv-1/lib", "folder")):
            rc, lines, said = closed(what)
            ok(f"...{what} closed as well: it cannot look, so exit 4, named, and for the bell its kind and place alone", rc == 4 and said == {"kind": f"closed {kind}", "path": what}
               and any(f"cannot look at platform/{what} " in ln for ln in lines), (rc, lines, said))
        ok("...readable for the web service's account", os.stat(told).st_mode & 0o777 == 0o644)
        y = os.path.join(plat, "tests", "y.py")
        for kind, make in (("link", lambda: os.symlink(os.path.join(plat, "app.py"), y)), ("second name", lambda: os.link(os.path.join(home, "h.py"), y)), ("special file", lambda: os.mkfifo(y))):
            make()
            rc, lines, said = closed()
            os.remove(y)
            ok(f"...a {kind} in the code is seen with data/ closed: exit 4, its kind and place", rc == 4 and said == {"kind": kind, "path": "tests/y.py"} and any("platform/tests/y.py" in ln for ln in lines), (rc, lines, said))
    os.remove(os.path.join(plat, ".env"))
    link(os.path.join(plat, "app.py"), os.path.join(plat, "tests", "y.py"))
    rc, lines = start()
    ok("(3) a link that points to no writable place: refused all the same (exit 4, no link is allowed), one line "
       "naming it and the --quarantine command", rc == 4 and len(lines) == 1 and "platform/tests/y.py -> " in lines[0]
       and "--quarantine tests/y.py" in lines[0], (rc, lines))
    unlink(os.path.join(plat, "tests", "y.py"))
    link(os.path.join(plat, "data", "drop", "evil.py"), os.path.join(plat, "evil.py"))
    rc, lines = start()
    ok("(3)(4) a link into data/: exit 4, and ONE plain line for the journal: the link, where it points, the "
       "--quarantine command", rc == 4 and len([ln for ln in lines if ln.startswith("Looking Glass not started")]) == 1
       and "platform/evil.py -> " + os.path.join(plat, "data", "drop", "evil.py") in lines[0] and "--quarantine evil.py" in lines[0],
       (rc, lines))
    unlink(os.path.join(plat, "evil.py"))
    unlink(os.path.join(plat, "tests", "y.py"))
    vsrc = open(os.path.join(PLAT, "deploy", "verify_install.py"), encoding="utf-8").read()
    mods = {n.names[0].name.split(".")[0] for n in ast.parse(vsrc).body if isinstance(n, ast.Import)} | \
        {n.module.split(".")[0] for n in ast.parse(vsrc).body if isinstance(n, ast.ImportFrom) and n.module}
    ok("(2) verify_install.py imports the standard library and stale_files only",
       mods - set(sys.stdlib_module_names) == {"stale_files"}, sorted(mods - set(sys.stdlib_module_names)))
    for name in ("stale_files.py", "verify_install.py"):
        p = os.path.join(plat, "deploy", name)
        os.rename(p, p + ".real")
        os.symlink(name + ".real", p)
        rc, lines = start()
        ok(f"(2) deploy/{name} itself a symbolic link: the check does not run it, exit 4, said in one line",
           rc == 4 and len(lines) == 1 and "symbolic link" in lines[0], (rc, lines))
        os.remove(p)
        os.rename(p + ".real", p)
    # (5) an installation from before this release: its unit has no ExecCondition; the update says so, and
    # service_unit.py install (the step in docs, Updating) writes it, reloads systemd and restarts the service
    older = "\n".join(ln for ln in unit.splitlines() if not ln.startswith("ExecCondition=")) + "\n"
    sysd, fake = os.path.join(W, "systemd"), os.path.join(W, "bin")
    os.makedirs(sysd)
    os.makedirs(fake)
    with open(os.path.join(sysd, "lgcheck.service"), "w", encoding="utf-8") as fh:
        fh.write(older)
    log = os.path.join(W, "calls.log")
    for n, body in (("sudo", f'echo "sudo $*" >> {log}; [ "$1" = install ] && exec "$@"; exit 0'),
                    ("systemctl", f'echo "systemctl $*" >> {log}; exit 0'), ("systemd-analyze", "exit 0")):
        with open(os.path.join(fake, n), "w") as fh:
            fh.write(f"#!/bin/sh\n{body}\n")
        os.chmod(os.path.join(fake, n), 0o755)
    for n in ("service_unit.py", "trusted_place.py"):
        shutil.copy2(os.path.join(PLAT, "deploy", n), os.path.join(plat, "deploy", n))
    shutil.copy2(SU.TEMPLATE, os.path.join(plat, "deploy", "looking-glass.service.template"))
    env = dict(os.environ, LG_SYSTEMD_DIR=sysd, PATH=fake + os.pathsep + os.environ.get("PATH", ""), PIPELINE_DIR=db)
    su = os.path.join(plat, "deploy", "service_unit.py")
    p = subprocess.run([sys.executable, su, "check", "--name", "lgcheck"], capture_output=True, text=True, env=env, timeout=60)
    ok("(5) after an update the older unit is named out of date (exit 3), the new line shown, the command given",
       p.returncode == 3 and "+ExecCondition=" in p.stdout and "deploy/service_unit.py install --name lgcheck" in p.stdout,
       p.stdout[-400:])
    p = subprocess.run([sys.executable, su, "install", "--name", "lgcheck", "--yes"], capture_output=True, text=True,
                       env=env, stdin=subprocess.DEVNULL, timeout=60)
    now = open(os.path.join(sysd, "lgcheck.service"), encoding="utf-8").read()
    calls = open(log).read() if os.path.exists(log) else ""
    ok("(5) service_unit.py install: the unit then holds the ExecCondition, systemd reloaded, the service restarted",
       p.returncode == 0 and f"ExecCondition={cond}" in now and "sudo systemctl daemon-reload" in calls
       and "sudo systemctl restart lgcheck" in calls, (p.stdout[-300:], calls))
    upd = open(os.path.join(PLAT, "deploy", "update_libraries.sh"), encoding="utf-8").read()
    ok("(5) every update runs service_unit.py check (it names the out-of-date unit; it cannot use sudo itself)",
       "deploy/service_unit.py check" in upd)

    print("\nI. any name, any place, and hard links: the start, the daily check and verify_install (plain and --fetch)")
    os.makedirs(os.path.join(plat, "data", "pkg"), exist_ok=True)
    put(plat, "data/pkg/__init__.py", "print('made up')\n")
    put(plat, "data/drop/h.py", "print('made up')\n")
    put(db, "data/pkg/__init__.py", "print('made up')\n")
    dlisted = SF.read_fingerprints(db)

    def three(part, rel, words):
        """(start exit, start lines, daily finding, plain verify lines, --fetch verify lines) for one planted entry."""
        folder = plat if part == "platform" else db
        if part == "platform":
            rc, lines = start()
        else:
            p = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=" + os.path.join(os.path.dirname(plat), "pycache"), os.path.join(plat, "deploy", "verify_install.py"), "--links-only",
                                "--folder", db, "--part", "database"], capture_output=True, text=True, timeout=60,
                               env={"PATH": "/usr/bin:/bin", "HOME": home})
            rc, lines = p.returncode, [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip()]
        fs, _ = findings()
        f = fs.get(f"{part}/{rel}") or {}
        plain, fetch = [], []
        VI.run(folder, part, out=plain.append)
        VI.signed_list = lambda tag, part_, repo, keys, want_fp, out=print: dict(listed if part == "platform" else dlisted)
        try:
            VI.run(folder, part, fetch=True, tag="v2099.1.1", signers=empty, out=fetch.append)
        finally:
            VI.signed_list = real_signed
        good_start = rc == 4 and any(rel in ln and words in ln for ln in lines)
        good_daily = f.get("kind") == "link" and f.get("high") and words in CI.link_text(f) if hasattr(CI, "link_text") else False
        good_plain = any(ln.split()[:1] == ["HIGH"] and rel in ln and words in ln for ln in plain)
        good_fetch = any(ln.split()[:1] == ["HIGH"] and rel in ln and words in ln for ln in fetch)
        return good_start, good_daily, good_plain, good_fetch, (rc, lines, f, plain[-4:], fetch[-4:])

    planted = [
        ("a folder link at the top with a name no code folder has (evilpkg -> data/pkg)", "platform", "evilpkg",
         lambda: link(os.path.join(plat, "data", "pkg"), os.path.join(plat, "evilpkg")), "writable place"),
        ("a folder link at the top named like a standard library module (json -> data/pkg)", "platform", "json",
         lambda: link(os.path.join(plat, "data", "pkg"), os.path.join(plat, "json")), "writable place"),
        ("a folder link at the top named like a platform module (auth -> data/pkg)", "platform", "auth",
         lambda: link(os.path.join(plat, "data", "pkg"), os.path.join(plat, "auth")), "writable place"),
        ("a file link with an unusual ending at the top (notes.txt -> /etc; GitHub's runner lets every account write /usr/share)", "platform", "notes.txt",
         lambda: link("/etc", os.path.join(plat, "notes.txt")), "symbolic link"),
        # (a link INSIDE data/ is reported and the start goes on: tests/check_data_folder_links.py)
        ("a folder link at the top of database/ (evilpkg -> data/pkg)", "database", "evilpkg",
         lambda: link(os.path.join(db, "data", "pkg"), os.path.join(db, "evilpkg")), "writable place"),
        ("a hard link at the top to a data/ file (h_linked.py = data/h.py): its twin named", "platform", "h_linked.py",
         lambda: os.link(os.path.join(plat, "data", "drop", "h.py"), os.path.join(plat, "h_linked.py")), "data/drop/h.py"),
        ("a hard link between two code files (tools/t2.py = tools/t.py)", "platform", "tools/t2.py",
         lambda: os.link(os.path.join(plat, "tools", "t.py"), os.path.join(plat, "tools", "t2.py")), "exactly one name"),
    ]
    for label, part, rel, make, words in planted:
        make()
        s, d_, pl, fe, info = three(part, rel, words)
        ok(f"{label}: the start refuses (exit 4)", s, info)
        ok(f"{label}: the daily check, HIGH", d_, info)
        ok(f"{label}: verify_install plain, HIGH", pl, info)
        ok(f"{label}: verify_install --fetch, HIGH", fe, info)
        p = os.path.join(plat if part == "platform" else db, *rel.split("/"))
        if os.path.islink(p) or os.path.isfile(p):
            os.remove(p)
    rc, lines = start()
    ok("...and with all of them gone the installation starts again (exit 0, nothing said)", rc == 0 and not lines, (rc, lines))
finally:
    os.environ["HOME"] = OLD_HOME
    shutil.rmtree(W, ignore_errors=True)
    if "outside" in globals():
        shutil.rmtree(outside, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
