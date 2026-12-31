#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Links inside the data folders, and the start. A symbolic link INSIDE data/, logs/ or backups/ (and the pipeline's
report copies: attachments_backup/, unzipped_backup/, sorting_backup/) does not stop Looking Glass from starting: the
start check says it in one line, the daily code check writes it to the audit log once and puts it in the
administrators' bell (its own alert), and verify_install.py names it REPORTED. A link or a second name in a code folder,
and any link at the top of the folder, still refuses the start (exit 4). The pipeline's run lock is ONE file,
shared/.pipeline.lock: it passes; an old-style pair (.pipeline.lock with a second name in shared/) is refused like any
second name, with no exception.
Gate: only the reviewed places in the shipped code make links or second names (deploy/safe_libraries.py: .venv ->
.venvs/<one>; person_code.py: a key file in data/ made whole, then linked into place), so a new one has to be looked at.
No database, no service: a throwaway installation with made-up files only.
Run: .venv/bin/python tests/check_data_folder_links.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402
import code_integrity as CI  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(p, text="made up\n"):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


W = tempfile.mkdtemp(prefix="lg-datalinks-")
try:
    root = os.path.join(W, "lg")
    plat, db = os.path.join(root, "platform"), os.path.join(root, "database")
    for r in ("app.py", "tools/t.py", "templates/i.html"):
        put(os.path.join(plat, r))
    os.makedirs(os.path.join(plat, "deploy"))
    for n in ("stale_files.py", "verify_install.py"):
        shutil.copy2(os.path.join(PLAT, "deploy", n), os.path.join(plat, "deploy", n))
    SF.write_list(plat, history=[])
    for r in ("shadowserver_pipeline.py", "run.sh", "bin/shadowserver", "tests/test_x.py"):
        put(os.path.join(db, r))
    SF.write_list(db, history=[])
    for d in ("data", "logs", "backups/sub"):
        os.makedirs(os.path.join(plat, d), exist_ok=True)
    put(os.path.join(plat, "data", "drop", "evil.py"), "print('made up')\n")
    os.environ["PIPELINE_DIR"] = db
    home = os.path.join(W, "home")
    os.makedirs(home)
    os.environ["HOME"] = home

    def start(part="platform"):
        p = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=" + os.path.join(os.path.dirname(plat), "pycache"), os.path.join(plat, "deploy", "verify_install.py"), "--links-only",
                            "--folder", plat if part == "platform" else db, "--part", part],
                           capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin", "HOME": home})
        return p.returncode, [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip()]

    print("A. a link inside data/, logs/, backups/: Looking Glass starts, and says it")
    planted = [("data/lnk", "/tmp"), ("logs/today.log", "/etc/hostname"), ("backups/sub/b", os.path.join(plat, "data"))]
    for rel, target in planted:
        os.symlink(target, os.path.join(plat, *rel.split("/")))
    rc, lines = start()
    ok("the start goes on (exit 0) with one line per link, 'starting; reported', each named",
       rc == 0 and len(lines) == 3 and all("starting; reported" in ln for ln in lines)
       and all(any(f"platform/{rel} -> " in ln for ln in lines) for rel, _ in planted), (rc, lines))
    res = CI.scan(plat)
    fs = {f["key"]: f for f in res["findings"]}
    ok("the daily check: each is a link finding, not HIGH, marked as in a data folder",
       all(fs.get(f"platform/{r}", {}).get("kind") == "link" and fs[f"platform/{r}"].get("high") is False
           and fs[f"platform/{r}"].get("data") for r, _ in planted), fs)
    AUD = []

    class Audit:
        def add(self, event, user="", target="", detail="", **_k):
            AUD.append((event, target, detail))
    CI.check(plat, Audit())
    ok("the audit log: one entry per link (code_integrity_finding), naming it and where it leads",
       all(sum(1 for a in AUD if a[0] == "code_integrity_finding" and a[1] == f"platform/{r}") == 1 for r, _ in planted)
       and all("a symbolic link in a data folder" in a[2] for a in AUD if a[1] == "platform/data/lnk"), AUD)
    AUD.clear()
    CI.check(plat, Audit())
    ok("...once only (the next check writes nothing new)", not AUD, AUD)
    bell = CI.bell(plat)
    db_alert = [b for b in bell if b["key"].startswith("code-integrity-data-link:")]
    ok("the bell: its own alert for the administrators (Settings permission), naming the links, saying it starts",
       len(db_alert) == 1 and db_alert[0].get("problem") and db_alert[0].get("perms") == ("settings",)
       and "platform/data/lnk -> /tmp" in db_alert[0]["text"] and "starts as usual" in db_alert[0]["text"], bell)
    ok("...and no HIGH alert and no 'code files not as the release shipped them' alert for them",
       not any(b["key"].startswith(("code-integrity-link:", "code-integrity:")) for b in bell), [b["key"] for b in bell])
    out = []
    code = VI.run(plat, "platform", out=out.append)
    ok("verify_install.py (the full check): each link CHANGED and REPORTED, not HIGH; exit 1 (differences)",
       code == VI.DIFFERENT and sum(1 for ln in out if ln.split()[:1] == ["REPORTED"]) == 3
       and not any(ln.split()[:1] == ["HIGH"] for ln in out), out)

    print("\nB. a link or a second name in a code folder, or at the top: the start is refused")
    for label, make, rel in (
            ("a link in tools/ into data/", lambda: os.symlink(os.path.join(plat, "data", "drop", "evil.py"),
                                                                os.path.join(plat, "tools", "evil.py")), "tools/evil.py"),
            ("a second name at the top of a data/ file", lambda: os.link(os.path.join(plat, "data", "drop", "evil.py"),
                                                                         os.path.join(plat, "evil_twin.py")), "evil_twin.py"),
            ("a link at the top named like a module", lambda: os.symlink(os.path.join(plat, "data"),
                                                                         os.path.join(plat, "auth")), "auth")):
        make()
        rc, lines = start()
        ok(f"{label}: exit 4, 'Looking Glass not started' naming platform/{rel}",
           rc == 4 and any(ln.startswith("Looking Glass not started") and f"platform/{rel}" in ln for ln in lines), (rc, lines))
        os.remove(os.path.join(plat, *rel.split("/")))
    os.rename(os.path.join(plat, "logs"), os.path.join(W, "logs-real"))
    os.symlink(os.path.join(W, "logs-real"), os.path.join(plat, "logs"))
    rc, lines = start()
    ok("the logs folder itself a link (a top-level entry): refused (exit 4)", rc == 4, (rc, lines))
    os.remove(os.path.join(plat, "logs"))
    os.rename(os.path.join(W, "logs-real"), os.path.join(plat, "logs"))

    print("\nC. the pipeline's folder")
    for d in ("sorting_backup/abc", "shared"):
        os.makedirs(os.path.join(db, d), exist_ok=True)
    os.symlink("/tmp", os.path.join(db, "sorting_backup", "abc", "lnk"))
    rc, lines = start("database")
    ok("a link inside sorting_backup/ (the report copies): the run goes on, one line", rc == 0 and len(lines) == 1
       and "database/sorting_backup/abc/lnk" in lines[0], (rc, lines))
    os.remove(os.path.join(db, "sorting_backup", "abc", "lnk"))
    lock = os.path.join(db, "shared", ".pipeline.lock")
    open(lock, "w").close()
    rc, lines = start("database")
    ok("the run lock, one file shared/.pipeline.lock: nothing said, exit 0",
       rc == 0 and not lines and not SF.checked_links(db, "database"), (rc, lines))
    os.link(lock, os.path.join(db, ".pipeline.lock"))
    rc, lines = start("database")
    ok("...an old-style pair (.pipeline.lock and shared/.pipeline.lock, one empty file): refused like any second name "
       "(exit 4)", rc == 4 and any(".pipeline.lock" in ln for ln in lines), (rc, lines))
    os.remove(os.path.join(db, ".pipeline.lock"))
    os.link(lock, os.path.join(db, "bin", "lock3"))
    rc, lines = start("database")
    ok("...a second name of it in bin/: refused (exit 4)", rc == 4 and any("bin/lock3" in ln for ln in lines), (rc, lines))
    os.remove(os.path.join(db, "bin", "lock3"))
    os.symlink(os.path.join(db, "sorting_backup"), os.path.join(db, "bin", "x"))
    rc, lines = start("database")
    ok("a link in the pipeline's bin/: refused (exit 4)", rc == 4, (rc, lines))
    os.remove(os.path.join(db, "bin", "x"))

    print("\nD. gate: the places in the shipped code that make links or second names")
    # lg_keep.py (the second computer): a finished backup gets its name by os.link, which refuses a name that is taken; a rename would go over it. Both
    # names are in one folder and made of fixed words, that computer's day and a checked SHA-256: neither leads out. The first name goes at once; were
    # the program stopped in between, the file is 0400 and its sum counts as kept, so nothing more is written to it (check_lg_keep.py, part 9)
    allowed = {"deploy/safe_libraries.py": "os.symlink", "person_code.py": "os.link", "deploy/lg_keep.py": "os.link"}
    db_allowed = {"safe_libraries.py": "os.symlink"}
    py_pat = re.compile(r"\bos\.(symlink|link)\(|\.(symlink_to|hardlink_to)\(")
    # the ln COMMAND, not a word ln: Python inside a shell file's heredoc names a variable ln (install.sh's .env
    # writer: "for ln in lines:", suitefix2 2026-12-10), never followed by in, =, a dot or a bracket
    sh_pat = re.compile(r"(?:^|[\s;&|(])(?:sudo\s+)?ln\s+(?!in\b|=)(?:-[a-zA-Z]+\s+)*[^\s=.\[]"
                        r"|(?:^|[\s;&|(])cp\s+-[a-zA-Z]*[ls]")
    ok("the gate's shell rule: ln -s, ln -sf, sudo ln, ln a b, cp -l are caught; a Python loop 'for ln in lines:' is not",
       all(sh_pat.search(s) for s in ("ln -s a b", "ln -sfn a b", "sudo ln -s a b", "x; ln a b", "cp -al a b", "(ln -s a b)"))
       and not any(sh_pat.search(s) for s in ("for ln in lines:", "ln = x", "    out.append(ln)", "if ln.strip():")))
    found = {}
    bases = [(PLAT, allowed, False), (os.path.join(os.path.dirname(PLAT), "database"), db_allowed, False)]
    # a release package: the shell scripts at its top (install.sh, from tools/release_root/ in the maintainer's copy,
    # where the walk below already reads them) are shipped too
    if os.path.basename(PLAT) == "platform" and os.path.isfile(os.path.join(os.path.dirname(PLAT), "install.sh")):
        bases.append((os.path.dirname(PLAT), {}, True))
    for base, allow, top_only in bases:
        if not os.path.isdir(base):
            continue
        for top, ds, files in os.walk(base):
            if top_only:
                ds[:] = []
            # the installation's own run-time folders at the TOP of each part (platform/, database/), backups/ and logs/,
            # are never shipped: deploy/update_libraries.sh moves stale files aside into backups/ (an old safe_libraries.py
            # there is no shipped file; 2026-12-16). A folder of that name deeper in the tree is still read.
            runtime = ("backups", "logs") if top == base and not top_only else ()
            ds[:] = [d for d in ds if d not in ("tests", "security_testing", ".venv", ".venvs", "data", "node_modules",
                                                "__pycache__", "site", "reference") + runtime and not d.startswith(".")]
            for f in files:
                if not f.endswith((".py", ".sh")):
                    continue
                rel = os.path.relpath(os.path.join(top, f), base).replace(os.sep, "/")
                try:
                    text = open(os.path.join(top, f), encoding="utf-8", errors="replace").read()
                except OSError:
                    continue
                pat = py_pat if f.endswith(".py") else sh_pat
                for line in text.splitlines():
                    s = line.strip()
                    if s.startswith("#") or not pat.search(s.split(" #")[0]):
                        continue
                    if f.endswith(".sh") and s.startswith(("echo", "printf", "die ", "say ", "msg ")):
                        continue
                    if rel not in allow:
                        found.setdefault(rel, []).append(s[:120])
    ok("no shipped file makes a link or a second name outside the reviewed places", not found, found)
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
