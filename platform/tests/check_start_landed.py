#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""listfix (2026-12-10): the start check and the daily code check read live_edits/ADDED through ONE function
(deploy/stale_files.py landed_shas / landed_entries / landed_now; code_integrity.added_shas calls it).
A. The start check (start_refusals, verify_install.py --links-only), in a throwaway installation whose lists describe
   its code: a top-level module listed in ADDED with the SHA-256 it has now is held (not refused, not HIGH, one low
   line); a module not in ADDED, one in ADDED with another SHA-256, one in ADDED without a hash, one changed after it
   landed, a folder named in ADDED: refused (exit 4). An ADDED others can write, or owned by another account: nothing
   held. An update's preflight (incoming=) never reads ADDED.
A2. Outside the services (verify_install.py by hand, the land guard) the landing log live_edits/LIVE_EDITS.md must
   also name a landed file (the lead's decision (iii)); inside them (LG_START_RECORD=1) the SHA-256 alone. A log that
   names other files, is missing, is a link or can be written by the group: nothing held.
A3. Lists that do not describe the code: refused only on a landing server (a trusted ADDED beside it, the lead's
   decision (a)); without one, or with an ADDED the group can write, or lists that cannot be read: R8, nothing refused.
B. The daily check's audit entry: a landed file is audited "Landed for the next release", never "HIGH:"; a wrong-sha
   one stays "HIGH:"; the bell keeps the wrong-sha one in its HIGH item and the landed one in the low line.
C. tests/lg_inproc.py: imported by a plain interpreter (no folder for compiled Python), it writes no compiled
   db_target beside the code; the same file without its setting does (the row can fail).
Throwaway folders only. Run: tests/check_start_landed.py (its #! line sets the folder for compiled Python)."""
import hashlib, importlib.util, os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
_spec = importlib.util.spec_from_file_location("lg_sf_landed_check", os.path.join(ROOT, "deploy", "stale_files.py"))
SF = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(SF)
PYX = ["-X", "pycache_prefix=" + (getattr(sys, "pycache_prefix", None) or "/dev/null/looking-glass-no-pycache")]
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def write(p, data, mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data)
    os.chmod(p, mode)


def install(td):
    """A throwaway installation: <td>/inst/platform with a few code files and its release lists (write_list), and
    <td>/inst/live_edits/ADDED (empty, 0644)."""
    plat = os.path.join(td, "inst", "platform")
    write(os.path.join(plat, "app.py"), b"print('app')\n")
    write(os.path.join(plat, "helper.py"), b"X = 1\n")
    write(os.path.join(plat, "deploy", "stale_files.py"), open(os.path.join(ROOT, "deploy", "stale_files.py"), "rb").read(), 0o755)
    SF.write_list(plat)
    write(os.path.join(td, "inst", "live_edits", "ADDED"), b"# test\n")
    return plat, os.path.join(td, "inst", "live_edits", "ADDED")


def add_lines(added, lines):
    with open(added, "a", encoding="utf-8") as fh:
        fh.write("".join(x + "\n" for x in lines))


def links_only(plat, service=False):
    """verify_install.py --links-only on plat: by hand (the landing log is needed), or as the units run it
    (service=True: LG_START_RECORD=1, the SHA-256 alone)."""
    env = {k: v for k, v in os.environ.items() if k != "LG_START_RECORD"}
    if service:
        env["LG_START_RECORD"] = "1"
    p = subprocess.run([sys.executable, "-I", *PYX, os.path.join(ROOT, "deploy", "verify_install.py"), "--links-only",
                        "--folder", plat, "--part", "platform"], capture_output=True, text=True, timeout=120, env=env)
    return p.returncode, p.stdout + p.stderr


def log_landing(added, files, mode=0o644):
    """A landing log entry beside ADDED (live_edits/LIVE_EDITS.md), as the land scripts write it."""
    p = os.path.join(os.path.dirname(added), "LIVE_EDITS.md")
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(f"\n## 20261210T000000Z  test: a landing\nFiles: {' '.join(files)}\nNew files in ADDED: {' '.join(files)}\n")
    os.chmod(p, mode)
    return p


# ======================================================================================== A. the start check
print("A. the start check reads live_edits/ADDED through the shared function")
with tempfile.TemporaryDirectory(prefix="lg-start-landed-") as td:
    plat, added = install(td)
    ok("the throwaway lists describe its code (lists_match)", SF.lists_match(plat)[0] == "", SF.lists_match(plat)[0])
    good = b"LANDED = 1\n"
    write(os.path.join(plat, "landed_mod.py"), good)
    add_lines(added, [f"platform/landed_mod.py sha256:{sha(good)}"])
    held = []
    refuse, _c, others, note = SF.start_refusals(plat, "platform", held=held)
    ok("landed (ADDED, SHA-256 equal): held, not refused", held == ["landed_mod.py"] and not refuse, (held, refuse))
    ok("...not named HIGH either", not [x for x in others if "(HIGH: " in x], others)
    ok("the one reader: code_integrity's added_shas() and the start check read the same entries",
       SF.landed_shas(plat) == {"platform/landed_mod.py": sha(good)}, SF.landed_shas(plat))
    log_landing(added, ["landed_mod.py"])
    rc, out = links_only(plat)
    ok("verify_install.py --links-only: exit 0, one low line naming it, no HIGH",
       rc == 0 and "landed on this server for the next release" in out and "landed_mod.py" in out and "HIGH: " not in out
       and "not started" not in out,
       (rc, out[-600:]))
    # the planted ones
    write(os.path.join(plat, "plain_mod.py"), b"P = 1\n")                                   # not in ADDED
    write(os.path.join(plat, "wrong_mod.py"), b"W = 1\n")
    add_lines(added, [f"platform/wrong_mod.py sha256:{sha(b'something else')}"])             # another SHA-256
    write(os.path.join(plat, "nohash_mod.py"), b"N = 1\n")
    add_lines(added, ["platform/nohash_mod.py"])                                           # no hash
    os.makedirs(os.path.join(plat, "pkgdir"))
    write(os.path.join(plat, "pkgdir", "__init__.py"), b"")
    add_lines(added, [f"platform/pkgdir sha256:{sha(b'')}"])                                 # a folder
    held = []
    refuse, _c, others, note = SF.start_refusals(plat, "platform", held=held)
    names = {r for r, _w in refuse}
    ok("planted: not in ADDED -> refused", "plain_mod.py" in names, names)
    ok("planted: in ADDED with another SHA-256 -> refused", "wrong_mod.py" in names, names)
    ok("planted: in ADDED without a hash -> refused", "nohash_mod.py" in names, names)
    ok("planted: a folder named in ADDED -> refused", "pkgdir" in names, names)
    ok("...and the landed one still held", held == ["landed_mod.py"] and "landed_mod.py" not in names, (held, names))
    rc, out = links_only(plat)
    ok("verify_install.py --links-only: exit 4 (not started), each planted one named", rc == 4 and all(
        n in out for n in ("plain_mod.py", "wrong_mod.py", "nohash_mod.py", "pkgdir")), (rc, out[-800:]))
    # changed after it landed
    write(os.path.join(plat, "landed_mod.py"), good + b"# changed\n")
    held = []
    refuse, _c, _o, _n = SF.start_refusals(plat, "platform", held=held)
    ok("the landed file changed after it landed: refused again, not held",
       "landed_mod.py" in {r for r, _w in refuse} and not held, (held, refuse))
    write(os.path.join(plat, "landed_mod.py"), good)
    # who may write ADDED
    os.chmod(added, 0o664)
    held = []
    refuse, _c, _o, _n = SF.start_refusals(plat, "platform", held=held)
    ok("ADDED writable by the group: nothing held (landed_mod.py refused)",
       not held and "landed_mod.py" in {r for r, _w in refuse}, (held, refuse))
    os.chmod(added, 0o646)
    ok("ADDED writable by others: nothing held", SF.landed_entries(plat, "platform") == {})
    os.chmod(added, 0o644)
    ok("ADDED owned by another account: nothing held (read_added_shas owner rule)",
       SF.read_added_shas(added, os.stat(plat).st_uid + 1) == {})
    os.rename(added, added + ".real"); os.symlink(added + ".real", added)
    ok("ADDED a symbolic link: nothing held", SF.landed_entries(plat, "platform") == {})
    os.remove(added); os.rename(added + ".real", added)
    # an update's preflight never reads ADDED
    inc = SF.read_list(plat)
    refuse, _c, _o, _n = SF.start_refusals(plat, "platform", incoming=inc)
    ok("an update's preflight (incoming=): the landed file is refused (the new release's lists decide)",
       "landed_mod.py" in {r for r, _w in refuse}, refuse)

# ======================================================================================== A2. the landing log
print("\nA2. outside the services the landing log must name a landed file too (decision (iii))")
with tempfile.TemporaryDirectory(prefix="lg-start-landed-log-") as td:
    plat, added = install(td)
    good = b"LOGGED = 1\n"
    write(os.path.join(plat, "landed_mod.py"), good)
    add_lines(added, [f"platform/landed_mod.py sha256:{sha(good)}"])

    def held_with(need_log):
        h = []
        r, _c, _o, _n = SF.start_refusals(plat, "platform", held=h, need_log=need_log)
        return h, {x for x, _w in r}
    h, r = held_with(True)
    ok("planted: ADDED with the right SHA-256 but no landing log: refused outside the services",
       not h and "landed_mod.py" in r, (h, r))
    h, r = held_with(False)
    ok("...inside the services (the SHA-256 alone, the log cannot be read there): held", h == ["landed_mod.py"], (h, r))
    rc, out = links_only(plat)
    ok("verify_install.py --links-only by hand, no log: exit 4, named", rc == 4 and "landed_mod.py" in out, (rc, out[-400:]))
    rc, out = links_only(plat, service=True)
    ok("...as the units run it (LG_START_RECORD=1): exit 0, held", rc == 0 and "landed on this server" in out, (rc, out[-400:]))
    lp = log_landing(added, ["other_mod.py"])
    h, r = held_with(True)
    ok("planted: a landing log that names other files only: refused", not h and "landed_mod.py" in r, (h, r))
    log_landing(added, ["platform/landed_mod.py"])
    h, r = held_with(True)
    ok("the log names it (as platform/landed_mod.py): held", h == ["landed_mod.py"], (h, r))
    rc, out = links_only(plat)
    ok("...verify_install.py --links-only by hand: exit 0, held", rc == 0 and "landed on this server" in out, (rc, out[-400:]))
    os.chmod(lp, 0o664)
    h, r = held_with(True)
    ok("a landing log the group can write: not trusted, nothing held", not h and "landed_mod.py" in r, (h, r))
    os.chmod(lp, 0o644)
    os.rename(lp, lp + ".real"); os.symlink(lp + ".real", lp)
    h, r = held_with(True)
    ok("a landing log that is a symbolic link: not trusted, nothing held", not h, (h, r))
    os.remove(lp)
    h, r = held_with(True)
    ok("no landing log at all: nothing held outside the services", not h and "landed_mod.py" in r, (h, r))
    write(lp, b"## 20261208T100726Z  an older entry: app.py landed_mod.py static/js/x.js\nWhy: an older heading form\n")
    h, r = held_with(True)
    ok("an older entry that names the file in its heading only: held", h == ["landed_mod.py"], (h, r))
    write(lp, b"## 20261208T100726Z  an older entry: app.py\nWhy: landed_mod.py named in a Why line only\n")
    h, r = held_with(True)
    ok("planted: the file named only in a Why line (not a heading or a Files line): refused", not h, (h, r))

# ======================================================================================== A3. R8 and the landing server
print("\nA3. lists that do not describe the code: refused only on a landing server (decision (a)); R8 elsewhere")
with tempfile.TemporaryDirectory(prefix="lg-start-landed-r8-") as td:
    plat, added = install(td)
    write(os.path.join(plat, "helper.py"), b"X = 2  # changed: the lists no longer describe the code\n")
    write(os.path.join(plat, "plain_mod.py"), b"P = 3\n")
    ok("the lists do not describe the code", SF.lists_match(plat)[0] != "", SF.lists_match(plat)[0])
    ok("a trusted ADDED beside it: a landing server", SF.landing_server(plat))
    r, _c, others, note = SF.start_refusals(plat, "platform")
    ok("planted: landing server + lists that differ + an unlisted module: refused", "plain_mod.py" in {x for x, _w in r},
       (r, others, note))
    rc, out = links_only(plat, service=True)
    ok("...verify_install.py --links-only as the units run it: exit 4", rc == 4 and "plain_mod.py" in out, (rc, out[-400:]))
    os.chmod(added, 0o664)
    ok("an ADDED the group can write: not a landing server", not SF.landing_server(plat))
    r, _c, others, note = SF.start_refusals(plat, "platform")
    ok("...then R8: nothing refused, named HIGH with why", not r and any("plain_mod.py (HIGH: " in x and "not refused" in x
                                                                        for x in others), (r, others))
    os.remove(added)
    ok("no ADDED: not a landing server", not SF.landing_server(plat))
    r, _c, others, note = SF.start_refusals(plat, "platform")
    ok("negative, no ADDED + lists that differ: not refused (R8, an update that stops halfway still starts)",
       not r and any("plain_mod.py (HIGH: " in x for x in others) and note, (r, others, note))
    rc, out = links_only(plat, service=True)
    ok("...verify_install.py --links-only as the units run it: exit 0", rc == 0 and "not refused" in out, (rc, out[-400:]))
    os.remove(os.path.join(plat, SF.FINGERPRINTS_NAME))
    os.makedirs(os.path.dirname(added), exist_ok=True)
    write(added, b"# test\n")
    r, _c, others, note = SF.start_refusals(plat, "platform")
    ok("negative, a landing server whose lists cannot be read: R8 (nothing refused)", not r and note, (r, note))

# ======================================================================================== B. the daily check
print("\nB. the daily check's audit entry and the bell")
import code_integrity as CI  # noqa: E402
with tempfile.TemporaryDirectory(prefix="lg-start-landed-ci-") as td:
    plat, added = install(td)
    os.makedirs(os.path.join(plat, "data"), mode=0o700)
    good = b"LANDED = 2\n"
    write(os.path.join(plat, "landed_mod.py"), good)
    write(os.path.join(plat, "wrong_mod.py"), b"W = 2\n")
    add_lines(added, [f"platform/landed_mod.py sha256:{sha(good)}", f"platform/wrong_mod.py sha256:{sha(b'other')}"])

    class Audit:
        def __init__(self):
            self.rows = []

        def add(self, ev, **kw):
            self.rows.append((ev, kw.get("target"), kw.get("detail", "")))
    a = Audit()
    CI.mongo_tls_module = lambda base: (_ for _ in ()).throw(RuntimeError("not in this check"))   # never a database
    sys.modules["pipeline_secrets"] = None                                                        # never the pipeline
    os.environ.pop("PIPELINE_DIR", None)
    CI._SF.clear()
    CI.check(plat, a)
    det = {t: d for ev, t, d in a.rows if ev == "code_integrity_finding"}
    ok("landed file: audited as landed for the next release, not HIGH",
       det.get("platform/landed_mod.py", "").startswith("Landed for the next release") and
       "HIGH" not in det.get("platform/landed_mod.py", ""), det.get("platform/landed_mod.py"))
    ok("wrong SHA-256 in ADDED: audited HIGH", det.get("platform/wrong_mod.py", "").startswith("HIGH:"),
       det.get("platform/wrong_mod.py"))
    items = CI.bell(plat)
    hi = " ".join(i["text"] for i in items if i["key"].startswith("code-integrity-high:"))
    low = [i for i in items if i["key"].startswith("code-integrity-landed:")]
    ok("bell: the wrong-sha one in the HIGH item, the landed one not", "wrong_mod.py" in hi and "landed_mod.py" not in hi, hi)
    ok("bell: one low line for the landed one", len(low) == 1 and not low[0]["problem"], low)

# ======================================================================================== C. tests/lg_inproc.py
print("\nC. tests/lg_inproc.py imported by a plain interpreter writes no compiled db_target beside the code")
env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE")}
src = open(os.path.join(ROOT, "tests", "lg_inproc.py"), encoding="utf-8").read()
SETTING = "if not getattr(sys, \"pycache_prefix\", None):\n    sys.dont_write_bytecode = True\n"
ok("lg_inproc.py turns compiled files off when no folder is set, before werkzeug and db_target are imported",
   SETTING in src and src.index(SETTING) < src.index("from werkzeug") < src.index("import db_target"))
for label, body, want_pyc in (("as shipped: no db_target .pyc", src, False),
                              ("negative, the setting taken out: db_target .pyc written (the row can fail)",
                               src.replace(SETTING, ""), True)):
    with tempfile.TemporaryDirectory(prefix="lg-inproc-pyc-") as td:
        open(os.path.join(td, "lg_inproc.py"), "w", encoding="utf-8").write(body)
        shutil.copy2(os.path.join(ROOT, "tests", "db_target.py"), os.path.join(td, "db_target.py"))
        # -S: no site, so no .pth runs (the venv's lg_no_pycache.pth sets sys.pycache_prefix at start, and the negative
        # could then write nothing); site-packages go on sys.path as plain folders, which reads no .pth
        p = subprocess.run([sys.executable, "-S", "-c", "import sys; sys.path += sys.argv[2:]; sys.path.insert(0, sys.argv[1]); "
                            "import lg_inproc, db_target", td] + [x for x in sys.path if x.endswith("site-packages")],
                           cwd=td, env=env, capture_output=True, text=True, timeout=120)
        made = sorted(f for _r, _d, fs in os.walk(td) for f in fs if f.startswith("db_target") and f.endswith(".pyc"))
        ok(label, p.returncode == 0 and bool(made) == want_pyc, (p.returncode, made, p.stderr[-300:]))

print(f"\n{checks - len(fails)}/{checks} start-check landed checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
