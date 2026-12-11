#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The code checks run in the maintainer's working copy too (tools/release_root is there), with the release's lists.

A layout with tools/release_root AND the release's lists (.release_files, .release_files_history,
.release_fingerprints), made in a temporary folder:
1. the daily code check (code_integrity.scan / check): it checks; a changed shipped file is a finding; a file in tools/
   the release does not list and everything under tools/release_root/ are not (the maintainer's named paths); a
   module outside tools/ that the release does not list is reported; a shipped file under tools/ that changed is
   reported; the start's link look (scan_links) covers it.
1b. The maintainer's other own files are named in the working copy's own list (.maintainer_paths, made-up names here),
   never in the shipped code: in a working copy each file it names is not reported (daily check, verify_install.py,
   find_stale), a lookalike is, the list itself is not; a line for a folder, a file at the top, a served or rendered
   file, Python code, a path outside the folder or a line without a reason names nothing and is shown as a problem; a
   file the release ships is compared even when the list names it; a list other accounts may write, a link as the list
   or no list names nothing; outside a working copy the files and the list are reported. tools/make_release.py leaves
   the named files out and refuses a release that holds the list.
2. deploy/verify_install.py, the list on this computer and --fetch (the signed list stubbed here: no connection): both
   compare, exit 1 with the same files named, the maintainer's paths named with their reason.
3. deploy/stale_files.py find_stale: it checks; the maintainer's paths are never listed, so never moved.
4. No release lists: "no release lists: not checked", and an item in the administrators' bell, a new one each day.
5. --links-only: unchanged on such a layout (a symbolic link in tools/ stops the start, exit 4).
6. The rule: no checker decides on tools/release_root by itself; deploy/stale_files.py working_copy() and
   maintainer_path() are the one place.
Run: .venv/bin/python tests/check_working_copy_checked.py"""
import importlib.util
import os
import re
import shutil
import sys
import tempfile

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


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


try:
    import verify_install as VI
    import stale_files as SF
    import code_integrity as CI
except Exception as e:                                    # noqa: BLE001
    print(f"  FAIL the modules could not be loaded: {type(e).__name__}: {e}")
    sys.exit(1)
VI.github_keys = lambda *a, **k: []                       # never the GitHub API in this check
CI.pipeline_link.find_dir = lambda base: None             # the platform's folder alone (no pipeline beside it)
CI.pipeline_link.code_check = lambda pdir: None


class Audit:
    def __init__(self):
        self.rows = []

    def add(self, action, user="", target="", detail=""):
        self.rows.append((action, target, detail))


SHIPPED = ["app.py", "auth.py", "static/js/app.js", "templates/index.html", "tests/check_x.py", "tools/helper.py",
           "deploy/update_libraries.sh", "manage/region_aliases.py"]
W = tempfile.mkdtemp(prefix="lg-wc-")


def layout(name, lists=True):
    """A working copy: the release's files (deploy/stale_files.py the real one), its lists, then tools/release_root
    and the maintainer's own files added after the lists were written."""
    root = os.path.join(W, name)
    for r in SHIPPED:
        put(root, r)
    os.makedirs(os.path.join(root, "deploy"), exist_ok=True)
    shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(root, "deploy", "stale_files.py"))
    if lists:
        SF.write_list(root, history=["tools/old_tool.py", "deploy/old_step.sh", "former.py"])
    put(root, "tools/release_root/install.sh", "the release's top being prepared\n")
    put(root, "tools/release_root/docs/x.md")
    put(root, "tools/make_release.py", "the release builder (not shipped)\n")
    put(root, "tools/old_tool.py", "an older tool of the maintainer's\n")
    put(root, "tests/check_new_work.py", "a test not released yet\n")
    return root


def run_vi(*a, **k):
    lines = []
    code = VI.run(*a, out=lines.append, **k)
    return code, "\n".join(lines)


try:
    # ============================================================================ 1. the daily code check
    print("1. The daily code check in a working copy with the release's lists")
    base = layout("daily")
    put(base, "app.py", "print('changed')\n")                       # a shipped code file, changed
    put(base, "added_module.py", "print('added')\n")                # a module the release does not list
    put(base, "tools/helper.py", "changed shipped tool\n")          # a shipped tool, changed
    put(base, "deploy/old_step.sh", "a former step\n")              # a former file outside the maintainer's paths
    res = CI.scan(base)
    keys = {f["key"]: f for f in res["findings"]}
    ok("it checks (not skipped as a working copy)", res["checked"] and res["parts"].get("platform", {}).get("checked"), res)
    ok("a changed shipped code file is a finding (changed)", keys.get("platform/app.py", {}).get("kind") == "changed", keys)
    ok("a module outside tools/ the release does not list is reported (not in the release)",
       keys.get("platform/added_module.py", {}).get("kind") == "unknown", keys)
    ok("a shipped file under tools/ that changed is still reported", keys.get("platform/tools/helper.py", {}).get("kind") == "changed", keys)
    ok("a file under tools/ the release does not list is not a finding (the maintainer's release tools)",
       "platform/tools/make_release.py" not in keys and "platform/tools/old_tool.py" not in keys, sorted(keys))
    ok("nothing under tools/release_root/ is a finding (the release being prepared)",
       not any(k.startswith("platform/tools/release_root/") for k in keys), sorted(keys))
    ok("a test the release does not list yet is not a finding", "platform/tests/check_new_work.py" not in keys, sorted(keys))
    ok("a former file outside the maintainer's paths is reported", "platform/deploy/old_step.sh" in keys, sorted(keys))
    audit = Audit()
    st = CI.check(base, audit)
    ok("check(): the state says checked, the findings are audited once each",
       st["checked"] and {"platform/app.py", "platform/added_module.py"} <= {r[1] for r in audit.rows}, (st.get("why"), audit.rows))
    bell = CI.bell(base)
    ok("...and are in the administrators' bell", any(a["key"].startswith("code-integrity:") for a in bell), bell)
    link = os.path.join(base, "tools", "linked.py")
    os.symlink(os.path.join(W, "elsewhere.py"), link)
    ok("the start's link look (scan_links) covers the working copy", hasattr(CI, "scan_links") and any(
        f["key"] == "platform/tools/linked.py" for f in CI.scan_links(base)))
    os.remove(link)

    # ============================================================================ 1b. the working copy's own list
    print("\n1b. The maintainer's own files, named in the working copy's own list (exact paths, a working copy only)")
    LIST = getattr(SF, "MAINTAINER_LIST", ".maintainer_paths")
    NAMED = ["deploy/own_unit.service.local", "deploy/own_step.sh", "deploy/OWN_NOTES.md", "security_testing/OWN_NOTES.md"]
    LOOKALIKE = ["deploy/own_step2.sh", "security_testing/OWN_NOTES2.md", "deploy/OWN_NOTES.md.bak"]
    # lines the list may not hold: each names nothing (the file, where there is one, is reported as anywhere)
    NOT_TAKEN = {"own_top.sh  a file at the top": "own_top.sh", "deploy/own_tool.py  Python code": "deploy/own_tool.py",
                 "static/js/own.js  a served file": "static/js/own.js",
                 "templates/own.html  a rendered file": "templates/own.html",
                 "deploy/  a whole folder": None, "../outside.sh  outside the folder": None,
                 "deploy/no_reason.sh": "deploy/no_reason.sh"}
    SHIPPED_NAMED = "deploy/update_libraries.sh"                    # a file the release ships, named in the list too

    def write_list(root, mode=0o600):
        p = put(root, LIST, "# the maintainer's own files of this computer (made-up names)\n"
                + "".join(f"{r}  an own file of this computer\n" for r in NAMED)
                + "".join(f"{line}\n" for line in NOT_TAKEN) + f"{SHIPPED_NAMED}  named, but shipped\n")
        os.chmod(p, mode)
        return p

    named_wc = layout("named")
    for r in NAMED + LOOKALIKE + [f for f in NOT_TAKEN.values() if f]:
        put(named_wc, r)
    put(named_wc, SHIPPED_NAMED, "changed shipped step\n")
    lpath = write_list(named_wc)
    ml = SF.read_maintainer_list(named_wc) if hasattr(SF, "read_maintainer_list") else {"entries": [], "problems": []}
    ok("the list is read: its files taken, every line it may not hold named as a problem",
       {r for r, _w in ml["entries"]} == set(NAMED) | {SHIPPED_NAMED} and len(ml["problems"]) == len(NOT_TAKEN), ml)
    keys = {f["key"]: f for f in CI.scan(named_wc)["findings"]}
    ok("in a working copy each file the list names is not reported by the daily check",
       not any(f"platform/{r}" in keys for r in NAMED), sorted(keys))
    ok("...a lookalike (deploy/own_step2.sh and others) still is", all(f"platform/{r}" in keys for r in LOOKALIKE), sorted(keys))
    ok("...a file of a line the list may not hold still is (top, Python, served, rendered, no reason)",
       all(f"platform/{f}" in keys for f in NOT_TAKEN.values() if f), sorted(keys))
    ok("...a shipped file the list names is still compared (changed)",
       keys.get(f"platform/{SHIPPED_NAMED}", {}).get("kind") == "changed", sorted(keys))
    ok("...the list itself is not reported", f"platform/{LIST}" not in keys, sorted(keys))
    shown = CI.scan(named_wc)["parts"]["platform"].get("maintainer", [])
    ok("...the daily check names the list's files and its problems", any("deploy/own_step.sh" in x for x in shown)
       and sum("names nothing" in x for x in shown) == len(NOT_TAKEN), shown)
    code_n, text_n = run_vi(named_wc, "platform")
    ok("verify_install.py: the list's files not named as differences, the lookalikes are",
       not any(re.search(r"NOT IN THE RELEASE\s+" + re.escape(r) + r"\s", text_n) for r in NAMED)
       and all(re.search(r"NOT IN THE RELEASE\s+" + re.escape(r) + r"\s", text_n) for r in LOOKALIKE), text_n)
    ok("...each named as not compared with its reason, the refused lines shown",
       all(f"not compared: {r}" in text_n for r in NAMED) and text_n.count("names nothing") == len(NOT_TAKEN), text_n)
    former_n, unknown_n, _h, _w = SF.find_stale(named_wc, "platform")
    ok("find_stale: the list's files are never listed (never moved), the lookalikes are named",
       not set(NAMED) & set(former_n + unknown_n) and "deploy/own_step2.sh" in unknown_n, (former_n, unknown_n))
    mr = os.path.join(PLAT, "tools", "make_release.py")
    if os.path.isfile(mr):                                # the maintainer's copy only (make_release.py is not shipped)
        MR = load("lg_make_release_list", mr)
        local, stops = MR.local_skip_paths(named_wc)
        ok("make_release.py: the list's files are left out, and a list with a refused line stops the build",
           set(NAMED) <= local and len(stops) == len(NOT_TAKEN), (local, stops))
        MR.LOCAL_SKIP.update(local)
        ok("...skipped(): each named file and the list itself", all(MR.skipped(r) for r in NAMED + [LIST])
           and not MR.skipped("deploy/own_step2.sh"), [r for r in NAMED + [LIST] if not MR.skipped(r)])
        rel_out = os.path.join(W, "release_out")
        put(rel_out, "platform/app.py")
        ok("...a release folder without the list: nothing refused", MR.maintainer_list_refusals(rel_out) == [])
        put(rel_out, f"platform/{LIST}", "deploy/own_step.sh  an own file\n")
        put(rel_out, LIST, "deploy/own_step.sh  an own file\n")
        ok("...a release folder holding it (platform/ or the top): refused, each named",
           len(MR.maintainer_list_refusals(rel_out)) == 2, MR.maintainer_list_refusals(rel_out))
    os.chmod(lpath, 0o664)
    keys_w = {f["key"] for f in CI.scan(named_wc)["findings"]}
    ok("a list other accounts may write names nothing: the files are reported",
       all(f"platform/{r}" in keys_w for r in NAMED) and SF.read_maintainer_list(named_wc)["refused"], sorted(keys_w))
    os.remove(lpath)
    elsewhere = write_list(os.path.join(W, "list_elsewhere"))
    os.symlink(elsewhere, lpath)
    keys_l = {f["key"] for f in CI.scan(named_wc)["findings"]}
    ok("a link as the list names nothing", all(f"platform/{r}" in keys_l for r in NAMED)
       and "link" in SF.read_maintainer_list(named_wc)["refused"], sorted(keys_l))
    os.remove(lpath)
    keys_0 = {f["key"] for f in CI.scan(named_wc)["findings"]}
    ok("no list: the files are reported (the shipped code names none of them)",
       all(f"platform/{r}" in keys_0 for r in NAMED), sorted(keys_0))
    plain = layout("plain_install")
    shutil.rmtree(os.path.join(plain, "tools", "release_root"))
    for r in NAMED:
        put(plain, r)
    write_list(plain)
    keys_p = {f["key"] for f in CI.scan(plain)["findings"]}
    ok("outside a working copy the files and the list itself are reported",
       all(f"platform/{r}" in keys_p for r in NAMED + [LIST]), sorted(keys_p))
    code_p, text_p = run_vi(plain, "platform")
    ok("...and by verify_install.py", code_p == VI.DIFFERENT and all(r in text_p for r in NAMED), text_p)

    # ============================================================================ 2. verify_install.py
    print("\n2. verify_install.py, the local list and --fetch")
    code, text = run_vi(base, "platform")
    ok("the local list: compared, exit 1 (differences)", code == VI.DIFFERENT, text)
    ok("...the changed file, the added module, the changed shipped tool named",
       re.search(r"CHANGED\s+app\.py", text) and re.search(r"NOT IN THE RELEASE\s+added_module\.py", text)
       and re.search(r"CHANGED\s+tools/helper\.py", text), text)
    ok("...the maintainer's own files not named as differences",
       not re.search(r"(CHANGED|NOT IN THE RELEASE)\s+tools/(make_release|old_tool|release_root)", text)
       and "check_new_work" not in text, text)
    ok("...the maintainer's paths are named with their reason", "tools/release_root/" in text and "not compared" in text, text)
    signed = SF.read_fingerprints(base)
    VI.signed_list = lambda tag, part, repo, keys, want_fp, out=print: dict(signed)    # the signed tag's list, stubbed
    code_f, text_f = run_vi(base, "platform", fetch=True, tag="v2026.12.01")
    ok("--fetch (the signed list stubbed): compared, exit 1, the same files named",
       code_f == VI.DIFFERENT and re.search(r"CHANGED\s+app\.py", text_f)
       and re.search(r"NOT IN THE RELEASE\s+added_module\.py", text_f)
       and not re.search(r"(CHANGED|NOT IN THE RELEASE)\s+tools/make_release", text_f), text_f)
    clean = layout("clean")
    code_c, text_c = run_vi(clean, "platform")
    ok("a clean working copy with the lists: exit 0", code_c == VI.OK, text_c)

    # ============================================================================ 3. stale_files.py
    print("\n3. stale_files.py on update")
    former, unknown, has_hist, why = SF.find_stale(base, "platform")
    ok("find_stale checks the working copy (no reason to skip it)", why is None and has_hist, why)
    ok("...a former file outside the maintainer's paths is listed (moved on update like anywhere)",
       "deploy/old_step.sh" in former, (former, unknown))
    ok("...the maintainer's paths are never listed, so never moved (tools/old_tool.py is on the history list)",
       not any(r.startswith(("tools/", "tests/check_new_work")) for r in former + unknown), (former, unknown))
    ok("...the added module is named, left in place", "added_module.py" in unknown, unknown)
    lines = []
    SF.run(base, "platform", out=lines.append)
    ok("run(): the maintainer's files are still in place after an update's step",
       all(os.path.isfile(os.path.join(base, *r.split("/"))) for r in
           ("tools/make_release.py", "tools/old_tool.py", "tools/release_root/install.sh", "tests/check_new_work.py")),
       "\n".join(lines))

    # ============================================================================ 4. no lists
    print("\n4. No release lists")
    bare = layout("bare", lists=False)
    res = CI.scan(bare)
    ok("the daily check: 'no release lists: not checked'", not res["checked"] and "no release lists" in res["why"]
       and "not checked" in res["why"], res.get("why"))
    st = CI.check(bare, Audit(), now=1767225600.0)
    b1 = [a for a in CI.bell(bare) if "no-lists" in a["key"]]
    ok("...an item in the administrators' bell (settings permission), a problem", len(b1) == 1 and b1[0]["problem"]
       and b1[0]["perms"] == ("settings",) and "not checked" in b1[0]["title"], CI.bell(bare))
    CI.check(bare, Audit(), now=1767225600.0 + 86400)
    b2 = [a for a in CI.bell(bare) if "no-lists" in a["key"]]
    ok("...a new item the next day (it rings daily, it cannot be dismissed once and forgotten)",
       len(b2) == 1 and b1 and b2[0]["key"] != b1[0]["key"], (b1, b2))
    code_n, text_n = run_vi(bare, "platform")
    ok("verify_install.py: not checked, exit 2, said plainly (no release lists), not called a working copy",
       code_n == VI.NOT_CHECKED and "no release lists" in text_n and "Not checked: this is the maintainer" not in text_n, text_n)
    ok("a working copy with its lists has no such bell item", not [a for a in CI.bell(base) if "no-lists" in a["key"]])

    # ============================================================================ 5. --links-only
    print("\n5. --links-only on such a layout")
    links_only = getattr(VI, "links_only", lambda *a, **k: None)
    lo = []
    ok("no link: exit 0, nothing said", links_only(clean, "platform", out=lo.append) == VI.OK and not lo, lo)
    linked = os.path.join(clean, "tools", "release_root", "linked.py")
    os.symlink(os.path.join(W, "elsewhere.py"), linked)
    lo = []
    ok("a symbolic link (here in tools/release_root): exit 4, the start refused, named",
       links_only(clean, "platform", out=lo.append) == getattr(VI, "HIGH_LINK", 4)
       and any("release_root/linked.py" in x for x in lo), lo)
    os.remove(linked)

    # ============================================================================ 7. unlisted entries (top, static/)
    print("\n7. What the release does not list at the top of each folder and under static/")
    PLANT_HIGH = ["json/__init__.py", "flask/__init__.py", "evilpkg/__init__.py", "evilpkg/sub/mod.py", "evilpkg/x.so",
                  "docs/x.py", "bin/x", "static/evil/x.js", "static/x.html", "requests/README",
                  "__pycache__/x.cpython-312.pyc"]
    PLANT_LOW = ["static/img/x.png"]
    PLANT_NAMED = ["data/x.json", "logs/x.log", ".ruff_cache/x.py", "docs/guide.md",
                   "geocache.json", ".venv/lib/python3.12/site-packages/requests/__init__.py"]

    def planted(root):
        for r in PLANT_HIGH + PLANT_LOW + PLANT_NAMED:
            put(root, r)

    for label, root in (("a working copy", layout("r8_wc")), ("an installation (no tools/release_root)", None)):
        if root is None:
            root = layout("r8_inst")
            shutil.rmtree(os.path.join(root, "tools", "release_root"))
        planted(root)
        res = CI.scan(root)
        f_by = {f["rel"]: f for f in res["findings"]}
        miss = [r for r in PLANT_HIGH if not f_by.get(r, {}).get("high")]
        ok(f"{label}: the daily check reports each planted code path as HIGH", not miss, (miss, sorted(f_by)))
        ok(f"{label}: ...static/img/x.png is reported", "static/img/x.png" in f_by, sorted(f_by))
        ok(f"{label}: ...the named folders and files are not", not [r for r in PLANT_NAMED if r in f_by],
           [r for r in PLANT_NAMED if r in f_by])
        bell = [a for a in CI.bell(root) if a["key"].startswith("code-integrity-high:")] if CI.check(root, Audit()) else []
        ok(f"{label}: ...a HIGH item in the administrators' bell", len(bell) == 1, CI.bell(root))
        code_r, text_r = run_vi(root, "platform")
        miss_v = [r for r in PLANT_HIGH if not re.search(r"HIGH\s+" + re.escape(r) + ":", text_r)]
        ok(f"{label}: verify_install.py names each as NOT IN THE RELEASE and HIGH, exit 1",
           code_r == VI.DIFFERENT and not miss_v, (miss_v, text_r[-1500:]))
        ok(f"{label}: ...and not the named ones", not any(re.search(r"NOT IN THE RELEASE\s+" + re.escape(r) + r"\s", text_r)
                                                         for r in PLANT_NAMED), text_r[-1500:])
    # the pipeline's folder
    db = os.path.join(W, "r8_db")
    for r in ("shadowserver_pipeline.py", "run.sh", "bin/shadowserver", "tests/test_x.py"):
        put(db, r)
    SF.write_list(db, history=[])
    for r in ("pymongo/__init__.py", "evilpkg/__init__.py", "lib/x.py", "attachments_backup/x.csv", ".pipeline.lock",
              "pipeline_status.json"):
        put(db, r)
    code_d, text_d = run_vi(db, "database")
    miss_d = [r for r in ("pymongo/__init__.py", "evilpkg/__init__.py", "lib/x.py")
              if not re.search(r"HIGH\s+" + re.escape(r) + ":", text_d)]
    ok("the pipeline's folder: pymongo/, evilpkg/ and lib/x.py are HIGH (verify_install.py)", code_d == VI.DIFFERENT
       and not miss_d, (miss_d, text_d))
    ok("...its report folders and run-time files are not reported",
       "attachments_backup" not in text_d and ".pipeline.lock" not in text_d and "pipeline_status.json" not in text_d, text_d)
    lines = []
    SF.run(db, "database", out=lines.append)
    ok("the update's step names each HIGH one, and moves none of them",
       all(any(f"HIGH: Not part of Looking Glass, left in place: {r}" in x for x in lines)
           for r in ("pymongo/__init__.py", "lib/x.py")) and os.path.isfile(os.path.join(db, "lib", "x.py")), lines)

    # ============================================================================ 6. the rule
    print("\n6. The rule: one place decides what a working copy leaves out")
    pat = re.compile(r"""["']tools["']\s*,\s*["']release_root["']|tools/release_root["']\s*\)""")
    checkers = [os.path.join(PLAT, "code_integrity.py"), os.path.join(PLAT, "deploy", "verify_install.py"),
                os.path.join(PLAT, "deploy", "update_run.py"), os.path.join(PLAT, "deploy", "stale_files.py")]
    bad = []
    for path in checkers:
        if not os.path.isfile(path):
            bad.append(f"{path}: missing")
            continue
        n = len(pat.findall(open(path, encoding="utf-8").read()))
        want = 1 if path.endswith("stale_files.py") else 0
        if n != want:
            bad.append(f"{os.path.relpath(path, PLAT)}: {n} test(s) of tools/release_root, {want} expected")
    ok("tools/release_root is tested only by deploy/stale_files.py working_copy() (WORKING_COPY_MARK)", not bad, bad)
    ok("every named maintainer path has a reason", all(len(x) == 3 and x[2] for x in getattr(SF, "MAINTAINER_PATHS", ()))
       and len(getattr(SF, "MAINTAINER_PATHS", ())) >= 1, getattr(SF, "MAINTAINER_PATHS", None))
    exact_named = [p for p, _a, _w in getattr(SF, "MAINTAINER_PATHS", ()) if not p.endswith("/")]
    ok("the shipped code names no file of the maintainer's but the working copy's own list",
       exact_named == [getattr(SF, "MAINTAINER_LIST", "(no MAINTAINER_LIST)")], exact_named)
    if os.path.isfile(mr):                                # the maintainer's copy only (make_release.py is not shipped)
        import fnmatch
        MR = load("lg_make_release_wc", mr)
        exact = [p for p, _a, _w in getattr(SF, "MAINTAINER_PATHS", ()) if not p.endswith("/")]
        missing = [p for p in exact if not any(fnmatch.fnmatch(p, s) for s in MR.PLATFORM_SKIP)]
        ok("every named maintainer file is left out of the release by make_release.py PLATFORM_SKIP", not missing, missing)

    # MP-GLOB (suitefix2, the lead 2026-12-10): the landing guard leaves the list's paths out with tar --exclude, which
    # reads each as a pattern: a line with [ ] * or ? would not be left out as the exact path it names, and the guard
    # would stop every landing. No line of the list may hold one of them.
    print("\nMP-GLOB. No line of the working copy's own list holds a pattern character ([ ] * ?)")

    def glob_lines(folder):
        path = os.path.join(folder, getattr(SF, "MAINTAINER_LIST", ".maintainer_paths"))
        if not os.path.isfile(path):
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            return [f"{n}: {raw.rstrip()}" for n, raw in enumerate(fh, 1) if any(ch in raw for ch in "[]*?")]

    found = glob_lines(PLAT)
    if found is None:
        print("  no list here (.maintainer_paths): a release or CI, nothing to check")
        ok("no list here: nothing to check", True)
    else:
        ok("no line of .maintainer_paths holds [ ] * or ?", found == [], found)
    planted = os.path.join(W, "mp_glob")
    put(planted, getattr(SF, "MAINTAINER_LIST", ".maintainer_paths"),
        "# made-up names\ndeploy/fine_tool.sh  a plain line\ndeploy/notes[1].md  a line with a pattern character\n")
    pf = glob_lines(planted) or []
    ok("planted: a line with [1] is caught (and only that line)", len(pf) == 1 and "[1]" in pf[0], pf)
    ok("planted: a folder without the list gives 'no list here'", glob_lines(os.path.join(W, "mp_glob_none")) is None)
except Exception as e:                                    # noqa: BLE001  (a crash is a failure, never a skip)
    import traceback
    traceback.print_exc()
    ok(f"the check ran to its end ({type(e).__name__}: {e})", False)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
