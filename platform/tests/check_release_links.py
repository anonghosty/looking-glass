#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A release holds no symbolic link (the maintainer's check: tools/make_release.py is not shipped).

A. tools/make_release.py: link_refusals() names every symbolic link the build would ship (a file or a folder link in the
   platform, a link at the top of the release, a database file or a folder on its way that is a link) and nothing it
   leaves out (.venv, data/tls, this computer's own files); main() stops before copying anything when there is one, and
   the finished folder is checked for links again. Checked only where that copy is (it is not in a release).
S. What the release ships: deploy/stale_files.checked_links() (verify_install.py --links-only and the code check use
   it) names a file link, a folder link and a second name in an installed release, and not the installer's .venv.
B. A packed release (.tgz): no symbolic or hard link entry at all (what `tar -tv` shows as 'l' or 'h'). The release files
   to check are given as arguments or in LG_RELEASE_TGZ (several separated by ':'); without one, part B checks a .tgz
   this check packs from a release-shaped folder, so it always runs.
Run: .venv/bin/python tests/check_release_links.py [release.tgz ...]"""
import ast
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tarfile
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(root, rel, text="made up\n"):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def tgz_links(path):
    """Every member of a .tgz that is a symbolic or hard link: [(name, what it points to)]."""
    with tarfile.open(path, "r:gz") as t:
        return [(m.name, m.linkname) for m in t.getmembers() if m.issym() or m.islnk()]


W = tempfile.mkdtemp(prefix="lg-rel-links-")
try:
    print("A. tools/make_release.py refuses to ship a symbolic link")
    path = os.path.join(PLAT, "tools", "make_release.py")
    MR = None
    if os.path.isfile(path):
        loader = importlib.machinery.SourceFileLoader("lg_make_release_links", path)
        MR = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(MR)
        ok("tools/make_release.py (the maintainer's copy) has link_refusals() and symlinks_under()",
           hasattr(MR, "link_refusals") and hasattr(MR, "symlinks_under"), path)
    else:
        print("  (tools/make_release.py is the maintainer's copy and not in a release: part A is checked where it is;"
              " part S below checks what the release ships)")
    if MR is not None and hasattr(MR, "link_refusals"):
        plat, db, top = os.path.join(W, "p"), os.path.join(W, "d"), os.path.join(W, "top")
        for r in ("app.py", "templates/a.html", "static/js/a.js", "data/report_feed.json", "reference/issues.json",
                  "tools/t.py"):
            put(plat, r)
        for r in ("run.sh", "tests/test_a.py"):
            put(db, r)
        put(top, "README.md")
        put(top, "docs/a.md")
        files = ["run.sh", "tests/test_a.py"]
        ok("a tree without links: nothing refused", MR.link_refusals(plat, db, top, files) == [],
           MR.link_refusals(plat, db, top, files))
        # what is never shipped may be a link: .venv, data/tls, data/<run-time file>, deploy/*.service
        os.makedirs(os.path.join(plat, ".venvs", "v1"))
        os.symlink(os.path.join(plat, ".venvs", "v1"), os.path.join(plat, ".venv"))
        os.makedirs(os.path.join(W, "tls"))
        os.symlink(os.path.join(W, "tls"), os.path.join(plat, "data", "tls"))
        os.symlink(os.path.join(W, "tls"), os.path.join(plat, "data", "sessions.json"))
        ok("links in what is never shipped (.venv, data/tls, a run-time file in data/): not refused",
           MR.link_refusals(plat, db, top, files) == [], MR.link_refusals(plat, db, top, files))
        cases = [("a platform file link (static/js/b.js)", os.path.join(plat, "static", "js", "b.js"), os.path.join(plat, "app.py"),
                  "platform/static/js/b.js"),
                 ("a platform folder link (templates/part)", os.path.join(plat, "templates", "part"), os.path.join(W, "tls"),
                  "platform/templates/part"),
                 ("a linked platform folder above the code (static)", None, None, "platform/static"),
                 ("a shipped seed that is a link (data/report_feed.json)", None, None, "platform/data/report_feed.json"),
                 ("a reference file that is a link (reference/issues.json)", None, None, "platform/reference/issues.json"),
                 ("a link at the top of the release (docs/b.md)", os.path.join(top, "docs", "b.md"), os.path.join(top, "README.md"),
                  "(top of the release) docs/b.md"),
                 ("a database file that is a link (run.sh)", None, None, "database/run.sh"),
                 ("a database folder on the way that is a link (tests)", None, None, "database/tests")]
        for label, at, target, want in cases:
            undo = None
            if at:
                os.symlink(target, at)
                undo = lambda a=at: os.remove(a)   # noqa: E731
            else:
                rel = want.split("/", 1)[1]
                base = plat if want.startswith("platform/") else db
                p = os.path.join(base, *rel.split("/"))
                os.rename(p, p + ".real")
                os.symlink(os.path.basename(p) + ".real", p)
                undo = lambda p=p: (os.remove(p), os.rename(p + ".real", p))   # noqa: E731
            got = MR.link_refusals(plat, db, top, files)
            ok(f"refused: {label}", any(want in g for g in got) and len(got) == 1, got)
            undo()
        hard = [("a code file with a second name (tools/t2.py = tools/t.py)", os.path.join(plat, "tools", "t.py"),
                 os.path.join(plat, "tools", "t2.py"), "platform/tools/t2.py"),
                ("a code file whose second name is a run-time data file (app.py = data/run.json)", os.path.join(plat, "app.py"),
                 os.path.join(plat, "data", "run.json"), "platform/app.py"),
                ("a database file with a second name (run.sh = elsewhere)", os.path.join(db, "run.sh"),
                 os.path.join(W, "run.sh.twin"), "database/run.sh")]
        for label, src_, twin, want in hard:
            os.link(src_, twin)
            got = MR.link_refusals(plat, db, top, files)
            ok(f"refused: {label}", any(want in g and "second name" in g for g in got), got)
            os.remove(twin)
        src = open(path, encoding="utf-8").read()
        tree = ast.parse(src)
        main = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"), None)
        body = ast.get_source_segment(src, main) if main else ""
        ok("main() calls link_refusals() and stops before the first copy",
           "link_refusals(" in body and body.find("link_refusals(") < body.find("shutil.copy") and "sys.exit" in
           body[body.find("link_refusals("):body.find("shutil.copy")], body[:200])
        ok("main() looks for links in the finished folder before it may be marked clean",
           "symlinks_under(out, hard=True)" in body
           and body.find("symlinks_under(out, hard=True)") < body.rfind(".looking-glass-clean"))
        # the build markers are main()'s own: a copy left in tools/release_root never reaches a new release folder
        # (suitefix 2026-12-10: release_root held a .looking-glass-clean, copied in before the secret scan)
        rr = os.path.join(W, "rr")
        for r in ("README.md", "docs/a.md", ".looking-glass-clean", ".looking-glass-release", "site/x.html", "feed/README.md"):
            put(rr, r)
        got = MR.root_entries(rr) if hasattr(MR, "root_entries") else None
        ok("release_root's copy leaves out both build markers (and site/), keeps the rest",
           got == ["README.md", "docs", "feed"], got)
        ok("main() copies the top of the release only through root_entries()",
           "for f in root_entries(root_src)" in body and "os.listdir(root_src)" not in body, body[:120])

    print("\nS. what the release ships: deploy/stale_files.checked_links() (verify_install --links-only, the code check)"
          " names every link in an installed release")
    sfp = os.path.join(PLAT, "deploy", "stale_files.py")
    SF = None
    if os.path.isfile(sfp):
        ld = importlib.machinery.SourceFileLoader("lg_stale_files_links", sfp)
        SF = importlib.util.module_from_spec(importlib.util.spec_from_loader(ld.name, ld))
        ld.exec_module(SF)
    ok("deploy/stale_files.py ships checked_links()", SF is not None and hasattr(SF, "checked_links"), sfp)
    if SF is not None and hasattr(SF, "checked_links"):
        inst = os.path.join(W, "inst")
        sp, sd = os.path.join(inst, "platform"), os.path.join(inst, "database")
        for r in ("app.py", "templates/a.html", "static/js/a.js", "tools/t.py"):
            put(sp, r)
        put(sd, "run.sh")
        rels = lambda folder, part: [(x["rel"], bool(x.get("refuse")), bool(x.get("hard"))) for x in SF.checked_links(folder, part)]  # noqa: E731
        ok("an installed release without links: nothing named", rels(sp, "platform") == [] and rels(sd, "database") == [],
           (rels(sp, "platform"), rels(sd, "database")))
        os.makedirs(os.path.join(sp, ".venvs", "v1"))
        os.symlink(os.path.join(sp, ".venvs", "v1"), os.path.join(sp, ".venv"))
        ok("the installer's .venv -> .venvs/<one>: not named", rels(sp, "platform") == [], rels(sp, "platform"))
        scases = [("a platform file link (static/js/b.js)", sp, "platform", "static/js/b.js", os.path.join(sp, "app.py")),
                  ("a platform folder link (templates/part)", sp, "platform", "templates/part", os.path.join(W, "elsewhere")),
                  ("a database file link (linked.sh)", sd, "database", "linked.sh", os.path.join(sd, "run.sh"))]
        os.makedirs(os.path.join(W, "elsewhere"), exist_ok=True)
        for label, folder, part, rel, target in scases:
            at = os.path.join(folder, *rel.split("/"))
            os.symlink(target, at)
            got = rels(folder, part)
            ok(f"named and refused: {label}", (rel, True, False) in got and len(got) == 1, got)
            os.remove(at)
        os.link(os.path.join(sp, "tools", "t.py"), os.path.join(sp, "tools", "t2.py"))
        got = rels(sp, "platform")
        ok("named: a code file with a second name (tools/t2.py = tools/t.py)",
           any(r in ("tools/t.py", "tools/t2.py") and rf and h for r, rf, h in got), got)
        os.remove(os.path.join(sp, "tools", "t2.py"))

    print("\nB. the packed release holds no link entry")
    tgzs = [a for a in sys.argv[1:] if a] + [x for x in os.environ.get("LG_RELEASE_TGZ", "").split(":") if x]
    if not tgzs:
        rel = os.path.join(W, "pack", "looking-glass")
        put(rel, "platform/app.py")
        put(rel, "database/run.sh")
        good = os.path.join(W, "good.tgz")
        with tarfile.open(good, "w:gz") as t:
            t.add(rel, arcname="looking-glass")
        os.symlink("app.py", os.path.join(rel, "platform", "l.py"))
        bad = os.path.join(W, "bad.tgz")
        with tarfile.open(bad, "w:gz") as t:
            t.add(rel, arcname="looking-glass")
        ok("the listing finds a link entry in a packed folder that holds one", tgz_links(bad) == [("looking-glass/platform/l.py", "app.py")],
           tgz_links(bad))
        tgzs = [good]
    for p in tgzs:
        if not os.path.isfile(p):
            ok(f"{p}: the release file is there", False, p)
            continue
        found = tgz_links(p)
        ok(f"{os.path.basename(p)}: no symbolic or hard link entry", not found, found[:10])
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
