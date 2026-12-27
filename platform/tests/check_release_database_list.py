#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The pipeline files a release ships (tools/make_release.py DATABASE_FILES) include every module the shipped
pipeline imports (2026-12-08: the list had lacked web_settings.py and shared_files.py since 2026-12-02, so a build
made by make_release.py had a pipeline that could not start; releases built another way had them).
1. database_import_refusals() on a made-up pipeline folder: a module imported at the top, inside a function, or as
   "from x import y" but not listed stops the build; listed, it does not; the standard library and installed
   packages never count; a relative import is not a pipeline module; an unreadable file is named;
2. the five modules found missing on 2026-12-08 are listed;
3. the real pipeline folder beside the platform (database/ in a release, ~/shadowserver on the maintainer's computer,
   or LG_TEST_PIPELINE_SRC): every listed file is there and no shipped module is left out.
Usage: tests/check_release_database_list.py"""
# PYC-RECUR (suitefix2, 2026-12-10: a run without -B left tools/__pycache__/release_docs.*.pyc in the working
# copy): this check loads the maintainer's tools, so it writes no compiled file however it is started, and every
# child it starts inherits the same (tests/check_tools_no_pyc.py)
import os as _os, sys as _sys  # noqa: E401,E402
_sys.dont_write_bytecode = True
_os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
_os.environ.setdefault("PYTHONPYCACHEPREFIX", "/dev/null/looking-glass-no-pycache")
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
if not os.path.isfile(os.path.join(ROOT, "tools", "make_release.py")):
    # a maintainer check (tests/maintainer_rows.txt): a release ships no tools/make_release.py
    print("SKIPPED: not the maintainer's copy (no tools/make_release.py); a maintainer check, run with LG_SUITE=all")
    sys.exit(77)
import make_release as MR  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


print("1. A made-up pipeline folder")
tmp = tempfile.mkdtemp(prefix="lg-dbfiles-")
try:
    def put(rel, text):
        p = os.path.join(tmp, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(text)
    put("main.py", "import os, json\nimport helper\nfrom .pkg import x\n\ndef later():\n    import lazy\n    from extra import y\n")
    put("helper.py", "import requests\n")
    put("lazy.py", "")
    put("extra.py", "")
    put("tests/test_main.py", "import main\nimport unknown_module\n")
    put("broken.py", "def (:\n")
    r = MR.database_import_refusals(tmp, ["main.py", "tests/test_main.py"])
    ok("a top-level import of an unlisted module stops the build", any("imports helper" in x for x in r), r)
    ok("…one inside a function too", any("imports lazy" in x for x in r), r)
    ok("…and 'from extra import y'", any("imports extra" in x for x in r), r)
    ok("the standard library, installed packages and modules not in the folder never count",
       not any(n in x for x in r for n in ("imports os", "imports json", "imports requests", "imports unknown_module")), r)
    ok("a relative import is not a pipeline module", not any("pkg" in x for x in r), r)
    ok("a test that imports a listed module is fine", not any("tests/test_main.py" in x for x in r), r)
    r = MR.database_import_refusals(tmp, ["main.py", "helper.py", "lazy.py", "extra.py", "tests/test_main.py"])
    ok("everything listed: nothing stops the build", r == [], r)
    r = MR.database_import_refusals(tmp, ["broken.py"])
    ok("a listed file that cannot be read is named", len(r) == 1 and "broken.py: not read" in r[0], r)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("2. The modules missing until 2026-12-08")
need = ["web_settings.py", "shared_files.py", "trusted_place.py", "secrets_gate.py", "env_backups.py", "confirm_purge.sh"]
ok("web_settings, shared_files, trusted_place, secrets_gate, env_backups and confirm_purge.sh are in DATABASE_FILES",
   all(n in MR.DATABASE_FILES for n in need), [n for n in need if n not in MR.DATABASE_FILES])
ok("no entry twice", len(MR.DATABASE_FILES) == len(set(MR.DATABASE_FILES)))

print("3. The real pipeline folder")
cands = [os.environ.get("LG_TEST_PIPELINE_SRC", ""), os.path.join(os.path.dirname(ROOT), "database"),
         os.path.join(os.path.dirname(ROOT), "shadowserver"), os.path.expanduser("~/shadowserver")]
db = next((c for c in cands if c and os.path.isfile(os.path.join(c, "shadowserver_pipeline.py"))), None)
ok("a pipeline folder is beside the platform (database/, shadowserver/ or LG_TEST_PIPELINE_SRC)", db is not None, cands)
if db:
    # in a release the guides have moved to the top docs/ (tools/release_docs.py), so database/docs/ is not asked for
    missing = [r for r in MR.DATABASE_FILES if not os.path.isfile(os.path.join(db, r))
               and not (r.startswith("docs/") and r.endswith(".md"))]
    ok(f"every listed file is in {os.path.basename(db.rstrip('/'))}/", not missing, missing)
    r = MR.database_import_refusals(db, MR.DATABASE_FILES)
    ok("no module the shipped pipeline imports is left out", r == [], r)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
