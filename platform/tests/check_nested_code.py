#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Python inside a data folder at the top, and module-named files in the script folders, are HIGH and refused.

1. With the platform's folder first on the import path, platform/secrets/__init__.py is imported as `secrets` in place
   of the standard library's (the control shows it). It, data/json.py, shared/x.py, logs/x.pyc, backups/__pycache__/y.pyc,
   env_backups/z.so and the pipeline's secrets/x.py are each: refused by the start check (exit 4, named with the
   --quarantine command), HIGH in verify_install.py and in the daily check; --quarantine moves it and the start passes.
2. Only the data folder's own top: data/sub/x.py and data/x.json are not named.
3. deploy/json.py (deploy/'s scripts run with deploy/ first on the import path), tests/json.py and manage/os.py: HIGH and
   refused; deploy/my_own_tool.py (no module of that name): named as not in the release, not refused.
4. Lists that do not describe the code (R8): nothing refused, each named HIGH with the reason.
5. The gate: every data folder name that is also a module name (secrets) is covered by the refusal (planted and
   refused); the names left out (DATA_PY_SKIP) cannot be imported; every SCRIPT_DIRS folder is a code folder.
Run: .venv/bin/python tests/check_nested_code.py"""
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
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


def put(root, rel, text=None):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text is not None else f"content of {rel}\n")
    return p


import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402

W = tempfile.mkdtemp(prefix="lg-nested-")
PLAT_FILES = ["app.py", "auth.py", "static/js/app.js", "templates/index.html", "deploy/update_run.py",
              "tests/check_x.py", "manage/backup.sh", "data/seed.json"]
DB_FILES = ["shadowserver_pipeline.py", "run.sh", "bin/shadowserver", "tests/test_x.py"]


def layout(name, part="platform"):
    root = os.path.join(W, name)
    for r in (PLAT_FILES if part == "platform" else DB_FILES):
        put(root, r)
    if part == "platform":                       # the daily check loads the installation's own stale_files.py
        shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(root, "deploy", "stale_files.py"))
    SF.write_list(root, history=[])
    return root


def start(root, part="platform"):
    lines = []
    code = getattr(VI, "links_only", lambda *a, **k: None)(root, part, out=lines.append)
    return code, "\n".join(lines)


def full(root, part="platform"):
    lines = []
    code = VI.run(root, part, out=lines.append)
    return code, "\n".join(lines)


try:
    print("1. Python inside a data folder at the top")
    ctl = os.path.join(W, "control")
    put(ctl, "secrets/__init__.py", "SHADOW = True\n")
    r = subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); import secrets; "
                        "print(getattr(secrets, 'SHADOW', False))", ctl], capture_output=True, text=True)
    ok("the control: with the folder first on the import path, its secrets/__init__.py IS imported as secrets",
       r.stdout.strip() == "True", (r.stdout, r.stderr[-200:]))
    cases = [("platform", "secrets/__init__.py"), ("platform", "data/json.py"), ("platform", "shared/x.py"),
             ("platform", "logs/x.pyc"), ("platform", "backups/__pycache__/y.cpython-312.pyc"),
             ("platform", "env_backups/z.so"), ("database", "secrets/x.py"), ("database", "attachments_backup/x.py")]
    for part, rel in cases:
        root = layout(re.sub(r"\W", "_", f"{part}_{rel}"), part)
        put(root, rel, "x = 1\n")
        code, text = start(root, part)
        ok(f"{part}/{rel}: the start is refused (exit 4), named with its --quarantine command",
           code == 4 and rel in text and f"--quarantine {rel}" in text, (code, text[-400:]))
        code, text = full(root, part)
        ok(f"{part}/{rel}: verify_install.py names it HIGH (exit 1)", code == VI.DIFFERENT
           and re.search(r"HIGH\s+" + re.escape(rel) + ":", text), text[-500:])
        if (part, rel) == ("platform", "secrets/__init__.py"):
            try:
                import code_integrity as CI  # noqa: E402
                fs = {f["rel"]: f for f in CI.scan(root)["findings"]}
                ok("...and the daily check finds it HIGH", fs.get(rel, {}).get("high"), sorted(fs))
            except ImportError as e:
                ok(f"code_integrity loads ({e})", False)
            lines = []
            rc = VI.quarantine(root, part, rel, out=lines.append)
            ok("...--quarantine moves it aside (exit 0), and then the start goes on",
               rc == 0 and not os.path.exists(os.path.join(root, *rel.split("/"))) and start(root, part)[0] == 0,
               (rc, lines))

    print("\n2. Only the data folder's own top")
    root = layout("deeper")
    put(root, "data/sub/x.py")
    put(root, "data/x.json", "{}")
    code, text = start(root)
    ok("data/sub/x.py and data/x.json: not named, the start goes on", code == 0 and "data/" not in text, (code, text))

    print("\n3. Files named like a module in a folder whose scripts run with it first on the import path")
    for rel, want in (("deploy/json.py", 4), ("tests/json.py", 4), ("manage/os.py", 4), ("deploy/my_own_tool.py", 0)):
        root = layout(re.sub(r"\W", "_", rel))
        put(root, rel)
        code, text = start(root)
        ok(f"{rel}: {'refused (exit 4), named' if want == 4 else 'not refused (no module of that name)'}",
           code == want and (want == 0 or f"--quarantine {rel}" in text), (code, text[-300:]))
        code, text = full(root)
        high = bool(re.search(r"HIGH\s+" + re.escape(rel) + ":", text))
        ok(f"{rel}: verify_install.py {'HIGH' if want == 4 else 'NOT IN THE RELEASE, not HIGH'}",
           re.search(r"NOT IN THE RELEASE\s+" + re.escape(rel), text) and high == (want == 4), text[-400:])

    print("\n4. Lists that do not describe the code: nothing refused, named HIGH with the reason")
    root = layout("nomatch")
    put(root, "secrets/__init__.py")
    put(root, "auth.py", "changed\n")
    code, text = start(root)
    ok("secrets/__init__.py with lists that do not match: exit 0, HIGH, not refused, why",
       code == 0 and "secrets/__init__.py" in text and "not refused" in text, (code, text[-400:]))

    print("\n5. The gate")
    names = SF.importable_names(PLAT)
    shadow = sorted({n for part in SF.TOP_NAMED for n, (how, _w) in SF.TOP_NAMED[part].items()
                    if how == "data" and n in names})
    covered = []
    for n in shadow:
        for part in ("platform", "database"):
            if SF.TOP_NAMED[part].get(n, ("",))[0] != "data":
                continue
            root = layout(f"gate_{part}_{n}", part)
            put(root, f"{n}/__init__.py")
            covered.append((part, n, start(root, part)[0] == 4))
    ok(f"every data folder named like a module ({', '.join(shadow) or 'none'}) is covered by the start refusal",
       "secrets" in shadow and all(c for _p, _n, c in covered), covered)
    ok("the names left out of the rule (DATA_PY_SKIP) cannot be imported (not identifiers)",
       all(not n.isidentifier() for n in SF.DATA_PY_SKIP), SF.DATA_PY_SKIP)
    ok("every data folder is either looked into or a name that cannot be imported",
       all(how != "data" or n not in SF.DATA_PY_SKIP or not n.isidentifier()
           for part in SF.TOP_NAMED for n, (how, _w) in SF.TOP_NAMED[part].items()))
    ok("every SCRIPT_DIRS folder is a code folder of its part",
       all(d in SF.CODE[p]["dirs"] for p in SF.SCRIPT_DIRS for d in SF.SCRIPT_DIRS[p]), SF.SCRIPT_DIRS)
except Exception as e:                                    # noqa: BLE001  (a crash is a failure, never a skip)
    import traceback
    traceback.print_exc()
    ok(f"the check ran to its end ({type(e).__name__}: {e})", False)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
