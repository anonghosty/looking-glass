#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Compiled Python beside the code (a start outside the service unit writes __pycache__ there) is ONE summary audit
entry and ONE bell item per start, with the count and the first few paths, never one entry per file (the maintainer's
preview test, 2026-12-01: hundreds of HIGH "compiled Python" lines in the audit log at a start).
An installation made in a temporary folder (the release's lists written by deploy/stale_files.py):
1. a start writes 60 compiled files in four folders: the code check writes ONE code_integrity_compiled entry (the
   count, the first 5 paths, "and 55 more"), no code_integrity_finding for any compiled file;
2. the bell: ONE item for them (the count, the first paths), and no other bell item names a compiled file;
3. the check again (the same files): nothing new in the audit log;
4. the next start writes 3 more: ONE new summary entry (count 3); the bell still ONE item (count 63);
5. code that is not compiled (a planted evilpkg/__init__.py) keeps its own HIGH entry, as before;
6. Security -> Code check still lists every file (the state keeps each finding); the event is labelled in the Audit
   portal.
Run: .venv/bin/python tests/check_compiled_one_entry.py"""
import atexit
import os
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


try:
    import stale_files as SF
    import code_integrity as CI
    import audit_portal
except Exception as e:                                    # noqa: BLE001
    print(f"  FAIL the modules could not be loaded: {type(e).__name__}: {e}")
    sys.exit(1)
CI.pipeline_link.find_dir = lambda base: None             # the platform's folder alone (no pipeline beside it)
CI.pipeline_link.code_check = lambda pdir: None
try:                                                      # its own daily checks run with the code check: not here
    import pipeline_secrets
    pipeline_secrets.daily = lambda *a, **k: None
except Exception:                                         # noqa: BLE001, S110
    pass


class Audit:
    def __init__(self):
        self.rows = []

    def add(self, action, user="", target="", detail=""):
        self.rows.append((action, target, detail))


def compiled_name(s):
    return ".pyc" in s or "__pycache__" in s


_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

W = _tmp(tempfile.mkdtemp(prefix="lg-compiled-"))
root = os.path.join(W, "platform")
SHIPPED = ["app.py", "auth.py", "findings.py", "tools/helper.py", "manage/region_aliases.py", "deploy/update_libraries.sh"]
for r in SHIPPED:
    put(root, r)
os.makedirs(os.path.join(root, "deploy"), exist_ok=True)
shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(root, "deploy", "stale_files.py"))
os.makedirs(os.path.join(root, "data"), exist_ok=True)
SF.write_list(root, history=[])

FOLDERS = ["__pycache__", "tools/__pycache__", "manage/__pycache__", "deploy/__pycache__"]
FIRST = [f"{d}/mod{i:02d}.cpython-312.pyc" for d in FOLDERS for i in range(15)]          # 60, made-up names
for r in FIRST:
    put(root, r, f"made-up compiled bytes {r}\n")

print("1. A start outside the service unit: 60 compiled files, ONE summary entry")
a1 = Audit()
st = CI.check(root, a1, now=1767225600.0)
comp = [x for x in a1.rows if x[0] == "code_integrity_compiled"]
per_file = [x for x in a1.rows if x[0] == "code_integrity_finding" and compiled_name(x[1])]
ok("ONE code_integrity_compiled entry", len(comp) == 1, [x[:2] for x in a1.rows][:8])
ok("...no code_integrity_finding for any compiled file (not one per file)", not per_file, len(per_file))
ok("...the count (60), the first 5 paths and \"and 55 more\"",
   comp and "60 compiled" in comp[0][1] + comp[0][2] and "and 55 more" in comp[0][2]
   and sum(1 for r in FIRST if f"platform/{r}" in comp[0][2]) == 5, comp)
ok("...HIGH, and what to do (move them aside, start through the service)",
   comp and comp[0][2].startswith("HIGH: ") and "Security → Code check" in comp[0][2], comp)
ok("the whole check wrote at most this one entry", len(a1.rows) == 1, [x[:2] for x in a1.rows][:8])

print("2. The bell: ONE item for them")
b = CI.bell(root, now=1767225600.0)
cb = [x for x in b if x["key"].startswith("code-integrity-compiled:")]
ok("ONE bell item for the compiled files", len(cb) == 1, [x["key"] for x in b])
ok("...with the count and the first paths", cb and "60 compiled" in cb[0]["text"] and "platform/__pycache__/mod00" in cb[0]["text"]
   and "and 55 more" in cb[0]["text"] and cb[0]["perms"] == ("settings",) and cb[0]["problem"], cb)
ok("...and no other bell item names a compiled file", not [x for x in b if x not in cb and compiled_name(x["text"])],
   [x["key"] for x in b if x not in cb])

print("3. The check again, the same files: nothing new")
a2 = Audit()
CI.check(root, a2, now=1767225600.0 + 3600)
ok("no new audit entry", a2.rows == [], a2.rows)

print("4. The next start: 3 more")
MORE = [f"tools/__pycache__/late{i}.cpython-312.pyc" for i in range(3)]
for r in MORE:
    put(root, r, f"made-up compiled bytes {r}\n")
a3 = Audit()
CI.check(root, a3, now=1767225600.0 + 86400)
c3 = [x for x in a3.rows if x[0] == "code_integrity_compiled"]
ok("ONE new summary entry, count 3", len(a3.rows) == 1 and len(c3) == 1 and "3 compiled" in c3[0][1], a3.rows)
b3 = [x for x in CI.bell(root) if x["key"].startswith("code-integrity-compiled:")]
ok("...the bell still ONE item, now 63", len(b3) == 1 and "63 compiled" in b3[0]["text"], b3)

print("5. Code that is not compiled keeps its own entry")
put(root, "evilpkg/__init__.py", "made-up code\n")
a4 = Audit()
CI.check(root, a4, now=1767225600.0 + 2 * 86400)
ok("evilpkg/__init__.py: its own HIGH code_integrity_finding", [x[0] for x in a4.rows] == ["code_integrity_finding"]
   and a4.rows[0][1] == "platform/evilpkg/__init__.py" and a4.rows[0][2].startswith("HIGH"), a4.rows)
b4 = CI.bell(root)
ok("...in its own HIGH bell item, which names no compiled file",
   any(x["key"].startswith("code-integrity-high:") and "evilpkg" in x["text"] and not compiled_name(x["text"]) for x in b4),
   [(x["key"], x["text"][:120]) for x in b4])

print("6. Every file still listed; the event labelled")
keys = {f["key"] for f in CI.state(root).get("findings") or []}
ok("Security → Code check: every compiled file is still a finding in the state", all(f"platform/{r}" in keys for r in FIRST + MORE),
   len([k for k in keys if compiled_name(k)]))
ok("code_integrity_compiled has a readable name and a tab in the Audit portal",
   "code_integrity_compiled" in audit_portal.LABEL and audit_portal.TAB_OF.get("code_integrity_compiled") == "system")

print(f"\n{checks - len(fails)} of {checks} compiled-files summary checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
