#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Notes.with_code (notes.py; cifix, 2026-12-10): every note that carries a code, on any name and in any section,
newest first, each with the name it is on. Made-up notes in a temporary folder only (never live data), no database.
The NEGATIVE: the line as it was (the `for key, items in ...` clause swallowed into its comment, found by ruff F821)
raises NameError; and notes.py holds the clause as code, not in a comment.
Run: .venv/bin/python -B tests/check_notes_with_code.py"""
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import notes  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


class People:
    def name(self, user, saved=""):
        return saved or user


CODE = "LG-C-0000000A"
DATA = {"infections": {"examplebot": [{"id": "n1", "text": "made up", "codes": [CODE], "at": 2},
                                      {"id": "n2", "text": "made up, no code", "codes": [], "at": 9}]},
        "issues": {"example issue": [{"id": "n3", "text": "made up", "codes": ["LG-C-0000000B", CODE], "at": 5}]},
        "services": {"example service": [{"id": "n4", "text": "made up", "codes": ["LG-C-0000000B"], "at": 7}]}}
T = tempfile.mkdtemp(prefix="lg-notes-code-")
try:
    path = os.path.join(T, "notes.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(DATA, fh)
    nt = notes.Notes(path, People())
    nt.shown = lambda n, keep=(): {"id": n["id"], "keep": list(keep)}     # the hits only (shown() is checked elsewhere)
    got = nt.with_code(CODE.lower())
    ok("with_code: the two notes carrying the code, newest first, each with the name it is on",
       got == [{"id": "n3", "keep": ["example issue"], "name": "example issue"},
               {"id": "n1", "keep": ["examplebot"], "name": "examplebot"}], got)
    ok("...a code no note carries: nothing", nt.with_code("LG-C-0000000F") == [])
    ok("...the other code: the issue's and the service's notes", [h["id"] for h in nt.with_code("LG-C-0000000B")] == ["n4", "n3"])

    # NEGATIVE: the line as it was before cifix (notes.py:149-150): NameError on every call
    old = ('hits = [(n, key) for sec in SECTIONS            # the name it is on (n["name"] is its author\'s) for key, items in (self.data.get(sec) or {}).items()\n'
           '        for n in items if code in (n.get("codes") or [])]\n')
    try:
        exec(compile(old, "notes.py (before cifix)", "exec"), {"SECTIONS": notes.SECTIONS, "self": nt, "code": CODE})
        raised = ""
    except NameError as e:
        raised = str(e)
    ok("NEGATIVE: the old line (clause inside its comment) raises NameError", "is not defined" in raised, raised or "no error")
    src = open(os.path.join(ROOT, "notes.py"), encoding="utf-8").read()
    ok("notes.py: the `for key, items in` clause is code, not inside a comment",
       re.search(r"#[^\n]*for key, items in", src) is None and re.search(r"^\s+for key, items in \(self\.data\.get\(sec\)", src, re.M) is not None)
finally:
    shutil.rmtree(T, ignore_errors=True)
ok("the temporary folder is removed", not os.path.exists(T))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
