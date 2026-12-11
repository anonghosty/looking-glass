#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No shipped text file carries UTF-8 read as Windows-1252 (an ellipsis or a curly quote turned into three letters
starting with a-circumflex; the lead 12-10: a test label in check_small_codes.py had it). Every text file of the platform's code folders is read as UTF-8 and searched for
the sequence; a planted file proves the check finds it (a negative)."""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(label)


BAD = chr(0xE2) + chr(0x20AC)          # the first two characters of every misread ellipsis, curly quote or dash
EXT = (".py", ".js", ".sh", ".html", ".css", ".md", ".json", ".yml", ".yaml", ".txt", ".template")
SKIP = {".venv", ".venvs", "data", "backups", "logs", "env_backups", "node_modules", "__pycache__", ".git"}


def found(root):
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP]
        for f in files:
            if not f.endswith(EXT):
                continue
            p = os.path.join(d, f)
            try:
                t = open(p, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            if BAD in t:
                out.append(os.path.relpath(p, root))
    return out


print("No UTF-8 read as Windows-1252 in a shipped text file")
# the needle itself is written with escapes above, so this file never matches
hits = found(ROOT)
ok("none in the platform's text files", not hits, hits[:10])
with tempfile.TemporaryDirectory() as t:
    with open(os.path.join(t, "planted.py"), "w", encoding="utf-8") as fh:
        fh.write('label = "' + BAD + chr(0xA6) + ' planted"\n')
    ok("a planted one is found (the check works)", found(t) == ["planted.py"], found(t))
print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
