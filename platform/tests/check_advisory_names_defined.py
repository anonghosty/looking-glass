#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every name an advisory's device table carries is defined in its Technical Details, for EVERY kind of finding.

2026-12-02, the maintainer: ADV-2026-003 (an infections finding) listed greedyrat, android.badbox2 and netnut under
Affected, but Technical Details and References defined greedyrat alone. combos.py added the advisory's device names
(and the analyst's ticked names) to what is explained inside `if section == "services":`, so an infections finding
never had them defined. This check reads combos.py's code (no data, no database) and fails when that block, or the
line that puts its names in front of the ones explained, is inside a branch that only some sections take.
Run: .venv/bin/python tests/check_advisory_names_defined.py"""
import ast
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(os.path.dirname(HERE), "combos.py"), encoding="utf-8").read()
tree = ast.parse(SRC)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def section_ifs(node, path=()):
    """Yield (statement, the enclosing `if` tests that name `section`) for every statement."""
    for child in ast.iter_child_nodes(node):
        here = path
        if isinstance(node, ast.If) and child in node.body + node.orelse and "section" in ast.unparse(node.test):
            here = path + (ast.unparse(node.test),)
        yield child, here
        yield from section_ifs(child, here)


def assigns(target, value_has):
    return [(n, p) for n, p in section_ifs(tree)
            if isinstance(n, ast.Assign) and any(ast.unparse(t) == target for t in n.targets) and value_has in ast.unparse(n.value)]


print("== the advisory's device names are explained whatever the finding's section")
av = assigns("av_", "job.get('advisory')")      # ast.unparse writes single quotes
ok("combos.py reads the advisory's devices for the definitions (av_ = job.get(\"advisory\") ...)", len(av) == 1, len(av))
for n, p in av:
    ok("…not only inside a section branch (an infections finding's advisory gets its names defined)", not p, " / ".join(p))
heads = assigns("heads", "ticked + heads")
ok("the ticked and device names go in front of what is explained (heads = list(dict.fromkeys(ticked + heads)))", len(heads) == 1, len(heads))
for n, p in heads:
    ok("…for every section", not p, " / ".join(p))

print(f"\n{checks - len(fails)} of {checks} advisory-names checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
