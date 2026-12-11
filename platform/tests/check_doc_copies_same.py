#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The two copies of every guide read the same, so a change made to one copy only cannot land (suitefix2, 2026-12-10:
lgxmask changed docs/TECHNICAL_REFERENCE.md and not tools/release_root/docs/TECHNICAL_REFERENCE.md, and no release
could be built until both read the same: make_release stops at "docs layout: ... differ").

In the maintainer's working copy: for each guide tools/release_docs.py moves (MOVES) whose source copy the build ships
(not in tools/make_release.py's PLATFORM_SKIP), the source copy converted to its release place by the build's own
function (release_docs.converted: the links and path mentions) equals tools/release_root's copy, byte for byte. The
differences allowed are exactly the ones converted() makes (the link paths), nothing else.
In a release (no tools/release_docs.py): each guide is there once, at docs/ beside the platform, never a second copy
inside the platform.
Negatives (temp copies): a line added to one copy only, and a link left in its source form, are both found.
Reads files only. Run: tests/check_doc_copies_same.py   (its own #! line: compiled files kept away from the code)"""
import ast
import fnmatch
import os
import shutil
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{str(info)[:400]}]"))
    if not cond:
        fails.append(label)


def platform_skip(plat):
    """make_release.py's PLATFORM_SKIP, read from its text (the build script is not imported)."""
    tree = ast.parse(open(os.path.join(plat, "tools", "make_release.py"), encoding="utf-8").read())
    for n in tree.body:
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "PLATFORM_SKIP" for t in n.targets):
            return ast.literal_eval(n.value)
    raise ValueError("no PLATFORM_SKIP in tools/make_release.py")


def pairs_differing(plat, rd, skip):
    """[(source rel, release rel, first differing line number or 'missing')] over the shipped platform guides."""
    out, seen = [], 0
    for old, new in rd.MOVES.items():
        if not old.startswith("platform/"):
            continue                                       # the pipeline's guides live in the pipeline's own tree
        src_rel = old[len("platform/"):]
        if any(fnmatch.fnmatch(src_rel, pat) for pat in skip):
            continue                                       # the source copy is not shipped: nothing to differ
        src, dst = os.path.join(plat, src_rel), os.path.join(plat, "tools", "release_root", new)
        if not os.path.isfile(src):
            continue                                       # only the release_root copy: one text
        seen += 1
        if not os.path.isfile(dst):
            out.append((src_rel, new, "missing"))
            continue
        a = rd.converted(open(src, encoding="utf-8").read(), old, new).split("\n")
        b = open(dst, encoding="utf-8").read().split("\n")
        if a != b:
            first = next((i + 1 for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)) + 1)
            out.append((src_rel, new, first))
    return out, seen


if os.path.isfile(os.path.join(PLAT, "tools", "release_docs.py")):
    print("The maintainer's working copy: every guide's two copies")
    sys.path.insert(0, os.path.join(PLAT, "tools"))
    import release_docs as RD
    skip = platform_skip(PLAT)
    bad, seen = pairs_differing(PLAT, RD, skip)
    ok(f"each of the {seen} shipped guides with two copies reads the same once converted (make_release's own rule)",
       seen >= 5 and not bad, bad)
    # negatives on a temp copy of the guides
    T = tempfile.mkdtemp(prefix="lg-doc-copies-")
    try:
        for rel in ["tools/make_release.py"] + [o[len("platform/"):] for o in RD.MOVES if o.startswith("platform/")] + \
                   [os.path.join("tools", "release_root", n) for n in RD.MOVES.values()]:
            s = os.path.join(PLAT, rel)
            if os.path.isfile(s):
                os.makedirs(os.path.dirname(os.path.join(T, rel)), exist_ok=True)
                shutil.copyfile(s, os.path.join(T, rel))
        base, _ = pairs_differing(T, RD, skip)
        ok("the temp copy reads the same as the tree (the negatives start clean)", base == [], base)
        p = os.path.join(T, "docs", "TECHNICAL_REFERENCE.md")
        with open(p, "a", encoding="utf-8") as f:
            f.write("\nA paragraph added to one copy only.\n")
        got, _ = pairs_differing(T, RD, skip)
        ok("planted: a paragraph in docs/ only FAILS (the lgxmask case)", [g[0] for g in got] == ["docs/TECHNICAL_REFERENCE.md"], got)
        shutil.copyfile(os.path.join(PLAT, "docs", "TECHNICAL_REFERENCE.md"), p)
        q = os.path.join(T, "tools", "release_root", "docs", "USER_GUIDE.md")
        text = open(q, encoding="utf-8").read()
        with open(q, "w", encoding="utf-8") as f:
            f.write(text + "\nSee [the security policy](../docs/SECURITY.md).\n")
        got, _ = pairs_differing(T, RD, skip)
        ok("planted: a line in the release copy only (a source-form link) FAILS", [g[0] for g in got] == ["docs/USER_GUIDE.md"], got)
    finally:
        shutil.rmtree(T, ignore_errors=True)
else:
    print("A release: each guide once, at docs/ beside the platform")
    top = os.path.dirname(PLAT)
    shipped = [n for n in ("CONFIGURATION", "INSTALLATION", "OPERATIONS", "TECHNICAL_REFERENCE", "USER_GUIDE")
               if os.path.isfile(os.path.join(top, "docs", f"{n}.md"))]
    second = [f"platform/docs/{n}.md" for n in shipped if os.path.isfile(os.path.join(PLAT, "docs", f"{n}.md"))]
    ok("the guides are at docs/ beside the platform", len(shipped) == 5, shipped)
    ok("no second copy of a guide inside the platform", not second, second)

print(f"\n{checks - len(fails)}/{checks} guide copy checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
