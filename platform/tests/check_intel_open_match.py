#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""intel.js openMatch (B14-1): the "Looking Glass asks" match view must not use an undeclared name. intel.js runs under
"use strict", so an undeclared `a` is a ReferenceError and a match with 2+ places opened empty. Static (no Node.js
here): Python blanks the strings, comments and regexes of intel.js, finds openMatch by its braces and checks:
1. every bare `a` used in openMatch is declared in it or in a block that encloses it (NEGATIVE: a made-up snippet
   with an undeclared `a` is caught, one that declares it is not);
2. the "Side by side" tab of a match with 2+ places still opens the compare view (pick(-1)).
LG_INTEL_JS=<path> checks another copy of intel.js (the old one, to see row 1 fail).
Run: .venv/bin/python -B tests/check_intel_open_match.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def blank(src):
    """The source with the insides of strings, comments, regexes and template text turned to spaces (same length,
    newlines kept); the ${...} parts of a template stay code."""
    out, i, n = list(src), 0, len(src)
    tpl = []                                           # brace depth at each open ${ of a template
    depth, prev = 0, ""

    def wipe(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    def template_text(i):                              # from just after ` or }: to the closing ` or the next ${
        j = i
        while j < n:
            if src[j] == "\\":
                j += 2
                continue
            if src[j] == "`":
                wipe(i, j)
                return j + 1, False
            if src[j] == "$" and j + 1 < n and src[j + 1] == "{":
                wipe(i, j)
                return j + 2, True
            j += 1
        wipe(i, n)
        return n, False

    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            wipe(i, j)
            i = j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            wipe(i, j)
            i = j
            continue
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c and src[j] != "\n":
                j += 2 if src[j] == "\\" else 1
            wipe(i + 1, j)
            i, prev = j + 1, "s"
            continue
        if c == "`":
            i, opened = template_text(i + 1)
            if opened:
                tpl.append(depth)
                depth += 1
            prev = "s"
            continue
        if c == "/" and (prev == "" or prev in "(,=:[!&|?{};+-*%<>~^" or re.search(r"\b(return|typeof|case|in|of)\s*$", src[max(0, i - 8):i])):
            j, cls = i + 1, False
            while j < n and src[j] != "\n":
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == "[":
                    cls = True
                elif src[j] == "]":
                    cls = False
                elif src[j] == "/" and not cls:
                    break
                j += 1
            wipe(i + 1, j)
            i, prev = j + 1, "s"
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if tpl and depth == tpl[-1]:
                tpl.pop()
                i, opened = template_text(i + 1)
                if opened:
                    tpl.append(depth)
                    depth += 1
                prev = "s"
                continue
        prev = c if not (c.isalnum() or c in "_$") else "w"
        i += 1
    return "".join(out)


def blocks(code):
    """(start, end) of every {...} block, by the position of its braces."""
    st, res = [], []
    for k, c in enumerate(code):
        if c == "{":
            st.append(k)
        elif c == "}" and st:
            res.append((st.pop(), k))
    return res


def arrow_body(code, bl, i):
    """(start, end) of an arrow function's body, `i` just after its =>: a {...} block, else the expression up to the
    first , ; or closing bracket at its own depth."""
    while i < len(code) and code[i] in " \t\r\n":
        i += 1
    if i < len(code) and code[i] == "{":
        return next((s, e) for s, e in bl if s == i)
    j, dep = i, 0
    while j < len(code):
        c = code[j]
        if c in "([{":
            dep += 1
        elif c in ")]}":
            if dep == 0:
                break
            dep -= 1
        elif c in ",;" and dep == 0:
            break
        j += 1
    return i, j


def decls(code, bl, name):
    """Every declaration of `name`: (position of the name, start, end of the scope it is visible in). const/let/var:
    the innermost block around it (the whole file at top level); an arrow's or a function's parameter: its body."""
    out = []

    def block_of(p):
        inner = [(s, e) for s, e in bl if s < p < e]
        return max(inner, key=lambda x: x[0]) if inner else (0, len(code))

    def loop_body(p):                                  # p: the ( of a for header; from it to the end of the loop's body
        dep, j = 0, p
        while j < len(code):
            dep += {"(": 1, ")": -1}.get(code[j], 0)
            if dep == 0:
                break
            j += 1
        k = j + 1
        while k < len(code) and code[k] in " \t\r\n":
            k += 1
        if k < len(code) and code[k] == "{":
            return p, next(e for s, e in bl if s == k)
        e = code.find(";", k)
        return p, len(code) if e < 0 else e

    # only names declared directly: an initializer stops at ( = [ { so a call's argument is never taken as declared
    for d in re.finditer(r"\b(?:const|let|var)\s+(?:[\w$]+\s*=[^,;(=\[{]*,\s*)*(" + name + r")\b(?!\s*[.(\[])", code):
        f = re.search(r"\bfor\s*\(\s*$", code[max(0, d.start() - 12):d.start()])
        out.append((d.start(1),) + (loop_body(d.start() - len(f.group()) + f.group().index("(")) if f else block_of(d.start())))
    for d in re.finditer(r"(?<![\w$.])(" + name + r")\s*=>|\(\s*(?:[\w$]+\s*,\s*)*(" + name + r")\s*(?:,[^()]*)?\)\s*=>", code):
        out.append((d.start(1) if d.group(1) else d.start(2),) + arrow_body(code, bl, d.end()))
    for d in re.finditer(r"\bfunction\b[^(]*\(([^)]*)\)\s*\{", code):
        p = re.search(r"(?<![\w$.])" + name + r"(?![\w$])", d.group(1))
        if p:
            out.append((d.start(1) + p.start(),) + next((s, e) for s, e in bl if s == d.end() - 1))
    return out


def undeclared(code, fn, name="a"):
    """Line numbers of the uses of `name` in function `fn` with no declaration whose scope holds that use (in the
    function or around it); None if fn is absent."""
    m = re.search(r"\bfunction\s+" + re.escape(fn) + r"\s*\(", code)
    if not m:
        return None
    bl = blocks(code)
    body_end = next(e for s, e in bl if s == code.index("{", m.end()))
    ds = decls(code, bl, name)
    names = {p for p, _, _ in ds}
    bad = []
    # a use: not part of a longer name, not a property (x.a) but a spread (...a) is; a ternary's `a :` is a use, an
    # object key ({a: 1}, {x, a: 1}) is not
    for u in re.finditer(r"(?<![\w$])(?:(?<=\.\.\.)|(?<!\.))" + name + r"(?![\w$])", code[:body_end + 1]):
        p = u.start()
        if p < m.start() or p in names:
            continue
        if re.match(r"\s*:(?!:)", code[u.end():]) and code[:p].rstrip()[-1:] in ("{", ","):
            continue
        if not any(s <= p <= e for _, s, e in ds):
            bad.append(code[:p].count("\n") + 1)
    return bad


path = os.environ.get("LG_INTEL_JS") or os.path.join(ROOT, "static", "js", "intel.js")
src = open(path, encoding="utf-8").read()
code = blank(src)

print("1. openMatch uses no undeclared `a` (strict mode: a ReferenceError)")
ok("intel.js runs under \"use strict\"", '"use strict"' in src)
bad = undeclared(code, "openMatch")
ok("openMatch is found", bad is not None)
ok("openMatch: no undeclared `a`", bad == [], f"line(s) {bad} of {path}")
ok("NEGATIVE: an undeclared `a` in a made-up function is caught",
   undeclared(blank('(function () {\n "use strict";\n async function f(x) {\n const b = 1;\n if (a && !(a.multi_devices || 0)) g(`${b}`);\n }\n})();'), "f") == [5, 5])
ok("NEGATIVE: a declared `a` (in it, or around it) is not reported",
   undeclared(blank("function f(x) { const a = x.across; if (a) g(); }"), "f") == []
   and undeclared(blank("(function () { const a = 1; function f(x) { return a; } })();"), "f") == []
   and undeclared(blank("function f(x) { return { a: 1, b: x.a, c: 'a' }; }"), "f") == [])
ok("NEGATIVE: a declaration in a sibling block does not count",
   undeclared(blank("(function () { function g() { const a = 1; } function f(x) { return a; } })();"), "f") == [1])
ok("NEGATIVE: an arrow's own `a` ((a) => a, a => a.b) hides no bare `a` in another block of the function",
   undeclared(blank("function f(x) {\n g((a) => a);\n if (x) { return a; }\n}"), "f") == [3]
   and undeclared(blank("function f(x) {\n g(a => a.b);\n return a;\n}"), "f") == [3])
ok("NEGATIVE: a `const a` in an inner block of the function hides no bare `a` outside that block",
   undeclared(blank("function f(x) {\n if (x) { const a = 1; g(a); }\n return a;\n}"), "f") == [3])
ok("NEGATIVE: a `const a` in the same block, or in one around it, is not reported",
   undeclared(blank("function f(x) { if (x) { const a = 1; return a; } }"), "f") == []
   and undeclared(blank("function f(x) { const a = 1; if (x) { return a; } }"), "f") == []
   and undeclared(blank("function f(a) { if (a) { return a; } }"), "f") == [])
ok("NEGATIVE: an undeclared `a` in a ternary (x ? a : y) or a spread (...a) is caught",
   undeclared(blank("function f(x) {\n return x ? a : 1;\n}"), "f") == [2]
   and undeclared(blank("function f(x) {\n return g(...a);\n}"), "f") == [2])
ok("NEGATIVE: a declared `a` in a ternary or a spread passes; a key {a: 1} and x.a are no uses",
   undeclared(blank("function f(x) { const a = [1]; return x ? a : g(...a, {a: 1, b: x.a}, {x, a: 2}); }"), "f") == []
   and undeclared(blank("function f(x) { return {a: 1, b: x.a}; }"), "f") == [])
ok("NEGATIVE: a call's argument is not a declaration (const b = g(x, a);)",
   undeclared(blank("function f(x) {\n const b = g(x, a);\n return b;\n}"), "f") == [2])
ok("NEGATIVE: a list declaration still counts (const b = 1, a = 2;)",
   undeclared(blank("function f(x) { const b = 1, a = 2; return x ? a : b; }"), "f") == [])
ok("NEGATIVE: for (const a of xs) is visible only in the loop: a bare `a` after it is caught",
   undeclared(blank("function f(xs) {\n for (const a of xs) { g(a); }\n return a;\n}"), "f") == [3])
ok("NEGATIVE: the loop's own `a` inside the loop passes (with and without braces)",
   undeclared(blank("function f(xs) { for (const a of xs) { g(a); } }"), "f") == []
   and undeclared(blank("function f(xs) { for (let a = 0; a < 3; a++) g(a); }"), "f") == [])

print("2. The match's \"Side by side\" tab still opens the compare view")
m = re.search(r"\bfunction\s+openMatch\s*\(", code)
body = code[m.start():next(e for s, e in blocks(code) if s == code.index("{", m.end())) + 1] if m else ""
ok("openMatch's 'Side by side' button is wired to pick(-1)", 'b.addEventListener("click", () => pick(-1))' in src[m.start():m.start() + len(body)] if m else False)
ok("the -1 view of a match is compareView", "st.match ? compareView" in code)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
