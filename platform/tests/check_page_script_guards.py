#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A page script never breaks on a missing element (suitefix2 2026-12-10). Page scripts are served at once after an
update, templates only after the restart, so a new script can meet an older page: a new org-patterns.js on the cached
template drew an empty table. Over the whole tree (static/js/*.js and templates/*.html, read as text, offline), every
element a page script reaches by its literal id, $("x") or document.getElementById("x"), and then uses at once
($("x").textContent, .innerHTML, .hidden, .addEventListener...), or keeps in a variable it uses without ever testing it
(const box = $("x"); ... box.hidden), must either
  - be guarded (if (!box) return; box && ...; $("x")?.hidden; ...), or
  - exist on EVERY page that loads the script: an id="x" in the page's template, the templates it extends, includes or
    imports (transitively), or made by one of the scripts that page loads (id="x" in its markup, .id = "x", or a
    helper of its own that sets .id from its first argument), or
  - be reached only after the function returned on that page: earlier in the same function, if (!card) return on an
    element the page does not have (a card and its parts: an older page with the card but not the part still FAILS).
A page is a template no other template extends or includes (or imports from). An element inside {% if %} counts as
there (the check cannot know the role). Planted negatives prove each rule fails. No skip.
Run: .venv/bin/python tests/check_page_script_guards.py"""
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def strip_comments(js):
    """The script with its comments blanked (strings, template literals and line numbers kept)."""
    out, i, n = [], 0, len(js)
    while i < n:
        c = js[i]
        if c in "\"'`":
            j = i + 1
            while j < n and js[j] != c:
                j += 2 if js[j] == "\\" else 1
            out.append(js[i:j + 1])
            i = j + 1
        elif js.startswith("//", i):
            j = js.find("\n", i)
            j = n if j < 0 else j
            i = j
        elif js.startswith("/*", i):
            j = js.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * js.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


GET = r'(?<![\w$.])(?:\$|document\.getElementById)\(\s*(?P<q>["\'])([A-Za-z][\w-]*)(?P=q)\s*\)'
DIRECT = re.compile(GET + r'\s*\.(?!\.)([A-Za-z_]\w*)')
HELD = re.compile(r'(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*=\s*' + GET + r'\s*(?=[;,\n)])')


def _guarded(js, v):
    w = re.escape(v)
    return bool(re.search(rf'!\s*{w}\b|\b{w}\s*(?:&&|\|\||\?\.|\?\?|[!=]==?\s*(?:null|undefined)|\?(?!\.))'
                          rf'|\bif\s*\(\s*{w}\s*[)&|]', js))


FUNC_HEAD = re.compile(r'\bfunction\b[^{;]*\{|=>\s*\{')


def _block_end(js, start, pos):
    """Where the block opened just before start closes, if before pos (strings and template literals skipped)."""
    depth, i = 1, start
    while i < pos:
        c = js[i]
        if c in "\"'`":
            j = i + 1
            while j < pos and js[j] != c:
                j += 2 if js[j] == "\\" else 1
            i = j + 1
            continue
        depth += c == "{"
        depth -= c == "}"
        if depth == 0:
            return i
        i += 1
    return None


def _still_open(js, start, pos):
    return _block_end(js, start, pos) is None


def returns_without(js, pos):
    """The ids whose absence makes the function around pos return before pos: in the text from the head of the
    innermost function still open at pos, const v = $("y") then if (!v) return (or if (!v || ...) return), or
    if (!$("y")) return."""
    heads = [m.end() for m in FUNC_HEAD.finditer(js, 0, pos)]
    open_heads = [h for h in heads if _still_open(js, h, pos)]
    ys = set()
    # the innermost function still open at pos, and every function around it up to where the inner one is made: a
    # callback made after its outer function returned on a missing card is never made on that page (suitefix2: 3d's
    # intel.js:1399, a get() callback inside leads(), after if (!card) return)
    for k, start in enumerate(open_heads):
        end = open_heads[k + 1] if k + 1 < len(open_heads) else pos
        region = list(js[start:end])
        for h in heads:                    # a nested function already closed: its returns are its own, blanked
            if start < h < end:
                e = _block_end(js, h, end)
                if e is not None:
                    region[h - start:e - start] = " " * (e - h)
        region = "".join(region)
        ys |= {m.group(2) for m in re.finditer(r'if\s*\(\s*!\s*' + GET + r'\s*(?:\|\|[^)]*)?\)\s*return\b', region)}
        for m in HELD.finditer(region):
            if re.search(rf'if\s*\(\s*!\s*{re.escape(m.group(1))}\b\s*(?:\|\|[^)]*)?\)\s*return\b', region[m.end():]):
                ys.add(m.group(3))
    return ys


def unguarded(js):
    """[(id, line, ids whose absence returns first)] of every element the script uses without a guard."""
    js = strip_comments(js)
    out = []
    for m in DIRECT.finditer(js):
        out.append((m.group(2), js.count("\n", 0, m.start()) + 1, returns_without(js, m.start())))
    for m in HELD.finditer(js):
        v, eid = m.group(1), m.group(3)
        if re.search(rf'(?<![\w$.]){re.escape(v)}\.(?!\.)[A-Za-z_]', js[m.end():]) and not _guarded(js, v):
            out.append((eid, js.count("\n", 0, m.start()) + 1, returns_without(js, m.start())))
    return out


def made_by(js, eid):
    """The script makes an element with this id: in markup, .id = "x", id: "x", setAttribute, or through a helper of
    its own that sets .id from its first argument (const mk = (id, ...) => {... c.id = id ...}; mk("x", ...))."""
    e = re.escape(eid)
    if re.search(rf'\bid=\\?["\']{e}\\?["\']|\.id\s*=\s*["\']{e}["\']|\bid\s*:\s*["\']{e}["\']'
                 rf'|setAttribute\(\s*["\']id["\']\s*,\s*["\']{e}["\']', js):
        return True
    for m in re.finditer(r'\bfunction\s+([\w$]+)\s*\(\s*([\w$]+)|\b(?:const|let|var)\s+([\w$]+)\s*=\s*\(\s*([\w$]+)[^)]*\)\s*=>', js):
        name, arg = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        if re.search(rf'\.id\s*=\s*{re.escape(arg)}\b', js[m.end():m.end() + 600]) and \
                re.search(rf'(?<![\w$.]){re.escape(name)}\(\s*["\']{e}["\']', js):
            return True
    return False


REF = re.compile(r'\{%-?\s*(?:extends|include|import|from)\s+["\']([^"\']+)["\']')
SCRIPT = re.compile(r'''filename\s*=\s*["']js/([\w.-]+\.js)["']|/static/js/([\w.-]+\.js)''')
ID = re.compile(r'''\bid\s*=\s*["']([A-Za-z][\w-]*)["']''')


def scan(root):
    """(pages, [problem]) for the tree at root."""
    tdir, jdir = os.path.join(root, "templates"), os.path.join(root, "static", "js")
    tpl = {}
    for dp, _, fs in os.walk(tdir):
        for f in fs:
            if f.endswith(".html"):
                rel = os.path.relpath(os.path.join(dp, f), tdir).replace(os.sep, "/")
                tpl[rel] = open(os.path.join(dp, f), encoding="utf-8").read()
    js = {f: open(os.path.join(jdir, f), encoding="utf-8").read() for f in sorted(os.listdir(jdir)) if f.endswith(".js")}
    refs = {t: set(REF.findall(text)) & set(tpl) for t, text in tpl.items()}
    used = set().union(*refs.values()) if refs else set()
    pages = sorted(t for t in tpl if t not in used)

    def closure(t, seen):
        if t in seen:
            return
        seen.add(t)
        for r in refs.get(t, ()):
            closure(r, seen)
    probs = []
    for p in pages:
        parts = set()
        closure(p, parts)
        text = "\n".join(tpl[t] for t in sorted(parts))
        ids = set(ID.findall(text))
        loaded = sorted({a or b for a, b in SCRIPT.findall(text)} & set(js))
        for s in loaded:
            for eid, line, before in unguarded(js[s]):
                if eid in ids or any(made_by(js[o], eid) for o in loaded):
                    continue
                if any(y not in ids and not any(made_by(js[o], y) for o in loaded) for y in before):
                    continue          # the function returns first on this page (if (!card) return; card's id is missing)
                probs.append(f"static/js/{s}:{line} uses #{eid} unguarded; page {p} has no such element")
    return pages, sorted(set(probs)), js


# ------------------------------------------------------------------------------------------------- 1. the whole tree
print("1. Every page script guards a missing element, or every page that loads it has the element")
pages, probs, js = scan(ROOT)
ok(f"the tree was read ({len(pages)} pages, {len(js)} page scripts)", len(pages) >= 10 and len(js) >= 30, (len(pages), len(js)))
ok("no page script uses an element unguarded that a page loading it does not have", not probs,
   "; ".join(probs[:10]) + (f" (+{len(probs) - 10} more)" if len(probs) > 10 else ""))

# ------------------------------------------------------------------------------------------------- 2. planted negatives
print("2. Planted negatives (a temporary tree)")
T = tempfile.mkdtemp(prefix="lg-guards-")
try:
    os.makedirs(os.path.join(T, "templates"))
    os.makedirs(os.path.join(T, "static", "js"))

    def put(rel, text):
        with open(os.path.join(T, rel), "w", encoding="utf-8") as f:
            f.write(text)

    put("templates/_card.html", '<div id="have"></div>\n')
    put("templates/base.html", '<html>{% block body %}{% endblock %}</html>\n')
    put("templates/page.html", '{% extends "base.html" %}{% block body %}{% include "_card.html" %}'
                               '<script src="{{ url_for(\'static\', filename=\'js/x.js\') }}"></script>{% endblock %}\n')

    def run(script):
        put("static/js/x.js", script)
        return scan(T)[1]
    ok("planted: the tree's page is found through extends and include", scan(T)[0] == ["page.html"], scan(T)[0])
    ok("an element the page has (from an include) may be used at once", run('$("have").textContent = "1";\n') == [])
    ok("planted: $(\"gone\").textContent on a page without it FAILS",
       len(run('const $ = (id) => document.getElementById(id);\n$("gone").textContent = "1";\n')) == 1)
    ok("planted: document.getElementById(\"gone\").hidden FAILS", len(run('document.getElementById("gone").hidden = true;\n')) == 1)
    ok("planted: a variable kept and used without a test FAILS (const card = $(\"gone\"); card.hidden)",
       len(run('const card = $("gone");\nfunction f() { card.hidden = false; }\n')) == 1)
    ok("a guarded variable passes (if (!card) return;)",
       run('const card = $("gone");\nfunction f() { if (!card) return; card.hidden = false; }\n') == [])
    ok("optional chaining passes ($(\"gone\")?.hidden)", run('const x = $("gone")?.hidden;\n') == [])
    ok("an element the script makes itself passes",
       run('document.body.insertAdjacentHTML("beforeend", \'<p id="made"></p>\');\n$("made").textContent = "1";\n') == [])
    ok("a use inside a comment is not counted", run('// $("gone").textContent = 1;\n/* $("gone").hidden */\n') == [])
    ok("an element made by the script's own helper passes (const mk = (id) => {... c.id = id ...}; mk(\"made\"))",
       run('const mk = (id, t) => { const c = document.createElement("input"); c.id = id; return c; };\n'
           'document.body.append(mk("made", "x"));\n$("made").checked = true;\n') == [])
    ok("a use after the function returns on a missing card passes (if (!card) return; on a page without the card)",
       run('async function f() {\n  const card = $("cardGone"); if (!card) return;\n  $("gone").textContent = "1";\n}\n') == [])
    ok("planted: the card there but the element not (an older page) FAILS",
       len(run('async function f() {\n  const card = $("have"); if (!card) return;\n  $("gone").textContent = "1";\n}\n')) == 1)
    ok("planted: a return guard inside a nested callback does not count",
       len(run('function f() {\n  [1].forEach(() => { const card = $("cardGone"); if (!card) return; });\n'
               '  $("gone").textContent = "1";\n}\n')) == 1)
    ok("a callback closed before the use does not hide the outer guard",
       run('async function f() {\n  const card = $("cardGone"); if (!card) return;\n  [1].map((x) => { return x; });\n'
           '  $("gone").textContent = "1";\n}\n') == [])
    ok("planted: a return guard in another function does not count",
       len(run('function g() { const card = $("cardGone"); if (!card) return; }\nfunction f() { $("gone").textContent = "1"; }\n')) == 1)
    ok("a callback made after the outer function returned on a missing card passes (intel.js leads(): get()'s callback)",
       run('async function f() {\n  const card = $("cardGone"); if (!card) return;\n'
           '  await get("/x", (w) => { $("gone").textContent = w; });\n}\n') == [])
    ok("planted: the outer guard AFTER the callback is made does not count",
       len(run('async function f() {\n  const p = get("/x", (w) => { $("gone").textContent = w; });\n'
               '  const card = $("cardGone"); if (!card) return;\n}\n')) == 1)
finally:
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} page script guard checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
