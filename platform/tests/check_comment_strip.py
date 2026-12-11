#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""Comments out of every JavaScript and CSS file served (comment_strip.py, neutral.py; the maintainer, 2026-12-08:
"yes, now" for all of static/js and static/css, licence notices kept):
1. made-up cases with their exact answers: comments go; strings, template literals (nested), regular expressions
   (with a "/" in a class, after return), a division, URLs in strings and CSS strings stay as they were; licence
   notices (/*!, @license, @preserve) stay, an SPDX header goes;
2. every file in static/js and static/css, stripped: no comment is left but a licence notice, and (node + acorn) a
   JavaScript file tokenises EXACTLY as before (same tokens, same values, in order) and still parses: the pages run
   the same code;
3. served: every JavaScript and CSS file comes as its stripped copy, signed in or out; the file tag answers 304 and
   differs from the unstripped file's; a range request gets the whole stripped file; images untouched; nothing
   outside the static folder.
Part 2 needs node and acorn (LG_NODE / LG_ACORN, else found on the PATH, ~/lg-node, /usr/share/nodejs): without them
it fails in the maintainer's suite (LG_SUITE=all) and when LG_NO_SKIP=1 (CI and the release runs); an installation
prints one plain line for it and runs parts 1 and 3.
Run from the platform's folder: .venv/bin/python tests/check_comment_strip.py"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import comment_strip as cs  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:500]}]"))
    if not cond:
        fails.append(name)


print("1. Made-up cases")
JS = [
    ("// a note\nlet a = 1; // after code\nlet b = 2;\n", "let a = 1;\nlet b = 2;\n"),
    ("/* head\n   more */\nf();\n", "f();\n"),
    ("a = 1 /* x\n y */ b = 2\n", "a = 1\n b = 2\n"),
    ("x = a/* q */+b;\n", "x = a +b;\n"),
    ("s = \"http://x // not\"; t = '/* no */';\n", "s = \"http://x // not\"; t = '/* no */';\n"),
    ("r = /[/]\\/\\/x/g; // c\n", "r = /[/]\\/\\/x/g;\n"),
    ("function f(){ return /\\/\\//.test(u) }\n", "function f(){ return /\\/\\//.test(u) }\n"),
    ("h = w / 2 / 3; // half\n", "h = w / 2 / 3;\n"),
    ("t = `a // b ${ x /* in */ + `c /* d */ ${ {k: 1}.k }` } e`; // z\n",
     "t = `a // b ${ x + `c /* d */ ${ {k: 1}.k }` } e`;\n"),
    ("t = `line one\n\n// kept, inside a template\n`;\n", "t = `line one\n\n// kept, inside a template\n`;\n"),
    ("if (a) b()\n// gone\n(c)\n", "if (a) b()\n(c)\n"),
    # licence notices stay (the maintainer, 2026-12-08: "keep licence notices"); a plain header does not
    ("/*! lib v1 | MIT */\nf();\n", "/*! lib v1 | MIT */\nf();\n"),
    ("/**\n * @license Apache-2.0\n */\ng();\n", "/**\n * @license Apache-2.0\n */\ng();\n"),
    ("a();/* @preserve keep */b();\n", "a(); /* @preserve keep */b();\n"),
    ("/* SPDX-License-Identifier: AGPL-3.0-only\n   SPDX-FileCopyrightText: x */\nh();\n", "h();\n"),
]
for src, want in JS:
    got = cs.strip_js(src)
    ok(f"js {src[:38]!r}", got == want, repr(got))
CSS = [
    ("/* head */\n.a { color: red; } /* end */\n", ".a { color: red; }\n"),
    (".b::before { content: \"/* not */\"; }\n", ".b::before { content: \"/* not */\"; }\n"),
    (".c{margin:0/* x */auto}\n", ".c{margin:0 auto}\n"),
    ("/*! font licence */\n.d{x:1}\n", "/*! font licence */\n.d{x:1}\n"),
]
for src, want in CSS:
    got = cs.strip_css(src)
    ok(f"css {src[:38]!r}", got == want, repr(got))
ok("odd input never raises: an unclosed string, comment or template", isinstance(cs.strip_js("a = '\n/* x"), str)
   and isinstance(cs.strip_js("t = `x ${ y"), str) and isinstance(cs.strip_css("a { content: \"x"), str))

print("2. Every static file: no comment left; JavaScript tokenises exactly as before")
js_files = sorted(glob.glob(os.path.join(ROOT, "static", "js", "**", "*.js"), recursive=True))
js_files = [p for p in js_files if not p.endswith(".min.js")]
css_files = sorted(glob.glob(os.path.join(ROOT, "static", "css", "**", "*.css"), recursive=True))
node = os.environ.get("LG_NODE") or shutil.which("node") or next(iter(sorted(glob.glob(os.path.expanduser("~/lg-node/*/bin/node")))), None)
acorn = os.environ.get("LG_ACORN") or next((p for p in ("/usr/share/nodejs/acorn", "/usr/lib/node_modules/acorn",
                                                         "/usr/local/lib/node_modules/acorn") if os.path.isdir(p)), None)
if not node or not acorn:
    # part 2 is the maintainer's (tests/check_suite_split.py, as page_harness.no_node): a failure in the maintainer's
    # suite (LG_SUITE=all) and in every release run (LG_NO_SKIP=1); one plain line on an installation, parts 1 and 3 run
    if os.environ.get("LG_NO_SKIP") == "1" or os.environ.get("LG_SUITE") == "all":
        ok("node and acorn are installed (the maintainer's suite / LG_NO_SKIP=1)", False, (node, acorn))
    else:
        print(f"  (part 2 not here: node or acorn is not installed; the maintainer's suite runs it) node {node}, acorn {acorn}")
else:
    tmp = tempfile.mkdtemp(prefix="comment-strip-")
    try:
        pairs = []
        for k, p in enumerate(js_files):
            src = open(p, encoding="utf-8").read()
            a, b = os.path.join(tmp, f"{k}a.js"), os.path.join(tmp, f"{k}b.js")
            open(a, "w", encoding="utf-8").write(src)
            open(b, "w", encoding="utf-8").write(cs.strip_js(src))
            pairs.append([os.path.relpath(p, ROOT), a, b])
        runner = os.path.join(tmp, "cmp.js")
        open(runner, "w").write(r"""
const acorn = require(process.argv[2]);
const pairs = JSON.parse(require('fs').readFileSync(process.argv[3], 'utf8'));
const out = [];
function toks(src, comments) {
  for (const sourceType of ['script', 'module']) {
    try {
      const t = [];
      for (const k of acorn.tokenizer(src, {ecmaVersion: 'latest', sourceType, onComment: comments,
                                             allowHashBang: true})) t.push(k.type.label + '\u0000' + (k.value === undefined ? '' : String(k.value)));
      acorn.parse(src, {ecmaVersion: 'latest', sourceType, allowHashBang: true});
      return t;
    } catch (e) { if (sourceType === 'module') return 'ERR ' + e.message; }
  }
}
for (const [name, a, b] of pairs) {
  const fs = require('fs');
  const left = [], right = [];
  const ta = toks(fs.readFileSync(a, 'utf8'), left), tb = toks(fs.readFileSync(b, 'utf8'), right);
  let why = '';
  if (typeof ta === 'string') why = 'original does not parse: ' + ta;
  else if (typeof tb === 'string') why = 'stripped does not parse: ' + tb;
  else if (ta.length !== tb.length) why = `token count ${ta.length} -> ${tb.length}`;
  else { const i = ta.findIndex((x, i) => x !== tb[i]); if (i >= 0) why = `token ${i}: ${ta[i]} -> ${tb[i]}`; }
  const notice = (c) => c.type === 'Block' && (c.value.startsWith('!') || /@license|@preserve/.test(c.value));
  out.push([name, why, left.length, right.filter((c) => !notice(c)).length]);
}
console.log(JSON.stringify(out));
""")
        lst = os.path.join(tmp, "pairs.json")
        json.dump(pairs, open(lst, "w"))
        r = subprocess.run([node, runner, acorn, lst], capture_output=True, text=True, timeout=600)
        res = json.loads(r.stdout or "[]") if r.returncode == 0 else []
        ok(f"{len(js_files)} JavaScript files read by acorn", r.returncode == 0 and len(res) == len(js_files), r.stderr[-300:])
        bad = [(n, why) for n, why, _, _ in res if why]
        ok("every one: the same tokens, in order, and it still parses", not bad, bad[:5])
        left = [(n, c) for n, _, _, c in res if c]
        ok("no comment left in any (acorn's own count)", not left, left[:5])
        ok(f"...and comments were there to take out ({sum(c for _, _, c, _ in res)} in all)", sum(c for _, _, c, _ in res) > 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
css_left = []
for p in css_files:
    s = cs.strip_css(open(p, encoding="utf-8").read())
    plain = __import__("re").sub(r"/\*.*?\*/", lambda m: "" if cs.is_notice(m.group(0)) else m.group(0), s, flags=__import__("re").S)
    if cs.strip_css(s) != s or "/*" in plain.replace('"/*', "").replace("'/*", ""):
        css_left.append(os.path.relpath(p, ROOT))
ok(f"{len(css_files)} CSS files: no comment left, the same answer stripped twice", not css_left, css_left[:5])
ok("...the braces of every CSS file are as before", all(open(p, encoding="utf-8").read().count("{") ==
                                                       cs.strip_css(open(p, encoding="utf-8").read()).count("{") for p in css_files
                                                       if "{" not in "".join(__import__("re").findall(r"/\*.*?\*/", open(p, encoding="utf-8").read(), __import__("re").S))))

print("3. Served (neutral.py): every JavaScript and CSS file, to everyone")
from flask import Flask, g  # noqa: E402

import neutral  # noqa: E402

app = Flask("strip", static_folder=os.path.join(ROOT, "static"))
who = {"user": None}


@app.before_request
def _who():
    if who["user"]:
        g.user = who["user"]


neutral.install(app, {"org": None})
c = app.test_client()
every = sorted("/" + os.path.relpath(p, ROOT).replace(os.sep, "/") for p in
               glob.glob(os.path.join(ROOT, "static", "**", "*.js"), recursive=True) +
               glob.glob(os.path.join(ROOT, "static", "**", "*.css"), recursive=True))
bad, same = [], []
for path in every:
    r = c.get(path)
    body = r.get_data(as_text=True)
    src = open(os.path.join(ROOT, path[1:]), encoding="utf-8").read()
    want = cs.strip_js(src) if path.endswith(".js") else cs.strip_css(src)
    if r.status_code != 200 or body != want or "SPDX" in body:
        bad.append((path, r.status_code, len(body), len(want)))
    who["user"] = {"user": "a", "role": "analyst"}
    r2 = c.get(path)
    who["user"] = None
    if r2.get_data(as_text=True) != body:
        same.append(path)
ok(f"{len(every)} JavaScript and CSS files: each served as the stripped file, no SPDX header, 200", every and not bad, bad[:4])
ok("...signed in: the same file", not same, same)
first = every[0]
r = c.get(first)
tag = r.headers.get("ETag")
r304 = c.get(first, headers={"If-None-Match": tag or "x"})
ok("...its file tag still answers 304", bool(tag) and r304.status_code == 304, (tag, r304.status_code))
plain_app = Flask("plain", static_folder=os.path.join(ROOT, "static"))
raw_tag = plain_app.test_client().get(first).headers.get("ETag", "")
ok("...and differs from the tag the unstripped file had before, so a copy cached then is fetched again",
   bool(raw_tag) and tag and tag.strip('"') != neutral.neutral_etag(raw_tag), (raw_tag, tag))
rr = c.get(first, headers={"Range": "bytes=0-99"})
ok("a range request gets the whole stripped file (200), never a piece of the file on disk",
   rr.status_code == 200 and rr.get_data() == r.get_data() and "Content-Range" not in rr.headers, (rr.status_code, len(rr.get_data())))
png = next(iter(sorted(glob.glob(os.path.join(ROOT, "static", "img", "**", "*.png"), recursive=True))), None)
if png:
    rel = "/" + os.path.relpath(png, ROOT).replace(os.sep, "/")
    ok(f"an image ({rel}): untouched", c.get(rel).get_data() == open(png, "rb").read())
ok("a path out of the static folder is not served", c.get("/static/../neutral.py").status_code == 404
   and c.get("/static/%2e%2e/neutral.py").status_code == 404)

print("== the kept copies stay within their bound (n10p)")
import tempfile  # noqa: E402

import comment_strip as CS  # noqa: E402

bd = tempfile.mkdtemp(prefix="lg-cs-bound-")
saved = (CS.CACHE_MAX_FILES, CS.CACHE_MAX_BYTES)
try:
    CS._CACHE.clear()
    CS._CACHE_BYTES[0] = 0
    CS.CACHE_MAX_FILES, CS.CACHE_MAX_BYTES = 5, 3000
    paths = []
    for i in range(12):
        p = os.path.join(bd, f"f{i}.js")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(f"/* c */ var x{i} = '{'a' * 400}';\n")
        paths.append(p)
    for p in paths[:5]:
        CS.served(p, "js")
    CS.served(paths[0], "js")                        # used again: the last to go
    for p in paths[5:]:
        CS.served(p, "js")
        if len(CS._CACHE) > 5 or CS._CACHE_BYTES[0] > 3000:
            break
    kept = [k[0] for k in CS._CACHE]
    ok("at most CACHE_MAX_FILES files and CACHE_MAX_BYTES bytes, counted right", len(CS._CACHE) <= 5
       and CS._CACHE_BYTES[0] <= 3000 and CS._CACHE_BYTES[0] == sum(len(v) for v in CS._CACHE.values()),
       (len(CS._CACHE), CS._CACHE_BYTES[0]))
    ok("...the least recently used go first (the newest files kept, the oldest gone)",
       paths[-1] in kept and paths[1] not in kept, kept)
    with open(paths[-1], "a", encoding="utf-8") as fh:
        fh.write("var more = 1;\n")
    CS.served(paths[-1], "js")
    ok("a changed file replaces its old copy (one entry per file)", [k[0] for k in CS._CACHE].count(paths[-1]) == 1)
    big = os.path.join(bd, "big.css")
    with open(big, "w", encoding="utf-8") as fh:
        fh.write("a{b:c}" * 1000)
    ok("a file larger than the whole bound is served, not kept", len(CS.served(big, "css")) > 3000
       and all(k[0] != big for k in CS._CACHE) and CS._CACHE_BYTES[0] <= 3000)
    ok("the defaults are generous (2000 files, 64 MB) and the .env names set them",
       saved == (2000, 64 * 1024 * 1024) and "COMMENT_STRIP_CACHE_FILES" in open(CS.__file__, encoding="utf-8").read())
    # the service answers on 8 threads (the Architect's note, n10p, 2026-12-08): many at once on the same few files
    import threading  # noqa: E402
    errs, worst = [], [0, 0]

    def hammer(seed):
        for j in range(1500):
            try:
                CS.served(paths[(seed * 7 + j) % len(paths)], "js")
                worst[0], worst[1] = max(worst[0], len(CS._CACHE)), max(worst[1], CS._CACHE_BYTES[0])
            except Exception as e:                    # noqa: BLE001 - any error is the finding
                errs.append(repr(e))
    ts = [threading.Thread(target=hammer, args=(s,)) for s in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    ok("8 threads at once: no error, within the bound, the byte count = the kept sizes", not errs and worst[0] <= 5
       and worst[1] <= 3000 and CS._CACHE_BYTES[0] == sum(len(v) for v in CS._CACHE.values()), (errs[:2], worst))
    ok("the kept copies are changed under one lock", "with _LOCK:" in open(CS.__file__, encoding="utf-8").read())
finally:
    CS.CACHE_MAX_FILES, CS.CACHE_MAX_BYTES = saved
    CS._CACHE.clear()
    CS._CACHE_BYTES[0] = 0
    shutil.rmtree(bd, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} comment strip checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
