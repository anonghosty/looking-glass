#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Who does what, in words: researchers write, curate and rate definitions, fetch and refresh the AS numbers and
identify networks; the administrator chooses the constituents in Settings. An administrator can open every portal,
which is access, not their job. Offline.
Scanned: docs/*.md, README.md, static/js/tour.js, static/js/glossary.js, templates/*.html, and the words the server
shows (jsonify(error=...) and render_template(..., message=...) in platform/*.py).
FAILS on a sentence that
- gives the administrator definitions work as their job (writing, curating, rating or defining definitions or names),
  fetching or refreshing AS numbers, or identifying networks;
- gives choosing the constituents in Settings to anyone but the administrator.
PASSES on access statements: "administrators can open every portal", "(researchers and admins)" with no work verb,
"permission definitions, or settings", "Definitions are for researchers and admins."
A REFUSAL the server returns says who MAY (access) and is exempt, found by its call site only: jsonify(error=...)
returned with 403, render_template("denied.html", message=...), a module constant named ..._REFUSAL / ..._DENIED.
The same words in a doc, the tour, the glossary, a template or any other on-screen string still fail.
The rule is checked first on planted sentences (each bad one must fail, each good one must pass).
Run: .venv/bin/python tests/check_role_wording.py"""
import glob
import os
import re
import sys

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(PLAT)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info and not cond else ""), flush=True)


ADMIN = r"(?:an? |the )?(?:admins?|administrators?)"
RES = r"(?:an? |the )?researchers?(?:/ti)?"
SUBJ = rf"(?:{RES}\s*(?:and|or|/|&)\s*{ADMIN}|{ADMIN}\s*(?:and|or|/|&)\s*{RES}|{ADMIN})"
MODAL = r"(?:\s+(?:also|can|may|must|should|will|do|does|then|usually|normally|always|each|every\s+\w+))*"
DEF_WORK = r"(?:write|writes|writing|curate|curates|curating|rate|rates|rating|define|defines|defining|maintain|maintains)"
DEF_OBJ = r"(?:definitions?|names?|infections?|issues?|severity)"
ASN_WORK = r"(?:refresh|refreshes|refreshing|fetch|fetches|fetching|get|gets|getting|look\s+up|looks\s+up|download|downloads)"
ASN_OBJ = r"(?:asns?|as\s+numbers?|as-numbers?|autonomous\s+systems?)"
NET_WORK = r"(?:identify|identifies|identifying)"
OTHERS = r"(?:researchers?(?:/ti)?|analysts?|management|managers?|advisors?|auditors?|external\s+\w+|executives?)"
CHOOSE = r"(?:choose|chooses|choosing|select|selects|selecting|set|sets|pick|picks|define|defines|list|lists)"

BAD = [
    ("the administrator given definitions work", re.compile(rf"\b{SUBJ}{MODAL}\s+{DEF_WORK}\b[^.;|]{{0,60}}\b{DEF_OBJ}\b")),
    ("the administrator given fetching or refreshing AS numbers", re.compile(rf"\b{SUBJ}{MODAL}\s+{ASN_WORK}\b[^.;|]{{0,50}}\b{ASN_OBJ}\b")),
    ("the administrator given identifying networks", re.compile(rf"\b{SUBJ}{MODAL}\s+{NET_WORK}\b[^.;|]{{0,40}}\bnetworks?\b")),
    ("definitions work named as the administrator's job",
     re.compile(rf"\b{DEF_WORK}\b[^.;|]{{0,60}}\b(?:is|are)\s+(?:the\s+)?(?:admins?|administrators?)'?s?\s+(?:job|task|work|duty)")),
    ("definitions work named as the administrator's job",
     re.compile(r"\b(?:admins?|administrators?)'?s?\s+(?:job|task|work|duty)\b[^.;|]{0,40}\bdefinitions?\b")),
    ("definitions labelled as the administrator's", re.compile(rf"\bdefinitions?\s*:\s*{ADMIN}\b")),
    ("choosing the constituents given to another role",
     re.compile(rf"\b{OTHERS}{MODAL}\s+{CHOOSE}\b[^.;|]{{0,40}}\bconstituen")),
    ("choosing the constituents given to another role",
     re.compile(rf"\bconstituen\w*[^.;|]{{0,40}}\b(?:chosen|selected|set|picked|listed)\s+by\s+(?:an?\s+|the\s+)?{OTHERS}")),
]


def problems(sentence):
    s = " ".join(sentence.lower().replace("*", "").replace("`", "").split())
    return [why for why, rx in BAD if rx.search(s)]


def sentences(text):
    # table cells, lines and sentences: each judged on its own
    for part in re.split(r"(?<=[.!?;])\s+|\n\s*\n|\|", text):
        part = part.strip()
        if part:
            yield part


# the words the server shows, each with its call site. A REFUSAL says who may do something (access), so it is exempt,
# found by where it is returned, never by its wording (the lead, 1 Dec): jsonify(error=...) returned with 403,
# render_template("denied.html", message=...), and a module constant named for a refusal (..._REFUSAL, ..._DENIED).
# Every other on-screen string (another status, another page's message) is judged like the docs.
# Read with ast, not text matching: every jsonify(...) call with an error= keyword (any other keywords beside it) and
# every render_template(..., message=...); the value resolved from a string, a parenthesised string, an f-string (its
# literal parts), "a" + "b", a conditional (both branches) or a module constant. The status is the second element of
# the returned tuple: 403 is a refusal; 409 and every other status are not.
import ast  # noqa: E402

REFUSAL_NAME = re.compile(r"(?:REFUS|DENI|DENY)", re.I)
READ = {"strings": 0, "unresolved": 0}


def _texts(node, consts, seen=(), depth=0):
    """The literal texts a value can take: [] when it cannot be told (a call, a variable set at run time). A constant
    that names itself (X = X + "...") or a chain deeper than 12 is not followed."""
    if depth > 12:
        return []
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return ["".join(v.value if isinstance(v, ast.Constant) and isinstance(v.value, str) else " " for v in node.values)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _texts(node.left, consts, seen, depth + 1), _texts(node.right, consts, seen, depth + 1)
        return [a + b for a in left[:8] for b in right[:8]]
    if isinstance(node, ast.IfExp):
        return _texts(node.body, consts, seen, depth + 1) + _texts(node.orelse, consts, seen, depth + 1)
    name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None
    if name in consts and name not in seen:
        return _texts(consts[name], consts, seen + (name,), depth + 1)
    return []


def _fname(call):
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


def screen_strings(src):
    """[(text, is_refusal, where)] for the on-screen strings of one Python source (READ counts them)."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        try:                                              # a lone "return ..." line (a planted case): as a function body
            tree = ast.parse("def _planted():\n" + "".join("    " + ln + "\n" for ln in src.splitlines()))
        except SyntaxError:
            return []
    consts = {}
    for n in tree.body:                                   # module constants: NAME = "text" (or an f-string, a sum)
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            consts[n.targets[0].id] = n.value
    status = {}                                           # call node -> the status beside it in its returned tuple
    for n in ast.walk(tree):
        if isinstance(n, ast.Tuple) and len(n.elts) >= 2 and isinstance(n.elts[0], ast.Call):
            s = n.elts[1]
            status[id(n.elts[0])] = s.value if isinstance(s, ast.Constant) and isinstance(s.value, int) else None
    out = []
    for n in ast.walk(tree):
        if not isinstance(n, ast.Call):
            continue
        name, kw = _fname(n), {k.arg: k.value for k in n.keywords if k.arg}
        if name == "jsonify" and "error" in kw:
            st = status.get(id(n))
            via = kw["error"].id if isinstance(kw["error"], ast.Name) else ""
            refusal = st == 403 or bool(via and REFUSAL_NAME.search(via))
            where = f"line {n.lineno}: jsonify(error=...), {st if st is not None else 'no status'}"
        elif name == "render_template" and "message" in kw:
            tpl = n.args[0].value if n.args and isinstance(n.args[0], ast.Constant) else "?"
            refusal, where, via = tpl == "denied.html", f"line {n.lineno}: render_template({tpl}, message=...)", ""
            kw["error"] = kw["message"]
        else:
            continue
        texts = _texts(kw["error"], consts)
        if not texts:
            READ["unresolved"] += 1
        for t in texts:
            READ["strings"] += 1
            out.append((t, refusal, where))
    for name, v in consts.items():                        # a refusal constant itself
        if REFUSAL_NAME.search(name) and name.isupper():
            for t in _texts(v, consts):
                READ["strings"] += 1
                out.append((t, True, f"refusal constant {name}"))
    return out


def screen_fails(src):
    return [why for text, refusal, _ in screen_strings(src) if not refusal for why in problems(text)]


print("The rule on planted sentences")
PLANT_BAD = [
    "Researchers and admins write definitions.",
    "Admins curate the definitions.",
    "The administrator rates names on the severity map.",
    "Administrators refresh the ASNs every week.",
    "An admin identifies the networks.",
    "Defining names is the administrator's job.",
    "Definitions: admins and researchers.",
    "Researchers choose the constituents in Settings.",
    "The constituents are selected by the analyst in Settings.",
    "Admins also fetch the AS numbers from the feed.",
]
PLANT_GOOD = [
    "Administrators can open every portal.",
    "The Definitions page (researchers and admins).",
    "permission `definitions`, or `settings`",
    "Researchers write definitions (administrators can open every portal).",
    "The administrator chooses the constituents in Settings.",
    "Researchers refresh the ASNs and identify networks.",
    "Definitions are for researchers and admins.",
    "Only researchers and admins can change definitions.",
    "Admin: accounts and roles.",
]
for s in PLANT_BAD:
    ok(f"planted bad sentence fails: {s!r}", bool(problems(s)))
for s in PLANT_GOOD:
    ok(f"planted good sentence passes: {s!r}", not problems(s), problems(s))

print("A refusal is exempt by its call site, never by its wording")
SAME = "Only researchers and administrators rate names."
ok("in a doc, the tour, the glossary or a template: the sentence fails", bool(problems(SAME)))
ok("returned as a 403 refusal (jsonify(error=...), 403): passes",
   not screen_fails(f'    return jsonify(error="{SAME}"), 403\n'))
ok("as the denied page's message (render_template(\"denied.html\", message=...)): passes",
   not screen_fails(f'    return render_template("denied.html", message="{SAME}"), 403\n'))
ok("as a refusal constant (RATE_REFUSAL = ...): passes", not screen_fails(f'RATE_REFUSAL = "{SAME}"\n'))
ok("as another page's message (a label: render_template(\"severity.html\", message=...)): fails",
   bool(screen_fails(f'    return render_template("severity.html", message="{SAME}")\n')))
ok("as an answer that is not a refusal (jsonify(error=...), 200, shown as a toast): fails",
   bool(screen_fails(f'    return jsonify(error="{SAME}"), 200\n')))
ok("a constant not named for a refusal (RATE_LABEL = ...) is not taken as one",
   all(not r for _, r, _ in screen_strings(f'RATE_LABEL = "{SAME}"\n')))

print("Every form of the on-screen string is read")
FORMS = [   # (source, read as a refusal?)  each holds SAME, so a non-refusal must fail and a refusal must pass
    (f'def f():\n    return jsonify(error=("{SAME}")), 403\n', True),
    (f'def f():\n    return jsonify(error=("{SAME}")), 400\n', False),
    (f'def f():\n    return jsonify(error="{SAME}", held=[1]), 403\n', True),
    (f'def f():\n    return jsonify(error="{SAME}", held=[1]), 409\n', False),
    (f'def f():\n    return jsonify(ok=False, error="{SAME}"), 403\n', True),
    (f'def f():\n    return jsonify(ok=False, error="{SAME}")\n', False),
    (f'MSG = "{SAME}"\ndef f():\n    return jsonify(error=MSG), 403\n', True),
    (f'MSG = "{SAME}"\ndef f():\n    return jsonify(error=MSG), 200\n', False),
    (f'def f(n):\n    return jsonify(error=f"{SAME[:-1]} ({{n}})."), 403\n', True),
    (f'def f(n):\n    return jsonify(error=f"{SAME[:-1]} ({{n}})."), 409\n', False),
    (f'def f(x):\n    return jsonify(error="Refused." if x else "{SAME}"), 409\n', False),
    ('def f():\n    return jsonify(error="Only researchers and " + "administrators rate names."), 500\n', False),
    (f'def f():\n    return render_template("denied.html", message=("{SAME}")), 403\n', True),
    (f'def f():\n    return render_template("page.html", title="x", message=f"{SAME}")\n', False),
]
for src, refusal in FORMS:
    got = screen_strings(src)
    label = src.strip().splitlines()[-1].strip()[:90]
    ok(f"read: {label}", any("rate names" in t for t, _, _ in got), got)
    ok(f"...{'a refusal: passes' if refusal else 'not a refusal: fails'}", bool(screen_fails(src)) != refusal)
for k in READ:
    READ[k] = 0

print("\nThe release's own words")
files = sorted(glob.glob(os.path.join(ROOT, "docs", "*.md"))) + [os.path.join(ROOT, "README.md")] \
    + [os.path.join(PLAT, "static", "js", n) for n in ("tour.js", "glossary.js")] \
    + sorted(glob.glob(os.path.join(PLAT, "templates", "*.html")))
ok("docs/ and README.md are here to read", os.path.isdir(os.path.join(ROOT, "docs")) and os.path.isfile(os.path.join(ROOT, "README.md")),
   ROOT)
hits, read = [], 0
for f in files:
    if not os.path.isfile(f):
        continue
    read += 1
    text = open(f, encoding="utf-8", errors="replace").read()
    for sent in sentences(text):
        for why in problems(sent):
            hits.append(f"{os.path.relpath(f, ROOT)}: {why}: {' '.join(sent.split())[:200]}")
for f in sorted(glob.glob(os.path.join(PLAT, "*.py"))):
    read += 1
    src = open(f, encoding="utf-8", errors="replace").read()
    for text, refusal, where in screen_strings(src):
        if refusal:
            continue                       # a refusal says who MAY (access), found by its call site
        for why in problems(text):
            hits.append(f"{os.path.relpath(f, ROOT)} ({where}): {why}: {text[:200]}")
calls = sum(len(re.findall(r"\bjsonify\([^)]*?\berror\s*=", open(f, encoding="utf-8", errors="replace").read(), re.S))
            for f in glob.glob(os.path.join(PLAT, "*.py")))
print(f"  on-screen strings read in platform/*.py: {READ['strings']} (calls whose text is set at run time: "
      f"{READ['unresolved']}); jsonify(error=...) calls in the source: {calls}")
pe = os.path.join(PLAT, "peace.py")
if os.path.isfile(pe):
    for t, r, w in screen_strings(open(pe, encoding="utf-8").read()):
        if "Peace of mind was not switched on" in t:
            print(f"  peace.py {w}: {'refusal' if r else 'not a refusal'}: {t[:160]!r} -> "
                  f"{'fails: ' + ', '.join(problems(t)) if problems(t) else 'passes the rule'}")
ok(f"no sentence in the {read} files read gives the administrator researchers' work, or the constituents to another role",
   not hits, f"{len(hits)} sentence(s): " + " || ".join(hits[:25]))
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
