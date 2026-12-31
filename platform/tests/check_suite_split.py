# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The two suites stay apart (2026-11-26): an installation runs its own checks, the maintainer runs everything.

1. tests/maintainer_rows.txt names only test files that exist and are rows of tests/run_all_checks.sh, each once.
2. No installation check needs what an installation does not have without saying so: a test that runs a page's script
   under Node (page_harness, LG_NODE) or reads PDFs with pypdfium2 is either a maintainer row, or its Node / pypdfium2
   part is the maintainer's (page_harness.no_node, or LG_SUITE=all: a failure there; elsewhere
   exit 77, naming what was left out).
3. No part is passed over in silence. In each test of the suite (read as Python reads it: comments left out, a
   statement over several lines read whole): a printed skip word (in print(, or an echo in a command the test runs:
   skip, skipped, not run, not checked; any case) has an exit 77 in its statement or the 3 after it (an exit with 77
   as a result, as os._exit(1 if fails else 77 if not_run else 0); read in the code, never in a string, except an
   "exit 77" in a command the test runs), or a NOT_HERE / skipped / not_run / not_here list filled beside it (an
   append, or an assignment just before or a loop over it) or named in it, or in the body (never the else) of an
   `if` on a flag f of the same scope whose own `if f:` or `if f and not fails:` exits 77 in its body, in a file
   that exits 77; a file that fills such a list exits 77; no ok(..., True) row whose
   label says skipped; no ok(..., not NO_SKIP) row. Not skips: a section title ("3. ...", "14-9 ..."), a printed
   FAIL, a count (skip=$n). A maintainer's part (rule 2) that is not run is counted the
   same way (77, NOT_HERE), whatever words it uses; the files that do not yet are named (STILL_OPEN).
4. tests/run_all_checks.sh refuses an unknown LG_SUITE; tests/maintainer_checks.sh runs LG_SUITE=all.
   Every row names its test file, also one started with bash -c, so LG_ROWS_ONLY finds it; a planted one without a
   name is said to be NOT PLACED and counts as not run (a failure with LG_NO_SKIP=1).
5. Every browser test that reads the size of something drawn, or takes a picture, first asks whether the browser draws the
   app's fonts at all (sees_letters.py): one that cannot makes such a test green without having seen anything. Known limit:
   the test's own file is read; one that measured only through a script kept in another file would not be seen (none does).
No database, no network. Run: .venv/bin/python tests/check_suite_split.py"""
import ast
import io
import os
import re
import subprocess
import sys
import tempfile
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
PF = os.path.dirname(HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


suite = open(os.path.join(HERE, "run_all_checks.sh"), encoding="utf-8").read()
rows = re.findall(r"tests/([\w.]+\.(?:py|sh))", suite)
listed = [ln.split("#", 1)[0].strip() for ln in open(os.path.join(HERE, "maintainer_rows.txt"), encoding="utf-8")]
listed = [x for x in listed if x]
print("1. the maintainer's list")
ok("every listed file exists", all(os.path.isfile(os.path.join(HERE, f)) for f in listed),
   [f for f in listed if not os.path.isfile(os.path.join(HERE, f))])
ok("every listed file is a row of the suite", all(f in rows for f in listed), [f for f in listed if f not in rows])
ok("each is listed once", len(listed) == len(set(listed)), sorted({f for f in listed if listed.count(f) > 1}))
ok(f"the list is not empty, and not the whole suite ({len(listed)} of {len(set(rows))} test files)", 0 < len(listed) < len(set(rows)))

print("2. installation checks say when a part needs Node or pypdfium2")
loose = []
for f in sorted(set(rows) - set(listed)):
    p = os.path.join(HERE, f)
    if not f.endswith(".py") or not os.path.isfile(p):
        continue
    s = open(p, encoding="utf-8", errors="replace").read()
    needs_node = "page_harness" in s or "LG_NODE" in s
    needs_pdf = "pypdfium2" in s
    guarded = "no_node(" in s or "LG_SUITE" in s
    # a file that only finds Node to run nothing with it (page_harness for its file paths) passes this too, when it
    # never calls PH.run / node itself
    # set W: also a node found under another name and run from a list ([_node, ...], as check_region_matches.py does)
    runs_node = re.search(r"\bPH\.run\(|\bH\.run\(|subprocess\.run\(\s*\[\s*node\b|\[\s*_?node\s*,", s)
    if (needs_node and runs_node or needs_pdf and re.search(r"import pypdfium2|pypdfium2\.", s)) and not guarded:
        loose.append(f)
ok("every installation check that runs Node or pypdfium2 keeps that part for the maintainer", not loose, loose)

print("3. no part is passed over in silence")
# set W (patch1215): the statements of each file as Python reads them (tokenize: comments dropped, a statement over
# several lines is one, the words of its strings apart from its names), so a comment's "exit 77", a " # " inside a
# string, a {skipped} variable or a skip word on a print's second line are read right. Forms caught:
#   a printed skip word (print( or an echoed string): skip, skipped, not run, not checked, any case, with no exit 77 or
#   NOT_HERE in it or the 3 statements after it; ok(..., True) whose label says skipped; ok(..., not NO_SKIP);
#   a file that fills NOT_HERE but never exits 77. Not skips: a section title ("3. ...", "PB-D. ...") unless the word
#   has a ":" after it ("3. skipped: no node"), a count (skip=$skip).
SKIPWORD = re.compile(r"(?<![$\w])(skip(ped)?|not run|not checked)\b(?!=)", re.I)
# a part left to the maintainer or to another machine, said in other words than a skip word
MAINTPART = re.compile(r"maintainer.?s (check|part|suite)|not part of an installation|\bpart is checked (by|where)", re.I)
HEADING = re.compile(r"""^(\\n)?(([0-9]+[a-z]?|[A-Z]+-[A-Z0-9]+)\.|[0-9]+-[0-9]+ ) """)   # "3. ", "PB-D. ", "14-9  "
# an exit (sys.exit, os._exit, exit) with 77 as one of its results, read in the code with every string blanked:
# exit(77), exit(1 if fails else 77), exit(77 if x else 0), os._exit(1 if fails else 77 if not_run else 0); never
# exit(0 if rc in (0, 77) else 1) or exit(rc != 77), never a docstring's or a message's "exit 77" (set W round 9).
# An "exit 77" inside a string counts only in a statement that runs a command (SHELL below)
EXIT77 = r"""\b_?exit \( (?:[^;'"]*? else )?77 (?:\)|if [^;'"]*\))|return 77|SystemExit \( 77 \)|done \( 77 \)"""
COUNTED = re.compile(EXIT77)
SHELL77 = re.compile(r"\bexit 77\b")
# a part named for the last line (a NOT_HERE, *skip*, not_run or not_here list): counted if the file exits 77
LISTED = re.compile(r"\bNOT_HERE\b|\b\w*skip\w* \. append \(|\b(?:not_run|not_here) \. append \(")
# the lists a file fills; \w*skip\w* also takes not_skipped or skipped_rows: it fails closed (such a file is named,
# never passed over), and no suite file has one today
APPENDED = re.compile(r"\b(NOT_HERE|not_run|not_here|\w*skip\w*) \. append \(")
# round 8 (Ponytail M7 NICE-1): such a list filled by assignment (`not_run = ["...", "..."]`, never an empty [])
ASSIGNED = re.compile(r"^(NOT_HERE|not_run|not_here|\w*skip\w*) = \[ (?!\])")
SHELL = re.compile(r"\bsubprocess \. (run|Popen|call|check_call|check_output) \(|\bos \. system \(")
STR_TYPES = {tokenize.STRING} | {getattr(tokenize, n) for n in ("FSTRING_MIDDLE", "TSTRING_MIDDLE") if hasattr(tokenize, n)}


def statements(text):
    """[(first line, code, words, bare)]: each statement's tokens joined (no comments), the text of its strings, and
    its code with every string blanked ("")."""
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, SyntaxError):
        return [(i + 1, ln, ln, re.sub(r"""(['"]).*?\1""", '""', ln)) for i, ln in enumerate(text.splitlines())
                if not ln.lstrip().startswith("#")]
    out, code, words, bare, start = [], [], [], [], None
    for t in toks:
        if t.type in (tokenize.COMMENT, tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING):
            continue
        if t.type in (tokenize.NEWLINE, tokenize.ENDMARKER) or (t.type == tokenize.OP and t.string == ";"):
            if code:
                out.append((start, " ".join(code), " ".join(words), " ".join(bare)))
            code, words, bare, start = [], [], [], None
            continue
        start = t.start[0] if start is None else start
        code.append(t.string)
        bare.append('""' if t.type in STR_TYPES else t.string)
        if t.type in STR_TYPES:
            words.append(t.string)
    return out


def exits77(stmts):
    """Does one of these statements exit 77: in its code (strings blanked), or an "exit 77" in a command it runs?"""
    return any(COUNTED.search(b) or (SHELL.search(c) and SHELL77.search(w)) for _, c, w, b in stmts)


def flag_lines(text):
    """Lines in the body (never the else) of an `if f` / `if f and ...`, where f is a flag: a name whose own
    `if f:` or `if f and not fails:` has an exit with 77 as a result among its body's statements (set M round 7;
    check_connector_key_field.py's no_node). Read with ast; a file ast cannot read has none."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return set()

    def results(e):
        if isinstance(e, ast.IfExp):
            return results(e.body) | results(e.orelse)
        return {e.value} if isinstance(e, ast.Constant) and type(e.value) is int else set()

    def exit77(s):
        c = s.value if isinstance(s, ast.Expr) else s.exc if isinstance(s, ast.Raise) else None
        if not isinstance(c, ast.Call) or not c.args or len(c.args) > 1:
            return False
        f = c.func
        name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
        return name in ("exit", "_exit", "SystemExit") and 77 in results(c.args[0])

    def flag_of(test):     # `f` or `f and not fails`, nothing else
        if isinstance(test, ast.Name):
            return test.id
        if (isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and len(test.values) == 2
                and isinstance(test.values[0], ast.Name) and isinstance(test.values[1], ast.UnaryOp)
                and isinstance(test.values[1].op, ast.Not) and isinstance(test.values[1].operand, ast.Name)
                and test.values[1].operand.id == "fails"):
            return test.values[0].id
        return None

    # round 8 (Ponytail M7 NICE-2): a flag belongs to its scope (the function, lambda or class around its `if`, else
    # the module); a skip's `if` counts only on a flag of its own scope
    parent = {id(ch): p for p in ast.walk(tree) for ch in ast.iter_child_nodes(p)}

    def scope_of(node):
        p = parent.get(id(node))
        while p is not None and not isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            p = parent.get(id(p))
        return id(tree) if p is None else id(p)

    ifs = [x for x in ast.walk(tree) if isinstance(x, ast.If)]
    flags = {(scope_of(x), flag_of(x.test)) for x in ifs if flag_of(x.test) and any(exit77(s) for s in x.body)}

    def on_flag(x):     # the test is a flag of this scope, or an `and` with one as a plain term
        terms = x.test.values if isinstance(x.test, ast.BoolOp) and isinstance(x.test.op, ast.And) else [x.test]
        return any(isinstance(t, ast.Name) and (scope_of(x), t.id) in flags for t in terms)

    out = set()
    for x in ifs:
        if on_flag(x):
            for s in x.body:
                out |= set(range(s.lineno, s.end_lineno + 1))
    return out


def silent_skips(text, maint=False):
    """Line numbers (1-based) of the silent forms above. maint: of the maintainer's parts said to be left out instead."""
    st, out = statements(text), []
    has77 = exits77(st)
    lists = set(APPENDED.findall(" ; ".join(b for *_, b in st)))
    lists |= {g.group(1) for *_, b in st for g in [ASSIGNED.match(b)] if g}
    under_flag = flag_lines(text)
    for i, (n, code, words, bare) in enumerate(st):
        near = " ; ".join(b for *_, b in st[max(i - 1, 0):i + 4])   # the statement before (a list's append) and 3 after
        # print(...), or an echo in a command this test runs (an echo in a stand-in script it writes is data)
        printed = re.search(r"(?<![\w.])print \(", code) or (re.search(r"\becho\s", words) and SHELL.search(code))
        m = (MAINTPART if maint else SKIPWORD).search(words)
        call = maint and re.search(r"\. no_node \(", bare)          # page_harness.no_node says it for a page script
        title = HEADING.match(re.sub(r"""^[rbuf]*["']+""", "", words, flags=re.I)) and not (m and words[m.end():m.end() + 1] == ":")
        failed = re.search(r"\bFAIL\b", words)                         # a failure that says what could not run
        # counted: an exit 77 here or in the 3 statements after; or, in a file that exits 77, a list of the parts not
        # run filled beside it, or the statement's own condition (a summary line: print(... if not_run else ""))
        names_list = any(re.search(rf"\bif {re.escape(x)}\b", bare) for x in lists)
        # or in the body of an `if` on a flag that alone ends the file with 77 (flag_lines)
        flagged = n in under_flag
        # or right after `for x in <list>:`, or with `<list> = [...]` in the 3 statements before (round 8, NICE-1)
        looped = any((i and re.match(rf"for \w+ in {re.escape(x)} :$", st[i - 1][3]))
                     or any(re.match(rf"{re.escape(x)} = \[ (?!\])", b) for *_, b in st[max(i - 3, 0):i]) for x in lists)
        counted = exits77(st[i:i + 4 + maint]) or (has77 and (LISTED.search(near) or names_list or flagged or looped))
        if (printed and m and not title and not failed or call) and not counted:
            out.append(n)
        elif not maint and re.match(r"ok \(", code) and (re.search(r", not NO_SKIP (\)|,)", code) or code.endswith(", True )") and m):
            out.append(n)
    if lists and not has77 and not maint:     # fills a list of parts not run (NOT_HERE, not_run, not_here, *skip*), never exits 77
        out.append(0)
    return sorted(set(out))


# no allow-list for these forms: set M fixed the last allowed lines (check_beacon_stats.py, check_https_only.py; 2026-12-15)
silent, maint_silent = [], {}
for f in sorted(set(rows)):
    p = os.path.join(HERE, f)
    if not f.endswith(".py") or not os.path.isfile(p) or f == "check_suite_split.py":   # this file: its planted lines below
        continue
    text = open(p, encoding="utf-8", errors="replace").read()
    left = silent_skips(text, maint=True)
    if left:
        maint_silent[f] = left
    silent += [f"{f}:{n}" + (" (fills NOT_HERE, never exits 77)" if n == 0 else "") for n in silent_skips(text)]
ok("no part is passed over in silence: every printed skip / not run / not checked is counted (exit 77 or NOT_HERE), no "
   "ok(..., True) says skipped, no ok(..., not NO_SKIP)", not silent, silent)
planted = {
    'print("ssh-keygen not found (openssh-client): skipped")\nsys.exit(0)\n': [1],
    'print("  skip  the pipeline folder is not beside the platform")\n': [1],
    'print(f"  (git or ssh-keygen missing: the part is Skipped)")\n': [1],
    "subprocess.run(['bash', '-c', 'echo skipped: no node; exit 0'])\n": [1],
    "write(p, '#!/bin/bash\\necho \"not checked\"; exit 0\\n')\n": [],
    'print("14-9  run_admin_db_tests.sh: a check that does not run fails the run")\n': [],
    'print("  FAIL  no pseudo-terminal here: the dialog cases could not run")\n': [],
    'ok("the lists are here", not NO_SKIP and False, "none")\n': [],
    'print("NOT RUN: the rows run on the test machines")\nsys.exit(1 if fails else 77)\n': [],
    'def nh(w):\n    skipped.append(w)\n    print(f"  NOT RUN {w}")\n\n\nsys.exit(77)\n': [],
    'def nh(w):\n    skipped.append(w)\n    print(f"  NOT RUN {w}")\n\n\nsys.exit(0)\n': [0, 3],
    'print("SKIPPED: ssh-keygen not found (openssh-client)")\nsys.exit(77)\n': [],
    'if x:\n    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))\n    sys.exit(77)\n': [],
    "subprocess.run(['bash', '-c', 'echo SKIPPED: no pipeline; exit 77'])\n": [],
    "# skipping this when the tool is missing: print(skip) is not output\n": [],
    'x = 1  # skipped: print("skip") in a comment\n': [],
    'print("  skipping the day rule")\n': [],
    'print("3. A bad entry is skipped, never an exception")\n': [],
    'print("\\nPB-D. the skip switches and LG_SKIP_UNITS")\n': [],
    'x = "echo \\"COUNTS pass=$pass fail=$fail skip=$skip\\"\\n"\n': [],
    'print("  3. the day was skipped")\n': [1],
    'print("3. skipped: no node")\n': [1],
    'ok("a cross-report code (no data today: skipped)", True)\n': [1],
    'ok("the release list is there", not NO_SKIP)\n': [1],
    'print("  note: D not run")\nx = 1\n': [1],
    'print("  note: D not run")\nNOT_HERE.append("D")\nsys.exit(77)\n': [],
    'print("  (LG_PORT not given: not checked)")\n': [1],
    'print("  skipped")  # exit 77 in a comment does not count\nsys.exit(0)\n': [1],
    'print(f"{n_skipped} lines, {skipped}")\n': [],
    'print("the part",\n      "skipped: no tool")\nsys.exit(0)\n': [1],
    'print("see # skipped")\n': [1],
    'NOT_HERE.append("x")\nsys.exit(0)\n': [0],
    # set W round 8: an exit whose expression holds 77 anywhere, and a not_run / not_here list (check_audit_key_place)
    'def row(w):\n    not_run.append(w)\n    print(f"  NOT RUN {w}")\n\n\nos._exit(1 if fails else 77 if not_run else 0)\n': [],
    'print("SKIPPED: 1 row could not run")\nsys.stdout.flush()\nos._exit(1 if fails else 77 if not_run else 0)\n': [],
    'def row(w):\n    not_here.append(w)\n    print(f"  NOT RUN {w}")\n\n\nsys.exit(1 if fails else 77)\n': [],
    'def row(w):\n    not_run.append(w)\n    print(f"  NOT RUN {w}")\n\n\nos._exit(1 if fails else 0)\n': [0, 3],
    'print("NOT RUN: the rows")\n': [1],
    'print("NOT RUN: the rows")\nsys.exit("code 77")\n': [1],
    'print("NOT RUN: the rows")\nos._exit(1 if fails else 177)\n': [1],
    'print("SKIPPED: no database")\nos._exit(77)\n': [],
    # set W round 9: a string's "exit 77" (a docstring, a message) is no exit; 77 must be one of the exit's results;
    # a summary line naming the list of parts not run, in a file that exits 77, is counted; not_here fills count too
    '"""Exits 77 when a row cannot run."""\ndef row(w):\n    not_run.append(w)\n    print(f"  NOT RUN {w}")\n\n\n'
    'sys.exit(0)\n': [0, 4],
    'print("skipped (exit 77)")\nsys.exit(0)\n': [1],
    'print("NOT RUN: x")\nsys.exit(0 if r.returncode in (0, 77) else 1)\n': [1],
    'print("NOT RUN: x")\nsys.exit(rc != 77)\n': [1],
    'print("NOT RUN: x")\nsys.exit(77 if x else 0)\n': [],
    'not_here.append("x")\nsys.exit(0)\n': [0],
    'not_run = []\nnot_run.append("r")\nx = 1\nprint("done" + (f"; NOT RUN {not_run}" if not_run else ""))\n'
    'if not_run:\n    print("x")\nsys.stdout.flush()\nos._exit(1 if fails else 77 if not_run else 0)\n': [],
    # set W round 10: a line that only names the list (not its own condition) is not counted by it
    'not_run.append("r")\nx = 1\ny = 2\nz = 3\nprint("SKIPPED:", not_run)\na = 1\nb = 2\nc = 3\nd = 4\nif q:\n'
    '    sys.exit(77)\n': [5],
    'print(f"{a};{b} skipped")\n': [1],      # a ";" inside an f-string ends no statement
    # set M round 6: a skip under `if <flag>`, the same flag ending the file with 77 (check_connector_key_field.py)
    'no_node = not node\nif no_node:\n    if strict:\n        ok("node", False)\n    else:\n        print("  NOT RUN part 1")\n'
    'print("done")\nif no_node and not fails:\n    print("SKIPPED: part 1")\n    sys.exit(77)\nsys.exit(1 if fails else 0)\n': [],
    'if no_node:\n    print("  NOT RUN part 1")\na = 1\nb = 2\nc = 3\nif other:\n    sys.exit(77)\n': [2],  # another flag
    'if no_node:\n    print("  NOT RUN part 1")\na = 1\nb = 2\nc = 3\nif not no_node:\n    sys.exit(77)\n': [2],  # "not"
    'if no_node:\n    print("  NOT RUN part 1")\na = 1\nb = 2\nc = 3\nif x:\n    sys.exit(77)\nif no_node:\n    y = 1\n': [2],
    # set M round 7 (Ponytail M6 S1): read with ast; a flag's own `if f:` / `if f and not fails:` exits 77 in its body,
    # and the skip is in the body (never the else) of an `if` on it; Ponytail's B, C, D, E, F, G are each flagged
    'if no_node:\n    print("  NOT RUN part 1")\na = 1\nb = 2\nc = 3\nd = 4\nif no_node and strict:\n    sys.exit(77)\n'
    'sys.exit(0)\n': [2],
    'if os.environ.get("A"):\n    print("  part 2 not run")\na = 1\nb = 2\nc = 3\nd = 4\nif not os.environ.get("LG_X"):\n'
    '    print("SKIPPED: needs X")\n    sys.exit(77)\nsys.exit(0)\n': [2],
    'if os.path.exists(p):\n    print("  part 2 skipped")\na = 1\nb = 2\nc = 3\nd = 4\nif os.environ.get("NEED"):\n'
    '    sys.exit(77)\nsys.exit(0)\n': [2],
    'if no_node:\n    x = 1\nprint("part 3 not run")\nprint("y")\nprint("z")\nprint("w")\nif no_node and not fails:\n'
    '    sys.exit(77)\nsys.exit(0)\n': [3],
    'if no_node:\n    warn = 1\nif strict:\n    sys.exit(77)\nq = 1\nr = 2\ns = 3\nt = 4\nif no_node:\n'
    '    print("  NOT RUN part 1")\nsys.exit(0)\n': [10],
    'if no_node:\n    a = 1\nelse:\n    print("  part 2 not run")\nprint("y")\nprint("z")\nprint("w")\n'
    'if no_node and not fails:\n    sys.exit(77)\nsys.exit(0)\n': [4],
    # set M round 8 (Ponytail M7): NICE-1, a list filled by assignment and looped (NB4c draft bc4a5198's shape)
    'not_run = ["a", "b"]\nfor x in not_run:\n    print(f"  NOT RUN {x}")\na = 1\nb = 2\nc = 3\nd = 4\nif q:\n'
    '    sys.exit(77)\n': [],
    'not_run.append("a")\nx = 1\ny = 2\nz = 3\nfor w in not_run:\n    print(f"  NOT RUN {w}")\na = 1\nb = 2\nc = 3\n'
    'd = 4\nsys.exit(1 if fails else 77 if not_run else 0)\n': [],
    'not_run = ["a", "b"]\nfor x in not_run:\n    print(f"  NOT RUN {x}")\na = 1\nb = 2\nc = 3\nd = 4\nsys.exit(0)\n': [0, 3],
    'not_run = []\nprint("  NOT RUN x")\na = 1\nb = 2\nc = 3\nd = 4\nif q:\n    sys.exit(77)\n': [2],   # an empty list
    # NICE-2: the flag's `if` and the skip's `if` in one scope (Ponytail's I: a function never called; J: another
    # function's local of the same name)
    'def never():\n    if no_node:\n        sys.exit(77)\n\n\nif no_node:\n    print("  part 2 not run")\na = 1\nb = 2\n'
    'c = 3\nd = 4\nsys.exit(0)\n': [7],
    'def a():\n    missing = which("x") is None\n    if missing:\n        sys.exit(77)\n\n\ndef b():\n'
    '    missing = probe()\n    if missing:\n        print("  part 2 not checked")\n    return 0\n\n\nb()\nsys.exit(0)\n': [10],
    'def a():\n    if missing:\n        print("  part 2 not checked")\n    x = 1\n    y = 2\n    z = 3\n    if missing:\n'
    '        sys.exit(77)\n': [],    # one scope: counted
}
got = {k: silent_skips(k) for k in planted}
ok(f"planted ({len(planted)}): the silent forms are caught (any case, after a ')', on a second line, behind ' # ' in a "
   "string, a comment's exit 77 not counted); counted skips, comments, titles, counts and names are not",
   got == planted, {k[:40]: v for k, v in got.items() if v != planted[k]})

# 2026-12-22: a maintainer's part that is not run ends the run with 77 as well, naming what was left out
MAINT_PLANTED = {
    'if pdfium is None:\n    print("  (its PDF-text part needs pypdfium2: a maintainer\'s check, run by LG_SUITE=all)")\nsys.exit(0)\n': [2],
    'if pdfium is None:\n    NOT_HERE.append("the PDFs\' text: a maintainer\'s part")\nif NOT_HERE and not fails:\n'
    '    print("SKIPPED: a maintainer\'s part: " + "; ".join(NOT_HERE))\n    sys.exit(77)\n': [],
    'if not H.NODE:\n    H.no_node(ok, "node is there")\nsys.exit(1 if fails else 0)\n': [2],
    'if not H.NODE:\n    H.no_node(ok, "node is there")\n    NOT_HERE.append("the page")\na = 1\nb = 2\nc = 3\nd = 4\nif NOT_HERE:\n'
    '    sys.exit(77)\n': [],
    'if not H.NODE:\n    H.no_node(ok, "node is there")\n    if fails:\n        sys.exit(1)\n    print("SKIPPED: no node"); sys.exit(77)\n': [],
    'print("  (no pipeline here: its part is checked where it is)")\nsys.exit(0)\n': [1],
    '# a maintainer\'s part\nok("a maintainer\'s check", x)\n': [],
}
got = {k: silent_skips(k, maint=True) for k in MAINT_PLANTED}
ok(f"planted ({len(MAINT_PLANTED)}): a maintainer's part not run and not counted is found, also through page_harness.no_node; a "
   "counted one is not", got == MAINT_PLANTED, {k[:60]: v for k, v in got.items() if v != MAINT_PLANTED[k]})
# the files still in that form on 2026-12-22, by name: a new one fails here, and so does a name whose file is put right
STILL_OPEN = {f"check_{x}.py" for x in (
    "across_tally config_page csp_sources findings_live fix_b09 fix_b10 fix_q_scroll intel_link page_questions report_day "
    "reports_not_loaded shadowserver_fields signin_watch workflow_fixes masked_detail_intel_signout pipeline_problems_shown "
    "region_matches share_words comment_strip "                                             # their page-script part (Node)
    "cut_lists_data exec_complete exec_trend_note_once nothing_missing_api output_lint sender_quarantine "     # pypdfium2
    "job_overlap").split()} | {"test_demo.py"}                                    # flock and the pipeline; Node
ok("a maintainer's part that is not run ends the run with 77 (NOT_HERE), but for the files named here, and each of those still "
   "needs its name", set(maint_silent) == STILL_OPEN,
   {"new": {f: maint_silent[f] for f in sorted(set(maint_silent) - STILL_OPEN)}, "put right": sorted(STILL_OPEN - set(maint_silent))})
print(f"NOTE: {len(STILL_OPEN)} test files still end with 0 when their maintainer's part is not run (STILL_OPEN in tests/check_suite_split.py)")

print("4. the runner")
r = subprocess.run(["bash", os.path.join(HERE, "run_all_checks.sh")], cwd=PF, capture_output=True, text=True, timeout=120,
                   env={**os.environ, "LG_SUITE": "everything-please"})
ok("an unknown LG_SUITE is refused before any check runs", r.returncode == 2 and "LG_SUITE must be" in r.stdout, r.stdout[-200:])
m = open(os.path.join(HERE, "maintainer_checks.sh"), encoding="utf-8").read()
ok("tests/maintainer_checks.sh runs the whole suite (LG_SUITE=all)", "LG_SUITE=all" in m and "run_all_checks.sh" in m)
ok("the suite's default is the installation's checks", 'LG_SUITE="${LG_SUITE:-installation}"' in suite)

# each row's command, its name in "..." cut off (a name may hold a file's name too)
commands = [part for ln in suite.splitlines() if not ln.lstrip().startswith("#")
            for part in re.split(r'\brun "(?:[^"\\]|\\.)*" ', ln)[1:]]
unnamed = [c[:90] for c in commands if not re.search(r"""(?:^|\s)tests/[\w./-]+\.(?:py|sh)(?=["\s;]|$)""", c)]
ok(f"every row names its test file ({len(commands)} rows)", len(commands) > 300 and not unnamed, unnamed)
# '...' is read by the inner shell, which has only what is exported: a value of the suite's goes in behind it, as "$1"
INNER = re.compile(r"""\bbash -c '[^']*\$\{?[A-Za-z_]""")
inner = [c[:90] for c in commands if INNER.search(c)]
ok("no row's bash -c '...' reads a variable of the suite's own shell; a planted one is found, one given as $1 is not", not inner
   and INNER.search("""bash -c 'exec bash "$LG_X"' tests/a.py""") and not INNER.search("""bash -c 'exec bash "$1"' tests/a.py "$LG_X" """), inner)
runner = re.search(r"^list_of\(\) \{.*?(?=^# The checks leave no trace)", suite, re.M | re.S)
ok("the row runner is where this check expects it", runner is not None)
PLANTED_ROWS = r"""
run "listed, in bash -c" bash -c "cd '$PWD' && touch ran-listed && true tests/test_made_up.py"
run "not on the list, in bash -c" bash -c "cd '$PWD' && touch ran-other && true tests/test_other.py"
run "no name, in bash -c" bash -c 'touch ran-unnamed; echo "1 of 1 checks passed"'
echo "COUNTS pass=$pass fail=$fail skip=$skip failed=${failed[*]:-} skipped=${skipped[*]:-}"
"""
for no_skip, want in (("", "COUNTS pass=1 fail=0 skip=1 failed= skipped=no name, in bash -c"),
                      ("1", "COUNTS pass=1 fail=1 skip=0 failed=no name, in bash -c skipped=")):
    with tempfile.TemporaryDirectory(prefix="lg-suite-split-") as t:
        with open(os.path.join(t, "only.txt"), "w") as fh:
            fh.write("test_made_up.py\n")
        with open(os.path.join(t, "rows.sh"), "w") as fh:
            fh.write("set -u\npass=0; fail=0; skip=0; failed=(); skipped=(); DB_UP=1; LG_SUITE=all; MAINT=none\n"
                     + (runner.group(0) if runner else "") + PLANTED_ROWS)
        env = {k: v for k, v in os.environ.items() if k not in ("LG_ROWS_ELSEWHERE", "LG_SCREENSHOTS_AT_END")}
        r = subprocess.run(["bash", "rows.sh"], cwd=t, capture_output=True, text=True, timeout=60,
                           env={**env, "LG_ROWS_ONLY": "only.txt", "LG_ROW_LOCKED": "1", "LG_NO_SKIP": no_skip})
        ran = sorted(f for f in os.listdir(t) if f.startswith("ran-"))
    said = r.stdout.splitlines()
    ok(f"LG_ROWS_ONLY{' with LG_NO_SKIP=1' if no_skip else ''}: a bash -c row on the list runs, one not on it does not, one "
       "without a name is NOT PLACED and counts as not run", want in said and ran == ["ran-listed"]
       and sum("NOT RUN: NOT PLACED" in x for x in said) == 1 and not any("not on the list" in x for x in said),
       (ran, r.stdout[-500:], r.stderr[-300:]))

# LG_ROWS_SHOW: a passing row of that list shows all its lines, any other its NOTE lines alone; an empty list is refused
SHOWN_ROWS = r"""
run "on the list" bash -c 'echo "  ok   one"; echo "NOTE: two"; echo "2 of 2 passed"; true tests/test_made_up.py'
run "not on it" bash -c 'echo "  ok   three"; echo "NOTE: four"; echo "2 of 2 passed"; true tests/test_other.py'
echo "COUNTS pass=$pass fail=$fail skip=$skip"
"""
with tempfile.TemporaryDirectory(prefix="lg-suite-split-") as t:
    for name, text in (("show.txt", "test_made_up.py\n"), ("empty.txt", ""),
                       ("rows.sh", "set -u\npass=0; fail=0; skip=0; failed=(); skipped=(); DB_UP=1; LG_SUITE=all; MAINT=none\n"
                        + (runner.group(0) if runner else "") + SHOWN_ROWS)):
        with open(os.path.join(t, name), "w") as fh:
            fh.write(text)
    env = {k: v for k, v in os.environ.items() if k not in ("LG_ROWS_ONLY", "LG_ROWS_ELSEWHERE", "LG_SCREENSHOTS_AT_END")}
    shown, refused = (subprocess.run(["bash", "rows.sh"], cwd=t, capture_output=True, text=True, timeout=60,
                                     env={**env, "LG_ROWS_SHOW": f, "LG_ROW_LOCKED": "1"}) for f in ("show.txt", "empty.txt"))
said = [" ".join(x.split()) for x in shown.stdout.splitlines()]
ok("LG_ROWS_SHOW: a passing row on the list shows all its lines, one not on it its NOTE lines alone, and the count is the same",
   said == ["on the list passed", "ok one", "NOTE: two", "2 of 2 passed", "not on it passed", "NOTE: four", "COUNTS pass=2 fail=0 skip=0"],
   (said, shown.stderr[-300:]))
ok("LG_ROWS_SHOW naming an empty file is refused before any row", refused.returncode == 2 and "LG_ROWS_SHOW names an empty" in refused.stdout
   and "COUNTS" not in refused.stdout, refused.stdout[-300:])

print("5. a browser that draws no letters is not trusted with sizes or pictures")
SIZE = re.compile(r"getBoundingClientRect|getClientRects|(?:scroll|client|offset)(?:Width|Height)|bounding_box\(|measureText|screenshot\(|startScreencast")


def unasked(src):
    return "chromium.launch(" in src and SIZE.search(src) and not re.search(r"(?<!def )\bletters\((?:await )?[\w.]+\.new_page\(\)\)", src)


tests = {f: open(os.path.join(HERE, f), encoding="utf-8").read() for f in sorted(os.listdir(HERE)) if f.endswith(".py") and f != os.path.basename(__file__)}
sized = [f for f, s in tests.items() if "chromium.launch(" in s and SIZE.search(s)]
ok(f"each of the {len(sized)} browser tests that read a size or take a picture asks for the app's fonts first; a planted one that does not is found",
   len(sized) > 9 and not any(map(unasked, tests.values())) and unasked("b = p.chromium.launch()\nx.scrollWidth"), [f for f in sized if unasked(tests[f])])

print(f"\n{checks - len(fails)} of {checks} passed")
sys.exit(1 if fails else 0)
