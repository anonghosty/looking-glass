#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
r"""New code keeps out what SonarCloud found in ours in December 2026 (2026-12-21), where a plain reading of the text is
certain. Ruff, Bandit and ShellCheck stay as they are; this adds only what none of them reports:

  shell    a test in [ ... ] that can be [[ ... ]]; "curl -L" without --proto-redir (a redirect may leave https)
  Python   check_hostname = False; list(x)[0] for next(iter(x)); a function or class that takes the name of an earlier one in
           the same class, module or function (the first is then gone, and ruff is silent when something used it in between);
           a function that gives the same words back at every way out
  Python and pages   \s+(.*) in a pattern: both take the same blanks, and a long row of them takes very long
  pages    parseInt, parseFloat, isNaN, isFinite without "Number."; "| 0" and "~~" for Math.trunc; .sort() without a
           compare function; autofocus
  all      characters that turn the reading direction round (text that does not read as it runs)
  hidden   characters that show nothing in an editor or a diff, where code can be hidden: in every file but pictures, fonts
           and packed ones, the libraries we carry and the file names too. One U+FEFF right behind a quote stays: a CSV file for Excel begins with it

ALLOWED holds what was there and stays, by kind, with the reason: a number may only go down. More than that fails and
the lines are printed; the new one is among them. Fewer is no failure (a part of the tree has fewer too) but leaves room
for as many new ones: a NOTE line says so, at GitHub as a warning on the run's page; lower the number then. In shell, a
number test on a variable stays [ ... ]: inside [[ ]] its text would be worked out as arithmetic, which can run a
command. Text that only holds a test (heredocs, sh -c '...') and scripts that are not bash are not looked at. Each kind
is tried first on planted lines, bad and good.
Reads the source only. Run: tests/check_code_smells.py   (its own #! line: compiled files kept away from the code)"""
import ast
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SKIP_DIRS = {".git", ".venv", ".venvs", ".installer-venv", "venv", "node_modules", "__pycache__", "vendor", "overrides", "data",
             "backups", "logs", "security_testing"}
TEXT = (".py", ".sh", ".js", ".html", ".css", ".md", ".yml", ".yaml", ".json", ".toml", ".txt", ".template")

# kind: (how many stay, why). Lower the number when one goes; never raise it.
ALLOWED = {
    "check_hostname = False": (4, "two tools that only look at a certificate or at this computer, two test helpers on this "
                                  "computer"),
    "a name defined twice": (2, "two tests on purpose: check_across_lift.py keeps a second fixture behind its end, test_demo.py puts "
                                "its own leaks() around the first"),
    "\\s+(.*) in a pattern": (2, "check_fix_b01.py keeps the patterns before 2026-12-22, to compare with"),
    ".sort() without a compare function": (1, "dates written year first, the last one is the latest day"),
}
passed = failed = 0


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {detail}" if detail else ""))


# ---------------------------------------------------------------------------------------------------------- shell
class Shell:
    """Finds every [ ... ] that bash runs as a command, by walking the script as bash reads it: quotes, $(...), ${...},
    ((...)), heredocs, case and arrays. ValueError: something is not closed, so the script was not understood."""

    def __init__(self, text):
        self.s, self.p, self.quoted, self.tests, self.here = text, 0, 0, [], []
        self.code(False)

    def at(self):
        if self.p >= len(self.s):
            raise ValueError("a quote or bracket is not closed")
        return self.s[self.p]

    def single(self):                              # behind the opening '
        self.p = self.s.index("'", self.p) + 1

    def until(self, end):                          # to an end character, a backslash taking the next one with it
        while self.at() != end:
            self.p += 2 if self.s[self.p] == "\\" else 1
        self.p += 1

    def part(self, c, single=True):                # one step inside a word: a quote, an expansion or a character
        self.p += 1
        if c == "\\":
            self.p += 1
        elif c == "'" and single:
            self.single()
        elif c == '"':
            self.double()
        elif c in "$`":
            self.p -= 1
            self.dollar()

    def double(self):                              # behind the opening "
        self.quoted += 1
        while (c := self.at()) != '"':
            self.part(c, single=False)
        self.p += 1
        self.quoted -= 1

    def arithmetic(self):                          # behind ((
        depth = 2
        while depth:
            c = self.at()
            depth += {"(": 1, ")": -1}.get(c, 0)
            self.part(c, single=False)

    def brace(self):                               # behind ${
        while (c := self.at()) != "}":
            self.part(c, single=not self.quoted)
        self.p += 1

    def dollar(self):
        s, p = self.s, self.p
        if s[p] == "`":
            self.p += 1
            self.until("`")
        elif s.startswith("$((", p):
            self.p += 3
            self.arithmetic()
        elif s.startswith("$(", p):
            self.p += 2
            self.code(True)
        elif s.startswith("${", p):
            self.p += 2
            self.brace()
        elif s.startswith("$'", p) and not self.quoted:
            self.p += 2
            self.until("'")
        else:
            m = re.compile(r"\$(?:[A-Za-z_]\w*|[\w#?@*!$-])?").match(s, p)
            self.p = m.end()

    def word(self):
        a = self.p
        while self.p < len(self.s) and self.s[self.p] not in " \t\r\n\f\v;&|()<>":
            self.part(self.s[self.p])
        return self.s[a:self.p]

    def bracket(self):                             # at [ : its words, up to ]
        t = {"at": self.p, "quoted": self.quoted, "words": [], "odd": False}
        self.tests.append(t)
        self.p += 1
        self.quoted += 1                           # a test inside a test's $(...) counts as inside
        while True:
            c = self.s[self.p:self.p + 1]
            if c in ("", "\n"):
                t["odd"] = True
                break
            if c in " \t":
                self.p += 1
                continue
            if c in ";&|()<>":
                t["odd"] = True
                self.p += 1
                continue
            w = self.word()
            if w == "]":
                break
            t["words"].append(w)
        self.quoted -= 1
        t["text"] = self.s[t["at"]:self.p]

    def double_bracket(self):                      # at [[ : skipped, the tests inside its $(...) found
        self.p += 2
        while not re.compile(r"\]\](?=[\s;)&|]|\Z)").match(self.s, self.p):
            self.part(self.at())
        self.p += 2

    def heredocs(self):                            # behind the line break: the texts announced on that line
        while self.here:
            tabs, end = self.here.pop(0)
            while True:
                if self.p >= len(self.s):
                    raise ValueError(f"the heredoc {end} is not closed")
                e = self.s.find("\n", self.p)
                e = len(self.s) if e < 0 else e
                ln = self.s[self.p:e]
                self.p = e + 1
                if (ln.lstrip("\t") if tabs else ln) == end:
                    break

    def array(self):                               # behind name=( : words, not commands
        while (c := self.at()) != ")":
            if c == "#" and self.s[self.p - 1].isspace():
                self.p = self.s.index("\n", self.p)
            elif c.isspace() or c in ";&|(<>":
                self.p += 1
            else:
                self.word()
        self.p += 1

    def code(self, inner):                         # commands, up to the end or (inner) the ) of a $(...)
        s, first, opened = self.s, True, []        # first: a command may start here; opened: ( and case not closed yet
        while self.p < len(s):
            c = s[self.p]
            if c == "\n":
                self.p += 1
                self.heredocs()
                first = True
            elif c.isspace():
                self.p += 1
            elif c == "#":
                e = s.find("\n", self.p)
                self.p = len(s) if e < 0 else e
            elif c == "(":
                if first and s.startswith("((", self.p):
                    self.p += 2
                    self.arithmetic()
                    first = False
                else:
                    opened.append("(")
                    self.p += 1
                    first = True
            elif c == ")":
                self.p += 1
                if opened:
                    if opened[-1] == "(":
                        opened.pop()
                    first = True                   # the ) of a case pattern: its commands follow
                elif inner:
                    return
                else:
                    raise ValueError("a ) too many")
            elif c in ";&|":
                self.p += 1
                first = True
            elif c in "<>":
                m = re.compile(r"<<(-?)[ \t]*\\?(['\"]?)(\w+)\2").match(s, self.p)
                if s.startswith(("<(", ">("), self.p):
                    self.p += 2
                    self.code(True)
                elif s.startswith("<<<", self.p):
                    self.p += 3
                elif m:
                    self.here.append((bool(m.group(1)), m.group(3)))
                    self.p = m.end()
                    continue
                else:
                    self.p += 1
                first = False
            elif first and re.compile(r"\[\[\s").match(s, self.p):
                self.double_bracket()
                first = False
            elif first and s.startswith(("[ ", "[\t"), self.p):
                self.bracket()
                first = False
            else:
                w = self.word()
                if re.search(r"[\w\]]\+?=$", w) and s.startswith("(", self.p):
                    self.p += 1
                    self.array()
                    first = False
                elif first and w == "case":
                    opened.append("case")
                    first = False
                elif first and w == "esac":
                    if not opened or opened.pop() != "case":
                        raise ValueError("esac without case")
                    first = False
                else:
                    first = first and w in ("if", "while", "until", "elif", "then", "do", "else", "!", "{", "time")
        if inner:
            raise ValueError("a $( is not closed")


NUMBER = re.compile(r"-(eq|ne|lt|le|gt|ge)\Z")
SURE = re.compile(r"""-?\d{1,9}\Z|"?\$\#"?\Z|"?\$\{\#\w+(\[@\])?\}"?\Z""")    # a number whatever happens
PLAIN = re.compile(r"[\w./:,+@%-]+\Z", re.A)


def whole_quote(w):
    """True when the word is one quoted text and nothing else."""
    if re.match(r"'[^']*'\Z", w):
        return True
    if not w.startswith('"'):
        return False
    try:
        sh = Shell.__new__(Shell)
        sh.s, sh.p, sh.quoted, sh.tests, sh.here = w, 1, 0, [], []
        sh.double()
        return sh.p == len(w)
    except ValueError:
        return False


def shell_kind(s, t):
    """The kind this [ ... ] belongs to, or None when it stays by the rule (a number test on a variable)."""
    w = t["words"][:]
    while len(w) > 1 and w[0] == "!":
        w.pop(0)
    if t["quoted"]:
        return "[ ]: inside a quoted \"$(...)\" or another test"
    if len(w) == 3 and NUMBER.match(w[1]) and not (SURE.match(w[0]) and SURE.match(w[2])):
        return None
    a = s.rfind("\n", 0, t["at"]) + 1
    line = s[a:(s + "\n").index("\n", a)]
    if "[[" in line or "]]" in line:
        return "[ ]: on a line that has [[ ]] too"
    if t["odd"] or "-a" in w or "-o" in w or len(w) not in (1, 2, 3):
        return "[ ] for [[ ]]"
    if re.search("[<>]", t["text"]):
        return "[ ]: with < or > in it"
    if len(w) == 3 and NUMBER.match(w[1]):
        return "[ ] for [[ ]]"
    right = len(w) == 3 and w[1] in ("=", "==", "!=")
    values = [w[0]] if right else w[::2] if len(w) == 3 else w
    if any(not (whole_quote(v) or PLAIN.match(v) or v == "$#") for v in values):
        return "[ ]: a value without quotes"
    if right and not whole_quote(w[2]) and not re.match(r"[A-Za-z0-9._-]+\Z", w[2]):
        return "[ ]: a pattern character on the right"
    return "[ ] for [[ ]]"


def shell(text):
    tests = Shell(text).tests if re.match(r"#!.*\bbash\b", text) else []
    out = [(kind, t["at"]) for t in tests if (kind := shell_kind(text, t))]
    joined = text.replace("\\\n", "  ")            # the same length: a command on several lines is one
    out += [("curl -L without --proto-redir", m.start(1)) for m in CURL.finditer(joined)]
    return out


CURL = re.compile(r"^(?!\s*#)[^\n]*?\b(curl)\b(?=[^|;&\n]*\s(?:-[A-Za-z0-9]*L|--location\b))(?![^|;&\n]*--proto-redir)", re.M)

# --------------------------------------------------------------------------------------------------- Python and pages
PYTHON = (("check_hostname = False", re.compile(r"^[ \t]*[\w.]+\.check_hostname\s*=\s*False\b", re.M)),
          ("list(x)[0]", re.compile(r"\blist\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)\[0\]")))
DEFINES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def twice(text):
    """Where a function or class takes the name of an earlier one of the same body. Not a property's own setter or deleter
    (@x.setter above x), not "_"."""
    starts = [0]
    for ln in text.split("\n"):
        starts.append(starts[-1] + len(ln) + 1)
    for body in (n.body for n in ast.walk(ast.parse(text)) if isinstance(n, (ast.Module, *DEFINES))):
        names = set()
        for n in (n for n in body if isinstance(n, DEFINES) and n.name != "_"):
            again = any(isinstance(d, ast.Attribute) and isinstance(d.value, ast.Name) and d.value.id == n.name for d in n.decorator_list)
            if n.name in names and not again:
                yield starts[n.lineno - 1]
            names.add(n.name)


FIXED = (ast.UnaryOp, ast.BinOp, ast.BoolOp, ast.Compare, ast.Name, ast.Constant, ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.expr_context)


def one_answer(text):
    """Where a function has several "return", each with the same constant or the same sum of plain names ("not a", "a + 1"), and no other way out: the
    answer does not depend on the way. Left alone: None, and what the way can have filled or changed (a name by itself, a call, a field, an item)."""
    def own(n):                                    # its own statements, not those of a function inside it
        for x in ast.iter_child_nodes(n):
            if not isinstance(x, (*DEFINES, ast.Lambda)):
                yield x
                yield from own(x)
    starts = [0]
    for ln in text.split("\n"):
        starts.append(starts[-1] + len(ln) + 1)
    for f in (n for n in ast.walk(ast.parse(text)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        inside = list(own(f))
        back = [n.value for n in inside if isinstance(n, ast.Return)]
        if len(back) > 1 and isinstance(f.body[-1], ast.Return) and None not in back and len({ast.dump(v) for v in back}) == 1 \
                and all(isinstance(x, FIXED) for x in ast.walk(back[0])) and not isinstance(back[0], ast.Name) and ast.dump(back[0]) != "Constant(value=None)" \
                and not any(isinstance(n, (ast.Yield, ast.YieldFrom)) for n in inside):
            yield starts[f.lineno - 1]


BLANKS = re.compile(r"\\s\+\(\.[*+]\)")


SCRIPT = (("parseInt and the like without Number.", re.compile(r"(?<![\w.$])(?:parseInt|parseFloat|isNaN|isFinite)\(")),
          ("| 0 or ~~", re.compile(r"(?<!\|)\|\s*0(?![\w.])|~~")),
          (".sort() without a compare function", re.compile(r"\.sort\(\s*\)")))
FOCUS = re.compile(r"<[^<>]*\sautofocus(?=[\s>=])")
TURN = re.compile("[\u202a-\u202e\u2066-\u2069]")
# zero width, those that turn the reading direction, fillers, variation selectors (U+FE00 to FE0F, U+E0100 to E01EF), tags, private use
HIDDEN = re.compile("[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202e\u2060-\u206f\u2800\u3164"
                    "\ue000-\uf8ff\ufe00-\ufe0f\uffa0\ufff0-\ufffc\U0001d173-\U0001d17a\U000e0000-\U000e0fff\U000f0000-\U0010ffff]"
                    "|(?<![\"'`])\ufeff|\ufeff(?=\ufeff)")
HIDDEN_SKIP = SKIP_DIRS - {"vendor", "security_testing", "overrides", "data"}
NO_TEXT = (".png", ".jpg", ".webp", ".ico", ".woff2", ".pdf", ".gz", ".tgz", ".zip", ".mmdb")


def hidden(text):
    """[(line, the character's number)]"""
    return [(text.count("\n", 0, m.start()) + 1, f"U+{ord(m.group()):04X}") for m in HIDDEN.finditer(text)]


def hidden_files(root):
    """(how many files were read, where something is hidden, what could not be read)"""
    seen, found, unread = 0, [], []
    cache = os.path.realpath(sys.pycache_prefix) if sys.pycache_prefix else None      # GitHub has Python write its compiled files into the checkout
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in HIDDEN_SKIP and os.path.realpath(os.path.join(d, x)) != cache)
        if os.path.basename(d) == "data" and os.path.basename(os.path.dirname(d)) != "static":      # a server's own data, but for the one list we carry
            dirs[:], files = [], [f for f in files if f == "report_feed.json"]
        for f in [*dirs, *sorted(files)]:
            rel = os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/")
            if hidden(f):
                found.append(f"the name of {ascii(rel)}")
            if f in dirs or os.path.islink(os.path.join(d, f)) or f.endswith(NO_TEXT) or f == ".env":      # .env: a server's own
                continue
            try:
                with open(os.path.join(d, f), encoding="utf-8") as fh:
                    got = hidden(fh.read())
            except (OSError, ValueError) as ex:
                unread.append(f"{rel}: {ex}")
                continue
            seen += 1
            if got:
                found.append(f"{rel}:{got[0][0]} {got[0][1]}" + (f" and {len(got) - 1} more" if len(got) > 1 else ""))
    return seen, found, unread


def blank(m):                                      # the same length and line breaks, nothing else
    return re.sub(r"[^\n]", " ", m.group(0))


def script(text):
    """The script with its "..." and '...' texts and comments blanked."""
    text = re.sub(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'', blank, text)
    text = re.sub(r"(?:^|(?<=\s))//[^\n]*", blank, text, flags=re.M)
    return re.sub(r"/\*.*?\*/", blank, text, flags=re.S)


def smells(name, text):
    """[(kind, line)] for this file."""
    out = [("a character that turns the reading direction", m.start()) for m in TURN.finditer(text)]
    if name.endswith(".sh"):
        out += shell(text)
    elif name.endswith(".py"):
        out += [(k, m.start()) for k, rx in (*PYTHON, ("\\s+(.*) in a pattern", BLANKS)) for m in rx.finditer(text)] + [("a name defined twice", at) for at in twice(text)]
        out += [("the same answer at every way out", at) for at in one_answer(text)]
    elif name.endswith((".js", ".html")) and not name.endswith(".min.js"):
        code = text
        if name.endswith(".html"):                 # its own scripts only
            out += [("autofocus", m.start()) for m in FOCUS.finditer(text)]
            keep = [m.span(1) for m in re.finditer(r"<script\b[^>]*>(.*?)</script\b[^>]*>", text, re.S | re.I)]
            code, end = "", 0
            for a, b in keep:
                code += re.sub(r"[^\n]", " ", text[end:a]) + text[a:b]
                end = b
        out += [("\\s+(.*) in a pattern", m.start()) for m in BLANKS.finditer(code)]
        code = script(code)
        out += [(k, m.start()) for k, rx in SCRIPT for m in rx.finditer(code)]
    return [(k, text.count("\n", 0, at) + 1) for k, at in out]


def fewer(found):
    """[(kind, found, allowed)] of the kinds with fewer places than ALLOWED holds: {kind: [place]}."""
    return [(k, len(found.get(k, ())), most) for k, (most, _why) in ALLOWED.items() if len(found.get(k, ())) < most]


# ------------------------------------------------------------------------------------------------------------ planted
B = "#!/bin/bash\n"
BAD = (
    ("x.sh", B + 'if [ "$a" = yes ]; then :; fi\n', "[ ] for [[ ]]"),
    ("x.sh", B + 'f() { [ -f "$1/x y" ] || return 1; }\n', "[ ] for [[ ]]"),
    ("x.sh", B + "[ $# -lt 2 ] && exit 2\n", "[ ] for [[ ]]"),
    ("x.sh", B + 'case "$a" in x) [ -z "$b" ];; esac\n', "[ ] for [[ ]]"),
    ("x.sh", B + 'v=$( [ ! -d "$a" ] && echo 1)\n', "[ ] for [[ ]]"),
    ("x.sh", B + "cat <<'EOF'\n[ a = b ]\nEOF\n[ -n \"$a\" ]\n", "[ ] for [[ ]]"),
    ("x.sh", B + "[ $a = 1 ]\n", "[ ]: a value without quotes"),
    ("x.sh", B + 'echo "$([ "$a" = 1 ] && echo x)"\n', "[ ]: inside a quoted \"$(...)\" or another test"),
    ("x.sh", B + '[ "$a" = 1 ] && [[ $b == c* ]]\n', "[ ]: on a line that has [[ ]] too"),
    ("x.sh", B + '[ "$(id 2>/dev/null)" = 1 ]\n', "[ ]: with < or > in it"),
    ("x.sh", B + '[ "$a" = / ]\n', "[ ]: a pattern character on the right"),
    ("x.sh", B + 'curl -fsSL "https://example.org/x" \\\n  -o x\n', "curl -L without --proto-redir"),
    ("x.py", "ctx.check_hostname = " + "False\n", "check_hostname = False"),
    ("x.py", "a = list" + "(d.values())[0]\n", "list(x)[0]"),
    ("x.py", "class A:\n    def told(self, a):\n        return self.told(a)\n\n    def told(self, a, b):\n        return a\n", "a name defined twice"),
    ("x.py", "def a():\n    return 1\n\n\nb = a()\n\n\nclass a:\n    pass\n", "a name defined twice"),
    ("x.py", "def install(app):\n    def one():\n        return 1\n    app.add(one)\n\n    def one():\n        return 2\n", "a name defined twice"),
    ("x.py", "def a(b):\n    if b:\n        c(b)\n        return not b\n    d(b)\n    return not b\n", "the same answer at every way out"),
    ("x.py", "a = re.compile(r'-\\s" + "+(.*)$')\n", "\\s+(.*) in a pattern"),
    ("x.js", "var a = b.match(/-\\s" + "+(.*)$/);\n", "\\s+(.*) in a pattern"),
    ("x.js", 'var a = parseInt("1", 10);\n', "parseInt and the like without Number."),
    ("x.html", '<p>\n<script nonce="n">var a = isNaN(b);</script>\n', "parseInt and the like without Number."),
    ("x.html", '<p>\n<SCRIPT>var a = isNaN(b);</SCRIPT >\n', "parseInt and the like without Number."),
    ("x.js", "var a = (b / 2) | 0;\n", "| 0 or ~~"),
    ("x.js", "var a = Object.keys(b).sort();\n", ".sort() without a compare function"),
    ("x.html", '<input name="a" autofocus>\n', "autofocus"),
    ("x.md", "a \u202e b\n", "a character that turns the reading direction"),
)
GOOD = (
    ("x.sh", B + 'if [[ "$a" = yes && -f "$b" ]]; then :; fi\n'),
    ("x.sh", B + '[ "$n" -gt 5 ] && [ "$n" -lt "$m" ]\n'),
    ("x.sh", B + "cat <<EOF\nif [ \"$a\" = 1 ]; then\nEOF\nsh -c '[ \"$1\" = 1 ]' _ x\n"),
    ("x.sh", B + "# [ -f x ]\na=([ x ] y); echo [ x ]; ls [ab]*\n"),
    ("x.sh", "#!/bin/sh\n[ \"$a\" = yes ]\n"),
    ("x.sh", B + "curl --proto '=https' --proto-redir '=https' -fsSL https://example.org/x\ncurl -sf https://example.org/L\n"),
    ("x.py", "ctx.check_hostname = True\na = shortlist(b)[0]\nc = next(iter(d))\n"),
    ("x.py", "class A:\n    @property\n    def a(self):\n        return 1\n\n    @a.setter\n    def a(self, v):\n        pass\n\n\nclass B:\n    def a(self):\n        pass\n"),
    ("x.py", "def a(b):\n    def c():\n        return 1\n    if b:\n        return 1\n    return c\n\n\ndef d(b):\n    if b:\n        return 1\n    b()\n"),
    ("x.py", "def a(b):\n    out = []\n    if b:\n        return out\n    out.append(1)\n    return out\n\n\ndef d(b):\n    if b:\n        return None\n    b()\n    return None\n"),
    ("x.py", "a = re.compile(r'-\\s+(\\S.*)?$')\n"),
    ("x.js", 'var a = Number.parseInt("1", 10) || 0; // isNaN(a)\nvar t = "parseInt(x)", m = b.isNaN(1), n = a || 0.5;\n'),
    ("x.js", "a.sort(function (x, y) { return x - y; }); a.sort(byName); /* c.sort() */\n"),
    ("x.html", '<p data-autofocus="1">autofocus isNaN(x)</p>\n'),
)


def main():
    print("Planted lines")
    for name, text, kind in BAD:
        try:
            got = [k for k, _ in smells(name, text)]
        except ValueError as ex:
            got = [f"not understood: {ex}"]
        ok(f"found: {kind}  ({text.removeprefix(B).splitlines()[0][:60]!r})", got == [kind], got)
    for name, text in GOOD:
        try:
            got = smells(name, text)
        except ValueError as ex:
            got = [f"not understood: {ex}"]
        ok(f"left alone: {text.removeprefix(B).splitlines()[0][:70]!r}", got == [], got)
    full = {k: ["x"] * most for k, (most, _why) in ALLOWED.items()}
    kind, (most, _why) = next(iter(ALLOWED.items()))
    ok("one place fewer than allowed is noted, with its kind and both numbers; as many as allowed is not",
       fewer({**full, kind: ["x"] * (most - 1)}) == [(kind, most - 1, most)] and fewer(full) == [], fewer(full))

    print("Characters that show nothing")
    with tempfile.TemporaryDirectory() as t:
        plants = {"a/vendor/lib.min.js": "eval(d(`" + "".join(chr(0xE0100 + b) for b in b"made up") + "`))\n", "b.py": "a = \"x\u200by\"\n", "c.svg": "<svg>\ufe0f</svg>\n",
                  "static/data/d.json": "{\"a\": \"\ufeff\ufeff\"}\n", "e\u3164.md": "a name\n", "f.sh": "\ufeffecho\n", "g": "a\u2060b\n", ".h.ignore": "a\u2800\n", "p/data/report_feed.json": "[\"\ufffc\"]\n",
                  "h/vendor/i.js": "a\u202eb\n", "j\u2066.md": "a name\n",
                  "good.py": "a = \"\ufeff\" + text  # \u00e9 \u2192 \u2026\n", "data/own.txt": "a\u200bb\n", "good.md": "a\u00a0b\n"}
        for name, text in plants.items():
            os.makedirs(os.path.dirname(os.path.join(t, name)), exist_ok=True)
            with open(os.path.join(t, name), "w", encoding="utf-8") as fh:
                fh.write(text)
        n, got, _unread = hidden_files(t)
        ok("planted: each is found, in a library, a picture drawn in text, a list, a script, a file of any other ending and a name; one mark for Excel, letters and a server's own data are left alone",
           n == 13 and sorted(got) == sorted(["a/vendor/lib.min.js:1 U+E016D and 6 more", "b.py:1 U+200B", "c.svg:1 U+FE0F", "static/data/d.json:1 U+FEFF and 1 more",
                                             "the name of 'e\\u3164.md'", "f.sh:1 U+FEFF", "g:1 U+2060", ".h.ignore:1 U+2800", "p/data/report_feed.json:1 U+FFFC", "h/vendor/i.js:1 U+202E", "the name of 'j\\u2066.md'"]), [n, got])
    with tempfile.TemporaryDirectory() as t:
        for p in ("cache/a/b.pyc", "other/a/b.pyc"):
            os.makedirs(os.path.dirname(os.path.join(t, p)))
            with open(os.path.join(t, p), "wb") as fh:
                fh.write(b"\xf3\r\r\n")
        was, sys.pycache_prefix = sys.pycache_prefix, os.path.join(t, "cache")
        try:
            _n, _got, unread = hidden_files(t)
        finally:
            sys.pycache_prefix = was
        ok("planted: Python's own cache folder is left out, the same file beside it is named as not read",
           [u.split(":")[0] for u in unread] == ["other/a/b.pyc"], unread)
    n, got, unread = hidden_files(REPO)
    ok(f"{n} files read, the libraries we carry among them: nothing is hidden in one or in a name", n > 500 and not got, got[:10])
    ok("every one was read", not unread, unread[:5])
    print("The code")
    found, seen, unread = {}, {}, []
    for d, dirs, files in os.walk(REPO):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            p = os.path.join(d, f)
            if not f.endswith(TEXT) or os.path.islink(p) or p == os.path.abspath(__file__):
                continue
            rel = os.path.relpath(p, REPO).replace(os.sep, "/")
            try:
                with open(p, encoding="utf-8") as fh:
                    got = smells(f, fh.read())
            except (OSError, ValueError, SyntaxError) as ex:    # ValueError: also a file that is no UTF-8
                unread.append(f"{rel}: {ex}")
                continue
            ext = f.rsplit(".", 1)[-1]
            seen[ext] = seen.get(ext, 0) + 1
            for kind, line in got:
                found.setdefault(kind, []).append(f"{rel}:{line}")
    print("  (" + ", ".join(f"{seen[k]} .{k}" for k in sorted(seen)) + ")")
    ok("there are shell, Python, script and page files to read", all(seen.get(k) for k in ("sh", "py", "js", "html")), seen)
    ok("every file was read and understood", not unread, unread[:5])
    for kind in sorted({k for _, _, k in BAD} | set(found)):
        n, (most, why) = len(found.get(kind, ())), ALLOWED.get(kind, (0, ""))
        ok(f"{kind}: {n}" + (f", {most} allowed ({why})" if most else ""), n <= most, " ".join(found.get(kind, ())))
    for kind, n, most in fewer(found):
        text = f"{kind}: {n} left, {most} allowed. Lower the number in ALLOWED to {n}, or {most - n} new one(s) pass unseen"
        print(f"NOTE: {text}")
        if os.environ.get("GITHUB_ACTIONS") == "true":      # the lines of a passing check are in a closed group there
            print(f"::warning file=platform/tests/check_code_smells.py::{text}")
    print(f"\n{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
