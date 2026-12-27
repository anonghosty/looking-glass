# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Which tests, and which files made from others, read a changed file: asked before a commit, so none is forgotten (a
change under .github/workflows needs the component list made again, though check_sbom.py never names a workflow). Not a
check itself; it reads files only (and git, for a range).

    python3 tests/readers_of.py FILE...              paths from the top of the repository, e.g. platform/advisory.py
    python3 tests/readers_of.py --git A..B           every file git says changed (A alone: from A to the files as they are)
    python3 tests/readers_of.py --rows ...           only the test files, one per line: a list for LG_ROWS_ONLY

A test of platform/tests or database/tests reads a file when its code (not its comments or docstring)
- names it, or its name and its ending apart ("app" and ".js");
- imports it, also in a line of code it hands to another Python;
- lists its folder with a pattern it fits ("workflows", "*.yml"), or lists that folder whole;
- names or imports a script that does one of these, or that imports one that does, over any number of steps ("through").
A test that lists folders and says no pattern this file fits, or no folder, MAY read it: named last. Rather one test too many than one too few."""
import argparse
import ast
import fnmatch
import os
import re
import subprocess
import sys
from collections import defaultdict

TOP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SKIP = {"node_modules", "__pycache__", "release_root"}
TESTS = ("platform/tests/", "database/tests/")
SUITE = "platform/tests/run_all_checks.sh"           # names every test: no way from one to another
LISTS = re.compile(r"\b(?:os\.walk|listdir|scandir|r?glob|iterdir|ls-files)\b|\$\(find |^\s*find ", re.M)
IMPORTS = re.compile(r"(?:^|[;\n])\s*(?:import\s+([\w., ]+)|from\s+([\w.]+)\s+import\b)")
WORD = re.compile(r"[\w.*?-]+")
# (what is made or kept by hand from others, the files it comes from, what to run)
MADE = (
    ("looking-glass-sbom.spdx.json", (".github/workflows/*.yml", "*/requirements.lock", "*/requirements.txt", "CHANGELOG.md",
                                      "platform/static/fonts/*.woff2", "platform/static/js/vendor/*", "platform/tools/make_sbom.py"),
     "platform/tools/make_sbom.py --out looking-glass-sbom.spdx.json"),
    ("platform/requirements.lock", ("platform/requirements.txt",), "platform/tools/lock_requirements.sh"),
    ("database/requirements.lock", ("database/requirements.txt",), "platform/tools/lock_requirements.sh"),
    ("docs/requirements.lock", ("docs/requirements.txt",), "platform/tools/lock_requirements.sh"),
    ("platform/tools/lock_tools.lock", ("platform/tools/lock_tools.in",), "platform/tools/lock_requirements.sh --tools"),
    ("docs/GLOSSARY.md", ("platform/static/js/glossary.js", "platform/tools/glossary_md.py"), "platform/tools/glossary_md.py"),
    ("docs/media/screens/manifest.json", ("platform/templates/*", "platform/static/js/*", "platform/static/css/*", "docs/media/screens/*.png"),
     "platform/tools/screens_manifest.py --status"),
    ("platform/.env.example", ("platform/*.py",), "platform/tests/check_env_documented.py (settings lists, kept by hand)"),
    ("docs/CONFIGURATION.md", ("platform/*.py",), "platform/tests/check_env_documented.py (settings lists, kept by hand)"),
    ("platform/.release_fingerprints", ("platform/**",), "made with the release"),
    ("database/.release_fingerprints", ("database/**",), "made with the release"),
    ("the guide's other copy, in the maintainer's folders", ("docs/*.md", "README.md", "CHANGELOG.md"), "platform/tests/check_doc_copies_same.py"),
)


def comes_from(path, pattern):
    """Does the path fit one of MADE's patterns: * stays inside one folder, a last ** is everything below."""
    if pattern.endswith("/**"):
        return path.startswith(pattern[:-2])
    return path.count("/") == pattern.count("/") and fnmatch.fnmatch(path, pattern)


def tree(top):
    """Every file under top, by its path from there; hidden folders but .github, and the libraries, left out."""
    out = []
    for folder, dirs, names in os.walk(top):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and (d == ".github" or not d.startswith(".")))
        out += [os.path.relpath(os.path.join(folder, n), top).replace(os.sep, "/") for n in sorted(names)]
    return out


class Code:
    """One script: the words of its strings (or its lines, in a shell script), the modules it imports, whether it lists folders."""
    def __init__(self, path, text):
        self.modules = set()
        if path.endswith(".py"):
            said = "\n".join(self.python(text))
        else:
            said = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        for plain, start in IMPORTS.findall(said):
            self.modules.update(p.split()[0].split(".")[0] for p in (plain or start).split(",") if p.strip())
        self.words = set(WORD.findall(said))
        self.lists = LISTS.search(text) is not None
        self.patterns = {w for w in self.words if "*" in w and w.strip("*")}

    def python(self, text):
        nodes = list(ast.walk(ast.parse(text)))
        docs = {id(n.value) for n in nodes if isinstance(n, ast.Expr)}
        for n in nodes:
            if isinstance(n, ast.Import):
                self.modules.update(a.name.split(".")[0] for a in n.names)
            elif isinstance(n, ast.ImportFrom) and n.module:
                self.modules.update([n.module.split(".")[0]] + [a.name for a in n.names])
            elif isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", "")) in ("import_module", "__import__") and n.args:
                self.modules.add(str(getattr(n.args[0], "value", "")))
            elif isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)) and id(n) not in docs:
                # a page kept as bytes; its stars are a regex or a comment, no pattern for a folder
                yield n.value if isinstance(n.value, str) else n.value.decode("utf-8", "replace").replace("*", " ")

    def names(self, base):
        stem, dot, ending = base.rpartition(".")
        return base in self.words or bool(stem) and stem in self.words and dot + ending in self.words


class Readers:
    def __init__(self, top=TOP):
        self.top, self.files, self.code = top, tree(top), {}
        for f in self.files:
            if f.endswith((".py", ".sh")) or f == "database/bin/shadowserver":
                with open(os.path.join(top, f), encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
                try:
                    self.code[f] = Code(f, text)
                except SyntaxError:                     # a fixture that is broken on purpose
                    self.code[f] = Code("", text)
        self.sides = {(f.split("/")[0], os.path.basename(f)) for f in self.code}

    @staticmethod
    def is_test(f):
        return f.startswith(TESTS) and re.match(r"(?:check|test|verify)_|browser_checks|pdf_pages_check|e2e_test", os.path.basename(f)) is not None

    def how(self, reader, changed):
        """How this script itself reads the file: "name", "import", "folder", "may" or None."""
        c, (folder, base) = self.code[reader], os.path.split(changed)
        stem, ending = os.path.splitext(base)
        if c.names(base):
            return "name"
        # a name both folders have (safe_libraries.py) is the one of the reader's own side
        own = reader.split("/")[0]
        if ending == ".py" and stem in c.modules and (changed.startswith(own + "/") or (own, base) not in self.sides):
            return "import"
        if not c.lists:
            return None
        near = os.path.basename(folder) in c.words or folder == own or not folder
        fits = [p for p in c.patterns if fnmatch.fnmatch(base, p)]
        if near and fits:
            return "folder"
        return "may" if fits or not c.patterns else None

    def of(self, changed):
        """{"name" | "import" | "folder" | "through" | "may": {test: the file it goes through, or ""}, "made": [...], "named": [...]}."""
        out = {k: {} for k in ("name", "import", "folder", "through", "may")}
        reached, seen = [], {changed}
        for r in self.code:
            kind = self.how(r, changed) if r != changed else None
            if kind and self.is_test(r):
                out[kind][r] = ""
            elif kind and kind != "may" and r != SUITE:
                reached.append((r, r))
                seen.add(r)
        if self.is_test(changed):
            out["name"].setdefault(changed, "")          # a test that changed is run itself
        direct = {t for k in ("name", "import", "folder") for t in out[k]}
        while reached:                                  # step by step: the first file on the way is the one named
            step, first = reached.pop(0)
            for r in self.code:
                if r == SUITE or r in seen or r in direct or self.how(r, step) not in (("name", "import") if r.startswith(TESTS) else ("import",)):
                    continue
                seen.add(r)
                if self.is_test(r):
                    out["through"][r] = first
                    out["may"].pop(r, None)
                else:
                    reached.append((r, first))
        out["made"] = [(what, run) for what, froms, run in MADE if what != changed and any(comes_from(changed, p) for p in froms)]
        named = re.compile(r"(?<![\w-])" + re.escape(os.path.basename(changed)) + r"(?![\w-])")
        for f in self.files:
            if f.endswith((".json", ".md", ".yml", ".yaml", ".txt", ".in", ".toml", ".template")) and f != changed and "/static/data/" not in f:
                with open(os.path.join(self.top, f), encoding="utf-8", errors="replace") as fh:
                    if named.search(fh.read()):
                        out.setdefault("named", []).append(f)
        return out


def git_changed(top, span):
    r = subprocess.run(["git", "-C", top, "diff", "--name-only", "--no-renames", *span.split("..")], capture_output=True, text=True)
    if r.returncode:                                   # one line and exit 1; nothing on standard output, so --rows is never half a list
        link = os.path.join(top, ".git")               # a worktree's .git is a file that names its folder
        with open(link if os.path.isfile(link) else os.devnull, encoding="utf-8") as fh:
            windows = re.match(r"gitdir: [A-Za-z]:", fh.read())
        sys.exit("readers_of: " + ("this worktree was made by git on Windows, git here cannot read it: name the changed files instead of --git" if windows
                                   else f"git could not say what changed in {span}: {(r.stderr.strip().splitlines() or [r.returncode])[0]}"))
    return r.stdout.splitlines()


def show(changed, got):
    print(changed)
    by = defaultdict(list)
    for test, first in got["through"].items():
        by[first].append(test)
    for label, tests in (("named in", got["name"]), ("imported by", got["import"]), ("its folder is listed by", got["folder"]),
                         *((f"through {first}", tests) for first, tests in sorted(by.items())), ("may be read by, they list folders", got["may"])):
        if tests:
            print(f"  {label} ({len(tests)}): {' '.join(sorted(tests))}")
    for what, run in got["made"]:
        print(f"  TO MAKE OR LOOK AT AGAIN: {what}: {run}")
    if got.get("named"):
        print(f"  lists and pages that name it: {' '.join(got['named'])}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*")
    ap.add_argument("--git", metavar="A..B")
    ap.add_argument("--rows", action="store_true")
    a = ap.parse_args()
    files = a.files + (git_changed(TOP, a.git) if a.git else [])
    if not files:
        ap.error("no file named, or none changed")
    readers = Readers()
    found = {f: readers.of(f) for f in dict.fromkeys(files)}
    if a.rows:
        print("\n".join(sorted({os.path.basename(t) for got in found.values() for k in ("name", "import", "folder", "through", "may") for t in got[k]})))
        return
    for f, got in found.items():
        show(f, got)


if __name__ == "__main__":
    sys.exit(main())
