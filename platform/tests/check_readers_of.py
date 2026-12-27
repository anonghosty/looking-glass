#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""tests/readers_of.py names every test and every made file that reads a changed one.

1. The case it was written for (2026-12-23): a change to .github/workflows/checks.yml names check_sbom.py, which never
   says "checks.yml", and says that the component list is to be made again.
2. A made-up repository in a temporary folder, one test for each way to read a file; words in a comment or a docstring
   are no way; a range of git names the files changed in it, a deleted one too.
3. Of the real tree: a module, a pipeline module and a page script name tests known to read them; every file in its list
   of made files is there, and so is what makes it.
No database, no network. Run: tests/check_readers_of.py   (its own #! line)"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import readers_of as R  # noqa: E402

if not os.path.isdir(os.path.join(R.TOP, ".github", "workflows")):
    print("SKIPPED: not the repository (no .github/workflows beside the platform); a maintainer check, run with LG_SUITE=all")
    sys.exit(77)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


print("1. a workflow and the component list")
real = R.Readers()
FLOW = ".github/workflows/checks.yml"
got = real.of(FLOW)
SBOM = "platform/tests/check_sbom.py"
ok("check_sbom.py is named, through make_sbom.py", got["through"].get(SBOM) == "platform/tools/make_sbom.py", got["through"])
ok("...it does not name the workflow itself: a search for the name misses it", not real.code[SBOM].names("checks.yml"))
ok("the component list is to be made again", "looking-glass-sbom.spdx.json" in [what for what, _ in got["made"]], got["made"])
ok("the tests that name the workflow are named too", {"platform/tests/check_ci_pins.py", "platform/tests/check_stale_files.py"} <= set(got["name"]), got["name"])

print("2. each way to read a file, in a made-up repository")
MADE_UP = {
    "platform/thing.py": "X = 1\n",
    "platform/other.py": "import thing\n",
    "platform/static/js/page.js": "// a page\n",
    "platform/tools/maker.py": "import glob\nF = glob.glob('static/js/*.js')\n",
    "platform/tests/helper.py": "import other\n",
    "platform/tests/check_name.py": "open('thing.py')\n",
    "platform/tests/check_import.py": "from thing import X\n",
    "platform/tests/check_handed.py": "code = 'import os\\nimport thing\\n'\n",
    "platform/tests/check_through.py": "import helper\n",
    "platform/tests/check_folder.py": "import glob\nF = glob.glob('platform/*.py')\n",
    "platform/tests/check_walks.py": "import os\nW = os.walk('.')\nR = rb'\\s*x'\n",
    "platform/tests/check_words.py": '"""It says thing.py and page.js."""\n# thing.py, page.js\nimport json\n',
    "platform/tests/check_parts.py": "F = [f'{n}.js' for n in ('page', 'x')]\n",
    "platform/tests/check_bytes.py": "PAGE = b'<script src=\"/static/js/page.js\\xff\"></script>'\n",
    "platform/tests/check_runs.py": "RUN = ['python3', 'tools/maker.py']\n",
    "database/tests/test_pipe.py": "open('../platform/thing.py')\n",
    "platform/reference/list.json": '{"file": "platform/thing.py"}\n',
}
T = tempfile.mkdtemp(prefix="lg-test-readers-")
try:
    for f, text in MADE_UP.items():
        os.makedirs(os.path.dirname(os.path.join(T, f)), exist_ok=True)
        with open(os.path.join(T, f), "w", encoding="utf-8") as fh:
            fh.write(text)
    small = R.Readers(T)
    ends = lambda d: sorted(os.path.basename(t) for t in d)  # noqa: E731
    got = small.of("platform/thing.py")
    for kind, want in (("name", ["check_name.py", "test_pipe.py"]), ("import", ["check_handed.py", "check_import.py"]), ("folder", ["check_folder.py"]),
                       ("through", ["check_through.py"]), ("may", ["check_walks.py"])):
        ok(f"a module, {kind}: {', '.join(want)}", ends(got[kind]) == want, got[kind])
    ok("...the step on the way is named, and the list that names the module", got["through"] == {"platform/tests/check_through.py": "platform/other.py"}
       and got.get("named") == ["platform/reference/list.json"], got)
    got = small.of("platform/static/js/page.js")
    ok("a page script: in a bytes literal, by its name and ending apart, and through the tool a test starts",
       ends(got["name"]) == ["check_bytes.py", "check_parts.py"]
       and got["through"] == {"platform/tests/check_runs.py": "platform/tools/maker.py"}, got)
    ok("a test that changed is itself to run", "platform/tests/check_words.py" in small.of("platform/tests/check_words.py")["name"])

    git = lambda *a: subprocess.run(["git", "-C", T, "-c", "user.name=t", "-c", "user.email=t@t.invalid", "-c", "commit.gpgsign=false", *a],  # noqa: E731
                                    check=True, capture_output=True, text=True)
    git("init", "-q")
    git("add", ".")
    git("commit", "-q", "-m", "one")
    with open(os.path.join(T, "platform", "thing.py"), "a", encoding="utf-8") as fh:
        fh.write("Y = 2\n")
    os.remove(os.path.join(T, "platform", "other.py"))
    git("commit", "-q", "-a", "-m", "two")
    ok("a range of git: the changed and the deleted file", R.git_changed(T, "HEAD~1..HEAD") == ["platform/other.py", "platform/thing.py"],
       R.git_changed(T, "HEAD~1..HEAD"))

    def refused(top, span):
        """What the tool says when git gives no answer; any other error as its text."""
        try:
            return R.git_changed(top, span)
        except (SystemExit, subprocess.CalledProcessError) as e:
            return e.code if isinstance(e, SystemExit) else repr(e)

    said = refused(T, "HEAD..no-such-commit")
    ok("a range git does not know: one plain line, not an exit of 0", str(said).startswith("readers_of: git could not say what changed in HEAD..no-such-commit: ")
       and "\n" not in said, said)
    linked = os.path.join(T, "linked")
    os.mkdir(linked)
    with open(os.path.join(linked, ".git"), "w", encoding="utf-8") as fh:
        fh.write("gitdir: C:/made-up/.git/worktrees/linked\n")
    said = refused(linked, "HEAD~1..HEAD")
    ok("a worktree made by git on Windows, read here: one plain line that says what to do", said == "readers_of: this worktree was made by git on "
       "Windows, git here cannot read it: name the changed files instead of --git", said)
finally:
    shutil.rmtree(T, ignore_errors=True)

print("3. the real tree")
KNOWN = (("platform/svc_patterns.py", "platform/tests/check_redos_bounds.py"), ("database/shared_files.py", "database/tests/test_shared_files.py"),
         ("platform/static/js/glossary.js", "platform/tests/check_glossary_sync.py"), ("platform/static/js/advisory.js", "platform/tests/check_outside_text_browser.py"))
for changed, test in KNOWN:
    got = real.of(changed)
    ok(f"{changed}: {os.path.basename(test)}", test in got["name"] or test in got["import"], got)
got = real.of("platform/static/css/app.css")["name"]
missed = {f"platform/tests/check_{n}_browser.py" for n in ("bell_motion", "escape_layers", "menu_motion")} - set(got)
ok("app.css: the three browser tests whose page is a bytes literal", not missed, sorted(missed))
there = [w for w, _, _ in R.MADE if " " not in w] + [run.split()[0] for _, _, run in R.MADE if run.startswith("platform/")]
gone = [f for f in there if not os.path.isfile(os.path.join(R.TOP, f))]
ok(f"the {len(there)} made files and their makers are there", len(there) > 15 and not gone, gone)
stale = [p for _, froms, _ in R.MADE for p in froms if not any(R.comes_from(f, p) for f in real.files)]
ok("...and each kind of file they come from", not stale, stale)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
