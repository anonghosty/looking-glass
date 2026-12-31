#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline's rows in tests/run_all_checks.sh hand the pipeline's tests this platform's folder:
the pipeline's tests find the platform with LG_PLATFORM_DIR first (test_report_names.platform_dir), and the pipeline's
certificate check with PLATFORM_DIR (shared_files.platform_code), so a pipeline that is not beside the
platform (the release checklist's held run) is still tested against this platform. Read from the suite's text:
- every line that starts the pipeline's tests (cd '$DBDIR', in any form) is a row this check understands; the
  row line's if-condition and else (outside the row's command) start no pipeline test and name neither variable
- one line sets LG_PLATFORM_DIR: the first line after the suite's cd into the platform folder, above every row
- PLATFORM_DIR is named on the certificate row only (the pipeline's worker_settings.find_platform_data reads it and
  would hand a test the platform's real data folder)
Then the suite's own row runner (its row filter, run_row and run(), cut from the suite as written) runs every pipeline
row's command after that line, from a platform folder in a temporary folder, with a stand-in .venv/bin/python that
notes what it was given, with and without flock(1)'s path (no flock(1): NOT RUN, exit 77; under LG_NO_SKIP=1 a failure); a
row's name and a trailing comment are not read as code; the suite itself never runs:
- every pipeline row gets LG_PLATFORM_DIR = the platform folder (also when a different value was set before)
- the certificate row also gets PLATFORM_DIR = the platform folder; no other row gets PLATFORM_DIR
- the same with a platform folder whose name holds a space and a single quote
- every pipeline row's keyboard input is empty, whatever the suite itself was started with
Run: .venv/bin/python tests/check_runner_platform_dir.py [another run_all_checks.sh to test]"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SUITE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "run_all_checks.sh")
checks, fails, not_run = 0, [], []
READ_PLATFORM = ("test_report_names.py", "test_quarterly_purge.py", "test_throwaway_target.py", "test_shared_files.py",
                 "test_reserved_names.py", "test_mongo_key_pin.py", "test_mongo_tls_pipeline.py", "test_special_copies.py")
TLS = "test_mongo_tls_pipeline.py"
# a row: [if ...; then] run "name" ... bash -c "cd '$DBDIR' && ... tests/test_x.py ..." [; else ...] [; fi] [# comment];
# the command ends at the bash -c argument's closing quote
ROW = re.compile(r"""^\s*(?:if .*?; then\s+)?(run\s.*?bash -c "cd '\$DBDIR' && (?:[^"\\]|\\.)*?"""
                 r"""tests/(test_[A-Za-z0-9_]+\.py)(?:[^"\\]|\\.)*")\s*(?:;\s*else\s.*?)?(?:;\s*fi)?\s*(?:#.*)?$""")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def code(ln):
    return bool(ln.strip()) and not ln.lstrip().startswith("#")


def bare(ln):
    """The line's code: a run row's name emptied, a trailing comment (a # after a space, outside quotes) cut. As bash
    reads it: a backslash escapes the next character except inside '...'; $'...' is a quote of its own; a quote is
    closed by its own kind."""
    ln = re.sub(r'^(\s*(?:if .*?; then\s+|else\s+)?run\s+)"(?:[^"\\]|\\.)*"', r'\1""', ln)
    q, k = None, 0
    while k < len(ln):
        ch = ln[k]
        if ch == "\\" and q != "'":
            k += 2
            continue
        if q:
            q = None if ch == q[-1] else q
        elif ch == "'" and k and ln[k - 1] == "$":
            q = "$'"
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (k == 0 or ln[k - 1].isspace()):
            return ln[:k]
        k += 1
    return ln


lines = open(SUITE, encoding="utf-8").read().split("\n")
rows = []          # (line number, the row's test file, the row's run command without "if ...; then" and "; fi")
outside = []       # row lines whose if-condition or else starts a pipeline test or names either variable
starts = [n for n, ln in enumerate(lines) if code(ln) and "cd '$DBDIR'" in ln]
for n in starts:
    m = ROW.match(lines[n])
    if m:
        rows.append((n, m.group(2), m.group(1)))
        rest = re.sub(r'\brun\s+"(?:[^"\\]|\\.)*"', 'run ""', lines[n][:m.start(1)] + lines[n][m.end(1):])
        if "cd '$DBDIR'" in rest or "PLATFORM_DIR" in bare(rest):
            outside.append(n + 1)
found = {f for _n, f, _c in rows}
ok(f"{len(rows)} pipeline rows in the suite, the {len(READ_PLATFORM)} that read the platform among them",
   len(rows) > 0 and found >= set(READ_PLATFORM), ", ".join(sorted(set(READ_PLATFORM) - found)) or SUITE)
odd = [n + 1 for n in starts if n not in {r[0] for r in rows}]
ok(f"every line that starts the pipeline's tests (cd '$DBDIR', {len(starts)}) is a row read here", not odd,
   "lines " + ", ".join(map(str, odd)))
ok("a row line's if-condition and else run no pipeline test and name neither variable", not outside,
   "lines " + ", ".join(map(str, outside)))
i = next((n for n, ln in enumerate(lines) if ln.startswith("list_of() {")), None)
j = next((n for n, ln in enumerate(lines) if ln.startswith("# The checks leave no trace")), None)
FILTER = "\n".join(lines[i:j]) if i is not None and j is not None and j > i else ""
ok("the suite's row runner (list_of ... run_row() ... run()) is where this check expects it",
   "\nrun_row() {" in FILTER and "\nrun() {" in FILTER, SUITE)
cd_at = next((n for n, ln in enumerate(lines) if ln.startswith('cd "$(dirname "$0")/..')), None)
first_code = next((n for n in range(cd_at + 1, len(lines)) if code(lines[n])), None) if cd_at is not None else None
row_at = {r[0] for r in rows}
set_at = [n for n, ln in enumerate(lines) if code(ln) and "LG_PLATFORM_DIR" in bare(ln) and n not in row_at]
ok("one line sets LG_PLATFORM_DIR: the first line after the suite's cd into the platform folder, above every row",
   first_code is not None and set_at == [first_code] and rows and first_code < min(row_at),
   f"cd at {cd_at and cd_at + 1}, set at {[n + 1 for n in set_at]}, first row at {rows and min(row_at) + 1}")
tls_at = {n for n, f, _c in rows if f == TLS}
pd_at = [n + 1 for n, ln in enumerate(lines) if code(ln) and re.search(r"(^|[^A-Za-z0-9_])PLATFORM_DIR\b", bare(ln))
         and n not in tls_at]
ok("PLATFORM_DIR is named on the certificate row only", not pd_at, "lines " + ", ".join(map(str, pd_at)))
if not (rows and FILTER):
    print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
    sys.exit(1)

TMP = tempfile.mkdtemp(prefix="lg-runner-platform-dir-")
try:
    pipe, notes = os.path.join(TMP, "database"), os.path.join(TMP, "notes")
    os.makedirs(os.path.join(pipe, ".venv", "bin")), os.makedirs(os.path.join(pipe, "tests"))
    stub = os.path.join(pipe, ".venv", "bin", "python")
    with open(stub, "w") as fh:     # the row's output is kept by run(): the stand-in notes into a file instead
        fh.write('#!/bin/sh\nprintf "%s LG=%s|PD=%s|IN=%s\\n" "$(basename "$1")" "${LG_PLATFORM_DIR-unset}" '
                 '"${PLATFORM_DIR-unset}" "$(head -n 1)" >> "$LG_NOTES"\n')
    os.chmod(stub, 0o755)
    base_env = {k: v for k, v in os.environ.items() if k not in ("LG_PLATFORM_DIR", "PLATFORM_DIR", "LG_ROW_LOCKED",
                                                                 "LG_ROWS_ONLY", "LG_ROWS_ELSEWHERE", "LG_SCREENSHOTS_AT_END")}
    base_env.update(LG_NOTES=notes, LG_ROW_LOCK=os.path.join(TMP, "rows.lock"))
    modes = (0, 1) if shutil.which("flock") else (0,)
    if len(modes) == 1:     # never left out in silence: counted (exit 77), a failure where nothing may be skipped
        not_run.append("the flock path (flock(1) is not installed)")
        print("  NOT RUN: the flock path (flock(1) is not installed)", flush=True)
        if os.environ.get("LG_NO_SKIP") == "1":
            ok("the flock path is checked (flock(1) installed)", False, "LG_NO_SKIP=1")
    for name, extra in (("my plat", {"LG_PLATFORM_DIR": "/nonexistent/an-earlier-value"}), ("it's plat", {})):
        plat = os.path.join(TMP, name)
        os.makedirs(plat)
        open(os.path.join(plat, "app.py"), "w").close()
        want = os.path.realpath(plat)
        for flock in modes:
            h = os.path.join(TMP, "harness.sh")
            with open(h, "w") as fh:
                fh.write(f"PY={stub}\npass=0; fail=0; skip=0; failed=(); skipped=(); LG_SUITE=all; MAINT=nothing-here.py\n"
                         "DB_UP=1\n" + FILTER + f"\nHAS_FLOCK={flock}\n" + "".join(lines[n] + "\n" for n in set_at) + "DBDIR=../database\n"
                         + "\n".join(c for _n, _f, c in rows) + "\n")
            if os.path.exists(notes):
                os.remove(notes)
            r = subprocess.run(["bash", h], cwd=plat, env=dict(base_env, **extra), capture_output=True, text=True,
                               timeout=300, input="typed\n" * len(rows))
            got = {}
            for ln in (open(notes).read().splitlines() if os.path.exists(notes) else []):
                m = re.match(r"(\S+) LG=(.*)\|PD=(.*)\|IN=(.*)$", ln)
                if m:
                    got[m.group(1)] = m.groups()[1:]
            wrong_lg, wrong_pd = [], []
            for _n, f, _c in rows:
                lg, pd, _typed = got.get(f, (None, None, None))
                if lg is None:
                    wrong_lg.append(f"{f}: not run")
                    continue
                if lg == "unset" or os.path.realpath(lg) != want:
                    wrong_lg.append(f"{f}: {lg}")
                if (pd == "unset" or os.path.realpath(pd) != want) if f == TLS else pd != "unset":
                    wrong_pd.append(f"{f}: {pd}")
            say = (f" (platform folder {name!r}" + (", an earlier LG_PLATFORM_DIR set" if extra else "")
                   + (", the flock path" if flock else ", without flock") + ")")
            ok("every pipeline row gets LG_PLATFORM_DIR = the platform folder" + say, not wrong_lg,
               "; ".join(wrong_lg)[:600] + (" | " + r.stderr.strip()[-200:] if r.stderr.strip() else ""))
            ok("PLATFORM_DIR = the platform folder on the certificate row only" + say, not wrong_pd,
               "; ".join(wrong_pd)[:600])
            ok("every pipeline row has an empty keyboard input" + say, bool(got) and not any(x[2] for x in got.values()),
               ", ".join(f for f, x in got.items() if x[2])[:600])
finally:
    shutil.rmtree(TMP, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else "")
      + (f"; NOT RUN: {'; '.join(not_run)}" if not_run else ""))
sys.exit(1 if fails else 77 if not_run else 0)
