#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The GitHub checks (.github/workflows) stay hardened (review follow-up item 7, 2026-11-15): every action pinned to a
full commit, the MongoDB image pinned by digest with a password made in the run (none stored), a database job whose
skips count as failures, and pip-audit pinned and run every week. Reads the workflow files beside platform/ (a release) or in
tools/release_root/ (the development tree). One row checks the workflows' test loops: every name a loop runs is a test
file of the step's working directory (the pipeline's tests/ for working-directory: database). Without the pipeline
beside the platform (database/ or shadowserver/), its loop names cannot be checked: the run then exits 77 (skipped,
never a pass). Run: .venv/bin/python -B tests/check_ci_pins.py
--exceptions FILE: ends after saying whether each exception is still needed, by pip-audit's JSON report (dependencies.yml)."""
import datetime
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""))


wf_dir = next((d for d in (os.path.join(HERE, "..", ".github", "workflows"), os.path.join(HERE, "tools", "release_root", ".github", "workflows"))
               if os.path.isdir(d)), None)
if not wf_dir:
    print("no .github/workflows here: skipped"); sys.exit(77)
files = sorted(glob.glob(os.path.join(wf_dir, "*.yml")))
src = {os.path.basename(f): open(f, encoding="utf-8").read() for f in files}
ok("the checks workflow is there", "checks.yml" in src)
# the workflow must be valid YAML, or GitHub runs none of its jobs (2026-11-21: "--only-binary=:all: -r" unquoted after
# run: made ": " a mapping and the whole workflow failed to start). An unquoted value may not hold ": " (nor " #",
# which starts a comment); a full parse too where PyYAML is installed (the platform's own libraries do not include it)
bad_yaml = []
for f, s in src.items():
    for n, line in enumerate(s.splitlines(), 1):
        m = re.match(r"^\s*(?:-\s+)?[\w.-]+:\s+(\S.*)$", line)
        if m and not line.lstrip().startswith("#") and m.group(1)[0] not in "'\"|>{[&*!":
            val = m.group(1).split(" #", 1)[0]
            if ": " in val or val.endswith(":"):
                bad_yaml.append(f"{f}:{n}")
try:
    import yaml  # noqa: E402
    for f in files:
        try:
            yaml.safe_load(open(f, encoding="utf-8"))
        except yaml.YAMLError as e:
            bad_yaml.append(f"{os.path.basename(f)}: {str(e).splitlines()[0]}")
except ImportError:
    pass
ok("every workflow is valid YAML (no unquoted value holds ': ')", not bad_yaml, "; ".join(bad_yaml))
uses = [(f, u) for f, s in src.items() for u in re.findall(r"uses:\s*([^\s#]+)", s)]
loose = [f"{f}: {u}" for f, u in uses if not re.fullmatch(r"[\w.-]+/[\w.-]+(/[\w./-]+)?@[0-9a-f]{40}", u)]
ok("every action is pinned to a full commit (a moved tag cannot run new code)", uses and not loose, "; ".join(loose))
# Dependabot renews a comment only when it ends with the version, and make_sbom.py reads the version only when it stands alone
unclear = [f"{f}: {ln.strip()}" for f, s in src.items() for ln in s.splitlines()
           if re.match(r"\s*(?:- )?uses:", ln) and not re.search(r"\s# v\d+(\.\d+)*$", ln)]
ok("every pin's comment is its version and nothing else (Dependabot and the component list read it)", not unclear, "; ".join(unclear))
s = src.get("checks.yml", "")
a = src.get("dependencies.yml", "")
ok("MongoDB runs pinned by its image digest", re.search(r"mongo@sha256:[0-9a-f]{64}", s) is not None)
ok("its administrator password is made in the run and masked (none stored)", "openssl rand" in s and "::add-mask::" in s
   and not re.search(r"MONGO_INITDB_ROOT_PASSWORD=(?!\"\$PW\")\S+", s))
ok("the database checks treat a skip as a failure", "if ! python tests/$t.py" in s and "test_new_collections" in s)
ok("libraries are checked for known vulnerabilities, with a pinned pip-audit, on the exact versions installed (the locks)",
   re.search(r"pip-audit==\d+\.\d+\.\d+", a) is not None
   and "pip-audit --require-hashes --disable-pip -r platform/requirements.lock -r database/requirements.lock" in a)
AUDIT = r"^\s*pip-audit --require-hashes --disable-pip -r platform/requirements\.lock -r database/requirements\.lock -r docs/requirements\.lock"
osv = re.search(AUDIT + r" -s osv( |$)", a, re.M) is not None
ok("…asked of both lists: PyPI's (no -s) and OSV's (-s osv), which also lists known-malicious packages (2026-12-21)",
   osv and re.search(AUDIT + r"(?!.* (-s|--vulnerability-service)\b)", a, re.M) is not None)

# a known vulnerability is passed over only by its id, in both calls, with a VEX statement, for the locked version it was
# decided for and until a date (docs/SECURITY.md, "Dependency policy"): {id: (library, locked version, last day)}
EXCEPTED = {"CVE-2026-137940": ("pillow", "13.0.0", "2027-01-21")}


def not_needed(report):
    """[why] for each exception that pip-audit's JSON report, made without any exception, no longer supports."""
    seen = {}
    for lib in report["dependencies"]:
        for v in lib.get("vulns", []):
            for name in [v["id"], *v.get("aliases", [])]:
                seen.setdefault(name, []).extend(v["fix_versions"])
    return [f"{x}: fixed in {', '.join(seen[x])}: update {EXCEPTED[x][0]}, then remove the exception" if seen.get(x) else
            f"{x}: no longer listed: read why, then remove the exception" for x in EXCEPTED if not seen.get(x) == []]


if sys.argv[1:2] == ["--exceptions"]:
    with open(sys.argv[2], encoding="utf-8") as fh:
        over = not_needed(json.load(fh))
    print("\n".join(over) or f"still needed: {', '.join(EXCEPTED)}")
    sys.exit(1 if over else 0)

# the last day counts for the maintainer and on GitHub; an installation's own run does not fail because time passed
DATED = bool(os.environ.get("GITHUB_ACTIONS")) or os.path.isfile(os.path.join(HERE, "tools", "make_release.py"))


def exception_problems(workflow, lock, vex, today):
    bad, calls = [], [ln for ln in workflow.splitlines() if re.match(r"\s*pip-audit ", ln)]
    for ln in calls:
        if sorted(re.findall(r"--ignore-vuln[ =](\S+)", ln)) != sorted(EXCEPTED):
            bad.append(f"passed over: not exactly {', '.join(EXCEPTED)}: {ln.strip()[-70:]}")
    if workflow.count("--ignore-vuln") != len(calls) * len(EXCEPTED):
        bad.append("--ignore-vuln outside the pip-audit calls")
    for vid, (lib, version, last) in EXCEPTED.items():
        if not re.search(rf"^{re.escape(lib)}=={re.escape(version)}(?=[\s;\\]|$)", lock, re.M):
            bad.append(f"{vid}: the lock no longer has {lib} {version}: remove the exception")
        if today > last:
            bad.append(f"{vid}: passed over since before {last}: decide again")
        if f'"{vid}"' not in vex:
            bad.append(f"{vid}: no VEX statement")
    return bad


def read(path):
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read()


lock = read(os.path.join(HERE, "requirements.lock"))
vex = read(os.path.join(wf_dir, "..", "vex", "looking-glass.openvex.json"))
bad = exception_problems(a, lock, vex, datetime.date.today().isoformat() if DATED else "")
ok("a known vulnerability is passed over only as recorded: this id, this locked version, a VEX statement, until its date", not bad, "; ".join(bad))
C, V = "  pip-audit -r a.lock --ignore-vuln CVE-2026-137940\n", '"CVE-2026-137940"'
ok("planted: a good exception passes; another id, none, one elsewhere, a new version, a day too late and no statement are each found",
   not exception_problems(C + C, "pillow==13.0.0 \\\n", V, "2027-01-21")
   and all(len(exception_problems(*p)) == 1 for p in (
       (C + C.replace("137940", "1") , "pillow==13.0.0", V, "2027-01-21"), (C + "  pip-audit -r a.lock\n" + "# --ignore-vuln", "pillow==13.0.0", V, "2027-01-21"),
       (C + "x --ignore-vuln CVE-1\n", "pillow==13.0.0", V, "2027-01-21"), (C, "pillow==13.0.1", V, "2027-01-21"),
       (C, "pillow==13.0.0", V, "2027-01-22"), (C, "pillow==13.0.0", "", "2027-01-21"))))


def report(name, fixed, aliases=()):
    return {"dependencies": [{"name": "x", "skip_reason": "y"}, {"name": "pillow", "version": "13.0.0", "vulns": [
        {"id": name, "fix_versions": fixed, "aliases": list(aliases)}]}]}


ok("planted: an exception stays while its notice is open, also under another name; a fixed version or no notice ends it",
   not not_needed(report("CVE-2026-137940", [])) and not not_needed(report("GHSA-x", [], ["CVE-2026-137940"]))
   and "fixed in 13.0.1" in not_needed(report("GHSA-x", ["13.0.1"], ["CVE-2026-137940"]))[0]
   and "no longer listed" in not_needed(report("CVE-1", []))[0])


def weekly_problems(text):
    """Why the vulnerability check does not run by itself every week ([] when it does)."""
    bad = []
    if not re.search(r"^on:\n(?:  .*\n)*?  schedule:\n    - cron: \"(?!0 )[1-5]?\d \d{1,2} \* \* [0-6]\"", text, re.M):
        bad.append("no weekly time, or one on the hour")
    if not re.search(r"^  push:$", text, re.M) or not re.search(r"^  pull_request:$", text, re.M):
        bad.append("not on every push and pull request")
    job = re.search(r"^  dependencies:\n(?:(?:    .*)?\n)*", text, re.M)
    if not job or len(re.findall(r"^          pip-audit ", job.group(0), re.M)) != 2:
        bad.append("the job dependencies does not run both pip-audit calls")
    elif re.search(r"^    (if|continue-on-error):", job.group(0), re.M):
        bad.append("the job is skipped or its failure is passed over")
    if "check_ci_pins.py --exceptions" not in text:
        bad.append("the exceptions are not looked at")
    return bad


bad = weekly_problems(a)
ok("the vulnerability check runs once a week by itself, the same job as on a pull request (2026-12-23)", not bad, "; ".join(bad))
ok("planted: no timetable, a time on the hour, a skipped job, a lost call and a lost look at the exceptions are each found",
   all(p != a and len(weekly_problems(p)) == 1 for p in (
       re.sub(r"  schedule:\n.*\n", "", a), a.replace('"41 6', '"0 6'), a.replace("  dependencies:\n", "  dependencies:\n    if: false\n"),
       a.replace("          pip-audit --", "          true --", 1), a.replace("--exceptions", "--help"))))

# .github/security-insights.yml (2026-12-21): the faults its first version had, which the schema 2.2.0 refuses. The full
# check is the schema's own: cue vet -c -d '#SecurityInsights' schema.cue security-insights.yml (before each change)
TOOL_TYPES = {"fuzzing", "container", "secret", "SCA", "SAST", "other"}


def insights_problems(text):
    bad, part = [], ""
    for n, line in enumerate(text.splitlines(), 1):
        part = (re.match(r"^  ([\w-]+):", line) or [part, part])[1]
        m = re.match(r"^\s*(?:- )?([\w-]+):\s*(.*?)\s*$", line)
        if not m:
            continue
        k, v = m.groups()
        if v in ("''", '""', "[]", "{}", "null", "~") and k not in ("predicate-uri", "results"):   # both required, may be empty
            bad.append(f"{n}: {k} is empty")
        if k == "type" and v not in TOOL_TYPES:
            bad.append(f"{n}: type {v}")
        if (k == "date" or k.startswith("last-")) and not re.fullmatch(r"'20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])'", v):
            bad.append(f"{n}: {k} {v} is not 'YYYY-MM-DD'")
        if k == "security-policy" and part == "vulnerability-reporting":
            bad.append(f"{n}: security-policy is not a field of vulnerability-reporting (policy is)")
    return bad


PLANTED = ["comment: ''", "type: Linter (static analysis)", "date: '10/12/2026'", "  vulnerability-reporting:\n    security-policy: https://example.org/"]
ok("the insights reader names each planted fault, and none in a good text", all(len(insights_problems(p)) == 1 for p in PLANTED)
   and not insights_problems("- type: SAST\n  results: {}\n  predicate-uri: ''\n  date: '2026-12-21'\n"
                                  "  documentation:\n    security-policy: https://example.org/\n"))
ins_path = os.path.join(wf_dir, "..", "security-insights.yml")
ins = open(ins_path, encoding="utf-8").read() if os.path.isfile(ins_path) else ""
ok("security-insights.yml is there, with no such fault", ins and not insights_problems(ins), "; ".join(insights_problems(ins)))
ok("…and its claim that pip-audit asks OSV is true of the workflow", "OSV" not in ins or osv)
ok("the workflow token stays read-only", all(re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", w, re.M) for w in (s, a)))

# every name in each test loop (any `for t in`, or a loop whose body runs tests/$v.py; see loops()) of a workflow, lines
# joined at a trailing "\", is a test file of the step's working directory: platform -> tests/<name>.py here;
# database -> the pipeline's tests/<name>.py beside the platform
# (two names once joined by a lost space, check_account_alertscheck_account_setup, ran nothing)
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass
PIPE = next((d for d in (os.path.join(HERE, "..", n, "tests") for n in ("database", "shadowserver")) if os.path.isdir(d)), "")


def loops(text):
    """[(working directory, line, [names])]: each test loop of a workflow. A test loop is every "for t in ...; do", and
    a loop with any other variable ("for test in ...") whose body (up to its "done") runs tests/$test.py,
    tests/${test}.py, or either one quoted (tests/"$test".py). Other loops ("for i in $(seq ...)",
    "for c in $(git rev-list ...)") name no test files."""
    out, wd, lines, i = [], "", text.splitlines(), 0
    while i < len(lines):
        ln, n = lines[i], i + 1
        if re.match(r"\s*- name:", ln):
            wd = ""
        m = re.match(r"\s*working-directory:\s*(\S+)", ln)
        wd = m.group(1) if m else wd
        m = re.match(r"\s*for (\w+) in ", ln)
        if m:
            var = m.group(1)
            while ln.rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
                ln = ln.rstrip()[:-1] + " " + lines[i]
            head, _, rest = ln.split(" in ", 1)[1].partition(";")
            body = [rest]
            for b in ([] if re.search(r"\bdone\b", rest) else lines[i + 1:]):
                if re.match(r"\s*- name:", b):
                    break
                body.append(b)
                if re.match(r"\s*done\b", b):
                    break
            runs = re.search(r'tests/"?\$(?:' + var + r"\b|\{" + var + r'\})"?\.py', "\n".join(body))
            if var == "t" or runs:
                out.append((wd, n, head.split()))
        i += 1
    return out


# planted: the loop reader must see loops whose variable is not t (braced, bare and quoted), keep each step's working
# directory, and leave other loops alone
PLANT = ("      - name: planted\n        working-directory: platform\n        run: |\n"
         "          for i in $(seq 1 3); do sleep 1; done\n"
         "          for test in check_a \\\n                      check_b; do\n"
         "            python tests/${test}.py\n          done\n"
         "          for y in check_d; do python tests/$y.py; done\n"
         "      - name: planted pipeline\n        working-directory: database\n        run: |\n"
         '          for x in check_c; do python tests/"$x".py; done\n')
ok("the loop reader sees loops whose variable is not t, and only test loops (planted)",
   loops(PLANT) == [("platform", 5, ["check_a", "check_b"]), ("platform", 9, ["check_d"]),
                    ("database", 13, ["check_c"])], loops(PLANT))


missing, named, pipe_names = [], 0, 0
for f, text in src.items():
    for wd, n, names in loops(text):
        for t in names:
            named += 1
            if wd == "platform":
                where = os.path.join(HERE, "tests", t + ".py")
            elif wd == "database":
                pipe_names += 1
                if not PIPE:
                    continue
                where = os.path.join(PIPE, t + ".py")
            else:
                missing.append(f"{f}:{n} {t} (working directory {wd or 'none'})")
                continue
            if not os.path.isfile(where):
                missing.append(f"{f}:{n} {t}")
ok(f"every name in the workflows' test loops is a test file ({named} names)", named > 0 and not missing, missing)
if pipe_names and not PIPE:
    print(f"  (the pipeline is not beside the platform: its {pipe_names} loop names are not run here against its tests)")
    NOT_HERE.append(f"the pipeline loops' {pipe_names} names (no database/ or shadowserver/ beside the platform)")

ran, cut = set(), set(re.findall(r'if \[ "\$t" = (\w+) \]; then echo "cut-off', s))
for _, _, names in loops(s):
    ran |= set(names[:next((i for i, t in enumerate(names) if t in cut), len(names))])
want = {"check_screenshots", "check_visitors", "check_visitor_memory", "check_door", "check_every_test_listed"}
ok("GitHub runs the screenshots' check, the visitors' two, the door's and the list's own: none stands behind the cut-off",
   len(cut) == 1 and want <= ran and not cut & ran, sorted(want - ran) or sorted(cut))
both = re.search(r"^  unit:\n(?:(?:    .*)?\n)*", s, re.M)
ok("the unit job runs on Python 3.12 (still named unit) and on 3.13, and one failing never stops the other", both is not None
   and 'python: ["3.12", "3.13"]' in both[0] and "python-version: ${{ matrix.python }}" in both[0] and "fail-fast: false" in both[0]
   and "matrix.python == '3.12' && 'unit' ||" in both[0] and "continue-on-error" not in both[0])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
