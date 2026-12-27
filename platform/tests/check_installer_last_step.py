#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer's last step checks the installation without the test suite, which runs on a test system with
made-up data, never on a live server. install.sh's own checks block is run in a temporary folder with stand-ins for
every command it calls (each stand-in writes down that it ran; nothing real is installed or checked):
- it never runs tests/run_all_checks.sh or tests/run_admin_db_tests.sh, also with an answers file and environment
  variables that ask for them (every key of the planted answers file is set as a variable as well, the worst case);
- it runs the pipeline's own check (database/check.sh) and the platform's environment check (tools/envcheck.sh), and a
  finding envcheck.sh names (it prints them and exits 0) is a FAIL;
- it runs the integrity side by name: deploy/verify_install.py against the release's file list and the start check
  (--links-only, the service's ExecCondition) for each part; the release signature (--fetch) in a git checkout, else
  it says NOT RUN; a signature that could not be checked (exit 2) is NOT CHECKED with its reason, a bad one (exit 3)
  or a difference (exit 1) a FAIL; the code check is named as the service's own (LATER), never as passed;
- the security self-test runs with LG_LIVE_RETEST=1 (it refuses without it: it writes to the service it tests);
- a failed check is listed as FAIL; the closing words say where the full suite runs.
Also read: where install.sh takes ROOT, PF_DIR and DB_DIR from (its own location, never an answer or the environment),
and every line of its code that names either suite. Offline; writes only a temporary folder.
Run: python3 tests/check_installer_last_step.py [path/to/install.sh]"""
import ast
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import types
from datetime import datetime, timedelta
from unittest import mock

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(PLAT), "install.sh")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


src = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
ok("install.sh is here to read", bool(src), path)
lines = src.splitlines()


def block(start_rx, end_rx):
    """The lines from the first matching start_rx to the first end_rx after it (included)."""
    i = next((k for k, ln in enumerate(lines) if re.search(start_rx, ln)), None)
    if i is None:
        return ""
    j = next((k for k in range(i + 1, len(lines)) if re.search(end_rx, lines[k])), None)
    return "\n".join(lines[i:(j + 1 if j is not None else len(lines))])


checks_block = block(r"^# ---- checks", r'^gauge 100 "Done\."')
answers_block = block(r"^# answers file: KEY=value", r"^fi$")
ok("the checks block and the answers reader are found in install.sh", bool(checks_block) and bool(answers_block))

print("Where the folders come from, and every line that names a suite")
ok("ROOT, PF_DIR and DB_DIR come from install.sh's own location, set once",
   re.search(r'^ROOT="\$\(cd "\$\(dirname "\$\(readlink -f "\$0"\)"\)" && pwd\)"$', src, re.M) is not None
   and re.search(r'^DB_DIR="\$ROOT/database"$', src, re.M) is not None and re.search(r'^PF_DIR="\$ROOT/platform"$', src, re.M) is not None
   and len(re.findall(r"^\s*(?:ROOT|PF_DIR|DB_DIR)=", src, re.M)) == 3)
ok("the answers file is read literally into ANS[] (never executed or sourced)",
   'ANS["$k"]="$v"' in answers_block and not re.search(r"(?:^|\s)(?:source|\.)\s+\"?\$ANSWERS", src, re.M))
code = [(n + 1, ln) for n, ln in enumerate(lines) if not ln.lstrip().startswith("#")]
named = [(n, ln.strip()) for n, ln in code if re.search(r"run_all_checks|run_admin_db_tests", ln)]
runs = [(n, ln) for n, ln in named if re.search(r"(?:bash|sh|&&|;|\$\(|exec|^)\s*(?:\S*/)?tests/(?:run_all_checks|run_admin_db_tests)\.sh", ln)
        or re.search(r"\bcheck\s+\"", ln)]
print(f"  lines of code naming a suite: {[n for n, _ in named] or 'none'}")
ok("no line of install.sh's code runs either suite", not runs, runs)

# ---- the checks block, run with stand-ins
STUB = """#!/bin/sh
echo "$(pwd) $0 $*" >> "$LG_STUB_LOG"
{body}
"""


def put(root, rel, body="exit 0"):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(STUB.format(body=body))
    os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)


def run_block(env_finding=False, fetch_rc=None):
    tmp = tempfile.mkdtemp(prefix="lg-installer-last-")
    try:
        root = os.path.join(tmp, "lg")
        logf = os.path.join(tmp, "ran.log"); open(logf, "w").close()
        for suite in ("platform/tests/run_all_checks.sh", "platform/tests/run_admin_db_tests.sh",
                      "database/tests/run_all_checks.sh"):
            put(root, suite, 'touch "$LG_SUITE_MARK"; exit 0')
        put(root, "database/check.sh")
        put(root, "platform/tools/envcheck.sh",
            'echo "venv: ok"; echo "MongoDB 127.0.0.1:1: ' + ("NOT reachable" if env_finding else "reachable") + '"; exit 0')
        put(root, "platform/security_testing/security_retest.py",
            'echo "retest LG_LIVE_RETEST=${LG_LIVE_RETEST:-unset}" >> "$LG_STUB_LOG"; exit 0')
        put(root, "platform/.venv/bin/python")
        put(root, "platform/deploy/verify_install.py")
        # python3 -I ... verify_install.py: the stand-in; fetch_rc: a git checkout, where --fetch ends with that code
        said = 'echo "  Not checked: made-up reason." >> "$LG_STUB_INSTALL_LOG"; ' if fetch_rc == 2 else ""
        put(root, "bin/python3", f'case "$*" in *--fetch*) {said}exit {fetch_rc or 0};; esac; exit 0')
        put(root, "bin/git", "exit 1" if fetch_rc is None else "exit 0")
        answers = os.path.join(tmp, "answers")
        with open(answers, "w") as fh:
            fh.write("RUN_CHECKS=yes\nRUN_ALL_CHECKS=yes\nLG_SUITE=all\nCHECKS=tests/run_all_checks.sh\n"
                     "SUITE=tests/run_admin_db_tests.sh\nRUN_SUITE=1\nTESTS=run_all_checks.sh\n")
        mark = os.path.join(tmp, "SUITE_RAN")
        inst_log = os.path.join(tmp, "install.log"); open(inst_log, "w").close()
        script = f"""set -Eeuo pipefail
LOG={inst_log!r}
ROOT={root!r}; DB_DIR="$ROOT/database"; PF_DIR="$ROOT/platform"; LG_PYX=pycache_prefix=/dev/null/x
WANT_DB=1; WANT_PF=1; RUN_CHECKS=yes; NAMES_LOOKUP=no; PF_WARN=""; ANSWERS={answers!r}
log() {{ :; }}; gauge() {{ :; }}; bg_wait() {{ "$@" >/dev/null 2>&1; }}
{answers_block}
# the worst case: every answer key set as a variable too (the installer itself never does this)
for k in "${{!ANS[@]}}"; do case "$k" in ROOT|PF_DIR|DB_DIR) ;; *) printf -v "$k" '%s' "${{ANS[$k]}}"; export "$k";; esac; done
{checks_block}
printf 'RESULT %s\\n' "${{RESULTS[@]}}"
"""
        env = dict(os.environ, PATH=os.path.join(root, "bin") + ":" + os.environ.get("PATH", ""), LG_STUB_LOG=logf, LG_STUB_INSTALL_LOG=inst_log,
                   LG_SUITE_MARK=mark, LG_SUITE="all", RUN_ALL_CHECKS="1", LG_RUN_SUITE="1", RUN_SUITE="1",
                   INSTALL_RUN_SUITE="1", LG_TEST_SYSTEM="1", CHECKS="tests/run_all_checks.sh")
        env.pop("LG_LIVE_RETEST", None)                   # only the installer's own call may set it
        p = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=60)
        ran = open(logf).read()
        results = [ln[7:] for ln in p.stdout.splitlines() if ln.startswith("RESULT ")]
        return p.returncode, os.path.exists(mark), ran, results, p.stderr[-400:]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


print("install.sh's checks block, with an answers file and environment variables that ask for the suite")
rc, suite_ran, ran, results, err = run_block()
ok("the block ran to its end", rc == 0, err)
ok("neither suite ran (tests/run_all_checks.sh, tests/run_admin_db_tests.sh)", not suite_ran, ran)
ok("the pipeline's own check ran (database/check.sh)",
   re.search(r"/database (?:\./|\S*/database/)check\.sh", ran) is not None, ran)
ok("the platform's environment check ran (tools/envcheck.sh)",
   re.search(r"/platform (?:\S*/)?tools/envcheck\.sh", ran) is not None, ran)
for part in ("platform", "database"):
    ok(f"{part}: the code against the release's file list (deploy/verify_install.py)",
       re.search(rf"verify_install\.py --folder \S+ --part {part}\b", ran) is not None, ran)
    ok(f"{part}: the start check (verify_install.py --links-only, the service's ExecCondition)",
       re.search(rf"verify_install\.py --links-only --folder \S+ --part {part}\b", ran) is not None, ran)
ok("not a git checkout: the signature is NOT RUN, said so, never passed",
   any(r.startswith("NOT RUN  release signature") for r in results) and not any("signature" in r and r.startswith("PASS") for r in results), results)
ok("the code check is named as the service's own (LATER), never as passed",
   any(r.startswith("LATER  code check") for r in results) and not any("code check:" in r and r.startswith("PASS") for r in results), results)
ok("each check that ran is listed by name in the result", sum(1 for r in results if r.startswith("PASS")) >= 6, results)
ok("the security self-test runs with LG_LIVE_RETEST=1 (it refuses without it), listed in the result",
   "retest LG_LIVE_RETEST=1" in ran and any("security_retest.py" in r for r in results), (ran[-300:], results))
rc, suite_ran, ran, results, err = run_block(env_finding=True)
ok("envcheck.sh naming a finding (it exits 0): the environment check is a FAIL", any(r.startswith("FAIL") and "envcheck" in r for r in results), results)
print("The release signature, in a git checkout")
for code, want, label in ((0, "PASS  release signature", "a good signature: PASS"), (1, "FAIL  release signature", "a difference (exit 1): FAIL"),
                          (3, "FAIL  release signature", "a bad signature (exit 3): FAIL")):
    rc, _, _, results, err = run_block(fetch_rc=code)
    sig = [r for r in results if "release signature" in r]
    ok(label, rc == 0 and len(sig) == 1 and sig[0].startswith(want), (rc, sig, err))
rc, _, _, results, err = run_block(fetch_rc=2)
sig = [r for r in results if "release signature" in r]
ok("could not be checked (exit 2): NOT CHECKED with the reason, never PASS and never FAIL",
   rc == 0 and sig == ["NOT CHECKED  release signature: made-up reason."], (rc, sig, err))
ok("…and the closing words say nothing proves yet that the code is the signed release",
   re.search(r"grep -q '\^NOT CHECKED  release signature'; then OUT\+=\"\nNote: the release's signature could not be checked, "
             r"so nothing says yet that this code is the signed release\.", src) is not None)
ok("the closing words say the full suite runs on a test system, never on a live server",
   "runs on a test system with made-up data" in src and "never on a live server" in src)
print("The security protections' row: NOT COMPLETE only for want of reports, else FAIL; the closing words say what it means")
sec_note = block(r"^if (sec=\"\$\()?printf .*FAIL.*security_retest'\)?\"?; then$", r"^fi$")
row_of = block(r"^check_protections\(\) \{", r"^\}$") or 'check_protections() { check "platform security protections (security_testing/security_retest.py)" "$@"; }'
row_of = block(r"^check\(\) \{", r"^\}$") + "\n" + row_of
ending = "\n".join(ln for ln in lines if re.match(r"printf '%s\\n' \"\$\{RESULTS\[@\]\}\" \| grep -q\S* '\^[^']*' && exit 2$", ln))
with open(os.path.join(PLAT, "security_testing", "security_retest.py"), encoding="utf-8") as fh:
    src_retest = fh.read()
retest = ast.parse(src_retest)
last_try = max(i for i, s in enumerate(retest.body) if isinstance(s, ast.Try))
its_end = compile(ast.Module(body=[s for s in retest.body if isinstance(s, ast.FunctionDef) and s.name in ("verdict", "only_waiting")]
                             + retest.body[last_try + 1:], type_ignores=[]), "security_retest.py", "exec")


def retest_end(failed, skipped, waiting, empty):
    """The self-test's own last lines, run with these counts: (exit code, what it printed)."""
    out = []
    try:
        exec(its_end, {"fails": failed, "SKIPS": skipped, "WAITING": waiting, "no_reports": lambda: empty, "sys": sys,  # nosec B102  # the project's own file
                       "print": lambda *a: out.append(" ".join(map(str, a)))})
    except SystemExit as end:
        return end.code, "\n".join(out)
    return None, "\n".join(out)


def knows_none(rows, down=False):
    """The self-test's no_reports() against a made-up database: {collection: its rows}."""
    fn = [s for s in retest.body if isinstance(s, ast.FunctionDef) and s.name == "no_reports"]
    if not fn:
        return None

    class Db(dict):
        def list_collection_names(self):
            if down:
                raise OSError("made up: nobody answers")
            return list(self)

        def __missing__(self, name):
            return self                                     # client[the database's name]

    class Client(Db):
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return None
    client = Client({n: types.SimpleNamespace(find_one=lambda *_a, r=r: r[0] if r else None) for n, r in rows.items()})
    ns = {"os": os, "ROOT": PLAT, "print": lambda *_a: None}
    exec(compile(ast.Module(body=fn, type_ignores=[]), "security_retest.py", "exec"), ns)  # nosec B102  # the project's own file
    with mock.patch.dict(sys.modules, {"pymongo": types.SimpleNamespace(MongoClient=lambda **_k: client),
                                       "dotenv": types.SimpleNamespace(dotenv_values=lambda _p: {"MONGO_DB": "made_up_reports"}),
                                       "db_connect": types.SimpleNamespace(kwargs=lambda _get: {})}), \
            mock.patch.dict(os.environ, {"MONGO_DB": "made_up_reports"}):
        return ns["no_reports"]()


ok("no reports: a database without one, Looking Glass's own collections apart",
   knows_none({}) is True and knows_none({"scan_example": [], "lg_load_stamps": [{"_id": 1}], "files_scan_example": [{"_id": 1}]}) is True)
ok("…one report of any day is enough to say there are some", knows_none({"scan_other": [], "scan_example": [{"_id": 1}]}) is False)
ok("…a database that does not answer: not known", knows_none({}, down=True) is None)


def not_ours(rows):
    """The installer's own look at a database that exists already (check_mongo's Python), against a made-up one of these
    collections {name: (has the row index, one row)}: the names it takes for another program's."""
    part = block(r"^    names_ = \[n for n in c\[db\]\.list_collection_names\(\)", r"^                bad\.append\(n\)")
    index = {"row": {"unique": True, "key": [("filename", 1), ("category", 1), ("line_hash", 1)]}}

    class Db(dict):
        def list_collection_names(self):
            return list(self)
    made = Db({n: types.SimpleNamespace(index_information=lambda has=has: index if has else {}, find_one=lambda *_a, row=row: row)
               for n, (has, row) in rows.items()})
    ns = {"c": {"reports": made}, "db": "reports"}
    exec(compile(textwrap.dedent(part), "install.sh check_mongo", "exec"), ns)  # nosec B102  # the project's own file
    return ns.get("bad", [])


REPORT = (True, {"filename": "f.csv", "category": "scan_example", "line_hash": "0"})
STAMP = (False, {"_id": "scan_example|2026-01-10", "coll": "scan_example", "rows": 1})
ok("the installer again, with reports there: the database is Looking Glass's own, its load stamps too",
   not_ours({"scan_example": REPORT, "lg_load_stamps": STAMP, "files_scan_example": STAMP}) == [])
ok("…a collection of another program is still refused, by name",
   not_ours({"scan_example": REPORT, "lg_load_stamps": STAMP, "customers": (False, {"_id": 1})}) == ["customers"])


def lists_step(log_lines, code=0):
    """install.sh's own lines after the malware name lists' download, run as the installer runs (set -Eeuo pipefail), with
    these lines in its log and this exit code of the download: (exit code, what it says, the warning)."""
    part = block(r"^    src_rc=0; bg_wait ", r"^    esac$")
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "log"), "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in log_lines))
        p = subprocess.run(["bash", "-c", f'''set -Eeuo pipefail
LOG="$1/log"; PF_DIR="$1"; SOURCES_WARN=""
bg_wait() {{ return {code}; }}
log() {{ printf '%s\\n' "$*"; }}
{part}
printf 'WARN %s\\n' "$SOURCES_WARN"''', "_", d], capture_output=True, text=True, timeout=60)
    said, _, warn = p.stdout.partition("WARN ")
    return p.returncode, said.strip(), warn.strip()


FRESH = ["MISP Galaxy: downloaded or checked 0.0 days ago; refreshed at most once every 7 days (--force to check now)"]
got = lists_step(FRESH)
ok("the installer again within a week: the malware name lists are not downloaded again, and it goes on",
   got == (0, "name sources: looked at within the last week, not downloaded again", ""), got)
got = lists_step(["DOWNLOADED: MISP Galaxy, MITRE ATT&CK"])
ok("…downloaded: it names them", got == (0, "name sources: DOWNLOADED: MISP Galaxy, MITRE ATT&CK", ""), got)
got = lists_step(["PARTLY DOWNLOADED: MISP Galaxy downloaded; failed: MITRE ATT&CK"], 3)
ok("…partly: the warning names what is missing", got[0] == 0 and "failed: MITRE ATT&CK" in got[2], got)
got = lists_step(["NOT DOWNLOADED: every download failed (MISP Galaxy)"], 1)
ok("…none: the installation goes on with a warning", got[0] == 0 and got[2].startswith("Malware name lists NOT downloaded"), got)
p = subprocess.run(["bash", "-c", "set -Eeuo pipefail\nR=; GRN=; GAUGE_OPEN=0\nlog() { :; }\ngauge_close() { :; }\nfail() { echo \"$1\"; exit 1; }\nbg_wait() { \"$@\"; }\n"
                    + block(r"^run\(\) \{", r"^\}") + "\nrun good true\nrun bad sh -c 'exit 7'\n"], capture_output=True, text=True, timeout=60)
ok("a step that fails is named with its own exit code", p.returncode == 1 and "bad failed (exit code 7)." in p.stdout and "good" in p.stdout, (p.returncode, p.stdout, p.stderr))
# grep ends with 1 when it finds nothing: in a pipe inside $(...) that would end the whole installer (set -e, pipefail)
bare = [n for n, ln in enumerate(lines, 1) if not ln.lstrip().startswith("#") and re.search(r"\$\((?:[^()]|\([^()]*\))*\bgrep\b(?:[^()]|\([^()]*\))*\|", ln)
        and "|| true)" not in ln and not re.search(r"^\s*(?:el)?if\b", ln)]
ok("no line passes a grep's result on through a pipe inside $(...) without saying what happens when nothing is found", bare == [], bare)


def asked(path, answers):
    """The self-test's own events() and shown_events() for one of its four questions, against made-up answers in turn (a
    list = 200 with these records, a number = that status, an exception = raised): (records, at, questions, failed rows)."""
    fn = [s for s in retest.body if isinstance(s, ast.FunctionDef) and s.name in ("events", "shown_events")]
    urls, bad, left = [], [], list(answers)

    def req(_op, url):
        urls.append(url)
        if url == "/api/svc/clock":
            return 200, {}, json.dumps({"day_start": "2026-01-11T00:00:00Z"})
        a = left.pop(0)
        if isinstance(a, Exception):
            raise a
        return (200, {}, json.dumps({"events": a})) if isinstance(a, list) else (a, {}, "made up")
    ns = {"json": json, "datetime": datetime, "timedelta": timedelta, "req": req, "time": types.SimpleNamespace(sleep=lambda _s: None),
          "print": lambda *_a, **_k: None, "ok": lambda label, cond, _info="": cond or bad.append(label)}
    exec(compile(ast.Module(body=fn, type_ignores=[]), "security_retest.py", "exec"), ns)  # nosec B102  # the project's own file
    got = ns["shown_events"](None, path, 1) if "shown_events" in ns else (ns["events"](None, path, 1), "")
    return (*got, [u for u in urls if u != "/api/svc/clock"], bad)


asks = [n for n in ast.walk(retest) if isinstance(n, ast.Call) and getattr(n.func, "id", "") in ("events", "shown_events") and len(n.args) > 1
        and isinstance(n.args[1], ast.Constant) and "service=" not in n.args[1].value]
LATE, BEFORE, REC = "2026-01-11T23:59:59.999Z", "2026-01-10T23:59:59.999Z", [{"ip": "192.0.2.1"}]
ok("the self-test asks for records in four places: administrator, viewer, analyst, external", len(asks) == 4, len(asks))
for q in (n.args[1].value for n in asks):
    ok(f"{q}: records up to now: these, and nothing further is asked", asked(q, [REC]) == (REC, "", [q], []), asked(q, [REC]))
    ok("…only later in the shown day: found there", asked(q, [[], REC, 500])[:3] == (REC, f"&at={LATE}", [q, f"{q}&to={LATE}"]))
    ok("…only in the day before: found there", asked(q, [[], [], REC])[:3] == (REC, f"&at={BEFORE}", [q, f"{q}&to={LATE}", f"{q}&to={BEFORE}"]))
    ok("…in neither: none, no failure, and no other day is asked", asked(q, [[], [], []])[:2] == ([], "") and len(asked(q, [[], [], []])[2]) == 3
       and not asked(q, [[], [], []])[3])
    ok("…another status or no answer in time is a failed check, never a reason to ask on",
       all(len(r[3]) == 1 and r[0] == [] and len(r[2]) == n for r, n in ((asked(q, [500, REC]), 1), (asked(q, [[], 403, REC]), 2), (asked(q, [[], TimeoutError(), REC]), 2))))
ok("the self-test's own places ask this way, and look a record up on the day it is from",
   all(n.func.id == "shown_events" for n in asks) and src_retest.count('{at}")') == 4)
waits = {n.args[0].value if isinstance(n.args[0], ast.Constant) else "demo mode" for n in ast.walk(retest) if isinstance(n, ast.Call)
         and getattr(n.func, "id", "") == "skip" and any(k.arg == "needs_reports" and k.value.value is True for k in n.keywords)}
ok("the checks that need reports are the four known places; any other one left out stays a FAIL",
   sorted(w.split(" ")[0] for w in waits) == ["analyst", "demo", "external:", "viewer"], waits)

FAILED, OPEN = "FAIL  platform security protections", "NOT COMPLETE  platform security protections"
SOLVE, LATER = "one did not pass or was not checked, or the check stopped", "They are not confirmed until you run the check again, once the next daily\n      report is loaded"
NONE, OTHER = "2 not checked (no reports are loaded yet), not confirmed", "2 not checked (reports are loaded, but none about services for the two shown days), not confirmed"
two = ["a", "b"]
for label, end, row, says in (
        ("only checks that need records, and no report is loaded", retest_end(0, two, two, True), OPEN, LATER),
        ("only checks that need records, and the reports are of other days", retest_end(0, two, two, False), OPEN, LATER),
        ("…with one failed", retest_end(1, two, two, False), FAILED, SOLVE),
        ("…with one not checked for another cause", retest_end(0, ["a", "b", "c"], two, False), FAILED, SOLVE),
        ("one failed", retest_end(1, [], [], True), FAILED, SOLVE),
        ("one failed, and some need reports", retest_end(1, two, two, True), FAILED, SOLVE),
        ("one not checked for another cause", retest_end(0, ["a", "b", "c"], two, True), FAILED, SOLVE),
        ("nobody knows whether reports are loaded, and some were not checked", retest_end(0, two, two, None), FAILED, SOLVE),
        ("it stopped without its last line", (1, "Traceback (most recent call last):"), FAILED, SOLVE),
        ("the words with another exit code", (3, retest_end(0, two, two, True)[1]), FAILED, SOLVE),
        ("the words not at the end", (1, retest_end(0, two, two, True)[1] + "\nKilled"), FAILED, SOLVE),
        ("all passed", retest_end(0, [], [], True), "PASS  platform security protections", "")):
    with tempfile.TemporaryDirectory(prefix="lg-installer-note-") as t:
        with open(os.path.join(t, "said"), "w", encoding="utf-8") as fh:
            fh.write(f"  ok   one\n{end[1]}\n")
        p = subprocess.run(["bash", "-c", f"""set -Eeuo pipefail
LOG="{t}/log"; OUT=""; RESULTS=("PASS  another")
log() {{ printf '00:00:00 %s\\n' "$*" >>"$LOG"; }}; bg_wait() {{ "$@" >>"$LOG" 2>&1; }}
{row_of}
check_protections bash -c 'cat "$1"; exit "$2"' _ "{t}/said" {end[0]}
{sec_note}
printf '%s\\n' "${{RESULTS[@]}}" "$OUT"
{ending}
exit 0"""], capture_output=True, text=True, timeout=60)
    ok(f"{label}: {row.split('  ')[0]}, " + ("the command to run again, and the installer ends with 2" if says else "no note, and it ends with 0"),
       bool(ending) and end[0] in (0, 1, 3) and p.returncode == (2 if says else 0) and p.stdout.count(row) == 1 and says in p.stdout
       and sum(x in p.stdout for x in (FAILED, OPEN)) == bool(says) and [x in p.stdout for x in (NONE, OTHER)] == [row == OPEN and x in end[1] for x in ("no reports", "reports are loaded, but")]
       and ("LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py" in p.stdout) == bool(says), (end, p.returncode, p.stdout, p.stderr[-200:]))
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
