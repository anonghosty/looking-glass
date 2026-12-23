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
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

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
print("FAIL beside the security protections: the closing words say what it means")
sec_note = block(r"^if printf .*FAIL\.\*security_retest'; then$", r"^fi$")
ending = "\n".join(ln for ln in lines if ln.startswith("printf '%s\\n' \"${RESULTS[@]}\" | grep -q '^FAIL' && exit 2"))
retest = open(os.path.join(PLAT, "security_testing", "security_retest.py"), encoding="utf-8").read()
ok("the self-test's last line still reads as install.sh reads it", 'f"{fails} FAILED"' in retest and "NOT CHECKED (a skipped check fails the run): " in retest)
ROW = "FAIL  platform security protections (security_testing/security_retest.py)"
for label, last, row, says, never in (
        ("only checks that need reports", "5 NOT CHECKED (a skipped check fails the run): a; b. Load reports", ROW, "none of them failed; 5 could not be checked", "did not pass"),
        ("one failed, and some need reports", "1 FAILED, 5 NOT CHECKED (a skipped check fails the run): a", ROW, "at least one did not pass", "none of them failed"),
        ("it stopped without its last line", "Traceback (most recent call last):", ROW, "at least one did not pass, or the check stopped", "none of them failed"),
        ("all passed", "ALL PASSED", ROW.replace("FAIL", "PASS"), "", "security protections:")):
    with tempfile.TemporaryDirectory(prefix="lg-installer-note-") as t:
        with open(os.path.join(t, "log"), "w", encoding="utf-8") as fh:
            fh.write(f"$ check: platform security protections\n  ok   one\n\n{last}\n$ check: the next\nPASS\n")
        p = subprocess.run(["bash", "-c", f'set -Eeuo pipefail\nLOG="{t}/log"; OUT=""; RESULTS=("PASS  another" "$1")\n{sec_note}\nprintf \'%s\\n\' "$OUT"\n{ending}\nexit 0', "_", row],
                           capture_output=True, text=True, timeout=60)
    ok(f"{label}: said, " + ("with the command to run again, and the installer still ends with 2" if says else "nothing, and it ends with 0"),
       bool(ending) and p.returncode == (2 if says else 0) and says in p.stdout and never not in p.stdout
       and ("LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py" in p.stdout) == bool(says), (p.returncode, p.stdout, p.stderr[-200:]))
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
