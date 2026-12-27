#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The security retest (security_testing/security_retest.py) leaves no lg-selftest-* account behind: it removes those
an earlier run left when it starts, and its own when it ends, also when it is stopped (SIGTERM, SIGHUP). Run against a
stand-in platform in a temporary folder (its own data/users.json) and a stand-in service that accepts connections and
never answers, so the retest is stopped while it waits. When an account it just made is signed out, the failed row is
followed by what the two clocks measured, never as the reason (a session ends by its account's mark), and stays failed.
While another program holds the accounts' lock, its clean-up ends within its own limit and names the accounts it left.
Nothing of the real installation is read or written.
Run: .venv/bin/python tests/check_retest_cleanup.py"""
import ast
import contextlib
import fcntl
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def failed_row(made, signed_in, out=("lg-selftest-res",), rows=2):
    """What the retest prints for `rows` failed rows about an account made and signed in at these clocks; the failures counted."""
    with open(os.path.join(HERE, "security_testing", "security_retest.py"), encoding="utf-8") as fh:
        body = ast.parse(fh.read()).body
    ns = {"fails": 0, "CLOCKS": {"lg-selftest-res": [made, signed_in]}, "SIGNED_OUT": list(out), "SAID": set()}
    keep = [n for n in body if isinstance(n, ast.FunctionDef) and n.name in ("ok", "clock_words")]
    exec(compile(ast.Module(body=keep, type_ignores=[]), "security_retest.py", "exec"), ns)  # nosec B102  # the project's own file
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        for _ in range(rows):
            ns["ok"]("made up: refused", False, "401")
        ns["ok"]("made up: fine", True)
    return said.getvalue(), ns["fails"]


BACK, ON = failed_row((1000.0, 50.0), (995.5, 52.0)), failed_row((1000.0, 50.0), (1002.1, 52.0))
RULE = "A measurement only: since 2026-12-25 the server does not go by the clock here, but by the account's mark"
ok("a new account signed out (401): what both clocks measured is said once, with a step back in between, and each row still fails",
   BACK[1] == 2 and BACK[0].count("  FAIL made up") == 2 and BACK[0].count("was signed out (401)") == 1
   and "-4.50 s by the computer's clock, 2.00 s by the clock that only runs on" in BACK[0] and "was set back by 6.50 s" in BACK[0], BACK)
ok("...no step back is said where there was none", ON[1] == 2 and "2.10 s by the computer's clock" in ON[0] and "set back" not in ON[0], ON)
ok("...the clock is never given as the reason: the words say that the account's mark is the server's rule",
   all(said.count(RULE) == 1 and "reason" not in said for said, _ in (BACK, ON)), (BACK, ON))
ok("...a row that fails for another reason says nothing of clocks", "clock" not in failed_row((1000.0, 50.0), (995.5, 52.0), out=())[0])

W = tempfile.mkdtemp(prefix="lg-retest-cleanup-")
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(64)                       # accepts (the kernel's queue) and never answers
port = srv.getsockname()[1]
try:
    plat = os.path.join(W, "platform")
    os.makedirs(os.path.join(plat, "security_testing"))
    os.makedirs(os.path.join(plat, "data"))
    for name in os.listdir(HERE):         # the code as links; data/, .env and the retest itself are the copy's own
        if name in ("data", "security_testing", ".env", "logs", "backups", ".venv", ".venvs", "tests") or name.startswith(".release"):
            continue
        os.symlink(os.path.join(HERE, name), os.path.join(plat, name))
    # tests/ a folder of the copy's own (lgauth.py finds data/ beside itself: the copy's, never the installation's)
    os.makedirs(os.path.join(plat, "tests"))
    for name in os.listdir(os.path.join(HERE, "tests")):
        if name.endswith(".py") and name != "lgauth.py":
            os.symlink(os.path.join(HERE, "tests", name), os.path.join(plat, "tests", name))
    shutil.copy(os.path.join(HERE, "tests", "lgauth.py"), os.path.join(plat, "tests", "lgauth.py"))
    shutil.copy(os.path.join(HERE, "security_testing", "security_retest.py"), os.path.join(plat, "security_testing", "security_retest.py"))
    with open(os.path.join(plat, ".env"), "w") as fh:
        fh.write(f"LG_PORT={port}\nACCESS_MODE=local\n")
    users_json = os.path.join(plat, "data", "users.json")
    sys.path.insert(0, HERE)
    import auth                                       # noqa: E402  (the reserved prefix of the checks' own accounts)
    OTHER = auth.CHECK_PREFIX + str(int.from_bytes(os.urandom(4), "big")) + "-admin"     # stands for a person's account
    with open(users_json, "w") as fh:
        json.dump({"users": {
            "lg-selftest-admin": {"hash": "x", "role": "admin", "status": "active", "created": 1},
            "lg-selftest-lock": {"hash": "x", "role": "analyst", "status": "active", "created": 1},
            OTHER: {"hash": "x", "role": "admin", "status": "active", "created": 1}}}, fh)

    def accounts():
        try:
            return json.load(open(users_json)).get("users", {})
        except (OSError, ValueError):
            return {}
    # LG_LIVE_RETEST=1: the retest refuses without it (it writes to the service it tests); here the service is this
    # check's own throwaway one
    env = dict(os.environ, LG_RETEST_NO_RESTART="1", LG_PORT=str(port), PYTHONDONTWRITEBYTECODE="1", LG_LIVE_RETEST="1")
    for k in ("SIGNIN_CHECK", "VIEWER_NETWORKS"):
        env.pop(k, None)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        p = subprocess.Popen([sys.executable, os.path.join(plat, "security_testing", "security_retest.py")], cwd=plat, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        made = False
        for _ in range(300):             # until the run has made its own temporary accounts and waits for the service
            time.sleep(0.1)
            a = accounts()
            if "lg-selftest-viewer" in a or p.poll() is not None:
                made = "lg-selftest-viewer" in a
                break
        left_gone = "lg-selftest-lock" not in accounts()
        p.send_signal(sig)
        try:
            out = p.communicate(timeout=60)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
        a = accounts()
        name = signal.Signals(sig).name
        ok(f"{name}: the run had made its temporary accounts and was waiting", made, out[-600:])
        ok(f"{name}: an account an earlier run left (lg-selftest-lock) was removed when it started", left_gone, sorted(a))
        ok(f"{name}: stopped, it left no lg-selftest-* account behind", not [n for n in a if n.startswith("lg-selftest-")], sorted(a))
        ok(f"{name}: another account is untouched", OTHER in a, sorted(a))
        ok(f"{name}: the service does not answer, so the accounts' sessions are named as not cleaned up",
           "NOT CLEANED UP" in out and "the temporary accounts' sessions" in out, out[-600:])
        with open(users_json, "w") as fh:     # the next round starts with a leftover again
            json.dump({"users": dict(a, **{"lg-selftest-lock": {"hash": "x", "role": "analyst", "status": "active", "created": 1}})}, fh)
    # the accounts' lock held by another program (as by a service that hangs while it saves), at the end of a run and then
    # at the start of the next one, which finds the first one's accounts
    held = os.open(users_json + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
    for when in ("end", "start"):
        if when == "start":
            fcntl.flock(held, fcntl.LOCK_EX)
        p = subprocess.Popen([sys.executable, os.path.join(plat, "security_testing", "security_retest.py")], cwd=plat, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if when == "end":
            for _ in range(300):         # its last account complete: the run itself takes the lock no more, and waits
                time.sleep(0.1)
                if accounts().get("lg-selftest-viewer", {}).get("totp") or p.poll() is not None:
                    break
            fcntl.flock(held, fcntl.LOCK_EX)
            before = accounts()
            p.send_signal(signal.SIGTERM)
            time.sleep(3)
            p.send_signal(signal.SIGTERM)         # a second stop does not cut the clean-up short
        try:                             # 10 s for the service that does not answer, 30 s for the lock
            out = p.communicate(timeout=90)[0]
            ended = True
        except subprocess.TimeoutExpired:
            p.kill()
            out, ended = p.communicate()[0], False
        ok(f"the accounts' lock is held at the {when}: the run ends within the limit, not with 0", ended
           and p.returncode == (128 + signal.SIGTERM if when == "end" else 1), (ended, p.returncode, out[-500:]))
        ok("... it names the accounts, the lock and what removes them later", all(w in out for w in (
            "NOT CLEANED UP", "lg-selftest-admin, lg-selftest-viewer", "data/users.json.lock", "run this test again"))
           and "Traceback" not in out, out[-700:])
        ok("... and no account is changed or half removed", accounts() == before and "lg-selftest-viewer" in before, sorted(accounts()))
        fcntl.flock(held, fcntl.LOCK_UN)
    os.close(held)
    # the passkeys file damaged: the rest of the clean-up is still done, and what is left is named
    passkeys_json, invites_json = (os.path.join(plat, "data", n) for n in ("passkeys.json", "invites.json"))
    for when in ("before the run", "during the run"):
        early = when == "before the run"
        with open(passkeys_json, "w") as fh:
            fh.write("{damaged" if early else '{"users": {}}')
        p = subprocess.Popen([sys.executable, os.path.join(plat, "security_testing", "security_retest.py")], cwd=plat, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if not early:
            for _ in range(300):
                time.sleep(0.1)
                if "lg-selftest-viewer" in accounts() or p.poll() is not None:
                    break
            with open(passkeys_json, "w") as fh:
                fh.write("{damaged")
            with open(invites_json, "w") as fh:
                json.dump({"h-run": {"id": "b2b2b2b2", "by": "lg-selftest-admin"}, "h-person": {"id": "a1a1a1a1", "by": OTHER}}, fh)
            p.send_signal(signal.SIGTERM)
        try:
            out = p.communicate(timeout=60)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
        ok(f"passkeys file damaged {when}: it ends non-zero with a sentence naming the passkeys, no traceback",
           p.returncode == (1 if early else 128 + signal.SIGTERM) and "NOT CLEANED UP" in out and "data/passkeys.json" in out
           and "Traceback" not in out, (p.returncode, out[-500:]))
        a = accounts()
        ok("... its accounts are gone, another account stays, the damaged file is kept as it is", OTHER in a
           and not [n for n in a if n.startswith("lg-selftest-")] and open(passkeys_json).read() == "{damaged", sorted(a))
        if not early:
            ok("... its sign-up link is gone, a person's stays", list(json.load(open(invites_json))) == ["h-person"],
               open(invites_json).read())
finally:
    srv.close()
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} retest clean-up checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
