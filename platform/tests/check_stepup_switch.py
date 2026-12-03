#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The fresh check before high-value actions (stepup.py) is switched off only by the in-process checks' harness
(stepup.harness_off), never by the environment, .env, a unit's Environment= line or Settings -> Configuration:
1. the app loaded as the unit starts it (gunicorn's own loader with the unit's command line and the platform's
   gunicorn.conf.py), with LG_STEPUP_TESTS_OFF=1 in its environment (as a unit's Environment= line gives it), in its
   .env and in Settings -> Configuration's file: a high-value change is still asked for the fresh check;
2. the same app after the harness's call: not asked (the suite's in-process checks still work);
3. RULE: no shipped code outside tests/ reads LG_STEPUP_TESTS_OFF, and stepup.tests_off() reads no environment.
A temporary copy of the platform (lg_inproc.platform_copy) with made-up accounts; no database, nothing real written.
Run: .venv/bin/python tests/check_stepup_switch.py"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
REPO = os.path.dirname(PLATFORM)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


CHILD = r'''
import json, os, secrets, sys, tempfile
sys.path.insert(0, sys.argv[1])
import lg_inproc
plat = lg_inproc.platform_copy("lg-test-stepup-switch")
# .env: the copy's own file (the link to the installation's .env replaced in the copy), its lines and the switch
envf = os.path.join(plat, ".env")
lines = open(envf, encoding="utf-8").read() if os.path.exists(envf) else ""
if os.path.lexists(envf):
    os.remove(envf)
fd = os.open(envf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(lines.rstrip("\n") + "\nLG_STEPUP_TESTS_OFF=1\n")
# Settings -> Configuration's file, with the switch among the kept values
with open(os.path.join(plat, "data", "config.json"), "w", encoding="utf-8") as fh:
    json.dump({"values": {"LG_STEPUP_TESTS_OFF": "1"}}, fh)
os.environ.update(MONGO_HOST="127.0.0.1", MONGO_PORT="1", LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0",
                  ACCESS_MODE="local", SLOW_REQUEST_S="0")
# the unit's command line (deploy/looking-glass.service.template ExecStart), loaded by gunicorn itself: its config file
# (gunicorn.conf.py: .env and Configuration applied) and app:app, without listening
sys.argv = ["gunicorn", "--workers", "1", "--threads", "8", "--bind", "127.0.0.1:1", "--access-logfile", "-", "app:app"]
from gunicorn.app.wsgiapp import WSGIApplication
wsgi = WSGIApplication("%(prog)s [OPTIONS] [APP_MODULE]").wsgi()
import app as A, auth, stepup, lg_no_db_fast
lg_no_db_fast.apply(plat)
tmp = tempfile.mkdtemp(prefix="lg-stepup-switch-")
import person_code
person_code.configure(tmp)
person_code._key()
UA = "lg-check-stepup-switch"
CL = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), UA, ["admin"])
c, csrf = CL["admin"]
def post():
    r = c.post("/api/admin/roles", json={"name": "lg-test-made-up-role", "perms": ["view"]},
               headers={"User-Agent": UA, "X-CSRF-Token": csrf or ""})
    j = r.get_json(silent=True) if r.is_json else None
    return r.status_code, bool((j or {}).get("stepup"))
out = {"same_app": wsgi is A.app, "env": os.environ.get("LG_STEPUP_TESTS_OFF"),
       "dotenv_has": "LG_STEPUP_TESTS_OFF=1" in open(envf, encoding="utf-8").read(),
       "config_kept": os.environ.get("LG_CONFIG_APPLIED"), "tests_off": stepup.tests_off()}
out["unit"] = post()
stepup.harness_off()
out["harness"] = post(), stepup.tests_off()
print("RESULT " + json.dumps(out))
sys.stdout.flush()
os._exit(0)
'''

print("1. The app as the unit starts it, LG_STEPUP_TESTS_OFF=1 in its environment, .env and Configuration")
env = dict(os.environ, LG_STEPUP_TESTS_OFF="1", PYTHONDONTWRITEBYTECODE="1")
p = subprocess.run([sys.executable, "-c", CHILD, HERE], cwd=PLATFORM, env=env, capture_output=True, text=True, timeout=600)
m = re.search(r"^RESULT (.*)$", p.stdout, re.M)
R = json.loads(m.group(1)) if m else {}
ok("the app was loaded by gunicorn's own loader with the unit's command line", R.get("same_app") is True,
   (p.returncode, (p.stdout + p.stderr)[-800:]))
ok("…with the switch in its environment and its .env", R.get("env") == "1" and R.get("dotenv_has") is True, R)
ok("…and Configuration's file holding it applied nothing of it", "LG_STEPUP_TESTS_OFF" not in (R.get("config_kept") or ""), R)
ok("the gate is on (stepup.tests_off() is False)", R.get("tests_off") is False, R)
unit = R.get("unit") or [None, None]
ok("a high-value change (a role) is asked for the fresh check (403, stepup)", unit[0] == 403 and unit[1] is True, unit)

print("2. The in-process checks' harness switches it off for the app it builds")
har = R.get("harness") or [[None, None], None]
ok("after stepup.harness_off(): tests_off() is True", har[1] is True, har)
ok("…and the same change is not asked for the fresh check", har[0][1] is False and har[0][0] != 403, har)

print("3. RULE: nothing but the harness turns the gate off")
src = open(os.path.join(PLATFORM, "stepup.py"), encoding="utf-8").read()
fn = re.search(r"def tests_off\(\):(.*?)(?=\ndef |\Z)", src, re.S)
ok("stepup.tests_off() reads no environment", fn is not None and "environ" not in fn.group(1) and "getenv" not in fn.group(1),
   fn.group(1)[:300] if fn else "no tests_off")
readers = []
for top in (PLATFORM, os.path.join(REPO, "database")):
    for root, dirs, files in os.walk(top):
        dirs[:] = [d for d in dirs if d not in ("tests", ".venv", ".venvs", "__pycache__", "node_modules", "data", "backups", "logs")]
        for f in files:
            if f.endswith((".py", ".sh")):
                fp = os.path.join(root, f)
                try:
                    if "LG_STEPUP_TESTS_OFF" in open(fp, encoding="utf-8").read():
                        readers.append(os.path.relpath(fp, REPO))
                except (OSError, UnicodeDecodeError):
                    pass
ok("no shipped code outside tests/ names LG_STEPUP_TESTS_OFF", not readers, readers)

print(f"\n{checks - len(fails)} of {checks} step-up switch checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
