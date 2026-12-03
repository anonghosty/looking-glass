#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A line in .env or in Settings -> Configuration's file never moves a key's folder (config_page.NOT_FROM_ENV_FILE):
1. the app loaded as the unit starts it (gunicorn's own loader, the unit's command line, gunicorn.conf.py) with
   LG_AUDIT_KEY_DIR, LG_PERSON_CODE_DIR and LG_CA_COPY_DIR in its .env and in data/config.json: the audit signing
   key's folder, the per-account codes' key folder and the database CA copy's folder stay the installation's own, and
   none of the three is in the service's environment;
2. the workers' and the app's .env reader is one (config_page.load_env_file), and it leaves the three out;
3. RULE: no shipped module outside config_page.py and tools/ reads a .env file itself (dotenv_values / load_dotenv).
A temporary copy of the platform; nothing real is read or written.
Run: .venv/bin/python tests/check_key_folders_env.py"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
checks, fails = 0, []
KEYS = ("LG_AUDIT_KEY_DIR", "LG_PERSON_CODE_DIR", "LG_CA_COPY_DIR")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


CHILD = r'''
import json, os, sys
sys.path.insert(0, sys.argv[1])
import lg_inproc
plat = lg_inproc.platform_copy("lg-test-key-folders")
moved = os.path.join(plat, "data", "moved-here")
envf = os.path.join(plat, ".env")
lines = open(envf, encoding="utf-8").read() if os.path.exists(envf) else ""
if os.path.lexists(envf):
    os.remove(envf)
fd = os.open(envf, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(lines.rstrip("\n") + "\n" + "".join(f"{k}={moved}\n" for k in ("LG_AUDIT_KEY_DIR", "LG_PERSON_CODE_DIR", "LG_CA_COPY_DIR")))
with open(os.path.join(plat, "data", "config.json"), "w", encoding="utf-8") as fh:
    json.dump({"values": {k: moved for k in ("LG_AUDIT_KEY_DIR", "LG_PERSON_CODE_DIR", "LG_CA_COPY_DIR")}}, fh)
for k in ("LG_AUDIT_KEY_DIR", "LG_PERSON_CODE_DIR", "LG_CA_COPY_DIR"):
    os.environ.pop(k, None)
os.environ.update(MONGO_HOST="127.0.0.1", MONGO_PORT="1", LG_QUIET="1", THREATMAP_SCHEDULE="0", TRUST_PROXY="0",
                  ACCESS_MODE="local")
sys.argv = ["gunicorn", "--workers", "1", "--threads", "8", "--bind", "127.0.0.1:1", "--access-logfile", "-", "app:app"]
from gunicorn.app.wsgiapp import WSGIApplication
WSGIApplication("%(prog)s [OPTIONS] [APP_MODULE]").wsgi()
import audit_key_place, person_code, config_page
sys.path.insert(0, os.path.join(plat, "deploy"))
import service_unit
env = {}
config_page.load_env_file(envf, env)
print("RESULT " + json.dumps({"moved": moved, "audit": audit_key_place.SYSTEM_DIR, "person": person_code._state["dir"],
                              "ca": service_unit.CA_COPY_DIR, "environ": [k for k in ("LG_AUDIT_KEY_DIR", "LG_PERSON_CODE_DIR", "LG_CA_COPY_DIR") if k in os.environ],
                              "reader": sorted(k for k in env if k.startswith("LG_") and k.endswith("_DIR"))}))
sys.stdout.flush()
os._exit(0)
'''

print("1. The app as the unit starts it, the three folders in .env and in Configuration's file")
env = {k: v for k, v in os.environ.items() if k not in KEYS}
p = subprocess.run([sys.executable, "-c", CHILD, HERE], cwd=PLATFORM, env=dict(env, PYTHONDONTWRITEBYTECODE="1"),
                   capture_output=True, text=True, timeout=600)
m = re.search(r"^RESULT (.*)$", p.stdout, re.M)
R = json.loads(m.group(1)) if m else {}
ok("the app was loaded by gunicorn's own loader with the unit's command line", bool(R), (p.returncode, (p.stdout + p.stderr)[-800:]))
ok("the audit signing key's folder stays the installation's own", R.get("audit") and R.get("audit") != R.get("moved"), R)
ok("the per-account codes' key folder stays the installation's own", R.get("person") and R.get("person") != R.get("moved"), R)
ok("the database CA copy's folder stays the installation's own", R.get("ca") and R.get("ca") != R.get("moved"), R)
ok("none of the three is in the service's environment", R.get("environ") == [], R.get("environ"))
print("2. The one .env reader leaves them out")
ok("config_page.load_env_file reads no key folder", "reader" in R and not set(R["reader"]) & set(KEYS), R.get("reader"))
import config_page  # noqa: E402
ok("config_page.NOT_FROM_ENV_FILE names the three", set(KEYS) <= set(getattr(config_page, "NOT_FROM_ENV_FILE", ())))

print("3. RULE: only config_page.py loads a .env file into the environment")
rx = re.compile(r"\bload_dotenv\(|dotenv_values\([^\n]*\)\)?\.items\(\)[\s\S]{0,200}?environ(?:\.setdefault|\[)")
hits = []
for top, dirs, files in os.walk(PLATFORM):
    dirs[:] = [d for d in dirs if d not in ("tests", "tools", "data", ".venv", ".venvs", "__pycache__", "node_modules",
                                            "backups", "logs")]
    for f in files:
        if f.endswith(".py") and f != "config_page.py":
            fp = os.path.join(top, f)
            src = open(fp, encoding="utf-8").read()
            if rx.search(src):
                hits.append(os.path.relpath(fp, PLATFORM))
ok("no other shipped module loads .env into the environment itself", not hits, hits)

print(f"\n{checks - len(fails)} of {checks} key folder checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
