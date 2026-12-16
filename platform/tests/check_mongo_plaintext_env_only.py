#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""MONGO_ALLOW_PLAINTEXT and the other MongoDB TLS settings are set in .env only, never from the web: the Configuration
page (config_page.py: data/config.json) refuses them and a data/config.json that names them applies nothing; the
pipeline's settings that Settings -> Workers may change (worker_settings.FIELDS) and the settings the pipeline passes
to the web app (web_settings.KEYS) do not hold them; and no page, script or template of the platform names
MONGO_ALLOW_PLAINTEXT but backup_db.py, which reads it from the .env file only. In a scratch folder; .env and data/ of the installation are not touched.
Run: .venv/bin/python tests/check_mongo_plaintext_env_only.py"""
import glob
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP = os.path.dirname(HERE)
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import config_page  # noqa: E402

KEYS = ("MONGO_ALLOW_PLAINTEXT", "MONGO_TLS", "MONGO_TLS_CA_FILE", "MONGO_TLS_CERT_KEY_FILE", "MONGO_HOST", "MONGO_PORT")
for k in KEYS:
    kept, why = config_page.validate(k, "1")
    ok(f"the Configuration page refuses {k} (validate)", kept is None and why)
t = tempfile.mkdtemp(prefix="lg-plain-")
try:
    os.makedirs(os.path.join(t, "data"))
    with open(os.path.join(t, "data", config_page.FILE), "w") as f:
        json.dump({"version": 1, "values": {k: "1" for k in KEYS}}, f)
    environ = {}
    kept = config_page.apply(t, environ)
    ok("a data/config.json that names them: nothing of it is applied (load and apply keep tuning keys only)",
       not any(k in kept or k in environ for k in KEYS), str(kept))
finally:
    shutil.rmtree(t, ignore_errors=True)
ok("no tuning key of the Configuration page is a MongoDB connection setting",
   not [k for k in config_page.TUNING_KEYS if k.startswith("MONGO_")], sorted(config_page.TUNING_KEYS))
sys.path.insert(0, os.path.join(TOP, "database"))
try:
    import worker_settings
    import web_settings
    ws = {f[0] for f in worker_settings.FIELDS}
    ok("Settings -> Workers cannot request them (worker_settings.FIELDS)", not ws & set(KEYS), sorted(ws & set(KEYS)))
    ok("the settings the pipeline hands to the web app do not carry them (web_settings.KEYS)",
       not set(web_settings.KEYS) & set(KEYS), sorted(set(web_settings.KEYS) & set(KEYS)))
except ImportError as e:
    ok("the pipeline's settings modules are there to check", False, str(e))
# backup_db.py (manage/backup.sh --with-db, never the web) names it in KEYS and reads it only from the .env FILE
# (read_env), to give mongodump the same TLS settings; it is allowed only while it reads no other source
ENV_FILE_ONLY = {"backup_db.py": "manage/backup.sh's mongodump settings, read from the .env file by read_env"}
OTHER_SOURCES = ("environ", "getenv", "request", "config_page", "config.json", "worker_settings", "web_settings")
named = []
for pat in ("*.py", "templates/*.html", "static/js/*.js"):
    for p in glob.glob(os.path.join(HERE, pat)):
        if os.path.basename(p) == "db_connect.py" or os.path.basename(p) in ENV_FILE_ONLY:
            continue
        if "MONGO_ALLOW_PLAINTEXT" in open(p, encoding="utf-8", errors="replace").read():
            named.append(os.path.relpath(p, HERE))
ok("no page, script, template or web module of the platform names MONGO_ALLOW_PLAINTEXT (db_connect.py reads it "
   "from the environment that .env sets)", not named, named)
for name, why in ENV_FILE_ONLY.items():
    p = os.path.join(HERE, name)
    if not os.path.isfile(p):
        continue
    src = open(p, encoding="utf-8", errors="replace").read()
    other = [w for w in OTHER_SOURCES if w in src]
    ok(f"{name} reads MONGO_ALLOW_PLAINTEXT from the .env file only ({why}): no other source named",
       'open(os.path.join(project, ".env")' in src and not other, other or "no .env file read")

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
