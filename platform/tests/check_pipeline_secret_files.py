#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A file that holds a secret belongs in the pipeline's secrets/ (or .env, env_backups/); found at three points:
1. staging: the pipeline's folder as this release ships it holds no such file (database/secrets_gate.py over it); a
   copy of it with a key file planted outside .env, env_backups/ and secrets/ does
2. the end of a pipeline run (shared_files.after_run): the planted key is in shared/secrets_check.json and the run's
   log names it as an error
3. the platform's daily check (pipeline_secrets.daily, which code_integrity.py calls): it sees shared/ only and finds a
   key planted there; the administrators' bell names every file from both, says since when it was readable by the
   web service and that the fix is to move it into secrets/
Throwaway copies only. Run: .venv/bin/python tests/check_pipeline_secret_files.py"""
import fnmatch
import importlib.util
import json
import logging
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
DB_SRC = os.path.join(os.path.dirname(PLAT), "database")
sys.path.insert(0, PLAT)
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info != "" and not cond else ""), flush=True)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# what the throwaway copy of the pipeline never takes (any case, at any depth): every secret name of the one list
# (tests/_secret_names.py SECRET_NAMES: .env and its copies and swap files, env_backups/, secrets/, keys/, key,
# certificate and credential files), and the pipeline's data: its virtual environments, logs, shared files,
# quarantine, report folders, backups and state databases
sys.path.insert(0, HERE)
import _secret_names  # noqa: E402
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
SKIP = _secret_names.SECRET_NAMES + ("__pycache__", ".venv*", "logs", "shared", "quarantine", "*_backup", "backups",
                                     "*.sqlite", "*.sqlite-*")


def _skip(path, names):
    """shutil.copytree's ignore: every name matching SKIP, without regard to case (SKIP's patterns are lower case)."""
    return {n for n in names if any(fnmatch.fnmatchcase(n.lower(), s) for s in SKIP)}


PEM = "-----BEGIN " + "PRIVATE KEY-----\nmadeupmadeup\n-----END " + "PRIVATE KEY-----\n"     # made up, built here
if not os.path.isfile(os.path.join(DB_SRC, "secrets_gate.py")):
    ok("the pipeline's secrets_gate.py is beside the platform (database/)", False, DB_SRC)
    print(f"\n{checks - len(fails)} of {checks} checks passed; FAILED: {fails}")
    sys.exit(1)
W = Path(tempfile.mkdtemp(prefix="lg-secret-files-"))
try:
    sys.path.insert(0, DB_SRC)
    SG = load(os.path.join(DB_SRC, "secrets_gate.py"), "lg_check_secrets_gate")
    print("1. Staging: the pipeline's folder as the release ships it")
    has_list = os.path.isfile(os.path.join(DB_SRC, ".release_fingerprints"))
    if not has_list:
        if NO_SKIP:
            ok("the release's file list (database/.release_fingerprints) is there to compare with", False)
        print("  (no database/.release_fingerprints here: the shipped pipeline's own check is not run here)")
        NOT_HERE.append("1's check of the pipeline as shipped (no database/.release_fingerprints here)")
    else:
        r = SG.check(DB_SRC)
        ok("no file of the shipped pipeline looks like it holds a secret", r["ok"], [SG.message(f) for f in r["findings"]])
    p = W / "database"
    shutil.copytree(DB_SRC, p, ignore=_skip)
    (p / "deploy-key.pem").write_text(PEM)                 # outside .env, env_backups/ and secrets/
    (p / "secrets").mkdir(exist_ok=True)
    (p / "secrets" / "kept.pem").write_text(PEM)           # where it belongs
    r = SG.check(p)
    paths = {f["path"] for f in r["findings"]}
    ok("a copy with a key planted outside secrets/ fails the staging check", not r["ok"] and "deploy-key.pem" in paths, paths)
    ok("…and only the planted one (secrets/ is where keys belong)", "secrets/kept.pem" not in paths
       and (not has_list or paths == {"deploy-key.pem"}), paths)

    print("2. The end of a pipeline run")
    SH = load(str(p / "shared_files.py"), "lg_check_shared_files")
    lines = []

    class H(logging.Handler):
        def emit(self, rec):
            lines.append((rec.levelname, rec.getMessage()))
    lg = logging.getLogger("lg-check-secret-files")
    lg.addHandler(H())
    sys.path.insert(0, str(p))
    SH.after_run(p, p, {}, lg)
    sc = json.loads((p / "shared" / "secrets_check.json").read_text())
    ok("shared/secrets_check.json names the planted key", "deploy-key.pem" in {f["path"] for f in sc["findings"]}, sc)
    ok("the run's log names it as an error, with the fix", any(lv == "ERROR" and "deploy-key.pem" in m and "secrets/" in m
                                                               for lv, m in lines), lines[-5:])

    print("3. The platform's daily check, and the bell")
    plat = W / "platform"
    (plat / "data").mkdir(parents=True)
    os.environ["PIPELINE_DIR"] = str(p)
    (p / "shared" / "notes.txt").write_text("API_" + "TOKEN=made-up-token-value-1234\n")   # put into shared/ by hand
    import pipeline_secrets

    class Audit:
        rows = []

        def add(self, event, **kw):
            self.rows.append((event, kw))
    au = Audit()
    st = pipeline_secrets.daily(str(plat), au)
    dpaths = {f["path"] for f in (st.get("result") or {}).get("findings") or []}
    ok("the daily check runs over shared/ only and finds the file put there", st.get("checked") and st.get("shared_only")
       and "shared/notes.txt" in dpaths and "deploy-key.pem" not in dpaths, st)
    ok("…each finding once in the audit log", [e for e, kw in au.rows if e == "pipeline_secret_file"] == ["pipeline_secret_file"]
       and pipeline_secrets.daily(str(plat), au) and len(au.rows) == 1, au.rows)
    import system_alerts
    bell = [a for a in system_alerts.Alerts(str(plat), env={}).current() if a["key"].startswith("pipeline-secret:")]
    keys = {a["key"] for a in bell}
    ok("the bell has one alert per file: the planted key (from the run) and the file in shared/ (from the daily check)",
       any("deploy-key.pem" in k for k in keys) and any("shared/notes.txt" in k for k in keys), keys)
    one = next((a for a in bell if "deploy-key.pem" in a["key"]), {})
    ok("…it names the file, says since when it was readable by the web service, and the fix: move it into secrets/",
       "database/deploy-key.pem" in one.get("text", "") and "readable by the web service since it appeared" in one.get("text", "")
       and "secrets/" in one.get("text", "") and one.get("perms") == ("settings",), one)
    sh = next((a for a in bell if "shared/notes.txt" in a["key"]), {})
    ok("…a file in shared/: readable by the web service now", "has been readable by the web service since it appeared"
       in sh.get("text", ""), sh)

    print("4. A daily check that ends with an error")
    def unread(now=None):
        return [a for a in pipeline_secrets.bell(str(plat), now) if a["key"].startswith("pipeline-secrets-unread:")]
    ok("a check that ran: the bell does not say otherwise", not unread())
    was, pipeline_secrets.check_now = pipeline_secrets.check_now, lambda _b: (_ for _ in ()).throw(RuntimeError("made up"))
    pipeline_secrets.daily(str(plat), au)
    pipeline_secrets.check_now = was
    items = unread()
    ok("it did not run: the bell says so, with the reason, to administrators only", len(items) == 1
       and "the check did not run: RuntimeError" in items[0]["text"] and items[0]["perms"] == ("settings",), items)
    ok("…what it had found stays in the bell", any("shared/notes.txt" in a["key"] for a in pipeline_secrets.bell(str(plat))))
    noon = system_alerts.day_start(time.time()) + 43200
    ok("…one item a day, its time the day's start", unread(noon) == unread(noon + 60) and unread(noon)[0]["at"] == noon - 43200
       and unread(noon)[0]["key"] != unread(noon + 86400)[0]["key"] if unread(noon) else False)
    pipeline_secrets.daily(str(plat), au)
    ok("the next one that runs takes the words away", not unread())
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} secret-file checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
