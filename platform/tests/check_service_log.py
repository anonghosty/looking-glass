#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The service's own log.
1. a line that names a file whose name is not text is in an error log file set by hand (--error-logfile), as in the
   journal: gunicorn's own logger, started with gunicorn.conf.py, also after the file is opened again
2. work that a stop reaches is one plain line in the journal, not a failure with a traceback (stopping.py); any other error
   is as before. Read from the error output of a process that loads the web app as the service does
3. the web app loads and answers when none of static/data (the maps, the countries' names) can be read
Throwaway folders; no service, no database.
Run: ./tests/check_service_log.py"""
import io
import os
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from gunicorn.config import Config  # noqa: E402
from gunicorn.glogging import Logger  # noqa: E402
from gunicorn.http.wsgi import WSGIErrorsWrapper  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info != "" and not cond else ""), flush=True)


NAME = os.fsdecode(b"made-up-\xff.csv")
print("1. The error log file")
tmp = tempfile.mkdtemp(prefix="lg-service-log-")
try:
    cfg = Config()
    cfg.set("errorlog", os.path.join(tmp, "error.log"))
    cfg.set("workers", 1)
    server = type("Server", (), {"cfg": cfg, "log": Logger(cfg)})()
    runpy.run_path(os.path.join(ROOT, "gunicorn.conf.py"))["on_starting"](server)
    kept, sys.stderr = sys.stderr, io.StringIO()          # what logging itself says about a line it could not write

    def told(word):
        try:
            server.log.error("%s: cannot be read: %s", word, NAME)
            WSGIErrorsWrapper(cfg).write(f"{word}, during a request: {NAME}\n")
        except (UnicodeError, TypeError):                 # the line is lost, or gunicorn tries it again as bytes
            pass
        with open(cfg.errorlog, encoding="utf-8") as fh:
            return [x for x in fh.read().splitlines() if x.startswith(word) or f"{word}: " in x]
    first = told("first")
    server.log.reopen_files()
    again = told("again")
    sys.stderr = kept
    for label, lines in (("a file name that is not text", first), ("...and after the file was opened again", again)):
        ok(f"{label}: both lines are there, the name in plain characters", len(lines) == 2 and all("made-up-\\udcff.csv" in x for x in lines), lines)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("2. A stop that reaches work still running, as the service writes it: the web app's own loggers, in a process of its own")
CHILD = r'''
import logging, os, sys
sys.path.insert(0, sys.argv[1])
import lg_inproc
lg_inproc.platform_copy("lg-test-service-log")
from gunicorn.config import Config
from gunicorn.glogging import Logger
Logger(Config())                                  # what the service has set up before it loads the app
import app
import concurrent.futures.thread as pool
from concurrent.futures import ThreadPoolExecutor


def at_a_stop():
    pool._shutdown = True                         # what Python sets while it stops
    try:
        with ThreadPoolExecutor(max_workers=1) as ex:
            list(ex.map(str, [1]))
    finally:
        pool._shutdown = False


def made_up():
    raise ValueError("made up, interpreter shutdown")


for name, log in (("app", app.app.logger), ("management", logging.getLogger("management"))):
    for fn in (at_a_stop, made_up):
        print("==", name, fn.__name__, file=sys.stderr, flush=True)
        try:
            fn()
        except (RuntimeError, ValueError):
            log.exception("%s day load failed", name)
    print("==", name, "words", file=sys.stderr, flush=True)
    log.warning("%s look-up: %s", name, RuntimeError("cannot schedule new futures after interpreter shutdown"))
print("== end", file=sys.stderr, flush=True)
os._exit(0)
'''
r = subprocess.run([sys.executable, "-B", "-c", CHILD, os.path.join(ROOT, "tests")], capture_output=True, text=True, timeout=90,
                   stdin=subprocess.DEVNULL, env={**os.environ, "LG_QUIET": "1", "THREATMAP_SCHEDULE": "0"})
parts = {p.split("\n", 1)[0]: p.splitlines()[1:] for p in re.split(r"(?m)^== ", r.stderr)[1:]}
ok("the web app's process ran to its end", "end" in parts, r.stderr[-300:])
for name, front in (("app", r"\[[^\]]+\] WARNING in \S+: "), ("management", "")):
    lines = parts.get(f"{name} at_a_stop", [])
    ok(f"{name}: the line is in the journal, alone, no traceback", len(lines) == 1
       and re.fullmatch(front + f"{name} day load failed " + r"\(Looking Glass was stopping\)", lines[0]), lines)
    lines = parts.get(f"{name} words", [])
    ok(f"{name}: ...also when only the error's words are logged", len(lines) == 1 and lines[0].endswith(" (Looking Glass was stopping)"), lines)
    lines = parts.get(f"{name} made_up", [])
    ok(f"{name}: any other error is as before, with its traceback", len(lines) > 2 and lines[0].endswith(f"{name} day load failed")
       and lines[1].startswith("Traceback") and lines[-1] == "ValueError: made up, interpreter shutdown", lines)

print("3. The web app without static/data: the maps and the countries' names")
CHILD = r'''
import builtins, os, sys
sys.path.insert(0, sys.argv[1])
import lg_inproc
lg_inproc.platform_copy("lg-test-no-maps")
real, asked = builtins.open, set()


def without(file, *a, **k):
    if isinstance(file, (str, os.PathLike)) and "/static/data/" in os.fspath(file):
        asked.add(os.path.basename(os.fspath(file)))
        raise FileNotFoundError(2, "made up: not there", os.fspath(file))
    return real(file, *a, **k)


builtins.open = without
import app
c = app.app.test_client()
print("== answers", *(c.get(p, base_url="http://127.0.0.1").status_code for p in ("/healthz", "/login")), "index.json" in asked, flush=True)
os._exit(0)
'''
r = subprocess.run([sys.executable, "-B", "-c", CHILD, os.path.join(ROOT, "tests")], capture_output=True, text=True, timeout=90,
                   stdin=subprocess.DEVNULL, env={**os.environ, "LG_QUIET": "1", "THREATMAP_SCHEDULE": "0"})
ok("it loads and answers /healthz and /login, and the list of countries was asked for", "== answers 200 200 True" in r.stdout, r.stdout[-200:] + r.stderr[-1500:])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
