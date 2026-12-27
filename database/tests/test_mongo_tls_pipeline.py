#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline checks the certificate rules for a MongoDB on another computer once a run (mongo_tls_rules, with the
platform's deploy/mongo_tls_check.py beside it), so a computer with the pipeline only is checked too: a rule not met
is a log ERROR and a run error (the run's status and the bell); a MongoDB on this computer is not checked; without the
check beside it, a warning says the rules were not checked. A made-up private address; nothing is connected to.
Run: python3 tests/test_mongo_tls_pipeline.py"""
import logging
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


import shadowserver_pipeline as sp  # noqa: E402


class Grab(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append((record.levelname, record.getMessage()))


g = Grab()
sp.log.addHandler(g)
plain = {"MONGO_HOST": "10.0.0.5", "MONGO_PORT": "27017", "MONGO_TLS": "0", "MONGO_ALLOW_PLAINTEXT": ""}
# the platform's check of this copy (PLATFORM_DIR, else beside the pipeline). Whether its code may be started depends on who can write
# above this copy, and has its own rows (test_shared_files.py, part 8)
TOOL = next((t for d in (os.environ.get("PLATFORM_DIR"), os.path.join(os.path.dirname(HERE), "platform")) if d
             for t in [Path(d) / "deploy" / "mongo_tls_check.py"] if t.is_file()), None)
ok("the platform's check is found beside the pipeline", TOOL is not None)
real_question = sp.shared_files.platform_code
sp.shared_files.platform_code = lambda *_a: (TOOL, "")
with mock.patch.dict(os.environ, plain):
    st = Counter()
    go_on = sp.mongo_tls_rules(st)
    errors, warnings = sp.run_problems(st)
ok("a HARD rule not met (plain text without the opt-in): nothing is loaded this run (False)", go_on is False)
ok("plain text to a MongoDB on another computer: a run error (mongo_tls) with the reason and the fix",
   any(e["key"] == "mongo_tls" and "MONGO_TLS is off" in e["text"] and "Fix:" in e["text"] for e in errors),
   str(errors))
ok("...and an ERROR line in the pipeline's log", any(lv == "ERROR" and "[TLS] MongoDB certificate" in m for lv, m in g.lines),
   str(g.lines[-3:]))
ok("...the run counts as failed (run_errors)", sp.run_errors(st) >= 1)
g.lines.clear()
with mock.patch.dict(os.environ, dict(plain, MONGO_ALLOW_PLAINTEXT="1")):
    st = Counter()
    go_on = sp.mongo_tls_rules(st)
    errors, warnings = sp.run_problems(st)
ok("a WARN finding (MONGO_ALLOW_PLAINTEXT=1, a weaker setting): the run loads (True), no error",
   go_on is True and not st.get("mongo_tls_problems") and not errors, str(dict(st)))
ok("...a run warning (mongo_tls_soon) and a WARNING line in the log, with the fix",
   any(w["key"] == "mongo_tls_soon" and "MONGO_ALLOW_PLAINTEXT=1" in w["text"] and "Fix:" in w["text"] for w in warnings)
   and any(lv == "WARNING" and "MONGO_ALLOW_PLAINTEXT=1" in m for lv, m in g.lines), str(warnings))
with mock.patch.dict(os.environ, dict(plain, MONGO_HOST="127.0.0.1")):
    st = Counter()
    sp.mongo_tls_rules(st)
ok("a MongoDB on this computer: nothing checked, nothing said", not st, str(dict(st)))
sp.shared_files.platform_code = real_question
with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, dict(plain, PLATFORM_DIR="")):
    st = Counter()
    sp.mongo_tls_rules(st, project_dir=os.path.join(t, "database"))
    errors, warnings = sp.run_problems(st)
ok("without the check beside the pipeline: a warning that the rules were not checked (never silent)",
   any(w["key"] == "mongo_tls_unchecked" for w in warnings) and not errors, str(warnings))
src = open(os.path.join(HERE, "shadowserver_pipeline.py"), encoding="utf-8").read()
ok("the run checks them before it loads, and does not load on a HARD finding",
   'if args.stage in ("all", "load") and not tls_rules_met():' in src
   and src.find("and not tls_rules_met():") < src.find("load_into_mongo(s, stats)", src.find("and not tls_rules_met():")))

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
