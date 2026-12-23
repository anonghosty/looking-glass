#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform reads the database pipeline through its shared/ folder only (pipeline_link.py), as its units see it:
1. a stand-in pipeline whose shared/ is written by the pipeline's own shared_files.py, with a DIFFERENT file at each old
   place (web_settings.json, pipeline_status.json, the purge record, the mail state in the data folder) and every
   other file of the folder unreadable (mode 000, as the units hide them): every reader returns what shared/ holds -
   the settings, the last run (the bell), the purge record (Settings, Workers), the held reports, the mail state's
   copy (without the mailbox reader's tables, api_files cut to at/file/bytes, no free page left), the report files (Reports not loaded, the bell's unused reports), the run lock, the library check's report,
   the report copies' at-rest row, and the pipeline's modules come from shared/lib/
2. with shared/ empty (an installation updated, before the pipeline's first run): the pages say plainly that the
   pipeline has not written its shared files yet
3. the rule over the whole platform: no module but pipeline_link.py names a file of the pipeline's folder
   (.mail_state.sqlite, pipeline_status.json, quarterly_purge_status.json, web_settings.json, .pipeline.lock) or
   reads its held reports or .env itself; the daily code check takes the pipeline's code check from shared/
Run: .venv/bin/python tests/check_pipeline_shared_reads.py"""
import ast
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
DB_SRC = os.path.join(os.path.dirname(PLAT), "database")
sys.path.insert(0, PLAT)
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def load(name):
    spec = importlib.util.spec_from_file_location(f"lg_check_{name}", os.path.join(DB_SRC, f"{name}.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


if not os.path.isfile(os.path.join(DB_SRC, "shared_files.py")):
    ok("the pipeline's shared_files.py is beside the platform (database/)", False, DB_SRC)
    print(f"\n{checks - len(fails)} of {checks} checks passed; FAILED: {fails}")
    sys.exit(1)

W = Path(tempfile.mkdtemp(prefix="lg-shared-reads-"))
hidden = []
try:
    plat = W / "platform"
    (plat / "data").mkdir(parents=True)
    p = W / "database"
    p.mkdir()
    for n in ("shared_files.py", "secrets_gate.py", "mail_auth.py", "worker_settings.py", "web_settings.py", "switches.py"):
        shutil.copy(os.path.join(DB_SRC, n), p / n)
    (p / "shadowserver_pipeline.py").write_text("# stand-in\n")
    (p / ".env").write_text("MAIL_AUTH=log\nREPORT_SOURCE=api\nIMAP_PASSWORD=made-up-pass\n")
    (p / "pipeline_status.json").write_text(json.dumps({"finished": int(time.time()) - 60, "ok": False, "file_errors": 7}))
    (p / "quarterly_purge_status.json").write_text(json.dumps({"last": {"quarter": "2026Q1", "made_up": "shared"}}))
    (p / "suspected-packages.json").write_text(json.dumps({"events": [{"id": "made-up-1", "time": "2026-11-30T00:00:00Z"}]}))
    for d, n in (("sorting_backup/scan_ssl", time.strftime("%Y-%m-%d", time.gmtime()) + "-scan_ssl-example-geo.csv"),
                 ("attachments_backup", "2026-11-28-scan_x-4242-zz_tld-rhost.csv")):
        (p / d).mkdir(parents=True, exist_ok=True)
        (p / d / n).write_text("ip\n")
    q = p / "quarantine" / "mail_auth" / "20261128-made-up"
    q.mkdir(parents=True)
    (q / "meta.json").write_text(json.dumps({"key": "made-up-key-1", "links": [], "files": []}))
    con = sqlite3.connect(str(p / ".mail_state.sqlite"))
    con.execute("CREATE TABLE marker (v TEXT)")
    con.execute("INSERT INTO marker VALUES ('shared copy')")
    # the mailbox reader's tables and api_files as the pipeline makes them (mail_sources.MailState, report_api.Files)
    con.execute("CREATE TABLE messages (key TEXT PRIMARY KEY, done_at TEXT)")
    con.execute("CREATE TABLE links (url TEXT PRIMARY KEY, file TEXT, done_at TEXT)")
    con.execute("CREATE TABLE files (file TEXT PRIMARY KEY, key TEXT, done_at TEXT)")
    con.execute("CREATE TABLE refetched (file TEXT PRIMARY KEY, times INTEGER, last_at TEXT)")
    con.execute("CREATE TABLE api_files (file TEXT PRIMARY KEY, id TEXT, day TEXT, report TEXT, type TEXT, bytes INTEGER, "
                "sha256 TEXT, at TEXT)")
    TOKEN, API_ID = "made-up-token-4242", "made-up-api-id-4242"
    con.execute("INSERT INTO links VALUES (?, ?, ?)", (f"https://dl.example.org/get?t={TOKEN}", "a.csv", "2026-12-01"))
    con.execute("INSERT INTO messages VALUES (?, ?)", (f"msg-{TOKEN}", "2026-12-01"))
    con.execute("INSERT INTO files VALUES (?, ?, ?)", ("a.csv", f"msg-{TOKEN}", "2026-12-01"))
    con.execute("INSERT INTO refetched VALUES (?, ?, ?)", (f"b-{TOKEN}.csv", 1, "2026-12-01"))
    con.execute("INSERT INTO api_files VALUES (?, ?, ?, ?, ?, ?, ?, ?)", ("2026-12-01-scan_x-example-geo.csv", API_ID,
                "2026-12-01", "scan_x", "csv", 123, "0" * 64, "2026-12-01T06:00:00"))
    con.commit()
    con.close()
    sys.path.insert(0, str(p))
    WS = load("web_settings")
    WS.write(p / ".env")                                   # into shared/, as the pipeline does
    SH = load("shared_files")
    res = SH.export(p, p, {})
    (p / "shared" / ".pipeline.lock").write_text("")      # as run.sh makes it
    ok("the stand-in pipeline's shared/ is written (shared_files.export)", not [k for k, v in res.items() if v == "error"], res)
    # as an older release left it (755, 644), then closed by one run: every reader below reads the closed folder
    beside = W / "beside"
    (beside / "deploy").mkdir(parents=True)
    (beside / "data").mkdir()
    for n in ("app.py", "deploy/stale_files.py"):
        (beside / n).write_text("# stand-in\n")
    s = p / "shared"
    for x in [s, *s.rglob("*")]:
        os.chmod(x, 0o755 if x.is_dir() else 0o644)
    closed = SH.settle(p, {"PLATFORM_DIR": str(beside)})
    modes = {str(x.relative_to(p)): oct(x.stat().st_mode & 0o777) for x in [s, *s.rglob("*")]}
    ok("one run closes a 755/644 folder of an older release: 700 and 600 (one account)", closed is True
       and all(m == ("0o700" if n in ("shared", "shared/lib") else "0o600") for n, m in modes.items()), modes)
    # the old places now say something else, and every file but shared/ is out of reach, as in the units
    (p / "web_settings.json").write_text(json.dumps({"values": {"MAIL_AUTH": "decoy"}, "api_key_set": True}))
    (p / "pipeline_status.json").write_text(json.dumps({"finished": 1, "ok": True, "decoy": True}))
    (p / "quarterly_purge_status.json").write_text(json.dumps({"last": {"made_up": "decoy"}}))
    if os.geteuid() != 0:
        for x in p.iterdir():
            if x.name not in ("shared",) and not x.is_symlink():          # (the run lock is in shared/ too)
                os.chmod(x, 0)
                hidden.append(x)
    os.environ["PIPELINE_DIR"] = str(p)
    import pipeline_link as PL

    print("1. Every reader takes shared/")
    pdir = PL.find_dir(str(plat))
    ok("the pipeline is found by its shared/ folder (its own files are out of reach)", pdir == p.resolve(), pdir)
    ok("shared mode", PL.shared_mode(pdir))
    ok("the settings come from shared/web_settings.json", PL.settings(pdir).get("MAIL_AUTH") == "log"
       and PL.api_key_set(pdir) is False, PL.settings(pdir))
    st = PL.pipeline_status(pdir)
    ok("the last run from shared/pipeline_status.json", st and st.get("file_errors") == 7 and not st.get("decoy"), st)
    import system_alerts
    A = system_alerts.Alerts(str(plat), env={})
    ok("the bell reads the same (Alerts._pipeline_status)", (A._pipeline_status() or {}).get("file_errors") == 7)
    ok("…and says the run had problems", any(a["key"].startswith("pipeline-failed") for a in A.current()))
    ok("the purge record from shared/", PL.purge_status(pdir).get("last", {}).get("made_up") == "shared", PL.purge_status(pdir))
    import quarterly
    ok("…as Settings shows it (quarterly.pipeline_purge)", quarterly.pipeline_purge(str(plat)).get("last", {}).get("made_up") == "shared")
    held = PL.held(pdir)
    ok("the held reports from shared/held.json", [h[0].name for h in held] == ["20261128-made-up"], held)
    db = PL.mail_state_path(pdir)
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    ok("the mail state is shared/'s copy", str(db).endswith("shared/mail_state.sqlite")
       and c.execute("SELECT v FROM marker").fetchone() == ("shared copy",), db)
    # what the platform never reads is not in the copy (shared_files.copy_sqlite, review 2026-12-15)
    tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    ok("…without the mailbox reader's tables (links with its download URLs, messages, files, refetched)",
       not tables & {"links", "messages", "files", "refetched"}, sorted(tables))
    ok("…api_files with at, file and bytes only, its rows kept (as sender_audit reads them)",
       sorted(r[1] for r in c.execute("PRAGMA table_info(api_files)")) == ["at", "bytes", "file"]
       and c.execute("SELECT at, file, bytes FROM api_files").fetchall() == [("2026-12-01T06:00:00", "2026-12-01-scan_x-example-geo.csv", 123)],
       [r[1] for r in c.execute("PRAGMA table_info(api_files)")])
    ok("…no free page left (VACUUM after the cut)", c.execute("PRAGMA freelist_count").fetchone() == (0,),
       c.execute("PRAGMA freelist_count").fetchone())
    raw = Path(db).read_bytes()
    ok("…and no dropped value in the file's bytes (download URL, message key, API id)",
       TOKEN.encode() not in raw and API_ID.encode() not in raw)
    c.close()
    ma = PL.mail_auth(pdir)
    ok("the pipeline's mail_auth module comes from shared/lib/", ma is not None and "/shared/lib/" in ma.__file__,
       getattr(ma, "__file__", None))
    import job_schedule
    ok("the run lock is shared/.pipeline.lock", str(job_schedule.pipeline_lock_path(str(plat))).endswith("shared/.pipeline.lock"))
    with job_schedule.pipeline_paused(str(plat)) as held_lock:
        ok("…and the platform can hold it (pause the pipeline)", held_lock is True, held_lock)
    import library_supply
    ok("the library check's report is read from shared/", any(d.endswith("/shared") for d in library_supply.report_dirs(str(plat)))
       and any(e.get("id") == "made-up-1" for e in library_supply.events(str(plat))), library_supply.report_dirs(str(plat)))
    import reports_not_loaded
    rl = reports_not_loaded.listing(str(plat), 0)
    ok("Reports not loaded lists the files from shared/report_files.json", rl.get("found") and rl.get("total") == 1
       and rl["groups"][0]["kind"] == "tld", rl)
    import unused_reports
    got = unused_reports.arrivals("", time.time(), PL.report_files(pdir))
    ok("the unused reports count the arrivals from the same list", got.get("scan_ssl") == 1, got)
    import task_monitor
    rows = task_monitor._at_rest(str(plat / "data"), pdir)["rows"]
    ok("the report copies' at-rest row is the pipeline's (shared/storage.json), or says it is not written",
       any(r["what"] == "Report copies (the pipeline)" for r in rows), rows)

    print("2. Before the pipeline's first run after the update: said plainly")
    p2 = W / "database2"
    (p2 / "shared").mkdir(parents=True)
    os.environ["PIPELINE_DIR"] = str(p2)
    reports_not_loaded._CACHE.clear()
    ok("the pipeline is still found (its shared/ folder is there)", PL.find_dir(str(plat)) == p2.resolve())
    ok("no settings yet", PL.has_settings(p2) is False and "has not written its shared files yet" in PL.NOT_WRITTEN)
    rl = reports_not_loaded.listing(str(plat), 0)
    ok("Reports not loaded says the shared files are not written yet", rl.get("not_written") is True
       and "has not written its shared files yet" in (rl.get("message") or ""), rl)
    ok("nothing else is read meanwhile (no last run, no held report)", PL.pipeline_status(p2) is None and PL.held(p2) == [])

    print("3. The rule over the whole platform")
    names = {".mail_state.sqlite", "pipeline_status.json", "quarterly_purge_status.json", "web_settings.json", ".pipeline.lock"}
    found = []
    for f in sorted(os.listdir(PLAT)):
        if not f.endswith(".py") or f == "pipeline_link.py":
            continue
        tree = ast.parse(open(os.path.join(PLAT, f), encoding="utf-8").read())
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs and n.value in names:
                found.append(f"{f}: {n.value!r}")
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "held" \
                    and "data_dir" in ast.unparse(n):
                found.append(f"{f}: {ast.unparse(n)[:80]}")
            if isinstance(n, ast.Call) and ast.unparse(n.func) == "pipeline_link.read_env":
                found.append(f"{f}: {ast.unparse(n)[:80]}")
    ok("no platform module reads a file of the pipeline's folder itself (only pipeline_link does)", not found, found)
    ci = open(os.path.join(PLAT, "code_integrity.py"), encoding="utf-8").read()
    ok("the daily code check takes the pipeline's code check from shared/ (pipeline_link.code_check)",
       "pipeline_link.code_check(" in ci, "code_integrity.py does not call pipeline_link.code_check yet")
finally:
    for x in hidden:
        try:
            os.chmod(x, 0o700)
        except OSError:
            pass
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} shared-read checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
