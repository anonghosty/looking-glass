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
   with shared/, lib/ or the settings closed to this account (the pipeline runs under another one): every reader answers
   "nothing", none raises, also where Path.exists() raises as on Python 3.12 and 3.13, and the pages and the bell say
   that the folder cannot be read and what to do
   with a folder or a module in shared/ that a further account could change (deploy/trusted_place.py): nothing of it is loaded,
   and the pages say so; with one account every module is loaded, with no word said
3. the rule over the whole platform: no module but pipeline_link.py names a file of the pipeline's folder
   (.mail_state.sqlite, pipeline_status.json, quarterly_purge_status.json, web_settings.json, .pipeline.lock) or
   reads its held reports or .env itself; the daily code check takes the pipeline's code check from shared/. One named
   exception, BACKUP_OPENS: what backup_pipeline.py opens itself, each with its reason; anything more there is found. The
   mail record has one name in the pipeline, pipeline_link.py, deploy/service_unit.py and deploy/stale_files.py
Run: .venv/bin/python tests/check_pipeline_shared_reads.py"""
import ast
import importlib.util
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
DB_SRC = os.path.join(os.path.dirname(PLAT), "database")
sys.path[:0] = [PLAT, HERE]
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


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


# what opens a file by its path, and the mail record's name: called, handed on or renamed, each mention counts
OPENING = {"open", "FileIO", "connect", "read_text", "read_bytes", "copyfile", "copy2", "run", "Popen", "check_output", "read_own", "keep_copy",
           "MAIL_RECORD"}
# The one exception: the pipeline's own archive holds its .env and key files, which pipeline_link never opens (the web service must
# not see them). It runs by hand or in the daily backup's unit, which binds exactly these files, read-only (service_unit.py).
BACKUP_OPENS = {
    "<module>: pipeline_link.MAIL_RECORD": "the mail record's name in the archive; pipeline_link reads the record (mail_record)",
    "read_own: os.open": "the .env and the key files in secrets/: this account's own, never through a link",
    "pack: read_own": "the .env and the key files a setting names (service_unit.pipeline_backup_files)",
    "pack: tarfile.open": "the archive, a stream",
    "unpack: tarfile.open": "the archive, in memory",
    "put: os.open": "a restore, by hand as the pipeline's account: writes the file it puts back",
    "restore_one: read_own": "a restore: the .env or key file that is there, compared before it is replaced",
    "restore_one: _deploy('env_backups').keep_copy": "a restore with --replace: a copy of the file it replaces, the mail record too"}


def opens(text):
    """["function: what"] for each mention of OPENING in a module, in order."""
    out = []

    def look(node, where):
        for n in ast.iter_child_nodes(node):
            here = n.name if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) else where
            if (getattr(n, "attr", None) or getattr(n, "id", None)) in OPENING:
                out.append(f"{here}: {ast.unparse(n)}")
            if isinstance(n, ast.alias) and n.name.rpartition(".")[2] in OPENING:
                out.append(f"{here}: import {n.name}")
            look(n, here)
    look(ast.parse(text), "<module>")
    return out


def record_names(text):
    """Every name of the mail record, or of a file beside it, that a module writes itself."""
    return {n.value for n in ast.walk(ast.parse(text)) if isinstance(n, ast.Constant) and str(n.value).startswith(".mail_state")}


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
    for n in ("shared_files.py", "trusted_place.py", "secrets_gate.py", "mail_auth.py", "worker_settings.py", "web_settings.py", "switches.py"):
        if n != "trusted_place.py" or os.path.exists(os.path.join(DB_SRC, n)):       # an older release has none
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
    con.execute("CREATE TABLE mail_auth_past (month TEXT, result TEXT, action TEXT, count INTEGER)")
    con.execute("INSERT INTO mail_auth_past VALUES ('2026-08', 'none', 'quarantined', 3)")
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
    ok("…the monthly number of removed quarantine records kept (sender_audit shows it)",
       "mail_auth_past" in tables and c.execute("SELECT month, count FROM mail_auth_past").fetchall() == [("2026-08", 3)], sorted(tables))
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
    p0 = W / "database0"                                  # a pipeline's folder without shared/
    p0.mkdir()
    (p0 / "shadowserver_pipeline.py").write_text("# stand-in\n")
    ok("no pipeline (None, an empty name), and one without shared/ and the module: no module, nothing raises",
       [PL.module(x, "mail_auth") for x in (None, "", p0, str(p0))] == [None] * 4)
    shutil.copy(os.path.join(DB_SRC, "mail_auth.py"), p0 / "mail_auth.py")
    ok("…the module there: read from the pipeline's own folder", hasattr(PL.module(p0, "mail_auth"), "held"))

    print("2b. A shared/ this account may not read: said truly, and nothing raises")
    closed_words = "cannot read the pipeline's shared/ folder"
    p3 = W / "database3"
    (p3 / "shared" / "lib").mkdir(parents=True)
    for f in [x for x in (p / "shared").rglob("*") if x.is_file()]:
        shutil.copy(f, p3 / "shared" / f.relative_to(p / "shared"))
    os.environ["PIPELINE_DIR"] = str(p3)
    import job_schedule
    import library_supply
    import pipeline_secrets
    import system_alerts

    def as_on_312(name, real=os.stat):
        """Path.exists, is_file and is_dir as Python 3.12 and 3.13 have them: a refused look raises PermissionError."""
        def look(self, *_a, **_k):
            try:
                st = real(self)
            except PermissionError:
                raise
            except OSError:
                return False
            return {"exists": True, "is_file": stat.S_ISREG(st.st_mode), "is_dir": stat.S_ISDIR(st.st_mode)}[name]
        return look

    def bell_says():
        return [a for a in system_alerts.Alerts(str(plat), env={}).current(time.time()) if a["key"].startswith("pipeline-unreadable")]

    def lock_said():
        """Is it said that the run lock cannot be read (never "no run")?"""
        try:
            job_schedule.pipeline_running(str(plat))
        except job_schedule.PipelineBusy as e:
            return str(e) == job_schedule.UNREADABLE_TEXT
        return False

    readers = {"find_dir": lambda: PL.find_dir(str(plat)) == p3.resolve(), "settings": lambda: PL.settings(p3) == {},
               "has_settings": lambda: not PL.has_settings(p3), "api_key_set": lambda: not PL.api_key_set(p3),
               "mail_auth": lambda: PL.mail_auth(p3) is None, "worker_settings": lambda: PL.worker_settings(p3) is None,
               "pipeline_status": lambda: PL.pipeline_status(p3) is None, "purge_status": lambda: PL.purge_status(p3) == {},
               "held": lambda: PL.held(p3) == [], "confirmed_ids": lambda: PL.confirmed_ids(p3) == set(),
               "report_files": lambda: PL.report_files(p3) is None, "storage_row": lambda: PL.storage_row(p3) is None,
               "code_check": lambda: closed_words in PL.code_check(p3)["why"],
               "library_supply.events": lambda: library_supply.events(str(plat)) == [],
               "job_schedule.pipeline_running": lock_said,
               "pipeline_secrets.check_now": lambda: closed_words in pipeline_secrets.check_now(str(plat))["why"],
               "Reports not loaded": lambda: closed_words in (reports_not_loaded.listing(str(plat), 0).get("message") or ""),
               "the task monitor's row": lambda: any(closed_words in r["detail"] for r in task_monitor._at_rest(str(plat / "data"), p3)["rows"]),
               "the bell": lambda: [closed_words in a["text"] for a in bell_says()] == [True]}

    def wrong():
        """{reader: what it did instead} of every reader that raised or answered something else."""
        reports_not_loaded._CACHE.clear()
        task_monitor._AT_REST.update(at=0.0, data=None)
        PL._mods.clear()
        out = {}
        for name, fn in readers.items():
            try:
                if not fn():
                    out[name] = "another answer"
            except Exception as e:                        # noqa: BLE001  (the finding itself)
                out[name] = repr(e)[:90]
        return out
    with mock.patch.object(PL, "unreadable", side_effect=PL.unreadable) as asked:
        ok("an open shared/: the bell does not speak of it, and does not ask while the last run can be read",
           bell_says() == [] and asked.call_count == 0, (bell_says(), asked.call_count))
        os.environ["PIPELINE_DIR"] = str(W / "nowhere")
        alone = system_alerts.Alerts(str(W / "alone" / "platform"), env={})       # nothing beside it either
        got = [a for a in alone.current(time.time()) if a["key"].startswith("pipeline")]
        ok("no pipeline on this server: no such item, nothing raises", PL.find_dir(alone.base_dir) is None and got == []
           and not any(asked(x) for x in (None, "")), got)
        os.environ["PIPELINE_DIR"] = str(p3)
    if os.geteuid() == 0:
        NOT_HERE.append("2b, a shared/ this account may not read (root reads every file)")
    else:
        os.chmod(p3 / "shared", 0)
        hidden.append(p3 / "shared")
        got = wrong()
        ok(f"every reader says so or answers nothing (this is Python {sys.version_info[0]}.{sys.version_info[1]})", not got, got)
        with mock.patch.multiple(Path, **{n: as_on_312(n) for n in ("exists", "is_file", "is_dir")}):
            try:
                (p3 / "shared" / "lib" / "mail_auth.py").exists()
                raised = False
            except PermissionError:
                raised = True
            got = wrong()
        ok("…also where Path.exists() raises PermissionError, as on Python 3.12 and 3.13", raised and not got, (raised, got))
        import auth
        al = system_alerts.Alerts(str(plat), env={})
        seen = {r for r in auth.DEFAULT_ROLES if any(i["id"].startswith("sys:pipeline-unreadable:") for i in al.for_user(
            "ann", has_perm=lambda p_, r=r: p_ in auth.DEFAULT_ROLES[r]))}
        ok("…the bell shows it to administrators and to no other role", {"admin", "management", "analyst", "researcher", "auditor",
           "advisor", "external"} <= set(auth.DEFAULT_ROLES) and seen == {"admin"}, (seen, sorted(auth.DEFAULT_ROLES)))
        os.chmod(p3 / "shared", 0o700)
        for part in ("lib", "web_settings.json"):
            os.chmod(p3 / "shared" / part, 0)
            hidden.append(p3 / "shared" / part)
            ok(f"…only {part} closed: the pages say it", closed_words in PL.not_written(p3), PL.not_written(p3))
            os.chmod(p3 / "shared" / part, 0o700)

    print("2c. A folder a further account could change: its modules are not loaded, and the pages say it")
    p4 = W / "database4"
    shutil.copytree(p / "shared", p4 / "shared")
    lib = p4 / "shared" / "lib"
    ok("one account: every module of shared/lib/ is loaded, the settings are there, nothing is said", all(PL.module(p4, n) for n in (
       "mail_auth", "worker_settings", "secrets_gate", "switches")) and PL.has_settings(p4) and PL.not_written(p4) == PL.NOT_WRITTEN,
       getattr(PL, "code_why", lambda _p: "")(p4))
    not_used = getattr(PL, "NOT_USED", "(no such text)")
    import net_drift
    vals = {"IMAP_VERIFY_TLS": "false", "MAIL_AUTH": "perhaps", "MONGO_BIND": "192.0.2.9"}
    (p4 / "shared" / "web_settings.json").write_text(json.dumps({"values": vals, "api_key_set": True, "written_at": "2026-12-25"}))

    def shown():
        """What is said of the pipeline's files and settings: Reports not loaded, three of the bell's lines, the address check."""
        os.environ["PIPELINE_DIR"] = str(p4)
        reports_not_loaded._CACHE.clear()
        r_ = reports_not_loaded.listing(str(plat), 0)
        with mock.patch.object(unused_reports, "arrivals", return_value={"made_up": 1}), mock.patch.object(unused_reports, "why_unused", return_value="x"):
            more = len(unused_reports.unused(str(plat), time.time(), {}))
        al_ = system_alerts.Alerts(str(plat), env={})
        return (r_["total"], r_.get("message", ""), al_.mail_tls_off(), len(al_._unclear_switches(time.time())), more,
                [d_["key"].split(":")[0] for d_ in net_drift.drift(str(plat), {"192.0.2.10"}, {})])
    ok("…its files are listed, and the bell and the address check speak of its settings", shown() == (1, "", True, 1, 1, ["mongo-bind"]), shown())
    for x in (p4, p4 / "shared", lib, lib / "worker_settings.py"):
        was = stat.S_IMODE(os.stat(x).st_mode)
        os.chmod(x, was | 0o002)
        got = [PL.mail_auth(p4), PL.has_settings(p4), PL.not_written(p4)]
        said_ = shown()
        os.chmod(x, was)
        ok("…and none of its files is listed, none of its settings spoken of", said_ == (0, not_used, False, 0, 0, []), said_)
        ok(f"every account can write {x.relative_to(W)}: no module, no settings, and the pages say why", got == [None, False, not_used], got)
    (lib / "hmac").mkdir(mode=0o777)
    os.chmod(lib / "hmac", 0o777)
    (lib / "hmac.py").write_text("")
    ok("…a folder with a module's name that every account can write: the same", PL.mail_auth(p4) is None and PL.not_written(p4) == not_used)
    (lib / "hmac").rmdir()
    (lib / "hmac.py").unlink()
    (lib / "switches.py").rename(p4 / "elsewhere.py")
    (lib / "switches.py").symlink_to(p4 / "elsewhere.py")
    ok("…a module that is a link: the same", PL.mail_auth(p4) is None and PL.not_written(p4) == not_used)
    (lib / "switches.py").unlink()
    (p4 / "elsewhere.py").rename(lib / "switches.py")
    ok("…all of it put right: loaded again", PL.mail_auth(p4) is not None and PL.has_settings(p4))
    os.chmod(p4 / "shared", 0o777)
    ok("…the daily content check says it too, and runs nothing", os.environ.update(PIPELINE_DIR=str(p4)) is None
       and pipeline_secrets.check_now(str(plat)) == {"checked": False, "why": not_used, "result": None}, pipeline_secrets.check_now(str(plat)))
    os.chmod(p4 / "shared", 0o700)

    print("3. The rule over the whole platform")
    names = {".mail_state.sqlite", "pipeline_status.json", "quarterly_purge_status.json", "web_settings.json", ".pipeline.lock"}
    found = []
    for f in sorted(os.listdir(PLAT)):
        if not f.endswith(".py") or f == "pipeline_link.py":
            continue
        text = Path(PLAT, f).read_text(encoding="utf-8")
        tree = ast.parse(text)
        if f != "backup_pipeline.py":
            found += [f"{f}: {x}" for x in opens(text) if "MAIL_RECORD" in x]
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
    backup = Path(PLAT, "backup_pipeline.py").read_text(encoding="utf-8")
    ok("…but the pipeline's own backup, which opens exactly what BACKUP_OPENS names", sorted(opens(backup)) == sorted(BACKUP_OPENS),
       sorted(set(opens(backup)) ^ set(BACKUP_OPENS)) or opens(backup))
    by_name = "pipeline_link.mail_record(os.path.dirname(path)) if name == RECORD else read_own(path)"
    for what, planted in (
            ("the mail record opened", backup + "\n\ndef new(d):\n    with open(os.path.join(d, RECORD), 'rb') as f:\n        return f.read()\n"),
            ("...as a database", backup + "\n\ndef new(d):\n    import sqlite3\n    return sqlite3.connect(os.path.join(d, RECORD))\n"),
            ("...through a Path", backup + "\n\ndef new(d):\n    return (d / RECORD).read_bytes()\n"),
            ("...in pack, beside the right way", backup.replace(by_name, f"open(path, 'rb').read() if name == RECORD else {by_name}")),
            ("...in pack, as .env is read", backup.replace(by_name, "read_own(path) if name == RECORD else read_own(path)"))):
        ok(f"…a direct read planted there is found: {what}", planted != backup and sorted(opens(planted)) != sorted(BACKUP_OPENS))
    unit = Path(PLAT, "deploy", "service_unit.py").read_text(encoding="utf-8")
    said = [record_names(x) for x in (Path(DB_SRC, "shadowserver_pipeline.py").read_text(encoding="utf-8"), unit,
                                      Path(PLAT, "deploy", "stale_files.py").read_text(encoding="utf-8"))]
    ok("the mail record has one name in the pipeline, pipeline_link.py, service_unit.py and stale_files.py (its journal too)",
       said == [{PL.MAIL_RECORD}, {PL.MAIL_RECORD}, {PL.MAIL_RECORD, PL.MAIL_RECORD + "-journal"}], said)
    ok("…another one in service_unit.py is found", record_names(unit.replace(PL.MAIL_RECORD, ".mail_state.db", 1)) != {PL.MAIL_RECORD})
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
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
