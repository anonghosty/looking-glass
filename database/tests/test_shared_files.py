#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""shared/ (shared_files.py) and the content check of the pipeline's folder (secrets_gate.py), in a temporary folder
with made-up values only:
1. the end of a run (after_run) writes every shared file the platform reads: shared/ 755, each file 644, the run lock
   shared/.pipeline.lock (one file; a top-level .pipeline.lock is the old, dead one), the pipeline's modules in
   shared/lib/; a name not on the list is refused
2. the content check at the end of a run: a key file, a copied .env, a token or a password with a value anywhere in
   the folder outside .env, env_backups/ and secrets/ is a finding (logged as an error, in shared/secrets_check.json);
   the same in .env, env_backups/ and secrets/ is not; a file the release ships, as shipped, is not; in the report
   folders only names count
3. shared/ itself: a file that is not one of the shared files, a JSON file that does not parse, or a shared file that
   cannot be read is a finding
4. run.sh from cron's environment (PATH=/usr/bin:/bin, HOME a throwaway folder): a symbolic link in the pipeline's
   folder stops the run before anything of the folder runs (exit 4), with "pipeline stopped: a code link" in
   shared/pipeline_status.json; the clean folder runs (the stand-in pipeline is started)
Run: .venv/bin/python tests/test_shared_files.py"""
import json
import logging
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
fails, checks = [], 0
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def run_g(argv, timeout=120, **kw):
    """A command in its own process group, stdin /dev/null, ended whole (killpg) at the timeout: a FAIL, never a hang."""
    import signal

    class R:
        pass
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True, **kw)
    r = R()
    try:
        r.stdout, r.stderr = p.communicate(timeout=timeout)
        r.returncode = p.returncode
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            r.stdout, r.stderr = p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            r.stdout, r.stderr = "", ""
        r.returncode, r.stderr = 124, (r.stderr or "") + f"\n(stopped after {timeout} s)"
    return r

def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    if NOT_HERE and not fails:
        print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
        sys.exit(77)
    sys.exit(1 if fails else 0)


try:
    import secrets_gate as SG  # noqa: E402
    import shared_files as SH  # noqa: E402
except ImportError as exc:
    ok("shared_files.py and secrets_gate.py are in the pipeline's folder", False, str(exc))
    done()

# made-up secret shapes, built here so that this file itself holds none of them
PEM = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nmadeupmadeupmadeup\n-----END " + "OPENSSH PRIVATE KEY-----\n"
GH = "gh" + "p_" + "A1b2C3d4" * 5
AWS = "AK" + "IA" + "MADEUPEXAMPLE000"
MONGO = "mongodb://made-up-account:" + "made-up-pass@db.example.org:27017/x"
SVC_KEY = '{"type": "service' + '_account", "private_key": "x"}'
PASS_JSON = {"pass" + "word": "made-up-password-123"}


class Log(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, r):
        self.lines.append((r.levelname, r.getMessage()))


def pipeline(root):
    """A stand-in pipeline folder: its .env (secrets where they belong), data, a held report, the mail state."""
    p = root / "database"
    (p / "env_backups").mkdir(parents=True)
    (p / "secrets").mkdir()
    (p / ".env").write_text("MAIL_AUTH=log\nIMAP_PASSWORD=made-up-mailbox-pass\n")
    (p / "env_backups" / ".env.before-install-20260101").write_text("MONGO_PASSWORD=made-up-admin-pass\n")
    (p / "secrets" / "gmail-service-account.json").write_text(SVC_KEY)
    (p / "shadowserver_pipeline.py").write_text("# stand-in\n")
    (p / "pipeline_status.json").write_text(json.dumps({"finished": 1, "ok": True}))
    (p / "quarterly_purge_status.json").write_text(json.dumps({"last": {"quarter": "2026Q1"}}))
    for d, n in (("sorting_backup/scan_ssl", "2026-11-28-scan_ssl-example-geo.csv"),
                 ("attachments_backup", "2026-11-28-scan_x-4242-zz_tld-rhost.csv"),
                 ("unzipped_backup/a.zip", "2026-11-28-scan_y-zz-geo.csv")):
        (p / d).mkdir(parents=True, exist_ok=True)
        (p / d / n).write_text("ip,timestamp\n")
    q = p / "quarantine" / "mail_auth" / "20261128-made-up"
    q.mkdir(parents=True)
    (q / "meta.json").write_text(json.dumps({"key": "made-up-key-1", "links": [], "files": []}))
    con = sqlite3.connect(str(p / ".mail_state.sqlite"))
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE t (a TEXT)")
    con.execute("INSERT INTO t VALUES ('made-up')")
    con.commit()
    con.close()
    return p


root = Path(tempfile.mkdtemp(prefix="lg-shared-files-"))
old_umask = os.umask(0o077)                           # as the pipeline runs
try:
    print("1. after_run writes every shared file")
    p = pipeline(root)
    log = Log()
    lg = logging.getLogger("lg-shared-test")
    lg.addHandler(log)
    lg.setLevel(logging.DEBUG)
    res = SH.after_run(p, p, {}, lg)
    s = p / "shared"
    ok("shared/ is 755 and shared/lib/ too", stat.S_IMODE(os.stat(s).st_mode) == 0o755
       and stat.S_IMODE(os.stat(s / "lib").st_mode) == 0o755, oct(os.stat(s).st_mode))
    want = {"pipeline_status.json", "quarterly_purge_status.json", "mail_state.sqlite", "held.json",
            "confirmed_requests.json", "report_files.json", "storage.json", "code_check.json", "secrets_check.json",
            "lib/mail_auth.py", "lib/worker_settings.py", "lib/secrets_gate.py", "lib/switches.py"}
    have = {str(x.relative_to(s)) for x in s.rglob("*") if x.is_file()}
    ok("every shared file is written", want <= have, sorted(want - have))
    ok("…and nothing that is not on the list (shared_files.NAMES)", have <= set(SH.NAMES), sorted(have - set(SH.NAMES)))
    ok("secrets_gate.SHARED_NAMES is shared_files.NAMES", tuple(SG.SHARED_NAMES) == tuple(SH.NAMES))
    modes = {n: stat.S_IMODE(os.stat(s / n).st_mode) for n in have if n != ".pipeline.lock"}
    ok("each written file is 644 under the pipeline's umask 077", all(m == 0o644 for m in modes.values()),
       {k: oct(v) for k, v in modes.items() if v != 0o644})
    import quarterly_purge
    ok("the run lock is shared/.pipeline.lock (run.sh and the pipeline take it there)",
       quarterly_purge.RUN_LOCK == str(HERE / "shared" / ".pipeline.lock") and "exec 9<shared/.pipeline.lock" in (HERE / "run.sh").read_text())
    ok("no step failed", not [k for k, v in (res.get("shared") or {}).items() if v == "error"], res.get("shared"))
    st = json.loads((s / "pipeline_status.json").read_text())
    ok("pipeline_status.json is the run's own", st.get("finished") == 1)
    rf = json.loads((s / "report_files.json").read_text())
    names = {r[1] for r in rf["files"]}
    ok("report_files.json names the files of the three report folders", {"2026-11-28-scan_ssl-example-geo.csv",
       "2026-11-28-scan_x-4242-zz_tld-rhost.csv", "2026-11-28-scan_y-zz-geo.csv"} <= names and rf["unzipped"] == ["a.zip"], rf)
    held = json.loads((s / "held.json").read_text())
    ok("held.json lists the held report by its folder's name", [h["name"] for h in held["held"]] == ["20261128-made-up"], held)
    con = sqlite3.connect(f"file:{s / 'mail_state.sqlite'}?mode=ro", uri=True)
    ok("mail_state.sqlite is a readable copy, not in WAL mode", con.execute("SELECT a FROM t").fetchone() == ("made-up",)
       and con.execute("PRAGMA journal_mode").fetchone()[0] != "wal")
    con.close()
    try:
        SH.write(p, "notes.txt", "x")
        refused = False
    except ValueError:
        refused = True
    ok("a name not on the list is refused", refused and not (s / "notes.txt").exists())
    target = root / "elsewhere.txt"
    target.write_text("untouched\n")
    (s / "storage.json").unlink()
    os.symlink(target, s / "storage.json")
    SH.write_json(p, "storage.json", {"x": 1})
    ok("a link in a shared file's place is replaced, never followed", not (s / "storage.json").is_symlink()
       and target.read_text() == "untouched\n")
    ok("the clean folder has no finding", json.loads((s / "secrets_check.json").read_text())["findings"] == [],
       json.loads((s / "secrets_check.json").read_text())["findings"])

    print("2. The content check at the end of a run")
    (p / "old-key.pem").write_text(PEM)
    (p / "notes").mkdir()
    (p / "notes" / "todo.txt").write_text("remember\nAPI_TOKEN=" + GH + "\n")
    (p / ".env.copy").write_text("x=1\n")
    (p / "aws.txt").write_text("key " + AWS + "\n")
    (p / "db.txt").write_text("url " + MONGO + "\n")
    (p / "admin.json").write_text(json.dumps(PASS_JSON))
    (p / "secrets" / "kept.pem").write_text(PEM)                     # where it belongs: no finding
    (p / "env_backups" / "copy.txt").write_text("API_TOKEN=" + GH + "\n")
    (p / "sorting_backup" / "scan_ssl" / "2026-11-28-honeypot-geo.csv").write_text("ip,password\n192.0.2.1,made-up-tried\n")
    log.lines.clear()
    SH.after_run(p, p, {}, lg)
    r = json.loads((s / "secrets_check.json").read_text())
    found = {f["path"]: f for f in r["findings"]}
    for name in ("old-key.pem", "notes/todo.txt", ".env.copy", "aws.txt", "db.txt", "admin.json"):
        ok(f"found: {name}", name in found and found[name]["kind"] == "secret", sorted(found))
    ok("not found: secrets/, env_backups/ and .env", not [x for x in found if x.split("/")[0] in ("secrets", "env_backups", ".env")])
    ok("not found: a report's own content (the report folders: names only)",
       not [x for x in found if x.startswith("sorting_backup/")], sorted(found))
    ok("each finding is an error in the run's log, with the fix", any(lv == "ERROR" and "old-key.pem" in m and "secrets/" in m
       for lv, m in log.lines), log.lines[-5:])
    ok("each finding says since when (the file's time)", all(f["since"] > 0 for f in r["findings"]))
    shipped = p / "shipped_settings.txt"
    shipped.write_text("EXAMPLE_PASSWORD=made-up-example\n")
    import hashlib
    (p / ".release_fingerprints").write_text(f"# list\n{hashlib.sha256(shipped.read_bytes()).hexdigest()}  shipped_settings.txt\n")
    ok("a file the release ships, as shipped, is not a finding", "shipped_settings.txt" not in {f["path"] for f in SG.check(p)["findings"]})
    shipped.write_text("EXAMPLE_PASSWORD=made-up-changed\n")
    ok("…changed here, it is", "shipped_settings.txt" in {f["path"] for f in SG.check(p)["findings"]})
    # a NAME=value whose value only names a place where secrets belong is code pointing there, not a secret
    (p / "mover.py").write_text('SECRETS = "secrets"\nBACKUPS_SECRET_DIR = "env_backups"\nKEY_FILE_SECRET = "secrets/mongo.pem"\n')
    (p / "real.py").write_text('SECRETS = "secrets"\nMONGO_PASSWORD = "made-up-admin-pass"\n')
    (p / "near.py").write_text('SECRET = "secrets-made-up-42"\n')
    found = {f["path"] for f in SG.check(p)["findings"]}
    ok("a constant naming secrets/, env_backups/ or a file in them is not a finding", "mover.py" not in found, sorted(found))
    ok("…a password beside such a constant still is", "real.py" in found, sorted(found))
    ok("…and so is a value that only starts like a place's name", "near.py" in found, sorted(found))
    for f in ("mover.py", "real.py", "near.py"):
        (p / f).unlink()
    # documentation placeholders (2026-12-08: docs/MAIL_SETUP.md was reported for "<...>" values): not a finding; a
    # real-looking value on the same line still is. Names and values built here, so this file itself does not look like one.
    pw, cs = "IMAP_" + "PASS" + "WORD", "MS_CLIENT_" + "SEC" + "RET"
    (p / "guide.md").write_text(f"{pw}=<your app password>\n{cs}=<the client secret value>\n  {pw}: '<app-password>'\n"
                                f"{cs}=\n{pw}:** see below\n")
    real = "Zq7" + "x9LmP2vRt4KwYb8N"                     # 19 characters, no angle brackets
    (p / "guide_real.md").write_text(f"{pw}=<your app password>\n{cs}={real}\n")
    (p / "guide_half.md").write_text(f"{pw}=<{real}\n")      # an opening bracket only: not a placeholder
    (p / "guide_after.md").write_text(f"{pw}=<placeholder> {real}\n")   # something after the placeholder
    (p / "guide_comment.md").write_text(f"{pw}=<your-app-password>  # {real}\n")   # a value in a comment after it
    (p / "guide_token.md").write_text(f"{pw}=<{real}>\n")   # a token-shaped value inside the brackets
    found = {f["path"] for f in SG.check(p)["findings"]}
    ok("documentation placeholders (<...>, quoted; markdown ** prose) are not a finding", "guide.md" not in found, sorted(found))
    ok("…a placeholder with a comment after it still is (a comment may hold a value)", "guide_comment.md" in found, sorted(found))
    ok("…and a token-shaped value inside <> (16+ characters, letters and digits) still is", "guide_token.md" in found, sorted(found))
    ok("…a real-looking value (16+ characters, no angle brackets) beside them still is", "guide_real.md" in found, sorted(found))
    ok("…so is a value that only opens a bracket", "guide_half.md" in found, sorted(found))
    ok("…and a value after a placeholder on the same line", "guide_after.md" in found, sorted(found))
    for f in ("guide.md", "guide_real.md", "guide_half.md", "guide_after.md", "guide_comment.md", "guide_token.md"):
        (p / f).unlink()
    # every code file of the pipeline (.py, .sh) passes the content rule on its own (no list needed): the made-up secrets
    # of the tests are built at run time, and code that names the places of secrets is not counted
    flagged = []
    for f in sorted(HERE.rglob("*")):
        rel = f.relative_to(HERE).as_posix()
        top = rel.split("/")[0]
        if (f.suffix not in (".py", ".sh") or not f.is_file() or f.is_symlink() or "__pycache__" in rel or top.startswith(".venv")
                or top in SG.HIDDEN + SG.NAMES_ONLY + (SG.SHARED, "logs", ".git") or rel == ".env.example"):
            continue
        why = SG.looks_secret(f.read_bytes()[:SG.READ_MAX])
        if why:
            flagged.append(f"{rel}: {why}")
    ok("no code file of the pipeline (.py, .sh outside .env, env_backups/, secrets/, the reports) looks like a secret",
       not flagged, flagged)
    (p / "sorting_backup" / "scan_ssl" / "deploy-key.pem").write_text("x")
    ok("in the report folders a key file's name is a finding", "sorting_backup/scan_ssl/deploy-key.pem"
       in {f["path"] for f in SG.check(p)["findings"]})

    print("3. shared/ holds only the shared files, each readable and of its kind")
    (s / "extra.json").write_text("{}")
    (s / "held.json").write_text("{not json")
    rs = {f["path"]: f["kind"] for f in SG.check_shared(s)["findings"]}
    ok("a file that is not one of the shared files", rs.get("shared/extra.json") == "unknown", rs)
    ok("a shared JSON file that does not parse", rs.get("shared/held.json") == "unparsable", rs)
    (s / "token.txt").write_text("TOKEN=" + GH + "\n")
    ok("a secret put into shared/ is a secret finding", {f["path"]: f["kind"] for f in SG.check_shared(s)["findings"]}
       .get("shared/token.txt") == "secret")
    if os.geteuid() != 0:
        os.chmod(s / "code_check.json", 0)
        rs = {f["path"]: f["kind"] for f in SG.check_shared(s)["findings"]}
        ok("a shared file that cannot be read", rs.get("shared/code_check.json") == "unreadable", rs)
        os.chmod(s / "code_check.json", 0o644)
    else:
        if NO_SKIP:
            ok("a shared file that cannot be read (not as root)", False, "run as root: root reads every file")
        print("  not run here: a shared file that cannot be read (as root every file can be read)")
        NOT_HERE.append("3, a shared file that cannot be read (run as root)")

    print("5. The end of a real run: shadowserver_pipeline.main hands after_run the settings, and every file is written")
    import ast
    src = (HERE / "shadowserver_pipeline.py").read_text(encoding="utf-8")
    calls = [n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Call) and ast.unparse(n.func) == "shared_files.after_run"]
    ok("main calls shared_files.after_run once, in its finally block", len(calls) == 1, len(calls))
    if calls:
        env_src = ast.unparse(calls[0].args[2]) if len(calls[0].args) > 2 else "None"
        import shadowserver_pipeline as SPL
        envarg = eval(env_src, vars(SPL))                 # noqa: S307  (the expression the pipeline passes, nothing else)
        ok("…the settings it hands over are a mapping (env.get), not a function", hasattr(envarg, "get"), f"{env_src}: {type(envarg)}")
        p5 = pipeline(root / "run5")
        log5 = Log()
        lg5 = logging.getLogger("lg-shared-test-5")
        lg5.addHandler(log5)
        lg5.setLevel(logging.DEBUG)
        SH.after_run(p5, p5, envarg, lg5)
        shared_errs = [m for lv, m in log5.lines if "[SHARED]" in m]
        ok("…shared/storage.json and shared/code_check.json are written", (p5 / "shared" / "storage.json").is_file()
           and (p5 / "shared" / "code_check.json").is_file(), sorted(x.name for x in (p5 / "shared").iterdir()))
        ok("…and the run logs no [SHARED] problem", not shared_errs, shared_errs)

    print("4. run.sh from cron's environment: a code link stops the run")
    run_sh = HERE / "run.sh"
    # the platform: test_report_names.platform_dir, the one lookup the pipeline's tests share (LG_PLATFORM_DIR, else
    # the platform beside it, as the pipeline finds it)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import test_report_names as trn
    plat_dir, plat_tried = trn.platform_dir()
    plat_src = Path(plat_dir or HERE.parent / "platform") / "deploy"
    if not (plat_src / "verify_install.py").is_file():
        if NO_SKIP:
            ok("the platform's deploy/verify_install.py is beside the pipeline (the release's layout)", False,
               f"{plat_src}; tried: {', '.join(plat_tried)}")
        print(f"  not run here: 4 needs the platform's deploy/verify_install.py beside the pipeline ({plat_src})")
        NOT_HERE.append("4, run.sh from cron's environment (the platform is not beside the pipeline)")
    else:
        top = root / "lg"
        db, pf = top / "database", top / "platform"
        (pf / "deploy").mkdir(parents=True)
        for n in ("verify_install.py", "stale_files.py"):
            shutil.copy(plat_src / n, pf / "deploy" / n)
        db.mkdir()
        shutil.copy(run_sh, db / "run.sh")
        os.chmod(db / "run.sh", 0o755)
        (db / "shadowserver_pipeline.py").write_text("# stand-in\n")
        (db / ".venv" / "bin").mkdir(parents=True)
        marker = root / "pipeline-ran"
        (db / ".venv" / "bin" / "python").write_text(f"#!/bin/sh\necho ran > {marker}\n")
        os.chmod(db / ".venv" / "bin" / "python", 0o755)
        home = root / "cronhome"
        home.mkdir()
        cron_env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "SHELL": "/bin/sh", "LOGNAME": "cron", "LANG": "C.UTF-8"}
        r = run_g(["/bin/sh", "-c", "./run.sh --quiet"], cwd=db, env=cron_env, timeout=120)
        ok("a clean folder runs (the pipeline is started)", r.returncode == 0 and marker.exists(), (r.returncode, r.stdout[-300:], r.stderr[-300:]))
        marker.unlink(missing_ok=True)
        os.symlink("/tmp", db / "helpers")
        r = run_g(["/bin/sh", "-c", "./run.sh --quiet"], cwd=db, env=cron_env, timeout=120)
        ok("a symbolic link in the folder stops the run: exit 4, the pipeline not started",
           r.returncode == 4 and not marker.exists(), (r.returncode, r.stdout[-400:], r.stderr[-300:]))
        try:
            st = json.loads((db / "shared" / "pipeline_status.json").read_text())
        except (OSError, ValueError) as e:
            st = {"error": str(e)}
        ok("…with the reason in shared/pipeline_status.json (ok false, 'pipeline stopped: a code link')",
           st.get("ok") is False and any("pipeline stopped: a code link" in (e.get("text") or "") and "helpers" in e.get("text", "")
                                         for e in st.get("errors") or []), st)
        ok("…mode 644, readable by the platform's units", stat.S_IMODE(os.stat(db / "shared" / "pipeline_status.json").st_mode) == 0o644)
        logs = list((db / "logs").glob("pipeline-*.log"))
        ok("…and said in the pipeline's log", logs and "pipeline stopped: a code link" in logs[0].read_text())
finally:
    os.umask(old_umask)
    shutil.rmtree(root, ignore_errors=True)
done()
