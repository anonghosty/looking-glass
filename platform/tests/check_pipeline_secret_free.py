#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The platform reads the pipeline's settings only from the pipeline's copy for the web app (web_settings.json, written
by database/web_settings.py without passwords, keys or accounts), never from the pipeline's .env, so the web service's
unit can keep .env out of its reach. In-process, on small Flask apps and a throwaway pipeline folder only:
1. static rule over every platform .py (tests aside): no line opens a .env with the pipeline's folder (open,
   dotenv_values, load_dotenv, read_text, Path(...)) other than through pipeline_link.read_env, which never opens it;
   pipeline_settings.py and sender_audit.py do not call read_env at all. One named exception, ENV_NAMED: the three lines
   of deploy/service_unit.py for the pipeline's own backup, exactly these and once each
2. the copy written by the pipeline's own web_settings.py holds none of the made-up secrets of the throwaway .env
3. every value Settings → Workers, the held-back reports, the 7-day sender view, the Audit portal's Sender check and
   its CSV show comes from the copy (the copy and .env disagree on purpose), no answer holds a secret, and not one
   open() / os.open() of the pipeline's .env happens while they are served (every open is watched)
4. an installation updated from an older version (no copy yet): each page says plainly that the pipeline has not
   written its settings for the web app yet, nothing fails (no 500), nothing can be requested; once the update step
   (web_settings.py) has written it, the pages work
Fails on the old code. No server, no database, no network. Run: .venv/bin/python tests/check_pipeline_secret_free.py"""
import builtins, importlib.util, io, json, logging, os, re, shutil, sys, tempfile, types
from pathlib import Path
BASE = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(BASE), str(BASE / "tests")]
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
os.environ.setdefault("LG_QUIET", "1")
from flask import Flask, g  # noqa: E402
import auth  # noqa: E402
import pipeline_link  # noqa: E402
import pipeline_settings as PS  # noqa: E402
import sender_audit as SA  # noqa: E402
import secrets as _secrets  # noqa: E402

checks, fails = 0, []                 # nothing here is skipped: a missing pipeline folder is a FAIL


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)


# ------------------------------------------------------------------------------------------------ 1. the static rule
print("1. No platform code opens the pipeline's .env")
PIPE_NAMES = re.compile(r"\b(pdir|pipeline_dir|PIPELINE_DIR|find_dir|pipe|d)\b")
OPENERS = re.compile(r"\bopen\(|dotenv_values\(|load_dotenv\(|read_text\(|read_bytes\(|os\.open\(")
# files that still pass the pipeline's .env path to pipeline_link.read_env, which answers with the copy and never
# opens it; each should call pipeline_link.settings(pdir) instead. The list may only shrink (it is empty now): a
# new one fails here.
REDIRECTED = set()
# The one exception: the pipeline's own backup holds its .env and the files that it names, and shared/ does not say which (a
# restore comes before shared/ is there). Run by hand, by the installation of the units and by the daily backup's own unit, and only
# when .env belongs to the account the backup runs as; the web service and the workers have .env hidden (InaccessiblePaths=).
# Each line, once: its reason
ENV_NAMED = {
    'fd = os.open(os.path.join(pdir, ".env"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)':
        "pipeline_backup_files: read, for the names of the key files (FILE_KEYS) and DATA_DIR; no value is shown or written",
    'return ([(".env", os.path.join(pdir, ".env")), *((f"secrets/{n}", os.path.join(pdir, "secrets", n)) for n in sorted(secrets)),':
        "pipeline_backup_files: its own place in the list of the archive's files; not opened here",
    'st = os.lstat(os.path.join(pdir, ".env"))': "_pipeline_backup_lines: whose it is and whether it is hidden; not opened"}


def names_env(rel, text):
    """([(line, its code)] that name a .env with the pipeline's folder, does it hand one to pipeline_link.read_env)."""
    out, handed = [], False
    for n, ln in enumerate(text.split("\n"), 1):
        code = ln.split("#", 1)[0]
        if not re.search(r"""["']\.env["']""", code):
            continue
        through = "pipeline_link.read_env(" in code
        if PIPE_NAMES.search(code) and (OPENERS.search(code) or not through and rel != "pipeline_link.py"):
            out.append((n, code.strip()))
        elif through:
            handed = True
    return out, handed


UNIT = "deploy/service_unit.py"
bad, unit_lines, via_read_env, scanned = [], [], set(), 0
for p in sorted(BASE.rglob("*.py")):
    rel = p.relative_to(BASE).as_posix()
    if rel.startswith(("tests/", ".venv/", "backups/")) or "/site-packages/" in rel:
        continue
    scanned += 1
    text = p.read_text(encoding="utf-8", errors="replace")
    named, handed = names_env(rel, text)
    if rel == UNIT:
        unit_lines = named
    else:
        bad += [f"{rel}:{n}" for n, _code in named]
    if handed:
        via_read_env.add(rel)
    if "pipeline_backup_files(" in text and rel not in (UNIT, "backup_pipeline.py"):
        bad.append(f"{rel}: pipeline_backup_files")
ok(f"no line in the platform's {scanned} .py files opens a .env with the pipeline's folder (only pipeline_link.read_env, which never opens it)",
   scanned > 50 and not bad, ", ".join(bad[:12]))
ok("…but the three lines of the pipeline's own backup in deploy/service_unit.py, each once (ENV_NAMED)",
   sorted(code for _n, code in unit_lines) == sorted(ENV_NAMED), ", ".join(f"{UNIT}:{n}" for n, _code in unit_lines))
unit_text = (BASE / UNIT).read_text(encoding="utf-8")
for what, planted in (("another way", 'def new(pdir):\n    with open(os.path.join(pdir, ".env"), encoding="utf-8") as f:\n        return f.read()\n'),
                      ("the same line again", "def new(pdir):\n    " + next(iter(ENV_NAMED)) + "\n    return fd\n")):
    ok(f"…a further read planted there is found: {what}",
       sorted(code for _n, code in names_env(UNIT, f"{unit_text}\n\n{planted}")[0]) != sorted(ENV_NAMED))
ok("…and one planted in another module", names_env("new.py", 'x = open(os.path.join(pdir, ".env")).read()\n')[0] != [])
ok("…and no file passes the pipeline's .env to read_env (the code uses pipeline_link.settings)",
   via_read_env <= REDIRECTED, ", ".join(sorted(via_read_env - REDIRECTED)))
for mod in ("net_drift.py", "system_alerts.py", "task_monitor.py", "tools/resource_check.py"):
    src = (BASE / mod).read_text(encoding="utf-8")
    ok(f"{mod} reads the pipeline's settings through pipeline_link.settings (no read_env)",
       "read_env(" not in src and "pipeline_link.settings(" in src)
for mod in ("pipeline_settings.py", "sender_audit.py", "reports_not_loaded.py"):
    src = (BASE / mod).read_text(encoding="utf-8")
    ok(f"{mod} reads the pipeline's settings through pipeline_link.settings only (no read_env, no '.env' path)",
       "read_env(" not in src and not re.search(r"""/\s*["']\.env["']""", src) and "pipeline_link.settings(" in src)

# ------------------------------------------------------------------------------------------------ the throwaway pipeline
src_dir = next((p for p in ([Path(os.environ["LG_TEST_PIPELINE_SRC"])] if os.environ.get("LG_TEST_PIPELINE_SRC") else [])
                + [BASE.parent / "database", BASE.parent / "shadowserver"]
                if (p / "mail_auth.py").exists() and (p / "worker_settings.py").exists()), None)
if not src_dir or not (src_dir / "web_settings.py").exists():
    ok("the pipeline's folder (with web_settings.py) is beside the platform", False,
       f"{src_dir}: no web_settings.py" if src_dir else "no database/ or shadowserver/ beside the platform")
    done()

tmp = Path(tempfile.mkdtemp(prefix="lg-secret-free-"))
PIPE = tmp / "database"
PIPE.mkdir()
os.chmod(PIPE, 0o755)                             # open whatever the umask, as with two accounts: the copy's mode follows its folder
for f in ("mail_auth.py", "worker_settings.py", "web_settings.py", "shared_files.py", "trusted_place.py"):
    shutil.copy(src_dir / f, PIPE / f)
(PIPE / "shadowserver_pipeline.py").write_text("# stand-in\n")
DATA = tmp / "pipeline-data"                      # DATA_DIR: only the copy says where it is
DATA.mkdir()
PLAT = tmp / "platform-data"
PLAT.mkdir()
SECRETS = {"IMAP_PASSWORD": "made-up-mailbox-pass-41", "IMAP_USER": "reports@example.org", "IMAP_SERVER": "mail.example.org",
           "SHADOWSERVER_API_KEY": "madeupapikey0042", "SHADOWSERVER_API_SECRET": "made-up-api-secret-43",
           "MONGO_USER": "made-up-pipeline-account-44", "MONGO_PASSWORD": "made-up-mongo-pass-45",
           "MS_CLIENT_SECRET": "made-up-ms-secret-46", "MALPEDIA_TOKEN": "made-up-token-47"}
COPY_ENV = (f"DATA_DIR={DATA}\nMAIL_PROVIDER=imap\nEMAIL_DAYS=5\nMAIL_AUTH=enforce\nMAIL_AUTH_DOMAIN=signer.example\n"
            "QUARANTINE_KEEP_DAYS=12\nIMAP_VERIFY_TLS=false\nWORKERS=3\n" + "".join(f"{k}={v}\n" for k, v in SECRETS.items()))
# what .env says AFTER the copy was written: different values, so a value read from .env shows up as wrong
LATER_ENV = ("DATA_DIR=/srv/not-the-data-dir\nMAIL_PROVIDER=imap\nEMAIL_DAYS=9\nMAIL_AUTH=off\nMAIL_AUTH_DOMAIN=other.example\n"
             "QUARANTINE_KEEP_DAYS=33\nIMAP_VERIFY_TLS=true\nWORKERS=7\n" + "".join(f"{k}={v}\n" for k, v in SECRETS.items()))
ENV = PIPE / ".env"
ENV.write_text(COPY_ENV)
os.chmod(ENV, 0o600)
spec = importlib.util.spec_from_file_location("lg_check_web_settings", PIPE / "web_settings.py")
WEB = importlib.util.module_from_spec(spec)
spec.loader.exec_module(WEB)
WEB.write(ENV, PIPE)        # what the pipeline does at its run (in the folder itself: this check reads without shared/)
ENV.write_text(LATER_ENV)
os.chmod(ENV, 0o600)
sys.path.insert(0, str(PIPE))
import mail_auth as MA  # noqa: E402

# the mail state and one held-back report, in DATA_DIR
log = MA.Log(DATA / ".mail_state.sqlite")
base = {"from_domain": "signer.example", "signer": "signer.example", "selector": "mail", "alg": "rsa-sha256", "bits": 2048, "reason": ""}
for i in range(3):
    log.add(f"k{i}", dict(base, result="pass"), f"Report {i}", [f"r{i}.zip"])
log.add("kq", dict(base, result="fail", reason="the body was changed after it was signed", alg="", bits=0), "Held", ["q.zip"], "quarantined")
log.close()
qdir = MA.quarantine_dir(DATA, "kq")
MA.write_meta(qdir, "kq", dict(base, result="fail", reason="body changed"), "Held report", ["q.zip"], set())
(qdir / "files").mkdir(exist_ok=True)
(qdir / "files" / "q.zip").write_bytes(b"PK")

# ------------------------------------------------------------------------------------------------ watch every open
ENV_REAL = os.path.realpath(ENV)
opened = []
_real_open, _real_io_open, _real_os_open = builtins.open, io.open, os.open


def _note(path):
    try:
        if isinstance(path, int):
            return
        if os.path.realpath(os.fspath(path)) == ENV_REAL:
            opened.append(os.fspath(path))
    except (TypeError, ValueError):
        pass


def _open(file, *a, **k):
    _note(file)
    return _real_open(file, *a, **k)


def _io_open(file, *a, **k):
    _note(file)
    return _real_io_open(file, *a, **k)


def _os_open(path, *a, **k):
    if k.get("dir_fd") is None:
        _note(path)
    return _real_os_open(path, *a, **k)


# ------------------------------------------------------------------------------------------------ the two apps
RUN = auth.CHECK_PREFIX + str(_secrets.randbelow(10**9))
ME = {"user": RUN + "-admin", "role": "admin", "csrf": "tok", "perms": {"settings", "audit"}}
logged = []
AUDIT = types.SimpleNamespace(add=lambda ev, **k: logged.append((ev, k.get("detail", ""))), records=lambda: [])
CTX = {"base_dir": str(tmp / "platform"), "data_dir": str(PLAT), "has_perm": lambda p: p in ME["perms"], "csrf_ok": lambda: True,
       "fresh": lambda: True, "audit": AUDIT, "users": types.SimpleNamespace(get=lambda n: None), "throttle": auth.Throttle(),
       "client": lambda: ("127.0.0.1", "ua")}
saved_pipe = os.environ.get("PIPELINE_DIR")
os.environ["PIPELINE_DIR"] = str(PIPE)
app = Flask(__name__)
app.logger.setLevel(logging.CRITICAL)


@app.before_request
def _me():
    g.user = dict(ME)


ps = PS.install(app, CTX)
SA.install(app, {"base_dir": CTX["base_dir"], "has_perm": CTX["has_perm"], "audit": AUDIT, "report_entry": lambda n: None})
c = app.test_client()
SECRET_VALUES = list(SECRETS.values())


def calls():
    """Every page that shows the pipeline's settings: (name, response)."""
    out = [("Settings → Workers", c.get("/api/pipeline/settings")), ("held-back reports", c.get("/api/pipeline/held")),
           ("7-day sender view", c.get("/api/pipeline/sender-week")), ("Audit portal → Sender check", c.get("/api/audit/sender")),
           ("quarantined e-mail CSV", c.get("/api/audit/sender/quarantine.csv")),
           ("check the saved API key", c.post("/api/pipeline/apikey/check", json={}))]
    return out


try:
    print("2. The pipeline's copy for the web app holds no secret")
    raw = (PIPE / "web_settings.json").read_text()
    ok("web_settings.json: none of the made-up secrets (names or values)", not any(s in raw for s in list(SECRETS) + SECRET_VALUES))
    ok("…mode 644 in an open folder, so the web service reads it with .env out of its reach", oct(os.stat(PIPE / "web_settings.json").st_mode & 0o777) == "0o644")

    print("3. Every value shown comes from the copy; the pipeline's .env is never opened")
    builtins.open, io.open, os.open = _open, _io_open, _os_open
    try:
        got = calls()
        direct = (pipeline_link.read_env(ENV), pipeline_link.data_dir(PIPE), pipeline_link.read_env(PIPE / ".env.before-pipeline-account"))
    finally:
        builtins.open, io.open, os.open = _real_open, _real_io_open, _real_os_open
    ok("not one open of the pipeline's .env while the pages were served (open, io.open, os.open watched)", not opened, str(opened[:4]))
    r = dict(got)
    s = r["Settings → Workers"].json or {}
    vals = {f["key"]: f["value"] for f in s.get("fields", [])}
    ok("Settings → Workers: the values of the copy (EMAIL_DAYS 5, MAIL_AUTH enforce, WORKERS 3), not .env's",
       s.get("found") and vals.get("EMAIL_DAYS") == "5" and vals.get("MAIL_AUTH") == "enforce"
       and vals.get("WORKERS") == "3" and vals.get("QUARANTINE_KEEP_DAYS") == "12", str(vals)[:200])
    ok("…the API key is known as set, from the copy's yes/no", (s.get("api") or {}).get("key_set") is True, str(s.get("api")))
    h = r["held-back reports"].json or {}
    ok("held-back reports: found in the copy's DATA_DIR, the copy's sender check mode", len(h.get("held") or []) == 1 and h.get("mode") == "enforce",
       str(h)[:200])
    w = r["7-day sender view"].json or {}
    ok("7-day sender view: the copy's keep time (12 days) and mode", w.get("keep_days") == 12 and w.get("mode") == "enforce", str(w)[:200])
    a = r["Audit portal → Sender check"].json or {}
    ok("Audit portal: the copy's mode, expected signer and keep time; the mail state from the copy's DATA_DIR",
       a.get("found") and a.get("mode") == "enforce" and a.get("domain") == "signer.example"
       and (a.get("not_ours") or {}).get("keep_days") == 12 and (a.get("kpis") or {}).get("checked") == 4, str({k: a.get(k) for k in ("mode", "domain", "kpis")})[:240])
    csv_ = r["quarantined e-mail CSV"].get_data(as_text=True)
    ok("quarantined e-mail CSV: served (200, its header), the copy's keep time and signer used",
       r["quarantined e-mail CSV"].status_code == 200 and '"received_utc"' in csv_ and "made-up" not in csv_,
       f"{r['quarantined e-mail CSV'].status_code} {csv_[:200]!r}")
    k = r["check the saved API key"]
    ok("checking the saved key: not done by the web app (it does not hold it), said plainly", k.status_code == 409
       and "only the pipeline holds it" in (k.json or {}).get("error", ""), f"{k.status_code} {k.json}")
    ok("pipeline_link.read_env of the pipeline's .env gives the copy's values, never .env's", direct[0].get("EMAIL_DAYS") == "5"
       and not any(x in direct[0] for x in SECRETS), str(direct[0])[:200])
    ok("…data_dir is the copy's DATA_DIR; another .env* file there reads as empty", direct[1] == DATA.resolve() and direct[2] == {})
    every = "".join(x.get_data(as_text=True) for _, x in got)
    ok("no answer holds a secret's value or name", not any(v in every for v in SECRET_VALUES)
       and not any(n in every for n in ("IMAP_PASSWORD", "MONGO_PASSWORD", "SHADOWSERVER_API_SECRET", "MONGO_USER")))
    ok("no answer failed", all(x.status_code < 500 for _, x in got), str([(n, x.status_code) for n, x in got]))

    print("4. Updated from an older version: no copy yet")
    (PIPE / "web_settings.json").unlink()
    got = calls()
    r = dict(got)
    msg = pipeline_link.NOT_WRITTEN
    ok("the message says it plainly", msg.startswith("The pipeline has not written its shared files yet") and "after its next run" in msg)
    ok("nothing fails (no 500)", all(x.status_code < 500 for _, x in got), str([(n, x.status_code) for n, x in got]))
    ok("Settings → Workers says so", (r["Settings → Workers"].json or {}).get("found") is False
       and r["Settings → Workers"].json.get("message") == msg, str(r["Settings → Workers"].json))
    ok("…and so do the held-back reports, the 7-day view and the Audit portal",
       (r["held-back reports"].json or {}).get("message") == msg and (r["7-day sender view"].json or {}).get("message") == msg
       and (r["Audit portal → Sender check"].json or {}).get("message") == msg)
    ok("…the CSV and the key check answer 409 with it", r["quarantined e-mail CSV"].status_code == 409
       and r["check the saved API key"].status_code == 409 and (r["quarantined e-mail CSV"].json or {}).get("error") == msg)
    import password_policy  # noqa: E402
    real_pw = password_policy.check_own_password
    password_policy.check_own_password = lambda *a, **k: None       # unlocked as after the right password
    try:
        unl = c.post("/api/pipeline/unlock", json={"password": "stand-in"})
    finally:
        password_policy.check_own_password = real_pw
    r_ = c.post("/api/pipeline/settings", json={"values": {"EMAIL_DAYS": "4"}})
    ok("…unlocked, a settings request is still refused before the copy exists (409, the message, no request written)",
       unl.status_code == 200 and r_.status_code == 409 and (r_.json or {}).get("error") == msg
       and not list((PLAT / "pipeline_requests").glob("*.json")), f"{unl.status_code} {r_.status_code} {r_.json}")
    ok("pipeline_link: no copy is {} and has_settings False; data_dir falls back to the pipeline's folder",
       pipeline_link.settings(PIPE) == {} and not pipeline_link.has_settings(PIPE) and pipeline_link.data_dir(PIPE) == PIPE)
    # shared/ there and closed to this account (the pipeline under another one); as root nothing is closed: no such row
    if os.geteuid() != 0:
        (PIPE / "shared").mkdir()
        os.chmod(PIPE / "shared", 0)
        try:
            got = calls()
            rel = c.post("/api/pipeline/release", json={"id": "x"})
        finally:
            os.chmod(PIPE / "shared", 0o700)
            (PIPE / "shared").rmdir()
        said = {n: str((x.json or {}).get("message") or (x.json or {}).get("error") or "") for n, x in got}
        ok("shared/ closed to this account: every page says that it cannot be read, none fails",
           all(x.status_code < 500 for _, x in got) and all("cannot read the pipeline's shared/ folder" in t for t in said.values()),
           str([(n, x.status_code, said[n][:60]) for n, x in got]))
        ok("…its list names no held report, so there is none to release: refused, no request made", rel.status_code == 404
           and not list((PLAT / "pipeline_requests").glob("*.json")), f"{rel.status_code} {rel.json}")
    ENV.write_text(COPY_ENV)
    rc = WEB.main(["--env-file", str(ENV)])          # the update step writes it once (into shared/)
    # this check reads the pipeline without shared/ (pipeline_link's other way): the copy back beside .env
    shutil.move(str(PIPE / "shared" / "web_settings.json"), str(PIPE / "web_settings.json"))
    (PIPE / "shared").rmdir()
    s = c.get("/api/pipeline/settings").json or {}
    ok("after the update step (web_settings.py) the page shows the settings again", rc == 0 and s.get("found")
       and {f["key"]: f["value"] for f in s.get("fields", [])}.get("EMAIL_DAYS") == "5", str(s)[:200])

    print("5. A copy that is not what it should be")
    (PIPE / "web_settings.json").write_text(json.dumps({"values": {"MONGO_PASSWORD": "made-up-mongo-pass-45", "EMAIL_DAYS": "6",
                                                                   "SHADOWSERVER_API_KEY": "madeupapikey0042"}, "api_key_set": True}))
    got_vals = pipeline_link.settings(PIPE)
    ok("a key naming a secret in the copy is never taken", got_vals == {"EMAIL_DAYS": "6"}, str(got_vals))
    (PIPE / "web_settings.json").unlink()
    os.symlink(ENV, PIPE / "web_settings.json")
    ok("a copy that is a symlink (to .env) is not read", pipeline_link.settings(PIPE) == {} and not pipeline_link.has_settings(PIPE))
    (PIPE / "web_settings.json").unlink()
    (PIPE / "web_settings.json").write_text("not json")
    ok("a copy that is not JSON reads as none (the pages say it is not written)", not pipeline_link.has_settings(PIPE))
finally:
    builtins.open, io.open, os.open = _real_open, _real_io_open, _real_os_open
    if saved_pipe is None:
        os.environ.pop("PIPELINE_DIR", None)
    else:
        os.environ["PIPELINE_DIR"] = saved_pipe
    shutil.rmtree(tmp, ignore_errors=True)

done()
