#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Workers (pipeline_settings.py) and Audit portal → Sender check (sender_audit.py), in-process, against a
throwaway pipeline folder (its own .env, mail_auth.py, mail state and quarantine): the real pipeline, its .env, the
audit log and Shadowserver are never touched (the audit log and the API call are replaced for the check).
- locked by default; the admin's own password unlocks (a wrong one is refused, counted and logged); saving locks again
- only the listed settings change, each validated; passwords can be neither read nor written; every other line of the
  .env stays exactly as it was; each change is logged old → new
- the Shadowserver API key is saved only when Shadowserver accepts it, is never sent back, and the request is signed
  as Shadowserver's API requires
- held-back reports are listed, and released only when unlocked
- the Sender check page: figures, per day, keys, standards, reports that did not pass; auditors read it, others not
Run: .venv/bin/python tests/check_pipeline_settings.py"""
import hashlib, hmac, json, os, shutil, sys, tempfile, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT_COPY = lg_inproc.platform_copy("lg-test-pipeline-settings")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
tmp = Path(tempfile.mkdtemp(prefix="lg-workers-"))
PIPE = tmp / "database"
PIPE.mkdir()
os.environ["PIPELINE_DIR"] = str(PIPE)
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import pipeline_settings as PS  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


# the throwaway pipeline: its .env (with passwords that must never come out), mail_auth.py, a held-back report, results
real_pipe = next(p for p in ([Path(os.environ["LG_TEST_PIPELINE_SRC"])] if os.environ.get("LG_TEST_PIPELINE_SRC") else [])
                 + [Path(lg_inproc.LIVE).parent / "database", Path(lg_inproc.LIVE).parent / "shadowserver"]   # read only
                 if (p / "mail_auth.py").exists())
shutil.copy(real_pipe / "mail_auth.py", PIPE / "mail_auth.py")
shutil.copy(real_pipe / "worker_settings.py", PIPE / "worker_settings.py")
PLAT = tmp / "platform-data"                        # the platform's data folder for this check (requests go here)
PLAT.mkdir()
(PIPE / "shadowserver_pipeline.py").write_text("# stand-in\n")
FAKEPLAT = tmp / "fake-platform"                    # what confirm_request.sh finds as the platform (PLATFORM_DIR)
FAKEPLAT.mkdir(); (FAKEPLAT / "app.py").write_text("# stand-in\n"); os.symlink(PLAT, FAKEPLAT / "data")
ENV0 = (f"# Shadowserver pipeline\nPLATFORM_DIR={FAKEPLAT}\nMAIL_PROVIDER=imap\nIMAP_SERVER=mail.example.org\nIMAP_USER=csirt@example.org\n"
        "IMAP_PASSWORD=Very-Secret-Mailbox-9\nIMAP_FOLDER=inbox\nIMAP_VERIFY_TLS=false\nEMAIL_DAYS=7\n"
        "MONGO_PASSWORD=Very-Secret-Mongo-7\nWORKERS=6\n# a comment that must stay\n")
(PIPE / ".env").write_text(ENV0)
os.chmod(PIPE / ".env", 0o600)
import lg_web_copy  # noqa: E402   (tests/lg_web_copy.py: the pipeline's settings for the web app)
lg_web_copy.write(PIPE)                              # as the pipeline writes it at every run
sys.path.insert(0, str(PIPE))
import mail_auth as MA  # noqa: E402
import worker_settings as WS  # noqa: E402
# which platform's data may be read has its own rows (database/tests/test_shared_files.py, part 8)
WS.find_platform_data = lambda *_a, **_k: FAKEPLAT / "data"
import logging  # noqa: E402
A.PIPELINE_SETTINGS["ctx"]["data_dir"] = str(PLAT)


def apply_now():
    """What the pipeline does at the start of its next run (shadowserver_pipeline.main)."""
    n = WS.apply_requests(PLAT, PIPE / ".env", PIPE, logging.getLogger("lg-check-workers"))
    lg_web_copy.write(PIPE)                          # the run then writes its settings for the web app
    return n


def result_of(rid):
    """The pipeline's result for one request, found by its id. Not "the newest": results written within one clock tick
    share a time, and the tie was broken by the random part of their names (2026-11-20: the check once read the wrong
    one in a release run)."""
    return next((r_ for r_ in WS.results(PLAT, limit=200) if r_.get("id") == rid), {})


def confirm(rid):
    """What someone on the server does: ./confirm_request.sh <id> (here without the y/N question)."""
    return WS.cli([rid, "--yes"])
log = MA.Log(PIPE / ".mail_state.sqlite")
base = {"from_domain": "shadowserver.org", "signer": "shadowserver.org", "selector": "mail", "alg": "rsa-sha256", "bits": 1024, "reason": ""}
for i in range(20):
    log.add(f"k{i}", dict(base, result="pass"), f"Report {i}", [f"r{i}.zip"])
log.add("kf", dict(base, result="fail", reason="the body was changed after it was signed (body hash differs)", alg="", bits=0), "Forged", ["f.zip"], "quarantined")
log.add("kn", dict(base, result="none", signer="", reason="no DKIM signature", alg="", bits=0), "Unsigned", ["n.zip"], "kept")
log.db.execute("CREATE TABLE IF NOT EXISTS report_types (name TEXT PRIMARY KEY, first_seen TEXT, baseline INTEGER)")
log.db.executemany("INSERT INTO report_types VALUES (?, ?, ?)", [("scan_http", "2026-11-01T06:00:00+00:00", 1),
                   ("scan_ssh", "2026-11-01T06:00:00+00:00", 1), ("scan_known_new", "2026-11-10T08:00:00+00:00", 0),
                   ("scan_brandnew", "2026-11-12T09:00:00+00:00", 0)])
log.db.commit()
log.close()
qdir = MA.quarantine_dir(PIPE, "kf")
MA.write_meta(qdir, "kf", dict(base, result="fail", reason="body changed"), "Forged report", ["f.zip"], set())
(qdir / "files").mkdir(exist_ok=True)                  # where the pipeline keeps them (meta "layout": "files")
(qdir / "files" / "f.zip").write_bytes(b"PK")

users, sessions, roles = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"]
real_get, real_perms = users.get, roles.perms
import secrets  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # this run's made-up people: lg-test-<random>-<role>
ADMIN, AUDITOR, ANALYST, UA = RUN + "-workers-admin", RUN + "-workers-auditor", RUN + "-workers-analyst", "lg-check-workers"
PW = "the right pass phrase 42"
FAKE = {ADMIN: {"status": "active", "role": "lg-adm", "changed": 0, "hash": generate_password_hash(PW)},
        AUDITOR: {"status": "active", "role": auth.AUDITOR_ROLE, "changed": 0}, ANALYST: {"status": "active", "role": "lg-ana", "changed": 0}}
users.get = lambda name: FAKE.get(name) or real_get(name)
roles.perms = lambda role: ({"view", "settings", "audit", "users"} if role == "lg-adm" else {"audit"} if role == auth.AUDITOR_ROLE
                            else {"view", "unmasked"} if role == "lg-ana" else real_perms(role))
audit = A.AUTH["audit"]; real_add = audit.add; logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("detail", ""), k.get("target", "")))
real_ping = PS.ping
real_entry = A.REPORT_MAP.entry          # the report map: one new type it knows, one it does not
A.REPORT_MAP.entry = lambda n: {"title": "A Known New Report", "in_schema": True} if n in ("scan_known_new", "scan_http", "scan_ssh") else None
MADE = []


def client(user):
    token = sessions.create(user, "127.0.0.1", UA); MADE.append(token)
    csrf = max((s for s in sessions.s.values() if s["user"] == user and s.get("csrf")), key=lambda s: s["created"])["csrf"]   # the newest: the one this check made
    c = A.app.test_client(); c.set_cookie("lg_session", token)
    return c, {"User-Agent": UA, "X-CSRF-Token": csrf}


try:
    c, H = client(ADMIN)
    print("Locked by default; nothing secret comes out")
    r = c.get("/api/pipeline/settings", headers=H); d = r.json or {}
    ok("the Workers settings open for an administrator, locked", r.status_code == 200 and d.get("found") and d.get("unlocked") is False, str(r.status_code))
    body = r.get_data(as_text=True)
    ok("no password, server or mailbox login is in the answer", not any(s in body for s in ("Very-Secret", "IMAP_PASSWORD", "MONGO_PASSWORD", "mail.example.org", "csirt@example.org")))
    vals = {f["key"]: f["value"] for f in d.get("fields", [])}
    ok("current values come from the pipeline's .env (unset ones show the pipeline's default)",
       vals.get("EMAIL_DAYS") == "7" and vals.get("MAIL_AUTH") == "log", str(vals)[:160])
    ok("the mail server's certificate check is not offered", "WORKERS" in vals and "IMAP_VERIFY_TLS" not in vals, str(sorted(vals)))
    r = c.post("/api/pipeline/settings", json={"values": {"EMAIL_DAYS": "3"}}, headers=H)
    ok("saving while locked is refused", r.status_code == 403 and (r.json or {}).get("locked"), str(r.status_code))
    r = c.post("/api/pipeline/settings", json={"values": {"EMAIL_DAYS": "3"}}, headers={"User-Agent": UA})
    ok("…and without the page's CSRF token too", r.status_code == 403)

    print("Unlock with the administrator's own password")
    A.AUTH["throttle"].clear_address("127.0.0.1")
    r = c.post("/api/pipeline/unlock", json={"password": "wrong"}, headers=H)
    ok("a wrong password is refused and logged", r.status_code == 403 and any(e == "pipeline_unlock_failed" for e, *_ in logged), str(r.status_code))
    ok("…and counted like a failed sign-in", A.AUTH["throttle"].left("127.0.0.1", ADMIN) < 5)
    r = c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    ok("the right password unlocks it for 10 minutes, logged", r.status_code == 200 and r.json.get("unlocked_for") == 600
       and any(e == "pipeline_unlock" for e, *_ in logged), str(r.status_code))
    other, H2 = client(ADMIN)
    ok("…for this session only (another session of the same person stays locked)",
       other.get("/api/pipeline/settings", headers=H2).json.get("unlocked") is False)

    print("Saving: a request in the platform's own data folder, the pipeline's .env untouched until the pipeline applies it")
    for bad, why in (({"IMAP_PASSWORD": "x"}, "a password"), ({"MONGO_PASSWORD": "x"}, "the database password"),
                     ({"WORKERS": "0"}, "below the minimum"), ({"WORKERS": "6\nIMAP_PASSWORD=x"}, "a second line"),
                     ({"MAIL_AUTH_DOMAIN": "not a domain"}, "a bad domain"), ({"MAIL_AUTH": "maybe"}, "an unknown mode"),
                     ({"GMAIL_LABEL": "x"}, "another provider's setting"),
                     ({"IMAP_VERIFY_TLS": "false"}, "the certificate check, which is no setting any more")):
        r = c.post("/api/pipeline/settings", json={"values": bad}, headers=H)
        ok(f"refused: {why}", r.status_code == 400, str(r.status_code))
    ok("…no request was made by any refused save", not WS.pending(PLAT))
    r = c.post("/api/pipeline/settings", json={"values": {"EMAIL_DAYS": "3", "MAIL_AUTH": "enforce",
                                                           "WORKERS": "6", "ZIP_MAX_RATIO": "150"}}, headers=H)
    ok("a valid save requests exactly what changed", r.status_code == 200 and sorted(r.json["changed"]) == ["EMAIL_DAYS", "MAIL_AUTH", "ZIP_MAX_RATIO"]
       and "next run" in r.json.get("note", ""), str(r.json))
    reqs = list((PLAT / "pipeline_requests").glob("*.json"))
    ok("…written only into the platform's data folder (mode 600), the pipeline's .env not touched by the platform",
       len(reqs) == 1 and oct(os.stat(reqs[0]).st_mode & 0o777) == "0o600" and (PIPE / ".env").read_text() == ENV0, str(reqs))
    det = next((d_ for e, d_, _ in logged if e == "pipeline_change_requested"), "")
    ok("…logged old → new, without any password", "EMAIL_DAYS: 7 → 3" in det and "MAIL_AUTH: log → enforce" in det and "Secret" not in det, det[:160])
    g_ = c.get("/api/pipeline/settings", headers=H).json
    ok("…locked again, and the page shows it waiting for the pipeline's next run", g_.get("unlocked") is False and len(g_.get("pending") or []) == 1)
    n = apply_now()
    env = (PIPE / ".env").read_text()
    ok("the pipeline's next run checks the request again and applies it to its own .env", n == 1 and "EMAIL_DAYS=3" in env and "MAIL_AUTH=enforce" in env
       and "ZIP_MAX_RATIO=150" in env, env[-200:])
    ok("…passwords and comments exactly as before, mode 600; the request is gone",
       "IMAP_PASSWORD=Very-Secret-Mailbox-9" in env and "MONGO_PASSWORD=Very-Secret-Mongo-7" in env and "# a comment that must stay" in env
       and oct(os.stat(PIPE / ".env").st_mode & 0o777) == "0o600" and not WS.pending(PLAT))
    g_ = c.get("/api/pipeline/settings", headers=H).json
    ok("…the page shows it applied, and the result goes into the audit log", (g_.get("results") or [{}])[0].get("status") == "applied"
       and any(e == "pipeline_request_applied" and "EMAIL_DAYS: 7 → 3" in d_ for e, d_, _ in logged))
    c.get("/api/pipeline/settings", headers=H)
    ok("…once (looking again does not log it again)", sum(1 for e, *_ in logged if e == "pipeline_request_applied") == 1)

    print("A request file is never trusted as it is: the pipeline checks it again")
    WS.make_request(PLAT, "settings", {"values": {"IMAP_PASSWORD": "stolen", "IMAP_SERVER": "evil.example"}}, "someone")
    WS.make_request(PLAT, "settings", {"values": {"WORKERS": "4\nIMAP_PASSWORD=stolen"}}, "someone")
    (PLAT / "pipeline_requests" / "made-up.json").write_text(json.dumps({"id": "made-up", "kind": "settings", "values": {"WORKERS": "2"}}))
    WS.make_request(PLAT, "release", {"qid": "../../etc/passwd"}, "someone")
    before = (PIPE / ".env").read_text()
    n = apply_now()
    res = WS.results(PLAT, limit=10)
    ok("a password, a second line, a forged request file and a made-up release are all refused; the .env is unchanged",
       n == 0 and (PIPE / ".env").read_text() == before and sum(1 for r_ in res if r_.get("status") == "refused") == 4, str([r_.get("reason") for r_ in res][:4]))
    c.get("/api/pipeline/settings", headers=H)
    ok("…each refusal goes into the audit log (as an alert)", sum(1 for e, *_ in logged if e == "pipeline_request_refused") == 4)

    print("A request that makes the pipeline less strict waits for someone on the server (a file alone is not enough)")
    rd = PLAT / "pipeline_requests"
    before = (PIPE / ".env").read_text()           # now MAIL_AUTH=enforce, ZIP_MAX_RATIO=150
    forged = {k: WS.make_request(PLAT, "settings", {"values": v}, "a compromised web app")
              for k, v in (("lower", {"MAIL_AUTH": "log"}), ("off", {"MAIL_AUTH": "off"}), ("signer", {"MAIL_AUTH_DOMAIN": "evil.example"}),
                           ("zip", {"ZIP_MAX_RATIO": "300"}))}
    tighter = WS.make_request(PLAT, "settings", {"values": {"WORKERS": "4"}}, "a compromised web app")
    n = apply_now()
    env = (PIPE / ".env").read_text()
    ok("sender check lowered or off, another signer, an unzip limit loosened: none applied, all still waiting",
       "MAIL_AUTH=enforce" in env and "ZIP_MAX_RATIO=150" in env and "evil.example" not in env
       and {p.stem for p in rd.glob("*.json")} == set(forged.values()), env[-160:])
    ok("…while a change that is no weaker (performance) is applied at once", n == 1 and "WORKERS=4" in env)
    ok("…the waiting ones leave no result yet (nothing to log until they are confirmed or expire)",
       not any(r_.get("id") in forged.values() for r_ in WS.results(PLAT, limit=50)))
    pend = {r_["id"]: r_ for r_ in WS.pending(PLAT, WS.read_env(PIPE / ".env"), PIPE)}
    ok("…each says why it waits and the command to confirm it", all(pend[i].get("weakens") and pend[i]["confirm"] == f"./confirm_request.sh {i}"
       and pend[i]["confirmed"] is False for i in forged.values()), str(pend.get(forged["zip"]))[:200])
    ok("…the same value as now is no change (MAIL_AUTH enforce → enforce needs nothing)",
       WS.weakens({"kind": "settings", "values": {"MAIL_AUTH": "enforce"}}, WS.read_env(PIPE / ".env")) == [])
    ok("…a new API key and a release always wait", WS.weakens({"kind": "apikey"}, {}) and WS.weakens({"kind": "release"}, {}))
    ok("confirm_request.sh lists them, and refuses an id that does not wait", WS.cli([]) == 0 and WS.cli(["20260101T000000Z-000000000000", "--yes"]) == 1
       and WS.cli([tighter, "--yes"]) == 1)
    ok("confirming writes the confirmation in the PIPELINE's folder (mode 600), with the request's SHA-256",
       confirm(forged["zip"]) == 0 and oct(os.stat(PIPE / "confirmed_requests" / f"{forged['zip']}.json").st_mode & 0o777) == "0o600"
       and json.loads((PIPE / "confirmed_requests" / f"{forged['zip']}.json").read_text())["sha256"] == WS.request_sha(rd / f"{forged['zip']}.json"))
    confirm(forged["lower"])
    p_ = rd / f"{forged['lower']}.json"                 # swapped after the confirmation: log → off
    p_.write_text(p_.read_text().replace('"MAIL_AUTH": "log"', '"MAIL_AUTH": "off"'))
    n = apply_now()
    env = (PIPE / ".env").read_text()
    res = {r_["id"]: r_ for r_ in WS.results(PLAT, limit=50)}
    ok("a confirmed request is applied, and its result says who confirmed it on the server",
       "ZIP_MAX_RATIO=300" in env and res[forged["zip"]]["status"] == "applied" and res[forged["zip"]].get("confirmed_on_server"), str(res.get(forged["zip"]))[:200])
    ok("a request changed after its confirmation is refused (the hash no longer matches)", "MAIL_AUTH=enforce" in env
       and res[forged["lower"]]["status"] == "refused" and "changed after" in res[forged["lower"]]["reason"])
    ok("…each confirmation is used once (deleted)", not any((PIPE / "confirmed_requests").glob("*.json")))
    old = "20200101T000000Z-0123456789ab"              # older than CONFIRM_DAYS, never confirmed
    (rd / f"{old}.json").write_text(json.dumps({"id": old, "kind": "settings", "values": {"MAIL_AUTH": "off"}, "by": "x", "at": "2020-01-01"}))
    apply_now()
    ok("an unconfirmed request is refused after 7 days", WS.results(PLAT, limit=50) and {r_["id"]: r_ for r_ in WS.results(PLAT, limit=50)}[old]["status"] == "refused"
       and "within 7 days" in {r_["id"]: r_ for r_ in WS.results(PLAT, limit=50)}[old]["reason"])
    c.get("/api/pipeline/settings", headers=H)
    ok("…the audit log has who confirmed it on the server", any(e == "pipeline_request_applied" and "confirmed on the server by" in d_ for e, d_, _ in logged))
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    r = c.post("/api/pipeline/settings", json={"values": {"MAIL_AUTH": "log"}}, headers=H)
    g_ = c.get("/api/pipeline/settings", headers=H).json
    row = next((x for x in g_.get("pending") or [] if x["id"] == (r.json or {}).get("request")), {})
    ok("from Settings, a weakening change says it waits for the server and gives the command; the page shows it too",
       r.status_code == 200 and r.json.get("confirm") and "./confirm_request.sh" in r.json.get("note", "") and row.get("confirm")
       and g_.get("pipeline_dir"), str(r.json)[:240])
    ok("…and the request in the audit log says so", any(e == "pipeline_change_requested" and "waits for confirmation on the server" in d_ for e, d_, _ in logged))
    for p_ in rd.glob("*.json"):
        p_.unlink()

    print("The confirmation screen cannot be redrawn by a forged request; more weakening changes wait")
    import contextlib, io as _io
    ESC = "\x1b[2A\x1b[2K\x9b2K\u202eevil"
    forged_esc = WS.make_request(PLAT, "settings", {"values": {"MAIL_AUTH": "off"}}, "admin" + ESC)
    p_ = rd / f"{forged_esc}.json"                      # its "at" with control codes too, as a forger would write it
    j_ = json.loads(p_.read_text()); j_["at"] = "2026-11-12" + ESC; p_.write_text(json.dumps(j_))
    bad_val = WS.make_request(PLAT, "settings", {"values": {"MAIL_AUTH_DOMAIN": "shadowserver.org" + ESC}}, "x")
    shown = _io.StringIO()
    with contextlib.redirect_stdout(shown):
        WS.cli([]); WS.cli([forged_esc, "--yes"]); rc_bad = WS.cli([bad_val, "--yes"])
    out_ = shown.getvalue()
    ok("control codes in by, at and values never reach the terminal (escape, C1 \\x9b, right-to-left override)",
       not any(ch in out_ for ch in ("\x1b", "\x9b", "\u202e")) and "admin?[2A" in out_, repr(out_[:300]))
    ok("a malformed request (control codes in a value) is listed as MALFORMED and cannot be confirmed",
       "MALFORMED" in out_ and rc_bad == 1 and WS.confirmation(PIPE, bad_val) is None)
    msgs = []

    class _H(logging.Handler):
        def emit(self, rec): msgs.append(rec.getMessage())
    lg = logging.getLogger("lg-check-workers"); hh = _H(); lg.addHandler(hh)
    WS.make_request(PLAT, "settings", {"values": {"WORKERS": "5"}}, "someone" + ESC)
    apply_now()
    lg.removeHandler(hh)
    ok("…nor the pipeline's log", msgs and not any(ch in m for m in msgs for ch in ("\x1b", "\x9b", "\u202e")), repr(msgs[:3])[:300])
    res = {r_["id"]: r_ for r_ in WS.results(PLAT, limit=50)}
    ok("…the confirmed one (shown cleaned) is applied as it was written", res.get(forged_esc, {}).get("status") == "applied"
       and "MAIL_AUTH=off" in (PIPE / ".env").read_text())
    WS.write_env(PIPE / ".env", {"MAIL_AUTH": "enforce"}); lg_web_copy.write(PIPE)
    e_ = {"REPORT_SOURCE": "api", "ZIP_MAX_UNPACKED_MB": "2048", "ZIP_MAX_RATIO": "200", "ZIP_MAX_FILES": "100", "ZIP_KEEP_FREE_MB": "1024"}
    W = lambda v: WS.weakens({"kind": "settings", "values": v}, e_)
    ok("the API given up for the mailbox waits (api → email); email → api does not",
       W({"REPORT_SOURCE": "email"}) and not WS.weakens({"kind": "settings", "values": {"REPORT_SOURCE": "api"}}, {"REPORT_SOURCE": "email"}))
    ok("a loosened unzip limit waits: more unpacked size, ratio or files, less space kept free",
       all(W({k: v}) for k, v in (("ZIP_MAX_UNPACKED_MB", "4096"), ("ZIP_MAX_RATIO", "201"), ("ZIP_MAX_FILES", "101"), ("ZIP_KEEP_FREE_MB", "512"))))
    ok("…a tightened one does not (applied at the next run)",
       not any(W({k: v}) for k, v in (("ZIP_MAX_UNPACKED_MB", "1024"), ("ZIP_MAX_RATIO", "100"), ("ZIP_MAX_FILES", "50"), ("ZIP_KEEP_FREE_MB", "2048"))))
    loose = WS.make_request(PLAT, "settings", {"values": {"ZIP_MAX_RATIO": "100000"}}, "a compromised web app")
    apply_now()
    ok("…and the pipeline holds a loosened limit for confirmation", "ZIP_MAX_RATIO=100000" not in (PIPE / ".env").read_text()
       and (rd / f"{loose}.json").exists())
    for p_ in rd.glob("*.json"):
        p_.unlink()

    print("Files the web app can rewrite are never trusted (external review, 2026-11-12)")
    real_off = WS.make_request(PLAT, "settings", {"values": {"MAIL_AUTH": "off"}}, "a compromised web app")
    sha_off = WS.request_sha(rd / f"{real_off}.json")
    (PIPE / "confirmed_requests").mkdir(exist_ok=True)
    os.rename(rd / "done", rd / "done.real")
    os.symlink(PIPE / "confirmed_requests", rd / "done")             # the reviewer's attack: done/ → confirmed_requests/
    (rd / "0000-decoy.json").write_text(json.dumps({"id": real_off, "kind": "settings", "sha256": sha_off, "by": "root", "at": "now"}))
    apply_now()
    ok("done/ replaced by a symlink to confirmed_requests/: nothing read or written, no forged confirmation, MAIL_AUTH unchanged",
       not any((PIPE / "confirmed_requests").iterdir()) and "MAIL_AUTH=enforce" in (PIPE / ".env").read_text()
       and (rd / f"{real_off}.json").exists(), str(list((PIPE / "confirmed_requests").iterdir())))
    os.unlink(rd / "done"); os.rename(rd / "done.real", rd / "done")
    apply_now()                                                      # done/ is a folder again: the decoy is refused...
    res = WS.results(PLAT, limit=100)
    decoy = [r_ for r_ in res if r_.get("by") == "root"]
    ok("…with done/ a folder again, the decoy is refused under a name of its own, never the id it claims",
       decoy and decoy[0]["status"] == "refused" and decoy[0]["id"].startswith("refused-") and not (rd / "done" / f"{real_off}.json").exists()
       and "sha256" not in decoy[0], str(decoy[:1])[:200])
    ok("…and the real 'sender check off' still waits (no confirmation was made)", (rd / f"{real_off}.json").exists()
       and WS.confirmation(PIPE, real_off) is None and "MAIL_AUTH=enforce" in (PIPE / ".env").read_text())
    (rd / f"{real_off}.json").unlink()
    keyfile = tmp / "gmail-service-account.json"
    keyfile.write_text(json.dumps({"type": "service_account", "private_key": "stand-in-for-a-key-TOPSECRET", "id": "x"}))
    os.symlink(keyfile, rd / "20261112T000000Z-aaaaaaaaaaaa.json")
    apply_now()
    every = "".join(p_.read_text() for p_ in (rd / "done").glob("*.json"))
    ok("a request file that is a symlink (to a key file) is not read: nothing of it reaches a result",
       "TOPSECRET" not in every and "private_key" not in every and not (rd / "20261112T000000Z-aaaaaaaaaaaa.json").exists())
    ok("…results hold a fixed list of fields only", all(set(r_) <= {"id", "kind", "by", "at", "values", "qid", "status", "reason",
                                                                       "changed", "applied_at", "confirmed_on_server"} for r_ in WS.results(PLAT, 100)))
    os.rename(rd, tmp / "requests-real"); os.symlink(tmp / "requests-real", rd)
    WS.make_request(PLAT, "settings", {"values": {"WORKERS": "3"}}, "someone")
    n = apply_now()
    ok("the requests folder itself a symlink: nothing read or applied", n == 0 and "WORKERS=3" not in (PIPE / ".env").read_text())
    os.unlink(rd); os.rename(tmp / "requests-real", rd)
    for p_ in rd.glob("*.json"):
        p_.unlink()
    print("Compared by what a value means to the pipeline, not as text")
    for word in ("block", "on", "Enforce"):
        ok(f"MAIL_AUTH={word} (Block) → log counts as weakening", WS.weakens({"kind": "settings", "values": {"MAIL_AUTH": "log"}}, {"MAIL_AUTH": word}))
    ok("MAIL_AUTH unset (Record only) → log is no change", not WS.weakens({"kind": "settings", "values": {"MAIL_AUTH": "log"}}, {}))
    ok("ZIP_KEEP_FREE_MB=0 means the default 1024: lowering it to 512 counts as loosening",
       WS.weakens({"kind": "settings", "values": {"ZIP_KEEP_FREE_MB": "512"}}, {"ZIP_KEEP_FREE_MB": "0"}))
    WS.write_env(PIPE / ".env", {"MAIL_AUTH": "enforce  # x"}); lg_web_copy.write(PIPE)
    shown = {f["key"]: f["value"] for f in c.get("/api/pipeline/settings", headers=H).json["fields"]}
    ok("a value with a comment behind it is shown as the pipeline takes it, so the next save switches nothing off",
       shown["MAIL_AUTH"] == "enforce", str(shown)[:300])
    for written, mode in (("log  # x", "log"), ("off  # x", "enforce"), ("block", "enforce")):
        WS.write_env(PIPE / ".env", {"MAIL_AUTH": written, "WORKERS": "6"}); lg_web_copy.write(PIPE)
        shown = {f["key"]: f["value"] for f in c.get("/api/pipeline/settings", headers=H).json["fields"]}
        c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
        r = c.post("/api/pipeline/settings", json={"values": {"MAIL_AUTH": shown["MAIL_AUTH"], "WORKERS": "5"}}, headers=H)
        ok(f"MAIL_AUTH={written!r} is shown as {mode}; saving another setting asks for that one only, nothing to confirm",
           shown["MAIL_AUTH"] == mode and r.status_code == 200 and r.json.get("changed") == ["WORKERS"] and not r.json.get("confirm"), str(r.json))
    for p_ in rd.glob("*.json"):                       # not applied: drop them
        p_.unlink()
    WS.write_env(PIPE / ".env", {"WORKERS": "6"}); lg_web_copy.write(PIPE)

    print("Shadowserver API key")
    sent = {}

    class Resp:
        def __init__(self, body): self.b = body
        def read(self, n=-1): return self.b
        def __enter__(self): return self
        def __exit__(self, *a): return False

    seen = []

    def fake_urlopen(req, timeout=None):
        seen.append((req.full_url, req.data, req.get_header("Hmac2")))
        ans = {"pong": "2026-11-12 10:00:00"} if req.full_url.endswith("/test/ping") else ["example"]
        return Resp(json.dumps(ans).encode())
    # the call goes through https_only (https, redirects included): its opener is the one replaced
    PS.https_only._OPENER = type("FakeOpener", (), {"open": staticmethod(lambda req, timeout=None: fake_urlopen(req, timeout))})()
    okp, m = PS.ping("KEY12345678", "SECRET-abc-123")
    sign = lambda b: hmac.new(b"SECRET-abc-123", b, hashlib.sha256).hexdigest()
    ok("the check is test/ping then reports/subscribed on Shadowserver's API, the key in the JSON body, each body signed with the secret (HMAC2)",
       okp and [u for u, _, _ in seen] == ["https://transform.shadowserver.org/api2/test/ping", "https://transform.shadowserver.org/api2/reports/subscribed"]
       and all(json.loads(b) == {"apikey": "KEY12345678"} and s == sign(b) for _, b, s in seen), str(seen)[:200])
    ok("…and says which reports the key would fetch", "example" in m, m)
    r = c.post("/api/pipeline/apikey", json={"key": "KEY12345678", "secret": "SECRET-abc-123"}, headers=H)
    ok("entering a key while locked is refused", r.status_code == 403)
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    PS.ping = lambda k, s, url=None, timeout=15: (False, "Invalid API key")
    r = c.post("/api/pipeline/apikey", json={"key": "KEY12345678", "secret": "SECRET-abc-123"}, headers=H)
    ok("a key Shadowserver refuses is not requested", r.status_code == 400 and not WS.pending(PLAT), str(r.json))
    PS.ping = lambda k, s, url=None, timeout=15: (True, "Shadowserver accepted the key and secret")
    r = c.post("/api/pipeline/apikey", json={"key": "KEY12345678", "secret": "SECRET-abc-123"}, headers=H)
    g_ = c.get("/api/pipeline/settings", headers=H)
    ok("a key Shadowserver accepts waits for the pipeline, and the page never shows it", r.status_code == 200 and g_.json["api"]["key_waiting"]
       and "KEY12345678" not in g_.get_data(as_text=True) and "SECRET-abc" not in g_.get_data(as_text=True), str(r.status_code))
    apply_now()
    ok("…a new key waits for confirmation on the server (not saved by the next run alone)",
       "SHADOWSERVER_API_KEY" not in (PIPE / ".env").read_text() and r.json.get("confirm") and WS.pending(PLAT))
    confirm(r.json["request"])
    apply_now()
    env = (PIPE / ".env").read_text()
    ok("once confirmed, the pipeline saves it in its own .env; the request (the only copy outside it) is deleted",
       "SHADOWSERVER_API_KEY=KEY12345678" in env and "SHADOWSERVER_API_SECRET=SECRET-abc-123" in env and not WS.pending(PLAT))
    g_ = c.get("/api/pipeline/settings", headers=H)
    every_file = "".join(p.read_text() for p in PLAT.rglob("*.json"))
    ok("…afterwards the page only says it is set; no result or log holds the key or secret", g_.json["api"]["key_set"]
       and "KEY12345678" not in g_.get_data(as_text=True) and "SECRET-abc" not in every_file and "KEY12345678" not in every_file)
    ok("…and the audit log never holds them", not any("KEY12345678" in d_ or "SECRET-abc" in d_ for _, d_, _ in logged))

    print("How the reports are fetched: e-mail or the API")
    src = next(f for f in c.get("/api/pipeline/settings", headers=H).json["fields"] if f["key"] == "REPORT_SOURCE")
    ok("the choice is offered with readable labels, e-mail by default", src["value"] == "email"
       and [x["label"] for x in src["choices"]] == ["By e-mail (the mailbox)", "Shadowserver report API"], str(src["choices"]))
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    r = c.post("/api/pipeline/settings", json={"values": {"REPORT_SOURCE": "api"}}, headers=H)
    apply_now()
    ok("the API can be chosen once a key is saved", r.status_code == 200 and "REPORT_SOURCE=api" in (PIPE / ".env").read_text(), str(r.json))
    keep_env = (PIPE / ".env").read_text()
    (PIPE / ".env").write_text("\n".join(l for l in keep_env.splitlines() if not l.startswith("SHADOWSERVER_API")) + "\n"); lg_web_copy.write(PIPE)
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    r = c.post("/api/pipeline/settings", json={"values": {"REPORT_SOURCE": "api", "EMAIL_DAYS": "4"}}, headers=H)
    ok("…but not without a saved key (nothing requested)", r.status_code == 400 and "API key" in r.json.get("error", "") and not WS.pending(PLAT), str(r.json))
    nokey = WS.make_request(PLAT, "settings", {"values": {"REPORT_SOURCE": "api"}}, "someone")
    apply_now()
    last = result_of(nokey)
    ok("…and the pipeline itself refuses the API without a key, too", last["status"] == "refused" and "no API key" in last["reason"], str(last))
    (PIPE / ".env").write_text(keep_env); lg_web_copy.write(PIPE)
    c.post("/api/pipeline/lock", json={}, headers=H)            # a refused save leaves it unlocked: lock it now

    print("Held-back reports")
    h = c.get("/api/pipeline/held", headers=H).json
    ok("listed for administrators, with result and reason", len(h["held"]) == 1 and h["held"][0]["result"] == "fail" and h["mode"] == "enforce", str(h)[:160])
    ok("…and what the failure usually means (2026-11-15)", bool(h["held"][0].get("hint")), h["held"][0].get("hint"))
    w = c.get("/api/pipeline/sender-week", headers=H).json or {}
    ok("Sender check, last 7 days: day by day, with each kind of failure and its hint; not ready while one failed",
       w.get("found") and len(w.get("per_day", [])) == 7 and w.get("failed", 0) >= 1 and not w.get("ready")
       and all(f.get("hint") for f in w.get("failures", [])), str({k: w.get(k) for k in ("found", "failed", "ready")}))
    qid = h["held"][0]["id"]
    r = c.post("/api/pipeline/release", json={"id": qid}, headers=H)
    ok("releasing while locked is refused", r.status_code == 403 and not WS.pending(PLAT))
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    r = c.post("/api/pipeline/release", json={"id": "../../etc"}, headers=H)
    ok("a made-up id is refused", r.status_code == 404)
    r = c.post("/api/pipeline/release", json={"id": qid}, headers=H)
    ok("unlocked, the release is requested (nothing written in the pipeline's folder by the platform), logged",
       r.status_code == 200 and not (qdir / MA.RELEASE_FILE).exists() and any(e == "sender_release" for e, *_ in logged)
       and c.get("/api/pipeline/held", headers=H).json["held"][0]["release_asked"], str(r.status_code))
    apply_now()
    ok("…a release waits for confirmation on the server (the next run alone does not release it)",
       not (qdir / MA.RELEASE_FILE).exists() and r.json.get("confirm"))
    confirm(r.json["request"])
    apply_now()
    ok("…once confirmed, the pipeline's next run marks it released (its fetch step then lets it through)", (qdir / MA.RELEASE_FILE).exists())

    print("Held-back reports: by Shadowserver's file names, chosen one by one or all (2026-11-15)")
    q2, q3 = MA.quarantine_dir(PIPE, "k2"), MA.quarantine_dir(PIPE, "k3")
    MA.write_meta(q2, "k2", dict(base, result="fail", reason="body changed"), "Report: scan_http",
                  ["2026-11-15-scan_http-example-geo.csv", "2026-11-15-event4_sinkhole_http-example-geo.csv.zip"], set())
    MA.write_meta(q3, "k3", dict(base, result="none", reason="no DKIM signature"), "Odd", ["invoice.pdf.exe"], set())
    for q_, n_ in ((q2, "2026-11-15-scan_http-example-geo.csv"), (q2, "2026-11-15-event4_sinkhole_http-example-geo.csv.zip"),
                   (q3, "invoice.pdf.exe")):                 # their files, in files/ as the pipeline keeps them
        (q_ / "files").mkdir(exist_ok=True)
        (q_ / "files" / n_).write_bytes(b"PK")
    h = c.get("/api/pipeline/held", headers=H).json["held"]
    by = {x["id"]: x for x in h}
    n2 = by.get(q2.name, {}).get("names", [])
    ok("each held-back e-mail lists its report files by their Shadowserver names, with the day and the report",
       [x["file"] for x in n2] == ["2026-11-15-scan_http-example-geo.csv", "2026-11-15-event4_sinkhole_http-example-geo.csv.zip"]
       and n2[0]["date"] == "2026-11-15" and n2[0]["report"] == "scan_http" and all(x["shadowserver"] for x in n2), str(n2))
    ok("…a file not named like a Shadowserver report is flagged", by.get(q3.name, {}).get("names", [{}])[0].get("shadowserver") is False)
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    r = c.post("/api/pipeline/release", json={"ids": [q2.name, "../../etc"]}, headers=H)
    ok("a list with anything that is not a held-back report is refused whole", r.status_code == 404
       and not any(set(x.get("qids") or []) & {q2.name} for x in WS.pending(PLAT)), str(r.status_code))
    r = c.post("/api/pipeline/release", json={"ids": [q2.name, q3.name]}, headers=H)
    pend = [x for x in WS.pending(PLAT) if x.get("kind") == "release" and x.get("qids")]
    ok("two chosen at once: ONE request naming both (one confirmation on the server), each logged",
       r.status_code == 200 and r.json.get("count") == 2 and len(r.json.get("requests", [])) == 1 and len(pend) == 1
       and sorted(pend[0]["qids"]) == sorted([q2.name, q3.name])
       and sum(1 for e, *rest in logged if e == "sender_release") >= 3, str(r.json))
    ok("…both shown as asked", all(x["release_asked"] for x in c.get("/api/pipeline/held", headers=H).json["held"] if x["id"] in (q2.name, q3.name)))
    apply_now()
    ok("…not released before it is confirmed", not (q2 / MA.RELEASE_FILE).exists() and not (q3 / MA.RELEASE_FILE).exists())
    confirm(r.json["request"])
    apply_now()
    last = result_of(r.json["request"])
    ok("…once confirmed, the next run releases both, and the result names the files",
       (q2 / MA.RELEASE_FILE).exists() and (q3 / MA.RELEASE_FILE).exists() and last.get("status") == "applied"
       and "2026-11-15-scan_http-example-geo.csv" in " ".join(last.get("changes") or [str(last)]), str(last)[:300])

    print("Held-back reports whose attachments use a name the quarantine reserves (Ponytail 2026-11-30)")
    q4 = MA.quarantine_dir(PIPE, "k4")
    MA.write_meta(q4, "k4", dict(base, result="none", reason="no DKIM signature"), "Odd too", ["RELEASE", "x.csv"], set())
    h4 = {x["id"]: x for x in c.get("/api/pipeline/held", headers=H).json["held"]}.get(q4.name, {})
    ok("listed as one that cannot be released, naming why",
       h4.get("unsafe") == ["RELEASE"] and h4.get("cannot_release") == "cannot be released: its attachments use a name the quarantine reserves",
       str(h4)[:300])
    ok("…the others are not flagged", all(not x.get("unsafe") and not x.get("cannot_release")
                                          for x in c.get("/api/pipeline/held", headers=H).json["held"] if x["id"] != q4.name))
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    n_rel = sum(1 for e, *rest in logged if e == "sender_release")
    pend0 = len(WS.pending(PLAT))
    # FAILS on the old code: the release was requested (200) and left to the pipeline to refuse
    r = c.post("/api/pipeline/release", json={"id": q4.name}, headers=H)
    ok("…a release request for it is refused (400, with the reason), nothing requested or logged",
       r.status_code == 400 and "cannot be released: its attachments use a name the quarantine reserves" in (r.json or {}).get("error", "")
       and len(WS.pending(PLAT)) == pend0 and sum(1 for e, *rest in logged if e == "sender_release") == n_rel,
       f"{r.status_code} {r.json}")
    c.post("/api/pipeline/lock", json={}, headers=H)
    shutil.rmtree(q4, ignore_errors=True)

    print("Held-back reports read from the pipeline's shared/ folder (B10-4)")
    import pipeline_link as PL  # noqa: E402
    shared_dir, rel_tmp, cwd0 = PIPE / PL.SHARED, tempfile.mkdtemp(prefix="lg-psheld-"), os.getcwd()
    try:
        shared_dir.mkdir()
        shutil.copyfile(PIPE / PL.COPY_NAME, shared_dir / PL.COPY_NAME)
        (shared_dir / "lib").mkdir()                   # the pipeline's modules as shared/ carries them
        for m in ("mail_auth.py", "worker_settings.py"):
            if (PIPE / m).exists():
                shutil.copyfile(PIPE / m, shared_dir / "lib" / m)
        (shared_dir / "held.json").write_text(json.dumps({"held": [{"name": "k-rel", "meta": dict(
            base, result="none", reason="no DKIM signature", subject="Odd", files=["x.csv"])}]}))
        os.makedirs(os.path.join(rel_tmp, "k-rel"))
        open(os.path.join(rel_tmp, "k-rel", MA.RELEASE_FILE), "w").close()   # in the service's working folder
        os.chdir(rel_tmp)
        hj = c.get("/api/pipeline/held", headers=H).json or {}
        hr = {x["id"]: x for x in hj.get("held", [])}.get("k-rel", {}) or {"answer": str(hj)[:300]}
    finally:
        os.chdir(cwd0)
        shutil.rmtree(shared_dir, ignore_errors=True)
        shutil.rmtree(rel_tmp, ignore_errors=True)
    ok("…one listed from shared/ is not shown as asked because a folder of its name is in the service's working folder",
       hr and hr.get("release_asked") is False, str(hr)[:300])

    print("The mail server's expired certificate, accepted for now (2026-12-23)")
    FP, SER = "ab12" * 16, "0a1b2c3d"
    URL = "/api/pipeline/mail-certificate"
    CERT = {"state": "expired", "sha256": FP, "expires": "2026-12-01", "on_since": "", "off_on": "", "known_since": "2026-10-04", "seen_good": True,
            "armed": False, "serial": "", "last": {"word": "", "at": ""}}

    def cert_file(**more):
        (shared_dir / "mail_cert_state.json").write_text(json.dumps(dict(CERT, **more)))

    def cert_asked():
        return [json.loads(p_.read_text()) for p_ in sorted((PLAT / "pipeline_requests").glob("*.json"))]

    def cert_clear():
        for p_ in (PLAT / "pipeline_requests").glob("*.json"):
            p_.unlink()

    cert_clear()
    fresh0 = A.PIPELINE_SETTINGS["ctx"]["fresh"]
    try:
        (shared_dir / "lib").mkdir(parents=True)
        shutil.copyfile(PIPE / PL.COPY_NAME, shared_dir / PL.COPY_NAME)
        for m in ("mail_auth.py", "worker_settings.py"):
            shutil.copyfile(PIPE / m, shared_dir / "lib" / m)
        g_ = c.get("/api/pipeline/settings", headers=H).json or {}
        r = c.post(URL, json={"sha256": FP}, headers=H)
        ok("before the pipeline has said anything: not ready, and nothing can be asked", (g_.get("mail_cert") or {}).get("ready") is False
           and r.status_code == 409 and not cert_asked(), f"{r.status_code} {g_.get('mail_cert')}")
        cert_file()
        m_ = (c.get("/api/pipeline/settings", headers=H).json or {}).get("mail_cert") or {}
        ok("an expired one: the page's answer has the whole fingerprint and since when it was known", m_.get("ready") is True and m_.get("sha256") == FP
           and m_.get("known_since") == "2026-10-04", str(m_))
        # a row per role: neither the fingerprint nor the two changes
        got = {}
        for role in sorted((set(auth.DEFAULT_ROLES) | set(auth.FIXED_ROLES)) - {"admin"}):
            name_ = f"{RUN}-cert-{role}"
            FAKE[name_] = {"status": "active", "role": role, "changed": 0}
            rc, RH = client(name_)
            answers = [rc.get("/api/pipeline/settings", headers=RH), rc.post(URL, json={"sha256": FP}, headers=RH), rc.post(URL + "/off", json={}, headers=RH)]
            got[role] = ([x.status_code for x in answers], any(FP[:8] in x.get_data(as_text=True) for x in answers))
        for role, (codes, seen) in got.items():
            ok(f"{role}: refused, and no fingerprint in the answers", all(x in (401, 403) for x in codes) and not seen, str(codes))
        ok("…and none of them left a request", got and not cert_asked(), str(sorted(got)))
        r = c.post(URL, json={"sha256": FP}, headers={"User-Agent": UA})
        ok("without the page's CSRF token: refused", r.status_code == 403 and not cert_asked(), str(r.status_code))
        wrong = {}
        for what_, body_, want_ in (("another certificate", {"sha256": "cd34" * 16}, 409), ("no fingerprint", {}, 400), ("a part of it", {"sha256": FP[:8]}, 400),
                                    ("not a text", {"sha256": [FP]}, 400), ("no serial number", {"sha256": FP, "serial": "twelve"}, 400)):
            r = c.post(URL, json=body_, headers=H)
            if r.status_code != want_:
                wrong[what_] = r.status_code
        ok("another certificate than the page showed, no whole fingerprint, a serial number that is none: refused, nothing asked", not wrong and not cert_asked(), str(wrong))
        wrong = {}
        for st_ in ("good", "on", "other", "old", "record", "own_file", "unsaved", "unused", "made up"):
            cert_file(state=st_)
            r = c.post(URL, json={"sha256": FP}, headers=H)
            if r.status_code != 409 or FP in c.get("/api/pipeline/settings", headers=H).get_data(as_text=True):
                wrong[st_] = r.status_code
        ok("nothing to accept in any other state, and no whole fingerprint in the answer then", not wrong and not cert_asked(), str(wrong))
        # FAILS on the old code: good, whatever its age
        got = {}
        for what_, ago_ in (("now", 0), ("27 hours", 27 * 3600), ("tomorrow", -86400), ("no time", None)):
            cert_file(state="good", seen="" if ago_ is None else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago_)))
            m_ = (c.get("/api/pipeline/settings", headers=H).json or {}).get("mail_cert") or {}
            got[what_] = (m_.get("state"), bool(m_.get("seen")))
        ok("good only when seen lately, else not checked, with its time", got == {"now": ("good", True), "27 hours": ("unchecked", True),
                                                                              "tomorrow": ("unchecked", True), "no time": ("unchecked", False)}, str(got))
        cert_file()
        n0 = len(logged)
        r = c.post(URL, json={"sha256": FP, "serial": "0A:1B:2C:3D"}, headers=H)
        q_ = cert_asked()
        ok("Verify: one request, the serial number as hex; said to be checked at the next run", r.status_code == 200 and len(q_) == 1 and q_[0]["kind"] == "mailcert"
           and q_[0]["on"] is True and q_[0]["sha256"] == FP and q_[0]["serial"] == SER and "checked at the next run" in r.json.get("note", ""), f"{r.status_code} {len(q_)}")
        det = " ".join(str(x) for x in logged[n0:])
        ok("…in the audit log with eight letters, never the serial number", FP[:8] in det and FP[:9] not in det and SER not in det.lower()
           and "serial number given" in det, det[:300])
        page_ = c.get("/api/pipeline/settings", headers=H)
        w_ = (page_.json.get("mail_cert") or {}).get("waiting")
        ok("…the page shows it waiting, without a confirmation on the server; no answer has the serial number", w_ == {"on": True, "serial": True}
           and SER not in page_.get_data(as_text=True).lower() and SER not in r.get_data(as_text=True).lower() and not any(x.get("confirm") for x in page_.json["pending"]), str(w_))
        cert_clear()
        n0 = len(logged)
        r = c.post(URL, json={"sha256": FP}, headers=H)
        det = " ".join(str(x) for x in logged[n0:])
        ok("known while it was good and no serial number: the audit log says Looking Glass knows it, not that nobody confirmed it", r.status_code == 200
           and "serial number not compared; Looking Glass knows this certificate" in det and "nobody outside" not in det and "never seen" not in det, det[:300])
        cert_clear()
        cert_file(state="other", armed=True)
        m_ = (c.get("/api/pipeline/settings", headers=H).json or {}).get("mail_cert") or {}
        r = c.post(URL + "/off", json={}, headers=H)
        ok("one is accepted and the server shows another: the page is told, and off is asked", m_.get("armed") is True and r.status_code == 200
           and [x["on"] for x in cert_asked()] == [False], f"{r.status_code} {m_}")
        cert_clear()
        cert_file(seen_good=False, known_since="")
        n0 = len(logged)
        r = c.post(URL, json={"sha256": FP}, headers=H)
        det = " ".join(str(x) for x in logged[n0:])
        ok("never seen good and no serial number: allowed, and the audit log says both", r.status_code == 200 and "confirmed by nobody outside" in det
           and "never seen while it was good" in det, det[:300])
        A.PIPELINE_SETTINGS["ctx"]["fresh"] = lambda: False
        cert_clear()
        cert_file()
        r1, r2 = c.post(URL, json={"sha256": FP}, headers=H), c.post(URL + "/off", json={}, headers=H)
        ok("a session older than 12 hours: on is refused, off is not", r1.status_code in (401, 403) and r2.status_code == 200
           and [x["on"] for x in cert_asked()] == [False], f"{r1.status_code} {r2.status_code}")
    finally:
        A.PIPELINE_SETTINGS["ctx"]["fresh"] = fresh0
        shutil.rmtree(shared_dir, ignore_errors=True)
        cert_clear()

    print("Held-back reports none of whose files is in quarantine (Ponytail 2026-11-30, U1)")
    q5 = MA.quarantine_dir(PIPE, "k5")
    MA.write_meta(q5, "k5", dict(base, result="none", reason="no DKIM signature"), "Emptied", ["2026-11-30-scan_x-ex.csv"], set())
    h5 = {x["id"]: x for x in c.get("/api/pipeline/held", headers=H).json["held"]}
    # FAILS on the old code: offered for release like any other
    ok("listed as one that cannot be released, naming why",
       h5.get(q5.name, {}).get("cannot_release") == "cannot be released: none of its files is in quarantine",
       str(h5.get(q5.name))[:300])
    ok("…the others are not flagged", all(not x.get("cannot_release") for i, x in h5.items() if i != q5.name),
       str([x.get("cannot_release") for x in h5.values()]))
    c.post("/api/pipeline/unlock", json={"password": PW}, headers=H)
    n_rel = sum(1 for e, *rest in logged if e == "sender_release")
    pend0 = len(WS.pending(PLAT))
    # FAILS on the old code: requested (200), then shown "release asked"
    r = c.post("/api/pipeline/release", json={"ids": [q5.name, q3.name]}, headers=H)
    ok("…a release request naming it is refused (400, with the reason), nothing requested or logged",
       r.status_code == 400 and "cannot be released: none of its files is in quarantine" in (r.json or {}).get("error", "")
       and len(WS.pending(PLAT)) == pend0 and sum(1 for e, *rest in logged if e == "sender_release") == n_rel,
       f"{r.status_code} {r.json}")
    # never kept, for want of room: the pipeline's own words, which say how to have them again
    m5, why5 = json.loads((q5 / "meta.json").read_text()), "its files were not kept: made up. To get them, made up"
    (q5 / "meta.json").write_text(json.dumps({**m5, "left_out": why5}))
    h5 = {x["id"]: x for x in c.get("/api/pipeline/held", headers=H).json["held"]}
    r = c.post("/api/pipeline/release", json={"ids": [q5.name]}, headers=H)
    ok("held without its files for want of room: the list and the refusal say so, and how to have them again",
       h5.get(q5.name, {}).get("cannot_release") == f"cannot be released: {why5}" and r.status_code == 400 and why5 in r.json["error"],
       f"{h5.get(q5.name, {}).get('cannot_release')} {r.status_code} {r.json}")
    c.post("/api/pipeline/lock", json={}, headers=H)
    shutil.rmtree(q5, ignore_errors=True)

    print("Audit portal → Sender check")
    a, HA = client(AUDITOR)
    r = a.get("/api/audit/sender", headers=HA); d = r.json or {}
    ok("the auditor reads it", r.status_code == 200 and d.get("found"), str(r.status_code))
    k = d.get("kpis", {})
    ok("figures: checked, passed, failed, unsigned, held back", k.get("checked") == 22 and k.get("pass") == 20 and k.get("fail") == 1
       and k.get("none") == 1 and k.get("held_back") == 1 and d.get("mode") == "enforce", str(k))
    ok("results per day cover the period", len(d.get("per_day", [])) == 30 and sum(x["pass"] for x in d["per_day"]) == 20)
    ok("the signing keys seen, with algorithm and key size", d.get("keys") == [{"signer": "shadowserver.org", "selector": "mail", "alg": "rsa-sha256", "bits": 1024, "reports": 20}], str(d.get("keys")))
    refs = [s["ref"] for s in d.get("standards", [])]
    ok("the standards next to the evidence (RFC 6376, 8301, 8463, 7489, NIST SP 800-177, SP 800-53 SI-7)",
       all(any(x in r_ for r_ in refs) for x in ("RFC 6376", "RFC 8301", "RFC 8463", "RFC 7489", "800-177", "SI-7")), str(refs))
    ok("…evidence only, no verdict words", not any(w in json.dumps(d["standards"]).lower() for w in ("compliant", "non-compliant", "passed the control", "verdict")))
    ok("…the key size evidence says what was seen", any("1024 bits (20)" in s["shows"] for s in d["standards"]))
    ok("reports that did not pass are listed with what happened", {x["result"]: x["action_label"] for x in d.get("odd", [])} == {"fail": "held back", "none": "processed"}, str(d.get("odd"))[:200])
    ty = d.get("types") or {}
    ok("new report types: the starting point counted, the two that arrived later listed, newest first",
       ty.get("recorded") == 4 and ty.get("since") == "2026-11-01" and [x["name"] for x in ty.get("new", [])] == ["scan_brandnew", "scan_known_new"], str(ty)[:220])
    ok("…each says whether the report definitions know it yet", {x["name"]: x["known"] for x in ty.get("new", [])} == {"scan_brandnew": False, "scan_known_new": True}
       and ty.get("new_without_definition") == 1 and next(x for x in ty["new"] if x["name"] == "scan_brandnew")["note"] == "new report, no definition yet")
    n_, HN = client(ANALYST)
    ok("an account without the audit permission cannot read it", n_.get("/api/audit/sender", headers=HN).status_code == 403)
    ok("…nor open the Workers settings", n_.get("/api/pipeline/settings", headers=HN).status_code == 403)
    ok("the auditor cannot open the Workers settings either", a.get("/api/pipeline/settings", headers=HA).status_code == 403)
finally:
    users.get, roles.perms = real_get, real_perms
    audit.add = real_add
    PS.ping = real_ping
    A.REPORT_MAP.entry = real_entry
    A.PIPELINE_SETTINGS["ctx"]["data_dir"] = os.path.join(A.BASE_DIR, "data")
    for t in MADE:
        sessions.end(token=t)
    A.AUTH["throttle"].clear_address("127.0.0.1")
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
