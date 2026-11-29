#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""System alerts in the admins' bell (system_alerts.py, notifications.py): restarts, a failed or missing pipeline run,
a low disk, a failed name refresh; admins only; cleared per person; a new event shows again; a broken file never
breaks the bell. Throwaway folders only; no database. Run: .venv/bin/python tests/check_system_alerts.py"""
import json, os, secrets, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-system-alerts")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1"); os.environ.setdefault("THREATMAP_SCHEDULE", "0"); os.environ["TRUST_PROXY"] = "0"
import system_alerts as SA  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


root = tempfile.mkdtemp(prefix="lg-sysalerts-")
plat, pipe = os.path.join(root, "platform"), os.path.join(root, "database")
os.makedirs(os.path.join(plat, "data")); os.makedirs(os.path.join(pipe, "reports"))
open(os.path.join(pipe, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n")
keep_env = os.environ.pop("PIPELINE_DIR", None)
try:
    now = time.time()
    A = SA.Alerts(plat, env={})
    keys = lambda: {a["key"].split(":")[0] for a in A.current(now)}  # noqa: E731
    print("Nothing to say")
    ok("no files: no alert", A.current(now) == [])
    print("Restarts")
    SA.note_start(os.path.join(plat, "data"), now=now - 3600)
    SA.note_start(os.path.join(plat, "data"), now=now - 3 * 86400)
    r = [a for a in A.current(now) if a["key"].startswith("restart")]
    ok("a start in the last 24 h is shown, an older one not", len(r) == 1 and not r[0]["problem"], str(r))
    ok("the restart file is private (600)", oct(os.stat(os.path.join(plat, "data", "restarts.jsonl")).st_mode & 0o777) == "0o600")
    for i in range(60):
        SA.note_start(os.path.join(plat, "data"), now=now - 5 * 86400 + i)
    ok("only the last 50 starts are kept", len(open(os.path.join(plat, "data", "restarts.jsonl")).read().splitlines()) == 50)
    SA.note_start(os.path.join(plat, "data"), now=now - 1800)          # a recent one again, for the checks below
    for k in (3, 2):
        SA.note_start(os.path.join(plat, "data"), now=now - k * 600)
    r = [a for a in A.current(now) if a["key"].startswith("restart")]
    ok("several starts in a day are one alert, the latest, with how many", len(r) == 1 and r[0]["key"] == f"restart:{round(now - 1200)}"
       and "3 times" in r[0]["title"], str(r))
    A.clear("ann", ["sys:" + r[0]["key"]])
    SA.note_start(os.path.join(plat, "data"), now=now - 60)
    ok("…cleared, a new start shows it again", any(i["id"] == f"sys:restart:{round(now - 60)}" for i in A.for_user("ann", now)))
    print("The mail server's certificate not checked (IMAP_VERIFY_TLS off in the pipeline's .env, 2026-11-26)")
    penv_path = os.path.join(pipe, ".env")
    base_env = open(penv_path).read()

    def with_pipe_env(extra):
        open(penv_path, "w").write(base_env + extra)
        return [a for a in A.current(now) if a["key"].startswith("mail-tls-off")]
    ok("unset (the default): checked, no reminder", with_pipe_env("") == [] and A.mail_tls_off() is False)
    for v in ("true", "1", "yes", "on", "TRUE"):
        ok(f"IMAP_VERIFY_TLS={v}: checked, no reminder", with_pipe_env(f"IMAP_VERIFY_TLS={v}\n") == [])
    for v in ("false", "0", "no", "off", "False"):
        f = with_pipe_env(f"IMAP_VERIFY_TLS={v}\n")
        ok(f"IMAP_VERIFY_TLS={v}: a problem in the bell, pointing at Settings → Workers",
           len(f) == 1 and f[0]["problem"] and f[0]["link"] == "/settings#workers" and "Check the mail server's certificate" in f[0]["text"], str(f))
    f = with_pipe_env("IMAP_VERIFY_TLS=false\n")
    nxt = [a for a in A.current(now + 86400) if a["key"].startswith("mail-tls-off")]
    ok("…said again every day (a new key each day), so a cleared reminder comes back tomorrow",
       f and nxt and f[0]["key"] != nxt[0]["key"], str((f, nxt)))
    A.clear("ann", ["sys:" + f[0]["key"]])
    ok("…cleared for the day by the person who read it", not any(i["id"] == "sys:" + f[0]["key"] for i in A.for_user("ann", now)))
    ok("Gmail API and Microsoft Graph always check: never this reminder",
       with_pipe_env("IMAP_VERIFY_TLS=false\nMAIL_PROVIDER=gmail_api\n") == [] and with_pipe_env("IMAP_VERIFY_TLS=false\nMAIL_PROVIDER=microsoft_graph\n") == [])
    # the platform's reading is the pipeline's own (mail_sources._truthy), where the pipeline is beside the platform
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pdir_ = next((d for d in (os.path.join(os.path.dirname(here), "database"), os.path.expanduser("~/shadowserver"))
                  if os.path.isfile(os.path.join(d, "mail_sources.py"))), None)
    if pdir_:
        import importlib.util
        spec_ = importlib.util.spec_from_file_location("lg_pipe_mail_sources", os.path.join(pdir_, "mail_sources.py"))
        ms_ = importlib.util.module_from_spec(spec_)
        try:
            spec_.loader.exec_module(ms_)
        except Exception as ex:  # noqa: BLE001
            ms_ = None
            print(f"  (the pipeline's mail_sources.py could not be loaded here: {ex})")
        if ms_ is not None:
            vals_ = ("true", "1", "yes", "on", "TRUE", " true ", "false", "0", "no", "off", "False", "", "maybe")
            mism = []
            for v in vals_:
                with_pipe_env(f"IMAP_VERIFY_TLS={v}\n")
                if A.mail_tls_off() != (not ms_._truthy(v)):
                    mism.append(v)
            ok("…'off' means exactly what it means to the pipeline (mail_sources._truthy), for every spelling", not mism, str(mism))
            open(penv_path, "w").write(base_env)
    else:
        print("  (the pipeline is not beside this platform: its own reading of IMAP_VERIFY_TLS not compared)")
    import task_monitor  # noqa: E402
    with_pipe_env("IMAP_VERIFY_TLS=false\n")
    tm_off = task_monitor.snapshot({"alerts": A, "base_dir": plat}) if hasattr(task_monitor, "snapshot") else None
    open(penv_path, "w").write(base_env)
    tm_on = task_monitor.snapshot({"alerts": A, "base_dir": plat}) if hasattr(task_monitor, "snapshot") else None
    ok("Settings → Task monitor is told the same (one function): off, then on",
       tm_off is not None and tm_off["pipeline"]["mail_tls_off"] is True and tm_on["pipeline"]["mail_tls_off"] is False,
       "task_monitor.snapshot not found" if tm_off is None else str(tm_off["pipeline"]))
    print("The pipeline's run (its status file, found beside the platform)")
    stp = os.path.join(pipe, "reports", "pipeline_status.json")
    json.dump({"finished": round(now - 600), "ok": True, "free_gb": 900, "min_free_gb": 5, "disk_low": False}, open(stp, "w"))
    ok("a good recent run: nothing", not keys() & {"pipeline-failed", "pipeline-stale", "disk-low"}, str(keys()))
    json.dump({"finished": round(now - 600), "ok": False, "file_errors": 2, "email_failed": 0, "disk_low": False}, open(stp, "w"))
    f = [a for a in A.current(now) if a["key"].startswith("pipeline-failed")]
    ok("a failed run is a problem, with what failed", f and f[0]["problem"] and "2 file error" in f[0]["text"], str(f))
    # the mailbox: the reason the pipeline gives is in the bell (2026-11-26: an expired mail-server certificate was
    # only in the pipeline's log; the bell said "the mailbox could not be read")
    json.dump({"finished": round(now - 600), "ok": False, "email_failed": 1, "disk_low": False,
               "email_error": "the mail server's certificate has expired"}, open(stp, "w"))
    f = [a for a in A.current(now) if a["key"].startswith("pipeline-failed")]
    ok("a mailbox that could not be read: the bell says why", f and "the mail server's certificate has expired" in f[0]["text"], str(f))
    json.dump({"finished": round(now - 600), "ok": False, "email_failed": 1, "disk_low": False}, open(stp, "w"))
    f = [a for a in A.current(now) if a["key"].startswith("pipeline-failed")]
    ok("...an older pipeline without a reason: the bell still says the mailbox could not be read",
       f and "the mailbox could not be read" in f[0]["text"] and "(" not in f[0]["text"].split("could not be read")[1][:3], str(f))
    json.dump({"finished": round(now - 30 * 3600), "ok": True, "disk_low": True, "free_gb": 2.1, "min_free_gb": 5}, open(stp, "w"))
    ok("no run for over 26 h, and a low disk: both", {"pipeline-stale", "disk-low"} <= keys(), str(keys()))
    ok("PIPELINE_STALE_HOURS is used", "pipeline-stale" not in {a["key"].split(":")[0] for a in SA.Alerts(plat, env={"PIPELINE_STALE_HOURS": "48"}).current(now)})
    print("The name refresh")
    json.dump({"at": "2026-11-14T04:17:00+00:00", "ok": False}, open(os.path.join(plat, "data", "names_refresh.json"), "w"))
    n = [a for a in A.current(now) if a["key"].startswith("names-failed")]
    ok("a failed refresh is shown, at its UTC time", n and abs(n[0]["at"] - 1794629820) < 2, str(n))
    print("Per person")
    items = A.for_user("ann", now)
    ok("bell items carry what the bell shows (System, title, text, when, link, waiting for problems)",
       all(i["id"].startswith("sys:") and i["number"] == "System" and i["title"] and i["when"] and i["link"].startswith("/") for i in items)
       and any(i["waiting"] for i in items) and any(not i["waiting"] for i in items))
    order = [(not i["waiting"], -i["at"]) for i in items]
    ok("…in order: waiting for them first, then the rest, newest first in each", order == sorted(order), str(order))
    fixed = SA.Alerts(plat)
    mk = lambda k, p, t: {"key": k, "problem": p, "title": k, "text": k, "at": t, "link": "/admin"}  # noqa: E731
    fixed.personal = lambda u, n=None: [mk("passkey-added:1", True, now - 86400)]             # yesterday's, personal
    fixed.current = lambda n=None: [mk("restart:1", False, now - 3600), mk("old-problem:1", True, now - 7200),
                                    mk("signup-conflict:1", True, now - 60)]                    # the newest, last
    got = [i["id"] for i in fixed.for_user("ann", now)]
    ok("…a newer alert waiting for them comes before an older personal one (2026-11-29: a sign-up alert was fifth)",
       got == ["sys:signup-conflict:1", "sys:old-problem:1", "sys:passkey-added:1", "sys:restart:1"], str(got))
    rem = SA.Alerts(plat, env={"ACCESS_MODE": "private"})
    rem.CADDYFILE = os.path.join(plat, "no-Caddyfile")                # no Caddy in front: the daily reminder
    noon = now - now % 86400 + 12 * 3600
    nc = [a for a in rem.current(noon) if a["key"].startswith("no-caddy-internal:")]
    ok("a daily reminder is dated 00:00 UTC of its day, not the time the bell asks (2026-11-29)",
       len(nc) == 1 and nc[0]["at"] == SA.day_start(noon) == noon - 12 * 3600, str(nc))
    ok("…so the same reminder asked again later that day keeps its time",
       [a["at"] for a in rem.current(noon + 3600) if a["key"].startswith("no-caddy-internal:")] == [nc[0]["at"]])
    rem.personal = lambda u, n=None: []
    base_current = rem.current
    rem.current = lambda n=None: base_current(noon) + [mk("signup-conflict:2", True, noon - 60)]
    got = [i["id"].split(":")[1] for i in rem.for_user("ann", noon)]
    ok("…and a sign-up a minute ago comes before it in the bell", got.index("signup-conflict") < got.index("no-caddy-internal"), str(got))
    ra = SA.Alerts(plat)
    ra_users = os.path.join(plat, "data", "users.json")
    ra_old = open(ra_users, encoding="utf-8").read() if os.path.exists(ra_users) else None
    json.dump({"users": {"lg-test-joe": {"status": "active"}, "someone": {"status": "active"},
                         "lg-test-gone": {"status": "revoked"}}}, open(ra_users, "w"))
    found = [a for a in ra.current(now) if a["key"].startswith("reserved-accounts:")]
    ok("an account under the checks' names (registered before they were kept) is named in the administrators' bell",
       len(found) == 1 and "lg-test-joe" in found[0]["text"] and "someone" not in found[0]["text"]
       and "lg-test-gone" not in found[0]["text"] and found[0]["problem"], str(found)[:200])
    json.dump({"users": {"someone": {"status": "active"}}}, open(ra_users, "w"))
    ok("…and no alert when there is none", not [a for a in ra.current(now) if a["key"].startswith("reserved-accounts:")])
    if ra_old is None:
        os.remove(ra_users)
    else:
        open(ra_users, "w", encoding="utf-8").write(ra_old)
    first = items[0]["id"]
    ok("clearing one hides it for that person", A.clear("ann", [first]) == 1 and first not in {i["id"] for i in A.for_user("ann")})
    ok("…not for another admin", first in {i["id"] for i in A.for_user("bob")})
    ok("ids that are not system alerts are ignored", A.clear("ann", ["12", "abc"]) == 0)
    json.dump({"finished": round(time.time() + 5), "ok": False, "file_errors": 1, "disk_low": False}, open(stp, "w"))
    ok("a new failed run shows again although the last one was cleared",
       any(i["id"].startswith("sys:pipeline-failed") and i["id"] not in A._seen().get("ann", []) for i in A.for_user("ann")))
    ok("the seen file is private (600)", oct(os.stat(A.seen_path).st_mode & 0o777) == "0o600")
    print("Broken files")
    open(stp, "w").write("{not json"); open(os.path.join(plat, "data", "restarts.jsonl"), "w").write("garbage\n")
    try:
        A.current(now); ok("broken status and restart files: no crash", True)
    except Exception as e:  # noqa: BLE001
        ok("broken status and restart files: no crash", False, repr(e))

    print("The sender check (2026-11-15): stopped checking, or ready to block")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    real_ma = next((os.path.join(os.path.dirname(here), n, "mail_auth.py") for n in ("database", "shadowserver")
                    if os.path.exists(os.path.join(os.path.dirname(here), n, "mail_auth.py"))), None)
    if not real_ma:
        print("  (the pipeline's mail_auth.py is not beside the platform: these checks are skipped)")
    else:
        import datetime as _dt, sqlite3 as _sq
        shutil.copy(real_ma, os.path.join(pipe, "mail_auth.py"))
        db = os.path.join(pipe, "reports", ".mail_state.sqlite")      # in DATA_DIR, where the pipeline writes it

        def mail_state(rows):
            if os.path.exists(db):
                os.remove(db)
            c = _sq.connect(db)
            c.execute("CREATE TABLE mail_auth (key TEXT PRIMARY KEY, at TEXT, from_domain TEXT, signer TEXT, result TEXT, reason TEXT, subject TEXT, files TEXT)")
            for i, (back, res) in enumerate(rows):
                at = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=back)).isoformat(timespec="seconds")
                c.execute("INSERT INTO mail_auth (key, at, result, reason) VALUES (?, ?, ?, ?)", (f"k{i}", at, res, "DNS did not answer" if res == "temperror" else ""))
            c.commit(); c.close()

        def sender(env_line):
            open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n{env_line}\n")
            return [a for a in A.current(time.time()) if a["key"].startswith("sender-")]
        mail_state([(b, "pass") for b in (6, 5, 4, 3)] + [(b, "temperror") for b in (2, 1, 0)])
        s = sender("MAIL_AUTH=log")
        ok("the newest e-mails could not be checked: a problem, read from DATA_DIR", len(s) == 1 and s[0]["problem"]
           and s[0]["key"].startswith("sender-not-checking") and "DNS" in s[0]["text"], str(s)[:200])
        s = sender("MAIL_AUTH=enforce")
        ok("…with blocking on, it says reports are being held", s and "held" in s[0]["title"] and "not loaded" in s[0]["text"], str(s)[:200])
        mail_state([(b, "pass") for b in range(7) for _ in range(2)])
        s = sender("MAIL_AUTH=log")
        ok("every day passed, blocking off: a note (not a problem) that blocking can be switched on",
           len(s) == 1 and s[0]["key"] == "sender-ready" and not s[0]["problem"], str(s)[:200])
        ok("…not when blocking is already on", sender("MAIL_AUTH=enforce") == [])
        ok("…nothing when the check is off", sender("MAIL_AUTH=off") == [])
        open(db, "w").write("not a database")
        try:
            sender("MAIL_AUTH=log"); ok("a broken mail state: no crash", True)
        except Exception as e:  # noqa: BLE001
            ok("a broken mail state: no crash", False, repr(e))
        open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n")

    print("In the bell: admins only")
    import app as APP
    import auth
    users, sessions = APP.AUTH["users"], APP.AUTH["sessions"]
    RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))  # the made-up accounts' names: lg-test-<random>, once per run
    ADMIN, ANALYST, UA = RUN + "-sys-admin", RUN + "-sys-analyst", "lg-check-sysalerts"
    real_get = users.get
    users.get = lambda u: ({"status": "active", "role": "admin", "changed": 0} if u == ADMIN else
                           {"status": "active", "role": "analyst", "changed": 0} if u == ANALYST else real_get(u))
    fake = SA.Alerts(plat, env={})
    json.dump({"finished": round(time.time() - 60), "ok": False, "file_errors": 3, "disk_low": False}, open(stp, "w"))
    # the app's bell, with this throwaway Alerts in place of the real one
    sysfn = None
    for name, fn in APP.app.view_functions.items():
        if name == "api_notifications":
            sysfn = fn
    cl = sysfn.__closure__ if sysfn else None
    swapped = False
    for c in cl or []:
        if callable(getattr(c.cell_contents, "__closure__", None) and c.cell_contents) and getattr(c.cell_contents, "__name__", "") == "system_for":
            for cc in c.cell_contents.__closure__ or []:
                if isinstance(cc.cell_contents, SA.Alerts):
                    cc.cell_contents = fake; swapped = True
    ok("(the test reaches the bell's alerts)", swapped)
    ta, tn = sessions.create(ADMIN, "127.0.0.1", UA), sessions.create(ANALYST, "127.0.0.1", UA)
    csrf = max((s for s in sessions.s.values() if s["user"] == ADMIN and s.get("csrf")), key=lambda s: s["created"])["csrf"]
    a = APP.app.test_client(); a.set_cookie("lg_session", ta)
    n = APP.app.test_client(); n.set_cookie("lg_session", tn)
    try:
        ja = a.get("/api/notifications", headers={"User-Agent": UA}).json or {}
        jn = n.get("/api/notifications", headers={"User-Agent": UA}).json or {}
        sys_a = [i for i in ja.get("items", []) if i["id"].startswith("sys:")]
        ok("an admin's bell lists the system alerts first, one waiting for them on top", sys_a and ja["items"][0]["id"].startswith("sys:") and sys_a[0]["waiting"], str(ja)[:200])
        ok("an analyst's bell has no system alert", not any(i["id"].startswith("sys:") for i in jn.get("items", [])))
        r = a.post("/api/notifications/clear", json={"ids": [sys_a[0]["id"]]}, headers={"User-Agent": UA, "X-CSRF-Token": csrf})
        ja2 = a.get("/api/notifications", headers={"User-Agent": UA}).json or {}
        ok("clearing it from the bell hides it", r.status_code == 200 and sys_a[0]["id"] not in {i["id"] for i in ja2.get("items", [])})
    finally:
        users.get = real_get
        for t in (ta, tn):
            sessions.end(key=auth._h(t))
finally:
    if keep_env is not None:
        os.environ["PIPELINE_DIR"] = keep_env
    shutil.rmtree(root, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
