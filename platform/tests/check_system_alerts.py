#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""System alerts in the admins' bell (system_alerts.py, notifications.py): restarts, a failed or missing pipeline run,
a low disk, a failed name refresh; admins only; cleared per person; a new event shows again; a broken file never
breaks the bell. Throwaway folders only; no database. Run: .venv/bin/python tests/check_system_alerts.py"""
import json, os, secrets, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
import lg_web_copy  # noqa: E402   (tests/lg_web_copy.py: the pipeline's settings for the web app, as it writes them)
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
# the pipeline whose mail_auth.py / mail_sources.py are used: LG_TEST_PIPELINE_SRC (absolute, before the platform copy
# changes the working folder), else the one beside the platform. Not found: SKIPPED (exit 77), a failure in a release
# run (LG_NO_SKIP=1) or LG_SUITE=all (Ponytail 2026-11-30: it printed "skipped" and passed)
SRC = os.path.abspath(os.environ["LG_TEST_PIPELINE_SRC"]) if os.environ.get("LG_TEST_PIPELINE_SRC") else ""
STRICT = os.environ.get("LG_NO_SKIP") == "1" or os.environ.get("LG_SUITE") == "all"
PLAT = lg_inproc.platform_copy("lg-test-system-alerts")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1"); os.environ.setdefault("THREATMAP_SCHEDULE", "0"); os.environ["TRUST_PROXY"] = "0"
import system_alerts as SA  # noqa: E402

checks, fails, skipped = 0, [], []


def not_here(what, why=""):
    """A part that needs the pipeline's own file, which is not here: a failure in a release run, else noted (exit 77)."""
    why = why or "not found" + (f" in LG_TEST_PIPELINE_SRC ({SRC})" if SRC else " beside the platform")
    if STRICT:
        ok(what, False, why)
    else:
        skipped.append(what)
        print(f"  NOT RUN {what}: {why} (counted: named on the last line, exit code 77, when nothing else failed; else the failure decides)")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def day_rows(APP):
    """A report day that does not load (app.DayStore, services.ServiceStore): one alert while it lasts. The stores are made
    here; only how they read a day is made up."""
    print("A report day that could not be loaded")
    import datetime as dt
    import ipaddress
    import loader_gate
    import services
    first, second = (dt.datetime(2026, 12, n, tzinfo=dt.timezone.utc) for n in (9, 10))
    al, broken = SA.Alerts(tempfile.mkdtemp(dir=PLAT), env={}), set()

    def unreachable():
        ipaddress.ip_address("db.example.org:27018")          # raised in a library, with an address in its words, as the driver's are

    def stored(day):
        if "count" in broken:
            unreachable()
        return {"scan_http": 1}

    def make(store, module):
        def load(day, old=None):
            if day in broken:
                unreachable()
            new = module.Day(day, [] if day == empty else [{"_t": day}])
            new.sig = stored(day)
            return new
        store._load, store.signature, store._record_changes = load, stored, lambda *a: None
        return store

    def told():
        return [a for a in al.current() if a["key"].startswith("day-load:")]

    def rung(has_perm):
        return [i["title"] for i in al.for_user("ann", has_perm=has_perm) if i["id"].startswith("sys:day-load:")]

    empty = second + dt.timedelta(days=1)
    calls, svc = make(APP.DayStore(), APP), make(services.ServiceStore(None, None, None, None), services)
    was, APP.app.logger.disabled = APP.app.logger.disabled, True      # the expected tracebacks, not printed here
    try:
        calls.get(first); svc.get(first); calls.get(empty)
        ok("days that load, one of them without a report yet: no alert", not told(), str(told()))
        broken.add(second)
        calls.get(second)
        one = told()
        ok("a day of the network communications that does not load: one alert that names the day and what is missing",
           len(one) == 1 and one[0]["problem"] and "2026-12-10, network communications reports" in one[0]["text"], str(one))
        ok("... without the database's address", one and "db.example.org" not in one[0]["text"] and "27018" not in one[0]["text"], str(one))
        ok("... in the bell of an administrator", rung(lambda p: p == "settings") == ["A report day could not be loaded"])
        ok("... and of nobody else", not rung(lambda p: p != "settings"))
        calls.get(second)
        ok("... tried again without success: the same alert, not a second one", one and [a["key"] for a in told()] == [one[0]["key"]], str(told()))
        svc.get(second)
        both = told()
        ok("the services reports of that day too: still one alert, naming both", len(both) == 1 and "network communications reports" in both[0]["text"]
           and "2026-12-10, services reports" in both[0]["text"], str(both))
        broken.clear()
        calls.get(second)
        left = told()
        ok("the communications load: the alert names the services reports alone", len(left) == 1 and "network communications" not in left[0]["text"]
           and "services reports" in left[0]["text"], str(left))
        svc.get(second)
        ok("both loaded: the alert is gone by itself", left and not told(), str(told()))
        for name, st, module in (("network communications", calls, APP), ("services", svc, services)):
            st.days[second].checked_at = 0
            broken.update((second, "count"))
            st.get(second)
            again = told()
            broken.clear()
            st.get(second)                       # the database holds what is in memory: nothing is loaded for it
            ok(f"{name}: a day in memory whose renewal failed has the alert until the database answers again", len(again) == 1 and not told(),
               f"{again} {told()}")
            broken.add(second)
            st.days[second].force = True
            st.get(second)
            broken.clear()
            again = told()
            st.get(second + dt.timedelta(days=3))
            ok(f"{name}: ... and a day no longer kept in memory has none", len(again) == 1 and not told(), f"{again} {told()}")
            was_kept, last = loader_gate.KEEP_DAYS, second + dt.timedelta(days=9)
            try:                                 # another number of days: the store and the bell both go by it
                loader_gate.KEEP_DAYS = 4
                broken.add(last - dt.timedelta(days=4))
                st.get(last - dt.timedelta(days=4))
                broken.clear()
                st.days[last - dt.timedelta(days=4)] = module.Day(last - dt.timedelta(days=4), [])
                st.get(last)
                four = (last - dt.timedelta(days=4) in st.days, len(told()))
                loader_gate.KEEP_DAYS = 3
                st.days[last].checked_at, st.days[last].force = 0, True
                st.get(last)
                three = (last - dt.timedelta(days=4) in st.days, len(told()))
            finally:
                loader_gate.KEEP_DAYS = was_kept
            ok(f"{name}: how many days stay in memory is loader_gate.KEEP_DAYS, for the days and for the bell", (four, three) == ((True, 1), (False, 0)), (four, three))
    finally:
        APP.app.logger.disabled = was


# n12 (ISSUES.md 2026-12-08): with no pipeline beside the platform, tests/lg_web_copy.py ended this check (and its other
# users) in an uncaught FileNotFoundError traceback. Its own copy in a throwaway layout with no pipeline beside it:
# one clear failed row, exit 1, no traceback; the same copy given a stand-in pipeline (LG_TEST_PIPELINE_SRC) writes
print("No pipeline beside the platform (tests/lg_web_copy.py)")
import subprocess  # noqa: E402
_lay = tempfile.mkdtemp(prefix="lg-sysalerts-nopipe-")
try:
    os.makedirs(os.path.join(_lay, "platform", "tests")); os.makedirs(os.path.join(_lay, "pipe")); os.makedirs(os.path.join(_lay, "standin"))
    shutil.copy2(lg_web_copy.__file__, os.path.join(_lay, "platform", "tests", "lg_web_copy.py"))
    _code = ("import sys; sys.path.insert(0, sys.argv[1]); import lg_web_copy; lg_web_copy.write(sys.argv[2]); print('WROTE')")
    _env = {k: v for k, v in os.environ.items() if k != "LG_TEST_PIPELINE_SRC"}
    _r = subprocess.run([sys.executable, "-I", "-B", "-c", _code, os.path.join(_lay, "platform", "tests"), os.path.join(_lay, "pipe")],
                        capture_output=True, text=True, timeout=60, env=_env, cwd=_lay)
    ok("no pipeline folder: exit 1, one clear failed row naming database/, shadowserver/ and LG_TEST_PIPELINE_SRC, no traceback",
       _r.returncode == 1 and "  FAIL no pipeline folder with web_settings.py beside the platform (database/ or shadowserver/), "
       "or LG_TEST_PIPELINE_SRC" in _r.stdout and "Traceback" not in _r.stderr + _r.stdout and "WROTE" not in _r.stdout,
       (_r.returncode, _r.stdout[-300:], _r.stderr[-300:]))
    with open(os.path.join(_lay, "standin", "web_settings.py"), "w") as _fh:   # a stand-in pipeline writer (made up)
        _fh.write("import json\nNAME = 'web_settings.json'\ndef build(env):\n    return {'stand_in': True}\n"
                  "def write(env, d):\n    p = d / NAME\n    p.write_text(json.dumps(build({})))\n    return p\n")
    _r = subprocess.run([sys.executable, "-I", "-B", "-c", _code, os.path.join(_lay, "platform", "tests"), os.path.join(_lay, "pipe")],
                        capture_output=True, text=True, timeout=60, env=dict(_env, LG_TEST_PIPELINE_SRC=os.path.join(_lay, "standin")), cwd=_lay)
    ok("…given a pipeline (LG_TEST_PIPELINE_SRC, a stand-in): it writes web_settings.json, exit 0",
       _r.returncode == 0 and "WROTE" in _r.stdout and os.path.isfile(os.path.join(_lay, "pipe", "web_settings.json")),
       (_r.returncode, _r.stdout[-300:], _r.stderr[-300:]))
finally:
    shutil.rmtree(_lay, ignore_errors=True)

root = tempfile.mkdtemp(prefix="lg-sysalerts-")
plat, pipe = os.path.join(root, "platform"), os.path.join(root, "database")
os.makedirs(os.path.join(plat, "data"), mode=0o700); os.makedirs(os.path.join(pipe, "reports"))   # data/ 0700 as installed (row 34v)
open(os.path.join(pipe, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n"); lg_web_copy.write(pipe)
# the stand-in pipeline, named outright (review 2026-11-29: popping PIPELINE_DIR left find_dir to look beside the
# platform copy, where nothing guarantees it is this one)
keep_env = os.environ.get("PIPELINE_DIR")
os.environ["PIPELINE_DIR"] = pipe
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
    print("The reminder while IMAP_VERIFY_TLS still stands switched off in the pipeline's .env: the mailbox is not read")
    penv_path = os.path.join(pipe, ".env")
    base_env = open(penv_path).read()

    def with_pipe_env(extra):
        open(penv_path, "w").write(base_env + extra); lg_web_copy.write(pipe)
        return [a for a in A.current(now) if a["key"].startswith("mail-tls-off")]
    ok("unset: no reminder", with_pipe_env("") == [] and A.mail_tls_off() is False)
    for v in ("true", "1", "yes", "on", "TRUE"):
        ok(f"IMAP_VERIFY_TLS={v}: no reminder", with_pipe_env(f"IMAP_VERIFY_TLS={v}\n") == [])
    for v in ("false", "0", "no", "off", "False"):
        f = with_pipe_env(f"IMAP_VERIFY_TLS={v}\n")
        ok(f"IMAP_VERIFY_TLS={v}: a problem in the bell: no e-mail is read, the setting is gone, and what to do",
           len(f) == 1 and f[0]["problem"] and f[0]["link"] == "/settings#monitor" and all(
               w in f[0]["text"] for w in ("no e-mail is read", "setting is gone", "IMAP_TLS_CA_FILE", "remove the line")), str(f))
    unclear = lambda: [a for a in A.current(now) if a["key"].startswith("unclear-setting-pipeline")]  # noqa: E731
    ok("…a plain value is not named as unclear", not unclear(), str(unclear()))
    f = with_pipe_env("IMAP_VERIFY_TLS=true   # made-up-words\n")
    u = unclear()
    ok("a comment behind the value: the certificate is checked, and the bell names the setting, never what is behind it",
       f == [] and len(u) == 1 and u[0]["problem"] and "IMAP_VERIFY_TLS is neither on nor off, so it counts as on" in u[0]["text"]
       and "made-up-words" not in str(u), str((f, u)))
    f = with_pipe_env("IMAP_VERIFY_TLS=false\n")
    nxt = [a for a in A.current(now + 86400) if a["key"].startswith("mail-tls-off")]
    ok("…said again every day (a new key each day), so a cleared reminder comes back tomorrow",
       f and nxt and f[0]["key"] != nxt[0]["key"], str((f, nxt)))
    A.clear("ann", ["sys:" + f[0]["key"]])
    ok("…cleared for the day by the person who read it", not any(i["id"] == "sys:" + f[0]["key"] for i in A.for_user("ann", now)))
    ok("Gmail API and Microsoft Graph never had it: never this reminder",
       with_pipe_env("IMAP_VERIFY_TLS=false\nMAIL_PROVIDER=gmail_api\n") == [] and with_pipe_env("IMAP_VERIFY_TLS=false\nMAIL_PROVIDER=microsoft_graph\n") == [])
    # the platform's reading is the pipeline's own (mail_sources.ImapSource), where the pipeline is beside the platform
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pdir_ = next((d for d in ([SRC] if SRC else [os.path.join(os.path.dirname(here), "database"), os.path.expanduser("~/shadowserver")])
                  if os.path.isfile(os.path.join(d, "mail_sources.py"))), None)
    if pdir_:
        import importlib.util
        spec_ = importlib.util.spec_from_file_location("lg_pipe_mail_sources", os.path.join(pdir_, "mail_sources.py"))
        ms_ = importlib.util.module_from_spec(spec_)
        try:
            spec_.loader.exec_module(ms_)
        except Exception as ex:  # noqa: BLE001
            ms_ = None
            not_here("the pipeline's mail_sources.py, to compare its own reading of IMAP_VERIFY_TLS", f"it could not be loaded here: {ex!r}")
        if ms_ is not None:
            vals_ = ("true", "1", "yes", "on", "TRUE", " true ", "false", "0", "no", "off", "False", "", "maybe", "true   # a comment", "false   # a comment")
            mism = []
            for v in vals_:
                with_pipe_env(f"IMAP_VERIFY_TLS={v}\n")
                try:
                    ms_.ImapSource({"IMAP_SERVER": "s", "IMAP_USER": "u", "IMAP_PASSWORD": "p", "IMAP_VERIFY_TLS": v})
                    refused_ = False
                except ms_.MailSourceError:
                    refused_ = True
                if A.mail_tls_off() != refused_:
                    mism.append(v)
            ok("…'off' means exactly what it means to the pipeline (mail_sources.ImapSource), for every spelling", not mism, str(mism))
            open(penv_path, "w").write(base_env); lg_web_copy.write(pipe)
    else:
        not_here("the pipeline's mail_sources.py, to compare its own reading of IMAP_VERIFY_TLS")
    import task_monitor  # noqa: E402
    with_pipe_env("IMAP_VERIFY_TLS=false\n")
    tm_off = task_monitor.snapshot({"alerts": A, "base_dir": plat}) if hasattr(task_monitor, "snapshot") else None
    open(penv_path, "w").write(base_env); lg_web_copy.write(pipe)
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
    # the mail server's certificate: the pipeline's shared/mail_cert_state.json (mail_sources.certificate_state)
    # with a shared/ folder the platform reads the last run there too
    certp, runp = (os.path.join(pipe, "shared", n) for n in ("mail_cert_state.json", "pipeline_status.json"))
    day_ = time.strftime("%Y-%m-%d", time.gmtime(now))
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    fp_ = "ab" * 32

    def cert_said(state, at=now, line=False, **more):
        json.dump({"finished": round(now - 600), "ok": True, "disk_low": False, "mail_cert": "good_set" if line else ""}, open(runp, "w"))
        json.dump({"state": state, "sha256": fp_, "expires": "2026-12-01", "on_since": "", "off_on": "", "seen_good": True, "known_since": "",
                   "armed": state == "on", "serial": "", "seen": iso(now - 600), "warn_from": "", "last": {"word": "", "at": ""}, **more},
                  open(certp, "w"))
        said = [a for a in A.current(at) if a["key"].startswith("mail-cert-")]
        ok(f"{state or 'no state'}: never a fingerprint, a link to Workers", all(fp_[:8] not in json.dumps(a) and a["link"] == "/settings#workers"
                                                                              for a in said), str(said))
        return said
    shared_was = os.path.isdir(os.path.dirname(certp))
    os.makedirs(os.path.dirname(certp), exist_ok=True)
    ok("good, not used, not known yet, or no such word: nothing about a certificate", not any(cert_said(s) for s in ("good", "unused", "", "made up", ["x"])))
    for state, key, want in (("expired", "expired", "If that cannot wait: Settings → Workers"), ("own_file", "expired", "IMAP_TLS_CA_FILE"),
                             ("other", "other", "not the one the pipeline knew"), ("old", "old", "can no longer be accepted"),
                             ("record", "record", "secrets/mail_certificate.json"), ("unsaved", "unsaved", "the disk is not full")):
        f, nxt, same = cert_said(state), cert_said(state, now + 86400), cert_said(state)
        ok(f"{state}: one alert a day while it is so, saying what to do", len(f) == len(nxt) == 1 and f == same and f[0]["problem"]
           and f[0]["key"].startswith(f"mail-cert-{key}:") and f[0]["key"] != nxt[0]["key"] and want in f[0]["text"] and "every day" in f[0]["text"], str((f, nxt)))
        rung = lambda perm: [i for i in A.for_user("bea", now, has_perm=perm) if i["id"].startswith("sys:mail-cert-")]  # noqa: E731
        ok("...in the bell of an administrator, of nobody else", len(rung(lambda p: p == "settings")) == 1 and rung(lambda p: p != "settings") == [])
    f, nxt = cert_said("on", on_since=iso(now - 60)), cert_said("on", now + 86400, on_since=iso(now - 60))
    ok("on: at once and every day, since when, what it costs, and that it turns itself off", len(f) == len(nxt) == 1 and f[0]["key"] != nxt[0]["key"]
       and f[0]["at"] == int(now - 60) and all(w in f[0]["text"] for w in (time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now - 60)), "not recommended",
                                                                        "can read the mailbox's sign-in", "turns itself off", "every day")), str((f, nxt)))
    ok("...switched on again: a new alert", cert_said("on", on_since=iso(now - 30))[0]["key"] != f[0]["key"])
    ok("...seen while good: nothing about who confirmed it", "never saw it" not in f[0]["text"])
    for serial, want in (("not compared", "nobody outside confirmed it"), ("confirmed", "its serial number was confirmed")):
        f = cert_said("on", on_since=iso(now - 60), seen_good=False, serial=serial)
        ok(f"...never seen while good, serial number {serial}: says so", "never saw it while it was good" in f[0]["text"] and want in f[0]["text"], str(f))
    f = cert_said("on")
    ok("on by the .env line: names the line to remove", len(f) == 1 and "IMAP_ACCEPT_EXPIRED_CERT" in f[0]["text"] and "remove that line" in f[0]["text"], str(f))
    f = cert_said("good", line=True)
    ok("good, and the .env line still stands: remove it, every day", [a["key"] for a in f] == [f"mail-cert-line:{day_}"] and "every day" in f[0]["text"], str(f))
    f, nxt = cert_said("good", off_on=day_), cert_said("good", now + 86400, off_on=day_)
    ok("good again: said once, for a week, and no problem", len(f) == 1 and f == nxt and not f[0]["problem"] and "every day" not in f[0]["text"]
       and cert_said("good", now + 9 * 86400, off_on=day_) == [], str((f, nxt)))
    # FAILS on the old code: a result of any age was said to be good
    for what, seen in (("27 hours ago", iso(now - 27 * 3600)), ("tomorrow, by a wrong clock", iso(now + 86400)), ("no one knows when", "")):
        ok(f"seen {what}: nothing says it is good", cert_said("good", line=True, off_on=day_, seen=seen) == [])
    # before the last day. FAILS on the old code: the bell spoke only once it had expired
    d_ = lambda n: time.strftime("%Y-%m-%d", time.gmtime(now + n * 86400))  # noqa: E731
    ends = lambda n, state="good", **more: cert_said(state, **{"expires": d_(n), "warn_from": d_(n - 14), **more})  # noqa: E731
    f = {n: ends(n) for n in (15, 14, 13, 8, 7, 4, 3, 2, 1, 0, -1)}
    ok("15 days before the end: nothing; from 14 days: one, a problem, with the day and what to ask", f[15] == [] and all(len(f[n]) == 1 for n in f if n < 15)
       and f[14][0]["problem"] and f[14][0]["title"] == f"The mail server's certificate ends on {d_(14)}"
       and all(w in f[14][0]["text"] for w in ("in 14 days", time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now - 600)), "IMAP_TLS_CA_FILE")), str(f[14]))
    end_ = now + 14 * 86400
    over = [cert_said("good", end_ - n * 86400, expires=d_(14), warn_from=d_(0))[0]["key"] for n in (14, 13, 8, 7, 4, 3, 2, 1, 0, -1, -2)]
    ok("said at once, 7 days before, and daily from 3 days before", over[0] == over[1] == over[2] != over[3] == over[4] and len(set(over)) == 8, str(over))
    ok("…tomorrow, today, and after the day that nobody knows", "tomorrow" in f[1][0]["text"] and "today" in f[0][0]["text"]
       and "was due to end" in f[-1][0]["title"] and "not known whether it was renewed" in f[-1][0]["text"], str(f[-1]))
    ok("…never that it is good", not any("good" in a["title"] + a["text"] for x in f.values() for a in x))
    ok("…it stays while no run sees the certificate, however long", len(ends(10, seen=iso(now - 9 * 86400))) == 1)
    ok("…also when what the pipeline knew cannot be used", [a["key"].split(":")[0] for a in ends(10, "record")] == ["mail-cert-ends", "mail-cert-record"])
    ok("…renewed, or no longer over IMAP: gone", ends(80) == [] and cert_said("unused", expires=d_(5)) == [])
    ok("…a day or a time that is none: nothing", not any(ends(5, **{k: v}) for k in ("warn_from", "expires", "seen") for v in ("", "<b>", 7, None)))
    ends(5)
    ok("…in the bell of an administrator, of nobody else", len(rung(lambda p: p == "settings")) == 1 and rung(lambda p: p != "settings") == [])
    ends(5, seen=iso(now - 9 * 86400), expires=d_(-2))
    ok("…and so after the day", len(rung(lambda p: p == "settings")) == 1 and rung(lambda p: p != "settings") == [])
    # one read of the shared file, warning or not: the bell's answer costs no more file calls
    calls, real_ = [], SA.pipeline_link.shared_json
    SA.pipeline_link.shared_json = lambda *a: calls.append(a[1]) or real_(*a)
    try:
        ends(5)
        ok("…from the one read of the pipeline's file there was", calls.count("mail_cert_state.json") == 1, str(calls))
    finally:
        SA.pipeline_link.shared_json = real_
    last_ = {"word": "serial", "at": iso(now - 120)}
    f, nxt = cert_said("expired", last=last_), cert_said("expired", now + 86400, last=last_)
    one, two = ([a for a in x if a["key"].startswith("mail-cert-serial:")] for x in (f, nxt))
    ok("the serial number did not match: said once for each request, beside the daily one", len(f) == 2 and one == two and len(one) == 1
       and "every day" not in one[0]["text"], str((f, nxt)))
    ok("...a new request: a new alert; after a week, or for another answer (stale, off): none", one[0]["key"] not in [a["key"] for a in cert_said(
        "expired", last={"word": "serial", "at": iso(now - 60)})] and not any(a["key"].startswith("mail-cert-serial:") for x in (
            cert_said("expired", now + 8 * 86400, last=last_),
            *(cert_said("expired", last={**last_, "word": w}) for w in ("changed", "stale", "off"))) for a in x))
    if pdir_ and ms_ is not None:
        ok("the days, the file and the fields are the pipeline's", f"over {ms_.ACCEPT_DAYS} days ago" in A.MAIL_CERT["old"][1]
           and all(f"ends {ms_.ACCEPT_DAYS} days after" in A.MAIL_CERT[w][2] for w in ("on", "on_line"))
           and f"secrets/{ms_.LEARNED_NAME}" in A.MAIL_CERT["record"][2] and set(json.load(open(certp))) == set(ms_.STATE), str(ms_.STATE))
    os.remove(certp)
    os.remove(runp)
    if not shared_was:
        os.rmdir(os.path.dirname(certp))
    json.dump({"finished": round(now - 600), "ok": False, "email_failed": 1, "disk_low": False}, open(stp, "w"))
    f = [a for a in A.current(now) if a["key"].startswith("pipeline-failed")]
    ok("...an older pipeline without a reason: the bell still says the mailbox could not be read",
       f and "the mailbox could not be read" in f[0]["text"] and "(" not in f[0]["text"].split("could not be read")[1][:3], str(f))
    json.dump({"finished": round(now - 30 * 3600), "ok": True, "disk_low": True, "free_gb": 2.1, "min_free_gb": 5}, open(stp, "w"))
    ok("no run for over 26 h, and a low disk: both", {"pipeline-stale", "disk-low"} <= keys(), str(keys()))
    # both by the one reading of the setting. FAILS on the old code: "nan" counted as 1 hour, "inf" as no limit; "abc" was not alike
    limit_, run_ = {}, round(now - 30 * 3600)
    for word_ in ("abc", "nan", "inf", "0", "", "48"):
        env_ = {"PIPELINE_STALE_HOURS": word_}
        limit_[word_] = tuple(max((h_ for h_ in (0.5, 2, 25, 27, 47, 49) if holds(h_ * 3600, env_)), default=0) for holds in (
            lambda ago, env: not [a for a in SA.Alerts(plat, env=env).current(run_ + ago) if a["key"].startswith("pipeline-stale")],
            lambda ago, env: SA.pipeline_link.cert_fresh({"seen": iso(run_)}, run_ + ago, env)))
    ok("PIPELINE_STALE_HOURS, for \"No report run lately\" and for the mail certificate alike: no number, nan, inf and empty are 26, never below 1",
       limit_ == {**dict.fromkeys(("abc", "nan", "inf", ""), (25, 25)), "0": (0.5, 0.5), "48": (47, 47)}, limit_)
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
                         "lg-test-42": {"status": "pending", "profile": {"full_name": "Jane Doe"}},
                         "LG-Test-7": {"status": "active"},              # not hidden by auth.Audit.is_selftest (case)
                         "lg-test-gone": {"status": "revoked"}}}, open(ra_users, "w"))
    old_day = now - 40 * 86400 + 5 * 3600                                 # a 'now' far from the clock: the caller's is used
    found = [a for a in ra.current(old_day) if a["key"].startswith("reserved-accounts:")]
    ok("an account under the checks' names (registered before they were kept) is in the administrators' bell, "
       "by full name else person code, never the sign-in name (review 2026-11-29)",
       len(found) == 1 and "Jane Doe" in found[0]["text"] and "lg-test-42" not in found[0]["text"]
       and SA._who("lg-test-joe", {}) in found[0]["text"] and "lg-test-joe" not in found[0]["text"]
       and "someone" not in found[0]["text"] and "lg-test-gone" not in found[0]["text"] and found[0]["problem"]
       and found[0]["title"].startswith("2 account(s)"), str(found)[:300])
    ok("…the same case-sensitive prefix as the audit log's self-test rule: LG-Test-7 is not one of them",
       found and SA._who("LG-Test-7", {}) not in found[0]["text"] and "LG-Test-7" not in found[0]["text"], str(found)[:300])
    ok("…dated 00:00 UTC of the 'now' it is asked for, not of the clock",
       found and found[0]["at"] == SA.day_start(old_day), str(found)[:300])
    ok("…sign-in names only inside the key's hash", found and not any(n in found[0]["key"] for n in ("lg-test-42", "lg-test-joe")))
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
    real_ma = next((p for p in ([os.path.join(SRC, "mail_auth.py")] if SRC else
                                [os.path.join(os.path.dirname(here), n, "mail_auth.py") for n in ("database", "shadowserver")])
                    if os.path.exists(p)), None)
    if not real_ma:
        not_here("the pipeline's mail_auth.py, for the sender check's alerts")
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
            open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n{env_line}\n"); lg_web_copy.write(pipe)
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
        open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n"); lg_web_copy.write(pipe)

    print("Re-signed reports (mail_auth.readiness \"resigned\", the user's decision 2026-11-29) and the expected signer")
    import pathlib
    import pipeline_link
    stub = os.path.join(pipe, "mail_auth.py")
    open(stub, "w").write(
        "SEEN = []\n"
        "RES = {'count': 3, 'signers': [{'signer': 'lists.example.org', 'count': 2}, {'signer': 'fwd.example', 'count': 1}]}\n"
        "def mode(env=None):\n    return 'log'\n"
        "def readiness(db_path, days=7, now=None, expect='shadowserver.org'):\n"
        "    SEEN.append(expect)\n"
        "    if RES == 'raise':\n        raise OSError('unreadable')\n"
        "    return {'days': 7, 'per_day': [], 'not_checking': False, 'ready': False, 'resigned': RES}\n")
    os.utime(stub, (now + 5, now + 5))                       # a new file time: pipeline_link loads this one
    stub_mod = pipeline_link.mail_auth(pathlib.Path(pipe).resolve())

    def resigned_alerts(at=None, perms=None):
        al = SA.Alerts(plat, env={})
        if perms is None:
            return [x for x in al.current(at or now) if x["key"].startswith("sender-resigned:")]
        return [i for i in al.for_user("ann", at or now, has_perm=lambda p: p in perms) if i["id"].startswith("sys:sender-resigned:")]
    rz = resigned_alerts()
    # FAILS on the old code: no such alert
    ok("re-signed reports in the last 7 days: one alert naming each signer, in the user's words",
       len(rz) == 1 and rz[0]["text"] == ("in the last 7 days, 3 report e-mail(s) from shadowserver.org were signed by lists.example.org (2) "
                                          "and fwd.example (1) instead (their own signature did not check out): kept and loaded like "
                                          "any report that did not pass. The Audit portal's Sender check lists the reports that did not pass."),
       str(rz)[:400])
    # B1: with blocking on the bell says they are held back, never "loaded". FAILS on the old code (always "loaded")
    stub_mod.mode = lambda env=None: "enforce"
    try:
        rz_e = resigned_alerts()
    finally:
        stub_mod.mode = lambda env=None: "log"
    ok("…with blocking on (MAIL_AUTH=enforce): such reports are held back now, never \"loaded\"",
       len(rz_e) == 1 and rz_e[0]["text"] == ("in the last 7 days, 3 report e-mail(s) from shadowserver.org were signed by lists.example.org (2) "
                                              "and fwd.example (1) instead (their own signature did not check out): with blocking on, "
                                              "such reports are held back until an administrator releases them, like any report that did "
                                              "not pass. The Audit portal's Sender check lists the reports that did not pass."), str(rz_e)[:400])
    # Y1: the same week and signers, record only then blocking on: the words change meaning, so the key changes and a
    # cleared alert comes back. FAILS on the old code: the key hashed only the count and the signers
    ok("…a new key when blocking is switched (same week, log then enforce)",
       rz and rz_e and rz[0]["key"] != rz_e[0]["key"], f"{rz[0]['key'] if rz else ''} {rz_e[0]['key'] if rz_e else ''}")
    ok("…leading to the Audit portal's Sender check, dated 00:00 UTC", rz and rz[0]["link"] == "/audit#sender"
       and rz[0]["at"] == SA.day_start(now), str(rz)[:300])
    ok("…for administrators who may open it (settings and audit), not settings alone, not the auditor",
       resigned_alerts(perms={"settings", "audit"}) and not resigned_alerts(perms={"settings"}) and not resigned_alerts(perms={"audit"}))
    k1 = rz[0]["key"] if rz else ""
    ok("…the same key while the same is said", [x["key"] for x in resigned_alerts()] == [k1])
    stub_mod.RES = {"count": 4, "signers": [{"signer": "lists.example.org", "count": 3}, {"signer": "fwd.example", "count": 1}]}
    ok("…a new key when the count or the signers change (a cleared alert comes back)",
       [x["key"] for x in resigned_alerts()] not in ([k1], []), str(resigned_alerts())[:200])
    stub_mod.RES = {"count": 1, "signers": [{"signer": "lists.example.org", "count": 1}]}
    one = resigned_alerts()
    ok("…one signer named without its count", one and "signed by lists.example.org instead" in one[0]["text"], str(one)[:300])
    bad_ok = True
    for bad in (None, "x", [], {"count": "y"}, {"count": 0, "signers": [{"signer": "a.example", "count": 1}]}, {"signers": "zz"}, "raise"):
        stub_mod.RES = bad
        try:
            if resigned_alerts():
                bad_ok = False
        except Exception:                                     # noqa: BLE001
            bad_ok = False
    ok("none, anything malformed, or a mail state that cannot be read: no alert, and the bell still answers", bad_ok)
    stub_mod.RES = {"count": 2, "signers": [{"signer": "fwd.example", "count": 2}]}
    open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\nMAIL_AUTH_DOMAIN= Example.ORG \n"); lg_web_copy.write(pipe)
    stub_mod.SEEN.clear()
    ex = resigned_alerts()
    # FAILS on the old code: readiness was called without the expected signer (the default shadowserver.org)
    ok("MAIL_AUTH_DOMAIN in the pipeline's .env is the signer readiness is asked about (trimmed, lower case)",
       stub_mod.SEEN and stub_mod.SEEN[-1] == "example.org" and ex and "from example.org were signed by fwd.example" in ex[0]["text"],
       f"{stub_mod.SEEN} {str(ex)[:200]}")
    open(os.path.join(pipe, ".env"), "w").write(f"DATA_DIR={os.path.join(pipe, 'reports')}\n"); lg_web_copy.write(pipe)
    open(stub, "w").write("def mode(env=None):\n    return 'log'\n"
                          "def readiness(db_path, days=7, now=None):\n"
                          "    return {'per_day': [], 'resigned': {'count': 1, 'signers': [{'signer': 'old.example', 'count': 1}]}}\n")
    os.utime(stub, (now + 10, now + 10))
    old_p = resigned_alerts()
    ok("…a pipeline whose readiness takes no expected signer: asked as before", old_p and "old.example" in old_p[0]["text"], str(old_p)[:200])
    os.remove(stub)

    print("Report types that arrive but no page reads (unused_reports.py; the user's live test 2026-11-29)")
    import unused_reports as UR
    sb = os.path.join(pipe, "reports", "sorting_backup")
    rmap = os.path.join(plat, "data", "report_map.json")

    def arrive(rtype, days_back=0, n=1):
        os.makedirs(os.path.join(sb, rtype), exist_ok=True)
        day = time.strftime("%Y-%m-%d", time.gmtime(now - days_back * 86400))
        for i in range(n):
            open(os.path.join(sb, rtype, f"{day}-{rtype}-{i}{secrets.token_hex(3)}-geo.csv"), "w").write("x\n")

    def unused_alerts(env=None, at=None):
        return [a for a in SA.Alerts(plat, env=env or {}).current(at or now) if a["key"].startswith("unused-reports:")]
    json.dump({"reports": {
        "scan_http": {"title": "Accessible HTTP Service", "has_ip": True, "section": "Services", "platform": "Publicly accessible services"},
        "event4_sinkhole": {"title": "Sinkhole Events", "has_ip": True, "section": "Infections", "platform": "Network communications"},
        "compromised_account": {"title": "Compromised Account", "has_ip": False, "section": "Intelligence", "platform": "none yet (no IP address)"},
        "acct_thing": {"title": "Leaked Thing Report", "has_ip": False, "section": "Services", "platform": "none yet (no IP address)"},
        "victim_list": {"title": "Victim List Report", "has_ip": False, "section": "Services", "platform": "none yet (no IP address)"},
        "fieldless": {"title": "Fieldless Report", "has_ip": False, "section": "Services", "platform": "none yet (no IP address)"}},
        "facts": {"acct_thing": {"fields": ["email", "timestamp"]}, "victim_list": {"fields": ["entity_name"]}, "fieldless": {"fields": []}}},
        open(rmap, "w"))
    for t in ("scan_http", "event4_sinkhole", "compromised_account", "special_badbox", "fieldless"):
        arrive(t, 1, 2)
    ok("only types that a page reads (or whose fields are not known yet): no alert", unused_alerts() == [], str(unused_alerts()))
    arrive("acct_thing", 0, 2); arrive("acct_thing", 3); arrive("acct_thing", 10)          # 3 in the last 7 days
    arrive("outdated_dnssec_key", 2)                                                         # EXCLUDE_COLLECTIONS' default
    u = unused_alerts()
    ok("types arriving but unused: ONE alert, by readable title (the map's, else the type name), with the files of 7 days",
       len(u) == 1 and u[0]["title"] == "2 report type(s) arrive that Looking Glass does not use yet"
       and "Leaked Thing Report (3 files;" in u[0]["text"] and "outdated_dnssec_key (1 file;" in u[0]["text"]
       and "acct_thing" not in u[0]["text"], str(u)[:400])
    ok("…the used ones are not named (platform, Intelligence, Special Report, fields not known)",
       u and not any(t in u[0]["text"] for t in ("Accessible HTTP", "Sinkhole Events", "Compromised Account", "badbox", "Fieldless")), str(u)[:400])
    # B4: it says what the linked page shows (the types first seen after the starting point), never "new here"
    ok("…saying what its link shows", u and u[0]["text"].endswith(
        "The Audit portal's Sender check lists each report type that first arrived after the pipeline began recording "
        "report types, and whether the report definitions know it."), str(u)[-300:])
    ok("…for administrators, dated 00:00 UTC, linking to the Audit portal's Sender check",
       u and u[0]["at"] == SA.day_start(now) and u[0]["link"] == "/audit#sender", str(u)[:300])
    # its link needs 'audit' (review 2026-11-29: it defaulted to 'settings' alone); FAILS on the old code
    shown = lambda perms_: [i for i in SA.Alerts(plat, env={}).for_user("ann", now, has_perm=lambda p: p in perms_)  # noqa: E731
                            if i["id"].startswith("sys:unused-reports:")]
    ok("…only for those who may open its link: settings and audit yes; settings alone, audit alone (the auditor) no",
       shown({"settings", "audit"}) and not shown({"settings"}) and not shown({"audit"}),
       str([bool(shown(p_)) for p_ in ({"settings", "audit"}, {"settings"}, {"audit"})]))
    ok("EXCLUDE_COLLECTIONS from the environment is used (empty: nothing left out)",
       [a for a in unused_alerts({"EXCLUDE_COLLECTIONS": ""}) if "outdated_dnssec_key" in a["text"]] == [])
    mc = unused_alerts({"MONGO_COLLECTIONS": "scan_http"})
    ok("MONGO_COLLECTIONS set: a communications report not listed is not used", mc and "Sinkhole Events (2 files; not in MONGO_COLLECTIONS" in mc[0]["text"], str(mc)[:300])
    key1 = u[0]["key"] if u else ""
    arrive("acct_thing", 0)
    ok("…more files of the same types: the same key (a cleared alert stays cleared)", [a["key"] for a in unused_alerts()] == [key1])
    ca = SA.Alerts(plat, env={})
    ca.clear("ann", ["sys:" + key1])
    ok("…cleared, it is hidden", not any(i["id"] == "sys:" + key1 for i in ca.for_user("ann", now)))
    arrive("victim_list", 1)
    u2 = unused_alerts()
    ok("a new unused type: a new key, so the cleared alert comes back, naming it",
       u2 and u2[0]["key"] != key1 and "Victim List Report (1 file;" in u2[0]["text"] and u2[0]["title"].startswith("3 ")
       and any(i["id"] == "sys:" + u2[0]["key"] for i in SA.Alerts(plat, env={}).for_user("ann", now)), str(u2)[:300])
    open(rmap, "w").write("{not json")
    try:
        u3 = unused_alerts()
        ok("a broken report map: no exception; types it cannot judge are not named", all("Leaked Thing" not in a["text"] for a in u3), str(u3)[:300])
    except Exception as e:  # noqa: BLE001
        ok("a broken report map: no exception; types it cannot judge are not named", False, repr(e))
    real_arrivals = UR.arrivals
    UR.arrivals = lambda *a, **k: 1 / 0
    try:
        ok("a source that fails: no alert and no exception", unused_alerts() == [])
    except Exception as e:  # noqa: BLE001
        ok("a source that fails: no alert and no exception", False, repr(e))
    finally:
        UR.arrivals = real_arrivals
    shutil.rmtree(sb, ignore_errors=True); os.remove(rmap)
    ok("no sorted folders: no alert", unused_alerts() == [])
    print("The sign-up conflict alert leads to its own section of the Admin page")
    import signup_conflicts as _sc
    _sc.record(os.path.join(plat, "data"), "name", "Jane Doe", "jane@example.test", now=now - 60)
    sc = [a for a in SA.Alerts(plat, env={}).current(now) if a["key"].startswith("signup-conflict:")]
    ok("the conflict alert links to /admin#signup-conflicts", len(sc) == 1 and sc[0]["link"] == "/admin#signup-conflicts", str(sc)[:300])
    # that section needs 'users' (review 2026-11-29: the alert defaulted to 'settings'); FAILS on the old code
    shown_sc = lambda perms_: [i for i in SA.Alerts(plat, env={}).for_user("ann", now, has_perm=lambda p: p in perms_)  # noqa: E731
                               if i["id"].startswith("sys:signup-conflict:")]
    ok("…shown to who holds 'users' (administrators), not to a role with 'settings' only",
       shown_sc({"users"}) and not shown_sc({"settings"}), str([bool(shown_sc({"users"})), bool(shown_sc({"settings"}))]))
    os.remove(os.path.join(plat, "data", "signup_conflicts.json"))

    print("In the bell: admins only")
    import app as APP
    import auth
    day_rows(APP)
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
    else:
        os.environ.pop("PIPELINE_DIR", None)
    shutil.rmtree(root, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if not fails and skipped:   # an honest skip (77), never a pass that left a part untried
    print(f"SKIPPED: {'; '.join(skipped)} (set LG_TEST_PIPELINE_SRC to the pipeline's folder)")
    sys.exit(77)
sys.exit(1 if fails else 0)
