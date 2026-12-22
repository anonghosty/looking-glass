#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""worker_settings.weakens() judges a Settings → Workers change by what each value MEANS to the pipeline. Its eff_*
functions copy the rules of the modules that use the values (the platform loads worker_settings.py on its own, so it
cannot import them; switches.py, which both load, is the exception). This check keeps the copies honest: for many spellings, each eff_* must agree with mail_auth.mode,
mail_sources.ImapSource, report_api.source, zip_limits.Limits.from_env, mail_auth.keep_days and the MAIL_AUTH_DOMAIN
default. QUARANTINE_KEEP_DAYS (2026-11-29): a Settings → Workers field; a shorter keep time waits for confirmation.
Run: .venv/bin/python tests/test_worker_settings_effective.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mail_auth  # noqa: E402
import mail_sources  # noqa: E402
import report_api  # noqa: E402
import worker_settings as WS  # noqa: E402
import zip_limits  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))


SPELLINGS = [None, "", "log", "LOG", " enforce ", "block", "Block", "on", "ON", "off", "0", "false", "no", "yes", "1",
             "true", "api", "API", " api", "email", "e-mail", "maybe", "-5", "0", "12", "2048", "3.5", "x"]
bad = [v for v in SPELLINGS if WS.eff_auth(v) != mail_auth.mode({} if v is None else {"MAIL_AUTH": v})]
ok("MAIL_AUTH: eff_auth agrees with mail_auth.mode", not bad, str(bad))
MBOX = {"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "made-up"}
SPELLINGS += ["true   # only for a lab", "false   # only for a lab", "enforce   # after a week", "log   # for a week"]
bad = [v for v in SPELLINGS if WS.eff_tls(v) != mail_sources.ImapSource(dict(MBOX, **({} if v is None else {"IMAP_VERIFY_TLS": v}))).verify]
ok("IMAP_VERIFY_TLS: eff_tls agrees with mail_sources (unset means on)", not bad, str(bad))
ok("…only false, 0, no or off switches the check off; a comment behind the value, a typo or nothing never does",
   [v for v in SPELLINGS if not WS.eff_tls(v)] == ["off", "0", "false", "no", "0"], [v for v in SPELLINGS if not WS.eff_tls(v)])
ok("MAIL_AUTH: a value that is none of its words counts as enforce, never as a weaker mode",
   all(WS.eff_auth(v) == "enforce" for v in ("enforce   # after a week", "off   # for a week", "maybe", "true"))
   and WS.eff_auth(None) == WS.eff_auth("") == WS.eff_auth(" LOG ") == "log")
ok("…log with a comment behind it stays log", WS.eff_auth("log   # for a week") == WS.eff_auth("Log # x") == "log")
bad = [v for v in SPELLINGS if WS.eff_source(v) != report_api.source({} if v is None else {"REPORT_SOURCE": v})]
ok("REPORT_SOURCE: eff_source agrees with report_api.source", not bad, str(bad))
lim_attr = {"ZIP_MAX_UNPACKED_MB": ("max_unpacked", zip_limits.MB), "ZIP_MAX_RATIO": ("max_ratio", 1),
            "ZIP_MAX_FILES": ("max_files", 1), "ZIP_KEEP_FREE_MB": ("keep_free", zip_limits.MB)}
for name, (attr, unit) in lim_attr.items():
    bad = []
    for v in SPELLINGS:
        env = {} if v is None else {name: v}
        if WS.eff_zip(name, v) * unit != getattr(zip_limits.Limits.from_env(env.get), attr):
            bad.append(v)
    ok(f"{name}: eff_zip agrees with zip_limits.Limits.from_env", not bad, str(bad))
ok("MAIL_AUTH_DOMAIN: unset or empty means shadowserver.org, as the pipeline uses it",
   WS.eff_domain(None) == WS.eff_domain("") == "shadowserver.org" and WS.eff_domain(" Shadowserver.ORG ") == "shadowserver.org")
KEEP_SP = SPELLINGS + [" 7 ", "3650", "3651", "1", "10", "+5", "007"]
bad = [v for v in KEEP_SP if WS.eff_keep(v) != mail_auth.keep_days({} if v is None else {"QUARANTINE_KEEP_DAYS": v})]
ok("QUARANTINE_KEEP_DAYS: eff_keep agrees with mail_auth.keep_days", not bad, str(bad))
spec = WS.SPEC.get("QUARANTINE_KEEP_DAYS")
ok("QUARANTINE_KEEP_DAYS is a Settings → Workers field: default and range as mail_auth reads it",
   bool(spec) and spec[3] == "int" and int(spec[4]) == mail_auth.KEEP_DAYS and (spec[5], spec[6]) == (1, 3650), str(spec)[:80])
ok("…0, 3651 and words are refused when requested", all(WS.validate({"QUARANTINE_KEEP_DAYS": v}, "imap")[1] for v in ("0", "3651", "ten", "-1")))
KW = lambda v, cur: WS.weakens({"kind": "settings", "values": {"QUARANTINE_KEEP_DAYS": v}}, cur)
ok("…a shorter keep time waits for confirmation on the server (files purged sooner)",
   bool(KW("3", {})) and bool(KW("9", {"QUARANTINE_KEEP_DAYS": "10"})) and bool(KW("30", {"QUARANTINE_KEEP_DAYS": "60"})))
ok("…a longer or the same keep time is applied at the next run",
   not KW("30", {}) and not KW("10", {}) and not KW("10", {"QUARANTINE_KEEP_DAYS": "x"}) and not KW("60", {"QUARANTINE_KEEP_DAYS": "30"}))
ok("…an unreadable value in .env counts as its default 10: 5 is shorter", bool(KW("5", {"QUARANTINE_KEEP_DAYS": "0"})))
# the pipeline loads .env with os.environ.setdefault: a value in the environment wins (review 2026-11-29)
_saved = os.environ.pop("QUARANTINE_KEEP_DAYS", None)
os.environ["QUARANTINE_KEEP_DAYS"] = "60"
try:
    ok("…judged against the environment's value when set: 60 there, 10 in .env, 30 asked is shorter",
       bool(KW("30", {"QUARANTINE_KEEP_DAYS": "10"})) and not KW("60", {"QUARANTINE_KEEP_DAYS": "10"}))
finally:
    os.environ.pop("QUARANTINE_KEEP_DAYS", None)
    if _saved is not None:
        os.environ["QUARANTINE_KEEP_DAYS"] = _saved
ok("…and without it, only .env counts again", not KW("30", {"QUARANTINE_KEEP_DAYS": "10"}))

# confirm_request.sh on forged request files (review 2026-11-13: "values" as a list crashed it): every odd shape is
# listed as malformed or refused, never a crash, and never confirmed
import contextlib, io, json, pathlib, shutil, tempfile  # noqa: E401,E402
real = (WS.find_platform_data, WS.read_env)
tmp = tempfile.mkdtemp(prefix="wsfuzz-")
RID = "20261113T070000Z-abcdefabcdef"
shapes = [{"kind": "settings", "values": ["MAIL_AUTH"]}, {"kind": "settings", "values": "MAIL_AUTH=off"},
          {"kind": "settings", "values": {"MAIL_AUTH": ["off"]}}, {"kind": "settings", "values": {"ZIP_MAX_UNPACKED_MB": {"a": 1}}},
          {"kind": "settings", "values": {"MAIL_AUTH": None}}, {"kind": "settings", "values": {"ZIP_MAX_UNPACKED_MB": "nan"}},
          {"kind": ["settings"]}, {"kind": {"a": 1}}, {"kind": "release", "qid": ["../../x"]}, {"kind": "apikey", "key": {"a": 1}},
          {"kind": "release", "qids": "0123456789abcdef0123"}, {"kind": "release", "qids": [{"a": 1}]},
          {"kind": "release", "qids": ["../../x"]}, {"kind": "release", "qids": []},
          {"kind": "release", "qids": ["0123456789abcdef0123", "../../x"]}]
crashed, confirmed = [], []
try:
    pdata = pathlib.Path(tmp) / "data"
    (pdata / "pipeline_requests").mkdir(parents=True)
    WS.find_platform_data = lambda *a, **k: pdata
    WS.read_env = lambda p: {"DATA_DIR": tmp, "MAIL_AUTH": "enforce", "ZIP_MAX_UNPACKED_MB": "1024"}
    for b in shapes:
        (pdata / "pipeline_requests" / f"{RID}.json").write_text(json.dumps(dict(b, id=RID)))
        for args in ([], [RID, "--yes"]):
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    rc = WS.cli(args)
                if args and rc == 0:
                    confirmed.append(b)
            except Exception as e:  # noqa: BLE001
                crashed.append((b, type(e).__name__))
finally:
    WS.find_platform_data, WS.read_env = real
    shutil.rmtree(tmp, ignore_errors=True)
ok("the fuzz run's temporary folder is removed", not os.path.exists(tmp), tmp)
print("Several held-back reports in one release request (2026-11-15)")
A_, B_ = "0123456789abcdef0123", "fedcba9876543210fedc"
ok("a list of held-back report ids is read, duplicates once", WS.release_ids({"qids": [A_, B_, A_]}) == [A_, B_])
ok("…one id, the older shape, still works", WS.release_ids({"qid": A_}) == [A_])
ok("…a list with anything else in it is refused whole (None)", all(WS.release_ids(x) is None for x in (
   {"qids": [A_, "../../x"]}, {"qids": [A_, 5]}, {"qids": []}, {"qids": "x"}, {"qids": [A_] * 0 + ["0" * 20] * 501})))
ok("…and is malformed for the pipeline too", WS.problems({"kind": "release", "qids": [A_, "../x"]}, {}) and not WS.problems({"kind": "release", "qids": [A_, B_]}, {}))
ok("…what is shown or kept names the ids only", WS.public({"kind": "release", "qids": [A_, B_], "x": "secret"}).get("qids") == [A_, B_]
   and "x" not in WS.public({"kind": "release", "qids": [A_, B_], "x": "secret"}))
ok("…releasing several still waits for confirmation on the server", bool(WS.weakens({"kind": "release", "qids": [A_, B_]}, {})))
ok(f"confirm_request.sh on {len(shapes)} forged request shapes: no crash", not crashed, str(crashed[:2]))
ok("…and none of them is confirmed", not confirmed, str(confirmed[:2]))

print("A release of a folder the pipeline can never release is refused with the reason (review 2026-11-30, A2)")
import hashlib, logging  # noqa: E401,E402
with tempfile.TemporaryDirectory(prefix="lg-test-4242-release-") as t2:
    base2, pd2 = pathlib.Path(t2) / "pipe", pathlib.Path(t2) / "data"
    base2.mkdir()
    (base2 / ".env").write_text("MAIL_AUTH=enforce\n")

    def held_folder(key, names):
        q = mail_auth.quarantine_dir(base2, key)
        (q / "files").mkdir(parents=True)
        for n in names:
            (q / "files" / n).write_text("timestamp,ip\n")
        (q / "meta.json").write_text(json.dumps({"key": key, "at": "2026-11-30T00:00:00+00:00", "files": names, "links": [],
                                                 "result": "none", "layout": "files"}))
        return q

    qa, qb = held_folder("ka", ["RELEASE", "2026-11-30-scan_x-4242-ex-geo.csv"]), held_folder("kb", ["2026-11-30-scan_y-ex.csv"])

    def confirmed_request(qids):
        rid = WS.make_request(pd2, "release", {"qids": qids}, "lg-test-4242-admin")
        raw = (WS.req_dir(pd2) / f"{rid}.json").read_bytes()
        (base2 / WS.CONFIRM_DIR).mkdir(exist_ok=True)
        (base2 / WS.CONFIRM_DIR / f"{rid}.json").write_text(json.dumps(
            {"sha256": hashlib.sha256(raw).hexdigest(), "by": "lg-test-4242-admin", "at": "2026-11-30T00:00:00+00:00"}))
        return rid

    # review U1: a folder none of whose files is left (a purge that failed halfway) is refused like an unsafe one
    qc, qd = held_folder("kc", ["2026-11-30-scan_z-ex.csv"]), held_folder("kd", ["2026-11-30-scan_w-ex.csv"])
    (qc / "files" / "2026-11-30-scan_z-ex.csv").unlink()
    r1 = confirmed_request([qa.name])
    r2 = confirmed_request([qa.name, qb.name])
    r3 = confirmed_request([qc.name])
    r4 = confirmed_request([qc.name, qd.name])
    lg = logging.getLogger("lg-test-4242-ws")
    lg.addHandler(logging.NullHandler())
    lg.propagate = False
    n_applied = WS.apply_requests(pd2, base2 / ".env", base2, lg)
    res = {r: json.loads((WS.req_dir(pd2) / "done" / f"{r}.json").read_text()) for r in (r1, r2, r3, r4)
           if (WS.req_dir(pd2) / "done" / f"{r}.json").exists()}
    a1, a2, a3, a4 = res.get(r1, {}), res.get(r2, {}), res.get(r3, {}), res.get(r4, {})
    # FAILS on the old code: RELEASE was written and the result said "1 held-back report(s) released"
    ok("a folder with none of its files left: refused, \"not released: none of its files is in quarantine\", no RELEASE",
       a3.get("status") == "refused" and "not released: none of its files is in quarantine" in (a3.get("reason") or "")
       and not (qc / "RELEASE").exists(), str(a3)[:300])
    ok("…with another one: the other is released, this one said not released",
       a4.get("status") == "applied" and (qd / "RELEASE").exists() and not (qc / "RELEASE").exists()
       and any(c.startswith("1 held-back report(s) released: 2026-11-30-scan_w-ex.csv") for c in a4.get("changed") or [])
       and any("1 not released: none of its files is in quarantine" in c for c in a4.get("changed") or [])
       and not any("no longer held back" in c for c in a4.get("changed") or []), str(a4.get("changed")))
    ok("only that folder asked: refused, with the plain reason, nothing asked of it", a1.get("status") == "refused"
       and "its attachments use a name the quarantine reserves" in (a1.get("reason") or "") and not (qa / "RELEASE").exists(), str(a1)[:300])
    ok("…with another one: the other is released, this one said not released, never \"2 released\"",
       a2.get("status") == "applied" and (qb / "RELEASE").exists() and not (qa / "RELEASE").exists()
       and any(c.startswith("1 held-back report(s) released") for c in a2.get("changed") or [])
       and any("1 not released: its attachments use a name the quarantine reserves" in c for c in a2.get("changed") or []),
       str(a2.get("changed")))
    ok("…two requests applied (the two with a releasable folder)", n_applied == 2, str(n_applied))

print("Writes that fail leave nothing behind, and .env is on disk before it is replaced (review 2026-12-15)")
with tempfile.TemporaryDirectory(prefix="lg-test-4242-ws-write-") as t3:
    pd3 = pathlib.Path(t3) / "data"
    try:
        WS.make_request(pd3, "settings", {"values": {"MAIL_AUTH": object()}}, "lg-test-4242-admin")   # json.dump fails
        raised = False
    except TypeError:
        raised = True
    left = sorted(p.name for p in WS.req_dir(pd3).iterdir())
    ok("make_request that fails while writing: it raises and leaves no .req.*.tmp", raised and not left, str(left))
    env3 = pathlib.Path(t3) / ".env"
    env3.write_text("MAIL_AUTH=log\n")
    env3.chmod(0o600)
    calls, real_fsync, real_replace = [], os.fsync, os.replace
    os.fsync = lambda fd: (calls.append(("fsync", os.fstat(fd).st_size)), real_fsync(fd))[1]   # size: flushed first
    os.replace = lambda a, b: (calls.append(("replace", 0)), real_replace(a, b))[1]
    try:
        WS.write_env(env3, {"MAIL_AUTH": "enforce"})
    finally:
        os.fsync, os.replace = real_fsync, real_replace
    kinds = [c[0] for c in calls]
    ok("write_env: the new .env is flushed and synced to disk (not empty) before it replaces the old one",
       "fsync" in kinds and "replace" in kinds and kinds.index("fsync") < kinds.index("replace")
       and calls[kinds.index("fsync")][1] > 0 and "MAIL_AUTH=enforce" in env3.read_text(), str(calls))
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
