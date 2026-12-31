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


def refused(v):
    try:
        mail_sources.ImapSource(dict(MBOX, **({} if v is None else {"IMAP_VERIFY_TLS": v})))
    except mail_sources.MailSourceError:
        return True
    return False


ok("IMAP_VERIFY_TLS: only false, 0, no or off refuses the mailbox; a comment behind the value, a typo or nothing never does",
   [v for v in SPELLINGS if refused(v)] == ["off", "0", "false", "no", "0"], [v for v in SPELLINGS if refused(v)])
ok("MAIL_AUTH: a value that is none of its words counts as enforce, never as a weaker mode",
   all(WS.eff_auth(v) == "enforce" for v in ("enforce   # after a week", "off   # for a week", "maybe", "true"))
   and WS.eff_auth(None) == WS.eff_auth("") == WS.eff_auth(" LOG ") == "log")
ok("…log with a comment behind it stays log", WS.eff_auth("log   # for a week") == WS.eff_auth("Log # x") == "log")
bad = [v for v in SPELLINGS if WS.eff_source(v) != report_api.source({} if v is None else {"REPORT_SOURCE": v})]
ok("REPORT_SOURCE: eff_source agrees with report_api.source", not bad, str(bad))
# fails on the code before 2026-12-22: ImapSource raised ValueError for these, and the rule was not there
bad = [(k, v) for k, attr in (("IMAP_FETCH_BATCH", "batch"), ("MAIL_TIMEOUT", "timeout")) for v in ("7 # one week", "0", "-3", "x", "", None)
       if getattr(mail_sources.ImapSource(dict(MBOX, **({} if v is None else {k: v}))), attr) != int(WS.SPEC[k][4])]
ok("IMAP_FETCH_BATCH, MAIL_TIMEOUT: a value that is no number above 0 counts as the default Settings shows", not bad, str(bad))
ok("…a number is taken as written, also one Settings would not offer", WS.number("EMAIL_DAYS", " 90 ") == (90, True)
   and WS.number("MONGO_CACHE_GB", "0.25") == (0.25, True) and WS.number("WORKERS", "0") == (0, True))
ok("…nan, inf and 0 are no size", all(WS.number("MONGO_CACHE_GB", v) == (1.5, False) for v in ("nan", "inf", "0", "4# GB", "# GB")))
ok("…MONGO_CACHE_GB with a comment behind it is the size mongod.conf gets from the same line", WS.number("MONGO_CACHE_GB", "4 # GB") == (4, True)
   and WS.number_problems({"MONGO_CACHE_GB": "4 # GB"}) == [])
ok("…the two of IMAP are not named for another kind of mailbox, nor is one not set",
   WS.number_problems({"MAIL_PROVIDER": "gmail_api", "MAIL_TIMEOUT": "x", "IMAP_FETCH_BATCH": "x", "EMAIL_DAYS": ""}) == [])
lim_attr = {"ZIP_MAX_UNPACKED_MB": ("max_unpacked", zip_limits.MB), "ZIP_MAX_RATIO": ("max_ratio", 1),
            "ZIP_MAX_FILES": ("max_files", 1), "ZIP_KEEP_FREE_MB": ("keep_free", zip_limits.MB)}
for name, (attr, unit) in lim_attr.items():
    bad = []
    for v in SPELLINGS + ["nan", "inf"]:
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
bad = [v for v in [*KEEP_SP, "89", "90", " 400 "] if WS.eff_record(v) != mail_auth.record_days({} if v is None else {"QUARANTINE_RECORD_DAYS": v})]
ok("QUARANTINE_RECORD_DAYS: eff_record agrees with mail_auth.record_days", not bad, str(bad))
spec = WS.SPEC["QUARANTINE_RECORD_DAYS"]
ok("…its default is 0, for good, and its range the one mail_auth has", (spec[4], spec[5]) == ("0", 0)
   and (WS.OR_FROM["QUARANTINE_RECORD_DAYS"], spec[6]) == mail_auth.RECORD_DAYS_RANGE, str(spec)[:80])
ok("…1 to 89, 3651 and words are refused when requested; 0 and 90 are not",
   all(WS.validate({"QUARANTINE_RECORD_DAYS": v}, "imap")[1] for v in ("1", "89", "3651", "never", "-1"))
   and WS.validate({"QUARANTINE_RECORD_DAYS": "0"}, "imap") == ({"QUARANTINE_RECORD_DAYS": "0"}, [])
   and not WS.validate({"QUARANTINE_RECORD_DAYS": "90"}, "imap")[1])
RW = lambda v, cur: WS.weakens({"kind": "settings", "values": {"QUARANTINE_RECORD_DAYS": v}}, cur)
RD = lambda v: {"QUARANTINE_RECORD_DAYS": v}
os.environ.pop("QUARANTINE_RECORD_DAYS", None)
ok("…from \"for good\" to any number waits for confirmation: it deletes", all(RW(v, cur) for v in ("90", "3650") for cur in ({}, RD("0"), RD("x"))))
ok("…so does a smaller number; the same, a larger one and \"for good\" do not", bool(RW("90", RD("400"))) and not RW("400", RD("400"))
   and not RW("3650", RD("400")) and not RW("0", RD("400")) and not RW("0", {}))
os.environ["QUARANTINE_RECORD_DAYS"] = "0"
try:
    ok("…\"for good\" in the environment counts before .env: a number waits", bool(RW("400", RD("400"))))
finally:
    os.environ.pop("QUARANTINE_RECORD_DAYS", None)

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
print("The mail server's expired certificate accepted for now: a request, forged or not, is checked by the pipeline (2026-12-23)")
import datetime as dt, re, types  # noqa: E401,E402
FP, FP2, SER = "ab12" * 16, "cd34" * 16, "0a1b2c3d4e"
ok("a serial number in three spellings is one", {WS.cert_serial(x) for x in ("0a1b2c3d4e", "0A:1B:2C:3D:4E", " 0a 1B 2c 3D 4e ")} == {SER})
ok("…none given is \"\", and what is not hexadecimal is no serial number", WS.cert_serial("") == WS.cert_serial(None) == ""
   and WS.cert_serial("12xy") is None and WS.cert_serial("a" * 65) is None)
SHAPES = [{}, {"on": "yes"}, {"on": 1}, {"on": True}, {"on": True, "sha256": FP.upper()}, {"on": True, "sha256": FP[:8]}, {"on": True, "sha256": [FP]},
          {"on": True, "sha256": FP, "serial": "not hex"}, {"on": True, "sha256": FP, "server": "mail.example.org"}]
bad = [x for x in SHAPES if not WS.problems(dict(x, kind="mailcert"), {})]
ok("a request that is not of its form is refused (the fingerprint whole, no other field)", not bad, str(bad))
ok("…one that is needs nobody on the server", not WS.problems({"kind": "mailcert", "on": True, "sha256": FP, "serial": SER}, {})
   and WS.weakens({"kind": "mailcert", "on": True, "sha256": FP}, {}) == [])
said = json.dumps(WS.public({"kind": "mailcert", "on": True, "sha256": FP, "serial": SER}))
ok("what is shown or kept of it: eight letters of the fingerprint, never the serial number", FP[:8] in said and FP[:9] not in said and SER not in said, said)


class Mail(types.ModuleType):
    """A stand-in for mail_sources: answers `word`, and says what it was asked. (its own checks: test_mail_sources.py)"""
    def __init__(self):
        super().__init__("mail_sources")
        self.word, self.note, self.asked, self.off, self.last, self.can_write = "on", "not compared", [], 0, [], True

    def arm_certificate(self, env, sha256, serial=""):
        self.asked.append((sha256, serial))
        if self.word == "breaks":
            raise OSError("mail.example.org did not answer")
        return self.word, self.note if self.word == "on" else ""

    def disarm_certificate(self, env):
        self.off += 1
        return self.can_write

    def note_request(self, word, at):
        self.last.append((word, at))
        return True

    @staticmethod
    def accepts_expired(env):
        return (env.get("IMAP_ACCEPT_EXPIRED_CERT") or "").strip().lower() in ("yes", "true", "on", "1"), True


class Said(logging.Handler):
    lines = []

    def emit(self, rec):
        self.lines.append(rec.getMessage())


said_log = logging.getLogger("lg-test-4242-cert")
said_log.addHandler(Said())
said_log.setLevel(logging.INFO)
said_log.propagate = False
real_ms = sys.modules.get("mail_sources")
kept_env = {k: os.environ.pop(k) for k in ("MAIL_PROVIDER", "REPORT_SOURCE") if k in os.environ}
with tempfile.TemporaryDirectory(prefix="lg-test-4242-cert-") as t4:
    base4, pd4 = pathlib.Path(t4) / "pipe", pathlib.Path(t4) / "data"
    base4.mkdir()
    env4, rd4 = base4 / ".env", pd4 / "pipeline_requests"
    rd4.mkdir(parents=True)

    def forge(ago=0, tail="0123456789ab", now=None, **more):
        """A request file written without the web app's route, `ago` seconds old by its number (counted from now, when given)."""
        made = (now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(seconds=ago)
        rid = f"{made:%Y%m%dT%H%M%SZ}-{tail}"
        (rd4 / f"{rid}.json").write_text(json.dumps({"id": rid, "kind": "mailcert", "by": "someone", "at": "", "on": True, "sha256": FP, **more}))
        return rid

    def run(word="on", settings="MAIL_PROVIDER=imap\n", keep=False, **more):
        """(the stand-in, {id: result}) after a run; done/ and what waits are emptied first unless keep."""
        ms4 = sys.modules["mail_sources"] = Mail()
        ms4.word = word
        for k, v in more.items():
            setattr(ms4, k, v)
        env4.write_text(settings)
        if not keep:
            shutil.rmtree(rd4 / "done", ignore_errors=True)
        WS.apply_requests(pd4, env4, base4, said_log)
        return ms4, {p.stem: json.loads(p.read_text()) for p in (rd4 / "done").glob("*.json")}

    def left():
        return sorted(p.stem for p in rd4.glob("*.json"))

    try:
        r = forge(serial="0A:1B:2C:3D:4E")
        m, res = run(note="serial number confirmed")
        ok("the pipeline itself is asked, with the whole fingerprint and the serial number as hex", m.asked == [(FP, SER)], str(m.asked))
        ok("…accepted: applied, said with eight letters and what the serial number showed, the request deleted",
           res.get(r, {}).get("status") == "applied" and FP[:8] in str(res[r]["changed"]) and "serial number confirmed" in str(res[r]["changed"])
           and not left(), str(res))
        ok("…and noted for the page, with the time", len(m.last) == 1 and m.last[0][0] == "on" and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", m.last[0][1]), str(m.last))
        r = forge()
        m, res = run()
        ok("no serial number: \"confirmed by nobody outside\"", m.asked == [(FP, "")] and "confirmed by nobody outside" in str(res.get(r, {}).get("changed")), str(res))
        r = forge()
        m, res = run(note="known while good")
        ok("…known while it was good: said so, never \"nobody outside\"", "serial number not compared; Looking Glass knows this certificate" in str(res.get(r, {}).get("changed"))
           and "nobody outside" not in str(res), str(res))
        wrong = []
        for word in ("good", "changed", "serial", "old", "other", "record", "own_file", "unsaved"):
            r = forge(serial=SER)
            m, res = run(word)
            if res.get(r, {}).get("status") != "refused" or res[r]["reason"] != WS.CERT_REFUSED[word] or left() or [x[0] for x in m.last] != [word]:
                wrong.append((word, res.get(r), left(), m.last))
        ok("a good certificate, another one, beyond 90 days, a wrong serial number...: refused with the reason, noted, the request deleted", not wrong, str(wrong)[:400])
        r = forge()
        m, res = run("breaks")
        ok("a check that breaks off: refused and deleted, without the mail server's name", res.get(r, {}).get("status") == "refused"
           and "example.org" not in json.dumps(res) + "".join(Said.lines) and not left(), str(res))
        r = forge(ago=3600)
        m, res = run("away")
        ok("the mail server cannot be reached: the request waits, nothing noted", left() == [r] and not res and not m.last, (left(), res))
        (rd4 / f"{r}.json").unlink()
        r = forge(ago=WS.MAIL_CERT_HOURS * 3600 + 60)
        m, res = run("away")
        ok("…until it is 6 hours old: refused and deleted, the mail server not asked", res.get(r, {}).get("status") == "refused" and "older than 6 hours" in res[r]["reason"]
           and not m.asked and not left() and [x[0] for x in m.last] == ["stale"], (res, m.asked))
        r = forge(ago=-7200)
        m, res = run()
        ok("a number of a time to come: refused, the mail server not asked", res.get(r, {}).get("status") == "refused" and not m.asked and not left(), str(res))
        r = forge()
        kept_file = (rd4 / f"{r}.json").read_text()
        run()
        (rd4 / f"{r}.json").write_text(kept_file)
        m, res = run(keep=True)
        again = [x for i, x in res.items() if i != r]
        ok("the same request put back: refused as handled before, the mail server not asked, the first result as it was",
           not m.asked and res.get(r, {}).get("status") == "applied" and len(again) == 1 and again[0]["status"] == "refused"
           and "handled before" in again[0]["reason"] and not left(), str(res)[:400])
        a, b = forge(ago=60), forge(ago=30, sha256=FP2)
        m, res = run()
        ok("two at once: the last one asked counts, the other is refused; both deleted", m.asked == [(FP2, "")] and res.get(b, {}).get("status") == "applied"
           and res.get(a, {}).get("status") == "refused" and "newer request" in res[a]["reason"] and not left(), str(res)[:400])
        a, b = forge(ago=60), forge(ago=30, on=False)
        m, res = run()
        ok("on, then off: off", not m.asked and m.off == 1 and res.get(b, {}).get("status") == "applied" and res.get(a, {}).get("status") == "refused", str(res)[:400])
        now = dt.datetime.now(dt.timezone.utc)
        a, b = forge(ago=30, tail="ffffffffffff", now=now), forge(ago=30, tail="000000000000", now=now, on=False)
        m, res = run()
        ok("…in one second: off too", a[:16] == b[:16] and not m.asked and m.off == 1, (a, b, m.asked, m.off))
        r = forge(ago=WS.MAIL_CERT_HOURS * 3600 * 9, on=False)
        m, res = run(settings="# mine\nIMAP_ACCEPT_EXPIRED_CERT=yes\nIMAP_USER=x@example.org\n")
        ok("off is never too old, and takes the yes in .env back", res.get(r, {}).get("status") == "applied" and m.off == 1
           and "IMAP_ACCEPT_EXPIRED_CERT=no" in env4.read_text() and "IMAP_USER=x@example.org" in env4.read_text() and not left(), (res, env4.read_text()))
        r = forge(on=False)
        m, res = run(can_write=False)
        ok("…when it could not be kept: refused, never said to be off", res.get(r, {}).get("status") == "refused" and [x[0] for x in m.last] == ["unsaved"], str(res))
        wrong = []
        for settings in ("MAIL_PROVIDER=gmail_api\n", "MAIL_PROVIDER=microsoft_graph\n", "REPORT_SOURCE=api\n"):
            r = forge()
            m, res = run(settings=settings)
            if m.asked or res.get(r, {}).get("status") != "refused" or left():
                wrong.append((settings, res))
        ok("the reports do not come over IMAP: refused, nobody asked", not wrong, str(wrong)[:300])
        forge(serial=SER)
        m, res = run()
        ok("no whole fingerprint and no serial number in a result or the run's log", not any(x in json.dumps(res) + "\n".join(Said.lines) for x in (FP, FP2, SER)))
    finally:
        sys.modules.pop("mail_sources", None)
        if real_ms is not None:
            sys.modules["mail_sources"] = real_ms
        os.environ.update(kept_env)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
