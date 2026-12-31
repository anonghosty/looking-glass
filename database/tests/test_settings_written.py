#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""worker_settings.weakens() judges each Settings → Workers change on the value that is WRITTEN (what validate()
returns), so spaces around a value, its case or its length never change the verdict:
- for every rule (MAIL_AUTH, MAIL_AUTH_DOMAIN, REPORT_SOURCE, every ZIP_* limit, QUARANTINE_KEEP_DAYS, QUARANTINE_RECORD_DAYS)
  a weaker value with odd spellings around it waits for confirmation whenever the value written would be weaker
- a value longer than RAW_MAX, or with a control character anywhere (also at its ends), is refused as malformed
- the whole run (apply_requests): a padded MAIL_AUTH=off is not applied without confirmation, .env stays as it was
- a change that would stop reports loading waits too: another mailbox folder or label, an unzip limit under a tenth
  of its default (kept free: over ten times), worded "would stop reports loading"
- a value that starts or ends with a quote is refused for every field (the .env readers take quotes off), also
  through the whole run; a quote inside a folder name stays allowed
- the disk space kept free while unpacking: a lower value waits (plain and padded); 0 is read as its default (1024)
- the rule over every field: for every FIELDS key and many values, padding a value never turns a "waits" into "applied"
Run: .venv/bin/python tests/test_settings_written.py"""
import logging
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import worker_settings as WS  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


os.environ.pop("QUARANTINE_KEEP_DAYS", None)        # judged against .env only here
os.environ.pop("QUARANTINE_RECORD_DAYS", None)
W = lambda vals, env: WS.weakens({"kind": "settings", "values": vals}, env)
PAD = " " * 80
# (key, the current .env, a weaker value): each must wait for confirmation in every spelling below
RULES = [("MAIL_AUTH", {"MAIL_AUTH": "enforce"}, "off"), ("MAIL_AUTH", {"MAIL_AUTH": "enforce"}, "log"),
         ("MAIL_AUTH", {}, "off"),
         ("MAIL_AUTH_DOMAIN", {}, "example.net"),
         ("REPORT_SOURCE", {"REPORT_SOURCE": "api"}, "email"),
         ("ZIP_MAX_UNPACKED_MB", {"ZIP_MAX_UNPACKED_MB": "2048"}, "4096"),
         ("ZIP_MAX_RATIO", {"ZIP_MAX_RATIO": "200"}, "400"),
         ("ZIP_MAX_FILES", {"ZIP_MAX_FILES": "100"}, "1000"),
         ("ZIP_KEEP_FREE_MB", {"ZIP_KEEP_FREE_MB": "1024"}, "512"),
         ("QUARANTINE_KEEP_DAYS", {"QUARANTINE_KEEP_DAYS": "10"}, "2"),
         ("QUARANTINE_RECORD_DAYS", {}, "400"), ("QUARANTINE_RECORD_DAYS", {"QUARANTINE_RECORD_DAYS": "400"}, "90")]
SPELL = [lambda v: v, lambda v: PAD + v, lambda v: v + PAD, lambda v: PAD + v + PAD, lambda v: " " * 79 + v,
         lambda v: " " * 300 + v, lambda v: "\u3000" + v, lambda v: "\xa0" + v + "\xa0", lambda v: "\t" + v,
         lambda v: v + "\x85", lambda v: v.upper(), lambda v: "0" + v if v.isdigit() else v.title()]

print("Every rule, every spelling: judged on the value written")
for key, env, weaker in RULES:
    missed = []
    for i, sp in enumerate(SPELL):
        raw = sp(weaker)
        written = WS.validate({key: raw}, WS.SPEC[key][8] or "imap")[0].get(key)
        if written is not None and not W({key: written}, env):
            missed.append(f"spelling {i}: the written value itself is not judged weaker")
        if not W({key: raw}, env):
            missed.append(f"spelling {i} ({raw.strip()[:20]!r}, written {written!r})")
    ok(f"{key}: {env or 'unset'} → {weaker} waits for confirmation in all {len(SPELL)} spellings", not missed, "; ".join(missed))

print("What is refused as malformed (never written)")
ok(f"a value longer than {getattr(WS, 'RAW_MAX', 'RAW_MAX (missing)')} characters (spaces included) is refused",
   bool(WS.validate({"MAIL_AUTH": " " * 300 + "off"}, "imap")[1]) and not WS.validate({"MAIL_AUTH": " " * 300 + "off"}, "imap")[0])
ok("a control character at a value's end is refused (not stripped away)",
   all(WS.validate({"MAIL_AUTH": v}, "imap")[1] for v in ("\toff", "off\x85", "off\x1c", "\u2028off")))
ok("…and a padded value within the limit is written stripped", WS.validate({"MAIL_AUTH": PAD + "off"}, "imap")[0] == {"MAIL_AUTH": "off"})
ok("a number in other digits (Arabic-Indic) is refused, not read as 10",
   bool(WS.validate({"QUARANTINE_KEEP_DAYS": "\u0661\u0660"}, "imap")[1]))
ok("an ordinary stricter change still needs no confirmation", not W({"MAIL_AUTH": PAD + "enforce"}, {"MAIL_AUTH": "log"})
   and not W({"ZIP_MAX_FILES": " 50 "}, {}) and not W({"QUARANTINE_KEEP_DAYS": " 30"}, {}))

print("Values wrapped in quotes (the .env readers take them off: 'off' reads as off)")
for q in ("'off'", '"off"', " 'off' ", "'off", 'off"'):
    ok(f"MAIL_AUTH={q!r} is refused as malformed (never written)",
       bool(WS.validate({"MAIL_AUTH": q}, "imap")[1]) and not WS.validate({"MAIL_AUTH": q}, "imap")[0]
       and WS.problems({"kind": "settings", "values": {"MAIL_AUTH": q}}, {"MAIL_AUTH": "log"}))
ok("…and judged as it would be read back: log → 'off' is a lowering of the sender check",
   any("lowered" in x for x in W({"MAIL_AUTH": "'off'"}, {"MAIL_AUTH": "log"}))
   and any("lowered" in x for x in W({"MAIL_AUTH": '"off"'}, {"MAIL_AUTH": "log"})))
quoted_ok = []
for f in WS.FIELDS:
    good = (str(f[5]) if f[3] == "int" else f[5][0] if f[3] == "choice"
            else {"domain": "example.net", "folder": "Reports"}[f[3]])
    for q in (f"'{good}'", f'"{good}"', f"'{good}", f'{good}"'):
        if not WS.validate({f[0]: q}, f[8] or "imap")[1]:
            quoted_ok.append(f"{f[0]}={q}")
ok(f"every one of the {len(WS.FIELDS)} fields refuses a value that starts or ends with a quote", not quoted_ok, ", ".join(quoted_ok[:6]))
ok("a quote inside a folder name stays allowed (read back as written)",
   WS.validate({"IMAP_FOLDER": "Shadowserver's reports"}, "imap")[0] == {"IMAP_FOLDER": "Shadowserver's reports"})

ok("the mail server's certificate check is no setting: a request for it is refused, whatever the value",
   all(WS.validate({"IMAP_VERIFY_TLS": v}, "imap") == ({}, ["IMAP_VERIFY_TLS cannot be set here"]) for v in ("false", "true")))

print("The disk space kept free while unpacking: lower is looser")
for env, val in (({"ZIP_KEEP_FREE_MB": "500"}, "100"), ({"ZIP_KEEP_FREE_MB": "500"}, PAD + "100"),
                 ({"ZIP_KEEP_FREE_MB": "500"}, "100" + PAD), ({}, "1"), ({}, " 1 ")):
    w = W({"ZIP_KEEP_FREE_MB": val}, env)
    ok(f"ZIP_KEEP_FREE_MB {env.get('ZIP_KEEP_FREE_MB', 'default 1024')} → {val.strip()} ({'padded' if val != val.strip() else 'plain'}) "
       "waits for confirmation", any("loosened" in x for x in w), str(w))
ok("ZIP_KEEP_FREE_MB 500 → 0 is judged as the pipeline reads it: 0 means the default, 1024 (zip_limits.Limits.from_env), "
   "which is stricter than 500", WS.eff_zip("ZIP_KEEP_FREE_MB", "0") == 1024 and not W({"ZIP_KEEP_FREE_MB": "0"}, {"ZIP_KEEP_FREE_MB": "500"}))
ok("…and raising it far (over ten times the default) still waits", bool(W({"ZIP_KEEP_FREE_MB": "20000"}, {})))

print("The whole run: apply_requests on a padded request")
log = logging.getLogger("t-settings-written"); log.addHandler(logging.NullHandler()); log.propagate = False
with tempfile.TemporaryDirectory(prefix="lg-test-settings-") as t:
    base, pdata = Path(t) / "pipe", Path(t) / "data"
    base.mkdir(); pdata.mkdir()
    envf = base / ".env"
    envf.write_text("MAIL_AUTH=enforce\nIMAP_FOLDER=inbox\n")
    os.chmod(envf, 0o600)
    rid = WS.make_request(pdata, "settings", {"values": {"MAIL_AUTH": PAD + "off"}}, "admin.example")
    n = WS.apply_requests(pdata, envf, base, log)
    ok("a padded MAIL_AUTH=off waits for confirmation: nothing applied, .env as it was",
       n == 0 and envf.read_text() == "MAIL_AUTH=enforce\nIMAP_FOLDER=inbox\n"
       and (pdata / "pipeline_requests" / f"{rid}.json").exists(), envf.read_text())
    pend = WS.pending(pdata, WS.read_env(envf), base)
    ok("…and the platform shows it as waiting, with the command to confirm it",
       len(pend) == 1 and pend[0].get("weakens") and pend[0].get("confirm") == f"./confirm_request.sh {rid}", str(pend)[:200])
    (pdata / "pipeline_requests" / f"{rid}.json").unlink()
    rid2 = WS.make_request(pdata, "settings", {"values": {"IMAP_FOLDER": "Junk"}}, "admin.example")
    n = WS.apply_requests(pdata, envf, base, log)
    ok("another mailbox folder waits for confirmation too", n == 0 and "IMAP_FOLDER=inbox" in envf.read_text()
       and (pdata / "pipeline_requests" / f"{rid2}.json").exists())
    (pdata / "pipeline_requests" / f"{rid2}.json").unlink()
    before = envf.read_text()
    WS.make_request(pdata, "settings", {"values": {"MAIL_AUTH": "'off'"}}, "admin.example")
    n = WS.apply_requests(pdata, envf, base, log)
    ok("a quoted MAIL_AUTH='off' through the whole run: nothing applied, .env as it was",
       n == 0 and envf.read_text() == before and WS.read_env(envf).get("MAIL_AUTH") == "enforce", envf.read_text())

print("Changes that would stop reports loading")
for key, env, val, want in [("IMAP_FOLDER", {}, "Junk", True), ("IMAP_FOLDER", {}, "INBOX", False),
                            ("IMAP_FOLDER", {"IMAP_FOLDER": "Shadowserver"}, "Shadowserver", False),
                            ("IMAP_FOLDER", {"IMAP_FOLDER": "Shadowserver"}, "inbox", True),
                            ("GMAIL_LABEL", {}, "SPAM", True), ("GMAIL_LABEL", {}, "INBOX", False),
                            ("MS_FOLDER", {}, "Junk Email", True), ("MS_FOLDER", {}, " inbox ", False),
                            ("ZIP_MAX_FILES", {}, "1", True), ("ZIP_MAX_FILES", {}, "9", True), ("ZIP_MAX_FILES", {}, "10", False),
                            ("ZIP_MAX_FILES", {}, "50", False), ("ZIP_MAX_UNPACKED_MB", {}, "16", True),
                            ("ZIP_MAX_UNPACKED_MB", {}, "1024", False), ("ZIP_MAX_RATIO", {}, "10", True),
                            ("ZIP_MAX_RATIO", {}, "100", False), ("ZIP_KEEP_FREE_MB", {}, "20000", True),
                            ("ZIP_KEEP_FREE_MB", {}, "2048", False), ("ZIP_MAX_FILES", {"ZIP_MAX_FILES": "1"}, "1", False)]:
    w = W({key: val}, env)
    ok(f"{key}={val!r} (now {env.get(key, 'default')}): {'waits' if want else 'applied at the next run'}",
       bool(w) == want and (not want or any("would stop reports loading" in x for x in w)), str(w))
ok("performance settings still need no confirmation", not W({"WORKERS": "2", "EMAIL_DAYS": "3", "INSERT_CHUNK": "500"}, {}))

print("The rule over every field: padding never changes the verdict")
VALUES = ["off", "log", "enforce", "false", "true", "email", "api", "example.net", "shadowserver.org", "inbox", "Junk",
          "1", "2", "9", "10", "16", "50", "100", "400", "512", "1000", "4096", "20000", "3650"]
ENVS = [{}, {"MAIL_AUTH": "enforce", "REPORT_SOURCE": "api", "QUARANTINE_KEEP_DAYS": "30"}]
bad = []
for key in [f[0] for f in WS.FIELDS]:
    for v in VALUES:
        for env in ENVS:
            plain = bool(W({key: v}, env))
            for sp in (lambda x: PAD + x, lambda x: x + PAD, lambda x: " " * 300 + x, lambda x: "\t" + x):
                if plain and not W({key: sp(v)}, env):
                    bad.append(f"{key}={v!r}")
ok(f"{len(WS.FIELDS)} fields x {len(VALUES)} values: a padded value that weakens is never judged harmless",
   not bad, ", ".join(sorted(set(bad))[:8]))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
