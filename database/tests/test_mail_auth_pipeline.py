#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sender check inside the real pull_emails(), with a fake mailbox, keys made here and DNS answered here
(nothing leaves the computer, nothing touches the real mailbox, folders or database):
- blocking off (MAIL_AUTH=log): every report is processed, each result recorded;
- blocking on (MAIL_AUTH=enforce): a signed report is processed; an unsigned one, a forged one and one signed by another
  domain are held back in quarantine/mail_auth/ (not in attachments_backup, their links not fetched); one whose DNS look-up
  did not answer is left for the next run;
- an administrator's release lets a held-back report through on the next run, and the record says so.
Run: .venv/bin/python tests/test_mail_auth_pipeline.py"""
import base64, datetime as dt, hashlib, json, os, sys, tempfile
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
import mail_auth  # noqa: E402
import shadowserver_pipeline as sp  # noqa: E402

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def T(f, default=None):
    """f(), or default when it raises (so the checks still run, and fail, on older code)."""
    try:
        return f()
    except Exception as exc:  # noqa: BLE001
        print(f"  (raised {type(exc).__name__}: {exc})", flush=True)
        return default


KEY, OTHER = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
PUB = base64.b64encode(KEY.public_key().public_bytes(serialization.Encoding.DER,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
DNS = {"mail._domainkey.shadowserver.org": f"v=DKIM1; k=rsa; p={PUB}", "mail._domainkey.example.net": f"v=DKIM1; k=rsa; p={PUB}"}


class Timeout(Exception):
    pass


class NXDOMAIN(Exception):
    pass


def resolver(name):
    if name.startswith("slow."):
        raise Timeout()
    if name not in DNS:
        raise NXDOMAIN()
    return DNS[name].encode()


def report(n, sign_with=KEY, d="shadowserver.org", s="mail", link=False):
    """A report e-mail with one zip attachment (or only a download link), signed like Shadowserver signs."""
    name = f"2026-11-12-scan_test{n}-example-geo.zip"
    head = [b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org",
            f"Subject: Test report {n}".encode(), b"Date: Thu, 12 Nov 2026 08:34:14 +0000",
            f"Message-ID: <r{n}@shadowserver.org>".encode(), b"MIME-Version: 1.0",
            b'Content-Type: multipart/mixed; boundary="BB"']
    parts = [b"--BB", b"Content-Type: text/plain", b"",
             (f"Download: https://dl.shadowserver.org/test{n}" if link else "Your report is attached.").encode()]
    if not link:
        parts += [b"--BB", b"Content-Type: application/zip", f'Content-Disposition: attachment; filename="{name}"'.encode(),
                  b"Content-Transfer-Encoding: base64", b"", base64.b64encode(f"PK fake zip {n}".encode())]
    body = b"\r\n".join(parts + [b"--BB--", b""])
    if sign_with is None:
        return name, b"\r\n".join(head) + b"\r\n\r\n" + body
    bh = base64.b64encode(hashlib.sha256(mail_auth._canon_body(body, "simple")).digest()).decode()
    sig = f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d={d}; s={s}; h=From:To:Subject:Date:Message-ID; bh={bh}; b="
    data = b"".join(mail_auth._canon_header(next(f for f in head if f.startswith(h + b":")), "relaxed") + b"\r\n"
                    for h in (b"From", b"To", b"Subject", b"Date", b"Message-ID")) + mail_auth._canon_header(sig.encode(), "relaxed")
    b = sign_with.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return name, (sig + base64.b64encode(b).decode()).encode() + b"\r\n" + b"\r\n".join(head) + b"\r\n\r\n" + body


class FakeBox:
    def __init__(self, msgs):
        self.msgs = msgs                                  # [(key, raw)]

    def describe(self):
        return "fake mailbox"

    def list(self, days):
        return [(k, k) for k, _ in self.msgs]

    def fetch(self, items):
        want = {k for k, _ in items}
        for k, raw in self.msgs:
            if k in want:
                yield k, raw

    def close(self):
        pass


fetched_links = []
sp._download_links = lambda links, d, threads, stats, **kw: [(u, fetched_links.append(u) or f"{abs(hash(u))}.zip") for u in links]
real_checker = mail_auth.Checker
sp.mail_auth.Checker = lambda domain="shadowserver.org": real_checker(domain, resolver=resolver)


def settings(base):
    return sp.Settings(env_file=base / ".env", imap_server="", imap_user="", imap_password="", imap_folder="inbox",
                       imap_verify_tls=True, mongo={}, mongo_db="t", mongo_cache_gb=1.0, base_dir=base, workers=1,
                       insert_chunk=100, download_threads=1, fetch_batch=10, days=3)


def run(base, msgs, mode):
    os.environ["MAIL_AUTH"] = mode
    sp.mail_sources.make_source = lambda env=None: FakeBox(msgs)
    sp.pull_emails(settings(base), Counter())


def records(base):
    log = mail_auth.Log(base / ".mail_state.sqlite")
    rows = {k: (r, a) for k, r, a in log.db.execute("SELECT key, result, action FROM mail_auth")}
    log.close()
    return rows


good, bad_none, bad_forged, bad_other, slow, linked = (report(1), report(2, sign_with=None), report(3, sign_with=OTHER),
                                                       report(4, d="example.net"), report(5, s="slow"), report(6, sign_with=None, link=True))
MSGS = [("k1", good[1]), ("k2", bad_none[1]), ("k3", bad_forged[1]), ("k4", bad_other[1]), ("k5", slow[1]), ("k6", linked[1])]

print("Blocking off (MAIL_AUTH=log): everything processed, every result recorded")
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    run(base, MSGS, "log")
    att = {p.name for p in (base / "attachments_backup").glob("*")}
    # 2026-11-29 (the user's decision): mail From shadowserver.org signed only by another domain (a gateway signed it
    # again) is an ordinary "other" result, not quarantined as not Shadowserver's; recorded as re-signed
    ok("every attachment saved as before, the re-signed one's too", {good[0], bad_none[0], bad_forged[0], slow[0], bad_other[0]} <= att,
       str(sorted(att)))
    rec = records(base)
    ok("each message recorded with its result, every one kept",
       {k: v[0] for k, v in rec.items()} == {"k1": "pass", "k2": "none", "k3": "fail", "k4": "other", "k5": "temperror", "k6": "none"}
       and {k: v[1] for k, v in rec.items()} == {k: "kept" for k in ("k1", "k2", "k3", "k4", "k5", "k6")}, str(rec))
    ok("nothing held back for release", not mail_auth.held(base))
    log = mail_auth.Log(base / ".mail_state.sqlite")
    try:
        rs, sg = log.db.execute("SELECT resigned, signers FROM mail_auth WHERE key = 'k4'").fetchone()
    except Exception as exc:  # noqa: BLE001  (an older mail state: no such column)
        rs, sg = None, repr(exc)
    log.close()
    ok("the re-signed one is recorded as re-signed by its signer, signers stored as JSON", rs == "example.net"
       and sg == '["example.net"]', f"{rs!r} {sg!r}")
    w = mail_auth.readiness(base / ".mail_state.sqlite")
    ok("readiness names it: resigned {count, signers: [{signer, count}]}, not among not_ours",
       w.get("resigned") == {"count": 1, "signers": [{"signer": "example.net", "count": 1}]} and w["not_ours"]["count"] == 0,
       str(w.get("resigned")) + " " + str(w.get("not_ours")))
    f4 = [f for f in w["failures"] if f["result"] == "other"]
    ok("…its failure is an ordinary one: no \"signed by X, not shadowserver.org\" wording, not the not-ours hint",
       f4 and "not shadowserver.org" not in f4[0]["reason"] and "Not sent by Shadowserver" not in f4[0]["hint"], str(f4))

print("Blocking on (MAIL_AUTH=enforce)")
fetched_links.clear()
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    run(base, MSGS, "enforce")
    att = {p.name for p in (base / "attachments_backup").glob("*")}
    ok("the signed report is processed", good[0] in att)
    ok("unsigned, forged and other-domain reports are NOT in attachments_backup",
       not ({bad_none[0], bad_forged[0], bad_other[0]} & att), str(sorted(att)))
    held = {m["key"]: (q, m) for q, m in mail_auth.held(base)}
    ok("…they are held in quarantine/mail_auth/, each with its files (in files/) and reason; the re-signed one too",
       set(held) == {"k2", "k3", "k4", "k6"} and all((q / "files" / m["files"][0]).exists() for k, (q, m) in held.items() if m["files"]),
       str(sorted(held)))
    ok("a held-back report's download link is noted, not fetched",
       held["k6"][1]["links"] == ["https://dl.shadowserver.org/test6"] and not fetched_links, str(fetched_links))
    ok("a report whose DNS look-up did not answer is not saved now (tried again next run)", slow[0] not in att and "k5" not in held)
    rec = records(base)
    ok("the record says what happened to each", rec["k1"] == ("pass", "kept") and rec["k2"] == ("none", "quarantined")
       and rec["k3"] == ("fail", "quarantined") and rec["k4"] == ("other", "quarantined") and rec["k5"] == ("temperror", "retry"), str(rec))
    state = sp.mail_sources.MailState(base / ".mail_state.sqlite")
    done = state.done_messages(); state.close()
    ok("held-back messages are not fetched again; the DNS one is", {"k1", "k2", "k3", "k4", "k6"} <= done and "k5" not in done, str(sorted(done)))

    print("An administrator releases one")
    mail_auth.request_release(held["k2"][0], "lg-admin (after their password)")
    mail_auth.request_release(held["k6"][0], "lg-admin (after their password)")
    run(base, MSGS, "enforce")
    att = {p.name for p in (base / "attachments_backup").glob("*")}
    ok("the released report's attachment joins the others", bad_none[0] in att)
    ok("…the released link-only report's link is fetched", "https://dl.shadowserver.org/test6" in fetched_links, str(fetched_links))
    ok("…the others stay held", {m["key"] for _, m in mail_auth.held(base)} == {"k3", "k4"})
    ok("…the folder is kept under released/ as the record", (mail_auth.quarantine_root(base) / "released" / held["k2"][0].name / "meta.json").exists())
    rec = records(base)
    ok("…and the record says released", rec["k2"][1] == "released" and rec["k6"][1] == "released", str(rec))

print("An attachment never stands for the quarantine's own files (review 2026-11-29, M1)")


def unsigned_with(n, attachments):
    """An unsigned e-mail From Shadowserver with the given [(file name, bytes)] attachments."""
    head = [b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org", f"Subject: Forged {n}".encode(),
            b"Date: Thu, 12 Nov 2026 08:34:14 +0000", f"Message-ID: <f{n}@example.com>".encode(), b"MIME-Version: 1.0",
            b'Content-Type: multipart/mixed; boundary="BB"']
    parts = [b"--BB", b"Content-Type: text/plain", b"", b"Your report is attached."]
    for name, data in attachments:
        parts += [b"--BB", b"Content-Type: application/octet-stream",
                  f'Content-Disposition: attachment; filename="{name}"'.encode(), b"Content-Transfer-Encoding: base64", b"",
                  base64.b64encode(data)]
    return b"\r\n".join(head) + b"\r\n\r\n" + b"\r\n".join(parts + [b"--BB--", b""])


CSV = "2026-11-12-scan_forged-example-geo.csv"
forged = unsigned_with(7, [("RELEASE", b'{"by": "admin", "at": "2026-11-12T00:00:00+00:00"}'),
                           ("meta.json", b'{"key": "x", "files": [], "links": []}'), (CSV, b"timestamp,ip\n")])
fetched_links.clear()
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    run(base, [("k7", forged)], "enforce")
    run(base, [("k7", forged)], "enforce")                  # the next run: nothing released by itself
    att = {p.name for p in (base / "attachments_backup").glob("*")}
    held7 = {m["key"]: (q, m) for q, m in mail_auth.held(base)}
    ok("an unsigned mail with attachments RELEASE and meta.json is NOT released at the next run", CSV not in att
       and "k7" in held7 and records(base)["k7"] == ("none", "quarantined"), f"{sorted(att)} {records(base)}")
    q7, m7 = held7.get("k7", (None, {}))
    ok("…its attachments are in files/, the folder's own RELEASE and meta.json untouched by them",
       q7 is not None and (q7 / "files" / "RELEASE").exists() and not (q7 / "RELEASE").exists()
       and m7.get("key") == "k7" and m7.get("layout") == "files" and sorted(m7.get("files") or []) == sorted(["RELEASE", "meta.json", CSV]))
    ok("…and the platform's list does not show it as \"release asked\"", q7 is not None and not (q7 / mail_auth.RELEASE_FILE).exists())
    # an administrator asking for it anyway: a folder whose attachments carry a reserved name is never released
    T(lambda: mail_auth.request_release(q7, "lg-admin (after their password)"))
    refused = []
    got = T(lambda: mail_auth.take_releases(base, base / "attachments_backup", refused), [("?",)])
    ok("…a folder whose attachments include a reserved name is refused, even with a real release asked",
       not got and refused and refused[0][0] == q7.name and set(refused[0][1]) == {"RELEASE", "meta.json"}, f"{got} {refused}")
    # review 2026-11-30 (A2): such a folder is listed with the names that keep it held, and the command line says so
    # instead of "released at the next pipeline run"
    ok("held() names why it can never be released: \"unsafe\" lists its reserved names", sorted(m7.get("unsafe") or []) == ["RELEASE", "meta.json"],
       str(m7.get("unsafe")))
    import contextlib, io  # noqa: E401
    _out, _dd = io.StringIO(), os.environ.get("DATA_DIR")
    os.environ["DATA_DIR"] = str(base)
    try:
        with contextlib.redirect_stdout(_out):
            rc_cli = T(lambda: mail_auth.main(["mail_auth.py", "release", q7.name]), 0)
    finally:
        os.environ.pop("DATA_DIR", None)
        if _dd is not None:
            os.environ["DATA_DIR"] = _dd
    ok("…`mail_auth.py release` refuses it with the reason, never \"released at the next pipeline run\"",
       rc_cli == 1 and "its attachments use a name the quarantine reserves" in _out.getvalue()
       and "released at the next pipeline run" not in _out.getvalue(), _out.getvalue().strip())
    # a folder quarantined before the files/ subfolder (no "layout"): the mail's own RELEASE lay beside meta.json
    old = mail_auth.quarantine_dir(base, "k8")
    old.mkdir(parents=True)
    (old / "RELEASE").write_text('{"by": "admin"}')
    (old / CSV).write_text("timestamp,ip\n")
    (old / "meta.json").write_text(json.dumps({"key": "k8", "at": "2026-11-28T00:00:00+00:00", "files": ["RELEASE", CSV],
                                               "links": [], "result": "none"}))
    refused = []
    got = T(lambda: mail_auth.take_releases(base, base / "attachments_backup", refused), [])
    ok("…an older folder whose attachment RELEASE lies beside meta.json is never released", not any(k == "k8" for k, *_ in got)
       and (old / CSV).exists() and not (base / "attachments_backup" / CSV).exists() and any(q == old.name for q, _ in refused), str(refused))
    # an older folder without reserved names: an administrator's release still works (files beside meta.json)
    old2 = mail_auth.quarantine_dir(base, "k9")
    old2.mkdir(parents=True)
    (old2 / "old-report.csv").write_text("timestamp,ip\n")
    (old2 / "meta.json").write_text(json.dumps({"key": "k9", "at": "2026-11-28T00:00:00+00:00", "files": ["old-report.csv"],
                                                "links": [], "result": "none"}))
    ok("…a folder that can be released carries \"unsafe\": []",
       [m.get("unsafe") for q, m in mail_auth.held(base) if m.get("key") == "k9"] == [[]])
    mail_auth.request_release(old2, "lg-admin (after their password)")
    got = T(lambda: mail_auth.take_releases(base, base / "attachments_backup"), [])
    ok("…an older folder's real release still works", [(k, f) for k, _, f, _ in got] == [("k9", ["old-report.csv"])]
       and (base / "attachments_backup" / "old-report.csv").exists(), str(got))
    ok("reserved names in any case, and paths, are unsafe; plain names are not",
       T(lambda: mail_auth.unsafe_names(["release", "META.JSON", "meta.json.tmp", "../x", "a/b", "", "report.csv"])) ==
       ["release", "META.JSON", "meta.json.tmp", "../x", "a/b", ""])

print("A broken Shadowserver signature plus a valid gateway signature (review 2026-11-29, S2)")


def sig_for(head, body, d, key, s="mail"):
    bh = base64.b64encode(hashlib.sha256(mail_auth._canon_body(body, "simple")).digest()).decode()
    sig = f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d={d}; s={s}; h=From:To:Subject:Date:Message-ID; bh={bh}; b="
    data = b"".join(mail_auth._canon_header(next(f for f in head if f.startswith(h + b":")), "relaxed") + b"\r\n"
                    for h in (b"From", b"To", b"Subject", b"Date", b"Message-ID")) + mail_auth._canon_header(sig.encode(), "relaxed")
    return (sig + base64.b64encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()).encode()


head = [b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org", b"Subject: Test report 9",
        b"Date: Thu, 12 Nov 2026 08:34:14 +0000", b"Message-ID: <r9@shadowserver.org>", b"MIME-Version: 1.0", b"Content-Type: text/plain"]
body0 = b"Your report: https://dl.shadowserver.org/test9\r\n"
body1 = body0 + b"[EXTERNAL] This message came from outside your organisation.\r\n"     # the gateway's footer
raw9 = sig_for(head, body1, "example.net", KEY) + b"\r\n" + sig_for(head, body0, "shadowserver.org", KEY) + b"\r\n" \
    + b"\r\n".join(head) + b"\r\n\r\n" + body1
r9 = real_checker("shadowserver.org", resolver=resolver).check(raw9)
ok("the result is other, signed by the gateway, every signer recorded", r9["result"] == "other" and r9["signer"] == "example.net"
   and set(r9["signers"]) == {"example.net", "shadowserver.org"}, str(r9))
ok("…the reason does not say \"signed by example.net, not shadowserver.org\": the Shadowserver signature does not verify",
   "not shadowserver.org" not in r9["reason"] and "the shadowserver.org signature does not verify" in r9["reason"]
   and "body hash differs" in r9["reason"], r9["reason"])
h9 = T(lambda: mail_auth.hint(r9["result"], r9["reason"], r9["signer"], signers=r9["signers"], from_domain=r9["from_domain"]), "")
ok("…the hint is the gateway one, not \"Not sent by Shadowserver\"", "Not sent by Shadowserver" not in h9
   and "changed the message" in h9, h9)
ok("…and it is recorded as re-signed by the gateway", r9.get("resigned") == "example.net" and not mail_auth.not_from_expected(r9))
ok("the hint decides by every signer: a Shadowserver signer among them is never \"Not sent by Shadowserver\"",
   "Not sent by Shadowserver" not in T(lambda: mail_auth.hint("other", "signed by example.net, not shadowserver.org", "example.net",
                                                    signers=["example.net", "shadowserver.org"]), "Not sent by Shadowserver")
   and "Not sent by Shadowserver" in T(lambda: mail_auth.hint("other", "signed by sender-one.example, not shadowserver.org", "sender-one.example",
                                                    signers=["sender-one.example"], from_domain="sender-one.example"), ""))
with tempfile.TemporaryDirectory() as d:
    # rows as older pipelines wrote them: comma-separated signers, or none (one signer only)
    import sqlite3
    log = mail_auth.Log(Path(d) / ".mail_state.sqlite")
    log.close()
    con = sqlite3.connect(str(Path(d) / ".mail_state.sqlite"))
    now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    con.executemany("INSERT INTO mail_auth (key, at, from_domain, signer, result, reason, signers) VALUES (?, ?, ?, ?, ?, ?, ?)", [
        ("o1", now, "shadowserver.org", "example.net", "other", "signed by example.net, not shadowserver.org", ""),
        ("o2", now, "shadowserver.org", "example.net", "other", "signed by example.net", "example.net, shadowserver.org"),
        ("o3", now, "sender-one.example", "sender-one.example", "other", "signed by sender-one.example, not shadowserver.org", "sender-one.example"),
        # rows written without any From (from_domain NULL): judged by their signers alone
        ("o4", now, None, "", "none", "no DKIM signature (no From recorded)", ""),
        ("o5", now, None, "sender-two.example", "other", "signed by sender-two.example (no From recorded)", "sender-two.example")])
    con.commit(); con.close()
    w = mail_auth.readiness(Path(d) / ".mail_state.sqlite")
    ok("older rows: one From shadowserver.org with only its single signer, one with comma-separated signers, are not not_ours",
       w["not_ours"]["count"] == 2 and w["failed"] == 3 and (w.get("resigned") or {}).get("count") == 2, f"{w['not_ours']} {w.get('resigned')}")
    ok("…a row with no From and no signer is not not_ours: it is among the failures",
       any(f["result"] == "none" and f["reason"] == "no DKIM signature (no From recorded)" for f in w["failures"])
       and not any(x["signer"] == "" for x in w["not_ours"]["domains"]), f"{w['failures']} {w['not_ours']}")
    ok("…a row with no From whose only signer is another domain is in not_ours",
       {"from_domain": "", "signer": "sender-two.example", "count": 1} in w["not_ours"]["domains"]
       and not any("sender-two.example" in f["reason"] for f in w["failures"]), str(w["not_ours"]))
    ok("…and none of their failures carries the not-ours hint", all("Not sent by Shadowserver" not in f["hint"] for f in w["failures"]),
       str(w["failures"]))
S_ = getattr(mail_auth, "signers_of", lambda v: None)
ok("signers read from JSON, a JSON list split at its commas, and old comma text",
   S_('["a.example", "b.example"]') == ["a.example", "b.example"]
   and S_(["[\"a.example\"", "\"b.example\"]"]) == ["a.example", "b.example"]
   and S_("a.example, b.example") == ["a.example", "b.example"] and S_("") == [] and S_(None) == [])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
