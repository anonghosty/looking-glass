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
- a signed e-mail whose own file name is not signed is held back too, never saved in place of a real report of that name;
- the files of held e-mails have a limit, their records do not; how to have the files again is shown for each kind of mailbox.
Run: .venv/bin/python tests/test_mail_auth_pipeline.py"""
import base64, dataclasses, datetime as dt, hashlib, json, logging, os, sys, tempfile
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


def report(n, sign_with=KEY, d="shadowserver.org", s="mail", link=False, ext="zip", content=None):
    """A report e-mail with one zip attachment (or only a download link), signed like Shadowserver signs."""
    name = f"2026-11-12-scan_test{n}-example-geo.{ext}"
    head = [b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org",
            f"Subject: Test report {n}".encode(), b"Date: Thu, 12 Nov 2026 08:34:14 +0000",
            f"Message-ID: <r{n}@shadowserver.org>".encode(), b"MIME-Version: 1.0",
            b'Content-Type: multipart/mixed; boundary="BB"']
    parts = [b"--BB", b"Content-Type: text/plain", b"",
             (f"Download: https://dl.shadowserver.org/test{n}" if link else "Your report is attached.").encode()]
    if not link:
        parts += [b"--BB", b"Content-Type: application/zip", f'Content-Disposition: attachment; filename="{name}"'.encode(),
                  b"Content-Transfer-Encoding: base64", b"", base64.b64encode(content or f"PK fake zip {n}".encode())]
    body = b"\r\n".join(parts + [b"--BB--", b""])
    if sign_with is None:
        return name, b"\r\n".join(head) + b"\r\n\r\n" + body
    return name, signed(head, body, sign_with, d, s)


def signed(head, body, sign_with=KEY, d="shadowserver.org", s="mail", hs=(b"From", b"To", b"Subject", b"Date", b"Message-ID")):
    bh = base64.b64encode(hashlib.sha256(mail_auth._canon_body(body, "simple")).digest()).decode()
    sig = f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d={d}; s={s}; h={b':'.join(hs).decode()}; bh={bh}; b="
    data = b"".join(mail_auth._canon_header(next(f for f in head if f.startswith(h + b":")), "relaxed") + b"\r\n"
                    for h in hs) + mail_auth._canon_header(sig.encode(), "relaxed")
    b = sign_with.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return (sig + base64.b64encode(b).decode()).encode() + b"\r\n" + b"\r\n".join(head) + b"\r\n\r\n" + body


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
                       mongo={}, mongo_db="t", mongo_cache_gb=1.0, base_dir=base, workers=1,
                       insert_chunk=100, download_threads=1, fetch_batch=10, days=3)


def run(base, msgs, mode, env=None, src=None, refetch=False):
    """One reading of the mailbox (msgs, or the source src). env: the limits as .env gives them."""
    os.environ["MAIL_AUTH"] = mode
    sp.mail_sources.make_source = lambda _env=None: src or FakeBox(msgs)
    stats = Counter()
    limits = sp.zip_limits.Limits.from_env((env or {}).get)
    sp.pull_emails(dataclasses.replace(settings(base), zip_limits=limits), stats, refetch=refetch)
    return stats


class Lines(logging.Handler):
    """The lines of the run's log."""
    def __init__(self):
        super().__init__()
        self.said = []

    def emit(self, record):
        self.said.append(record.getMessage())


def heard(*args):
    """run(), and the lines it wrote about an e-mail."""
    lines, level = Lines(), sp.log.level
    sp.log.addHandler(lines)
    sp.log.setLevel(sp.DETAIL)
    try:
        return run(*args), [x for x in lines.said if "[EMAIL " in x]
    finally:
        sp.log.setLevel(level)
        sp.log.removeHandler(lines)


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
    stats, said = heard(base, MSGS, "enforce")
    lines = [sum(f"Test report {n} " in x for x in said) for n in (1, 2, 3, 4, 6)]
    ok("each e-mail has one line in the log, a held one too", lines == [1] * 5, str(lines))
    kept = {m["key"]: (sorted(m["files"]), sorted(p.name for p in (q / "files").glob("*"))) for q, m in mail_auth.held(base)}
    ok("...its record, files and counts are what they were", kept == {k: ([r[0]], [r[0]]) for k, r in (("k2", bad_none), ("k3", bad_forged), ("k4", bad_other))}
       | {"k6": ([], [])} and stats["emails"] == 6 and stats["attachments_saved"] == 1 and stats["sender_quarantined"] == 4, f"{kept} {dict(stats)}")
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

print("A signed e-mail whose own file name stands in a header the signature does not cover")
WHY = "a valid signature by shadowserver.org, but the file name stands in a header the signature does not cover"
ROWS = b"timestamp,ip\r\n2026-11-12 00:00:00,192.0.2.1\r\n"
Z, C_ = report(1), report(1, ext="csv", content=ROWS)
PLAIN = [b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org", b"Subject: A note",
         b"Date: Thu, 12 Nov 2026 08:34:14 +0000", b"Message-ID: <note@shadowserver.org>", b"MIME-Version: 1.0"]
NOTE, TEXT = b"A note,without parts\r\nand,signed\r\n", b"Content-Type: text/plain"
MULTI = b'Content-Type: multipart/mixed; boundary="BB"'


def named(name, how):
    """A signed e-mail sent again with `name` put in its own headers, which its signature does not cover."""
    name = name.encode()
    note = signed([*PLAIN, TEXT], NOTE)
    if how == "disposition":
        return note.replace(TEXT, TEXT + b'\r\nContent-Disposition: attachment; filename="' + name + b'"', 1)
    if how == "type, disposition signed":
        note = signed([*PLAIN, TEXT, b"Content-Disposition: attachment"], NOTE, hs=(b"From", b"Subject", b"Content-Disposition"))
        return note.replace(TEXT, b'Content-Type: application/octet-stream; name="' + name + b'"', 1)
    if how == "type":
        return note.replace(TEXT, b'Content-Type: application/octet-stream; name="' + name + b'"\r\nContent-Disposition: attachment', 1)
    return report(7)[1].replace(MULTI, b'Content-Type: text/csv; name="' + name + b'"\r\nContent-Disposition: attachment', 1)


def on_disk(folder):
    """{name: bytes} of the reports there, sorted or not."""
    return {p.name: p.read_bytes() for sub in ("attachments_backup", "sorting_backup") for p in (folder / sub).rglob("*") if p.is_file()}


def files_after(*runs, mode="enforce"):
    """The reports on disk after these runs, each run's e-mails read and then sorted (more than one run)."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        for i, mails in enumerate(runs):
            run(folder, [(f"m{i}-{j}", raw) for j, raw in enumerate(mails)], mode)
            if len(runs) > 1:
                sp.unzip_and_sort(settings(folder), Counter())
        return on_disk(folder)


def in_bell(stats):
    """How many such e-mails the run's warnings, which the bell shows, count."""
    return sum(w["count"] for w in sp.run_problems(stats)[1] if w["key"] == "sender_unsigned_name")


for how in ("disposition", "type", "type, disposition signed", "other type"):
    fake = {n: named(n, how) for n in (Z[0], C_[0])}
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        said = run(base, [("n1", fake[C_[0]])], "enforce")
        kept = mail_auth.held(base)
        meta = kept[0][1] if kept else {}
        ok(f"{how}: nothing is saved under the name, the e-mail is held with its file, its record says why",
           on_disk(base) == {} and records(base) == {"n1": ("other", "quarantined")} and meta.get("reason") == WHY
           and meta.get("files") == [C_[0]] and (kept[0][0] / "files" / C_[0]).is_file(), f"{records(base)} {meta}")
        ok("…the bell counts it", in_bell(said) == 1, str(dict(said)))
        again = run(base, [("n1", fake[C_[0]])], "enforce")
        ok("…at the next run it is neither fetched nor counted again, and there is still one folder",
           again["emails"] == 0 and in_bell(again) == 0 and len(mail_auth.held(base)) == 1, str(dict(again)))
        if kept:
            mail_auth.request_release(kept[0][0], "an administrator")
        run(base, [], "enforce")
        ok("…an administrator's release saves it", set(on_disk(base)) == {C_[0]} and records(base) == {"n1": ("other", "released")}
           and not mail_auth.held(base), f"{sorted(on_disk(base))} {records(base)}")
    for order in ("before", "after"):
        def both(real, order=order):
            pair = [fake[real[0]], real[1]]
            return pair if order == "before" else pair[::-1]
        zips, csvs = files_after(both(Z)), files_after(*([m] for m in both(C_)))
        ok(f"…the real report of that name is untouched, the other e-mail {order} it (a zip in one run, a CSV sorted run by run)",
           zips == {Z[0]: b"PK fake zip 1"} and csvs == {C_[0]: ROWS}, f"{zips} {csvs}")
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    run(base, [(f"n{i}", named(C_[0], "disposition")) for i in range(3)], "enforce")
    three = len(mail_auth.held(base))
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=mail_auth.KEEP_DAYS + 1)
    gone = mail_auth.purge_quarantine(base, mail_auth.KEEP_DAYS, now=later)
    ok("sent three times it is held three times, and the quarantine's keep time removes the files of all three",
       three == 3 and len(gone) == 3 and not [p for p in mail_auth.quarantine_root(base).rglob("*.csv")], f"{three} {gone}")
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    said = run(base, [("n1", named(C_[0], "disposition"))], "log")
    ok("blocking off: recorded as not passed and kept, as every e-mail that does not pass; nothing held",
       records(base) == {"n1": ("other", "kept")} and set(on_disk(base)) == {C_[0]} and not mail_auth.held(base)
       and in_bell(said) == 0, f"{records(base)} {sorted(on_disk(base))}")
    ok("…so readiness does not call blocking safe to switch on without naming it",
       [f["reason"] for f in mail_auth.readiness(base / ".mail_state.sqlite").get("failures", [])] == [WHY])
CD = b'Content-Disposition: attachment; filename="' + C_[0].encode() + b'"'
ok("a name in a header the signature does cover counts",
   files_after([signed([*PLAIN, TEXT, CD], ROWS, hs=(b"From", b"Subject", b"Content-Disposition"))]) == {C_[0]: ROWS})
ok("a signed e-mail with parts gives its files as before", files_after([Z[1], C_[1]]) == {Z[0]: b"PK fake zip 1", C_[0]: ROWS})
ok("with the sender check off no signature is asked: every name counts, as before",
   files_after([named(Z[0], "disposition")], mode="off") == {Z[0]: NOTE})

print("The files of held e-mails have a limit; their records do not (QUARANTINE_MAX_MB, ZIP_KEEP_FREE_MB)")
import sqlite3  # noqa: E402
import types  # noqa: E402
import zipfile  # noqa: E402
from unittest import mock  # noqa: E402
KB, SMALL = 1 << 10, {"QUARANTINE_MAX_MB": "1"}
SHARE = 768 * KB                                     # what e-mails without a valid Shadowserver signature may fill of 1 MB


def forged(n, size=100 * KB):
    """An unsigned e-mail that says it is From Shadowserver, with one attachment of `size` bytes."""
    return report(n, sign_with=None, content=os.urandom(size))[1]


def stranger(n, size=100 * KB):
    return forged(n, size).replace(b"autoreports@shadowserver.org", b"someone@stranger.example")


def kept_bytes(base):
    """The bytes of files in the held folder, the records apart."""
    root = mail_auth.quarantine_root(base)
    return sum(p.stat().st_size for p in root.rglob("*") if p.is_file() and p != root / p.relative_to(root).parts[0] / "meta.json")


def metas(base):
    return {m["key"]: m for m in (json.loads(p.read_text()) for p in mail_auth.quarantine_root(base).glob("*/meta.json"))}


def without(base):
    """The held e-mails whose record says that their files were not kept, in the folder and in the mail state."""
    said = {k for k, m in metas(base).items() if m.get("left_out", "").startswith(("its files were not kept: ", "its copy was not kept: "))}
    con = sqlite3.connect(str(base / ".mail_state.sqlite"))
    try:
        rows = {k for k, in con.execute("SELECT key FROM mail_auth WHERE left_out != ''")}
    except sqlite3.Error:
        rows = set()
    con.close()
    return said if said == rows else {"folder and mail state differ", *said, *rows}


def bell(stats, key="held_no_files"):
    return sum(w["count"] for w in sp.run_problems(stats)[1] if w["key"] == key)


for who, mail, mode in (("a stranger", stranger, "log"), ("a stranger", stranger, "enforce"), ("a forged From", forged, "enforce")):
    with tempfile.TemporaryDirectory() as d:
        base = Path(d)
        said, lines = heard(base, [(f"f{i}", mail(i)) for i in range(30)], mode, SMALL)
        got, m = without(base), metas(base)
        ok(f"30 large e-mails, {who} ({mode}): the files stop at the share, 7 of them", kept_bytes(base) == 7 * 100 * KB <= SHARE,
           str(kept_bytes(base)))
        ok("…every one has its record, 23 say that their files were not kept and why", len(m) == 30 and len(records(base)) == 30
           and len(got) == 23 and all("no room for them within QUARANTINE_MAX_MB" in m[k]["left_out"] for k in got if k in m), f"{len(m)} {len(got)}")
        ok("…each with its file's name, size and SHA-256 all the same", all(len(x["attachments"]) == 1 and x["attachments"][0]["size"] == 100 * KB
           and len(x["attachments"][0]["sha256"]) == 64 for x in m.values()))
        ok("…and one line in the log, 23 of them say that it is only recorded", len(lines) == 30
           and sum("only recorded" in x for x in lines) == 23, str(len(lines)))
        ok("…the bell counts the 23", bell(said) == 23, str(bell(said)))
        note = signed([*PLAIN, TEXT, b'Content-Disposition: attachment; filename="signed.csv"'], b"a,b\r\n" * (40 * KB), hs=(b"From", b"Subject"))
        said = run(base, [("s1", note)], "enforce", SMALL)
        ok("…a held e-mail that Shadowserver validly signed still gets its files", bell(said) == 0 and records(base)["s1"] == ("other", "quarantined")
           and [p.stat().st_size for p in mail_auth.quarantine_root(base).rglob("signed.csv")] == [200 * KB] and "s1" not in without(base)
           and kept_bytes(base) > SHARE, f"{records(base).get('s1')} {kept_bytes(base)}")
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    hidden = [(f"h{i}", unsigned_with(i, [("meta.json", os.urandom(300 * KB))])) for i in range(9)]
    run(base, hidden, "enforce", SMALL)
    ok("an attachment named like the record counts as any other", len(without(base)) == 7, str(without(base)))
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    run(base, [("big", forged(1, 900 * KB)), ("small", forged(2))], "enforce", SMALL)
    ok("one e-mail larger than the share alone: its record without files, the next one with", without(base) == {"big"}
       and kept_bytes(base) == 100 * KB, f"{without(base)} {kept_bytes(base)}")
    held = {m["key"]: (q, m) for q, m in mail_auth.held(base)}
    ok("…it is not offered for release, and why it is not is its own words", held["big"][1]["gone"] and not held["small"][1]["gone"]
       and T(lambda: mail_auth.gone_why(held["big"][1]), "").startswith("its files were not kept: no room"))
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    low = types.SimpleNamespace(free=1024 * KB * KB + 50 * KB)            # 50 KB over what must stay free
    with mock.patch.object(sp.zip_limits.shutil, "disk_usage", lambda _p: low):
        said = run(base, [("d1", forged(1)), ("d2", forged(2, 10 * KB))], "enforce")
    ok("little free disk: only what leaves ZIP_KEEP_FREE_MB free is kept, the other's record says why", without(base) == {"d1"}
       and "less than 1024 MB of disk would stay free (ZIP_KEEP_FREE_MB)" in metas(base)["d1"]["left_out"] and bell(said) == 1, str(metas(base)))
with tempfile.TemporaryDirectory() as d:
    base, lines, asked = Path(d), [], []
    att, mails = base / "attachments_backup", [("a1", forged(1)), ("a2", forged(2, 10 * KB)), ("a3", forged(3)), ("a4", forged(4))]
    ear = types.SimpleNamespace(level=0, handle=lambda r: lines.append(r.getMessage()))
    with mock.patch.object(sp.zip_limits.shutil, "disk_usage", lambda p: asked.append(Path(p)) or low), \
            mock.patch.object(sp.log, "handlers", [ear]):
        said = run(base, mails, "log")
    there = sorted(p.stat().st_size for p in att.iterdir())
    ok("little free disk, blocking off: an attachment that would not leave ZIP_KEEP_FREE_MB free is not written, not in part either",
       there == [10 * KB], str(there))
    ok("…asked of the disk that holds attachments_backup/", set(asked) == {att}, str(asked))
    errors = sp.run_problems(said)[0]
    ok("…the bell says how many and why", [e["count"] for e in errors] == [3]
       and "3 because the disk is nearly full (ZIP_KEEP_FREE_MB)" in errors[0]["text"], str(errors))
    ok("…the log says why once, not for every one", sum("ZIP_KEEP_FREE_MB" in x for x in lines) == 1, str(lines))
    said = run(base, mails, "log")
    ok("…with room again their e-mails, not the finished one, are read again and every attachment is saved", said["emails"] == 3
       and sorted(p.stat().st_size for p in att.iterdir()) == [10 * KB] + [100 * KB] * 3 and not sp.run_problems(said)[0], str(said))
    ok("…and then they are finished", run(base, mails, "log")["emails"] == 0)
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    run(base, [(f"o{i}", forged(i)) for i in range(20)], "enforce")
    old = {p: p.read_bytes() for p in mail_auth.quarantine_root(base).rglob("*") if p.is_file()}
    said = run(base, [("n1", forged(21))], "enforce", SMALL)
    ok("a folder above the limit already: every old file is still there, the new e-mail has its record alone", len(old) == 40
       and all(p.is_file() and p.read_bytes() == b for p, b in old.items()) and without(base) == {"n1"} and bell(said) == 1, str(without(base)))
    named_ = T(lambda: [sp.zip_limits.Limits.from_env({"QUARANTINE_MAX_MB": v}.get).max_held for v in ("", "0", "-5", "ten", "1.5", "7")])
    ok("an unreadable limit counts as the default, 20480 MB", named_ == [20480 * KB * KB] * 5 + [7 * KB * KB], str(named_))
with tempfile.TemporaryDirectory() as d:
    base = Path(d)
    many = unsigned_with(1, [(f"a{i}.csv", os.urandom(300 * KB)) for i in range(3)])
    with mock.patch.object(sp, "MAIL_FILES_MAX", 2):
        said = run(base, [("u1", many)], "enforce", SMALL)
    q, m = next(iter(mail_auth.held(base)), (None, {}))
    ok("an e-mail that could not be processed: what was read before is kept, its copy has the same limit, never offered for release",
       m.get("key") == "u1" and kept_bytes(base) == 600 * KB and m["unsafe"] == ["held-message.eml"] and without(base) == {"u1"}
       and bell(said) == 1, f"{m} {kept_bytes(base)}")
    T(lambda: mail_auth.ask_again(base, q.name, "an administrator"))
    run(base, [("u1", many)], "log")
    ok("…and it is read again without the copy (mail_auth.py again)", {f"a{i}.csv" for i in range(3)} == set(on_disk(base)), str(sorted(on_disk(base))))

def in_folder(base, key):
    """Everything in one held e-mail's folder, its sub-folders too."""
    q = mail_auth.quarantine_dir(base, key)
    return sorted(p.relative_to(q).as_posix() for p in q.rglob("*"))


big = [("b1.csv", os.urandom(900 * KB)), ("b2.csv", b"a,b\r\n")]
for what, most_files, mail in (("held", 100, forged(1, 900 * KB)), ("not processed, its first attachment is larger than the share", 1, unsigned_with(1, big)),
                               ("not processed, the error comes before its first attachment", 0, unsigned_with(1, big))):
    with tempfile.TemporaryDirectory() as d, mock.patch.object(sp, "MAIL_FILES_MAX", most_files):
        base = Path(d)
        run(base, [("r1", mail)], "enforce", SMALL)
        ok(f"no room, {what}: its record alone in its folder, no file and no empty files/", without(base) == {"r1"}
           and in_folder(base, "r1") == ["meta.json"], f"{without(base)} {in_folder(base, 'r1')}")

print("The words on how to have the files again are true for each kind of mailbox")
ms = sp.mail_sources


def imap(mails):
    """A mailbox read by the real ImapSource from a made-up server; mails: {UID: raw}."""
    def fetch(ids, _what):
        uids = list(mails)
        return "OK", [(b"%s (UID %s BODY[HEADER] {14}" % (i.encode(), uids[int(i) - 1].encode()), b"Subject: x\r\n\r\n") for i in ids.split(",")]

    def by_uid(_cmd, ids, _what):
        return "OK", [(b"1 (UID %s BODY[] {9}" % u.encode(), mails[u]) for u in ids.split(",")]
    src = ms.ImapSource({"IMAP_SERVER": "mail.example.org", "IMAP_USER": "u", "IMAP_PASSWORD": "p"})
    src.uidvalidity = "7"
    src._connect = lambda: setattr(src, "imap", types.SimpleNamespace(
        search=lambda *_a: ("OK", [b" ".join(str(i + 1).encode() for i in range(len(mails)))]), fetch=fetch, uid=by_uid,
        shutdown=lambda: None, logout=lambda: None))
    return src


def graph(mails):
    """The same through the real GraphSource; mails: {id: raw}."""
    with mock.patch.object(ms._Http, "__init__", lambda _self: None):
        src = ms.GraphSource(dict.fromkeys(("MS_TENANT_ID", "MS_CLIENT_ID", "MS_CLIENT_SECRET", "MS_MAILBOX"), "x"))
    src._get = lambda url, _what, params=None, raw=False: types.SimpleNamespace(content=mails[url.split("/")[2]]) if raw else {
        "value": [{"id": i, "internetMessageId": "<one@example.org>"} for i in mails]}
    return src


def gmail(mails):
    """The same through the real GmailSource; mails: {id: raw}."""
    src = ms.GmailSource.__new__(ms.GmailSource)
    src.describe, src._label = (lambda: "made up"), (lambda: "L1")
    src._get = lambda path, _what, **_kw: types.SimpleNamespace(json=lambda: {"messages": [{"id": i} for i in mails]} if path == "/messages"
                                                                else {"raw": base64.urlsafe_b64encode(mails[path.split("/")[2]]).decode()})
    return src


for kind, source, moved in (("IMAP", imap, "2"), ("Microsoft 365", graph, "id2"), ("Gmail", gmail, "1")):
    # moved out and back: another UID (RFC 9051, unique identifier), another id (Graph, without its immutable ids), the same id (Gmail)
    with tempfile.TemporaryDirectory() as d:
        base, mails = Path(d), {"1": forged(1, 900 * KB)}
        name = report(1)[0]

        def read(env=None, **kw):
            return run(base, None, "enforce", env, src=source(mails), **kw)      # noqa: B023

        def files():
            return [p for p in mail_auth.quarantine_root(base).rglob(name)]      # noqa: B023
        read(SMALL)
        why = next(iter(metas(base).values())).get("left_out", "")
        ok(f"{kind}: held without its files; the words name {'one run with --all' if kind == 'Gmail' else 'a move out and back'}",
           not files() and ("--all" in why) == (kind == "Gmail") and ("another folder" in why) == (kind != "Gmail"), why)
        read()
        ok("…with room again, a run alone does not bring them", not files())
        mails[moved] = mails.pop("1")
        if kind == "Gmail":
            read()
            ok("…nor does a move: its id stays, so the words do not say so", not files())
        read(refetch=kind == "Gmail")
        again = [(q, m) for q, m in mail_auth.held(base) if not m["gone"]]
        ok("…done as the words say: held again, now with its files", len(files()) == 1 and len(again) == 1 and not again[0][1].get("left_out"),
           f"{files()} {len(again)}")
        if again:
            mail_auth.request_release(again[0][0], "an administrator")
        read()
        ok("…and an administrator's release saves the report, whole", hashlib.sha256(on_disk(base).get(name, b"")).hexdigest()
           == next(iter(metas(base).values()), again[0][1] if again else {}).get("attachments", [{}])[0].get("sha256"), str(sorted(on_disk(base))))

print("Gmail, one run with --all: the held e-mail has its files, and what was there before is not taken again")
packed = io.BytesIO()
with zipfile.ZipFile(packed, "w") as z:
    z.writestr("2026-11-12-scan_test9-example-geo.csv", '"timestamp","ip"\r\n"2026-11-12 00:00:01","192.0.2.9"\r\n')
with tempfile.TemporaryDirectory() as d:
    base, mails = Path(d), {"h1": forged(1, 900 * KB), "n1": report(9, content=packed.getvalue())[1]}

    def read_and_sort(env=None, refetch=False):
        said = run(base, None, "enforce", env, src=gmail(mails), refetch=refetch)
        sp.unzip_and_sort(settings(base), said)
        return said

    def reports_there():
        """The report files, each with what changes when it is written again."""
        return {p.relative_to(base).as_posix(): (p.stat().st_ino, p.stat().st_mtime_ns) for sub in ("attachments_backup", "sorting_backup")
                for p in (base / sub).rglob("*") if p.suffix in (".zip", ".csv")}
    first = read_and_sort(SMALL)
    before, had = reports_there(), without(base)
    said = read_and_sort(refetch=True)
    ok("the held e-mail went without its files, and has them after the one run", had == {"gmail:h1"} and without(base) == set()
       and kept_bytes(base) == 900 * KB and [m["gone"] for _, m in mail_auth.held(base)] == [False], f"{had} {without(base)} {kept_bytes(base)}")
    ok("…the report taken before is neither saved, unpacked nor sorted again: its zip and its CSV are the same files",
       (first["attachments_saved"], first["csv_sorted"]) == (1, 1) and sorted(Path(p).suffix for p in before) == [".csv", ".zip"]
       and reports_there() == before and [said[k] for k in ("emails", "attachments_saved", "attachments_skipped", "zips_extracted",
                                                             "csv_sorted", "csv_moved")] == [2, 0, 1, 0, 0, 0], f"{before} {reports_there()} {dict(said)}")
    root = mail_auth.quarantine_root(base)
    folders = [p.name for p in root.iterdir() if p.is_dir() and p.name not in ("released", "purged")]
    ok("…the held e-mail is in one folder only, with one record", folders == [mail_auth.quarantine_dir(base, "gmail:h1").name]
       and len(list(root.rglob("meta.json"))) == 1 and sorted(records(base)) == ["gmail:h1", "gmail:n1"], f"{folders} {records(base)}")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
