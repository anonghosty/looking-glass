#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Mail not signed by Shadowserver is quarantined (the user, 2026-11-29: three spam e-mails signed by sender-one.example,
sender-three.example and sender-two.example, rsa-sha1, were counted as Shadowserver e-mails that "did not pass", with the hint "tell
Shadowserver"). Inside the real pull_emails(), with a fake mailbox, keys made here and DNS answered here (nothing leaves
the computer; everything in a temporary folder):
- mail whose DKIM signer is not shadowserver.org (nor a subdomain) is quarantined WHATEVER the blocking setting: no
  report taken from it, its links not fetched, its attachments kept in quarantine/mail_auth/<id>/ and recorded with
  time, sending domain, signer, selector, algorithm and key bits, result and reason, subject, and each attachment's
  name, size and SHA-256; it is not listed for release;
- a weak algorithm (rsa-sha1) or key (under 1024 bits) is recorded for every mail, whoever signed it;
- the hint says "tell Shadowserver" only when Shadowserver signed it;
- the Sender check's week counts only Shadowserver's mail; the rest apart, with each sending domain;
- the quarantine's files are purged after QUARANTINE_KEEP_DAYS (10) days; the record stays;
- shadowserver.org's own mail still passes and is loaded.
Fails on the old code (no quarantine without blocking; no attachment_facts / purge_quarantine / not_ours).
Run: .venv/bin/python tests/test_mail_quarantine.py"""
import base64, contextlib, datetime as dt, hashlib, json, logging, os, shutil, sqlite3, sys, tempfile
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


KEYS = {d: rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for d in ("shadowserver.org", "sender-one.example", "sender-three.example", "sender-two.example")}
DNS = {f"s1._domainkey.{d}": "v=DKIM1; k=rsa; p=" + base64.b64encode(k.public_key().public_bytes(
       serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode() for d, k in KEYS.items()}


class NXDOMAIN(Exception):
    pass


def resolver(name):
    if name not in DNS:
        raise NXDOMAIN()
    return DNS[name].encode()


def mail(n, d, alg="rsa-sha256", payload=None, link=False):
    """An e-mail From and signed by domain d (selector s1), with one attachment (or only a link)."""
    name = f"invoice-{n}.zip"
    head = [f"From: Sender <news@{d}>".encode(), b"To: csirt@example.org", f"Subject: Offer {n}".encode(),
            b"Date: Sun, 29 Nov 2026 08:00:00 +0000", f"Message-ID: <m{n}@{d}>".encode(), b"MIME-Version: 1.0",
            b'Content-Type: multipart/mixed; boundary="BB"']
    parts = [b"--BB", b"Content-Type: text/plain", b"",
             (f"Download: https://dl.shadowserver.org/spam{n}" if link else "See attached.").encode()]
    if payload is not None:
        parts += [b"--BB", b"Content-Type: application/zip", f'Content-Disposition: attachment; filename="{name}"'.encode(),
                  b"Content-Transfer-Encoding: base64", b"", base64.b64encode(payload)]
    body = b"\r\n".join(parts + [b"--BB--", b""])
    h = hashlib.sha1 if alg == "rsa-sha1" else hashlib.sha256  # nosec B324  # a weak signature made on purpose
    bh = base64.b64encode(h(mail_auth._canon_body(body, "simple")).digest()).decode()
    sig = f"DKIM-Signature: v=1; a={alg}; c=relaxed/simple; d={d}; s=s1; h=From:To:Subject:Date:Message-ID; bh={bh}; b="
    data = b"".join(mail_auth._canon_header(next(f for f in head if f.startswith(x + b":")), "relaxed") + b"\r\n"
                    for x in (b"From", b"To", b"Subject", b"Date", b"Message-ID")) + mail_auth._canon_header(sig.encode(), "relaxed")
    b = KEYS[d].sign(data, padding.PKCS1v15(), hashes.SHA1() if alg == "rsa-sha1" else hashes.SHA256())  # nosec B303
    return name, (sig + base64.b64encode(b).decode()).encode() + b"\r\n" + b"\r\n".join(head) + b"\r\n\r\n" + body


class FakeBox:
    def __init__(self, msgs):
        self.msgs = msgs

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


def run(base, msgs, mode):
    """One run's fetch step, as the pipeline runs it (fetch_reports: the quarantine's purge, then the e-mail)."""
    os.environ["MAIL_AUTH"] = mode
    os.environ.pop("REPORT_SOURCE", None)
    sp.mail_sources.make_source = lambda env=None: FakeBox(msgs)
    sp.fetch_reports(settings(base), Counter())


def rb(p):
    """A file's bytes, None when it is not there."""
    try:
        return Path(p).read_bytes()
    except OSError:
        return None


@contextlib.contextmanager
def unremovable(*paths):
    """shutil.rmtree fails for these folders, as for a file that cannot be removed, whoever runs the test (review V2: a
    folder mode does not stop root, so a case built on chmod was skipped as root)."""
    real, stuck = shutil.rmtree, {str(Path(p)) for p in paths}

    def rm(path, *a, **k):
        if str(Path(path)) in stuck:
            raise PermissionError(13, "Permission denied (made up by the test)", str(path))
        return real(path, *a, **k)
    shutil.rmtree = rm
    try:
        yield
    finally:
        shutil.rmtree = real


@contextlib.contextmanager
def mail_auth_logs():
    """The messages mail_auth logs meanwhile."""
    seen = []

    class Grab(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())
    g = Grab()
    logging.getLogger("mail_auth").addHandler(g)
    try:
        yield seen
    finally:
        logging.getLogger("mail_auth").removeHandler(g)


def rows(base):
    con = sqlite3.connect(str(base / ".mail_state.sqlite"))
    con.row_factory = sqlite3.Row
    try:
        return {r["key"]: dict(r) for r in con.execute("SELECT * FROM mail_auth")}
    finally:
        con.close()


P1, P2, P3, P4 = b"PK genuine report", b"PK spam one " * 50, b"PK spam two " * 70, b"PK genuine sha1"
good = mail(1, "shadowserver.org", payload=P1)
spam1 = mail(2, "sender-one.example", payload=P2)
spam2 = mail(3, "sender-two.example", alg="rsa-sha1", payload=P3)
spam3 = mail(4, "sender-three.example", alg="rsa-sha1", link=True)
ss_sha1 = mail(5, "shadowserver.org", alg="rsa-sha1", payload=P4)
MSGS = [("k1", good[1]), ("k2", spam1[1]), ("k3", spam2[1]), ("k4", spam3[1]), ("k5", ss_sha1[1])]
os.environ.pop("QUARANTINE_KEEP_DAYS", None)

print("Blocking off (MAIL_AUTH=log): mail not signed by Shadowserver is quarantined all the same")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-") as d:
    base = Path(d)
    run(base, MSGS, "log")
    att = {p.name for p in (base / "attachments_backup").glob("*")}
    ok("Shadowserver's report is loaded as before", good[0] in att, str(sorted(att)))
    ok("the other domains' attachments are NOT taken as reports", not ({spam1[0], spam2[0]} & att), str(sorted(att)))
    ok("…and a link in such mail is never fetched", not any("spam4" in u for u in fetched_links), str(fetched_links))
    rec = rows(base)
    ok("each is recorded as quarantined", all(rec[k]["action"] == "quarantined" for k in ("k2", "k3", "k4"))
       and rec["k1"]["action"] == "kept", str({k: v["action"] for k, v in rec.items()}))
    r2, r3 = rec["k2"], rec["k3"]
    ok("the record: time, sending domain, signer, selector, algorithm, key bits, result, reason, subject",
       r2["at"] and r2["from_domain"] == "sender-one.example" and r2["signer"] == "sender-one.example" and r2["selector"] == "s1"
       and r2["alg"] == "rsa-sha256" and r2["bits"] == 2048 and r2["result"] == "other" and r2["subject"] == "Offer 2"
       and "not shadowserver.org" in r2["reason"], str(r2))
    a2 = json.loads(r2["attachments"] or "[]")
    ok("…each attachment's name, size and SHA-256", a2 == [{"name": spam1[0], "size": len(P2), "sha256": hashlib.sha256(P2).hexdigest()}], str(a2))
    q2 = mail_auth.quarantine_dir(base, "k2")
    ok("…the attachment is kept in quarantine/mail_auth/<id>/files/", rb(q2 / "files" / spam1[0]) == P2
       and r2["quarantine"] == q2.name and not (q2 / spam1[0]).exists())
    meta = json.loads((q2 / "meta.json").read_text())
    ok("…and its meta.json says the same, marked not Shadowserver's", meta["not_ours"] and meta["attachments"] == a2 and meta["signer"] == "sender-one.example")
    ok("rsa-sha1 is recorded as a weak algorithm, with its key size", r3["alg"] == "rsa-sha1" and r3["bits"] == 2048
       and r3["weak"] == "weak algorithm: rsa-sha1" and r3["result"] == "permerror", str({k: r3[k] for k in ("alg", "bits", "weak", "result", "reason")}))
    ok("…the link-only spam too (no attachments: an empty list)", rec["k4"]["weak"] == "weak algorithm: rsa-sha1" and json.loads(rec["k4"]["attachments"]) == [])
    ok("none of them is listed for release as a held-back report", not mail_auth.held(base), str(mail_auth.held(base)))
    h3 = mail_auth.hint(r3["result"], r3["reason"])
    ok("the hint for the other domain's rsa-sha1 mail never says \"tell Shadowserver\"", "tell shadowserver" not in h3.lower()
       and "quarantined" in h3, h3)
    ok("…also from the signer alone, with an old record's reason (recorded before 2026-11-29)", "tell shadowserver" not in
       mail_auth.hint("permerror", "unsupported algorithm rsa-sha1", "sender-two.example").lower())
    r5 = rec["k5"]
    ok("Shadowserver's own rsa-sha1 mail: recorded weak, NOT quarantined (it is Shadowserver's; blocking is off)",
       r5["weak"] == "weak algorithm: rsa-sha1" and r5["action"] == "kept" and ss_sha1[0] in att, str(r5))
    ok("…and only there the hint says to tell Shadowserver", "tell shadowserver" in mail_auth.hint(r5["result"], r5["reason"], r5["signer"]).lower())
    w = mail_auth.readiness(base / ".mail_state.sqlite")
    ok("the week counts only Shadowserver's mail", w["total"] == 2 and w["passed"] == 1 and w["failed"] == 1, str({k: w[k] for k in ("total", "passed", "failed")}))
    ok("…the others apart, with each sending domain and how many were weak", w["not_ours"]["count"] == 3 and w["not_ours"]["weak"] == 2
       and {x["from_domain"] for x in w["not_ours"]["domains"]} == {"sender-one.example", "sender-two.example", "sender-three.example"}, str(w["not_ours"]))
    ok("…and none of their reasons is among the week's failures", all("not shadowserver.org" not in f["reason"] for f in w["failures"]), str(w["failures"]))
    ok("a key under 1024 bits is weak too; ed25519 and 2048 bits are not", mail_auth.weak("rsa-sha256", 512) == "weak key: 512 bits (under 1024)"
       and mail_auth.weak("ed25519-sha256", 256) == "" and mail_auth.weak("rsa-sha256", 2048) == "")
    ok("a subdomain of shadowserver.org counts as Shadowserver; a look-alike does not",
       mail_auth.is_expected("mail.shadowserver.org") and not mail_auth.is_expected("shadowserver.org.attacker.example")
       and not mail_auth.is_expected("notsender-one.example", "sender-one.example"))

    print("Blocking on (MAIL_AUTH=enforce): the same, and Shadowserver's own mail still passes")
    with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-enf-") as d2:
        b2 = Path(d2)
        run(b2, [("k1", good[1]), ("k2", spam1[1])], "enforce")
        rec2 = rows(b2)
        ok("shadowserver.org passes and is loaded", rec2["k1"]["result"] == "pass" and (b2 / "attachments_backup" / good[0]).exists())
        ok("the other domain's mail quarantined apart, not for release", rec2["k2"]["action"] == "quarantined" and not mail_auth.held(b2))

    print("The quarantine keeps the files 10 days (QUARANTINE_KEEP_DAYS), then purges them; the record stays")
    ok("QUARANTINE_KEEP_DAYS: 10 by default, a number when set, the default for nonsense",
       mail_auth.keep_days({}) == 10 and mail_auth.keep_days({"QUARANTINE_KEEP_DAYS": "3"}) == 3
       and mail_auth.keep_days({"QUARANTINE_KEEP_DAYS": "x"}) == 10 and mail_auth.keep_days({"QUARANTINE_KEEP_DAYS": "0"}) == 10)
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=11)).isoformat(timespec="seconds")
    meta["at"] = old
    (q2 / "meta.json").write_text(json.dumps(meta))
    run(base, MSGS, "log")                                    # the next run: nothing new, the purge runs
    gone = mail_auth.quarantine_root(base) / "purged" / q2.name
    ok("files older than 10 days are purged", not q2.exists() and not (gone / spam1[0]).exists(), str(list(gone.glob("*")) if gone.exists() else "no folder"))
    pm = json.loads((gone / "meta.json").read_text()) if (gone / "meta.json").exists() else {}
    ok("…the record stays: meta.json under purged/, with when", pm.get("key") == "k2" and pm.get("purged_at") and pm.get("attachments") == a2, str(pm)[:200])
    rec = rows(base)
    ok("…and the mail state's row, marked purged, hashes kept", rec["k2"]["purged"] and json.loads(rec["k2"]["attachments"]) == a2, str(rec["k2"]))
    q3 = mail_auth.quarantine_dir(base, "k3")
    ok("a quarantined message younger than 10 days keeps its files", rb(q3 / "files" / spam2[0]) == P3 and not rec["k3"]["purged"])
    con = sqlite3.connect(str(base / ".mail_state.sqlite"))
    con.execute("UPDATE mail_auth SET at = ? WHERE key IN ('k1', 'k2')", ("2020-01-01T00:00:00+00:00",))
    con.commit(); con.close()
    log = mail_auth.Log(base / ".mail_state.sqlite")
    log.forget_older_than(90)
    log.close()
    rec = rows(base)
    ok("old results are forgotten after 90 days, a quarantined message's record is not", "k1" not in rec and "k2" in rec, str(sorted(rec)))

print("The purge runs from the run itself, is marked whatever MAIL_AUTH says, one folder never stops it (review 2026-11-29)")


def make_old(base, keys):
    """Quarantine these keys' messages (blocking off: the spam ones), then age every folder past the keep time."""
    run(base, [m for m in MSGS if m[0] in keys], "log")
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=11)).isoformat(timespec="seconds")
    for k in keys:
        q = mail_auth.quarantine_dir(base, k)
        m = json.loads((q / "meta.json").read_text())
        m["at"] = old
        (q / "meta.json").write_text(json.dumps(m))


with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-off-") as d:
    b3 = Path(d)
    make_old(b3, ["k2", "k3"])
    run(b3, [], "off")                                         # the sender check switched off: the purge still marked
    rec = rows(b3)
    ok("MAIL_AUTH=off: the purged messages are marked purged in the mail state", rec["k2"]["purged"] and rec["k3"]["purged"],
       str({k: v["purged"] for k, v in rec.items()}))
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-api-") as d:
    b4 = Path(d)
    make_old(b4, ["k2"])
    real_pull = sp.report_api.pull
    sp.report_api.pull = lambda *a, **k: (_ for _ in ()).throw(OSError("no API in this test"))
    os.environ["REPORT_SOURCE"] = "api"
    sp.mail_sources.LEARNED = b4 / "secrets" / sp.mail_sources.LEARNED_NAME        # and shared/ beside it: never the pipeline's own
    try:
        sp.fetch_reports(settings(b4), Counter())
    finally:
        sp.report_api.pull = real_pull
        os.environ.pop("REPORT_SOURCE", None)
    ok("REPORT_SOURCE=api (the mailbox never read): the quarantine is purged all the same, and marked",
       (mail_auth.quarantine_root(b4) / "purged" / mail_auth.quarantine_dir(b4, "k2").name).exists() and rows(b4)["k2"]["purged"])
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-fail-") as d:
    b5 = Path(d)
    make_old(b5, ["k2", "k3"])
    sp.mail_sources.make_source = lambda env=None: (_ for _ in ()).throw(OSError("the mailbox cannot be reached"))
    os.environ["MAIL_AUTH"] = "log"
    sp.fetch_reports(settings(b5), Counter())
    ok("the mailbox failing first: the quarantine is purged all the same, and marked",
       rows(b5)["k2"]["purged"] and rows(b5)["k3"]["purged"])
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-one-") as d:
    b6 = Path(d)
    make_old(b6, ["k2", "k3"])
    q2_, q3_ = mail_auth.quarantine_dir(b6, "k2"), mail_auth.quarantine_dir(b6, "k3")
    bad, good_ = (q2_, q3_) if q2_.name < q3_.name else (q3_, q2_)     # the stuck folder is purged first
    with unremovable(bad / "files"):                           # its files cannot be removed: that folder fails
        run(b6, [], "log")
    rec = rows(b6)
    gk, bk = ("k3", "k2") if bad == q2_ else ("k2", "k3")
    ok("one folder that cannot be purged does not stop the others: the next one purged and marked",
       (mail_auth.quarantine_root(b6) / "purged" / good_.name).exists() and rec[gk]["purged"] and not rec[bk]["purged"]
       and bad.exists(), str({k: v["purged"] for k, v in rec.items()}))
    errs = []
    try:
        with unremovable(bad / "files"):
            mail_auth.purge_quarantine(b6, 10, errors=errs)
    except Exception as exc:  # noqa: BLE001  (older code: no errors list, the loop stops)
        print(f"  (raised {type(exc).__name__}: {exc})")
    ok("…the stuck folder is named with why", errs and errs[0][0] == bad.name, str(errs))

print("\"Quarantine it too\" (the user, 2026-11-30): unsigned or forged mail not From shadowserver.org is not a report")
SPAM_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
DNS["s1._domainkey.spam.example"] = "v=DKIM1; k=rsa; p=" + base64.b64encode(SPAM_KEY.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def report_like(n, frm, signs=()):
    """A mail From frm with a CSV named like a report and a download link; signs: [(d=, key)] (none: unsigned)."""
    name = f"2026-11-30-scan_ntp-4242-ex-geo-{n}.csv"
    head = [f"From: Reports <reports@{frm}>".encode(), b"To: csirt@example.org", f"Subject: Report {n}".encode(),
            b"Date: Mon, 30 Nov 2026 08:00:00 +0000", f"Message-ID: <u{n}@{frm}>".encode(), b"MIME-Version: 1.0",
            b'Content-Type: multipart/mixed; boundary="BB"']
    parts = [b"--BB", b"Content-Type: text/plain", b"", f"Download: https://dl.shadowserver.org/u{n}".encode(),
             b"--BB", b"Content-Type: text/csv", f'Content-Disposition: attachment; filename="{name}"'.encode(),
             b"Content-Transfer-Encoding: base64", b"", base64.b64encode(b"timestamp,ip\n2026-11-30 00:00:00,192.0.2.7\n")]
    body = b"\r\n".join(parts + [b"--BB--", b""])
    sigs = b""
    for dom, key in signs:
        bh = base64.b64encode(hashlib.sha256(mail_auth._canon_body(body, "simple")).digest()).decode()
        sig = f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d={dom}; s=s1; h=From:To:Subject:Date:Message-ID; bh={bh}; b="
        data = b"".join(mail_auth._canon_header(next(f for f in head if f.startswith(x + b":")), "relaxed") + b"\r\n"
                        for x in (b"From", b"To", b"Subject", b"Date", b"Message-ID")) + mail_auth._canon_header(sig.encode(), "relaxed")
        sigs += (sig + base64.b64encode(key.sign(data, padding.PKCS1v15(), hashes.SHA256())).decode()).encode() + b"\r\n"
    return name, sigs + b"\r\n".join(head) + b"\r\n\r\n" + body


u_spam = report_like(1, "spam.example")                                                  # unsigned, From spam.example
u_forged = report_like(2, "spam.example", [("shadowserver.org", SPAM_KEY), ("spam.example", SPAM_KEY)])   # forged + valid
u_ss = report_like(3, "shadowserver.org")                                                # unsigned, From shadowserver.org
NEW = [("k1", good[1]), ("u1", u_spam[1]), ("u2", u_forged[1]), ("u3", u_ss[1])]
for mode_ in ("log", "enforce"):
    fetched_links.clear()
    with tempfile.TemporaryDirectory(prefix=f"lg-test-quarantine-a6-{mode_}-") as d:
        b7 = Path(d)
        run(b7, NEW, mode_)
        att = {p.name for p in (b7 / "attachments_backup").glob("*")}
        rec = rows(b7)
        heldk = {m["key"] for _, m in mail_auth.held(b7)}
        ok(f"MAIL_AUTH={mode_}: unsigned mail From spam.example with a report-named CSV is quarantined, no report taken",
           u_spam[0] not in att and rec["u1"]["result"] == "none" and rec["u1"]["action"] == "quarantined"
           and (mail_auth.quarantine_dir(b7, "u1") / "files" / u_spam[0]).exists() and "u1" not in heldk, str(rec.get("u1"))[:300])
        ok(f"MAIL_AUTH={mode_}: …its reason says so", rec["u1"]["reason"].startswith("neither validly signed by shadowserver.org nor sent From it"),
           rec["u1"]["reason"])
        ok(f"MAIL_AUTH={mode_}: a forged d=shadowserver.org signature beside a valid d=spam.example one is quarantined",
           u_forged[0] not in att and rec["u2"]["result"] == "other" and rec["u2"]["action"] == "quarantined" and "u2" not in heldk
           and rec["u2"]["reason"].startswith("signed by spam.example, not shadowserver.org"), str(rec.get("u2"))[:300])
        ok(f"MAIL_AUTH={mode_}: …their links are never fetched", not any("/u1" in u or "/u2" in u for u in fetched_links), str(fetched_links))
        exp3 = ("none", "kept") if mode_ == "log" else ("none", "quarantined")
        ok(f"MAIL_AUTH={mode_}: unsigned mail From shadowserver.org is an ordinary \"none\" (held back only when blocking)",
           (rec["u3"]["result"], rec["u3"]["action"]) == exp3 and ((u_ss[0] in att) == (mode_ == "log"))
           and (("u3" in heldk) == (mode_ == "enforce")), str(rec.get("u3"))[:300])
        ok(f"MAIL_AUTH={mode_}: a valid shadowserver.org pass is loaded", rec["k1"]["result"] == "pass" and good[0] in att)
        w7 = mail_auth.readiness(b7 / ".mail_state.sqlite")
        ok(f"MAIL_AUTH={mode_}: the week counts u1 and u2 apart (not_ours), u3 among the failures",
           w7["not_ours"]["count"] == 2 and w7["failed"] == 1 and w7["passed"] == 1, str(w7["not_ours"]))
        ok(f"MAIL_AUTH={mode_}: …not_ours[\"quarantined\"] counts the quarantined ones", w7["not_ours"].get("quarantined") == 2, str(w7["not_ours"]))
rf = real_checker("shadowserver.org", resolver=resolver)
r_un = rf.check(u_spam[1])
ok("not_from_expected: unsigned From spam.example yes; unsigned From shadowserver.org no; a pass no",
   mail_auth.not_from_expected(r_un) and not mail_auth.not_from_expected(rf.check(u_ss[1]))
   and not mail_auth.not_from_expected(rf.check(good[1])))
ok("…a forged d=shadowserver.org signature counts for nothing: only verified signatures do",
   mail_auth.not_from_expected(rf.check(u_forged[1])) and not mail_auth.valid_expected(rf.check(u_forged[1])))
ok("…the hint for unsigned foreign mail is the not-ours one", "Not sent by Shadowserver" in mail_auth.hint(
   r_un["result"], r_un["reason"], r_un["signer"], signers=r_un["signers"], from_domain=r_un["from_domain"])
   and "neither validly signed by shadowserver.org nor sent From it" in mail_auth.not_ours_hint())

print("not_ours[\"quarantined\"] (review 2026-11-30, C1): records from before this rule (kept) are counted, not as quarantined")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-c1-") as d:
    lg_ = mail_auth.Log(Path(d) / ".mail_state.sqlite")
    rs_ = {"result": "other", "signer": "spam.example", "signers": ["spam.example"], "from_domain": "spam.example",
           "reason": "signed by spam.example, not shadowserver.org"}
    lg_.add("c1", rs_, "Offer", [], "kept")
    lg_.add("c2", rs_, "Offer", [], "quarantined", [], "x")
    lg_.add("c3", dict(rs_, result="none", signer="", signers=[], reason="no DKIM signature"), "Offer", [], "kept")
    lg_.close()
    wc = mail_auth.readiness(Path(d) / ".mail_state.sqlite")
    ok("count 3 (two kept before the rule), quarantined 1", wc["not_ours"]["count"] == 3 and wc["not_ours"].get("quarantined") == 1,
       str(wc["not_ours"]))

print("A release confirmed in the same run is not purged (review 2026-11-30, A1)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-a1-") as d:
    b8 = Path(d)
    run(b8, [("u3", u_ss[1])], "enforce")                     # held back: unsigned, From shadowserver.org
    q8 = mail_auth.quarantine_dir(b8, "u3")
    m8 = json.loads((q8 / "meta.json").read_text())
    m8["at"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=11)).isoformat(timespec="seconds")
    (q8 / "meta.json").write_text(json.dumps(m8))
    mail_auth.request_release(q8, "lg-test-4242-admin")       # what apply_requests does at the start of the run
    run(b8, [("u3", u_ss[1])], "enforce")                     # fetch_reports: the purge, then pull_emails' take_releases
    ok("an old held-back report released this run lands in attachments_backup, recorded released",
       (b8 / "attachments_backup" / u_ss[0]).exists() and rows(b8)["u3"]["action"] == "released"
       and not rows(b8)["u3"]["purged"], str(rows(b8)["u3"])[:300])
    ok("…its folder is the released record, not a purged one", (mail_auth.quarantine_root(b8) / "released" / q8.name).exists()
       and not (mail_auth.quarantine_root(b8) / "purged" / q8.name).exists())
    # the order alone, without the run: purge, then take_releases
    q9 = mail_auth.quarantine_dir(b8, "k9a")
    (q9 / "files").mkdir(parents=True)
    (q9 / "files" / "r9.csv").write_text("timestamp,ip\n")
    (q9 / "meta.json").write_text(json.dumps({"key": "k9a", "at": m8["at"], "files": ["r9.csv"], "links": [], "layout": "files"}))
    mail_auth.request_release(q9, "lg-test-4242-admin")
    # a folder whose release can never be taken (an attachment named RELEASE, older layout) is still purged
    q10 = mail_auth.quarantine_dir(b8, "k10a")
    q10.mkdir(parents=True)
    (q10 / "RELEASE").write_text('{"by": "mail"}')
    (q10 / "meta.json").write_text(json.dumps({"key": "k10a", "at": m8["at"], "files": ["RELEASE"], "links": []}))
    pg = mail_auth.purge_quarantine(b8, 10)
    got = mail_auth.take_releases(b8, b8 / "attachments_backup")
    ok("purge then take_releases: the released file is in attachments_backup", (b8 / "attachments_backup" / "r9.csv").exists()
       and [k for k, *_ in got] == ["k9a"] and "k9a" not in [k for k, _ in pg], f"{pg} {got}")
    ok("…an unreleasable folder with RELEASE is purged as before", "k10a" in [k for k, _ in pg], str(pg))

print("A file that cannot be removed is an error, never ignored (review 2026-11-30, A4)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-a4-") as d:
    b9 = Path(d)
    make_old(b9, ["k2"])
    q11 = mail_auth.quarantine_dir(b9, "k2")
    errs = []
    with unremovable(q11 / "files"):                           # its files cannot be removed
        pg = mail_auth.purge_quarantine(b9, 10, errors=errs)
        run(b9, [], "log")                                     # the run's purge: nothing marked
    ok("the folder is not purged: an error is reported, it stays in place", not pg and errs and errs[0][0] == q11.name
       and q11.exists() and not (mail_auth.quarantine_root(b9) / "purged" / q11.name).exists(), f"{pg} {errs}")
    ok("…not marked purged in the mail state, and its meta has no purged_at", not rows(b9)["k2"]["purged"]
       and (q11 / "meta.json").exists() and "purged_at" not in json.loads((q11 / "meta.json").read_text()))
    run(b9, [], "log")                                         # the next run: removable now, purged
    ok("…the next run purges it", rows(b9)["k2"]["purged"] and (mail_auth.quarantine_root(b9) / "purged" / q11.name).exists())

OLD_AT = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=11)).isoformat(timespec="seconds")


def held_old(base, key, released_days_ago=None):
    """A held-back report (files/ layout) quarantined 11 days ago; released_days_ago: its RELEASE written that long ago."""
    q = mail_auth.quarantine_dir(base, key)
    (q / "files").mkdir(parents=True)
    (q / "files" / f"{key}.csv").write_text("timestamp,ip\n")
    (q / "meta.json").write_text(json.dumps({"key": key, "at": OLD_AT, "files": [f"{key}.csv"], "links": [], "layout": "files"}))
    if released_days_ago is not None:
        mail_auth.request_release(q, "lg-test-4242-admin")
        t = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=released_days_ago)).timestamp()
        os.utime(q / mail_auth.RELEASE_FILE, (t, t))
    return q


def no_purging(base):
    """No RELEASE.purging (the purge's rename of RELEASE) is left anywhere under base (review U2)."""
    return not [str(p) for p in Path(base).rglob(mail_auth.RELEASE_FILE + ".purging")]


print("A release never taken does not keep the files for ever (review 2026-11-30, X1)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-x1-") as d:
    bx = Path(d)
    q_old, q_new = held_old(bx, "x1old", released_days_ago=11), held_old(bx, "x1new", released_days_ago=0)
    with mail_auth_logs() as seen:
        pg = mail_auth.purge_quarantine(bx, 10)
    pd = mail_auth.quarantine_root(bx) / "purged"
    ok("…its purge is logged, never without trace: the release asked 11 days ago was never taken (review V5)",
       any(q_old.name in m and "asked 11 days ago" in m and "never taken" in m and "mail server still holds" in m for m in seen)
       and not any(q_new.name in m for m in seen), str(seen))
    ok("an old folder whose RELEASE was written longer ago than the keep time is purged", "x1old" in [k for k, _ in pg]
       and (pd / q_old.name / "meta.json").exists() and not (pd / q_old.name / "files").exists(), str(pg))
    ok("…one whose RELEASE was written just now is kept for take_releases", "x1new" not in [k for k, _ in pg]
       and (q_new / "files" / "x1new.csv").exists() and (q_new / mail_auth.RELEASE_FILE).exists(), str(pg))
    ok("…no RELEASE.purging is left (review U2)", no_purging(bx), str(list(bx.rglob("*.purging"))))

print("An older purged record that cannot be replaced is an error (review 2026-11-30, X2)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-x2-") as d:
    bx = Path(d)
    q = held_old(bx, "x2")
    prev = mail_auth.quarantine_root(bx) / "purged" / q.name    # the record of an earlier time it was quarantined
    (prev / "files").mkdir(parents=True)
    (prev / "files" / "old.csv").write_text("x")
    (prev / "meta.json").write_text(json.dumps({"key": "x2", "at": "2026-01-01T00:00:00+00:00", "purged_at": "earlier"}))
    errs = []
    with unremovable(prev):                                    # the old record cannot be removed (any user, root too)
        pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    ok("the error is reported, the folder is not marked purged, nothing is moved inside the old record",
       not pg and errs and errs[0][0] == q.name and q.exists() and not (prev / q.name).exists()
       and "purged_at" not in json.loads((q / "meta.json").read_text()), f"{pg} {errs}")
    pg = mail_auth.purge_quarantine(bx, 10)
    pm = json.loads((prev / "meta.json").read_text()) if (prev / "meta.json").exists() else {}
    ok("…the next run, removable now, replaces the old record properly", [k for k, _ in pg] == ["x2"] and not q.exists()
       and pm.get("at") == OLD_AT and pm.get("purged_at") != "earlier" and not (prev / "files").exists()
       and not (prev / q.name).exists(), f"{pg} {pm}")

print("A release asked while the folder is purged (review 2026-11-30, X4)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-x4-") as d:
    bx = Path(d)
    q = held_old(bx, "x4")
    real_rel = mail_auth.releasable

    def rel_then_asked(qdir, meta):                            # `mail_auth.py release` right after the purge's check
        r = real_rel(qdir, meta)
        mail_auth.request_release(qdir, "lg-test-4242-admin")
        return r
    mail_auth.releasable = rel_then_asked
    errs = []
    try:
        pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    finally:
        mail_auth.releasable = real_rel
    ok("the purge sees the new release: not marked purged, an error named, the folder and its RELEASE stay",
       not pg and errs and errs[0][0] == q.name and q.exists() and (q / mail_auth.RELEASE_FILE).exists()
       and not (mail_auth.quarantine_root(bx) / "purged" / q.name).exists(), f"{pg} {errs}")
    ok("…nothing was removed: its file is still in files/ (review V1)", (q / "files" / "x4.csv").exists(),
       str(sorted(p.name for p in q.rglob("*"))))
    pg = mail_auth.purge_quarantine(bx, 10)
    (bx / "attachments_backup").mkdir(exist_ok=True)
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    ok("…the next run leaves it to take_releases, which takes it, its file moved", not pg and [k for k, *_ in got] == ["x4"]
       and [f for _, _, f, _ in got] == [["x4.csv"]] and (bx / "attachments_backup" / "x4.csv").exists(), f"{pg} {got}")
    # review V1: a release that appears once its files are being removed: the purge is finished, logged too late, and
    # take_releases never reports it released with 0 files
    q = held_old(bx, "x4m")
    real_rm = shutil.rmtree

    def rm_then_asked(path, *a, **k):
        r = real_rm(path, *a, **k)
        if Path(path) == q / "files":
            mail_auth.request_release(q, "lg-test-4242-admin")
        return r
    shutil.rmtree, errs = rm_then_asked, []
    try:
        with mail_auth_logs() as seen:
            pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    finally:
        shutil.rmtree = real_rm
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    ok("…one asked mid-purge, after its files went: purged, logged too late, never released with 0 files",
       "x4m" in [k for k, _ in pg] and any("too late" in m and q.name in m for m in seen) and not q.exists()
       and (mail_auth.quarantine_root(bx) / "purged" / q.name / "meta.json").exists()
       and "x4m" not in [k for k, *_ in got], f"{pg} {errs} {got} {seen}")
    # review V1: take_releases never reports a folder released when none of its files is left
    q = held_old(bx, "x4e", released_days_ago=0)
    (q / "files" / "x4e.csv").unlink()
    with mail_auth_logs() as seen:
        got = mail_auth.take_releases(bx, bx / "attachments_backup")
    ok("…a held folder with RELEASE and none of its files is not released: logged, it stays",
       "x4e" not in [k for k, *_ in got] and q.exists() and not (mail_auth.quarantine_root(bx) / "released" / q.name).exists()
       and any(q.name in m and "not released" in m for m in seen), f"{got} {seen}")
    shutil.rmtree(q)                                           # (review U1: it would be purged with the next case's)
    # a release that arrives as the folder moves: purged all the same, and logged as too late
    import logging
    q = held_old(bx, "x4b")
    seen = []

    class Grab(logging.Handler):
        def emit(self, record):
            seen.append(record.getMessage())
    import shutil
    real_move, grab = shutil.move, Grab()

    def move_late(src, dst, *a, **k):
        if Path(src).name == q.name:
            mail_auth.request_release(Path(src), "lg-test-4242-admin")
        return real_move(src, dst, *a, **k)
    shutil.move = move_late
    logging.getLogger("mail_auth").addHandler(grab)
    try:
        pg = mail_auth.purge_quarantine(bx, 10)
    finally:
        shutil.move = real_move
        logging.getLogger("mail_auth").removeHandler(grab)
    ok("…one that arrives as it moves: purged, and logged as too late", [k for k, _ in pg] == ["x4b"]
       and any("too late" in m and q.name in m for m in seen), f"{pg} {seen}")
    ok("…in none of these cases is a RELEASE.purging left (review U2)", no_purging(bx), str(list(bx.rglob("*.purging"))))

print("A new release over a stale one is never deleted silently (review V4)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-v4-") as d:
    bx = Path(d)
    q = held_old(bx, "v4", released_days_ago=11)               # its release, asked 11 days ago, never taken
    real_since = mail_auth._release_since

    def since_then_asked(qdir, cut):                           # `mail_auth.py release` again right after the check
        r = real_since(qdir, cut)
        mail_auth.request_release(qdir, "lg-test-4242-admin")
        return r
    mail_auth._release_since, errs = since_then_asked, []
    try:
        pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    finally:
        mail_auth._release_since = real_since
    rel_ = q / mail_auth.RELEASE_FILE
    ok("the new release stays, nothing is removed, an error is named, not purged",
       not pg and errs and errs[0][0] == q.name and rel_.exists() and (q / "files" / "v4.csv").exists()
       and real_since(q, dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)), f"{pg} {errs}")
    (bx / "attachments_backup").mkdir()
    pg = mail_auth.purge_quarantine(bx, 10)
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    ok("…the next run leaves it to take_releases, which takes it", not pg and [k for k, *_ in got] == ["v4"]
       and (bx / "attachments_backup" / "v4.csv").exists(), f"{pg} {got}")
    ok("…no RELEASE.purging is left (review U2)", no_purging(bx), str(list(bx.rglob("*.purging"))))

print("A new release written after the re-read, before the rename: put back, never deleted (review U2)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-u2-") as d:
    bx = Path(d)
    q = held_old(bx, "u2", released_days_ago=11)               # its release, asked 11 days ago, never taken
    rel_ = q / mail_auth.RELEASE_FILE
    t11 = rel_.stat().st_mtime
    rel_.write_text(json.dumps({"by": "lg-test-4242-old", "at": OLD_AT}))
    os.utime(rel_, (t11, t11))
    real_stamp, calls = mail_auth._stamp, []

    def stamp_then_asked(p):                                   # the re-read sees the old RELEASE; the new one lands
        r = real_stamp(p)                                      # right after it, before the rename
        calls.append(Path(p).name)
        if len(calls) == 2:
            mail_auth.request_release(q, "lg-test-4242-admin")
        return r
    mail_auth._stamp, errs = stamp_then_asked, []
    try:
        pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    finally:
        mail_auth._stamp = real_stamp
    try:
        rj = json.loads(rel_.read_text())
    except (OSError, ValueError):
        rj = {}
    ok("the rename's compare sees it: an error named, not purged, RELEASE back with the new \"at\"",
       not pg and errs and errs[0][0] == q.name and "release was asked" in errs[0][1] and calls[2:3] == ["RELEASE.purging"]
       and rj.get("by") == "lg-test-4242-admin" and rj.get("at") != OLD_AT, f"{pg} {errs} {calls} {rj}")
    ok("…no RELEASE.purging is left, files/u2.csv is still there", no_purging(bx) and (q / "files" / "u2.csv").exists(),
       str(sorted(p.name for p in q.rglob("*"))))
    (bx / "attachments_backup").mkdir()
    pg = mail_auth.purge_quarantine(bx, 10)
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    ok("…the next run's take_releases takes it", not pg and [k for k, *_ in got] == ["u2"]
       and (bx / "attachments_backup" / "u2.csv").exists() and no_purging(bx), f"{pg} {got}")

print("A stale release dropped by a purge that then fails is logged in that run (review U3)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-u3-") as d:
    bx = Path(d)
    q = held_old(bx, "u3", released_days_ago=11)
    errs = []
    with unremovable(q / "files"), mail_auth_logs() as seen:   # the purge fails after the stale RELEASE went
        pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    # FAILS on the old code: the warning came only after a purge that succeeded; the next run has no RELEASE to log
    ok("the purge fails (an error, not purged), and the release never taken is logged in this run",
       not pg and errs and errs[0][0] == q.name and not (q / mail_auth.RELEASE_FILE).exists()
       and any(q.name in m and "asked 11 days ago" in m and "never taken" in m for m in seen), f"{pg} {errs} {seen}")
    pg = mail_auth.purge_quarantine(bx, 10)
    ok("…the next run purges it", [k for k, _ in pg] == ["u3"] and no_purging(bx), str(pg))

print("RELEASE.purging is a reserved name (review U4)")
ok("RELEASE.purging in any case is unsafe", mail_auth.unsafe_names(["RELEASE.purging", "release.PURGING", "r.csv"])
   == ["RELEASE.purging", "release.PURGING"], str(mail_auth.unsafe_names(["RELEASE.purging", "release.PURGING", "r.csv"])))
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-u4-") as d:
    bx = Path(d)
    q = mail_auth.quarantine_dir(bx, "u4")                     # the older layout: attachments beside meta.json
    q.mkdir(parents=True)
    (q / "RELEASE.purging").write_text("an attachment of that name")
    (q / "u4.csv").write_text("timestamp,ip\n")
    (q / "meta.json").write_text(json.dumps({"key": "u4", "at": OLD_AT, "files": ["RELEASE.purging", "u4.csv"], "links": []}))
    mail_auth.request_release(q, "lg-test-4242-admin")
    hm = {qq.name: m for qq, m in mail_auth.held(bx)}
    refused = []
    (bx / "attachments_backup").mkdir()
    got = mail_auth.take_releases(bx, bx / "attachments_backup", refused)
    ok("an older folder with an attachment named RELEASE.purging: unsafe, never released",
       hm.get(q.name, {}).get("unsafe") == ["RELEASE.purging"] and not got and refused and refused[0][0] == q.name
       and not (bx / "attachments_backup" / "u4.csv").exists() and not mail_auth.releasable(q, hm.get(q.name, {})),
       f"{hm.get(q.name, {}).get('unsafe')} {got} {refused}")

print("A held folder none of whose files is left is never offered, and is purged (review U1)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-u1-") as d:
    bx = Path(d)
    q = held_old(bx, "u1", released_days_ago=0)                # a release asked just now; its files went (a purge
    (q / "files" / "u1.csv").unlink()                          # that failed halfway)
    qc = held_old(bx, "u1c")                                   # the same, no release asked yet
    (qc / "files" / "u1c.csv").unlink()
    qk = held_old(bx, "u1k")                                   # an ordinary one, its file there
    hm = {qq.name: m for qq, m in mail_auth.held(bx)}
    ok("held() says \"gone\" for the folders with none of their files left, not for the others",
       hm.get(q.name, {}).get("gone") is True and hm.get(qc.name, {}).get("gone") is True
       and hm.get(qk.name, {}).get("gone") is False, str({k: m.get("gone") for k, m in hm.items()}))
    ok("…releasable() is False for it, though its RELEASE was written just now", not mail_auth.releasable(q, hm.get(q.name, {})))
    import io  # noqa: E401
    _out, _dd = io.StringIO(), os.environ.get("DATA_DIR")
    os.environ["DATA_DIR"] = str(bx)
    try:
        with contextlib.redirect_stdout(_out):
            rc_cli = mail_auth.main(["mail_auth.py", "release", qc.name])
    finally:
        os.environ.pop("DATA_DIR", None)
        if _dd is not None:
            os.environ["DATA_DIR"] = _dd
    ok("…`mail_auth.py release` refuses it with the reason, no RELEASE written",
       rc_cli == 1 and "none of its files is in quarantine" in _out.getvalue()
       and "released at the next pipeline run" not in _out.getvalue() and not (qc / mail_auth.RELEASE_FILE).exists(),
       _out.getvalue().strip())
    pg = mail_auth.purge_quarantine(bx, 10)
    pd = mail_auth.quarantine_root(bx) / "purged"
    ok("…the purge finishes it at once (never kept for its fresh release), with the others",
       "u1" in [k for k, _ in pg] and not q.exists() and (pd / q.name / "meta.json").exists() and no_purging(bx), str(pg))

print("A name too long for the file system never stops held(), releasable() or the purge (review T1, Python 3.12)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-t1-") as d:
    bx = Path(d)
    long_name = "x" * 300 + ".csv"                             # its save failed (ENAMETOOLONG); the meta still names it
    qt = held_old(bx, "t1", released_days_ago=11)
    (qt / "files" / "t1.csv").unlink()
    m = json.loads((qt / "meta.json").read_text())
    m["files"] = [long_name]
    (qt / "meta.json").write_text(json.dumps(m))
    qo = held_old(bx, "t1o")                                   # another old one, purged as usual
    real_exists = Path.exists

    def exists_312(self, *a, **k):                             # Python 3.12's Path.exists: ENAMETOOLONG raises
        if len(self.name) > 255:
            raise OSError(36, "File name too long (made up by the test, as Python 3.12 raises)", str(self))
        return real_exists(self, *a, **k)
    Path.exists = exists_312
    try:
        try:
            hm = {qq.name: mm for qq, mm in mail_auth.held(bx)}
            rl = mail_auth.releasable(qt, hm.get(qt.name, {}))
            pg = mail_auth.purge_quarantine(bx, 10)
            crash = ""
        except OSError as e:
            hm, rl, pg, crash = {}, None, [], repr(e)
    finally:
        Path.exists = real_exists
    # FAILS on the old code: files_gone used Path.exists, which raised here and stopped held() and the whole purge
    ok("held() lists it as gone, releasable() is False, the purge goes on and purges both",
       not crash and hm.get(qt.name, {}).get("gone") is True and rl is False
       and sorted(k for k, _ in pg) == ["t1", "t1o"], crash or f"{hm.get(qt.name, {}).get('gone')} {rl} {pg}")

print("A release that could never be taken is not dropped without trace either (review T2)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-t2-") as d:
    bx = Path(d)
    q = held_old(bx, "t2", released_days_ago=0)                # a fresh release; its files are gone
    (q / "files" / "t2.csv").unlink()
    with mail_auth_logs() as seen:
        pg = mail_auth.purge_quarantine(bx, 10)
    # FAILS on the old code: only a releasable folder's dropped release was logged
    ok("purged, and the log says its release could not be released and why",
       [k for k, _ in pg] == ["t2"] and any(q.name in s and "could not be released" in s and mail_auth.GONE_WHY in s
                                             for s in seen), f"{pg} {seen}")

print("A third release written between the rename and the compare leaves no RELEASE.purging (review T3)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-t3-") as d:
    bx = Path(d)
    q = held_old(bx, "t3", released_days_ago=11)
    real_stamp, calls = mail_auth._stamp, []

    def stamp_race(p):                                         # the 3rd look is at RELEASE.purging: a newer release
        calls.append(Path(p).name)                             # lands at RELEASE first, and RELEASE.purging changes
        if len(calls) == 3:
            mail_auth.request_release(q, "lg-test-4242-admin")
            (q / (mail_auth.RELEASE_FILE + ".purging")).write_text(json.dumps({"by": "lg-test-4242-other", "at": "x"}))
        return real_stamp(p)
    mail_auth._stamp, errs = stamp_race, []
    try:
        pg = mail_auth.purge_quarantine(bx, 10, errors=errs)
    finally:
        mail_auth._stamp = real_stamp
    # FAILS on the old code: the changed RELEASE.purging stayed beside the newer RELEASE
    ok("not purged, an error named, the newest RELEASE stays, no RELEASE.purging is left, its file is there",
       not pg and errs and calls[2:3] == ["RELEASE.purging"] and (q / mail_auth.RELEASE_FILE).exists()
       and no_purging(bx) and (q / "files" / "t3.csv").exists(), f"{pg} {errs} {calls} {sorted(p.name for p in q.rglob('*'))}")

print("A release with one file saved and one name too long never stops take_releases (review S1, Python 3.12)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-s1-") as d:
    bx = Path(d)
    q = held_old(bx, "s1", released_days_ago=0)                # s1.csv saved; a second name whose save failed
    m = json.loads((q / "meta.json").read_text())
    m["files"] = ["s1.csv", "y" * 300 + ".csv"]
    (q / "meta.json").write_text(json.dumps(m))
    q2 = held_old(bx, "s1b", released_days_ago=0)              # another release in the same run
    (bx / "attachments_backup").mkdir()
    real_exists = Path.exists

    def exists_312(self, *a, **k):                             # Python 3.12's Path.exists: ENAMETOOLONG raises
        if len(self.name) > 255:
            raise OSError(36, "File name too long (made up by the test, as Python 3.12 raises)", str(self))
        return real_exists(self, *a, **k)
    Path.exists = exists_312
    try:
        try:
            got, crash = mail_auth.take_releases(bx, bx / "attachments_backup"), ""
        except OSError as e:
            got, crash = [], repr(e)
    finally:
        Path.exists = real_exists
    # FAILS on the old code: take_releases raised on the long name; every release of the run stopped
    ok("both released, the saved file moved and reported, the missing one skipped",
       not crash and sorted(k for k, *_ in got) == ["s1", "s1b"]
       and dict((k, f) for k, _l, f, _b in got).get("s1") == ["s1.csv"] and (bx / "attachments_backup" / "s1.csv").exists(),
       crash or str(got))

print("A link to nothing counts as no file: never released with 0 files (review S2)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-s2-") as d:
    bx = Path(d)
    q = held_old(bx, "s2", released_days_ago=0)
    (q / "files" / "s2.csv").unlink()
    os.symlink(str(bx / "nothing-here"), str(q / "files" / "s2.csv"))
    hm = {qq.name: mm for qq, mm in mail_auth.held(bx)}
    (bx / "attachments_backup").mkdir()
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    # FAILS on the old code: lexists counted the link, so the folder was "released" with 0 files
    ok("held() says gone, nothing is released", hm.get(q.name, {}).get("gone") is True and not got and q.exists(),
       f"{hm.get(q.name, {}).get('gone')} {got}")

print("A dropped release is logged with its reason, never for mail that is not Shadowserver's (review S3)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-s3-") as d:
    bx = Path(d)
    qn = held_old(bx, "s3n", released_days_ago=11)             # not Shadowserver's mail, with an old RELEASE
    mn = json.loads((qn / "meta.json").read_text()); mn["not_ours"] = True
    (qn / "meta.json").write_text(json.dumps(mn))
    qu = mail_auth.quarantine_dir(bx, "s3u")                   # the older layout, an attachment named meta.json
    qu.mkdir(parents=True)
    (qu / "s3u.csv").write_text("timestamp,ip\n")
    (qu / "meta.json").write_text(json.dumps({"key": "s3u", "at": OLD_AT, "files": ["meta.json", "s3u.csv"], "links": []}))
    mail_auth.request_release(qu, "lg-test-4242-admin")
    with mail_auth_logs() as seen:
        pg = mail_auth.purge_quarantine(bx, 10)
    ok("both purged; the unsafe one is logged with its reason, the not-ours one not at all",
       sorted(k for k, _ in pg) == ["s3n", "s3u"]
       and any(qu.name in s and mail_auth.UNSAFE_WHY in s and "could not be released" in s for s in seen)
       and not any(qn.name in s for s in seen), f"{pg} {seen}")

print("A meta.json that is not an object never stops held() or the purge (review S5)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-s5-") as d:
    bx = Path(d)
    qd = mail_auth.quarantine_dir(bx, "s5bad")
    qd.mkdir(parents=True)
    (qd / "meta.json").write_text("[]")                         # damaged, or written by hand
    qo = held_old(bx, "s5ok")
    try:
        hm, pg, crash = {qq.name for qq, _ in mail_auth.held(bx)}, mail_auth.purge_quarantine(bx, 10), ""
    except (AttributeError, TypeError) as e:
        hm, pg, crash = set(), [], repr(e)
    # FAILS on the old code: held() and the purge stopped on it (AttributeError)
    ok("skipped: held() lists the good one, the purge purges it, the damaged folder stays",
       not crash and hm == {qo.name} and [k for k, _ in pg] == ["s5ok"] and qd.exists(), crash or f"{hm} {pg}")

print("A record damaged by hand (no key, links not a list) never loses the run's other releases (review R1)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-r1-") as d:
    bx = Path(d)
    qa = held_old(bx, "r1a", released_days_ago=0)              # no "key"
    ma = json.loads((qa / "meta.json").read_text()); ma.pop("key")
    (qa / "meta.json").write_text(json.dumps(ma))
    qb = held_old(bx, "r1b", released_days_ago=0)              # "links": 1
    mb = json.loads((qb / "meta.json").read_text()); mb["links"] = 1
    (qb / "meta.json").write_text(json.dumps(mb))
    qg = held_old(bx, "r1g", released_days_ago=0)              # a good release in the same run
    (bx / "attachments_backup").mkdir()
    try:
        got, crash = mail_auth.take_releases(bx, bx / "attachments_backup"), ""
    except (KeyError, TypeError) as e:
        got, crash = [], repr(e)
    # FAILS on the old code: KeyError/TypeError after the damaged folder's file had moved; every release of the run lost
    ok("the good one released and reported; the damaged ones stay, their files not moved",
       not crash and [k for k, *_ in got] == ["r1g"] and qa.exists() and qb.exists()
       and (qa / "files" / "r1a.csv").exists() and (qb / "files" / "r1b.csv").exists()
       and not (bx / "attachments_backup" / "r1a.csv").exists(), crash or str(got))
    qc = held_old(bx, "r1c", released_days_ago=0)              # links with an item that is not a string (review Q3)
    mc = json.loads((qc / "meta.json").read_text()); mc["links"] = [1, {"a": 1}]
    (qc / "meta.json").write_text(json.dumps(mc))
    names_held = {qq.name for qq, _ in mail_auth.held(bx)}
    # FAILS on the old code: held() listed them, so Settings and the CLI accepted a release and said "released"
    ok("held() never lists a damaged record (nothing offers, accepts or reports its release); releasable() is False",
       not ({qa.name, qb.name, qc.name} & names_held)
       and not any(mail_auth.releasable(x, json.loads((x / "meta.json").read_text())) for x in (qa, qb, qc)),
       str(names_held))
    for x in (qa, qb, qc):                                    # their RELEASE old, the folders old: the purge finishes them
        t = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=11)).timestamp()
        os.utime(x / mail_auth.RELEASE_FILE, (t, t))
    pg = mail_auth.purge_quarantine(bx, 10)
    ok("…the purge finishes the damaged ones", {"r1a", "r1b", "r1c"} <= {k for k, _ in pg} or
       not any(x.exists() for x in (qa, qb, qc)), str(pg))

print("A damaged record's key that is not a string never stops the run's purges being marked (review P1)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-p1-") as d:
    bx = Path(d)
    qbad = held_old(bx, "p1bad", released_days_ago=11)         # its key replaced by a list (damaged, by hand), with a
    mbad = json.loads((qbad / "meta.json").read_text()); mbad["key"] = [1]   # release asked: its drop is logged (P2)
    (qbad / "meta.json").write_text(json.dumps(mbad))
    qsur = held_old(bx, "p1sur")                               # a key with a lone surrogate (a str sqlite cannot bind)
    msur = json.loads((qsur / "meta.json").read_text()); msur["key"] = "\ud800"
    (qsur / "meta.json").write_text(json.dumps(msur))          # json escapes it as \ud800; json.loads gives it back
    qok = held_old(bx, "p1ok")                                 # a genuine old one, purged in the same run
    lgp = mail_auth.Log(bx / ".mail_state.sqlite")
    lgp.db.execute("INSERT OR REPLACE INTO mail_auth (key, at) VALUES (?, ?)", ("p1ok", OLD_AT))
    lgp.db.commit()
    with mail_auth_logs() as seen:
        pg = mail_auth.purge_quarantine(bx, 10)
    try:
        lgp.mark_purged([k for k, _ in pg if k], "2026-11-30T00:00:00+00:00")
        marked = lgp.db.execute("SELECT purged FROM mail_auth WHERE key = 'p1ok'").fetchone()[0]
        crash = ""
    except Exception as e:  # noqa: BLE001 - the test reports any failure of the batch
        marked, crash = None, repr(e)
    # FAILS on the old code: the list key came back and sqlite refused the whole batch, so p1ok was never marked
    ok("all three purged; only the good key comes back; the genuine purge is marked",
       not crash and sorted(k for k, _ in pg if k) == ["p1ok"] and len(pg) == 3 and marked, crash or f"{pg} {marked}")
    # FAILS on the old code: the surrogate key was a "good" str, came back, and sqlite refused the whole batch
    ok("…a key with a lone surrogate counts as damaged (never listed for release, never sent to sqlite) (review O1)",
       mail_auth.damaged(msur) and not mail_auth.good_key("\ud800") and mail_auth.good_key("p1ok"))
    ok("…the damaged record's dropped release is logged as such (review P2)",
       any(qbad.name in s and "its record is damaged" in s for s in seen), str(seen))

print("A folder planted under an attachment's name is not a saved file (review Q2)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-q2-") as d:
    bx = Path(d)
    q = held_old(bx, "q2", released_days_ago=0)
    (q / "files" / "q2.csv").unlink()
    (q / "files" / "q2.csv").mkdir()
    (q / "files" / "q2.csv" / "inside.txt").write_text("x\n")
    hm = {qq.name: mm for qq, mm in mail_auth.held(bx)}
    (bx / "attachments_backup").mkdir()
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    # FAILS on the old code: the folder counted as saved and was moved into the attachments
    ok("held() says gone, nothing released, nothing moved", hm.get(q.name, {}).get("gone") is True and not got
       and not any((bx / "attachments_backup").iterdir()), f"{hm.get(q.name, {}).get('gone')} {got}")

print("A link to nothing already at the destination is never overwritten (review Q4)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-q4-") as d:
    bx = Path(d)
    q = held_old(bx, "q4", released_days_ago=0)
    (bx / "attachments_backup").mkdir()
    os.symlink(str(bx / "nothing-here"), str(bx / "attachments_backup" / "q4.csv"))
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    dst = bx / "attachments_backup" / "q4.csv"
    ok("the link at the destination stays as it was, the file is not moved over it",
       os.path.islink(dst) and not os.path.exists(dst) and dict((k, f) for k, _l, f, _b in got).get("q4") == [],
       f"{got} link={os.path.islink(dst)}")

print("A link planted in files/ is never a saved file: never released (review R3)")
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-r3-") as d:
    bx = Path(d)
    outside = bx / "outside-secret.txt"                         # a file outside the quarantine
    outside.write_text("not an attachment\n")
    q = held_old(bx, "r3", released_days_ago=0)
    (q / "files" / "r3.csv").unlink()
    os.symlink(str(outside), str(q / "files" / "r3.csv"))
    hm = {qq.name: mm for qq, mm in mail_auth.held(bx)}
    (bx / "attachments_backup").mkdir()
    got = mail_auth.take_releases(bx, bx / "attachments_backup")
    # FAILS on the old code: the link counted as a saved file and was moved into the attachments, so the pipeline
    # would read the file it points to
    ok("held() says gone, nothing released, nothing in attachments_backup",
       hm.get(q.name, {}).get("gone") is True and not got and not any((bx / "attachments_backup").iterdir()),
       f"{hm.get(q.name, {}).get('gone')} {got} {list((bx / 'attachments_backup').iterdir())}")

print("The record itself: for good, or until QUARANTINE_RECORD_DAYS after its last time")
ok("QUARANTINE_RECORD_DAYS: 0, for good, when unset, no number or out of 90 to 3650; else as set",
   [mail_auth.record_days({"QUARANTINE_RECORD_DAYS": v}) for v in ("", "0", "x", "-5", "89", "3651", "90", " 400 ", "3650")]
   == [0, 0, 0, 0, 0, 0, 90, 400, 3650] and mail_auth.record_days({}) == 0)


def ago(days):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")


def record(base, key, days, sub="purged", **more):
    """The record of an e-mail held so many days ago: its row, and its folder in quarantine/mail_auth/<sub>/."""
    q = mail_auth.quarantine_root(base) / sub / mail_auth.quarantine_dir(base, key).name
    q.mkdir(parents=True)
    at = more.pop("at", ago(days))
    (q / "meta.json").write_text(json.dumps({"key": key, "at": at, **more}))
    lg = mail_auth.Log(base / ".mail_state.sqlite")
    lg.add(key, {"from_domain": "sender-one.example", "signer": "", "result": "none", "reason": "no DKIM signature"}, "Offer", [],
           "quarantined", [], q.name)
    lg.db.execute("UPDATE mail_auth SET at = ? WHERE key = ?", (at, key))
    lg.db.commit()
    lg.close()
    return q


def record_run(base, days):
    """The start of a run, with REPORT_SOURCE=api and no mailbox; what it says to the bell."""
    env = {"REPORT_SOURCE": "api", **({} if days is None else {"QUARANTINE_RECORD_DAYS": str(days)})}
    os.environ.pop("QUARANTINE_RECORD_DAYS", None)
    os.environ.update(env)
    real_pull, stats = sp.report_api.pull, Counter()
    sp.report_api.pull = lambda *a, **k: None
    sp.mail_sources.LEARNED = base / "secrets" / sp.mail_sources.LEARNED_NAME
    try:
        sp.fetch_reports(settings(base), stats)
    finally:
        sp.report_api.pull = real_pull
        for k in env:
            os.environ.pop(k, None)
    return stats


def past(base):
    lg = mail_auth.Log(base / ".mail_state.sqlite")
    try:
        return lg.past()
    finally:
        lg.close()


with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-rec-") as d:
    b = Path(d)
    gone_ = {k: record(b, k, 91, sub) for k, sub in (("old", "purged"), ("released", "released"))}
    (gone_["released"] / "files").mkdir()
    stays = {"young": record(b, "young", 89), "held": record(b, "held", 91, ""),
             "asked": record(b, "asked", 91), "files": record(b, "files", 91, "released"),
             "no time": record(b, "no time", 0, at="??"), "purged late": record(b, "purged late", 200, purged_at=ago(10)),
             "read again late": record(b, "read again late", 200, read_again_at=ago(10)), "damaged": record(b, "damaged", 91)}
    (stays["asked"] / mail_auth.READ_AGAIN).write_text("asked")
    (stays["files"] / "files").mkdir()
    (stays["files"] / "files" / "left.csv").write_text("timestamp,ip\n")
    (stays["damaged"] / "meta.json").write_text("{")
    record(b, "alone", 91).joinpath("meta.json").unlink()
    (mail_auth.quarantine_root(b) / "purged" / mail_auth.quarantine_dir(b, "alone").name).rmdir()       # a row, no folder
    everything = set(gone_) | set(stays) | {"alone"}
    st_ = record_run(b, None)
    ok("not set: every record stays, however old", set(rows(b)) == everything and past(b) == [] and gone_["old"].exists(), str(sorted(rows(b))))
    st_ = record_run(b, 90)
    ok("90 days: the rows past it go, also of a released e-mail and one without a folder; REPORT_SOURCE=api or not",
       everything - set(rows(b)) == {"old", "released", "alone"}, str(sorted(rows(b))))
    ok("…and their folders", not any(q.exists() for q in gone_.values()))
    ok("…what stays: 89 days old, still held, asked to be read again, files left, no readable time, purged or read again later, damaged",
       set(rows(b)) == set(stays) and all(q.exists() or k == "held" for k, q in stays.items()), str(sorted(rows(b))))
    ok("…how many went is kept by month, no more than that", sum(n for _, n in past(b)) == 3
       and [m for m, _ in past(b)] == [ago(91)[:7]] and not st_["quarantine_errors"], str(past(b)))
    record_run(b, 90)
    ok("…counted once", sum(n for _, n in past(b)) == 3, str(past(b)))
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-rec-stop-") as d:
    b = Path(d)
    q_a, q_b = record(b, "a", 91), record(b, "b", 91)
    for what, sql in (("deleted", "BEFORE DELETE ON mail_auth"), ("counted", "BEFORE INSERT ON mail_auth_past")):
        con = sqlite3.connect(str(b / ".mail_state.sqlite"))
        con.execute(f"CREATE TRIGGER stop {sql} BEGIN SELECT RAISE(ABORT, 'made up'); END")
        con.commit()
        st_ = record_run(b, 90)
        ok(f"a stop while they are {what}: rows, counts and folders as they were, said",
           set(rows(b)) == {"a", "b"} and past(b) == [] and q_a.exists() and q_b.exists() and st_["quarantine_errors"] == 1, str(past(b)))
        con.execute("DROP TRIGGER stop")
        con.commit()
        con.close()
    with unremovable(q_a):
        st_ = record_run(b, 90)
    ok("a folder that cannot be removed: said, the other one goes", q_a.exists() and not q_b.exists() and st_["quarantine_errors"] == 1)
    record_run(b, 90)
    ok("…the next run removes it, and nothing is counted twice", not q_a.exists() and sum(n for _, n in past(b)) == 2, str(past(b)))
with tempfile.TemporaryDirectory(prefix="lg-test-quarantine-rec-many-") as d:
    b = Path(d)
    many = getattr(sp, "HELD_RECORDS_MANY", None)
    ok("the number of kept records the bell speaks of is a generous one", bool(many) and many >= 10_000, str(many))
    sp.HELD_RECORDS_MANY = 2

    def bell(days=None):
        return [w for w in sp.run_problems(record_run(b, days))[1] if w["key"] == "held_records_many"]
    try:
        record(b, "m1", 91), record(b, "m2", 91)
        ok("as many as that: nothing said", bell() == [])
        record(b, "m3", 5)
        first = bell()
        ok("one more: the bell says so, and what can be set", len(first) == 1 and "QUARANTINE_RECORD_DAYS" in first[0]["text"], str(first))
        record(b, "m4", 5)
        ok("…with more still the same line, so it does not ring again", bell() == first, str(first))
        ok("…and it is gone once there are fewer", bell(90) == [])
    finally:
        sp.HELD_RECORDS_MANY = many

print("The hint names the keep time as set (QUARANTINE_KEEP_DAYS)")
os.environ["QUARANTINE_KEEP_DAYS"] = "3"
try:
    h = mail_auth.hint("other", "signed by sender-one.example, not shadowserver.org", "sender-one.example")
finally:
    os.environ.pop("QUARANTINE_KEEP_DAYS", None)
ok("QUARANTINE_KEEP_DAYS=3: \"purged after 3 days\", never a fixed 10", "purged after 3 days" in h and "10 days" not in h, h)
ok("…the default reads 10 days", "purged after 10 days" in mail_auth.hint("other", "signed by sender-one.example, not shadowserver.org", "sender-one.example"))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
