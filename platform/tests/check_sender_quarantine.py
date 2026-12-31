#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sender check: mail not signed by Shadowserver apart, and the quarantined e-mail as a PDF and a CSV (the user,
2026-11-29: three spam e-mails signed by sender-one.example, sender-three.example and sender-two.example, rsa-sha1, were counted as
Shadowserver e-mails that "did not pass", and the hint said "tell Shadowserver"). In-process, on a temporary copy of
the platform and a throwaway pipeline folder (its mail_auth.py, .env and mail state); nothing live is read or written.
- Settings → Sender check, last 7 days: only Shadowserver's mail in the days and failures; the rest apart as
  "not ours" with each sending domain; the rsa-sha1 hint ("tell Shadowserver") only when shadowserver.org signed it;
- Audit portal → Sender check: the figures are Shadowserver's mail only; "Not from Shadowserver" apart;
- Quarantined e-mail (PDF and CSV): refused without the audit permission, given with it; each download in the audit
  log and sealed (Trace a leak); the CSV formula-safe, one line per attachment with its SHA-256; a weak algorithm
  stated; the PDF's pages rendered for a look (LG_QUARANTINE_PDF_OUT=folder keeps the PNGs).
- review 2026-11-29: the PDF lists the newest 2,000 (PDF_MAX) and says so on page 1, the CSV every one; no sealer is
  a failure; MAIL_AUTH_DOMAIN and each held-back e-mail's signer reach mail_auth.readiness and hint; re-signed reports
  (readiness "resigned") named on the Audit portal's Sender check, as text.
Fails on the old code: no not_ours, the spam counted among the failures, no /api/audit/sender/quarantine.*.
LG_TEST_PIPELINE_SRC: the pipeline folder whose mail_auth.py is used (default: the one beside the platform); a given
folder without mail_auth.py, or no pipeline found, is a failure.
Run: .venv/bin/python tests/check_sender_quarantine.py"""
import csv, hashlib, io, json, os, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
import lg_web_copy  # noqa: E402   (tests/lg_web_copy.py: the pipeline's settings for the web app, as it writes them)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
# a given pipeline folder as an absolute path BEFORE the platform copy (which may change the working folder)
SRC = os.path.abspath(os.environ["LG_TEST_PIPELINE_SRC"]) if os.environ.get("LG_TEST_PIPELINE_SRC") else ""
PLAT_COPY = lg_inproc.platform_copy("lg-test-sender-quarantine")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
tmp = Path(tempfile.mkdtemp(prefix="lg-test-sender-q-"))
PIPE = tmp / "database"
PIPE.mkdir()
os.environ["PIPELINE_DIR"] = str(PIPE)
import app as A  # noqa: E402
import auth  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


# the given pipeline folder only (a given one without mail_auth.py is a failure, never another folder instead), else
# the one beside the platform; read only
cands = [Path(SRC)] if SRC else [Path(lg_inproc.LIVE).parent / "database", Path(lg_inproc.LIVE).parent / "shadowserver"]
real_pipe = next((p for p in cands if (p / "mail_auth.py").exists()), None)
if real_pipe is None:
    ok("the pipeline's mail_auth.py is found" + (f" in LG_TEST_PIPELINE_SRC ({SRC})" if SRC else " beside the platform"), False,
       "pipeline not found")
    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{checks - len(fails)}/{checks} checks passed; FAILED: {', '.join(fails)}")
    sys.exit(1)
shutil.copy(real_pipe / "mail_auth.py", PIPE / "mail_auth.py")
for extra in ("worker_settings.py", "dns_https.py"):
    if (real_pipe / extra).exists():
        shutil.copy(real_pipe / extra, PIPE / extra)
(PIPE / "shadowserver_pipeline.py").write_text("# stand-in\n")
(PIPE / ".env").write_text("MAIL_AUTH=log\nEMAIL_DAYS=7\n"); lg_web_copy.write(PIPE)
sys.path.insert(0, str(PIPE))
import mail_auth as MA  # noqa: E402

SS = {"from_domain": "shadowserver.org", "signer": "shadowserver.org", "selector": "mail", "alg": "rsa-sha256", "bits": 2048,
      "reason": "", "signers": ["shadowserver.org"]}
FORMULA = '=HYPERLINK("http://evil.example/x","click")'
ATT = [{"name": FORMULA + ".zip", "size": 1234, "sha256": hashlib.sha256(b"one").hexdigest()},
       {"name": "invoice.pdf.exe", "size": 2_400_000, "sha256": hashlib.sha256(b"two").hexdigest()}]
log = MA.Log(PIPE / ".mail_state.sqlite")
for i in range(5):
    log.add(f"p{i}", dict(SS, result="pass"), f"Report {i}", [f"r{i}.zip"])
# Shadowserver signing with rsa-sha1 (made up): its hint may say "tell Shadowserver"
log.add("s1", dict(SS, result="permerror", reason="unsupported algorithm rsa-sha1", alg="rsa-sha1", weak="weak algorithm: rsa-sha1"),
        "Report sha1", ["s1.zip"])
# not Shadowserver's: quarantined with attachments (a formula in a file name and a subject), and rsa-sha1 without any
log.add("q1", {"from_domain": "sender-one.example", "signer": "sender-one.example", "selector": "s1", "alg": "rsa-sha256", "bits": 2048,
               "result": "other", "reason": "signed by sender-one.example, not shadowserver.org", "signers": ["sender-one.example"], "weak": ""},
        "+cmd|' /C calc'!A0", [a["name"] for a in ATT], "quarantined", ATT, "abc123")
log.add("q2", {"from_domain": "sender-two.example", "signer": "sender-two.example", "selector": "dkim", "alg": "rsa-sha1", "bits": 1024,
               "result": "permerror", "reason": "signed by sender-two.example, not shadowserver.org; unsupported algorithm rsa-sha1",
               "signers": ["sender-two.example"], "weak": "weak algorithm: rsa-sha1"}, "Cheap hiking boots", [], "quarantined", [], "def456")
log.close()
# a record as the pipeline wrote it before 2026-11-29 (as the three on the live system): no signers, no weak column value
import sqlite3  # noqa: E402
con = sqlite3.connect(str(PIPE / ".mail_state.sqlite"))
con.execute("INSERT INTO mail_auth (key, at, from_domain, signer, result, reason, subject, files, action, alg, bits, selector) "
            "VALUES ('o1', (SELECT MAX(at) FROM mail_auth), 'sender-three.example', 'sender-three.example', 'permerror', "
            "'unsupported algorithm rsa-sha1', 'Summer sale', '', 'kept', '', 0, 'k1')")
LEFT_OUT = "its files were not kept: made up. To get them, made up"      # as the pipeline writes it without room for them
if "left_out" in {r[1] for r in con.execute("PRAGMA table_info(mail_auth)")}:
    con.execute("UPDATE mail_auth SET left_out = ? WHERE key IN ('q1', 's1')", (LEFT_OUT,))
con.commit(); con.close()

users, sessions, roles = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"]
real_get, real_perms = users.get, roles.perms
import secrets  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # this run's made-up people: lg-test-<random>-<role>
ADMIN, AUDITOR, ANALYST, UA = RUN + "-quarantine-admin", RUN + "-quarantine-auditor", RUN + "-quarantine-analyst", "lg-check-quarantine"
FAKE = {ADMIN: {"status": "active", "role": "lg-adm", "changed": 0, "hash": generate_password_hash("x y z 42"),
                "profile": {"full_name": "Check Admin"}},
        AUDITOR: {"status": "active", "role": auth.AUDITOR_ROLE, "changed": 0, "profile": {"full_name": "Check Auditor"}},
        ANALYST: {"status": "active", "role": "lg-ana", "changed": 0}}
users.get = lambda name: FAKE.get(name) or real_get(name)
roles.perms = lambda role: ({"view", "settings", "audit", "users"} if role == "lg-adm" else {"audit"} if role == auth.AUDITOR_ROLE
                            else {"view", "unmasked"} if role == "lg-ana" else real_perms(role))
audit = A.AUTH["audit"]; real_add = audit.add; logged = []
audit.add = lambda ev, **k: logged.append((ev, k.get("user", ""), k.get("target", ""), k.get("detail", "")))
sealer = (getattr(A, "FEATURES", {}) or {}).get("insider", {}).get("sealer")
MADE = []


def client(user):
    token = sessions.create(user, "127.0.0.1", UA); MADE.append(token)
    csrf = max((s for s in sessions.s.values() if s["user"] == user and s.get("csrf")), key=lambda s: s["created"])["csrf"]
    c = A.app.test_client(); c.set_cookie("lg_session", token)
    return c, {"User-Agent": UA, "X-CSRF-Token": csrf}


def seals():
    if not (sealer and os.path.exists(sealer.path)):
        return []
    with open(sealer.path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


try:
    print("Settings → Sender check, last 7 days")
    c, H = client(ADMIN)
    w = c.get("/api/pipeline/sender-week", headers=H).json or {}
    ok("only Shadowserver's mail in the days", w.get("total") == 6 and w.get("passed") == 5 and w.get("failed") == 1,
       str({k: w.get(k) for k in ("total", "passed", "failed")}))
    no = w.get("not_ours") or {}
    ok("the rest apart: 3, with each sending domain (the old record too)", no.get("count") == 3
       and {x["from_domain"] for x in no.get("domains", [])} == {"sender-one.example", "sender-two.example", "sender-three.example"}, str(no))
    ok("…two of them with a weak algorithm", no.get("weak") == 2, str(no.get("weak")))
    # how many of them were quarantined, apart from the count (Ponytail 2026-11-30, C1): readiness' own number when the
    # pipeline gives one (2 here: the old record was only kept), else the count. FAILS on the old code: no "quarantined"
    rq = ((MA.readiness(PIPE / ".mail_state.sqlite") or {}).get("not_ours") or {}).get("quarantined")
    ok("…how many were quarantined, next to the count (the pipeline's own number, else the count)",
       "quarantined" in no and no.get("quarantined") == (rq if rq is not None else no.get("count")), str(no))
    # never only the pipeline's own number against itself (Ponytail 2026-11-30, Z4): the made-up data above has 2
    # quarantined (q1, q2) and 1 old record kept (o1); a pipeline without the number gives the count, 3. The shipping
    # pipeline (STRICT) must give the number. FAILS on a server or readiness that counts the old record as quarantined
    STRICT = bool(SRC) or os.environ.get("LG_SUITE") == "all" or os.environ.get("LG_NO_SKIP") == "1"
    ok("…the made-up data: 2 quarantined (3 when the pipeline gives no number; the shipping one must give it)",
       (rq == 2 and no.get("quarantined") == 2) or (rq is None and not STRICT and no.get("quarantined") == 3),
       f"readiness {rq}, server {no.get('quarantined')}, strict {STRICT}")
    # the keep time as the pipeline reads it, sent by the server (C4: the page parsed the field itself). FAILS on the
    # old code: no keep_days in the answer
    ok("…the quarantine's keep time is sent (default 10)", w.get("keep_days") == 10, str(w.get("keep_days")))
    env_before = (PIPE / ".env").read_text()
    (PIPE / ".env").write_text(env_before + "QUARANTINE_KEEP_DAYS=7\n"); lg_web_copy.write(PIPE)
    try:
        wk7 = (c.get("/api/pipeline/sender-week", headers=H).json or {}).get("keep_days")
    finally:
        (PIPE / ".env").write_text(env_before); lg_web_copy.write(PIPE)
    ok("…QUARANTINE_KEEP_DAYS=7: the week is told 7", wk7 == 7, str(wk7))
    fl = w.get("failures") or []
    ok("the failures hold no other domain's mail", fl and all("not shadowserver.org" not in f["reason"] for f in fl), str(fl))
    ok("the rsa-sha1 hint (\"tell Shadowserver\") only for shadowserver.org's own signature",
       any("rsa-sha1" in f["reason"] and "tell shadowserver" in f["hint"].lower() for f in fl)
       and "tell shadowserver" not in MA.hint("permerror", "unsupported algorithm rsa-sha1", "sender-three.example").lower()
       and "tell shadowserver" not in MA.hint("permerror", "signed by sender-two.example, not shadowserver.org; unsupported algorithm rsa-sha1").lower())

    print("Audit portal → Sender check")
    a, HA = client(AUDITOR)
    d = a.get("/api/audit/sender", headers=HA).json or {}
    k = d.get("kpis", {})
    ok("the figures are Shadowserver's mail only", k.get("checked") == 6 and k.get("pass") == 5 and k.get("permerror") == 1
       and k.get("other") == 0, str(k))
    ok("…its list of reports that did not pass too", [x["signer"] for x in d.get("odd", [])] == ["shadowserver.org"], str(d.get("odd"))[:200])
    nd = d.get("not_ours") or {}
    ok("\"Not from Shadowserver\" apart: count, quarantined, attachments, each sending domain",
       nd.get("count") == 3 and nd.get("quarantined") == 2 and nd.get("attachments") == 2
       and [x["from_domain"] for x in nd.get("domains", [])] == ["sender-one.example", "sender-three.example", "sender-two.example"], str(nd))
    ok("…the quarantined e-mail of the period counted for the downloads", d.get("quarantined") == 3, str(d.get("quarantined")))
    # the page says the installation's own keep time, never a fixed 10 (2026-11-29: the page said "10 days" always)
    ok("…the keep time is the installation's own (default 10)", nd.get("keep_days") == 10, str(nd.get("keep_days")))
    env_before = (PIPE / ".env").read_text()
    (PIPE / ".env").write_text(env_before + "QUARANTINE_KEEP_DAYS=7\n"); lg_web_copy.write(PIPE)
    try:
        k7 = (a.get("/api/audit/sender", headers=HA).json or {}).get("not_ours", {}).get("keep_days")
    finally:
        (PIPE / ".env").write_text(env_before); lg_web_copy.write(PIPE)
    ok("…QUARANTINE_KEEP_DAYS=7 in the pipeline's .env: the page is told 7", k7 == 7, str(k7))
    si7 = next((s["shows"] for s in d.get("standards", []) if s.get("ref") == "NIST SP 800-53 Rev. 5 SI-7"), "")
    # C1/C3: the quarantined claim counts only the quarantined ones; FAILS on the old code ("3 ... were quarantined apart")
    ok("…the SI-7 evidence: 3 apart, 2 quarantined, 1 recorded before the rule (the old record, kept then), in the exact words",
       "3 e-mails neither validly signed by shadowserver.org (nor a subdomain) nor sent From it are counted apart: "
       "2 quarantined, no report taken from them; 1 recorded before the sender check quarantined such mail (kept like any "
       "other e-mail then)." in si7, si7)
    # B3: MAIL_AUTH_DOMAIN blank is shadowserver.org everywhere (the page, the split, the downloads), as the pipeline
    # reads it. FAILS on the old code: " " was the domain shown and the signer the rows were split by
    # FAILS on the old code for the second spelling: the raw value was shown as the domain
    for v_ in (" ", " Shadowserver.ORG "):
        (PIPE / ".env").write_text(env_before + f"MAIL_AUTH_DOMAIN={v_}\n"); lg_web_copy.write(PIPE)
        n_log = len(logged)
        try:
            db_ = a.get("/api/audit/sender", headers=HA).json or {}
            csv_ = list(csv.reader(io.StringIO(a.get("/api/audit/sender/quarantine.csv", headers=HA).data.decode("utf-8-sig"))))
        finally:
            (PIPE / ".env").write_text(env_before); lg_web_copy.write(PIPE)
            del logged[n_log:]                  # this download's audit entry: not one of the downloads counted below
        ok(f"MAIL_AUTH_DOMAIN={v_!r}: shadowserver.org is expected everywhere (page, figures, not ours, downloads)",
           db_.get("domain") == "shadowserver.org" and (db_.get("kpis") or {}).get("checked") == 6
           and (db_.get("not_ours") or {}).get("count") == 3 and db_.get("quarantined") == 3 and len(csv_) == 1 + 2 + 1 + 1,
           str({k: db_.get(k) for k in ("domain", "quarantined", "not_ours")})[:300] + f" csv lines {len(csv_)}")

    print("Quarantined e-mail: PDF and CSV")
    n_, HN = client(ANALYST)
    for kind in ("pdf", "csv"):
        r = n_.get(f"/api/audit/sender/quarantine.{kind}", headers=HN)
        ok(f"{kind.upper()}: refused without the audit permission", r.status_code == 403 and not r.data.startswith(b"%PDF"), str(r.status_code))
    ok("…and nothing logged for a refusal", not any(e[0] == "audit_export" for e in logged))
    s0 = len(seals())
    r = a.get("/api/audit/sender/quarantine.pdf", headers=HA)
    pdf = r.data
    ok("PDF: given to the auditor", r.status_code == 200 and pdf.startswith(b"%PDF") and "attachment" in r.headers.get("Content-Disposition", ""),
       str(r.status_code))
    r2 = c.get("/api/audit/sender/quarantine.csv", headers=H)
    ok("CSV: given to an administrator", r2.status_code == 200 and r2.mimetype == "text/csv", str(r2.status_code))
    ok("files not kept for want of room: the page's list and the CSV say so, for those e-mails only",
       [x["result"] for x in d.get("odd", []) if LEFT_OUT in x["action_label"]] == ["permerror"]
       and [x[1] for x in csv.reader(io.StringIO(r2.data.decode("utf-8-sig"))) if any(LEFT_OUT in v for v in x)] == ["sender-one.example"] * 2)
    ex = [e for e in logged if e[0] == "audit_export" and "quarantine" in e[2]]
    ok("an audit entry per download, with who and what", len(ex) == 2 and ex[0][1] == AUDITOR and ex[0][2] == "sender quarantine pdf"
       and ex[1][1] == ADMIN and ex[1][2] == "sender quarantine csv" and "3 e-mail(s)" in ex[0][3], str(ex))
    new = seals()[s0:]
    # no sealer is a failure, never a pass (review 2026-11-29: `sealer is None or ...` passed without one)
    ok("…each sealed for Trace a leak", sealer is not None and len(new) == 2 and {x["what"].rsplit(".", 1)[1] for x in new} == {"pdf", "csv"},
       "no sealer (insider.py)" if sealer is None else str([x.get("what") for x in new]))
    rows = list(csv.reader(io.StringIO(r2.data.decode("utf-8-sig"))))
    head = rows[0]
    ok("CSV: one line per attachment (a mail without any: one line)", len(rows) == 1 + 2 + 1 + 1, str(len(rows)))
    col = {h: i for i, h in enumerate(head)}
    shas = [x[col["attachment_sha256"]] for x in rows[1:] if x[col["attachment_sha256"]]]
    ok("…each attachment's SHA-256 and size", sorted(shas) == sorted(a_["sha256"] for a_ in ATT)
       and "2400000" in [x[col["attachment_bytes"]] for x in rows[1:]], str(shas))
    ok("…the weak algorithm stated (also for the record written before the change)",
       sum(1 for x in rows[1:] if x[col["weak"]] == "weak algorithm: rsa-sha1") == 2, str([x[col["weak"]] for x in rows[1:]]))
    bad = [v for x in rows[1:] for v in x if v[:1] in ("=", "+", "@") or (v[:1] == "-" and not v.strip("-").replace(".", "").isdigit() and v.strip("-"))]
    ok("…formula-safe: no cell starts a formula", not bad and any(v == "'" + FORMULA + ".zip" for x in rows for v in x)
       and any(v.startswith("'+cmd") for x in rows for v in x), str(bad))
    ok("…stamped with who downloaded it, never the sign-in name", ADMIN not in r2.data.decode("utf-8-sig"))
    ok("PDF: no sign-in name in it", AUDITOR.encode() not in pdf)

    print("PDF: at most the newest 2,000 e-mails listed; the CSV every one (review 2026-11-29: no cap)")
    import sender_quarantine_pdf as SQ  # noqa: E402
    told, p_ = [], SQ._p
    SQ._p = lambda text, st: told.append(str(text)) or p_(text, st)
    try:
        SQ.build({"from": "2026-12-01", "to": "2026-12-23", "generated": "now", "by": "t", "rows": [], "keep_days": 1})
    finally:
        SQ._p = p_
    told = " ".join(told)
    ok("the PDF says how long the files are kept, without the setting's name", "keeps the files for 1 day and then purges them" in told and "QUARANTINE_KEEP_DAYS" not in told, told[:900])
    ok("…and what a Shadowserver e-mail is, in one plain sentence", "A Shadowserver e-mail is validly signed by shadowserver.org (or a subdomain) or sent From it." in told
       and "neither" not in told, told[:500])
    ok("the PDF lists at most 2,000 e-mails one by one", getattr(SQ, "PDF_MAX", None) == 2000, str(getattr(SQ, "PDF_MAX", None)))
    keep_max = getattr(SQ, "PDF_MAX", None)
    SQ.PDF_MAX = 2                                       # 3 quarantined e-mails, 2 listed: the cap without 2,001 rows
    try:
        n0 = len(logged)
        capped = a.get("/api/audit/sender/quarantine.pdf", headers=HA).data
        ex2 = [e for e in logged[n0:] if e[0] == "audit_export"]
        ok("…a capped PDF's audit entry says how many were listed", ex2 and "3 e-mail(s), the newest 2 listed" in ex2[-1][3], str(ex2))
        full = list(csv.reader(io.StringIO(c.get("/api/audit/sender/quarantine.csv", headers=H).data.decode("utf-8-sig"))))
        ok("…while the CSV still has every one (one line per attachment)", len(full) == 1 + 2 + 1 + 1, str(len(full)))
        # the old record (o1, kept before the rule) is never called "recorded only": it was kept like any other e-mail
        # then, and a report may have been taken from it (Ponytail 2026-11-30, the auditor's evidence)
        flat = " ".join(" ".join(row) for row in full)
        ok("…the old not-Shadowserver record says it was kept like any other e-mail then (never 'recorded only')",
           "kept like any other e-mail then" in flat and "recorded only" not in flat, flat[-400:])
    finally:
        if keep_max is None:
            del SQ.PDF_MAX
        else:
            SQ.PDF_MAX = keep_max
    ok("_size: a size that is not a number is \"not saved\", never an exception",
       all(SQ._size(v) == "not saved" for v in (None, "", "12x", [1], {"a": 1}, float("inf"))) and SQ._size(2048).startswith("2,048 bytes"))

    print("Settings → Workers: the expected signer and the signer told to the pipeline (review 2026-11-29)")
    import inspect  # noqa: E402
    import pipeline_link  # noqa: E402
    new_ma = "expect" in inspect.signature(MA.readiness).parameters and "expect" in inspect.signature(MA.hint).parameters
    ok("the pipeline's mail_auth.readiness and hint take the expected signer (set LG_TEST_PIPELINE_SRC to an updated pipeline)", new_ma)
    env_before = (PIPE / ".env").read_text()
    (PIPE / ".env").write_text(env_before + "MAIL_AUTH_DOMAIN= Sender-One.Example \n"); lg_web_copy.write(PIPE)
    try:
        w2 = c.get("/api/pipeline/sender-week", headers=H).json or {}
    finally:
        (PIPE / ".env").write_text(env_before); lg_web_copy.write(PIPE)
    # with sender-one.example expected, sender-one.example's e-mail is counted in the days (with the 5 passes) and shadowserver.org's
    # rsa-sha1 one is apart (FAILS on the old code: readiness ran with the default shadowserver.org whatever
    # MAIL_AUTH_DOMAIN said, so sender-one.example stayed apart)
    signers2 = {x.get("signer") for x in (w2.get("not_ours") or {}).get("domains", [])}
    ok("MAIL_AUTH_DOMAIN (trimmed, any case) is the signer the week is counted for",
       # set comparisons, not "x in" (CodeQL read a membership test on signer names as URL checking)
       w2.get("total") == 6 and signers2 >= {"shadowserver.org"} and signers2.isdisjoint({"sender-one.example"}),
       str({k: w2.get(k) for k in ("total", "not_ours")})[:300])
    qd = MA.quarantine_dir(pipeline_link.data_dir(PIPE), "q-old-record")
    # a held-back record from before not_ours was kept: signed by sender-two.example only, its reason without "signed by ..."
    MA.write_meta(qd, "q-old-record", {"result": "permerror", "reason": "unsupported algorithm rsa-sha1", "signer": "sender-two.example",
                                       "signers": ["sender-two.example"], "from_domain": "sender-two.example", "alg": "rsa-sha1", "bits": 1024},
                  "Cheap boots", ["x.zip"], [])
    try:
        held = (c.get("/api/pipeline/held", headers=H).json or {}).get("held") or []
    finally:
        shutil.rmtree(qd, ignore_errors=True)
    hh = [x for x in held if x.get("signer") == "sender-two.example"]
    # FAILS on the old code: hint(result, reason) alone said "tell Shadowserver" for another domain's rsa-sha1
    ok("a held-back e-mail signed by another domain only: the hint is told its signer, never \"tell Shadowserver\"",
       len(hh) == 1 and "tell shadowserver" not in (hh[0].get("hint") or "").lower() and hh[0].get("hint"), str(hh)[:300])

    print("Re-signed reports (mail_auth.readiness \"resigned\"): named on the Sender check page, text only")
    import sender_audit as SAU  # noqa: E402
    ok("none, or anything malformed, is none (a pipeline without it)",
       all(SAU.resigned(w_) == (0, []) and SAU.resigned_text(w_, "shadowserver.org", "log") == ""
           for w_ in ({}, None, {"resigned": None}, {"resigned": []}, {"resigned": {"count": "x"}}, {"resigned": {"count": -3}},
                      {"resigned": {"count": float("inf")}})))
    RS3 = {"resigned": {"count": 3, "signers": [{"signer": "lists.example.org", "count": 2}, {"signer": "fwd.example", "count": 1}]}}
    ok("the words name the expected domain and each signer; record only: loaded",
       SAU.resigned_text(RS3, "shadowserver.org", "log")
       == "3 report e-mail(s) from shadowserver.org were signed by lists.example.org (2) and fwd.example (1) instead (their own "
          "signature did not check out): kept and loaded like any report that did not pass")
    # B1: with blocking on a re-signed report (result "other", in mail_auth.BLOCK) is held back, never "loaded".
    # FAILS on the old code: resigned_text took no mode and said "loaded" always
    # Y2: the 7 days' count may hold reports from before blocking was on: the words say what happens now, never that
    # all of them were held back (FAILS on the old code: "...): held back until ...")
    ok("…with blocking on (enforce): such reports are held back now (not \"all N were held back\")",
       "other" in getattr(MA, "BLOCK", ("other",)) and SAU.resigned_text(RS3, "shadowserver.org", "enforce")
       == "3 report e-mail(s) from shadowserver.org were signed by lists.example.org (2) and fwd.example (1) instead (their own "
          "signature did not check out): with blocking on, such reports are held back until an administrator releases them, "
          "like any report that did not pass")
    # a report From shadowserver.org whose only valid signature is another domain's is a report signed again, never
    # "not from Shadowserver"; signers stored as a JSON list are read whole (FAILS on the old code: no from_domain, and
    # '["shadowserver.org", "a.example"]' split at its comma), with the pipeline's rule and with the fallback alike
    re_signed = {"result": "other", "signer": "lists.example.org", "signers": '["lists.example.org"]', "from_domain": "shadowserver.org"}
    json_both = {"result": "other", "signer": "a.example", "signers": '["shadowserver.org", "a.example"]', "from_domain": "a.example"}
    spam_json = {"result": "other", "signer": "sender-one.example", "signers": '["sender-one.example"]', "from_domain": "sender-one.example"}
    # json_both: the rule since 2026-11-30 (only a VALID expected signature counts, and an "other" result says the
    # shadowserver.org one did not verify) quarantines it, in the pipeline (mail_auth.valid_expected) and in the
    # fallback here alike; an older pipeline's rule reads its JSON signers whole and finds shadowserver.org among them.
    # Without a from_domain (None) the signers alone decide, JSON read whole, under every rule
    new_rule = hasattr(MA, "valid_expected")
    if STRICT:   # the shipping pipeline: a renamed or missing valid_expected must not quietly pass the old rule (Z4)
        ok("the pipeline under test (the one that ships) has mail_auth.valid_expected", new_rule)
    json_nofrom = {k: v for k, v in json_both.items() if k != "from_domain"}
    unsigned = {"result": "none", "signer": "", "signers": "", "from_domain": "sender-four.example"}
    ok("a re-signed report is not \"not from Shadowserver\"; JSON signers read whole (pipeline's rule and fallback)",
       all(not SAU.foreign(re_signed, "shadowserver.org", m_) and SAU.foreign(spam_json, "shadowserver.org", m_)
           and not SAU.foreign(json_nofrom, "shadowserver.org", m_) for m_ in (MA, None))
       and SAU.foreign(json_both, "shadowserver.org", None) and SAU.foreign(json_both, "shadowserver.org", MA) == new_rule
       # FAILS on the old code: the fallback kept the signer-only rule (unsigned and forged mail were not foreign)
       and SAU.foreign(unsigned, "shadowserver.org", None) and SAU.foreign(unsigned, "shadowserver.org", MA) == new_rule
       and SAU.signers_of('["a.example", "b.example"]') == ["a.example", "b.example"] == SAU.signers_of("a.example, b.example")
       == SAU.signers_of(["a.example", "b.example"]))
    plm = pipeline_link.mail_auth(PIPE.resolve())         # the very module the routes use (find_dir resolves the folder)
    real_ready = plm.readiness

    def with_resigned(db_path, days=7, now=None, expect="shadowserver.org"):
        return dict(real_ready(db_path, days, now, expect=expect) if new_ma else real_ready(db_path, days, now),
                    resigned={"count": 2, "signers": [{"signer": "lists.example.org", "count": 2}]})
    plm.readiness = with_resigned
    try:
        rs = (a.get("/api/audit/sender", headers=HA).json or {}).get("resigned") or {}
    finally:
        plm.readiness = real_ready
    ok("the Audit portal's Sender check is told them, with the same words as the bell",
       rs.get("count") == 2 and rs.get("signers") == [{"signer": "lists.example.org", "count": 2}]
       and rs.get("text", "").startswith("2 report e-mail(s) from shadowserver.org were signed by lists.example.org instead"), str(rs))
    rs0 = (a.get("/api/audit/sender", headers=HA).json or {}).get("resigned") or {}
    ok("…and none when the pipeline names none", rs0.get("count") == 0 and rs0.get("text") == "", str(rs0))
    HELD = os.environ.get("LG_HELD_DIR", "")
    sjs = os.path.join(HELD, "sender-audit.js.new") if HELD and os.path.exists(os.path.join(HELD, "sender-audit.js.new")) \
        else os.path.join(PLAT_COPY, "static", "js", "sender-audit.js")
    js = open(sjs, encoding="utf-8").read()
    ok("the page shows them under the results per day, as text (never HTML)",
       "d.resigned" in js and js.find("d.resigned") > js.find("chart(d.per_day)") and "innerHTML" not in js, sjs)

    print("PDF: every page rendered, and its text")
    import test_tools  # noqa: E402   (tests/test_tools.py)
    pdfium = test_tools.find_pypdfium2()
    if pdfium is None:   # the PDF text and pages need pypdfium2: the maintainer's (a failure in LG_SUITE=all)
        if os.environ.get("LG_SUITE") == "all":
            ok("pypdfium2 is there to read and render the PDF", False)
        else:
            print("  (its PDF-text part needs pypdfium2: a maintainer's check, run by LG_SUITE=all; not part of an installation's checks)")
    if pdfium is not None:
        doc = pdfium.PdfDocument(pdf)
        text = "\n".join(doc[i].get_textpage().get_text_range() for i in range(len(doc)))
        ok("the weak algorithm line, each attachment's SHA-256, each domain", "Weak algorithm: rsa-sha1" in text
           and all(a_["sha256"] in text.replace("\r", "").replace("\n", "") for a_ in ATT)
           and all(x in text for x in ("sender-one.example", "sender-two.example", "sender-three.example")), text[:300])
        ok("no \"...\" and no cut word in the PDF", "..." not in text and "…" not in text)
        import re  # noqa: E402
        cdoc = pdfium.PdfDocument(capped)
        p1 = " ".join(cdoc[0].get_textpage().get_text_range().split())
        ctext = " ".join("\n".join(cdoc[i].get_textpage().get_text_range() for i in range(len(cdoc))).split())
        nums = re.findall(r"(\d+)\. (?:sender-one\.example|sender-two\.example|sender-three\.example) ·", ctext)
        # FAILS on the old code: every e-mail listed, nothing said
        ok("a capped PDF says so on page 1 (\"the newest 2 of 3 ...; the CSV has every one\") and lists 2 blocks",
           "lists the newest 2 of 3 quarantined e-mails; the CSV has every one" in p1 and nums == ["1", "2"], f"{nums} | {p1[:300]}")
        ok("…while its figures count every one (3 quarantined)", re.search(r"Quarantined e-mails.{0,120}?\b3\b", p1) is not None, p1[:300])
        ok("…and it has no \"...\" either", "..." not in ctext and "…" not in ctext)
        out_c =os.environ.get("LG_QUARANTINE_PDF_OUT")
        if out_c:
            os.makedirs(out_c, exist_ok=True)
            for i in range(len(cdoc)):
                cdoc[i].render(scale=1.6).to_pil().save(os.path.join(out_c, f"quarantine_capped_page{i + 1}.png"))
        out = os.environ.get("LG_QUARANTINE_PDF_OUT")
        if out:
            os.makedirs(out, exist_ok=True)
            for i in range(len(doc)):
                doc[i].render(scale=1.6).to_pil().save(os.path.join(out, f"quarantine_page{i + 1}.png"))
            with open(os.path.join(out, "quarantine.pdf"), "wb") as f:
                f.write(pdf)
        ok("the pages render", len(doc) >= 1, f"{len(doc)} page(s)")
finally:
    users.get, roles.perms = real_get, real_perms
    audit.add = real_add
    for t in MADE:
        sessions.end(token=t)
    A.AUTH["throttle"].clear_address("127.0.0.1")
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
