# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal → Sender check: who really sent the reports, as evidence for the auditor (read only).

The pipeline checks every report e-mail's DKIM signature (mail_auth.py) and records the result in its
.mail_state.sqlite (table mail_auth) and, when blocking is on, keeps held-back reports in quarantine/mail_auth/. This
module reads both, read-only, for the period chosen in the portal: figures, results per day, the signing keys seen
(domain, selector, algorithm, key size), every report that did not pass and what happened to it (kept, held back,
released, tried again), the settings and releases from the audit log, and what the current standards ask next to what
the evidence shows. Like the control checks, it gives evidence only, no verdict: the auditor decides.

Mail not signed by the expected domain at all (not Shadowserver's: spam signed by other domains, the user 2026-11-29)
is counted apart: the figures, days, keys, standards and the list of reports that did not pass are Shadowserver's mail
only; the rest is "Not from Shadowserver" with each sending domain. Every quarantined e-mail, with its attachments'
SHA-256 and a weak algorithm or key where it applies, can be downloaded as a PDF or a CSV (sender_quarantine_pdf.py),
each download logged (audit_export) and sealed like the platform's other downloads (insider.py); the PDF lists the
newest 2,000 (sender_quarantine_pdf.PDF_MAX) and says so, the CSV every one. Reports that shadowserver.org sent but
another domain signed again (mail_auth.readiness "resigned", last 7 days) are named here and in the bell
(resigned_text, one wording for both).

Standards cited (current as of 2026-11): RFC 6376 (DKIM signatures), RFC 8301 (DKIM cryptographic algorithm and key
usage update), RFC 8463 (Ed25519 for DKIM), RFC 7489 (DMARC, identifier alignment), NIST SP 800-177 Rev. 1
(Trustworthy Email), NIST SP 800-53 Rev. 5 SI-7 (software, firmware and information integrity).
"""
import io
import json
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from flask import Response, g, jsonify, request

import csvsafe
import pipeline_link
import shares

RESULTS = ("pass", "other", "fail", "none", "temperror", "permerror")
MEANING = {"pass": "signed by the expected domain, signature valid", "other": "valid signature, but by another domain",
           "fail": "signature does not verify: changed on the way, or forged", "none": "not signed",
           "temperror": "DNS did not answer: not held against the report", "permerror": "signature cannot be checked"}
ACTIONS = {"kept": "processed", "quarantined": "held back", "released": "released by an administrator", "retry": "tried again next run"}


def did_not_pass(r):
    """The one rule for "did not pass" (the tile, the list and its count, SI-7): any result but a pass, and a DNS that
    did not answer (temperror: not held against the report, MEANING above)."""
    return r.get("result") not in ("pass", "temperror")


def _shown(user):
    """Who made a change, as the page shows it: the full name, else the person code (people.People.name); never the
    sign-in name (the audit log keeps that). "" when nobody is named."""
    import people
    return people.shown(user) if user else ""


def _period():
    today = datetime.now(timezone.utc).date()

    def d(v, dflt):
        try:
            return datetime.strptime(str(v or "")[:10], "%Y-%m-%d").date()
        except ValueError:
            return dflt
    # within 1970..today, as the Audit portal (review 2026-11-13: 0001-01-01 and 9999-12-31 went past Python's dates)
    floor = today.replace(year=1970, month=1, day=1)
    to = max(min(d(request.args.get("to"), today), today), floor)
    fr = max(min(d(request.args.get("from"), to - timedelta(days=29)), today), floor)
    fr, to = min(fr, to), max(fr, to)
    fr = max(fr, to - timedelta(days=731))
    return fr, to


def _expected(domain, expect):
    d, e = (domain or "").strip().lower().rstrip("."), (expect or "").strip().lower().rstrip(".")
    return bool(d and e) and (d == e or d.endswith("." + e))


def signers_of(v, ma=None):
    """The signing domains as recorded: the pipeline's own reader (mail_auth.signers_of) when it has it, else the same
    here: a list, the JSON list stored since 2026-11-29, or the older comma-separated text."""
    if ma is not None and hasattr(ma, "signers_of"):
        return list(ma.signers_of(v))
    if isinstance(v, (list, tuple)):
        items = [str(s).strip() for s in v if str(s or "").strip()]
        if not (items and items[0].startswith("[")):
            return items
        v = ",".join(items)
    s = str(v or "").strip()
    if s.startswith("["):
        try:
            got = json.loads(s)
            if isinstance(got, list):
                return [str(x).strip() for x in got if str(x or "").strip()]
        except ValueError:
            pass
    return [x.strip() for x in s.split(",") if x.strip()]


def foreign(r, expect, ma=None):
    """Not from the expected domain: the pipeline's own rule (mail_auth.not_from_expected) when its mail_auth.py has
    it, else the same rule here (the user, 2026-11-30): not a pass, not From the expected domain (nor a subdomain), and
    no VALID signature by it (a pass, or an "other" whose signer is it): unsigned and forged mail included. Never mail
    From the expected domain (a report another domain signed again: an ordinary result, counted as re-signed). A row
    with no from_domain at all (None: hand-made, or an old record) is judged by its signers only, as before: named
    signers, none of them the expected domain."""
    res = {"result": r.get("result"), "signer": r.get("signer") or "", "signers": signers_of(r.get("signers"), ma),
           "from_domain": r.get("from_domain")}
    if ma is not None and hasattr(ma, "not_from_expected"):
        return bool(ma.not_from_expected(res, expect))
    if res["result"] == "pass" or _expected(res["from_domain"], expect):
        return False
    if res["from_domain"] is None:
        names = [s for s in (res["signers"] or [res["signer"]]) if s]
        return bool(names) and not any(_expected(s, expect) for s in names)
    return not (res["result"] == "other" and _expected(res["signer"], expect))


def weak_text(r, ma=None):
    """A weak algorithm or key, in words, for one record: the pipeline's record, else worked out from its algorithm,
    key size and reason (records written before 2026-11-29 have no weak column)."""
    if r.get("weak"):
        return r["weak"]
    w = ma.weak(r.get("alg"), r.get("bits")) if ma is not None and hasattr(ma, "weak") else ""
    if w:
        return w
    a = (r.get("alg") or "").lower()
    if a == "rsa-sha1" or "rsa-sha1" in (r.get("reason") or "").lower():
        return "weak algorithm: rsa-sha1"
    if a.startswith("rsa") and 0 < int(r.get("bits") or 0) < 1024:
        return f"weak key: {int(r['bits'])} bits (under 1024)"
    return ""


def expected_domain(env, ws=None):
    """The signer expected, as the pipeline reads MAIL_AUTH_DOMAIN: its worker_settings.eff_domain when given (ws),
    else the same rule here (unset or empty means shadowserver.org; trimmed, lower case)."""
    v = (env or {}).get("MAIL_AUTH_DOMAIN")
    if ws is not None and hasattr(ws, "eff_domain"):
        try:
            return str(ws.eff_domain(v) or "").strip() or "shadowserver.org"
        except Exception:                                # noqa: BLE001  the pipeline's rule failed: the same rule here
            pass
    return str(v or "shadowserver.org").strip().lower() or "shadowserver.org"


def _takes(fn, name):
    import inspect
    try:
        return name in inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False


def week_of(ma, db, expect):
    """mail_auth.readiness over the last 7 days for this expected signer; a pipeline from before 2026-11-29 has no
    `expect` (it always meant shadowserver.org). {} without a mail state. The one call for the bell, Settings → Workers
    and this page."""
    return (ma.readiness(db, expect=expect) if _takes(ma.readiness, "expect") else ma.readiness(db)) or {}


def hint_of(ma, m, expect):
    """mail_auth.hint for one record (result, reason, signer, signers), told the expected signer and the signer that
    counts: the expected one when any signature names it, else the first named (so mail signed by another domain only
    gets the "not Shadowserver" hint, never "tell Shadowserver"). A pipeline whose hint takes only (result, reason):
    called as before."""
    if not hasattr(ma, "hint"):
        return ""
    if not _takes(ma.hint, "expect"):
        return ma.hint(m.get("result"), m.get("reason"))
    if _takes(ma.hint, "signers"):            # the pipeline decides on every signer and the From domain itself
        return ma.hint(m.get("result"), m.get("reason"), m.get("signer") or "", expect=expect,
                       signers=signers_of(m.get("signers"), ma), from_domain=m.get("from_domain"))
    names = [s for s in (signers_of(m.get("signers"), ma) or [m.get("signer") or ""]) if s]
    signer = next((s for s in names if _expected(s, expect)), names[0] if names else "")
    return ma.hint(m.get("result"), m.get("reason"), signer=signer, expect=expect)


def _and(words):
    return words[0] if len(words) == 1 else ", ".join(words[:-1]) + " and " + words[-1]


def resigned(week):
    """The reports signed again by another domain in readiness' last 7 days (mail_auth.readiness "resigned":
    {count, signers: [{signer, count}]}), read defensively: a pipeline without it, or anything malformed, is none.
    (count, [(signer, count)])."""
    rs = week.get("resigned") if isinstance(week, dict) else None
    if not isinstance(rs, dict):
        return 0, []

    def num(v):
        try:
            n = int(v)
        except (TypeError, ValueError, OverflowError):
            return 0
        return n if n > 0 else 0
    out = []
    for s in rs.get("signers") if isinstance(rs.get("signers"), list) else []:
        name = str(s.get("signer") or "").strip()[:253] if isinstance(s, dict) else ""
        if name:
            out.append((name, num(s.get("count"))))
    return num(rs.get("count")), out


def resigned_text(week, expect, mode):
    """The words for them, the same in the bell and on the Sender check page; "" when there is none. mode: the sender
    check's MAIL_AUTH as the pipeline reads it (mail_auth.mode): with blocking on ("enforce") a re-signed report (result
    "other", in mail_auth.BLOCK) is held back, else it is loaded (Ponytail 2026-11-30: the words said "loaded" always).
    With blocking on the words say what happens now, not to all N: some may have come before blocking was switched on."""
    n, signers = resigned(week)
    if not n:
        return ""
    by = _and([f"{s} ({k:,})" if k and len(signers) > 1 else s for s, k in signers]) if signers else "another domain"
    what = ("with blocking on, such reports are held back until an administrator releases them, like any report that "
            "did not pass" if mode == "enforce"
            else "kept and loaded like any report that did not pass")
    return (f"{n:,} report e-mail(s) from {expect} were signed by {by} instead (their own signature did not check out): "
            + what)


def standards(rows, mode_now, foreign_n=0, expect="shadowserver.org", foreign_q=None, ma=None):
    """[{ref, title, asks, shows}]: each standard's requirement next to this installation's evidence (no verdict).
    rows: Shadowserver's mail only; foreign_n: mail not from the expected signer at all (counted apart), foreign_q of
    them quarantined (None: all of them; the rest were recorded before such mail was quarantined, and kept like any other
    e-mail then). ma: the pipeline's mail_auth (pipeline_link.mail_auth): its _from_aligned is the one alignment rule;
    none here (a pipeline without it: "–", never a copy of the rule)."""
    foreign_q = foreign_n if foreign_q is None else foreign_q
    n = len(rows)
    valid = [r for r in rows if r["result"] in ("pass", "other")]     # the valid signatures (failed ones have an alg too)
    algs = Counter(r["alg"] for r in valid if r["alg"])
    bits = Counter(r["bits"] for r in valid if r["bits"])
    signed = [r for r in rows if r["result"] in ("pass", "other")]
    rule = getattr(ma, "_from_aligned", None) if ma is not None else None
    aligned = sum(1 for r in signed if rule(r["from_domain"] or "", r["signer"] or "")) if callable(rule) else None
    fails = [r for r in rows if did_not_pass(r)]
    dns = sum(1 for r in rows if r["result"] == "temperror")
    handled = Counter(ACTIONS.get(r["action"] or "kept", r["action"]) for r in fails)
    pct = lambda a, b: shares.of(a, b) if b else "–"     # "<1%" / ">99%" for a part, never "0%" or "100%" (shares.py)
    return [
        {"ref": "RFC 6376 §6", "title": "DKIM: verifying a signature",
         "asks": "The verifier checks the signature with the public key the signing domain publishes in DNS, over the signed "
                 "headers and the body as received.",
         "shows": f"{n:,} report e-mails checked in the period, on the message exactly as downloaded, with the key from DNS; "
                  f"{sum(1 for r in rows if r['result'] == 'pass'):,} valid signatures by the expected domain ({pct(sum(1 for r in rows if r['result'] == 'pass'), n)})."},
        {"ref": "RFC 8301 §3.1", "title": "Algorithms",
         "asks": "rsa-sha1 MUST NOT be used for signing or verifying; rsa-sha256 is required.",
         "shows": (("Algorithms of the valid signatures: " + ", ".join(f"{a} ({c:,})" for a, c in algs.most_common()) + ".")
                   if algs else "No valid signature in the period.") + " rsa-sha1 is not accepted by this check (recorded as permerror)."},
        {"ref": "RFC 8301 §3.2", "title": "Key sizes",
         "asks": "Signers MUST use RSA keys of at least 1024 bits and SHOULD use at least 2048 bits; verifiers MUST be able to "
                 "validate keys of 1024 to 4096 bits.",
         "shows": ("Key sizes of the valid signatures: " + ", ".join(f"{b} bits ({c:,})" for b, c in sorted(bits.items()))) if bits
                  else "No valid signature in the period."},
        {"ref": "RFC 8463", "title": "Ed25519 signatures",
         "asks": "Verifiers should accept ed25519-sha256 signatures next to rsa-sha256.",
         "shows": "This check verifies ed25519-sha256 as well as rsa-sha256."},
        {"ref": "RFC 7489 §3.1", "title": "DMARC identifier alignment",
         "asks": "A DKIM pass counts for the author only when the signing domain matches the From domain (relaxed: same "
                 "organisational domain).",
         "shows": (f"{aligned:,} of {len(signed):,} validly signed reports were signed by their From domain, a parent or a "
                   f"subdomain of it ({pct(aligned, len(signed))}), as the pipeline judges it." if aligned is not None
                   else "–: the pipeline's alignment rule is not available.")},
        {"ref": "NIST SP 800-177 Rev. 1", "title": "Trustworthy Email",
         "asks": "Receivers should verify DKIM signatures on incoming mail and use the result in deciding how to handle the message.",
         "shows": {"enforce": "Now: reports that do not pass are held back until an administrator releases them.",
                   "log": "Now: every result is recorded; reports that do not pass are still processed (record only).",
                   "off": "Now: the sender check is switched off."}.get(mode_now, "Now: unknown")},
        {"ref": "NIST SP 800-53 Rev. 5 SI-7", "title": "Information integrity",
         "asks": "Detect unauthorised changes to information, and take defined actions when one is found.",
         "shows": ((f"{len(fails):,} reports in the period did not pass; what happened to them: "
                    + ", ".join(f"{a} {c:,}" for a, c in handled.most_common())) if fails else
                   f"No report in the period failed; DNS did not answer for {dns:,} (not held against them)." if dns
                   else "Every report in the period passed.")
                  + ((f" {foreign_n:,} e-mails neither validly signed by {expect} (nor a subdomain) nor sent From it are "
                      f"counted apart: {foreign_q:,} quarantined, no report taken from them"
                      + (f"; {foreign_n - foreign_q:,} recorded before the sender check quarantined such mail (kept like "
                         "any other e-mail then)" if foreign_n > foreign_q else "") + ".")
                     if foreign_n else "")},
    ]


COLS = ("at", "from_domain", "signer", "result", "reason", "subject", "files", "action", "alg", "bits", "selector",
        "signers", "weak", "attachments", "quarantine", "purged", "left_out")


def read_rows(db, lo, hi):
    """The mail state's results from lo to hi (read only), every column of COLS ("" when an older pipeline lacks it)."""
    if not db.exists():
        return []
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
    con.row_factory = sqlite3.Row
    try:
        cols = {r[1] for r in con.execute("PRAGMA table_info(mail_auth)")}
        if not cols:
            return []
        sel = ", ".join(c if c in cols else f"'' AS {c}" for c in COLS)
        rows = [dict(r) for r in con.execute(f"SELECT {sel} FROM mail_auth WHERE at >= ? AND at < ? ORDER BY at", (lo, hi))]  # nosec B608  # column names from the fixed list above, values bound
    finally:
        con.close()
    for r in rows:
        r["bits"] = int(r["bits"] or 0)
        r["action"] = r["action"] or "kept"
    return rows


def attachments_of(r):
    """[{name, size, sha256}] of a quarantined e-mail (the pipeline's record), [] when none was recorded."""
    try:
        v = json.loads(r.get("attachments") or "[]")
    except ValueError:
        return []
    return [a for a in v if isinstance(a, dict)][:500] if isinstance(v, list) else []


def with_left_out(what, r):
    """What happened to an e-mail, and why its files were not kept when the pipeline had no room (its own words)."""
    return f"{what}; {r['left_out']}" if r.get("left_out") else what


def quarantined_rows(rows, expect, ma=None, flags=None):
    """Every quarantined e-mail of the period, newest first: not signed by Shadowserver at all (also those recorded
    before 2026-11-29, when such mail was only recorded), or held back by blocking. Plain fields, ready for the PDF
    and the CSV. flags: foreign() of each row when the caller has it already (one pass over the rows)."""
    out = []
    for i, r in enumerate(rows):
        f = flags[i] if flags is not None else foreign(r, expect, ma)
        if not (f or r["action"] in ("quarantined", "released")):
            continue
        what = ("quarantined: not from Shadowserver, no report taken from it" if f and r["action"] == "quarantined" else
                # older mail of this kind was kept like any other e-mail then, not "recorded only" (Ponytail 2026-11-30)
                "recorded before not-Shadowserver mail was quarantined (kept like any other e-mail then): it had no attachments"
                if f and not r.get("files") else
                "recorded before not-Shadowserver mail was quarantined (kept like any other e-mail then)" if f
                else ACTIONS.get(r["action"], r["action"]))
        out.append({"at": (r["at"] or "").replace("T", " ")[:19] + " UTC", "from_domain": r["from_domain"] or "",
                    "signer": r["signer"] or "", "selector": r["selector"] or "",
                    # a record written before 2026-11-29 names an rsa-sha1 signature only in its reason
                    "alg": r["alg"] or ("rsa-sha1" if "rsa-sha1" in (r["reason"] or "").lower() else ""), "bits": r["bits"],
                    "result": r["result"] or "", "meaning": MEANING.get(r["result"], ""), "reason": r["reason"] or "",
                    "subject": r["subject"] or "", "what": with_left_out(what, r), "weak": weak_text(r, ma), "not_ours": f,
                    "files": r.get("files") or "", "attachments": attachments_of(r),
                    "purged": ((r.get("purged") or "").replace("T", " ")[:19] + " UTC") if r.get("purged") else ""})
    return out[::-1]


CSV_HEAD = ["received_utc", "sending_domain", "signer", "selector", "algorithm", "key_bits", "weak", "result", "meaning",
            "reason", "subject", "what_happened", "files_purged_utc", "attachment", "attachment_bytes", "attachment_sha256"]


def quarantine_csv(qrows) -> bytes:
    """One line per attachment (a mail without attachments: one line with them empty); every cell formula-safe
    (csvsafe); UTF-8 with BOM for spreadsheets."""
    buf = io.StringIO()
    w = csvsafe.writer(buf)
    w.writerow(CSV_HEAD)
    for q in qrows:
        base = [q["at"], q["from_domain"], q["signer"], q["selector"], q["alg"], q["bits"] or "", q["weak"], q["result"],
                q["meaning"], q["reason"], q["subject"], q["what"], q["purged"]]
        for a in q["attachments"] or [{}]:
            w.writerow(base + [a.get("name", ""), "" if a.get("size") is None else a.get("size"), a.get("sha256", "")])
    return buf.getvalue().encode("utf-8-sig")


def install(app, ctx):
    """ctx: base_dir, has_perm, audit, report_entry(name) -> the report map's entry or None (optional)."""
    hp, audit = ctx["has_perm"], ctx["audit"]

    @app.route("/api/audit/sender")
    def api_audit_sender():
        if not hp("audit"):
            return jsonify(error="The Audit portal is for the auditor role and administrators (permission 'audit')."), 403
        fr, to = _period()
        d = pipeline_link.find_dir(ctx["base_dir"])
        if not d:
            return jsonify(found=False, message="The database pipeline is not on this computer, so its sender check cannot be read here.")
        if not pipeline_link.has_settings(d):          # the pipeline's settings for the web app: none before its next run
            return jsonify(found=False, not_written=True, message=pipeline_link.not_written(d))
        env = pipeline_link.settings(d)
        ma = pipeline_link.mail_auth(d)
        mode_now = ma.mode(env) if ma else "off"
        lo, hi = fr.isoformat(), (to + timedelta(days=1)).isoformat()
        api_rows, type_rows, gone = [], [], []
        db = pipeline_link.mail_state_path(d)       # shared/mail_state.sqlite (the pipeline's copy)
        expect = expected_domain(env)              # MAIL_AUTH_DOMAIN as the pipeline reads it, the one value used below
        every = read_rows(db, lo, hi)
        # Shadowserver's mail only in the figures; the rest apart (the user, 2026-11-29); each row judged once
        flags = [foreign(r, expect, ma) for r in every]
        rows = [r for r, f in zip(every, flags) if not f]
        theirs = [r for r, f in zip(every, flags) if f]
        if db.exists():
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
            con.row_factory = sqlite3.Row
            try:
                # reports fetched through Shadowserver's report API (report_api.py): no e-mail, so no DKIM; the
                # requests are signed with the API secret (HMAC2) and the files come from Shadowserver over HTTPS
                if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='api_files'").fetchone():
                    api_rows = [dict(r) for r in con.execute("SELECT at, file, bytes FROM api_files WHERE at >= ? AND at < ?", (lo, hi))]
                # report types (report_types.py): every type that ever arrived, by e-mail or API; the starting point is
                # marked baseline, the others arrived for the first time later
                if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='report_types'").fetchone():
                    type_rows = [dict(r) for r in con.execute("SELECT name, first_seen, baseline FROM report_types ORDER BY first_seen DESC")]
                # quarantined e-mail whose record was removed (mail_auth.forget_held): how many per month, nothing else is left
                if con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mail_auth_past'").fetchone():
                    gone = [dict(r) for r in con.execute("SELECT month, SUM(count) AS count FROM mail_auth_past GROUP BY month ORDER BY month DESC")]
            finally:
                con.close()
        c = Counter(r["result"] for r in rows)
        acts = Counter(r["action"] for r in rows)
        per_day = defaultdict(Counter)
        for r in rows:
            per_day[r["at"][:10]][r["result"]] += 1
        for r in api_rows:
            per_day[r["at"][:10]]["api"] += 1
        days, cur = [], fr
        while cur <= to:
            k = cur.isoformat()
            days.append({"day": k, **{res: per_day[k][res] for res in RESULTS}, "api": per_day[k]["api"]})
            cur += timedelta(days=1)
        keys = Counter((r["signer"], r["selector"], r["alg"], r["bits"]) for r in rows if r["result"] in ("pass", "other"))
        held = pipeline_link.held(d, ma) if ma else []
        odd = [{k: r[k] for k in ("at", "result", "action", "from_domain", "signer", "reason", "subject", "files")}
               | {"meaning": MEANING.get(r["result"], ""), "action_label": with_left_out(ACTIONS.get(r["action"], r["action"]), r),
                  "weak": weak_text(r, ma)}
               for r in rows if did_not_pass(r)]
        doms = Counter((r["from_domain"] or "", r["signer"] or "") for r in theirs)
        not_ours = {"count": len(theirs), "quarantined": sum(1 for r in theirs if r["action"] == "quarantined"),
                    # the installation's own keep time (QUARANTINE_KEEP_DAYS), as the PDF says it: never a fixed number
                    "keep_days": ma.keep_days(env) if ma is not None and hasattr(ma, "keep_days") else 10,
                    "weak": sum(1 for r in theirs if weak_text(r, ma)),
                    "attachments": sum(len(attachments_of(r)) for r in theirs),
                    "domains": [{"from_domain": f, "signer": s, "count": k} for (f, s), k in
                                sorted(doms.items(), key=lambda x: (-x[1], x[0]))]}
        n_quarantined = len(quarantined_rows(every, expect, ma, flags))
        # reports signed again by another domain in the last 7 days (the bell says the same: system_alerts)
        try:
            week = week_of(ma, db, expect) if ma is not None and hasattr(ma, "readiness") else {}
        except Exception:                                # noqa: BLE001  an unreadable mail state: none shown
            week = {}
        rs_n, rs_signers = resigned(week)
        resigned_out = {"count": rs_n, "signers": [{"signer": s, "count": k} for s, k in rs_signers],
                        "text": resigned_text(week, expect, mode_now)}
        odd_total = len(odd)                     # the page lists the newest 300 and says "300 of N"
        odd = odd[-300:][::-1]
        t0 = datetime(fr.year, fr.month, fr.day, tzinfo=timezone.utc).timestamp()
        t1 = datetime(to.year, to.month, to.day, tzinfo=timezone.utc).timestamp() + 86400
        log = audit.records()
        changes = [{"at": datetime.fromtimestamp(e.get("t") or 0, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                    "event": e.get("event"), "by_name": _shown(e.get("user", "")), "detail": e.get("detail", "")}
                   for e in log if t0 <= (e.get("t") or 0) < t1 and (
                       e.get("event") in ("sender_release", "pipeline_apikey_saved", "pipeline_unlock_failed", "pipeline_request_refused")
                       or (e.get("event") in ("pipeline_settings_saved", "pipeline_change_requested", "pipeline_request_applied")
                           and any(k in (e.get("detail") or "") for k in ("MAIL_AUTH", "REPORT_SOURCE", "API key", "released"))))]
        n = len(rows)
        source_now = "api" if (env.get("REPORT_SOURCE") or "").strip().lower() == "api" else "email"
        # new report types: arrived for the first time after the starting point; does the report map (definitions,
        # from Shadowserver's schema through the feed) know each one yet?
        entry = ctx.get("report_entry") or (lambda n: None)
        new_types = []
        for t in type_rows:
            if t["baseline"]:
                continue
            e = entry(t["name"]) or {}
            known = bool(e) and e.get("in_schema", True) is not False
            new_types.append({"name": t["name"], "first_seen": (t["first_seen"] or "").replace("T", " ")[:16] + " UTC",
                              "known": known, "title": e.get("title") or e.get("name") or "" if known else "",
                              "note": "in the report definitions" if known else "new report, no definition yet"})
        types = {"recorded": len(type_rows), "since": min((t["first_seen"] for t in type_rows), default="")[:10],
                 "new": new_types, "new_without_definition": sum(1 for t in new_types if not t["known"])}
        return jsonify(found=True, period={"from": fr.isoformat(), "to": to.isoformat()}, mode=mode_now, source=source_now,
                       types=types,
                       api={"files": len(api_rows), "bytes": sum(int(r["bytes"] or 0) for r in api_rows)},
                       domain=expect,
                       kpis={"checked": n, **{r: c[r] for r in RESULTS}, "pass_rate": (c["pass"] / n) if n else None,
                             "held_back": acts["quarantined"], "released": acts["released"], "retried": acts["retry"],
                             "held_now": len(held), "not_passed": odd_total},
                       meaning=MEANING, per_day=days,
                       keys=[{"signer": s, "selector": sel, "alg": a, "bits": b, "reports": k} for (s, sel, a, b), k in keys.most_common()],
                       odd=odd, changes=changes[-100:][::-1], standards=standards(rows, mode_now, len(theirs), expect, not_ours["quarantined"], ma=ma),
                       not_ours=not_ours, quarantined=n_quarantined, records_removed=gone, resigned=resigned_out,
                       # the newest 300 reports that did not pass and the newest 100 changes, with how many there are
                       totals={"odd": odd_total, "changes": len(changes)},
                       log_unread=getattr(log, "unread", ""))

    def quarantine_period():
        """(period from, to, quarantined rows, None) or (.., .., .., refusal) for the two downloads."""
        if not hp("audit"):
            return None, None, None, (jsonify(error="The Audit portal is for the auditor role and administrators (permission 'audit')."), 403)
        fr, to = _period()
        d = pipeline_link.find_dir(ctx["base_dir"])
        if not d:
            return fr, to, None, (jsonify(error="The database pipeline is not on this computer, so its quarantine cannot be read here."), 404)
        if not pipeline_link.has_settings(d):
            return fr, to, None, (jsonify(error=pipeline_link.not_written(d)), 409)
        env = pipeline_link.settings(d)
        ma = pipeline_link.mail_auth(d)
        every = read_rows(pipeline_link.mail_state_path(d), fr.isoformat(), (to + timedelta(days=1)).isoformat())
        g.lg_keep_days = ma.keep_days(env) if ma is not None and hasattr(ma, "keep_days") else 10
        g.lg_expect = expect = expected_domain(env)      # as on the page (api_audit_sender), the PDF names it
        return fr, to, quarantined_rows(every, expect, ma), None

    def who():
        u = (getattr(g, "user", None) or {}).get("user", "")
        return u, _shown(u) or "an administrator"

    # the quarantined e-mail of the period as a PDF and a CSV (the user, 2026-11-29): each download in the audit log
    # (audit_export, counted with the portal's other exports) and sealed by insider.py like every other download; the
    # CSV is stamped with who and when there too
    @app.route("/api/audit/sender/quarantine.pdf")
    def api_audit_sender_quarantine_pdf():
        fr, to, q, bad = quarantine_period()
        if bad:
            return bad
        import sender_quarantine_pdf
        u, by = who()
        pdf = sender_quarantine_pdf.build({"from": fr.isoformat(), "to": to.isoformat(), "rows": q, "by": by,
                                           "keep_days": getattr(g, "lg_keep_days", 10),
                                           "domain": getattr(g, "lg_expect", "shadowserver.org"),
                                           "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")})
        cap = sender_quarantine_pdf.PDF_MAX
        audit.add("audit_export", user=u, target="sender quarantine pdf",
                  detail=f"{fr.isoformat()} to {to.isoformat()} · quarantined e-mail · {len(q)} e-mail(s)"
                         + (f", the newest {cap:,} listed" if len(q) > cap else ""))
        return Response(pdf, mimetype="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="sender_quarantine_{fr.isoformat()}_{to.isoformat()}.pdf"',
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    @app.route("/api/audit/sender/quarantine.csv")
    def api_audit_sender_quarantine_csv():
        fr, to, q, bad = quarantine_period()
        if bad:
            return bad
        u, _ = who()
        data = quarantine_csv(q)
        audit.add("audit_export", user=u, target="sender quarantine csv",
                  detail=f"{fr.isoformat()} to {to.isoformat()} · quarantined e-mail · {len(q)} e-mail(s)")
        return Response(data, mimetype="text/csv", headers={
            "Content-Disposition": f'attachment; filename="sender_quarantine_{fr.isoformat()}_{to.isoformat()}.csv"',
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})

    return {}
