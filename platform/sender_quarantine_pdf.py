# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Audit portal → Sender check → Quarantined e-mail (PDF): every quarantined e-mail of the period (sender_audit.py).

The user, 2026-11-29: mail whose signer is not really shadowserver.org is quarantined, and a PDF records each one with
its attachments' SHA-256; a weak algorithm is stated. Page 1: the period, who generated it and when, the figures and
how the quarantine works. Then one block per e-mail: when it arrived, the sending domain, the signer and its key, the
result and why, the subject, what happened, a "Weak algorithm: rsa-sha1" line where it applies, and each attachment's
name, size and SHA-256. At most the newest PDF_MAX (2,000) e-mails are listed one by one, and page 1 says so when there
are more (the figures count every one; the CSV lists every one). Built like the Audit portal's evidence report (audit_report.py): every cell wraps, nothing is
cut off.
"""
import io

from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer
from xml.sax.saxutils import escape

import shares
from audit_report import MUTED, _p, _styles, _table


PDF_MAX = 2000      # e-mails listed one by one (review 2026-11-29: a two-year period built every block in the request);
                    # the figures count every one, and the CSV lists every one


def _size(n):
    if n is None or n == "":
        return "not saved"
    try:
        n = int(n)
    except (TypeError, ValueError, OverflowError):      # a size the record holds as something else: not a number
        return "not saved"
    return f"{n:,} bytes" if n < 1024 else f"{n:,} bytes ({n / 1024:.1f} KiB)" if n < 1024 ** 2 else f"{n:,} bytes ({n / 1024 ** 2:.1f} MiB)"


def build(d):
    """d: from, to, generated, by (full name or person code), rows (sender_audit.quarantined_rows), keep_days."""
    st = _styles()
    buf = io.BytesIO()
    W = landscape(A4)[0] - 30 * mm
    rows = d.get("rows") or []

    def foot(c, doc):
        c.saveState()
        c.setFont("Helvetica", 7.5); c.setFillColor(MUTED)
        c.drawString(15 * mm, 9 * mm, f"Looking Glass · Quarantined e-mail {d['from']} to {d['to']} · generated {d['generated']} by {d['by']}")
        c.drawRightString(landscape(A4)[0] - 15 * mm, 9 * mm, f"Page {doc.page}")
        c.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=16 * mm,
                            title=f"Quarantined e-mail {d['from']} to {d['to']}", author="Looking Glass")
    ours = [r for r in rows if r["not_ours"]]
    n_att = sum(len(r["attachments"]) for r in rows)
    n_weak = sum(1 for r in rows if r["weak"])
    out = [_p("Quarantined e-mail", st["title"]),
           _p(f"Period {d['from']} to {d['to']} (UTC, both days included) · generated {d['generated']} by {d['by']} · read only", st["sub"]),
           Spacer(1, 6),
           _p("What this is", st["h"]),
           _p("Every e-mail of the period that the pipeline's sender check quarantined. An e-mail neither validly signed by "
              f"{d.get('domain') or 'shadowserver.org'} (nor a subdomain) nor sent From it is not a Shadowserver report: it is quarantined "
              "whatever the blocking setting, and no report is taken from it. With blocking on, a Shadowserver e-mail that does "
              "not pass (also one a mail gateway signed again on the way) is held back "
              "too, until an administrator releases it. Each quarantined e-mail is recorded with its attachments' names, sizes "
              f"and SHA-256; the quarantine keeps the files for {shares.count(d.get('keep_days') or 10, 'day')} and then purges them, while this "
              "record stays. The mail server still holds the messages. A weak algorithm (rsa-sha1, which RFC 8301 forbids) "
              "or a key under 1024 bits is stated for each e-mail where it applies. All times are UTC.", st["b"]),
           Spacer(1, 8)]
    limit = max(1, int(PDF_MAX))
    listed = rows[:limit]                    # rows come newest first (sender_audit.quarantined_rows)
    if len(rows) > limit:
        out += [_p(f"This PDF lists the newest {limit:,} of {len(rows):,} quarantined e-mails; the CSV has every one. "
                   "The figures below count every one.", st["b"]), Spacer(1, 6)]
    figs = [("Quarantined e-mails", f"{len(rows):,}"), ("Not from Shadowserver", f"{len(ours):,}"),
            ("Held back by blocking", f"{len(rows) - len(ours):,}"), ("Attachments recorded", f"{n_att:,}"),
            ("Weak algorithm or key", f"{n_weak:,}")]
    out += [_table([[_p(n, st["small"]) for n, _ in figs], [_p(x, st["cellb"]) for _, x in figs]], [W / len(figs)] * len(figs), head=False),
            Spacer(1, 8)]
    if not rows:
        out.append(_p("No e-mail was quarantined in the period.", st["b"]))
    else:
        doms = {}
        for r in ours:
            k = (r["from_domain"] or "?", r["signer"] or "?")
            doms[k] = doms.get(k, 0) + 1
        if doms:
            out.append(_p("Sending domains of the e-mails not from Shadowserver", st["h"]))
            out.append(_table([[_p(h, st["cellb"]) for h in ("Sending domain (From)", "Signer (DKIM d=)", "E-mails")]]
                              + [[_p(f, st["b"]), _p(s, st["b"]), _p(f"{n:,}", st["b"])]
                                 for (f, s), n in sorted(doms.items(), key=lambda x: (-x[1], x[0]))],
                              [W * 0.4, W * 0.4, W * 0.2]))
        # the heading goes into the first e-mail's KeepTogether below, so it never sits alone at the foot of a page
        # (2026-11-29: it could end page 1 with its first e-mail on page 2)
        heading = _p("Each e-mail (newest first" + (f"; the newest {limit:,} of {len(rows):,}" if len(rows) > limit else "")
                     + ")", st["h"])
        lab = 40 * mm
        for i, r in enumerate(listed, 1):
            key = f"{r['signer'] or 'no signer'}, selector {r['selector'] or '–'}, {r['alg'] or 'no algorithm'}" + (
                f", {r['bits']:,}-bit key" if r["bits"] else ", key size not known")
            facts = [("Received", r["at"]), ("Sending domain", r["from_domain"] or "–"), ("Signer and key", key),
                     ("Result", f"{r['result']}: {r['meaning']}" if r["meaning"] else r["result"]), ("Why", r["reason"] or "–"),
                     ("Subject", r["subject"] or "(no subject)"), ("What happened", r["what"])]
            if r["purged"]:
                facts.append(("Files purged", f"{r['purged']} (after the quarantine's keep time; this record stays)"))
            cells = [[_p(a, st["cellb"]), _p(b, st["b"])] for a, b in facts]
            if r["weak"]:
                w = r["weak"]
                cells.append([_p("Weak", st["bad"]), _p(w[:1].upper() + w[1:], st["bad"])])
            block = [Paragraph(f"<b>{i}. {escape(r['from_domain'] or r['signer'] or 'unknown sender')}</b>"
                               f"<font color='#5f5f69'> · {escape(r['at'])}</font>", st["b"]),
                     Spacer(1, 2), _table(cells, [lab, W - lab], head=False)]
            att = r["attachments"]
            if att:
                block += [Spacer(1, 3), _table([[_p(h, st["cellb"]) for h in ("Attachment", "Size", "SHA-256")]]
                                               + [[_p(a.get("name", ""), st["b"]), _p(_size(a.get("size")), st["b"]),
                                                   _p(a.get("sha256") or "not saved", st["mono"])] for a in att],
                                               [W - 58 * mm - 112 * mm, 58 * mm, 112 * mm])]
            else:
                block.append(_p("No attachments recorded." + (f" Files named in the record: {r['files']}." if r["files"] else ""), st["small"]))
            block.append(Spacer(1, 9))
            # a block with many attachments may be longer than a page: then it may break (KeepTogether splits it)
            out.append(KeepTogether(([heading] if i == 1 else []) + block))
        if not listed:
            out.append(heading)
    doc.build(out, onFirstPage=foot, onLaterPages=foot)
    return buf.getvalue()

