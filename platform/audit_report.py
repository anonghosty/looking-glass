# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Audit portal's evidence report (PDF): what an auditor files as evidence for a period. Read from audit_portal.py.

Page 1: the period, who generated it and when, the key figures, and the log's integrity with its head hash (the
auditor notes it: next time it proves nothing was removed from the end in between). Then the control checks with
their evidence, the accounts (access review), the privileged changes and failed sign-ins by address. Every cell wraps:
nothing is cut off.
"""
import io
import time

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape

import audit_verifier
import shares
from control_map import CERTIFICATION_NOTE as CERT_NOTE

INK, MUTED, LINE, OK, WARN, BAD, ACCENT = (colors.HexColor(c) for c in ("#16161a", "#5f5f69", "#d9d9df", "#1f7a4d", "#9a5b00", "#b42318",
                                                                       "#3b6fd8"))


def _styles():
    s = getSampleStyleSheet()
    base = ParagraphStyle("b", parent=s["Normal"], fontName="Helvetica", fontSize=8.6, leading=11.2, textColor=INK, alignment=TA_LEFT)
    return {
        "title": ParagraphStyle("t", parent=base, fontName="Helvetica-Bold", fontSize=18, leading=22),
        "sub": ParagraphStyle("s", parent=base, textColor=MUTED, fontSize=9.5, leading=13),
        "h": ParagraphStyle("h", parent=base, fontName="Helvetica-Bold", fontSize=11.5, leading=15, spaceBefore=10, spaceAfter=5),
        "b": base, "small": ParagraphStyle("sm", parent=base, fontSize=7.6, leading=9.8, textColor=MUTED),
        "mono": ParagraphStyle("m", parent=base, fontName="Courier", fontSize=7.8, leading=10),
        "cellb": ParagraphStyle("cb", parent=base, fontName="Helvetica-Bold"),
        "ok": ParagraphStyle("ok", parent=base, fontName="Helvetica-Bold", textColor=OK),
        "bad": ParagraphStyle("bad", parent=base, fontName="Helvetica-Bold", textColor=BAD),
        "warn": ParagraphStyle("warn", parent=base, fontName="Helvetica-Bold", textColor=WARN),
    }


def _p(text, st):
    return Paragraph(escape(str(text if text is not None else "")).replace("\n", "<br/>"), st)


def _table(rows, widths, head=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if head else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
             ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
    if head:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f1f4")), ("LINEBELOW", (0, 0), (-1, 0), 0.8, MUTED)]
    t.setStyle(TableStyle(style))
    return t


def _headed(title, table, st, note=()):
    """A heading with its table: the table's titles and its first row are on the heading's page, never the heading alone."""
    table.wrap(0, 0)                                       # its columns have their widths; this works out the rows
    return [CondPageBreak(sum(table._rowHeights[:2]) + (40 if note else 30)), _p(title, st["h"]), *note, table]


def build(d):
    st = _styles()
    buf = io.BytesIO()
    W = landscape(A4)[0] - 30 * mm

    def foot(c, doc):
        c.saveState()
        c.setFont("Helvetica", 7.5); c.setFillColor(MUTED)
        c.drawString(15 * mm, 9 * mm, f"Looking Glass · Audit evidence {d['from']} to {d['to']} · generated {d['generated']} by {d['by']}")
        c.drawRightString(landscape(A4)[0] - 15 * mm, 9 * mm, f"Page {doc.page}")
        c.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm, bottomMargin=16 * mm,
                            title=f"Audit evidence {d['from']} to {d['to']}", author="Looking Glass")
    v, k = d["integrity"], d["kpis"]
    out = [_p("Audit evidence", st["title"]),
           _p(f"Period {d['from']} to {d['to']} (UTC, both days included) · generated {d['generated']} by {d['by']} · read only", st["sub"]),
           Spacer(1, 6),
           _p("Scope and method", st["h"]),
           _p(f"Automated checks of Looking Glass's own controls (the web application: accounts, roles, sign-in, sessions and the audit "
              f"log), computed from its records when this report was generated. Each check (LG-01 to LG-15) is mapped to the "
              f"{d.get('nist_release', 'NIST SP 800-53 Rev. 5')} controls it supports, cited by their official titles; the LG "
              "identifiers are Looking Glass's own, not NIST control numbers. Next to them, the "
              f"{d.get('cis_release', 'CIS Critical Security Controls')} safeguards that CIS's own official mapping relates to those "
              f"NIST controls ({d.get('cis_source', 'CIS mapping to NIST SP 800-53 Rev. 5')}), each with the NIST control it comes "
              "through and CIS's relationship (Equivalent, Subset: the safeguard covers part of the NIST control, Superset: it "
              "covers more); a NIST control CIS does not map is said so. Under each safeguard, kept apart from CIS's text and "
              # plain words in quotes: _p escapes markup, so "<i>" printed as text (2026-11-18)
              "marked as ours, Looking Glass's own reading: “backed” (the check produces evidence for the safeguard as CIS "
              "words it), “not backed” (the mapping reaches it but the check does not look at its subject, with the reason) "
              "or “related” (CIS's mapping relates it; nothing more is claimed). "
              f"{d.get('cis_note') or CERT_NOTE} "
              "The checks present evidence and give no pass or fail: "
              "whether a control is implemented and operating effectively is the auditor's conclusion. Corroborate the evidence with independent testing (for "
              "example, try to sign in without a second factor) and review what lies outside the application: the server's "
              "operating system, its clock synchronisation, backups and network. "
              + (f"The system started on {d['started']}. " if d.get("started") else "") + "All times are UTC.", st["b"]),
           Spacer(1, 8)]
    if d.get("unread"):
        out += [_p(d["unread"], st["bad"]), Spacer(1, 6)]
    figs = [("Events", k["events"]), ("Sign-ins", k["signins"]), ("Failed sign-ins", f"{k['failed']} ({k['failure_rate']} %)"),
            ("Refused while locked", k["lockouts"]), ("Privileged changes", k["privileged"]), ("Exports", k["exports"]),
            ("People signed in", k["people"]), ("Sign-ins outside working hours", k["after_hours"])]
    cells = [[_p(n, st["small"]) for n, _ in figs], [_p(x, st["cellb"]) for _, x in figs]]
    out += [_table(cells, [W / len(figs)] * len(figs), head=False), Spacer(1, 8)]
    out.append(_p("Integrity of the audit log", st["h"]))
    word = audit_verifier.word(v)
    state = "Chain whole: no entry was changed, inserted or removed." if word == "whole" else audit_verifier.told(v)
    rows = [[_p("Hash chain", st["cellb"]), _p(state, st["bad"] if not v["ok"] else st["ok"] if word == "whole" else st["warn"])],
            [_p("Entries", st["cellb"]), _p(f"{v['entries']} kept ({v['chained']} chained, {v['before_chain']} written before the chain started), "
                                            f"from {d['first']} to {d['last']}; {shares.count(v['archives'], 'archive file')}; "
                                            f"{v['removed_archives']} removed by the retention of {shares.count(v['retention_days'], 'day')}"
                                            + (", each recorded in the chain" if v['removed_archives'] and not v.get('removals_pending') else
                                               f", {v.get('removals_pending')} to be recorded in the chain with the next entry" if v.get('removals_pending') else ""),
                                            st["b"])],
            [_p("Head", st["cellb"]), _p(f"entry {v.get('head_entry', v['entries'])}: {v['head']}", st["mono"])],
            *([[_p("Before the chain", st["cellb"]),
                [_p(f"{shares.count(v['seal']['entries'], 'entry', 'entries')} written before the chain started {'was' if v['seal']['entries'] == 1 else 'were'} sealed on "
                    f"{d.get('sealed_at', '')} with this SHA-256 (the seal is recorded in the chain):", st["b"]),
                 _p(v["seal"]["sha256"], st["mono"]),
                 _p(f"State: {v['seal']['state']}. Changes after the seal are detected; nothing can prove these entries were unchanged "
                    "before it.", st["b"])]]] if v.get("seal") else []),
            [_p("Independent proof", st["cellb"]),
             [_p("This section is Looking Glass checking itself. To check it without trusting Looking Glass, take the proof package "
                 "(Audit portal, Integrity and evidence): the log's files exactly as stored, the SHA-256 of each, and a verifier "
                 "in plain Python (standard library only) that recomputes the whole chain on your own computer: "
                 "python verify_audit_log.py. The verifier comes from this server: before relying on it, compare its SHA-256 "
                 "with the one published in \"How the audit log proves itself\" on GitHub "
                 "(github.com/anonghosty/looking-glass), or use the copy from there. Its SHA-256:", st["b"]),
              _p(d.get("verifier_sha256", ""), st["mono"])]],
            [_p("At the next audit", st["cellb"]),
             [_p("Keep the head above with this report. At the next audit, take a new proof package and run this "
                 "(or enter the part after --earlier in the portal's continuity check):", st["b"]),
              _p(f"python verify_audit_log.py --earlier {v['head']}@{v.get('head_entry', v['entries'])}", st["mono"]),
              _p("Each entry's hash depends on every entry before it: if this hash "
                 "is still at this entry number, every entry up to it is unchanged since this report, even against someone able "
                 "to rewrite the whole log on the server.", st["b"])]]]
    out += [_table(rows, [38 * mm, W - 38 * mm], head=False)]
    # every archive the retention removed, so an auditor sees what is gone and whether it was old enough to go
    removals, gaps, hist = v.get("removals") or [], v.get("removal_gaps") or [], v.get("retention_history") or []
    utc = lambda t: time.strftime("%Y-%m-%d %H:%M", time.gmtime(float(t))) if t else "–"
    if hist:
        out.append(_p("Retention setting, as recorded in the chain: " + " · ".join(f"{shares.count(h['days'], 'day')} from {utc(h['t'])} UTC" for h in hist)
                      + ". A removal is judged by the setting in force when it was recorded, never by its own note.", st["small"]))
    if removals or gaps:

        rows = [[_p(h, st["cellb"]) for h in ("Archive", "Entries", "Oldest to newest entry (UTC)", "Removed (UTC)", "Retention", "Finding")]]
        for x in removals:
            rows.append([_p(x.get("archive"), st["mono"]), _p(x.get("entries"), st["b"]),
                         _p(f"{utc(x.get('oldest'))} to {utc(x.get('newest'))}", st["b"]), _p(utc(x.get("removed_at")), st["b"]),
                         _p(f"{x.get('retention_days')} day{'' if x.get('retention_days') == 1 else 's'}", st["b"]),
                         _p(f"NOT ALLOWED: {x.get('why')}" if x.get("early") else
                            "old enough: as the retention allows" + ("" if x.get("retention_recorded", True) else
                                                                      " (setting not yet recorded in the chain then)"),
                            st["bad"] if x.get("early") else st["b"])])
        out += _headed("Archives removed by the retention", _table(rows, [62 * mm, 18 * mm, 62 * mm, 32 * mm, 22 * mm, W - 196 * mm]), st)
        for g in gaps:
            out.append(_p(f"Attention: {shares.count(g['days'], 'day')} without any entry after {g['after']} ({utc(g['from'])} to {utc(g['to'])} UTC). "
                          "Real use writes more often: ask why, or whether entries were removed and the retention note's dates "
                          "changed (the first entry still kept carries its own time inside the chain).", st["bad"]))

    # evidence only, no result column: whether a control is effective is the auditor's conclusion
    rows = [[_p(h, st["cellb"]) for h in ("Check", "Control", "NIST SP 800-53 Rev. 5 (5.2.0)", "CIS Controls v8.1 (CIS's mapping)", "Evidence")]]
    for c in d["checks"]:
        nist = Paragraph("<br/>".join(f"<b>{escape(n['id'])}</b> {escape(n['title'])}" for n in c.get("nist") or []) or "–", st["small"])
        # CIS's safeguard, title and relationship exactly as CIS publishes them; under it, apart and in Looking Glass's
        # name, our own reading of the pair (control_map.lg_reading): backed, related or not backed, with the reason
        tone = {"backed": "#1f7a4d", "not backed": "#9a3b3b", "related": "#5f5f69"}
        cis_lines = [f"<b>{escape(s['id'])}</b> {escape(s['title'])} <font color='#5f5f69'>("
                     + ", ".join(f"via {escape(v['nist'])}: {escape(v['relation'])}" for v in s["via"]) + ")</font>"
                     + (f"<br/><font size='6.5' color='{tone.get(s['lg']['status'], '#5f5f69')}'><i>Looking Glass: "
                        f"{escape(s['lg']['note'])}</i></font>" if s.get("lg") else "")
                     for s in c.get("cis") or []]
        cis_lines += [f"<font color='#5f5f69'>{escape(n)}: no safeguard in CIS's mapping</font>" for n in c.get("cis_unmapped") or []]
        cis = Paragraph("<br/>".join(cis_lines) or "–", st["small"])
        rows.append([_p(c["id"], st["mono"]), Paragraph(f"{escape(c['control'])}<br/><font size='7' color='#5f5f69'>{escape(c['area'])}</font>", st["b"]),
                     nist, cis, _p(c["evidence"], st["b"])])
    out += _headed("Control checks", _table(rows, [15 * mm, 46 * mm, 50 * mm, 72 * mm, W - 183 * mm]), st)
    if d.get("cis_attribution"):
        out.append(_p(d["cis_attribution"], st["small"]))
    out += [PageBreak(), _p("Access review: every account", st["h"]),
            _p('Role, permissions, authenticator, last sign-in and who approved the account. Flags show what needs attention; "–": nothing.', st["small"])]
    rows = [[_p(h, st["cellb"]) for h in ("Account", "Role", "Permissions", "Status", "Two factors", "Last sign-in", "Approved", "Flags")]]
    for a in d["accounts"]:
        who = f"{a['full_name']} ({a['name']})" if a["full_name"] else a["name"]
        rows.append([_p(who, st["b"]), _p(a["role"], st["b"]), _p(", ".join(a["permissions"]), st["small"]), _p(a["status"], st["b"]),
                     _p("yes" if a["mfa"] else "NO", st["b"] if a["mfa"] else st["bad"]),
                     _p(f"{a['last_login'] or 'never'} {a['last_login_location']}".strip(), st["small"]),
                     _p(f"{a['approved_by']} {a['approved_at']}".strip() or "–", st["small"]), _p("; ".join(a["flags"]) or "–", st["small"])])
    out.append(_table(rows, [46 * mm, 24 * mm, 56 * mm, 16 * mm, 20 * mm, 40 * mm, 34 * mm, W - 236 * mm]))
    # cut lists are never silent (audit 2026-11-27): how many are shown of how many, and where the rest are
    tot = d.get("totals") or {}
    n_priv = int(tot.get("privileged_recent") or len(d["privileged"]))
    note = [_p(f"The {len(d['privileged'])} most recent of {n_priv} in the period. The audit log's CSV export of the "
               "period holds every one.", st["small"])] if n_priv > len(d["privileged"]) else []
    if d["privileged"]:
        rows = [[_p(h, st["cellb"]) for h in ("Time", "Change", "By", "Account", "Detail")]]
        for r in d["privileged"]:
            rows.append([_p(r["when"], st["small"]), _p(r["label"], st["b"]), _p(r["user_label"], st["b"]), _p(r["target_label"] or "–", st["b"]),
                         _p(r["detail"], st["small"])])
        out += _headed("Privileged changes (most recent first)", _table(rows, [34 * mm, 40 * mm, 46 * mm, 46 * mm, W - 166 * mm]), st, note)
    else:
        out.append(KeepTogether([_p("Privileged changes (most recent first)", st["h"]), *note, _p("None in the period.", st["b"])]))
    n_src = int(tot.get("fail_sources") or len(d["fail_sources"]))
    cut = ([_p(f"The {len(d['fail_sources'])} addresses with the most of {n_src} in the period. The audit log's CSV export "
                "of the period holds every failed sign-in.", st["small"])] if n_src > len(d["fail_sources"]) else [])
    # the header, then the rows or "None" (the "None" row was never shown: `+` comes before `or`; audit 2026-11-27)
    out.append(KeepTogether([_p("Failed sign-ins by address", st["h"])] + cut + [
                             _table([[_p(h, st["cellb"]) for h in ("Address", "Location", "Failed and refused sign-ins")]] +
                                    ([[_p(s["ip"], st["mono"]), _p(s["location"], st["b"]), _p(s["n"], st["b"])] for s in d["fail_sources"]]
                                     or [[_p("None", st["b"]), _p("", st["b"]), _p("", st["b"])]]), [70 * mm, 80 * mm, W - 150 * mm])]))
    doc.build(out, onFirstPage=foot, onLaterPages=foot)
    return buf.getvalue()
