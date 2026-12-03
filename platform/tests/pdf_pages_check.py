#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every page of PDFs, checked as a reader sees them (the user, 2026-11-18: "tests always to be done"): text drawn over
other text, the "…" cut-off, and text beyond the page's edge; and, per PDF, no MITRE ATT&CK technique or mitigation
listed twice (a rule, 2026-11-19). Renders with pypdfium2: without it in .venv the file runs itself again with
~/lg-shots/venv's Python when that is there; with neither the check is skipped (exit 77, SKIPPED) so an install
without it still runs the rest of the suite.
    python tests/pdf_pages_check.py               made-up advisory and Executive pages, built here
    python tests/pdf_pages_check.py a.pdf b.pdf   those files (the release flow: every kind of PDF from a test system)
Exit 1 when a page has a problem."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
try:
    import pypdfium2 as pdfium
except ImportError:
    # not in .venv: run again with the screenshot tools' Python, which has it, and the platform's libraries beside it
    # (as tests/check_cut_lists_data.py does), so the suite runs the check here instead of skipping it (2026-11-26)
    shots = os.path.expanduser("~/lg-shots/venv/bin/python")
    if os.path.exists(shots) and not os.environ.get("LG_PDF_REEXEC"):
        import glob
        site = glob.glob(os.path.join(ROOT, ".venv", "lib", "python3*", "site-packages"))
        env = dict(os.environ, LG_PDF_REEXEC="1", PYTHONPATH=os.pathsep.join(site + [os.environ.get("PYTHONPATH", "")]))
        os.execve(shots, [shots, os.path.abspath(__file__)] + sys.argv[1:], env)
    print("SKIPPED: pypdfium2 is not installed (pip install pypdfium2) - the PDF layout check runs where it is")
    sys.exit(77)

sys.path.insert(0, ROOT)


def page_problems(page):
    W, H = page.get_size()
    tp = page.get_textpage()
    boxes, probs = [], []
    for i in range(tp.count_chars()):
        ch = tp.get_text_range(i, 1)
        if not ch.strip():
            continue
        l, b, r, t = tp.get_charbox(i)
        if r - l < .5 or t - b < .5:
            continue
        boxes.append((i, ch, l, b, r, t))
    if "…" in tp.get_text_range():
        probs.append("'…' on the page")
    off = sum(1 for _, _, l, b, r, t in boxes if l < -1 or r > W + 1 or b < -1 or t > H + 1)
    if off:
        probs.append(f"{off} characters beyond the page edge")
    boxes.sort(key=lambda x: x[2])
    hits = []
    for a in range(len(boxes)):
        ia, ca, la, ba, ra, ta = boxes[a]
        for bb in range(a + 1, len(boxes)):
            ib, cb, lb, b2, rb, tb = boxes[bb]
            if lb >= ra:
                break
            if abs(ia - ib) <= 2:                       # neighbours in the text: kerning, not an overlap
                continue
            w = min(ra, rb) - max(la, lb)
            h = min(ta, tb) - max(ba, b2)
            if w > 0 and h > 0 and w * h > .35 * min((ra - la) * (ta - ba), (rb - lb) * (tb - b2)):
                hits.append((round(la), round(H - ta), ca + cb))
    if hits:
        probs.append(f"{len(hits)} characters drawn over others, e.g. at {hits[:3]}")
    return probs


import re  # noqa: E402

# a technique's title line, the WHOLE line: "T1071.001 Web Protocols · Command and Control · Observed" (a card's wrapped
# sentence that only starts with an ID, "T1071.001 Web Protocols · … · Observed (suggested); T1071.004", is not one)
HEAD = re.compile(r"^\s*((?:T\d{4}(?:\.\d{3})?)|(?:M\d{4})) [^·();]+(?: · [^·();]+)+\s*$")
TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def attack_duplicates(pdf):
    """RULE (the user, 2026-11-19: "duplicates need to be checked and guarded"): in one PDF, a MITRE ATT&CK technique
    or mitigation has its title line once, and no line names the same technique twice. A title line is a whole line
    of its own, counted within its block: the advisory's ATT&CK section, or ONE definition card (CARD below); each card
    lists its own malware's techniques, so a card naming a technique the section lists is not a repeat (the user, 2 Dec:
    "fix the TEST"; archive 13's populated advisory p.7)."""
    heads, probs = {}, []
    card = 0
    for i in range(len(pdf)):
        for line in pdf[i].get_textpage().get_text_range().splitlines():
            if CARD.fullmatch(" ".join(line.split())):
                card += 1
            m = HEAD.match(line)
            if m:
                heads.setdefault((m.group(1), card), []).append(i + 1)
            ids = TID.findall(line)
            twice = sorted({t for t in ids if ids.count(t) > 1})
            if twice:
                probs.append(f"page {i + 1}: {', '.join(twice)} twice on one line")
    probs += [f"{k[0]} listed {len(p)} times (pages {p})" for k, p in heads.items() if len(p) > 1]
    return probs


# "0%", "0.0%": a share of a part that has records (a change "+0.0%" / "-0.0%" is not a share)
ZERO = re.compile(r"(?<![\d.,<>+\-±])0(?:\.0+)? ?%")
OF = re.compile(r"\b(\d[\d,]*) of (\d[\d,]*)\b")
CONT = re.compile(r"\bof [\d,]+ shown\b|\(continued\)|continued from", re.I)    # a table's note repeated on its next page
# a definition card's first line, its tag (combo_pdf / executive_pdf explanation): a new card starts there
CARD = re.compile(r"(?:Looking Glass definition|Malware family · Malpedia|Threat actor · Malpedia|No source knows this name|Reference"
                  r"|MISP Galaxy[^.]{0,60}|Actively exploited · CISA KEV.{0,80}|CVSS \d[^.]{0,80})")


def content_problems(pdf):
    """What the PDF SAYS (the user, 2026-11-26: "are they what they are, are there duplicate definitions, MITRE
    attacks, nothing missed"): no share reads "0%" (a part listed has records: "<1%"; shares.pct), no "N of M" with N
    above M, no definition, paragraph or MITRE ATT&CK line printed twice. Lines on most pages (the running head, the
    footer with its page number, the watermark), a table's header repeated on its next page and a source line under
    each item are not paragraphs. A MITRE ATT&CK line is a repeat only inside ONE definition card (or before the first
    card): each card lists its own malware's techniques in full, so two DIFFERENT cards naming the same technique is
    correct (the user, 2 Dec: "GO BACK!", "and fix the TEST!"; the seeded review report's m0yv and ViperSoftX cards)."""
    pages = [pdf[i].get_textpage().get_text_range().splitlines() for i in range(len(pdf))]
    norm = lambda s: " ".join(s.split())
    shape = lambda s: re.sub(r"\d+", "#", s)
    on_pages = {}
    for i, lines in enumerate(pages):
        for ln in {shape(norm(x)) for x in lines}:
            on_pages.setdefault(ln, set()).add(i)
    running = {ln for ln, ps in on_pages.items() if len(pages) > 1 and len(ps) >= max(2, len(pages) // 2)}
    probs, seen = [], {}
    card = 0                   # the definition card a line is in (0: before the first card)
    for i, lines in enumerate(pages):
        lines = [norm(x) for x in lines]
        facts = False      # inside an item's facts line ("In this selection: N records ... CVSS ... EPSS ..."): two CVEs
        prev = ""          # with the same counts and scores read alike, and that is data, not a repeated paragraph
        for j, ln in enumerate(lines):
            if not ln or shape(ln) in running:
                continue
            if CARD.fullmatch(ln):
                card += 1
            nxt = next((x for x in lines[j + 1:] if x), "")
            before, prev = prev, ln
            if ln.startswith("In this selection:") or facts:
                facts = not ln.endswith(".")
                continue
            if ": the same as for " in ln:     # a pointer to a line printed once above (reports_pdf.Once), not a repeat
                continue
            for m in ZERO.finditer(ln):
                probs.append(f"page {i + 1}: a share reads {m.group(0)!r}: {ln[:90]!r}")
            for a, b in OF.findall(ln):
                if int(a.replace(",", "")) > int(b.replace(",", "")):
                    probs.append(f"page {i + 1}: '{a} of {b}' (more shown than there are): {ln[:90]!r}")
            words = ln.split()
            header = not re.search(r"[.,:;]", ln) and sum(w[:1].isupper() for w in words) >= .6 * len(words)
            # a paragraph's line: long and made of words (not a table header, not one device's row, not a source line)
            if (len(ln) >= 70 and len(words) >= 10 and not header and not CONT.search(ln)
                    and not ln.startswith(("Source:", "(Source:")) and not re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", ln)):
                # counted as itself when it names an ATT&CK technique or ends a sentence; otherwise with the line after
                # it (two items whose wrapped first lines only start alike are not a repeat)
                # the end of a sentence wrapped from a long line above: that line was counted together with this one
                # (two CVEs of one product end their "Actively exploited" sentence alike, 2026-11-27)
                if ln.endswith(".") and not TID.search(ln) and len(before) >= 70 and not re.search(r"[.:;!?)]$", before):
                    continue
                key = (ln, card) if TID.search(ln) else ln if ln.endswith(".") else (ln + " / " + nxt)
                seen.setdefault(key, []).append(i + 1)
    probs += [f"printed {len(p)} times (pages {p}): {(k[0] if isinstance(k, tuple) else k)[:90]!r}" for k, p in seen.items() if len(p) > 1]
    return probs


def made_up():
    """A made-up advisory with long names, many report chips and long Other days; the Executive top list and an
    Explained card with long texts. Returns [(name, pdf bytes)]."""
    import advisory_pdf as APDF
    import executive_pdf as EXP
    long_ = ("2026-11-15: changed: in Accessible MikroTik Service with Tag: iot + Tag: mikrotik + Tag: mikrotik-btest; calls sinkholes "
             "as android.vo1d2, avalanche-andromeda; 2026-11-17: changed: no sinkhole call")
    devs = [{"ip": f"192.0.2.{i}", "hostname": "very-long-hostname-without-spaces.example-telecom.example" if i == 3 else "",
             "ports": ["2000"], "reports": ["Accessible MikroTik Service"], "infections": ["android.vo1d2", "avalanche-andromeda", "m0yv"],
             "last": "2026-11-16 10:00", "earlier": [long_]} for i in range(8)]
    adv = {"logo": None, "title": "Example CSIRT Security Advisory", "subject": "Void 2 Detected: " + "MikroTik routers calling sinkholes " * 3,
           "ref": "ADV-T", "tlp": "TLP:AMBER", "network": "Example Telecom", "reports": [{"title": f"Report number {i} with a long name",
           "url": f"https://www.example.org/report-{i}/"} for i in range(30)], "devices": devs, "description": "d", "actions": "a",
           "header": "h", "labels": [],
           # the Impact section (advisory_pdf.draw_impact, shared with the analysts' PDF): long texts and many reports wrap
           "impact": [{"flag": f"f{i}", "label": f"Example impact {i}: remote code execution on an exposed management service",
                       "level": lvl, "text": f"What impact {i} can lead to, in words long enough to wrap over several lines, part " + ", part ".join(map(str, range(9))) + ".",
                       "reports": [f"Report number {i}.{j} with a long name" for j in range(12)]}
                      for i, lvl in enumerate(["critical", "high", "medium", "low"])],
           "kinds_line": "", "recipients": [],
           # the same technique from several reports (the user's 2026-11-19 case): printed once, its mitigations once
           "attack": {"version": "18.1", "techniques": [
               {"id": tid, "name": nm, "tactics": ["Command and Control"], "certainty": "observed", "certainty_label": "Observed",
                "status": "reviewed", "report": rep, "desc": f"Adversaries may communicate using {nm} as an application layer protocol.",
                "why_here": f"Looking Glass maps the report “{rep}” to {nm}.", "url": "https://attack.mitre.org/techniques/T1071/",
                "defend": [{"id": "M1031", "name": "Network Intrusion Prevention", "text": "Use network signatures."}]}
               for tid, nm in (("T1071.001", "Web Protocols"), ("T1071.004", "DNS"))
               for rep in ("Sinkhole Events", "Sinkhole DNS Events", "IPv6 Sinkhole Events")]}}
    out = [("made-up advisory", APDF.alone(adv, {"platform_label": "Advisory", "scope": "s", "header": "h", "selection": "s",
                                                  "day": "2026-11-16", "generated_by": "t"}))]
    d = EXP.Doc({"platform_label": "Services", "scope": "s", "selection": "s", "day": "2026-11-17", "cities": [], "tz": None, "generated_by": "t"})
    y = d.new_page("Top issues")
    rows = [{"value": f"CVE-2023-4879{i}", "title": f"Issue {i}: " + " ".join(f"The SSH transport protocol with certain OpenSSH extensions ({i}.{k})" for k in range(1 + i % 3)),
             "hosts": 200 - i, "count": 200 - i, "cve": True, "cvss": 5.9, "epss": .9, "exploited": i % 2 == 0} for i in range(12)]
    d.ranking(EXP.M + 14, y - 40, 470, rows, False, max_rows=13, bottom=38)
    d.bars(560, y - 40, 230, [{"label": "Accessible GPRS Tunneling Protocol (GTP)", "hosts": 900}, {"label": "Accessible SSH", "hosts": 800}], n=8, bottom=40)
    y = d.new_page("Explained")
    d.explanation(EXP.M, y - 20, 380, "android.midnight-mimosa", {"curated": True, "title": "Midnight Mimosa",
                  "description": "A long description of what this family does. " * 12}, "130 devices", True)
    out.append(("made-up Executive pages", d.done()))
    return out


class _Page:
    """A page of made-up text lines, for the rules' own checks (no PDF needed)."""
    def __init__(self, text):
        self.t = text

    def get_textpage(self):
        return self

    def get_text_range(self):
        return self.t


def rule_checks():
    """The ATT&CK rules on made-up lines (the user, 2 Dec: "fix the TEST"): a technique's title line twice in the
    ATT&CK section is found; the same technique on a definition card (each card lists its own) is not a repeat, nor is
    a card's wrapped sentence that starts with an ID; one card printing the same ATT&CK line twice is found."""
    head = "T1071.001 Web Protocols · Command and Control · Observed"
    line = "ATT&CK v20.1: T1071.001 Web Protocols · Command and Control · Observed"
    cases = (
        ("the section lists T1071.001 twice: found", [_Page(f"{head}\nwhat it is\n{head}\nwhat it is")], attack_duplicates, True),
        ("the section, then a card listing its own T1071.001 (a whole line): not a repeat",
         [_Page(f"{head}\nwhat it is"), _Page(f"m0yv\nLooking Glass definition\nA file infector. MITRE\n{head}")], attack_duplicates, False),
        ("a card's wrapped sentence starting with an ID: not a title line",
         [_Page(f"{head}\nwhat it is"), _Page("bondat\nLooking Glass definition\nA worm. MITRE ATT&CK v20.1:\n"
                                             "T1071.001 Web Protocols · Command and Control · Observed (suggested); T1071.004\n"
                                             "DNS · Command and Control · Observed (suggested).")], attack_duplicates, False),
        ("two different cards with the same ATT&CK line: not a repeat",
         [_Page(f"m0yv\nLooking Glass definition\nA file infector. MITRE\n{line}\n(suggested).\n"
                f"vipersoftx\nLooking Glass definition\nA stealer. MITRE\n{line}\n(suggested).")], content_problems, False),
        ("one card printing the same ATT&CK line twice: found",
         [_Page(f"m0yv\nLooking Glass definition\nA file infector. MITRE\n{line}\n{line}\n(suggested).")], content_problems, True),
    )
    n_bad = 0
    for label, pdf, rule, want in cases:
        got = rule(pdf)
        ok_ = bool(got) == want
        n_bad += not ok_
        print(f"  {'ok  ' if ok_ else 'FAIL'} rule: {label}" + ("" if ok_ else f"  [{got}]"))
    return n_bad


files = sys.argv[1:]
docs = [(os.path.basename(f), open(f, "rb").read()) for f in files] if files else made_up()
bad = 0 if files else rule_checks()
pages = 0
for name, data in docs:
    pdf = pdfium.PdfDocument(data)
    dup = attack_duplicates(pdf)
    if dup:
        bad += 1
        print(f"  FAIL {name}: MITRE ATT&CK shown twice: " + "; ".join(dup[:6]))
    said = content_problems(pdf)
    if said:
        bad += 1
        print(f"  FAIL {name}: what it says ({len(said)}): " + "; ".join(said[:8]))
    for i in range(len(pdf)):
        pages += 1
        pr = page_problems(pdf[i])
        if pr:
            bad += 1
            print(f"  FAIL {name} page {i + 1}: " + "; ".join(pr))
print(f"{pages - bad}/{pages} pages clean in {len(docs)} PDF(s)")
sys.exit(1 if bad else 0)
