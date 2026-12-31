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
import random
import sys
from importlib.metadata import version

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
        os.execve(shots, [shots, "-B", os.path.abspath(__file__)] + sys.argv[1:], env)
    print("SKIPPED: pypdfium2 is not installed (pip install pypdfium2) - the PDF layout check runs where it is")
    sys.exit(77)

sys.path.insert(0, ROOT)


STRIP = 12         # points: about a line of text


def overlaps(boxes):
    """The pairs of characters (number in the text, character, left, bottom, right, top), sorted by their left edge, of
    which one covers more than a third of the other. Only characters in the same strip of the page are compared: two
    that share no strip share no height, so the pairs are those of comparing every character with every other."""
    strips = {}
    for n, (_, _, _, b, _, t) in enumerate(boxes):
        for k in range(int(b // STRIP), int(t // STRIP) + 1):
            strips.setdefault(k, []).append(n)
    found = []
    for k, strip in strips.items():
        for at, a in enumerate(strip):
            ia, _, la, ba, ra, ta = boxes[a]
            for nr in range(at + 1, len(strip)):
                ib, _, lb, b2, rb, tb = boxes[strip[nr]]
                if lb >= ra:
                    break
                if abs(ia - ib) <= 2:                   # neighbours in the text: kerning, not an overlap
                    continue
                low = max(ba, b2)
                w, h = min(ra, rb) - lb, min(ta, tb) - low
                # a pair that shares several strips counts in the lowest of them
                if w > 0 and h > 0 and low // STRIP == k and w * h > .35 * min((ra - la) * (ta - ba), (rb - lb) * (tb - b2)):
                    found.append((a, strip[nr]))
    return [(boxes[a], boxes[b]) for a, b in sorted(found)]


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
    hits = [(round(la), round(H - ta), ca + cb) for (_, ca, la, _, _, ta), (_, cb, *_) in overlaps(boxes)]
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

# a card's badge with its title beside it, on one line for every such name: the name stands in the line above
UNNAMED = re.compile(r"(?:No source knows this name|No definition yet)\b")
# a pattern of the across-report views (combo_pdf): "4 devices LG-X-0000ABCD", then a row of values for each of its reports
PATTERN_HEAD = re.compile(r"[\d,]+ devices?(?: LG-[A-Z]+-[0-9A-F]+)?")
PATTERN_ROW = re.compile(r"(?:^|\s)(?:Tag|Device [a-z]+): \S")


def patterns_of(flat):
    """{line's number: its pattern}, for the rows of values: a pattern is its first line with all its rows. One report has
    the same values in several patterns, so a row is a repeat only inside one pattern, and a pattern drawn twice is one."""
    of, head, rows = {}, "", []

    def close():
        of.update(dict.fromkeys(rows, " / ".join([head] + [flat[r] for r in rows])))
    for n, ln in enumerate(flat):
        if PATTERN_HEAD.fullmatch(ln):
            close()
            head, rows = ln, []
        elif head and PATTERN_ROW.search(ln):
            rows.append(n)
    close()
    return of


def same_paragraph(flat, a, b):
    """Two paragraphs whose first lines are the same: False only when, further on, they part inside a line and each goes
    on with words of its own (two definitions that open alike), five at least: a source's name is no more than that."""
    n = 0
    while max(a, b) + n < len(flat) and flat[a + n] == flat[b + n]:
        n += 1
    if max(a, b) + n >= len(flat):
        return True
    one, two = flat[a + n].split(), flat[b + n].split()
    both = next((i for i, (x, y) in enumerate(zip(one, two)) if x != y), min(len(one), len(two)))

    def own_words(words, at):
        return len(words[both:] + " ".join(flat[at + n + 1:at + n + 2]).split()) if words[both:] else 0
    return not both or min(own_words(one, a), own_words(two, b)) < 5


def content_problems(pdf):
    """What the PDF SAYS (the user, 2026-11-26: "are they what they are, are there duplicate definitions, MITRE
    attacks, nothing missed"): no share reads "0%" (a part listed has records: "<1%"; shares.pct), no "N of M" with N
    above M, no definition, paragraph or MITRE ATT&CK line printed twice. Lines on most pages (the running head, the
    footer with its page number, the watermark), a table's header repeated on its next page and a source line under
    each item are not paragraphs. A MITRE ATT&CK line is a repeat only inside ONE definition card (or before the first
    card): each card lists its own malware's techniques in full, so two DIFFERENT cards naming the same technique is
    correct (the user, 2 Dec: "GO BACK!", "and fix the TEST!"; the seeded review report's m0yv and ViperSoftX cards).
    Texts that only begin alike are not a repeat: UNNAMED, patterns_of, same_paragraph."""
    pages = [pdf[i].get_textpage().get_text_range().splitlines() for i in range(len(pdf))]
    norm = lambda s: " ".join(s.split())
    shape = lambda s: re.sub(r"\d+", "#", s)
    on_pages = {}
    for i, lines in enumerate(pages):
        for ln in {shape(norm(x)) for x in lines}:
            on_pages.setdefault(ln, set()).add(i)
    running = {ln for ln, ps in on_pages.items() if len(pages) > 1 and len(ps) >= max(2, len(pages) // 2)}
    flat = [ln for lines in pages for ln in map(norm, lines) if ln and shape(ln) not in running]
    pattern, at = patterns_of(flat), -1
    probs, seen = [], {}
    card = 0                   # the definition card a line is in (0: before the first card)
    for i, lines in enumerate(pages):
        lines = [norm(x) for x in lines]
        facts = False      # inside an item's facts line ("In this selection: N records ... CVSS ... EPSS ..."): two CVEs
        prev = ""          # with the same counts and scores read alike, and that is data, not a repeated paragraph
        for j, ln in enumerate(lines):
            if not ln or shape(ln) in running:
                continue
            at += 1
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
                key = ((ln, card) if TID.search(ln) else (ln, before) if UNNAMED.match(ln) else (ln + " / " + nxt, pattern[at]) if at in pattern
                       else ln if ln.endswith(".") else (ln + " / " + nxt))
                # each kind of paragraph that begins with this line, with where it is printed
                kinds = seen.setdefault(key, [])
                kind = next((k for k in kinds if isinstance(key, tuple) or ln.endswith(".") or same_paragraph(flat, k[0][1], at)), None)
                if kind is None:
                    kinds.append(kind := [])
                kind.append((i + 1, at))
    probs += [f"printed {len(p)} times (pages {[page for page, _ in p]}): {(k[0] if isinstance(k, tuple) else k)[:90]!r}"
              for k, kinds in seen.items() for p in kinds if len(p) > 1]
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
    opens = ("Example was a criminal hosting network that hid the servers of many malware families behind changing computers\n"
             "until police took it down and others took over its names, and the computers still infected keep calling those,\n"
             "which is how they are found. ")
    ends = ("The device looked up names that cannot be tied to one family.", "For this record it could not be told which family is on the device.")
    unnamed = "No source knows this name Probably malware, but no source lists it under this name\nIn this list: 3 records"
    row = "Accessible HTTP 1 Tag: made-up-panel + Tag: http + Tag: iot + Tag: example-vendor + Device type: router\nAccessible SSH 1 Tag: ssh"
    source = ("A sentence about this port that is long enough to be a paragraph of its own and that goes on\n"
              "without a stop to one more line of the same words.\nSaid by: ")
    cases += (
        ("two definitions that open alike and end differently: not a repeat", [_Page(f"one\n{opens}{ends[0]}\ntwo\n{opens}{ends[1]}")], content_problems, False),
        ("the same definition twice: found", [_Page(f"one\n{opens}{ends[0]}\ntwo\n{opens}{ends[0]}\nthree")], content_problems, True),
        ("the same words twice, each with another source behind them: found", [_Page(f"{source}Example A\nnext\n{source}Example B\nlast")], content_problems, True),
        ("two names no source knows: not a repeat", [_Page(f"made-up-a\n{unnamed}\nmade-up-b\n{unnamed}")], content_problems, False),
        ("one name no source knows, its card twice: found", [_Page(f"made-up-a\n{unnamed}\nmade-up-a\n{unnamed}")], content_problems, True),
        ("one report's values in two patterns: not a repeat",
         [_Page(f"1 device LG-X-00000001\n{row}\n1 device LG-X-00000002\n{row}\nmore")], content_problems, False),
        ("one report's values twice in one pattern: found", [_Page(f"1 device LG-X-00000001\n{row}\n{row}\nmore")], content_problems, True),
        ("one pattern drawn twice: found", [_Page(f"1 device LG-X-00000001\n{row}\n1 device LG-X-00000001\n{row}\nmore")], content_problems, True),
    )
    n_bad = 0
    rnd = random.Random(1224)
    boxes = sorted(((i, "x", left := rnd.uniform(0, 90), low := rnd.uniform(-20, 90), left + rnd.uniform(1, 12), low + rnd.uniform(1, 40)) for i in range(400)),
                   key=lambda x: x[2])
    # comparing every character with every other, as this check did before 2026-12-24
    plain = [(a, b) for n, a in enumerate(boxes) for b in boxes[n + 1:] if abs(a[0] - b[0]) > 2
             and (w := min(a[4], b[4]) - b[2]) > 0 and (h := min(a[5], b[5]) - max(a[3], b[3])) > 0
             and w * h > .35 * min((a[4] - a[2]) * (a[5] - a[3]), (b[4] - b[2]) * (b[5] - b[3]))]
    apart = [(0, "a", 0, 0, 5, 8), (9, "b", 6, 0, 11, 8), (18, "c", 0, 40, 5, 48)]
    for label, got, want in ((f"characters over others: the {len(plain)} pairs among 400 made-up ones that comparing every pair gives", overlaps(boxes), plain),
                             ("characters side by side and on two lines: no pair", overlaps(sorted(apart, key=lambda x: x[2])), [])):
        n_bad += got != want
        print(f"  {'ok  ' if got == want else 'FAIL'} rule: {label}" + ("" if got == want else f"  [{len(got)} pairs]"))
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
whose = "the screenshot tools' Python" if os.environ.get("LG_PDF_REEXEC") else "this installation's own Python"
print(f"NOTE: the pages were drawn with {whose}, pypdfium2 {version('pypdfium2')}")
print(f"{pages - bad}/{pages} pages clean in {len(docs)} PDF(s)")
sys.exit(1 if bad else 0)
