#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No address, date, time, CVE or AS number broken in two in a finished PDF, read as printed: "203.0.113.25" on one line
of a table's cell and "4" on the next (2026-12-24, the complete host list). check_pdf_rows.py asks the program that makes
the tables; this reads what came out, with pypdfium2, so any PDF of any release can be asked.
    python -B tests/check_no_split_words.py             planted tables, and the complete host list with crowded columns
    python -B tests/check_no_split_words.py a.pdf b.pdf those files (the release flow); what is found is printed with
                                                       every digit as 0, never an address
Not seen: a word whose first part ends one page and whose rest starts the next, and other numbers (a count of records)."""
import collections
import ctypes
import glob
import io
import ipaddress
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
try:
    import pypdfium2 as pdfium
    import pypdfium2.raw as raw
except ImportError:
    # not in .venv: run again with the test tools' Python, which has it, and the platform's libraries beside it
    from sees_letters import browser_tools
    site = glob.glob(os.path.join(ROOT, ".venv", "lib", "python3*", "site-packages"))
    browser_tools(__file__, PYTHONPATH=os.pathsep.join(site + [os.environ.get("PYTHONPATH", "")]))
    print("SKIPPED: pypdfium2 is not installed (pip install pypdfium2) - the check for broken words runs where it is")
    sys.exit(77)

SHAPES = (("CVE", re.compile(r"CVE-\d{4}-\d{4,}")), ("AS number", re.compile(r"AS\d{1,10}")),
          ("date", re.compile(r"20\d\d-(?:0[1-9]|1[0-2])-(?:[0-2]\d|3[01])")), ("time", re.compile(r"(?:[01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?")))
PADDING = 8        # points between the end of a column's room and the next column's text
Line = collections.namedtuple("Line", "left y size words")      # words: [(text, left edge, right edge)]


def kind(word):
    """What a whole word is: "address", "date", "time", "CVE", "AS number", or "" for any other."""
    for name, shape in SHAPES:
        if shape.fullmatch(word):
            return name
    try:
        ipaddress.ip_address(word)
    except ValueError:
        return ""
    return "address"


def lines_of(page):
    """The page's text as printed: a Line for each line of each cell. A new one starts where the text goes to another
    height, back to the left, or on after a gap wider than any space (the next column)."""
    tp, lines = page.get_textpage(), []
    x, y = ctypes.c_double(), ctypes.c_double()
    space, right = True, 0.0
    for i in range(tp.count_chars()):
        ch = chr(raw.FPDFText_GetUnicode(tp, i))
        if ch.isspace() or ch == "\0":
            space = True
            continue
        raw.FPDFText_GetCharOrigin(tp, i, x, y)
        edge = tp.get_charbox(i)[2]
        if not lines or abs(lines[-1].y - y.value) > 1 or not right - 2 < x.value < right + 6:
            lines.append(Line(x.value, y.value, raw.FPDFText_GetFontSize(tp, i), []))
            space = True
        words = lines[-1].words
        if space:
            words.append((ch, x.value, edge))
        else:
            words[-1] = (words[-1][0] + ch, words[-1][1], edge)
        space, right = False, edge
    return lines


def cells_of(lines):
    """The lines that belong together, top to bottom: the same left edge and size, one line's height apart."""
    cells = []
    for ln in sorted(lines, key=lambda one: (round(one.left), -one.y)):
        last = cells[-1][-1] if cells else None
        if last and abs(last.left - ln.left) < 1 and abs(last.size - ln.size) < .1 and .9 * ln.size < last.y - ln.y < 1.6 * ln.size:
            cells[-1].append(ln)
        else:
            cells.append([ln])
    return cells


def room(cell, starts, width):
    """How wide a line of this cell can be: up to the next column (a left edge that two lines share), or the page."""
    end = max(ln.words[-1][2] for ln in cell)
    return min((s for s in starts if s > end), default=width) - PADDING - cell[0].left


def broken_in(cell, wide):
    """[(kind, "first part / rest")] of the words this cell breaks. Two parts that could each stand alone, or an AS number,
    count only when the whole word is wider than the column: otherwise the line ended at a space ("203.0.113.2 / 3 hosts")."""
    found = []
    for at, ln in enumerate(cell):
        word, left, edge = ln.words[-1]
        parts, size = [word.lstrip("([\"'")], edge - left
        if word[-1] in ",;)":
            continue
        for after in cell[at + 1:]:
            text, a, b = after.words[0]
            parts.append(text.rstrip(")],;.:\"'"))
            size += b - a
            what = kind("".join(parts))
            alone = what == "AS number" or any(kind(p) for p in parts)
            if what and all(parts) and (not alone or size > wide - ln.size / 4):
                found.append((what, " / ".join(parts)))
                break
            if len(after.words) > 1 or parts[-1] != text.rstrip(".:"):         # the word ends on this line
                break
            parts[-1] = text
    return found


def read(data):
    """([whole one seen], [(page, kind, "first part / rest")]) of a PDF."""
    pdf, whole, broken = pdfium.PdfDocument(data), [], []
    for n in range(len(pdf)):
        page = pdf[n]
        lines = lines_of(page)
        many = collections.Counter(round(ln.left) for ln in lines)
        starts = [ln.left for ln in lines if many[round(ln.left)] > 1]
        whole += [bare for ln in lines for w, _, _ in ln.words if kind(bare := w.strip("([])\"',;.:"))]
        for cell in cells_of(lines):
            broken += [(n + 1, *one) for one in broken_in(cell, room(cell, starts, page.get_size()[0]))]
    return whole, broken


def hidden(text):
    return re.sub(r"[0-9a-f]", "0", text)


checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""))


def planted():
    """The reader itself: what it must find, and what it must leave alone."""
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase.pdfmetrics import stringWidth
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Table
    style = ParagraphStyle("cell", fontName="Helvetica", fontSize=7.2, leading=9)

    def pdf(*parts):
        out = io.BytesIO()
        SimpleDocTemplate(out).build(list(parts))
        return out.getvalue()

    def table(word, wide):
        rows = [[Paragraph(word, style), Paragraph(beside, style)] for beside in ("beside", "beside", "")]
        return Table(rows, colWidths=[wide + PADDING, 200], style=[("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)])
    for word, what in (("203.0.113.254", "address"), ("2001:db8:1234:5678:9abc:def0:1234:5678", "address"), ("2026-12-23", "date"),
                       ("23:59:58", "time"), ("CVE-2099-1234567", "CVE"), ("AS4294967295", "AS number")):
        full = stringWidth(word, "Helvetica", 7.2)
        for label, wide in (("its last character on the next line", full - 1), ("in two halves", full * .7), ("in three parts", full * .45)):
            got = read(pdf(table(word, wide)))[1]
            ok(f"planted: {what} {word}, {label}: found in each of the three rows", [g[1] for g in got] == [what] * 3, got)
        got = read(pdf(table(word, full + 1)))
        ok(f"...{word} in a column with room: whole, nothing found", got == ([word] * 3, []), got)
    prose = ("Seen on 203.0.113.2<br/>3 hosts of AS64500<br/>12 hosts since 2026-12-23<br/>23:59 with CVE-2099-1234<br/>"
             "5 times, step 1<br/>10.0.0.1 and CVE-2099-1111,<br/>CVE-2099-2222")
    got = read(pdf(Paragraph(prose, style), table("beside", 60)))
    ok("lines that end at a space, a whole number on each side of it: nothing found", got[1] == [] and len(got[0]) >= 8, got)


# what the made-up list holds of these, in its three rows (host_list)
GIVEN = collections.Counter({"203.0.113.254": 3, "AS4294967295": 3, "CVE-2099-1234567": 6, "2026-12-23": 6, "00:00:01": 3, "23:59:59": 3})


def host_list():
    """The complete host list as the platform prints it, with more long words in it than there is room for."""
    import reports_pdf
    word, build = "Misconfigurations", "Example-RB750Gr3-firmware-6.49.19"
    row = {"ip": "203.0.113.254", "followup": word, "issues": f"CVE-2099-1234567, {build}", "services": word,
           "events": "1,234,567", "city": "Embakasi", "region": "Greater Accra", "network": f"{word} (AS4294967295)", "device": build,
           "first": "2026-12-23 00:00:01", "last": "2026-12-23 23:59:59", "_explained": f"(CVE-2099-1234567): {build}", "_attack": "T1071.001"}
    head = {"ip": "Host IP", "followup": "Follow-up", "first": "First seen", "last": "Last seen"}
    return reports_pdf.build({"title": "T", "selection": "S", "day": "2026-12-23", "rows": [row] * 3, "total": 3, "csv_name": None,
                              "columns": [(k, head.get(k, k.strip("_").title())) for k in row]})


files = sys.argv[1:]
if files:
    docs = []
    for path in files:
        with open(path, "rb") as fh:
            docs.append((os.path.basename(path), fh.read()))
else:
    planted()
    docs = [("the complete host list, crowded", host_list())]
for name, data in docs:
    whole, broken = read(data)
    counts = ", ".join(f"{n} {what}" for what, n in collections.Counter(b[1] for b in broken).items())
    ok(f"{name}: no address, date, time, CVE or AS number broken in two", not broken,
       f"{len(broken)} broken ({counts}): " + "; ".join(f"page {p}: {what} {hidden(text)}" for p, what, text in broken[:8]))
    if files:
        print(f"NOTE: {name}: {len(whole)} whole ones seen")
    else:
        # a broken one's first part can look whole ("203.0.113.25"), so each is asked for by its own words
        lost = GIVEN - collections.Counter(whole)
        ok("...and the reader saw whole ones there", not lost, f"{lost.total()} of the {GIVEN.total()} given not seen whole")
print(f"\n{checks - len(fails)} of {checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
