# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The logo section at the top of a PDF that leaves the house: one drawing for the advisory (advisory_pdf.py) and the activity
report (visitor_report_pdf.py).

The logo set in Settings on a white card; without one, or when it cannot be read, the Looking Glass mark. The mark is drawn from
its own lines (static/img/logo-mark-light.svg, the one for light ground), so no picture file and no library is needed."""
import io

from reportlab.lib.colors import Color, HexColor
from reportlab.lib.utils import ImageReader, simpleSplit

from executive_pdf import M, TXT, W

ACCENT = HexColor("#a9b8ff")
CARD_W, CARD_H = 132, 74
MARK = 32                                     # the mark's own drawing is this many units wide and high


def _picture(c, logo, x, y):
    """The logo in the middle of the card whose lower left corner is x, y. False when it cannot be read."""
    try:
        img = ImageReader(io.BytesIO(logo))
        iw, ih = img.getSize()
        s = min((CARD_W - 16) / iw, (CARD_H - 16) / ih)
        c.drawImage(img, x + (CARD_W - iw * s) / 2, y + (CARD_H - ih * s) / 2, iw * s, ih * s, mask="auto")
    except Exception:                         # noqa: BLE001  (whatever the picture library says of a bad file: the mark instead)
        return False
    return True


def draw_mark(c, x, y, size):
    """The Looking Glass mark for a light ground in a square whose lower left corner is x, y."""
    blue, red, rim = HexColor("#5b8def"), HexColor("#e5484d"), HexColor("#2b2f38")
    c.saveState()
    c.translate(x, y + size)
    c.scale(size / MARK, -size / MARK)        # as in the drawing: y runs down
    c.setLineCap(1)
    c.setFillColor(HexColor("#141417"))
    c.circle(14, 14, 8.9, stroke=0, fill=1)
    c.saveState()
    lens = c.beginPath()
    lens.circle(14, 14, 8.9)
    c.clipPath(lens, stroke=0, fill=0)
    c.setStrokeColor(Color(.93, .93, .94, .18)); c.setLineWidth(1)
    c.ellipse(5, 10.6, 23, 17.4, stroke=1, fill=0)
    c.ellipse(10.4, 5, 17.6, 23, stroke=1, fill=0)
    c.setLineWidth(1.9)
    steps = 12
    points = [_arc(i / steps) for i in range(steps + 1)]
    for i, (a, b) in enumerate(zip(points, points[1:])):
        t = (i + .5) / steps
        c.setStrokeColor(Color(*(p + (q - p) * t for p, q in zip(blue.rgb(), red.rgb()))))
        c.line(*a, *b)
    c.setStrokeColor(red); c.setLineWidth(1)
    c.circle(19.4, 11.6, 2.7, stroke=1, fill=0)
    c.restoreState()
    c.setFillColor(blue); c.circle(8.4, 18.2, 1.6, stroke=0, fill=1)
    c.setFillColor(red); c.circle(19.4, 11.6, 1.6, stroke=0, fill=1)
    c.setStrokeColor(rim); c.setLineWidth(2.2); c.circle(14, 14, 10, stroke=1, fill=0)
    c.setLineWidth(3.2); c.line(21.4, 21.4, 27.6, 27.6)
    c.restoreState()


def _arc(t):
    """A point of the mark's arc, M8.4 18.2 Q12.4 6.6 19.4 11.6."""
    a, b, d = (1 - t) ** 2, 2 * t * (1 - t), t * t
    return a * 8.4 + b * 12.4 + d * 19.4, a * 18.2 + b * 6.6 + d * 11.6


def logo_section(doc, y, logo, eyebrow, title):
    """The section, top left: the card with the logo or the mark, the small line above and the title large. The y below it.
    doc: a combo_pdf.AnalystDoc or a child of it."""
    c = doc.c
    plain = getattr(doc, "_plain", False)
    doc._raw = True                           # the white card, the logo and the mark keep their colours on any look
    try:
        c.setFillColor(Color(1, 1, 1, .96)); c.setStrokeColor(Color(.8, .82, .87, 1) if plain else Color(1, 1, 1, .2))
        c.roundRect(M, y - CARD_H, CARD_W, CARD_H, 10, stroke=1, fill=1)
        if not (logo and _picture(c, logo, M, y - CARD_H)):
            size = CARD_H - 16
            draw_mark(c, M + (CARD_W - size) / 2, y - CARD_H + 8, size)
    finally:
        doc._raw = False
    x = M + CARD_W + 18
    tw = W - M - x
    yy = y - 4
    for ln in simpleSplit(doc.s(eyebrow.upper()), doc.F["b"], 8.5, tw):
        doc.text(x, yy - 8, ln, 8.5, ACCENT, True); yy -= 12
    yy -= 2
    for ln in simpleSplit(doc.s(title), doc.F["b"], 17, tw):
        doc.text(x, yy - 16, ln, 17, TXT, True); yy -= 21
    return min(y - CARD_H, yy) - 12
