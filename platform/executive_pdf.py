# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The executive report of the management portal, drawn like the dashboard: dark pages, coloured key-figure tiles, the
activity chart, the regions map, donuts, ranked threats, deeper insight and the explanations as cards.

build(d, enr, meta) -> PDF bytes. d is the dashboard's own answer (management.comms / services); enr the explanations
({name: card}); meta {platform_label, scope, selection, generated_by, demo, country_shapes}. Aggregated figures only.
"""
import io
import math
import re
from datetime import datetime, timezone

from reportlab.lib.colors import Color, HexColor
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen import canvas as rl_canvas

import name_sources
import pdf_refs
import reports_pdf as rp
import timezones
from schedule import AWAITED_SUB, UNKNOWN, awaited_words, figure


def hard_lines(doc, lines, font, size, width):
    """Wrapped lines still wider than their column (an IPv6 address, a long name with no space) broken: after a hyphen,
    a dot, a colon, a slash or an underscore when one fits ("avalanche-" / "andromeda"; 2026-11-18: an advisory broke it
    as "avalanche-androme" / "da"), else by characters. Never cut, never over the next column."""
    out = []
    for ln in lines:
        while ln and doc.c.stringWidth(ln, font, size) > width:
            # the longest start that fits (at least one character), by halving: a prefix only grows wider, so this is
            # the same break as shrinking one character at a time, without its quadratic cost on a 2,000-character
            # word (audit 2026-11-28, r1-8)
            lo, hi = 1, len(ln) - 1
            while lo < hi:
                mid = (lo + hi + 1) // 2
                if doc.c.stringWidth(ln[:mid], font, size) > width:
                    hi = mid - 1
                else:
                    lo = mid
            k = lo
            soft = max((i + 1 for i in range(1, k) if ln[i] in "-./:_"), default=0)
            if soft > k // 3:                          # a sensible place to break, not a stub of one or two letters
                k = soft
            out.append(ln[:k]); ln = ln[k:].lstrip()
        out.append(ln)
    return out


def exploited(kv):
    """The alert of a CVE in CISA's catalog (cves.kev), whose entry can come without its date."""
    return ("Actively exploited" + (f" since {kv['date_added']}" if kv.get("date_added") else "")
            + ("; used in ransomware" if kv.get("ransomware") == "Known" else "") + ". ")


class _Fit(str):
    """A text Doc.fit() could not fit at its size: drawn whole at .size (or as .lines), never cut."""
    size = None
    lines = None

W, H = landscape(A4)
M = 26                                         # page margin
BG, CARD, EDGE = HexColor("#070a12"), HexColor("#111627"), HexColor("#222a3f")
TXT, DIM, MUTE = HexColor("#eef2fb"), HexColor("#9aa6bf"), HexColor("#6b7690")
BLUE, VIOLET, TEAL, AMBER, RED, SLATE = (HexColor(x) for x in ("#5b8def", "#8b5cf6", "#22c3a6", "#f5b54a", "#ef5d6c", "#7d8aa8"))
PALETTE = [HexColor(x) for x in ("#5b8def", "#8b5cf6", "#22c3a6", "#f5b54a", "#ef6f8a", "#38bdf8", "#a3e635", "#f97316", "#c084fc", "#94a3b8")]
fmt = lambda n: f"{int(round(n or 0)):,}"
units = lambda n, many: f"{fmt(n)} {many[:-1] if fmt(n) == '1' else many}"      # "1 device", "2 devices"
from shares import count, cut, other, pct  # noqa: E402,F401  (one rule for every share: a part is never "0%" or "100%"; 2026-11-26)


def region_name(name):
    """A region's name on the map, without the word for its kind."""
    for kind in ("Region", "Province", "State"):
        left = name.removesuffix(kind)
        if left != name and left != left.rstrip():
            return left.rstrip()
    return name


class Doc:
    def __init__(self, meta):
        rp._fonts()
        self.F = rp._FONT
        self.buf = io.BytesIO()
        self.c = rl_canvas.Canvas(self.buf, pagesize=(W, H))
        self.c.setTitle(f"Looking Glass · Executive report · {meta['platform_label']}")
        self.c.setAuthor("Looking Glass")
        self.meta, self.page = meta, 0

    def awaited(self):
        """The day, while its reports are still awaited; else ""."""
        return (self.meta or {}).get("awaited") or ""

    def none(self, words):
        """What stands where a list is empty."""
        return awaited_words(self.awaited()) if self.awaited() else words

    @classmethod
    def painter(cls, canvas, meta=None):
        """The drawing parts on an existing canvas (a flowable of the analysts' reports)."""
        rp._fonts()
        obj = cls.__new__(cls)
        obj.F, obj.c, obj.meta, obj.page, obj.buf = rp._FONT, canvas, meta or {}, 0, None
        return obj

    # ---------------- text helpers
    def s(self, text):
        text = str(text if text is not None else "")
        if not self.F.get("unicode"):
            text = text.translate(rp._ASCII).encode("latin-1", "replace").decode("latin-1")
        return text

    def text(self, x, y, text, size=10, color=TXT, bold=False, anchor="start", mono=False):
        c = self.c
        c.setFillColor(color)
        if isinstance(text, _Fit):              # fit(): the whole text, smaller, or on two lines; never cut
            size = text.size
        c.setFont(self.F["m"] if mono else self.F["b"] if bold else self.F["r"], size)
        draw = c.drawString if anchor == "start" else c.drawRightString if anchor == "end" else c.drawCentredString
        if isinstance(text, _Fit) and text.lines:
            for i, ln in enumerate(text.lines):
                draw(x, y - i * size * 1.15, ln)
            return self.extra_height(text)
        draw(x, y, self.s(text))
        return 0

    @staticmethod
    def extra_height(text):
        """How much lower than its first line a fit() text reaches: 0 on one line, the added lines otherwise. The
        caller moves what is under it down by this (audit 2026-11-27: a title fitted on two lines was drawn over the
        line below it). Named extra_height, not extra (2026-11-28): Bandit took extra() for Django's database call
        (B610) by its name alone."""
        return (len(text.lines) - 1) * text.size * 1.15 if isinstance(text, _Fit) and text.lines else 0

    def wrap(self, x, y, text, width, size=9.5, color=TXT, bold=False, leading=None, max_lines=None):
        """Draws wrapped text downward from y (baseline of the first line); returns the y below the last line.
        Never cuts the text (no "…": the user's rule for every PDF): above max_lines it is set smaller, down to 80 %
        of the size, and if it still needs more lines, all of them are drawn."""
        font = self.F["b"] if bold else self.F["r"]
        lines = simpleSplit(self.s(text), font, size, width)
        if max_lines and len(lines) > max_lines:
            s = size
            while len(lines) > max_lines and s > size * .8:
                s = round(s - .2, 2)
                lines = simpleSplit(self.s(text), font, s, width)
            if leading:
                leading = leading * s / size
            size = s
        leading = leading or size * 1.38
        for ln in lines:
            self.text(x, y, ln, size, color, bold)
            y -= leading
        return y

    def fit(self, text, width, size, bold=False):
        """The WHOLE text for one line of `width`: at `size` when it fits, else a little smaller (down to 80 % of the
        size, never under 6 pt, so it stays readable), else on two lines at that size. Never cut, never "…" (the user's
        rule for every PDF)."""
        t = self.s(text)
        font = self.F["b"] if bold else self.F["r"]
        w = self.c.stringWidth(t, font, size)
        if not t or w <= width:
            return t
        floor = max(6.0, size * .8)
        s = max(floor, round(size * width / w - .05, 2))
        out = _Fit(t)
        out.size = s
        # a word longer than the room (a family name with no space) broken too, never over what stands beside it
        out.lines = None if self.c.stringWidth(t, font, s) <= width else hard_lines(self, simpleSplit(t, font, s, width), font, s, width)
        return out

    # ---------------- shapes
    def card(self, x, y, w, h, title=None, sub=None, tone=None):
        """A dashboard card; (x, y) is the top-left corner. Returns the y where the content starts."""
        c = self.c
        c.setFillColor(CARD); c.setStrokeColor(EDGE); c.setLineWidth(.7)
        c.roundRect(x, y - h, w, h, 10, stroke=1, fill=1)
        if tone is not None:
            c.saveState(); p = c.beginPath(); p.roundRect(x, y - h, w, h, 10); c.clipPath(p, stroke=0, fill=0)
            c.setFillColor(tone); c.rect(x, y - 3, w, 3, stroke=0, fill=1); c.restoreState()
        top = y - 18
        if title:
            self.text(x + 14, top, title, 11.5, TXT, True); top -= 13
        if sub:
            top -= 12 + self.text(x + 14, top, self.fit(sub, w - 28, 8.2), 8.2, MUTE)
        return top - 4

    def bar(self, x, y, w, h, frac, colors=(BLUE, VIOLET)):
        c = self.c
        c.setFillColor(Color(1, 1, 1, .07)); c.roundRect(x, y, w, h, h / 2, stroke=0, fill=1)
        if frac <= 0:                                   # nothing to show: the track alone, no dot
            return
        fw = max(h, w * min(1, frac))
        if fw <= 3 * h:                                 # a short bar: one colour (no room for a fade)
            c.setFillColor(colors[0]); c.roundRect(x, y, fw, h, h / 2, stroke=0, fill=1)
            return
        # blue fading into violet, like the dashboard's gradient, inside the bar's rounded shape (2026-11-28: three
        # overlapping blocks drew hard-edged steps in the middle of every long bar). Thin strips of plain colour, not a
        # PDF shading: a shading is not drawn by every viewer (pdfium showed an empty bar)
        a, b = colors
        c.saveState()
        p = c.beginPath(); p.roundRect(x, y, fw, h, h / 2)
        c.clipPath(p, stroke=0, fill=0)
        n = max(8, min(80, int(fw / 2)))
        for i in range(n):
            t = max(0.0, (i / (n - 1) - .45) / .55)         # blue for the first 45 %, then into violet
            c.setFillColor(Color(a.red + (b.red - a.red) * t, a.green + (b.green - a.green) * t, a.blue + (b.blue - a.blue) * t))
            c.rect(x + fw * i / n, y, fw / n + .3, h, stroke=0, fill=1)     # a hair wider: no seam between strips
        c.restoreState()

    def pill(self, x, y, text, color, size=7.2):
        t = self.s(text); w = self.c.stringWidth(t, self.F["b"], size) + 10
        c = self.c
        c.setFillColor(Color(color.red, color.green, color.blue, .16)); c.setStrokeColor(Color(color.red, color.green, color.blue, .6)); c.setLineWidth(.6)
        c.roundRect(x, y - 3, w, size + 6, (size + 6) / 2, stroke=1, fill=1)
        self.text(x + 5, y, t, size, Color(min(1, color.red + .35), min(1, color.green + .35), min(1, color.blue + .35)), True)
        return x + w + 4

    # ---------------- pages
    def new_page(self, section):
        if self.page:
            self.footer(); self.c.showPage()
        self.page += 1
        c = self.c
        c.setFillColor(BG); c.rect(0, 0, W, H, stroke=0, fill=1)
        # soft glow, like the portal
        c.saveState(); c.setFillColor(Color(.36, .55, .94, .10)); c.circle(W * .18, H + 40, 260, stroke=0, fill=1)
        c.setFillColor(Color(.55, .36, .96, .08)); c.circle(W * .85, H + 60, 230, stroke=0, fill=1); c.restoreState()
        self.text(M, H - M - 6, "Looking Glass", 13, TXT, True)
        lw = self.c.stringWidth("Looking Glass", self.F["b"], 13)
        self.pill(M + lw + 8, H - M - 5, "EXECUTIVE", VIOLET, 7)
        self.text(M, H - M - 20, f"{self.meta['platform_label']} · {self.meta['scope']}", 8.5, DIM)
        self.text(W - M, H - M - 6, section, 11, HexColor("#a9b8ff"), True, "end")
        ex = self.text(W - M, H - M - 20, self.fit(f"Report day {self.meta['day']} · {self.meta['selection']}", 380, 8.5), 8.5, DIM, anchor="end")
        c.setStrokeColor(Color(1, 1, 1, .08)); c.setLineWidth(.6); c.line(M, H - M - 30 - ex, W - M, H - M - 30 - ex)
        return H - M - 44 - ex

    def footer(self):
        t = datetime.now(timezone.utc)
        now = t.strftime("%Y-%m-%d %H:%M UTC")
        tz = self.meta.get("tz") or {}
        if tz.get("zone") and not timezones.info(tz["zone"], t)["same_as_utc"]:
            now += f" ({timezones.local(t, tz['zone']):%H:%M} {timezones.city(tz['zone'])} time)"
        who = f" by {self.meta['generated_by']}" if self.meta.get("generated_by") else ""
        note = "Demo mode: network names are aliases. " if self.meta.get("demo") else ""
        # devices are counted by IP address (review, 2026-11-12): one address can hide many devices behind carrier-grade
        # NAT, and one device can use several addresses in a day
        self.text(M, 22, "Devices are counted by IP address, as Shadowserver reports them: one address can stand for several "
                         "devices (shared mobile connections), and one device can use several addresses in a day.", 6.6, MUTE)
        # who made it and when only (the user, 2026-11-28): no address notice, no "Data: Shadowserver Foundation" in a footer
        self.text(M, 12, f"{note}Generated {now}{who}.", 7.2, MUTE)
        self.text(W - M, 14, f"Page {self.page}", 7.2, MUTE, anchor="end")

    def done(self):
        self.footer(); self.c.save()
        return self.buf.getvalue()

    # ---------------- 7-day baseline
    def spark(self, x, y, w, h, vals, today, avg=None):
        """A small trend line: the 7 days before the report day and the day itself (dot); dashed: the 7-day average.
        (x, y) is the bottom-left corner."""
        pts = list(vals) + [today]
        nums = [v for v in pts if v is not None]
        if len(nums) < 2:
            self.text(x, y + h / 2 - 3, "not enough days yet", 7.4, MUTE); return
        lo, hi = min(nums + [0]), max(nums + [1])
        X = lambda i: x + 2 + i * (w - 4) / (len(pts) - 1)
        Y = lambda v: y + 2 + (v - lo) / ((hi - lo) or 1) * (h - 4)
        c = self.c
        if avg is not None:
            c.setStrokeColor(Color(1, 1, 1, .3)); c.setLineWidth(.6); c.setDash(2, 2); c.line(x, Y(avg), x + w, Y(avg)); c.setDash()
        seg = [(X(i), Y(v)) for i, v in enumerate(pts) if v is not None]
        p = c.beginPath(); p.moveTo(seg[0][0], y)
        for a, b_ in seg:
            p.lineTo(a, b_)
        p.lineTo(seg[-1][0], y); p.close()
        c.setFillColor(Color(.36, .55, .94, .16)); c.drawPath(p, stroke=0, fill=1)
        c.setStrokeColor(HexColor("#8fb0f5")); c.setLineWidth(1.3)
        p = c.beginPath(); p.moveTo(*seg[0])
        for a, b_ in seg[1:]:
            p.lineTo(a, b_)
        c.drawPath(p, stroke=1, fill=0)
        c.setFillColor(TXT); c.setStrokeColor(BLUE); c.setLineWidth(1.2); c.circle(seg[-1][0], seg[-1][1], 2.4, stroke=1, fill=1)

    LEVEL = {"normal": SLATE, "info": BLUE, "good": TEAL, "watch": AMBER, "high": RED}

    @classmethod
    def change(cls, today, vals, grade=None):
        """(7-day average, (label, colour)) from the server's grade (management.py assess)."""
        v = [x for x in vals if x is not None]
        a = sum(v) / len(v) if v else None
        if not grade:
            return a, None
        return a, (grade["label"], cls.LEVEL.get(grade["level"], SLATE))

    def baseline_page(self, y, d, b, comms):
        figs = ([("devices", "Affected devices"), ("multi_infected", "Several infections"),
                 ("infections", "Infections"), ("cross_report", "In several reports"), ("critical", "Critical events"),
                 ("regions", "Regions affected"), ("events", "Events")] if comms else
                [("hosts", "Internet-facing hosts"), ("vulnerable_hosts", "Hosts with an issue"), ("kev_hosts", "Actively exploited"),
                 ("critical_cves", "Critical CVEs"), ("multi_issue", "Several issues"), ("cross_report", "In several reports"),
                 ("issues", "Kinds of issue"), ("records", "Records")])
        enough = b.get("available", 0) >= 3
        days = b["days"]
        self.text(M, y - 4, f"THE REPORT DAY AGAINST THE 7 DAYS BEFORE IT · {days[0]} TO {days[-1]} · {b.get('available', 0)} OF 7 DAYS WITH REPORTS",
                  8, HexColor("#a9b8ff"), True)
        y -= 16
        gap, cols, ch = 9, 4, 104
        cw = (W - 2 * M - gap * (cols - 1)) / cols
        for i, (key, label) in enumerate(figs):
            x = M + (i % cols) * (cw + gap); top = y - (i // cols) * (ch + gap)
            self.card(x, top, cw, ch)
            vals, today = b["kpis"].get(key, []), d["kpis"].get(key, 0)
            a, chg = self.change(today, vals, ((b.get("assess") or {}).get("kpis") or {}).get(key))
            self.text(x + 12, top - 16, label, 8.6, DIM, True)
            self.text(x + cw - 12, top - 17, fmt(today), 15, TXT, True, "end")
            self.spark(x + 12, top - ch + 28, cw - 24, 46, vals, today, a)
            if enough and chg:
                self.pill(x + 12, top - ch + 11, chg[0], chg[1], 6.8)
            else:
                self.text(x + 12, top - ch + 11, "not enough days yet", 7.2, MUTE)
            if a is not None:
                self.text(x + cw - 12, top - ch + 11, f"avg {fmt(a)}", 7.4, MUTE, anchor="end")
        y -= 2 * (ch + gap) + 4
        # how the changes are graded (the thresholds and what each grade means), as on the platform
        scale = b.get("scale") or []
        if scale:
            top = self.card(M, y, W - 2 * M, min(y - 30, 60 + 27 * len(scale)), "How changes are graded",
                            "Each figure against its own average over the 7 days before the report day: change = (today - 7-day average) / 7-day average")
            yy = top - 4
            for s_ in scale:
                self.pill(M + 14, yy, s_["name"], self.LEVEL.get(s_["level"], SLATE), 7)
                y1 = self.wrap(M + 170, yy, s_["range"], 220, 8.2, TXT, True, leading=10.5)
                y2 = self.wrap(M + 410, yy, s_["meaning"], W - 2 * M - 420, 8.2, HexColor("#cfd6e6"), leading=10.5)
                yy = min(y1, y2) - 6
            # the top list's trend table follows on its own page
        y = self.new_page("7-day trend: " + ("top infections" if comms else "top issues"))
        # the top infections / issues over the 7 days
        rows = (d["infections"] if comms else sorted(d["issues"], key=lambda r: -r["hosts"]))
        unit = "devices" if comms else "hosts"
        noun = "infections" if comms else "issues"
        n_all = max(((d.get("totals") or {}).get(noun) or 0), len(rows))
        cx = [M + 14, M + 330, M + 460, M + 530, M + 640]

        def table_card(y, cont=False):
            top = self.card(M, y, W - 2 * M, y - 30, ("Top infections" if comms else "Top issues") + " over the 7 days" + (" (continued)" if cont else ""),
                            f"Continued from the previous page: {unit} per day for each of the day's top {noun}" if cont else
                            f"{unit.capitalize()} per day for each of the day's top {noun} · new, rising or falling against its 7-day average")
            for xx, h_, an in zip(cx, ("Name", "7 days and the report day", "7-day avg", "Report day", "Change"), ("start", "start", "end", "end", "start")):
                if h_:
                    self.text(xx + (60 if an == "end" else 0), top - 2, h_, 7.6, MUTE, True, an)
            return top - 18
        yy = table_card(y)
        # a note several rows share (two infections at Danger carry the same one): printed in full under the first,
        # the others point to it, as reports_pdf.Once does (a test system, 2026-11-30: the Danger note printed twice on a page)
        noted = {}
        for i_r, r in enumerate(rows):
            g = ((b.get("assess") or {}).get("items") or {}).get(r["value"])
            # the name and the note as drawn, measured first: one fitted on two lines makes its row taller
            name = (r.get("title") or r["value"]) if comms else r["value"]
            nm = self.fit(name, 300, 8.6, True)
            gn = None
            if enough and g and g["level"] in ("watch", "high"):
                first = noted.setdefault(g["note"], (i_r, name))
                gn = self.fit(g["note"] if first[0] == i_r else f"What to do: the same as for {first[1]}, above.", W - 2 * M - 40, 7.4)
            need = 21 + self.extra_height(nm) + (11 + self.extra_height(gn) if gn is not None else 0)
            last = i_r == len(rows) - 1
            # a row that does not fit goes on the next page, never dropped (2026-11-26: the table stopped at the page end)
            if yy - need + 21 < (44 + (12 if last and n_all > len(rows) else 0)):
                yy = table_card(self.new_page("7-day trend: " + ("top infections" if comms else "top issues")), True)
            vals = b["items"].get(r["value"], [])
            today = r["hosts"]
            g = ((b.get("assess") or {}).get("items") or {}).get(r["value"])
            a, chg = self.change(today, vals, g)
            self.text(cx[0], yy, nm, 8.6, TXT, True)
            self.spark(cx[1], yy - 4, 120, 14, vals, today, a)
            self.text(cx[2] + 60, yy, fmt(a) if a is not None else "-", 8.4, DIM, anchor="end")
            self.text(cx[3] + 60, yy, fmt(today), 8.4, TXT, True, "end")
            if enough and chg:
                self.pill(cx[4], yy, chg[0], chg[1], 6.6)
            yy -= self.extra_height(nm)                                        # a name on two lines: what follows below it
            if gn is not None:                                          # what to do about it, under the row
                yy -= 11
                self.text(cx[0] + 8, yy, gn, 7.4, HexColor("#ffd38a") if g["level"] == "watch" else HexColor("#ff9aa4"))
                yy -= self.extra_height(gn)
            self.c.setStrokeColor(Color(1, 1, 1, .05)); self.c.setLineWidth(.5); self.c.line(M + 14, yy - 7, W - M - 14, yy - 7)
            yy -= 21
        note = cut(len(rows), n_all, noun)
        if note:
            self.text(M + 14, yy + 4, f"{note} shown · every one, with its 7 days, is in the seven-day-trend CSV delivered with this report", 7.6, MUTE)

    # ---------------- components
    def kpis(self, y, tiles, x0=M, total=None):
        n, gap = len(tiles), 9
        w = ((total or (W - 2 * M)) - gap * (n - 1)) / n
        for i, (v, label, sub, tone) in enumerate(tiles):
            x = x0 + i * (w + gap)
            v = figure(v, self.awaited())
            sub = AWAITED_SUB if v == UNKNOWN else sub
            self.card(x, y, w, 66, tone=tone)
            c = self.c
            c.saveState(); clip = c.beginPath(); clip.roundRect(x, y - 66, w, 66, 10); c.clipPath(clip, stroke=0, fill=0)
            c.setFillColor(Color(tone.red, tone.green, tone.blue, .10)); c.circle(x + w - 10, y - 12, 26, stroke=0, fill=1); c.restoreState()
            self.text(x + 12, y - 17, self.fit(label, w - 20, 8.6, True), 8.6, DIM, True)
            col = HexColor("#ff9aa4") if tone == RED else HexColor("#ffd38a") if tone == AMBER else TXT
            self.text(x + 12, y - 41, v, 21, col, True)
            # the tile has room for two lines: wrap at the normal size before making it smaller, never cut
            self.wrap(x + 12, y - 54, sub, w - 20, 7.4, MUTE, leading=8.4, max_lines=2)
        return y - 66 - 12

    def area(self, x, y, w, h, hours, peak, unit):
        # the hours are the UTC day's (as Shadowserver's); the local time of the peak beside it (Settings > Country)
        tz = self.meta.get("tz") or {}
        off = 0 if tz.get("same_as_utc", True) else tz.get("offset_minutes", 0)
        loc = (lambda hh: f"{(hh * 60 + off) // 60 % 24:02d}:{(hh * 60 + off) % 60:02d}")
        sub = f"{unit} per hour (UTC)" + (f" · peak {peak:02d}:00 UTC" if peak is not None else "")
        if off and peak is not None:
            sub += f" ({loc(peak)} {tz.get('city', '')} time)"
        top = self.card(x, y, w, h, "Activity across the day", sub)
        c = self.c
        L, B, R = x + 40, y - h + 26, x + w - 16
        T = top - 16                                    # room for the peak's label above its dot
        mx = max(1, max(hours or [0]))
        if self.awaited() and not any(hours or []):
            self.wrap(x + 14, top - 4, self.none(""), w - 28, 8.5, MUTE); return
        X = lambda i: L + i * (R - L) / 23
        Y = lambda v: B + (T - B) * v / mx
        c.setLineWidth(.5)
        for k in range(5):
            v = mx * k / 4; yy = Y(v)
            c.setStrokeColor(Color(1, 1, 1, .06)); c.line(L, yy, R, yy)
            self.text(L - 6, yy - 3, fmt(v), 7, MUTE, anchor="end")
        for i in range(0, 24, 3):
            self.text(X(i), B - 13, f"{i:02d}:00", 7, MUTE, anchor="middle")
        pts = [(X(i), Y(v)) for i, v in enumerate(hours)]
        # filled area with a vertical gradient
        p = c.beginPath(); p.moveTo(pts[0][0], B)
        for px, py in pts:
            p.lineTo(px, py)
        p.lineTo(pts[-1][0], B); p.close()
        c.setFillColor(Color(.36, .55, .94, .26)); c.drawPath(p, stroke=0, fill=1)
        c.setStrokeColor(HexColor("#7ea6ff")); c.setLineWidth(1.8); c.setLineJoin(1)
        p = c.beginPath(); p.moveTo(*pts[0])
        for pt in pts[1:]:
            p.lineTo(*pt)
        c.drawPath(p, stroke=1, fill=0)
        if peak is not None:
            px, py = pts[peak]
            c.setDash(2, 2); c.setStrokeColor(Color(1, 1, 1, .3)); c.setLineWidth(.6); c.line(px, py, px, B); c.setDash()
            c.setFillColor(TXT); c.setStrokeColor(BLUE); c.setLineWidth(2); c.circle(px, py, 3.6, stroke=1, fill=1)
            anchor = "start" if px < L + 60 else "end" if px > R - 60 else "middle"
            self.text(px + (6 if anchor == "start" else -6 if anchor == "end" else 0), py + 8, f"Peak {peak:02d}:00 · {fmt(hours[peak])}", 7.6, TXT, True, anchor)

    def findings(self, x, y, w, h, items):
        """Every finding in full (no "…", none dropped): the largest size, from 8.8 pt down to 7 pt, at which all of
        them fit the card; the ones that still do not fit are returned, for a page of their own."""
        top = self.card(x, y, w, h, "Key findings", "For this selection")
        room = top - 4 - (y - h + 16)
        font = self.F["r"]
        need = lambda s: sum(len(simpleSplit(self.s(t), font, s, w - 52)) * s * 1.36 + 6 for t in items)
        size = 8.8
        while size > 7 and need(size) > room:
            size = round(size - .2, 2)
        yy, rest = top - 4, []
        for i, t in enumerate(items, 1):
            h_t = len(simpleSplit(self.s(t), font, size, w - 52)) * size * 1.36 + 6
            if rest or yy - h_t < y - h + 16:
                rest.append(t); continue
            c = self.c
            c.setFillColor(Color(.36, .55, .94, .18)); c.roundRect(x + 14, yy - 4, 14, 14, 4, stroke=0, fill=1)
            self.text(x + 21, yy, str(i), 7.6, HexColor("#a9c3ff"), True, "middle")
            yy = self.wrap(x + 36, yy, t, w - 52, size, HexColor("#d6ddee"), leading=size * 1.36) - 6
        if rest:
            self.text(x + w - 14, y - h + 8, f"{len(rest)} more on the next page", 7.4, MUTE, anchor="end")
        return rest

    def bars(self, x, y, w, rows, metric="hosts", n=8, label=lambda r: r["label"], stack=False, row_h=None, bottom=None,
             total=None, noun=""):
        """bottom: no row below it. A label too long for its room wraps and its row grows (2026-11-18: "Accessible GPRS
        Tunneling Protocol (GTP)" was squeezed onto two lines over the next row). total: how many there are in all (the
        server's totals, else the rows given): when fewer are drawn, a last line says "Top N of M <noun>" (2026-11-26:
        the cards cut silently)."""
        rows = [r for r in rows if (r.get(metric) if r.get(metric) is not None else r.get("count"))]
        total = max(total or 0, len(rows))
        rows = rows[:n]
        if not rows:
            self.wrap(x, y - 10, self.none("Nothing for this selection."), w, 8.5, MUTE); return y - 20
        mx = max(r.get(metric) if r.get(metric) is not None else r["count"] for r in rows) or 1

        def names(r):                                   # a word longer than its room breaks, never over the bar
            return hard_lines(self, simpleSplit(self.s(label(r)), self.F["r"], 8.4, w * .44 - 6), self.F["r"], 8.4, w * .44 - 6) or [""]

        if not stack and bottom is not None:
            # the rows that fit; when not all of them do (or more exist than were sent), room for the "Top N of M" line
            hs = [max(row_h or 17, 17 + 10 * (len(names(r)) - 1)) for r in rows]
            fit = lambda lim: next((k for k in range(len(hs)) if y - sum(hs[:k + 1]) < lim), len(hs))
            k = fit(bottom)
            if k < total:
                k = fit(bottom + 12)
            rows = rows[:k]
        yy = y
        for r in rows:
            v = r.get(metric) if r.get(metric) is not None else r["count"]
            if stack:
                yy = self.wrap(x, yy - 9, label(r), w - 50, 8.4, HexColor("#d6ddee"), max_lines=2, leading=10.5) + 10.5
                self.bar(x, yy - 16, w - 50, 5.5, v / mx)
                self.text(x + w, yy - 16, fmt(v), 8.6, TXT, True, "end")
                yy -= (row_h or 26)
            else:
                lw = w * .44
                ll = names(r)
                rh = max(row_h or 17, 17 + 10 * (len(ll) - 1))
                for k, ln in enumerate(ll):
                    self.text(x, yy - 9 - 10 * k, ln, 8.4, HexColor("#d6ddee"))
                self.bar(x + lw, yy - 10, w - lw - 46, 5.5, v / mx)
                self.text(x + w, yy - 9, fmt(v), 8.6, TXT, True, "end")
                yy -= rh
        note = cut(len(rows), total, noun)
        if note:
            self.text(x, yy - 8, f"{note} shown", 7.4, MUTE)
            yy -= 12
        return yy

    def donut(self, x, y, size, rows, unit, w=300, severity=False, total=None, bottom=None, noun="parts"):
        """total: the selection's real total (its events or records): the centre number and every share are of it, and
        what the rows leave out of it is an "Other" part (2026-11-26: the centre and the shares were of the rows sent).
        The legend names every row (the ring draws the 7 biggest apart, the rest in the grey of "Other"); one that does
        not fit above bottom is counted in a last "Other" line, never dropped without saying so."""
        rows = [r for r in rows if r.get("count")]
        sevc = {"critical": HexColor("#ef4444"), "high": HexColor("#f97316"), "medium": HexColor("#f5b54a"), "low": HexColor("#38bdf8"),
                "info": HexColor("#94a3b8"), "unrated": HexColor("#64748b")}
        grey = HexColor("#3a3f4d")
        col = lambda i, p: (grey if p.get("other") else sevc.get(p.get("value"), HexColor("#64748b")) if severity else
                            PALETTE[i % len(PALETTE)])
        if not rows:
            self.wrap(x, y - 10, self.none("Nothing for this selection."), w, 8.5, MUTE); return
        tot = max(total or 0, sum(r["count"] for r in rows))
        missing = other(rows, tot)                         # in the total, in none of the rows sent
        top, rest = rows[:7], sum(r["count"] for r in rows[7:]) + missing
        parts = top + ([{"label": "Other", "count": rest, "other": True}] if rest else [])
        c = self.c
        cx, cy, R, r0 = x + size / 2, y - size / 2, size / 2, size / 2 * .64
        a0 = 90.0
        for i, p in enumerate(parts):
            ext = -360.0 * p["count"] / tot
            c.setFillColor(col(i, p)); c.setStrokeColor(BG); c.setLineWidth(1.2)
            path = c.beginPath(); path.moveTo(cx, cy); path.arcTo(cx - R, cy - R, cx + R, cy + R, a0, ext); path.close()
            c.drawPath(path, stroke=1, fill=1); a0 += ext
        c.setFillColor(CARD); c.circle(cx, cy, r0, stroke=0, fill=1)
        self.text(cx, cy, fmt(tot), 12.5, TXT, True, "middle")
        self.text(cx, cy - 11, unit.upper(), 6.2, MUTE, True, "middle")
        lx, ly, right = x + size + 16, y - 6, x + w
        legend = [dict(r, other=i >= 7) for i, r in enumerate(rows)]
        if missing:
            legend.append({"label": "Other", "count": missing, "other": True})
        step = 13.5
        lab_w = right - lx - 52
        lab = lambda p: self.fit(p.get("label") or p.get("value") or "Unknown", lab_w, 8.2)   # noqa: E731
        if bottom is None:
            room = len(legend)
        else:
            # the lines that fit, a label fitted on two lines taking its extra room (audit 2026-11-27)
            room, yy_ = 0, ly
            for p in legend:
                if yy_ - 8 < bottom:
                    break
                room += 1
                yy_ -= step + self.extra_height(lab(p))
        if room < len(legend):
            # no room for the rest: one last line counts them, never a silent cut
            keep, left = legend[:max(0, room - 1)], legend[max(0, room - 1):]
            n_ = len(left) - (1 if missing else 0)
            keep.append({"label": f"Other: {n_:,} more {noun}" + (", and the rest" if missing else ""),
                         "count": sum(q["count"] for q in left), "other": True})
            legend = keep
        for i, p in enumerate(legend):
            c.setFillColor(col(i, p)); c.roundRect(lx, ly - 7, 7, 7, 2, stroke=0, fill=1)
            ex = self.text(lx + 12, ly - 6.5, lab(p), 8.2, HexColor("#d6ddee"))
            self.text(right, ly - 6.5, pct(p["count"] / tot), 8.2, TXT, True, "end")
            ly -= step + ex
        return ly

    def region_map(self, x, y, w, h, shapes, rows, details, comms):
        """The country's first-level regions, coloured by activity, with their names."""
        if not shapes:
            self.text(x, y - 12, "No region map for this country.", 8.5, MUTE); return
        import unicodedata
        fold = lambda s: unicodedata.normalize("NFKD", str(s or "")).encode("ascii", "ignore").decode()
        norm = lambda s: re.sub(r"[^A-Z]", "", re.sub(r"\b(REGION|PROVINCE|STATE|COUNTY|DISTRICT|GOVERNORATE|PREFECTURE|DEPARTMENT|WILAYA|ATOLL)\b", "", fold(s).upper()))
        keys = {}
        # the map's names and its aliases, as the browser matches them: keys first, then names, then aliases
        for pick in (lambda k, v: [k], lambda k, v: [v.get("name", "")], lambda k, v: list(v.get("aliases") or [])):
            for k, v in shapes["regions"].items():
                for a in pick(k, v):
                    if norm(a):
                        keys.setdefault(norm(a), k)
        byk = {}
        only = next(iter(shapes["regions"]), None) if shapes.get("whole") else None
        for r in rows:
            if only:                                       # the whole country as one area: every row adds to it
                b = byk.setdefault(only, dict(r, count=0, hosts=0))
                b["count"] += r.get("count") or 0; b["hosts"] = (b.get("hosts") or 0) + (r.get("hosts") or 0)
                continue
            k = keys.get(norm(r["value"])) or next((kk for nn, kk in keys.items() if nn and (nn in norm(r["value"]) or norm(r["value"]) in nn)), None)
            if k:
                byk[k] = r
        mx = max([r.get("hosts") or r["count"] for r in byk.values()] or [1])
        # the frame: where the records are when that is clearly smaller than the whole country (islands far apart:
        # Seychelles, Kiribati), as the web maps do by default (region_matches.focus_bbox, regions.js focusBox)
        from region_matches import focus_bbox
        (x0, y0, x1, y1), zoomed = focus_bbox(shapes, {k: (r.get("hosts") or r.get("count") or 0) for k, r in byk.items()})
        kx = math.cos(math.radians((y0 + y1) / 2)); s = min((w - 10) / ((x1 - x0) * kx), (h - 10) / (y1 - y0))
        ox, oy = x + (w - (x1 - x0) * kx * s) / 2, y - h + (h - (y1 - y0) * s) / 2
        P = lambda lo, la: (ox + (lo - x0) * kx * s, oy + (la - y0) * s)
        c = self.c
        labels, dots = [], []
        c.saveState()
        if zoomed:                                        # regions outside the frame are cut at its edge
            clip = c.beginPath(); clip.rect(x, y - h, w, h); c.clipPath(clip, stroke=0, fill=0)
        for k, reg in shapes["regions"].items():
            r = byk.get(k); v = (r.get("hosts") or r["count"]) if r else 0; t = v / mx
            c.setFillColor(Color((91 + 148 * t) / 255, (141 - 70 * t) / 255, (239 - 162 * t) / 255, .28 + .65 * t) if r else Color(1, 1, 1, .05))
            c.setStrokeColor(BG); c.setLineWidth(.8)
            path = c.beginPath(); xs, ys = [], []
            for poly in reg["polys"]:
                for ring in poly:
                    for i, (lo, la) in enumerate(ring):
                        px, py = P(lo, la); xs.append(px); ys.append(py)
                        (path.lineTo if i else path.moveTo)(px, py)
                    path.close()
            c.drawPath(path, stroke=1, fill=1, fillMode=0)
            lx, ly = P(*reg["label"]) if reg.get("label") else ((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2)
            if r and xs and max(xs) - min(xs) < 4 and max(ys) - min(ys) < 4:   # a region too small to see: a dot
                dots.append(((min(xs) + max(xs)) / 2, (min(ys) + max(ys)) / 2, t))
            name = region_name(reg["name"])
            if x <= lx <= x + w and y - h <= ly <= y:
                labels.append((v, lx, ly, name, r))
        for dx, dy, t in dots:
            c.setFillColor(Color((91 + 148 * t) / 255, (141 - 70 * t) / 255, (239 - 162 * t) / 255, .95))
            c.setStrokeColor(TXT); c.setLineWidth(.6); c.circle(dx, dy, 3.2, stroke=1, fill=1)
        c.restoreState()
        if zoomed:
            self.text(x + 4, y - h + 4, "Zoomed to the regions with records", 6.4, MUTE)
        placed = []
        for v, lx, ly, name, r in sorted(labels, key=lambda z: -z[0]):        # busiest first; skip overlapping names
            tw = c.stringWidth(self.s(name), self.F["b"], 6.6)
            # a name near the map's edge is moved in so it stays on the map (2026-11-18: "Tharaka-Nithi" ran into
            # the list of regions beside it)
            lx = min(max(lx, x + tw / 2 + 2), x + w - tw / 2 - 2)
            box = (lx - tw / 2 - 2, ly - 8, lx + tw / 2 + 2, ly + 8)
            if any(not (box[2] < b[0] or box[0] > b[2] or box[3] < b[1] or box[1] > b[3]) for b in placed):
                continue
            placed.append(box)
            c.saveState(); c.setFillColor(TXT); c.setStrokeColor(Color(.03, .04, .07, .9)); c.setLineWidth(2.2)
            t = c.beginText(); t.setTextRenderMode(2); t.setFont(self.F["b"], 6.6); tw = c.stringWidth(self.s(name), self.F["b"], 6.6)
            t.setTextOrigin(lx - tw / 2, ly + 1); t.textOut(self.s(name)); c.drawText(t)
            c.restoreState()
            self.text(lx - tw / 2, ly + 1, name, 6.6, TXT, True)
            if r:
                self.text(lx, ly - 7, fmt(v), 6.2, HexColor("#c9d6ff"), True, "middle")

    def region_tree(self, x, y, w, bottom, regions, details, comms):
        """Each region with its total, and its cities with theirs underneath, before the next region."""
        unit = "devices" if comms else "hosts"
        mx = max([r.get("hosts") or r["count"] for r in regions] or [1]) or 1
        yy, shown = y, 0
        if self.awaited() and not regions:
            return self.wrap(x, y - 9, self.none(""), w, 8.5, MUTE)
        unknown = sum(r.get("hosts") or r["count"] for r in regions if r["value"] == "Unknown region")
        regions = [r for r in regions if r["value"] != "Unknown region"]
        bottom += 12 if unknown else 0                       # room for the line that counts them
        for r in regions:
            det = details.get(r["value"]) or {}
            cities = [c for c in det.get("city_devices", []) if c[1]]
            n_cities = max(det.get("city_devices_total") or 0, len(cities))
            cities = cities[:4]
            more_c = n_cities - len(cities)                  # the cities not listed under it, said (2026-11-26)
            # the names as drawn, measured first: one fitted on two lines makes its line taller (audit 2026-11-27)
            rl = self.fit(r["label"], w * .48, 9.2, True)
            cl = [(self.fit(name, w * .6, 8), n) for name, n in cities]
            need = 17 + self.extra_height(rl) + sum(12 + self.extra_height(t) for t, _ in cl) + (12 if more_c > 0 else 0)
            if yy - need < bottom:
                break
            v = r.get("hosts") or r["count"]
            self.text(x, yy - 9, rl, 9.2, TXT, True)
            self.bar(x + w * .5, yy - 10, w * .5 - 52, 5.5, v / mx)
            self.text(x + w, yy - 9, fmt(v), 9.4, TXT, True, "end")
            yy -= 15 + self.extra_height(rl)
            for t, n in cl:
                self.c.setFillColor(HexColor("#ffd38a")); self.c.circle(x + 7, yy - 6.4, 1.8, stroke=0, fill=1)
                ex = self.text(x + 14, yy - 9, t, 8, HexColor("#c3cbe0"))
                self.text(x + w, yy - 9, units(n, unit), 7.8, DIM, anchor="end")
                yy -= 12 + ex
            if more_c > 0:
                self.text(x + 14, yy - 9, f"+ {more_c:,} more cit{'ies' if more_c != 1 else 'y'}", 7.6, MUTE)
                yy -= 12
            yy -= 4
            self.c.setStrokeColor(Color(1, 1, 1, .05)); self.c.setLineWidth(.5); self.c.line(x, yy + 2, x + w, yy + 2)
            shown += 1
        if shown < len(regions):
            rest = regions[shown:]
            self.text(x, yy - 9, f"+ {len(rest)} more region{'s' if len(rest) != 1 else ''} with {units(sum((r.get('hosts') or r['count']) for r in rest), unit)}", 7.8, MUTE)
            yy -= 12
        if unknown:
            self.text(x, yy - 9, f"Region not known: {units(unknown, unit)}", 7.8, MUTE)
            yy -= 12
        return yy

    def ranking(self, x, y, w, rows, comms, max_rows=10, bottom=None, total=None, more="", described=None):
        """The top list. A row grows with its text (2026-11-18: a long name or a CVE's description was squeezed onto
        extra lines over the bar and the next row): the name wraps; the line beside it (the code, or the issue's
        title) stays beside it when it fits, else goes on its own lines under the name. bottom: no row below it.
        total: how many there are in all (else the rows given): fewer drawn, a last line says "Top N of M" (2026-11-26)."""
        mx = max([r.get("hosts") or r["count"] for r in rows] or [1])
        total = max(total or 0, len(rows))
        if self.awaited() and not rows:
            return self.wrap(x, y - 9, self.none(""), w, 8.5, MUTE)
        c = self.c
        described = described or {}

        def layout(r):
            name = (r.get("title") or r["value"]) if comms else r["value"]
            sub = r["value"] if comms and r.get("title") and r["title"] != r["value"] else (r.get("title") if not comms else "")
            ds = " ".join(str(described.get(r["value"]) or "").split())
            if not comms and sub and ds and " ".join(sub.split()).rstrip(".") in ds:
                # its title is its description's first sentence, printed in full under Explained: once only (2026-11-26)
                sub = "Described under Explained."
            tw = w - 26 - 86                                     # the text's room: the count stands at the right
            nl = simpleSplit(self.s(name), self.F["b"], 9.6, tw) or [""]
            last_w = c.stringWidth(nl[-1], self.F["b"], 9.6)
            sf = self.F["m"] if comms else self.F["r"]
            inline = bool(sub) and c.stringWidth(self.s(sub), sf, 7.8) <= tw - last_w - 8
            sl = [] if inline or not sub else simpleSplit(self.s(sub), sf, 7.4, tw)
            return sub, nl, last_w, inline, sl, 11.5 * (len(nl) - 1) + 9 * len(sl)
        lay = [layout(r) for r in rows[:max_rows]]
        if bottom is not None:
            def fit(lim):
                yy_ = y
                for k, L_ in enumerate(lay):
                    if yy_ - 33 - L_[5] < lim:
                        return k
                    yy_ -= 33 + L_[5]
                return len(lay)
            k = fit(bottom)
            if k < total:                                        # room for the "Top N of M" line
                k = fit(bottom + 12)
            lay = lay[:k]
        yy = y
        for i, (r, (sub, nl, last_w, inline, sl, extra)) in enumerate(zip(rows, lay), 1):
            c.setFillColor(Color(1, 1, 1, .05)); c.roundRect(x, yy - 18, 17, 17, 4, stroke=0, fill=1)
            self.text(x + 8.5, yy - 12, str(i), 8, DIM, True, "middle")
            for k, ln in enumerate(nl):
                self.text(x + 26, yy - 9 - 11.5 * k, ln, 9.6, TXT, True)
            if inline:
                self.text(x + 26 + last_w + 8, yy - 9 - 11.5 * (len(nl) - 1), sub, 7.8, MUTE, mono=comms)
            for k, ln in enumerate(sl):
                self.text(x + 26, yy - 9 - 11.5 * (len(nl) - 1) - 9 * (k + 1), ln, 7.4, MUTE, mono=comms)
            row_top = yy
            yy -= extra                                          # the pills and the bar go below the text
            tx = x + 26
            if not comms:
                if r.get("exploited"):
                    tx = self.pill(tx, yy - 21, "Actively exploited", RED)
                if r.get("cvss") is not None:
                    tx = self.pill(tx, yy - 21, f"CVSS {r['cvss']}", RED if r["cvss"] >= 9 else AMBER if r["cvss"] >= 7 else BLUE)
                if r.get("epss") is not None and r["epss"] >= .1:
                    tx = self.pill(tx, yy - 21, f"EPSS {pct(r['epss'])}", AMBER)
                if r.get("infection"):
                    tx = self.pill(tx, yy - 21, "Infection / category · network communications", RED)
                elif not r.get("cve"):
                    tx = self.pill(tx, yy - 21, "Configuration / exposure", SLATE)
            elif r.get("family"):
                tx = self.pill(tx, yy - 21, "Threat actor" if r["family"].startswith("actor:") else "Malpedia", BLUE)
            elif r.get("title"):
                tx = self.pill(tx, yy - 21, "Looking Glass definition", VIOLET)
            self.bar(tx + 4, yy - 20, x + w - 80 - tx, 5.5, (r.get("hosts") or r["count"]) / mx)
            self.text(x + w, row_top - 10, fmt(r.get("hosts") or r["count"]), 13, TXT, True, "end")
            self.text(x + w, row_top - 20, "devices" if comms else "hosts", 6.8, MUTE, anchor="end")
            yy -= 33
        note = cut(len(lay), total, "infections" if comms else "issues and infections")
        if note:
            yy -= 12 + self.text(x, yy - 4, self.fit(f"{note} shown{' · ' + more if more else ''}", w, 7.4), 7.4, MUTE)
        return yy

    def hero(self, x, y, w, items):
        n = len(items); gw = (w - 8 * (n - 1)) / n
        for i, (v, label, col) in enumerate(items):
            xx = x + i * (gw + 8)
            self.c.setFillColor(Color(1, 1, 1, .035)); self.c.setStrokeColor(Color(1, 1, 1, .06)); self.c.roundRect(xx, y - 40, gw, 40, 8, stroke=1, fill=1)
            self.text(xx + 10, y - 20, figure(v, self.awaited()), 16, col, True)
            self.text(xx + 10, y - 32, self.fit(label, gw - 16, 7.4), 7.4, MUTE)
        return y - 48

    def steps(self, x, y, w, h, rows, unit):
        n = len(rows); gw = (w - 8 * (n - 1)) / max(1, n); mx = max([r["count"] for r in rows] or [1]) or 1
        for i, r in enumerate(rows):
            xx = x + i * (gw + 8)
            self.text(xx + gw / 2, y - 9, figure(fmt(r["count"]), self.awaited()), 8.6, TXT, True, "middle")
            colh = h - 32
            self.c.setFillColor(Color(1, 1, 1, .03)); self.c.roundRect(xx, y - 14 - colh, gw, colh, 5, stroke=0, fill=1)
            bh = max(3, colh * r["count"] / mx) if r["count"] else 0
            c = self.c
            if bh:                                        # a low step: its corners no rounder than it is high
                c.setFillColor(BLUE); c.roundRect(xx, y - 14 - colh, gw, bh, min(5, bh / 2), stroke=0, fill=1)
            if bh > 12:
                c.setFillColor(Color(VIOLET.red, VIOLET.green, VIOLET.blue, .9)); c.roundRect(xx, y - 14 - colh + bh * .5, gw, bh * .5, min(5, bh / 4), stroke=0, fill=1)
            self.text(xx + gw / 2, y - h + 6, self.fit(r["label"], gw, 7.2), 7.2, MUTE, anchor="middle")
        return y - h - 6

    def explanation(self, x, y, w, name, x_, stat, comms, shared_actions=()):
        """One explanation card; returns its height (drawn only when y is given)."""
        kind = x_.get("kind")
        if kind == "cve":
            tags = ([("Actively exploited · CISA KEV", RED)] if x_.get("exploited") else []) + \
                   ([(f"CVSS {x_['cvss']['score']} {str(x_['cvss'].get('severity', '')).lower()}", RED if x_["cvss"]["score"] >= 9 else AMBER if x_["cvss"]["score"] >= 7 else BLUE)] if x_.get("cvss") else []) + \
                   ([(f"EPSS {pct(x_['epss'], 1)}", AMBER if x_["epss"] >= .1 else SLATE)] if x_.get("epss") is not None else [])
            title = (x_.get("kev") or {}).get("name") or ""
        elif x_.get("found") and kind == "actor":
            tags, title = [("Threat actor · Malpedia", AMBER)], x_.get("name", "")
        elif x_.get("found"):
            tags, title = [("Malware family · Malpedia", BLUE)], x_.get("name", "")
        elif x_.get("curated"):
            tags, title = [("Looking Glass definition", VIOLET)], x_.get("title", "")
        elif x_.get("reference"):                  # MISP Galaxy / MITRE ATT&CK (offline_names.py)
            tags, title = [(x_.get("source_label") or "Reference", SLATE)], x_.get("name", "")
        else:
            badge = pdf_refs.unknown_badge(x_)
            tags, title = [(badge, SLATE)], "" if x_.get("title") == badge else name_sources.own_title(x_)
        desc = pdf_refs.printed(x_.get("description") or x_.get("text") or x_.get("reason"))
        if kind != "cve":                          # the source first, so it is never cut off with the text
            src = x_.get("licence_short") or ("Looking Glass definition" if x_.get("curated") else "")
            also = ", ".join(a.get("source_label", "") for a in x_.get("also") or [])
            if src or also:
                desc = f"(Source: {src or 'the reports'}{'; also described by ' + also if also else ''}) {desc}"
        # MITRE ATT&CK: not on the card. Each technique is printed once, in the grouped block after the cards, naming
        # every explained name it covers (the user's rule, 2026-11-26: the same line was printed once per card)
        alert = ""
        if kind == "cve" and x_.get("kev"):
            kv = x_["kev"]
            act = kv.get("action") or ""
            # an action several CVEs share is printed once, after the cards, naming them all
            act_t = (f"CISA's required action for {name} is listed after the explanations." if act in shared_actions
                     else f"Required action: {pdf_refs.kev_action(kv)}") if act else ""
            alert = exploited(kv) + act_t
        # every line kept, the card as tall as its text (2026-11-18: the description stopped at six lines, the notes at
        # three and the CISA box at three, mid-sentence: "…Bitdefender Labs found it on")
        dl = simpleSplit(self.s(desc), self.F["r"], 8.2, w - 24)
        if x_.get("advice"):
            dl += simpleSplit(self.s(name_sources.advice_text(x_)), self.F["r"], 8.2, w - 24)
        # researchers' notes on this name (notes.py), the newest two, a note saved twice once
        notes = {(n.get("role"), n.get("by"), n.get("date"), n.get("text")): n for n in x_.get("notes") or []}
        nt = " ".join(f"Notes shared by {n.get('role') or 'Researcher/TI'}: {n.get('by') or 'a researcher'}"
                      f"{' (' + n['date'] + ')' if n.get('date') else ''}: {n.get('text', '')}"
                      + (f" Combinations: {', '.join(c['code'] for c in n['codes'])}." if n.get("codes") else "")
                      for n in list(notes.values())[:2])
        if nt:
            dl += simpleSplit(self.s(nt), self.F["r"], 8.2, w - 24)
        al = simpleSplit(self.s(alert), self.F["r"], 7.8, w - 36) if alert else []
        tl = simpleSplit(self.s(title), self.F["b"], 8.6, w - 24) if title and title != name else []
        # the heading and the figure beside it as drawn: one fitted on two lines moves the card's content down and
        # makes the card taller (audit 2026-11-27: a long name's second line was drawn over the pills)
        hd = self.fit(name, w * .6, 10.5, True)
        st = self.fit(stat, w * .38, 7.6) if stat else ""
        ex = max(self.extra_height(hd), self.extra_height(st))
        h = 46 + ex + 11 * len(dl) + (20 + 10 * len(al) if al else 0) + 12 * len(tl)
        if y is None:
            return h
        self.card(x, y, w, h)
        tx = x + 12                                 # the name as reported first, as the card's heading; the source after it
        self.text(x + 12, y - 17, hd, 10.5, TXT, True)
        if stat:
            self.text(x + w - 12, y - 17, st, 7.6, HexColor("#a9c3ff"), anchor="end")
        for t, col in tags:
            tx = self.pill(tx, y - 33 - ex, t, col)
        yy = y - 45 - ex
        for ln in tl:
            self.text(x + 12, yy, ln, 8.6, HexColor("#c9d6ff"), True); yy -= 12
        for ln in dl:
            self.text(x + 12, yy, ln, 8.2, HexColor("#d6ddee")); yy -= 11
        if al:
            yy -= 8
            self.c.setFillColor(Color(.94, .36, .42, .12)); self.c.setStrokeColor(Color(.94, .36, .42, .5))
            self.c.roundRect(x + 10, yy - 10 * (len(al) - 1) - 5, w - 20, 10 * len(al) + 6, 6, stroke=1, fill=1)
            for ln in al:
                self.text(x + 18, yy, ln, 7.8, HexColor("#f6c6cb")); yy -= 10
        return h

    def list_card(self, x, y, w, title, items, sub=""):
        """A card of entries printed once each (the ATT&CK techniques, CISA's shared required actions): items =
        [(heading, text)], every line kept. Returns its height (drawn only when y is given)."""
        lay = [(simpleSplit(self.s(hd), self.F["b"], 8.4, w - 24), simpleSplit(self.s(tx), self.F["r"], 8.2, w - 36)) for hd, tx in items]
        h = 46 + (12 if sub else 0) + sum(10.5 * len(a) + 11 * len(b) + 6 for a, b in lay)
        if y is None:
            return h
        top = self.card(x, y, w, h, title, sub or None)
        yy = top - 2
        for a, b in lay:
            for ln in a:
                self.text(x + 12, yy, ln, 8.4, HexColor("#c9d6ff"), True); yy -= 10.5
            for ln in b:
                self.text(x + 24, yy, ln, 8.2, HexColor("#d6ddee")); yy -= 11
            yy -= 6
        return h


def build(d, enr, meta):
    comms = d["platform"] == "comms"
    k = d["kpis"]
    doc = Doc({**meta, "day": d["day"], "awaited": d.get("awaited"), "cities": d.get("cities_map") or [], "tz": d.get("tz")})
    unit = "Events" if comms else "Records"

    # ---------------- page 1: overview
    y = doc.new_page("Overview")
    doc.text(M, y - 4, (("Infections & attacks" if comms else "Exposure & vulnerabilities") + f" · {d['day']}").upper(), 8, HexColor("#a9b8ff"), True)
    y = doc.wrap(M, y - 22, d["findings"][0] if d["findings"] else doc.none("Nothing was reported for this selection."), W - 2 * M - 120, 17, TXT, True, 21, 2) - 4
    tiles = [(fmt(k["devices"]), "Affected devices", "infected or attacking", BLUE), (fmt(k["infections"]), "Infections", "families and categories", VIOLET),
             (fmt(k["multi_infected"]), "Several infections", "devices to clean up first", AMBER), (fmt(k["cross_report"]), "In several reports", "devices seen by more than one report", RED),
             (fmt(k["regions"]), "Regions affected", count(k["networks"], "network"), TEAL), (fmt(k["events"]), "Events", f"{pct(k['share_of_day'], 1)} of the day", SLATE)] if comms else \
            [(fmt(k["hosts"]), "Internet-facing hosts", f"{units(k['services'], 'services')} exposed", BLUE), (fmt(k["vulnerable_hosts"]), "Hosts with an issue",
              f"in these records; {fmt(k['vulnerable_day'])} in all of the day's" if k.get("vulnerable_day", 0) > k["vulnerable_hosts"] else f"{pct(k['vulnerable_hosts'] / max(1, k['hosts']))} of the hosts", AMBER),
             (fmt(k["kev_hosts"]), "Actively exploited", f"{units(k['kev_cves'], 'CVEs')} in CISA KEV", RED), (fmt(k["critical_cves"]), "Critical CVEs", "CVSS 9 or more", VIOLET),
             (fmt(k["multi_issue"]), "Several issues", "largest attack surface", TEAL), (fmt(k["records"]), "Records", f"{pct(k['share_of_day'], 1)} of the day", SLATE)]
    y = doc.kpis(y, tiles)
    if d.get("selection_note"):
        y = doc.wrap(M, y - 2, d["selection_note"], W - 2 * M, 8.5, DIM)
    hgt = y - 30
    cw = (W - 2 * M - 12) * .62
    doc.area(M, y, cw, hgt, d["hours"], d["peak_hour"], unit)
    more = doc.findings(M + cw + 12, y, W - 2 * M - cw - 12, hgt, d["findings"][1:] or [doc.none("No further findings for this selection.")])
    if more:                                        # findings that did not fit the card: in full, on a page of their own
        yy = doc.new_page("Key findings (continued)")
        n0 = len(d["findings"][1:]) - len(more)
        for i, t in enumerate(more, n0 + 1):
            # a finding that does not fit above the footer starts the next page (audit 2026-11-27: the list ran on
            # below the page's edge)
            need = 9 + len(simpleSplit(doc.s(t), doc.F["r"], 9.6, W - 2 * M - 30) or [""]) * 9.6 * 1.38
            if yy - need < 40:
                yy = doc.new_page("Key findings (continued)")
            doc.text(M + 6, yy - 9, f"{i}.", 9, HexColor("#a9c3ff"), True)
            yy = doc.wrap(M + 26, yy - 9, t, W - 2 * M - 30, 9.6, HexColor("#d6ddee")) - 8

    # ---------------- 7-day baseline (the report day against the 7 days before it)
    if (d.get("baseline") or {}).get("days"):
        doc.baseline_page(doc.new_page("7-day baseline"), d, d["baseline"], comms)

    # ---------------- page 2: where and who
    y = doc.new_page("Where and who")
    hh = (y - 30) / 1
    mw = (W - 2 * M - 12) * .62
    if meta.get("nomap"):
        # generated without the map (the reports' regions are not on the selected country's map): the list takes the card
        top = doc.card(M, y, mw, hh, "Regions and cities", "Each region's total, with its cities beneath")
        doc.text(M + 14, top - 2, ("Devices" if comms else "Hosts") + " per region and city", 8, DIM, True)
        doc.text(M + mw - 14, top - 2, "Map left out: these regions are not on the selected country's map", 7.5, MUTE, anchor="end")
        doc.region_tree(M + 14, top - 10, mw - 28, y - hh + 16, d["regions"], d.get("region_details", {}), comms)
    else:
        top = doc.card(M, y, mw, hh, "Regions and cities", "Regions coloured by activity (red is most), with each region's cities beside the map")
        doc.region_map(M + 10, top, mw * .56, hh - (y - top) - 12, meta.get("shapes"), d["regions"], d.get("region_details", {}), comms)
        doc.text(M + mw * .56 + 22, top - 2, ("Devices" if comms else "Hosts") + " per region and city", 8, DIM, True)
        doc.region_tree(M + mw * .56 + 22, top - 10, mw * .44 - 36, y - hh + 16, d["regions"], d.get("region_details", {}), comms)
    x2, w2 = M + mw + 12, W - 2 * M - mw - 12
    h2 = (hh - 12) / 2
    # every share and the centre number of the selection's real total (its events / records), "Other" for what the rows
    # leave out (2026-11-26)
    n_tot = k.get("events") if comms else k.get("records")
    top = doc.card(x2, y, w2, h2, "Sectors (network type)", "By the type of network")
    doc.donut(x2 + 14, top - 2, min(110, h2 - 50), d["sectors"], unit, w2 - 28, total=n_tot, bottom=y - h2 + 8, noun="sectors")
    top = doc.card(x2, y - h2 - 12, w2, h2, "Attack types" if comms else "Report families", f"Share of the {unit.lower()}")
    doc.donut(x2 + 14, top - 2, min(110, h2 - 50), d["attack"] if comms else d["families"], unit, w2 - 28, total=n_tot,
              bottom=y - 2 * h2 - 12 + 8, noun="attack types" if comms else "report families")

    # ---------------- page 3: top threats
    y = doc.new_page("Top infections" if comms else "Top issues")
    rw = (W - 2 * M - 12) * .6
    rows = d["infections"] if comms else sorted(d["issues"] + (d.get("infections_on") or []),        # with the hosts' infections
                                                key=lambda r: (-r["hosts"], not r["exploited"], -(r["cvss"] or 0)))
    top = doc.card(M, y, rw, y - 30, "Top infections" if comms else "Top issues",
                   "Devices per infection" if comms else "Hosts per issue, most hosts first")
    tt = d.get("totals") or {}
    n_rank = tt.get("infections") if comms else ((tt.get("issues") or len(d["issues"])) + (tt.get("infections_on") or len(d.get("infections_on") or [])))
    trend_csv = "every one, with its 7 days, is in the seven-day-trend CSV" if comms else "every issue, with its 7 days, is in the seven-day-trend CSV"
    doc.ranking(M + 14, top, rw - 28, rows, comms, max_rows=int((top - 40) // 33), bottom=38, total=n_rank,
                more=trend_csv if (d.get("baseline") or {}).get("days") else "",
                described={n: (x_ or {}).get("description") for n, x_ in (enr or {}).items()})
    x2, w2 = M + rw + 12, W - 2 * M - rw - 12
    h3 = (y - 30 - 12) / 2
    top = doc.card(x2, y, w2, h3, "Most affected networks", ("Devices" if comms else "Hosts") + " per network")
    doc.bars(x2 + 14, top, w2 - 28, [r for r in d["networks"] if r["value"] != "Unknown network"], n=int((h3 - 50) // 17), bottom=y - h3 + 8,
             total=tt.get("networks"), noun="networks")
    if comms:
        top = doc.card(x2, y - h3 - 12, w2, h3, "Where infected devices connect to", "Events per country of the server contacted")
        doc.bars(x2 + 14, top, w2 - 28, d["destinations"], metric="count", n=int((h3 - 50) // 17), label=lambda r: _country(r["label"]),
                 bottom=y - 2 * h3 - 12 + 8, total=tt.get("destinations"), noun="countries")
    else:
        top = doc.card(x2, y - h3 - 12, w2, h3, "Exposed services", "Hosts per service")
        doc.bars(x2 + 14, top, w2 - 28, d["services"], n=int((h3 - 50) // 17), bottom=y - 2 * h3 - 12 + 8,
                 total=tt.get("services"), noun="services")

    # ---------------- page 4: deeper insight
    y = doc.new_page("Deeper insight")
    cw3 = (W - 2 * M - 24) / 3
    hh = y - 30
    top = doc.card(M, y, cw3, hh, "Devices with several infections" if comms else "Hosts with several issues",
                   "The clean-up priority" if comms else "The largest attack surface")
    mlt = d["multi"]
    yy = doc.hero(M + 14, top, cw3 - 28, [(*units(mlt["devices"] if comms else mlt["hosts"], "devices" if comms else "hosts").split(" "), HexColor("#ffd38a")),
                                          (pct(mlt["share"]), "of the affected devices" if comms else "of the hosts with an issue", TXT)])
    yy = doc.steps(M + 14, yy, cw3 - 28, 92, mlt["by_count"], "devices")
    findings_of = lambda n: "Top findings" + ("" if d.get("awaited") and not n else f" · {units(n, 'combinations')} in all (CSV)")
    doc.text(M + 14, yy - 4, findings_of(mlt.get("combinations", len(mlt["combos"]))), 8.4, DIM, True)
    doc.bars(M + 14, yy - 10, cw3 - 28, mlt["combos"], metric="count", n=5, stack=True, total=mlt.get("combinations"), noun="combinations")
    x2 = M + cw3 + 12
    top = doc.card(x2, y, cw3, hh, "Cross-report analysis", "The same " + ("device seen by different sensors" if comms else "host in several reports"))
    cr = d["cross"]
    yy = doc.hero(x2 + 14, top, cw3 - 28, [(*f"{units(cr['devices'] if comms else cr['hosts'], 'devices' if comms else 'hosts')} in several reports".split(" ", 1), HexColor("#a9c3ff")),
                                           (pct(cr["share"]), "of the devices" if comms else "of the hosts", TXT)])
    from device_note import DEVICE_IP_NOTE              # devices are matched by IP address (review follow-up)
    yy = doc.wrap(x2 + 14, yy - 2, DEVICE_IP_NOTE, cw3 - 28, 7.4, DIM) + 6
    yy = doc.steps(x2 + 14, yy, cw3 - 28, 92, cr["by_count"], "devices")
    doc.text(x2 + 14, yy - 4, findings_of(cr.get("combinations", 0)), 8.4, DIM, True)
    doc.bars(x2 + 14, yy - 10, cw3 - 28, cr.get("combos") or (d["report_pairs"] if comms else cr["pairs"]), metric="count", n=5, stack=True,
             total=cr.get("combinations") if cr.get("combos") else tt.get("report_pairs" if comms else "pairs"),
             noun="combinations" if cr.get("combos") else "pairs")
    x3 = M + 2 * (cw3 + 12)
    h4 = (hh - 12) / 2
    if comms:
        top = doc.card(x3, y, cw3, h4, "Repeat behaviour", "Devices that call home again and again")
        b = d["beacon"]
        yy = doc.hero(x3 + 14, top, cw3 - 28, [(fmt(b["repeating"]), "seen three times or more", HexColor("#cdb9ff")), (fmt(b["regular"]), "at a regular rhythm", HexColor("#ffd38a"))])
        doc.wrap(x3 + 14, yy - 6, f"Typical repeat interval: {b['typical']}. A regular rhythm points to automated malware check-ins." if b["typical"] else
                 doc.none("Not enough repeated contacts to measure a rhythm."), cw3 - 28, 8.4, HexColor("#d6ddee"))
    else:
        top = doc.card(x3, y, cw3, h4, "Kinds of issue", "Vulnerabilities versus configuration and exposure")
        yy = doc.hero(x3 + 14, top, cw3 - 28, [(*units(k["cves"], "different CVEs").split(" ", 1), HexColor("#cdb9ff")), (*units(k["issues"] - k["cves"], "other issues").split(" ", 1), TXT)])
        doc.bars(x3 + 14, yy, cw3 - 28, d["issue_kinds"], metric="count", n=2)
    top = doc.card(x3, y - h4 - 12, cw3, h4, "Severity", "As rated by Shadowserver")
    doc.donut(x3 + 14, top - 2, min(96, h4 - 50), d["severity"], unit, cw3 - 28, severity=True, total=n_tot,
              bottom=y - 2 * h4 - 12 + 8, noun="severities")

    # ---------------- every report of the selection (2026-11-13): none left out, names wrapped, never cut
    reps = [r for r in (d.get("reports") or []) if r.get("hosts") or r.get("count")]
    if reps:
        unit_h = "devices" if comms else "hosts"
        rec_w = "events" if comms else "records"
        ncol, gap, size, lead = 3, 16, 8.4, 10.6
        cw = (W - 2 * M - gap * (ncol - 1)) / ncol
        mx = max(r.get("hosts") or 0 for r in reps) or 1

        def reports_page():
            yy = doc.new_page("Reports")
            doc.text(M, yy - 4, f"EVERY REPORT OF THIS SELECTION ({len(reps)}), RANKED BY {unit_h.upper()}", 8, HexColor("#a9b8ff"), True)
            return yy - 20
        top_y = reports_page()
        col, cy = 0, top_y
        for r in reps:
            lines = simpleSplit(doc.s(r["label"]), doc.F["r"], size, cw - 92)
            h = lead * len(lines) + 14
            if cy - h < 44:                                   # next column, or next page
                col, cy = col + 1, top_y
                if col == ncol:
                    top_y = reports_page(); col, cy = 0, top_y
            x = M + col * (cw + gap)
            ly = cy - 9
            for ln in lines:
                doc.text(x, ly, ln, size, HexColor("#d6ddee")); ly -= lead
            doc.text(x + cw, cy - 9, units(r.get("hosts"), unit_h), 8.6, TXT, True, "end")
            doc.text(x + cw, cy - 19, units(r.get("count"), rec_w), 7.2, MUTE, anchor="end")
            doc.bar(x, ly + lead - 8.5, cw - 92, 4.5, (r.get("hosts") or 0) / mx)
            cy -= h

    # ---------------- explanations
    if enr:
        y = doc.new_page("Explained")
        doc.text(M, y - 4, ("WHAT THE TOP INFECTIONS ARE" if comms else "WHAT THE TOP ISSUES ARE"), 8, HexColor("#a9b8ff"), True)
        y -= 14
        col_w, gap = (W - 2 * M - 12) / 2, 12
        cols = [y, y]
        stats = meta.get("stats", {})
        order = sorted(enr.items(), key=lambda kv: (not kv[1].get("exploited"),)) if not comms else list(enr.items())
        shared = shared_actions(order)

        def place(h):
            nonlocal y, cols
            ci = 0 if cols[0] >= cols[1] else 1
            if cols[ci] - h < 30:
                if cols[1 - ci] - h >= 30:
                    ci = 1 - ci
                else:
                    y = doc.new_page("Explained"); cols = [y, y]; ci = 0
            return ci
        for name, x_ in name_sources.advice_once(order):
            h = doc.explanation(0, None, col_w, name, x_, stats.get(name), comms, shared)
            ci = place(h)
            doc.explanation(M + ci * (col_w + gap), cols[ci], col_w, name, x_, stats.get(name), comms, shared)
            cols[ci] -= h + 10
        # printed once each, after the cards: CISA's required actions that several CVEs share, and every MITRE ATT&CK
        # technique with the names it covers (the user's rule, 2026-11-26: no definition and no technique twice)
        blocks = []
        if shared:
            blocks.append(("CISA's required actions", "Each action once, with the vulnerabilities it applies to",
                           [(f"For {', '.join(cves)}", pdf_refs.kev_action({"action": act})) for act, cves in shared.items()]))
        techs = attack_block(order)
        if techs:
            blocks.append((f"MITRE ATT&CK v{techs[0]} techniques", "Each technique once, with the explained names it is mapped to", techs[1]))
        for title_, sub_, items_ in blocks:
            # a long block is split into cards that fit a column, none of its entries dropped
            while items_:
                k = len(items_)
                while k > 1 and doc.list_card(0, None, col_w, title_, items_[:k], sub_) > y - 30:
                    k -= 1
                h = doc.list_card(0, None, col_w, title_, items_[:k], sub_)
                ci = place(h)
                doc.list_card(M + ci * (col_w + gap), cols[ci], col_w, title_, items_[:k], sub_)
                cols[ci] -= h + 10
                items_ = items_[k:]
                title_ = title_ + (" (continued)" if not title_.endswith("(continued)") else "")
    # ---------------- References (pdf_refs.py, the user 2026-11-18): each explained name's references, then every report
    # of the selection with its page on shadowserver.org, ordered by criticality and flagged with it
    missing = []
    names = {r.get("report") or r.get("value") or r.get("label"): r.get("label") for r in reps}    # by its key, said by its name
    gs = pdf_refs.groups(list(enr.items()) if enr else [], pdf_refs.platform_levels(meta.get("platform_label")),
                         pdf_refs.report_entries(names, missing=missing))
    pdf_refs.draw(doc, gs, pdf_refs.intro_text(gs, missing=[names.get(m) or m for m in missing]))
    return doc.done()


def shared_actions(order):
    """{CISA required action: [CVE, ...]} for the actions two or more explained CVEs share (printed once)."""
    by = {}
    for name, x_ in order:
        act = ((x_ or {}).get("kev") or {}).get("action") if (x_ or {}).get("kind") == "cve" else None
        if act:
            by.setdefault(act, []).append(name)
    return {a: cves for a, cves in by.items() if len(cves) > 1}


def attack_block(order):
    """(version, [(heading, text)]): every MITRE ATT&CK technique of the explained names once, in code order, with the
    names it is mapped to, each after the certainty that holds for it, the strongest first; None when there are none."""
    import attack_map
    items, versions = [], []
    for name, x_ in order:
        att = (x_ or {}).get("attack") or {}
        if att.get("techniques"):
            if att.get("version") and att["version"] not in versions:
                versions.append(att["version"])
            items += [dict(t, report=name) for t in att["techniques"]]
    if not items:
        return None
    out = []
    for g in attack_map.merge_by_id(items):
        tac = (g.get("tactics") or [""])[0]
        said, done = {}, set()                         # certainty -> the names it is the strongest for, in the cards' order
        for x_ in sorted((x_ for x_ in items if x_.get("id") == g.get("id")), key=lambda x_: attack_map._RANK.get(x_.get("certainty"), 9)):
            cert = f"{(x_.get('certainty_label') or x_.get('certainty') or 'Mapped').split(' (')[0]} for"
            if x_["report"] not in done:
                done.add(x_["report"])
                said.setdefault("Known for this malware:" if x_.get("certainty") == "known" else cert, []).append(x_["report"])
        out.append((f"{g.get('id')} {g.get('name') or ''}" + (f" ({tac})" if tac else ""),
                    " ".join(f"{cert} {', '.join(names)}." for cert, names in said.items())))
    return ", ".join(str(v) for v in versions) or "?", out


_COUNTRIES = {
    "NL": "Netherlands", "US": "United States", "DE": "Germany", "GB": "United Kingdom", "UK": "United Kingdom", "FR": "France",
    "IE": "Ireland", "DK": "Denmark", "IL": "Israel", "EU": "Europe (EU)", "CA": "Canada", "SG": "Singapore", "RU": "Russia",
    "CN": "China", "HK": "Hong Kong", "JP": "Japan", "KR": "South Korea", "IN": "India", "AU": "Australia", "BR": "Brazil",
    "SE": "Sweden", "NO": "Norway", "FI": "Finland", "PL": "Poland", "CZ": "Czechia", "AT": "Austria", "CH": "Switzerland",
    "BE": "Belgium", "LU": "Luxembourg", "IT": "Italy", "ES": "Spain", "PT": "Portugal", "RO": "Romania", "BG": "Bulgaria",
    "UA": "Ukraine", "TR": "Türkiye", "AE": "United Arab Emirates", "SA": "Saudi Arabia", "ZA": "South Africa", "NG": "Nigeria",
    "GH": "Ghana", "KE": "Kenya", "EG": "Egypt", "MA": "Morocco", "CI": "Côte d'Ivoire", "SN": "Senegal", "TG": "Togo",
    "BF": "Burkina Faso", "LT": "Lithuania", "LV": "Latvia", "EE": "Estonia", "MD": "Moldova", "SC": "Seychelles", "PA": "Panama",
    "VN": "Vietnam", "TH": "Thailand", "ID": "Indonesia", "MY": "Malaysia", "TW": "Taiwan", "MX": "Mexico", "AR": "Argentina"}


_ISO_NAMES = None


def _country(code):
    """A country's name: the short table above first (familiar forms), then every ISO 3166-1 country (the system's
    iso-codes list, 2026-11-15: the whole world), else the code itself."""
    global _ISO_NAMES
    c = str(code or "").upper()
    if c in _COUNTRIES:
        return _COUNTRIES[c]
    if _ISO_NAMES is None:
        try:
            import json as _json
            with open("/usr/share/iso-codes/json/iso_3166-1.json", encoding="utf-8") as fh:
                _ISO_NAMES = {r["alpha_2"]: r.get("common_name") or r["name"] for r in _json.load(fh)["3166-1"]}
        except (OSError, ValueError, KeyError):
            _ISO_NAMES = {}
        _ISO_NAMES.setdefault("XK", "Kosovo")
    return _ISO_NAMES.get(c, code)
