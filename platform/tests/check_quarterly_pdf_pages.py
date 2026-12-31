#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A quarterly PDF always moves on (quarterly_pdf.py), with made-up rows in a scratch folder:
1. under a NOT VALID banner and a no-data notice that leave a new page's content well below its usual top, a table row
   taller than a whole page is placed: split over pages, each later part starting "(continued)", no text lost or
   shortened ("…" never drawn), in a handful of pages;
2. the same for a "Read me" sentence taller than a page;
3. a PDF that would pass its page limit stops with PageLimit and a plain message (QUARTERLY_PDF_MAX_PAGES), instead of
   growing while it holds the quarterly and pipeline locks;
4. the rule in the code: a new page starts by telling where its content starts (top_y), and table() and notes() ask it.
Each part runs under a time limit: a part that does not finish fails.
Run: .venv/bin/python tests/check_quarterly_pdf_pages.py"""
import os
import signal
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


class TooLong(Exception):
    pass


def _alarm(_sig, _frm):
    raise TooLong()


signal.signal(signal.SIGALRM, _alarm)
import quarterly_pdf as QP  # noqa: E402

WHY = ("guard 3 failed: the made-up counts in this check do not add up, and the made-up collection example_feed could "
       "not be read in full, so this made-up quarter is marked as not valid on every page of the report; ") * 4
EMPTY = ("No report rows in this made-up quarter: every figure is zero, and the cards and the files say so on every page "
         "of the report, so no chart of zeros stands without this notice; ") * 3


def doc():
    meta = {"quarter": "2099Q1", "platform_label": "Quarterly report", "audience": "management",
            "status": ("NOT VALID", WHY), "made": "made by a check", "generated": "2099-04-01 00:00 UTC",
            "selection": "01 Jan 2099 to 31 Mar 2099", "empty": EMPTY}
    return QP.QDoc(meta)


TALL = " ".join(f"word{i:05d}" for i in range(9000))            # thousands of lines in a narrow column


def run(label, fn, limit=60):
    signal.alarm(limit)
    try:
        return fn(), None
    except TooLong:
        return None, f"did not finish in {limit} s"
    except Exception as exc:                       # noqa: BLE001
        return None, exc
    finally:
        signal.alarm(0)


print("1. A table row taller than a page, under the banners")
d = doc()


def part1():
    y = d.new_page("Section")
    ok("(set-up) the banners leave the content well below the usual top", y < QP.H - QP.M - 140, f"y={y:.0f}")
    d.table(y, "Section", "A table", "made-up", [("Name", 120, "start"), ("Text", 0, "start")],
            [["first", "a short row"], ["tall", TALL], ["after", "a row after it"]])
    return d.done()


pdf, err = run("table", part1)
ok("the table is drawn and the PDF made", pdf is not None and pdf[:4] == b"%PDF", err)
ok(f"...in a handful of pages ({d.page})", 1 <= d.page <= 60, d.page)
joined = " ".join(d.drawn)
ok("...the tall row carries on, '(continued)'", "(continued)" in joined)
ok("...every word of it drawn, none cut", all(f"word{i:05d}" in joined for i in (0, 4500, 8999)))
ok("...never '…'", "…" not in joined)
ok("...the rows before and after it drawn", "a short row" in joined and "a row after it" in joined)

print("2. A 'Read me' sentence taller than a page")
d2 = doc()


def part2():
    y = d2.new_page("Read me")
    d2.notes(y, "Read me", ["A short note.", TALL, "The last note."], "Read me")
    return d2.done()


pdf, err = run("notes", part2)
ok("the notes are drawn and the PDF made", pdf is not None and pdf[:4] == b"%PDF", err)
joined = " ".join(d2.drawn)
ok(f"...in a handful of pages ({d2.page}), every word, '(continued)'", 1 <= d2.page <= 60 and "word08999" in joined
   and "(continued)" in joined and "The last note." in joined, d2.page)

print("3. The page limit")
ok("the limit is in .env (QUARTERLY_PDF_MAX_PAGES), generous by default", hasattr(QP, "PageLimit") and QP._max_pages() >= 200,
   getattr(QP, "_max_pages", lambda: None)())
d3 = doc()
d3.max_pages = 12


def part3():
    y = d3.new_page("Section")
    d3.table(y, "Section", "Many rows", None, [("Name", 0, "start"), ("Count", 90, "end")], [[f"row {i}", str(i)] for i in range(5000)])
    return "finished"


res, err = run("limit", part3)
ok("a PDF past its limit stops with PageLimit", res is None and isinstance(err, getattr(QP, "PageLimit", ())), f"{res} {err!r}")
ok("...whose message says what happened and what to set", "QUARTERLY_PDF_MAX_PAGES" in str(err) and "12" in str(err), str(err))
os.environ["QUARTERLY_PDF_MAX_PAGES"] = "50"
ok("QUARTERLY_PDF_MAX_PAGES is read", getattr(QP, "_max_pages", lambda: None)() == 50)
os.environ.pop("QUARTERLY_PDF_MAX_PAGES")

print("4. The rule in the code")
src = open(QP.__file__, encoding="utf-8").read()
ok("new_page() keeps where its content starts (top_y)", "self.top_y = y" in src)
for fn in ("def table", "def notes"):
    body = src[src.index(fn):]
    body = body[:body.index("\n    def ", 10)] if "\n    def " in body[10:] else body
    ok(f"{fn[4:]}() asks whether it is at a page's top through fresh(), not a fixed height alone", "self.fresh(y)" in body)

print("5. Plain words (2026-12-24)")
import quarterly as Q  # noqa: E402
named = Q.infection_name(Q.infection_key({}, "event4_sinkhole_http", "communication"), {})
ok("a row without an infection is never counted under its report's name as if that were one", named.startswith("No infection named (") and named.endswith(")"), named)
told = open(Q.__file__, encoding="utf-8").read()
told = told[told.index("def guards("):]
told = [ln for ln in told[:told.index("\ndef ", 10)].splitlines() if ln.strip().startswith(("ok(\"", "ok(f\""))]
ok("the accuracy checks are named in plain words (no count_documents, no <=)", len(told) >= 6 and not [ln for ln in told if "count_documents" in ln.split("\", ")[0] or "<=" in ln.split("\", ")[0]], told)
note = QP._read_me({"failed": []}, {"elapsed": [], "noaddr": 0}, {"opened": 2, "cases": 1, "reviews": 3, "waiting": 1}, False)[-1]
tile = src[src.index('"Findings opened", f"'):]
ok("a decision still waiting is asked, not made: the tile and Read me say so (L114)", "more decisions asked (3, 1 of them waiting) than findings" in note
   and "asked" in tile[:300] and "W['waiting'])} waiting" in tile[:300], note)
pages23 = src[src.index("d.new_page(\"Reports and networks\")"):src.index("d.new_page(\"Where and what\")")]
ok("that each card has its own scale is said once, on the first of the two pages with cards side by side, for both",
   src.count("OWN_SCALE,") == 1 and "d.text(M, 36, OWN_SCALE" in pages23 and QP.OWN_SCALE.startswith("Here and on the next page, each card's bars "), QP.OWN_SCALE)

print(f"\n{checks - len(fails)} of {checks} quarterly PDF page checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
