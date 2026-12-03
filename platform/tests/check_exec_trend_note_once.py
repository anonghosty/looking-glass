#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Executive report's 7-day trend table (executive_pdf.Doc.baseline_page): what to do about a graded row is printed
once. Two rows with the same grade carry the same note (management.assess: "Investigate now: a new campaign, ..."); the
second row points to the first ("What to do: the same as for <name>, above."), as the other PDFs do (reports_pdf.Once).
(a test system, 2026-11-30: two infections at Danger printed the note twice on one page; tests/pdf_pages_check.py failed.)
Made-up data only, no database, no server.
Run: PYTHONPATH=$(ls -d .venv/lib/python3*/site-packages) ~/lg-shots/venv/bin/python tests/check_exec_trend_note_once.py"""
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
import executive_pdf as EXP  # noqa: E402
import management as M  # noqa: E402
import test_tools  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


pdfium = test_tools.find_pypdfium2()
if pdfium is None:
    if os.environ.get("LG_SUITE") == "all":
        ok("pypdfium2 is there to read the PDF's own text", False)
    else:
        print("  (reading the PDF's own text needs pypdfium2: a maintainer's check, run by LG_SUITE=all)")
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    sys.exit(1 if fails else 0)

# the checks of tests/pdf_pages_check.py (that file runs its own made-up PDFs when imported: only its functions)
_src = open(os.path.join(HERE, "pdf_pages_check.py"), encoding="utf-8").read().split("\ndef made_up(")[0]
PPC = types.ModuleType("pdf_pages_check_functions")
PPC.__file__ = os.path.join(HERE, "pdf_pages_check.py")
exec(compile(_src, "pdf_pages_check.py", "exec"), PPC.__dict__)  # noqa: S102  (the project's own test file)

# made-up rows: two at Danger (+130 % and more), one at Caution, the rest normal; the grades as the server makes them
WEEK = [100, 101, 99, 100, 102, 98, 100]
TODAY = {"examplebot0": 900, "examplebot1": 240, "examplebot2": 235, "examplebot3": 130, "examplebot4": 101}
rows = [{"value": v, "title": f"ExampleBot {v[-1]}", "hosts": n, "count": n, "share": .01} for v, n in TODAY.items()]
grades = {v: M.assess(n, WEEK) for v, n in TODAY.items()}
danger = [v for v, g in grades.items() if g["level"] == "high"]
ok("made-up data: three rows at Danger with one and the same note", len(danger) == 3 and len({grades[v]["note"] for v in danger}) == 1,
   {v: g["label"] for v, g in grades.items()})
d = {"kpis": {"devices": 300}, "infections": rows, "totals": {"infections": len(rows)}}
b = {"days": [f"2099-01-{x:02d}" for x in range(1, 8)], "available": 7, "kpis": {"devices": [300] * 7},
     "items": {v: WEEK for v in TODAY}, "assess": {"kpis": {}, "items": grades}, "scale": []}
doc = EXP.Doc({"platform_label": "Network communications", "scope": "s", "selection": "s", "day": "2099-01-08", "cities": [],
               "tz": None, "generated_by": "t"})
doc.baseline_page(doc.new_page("7-day trend"), d, b, True)
pdf = pdfium.PdfDocument(doc.done())
text = " ".join(" ".join(pdf[i].get_textpage().get_text_range() for i in range(len(pdf))).split())
note = grades[danger[0]]["note"]
ok("the Danger note is printed once", text.count(note) == 1, text.count(note))
ok("…the other Danger rows point to the first one", text.count(f"What to do: the same as for ExampleBot {danger[0][-1]}, above.") == 2, text)
ok("…the Caution row keeps its own note", "Look into it today." in text)
probs = PPC.content_problems(pdf)
ok("tests/pdf_pages_check.content_problems() finds nothing", probs == [], probs[:5])
lay = [f"page {i + 1}: {p}" for i in range(len(pdf)) for p in PPC.page_problems(pdf[i])]
ok("…no text over other text, no '…', nothing off the page", lay == [], lay[:5])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
