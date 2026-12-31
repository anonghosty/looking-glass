#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The activity report's PDF (visitor_report_pdf.py) read back, on the made-up attack of visitor_reports_made_up.py.
1 each receiver's PDF names that receiver on page 1 and holds nothing of another; no "advisory"; a CVE number stays in one line
2 the preview has the preview's line and its picture on every page, the final report on none
3 without insights: no origin, exposure or activity; the hosts, techniques, exploits and references stay
4 the sources' switches off: nothing they said stands in the PDF
5 the logo: the organisation's own; without one, or with one that cannot be read, the Looking Glass mark; one function with the advisory
6 the regions: the Executive report's own map and list, an estimate with source and day beside it, its credit; no town; without a source the country alone
7 management's Executive report, whole and focused: hosts by number, no address
8 what followed a "?": plain text, cut, never a link; nothing that was planted in it stands in a receiver's PDF, final or preview
Reads the PDF with pypdfium2 (without it: skipped; a failure under LG_SUITE=all). No server, no database, no connection.
Run: .venv/bin/python -B tests/check_visitor_report_pdf.py
LG_PDF_OUT=<folder>: the PDFs are also written there (to look at them)."""
import io
import os
import re
import struct
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_tools  # noqa: E402

pdfium = test_tools.find_pypdfium2()
if pdfium is None:
    if os.environ.get("LG_SUITE") == "all":
        print("  FAIL pypdfium2 is there to read the PDF's own text\n\n0/1 passed")
        sys.exit(1)
    print("SKIPPED: reading the PDF's own text needs pypdfium2 (a maintainer's check, run by LG_SUITE=all)")
    sys.exit(77)
import visitor_reports_made_up as M  # noqa: E402

import advisory_pdf  # noqa: E402
import visitor_report_pdf  # noqa: E402

checks, fails, scenes = 0, [], []
PICTURE = 3                                                      # FPDF_PAGEOBJ_IMAGE
PAGES = ("Origin", "Exposure of the attacking hosts", "Events per day")


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


def scene(planted=False, **kw):
    s = M.Scene(**kw)
    s.events += M.behind(s.now) if planted else []
    scenes.append(s)
    ok("ready for the advisor", s.to_advisor() is None)
    return s


def read(data, name):
    """[(text, pictures)] of each page."""
    if os.environ.get("LG_PDF_OUT"):
        with open(os.path.join(os.environ["LG_PDF_OUT"], name), "wb") as f:
            f.write(data)
    doc = pdfium.PdfDocument(data)
    return [(p.get_textpage().get_text_range(), sum(o.type == PICTURE for o in p.get_objects())) for p in doc]


def final(s, key, **words):
    s.save(key, **words)
    s.step(key, "make")
    with zipfile.ZipFile(io.BytesIO(s.file(key).data)) as z:
        return read(z.read(f"{s.code}-{key}_report.pdf"), f"{key}_{len(scenes)}_{len(words)}.pdf")


def whole(pages):
    return " ".join(" ".join(t for t, _n in pages).split())


def png():
    """A small orange picture."""
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 40, 20, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress((b"\0" + b"\xff\x90\x20" * 40) * 20)) + chunk(b"IEND", b"")


def receivers(s):
    print("\n1. What stands in it")
    for key in M.OF:
        pages = final(s, key)
        text, tight = whole(pages), re.sub(r"\s", "", whole(pages))
        others = [w for k, ws in M.OF.items() if k != key for w in (*ws, f"{s.code}-{k}") if re.sub(r"\s", "", w).lower() in tight.lower()] + ([M.STRANGER] if M.STRANGER in tight else [])
        ok(f"{key}: nothing of another receiver", not others, others)
        ok(f"{key}: page 1 names the receiver and the reference", s.part(key)["recipient"] in " ".join(pages[0][0].split()) and f"{s.code}-{key}" in pages[0][0], pages[0][0][:300])
        ok(f"{key}: no \"advisory\", no preview's mark", "advisory" not in text.lower() and "PREVIEW" not in text)
        ok(f"{key}: what to do, what was seen and the references", all(x in text for x in ("Description", "Recommended Actions", "Source hosts", "ATT&CK techniques", visitor_report_pdf.RESEMBLE, "References")), text[:600])
    text = whole(final(s, "BR"))
    tight = re.sub(r"\s", "", text)
    ok("the network's name with its number in brackets", "ExampleHosting(AS64497)" in tight)
    ok("a stranger's request stands as it was sent, as text", "/cgi-bin/luci/;stok=/locale?form=country&country=$(id)" in tight, text[-900:])
    ok("a CVE number stays in one line", all("CVE-2023-1389" in ln for t, _n in final(s, "BR") for ln in t.splitlines() if re.search(r"CVE-20", ln)))
    ok("the tries are said for what they are", "An attempt does not show that the host has this weakness itself, nor that it worked." in text)
    ok("beside a host too: how sure it is", "CVE-2023-1389(Matchespublishedexploit)" in tight)


def preview(s):
    print("\n2. The preview and the final report")
    pages = read(s.file("BR", "preview").data, "preview.pdf")
    ok("every page of the preview has the line", len(pages) > 2 and all("PREVIEW · NOT FOR DISTRIBUTION" in t and f"{s.code}-BR" in t for t, _n in pages), [t[-200:] for t, _n in pages if "PREVIEW" not in t])
    ok("and the picture behind its content", all(n for _t, n in pages), [n for _t, n in pages])
    pages = final(s, "BR")
    ok("the final report has neither, on no page", not any("PREVIEW" in t or "NOT FOR DISTRIBUTION" in t or n for t, n in pages), [n for _t, n in pages])
    ok("its foot says what it is, on every page", all(f"Activity report {s.code}-BR" in " ".join(t.split()) for t, _n in pages))


def insights(s):
    print("\n3. With and without insights")
    full, short = whole(final(s, "BR")), whole(final(s, "BR", insights=False))
    ok("with them the analysis pages are there", all(x in full for x in PAGES), [x for x in PAGES if x not in full])
    ok("without them they are not", not any(x in short for x in PAGES), [x for x in PAGES if x in short])
    ok("the hosts, techniques, exploits and references stay", all(x in short for x in ("Source hosts", M.BR1, "ATT&CK techniques", visitor_report_pdf.RESEMBLE, "CVE-2023-1389", "References")))
    ok("the other look and no name at the top: the same words", whole(final(s, "BR", look="plain", brand="none")).count("Recommended Actions") == full.count("Recommended Actions"))


def switches(s):
    print("\n4. The outside sources")
    ok("attached: what they said is there, and that it is not ours", "outside-words-of-greynoise" in whole(final(s, "DE")).replace(" ", "") and "not verified by us" in whole(final(s, "DE")))
    s.may = []
    text = re.sub(r"\s", "", whole(final(s, "DE")))
    ok("switched off: not a word of theirs", not any(x in text for x in (M.MARK, "AbuseIPDB", "GreyNoise", "InternetDB", "Externalintelligence")))


def logo(s):
    print("\n5. The logo")
    ok("none set: the mark is drawn, no picture", all(n == 0 for _t, n in final(s, "BR")))
    own = scene(logo=png())
    ok("the organisation's own: a picture on page 1 alone", [bool(n) for _t, n in final(own, "BR")][:2] == [True, False])
    bad = scene(logo=b"not a picture")
    pages = final(bad, "BR")
    ok("one that cannot be read stops nothing: the mark", len(pages) > 2 and pages[0][1] == 0)
    ok("the organisation's name above the title", "EXAMPLE CSIRT ACTIVITY REPORT" in " ".join(pages[0][0].split()).upper())
    ok("one function for the advisory and the activity report", "logo_section" in advisory_pdf._logo_section.__code__.co_names)


def regions(s):
    print("\n6. The regions")
    pages = final(s, "BR")
    origin = next(" ".join(t.split()) for t, _n in pages if "Source hosts per region" in t)
    ok("on the page with the map: the region, that it is an estimate, source and day", all(x in origin for x in ("Tocantins", "An estimate: DB-IP City Lite of 2026-12-01", "A region is an estimate of limited accuracy too")), origin[:900])
    links = whole(pages)
    ok("the credit in the References, with its link", all(x in links for x in M.CREDITED) and "GeoNames" not in links, links[-400:])
    home = whole(final(s, "AS64496"))
    ok("the source names another country than the list: the region is not known, and nothing of that source is there", "Source hosts per region" not in home and "Not known" in home and "Elsewhereregion" not in home and M.LOCATOR not in home)
    ok("no town and no point of a host, in no report", not [k for k in M.OF for w in (M.TOWN, *(str(abs(v)) for v in M.POINT)) if w in whole(final(s, k))])
    short = whole(final(s, "BR", insights=False))
    ok("without insights: no region, so no credit", "Tocantins" not in short and M.CREDIT["text"] not in short)
    ok("the platform's own drawings", {"region_map", "region_tree"} <= set(visitor_report_pdf.region_card.__code__.co_names))
    text = whole(final(scene(located={M.BR1: ("BR", "Tocantins")}), "BR"))
    ok("one of two hosts without a region: counted as such", "Region not known: 1 host" in text, text[:900])
    text = whole(final(scene(located={}), "BR"))
    ok("no location source: the country's map, nothing named", "Not known" in text and "Source hosts per region" not in text and M.CREDIT["text"] not in text)


def executive(s):
    print("\n7. Management's Executive report")
    for focus, part in (({}, ""), ({}, "BR"), ({"country": "BR", "region": "Tocantins"}, "")):
        r = s.ask(M.MAX, "summary", {"code": s.code, "focus": focus, "part": part and s.id(part)})
        with zipfile.ZipFile(io.BytesIO(r.data)) as z:
            text = whole(read(z.read(next(n for n in z.namelist() if n.endswith(".pdf"))), f"executive_{part or len(focus)}.pdf"))
        tight = re.sub(r"\s", "", text)
        ok(f"{part or 'the whole attack'}, {focus or 'not focused'}: no address in the PDF", not re.search(r"\d{1,3}(\.\d{1,3}){3}|2001:db8", text) and not [h for h in M.HOSTS if h.split("/")[0] in tight], text[:900])
        ok("hosts by number, the figures, the estimate and the credit", all(x in text for x in ("Host 1", "Source hosts", "Successful sign-ins", "Tocantins", "An estimate: DB-IP City Lite of 2026-12-01", M.CREDITED[0])), text[:900])
        ok("an exploit never without how sure it is", "Requeststhatresembleknownexploits" in tight and "(Matchespublishedexploit)" in tight, text[-1500:])


def behind():
    print("\n8. What followed the \"?\"")
    s = scene(planted=True)
    for key in M.OF:
        s.step(key, "save", "make")
        with zipfile.ZipFile(io.BytesIO(s.file(key).data)) as z:
            both = {"final": z.read(f"{s.code}-{key}_report.pdf"), "preview": s.file(key, "preview").data}
        for name, data in both.items():
            tight = re.sub(r"\s", "", whole(read(data, f"behind_{key}_{name}.pdf")))
            bad = [w for w in (M.OUR_HOST, M.ANA, M.TOKEN, M.STRANGER, *([] if key == "AS64496" else [M.HOME])) if w in M.bare(tight)]
            ok(f"{key}, {name}: nothing that was planted in all its pages", not bad, bad)
            if key == "BR":
                ok(f"{name}: the rest stands there as text, cut", "country=$(id)" in tight and "link.example" in tight and "zzz..." in tight and "z" * 513 not in tight, tight[-1500:])
                ok(f"{name}: it is no link, while the references are", b"link.example" not in data and b"/URI" in data)


try:
    first = scene()
    for part in (receivers, preview, insights, regions, executive, switches, logo):
        part(first)
    behind()
    ok("no connection was made or tried", M.connections == [], M.connections)
finally:
    for x in scenes:
        x.close()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
