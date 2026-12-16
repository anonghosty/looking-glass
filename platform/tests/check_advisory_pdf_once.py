#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The advisory PDF (preview and sent, with its Technical Details and References) prints each thing once where once is
right (the user's rules: an ATT&CK technique or mitigation once in the advisory's own ATT&CK section; references
grouped per name, each address once), and each definition card keeps ALL its own techniques:
1. each definition card lists its own malware's MITRE ATT&CK techniques in full, also one the ATT&CK section or another
   card already lists (the user, 2 Dec: "GO BACK!": as live, 96432aa; two cards naming T1071.001 is not a duplicate),
   and the page check's content rule passes that, but fails one card printing the same ATT&CK line twice;
2. a mitigation several techniques share: MITRE's advice in full once, then "the same as for <technique>, above.";
3. two Shadowserver reports with one page ("Sinkhole Events" and "IPv6 Sinkhole Events"): the page once, with both
   names;
and tests/pdf_pages_check.py's own checks find nothing.
(prod experimental, 2026-11-30: a finding with ticked infections m0yv and android.badbox2 failed all three.)
Made-up data only (documentation addresses, *.example pages), no database, no server.
Run: PYTHONPATH=$(ls -d .venv/lib/python3*/site-packages) ~/lg-shots/venv/bin/python tests/check_advisory_pdf_once.py
LG_PDF_OUT=<folder>: the PDFs are also written there (to look at them)."""
import os
import sys
import tempfile
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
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
        print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
        sys.exit(1)
    # every row of this check reads the PDF's text: none ran, so the suite counts it skipped, never passed (0/0)
    print("SKIPPED: reading the PDF's own text needs pypdfium2 (a maintainer's check, run by LG_SUITE=all)")
    sys.exit(77)

# the checks of tests/pdf_pages_check.py (that file runs its own made-up PDFs when imported: only its functions)
_src = open(os.path.join(HERE, "pdf_pages_check.py"), encoding="utf-8").read().split("\ndef made_up(")[0]
PPC = types.ModuleType("pdf_pages_check_functions")
PPC.__file__ = os.path.join(HERE, "pdf_pages_check.py")
exec(compile(_src, "pdf_pages_check.py", "exec"), PPC.__dict__)  # noqa: S102  (the project's own test file)

import pdf_refs  # noqa: E402
pdf_refs.KNOWN["path"] = os.path.join(tempfile.mkdtemp(), "name_levels.json")     # never the installation's own files
pdf_refs.SEEN["path"] = os.path.join(tempfile.mkdtemp(), "name_kinds.json")
import combo_pdf as CP  # noqa: E402

# ---------------------------------------------------------------- made-up data shaped like the 2026-11-30 case
M1031 = ("Use intrusion detection signatures to block traffic at network boundaries, and look for the known command "
         "and control patterns of this malware.")
TECHS = (("T1071", "Application Layer Protocol"), ("T1071.001", "Web Protocols"), ("T1071.004", "DNS"),
         ("T1095", "Non-Application Layer Protocol"))
techniques = [{"id": tid, "name": nm, "tactics": ["Command and Control"], "certainty": "observed", "certainty_label": "Observed",
               "status": "reviewed", "report": "Sinkhole Events", "desc": f"Adversaries may communicate using {nm}.",
               "why_here": f"Looking Glass maps the report “Sinkhole Events” to this technique: {tid}.",
               "url": f"https://attack.mitre.example/techniques/{tid.replace('.', '/')}/",
               "defend": [{"id": "M1031", "name": "Network Intrusion Prevention", "text": M1031}]} for tid, nm in TECHS]
SS = "https://www.shadowserver.example/what-we-do/network-reporting/"
WHERE = "the devices were seen calling a sinkhole that the Shadowserver Foundation runs, over IPv4 and IPv6"
pairs = (("Sinkhole Events", "IPv6 Sinkhole Events", "sinkhole-events-report/"),
         ("Sinkhole HTTP Events", "IPv6 Sinkhole HTTP Events", "sinkhole-http-events-report/"),
         ("Sinkhole HTTP Referer Events", "IPv6 Sinkhole HTTP Referer Events", "sinkhole-http-referer-events-report/"))
reports = [{"title": t, "url": SS + page, "section": "Infections", "note": WHERE} for a, b, page in pairs for t in (a, b)]
devices = [{"ip": f"192.0.2.{i}", "hostname": "", "ports": [], "reports": ["Sinkhole Events"], "infections": ["m0yv", "android.badbox2"],
            "last": "2099-01-01 10:00", "earlier": []} for i in range(1, 4)]
adv = {"logo": None, "title": "Example CSIRT Security Advisory", "subject": "Infected devices calling sinkholes", "ref": "ADV-T",
       "tlp": "TLP:AMBER", "tlp_short": "limited disclosure", "tlp_text": "Recipients may share it within their organisation.", "network": "Example Telecom", "reports": reports, "devices": devices, "description": "d", "actions": "a",
       "header": "h", "labels": [], "impact": [], "kinds_line": "", "recipients": [], "has_report": True, "insights": False,
       "attack": {"version": "20.1", "techniques": techniques}}


def card(title, own):
    """A Looking Glass definition with its own MITRE ATT&CK techniques (attack_map's shape)."""
    return {"curated": True, "title": title, "updated": "2099-01-01",
            "description": f"{title}: made-up malware for this check, which calls its servers over the web and by DNS.",
            "curated_references": [f"https://malware.example/{title.lower().replace(' ', '-')}"],
            "attack": {"version": "20.1", "techniques": [{"id": tid, "name": nm, "tactics": ["Command and Control"], "certainty": cert,
                                                          "certainty_label": cert.capitalize()} for tid, nm, cert in own]}}


explained = [("m0yv", card("Example M0yv", [("T1071.001", "Web Protocols", "observed")])),
             ("android.badbox2", card("Example BadBox 2", [("T1071.001", "Web Protocols", "observed"), ("T1105", "Ingress Tool Transfer", "known")]))]
d = {"section": "infections", "code": "LG-C-0", "name": "n", "explained": explained, "notes": [], "stats": {}, "ref_levels": {},
     "ref_reports": []}
meta = {"platform_label": "Network communications", "scope": "s", "header": "h", "selection": "s", "day": "2099-01-01",
        "generated_by": "t"}
preview = {"who": "lg-test-advisor", "at": "2099-01-01 09:00 UTC", "ref": "ADV-T"}
out_dir = os.environ.get("LG_PDF_OUT")

for kind, a in (("preview", dict(adv, preview=preview)), ("sent", adv)):
    print(f"the {kind} advisory with its Technical Details and References")
    data = CP.build(d, dict(meta, advisory=a))
    if out_dir:
        with open(os.path.join(out_dir, f"advisory_{kind}.pdf"), "wb") as fh:
            fh.write(data)
    pdf = pdfium.PdfDocument(data)
    pages = [pdf[i].get_textpage().get_text_range() for i in range(len(pdf))]
    text = " ".join(" ".join(pages).split())
    cards = text.split("Example M0yv: made-up malware")[-1]          # the definition cards (Technical Details)
    ok("1. each definition card keeps its own T1071.001 line in full: both cards, as live (no 'listed above')",
       cards.count("T1071.001 Web Protocols · Command and Control · Observed") == 2 and "(listed above)" not in text,
       cards.count("T1071.001 Web Protocols · Command and Control · Observed"))
    ok("…and all its other techniques and the rest of itself: its words and source",
       cards.count("T1105 Ingress Tool Transfer") == 1 and "Example BadBox 2: made-up malware" in text
       and text.count("Source: Looking Glass definition") >= 2)
    ok("2. the shared mitigation's text printed once", text.count(M1031) == 1, text.count(M1031))
    ok("…the other techniques point to it", text.count("M1031 Network Intrusion Prevention: the same as for T1071, above.") == 3)
    refs = "".join("".join(pages[i].split()) for i in range(len(pages)) if "References" in pages[i])
    for a_, b_, page in pairs:
        ok(f"3. {page} listed once in References, with both names", refs.count(SS + page) == 1 and "".join(f"{a_}, {b_}".split()) in refs,
           refs.count(SS + page))
    probs = PPC.attack_duplicates(pdf) + PPC.content_problems(pdf)
    ok("tests/pdf_pages_check.py: no ATT&CK twice, nothing printed twice", probs == [], probs[:6])
    lay = [f"page {i + 1}: {p}" for i in range(len(pdf)) for p in PPC.page_problems(pdf[i])]
    ok("…no text over other text, no '…', nothing off the page", lay == [], lay[:5])

print("the page check's content rule: an ATT&CK line on two DIFFERENT cards is not a repeat; inside ONE card it is")


class _Page:
    def __init__(self, text):
        self.t = text

    def get_textpage(self):
        return self

    def get_text_range(self):
        return self.t


LINE = "ATT&CK v20.1: T1071.001 Web Protocols · Command and Control · Observed"
two_cards = [_Page(f"m0yv\nLooking Glass definition\nm0yv (file infector)\nA file infector. MITRE\n{LINE}\n(suggested).\n"
                   f"vipersoftx\nLooking Glass definition\nViperSoftX\nA stealer. MITRE\n{LINE}\n(suggested).")]
one_card = [_Page(f"m0yv\nLooking Glass definition\nm0yv (file infector)\nA file infector. MITRE\n{LINE}\n{LINE}\n(suggested).")]
ok("…two different cards with the same technique line: no problem", PPC.content_problems(two_cards) == [],
   PPC.content_problems(two_cards))
p1 = PPC.content_problems(one_card)
ok("…one card printing the same ATT&CK line twice: found", len(p1) == 1 and "printed 2 times" in p1[0], p1)

print("one page shared by many long report names: its heading wraps, nothing off the page")
many = [{"title": f"Example Very Long Report Name Number {i} With Several Words Events", "url": SS + "shared-report/",
         "severity": "high", "where": "Infections"} for i in range(8)]
gs = pdf_refs.groups([], {}, many)
doc = CP.AnalystDoc(meta)
pdf_refs.draw(doc, gs, "intro")
data = doc.done()
if out_dir:
    with open(os.path.join(out_dir, "references_long_heading.pdf"), "wb") as fh:
        fh.write(data)
pdf = pdfium.PdfDocument(data)
text = " ".join(" ".join(pdf[i].get_textpage().get_text_range() for i in range(len(pdf))).split())
ok("…one entry, every name in it, the page once", len(gs[-1]["items"]) == 1 and all(m["title"] in text for m in many)
   and "".join(text.split()).count(SS + "shared-report/") == 1)
lay = [f"page {i + 1}: {p}" for i in range(len(pdf)) for p in PPC.page_problems(pdf[i])]
ok("…no text over other text, no '…', nothing off the page", lay == [], lay[:5])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
