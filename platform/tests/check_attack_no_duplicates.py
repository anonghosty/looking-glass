#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""RULE (the user, 2026-11-19): a MITRE ATT&CK technique or mitigation is never listed twice, anywhere. "Duplicates
need to be checked and guarded": the same technique from several reports, categories or CVEs is one entry with every
reason; each mitigation is once, grouped by its code. Checked on made-up mappings, no database, wherever techniques are
listed: the advisory PDF (and its guard), the names' cards (Technical Details, Executive, services, management), the
plain-text lines (PDFs, CSV), the Executive's tactic view and short IDs, and the advisory page.
Usage: tests/check_attack_no_duplicates.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
os.environ.setdefault("LG_QUIET", "1")
import advisory_pdf as APDF  # noqa: E402
import attack_map as AM  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


def tech(tid, report="", cert="observed", **k):
    return dict({"id": tid, "name": {"T1071.001": "Web Protocols", "T1071.004": "DNS"}.get(tid, "Technique"),
                 "tactics": ["Command and Control"], "certainty": cert, "certainty_label": cert.capitalize(), "status": "reviewed",
                 "desc": "Adversaries may communicate using an application layer protocol.", "report": report,
                 "why_here": f"Looking Glass maps the report “{report}” to this technique.", "why": f"Seen in {report}.",
                 "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                 "defend": [{"id": "M1031", "name": "Network Intrusion Prevention", "text": "Use network signatures."},
                            {"id": "M1037", "name": "Filter Network Traffic", "text": "Filter DNS requests." if tid == "T1071.004" else "Restrict outbound web traffic."}]}, **k)


# the case the user found (2026-11-19): Sinkhole Events, Sinkhole HTTP Referer, IPv6 Sinkhole, Sinkhole DNS Events
TECHS = [tech("T1071.001", "Sinkhole HTTP Referer Events"), tech("T1071.001", "IPv6 Sinkhole Events"),
         tech("T1071.001", "Sinkhole Events"), tech("T1071.004", "Sinkhole Events"), tech("T1071.004", "Sinkhole DNS Events"),
         tech("T1071.004", "Sinkhole DNS Events", category="m0yv")]

print("1. The advisory PDF")
groups = APDF.group_techniques(TECHS)
mits = APDF.group_mitigations(groups)
ok("each technique once", [g["id"] for g in groups] == ["T1071.001", "T1071.004"], str([g["id"] for g in groups]))
ok("…with every report's reason, each once", len(groups[0]["whys"]) == 3 and len(groups[1]["whys"]) == 2)
ok("each mitigation once, grouped and in code order", [m["id"] for m in mits] == ["M1031", "M1037"]
   and mits[0]["techs"] == ["T1071.001", "T1071.004"], str(mits))
ok("…MITRE's different words per technique both kept (M1037: web, DNS)", len(mits[1]["texts"]) == 2)
try:
    APDF.assert_no_duplicates(groups, mits)
    ok("the guard lets the merged list through", True)
except APDF.DuplicateAttack as e:
    ok("the guard lets the merged list through", False, str(e))
for bad, label in (([groups[0], groups[0]], "a technique twice"),
                   ([dict(groups[0], defend=groups[0]["defend"] * 2)], "a mitigation twice inside one technique")):
    try:
        APDF.assert_no_duplicates(bad, [])
        ok(f"the guard refuses {label}", False)
    except APDF.DuplicateAttack:
        ok(f"the guard refuses {label}", True)
try:
    APDF.assert_no_duplicates(groups, mits + mits[:1])
    ok("the guard refuses a mitigation listed twice", False)
except APDF.DuplicateAttack:
    ok("the guard refuses a mitigation listed twice", True)
heads, paras = [], []
real_pc, real_p = APDF.Flow.para_cert, APDF.Flow.para
APDF.Flow.para_cert = lambda self, h, *a, **k: (heads.append(h), real_pc(self, h, *a, **k))[1]
APDF.Flow.para = lambda self, s, *a, **k: (paras.append(s), real_p(self, s, *a, **k))[1]
adv = {"logo": None, "title": "Example CSIRT Security Advisory", "subject": "s", "ref": "ADV-T", "tlp": "TLP:AMBER", "network": "Example Telecom",
       "reports": [], "devices": [], "description": "d", "actions": "a", "header": "h", "labels": [], "impact": [], "kinds_line": "", "recipients": [],
       "attack": {"version": "18.1", "techniques": TECHS}}
meta = {"platform_label": "Advisory", "scope": "s", "header": "h", "selection": "s", "day": "2099-01-01", "generated_by": "t"}
try:
    pdf = APDF.alone(adv, meta)
finally:
    APDF.Flow.para_cert, APDF.Flow.para = real_pc, real_p
ok("the PDF: each technique heading once", sorted(h.split(" ")[0] for h in heads) == ["T1071.001", "T1071.004"] and pdf[:4] == b"%PDF", str(heads))
i_mit = next((k for k, s in enumerate(paras) if s.startswith("For each technique above, MITRE's mitigations")), None)
blocks, cur = {}, None
for s in paras[i_mit + 1:] if i_mit is not None else []:
    if s[:1] == "T" and s[1:5].isdigit():
        ok(f"the PDF's mitigations: {s.split(' ')[0]} has one block", s.split(" ")[0] not in blocks)
        cur = blocks.setdefault(s.split(" ")[0], [])
    elif s[:1] == "M" and s[1:5].isdigit() and cur is not None:
        cur.append(s.split(" ")[0])
want = {t["id"]: sorted({m["id"] for m in t["defend"]}, key=APDF.code_key) for t in groups if t.get("defend")}
ok("the PDF's mitigations, grouped by technique (2026-11-20): one block per technique in code order, each mitigation "
   "once within it, in code order", blocks == want and list(blocks) == sorted(want, key=APDF.code_key)
   and all(len(v) == len(set(v)) for v in blocks.values()) and not any(s.startswith("• M10") for s in paras), str(blocks))
asrc = open(os.path.join(HERE, "advisory.py"), encoding="utf-8").read()
ok("generating the report stops with a message if the guard ever fires", "except advisory_pdf.DuplicateAttack as e:" in asrc)

print("2. Names' cards (Technical Details, Executive, services, management) and the text lines")
merged = AM.merge_by_id([dict(t, report=t["report"]) for t in TECHS])
ok("a card's techniques: each once, every report named", [t["id"] for t in merged] == ["T1071.001", "T1071.004"]
   and merged[0]["reports"] == ["Sinkhole HTTP Referer Events", "IPv6 Sinkhole Events", "Sinkhole Events"], str(merged[0].get("reports")))
ok("…its mitigations once", [m["id"] for m in merged[0]["defend"]] == ["M1031", "M1037"])
ok("…the strongest certainty kept", AM.merge_by_id([tech("T1", cert="possible"), tech("T1", cert="observed")])[0]["certainty"] == "observed")
msrc = open(os.path.join(HERE, "attack_map.py"), encoding="utf-8").read()
ok("card_attack (every card's ATT&CK) merges them", '"techniques": merge_by_id(items) + merge_by_id(known)' in msrc)
att = {"version": "18.1", "techniques": TECHS}
lines = AM.attack_lines(att)
ok("plain-text lines (PDF cards, CSV): each technique once", lines and lines[0].count("T1071.001") == 1 and lines[0].count("T1071.004") == 1, str(lines))
ok("short IDs (CSV cells, Executive card): each once", AM.ids_text(att).count("T1071.001") == 1)
bt = AM.by_tactic(att)
ok("the Executive's tactic view: each once", [t["id"] for t in bt["Command and Control"]] == ["T1071.001", "T1071.004"])

print("2b. Reasons that differ only in a name: one sentence (the user, 2026-11-20: eight near-identical sentences)")
tail = "this device was used for it. 14 IP addresses in this advisory have these affected devices (most often: example-bot)."
reps = ["Sinkhole Events", "Sinkhole HTTP Events", "Sinkhole DNS Events", "IPv6 Sinkhole Events"]
many = [tech("T1071.001", r, why_here=f"Looking Glass maps the report “{r}” to this technique: {tail}") for r in reps]
g1 = APDF.group_techniques(many)[0]
ok("4 reports with the same reason: one sentence naming all 4", len(g1["whys"]) == 1 and all(f"“{r}”" in g1["whys"][0] for r in reps)
   and "the 4 reports" in g1["whys"][0], g1["whys"])
ok("…each report's own figures kept, not added up (For each, 14 IP addresses)", "For each, 14 IP addresses" in g1["whys"][0])
cves = [tech("T1190", "", cve=f"CVE-2099-000{i}", why_here=f"MITRE CTID maps CVE-2099-000{i} to this technique (how attackers exploit it): "
             "attackers can use it. 1 IP address in this advisory has it.") for i in (1, 2)]
ok("two CVEs with the same reason: one sentence", APDF.group_techniques(cves)[0]["whys"] ==
   ["MITRE CTID maps CVE-2099-0001 and CVE-2099-0002 to this technique (how attackers exploit it): attackers can use it. For each, 1 IP address in this advisory has it."])
diff = [tech("T1133", "A", why_here="Looking Glass maps the report “A” to this technique: x. 3 IP addresses in this advisory have these affected devices."),
        tech("T1133", "B", why_here="Looking Glass maps the report “B” to this technique: x. 5 IP addresses in this advisory have these affected devices.")]
ok("different figures stay separate sentences (nothing is hidden)", len(APDF.group_techniques(diff)[0]["whys"]) == 2)
heads, paras = [], []
APDF.Flow.para_cert = lambda self, h, *a, **k: (heads.append(h), real_pc(self, h, *a, **k))[1]
APDF.Flow.para = lambda self, s, *a, **k: (paras.append(s), real_p(self, s, *a, **k))[1]
try:
    APDF.alone(dict(adv, attack={"version": "18.1", "techniques": many}), meta)
finally:
    APDF.Flow.para_cert, APDF.Flow.para = real_pc, real_p
why_lines = [s for s in paras if "maps the" in s]
ok("the PDF: the reason printed once, on one line with its heading", len(why_lines) == 1 and why_lines[0].startswith("Why it is in this advisory"), why_lines)

print("2c. In code order everywhere (the user, 2026-11-20: \"look at the codes, they are not arranged in order\")")
mixed = [tech("T1133", "A"), tech("T1021", "A"), tech("T1071.004", "B"), tech("T1071.001", "B")]
mixed[0]["defend"] = [{"id": "M1042", "name": "x"}, {"id": "M1030", "name": "y"}, {"id": "M1035", "name": "z"}]
gm = APDF.group_techniques(mixed)
ok("the advisory's techniques: T1021, T1071.001, T1071.004, T1133", [x["id"] for x in gm] == ["T1021", "T1071.001", "T1071.004", "T1133"], [x["id"] for x in gm])
ok("…each technique's mitigation codes in order (M1030, M1035, M1042)", [m["id"] for m in gm[-1]["defend"]] == ["M1030", "M1035", "M1042"])
mm = APDF.group_mitigations(gm)
ok("…the mitigations in order, each with its techniques in order", [m["id"] for m in mm] == sorted([m["id"] for m in mm], key=APDF.code_key)
   and all(m["techs"] == sorted(m["techs"], key=APDF.code_key) for m in mm), [(m["id"], m["techs"]) for m in mm])
ok("the cards, the text lines and the short IDs in order", [x["id"] for x in AM.merge_by_id(mixed)] == ["T1021", "T1071.001", "T1071.004", "T1133"]
   and AM.ids_text({"version": "1", "techniques": mixed}).startswith("T1021, T1071.001, T1071.004, T1133")
   and AM.attack_lines({"version": "1", "techniques": mixed})[0].index("T1021") < AM.attack_lines({"version": "1", "techniques": mixed})[0].index("T1133"))

two = {"version": "20.1", "techniques": [
    {"id": "T1059.001", "name": "PowerShell", "certainty": "possible", "kind": "what attackers gain first", "cve": "CVE-2022-41082"},
    {"id": "T1059.001", "name": "PowerShell", "certainty": "possible", "kind": "how attackers exploit it", "cve": "CVE-2022-41082"},
    {"id": "T1078", "name": "Valid Accounts", "certainty": "possible", "kind": "how attackers exploit it", "cve": "CVE-2022-41082"}]}
line = AM.attack_lines(two)[0]
ok("a CVE's technique in two roles: once, with both roles (the release check found T1059.001 twice on one line)",
   line.count("T1059.001") == 1 and "T1059.001 PowerShell: what attackers gain first, how attackers exploit it; T1078 Valid Accounts: how attackers exploit it." in line, line)

both = {"version": "2.0", "software": "Quietbot", "groups": ["Example Group"],
        "techniques": [tech("T1071.001"), tech("T1071.001", cert="known"), tech("T1071.004", cert="known")]}
lines = AM.attack_lines(both)
ok("a technique the report saw that is also known for the malware: once, its line says both; the other known one and the groups stay listed",
   " ".join(lines).count("T1071.001") == 1 and "Observed, known for this malware" in lines[0] and "T1071.004" in lines[1] and "Example Group" in lines[-1], lines)
only = AM.attack_lines(dict(both, techniques=both["techniques"][:2]))
ok("…every known one said above: no empty line for them, the groups kept", " ".join(only).count("T1071.001") == 1 and "Known for this malware" not in " ".join(only)
   and "Example Group" in only[-1], only)
import reports_pdf as RP  # noqa: E402
entry = RP.attack_groups([("quietbot", {"attack": both})])[0]
ok("the PDF's ATT&CK section (\"Each technique once\"): the same entry holds it once", [(i, t.count(i)) for i, t, _names in entry] == [("T1071.001", 1), ("T1071.004", 1)], entry)
# a name stands only after a certainty its own card gives the technique (2026-12-24: "Observed" stood before names only
# known for it). Made-up names: seen; seen and known; only known; possible
three = [("seenbot", {"attack": {"version": "2.0", "techniques": [tech("T1071.001")]}}), ("quietbot", {"attack": both}),
         ("knownbot", {"attack": {"version": "2.0", "software": "Knownbot", "techniques": [tech("T1071.001", cert="known")]}}),
         ("maybebot", {"attack": {"version": "2.0", "techniques": [tech("T1071.001", cert="possible")]}})]
own = {name: {t["certainty"] for t in x["attack"]["techniques"] if t["id"] == "T1071.001"} for name, x in three}


def wrongly_said(said):
    """The names of [(words before the names, [names])] that miss, come twice, or stand after a certainty their card has not."""
    names = [n for _words, ns in said for n in ns]
    return sorted(n for n in own if names.count(n) != 1) + [
        f"{n} after {c}" for words, ns in said for n in ns for c in ("observed", "possible", "known") if c in words.lower() and c not in own[n]]


said = [(text, names) for i, text, names in RP.attack_groups(three)[0] if i == "T1071.001"]
ok("the PDF's ATT&CK section, four names: each only after a certainty of its own card", not wrongly_said(said), (wrongly_said(said), said))
printed = [p.getPlainText() for p in RP.attack_section(three, RP.styles()) if hasattr(p, "getPlainText") and "T1071.001" in p.getPlainText()]
said = [(words, names.split(", ")) for words, names in re.findall(r"([^:]*)Mapped for: ([^.]*)\.", " ".join(printed))]
ok("…as printed too: one line, the code once", len(printed) == 1 and printed[0].count("T1071.001") == 1 and not wrongly_said(said), (wrongly_said(said), printed))
import executive_pdf as XP  # noqa: E402
block = [text for head, text in XP.attack_block(three)[1] if head.startswith("T1071.001")]
said = [(words, names.split(", ")) for words, names in re.findall(r"(Observed|Possible|Known)(?: for this malware:| for) ([^.]*)\.", " ".join(block))]
ok("…the Executive report's list: the same", len(block) == 1 and not wrongly_said(said), (wrongly_said(said), block))
roles = [(c, {"attack": {"version": "2.0", "source": "x", "techniques": [dict(tech("T1190", cert="possible"), kind=k)]}})
         for c, k in (("CVE-2099-0001", "how attackers exploit it"), ("CVE-2099-0002", "what attackers gain first"))]
said = {names[0]: text for i, text, names in RP.attack_groups(roles)[0] if len(names) == 1}
ok("…two CVEs with a role each: each only after its own role", all(k in said.get(c, "") and said[c].count("attackers") == 1 for c, k in
   (("CVE-2099-0001", "how attackers exploit it"), ("CVE-2099-0002", "what attackers gain first"))), said)
printed = " ".join(p.getPlainText() for p in RP.attack_section(roles, RP.styles()) if hasattr(p, "getPlainText") and "T1190" in p.getPlainText())
ok("…printed: the technique's name once, then each role with its CVE, no bracket (L115b)", printed.count("T1190") == 1
   and all(f"{role}. Mapped for: {cve}." in printed for cve, role in (("CVE-2099-0001", "how attackers exploit it"), ("CVE-2099-0002", "what attackers gain first")))
   and "(how" not in printed and "(what" not in printed, printed)
sent = APDF.group_techniques([tech("T1071.001", "Report A"), tech("T1071.001", "Report B", cert="possible")])
ok("the advisory's list: no name in the technique's heading, each source's own reason below it", len(sent) == 1
   and not any("Report" in str(sent[0].get(k)) for k in ("name", "certainty_label")) and [r in " ".join(sent[0]["whys"]) for r in ("Report A", "Report B")] == [True, True], sent)
cards = open(os.path.join(HERE, "static", "js", "mp-cards.js"), encoding="utf-8").read()
rows = open(os.path.join(HERE, "static", "js", "app.js"), encoding="utf-8").read()
ok("the page's card and its CSV: the same, not a second time under Known for this malware",
   "more = known.filter((t) => !seen.has(t.id));" in cards and ".filter((t) => t.certainty === \"known\" && !main.some((m) => m.id === t.id))" in rows)

print("3. The advisory page")
S = os.environ.get("LG_HELD_DIR", "")
p = os.path.join(S, "advisory.js.new") if S and os.path.exists(os.path.join(S, "advisory.js.new")) else os.path.join(HERE, "static", "js", "advisory.js")
js = open(p, encoding="utf-8").read()
ok("what goes to the recipients: one box per technique (mergeOut), every reason listed",
   "for (const t of mergeOut(A.techniques))" in js and "function mergeOut(list)" in js and "t.whys?.length > 1" in js)
ok("…in code order there too (the techniques, the suggested ones, the mitigation codes)", "out.sort((a, b) => codeCmp(a.id, b.id))" in js
   and "A.pending].sort((x, y) => codeCmp(x.id, y.id))" in js and "g.defend.sort(" in js)
ok("…reasons that differ only in a name merged there too (as in the PDF)", "function mergeWhys(whys)" in js
   and "g.whys = mergeWhys(g.whys)" in js and '". For each, $1"' in js)
ok("…each mapping keeps its own Undo", "for (const p of parts)" in js and "key: p.key, action: \"restore\"" in js)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
