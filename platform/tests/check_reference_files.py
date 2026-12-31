#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The shipped reference files (reference_data.py): part of the code, in platform/reference/, read only from there.

1. The files: every reference file is in reference/ and is JSON; no code file builds a data/ path for one of them.
2. One reader per file, with a copy in data/ that says otherwise beside the shipped one: the shipped one is what the
   reader gives (ATT&CK rules, pattern fields, product rules, impact flags, report map rules and snapshot, infections).
3. This site's own layers in data/ still apply on top: definitions, pattern fields, product rules; a pattern field
   that names a host stays refused when this site's layer lists it; an administrator's report moves leave the impact
   flags as shipped. The local layer files are named only by the modules listed here, and the routes that write them
   write the audit log.
4. The platform itself (a temporary copy, app.py imported): infections, issues, report definitions, the names shown
   as written and the ATT&CK rules come from reference/ while data/ holds other copies; this site's definitions still
   apply.
5. The release: reference/ is a code folder (stale_files.py), the daily code check reports a changed reference file,
   the release's lists hold every reference file with its SHA-256 and nothing under data/ but the named seeds, and
   platform/.gitignore keeps only those seeds in data/.
6. The update (deploy/update_run.py): copies an earlier release left in data/ are kept in
   data/legacy-reference-<date>/ with a README; one that differs from its release's fingerprint is reported and, when
   git tracks it, put back to the release's own so the update can go on; one git does not track is moved, not lost.
Made-up values only. Usage: tests/check_reference_files.py"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
# every module below is imported from a temporary copy of the platform (its code linked, its data/ a copy), so the
# copies planted in data/ in part 4 never touch the real data/
PLAT = lg_inproc.platform_copy("lg-test-reference")

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info and not cond else ""), flush=True)


NAMES = ("activity_weights.json", "attack_rules.json", "infections.json", "issues.json", "pattern_fields.json", "port_reports.json",
         "product_rules.json", "report_impact.json", "report_map_rules.json", "report_map_snapshot.json", "service_reports.json")
# the only paths a release may ship under platform/data/, each with what it is (a seed the service may replace at run time)
DATA_SEEDS = {"data/report_feed.json": "seed: the report feed this release vouches for (its SHA-256 is in the code)"}
# every module (outside tests/) that names a local layer file; a new one is added here on purpose, after review
# (privacy.py and hostmask.py name definitions.json only in their text, to say that the names shown as written come
# from the shipped files alone and this site's layer is never read there; section 4 checks that they behave so)
LOCAL_LAYERS = {
    "definitions.json": {"app.py", "connector_payload.py", "deploy/update_run.py", "hostmask.py", "infection_kb.py",
                         "lookup_jobs.py", "manage/infections_missing.py", "name_definitions.py", "privacy.py",
                         "quarterly.py", "reference_data.py"},
    "pattern_fields_local.json": {"reference_data.py", "svc_patterns.py"},
    "product_rules_local.json": {"reference_data.py", "svc_patterns.py"},
    "report_map_local.json": {"reference_data.py", "report_map.py"},
}
# the routes that write a local layer, and the audit event each writes
LAYER_AUDIT = {"name_definitions.py": ("definition_saved",),
               "services_kb.py": ("pattern_fields_set", "pattern_fields_reset", "product_rule_added")}


def code_files():
    for top, dirs, files in os.walk(HERE):
        rel_top = os.path.relpath(top, HERE)
        dirs[:] = [d for d in dirs if d not in ("tests", "data", ".venv", ".venvs", "__pycache__", "node_modules",
                                                "backups", "logs", "release_root", "reference")]
        for f in files:
            if f.endswith(".py"):
                yield os.path.normpath(os.path.join(rel_top, f)).replace(os.sep, "/")


def code_lines(text):
    """(number, line) of the code outside comments and triple-quoted strings (a simple reading, enough here)."""
    inside = None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if inside:
            if inside in line:
                inside = None
            continue
        if line.startswith("#"):
            continue
        for q in ('"""', "'''"):
            if line.startswith(q) or re.match(r"^[\w.\[\]]+\s*=\s*" + q, line):
                if line.count(q) == 1:
                    inside = q
                line = ""
                break
        if line:
            yield i, raw


print("1. The files")
try:
    import reference_data as RD
    ok("reference_data.py names the reference files", tuple(RD.NAMES) == NAMES, RD.NAMES)
except ImportError as e:
    RD = None
    ok("reference_data.py is there", False, e)
for n in NAMES:
    p = os.path.join(HERE, "reference", n)
    try:
        d = json.load(open(p, encoding="utf-8"))
        ok(f"reference/{n} is there and is a JSON object", isinstance(d, dict))
    except (OSError, ValueError) as e:
        ok(f"reference/{n} is there and is a JSON object", False, e)
names_rx = "|".join(re.escape(n) for n in NAMES)
pat = re.compile(r"""["']data["']\s*,\s*["'](%s)["']|["']data/(%s)["']""" % (names_rx, names_rx))
hits = []
for rel in code_files():
    if rel in ("deploy/update_run.py",):            # the update's step that keeps an earlier release's copies aside
        continue
    try:
        text = open(os.path.join(HERE, rel), encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    hits += [f"{rel}:{i}" for i, line in code_lines(text) if pat.search(line)]
ok("no code file builds a data/ path for a reference file", not hits, hits[:10])

print("2. One reader per file: the shipped copy wins over a copy in data/")
import attack_map  # noqa: E402
import svc_patterns  # noqa: E402
import advisory  # noqa: E402
import connector_payload  # noqa: E402
import pdf_refs  # noqa: E402
import unused_reports  # noqa: E402
import quarterly  # noqa: E402
import report_map  # noqa: E402

TMP = tempfile.mkdtemp(prefix="lg-test-reference-")
BASE = os.path.join(TMP, "platform")
DATA, REF = os.path.join(BASE, "data"), os.path.join(BASE, "reference")
os.makedirs(DATA)
os.makedirs(REF)
URL = "https://www.shadowserver.org/what-we-do/network-reporting/example-ref-report/"
SHIPPED = {
    "attack_rules.json": {"rules": [{"id": "ref-rule", "match": {"report": "^scan_x$"}, "techniques": ["T1190"],
                                     "certainty": "possible", "role": "exposure", "why": "shipped"}], "names": []},
    "pattern_fields.json": {"reports": {"scan_x": [{"field": "ref_field", "kind": "exact", "label": "Ref field"}]},
                            "all_reports": [], "never": ["hostname"], "never_patterns": []},
    "product_rules.json": {"rules": [{"contains": "RefServer", "product": "RefProduct", "version": False}]},
    "report_impact.json": {"flags": {"rce": {"label": "Ref label", "level": "critical", "text": "Shipped text."}},
                           "reports": {"scan_x": ["rce"]}, "groups": {}},
    "report_map_rules.json": {"overrides": {}, "x_marker": "shipped"},
    "report_map_snapshot.json": {"status": {}, "facts": {}, "events": [],
                                 "reports": {"scan_x": {"title": "Ref title", "url": URL, "severity": "high",
                                                        "section": "Services", "group": "Ref group"}}},
    "infections.json": {"infections": {"refbot": {"title": "Ref Bot"}}},
    "issues.json": {"issues": {"Ref issue": {"description": "Shipped description."}}},
    "service_reports.json": {"reports": {"scan_x": {"title": "Ref report"}}},
    "port_reports.json": {"ports": []},
    "activity_weights.json": {"password": 30},
}
DOCTORED = {
    "attack_rules.json": {"rules": [{"id": "doctored-rule", "match": {"report": ".*"}, "techniques": ["T1110"],
                                     "certainty": "observed", "role": "used", "why": "other"}], "names": []},
    "pattern_fields.json": {"reports": {"scan_x": [{"field": "hostname", "kind": "exact"}]}, "all_reports": [],
                            "never": [], "never_patterns": []},
    "product_rules.json": {"rules": [{"contains": "RefServer", "product": "Doctored", "version": False}]},
    "report_impact.json": {"flags": {"rce": {"label": "Doctored", "level": "low", "text": "Other."}},
                           "reports": {"scan_x": []}, "groups": {}},
    "report_map_rules.json": {"overrides": {}, "x_marker": "doctored"},
    "report_map_snapshot.json": {"status": {}, "facts": {}, "events": [],
                                 "reports": {"scan_x": {"title": "Doctored", "url": URL, "severity": "critical",
                                                        "section": "Intelligence", "group": "Other"}}},
    "infections.json": {"infections": {"refbot": {"title": "Doctored"}, "doctored-host.example.org": {"title": "x"}}},
    "issues.json": {"issues": {"Ref issue": {"description": "Doctored."}}},
    "service_reports.json": {"reports": {"scan_x": {"title": "Doctored"}}},
    "port_reports.json": {"ports": [{"port": 1}]},
    "activity_weights.json": {"password": 1},
}
for n in NAMES:
    json.dump(SHIPPED[n], open(os.path.join(REF, n), "w"))
    json.dump(DOCTORED[n], open(os.path.join(DATA, n), "w"))

try:
    am = attack_map.AttackMap(DATA, None)
    ok("attack_rules.json: the ATT&CK rules are the shipped ones", [r["id"] for r in am.rules().get("rules", [])] == ["ref-rule"],
       am.rules())
except Exception as e:                                  # noqa: BLE001
    ok("attack_rules.json: the ATT&CK rules are the shipped ones", False, repr(e))
P = svc_patterns.Patterns(BASE)
ok("pattern_fields.json: the pattern fields are the shipped ones", [f["field"] for f in P.fields_for("scan_x")] == ["ref_field"],
   P.fields_for("scan_x"))
ok("pattern_fields.json: a field that names a host stays refused", P.never("hostname"))
ok("product_rules.json: the product rules are the shipped ones",
   [r.get("product") for r in P.rules()] == ["RefProduct"], P.rules())
IMP = advisory.Impact(BASE)
ok("report_impact.json: the impact flags are the shipped ones (advisories, analysts' PDFs)",
   (IMP.flag("rce") or {}).get("label") == "Ref label" and IMP.flags_of("scan_x", None) == ["rce"], (IMP.flag("rce"), IMP.flags_of("scan_x", None)))
know = connector_payload.know_from(BASE)
ok("report_impact.json: ...and in what the connectors send", (know["flags"].get("rce") or {}).get("label") == "Ref label", know["flags"])
ok("report_map_snapshot.json: the advisory's report titles are the shipped ones",
   (IMP.reports().get("scan_x") or {}).get("title") == "Ref title", IMP.reports())
ok("report_map_snapshot.json: the PDFs' report severity is the shipped one", pdf_refs.severity_by_url(URL, BASE) == "high",
   pdf_refs.severity_by_url(URL, BASE))
ok("report_map_snapshot.json: the unused reports' map is the shipped one",
   ((unused_reports.report_map(BASE).get("reports") or {}).get("scan_x") or {}).get("title") == "Ref title")
RMAP = report_map.ReportMap(BASE)
ok("report_map_rules.json: the report map's rules are the shipped ones", RMAP.rules().get("x_marker") == "shipped", RMAP.rules())
ok("report_map_snapshot.json: before the first feed, the map is the shipped snapshot",
   ((RMAP.get().get("reports") or {}).get("scan_x") or {}).get("title") == "Ref title")
titles = quarterly._infection_titles(BASE)
ok("infections.json: the quarterly report's infection titles are the shipped ones",
   titles.get("refbot") == "Ref Bot" and "doctored-host.example.org" not in titles, titles)
ok("infections.json: ...and in what the connectors send", (know["kb"].get("refbot") or {}).get("title") == "Ref Bot"
   and "doctored-host.example.org" not in know["kb"], know["kb"])

print("3. This site's own layers still apply on top")
json.dump({"infections": {"refbot": {"title": "Site title"}}}, open(os.path.join(DATA, "definitions.json"), "w"))
ok("a definition of this site overrides the shipped title (quarterly report)", quarterly._infection_titles(BASE).get("refbot") == "Site title")
ok("...and in what the connectors send", (connector_payload.know_from(BASE)["kb"].get("refbot") or {}).get("title") == "Site title")
json.dump({"reports": {"scan_x": {"fields": [{"field": "own_field", "kind": "exact"}, {"field": "hostname", "kind": "exact"}],
                                  "by": "a.researcher", "date": "2026-12-01"}}},
          open(os.path.join(DATA, "pattern_fields_local.json"), "w"))
json.dump({"rules": [{"contains": "OwnServer", "product": "OwnProduct", "version": False}]},
          open(os.path.join(DATA, "product_rules_local.json"), "w"))
P2 = svc_patterns.Patterns(BASE)
got = [f["field"] for f in P2.fields_for("scan_x")]
ok("a researcher's pattern fields replace the shipped ones for the report", "own_field" in got and "ref_field" not in got, got)
ok("...but a field that names a host stays out (this site's layer cannot widen what researchers see)", "hostname" not in got, got)
ok("a researcher's product rule comes first, the shipped ones after", [r.get("product") for r in P2.rules()] == ["OwnProduct", "RefProduct"],
   P2.rules())
json.dump({"overrides": {"scan_x": {"section": "Intelligence", "group": "Reputation: listed or targeted"}}},
          open(os.path.join(DATA, "report_map_local.json"), "w"))
ok("an administrator's report move leaves the impact flags as shipped", advisory.Impact(BASE).flags_of("scan_x", None) == ["rce"])
mentions = {}
for rel in code_files():
    try:
        text = open(os.path.join(HERE, rel), encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    for layer in LOCAL_LAYERS:
        if layer in text:
            mentions.setdefault(layer, set()).add(rel)
for layer, expect in LOCAL_LAYERS.items():
    ok(f"{layer} is named only by the modules listed here", mentions.get(layer, set()) <= expect,
       sorted(mentions.get(layer, set()) - expect))
for mod, events in LAYER_AUDIT.items():
    try:
        text = open(os.path.join(HERE, mod), encoding="utf-8").read()
    except OSError:
        text = ""
    ok(f"{mod}: the routes that write this site's layers write the audit log ({', '.join(events)})",
       all(f'"{ev}"' in text for ev in events))

print("4. The platform itself (a temporary copy)")
try:
    pdata = os.path.join(PLAT, "data")
    shipped_inf = json.load(open(os.path.join(HERE, "reference", "infections.json"), encoding="utf-8"))["infections"]
    shipped_iss = json.load(open(os.path.join(HERE, "reference", "issues.json"), encoding="utf-8"))["issues"]
    shipped_srv = json.load(open(os.path.join(HERE, "reference", "service_reports.json"), encoding="utf-8"))["reports"]
    k_inf = sorted(k for k, v in shipped_inf.items() if isinstance(v, dict) and v.get("title"))[0]
    k_iss = sorted(k for k, v in shipped_iss.items() if isinstance(v, dict) and v.get("description"))[0]
    k_srv = sorted(k for k, v in shipped_srv.items() if isinstance(v, dict) and v.get("title"))[0]
    for n, body in (("infections.json", {"infections": {k_inf: {"title": "Doctored"}, "doctored-host.example.org": {"title": "x"}}}),
                    ("issues.json", {"issues": {k_iss: {"description": "Doctored."}}}),
                    ("service_reports.json", {"reports": {k_srv: {"title": "Doctored"}}}),
                    ("attack_rules.json", DOCTORED["attack_rules.json"])):
        p = os.path.join(pdata, n)
        if os.path.lexists(p):
            os.remove(p)
        json.dump(body, open(p, "w"))
    defs_p = os.path.join(pdata, "definitions.json")
    if os.path.lexists(defs_p):
        os.remove(defs_p)
    import logging  # noqa: E402
    logging.disable(logging.WARNING)
    import app as A  # noqa: E402
    import services  # noqa: E402
    import privacy  # noqa: E402
    ref_dir = os.path.join(PLAT, "reference")
    ok("app: the knowledge base and the issues are read from reference/",
       os.path.dirname(A.KB_PATH) == ref_dir and os.path.dirname(A.ISSUES_PATH) == ref_dir, (A.KB_PATH, A.ISSUES_PATH))
    A._kb["mtime"] = A._ikb["mtime"] = None
    ok("infections.json: the platform's knowledge base is the shipped one",
       (A.knowledge_base().get(k_inf.lower()) or {}).get("title") == shipped_inf[k_inf]["title"]
       and "doctored-host.example.org" not in A.knowledge_base())
    ok("issues.json: the platform's issue definitions are the shipped ones",
       (A.issues_kb().get(k_iss.lower()) or {}).get("description") == shipped_iss[k_iss]["description"])
    ok("service_reports.json: the report definitions are the shipped ones",
       os.path.dirname(services.DEFS_PATH) == ref_dir and (services.report_info(k_srv) or {}).get("title") == shipped_srv[k_srv]["title"],
       services.DEFS_PATH)
    real_info, before = services.report_info, re.compile(r"\s+(Special\s+)?Report$")
    try:
        for title, name in (("DNS Open Resolvers Report", "DNS Open Resolvers"), ("Made-up Hosts Special Report", "Made-up Hosts"),
                            ("Made-up   Hosts  Special   Report ", "Made-up   Hosts"), ("Report of made-up hosts", "Report of made-up hosts")):
            services.report_info = lambda _n, t=title: {"title": t}
            ok(f"a report's name without the word Report: {title!r}", services.official_name("scan_x") == name, services.official_name("scan_x"))
        services.report_info = lambda n: shipped_srv.get(n)
        other = [k for k, v in shipped_srv.items() if v.get("title") and not services.official_name(k).startswith(before.sub("", v["title"].strip()))]
        ok("…every shipped title reads as before", not other, other[:5])
        services.report_info = lambda _n: {"title": "a" + " " * 100_000 + "b"}
        t0 = time.monotonic()
        services.official_name("scan_x")
        ok("…a title with 100,000 blanks inside: answered at once", time.monotonic() - t0 < 1, time.monotonic() - t0)
    finally:
        services.report_info = real_info
    import hostmask  # noqa: E402
    hostmask._SHIPPED.update(at=0.0, names=frozenset())   # the shipped names are read again (privacy._known_names)
    ok("infections.json: a name is shown as written only when the shipped knowledge base (or this site's) defines it",
       "doctored-host.example.org" not in privacy._known_names() and k_inf.lower() in privacy._known_names())
    ok("attack_rules.json: the platform's ATT&CK rules are the shipped ones",
       os.path.realpath(A.ATTACK.rules_dir) == os.path.realpath(ref_dir)
       and "doctored-rule" not in [r.get("id") for r in A.ATTACK.rules().get("rules", [])])
    json.dump({"infections": {k_inf: {"title": "Site title"}}}, open(defs_p, "w"))
    A._kb["mtime"] = None
    ok("this site's definition still overrides the shipped one", (A.knowledge_base().get(k_inf.lower()) or {}).get("title") == "Site title")
except Exception as e:                                  # noqa: BLE001
    ok("the platform copy loads and reads its reference files", False, repr(e))

print("5. The release")
SF = None
try:
    import importlib.util
    spec = importlib.util.spec_from_file_location("lg_sf_ref_check", os.path.join(HERE, "deploy", "stale_files.py"))
    SF = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(SF)
    ok("reference/ is a code folder (the update moves stale ones, the code check compares it)",
       all(SF.in_code_folders(f"reference/{n}", "platform") for n in NAMES))
except Exception as e:                                  # noqa: BLE001
    ok("deploy/stale_files.py loads", False, repr(e))
gi = os.path.join(HERE, ".gitignore")
if os.path.isfile(gi):
    keep = {ln.strip()[1:] for ln in open(gi, encoding="utf-8") if ln.strip().startswith("!data/")}
    ok("platform/.gitignore keeps in data/ only the named seeds", keep <= set(DATA_SEEDS), sorted(keep - set(DATA_SEEDS)))
else:
    ok("platform/.gitignore is there", False)
lst = os.path.join(HERE, ".release_files")
if os.path.isfile(lst) and SF is not None:
    listed = SF.read_list(HERE) or set()
    data_paths = sorted(r for r in listed if r.startswith("data/"))
    ok("the release ships nothing under data/ but the named seeds", set(data_paths) <= set(DATA_SEEDS),
       sorted(set(data_paths) - set(DATA_SEEDS)))
    ok("the release lists every reference file", all(f"reference/{n}" in listed for n in NAMES))
    fp = SF.read_fingerprints(HERE) or {}
    bad = [n for n in NAMES if fp.get(f"reference/{n}") != hashlib.sha256(open(os.path.join(HERE, "reference", n), "rb").read()).hexdigest()]
    ok("the release's fingerprints hold every reference file as shipped", not bad, bad)
else:
    if NO_SKIP:
        ok("the release's lists are here (a release, not a working copy)", False)
    else:
        print("  (no .release_files here: a working copy; the release's lists are checked on a release)")
        NOT_HERE.append("the release's lists (no .release_files here: a working copy; checked on a release)")
try:
    import code_integrity  # noqa: E402
    inst = os.path.join(TMP, "install")
    os.makedirs(os.path.join(inst, "deploy"))
    os.makedirs(os.path.join(inst, "reference"))
    shutil.copy(os.path.join(HERE, "deploy", "stale_files.py"), os.path.join(inst, "deploy", "stale_files.py"))
    for n in NAMES:
        shutil.copy(os.path.join(HERE, "reference", n), os.path.join(inst, "reference", n))
    open(os.path.join(inst, "app.py"), "w").write("# made-up\n")
    code_integrity._SF.pop(os.path.join(inst, "deploy", "stale_files.py"), None)
    code_integrity.stale_files(inst).write_list(inst)
    clean = code_integrity.scan(inst)
    with open(os.path.join(inst, "reference", "report_impact.json"), "a") as fh:
        fh.write("\n")
    changed = code_integrity.scan(inst)
    rels = [f.get("rel") for f in changed.get("findings") or []]
    ok("the daily code check: nothing to report on a reference folder as shipped", not clean.get("findings"), clean.get("findings"))
    ok("the daily code check reports a changed reference file", "reference/report_impact.json" in rels, changed)
except Exception as e:                                  # noqa: BLE001
    ok("the daily code check runs on a made-up installation", False, repr(e))

print("6. The update keeps an earlier release's copies aside")
try:
    sys.path.insert(0, os.path.join(HERE, "deploy"))
    import update_run as UR  # noqa: E402
    proj = os.path.join(TMP, "repo", "platform")
    top = os.path.dirname(proj)
    os.makedirs(os.path.join(proj, "data"))
    same = b'{"issues": {}}\n'
    shipped_inf_b = b'{"infections": {}}\n'
    open(os.path.join(proj, "data", "issues.json"), "wb").write(same)
    open(os.path.join(proj, "data", "infections.json"), "wb").write(shipped_inf_b)
    SF.write_fingerprints(proj, ["data/issues.json", "data/infections.json"])      # the release's list, as it writes it
    G = ["git", "-c", "user.email=check@example.org", "-c", "user.name=check", "-c", "commit.gpgsign=false", "-C", top]
    subprocess.run(G[:-2] + ["init", "-q", top], check=True)
    subprocess.run(G + ["add", "-A"], check=True)
    subprocess.run(G + ["commit", "-q", "-m", "made-up release"], check=True)
    open(os.path.join(proj, "data", "infections.json"), "wb").write(b'{"infections": {"edited-here": {}}}\n')
    open(os.path.join(proj, "data", "pattern_fields.json"), "wb").write(b'{"reports": {}}\n')   # not tracked
    said, audited = [], []

    class FakeRun:
        # update_run.Run's attributes the step reads: by, tag, rid (the request's id, named in the audit entry), status
        by, tag, rid = "a.tester", "v2099.1.1", "0123456789abcdef"
        status = {}

        def say(self, msg, step=None, level="info"):
            said.append((level, msg))

        def cmd(self, args, cwd=None, timeout=300, quiet=False):
            r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            return r.returncode, r.stdout + r.stderr
    UR.audit = lambda *a: audited.append(a)
    UR.replace_state = lambda name, text: said.append(("state", name))
    res = UR.set_aside_reference(FakeRun(), top, project=proj, now=4102444800)
    folder = os.path.join(proj, "data", "legacy-reference-21000101")
    ok("the copies are kept in data/legacy-reference-<date>/ with a README",
       sorted(os.listdir(folder)) == ["README.txt", "infections.json", "issues.json", "pattern_fields.json"], os.listdir(folder))
    ok("...as they were (the changed one included)",
       open(os.path.join(folder, "infections.json"), "rb").read() == b'{"infections": {"edited-here": {}}}\n')
    ok("a copy changed here is reported (log and audit log)", res.get("changed") == ["infections.json", "pattern_fields.json"]
       and any(lv == "bad" and "infections.json" in m for lv, m in said) and audited, (res, audited))
    ok("...and the audit entry names the update request's id", bool(audited) and audited[-1][-1] == "0123456789abcdef", audited)
    ok("...and, tracked by git, put back to the release's own so the update can go on",
       res.get("restored") == ["infections.json"] and open(os.path.join(proj, "data", "infections.json"), "rb").read() == shipped_inf_b
       and not subprocess.run(G + ["status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True).stdout.strip())
    ok("a copy git does not track is moved into the folder, not lost", not os.path.exists(os.path.join(proj, "data", "pattern_fields.json")))
    ok("an unchanged tracked copy stays for the code move (git removes it with the new release)",
       os.path.exists(os.path.join(proj, "data", "issues.json")) and "issues.json" not in res.get("changed", []))
    res2 = UR.set_aside_reference(FakeRun(), top, project=proj, now=4102444800)
    ok("a second run keeps a second copy, never over the first", os.path.exists(os.path.join(folder, "issues.json.2"))
       and open(os.path.join(folder, "infections.json"), "rb").read() == b'{"infections": {"edited-here": {}}}\n', res2)
except Exception as e:                                  # noqa: BLE001
    ok("the update's step that keeps the copies aside runs", False, repr(e))

shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
