#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The services Intel answer (GET /api/kb/service/intel, services_kb.py) for a viewer who does not see hosts (a
researcher): the item text (a pattern's value, a combination's and a cross pattern's "Label: value" items) goes
through the same gate as the names already did (privacy.kept_name: an address written as one, ip_find.literal_spans,
or an e-mail address, masked; anything else as reported). planted7 (2026-12-10): a planted 192.0.2.231 and a mapped
::ffff:192.0.2.234 in "FTP software: ..." items reached researchers.
1. researcher: a dotted and a mapped address in item text masked, in every place item text is listed;
2. researcher: an e-mail address there masked; a product version after a slash, a version glued to a word, a plain
   version and the lasting codes untouched; a four-part number after a version WORD ("24online Version
   <four numbers>", shown here with a documentation address) IS masked: an address to the gate (ip_find._is_version, the maintainer's decision 2026-11-30), here as
   everywhere the gate is used;
3. a viewer who sees hosts (admin, analyst): the answer exactly as gathered;
4. NEGATIVE: the route as it was (names only) leaks both addresses (SKB_OLD=<a services_kb.py> to use that file).
No database, no network, a temporary folder only. Run: tests/check_svc_intel_item_mask.py"""
import copy
import importlib.util
import json
import os
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
from flask import Flask, g  # noqa: E402

import svc_patterns as SP  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


DOTTED, MAPPED, MAIL = "192.0.2.231", "::ffff:192.0.2.234", "j.doe@mail.example"
ITEMS = [f"FTP software: ProFTPD {DOTTED}", f"FTP software: ProFTPD {MAPPED}", f"Banner: contact {MAIL}",
         "Server: Apache/2.4.62", "SSH: OpenSSH_9.6p1", "FTP software: ProFTPD 1.3.8b",
         "Product: 24online Version 198.51.100.8"]
GATHERED = {"report": "scan_ftp", "hosts": 9, "records": 9, "days": 1, "fields": [], "min_hosts": 5,
            "patterns": [{"label": "FTP software", "field": "banner", "kind": "exact",
                          "values": [{"value": f"ProFTPD {DOTTED}", "hosts": 6}, {"value": "Apache/2.4.62", "hosts": 5},
                                     {"value": 21, "hosts": 5}], "shown": 3, "hidden": 0}],
            "combinations": [{"items": list(ITEMS), "records": 9, "hosts": 6, "code": "LG-SC-0123456789"}],
            "combinations_small": 0,
            "across": {"hosts_in_other_reports": 6, "report_sets": [{"reports": ["scan_ftp", "scan_imap"], "hosts": 6}],
                       "cross_patterns": [{"parts": [{"report": "scan_imap", "items": [f"FTP software: ProFTPD {MAPPED}"]}],
                                           "hosts": 6, "code": "LG-X-0123456789",
                                           "carries": {"cves": {"names": [], "total": 0}}}]},
            "sinkholes": {"hosts": 0, "names": []}}

TMP = tempfile.mkdtemp(prefix="lg-svcitem-")
os.makedirs(os.path.join(TMP, "reference"))
with open(os.path.join(TMP, "reference", "pattern_fields.json"), "w") as f:
    json.dump({"reports": {}, "all_reports": [], "never": [], "never_patterns": [], "noise": []}, f)
with open(os.path.join(TMP, "reference", "product_rules.json"), "w") as f:
    json.dump({"rules": []}, f)


class Sintel:
    cache = {"key": "k"}
    title_of = kind_of = None

    def gathered(self, base):
        return copy.deepcopy(GATHERED)


class RMap:
    def get(self):
        return {"reports": {"scan_ftp": {"section": "Services", "title": "Accessible FTP"}}, "status": {}, "events": []}


VIEW = {"hosts": False}
# the request's own viewer is a made-up researcher (the 'definitions' permission), so privacy reads the researcher's
# form of the rules itself: no masker is set or stubbed here (tests/check_no_masking_stubs.py)
RESEARCHER = {"user": "lg-test-researcher", "role": "researcher", "perms": ["definitions"]}   # a reserved test name


def client(path, name):
    spec = importlib.util.spec_from_file_location(name, path) if path else None
    if path is None:
        src = open(os.path.join(PLAT, "services_kb.py"), encoding="utf-8").read()
        new = ('            out = _items_kept(privacy.kept_names_in(out, names=("name", "value")))\n')
        ok("NEGATIVE setup: the fixed line is in services_kb.py (to put the old one back)", new in src)
        spec = importlib.util.spec_from_loader(name, loader=None)
        mod = importlib.util.module_from_spec(spec)
        mod.__file__ = os.path.join(PLAT, "services_kb.py")
        exec(compile(src.replace(new, '            out = privacy.kept_names_in(out, names=("name",))\n'), name, "exec"), mod.__dict__)
    else:
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    mod.viewer_sees_hosts = lambda: VIEW["hosts"]
    app = Flask(name)

    @app.before_request
    def _signed_in():
        g.user = dict(RESEARCHER)
    ctx = {"report_map": RMap(), "svc_store": None, "load_day": lambda: None, "report_info": lambda n: {}, "notes": None,
           "allowed": lambda: True, "cve_card": lambda n: {}, "issues_kb": lambda: {}, "collections": lambda: ["scan_ftp"],
           "patterns": SP.Patterns(TMP), "services_intel": Sintel(), "change_allowed": lambda: True, "fresh": lambda: True,
           "audit": None, "user": lambda: {"user": "made-up-researcher"}}
    mod.install(app, ctx)
    return app.test_client()


def get(c):
    r = c.get("/api/kb/service/intel?name=scan_ftp")
    return r.status_code, r.get_json()


new_c = client(os.path.join(PLAT, "services_kb.py"), "services_kb_new")
print("1. A researcher: addresses in item text masked")
VIEW["hosts"] = False
st, j = get(new_c)
s = json.dumps(j)
ok("the answer: 200", st == 200, st)
ok(f"the dotted address ({DOTTED}) nowhere in the answer", DOTTED not in s, s)
ok(f"the mapped address ({MAPPED}) nowhere in the answer, nor its IPv4 192.0.2.234", "192.0.2.234" not in s and "ffff" not in s, s)
items = j["combinations"][0]["items"]
ok("a combination's items: the address replaced, the label and product kept",
   items[0].startswith("FTP software: ProFTPD ") and DOTTED not in items[0] and items[1].startswith("FTP software: ProFTPD "), items)
ok("a pattern's value: the address replaced", j["patterns"][0]["values"][0]["value"].startswith("ProFTPD ") and DOTTED not in
   j["patterns"][0]["values"][0]["value"], j["patterns"][0]["values"][0])
ok("a cross pattern's items: the mapped address replaced",
   "192.0.2.234" not in json.dumps(j["across"]["cross_patterns"]), j["across"]["cross_patterns"])
print("2. A researcher: everything else as reported")
ok("an e-mail address in item text masked", MAIL not in s and "mail.example" not in s, items[2])
ok("a product version after a slash (Apache/2.4.62) untouched, in items and in a value",
   "Server: Apache/2.4.62" in items and j["patterns"][0]["values"][1]["value"] == "Apache/2.4.62", items)
ok("a version glued to a word (OpenSSH_9.6p1) and a plain version (ProFTPD 1.3.8b) untouched",
   "SSH: OpenSSH_9.6p1" in items and "FTP software: ProFTPD 1.3.8b" in items, items)
ok("a number value untouched (21)", j["patterns"][0]["values"][2]["value"] == 21)
ok("a four-part number after a version WORD (24online Version 198.51.100.8) IS masked: the gate's rule, ip_find._is_version "
   "(the maintainer, 2026-11-30); the text around it kept",
   "198.51.100.8" not in s and any(i.startswith("Product: 24online Version ") for i in items), items)
ok("the lasting codes and the counts untouched", j["combinations"][0]["code"] == "LG-SC-0123456789"
   and j["across"]["cross_patterns"][0]["code"] == "LG-X-0123456789" and j["combinations"][0]["hosts"] == 6)
print("3. A viewer who sees hosts (admin, analyst): the answer as gathered")
VIEW["hosts"] = True
st, j = get(new_c)
ok("exactly what gathered() gave", st == 200 and j == json.loads(json.dumps(GATHERED)), j)
print("4. NEGATIVE: the route as it was leaks both addresses")
VIEW["hosts"] = False
old_c = client(os.environ.get("SKB_OLD") or None, "services_kb_old")
st, j = get(old_c)
s = json.dumps(j)
ok(f"the old route ({os.environ.get('SKB_OLD') or 'names only, rebuilt from this file'}): {DOTTED} and 192.0.2.234 in its answer",
   st == 200 and DOTTED in s and "192.0.2.234" in s, s)

import shutil  # noqa: E402
shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
