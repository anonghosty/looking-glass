#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""This site's definitions (data/definitions.json) reach the readers that run without the app by the platform's one
rule (reference_data.site_entries): a name shaped like an address, a host name, an e-mail or a hardware address is set
aside and never reaches
1. what a connector sends (connector_payload.know_from) or
2. the quarterly report's infection titles (quarterly._infection_titles);
   the plain names this site defined still do, with their titles;
3. RULE over the platform's code: only reference_data.py and infection_kb.py (through the same rule) read
   data/definitions.json for its names (name_definitions.py writes it for the Definitions page; app.py names its
   path), so no reader can skip the rule.
A temporary installation folder with made-up definitions; nothing real is read or written.
Run: .venv/bin/python tests/check_set_aside_readers.py"""
import json
import os
import re
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


SHAPED = ("pc17.example.org", "nas01.example.net","192.0.2.10", "2001:db8::7", "someone@example.net",
          "00:1a:2b:3c:4d:5e")
PLAIN = {"madeupbot": "Made-up bot (site title)", "otherbot": "Other made-up bot"}
T = tempfile.mkdtemp(prefix="lg-set-aside-readers-")
try:
    shutil.copytree(os.path.join(PLATFORM, "reference"), os.path.join(T, "reference"))
    os.makedirs(os.path.join(T, "data"))
    local = {k: {"title": f"Title of {k}", "description": "made up"} for k in SHAPED}
    local.update({k: {"title": t, "description": "made up"} for k, t in PLAIN.items()})
    with open(os.path.join(T, "data", "definitions.json"), "w", encoding="utf-8") as fh:
        json.dump({"infections": local, "issues": {"192.0.2.11": {"description": "made up"}}}, fh)

    import connector_payload
    import quarterly
    print("1. What a connector sends")
    kb = connector_payload.know_from(T)["kb"]
    ok("no name set aside is in the payload's knowledge", not [k for k in SHAPED if k.lower() in kb], sorted(kb)[:10])
    ok("…the plain names this site defined are, with their titles",
       all((kb.get(k) or {}).get("title") == t for k, t in PLAIN.items()), {k: kb.get(k) for k in PLAIN})
    ok("…and the shipped knowledge is still there", len(kb) > len(PLAIN) + 10, len(kb))

    print("2. The quarterly report's infection titles")
    titles = quarterly._infection_titles(T)
    ok("no name set aside is a title", not [k for k in SHAPED if k.lower() in titles], sorted(titles)[:10])
    ok("…the plain names this site defined are, with their titles", all(titles.get(k) == t for k, t in PLAIN.items()),
       {k: titles.get(k) for k in PLAIN})
    ok("…and the shipped titles are still there", len(titles) > len(PLAIN) + 10, len(titles))
finally:
    shutil.rmtree(T, ignore_errors=True)

print("3. RULE: only the one rule's readers read this site's definitions for their names")
READ = re.compile(r"""(open|_json|load)\([^)\n]*(LOCAL_DEFS_PATH|["']definitions\.json["'])|["']data["']\s*,\s*["']definitions\.json["']""")
ALLOWED = {"reference_data.py": "the one rule (site_entries, site_section)",
           "infection_kb.py": "the app's reader (knowledge_base, issues_kb), through reference_data.site_entries",
           "name_definitions.py": "the Definitions page: reads the file to write a name into it",
           "app.py": "names the path (LOCAL_DEFS_PATH)"}
hits = {}
for top, dirs, files in os.walk(PLATFORM):
    dirs[:] = [d for d in dirs if d not in ("tests", "data", ".venv", ".venvs", "__pycache__", "node_modules", "backups",
                                            "logs", "reference")]
    for f in files:
        if not f.endswith(".py"):
            continue
        rel = os.path.relpath(os.path.join(top, f), PLATFORM).replace(os.sep, "/")
        try:
            src = open(os.path.join(top, f), encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        for i, line in enumerate(src.splitlines(), 1):
            if not line.strip().startswith("#") and READ.search(line):
                hits.setdefault(rel, []).append(i)
ok("the code files were read", len(hits) >= 1, hits)
ok("no other module reads data/definitions.json (each reader goes through reference_data.site_entries)",
   not [r for r in hits if r not in ALLOWED], {r: v for r, v in hits.items() if r not in ALLOWED})
for mod in ("connector_payload.py", "quarterly.py"):
    src = open(os.path.join(PLATFORM, mod), encoding="utf-8").read()
    ok(f"{mod} takes this site's definitions from reference_data.site_section", "reference_data.site_section(" in src)
ok("infection_kb.py (the app's knowledge base) sets names aside by the same rule",
   "reference_data.site_entries(" in open(os.path.join(PLATFORM, "infection_kb.py"), encoding="utf-8").read())

print(f"\n{checks - len(fails)} of {checks} set-aside reader checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
