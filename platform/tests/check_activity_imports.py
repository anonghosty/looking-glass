#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Each module of LG Activity can be the first one imported: alone, in a fresh interpreter. Two modules that import each other can
work in one order and stop the service in the other. No server, no database, no network.
Usage: tests/check_activity_imports.py"""
import os
import subprocess
import sys

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULES = ("activity", "activity_bell", "activity_cases", "activity_figures", "activity_followed", "activity_groups", "activity_names", "activity_patterns", "activity_payload",
           "activity_place", "activity_profile", "activity_story", "activity_switches", "key_box", "key_vault", "location_data", "location_switch", "mmdb_read",
           "offline_networks", "offline_regions", "outside_sources", "pdf_logo", "source_keys", "visitor_report", "visitor_report_pdf",
           "visitor_reports")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


there = {n[:-3] for n in os.listdir(PF) if n.startswith(("activity", "visitor_report")) and n.endswith(".py")}
ok("every activity and visitor_report module is on this check's list", not there - set(MODULES), sorted(there - set(MODULES)))
for name in MODULES:
    r = subprocess.run([sys.executable, "-B", "-c", f"import {name}"], cwd=PF, env={**os.environ, "LG_QUIET": "1"}, capture_output=True,
                       text=True, timeout=120, check=False)
    ok(f"{name} imported first", r.returncode == 0, r.stderr[-600:])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
