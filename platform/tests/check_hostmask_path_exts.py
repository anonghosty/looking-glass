#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A host name whose last label is a country's domain that is also a file type (PATH_EXTS: py sh md pl rb go rs so ps)
is masked as a host, as 96432aa masked it (P10-1, CRITICAL: on staging 6, hostmask.mask("srv_mail.uprava.rs",
role="researcher") gave the name back unchanged, because a name with "_", or after a "/" of a path, counted as a file).
The rule (hostmask.not_a_host): with such an ending, a name is a file only when it has exactly two labels and holds
"_" (run_all.sh, build_x.py); every other one is a host name. In-process, made-up names only.
1. each host name below, alone and inside text: masked to <host> for researchers and for every other masked viewer,
   the name itself never shown;
2. the file names that stay files: two labels with "_", shown as written.
Run: .venv/bin/python tests/check_hostmask_path_exts.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hostmask  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info != "" and not cond else ""), flush=True)


# (the text, the host name in it)
HOSTS = (("srv_mail.uprava.rs", "srv_mail.uprava.rs"), ("relay_01.gov.md", "relay_01.gov.md"),
         ("GET /backup/db.gov.pl", "db.gov.pl"), ("/var/www/intranet.agency.sh", "intranet.agency.sh"),
         ("http://x.example.org/files/portal.minfin.md", "portal.minfin.md"),
         ("mail_gw.health.gov.so", "mail_gw.health.gov.so"), ("ns_1.moh.ps", "ns_1.moh.ps"),
         ("vpn_gw.bank.py", "vpn_gw.bank.py"), ("a_b.c_d.sh", "a_b.c_d.sh"))
FILES = ("run_all.sh", "build_x.py", "make_notes.md")

print("1. Host names ending in a country's domain that is also a file type: masked for every masked viewer")
for text, name in HOSTS:
    for role, who in ((None, "a masked viewer"), ("researcher", "a researcher")):
        got = hostmask.mask(text, role=role)
        ok(f"{text!r} for {who}: <host>, the name not shown", "<host>" in got and name not in got, got)

print("2. File names (two labels, with '_') stay as written")
for name in FILES:
    for role, who in ((None, "a masked viewer"), ("researcher", "a researcher")):
        got = hostmask.mask(f"see {name}", role=role)
        ok(f"{name!r} for {who}: shown as written", name in got and "<host>" not in got, got)

print(f"\n{checks - len(fails)} of {checks} path-ending host checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
