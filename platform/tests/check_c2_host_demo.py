#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""P04-1: the C2 rule (privacy.mask_event: a sinkhole report's http_host shown as reported to researchers and
management) never applies in demo mode. In demo mode a management account, and an account that holds every
permission an administrator can give (management and definitions included), get http_host masked: '<host>'.
Out of demo mode the rule is unchanged: management and researchers see the C2 domain as reported; any other viewer
gets '<host>'. Made-up values only (example.net names); no database, no server.
Run: .venv/bin/python tests/check_c2_host_demo.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import privacy as P  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


class Asns:
    def alias(self, a):
        return "Telco 1" if a else ""


P.HostRefs("check-c2-host-demo")
C2 = "c2-panel.example.net"
EV = {"timestamp": "2026-11-20T10:00:00Z", "source": "event4_sinkhole_http", "category": "event4_sinkhole_http",
      "src_ip": "192.0.2.17", "dst_ip": "198.51.100.40", "src_asn": "64500", "dst_asn": "64501", "http_host": C2}
ADMIN_PERMS = {"users", "settings", "audit", "view", "management", "definitions", "networks", "advisory"}
ROWS = (
    # (label, viewer, expected http_host)
    ("management, demo", {"perms": {"management"}, "role": "management", "demo": True}, "<host>"),
    ("admin perms, demo", {"perms": set(ADMIN_PERMS), "role": "admin", "demo": True}, "<host>"),
    ("researcher, demo", {"perms": {"definitions", "networks"}, "role": "researcher", "demo": True}, "<host>"),
    ("management, not demo (the C2 rule)", {"perms": {"management"}, "role": "management", "demo": False}, C2),
    ("researcher, not demo (the C2 rule)", {"perms": {"definitions", "networks"}, "role": "researcher", "demo": False}, C2),
    ("external, not demo", {"perms": {"view"}, "role": "external", "demo": False}, "<host>"),
)
print("P04-1: a sinkhole report's http_host in demo mode")
for label, viewer, want in ROWS:
    got = P.mask_event(dict(EV), Asns(), viewer=viewer).get("http_host")
    ok(f"{label}: http_host is {want!r} ({got!r})", got == want, got)
print(f"{checks} checks, {len(fails)} failed" + (": " + "; ".join(fails) if fails else ""))
sys.exit(1 if fails else 0)
