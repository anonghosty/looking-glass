#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The fields a masked event keeps (privacy.EVENT_KEEP) per viewer. Made-up values only; no database, no server.

Planted in every kept field, one at a time: plain machine names (FINANCE-WS, ACCOUNTS_PC, reception), numbered ones
(FILESRV01, pc17), an address, a dashed address, a status code that is an address (0xC0000237), a host name, an
e-mail address, a hardware address and a partial address (192.0.2.*). For every viewer (researcher, external,
management, advisor, auditor, demo, a researcher in demo mode, an empty viewer, a custom role):
1. the platform's own fields (source, source_label, attack_class, src_ref) are "hidden" for every viewer unless they
   have their own shape (a known report name, its label, an attack class, a host reference); times and ports too;
2. the report's kept text in NEVER-MASK fields (threat names, protocol, severity, places, sectors; field_classes.py)
   is shown as reported unless it holds an address or an e-mail address, which is "hidden" for every viewer; the
   other kept text (category) as before: researchers get it masked by the rules, every other viewer "hidden";
3. values of the right shape stay for every viewer (tcp, high, a shipped threat name, a report name, GH, 51515...).
Run: .venv/bin/python tests/check_kept_fields.py"""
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


P.HostRefs("check-kept-fields")
# the constituency holds 192.0.2.0/24 (address ranges set): 0xC0000237 (192.0.2.55) is one of its addresses
if hasattr(P, "use_scope"):
    import ipaddress

    class _Ranges:
        restricted, version, data, asns = True, 1, {"country": "GH"}, set()
        nets = [ipaddress.ip_network("192.0.2.0/24")]

        def in_scope(self, asn, ip):
            return ipaddress.ip_address(ip) in self.nets[0]
    P.use_scope(_Ranges(), lambda: [])
PLAIN = ("FINANCE-WS", "ACCOUNTS_PC", "reception")
ADDRESS_CLASSES = ("192.0.2.7", "192-0-2-7", "0xC0000237", "pc17.example.org", "admin@example.org", "00:1a:2b:3c:4d:5e",
                   "FILESRV01", "pc17", "192.0.2.*")
VIEWERS = {"external": {"perms": {"view"}, "role": "external"},
           "management": {"perms": {"management"}, "role": "management"},
           "advisor": {"perms": {"advisory"}, "role": "advisor"},
           "auditor": {"perms": {"audit"}, "role": "auditor"},
           "demo": {"perms": {"view"}, "role": "external", "demo": True},
           "researcher in demo mode": {"perms": {"definitions", "networks"}, "role": "researcher", "demo": True},
           "empty viewer": {},
           "a custom role": {"perms": {"view", "export"}, "role": "custom"}}
RESEARCHER = {"perms": {"definitions", "networks"}, "role": "researcher"}
KEEP = tuple(getattr(P, "EVENT_KEEP", ()))
OWN = ("source", "source_label", "attack_class", "src_ref")
TEXT = tuple(f for f in KEEP if f not in OWN + ("src_coords", "dst_coords"))
base = {"timestamp": "2026-11-20T10:00:00Z", "protocol": "tcp", "severity": "high", "src_ip": "198.51.100.40",
        "source": "scan_http", "source_label": "Scan HTTP", "attack_class": "Scanning", "src_ref": "3f9a2c41b07e", "id": "x:1"}


def masked(ev, viewer):
    try:
        return P.mask_event(ev, Asns(), viewer=viewer)
    except TypeError:                                 # a mask_event without viewers
        return P.mask_event(ev, Asns())


print("1. The platform's own fields, times and ports: 'hidden' for every viewer when planted")
ok("privacy names its kept fields", len(KEEP) > 20, KEEP)
for who, viewer in list(VIEWERS.items()) + [("researcher", RESEARCHER)]:
    left = []
    for f in OWN + ("timestamp", "src_port", "dst_port"):
        for plant in PLAIN + ADDRESS_CLASSES:
            out = masked(dict(base, **{f: plant}), viewer).get(f)
            if out != "hidden":
                left.append(f"{f}={plant!r} -> {out!r}")
    ok(f"{who}: every planted value in source, source_label, attack_class, src_ref, times and ports is 'hidden'",
       not left, left[:8])

print("2. The report's kept text: NEVER-MASK fields as reported unless an address or e-mail; the rest as before")
# the maintainer's rule (field_classes.py): in a NEVER-MASK field only an address (every spelling, a hardware address
# too) or an e-mail address is hidden; a dotted, numbered or machine-shaped name is shown as reported (and a bare 0x
# number: ip_find.BARE_NUMBERS_OFF); a field of a fixed form (country, NAICS) keeps only its form
import field_classes as FC  # noqa: E402
ADDR = ("192.0.2.7", "192-0-2-7", "admin@example.org", "00:1a:2b:3c:4d:5e")
NM = tuple(f for f in TEXT if f in FC.NEVER_MASK and f not in ("timestamp", "extracted_date", "logged_date", "src_port", "dst_port"))
OTHER = tuple(f for f in TEXT if f not in FC.NEVER_MASK and f not in ("timestamp", "extracted_date", "logged_date", "src_port", "dst_port"))
for who, viewer in VIEWERS.items():
    left, wrong = [], []
    for f in NM:
        for plant in ADDR:
            if masked(dict(base, **{f: plant}), viewer).get(f) != "hidden":
                left.append(f"{f}={plant!r}")
        for plant in PLAIN + ADDRESS_CLASSES:
            want = plant if FC.shown(f, plant) else "hidden"
            out = masked(dict(base, **{f: plant}), viewer).get(f)
            if out != want:
                wrong.append(f"{f}={plant!r} -> {out!r} (want {want!r})")
    for f in OTHER:
        for plant in PLAIN + ADDRESS_CLASSES:
            if masked(dict(base, **{f: plant}), viewer).get(f) != "hidden":
                left.append(f"{f}={plant!r}")
    ok(f"{who}: an address or e-mail in a NEVER-MASK field, and every planted value elsewhere, is 'hidden'", not left, left[:8])
    ok(f"{who}: a NEVER-MASK field shows everything else as reported (the one rule)", not wrong, wrong[:8])
left, shown = [], []
for f in NM:
    for plant in ADDR:
        out = str(masked(dict(base, **{f: plant}), RESEARCHER).get(f))
        if plant.lower() in out.lower():                  # researchers get it masked by the rules, never as written
            left.append(f"{f}={plant!r} -> {out!r}")
for f in OTHER:
    for plant in ADDRESS_CLASSES:
        if plant == "0xC0000237":                     # a bare 0x number is shown (ip_find.BARE_NUMBERS_OFF)
            continue
        out = str(masked(dict(base, **{f: plant}), RESEARCHER).get(f))
        if plant.lower() in out.lower():
            left.append(f"{f}={plant!r} -> {out!r}")
    for plant in PLAIN:
        out = str(masked(dict(base, **{f: plant}), RESEARCHER).get(f))
        if plant not in out:
            shown.append(f"{f}={plant!r} -> {out!r}")
ok("researcher: no address, host name, e-mail, hardware address or numbered name in any kept field", not left, left[:8])
ok("researcher: the plain names are shown (the rules cannot find them)", not shown, shown[:8])

print("3. Values of the field's own shape stay for every viewer")
good = dict(base, protocol="udp", severity="critical", category="scan_http", src_geo="GH", dst_geo="NL", src_naics="517311",
            src_sector="Communications", src_port="51515", dst_port="443", infection="js.worm.bondat", family="worm.phorpiex")
for who, viewer in list(VIEWERS.items()) + [("researcher", RESEARCHER)]:
    m = masked(good, viewer)
    diff = {f: (m.get(f), v) for f, v in good.items() if f in KEEP and m.get(f) != v}
    ok(f"{who}: protocol, severity, category, countries, NAICS, sector, ports, shipped names and the own fields stay",
       not diff, diff)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
