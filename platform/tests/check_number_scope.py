#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A 32-bit number in report text, hexadecimal (a status code, 0xC00002FB) or decimal (3221226235), follows one rule
in every constituency mode: shown, inside the constituency or not (the maintainer's decision, 2026-12-01; the earlier
rule masked a number whose value is one of the constituency's addresses, kept OFF in the code until the next release).
Made-up values only (documentation addresses); no database, no server.

Inside: 192.0.2.251 (0xC00002FB, 3221226235): in the ranges, or a host of the services platform's loaded day placed
in the country. Outside: 203.0.113.78 (0xCB00714E, 3405803854). Three modes, each: inside and outside shown:
  address ranges set (192.0.2.0/24); AS numbers only, no address ranges table; the whole country
Through hostmask.mask (the researchers' and staff text's masker), privacy.kept_name (a name in a list) and
privacy.mask_event (an event's text, as a researcher gets it): both maskers agree. The researchers' masker keeps its
<n> for long numbers that do not convert to an address (an ID of 13 digits, 123456 with fewer than 8).
Run: .venv/bin/python tests/check_number_scope.py"""
import ipaddress
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hostmask  # noqa: E402
import privacy as P  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


class Settings:
    def __init__(self, restricted, cidrs=(), asns=(), country="GH"):
        self.restricted, self.version, self.data = restricted, 1, {"country": country}
        self.nets = [ipaddress.ip_network(c) for c in cidrs]
        self.asns = set(asns)

    def in_scope(self, asn, ip):
        return str(asn) in self.asns or any(ipaddress.ip_address(ip) in n for n in self.nets)


class Day:
    def __init__(self, serial, events):
        self.serial, self.events = serial, events


class Asns:
    def alias(self, a):
        return ""


P.HostRefs("check-number-scope")
COMMS = Day(1, [{"src_ip": "198.51.100.9", "src_asn": "64500", "src_geo": "GH", "dst_ip": "", "dst_geo": ""}])
SERVICES = Day(2, [{"ip": "192.0.2.251", "asn": "64501", "geo": "GH"}])        # a services report's one host
INSIDE, OUTSIDE = ("0xC00002FB", "3221226235"), ("0xCB00714E", "3405803854")
RESEARCHER = {"perms": {"definitions", "networks"}, "role": "researcher"}
EMPTY = tempfile.mkdtemp(prefix="lg-number-scope-")                            # no address ranges table here
# the maintainer's decision (2026-12-01, ip_find.BARE_NUMBERS_OFF): such a number is SHOWN in every mode, inside the
# constituency or not (tests/check_bare_numbers.py holds the decision to the data); the modes stay to prove it
MODES = (("address ranges set", Settings(True, cidrs=("192.0.2.0/24",), asns=("64500",)), False, False),
         ("AS numbers only", Settings(True, asns=("64500",)), False, False),
         ("the whole country", Settings(False), False, False))
use_scope = getattr(P, "use_scope", None)
for mode, st, inside_masked, outside_masked in MODES:
    print(f"== {mode}")
    if use_scope is None:
        ok(f"{mode}: the constituency can be given to the masker", False)
        continue
    try:
        use_scope(st, lambda: [COMMS, SERVICES], data_dir=EMPTY)
    except TypeError:
        use_scope(st, lambda: [COMMS, SERVICES])
    for (hexa, dec), masked in ((INSIDE, inside_masked), (OUTSIDE, outside_masked)):
        where = "inside" if (hexa, dec) == INSIDE else "outside"
        out = hostmask.mask(f"error {hexa} count {dec}")
        ok(f"{mode}, {where}: hostmask.mask: both forms {'masked' if masked else 'shown'} ({out!r})",
           (hexa not in out) == masked and (dec not in out) == masked, out)
        try:
            kn = P.kept_name(hexa, RESEARCHER)
        except (AttributeError, TypeError):
            kn = None
        ok(f"{mode}, {where}: kept_name: {hexa} {'masked' if masked else 'shown'} ({kn!r})",
           kn is not None and ((hexa not in kn) == masked), kn)
        try:
            ev = P.mask_event({"detail": f"error {hexa} count {dec}", "id": "x"}, Asns(), viewer=RESEARCHER)["detail"]
        except TypeError:
            ev = P.mask_event({"detail": f"error {hexa} count {dec}", "id": "x"}, Asns())["detail"]
        ok(f"{mode}, {where}: mask_event (researcher): both forms {'masked' if masked else 'shown'} ({ev!r})",
           (hexa not in ev) == masked and (dec not in ev) == masked, ev)
if use_scope is not None:
    use_scope(None, None)
print("== long numbers that are not addresses")
out = hostmask.mask("id 1234567 and 1234567890123 and 0123456789")
ok(f"the researchers' masker keeps masking long numbers that do not convert to an address ({out!r})",
   not any(n in out for n in ("1234567", "1234567890123", "0123456789")) and "<n>" in out, out)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
