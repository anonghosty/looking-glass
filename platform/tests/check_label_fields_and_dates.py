#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The gate for the maintainer's decision of 2026-12-02 (live's sweep: 165,863 values newly read as addresses; the
ones in the report's own label fields were never the record's address).
1. A label field (field_classes.LITERAL_ADDRESS_FIELDS: tag, version, unique_service_name, server, sysdesc, infection,
   family) counts an address only when one is written as one: a DGA seed or a version number glued to a label is shown
   to every masked role; a dotted or colon address there is still hidden.
2. Every other field keeps every spelling the finder knows (an address in a host name, dashed, percent-encoded...).
3. Researchers see dates as written; every other masked viewer still gets <date>.
Run: .venv/bin/python tests/check_label_fields_and_dates.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import field_classes  # noqa: E402
import hostmask  # noqa: E402
import ip_find  # noqa: E402
import privacy  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""))


DGA = "examplebot_dga_0x00000000_17_40_64_aa-bb"      # made up, the shape of a live tag value (2026-12-02)
print("1. label fields: shown unless an address is written as one")
ok("the new finder still reads the DGA label as holding an address (so the gate tests something)",
   bool(ip_find.spans(DGA)), ip_find.spans(DGA))
ok("...but not as an address written as one", not ip_find.literal_spans(DGA))
ok("tag: the DGA label shown to every masked role (field_classes.shown)", field_classes.shown("tag", DGA))
ok("tag: the DGA label kept in lists (privacy.kept_name, researcher and others)",
   privacy.kept_name(DGA, viewer={"role": "researcher"}) == DGA and privacy.kept_name(DGA, viewer={"role": "external"}) == DGA,
   (privacy.kept_name(DGA, viewer={"role": "researcher"}), privacy.kept_name(DGA, viewer={"role": "external"})))
for f, v in (("version", "ntp 4.2.8p15@1.3728-o Wed Sep 23 11:46:38 UTC 2020 (1)"), ("version", "ntpd 4.2.8p15 3221225473"),
             ("server", "lighttpd/1_4_59"), ("unique_service_name", "uuid:12_34_56_78::upnp:rootdevice"),
             ("sysdesc", "RouterOS RB750Gr3 build_6_49_10")):
    ok(f"{f}: a researcher gets {v!r} with no <ip> in it (hostmask.mask_field)", "<ip>" not in hostmask.mask_field(f, v, role="researcher"),
       hostmask.mask_field(f, v, role="researcher"))
for f, v in (("tag", "c2 192.0.2.2"), ("tag", "x 2001:db8::7 y"), ("version", "panel at 198.51.100.7"),
             ("server", "proxy [2001:db8::9]:8080"), ("sysdesc", "mgmt 203.0.113.5"),
             ("tag", "c2 192.000.002.002"), ("sysdesc", "mgmt at 192.000.002.002"),
             ("tag", "192-0-2-10"), ("infection", "198-51-100-7"), ("family", "c2 ip_192_0_2_2"),
             ("infection", "2001-db8--7"), ("sysdesc", "mgmt 192-0-2-7 eth0")):
    ok(f"{f}: an address written as one is still hidden ({v!r})",
       (not field_classes.shown(f, v)) if f in field_classes.NEVER_MASK else "<ip>" in hostmask.mask_field(f, v, role="researcher"),
       hostmask.mask_field(f, v, role="researcher"))
ok("tag: an e-mail address is still hidden", not field_classes.shown("tag", "abuse@example.org"))

print("2. every other field keeps every spelling")
for f, v in (("http_url", "http://192-0-2-2.isp.example.net/x"), ("detail", "seen at ip_192_0_2_2"),
             ("detail", "host ec2-192-0-2-2 answered"), ("detail", "GET /?h=192%2E0%2E2%2E2")):
    m = hostmask.mask_field(f, v, role="researcher")
    ok(f"{f}: {v!r} masked for researchers", "192" not in m and ("<ip>" in m or "<host>" in m), m)
# (review 2026-12-15, B23-2: the row ended "or bool(ip_find.spans(DGA))", true by the first row, so it could not fail)
ok("a non-label field still reads the DGA spelling as an address (not shown to masked roles)",
   not field_classes.shown("certificate", DGA), field_classes.shown("certificate", DGA))

print("3. dates: researchers see them; other masked viewers do not")
T = "first seen 27 Nov 2026, again 27/11/2026, iso 2026-11-27"
r, o = hostmask.mask(T, role="researcher"), hostmask.mask(T)
ok("researcher: '27 Nov 2026', '27/11/2026' and '2026-11-27' as written", all(d in r for d in ("27 Nov 2026", "27/11/2026", "2026-11-27")), r)
ok("other masked viewers: dates still <date>", "<date>" in o and "27 Nov 2026" not in o, o)
ok("researcher: an address next to a date is still masked", "192.0.2.2" not in hostmask.mask("27 Nov 2026 from 192.0.2.2", role="researcher"),
   hostmask.mask("27 Nov 2026 from 192.0.2.2", role="researcher"))

print(f"\n{checks - len(fails)} of {checks} label-field and date checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
