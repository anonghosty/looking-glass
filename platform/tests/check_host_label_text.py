#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Addresses inside free text (banners, requests, extra fields) become "Host <reference>" in masked views, also at the
end of a sentence ("from 192.0.2.2.") and next to an underscore ("ip_192.0.2.2"), which were left unmasked before
2026-11-11 (external review). Numbers that only look like part of an address (versions, times, ratios) stay as they are.
Run: .venv/bin/python tests/check_host_label_text.py"""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import host_label  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


L = host_label.label
MASKED = [   # (text, the address in it)
    ("Connection from 192.0.2.2.", "192.0.2.2"),
    ("Connection from 192.0.2.2. Closing.", "192.0.2.2"),
    ("ip_192.0.2.2", "192.0.2.2"),
    ("192.0.2.2_backup", "192.0.2.2"),
    ("banner from 192.0.2.2:80", "192.0.2.2"),
    ("(192.0.2.2)", "192.0.2.2"),
    ("hosts 192.0.2.2, 192.0.2.3", "192.0.2.2"),
    ("x=192.0.2.2;y=1", "192.0.2.2"),
    ("192.0.2.2", "192.0.2.2"),
    ("Host: 192.0.2.2\r\nUser-Agent: x", "192.0.2.2"),
    ("reached 2001:db8::1.", "2001:db8::1"),
    ("addr_2001:db8::1", "2001:db8::1"),
    ("[2001:db8::1]:443", "2001:db8::1"),
    ("from fe80::1ff:fe23:4567:890a done", "fe80::1ff:fe23:4567:890a"),
    # a letter glued on does not make it a version (external review, 2026-11-12: v192.0.2.2 leaked); only a number the
    # text names as a version ("version 2.0.1.3", "Apache/2.0.1.3"), with nothing glued after it, is kept (ip_find.py)
    ("v192.0.2.2", "192.0.2.2"), ("build 192.0.2.2a", "192.0.2.2"), ("app.192.0.2.2.nip.io", "192.0.2.2"),
    ("ip:2001:db8::1", "2001:db8::1"),
    # leading zeros on parts that are not zero: read as decimal, the same host (198.51.100.7)
    ("from 198.051.100.007 to", "198.51.100.7"),
    # a low first part (25 or lower) after a word and a slash that is no product name: an address (private 10/8 and
    # reserved 0/8 values keep the low first part)
    ("Location: proxy/10.120.4.5", "10.120.4.5"), ("via cdn/10.107.4.52", "10.107.4.52"), ("relay/0.107.4.52", "0.107.4.52"),
]
LEFT = [     # nothing in these is an address
    "OpenSSH 1.2.3.4.5", "OpenSSH_8.2p1", "Date 10:22:31 GMT", "ratio 3:2",
    "MikroTik 7.24.4", "999.1.1.1", "port 8291", "id 4f9a1c2b3d4e5f60", "version 2.4.6.10.12",
]

print("Addresses in text are labelled")
for text, ip in MASKED:
    out = host_label.label_text(text)
    ok(f"{text!r}", ip not in out and L(ip) in out, out)
print("Numbers that are not addresses stay")
for text in LEFT:
    out = host_label.label_text(text)
    ok(f"{text!r}", out == text, out)
print("Nothing of a masked address is left")
blob = host_label.label_text(" ".join(t for t, _ in MASKED))
ok("no address, whole or in part, after masking every example",
   not re.search(r"\b192\.0\.2|198\.0?51\.|10\.1[02]|0\.107\.|2001:db8|fe80::", blob), blob[:300])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
