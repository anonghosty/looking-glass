#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A connector target's stored key is bound to the target's address (https://host:port): it decrypts only for the
address it was entered for, so a changed address in connectors.json reads as no key (an administrator enters it again,
and the page says why), and a key stored in the earlier format (the id only) reads as no key too. The way out judges an
IPv4 address written as IPv6 (::ffff:a.b.c.d, NAT64) as the IPv4 address it is. In a temporary folder; no network.
Run: .venv/bin/python tests/check_connector_key_address.py"""
import base64
import hashlib
import ipaddress
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


import connector_net as net  # noqa: E402
import connectors as C  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

ENV = {"CONNECTOR_KEY_SECRET": "ab" * 32}
W = tempfile.mkdtemp(prefix="lg-connector-key-")
try:
    print("1. The key and the address")
    targets = C.Targets(os.path.join(W, "connectors.json"))
    A = "https://misp.example.org/"
    targets.save("a1b2c3d4", {"name": "Lab MISP", "kind": "misp", "address": A, "tlp": "amber"})
    vault = C.Vault(os.path.join(W, "connector_keys.enc"), ENV)          # as the sender makes it: no Targets given
    try:
        vault.put("a1b2c3d4", "made-up-key", A)
    except TypeError:
        vault.put("a1b2c3d4", "made-up-key")
    ok("stored for its address: read back", vault.get("a1b2c3d4") == "made-up-key")
    ok("…the same host and port with another path: still read (bound to https://host:port)",
       C.Vault(vault.path, ENV).get("a1b2c3d4", "https://misp.example.org/events") == "made-up-key"
       if hasattr(C, "key_origin") else False)
    for other in ("https://misp.example.net/", "https://misp.example.org:8443/", "https://198.51.100.7/"):
        t = targets.get("a1b2c3d4")
        targets.save("a1b2c3d4", dict(t, address=other))
        ok(f"the address in connectors.json changed to {other}: the key reads as missing", vault.get("a1b2c3d4") is None)
        ok("…and key_of says no key, so nothing is sent there", C.key_of(vault, "a1b2c3d4", {}) == (None, ""))
        targets.save("a1b2c3d4", dict(t, address=A))
    ok("back at its own address: read again", vault.get("a1b2c3d4") == "made-up-key")
    print("2. A key stored the earlier way (the id only)")
    aes = AESGCM(hashlib.sha256(b"looking-glass connectors|" + ENV["CONNECTOR_KEY_SECRET"].encode()).digest())
    n = os.urandom(12)
    d = json.load(open(vault.path))
    d["a1b2c3d4"] = {"n": base64.b64encode(n).decode(), "c": base64.b64encode(aes.encrypt(n, b"old-key", b"a1b2c3d4")).decode()}
    json.dump(d, open(vault.path, "w"))
    ok("reads as missing (entered again by an administrator)", vault.get("a1b2c3d4") is None)
    ok("the page's answer says why and what to do", "enter it again" in getattr(C, "NO_KEY", "")
       and "address" in getattr(C, "NO_KEY", ""), getattr(C, "NO_KEY", None))
    print("3. Addresses the way out refuses, also written as IPv6")
    for a in ("::ffff:169.254.169.254", "::ffff:127.0.0.1", "::ffff:169.254.10.1", "64:ff9b::a9fe:a9fe", "::ffff:0.0.0.0"):
        ok(f"{a}: refused", net.allowed_ip(ipaddress.ip_address(a)) is not None, net.allowed_ip(ipaddress.ip_address(a)))
    ok("::ffff:10.0.0.5 (a private network address): allowed, as 10.0.0.5 is", net.allowed_ip(ipaddress.ip_address("::ffff:10.0.0.5")) is None)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} connector key checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
