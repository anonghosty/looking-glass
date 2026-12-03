#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sender check (mail_auth.py) accepts only what RFC 6376 and RFC 8301 accept, with keys made here and DNS
answered here (nothing leaves the computer):
- an RSA key under 1024 bits never passes (RFC 8301 3.2); 1024 bits (Shadowserver's own key size) and 2048 pass
- a signature past its x= expiry time fails; x= in the future passes; an unreadable x=, or x= before t=, is a permerror
- a pass needs From and Subject in h=; Content-Type is not required there (Shadowserver does not sign it), but an
  unsigned Content-Type may appear only once
The keys under 2048 bits are built from fixed primes found here (no small key is generated).
Run: .venv/bin/python tests/test_dkim_strict.py"""
import base64
import hashlib
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import padding, rsa  # noqa: E402
import mail_auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def _probable_prime(n, rng):
    if n % 2 == 0:
        return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    for _ in range(40):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def key_of_bits(bits, seed):
    """An RSA private key of exactly `bits` bits from two primes found with a fixed seed."""
    rng = random.Random(seed)
    e = 65537
    while True:
        ps = []
        while len(ps) < 2:
            c = rng.getrandbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
            if _probable_prime(c, rng) and (c - 1) % e:
                ps.append(c)
        p, q = ps
        if p != q and (p * q).bit_length() == bits:
            break
    d = pow(e, -1, (p - 1) * (q - 1))
    return rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                 rsa.RSAPublicNumbers(e, p * q)).private_key()


KEYS = {"k768": key_of_bits(768, 768), "k1024": key_of_bits(1024, 1024),
        "k2048": rsa.generate_private_key(public_exponent=65537, key_size=2048)}
DNS = {f"{s}._domainkey.shadowserver.org": "v=DKIM1; k=rsa; p=" + base64.b64encode(k.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).decode() for s, k in KEYS.items()}


class NXDOMAIN(Exception):
    pass


def resolver(name):
    if name not in DNS:
        raise NXDOMAIN()
    return DNS[name].encode()


BODY = b"Hello,\r\n\r\nAttached is the Shadowserver report for your network.\r\n"
HEAD = [b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org",
        b"Subject: [Example] Shadowserver Example Report: 2026-11-12", b"Date: Thu, 12 Nov 2026 08:34:14 +0000",
        b"Message-ID: <strict-1@shadowserver.org>", b"MIME-Version: 1.0", b"Content-Type: text/plain; charset=utf-8"]
SIGNED = (b"Date", b"From", b"To", b"Subject", b"Message-ID")       # as Shadowserver signs: no Content-Type


def sign(head=HEAD, body=BODY, s="k2048", hs=SIGNED, extra=""):
    bh = base64.b64encode(hashlib.sha256(mail_auth._canon_body(body, "simple")).digest()).decode()
    sig = (f"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/simple; d=shadowserver.org; s={s};{extra} "
           f"h={b':'.join(hs).decode()}; bh={bh}; b=")
    data = b"".join(mail_auth._canon_header(f, "relaxed") + b"\r\n"
                    for n in hs for f in [x for x in head if x.lower().startswith(n.lower() + b":")][-1:])
    data += mail_auth._canon_header(sig.encode(), "relaxed")
    b = KEYS[s].sign(data, padding.PKCS1v15(), hashes.SHA256())
    return b"\r\n".join([(sig + base64.b64encode(b).decode()).encode()] + list(head)) + b"\r\n\r\n" + body


NOW = 1795000000                                    # 2026-11-18, the time the check runs at here
C = mail_auth.Checker(resolver=resolver)
C.clock = lambda: NOW

print("Key sizes (RFC 8301 3.2)")
r = C.check(sign(s="k2048"))
ok("a 2048-bit key passes", r["result"] == "pass", str(r))
r = C.check(sign(s="k1024"))
ok("a 1024-bit key passes (Shadowserver's key size)", r["result"] == "pass" and r["bits"] == 1024, str(r))
r = C.check(sign(s="k768"))
ok("a valid signature with a 768-bit key does not pass", r["result"] != "pass", str(r))
ok("…it is not a valid signature by the expected signer at all (never 'other' by shadowserver.org)",
   not mail_auth.valid_expected(r), str(r))
ok("…its size is recorded and called weak", r["bits"] == 768 and "768 bits" in r["weak"], str(r))

print("Expiry (x=, RFC 6376 3.5)")
r = C.check(sign(extra=f" t={NOW - 86400}; x={NOW - 60};"))
ok("a signature past its x= time fails", r["result"] == "fail" and "expired" in r["reason"], str(r))
r = C.check(sign(extra=f" t={NOW - 86400}; x={NOW + 86400};"))
ok("…one whose x= is still ahead passes", r["result"] == "pass", str(r))
r = C.check(sign(extra=" x=soon;"))
ok("an unreadable x= is a permerror", r["result"] == "permerror" and "x=" in r["reason"], str(r))
r = C.check(sign(extra=f" t={NOW - 60}; x={NOW - 120};"))
ok("x= before t= is a permerror", r["result"] == "permerror", str(r))

print("Headers a pass needs signed")
r = C.check(sign(hs=(b"Date", b"From", b"To", b"Message-ID")))
ok("Subject not in h=: no pass", r["result"] != "pass" and "Subject" in r["reason"], str(r))
r = C.check(sign(hs=(b"Date", b"To", b"Subject", b"Message-ID")))
ok("From not in h=: no pass", r["result"] != "pass", str(r))
r = C.check(sign(hs=(b"Date", b"From", b"To", b"Subject", b"Message-ID", b"Content-Type")))
ok("Content-Type in h= passes", r["result"] == "pass", str(r))
r = C.check(sign())
ok("Content-Type not in h= still passes (Shadowserver's own h= list)", r["result"] == "pass", str(r))
two_ct = sign().replace(b"Content-Type: text/plain", b"Content-Type: text/html\r\nContent-Type: text/plain", 1)
r = C.check(two_ct)
ok("…but a second, unsigned Content-Type: no pass", r["result"] != "pass", str(r))

print("The rules themselves")
ok("MUST_SIGN holds From and Subject", {"from", "subject"} <= set(getattr(mail_auth, "MUST_SIGN", ())))
ok("WEAK_BITS is 1024 (RFC 8301)", mail_auth.WEAK_BITS == 1024)
src = (Path(mail_auth.__file__).read_text(encoding="utf-8"))
ok("the checker has a clock for x= (no signature is judged without it)", "self.clock" in src and '"x" in t' in src)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
