#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The sender check (mail_auth.py) accepts only what RFC 6376 and RFC 8301 accept, with keys made here and DNS
answered here (nothing leaves the computer):
- an RSA key under 1024 bits never passes (RFC 8301 3.2); 1024 bits (Shadowserver's own key size) and 2048 pass
- a signature past its x= expiry time fails; x= in the future passes; an unreadable x=, or x= before t=, is a permerror
- a pass needs From and Subject in h=; Content-Type is not required there (Shadowserver does not sign it), but an
  unsigned Content-Type may appear only once
- of every header the pipeline reads there are never more copies than the signature covers; which it reads is taken from
  its code, so a new one cannot be forgotten
The keys under 2048 bits are built from fixed primes found here (no small key is generated).
Run: .venv/bin/python tests/test_dkim_strict.py"""
import ast
import base64
import hashlib
import random
import re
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
    left = list(head)                               # a header named twice in h=: the lower one first (RFC 6376 5.4.2)
    data = b""
    for n in hs:
        for f in [x for x in left if x.lower().startswith(n.lower() + b":")][-1:]:
            data += mail_auth._canon_header(f, "relaxed") + b"\r\n"
            left.remove(f)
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

print("Every header the pipeline reads: never more copies than the signature covers, an uncovered one only once")
THEIRS = (b"Date", b"From", b"To", b"Subject", b"List-Id", b"List-Unsubscribe")      # the h= list Shadowserver's mails have
LISTED = [*HEAD, b"List-Id: <reports.shadowserver.org>", b"List-Unsubscribe: <mailto:unsubscribe@shadowserver.org>"]
genuine = sign(LISTED, hs=THEIRS)
ADDED = (b"Return-Path: <autoreports@shadowserver.org>\r\nDelivered-To: csirt@example.org\r\n"
         b"Received: from a.example.org by b.example.org; Thu, 12 Nov 2026 08:34:20 +0000\r\n"
         b"Received: from mail.shadowserver.org by a.example.org; Thu, 12 Nov 2026 08:34:18 +0000\r\n"
         b"Authentication-Results: b.example.org; dkim=pass\r\nAuthentication-Results: a.example.org; dkim=pass\r\n"
         b"DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=none; h=From; bh=AA==; b=AA==\r\n"
         b"X-Spam-Status: No\r\nX-Spam-Status: No\r\n")
r = C.check(genuine)
ok("a mail in the form Shadowserver sends passes", r["result"] == "pass", str(r))
r = C.check(ADDED + genuine)
ok("…also with what mail servers add on the way, some of it twice", r["result"] == "pass", str(r))
one = b"Subject: another one\r\n"
r = C.check(one + genuine)
ok("a second Subject above the signed one: no pass", r["result"] != "pass", str(r))
ok("…and the reason names it in plain words", "it has more Subject headers than the signature covers" in r["reason"], str(r))
r = C.check(genuine.replace(b"Date: ", one + b"Date: ", 1))
ok("…a second one below it: no pass", r["result"] != "pass", str(r))
twice = sign([one.strip(), *LISTED], hs=(*THEIRS, b"Subject"))
r = C.check(twice)
ok("two Subjects, both signed (h= names it twice): pass", r["result"] == "pass", str(r))
r = C.check(one + twice)
ok("…a third one: no pass", r["result"] != "pass", str(r))
for name in (b"Date", b"Message-ID", b"Content-Disposition", b"Content-Type"):
    add = name + b": x\r\n"
    base = genuine if any(x.startswith(name + b":") for x in LISTED) else add + genuine
    was, r = C.check(base), C.check(add + base)
    ok(f"{name.decode()} once passes, a second one does not, and is named", was["result"] == "pass" and r["result"] != "pass"
       and f"more {name.decode().title()} headers" in r["reason"], f"{was} {r}")

# what the code reads, from the code itself. Methods of a parsed mail, and the headers behind each; a method not named
# here is red, so a new way to read a header is looked at too
TYPE, FILE = {"content-type"}, {"content-disposition", "content-type"}
METHODS = {"get": None, "get_all": None, "keys": set(), "defects": set(), "as_bytes": set(), "walk": TYPE, "is_multipart": TYPE,
           "get_content_type": TYPE, "get_content_maintype": TYPE, "get_filename": FILE, "get_param": FILE,
           "get_payload": TYPE | {"content-transfer-encoding"}}
# read, and rightly there more than once
MANY = {"dkim-signature": "one for each signer: every one is checked (SIGS_MAX at most); its domain, key name and algorithm are taken"}
UNREAD = {"mime-version"}                            # guarded, though the parser takes nothing from it
PARSERS = {"message_from_bytes", "message_from_string", "message_from_file", "message_from_binary_file", "_parse_message"}


def _called(node):
    return getattr(node.func, "attr", getattr(node.func, "id", "")) if isinstance(node, ast.Call) else ""


def _names(target):
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _mails(funcs):
    """{function: the names in it that hold a parsed mail or a part of one}, followed into the functions they go to."""
    held = {f: set() for fs in funcs.values() for f in fs}
    before = -1
    while before != (before := sum(map(len, held.values()))):
        for f, names in held.items():
            for n in ast.walk(f):
                if isinstance(n, ast.Assign) and (_called(n.value) in PARSERS or isinstance(n.value, ast.Name) and n.value.id in names):
                    names.update(*map(_names, n.targets))
                elif isinstance(n, (ast.For, ast.comprehension)) and _called(n.iter) == "walk" and _names(n.iter.func) & names:
                    names.update(_names(n.target))
                elif isinstance(n, ast.Call):
                    for g in funcs.get(_called(n), ()):
                        args = [a.arg for a in g.args.args if a.arg != "self"]
                        given = [*zip(args, n.args), *((k.arg, k.value) for k in n.keywords)]
                        held[g].update(a for a, v in given if isinstance(v, ast.Name) and v.id in names)
    return held


def read_headers(sources):
    """({header: where it is read}, [what cannot be told]) of these files {name: text}."""
    funcs, where, unclear = {}, {}, []
    trees = {name: ast.parse(text) for name, text in sources.items()}
    for t in trees.values():
        for f in ast.walk(t):
            if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs.setdefault(f.name, []).append(f)
    held = _mails(funcs)
    for name, t in trees.items():
        for f in (x for x in ast.walk(t) if x in held):
            for n in ast.walk(f):
                at = f"{name}:{getattr(n, 'lineno', 0)}"
                mail = isinstance(getattr(n, "value", getattr(n, "func", None)), ast.Name) and n.value.id in held[f] \
                    if isinstance(n, (ast.Attribute, ast.Subscript)) else False
                key = None
                if _called(n) in ("get", "get_all") and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                        and n.func.value.id in held[f]:
                    key = n.args[0]
                elif mail and isinstance(n, ast.Subscript):
                    key = n.slice
                elif mail and n.attr not in METHODS:
                    unclear.append(f"{at} .{n.attr}")
                elif mail:
                    for h in METHODS[n.attr] or ():
                        where.setdefault(h, at)
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    where.setdefault(key.value.lower(), at)
                elif key is not None:
                    unclear.append(f"{at} a header by a name that is not written there")
        text = sources[name]
        for part in re.findall(r"HEADER\.FIELDS \(([^)]*)\)", text):                    # asked for over IMAP
            where.update({h.lower(): where.get(h.lower(), name) for h in part.split()})
        where.update({h: where.get(h, name) for h in re.findall(r'== b"([a-z]+(?:-[a-z]+)+)"', text)})     # by the raw field
        if "internetMessageId" in text:                                                 # Microsoft Graph's own field
            where.setdefault("message-id", name)
        unclear += [f"{name} {w}" for w in ("internetMessageHeaders", "metadataHeaders", "HEADER.FIELDS.NOT") if w in text]
    return where, unclear


def unguarded(sources):
    where, unclear = read_headers(sources)
    return [f"{h} ({at})" for h, at in sorted(where.items()) if h not in mail_auth.GUARDED and h not in MANY] + unclear


FILES = {p.name: p.read_text(encoding="utf-8") for p in sorted(Path(mail_auth.__file__).parent.glob("*.py"))}
seen, _ = read_headers(FILES)
ok("the headers the pipeline reads are found in its code", {"from", "subject", "date", "message-id", "content-type",
   "content-disposition", "content-transfer-encoding", "dkim-signature"} <= set(seen), str(seen))
ok("every header the pipeline reads is guarded, or named with why it may stand more than once", not unguarded(FILES),
   "; ".join(unguarded(FILES)))
ok("…and every guarded or named one is read", (set(mail_auth.GUARDED) | set(MANY)) - set(seen) == UNREAD, str(seen))
PIPE = FILES["shadowserver_pipeline.py"]
SPOT = '_header_text(msg.get("Date"))'
ok("planted: a new header read by name, by [ ], in a part, by a name not written there, by another method, or asked for "
   "over IMAP is each found", SPOT in PIPE and all(len(unguarded({**FILES, **p})) == 1 for p in (
       *({"shadowserver_pipeline.py": PIPE.replace(SPOT, new, 1)} for new in (
           'msg.get("Reply-To")', 'msg["Reply-To"]', "msg.get(label)", "msg.get_content_charset()")),
       {"shadowserver_pipeline.py": PIPE.replace("part.get_filename()", 'part.get("Content-Location")')},
       {"mail_sources.py": FILES["mail_sources.py"].replace("(MESSAGE-ID DATE", "(MESSAGE-ID SENDER DATE")})),
   str([unguarded({**FILES, "shadowserver_pipeline.py": PIPE.replace(SPOT, 'msg.get("Reply-To")', 1)})]))

print("The hint for a mail Shadowserver validly signed and that is refused all the same")
FROM, OTHER = LISTED[0], b"From: Example <a@example.org>"
REFUSED = {"a second " + n.title(): (n.title().encode() + b": x\r\n") * (1 if any(x.lower().startswith(n.encode() + b":") for x in LISTED) else 2)
           + genuine for n in mail_auth.GUARDED if n != "from"}
REFUSED |= {"a second From": OTHER + b"\r\n" + genuine}
SECOND = set(REFUSED)
REFUSED["its own file name not signed"] = b'Content-Disposition: attachment; filename="a.csv"\r\n' + genuine
REFUSED |= {"no From": sign(LISTED[1:], hs=THEIRS), "From not signed": sign(LISTED, hs=(b"Date", b"To", b"Subject")),
            "Subject not signed": sign(LISTED, hs=(b"Date", b"From", b"To")), "From does not match": sign([OTHER, *LISTED[1:]], hs=THEIRS)}
wrong = []
for name, raw in REFUSED.items():
    r = C.check(raw)
    tips = [mail_auth.hint(r["result"], r["reason"], r["signer"], signers=r["signers"], from_domain=r["from_domain"]),
            mail_auth.hint(r["result"], r["reason"], r["signer"]), mail_auth.hint(r["result"], r["reason"])]
    if r["result"] != "other" or not mail_auth.valid_expected(r) or len(set(tips)) != 1 or "another domain" in tips[0] \
            or ("file name" in name) != ("not the name of its file" in tips[0]) \
            or "tell shadowserver" in tips[0].lower() or "do not release it before" not in tips[0] \
            or (name in SECOND) != ("a second line of a header" in tips[0] and "mail team" in tips[0] and "tampered" in tips[0]):
        wrong.append(f"{name}: {r['result']}, {r['reason']} -> {tips[0][:60]}")
ok(f"none of the {len(REFUSED)} refusals says \"another domain\" or \"tell Shadowserver\"; a second line of a header is called that, "
   "with whom to ask", not wrong, "; ".join(wrong))
ok("…and a mail another domain signed is still called so", "another domain" in mail_auth.hint(
    "other", "a valid signature by example.org only; the shadowserver.org signature does not verify", "example.org",
    signers=["example.org", "shadowserver.org"], from_domain="shadowserver.org"))

print("The rules themselves")
ok("MUST_SIGN holds From and Subject", {"from", "subject"} <= set(getattr(mail_auth, "MUST_SIGN", ())))
ok("WEAK_BITS is 1024 (RFC 8301)", mail_auth.WEAK_BITS == 1024)
src = (Path(mail_auth.__file__).read_text(encoding="utf-8"))
ok("the checker has a clock for x= (no signature is judged without it)", "self.clock" in src and '"x" in t' in src)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
