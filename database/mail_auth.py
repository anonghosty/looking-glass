# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Who really sent a report e-mail: its DKIM signature, checked here, recorded, never blocking (log only).

Reports reach the pipeline by e-mail, and anyone who knows the mailbox address can send one (external review,
2026-11-12). Shadowserver signs its report e-mails with DKIM (checked 2026-11-12: d=shadowserver.org, rsa-sha256), so
the signature tells a genuine report from a forged one. This module checks it on the message exactly as the pipeline
downloaded it, with the sender's public key from DNS (RFC 6376; rsa-sha256 and ed25519-sha256, relaxed and simple
canonicalisation). The pipeline's own mail server is not needed for this, and does not have to support DKIM.

For now it only records (MAIL_AUTH=log, the default): every message gets a result in .mail_state.sqlite (table
mail_auth) and a line in the run log; anything other than a valid signature by the expected domain is a WARNING. No
report is held back. Running it this way first shows whether every genuine report passes before anything is ever
blocked: a footer or a forwarding rule added on the way breaks a valid signature (Shadowserver signs the body in
"simple" mode). MAIL_AUTH=off switches it off. MAIL_AUTH_DOMAIN (default shadowserver.org) is the signer expected.

Mail that does not pass and is neither validly signed by the expected domain nor sent From it (2026-11-29: spam
signed by other domains, rsa-sha1; the user, 2026-11-30: unsigned mail and a forged signature too) is not a report: it
is quarantined whatever the blocking setting, while the sender check runs (MAIL_AUTH log or enforce; with it off no
check runs) (not_from_expected), no report is taken from it, its links are never fetched, and its attachments are
recorded by name, size and SHA-256. Mail From the expected domain whose only valid signature is another domain's (a
gateway or forwarder signed it again after changing it; the user, 2026-11-29) is an ordinary "other" result, recorded
as re-signed (resigned()). Every mail's algorithm and key size are recorded, a weak one (rsa-sha1, or an RSA key under
1024 bits) said so (weak); neither is ever accepted as valid (RFC 8301), nor is a signature past its x= expiry time,
and a pass needs From and Subject signed (MUST_SIGN). The quarantine keeps the files QUARANTINE_KEEP_DAYS (10) days, then purges them; the
record stays (purge_quarantine). A quarantined message's attachments are kept in its folder's files/ subfolder, so no
attachment name can stand for the folder's own meta.json or an administrator's RELEASE (review 2026-11-29).

Results: pass (a valid signature by the expected domain that signs the one From header, and From is that domain or a
subdomain of it), other (valid, but signed by another domain only, or From unsigned, doubled or of another domain),
fail (a signature that does not verify: changed on the way, or forged), none (no signature at all), temperror (DNS did
not answer: not held against the message), permerror (a signature that cannot be checked: no key, unsupported
algorithm; or a header block that Python's email parser, which the pipeline uses, would read differently from this
check, such as a line without a colon or a lone carriage return: then nothing is vouched for).

Report: python3 mail_auth.py [days]   (counts per result, and the messages that did not pass)
Held:   python3 mail_auth.py held, release <id>, again <time or id> (an e-mail that could not be processed, read again)
"""
import base64
import datetime as dt
import email
import email.utils
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

try:
    import switches                  # the on/off settings and MAIL_AUTH's words, one rule for all who read them
except ImportError:                  # started with python -I or loaded by its path alone: the file beside this one
    import importlib.util
    _spec = importlib.util.spec_from_file_location("switches", str(Path(__file__).resolve().parent / "switches.py"))
    switches = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(switches)

RESULTS = ("pass", "other", "fail", "none", "temperror", "permerror")
# every header the pipeline reads after this check, to use, record or show it (tests/test_dkim_strict.py takes them from
# the code), and MIME-Version: never more copies than the signature covers, one it does not cover only once
GUARDED = ("from", "subject", "date", "message-id", "content-type", "content-disposition", "content-transfer-encoding",
           "mime-version")
# headers a pass needs signed (in h=): From (RFC 6376 5.4) and Subject (2026-11-30). Content-Type is not among them:
# Shadowserver's own h= does not list it (date:from:to:subject:list-*), so requiring it would fail every genuine
# report; an unsigned Content-Type may appear only once (GUARDED)
MUST_SIGN = ("from", "subject")
UNSIGNED_NAME = "the file name stands in a header the signature does not cover"
UNREADABLE = "Python's mail parser cannot read this message"


class ParserFailed(Exception):
    """Python's own mail parser ended with an error on a message."""


def _by_parser(read, what):
    """read(what), a call into Python's mail parser: any error of it is ParserFailed (which one depends on the Python)."""
    try:
        return read(what)
    except Exception as exc:                                # noqa: BLE001
        raise ParserFailed from exc


def _domain(address) -> str:
    return email.utils.parseaddr(address)[1].rpartition("@")[2].lower()


def _fields(head: bytes):
    """The header fields as they are (folded lines kept), in order."""
    out = []
    for line in head.split(b"\r\n"):
        if line[:1] in (b" ", b"\t") and out:
            out[-1].append(line)
        elif line:
            out.append([line])
    return [b"\r\n".join(parts) for parts in out]


_FIELD_NAME = re.compile(rb"^[\x21-\x39\x3b-\x7e]+:")    # RFC 5322 2.2: printable US-ASCII except ":", then ":"


def _head_problem(head: bytes):
    """Why this header block is not plainly a list of header fields (None: it is). The check and the pipeline's
    parser must see the same headers (external review, 2026-11-12: a line without a colon ends the headers for
    Python's email parser but not for a split at the first blank line, so a signed message with lines added above
    its headers passed the check while the pipeline read the added lines as the message)."""
    if re.search(rb"\r(?!\n)", head):
        return "a carriage return inside a header line"
    for i, line in enumerate(head.split(b"\r\n")):
        if line[:1] in (b" ", b"\t"):
            if i == 0:
                return "the first header line is a continuation"
            continue
        if not _FIELD_NAME.match(line):
            return f"header line {i + 1} is not a header field"
    return None


def is_expected(domain: str, expect: str = "shadowserver.org") -> bool:
    """The signing domain is the expected one (shadowserver.org) or a subdomain of it."""
    d, e = (domain or "").strip().lower().rstrip("."), (expect or "").strip().lower().rstrip(".")
    return bool(d and e) and (d == e or d.endswith("." + e))


def signers_of(value) -> list:
    """The signing domains as recorded: a list, the JSON list stored since 2026-11-29, or the older comma-separated
    text (rows written before)."""
    if isinstance(value, (list, tuple)):
        items = [str(s).strip() for s in value if str(s or "").strip()]
        if not (items and items[0].startswith("[")):
            return items
        value = ",".join(items)                           # a JSON list a caller split at its commas: read it whole
    v = str(value or "").strip()
    if v.startswith("["):
        try:
            got = json.loads(v)
            if isinstance(got, list):
                return [str(s).strip() for s in got if str(s or "").strip()]
        except ValueError:
            pass
    return [s.strip() for s in v.split(",") if s.strip()]


def valid_expected(res, expect: str = "shadowserver.org") -> bool:
    """The message carries a signature by the expected domain (or a subdomain) that VERIFIED. check() reports it
    exactly so: a pass, or an "other" whose signer is the expected domain (a valid expected signature that does not
    vouch for From); every other result (fail, none, temperror, permerror) has no valid signature at all, and an
    "other" signed by another domain has no valid expected one (a d=<expected> signature beside it did not verify)."""
    r = (res or {}).get("result")
    return r == "pass" or (r == "other" and is_expected((res or {}).get("signer") or "", expect))


def not_from_expected(res, expect: str = "shadowserver.org") -> bool:
    """Mail that does not pass, whose From is not the expected domain (nor a subdomain), and that has no VALID
    signature by the expected domain (valid_expected) is not a Shadowserver report (the user, 2026-11-29: spam signed
    by another domain was counted as a Shadowserver e-mail that did not pass; 2026-11-30 "quarantine it too": unsigned
    mail, and mail whose d=<expected> signature does not verify beside another domain's valid one, as well). It is
    quarantined whatever the blocking setting, while the sender check runs, no report is taken from it and its links
    are never fetched. Only signatures that verified count: a forged or broken d=<expected> signature vouches for
    nothing. Mail From the expected domain (or a subdomain) is never judged here: unsigned, broken or signed again by a
    gateway or forwarder (resigned()), it is an ordinary result, held back only when blocking is on. A caller that
    gives no from_domain at all (None: only the result and signers known) is judged by its signers, as before: named
    signers, none of them the expected domain."""
    if not res or res.get("result") == "pass":
        return False
    if is_expected(res.get("from_domain") or "", expect):
        return False
    if res.get("from_domain") is None:
        signers = [s for s in (signers_of(res.get("signers")) or [res.get("signer") or ""]) if s]
        return bool(signers) and not any(is_expected(s, expect) for s in signers)
    return not valid_expected(res, expect)


def resigned(res, expect: str = "shadowserver.org") -> str:
    """The other domain that signed mail From the expected domain (or a subdomain of it) when that is its only valid
    signature: a gateway or forwarder changed the message and signed it again (the user, 2026-11-29). "" otherwise.
    Only an "other" result has a valid signature that is not a pass."""
    if not res or res.get("result") != "other":
        return ""
    s = (res.get("signer") or "").strip().lower()
    return s if s and not is_expected(s, expect) and is_expected(res.get("from_domain") or "", expect) else ""


# Anyone can mail the mailbox, and the check reads a message before any signature is known to be good: its work must grow
# with the message's size, never with its square (2026-12-21). Past these bounds a message is not checked (permerror).
HEAD_MAX = 256 * 1024      # bytes of headers
SIGS_MAX = 10              # DKIM-Signature fields
SIGNED_MAX = 200           # names in one signature's h=
WEAK_BITS = 1024           # RFC 8301 3.2: an RSA key under 1024 bits must not be used


def weak(alg: str, bits) -> str:
    """Why a signature's algorithm or key is weak, in words ("" when it is not): rsa-sha1 (RFC 8301 3.1), or an RSA key
    under 1024 bits (RFC 8301 3.2). Recorded for every mail, whoever signed it."""
    a = (alg or "").strip().lower()
    try:
        n = int(bits or 0)
    except (TypeError, ValueError):
        n = 0
    out = []
    if a == "rsa-sha1":
        out.append("weak algorithm: rsa-sha1")
    if a.startswith("rsa") and 0 < n < WEAK_BITS:
        out.append(f"weak key: {n} bits (under {WEAK_BITS})")
    return "; ".join(out)


def _from_aligned(from_domain: str, signer: str) -> bool:
    """The From domain and the signing domain belong together (one is the other, or a subdomain of it)."""
    return bool(from_domain) and (from_domain == signer or from_domain.endswith("." + signer) or signer.endswith("." + from_domain))


def _tags(value: str) -> dict:
    out = {}
    for part in value.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = re.sub(r"\s+", "", v)
    return out


def _canon_body(body: bytes, mode: str) -> bytes:
    if mode == "relaxed":
        body = b"\r\n".join(re.sub(rb"[ \t]+", b" ", ln).rstrip(b" \t") for ln in body.split(b"\r\n"))
    end = len(body)                     # the empty lines at the end, counted back once (a pattern read long runs again and again)
    while body[max(end - 2, 0):end] == b"\r\n":
        end -= 2
    body = body[:end]
    if mode == "relaxed" and not body:
        return b""
    return body + b"\r\n"


def _canon_header(field: bytes, mode: str) -> bytes:
    if mode == "simple":
        return field
    name, _, value = field.partition(b":")
    value = re.sub(rb"[ \t]+", b" ", value.replace(b"\r\n", b"")).strip(b" \t")
    return name.strip().lower() + b":" + value


def _without_b(field: bytes, mode: str) -> bytes:
    """The DKIM-Signature field itself, canonicalised, with the value of its b= tag left out (RFC 6376 3.7)."""
    return re.sub(rb"(?<=[;:])(\s*b\s*=)[^;]*", rb"\1", _canon_header(field, mode))


def _own_name_header(msg) -> str:
    """The header the e-mail's own file name stands in, "" when it has none: read as shadowserver_pipeline._handle_message
    reads it. The parts of an e-mail stand in its signed body, their names with them."""
    if msg.get_content_maintype() == "multipart" or not msg.get("Content-Disposition") or not msg.get_filename():
        return ""
    return "content-type" if msg.get_param("filename", None, "content-disposition") is None else "content-disposition"


class Checker:
    def __init__(self, expect_domain: str = "shadowserver.org", resolver=None, timeout: float = 5.0):
        self.expect = expect_domain.strip().lower()
        self.keys = {}                                    # one DNS look-up per signing key and run
        self.timeout = timeout
        self._resolver = resolver
        self.via = {}                                     # how each key was found: "system DNS" or "HTTPS via 1.1.1.1"
        self.clock = time.time                            # seconds since 1970 (UTC), for the x= expiry; a test sets it

    def _lookup(self, name: str):
        """(TXT record, how it was found). The system's resolver first; when it does not answer (a network that drops
        DNS TXT look-ups, 2026-11-15), the resolvers of MAIL_AUTH_DNS_SERVERS over HTTPS (dns_https.py). A name that
        does not exist is never retried elsewhere: that is "no key published"."""
        import dns.resolver
        try:
            r = dns.resolver.Resolver()
            r.lifetime = self.timeout
            return b"".join(b"".join(x.strings) for x in r.resolve(name, "TXT")), "system DNS"
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            raise
        except Exception as first:                        # noqa: BLE001  (timed out, refused, no server)
            import dns_https
            for ip in dns_https.servers():
                try:
                    return dns_https.txt(name, self.timeout, [ip]), f"HTTPS via {ip}"
                except LookupError:
                    raise
                except OSError:
                    continue
            raise first

    def _key(self, selector: str, domain: str):
        """(public key or None, error result or None)."""
        name = f"{selector}._domainkey.{domain}"
        if name in self.keys:
            return self.keys[name]
        try:
            if self._resolver is not None:
                txt = self._resolver(name)
            else:
                txt, via = self._lookup(name)
                self.via[name] = via
        except Exception as exc:                            # noqa: BLE001
            kind = type(exc).__name__
            out = (None, ("permerror", f"no key published at {name}") if kind in ("NXDOMAIN", "NoAnswer", "LookupError")
                   else ("temperror", f"DNS did not answer for {name} ({kind})"))
            self.keys[name] = out
            return out
        tags = _tags(txt.decode("ascii", "replace") if isinstance(txt, bytes) else txt)
        p = tags.get("p", "")
        if not p:
            out = (None, ("permerror", f"the key at {name} was revoked (empty p=)"))
        else:
            try:
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric import ed25519
                raw = base64.b64decode(p)
                key = ed25519.Ed25519PublicKey.from_public_bytes(raw) if tags.get("k") == "ed25519" \
                    else serialization.load_der_public_key(raw)
                out = (key, None)
            except Exception as exc:                        # noqa: BLE001
                out = (None, ("permerror", f"the key at {name} cannot be read ({type(exc).__name__})"))
        self.keys[name] = out
        return out

    def _verify_one(self, field: bytes, fields, body: bytes, canon=None):
        """(result, signing domain, selector, reason) for one DKIM-Signature field. canon: this message's canonical
        bodies by mode, so each is made once however many signatures it has."""
        t = _tags(field.split(b":", 1)[1].decode("ascii", "replace"))
        d, s, a = t.get("d", "").lower(), t.get("s", ""), t.get("a", "").lower()
        self.last_key = (a[:40], 0)                       # recorded for every signature, valid or not (2026-11-29)
        if not (d and s and t.get("b") and t.get("bh") and t.get("h")):
            return "permerror", d, s, "the signature lacks a required tag"
        if a not in ("rsa-sha256", "ed25519-sha256"):
            if a == "rsa-sha1":
                # never verified (RFC 8301 3.1), but its key size is recorded with the weak algorithm
                key, _ = self._key(s, d)
                if key is not None:
                    self.last_key = (a, getattr(key, "key_size", 0))
            return "permerror", d, s, f"unsupported algorithm {a or '(none)'}"
        # x= (RFC 6376 3.5): a signature past its expiry time vouches for nothing (2026-11-30)
        if "x" in t:
            if not re.fullmatch(r"\d{1,12}", t["x"]):
                return "permerror", d, s, "unreadable x= tag"
            if re.fullmatch(r"\d{1,12}", t.get("t", "")) and int(t["x"]) < int(t["t"]):
                return "permerror", d, s, "the signature expires (x=) before it was made (t=)"
            if self.clock() > int(t["x"]):
                stamp = dt.datetime.fromtimestamp(min(int(t["x"]), 253402300799), dt.timezone.utc)
                return "fail", d, s, f"the signature expired on {stamp:%Y-%m-%d %H:%M} UTC (x= tag)"
        if t["h"].count(":") >= SIGNED_MAX:
            return "permerror", d, s, f"the signature names more than {SIGNED_MAX} headers"
        hc, _, bc = (t.get("c") or "simple/simple").lower().partition("/")
        bc = "relaxed" if bc == "relaxed" else "simple"
        canon = {} if canon is None else canon
        if bc not in canon:
            canon[bc] = _canon_body(body, bc)
        cb = canon[bc]
        if "l" in t:
            # l= signs only the first l bytes of the body: anything appended after them would still pass. Such a
            # signature does not vouch for the whole report, so it counts as a fail (external review, 2026-11-12;
            # RFC 6376 8.2 warns about it). Shadowserver does not use l=.
            try:
                n = int(t["l"])
            except ValueError:
                return "permerror", d, s, "unreadable l= tag"
            if n < len(cb):
                return "fail", d, s, f"the signature covers only the first {n} of {len(cb)} body bytes (l= tag)"
            cb = cb[:n]
        if base64.b64encode(hashlib.sha256(cb).digest()).decode() != t["bh"]:
            return "fail", d, s, "the body was changed after it was signed (body hash differs)"
        data, used = b"", {}
        for h in t["h"].split(":"):
            h = h.strip().lower()
            if not h:
                continue
            if "names" not in canon:            # the fields by name, made once: not every field again for each name in h=
                canon["names"] = {}
                for f in fields:
                    canon["names"].setdefault(f.split(b":", 1)[0].strip().lower(), []).append(f)
            cands = canon["names"].get(h.encode(), [])
            n = used.get(h, 0)
            if n < len(cands):
                data += _canon_header(cands[len(cands) - 1 - n], hc) + b"\r\n"      # bottom-up for repeated fields
            used[h] = n + 1
        data += _without_b(field, hc)
        key, err = self._key(s, d)
        if err:
            return err[0], d, s, err[1]
        self.last_key = (a, getattr(key, "key_size", 256 if a == "ed25519-sha256" else 0))
        # RFC 8301 3.2: a signature made with an RSA key under 1024 bits is not accepted as valid (2026-11-30: it was
        # verified and only recorded as weak)
        if a.startswith("rsa") and 0 < self.last_key[1] < WEAK_BITS:
            return "permerror", d, s, f"an RSA key of {self.last_key[1]} bits, under {WEAK_BITS} (RFC 8301): not accepted"
        try:
            sig = base64.b64decode(t["b"])
            if a == "ed25519-sha256":
                key.verify(sig, hashlib.sha256(data).digest())
            else:
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import padding
                key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        except Exception:                                   # noqa: BLE001
            return "fail", d, s, "the signature does not match the signed headers"
        self.last_key = (a, getattr(key, "key_size", 256 if a == "ed25519-sha256" else 0))
        return "ok", d, s, ""

    def check(self, raw: bytes) -> dict:
        """{result, signer, selector, from_domain, reason, alg, bits, signers, weak}. signers: every signing domain the
        message names (d=); weak: a weak algorithm or key among its signatures, in words (weak()); resigned: the other
        domain that signed mail From the expected domain, its only valid signature (resigned()), else "". Never raises."""
        out = {"result": "permerror", "signer": "", "selector": "", "from_domain": "", "reason": "", "alg": "", "bits": 0,
               "signers": [], "weak": "", "resigned": ""}
        self.last_key, named = ("", 0), ""
        try:
            raw = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            head, sep, body = raw.partition(b"\r\n\r\n")
            if len(head) > HEAD_MAX:
                out["reason"] = f"the headers are larger than {HEAD_MAX // 1024} KB: not checked"
                return out
            fields = _fields(head)
            # only told when the parser fails, and such a mail never passes: else the parser's own reading counts
            named = _domain(next((" ".join(f[5:].decode("latin-1").split()) for f in fields if f[:5].lower() == b"from:"), ""))
            msg = _by_parser(email.message_from_bytes, raw)
            out["from_domain"] = _domain(msg.get("From") or "")
            # one reading of the message: the fields checked here must be exactly the headers the pipeline's parser
            # sees (same names, same order, nothing it read as a broken header), or nothing is vouched for
            problem = _head_problem(head) if sep else "no blank line between the headers and the body"
            if not problem and [k.lower() for k in msg.keys()] != \
                    [f.split(b":", 1)[0].strip().lower().decode("latin-1") for f in fields]:
                problem = "the headers read differently by the parser"
            if not problem and any(type(d).__name__ in ("MissingHeaderBodySeparatorDefect", "FirstHeaderLineIsContinuationDefect",
                                                        "MisplacedEnvelopeHeaderDefect", "InvalidHeaderDefect")
                                   for d in msg.defects):
                problem = "the parser found a broken header"
            if problem:
                out.update(result="permerror", reason=f"the message's header block is ambiguous ({problem}): not checked")
                return out
            sigs = [f for f in fields if f.split(b":", 1)[0].strip().lower() == b"dkim-signature"]
            if not sigs:
                out.update(result="none", reason="no DKIM signature")
                if not_from_expected(out, self.expect):       # unsigned and not From the expected domain: not a report
                    out["reason"] = f"neither validly signed by {self.expect} nor sent From it; no DKIM signature"
                return out
            if len(sigs) > SIGS_MAX:
                out["reason"] = f"the message has more than {SIGS_MAX} DKIM signatures: not checked"
                return out
            canon = {}
            # (result, domain, selector, reason, (alg, bits), From signed, extra copies, not in h=, own file name unsigned)
            results = []
            names = [f.split(b":", 1)[0].strip().lower().decode("latin-1") for f in fields]
            own = _by_parser(_own_name_header, msg)
            for f in sigs:
                r = self._verify_one(f, fields, body, canon)
                h = [x.strip().lower() for x in _tags(f.split(b":", 1)[1].decode("ascii", "replace")).get("h", "").split(":")]
                # a header the parser reads first must be the signed one: a copy added above a signed header (an unsigned
                # Content-Type over the signed one, review 2026-11-13) passed while the parser read the attacker's. More
                # copies than the signature covers are refused; a header it does not cover may appear only once.
                extra = [g for g in GUARDED if names.count(g) > max(h.count(g), 1)]
                results.append(r + (self.last_key, "from" in h, extra, [x for x in MUST_SIGN if x not in h],
                                    bool(own) and own not in h))
            good = [r for r in results if r[0] == "ok"]
            mine = [r for r in good if r[1] == self.expect or r[1].endswith("." + self.expect)]
            # a pass vouches for who SENT it: exactly one From header, signed (in h=), from the signer's domain
            # (external review, 2026-11-12; RFC 6376 5.4 requires From to be signed; DMARC-style alignment)
            froms = msg.get_all("From") or []
            why_not = None
            if mine:
                ok_from = [r for r in mine if r[5] and len(froms) == 1 and _from_aligned(out["from_domain"], r[1])]
                if not ok_from:
                    why_not = ("the message has %d From headers" % len(froms) if len(froms) != 1 else
                               "the From header is not signed" if not any(r[5] for r in mine) else
                               f"From ({out['from_domain'] or 'none'}) does not match the signer ({mine[0][1]})")
                elif not [r for r in ok_from if not r[7]]:
                    why_not = ("its " + ", ".join(h.title() for h in ok_from[0][7]) + " header is not signed (not in "
                               "the signature's h= list)")
                elif not [r for r in ok_from if not r[7] and not r[6]]:
                    why_not = ("it has more " + ", ".join(h.title() for h in ok_from[0][6]) + " headers than the signature covers "
                               "(a header added on the way, which the pipeline would read first)")
                elif all(r[6] or r[7] or r[8] for r in ok_from):
                    why_not = UNSIGNED_NAME
                mine = [r for r in ok_from if not (r[6] or r[7] or r[8])]
            if mine:
                out.update(result="pass", signer=mine[0][1], selector=mine[0][2], alg=mine[0][4][0], bits=mine[0][4][1])
            elif why_not:
                r = next(r for r in good if r[1] == self.expect or r[1].endswith("." + self.expect))
                out.update(result="other", signer=r[1], selector=r[2], alg=r[4][0], bits=r[4][1],
                           reason=f"a valid signature by {r[1]}, but {why_not}")
            elif good:
                # "signed by X, not <expected>" only when no signature names the expected domain (review 2026-11-29: a
                # genuine report whose Shadowserver signature broke on the way and a gateway signed again read as spam)
                named = [r for r in results if is_expected(r[1], self.expect)]
                if named:
                    why = f"a valid signature by {good[0][1]} only; the {self.expect} signature does not verify" + (
                        f" ({named[0][3]})" if named[0][3] else "")
                elif is_expected(out["from_domain"], self.expect):
                    why = (f"From is {out['from_domain']}, but the only valid signature is by {good[0][1]} "
                           "(signed again on the way, by a mail gateway or forwarder)")
                else:
                    why = f"signed by {good[0][1]}, not {self.expect}"
                out.update(result="other", signer=good[0][1], selector=good[0][2], alg=good[0][4][0], bits=good[0][4][1],
                           reason=why)
            else:
                worst = next((r for r in results if r[0] == "fail"), None) or next(
                    (r for r in results if r[0] == "temperror"), None) or results[0]
                out.update(result=worst[0], signer=worst[1], selector=worst[2], reason=worst[3], alg=worst[4][0], bits=worst[4][1])
            out["signers"] = list(dict.fromkeys(r[1] for r in results if r[1]))
            # a weak signature by another signer than the one reported is named with its signer
            out["weak"] = "; ".join(dict.fromkeys(w + ("" if r[1] == out["signer"] else f" (signature by {r[1] or '?'})")
                                                  for r in results for w in [weak(*r[4])] if w))
            # neither validly signed by the expected domain nor From it: said in the reason, so every hint and list
            # reads it so ("signed by X, not <expected>" when the reported signer is another domain; a forged or broken
            # d=<expected> signature is never called a signature by the expected domain)
            if not_from_expected(out, self.expect) and f", not {self.expect}" not in out["reason"]:
                lead = (f"signed by {out['signer']}, not {self.expect}"
                        if out["signer"] and not is_expected(out["signer"], self.expect)
                        else f"neither validly signed by {self.expect} nor sent From it")
                out["reason"] = lead + (f"; {out['reason']}" if out["reason"] else "")
        except ParserFailed:
            out.update(result="permerror", reason=UNREADABLE, from_domain=out["from_domain"] or named)
        except Exception as exc:                            # noqa: BLE001  (a check never stops the pipeline)
            out.update(result="permerror", reason=f"could not be checked ({type(exc).__name__})")
        out["resigned"] = resigned(out, self.expect)        # From the expected domain, signed again by another one
        return out


class Log:
    """The results, kept with the pipeline's mail state (.mail_state.sqlite, table mail_auth)."""

    COLUMNS = (("key", "TEXT PRIMARY KEY"), ("at", "TEXT"), ("from_domain", "TEXT"), ("signer", "TEXT"), ("result", "TEXT"),
               ("reason", "TEXT"), ("subject", "TEXT"), ("files", "TEXT"), ("action", "TEXT"), ("alg", "TEXT"),
               ("bits", "INTEGER"), ("selector", "TEXT"),
               # 2026-11-29: every signing domain, a weak algorithm or key, each quarantined attachment's name, size and
               # SHA-256 (JSON), the quarantine folder, and when its files were purged (the record stays)
               ("signers", "TEXT"), ("weak", "TEXT"), ("attachments", "TEXT"), ("quarantine", "TEXT"), ("purged", "TEXT"),
               # the other domain that signed mail From the expected domain again (resigned()), else ""
               ("resigned", "TEXT"),
               # why a quarantined message's files were not kept, and how to have them again; "" when they were
               ("left_out", "TEXT"))
    SIGNERS_MAX = 100                                     # signing domains kept per message (each at most 253 characters)

    def __init__(self, path: Path):
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS mail_auth (key TEXT PRIMARY KEY, at TEXT, from_domain TEXT, "
                        "signer TEXT, result TEXT, reason TEXT, subject TEXT, files TEXT)")
        have = {r[1] for r in self.db.execute("PRAGMA table_info(mail_auth)")}
        for name, kind in self.COLUMNS:                    # columns added after the first version
            if name not in have:
                self.db.execute(f"ALTER TABLE mail_auth ADD COLUMN {name} {kind}")
        # the records that are gone (forget_held): how many there were, by the month each was held; no subject, name or address
        self.db.execute("CREATE TABLE IF NOT EXISTS mail_auth_past (month TEXT, result TEXT, action TEXT, count INTEGER, "
                        "PRIMARY KEY (month, result, action))")
        self.db.commit()

    def add(self, key: str, res: dict, subject: str, files, action: str = "kept", attachments=None, quarantine: str = "",
            left_out: str = "") -> None:
        """action: kept (log only, or passed), quarantined (blocking on, or neither validly signed by the expected
        domain nor sent From it, while the sender check runs), retry (DNS did not answer, blocking on), released (an administrator let a
        quarantined one through). attachments: [{name, size, sha256}] of a quarantined message; quarantine: its
        folder's name. signers: a JSON list (whole domains, never cut; read with signers_of()). left_out: why its files
        were not kept."""
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        self.db.execute("INSERT OR REPLACE INTO mail_auth (key, at, from_domain, signer, result, reason, subject, files, "
                        "action, alg, bits, selector, signers, weak, attachments, quarantine, purged, resigned, left_out) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (key, now, res["from_domain"], res["signer"], res["result"], res["reason"],
                         (subject or "")[:200], ", ".join(files)[:2000], action, res.get("alg", ""), res.get("bits", 0),
                         res.get("selector", ""), json.dumps(signers_of(res.get("signers"))[:self.SIGNERS_MAX]),
                         (res.get("weak") or "")[:300],
                         json.dumps(list(attachments or [])[:500]) if attachments is not None else "", quarantine or "", "",
                         res.get("resigned") or "", left_out))
        self.db.commit()

    def mark_purged(self, keys, at: str) -> None:
        """The quarantined files of these messages were purged at `at`; their record stays. Only good keys (good_key):
        one that is not (a damaged record) would fail the whole batch, and no genuine purge would be marked (P1, O1)."""
        self.db.executemany("UPDATE mail_auth SET purged = ? WHERE key = ?", [(at, k) for k in keys if good_key(k)])
        self.db.commit()

    def set_action(self, key: str, action: str) -> None:
        self.db.execute("UPDATE mail_auth SET action = ? WHERE key = ?", (action, key))
        self.db.commit()

    def summary(self, days: int):
        cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
        counts = dict(self.db.execute("SELECT result, COUNT(*) FROM mail_auth WHERE at >= ? GROUP BY result", (cut,)))
        odd = list(self.db.execute("SELECT at, from_domain, signer, result, reason, subject, files, action FROM mail_auth "
                                   "WHERE at >= ? AND result != 'pass' ORDER BY at DESC LIMIT 50", (cut,)))
        return counts, odd

    def forget_older_than(self, days: int) -> None:
        """Results older than `days` go; the record of a quarantined message stays (the user, 2026-11-29: its files
        are purged after QUARANTINE_KEEP_DAYS, the record of what it was is kept), unless QUARANTINE_RECORD_DAYS ends it
        (forget_held)."""
        cut = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat(timespec="seconds")
        self.db.execute("DELETE FROM mail_auth WHERE at < ? AND COALESCE(quarantine, '') = ''", (cut,))
        self.db.commit()

    def forget_held(self, keep: set, cut) -> tuple:
        """(how many records of quarantined messages went, the folder names of those that stay): held and purged before `cut`,
        their folder not in `keep`. One whose time cannot be read stays. The counts by month are written in the same
        transaction: a stop in between leaves both as they were."""
        go, stay = [], set(keep)
        for key, at, purged, result, action, name in self.db.execute(
                "SELECT key, at, COALESCE(purged, ''), COALESCE(result, ''), COALESCE(action, ''), quarantine FROM mail_auth "
                "WHERE COALESCE(quarantine, '') != ''").fetchall():
            if at and name not in stay and _all_before((at, purged), cut):
                go.append((key, (_utc(at).strftime("%Y-%m"), result, action)))
            else:
                stay.add(name)
        with self.db:
            self.db.executemany("INSERT INTO mail_auth_past VALUES (?, ?, ?, 1) ON CONFLICT (month, result, action) DO "
                                "UPDATE SET count = count + 1", [what for _, what in go])
            self.db.executemany("DELETE FROM mail_auth WHERE key = ?", [(k,) for k, _ in go])
        return len(go), stay

    def held_records(self) -> int:
        """How many records of quarantined messages are kept."""
        return self.db.execute("SELECT COUNT(*) FROM mail_auth WHERE COALESCE(quarantine, '') != ''").fetchone()[0]

    def past(self) -> list:
        """[(month, how many)] of the records of quarantined messages that are gone (forget_held)."""
        return list(self.db.execute("SELECT month, SUM(count) FROM mail_auth_past GROUP BY month ORDER BY month"))

    def close(self) -> None:
        self.db.close()


def mode(env=None) -> str:
    """log (default: record only), enforce (a report that does not pass is quarantined) or off (switches.mail_auth)."""
    return switches.mail_auth((env if env is not None else os.environ).get("MAIL_AUTH"))[0]


def not_ours_hint(env=None, expect: str = "shadowserver.org") -> str:
    """The hint for mail not sent by Shadowserver, with the quarantine's keep time as set (QUARANTINE_KEEP_DAYS)."""
    n = keep_days(env)
    return (f"Not sent by Shadowserver: it is neither validly signed by {expect} nor sent From it, so it is quarantined "
            "and no report is taken from it (its links are never fetched). Its attachments are recorded (name, size, SHA-256; Audit portal, Sender check) and the files "
            f"are purged after {n} day{'s' if n != 1 else ''} (QUARANTINE_KEEP_DAYS); the mail server still holds the "
            "message. Nothing to do about Shadowserver. If it was a genuine report that a forward or mailing list signed "
            "again, deliver Shadowserver's mail to this mailbox directly.")


_NOT_OURS = re.compile(r"^(signed by [^,\s]+, not |neither validly signed by )")


def hint(result: str, reason: str, signer: str = "", expect: str = "shadowserver.org", signers=None,
         from_domain=None) -> str:
    """What a failure usually means and what to do, in plain words (2026-11-15): most genuine reports that fail were
    changed on the way by the receiving side's own mail system, and the fix is there, not in Looking Glass. Mail
    neither validly signed by the expected domain nor sent From it is not Shadowserver's (2026-11-29, 2026-11-30):
    never "tell Shadowserver" for it. That is decided by not_from_expected on the result, the signers (signers, else
    signer) and the From domain when given; only a caller with none of them falls back to the reason's wording."""
    r, why = (result or "").lower(), (reason or "").lower()
    if r in ("pass", ""):
        return ""
    if signers or signer or from_domain is not None:
        res = {"result": r, "signer": signer or "", "signers": signers or []}
        if from_domain is not None:
            res["from_domain"] = from_domain
        foreign = not_from_expected(res, expect)
    else:
        foreign = bool(_NOT_OURS.match(why)) and not is_expected(from_domain or "", expect)
    if foreign:
        return not_ours_hint(expect=expect)
    signed = re.match(r"a valid signature by (\S+), but ", why)
    if signed and is_expected(signed.group(1), expect):   # Shadowserver did sign it, and it is refused all the same
        if re.search(r"headers than the signature covers|has [1-9]\d* from headers", why):
            return ("Shadowserver signed this e-mail, but something on the way added a second line of a header (the reason "
                    "names it). Ask your mail team whether a gateway or a rule adds it. If nobody does, somebody may have "
                    "tampered with this e-mail: do not release it before that is known.")
        if UNSIGNED_NAME in why:
            return ("Shadowserver signed this e-mail, but not the name of its file, so somebody who sent it on may have given it "
                    "that name. Look at the e-mail and its file, and do not release it before you know that both are genuine.")
        return ("Shadowserver's signature is valid, but it does not prove the sender or the subject of this e-mail (the reason "
                "says why). Compare it with the copy on your mail server, and do not release it before you know where it "
                "came from.")
    if "could not be processed" in why:
        return ("Looking Glass could not read this e-mail, so a copy of it is kept and a report in it may be missing: "
                "update Looking Glass if a newer release is out, then have it read again (docs/TROUBLESHOOTING.md). If it "
                "repeats, tell the Looking Glass project the reason above.")
    if "rsa-sha1" in why:
        return ("Shadowserver's signature uses rsa-sha1, a weak algorithm that RFC 8301 no longer accepts, so it cannot be "
                "verified. If every report does this, tell Shadowserver.")
    if "body hash differs" in why:
        return ("Something on the way changed the message after Shadowserver signed it: usually a mail gateway or security "
                "filter (a banner or footer, rewritten links, re-encoded attachments) or a forwarding rule. Ask your mail "
                "team to deliver Shadowserver's mail to this mailbox unmodified.")
    if "l= tag" in why:
        return ("The signature covers only part of the message, so text could have been added after it. Looking Glass does "
                "not accept that; if every report does this, tell Shadowserver.")
    if "signed headers" in why:
        return ("A signed header was changed on the way, often the subject (a gateway adding a tag such as [EXTERNAL]) or the "
                "sender. Exempt Shadowserver's mail from that rewriting, or deliver it unmodified.")
    if r == "none":
        return ("The message carries no signature: it was not sent by Shadowserver as it arrived here, or a forwarder rebuilt "
                "it. If it looks genuine, check how it reaches this mailbox (a forward, a copy from another mailbox).")
    if r == "other":
        return ("It was signed by another domain, not Shadowserver: typical of a forward or a mailing list that signs again. "
                "Deliver Shadowserver's mail to this mailbox directly, or check where it came from.")
    if r == "temperror":
        return "DNS did not answer for the key: the message is checked again at the next run. Nothing to do unless it repeats."
    if "header block is ambiguous" in why:
        return ("The message's headers are malformed or doubled, which is how a forgery tries to pass a check. Treat it with "
                "suspicion and release it only if you know it is genuine.")
    if "key at" in why or "no key published" in why:
        return "Shadowserver's signing key could not be used. If this happens to every report, tell Shadowserver."
    return "The signature is not in a form Looking Glass can check. If every report does this, tell Shadowserver."


READY_DAYS = 7


def readiness(db_path, days: int = READY_DAYS, now=None, expect: str = "shadowserver.org") -> dict:
    """Is it safe to switch blocking on (2026-11-15)? Over the last `days` days (UTC), day by day: messages passed,
    failed, and not checked (DNS did not answer for the key), and every kind of failure with its hint. Ready only when
    on each of those days messages passed and none failed: a message that could not be checked proves nothing.
    `not_checking` is set when the newest day with mail had no message checked at all: the check has stopped working
    (seen 2026-11-15: a network that drops DNS TXT look-ups), and with blocking on, reports would wait at every run.
    Mail neither validly signed by the expected domain nor sent From it (not_from_expected) is not Shadowserver's: it
    is counted apart, in `not_ours` (count, each sending domain, how many with a weak algorithm or key), never in the
    days or the failures (the user, 2026-11-29: three spam e-mails were counted as Shadowserver e-mails that did not
    pass). `not_ours["quarantined"]` is how many of them were quarantined (action "quarantined"): `count` also holds
    such mail recorded before this rule (kept, a report may have been taken from it).
    Mail From the expected domain whose only valid signature is another domain's (re-signed by a gateway or forwarder,
    resigned()) stays among the days and failures, and is counted in `resigned` too: {count, signers: [{signer, count}]}.
    Read only; {} without a mail state."""
    p = Path(db_path)
    if not p.exists():
        return {}
    now = now or dt.datetime.now(dt.timezone.utc)
    first = (now - dt.timedelta(days=days - 1)).date()
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            have = {r[1] for r in con.execute("PRAGMA table_info(mail_auth)")}
            extra = [c if c in have else f"'' AS {c}" for c in ("signer", "signers", "from_domain", "weak", "alg", "bits",
                                                                 "resigned", "action")]
            rows = list(con.execute(f"SELECT substr(at, 1, 10), result, reason, {', '.join(extra)} FROM mail_auth "  # nosec B608  # fixed column names
                                    "WHERE at >= ?", (first.isoformat(),)))
        finally:
            con.close()
    except sqlite3.Error:
        return {}
    per = {(first + dt.timedelta(days=i)).isoformat(): {"total": 0, "passed": 0, "failed": 0, "unchecked": 0}
           for i in range(days)}
    kinds = {}
    foreign, foreign_weak, foreign_q, by_domain, again = 0, 0, 0, {}, {}
    for day, result, reason, signer, signers, from_domain, weak_txt, alg, bits, resigned_by, action in rows:
        if day not in per:
            continue
        # a row without any From recorded (NULL: written without one) is judged by its signers (not_from_expected)
        res = {"result": result, "signer": signer or "", "signers": signers_of(signers), "from_domain": from_domain}
        rs = (resigned_by or "").strip().lower() or resigned(res, expect)
        if rs:
            again[rs] = again.get(rs, 0) + 1
        if not_from_expected(res, expect):
            foreign += 1
            foreign_q += 1 if (action or "") == "quarantined" else 0
            foreign_weak += 1 if (weak_txt or weak(alg, bits) or "rsa-sha1" in (reason or "").lower()) else 0
            k = ((from_domain or "").lower(), (signer or "").lower())
            by_domain[k] = by_domain.get(k, 0) + 1
            continue
        per[day]["total"] += 1
        if result == "pass":
            per[day]["passed"] += 1
        elif result == "temperror":
            per[day]["unchecked"] += 1
        else:
            per[day]["failed"] += 1
            k = (result, reason or "")
            if k not in kinds:                            # the hint is judged on the first such record's signers
                kinds[k] = [0, res["signers"], res["signer"], res["from_domain"]]
            kinds[k][0] += 1
    total, passed, failed, unchecked = (sum(v[x] for v in per.values()) for x in ("total", "passed", "failed", "unchecked"))
    days_passing = sum(1 for v in per.values() if v["passed"] and not v["failed"])
    newest = next((v for _, v in sorted(per.items(), reverse=True) if v["total"]), None)
    return {"days": days, "from": first.isoformat(), "to": now.date().isoformat(), "total": total, "passed": passed,
            "failed": failed, "unchecked": unchecked, "days_passing": days_passing,
            "not_checking": bool(newest and newest["unchecked"] and not newest["passed"] and not newest["failed"]),
            "per_day": [dict(day=d, **v) for d, v in per.items()],
            "failures": [{"result": r, "reason": why, "count": v[0],
                          "hint": hint(r, why, v[2], expect, signers=v[1], from_domain=v[3])}
                         for (r, why), v in sorted(kinds.items(), key=lambda x: -x[1][0])],
            "not_ours": {"count": foreign, "quarantined": foreign_q, "weak": foreign_weak,
                         "domains": [{"from_domain": f, "signer": s, "count": n}
                                     for (f, s), n in sorted(by_domain.items(), key=lambda x: (-x[1], x[0]))]},
            "resigned": {"count": sum(again.values()),
                         "signers": [{"signer": s, "count": n} for s, n in sorted(again.items(), key=lambda x: (-x[1], x[0]))]},
            "ready": failed == 0 and days_passing == days}


# results that are quarantined when blocking is on; temperror (DNS did not answer) is tried again next run instead
BLOCK = ("fail", "none", "other", "permerror")


def quarantine_root(base: Path) -> Path:
    return Path(base) / "quarantine" / "mail_auth"


def quarantine_dir(base: Path, key: str) -> Path:
    """One folder per held-back message, named by a hash of its key (no address or subject in the name)."""
    return quarantine_root(base) / hashlib.sha256(key.encode()).hexdigest()[:20]


RELEASE_FILE = "RELEASE"
FILES_SUBDIR = "files"
# names the quarantine folder itself uses: never an attachment's (review 2026-11-29: an unsigned mail with an attachment
# named RELEASE was released by itself at the next run, skipping the confirmation on the server)
# RELEASE.purging: the name purge_quarantine renames RELEASE to (review U4: in a folder of the older layout an attachment
# of that name was overwritten by the rename)
# held-message.eml: the whole e-mail, kept when it could not be processed (shadowserver_pipeline._hold_message): not a
# report file, so such a folder is never released
HELD_MESSAGE = "held-message.eml"
READ_AGAIN = "READ_AGAIN"                                  # the request to read such an e-mail again (ask_again)
RESERVED = (RELEASE_FILE, "meta.json", "meta.json.tmp", RELEASE_FILE + ".purging", HELD_MESSAGE, READ_AGAIN)
LAYOUT = "files"                                          # meta "layout": the attachments are in files/
UNSAFE_WHY = "its attachments use a name the quarantine reserves"    # why such a folder is never released
GONE_WHY = "none of its files is in quarantine"      # why a folder none of whose files is there (an earlier purge
                                                          # stopped halfway, or they could not be saved) is not either


def files_dir(qdir: Path, meta=None) -> Path:
    """Where a quarantined message's attachments are: its folder's files/ subfolder (meta "layout": "files", written
    since 2026-11-29), or the folder itself for a message quarantined before (meta without "layout")."""
    return Path(qdir) / FILES_SUBDIR if meta is None or meta.get("layout") == LAYOUT else Path(qdir)


def files_bytes(qdir: Path) -> int:
    """The size of the files kept in one message's folder, its record apart (so small e-mails without end never use up the
    room of files). One that cannot be read counts as nothing: the purge says so."""
    def size(p) -> int:
        try:
            return os.lstat(p).st_size
        except OSError:
            return 0
    record = os.path.join(qdir, "meta.json")
    return sum(size(p) for p in (os.path.join(root, n) for root, _, names in os.walk(qdir) for n in names) if p != record)


def held_bytes(base: Path) -> int:
    """The size of the files of every message held now (released/ and purged/ apart: no sender fills those)."""
    return sum(files_bytes(d) for d in _places(base))


def unsafe_names(names) -> list:
    """The attachment names a quarantine folder must not release: a reserved name (RESERVED, any case) or anything
    that is not a plain file name."""
    reserved = {n.lower() for n in RESERVED}
    return [n for n in (names or []) if not isinstance(n, str) or n.lower() in reserved or n in ("", ".", "..")
            or "/" in n or "\\" in n or "\x00" in n]


def attachment_facts(qdir: Path, names) -> list:
    """[{name, size, sha256}] of each quarantined attachment as saved in qdir (the folder they were saved in, files_dir();
    one entry per name; size None and sha256 "" when it could not be saved)."""
    out = []
    for name in dict.fromkeys(names or []):
        p = Path(qdir) / name
        try:
            if p.is_symlink() or not p.is_file():
                raise OSError("not saved")
            h = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            out.append({"name": name, "size": p.stat().st_size, "sha256": h.hexdigest()})
        except OSError:
            out.append({"name": name, "size": None, "sha256": ""})
    return out


def write_meta(qdir: Path, key: str, res: dict, subject: str, files, links, attachments=None, not_ours: bool = False,
               left_out: str = "") -> None:
    """The quarantined message's record beside its files (which are in files_dir(qdir): "layout": "files"). not_ours:
    neither validly signed by the expected domain nor sent From it (not_from_expected; kept apart: never offered for release as a report, its files purged like
    the others, the record kept). files: the attachments' names as the mail gave them.
    left_out: why the files themselves were not kept (zip_limits.Room)."""
    qdir.mkdir(parents=True, exist_ok=True)
    meta = {"key": key, "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "subject": (subject or "")[:200],
            "files": list(files), "links": sorted(links), **{k: res.get(k) for k in ("result", "reason", "signer", "selector",
                                                                                       "from_domain", "alg", "bits")},
            "signers": signers_of(res.get("signers")), "weak": res.get("weak") or "", "resigned": res.get("resigned") or "",
            "attachments": list(attachments or []), "not_ours": bool(not_ours), "layout": LAYOUT, "left_out": left_out}
    tmp = qdir / "meta.json.tmp"
    tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    os.replace(tmp, qdir / "meta.json")


SUBFOLDERS = ("released", "purged")


def _places(base: Path, sub: str = "", unreadable=None) -> list:
    """The message folders in quarantine/mail_auth/, or in its subfolder `sub`. One that cannot be opened is none, with
    every Python alike (2026-12-21: pathlib raises on 3.12 and not on 3.14); unreadable gets (its name, why)."""
    root = quarantine_root(base) / sub
    try:
        names = sorted(os.listdir(root))
    except FileNotFoundError:
        return []
    except OSError as exc:
        _unreadable(unreadable, root.name, exc)
        return []
    return [root / n for n in names if n not in SUBFOLDERS and os.path.isdir(root / n) and not os.path.islink(root / n)]


def _unreadable(unreadable, name: str, exc) -> None:
    if unreadable is not None:
        unreadable.append((name, f"cannot be opened: {type(exc).__name__}"))


def _record(qdir: Path, unreadable=None):
    """A quarantined message's meta, or None: there is none, it cannot be opened (unreadable gets it), or it is no object
    (damaged, by hand: it stopped held() and the whole purge, review S5)."""
    try:
        meta = json.loads((qdir / "meta.json").read_text(encoding="utf-8"))
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return None
    except OSError as exc:
        _unreadable(unreadable, qdir.name, exc)
        return None
    return meta if isinstance(meta, dict) else None


def _folders(base: Path, sub: str = "", unreadable=None):
    """[(folder, meta)] of every quarantined message still in quarantine/mail_auth/ (not released, not purged), or of those
    in its subfolder `sub`."""
    records = [(d, _record(d, unreadable)) for d in _places(base, sub, unreadable)]
    return [(d, m) for d, m in records if m is not None]


def held(base: Path, taken: bool = False):
    """[(folder, meta)] of the reports held back and not released yet. Mail neither validly signed by the expected
    domain nor sent From it (meta not_ours) is quarantined too, but it is not a report and is not listed for release
    (2026-11-29). Each meta carries "unsafe": the attachment names that keep it from ever being released (unsafe_names:
    a name the quarantine reserves; take_releases refuses it), [] when it can be released (review 2026-11-30), and
    "gone": True when its meta names files and none of them is in quarantine (files_gone: take_releases refuses it too,
    review U1). A record damaged by hand (damaged()) is not listed: nothing offers, accepts or reports its release
    (review Q1), and the purge finishes it as any other. One whose release was begun and could not be finished ("taken_at",
    _take_one) is no longer held: its reports are being loaded. Only take_releases asks for those too (taken)."""
    out = []
    for d, m in _folders(base):
        if m.get("not_ours") or damaged(m) or (m.get("taken_at") and not taken):
            continue
        m["unsafe"] = unsafe_names(_names(m))
        m["gone"] = files_gone(d, m)
        out.append((d, m))
    return out


def damaged(meta) -> bool:
    """A record write_meta never writes (damaged or edited by hand): its key not a good key (good_key), or its links
    neither absent nor a list of strings (reviews R1, Q1, Q3). Such a folder is never released: held() leaves it out,
    releasable() is False, take_releases skips it; the purge still finishes it."""
    key, links = meta.get("key"), meta.get("links")
    return (not good_key(key)
            or not (links is None or (isinstance(links, list) and all(isinstance(x, str) for x in links))))


def good_key(k) -> bool:
    """A key the mail state can store: a non-empty string that encodes as UTF-8 (a lone surrogate such as "\\ud800" in
    a hand-edited meta.json is a str, yet sqlite cannot bind it, review O1)."""
    if not isinstance(k, str) or not k:
        return False
    try:
        k.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _names(meta) -> list:
    """The attachment names a meta records (its "files": a list; anything else is one unreadable name)."""
    f = meta.get("files")
    return list(f) if isinstance(f, list) else ([] if not f else [None])


def files_gone(qdir: Path, meta) -> bool:
    """The meta names files and none of them is in quarantine (a purge that failed halfway removed them, or they could
    not be saved): such a folder is never released (review V1, U1). Only plain names are looked up (an unsafe name is
    refused anyway). os.path.exists, never Path.exists: on Python 3.12 Path.exists raises for a name too long for the
    file system (ENAMETOOLONG), and held(), releasable() and the purge must never stop on one folder (review T1); it
    follows a link as take_releases does, so a link to nothing counts as not there (review S2); a link at all is not a
    saved file (the pipeline never makes one; attachment_facts says the same), so it never counts (review R3)."""
    if meta.get("taken_at"):                              # not lost: an earlier run began to release them (_take_one)
        return False
    names = _names(meta)
    bad = unsafe_names(names)
    store = files_dir(qdir, meta)
    return bool(names) and not any(n not in bad and saved_file(store / n) for n in names)


def gone_why(meta) -> str:
    """Why a held report without its files cannot be released: they were never kept (left_out), or are no longer there."""
    return str(meta.get("left_out") or GONE_WHY)


def saved_file(p) -> bool:
    """A file the quarantine saved: a regular file, not a link (a link planted in files/ would release the file it
    points to, review R3) and not a folder (review Q2), as attachment_facts counts them. Never raises (os.path: a name
    too long for the file system, a NUL: False)."""
    return os.path.isfile(p) and not os.path.islink(p)


def releasable(qdir: Path, meta) -> bool:
    """A held-back report whose release was asked (RELEASE beside meta.json) and that take_releases will release:
    none of its attachment names is unsafe and some of its files are in quarantine (files_gone). purge_quarantine leaves
    it for take_releases (review 2026-11-30: a release confirmed in the same run as the purge was purged, yet reported
    released); one take_releases refuses is purged as any other (review U1: a folder none of whose files was there was
    kept, a release asked again kept it for ever)."""
    return (not meta.get("not_ours") and not damaged(meta) and (Path(qdir) / RELEASE_FILE).is_file()
            and not unsafe_names(_names(meta)) and not files_gone(qdir, meta))


KEEP_DAYS = 10
ASKED_MEANWHILE = "a release was asked while it was purged"      # purge_quarantine's errors that are no fault


def keep_days(env=None) -> int:
    """QUARANTINE_KEEP_DAYS (default 10): how long the quarantine keeps a message's files before purging them (the
    user, 2026-11-29: "the mail server still has them"). 1 to 3650; anything else is the default."""
    v = ((env if env is not None else os.environ).get("QUARANTINE_KEEP_DAYS") or "").strip()
    try:
        n = int(v)
    except ValueError:
        return KEEP_DAYS
    return n if 1 <= n <= 3650 else KEEP_DAYS


RECORD_DAYS_RANGE = (90, 3650)      # not under 90: the other results are kept that long (Log.forget_older_than)


def record_days(env=None) -> int:
    """QUARANTINE_RECORD_DAYS: how long the record of a quarantined message is kept once its files are gone. 0, the default:
    for good (the user, 2026-11-29). 90 to 3650; anything else is the default."""
    v = ((env if env is not None else os.environ).get("QUARANTINE_RECORD_DAYS") or "").strip()
    try:
        n = int(v)
    except ValueError:
        return 0
    return n if RECORD_DAYS_RANGE[0] <= n <= RECORD_DAYS_RANGE[1] else 0


def _all_before(times, cut) -> bool:
    """Is there a time, and is every one readable and before `cut`? None and "" are no time."""
    try:
        read = [_utc(str(t)) for t in times if t]
    except ValueError:
        return False
    return bool(read) and max(read) < cut


RECORD_FILES = {RELEASE_FILE, RELEASE_FILE + ".purging", "meta.json", "meta.json.tmp", READ_AGAIN}


def _has_files(qdir: Path) -> bool:
    """Is anything but the record itself left in this folder? One that cannot be looked through: yes."""
    unread = []
    left = any(set(names) - (RECORD_FILES if here == str(qdir) else set())
               for here, _, names in os.walk(qdir, onerror=unread.append))
    return left or bool(unread)


def _record_ended(qdir: Path, meta: dict, cut) -> bool:
    """May this record go? Held, purged, released and read again before `cut`, no file left, no request open."""
    return (bool(meta.get("at")) and _all_before([meta.get(k) for k in ("at", "purged_at", "taken_at", "read_again_at")], cut)
            and not _newer(qdir / READ_AGAIN, cut) and not _has_files(qdir))


def forget_records(base: Path, days: int, now=None, errors=None) -> int:
    """The record of every quarantined message whose last time is more than `days` days ago goes: its row in the mail state,
    then its folder in purged/ or released/. 0 days: nothing goes. One still in quarantine/mail_auth/ itself, or whose record
    cannot be read, stays. A folder that cannot be removed is tried again next run; errors gets (its name, why). Returns how
    many rows went: that many are added to the counts by month."""
    import shutil
    if not days:
        return 0
    cut = (now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(days=days)
    unread: list = []
    old = [d for sub in SUBFOLDERS for d, m in _folders(base, sub, unread) if _record_ended(d, m, cut)]
    there = [d for sub in ("", *SUBFOLDERS) for d in _places(base, sub, unread)]
    if errors is not None:
        errors += dict.fromkeys(unread)
    if any(name in (*SUBFOLDERS, quarantine_root(base).name) for name, _ in unread):
        return 0                                          # a whole folder not listed: which records are still used is not known
    log = Log(base / ".mail_state.sqlite")
    try:
        gone, stay = log.forget_held({d.name for d in there if d not in old}, cut)
    finally:
        log.close()
    for d in old:
        if d.name in stay:
            continue
        try:
            shutil.rmtree(d)
        except OSError as exc:
            if errors is not None:
                errors.append((d.name, f"its record could not be removed: {type(exc).__name__}"))
    return gone


def purge_quarantine(base: Path, days: int = KEEP_DAYS, now=None, errors=None):
    """Purge the files of every message quarantined more than `days` days ago: everything in its folder but meta.json
    goes, the folder moves to quarantine/mail_auth/purged/ with its meta (purged_at added), the record. Returns
    [(key, files removed)]. A held-back report purged this way can no longer be released (the mail server still holds
    the message). A folder that cannot be purged is skipped and the others still are (review 2026-11-29: one error
    stopped the loop, the folders moved before it never marked); errors gets (folder name, why) for each, and a file
    that cannot be removed is such an error (never ignored: the folder is not marked purged and is tried again next
    run). A held-back report whose release was asked and can be taken (releasable()) is left for take_releases, which
    runs later in the same run (review 2026-11-30: a release confirmed that run was purged, yet reported released),
    but only while its RELEASE is younger than `days`: take_releases runs only when the mailbox is read, and a release
    never taken (REPORT_SOURCE=api, the sender check unavailable) must not keep the files for ever. A release asked
    while the folder is being purged (`mail_auth.py release` during a run) stops its purge before anything is removed: it
    is an error, the folder stays for the next run; so does a folder whose e-mail an administrator asked to read again
    (READ_AGAIN), while that request is younger than `days` (2026-12-21). A release that arrives once its files are being removed finishes the purge
    and is logged as too late (never a file-less folder left to be reported released). A release never taken is
    logged when its RELEASE is dropped (even when the purge then fails: the next run has no RELEASE to log)."""
    import logging
    import shutil
    now = now or dt.datetime.now(dt.timezone.utc)
    cut = now - dt.timedelta(days=days)
    done_dir = quarantine_root(base) / "purged"
    out = []
    for qdir, meta in _folders(base, unreadable=errors):
        try:
            at = dt.datetime.fromisoformat(str(meta.get("at") or ""))
            if at.tzinfo is None:
                at = at.replace(tzinfo=dt.timezone.utc)
        except ValueError:
            continue                                      # an unreadable time: kept, never purged by guess
        rel = qdir / RELEASE_FILE
        r0 = _stamp(rel)                                  # before the check: a RELEASE written after it is a new one
        if at >= cut:
            continue
        stale = releasable(qdir, meta)                    # a release that could be taken, asked longer ago than `days`
        if (stale and _release_since(qdir, cut)) or _newer(qdir / READ_AGAIN, cut):
            continue
        try:
            if _stamp(rel) != r0:                         # a release asked (or asked again) since the check: nothing
                if errors is not None:                    # removed, the folder stays for take_releases (review V1/V4)
                    errors.append((qdir.name, f"{ASKED_MEANWHILE}; nothing was removed, it stays for the next run"))
                continue
            removed = 0
            if r0 is not None:                            # the old RELEASE goes first, and only the one checked
                gone = qdir / (RELEASE_FILE + ".purging")
                os.replace(rel, gone)
                if _stamp(gone) != r0:                    # a new release written just before: never deleted silently
                    if not rel.exists():
                        os.replace(gone, rel)
                    else:                                 # a newer RELEASE still: it supersedes this one (review T3:
                        gone.unlink(missing_ok=True)      # no RELEASE.purging left behind)
                    if errors is not None:
                        errors.append((qdir.name, f"{ASKED_MEANWHILE}; nothing was removed, it stays for the next run"))
                    continue
                gone.unlink()
                removed += 1
                if not meta.get("not_ours"):              # review V5: a release is never dropped without trace;
                    ago = max(0, int((now.timestamp() - r0[0] / 1e9) // 86400))   # logged as it goes (review U3: a
                    if stale:                             # purge failing after this left no RELEASE to log)
                        logging.getLogger(__name__).warning(
                            "Sender check: quarantined message %s: its release, asked %d days ago, was never taken; it "
                            "is dropped and its files are purged (the mail server still holds the e-mail)", qdir.name, ago)
                    else:                                 # review T2: one that could never be released (unsafe names,
                        why = ("its record is damaged" if damaged(meta) else UNSAFE_WHY if unsafe_names(_names(meta))
                               else GONE_WHY)             # files gone, a damaged record) is logged too (review P2)
                        logging.getLogger(__name__).warning(
                            "Sender check: quarantined message %s: its release, asked %d days ago, could not be released "
                            "(%s); it is dropped and the folder purged (the mail server still holds the e-mail)",
                            qdir.name, ago, why)
            files_removed = 0
            for p in list(qdir.iterdir()):
                if p.name in ("meta.json", RELEASE_FILE, READ_AGAIN):      # a request goes along with the record
                    continue
                if p.is_dir() and not p.is_symlink():
                    shutil.rmtree(p)                      # a file that cannot be removed: an error, retried next run
                else:
                    p.unlink(missing_ok=True)
                files_removed += 1
            removed += files_removed
            if rel.exists() and not files_removed:        # a release asked while it was purged, nothing lost yet: kept
                if errors is not None:
                    errors.append((qdir.name, f"{ASKED_MEANWHILE}; what is left stays for the next run"))
                continue
            # a release that arrived once files were removed: the purge is finished (never a file-less folder left for
            # take_releases to report released) and logged below as too late
            dst = done_dir / qdir.name
            if dst.exists():                              # quarantined again later (fetched again): the newest record
                shutil.rmtree(dst)                        # one that cannot be removed: an error, retried next run
            meta["purged_at"] = now.isoformat(timespec="seconds")
            tmp = qdir / "meta.json.tmp"
            tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
            os.replace(tmp, qdir / "meta.json")
            done_dir.mkdir(parents=True, exist_ok=True)
            shutil.move(str(qdir), str(dst))
        except Exception as exc:                          # noqa: BLE001  (one folder never stops the others)
            if errors is not None:
                errors.append((qdir.name, f"{type(exc).__name__}: {exc}"[:200]))
            continue
        if (dst / RELEASE_FILE).exists():
            logging.getLogger(__name__).warning("Sender check: quarantined message %s: its release came too late, its "
                                                "files were purged (the mail server still holds the mail)", qdir.name)
        # only a good key goes back: a damaged record's [1], {} or lone surrogate made the caller's mark_purged fail for
        # the whole run (sqlite cannot bind it), so no genuine purge was marked (reviews P1, O1)
        k = meta.get("key")
        out.append((k if good_key(k) else "", removed))
    return out


def _stamp(p: Path):
    """(mtime_ns, inode, size) of a file, None when it is not there: a RELEASE written again changes it, a rename
    does not."""
    try:
        st = Path(p).stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_ino, st.st_size)


def _newer(p: Path, cut) -> bool:
    """The file was written after cut (a stat error: not)."""
    try:
        return Path(p).stat().st_mtime > cut.timestamp()
    except OSError:
        return False


def _release_since(qdir: Path, cut) -> bool:
    """The folder's RELEASE was written after cut."""
    return _newer(Path(qdir) / RELEASE_FILE, cut)


def request_release(qdir: Path, by: str) -> None:
    """Asked from the platform (an administrator, after their password) or the command line: the next pipeline run
    lets the message through."""
    import json
    (qdir / RELEASE_FILE).write_text(json.dumps({"by": by[:120], "at": dt.datetime.now(dt.timezone.utc)
                                                 .isoformat(timespec="seconds")}), encoding="utf-8")


def take_releases(base: Path, attach_dir: Path, refused=None, before=None, failed=None):
    """Move the attachments of every released message into attach_dir (never over an existing file). Returns
    [(key, links, files, by)]; the folder goes to quarantine/mail_auth/released/ with its meta, as the record.
    A folder whose attachments include a reserved name (RESERVED: RELEASE, meta.json, meta.json.tmp, RELEASE.purging) or a name that is
    not a plain file name is never released, whatever its RELEASE says (review 2026-11-29: in a folder quarantined
    before the files/ subfolder, the mail's own attachment named RELEASE stood for an administrator's release); it
    stays held until it is purged. refused gets (folder name, the names) for each. A folder none of whose files is in
    quarantine (an earlier purge stopped halfway, or they could not be saved) is never released either: it is logged and
    stays until it is purged. before(links): called with a folder's links before anything of it moves, so a run that ends at
    any point has lost none (2026-12-21). One that cannot be taken, or not to the end, is finished by the next run, the others
    are taken; failed gets the name of each. One taken in part is returned too: what was moved is loaded (_take_one)."""
    import logging
    out = []
    for qdir, meta in held(base, taken=True):
        rel = qdir / RELEASE_FILE
        if not rel.exists():
            continue
        bad = meta.get("unsafe") or unsafe_names(_names(meta))   # held() worked it out; the same rule
        if bad:
            if refused is not None:
                refused.append((qdir.name, bad))
            continue
        try:
            who = json.loads(rel.read_text(encoding="utf-8")).get("by", "")
        except (OSError, ValueError, AttributeError):
            who = ""
        key, links = meta.get("key"), meta.get("links")
        if damaged(meta):                                 # held() leaves it out already; checked again before anything
            # moves, so one folder never loses the run's other releases (review R1); it stays until it is purged
            logging.getLogger(__name__).warning("Sender check: quarantined message %s: not released, its record is "
                                                "damaged (no usable key, or links not a list of text)", qdir.name)
            continue
        if files_gone(qdir, meta):                        # review V1: never "released" with none of its files
            logging.getLogger(__name__).warning("Sender check: quarantined message %s: not released, %s (the mail "
                                                "server still holds the e-mail)", qdir.name, GONE_WHY)
            continue
        moved, finished = _take_one(qdir, meta, Path(attach_dir), before)
        if not finished and failed is not None:
            failed.append(qdir.name)
        if moved is not None:
            out.append((key, set(links or []), moved, who))
    return out


def _take_one(qdir: Path, meta: dict, attach_dir: Path, before) -> tuple:
    """([the attachments moved], to the end) of one released folder; (None, False): nothing of it was taken, it is held as
    before. "taken_at" goes into its record before anything moves: a folder taken in part is not held any more, and the next
    run finishes it although its files are gone (2026-12-21)."""
    import logging
    import shutil
    record = {k: v for k, v in meta.items() if k not in ("unsafe", "gone")}      # held() adds those two
    store, links, moved = files_dir(qdir, meta), meta.get("links") or [], []
    begun = bool(record.get("taken_at"))
    try:
        _write_record(qdir, {"taken_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), **record})
        if before:
            before(links)
        begun = begun or bool(links)                      # they are fetched from now on
        for name in meta.get("files") or []:
            src, dst = store / name, attach_dir / name
            # os.path, never Path.exists: on Python 3.12 it raises for a name too long for the file system (a save that
            # failed), which stopped every release of the run (review S1); a name not there, or a link (review R3: it
            # would release the file it points to), is not moved
            if saved_file(src) and not os.path.lexists(dst):
                shutil.move(str(src), str(dst))
                moved.append(name)
        done = qdir.parent / "released"
        done.mkdir(parents=True, exist_ok=True)
        if os.path.isdir(done / qdir.name):               # the same e-mail held and released before: the newest record
            shutil.rmtree(done / qdir.name)               # stays, as in the purge (move would put this one inside it)
        shutil.move(str(qdir), str(done / qdir.name))
        return moved, True
    except Exception as exc:                              # noqa: BLE001  (one folder never stops the others)
        logging.getLogger(__name__).warning("Sender check: quarantined message %s: its release could not be finished this "
                                            "run (%s), tried again next run", qdir.name, type(exc).__name__)
    if begun or moved:
        return moved, False
    try:
        _write_record(qdir, record)
    except OSError:                                       # it stays marked; the next run takes it all the same
        pass
    return None, False


def _write_record(qdir: Path, meta: dict) -> None:
    tmp = qdir / "meta.json.tmp"
    tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    os.replace(tmp, qdir / "meta.json")


# An e-mail that could not be processed, read again (2026-12-21): `again` writes READ_AGAIN beside its meta.json, as a
# release is asked, and the next run that reads the mailbox takes it as if it had never been read.
UNPROCESSED = re.compile(r"^the e-mail could not be processed \(\w+\); sender check: ([\w ]+)$")   # as _hold_message writes it
SINCE = re.compile(r"\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d)?(Z|[+-]\d\d:\d\d)?)?", re.A)
FOLDER = re.compile(r"[0-9a-f]{20}")                       # quarantine_dir


def _utc(text: str):
    """An ISO time; UTC when it names no offset. ValueError when it is none."""
    at = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    return at if at.tzinfo else at.replace(tzinfo=dt.timezone.utc)


def unprocessed(base: Path) -> list:
    """[(folder, meta, signed)] of every e-mail that could not be processed and was not read since, also those whose copy
    was purged (it is read from the mailbox, not from the copy). signed: validly signed by the expected domain."""
    out = {}
    for d, m in _folders(base, "purged") + _folders(base):       # one held again after its purge: the newer record
        checked = _not_read(m)
        if checked:
            out[d.name] = (d, m, checked == "pass")
    return list(out.values())


def _not_read(meta) -> str:
    """The sender check's word on an e-mail that could not be processed and was not read since; "" for any other."""
    why = UNPROCESSED.match(str(meta.get("reason") or ""))
    return why.group(1) if why and not damaged(meta) and not meta.get("read_again_at") else ""


def was_held(base: Path, key: str) -> bool:
    """This e-mail could not be processed on an earlier run, and was not read since. Only its own two records are looked
    at; one that cannot be opened is none (the purge, first in every run, says so)."""
    here = quarantine_dir(base, key)
    records = (_record(d) for d in (here, here.parent / "purged" / here.name))
    return any(m is not None and _not_read(m) for m in records)


def _chosen(base: Path, what: str):
    """([folders to read again], left out as not signed, records whose time cannot be read) for ask_again."""
    if FOLDER.fullmatch(what):
        return [d for d, _, _ in unprocessed(base) if d.name == what], 0, 0
    if not SINCE.fullmatch(what):
        raise ValueError("neither a time nor a held folder's name")
    cut = _utc(what)
    if cut > dt.datetime.now(dt.timezone.utc):
        raise ValueError("a time to come")
    folders, unsigned, unreadable = [], 0, 0
    for d, m, signed in unprocessed(base):
        try:
            if _utc(str(m.get("at"))) < cut:
                continue
        except ValueError:
            unreadable += 1
            continue
        if signed:
            folders.append(d)
        else:
            unsigned += 1
    return folders, unsigned, unreadable


def ask_again(base: Path, what: str, by: str) -> dict:
    """Ask that held e-mails that could not be processed are read again. what: a time (every one held since then that the
    expected domain validly signed) or one folder's whole name (whoever sent it: it is checked again like any other).
    ValueError for anything else: never taken as "all". {"asked", "purged" (of those: only the record is left here),
    "unsigned" (left out), "failed"}."""
    folders, unsigned, failed = _chosen(base, what)
    n = {"asked": 0, "purged": 0, "unsigned": unsigned, "failed": failed}
    note = json.dumps({"by": by[:120], "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")})
    for d in folders:
        try:
            (d / READ_AGAIN).write_text(note, encoding="utf-8")
        except OSError:                                   # a run is purging it just now, or no right to write there
            n["failed"] += 1
            continue
        n["asked"] += 1
        n["purged"] += d.parent.name == "purged"
    return n


def asked_again(base: Path, days: int = KEEP_DAYS) -> dict:
    """{key: who asked} of the e-mails to read again. A request not met within `days` days is dropped."""
    out = {}
    cut = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)
    for d in _places(base, "purged") + _places(base):
        p = d / READ_AGAIN
        if not os.path.isfile(p):                         # nearly every folder: its record is not opened
            continue
        meta = _record(d)
        if meta is None or not _not_read(meta):
            continue
        if not _newer(p, cut):
            _drop_request(p, days)
            continue
        try:
            out[meta["key"]] = str(json.loads(p.read_text(encoding="utf-8"))["by"])
        except (OSError, ValueError, KeyError, TypeError):
            out[meta["key"]] = "?"
    return out


def _drop_request(p: Path, days: int) -> None:
    import logging
    logging.getLogger(__name__).warning("Held e-mail %s: the request to read it again was not met within %d days and is "
                                        "dropped; ask again if it is still wanted", p.parent.name, days)
    try:
        p.unlink(missing_ok=True)
    except OSError:                                       # said again next run
        pass


def done_again(base: Path, key: str, read: bool) -> None:
    """The e-mail was handled, so its request goes. read: it could be processed this time, so its copy goes too and its
    record stays under purged/ with the time (no longer listed as held, and no later request takes it again)."""
    import shutil
    root, name = quarantine_root(base), quarantine_dir(base, key).name
    here, record = root / name, root / "purged" / name
    for d in (here, record):
        (d / READ_AGAIN).unlink(missing_ok=True)
    if not read:
        return
    if (here / "meta.json").is_file():
        shutil.rmtree(record, ignore_errors=True)
        shutil.rmtree(files_dir(here), ignore_errors=True)
        record.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(here), str(record))
    meta = json.loads((record / "meta.json").read_text(encoding="utf-8"))
    meta["read_again_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    tmp = record / "meta.json.tmp"
    tmp.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    os.replace(tmp, record / "meta.json")


def _again(base: Path, what: str) -> int:
    """The command `again`."""
    try:
        n = ask_again(base, what, f"command line ({os.environ.get('USER', '?')})")
    except ValueError as exc:
        print(f"nothing was asked: {what[:80]!r} is not usable ({exc}). Give the time since when, in UTC (2026-12-21 or "
              "2026-12-21T14:30), or one folder's whole name (python3 mail_auth.py held)")
        return 1
    print(f"{n['asked']} e-mail(s) that could not be processed: read again at the next pipeline run that reads the mailbox")
    for count, text in ((n["purged"], "of them: the copy here was purged; the mailbox may still hold the e-mail"),
                        (n["unsigned"], "left out: not validly signed, or not checked (python3 mail_auth.py again <folder "
                                        "name> takes one)"),
                        (n["failed"], "could not be asked: being purged, a damaged record, or no right to write there")):
        if count:
            print(f"  {count} {text}")
    return 1 if n["failed"] or (FOLDER.fullmatch(what) and not n["asked"]) else 0


def _data_dir():
    """Where the pipeline keeps its data: DATA_DIR from the environment or .env (first value), else this folder
    (review 2026-11-13: the command line always looked in this folder, so it found nothing with DATA_DIR set)."""
    here = Path(__file__).resolve().parent
    d = os.environ.get("DATA_DIR")
    if not d:
        try:
            import worker_settings
            d = worker_settings.read_env(here / ".env").get("DATA_DIR")
        except Exception:      # noqa: BLE001  (no .env: this folder)
            d = None
    return Path(d).expanduser().resolve() if d else here


def main(argv):
    base = _data_dir()
    if len(argv) > 1 and argv[1] == "again":
        return _again(base, " ".join(argv[2:]))
    if len(argv) > 1 and argv[1] == "held":
        for qdir, meta in held(base):
            print(f"{qdir.name}  {meta.get('at')}  {meta.get('result'):<9} from {meta.get('from_domain') or '?'}  "
                  f"{meta.get('reason')}  | {(meta.get('subject') or '')[:60]}" + ("  (release asked)" if (qdir / RELEASE_FILE).exists() else "")
                  + ("  (read again asked)" if (qdir / READ_AGAIN).exists() else "")
                  + (f"  (cannot be released: {UNSAFE_WHY})" if meta.get("unsafe") else
                     f"  (cannot be released: {gone_why(meta)})" if meta.get("gone") else ""))
        return 0
    if len(argv) > 2 and argv[1] == "release":
        match = [(q, m) for q, m in held(base) if q.name.startswith(argv[2])]
        if len(match) != 1:
            print("give the start of one held folder's name (python3 mail_auth.py held)")
            return 1
        if match[0][1].get("unsafe"):
            print(f"{match[0][0].name}: not released: {UNSAFE_WHY} (" + ", ".join(repr(n)[:80] for n in match[0][1]["unsafe"][:5])
                  + "); it stays held until it is purged")
            return 1
        if match[0][1].get("gone"):                       # review U1: take_releases would refuse it
            print(f"{match[0][0].name}: not released: {gone_why(match[0][1])} (the mail server still holds the e-mail); it stays "
                  "held until it is purged")
            return 1
        match = [match[0][0]]
        request_release(match[0], f"command line ({os.environ.get('USER', '?')})")
        print(f"{match[0].name}: released at the next pipeline run")
        return 0
    days = int(argv[1]) if len(argv) > 1 and argv[1].isdigit() else 7
    path = base / ".mail_state.sqlite"
    if not path.exists():
        print("no mail state yet: run the pipeline first")
        return 0
    log = Log(path)
    (counts, odd), past = log.summary(days), log.past()
    log.close()
    total = sum(counts.values())
    print(f"Sender check (log only), last {days} day(s): {total} message(s)")
    for r in RESULTS:
        if counts.get(r):
            print(f"  {r:<10} {counts[r]}")
    if odd:
        print("Messages that did not pass (newest first):")
        for at, frm, signer, result, reason, subject, files, action in odd:
            print(f"  {at}  {result:<9} {action or 'kept':<11} from {frm or '?'}  {reason}  | {(subject or '')[:60]}"
                  + (f"  | files: {files[:80]}" if files else ""))
        seen = []
        for _, _, _, result, reason, _, _, _ in odd:      # each kind of failure explained once
            tip = hint(result, reason)
            if tip and tip not in seen:
                seen.append(tip)
        if seen:
            print("What these usually mean:")
            for tip in seen:
                print(f"  - {tip}")
    if past:
        print("Held e-mails whose record is gone (QUARANTINE_RECORD_DAYS), by the month they were held: "
              + ", ".join(f"{month} {n:,}" for month, n in past))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
