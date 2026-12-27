#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Broken inputs, made by the million, for the readers of outside data (fuzzing, 2026-12-23). First reader: the sender
check, mail_auth.Checker.check, which reads every mail before anything in it is trusted. What must hold for any bytes:
it answers with one of its results, it has no error inside, and "pass" is given only to what was signed here (sender,
subject and body), so to no mail that somebody changed.

    fuzz_readers.py replay            the saved inputs, once each, without Atheris (test_fuzz_inputs.py does the same)
    fuzz_readers.py judge FILE        one input, for instance one that a run found: its answer, or what it breaks
    fuzz_readers.py plant             prints mail_auth.py with one fault put in: a run on that copy must find it
    fuzz_readers.py FOLDER SECONDS    the run itself: Atheris (.github/ci-tools/fuzz.lock), only without a network, on a
                                      test computer; it writes in FOLDER only and ends with an error at the first finding
Every input is made up (example.org, documentation addresses); DNS is answered here. What a run finds is a possible
security fault: it goes to the maintainer, and into SAVED only together with its cure (.github/SECURITY.md)."""
import base64
import hashlib
import socket
import sys
from pathlib import Path

DATABASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DATABASE))

EXPECT = "shadowserver.org"
NOW = 1795000000                                    # 2026-11-18, the time the check runs at here
INPUT_MAX, SECONDS_MAX, MEMORY_MAX_MB = 65536, 10, 2048      # one input: its size, its time, the process's memory
# the planted fault: the body's hash is no longer compared, so a changed body passes
PLANT = ('if base64.b64encode(hashlib.sha256(cb).digest()).decode() != t["bh"]:', "if not cb:")

BODY = b"Hello,\r\n\r\nAttached is the report for 192.0.2.0/24.\r\n"
HEAD = (b"From: Shadowserver <autoreports@shadowserver.org>", b"To: csirt@example.org",
        b"Subject: [Example] Shadowserver Example Report: 2026-11-12", b"Message-ID: <fuzz-1@shadowserver.org>",
        b"MIME-Version: 1.0", b"Content-Type: text/plain; charset=utf-8")
# name: bytes of an input that once broke a reader, made small
SAVED = {"parameter_twice": b"Content-Type: multipart/x; b*=a; b*1=c\n\nx",
         "file_name_twice": b"DKIM-Signature: v=1\nContent-Disposition: attachment; filename*=a; filename*1=c\n\nx"}


class NXDOMAIN(Exception):
    pass


def _key():
    from cryptography.hazmat.primitives.asymmetric import ed25519
    return ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"looking-glass fuzz inputs").digest())


def dns(name):
    """The stand-in for DNS: a good key, a withdrawn one, an unreadable one, no answer; any other name does not exist."""
    selector = name.split("._domainkey.")[0]
    if selector == "good":
        return b"v=DKIM1; k=ed25519; p=" + base64.b64encode(_key().public_key().public_bytes_raw())
    if selector == "slow":
        raise TimeoutError
    try:
        return {"gone": b"v=DKIM1; p=", "bad": b"v=DKIM1; k=rsa; p=AAAA"}[selector]
    except KeyError:
        raise NXDOMAIN from None


def signed(head=HEAD, body=BODY, s="good", d=EXPECT, c="relaxed/simple", h="From:To:Subject:Message-ID", extra=""):
    """A mail with a DKIM signature that verifies when its selector is "good"."""
    import mail_auth
    hc, bc = c.split("/")
    bh = base64.b64encode(hashlib.sha256(mail_auth._canon_body(body, bc)).digest()).decode()
    sig = f"DKIM-Signature: v=1; a=ed25519-sha256; c={c}; d={d}; s={s};{extra} h={h}; bh={bh}; b=".encode()
    data = b"".join(mail_auth._canon_header(f, hc) + b"\r\n" for n in h.lower().split(":") for f in head
                    if f.lower().startswith(n.encode() + b":")) + mail_auth._canon_header(sig, hc)
    return b"\r\n".join((sig + base64.b64encode(_key().sign(hashlib.sha256(data).digest())), *head)) + b"\r\n\r\n" + body


def seeds():
    """{name: bytes}: the made-up mails a run starts from."""
    parts = (b'--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n--b\r\nContent-Type: application/zip; name="report.zip"\r\n'
             b"Content-Transfer-Encoding: base64\r\n\r\nUEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==\r\n--b--\r\n")
    plain = b"\r\n".join(HEAD) + b"\r\n\r\n" + BODY
    good = signed()
    return {"signed": good, "relaxed": signed(c="relaxed/relaxed"), "simple": signed(c="simple/simple"),
            "parts": signed((*HEAD[:5], b'Content-Type: multipart/mixed; boundary="b"'), parts),
            "folded": signed((*HEAD[:2], b"Subject: [Example] Shadowserver\r\n Example Report: 2026-11-12", *HEAD[3:])),
            "expired": signed(extra=f" t={NOW - 120}; x={NOW - 60};"), "other_signer": signed(d="example.org"),
            "two_signatures": signed(s="bad").split(b"\r\n", 1)[0] + b"\r\n" + good, "no_key": signed(s="none"),
            "withdrawn_key": signed(s="gone"), "no_answer": signed(s="slow"), "unsigned": plain}


def _said(raw):
    """(From, Subject, body) as the pipeline's parser reads them, without white space (signing may pass over that)."""
    import email
    msg = email.message_from_bytes(raw)
    body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")[2]
    return tuple("".join(str(msg.get(n) or "").split()) for n in ("From", "Subject")) + (b"".join(body.split()),)


def judge(raw, auth=None):
    """The sender check's answer for these bytes; AssertionError when it breaks what must hold. auth: another
    mail_auth module (the copy with the planted fault)."""
    if auth is None:
        import mail_auth as auth
    checker = auth.Checker(EXPECT, resolver=dns)
    checker.clock = lambda: NOW
    r = checker.check(raw)
    if r["result"] not in auth.RESULTS:
        raise AssertionError(f"not one of its results: {r['result']!r}")
    if "could not be checked" in r["reason"]:
        raise AssertionError(f"an error inside the check: {r['reason']}")
    if auth.UNREADABLE in r["reason"] and r["result"] != "permerror":
        raise AssertionError(f"not read, and yet {r['result']}")
    if r["result"] == "pass":
        if not SIGNED:
            SIGNED.update(_said(m) for m in seeds().values())
        if _said(raw) not in SIGNED:
            raise AssertionError("a pass for a mail that was not signed so")
    return r


SIGNED = set()                                      # what was signed here, filled at the first pass


def planted():
    source = (DATABASE / "mail_auth.py").read_text(encoding="utf-8")
    if source.count(PLANT[0]) != 1:
        sys.exit("STOP: the line the fault is planted in is not there exactly once")
    return source.replace(*PLANT)


def run(folder, seconds):
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        sys.exit("STOP: this computer has a network; the run is made only in a box without one")
    import atheris
    with atheris.instrument_imports():
        import mail_auth  # noqa: F401  (loaded here, so that Atheris sees which of its lines ran)
    start, found = Path(folder) / "inputs", Path(folder) / "found"
    for made in (start, found):
        made.mkdir()
    for name, raw in {**seeds(), **SAVED}.items():
        (start / name).write_bytes(raw)
    atheris.Setup([sys.argv[0], f"-max_total_time={seconds}", f"-timeout={SECONDS_MAX}", f"-rss_limit_mb={MEMORY_MAX_MB}",
                   f"-max_len={INPUT_MAX}", f"-artifact_prefix={found}/", "-print_final_stats=1", str(start)], judge_only)
    atheris.Fuzz()                                  # does not come back: exit 0 after the time, another code at a finding


def judge_only(raw):
    judge(raw)                                      # Atheris wants no answer


if __name__ == "__main__":
    if sys.argv[1:] == ["replay"]:
        for title, mail in {**seeds(), **SAVED}.items():
            print(f"  {title}: {judge(mail)['result']}")
    elif len(sys.argv) == 3 and sys.argv[1] == "judge":
        print(judge(Path(sys.argv[2]).read_bytes()))
    elif sys.argv[1:] == ["plant"]:
        sys.stdout.write(planted())
    elif len(sys.argv) == 3 and sys.argv[2].isdigit():
        run(sys.argv[1], int(sys.argv[2]))
    else:
        sys.exit(__doc__)
