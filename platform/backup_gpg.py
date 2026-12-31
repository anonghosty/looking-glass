# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Opens a backup that was encrypted to a GnuPG key: python3 -I backup_gpg.py COPY YOUR-PRIVATE-KEY, the archive on stdout.
manage/backup_crypt.sh (bc_decrypt) starts it; deploy/lg_keep.py, one file for another computer, has the marked lines below word for word
(tests/check_backup_gpg.py compares them).

Why not gpg alone: on Ubuntu 26.04 (gpg 2.4.8, libgcrypt 1.12.0; measured 2026-12-29) gpg-agent may refuse the right key while it converts it
after an import. For the key gpg makes by default, without a passphrase, that step is left out: gpg gets the public half, and the encryption
key's secret is written in the form gpg-agent keeps itself (private-keys-v1.d/KEYGRIP.key; GnuPG's agent/keyformat.txt). Exactly that kind is
taken; anything else is gpg's own import, tried again in keyrings with paths of other lengths. The private key is in memory and in a new
folder of mode 700 that goes at the end: never on a command line, in the environment, in a message or a log."""
import base64
import binascii
import getpass
import hashlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile

# ==== the same lines in backup_gpg.py and deploy/lg_keep.py: begin
CV25519, ED25519 = bytes.fromhex("2b060104019755010501"), bytes.fromhex("2b06010401da470f01")
ECDH, EDDSA = 18, 22                                               # OpenPGP's numbers
KEY_BYTES, PACKETS = 1 << 20, 1000                                 # more than any exported key
BARE = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/"}       # gpg-agent's refusals move with what it is told
# of the keyring's path: with GnuPG 2.4.8 of Ubuntu 26.04 none was refused, by no key without a passphrase
# (49 keys with sudo and at a terminal, 10 of them in six more environments); with a passphrase each of them can be
LENGTHS = (31, 28, 35, 25, 38, 33, 56, 72, 85)
BAD_KEY, SLIP = "Bad secret key", "Bad passphrase"                 # the refusal's words: for a key without and with a passphrase
TYPED = []                                                         # the passphrase, for the next sealed part


class NotOpened(Exception):
    """Not opened here, and gpg's or age's own words."""


class NotMine(Exception):
    """A key for gpg's own import. Its text says nothing of the key."""


class Locked(NotMine):
    """The default kind, with a passphrase."""


def dearmored(text):
    lines = [x.strip() for x in text.strip().split(b"\n")]
    if len(text) > KEY_BYTES or lines[0] != b"-----BEGIN PGP PRIVATE KEY BLOCK-----" or lines[-1] != b"-----END PGP PRIVATE KEY BLOCK-----" or b"" not in lines:
        raise NotMine("not one armored private key")
    inside = lines[lines.index(b"") + 1:-1]
    if inside and inside[-1].startswith(b"="):
        inside.pop()                                               # the armor's own sum: the secret has one, and gpg checks the signatures
    try:
        return base64.b64decode(b"".join(inside), validate=True)
    except binascii.Error:
        raise NotMine("not base64") from None


def packets(raw):
    """[(kind, body)] of an OpenPGP file."""
    found, at = [], 0
    while at < len(raw):
        head, first = raw[at], raw[at + 1]
        if len(found) == PACKETS or not head & 0x80:
            raise NotMine("not a packet, or too many")
        if not head & 0x40:
            kind, wide = (head >> 2) & 15, (1, 2, 4, 0)[head & 3]
            at, size = at + 1 + wide, int.from_bytes(raw[at + 1:at + 1 + wide], "big")
        elif first < 192:
            kind, at, size = head & 63, at + 2, first
        elif first < 224:
            kind, at, size = head & 63, at + 3, ((first - 192) << 8) + raw[at + 2] + 192
        else:
            kind, at, size = head & 63, at + 6, int.from_bytes(raw[at + 2:at + 6], "big") if first == 255 else 0
        if not 0 < size <= len(raw) - at:
            raise NotMine("a packet of a strange length")
        found.append((kind, raw[at:at + size]))
        at += size
    return found


def number(body, at, size):
    """(an OpenPGP number of exactly this many bytes, where it ends)."""
    end = at + 2 + size
    if (int.from_bytes(body[at:at + 2], "big") + 7) // 8 != size or end > len(body):
        raise NotMine("a number of another length")
    return body[at + 2:end], end


def halves(body):
    """(the public half of a key's packet, (q, d) of an encryption key, or None for one that only signs: its secret is not read)."""
    kind, at = body[5], 7 + body[6]
    if body[0] != 4 or (kind, body[7:at]) not in ((EDDSA, ED25519), (ECDH, CV25519)):
        raise NotMine("another kind of key")
    q, at = number(body, at, 33)
    if kind == EDDSA:
        return body[:at], None
    if q[0] != 0x40 or body[at] != 3:
        raise NotMine("another form of the key")
    at += 4
    if body[at] in (254, 255) and body[at + 2] in (0, 1, 3):
        raise Locked("it has a passphrase")
    d, end = number(body, at + 1, 32)
    if body[at] != 0 or body[end:] != (sum(body[at + 1:end]) & 0xFFFF).to_bytes(2, "big"):
        raise NotMine("the secret is locked in another way, or damaged")
    return body[:at], (q, d)


def default_key(text):
    """(the public key, {fingerprint: (q, d)}) of a private key of the default kind without a passphrase; else NotMine."""
    public, secrets = b"", {}
    try:
        found = packets(dearmored(text))
        if [kind for kind, _body in found].count(5) != 1 or found[0][0] != 5:
            raise NotMine("not one key")
        for kind, body in found:
            if kind in (5, 7):
                body, secret = halves(body)
                kind = {5: 6, 7: 14}[kind]
                if secret:
                    secrets[hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body, usedforsecurity=False).hexdigest().upper()] = secret    # OpenPGP's fingerprint
            elif kind not in (2, 13, 17):                          # signature, name, picture
                raise NotMine("a packet of another kind")
            public += bytes((0xC0 | kind, 255)) + len(body).to_bytes(4, "big") + body
    except IndexError:
        raise NotMine("cut") from None
    if not secrets:
        raise NotMine("no encryption key")
    return public, secrets


def kept(q, d):
    """The secret as gpg-agent keeps it: (private-key(ecc(curve Curve25519)(flags djb-tweak)(q ..)(d ..)))."""
    d = b"\0" + d if d[0] & 0x80 else d                            # a number, never a negative one
    return b"(11:private-key(3:ecc(5:curve10:Curve25519)(5:flags9:djb-tweak)(1:q%d:%b)(1:d%d:%b)))" % (len(q), q, len(d), d)


def take_in(run, ring, key, mine):
    """The key into the keyring: by gpg's own import, or mine: the public half by gpg and the secret beside it. gpg's words."""
    if not mine:
        return run("--batch", "--no-tty", "--import", key).stderr
    said = run("--batch", "--no-tty", "--import", input=mine[0]).stderr
    listed = run("--batch", "--no-tty", "--with-colons", "--with-fingerprint", "--with-fingerprint", "--with-keygrip", "--list-keys").stdout
    folder, mark = os.path.join(ring, "private-keys-v1.d"), ""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    for row in (x.split(":") for x in listed.decode("utf-8", "replace").split("\n")):
        if row[0] == "fpr":
            mark = row[9]
        elif row[0] == "grp" and mark in mine[1] and row[9].isalnum():
            with open(os.open(os.path.join(folder, f"{row[9]}.key"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(kept(*mine[1][mark]))
    return said


def one_try(gpg, place, copy, key, mine=None, word=None, target=None):
    """(gpg's exit code, the text of a copy given as bytes, gpg's words) in a new keyring. place: (its folder, the length of its path).
    A copy given as a file is opened twice, first to nowhere: nothing of it comes out before all of it has opened once."""
    top, length = place
    with tempfile.TemporaryDirectory(prefix="r" * (length - len(top) - 9), dir=top) as ring:
        def run(*words, **more):
            if "input" not in more:
                more["stdin"] = subprocess.DEVNULL                 # never the terminal: gpg tells gpg-agent of it, and the refusals move
            return subprocess.run([gpg, "--homedir", ring, "--quiet", *words], stdout=more.pop("stdout", subprocess.PIPE), stderr=subprocess.PIPE, check=False, env=BARE, **more)

        def opening(**more):
            if word is None:
                return run("--pinentry-mode", "loopback", "--decrypt", *source, **more)
            read, write = os.pipe()
            try:
                os.write(write, word + b"\n")
                os.close(write)
                return run("--batch", "--pinentry-mode", "loopback", "--passphrase-fd", str(read), "--decrypt", *source, pass_fds=(read,), **more)
            finally:
                os.close(read)
        try:
            said = take_in(run, ring, key, mine)
            if isinstance(copy, bytes):
                source = ()
                r = opening(input=copy)
                return r.returncode, r.stdout, said + r.stderr
            source = (copy,)
            r = opening(stdout=subprocess.DEVNULL)
            if r.returncode == 0:
                r = opening(stdout=target)
                if r.returncode:                                   # some of it may be out: not a second start
                    raise NotOpened(f"it opened once, and then not again: {own_words(r.stderr)}")
            return r.returncode, b"", said + r.stderr
        finally:
            for end in (("--kill", "gpg-agent"), ("--remove-socketdir",)):
                subprocess.run(["gpgconf", "--homedir", ring, *end], check=False, capture_output=True)


def places():
    """Where the keyrings go: /tmp, else where Python finds room (TMPDIR first), there with a longer path only when no short one fits."""
    top = "/tmp" if os.access("/tmp", os.W_OK | os.X_OK) else tempfile.gettempdir()  # nosec B108: only the parent; each keyring gets a new folder of its own, 0700, with a random name
    fit = [n for n in LENGTHS if n >= len(top) + 9]
    return [(top, n) for n in fit or range(len(top) + 9, len(top) + 13)]


def by_import(gpg, copy, key, word, target):
    """gpg's own import, again in another keyring after its two known words, and only these. The words it was refused with, or the text."""
    rings = places()
    for turn, place in enumerate(rings, 1):
        code, out, said = one_try(gpg, place, copy, key, None, word, target)
        text = own_words(said)
        if code == 0:
            if turn > 1:
                print(f"opened at try {turn} of {len(rings)}", file=sys.stderr)
            return out
        if BAD_KEY not in text and (word is None or SLIP not in text):
            break
    if SLIP in text:
        text += '. That can be a slip, or a fault of GnuPG on Ubuntu 26.04, which may refuse the right passphrase too'
    if place[1] > 86 and ("too long" in text or "No agent running" in text):
        text += f". The path of the folder {place[0]} is too long for gpg: start this again with a short one, TMPDIR=/var/tmp"
    raise NotOpened(f"gpg on this computer refused, at try {turn} of {len(rings)}: {text}")


def asked_passphrase():
    try:
        os.close(os.open("/dev/tty", os.O_RDWR))
        return getpass.getpass("Enter passphrase of the private key: ").encode("utf-8", "surrogateescape")
    except (OSError, EOFError):
        raise NotOpened("the private key has a passphrase, which is asked on a terminal: start this on one") from None


def open_copy(copy, key, target=None):
    """Opens a copy (a file's name: into target; bytes: given back) with an exported private key, or NotOpened."""
    gpg = shutil.which("gpg")
    if not gpg:
        raise NotOpened("gpg is not installed (sudo apt install gnupg)")
    with open(key, "rb") as f:
        text = f.read(KEY_BYTES + 1)
    try:
        code, out, _said = one_try(gpg, places()[0], copy, key, default_key(text), None, target)
        return out if code == 0 else by_import(gpg, copy, key, None, target)
    except Locked:
        pass
    except NotMine:
        return by_import(gpg, copy, key, None, target)
    if not TYPED:
        TYPED.append(asked_passphrase())
    try:
        return by_import(gpg, copy, key, TYPED[0], target)
    except NotOpened as e:
        if SLIP not in str(e):
            raise
    print(f'gpg said "{SLIP}". Once more:', file=sys.stderr)
    TYPED[0] = asked_passphrase()
    return by_import(gpg, copy, key, TYPED[0], target)


def own_words(said):
    """What gpg or age said, in one line that cannot steer a terminal."""
    lines = (x.strip() for x in said.decode("utf-8", "replace").split("\n"))
    return " | ".join("".join(c if c.isprintable() else "?" for c in x) for x in lines if x)[-1500:]


def leave_clean():
    """Stopped by a signal: the keyring goes all the same."""
    stops = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)

    def leave(*_):
        for s in stops:
            signal.signal(s, signal.SIG_IGN)                       # a second one does not stop the tidying
        sys.exit(130)
    for s in stops:
        signal.signal(s, leave)
# ==== the same lines in backup_gpg.py and deploy/lg_keep.py: end


def main(words):
    if len(words) != 2:
        print("Usage: python3 -I backup_gpg.py COPY YOUR-PRIVATE-KEY > ARCHIVE", file=sys.stderr)
        return 2
    leave_clean()
    try:
        open_copy(*words, sys.stdout)
    except (NotOpened, OSError) as e:
        print(f"NOT OPENED: {e}\nThis does not say that the copy is damaged: its checksum tells that (manage/verify_backup.sh). Keep the copy and the key.\n"
              "Next: is it the private key of this backup? Then open the copy by hand where that key was made: gpg --decrypt COPY | tar -xz", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
