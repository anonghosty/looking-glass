#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A backup encrypted to a GnuPG key opens (backup_gpg.py), also where gpg refuses the right key after its own import. Made-up keys only.

1. Which private keys it takes in by itself: the default kind without a passphrase, and nothing else. Hostile ones: each prefix, each byte
   changed, noise: only "not mine", and never a word of the key.
2. deploy/lg_keep.py has the same lines.
3. With a stand-in gpg: refusals counted, what is said, nothing of the key on a command line, in the environment or left behind.
4. With the real gpg: a keyring path of every length, a wrong key, a cut copy, a passphrase typed on a terminal.
Exit 77 (counted as skipped) where gpg is not installed. Run: .venv/bin/python -B tests/check_backup_gpg.py"""
import ast
import base64
import collections
import contextlib
import io
import os
import pty
import random
import re
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from unittest import mock

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
import backup_gpg as G  # noqa: E402
import own_place  # noqa: E402,F401  (tests/own_place.py: a place where the stand-in gpg starts; /tmp may be mounted noexec)

CRYPT = os.path.join(PLAT, "manage", "backup_crypt.sh")
TEXT = b"a made-up archive\n" * 3000
WORD = "made-up-word"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"   -> {str(info)[:900]}" if info and not cond else ""), flush=True)
    if not cond:
        fails.append(label)


# ---------------------------------------------------------------- 1. made-up keys, byte by byte (RFC 4880, RFC 6637)
Q, D = b"\x40" + bytes(range(100, 132)), b"\x51" + bytes(range(200, 231))
SIGNS = b"\x04\x65\x00\x00\x00" + bytes((G.EDDSA, len(G.ED25519))) + G.ED25519
OPENS = b"\x04\x65\x00\x00\x00" + bytes((G.ECDH, len(G.CV25519))) + G.CV25519


def number(b):
    return int.from_bytes(b, "big").bit_length().to_bytes(2, "big") + b


def secret(d, usage=b"\x00"):
    n = number(d)
    return usage + n + (sum(n) & 0xFFFF).to_bytes(2, "big")


def packet(kind, body, old=False):
    if old:
        return bytes((0x80 | kind << 2 | 1,)) + len(body).to_bytes(2, "big") + body
    return bytes((0xC0 | kind, 255)) + len(body).to_bytes(4, "big") + body


PRIMARY, SUB = SIGNS + number(Q) + secret(b"\x77" * 32), OPENS + number(Q) + b"\x03\x01\x08\x07" + secret(D)
NAME, SEAL = packet(13, b"Made-up Owner <made-up@example.org>"), packet(2, b"\x04made-up")


def armored(raw):
    return b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nComment: made up\n\n" + base64.encodebytes(raw) + b"=AAAA\n-----END PGP PRIVATE KEY BLOCK-----\n"


def answer(text):
    """The key's parts, or the name of the refusal; anything else is a fault of the module."""
    try:
        return G.default_key(text)
    except G.NotMine as e:
        if any(x in str(e).encode() for x in (D, D.hex().encode(), base64.b64encode(D)[:12])) or e.__cause__:
            return "SAYS TOO MUCH"
        return type(e).__name__


def taken_and_refused():
    print("1. which private keys are taken in directly")
    whole = packet(5, PRIMARY) + NAME + SEAL + packet(7, SUB) + SEAL
    public, secrets = answer(armored(whole))
    ok("the default kind: its one encryption key", list(secrets.values()) == [(Q, D)] and re.fullmatch(r"[0-9A-F]{40}", *secrets), secrets)
    ok("...the public half has the same parts and nothing of a secret", D not in public and b"\x77" * 8 not in public
       and [(k, b[:12]) for k, b in G.packets(public)] == [(6, PRIMARY[:12]), (13, b"Made-up Owne"), (2, b"\x04made-up"), (14, SUB[:12]), (2, b"\x04made-up")], public)
    ok("...the older form of a packet's head, and Windows line ends", answer(armored(packet(5, PRIMARY, True) + NAME + SEAL + packet(7, SUB, True) + SEAL).replace(b"\n", b"\r\n")) == (public, secrets))
    two = answer(armored(whole + packet(7, SUB.replace(Q, b"\x40" + Q[:0:-1])) + SEAL + packet(7, PRIMARY) + SEAL))
    ok("...two encryption keys and one that signs", isinstance(two, tuple) and len(two[1]) == 2, two)
    ok("what gpg-agent reads, to the byte", G.kept(b"\x40" + b"q" * 32, b"d" * 32) == b"(11:private-key(3:ecc(5:curve10:Curve25519)(5:flags9:djb-tweak)(1:q33:@" + b"q" * 32 + b")(1:d32:" + b"d" * 32 + b")))"
       and b"(1:d33:\x00\xff" in G.kept(Q, b"\xff" * 32))
    lock = b"\xfe\x07\x03\x08" + b"saltsalt" + b"\xff" + b"i" * 16 + b"locked" * 9
    head = OPENS + number(Q) + b"\x03\x01\x08\x07"
    primary, first = packet(5, PRIMARY), packet(5, PRIMARY) + NAME + SEAL
    ok("with a passphrase: known as that", answer(armored(first + packet(7, head + lock))) == "Locked")
    others = {
        "a secret that is on a card": first + packet(7, head + b"\xff\x00\x65\x00GNU\x01"), "locked in an older way": first + packet(7, head + b"\x07" + b"i" * 16 + D),
        "a wrong sum": first + packet(7, SUB[:-1] + bytes((SUB[-1] ^ 1,))), "a byte more in the key": first + packet(7, SUB + b"\x00"), "a shorter secret": first + packet(7, head + secret(D[:31])),
        "a longer secret": first + packet(7, head + secret(D + b"\x01")), "another curve": first + packet(7, SUB.replace(G.CV25519, G.CV25519[:-1] + b"\x02")),
        "RSA": packet(5, b"\x04\x65\x00\x00\x00\x01" + number(b"\x80" * 384)) + NAME, "a key of version 5": packet(5, b"\x05" + PRIMARY[1:]) + NAME + packet(7, SUB),
        "no encryption key": first, "two keys": whole + whole, "an encryption key alone": packet(7, SUB), "something after it": whole + b"\x00", "one more packet of another kind": whole + packet(11, b"made up"),
        "too many packets": primary + NAME * G.PACKETS + packet(7, SUB), "an empty packet": whole + packet(2, b""), "a packet in parts": b"\xc5\xe1" + PRIMARY, "a packet without a length": bytes((0x80 | 5 << 2 | 3,)) + PRIMARY,
        "a length of 4 GB": b"\xc5\xff\xff\xff\xff\xff" + PRIMARY, "nothing": b""}
    for label, raw in others.items():
        ok(f"{label}: not mine", answer(armored(raw)) == "NotMine", answer(armored(raw)))
    texts = {"an empty file": b"", "a public key": armored(whole).replace(b"PRIVATE", b"PUBLIC"), "not armored": whole, "text before it": b"x\n" + armored(whole), "text after it": armored(whole) + b"x\n",
             "two in one file": armored(whole) * 2, "more than a megabyte": armored(whole).replace(b"made up", b"m" * G.KEY_BYTES), "UTF-16": armored(whole).decode().encode("utf-16"), "no base64": armored(whole).replace(b"=AAAA", b"!")}
    for label, text in texts.items():
        ok(f"{label}: not mine", answer(text) == "NotMine", answer(text))
    cut = [n for n in range(len(whole)) if answer(armored(whole[:n])) != "NotMine" and not (whole[n:] == SEAL and isinstance(answer(armored(whole[:n])), tuple))]
    ok("cut at each byte: not mine, but for the end of a whole packet", not cut, cut)
    chance, strange = random.Random(20261229), []
    for at in range(len(whole)):
        for x in (whole[at] ^ 1, whole[at] ^ 0x80, 0, 255):
            got = answer(armored(whole[:at] + bytes((x,)) + whole[at + 1:]))
            if got not in ("NotMine", "Locked") and not (isinstance(got, tuple) and all(len(q) == 33 and len(d) == 32 for q, d in got[1].values())):
                strange.append((at, x, got))
    ok("each byte changed: not mine, or a key of the same shape", not strange, strange[:3])
    noise = {str(answer(armored(chance.randbytes(chance.randrange(400))))) for _ in range(3000)}
    ok("3,000 files of noise: not mine", noise == {"NotMine"}, noise)


# ---------------------------------------------------------------- 2.
def same_lines():
    print("\n2. one source")
    parts = []
    for name in ("backup_gpg.py", os.path.join("deploy", "lg_keep.py")):
        with open(os.path.join(PLAT, name), encoding="utf-8") as f:
            parts.append(re.findall(r"^# ==== the same lines [^\n]*: begin\n(.*?)^# ==== the same lines [^\n]*: end\n", f.read(), re.M | re.S))
    ok("deploy/lg_keep.py has the marked lines of backup_gpg.py, word for word", parts[0] == parts[1] and len(parts[0]) == 1 and len(parts[0][0]) > 5000, [list(map(len, p)) for p in parts])
    names = collections.Counter()
    with open(os.path.join(PLAT, "deploy", "lg_keep.py"), encoding="utf-8") as f:
        for n in ast.parse(f.read()).body:
            names.update([n.name] if hasattr(n, "name") else [x.id for x in ast.walk(n) if isinstance(n, (ast.Assign, ast.AnnAssign)) and isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store)])
    twice = [k for k, v in names.items() if v > 1]
    ok("...and no name of lg_keep.py is given twice: a marked line never changes a value of its own", len(names) > 50 and not twice, twice)


# ---------------------------------------------------------------- 3 and 4
def bare(*words, data=b"", **more):
    return subprocess.run(words, input=data, capture_output=True, timeout=300, check=False, **more)


def made(top, name, uid="Made-up Owner <made-up@example.org>", kind="default", word="", sub=()):
    """(the private key's file, a copy sealed with it) of a new key. Made two minutes ago: a clock that steps back is no matter."""
    ring = os.path.join(top, name)
    os.mkdir(ring, 0o700)
    gpg = ("gpg", "--homedir", ring, "--batch", "--quiet", "--faked-system-time", str(int(time.time()) - 120), "--pinentry-mode", "loopback", "--passphrase", word)
    bare(*gpg, "--quick-generate-key", uid, kind, "default" if kind == "default" else "sign", "never")
    first = next(x.split(":")[9] for x in bare(*gpg, "--with-colons", "--list-keys").stdout.decode().split("\n") if x.startswith("fpr:"))
    if sub:
        bare(*gpg, "--quick-add-key", first, *sub, "never")
    files = [f"{ring}.{x}" for x in ("private", "public", "tar.gz.gpg")]
    for path, words in zip(files, ("--export-secret-keys", "--export"), strict=False):
        with open(path, "wb") as f:
            f.write(bare(*gpg, words, "--armor").stdout)
    with open(files[2], "wb") as f:
        f.write(bare("bash", "-c", '. "$1"; bc_encrypt "$2"', "_", CRYPT, files[1], data=TEXT).stdout)
    for end in (("--kill", "gpg-agent"), ("--remove-socketdir",)):
        bare("gpgconf", "--homedir", ring, *end)
    return files[0], files[2]


def script(copy, key, **more):
    """bash manage/backup_crypt.sh COPY KEY: (exit code, stdout, stderr)."""
    r = bare("bash", CRYPT, copy, key, **more)
    return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")


def agents(rings):
    """The running programs that name one of these keyrings."""
    found = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        with contextlib.suppress(OSError), open(f"/proc/{pid}/cmdline", "rb") as f:
            found += [pid for x in f.read().decode("utf-8", "replace").split("\0") if x in rings]
    return found


def stand_in(top, place, key, copy):
    print("\n3. a gpg that refuses (a stand-in before the real one)")
    seen, refuse = (os.path.join(top, x) for x in ("seen", "refuse"))
    with open(os.path.join(place, "gpg"), "w", encoding="utf-8") as f:
        f.write(f'#!/bin/bash\nprintf "%s\\n" "$*" "$(tr "\\0" " " < /proc/$$/environ)" >> "{seen}"\ncase " $* " in *" --decrypt "*) echo OPENS >> "{seen}"; n=$(grep -c "^OPENS" "{seen}")\n'
                f'  echo "gpg: encrypted with the key of Made-up Owner" >&2; case " $(cat "{refuse}") " in *" wait "*) echo WAITS >> "{seen}"; exec sleep 60 ;;\n'
                f'  *" $n "*|*" all "*) echo "gpg: public key decryption failed: Bad secret key" >&2; exit 2 ;; esac ;; esac\nexec "{shutil.which("gpg")}" "$@"\n')
    os.chmod(os.path.join(place, "gpg"), 0o755)
    env, tries = {**os.environ, "PATH": place + os.pathsep + os.environ["PATH"]}, len(G.LENGTHS)
    ok("the stand-in is the gpg that answers", shutil.which("gpg", path=env["PATH"]) == os.path.join(place, "gpg"), (place, shutil.which("gpg", path=env["PATH"])))

    def ask(which):
        with open(seen, "w", encoding="utf-8"):
            pass
        with open(refuse, "w", encoding="utf-8") as f:
            f.write(which)

    def told():
        with open(seen, encoding="utf-8", errors="replace") as f:
            return f.read()

    def rings():
        return {x.split()[1] for x in told().splitlines() if x.startswith("--homedir ")}
    ask("")
    code, out, said = script(copy, key, env=env)
    ok("opened at once: the whole archive, not a word, two openings", (code, out, said, told().count("OPENS\n")) == (0, TEXT, "", 2), (code, len(out), said))
    with open(key, "rb") as f:
        d = next(iter(G.default_key(f.read())[1].values()))[1]
    ok("...the private key is on no command line and in no environment, and gpg's own import was not asked", d.hex() not in told().lower() and base64.b64encode(d).decode()[:20] not in told() and key not in told(), told()[:600])
    ok("...its keyring is gone, and its gpg-agent", rings() and not any(map(os.path.exists, rings())) and not agents(rings()), rings())
    for label, which, words in (("the way of its own refused: gpg's own import opens it", "1", ""), ("that refused too, once: counted", "1 2", f"opened at try 2 of {tries}\n")):
        ask(which)
        code, out, said = script(copy, key, env=env)
        ok(label, (code, out, said) == (0, TEXT, words) and key in told(), (code, len(out), said))
    ask("all")
    code, out, said = script(copy, key, env=env)
    ok(f"refused each time: {tries} tries, gpg's own words, what to do next, neither the key nor the copy blamed", code == 2 and out == b"" and told().count("OPENS\n") == tries + 1
       and f"NOT OPENED: gpg on this computer refused, at try {tries} of {tries}" in said and G.BAD_KEY in said and "does not say that the copy is damaged" in said and "Keep the copy and the key." in said and "wrong key" not in said, (code, said))
    ok("...in keyrings with paths of the lengths named, none left, and no gpg-agent", sorted({len(x) for x in rings()}) == sorted(G.LENGTHS) and not any(map(os.path.exists, rings())) and not agents(rings()), rings())
    ask("2")
    code, out, said = script(copy, key, env=env)
    ok("opened once and then not again: said, and not started a second time", code == 2 and out == b"" and "it opened once, and then not again" in said and told().count("OPENS\n") == 2, (code, said))
    ask("wait")
    p = subprocess.Popen(["bash", CRYPT, copy, key], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    end = time.monotonic() + 30
    while "WAITS" not in told() and time.monotonic() < end:
        time.sleep(0.05)
    there = [x for x in rings() if os.path.isdir(x)]
    bare("pkill", "-TERM", "-P", str(p.pid), "python3")
    p.communicate(timeout=30)
    ok("stopped while it opens: the keyring with the private key is gone", there and not any(map(os.path.exists, there)), there)


def on_terminal(copy, key, words):
    """(the screen, how often it asked): typed on a terminal of its own."""
    pid, line = pty.fork()
    if pid == 0:
        os.execvp("bash", ["bash", "-c", 'bash "$1" "$2" "$3" | cmp - "$4" && echo SAME', "_", CRYPT, copy, key, f"{key}.text"])
    seen, asked = b"", 0
    while select.select([line], [], [], 90)[0]:
        try:
            got = os.read(line, 4096)
        except OSError:                                            # the other end is closed
            break
        seen += got
        if seen.count(b"Enter passphrase") > asked:
            time.sleep(0.2)
            os.write(line, words[min(asked, len(words) - 1)].encode() + b"\n")
            asked += 1
    else:
        os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    os.close(line)
    return seen.decode("utf-8", "replace"), asked


def real(top, key, copy):
    print("\n4. the real gpg:", bare("gpg", "--version").stdout.decode().split("\n")[0])
    gpg, opened = shutil.which("gpg"), (0, TEXT)
    keys = {"the default kind": (key, copy)}
    for label, more in (("a name of 320", {"uid": f"{'Name ' * 64}<made-up@example.org>"}), ("not ASCII", {"uid": "\u00c5sa \u0141uk\u00f3w <made-up@example.org>"}),
                        ("a second encryption key", {"sub": ("cv25519", "encr")})):
        keys[label] = made(top, label.replace(" ", "-"), **more)
    for label, (k, c) in keys.items():
        with open(k, "rb") as f, open(c, "rb") as g:
            mine, sealed = G.default_key(f.read()), g.read()
        refused = [n for n in range(15, 87) if G.one_try(gpg, ("/tmp", n), sealed, k, mine)[:2] != opened]
        ok(f"{label}: opens in a keyring with a path of each length from 15 to 86", not refused, refused)
        refused = [n for n in G.LENGTHS if G.one_try(gpg, ("/tmp", n), sealed, k)[:2] != opened]
        print(f"  NOTE: by gpg's own import alone, of the {len(G.LENGTHS)} lengths it is tried with, refused at: {refused or 'none'}")
    rsa = made(top, "rsa", kind="rsa2048", sub=("rsa2048", "encr"))
    ok("RSA: gpg's own import, at the first try", script(rsa[1], rsa[0]) == (0, TEXT, ""), script(rsa[1], rsa[0])[2])
    none, cut = os.path.join(top, "none"), os.path.join(top, "cut.tar.gz.gpg")
    with open(none, "w", encoding="utf-8") as f:
        f.write("not a key\n")
    with open(copy, "rb") as f, open(cut, "wb") as g:
        g.write(f.read()[:-40])
    for label, c, k, words in (("the key of another", copy, keys["a name of 320"][0], "No secret key"), ("a file that is no key", copy, none, "no valid OpenPGP data"), ("a copy that is cut", cut, key, "gpg:")):
        code, out, said = script(c, k)
        ok(f"{label}: refused at the first try, with gpg's words, and nothing comes out", code == 2 and out == b"" and f"at try 1 of {len(G.LENGTHS)}" in said and words in said, (code, len(out), said))
    long = os.path.join(top, "l" * 90)
    os.mkdir(long)
    ok("a TMPDIR with a long path changes nothing, and nothing is left in it", script(copy, key, env={**os.environ, "TMPDIR": long}) == (0, TEXT, "") and not os.listdir(long))
    with mock.patch.object(G.os, "access", lambda *_: False), mock.patch.object(G.tempfile, "gettempdir", lambda: long):
        ok("/tmp not writable and only a long folder: never a longer path than Python's own", all(len(long) + 9 <= n <= len(long) + 12 for _top, n in G.places()), G.places())
    with mock.patch.object(G.os, "access", lambda *_: False), mock.patch.object(G.tempfile, "gettempdir", lambda: "/var/tmp"):
        ok("...a short one: the lengths that open", [n for _top, n in G.places()] == list(G.LENGTHS), G.places())
    locked = made(top, "locked", word=WORD)
    with open(f"{locked[0]}.text", "wb") as f:
        f.write(TEXT)
    for label, words, asks, good in (("typed right: asked once, opened", [WORD], 1, True), ("a slip, then right: asked again", ["slip", WORD], 2, True), ("two slips: asked twice and no more", ["slip"], 2, False)):
        screen, asked = on_terminal(locked[1], locked[0], words)
        ok(f"a passphrase, {label}", asked == asks and ("SAME" in screen) == good and WORD not in screen, (asked, screen))
    ok("...then it does not say that the passphrase is wrong", "or a fault of GnuPG" in screen and "wrong" not in screen, screen)
    code, out, said = script(locked[1], locked[0], start_new_session=True)
    ok("...without a terminal: said so", code == 2 and out == b"" and "asked on a terminal" in said, (code, said))
    with open(locked[1], "rb") as f, mock.patch.object(G, "asked_passphrase", side_effect=[WORD.encode()]) as ask, contextlib.redirect_stderr(io.StringIO()):
        sealed = f.read()
        both = [G.open_copy(sealed, locked[0]) for _ in range(2)]
    ok("...two sealed parts one after the other: asked once", both == [TEXT, TEXT] and ask.call_count == 1, ask.call_count)


def main():
    taken_and_refused()
    same_lines()
    if not (shutil.which("gpg") and shutil.which("gpg-agent") and shutil.which("gpgconf")):
        print("SKIPPED: gpg is not installed: parts 3 and 4 not run")
        if fails:
            return 1
        return 77
    with tempfile.TemporaryDirectory(prefix="lg-", dir="/tmp") as top, tempfile.TemporaryDirectory(prefix="lg-gpg-") as place:
        key, copy = made(top, "plain")
        stand_in(top, place, key, copy)
        real(top, key, copy)
    return 1 if fails else 0


if __name__ == "__main__":
    ended = main()
    print(f"\n{checks - len(fails)} of {checks} GnuPG backup key checks passed" + (f"; FAILED: {fails}" if fails else ""))
    sys.exit(ended)
