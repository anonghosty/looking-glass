#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy.sh trusts MongoDB's apt signing key only with its pinned fingerprint (install_mongo_key), run here with
keys made here, a stand-in for curl and sudo, and a keyring path in a temporary folder (nothing is installed):
- the pinned key is installed; a key with another fingerprint, or a file holding a second key, is refused and no
  keyring is written
- a MONGO_SERIES with no pin stops, unless MONGO_KEY_FINGERPRINT in .env names that key
- the rule over the code: the 8.0 pin is MongoDB's published fingerprint, and no shipped script pipes a downloaded
  key straight into gpg --dearmor
Run: .venv/bin/python tests/test_mongo_key_pin.py"""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
ROOT = HERE.parent
checks, fails = 0, []
MONGO_80 = "4B0752C1BCA238C0B4EE14DC41DE058A4E7DCA05"     # server-8.0.asc (pgp.mongodb.com, keyserver.ubuntu.com, keys.openpgp.org)


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


src = (HERE / "deploy.sh").read_text(encoding="utf-8")
m = re.search(r"^MONGO_KEY_FPS=.*?(?=^if \[\[ \$LOCAL == false \]\])", src, re.S | re.M)
ok("deploy.sh has the pinned key check (MONGO_KEY_FPS, install_mongo_key)", bool(m) and "install_mongo_key()" in (m.group(0) if m else ""))
ok("…and installs MongoDB's key only through it", 'install_mongo_key "$SERIES" "$KEYRING"' in src)
ok(f"…the MongoDB 8.0 pin is {MONGO_80}", f"8.0={MONGO_80}" in src)
gpg = shutil.which("gpg")
ok("gpg is there to run the check (never skipped)", bool(gpg))

if m and gpg:
    block = m.group(0)
    with tempfile.TemporaryDirectory(prefix="lg-test-mongokey-") as t:
        t = Path(t)
        home, bin_ = t / "gnupg", t / "bin"
        home.mkdir(mode=0o700); bin_.mkdir()

        def run(*a, **kw):
            return subprocess.run(list(a), capture_output=True, text=True, env={"GNUPGHOME": str(home), "PATH": "/usr/bin:/bin"}, **kw)

        keys = {}
        for n in ("one", "two"):
            run("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key", f"Test {n} <{n}@example.org>", "ed25519", "sign", "never")
            fp = run("gpg", "--with-colons", "--list-keys", f"{n}@example.org").stdout
            keys[n] = re.search(r"^fpr:+([0-9A-F]{40}):", fp, re.M).group(1)
            (t / f"{n}.asc").write_text(run("gpg", "--armor", "--export", f"{n}@example.org").stdout)
        (t / "both.asc").write_text((t / "one.asc").read_text() + (t / "two.asc").read_text())
        # curl stand-in: serves the file named in SERVE to -o; sudo stand-in: runs the command as it is
        (bin_ / "curl").write_text('#!/bin/bash\nwhile [ $# -gt 0 ]; do [ "$1" = -o ] && { cp "$SERVE" "$2"; exit $?; }; shift; done\nexit 22\n')
        (bin_ / "sudo").write_text('#!/bin/bash\nexec "$@"\n')
        for f in ("curl", "sudo"):
            (bin_ / f).chmod(0o755)
        envf = t / ".env"

        def deploy(series, serve, pins=None, env_text=""):
            envf.write_text(env_text)
            ring = t / f"ring-{series}.gpg"
            ring.unlink(missing_ok=True)
            script = ("set -euo pipefail\ncd " + str(t) + "\n"
                      "die() { echo \"DIE: $*\"; exit 1; }\n"
                      "env_get() { local v; v=$(grep -E \"^$1=\" .env | head -n1 | cut -d= -f2- || true); printf '%s' \"${v:-${2-}}\"; }\n"
                      + block + ("\nMONGO_KEY_FPS=" + repr(pins).replace("'", '"') if pins is not None else "")
                      + f'\ninstall_mongo_key "{series}" "{ring}"\necho INSTALLED\n')
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                               env={"GNUPGHOME": str(home), "PATH": f"{bin_}:/usr/bin:/bin", "SERVE": str(t / serve)})
            return r.stdout + r.stderr, ring.exists()

        out, ring = deploy("8.0", "one.asc", pins=f"8.0={keys['one']}")
        ok("the pinned key is installed as the keyring", "INSTALLED" in out and ring, out[-300:])
        out, ring = deploy("8.0", "two.asc", pins=f"8.0={keys['one']}")
        ok("a key with another fingerprint is refused, no keyring written", "unexpected fingerprint" in out and not ring, out[-300:])
        out, ring = deploy("8.0", "both.asc", pins=f"8.0={keys['one']}")
        ok("a file holding the pinned key and a second one is refused", "unexpected fingerprint" in out and not ring, out[-300:])
        out, ring = deploy("8.0", "one.asc")
        ok("with the real 8.0 pin, a key made here is refused", "DIE" in out and not ring, out[-300:])
        out, ring = deploy("7.0", "one.asc")
        ok("a series with no pin stops and says what to set", "MONGO_KEY_FINGERPRINT" in out and not ring, out[-300:])
        out, ring = deploy("7.0", "one.asc", env_text=f"MONGO_KEY_FINGERPRINT={keys['one'].lower()}\n")
        ok("…with MONGO_KEY_FINGERPRINT naming that key, it is installed", "INSTALLED" in out and ring, out[-300:])
        out, ring = deploy("7.0", "two.asc", env_text=f"MONGO_KEY_FINGERPRINT={keys['one']}\n")
        ok("…and another key is still refused", "unexpected fingerprint" in out and not ring, out[-300:])
        run("gpgconf", "--kill", "all")

print("The rule over the code: no downloaded key piped straight into gpg --dearmor")
bad = []
for p in list(HERE.glob("*.sh")) + list((ROOT / "platform" / "deploy").glob("*.sh")) + list(ROOT.glob("*.sh")):
    for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if re.search(r"(curl|wget)\b.*\|.*gpg\b.*--dearmor", line):
            bad.append(f"{p.name}:{i}")
ok("no curl/wget | gpg --dearmor in any shipped script", not bad, ", ".join(bad))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
