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

print("tool_cfg: the password in the mongodump/mongorestore YAML reads back as it is (review 2026-12-15)")
tc = re.search(r"^tool_cfg\(\) \{.*?^\}", src, re.S | re.M)
ok("deploy.sh has tool_cfg", bool(tc))
if tc:
    import json  # noqa: E402
    pw = 'made-up\\pa"ss\\\\word\\"end\\'
    with tempfile.TemporaryDirectory(prefix="lg-test-toolcfg-") as t:
        r = subprocess.run(["bash", "-c", "set -euo pipefail\n" + tc.group(0) + '\nf=$(tool_cfg); cat "$f"'],
                           capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "TMPDIR": t, "MONGO_PASSWORD": pw})
        line = r.stdout.strip()
        try:
            got = json.loads(line[len("password: "):])     # YAML's double-quoted \\ and \" read as JSON's
        except ValueError:
            got = None
        ok("a password with backslashes and quotes is written so YAML reads it unchanged", got == pw, line[:80])
    calls = re.findall(r'^[ \t]*cfg=\$\(tool_cfg\)\n.*?rm -f "\$cfg"[^\n]*\n', src, re.S | re.M)
    ok("deploy.sh calls mongodump and mongorestore with tool_cfg's file (2 places)", len(calls) == 2, str(len(calls)))
    trap = re.search(r"""^trap '[^\n]*"\$\{cfg:-\}"[^\n]*' EXIT\b""", src, re.M)
    ok("deploy.sh removes tool_cfg's file on every exit (trap ... EXIT)", bool(trap))
    import os, signal, stat, time  # noqa: E401,E402
    for call in calls:
        tool = "mongodump" if "mongodump" in call else "mongorestore"
        for how in ("exit 1", "sleep 30"):          # a dump or restore that fails (wrong password), or is stopped
            with tempfile.TemporaryDirectory(prefix="lg-test-toolcfg-fail-") as t:
                tmp, bin_, bak = Path(t) / "tmp", Path(t) / "bin", Path(t) / "backups"
                tmp.mkdir(); bin_.mkdir(); bak.mkdir()
                dump, mark = bak / "x.archive.gz", Path(t) / "started"
                if tool == "mongorestore":
                    dump.write_text("a dump made earlier\n")
                # the stand-in writes part of the archive (mongodump), says it started, then fails or hangs
                (bin_ / tool).write_text('#!/bin/bash\nfor a; do case $a in --archive=*) [ "$0" = "${0%dump}" ] || '
                                         'echo partial >> "${a#--archive=}";; esac; done\ntouch "$MARK"\n' + how + "\n")
                (bin_ / tool).chmod(0o755)
                script = ("set -euo pipefail\numask 022\ndie() { echo \"DIE: $*\"; exit 1; }\n" + tc.group(0) + "\n"
                          + (trap.group(0) + "\n" if trap else "")
                          + f'PORT=27190 MONGO_USER=u AUTH_DB=admin MONGO_DB=lg_test_4242 DUMP="{dump}"\n'
                          + call + "echo PASSED\n")
                env = {"PATH": f"{bin_}:/usr/bin:/bin", "TMPDIR": str(tmp), "MONGO_PASSWORD": "made-up-pw", "MARK": str(mark)}
                pr = subprocess.Popen(["bash", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                                      env=env, start_new_session=True)
                if how.startswith("sleep"):
                    end = time.time() + 10
                    while not mark.exists() and time.time() < end and pr.poll() is None:
                        time.sleep(0.05)
                    try:
                        os.killpg(pr.pid, signal.SIGTERM)       # Ctrl-C or a stopped unit: the whole group
                    except ProcessLookupError:
                        pass
                try:
                    out = pr.communicate(timeout=20)[0]
                finally:
                    try:
                        os.killpg(pr.pid, signal.SIGKILL)       # nothing of the run is left behind
                    except ProcessLookupError:
                        pass
                left = sorted(p.name for p in tmp.iterdir())
                mode = stat.S_IMODE(dump.stat().st_mode) if dump.exists() else None
                what = "fails" if how == "exit 1" else "is stopped (SIGTERM)"
                ok(f"a {tool} that {what}: deploy.sh stops and its password file is removed",
                   pr.returncode != 0 and "PASSED" not in out and mark.exists() and not left,
                   f"rc={pr.returncode} left={left}")
                if tool == "mongorestore":
                    ok("…and the dump it restores from is kept", dump.exists() and dump.read_text() == "a dump made earlier\n")
                elif how == "exit 1":
                    ok("…and the partial dump is removed", not dump.exists(), mode)
                else:
                    ok("…and the partial dump left is 600 (owner only) from its first byte", mode == 0o600, oct(mode or 0))

print("Step 6 restores only a complete container dump (one with its .count file; review 2026-12-15)")
fn = re.search(r"^newest_complete_dump\(\) \{.*?^\}\n", src, re.S | re.M)
sel = re.search(r"^if \[\[ -z \$DUMP && ! -f \$MIGRATED_MARK \]\].*?^fi\n", src, re.S | re.M)
ok("deploy.sh picks the dump to restore (step 6)", bool(sel))
if sel:
    import os, time  # noqa: E401,E402

    def pick(files):
        """Run step 6's choice in a folder holding files {name: (age in seconds, text)}: (rc, output, names left)."""
        with tempfile.TemporaryDirectory(prefix="lg-test-dumppick-") as t:
            (Path(t) / "backups").mkdir()
            for name, (age, text) in files.items():
                f = Path(t) / "backups" / name
                f.write_text(text)
                os.utime(f, (time.time() - age, time.time() - age))
            script = ("set -euo pipefail\ndie() { echo \"DIE: $*\"; exit 1; }\nwarn() { echo \"WARN: $*\"; }\n"
                      + (fn.group(0) if fn else "") + f'cd "{t}"\nDUMP=""\nMIGRATED_MARK="{t}/.migrated"\n'
                      + sel.group(0) + 'echo "PICKED=$DUMP"\n')
            r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
            return r.returncode, r.stdout + r.stderr, sorted(p.name for p in (Path(t) / "backups").iterdir())

    A, B = "mongo-from-container-20261201-010000.archive.gz", "mongo-from-container-20261202-010000.archive.gz"
    every = {A: (200, "complete"), A + ".count": (200, "42\n"), B: (100, "partial")}
    rc, out, left = pick(every)
    ok("the newest dump has no .count (stopped): the older complete one is restored", rc == 0 and f"PICKED=backups/{A}" in out, out[-300:])
    ok("…saying it skipped the incomplete one, which is left as it is", f"Skipping backups/{B}" in out and left == sorted(every), (out[-300:], left))
    rc, out, left = pick({B: (100, "partial")})
    ok("no complete dump: a clear refusal, nothing restored, nothing deleted",
       rc != 0 and "No complete container dump" in out and "PICKED" not in out and left == [B], (rc, out[-300:], left))
    rc, out, left = pick({})
    ok("no dump at all: nothing to restore, no refusal", rc == 0 and "PICKED=\n" in out + "\n" and "DIE" not in out, (rc, out[-300:]))

print("MongoDB's packages, stopped half way (2026-12-22): the next run finishes them, and never takes someone else's MongoDB")
unf = re.search(r"^MONGO_MARK=.*?^mongo_unfinished\(\) \{.*?^\}\n", src, re.S | re.M)
who = re.search(r"^MONGO_PREEXISTING=0\n.*?(?=^MONGO_DB=)", src, re.S | re.M)
apt = re.search(r"^  if \[\[ \$MONGO_INSTALLED_NOW == 1 \]\]; then mkdir -p backups; : > .*?^  fi\n", src, re.S | re.M)
ok("deploy.sh marks the installation of the packages and reads the mark", bool(unf and who and apt))
PACKAGE = "# the package's own\nnet:\n  port: 27017\n"


def half(block, mark=True, conf=PACKAGE, data=(), have=True, more=""):
    """The block with a made-up /etc/mongod.conf, data folder and package record: (rc, output, is the mark there after)."""
    import hashlib
    with tempfile.TemporaryDirectory(prefix="lg-test-half-") as t:
        t = Path(t)
        (t / "data").mkdir()
        for name in data:
            (t / "data" / name).write_text("x")
        if conf is not None:
            (t / "mongod.conf").write_text(conf)
        if mark:
            (t / "backups").mkdir()
            (t / "backups" / ".mongodb-installing").write_text("")
        md5 = hashlib.md5(PACKAGE.encode()).hexdigest()          # noqa: S324 (dpkg's own record of a configuration file)
        text = ((unf.group(0) if unf else "false\n") + (block.group(0) if block else "false\n"))
        script = (f'set -euo pipefail\ncd "{t}"\nHAVE={int(have)}; APT_LOCK=()\ndie() {{ echo "DIE: $*"; exit 1; }}\n'
                  'command() { if [ "$*" = "-v mongod" ]; then [ "$HAVE" = 1 ]; else builtin command "$@"; fi; }\n'
                  f'dpkg-query() {{ echo " {t}/mongod.conf {md5}"; }}\n' + more
                  + text.replace("/etc/mongod.conf", f"{t}/mongod.conf").replace("/var/lib/mongodb", f"{t}/data")
                  + '\necho "BEFORE=${MONGO_PREEXISTING:-} NOW=$MONGO_INSTALLED_NOW"\n')
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
        return r.returncode, r.stdout + r.stderr, (t / "backups" / ".mongodb-installing").exists()


for label, kw, want, stays in (
        ("stopped after unpacking", {}, "BEFORE=0 NOW=1", True),
        ("stopped before its configuration was there", {"conf": None}, "BEFORE=0 NOW=1", True),
        ("no mark: a MongoDB that was here before", {"mark": False}, "BEFORE=1 NOW=0", False),
        ("a mark, but its configuration was changed by someone", {"conf": PACKAGE + "security:\n"}, "BEFORE=1 NOW=0", False),
        ("a mark, but it holds data", {"data": ("WiredTiger",)}, "BEFORE=1 NOW=0", False),
        ("a mark, and no MongoDB (the packages never came)", {"have": False, "conf": None}, "BEFORE=0 NOW=0", False),
        ("deploy.sh's own configuration, from an earlier run", {"conf": "# Managed by /x/deploy.sh - edit .env\n"}, "BEFORE=0 NOW=0", False)):
    rc, out, there = half(who, **kw)
    ok(f"{label}: {want}, the mark {'stays' if stays else 'is gone'}", rc == 0 and want in out and there == stays, (rc, out[-300:], there))
FIRST = "MONGO_INSTALLED_NOW=1\n"
rc, out, there = half(apt, mark=False, conf=None, have=False, more=FIRST + 'sudo() { [ -f backups/.mongodb-installing ] && echo MARKED; HAVE=1; }\n')
ok("the mark is there while apt-get runs, and until deploy.sh's own configuration is written", rc == 0 and "MARKED" in out and there, (rc, out[-300:]))
rc, out, there = half(apt, mark=False, conf=None, have=False, more=FIRST + "sudo() { return 100; }\n")
ok("apt-get fails and no MongoDB came: it stops, and the mark is gone", rc == 1 and "DIE" in out and not there, (rc, out[-300:]))
rc, out, there = half(apt, mark=False, conf=None, have=False, more=FIRST + "sudo() { HAVE=1; return 100; }\n")
ok("…a package did not configure: it stops, and the mark stays for the next run", rc == 1 and "DIE" in out and there, (rc, out[-300:]))
rc, out, there = half(apt, mark=False, more="MONGO_INSTALLED_NOW=0\nsudo() { :; }\n")
ok("only the tools were missing beside a MongoDB that was here: no mark", rc == 0 and not there, (rc, out[-300:]))
places = [src.find(x) for x in ("sudo tee /etc/mongod.conf >/dev/null; changed=1", '\nrm -f "$MONGO_MARK"', "# ---------------------------------------------------------------- 5. user")]
ok("the mark goes once /etc/mongod.conf says whose it is", places[0] > 0 and places == sorted(places), str(places))
ok("a run that finishes them installs the packages again, also when every command is there", 'elif [[ $MONGO_INSTALLED_NOW == 1 ]] || ! command -v mongod' in src)

print("A processor without AVX: said before anything is installed (deploy.sh, with a made-up /proc/cpuinfo, uname and systemctl)")
guard = re.search(r"^if \[\[ \$LOCAL != false \]\] && mongo_no_avx .*$", src, re.M)
noavx = re.search(r"^NO_AVX=.*?^mongo_no_avx\(\) \{.*?^\}\n", src, re.S | re.M)
ok("deploy.sh asks it before the first package", bool(guard and noavx) and guard.start() < src.find('info "Checking system packages"'))
for label, cpu, arch, local, runs, stops in (
        ("x86_64 without avx", "flags\t\t: fpu sse4_2\n", "x86_64", "true", 1, True),
        ("…also when a longer word holds it (avx_vnni)", "flags\t\t: fpu avx_vnni\n", "x86_64", "true", 1, True),
        ("x86_64 with avx", "flags\t\t: fpu avx avx2\n", "x86_64", "true", 1, False),
        ("aarch64, which has none", "Features\t: fp asimd\n", "aarch64", "true", 1, False),
        ("flags that cannot be read", "", "x86_64", "true", 1, False),
        ("a mongod that runs", "flags\t\t: fpu sse4_2\n", "x86_64", "true", 0, False),
        ("a MongoDB on another server", "flags\t\t: fpu sse4_2\n", "x86_64", "false", 1, False)):
    with tempfile.TemporaryDirectory(prefix="lg-test-avx-") as t:
        t = Path(t)
        (t / "cpuinfo").write_text(cpu)
        (t / "bin").mkdir()
        (t / "bin" / "uname").write_text(f"#!/bin/sh\necho {arch}\n")
        (t / "bin" / "uname").chmod(0o755)
        (t / "deploy.sh").write_text(src.replace("/proc/cpuinfo", f"{t}/cpuinfo"))
        env = {"PATH": f"{t}/bin:/usr/bin:/bin"}
        script = ('set -euo pipefail\ndie() { echo "DIE: $*"; exit 1; }\n' + f"systemctl() {{ return {runs}; }}\nLOCAL={local}\n"
                  + ((noavx.group(0) + guard.group(0)) if noavx and guard else "false") + "\necho WENT ON\n").replace("/proc/cpuinfo", f"{t}/cpuinfo")
        r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)
        q = subprocess.run(["bash", str(t / "deploy.sh"), "--mongodb-no-avx"], capture_output=True, text=True, env=env)
    ok(f"{label}: " + ("stopped, and it says why" if stops else "it goes on"), (r.returncode == 1 and "DIE" in r.stdout and "AVX" in r.stdout and "WENT ON" not in r.stdout)
       if stops else (r.returncode == 0 and r.stdout.strip() == "WENT ON"), (r.returncode, r.stdout, r.stderr[-200:]))
    if runs and local == "true":
        ok("…and so is install.sh's question answered (--mongodb-no-avx)", (q.returncode == 0 and "AVX" in q.stdout) if stops else (q.returncode == 1 and not q.stdout), (q.returncode, q.stdout, q.stderr[-200:]))

print("The rule over the code: no downloaded key piped straight into gpg --dearmor")
sys.path.append(str(Path(__file__).resolve().parent))
import test_report_names as trn  # noqa: E402

# the platform: the lookup the pipeline's tests share (LG_PLATFORM_DIR, else beside it, as the pipeline finds it)
plat_dir, plat_tried = trn.platform_dir()
ok("the platform is found (LG_PLATFORM_DIR, or beside the pipeline)", plat_dir is not None,
   "tried: " + ", ".join(plat_tried))
# the code check's own rule (deploy/stale_files.py): with the platform installed beside an unfinished MongoDB (a remote one
# chosen instead), a file at the top would be "not in the release", and the installation called not to be used
import importlib.util  # noqa: E402
sys.dont_write_bytecode = True                             # no compiled file beside the platform's code
spec = importlib.util.spec_from_file_location("lg_stale_files", Path(plat_dir or ROOT / "platform") / "deploy" / "stale_files.py")
stale = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stale)
mark_rel = re.search(r"^MONGO_MARK=(\S+)", src, re.M)
with tempfile.TemporaryDirectory(prefix="lg-test-mark-") as t:
    for rel in ("deploy.sh", ".planted", mark_rel.group(1) if mark_rel else "none"):
        (Path(t) / rel).parent.mkdir(exist_ok=True)
        (Path(t) / rel).write_text("")
    seen = [e["rel"] for e in stale.unlisted_entries(t, "database", {"deploy.sh"})]
ok("the mark is no unknown file for the code check (a planted one at the top is)", bool(mark_rel) and seen == [".planted"], str(seen))
plat_sh = sorted(Path(plat_dir or ROOT / "platform").joinpath("deploy").glob("*.sh"))
ok(f"{len(plat_sh)} of the platform's deploy/*.sh read (above 0)", len(plat_sh) > 0, "tried: " + ", ".join(plat_tried))
bad = []
for p in list(HERE.glob("*.sh")) + plat_sh + list(ROOT.glob("*.sh")):
    for i, line in enumerate(p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if re.search(r"(curl|wget)\b.*\|.*gpg\b.*--dearmor", line):
            bad.append(f"{p.name}:{i}")
ok("no curl/wget | gpg --dearmor in any shipped script", not bad, ", ".join(bad))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
