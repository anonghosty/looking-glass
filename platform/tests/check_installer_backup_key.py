#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer takes the backup key's PUBLIC line (age1...) and writes platform/backup_public_key (2026-12-18).
- the question is asked only when the installation has no backup key yet, and unattended only when the answers file
  names BACKUP_AGE_KEY (an older answers file without the line never stops the installation);
- v_agekey takes one age public line or nothing, and refuses anything else (a private key, two lines, a path);
- the backup step writes the line once, mode 644, never over a file or a link already there; with no line (or one
  refused) the warning to add a key stays.
The validator and the backup step are cut out of install.sh and RUN in a temporary folder: no apt, no sudo, no root.
Run: tests/check_installer_backup_key.py   (its own #! line: compiled files kept away from the code)"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import lg_guides  # noqa: E402

checks, fails = 0, []
GOOD = "age1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l" + "qpzry9x8gf2tvdw0s3jn54khce"   # made up: 58 bech32 characters
assert len(GOOD) == 62
PQ = "age1pq1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l" * 61                 # made up: the long kind


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(("  ok   " if cond else "  FAIL ") + label + ("" if cond else f"  [{str(info)[:600]}]"), flush=True)
    if not cond:
        fails.append(label)


def read(rel):
    try:
        with open(os.path.join(ROOT, lg_guides.guide(ROOT, rel)), encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""                                          # a missing file FAILS the rows below, never a skip


if os.geteuid() == 0:
    print("run as an ordinary user: nothing here may run as root")
    sys.exit(1)
inst = read("tools/release_root/install.sh")
print("1. the question")
m = re.search(r"(?m)^v_agekey\(\) \{.*\}$", inst)
ok("install.sh has v_agekey", bool(m))
vfn = m.group(0) if m else ""
q = re.search(r"(?ms)^  BACKUP_AGE_KEY=\"\"\n  if (.*?)\n    ask_input BACKUP_AGE_KEY .*? v_agekey\n    BACKUP_AGE_KEY=\"\$REPLY\"\n  fi\n", inst)
ok("the question BACKUP_AGE_KEY is asked with v_agekey and kept in BACKUP_AGE_KEY", bool(q))
cond = q.group(1) if q else ""
ok("…only with a terminal, or when the answers file names it", '[[ "$INTERACTIVE" = 1 ]] || [[ -n "${ANS[BACKUP_AGE_KEY]+x}" ]]' in cond, cond)
ok("…only when no backup_public_key (file or link) and no BACKUP_PUBLIC_KEY in .env",
   all(s in cond for s in ('! -e "$PF_DIR/backup_public_key"', '! -L "$PF_DIR/backup_public_key"', "^BACKUP_PUBLIC_KEY=.+")), cond)
ok("the question names the public line only, made on the administrator's own computer",
   bool(q) and "OFF this server" in q.group(0) and "age-keygen -y" in q.group(0))
ok("asked after the platform's other questions (inside the platform part)",
   0 < inst.find("ask_secret NVD_API_KEY") < inst.find("ask_input BACKUP_AGE_KEY") < inst.find("ask_menu ACCESS_MODE"))

print("2. v_agekey, run")
for val, want, label in [
        ("", 0, "empty (add it later)"), (GOOD, 0, "an age public line"),
        ("AGE-SECRET-KEY-1" + "Q" * 58, 1, "a private key"), (GOOD + "\n" + GOOD, 1, "two lines"),
        (PQ, 1, "a post-quantum public key"), ("AGE-SECRET-KEY-PQ-1" + "Q" * 58, 1, "a private post-quantum key"),
        (GOOD[:-1], 1, "one character short"), (GOOD + "q", 1, "one character long"),
        (GOOD[:10] + "b" + GOOD[11:], 1, "a letter age never uses (b)"), ("/srv/x/backup_public_key", 1, "a path"),
        ("age1" + GOOD[4:].upper(), 1, "capitals"), (GOOD + "; rm -rf ~", 1, "a line with more after it")]:
    r = subprocess.run(["bash", "-c", vfn + '\nv_agekey "$1"', "x", val], capture_output=True, text=True, timeout=30)
    ok(f"{label}: {'taken' if want == 0 else 'refused'}", r.returncode == want, (r.returncode, r.stdout))
    ok("…nothing of it is repeated", val == "" or val[:24] not in r.stdout + r.stderr, r.stdout)
    ok("…said to be a post-quantum key only when it is one", ("does not support these yet" in r.stdout) == (val == PQ), r.stdout)

print("3. the backup step, run")
b = re.search(r"(?ms)^    if \[\[ ! -s \"\$PF_DIR/backup_public_key\" \]\].*?\n    fi\n", inst)
ok("install.sh's backup step is found", bool(b))
step = b.group(0) if b else "false\n"
ok("…writes with set -C (never over a file or link) and umask 022", "set -C; umask 022" in step)
ok("…the warning to add a key stays for no line", "refuses until you add a key" in step)


def run_step(key, pre=None):
    with tempfile.TemporaryDirectory() as d:
        pf = os.path.join(d, "platform")
        os.mkdir(pf)
        open(os.path.join(pf, ".env"), "w").close()
        target = os.path.join(d, "elsewhere")
        if pre == "file":
            with open(os.path.join(pf, "backup_public_key"), "w") as fh:
                fh.write("age1theirs\n")
        elif pre == "link":
            os.symlink(target, os.path.join(pf, "backup_public_key"))
        script = vfn + "\nlog() { :; }\nPF_DIR=\"$1\"; BACKUP_AGE_KEY=\"$2\"; PF_WARN=\"\"\n" + step + 'printf "WARN=%s" "$PF_WARN"\n'
        r = subprocess.run(["bash", "-c", script, "x", pf, key], capture_output=True, text=True, timeout=30)
        p = os.path.join(pf, "backup_public_key")
        body = open(p).read() if os.path.isfile(p) and not os.path.islink(p) else None
        mode = oct(os.stat(p).st_mode & 0o777) if body is not None else None
        return r, body, mode, os.path.exists(target)


r, body, mode, _ = run_step(GOOD)
ok("a valid line: written as one line, mode 644, no warning", body == GOOD + "\n" and mode == "0o644" and "refuses" not in r.stdout,
   (body, mode, r.stdout, r.stderr))
# the owner: install.sh runs as the ordinary user who runs Looking Glass, never root, and the write is not under sudo,
# so the key is that user's (the service's user), as manage/backup.sh and Settings -> Update read it
ok("install.sh refuses to run as root (so the key is written by the service's user)",
   'Run ./install.sh as the ordinary user who will run Looking Glass (not root, not with sudo).' in inst
   and re.search(r'(?m)^\[\[ "\$\(id -u\)" != 0 \]\] \|\| \{ echo "Run \./install\.sh as the ordinary user', inst) is not None)
wl = [ln for ln in step.splitlines() if 'backup_public_key")' in ln and "printf" in ln]
ok("…and the write is not under sudo", len(wl) == 1 and "sudo" not in wl[0], wl)
with tempfile.TemporaryDirectory() as d:
    pf = os.path.join(d, "platform")
    os.mkdir(pf)
    subprocess.run(["bash", "-c", vfn + "\nlog() { :; }\nPF_DIR=\"$1\"; BACKUP_AGE_KEY=\"$2\"; PF_WARN=\"\"\n" + step, "x", pf, GOOD],
                   capture_output=True, text=True, timeout=30)
    st = os.stat(os.path.join(pf, "backup_public_key")) if os.path.isfile(os.path.join(pf, "backup_public_key")) else None
    ok("…the written key belongs to the user who ran the step, mode 644",
       st is not None and st.st_uid == os.getuid() and (st.st_mode & 0o777) == 0o644, st)

print("3b. unattended (an answers file, no terminal), the question cut out and run")
helpers = "".join(m.group(0) + "\n" for m in [re.search(rf"(?ms)^{n}\(\) *\{{.*?\n\}}\n|^{n}\(\) *\{{[^\n]*\}}$", inst)
                                               for n in ("_pre", "is_private", "ask_input")] if m)
ok("_pre, is_private and ask_input are found", helpers.count("() {") >= 3, helpers[:200])
stubs = ("log() { :; }; remember() { :; }; record() { :; }; step() { return 1; }; shown() { :; }; msg() { :; }\n"
         "prev() { printf '%s' \"${2-}\"; }; fit_windows() { :; }; go_back() { return 1; }; cancelled() { exit 9; }\n"
         "UI=text; ASSUME_YES=0; STEP_DEF=''; BACK_HINT=''; declare -A ANS=()\n")


def run_q(answers, interactive=0):
    with tempfile.TemporaryDirectory() as d:
        pf = os.path.join(d, "platform")
        os.mkdir(pf)
        setans = "".join(f"ANS[{k}]={shlex_q(v)}\n" for k, v in answers.items())
        script = (stubs + vfn + "\n" + helpers + f"INTERACTIVE={interactive}; PF_DIR=\"$1\"\n" + setans
                  + (q.group(0) if q else "false\n") + 'printf "KEY=[%s]" "$BACKUP_AGE_KEY"\n')
        return subprocess.run(["bash", "-c", script, "x", pf], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)


def shlex_q(v):
    return "'" + v.replace("'", "'\\''") + "'"


r = run_q({})
ok("no answers-file line and no terminal: not asked, nothing given, the install goes on", r.returncode == 0 and "KEY=[]" in r.stdout,
   (r.returncode, r.stdout, r.stderr))
r = run_q({"BACKUP_AGE_KEY": ""})
ok("the example's empty BACKUP_AGE_KEY=: taken as empty, the install goes on", r.returncode == 0 and "KEY=[]" in r.stdout,
   (r.returncode, r.stdout, r.stderr))
r = run_q({"BACKUP_AGE_KEY": GOOD})
ok("a valid line in the answers file: taken", r.returncode == 0 and f"KEY=[{GOOD}]" in r.stdout, (r.returncode, r.stdout, r.stderr))
r = run_q({"BACKUP_AGE_KEY": "AGE-SECRET-KEY-1" + "Q" * 58})
ok("an invalid line in the answers file: the install stops with the reason",
   r.returncode == 1 and "Answer for BACKUP_AGE_KEY is not valid" in r.stderr and "KEY=" not in r.stdout,
   (r.returncode, r.stdout, r.stderr))
r = run_q({"BACKUP_AGE_KEY": PQ})
ok("a post-quantum key in the answers file: the install stops, says that it is not supported, and repeats nothing of it",
   r.returncode == 1 and "does not support these yet" in r.stderr and "KEY=" not in r.stdout and PQ[:24] not in r.stdout + r.stderr, (r.returncode, r.stdout, r.stderr))
r, body, mode, _ = run_step(PQ)
ok("...and at the backup step: nothing written, the warning stays", body is None and "refuses until you add a key" in r.stdout, (body, r.stdout))
r, body, mode, _ = run_step("")
ok("no line: nothing written, the warning stays", body is None and "refuses until you add a key" in r.stdout, (body, r.stdout))
r, body, mode, _ = run_step("AGE-SECRET-KEY-1" + "Q" * 58)
ok("a private key given: nothing written, the warning stays", body is None and "refuses until you add a key" in r.stdout,
   (body, r.stdout))
r, body, mode, _ = run_step(GOOD, pre="file")
ok("a key already there: left as it was", body == "age1theirs\n", body)
r, body, mode, made = run_step(GOOD, pre="link")
ok("a link already there: not followed, nothing written through it", not made, made)

print("4. the answers example and the guide")
ex = read("tools/release_root/install.answers.example")
ok("install.answers.example names BACKUP_AGE_KEY (empty)", re.search(r"(?m)^BACKUP_AGE_KEY=$", ex) is not None)
ops = read("tools/release_root/docs/OPERATIONS.md")        # the shipped guide (a release: ../docs/OPERATIONS.md)
ok("OPERATIONS.md: paste the age1 line when install.sh asks", "Paste the `age1` line when `install.sh` asks" in ops)

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
