#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer adds age, the backup encryption tool, as an OPTIONAL package (v2026.12.11.2).
age is not in REQ_PKGS (apt-get stops the whole call at a package it cannot find). install.sh's age_optional, after
the required packages, installs age in its own apt-get call when `apt-cache policy age` shows a candidate; when there is
none, or the install fails, or the package manager stays busy, it prints one warning (GnuPG still encrypts backups; how
to add age later) and the installation goes on.
The step is cut out of install.sh with its own helpers (log, bg_wait, row, pkg_ok, its ERR trap) and RUN with stand-ins
first on PATH: apt-cache (the candidate from a file), sudo (records; apt-get install succeeds or fails), dpkg-query
(age installed once the stand-in install ran). No real apt, no sudo, nothing as root. Plus the guide and CHANGELOG rows.
Run: tests/check_installer_age.py   (its own #! line: compiled files kept away from the code)"""
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import lg_guides  # noqa: E402

checks, fails = 0, []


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


def write(p, text, mode=0o644):
    with open(p, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.chmod(p, mode)


def fn(src, name):
    """A shell function's text: one line (ending in }), or from `name() {` to its closing } on a line of its own."""
    m = re.search(rf"(?m)^{re.escape(name)}\(\) *\{{[^\n]*\}}[ \t]*$", src)
    if m:
        return m.group(0) + "\n"
    m = re.search(rf"(?ms)^{re.escape(name)}\(\) *\{{.*?\n\}}\n", src)
    return m.group(0) if m else ""


def bash_array(text, name):
    """The words of NAME=( ... ) as bash reads them (quotes kept together, the first unquoted ) ends it); None if absent."""
    start = text.find("\n" + name + "=(")
    if start < 0:
        return None
    lex = shlex.shlex(text[start + len(name) + 3:], posix=True, punctuation_chars="()")
    lex.whitespace_split = True
    out = []
    for tok in lex:
        if tok == ")":
            return out
        out.append(tok)
    return None


if os.geteuid() == 0:
    print("run as an ordinary user: nothing here may run as root")
    sys.exit(1)
inst = read("tools/release_root/install.sh")
print("1. install.sh: age is optional, after the required packages")
pkgs, why = bash_array(inst, "REQ_PKGS") or [], bash_array(inst, "REQ_WHY") or []
ok("install.sh has REQ_PKGS and REQ_WHY, one label per package", bool(pkgs) and len(why) == len(pkgs), (pkgs, why))
ok("age is NOT in REQ_PKGS (a missing age would stop the whole required-package call)", pkgs and "age" not in pkgs, pkgs)
ok("gnupg is in REQ_PKGS (the warning says GnuPG is installed)", "gnupg" in pkgs, pkgs)
crypt = read("manage/backup_crypt.sh")
ok("manage/backup_crypt.sh encrypts to a GnuPG public key with gpg (no age needed)",
   re.search(r"(?ms)^ *gpg\)\n.*?gpg --homedir .*--recipient-file .*--encrypt", crypt) is not None)
req = inst.find('run "missing packages"')
call = re.search(r"(?m)^age_optional$", inst)
ok("age_optional runs once, after the required packages are installed and checked",
   req > 0 and call is not None and call.start() > inst.find("These packages could not be installed", req) > req
   and len(re.findall(r"(?m)^age_optional$", inst)) == 1)
ok("age is installed in its own apt-get call", "apt-get install -y -qq age && pkg_ok age" in inst)
inst_lines = [ln for ln in inst.splitlines() if "apt-get install" in ln]
ok("exactly one apt-get install line of install.sh names age",
   len([ln for ln in inst_lines if re.search(r"\bage\b", ln)]) == 1, [ln for ln in inst_lines if "age" in ln])
req_line = next((ln for ln in inst.splitlines() if 'run "missing packages"' in ln), "")
ok('the required-package apt-get call ends in "${MISSING[@]}" (nothing added to it)',
   req_line.rstrip().endswith('apt-get "${APT_LOCK[@]}" install -y -qq "${MISSING[@]}"'), req_line)
m_upd = re.search(r'(?m)^APT_UPDATED=0\nif \[\[ \$\{#MISSING\[@\]\} -gt 0 \]\]; then\n(?:.*\n)*?  run "apt-get update"[^\n]*\n'
                  r"  APT_UPDATED=1\n", inst)
ok("APT_UPDATED=0 just before the required-package block, APT_UPDATED=1 right after its apt-get update", m_upd is not None)

HELPERS = [fn(inst, n) for n in ("log", "gauge_close", "bg_wait", "log_now", "live_line", "live_end", "fail", "pkg_ok",
                                 "row", "age_candidate", "age_optional")]
OKM = (re.search(r"(?m)^OKM=.*$", inst) or [""])[0]
ERR_LINE = (re.search(r"(?m)^trap '.*' ERR$", inst) or [""])[0]
ok("the step and install.sh's own helpers cut out", all(HELPERS) and bool(OKM) and bool(ERR_LINE),
   [h[:30] for h in HELPERS])
HEAD = ("set -Eeuo pipefail\n"
        "GAUGE_OPEN=0; UI=text; INTERACTIVE=0; W=80; PCT=0; GAUGE_MSG=; B=; R=; RED=; GRN=; YEL=; CYN=; TITLE=t\n"
        "LIVE_OPEN=0; LIVE_LAST=''; LIVE_T=-100\n"
        + "".join(HELPERS) + OKM + "\n" + ERR_LINE + "\n"
        + 'wait_for_apt() { [ "${APT_BUSY:-0}" = 0 ]; }\n'       # the package-manager wait (database/apt_wait.sh)
        + 'APT_UPDATED="$T_APT_UPDATED"\nage_optional\necho "AFTER the age step"\n')
STUBS = {
    # the candidate is read from a file; apt-get update (through sudo) may change it (AFTER_UPDATE). Without LC_ALL=C
    # the label is translated, as apt-cache does in a German locale: the step must ask in the C locale
    "apt-cache": '#!/bin/bash\n[ "$*" = "policy age" ] || exit 1\n'
                 'lab=Kandidat; [ "${LC_ALL:-}" = C ] && lab=Candidate\n'
                 'printf "age:\\n  Installed: (none)\\n  %s: %s\\n" "$lab" "$(cat "$T/cand")"\n',
    "sudo": '#!/bin/bash\nprintf "%s\\n" "$*" >> "$T/sudo.log"\n'
            'case "$*" in\n'
            '  *"apt-get update"*) [ "${UPDATE_FAIL:-0}" = 1 ] && { echo "E: stand-in update failed"; exit 100; }\n'
            '                      [ -n "${AFTER_UPDATE:-}" ] && printf "%s" "$AFTER_UPDATE" > "$T/cand"; exit 0 ;;\n'
            '  *"apt-get install"*) [ "${INSTALL_FAIL:-0}" = 1 ] && { echo "E: stand-in install failed"; exit 100; }\n'
            '                       touch "$T/age-installed"; exit 0 ;;\nesac\nexit 1\n',
    "dpkg-query": '#!/bin/bash\n[ "${*: -1}" = age ] && [ -e "$T/age-installed" ] && { printf "install ok installed"; exit 0; }\nexit 1\n',
}


def go(cand, apt_updated="1", installed=False, **extra):
    t = tempfile.mkdtemp(prefix="lg-age-test.")
    try:
        os.makedirs(os.path.join(t, "bin"))
        for name, body in STUBS.items():
            write(os.path.join(t, "bin", name), body, 0o755)
        write(os.path.join(t, "cand"), cand)
        if installed:
            write(os.path.join(t, "age-installed"), "")
        write(os.path.join(t, "step.sh"), HEAD)
        # LC_ALL empty: the apt-cache stand-in translates its label unless the step itself sets C
        env = dict(os.environ, T=t, LC_ALL="", LOG=os.path.join(t, "install.log"), T_APT_UPDATED=apt_updated,
                   PATH=os.path.join(t, "bin") + os.pathsep + os.environ.get("PATH", ""))
        env.update(extra)
        r = subprocess.run(["bash", os.path.join(t, "step.sh")], capture_output=True, text=True, env=env, timeout=120)
        calls = open(os.path.join(t, "sudo.log")).read().splitlines() if os.path.exists(os.path.join(t, "sudo.log")) else []
        # row() wraps a long value under its column (fold -s keeps the space): read it back as one line
        return r.returncode, re.sub(r"\n {41}", "", r.stdout + r.stderr), calls
    finally:
        shutil.rmtree(t, ignore_errors=True)


INSTALL = "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq age"
WARN = ("Backups can still be encrypted with a GnuPG public key (GnuPG is installed). To add age later: "
        "sudo apt install age.")


def warned_once(out):
    return out.count(WARN) == 1


print("2. age available: installed in its own call")
rc, out, calls = go("1.2.1-1build1")
ok("exit 0 and the installation goes on", rc == 0 and "AFTER the age step" in out, (rc, out))
ok("one apt-get install of age alone, no apt-get update (the lists were just updated)", calls == [INSTALL], calls)
ok("no warning; the row says installed", WARN not in out and "age 1.2.1-1build1 installed" in out, out)

print("3. age not in the archives (candidate none)")
rc, out, calls = go("(none)")
ok("exit 0 and the installation goes on", rc == 0 and "AFTER the age step" in out, (rc, out))
ok("no apt-get update and no apt-get install (the lists were updated in this run)", calls == [], calls)
ok("one warning: not in the archives, GnuPG, how to add age later",
   warned_once(out) and "age was not found in the package lists" in out, out)

print("3b. age available and the lists not updated in this run: installed, no apt-get update")
rc, out, calls = go("1.2.1-1build1", apt_updated="0")
ok("exit 0, one apt-get install of age, no update, no warning",
   rc == 0 and "AFTER the age step" in out and calls == [INSTALL] and WARN not in out, (rc, calls, out))

print("4. age available, its install fails")
rc, out, calls = go("1.2.1-1build1", INSTALL_FAIL="1")
ok("exit 0 and the installation goes on", rc == 0 and "AFTER the age step" in out, (rc, out))
ok("the install was tried once", calls == [INSTALL], calls)
ok("one warning: could not be installed, GnuPG, how to add age later",
   warned_once(out) and "age could not be installed (see the log)" in out, out)

print("5. no candidate and the lists not updated in this run: one apt-get update, then installed")
rc, out, calls = go("(none)", apt_updated="0", AFTER_UPDATE="1.2.1-1build1")
ok("exit 0, update then install, no warning",
   rc == 0 and "AFTER the age step" in out and len(calls) == 2 and "apt-get update" in calls[0] and calls[1] == INSTALL
   and WARN not in out, (rc, calls, out))

print("6. age already installed; the package manager busy")
rc, out, calls = go("1.2.1-1build1", installed=True)
ok("already installed: no apt call, no warning", rc == 0 and not calls and WARN not in out and "AFTER the age step" in out,
   (rc, calls, out))
rc, out, calls = go("1.2.1-1build1", APT_BUSY="1")
ok("package manager busy: no install, one warning, the installation goes on",
   rc == 0 and not calls and warned_once(out) and "you stopped waiting for the package manager" in out
   and "AFTER the age step" in out, (rc, calls, out))
rc, out, calls = go("(none)", apt_updated="0", APT_BUSY="1", AFTER_UPDATE="1.2.1-1build1")
ok("busy before the optional apt-get update: no update, no install, one warning, the installation goes on",
   rc == 0 and not calls and warned_once(out) and "you stopped waiting for the package manager" in out
   and "AFTER the age step" in out, (rc, calls, out))
rc, out, calls = go("(none)", apt_updated="0", UPDATE_FAIL="1", AFTER_UPDATE="1.2.1-1build1")
ok("the optional apt-get update fails: one update, no install, one warning, the installation goes on",
   rc == 0 and len(calls) == 1 and "apt-get update" in calls[0] and warned_once(out)
   and "age was not found in the package lists" in out and "AFTER the age step" in out, (rc, calls, out))

print("7. guides and CHANGELOG")
for rel in lg_guides.guides(ROOT, ["docs/OPERATIONS.md", "tools/release_root/docs/OPERATIONS.md"]):
    t = read(rel)
    ok(f"{rel}: no step installing age on the server", bool(t) and "install age for the server" not in t
       and "`age` is `sudo apt install age`" not in t)
    ok(f"{rel}: says the guided installer adds age when available, else the command",
       "The guided installer adds `age` when available, else `sudo apt install age`." in " ".join(t.split()))
    clause = "(first `sudo apt install age` there if it is missing)"
    ok(f"{rel}: both server-side first backups (Linux, WSL step 5) carry the same age clause",
       " ".join(t.split()).count(clause) == 2)
    # the platform folder holds .env and backup_public_key; the Looking Glass folder is the one above (with install.sh).
    # A guide-wide ban, read as one line, so a rewrap cannot split a phrase past the check.
    loose = [p for p in ("beside `.env`", "beside Looking Glass's `.env`", "<looking glass folder>/backup_public_key")
             if p in " ".join(t.split())]
    ok(f"{rel}: nowhere in the guide a bare \"beside `.env`\", \"beside Looking Glass's `.env`\" or "
       "\"<looking glass folder>/backup_public_key\" (say platform/.env)", not loose, loose)
    ok(f"{rel}: the copy step installs the key as the service's user, mode 644",
       "sudo install -o <service user> -m 644 backup_public_key <platform folder>/" in t)
    ok(f"{rel}: the administrator's own computer still installs age", "winget install FiloSottile.age" in t
       and "brew install age" in t)
for rel in lg_guides.guides(ROOT, ["docs/INSTALLATION.md", "tools/release_root/docs/INSTALLATION.md"]):
    t = read(rel)
    opt = "sudo apt install -y age   # optional\n"
    ok(f"{rel}: age not in the required apt lines (A3, B1); an optional age line after each",
       "sudo apt install -y python3-venv python3-pip curl openssl\n" + opt in t
       and "sudo apt update && sudo apt install -y python3-venv python3-pip git curl openssl ufw\n" + opt in t
       and t.count(opt) == 2)
# backup_crypt.sh reads BACKUP_PUBLIC_KEY from .env, else backup_public_key beside .env; data/ is never read for it
for rel in lg_guides.guides(ROOT, ["docs/OPERATIONS.md", "tools/release_root/docs/OPERATIONS.md",
                                   "docs/INSTALLATION.md", "tools/release_root/docs/INSTALLATION.md",
                                   "docs/CONFIGURATION.md", "tools/release_root/docs/CONFIGURATION.md"]):
    t = read(rel)
    bad = [ln for ln in t.splitlines() if "data/backup_public_key" in ln]
    ok(f"{rel}: no line names data/backup_public_key (never read; the key goes beside .env)", bool(t) and not bad, bad)
for rel in lg_guides.guides(ROOT, ["docs/CONFIGURATION.md", "tools/release_root/docs/CONFIGURATION.md"]):
    t = read(rel)
    sec = t.split("\n## Files in `data/`\n", 1)[1].split("\n## ", 1)[0] if "\n## Files in `data/`\n" in t else ""
    ok(f"{rel}: the Files in data/ table has no backup_public_key row (it is not a data/ file)",
       bool(sec) and "backup_public_key" not in sec)
cl = read("tools/release_root/CHANGELOG.md")
sec = cl.split("\n## 2026-12-11 (2)\n", 1)[-1].split("\n## ", 1)[0] if "\n## 2026-12-11 (2)\n" in cl else ""
ok("CHANGELOG 2026-12-11 (2): existing installations run sudo apt install age once", "`sudo apt install age` once" in sec)

print(f"\n{checks - len(fails)}/{checks} installer age checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
