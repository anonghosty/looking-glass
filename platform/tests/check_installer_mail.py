#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer and the mail settings of an earlier database/.env (2026-12-21).
- IMAP_TLS_CA_FILE named there is used by the installer's own login check, and written again when a re-install replaces
  database/.env (the summary names it), for the same mail server only; for another one it is not used, and the summary
  says so; without one the question says what to choose for such a server;
- MAIL_AUTH is read by the pipeline's rule (database/switches.py mail_auth): "on" and "block" hold back, "off", "no",
  "0" and "false" are off, "log" with a comment behind it stays log, a word that is none of its own (and "off" with a
  comment) holds back; the summary says when it was none of the clear words, never the value.
The functions and lines are cut out of install.sh and RUN in a temporary folder with a stand-in for the pipeline: no
mailbox, no network, no root.
Run: tests/check_installer_mail.py   (its own #! line: compiled files kept away from the code)"""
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


def cut(pattern, what):
    m = re.search(pattern, inst)
    ok(f"install.sh: {what} found", bool(m))
    return (m.group(0) if m else "false") + "\n"


def fn(name):
    return cut(rf"(?ms)^{name}\(\) \{{.*?^\}}$", name)


def run(body, env_text, **env):
    """body run with DB_DIR holding this database/.env (None: none); the output and the exit code."""
    with tempfile.TemporaryDirectory(prefix="lg-test-mail-") as t:
        for d in ("db", "install-logs"):
            os.makedirs(os.path.join(t, d))
        if env_text is not None:
            with open(os.path.join(t, "db", ".env"), "w", encoding="utf-8") as fh:
                fh.write(env_text)
        chk = os.path.join(t, "chk")                       # in the pipeline's place: what it was given, on one line
        with open(chk, "w", encoding="utf-8") as fh:
            fh.write('#!/bin/bash\n[ "$2" = --env-file ] || exit 9\necho "OK: $(tr "\\n" "|" < "$3")"\n')
        os.chmod(chk, 0o755)
        script = f"set -Eeuo pipefail\nROOT='{t}'; DB_DIR='{t}/db'; CHK='{chk}'; WANT_DB=1\nlog() {{ :; }}\n" + FN + body
        r = subprocess.run(["bash", "-c", script], env=dict(os.environ, **env), capture_output=True, text=True, timeout=30, cwd=t)
        return r.stdout + r.stderr, r.returncode


FN = (cut(r"(?m)^env_get\(\) \{.*\}$", "env_get") + "".join(fn(n) for n in ("_env_py", "env_set", "check_mail", "imap_ca", "mail_auth_word", "mail_auth_note", "env_lists")))
START = "IMAP_SERVER=Mail.example.org; imap_ca\n"          # the capital: a name's letters may be typed either way
ANSWERS = ("M_PROVIDER=imap; IMAP_SERVER=mail.example.org; IMAP_USER=reports; IMAP_PASSWORD=not-a-real-one; IMAP_FOLDER=inbox; "
           "IMAP_VERIFY_TLS=true\n")

print("The certificate file of the mail server")
CA = "IMAP_SERVER=mail.example.org\nIMAP_TLS_CA_FILE=/etc/ssl/mail/our mail.pem\n"
CA_LINE = CA.splitlines(True)[1]
out, rc = run(START + ANSWERS + "check_mail\n", "MAIL_PROVIDER=imap\n" + CA)
ok("the login check gets the file database/.env names, spaces and all", rc == 0 and "IMAP_TLS_CA_FILE='/etc/ssl/mail/our mail.pem'|" in out, (rc, out))
for label, text in (("no database/.env yet", None), ("database/.env names none", "IMAP_TLS_CA_FILE=\n")):
    out, rc = run(START + ANSWERS + "check_mail\n", text)
    ok(f"{label}: the login check runs without one", rc == 0 and "IMAP_TLS_CA_FILE=|" in out and "IMAP_SERVER=mail.example.org|" in out, (rc, out))
names = sorted(set(re.findall(r"\$\{?([A-Z][A-Z_]+)", fn("env_lists"))) - {"IMAP_TLS_CA_FILE", "WANT_DB", "WANT_PF", "KEEP_DB_ENV", "KEEP_PF_ENV"})
LISTS = "".join(f"{n}=x; " for n in names) + "WANT_PF=0; KEEP_PF_ENV=no\n"
SHOW = 'env_lists\nprintf "%s\\n" "${DB_PLAIN[@]}"\n'
out, rc = run(START + LISTS + "KEEP_DB_ENV=no\n" + SHOW, CA)
ok("database/.env replaced: the file is among what is written into the new one", rc == 0 and CA_LINE in out, (rc, out))
for label, server in (("another mail server", "imap.gmail.com"), ("no IMAP mailbox", "")):
    out, rc = run(LISTS + f"IMAP_SERVER='{server}'; imap_ca\nKEEP_DB_ENV=no\n" + SHOW + 'echo "NOTE $IMAP_CA_NOTE"\n', CA)
    ok(f"{label} now: the file is not used, not written, and it is said", rc == 0 and "IMAP_TLS_CA_FILE=\n" in out
       and "our mail.pem" not in out and "NOTE the certificate file of the earlier mail server" in out, (rc, out))
out, rc = run("IMAP_SERVER=imap.gmail.com; imap_ca\necho \"NOTE $IMAP_CA_NOTE.\"\n", "IMAP_SERVER=mail.example.org\n")
ok("another mail server and no file before: nothing is said", rc == 0 and "NOTE ." in out, (rc, out))
ok("it is asked wherever the mail server is known: Google's, the one typed, and before the summary",
   "IMAP_SERVER=imap.gmail.com; imap_ca\n" in inst and 'IMAP_SERVER="$REPLY"; imap_ca\n' in inst
   and inst.index('[[ "$KEEP_DB_ENV" = no ]]; then imap_ca; fi') < inst.index('\n  imap) MAIL_DESC=') < inst.index("\nenv_precheck\n")
   and 'MAIL_DESC+="${IMAP_CA_NOTE:+; $IMAP_CA_NOTE}"' in inst)
out, rc = run(START + LISTS + "KEEP_DB_ENV=yes\n" + SHOW, CA)
ok("database/.env kept: that line is not touched", rc == 0 and "EMAIL_DAYS=x" in out and "IMAP_TLS_CA_FILE" not in out, (rc, out))
TEXT = cut(r'(?ms)^        ca_text="A mail server.*?^\$IMAP_TLS_CA_FILE \(IMAP_TLS_CA_FILE\)\."$', "the question's words on the certificate")
out, rc = run(START + TEXT + 'echo "$ca_text"\n', CA)
ok("the question names the file and says it is kept", rc == 0 and "/etc/ssl/mail/our mail.pem" in out and "kept" in out
   and "continue anyway" not in out, (rc, out))
out, rc = run(START + TEXT + 'echo "$ca_text"\n', None)
ok("without one it says what to choose now and where to name the file afterwards", rc == 0 and "continue anyway" in out
   and "IMAP_TLS_CA_FILE in" in out and "docs/MAIL_SETUP.md" in out, (rc, out))
DESC = cut(r"(?m)^  imap\) MAIL_DESC=.*$", "the summary's mailbox line")
out, rc = run(START + ANSWERS + 'case imap in\n' + DESC + 'esac\necho "$MAIL_DESC"\n', CA)
ok("the summary says the file is kept", rc == 0 and "IMAP_TLS_CA_FILE kept: /etc/ssl/mail/our mail.pem" in out, (rc, out))

print("MAIL_AUTH, read as the pipeline reads it")
WORDS = {"": "log", "log": "log", "LOG": "log", "enforce": "enforce", "Block": "enforce", "on": "enforce", "off": "off", "0": "off",
         "false": "off", "No": "off", "yes": "enforce", "log # first": "log", "log# first": "log", "logs": "enforce", "off # later": "enforce", "# log": "enforce"}
CLEAR = ("", "log", "LOG", "enforce", "Block", "on", "off", "0", "false", "No")
out, rc = run("for w in " + " ".join(f"'{w}'" for w in WORDS) + '; do mail_auth_word "$w"; done\n', None)
ok("each word gives the mode of the pipeline's rule", rc == 0 and out.split() == list(WORDS.values()), (rc, out))
for w, mode in WORDS.items():
    out, rc = run(f"mail_auth_note '{w}'\n", None)
    ok(f"'{w}': {'nothing to say' if w in CLEAR else 'named, with what it counted as'}", rc == 0 and (
        out.strip() == "" if w in CLEAR else f"it counted as {mode}" in out and "first" not in out and "later" not in out), (rc, out))
READ = cut(r"(?ms)^  MAIL_AUTH_NOW=.*?^  \[\[ -z \"\$MAIL_AUTH_NOW\" \]\] \|\| [^\n]*$", "the earlier MAIL_AUTH read")
for text, want in (("MAIL_AUTH=on\n", "enforce yes"), ("MAIL_AUTH=block\n", "enforce yes"), ("MAIL_AUTH=ENFORCED\n", "enforce yes"),
                   ("MAIL_AUTH=log\n", "log no"), ("MAIL_AUTH=off\n", "off no"), ("OTHER=1\n", "log none")):
    out, rc = run("declare -A PREV=()\n" + READ + 'echo "$MAIL_AUTH ${PREV[MAIL_AUTH_BLOCK]:-none}"\n', text)
    ok(f"{text.strip()}: kept as {want.split()[0]}, and the answer offered first is {want.split()[1]}", rc == 0 and out.strip() == want, (rc, out))
SAID = cut(r"(?m)^Sender check:.*$", "the summary's sender check line")
SAID = SAID.rstrip().removesuffix("; fi").removesuffix('"')
for word, want, never in (("enforce", "HELD BACK", "recorded only"), ("log", "recorded only", "HELD BACK"), ("off", "not checked", "recorded only")):
    out, rc = run(f'MAIL_AUTH={word}\nS="{SAID}"\necho "$S"\n', None)
    ok(f"the summary says what {word} does", rc == 0 and want in out and never not in out, (rc, out))

out, rc = run(f'MAIL_AUTH=log; MAIL_AUTH_NOW="log # first"\nS="{SAID}"\necho "$S"\n', None)
ok("the summary names an earlier value that was not clear", rc == 0 and "recorded only" in out and "it counted as log" in out, (rc, out))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
