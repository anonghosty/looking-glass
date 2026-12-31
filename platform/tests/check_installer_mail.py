#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer and the mail settings of an earlier database/.env (2026-12-21).
- IMAP_TLS_CA_FILE named there is used by the installer's own login check, and written again when a re-install replaces
  database/.env (the summary names it), for the same mail server only; for another one it is not used, and the summary
  says so. It is asked after the mail folder, or named in the answers file: the file must be there, be readable and hold
  a certificate, or nothing goes on; a refused certificate stops and says to name the file;
- IMAP_VERIFY_TLS is gone: never asked nor written, an answers file with "no" stops before anything is changed, and a
  kept database/.env that still has it switched off is named in the summary;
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


FN = (cut(r"(?m)^env_get\(\) \{.*\}$", "env_get") + "".join(fn(n) for n in ("_env_py", "env_set", "check_mail", "imap_ca", "imap_off_note", "imap_expired_note", "imap_expired_rerun", "mail_auth_word", "mail_auth_note", "env_lists")))
START = "IMAP_SERVER=Mail.example.org; imap_ca\n"          # the capital: a name's letters may be typed either way
ANSWERS = ("M_PROVIDER=imap; IMAP_SERVER=mail.example.org; IMAP_USER=reports; IMAP_PASSWORD=not-a-real-one; IMAP_FOLDER=inbox\n")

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
   and 'MAIL_DESC+="${IMAP_CA_NOTE:+; $IMAP_CA_NOTE}' in inst)
out, rc = run(START + LISTS + "KEEP_DB_ENV=yes\n" + SHOW, CA)
ok("database/.env kept: that line is not touched", rc == 0 and "EMAIL_DAYS=x" in out and "IMAP_TLS_CA_FILE" not in out, (rc, out))
TEXT = cut(r'(?m)^        \[\[ "\$reason" != \*IMAP_TLS_CA_FILE\* \]\] \|\| [^\n]*$', "what a refused certificate adds to the reason")
out, rc = run("reason='it is self-signed: name it in IMAP_TLS_CA_FILE'\n" + TEXT + 'echo "$reason"\n', None)
ok("a refused certificate says to name the file, here or in the answers file", rc == 0 and "name that file" in out
   and "answers file: IMAP_TLS_CA_FILE=" in out and "continue anyway" not in out, (rc, out))
out, rc = run("reason='login refused'\n" + TEXT + 'echo "$reason"\n', None)
ok("…another failure adds nothing", rc == 0 and out == "login refused\n", (rc, out))

print("The mail server's certificate file, asked and in the answers file")
QUESTIONS = "".join(cut(rf"(?m)^{n}\(\) \{{.*\}}(?: *#.*)?$", n) for n in ("remember", "is_private", "prev", "replaying", "record", "shown", "v_env_secret", "v_nonempty")) \
    + "".join(fn(n) for n in ("msg", "_pre", "step", "ask_input", "ask_secret", "v_host", "v_imap_ca", "after_failure"))
ASKED = cut(r"(?ms)^    imap\)\n      M_PROVIDER=imap\n.*?^      done ;;$", "the questions of an IMAP mailbox")
AGAIN = cut(r'(?m)^if \[\[ \$WANT_DB = 1 \]\] && \[\[ "\$KEEP_DB_ENV" = no \]\]; then imap_ca; fi', "the look before the summary")
HEAD = ('ANSWERS=x; UI=text; ASSUME_YES=0; B=; R=; D=; RED=; YEL=; MAG=; TITLE=; QN=0; REPLAY_TO=0\n'
        "declare -a STEPS=() SHOWN=() REPLAY_K=() REPLAY_V=(); declare -A ANS=() PREV=([IMAP_TLS_CA_FILE]=/of/another/server.pem) MEM=()\n"
        'checking() { :; }\npassed() { echo "PASSED $1"; }\nFOLDER_TIP=; IMAP_CA_NOTE=; CERT_FOR=; IMAP_TLS_CA_FILE=; KEEP_DB_ENV=no\n')
GIVEN = "ANS=([IMAP_SERVER]=mail.example.org [IMAP_USER]=reports [IMAP_PASSWORD]=not-a-real-one [IMAP_FOLDER]=inbox)\n"
OLD_FILE = "IMAP_SERVER=mail.example.org\nIMAP_TLS_CA_FILE={}\n"


def asked(more, env_text=None, typed=None, answers=GIVEN):
    """The mailbox questions run as they are, then the look before the summary and what is written; typed: at a terminal."""
    with tempfile.TemporaryDirectory(prefix="lg-test-typed-") as t:
        stdin = os.path.join(t, "typed")
        with open(stdin, "w", encoding="utf-8") as fh:
            fh.write(typed or "")
        body = (QUESTIONS + HEAD + LISTS + answers + f"INTERACTIVE={0 if typed is None else 1}\n" + more + f"exec < '{stdin}'\n"
                + "case imap in\n" + ASKED + "esac\n" + AGAIN + SHOW + 'echo "NOTE $IMAP_CA_NOTE."\n')
        return run(body, env_text)


with tempfile.TemporaryDirectory(prefix="lg-test-cert-") as t:
    pem, key, empty, shut, folder = (os.path.join(t, n) for n in ("our mail.pem", "key.pem", "text.pem", "shut.pem", "folder"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=mail.example.org", "-keyout", key, "-out", pem], capture_output=True, timeout=60)
    ok("a made-up certificate is there to name", os.path.isfile(pem) and os.path.isfile(key))
    os.mkdir(folder)
    for p, mode in ((empty, 0o600), (shut, 0o000)):
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("no certificate\n")
        os.chmod(p, mode)
    used, written = f"IMAP_TLS_CA_FILE='{pem}'|", f"IMAP_TLS_CA_FILE={pem}\n"
    named = "ANS[IMAP_TLS_CA_FILE]='{}'\n".format
    # by the answers file, no terminal
    out, rc = asked(named(pem))
    ok("answers file, a good file: the login check gets it and it is written", rc == 0 and used in out and written in out, (rc, out))
    out, rc = asked('mkdir "$DB_DIR/secrets"; cp "' + pem + '" "$DB_DIR/secrets/mail.pem"\n' + named("secrets/mail.pem"))
    ok("…a path inside the pipeline's folder counts from there, as the pipeline reads it",
       rc == 0 and "IMAP_TLS_CA_FILE=secrets/mail.pem|" in out and "IMAP_TLS_CA_FILE=secrets/mail.pem\n" in out, (rc, out))
    for label, p, why in (("not there", os.path.join(t, "none.pem"), "No such file"), ("a folder", folder, "No such file"),
                          ("a key, no certificate", key, "No certificate (PEM)"), ("other text", empty, "No certificate (PEM)"),
                          ("not readable", shut, "cannot be read by this account")):
        out, rc = asked(named(p) + "ANS[SKIP_FAILED_CHECKS]=yes\n")
        ok(f"answers file, {label}: stops before the login check, with the reason", rc == 1 and why in out
           and "IMAP_TLS_CA_FILE is not valid" in out and "PASSED" not in out, (rc, out))
        out, rc = asked("", typed=f"{p}\n\n{pem}\n")
        ok(f"typed, {label}: the reason, and asked again", rc == 0 and why in out and used in out and written in out, (rc, out))
    # an expired certificate that the present database/.env accepts. FAILS on the old code: nothing said that a new file does not
    REFUSED = "check_mail() { echo \"the mail server's certificate has expired: ask whoever runs that server\"; return 1; }\n"
    LINE, SAID = "IMAP_SERVER=Mail.Example.org\nIMAP_ACCEPT_EXPIRED_CERT={}\n".format, "IMAP_ACCEPT_EXPIRED_CERT is on in the present database/.env"
    go_on = "ANS[SKIP_FAILED_CHECKS]=yes\n"
    for value in ("yes", " On ", "TRUE", "1"):
        out, rc = asked(REFUSED + go_on, LINE(value))
        ok(f"expired, {value!r} in database/.env: said, with the two ways on", rc == 0 and SAID in out and 'No at "Existing settings"' in out
           and "Settings → Workers" in out, (rc, out))
    for label, env_text, more in (("the line off", LINE("no"), ""), ("an unclear value", LINE("maybe"), ""), ("no line", "IMAP_SERVER=mail.example.org\n", ""),
                                  ("another mail server's line", LINE("yes").replace("Example", "example2"), ""), ("no database/.env", None, ""),
                                  ("a certificate file of its own", LINE("yes"), named(pem)),
                                  ("another failure", LINE("yes"), "check_mail() { echo 'login refused'; return 1; }\n")):
        out, rc = asked(REFUSED + go_on + more, env_text)
        ok(f"…{label}: nothing said", rc == 0 and "Check failed" in out and SAID not in out, (rc, out))
    # a re-run that keeps its database/.env goes on past an expired date, and past nothing else. FAILS on the old code: it stopped
    ASK = "the mail server's certificate has expired: ask whoever runs that server to renew it. "
    fault = "check_mail() {{ echo \"{}\"; return 1; }}\n".format
    ONLY = fault(ASK + "If that cannot wait (not recommended): Settings, Workers, The mail server's certificate")
    OLD = fault(ASK + "It cannot be accepted meanwhile: it expired more than 90 days ago")
    kept, HERE_ENV, WAITS = "ANS[KEEP_DB_ENV]=no\n", "IMAP_SERVER=Mail.Example.org\n", 'trap \'echo "LATE ${MAIL_LATE:-none}"\' EXIT\n'
    for label, how in (("only its date", ONLY), ("more than 90 days ago", OLD)):
        out, rc = asked(how + kept + WAITS, HERE_ENV)
        ok(f"a re-run that keeps database/.env, {label}: it goes on, says so aloud, and keeps it for the end", rc == 0
           and out.count("CERTIFICATE HAS EXPIRED: no report e-mail is read until it is renewed") == 2 and "login was not tried" in out
           and "PASSED" not in out and "LATE THE MAIL" in out, (rc, out))
    # KEEP_DB_ENV=no means "do not replace": the file's sum before and after. FAILS on the old code: the line did not say it
    SUM = 'sum() { sha256sum "$DB_DIR/.env" | cut -c1-64; }\n'
    out, rc = asked(ONLY + kept + SUM + 'echo "WAS $(sum)"\ntrap \'echo "NOW $(sum)"\' EXIT\n', HERE_ENV + "EMAIL_DAYS=7\n")
    sums = re.findall(r"(?m)^(?:WAS|NOW) ([0-9a-f]{64})$", out)
    ok("…that step leaves database/.env byte for byte, and says what no means", rc == 0 and len(sums) == 2 and sums[0] == sums[1]
       and "it is not replaced (KEEP_DB_ENV=no: do not replace)" in out, (rc, out))
    WRITE = cut(r'(?ms)^  for kv in "\$\{DB_PLAIN\[@\]\}" "\$\{DB_SECRET\[@\]\}"; do\n.*?^  done$', "the writing of database/.env")
    for label, days, same in (("the answers it already holds: the same sum", "x", True), ("another look-back: that line alone changes", "3", False)):
        have = HERE_ENV + f"IMAP_PASSWORD='not a real one'\nEMAIL_DAYS={days}\nMAIL_AUTH=x\nREPORT_SOURCE=x\n"
        out, rc = run(START + LISTS + "KEEP_DB_ENV=yes; SS_API_KEY=\nenv_lists\n" + SUM + 'echo "WAS $(sum)"\ncp "$DB_DIR/.env" before\n' + WRITE
                      + 'echo "NOW $(sum)"\ndiff before "$DB_DIR/.env" || true\n', have)
        sums = re.findall(r"(?m)^(?:WAS|NOW) ([0-9a-f]{64})$", out)
        lines = re.findall(r"(?m)^[<>] .*$", out)
        ok(f"a kept database/.env, {label}", rc == 0 and len(sums) == 2 and (sums[0] == sums[1]) is same
           and lines == ([] if same else ["< EMAIL_DAYS=3", "> EMAIL_DAYS=x"]), (rc, out))
    for label, env_text, more in (
            ("a first installation", None, ONLY + kept), ("database/.env replaced", HERE_ENV, ONLY + "ANS[KEEP_DB_ENV]=yes\n"), ("no answer about database/.env", HERE_ENV, ONLY),
            ("another mail server than before", "IMAP_SERVER=old.example.org\n", ONLY + kept),
            ("another certificate than the pipeline knew", HERE_ENV, fault(ASK + "It cannot be accepted meanwhile: it is not the one the pipeline knew") + kept),
            ("what the pipeline knew is damaged", HERE_ENV, fault(ASK + "It cannot be accepted meanwhile: secrets/mail_certificate.json, what the pipeline knew of it, cannot be used") + kept),
            ("an authority above it has expired", HERE_ENV, fault("an authority above the mail server's certificate has expired: ask whoever runs that mail server to renew it. Nothing was sent") + kept),
            ("expired, and not known whether more is wrong", HERE_ENV, fault("the certificate of mail.example.org has expired (certificate has expired): ask whoever runs that mail server to renew it") + kept),
            ("another name", HERE_ENV, fault("the certificate of mail.example.org is for another name (x)") + kept),
            ("a refused login that quotes the words", HERE_ENV, fault("login refused for reports: " + ASK + "If that cannot wait") + kept)):
        out, rc = asked(more + WAITS, env_text)
        ok(f"…{label}: it stops as before", rc == 1 and "Check failed: Mailbox login" in out and "LATE none" in out, (rc, out))
    out, rc = asked("ANS=([KEEP_DB_ENV]=no)\n" + ONLY + WAITS, HERE_ENV, typed="mail.example.org\nreports\nnot-a-real-one\nnot-a-real-one\ninbox\n\nc\n")
    ok("…a person at the terminal is asked, as before", rc == 0 and "Check failed: Mailbox login" in out and "LATE none" in out, (rc, out))
    advice = os.path.join(next((d for d in (os.path.join(ROOT, "..", "database"), os.path.expanduser("~/shadowserver")) if os.path.isdir(d)), ""), "mail_sources.py")
    with open(advice, encoding="utf-8") as fh:
        said = fh.read()
    ok("…the words it goes by are the pipeline's own", all(w in said for w in (ASK + "{what}", '"If that cannot wait', "It cannot be accepted meanwhile: {", "it expired more than {ACCEPT_DAYS} days ago")))
    ok("…it is asked for this mailbox only, and the end and the summary say it", inst.count('imap_expired_rerun "$reason"') == 1
       and '\nDB_WARN="${MAIL_LATE:-}"\n' in inst and "${MAIL_LATE:+; ITS CERTIFICATE HAS EXPIRED}" in inst)
    out, rc = run(START + ANSWERS + "check_mail\n", "MAIL_PROVIDER=imap\n" + LINE("yes"))
    ok("…and the login check is never told to accept it", rc == 0 and "IMAP_SERVER=mail.example.org|" in out.replace("Mail.", "mail.")
       and "ACCEPT_EXPIRED" not in out and "ACCEPT_EXPIRED" not in fn("check_mail"), (rc, out))
    for label, more in (("an empty line", named("")), ("no line", "")):
        out, rc = asked(more)
        ok(f"answers file, {label}: goes on without a file", rc == 0 and "PASSED" in out and "IMAP_TLS_CA_FILE=|" in out
           and "IMAP_TLS_CA_FILE=\n" in out, (rc, out))
    out, rc = asked("", OLD_FILE.format(pem))
    ok("…no line and a file in database/.env for this server: that one is used and kept", rc == 0 and used in out and written in out, (rc, out))
    out, rc = asked(named(""), OLD_FILE.format(pem))
    ok("…an empty line there: it is dropped", rc == 0 and "IMAP_TLS_CA_FILE=|" in out and "IMAP_TLS_CA_FILE=\n" in out, (rc, out))
    # at a terminal
    out, rc = asked("", typed="\n")
    ok("asked, empty: a public authority; last.answers' file of another server is not offered", rc == 0
       and "Leave it empty when a public authority signed it" in out and "IMAP_TLS_CA_FILE=\n" in out and "/of/another" not in out, (rc, out))
    out, rc = asked("", OLD_FILE.format(pem), typed="\n")
    ok("asked, with a file in database/.env for this server: that one is offered", rc == 0 and used in out and written in out, (rc, out))
    out, rc = asked("", "IMAP_SERVER=old.example.org\nIMAP_TLS_CA_FILE=/etc/ssl/old.pem\n", typed=f"{pem}\n")
    ok("asked, another mail server than before: the file typed is written, the old one is not", rc == 0 and written in out
       and "old.pem" not in out and "NOTE ." in out, (rc, out))
    # the login check refuses the certificate
    REFUSED = "check_mail() { echo 'it is self-signed: name its file in IMAP_TLS_CA_FILE'; return 1; }\n"
    out, rc = asked(REFUSED)
    ok("a refused certificate stops, and says to name the file", rc == 1 and "Check failed" in out and "name that file" in out
       and "MAIL_PROVIDER=" not in out, (rc, out))
    NAMED_OK = "check_mail() { [ -n \"$IMAP_TLS_CA_FILE\" ] || { echo 'name its file in IMAP_TLS_CA_FILE'; return 1; }; echo fine; }\n"
    out, rc = asked("ANS=()\n" + NAMED_OK, typed="mail.example.org\nreports\nnot-a-real-one\nnot-a-real-one\ninbox\n\nr\n"
                    f"mail.example.org\nreports\nnot-a-real-one\nnot-a-real-one\ninbox\n{pem}\n")
    ok("…at a terminal: change the answer, name the file, and it goes on", rc == 0 and "PASSED" in out and written in out, (rc, out))

print("IMAP_VERIFY_TLS is gone")
out, rc = run(START + ANSWERS + "check_mail\nKEEP_DB_ENV=no\n" + LISTS + SHOW, "MAIL_PROVIDER=imap\nIMAP_VERIFY_TLS=false\n" + CA)
ok("neither the login check nor the new database/.env gets it", rc == 0 and "IMAP_SERVER=" in out and "IMAP_VERIFY_TLS" not in out, (rc, out))
ok("it is not asked", "ask_yesno IMAP_VERIFY_TLS" not in inst and "\nIMAP_VERIFY_TLS" not in read("tools/release_root/install.answers.example"))
STOP = cut(r'(?ms)^  case "\$\{ANS\[IMAP_VERIFY_TLS\]:-\}" in .*?^  esac$', "the answers file's old line")
for word, stops in (("no", True), ("No", True), ("false", True), ("off", True), ("0", True), ("yes", False), ("true", False), (None, False)):
    given = "" if word is None else f"ANS[IMAP_VERIFY_TLS]='{word}'\n"
    out, rc = run("declare -A ANS=(); ANSWERS=made-up.answers\n" + given + STOP + "echo went on\n", None)
    ok(f"an answers file with {'no such line' if word is None else word}: {'stops, saying what to do' if stops else 'goes on'}",
       (rc == 1 and "IMAP_TLS_CA_FILE" in out and "Nothing was changed" in out and "went on" not in out) if stops
       else (rc == 0 and out == "went on\n"), (rc, out))
for text, named in (("IMAP_VERIFY_TLS=false\n", True), ("IMAP_VERIFY_TLS=Off\n", True), ("MAIL_PROVIDER=imap\nIMAP_VERIFY_TLS='no'\n", True),
                    ("IMAP_VERIFY_TLS=true\n", False), ("IMAP_VERIFY_TLS=false # x\n", False), ("OTHER=1\n", False),
                    ("MAIL_PROVIDER=gmail_api\nIMAP_VERIFY_TLS=false\n", False)):
    out, rc = run("echo \"kept unchanged$(imap_off_note)\"\n", text)
    ok(f"database/.env kept with {text.strip()!r}: {'the summary says no e-mail is read' if named else 'nothing to say'}",
       rc == 0 and (("NO E-MAIL IS READ" in out and "docs/MAIL_SETUP.md" in out) if named else out == "kept unchanged\n"), (rc, out))
SAID = cut(r'(?m)^\[\[ "\$KEEP_DB_ENV" = yes \]\] && S\+="\ndatabase/\.env:.*"$', "the summary's line on a kept database/.env")
for label, key, names in (("e-mail", "SS_API_KEY=", "EMAIL_DAYS, MAIL_AUTH, REPORT_SOURCE"),
                          ("the report API", "SS_API_KEY=k", "EMAIL_DAYS, MAIL_AUTH, REPORT_SOURCE, SHADOWSERVER_API_KEY, SHADOWSERVER_API_SECRET")):
    out, rc = run(START + LISTS + f"KEEP_DB_ENV=yes; {key}; S=\nenv_lists\nimap_off_note() {{ echo ' NOTE'; }}\n{SAID}\necho \"$S\"\n", CA)
    ok(f"the summary names what is set in a kept database/.env ({label}), and the mailbox note", rc == 0 and out == f"\ndatabase/.env:    kept; only these are set in it: {names} NOTE\n", (rc, out))
ok("neither question says a kept file stays unchanged", "keep the existing file unchanged" not in inst and inst.count("(No = keep the existing file; ") == 2)
DESC = cut(r"(?m)^  imap\) MAIL_DESC=.*$", "the summary's mailbox line")
out, rc = run(START + ANSWERS + 'case imap in\n' + DESC + 'esac\necho "$MAIL_DESC"\n', CA)
ok("the summary names the file", rc == 0 and "its certificate file: /etc/ssl/mail/our mail.pem" in out, (rc, out))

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
