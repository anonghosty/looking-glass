#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The guided installer's questions (install.sh; the user, 2026-11-19), on its own functions in a scratch folder: nothing
is installed, no package or service is touched.
1. Back: every question can go back to the one before (text mode: "<"); the answers before it are kept, in order;
   passwords travel in memory only, never to a file; Back on the first question stays there;
2. allowed networks: "internal" (any computer on the internal network) accepted; 0.0.0.0 (nobody) and 0.0.0.0/0 or
   ::/0 (the whole internet) refused, saying what to type instead;
3. ports that browsers refuse to open (6000: ERR_UNSAFE_PORT) refused, a safe free one suggested;
4. the questions say what they mean: sign-up No (invites; the first administrator always uses the setup code), the
   network names (No by default; what No means for the checks), fixed addresses;
5. waiting for the package manager (database/apt_wait.sh): shown, never "systemctl stop" (it hangs on a stalled update);
6. the GreyNoise, AbuseIPDB and MaxMind keys: optional, unseen, a wrong shape refused without repeating it, never in a file;
7. location data: asked once, Yes offered; an earlier answer is kept unasked; --yes and an unattended run agree to nothing.
Usage: tests/check_installer_questions.py"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
# install.sh: beside platform/ in a release; in tools/release_root/ while developing
SRC = next((p for p in (os.path.join(HERE, "..", "install.sh"), os.path.join(HERE, "tools", "release_root", "install.sh"))
            if os.path.exists(p)), None)
APT = next((p for p in (os.path.join(HERE, "..", "database", "apt_wait.sh"), os.path.expanduser("~/shadowserver/apt_wait.sh"))
            if os.path.exists(p)), None)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:200]}]" if info else ""), flush=True)


if not SRC:
    # an honest skip (77), never a pass that tried nothing; LG_NO_SKIP=1 (every release run) makes it a failure
    print("SKIPPED: install.sh is not next to this platform (an installation without the installer)")
    sys.exit(77)
src = open(SRC, encoding="utf-8").read()


def section(start, end):
    a = src.index(start)
    return src[a:src.index(end, a)]


print("1. Back")
dialogs = section("# -------------------------------------------------------------------------------------------------------"
                  "--- dialogs", "# -------------------------------------------------------------------------------------------------"
                  "--------- progress")
t = tempfile.mkdtemp()
os.makedirs(os.path.join(t, "install-logs"))
head = '''#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
ORIG_ARGS=("$@")
if [ -n "${LG_BACK_LOG:-}" ]; then LOG="$LG_BACK_LOG"; else LOG="$ROOT/run.log"; : > "$LOG"; fi; unset LG_BACK_LOG
UI=text; INTERACTIVE=1; ASSUME_YES=0; TITLE=t; B=; R=; D=; MAG=; CYN=; RED=; GRN=; YEL=
declare -A ANS=()
log() { printf '%s\\n' "$*" >> "$LOG"; }
'''
flow = '''
echo "run (replaying to ${REPLAY_TO})" >> "$ROOT/out"
ask_input NAME "Q1" "a name" first; NAME="$REPLY"
ask_menu PICK "Q2" "a choice" x x "X" y "Y"; PICK="$REPLY"
ask_secret PASSWORD "Q3" "a password"; PASSWORD="$REPLY"
ask_yesno GO "Q4" "go on?" yes; GO="$REPLY"
echo "FINAL NAME=$NAME PICK=$PICK PASSWORD_IS_PW2=$([ "$PASSWORD" = pw2 ] && echo yes || echo no) GO=$GO" >> "$ROOT/out"
'''
open(os.path.join(t, "install.sh"), "w").write(head + dialogs + flow)
os.chmod(os.path.join(t, "install.sh"), 0o755)
typed = "\n".join(["<", "", "alice", "2", "pw1", "pw1", "<", "pw2", "pw2", "no"]) + "\n"
subprocess.run(["bash", os.path.join(t, "install.sh")], input=typed, text=True, capture_output=True, timeout=60)
out = open(os.path.join(t, "out")).read() if os.path.exists(os.path.join(t, "out")) else ""
logtxt = open(os.path.join(t, "run.log")).read() if os.path.exists(os.path.join(t, "run.log")) else ""
ok("Back at question 4 goes to question 3; questions 1 and 2 keep their answers; the new answers are used",
   "FINAL NAME=alice PICK=y PASSWORD_IS_PW2=yes GO=no" in out and out.count("run (") == 2, out)
ok("…the log says so", "back: from question 4 to question 3" in logtxt)
ok("Back on the first question stays there (nothing before it)", out.startswith("run (replaying to 0)") and "first question" not in out)
# what the installer writes: its log and the saved answers (install.sh and out are this test's own files)
leaked = [n for n in os.listdir(t) for x in ("pw1", "pw2") if n not in ("install.sh", "out") and os.path.isfile(os.path.join(t, n))
          and x in open(os.path.join(t, n), errors="replace").read()]
leaked += [n for n in os.listdir(os.path.join(t, "install-logs")) if "pw" in open(os.path.join(t, "install-logs", n), errors="replace").read()]
ok("passwords are never written to a file (they travel in memory only)", not leaked, leaked)
ok("the windows have a Back button and Esc still stops", src.count("--cancel-button Back") >= 5 and "BACK_HINT" in src)

print("2. Allowed networks")
fn = section("v_networks() {", "\n}\n") + "\n}\n"
for v, want, why in (("internal", True, ""), ("10.0.0.0/8, 192.168.1.40", True, ""), ("0.0.0.0", False, "lets nobody in"),
                     ("0.0.0.0/0", False, "every address in the world"), ("::/0", False, "every address in the world"),
                     ("not-a-range", False, "not an address")):
    r = subprocess.run(["bash", "-c", fn + 'v_networks "$1"', "_", v], capture_output=True, text=True)
    ok(f"{v!r}: {'accepted' if want else 'refused, saying why'}", (r.returncode == 0) == want and (want or why in r.stdout), r.stdout.strip())
ok("option 2 offers 'Any computer on our internal network' (VIEWER_NETWORKS=internal)",
   "Any computer on our internal network" in src and "VIEWER_NETWORKS=internal" in src)

print("3. Ports browsers refuse")
blocked = section("BROWSER_BLOCKED=", "\n")
pre = "in_use() { return 1; }; v_port() { [[ $1 =~ ^[0-9]+$ ]]; }; IS_WSL=0; PF_DIR=/tmp\n" + blocked + "\n" \
    + section("safe_free_port() {", "\n") + "\n" + section("v_lg_port() {", "\n}\n") + "\n}\n"
for port, want in (("6000", False), ("6667", False), ("5060", False), ("8443", True), ("5000", True)):
    r = subprocess.run(["bash", "-c", pre + 'v_lg_port "$1"', "_", port], capture_output=True, text=True)
    ok(f"port {port}: {'accepted' if want else 'refused, a safe one suggested'}", (r.returncode == 0) == want
       and (want or "ERR_UNSAFE_PORT" in r.stdout and "for example" in r.stdout), r.stdout.strip())

print("4. What the questions say")
ok("sign-up No: invited people only; the first administrator always uses the setup code",
   "only people an administrator invites" in src and "first administrator signs up with the one-time setup code" in src)
ok("network names: asked, No by default, saying what No means for the checks",
   # what No means for the checks (2026-11-26: the demo masking check is no longer skipped without names, it checks
   # that every network reads "Unlisted network"), and never a claim that a check is skipped
   'ask_yesno NAMES_LOOKUP' in src and "the demo masking check checks exactly that" in src and "is SKIPPED until" not in src
   and src[src.index("ask_yesno NAMES_LOOKUP"):].split("\n  NAMES_LOOKUP")[0].rstrip().endswith('" no'))
ok("…the final screen repeats it when No was chosen", "network names were not looked up" in src)
ok("fixed addresses advised: a split installation, and the self-signed certificate", "Keep this address fixed" in src
   and "give the\nserver a fixed address or a name" in src)

print("5. Waiting for the package manager")
ok("install.sh uses the shared wait (database/apt_wait.sh) before installing packages", ". \"$DB_DIR/apt_wait.sh\"" in src
   and "wait_for_apt" in src)
if APT:
    a = open(APT, encoding="utf-8").read()
    ok("…it says what holds it, and never 'systemctl stop unattended-upgrades' (it waits for ever on a stalled update)",
       "Waiting for $words to finish" in a and "systemctl stop" not in a.replace('never "systemctl stop', ""), "")
    r = subprocess.run(["bash", "-c", f". '{APT}'; apt_lock_holder >/dev/null || wait_for_apt; echo rc=$?"], capture_output=True, text=True, timeout=30)
    ok("…when nothing holds the package manager, it goes on at once", "rc=0" in r.stdout, r.stdout + r.stderr)
    # the lock can be taken again between the wait and apt-get (deploy.sh had the option, install.sh's own two calls not)
    lock = re.search(r"(?m)^APT_LOCK=\((.+?)\)", open(os.path.join(os.path.dirname(APT), "deploy.sh"), encoding="utf-8").read())
    block = re.search(r"(?ms)^APT_LOCK=.*?^fi$", src)
    r = subprocess.run(["bash", "-c", "set -euo pipefail; B=; R=; MISSING=(example-a example-b)\nrun() { shift; \"$@\"; }\n"
                        "sudo() { echo \"asked: $*\"; }\nrequirements() { MISSING=(); }\nfail() { exit 1; }\nmachine_ok() { :; }\n"
                        + (block.group(0) if block else "")], capture_output=True, text=True, timeout=30)
    want = [f"asked: DEBIAN_FRONTEND=noninteractive apt-get {lock.group(1) if lock else '?'} {what}"
            for what in ("update -qq", "install -y -qq example-a example-b")]
    ok("…and its own two apt-get calls wait for the lock as deploy.sh's do",
       r.returncode == 0 and [ln for ln in r.stdout.splitlines() if ln.startswith("asked: ")] == want, r.stdout + r.stderr)
else:
    ok("database/apt_wait.sh is next to this platform (the installer sources it)", False)

# the NVD API key (the maintainer, 2026-12-02): an optional step after Malpedia, checked with NVD, written to platform/.env
ok("the installer asks for the optional NVD API key, checks it with NVD and writes it to platform/.env",
   "check_nvd()" in src and "ask_secret NVD_API_KEY" in src and '"NVD_API_KEY=${NVD_API_KEY:-}"' in src
   and "nvd.nist.gov/developers/request-an-api-key" in src and src.index("ask_secret MALPEDIA_TOKEN") < src.index("ask_secret NVD_API_KEY"))

print("6. The keys of the outside sources")
KEY_ASKS = re.findall(r"(?m)^  ask_secret (?:GREYNOISE|ABUSEIPDB)_API_KEY .*$", src)
V_KEY = re.search(r"(?m)^v_api_key\(\) \{.*\}$", src)
ok("each is asked once, after the NVD key and before the backup key", len(KEY_ASKS) == 2 and V_KEY is not None
   and src.index("ask_secret NVD_API_KEY") < src.index(KEY_ASKS[0]) < src.index(KEY_ASKS[1]) < src.index("ask_input BACKUP_AGE_KEY"), KEY_ASKS)
ok("the question says that they are not tested and switch nothing on, and so does the summary",
   "The keys are not tested here, and a key switches nothing on" in src
   and "keys are not tested, and each source stays off until an administrator switches it on" in src)
ok("the summary says how a key is removed", "To remove one: empty its line in platform/.env, then run platform/deploy/reload.sh" in src)
ok("the three older questions say that one already there stays", len(re.findall(r"(?m)^    ask_(?:input MAPBOX_TOKEN|secret MALPEDIA_TOKEN|secret NVD_API_KEY) .*already (?:in platform/\.env|there) stays", src)) == 3)
KEY, BAD = "Made-up_" + "k3" * 16, "made up; $(id) 'bad'"
KEY_FLOW = (V_KEY.group(0) if V_KEY else "false") + "\n" + "\n".join(KEY_ASKS) + '''
save_answers
echo "G=$([ "$GREYNOISE_API_KEY" = "$WANT" ] && echo right || echo wrong) A=${ABUSEIPDB_API_KEY:-none}"
'''


def ask_keys(typed, more="", flow=KEY_FLOW, env_file="", **given):
    """The questions of flow as install.sh asks them: exit code, what was shown, and every file it wrote."""
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "install-logs"))
        with open(os.path.join(d, "install.sh"), "w", encoding="utf-8") as fh:
            fh.write(head + more + dialogs + flow)
        os.makedirs(os.path.join(d, "platform"))
        with open(os.path.join(d, "platform", ".env"), "w", encoding="utf-8") as fh:
            fh.write(env_file)
        r = subprocess.run(["bash", os.path.join(d, "install.sh")], input=typed, text=True, capture_output=True, timeout=60,
                           env={**os.environ, "WANT": KEY, "BAD": BAD, **given})
        kept = ""
        for top, _, files in os.walk(d):
            for n in files:
                if n not in ("install.sh", ".env"):
                    with open(os.path.join(top, n), encoding="utf-8", errors="replace") as fh:
                        kept += fh.read()
        return r.returncode, r.stdout + r.stderr, kept


rc, shown, kept = ask_keys("\n".join([BAD, "", KEY, KEY, ""]) + "\n")
ok("a wrong shape is refused and asked again; the key is taken; the other stays empty", rc == 0 and "G=right A=none" in shown
   and shown.count("does not look like an API key") == 1, (rc, shown))
ok("neither the key nor what was refused is on the screen, in the log or in the saved answers",
   "answer GREYNOISE_API_KEY (secret, typed)" in kept and not any(x in shown + kept for x in (KEY, BAD, "$(id)")))
rc, shown, kept = ask_keys("", 'INTERACTIVE=0; ANS[GREYNOISE_API_KEY]="$WANT"\n')
ok("from the answers file: taken, and the one that is not named stays empty", rc == 0 and "G=right A=none" in shown and KEY not in shown + kept, (rc, shown))
rc, shown, kept = ask_keys("", 'INTERACTIVE=0; ANS[GREYNOISE_API_KEY]="$BAD"\n')
ok("a wrong shape in the answers file stops it, by name and without the value", rc == 1 and "Answer for GREYNOISE_API_KEY is not valid" in shown
   and "$(id)" not in shown + kept, (rc, shown))
for value, want in (("", 0), ("a" * 20, 0), ("Z9" * 100, 0), ("a" * 19, 1), ("a" * 201, 1), ("a" * 20 + "\n" + "b" * 20, 1), ("a" * 20 + "=", 1)):
    r = subprocess.run(["bash", "-c", (V_KEY.group(0) if V_KEY else "exit 9") + '\nv_api_key "$V"'], capture_output=True, text=True, env={**os.environ, "V": value})
    ok(f"{len(value)} characters{', two lines' if chr(10) in value else ''}{', an equals sign' if '=' in value else ''}: "
       f"{'refused' if want else 'accepted'}", r.returncode == want and (not value or value not in r.stdout + r.stderr), r.returncode)

GEO = re.search(r"(?ms)^  while :; do\n    ask_secret GEOLITE_ACCOUNT_ID .*?^  done$", src)
GEO_FNS = [re.search(rx, src) for rx in (r"(?m)^v_geo_account\(\) \{.*\}$", r"(?m)^v_geo_license\(\) \{.*\}$", r"(?ms)^both_or_none\(\) \{.*?^\}$", r"(?m)^env_get\(\) \{.*\}$")]
ok("MaxMind's two are asked once each, after AbuseIPDB's key; the page says LG Activity only, the terms, not tested, nothing switched on",
   GEO is not None and all(GEO_FNS) and src.count("ask_secret GEOLITE_") == 2 and src.index(KEY_ASKS[1]) < GEO.start() < src.index("ask_input BACKUP_AGE_KEY")
   and "This source is for LG Activity only. Its terms are yours to read and accept." in src and "They are not tested here, and they switch nothing on" in src)
GEO_FLOW = "\n".join(["PF_DIR=\"$ROOT/platform\""] + [m.group(0) if m else "false" for m in [*GEO_FNS, GEO]]) + """
save_answers
echo "ID=$([ "$GEOLITE_ACCOUNT_ID" = "$ID" ] && echo right || echo "${GEOLITE_ACCOUNT_ID:+wrong}") KEY=$([ "$GEOLITE_LICENSE_KEY" = "$LIC" ] && echo right || echo "${GEOLITE_LICENSE_KEY:+wrong}")."
"""
ACCOUNT, LICENSE, HALF = "918273645546", "made_up_" + "Q7" * 12, "belong together: give both, or leave both empty"
BAD_ID, BAD_LIC = "91827-refused", "made-up-refused-license"
LOOKS = "The MaxMind %s does not look right."
OLD_LIC, FILE_ID, FILE_LIC = "GEOLITE_LICENSE_KEY=made_up_old_license_1\n", 'ANS[GEOLITE_ACCOUNT_ID]="$ID"\n', 'ANS[GEOLITE_LICENSE_KEY]="$LIC"\n'
for label, typed, more, env_file, code, said in (
        ("both typed", [ACCOUNT] * 2 + [LICENSE] * 2, "", "", 0, ["ID=right KEY=right."]),
        ("both left empty", ["", ""], "", "", 0, ["ID= KEY=."]),
        ("a wrong account ID: said which, asked again", [BAD_ID, "", ACCOUNT, ACCOUNT, LICENSE, LICENSE], "", "", 0, [LOOKS % "account ID", "ID=right KEY=right."]),
        ("a wrong license key: said which, asked again", [ACCOUNT, ACCOUNT, BAD_LIC, "", LICENSE, LICENSE], "", "", 0, [LOOKS % "license key", "ID=right KEY=right."]),
        ("only the account ID: both are asked again", [ACCOUNT, ACCOUNT, "", "", "", ""], "", "", 0, [HALF, "ID= KEY=."]),
        ("only the license key: both are asked again", ["", LICENSE, LICENSE, "", "", ""], "", "", 0, [HALF, "ID= KEY=."]),
        ("a new account ID beside the license key already in platform/.env", [ACCOUNT, ACCOUNT, ""], "", OLD_LIC, 0, ["ID=right KEY=."]),
        ("nothing given, half a pair in platform/.env: it goes on", ["", ""], "", OLD_LIC, 0, ["ID= KEY=."]),
        ("both in the answers file", [], "INTERACTIVE=0\n" + FILE_ID + FILE_LIC, "", 0, ["ID=right KEY=right."]),
        ("one of them in the answers file: stopped", [], "INTERACTIVE=0\n" + FILE_ID, "", 1, [HALF]),
        ("a wrong one in the answers file: stopped, by name", [], "INTERACTIVE=0\n" + FILE_ID + 'ANS[GEOLITE_LICENSE_KEY]="$BAD_LIC"\n', "", 1,
         ["Answer for GEOLITE_LICENSE_KEY is not valid: " + LOOKS % "license key"])):
    rc, shown, kept = ask_keys("".join(f"{x}\n" for x in typed), more, GEO_FLOW, env_file, ID=ACCOUNT, LIC=LICENSE, BAD_LIC=BAD_LIC)
    ok(f"MaxMind, {label}", rc == code and all(x in shown for x in said) and (HALF in shown) == (HALF in said)
       and shown.count("does not look right") == sum("does not look right" in x for x in said), (rc, shown))
    ok("...no value on the screen, in the log or in the saved answers", not any(x in shown + kept for x in (ACCOUNT, LICENSE, BAD_ID, BAD_LIC, "made_up_old")))
for which, name, good, bad in ((0, "account ID", ("", "1", "1" * 12), ("1" * 13, "12a", "1 2", "-1", "12\n3")),
                               (1, "license key", ("", "a" * 16, "Z_9" * 21 + "a"), ("a" * 15, "a" * 65, "a" * 16 + "-", "a" * 16 + "\n" + "a" * 16))):
    for value in good + bad:
        r = subprocess.run(["bash", "-c", (GEO_FNS[which].group(0) if GEO_FNS[which] else "exit 9") + '\n"$F" "$V"'], capture_output=True, text=True,
                           env={**os.environ, "V": value, "F": ("v_geo_account", "v_geo_license")[which]})
        want = (0, "") if value in good else (1, LOOKS % name + " Copy it again, or leave it empty.\n")
        ok(f"the {name}, {len(value)} characters: {'accepted' if value in good else 'refused, saying only which one'}", (r.returncode, r.stdout) == want, r.returncode)

print("7. Location data")


def lines_of(rx):
    m = re.search(rx, src)
    return m.group(0) if m else "false"


LOC_FNS = lines_of(r"(?m)^env_get\(\) \{.*\}$"), lines_of(r"(?ms)^location_question\(\) \{.*?^\}$"), lines_of(r"(?ms)^location_ask\(\) \{.*?^\}$")


def location_flow(asks="echo THE TERMS", kept="no", before=""):
    return "\n".join(['PF_DIR="$ROOT/platform"', LOC_FNS[0], f"location_question() {{ {asks}; }}", LOC_FNS[2], f"KEEP_PF_ENV={kept}", before,
                      'LOCATION_DATA=""; LOCATION_HELD=no; LOCATION_SAID=""', "location_ask", 'echo "ANSWER=$LOCATION_DATA HELD=$LOCATION_HELD SAID=$LOCATION_SAID."', ""])


CHOSEN = 'mkdir -p "$PF_DIR/data"; echo "{}" > "$PF_DIR/data/location_data.json"'
FILE_YES, NOBODY = "ANS[LOCATION_DATA]=yes\n", "nobody agreed to its terms"
for label, typed, more, env_file, flow, asked_it, want in (
        ("Enter: the Yes offered is taken", [""], "", "", location_flow(), True, "ANSWER=yes HELD=no"),
        ("No", ["no"], "", "", location_flow(), True, "ANSWER=no HELD=no"),
        ("yes in the answers file, nobody there", [], "INTERACTIVE=0\n" + FILE_YES, "", location_flow(), False, "ANSWER=yes HELD=no"),
        ("no in the answers file", [], "INTERACTIVE=0\nANS[LOCATION_DATA]=no\n", "", location_flow(), False, "ANSWER=no HELD=no"),
        ("no terminal and no answer: none", [], "INTERACTIVE=0\n", "", location_flow(), False, "ANSWER= HELD=no SAID=off, nothing is downloaded: " + NOBODY),
        ("--yes and no answer: none", [], "ASSUME_YES=1\n", "", location_flow(), False, "ANSWER= HELD=no SAID=off, nothing is downloaded: " + NOBODY),
        ("an empty line in the answers file is no answer", [], "INTERACTIVE=0\nANS[LOCATION_DATA]=\n", "", location_flow(), False, "ANSWER= HELD=no SAID=off, nothing is downloaded: " + NOBODY),
        ("an answers file without its line: off, also with somebody at the terminal", [], "ANSWERS=made-up\n", "", location_flow(), False,
         "ANSWER= HELD=no SAID=off, nothing is downloaded: " + NOBODY),
        ("no in platform/.env: kept, not asked again", [], "", "NETWORK_LISTS=no\n", location_flow(), False, "ANSWER= HELD=yes SAID=kept as it is"),
        ("yes for one of them in platform/.env: kept", [], FILE_YES, "REGION_FILE=yes\n", location_flow(), False, "ANSWER= HELD=yes SAID=kept as it is"),
        ("chosen in Settings: kept", [], "", "", location_flow(before=CHOSEN), False, "ANSWER= HELD=yes SAID=kept as it is"),
        ("platform/.env is kept and has no answer: as on an updated server", [], "", "", location_flow(kept="yes"), False, "ANSWER= HELD=no SAID=off (platform/.env is kept)"),
        ("its terms cannot be shown: nobody can agree", [], "", "", location_flow(asks="return 1"), False, "ANSWER= HELD=no SAID=off: its terms could not be shown")):
    rc, shown, kept = ask_keys("".join(f"{x}\n" for x in typed), more, flow, env_file)
    ok(label, rc == 0 and want in shown and ("THE TERMS" in shown) == asked_it and "location data: " in kept, (rc, shown[-300:]))
with tempfile.TemporaryDirectory() as d:
    r = subprocess.run(["bash", "-c", f'set -Eeuo pipefail\nLOG="$2/log"; PF_DIR="$1"\n{LOC_FNS[1]}\nlocation_question', "_", HERE, d], capture_output=True, text=True, timeout=60)
    text = r.stdout
ok("the question is the platform's own text, read without its libraries: both makers' terms, the size, nothing about visitors",
   r.returncode == 0 and all(x in text for x in ("db-ip.com/db/download/ip-to-city-lite", "PDDL 1.0", "which have their own terms", "about 125 MB", "Nothing about your visitors is sent")), text[-300:])
import location_data  # noqa: E402  (the words alone; standard library)
ok("pressing Enter answers a text with the size, how often it repeats, and DB-IP's licence sentence", all(x in text for x in (
    "about 125 MB", location_data.RHYTHM, "Checked every week", "once a month", location_data.offline_regions.AGREEMENT, "CC BY 4.0", "Choosing Yes means you agree")), text)
fetches = [m.start() for m in re.finditer(r"fetch_offline_names\.py --only location --by installer", src)]
gate, when = src.find('  if [[ "$LOCATION_DATA" = yes ]] ||'), lines_of(r'(?m)^  if \[\[ "\$LOCATION_DATA" = yes \]\] \|\|.*; then$')
ok("no answer downloads nothing: the one download stands behind a yes, or an earlier choice", len(fetches) == 1 and 0 < gate < fetches[0] and "\n  fi\n" not in src[gate:fetches[0]], (gate, fetches))
for label, answer, held, chosen, want in (("answered yes now", "yes", "no", "", "asks"), ("answered no now", "no", "no", "", "nothing"), ("no answer", "", "no", "", "nothing"),
                                          ("kept, chosen in .env", "", "yes", "", "asks"), ("kept, enabled in Settings", "", "yes", '{"on": true}', "asks"),
                                          ("kept, disabled in Settings", "", "yes", '{\n "on": false\n}', "nothing")):
    with tempfile.TemporaryDirectory() as d:
        os.mkdir(os.path.join(d, "data"))
        if chosen:
            with open(os.path.join(d, "data", "location_data.json"), "w", encoding="utf-8") as f:
                f.write(chosen)
        r = subprocess.run(["bash", "-c", f'set -Eeuo pipefail\nPF_DIR="$1" LOCATION_DATA="$2" LOCATION_HELD="$3"\n{when} echo asks; else echo nothing; fi', "_", d, answer, held],
                           capture_output=True, text=True, timeout=60)
    ok(f"the download's program, {label}: {want}", r.stdout.strip() == want, (r.stdout, r.stderr))
ok("install.sh has no copy of the terms", "PDDL" not in src and "CC BY" not in src)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
