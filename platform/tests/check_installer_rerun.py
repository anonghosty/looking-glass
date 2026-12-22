#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer run again over an installation that is there (2026-12-21).
- platform/.env kept and it says ACCESS_MODE=local: Caddy is not put in front, whatever was answered, and it is said;
- "only this computer", answered or kept, while our Caddy stands in front of this installation: stopped before anything
  is changed, with the command that takes Caddy away; another installation's Caddy, or someone's own, is no reason; a
  Caddyfile that cannot be read is one, and it is said;
- platform/.env kept and Caddy comes in front: TRUST_PROXY=1 is written into it by deploy/caddy_front.sh trust-proxy,
  the one way adopt writes it too (as the owner, the rest of the file and its mode kept), and it is said;
- a .env that is replaced: REF_SECRET, CONNECTOR_KEY_SECRET, BACKUP_DIR and BACKUP_PUBLIC_KEY (platform) and DATA_DIR
  (pipeline) go over, the lines as they were; the other settings that go back to the example's value are named in the summary; no value is
  on a command line, printed or logged.
The functions are cut out of install.sh and caddy_front.sh and RUN in a temporary folder with stand-ins for sudo and
runuser: no root, no Caddy, no service.
Run: tests/check_installer_rerun.py   (its own #! line: compiled files kept away from the code)"""
import os
import re
import stat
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
inst, front = read("tools/release_root/install.sh"), read("deploy/caddy_front.sh")


def cut(src, pattern, what):
    m = re.search(pattern, src)
    ok(f"{what} found", bool(m))
    return (m.group(0) if m else "false") + "\n"


def fn(name, src=inst):
    return cut(src, rf"(?ms)^{name}\(\) \{{(?:[^\n]*\}}$|.*?^\}}$)", name)


def run(script, files, *args):
    """script run in a folder with these files (platform/.env mode 600); output, exit code, and the files afterwards."""
    with tempfile.TemporaryDirectory(prefix="lg-test-rerun-") as t:
        for name, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(t, name)), exist_ok=True)
            with open(os.path.join(t, name), "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(os.path.join(t, name), 0o600)
        r = subprocess.run(["bash", "-c", f"set -Eeuo pipefail\nT='{t}'; ROOT=\"$T\"; PF_DIR=\"$T/platform\"; DB_DIR=\"$T/database\"\n" + script, "_", *args],
                           capture_output=True, text=True, timeout=30, cwd=t)
        after = {}
        for name in files:
            p = os.path.join(t, name)
            with open(p, encoding="utf-8") as fh:
                after[name] = (fh.read(), stat.S_IMODE(os.stat(p).st_mode))
        return r.stdout + r.stderr, r.returncode, after


ENV_GET = cut(inst, r"(?m)^env_get\(\) \{.*\}$", "env_get")
LIB = ('log() { :; }\nrun() { shift; "$@"; }\nsudo() { echo "ROOT $*"; }\nfail() { echo "STOPPED $1"; exit 1; }\n' + ENV_GET
       + "".join(fn(n) for n in ("fw_access", "caddy_ours", "caddy_unread", "caddy_stop", "kept_local", "trust_kept")).replace("local f=/etc/caddy/Caddyfile", 'local f="$T/Caddyfile"'))
ANSWERS = "KEPT_LOCAL=; TRUST_NOTE=; ACCESS_MODE=private; VIEWER_NETWORKS=internal; HTTPS=selfsigned; TLS_DOMAIN=; PUBLIC_PORT=8443; LG_PORT=5000\n"
SHOW = 'echo "PORT ${PUBLIC_PORT:-none} $LG_PORT $HTTPS"; echo "SAID $KEPT_LOCAL$TRUST_NOTE"\n'


def rerun(says, keep="yes", late="", more=""):
    """kept_local with a platform/.env that says this mode (fw_kept's answer: the mode, then its networks)."""
    return run(LIB + f"fw_kept() {{ printf '%s\\nnetworks %s\\n' '{says}' ''; }}\nKEEP_PF_ENV={keep}\n" + ANSWERS + more
               + f"kept_local {late}\n" + SHOW, {"platform/.env": "ACCESS_MODE=local\n"})


print("platform/.env kept, and it says only this computer")
out, rc, _ = rerun("local")
ok("no Caddy in front: Looking Glass keeps the port that was chosen, and it is said", rc == 0 and "PORT none 8443 none" in out
   and "Caddy was not put in front" in out and "ACCESS_MODE=local" in out, (rc, out))
for says, keep in (("private", "yes"), ("public", "yes"), ("unknown", "yes"), ("local", "no")):
    out, rc, _ = rerun(says, keep)
    ok(f"kept: {keep}, it says {says}: Caddy goes in front as answered", rc == 0 and "PORT 8443 5000 selfsigned" in out
       and "not put in front" not in out, (rc, out))
out, rc, _ = rerun("local", late="late")
ok("read only after the libraries are there: no Caddy then either, on the port the service was given", rc == 0 and "PORT none 5000 none" in out, (rc, out))
a, b, c, d = (inst.find(x) for x in ("then kept_local; fi", '\nS="Install:', "\n  kept_local late\n", 'cfargs=(setup --project'))
ok("install.sh asks it before the summary, and again before Caddy", 0 < a < b < c < d, (a, b, c, d))

print("Only this computer, while Caddy stands in front")
OURS = ("# Managed by Looking Glass (deploy/caddy_front.sh): changes here are replaced by the next setup or renewal.\n"
        "https://:8443 {\n\treverse_proxy https://127.0.0.1:%s {\n\t}\n}\n")
STOP = LIB + "caddy_stop\necho WENT ON\n"
out, rc, after = run(STOP, {"platform/.env": "LG_PORT=5000\nTRUST_PROXY=1\n", "Caddyfile": OURS % 5000})
ok("our Caddy, for this folder: stopped, nothing asked of root and nothing written", rc == 1 and "STOPPED" in out and "WENT ON" not in out
   and "ROOT" not in out and after["platform/.env"][0] == "LG_PORT=5000\nTRUST_PROXY=1\n", (rc, out))
ok("…it says the exact command, the firewall's rule and what to do then", "sudo " in out and "/platform/deploy/caddy_front.sh remove" in out
   and "ufw status numbered" in out and "Run ./install.sh again" in out and "replace platform/.env" in out, out)
for label, files in (("another installation's Caddy", {"platform/.env": "LG_PORT=5000\n", "Caddyfile": OURS % 5007}),
                     ("someone's own Caddyfile", {"platform/.env": "LG_PORT=5000\n", "Caddyfile": (OURS % 5000).split("\n", 1)[1]}),
                     ("no Caddyfile", {"platform/.env": "LG_PORT=5000\n"}), ("no platform/.env yet", {"Caddyfile": OURS % 5000})):
    out, rc, _ = run(STOP, files)
    ok(f"{label}: the installation goes on", rc == 0 and "WENT ON" in out, (rc, out))
UNREAD = 'chmod 000 "$T/Caddyfile"; trap \'chmod 600 "$T/Caddyfile"\' EXIT\n'
out, rc, _ = run(UNREAD + STOP, {"platform/.env": "LG_PORT=5000\n", "Caddyfile": OURS % 5000})
ok("a Caddyfile that cannot be read: stopped too, it says so, how to look, the way out, and to ask when it is another's (never to open its file)",
   rc == 1 and "STOPPED" in out and "WENT ON" not in out and "cannot be read" in out and "caddy_front.sh status" in out
   and "caddy_front.sh remove" in out and "ask whoever runs that Caddy" in out and "chmod" not in out, (rc, out))
UNINST = ('CADDYFILE="$T/Caddyfile"\n' + ENV_GET + cut(read("tools/release_root/uninstall.sh"), r'(?ms)^UFW_PORT=""; CADDY_OURS=0.*?^fi$', "uninstall.sh's look at Caddy")
          + 'echo "OURS $CADDY_OURS PORT ${UFW_PORT:-none} NOTE ${CADDY_NOTE:-none}"\n')
out, rc, _ = run(UNREAD + UNINST, {"platform/.env": "LG_PORT=5000\n", "Caddyfile": OURS % 5000})
ok("uninstall.sh, a Caddyfile that cannot be read: Caddy is left in place, and one line says so and how to look", rc == 0
   and "OURS 0 PORT none NOTE Caddy in front" in out and "cannot be read" in out and "caddy_front.sh status" in out and "chmod" not in out, (rc, out))
out, rc, _ = run(UNINST, {"platform/.env": "LG_PORT=5000\n", "Caddyfile": OURS % 5000})
ok("…one it can read, ours: taken away as before", rc == 0 and "OURS 1 PORT 8443 NOTE none" in out, (rc, out))
out, rc, _ = run(UNINST, {"platform/.env": "LG_PORT=5000\n"})
ok("…none there: nothing is said", rc == 0 and "OURS 0 PORT none NOTE none" in out, (rc, out))
out, rc, _ = run(UNREAD + STOP, {"Caddyfile": OURS % 5000})
ok("…but not on a first installation: there is no Looking Glass here it could stand in front of", rc == 0 and "WENT ON" in out, (rc, out))
KEPT = LIB + "fw_kept() { printf 'local\\nnetworks \\n'; }\nKEEP_PF_ENV=yes\n" + ANSWERS
out, rc, _ = run(KEPT + "PUBLIC_PORT=\nkept_local\necho WENT ON\n", {"platform/.env": "LG_PORT=5000\n", "Caddyfile": OURS % 5000})
ok("local by the kept platform/.env: stopped the same way", rc == 1 and "STOPPED" in out and "WENT ON" not in out, (rc, out))
out, rc, _ = run(KEPT + "kept_local late\n" + SHOW, {"platform/.env": "LG_PORT=5000\n", "Caddyfile": OURS % 5000})
ok("found only later: no new Caddy, and the closing words name the earlier one and its command", rc == 0 and "PORT none" in out
   and "still stands in front" in out and "caddy_front.sh remove" in out, (rc, out))
ok("install.sh asks it as soon as the answer is given", '[[ "$REPLY" != local ]] || caddy_stop\n  ACCESS_MODE="$REPLY"' in inst)

print("platform/.env kept, and Caddy comes in front")
CALL = LIB + "KEPT_LOCAL=; TRUST_NOTE=; PUBLIC_PORT=8443; LG_PORT=5000; HTTPS=selfsigned\ntrust_kept\n" + SHOW
for label, text in (("TRUST_PROXY=0", "TRUST_PROXY=0\n"), ("no TRUST_PROXY", "LG_PORT=5000\n"), ("a comment behind the 1", "TRUST_PROXY=1 # nginx\n")):
    out, rc, _ = run(CALL, {"platform/.env": text})
    ok(f"{label}: caddy_front.sh is asked to set it, and it is said", rc == 0 and "caddy_front.sh trust-proxy --project" in out
       and "TRUST_PROXY=1 was set in the kept platform/.env" in out, (rc, out))
out, rc, _ = run(CALL, {"platform/.env": "TRUST_PROXY=1\n"})
ok("it is there already: nothing is written or said", rc == 0 and "ROOT" not in out and "was set" not in out, (rc, out))
a, b, c = (inst.find(x) for x in ("then trust_kept; fi", 'run "start service"', 'cfargs=(setup --project'))
ok("…before the service starts and Caddy goes in front; the closing words carry it", 0 < a < b < c
   and 'FW_NOTE="$FW_NOTE${TRUST_NOTE:+' in inst, (a, b, c))

print("caddy_front.sh trust-proxy")
STEP = ('need_root() { :; }\ndie() { echo "caddy_front: $*"; exit 1; }\nrunuser() { echo "AS $2" >&2; shift 3; "$@"; }\n'
        + "".join(fn(n, front) for n in ("env_get", "env_set", "as_owner"))
        + 'project="$PF_DIR"\ncase trust-proxy in\n' + cut(front, r"(?ms)^  trust-proxy\)\n.*?;;$", "its step") + "esac\n")
TEXT = "# mine\nACCESS_MODE=private\n%sLAST=\"a b\"\n"
for label, before in (("TRUST_PROXY=0 there", "TRUST_PROXY=0\n"), ("two lines of it", "TRUST_PROXY=0\nTRUST_PROXY=no\n"), ("none there", "")):
    out, rc, after = run(STEP, {"platform/.env": TEXT % before})
    text, mode = after["platform/.env"]
    lines = [x for x in text.splitlines() if x]
    ok(f"{label}: 1 now, everything else as it was, mode 600, written as the owner", rc == 0 and mode == 0o600 and "AS " in out
       and {x for x in lines if x.startswith("TRUST_PROXY")} == {"TRUST_PROXY=1"}
       and [x for x in lines if not x.startswith("TRUST_PROXY")] == (TEXT % "").splitlines(), (rc, out, text, oct(mode)))
out, rc, after = run('chmod 640 "$PF_DIR/.env"; ls -ldn "$PF_DIR/.env" | awk \'{print "WAS", $1, $3, $4}\'\nstat() { echo "ASKED $*" >&2; echo lgowner; }\n' + STEP
                     + 'ls -ldn "$PF_DIR/.env" | awk \'{print "IS", $1, $3, $4}\'\n', {"platform/.env": TEXT % "TRUST_PROXY=0\n"})
was, now = re.search(r"(?m)^WAS (.*)$", out), re.search(r"(?m)^IS (.*)$", out)
ok("owner, group and mode stay (640 here), and it is written as the user the folder belongs to, never as root", rc == 0 and was and now
   and was.group(1) == now.group(1) and after["platform/.env"][1] == 0o640 and "AS lgowner" in out and "AS root" not in out, (rc, out))
out, rc, after = run("stat() { echo root; }\n" + STEP, {"platform/.env": "TRUST_PROXY=0\n"})
ok("a folder that belongs to root: refused, nothing written", rc == 1 and "belongs to root" in out and "AS " not in out
   and after["platform/.env"][0] == "TRUST_PROXY=0\n", (rc, out, after))
out, rc, _ = run('mkdir -p "$PF_DIR"\n' + STEP, {"other": "A=1\n"})
ok("no .env: refused, none is made", rc == 1 and "not set" in out and "AS " not in out, (rc, out))
out, rc, after = run('bash "$1" trust-proxy --project "$PF_DIR"\n', {"platform/.env": "TRUST_PROXY=0\n"}, os.path.join(ROOT, "deploy", "caddy_front.sh"))
ok("the command itself, by an ordinary user: refused (sudo), nothing written", rc == 1 and "run it with sudo" in out
   and after["platform/.env"][0] == "TRUST_PROXY=0\n", (rc, out, after))
out, rc, _ = run('mkdir -p "$PF_DIR"; ln -s "$T/other" "$PF_DIR/.env"\n' + STEP, {"other": "A=1\n"})
ok("a .env that is a link: refused, nothing written", rc == 1 and "not set" in out and "AS " not in out, (rc, out))
ok("adopt writes it with the same function", "env_set TRUST_PROXY 1 && env_set LG_PORT" in front)

print("A .env that is replaced")
CARRY = fn("env_carry") + fn("env_back")
NEW = "# the example\nREF_SECRET=\nCONNECTOR_KEY_SECRET=\nMIDDLE=1\nBACKUP_PUBLIC_KEY=\nBACKUP_DIR=\nLAST=2\n"
CARRIED = re.search(r'env_carry "\$PF_DIR/\.env" ([A-Z_ ]+)\)"', inst).group(1)     # the names install.sh itself gives
GO = ('log() { echo "LOG $*"; }\nold="$(cat "$T/old")"\nwent="$(OLD="$old" env_carry "$T/new" ' + CARRIED + ')"\necho "WENT $went."\n')
for label, old, want, went in (
        ("all four set", "REF_SECRET=aa11\nCONNECTOR_KEY_SECRET='bb22'\nBACKUP_DIR='/srv/our backups'\nBACKUP_PUBLIC_KEY=/srv/keys/backup.pub\n",
         "# the example\nREF_SECRET=aa11\nCONNECTOR_KEY_SECRET='bb22'\nMIDDLE=1\nBACKUP_PUBLIC_KEY=/srv/keys/backup.pub\nBACKUP_DIR='/srv/our backups'\nLAST=2\n",
         "REF_SECRET CONNECTOR_KEY_SECRET BACKUP_DIR BACKUP_PUBLIC_KEY"),
        ("only the backups' public key set", "BACKUP_PUBLIC_KEY='keys/our backup.pub'\n",
         NEW.replace("BACKUP_PUBLIC_KEY=\n", "BACKUP_PUBLIC_KEY='keys/our backup.pub'\n"), "BACKUP_PUBLIC_KEY"),
        ("one empty, one a comment only, one with a comment behind it", "REF_SECRET=\nCONNECTOR_KEY_SECRET= # later\nBACKUP_DIR=/srv/b  # the big disk\n",
         NEW.replace("BACKUP_DIR=\n", "BACKUP_DIR=/srv/b  # the big disk\n"), "BACKUP_DIR"),
        ("two lines of one name: both, in their order", "REF_SECRET=one\nX=1\nREF_SECRET=two\n", NEW.replace("REF_SECRET=\n", "REF_SECRET=one\nREF_SECRET=two\n"), "REF_SECRET"),
        ("none of them there, and names that only end alike", "MY_REF_SECRET=no\n# REF_SECRET=no\n", NEW, "")):
    out, rc, after = run(CARRY + GO, {"old": old, "new": NEW})
    ok(f"{label}: these lines go over as they are, the rest of the new file stays", rc == 0 and after["new"] == (want, 0o600)
       and out.strip() == f"WENT {went}.", (rc, out, after["new"]))
out, rc, after = run(CARRY + 'OLD="REF_SECRET=aa11" env_carry "$T/new" REF_SECRET\n', {"new": "A=1\n"})
ok("a name the new file does not have is added at its end", rc == 0 and after["new"][0] == "A=1\nREF_SECRET=aa11\n", (rc, out, after))
SEEN = 'python3() { printf "ARGV %s\\n" "$*" >> "$T/argv"; command python3 "$@"; }\n'
out, rc, after = run(CARRY + SEEN + GO + 'env_back "$T/old" "$T/new" MIDDLE\n',
                     {"old": "REF_SECRET=aa11\nCONNECTOR_KEY_SECRET=bb22\nBACKUP_DIR=/srv/cc33\nTOKEN=dd44\n", "new": NEW, "argv": ""})
ok("no value on a command line or on the screen", rc == 0 and after["argv"][0].count("ARGV") == 2
   and not re.search("aa11|bb22|cc33|dd44", after["argv"][0] + out), (rc, out, after["argv"]))
out, rc, _ = run(CARRY + 'env_back "$T/old" "$T/example" REF_SECRET ASKED\n', {
    "old": "REF_SECRET=x\nASKED=5\nSAME=1\nQUOTED='a b'\nNOTED=7   # as it was\nCONSTITUENT_ASNS=64500\nOWN_SETTING=1\nEMPTIED=\nUNSET=\n",
    "example": "REF_SECRET=\nASKED=1\nSAME=1\nQUOTED=\"a b\"\nNOTED=7\nCONSTITUENT_ASNS=\nEMPTIED=9\n"})
ok("the names that go back to the example's value: changed, emptied or unknown to it; not those asked for, kept or the same",
   rc == 0 and out.strip() == "CONSTITUENT_ASNS, OWN_SETTING, EMPTIED", (rc, out))
for which, var, names in (("platform", "PF_DIR", "REF_SECRET CONNECTOR_KEY_SECRET BACKUP_DIR BACKUP_PUBLIC_KEY"), ("database", "DB_DIR", "DATA_DIR")):
    places = [inst.find(x) for x in (f'env_backups.py" --keep "${var}/.env"', f'old_env="$(cat "${var}/.env")"', f'install -m 600 "${var}/.env.example" "${var}/.env"',
                                     f'went="$(OLD="$old_env" env_carry "${var}/.env" {names})" || fail')]
    ok(f"{which}/.env: copied aside, read, replaced and its lines put back, in this order", places[0] > 0 and places == sorted(places), places)
ok("a secret is made new only when none went over", all(f'[[ " $went " == *" {n} "* ]] || env_set "$PF_DIR/.env" {n} "$(python3 -c' in inst
                                                     for n in ("REF_SECRET", "CONNECTOR_KEY_SECRET")))
ok("the summary names the backups' public key as kept, and not as going back to the example's value",
   "REF_SECRET, CONNECTOR_KEY_SECRET, BACKUP_DIR and BACKUP_PUBLIC_KEY are kept${back:+" in inst
   and f'env_back "$PF_DIR/.env" "$PF_DIR/.env.example" {CARRIED} LG_SERVICE ' in inst)
ok("the summary names what is kept and what goes back, before the installation starts",
   inst.count("back to the value in the example: $back") == 2 and inst.rindex("back to the value in the example: $back") < inst.index('log "summary:"'))
# the summary's own lines, RUN as the installer runs them (2026-12-22: an apostrophe inside ${back:+...} opened a quote,
# so the installer stopped here; counting the words above did not see it)
SUMMARY = cut(inst, r'(?ms)^if \[\[ \$WANT_DB = 1 \]\] && \[\[ "\$KEEP_DB_ENV" = no \]\] && \[\[ -f .*?(?=^\[\[ "\$KEEP_PF_ENV" = yes)', "the summary's lines on a replaced .env")
ASK = ('set -Eeuo pipefail\ntrap \'echo "STOPPED"; exit 1\' ERR\nKEEP_DB_ENV=no KEEP_PF_ENV=no S=""\n'
       'DB_PLAIN=(ASKED=1) DB_SECRET=(PW=1) PF_PLAIN=(ASKED=1) PF_SECRET=(PW=1)\n')
for label, db, pf, old in (("both replaced, each with a setting of its own", 1, 1, "OWN_SETTING=1\n"), ("both replaced, nothing goes back", 1, 1, "ASKED=1\n"),
                           ("only the platform's", 0, 1, "OWN_SETTING=1\n"), ("only the pipeline's", 1, 0, "OWN_SETTING=1\n")):
    out, rc, _ = run(CARRY + ASK + f"WANT_DB={db} WANT_PF={pf}\n" + SUMMARY + 'printf "%s\\nTHE END\\n" "$S"\n',
                     {f"{d}/.env{x}": t for d in ("database", "platform") for x, t in (("", old), (".example", "ASKED=1\n"))})
    want = [x for on, d in ((db, "database"), (pf, "platform")) if on
            for x in [f"{d}/.env:"] + (["OWN_SETTING"] if "OWN" in old else [])]
    got = re.findall(r"(?m)^(?:database|platform)/\.env:|(?<=: )OWN_SETTING$", out)
    ok(f"{label}: the summary says so for each, names what goes back, and the installer goes on",
       rc == 0 and got == want and out.endswith("THE END\n") and "STOPPED" not in out and "${" not in out, (rc, out))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
