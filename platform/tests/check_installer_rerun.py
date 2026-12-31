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
import json
import os
import re
import shlex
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
       + "".join(fn(n) for n in ("fw_access", "caddy_ours", "caddy_unread", "caddy_stop", "caddy_port", "kept_local", "trust_kept")).replace("local f=/etc/caddy/Caddyfile", 'local f="$T/Caddyfile"'))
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
a, b, c, d = (inst.find(x) for x in ("then kept_local; caddy_port; fi", '\nS="Install:', "\n  kept_local late\n", 'cfargs=(setup --project'))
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

print("What the log says of both stops")
ok("the log says before any change of Looking Glass, as the person is told (the computer itself may have changed)",
   inst.count('log "stopped before any change of Looking Glass: ') == 2 and 'log "stopped before any change: ' not in inst)
print("Another port for people, while our Caddy stands in front on the earlier one")
PORT = LIB + "declare -A MEM=()\nPUBLIC_PORT=\"$1\"\ntrap 'echo \"NEXT ${MEM[LG_PORT]:-none}\"' EXIT\ncaddy_port\necho WENT ON\n"
HERE_ENV = {"platform/.env": "LG_PORT=5000\n"}
DOMAIN = (OURS % 5000).replace("https://:8443 {", "https://lg.example.org:8443 {")
for label, conf in (("an internal one", OURS % 5000), ("a domain's", DOMAIN)):
    out, rc, _ = run(PORT, {**HERE_ENV, "Caddyfile": conf}, "443")
    ok(f"{label}: stopped before anything of Looking Glass is changed, with both ports and the way out; the next run offers the earlier port",
       rc == 1 and "STOPPED Nothing of Looking Glass was changed" in out and "on port 8443, and you chose port 443" in out and "LG_PORT=8443 in an answers file" in out
       and "caddy_front.sh remove" in out and "NEXT 8443" in out and "WENT ON" not in out and "ROOT" not in out, (rc, out))
for label, port, files in (("the same port", "8443", {**HERE_ENV, "Caddyfile": OURS % 5000}), ("no Caddy in front", "443", HERE_ENV), ("no port for others", "", {**HERE_ENV, "Caddyfile": OURS % 5000}),
                           ("another installation's Caddy (caddy_front.sh refuses it itself)", "443", {**HERE_ENV, "Caddyfile": OURS % 5007})):
    out, rc, _ = run(PORT, files, port)
    ok(f"{label}: it goes on", rc == 0 and out == "WENT ON\nNEXT none\n", (rc, out))
out, rc, _ = run(UNREAD + PORT.replace("' EXIT\n", "; chmod 600 \"$T/Caddyfile\"' EXIT\n"), {**HERE_ENV, "Caddyfile": OURS % 5000}, "443")
ok("a Caddyfile that cannot be read: it goes on, and caddy_front.sh decides", rc == 0 and out == "WENT ON\nNEXT none\n", (rc, out))
out, rc, _ = run(LIB + "fw_kept() { printf 'local\\nnetworks \\n'; }\ncaddy_stop() { :; }\nKEEP_PF_ENV=yes\n" + ANSWERS + "PUBLIC_PORT=443\nkept_local; caddy_port\n" + SHOW,
                 {**HERE_ENV, "Caddyfile": OURS % 5000})
ok("a kept platform/.env that says only this computer, and another port: the port for others is gone first, so it goes on", rc == 0 and "PORT none 443 none" in out, (rc, out))
ok("install.sh asks it before the summary, once the kept settings have had their say", inst.count("then kept_local; caddy_port; fi\n") == 1)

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
ok("a secret is made new only when none went over", all(re.search(re.escape(f'[[ " $went " == *" {n} "* ]] || env_set "$PF_DIR/.env" {n} "$(python3 -I ') + r"[^\n]* -c 'import secrets; print\(secrets\.token_hex\(32\)\)'", inst)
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

print("Tokens and keys left empty in a later run")
KEYS = ("MAPBOX_TOKEN", "MALPEDIA_TOKEN", "NVD_API_KEY", "GREYNOISE_API_KEY", "ABUSEIPDB_API_KEY",
        "GEOLITE_ACCOUNT_ID", "GEOLITE_LICENSE_KEY")
KEEP_STEP = cut(inst, r'(?ms)^    for kv in "\$\{PF_PLAIN\[@\]\}" "\$\{PF_SECRET\[@\]\}"; do\n      env_set.*?^    unset old_env\n.*?$', "the step that writes the values")
WRITE_KEYS = (CARRY + fn("_env_py") + fn("env_set") + fn("env_lists") + 'log() { echo "LOG $*"; }\nfail() { echo "STOPPED $1"; exit 1; }\n'
              + "".join(f"{n}=\n" for n in sorted(set(re.findall(r"\$\{?([A-Z][A-Z_]+)", fn("env_lists")))))
              + 'WANT_DB=0; WANT_PF=1; KEEP_PF_ENV=no; KEEP_DB_ENV=no\n[[ -z "${1:-}" ]] || printf -v "$1" %s "$2"\nenv_lists\nold_env="$(cat "$T/old")"\n' + KEEP_STEP)
EMPTY_KEYS = "".join(f"{k}=\n" for k in KEYS)
OLD_KEYS = "".join(f"{k}=made-up-old-{i}  # ours\n" for i, k in enumerate(KEYS))
for key in KEYS:
    out, rc, after = run(SEEN + WRITE_KEYS, {"old": OLD_KEYS, "platform/.env": EMPTY_KEYS, "argv": ""}, key, "made-up-new")
    want = OLD_KEYS.replace(f"{key}=made-up-old-{KEYS.index(key)}  # ours", f"{key}=made-up-new")
    ok(f"{key} given: it is the new one, and the others, left empty, stay as they were", rc == 0 and after["platform/.env"][0].startswith(want), (rc, out))
    ok("...the log names those that stayed, no value on a command line or on the screen",
       f"kept from the earlier platform/.env: {' '.join(k for k in KEYS if k != key)}\n" in out
       and "ARGV" in after["argv"][0] and "made-up" not in after["argv"][0] + out, (out, after["argv"]))
    out, rc, after = run(WRITE_KEYS, {"old": OLD_KEYS.replace(f"{key}=made-up-old-{KEYS.index(key)}  # ours", f"{key}="), "platform/.env": EMPTY_KEYS})
    ok("...its line emptied by hand: it stays away", rc == 0 and f"{key}=\n" in after["platform/.env"][0] and after["platform/.env"][0].count("made-up-old") == len(KEYS) - 1, (rc, out))
    for label, typed, keep, old, said in (("given", "made-up-key-1", "no", OLD_KEYS, "given"), ("left empty, one is there", "", "no", OLD_KEYS, "kept as it is"),
                                          ("left empty, none there", "", "no", EMPTY_KEYS, "not given"),
                                          ("given, but platform/.env is kept", "made-up-key-1", "yes", OLD_KEYS, "NOT written (platform/.env is kept)")):
        out, rc, _ = run(ENV_GET + fn("key_said") + f'KEEP_PF_ENV={keep}; {key}="$1"\nkey_said {key}\n', {"platform/.env": old}, typed)
        ok(f"...the summary, {label}: {said}", rc == 0 and out.strip() == said and f"$(key_said {key})" in inst, (rc, out))
out, rc, after = run(WRITE_KEYS, {"old": "", "platform/.env": EMPTY_KEYS})
ok("a first installation, nothing given: all are empty, nothing kept", rc == 0 and after["platform/.env"][0].startswith(EMPTY_KEYS)
   and "earlier platform/.env: nothing\n" in out, (rc, out))
out, rc, _ = run(ENV_GET + fn("key_said") + "KEEP_PF_ENV=no\nkey_said NVD_API_KEY\n", {"other": ""})
ok("...and the summary, no platform/.env yet: not given", rc == 0 and out.strip() == "not given", (rc, out))
out, rc, _ = run(WRITE_KEYS.split("env_lists\nold_env=")[0] + 'WANT_DB=1\nenv_lists\nprintf "%s\\n" "${DB_PLAIN[@]}" "${DB_SECRET[@]}"\n', {"other": ""})
ok("database/.env replaced (KEEP_DB_ENV=no): none of them is among what is written there", rc == 0 and "EMAIL_DAYS=" in out
   and not any(f"{k}=" in out for k in KEYS), (rc, out))

print("Location data: what is written, and the download")
HAND = "NETWORK_LISTS=yes\nREGION_FILE=no\n"
OURS = HAND + "LOCATION_DATA_SET_BY=installer\n"
for label, answer, old, want in (("Yes", "yes", "", ["NETWORK_LISTS=yes", "REGION_FILE=yes", "LOCATION_DATA_SET_BY=installer"]),
                                 ("No", "no", "", ["NETWORK_LISTS=no", "REGION_FILE=no", "LOCATION_DATA_SET_BY=installer"]),
                                 ("not asked, nothing there: nothing is written", "", "", []),
                                 ("not asked, a person's own lines there: they stay, unmarked", "", HAND, HAND.split()),
                                 ("not asked, the installer's lines there: they stay, marked", "", OURS, OURS.split())):
    out, rc, after = run(WRITE_KEYS, {"old": old, "platform/.env": EMPTY_KEYS + "#NETWORK_LISTS=no\n#REGION_FILE=no\n#LOCATION_DATA_SET_BY=installer\n"}, "LOCATION_DATA", answer)
    lines = [ln for ln in after["platform/.env"][0].splitlines() if re.match("NETWORK_LISTS|REGION_FILE|LOCATION_DATA", ln)]
    ok(label, rc == 0 and lines == want, (rc, lines, out))
out, rc, _ = run(CARRY + 'env_back "$T/old" "$T/example" ' + (re.search(r"BACKUP_PUBLIC_KEY LG_SERVICE ([A-Z_ ]+)", inst) or ["", ""])[1] + "\n", {"old": OURS, "example": ""})
ok("the summary does not say that they go back", rc == 0 and out.strip() == "", (rc, out))
FETCH = cut(inst, r'(?ms)^  if \[\[ "\$LOCATION_DATA" = yes \]\] \|\| .*?^  fi$', "the location data's download")
for label, answer, held, code, calls, said in (
        ("Yes", "yes", "no", 0, 1, ""), ("no internet: a warning, and it goes on", "yes", "no", 1, 1, "Location data NOT downloaded"),
        ("half of it: a warning, and it goes on", "yes", "no", 3, 1, "Location data only partly downloaded"),
        ("an earlier answer, on", "", "yes", 0, 1, ""), ("an earlier answer, off: the program says so, no warning", "", "yes", 2, 1, ""),
        ("No", "no", "no", 0, 0, ""), ("nobody agreed", "", "no", 0, 0, "")):
    out, rc, after = run('chmod 700 "$PF_DIR/manage/fetch_offline_names.py"\nlog() { :; }\ngauge() { :; }\nbg_wait() { "$@"; }\nPF_WARN="earlier note"\n'
                         + f"LOCATION_DATA={answer} LOCATION_HELD={held}\n" + FETCH + '\necho "WENT ON: $PF_WARN"\n',
                         {"platform/manage/fetch_offline_names.py": f'#!/bin/sh\necho "$*" >> calls\nexit {code}\n', "platform/calls": ""})
    ok(label, rc == 0 and after["platform/calls"][0] == "--only location --by installer\n" * calls and "WENT ON: earlier note" in out
       and (said in out if said else out.strip() == "WENT ON: earlier note"), (rc, out, after["platform/calls"]))
at = [inst.find(x) for x in ('run "start service" sudo systemctl restart "$SERVICE_NAME"', FETCH[:60], "\n# ---- checks\n")]
ok("it comes after the service's start, so nobody waits for it, and before the checks", 0 < at[0] < at[1] < at[2], at)

print("platform/.env kept, and a certificate for a domain")
# security.py's own three names, with a made-up computer: the installer asks these, so they must be there
ok("security.py has what the installer asks: LOCAL_HOSTS, _own_names, _csv", all(re.search(rx, read("security.py"), re.M) for rx in (
    r"^LOCAL_HOSTS = \{", r"^def _own_names\(\):", r"^def _csv\(v\):")))
HOST_FILES = {"platform/security.py": 'LOCAL_HOSTS = {"localhost"}\ndef _own_names():\n    return {"lg-host", "lg-host.example.org"}\n'
                                      'def _csv(v):\n    return [x.strip() for x in (v or "").split(",") if x.strip()]\n',
              "platform/dotenv.py": 'def dotenv_values(p):\n    return dict(ln.split("=", 1) for ln in open(p).read().splitlines() if "=" in ln)\n'}
VENV = (f"mkdir -p \"$PF_DIR/.venv/bin\"; printf '#!/bin/sh\\nexec \"%s\" \"$@\"\\n' '{sys.executable}' > \"$PF_DIR/.venv/bin/python\"\n"
        'chmod 700 "$PF_DIR/.venv/bin/python"\n')
HOST = LIB + "gauge_close() { :; }\n" + fn("host_kept") + "KEEP_PF_ENV=yes; HTTPS=domain; TLS_DOMAIN=new.example.org\n"
for label, kept, venv, more, stop in (
        ("it names another domain only", "ALLOWED_HOSTS=old.example.org\n", VENV, "", "ALLOWED_HOSTS=old.example.org,new.example.org"),
        ("it names none", "LG_PORT=5000\n", VENV, "", "ALLOWED_HOSTS=new.example.org"),
        ("it names the domain", "ALLOWED_HOSTS=old.example.org, New.example.org\n", VENV, "", ""),
        ("it answers to every name (*)", "ALLOWED_HOSTS=*\n", VENV, "", ""),
        ("the domain is this computer's own name", "ALLOWED_HOSTS=\n", VENV, "TLS_DOMAIN=lg-host.example.org\n", ""),
        ("it is replaced", "ALLOWED_HOSTS=old.example.org\n", VENV, "KEEP_PF_ENV=no\n", ""),
        ("a self-signed certificate", "ALLOWED_HOSTS=old.example.org\n", VENV, "HTTPS=selfsigned\n", ""),
        ("no .venv yet, so it cannot be told", "ALLOWED_HOSTS=old.example.org\n", "", "", "")):
    out, rc, after = run(venv + HOST + more + "host_kept\necho WENT ON\n", {**HOST_FILES, "platform/.env": kept})
    if stop:
        ok(f"{label}: stopped with the line to set, nothing written", rc == 1 and "STOPPED" in out and "WENT ON" not in out
           and f"\n  {stop}\n" in out and "ROOT" not in out and after["platform/.env"][0] == kept, (rc, out))
    else:
        ok(f"{label}: the installation goes on", rc == 0 and out.strip() == "WENT ON", (rc, out))
places = [inst.find(x) for x in ("then host_kept; ", '\nS="Install:', "\n  kept_local late\n  host_kept\n", 'install_cert.py" "${iargs[@]}"')]
ok("install.sh asks it before the summary, and again before the certificate is installed", places[0] > 0 and places == sorted(places), places)

print("…asking security.py writes nothing and opens no connection, whether the installation stops or goes on")
# the installer's own Python code, run with the real security.py under an audit hook that writes down each write, connection
# and program; with the platform's own Python (flask and python-dotenv are in it)
REAL_PY = next((p for p in (os.path.join(ROOT, ".venv", "bin", "python"),) if os.path.exists(p)), sys.executable)
WATCH = '''import os, sys
out = os.open(os.environ["WATCHED"], os.O_WRONLY | os.O_APPEND)
FILES = ("os.mkdir", "os.rename", "os.remove", "os.rmdir", "os.link", "os.symlink", "os.truncate", "os.chmod", "os.chown", "os.utime")
def seen(event, args):
    what = ""
    if event == "open":
        path, mode, flags = args
        writes = set(mode or "") & set("wax+") or (flags or 0) & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        what = f"WRITE {path}" if writes and not isinstance(path, int) else ""
    elif event in FILES:
        what = f"WRITE {args[0]}"
    elif event in ("socket.connect", "socket.bind", "socket.sendto", "socket.sendmsg", "sqlite3.connect"):
        what = f"CONNECT {args[-1]}"
    elif event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        what = f"LOOKUP {args[0]}"
    elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn"):
        what = "PROGRAM " + (" ".join(map(str, args[1])) if event != "os.system" else str(args[0]))
    if what and not what.startswith("WRITE /dev/null"):       # the prefix that keeps compiled Python away
        os.write(out, (what + chr(10)).encode())
code = sys.stdin.read()
sys.argv = sys.argv[sys.argv.index("-"):]
sys.addaudithook(seen)
exec(compile(code, "asked", "exec"), {"__name__": "__main__"})
'''
WATCHED = ('mkdir -p "$PF_DIR/.venv/bin"; export WATCHED="$T/watched"\n'
           "printf '#!/bin/sh\\nexec \"%s\" -I -X pycache_prefix=/dev/null/looking-glass-no-pycache \"%s\" \"$@\"\\n' \"$1\" \"$T/watch.py\" > \"$PF_DIR/.venv/bin/python\"\n"
           'chmod 700 "$PF_DIR/.venv/bin/python"; for m in security reqjson stored_text switches; do ln -s "$2/$m.py" "$PF_DIR/$m.py"; done\n'
           'before="$(find "$PF_DIR" | sort)"\nleft() { [ "$(find "$PF_DIR" | sort)" = "$before" ] && echo "SAME FILES"; }\n')
OWN_LOOKUPS = {f"LOOKUP {os.uname().nodename}", "PROGRAM hostname -I"}   # security._own_names: this computer's own names
for label, kept, stops in (("it goes on", "ALLOWED_HOSTS=old.example.org,new.example.org\n", False), ("it stops", "ALLOWED_HOSTS=old.example.org\n", True)):
    out, rc, after = run(WATCHED + HOST.replace('fail() { echo "STOPPED $1"; exit 1; }', 'fail() { left; echo "STOPPED $1"; exit 1; }')
                         + "host_kept\nleft\necho WENT ON\n", {"platform/.env": kept, "watch.py": WATCH, "watched": ""}, REAL_PY, ROOT)
    did = set(after["watched"][0].splitlines())
    ok(f"{label}: no file written, no connection; only this computer's own names were asked", rc == int(stops) and ("STOPPED" in out) == stops
       and ("WENT ON" in out) != stops and "SAME FILES" in out and after["platform/.env"][0] == kept and did == OWN_LOOKUPS, (rc, out, sorted(did)))
PLANT = 'import socket, sys\nopen(sys.argv[1], "w").close()\ns = socket.socket()\ns.settimeout(1)\ns.connect_ex(("127.0.0.1", 9))\n'
out, rc, after = run(WATCHED + '"$PF_DIR/.venv/bin/python" -I - "$T/planted" < "$T/plant.py"\n', {"platform/.env": "", "watch.py": WATCH, "watched": "", "plant.py": PLANT}, REAL_PY, ROOT)
ok("…and a planted write and connection are seen", rc == 0 and "WRITE " in after["watched"][0] and "CONNECT " in after["watched"][0], (rc, out, after["watched"]))

print("The self-signed answer, with a certificate already in data/tls")
TLS = ('mkdir -p "$PF_DIR/data/tls" "$T/bin"; cp "$1" "$PF_DIR/net_drift.py"; cd "$PF_DIR/data/tls"\n'
       "printf '#!/bin/sh\\necho 192.0.2.10\\n' > \"$T/bin/hostname\"; chmod 700 \"$T/bin/hostname\" \"$PF_DIR/deploy/make_tls_cert.sh\"; PATH=\"$T/bin:$PATH\"\n"
       'EC="-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes"\n'
       'own() { openssl req -x509 $EC -days 9 -keyout key.pem -out cert.pem -subj /CN=lg -addext "subjectAltName=$1" 2>/dev/null; }\n'
       'signed() { openssl req -x509 $EC -days 9 -keyout ca.key -out ca.pem -subj "/CN=Made-up CA" 2>/dev/null\n'
       '  openssl req $EC -keyout key.pem -out req.pem -subj /CN=lg -addext "subjectAltName=$1" 2>/dev/null\n'
       '  openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -CAcreateserial -days 9 -copy_extensions copy -out cert.pem 2>/dev/null; }\n')
PLAN = (LIB + 'gauge() { :; }\nINTERACTIVE="${INTERACTIVE:-1}"; ASSUME_YES="${ASSUME_YES:-0}"; declare -p ANS >/dev/null 2>&1 || declare -A ANS=()\n' + "".join(fn(n) for n in ("tls_names", "tls_self", "tls_good", "tls_bought", "tls_plan")) + "HTTPS=selfsigned; PUBLIC_PORT=8443\n")
STEP74 = cut(inst, r'(?ms)^  if \[\[ "\$HTTPS" = selfsigned \]\].*?^  fi$', "the certificate's step")
END = 'tls_plan\n' + STEP74 + 'echo "KEEP $TLS_KEEP SAY $TLS_SAY"; tls_self "$PF_DIR/data/tls/cert.pem" && echo "BY ITSELF"; echo "THE END"\n'
MINE, NAME = "DNS:localhost,IP:127.0.0.1,DNS:lg-host,IP:192.0.2.10,DNS:lookingglass.example.internal", "lookingglass.example.internal"
for label, make, keep in (
        ("self-signed, with a name added by hand", f'own "{MINE}"\n', True),
        ("from the organisation's own authority, without an address", f'signed "DNS:{NAME}"\n', True),
        ("it names only an address this computer no longer has", f'own "DNS:localhost,IP:198.51.100.7,DNS:{NAME}"\n', False),
        ("its date has passed", f'own "{MINE}"\nopenssl() {{ [[ " $* " != *" -checkend "* ]] || return 1; command openssl "$@"; }}\n', False),
        ("its key is another one", f'own "{MINE}"\nmv cert.pem first.pem; own "{MINE}"; mv first.pem cert.pem\n', False),
        ("its first name is a wildcard, which Caddy cannot ask for", 'signed "DNS:*.example.org"\n', False)):
    out, rc, _ = run(TLS + make + PLAN + END, {"platform/deploy/make_tls_cert.sh": '#!/bin/sh\nfor n in "$@"; do echo "MADE FOR $n"; done\n[ $# -gt 0 ] || echo "MADE FOR nothing"\n'},
                     os.path.join(ROOT, "net_drift.py"))
    got = re.findall(r"(?m)^MADE FOR (.*)$", out)
    ok(f"{label}: " + ("it stays, and the summary says so" if keep else "a new one (make_tls_cert.sh is given no name, so it keeps a self-signed one's), and the summary says so"),
       rc == 0 and "THE END" in out and got == ([] if keep else ["nothing"]) and f"KEEP {'yes' if keep else 'no'} SAY " in out
       and ("is kept (for " in out and NAME in out if keep else "every screen must trust the new one" in out), (rc, out))
    if "signed \"" in make and keep:
        ok("…and it is not called self-signed at the end", "BY ITSELF" not in out and '&& tls_self "$PF_DIR/data/tls/cert.pem"; then' in inst, out)
# a CA's certificate that install_cert.py installed (its own code writes the note here), and the real make_tls_cert.sh
BOUGHT = ('DEPLOY="$2"; printf "#!/bin/sh\\nexit 1\\n" > "$T/bin/systemctl"; chmod 700 "$T/bin/systemctl"\n'
          'bought() { signed "$1"; mv cert.pem key.pem "$T/"; python3 -I -X pycache_prefix=/dev/null/looking-glass-no-pycache -c \'import sys\n'
          'sys.path.insert(0, sys.argv[1])\nimport install_cert as c\nwith open(sys.argv[3] + "/cert.pem") as fh:\n    pem = fh.read()\n'
          f'c.install(sys.argv[2], {{"fullchain": pem, "info": {{**c._cert_facts(pem), "domain": "{NAME}"}}}}, sys.argv[3] + "/key.pem", "test")\' "$DEPLOY" "$PF_DIR" "$T"; }}\n'
          f'bought "DNS:{NAME}"; grep -q SHA256: meta.json && echo NOTED\n')
COPY = 'cmp -s "$T/cert.pem" "$PF_DIR"/data/tls/previous-*/cert.pem && echo "COPY THERE"\necho "ALL READ"\n'
MAKE = {"platform/deploy/make_tls_cert.sh": read("deploy/make_tls_cert.sh").replace("/etc/caddy/", "no-caddy/")}
for label, then, keep in (
        ("bought, and installed by install_cert.py", "", False),
        ("bought, with nobody asked (--yes)", "ASSUME_YES=1\n", True), ("bought, with nobody asked (no terminal)", "INTERACTIVE=0\n", True),
        ("bought, with nobody asked (the answer from a file)", "declare -A ANS=([HTTPS]=selfsigned)\n", True),
        ("copied in by hand over a bought one, whose note is still there", f'signed "DNS:{NAME}"\n', True),
        ("the note is no JSON", "echo nonsense > meta.json\n", True),
        ("the note is JSON, but no note", "echo '[\"fingerprint\"]' > meta.json\n", True),
        ("the note's fingerprint is no text", "echo '{\"fingerprint\": 5}' > meta.json\n", True),
        ("the note cannot be read", "chmod 000 meta.json\n", True)):
    out, rc, _ = run(TLS + BOUGHT + then + PLAN + END + COPY, MAKE,
                     os.path.join(ROOT, "net_drift.py"), os.path.join(ROOT, "deploy"))
    said = (re.findall(r"(?m)^KEEP (.*)$", out) or [""])[0]
    if keep:
        ok(f"a CA's certificate, {label}: it stays, and the summary says so", rc == 0 and "NOTED" in out and "ALL READ" in out and said.startswith("yes SAY ")
           and "is kept (for " in said and "BY ITSELF" not in out and "COPY THERE" not in out
           and ("as nobody was asked" in said) == ("nobody asked" in label), (rc, out))
    else:
        ok(f"a CA's certificate, {label}: a self-signed one is made, the summary says replaced and where the copy is, and it is there", rc == 0 and "NOTED" in out
           and "ALL READ" in out and said.startswith("no SAY replaced: ") and "platform/data/tls/previous-" in said and "BY ITSELF" in out and "COPY THERE" in out, (rc, out))
# the note goes with the certificate it is about: asked with install_cert.py status and with the bell's own function
# (the bell with the platform's own Python, as the service runs it; the installing one with this computer's, as install.sh and manage/ do)
NOTE = (f'ask() {{ {shlex.quote(REAL_PY)} -I -X pycache_prefix=/dev/null/looking-glass-no-pycache -c \'import json, sys, types\n'
        'sys.path[:0] = [sys.argv[2] + "/..", sys.argv[2]]\nimport install_cert, system_alerts\n'
        'bell = types.SimpleNamespace(data=sys.argv[1] + "/data", base_dir=sys.argv[1])\n'
        'print(sys.argv[3], json.dumps([install_cert.status(sys.argv[1]), system_alerts.Alerts._certificate(bell)]))\' "$PF_DIR" "$DEPLOY" "$1"; }\n'
        'cp "$DEPLOY/install_cert.py" "$PF_DIR/deploy/"; cp meta.json "$T/note.json"; ask BEFORE\n')
GONE = ('ask AFTER\ncmp -s "$T/note.json" "$PF_DIR"/data/tls/previous-*/meta.json && echo "NOTE THERE"\n'
        'if tls_bought "$PF_DIR/data/tls/cert.pem"; then echo BOUGHT; else echo "NOT BOUGHT"; fi\n')
out, rc, _ = run(TLS + 'cp "$2"/../*.py "$PF_DIR/"\n' + BOUGHT + 'grep -q \'"tls_certificate_installed"\' "$PF_DIR/data/audit.log" && echo RECORDED\n' + NOTE + PLAN + END + GONE,
                 MAKE, os.path.join(ROOT, "net_drift.py"), os.path.join(ROOT, "deploy"))
ok("…installed with python3, as install.sh starts it, it is in the audit log", "RECORDED" in out and "could not record" not in out, (rc, out))
was, now = ([json.loads(x) for x in re.findall(rf"(?m)^{w} (\[.*\])$", out)] for w in ("BEFORE", "AFTER"))
ok("…then neither install_cert.py's status nor the bell names the old certificate's domain, its note lies beside the copy, and the new one is not taken for a bought one",
   rc == 0 and len(was) == len(now) == 1 and all(x and x["domain"] == NAME and x["kind"] == "bought" for x in was[0])
   and all(x and NAME not in json.dumps(x) and x["kind"] != "bought" for x in now[0]) and "NOTE THERE" in out and "\nNOT BOUGHT\n" in out, (rc, out))
out, rc, _ = run(TLS + PLAN + END.replace(" && echo \"BY ITSELF\"", " || true"), {"platform/deploy/make_tls_cert.sh": '#!/bin/sh\necho "MADE FOR $# names"\n'}, os.path.join(ROOT, "net_drift.py"))
ok("none there (a first installation): made as before, nothing said", rc == 0 and "MADE FOR 0 names" in out and "KEEP no SAY \n" in out, (rc, out))
places = [inst.find(x) for x in ("host_kept; tls_plan; fi", '\nS="Install:', "Certificate:      $TLS_SAY", 'log "summary:"', "Making the HTTPS certificate")]
ok("install.sh decides it before the summary, which carries it", places[0] > 0 and places == sorted(places), places)

print("MongoDB's packages, stopped half way by an earlier run")
DETECT = (LIB + "in_use() { return 1; }\nsystemctl() { return 1; }\nmongod() { echo 'db version v8.0.1'; }\n" + fn("detect_mongo").replace("/etc/mongod.conf", "$T/mongod.conf")
          + 'detect_mongo\necho "INSTALLED $MDB_INSTALLED MANAGED $MDB_MANAGED"\n')
for label, code, want in (("deploy.sh says it is unfinished: counts as not installed, so MongoDB on this computer can be chosen", 0, "INSTALLED 0 MANAGED 0"),
                          ("deploy.sh says it is not: a MongoDB that is here, as before", 1, "INSTALLED 1 MANAGED 0")):
    out, rc, _ = run(DETECT, {"database/deploy.sh": f'[ "$*" = --mongodb-unfinished ] || exit 9\nexit {code}\n', "mongod.conf": "net:\n  port: 27017\n"})
    ok(label, rc == 0 and want in out, (rc, out))

print("MongoDB on this computer, on a processor without AVX")
AVX = LIB + fn("mongo_avx") + "mongo_avx\necho WENT ON\n"
for label, active, code, stop in (("deploy.sh says it cannot run", 0, 0, True), ("deploy.sh says it can", 0, 1, False), ("one runs here already", 1, 0, False)):
    out, rc, _ = run(f"MDB_ACTIVE={active}\n" + AVX, {"database/deploy.sh": f'[ "$*" = --mongodb-no-avx ] || exit 9\necho "NO AVX HERE"\nexit {code}\n'})
    ok(f"{label}: " + ("stopped with the reason, nothing asked of root" if stop else "the installation goes on"),
       (rc == 1 and "STOPPED" in out and "NO AVX HERE" in out and "ROOT" not in out and "WENT ON" not in out) if stop else (rc == 0 and out.strip() == "WENT ON"), (rc, out))
ok("install.sh asks it with every answer that puts MongoDB on this computer, before its other questions and before the summary",
   "\nmongo_local_questions() {\n  mongo_avx\n" in inst and inst.count("\n  mongo_local_questions\n") == 2
   and inst.rfind("\n  mongo_local_questions\n") < inst.find('\nS="Install:'))

print("Malware name lists: No, asked again")
# the weekly line is shared with the network lists, a setting of their own. FAILS on the old code: that line was gone afterwards
SKIPPED = cut(inst, r'(?ms)^  if \[\[ "\$\{OFFLINE_NAMES:-yes\}" = no \]\]; then\n.*?(?=^  else$)', "the malware name lists left out") + "  fi\n"
for label, code in (("the network lists are on", 0), ("they are off: the program refuses, and the installation goes on", 2)):
    out, rc, after = run('chmod 700 "$PF_DIR/manage/fetch_offline_names.py"\nlog() { :; }\nOFFLINE_NAMES=no\n' + SKIPPED + "echo WENT ON\n",
                         {"platform/manage/fetch_offline_names.py": f'#!/bin/sh\necho "$*" >> calls\ncase "$*" in *--only*) exit {code};; esac\n', "platform/calls": ""})
    ok(f"{label}: the names' weekly refresh is taken out, then the network lists' and the region file's own are written", rc == 0 and "WENT ON" in out
       and after["platform/calls"][0] == "--unschedule\n--only networks --schedule\n--only regions --schedule\n", (rc, out, after["platform/calls"]))

print("The service's name")
UNIT = "[Service]\nWorkingDirectory=%s\nExecStart=/x/.venv/bin/gunicorn --bind 127.0.0.1:5007 app:app\n"
ONE = (LIB + "declare -A MEM=()\n" + fn("one_service").replace("/etc/systemd/system", "$T/units")
       + 'sed -i "s#@PF@#$PF_DIR#" "$T"/units/*.service; ln -s "$1" "$PF_DIR/deploy"\nsystemctl() { [ "$3" = "$USED" ]; }\n'
       + 'fail() { echo "NEXT ${MEM[SERVICE_NAME]}"; echo "STOPPED $1"; exit 1; }\n')
for label, used, name, wd, stop in (
        ("another name than the one in use here", "lg-prod", "looking-glass", "@PF@", True),
        ("the name in use here", "lg-prod", "lg-prod", "@PF@", False),
        ("another folder's service", "lg-prod", "looking-glass", "/srv/other/platform", False),
        ("an earlier name's unit, neither running nor enabled", "none", "looking-glass", "@PF@", False)):
    out, rc, _ = run(f"USED={used}\n" + ONE + f"one_service {name}\necho WENT ON\n",
                     {"platform/.env": "LG_PORT=5007\n", "units/lg-prod.service": UNIT % wd, "units/lg-prod-backup.timer": "[Timer]\n",
                      "units/lg-prod-backup.service": "[Service]\nWorkingDirectory=@PF@\nExecStart=/bin/bash backup.sh\n",
                      "units/lg-prod-two.service": "[Service]\nWorkingDirectory=/srv/other/platform\n"}, os.path.join(ROOT, "deploy"))
    if stop:
        ok(f"{label}: stopped, nothing asked of root; it names the service, its own units and no other's", rc == 1 and "WENT ON" not in out and "ROOT" not in out
           and "SERVICE_NAME=lg-prod " in out and "disable --now -- lg-prod-backup.service lg-prod-backup.timer lg-prod.service\n" in out
           and "lg-prod-two" not in out, (rc, out))
        ok("…and that name is offered the next time", "NEXT lg-prod\n" in out, out)
    else:
        ok(f"{label}: the installation goes on", rc == 0 and out.strip() == "WENT ON", (rc, out))
ODD = "lg\\x2dprod"                                         # as systemd writes a dash it escapes
out, rc, _ = run(f"USED='{ODD}'\n" + ONE + "one_service looking-glass\n",
                 {"platform/.env": "LG_PORT=5007\n", f"units/{ODD}.service": UNIT % "@PF@", f"units/{ODD}-backup.timer": "[Timer]\n"}, os.path.join(ROOT, "deploy"))
said = [shlex.split(ln.strip().strip("()")) for ln in out.splitlines() if ln.startswith(("  sudo systemctl disable", "  (cd "))]
ok("a unit name with a backslash: a shell reads the printed commands as exactly those units", rc == 1 and len(said) == 2
   and [x[x.index("--") + 1:] for x in said] == [[f"{ODD}-backup.timer", f"{ODD}.service"]] * 2, (rc, out))
ok("install.sh offers the name the service has, and asks this as soon as it is answered", '"$(lg_service)" v_service; SERVICE_NAME="$REPLY"\n  one_service "$SERVICE_NAME"\n' in inst)

# OpenSSH 8.1 or later, read from what ssh -V says (a stand-in ssh; the numbers are compared as numbers)
SSH = fn("openssh_ok").replace("/usr/bin/", "$T/")
for said, version, good in (("OpenSSH_7.9p1 Debian-10", "7.9", 1), ("OpenSSH_8.0p1", "8.0", 1), ("OpenSSH_8.1p1", "8.1", 0),
                            ("OpenSSH_8.09p1", "8.09", 0), ("OpenSSH_8.10p1", "8.10", 0), ("OpenSSH_9.0p1", "9.0", 0),
                            ("OpenSSH_10.2p1 Ubuntu-2", "10.2", 0), ("no such program", "none", 1)):
    out, rc, _ = run('chmod 700 "$T/ssh" "$T/ssh-keygen"\n' + SSH + "openssh_ok || exit 1\n",      # as install.sh asks: never bare
                     {"ssh": f"#!/bin/sh\necho '{said}, OpenSSL' >&2\n", "ssh-keygen": "#!/bin/sh\n"})
    ok(f"ssh says {said}: {'good' if good == 0 else 'refused'}, version {version}", (out, rc) == (version, good), (rc, out))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
