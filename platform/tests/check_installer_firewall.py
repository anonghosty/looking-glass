#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The guided installer's firewall rule for Caddy's port lets in the computers Looking Glass lets in (2026-12-21).
- a public site: from anywhere, as before;
- a private one: one ufw rule per network of VIEWER_NETWORKS ("internal": the ranges of security.py), none from
  anywhere; a re-run takes away our own older rules that let in more, and never a rule without our comment;
- platform/.env kept on a re-install: its ACCESS_MODE and VIEWER_NETWORKS decide, not the answers; when they cannot be
  read, no rule is added, narrowed or removed, and the closing words say so;
- an IPv6 rule ufw refuses is said in the closing words and does not stop the installation; an IPv4 one stops it;
- uninstall.sh takes away every rule with our comment for that port, and no other, and says removed only when ufw did it.
The functions are cut out of install.sh and uninstall.sh and RUN in a temporary folder with a stand-in sudo that writes
down what ufw would be asked: no ufw, no sudo, no root.
Run: tests/check_installer_firewall.py   (its own #! line: compiled files kept away from the code)"""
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
inst, unin = read("tools/release_root/install.sh"), read("tools/release_root/uninstall.sh")


def fn(name):
    m = re.search(rf"(?ms)^{name}\(\) \{{.*?^\}}$", inst)
    ok(f"install.sh has {name}", bool(m))
    return (m.group(0) if m else "false") + "\n"


FN = "".join(fn(n) for n in ("fw_nets", "fw_status", "fw_sources", "fw_other_ports", "fw_kept", "fw_access", "fw_set", "fw_open"))
ok("install.sh opens the port through fw_access and fw_set, and nowhere else",
   re.search(r'\n    fw_access\n    if command -v ufw [^\n]*\n      fw_set "\$PUBLIC_PORT"\n', inst) is not None
   and inst.count('sudo ufw allow "') == 1)

HEAD = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"


def rule(to, src, comment="# Looking Glass HTTPS", action="ALLOW"):
    return f"{to:<26} {action:<11} {src:<26} {comment}".rstrip() + "\n"


def run(body, rules="", refuse="", language="de"):
    """body run with the functions; what ufw was asked, in order, the output and the exit code. The stand-in for ufw
    answers in German unless it is asked in English, as on a server with LANGUAGE=de: ufw is Python, and Python's
    gettext asks LANGUAGE first, then LC_ALL, then LANG."""
    with tempfile.TemporaryDirectory(prefix="lg-test-fw-") as t:
        asked = os.path.join(t, "asked")
        open(asked, "w").close()
        script = ('set -Eeuo pipefail\nlog() { :; }; bg_wait() { "$@" < /dev/null; }\n'
                  'run() { shift; bg_wait "$@" || { echo STOPPED; exit 1; }; }\n'
                  'do_() { "$@"; }; done_() { echo "$*"; }; skip() { echo "$*"; }; say() { echo "$*"; }\n'
                  'sudo() { [ "$1" = ufw ] || exit 9; shift; if [ "$1" = status ]; then\n'
                  '  case "${LANGUAGE:-${LC_ALL:-${LANG:-C}}}" in C|C:*) printf "%s" "$RULES";; *) echo "Status: Aktiv";; esac; return 0; fi\n'
                  '  echo "$*" >> "$ASKED"; [ -z "$REFUSE" ] || [[ "$*" != *"$REFUSE"* ]]; }\n' + FN + body)
        r = subprocess.run(["bash", "-c", script], env=dict(os.environ, RULES=HEAD + rules, ASKED=asked, REFUSE=refuse, LC_ALL="",
                                                                    LANG="de_DE.UTF-8", LANGUAGE=language),
                           capture_output=True, text=True, timeout=30, cwd=t)
        with open(asked, encoding="utf-8") as fh:
            return fh.read().splitlines(), r.stdout + r.stderr, r.returncode


def opened(mode, nets, rules="", refuse=""):
    return run(f"fw_open 8443 {mode} '{nets}'\necho \"NOTE $FW_NOTE\"\n", rules, refuse)


def allow(net):
    return f"allow from {net} to any port 8443 proto tcp comment Looking Glass HTTPS"


print("Every reading of ufw's rules is in English")
ok("install.sh and uninstall.sh read them with LANGUAGE=C and LC_ALL=C only", len(re.findall(r"ufw status 2>", inst + unin)) == 2
   and len(re.findall(r"LANGUAGE=C LC_ALL=C sudo ufw status 2>", inst + unin)) == 2 and 'fw_status | grep "^Status: active"' in inst)
for language in ("de", "de:en", ""):
    asked, out, rc = run("fw_status\nfw_sources 8443\n", rule("8443/tcp", "Anywhere"), language=language)
    ok(f"LANGUAGE='{language}' on a German server: the answer is read in English, its rules too", rc == 0 and "Status: active" in out
       and out.rstrip().endswith("\nAnywhere"), (rc, out))
asked, out, rc = run("LC_ALL=C sudo ufw status\n")
ok("…and the stand-in is no pushover: with LC_ALL=C alone it answers in German", rc == 0 and "Aktiv" in out, (rc, out))

print("A public site")
asked, out, rc = opened("public", "")
ok("one rule, from anywhere, as before", rc == 0 and asked == ["allow 8443/tcp comment Looking Glass HTTPS"], (rc, asked, out))

print("A private installation")
asked, out, rc = opened("private", "10.20.0.5/24, 192.168.1.40,fd00:1::/32")
ok("one rule per network, written as ufw writes it (no host bits, one address without /32); none from anywhere",
   rc == 0 and asked == [allow("10.20.0.0/24"), allow("192.168.1.40"), allow("fd00:1::/32")], (rc, asked, out))
ok("…and the closing words name the networks and say to change the rules with VIEWER_NETWORKS",
   "only from: 10.20.0.0/24 192.168.1.40 fd00:1::/32" in out and "When you change VIEWER_NETWORKS" in out, out)
sec = read("security.py")
m = re.search(r"^INTERNAL_RANGES = \((.*)\)$", sec, re.M)
ranges = re.findall(r'"([^"]+)"', m.group(1)) if m else []
asked, out, rc = opened("private", "internal")
ok("'internal' is exactly security.py's INTERNAL_RANGES", rc == 0 and len(ranges) == 4 and asked == [allow(n) for n in ranges],
   (rc, asked, ranges))
asked, out, rc = opened("private", "0.0.0.0/0, ::/0, not-an-address, 127.0.0.1")
ok("every address in the world, a wrong word and this computer give no rule; it says the firewall was left as it is",
   rc == 0 and asked == [] and "left as it is" in out, (rc, asked, out))

print("A re-run")
old = (rule("22/tcp", "10.0.0.0/24", "", "LIMIT") + rule("8443/tcp", "Anywhere") + rule("8443/tcp", "10.9.0.0/16")
       + rule("8443/tcp", "10.20.0.0/24") + rule("8443/tcp", "172.20.0.9", "# mine") + rule("443/tcp", "Anywhere")
       + rule("8443/tcp (v6)", "Anywhere (v6)"))
asked, out, rc = opened("private", "10.20.0.0/24", old)
ok("our older rules that let in more go (from anywhere, a network no longer allowed), after the new one is there",
   rc == 0 and asked[0] == allow("10.20.0.0/24") and sorted(asked[1:]) == ["delete allow 8443/tcp",
                                                                      "delete allow from 10.9.0.0/16 to any port 8443 proto tcp"], (rc, asked, out))
ok("…never another port's rule, nor one without our comment", not any("172.20.0.9" in a or " 443" in a or "22/tcp" in a for a in asked), asked)

asked, out, rc = opened("private", "not-an-address", old)
ok("no network can be read: none of our older rules goes, and it says so", rc == 0 and asked == [] and "left as it is" in out, (rc, asked, out))

print("platform/.env kept on a re-install")


def kept(env_text, answers=("private", "10.1.0.0/16"), rules=old):
    """fw_access and fw_set with this platform/.env kept (None: there is none) and these answers."""
    with tempfile.TemporaryDirectory(prefix="lg-test-fwenv-") as t:
        os.makedirs(os.path.join(t, ".venv", "bin"))
        py = os.path.join(t, ".venv", "bin", "python")
        with open(py, "w", encoding="utf-8") as fh:
            fh.write(f"#!/bin/sh\nexec '{sys.executable}' \"$@\"\n")
        os.chmod(py, 0o755)
        if env_text is not None:
            with open(os.path.join(t, ".env"), "w", encoding="utf-8") as fh:
                fh.write(env_text)
        return run(f"PF_DIR='{t}'; KEEP_PF_ENV=yes; ACCESS_MODE={answers[0]}; VIEWER_NETWORKS='{answers[1]}'\nfw_access\nfw_set 8443\n"
                   'echo "NOTE $FW_NOTE"\n', rules)


asked, out, rc = kept("ACCESS_MODE=private\nVIEWER_NETWORKS=10.20.0.0/24, 10.9.0.0/16   # the office\n")
ok("its networks are the rules, a comment behind them is none; the answers are not used", rc == 0 and asked == [
    allow("10.20.0.0/24"), allow("10.9.0.0/16"), "delete allow 8443/tcp"], (rc, asked, out))
ok("…the closing words name those networks and say platform/.env was kept",
   "platform/.env was kept" in out and "only from: 10.20.0.0/24 10.9.0.0/16" in out and "10.1.0.0" not in out, out)
asked, out, rc = kept("VIEWER_NETWORKS=any\n")
ok("it is public while the answers are private: open from anywhere, and said", rc == 0
   and asked == ["allow 8443/tcp comment Looking Glass HTTPS"] and "open from anywhere" in out, (rc, asked, out))
asked, out, rc = kept(None, rules=rule("443/tcp", "Anywhere"))
ok("it cannot be read and there is no rule of ours for the port yet: it says the port was not opened, not that it was left",
   rc == 0 and asked == [] and "port 8443 was not opened" in out and "left as it is" not in out, (rc, asked, out))
asked, out, rc = run("ACCESS_MODE=local; VIEWER_NETWORKS=\nfw_access\nfw_set 8443\necho \"NOTE $FW_NOTE\"\n", old)
ok("local by the answers: no rule either, and nothing is said of a kept file", rc == 0 and asked == [] and "left as it is" in out
   and "was kept" not in out, (rc, asked, out))
for label, text, want in (("it is not there", None, "could not be read"), ("it says local", "ACCESS_MODE=local\n", "only this computer"),
                          ("it sets neither (local, as the platform reads it)", "LG_PORT=5000\n", "only this computer"),
                          ("its networks are no networks", "ACCESS_MODE=private\nVIEWER_NETWORKS=office\n", "no allowed network could be read")):
    asked, out, rc = kept(text)
    ok(f"{label}: no rule added, narrowed or removed, and it says why", rc == 0 and asked == [] and "left as it is" in out and want in out,
       (rc, asked, out))

print("The port was changed")
asked, out, rc = run("ACCESS_MODE=public; VIEWER_NETWORKS=\nfw_access\nfw_set 8443\necho \"NOTE $FW_NOTE\"\n",
                     rule("8443/tcp", "Anywhere") + rule("443/tcp", "Anywhere") + rule("443/tcp (v6)", "Anywhere (v6)") + rule("5088/tcp", "Anywhere", "# mine"))
ok("our rule for the earlier port is named with the way to remove it, once, and never removed; others are not named", rc == 0
   and asked == ["allow 8443/tcp comment Looking Glass HTTPS"] and "another port (443)" in out and "sudo ufw delete NUMBER" in out, (rc, asked, out))
asked, out, rc = run("ACCESS_MODE=public; VIEWER_NETWORKS=\nfw_access\nfw_set 8443\necho \"NOTE $FW_NOTE.\"\n", rule("8443/tcp", "Anywhere"))
ok("no other port: nothing is said", rc == 0 and "NOTE ." in out, (rc, out))

print("A rule ufw refuses")
asked, out, rc = opened("private", "10.20.0.0/24, fd00:1::/32", refuse="from fd00")
ok("an IPv6 one (IPv6 off in ufw): the installation goes on and the closing words name it", rc == 0 and "Not done: fd00:1::/32" in out,
   (rc, out))
asked, out, rc = opened("private", "10.20.0.0/24", refuse="from 10.20")
ok("an IPv4 one: the installation stops", rc == 1 and "STOPPED" in out, (rc, out))

print("uninstall.sh")
b = re.search(r'(?ms)^if \[\[ -n "\$UFW_PORT" \]\] && command -v ufw.*?^fi$', unin)
ok("its firewall step is found", bool(b))
step = "ufw() { :; }\nUFW_PORT=8443; DRY=0\n" + (b.group(0) if b else "false") + "\n"
asked, out, rc = run(step, old)
ok("every rule with our comment for that port goes, one by one, and no other",
   rc == 0 and sorted(asked) == ["delete allow 8443/tcp", "delete allow from 10.20.0.0/24 to any port 8443 proto tcp",
                                 "delete allow from 10.9.0.0/16 to any port 8443 proto tcp"], (rc, asked, out))
ok("…and only then it says they are removed", "rules for port 8443/tcp" in out and "removed" in out and "NOT removed" not in out, out)
asked, out, rc = run(step, old, refuse="from 10.9")
ok("ufw refuses one: it does not say removed, and names the command that is left, that one only", rc == 0 and len(asked) == 3
   and "NOT removed" in out and "sudo ufw delete allow from 10.9.0.0/16 to any port 8443 proto tcp" in out
   and "sudo ufw delete allow 8443/tcp" not in out, (rc, asked, out))
asked, out, rc = run("sudo() { return 1; }\n" + step, old)
ok("ufw's rules cannot be read: it says one may be left", rc == 0 and asked == [] and "could not be read" in out and "removed" not in out,
   (rc, asked, out))
asked, out, rc = run('sudo() { echo "Status: inactive"; }\n' + step, old)
ok("ufw is off (it lists no rules then): it says one may be left", rc == 0 and asked == [] and "may be left" in out
   and "removed" not in out, (rc, asked, out))
asked, out, rc = run(step, rule("8443/tcp", "Anywhere", "# mine"))
ok("no rule of ours: nothing asked, and it says so", rc == 0 and asked == [] and "no \"Looking Glass HTTPS\" rule" in out, (rc, asked, out))

ok("INSTALLATION.md says an update leaves an older rule from anywhere, with the two commands", re.search(
    r"no update changes the rules\..*?from anywhere.*?sudo ufw allow from \S+ to any port 443 proto tcp comment \"Looking Glass HTTPS\"\n"
    r"\s+sudo ufw delete allow 443/tcp", read("tools/release_root/docs/INSTALLATION.md"), re.S) is not None)
# "internal" is no address ufw takes: a rule added for none of the four, then the older one deleted, shuts everyone out
step_text = " ".join((re.search(r"no update changes the rules\..*?```bash", read("tools/release_root/docs/INSTALLATION.md"), re.S) or [""])[0].split())
four = re.search(r"^INTERNAL_RANGES = \(([^)]*)\)", sec, re.M)
four = ", ".join(re.findall(r"[0-9a-f.:]+/[0-9]+", four[1])) if four else ""
ok("...with the networks that `internal` stands for, as security.py has them, and `sudo ufw status` before the older rule is deleted",
   four != "" and f"`internal` is four: {four};" in step_text
   and "Only when `sudo ufw status` lists them, the second line once" in step_text, step_text)
ok("INSTALLATION.md says the rule is limited to the allowed networks",
   "only from the networks in `VIEWER_NETWORKS`" in read("tools/release_root/docs/INSTALLATION.md"))
print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
