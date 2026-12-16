#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/make_tls_cert.sh never runs as root (2026-12-16): as root it stops at once (exit 2, naming the user to run it
as), before data/tls is made, openssl run or anything chowned; as the folder's user it makes the certificate with no
chown at all; and no line of the script runs chown (root following a link planted in the service-writable data/ would
reach any file). On a made-up platform folder in a temporary folder; root is stood in for by an `id` that says 0,
and chown, sudo and systemctl by stand-ins that only record. /etc/caddy/ is pointed into the temporary folder.
Run: .venv/bin/python -B tests/check_tls_cert_root.py"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
SRC = os.path.join(PLAT, "deploy", "make_tls_cert.sh")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def stub(d, name, body):
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(p, 0o755)


W = tempfile.mkdtemp(prefix="lg-tls-root-")
try:
    proj = os.path.join(W, "platform")
    os.makedirs(os.path.join(proj, "deploy"))
    os.makedirs(os.path.join(proj, "data"), mode=0o700)
    text = open(SRC, encoding="utf-8").read().replace("/etc/caddy/", W + "/etc/caddy/")
    with open(os.path.join(proj, "deploy", "make_tls_cert.sh"), "w") as fh:
        fh.write(text)
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\nLG_SERVICE=lg-tls-check\n")
    rec = os.path.join(W, "calls")
    fake = os.path.join(W, "fakebin")
    os.makedirs(fake)
    stub(fake, "chown", f'echo "chown $*" >> {rec}')
    stub(fake, "sudo", f'echo "sudo $*" >> {rec}; exit 1')
    stub(fake, "systemctl", f'echo "systemctl $*" >> {rec}; exit 3')
    real_openssl = shutil.which("openssl") or "/usr/bin/openssl"
    stub(fake, "openssl", f'echo "openssl $1" >> {rec}; exec {real_openssl} "$@"')
    rootbin = os.path.join(W, "rootbin")
    os.makedirs(rootbin)
    stub(rootbin, "id", 'if [ "${1:-}" = -u ]; then echo 0; else exec /usr/bin/id "$@"; fi')
    env = dict(os.environ, HOME=os.path.join(W, "home"))
    me = subprocess.run(["id", "-un"], capture_output=True, text=True).stdout.strip()

    def calls():
        return open(rec).read().splitlines() if os.path.exists(rec) else []

    def run(as_root):
        if os.path.exists(rec):
            os.remove(rec)
        path = (rootbin + os.pathsep if as_root else "") + fake + os.pathsep + env.get("PATH", "")
        return subprocess.run(["bash", os.path.join(proj, "deploy", "make_tls_cert.sh")], capture_output=True, text=True,
                              timeout=180, env=dict(env, PATH=path), cwd=proj, stdin=subprocess.DEVNULL)

    print("1. As root: refused before anything")
    r = run(True)
    ok("as root (id -u says 0): exit 2, 'Refused as root'", r.returncode == 2 and "Refused as root" in r.stderr,
       (r.returncode, r.stdout[-200:], r.stderr[-300:]))
    ok("...naming the user to run it as (the folder's owner)", f"sudo -u {me} " in r.stderr, r.stderr[-300:])
    ok("...no data/tls made, no openssl, no chown, no sudo, no systemctl",
       not os.path.exists(os.path.join(proj, "data", "tls")) and calls() == [], calls())

    print("2. As the folder's user: made, no chown")
    r = run(False)
    tls = os.path.join(proj, "data", "tls")
    ok("as the user: exit 0, cert.pem and key.pem made", r.returncode == 0 and os.path.isfile(os.path.join(tls, "cert.pem"))
       and os.path.isfile(os.path.join(tls, "key.pem")), (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    ok("...key.pem 600, data/tls 700", os.path.isfile(os.path.join(tls, "key.pem"))
       and oct(os.stat(os.path.join(tls, "key.pem")).st_mode & 0o777) == "0o600"
       and oct(os.stat(tls).st_mode & 0o777) == "0o700")
    ok("...no chown and no sudo called", not [c for c in calls() if c.startswith(("chown", "sudo"))], calls())

    print("3. The script's text")
    lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("#")]
    runs = [ln for ln in lines if re.search(r"\bchown\b", ln) and not re.match(r'\s*echo\b', ln)]
    ok("no line of make_tls_cert.sh runs chown (a message that names it is no run)", not runs, runs)
    i_root = next((i for i, ln in enumerate(lines) if '"$(id -u)" = "0"' in ln), None)
    i_first = next((i for i, ln in enumerate(lines) if re.search(r"\b(mkdir|rm|openssl|mv|chmod)\b", ln)), None)
    ok("the root refusal comes before the first mkdir, rm, openssl, mv or chmod", i_root is not None and i_first is not None
       and i_root < i_first and "exit 2" in "\n".join(lines[i_root:i_root + 4]), (i_root, i_first))
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
