#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/service_unit.py --as-user: what can be checked without root (tests/check_service_unit_as_user_root.py
checks the rest as root on the maintainer's test machine).
1. Not root: --as-user is refused (exit 2); the refusal for root without it says no "on live".
2. as_user_refusal(): a missing name, root, an unknown user and a user who does not own the project are refused; the
   folder's owner is accepted.
3. as_root_refusal(): only the sudo path's steps (install -m 644 <deploy/x.service> <systemd folder>, daemon-reload,
   restart, ca-copy, the audit key move) pass; anything else (another source or target, another service's unit for
   install or restart, other commands, a shell) does not.
4. drop_to(): initgroups, then setgid, then setuid, and a setuid(0) that must fail; in the child only (root_as_user).
5. The neutral sentence: unit_check.NOT_ACTIVE and service_unit.py say "not active on this server", never "on live".
Run: .venv/bin/python tests/check_service_unit_as_user.py"""
import inspect
import os
import pwd
import re
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


try:
    import service_unit as SU
    su_path = os.path.join(PLAT, "deploy", "service_unit.py")
    print("1. Not root")
    if os.geteuid() == 0:
        ok("this part runs as an ordinary user (root: tests/check_service_unit_as_user_root.py)", False)
    else:
        r = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", su_path,
                            "check", "--as-user", "nobody"], capture_output=True, text=True, timeout=60)
        ok("--as-user as an ordinary user: refused, exit 2", r.returncode == 2 and "root only" in r.stdout, (r.returncode, r.stdout))
    src = open(su_path, encoding="utf-8").read()
    ok("the refusal for root without --as-user names no 'on live'", "on live" not in src
       and "not active on this server" in src)

    print("\n2. as_user_refusal()")
    me = pwd.getpwuid(os.getuid()).pw_name
    other = next((p.pw_name for p in pwd.getpwall() if p.pw_uid not in (0, os.getuid())), "")
    with tempfile.TemporaryDirectory() as d:
        saved = SU.PROJECT
        SU.PROJECT = d
        try:
            ok("no name: refused", SU.as_user_refusal(["check", "--as-user"]) != "")
            ok("root named: refused", "root" in SU.as_user_refusal(["check", "--as-user", "root"]))
            ok("an unknown user: refused", SU.as_user_refusal(["check", "--as-user", "no-such-user-lg"]) != "")
            ok("a user who does not own the project: refused", other and "does not own" in SU.as_user_refusal(
                ["check", "--as-user", other]), other)
            ok("the project's owner: accepted", SU.as_user_refusal(["check", "--as-user", me]) == "",
               SU.as_user_refusal(["check", "--as-user", me]))
        finally:
            SU.PROJECT = saved

    print("\n3. as_root_refusal(): only the sudo path's steps")
    unit_src = os.path.join(SU.HERE, "lg-x.service")
    py = sys.executable
    good = [["install", "-m", "644", unit_src, os.path.join(SU.SYSTEMD_DIR, "lg-x.service")],
            ["systemctl", "daemon-reload"], ["systemctl", "restart", "lg-x.service", "lg-x-unusual.timer"],
            ["systemctl", "restart", "lg-x"],
            [py, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", os.path.abspath(SU.__file__),
             "ca-copy", "/etc/ssl/x.pem"],
            [py, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
             os.path.join(SU.PROJECT, "audit_key_place.py"), "move", "/x/data", "csirt"]]
    bad = [["install", "-m", "755", unit_src, os.path.join(SU.SYSTEMD_DIR, "lg-x.service")],
           ["install", "-m", "644", "/etc/shadow", os.path.join(SU.SYSTEMD_DIR, "lg-x.service")],
           ["install", "-m", "644", unit_src, "/usr/local/bin/lg-x.service"],
           ["install", "-m", "644", unit_src, os.path.join(SU.SYSTEMD_DIR, "x.sh")],
           ["systemctl", "enable", "lg-x.service"], ["systemctl", "restart", "x; rm -rf /"],
           ["install", "-m", "644", unit_src, os.path.join(SU.SYSTEMD_DIR, "sshd.service")],      # another service's unit
           ["install", "-m", "644", unit_src, os.path.join(SU.SYSTEMD_DIR, "lg-xx.service")],
           ["systemctl", "restart", "sshd.service"], ["systemctl", "restart", "lg-x.service", "sshd"],
           ["systemctl", "restart", "lg-x.service", "lg-x.service"], ["systemctl", "restart", "lg-x-update.socket"],
           ["/bin/sh", "-c", "id"], ["chown", "root", "/x"], ["rm", "-rf", "/"],
           [py, "-I", "-X", "pycache_prefix=/x", "/tmp/evil.py", "ca-copy", "/x"],
           [py, "-c", "print(1)"], "install", [], None]
    ok("each of the sudo path's steps passes", all(SU.as_root_refusal(s, name="lg-x") == "" for s in good),
       [(s, SU.as_root_refusal(s, name="lg-x")) for s in good if SU.as_root_refusal(s, name="lg-x")])
    ok("anything else is refused", all(SU.as_root_refusal(s, name="lg-x") for s in bad),
       [s for s in bad if not SU.as_root_refusal(s, name="lg-x")])

    print("\n4. The drop, one way, in the child")
    d_src = inspect.getsource(SU.drop_to)
    i, g, u, z = (d_src.find(x) for x in ("os.initgroups(", "os.setgid(", "os.setuid(pw.pw_uid)", "os.setuid(0)"))
    ok("initgroups, then setgid, then setuid; then a setuid(0) that must fail (else the child stops)",
       0 < i < g < u < z and "os._exit(71)" in d_src, (i, g, u, z))
    r_src = inspect.getsource(SU.root_as_user)
    ok("the command runs in a forked child after drop_to(); the parent only answers the steps (as_root_refusal)",
       r_src.find("os.fork()") < r_src.find("drop_to(name)") < r_src.find("main(rest)")
       and re.search(r"as_root_refusal\(step(, name=svc)?\)", r_src) and "sys.dont_write_bytecode = True" in r_src)
    # suitefix 2026-12-10: hostpat_a/b hold enable --now to the service name (as_root_refusal(step, name=svc)); the
    # parent must pass the name it read, so a child can never enable another installation's units
    ok("...the parent holds enable --now to the service name it read (--name, else LG_SERVICE) before the fork",
       "as_root_refusal(step, name=svc)" in r_src and r_src.find("svc = ") < r_src.find("os.fork()"))
    ok("as root without --as-user, or with a refused name: exit 2 before anything (main)",
       "return root_as_user(argv)" in src and 'print(f"Refused: {why}.")' in src)

    print("\n5. The neutral sentence")
    import unit_check
    ok("unit_check.NOT_ACTIVE says 'not active on this server', never 'on live'",
       "not active on this server" in unit_check.NOT_ACTIVE and "on live" not in unit_check.NOT_ACTIVE, unit_check.NOT_ACTIVE)
except Exception as e:                                    # noqa: BLE001  (a crash is a failure, never a skip)
    import traceback
    traceback.print_exc()
    ok(f"the check ran to its end ({type(e).__name__}: {e})", False)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
