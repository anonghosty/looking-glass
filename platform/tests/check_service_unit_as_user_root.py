#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/service_unit.py --as-user, as ROOT on the maintainer's test machine (LG_PROBE_USER=csirt; not root: FAIL).
A throwaway copy of the platform in that user's home, owned by the user:
1. root without --as-user: refused, exit 2, the neutral sentence (no "on live"), nothing written;
2. root with --as-user root, an unknown user or a user who does not own the copy: refused, exit 2, nothing written;
3. root with --as-user <the owner>: render and render-unit write their files; afterwards nothing under the copy belongs
   to root (the venv, data/, deploy/ included);
4. the child cannot get root back: drop_to() in a forked child, then setuid(0) fails.
Run (as root): LG_PROBE_USER=csirt .venv/bin/python tests/check_service_unit_as_user_root.py"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
import _system_units as SYS  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:800]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)} of {checks} --as-user root checks passed" + (f"; FAILED: {fails}" if fails else ""))
    SYS.record_result(os.path.basename(__file__), not fails)
    sys.exit(1 if fails else 0)


if os.geteuid() != 0:
    ok("run as root (on the maintainer's test machine: LG_PROBE_USER=csirt, as root)", False, "not root")
    done()
try:
    inst = SYS.Install("asuser")
except (ValueError, KeyError) as e:
    ok("an ordinary user to run as (LG_PROBE_USER)", False, e)
    done()
try:
    inst.copy(database=False, venv=True)
    inst.own()
    py = os.path.join(inst.plat, ".venv", "bin", "python")
    su = os.path.join(inst.plat, "deploy", "service_unit.py")
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": "/root"}

    def su_run(*args):
        return SYS.run([py, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", su] + list(args), 120,
                       env=env, cwd=inst.plat)
    out1 = os.path.join(inst.plat, "deploy", "probe-web.service")
    rc, so, se = su_run("render", "--user", inst.user, "--project", inst.plat, "--bind", "127.0.0.1:5999", "--out", out1)
    ok("1. root without --as-user: refused, exit 2, the neutral sentence, nothing written",
       rc == 2 and "installation's user" in so and "on live" not in so and not os.path.exists(out1), (rc, so, se))
    for label, name in (("root", "root"), ("an unknown user", "no-such-user-lg"), ("a user who does not own it", "nobody")):
        rc, so, se = su_run("render", "--user", inst.user, "--project", inst.plat, "--bind", "127.0.0.1:5999",
                            "--out", out1, "--as-user", name)
        ok(f"2. root with --as-user {label}: refused, exit 2, nothing written", rc == 2 and not os.path.exists(out1),
           (rc, so, se))
    rc, so, se = su_run("render", "--user", inst.user, "--project", inst.plat, "--bind", "127.0.0.1:5999",
                        "--out", out1, "--as-user", inst.user)
    ok("3. root with --as-user <the owner>: render writes its file (exit 0), as that user",
       rc == 0 and os.path.exists(out1) and os.stat(out1).st_uid == inst.uid, (rc, so, se))
    out2 = os.path.join(inst.plat, "deploy", "probe-upd.service")
    rc, so, se = su_run("render-unit", "--kind", "update", "--part", "service", "--user", inst.user, "--project",
                        inst.plat, "--root", inst.top, "--name", "probe-upd", "--out", out2, "--as-user", inst.user)
    ok("...render-unit too (exit 0, the user's file)", rc == 0 and os.path.exists(out2) and os.stat(out2).st_uid == inst.uid,
       (rc, so, se))
    ok("...and NOTHING under the copy belongs to root (the venv, data/, deploy/ included)", not inst.root_owned(),
       inst.root_owned()[:10])
    code = ("import os, sys; sys.path.insert(0, sys.argv[1]); import service_unit as SU\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    SU.drop_to(sys.argv[2])\n"
            "    try:\n        os.setuid(0); os._exit(9)\n"
            "    except PermissionError:\n        os._exit(0 if os.geteuid() and os.getuid() else 8)\n"
            "_, st = os.waitpid(pid, 0); print(os.waitstatus_to_exitcode(st))\n")
    r = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache", "-c", code,
                        os.path.join(inst.plat, "deploy"), inst.user], capture_output=True, text=True, timeout=60)
    ok("4. the child after drop_to() cannot get root back (setuid(0) fails)", r.stdout.strip() == "0", (r.stdout, r.stderr))
except Exception as e:                    # noqa: BLE001  (any exception is a FAIL line, with why)
    ok(f"the probe ran to its end ({type(e).__name__}: {e})", False)
finally:
    inst.clean()
    ok("the throwaway copy is removed", inst.left() == [], inst.left())
done()
