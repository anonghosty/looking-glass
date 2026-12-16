#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The report feed's signature check runs inside the web service's sandbox: the rendered web unit's rules
(deploy/service_unit.py, the same properties as tests/check_unit_sandbox_probe.py) are given to a transient unit
(systemd-run --wait --pipe), and inside it report_map.verify_feed checks a feed signed with a throwaway key made here
(ssh-keygen in the temporary folder; FEED_SIGNERS replaced in that process only): a good signature is accepted, a
changed byte and a wrong namespace are refused, and the check's temporary folder is gone afterwards. Every program
started here has a hard timeout and its own process group.
A REAL system transient unit (systemd-run of the system manager, the unit as an ordinary user, LG_PROBE_USER, its
copy in that user's home): run as root on a maintainer's test machine (the release run's test machine,
as root). Not root, or no system manager: FAIL (never a skip). Run on the test machine: LG_PROBE_USER=csirt .venv/bin/python
tests/check_feed_verify_sandbox.py (as root)"""
import json
import os
import shutil
import signal
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
import service_unit as SU  # noqa: E402

NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


def done():
    print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
    SYS.record_result(os.path.basename(__file__), not fails)    # the gate: tests/check_unit_probe_gate.py
    sys.exit(1 if fails else 0)


def run(args, timeout=120):
    p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(p.pid, signal.SIGKILL)
        p.communicate()
        return 124, "", "timed out"
    return p.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


SKIP_KEYS = {"User", "ExecStart", "ExecStartPre", "ExecCondition", "Type", "Restart", "RestartSec", "TimeoutStartSec",
             "StateDirectory", "StateDirectoryMode"}
sys.path.insert(0, HERE)
import _system_units as SYS  # noqa: E402

MODE = "system"


def run_in(unit_text, argv, timeout=120):
    props = []
    for k, vals in SU.directives(unit_text).items():
        if k not in SKIP_KEYS:
            for v in vals:
                props += ["-p", f"{k}={v}"]
    props += ["-p", f"User={ME}"]
    return run(["systemd-run", "--wait", "--pipe", "--quiet", "--collect"] + props + list(argv), timeout)


INSIDE = r'''
import json, os, sys, tempfile
plat = sys.argv[1]
sys.path.insert(0, plat)
import report_map as rm
rm.FEED_SIGNERS = ((sys.argv[2], sys.argv[3]),)
d = os.path.join(plat, "data")
body = open(os.path.join(d, "f.json"), "rb").read()
out = {}
for name, b, s in (("good", body, "f.json.sig"), ("changed", body.replace(b"Example", b"Exampl3", 1), "f.json.sig"),
                   ("namespace", body, "f.json.gitsig")):
    try:
        out[name] = "accepted " + rm.verify_feed(b, open(os.path.join(d, s), "rb").read(), avoid=(d,))
    except rm.FeedRefused as e:
        out[name] = "refused " + str(e)
    except Exception as e:
        out[name] = "error " + repr(e)
out["left"] = [n for n in os.listdir(tempfile.gettempdir()) if n.startswith("lg-feed-check-")]
out["data"] = sorted(os.listdir(d))
print(json.dumps(out))
'''

# what the copy for the probe account leaves out: never the installation's secrets, which the copy hands to that
# account (review 2026-12-15, B21-1): .env and every copy of it (an editor's swap file, a .env.bak), env_backups/,
# keys and certificates, and the folders lg_pack.sh refuses: the one list in tests/_secret_names.py
from _secret_names import ignore, secret_name  # noqa: E402

IGNORE = ignore(".venv", ".venvs", "__pycache__", "data", "backups", "tests", "static", "templates")

_planted = [".env", "..env.swp", ".env.bak", "env_backups", "feed.key", "tls.pem", "keys", "secrets", "FEED.KEY",
            "id_ed25519", "store.p12", ".netrc", "credentials.json", "feed_signing_ed25519"]
_code = ["app.py", "report_map.py", "deploy", "pipeline_secrets.py", "counting_keys.py"]
_left_out = set(IGNORE(PLAT, _planted + _code))
ok("the copy for the probe account leaves out .env, its copies, env_backups/ and keys (and keeps the code)",
   set(_planted) <= _left_out and not (_left_out & set(_code)) and all(map(secret_name, _planted))
   and not any(map(secret_name, _code)), sorted(_left_out))

good_sys, why = SYS.need_system()
ok("root with a running system manager (a real system unit can run here)", good_sys, why)
if not good_sys:
    done()
try:
    _u = SYS.probe_user()
except (ValueError, KeyError) as e:
    ok("an ordinary user to run the unit as (LG_PROBE_USER)", False, e)
    done()
ME, _uid, _gid, _home = _u
W = os.path.join(_home, f"lg-feed-sandbox-{os.urandom(4).hex()}")
os.makedirs(W, mode=0o750)
try:
    plat = os.path.join(W, "lg", "platform")
    shutil.copytree(PLAT, plat, symlinks=True, ignore=IGNORE)
    secrets_in = [os.path.relpath(os.path.join(dp, x), plat) for dp, dn, fn in os.walk(plat) for x in dn + fn
                  if secret_name(x)]
    ok("…and the copy holds no .env, no copy of it, no env_backups/ and no key", secrets_in == [], secrets_in)
    os.makedirs(os.path.join(W, "lg", "database"))
    d = os.path.join(plat, "data")
    os.makedirs(d)
    key = os.path.join(W, "throwaway_key")
    rc, _, err = run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", key])
    ok("(a throwaway key made)", rc == 0, err)
    line = " ".join(open(key + ".pub").read().split()[:2])
    fp = run(["/usr/bin/ssh-keygen", "-l", "-f", key + ".pub"])[1].split()[1]
    f = os.path.join(d, "f.json")
    open(f, "wb").write(json.dumps({"format": 1, "serial": 2, "note": "Example"}).encode())
    run(["/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-n", "lg-report-feed", "-f", key, f])
    shutil.copy(f, os.path.join(W, "g.json"))
    run(["/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-n", "git", "-f", key, os.path.join(W, "g.json")])
    shutil.copy(os.path.join(W, "g.json.sig"), f + ".gitsig")
    for dp, dn, fn in os.walk(W):                    # the user's, as an installation's folder is
        for n in [dp] + [os.path.join(dp, x) for x in dn + fn]:
            os.lchown(n, _uid, _gid)
    unit = SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), ME, plat, "127.0.0.1:9")
    rc, out, err = run_in(unit, ["/bin/sh", "-c", f"echo x > {plat}/app.py.probe 2>/dev/null && echo WROTE || echo REFUSED"])
    applies = "REFUSED" in out
    ok(f"a transient unit ({MODE} manager) with the web service's rules cannot write the code (the sandbox applies here)",
       applies, (rc, out[-200:], err[-300:]))
    if applies:
        rc, out, err = run_in(unit, ["/usr/bin/python3", "-I", "-c", INSIDE, plat, line, fp])
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            res = {}
        ok("inside the web unit's sandbox: the check ran", bool(res), (rc, out[-300:], err[-400:]))
        ok("…a good signature is accepted (ssh-keygen -Y verify works in the sandbox)",
           str(res.get("good", "")).startswith("accepted " + fp), res.get("good"))
        ok("…one byte changed: refused", str(res.get("changed", "")).startswith("refused"), res.get("changed"))
        ok("…another namespace: refused", str(res.get("namespace", "")).startswith("refused"), res.get("namespace"))
        ok("…its temporary folder is gone, and nothing was written into data/", res.get("left") == []
           and res.get("data") == ["f.json", "f.json.gitsig", "f.json.sig"], res)
except Exception as _e:                    # noqa: BLE001  (any exception in the probe is a FAIL line, with why)
    ok(f"the probe ran to its end ({type(_e).__name__}: {_e})", False)
finally:
    shutil.rmtree(W, ignore_errors=True)
    ok("the throwaway copy is removed", not os.path.lexists(W), W)
done()
