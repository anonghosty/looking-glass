#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The audit signing key outside data/ (audit_key_place.py, audit_checkpoint.py, deploy/service_unit.py).

1. Before the move: the key is made in data/audit_signing/ as before, checkpoints are signed with it, and the bell
   says each day "audit signing key still in data/: run deploy/service_unit.py install --all".
2. The move (the install step, here into a temporary folder in place of /etc/looking-glass-audit): the SAME key (the
   same fingerprint), the private key gone from data/, the public key kept there; the folder 0750 and its meta names
   this data folder. The service user cannot write the key: as root it is root's (0640); here, run as the user, the
   check makes the folder read-only as the sandbox does and proves a write is refused.
3. After the move: checkpoints are signed with the moved key, no new key is made, and the verifier passes the chain
   with checkpoints signed before AND after the move, all with the one key recorded in the chain.
4. A private key in data/ again after the move: not used, and the bell says so. No bell when moved and clean.
5. Another data folder (a copy, a check's folder) never uses the moved key.
6. deploy/service_unit.py: install and install --all carry the move in their one sudo step when the key is in data/,
   and nothing once it is moved; the move refuses a link in place of the key.
Needs ssh-keygen (openssh-client): without it, FAIL. Nothing outside a temporary folder is touched.
Run: .venv/bin/python tests/check_audit_key_place.py"""
import grp
import json
import os
import pwd
import stat
import sys
import tempfile
import time

tmp = tempfile.mkdtemp(prefix="lg-audit-key-")
SYS = os.path.join(tmp, "etc-looking-glass-audit")
os.environ["LG_AUDIT_KEY_DIR"] = SYS
os.environ.pop("AUDIT_CHECKPOINT_COPY_DIR", None)
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "deploy"))
import audit_chain  # noqa: E402
import audit_checkpoint as ac  # noqa: E402
import audit_verifier  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info != "" and not cond else ""), flush=True)


try:
    import audit_key_place as AK
except ImportError as e:
    AK = None
    ok("audit_key_place.py exists", False, e)
ok("ssh-keygen is there (needed to sign)", bool(ac.ssh_keygen()))
if AK is None or not ac.ssh_keygen():
    print(f"\n{checks - len(fails)} of {checks} audit key checks passed; FAILED: {fails}")
    sys.exit(1)


class Audit:
    def __init__(self, d):
        self.chain = audit_chain.Chain(os.path.join(d, "audit.log"))

    def add(self, event, user="", target="", detail="", ip=None, ua=None):
        self.chain.append({"t": round(time.time(), 3), "event": event, "user": user, "target": target,
                           "detail": str(detail)[:300], "ip": "", "location": "", "ua": ""})


base = os.path.join(tmp, "platform")
data = os.path.join(base, "data")
os.makedirs(data)
audit = Audit(data)
for i in range(5):
    audit.add("login_ok", user=f"lg-test-{i}", detail="signed in")
signer = ac.Signer(data)

print("== 1. before the move")
line, fp = signer.ensure_key(audit)
ok("the key is made in data/audit_signing/", line and os.path.exists(os.path.join(data, "audit_signing", "signing_key")), signer.key)
ok("…state: data", AK.state(data) == "data", AK.state(data))
ck1 = signer.make(audit)
ok("a checkpoint signed with it", ck1 and ck1["signed"] and ck1["key"] == fp, ck1)
now = time.time()
b = AK.bell(base, now)
ok("the bell: 'audit signing key still in data/: run deploy/service_unit.py install --all'",
   len(b) == 1 and "audit signing key still in data/: run deploy/service_unit.py install --all" in b[0]["text"]
   and b[0]["problem"] and b[0].get("perms") == ("settings",), b)
b2 = AK.bell(base, now + 86400)
ok("…every day: the next day is a new alert (a cleared one comes back)", b2 and b2[0]["key"] != b[0]["key"], (b, b2))
import system_alerts  # noqa: E402
try:
    cur = system_alerts.Alerts(base).current(now)
except Exception as e:                                # noqa: BLE001
    cur = f"ERROR {e}"
ok("…and it is in the administrators' bell list (system_alerts)", isinstance(cur, list) and any(
    str(a.get("key", "")).startswith("audit-key-in-data:") for a in cur), cur if not isinstance(cur, list) else [a.get("key") for a in cur])

print("== 6a. the install step carries the move")
import service_unit  # noqa: E402
me = pwd.getpwuid(os.getuid()).pw_name
group = grp.getgrgid(os.getgid()).gr_name
steps = service_unit.audit_key_steps(base, me)
ok("install / install --all: one move step for this data folder and the user's group",
   len(steps) == 1 and steps[0][-3:] == ["move", os.path.realpath(data), group] and steps[0][-4].endswith("audit_key_place.py"), steps)
src = open(os.path.join(HERE, "deploy", "service_unit.py"), encoding="utf-8").read()
ok("…inside the existing sudo steps (no new sudo)", src.count("audit_key_steps(PROJECT") == 2 and src.count('"sudo"') == 6, src.count('"sudo"'))   # 6: the five steps' words and SUDO, the word --as-user hands to its root part

print("== 2. the move")
pub_before = open(os.path.join(data, "audit_signing", "signing_key.pub")).read()
rc = AK.main(["move", data, group])
ok("moved (exit 0)", rc == 0, rc)
ok("…state: system", AK.state(data) == "system", AK.state(data))
ok("…the private key is gone from data/", not os.path.lexists(os.path.join(data, "audit_signing", "signing_key")))
ok("…the public key stays in data/ (verify_backup.sh reads it)", open(os.path.join(data, "audit_signing", "signing_key.pub")).read() == pub_before)
ok("…the SAME key: the same public key and fingerprint", signer.public() == (line, fp) and open(os.path.join(SYS, "signing_key.pub")).read() == pub_before,
   signer.public())
ok("…the folder 0750", stat.S_IMODE(os.stat(SYS).st_mode) == 0o750, oct(os.stat(SYS).st_mode))
km = stat.S_IMODE(os.stat(os.path.join(SYS, "signing_key")).st_mode)
ok("…the key readable by owner (and the group when root's), writable by nobody else", km in (0o600, 0o640) and not km & 0o022, oct(km))
meta = json.load(open(os.path.join(SYS, "meta.json")))
ok("…its meta names this data folder", meta.get("data") == os.path.realpath(data), meta)
ok("…the Signer now uses it", os.path.realpath(signer.key_dir) == os.path.realpath(SYS) and signer.moved())
# the service's view: /etc is read-only for it (ProtectSystem=strict) and the key is root's; here the folder is made
# read-only as the sandbox makes it, and a write to the key is refused
os.chmod(SYS, 0o550)
os.chmod(os.path.join(SYS, "signing_key"), 0o400)
refused = False
try:
    with open(os.path.join(SYS, "signing_key"), "a"):
        pass
except PermissionError:
    refused = True
if os.geteuid() == 0:
    refused = True                                    # root writes anyway; the service never runs as root
ok("…the service cannot write the key", refused)

print("== 3. after the move")
audit.add("login_ok", user="lg-test-9", detail="signed in")
ck2 = signer.make(audit)
ok("a checkpoint signed with the moved key, the same fingerprint", ck2 and ck2["signed"] and ck2["key"] == fp, ck2)
ok("…no new key made, no second key in the chain", sum('"audit_signing_key"' in x for x in audit.chain.lines()) == 1
   and not os.path.lexists(os.path.join(data, "audit_signing", "signing_key")))
r = audit_verifier.check(data)
ok("the verifier: the chain whole, the checkpoints from before AND after the move valid with the one recorded key",
   r["ok"] and r["checkpoints"]["matched"] == 2 and r["checkpoints"]["signatures"] == {"valid": 2}, json.dumps(r.get("checkpoints")))
sig = signer.sign(os.path.join(data, "audit.log"), ac.BACKUP_NS)
ok("a backup checksum is signed with it too", sig and ac.verify_file(os.path.join(data, "audit.log"), ac.BACKUP_NS, [line]) == "valid")
ok("…moved and clean: no bell", AK.bell(base, now) == [], AK.bell(base, now))
ok("…and no move step any more", service_unit.audit_key_steps(base, me) == [])

print("== 4. a private key in data/ again")
with open(os.path.join(data, "audit_signing", "signing_key"), "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nnot used\n")
ok("not used: the moved key still signs", os.path.realpath(signer.key_dir) == os.path.realpath(SYS))
b = AK.bell(base, now)
ok("…the bell says a key appeared in data/", len(b) == 1 and b[0]["key"].startswith("audit-key-back-in-data:") and "not used" in b[0]["text"], b)
os.unlink(os.path.join(data, "audit_signing", "signing_key"))

print("== 5. another data folder never uses it")
other = os.path.join(tmp, "copy", "data")
os.makedirs(other)
ok("a copy's Signer: its own data folder", os.path.realpath(ac.Signer(other).key_dir) == os.path.realpath(os.path.join(other, "audit_signing")))
ok("…state none, no bell", AK.state(other) == "none" and AK.bell(os.path.dirname(other), now) == [])

print("== 6b. the move refuses a link")
d3 = os.path.join(tmp, "third", "data")
os.makedirs(os.path.join(d3, "audit_signing"))
os.symlink(os.path.join(tmp, "elsewhere_key"), os.path.join(d3, "audit_signing", "signing_key"))
with open(os.path.join(tmp, "elsewhere_key"), "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nx\n")
with open(os.path.join(d3, "audit_signing", "signing_key.pub"), "w") as f:
    f.write("ssh-ed25519 AAAA x\n")
try:
    AK.move(d3, os.getgid(), folder=os.path.join(tmp, "sys3"))
    refused = False
except (ValueError, OSError):
    refused = True
ok("a link in place of the key: refused, nothing written", refused and not os.path.exists(os.path.join(tmp, "sys3", "signing_key")))

os.chmod(SYS, 0o750)
print(f"\n{checks - len(fails)} of {checks} audit key checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
