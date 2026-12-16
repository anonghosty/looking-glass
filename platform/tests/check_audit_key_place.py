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
7. The move never overwrites the key or meta.json of another installation on the same host; the folder a move cut
   short leaves (root:root 0700) is not taken for another installation's.
8. Another installation holds the system folder (also one this account cannot enter): no move step (install --all
   goes on), the bell says the key stays in data/ and never asks for install --all. A folder this account cannot
   enter but of its own group stays its own.
Rows about what an unprivileged account sees run, when the check runs as root, in a child that dropped to `nobody`;
if that is impossible they are NOT RUN and the check ends with exit 77, never counted as passed.
Needs ssh-keygen (openssh-client): without it, FAIL. Nothing outside a temporary folder is touched.
Run: .venv/bin/python tests/check_audit_key_place.py"""
import atexit
import grp
import json
import os
import pwd
import stat
import sys
import tempfile
import time

tmp = tempfile.mkdtemp(prefix="lg-audit-key-")
MAIN_PID = os.getpid()


def remove_tmp():
    """The check's own temporary folders (made-up keys, the test key ssh-keygen made, and as root the folders made
    for `nobody`): removed, only those exact folders. Called at the end, and by atexit when a row raises part way
    (the check is one flat script, so atexit is its finally); never in a forked child (it leaves with os._exit)."""
    if os.getpid() != MAIN_PID:
        return
    import shutil
    nd = globals().get("NOBODY_DIR")
    if nd and os.path.dirname(nd) == tempfile.gettempdir() \
            and os.path.basename(nd).startswith("lg-audit-key-nobody-") and not os.path.islink(nd):
        shutil.rmtree(nd, ignore_errors=True)
    if os.path.dirname(tmp) == tempfile.gettempdir() and os.path.basename(tmp).startswith("lg-audit-key-") \
            and not os.path.basename(tmp).startswith("lg-audit-key-nobody-") and not os.path.islink(tmp) \
            and os.path.isdir(tmp):
        for dp, dns, _ in os.walk(tmp):                # folders a row left without rights (mode 0) can be entered again
            for dn in dns:
                p = os.path.join(dp, dn)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(tmp, ignore_errors=True)


atexit.register(remove_tmp)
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

print("== 7. the move never overwrites another installation's key (review B04-2)")


def pair(d, tag):
    os.makedirs(os.path.join(d, "audit_signing"), exist_ok=True)
    with open(os.path.join(d, "audit_signing", "signing_key"), "w") as f:
        f.write(f"-----BEGIN OPENSSH PRIVATE KEY-----\n{tag}\n")
    with open(os.path.join(d, "audit_signing", "signing_key.pub"), "w") as f:
        f.write(f"ssh-ed25519 AAAA {tag}\n")


def try_move(d, folder):
    try:
        AK.move(d, os.getgid(), folder=folder)
        return ""
    except (ValueError, OSError) as e:
        return str(e)


not_run = []


def as_unprivileged(fn):
    """fn() in a forked child that dropped root to `nobody` (setgroups, setgid, setuid, as deploy/service_unit.py
    drop_to does), so a row about what an unprivileged account sees really runs when the check runs as root.
    {"result": ...} or {"error": ...}; None when the drop is impossible (no `nobody`, or the drop refused)."""
    try:
        pw = pwd.getpwnam("nobody")
    except KeyError:
        return None
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:                                       # the child: never returns, never runs the rest of the check
        code = 1
        try:
            out = {"dropped": False}
            try:
                os.close(r)
                os.setgroups([])
                os.setgid(pw.pw_gid)
                os.setuid(pw.pw_uid)
                out["dropped"] = (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) == (pw.pw_uid,) * 2 + (pw.pw_gid,) * 2
                if out["dropped"]:
                    out["result"] = fn()
            except BaseException as e:                 # noqa: BLE001
                out["error"] = f"{type(e).__name__}: {e}"
            with os.fdopen(w, "wb") as fh:
                fh.write(json.dumps(out, default=str).encode())
            code = 0
        finally:
            os._exit(code)
    os.close(w)
    with os.fdopen(r, "rb") as fh:
        data = fh.read()
    os.waitpid(pid, 0)
    try:
        out = json.loads(data)
    except ValueError:
        return {"error": "the child sent nothing readable"}
    return out if out.get("dropped") else None


def unpriv_row(label, res, cond):
    """A row run in as_unprivileged: NOT RUN (never passed) when the drop was impossible."""
    if res is None:
        not_run.append(label)
        print(f"  NOT RUN {label}: could not drop to an unprivileged account", flush=True)
        return
    ok(label + " (as nobody)", "error" not in res and cond(res.get("result")), res)


NOBODY_DIR = None
if os.geteuid() == 0:                                  # root's folders that `nobody` may pass through, not list
    NOBODY_DIR = tempfile.mkdtemp(prefix="lg-audit-key-nobody-")
    os.chmod(NOBODY_DIR, 0o711)


d7, s7 = os.path.join(tmp, "seventh", "data"), os.path.join(tmp, "sys7")
pair(d7, "this-installation-secret")
os.makedirs(s7)
with open(os.path.join(s7, "signing_key"), "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nother-installation\n")
with open(os.path.join(s7, "meta.json"), "w") as f:
    json.dump({"data": "/srv/another-looking-glass/data", "moved": 1}, f)
before = {n: open(os.path.join(s7, n)).read() for n in ("signing_key", "meta.json")}
err = try_move(d7, s7)
ok("another installation's key + meta.json in the folder: refused", "another installation" in err, err or "moved")
ok("…its key and meta.json unchanged", {n: open(os.path.join(s7, n)).read() for n in ("signing_key", "meta.json")} == before)
ok("…this installation's key stays in data/", os.path.exists(os.path.join(d7, "audit_signing", "signing_key")))
ok("…the message shows no key material", "secret" not in err and "other-installation" not in err, err)
s7b = os.path.join(tmp, "sys7b")
os.makedirs(s7b)
with open(os.path.join(s7b, "signing_key"), "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nunknown-owner\n")
err = try_move(d7, s7b)
ok("a different key without meta.json: refused, kept", "different audit signing key" in err
   and open(os.path.join(s7b, "signing_key")).read().endswith("unknown-owner\n"), err or "moved")
ok("…that message shows no key material either", err and "unknown-owner" not in err and "secret" not in err
   and "BEGIN" not in err, err)
for label, setup in (("meta.json a link (to a meta naming this data folder): refused", "link"),
                     ("meta.json not JSON: refused", "junk"),
                     ("meta.json unreadable: refused", "unreadable")):
    sx = os.path.join(tmp, f"sys7-{setup}")
    os.makedirs(sx)
    mp = os.path.join(sx, "meta.json")
    if setup == "link":
        with open(os.path.join(tmp, f"meta-{setup}.json"), "w") as f:
            json.dump({"data": os.path.realpath(d7)}, f)
        os.symlink(os.path.join(tmp, f"meta-{setup}.json"), mp)
    else:
        with open(mp, "w") as f:
            f.write("not json {" if setup == "junk" else json.dumps({"data": os.path.realpath(d7)}))
        if setup == "unreadable":
            os.chmod(mp, 0)
    if setup == "unreadable" and os.geteuid() == 0:
        # root reads a mode-0 file: the judgement is made by an account that cannot read it, in a child as `nobody`
        sxr = os.path.join(NOBODY_DIR, "sys7-unreadable")
        os.mkdir(sxr)
        os.chmod(sxr, 0o711)
        with open(os.path.join(sxr, "meta.json"), "w") as f:
            f.write(json.dumps({"data": os.path.realpath(d7)}))
        os.chmod(os.path.join(sxr, "meta.json"), 0)
        unpriv_row(label, as_unprivileged(lambda p=sxr: getattr(AK, "_another_holder", lambda *a: "")(p, d7, None)),
                   lambda why: "another installation" in str(why))
        continue
    err = try_move(d7, sx)
    ok(label, "another installation" in err and not os.path.exists(os.path.join(sx, "signing_key"))
       and os.path.exists(os.path.join(d7, "audit_signing", "signing_key")), err or "moved")
s7c = os.path.join(tmp, "sys7c")
os.makedirs(s7c)
with open(os.path.join(s7c, "signing_key"), "w") as f:
    f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nthis-installation-secret\n")
err = try_move(d7, s7c)
ok("…the same key without meta.json (a move cut short): finished", err == "" and AK.system_for(d7, s7c) == s7c, err)
pair(d7, "this-installation-again")
err = try_move(d7, s7c)
ok("this installation's own folder (meta.json names it): moved again", err == "" and AK.system_for(d7, s7c) == s7c, err)
pair(d7, "this-installation-slash")
err = try_move(d7 + "/", s7c)
ok("…the data folder given with a trailing slash: still its own", err == "" and AK.system_for(d7, s7c) == s7c, err)
link7 = os.path.join(tmp, "link-to-seventh-data")
os.symlink(d7, link7)
pair(d7, "this-installation-link")
err = try_move(link7, s7c)
ok("…the data folder given through a link: still its own", err == "" and AK.system_for(d7, s7c) == s7c, err)
# the key's name in data/ swapped during the move (AK NICE-5): the file swapped in is never deleted
s7e = os.path.join(tmp, "sys7e-swap")
pair(d7, "this-installation-before-swap")
kp = os.path.join(d7, "audit_signing", "signing_key")
real_write = AK._write


def swapping_write(folder, name, data, mode, gid):
    real_write(folder, name, data, mode, gid)
    if name == "meta.json":                            # after the copy, before the key in data/ is deleted
        os.rename(kp, kp + ".was")
        with open(kp, "w") as fh:
            fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\nswapped-in\n")


AK._write = swapping_write
try:
    err = try_move(d7, s7e)
finally:
    AK._write = real_write
ok("the key's name in data/ swapped during the move: the file swapped in is kept, the move says so",
   "replaced during the move" in err and os.path.exists(kp) and open(kp).read().endswith("swapped-in\n")
   and "swapped-in" not in err, err or "moved")
ok("…and it says what is true: the key was copied and is used from the system folder",
   "copied to" in err and "used from there" in err and AK.system_for(d7, s7e) == s7e, err)
os.unlink(kp + ".was")
# the same, through the command line: "NOT FINISHED", never "REFUSED: ... not moved" when the copy is there
import contextlib  # noqa: E402
import io  # noqa: E402
s7f = os.path.join(tmp, "sys7f-swap-cli")
pair(d7, "this-installation-cli")
AK._write, saved_sys = swapping_write, AK.SYSTEM_DIR
AK.SYSTEM_DIR = s7f
out = io.StringIO()
try:
    with contextlib.redirect_stdout(out):
        rc = AK.main(["move", d7, group])
finally:
    AK._write, AK.SYSTEM_DIR = real_write, saved_sys
ok("the command line after a copy: exit 1, 'NOT FINISHED' with what is where, not 'REFUSED ... not moved'",
   rc == 1 and out.getvalue().startswith("NOT FINISHED:") and "not moved" not in out.getvalue(), (rc, out.getvalue()))
os.unlink(kp + ".was")
# the copy does not read back the same (here: a copy written wrong): meta.json not written, the copy never used
s7g = os.path.join(tmp, "sys7g-readback")
pair(d7, "this-installation-readback")


def bad_copy_write(folder, name, data, mode, gid):
    real_write(folder, name, b"-----BEGIN OPENSSH PRIVATE KEY-----\nbad-copy\n" if name == "signing_key" else data,
               mode, gid)


AK._write = bad_copy_write
try:
    err = try_move(d7, s7g)
finally:
    AK._write = real_write
ok("a copy that does not read back the same: no meta.json, never used, data/'s key kept, the message says so",
   "does not read back the same" in err and "not used" in err and not os.path.exists(os.path.join(s7g, "meta.json"))
   and AK.system_for(d7, s7g) is None and os.path.exists(kp) and "bad-copy" not in err,
   (err or "moved", os.listdir(s7g) if os.path.isdir(s7g) else "no folder", AK.system_for(d7, s7g), os.path.exists(kp)))
# the same with a meta.json of an earlier move of this data folder already there: the copy IS used, the message says so
s7h = os.path.join(tmp, "sys7h-readback-earlier-meta")
pair(d7, "this-installation-first-move")
first = try_move(d7, s7h)
pair(d7, "this-installation-key-back-in-data")
AK._write = bad_copy_write
try:
    err = try_move(d7, s7h)
finally:
    AK._write = real_write
ok("…with a meta.json of an earlier move already there: the message says the folder's copy is used, not 'not used'",
   not first and "does not read back the same" in err and "USES" in err and "not used" not in err
   and AK.system_for(d7, s7h) is not None and os.path.exists(kp) and "bad-copy" not in err, (first, err or "moved"))

# a move cut short right after os.mkdir (root:root 0700, empty, before its chown/chmod): the installer's account cannot
# enter it, and it is still not another installation's, so the next install --all moves the key (Ponytail R4)
cs = getattr(AK, "_cut_short", lambda s: False)
fake = lambda mode, uid, gid: os.stat_result((mode, 0, 0, 2, uid, gid, 0, 0, 0, 0))  # noqa: E731
ok("the folder a cut-short move leaves (root:root 0700) is told apart from a finished one (root:<group> 0750)",
   cs(fake(0o40700, 0, 0)) and not cs(fake(0o40750, 0, 1000)) and not cs(fake(0o40750, 0, 0))
   and not cs(fake(0o40700, 0, 1000)) and not cs(fake(0o100700, 0, 0)))
hb = getattr(AK, "held_by_another", None)
pair(d7, "this-installation-cut")
if os.geteuid() == 0:
    s7d = os.path.join(NOBODY_DIR, "sys7d-cut-short")
    os.mkdir(s7d, 0o700)                               # as move() leaves it: root:root 0700, empty
    os.chown(s7d, 0, 0)
    unpriv_row("a cut-short move's folder that this account cannot enter: not another installation's", as_unprivileged(
        lambda: hb(d7, folder=s7d, group=grp.getgrgid(os.getgid()).gr_name) if hb else "no held_by_another"),
        lambda why: why == "")
else:
    # the user cannot make a root:root folder: its own mode-0 folder, reported as root:root 0700 by lstat
    s7d = os.path.join(tmp, "sys7d-cut-short")
    os.mkdir(s7d, 0)
    real_lstat = os.lstat

    def as_cut_short(p, *a, **k):
        r = real_lstat(p, *a, **k)
        return fake(0o40700, 0, 0) if os.path.abspath(p) == s7d else r
    os.lstat = as_cut_short
    try:
        # the user's own group (gid not 0): only the cut-short shape can make it this installation's
        why = hb(d7, folder=s7d, group=group) if hb else "no held_by_another"
    finally:
        os.lstat = real_lstat
        os.chmod(s7d, 0o700)
    ok("a cut-short move's folder that this account cannot enter: not another installation's",
       why == "" and os.getgid() != 0, why)

print("== 8. the system key folder held by another installation: no move step, the bell says so (review B04-2)")
# SYS holds the key of `data` (section 2); a second installation on the same host, its key still in data/
b8 = os.path.join(tmp, "eighth")
d8 = os.path.join(b8, "data")
pair(d8, "eighth-installation")
steps8 = service_unit.audit_key_steps(b8, me)
ok("install / install --all: no move step for it (the move would refuse and stop the whole install)", steps8 == [], steps8)
b = AK.bell(b8, now)
txt = b[0]["text"] if len(b) == 1 else ""
ok("…the bell: another installation holds the system key folder, this key stays in data/, checkpoints go on with it",
   "another installation on this host holds the system key folder" in txt and "stays in data/audit_signing/" in txt
   and "Signed checkpoints go on with it" in txt, b)
ok("…it never asks for install --all, and does not come back every day",
   "install --all" not in txt and b and AK.bell(b8, now + 86400)[0]["key"] == b[0]["key"], b)
ok("…the first installation is untouched: its key still signs from the system folder", AK.state(data) == "system")
held = getattr(AK, "held_by_another", lambda d: "no held_by_another")(data)
ok("…and its own folder is not misjudged as another installation's", held == ""
   and service_unit.audit_key_steps(base, me) == [] and AK.bell(base, now) == [], held)
ok("…the bell names the way out when the other installation is gone, and no command that removes a key",
   "if that installation no longer exists, an administrator removes its folder first" in txt
   and " rm " not in txt and "delete" not in txt, txt)

print("== 8b. a system folder this account cannot enter (root:<another installation's group> 0750, its own account)")


def cannot_enter(d, b, this_group, other, own):
    """What an account of this_group that cannot enter `other` / `own` gets: the move step and the bell with `other`
    as the system folder, and the judgement of `own` (a folder of its own group)."""
    saved = AK.SYSTEM_DIR
    AK.SYSTEM_DIR = other
    try:
        st = AK.state(d)
        steps = AK.move_step(d, this_group)
        bl = AK.bell(b, now)
    finally:
        AK.SYSTEM_DIR = saved
    try:
        why = AK.held_by_another(d, folder=own, group=this_group)
    except (AttributeError, TypeError) as e:
        why = f"{type(e).__name__}: {e}"
    return {"state": st, "steps": steps, "bell": bl, "own": why, "access": [os.access(p, os.X_OK) for p in (other, own)]}


def make_folder(path, gid):
    os.makedirs(path)
    with open(os.path.join(path, "meta.json"), "w") as f:
        json.dump({"data": "/srv/another-looking-glass/data", "moved": 1}, f)
    os.chown(path, -1, gid)
    os.chmod(path, 0)


labels = ("a folder this account cannot enter, of another installation's group: no move step (install --all goes on)",
          "…the bell: another installation holds the system key folder, not 'run install --all'",
          "a folder this account cannot enter, of this installation's own group: still its own, not another's")
conds = (lambda r: r["state"] == "data" and r["steps"] is None and r["access"] == [False, False],
         lambda r: len(r["bell"]) == 1 and r["bell"][0]["key"] == "audit-key-folder-other-installation"
         and "install --all" not in r["bell"][0]["text"],
         lambda r: r["own"] == "")
if os.geteuid() == 0:
    # root enters any folder: the account that cannot is `nobody`, in a child; root:root is another's, root:nobody's
    # group its own
    try:
        nb = pwd.getpwnam("nobody")
    except KeyError:
        nb = None
    b8r = os.path.join(NOBODY_DIR, "eighth")
    d8r = os.path.join(b8r, "data")
    pair(d8r, "eighth-installation")
    for p in (b8r, d8r, os.path.join(d8r, "audit_signing")):
        os.chmod(p, 0o711)
    s9o, s9w = os.path.join(NOBODY_DIR, "sys9-other"), os.path.join(NOBODY_DIR, "sys9-own")
    make_folder(s9o, 0)
    make_folder(s9w, nb.pw_gid if nb else 0)
    res = as_unprivileged(lambda: cannot_enter(d8r, b8r, grp.getgrgid(os.getgid()).gr_name, s9o, s9w)) if nb else None
    for label, cond in zip(labels, conds):
        unpriv_row(label, res, lambda r, c=cond: isinstance(r, dict) and c(r))
else:
    # as the user: two mode-0 folders of its own, which lstat reports as finished system folders (root:<group> 0750):
    # one of another group (another installation's), one of the user's primary group (this installation's own)
    s9o, s9w = os.path.join(tmp, "sys9-other"), os.path.join(tmp, "sys9-own")
    make_folder(s9o, os.getgid())
    make_folder(s9w, os.getgid())
    shown_as = {s9o: fake(0o40750, 0, os.getgid() + 1), s9w: fake(0o40750, 0, os.getgid())}
    real_lstat = os.lstat

    def finished_folders(p, *a, **k):
        r = real_lstat(p, *a, **k)
        return shown_as.get(os.path.abspath(p), r) if isinstance(p, str) else r
    os.lstat = finished_folders
    try:
        res = cannot_enter(d8, b8, group, s9o, s9w)
    finally:
        os.lstat = real_lstat
        os.chmod(s9o, 0o700)
        os.chmod(s9w, 0o700)
    for label, cond in zip(labels, conds):
        ok(label, cond(res), res)

os.chmod(SYS, 0o750)
remove_tmp()
ok("the check's temporary folder (its keys) is removed", not os.path.exists(tmp), tmp)
print(f"\n{checks - len(fails)} of {checks} audit key checks passed" + (f"; FAILED: {fails}" if fails else "")
      + (f"; NOT RUN ({len(not_run)}, exit 77 unless a row failed): {not_run}" if not_run else ""))
if not_run and not fails:
    print(f"SKIPPED: {len(not_run)} row(s) could not run: no unprivileged account to drop to (`nobody`) as root")
sys.stdout.flush()
os._exit(1 if fails else 77 if not_run else 0)
