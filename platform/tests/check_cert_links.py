#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Certificate links in data/tls: cert.pem, key.pem, chain.pem and fullchain.pem may be symbolic links only to a
regular file under /etc/letsencrypt/live/ or /etc/letsencrypt/archive/ (every link on the way there too), owned by
root, in folders only root may change, that the service's account cannot write; key.pem's file no group or other
account may write. That is INFO (the start goes on, verify_install.py names it); any other certificate link is HIGH
and the start is refused (deploy/stale_files.py cert_link_problem(), verify_install.py --links-only exit 4).
No database, no service: a throwaway installation with made-up files only. A certbot-like folder in the temporary
folder stands in for /etc/letsencrypt where a check needs files this account owns (the owner rule is then widened to
this account and the service's account named as another one, in this process only); the real rule is used for the
refusals, and a root-owned system certificate for the real owner rule.
Run: .venv/bin/python tests/check_cert_links.py"""
import glob
import os
import shutil
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402

checks, fails = 0, []
NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(p, text="made up\n", mode=0o644):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(p, mode)
    return p


W = tempfile.mkdtemp(prefix="lg-cert-")
saved = (getattr(SF, "CERT_DIRS", None), getattr(SF, "CERT_OWNERS", None), getattr(SF, "service_ids", None))
try:
    plat = os.path.join(W, "lg", "platform")
    put(os.path.join(plat, "app.py"))
    os.makedirs(os.path.join(plat, "deploy"))
    for n in ("stale_files.py", "verify_install.py"):
        shutil.copy2(os.path.join(PLAT, "deploy", n), os.path.join(plat, "deploy", n))
    SF.write_list(plat, history=[])
    tls = os.path.join(plat, "data", "tls")
    os.makedirs(tls)
    home = os.path.join(W, "home")
    os.makedirs(home)
    os.environ["HOME"] = home
    outside = tempfile.mkdtemp(prefix="lg-cert-out-", dir="/tmp")

    def start():
        p = subprocess.run([sys.executable, "-I", "-X", "pycache_prefix=" + os.path.join(os.path.dirname(plat), "pycache"), os.path.join(plat, "deploy", "verify_install.py"), "--links-only",
                            "--folder", plat, "--part", "platform"], capture_output=True, text=True, timeout=60,
                           env={"PATH": "/usr/bin:/bin", "HOME": home})
        return p.returncode, [ln for ln in (p.stdout + p.stderr).splitlines() if ln.strip()]

    def start_here():
        lines = []
        return VI.links_only(plat, "platform", out=lines.append), lines

    def clear():
        for n in os.listdir(tls):
            os.remove(os.path.join(tls, n))

    # a certbot-like folder: live/<name>/x.pem -> ../../archive/<name>/x1.pem
    le = os.path.join(W, "le")
    for n, mode in (("cert", 0o644), ("chain", 0o644), ("fullchain", 0o644), ("privkey", 0o600)):
        put(os.path.join(le, "archive", "example.org", f"{n}1.pem"), f"made-up {n}\n", mode)
        os.makedirs(os.path.join(le, "live", "example.org"), exist_ok=True)
        os.symlink(f"../../archive/example.org/{n}1.pem", os.path.join(le, "live", "example.org", f"{n}.pem"))
    for t, ds, _ in os.walk(le):
        os.chmod(t, 0o755)

    print("A. a certbot certificate linked into data/tls: INFO, the start goes on")
    SF.CERT_DIRS = (os.path.join(le, "live") + "/", os.path.join(le, "archive") + "/")
    SF.CERT_OWNERS = (0, os.getuid())
    SF.service_ids = lambda folder: (65534, {65534})          # the service runs as another account
    for name, src in (("cert", "cert"), ("key", "privkey"), ("chain", "chain"), ("fullchain", "fullchain")):
        os.symlink(os.path.join(le, "live", "example.org", f"{src}.pem"), os.path.join(tls, f"{name}.pem"))
    rc, lines = start_here()
    ok("cert, key, chain and fullchain linked to live/<name>/ (itself links into archive/): the start goes on, "
       "nothing said", rc == 0 and not lines, (rc, lines))
    info = SF.info_links(plat, "platform") if hasattr(SF, "info_links") else []
    ok("...each named as INFO (info_links), none among the checked links",
       sorted(i["rel"] for i in info) == ["data/tls/cert.pem", "data/tls/chain.pem", "data/tls/fullchain.pem",
                                          "data/tls/key.pem"] and not SF.checked_links(plat, "platform"), info)
    out = []
    code = VI.run(plat, "platform", out=out.append)
    ok("verify_install.py: INFO lines, and every code file as the release shipped it (exit 0)",
       code == VI.OK and sum(1 for ln in out if ln.split()[:1] == ["INFO"]) == 4, out)

    print("\nB. the same links refused when the file or a folder on the way is not root's alone")
    os.chmod(os.path.join(le, "archive", "example.org", "privkey1.pem"), 0o660)
    rc, lines = start_here()
    ok("key.pem's file writable by its group: refused (exit 4), the line says why",
       rc == 4 and any("key.pem" in ln and "private key" in ln for ln in lines), (rc, lines))
    os.chmod(os.path.join(le, "archive", "example.org", "privkey1.pem"), 0o600)
    os.chmod(os.path.join(le, "archive", "example.org", "cert1.pem"), 0o646)
    rc, lines = start_here()
    ok("cert.pem's file writable by every account: refused", rc == 4 and any("cert.pem" in ln for ln in lines), (rc, lines))
    os.chmod(os.path.join(le, "archive", "example.org", "cert1.pem"), 0o644)
    os.chmod(os.path.join(le, "archive", "example.org"), 0o777)
    rc, lines = start_here()
    ok("a folder on the way that every account may write: refused", rc == 4 and any("folder" in ln for ln in lines), (rc, lines))
    os.chmod(os.path.join(le, "archive", "example.org"), 0o755)
    SF.service_ids = lambda folder: (os.getuid(), set(os.getgroups()))   # the service's own account owns them
    rc, lines = start_here()
    ok("a file the service's own account owns and may write: refused", rc == 4, (rc, lines))
    SF.service_ids = lambda folder: (65534, {65534})
    SF.CERT_OWNERS = (0,)                                                 # the real rule: root only
    rc, lines = start_here()
    ok("the same files and folders owned by this (non-root) account under the real owner rule: refused (not root's)",
       rc == 4 and any("data/tls/cert.pem" in ln and ("not owned by root" in ln or "not root's alone" in ln)
                       for ln in lines), (rc, lines))
    clear()

    print("\nC. the real rule (no stand-in): links that do not lead to /etc/letsencrypt are refused at the start")
    put(os.path.join(plat, "data", "made.pem"))
    put(os.path.join(outside, "c.pem"))
    put(os.path.join(home, "c.pem"))
    for label, name, target in (
            ("cert.pem -> a file in data/", "cert.pem", os.path.join(plat, "data", "made.pem")),
            ("key.pem -> a file in /tmp", "key.pem", os.path.join(outside, "c.pem")),
            ("fullchain.pem -> a file in the home folder", "fullchain.pem", os.path.join(home, "c.pem")),
            ("chain.pem -> nothing (dangling)", "chain.pem", "/etc/letsencrypt/live/none.example/chain.pem"),
            ("cert.pem -> /etc/letsencrypt/../../tmp (leaves the folder)", "cert.pem", "/etc/letsencrypt/live/../../../tmp/x.pem")):
        clear()
        os.symlink(target, os.path.join(tls, name))
        SF.CERT_DIRS, SF.CERT_OWNERS = saved[0] or SF.CERT_DIRS, saved[1] or (0,)
        rc, lines = start()
        ok(f"{label}: refused (exit 4), one line naming it as a certificate link",
           rc == 4 and any(f"data/tls/{name}" in ln and "certificate link" in ln for ln in lines), (rc, lines))
    clear()
    os.symlink(os.path.join(outside, "c.pem"), os.path.join(tls, "other.pem"))
    rc, lines = start()
    ok("another name in data/tls linked to /tmp: reported, the start goes on (a link inside a data folder)",
       rc == 0 and any("other.pem" in ln for ln in lines), (rc, lines))
    clear()

    print("\nD. a root-owned system certificate (the real owner rule)")
    sys_cert = ""
    for p in sorted(glob.glob("/etc/ssl/certs/*.pem")):
        r = os.path.realpath(p)
        if os.path.islink(p) and r.startswith("/usr/share/ca-certificates/") and os.stat(r).st_uid == 0:
            sys_cert = p
            break
    if sys_cert:
        SF.CERT_DIRS = ("/etc/ssl/certs/", "/usr/share/ca-certificates/")
        SF.CERT_OWNERS = (0,)
        SF.service_ids = saved[2] or SF.service_ids
        os.symlink(sys_cert, os.path.join(tls, "cert.pem"))
        rc, lines = start_here()
        ok(f"cert.pem -> {sys_cert} (root's, through a link): accepted, nothing said", rc == 0 and not lines, (rc, lines))
        clear()
    else:
        if NO_SKIP:
            ok("a root-owned certificate under /etc/ssl/certs to check the real owner rule with", False, "none found here")
        print("  note: no root-owned certificate under /etc/ssl/certs here; D not run")
        NOT_HERE.append("D, a root-owned system certificate (none under /etc/ssl/certs here)")

    print("\nE. gate: the rule stays in one place")
    src = open(os.path.join(PLAT, "deploy", "stale_files.py"), encoding="utf-8").read()
    ok("stale_files.py: CERT_DIRS is exactly /etc/letsencrypt/live/ and /etc/letsencrypt/archive/, owners root only",
       'CERT_DIRS = ("/etc/letsencrypt/live/", "/etc/letsencrypt/archive/")' in src and "CERT_OWNERS = (0,)" in src)
finally:
    SF.CERT_DIRS, SF.CERT_OWNERS = saved[0], saved[1]
    if saved[2]:
        SF.service_ids = saved[2]
    shutil.rmtree(W, ignore_errors=True)
    if "outside" in globals():
        shutil.rmtree(outside, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
