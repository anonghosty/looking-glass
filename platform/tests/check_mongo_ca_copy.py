#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""MONGO_TLS_CA_FILE holding a private key: the units bind a certificates-only copy over that path, written only by
the root step of service_unit.py install / install --all (ca-copy), into a folder of root's outside every folder a unit
may write. Made-up certificates; the copy's folder is a scratch one here (LG_CA_COPY_DIR).
Cases: the source opened without following a link, a regular file only (a link, a FIFO and a folder refused), at most
1 MiB (larger refused), only certificate blocks copied by a strict PEM scan (non-PEM content and a key labelled as a
certificate refused, the key never in the copy); the copy written whole (a link at its place replaced, never followed),
mode 644, its folder refused when others may write it; the unit binds the copy over the original path and never the
original; the server's certificate still verifies through the copy; a source changed afterwards is said
(ca_copy_drift) and never copied again but by the install step; ca_copy_steps writes, keeps or removes the copy; the
install step runs it as root before the units; uninstall.sh removes it.
Run: .venv/bin/python tests/check_mongo_ca_copy.py"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


T = tempfile.mkdtemp(prefix="lg-cacopy-")
COPY_DIR = os.path.join(T, "etc-ca")
os.environ["LG_CA_COPY_DIR"] = COPY_DIR
sys.path.insert(0, os.path.join(HERE, "deploy"))
import _mongo_tls_certs as M  # noqa: E402
import service_unit as SU  # noqa: E402
from deploy import mongo_tls_check as MT  # noqa: E402

HOST = "10.0.0.5"
KEYMARK = b"PRIVATE KEY"
try:
    k = M.new_key()
    c = M.new_cert(k, "mongo.example.org", ips=[HOST])
    pem_c, pem_k = M.pem_cert(c), M.pem_key(k)
    src = M.write(T, "ca-with-key.pem", pem_c + pem_k, 0o600)

    print("1. The source")
    ok("the production folder is /etc/looking-glass-ca (root's; not data/, which the web service may write)",
       "or \"/etc/looking-glass-ca\"" in open(os.path.join(HERE, "deploy", "service_unit.py")).read())
    link = os.path.join(T, "link.pem")
    os.symlink(src, link)
    for label, path in (("a symbolic link", link), ("a folder", T)):
        try:
            SU.read_ca_source(path)
            refused = False
        except ValueError:
            refused = True
        ok(f"{label} as the source: refused (O_NOFOLLOW, a regular file only)", refused)
    fifo = os.path.join(T, "fifo.pem")
    os.mkfifo(fifo)
    try:
        SU.read_ca_source(fifo)
        refused = False
    except ValueError:
        refused = True
    ok("a FIFO as the source: refused at once (opened without waiting, not a regular file)", refused)
    big = M.write(T, "big.pem", pem_c + "#" * (SU.CA_COPY_MAX + 10) + "\n")
    try:
        SU.read_ca_source(big)
        refused = False
    except ValueError as e:
        refused = "larger than" in str(e)
    ok(f"a source over {SU.CA_COPY_MAX} bytes: refused", refused)
    for label, body in (("non-PEM content only", "this is not a certificate\n"),
                        ("a key alone", pem_k),
                        ("a private key's base64 labelled CERTIFICATE",
                         pem_k.replace("PRIVATE KEY", "CERTIFICATE")),
                        ("a CERTIFICATE block with characters outside base64", "-----BEGIN CERTIFICATE-----\nAB$C\n-----END CERTIFICATE-----\n")):
        try:
            SU.cert_only(body.encode())
            refused = False
        except ValueError:
            refused = True
        ok(f"{label}: refused by the strict PEM scan (nothing copied)", refused)
    body = SU.cert_only(open(src, "rb").read())
    ok("the certificate and its key: only the certificate is kept, the key's text nowhere in it",
       KEYMARK not in body and body.count(b"BEGIN CERTIFICATE") == 1 and pem_k.split("\n")[1].encode() not in body)

    print("2. The copy")
    os.makedirs(COPY_DIR, mode=0o755)
    os.chmod(COPY_DIR, 0o755)
    trap = M.write(T, "elsewhere.txt", "untouched\n")
    os.symlink(trap, os.path.join(COPY_DIR, SU.CA_COPY_NAME))
    dst = SU.place_ca_copy(src)
    data = open(dst, "rb").read()
    ok("written: certificates only, no private key, mode 644",
       KEYMARK not in data and data == body and oct(os.stat(dst).st_mode & 0o777) == "0o644")
    ok("a link at its place was replaced, never followed (the file it pointed to is untouched)",
       not os.path.islink(dst) and open(trap).read() == "untouched\n")
    ok("its record names the source (mongo_ca.json)", SU.ca_copy_path() == dst
       and '"source"' in open(os.path.join(COPY_DIR, SU.CA_COPY_META)).read())
    os.chmod(COPY_DIR, 0o777)
    try:
        SU.place_ca_copy(src)
        refused = False
    except ValueError:
        refused = True
    os.chmod(COPY_DIR, 0o755)
    ok("a copy folder others may write: refused (nothing written)", refused)
    if os.geteuid() == 0:
        ok("as root: the copy is root's", os.stat(dst).st_uid == 0)
    sut = open(os.path.join(HERE, "deploy", "service_unit.py"), encoding="utf-8").read()
    ok("as root the copy and its folder are made root's (fchown 0:0; a folder not root's is refused)",
       "os.fchown(fd, 0, 0)" in sut and "s.st_uid != 0" in sut)

    print("3. The unit binds the copy over the original path")
    plat = os.path.join(T, "inst", "platform")
    os.makedirs(os.path.join(plat, "data"))
    open(os.path.join(plat, ".env"), "w").write(f"ACCESS_MODE=local\nMONGO_TLS_CA_FILE={src}\n")
    import pwd
    me = pwd.getpwuid(os.geteuid()).pw_name
    unit = SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), me, plat, "127.0.0.1:5000", pdir="")
    d = SU.directives(unit)
    binds = d.get("BindReadOnlyPaths", []) + d.get("BindPaths", [])
    ok("BindReadOnlyPaths=<copy>:<original>, without '-' (the unit never starts with the original instead)",
       f"{dst}:{src}" in binds, str(binds))
    ok("the original file is never bound itself, and the copy's folder is not writable from the unit",
       not any(b.lstrip("-+").split(":")[0] == src for b in binds)
       and not any(p.lstrip("-+").startswith(COPY_DIR) for p in SU.paths_of(d, "ReadWritePaths") + SU.paths_of(d, "BindPaths"))
       and (d.get("ProtectSystem") or [""])[-1] == "strict", str(d.get("ReadWritePaths")))

    print("4. The connection verifies through the copy; a source changed afterwards is said")
    srv = M.write(T, "server.pem", pem_c + pem_k, 0o600)
    lst = M.Listener(srv)
    try:
        env = {"MONGO_HOST": HOST, "MONGO_TLS": "1", "MONGO_TLS_CA_FILE": dst}
        r = MT.check(env.get, connect_to=("127.0.0.1", lst.port), timeout=5)
        ok("the check with the copy as the CA file (as a unit sees it): the chain verifies, nothing stops",
           r["ok"] and "chain_fails" not in [x["code"] for x in r["problems"]], str(r["problems"]))
        env_orig = dict(env, MONGO_TLS_CA_FILE=src)
        r = MT.check(env_orig.get, connect_to=("127.0.0.1", lst.port), timeout=5)
        ok("the original file (outside a unit): ca_has_key warns and names the copy in use, nothing stops",
           r["ok"] and [x["code"] for x in r["warnings"]] == ["ca_has_key"] and dst in r["warnings"][0]["text"],
           str(r["warnings"]))
        # inside a unit the original path shows the copy: simulated by a file with the copy's bytes at that path
        seen = os.path.join(T, "seen-in-unit.pem")
        shutil.copy(dst, seen)
        open(os.path.join(COPY_DIR, SU.CA_COPY_META), "w").write('{"source": "%s", "sha256": "", "at": 0}' % seen)
        r = MT.check(dict(env, MONGO_TLS_CA_FILE=seen).get, connect_to=("127.0.0.1", lst.port), timeout=5)
        ok("inside a unit (the path shows the copy): ca_has_key still said, so the daily bell asks for the split",
           r["ok"] and [x["code"] for x in r["warnings"]] == ["ca_has_key"], str(r["warnings"]))
        SU.place_ca_copy(src)
        k2 = M.new_key()
        c2 = M.new_cert(k2, "Example Other CA")
        open(src, "a").write(M.pem_cert(c2))            # the administrator adds a certificate later
        before = open(dst, "rb").read()
        r = MT.check(env_orig.get, connect_to=("127.0.0.1", lst.port), timeout=5)
        ok("the source's certificates changed after the copy: ca_copy_drift warns, naming install --all",
           "ca_copy_drift" in [x["code"] for x in r["warnings"]]
           and "install --all" in next(x["fix"] for x in r["warnings"] if x["code"] == "ca_copy_drift"), str(r["warnings"]))
        ok("...and the copy is NOT written again by the check", open(dst, "rb").read() == before)
    finally:
        lst.close()

    print("5. The install step")
    steps = SU.ca_copy_steps(plat, me)
    ok("the source differs from the copy: install --all's root step runs 'service_unit.py ca-copy <source>'",
       len(steps) == 1 and steps[0][-2:] == ["ca-copy", src] and steps[0][1] == "-I", str(steps))
    SU.place_ca_copy(src)
    ok("the same certificates: no step", SU.ca_copy_steps(plat, me) == [])
    open(src, "w").write(pem_c)
    steps = SU.ca_copy_steps(plat, me)
    ok("the file split (no key now): the step removes the copy, and the unit binds the file itself",
       len(steps) == 1 and steps[0][-2:] == ["ca-copy", "--remove"]
       and f"BindReadOnlyPaths=-{src}" in SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), me, plat, "127.0.0.1:5000", pdir=""),
       str(steps))
    ok("install --all puts the copy step first in its one sudo step; install (the web unit alone) too",
       "copy = ca_copy_steps(PROJECT, _service_user(rows))" in sut and "steps = list(copy)" in sut
       and "ca_copy_steps(PROJECT, user)]" in sut)
    ok("nothing but the root step writes the copy: place_ca_copy is called only by 'ca-copy'",
       sut.count("place_ca_copy(") == 2)       # its definition and the ca-copy command
    inst = open(os.path.join(os.path.dirname(HERE), "install.sh"), encoding="utf-8").read()
    ok("the installer runs ca-copy with sudo before it installs the units, when the CA file holds a key",
       # run as root: python -I with no folder for compiled Python of the installer's account (LG_PYX_OTHER,
       # tests/check_isolated_python.py); the step itself is unchanged
       'sudo python3 -I -X "${LG_PYX_OTHER:-pycache_prefix=/dev/null/looking-glass-no-pycache}" '
       '"$PF_DIR/deploy/service_unit.py" ca-copy "$MONGO_TLS_CA_FILE"' in inst
       and inst.find("ca-copy") < inst.find('deploy/install.sh "$@"'))
    un = open(os.path.join(os.path.dirname(HERE), "uninstall.sh"), encoding="utf-8").read()
    ok("uninstall.sh removes the copy and its record", 'ETC_CA="${LG_UNINSTALL_CA_COPY_DIR:-/etc/looking-glass-ca}"' in un
       and 'rm -f "$ETC_CA/mongo_ca.pem" "$ETC_CA/mongo_ca.json"' in un)
finally:
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
