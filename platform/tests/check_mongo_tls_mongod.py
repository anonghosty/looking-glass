#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The certificate rules for a MongoDB on another computer (deploy/mongo_tls_check.py) against a real mongod: a
throwaway one with TLS, on a port and in a folder of its own, started again for each made-up certificate. MONGO_HOST
is a made-up private address; the check connects to the throwaway mongod on 127.0.0.1 and reads what it presents.
Cases: a good self-signed certificate with an IP SAN (and a client connects with it); a wrong SAN; an expired
certificate; one that expires in 10 days; a 1024-bit RSA key; a CA file holding a private key; client certificates
required, with a good client key file, one at mode 644 and one whose key is not its certificate's; plain text refused
without MONGO_ALLOW_PLAINTEXT=1. A mongod that refuses to start with a certificate (its own rule) is said, and the
check is then run against a TLS listener presenting the same certificate.
Needs the mongod command: without it the check cannot run (exit 77; with LG_NO_SKIP=1 a failure).
Run: .venv/bin/python tests/check_mongo_tls_mongod.py"""
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import time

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


MONGOD = shutil.which("mongod")
if not MONGOD or not shutil.which("openssl"):
    print("the mongod and openssl commands are needed for this check (they run on the server)")
    sys.exit(1 if os.environ.get("LG_NO_SKIP") == "1" else 77)

import _mongo_tls_certs as M  # noqa: E402
from deploy import mongo_tls_check as MT  # noqa: E402

HOST = "10.0.0.5"            # a made-up private address: MongoDB on another computer of the same network
T = tempfile.mkdtemp(prefix="lg-mtlsd-")


def free_port():
    for _ in range(50):
        p = random.randint(28100, 28900)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise SystemExit("FAIL: no free port")


PORT = free_port()
state = {"dir": None}


def stop():
    if state["dir"]:
        subprocess.run([MONGOD, "--dbpath", state["dir"], "--shutdown"], capture_output=True, timeout=60)
        state["dir"] = None


def start(server_pem=None, ca_for_clients=None):
    """mongod with TLS (requireTLS) presenting server_pem; ca_for_clients: client certificates required, signed by
    that CA. server_pem None: mongod without TLS. True when it started. MongoDB 8 needs a chain of trust (tlsCAFile)
    with TLS: without client certificates it is the server's own certificate, and clients need none."""
    stop()
    d = tempfile.mkdtemp(dir=T)
    args = [MONGOD, "--dbpath", d, "--port", str(PORT), "--bind_ip", "127.0.0.1", "--fork",
            "--logpath", os.path.join(d, "mongod.log")]
    if server_pem:
        args += ["--tlsMode", "requireTLS", "--tlsCertificateKeyFile", server_pem]
        if ca_for_clients:
            args += ["--tlsCAFile", ca_for_clients]
        else:
            own = server_pem[:-4] + "-chain.pem"
            text = open(server_pem, encoding="utf-8").read()
            M.write(T, os.path.basename(own), text[:text.index("-----END CERTIFICATE-----") + 26])
            args += ["--tlsCAFile", own, "--tlsAllowConnectionsWithoutCertificates"]
    r = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        try:
            log = open(os.path.join(d, "mongod.log"), encoding="utf-8", errors="replace").read()[-600:]
        except OSError:
            log = r.stdout[-600:]
        print(f"     (mongod did not start with this certificate: {log.strip()[-300:]})")
        return False
    state["dir"] = d
    for _ in range(60):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", PORT)) == 0:
                return True
        time.sleep(0.5)
    return True


def check(ca="", client="", tls="1", plain="0", server_pem=None, started=True):
    env = {"MONGO_HOST": HOST, "MONGO_PORT": str(PORT), "MONGO_TLS": tls, "MONGO_TLS_CA_FILE": ca,
           "MONGO_TLS_CERT_KEY_FILE": client, "MONGO_ALLOW_PLAINTEXT": plain}
    if started:
        return MT.check(env.get, connect_to=("127.0.0.1", PORT), timeout=8)
    lst = M.Listener(server_pem)              # mongod refused this certificate: the same certificate, presented
    try:
        return MT.check(env.get, connect_to=("127.0.0.1", lst.port), timeout=8)
    finally:
        lst.close()


def codes(r, kind="problems"):
    return [x["code"] for x in r[kind]]


def server(name, key, cert):
    return M.write(T, name + ".pem", M.pem_cert(cert) + M.pem_key(key), 0o600)


try:
    # 1. good self-signed, IP SAN
    k = M.new_key()
    c = M.new_cert(k, "mongo.example.org", ips=[HOST])
    srv = server("good", k, c)
    ca = M.write(T, "good-ca.pem", M.pem_cert(c))
    up = start(srv)
    ok("mongod starts with TLS and a good self-signed certificate", up)
    r = check(ca)
    ok("a good self-signed certificate with an IP SAN: the rules are met", r["ok"] and not r["warnings"],
       str(r["problems"] + r["warnings"]))
    try:
        from pymongo import MongoClient
        mc = MongoClient(host="127.0.0.1", port=PORT, tls=True, tlsCAFile=ca, tlsAllowInvalidHostnames=True,
                         serverSelectionTimeoutMS=8000)
        pong = mc.admin.command("ping").get("ok") == 1
        mc.close()
    except Exception as e:  # noqa: BLE001
        pong = f"{type(e).__name__}: {e}"
    ok("...and a client reaches that mongod over TLS with the CA file", pong is True, str(pong))
    # 6. a CA file with a private key (the server's own key copied in)
    r = check(M.write(T, "ca-with-key.pem", M.pem_cert(c) + M.pem_key(k)))
    ok("a CA file holding a private key: a warning (ca_has_key), nothing stops",
       r["ok"] and codes(r, "warnings") == ["ca_has_key"], str(r["problems"] + r["warnings"]))
    # 2. wrong SAN
    k2 = M.new_key()
    c2 = M.new_cert(k2, "mongo.example.org", ips=["10.0.0.6"])
    up = start(server("wrongsan", k2, c2))
    r = check(M.write(T, "wrongsan-ca.pem", M.pem_cert(c2)), server_pem=os.path.join(T, "wrongsan.pem"), started=up)
    ok("a wrong SAN: refused (san_mismatch)", codes(r) == ["san_mismatch"], str(r["problems"]))
    # 3. expired
    k3 = M.new_key()
    c3 = M.new_cert(k3, "mongo.example.org", ips=[HOST], days_from=-400, days_to=-2)
    up = start(server("expired", k3, c3))
    r = check(M.write(T, "expired-ca.pem", M.pem_cert(c3)), server_pem=os.path.join(T, "expired.pem"), started=up)
    ok("an expired certificate: refused (expired)" + ("" if up else " (mongod would not start with it; same certificate "
       "checked on a listener)"), codes(r) == ["expired"], str(r["problems"]))
    # 4. expires in 10 days
    k4 = M.new_key()
    c4 = M.new_cert(k4, "mongo.example.org", ips=[HOST], days_to=10)
    up = start(server("soon", k4, c4))
    r = check(M.write(T, "soon-ca.pem", M.pem_cert(c4)), server_pem=os.path.join(T, "soon.pem"), started=up)
    ok("a certificate that expires in 10 days: allowed with a warning (expires_soon)",
       r["ok"] and codes(r, "warnings") == ["expires_soon"], str(r["problems"] + r["warnings"]))
    # 5. 1024-bit RSA
    k5 = M.new_key("rsa", 1024)
    c5 = M.new_cert(k5, "mongo.example.org", ips=[HOST])
    up = start(server("weak", k5, c5))
    r = check(M.write(T, "weak-ca.pem", M.pem_cert(c5)), server_pem=os.path.join(T, "weak.pem"), started=up)
    ok("a 1024-bit RSA key: a warning (weak_key), nothing stops" + ("" if up else " (mongod would not start with it; "
       "same certificate checked on a listener)"), r["ok"] and codes(r, "warnings") == ["weak_key"],
       str(r["problems"] + r["warnings"]))
    # 7-8. client certificates required
    cak = M.new_key()
    cac = M.new_cert(cak, "Example Test CA", days_to=3650)
    ca_own = M.write(T, "own-ca.pem", M.pem_cert(cac))
    sk = M.new_key()
    sc = M.new_cert(sk, "mongo.example.org", ips=[HOST], issuer=cac, issuer_key=cak, ca=False)
    ck = M.new_key()
    cc = M.new_cert(ck, "lookingglass.example.org", issuer=cac, issuer_key=cak, ca=False)
    up = start(server("signed", sk, sc), ca_for_clients=ca_own)
    ok("mongod starts requiring client certificates", up)
    good_client = M.write(T, "client.pem", M.pem_cert(cc) + M.pem_key(ck), 0o600)
    r = check(ca_own, good_client)
    ok("a good client key file (its own key, mode 600, the service's user): the rules are met", r["ok"],
       str(r["problems"] + r["warnings"]))
    try:
        from pymongo import MongoClient
        mc = MongoClient(host="127.0.0.1", port=PORT, tls=True, tlsCAFile=ca_own, tlsCertificateKeyFile=good_client,
                         tlsAllowInvalidHostnames=True, serverSelectionTimeoutMS=8000)
        pong = mc.admin.command("ping").get("ok") == 1
        mc.close()
    except Exception as e:  # noqa: BLE001
        pong = f"{type(e).__name__}: {e}"
    ok("...and a client reaches that mongod with the client certificate", pong is True, str(pong))
    r = check(ca_own, M.write(T, "client-644.pem", M.pem_cert(cc) + M.pem_key(ck), 0o644))
    ok("a client key file at mode 644: refused (client_mode)", codes(r) == ["client_mode"], str(r["problems"]))
    r = check(ca_own, M.write(T, "client-mismatch.pem", M.pem_cert(cc) + M.pem_key(M.new_key()), 0o600))
    ok("a client key that is not its certificate's: refused (client_key_mismatch)",
       codes(r) == ["client_key_mismatch"], str(r["problems"]))
    # 9. plain text
    up = start(None)
    ok("mongod starts without TLS", up)
    r = check(tls="0")
    ok("plain text to a MongoDB on another computer without MONGO_ALLOW_PLAINTEXT=1: refused (plaintext)",
       codes(r) == ["plaintext"] and not r["ok"], str(r["problems"]))
    r = check(tls="0", plain="1")
    ok("...allowed with MONGO_ALLOW_PLAINTEXT=1", r["ok"] and not r["problems"], str(r["problems"]))
    r = check(ca)
    ok("MONGO_TLS=1 against a mongod without TLS: refused (unreachable over TLS)", codes(r) == ["unreachable"],
       str(r["problems"]))
finally:
    stop()
    shutil.rmtree(T, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
