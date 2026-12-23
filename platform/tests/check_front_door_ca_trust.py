#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG_FRONT_DOOR_CA of tests/check_front_door_not_local.py: the front-door check trusts a given CA (an internal
install's own, as Caddy's `tls internal`) for its front-door requests, and keeps checking the host name. No network: a
made-up CA and certificates are made at run time (the cryptography package) in a temp folder, and small HTTPS servers
on 127.0.0.1 answer /login (200) and the reset POST (403). The check runs from a copy of itself and tests/db_target.py
in that folder (no .env there, so no LG_PORT is read: its step 3 is left out and it exits 77 when steps 1-2 pass).

1. Without LG_FRONT_DOOR_CA: step 1 fails with CERTIFICATE_VERIFY_FAILED (the made-up CA is in no system store).
2. With it: step 1 gets 200, step 2 is refused 403, exit 77.
3. Refused (exit 3, "REFUSED: LG_FRONT_DOOR_CA ..."), before any request: a missing file, files that hold no
   certificate (text, a private key, a broken PEM block), and an unreadable file.
4. The host name is still checked: a certificate of the same CA for another name fails (mismatch).
5. The temp folder is removed: nothing of this check is left in TMPDIR.
No database. Run: .venv/bin/python tests/check_front_door_ca_trust.py"""
import datetime
import http.server
import ipaddress
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
PREFIX = "lg-fdca-"
RESET = "/api/selftest/reset-login-counters"
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:900]}]" if info != "" and not cond else ""),
          flush=True)


def write(folder, name, data, mode=0o600):
    p = os.path.join(folder, name)
    with open(p, "wb") as fh:
        fh.write(data)
    os.chmod(p, mode)
    return p


def pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def make_certs(folder):
    """A made-up CA, a server certificate of it for 127.0.0.1, and one for another name: {name: path}."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Looking Glass made-up front-door CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=2))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    out = {"ca": write(folder, "ca.pem", ca.public_bytes(serialization.Encoding.PEM), 0o644)}

    def leaf(name, sans):
        key = ec.generate_private_key(ec.SECP256R1())
        c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
             .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                          data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                          crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
             .add_extension(x509.SubjectAlternativeName(sans), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
             .sign(ca_key, hashes.SHA256()))
        return (write(folder, f"{name}.pem", c.public_bytes(serialization.Encoding.PEM)),
                write(folder, f"{name}.key", pem_key(key)))

    out["good"] = leaf("door", [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    out["other"] = leaf("other", [x509.DNSName("other.example.org")])
    out["text"] = write(folder, "text.pem", b"this is a note, not a certificate\n")
    out["key"] = write(folder, "key.pem", pem_key(ca_key))
    out["broken"] = write(folder, "broken.pem", b"-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n"
                                                b"-----END CERTIFICATE-----\n")
    out["unreadable"] = write(folder, "unreadable.pem", open(out["ca"], "rb").read(), 0o000)
    out["missing"] = os.path.join(folder, "no-such-ca.pem")
    return out


class Door(http.server.BaseHTTPRequestHandler):
    hits = None                                  # each server's own list, set in serve()

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.hits.append(("GET", self.path))
        self._send(200 if self.path == "/login" else 404, b'{"status": "up"}')

    def do_POST(self):
        self.hits.append(("POST", self.path))
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._send(403 if self.path == RESET else 404, b'{"error": "forbidden"}')

    def log_message(self, *_a):
        pass


class Quiet(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):     # a client that gives up on the certificate: no traceback
        pass


def serve(cert, key):
    hits = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = Quiet(("127.0.0.1", 0), type("D", (Door,), {"hits": hits}))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    return srv, hits


DROP = {"LG_FRONT_DOOR_URL", "LG_FRONT_DOOR_CA", "LG_PORT", "LG_LIVE_READONLY", "LG_TEST_SYSTEM", "SSL_CERT_FILE",
        "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE"}


def run_check(work, port, ca=None):
    env = {k: v for k, v in os.environ.items() if k not in DROP and not k.lower().endswith("_proxy")}
    env.update(LG_FRONT_DOOR_URL=f"https://127.0.0.1:{port}", PYTHONDONTWRITEBYTECODE="1", NO_PROXY="*", no_proxy="*")
    if ca is not None:
        env["LG_FRONT_DOOR_CA"] = ca
    p = subprocess.run([sys.executable, "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                        os.path.join(work, "tests", "check_front_door_not_local.py")],
                       env=env, cwd=work, capture_output=True, text=True, timeout=180)
    return p.returncode, p.stdout + p.stderr


def row(out, label):
    """'ok' or 'FAIL' for the check's row that starts with label, else None."""
    m = re.search(r"^  (ok|FAIL) +" + re.escape(label), out, re.M)
    return m.group(1) if m else None


tmp_root = tempfile.gettempdir()
before = {n for n in os.listdir(tmp_root) if n.startswith(PREFIX)}
work = tempfile.mkdtemp(prefix=PREFIX)
servers = []
try:
    os.makedirs(os.path.join(work, "tests", "certs"))
    for f in ("check_front_door_not_local.py", "db_target.py"):
        shutil.copy2(os.path.join(HERE, f), os.path.join(work, "tests", f))
    os.makedirs(os.path.join(work, "tools"))
    shutil.copy2(os.path.join(HERE, "..", "tools", "local_service.py"), os.path.join(work, "tools", "local_service.py"))
    certs = make_certs(os.path.join(work, "tests", "certs"))
    good, good_hits = serve(*certs["good"])
    other, other_hits = serve(*certs["other"])
    servers += [good, other]
    gp, op = good.server_address[1], other.server_address[1]
    HEALTH = "GET /login through the front door: 200"

    print("1. Without LG_FRONT_DOOR_CA: the made-up CA is not trusted")
    rc, out = run_check(work, gp)
    ok("step 1 FAILS (exit 1)", rc == 1 and row(out, HEALTH) == "FAIL", (rc, out[-900:]))
    ok("...with CERTIFICATE_VERIFY_FAILED", "CERTIFICATE_VERIFY_FAILED" in out, out[-900:])
    ok("...and the server saw no request (the handshake stopped it)", not good_hits, good_hits)

    print("2. With LG_FRONT_DOOR_CA = the CA's PEM file: trusted")
    rc, out = run_check(work, gp, certs["ca"])
    ok("step 1 gets 200", row(out, HEALTH) == "ok", out[-900:])
    ok("...step 2's POST is refused 403 as the check expects; 3 of 3 rows pass and it exits 77 (step 3 needs LG_PORT)",
       rc == 77 and "3 of 3 front-door checks passed" in out, (rc, out[-900:]))
    ok("...and the server was asked both (GET /login, POST the reset)",
       ("GET", "/login") in good_hits and ("POST", RESET) in good_hits, good_hits)

    print("3. A file that is no CA certificate is refused before any request")
    as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    cases = [("missing", "a file that does not exist"), ("text", "a text file"), ("key", "a private key's PEM file"),
             ("broken", "a PEM block that is no certificate")]
    cases.append(("unreadable", "an unreadable file (mode 000)") if not as_root
                 else ("missing", "an unreadable file (as root every file is readable: a missing file stands in)"))
    for key, what in cases:
        n = len(good_hits)
        rc, out = run_check(work, gp, certs[key])
        ok(f"{what}: REFUSED, exit 3", rc == 3 and re.search(r"^REFUSED: LG_FRONT_DOOR_CA ", out, re.M) is not None,
           (rc, out[-600:]))
        ok("...before any request (no step printed, the server not asked)",
           "1. The front door answers" not in out and len(good_hits) == n, (good_hits[n:], out[-300:]))
    rc, out = run_check(work, gp, "   ")
    ok("LG_FRONT_DOOR_CA of blanks counts as not set (as without it: step 1 fails, exit 1)",
       rc == 1 and row(out, HEALTH) == "FAIL", (rc, out[-600:]))

    print("4. The host name is still checked")
    rc, out = run_check(work, op, certs["ca"])
    ok("a certificate of the same CA for another name: step 1 FAILS (exit 1)", rc == 1 and row(out, HEALTH) == "FAIL",
       (rc, out[-900:]))
    ok("...on the name (mismatch), not on the CA", "mismatch" in out and "CERTIFICATE_VERIFY_FAILED" in out,
       out[-900:])
    ok("...and that server saw no request", not other_hits, other_hits)
finally:
    for s in servers:
        s.shutdown()
        s.server_close()
    real = os.path.realpath(work)
    if os.path.dirname(real) == os.path.realpath(tmp_root) and os.path.basename(real).startswith(PREFIX):
        shutil.rmtree(real, ignore_errors=True)

print("5. Nothing is left")
ok("the temp folder is removed", not os.path.exists(work), work)
left = sorted({n for n in os.listdir(tmp_root) if n.startswith(PREFIX)} - before)
ok(f"nothing of this check ({PREFIX}*) is left in TMPDIR", not left, left)

print(f"\n{checks - len(fails)}/{checks} front-door CA checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
