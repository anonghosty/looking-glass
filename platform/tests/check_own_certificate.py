#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The tools and the security retest accept this installation's own HTTPS certificate and no other
(tools/local_service.py own_https): with a bought certificate, data/tls/cert.pem also holds its issuers, and another
certificate of the same issuer must be refused before the automation key or anything else is sent.
Made-up certificates, small HTTPS listeners on 127.0.0.1 that note every byte they are sent.
Run: .venv/bin/python -B tests/check_own_certificate.py"""
import http.server
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import lgauth  # noqa: E402, F401  (its urlopen asks only an address named for the run: ask() names each listener in LG_PORT)
import local_service as LS  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


if not shutil.which("openssl"):
    print("FAIL: the openssl command is needed (install.sh installs it)")
    sys.exit(1)

T = tempfile.mkdtemp(prefix="lg-own-cert-")
PLAT = os.path.join(T, "platform")
os.makedirs(os.path.join(PLAT, "data", "tls"))
CERT = os.path.join(PLAT, "data", "tls", "cert.pem")
KEY = "made-up-automation-key"
with open(os.path.join(PLAT, "data", "automation.key"), "w") as fh:
    fh.write(KEY + "\n")
P = lambda n: os.path.join(T, n)      # noqa: E731


def q(*a):
    subprocess.run(["openssl", *a], check=True, capture_output=True)


def own_signed(n, cn):
    q("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", P(n + ".key"), "-out", P(n + ".pem"), "-days", "2",
      "-subj", f"/CN={cn}")


def signed(n, cn, ca, ext=()):
    q("req", "-newkey", "rsa:2048", "-nodes", "-keyout", P(n + ".key"), "-out", P(n + ".csr"), "-subj", f"/CN={cn}")
    q("x509", "-req", "-in", P(n + ".csr"), "-CA", P(ca + ".pem"), "-CAkey", P(ca + ".key"), "-CAcreateserial",
      "-out", P(n + ".pem"), "-days", "2", *ext)


def installed(*names):
    with open(CERT, "w") as out:
        out.write("".join(open(P(n + ".pem")).read() for n in names))


class Service:
    """A listener on 127.0.0.1 presenting a certificate (none: plain http); got: every request it was sent."""

    def __init__(self, name=None):
        got = self.got = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                got.append(str(self.headers))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        class S(http.server.HTTPServer):
            def handle_error(self, *a):              # a refused handshake
                pass
        self.srv = S(("127.0.0.1", 0), H)
        if name:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(P(name + ".pem"), P(name + ".key"))
            self.srv.socket = ctx.wrap_socket(self.srv.socket, server_side=True)
        self.t = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.t.start()

    def close(self):
        self.srv.shutdown()
        self.t.join(5)
        self.srv.server_close()


def ask(name):
    """(the answer or the refusal, what the listener was sent) through install_opener(), as the tools ask."""
    s = Service(name)
    os.environ["LG_PORT"] = str(s.srv.server_address[1])
    try:
        LS.install_opener()
        try:
            with urllib.request.urlopen(LS.base() + "/api/clock", timeout=10) as r:
                return r.read().decode(), s.got
        except urllib.error.URLError as e:
            return e, s.got
    finally:
        s.close()


try:
    LS.PLATFORM, LS.CERT = PLAT, CERT
    with open(P("ca.ext"), "w") as fh:
        fh.write("basicConstraints=critical,CA:TRUE\nkeyUsage=keyCertSign\n")
    own_signed("root", "made-up root")
    signed("inter", "made-up issuer", "root", ("-extfile", P("ca.ext")))
    signed("own", "lg.example.org", "inter")
    signed("other", "other.example.org", "inter")
    signed("renewed", "lg.example.org", "inter")
    own_signed("self", "lg.example.org")
    own_signed("self2", "lg.example.org")

    print("1. a bought certificate, installed with its chain")
    installed("own", "inter")
    a, got = ask("own")
    ok("its own certificate: answered, with the automation key", a == "ok" and len(got) == 1 and KEY in got[0], (a, got))
    a, got = ask("other")
    ok("another certificate of the same issuer: refused", isinstance(a, urllib.error.URLError), a)
    ok("...and nothing was sent to it, the automation key included", got == [], got)
    ok("...in words that name the file and the way out", "data/tls/cert.pem" in str(a) and "deploy/reload.sh" in str(a), a)
    installed("renewed", "inter")
    a, got = ask("own")
    ok("the file already renewed, the service still showing the old one: refused until it is reloaded",
       isinstance(a, urllib.error.URLError) and "deploy/reload.sh" in str(a) and got == [], (a, got))
    installed("own", "inter", "root")
    a, got = ask("other")
    ok("the root in the file as well: still refused", isinstance(a, urllib.error.URLError) and got == [], (a, got))

    print("2. an own certificate authority's certificate, without its chain; a self-signed one; plain http")
    installed("own")
    ok("the certificate alone in the file: answered", ask("own")[0] == "ok")
    installed("self")
    ok("self-signed: answered", ask("self")[0] == "ok")
    a, got = ask("self2")
    ok("another self-signed one with the same name: refused, nothing sent",
       isinstance(a, urllib.error.URLError) and got == [], (a, got))
    with open(CERT, "w") as fh:
        fh.write("not a certificate\n")
    try:
        a = ask("self")
    except ssl.SSLError as e:
        a = e
    ok("a file without a certificate: stops, never an unchecked connection", isinstance(a, ssl.SSLError), a)
    os.remove(CERT)
    ok("no certificate file: http, answered", LS.base().startswith("http://") and ask(None)[0] == "ok")

    print("3. one rule")
    with open(os.path.join(HERE, "security_testing", "security_retest.py"), encoding="utf-8") as fh:
        src = fh.read()
    ok("security_retest.py makes its four https connections with own_https and trusts nothing by itself",
       src.count("local_service.own_https(CERT)") == 4
       and not re.search(r"create_default_context|HTTPSHandler|SSLContext|PARTIAL_CHAIN", src))
finally:
    os.environ.pop("LG_PORT", None)
    shutil.rmtree(T, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
