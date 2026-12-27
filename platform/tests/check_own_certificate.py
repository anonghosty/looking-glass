#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The tools and the security retest accept this installation's own HTTPS certificate and no other
(tools/local_service.py own_https): with a bought certificate, data/tls/cert.pem also holds its issuers, and another
certificate of the same issuer must be refused before the automation key or anything else is sent.
A proxy set in the environment is never asked for this installation's own address, and no other host is sent the key,
nor is it carried to one by a redirect (own_opener).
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
    """A listener on this computer presenting a certificate (none: plain http); to: the address it redirects every request
    to; got: the headers of every request it was sent, lines: its first line; met: every connection."""

    def __init__(self, name=None, host="127.0.0.1", to=""):
        got, met, lines = self.got, self.met, self.lines = [], [], []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                got.append(str(self.headers))
                lines.append(self.requestline)
                self.send_response(302 if to else 200)
                if to:
                    self.send_header("Location", to)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        class S(http.server.HTTPServer):
            def verify_request(self, *a):            # called once for every connection
                met.append(1)
                return True

            def handle_error(self, *a):              # a refused handshake
                pass
        self.srv = S((host, 0), H)
        if name:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2      # never an old TLS, even in a test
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

    print("3. a proxy set in the environment")
    proxy = Service()
    names = ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
    before = {k: os.environ.pop(k) for n in names for k in (n, n.upper()) if k in os.environ}
    os.environ["http_proxy"] = os.environ["https_proxy"] = f"http://127.0.0.1:{proxy.srv.server_address[1]}"
    try:
        a, got = ask(None)
        ok("http: the installation gets the request with its key, the proxy no connection",
           a == "ok" and len(got) == 1 and KEY in got[0] and proxy.met == [], (a, len(got), len(proxy.met)))
        installed("self")
        a, got = ask("self")
        ok("https: the same", a == "ok" and len(got) == 1 and KEY in got[0] and proxy.met == [], (a, len(got), len(proxy.met)))
        with LS.own_opener().open("http://lg.example.org/", timeout=10) as r:
            r.read()
        ok("any other address is still asked through the proxy", len(proxy.met) == 1 and proxy.lines == ["GET http://lg.example.org/ HTTP/1.1"], (len(proxy.met), proxy.lines))
        lan = Service(host="127.0.0.2")            # stands for this server's address on the network
        with LS.own_opener(key=KEY, own=["127.0.0.2"]).open(f"http://127.0.0.2:{lan.srv.server_address[1]}/", timeout=10) as r:
            r.read()
        lan.close()
        ok("a further address of this computer (own): asked directly, without the key",
           len(proxy.met) == 1 and len(lan.got) == 1 and KEY not in lan.got[0], (len(proxy.met), lan.got))
        for k in ("http_proxy", "https_proxy"):
            del os.environ[k]
        os.remove(CERT)

        print("4. the key goes to 127.0.0.1 only")
        for name in (None, "self"):
            scheme = "https" if name else "http"
            if name:
                installed(name)
            other = Service(name, host="127.0.0.2")
            there = f"{scheme}://127.0.0.2:{other.srv.server_address[1]}/"
            own = Service(name, to=there)
            op = LS.install_opener()
            try:
                op.open(there, timeout=10).close()
                ok(f"{scheme}: another host is asked without the key", len(other.got) == 1 and KEY not in other.got[0], other.got)
                for how, headers in (("the opener's", {}), ("given with the request", {"X-LG-Automation": KEY})):
                    own.got.clear()
                    other.got.clear()
                    op.open(urllib.request.Request(f"{scheme}://127.0.0.1:{own.srv.server_address[1]}/", headers=headers), timeout=10).close()
                    ok(f"{scheme}: 127.0.0.1 gets the key ({how}); the other host it sends on to is asked without it",
                       len(own.got) == 1 and KEY in own.got[0] and len(other.got) == 1 and KEY not in other.got[0], (own.got, other.got))
            finally:
                own.close()
                other.close()
    finally:
        for k in ("http_proxy", "https_proxy"):
            os.environ.pop(k, None)
        os.environ.update(before)
        proxy.close()

    print("5. one rule")
    with open(os.path.join(HERE, "security_testing", "security_retest.py"), encoding="utf-8") as fh:
        src = fh.read()
    ok("security_retest.py makes its four https connections with own_https and trusts nothing by itself",
       src.count("local_service.own_https(CERT)") == 4
       and not re.search(r"create_default_context|HTTPSHandler|SSLContext|PARTIAL_CHAIN", src))
    ok("...and opens nothing but through own_opener", src.count("local_service.own_opener(") == 4
       and not re.search(r"build_opener|ProxyHandler|X-LG-Automation", src))
finally:
    os.environ.pop("LG_PORT", None)
    shutil.rmtree(T, ignore_errors=True)
print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
