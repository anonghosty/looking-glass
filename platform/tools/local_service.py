# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""This installation's own running service, for the operator tools that ask it (tools/check_reports.py,
tools/malpedia_check.py). They run on the server, a live one too, outside the test suite and its port rule
(tests/db_target.py is never used here):
  port()             LG_PORT as the service takes it: the environment, then <platform>/.env, else the platform's own
                     default (app.py: 5000)
  base()             https:// when HTTPS is on (data/tls/cert.pem), else http://, at 127.0.0.1:<port>: this computer only
  install_opener()   every urllib request to 127.0.0.1 then carries this installation's automation key
                     (data/automation.key) and accepts the installation's own certificate only
  own_https()        that acceptance rule, one place for these tools and security_testing/security_retest.py
  own_opener()       the urllib opener of both and of tests/lgauth.py: 127.0.0.1 is asked directly, never through a proxy,
                     and only there goes the key
Only the standard library."""
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request

PLATFORM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PORT = "5000"          # the platform's own default (app.py), as the running service takes it
CERT = os.path.join(PLATFORM, "data", "tls", "cert.pem")
KEY_HEADER = "X-lg-automation"          # as urllib writes a header's name


def port():
    v = (os.environ.get("LG_PORT") or "").strip()
    if v:
        return v
    try:
        with open(os.path.join(PLATFORM, ".env"), encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s.startswith("LG_PORT="):
                    return s.split("=", 1)[1].strip().strip("'\"") or DEFAULT_PORT
    except OSError:
        pass
    return DEFAULT_PORT


def base():
    return ("https" if os.path.exists(CERT) else "http") + f"://127.0.0.1:{port()}"


def _own_certificate(path):
    """The certificate this installation serves (DER): the first in the file. A bought one is followed by its issuers,
    which are never trusted here: any other certificate they signed would be accepted with them."""
    begin, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    a = text.find(begin)
    b = text.find(end, a)
    if a < 0 or b < 0:
        raise ssl.SSLError(f"no certificate in {path}")
    return ssl.PEM_cert_to_DER_cert(text[a:b + len(end)])


class _OwnHTTPS(urllib.request.HTTPSHandler):
    def https_open(self, req):
        try:
            return super().https_open(req)
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLCertVerificationError):
                raise urllib.error.URLError(
                    "the service's certificate is refused: only the first certificate in data/tls/cert.pem is accepted "
                    f"({e.reason.verify_message}). Nothing was sent. After a certificate change, reload the service "
                    "(deploy/reload.sh)") from e
            raise


def own_https(path):
    """The urllib handler for https to this installation's own service. The one certificate of _own_certificate() is all
    it trusts, so TLS itself refuses any other during the handshake, before a request is sent; its dates are checked,
    its name is not (it may name the machine, not 127.0.0.1)."""
    ctx = ssl.create_default_context(cadata=_own_certificate(path))
    ctx.check_hostname = False
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN          # trusted by itself: its issuer is not asked for
    return _OwnHTTPS(context=ctx)


def _host(req):
    return urllib.parse.urlsplit(req.full_url).hostname


class _OwnDirect(urllib.request.ProxyHandler):
    """The proxy settings of the environment (http_proxy, https_proxy) for every address but this computer's own:
    through a proxy, 127.0.0.1 would be the proxy's computer."""
    def __init__(self, own):
        super().__init__()
        self.own = {"127.0.0.1", *own}

    def proxy_open(self, req, proxy, kind):
        return None if _host(req) in self.own else super().proxy_open(req, proxy, kind)


class _OwnKey(urllib.request.BaseHandler):
    """The automation key on a request to 127.0.0.1, and on no other. urllib asks this again for the request a redirect
    makes, which it gives the first one's own headers: there the key is taken off."""
    def __init__(self, key):
        self.key = key

    def http_request(self, req):
        if _host(req) != "127.0.0.1":
            req.remove_header(KEY_HEADER)
        elif not req.has_header(KEY_HEADER):
            req.add_unredirected_header(KEY_HEADER, self.key)
        return req

    https_request = http_request


def own_opener(*handlers, key="", own=()):
    """own: further addresses of this computer, asked directly too, without the key."""
    return urllib.request.build_opener(_OwnDirect(own), *([_OwnKey(key)] if key else []), *handlers)


def install_opener():
    try:
        with open(os.path.join(PLATFORM, "data", "automation.key")) as fh:
            key = fh.read().strip()
    except OSError:
        key = ""
    op = own_opener(*([own_https(CERT)] if os.path.exists(CERT) else []), key=key)
    op.addheaders = [("User-Agent", "LookingGlass-tools"), ("X-Forwarded-For", "127.0.0.1")]
    urllib.request.install_opener(op)
    return op
