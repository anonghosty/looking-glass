# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""This installation's own running service, for the operator tools that ask it (tools/check_reports.py,
tools/malpedia_check.py). They run on the server, a live one too, outside the test suite and its port rule
(tests/db_target.py is never used here):
  port()             LG_PORT as the service takes it: the environment, then <platform>/.env, else the platform's own
                     default (app.py: 5000)
  base()             https:// when HTTPS is on (data/tls/cert.pem), else http://, at 127.0.0.1:<port>: this computer only
  install_opener()   every urllib request then carries this installation's automation key (data/automation.key; the
                     service accepts it from this computer only) and trusts the installation's own certificate
Only the standard library."""
import os
import ssl
import urllib.request

PLATFORM = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PORT = "5000"          # the platform's own default (app.py), as the running service takes it
CERT = os.path.join(PLATFORM, "data", "tls", "cert.pem")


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


def install_opener():
    try:
        with open(os.path.join(PLATFORM, "data", "automation.key")) as fh:
            key = fh.read().strip()
    except OSError:
        key = ""
    ctx = None
    if os.path.exists(CERT):
        ctx = ssl.create_default_context(cafile=CERT)
        ctx.check_hostname = False                     # the certificate may name the machine, not 127.0.0.1
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx)) if ctx else urllib.request.build_opener()
    op.addheaders = ([("X-LG-Automation", key)] if key else []) + [("User-Agent", "LookingGlass-tools"),
                                                                   ("X-Forwarded-For", "127.0.0.1")]
    urllib.request.install_opener(op)
    return op
