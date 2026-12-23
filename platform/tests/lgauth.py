# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Lets the check scripts on this computer call the Looking Glass API now that every page needs a login.

`import lgauth` (first, before other urllib use):
* adds the automation key from data/automation.key to every request to 127.0.0.1 (X-LG-Automation), which is asked
  directly, never through a proxy (tools/local_service.py own_opener).
* requests written as http://127.0.0.1:5000 or http://localhost:5000 go to this installation's port (LG_PORT in
  the environment or .env: never a default; not set, no service is asked and require_server() skips; the live ports
  5000 and 5001 are refused, exit 3, unless LG_TEST_SYSTEM=1: tests/db_target.py), and to https:// when HTTPS is on
  (data/tls/cert.pem, see gunicorn.conf.py), trusting the local certificate.
* an address on this computer is asked only when it was named for the run or its service is shown to be this
  installation's own (check_address below); otherwise the check stops with exit 77 and says why."""
import os
import ssl
import urllib.error
import urllib.request

_D = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
try:
    with open(os.path.join(_D, "automation.key")) as _f:
        KEY = _f.read().strip()
except OSError:
    KEY = ""
_CERT = os.path.join(_D, "tls", "cert.pem")


import sys as _sys  # noqa: E402
_sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db_target  # noqa: E402  (tests/db_target.py: LG_PORT, never a default; the live ports 5000/5001 refused)
_sys.path.append(os.path.join(_D, "..", "tools"))
import local_service  # noqa: E402


def _port():
    """LG_PORT (environment, else .env) as text; "" when not set: then no service is asked (require_server: skipped)."""
    p = db_target.web_port(need=False, base=os.path.join(_D, ".."))
    return str(p) if p is not None else ""


PORT = _port()
TLS = os.path.exists(_CERT)
_ctx = None
if TLS:
    _ctx = ssl.create_default_context(cafile=_CERT)
    _ctx.check_hostname = False          # the certificate may name the machine, not 127.0.0.1
    # the server's own certificate is trusted by itself: a bought one comes with its chain but not its root (2026-11-15:
    # the self-signed case worked, a domain certificate failed "unable to get issuer certificate")
    _ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN

_opener = local_service.own_opener(*([urllib.request.HTTPSHandler(context=_ctx)] if _ctx else []), key=KEY)
# X-Forwarded-For: behind a reverse proxy (TRUST_PROXY=1) the app refuses direct requests that do not say who the
# visitor is (proxy_guard.py); these checks run on this computer. Without TRUST_PROXY the header is ignored.
_opener.addheaders = [("User-Agent", "LookingGlass-checks"), ("X-Forwarded-For", "127.0.0.1")]
urllib.request.install_opener(_opener)

_orig = urllib.request.urlopen


# LG_PORT not set: BASE names port 0, which no service has; asking it is SKIPPED in words (check_address)
NO_PORT = "http://127.0.0.1:0"
BASE = (("https" if TLS else "http") + f"://127.0.0.1:{PORT}") if PORT else NO_PORT


def _local_tls(url):
    if not PORT:
        return url                       # LG_PORT not set: nothing is mapped; check_address refuses 5000 itself
    for p in ("http://127.0.0.1:5000", "http://localhost:5000"):
        if url.startswith(p):
            return BASE + url[len(p):]
    return url


# Which service on this computer a check may ask. An address on this computer is asked only when
#   * it was named for this run in the environment (LG_PORT, LG_BASE, LG_SIGNED_OUT_BASE, LG_BROWSER_BASE), or
#   * the service there accepts this installation's own automation key (data/automation.key), so it reads this
#     installation's data/, or
#   * the check started that service itself with a key of its own (own_service), and the service accepts that key.
# The port in .env alone names no service: anything else answering there is not asked, the check
# stops before its first request with exit 77 and says why (with LG_NO_SKIP=1 the suite counts that as a failure).
_NAMED_VARS = ("LG_PORT", "LG_BASE", "LG_SIGNED_OUT_BASE", "LG_BROWSER_BASE")
_ALLOWED = {}            # "host:port" on this computer -> why it may be asked
_OWN_KEYS = {}           # "host:port" -> the key of a service the check started itself (own_service)


def _where(url):
    """'host:port' when the address is on this computer (127.x, localhost, ::1), else None."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        port = u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        return None
    if host == "localhost":
        host = "127.0.0.1"
    if host == "::1":
        return f"[::1]:{port}"
    return f"{host}:{port}" if host.startswith("127.") else None


def _named():
    out = set()
    if os.environ.get("LG_PORT", "").strip():
        out.add("127.0.0.1:" + os.environ["LG_PORT"].strip())
    for v in _NAMED_VARS[1:]:
        w = _where(os.environ.get(v, "").strip())
        if w:
            out.add(w)
    return out


def _answers_as_own(base, key):
    """True when the service at base answers /api/me as this installation's automation (it holds the same key); False
    when it answers otherwise. No answer at all (nothing listens, a broken connection) raises that error."""
    import json
    if not key:
        return False
    req = urllib.request.Request(base.rstrip("/") + "/api/me", headers={"X-LG-Automation": key})
    try:
        with _orig(req, timeout=10) as r:                                   # nosec B310  an address on this computer
            return (json.loads(r.read(20000) or b"{}") or {}).get("user") == "automation"
    except urllib.error.HTTPError:
        return False
    except ValueError:
        return False


def check_address(url):
    """Before a check asks an address on this computer: True when it may (see above); exit 77 in words when something
    answers there that is not named for this run and not shown to be this installation's own service. Raises the
    connection error when nothing answers there (no request was sent)."""
    import sys
    w = _where(url)
    why = db_target.url_refusal(url) if w else ""
    if why:                              # a live service port (5000, 5001) on this computer: refused (exit 3)
        db_target.refuse(why)
    if w == "127.0.0.1:0":               # BASE without LG_PORT (NO_PORT): nothing is asked
        db_target.skip(db_target.NOT_SET_WEB)
    if w is None or w in _ALLOWED:
        return True
    if w in _named():
        _ALLOWED[w] = "named for this run"
        return True
    from urllib.parse import urlsplit
    u = urlsplit(url)
    base = f"{u.scheme}://{u.netloc}"
    if _answers_as_own(base, _OWN_KEYS.get(w) or KEY):
        _ALLOWED[w] = "the service accepts the key"
        return True
    print(f"SKIPPED: not asking {base}: no address was named for this run ({', '.join(_NAMED_VARS)} in the environment) "
          "and the service answering there did not accept this installation's automation key, so it is not shown to be "
          "this installation's own service")
    sys.stdout.flush()
    sys.exit(77)


def own_service(base, key):
    """A check that starts a throwaway copy of the service itself names it here with the copy's own key; the copy is
    asked once it accepts that key."""
    w = _where(base)
    if w:
        _OWN_KEYS[w] = key


def urlopen(url, *a, **kw):
    if TLS or PORT != "5000":
        if isinstance(url, str):
            url = _local_tls(url)
        elif isinstance(url, urllib.request.Request) and _local_tls(url.full_url) != url.full_url:
            url.full_url = _local_tls(url.full_url)
    check_address(url if isinstance(url, str) else url.full_url)
    return _orig(url, *a, **kw)


urllib.request.urlopen = urlopen


def replay_day(base=None, path="/api/svc/clock", timeout=60):
    """The day the running service replays (its clock's replay_day), the default day of the checks that compare it
    with MongoDB. Not "yesterday UTC": from 00:00 UTC until that day's reports are in, the service still replays the
    day before by design, and those checks could not run for hours every night (2026-11-27)."""
    import json
    return json.load(urlopen((base or BASE).rstrip("/") + path, timeout=timeout))["replay_day"]


def require_server(timeout=4):
    """For checks that call the running service: without one (a fresh clone, CI) they are SKIPPED (exit 77), not
    crashed with a connection error (review 2026-11-13). With the service up, nothing changes."""
    import sys
    if not PORT:
        db_target.skip(db_target.NOT_SET_WEB)
    try:
        urlopen(BASE + "/healthz", timeout=timeout).read()
    except Exception as exc:  # noqa: BLE001  any reason is "not running" here; the name says which
        print(f"SKIPPED: needs the running Looking Glass service at {BASE}, which did not answer ({exc.__class__.__name__})")
        sys.exit(77)
