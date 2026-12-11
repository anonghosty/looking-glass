#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A request that comes in through the front door (the reverse proxy, or the public address) is never treated as
"this computer". The automation key is accepted from a loopback peer only and the sign-in counters are kept per
address, both by request.remote_addr (auth.py); behind a proxy on the same computer that is right only while
TRUST_PROXY=1 puts the visitor's address there (proxy_guard.py: ForwardedGuard around ProxyFix; covered in-process by
tests/check_proxy_chain.py, check_proxy_client_address.py and check_first_admin_proxy.py). This is the smoke check of
a running installation, for go-live. It reads only: no account, no password, no real key is ever sent, and it holds
no database call (it is on tests/db_target.py LIVE_READONLY_CHECKS).

    LG_FRONT_DOOR_URL=https://lg.example.org  [LG_PORT=<the service's own port>]  python tests/check_front_door_not_local.py
    (or the front door's URL as the first argument; nothing given: SKIPPED, exit 77; there is never a default)

1. The front door answers (/healthz).
2. POST /api/selftest/reset-login-counters through the front door, with a made-up WRONG automation key and
   "X-Forwarded-For: 127.0.0.1" (an outsider claiming to be this computer): refused (401 or 403), nothing cleared.
3. With LG_PORT given (no default; the live ports need LG_LIVE_READONLY=1 for this check, tests/db_target.py): a
   request to the service's own port on this computer WITHOUT X-Forwarded-For is refused with proxy_guard's plain 400
   page while the same request WITH it is answered, which proves TRUST_PROXY=1 is in force there. Without it every
   request through a proxy on this computer would come from 127.0.0.1, "this computer", and this step FAILS and says so.
No page reports the caller's address or whether it counts as this computer without signing in, so step 3 is the proof
of the setting; step 2 proves the key's rule holds at the front door either way."""
import os
import secrets
import ssl
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db_target  # noqa: E402  (LG_PORT: never a default; the live ports by the rule of tests/db_target.py)

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


FRONT = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("LG_FRONT_DOOR_URL", "")).strip().rstrip("/")
if not FRONT:
    db_target.skip("LG_FRONT_DOOR_URL is not set (nor given as the first argument), so no front door is asked. "
                   "Set it to this installation's public address to run this check.")
if not FRONT.startswith(("http://", "https://")):
    db_target.refuse(f"LG_FRONT_DOOR_URL must be an http:// or https:// address, not {FRONT[:80]!r}.")
CTX = ssl.create_default_context()
LOCAL_CTX = ssl.create_default_context()
LOCAL_CTX.check_hostname, LOCAL_CTX.verify_mode = False, ssl.CERT_NONE      # this computer's own port only (step 3)
UA = "LookingGlass-front-door-check"
WRONG_KEY = "made-up-wrong-key-" + secrets.token_hex(8)                     # never this installation's key


def ask(url, method="GET", headers=None, data=None, ctx=None):
    req = urllib.request.Request(url, method=method, data=data, headers=dict({"User-Agent": UA}, **(headers or {})))
    try:
        with urllib.request.urlopen(req, timeout=20, context=ctx or CTX) as r:          # nosec B310  the URL given
            return r.status, r.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(4000).decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        return None, f"{type(e).__name__}: {getattr(e, 'reason', e)}"


print(f"1. The front door answers ({FRONT})")
st, body = ask(FRONT + "/healthz")
ok("GET /healthz through the front door: 200", st == 200, (st, body[:200]))

print("2. An outsider claiming to be this computer, with a wrong key, is refused")
st, body = ask(FRONT + "/api/selftest/reset-login-counters", "POST",
               {"X-LG-Automation": WRONG_KEY, "X-Forwarded-For": "127.0.0.1", "Content-Type": "application/json"}, b"{}")
ok("POST /api/selftest/reset-login-counters with a made-up wrong key and X-Forwarded-For: 127.0.0.1: refused (401 or 403)",
   st in (401, 403), (st, body[:200]))
ok("...and nothing was cleared (no 'cleared' in the answer)", '"cleared"' not in body and '"ok": true' not in body.lower()
   and '"ok":true' not in body.replace(" ", "").lower(), body[:200])

print("3. The service's own port, asked on this computer without X-Forwarded-For: TRUST_PROXY=1 is in force")
port = db_target.web_port(need=False)
if port is None:
    print("  (LG_PORT not given: the setting on the service's own port is not checked; give LG_PORT to check it)")
else:
    # proxy_guard's refusal is the plain 400 page (n22: it names nothing); the proof is the pair: the same request
    # refused 400 without X-Forwarded-For and answered otherwise with it
    got = []                     # the service speaks HTTP or HTTPS on its own port: both are tried, the answer counts
    for scheme in ("http", "https"):
        ctx = LOCAL_CTX if scheme == "https" else None
        st, body = ask(f"{scheme}://127.0.0.1:{port}/api/stats", ctx=ctx)
        st2, _b2 = ask(f"{scheme}://127.0.0.1:{port}/api/stats", headers={"X-Forwarded-For": "127.0.0.1"}, ctx=ctx)
        got.append((scheme, st, st2, body[:200]))
    guarded = any(st == 400 and "Bad Request." in body and st2 not in (None, 400) for _s, st, st2, body in got)
    ok(f"127.0.0.1:{port} without X-Forwarded-For: proxy_guard's plain 400, and with it answered (TRUST_PROXY=1). "
       "If not: every request through a proxy on this computer counts as this computer (127.0.0.1); set "
       "TRUST_PROXY=1 (docs/INSTALLATION.md, 'HTTPS with a reverse proxy')", guarded, got)

print(f"\n{checks - len(fails)} of {checks} front-door checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
