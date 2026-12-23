#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings have one rule: a signed-in account with the Settings permission (administrators), plus the page's CSRF
token for changes. The old SETTINGS_TOKEN / X-Settings-Token shortcut is gone (external review, 2026-11-11): even
with SETTINGS_TOKEN set in the environment, the header opens nothing. Nothing is saved: the administrator's change is
sent as text so it stops at the JSON check, after the permission check.
Run: .venv/bin/python tests/check_settings_access.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-settings-access")   # every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"                    # the app is called in-process (proxy_guard.py)
os.environ["SETTINGS_TOKEN"] = "an-old-token"      # as if an old .env still had it: it must do nothing
import app as A  # noqa: E402
import auth  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


TOK = {"X-Settings-Token": "an-old-token"}
users, sessions, roles = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"]
real_get, real_perms = users.get, roles.perms
import secrets  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # this run's made-up people: lg-test-<random>-<role>
ANALYST, ADMIN, UA = RUN + "-settings-analyst", RUN + "-settings-admin", "lg-check-settings"
FAKE = {ANALYST: "lg-no-settings", ADMIN: "lg-settings"}
users.get = lambda name: ({"status": "active", "role": FAKE[name], "changed": 0} if name in FAKE else real_get(name))
roles.perms = lambda role: ({"view", "unmasked"} if role == "lg-no-settings" else {"view", "settings"} if role == "lg-settings"
                            else real_perms(role))


MADE = []


def client(user):
    token = sessions.create(user, "127.0.0.1", UA)
    MADE.append(token)
    csrf = max((s for s in sessions.s.values() if s["user"] == user and s.get("csrf")), key=lambda s: s["created"])["csrf"]   # the newest: the one this check made
    c = A.app.test_client(); c.set_cookie("lg_session", token)
    return c, csrf


try:
    print("No session, only the old token header")
    c = A.app.test_client()
    ok("reading settings: login required", c.get("/api/settings", headers=TOK).status_code == 401)
    ok("changing settings: login required", c.post("/api/settings", json={"country": "GH"}, headers=TOK).status_code == 401)
    ok("the shortcut is gone from the code", not hasattr(A, "SETTINGS_TOKEN") and not hasattr(A, "hmac_compare"))

    print("Signed in, without the Settings permission, with the old token header")
    c, csrf = client(ANALYST)
    H = dict(TOK, **{"User-Agent": UA, "X-CSRF-Token": csrf})
    r = c.get("/api/settings", headers=H)
    ok("cannot even read the settings (403: accounts without the permission do not see Settings)", r.status_code == 403, str(r.status_code))
    import address_blocks as _AB
    cpath = _AB.chosen_path(A.settings)
    before = os.stat(cpath).st_mtime_ns if os.path.exists(cpath) else None
    r = c.post("/api/settings", json={"country": "GH", "networks": [], "cidrs": ["198.18.9.0/24"],
                                      "block_networks": {"198.18.9.0/24": "64500"}}, headers=H)
    ok("a change is refused (403)", r.status_code == 403 and "Settings permission" in r.json.get("error", ""), str(r.status_code))
    ok("…and the blocks' networks file is not written (data/constituency_blocks.json)",
       (os.stat(cpath).st_mtime_ns if os.path.exists(cpath) else None) == before)
    r = c.post("/api/asns/identify", json={}, headers=H)
    ok("starting a network look-up is refused", r.status_code == 403, str(r.status_code))
    AB = "/api/settings/address-blocks"
    ok("the address blocks (a network's list, the summary, Add a block, the range check) are refused (403)",
       all(c.get(f"{AB}?{q}", headers=H).status_code == 403
           for q in ("asn=64500", "summary=1", "add=192.0.2.0/24&for=64500", "check=198.51.100.0/22")))

    print("Signed in as an administrator (Settings permission), no token")
    c, csrf = client(ADMIN)
    H = {"User-Agent": UA, "X-CSRF-Token": csrf}
    r = c.get("/api/settings", headers=H)
    ok("reads settings, writable", r.status_code == 200 and r.json.get("writable") is True, str(r.status_code))
    ok("the answer no longer offers a token", "token_required" not in (r.json or {}))
    r = c.post("/api/settings", data="not json", content_type="text/plain", headers=H)
    ok("a change passes the permission check (stops at 'send JSON', nothing saved)", r.status_code == 415, str(r.status_code))
    r = c.post("/api/settings", data="not json", content_type="text/plain", headers={"User-Agent": UA})
    ok("…but not without the page's CSRF token", r.status_code == 403, str(r.status_code))
    # r90: each saved range's network for the page (yesterday, else any day in memory), and the two Add boxes,
    # checked on the server with the same rule as Apply settings
    r = c.get(f"{AB}?summary=1", headers=H)
    ok("the summary answers an administrator, with each saved range's network and what the reports hold",
       r.status_code == 200 and {"counts", "owners", "info"} <= set(r.json or {}), str(r.status_code))
    r = c.get(f"{AB}?add=198.18.200.9&for=64500", headers=H)
    ok("Add a block: a single address adds its /24", r.status_code == 200 and r.json.get("range") == "198.18.200.0/24", str(r.json))
    r = c.get(f"{AB}?add=not-a-range&for=64500", headers=H)
    ok("…not an address range: refused with Apply settings' words", r.status_code == 400
       and r.json.get("error") == "not an address range: not-a-range", str(r.json))
    r = c.get(f"{AB}?check=198.51.100.7/22", headers=H)
    ok("Other address ranges' Add: written the standard way", r.status_code == 200 and r.json.get("range") == "198.51.100.0/22", str(r.json))

    print("The Settings page")
    root = os.path.dirname(A.__file__)
    rd = lambda p: open(os.path.join(root, p), encoding="utf-8").read()
    js = rd("static/js/settings.js") + rd("static/js/net-editor.js") + rd("static/js/kb-settings.js")
    ok("no token box or token header in the page's scripts", "X-Settings-Token" not in js and "Use token" not in js)
    ok("the read-only line names the Settings permission", "needs an account with the Settings permission" in rd("static/js/settings.js"))
    ok("the page no longer tells people to set SETTINGS_TOKEN", "SETTINGS_TOKEN" not in rd("templates/settings.html"))
    # the network list is where the constituency is chosen (2026-11-12; one picker since 2026-11-21, the user's
    # design): its Constituent column, applied with the same Apply settings (LG_SETTINGS_JS / LG_NETED_JS, or
    # LG_HELD_DIR: held-back copies)
    held = lambda n: os.path.join(os.environ.get("LG_HELD_DIR", ""), n + ".new")  # noqa: E731
    pick = lambda env, n, live: os.environ.get(env) or (held(n) if os.environ.get("LG_HELD_DIR") and os.path.exists(held(n)) else live)  # noqa: E731
    sj = open(pick("LG_SETTINGS_JS", "settings.js", os.path.join(root, "static/js/settings.js")), encoding="utf-8").read()
    nj = open(pick("LG_NETED_JS", "net-editor.js", os.path.join(root, "static/js/net-editor.js")), encoding="utf-8").read()
    ok("Settings' network list has a Constituent drop-down bound to the constituency (the Constituency card's mode follows)",
       "window.LGConstituency" in sj and "setState(asn, s)" in sj and 'setMode("some")' in sj and "C.setState(x.asn, v)" in nj
       and '"Constituent"' in nj and "onChange(" in nj)
    ok("…a chosen block stays chosen in its row until it is unticked, and saving still sends only AS numbers and ranges",
       "toggleBlock(asn, blk, on, inf)" in sj and "C.toggleBlock(x.asn, blk, on, inf)" in nj
       and "for (const s of picks.values()) s.delete(blk)" in sj and "body: JSON.stringify({ ...w, block_networks: blockNetworks() })" in sj
       and 'networks: mode === "some" ? [...chosen].sort(byText) : [],' in sj)
    ok("…Other address ranges: only an administrator gets the remove buttons and the Add box",
       "const can = !!(data && data.writable);" in sj and '$("cidrsAdd").hidden = !data.writable;' in sj)
finally:
    users.get, roles.perms = real_get, real_perms
    for t in MADE:                                  # the test's own sessions end with it
        sessions.end(token=t)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
