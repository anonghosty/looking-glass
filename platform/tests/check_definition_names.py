#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Names defined on this site (Settings / Definitions, data/definitions.json) never change what a masked viewer sees.
Made-up values only (documentation addresses, example.org names); the app runs in-process on a temporary copy.

1. Only the SHIPPED reference names (reference/infections.json and issues.json) are shown as written to masked viewers
   (hostmask.shipped_names); a name defined on the site is not among them, so a host written as a name stays masked.
2. The Definitions route refuses a name shaped like an address (any spelling), a host name, an e-mail address or a
   hardware address, for researchers and admins alike; a threat's own name (win.lumma, newbot5) is saved, and the
   audit record names the writer's role. Only admins and researchers may write; other roles are refused.
3. A host-shaped name saved by an earlier version (planted in definitions.json) is set aside at load: not in the
   knowledge base, listed in data/definitions_flagged.json for the administrators' bell.
4. /api/infections per role: masked viewers (external, researcher, management, demo) never get a site-defined name the
   masker would change (fileserver01) nor a host-shaped one; an unmasked analyst gets fileserver01 (both ways).
Run: .venv/bin/python tests/check_definition_names.py"""
import json
import os
import secrets
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/ (lg_inproc.py)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-definition-names")   # before app is imported: every write lands in a temporary copy
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["SLOW_REQUEST_S"] = "600"
import app as A  # noqa: E402
import auth  # noqa: E402
import hostmask  # noqa: E402
import privacy  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


TMP = tempfile.mkdtemp(prefix="lg-definition-names-")
AUDIT = []
users, sessions, roles = A.AUTH["users"], A.AUTH["sessions"], A.AUTH["roles"]
real_get, real_perms, real_add = users.get, roles.perms, A.AUTH["audit"].add
sessions._persist = lambda force=False: None
A.AUTH["audit"].add = lambda event, **kw: AUDIT.append((event, kw))
A.LOCAL_DEFS_PATH = os.path.join(TMP, "definitions.json")
A._MISSES_PATH = os.path.join(TMP, "malpedia_names.json")
A._kb["mtime"] = A._ikb["mtime"] = None
SHAPED = {"pc17.example.org": "a host name", "192.0.2.7": "an address", "3221225985": "an address as one number",
          "admin@example.org": "an e-mail address", "00:1a:2b:3c:4d:5e": "a hardware address",
          "001a2b3c4d5e": "a hardware address without separators", "0300.0.2.7": "an address with octal parts"}
ENTRY = {"title": "Made-up", "type": "Botnet", "description": "A made-up definition.", "references": ["https://example.org/x"]}
with open(A.LOCAL_DEFS_PATH, "w", encoding="utf-8") as f:              # what an earlier version could have saved
    json.dump({"infections": dict({k: dict(ENTRY) for k in SHAPED if ":" not in k}, fileserver01=dict(ENTRY),
                                  newbot=dict(ENTRY)),
               "issues": {"00:1a:2b:3c:4d:5e": dict(ENTRY, name="00:1a:2b:3c:4d:5e"), "Made-up issue": dict(ENTRY),
                          "Named issue": dict(ENTRY, name="Named issue")}}, f)

P = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-"
ROLES = {"dn-admin": {"view", "unmasked", "settings", "export", "malpedia", "definitions", "networks", "management"},
         "dn-analyst": {"view", "unmasked", "export", "malpedia"},
         "dn-researcher": {"definitions", "networks"},
         "dn-external": {"view"},
         "dn-management": {"management"}}
FAKE = {P + r: r for r in ROLES}
users.get = lambda name: ({"status": "active", "role": FAKE[name], "changed": 0} if name in FAKE else real_get(name))
roles.perms = lambda role: (ROLES[role] if role in ROLES else real_perms(role))
UA = "lg-check-definition-names"
MADE = []


def client(who):
    user = P + who
    token = sessions.create(user, "127.0.0.1", UA)
    MADE.append(token)
    csrf = max((s for s in sessions.s.values() if s["user"] == user and s.get("csrf")), key=lambda s: s["created"])["csrf"]
    c = A.app.test_client()
    c.set_cookie("lg_session", token)
    return c, {"User-Agent": UA, "X-CSRF-Token": csrf}


try:
    print("1. Only the shipped reference names are shown as written")
    shipped = getattr(hostmask, "shipped_names", lambda: frozenset())()
    ok("the shipped names are read (reference/infections.json)", "js.worm.bondat" in shipped, len(shipped))
    ok("no name defined on this site is among them", not ({"newbot", "fileserver01"} | set(SHAPED)) & shipped)
    privacy.HostRefs("check-definition-names")
    base_ev = {"src_ip": "192.0.2.1", "dst_ip": "", "infection": "pc17.example.org", "tag": "fileserver01",
               "family": "js.worm.bondat", "id": "x:1"}
    mv = privacy.mask_event(base_ev, type("R", (), {"alias": lambda self, a: ""})())
    # infection and tag are NEVER-MASK fields (field_classes.py, the maintainer's rule): a dotted or machine-shaped
    # name is shown as reported; an address or an e-mail address in them is hidden
    ok("a dotted or machine-shaped name in an event's infection or tag is shown as reported (NEVER-MASK)",
       mv.get("infection") == "pc17.example.org" and mv.get("tag") == "fileserver01", (mv.get("infection"), mv.get("tag")))
    mv2 = privacy.mask_event(dict(base_ev, infection="bot 192.0.2.44", tag="x@example.net"),
                             type("R", (), {"alias": lambda self, a: ""})())
    ok("...an address or an e-mail address there is hidden", "192.0.2.44" not in json.dumps(mv2) and "x@example.net" not in json.dumps(mv2),
       (mv2.get("infection"), mv2.get("tag")))
    ok("...and a shipped dotted threat name is shown as written", mv.get("family") == "js.worm.bondat", mv.get("family"))

    print("2. The Definitions route refuses host-shaped names (researchers and admins), saves threat names, audits the role")
    for who in ("dn-researcher", "dn-admin"):
        c, h = client(who)
        for name, what in SHAPED.items():
            section = "issues" if ":" in name else "infections"
            r = c.post("/api/kb/entry", json=dict(ENTRY, name=name, section=section), headers=h)
            # (a name with characters a name may not hold, such as "@", is refused by the name rule before this one)
            ok(f"{who}: {what} ({name}) refused", r.status_code == 400 and ("@" in name or "looks like" in (r.get_json() or {}).get("error", "")),
               (r.status_code, r.get_json()))
        for name in ("pc17[.]example[.]org", "pc17.example.org."):
            r = c.post("/api/kb/entry", json=dict(ENTRY, name=name), headers=h)
            ok(f"{who}: {name!r} refused", r.status_code == 400, r.status_code)
        AUDIT.clear()
        r = c.post("/api/kb/entry", json=dict(ENTRY, name=f"newbot5-{who[3:]}"), headers=h)
        ok(f"{who}: a threat's own name is saved", r.status_code == 200, (r.status_code, r.get_json()))
        saved = [kw for ev, kw in AUDIT if ev == "definition_saved"]
        ok(f"{who}: the audit record names the role", saved and f"role {who}" in saved[-1].get("detail", ""), saved)
        r = c.post("/api/kb/entry", json=dict(ENTRY, name="win.lumma-like"), headers=h)
        ok(f"{who}: a dotted threat name (win.lumma-like) is saved", r.status_code == 200, (r.status_code, r.get_json()))
    for who in ("dn-analyst", "dn-external", "dn-management"):
        c, h = client(who)
        r = c.post("/api/kb/entry", json=dict(ENTRY, name="newbot6"), headers=h)
        ok(f"{who}: may not write definitions", r.status_code in (302, 401, 403), r.status_code)

    print("3. A host-shaped name saved earlier is set aside and listed for the administrators")
    A._kb["mtime"] = A._ikb["mtime"] = None
    try:
        kb, ikb = A.knowledge_base(), A.issues_kb()
    except Exception as exc:                          # noqa: BLE001
        kb, ikb = {}, {}
        ok(f"the definitions load ({type(exc).__name__}: {exc})", False)
    ok("an issue that names itself in its entry (\"name\") loads", "named issue" in ikb, sorted(ikb)[:10])
    left = [k for k in SHAPED if k.lower() in kb or k.lower() in ikb]
    ok("not in the knowledge base (infections and issues)", not left, left)
    ok("the other definitions are", "newbot" in kb and "fileserver01" in kb and "made-up issue" in ikb, sorted(kb)[:10])
    flagged_path = os.path.join(os.path.dirname(A.LOCAL_DEFS_PATH), "definitions_flagged.json")
    try:
        flagged = json.load(open(flagged_path, encoding="utf-8"))
    except (OSError, ValueError) as exc:
        flagged = {"error": str(exc)}
    names = {(x.get("section"), x.get("name")) for x in flagged.get("names", [])}
    want = {("infections", k) for k in SHAPED if ":" not in k} | {("issues", "00:1a:2b:3c:4d:5e")}
    ok("listed in data/definitions_flagged.json with a time", want <= names and flagged.get("at"), (sorted(names), flagged.get("at")))

    print("4. /api/infections per role (masked viewers never get a host-shaped or masker-changed site name)")
    seen_masked = 0
    for who, extra in (("dn-external", ""), ("dn-researcher", ""), ("dn-management", ""), ("dn-analyst", "?demo=1")):
        c, h = client(who)
        r = c.get("/api/infections" + extra, headers=h)
        if r.status_code != 200:
            ok(f"{who}{extra}: refused ({r.status_code}), nothing listed", r.status_code in (302, 401, 403), r.status_code)
            continue
        seen_masked += 1
        keys = set(r.get_json() or {})
        bad = [k for k in keys if k in ("fileserver01",) or k in SHAPED]
        ok(f"{who}{extra}: no host-shaped or masker-changed site name", not bad, bad)
        ok(f"{who}{extra}: the shipped and the plain site names are listed", "js.worm.bondat" in keys and "newbot" in keys,
           sorted(keys)[:8])
    ok("at least one masked role reads the list (so the check is not empty)", seen_masked >= 1, seen_masked)
    c, h = client("dn-analyst")
    keys = set(c.get("/api/infections", headers=h).get_json() or {})
    ok("an unmasked analyst gets fileserver01 (the other way)", "fileserver01" in keys, sorted(keys)[:8])

    print("5. The administrators' bell lists the names set aside; the other readers of definitions.json skip them")
    import shutil
    import system_alerts
    sa = system_alerts.Alerts.__new__(system_alerts.Alerts)
    sa.data = os.path.dirname(A.LOCAL_DEFS_PATH)
    bell = sa._definitions_set_aside(__import__("time").time()) if hasattr(sa, "_definitions_set_aside") else []
    ok("the bell: one alert for administrators, naming the set-aside names, linking to Definitions",
       len(bell) == 1 and bell[0]["perms"] == ("settings",) and bell[0]["link"] == "/definitions"
       and "pc17.example.org" in bell[0]["text"] and bell[0]["key"].startswith("definitions-set-aside:"), bell)
    ok("...and it is one of the bell's alerts", "_definitions_set_aside(now)" in open(system_alerts.__file__, encoding="utf-8").read())
    base = tempfile.mkdtemp(prefix="lg-definition-names-base-")
    shutil.copytree(os.path.join(os.path.dirname(A.__file__), "reference"), os.path.join(base, "reference"))
    os.makedirs(os.path.join(base, "data"))
    shutil.copy(A.LOCAL_DEFS_PATH, os.path.join(base, "data", "definitions.json"))
    import connector_payload
    import quarterly
    ckb = connector_payload.know_from(base)["kb"]
    titles = quarterly._infection_titles(base)
    ok("connector payloads: the shipped and plain site names, no host-shaped one",
       "newbot" in ckb and "js.worm.bondat" in ckb and not [k for k in SHAPED if k in ckb], sorted(ckb)[:8])
    ok("quarterly report titles: the same", "newbot" in titles and not [k for k in SHAPED if k in titles], sorted(titles)[:8])
    import masked_fields
    shown, _ = masked_fields.service_extras({"error_code": "0xC0000005", "status": "error http://0xC0000201/"})
    ok("a report's code field shows its status code; an address in it is still masked",
       shown.get("error_code") == "0xC0000005" and "0xC0000201" not in str(shown.get("status")), shown)
finally:
    users.get, roles.perms = real_get, real_perms
    A.AUTH["audit"].add = real_add
    for t in MADE:
        sessions.end(token=t)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
