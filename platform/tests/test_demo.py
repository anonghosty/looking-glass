# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Demo mode and masked roles leak nothing: no real IP address, AS number, company name or host name in any answer of
both platforms, whether masking comes from the Demo button (demo=1) or from a role without the 'unmasked' permission.

The detector is proven first: the same check on the normal (unmasked) answers must find the real values, otherwise
the test could never fail. Exit 0 = passed, 1 = a leak (or a broken detector), 77 = no data loaded yet.
Usage: .venv/bin/python tests/test_demo.py      (the app in-process; no server needed, nothing is written)

Nothing of the installation is written: the audit log (each answer logs "data_viewed"), the sessions, the sign-in
counters, Trace a leak's copy record and the person-code key point at a temporary folder before the first request, and
the slow-request log is off (2026-11-29: a run wrote 12 "data_viewed" entries into the real audit log)."""
import atexit
import json
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-demo")   # every write lands in a temporary copy of the platform
os.environ["TRUST_PROXY"] = "0"     # the app is called in-process, not through a reverse proxy (proxy_guard.py)
TMP = tempfile.mkdtemp(prefix="lg-test-demo-")
atexit.register(shutil.rmtree, TMP, True)
os.environ["SLOW_REQUEST_S"] = "0"                    # data/slow_requests.jsonl off (slow_log.py)
os.environ.setdefault("LG_PERSON_CODE_DIR", TMP)      # the person-code key (person_code.py), when run on its own
import app as tm  # noqa: E402
import audit_chain  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
from flask import g  # noqa: E402

RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up accounts: lg-test-<random>-<role>, once per run
ANALYST = f"{RUN}-analyst"

_AU = tm.AUTH
_audit = _AU["audit"]
_audit.path = os.path.join(TMP, "audit.log")
_audit.chain = audit_chain.Chain(_audit.path)
_audit.gap_path, _audit.failing = os.path.join(TMP, "audit_write_failed.json"), None
_AU["sessions"].path = os.path.join(TMP, "sessions.json")
_AU["sessions"].s.clear()
_AU["throttle"].path = os.path.join(TMP, "login_counters.json")
_sealer = (getattr(tm, "FEATURES", {}) or {}).get("insider", {}).get("sealer")
if _sealer:
    _sealer.path = os.path.join(TMP, "copy_seals.jsonl")

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


now = tm.replay_now()
day = tm.store.get(now)
sday = tm.svc["store"].get(now)
if not day.events:
    print("SKIPPED: no events loaded for the replay day yet (run it again once the day's reports are in)")
    sys.exit(77)
AT = tm.iso(now)
TO = tm.iso(tm.day_start(now) + tm.timedelta(days=1) - tm.timedelta(seconds=1))   # the whole loaded day

# the real values that must never appear in a masked answer
REAL_IPS = {e[k] for e in day.events for k in ("src_ip", "dst_ip") if e.get(k)} | {e["ip"] for e in sday.events if e.get("ip")}
# the constituents' own host and machine names (a destination host name is the malware's C2 domain, shown on purpose
# as http_host)
REAL_HOSTS = {e[k] for e in day.events for k in ("src_hostname", "machine_name") if len(str(e.get(k) or "")) > 5}
# network (company) names; a name that is also a product vendor in the services data ("Microsoft") cannot be told apart
# from that vendor, which is shown on purpose
VENDORS = {str(e.get(k) or "") for e in sday.events for k in ("vendor", "product")}
REAL_NAMES = {v["name"] for v in tm.asn_registry.all().values() if len(v.get("name") or "") > 4} - VENDORS
ADDR = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![\w:])")
RAW_ASN = re.compile(r'"(?:src_|dst_)?asn(?:_name)?": "?(?:AS)?\d+"?|\bAS\d{2,10}\b|"asns": \[\s*"?\d')


def leaks(body, typed=None):
    """What real values the answer holds (typed = the value the viewer sent, which an answer may repeat)."""
    found = [f"ip {x}" for x in set(ADDR.findall(body)) if x in REAL_IPS and x != typed][:3]
    found += [f"asn {m}" for m in RAW_ASN.findall(body)][:3]
    found += [f"name {n}" for n in REAL_NAMES if f'"{n}"' in body or f'"{n} (AS' in body or f": {n}" in body][:3]
    found += [f"host {h}" for h in REAL_HOSTS if f'"{h}"' in body][:3]
    return found


c = tm.app.test_client()
c.environ_base.update({"REMOTE_ADDR": "127.0.0.1",
                       "HTTP_X_LG_AUTOMATION": open(os.path.join(tm.BASE_DIR, "data", "automation.key")).read().strip()})


def get(path):
    r = c.get(path)
    return r.status_code, r.get_data(as_text=True)


def as_role(path, perms):
    """(HTTP status, answer) for an account with these permissions (as the login would set it), without a session: a
    refusal or an error is its status, never an empty answer that leaks nothing."""
    with tm.app.test_request_context(path):
        g.user = {"user": f"{RUN}-custom", "role": "custom", "perms": set(perms), "csrf": None}
        ep = tm.app.url_map.bind("localhost").match(path.split("?")[0])
        r = tm.app.view_functions[ep[0]](**ep[1])
        code = r[1] if isinstance(r, tuple) and len(r) > 1 else (r[0] if isinstance(r, tuple) else r).status_code
        r = r[0] if isinstance(r, tuple) else r
        return code, r.get_data(as_text=True)


# a real network (normal mode), its alias and an opaque host reference (demo mode), the day's top infection
st = json.loads(get(f"/api/stats?at={AT}")[1])
std = json.loads(get(f"/api/stats?at={AT}&demo=1")[1])
# a network with a demo alias: not "Unlisted network", which stands for every network without a name yet
# (data/asns.json is built by manage/asn_registry.py; a fresh installation has none: lg-try, 2026-11-19)
alias = next((x["value"] for x in std.get("src_network") or [] if x.get("value") and x["value"] != "Unlisted network"), "")
ev_demo = json.loads(get(f"/api/events?latest=1&limit=50&to={TO}&demo=1")[1])["events"]
ref = ev_demo[-1]["src_ref"] if ev_demo else ""
inf = st["infection"][0]["value"] if st.get("infection") else ""
PATHS = [f"/api/events?latest=1&limit=1000&to={TO}", f"/api/stats?at={AT}", f"/api/facets?at={AT}", f"/api/overview?at={AT}",
         f"/api/geo?at={AT}", f"/api/insight?kind=src_asn&value={alias}&at={AT}", f"/api/insight?kind=src_ip&value={ref}&at={AT}",
         f"/api/insight?kind=infection&value={inf}&at={AT}", f"/api/insight/drill?kind=infection&value={inf}&metric=hosts&at={AT}",
         f"/api/svc/events?at={AT}&limit=1000", f"/api/svc/stats?at={AT}", f"/api/svc/facets?at={AT}", f"/api/svc/regions?at={AT}",
         f"/api/svc/drill?metric=hosts&at={AT}", f"/api/svc/drill?metric=vulnerable&at={AT}"]

print(f"Day {day.start.date()}: {len(REAL_IPS):,} real addresses, {len(REAL_NAMES)} company names, {len(REAL_HOSTS):,} host names to look for"
      f" ({len(VENDORS & {v['name'] for v in tm.asn_registry.all().values()})} names left out: also a product vendor)")
print("\n1. The detector finds real values in normal (unmasked) answers (counts only: this output may be shared)")
normal = "".join(get(p)[1] for p in PATHS[:3] + PATHS[9:11])
found = leaks(normal)
ok("real addresses found in normal answers", any(x.startswith("ip ") for x in found), f"{sum(x.startswith('ip ') for x in found)} found")
ok("AS numbers or company names found in normal answers", any(x.startswith(("asn ", "name ")) for x in found))
_shown = leaks


def leaks(body, typed=None):                      # from here on: what leaked, by kind, without the value itself
    return [x.split(" ", 1)[0] + " (value withheld)" for x in _shown(body, typed)]

print("\n2. Demo button (demo=1): nothing real in any answer")
for p in PATHS:
    code, body = get(p + "&demo=1")
    lk = leaks(body)
    ok(f"{p.split('?')[0]:22s} {p.split('?')[1][:38]:38s} {len(body) // 1024:5d} KB", code == 200 and not lk, f"HTTP {code}" if code != 200 else ", ".join(lk))

print("\n3. A role without 'unmasked' (external), even with demo=0")
for p in PATHS[:2] + PATHS[9:11]:
    code, body = as_role(p + "&demo=0", {"view"})
    lk = leaks(body)
    ok(f"external {p.split('?')[0]:22s} (answered 200, nothing real in it)", code == 200 and body and not lk,
       f"HTTP {code}" if code != 200 else ", ".join(lk))

print("\n4. A demo viewer cannot test a raw address")
real_ip = next(iter(sorted(REAL_IPS)))
body = get(f"/api/insight?kind=src_ip&value={real_ip}&at={AT}&demo=1")[1]
d = json.loads(body) if body.strip().startswith("{") else {}
ok("a raw IP as host filter gives nothing in demo mode", d.get("total") == 0 and not leaks(body, typed=real_ip), f"total={d.get('total')}")

print("\n5. A demo viewer cannot test a real network name or AS number (only the aliases work)")
top = (st.get("src_network") or [{}])[0]
name, asn = top.get("value", ""), (top.get("asns") or [""])[0]
def total(path):
    code, body = get(path)
    return json.loads(body).get("total") if code == 200 and body.strip().startswith("{") else f"HTTP {code}"
n_real, n_alias = total(f"/api/insight?kind=src_asn&value={name}&at={AT}"), total(f"/api/insight?kind=src_asn&value={alias}&at={AT}&demo=1")
ok("normal mode: the real network name works", isinstance(n_real, int) and n_real > 0, f"total={n_real}")
if alias:
    ok("demo: its alias works", isinstance(n_alias, int) and n_alias > 0, f"total={n_alias}")
else:
    # no network has a name yet (a new installation; manage/asn_registry.py 7 looks them up, only AS numbers are sent):
    # then there is no alias to try, and what is checked instead is that demo mode names every network the same way
    vals = [x.get("value") for x in std.get("src_network") or []]
    ok("no network has a name yet: demo mode shows every one as \"Unlisted network\" (no alias to try)",
       bool(vals) and all(v == "Unlisted network" for v in vals), str(sorted(set(vals))[:5]))
for label, v in (("real network name", name), ("real AS number", f"AS{asn}"), ("bare AS number", str(asn))):
    n = total(f"/api/insight?kind=src_asn&value={v}&at={AT}&demo=1")
    ok(f"demo: the {label} gives nothing", n == 0, f"total={n}")
for label, perms in (("external (no 'unmasked')", {"view"}),):
    code, body = as_role(f"/api/insight?kind=src_asn&value={name}&at={AT}&demo=0", perms)
    t_ = json.loads(body).get("total") if code == 200 else None
    ok(f"{label}: the real network name gives nothing (answered 200, total 0)", t_ == 0, f"HTTP {code}, total={t_}")
code, body = get(f"/api/svc/stats?at={AT}&asn={name}&demo=1")
sv = json.loads(body) if code == 200 else {}
ok("services, demo: a real network name as filter gives nothing", code == 200 and not (sv.get("total") or sv.get("hosts")),
   f"HTTP {code}, total={sv.get('total')}, hosts={sv.get('hosts')}")

print("\n6. Pinned events (full detail, kept in the browser) never outlive the account")
# the page files that ship: the held copies in $LG_HELD_DIR when there are (the templates through the app's own
# renderer, the scripts run by node)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jinja2  # noqa: E402
import page_harness as PH  # noqa: E402


def _held_tpl(name):
    p = os.path.join(PH.HELD, name + ".new") if PH.HELD else ""
    return (open(p, encoding="utf-8").read(), p, lambda: True) if p and os.path.isfile(p) else None


tm.app.jinja_env.loader = jinja2.ChoiceLoader([jinja2.FunctionLoader(_held_tpl), tm.app.jinja_env.loader])
if getattr(tm.app.jinja_env, "cache", None) is not None:
    tm.app.jinja_env.cache.clear()
# the map is /network-communications and "/" is the Overview for every role (overview.py, n21): both rendered, per role
pages, ovpages = {}, {}
for role, perms in (("analyst", {"view", "unmasked", "export", "malpedia"}), ("external", {"view"})):
    for path, into in (("/network-communications", pages), ("/", ovpages)):
        with tm.app.test_request_context(path):
            g.user = {"user": f"{RUN}-{role}", "role": role, "perms": perms, "csrf": None}
            r = tm.app.view_functions[tm.app.url_map.bind("localhost").match(path)[0]]()
            into[role] = (r if isinstance(r, str) else r.get_data(as_text=True))
import person_code  # noqa: E402
ok("the map page names its account by its code, never its sign-in name (pins are stored per account; person_code.py)",
   f'data-user="{person_code.code(ANALYST)}"' in pages["analyst"] and f'data-user="{ANALYST}"' not in pages["analyst"])
ok("a masked account's page is marked masked (it stores no pins)", 'data-masked="1"' in pages["external"] and 'data-masked="1"' not in pages["analyst"])
# the Overview keeps nothing per account in the browser (no pins; the tour's memory is the server's, tour_prefs.py), so
# it carries no account attribute at all, and no sign-in name anywhere in the page, for an unmasked and a masked role
ok("the Overview names no account: no sign-in name, no data-user, no data-masked (analyst and external)",
   all(f"{RUN}-{role}" not in ovpages[role] and "data-user=" not in ovpages[role] and "data-masked=" not in ovpages[role]
       and "ov-page" in ovpages[role] for role in ("analyst", "external")))
js = PH.page_src("app.js")
auth_js = PH.page_src("auth-card.js")
LS_JS = r"""
const LS = {}; Object.defineProperties(LS, { getItem: { value: (k) => (k in LS ? LS[k] : null) },
  setItem: { value: (k, v) => { LS[k] = String(v); } }, removeItem: { value: (k) => { delete LS[k]; } } });
globalThis.localStorage = LS;
const SEEDED = { "tm.pins": "[{\"id\":\"old-shared\"}]", "tm.pins:@SIGNIN@": "[{\"id\":\"by-sign-in-name\"}]",
  "tm.pins:p-mine": "[{\"id\":\"e1\"},{\"id\":\"e2\"}]", "tm.pins:p-other": "[{\"id\":\"e9\"}]", "tm.theme": "\"dark\"" };
const seed = () => { for (const k of Object.keys(LS)) delete LS[k]; Object.assign(LS, SEEDED); };
""".replace("@SIGNIN@", ANALYST)   # a key an older release named by the analyst's sign-in name
pins = re.search(r"^  const store = \{.*?^  \} catch \{[^\n]*\n", js, re.M | re.S)
signout = re.search(r'^  if \(location\.pathname\.startsWith\("/login"\)\) \{.*?^  \}\n', auth_js, re.M | re.S)
R = None
if PH.NODE and pins and signout:
    R, raw = PH.run(LS_JS + r"""
const run = (user, masked) => { seed(); document.body.dataset.user = user; if (masked) document.body.dataset.masked = "1"; else delete document.body.dataset.masked;
  return new Function("localStorage", "document", """ + json.dumps(pins.group(0) + "\nreturn { PIN_KEY, PIN_STORE, mine: PIN_STORE ? store.get(PIN_KEY, []).map((e) => e.id) : [], store };") + r""")(LS, document); };
const a = run("p-mine", false); a.store.set(a.PIN_KEY, [{ id: "e3" }]);
const A = { key: a.PIN_KEY, store: a.PIN_STORE, mine: a.mine, keys: Object.keys(LS).sort(), saved: LS["tm.pins:p-mine"] };
const m = run("p-mine", true); const M = { store: m.PIN_STORE, mine: m.mine, keys: Object.keys(LS).sort() };
const out = (path) => { seed(); location.pathname = path; new Function("localStorage", "location", """ + json.dumps(signout.group(0)) + r""")(LS, location); return Object.keys(LS).sort(); };
console.log(JSON.stringify({ A, M, login: out("/login"), elsewhere: out("/overview") }));
""")
ok("the pin code is found in app.js and auth-card.js (the Node part below runs exactly that code)", bool(pins and signout))
if not PH.NODE:
    PH.no_node(ok, "node runs the pin code of app.js and auth-card.js")
else:
    R = R or {}
    A, M = R.get("A") or {}, R.get("M") or {}
    ok("app.js: an unmasked account's pins are under its own code, and read back", A.get("key") == "tm.pins:p-mine" and A.get("store") is True
       and A.get("mine") == ["e1", "e2"], str(A) if A else "the pin code was not found or did not run")
    ok("...the old shared key and keys named by sign-in name are removed; another account's are not touched",
       A.get("keys") == ["tm.pins:p-mine", "tm.pins:p-other", "tm.theme"], str(A.get("keys")))
    ok("...a pin is saved under the account's own key", A.get("saved") == '[{"id":"e3"}]', str(A.get("saved")))
    ok("a masked account stores no pins, and its old ones are removed", M.get("store") is False and M.get("mine") == []
       and "tm.pins:p-mine" not in (M.get("keys") or ["tm.pins:p-mine"]), str(M))
    ok("the login page (log out, expired session) removes every stored pin, and nothing else",
       R.get("login") == ["tm.theme"], str(R.get("login")))
    ok("...and no other page removes them", R.get("elsewhere") == sorted(["tm.pins", f"tm.pins:{ANALYST}", "tm.pins:p-mine", "tm.pins:p-other", "tm.theme"]),
       str(R.get("elsewhere")))

print(f"\n{checks - len(fails)} of {checks} masking checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
