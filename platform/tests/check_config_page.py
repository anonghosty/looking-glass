#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Configuration (config_page.py). A scratch folder and a throwaway Flask app; the real data/ and .env are
never read or written, and no service is restarted (the signal is caught).
1. the catalogue: every editable setting is read by the platform, with the same default; nothing in two kinds
2. what can be kept: numbers in their range only; security, audit and unknown names never, even in a hand-edited file
3. where a value comes from: .env, then the page (which takes precedence); a secret is never in an answer
4. the API: the Settings permission; changes need JSON, the CSRF token and a recent sign-in; each is audited
5. restart: only the running service, a minute apart, by a signal to its main process
6. the page: its tab and script, built as text
Run: .venv/bin/python tests/check_config_page.py"""
import atexit
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time
import types

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
import auth  # noqa: E402
import config_page as C  # noqa: E402
import source_keys  # noqa: E402

ADMIN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9)) + "-admin"   # this run's made-up administrator, once per run

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


print("1. The catalogue")
src = ""
for root, dirs, files in os.walk(HERE):
    dirs[:] = [d for d in dirs if d not in (".venv", ".venvs", "tests", "node_modules", ".git", "data", "tools", "backups")]   # backups: old code moved aside (deploy/stale_files.py)
    for f in files:
        if f.endswith(".py") and f != "config_page.py":
            src += open(os.path.join(root, f), encoding="utf-8", errors="replace").read() + "\n"
missing, wrong = [], []
for key, _g, _l, kind, default, lo, hi, _h in C.TUNING:
    m = re.search(r'"' + key + r'"\s*,\s*"?(-?[0-9][0-9_.]*)', src)
    if not m:
        missing.append(key)
        continue
    code_default = float(m.group(1).replace("_", ""))
    if code_default != float(default) or not lo <= default <= hi:
        wrong.append(f"{key}: code {m.group(1)}, page {default} ({lo}..{hi})")
ok(f"every editable setting ({len(C.TUNING)}) is read by the platform", not missing, ", ".join(missing))
ok("... with the same default as the code, inside its own range", not wrong, "; ".join(wrong))
example = open(os.path.join(HERE, ".env.example"), encoding="utf-8").read() if os.path.exists(os.path.join(HERE, ".env.example")) else ""
unknown = [k for k, *_ in C.READ_ONLY + [(s, None) for s, _ in C.SECRETS] if f'"{k}"' not in src and f"{k}=" not in example]
ok("every shown setting exists (read by the platform or in .env.example)", not unknown, ", ".join(unknown))
sec_words = ("PASSWORD", "TOKEN", "SECRET", "_KEY")
ok("no password, token or key among the editable or shown values (secrets only say set / not set)",
   not [k for k in C.TUNING_KEYS | {k for k, *_ in C.READ_ONLY} if any(w in k for w in sec_words)])
security = {"ACCESS_MODE", "VIEWER_NETWORKS", "ALLOWED_HOSTS", "MFA_REQUIRED", "REGISTRATION", "SESSION_IDLE_MINUTES",
            "SESSION_MAX_HOURS", "TRUST_PROXY", "ALLOW_INSECURE_REMOTE_LOGIN", "PUBLIC_DEMO", "CSP_REPORT_ONLY", "HSTS_MAX_AGE",
            "LOGIN_ACCOUNT_FAILS", "LOGIN_ACCOUNT_LOCK_MIN", "DATA_ACCESS_LOG", "AUDIT_RETENTION_DAYS", "AUDIT_MAX_ADMINS"}
ok("the security switches, sign-in locks and audit settings are shown only (the user's decision)",
   not (security & C.TUNING_KEYS) and security <= {k for k, *_ in C.READ_ONLY})

print("2. What can be kept")
ok("a number in its range is kept", C.validate("BEACON_KEEP_MAX", "500000") == ("500000", None))
ok("a decimal for a decimal setting", C.validate("REPLAY_OFFSET_HOURS", "12.5")[0] == "12.5")
for label, key, v in (("below its range", "HEAVY_WAIT_S", 0), ("above its range", "BEACON_KEEP_MAX", 10 ** 9),
                      ("not a number", "DAY_RELOAD_SECONDS", "ten"), ("a fraction for a whole number", "HEAVY_PER_USER", "2.5"),
                      ("true/false", "SLOW_REQUEST_S", True), ("not a number (NaN)", "SPIKE_RATIO", "nan"),
                      ("a security switch", "MFA_REQUIRED", "0"), ("an audit setting", "AUDIT_RETENTION_DAYS", "1"),
                      ("a secret", "MONGO_PASSWORD", "x"), ("an unknown name", "LD_PRELOAD", "/tmp/x.so")):
    kept, why = C.validate(key, v)
    ok(f"refused: {label}", kept is None and why, why or "")
_TMPS = []                                     # this check's temporary folders: removed on every exit path


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit
    for p in _TMPS:
        shutil.rmtree(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg_cfg_"))
os.makedirs(os.path.join(tmp, "data"))
source_keys.BOX = source_keys.Box(os.path.join(tmp, "data", source_keys.FILE), {})      # never this installation's
with open(os.path.join(tmp, "data", C.FILE), "w") as f:      # a hand-edited file trying to switch security off
    json.dump({"values": {"MFA_REQUIRED": "0", "ACCESS_MODE": "public", "LD_PRELOAD": "/tmp/x.so",
                          "HEAVY_WAIT_S": "999", "FINDING_ACT_DAYS": "45"}}, f)
ok("a hand-edited file applies only valid tuning values (MFA, access mode, LD_PRELOAD, out of range: never)",
   C.load(tmp) == {"FINDING_ACT_DAYS": "45"}, str(C.load(tmp)))
with open(os.path.join(tmp, "data", C.FILE), "w") as f:
    f.write("{damaged")
ok("a damaged file applies nothing (no error)", C.load(tmp) == {})

print("3. Where a value comes from")
with open(os.path.join(tmp, ".env"), "w") as f:
    f.write("FINDING_ACT_DAYS=20\nHEAVY_WAIT_S=15  # a comment\nMONGO_PASSWORD=s3cret-value\nMAPBOX_TOKEN=pk.made-up\n"
            "MFA_REQUIRED=1\nREPLAY_OFFSET_HOURS=24\n")
C._save(tmp, {"FINDING_ACT_DAYS": "45", "BEACON_KEEP_MAX": "400000"}, ADMIN)
ok("the kept file is readable by the service only (600)", stat.S_IMODE(os.stat(os.path.join(tmp, "data", C.FILE)).st_mode) == 0o600)
env = {"REPLAY_OFFSET_HOURS": "6"}                            # given to the service itself (systemd)
applied = C.apply(tmp, env)
ok("the page's values take precedence over .env", env["FINDING_ACT_DAYS"] == "45" and env["BEACON_KEEP_MAX"] == "400000", str(applied))
ok("... .env is read with load_dotenv's own rules (an inline comment is not part of the value)", env["HEAVY_WAIT_S"] == "15", env.get("HEAVY_WAIT_S"))
ok("... and .env never replaces what the service was given", env["REPLAY_OFFSET_HOURS"] == "6")
snap = C.snapshot(tmp, env)
by = {i["key"]: i for i in snap["items"]}
ok("in use, where from and default are told", by["FINDING_ACT_DAYS"]["value"] == "45" and by["FINDING_ACT_DAYS"]["source"] == "this page"
   and by["HEAVY_WAIT_S"]["source"] == ".env" and by["SLOW_REQUEST_S"]["source"] == "default")
ok("nothing waits for a restart right after a start", not snap["pending_restart"])
text = json.dumps(snap)
ok("a secret is never in an answer, only whether it is set", "s3cret-value" not in text and "pk.made-up" not in text
   and by["MONGO_PASSWORD"]["set"] is True and by["NVD_API_KEY"]["set"] is False
   and by["GREYNOISE_API_KEY"]["set"] is False and by["ABUSEIPDB_API_KEY"]["set"] is False)
ok("a shown setting gives the exact .env line to change", by["MFA_REQUIRED"]["env_line"] == "MFA_REQUIRED=1" and not by["MFA_REQUIRED"]["editable"])
there = lambda e: {k: {x: i[x] for x in ("value", "source", "env_line")} | {"where": i.get("where")} for i in C.snapshot(tmp, e)["items"] if (k := i["key"]) in ("ABUSE_LOCK", "ACTIVITY_BELL")}  # noqa: E731
import activity_switches as W  # noqa: E402
W.STORE.open(os.path.join(tmp, "data"))
ok("the two switches of LG Activity: nobody switched them: off, and where they are switched", there({}) == {k: {"value": "0", "source": "default", "env_line": None, "where": W.PAGE} for k in ("ABUSE_LOCK", "ACTIVITY_BELL")}, str(there({})))
W.STORE.set("lock", True, "made-up")
W.STORE.set("bell", True, "made-up")
ok("... switched on there: the lock says the line that switches it off on the server, the alerts where", there({}) == {"ABUSE_LOCK": {"value": "1", "source": W.PAGE, "env_line": "ABUSE_LOCK=0", "where": None},
   "ACTIVITY_BELL": {"value": "1", "source": W.PAGE, "env_line": None, "where": W.PAGE}}, str(there({})))
ok("... a value in .env wins, with its line", [(v["value"], v["env_line"], v["where"]) for v in there({"ABUSE_LOCK": "0", "ACTIVITY_BELL": "0"}).values()] == [("0", "ABUSE_LOCK=0", None), ("0", "ACTIVITY_BELL=0", None)])
W.STORE.open("")
import location_switch as L  # noqa: E402
os.environ["LG_OFFLINE_NAMES_DIR"] = os.path.join(tmp, "data")      # where the choice made in Settings is kept
place = lambda e: {i["key"]: tuple(i.get(x) for x in ("value", "source", "env_line", "where", "editable")) for i in C.snapshot(tmp, e)["items"] if i["key"] in L.NAMES}  # noqa: E731
CARD = "Settings → General → Location data"
ok("the location data: nobody chose: off, not changed here, and the card that switches it is named", place({}) == dict.fromkeys(L.NAMES, ("no", "default", None, CARD, False)), str(place({})))
with open(os.path.join(tmp, "data", L.FILE), "w", encoding="utf-8") as f:
    f.write('{"on": true}')
L.forget()
ok("... switched on there: said, for both", place({}) == dict.fromkeys(L.NAMES, ("yes", "Settings → General", None, CARD, False)), str(place({})))
ok("... the installer's own lines do not stand above that choice; a person's line in .env does, and is the one to change",
   [place({k: "no" for k in L.NAMES} | {L.MARK: by})["NETWORK_LISTS"][:4:2] for by in (L.INSTALLER, "")] == [("yes", None), ("no", "NETWORK_LISTS=no")])
os.environ.pop("LG_OFFLINE_NAMES_DIR")
L.forget()
helps = {i["key"]: i["help"] for i in C.snapshot(tmp, {"MFA_REQUIRED": "false", "REGISTRATION": "maybe", "TRUST_PROXY": "0"})["items"]}
ok("a setting that is neither on nor off says what it counts as; a clear one says nothing of it",
   helps["MFA_REQUIRED"].startswith("Neither on nor off, so it counts as on.")
   and helps["REGISTRATION"].startswith("Neither on nor off, so it counts as off.")
   and not helps["TRUST_PROXY"].startswith("Neither") and not by["MFA_REQUIRED"]["help"].startswith("Neither"), helps)

print("4. The API")
from flask import Flask, g  # noqa: E402
app = Flask("cfg-check")
who = {"user": ADMIN, "perms": {"settings"}, "csrf": True, "fresh": True, "locked": False}
audit = []


class Audit:
    def add(self, kind, **kw):
        audit.append((kind, kw))


@app.before_request
def _u():
    g.user = {"user": who["user"], "perms": who["perms"]}


C.install(app, {"base_dir": tmp, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: who["csrf"],
                "fresh": lambda: who["fresh"], "audit": Audit(),
                "throttle": types.SimpleNamespace(address_locked=lambda ip: who["locked"])})
c = app.test_client()
os.environ.pop("LG_CONFIG_APPLIED", None)
r = c.get("/api/admin/config")
ok("an administrator reads it", r.status_code == 200 and r.get_json()["items"])
PLANTED = {"GREYNOISE_API_KEY": "made-up-greynoise-0123456789", "ABUSEIPDB_API_KEY": "made-up-abuseipdb-0123456789",
           "GEOLITE_ACCOUNT_ID": "918273645546", "GEOLITE_LICENSE_KEY": "made_up_maxmind_0123456789"}
os.environ.update(PLANTED)                     # as the service has them once .env is loaded
try:
    r = c.get("/api/admin/config")
finally:
    for k in PLANTED:
        os.environ.pop(k, None)
said = {i["key"]: i for i in r.get_json()["items"] if i["key"] in PLANTED}
ok("the outside sources' keys: the answer says that each is set, and its bytes hold none", r.status_code == 200
   and all(said[k]["set"] is True for k in PLANTED) and not any(v.encode() in r.data for v in PLANTED.values()), sorted(said))
who["perms"] = {"view"}
ok("without the Settings permission: refused", c.get("/api/admin/config").status_code == 403
   and c.post("/api/admin/config", json={"values": {"HEAVY_WAIT_S": 30}}).status_code == 403)
who["perms"] = {"settings"}
ok("a change sent as a form (not JSON): refused", c.post("/api/admin/config", data={"values": "x"}).status_code == 403)
who["csrf"] = False
ok("without the CSRF token: refused", c.post("/api/admin/config", json={"values": {"HEAVY_WAIT_S": 30}}).status_code == 403)
who["csrf"], who["fresh"] = True, False
r = c.post("/api/admin/config", json={"values": {"HEAVY_WAIT_S": 30}})
ok("without a recent sign-in: asked to sign in again", r.status_code == 403 and r.get_json().get("reauth"))
who["locked"] = True
r = c.post("/api/admin/config", json={"values": {"HEAVY_WAIT_S": 30}})
ok("... from a locked address: refused too, and told not to sign out", r.status_code == 403 and r.get_json().get("reauth")
   and "Do not sign out" in r.get_json()["error"], r.get_json())
who["locked"] = False
who["fresh"] = True
for label, values in (("a security switch", {"MFA_REQUIRED": "0"}), ("out of range", {"HEAVY_WAIT_S": 500}),
                      ("an unknown name", {"PATH": "/tmp"}), ("nothing", {}), ("not a list of values", {"values": 3})):
    r = c.post("/api/admin/config", json={"values": values} if label != "not a list of values" else values)
    ok(f"refused, nothing kept: {label}", r.status_code == 400 and C.load(tmp).get("HEAVY_WAIT_S") is None, r.get_json().get("error", ""))
audit.clear()
r = c.post("/api/admin/config", json={"values": {"HEAVY_WAIT_S": 30, "FINDING_ACT_DAYS": None}})
d = r.get_json()
ok("a valid change is kept, a null goes back to .env or the default", r.status_code == 200 and C.load(tmp).get("HEAVY_WAIT_S") == "30"
   and "FINDING_ACT_DAYS" not in C.load(tmp), str(C.load(tmp)))
ok("... it says a restart is needed", d["pending_restart"] is True)
ok("... each change is in the audit log with old and new values",
   sorted(a[1]["target"] for a in audit) == ["FINDING_ACT_DAYS", "HEAVY_WAIT_S"] and all(a[0] == "config_changed" for a in audit)
   and any("-> 30" in a[1]["detail"] for a in audit), str(audit))
audit.clear()
c.post("/api/admin/config", json={"values": {"HEAVY_WAIT_S": 30}})
ok("the same value again: no change, nothing audited", not audit)

print("5. Restart")
r = c.post("/api/admin/config/restart", json={})
ok("outside the running service: refused, says how", r.status_code == 409 and "reload.sh" in r.get_json()["error"])
sent = []
_master, _kill = C._gunicorn_master, C.os.kill
C._gunicorn_master = lambda: 4242
C.os.kill = lambda pid, sig: sent.append((pid, sig))
try:
    r = c.post("/api/admin/config/restart", json={})
    time.sleep(2)
    ok("in the service: the main process is told to stop (systemd starts it again), after the answer has left",
       r.status_code == 200 and sent == [(4242, C.signal.SIGTERM)], str(sent))
    ok("... and it is in the audit log", any(a[0] == "service_restarted" for a in audit))
    r = c.post("/api/admin/config/restart", json={})
    ok("a second restart within a minute: refused", r.status_code == 429 and len(sent) == 1)
    who["fresh"] = False
    ok("a restart needs a recent sign-in too", c.post("/api/admin/config/restart", json={}).status_code == 403)
finally:
    C._gunicorn_master, C.os.kill = _master, _kill

print("6. The page (the files that ship: the held copies in $LG_HELD_DIR when there are)")
sys.path.insert(0, os.path.join(HERE, "tests"))
import html.parser  # noqa: E402

import jinja2  # noqa: E402
import page_harness as PH  # noqa: E402


def _held_tpl(name):
    p = os.path.join(PH.HELD, name + ".new") if PH.HELD else ""
    src = p if p and os.path.isfile(p) else os.path.join(HERE, "templates", name)
    return (open(src, encoding="utf-8").read(), src, lambda: True) if os.path.isfile(src) else None


class _Blank(jinja2.ChainableUndefined):          # what the app would fill in: empty, and callable like its helpers
    def __call__(self, *a, **k):
        return self


class _Tags(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


_env = jinja2.Environment(loader=jinja2.FunctionLoader(_held_tpl), undefined=_Blank, autoescape=True)
_env.globals.update(url_for=lambda ep, filename="", **k: f"/{ep}/{filename}", csrf_token=lambda: "t")
def _render(perms):
    try:
        p = _Tags()
        p.feed(_env.get_template("settings.html").render(lg_perms=perms, lg_me="p-made-up"))
        return p.tags, ""
    except Exception as e:      # noqa: BLE001 - a page that does not render is the failure itself
        return [], f"{type(e).__name__}: {e}"


def _parts(tags):
    return (any(t == "button" and a.get("data-st-tab") == "config" for t, a in tags),
            any(a.get("id") == "tabConfig" and "hidden" in a for _t, a in tags),
            any(t == "script" and (a.get("src") or "").endswith("js/config-page.js") for t, a in tags))


tags, why = _render({"view", "settings", "users"})
tab, pane, script = _parts(tags)
ok("the Settings page (rendered for the Settings permission) has the Configuration tab", tab, why)
ok("...its pane, hidden until the tab is chosen", pane, why)
ok("...and loads its script", script, why)
os.environ.update(PLANTED)
try:
    page = _env.get_template("settings.html").render(lg_perms={"view", "settings", "users"}, lg_me="p-made-up").encode()
finally:
    for k in PLANTED:
        os.environ.pop(k, None)
ok("...and the page's own bytes hold none of the outside sources' keys", b"tabConfig" in page and not any(v.encode() in page for v in PLANTED.values()))
tags, why = _render({"view"})
ok("without the Settings permission: no tab, no pane, no script", tags and not any(_parts(tags)), why or str(_parts(tags)))
if PH.NODE:
    R, raw = PH.run(r"""
let html = 0; Object.defineProperty(N.prototype, "innerHTML", { set() { html++; }, get() { return ""; } });
N.prototype.insertAdjacentHTML = () => { html++; };
const meta = document.createElement("meta"); meta.setAttribute("name", "csrf-token"); meta.content = "tok-made-up"; document.body.append(meta);
const docOn = {}; document.addEventListener = (e, f) => { (docOn[e] = docOn[e] || []).push(f); };
window.LGLoader.pane = async (p, t, w) => w(); window.LGLoader.errorText = (e) => String(e.message || e);
const sent = []; let refuse = false;
const SNAP = { groups: ["Limits", "Secrets"], pending_restart: false, items: [
  { key: "HEAVY_WAIT_S", label: "Wait for a heavy request", group: "Limits", editable: true, kind: "int", min: 1, max: 600, default: 30, value: 30, source: "default" },
  { key: "MONGO_PASSWORD", label: "Database password", group: "Secrets", secret: true, set: true } ] };
const myFetch = async (url, o) => { sent.push({ url, method: (o && o.method) || "GET", headers: (o && o.headers) || {}, body: (o && o.body) || null });
  if (refuse && o && o.method === "POST") return { ok: false, status: 403, json: async () => ({ error: "Sign in again to change settings." }) };
  return { ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(SNAP)) }; };
((fetch) => {""" + PH.page_src("config-page.js") + r"""})(myFetch);
const tick = () => new Promise((r) => setTimeout(r, 10));
(async () => {
  const before = sent.length;
  for (const f of docOn["lg:settings-tab"] || []) f({ detail: "config" });
  await tick();
  const R = { onlyOnTab: before === 0, rows: lines(IDS.cfBody) };
  const inp = IDS.cfBody.querySelector(".cf-input");
  inp.value = "45"; inp.fire("input");
  R.saveOn = IDS.cfSave.disabled === false;
  inp.value = "9999"; inp.fire("input"); R.outOfRange = IDS.cfSave.disabled === true; R.rangeMsg = IDS.cfMsg.textContent;
  inp.value = "45"; inp.fire("input"); IDS.cfSave.fire("click"); await tick();
  R.post = sent.filter((s) => s.method === "POST").map((s) => ({ url: s.url, ct: s.headers["Content-Type"], tok: s.headers["X-CSRF-Token"], body: s.body }));
  R.saved = IDS.cfMsg.textContent;
  refuse = true; inp.value = "46"; inp.fire("input"); IDS.cfSave.fire("click"); await tick();
  R.refused = IDS.cfMsg.textContent; R.html = html; R.errs = ERRS;
  console.log(JSON.stringify(R));
})().catch((e) => console.log(JSON.stringify({ fatal: String(e && e.stack) })));
""")
    R = R or {}
    ok("config-page.js reads the settings only when its tab is opened", R.get("onlyOnTab") is True and "Wait for a heavy request" in (R.get("rows") or []),
       str(R) if R else raw[-300:])
    ok("...a secret says only that it is set", "Set (not shown)" in (R.get("rows") or []), str(R.get("rows")))
    ok("...a value outside its range cannot be saved, and it says so", R.get("saveOn") is True and R.get("outOfRange") is True
       and "outside its range" in (R.get("rangeMsg") or ""), str(R))
    post = (R.get("post") or [{}])[0]
    ok("it sends JSON with the CSRF token, to the configuration API", post.get("url") == "/api/admin/config" and post.get("ct") == "application/json"
       and post.get("tok") == "tok-made-up" and json.loads(post.get("body") or "{}") == {"values": {"HEAVY_WAIT_S": "45"}}, str(post))
    ok("...says Saved, and a refusal in the server's own words", R.get("saved") == "Saved." and R.get("refused") == "Sign in again to change settings.",
       f"{R.get('saved')} / {R.get('refused')}")
    ok("the page is built as text, never as HTML", R.get("html") == 0 and not R.get("errs"), f"{R.get('html')} {R.get('errs')}")
else:
    PH.no_node(ok, "node is there to run the page")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
