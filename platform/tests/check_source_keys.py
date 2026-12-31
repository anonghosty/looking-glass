#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings → Keys (key_box.py, source_keys.py, key_vault.py). The sources are stand-ins here: no name of theirs is looked up and
nothing is sent. Every key is made up and planted, so it can be looked for afterwards.
0 a save and a remove come back within a time limit, the connectors' too; if not, the rest is not begun
1 the store: encrypted, owner-only, bound to source, address and secret; the connectors' keys read as before
2 which key is used: .env wins; a new one is taken up without a restart, in a second process too; a file that cannot be read or
  is gone keeps the keys in use and says so in the bell, and is not written over; gone before a start: the bell says whose keys
3 test and save: the form first, then one question to the source's own server, saved at a plain yes only; every other outcome saves
  nothing and keeps the key before; the source's daily number and a person's tries are counted before sending
4 a source that says the key back, and a fault that holds it: the key is in no answer, audit entry, log or file; the service itself, as
  gunicorn runs it, with the platform's own settings: its request log and its error log; Caddy's log as our Caddyfile has it written
5 who may: administrators only, with the page's token and the confirmation, never in demo mode, before anything is sent
6 remove: only the key of this page; LG Activity's source is switched off when no key is left
Run: .venv/bin/python -B tests/check_source_keys.py"""
import base64
import hashlib
import http.client
import json
import logging
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)

PLAT = lg_inproc.platform_copy("lg-test-keys")       # before app is imported: every write lands in a temporary copy
ENVS = ("MAPBOX_TOKEN", "MALPEDIA_TOKEN", "NVD_API_KEY", "GREYNOISE_API_KEY", "ABUSEIPDB_API_KEY", "GEOLITE_ACCOUNT_ID", "GEOLITE_LICENSE_KEY")
SECRET = "ab" * 32
os.environ.update({"LG_QUIET": "1", "THREATMAP_SCHEDULE": "0", "TRUST_PROXY": "0", "ACCESS_MODE": "local", "CONNECTOR_KEY_SECRET": SECRET})
os.environ.update(dict.fromkeys(ENVS, ""))           # empty, not away: load_dotenv would set those of the .env again
for _name in os.listdir(os.path.join(PLAT, "data")):
    if _name.startswith(("source_keys.", "outside_sources", "outside_settings")):
        os.remove(os.path.join(PLAT, "data", _name))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from flask import Flask, g  # noqa: E402

import app as A  # noqa: E402
import auth  # noqa: E402
import connectors  # noqa: E402
import key_box as K  # noqa: E402
import outside_sources as O  # noqa: E402
import source_keys as S  # noqa: E402
import system_alerts  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if not cond and info != "" else ""), flush=True)


OLD, NEW = "planted-old-0123456789-abcdef", "planted-new-0123456789-abcdef"
GOOD = {"mapbox": ["pk.planted-new-0123456789"], "malpedia": [NEW], "nvd": [NEW], "greynoise": [NEW], "abuseipdb": [NEW], "geolite": ["91827364", "planted_new_0123456789"]}
HOSTS = {"mapbox": "api.mapbox.com", "malpedia": "malpedia.caad.fkie.fraunhofer.de", "nvd": "services.nvd.nist.gov", "greynoise": "api.greynoise.io",
         "abuseipdb": "api.abuseipdb.com", "geolite": "geolite.info"}
YES = {"mapbox": {"code": "TokenValid"}, "malpedia": {}, "nvd": {"totalResults": 1}, "greynoise": {"message": "pong", "offering": "enterprise", "plan": "made up"},
       "abuseipdb": {"data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0, "totalReports": 0, "numDistinctUsers": 0, "lastReportedAt": None, "usageType": "", "isp": "", "domain": "", "isTor": False, "reports": []}},
       "geolite": {"country": {"iso_code": "US", "names": {"en": "United States"}}, "subdivisions": [{"iso_code": "CA", "names": {"en": "California"}}]}}


class Wire:
    """In the place of connector_net.request."""

    def __init__(self):
        self.sent, self.back = [], None

    def __call__(self, method, url, headers=None, body=None, public=False, seconds=None):
        self.sent.append((method, url, dict(headers or {}), body, public, seconds))
        source = next(s for s, h in HOSTS.items() if url.startswith(f"https://{h}/"))
        status, d = self.back(source, url, headers) if self.back else (200, YES[source])
        return status, d if isinstance(d, bytes) else json.dumps(d).encode(), {}


class Told(logging.Handler):
    """Every line any logger writes."""

    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(self.format(record))


wire, told, AUDIT = Wire(), Told(), []
K.connector_net.request = wire
logging.getLogger().addHandler(told)
A.app.logger.addHandler(told)
tmp = tempfile.mkdtemp(prefix="lg-test-keys-")
ROLES = ("admin", "analyst", "researcher", "auditor", "management", "advisor")
PREFIX, UA = auth.CHECK_PREFIX + "8101", "lg-check-source-keys"
CL = lg_inproc.accounts(A, auth, tmp, PREFIX, UA, ROLES)
A.AUTH["audit"].add = lambda event, **k: AUDIT.append((event, k))
A.FEATURES["stepup"]["store"].path = os.path.join(tmp, "passkeys.json")
BOX, STORE = S.BOX, A.FEATURES["key_box"]["store"]
STEP = {"n": int(time.time() // 30) - 1}


def code():
    users, now = A.AUTH["users"], int(time.time() // 30)
    name = f"{PREFIX}-admin"
    if STEP["n"] > now + 1:
        with users.lock:
            users._load()
            users.data["users"][name]["totp_last"] = None
            users.save()
        STEP["n"] = now - 1
    STEP["n"] = max(STEP["n"], now - 1) + 1
    return auth.totp_at(users.data["users"][name]["totp"], STEP["n"] - 1)


def press(what, body, role="admin", confirm=True, token=None):
    """As the page does it: sent, confirmed when that is asked, sent again. token: of the last request, in place of the page's."""
    c, csrf = CL[role]
    h, p = {"User-Agent": UA, "X-CSRF-Token": csrf or ""}, f"/api/admin/keys/{what}"
    r = c.post(p, json=body, headers=h)
    if confirm and r.status_code == 403 and (r.get_json(silent=True) or {}).get("stepup"):
        got = c.post("/api/stepup/code", json={"code": code(), "method": "POST", "path": p.split("?")[0]}, headers=h).get_json() or {}
        r = c.post(p, json=body, headers={**h, "X-LG-Stepup": got.get("grant", ""), **({"X-CSRF-Token": token} if token else {})})
    return r


def fresh():
    """Nothing saved, nothing counted, nothing sent."""
    for f in (BOX.path, BOX.noted, STORE.kept, STORE.settings):
        if os.path.exists(f):
            os.remove(f)
    BOX.seen, BOX.held, BOX.trouble = "not yet", {}, ""
    A.FEATURES["key_box"]["tried"].clear()
    wire.sent.clear()
    AUDIT.clear()
    wire.back = None


def old(source):
    parts = [p.replace("new", "old") for p in GOOD[source]]
    BOX.save(source, parts, "Check Admin", time.time())
    return tuple(parts)


ONCE = """import sys
sys.path.insert(0, sys.argv[1])
import source_keys as S
box = S.Box(sys.argv[2])
box.save("nvd", [sys.argv[4]], "x", 1) if sys.argv[3] == "save" else box.remove("nvd")
print("back", bool(box.saved("nvd")))
"""


TARGET = """import os, sys, threading, types
sys.path.insert(0, sys.argv[1])
from flask import Flask, g
import connectors as C
C.probe = lambda *_a, **_k: (True, [])
app = Flask("targets")
app.before_request(lambda: setattr(g, "user", {"user": "lg-test-check"}))
api = C.install(app, {"base_dir": sys.argv[2], "audit": types.SimpleNamespace(add=lambda *_a, **_k: None), "has_perm": lambda _p: True, "csrf_ok": lambda: True, "fresh": lambda: True,
                      "people_name": lambda _u: "Check Person"})
vault, c, what = api["vault"], app.test_client(), sys.argv[3]
if what == "save":
    b = {"kind": "misp", "address": "https://misp.example.org/", "tlp": "amber", "name": "Made up", "key": "made-up-first-key"}
    r = c.post("/api/connectors", json={**b, "pass": c.post("/api/connectors/test", json=b).get_json().get("pass")})
else:
    r = c.post(f"/api/connectors/{next(iter(api['targets'].all()))}/{what}", json={"key": "made-up-second-key"})
print("plain lock" if isinstance(vault.lock, type(threading.Lock())) else "another lock", r.status_code, [vault.get(t, "https://misp.example.org/") for t in vault.entries()])
"""


def returns():
    """Box holds the file's lock while the vault takes it again; the connectors' vault has a plain lock, which nobody may hold then: their
    three routes that store or drop a key are pressed. Each in a process of its own: a hang ends there, red, and not here."""
    print("0. saving and removing come back")
    path, base, red = os.path.join(tmp, "once.enc"), os.path.join(tmp, "targets"), len(fails)
    os.makedirs(os.path.join(base, "data"))
    for child, where, what, want in ((ONCE, path, "save", "back True"), (ONCE, path, "remove", "back False"), (TARGET, base, "save", "plain lock 200 ['made-up-first-key']"),
                                     (TARGET, base, "key", "plain lock 200 ['made-up-second-key']"), (TARGET, base, "delete", "plain lock 200 []")):
        try:
            r = subprocess.run([sys.executable, "-B", "-c", child, PLAT, where, what, NEW], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
            got = r.stdout.strip() or r.stderr[-300:]
        except subprocess.TimeoutExpired:
            got = "not back after 30 s: it waits for its own lock"
        ok(f"{'a connector target' if child is TARGET else 'a source'}, {what}: done within 30 s", got == want, got)
    return len(fails) == red


def store():
    print("1. the store")
    fresh()
    kept = old("abuseipdb")
    raw = open(BOX.path, encoding="utf-8").read()
    ok("the file is the owner's only and holds no key", stat.S_IMODE(os.stat(BOX.path).st_mode) == 0o600 and OLD not in raw and base64.b64encode(OLD.encode()).decode() not in raw)
    ok("it is read back", BOX.parts("abuseipdb") == kept and BOX.saved("abuseipdb")[0] == "Check Admin")
    e, v = json.loads(raw)["abuseipdb"], BOX.vault
    ok("moved to another source or another address, it is no key", v.opened(e, "greynoise", S.KEYS["abuseipdb"].origin) is None and v.opened(e, "abuseipdb", "https://source.example") is None)
    was, os.replace = os.replace, raising(OSError(28, "No space left on device"))
    ok("a failed write of a key is said", refused(lambda: v.store("malpedia", NEW, S.KEYS["malpedia"].origin)))
    os.replace = was
    ok("...the keys before stay, and no half file is left", open(BOX.path, encoding="utf-8").read() == raw and not [n for n in os.listdir(tmp) if n.endswith(".tmp")], os.listdir(tmp))
    other = S.Box(BOX.path, {"CONNECTOR_KEY_SECRET": "cd" * 32})
    ok("under another secret it is no key, and that is said", other.parts("abuseipdb") == ("",) and "AbuseIPDB" in other.problem())
    ok("without the secret nothing can be saved", refused(lambda: S.Box(os.path.join(tmp, "none.enc"), {}).save("nvd", [NEW], "x", 1)))
    path = os.path.join(tmp, "connector_keys.enc")
    vault = connectors.Vault(path, {"CONNECTOR_KEY_SECRET": SECRET})
    vault.put("a1", NEW, "https://misp.example.org/")
    ok("the connectors' keys are kept by the same class, apart from these", issubclass(connectors.Vault, type(BOX.vault)) and vault.get("a1", "https://misp.example.org/x") == NEW
       and vault.get("a1", "https://other.example.org/") is None and BOX.vault.opened(json.load(open(path))["a1"], "a1", "https://misp.example.org:443") is None)
    aes, n = AESGCM(hashlib.sha256(b"looking-glass connectors|" + SECRET.encode()).digest()), b"\1" * 12
    origin = connectors.key_origin("https://misp.example.org/")
    before = {"v": 2, "n": base64.b64encode(n).decode(), "c": base64.b64encode(aes.encrypt(n, OLD.encode(), f"looking-glass connector key|2|a1|{origin}".encode())).decode()}
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"a1": before}, f)
    ok("a connector's key saved by an earlier release still reads", vault.get("a1", "https://misp.example.org/") == OLD)
    ok("each source of LG Activity has the same names and server in both lists", all(S.KEYS[k].envs == tuple(x for x in (s.account, s.env) if x) and s.url("192.0.2.1").startswith(S.KEYS[k].origin + "/")
                                                                                 for k, s in O.SOURCES.items() if s.env) and {k: v.origin for k, v in S.KEYS.items()} == {k: f"https://{h}" for k, h in HOSTS.items()})


def raising(e):
    def do(*_a):
        raise e
    return do


def refused(do):
    try:
        do()
    except (ValueError, OSError):
        return True
    return False


SECOND = """import sys
sys.path.insert(0, sys.argv[1])
import source_keys as S
S.BOX = S.Box(sys.argv[2])
for line in sys.stdin:
    print(S.key("NVD_API_KEY") or "none", flush=True)
"""


def which():
    print("2. which key is used")
    fresh()
    p = subprocess.Popen([sys.executable, "-B", "-c", SECOND, PLAT, BOX.path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def second():
        p.stdin.write("?\n")
        p.stdin.flush()
        return p.stdout.readline().strip()
    ok("at first neither process has a key", A.cve_intel.key == "" and second() == "none")
    r = press("save", {"source": "nvd", "key": GOOD["nvd"]})
    ok("saved in one process, both use it, without a restart", r.status_code == 200 and A.cve_intel.key == NEW and second() == NEW, r.get_json())
    BOX.save("nvd", [OLD], "x", 1)
    ok("...and a replaced one", A.cve_intel.key == OLD and second() == OLD)
    p.stdin.close()
    p.wait(timeout=20)
    old("mapbox"), old("malpedia")
    ok("the map, Malpedia and LG Activity's sources read it there too", A.geocoder.token == "pk.planted-old-0123456789" and A.malpedia.token == OLD and A.malpedia.enabled
       and not O.ready(O.SOURCES["geolite"]) and old("geolite") and O.ready(O.SOURCES["geolite"]))
    opened = []
    was, BOX.vault.entries = BOX.vault.entries, lambda: opened.append(1) or was()
    BOX.parts("nvd")
    n = len(opened)
    for _ in range(50):
        BOX.parts("nvd")
    ok("the file is not opened again while it is the same", n <= 1 and len(opened) == n, opened)
    BOX.vault.entries = was
    os.environ["NVD_API_KEY"] = "planted-env-0123456789"
    ok(".env wins", A.cve_intel.key == "planted-env-0123456789" and BOX.where("nvd") == "env")
    n = len(wire.sent)
    r = press("save", {"source": "nvd", "key": GOOD["nvd"]})
    ok("...the page says so, and tests and saves nothing", r.status_code == 400 and ".env" in r.get_json()["error"] and len(wire.sent) == n and BOX.saved("nvd"))
    os.environ["NVD_API_KEY"] = ""
    os.environ["GEOLITE_ACCOUNT_ID"] = "555"
    ok("half of MaxMind's two in .env does not count: the saved pair stays whole", S.parts("GEOLITE_LICENSE_KEY") == ("91827364", "planted_old_0123456789"))
    os.environ["GEOLITE_ACCOUNT_ID"] = ""
    ok("nothing to say in the bell", not system_alerts.Alerts._source_keys(time.time()))
    ok("the list beside it has the names of the sources and nothing else", json.load(open(BOX.noted)) == ["geolite", "malpedia", "mapbox", "nvd"] and stat.S_IMODE(os.stat(BOX.noted).st_mode) == 0o600)
    good = open(BOX.path, "rb").read()
    for name, do in (("damaged", lambda: open(BOX.path, "wb").write(b"{")), ("not of this form", lambda: open(BOX.path, "wb").write(b"[1]")), ("gone", lambda: os.remove(BOX.path))):
        do()
        ok(f"the file is {name}: the keys in use stay", A.cve_intel.key == OLD and A.geocoder.token.startswith("pk."))
        bell = system_alerts.Alerts._source_keys(time.time())
        ok("...the bell says it and leads to the tab", len(bell) == 1 and bell[0]["link"] == "/settings#keys" and "source_keys.enc" in bell[0]["text"], bell)
        n = len(wire.sent)
        r = press("save", {"source": "nvd", "key": GOOD["nvd"]})
        ok("...and nothing is asked or written over it", r.status_code == 503 and len(wire.sent) == n and (name == "gone") == (not os.path.exists(BOX.path)), r.get_json())
        with open(BOX.path, "wb") as f:
            f.write(good)
        os.utime(BOX.path, ns=(time.time_ns(), time.time_ns()))
        ok("...put back, all is well again", BOX.problem() == "" and A.cve_intel.key == OLD, BOX.problem())

    print("   started again without the file")
    os.remove(BOX.path)
    S.BOX = again = S.Box(BOX.path)
    bell = system_alerts.Alerts._source_keys(time.time())
    ok("no key, and the bell says whose are gone", again.parts("nvd") == ("",) and len(bell) == 1 and all(n in bell[0]["text"] for n in ("NVD", "Mapbox", "Malpedia", "MaxMind")) and "AbuseIPDB" not in bell[0]["text"], bell)
    again.save("nvd", [NEW], "x", 1)
    ok("...a key can be added again, and the word is gone", again.shut() == "" and again.parts("nvd") == (NEW,) and not system_alerts.Alerts._source_keys(time.time()))
    again.remove("nvd")
    os.remove(BOX.path)
    ok("every key removed by hand on the page, then the file: nothing is missed", S.Box(BOX.path).problem() == "")
    os.remove(BOX.noted)
    ok("never a key here: no word", S.Box(BOX.path).problem() == "")
    with open(BOX.noted, "w", encoding="utf-8") as f:
        f.write('{"nvd"')
    ok("the list itself is damaged: no word, no error", S.Box(BOX.path).problem() == "")
    S.BOX = BOX


def saves():
    print("3. test and save")
    for source, key in GOOD.items():
        fresh()
        r = press("save", {"source": source, "key": key})
        s = wire.sent[0] if wire.sent else ("",) * 6
        ok(f"{source}: one question to its own server, over https, public only, with an end; then saved", r.status_code == 200 and len(wire.sent) == 1 and s[0] == "GET" and s[1].startswith(f"https://{HOSTS[source]}/")
           and s[4] is True and 0 < s[5] <= K.SECONDS and BOX.parts(source) == tuple(key), (r.get_json(), wire.sent))
        ok("...the key is in the address of the question for Mapbox alone", (key[-1] in s[1]) == (source == "mapbox"))
        card = next(c for c in r.get_json()["keys"] if c["source"] == source)
        ok("...the page is told where it is, who and when, by name", card["where"] == "stored" and card["by"] == "Check Admin" and card["at"] > 0 and PREFIX not in r.get_data(as_text=True), card)
        ok("...the audit log: added, tested", [e for e, _k in AUDIT if e.startswith("source_key")] == ["source_key_saved"] and "added" in next(k["detail"] for e, k in AUDIT if e == "source_key_saved"))
        ok("...it enabled nothing", not STORE.switches()[0].get(source, {}).get("on"))
        if source in O.SOURCES:
            ok("...it counts as one of the day, about no visitor", STORE.read(time.time())["used"][source]["all"] == 1 and (K.ADDRESS in s[1]) == (source != "greynoise"))
    print("   everything but a plain yes")

    for source, key in GOOD.items():
        limits = {"no": [401, 403], "limit": [429], "unclear": [500, 302, 204]}
        for kind, all_ in limits.items():
            for status in all_:
                fresh()
                kept = old(source)
                wire.back = lambda *_a, status=status: (status, {})
                r = press("save", {"source": source, "key": key})
                ok(f"{source}, {status} ({kind}): not saved, the key before stays", r.status_code == 400 and "Nothing was saved" in r.get_json()["error"] and BOX.parts(source) == kept
                   and [e for e, _k in AUDIT if e.startswith("source_key")] == ["source_key_not_saved"], r.get_json())
        for name, back in (("no way to it", raising(K.connector_net.Refused("port", "made up"))), ("a broken answer", lambda *_a: (200, b"\xff{")), ("a fault", raising(RuntimeError(NEW)))):
            if name == "a broken answer" and source in ("malpedia", "nvd"):       # their question is answered by the status alone
                continue
            fresh()
            kept = old(source)
            wire.back = back
            r = press("save", {"source": source, "key": key})
            ok(f"{source}, {name}: not saved, the key before stays", r.status_code == 400 and BOX.parts(source) == kept, r.get_json())
    for source, d in (("mapbox", {"code": "TokenRevoked"}), ("mapbox", {}), ("greynoise", {"message": "pong"}), ("greynoise", {"message": "pong", "expiration": "2027-01-01"}), ("greynoise", {"message": "pong", "plan": " "}), ("greynoise", {"message": "pong", "plan": 1}), ("greynoise", {"plan": "made up"}), ("greynoise", {}), ("abuseipdb", {}), ("geolite", [])):
        fresh()
        wire.back = lambda *_a, d=d: (200, d)
        r = press("save", {"source": source, "key": GOOD[source]})
        ok(f"{source}, a 200 that does not say yes ({json.dumps(d)}): not saved", r.status_code == 400 and not BOX.saved(source), r.get_json())
    print("   the form, the counts, the secret")
    for source, key in (("mapbox", ["sk.planted-new-0123456789"]), ("mapbox", [NEW]), ("mapbox", ["pk.with space-0123"]), ("malpedia", ["short"]), ("nvd", ["line\nbreak-0123"]), ("nvd", [""]), ("nvd", NEW), ("nvd", [1]),
                        ("greynoise", ["k\u00e9y-with-an-accent"]), ("geolite", ["91827364"]), ("geolite", ["accountx", "planted_new_0123456789"]), ("geolite", ["91827364", "x"]), ("shadowserver", [NEW]), (["nvd"], [NEW]), (None, [NEW])):
        fresh()
        r = press("save", {"source": source, "key": key})
        words = r.get_json()["error"]
        ok(f"{source}, not its form: refused before anything is sent", r.status_code == 400 and not wire.sent and not any(p in words for p in (key if isinstance(key, list) else [key]) if isinstance(p, str) and len(p) > 5), words)
    ok("a secret token of Mapbox gets its own words", "secret token" in K.wrong_form("mapbox", ("sk.planted-new-0123456789",)))
    fresh()
    for _ in range(O.SOURCES["greynoise"].cap):
        STORE.take("greynoise", False, time.time())
    r = press("save", {"source": "greynoise", "key": GOOD["greynoise"]})
    ok("the source's queries of the day are used: nothing is sent", r.status_code == 429 and not wire.sent, r.get_json())
    fresh()
    wire.back = lambda *_a: (401, {})
    said = [press("save", {"source": "nvd", "key": GOOD["nvd"]}).status_code for _ in range(K.TRIES + 1)]
    ok(f"at most {K.TRIES} tests of one person in ten minutes", said == [400] * K.TRIES + [429] and len(wire.sent) == K.TRIES, said)
    fresh()
    os.environ["CONNECTOR_KEY_SECRET"] = ""
    r = press("save", {"source": "nvd", "key": GOOD["nvd"]})
    page = CL["admin"][0].get("/api/admin/keys", headers={"User-Agent": UA}).get_json()
    ok("without CONNECTOR_KEY_SECRET: nothing is asked, and the page says so and names .env", r.status_code == 400 and not wire.sent and "CONNECTOR_KEY_SECRET" in page["note"] and ".env" in page["note"])
    os.environ["CONNECTOR_KEY_SECRET"] = SECRET
    fresh()
    STORE.put("abuseipdb", "192.0.2.1", {"state": "failed", "at": time.time()}, {"why": "made up", "all": True}, time.time())
    press("save", {"source": "abuseipdb", "key": GOOD["abuseipdb"]})
    ok("a source that had stopped after a refusal can be asked again with the new key", STORE.read(time.time())["stopped"] == {})


START = time.time() - 2
PLANTED = [key[-1] for key in GOOD.values()]
PLANTED += [base64.b64encode(p.encode()).decode() for p in (*PLANTED, ":".join(GOOD["geolite"]))]      # also as MaxMind is sent it


def traces(planted):
    """Where one of these texts is found: every file of the service's folder written since this check began, the log lines, the audit entries."""
    found = [f"log: {x[:80]}" for x in told.lines if any(p in x for p in planted)] + [f"audit: {e}" for e, k in AUDIT if any(p in json.dumps(k, default=str) for p in planted)]
    for top in (os.path.join(PLAT, "data"), os.path.join(PLAT, "logs"), tmp):
        for folder, _dirs, names in os.walk(top):
            for name in names:
                try:
                    if os.path.getmtime(os.path.join(folder, name)) < START:
                        continue
                    with open(os.path.join(folder, name), "rb") as f:
                        text = f.read()
                except OSError:
                    continue
                if any(p.encode() in text for p in planted):
                    found.append(name)
    return found


def echo():
    print("4. a source that says the key back")
    planted, whole = PLANTED, [*PLANTED, *(p for key in GOOD.values() for p in key)]      # the account's number could stand in a file by chance
    for source, key in GOOD.items():
        for status in (200, 400, 401, 500):
            fresh()
            wire.back = lambda _s, url, head, status=status: (status, {"error": f"bad key {url} {head}", "code": url, "message": str(head)})
            r = press("save", {"source": source, "key": key})
            text = r.get_data(as_text=True) + json.dumps(dict(r.headers))
            wrong = [p for p in whole if p in text] + traces(planted)
            ok(f"{source}, {status} with the key in it: in no answer, log, audit entry or file", not wrong, wrong)
        fresh()

        def broken(_s, url, head):
            raise ValueError(f"Invalid header value {head} {url}")
        wire.back = broken
        r = press("save", {"source": source, "key": key})
        wrong = [p for p in whole if p in r.get_data(as_text=True)] + traces(planted)
        ok(f"{source}, a fault with the key in its words: the same", r.status_code == 400 and not wrong, wrong)
        fresh()
        r = press("save", {"source": source, "key": key})
        page = CL["admin"][0].get("/api/admin/keys", headers={"User-Agent": UA}).get_data(as_text=True)
        conf = CL["admin"][0].get("/api/admin/config", headers={"User-Agent": UA}).get_data(as_text=True)
        wrong = [p for p in whole if p in r.get_data(as_text=True) + page + conf] + traces(planted)
        ok(f"{source}, saved: the same, and neither page gives any of it", r.status_code == 200 and not wrong, wrong)


SERVICE = """import json, os
from flask import Flask, g, request
import auth, connector_net, key_box, source_keys
HERE = os.path.dirname(os.path.abspath(__file__))
source_keys.BOX = source_keys.Box(os.path.join(HERE, source_keys.FILE))


class Line:
    # in the place of the connection alone: the platform's own request() runs, up to the moment it would send
    over = False

    def __init__(self, *_a):
        self.said = b""

    def left(self):
        return 10

    def end(self):
        pass

    close = end

    def request(self, method, path, body=None, headers=None):
        self.how, self.said = request.headers["X-How"], f"{method} {path} {headers}"
        if self.how == "no way":
            raise OSError(self.said)
        if self.how == "fault":
            raise ValueError("Invalid header value " + self.said)

    def getresponse(self):
        good = json.loads(os.environ["LG_CHECK_ANSWER"])
        self.status = 401 if self.how == "no" else 200
        self.text = json.dumps({"error": self.said} if self.how == "no" else {**good, "said": self.said}).encode()
        return self

    def read(self, _n):
        return self.text

    def getheaders(self):
        return [("X-Said", self.said)]


connector_net.resolve, connector_net._Pinned = (lambda *_a: "192.0.2.1"), Line
app = Flask("keys_service")
app.before_request(lambda: setattr(g, "user", {"user": request.headers["X-Who"]}))
key_box.install(app, {"has_perm": lambda _p: True, "csrf_ok": lambda: True, "fresh": lambda: True, "old_session": lambda t: t, "audit": auth.Audit(os.path.join(HERE, "audit.log")),
                      "people_name": lambda _u: "Made-up Person", "public_demo": lambda: False, "data_dir": HERE, "logger": app.logger})
"""


def service():
    """The key box under the platform's own gunicorn settings, all it says kept in one file: [(source, how, status)], the requests, the folder."""
    folder = os.path.join(tmp, "service")
    os.mkdir(folder)
    shutil.copy(os.path.join(PLAT, "gunicorn.conf.py"), folder)
    with open(os.path.join(folder, "keys_service.py"), "w", encoding="utf-8") as f:
        f.write(SERVICE)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    got, sent = [], []
    with open(os.path.join(folder, "service.log"), "wb") as log:
        p = subprocess.Popen([sys.executable, "-B", "-m", "gunicorn", "--chdir", folder, "--config", os.path.join(folder, "gunicorn.conf.py"), "--workers", "1", "--threads", "8", "--bind", f"127.0.0.1:{port}",
                              "--access-logfile", "-", "--log-level", "debug", "keys_service:app"], cwd=folder, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                             env={**os.environ, "LG_CHECK_ANSWER": json.dumps({k: v for a in YES.values() for k, v in a.items()}), "PYTHONPATH": os.pathsep.join([PLAT, *filter(None, [os.environ.get("PYTHONPATH")])]), "CONNECTOR_KEY_SECRET": SECRET})
        try:
            for source, key in GOOD.items():
                for how in ("no", "no way", "fault", "yes"):
                    head = {"Content-Type": "application/json", "X-Who": source, "X-How": how, "User-Agent": UA, "X-CSRF-Token": "made-up"}
                    sent.append(("/api/admin/keys/save", head))
                    got.append((source, how, asked(port, head, json.dumps({"source": source, "key": key}), p)))
        finally:
            p.terminate()
            p.wait(timeout=30)
    return got, sent, folder


def asked(port, head, body, p):
    """The status of one request; while the service still starts it is tried again."""
    for _ in range(150):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            c.request("POST", "/api/admin/keys/save", body=body, headers=head)
            r = c.getresponse()
            r.read()
            return r.status
        except OSError:
            if p.poll() is not None:
                return 0
            time.sleep(0.2)
        finally:
            c.close()
    return 0


def logs():
    print("   the logs of the service and of Caddy")
    got, sent, folder = service()
    want = [(source, how, 200 if how == "yes" else 400) for source in GOOD for how in ("no", "no way", "fault", "yes")]
    with open(os.path.join(folder, "service.log"), encoding="utf-8", errors="replace") as f:
        said = f.read()
    ok("each of the six keys was refused, had no way out, met a fault and was saved, in a real service", got == want, (got, said[-300:]))
    ok("...which wrote a line for each request, and one for each fault", said.count('"POST /api/admin/keys/save HTTP') == len(want) and all(f"the test of a key of {S.KEYS[s].name} failed: ValueError" in said for s in GOOD), said[-500:])
    names = sorted(n for n in os.listdir(folder) if os.path.isfile(os.path.join(folder, n)))
    site = subprocess.run(["bash", os.path.join(PLAT, "deploy", "caddy_front.sh"), "render", "--domain", "lg.example.org", "--public-port", "443", "--backend-port", "5000"], capture_output=True, text=True, timeout=30).stdout
    cut = re.search(r'request>uri regexp "(.+)" "\$\{1\}"$', site, re.M)
    gone = set(re.findall(r"^\t\t\t(\S+) delete$", site, re.M))
    own = re.findall(r"^\tlog_append (\w+) (\S+)$", site, re.M)
    ok("Caddy's log as our Caddyfile has it: no headers, no query, and of its own fields none that could hold a body or another header", bool(cut) and {"request>headers", "resp_headers", "request>tls"} <= gone
       and all(v in ("{http.request.header.User-Agent}", "{lg_came}") or v.startswith("{http.request.tls.") for _n, v in own), site[-300:])
    lines = [json.dumps({"request": {"method": "POST", "host": "lg.example.org", "uri": re.sub(cut[1], lambda m: m[1] or "", uri) if cut else uri, **({} if "request>headers" in gone else {"headers": head})}, "ua": head["User-Agent"]}) for uri, head in sent]
    with open(os.path.join(folder, "caddy.log"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    for source, key in GOOD.items():
        planted = [key[-1], base64.b64encode(key[-1].encode()).decode(), base64.b64encode(":".join(key).encode()).decode()]
        found = []
        for name in [*names, "caddy.log"]:
            with open(os.path.join(folder, name), "rb") as f:
                text = f.read()
            found += [name for p in planted if p.encode() in text]
        ok(f"{source}: the key is in no log and no file of it ({len(names) + 1} files searched)", len(names) >= 6 and not found, (found, names))


def who():
    print("5. who may")
    for role in [r for r in CL if r != "admin"]:
        fresh()
        said = [press("save", {"source": "nvd", "key": GOOD["nvd"]}, role).status_code, press("remove", {"source": "nvd"}, role).status_code, CL[role][0].get("/api/admin/keys", headers={"User-Agent": UA}).status_code]
        ok(f"{role}: refused, nothing sent", all(x in (401, 403) for x in said) and not wire.sent and not BOX.saved("nvd"), said)
    fresh()
    old("nvd")
    for what, body in (("save", {"source": "nvd", "key": GOOD["nvd"]}), ("remove", {"source": "nvd"})):
        r = press(what, body, confirm=False)
        ok(f"{what} without the confirmation: asked for it, nothing sent or changed", r.status_code == 403 and r.get_json().get("stepup") and not wire.sent and BOX.parts("nvd") == (OLD,), r.get_json())
        r = press(what, body, token="wrong")
        ok(f"{what} without the page's token: refused", r.status_code == 403 and not r.get_json().get("stepup") and not wire.sent and BOX.parts("nvd") == (OLD,), r.get_json())
        r = press(f"{what}?demo=1", body)
        ok(f"{what} in demo mode: refused", r.status_code == 403 and "demo" in r.get_json()["error"] and not wire.sent and BOX.parts("nvd") == (OLD,))
    ok("the page in demo mode: refused", CL["admin"][0].get("/api/admin/keys?demo=1", headers={"User-Agent": UA}).status_code == 403)
    small = Flask("lg-check-keys")
    small.before_request(lambda: setattr(g, "user", {"user": "lg-test-check"}))
    K.install(small, {"has_perm": lambda _p: True, "csrf_ok": lambda: True, "fresh": lambda: False, "old_session": lambda t: t, "audit": A.AUTH["audit"], "people_name": lambda _u: "",
                      "public_demo": lambda: False, "data_dir": tmp, "logger": A.app.logger})
    for what, body in (("save", {"source": "nvd", "key": GOOD["nvd"]}), ("remove", {"source": "nvd"})):
        r = small.test_client().post(f"/api/admin/keys/{what}", json=body)
        ok(f"{what} with a session too old for changes: sign in again first, nothing sent", r.status_code == 403 and r.get_json()["reauth"] and not wire.sent and BOX.parts("nvd") == (OLD,), r.get_json())


def remove():
    print("6. remove")
    fresh()
    old("abuseipdb"), old("nvd")
    STORE.switch("abuseipdb", "on", True, "Check Admin", time.time())
    r = press("remove", {"source": "abuseipdb"})
    ok("the key is gone, the source is off, the other keys stay", r.status_code == 200 and not BOX.saved("abuseipdb") and STORE.switches()[0]["abuseipdb"]["on"] is False and BOX.saved("nvd"), r.get_json())
    ok("...recorded, and nothing was sent", [e for e, _k in AUDIT if e.startswith("source_key")] == ["source_key_removed"] and not wire.sent)
    old("greynoise")
    STORE.switch("greynoise", "on", True, "Check Admin", time.time())
    os.environ["GREYNOISE_API_KEY"] = "planted-env-0123456789"
    r = press("remove", {"source": "greynoise"})
    ok("one in .env stays in use, so the source stays on", r.status_code == 200 and not BOX.saved("greynoise") and STORE.switches()[0]["greynoise"]["on"] is True and O.ready(O.SOURCES["greynoise"])
       and "disabled" not in [k for e, k in AUDIT if e == "source_key_removed"][-1]["detail"], r.get_json())
    os.environ["GREYNOISE_API_KEY"] = ""
    old("geolite")
    STORE.switch("geolite", "on", True, "Check Admin", time.time())
    os.environ["GEOLITE_ACCOUNT_ID"] = "555"
    r = press("remove", {"source": "geolite"})
    ok("half of MaxMind's two in .env is no key: the source is off", r.status_code == 200 and STORE.switches()[0]["geolite"]["on"] is False and not O.ready(O.SOURCES["geolite"]), r.get_json())
    os.environ["GEOLITE_ACCOUNT_ID"] = ""
    os.environ["NVD_API_KEY"] = "planted-env-0123456789"
    r = press("remove", {"source": "nvd"})
    ok("one in .env stays in use; only this page's is removed", r.status_code == 200 and A.cve_intel.key == "planted-env-0123456789" and not BOX.saved("nvd"))
    r = press("remove", {"source": "nvd"})
    ok("...nothing of this page's left: said", r.status_code == 400, r.get_json())
    os.environ["NVD_API_KEY"] = ""


for part in (store, which, saves, echo, logs, who, remove) if returns() else ():      # else every part would wait for ever
    part()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
shutil.rmtree(tmp, ignore_errors=True)
sys.stdout.flush()
os._exit(1 if fails else 0)
