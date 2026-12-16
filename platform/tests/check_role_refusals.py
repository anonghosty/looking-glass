#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Who gets through each route (privilege escalation through the API): every route and method of the app is called
in-process as an account with no permission at all, as one account per single permission, and as each built-in role.
Changes are sent as JSON with the session's own form token, so a refusal can only come from the permission check.

The result is the app's permission map: for each route and method, open to any signed-in account, opened by which
single permissions, and which built-in roles get through. It is compared with the reviewed map in
tests/role_access_map.json: a route that opens for a permission or role it did not open for before, or a new route, fails
until the map is reviewed and updated (LG_UPDATE_ROLE_MAP=1 writes the current map, for review in its diff).
The map carries a sha256 of the rules it was made from (auth.py's path lists and role/permission tables,
external_access.py's lists): when those change and the map was not regenerated in the same change, this check fails.
The recipient rule too: /api/findings/people?kind=management lists only accounts whose role holds 'management'
(admins too, by design until the maintainer rules), and a review sent to anyone else is refused by the server.

The app runs on a temporary linked copy of the platform with its own copy of data/ (tests/lg_inproc.py), and the live
data/ is compared before and after. Nothing is written: the account, session, counter, role and first-run stores are temporary files, the audit log is a
list, and while the routes run every file write outside the temporary folder, every database write, every new process
and every connection to another computer is refused. Answers that need the reports database are skipped where there is
none (as on GitHub): such a route counts by its refusal, which comes first.
Run: .venv/bin/python tests/check_role_refusals.py"""
import atexit, base64, builtins, json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, time
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
# run on its own too: the fresh check before high-value actions would answer 403 "stepup" before the permission check,
# and a route missing its permission would then pass as "refused" (review 2026-11-29); check_stepup.py tests that gate
HERE = os.path.dirname(os.path.abspath(__file__))
MAP_FILE = os.path.join(HERE, "role_access_map.json")
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-role-refusals")  # the app runs on a copy of data/, never the live one
DATA_BEFORE = lg_inproc.data_snapshot()
import app as A  # noqa: E402
import stepup  # noqa: E402
getattr(stepup, "harness_off", lambda: None)()   # the fresh check off for this app (96432aa has no such switch)
import auth  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

import lg_no_db_fast  # noqa: E402

if lg_no_db_fast.apply(os.path.dirname(HERE)):
    print("no database answers here: database calls fail at once (the permission check comes first on every route)")

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:1500]}]" if info and not cond else ""), flush=True)


_TMPS, _RMTREE = [], shutil.rmtree             # this check's temporary folders: removed on every exit path
_OS = {n: getattr(os, n) for n in ("open", "unlink", "rmdir", "remove")}   # the real ones: the write guard replaces them


def _tmp(path):
    _TMPS.append(path)
    return path


def _tmp_rm():                                 # at exit (atexit), or called before an os._exit; the guard's stand-ins put back
    for n, f in _OS.items():
        setattr(os, n, f)
    for p in _TMPS:
        _RMTREE(p, ignore_errors=True)


def _tmp_left():                               # the row: none is left after the removal (registered first: runs last)
    left = [p for p in _TMPS if os.path.exists(p)]
    if left:                                   # silent when none is left: the check's own summary stays its last line
        print(f"  FAIL the temporary folders are removed at exit  [{left}]", flush=True)
        os._exit(1)


atexit.register(_tmp_left)
atexit.register(_tmp_rm)

tmp = _tmp(tempfile.mkdtemp(prefix="lg-role-refusals-"))
AU = A.AUTH
users, sessions, throttle, audit, roles = AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["roles"]
audit.add = lambda ev, **k: None
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
AU["setup"].path = os.path.join(tmp, "setup_code")
sessions.s.clear(); throttle.fail.clear()
# Trace a leak's record of copies: every file a signed-in account downloads is sealed into it (insider.py); the walk
# downloads audit CSVs, PDFs and host lists, so the record is a temporary file too (never data/copy_seals.jsonl)
SEALER = ((getattr(A, "FEATURES", {}) or {}).get("insider") or {}).get("sealer")
if SEALER is not None:
    SEALER.path = os.path.join(tmp, "copy_seals.jsonl")
ok("Trace a leak's record of copies is a temporary file before the first request",
   SEALER is None or os.path.realpath(SEALER.path).startswith(os.path.realpath(tmp) + os.sep), getattr(SEALER, "path", ""))
RUN = "lg-test-" + str(secrets.randbelow(10**9))      # the made-up accounts of this run (auth.CHECK_PREFIX, reserved)
import person_code  # noqa: E402
person_code.configure(tmp)       # the person-code key too: made here, before the guards (a fresh key folder would else
person_code._key()               # be written mid-walk, refused, and a refusal page answer 500, counted as "through")
PERMS = sorted(auth.PERMS)
BUILTIN = sorted(set(auth.DEFAULT_ROLES) | set(auth.FIXED_ROLES))
# made-up roles: none, and one per permission
for p in PERMS:
    roles.roles["lgperm-" + p] = [p]
roles.roles["lgperm-none"] = []
H = generate_password_hash("Steady-Harbour-Lantern-63!")
WHO = {"none": "lgperm-none", **{"perm:" + p: "lgperm-" + p for p in PERMS}, **{"role:" + r: r for r in BUILTIN}}
ACC = {f"{RUN}-{i}": {"hash": H, "role": role, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                     "changed": 0, "created": 1, "pw_set_at": int(time.time()), "profile": {"full_name": f"Check {i}"}}
       for i, (who, role) in enumerate(WHO.items())}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": ACC}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-role-refusals"
CL = {}
for (who, role), name in zip(WHO.items(), ACC):
    tok = sessions.create(name, "127.0.0.1", UA)
    c = A.app.test_client(); c.set_cookie("lg_session", tok)
    CL[who] = (c, sessions.s[auth._h(tok)]["csrf"])
NAME_OF = dict(zip(WHO, ACC))                      # who -> the made-up account's sign-in name

# ------------------------------------------------------------------ the fingerprint of what decides access
# The reviewed map is only as good as the rules it was made from: it carries a sha256 of auth.py's path lists and
# role/permission tables and external_access.py's lists, and this check FAILS when they changed but the map was not
# regenerated in the same change (LG_UPDATE_ROLE_MAP=1, then review the diff)
import external_access  # noqa: E402
FP_AUTH = ("PERMS", "DEFAULT_ROLES", "FIXED_ROLES", "AUDITOR_ROLE", "AUDITOR_PERMS", "EXCLUSIVE_PERMS", "MANAGEMENT_ONLY",
           "LOWEST_ROLE", "OWN_PATHS", "PUBLIC_PATHS", "PUBLIC_STATIC", "ROUTE_CHECKS_PATHS", "AUDIT_PATHS", "ADVISORY_PATHS",
           "DEFINITIONS_PATHS", "MANAGEMENT_PATHS", "PEACE_PERMS", "PEACE_CLOSED", "PEACE_PATHS", "EXPORT_PATHS",
           "TEST_PREFIX", "CHECK_PREFIX")
FP_EXT = ("EXTERNAL_PERMS", "PAGES", "COMMON_API", "MAP_API", "SERVICES_API", "INTELLIGENCE_API", "ACCOUNT", "ALLOWED")


def _canon(v):
    if isinstance(v, dict):
        return {str(k): _canon(x) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
    if isinstance(v, (set, frozenset)):
        return sorted(_canon(x) for x in v)
    if isinstance(v, (list, tuple)):
        return [_canon(x) for x in v]
    if hasattr(v, "pattern"):                      # a compiled regular expression
        return {"regex": v.pattern}
    return v if isinstance(v, (str, int, float, bool)) or v is None else repr(v)


# Besides the named tables: EVERY module-level *_PATHS / *_PERMS table of auth.py (and *_PATHS / *_PERMS / *_API of
# external_access.py), found in their source, so a new path list is covered the day it is added; and the code that
# reads them: auth.path_in and every before_request gate of auth.py and external_access.py, by their code without
# comments (a change to a comment alone does not count, a change to the code does)
FP_AUTH_RX = re.compile(r"^[A-Z][A-Z0-9_]*_(PATHS|PERMS)$")
FP_EXT_RX = re.compile(r"^[A-Z][A-Z0-9_]*_(PATHS|PERMS|API)$")


def module_tables(src, rx):
    """The module-level names assigned in src that match rx."""
    out = set()
    for node in ast.parse(src).body:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target] \
            if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
        out |= {n.id for t in targets for n in ast.walk(t) if isinstance(n, ast.Name) and rx.match(n.id)}
    return out


def gate_sources():
    """{name: source} of auth.path_in and of every before_request function of auth.py and external_access.py."""
    import inspect
    out = {"auth.path_in": inspect.getsource(auth.path_in)}
    for fn in A.app.before_request_funcs.get(None, []):
        mod = getattr(fn, "__module__", "")
        if mod in ("auth", "external_access"):
            out[f"{mod}.before_request.{fn.__name__}"] = inspect.getsource(fn)
    return out


def code_shape(src):
    """The code without its comments, blank lines and runs of spaces: the same text under every Python version (a
    syntax-tree dump is not), and a comment alone changes nothing."""
    import io
    import textwrap
    import tokenize
    src = textwrap.dedent(src)
    lines = src.splitlines(True)
    cuts = [t.start for t in tokenize.generate_tokens(io.StringIO(src).readline) if t.type == tokenize.COMMENT]
    for r, c in sorted(cuts, reverse=True):
        lines[r - 1] = lines[r - 1][:c] + "\n"
    return "\n".join(" ".join(ln.split()) for ln in "".join(lines).splitlines() if ln.strip())


def rules_fingerprint(auth_src=None, ext_src=None, gates=None):
    import hashlib
    parts = rules_parts(auth_src, ext_src, gates)
    return hashlib.sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode()).hexdigest(), sorted(parts)


def rules_parts(auth_src=None, ext_src=None, gates=None):
    """{name: canonical value} of everything the fingerprint covers."""
    import hashlib
    if auth_src is None:
        with real_open_fp(auth.__file__, encoding="utf-8") as fh:
            auth_src = fh.read()
    if ext_src is None:
        with real_open_fp(external_access.__file__, encoding="utf-8") as fh:
            ext_src = fh.read()
    names_a = sorted(set(FP_AUTH) | module_tables(auth_src, FP_AUTH_RX))
    names_e = sorted(set(FP_EXT) | module_tables(ext_src, FP_EXT_RX))
    parts = {f"auth.{n}": _canon(getattr(auth, n, "<missing>")) for n in names_a}
    parts.update({f"external_access.{n}": _canon(getattr(external_access, n, "<missing>")) for n in names_e})
    parts["external_access.ACCOUNT_RX"] = _canon(getattr(external_access, "ACCOUNT_RX", "<missing>"))
    for k, s in (gate_sources() if gates is None else gates).items():
        parts[f"code:{k}"] = hashlib.sha256(code_shape(s).encode()).hexdigest()
    return parts


import ast  # noqa: E402
real_open_fp = builtins.open
FP_NOW, FP_COVERS = rules_fingerprint()
if os.environ.get("LG_ROLE_MAP_FINGERPRINT") == "1":     # the rules' fingerprint alone (no walk), for the map's header
    import hashlib
    print(f"rules fingerprint {FP_NOW}")
    for k, v in sorted(rules_parts().items()):         # each part's own sha256 (to see which one changed)
        print(f"  part {k} {hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()[:16]}")
    print(json.dumps({"sha256": FP_NOW, "covers": FP_COVERS}))
    sys.stdout.flush()
    _tmp_rm()
    os._exit(0)
G0 = gate_sources()
with real_open_fp(auth.__file__, encoding="utf-8") as _fh:
    AUTH_SRC = _fh.read()
ok("the fingerprint covers every *_PATHS / *_PERMS table of auth.py, found in its source (not only a fixed list)",
   all(f"auth.{n}" in FP_COVERS for n in module_tables(AUTH_SRC, FP_AUTH_RX)) and module_tables(AUTH_SRC, FP_AUTH_RX),
   sorted(module_tables(AUTH_SRC, FP_AUTH_RX)))
ok("...a new path list added to auth.py changes it",
   rules_fingerprint(auth_src=AUTH_SRC + "\nMADEUP_NEW_PATHS = ('/made-up/',)\n")[0] != FP_NOW)
ok("...and so does a change to path_in or to the before_request gate (their code, not their comments)",
   "auth.path_in" in G0 and any(k.startswith("auth.before_request.") for k in G0)
   and all(rules_fingerprint(gates=dict(G0, **{k: G0[k].replace("return ", "return not ", 1)}))[0] != FP_NOW
           for k in G0 if "return " in G0[k])
   and rules_fingerprint(gates=dict(G0, **{"auth.path_in": G0["auth.path_in"] + "    # a made-up comment\n"}))[0] == FP_NOW,
   sorted(G0))

# ------------------------------------------------------------------ the recipient rule (before the guards: no write here)
# /api/findings/people?kind=management lists only accounts whose role holds 'management' (today admins too, by design
# until the maintainer rules), and a review sent to an account outside that list is refused by the server. The
# expected roles come from the role table as ROLES.md states it, not from the app's own lookup.
print("\nthe recipient rule: who a review can go to (management)")
ROLE_TABLE = {"external": {"view"}, "analyst": {"view", "unmasked", "export", "malpedia"}, "researcher": {"definitions", "networks"},
              "management": {"management"}, "advisor": {"advisory"}, "auditor": {"audit"}, "admin": set(PERMS)}
ROLE_TABLE.update({"lgperm-" + p: {p} for p in PERMS})
ROLE_TABLE["lgperm-none"] = set()
caller = "role:admin"
c_adm, csrf_adm = CL[caller]
r = c_adm.get("/api/findings/people?kind=management", headers={"User-Agent": UA})
listed = r.get_json(silent=True) or {}
code_to_user = {}
for nm in ACC:
    try:
        code_to_user[person_code.code(nm)] = nm
    except Exception:                       # noqa: BLE001
        pass
got_people = {code_to_user.get(p.get("code")) for p in listed.get("people") or []}
want_people = {NAME_OF[w] for w, role in WHO.items() if "management" in ROLE_TABLE.get(role, set())} - {NAME_OF[caller]}
ok("the list answers (200) with people codes, never sign-in names", r.status_code == 200 and None not in got_people
   and not any(p.get("code") in ACC or p.get("name") in ACC for p in listed.get("people") or []), (r.status_code, listed))
# only the made-up accounts of this run are judged (the copy of data/ may hold others)
mine_listed = {u for u in got_people if u in ACC}
ok("…exactly the accounts whose role holds 'management' (the management role, admins, a custom role with it)",
   mine_listed == want_people, (sorted(mine_listed - want_people), sorted(want_people - mine_listed)))
ok("…never an analyst, researcher, advisor, auditor or external account",
   not mine_listed & {NAME_OF[f"role:{x}"] for x in ("analyst", "researcher", "advisor", "auditor", "external")}, sorted(mine_listed))
FX = A.FINDINGS
FX.path, FX.mtime = os.path.join(tmp, "findings.json"), None
with open(FX.path, "w", encoding="utf-8") as fh:
    json.dump({"seq": 1, "items": {"1": {"id": 1, "name": "lg-check made-up finding", "status": "new", "history": [],
                                         "participants": [NAME_OF[caller]], "user": NAME_OF[caller], "created": 1}}}, fh)
FX.mtime = None
outside = [w for w, role in WHO.items() if w.startswith("role:") and "management" not in ROLE_TABLE[role]]
sent_refused = []
for w in outside:
    try:
        code = person_code.code(NAME_OF[w])
    except Exception:                       # noqa: BLE001
        code = NAME_OF[w]
    for to in (code, NAME_OF[w]):           # the page sends the person's code; a script may send the sign-in name
        rr = c_adm.post("/api/findings/1/status", json={"status": "management", "to": to, "comment": ""},
                        headers={"User-Agent": UA, "X-CSRF-Token": csrf_adm})
        body = rr.get_json(silent=True) or {}
        sent_refused.append((w, rr.status_code, "not a manager" in str(body.get("error", ""))))
ok("sending a review to an account outside that list is refused by the server (403, \"not a manager\"), by code and by name",
   sent_refused and all(sc == 403 and why for _w, sc, why in sent_refused), [x for x in sent_refused if not (x[1] == 403 and x[2])])
with open(FX.path, encoding="utf-8") as fh:
    after = json.load(fh)
ok("…and the finding is unchanged (nothing was sent)", (after.get("items") or {}).get("1", {}).get("status") == "new"
   and not (after.get("items") or {}).get("1", {}).get("history"), after)

# ------------------------------------------------------------------ nothing may be written or sent while the routes run
tmp_real, real_open, refused = os.path.realpath(tmp), builtins.open, []


def guarded_open(file, mode="r", *a, **k):
    if any(ch in str(mode) for ch in "wax+") and isinstance(file, (str, bytes, os.PathLike)):
        p = os.path.realpath(os.fsdecode(file))
        if not p.startswith(tmp_real + os.sep):
            refused.append("write")
            raise PermissionError("check_role_refusals: no writes")
    return real_open(file, mode, *a, **k)


def refuse(what):
    def f(*a, **k):
        refused.append(what)
        raise PermissionError("check_role_refusals: " + what)
    return f


builtins.open = guarded_open
real_os_open, W_FLAGS = os.open, os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


def guarded_os_open(path, flags, *a, **k):      # the append-only stores (copy record, audit chain) write through os.open
    if flags & W_FLAGS and isinstance(path, (str, bytes, os.PathLike)) and \
            not os.path.realpath(os.fsdecode(path)).startswith(tmp_real + os.sep):
        refused.append("write")
        raise PermissionError("check_role_refusals: no writes")
    return real_os_open(path, flags, *a, **k)


os.open = guarded_os_open
COPY_BEFORE = lg_inproc.data_snapshot(PLAT)   # the copy's data/ too: nothing of it may change while the routes run
real_makedirs = os.makedirs
for fn in ("replace", "rename", "remove", "unlink", "rmdir", "makedirs", "mkdir", "chmod"):
    setattr(os, fn, refuse("os." + fn))
# a folder that is already there is not a change (stores call makedirs(exist_ok=True) before every write)
os.makedirs = lambda p, *a, **k: None if os.path.isdir(p) else refuse("os.makedirs")()
shutil.rmtree, shutil.move, shutil.copy, shutil.copy2, shutil.copyfile = (refuse("shutil") for _ in range(5))
subprocess.Popen = refuse("a new process")
real_connect = socket.socket.connect


def local_only(self, addr, *a, **k):
    host = addr[0] if isinstance(addr, tuple) else addr
    if isinstance(host, str) and (host.startswith("127.") or host in ("::1", "localhost") or host.startswith("/")):
        return real_connect(self, addr, *a, **k)
    refused.append("a connection to another computer")
    raise PermissionError("check_role_refusals: no outside connections")


socket.socket.connect = local_only           # create_connection and every client library go through it
try:
    import pymongo.collection as PC
    for m in ("insert_one", "insert_many", "update_one", "update_many", "replace_one", "delete_one", "delete_many",
              "bulk_write", "drop", "create_index", "find_one_and_update", "find_one_and_delete", "find_one_and_replace"):
        setattr(PC.Collection, m, refuse("a database write"))
except ImportError:
    pass


def outcome(r):
    """'refused' or 'through' (anything the handler answered itself: 2xx, 400, 404 of a missing item, 409...)."""
    if r.status_code in (401, 403):
        return "refused"
    if r.status_code in (301, 302, 303, 307, 308) and "/login" in r.headers.get("Location", ""):
        return "refused"
    return "through"         # a redirect elsewhere is the page's own (/overview opens the start page)


# ------------------------------------------------------------------ the walk
rules = sorted(A.app.url_map.iter_rules(), key=lambda r: r.rule)
items = []
for r in rules:
    if r.rule.startswith("/static/") or r.rule.startswith(auth.PUBLIC_PATHS):
        continue
    path = re.sub(r"<(?:[^:>]+:)?[^>]+>", "1", r.rule)
    for m in sorted((r.methods or set()) - {"HEAD", "OPTIONS"}):
        items.append((m, r.rule, path))
print(f"{len(items)} route/method pairs x {len(CL)} accounts", flush=True)
MAP, errors, t_start = {}, [], time.time()
for m, rule, path in items:
    got = {}
    for who, (c, csrf) in CL.items():
        try:
            if m == "GET":
                resp = c.get(path, headers={"User-Agent": UA})
            else:
                resp = c.open(path, method=m, json={}, headers={"User-Agent": UA, "X-CSRF-Token": csrf})
            got[who] = outcome(resp)
        except Exception as e:                      # noqa: BLE001 (past the check: a refused write, no database)
            got[who] = "through"
            errors.append(f"{who} {m} {rule}: {type(e).__name__}")
    MAP[f"{m} {rule}"] = {"open_to_any_signed_in": got["none"] == "through",
                          "opened_by": sorted(k[5:] for k, v in got.items() if k.startswith("perm:") and v == "through"),
                          "roles": sorted(k[5:] for k, v in got.items() if k.startswith("role:") and v == "through")}
print(f"walk took {time.time() - t_start:.0f}s; errors past the check: {len(errors)}", flush=True)

# ------------------------------------------------------------------ the rules every map must keep
# a role's own quarterly report is that role's alone (admins have their own, quarterly.py)
ROLE_ONLY = {"GET /api/advisory/quarterly/<quarter>/<kind>": {"advisor"}, "GET /api/mgmt/quarterly/<quarter>/<kind>": {"management"}}
admin_missing = sorted(k for k, v in MAP.items() if "admin" not in v["roles"] and v["roles"] and set(v["roles"]) != ROLE_ONLY.get(k))
ok("admin gets through wherever any role does (apart from a role's own quarterly report)", not admin_missing, admin_missing[:10])
odd_only = sorted(f"{k}: {v['roles']}" for k, v in MAP.items() if k in ROLE_ONLY and set(v["roles"]) != ROLE_ONLY[k])
ok("…and those are opened for their own role only", not odd_only, odd_only)
ext_extra = sorted(k for k, v in MAP.items() if "external" in v["roles"] and not v["open_to_any_signed_in"]
                   and not set(v["opened_by"]) & {"view"})
ok("external gets through only where 'view' (its one permission) does", not ext_extra, ext_extra[:10])
# (a route may need two permissions together, as Findings does: unmasked AND export for analysts, so which role may
# open what is judged by the reviewed map below, not by single permissions)
admin_only = [k for k, v in MAP.items() if "users" in v["opened_by"] and len(v["opened_by"]) == 1]
bad_admin = [f"{k}: {v['roles']}" for k, v in MAP.items() if k in admin_only and set(v["roles"]) - {"admin"}]
ok("routes only 'users' opens (account management): admin only", not bad_admin, bad_admin[:10])

# ------------------------------------------------------------------ compared with the reviewed map
if os.environ.get("LG_UPDATE_ROLE_MAP") == "1":
    with real_open(MAP_FILE, "w", encoding="utf-8") as fh:
        json.dump(dict(MAP, __fingerprint__={"sha256": FP_NOW, "covers": FP_COVERS}), fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"written: {MAP_FILE} ({len(MAP)} entries, rules fingerprint {FP_NOW[:16]}) - review its diff")
elif os.path.exists(MAP_FILE):
    with real_open(MAP_FILE, encoding="utf-8") as fh:
        ref = json.load(fh)
    fp_ref = (ref.pop("__fingerprint__", None) or {}).get("sha256")
    ok("the map was made from today's access rules (auth.py's path lists and role tables, external_access.py's lists): "
       "when they change, LG_UPDATE_ROLE_MAP=1 is run in the same change and its diff reviewed",
       fp_ref == FP_NOW, f"map fingerprint {str(fp_ref)[:16]}, rules now {FP_NOW[:16]}: regenerate tests/role_access_map.json")
    def compare(now, rv):
        """(wider, narrower) of a walked map against the reviewed one. A narrowing the map was not told about fails too:
        a stale, looser entry would otherwise hide a later re-widening (the architect, 1 Dec: /api/infections/missing)."""
        wider, narrower = [], []
        for k, v in now.items():
            was = rv.get(k)
            if was is None:
                wider.append(f"new route {k}: open to any={v['open_to_any_signed_in']}, opened by {v['opened_by']}, roles {v['roles']}")
                continue
            if v["open_to_any_signed_in"] and not was["open_to_any_signed_in"]:
                wider.append(f"{k}: now open to any signed-in account")
            if was["open_to_any_signed_in"] and not v["open_to_any_signed_in"]:
                narrower.append(f"{k}: no longer open to any signed-in account")
            more, less = set(v["opened_by"]) - set(was["opened_by"]), set(was["opened_by"]) - set(v["opened_by"])
            if more:
                wider.append(f"{k}: now also opened by {sorted(more)}")
            if less:
                narrower.append(f"{k}: no longer opened by {sorted(less)}")
            rm, gone = set(v["roles"]) - set(was["roles"]), set(was["roles"]) - set(v["roles"])
            if rm:
                wider.append(f"{k}: now also {sorted(rm)}")
            if gone:
                narrower.append(f"{k}: no longer {sorted(gone)}")
        narrower += [f"route gone: {k}" for k in rv if k not in now]
        return wider, narrower

    # the comparison itself, on a planted change in each direction (a copy of the reviewed map)
    k0 = next(k for k in sorted(ref) if "admin" in ref[k]["roles"])
    planted_w = json.loads(json.dumps(ref)); planted_w[k0]["roles"] = sorted(set(planted_w[k0]["roles"]) - {"admin"})
    planted_n = json.loads(json.dumps(ref)); planted_n[k0]["roles"] = sorted(set(planted_n[k0]["roles"]) | {"lg-made-up-role"})
    w1, n1 = compare(ref, planted_w)        # the walk finds admin where the map did not have it: wider
    w2, n2 = compare(ref, planted_n)        # the map holds a role the walk no longer finds: narrower
    ok("the comparison flags a planted widening and a planted narrowing, each only in its own direction",
       w1 and not n1 and n2 and not w2, (w1, n1, w2, n2))
    wider, narrower = compare(MAP, ref)
    ok(f"no route opens wider than the reviewed map ({len(ref)} entries)", not wider, wider[:15])
    ok("no route is narrower than the reviewed map without the map being regenerated (LG_UPDATE_ROLE_MAP=1)",
       not narrower, narrower[:15])
else:
    ok("the reviewed map exists (tests/role_access_map.json)", False, "run with LG_UPDATE_ROLE_MAP=1 and review it")

changed, notes = lg_inproc.data_changes(DATA_BEFORE, lg_inproc.data_snapshot())
for n in notes:
    print(n)
ok("the live data/ folder is untouched (the routes ran on a copy of it)", not changed, changed[:10])
copy_changed = sorted(k for k, v in lg_inproc.data_snapshot(PLAT).items() if COPY_BEFORE.get(k) != v)
ok("…and so is the copy's data/ (seals went to the temporary record only)", not copy_changed, copy_changed[:10])

print(f"\n{checks - len(fails)} of {checks} role refusal checks passed" + (f"; FAILED: {fails}" if fails else ""))
_tmp_rm()
_tmp_left()
sys.stdout.flush(); sys.stderr.flush()
os._exit(1 if fails else 0)
