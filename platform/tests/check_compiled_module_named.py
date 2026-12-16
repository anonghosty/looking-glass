#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Compiled Python that Python imports by its own name in place of a module has its own HIGH audit entry (path and
SHA-256) and its own bell item; the summary of the other compiled files names a list file in data/ that holds every
path with its SHA-256, and the summary entry gives that list's SHA-256 within the audit log's 300 characters.
An installation made in a temporary folder (the release's lists written by deploy/stale_files.py):
1. six ordinary __pycache__ entries and five module-named compiled files: json.pyc at the top, deploy/subprocess.pyc,
   tools/shlex.pyc, secrets/__init__.pyc (a data folder at the top) and deploy/http/__init__.pyc (a package folder);
2. unlisted_entries(): each of the five is marked "shadows" with a reason naming the module; the __pycache__ ones not;
   every nested_code() entry whose reason says "in place of" is marked too (the rule over the whole tree);
3. the code check: each module-named file has its own code_integrity_finding, HIGH, its path as target, its SHA-256
   and "in place of" within the first 300 characters; none of them is only a line of the compiled summary;
4. the summary entry (code_integrity_compiled): count 6, the list file and the list's SHA-256 within the first 300
   characters; the list file holds exactly the six paths, each with its SHA-256, and its SHA-256 is the one named;
5. the bell: one HIGH item for the module-named files naming each of the five, one for the compiled files (count 6),
   and the compiled item names none of the five;
6. 1,200 more compiled files: one new summary entry; its list holds all 1,200 with their SHA-256;
7. Security -> Code check names the reason for a module-named file;
8. the list files are named by the SHA-256 of their content: 5 checks summarising the same files (the state lost each
   time) leave exactly ONE list file, compiled-<sha256>.txt (0600), named by each summary entry; an existing list of
   that name is not rewritten (its mtime unchanged); a changed set adds exactly one more. Nothing is ever removed.
Run: .venv/bin/python tests/check_compiled_module_named.py"""
import atexit
import hashlib
import os
import shutil
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []
AUDIT_MAX = 300                                           # the audit log keeps the first 300 characters of a detail


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


def put(root, rel, data):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as fh:
        fh.write(data)
    return p


def sha(root, rel):
    with open(os.path.join(root, *rel.split("/")), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


try:
    import stale_files as SF
    import code_integrity as CI
except Exception as e:                                    # noqa: BLE001
    print(f"  FAIL the modules could not be loaded: {type(e).__name__}: {e}")
    sys.exit(1)
CI.pipeline_link.find_dir = lambda base: None             # the platform's folder alone (no pipeline beside it)
CI.pipeline_link.code_check = lambda pdir: None
try:                                                      # its own daily checks run with the code check: not here
    import pipeline_secrets
    pipeline_secrets.daily = lambda *a, **k: None
except Exception:                                         # noqa: BLE001, S110
    pass


class Audit:
    def __init__(self):
        self.rows = []

    def add(self, action, user="", target="", detail=""):
        self.rows.append((action, target, detail))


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

W = _tmp(tempfile.mkdtemp(prefix="lg-compiled-named-"))
root = os.path.join(W, "platform")
for r in ("app.py", "auth.py", "findings.py", "tools/helper.py", "manage/region_aliases.py", "deploy/update_libraries.sh"):
    put(root, r, f"content of {r}\n".encode())
shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(root, "deploy", "stale_files.py"))
os.makedirs(os.path.join(root, "data"), exist_ok=True)
os.makedirs(os.path.join(root, "secrets"), exist_ok=True)
SF.write_list(root, history=[])
CACHE = [f"__pycache__/{n}.cpython-312.pyc" for n in ("aaa", "app", "auth", "bbb", "ccc", "ddd")]
NAMED = {"json.pyc": "json", "deploy/subprocess.pyc": "subprocess", "tools/shlex.pyc": "shlex",
         "secrets/__init__.pyc": "secrets", "deploy/http/__init__.pyc": "http"}
for r in CACHE + list(NAMED):
    put(root, r, f"made-up compiled bytes of {r}\n".encode())

print("1-2. unlisted_entries: the module-named compiled files are marked, with the module's name")
listed = SF.read_fingerprints(root)
ents = {e["rel"]: e for e in SF.unlisted_entries(root, "platform", listed)}
for r, mod in NAMED.items():
    e = ents.get(r) or {}
    ok(f"{r}: reported, HIGH, marked as imported in place of '{mod}'",
       e.get("high") and e.get("shadows") and f"'{mod}'" in (e.get("why") or "") and "in place of" in (e.get("why") or ""), e)
ok("the __pycache__ entries are compiled files, not marked", all((ents.get(r) or {}).get("compiled") and
                                                                 not (ents.get(r) or {}).get("shadows") for r in CACHE),
   [ents.get(r) for r in CACHE])
nested = SF.nested_code(root, "platform", listed)
ok("the rule over the tree: every nested_code entry that is imported in place of a module is marked",
   all((ents.get(r) or {}).get("shadows") for r, w in nested if "in place of" in w and r.endswith((".pyc", ".pyo"))),
   nested)

print("3. The code check: each module-named file has its own HIGH entry with its SHA-256")
a1 = Audit()
CI.check(root, a1, now=1767225600.0)
for r in NAMED:
    key = f"platform/{r}"
    own = [x for x in a1.rows if x[0] == "code_integrity_finding" and x[1] == key]
    d = own[0][2][:AUDIT_MAX] if own else ""
    ok(f"{key}: its own code_integrity_finding, HIGH, its sha256 and the reason within {AUDIT_MAX} characters",
       len(own) == 1 and d.startswith("HIGH") and sha(root, r) in d and "in place of" in own[0][2], a1.rows)
comp = [x for x in a1.rows if x[0] == "code_integrity_compiled"]
ok("ONE code_integrity_compiled entry, for the six __pycache__ files", len(comp) == 1 and comp[0][1].startswith("6 compiled"),
   [x[:2] for x in a1.rows])

print("4. The summary names a list of every path and its SHA-256")
d = comp[0][2] if comp else ""
lpath = ""
for tok in d.replace("(", " ").replace(")", " ").replace(";", " ").split():
    if tok.startswith("data/") and tok.endswith(".txt"):
        lpath = tok
        break
full = os.path.join(root, *lpath.split("/")) if lpath else ""
ok("the summary names a list file in data/ within the first 300 characters", lpath and lpath in d[:AUDIT_MAX]
   and os.path.isfile(full), d)
body = open(full, "rb").read() if full and os.path.isfile(full) else b""
lsha = hashlib.sha256(body).hexdigest()
ok("...and the list's own SHA-256, within the first 300 characters", body and lsha in d[:AUDIT_MAX], d)
lines = {tuple(x.split("  ", 1)) for x in body.decode("utf-8", "replace").splitlines() if x and not x.startswith("#")}
want = {(sha(root, r), f"platform/{r}") for r in CACHE}
ok("the list holds exactly the six compiled files, each with its SHA-256", lines == want, sorted(lines ^ want))
ok("...and none of the module-named files (each has its own entry)", not any(f"platform/{r}" in d for r in NAMED), d)
mode = os.stat(full).st_mode & 0o777 if full and os.path.isfile(full) else None
ok("the list file is readable by the installation's account only (0600)", mode == 0o600, oct(mode or 0))

print("5. The bell")
b = CI.bell(root, now=1767225600.0)
sh = [x for x in b if x["key"].startswith("code-integrity-shadow:")]
cb = [x for x in b if x["key"].startswith("code-integrity-compiled:")]
ok("ONE HIGH bell item for the module-named files, naming each of the five",
   len(sh) == 1 and sh[0]["title"].startswith("HIGH") and all(f"platform/{r}" in sh[0]["text"] for r in NAMED)
   and sh[0]["perms"] == ("settings",) and sh[0]["problem"], [x["key"] for x in b])
ok("ONE bell item for the compiled files (count 6), naming none of the five",
   len(cb) == 1 and "6 compiled" in cb[0]["text"] and not any(f"platform/{r}" in cb[0]["text"] for r in NAMED), cb)
ok("no other bell item names a module-named file",
   not [x for x in b if x not in sh and any(f"platform/{r}" in x["text"] for r in NAMED)],
   [x["key"] for x in b if x not in sh])

print("6. 1,200 more compiled files: the list holds every one")
MORE = [f"tools/__pycache__/m{i:04d}.cpython-312.pyc" for i in range(1200)]
for r in MORE:
    put(root, r, f"made-up compiled bytes of {r}\n".encode())
a2 = Audit()
CI.check(root, a2, now=1767225600.0 + 86400)
c2 = [x for x in a2.rows if x[0] == "code_integrity_compiled"]
ok("ONE new summary entry, count 1200, and nothing else", len(a2.rows) == 1 and len(c2) == 1
   and c2[0][1].startswith("1200 compiled"), [x[:2] for x in a2.rows][:5])
st = CI.state(root)
cl = st.get("compiled_list") or {}
p2 = os.path.join(root, *str(cl.get("path") or "x").split("/"))
b2 = open(p2, "rb").read() if os.path.isfile(p2) else b""
l2 = {tuple(x.split("  ", 1)) for x in b2.decode("utf-8", "replace").splitlines() if x and not x.startswith("#")}
ok("...its list holds all 1,200 with their SHA-256, and the entry names the list's SHA-256",
   l2 == {(sha(root, r), f"platform/{r}") for r in MORE} and c2 and hashlib.sha256(b2).hexdigest() in c2[0][2][:AUDIT_MAX],
   (len(l2), cl))

print("7. Security -> Code check names the reason")
fs = {f["key"]: f for f in st.get("findings") or []}
ok("the state keeps each module-named file as a finding marked shadows, with its reason",
   all((fs.get(f"platform/{r}") or {}).get("shadows") and "in place of" in (fs.get(f"platform/{r}") or {}).get("why", "")
       for r in NAMED), [fs.get(f"platform/{r}") for r in NAMED])

print("8. The list files are named by their content: the same files never add a file, nothing is rewritten")
root2 = os.path.join(W, "platform2")
for r in ("app.py", "auth.py", "tools/helper.py"):
    put(root2, r, f"content of {r}\n".encode())
os.makedirs(os.path.join(root2, "deploy"), exist_ok=True)
shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(root2, "deploy", "stale_files.py"))
os.makedirs(os.path.join(root2, "data"), exist_ok=True)
SF.write_list(root2, history=[])
for r in ("__pycache__/a1.cpython-312.pyc", "__pycache__/a2.cpython-312.pyc", "tools/__pycache__/a3.cpython-312.pyc"):
    put(root2, r, f"made-up compiled bytes of {r}\n".encode())
LD = os.path.join(root2, "data", CI.COMPILED_LIST_DIR)


def lists():
    return sorted(n for n in os.listdir(LD) if n.endswith(".txt")) if os.path.isdir(LD) else []


named = []
for i in range(5):                       # the state lost each time (a restore of data/, say): the same set summarised again
    try:
        os.remove(os.path.join(root2, "data", CI.STATE))
    except OSError:
        pass
    a = Audit()
    CI.check(root2, a, now=1767225600.0 + i * 3600)
    named += [x[2][:AUDIT_MAX] for x in a.rows if x[0] == "code_integrity_compiled"]
ls = lists()
ok("5 checks with the same compiled files leave exactly ONE list file", len(ls) == 1, ls)
body = open(os.path.join(LD, ls[0]), "rb").read() if len(ls) == 1 else b""
lsha = hashlib.sha256(body).hexdigest()
ok("...named by the SHA-256 of its content (compiled-<sha256>.txt), mode 0600",
   ls == [f"compiled-{lsha}.txt"] and os.stat(os.path.join(LD, ls[0])).st_mode & 0o777 == 0o600, ls)
ok("...and each of the 5 summary entries names that list and its SHA-256 within 300 characters",
   len(named) == 5 and all(f"data/{CI.COMPILED_LIST_DIR}/compiled-{lsha}.txt" in d and lsha in d for d in named), named[:2])
if len(ls) == 1:
    p = os.path.join(LD, ls[0])
    os.utime(p, (1600000000, 1600000000))
    os.remove(os.path.join(root2, "data", CI.STATE))
    CI.check(root2, Audit(), now=1767225600.0 + 9 * 3600)
    ok("an existing list of that name is not rewritten (its mtime unchanged)", os.stat(p).st_mtime == 1600000000
       and lists() == ls, (os.stat(p).st_mtime, lists()))
put(root2, "tools/__pycache__/a4.cpython-312.pyc", b"made-up compiled bytes of a4\n")
CI.check(root2, Audit(), now=1767225600.0 + 10 * 3600)
ok("a changed set (one more compiled file) adds exactly one more list", len(lists()) == 2 and set(ls) < set(lists()), lists())

print(f"\n{checks - len(fails)} of {checks} module-named compiled file checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
