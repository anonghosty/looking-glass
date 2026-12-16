#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Audit portal's two proof GETs read the log without writing (suitefix2 2026-12-10): GET /api/audit/proof.zip
(audit_proof.build -> snapshot) and GET /api/audit/continuity opened data/audit.log.lock for WRITING (O_WRONLY |
O_CREAT, an exclusive lock) to read the log at one moment. Now both read under the shared, read-only lock that
audit_chain.Chain.verify() takes (audit_proof.read_locked). Their own audit entries (audit_export, audit_verified) are
still written, by the normal audit writer (Audit.add -> Chain.append), after the read.
Proved in-process as an auditor on a temporary copy of the platform: every write open and file-system change in the
copy's data/ during each GET is recorded, apart from the two writers' own (recorded separately: the audit writer,
and the download seal, insider.Sealer.write to data/copy_seals.jsonl) and the proof's temporary build folder; the lock file is never created by the read; the data/ files compared one by one change only
where the writer appends; a writer's exclusive lock is still waited for; the package is a consistent snapshot; the
download entry is written; the recorder catches a planted write. No database, made-up accounts only.
Run: .venv/bin/python tests/check_audit_proof_readonly.py"""
import builtins
import fcntl
import hashlib
import inspect
import io
import json
import os
import secrets
import sys
import tempfile
import threading
import time
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-audit-proof-ro")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
os.environ["SLOW_REQUEST_S"] = "0"

import app as A  # noqa: E402
import stepup  # noqa: E402

stepup.harness_off()
import auth  # noqa: E402
import audit_proof  # noqa: E402
import audit_verifier  # noqa: E402
import lg_no_db_fast  # noqa: E402

lg_no_db_fast.apply(os.path.dirname(HERE))
checks, fails = 0, []
UA = {"User-Agent": "lg-check-audit-proof-ro"}


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


DATA = os.path.realpath(os.path.join(PLAT, "data"))
W = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
STATE = threading.local()


def in_data(p):
    try:
        r = os.path.realpath(os.fsdecode(p))
    except TypeError:
        return False
    return r == DATA or r.startswith(DATA + os.sep)


class Recorder:
    """Every write open (os.open with a write flag, open() with w/a/x/+) and file-system change in data/: those made by
    the audit writer (Audit.add, marked by STATE.writer) go to .writer, every other one to .read."""
    def __init__(self):
        self.read, self.writer = [], []

    def note(self, what, p):
        if in_data(p):
            (self.writer if getattr(STATE, "writer", False) else self.read).append(
                f"{what} {os.path.relpath(os.path.realpath(os.fsdecode(p)), DATA)}")

    def __enter__(self):
        self.r_open, self.r_os_open = builtins.open, os.open
        self.r_fs = {n: getattr(os, n) for n in ("replace", "rename", "remove", "unlink", "mkdir", "makedirs", "rmdir", "chmod", "truncate")}

        def g_open(file, mode="r", *a, **k):
            if any(ch in str(mode) for ch in "wax+") and not isinstance(file, int):
                self.note(f"open({mode})", file)
            return self.r_open(file, mode, *a, **k)

        def g_os_open(path, flags, *a, **k):
            if flags & W:
                self.note("os.open(write flags)" + (" CREATE" if flags & os.O_CREAT else ""), path)
            return self.r_os_open(path, flags, *a, **k)
        builtins.open = io.open = g_open
        os.open = g_os_open
        for n, f in self.r_fs.items():
            def wrap(*a, _n=n, _f=f, **k):
                if a and isinstance(a[0], (str, bytes, os.PathLike)):
                    self.note(f"os.{_n}", a[0])
                return _f(*a, **k)
            setattr(os, n, wrap)
        return self

    def __exit__(self, *exc):
        builtins.open = io.open = self.r_open
        os.open = self.r_os_open
        for n, f in self.r_fs.items():
            setattr(os, n, f)


def listing():
    out = {}
    for root, _d, files in os.walk(DATA):
        for n in files:
            p = os.path.join(root, n)
            try:
                with open(p, "rb") as fh:
                    out[os.path.relpath(p, DATA)] = hashlib.sha256(fh.read()).hexdigest()
            except OSError:
                pass
    return out


print("1. The recorder catches a planted write in data/ (else a pass below would prove nothing)")
with Recorder() as rec:
    fd = os.open(os.path.join(DATA, "audit.log.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    os.close(fd)
ok("an O_WRONLY | O_CREAT open of data/audit.log.lock (the old read path's) is recorded", len(rec.read) == 1, rec.read)

# inside the platform copy's own folder: removed with it when this process ends, on every path (os._exit too)
tmp = tempfile.mkdtemp(prefix="lg-audit-proof-ro-", dir=os.path.dirname(PLAT))
ok("the check's scratch folder lies inside the platform copy's folder (removed with it, os._exit too)",
   os.path.dirname(tmp) == os.path.dirname(PLAT), tmp)
import person_code  # noqa: E402
person_code.configure(tmp)
person_code._key()
CL = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + str(secrets.randbelow(10**9)), "lg-check-audit-proof-ro", ["auditor"])
AUD = A.AUTH["audit"]
del AUD.add                                   # lg_inproc.accounts silenced it: the real writer again
real_add = AUD.add


def marked_add(*a, **k):
    STATE.writer = True
    try:
        return real_add(*a, **k)
    finally:
        STATE.writer = False


AUD.add = marked_add
# the other writer of a download, by design: every downloaded file is sealed in data/copy_seals.jsonl (insider.py's
# after_request, Sealer.write: every download works and is logged); its writes are the writer's, not the read's
import insider  # noqa: E402
real_seal_write = insider.Sealer.write


def marked_seal_write(self, *a, **k):
    STATE.writer = True
    try:
        return real_seal_write(self, *a, **k)
    finally:
        STATE.writer = False


insider.Sealer.write = marked_seal_write
for i in range(4):
    AUD.add("login", user=f"lg-test-proof-ro-{i}", ip="127.0.0.1", ua="t")
client = CL["auditor"][0]
LOCK = AUD.chain.path + ".lock"
ok("the made-up entries are in the copy's log (the writer works)", len(AUD.chain.lines()) >= 4, len(AUD.chain.lines()))

print("2. GET /api/audit/proof.zip")
os.remove(LOCK)                               # no lock file: the read must not make one
before = listing()
with Recorder() as rec:
    r = client.get("/api/audit/proof.zip", headers=UA)
after = listing()
ok("answers 200 with a ZIP", r.status_code == 200 and r.mimetype == "application/zip", r.status_code)
ok("the read opens nothing for writing in data/ and creates no lock file (the writer's own append aside)", rec.read == [], rec.read)
ok("...the lock file was made only by the writer (its exclusive lock for the audit_export entry)",
   os.path.exists(LOCK) and any("audit.log.lock" in x for x in rec.writer) and all("audit.log.lock" not in x for x in rec.read),
   (os.path.exists(LOCK), [x for x in rec.writer if "lock" in x]))
changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
ok("data/, file by file: only the writers' files changed (audit.log, audit.head, audit.log.lock; the download seal)",
   set(changed) <= {"audit.log", "audit.head", "audit.log.lock", "copy_seals.jsonl"}, changed)
ok("...the download is sealed (data/copy_seals.jsonl written by its writer)", any("copy_seals.jsonl" in x for x in rec.writer), rec.writer)
last = json.loads(AUD.chain.lines()[-1])
ok("the download entry is written (audit_export, target proof)", last.get("event") == "audit_export" and last.get("target") == "proof", last.get("event"))
if r.status_code == 200:
    z = zipfile.ZipFile(io.BytesIO(r.data))
    man = json.loads(z.read("MANIFEST.json"))
    bad = [f["path"] for f in man["files"] if hashlib.sha256(z.read(f["path"])).hexdigest() != f["sha256"]]
    ok("the package: every file matches MANIFEST.json", not bad, bad)
    with tempfile.TemporaryDirectory() as td:
        z.extractall(td)
        v = audit_verifier.check(os.path.join(td, "log"))
    ok("...its log/ is one consistent moment: the verifier finds the chain whole, the head as in X-Audit-Head",
       v["ok"] and f"{v['head']}@{v['head_entry']}" == r.headers.get("X-Audit-Head"), (v["ok"], v["head_entry"]))
    ok("...it holds the entries before the download, not the download's own entry", v["head_entry"] == len(AUD.chain.lines()) - 1,
       (v["head_entry"], len(AUD.chain.lines())))

print("3. GET /api/audit/continuity")
head = json.loads(open(AUD.chain.head_path).read())
earlier = f"{head['head']}@{head['entries']}"
os.remove(LOCK)
before = listing()
with Recorder() as rec:
    r = client.get(f"/api/audit/continuity?earlier={earlier}", headers=UA)
after = listing()
ok("answers 200, the earlier head found and proven", r.status_code == 200 and (r.get_json() or {}).get("earlier", {}).get("found") is True,
   r.status_code)
ok("the read opens nothing for writing in data/ and creates no lock file (the writer's own append aside)", rec.read == [], rec.read)
changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
ok("data/, file by file: only the writer's files changed", set(changed) <= {"audit.log", "audit.head", "audit.log.lock"}, changed)
ok("the check is recorded (audit_verified, target continuity)", json.loads(AUD.chain.lines()[-1]).get("event") == "audit_verified")

print("4. The read path alone, with no lock file: none made")
os.remove(LOCK)
with Recorder() as rec:
    data, info = audit_proof.build(AUD.chain, "lg-test-proof-ro")
ok("build() (the package's read) records no write in data/ and leaves no lock file", rec.read == [] and not os.path.exists(LOCK), rec.read)

print("5. A writer's exclusive lock is still waited for (the read is one moment)")
fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT, 0o600)
held = threading.Event()


def writer():
    w = os.open(LOCK, os.O_WRONLY, 0o600)
    fcntl.flock(w, fcntl.LOCK_EX); held.set(); time.sleep(0.8); os.close(w)


os.close(fd)
t = threading.Thread(target=writer); t.start(); held.wait(5)
t0 = time.monotonic(); audit_proof.build(AUD.chain, "lg-test-proof-ro"); waited = time.monotonic() - t0; t.join()
ok("build() waited for the writer (>= 0.6 s of its 0.8 s)", waited >= 0.6, f"{waited:.2f} s")
held.clear(); t = threading.Thread(target=writer); t.start(); held.wait(5)
t0 = time.monotonic()
audit_proof.read_locked(AUD.chain, lambda: None) if hasattr(audit_proof, "read_locked") else None
waited = time.monotonic() - t0; t.join()
ok("continuity's read (read_locked) waited for the writer too", hasattr(audit_proof, "read_locked") and waited >= 0.6, f"{waited:.2f} s")

print("6. The rule in the source")
src = inspect.getsource(audit_proof)
ok("audit_proof.py opens no lock file with a write flag and takes no exclusive lock",
   not any(w in src for w in ("O_WRONLY", "O_RDWR", "O_CREAT", "LOCK_EX")))
ok("...both reads go through read_locked (Chain._read_under_shared_lock)",
   "_read_under_shared_lock" in src and src.count("read_locked(") >= 3)

print(f"\n{checks - len(fails)}/{checks} proof read-only checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.stdout.flush()
os._exit(1 if fails else 0)
