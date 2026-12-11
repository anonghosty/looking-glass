#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Checking the audit log writes nothing (suitefix 2026-12-10): audit_chain.Chain.verify(), which the Audit portal's
overview runs on every view (audit_portal.integrity), opened data/audit.log.lock for WRITING (O_WRONLY | O_CREAT) to
take its lock, so a read-only request wrote, and a no-writes check refused it. Now verify() opens the lock file
read-only and holds it shared; it creates no file when there is none. Proved here on a throwaway log: every open of
any file for writing, anywhere, is recorded during verify() (none allowed), the folder is byte for byte the same
after it, a writer's exclusive lock is still waited for, and the recorder itself catches a planted write.
A throwaway folder; no database, no service. Run: .venv/bin/python tests/check_audit_verify_readonly.py"""
import builtins, fcntl, inspect, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import auth, audit_chain  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


W = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


class Recorder:
    """Every open for writing (os.open with a write flag, open() with w/a/x/+) and every file-system change, anywhere,
    while it is on. Nothing is refused: what is recorded is the finding."""
    def __init__(self):
        self.writes = []

    def __enter__(self):
        self.r_open, self.r_os_open = builtins.open, os.open
        self.r_fs = {n: getattr(os, n) for n in ("replace", "rename", "remove", "unlink", "mkdir", "makedirs", "rmdir", "chmod", "truncate")}

        def g_open(file, mode="r", *a, **k):
            if any(ch in str(mode) for ch in "wax+"):
                self.writes.append(f"open({os.fsdecode(file) if not isinstance(file, int) else file!r}, {mode!r})")
            return self.r_open(file, mode, *a, **k)

        def g_os_open(path, flags, *a, **k):
            if flags & W:
                self.writes.append(f"os.open({os.fsdecode(path)!r}, write flags)")
            return self.r_os_open(path, flags, *a, **k)
        builtins.open, os.open = g_open, g_os_open
        for n, f in self.r_fs.items():
            setattr(os, n, (lambda *a, _n=n, _f=f, **k: (self.writes.append(f"os.{_n}{a[:1]!r}"), _f(*a, **k))[1]))
        return self

    def __exit__(self, *exc):
        builtins.open, os.open = self.r_open, self.r_os_open
        for n, f in self.r_fs.items():
            setattr(os, n, f)


def listing(folder):
    out = {}
    for root, _d, files in os.walk(folder):
        for n in files:
            p = os.path.join(root, n)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, folder)] = fh.read()
    return out


print("1. The recorder catches a planted write (else a pass below would prove nothing)")
with tempfile.TemporaryDirectory() as tmp:
    with Recorder() as rec:
        fd = os.open(os.path.join(tmp, "audit.log.lock"), os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT, 0o600)
        os.close(fd)
    ok("the old verify()'s open (O_WRONLY | O_CREAT on audit.log.lock) is recorded", len(rec.writes) == 1, rec.writes)

print("2. verify() on a log with entries and a lock file")
with tempfile.TemporaryDirectory() as tmp:
    data = os.path.join(tmp, "data"); os.makedirs(data)
    a = auth.Audit(os.path.join(data, "audit.log"))
    for i in range(5):
        a.add("login", user=f"lg-test-readonly-{i}", ip="127.0.0.1", ua="t")
    ok("the writes made the lock file (writers lock exclusive)", os.path.exists(a.chain.path + ".lock"))
    before = listing(tmp)
    with Recorder() as rec:
        v = a.chain.verify()
    ok("no file opened for writing and no file-system change during verify()", rec.writes == [], rec.writes)
    ok("the folder is byte for byte the same after it", listing(tmp) == before)
    ok("the chain is whole, 5 entries", v.get("ok") is True and v.get("entries") == 5, (v.get("ok"), v.get("entries")))

    print("3. Locks: a writer's exclusive lock is still waited for; readers do not wait for each other")
    held, out = threading.Event(), {}

    def writer():
        fd = os.open(a.chain.path + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX); held.set(); time.sleep(0.8); os.close(fd)

    t = threading.Thread(target=writer); t.start(); held.wait(5)
    t0 = time.monotonic(); out["v"] = a.chain.verify(); waited = time.monotonic() - t0; t.join()
    ok("verify() waited for the writer's exclusive lock (>= 0.6 s of its 0.8 s)", waited >= 0.6, f"{waited:.2f} s")
    rfd = os.open(a.chain.path + ".lock", os.O_RDONLY)
    fcntl.flock(rfd, fcntl.LOCK_SH)
    # in a thread with a time-out: an exclusive lock (the old verify) would wait for the shared one for ever
    done = threading.Event()
    t = threading.Thread(target=lambda: (a.chain.verify(), done.set()), daemon=True)
    t0 = time.monotonic(); t.start(); finished = done.wait(3); took = time.monotonic() - t0
    os.close(rfd)                     # releases the shared lock: a blocked old verify() then finishes
    t.join(5)
    ok("verify() beside another reader's shared lock does not wait (< 0.5 s)", finished and took < 0.5,
       f"{took:.2f} s" if finished else "still waiting after 3 s (an exclusive lock)")

print("4. verify() on a log that has no lock file (no write ever took it)")
with tempfile.TemporaryDirectory() as tmp:
    data = os.path.join(tmp, "data"); os.makedirs(data)
    a = auth.Audit(os.path.join(data, "audit.log"))
    a.add("login", user="lg-test-readonly-x", ip="127.0.0.1", ua="t")
    os.remove(a.chain.path + ".lock")
    before = listing(tmp)
    with Recorder() as rec:
        v = a.chain.verify()
    ok("no file opened for writing, none created", rec.writes == [] and not os.path.exists(a.chain.path + ".lock"), rec.writes)
    ok("the folder is byte for byte the same after it", listing(tmp) == before)
    ok("the chain is still checked (whole, 1 entry)", v.get("ok") is True and v.get("entries") == 1, (v.get("ok"), v.get("entries")))

print("5. The rule in the source")
src = inspect.getsource(audit_chain.Chain.verify) + inspect.getsource(audit_chain.Chain._read_under_shared_lock)
ok("verify() and its lock helper name no write flag (O_WRONLY, O_RDWR, O_CREAT) and no exclusive lock",
   not any(w in src for w in ("O_WRONLY", "O_RDWR", "O_CREAT", "LOCK_EX")))
ok("...the lock file is opened O_RDONLY and locked LOCK_SH", "O_RDONLY" in src and "LOCK_SH" in src)

print(f"\n{checks - len(fails)}/{checks} read-only audit check checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
