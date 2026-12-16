# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The build the running service loaded, recorded on this computer only (team lead, 2026-12-01).

At each start of the service (features.py, only in the running service) this writes data/served_build.json: the SHA-256
of every file the service loads from its folder (the top-level *.py modules and every file under templates/, static/js/
and static/css/), one fingerprint over them, the time and the process id. The maintainer's go-live reads it on this
computer and compares it with the staged build (compare()): a record that is missing, older than the reload, or naming
other contents fails the go-live. The record itself is never served: /healthz and every page stay as they were
(anti-fingerprinting). static_cache.py puts 16 hex derived from the fingerprint in the /static/ addresses of the
signed-in pages, so a signed-in user can tell two builds apart; nothing of it before sign-in. The file is the service
user's own (mode 600), written atomically: a temporary file opened with O_CREAT | O_EXCL | O_NOFOLLOW in data/, then
renamed over the record.

tests/run_admin_db_tests.sh records its result beside it (data/admin_db_tests.json: the fingerprint of the code it ran
on, each test and whether it passed), so the publish step can tell those tests passed on the code live serves.

  python3 -I served_build.py fingerprint [FOLDER]                     the fingerprint of FOLDER's served files
  python3 -I served_build.py compare STAGED_FOLDER RECORD [SINCE]     0 when RECORD is STAGED_FOLDER's build (and was
                                                                      written at or after SINCE, epoch seconds)
  python3 -I served_build.py admin-result FOLDER FP TEST=passed|failed ...   writes FOLDER/data/admin_db_tests.json
Standard library only; reads files, writes only the two records in data/.
"""
import hashlib
import json
import os
import re
import sys
import time

NAME = "served_build.json"
ADMIN_NAME = "admin_db_tests.json"
VERSION = 1
DIRS = ("templates", "static/js", "static/css")
SKIP_DIRS = {"__pycache__", "node_modules"}
# the four rows of the installation's suite that need a throwaway database (tests/run_admin_db_tests.sh)
ADMIN_TESTS = ("tests/test_new_collections.py", "tests/test_new_service_collections.py", "tests/check_quarterly.py",
               "tests/check_quarterly_purge_e2e.py")
_HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")


def served_files(base):
    """The served files of a platform folder, relative ('/'), sorted: the top-level *.py files and every regular file
    under DIRS. Symbolic links, hidden names and cache folders are left out (a link is the code check's finding)."""
    base = os.path.abspath(base)
    out = []
    for f in os.listdir(base):
        p = os.path.join(base, f)
        if f.endswith(".py") and not f.startswith(".") and not os.path.islink(p) and os.path.isfile(p):
            out.append(f)
    for d in DIRS:
        parts = d.split("/")
        root = os.path.join(base, *parts)
        if any(os.path.islink(os.path.join(base, *parts[:i + 1])) for i in range(len(parts))) or not os.path.isdir(root):
            continue
        for top, dirs, files in os.walk(root):
            dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")
                             and not os.path.islink(os.path.join(top, x)))
            for f in files:
                p = os.path.join(top, f)
                if f.startswith(".") or os.path.islink(p) or not os.path.isfile(p):
                    continue
                out.append(os.path.relpath(p, base).replace(os.sep, "/"))
    return sorted(out)


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fingerprint(files):
    """One SHA-256 over "<sha256>  <path>" lines, sorted by path."""
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(f"{files[rel]}  {rel}\n".encode("utf-8"))
    return h.hexdigest()


def snapshot(base):
    files = {rel: sha256_of(os.path.join(os.path.abspath(base), *rel.split("/"))) for rel in served_files(base)}
    return {"files": files, "fingerprint": fingerprint(files)}


def _write_private(path, obj):
    """Write obj as JSON to path: mode 600, atomic, never through a link (the folder must be a real folder)."""
    folder = os.path.dirname(path)
    if os.path.islink(folder) or not os.path.isdir(folder):
        raise OSError(f"{folder} is not a real folder")
    tmp = os.path.join(folder, f".{os.path.basename(path)}.{os.getpid()}.tmp")
    if os.path.lexists(tmp):                     # left by a process of the same id that stopped half-way
        os.unlink(tmp)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            os.fchmod(fh.fileno(), 0o600)
            json.dump(obj, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_private(path):
    """The JSON object at path, read without following a link; None when it is missing, a link or not an object."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, encoding="utf-8") as fh:
            d = json.load(fh)
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) else None


def write(base, now=None):
    """Record what base serves now in base/data/served_build.json; returns the record."""
    base = os.path.abspath(base)
    rec = {"version": VERSION, "written_at": time.time() if now is None else float(now), "pid": os.getpid(),
           **snapshot(base)}
    _write_private(os.path.join(base, "data", NAME), rec)
    return rec


def valid(rec):
    """True for a well-formed record whose fingerprint matches its own file list."""
    if not isinstance(rec, dict) or rec.get("version") != VERSION:
        return False
    files, fp, at = rec.get("files"), rec.get("fingerprint"), rec.get("written_at")
    if not isinstance(files, dict) or not files or not isinstance(fp, str) or not _HEX64.match(fp):
        return False
    if not isinstance(at, (int, float)) or isinstance(at, bool):
        return False
    if not all(isinstance(k, str) and isinstance(v, str) and _HEX64.match(v) for k, v in files.items()):
        return False
    return fingerprint(files) == fp


def compare(staged_base, rec, since=None):
    """([problems], [extra paths]): problems is empty when the record names exactly the staged folder's served files
    (each one present with the same SHA-256) and, with since, was written at or after it. Extra paths: served files the
    staged build does not have (a maintainer's working copy has some); reported, not a problem."""
    if not valid(rec):
        return ["the served-build record is missing, malformed or does not match its own fingerprint"], []
    probs = []
    if since is not None and rec["written_at"] < float(since):
        probs.append(f"stale: written {time.strftime('%H:%M:%S', time.gmtime(rec['written_at']))} UTC, before the "
                     f"reload at {time.strftime('%H:%M:%S', time.gmtime(float(since)))} UTC (the service did not start again)")
    staged = snapshot(staged_base)["files"]
    served = rec["files"]
    missing = sorted(r for r in staged if r not in served)
    differ = sorted(r for r in staged if r in served and served[r] != staged[r])
    if missing:
        probs.append(f"{len(missing)} file(s) of the staged build not served: {', '.join(missing[:5])}")
    if differ:
        probs.append(f"{len(differ)} file(s) served with other contents than the staged build: {', '.join(differ[:5])}")
    return probs, sorted(r for r in served if r not in staged)


def write_admin_result(base, fp, results, now=None):
    """base/data/admin_db_tests.json: {fingerprint, rows: [{test, passed}], passed (all), written_at}."""
    if not _HEX64.match(fp or ""):
        raise ValueError("the fingerprint is not 64 hex characters")
    rows = [{"test": t, "passed": bool(p)} for t, p in results]
    rec = {"version": VERSION, "written_at": time.time() if now is None else float(now), "fingerprint": fp,
           "rows": rows, "passed": bool(rows) and all(r["passed"] for r in rows)}
    _write_private(os.path.join(os.path.abspath(base), "data", ADMIN_NAME), rec)
    return rec


def install(app, ctx):
    """At the service's start (ctx["serving"]): write the record. A failure is logged and never stops the service; the
    go-live then finds no current record and fails, as it should."""
    base = ctx.get("base_dir") or os.path.dirname(os.path.abspath(__file__))
    if not ctx.get("serving"):
        return {"written": False}
    try:
        rec = write(base)
        return {"written": True, "fingerprint": rec["fingerprint"]}
    except Exception as e:                   # noqa: BLE001  (the service starts whatever happens here)
        log = ctx.get("logger")
        if log is not None:
            log.warning("served build record not written (data/%s): %s", NAME, e)
        return {"written": False, "error": str(e)}


def main(argv):
    if len(argv) >= 2 and argv[1] == "fingerprint" and len(argv) <= 3:
        base = argv[2] if len(argv) == 3 else os.path.dirname(os.path.abspath(__file__))
        print(snapshot(base)["fingerprint"])
        return 0
    if len(argv) in (4, 5) and argv[1] == "compare":
        rec = read_private(argv[3])
        try:
            since = float(argv[4]) if len(argv) == 5 else None
        except ValueError:
            print("SINCE must be epoch seconds")
            return 2
        probs, extra = compare(argv[2], rec, since)
        if probs:
            print("; ".join(probs))
            return 1
        note = f" ({len(extra)} served file(s) not in the staged build: {', '.join(extra[:3])})" if extra else ""
        print(f"served {rec['fingerprint']}{note}")
        return 0
    if len(argv) >= 5 and argv[1] == "admin-result":
        results = []
        for a in argv[4:]:
            test, _, verdict = a.rpartition("=")
            if not test or verdict not in ("passed", "failed"):
                print(f"not TEST=passed|failed: {a}")
                return 2
            results.append((test, verdict == "passed"))
        try:
            rec = write_admin_result(argv[2], argv[3], results)
        except ValueError as e:
            print(f"not recorded: {e}")
            return 2
        print(f"admin-database tests recorded: {'all passed' if rec['passed'] else 'NOT all passed'} "
              f"(data/{ADMIN_NAME}, code {argv[3][:12]})")
        return 0
    print(__doc__.split("\n\n")[-1])
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
