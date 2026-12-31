#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""tools/analyze_services.py writes nothing into the code folder (review 2026-12-15: it wrote services_fields.json
beside itself); its JSON goes only to the file --out names. The collections that are no
report (lg_*, system.*) are not listed. Run on a copy of the tool in a throwaway folder, with
stand-ins for pymongo and dotenv (no database is reached). Run: .venv/bin/python tests/check_analyze_services.py"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
checks, fails = 0, []

FAKE_PYMONGO = '''
class _Cursor(list):
    def sort(self, *a, **k): return self
    def limit(self, n): return _Cursor(self[:n])
class _Coll:
    def find(self, *a, **k): return _Cursor([{"_id": 1, "ip": "192.0.2.1", "port": 23, "filename": "2026-12-01-x"}])
    def list_indexes(self): return [{"key": {"filename": 1}}]
    def count_documents(self, q): return 5
class _DB:
    def list_collection_names(self): return ["lg_load_stamps", "scan_example", "system.views"]
    def __getitem__(self, name): return _Coll()
class MongoClient:
    def __init__(self, *a, **k): pass
    def __getitem__(self, name): return _DB()
'''


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


t = tempfile.mkdtemp(prefix="lg-test-analyze-services-")
try:
    root, stubs = Path(t) / "tree", Path(t) / "stubs"
    (root / "tools").mkdir(parents=True)
    shutil.copy2(HERE / "tools" / "analyze_services.py", root / "tools" / "analyze_services.py")
    shutil.copy2(HERE / "db_connect.py", root / "db_connect.py")
    for mod, text in (("pymongo", FAKE_PYMONGO), ("dotenv", "def load_dotenv(*a, **k): return False\n")):
        (stubs / mod).mkdir(parents=True)
        (stubs / mod / "__init__.py").write_text(text)
    env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(stubs), "MONGO_DB": "lg_test_4242", "MONGO_HOST": "127.0.0.1",
           "MONGO_PORT": "27190"}

    def run(*args):
        return subprocess.run([sys.executable, "-B", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache",
                               str(root / "tools" / "analyze_services.py"), *args], capture_output=True, text=True,
                              env=env, cwd=t, timeout=60)

    r = run("2026-12-01")
    ok("the tool runs and lists the collection", r.returncode == 0 and "scan_example" in r.stdout, (r.stdout + r.stderr)[-300:])
    ok("…and writes nothing into its code folder", sorted(p.name for p in (root / "tools").iterdir()) == ["analyze_services.py"],
       str(sorted(p.name for p in (root / "tools").iterdir())))
    out = Path(t) / "fields.json"
    r = run("2026-12-01", "--out", str(out))
    got = json.loads(out.read_text()) if out.exists() else {}
    ok("--out FILE writes the counts there", r.returncode == 0 and got.get("collections") == ["scan_example"]
       and got.get("day") == "2026-12-01", (r.stdout + r.stderr)[-300:])
    ok("…and still nothing beside the tool", sorted(p.name for p in (root / "tools").iterdir()) == ["analyze_services.py"])
    out2 = Path(t) / "fields2.json"
    r = run("--out=" + str(out2), "2026-12-01")
    got = json.loads(out2.read_text()) if out2.exists() else {}
    ok("--out=FILE writes the counts there too (never taken for the day)", r.returncode == 0
       and got.get("day") == "2026-12-01", (r.stdout + r.stderr)[-300:])
    r1, r2, r3 = run("2026-12-01", "--out"), run("--out", "--x"), run("--outfile", str(Path(t) / "f3.json"))
    ok("--out without a file name, or an unknown option: a nonzero exit, nothing written",
       all(x.returncode != 0 for x in (r1, r2, r3)) and not (Path(t) / "f3.json").exists()
       and sorted(p.name for p in (root / "tools").iterdir()) == ["analyze_services.py"],
       [(x.returncode, x.stderr[-80:]) for x in (r1, r2, r3)])
    r4, r5 = run("-h"), run("-x", "--out", str(Path(t) / "f4.json"))
    ok("a single-dash word (-h, -x) is an option, refused, never taken for the day (nothing read, nothing written)",
       r4.returncode != 0 and r5.returncode != 0 and "scan_example" not in r4.stdout + r5.stdout
       and not (Path(t) / "f4.json").exists(), [(x.returncode, x.stdout[-80:]) for x in (r4, r5)])
    r6 = run("2026-12-01", "2026-12-02", "--out", str(Path(t) / "f5.json"))
    ok("two days: refused (one day only), nothing read or written", r6.returncode != 0 and "scan_example" not in r6.stdout
       and not (Path(t) / "f5.json").exists(), (r6.returncode, r6.stdout[-80:], r6.stderr[-80:]))
finally:
    shutil.rmtree(t, ignore_errors=True)
ok("its temporary folder is removed", not os.path.exists(t), t)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
