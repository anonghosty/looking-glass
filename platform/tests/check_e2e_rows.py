#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The end-to-end test's own rows are loaded (2026-12-15: 12 of its checks failed because they never were).

1. setup makes exactly one monitored report per platform with no rows on the replay day (sources.Registry and
   services.ServiceRegistry list it, no row of it is on a day the copy loads); steps 2 and 4 fill it.
2. day_rows gives every copy a line hash of its own: no copy shares counting_keys.row_key with a row already there or
   with another copy, so the loader keeps them all (+5 is +5, 6 rows are 6).
3. the "same reports as the real service" check allows exactly that one extra, by name.
day_rows, insert, quiet_reports and only_quiet_extra are taken from tests/e2e_test.py (or the file named) as written and
run on a stand-in database. No MongoDB, no network. Run: .venv/bin/python tests/check_e2e_rows.py [e2e_test.py]"""
import ast
import hashlib
import os
import re
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import counting_keys as ck  # noqa: E402
import services  # noqa: E402
import sources  # noqa: E402

E2E = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "e2e_test.py")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)
    return cond


class Cursor:
    def __init__(self, docs, projection):
        self.docs, self.projection = list(docs), projection or {}

    def sort(self, key, direction=None):
        k, d = (key, direction) if isinstance(key, str) else key[0]
        self.docs.sort(key=lambda x: x[k], reverse=d == -1)
        return self

    def limit(self, n):
        self.docs = self.docs[:n] if n else self.docs
        return self

    def __iter__(self):
        drop = {k for k, v in self.projection.items() if not v}
        return iter([{k: v for k, v in d.items() if k not in drop} for d in self.docs])


class Coll:
    def __init__(self, db, name):
        self.db, self.name, self.docs, self.indexes = db, name, [], []

    def find(self, flt=None, projection=None):
        rx = ((flt or {}).get("filename") or {}).get("$regex")
        return Cursor((d for d in self.docs if rx is None or re.match(rx, str(d.get("filename", "")))), projection)

    def insert_many(self, docs):
        if not docs:
            raise ValueError("insert_many with no documents (pymongo refuses it too)")
        for d in docs:
            self.db.seq += 1
            self.docs.append(dict(d, _id=self.db.seq))

    def create_index(self, key):
        self.indexes.append({"key": {key: 1} if isinstance(key, str) else dict(key)})

    def list_indexes(self):
        return list(self.indexes)

    def estimated_document_count(self):
        return len(self.docs)


class DB:
    def __init__(self):
        self.c, self.seq = {}, 0

    def __getitem__(self, name):
        return self.c.setdefault(name, Coll(self, name))

    def list_collection_names(self):
        return [n for n, c in self.c.items() if c.docs]


def iso(d):
    return d.date().isoformat()


DAY = datetime(2026, 1, 10, tzinfo=timezone.utc)
day, nxt = iso(DAY), iso(DAY + timedelta(days=1))
COMMS, SVC = ("event4_sinkhole", "event4_sinkhole_http"), ("scan_http", "scan_rdp")
real, test = DB(), DB()
for back in range(-1, 3):                              # made-up rows as tests/ci_seed.py writes them: every report, every day
    t0 = DAY - timedelta(days=back)
    for rep in COMMS + SVC:
        fn = f"{iso(t0)}-{rep}-example-geo.csv"
        rows = [{"extracted_date": (t0 + timedelta(hours=k)).replace(tzinfo=None), "filename": fn,
                 "line_hash": hashlib.sha256(f"{fn}|{k}".encode()).hexdigest(), "severity": "medium",
                 **({"src_ip": f"192.0.2.{k + 1}", "src_geo": "GH", "dst_ip": f"198.51.100.{k + 1}", "dst_geo": "US",
                     "infection": "example-bot"} if rep in COMMS else {"ip": f"192.0.2.{k + 1}", "geo": "GH", "port": 80})}
                for k in range(8)]
        real[rep].insert_many(rows)
        real[rep].create_index("filename")
for name in real.list_collection_names():              # setup's copy: the replay day's and the next day's rows
    test[name].insert_many(list(real[name].find({"filename": {"$regex": f"^({day}|{nxt})"}}, {"_id": 0})))
    test[name].create_index("filename")

# e2e_test.py's own code, as written (its top level needs MongoDB and a running service: only these parts are run)
WANT = ("day_rows", "insert", "quiet_reports", "only_quiet_extra", "QUIET", "QUIET_BACK")
tree = ast.parse(open(E2E, encoding="utf-8").read())
parts = [n for n in tree.body if (isinstance(n, ast.FunctionDef) and n.name in WANT)
         or (isinstance(n, ast.Assign) and any(getattr(t, "id", "") in WANT for t in n.targets))]
ns = {"re": re, "hashlib": hashlib, "datetime": datetime, "timedelta": timedelta, "real": real, "test": test}
exec(compile(ast.Module(body=parts, type_ignores=[]), E2E, "exec"), ns)      # the project's own test file
print(f"{os.path.basename(E2E)} ({len(parts)} parts taken):")
have = {w: ok(f"defines {w}", w in ns) for w in WANT}
rows_ok = have["day_rows"] and have["insert"]
quiet_ok = rows_ok and have["quiet_reports"] and have["QUIET"]


def loaded(name, on=day):
    """What the day's loader keeps of a report (app.py / services.py: the day's and the next day's files, the rows
    dated on the day, one per counting_keys.row_key)."""
    start = datetime.fromisoformat(on + "T00:00:00+00:00")
    after = iso(start + timedelta(days=1))
    dd, n = ck.Dedup(), 0
    for d in test[name].find({"filename": {"$regex": f"^({re.escape(on)}|{re.escape(after)})"}}):
        ed = d["extracted_date"]
        ed = datetime.fromisoformat(ed.replace("Z", "+00:00")) if isinstance(ed, str) else ed
        ed = ed if ed.tzinfo else ed.replace(tzinfo=timezone.utc)
        n += start <= ed < start + timedelta(days=1) and dd.first(name, d["filename"], d.get("line_hash"))
    return n


def keys(name, docs):
    return {ck.row_key(name, d["filename"], d.get("line_hash")) for d in docs}


def reg(cls, db):
    return {i["name"] for i in cls(db).get()}


xc = xs = set()
if quiet_ok:
    print("1. one monitored report per platform with no rows on the replay day")
    ns["quiet_reports"](day)
    xc = reg(sources.Registry, test) - reg(sources.Registry, real)
    xs = reg(services.ServiceRegistry, test) - reg(services.ServiceRegistry, real)
    ok("communications: exactly one report more than the real database, a QUIET one", len(xc) == 1 and xc <= set(ns["QUIET"]), sorted(xc))
    ok("services: exactly one report more than the real database, a QUIET one", len(xs) == 1 and xs <= set(ns["QUIET"]), sorted(xs))
    ok("nothing else is added to lg_e2e", set(test.list_collection_names()) - set(real.list_collection_names()) == xc | xs)
    loads = {iso(DAY + timedelta(days=k)) for k in (-1, 0, 1, 2)}      # the days the copy loads, each with its next day's file
    for q in sorted(xc | xs):
        ok(f"{q}: no row on a day the copy loads", not any(d["filename"][:10] in loads for d in test[q].docs),
           sorted({d["filename"][:10] for d in test[q].docs}))
    empty_c = [n for n in reg(sources.Registry, test) if not loaded(n)]
    empty_s = [n for n in reg(services.ServiceRegistry, test) if not loaded(n)]
    ok("step 2 finds it: the only communications report without rows that day", empty_c == sorted(xc), empty_c)
    ok("step 4 finds it: the only services report without rows that day", empty_s == sorted(xs), empty_s)

if rows_ok:
    print("2. every copy is a row of its own")
    for name, more in (("event4_sinkhole_http", 5), ("scan_http", 5)):
        before, there = loaded(name), list(test[name].find({}))
        a, b = ns["day_rows"](name, more, day), ns["day_rows"](name, more, day)
        ok(f"{name}: {more} copies, each with its own row key", len(a) == more and len(keys(name, a)) == more)
        ok(f"{name}: no copy has the row key of a row already there", not keys(name, a) & keys(name, there))
        ok(f"{name}: the same copies get the same line hashes (stable)", [d["line_hash"] for d in a] == [d["line_hash"] for d in b])
        ns["insert"](name, a)
        ok(f"{name}: the loader keeps all {more} (day total +{more})", loaded(name) == before + more, f"{before} -> {loaded(name)}")
    for new, frm in (("event4_e2e_new_report", "event4_sinkhole_http"), ("scan_e2e_new_service", "scan_http")):
        ns["insert"](new, ns["day_rows"](frm, 6, day))
        ok(f"a new collection {new} from {frm}'s day: its 6 rows are loaded", loaded(new) == 6, loaded(new))
    for q, n in [(min(x), n) for x, n in ((xc, 4), (xs, 3)) if x]:
        rows = ns["day_rows"](q, n, day)
        if ok(f"{q}: day_rows finds {n} of its rows to move to the replay day", len(rows) == n, len(rows)):
            ns["insert"](q, rows)
        ok(f"{q} gets its first {n} rows on the replay day", loaded(q) == n, loaded(q))

if have["only_quiet_extra"]:
    print("3. the copy's reports: the real service's plus exactly its quiet one")
    f, base, q = ns["only_quiet_extra"], {"event4_sinkhole", "event4_sinkhole_http"}, "event4_e2e_quiet"
    ok("the real service's reports and the quiet one: allowed", f(base | {q}, base, q) is True)
    ok("one more report as well: refused", not f(base | {q, "event4_other"}, base, q))
    ok("one of the real service's reports missing: refused", not f(base | {q}, base | {"event4_gone"}, q))
    ok("another report instead of the quiet one: refused", not f(base | {"event4_other"}, base, q))
    ok("no quiet report: refused", not f(base, base, q))

print(f"{checks - len(fails)}/{checks} e2e row checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
