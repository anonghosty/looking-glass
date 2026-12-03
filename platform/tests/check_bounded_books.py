#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Three structures kept between requests stay within their bounds when fed far more than their caps, the oldest go
first, the ones past their time are let go, and what stays within the caps still works:
  1. the copy and trace limits per person (insider.py: copies a minute, copies a day, traces a minute and a day),
     through POST /api/copy/record and POST /api/audit/trace          COPY_LIMIT_PEOPLE_MAX; a day without use
  2. combination codes given out but not recorded (combos.CodeBook.held, and its index by_key), codes of their own
     (two combinations on one hash) included                         COMBO_HELD_MAX
  3. the kept beacon answers (beacon_decode.KEEP, a beacon_keep.SummaryStore), through beacon_decode.field
                                                                       BEACON_KEEP_MAX; BEACON_KEEP_DAYS without use
Small caps are set in the environment before the modules are read. Part 4, the gate: in these three modules every
place that adds to such a structure also applies its bound (found by AST), so a new writer without one fails.
Made-up values only, in a temporary copy of the platform (lg_inproc.platform_copy) and temporary folders; no database.
Run: .venv/bin/python tests/check_bounded_books.py"""
import ast
import atexit
import json
import os
import shutil
import sys
import tempfile
import types

TESTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TESTS)
import lg_inproc  # noqa: E402

PLAT = lg_inproc.platform_copy("lg-test-books")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ.setdefault("LG_QUIET", "1")
os.environ.pop("COPY_SEAL_KEY", None)
SMALL = {"COPY_LIMIT_PEOPLE_MAX": "100", "COMBO_HELD_MAX": "100", "BEACON_KEEP_MAX": "50", "BEACON_KEEP_DAYS": "30"}
os.environ.update(SMALL)
TMP = tempfile.mkdtemp(prefix="lg-test-books-")
atexit.register(shutil.rmtree, TMP, True)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:300]}]" if info and not cond else ""), flush=True)


def part(label, fn):
    """One structure's check; a check that cannot run fails (never skipped)."""
    print(label, flush=True)
    try:
        fn()
    except Exception as exc:                         # noqa: BLE001
        ok(f"{label}: runs", False, f"{type(exc).__name__}: {exc}")


def _closure(fn, name):
    return fn.__closure__[fn.__code__.co_freevars.index(name)].cell_contents


# ---------------------------------------------------------------- 1. insider's limit books
def t_insider():
    import insider as I
    import auth
    from flask import Flask, g
    cap = int(SMALL["COPY_LIMIT_PEOPLE_MAX"])
    ok(f"COPY_LIMIT_PEOPLE_MAX is read from the environment ({cap})", getattr(I, "LIMIT_PEOPLE_MAX", None) == cap,
       getattr(I, "LIMIT_PEOPLE_MAX", None))
    run = auth.CHECK_PREFIX + "books" + str(os.getpid())
    who = {"user": run + "-0", "role": "analyst", "perms": {"view", "unmasked", "export", "audit"}}
    app = Flask("lg-test-books")

    @app.before_request
    def _u():
        g.user = {"user": who["user"], "role": who["role"], "perms": set(who["perms"])}

    class Audit:
        def add(self, kind, **kw):
            pass
    base = os.path.join(TMP, "insider")
    os.makedirs(os.path.join(base, "data"))
    I.install(app, {"base_dir": base, "has_perm": lambda p: p in who["perms"], "csrf_ok": lambda: True,
                    "audit": Audit(), "people_name": lambda u: ""})
    copy_fn = app.view_functions["api_copy_record"]
    trace_fn = app.view_functions["api_audit_trace"]
    copied = _closure(copy_fn, "copied")
    day_book = _closure(_closure(copy_fn, "over_day"), "day_book")
    traced = _closure(trace_fn, "traced")
    c = app.test_client()

    # within the cap: the limits hold
    who["user"] = run + "-heavy"
    codes = [c.post("/api/copy/record", json={"text": f"192.0.2.{i % 250 + 1}", "kind": "addresses"}).status_code
             for i in range(I.COPY_PER_MINUTE)]
    for i in range(cap // 2):
        who["user"] = f"{run}-few-{i}"
        c.post("/api/copy/record", json={"text": "198.51.100.7", "kind": "addresses"})
    who["user"] = run + "-heavy"
    r = c.post("/api/copy/record", json={"text": "192.0.2.200", "kind": "addresses"})
    ok(f"within the cap ({cap // 2} people), a person's copies a minute are still limited (429)",
       codes == [200] * I.COPY_PER_MINUTE and r.status_code == 429, f"{codes[-3:]} then {r.status_code}")

    # far past the cap: each book stays within it
    n = cap * 10
    answered = 0
    for i in range(n):
        who["user"] = f"{run}-many-{i}"
        answered += c.post("/api/copy/record", json={"text": f"198.51.100.{i % 250 + 1}", "kind": "addresses"}).status_code == 200
    ok(f"{n} people copied (all recorded)", answered == n, answered)
    ok(f"copies a minute: at most {cap} people kept", len(copied) <= cap, len(copied))
    ok(f"copies a day: at most {cap} people kept", len(day_book) <= cap, len(day_book))
    ok("...the newest are kept", f"{run}-many-{n - 1}" in copied and f"{run}-many-{n - 1}" in day_book)
    ok("...the oldest went first", f"{run}-many-0" not in copied and f"{run}-many-0" not in day_book)
    t_ok = 0
    for i in range(n // 2):
        who["user"] = f"{run}-trace-{i}"
        t_ok += c.post("/api/audit/trace", json={"text": f"203.0.113.{i % 250 + 1}\nmade-up line {i}"}).status_code == 200
    ok(f"{n // 2} people traced (all answered)", t_ok == n // 2, t_ok)
    ok(f"traces a minute and a day: at most {cap} entries kept", len(traced) <= cap, len(traced))

    # a day without use: let go
    for book in (copied, day_book, traced):
        for k in list(book):
            book[k] = [((t[0] - 86401, t[1]) if isinstance(t, tuple) else t - 86401) for t in book[k]]
    who["user"] = run + "-after-a-day"
    c.post("/api/copy/record", json={"text": "192.0.2.9", "kind": "addresses"})
    c.post("/api/audit/trace", json={"text": "192.0.2.9\nmade-up"})
    ok("people with no copy in a day are let go (copies a minute, copies a day)",
       list(copied) == [run + "-after-a-day"] and list(day_book) == [run + "-after-a-day"], f"{len(copied)}, {len(day_book)}")
    ok("people with no trace in a day are let go", sorted(traced) == [run + "-after-a-day|day", run + "-after-a-day|min"],
       sorted(traced)[:4])

    # the oldest by their newest time, in the helper itself
    book, t0 = {}, 1_000_000.0
    for i in range(n):
        I.count_in_window(book, f"p{i}", 5, 60, now=t0 + i)
    kept = sorted(book, key=lambda k: int(k[1:]))
    ok("count_in_window: the people kept are the ones with the newest times",
       len(book) <= cap and kept[-1] == f"p{n - 1}" and int(kept[0][1:]) >= n - cap, f"{len(book)} {kept[:2]}")
    for _ in range(5):
        I.count_in_window(book, f"p{n - 1}", 5, 60, now=t0 + n)
    ok("...and the limit of a person kept still counts", I.count_in_window(book, f"p{n - 1}", 5, 60, now=t0 + n + 1))


part("1. copy and trace limits per person (insider)", t_insider)


# ---------------------------------------------------------------- 2. combination codes given out, not recorded
def t_combos():
    import combos
    import intel as I
    cap = int(SMALL["COMBO_HELD_MAX"])
    ok(f"COMBO_HELD_MAX is read from the environment ({cap})", combos.HELD_MAX == cap, combos.HELD_MAX)
    real, real_book = I.code_from, I.CODE_BOOK.get("book")
    try:
        # every combination on one of 20 hashes, and the plain code of each hash (and more) already recorded: every
        # code given out is then a code of its own (n >= 2), the kind kept longest
        I.code_from = lambda prefix, key, n=1: real(prefix, f"bucket-{hash(key) % 20}", n)
        book = combos.CodeBook(os.path.join(TMP, "combo_codes_own.json"))
        book.loaded = True
        I.CODE_BOOK["book"] = book                      # as in the running platform: combo_code asks the book
        book.record("infections", "examplebot", "event4_sinkhole", [(f"tag:made-up-recorded-{i}",) for i in range(200)])
        ok("200 combinations recorded on 20 hashes, each on a code of its own", len(book.data) == 200, len(book.data))
        keys = [I.combo_key("infections", "examplebot", "event4_sinkhole", [f"tag:made-up-{i}"]) for i in range(cap * 10)]
        given = [book.assign("LG-C-", k) for k in keys]
        own = sum(1 for k, cd in zip(keys, given) if cd != I.code_from("LG-C-", k, 1))
        ok(f"{len(keys)} more combinations given out: all on codes of their own ({own})", own == len(keys), own)
        ok(f"codes given out but not recorded stay within {cap}, codes of their own included", len(book.held) <= cap,
           len(book.held))
        ok("the index of combinations stays within the held codes and the book", len(book.by_key or {}) <= len(book.held) + len(book.data),
           f"{len(book.by_key or {})} > {len(book.held)} + {len(book.data)}")
        ok("...the newest given out are kept, the oldest went first",
           book.held.get(given[-1]) == keys[-1] and book.held.get(given[0]) != keys[0], f"{given[0]} {given[-1]}")
        ok("no two combinations on one code; no held code on a recorded one",
           len(set(book.by_key.values())) == len(book.by_key) and not set(book.held) & set(book.data))
        again = all(book.assign("LG-C-", k) == cd for k, cd in zip(keys[-cap // 2:], given[-cap // 2:]))
        ok("a combination still held gets its same code again", again)
        # a recorded code: untouched by the cap, never given to another combination
        rec_items = ["tag:made-up-recorded"]
        book.record("infections", "examplebot", "event4_sinkhole", [tuple(rec_items)])
        rec = I.combo_code("infections", "examplebot", "event4_sinkhole", rec_items)
        for k in keys:
            book.assign("LG-C-", k)
        rkey = I.combo_key("infections", "examplebot", "event4_sinkhole", rec_items)
        ok("a recorded code is untouched by the cap and keeps its combination",
           rec in book.data and book.key_of(book.data[rec]) == rkey and book.assign("LG-C-", rkey) == rec)
        ok("...and no held combination is on it", book.held.get(rec) is None
           and all(cd != rec for k, cd in book.by_key.items() if k != rkey))
    finally:
        I.code_from = real
        I.CODE_BOOK["book"] = real_book


part("2. combination codes given out but not recorded (combos.CodeBook)", t_combos)


# ---------------------------------------------------------------- 3. the kept beacon answers
def t_beacon():
    import beacon_keep as BK
    import beacon_decode as BD
    cap, days = int(SMALL["BEACON_KEEP_MAX"]), int(SMALL["BEACON_KEEP_DAYS"])
    ok(f"BEACON_KEEP_MAX and BEACON_KEEP_DAYS are read from the environment ({cap}, {days})",
       BK.MAX_ENTRIES == cap and getattr(BK, "KEEP_DAYS", None) == days, f"{BK.MAX_ENTRIES} {getattr(BK, 'KEEP_DAYS', None)}")
    clock = {"t": 1_800_000_000.0}
    real_time = BK.time
    BK.time = types.SimpleNamespace(time=lambda: clock["t"])
    saved_keep = BD.KEEP
    try:
        path = os.path.join(TMP, "beacon_summaries.json")
        st = BK.SummaryStore(path, "made-up-version")
        BD.KEEP = st
        BD._summary.cache_clear()
        n = cap * 100
        for i in range(n):            # request lines with a query but no beacon: answered "none" and kept, as the decoder does
            BD.field({"http_url": f"GET /made-up/{i}?q={i}&x=1 HTTP/1.1", "http_host": "www.example.org"}, "format")
        ok(f"{n} request lines through beacon_decode.field: at most {cap} answers kept", 0 < len(st.data) <= cap, len(st.data))
        last = BK.key_of(f"GET /made-up/{n - 1}?q={n - 1}&x=1 HTTP/1.1", "www.example.org")
        first = BK.key_of("GET /made-up/0?q=0&x=1 HTTP/1.1", "www.example.org")
        ok("...the newest are kept, the oldest went first", last in st.data and first not in st.data)
        ok("...every entry has its day of use", set(st.used) == set(st.data), f"{len(st.used)} {len(st.data)}")
        ok("summaries held once stay within 2 x entries + 1000", len(st.shared) <= 2 * len(st.data) + 1000, len(st.shared))

        # an answer asked for again is kept over one nobody asked for
        st2 = BK.SummaryStore(os.path.join(TMP, "beacon_lru.json"), "made-up-version")
        for i in range(cap):
            st2.put(f"GET /a?{i}", "www.example.org", (("format", f"made-up-{i % 3}"),))
        clock["t"] += 86400
        ok("within the cap, a kept answer is found", st2.get("GET /a?0", "www.example.org") == (("format", "made-up-0"),))
        st2.put("GET /a?new", "www.example.org", (("format", "made-up-new"),))
        ok("...asked for again it is kept; the one asked for longest ago goes first",
           st2.get("GET /a?0", "www.example.org") is not None and st2.get("GET /a?1", "www.example.org") is None
           and len(st2.data) == cap, len(st2.data))

        # past BEACON_KEEP_DAYS without use: let go, in memory and in the file
        st2.flush()
        clock["t"] += (days - 1) * 86400
        st2.get("GET /a?0", "www.example.org")           # used on the last day before it would go
        clock["t"] += 2 * 86400
        st2.put("GET /a?later", "www.example.org", (("format", "made-up-later"),))
        ok(f"answers nobody asked for in {days} days are let go; the ones used since stay",
           set(st2.data) == {BK.key_of("GET /a?0", "www.example.org"), BK.key_of("GET /a?later", "www.example.org")},
           len(st2.data))
        st2.flush()
        raw = json.load(open(st2.path, encoding="utf-8"))
        ok("the file keeps each answer's day of use", sum(r[1] for r in raw.get("used", [])) == len(raw.get("entries", {})) == 2,
           raw.get("used"))
        clock["t"] += (days - 1) * 86400
        st3 = BK.SummaryStore(st2.path, "made-up-version")
        ok("read again after a restart: the day of use is kept (the one used long ago goes, the newer stays)",
           list(st3.data) == [BK.key_of("GET /a?later", "www.example.org")], list(st3.data))
        # an older file without days of use: read, every answer counted as used today
        with open(os.path.join(TMP, "beacon_old.json"), "w", encoding="utf-8") as fh:
            json.dump({"version": "made-up-version", "entries": {BK.key_of(f"GET /o?{i}", None): [["format", ""]] for i in range(5)}}, fh)
        st4 = BK.SummaryStore(os.path.join(TMP, "beacon_old.json"), "made-up-version")
        ok("an older file (no days of use) is still read", len(st4.data) == 5 and len(st4.used) == 5)
    finally:
        BK.time = real_time
        BD.KEEP = saved_keep
        BD._summary.cache_clear()
    # a value that is not a number: the default, not an error (read the way the platform's other limits are)
    import importlib
    os.environ["BEACON_KEEP_MAX"], os.environ["BEACON_KEEP_DAYS"] = "not-a-number", "0"
    try:
        importlib.reload(BK)
        ok("BEACON_KEEP_MAX that is not a number: the default (200,000), no error", BK.MAX_ENTRIES == 200000, BK.MAX_ENTRIES)
        ok("BEACON_KEEP_DAYS below 1: 1", getattr(BK, "KEEP_DAYS", None) == 1, getattr(BK, "KEEP_DAYS", None))
    except Exception as exc:                          # noqa: BLE001
        ok("BEACON_KEEP_MAX that is not a number: the default, no error", False, f"{type(exc).__name__}: {exc}")
    finally:
        os.environ.update(SMALL)
        importlib.reload(BK)


part("3. kept beacon answers (beacon_decode.KEEP)", t_beacon)


# ---------------------------------------------------------------- 4. the gate
def _own(fn):
    """The nodes of fn's own body, not those of the functions defined in it."""
    todo, out = list(ast.iter_child_nodes(fn)), []
    while todo:
        n = todo.pop()
        out.append(n)
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))
    return out


def _subscript_writes(fn, base_of):
    """Names (by base_of(node)) written by a subscript in fn's own body: x[k] = ..., x[k] += ..."""
    out = set()
    for n in _own(fn):
        if isinstance(n, (ast.Assign, ast.AugAssign)):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                for s in (t.elts if isinstance(t, ast.Tuple) else [t]):
                    if isinstance(s, ast.Subscript) and not isinstance(s.slice, ast.Constant):
                        b = base_of(s.value)
                        if b:
                            out.add(b)
    return out


def _calls(fn):
    return {(getattr(n.func, "id", None) or getattr(n.func, "attr", None)) for n in _own(fn) if isinstance(n, ast.Call)}


def _funcs(tree):
    return [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def gate():
    here = os.path.dirname(TESTS)
    src = lambda f: ast.parse(open(os.path.join(here, f), encoding="utf-8").read())   # noqa: E731
    # insider: the dicts made in install() (and a function's `book` parameter) are written only where trim_book runs
    tree = src("insider.py")
    inst = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "install")
    books = {t.id for n in inst.body if isinstance(n, ast.Assign) and isinstance(n.value, ast.Dict)
             for t in n.targets if isinstance(t, ast.Name)} | {"book"}
    seen = 0
    for fn in _funcs(tree):
        w = _subscript_writes(fn, lambda v: v.id if isinstance(v, ast.Name) and v.id in books else None)
        if w:
            seen += 1
            ok(f"insider.py::{fn.name} writes {', '.join(sorted(w))} and applies its bound (trim_book)",
               "trim_book" in _calls(fn) or fn.name == "trim_book")
    ok("insider.py: the writers of the limit books are found", seen >= 2, seen)
    # combos.CodeBook: a method that adds a held code applies the cap (_forget_held)
    tree = src("combos.py")
    cb = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "CodeBook")
    held = lambda v: "held" if isinstance(v, ast.Attribute) and v.attr == "held" else None   # noqa: E731
    seen = 0
    for fn in _funcs(cb):
        if _subscript_writes(fn, held):
            seen += 1
            ok(f"combos.py::CodeBook.{fn.name} adds held codes and applies the cap (_forget_held)", "_forget_held" in _calls(fn))
    ok("combos.py: the writer of the held codes is found", seen >= 1, seen)
    # beacon_keep.SummaryStore: a method that adds an answer applies the cap and the days (_trim)
    tree = src("beacon_keep.py")
    ss = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "SummaryStore")
    data = lambda v: "data" if isinstance(v, ast.Attribute) and v.attr == "data" else None   # noqa: E731
    seen = 0
    for fn in _funcs(ss):
        if _subscript_writes(fn, data):
            seen += 1
            ok(f"beacon_keep.py::SummaryStore.{fn.name} adds answers and applies the cap and the days (_trim)",
               "_trim" in _calls(fn))
    ok("beacon_keep.py: the writers of the kept answers are found", seen >= 2, seen)


part("4. the gate: every writer applies its bound", gate)

print(f"\n{checks - len(fails)}/{checks} checks passed" + ("" if not fails else f"; FAILED: {len(fails)}"))
sys.exit(1 if fails else 0)
