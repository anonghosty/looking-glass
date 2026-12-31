#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""kept_aside.py: a damaged file in data/ is kept beside the new one, never written over. Each writer is run on a damaged file
in a folder made here; no database, no service.

Run:  .venv/bin/python -B tests/check_kept_aside.py     (exit code 1 if anything fails)
"""
import json
import logging
import os
import shutil
import sys
import tempfile
import time
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import auth  # noqa: E402
import hostpat_asks  # noqa: E402
import hostpat_worker  # noqa: E402
import kept_aside  # noqa: E402
import lock_lift_watch  # noqa: E402
import much_viewed  # noqa: E402
import seen_index  # noqa: E402
import signup_conflicts  # noqa: E402
import system_alerts  # noqa: E402
import tried_names  # noqa: E402
from unusual_worker import read_json, write_json  # noqa: E402

fails = 0
HALF = '{"kept": "what was there before", "half'
NOW = time.time()
TMP = tempfile.mkdtemp(prefix="lg-test-aside-")
os.umask(0o022)                                            # as a service without a mask of its own: a file is 600 because its writer says so


def ok(label, cond, info=""):
    global fails
    fails += not cond
    print(("  ok    " if cond else "  FAIL  ") + label + ("" if cond else f"   -> {info}"), flush=True)


class Lines(logging.Handler):
    said = []

    def emit(self, record):
        self.said.append(record.getMessage())


LOG = logging.getLogger("kept_aside")
LOG.addHandler(Lines())
LOG.propagate = False


class NoDatabase:
    def __init__(self, **_kw):
        pass

    def __getitem__(self, _name):
        return None


def patterns(data):
    """hostpat_worker.run() with no report day in the database."""
    stand_ins = {"config_page": SimpleNamespace(load_env_file=lambda path: None), "pymongo": SimpleNamespace(MongoClient=NoDatabase),
                 "connectors_worker": SimpleNamespace(report_collections=lambda db: [], day_signature=lambda *a: None),
                 "db_connect": SimpleNamespace(kwargs=lambda get: {})}
    before = {name: sys.modules.get(name) for name in stand_ins}
    sys.modules.update(stand_ins)
    try:
        hostpat_worker.run(os.path.dirname(data), log=lambda line: None)
    finally:
        for name, module in before.items():
            if module is None:
                del sys.modules[name]
            else:
                sys.modules[name] = module


def asks(data):
    day = {"day": "2026-12-28", "patterns": [], "item_n": {}, "n_hosts": 0, "pairs": {}}
    real, hostpat_asks.score = hostpat_asks.score, lambda *a: ([], [], [], {"imp:made-up": 1})
    try:
        hostpat_worker.write_asks(os.path.dirname(data), os.path.join(data, "hostpat"), [day], read_json, write_json)
    finally:
        hostpat_asks.score = real


def names(data):
    store = tried_names.Store()
    row = {"id": "made-up", "ip": "198.51.100.7", "first": NOW, "last": NOW, "names": ["a", "b"], "more": 0, "hidden": 0, "tries": 0,
           "weak": 0, "shapes": [], "agents": []}
    store._ripe = lambda now: [row]
    real, tried_names._familiar = tried_names._familiar, lambda audit, now: set()
    try:
        store.tend(SimpleNamespace(chain=SimpleNamespace(path=os.path.join(data, "audit.log"))), now=NOW)
    finally:
        tried_names._familiar = real


def seen(data):
    index = seen_index.SeenIndex(os.path.join(data, "seen_names.json"))
    index.update("2026-12-28", [{"infection": "made-up", "source": "a"}], {"a": "A report"})


def counters(path, _whole=None):
    auth.Throttle(path).failed("192.0.2.61", "lg-test-ann")


def signed_in(path, _whole=None):
    return auth.Sessions(path, 60, 3600).create("lg-test-ann", "192.0.2.5", "a browser")


WRITERS = {
    "login_counters.json": lambda data: counters(os.path.join(data, "login_counters.json")),
    "sessions.json": lambda data: signed_in(os.path.join(data, "sessions.json")),
    "signup_conflicts.json": lambda data: signup_conflicts.record(data, "name", "Made Up", "made.up@example.org", now=NOW),
    "tried_names.json": names,
    "lock_lifts.json": lambda data: lock_lift_watch.note(data, "lg-test-ann", "a lock", "This computer", NOW),
    "much_viewed.json": lambda data: lock_lift_watch.keep(data, much_viewed.FILE, {"user": "lg-test-ann", "limit": 1, "at": NOW}, NOW),
    "seen_names.json": seen,
    "hostpat/findings.json": patterns,
    "hostpat/asks_history.json": asks,
}


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def written(name, content):
    """The writer of this file run in a fresh data folder: (its folder, the file, the copy kept aside)."""
    data = os.path.join(tempfile.mkdtemp(dir=TMP), "data")
    os.makedirs(os.path.join(data, "hostpat"))
    path = os.path.join(data, name)
    if content is not None:
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    Lines.said.clear()
    WRITERS[name](data)
    return data, read(path), read(path + kept_aside.ENDING)


def mode(path):
    return os.stat(path).st_mode & 0o777


def is_json(text):
    try:
        json.loads(text)
        return True
    except (TypeError, ValueError):
        return False


ok("every file that is looked after has a writer here", set(WRITERS) == set(kept_aside.FILES), set(WRITERS) ^ set(kept_aside.FILES))
for name in kept_aside.FILES:
    print(name)
    data, new, aside = written(name, HALF)
    ok("damaged, then a write: the old content is still there, word for word, and the new file is whole", aside == HALF and is_json(new), (new, aside))
    ok("...the log says it once", len(Lines.said) == 1 and "is damaged" in Lines.said[0], Lines.said)
    ok("...and the bell, with the name of the file", [name in b["text"] for b in kept_aside.bell(data)] == [True], kept_aside.bell(data))
    other = "{}" if name == "signup_conflicts.json" else "[]"
    _data, new, aside = written(name, other)
    ok("JSON of another kind is damaged too", aside == other and is_json(new), (new, aside))
    data, first, aside = written(name, None)
    ok("no file (a new installation): written as ever, nothing kept aside or said", is_json(first) and aside is None and not Lines.said
       and not kept_aside.bell(data), (first, aside, Lines.said))
    ok("...for its owner only (600)", mode(os.path.join(data, name)) == 0o600, oct(mode(os.path.join(data, name))))
    _data, new, aside = written(name, first)
    ok("a whole file: written as ever, nothing kept aside", is_json(new) and aside is None and not Lines.said, (new, aside, Lines.said))
    real = kept_aside.before_write, kept_aside.aside
    kept_aside.before_write, kept_aside.aside = (lambda path, whole: None), (lambda path: "")
    try:
        _data, new, aside = written(name, HALF)
    finally:
        kept_aside.before_write, kept_aside.aside = real
    ok("planted, a writer that keeps nothing: the old content is lost, and the first row above would say so", is_json(new) and aside is None, (new, aside))

print("the damaged file cannot be moved")


def refused(*_a):
    raise PermissionError(13, "made up")


def after_a_refusal(name, writer):
    """(what the file holds, the unfinished files left in the data folder) after this writer was refused the move."""
    data = os.path.join(tempfile.mkdtemp(dir=TMP), "data")
    os.makedirs(os.path.join(data, "hostpat"))
    path = os.path.join(data, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(HALF)
    real = kept_aside.before_write, kept_aside.aside
    kept_aside.before_write = kept_aside.aside = refused
    try:
        writer(data)
    except PermissionError:                                # the patterns' worker stops there; the others go on without the write
        pass
    finally:
        kept_aside.before_write, kept_aside.aside = real
    return read(path), [n for _d, _s, names in os.walk(data) for n in names if n.endswith(".tmp")]


def writes_first(data):
    with open(os.path.join(data, "lock_lifts.json.tmp"), "w", encoding="utf-8") as f:
        f.write("{}")
    kept_aside.before_write(os.path.join(data, "lock_lifts.json"), None)


for name in kept_aside.FILES:
    got = after_a_refusal(name, WRITERS[name])
    ok(f"{name}: it stays as it is, and no unfinished file is left", got == (HALF, []), got)
got = after_a_refusal("lock_lifts.json", writes_first)
ok("planted, written first and then refused: the unfinished file is there, and the rows above would say so", got == (HALF, ["lock_lifts.json.tmp"]), got)

plain = os.path.join(TMP, "plain.json")
with open(plain, "w", encoding="utf-8") as f:
    f.write("{}")
ok("planted, written as seen_names.json was before: others may read it, and the rows above would say so", mode(plain) == 0o644, oct(mode(plain)))

print("what a copy of the sessions holds")


def copy_of_sessions():
    """(the token of a session, the copy of its file cut short, whether the token still opens anything)."""
    file = os.path.join(tempfile.mkdtemp(dir=TMP), "sessions.json")
    token = signed_in(file)
    with open(file, encoding="utf-8") as f:
        text = f.read()
    with open(file, "w", encoding="utf-8") as f:
        f.write(text[:-3])
    signed_in(file)
    return token, read(file + ".damaged"), auth.Sessions(file, 60, 3600).check(token, "192.0.2.5", "a browser")[0]


token, copy, opened = copy_of_sessions()
ok("the token's hash, never the token; and that session is over", auth._h(token) in copy and token not in copy and opened is None)
real, auth._h = auth._h, lambda t: t
try:
    token, copy, _opened = copy_of_sessions()
finally:
    auth._h = real
ok("planted, tokens kept as they are: the copy holds one, and the row above would say so", token in copy)

print("the shared step")
path = os.path.join(TMP, "twice.json")


def damaged_again(step, times):
    """What is beside the file, {ending: content}, after step ran on it damaged this many times."""
    folder = tempfile.mkdtemp(dir=TMP)
    file = os.path.join(folder, "again.json")
    for n in range(1, times + 1):
        with open(file, "w", encoding="utf-8") as f:
            f.write(f"text {n}")
        step(file, lambda d: True)
    return {name.removeprefix("again.json"): read(os.path.join(folder, name)) for name in os.listdir(folder)}


def without_end(file, _whole):
    n = 1
    while os.path.lexists(aside := file + ".damaged" + (f".{n}" if n > 1 else "")):
        n += 1
    os.replace(file, aside)


def onto_the_first(file, _whole):
    os.replace(file, file + ".damaged")


SIX = {".damaged": "text 1", ".damaged.2": "text 6", ".damaged.3": "text 5"}
got = damaged_again(kept_aside.before_write, 2)
ok("damaged a second time: the first copy is not written over", got == {".damaged": "text 1", ".damaged.2": "text 2"}, got)
got = damaged_again(kept_aside.before_write, 6)
ok("damaged six times: three copies, the first one and the two newest", got == SIX, got)
for what, step in (("the sign-in counters", counters), ("the sessions", signed_in)):
    got = damaged_again(step, 6)
    ok(f"{what} by the same rule", is_json(got.pop("", None)) and got == SIX, got)
got = damaged_again(without_end, 6)
ok("planted, a copy each time without an end: six are there, and the row above would say so", len(got) == 6 and got != SIX, got)
got = damaged_again(onto_the_first, 6)
ok("planted, always onto the first copy: the first is lost, and the row above would say so", got == {".damaged": "text 6"} and got != SIX, got)

elsewhere = os.path.join(TMP, "elsewhere.txt")
with open(elsewhere, "w", encoding="utf-8") as f:
    f.write("not ours")
for e in kept_aside.ENDINGS[:2]:
    os.symlink(elsewhere, path + e)
with open(path, "w", encoding="utf-8") as f:
    f.write("damaged")
os.chmod(path, 0o600)
was = os.stat(path)
kept_aside.before_write(path, lambda d: True)
got = os.lstat(path + ".damaged.2")
ok("links in the places of the copies: what they lead to is untouched", read(elsewhere) == "not ours" and read(path + ".damaged.2") == "damaged")
ok("...and the copy is the file itself: the same owner, and 600 stays", (got.st_ino, got.st_uid, got.st_mode) == (was.st_ino, was.st_uid, was.st_mode)
   and got.st_mode & 0o777 == 0o600, oct(got.st_mode))
os.mkdir(path)                                             # there, and it cannot be opened, whoever runs this
try:
    kept_aside.before_write(path, lambda d: True)
    stopped = False
except OSError:
    stopped = True
ok("a file that cannot be opened stays where it is and the writing stops", stopped and os.path.isdir(path))
data = written("lock_lifts.json", HALF)[0]
told = [a for a in system_alerts.Alerts(os.path.dirname(data), env={}).current() if a["key"].startswith("kept-aside:")]
for n in (2, 3):
    with open(os.path.join(data, f"lock_lifts.json.damaged.{n}"), "w", encoding="utf-8") as f:
        f.write(HALF)
os.utime(os.path.join(data, "lock_lifts.json.damaged.2"), (NOW + 60, NOW + 60))
again = kept_aside.bell(data)
ok("damaged again: a new bell item, still one for the file, which names every copy", len(again) == 1 and again[0]["key"] != told[0]["key"]
   and all(f"data/lock_lifts.json{e}" in again[0]["text"] for e in (".damaged,", ".damaged.2,", ".damaged.3 ")), again)
os.unlink(os.path.join(data, "lock_lifts.json.damaged"))
ok("...and it stays while any copy is there", len(kept_aside.bell(data)) == 1, kept_aside.bell(data))
ok("the administrators' bell has it", len(told) == 1 and "perms" not in told[0], told)

shutil.rmtree(TMP)
print(f"{fails} failed" if fails else "all passed")
sys.exit(1 if fails else 0)
