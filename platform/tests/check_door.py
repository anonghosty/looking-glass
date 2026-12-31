#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The door (deploy/door.py): who is shut out of the website, and above all who never is. Without root and without a firewall: what it
would run is caught here.
1 the list is a stranger's text: only whole public addresses and /64s count, a damaged or missing one adds nobody
2 who never: this server's own, root's never-list, Shadowserver's scanners, one whose name is not answered
3 the limits, and that who is out already stays before new ones
4 the rules for nft: its own table, two ports, one interface; nothing else is named
5 its file is safe to run as root: setup refuses a copy that is not root's; the sandbox; the same networks as the platform's module
6 the Admin page's words come from its status file, and a stale or damaged one never means "not on"; the uninstaller takes away its own only
7 setup (a second one too) and remove, step by step: nothing an older door remembered is kept, and a step that fails is said
Run: .venv/bin/python -B tests/check_door.py"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest import mock

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
import visitor_memory as M  # noqa: E402

FILE = os.path.join(PLAT, "deploy", "door.py")
spec = importlib.util.spec_from_file_location("door", FILE)
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)
checks, fails = 0, []
NOW = 1_800_000_000.0
A, B, C, SIX, OWN, OWN6 = "198.41.0.4", "199.9.14.201", "192.33.4.12", "2600:1:1:a::/64", "193.0.14.129", "2600:1:1:f::/64"      # public ones; nothing is sent to them
CONF = {"uid": 1000, "gid": 1000, "data": "/made-up/data", "interface": "eth0"}


def ok(label, cond, info=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"   -> {info}" if info and not cond else ""))
    if not cond:
        fails.append(label)


def server(text, kind="regular file", newer=0, broken=False, own=True):
    """A stand-in for run(): the list's text, and what stat says of it and of the memory beside it. The memory itself is never read."""
    def run(*cmd, **more):
        out = ""
        if cmd[0] in ("stat", "head"):
            assert (more["user"], more["group"], more["extra_groups"]) == (1000, 1000, []), "read with the web account's rights"
        if cmd[0] == "stat":
            out = f"{int(NOW)} 10 regular file\n" + (f"{int(NOW) + newer} {len(text)} {kind}\n" if kind else "")
        elif cmd[0] == "head":
            if broken:
                raise subprocess.TimeoutExpired(cmd, 15)
            assert cmd[-1].endswith("visitor_locks.txt"), "the memory is not read"
            out = text
        elif cmd[0] == "ip" and not own:
            return SimpleNamespace(returncode=1, stdout="", stderr="made-up fault")
        elif cmd[0] == "ip":
            out = json.dumps([{"addr_info": [{"local": OWN}, {"local": "2600:1:1:f::1"}]}])
        return SimpleNamespace(returncode=0, stdout=out, stderr="")
    return run


def decide(text, st=None, names=lambda ip: False, works=True, never="", now=NOW, **k):
    st = {"closed": {}, "new": [], "names": {}, "silent": {}} if st is None else st
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "never")
        if never:
            with open(path, "w", encoding="ascii") as f:
                f.write(never)
        with mock.patch.multiple(D, run=server(text, **k), shadowserver=names, names_work=lambda: works, NEVER=path):
            st["closed"] = D.decide(CONF, st, now)
    return st


def reading():
    print("1. the list")
    junk = "10.0.0.5 0\n0.0.0.0/0 0\n198.41.0.4; drop 0\n198.41.0.0/24 0\n2600::/12 0\n2600:1:1:a::1 0\nfe80::/64 0\n2001:db8::/64 0 2001:db8::1\n224.0.0.1 0\nx\n\n2600:1:1:f::/64 0\n2600:1:1:f::/64 0 2600:1:1:a::10\n2600:1:1:f::/64 0 ::1\n198.41.0.4 0 2600:1:1:a::10\n"
    st = decide(f"{A} 0\n{B} {int(NOW) + 60}\n{C} {int(NOW) - 1}\n{SIX} 0 2600:1:1:a::10\n{junk}")
    ok("whole public addresses and /64s, whose time is not over", st["closed"] == {A: 0, B: int(NOW) + 60, SIX: 0}, st["closed"])
    ok("…everything else is left out and counted", st["left"] == 15, st["left"])
    for what, k in (("not a plain file", {"kind": "symbolic link"}), ("gone", {"kind": ""}), ("not answering", {"broken": True})):
        st = decide(f"{B} 0\n", {"closed": {A: 0, C: NOW - 5}, "new": [], "names": {A: [False, NOW]}, "silent": {}}, **k)
        ok(f"the list {what}: nobody new, who is out stays until the time is over, and it is said", st["closed"] == {A: 0} and "nobody new" in st["said"], st)
    st = decide(f"{A} 0\n", newer=D.STALE + 1)
    ok("a list that is not the memory's: nobody", st["closed"] == {} and "backup" in st["said"], st)
    ok("…and it does not hold a lock longer than the longest", decide(f"{A} {10 ** 11}\n")["closed"][A] <= NOW + D.LONGEST)


def spared():
    print("2. who never")
    ok("this server's own", decide(f"{OWN} 0\n{OWN6} 0 2600:1:1:f::9\n")["closed"] == {})
    ok("root's never-list, IPv4 and IPv6", decide(f"{A} 0\n{SIX} 0 2600:1:1:a::10\n{B} 0\n", never="198.41.0.0/24\n2600:1::/32\n")["closed"] == {B: 0})
    st = decide(f"{A} 0\n{C} 0\n", {"closed": {A: 0, B: 0}, "new": [], "names": {A: [False, NOW], B: [False, NOW]}, "silent": {}}, never="rubbish\n198.51.100.0/24\n")
    ok("a bad line in it: said, nobody new, and one no longer on the list is let out", st["closed"] == {A: 0} and "no address" in st["said"], st)
    out = {"closed": {A: 0, B: 0}, "new": [], "names": {A: [False, NOW], B: [False, NOW]}, "silent": {}}
    st = decide(f"{A} 0\n{B} 0\n{C} 0\n", json.loads(json.dumps(out)), never=f"{B}\nrubbish\n", own=False)
    ok("its own addresses cannot be read either: both said, nobody new, and root's list counts all the same", st["closed"] == {A: 0} and "own addresses" in st["said"] and "no address" in st["said"], st)
    st = decide(f"{A} 0\n", json.loads(json.dumps(out)), never="rubbish\n", newer=int(D.STALE) + 1)
    ok("two things wrong at once: both are said", "backup" in st["said"] and "no address" in st["said"], st["said"])
    ok("…a range written with an address of it counts", decide(f"{A} 0\n", never="198.41.0.4/24")["closed"] == {})
    ok("a scanner of Shadowserver", decide(f"{A} 0\n", names=lambda ip: True)["closed"] == {})

    def rounds(ip, n, **k):
        st, got = None, []
        for _ in range(n):
            st = decide(f"{ip} 0\n", st, names=lambda ip: None, **k)
            got.append(ip in st["closed"])
        return got
    ok("no answer about its name: not shut out, but not for ever", rounds(A, D.SILENT) == [False] * (D.SILENT - 1) + [True], rounds(A, D.SILENT))
    ok("…for ever where Shadowserver scans from", not any(rounds("216.218.206.66", 3 * D.SILENT)))
    ok("…nor when the name service answers nobody", not any(rounds(A, 3 * D.SILENT, works=False)))

    def named(name, leads):
        with mock.patch.object(D.socket, "gethostbyaddr", lambda ip: (name, [], [])), mock.patch.object(D.socket, "getaddrinfo", lambda n, p: [(0, 0, 0, "", (leads, 0))]):
            return D.shadowserver(A)
    ok("its name must end so and lead back", [named("scan.shadowserver.org", A), named("scan.shadowserver.org", B), named("shadowserver.org.example.net", A)] == [True, False, False])

    ok("…in its own networks (four of them), not beside them", all(map(D.from_there, ("216.218.206.66", "162.249.71.9", "199.165.159.1", "2620:24:c040::1")))
       and not any(map(D.from_there, ("216.218.206.1", A))))
    many = "".join(f"65.49.1.{i} 0\n" for i in range(1, D.ASK + 11)) + f"{A} 0\n"
    asked = []
    decide(many, names=lambda ip: asked.append(ip))
    ok("…and those do not take the others' places", A in asked and len(asked) == D.ASK, len(asked))
    asked = []
    with mock.patch.object(D, "names_work", lambda: asked.append(1)):
        D.ask({}, {"names": {}, "silent": {}}, NOW)
        none = len(asked)
        with mock.patch.object(D, "shadowserver", lambda ip: False):
            D.ask({A: A}, {"names": {}, "silent": {}}, NOW)
    old = {f"45.77.1.{i}": 0 for i in range(1, D.ASK + 1)}
    st = {"closed": dict(old), "new": [], "names": {ip: [False, NOW - D.NAME_KEPT - 1] for ip in old}, "silent": {}}
    for i in range(D.SILENT + 1):
        st = decide("".join(f"{ip} 0\n" for ip in [*old, A]), st, names=lambda ip: False if ip == A else None, now=NOW + 60 * i)
    ok("…nor do those already out whose names fell silent", A in st["closed"] and len(st["closed"]) == D.ASK + 1, len(st["closed"]))
    ok("nobody to ask about: the name service is left alone", (none, len(asked)) == (0, 1), (none, asked))
    seen = []
    decide(f"{A} 0\n{SIX} 0 2600:1:1:a::10\n", names=seen.append)
    ok("of a /64 the name of the address seen is asked for", sorted(seen) == [A, "2600:1:1:a::10"], seen)


def list_unusable():
    print("2b. root's list counts, whatever the web account's list does")
    applied = []
    with tempfile.TemporaryDirectory() as t:
        paths = {k: os.path.join(t, k) for k in ("CONF", "STATE", "NEVER")}
        for k, text in (("CONF", json.dumps(CONF)), ("STATE", json.dumps({"closed": {A: 0, B: 0}})), ("NEVER", f"{A}\n")):
            with open(paths[k], "w", encoding="ascii") as f:
                f.write(text)
        with mock.patch.multiple(D, **paths, run=server(f"{A} 0\n{B} 0\n"), apply=lambda c, closed, now: applied.append(dict(closed)), the_list=mock.Mock(side_effect=MemoryError)):
            try:
                D.round_()
                ok("the look ended early, as made up", False)
            except MemoryError:
                ok("a look that dies on the list has let in who is on root's list", applied == [{B: 0}], applied)
    with mock.patch.object(D, "run", side_effect=BlockingIOError(11, "made-up")):
        try:
            D.the_list(CONF, NOW)
            ok("that account may start no program: the list cannot be read", False)
        except D.Unsure:
            ok("that account may start no program: the list cannot be read", True)


def limits():
    print("3. the limits")
    many = "".join(f"45.77.{i // 250}.{i % 250 + 1} 0\n" for i in range(12))
    with mock.patch.multiple(D, NEW_HOUR=5):
        st = decide(many)
        ok("so many new ones in an hour, and it is said", len(st["closed"]) == 5 and "too many" in st["said"], st["said"])
        st = decide(many, st, now=NOW + 3601)
        ok("…the next hour the next ones", len(st["closed"]) == 10, len(st["closed"]))
    with mock.patch.multiple(D, MOST=3):
        st = decide(f"{A} 0\n" + many, {"closed": {A: 0}, "new": [], "names": {A: [False, NOW]}, "silent": {}})
        ok("so many in all, who is out already first", len(st["closed"]) == 3 and A in st["closed"], st["closed"])


    long = {f"2600:{i // 65536:x}:{i % 65536:x}:1::/64": 0 for i in range(D.MOST)}
    text = "".join(f"{n} 0 {n[:-3]}1\n" for n in long)
    began = time.monotonic()
    st = decide(text, {"closed": dict(long), "new": [], "names": {n: [False, NOW] for n in long}, "silent": {}})
    took = time.monotonic() - began
    print(f"NOTE: a look at a full list of {D.MOST}, without nft: {took:.2f} s; the list {len(text) / 1e6:.2f} MB")
    ok("a full list: every one stays shut out, in less than half the time between two looks", st["closed"] == long and not st["said"] and took < 30, (len(st["closed"]), st["said"], took))


def rules():
    print("4. the rules for the firewall")
    said = []
    with mock.patch.object(D, "run", lambda *c, text=None, **k: said.append((c, text)) or SimpleNamespace(returncode=0, stderr="")):
        D.apply(CONF, {A: 0, B: NOW + 90, SIX: 0}, NOW)
    cmd, text = said[0]
    ok("one call, one transaction", len(said) == 1 and cmd == ("nft", "-f", "-"), said)
    ok("only its own table is named", set(re.findall(r"table (\S+ \S+)", text)) == {"inet lg_door"} and "flush" not in text, text)
    drops = [x.strip() for x in text.splitlines() if "drop" in x]
    ok("it drops TCP 80 and 443 on one interface, from its sets alone", drops == [f'iifname "eth0" tcp dport {{ 80, 443 }} {x} counter drop' for x in ("ip saddr @closed", "ip6 saddr @closed6")], drops)
    ok("a lock for a time ends by itself, one for good does not", f"{B} timeout 90s" in text and f"{A}," in text and f"{{ {SIX} }}" in text, text)
    try:
        D.apply({**CONF, "interface": 'eth0" accept'}, {}, NOW)
        ok("a strange interface name is refused", False)
    except SystemExit:
        ok("a strange interface name is refused", True)


def root():
    print("5. safe to run as root")
    with open(FILE, encoding="utf-8") as f:
        text = f.read()
    ok("it runs isolated and needs only Python's own library", re.match(r"#!/usr/bin/env -S python3 -X \S+ -I\n", text) and "ExecStart=/usr/bin/python3 -I " in D.SERVICE and {x.split()[1] for x in re.findall(r"^(?:import|from) .*", text, re.M)} <= sys.stdlib_module_names)
    with mock.patch.object(D, "run", side_effect=AssertionError("nothing runs")):
        try:
            D.setup()
            ok("setup refuses any copy but root's own", False)
        except SystemExit as e:
            ok("setup refuses any copy but root's own", "install it first" in str(e), e)
    with tempfile.TemporaryDirectory() as t:
        os.makedirs(os.path.join(t, "a\n[Service]\nExecStartPre=made-up", "data"))
        os.symlink(os.path.join(t, "a\n[Service]\nExecStartPre=made-up"), os.path.join(t, "platform"))
        me = os.path.join(t, "lg-door")
        wrote = []
        with open(me, "w", encoding="utf-8"):
            pass
        with mock.patch.multiple(D, ME=me, find=lambda s: {**CONF, "data": os.path.join(t, "platform", "data")}, write=lambda *a: wrote.append(a), the_list=lambda *a: None), \
                mock.patch.object(D.os, "stat", lambda *a, **k: SimpleNamespace(st_uid=0, st_mode=0o100755)), mock.patch.object(D, "__file__", me), \
                mock.patch.object(D.os.path, "isfile", lambda p: True), mock.patch.object(D.shutil, "which", lambda *a, **k: "nft"), mock.patch.object(D.os, "makedirs"):
            try:
                D.setup()
                ok("a link to a folder whose name holds lines of a unit: setup writes nothing", False, wrote)
            except SystemExit as e:
                ok("a link to a folder whose name holds lines of a unit: setup writes nothing", "control character" in str(e) and not wrote, (e, wrote))
    for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=CAP_NET_ADMIN CAP_SETUID CAP_SETGID", "PrivateTmp=yes"):
        ok(f"its service: {line}", f"\n{line}\n" in D.SERVICE)
    ok("the networks and the limit are those of the platform's module", D.SCANNERS_FROM == M.SCANNERS_FROM and M.LOCKS_MOST == D.MOST)
    ok("…and the longest list of the platform can be read here", M.LOCKS_MOST * len("2001:0db8:1111:2222::/64 1800000000 2001:0db8:1111:2222:3333:4444:5555:6666\n") < D.SIZE)


def steps():
    print("7. setup and remove, step by step")
    with tempfile.TemporaryDirectory() as t:
        at = {n: os.path.join(t, n) for n in ("ETC", "VAR", "RUN", "ME")}
        at.update(CONF=os.path.join(at["ETC"], "conf.json"), NEVER=os.path.join(at["ETC"], "never"), STATE=os.path.join(at["VAR"], "state.json"),
                  STATUS=os.path.join(at["RUN"], "status.json"), UNITS=(os.path.join(t, "a.service"), os.path.join(t, "a.timer")))
        did, bad, real = [], [], os.stat

        def run(*cmd, **_more):
            did.append(" ".join(cmd[:2]) + (" --now" if "--now" in cmd else ""))
            return SimpleNamespace(returncode=int(did[-1] in bad), stdout="", stderr="")

        def do(what):
            did.clear()
            os.makedirs(at["RUN"], exist_ok=True)
            os.makedirs(at["VAR"], exist_ok=True)
            for path in (at["ME"], at["STATUS"]):
                with open(path, "w", encoding="ascii"):
                    pass
            with open(at["STATE"], "w", encoding="ascii") as f:
                json.dump({"closed": {A: 0}, "new": [], "names": {A: [False, NOW]}, "silent": {}}, f)
            try:
                what()
                return ""
            except SystemExit as e:
                return str(e)
        with mock.patch.multiple(D, **at, run=run, find=lambda s: {**CONF, "data": os.path.join(t, "data")}, the_list=lambda *a: None, __file__=at["ME"]), \
                mock.patch.object(D.os, "stat", lambda p, *a, **k: SimpleNamespace(st_uid=0, st_mode=0o100755) if p == at["ME"] else real(p, *a, **k)), \
                mock.patch.object(D.shutil, "which", lambda *a, **k: "nft"):
            said = do(D.setup)
            ok("setup: the timer and a running look are stopped, then the table goes, then the timer starts",
               not said and did == ["systemctl disable --now", "systemctl stop", "nft list", "nft delete", "systemctl daemon-reload", "systemctl enable", "systemctl restart"], (said, did))
            ok("…nothing an older door remembered is kept", not os.path.exists(at["STATE"]) and not os.path.exists(at["STATUS"]) and os.path.isfile(at["CONF"]))
            bad.append("nft delete")
            said = do(D.setup)
            ok("…the table cannot be deleted: said, and nothing is started", "could not be deleted" in said and "systemctl restart" not in did, (said, did))
            bad[:] = ["systemctl restart"]
            ok("…the timer does not start: said", "did not start" in do(D.setup))
            bad.clear()
            said = do(D.remove)
            ok("remove: no file of its own is left", not said and not os.listdir(t), (said, os.listdir(t)))
            with mock.patch.object(D.shutil, "rmtree"):
                said = do(D.remove)
            ok("…one that stays is named", at["VAR"] in said, said)


def page():
    print("6. the Admin page and the uninstaller")
    with tempfile.TemporaryDirectory() as t:
        path = os.path.join(t, "status.json")

        def said(now=NOW, **k):
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"at": int(NOW), "out": 3, "waiting": 0, "said": "", "sha256": "x", **k}, f)
            return M.door(now, path)
        got = said()
        ok("on: how many and when; another copy than this release's is said", got.get("out") == 3 and got.get("at") and got.get("newer") is True, got)
        with open(FILE, "rb") as f:
            same = D.hashlib.sha256(f.read()).hexdigest()
        ok("…the same copy is not", said(sha256=same).get("newer") is False)
        late = said(NOW + M.DOOR_LATE)
        ok("no longer looking, or damaged: late, never \"not on\"", late.get("late") and late["at"] and [said(at="x"), said(out=None)] == [{"late": True, "at": ""}] * 2, late)
        ok("not there: not on", M.door(NOW, path + "-none") == {})
        said()
        with mock.patch.object(M.os.path, "isfile", lambda p: False):
            got = M.door(NOW, path)
        ok("the release's own copy is not there: the door is on all the same", got.get("out") == 3 and got.get("newer") is False, got)
    with open(os.path.join(os.path.dirname(PLAT), "uninstall.sh"), encoding="utf-8") as f:
        text = f.read()
    test = re.search(r"^if \[\[ -x \"\$DOOR\" \]\].*$", text, re.M)
    with tempfile.TemporaryDirectory() as t:
        def ours(folder):
            with open(os.path.join(t, "lg-door.service"), "w", encoding="utf-8") as f:
                f.write(D.SERVICE % folder)
            r = subprocess.run(["bash", "-c", f'DOOR=/bin/true; DOOR_OURS=0; SYSTEMD_DIR=$1; PF_DIR=$2\n{test[0]}\necho $DOOR_OURS', "-", t, os.path.realpath(t)], capture_output=True, text=True, timeout=20)
            return r.stdout.strip()
        ok("the uninstaller takes away this folder's door, not another's", test and [ours(os.path.realpath(t)), ours("/made-up/platform")] == ["1", "0"])


reading()
spared()
list_unusable()
limits()
rules()
root()
steps()
page()
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
