#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A pattern's host table at scale (hostpat_more.py, measured 2026-12-09 on the test system: a 315-host pattern with its day in
memory took 58 to 65 s, as host_table.rows asked LABEL_OF per row and each LABEL_OF read every kept day file: 2520
reads). Made-up data only (documentation addresses, private-use AS numbers), the same harness as
tests/check_hostpat_hosts.py: 8 day files, one pattern of 320 hosts in 40 networks, the day in memory.
- the answer equals the one the code before the fix gave on the same data: tests/fixtures/hostpat_hosts_scale_expected.json,
  made once from this file's make_data() by the code before the fix (the developer's maker, not shipped). Every case's
  answer as the sha256 of its canonical JSON (keys sorted, no spaces, ASCII), and the main case (the latest day, in
  memory) in full. Nothing in an answer depends on the clock: first and last seen come from fixed made-up times, the
  answer has no "made" field, and HOSTPAT_* and PUBLIC_DEMO are taken out of this process's environment first;
- the expected file holds documentation addresses and private-use AS numbers only;
- THE GATE: one request reads the day files at most 8 + 2 times (a counter on hostpat_more._read); with the old
  behaviour put back (LABEL_OF asked per row, every LABEL_OF reading every day file) the same row fails;
- a loose time limit (5 s; the old code took about 60 s on the test system): judged only on a quiet machine, the gate is the
  read count;
- the day in memory and not: which fields are the same (hosts, issues, networks, labels, totals) and which differ
  (events, city, first, last, in_memory, and so the row order, busiest first);
- the "Abnormal issue count" / "Raised issue count" label through host_table.rows equals what days()[-1] gives, before and after
  a newer day file appears, a partial newer day (not kept, so no change), the latest day rewritten in place, and an
  older day rewritten; the label cache reads at most one kept day per change and nothing when nothing changed.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_hostpat_hosts_scale.py
The functions above main() are also used by the maker of the expected file (so both build the same data)."""
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
import time

for _k in [k for k in os.environ if k.startswith("HOSTPAT_")] + ["PUBLIC_DEMO"]:
    os.environ.pop(_k, None)                               # the defaults only: the answer must not depend on a setting
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g, request  # noqa: E402

import auth  # noqa: E402
import host_table  # noqa: E402
import hostpat_detect as hp  # noqa: E402
import hostpat_more  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:400]}]"))
    if not cond:
        fails.append(name)


ROLES = {"admin": {"users", "settings", "unmasked", "view", "export", "definitions", "networks", "management", "advisory",
                   "audit"},
         "analyst": {"view", "unmasked", "export"}, "researcher": {"definitions", "networks"}}
DAYS = [f"2026-12-{d:02d}" for d in range(1, 9)]          # 8 kept day files
NETS = [str(64512 + i) for i in range(40)]                 # private-use AS numbers (RFC 6996), never a real network
PER_NET = 8                                                # 40 x 8 = 320 pattern hosts
READ_SLACK = 2                                             # the gate: at most 8 + 2 day-file reads per request
TIME_LIMIT_S = 5.0                                         # loose; the old code took about 60 s on the test system
EXPECTED = os.path.join(ROOT, "tests", "fixtures", "hostpat_hosts_scale_expected.json")
FORMAT = 1
MAIN_CASE = "latest"
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
V4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d])")


def addr(k):
    """Documentation addresses only (RFC 5737)."""
    if k <= 254:
        return f"203.0.113.{k}"
    if k <= 508:
        return f"198.51.100.{k - 254}"
    return f"192.0.2.{k - 508}"


SHARED_K = (501, 502, 503, 504)


def build(day, cfg):
    d = hp.Day(day)
    k = 0
    for net in NETS:                                        # the pattern: mirai + scan_telnet + a CVE; 3 per network scan_ssh
        for j in range(PER_NET):
            k += 1
            a = addr(k)
            d.add(a, net, "comms", "botnet_drone", {"timestamp": f"{day} 10:00:00", "src_port": 1, "infection": "mirai"})
            d.add(a, net, "services", "scan_telnet", {"timestamp": f"{day} 03:00:00", "tag": "CVE-2023-1389"})
            if j < 3:
                d.add(a, net, "services", "scan_ssh", {"timestamp": f"{day} 03:00:00"})
    for s, k in enumerate(SHARED_K):                       # shared addresses (13 hours, a new port each time, 11 names)
        a = addr(k)
        for h in range(13):
            for j in range(2):
                d.add(a, NETS[s], "comms", "botnet_drone", {"timestamp": f"{day} {h:02d}:10:00", "src_port": 30000 + h * 10 + j,
                                                            "infection": f"fam{(h * 2 + j) % 11}"})
    return hp.analyse(d, [], cfg)


def dump(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f)


def make_data(tmp):
    """The made-up installation under tmp: 8 day files, findings.json, the latest day's events in memory. Returns a dict
    with the pattern, its hosts, the events and the in_memory function (D["mem"]["on"] switches the day in or out)."""
    cfg = hp.config()
    data = os.path.join(tmp, "data", "hostpat")
    days_dir = os.path.join(data, "days")
    os.makedirs(days_dir)
    store = {}
    res = None
    for day in DAYS:
        res = build(day, cfg)
        dump(os.path.join(days_dir, f"{day}.json"), res)
        hp.update_findings(store, res, cfg)
    dump(os.path.join(data, "findings.json"), store)
    latest = res
    pat = max(latest["patterns"], key=lambda p: p["n"])
    hosts = sorted(pat["hosts"])
    latest["possibly_shared"] = [hosts[0]]                  # one pattern host marked "possibly shared" in the day file
    dump(os.path.join(days_dir, f"{DAYS[-1]}.json"), latest)
    # the day's events in memory: comms for every pattern host but 1 in 17 (1 to 5 events), services for half of them
    t0 = dt.datetime(2026, 12, 8, tzinfo=dt.timezone.utc).timestamp()
    comms, svc, no_events = [], [], set()
    for n, ip in enumerate(hosts):
        if n % 17 == 5:
            no_events.add(ip)
            continue
        for j in range(1 + n % 5):
            comms.append({"src_ip": ip, "src_city": "Port Louis", "src_asn": latest["asn_of"][ip], "src_ref": f"r{n}",
                          "infection": "mirai", "_t": t0 + 600 * (j + 1) + n})
        if n % 2 == 0:
            svc.append({"ip": ip, "city": "Port Louis", "asn": latest["asn_of"][ip], "ip_ref": f"r{n}",
                        "report_label": "Open Telnet", "_t": t0 + 60})
    comms.sort(key=lambda e: e["_t"])
    svc.sort(key=lambda e: e["_t"])
    mem = {"on": True}

    def in_memory(day):
        return [(comms, host_table.COMMS), (svc, host_table.SERVICES)] if (mem["on"] and day == DAYS[-1]) else []

    return {"tmp": tmp, "data": data, "days_dir": days_dir, "latest": latest, "pat": pat, "pid": pat["id"],
            "code": pat["code"], "hosts": hosts, "shared_ip": latest["shared"][0]["ip"], "no_events": no_events,
            "mem": mem, "in_memory": in_memory}


def make_app():
    a = Flask(__name__)

    @a.before_request
    def _who():
        role = request.headers.get("X-Role", "")
        g.user = {"user": f"{auth.CHECK_PREFIX}{role}-check", "role": role, "perms": set(ROLES.get(role, ()))}
    return a, _who


def ctx_for(D):
    return {"base_dir": D["tmp"], "has_perm": lambda p: p in g.user["perms"], "network": lambda asn: f"Net {asn}",
            "in_memory": D["in_memory"]}


def cases(D):
    """(name, url): every selection the comparison covers; names never hold an address or an id."""
    url = f"/api/intel/patterns/{D['pid']}/hosts"
    return [(MAIN_CASE, url), ("tick ssh", f"{url}?tick=rep:scan_ssh"), ("network 4", f"{url}?asn={NETS[3]}"),
            ("tick ssh, network 1", f"{url}?tick=rep:scan_ssh&asn={NETS[0]}"), ("first day", f"{url}?day={DAYS[0]}"),
            ("fourth day, network 40", f"{url}?day={DAYS[3]}&asn={NETS[39]}"),
            ("by LG-O code", f"/api/intel/patterns/{D['code']}/hosts"), ("day not kept", f"{url}?day=2020-01-01"),
            ("no such pattern", "/api/intel/patterns/P-0000000000/hosts"), ("bad tick", f"{url}?tick=nonsense")]


def answers(client, D):
    """{"in_memory": {case: {"status", "body"}}, "not_in_memory": {...}} as an analyst; the day ends in memory."""
    out = {}
    for state, on in (("in_memory", True), ("not_in_memory", False)):
        D["mem"]["on"] = on
        out[state] = {}
        for name, url in cases(D):
            r = client.get(url, headers={"X-Role": "analyst"})
            out[state][name] = {"status": r.status_code, "body": r.get_json(silent=True)}
    D["mem"]["on"] = True
    return out


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(obj):
    return hashlib.sha256(canon(obj).encode("ascii")).hexdigest()


def expected_doc(ans, D, made_by):
    """The expected file's content: every case as a sha256, the main case in full."""
    return {"format": FORMAT, "made_by": made_by, "pattern": D["pid"], "hosts": len(D["hosts"]),
            "networks": len(D["pat"]["networks"]), "days": len(DAYS),
            "sha256": {s: {n: digest(a) for n, a in sorted(ans[s].items())} for s in sorted(ans)},
            "full": {"in_memory " + MAIN_CASE: ans["in_memory"][MAIN_CASE]}}


def example_problems(obj):
    """[] when every IPv4 address in obj is in a documentation range and every AS number is private-use (64512-65534)
    or documentation (64496-64511, 65536-65551); else the problems."""
    out = []

    def asn_ok(s):
        if s == "unknown":
            return True
        try:
            n = int(s)
        except ValueError:
            return False
        return 64496 <= n <= 64511 or 64512 <= n <= 65534 or 65536 <= n <= 65551

    def walk(x, key=None):
        if isinstance(x, dict):
            for k, v in x.items():
                walk(k)
                if key == "networks" and not asn_ok(str(k)):
                    out.append(f"network {k}")
                walk(v, k)
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
        elif isinstance(x, str):
            for m in V4.finditer(x):
                try:
                    a = ipaddress.IPv4Address(m.group(1))
                except ValueError:
                    continue
                if not any(a in n for n in DOC_NETS):
                    out.append(f"address {a}")
            for m in re.finditer(r"\bAS(\d+)\b", x):
                if not asn_ok(m.group(1)):
                    out.append(f"AS{m.group(1)}")
            if key == "asn" and x != "" and not asn_ok(x):  # "" = no network chosen (acode's "asn" when unfiltered)
                out.append(f"asn {x}")
    walk(obj)
    return out


def main():
    tmp = tempfile.mkdtemp(prefix="hostpat-scale-")
    try:
        run(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{checks - len(fails)}/{checks} checks passed")
    sys.exit(1 if fails else 0)


def run(tmp):
    D = make_data(tmp)
    pat, pid, hosts, latest = D["pat"], D["pid"], D["hosts"], D["latest"]
    shared_ip, no_events, days_dir = D["shared_ip"], D["no_events"], D["days_dir"]
    ok(f"made-up data: {len(DAYS)} day files, a pattern of 320 or more hosts in 40 or more networks",
       len(os.listdir(days_dir)) == 8 and pat["n"] >= 320 and len(pat["networks"]) >= 40 and len(pat["big_networks"]) >= 40,
       (pat["n"], len(pat["networks"]), len(os.listdir(days_dir))))
    ok("made-up data: 4 shared addresses, kept out of the pattern", len(latest["shared"]) == 4 and shared_ip not in hosts,
       [s["ip"] for s in latest["shared"]])

    app, _who = make_app()
    api = hostpat_more.install(app, ctx_for(D))
    ok("the fixed module's LABEL_OF is the one installed", host_table.LABEL_OF is api["label_of"])
    client = app.test_client()

    # a counter on the day-file reads of the module (hostpat_more._read is looked up at each call)
    READS = {"n": 0}
    _read0 = hostpat_more._read

    def counted(path):
        if os.path.dirname(os.path.abspath(path)) == os.path.abspath(days_dir):
            READS["n"] += 1
        return _read0(path)
    hostpat_more._read = counted

    def get(url, role="analyst"):
        return client.get(url, headers={"X-Role": role})

    url = f"/api/intel/patterns/{pid}/hosts"

    # ------------------------------------------------------------ THE GATE: day-file reads per request
    def reads_ok(n):
        return n <= len(DAYS) + READ_SLACK

    get(url)                                                # a first request (imports, Flask's first-request work)
    READS["n"] = 0
    t = time.perf_counter()
    r = get(url)
    took = time.perf_counter() - t
    n_route = READS["n"]
    j_in = r.get_json() or {}
    in_mem_rows = sum(1 for x in j_in.get("rows") or [] if x.get("in_memory"))
    # lgolink3c (the lead's decision (b): "fix pick() to the exact-set base in 3c too, so no code ever holds more hosts
    # than shown"): the table holds the group's hosts with exactly the pattern's set
    exact = sorted(hp.exact_hosts(latest, pat, keys=hp.shown_keys(pat)))     # E1: the shown set
    ok(f"the request answers 200 with every exact-set host ({len(exact)} of the group's {len(hosts)}), {len(set(exact) - no_events)} of them with events in memory",
       r.status_code == 200 and sorted(x["ip"] for x in j_in.get("rows") or []) == exact and in_mem_rows == len(set(exact) - no_events),
       (r.status_code, len(j_in.get("rows") or []), in_mem_rows))
    ok(f"GATE reads: one host-table request reads the day files at most {len(DAYS)} + {READ_SLACK} times (read {n_route})",
       reads_ok(n_route), n_route)
    ok(f"reads: exactly {len(DAYS)}, days() once per request and no LABEL_OF (read {n_route})", n_route == len(DAYS), n_route)
    ok(f"time: the request answers within {TIME_LIMIT_S:.0f} s (took {took:.2f} s; loose, judged only on a quiet machine: "
       "the old code took about 60 s for 315 hosts on the test system, the gate is the read count)", took < TIME_LIMIT_S, took)
    for extra in ("?tick=rep:scan_ssh", f"?asn={NETS[7]}", f"?day={DAYS[0]}"):
        READS["n"] = 0
        rr = get(url + extra)
        ok(f"GATE reads: {extra} reads the day files at most {len(DAYS)} + {READ_SLACK} times (read {READS['n']})",
           rr.status_code == 200 and reads_ok(READS["n"]), (rr.status_code, READS["n"]))

    # the negative: the old behaviour put back (LABEL_OF asked per row, every LABEL_OF reading every day file) fails the gate
    rows0, label0 = host_table.rows, host_table.LABEL_OF

    def rows_with_labels(*a, **k):
        k.pop("labels", None)
        return rows0(*a, **k)

    def label_reading_days(ip):
        api["days"]()
        return label0(ip)
    host_table.rows, host_table.LABEL_OF = rows_with_labels, label_reading_days
    try:
        READS["n"] = 0
        rn = get(url)
        n_neg = READS["n"]
    finally:
        host_table.rows, host_table.LABEL_OF = rows0, label0
    ok(f"negative: with the old per-row days() put back the gate row FAILS (read {n_neg}, the gate is {len(DAYS) + READ_SLACK})",
       rn.status_code == 200 and not reads_ok(n_neg) and n_neg >= len(DAYS) * in_mem_rows, (rn.status_code, n_neg))
    ok("negative: the answer is the same either way (the route never used that label)", rn.get_json() == j_in)

    # ------------------------------------------------------------ the same answer as the code before the fix
    try:
        with open(EXPECTED, encoding="utf-8") as f:
            exp = json.load(f)
    except (OSError, ValueError) as e:
        exp = None
        ok("the expected answers (tests/fixtures/hostpat_hosts_scale_expected.json) are there and read", False, e)
    if exp is not None:
        ok("expected file: format, pattern and data size as this file makes them",
           exp.get("format") == FORMAT and exp.get("pattern") == pid and exp.get("hosts") == len(hosts)
           and exp.get("networks") == len(pat["networks"]) and exp.get("days") == len(DAYS),
           {k: exp.get(k) for k in ("format", "pattern", "hosts", "networks", "days")})
        ok("expected file: made by the code before the fix", "3184fae135a13ba0" in str(exp.get("made_by")), exp.get("made_by"))
        probs = example_problems(exp)
        ok("expected file: documentation addresses and private-use AS numbers only", not probs, probs[:10])
        # lgolink (the Architect, 2026-12-09): the label was renamed and nothing else; the expected file is the code
        # before the fix, so the new words are read back as the old ones here and every other byte must still match
        RENAMED = {"Abnormal issue count": "Shared address", "Raised issue count": "Possibly shared"}

        def old_labels(o):
            if isinstance(o, dict):
                return {k: (RENAMED.get(v, v) if k == "label" else old_labels(v)) for k, v in o.items()}
            if isinstance(o, list):
                return [old_labels(x) for x in o]
            return o
        # lgolink3c: the expected file is the code before the fix with the group's hosts as the base; the only change
        # since is that base (the lead's decision (b)), so the comparison puts the group base back for these rows (the
        # exact base is checked above and in check_hostpat_hosts) and every other byte must still match
        _exact0 = hp.exact_hosts
        hp.exact_hosts = lambda result, p, orgs=None, keys=None: list(p["hosts"])
        try:
            ans = old_labels(answers(client, D))
            again = canon(old_labels(answers(client, D)))
        finally:
            hp.exact_hosts = _exact0
        ok("the renamed labels are in the answer (read back as the old words only for this comparison)",
           "Abnormal issue count" in json.dumps(answers(client, D)) or "Raised issue count" in json.dumps(answers(client, D)))
        for state in ("in_memory", "not_in_memory"):
            for name, _u in cases(D):
                want = ((exp.get("sha256") or {}).get(state) or {}).get(name)
                got = digest(ans[state][name])
                ok(f"same answer as before the fix ({state.replace('_', ' ')}): {name}", want == got,
                   (ans[state][name]["status"], got[:16], str(want)[:16]))
        full = (exp.get("full") or {}).get("in_memory " + MAIN_CASE)
        main_now = ans["in_memory"][MAIN_CASE]
        first_diff = next((i for i, (a, b) in enumerate(zip((full or {}).get("body", {}).get("rows") or [],
                                                            (main_now.get("body") or {}).get("rows") or [])) if a != b), None)
        ok(f"same answer as before the fix in full ({MAIN_CASE}, in memory)", full == main_now,
           {"first differing row": first_diff})
        ok("the answer is the same when asked twice (deterministic)", again == canon(ans))
    for role in ("researcher", "nobody"):
        ok(f"refused for {role} (403)", get(url, role).status_code == 403)

    # ------------------------------------------------------------ the day in memory and not: which fields differ
    D["mem"]["on"] = False
    READS["n"] = 0
    j_out = get(url).get_json() or {}
    ok(f"day not in memory: reads {READS['n']}, the same {len(DAYS)} (the 0.56 s path read 32: days() 4 times)",
       READS["n"] == len(DAYS), READS["n"])
    D["mem"]["on"] = True
    top_in = {k: v for k, v in j_in.items() if k != "rows"}
    top_out = {k: v for k, v in j_out.items() if k != "rows"}
    ok("in memory or not: every field but the rows is the same (pattern, code, day, days kept, totals, networks, cut, acode)",
       top_in == top_out, {k for k in set(top_in) | set(top_out) if top_in.get(k) != top_out.get(k)})
    by_in = {x["ip"]: x for x in j_in.get("rows") or []}
    by_out = {x["ip"]: x for x in j_out.get("rows") or []}
    ok("in memory or not: the same hosts (the exact-set hosts, lgolink3c)", set(by_in) == set(by_out) == set(exact))
    same = ("issues", "own", "asn", "network", "label")
    ok("in memory or not: per host the same issues, own issues, network and label",
       all(by_in[ip].get(k) == by_out[ip].get(k) for ip in exact for k in same))
    differ = {k for ip in exact for k in set(by_in[ip]) | set(by_out[ip]) if by_in[ip].get(k) != by_out[ip].get(k)}
    ok("in memory or not: the only per-host differences are events, city, first, last and in_memory",
       differ <= {"events", "city", "first", "last", "in_memory"}, differ)
    ok("not in memory: every host 0 events, no city, no first or last seen, in_memory false",
       all(x["events"] == 0 and x["city"] == "" and x["first"] is None and x["last"] is None and x["in_memory"] is False
           for x in by_out.values()))
    ok("in memory: the hosts with events have them, the others read as not in memory",
       all((by_in[ip]["events"] > 0 and by_in[ip]["in_memory"]) if ip not in no_events else
           (by_in[ip]["events"] == 0 and not by_in[ip]["in_memory"]) for ip in exact))
    asn_of = latest["asn_of"]
    ok("row order: not in memory by network then address (no events to sort by)",
       [x["ip"] for x in j_out["rows"]] == sorted(exact, key=lambda x: (str(asn_of.get(x)), x)))
    ok("row order: in memory busiest first", [x["ip"] for x in j_in["rows"]]
       == sorted(exact, key=lambda x: (-by_in[x]["events"], str(asn_of.get(x)), x)))

    # ------------------------------------------------------------ the label through host_table.rows (other callers)
    probe = [shared_ip] + hosts[:6] + [addr(505), "192.0.2.1"]

    def labels_now():
        with app.test_request_context("/", headers={"X-Role": "analyst"}):
            _who()
            ev = [{"src_ip": ip, "src_city": "", "src_asn": "64512", "src_ref": "x", "infection": "a", "_t": 1} for ip in probe]
            return {x["ip"]: x.get("label") for x in host_table.rows(ev)}

    def oracle():
        """What the code before the fix gives: the latest kept day (days()[-1]), read afresh."""
        ds = api["days"]()
        last = ds[-1] if ds else {}
        sh = {s["ip"] for s in last.get("shared") or []}
        po = set(last.get("possibly_shared") or [])
        return {ip: "Abnormal issue count" if ip in sh else "Raised issue count" if ip in po else None for ip in probe}

    def step(name, want=None, max_reads=1):
        READS["n"] = 0
        got = labels_now()
        n1 = READS["n"]
        READS["n"] = 0
        again = labels_now()
        n2 = READS["n"]
        ok(f"label {name}: as days()[-1] gives it", got == oracle() and (want is None or all(got[k] == v for k, v in want.items())),
           (got, want))
        ok(f"label {name}: at most {max_reads} day-file read(s) for {len(probe)} rows (read {n1}), none when nothing changed (read {n2})",
           n1 <= max_reads and n2 == 0 and again == got, (n1, n2))

    def bump(path, secs):
        st = os.stat(path)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + secs * 1_000_000_000))

    step("on 8 days", {shared_ip: "Abnormal issue count", hosts[0]: "Raised issue count", hosts[1]: None}, max_reads=len(DAYS))
    # many rows, one lookup each: 320 hosts through the shared function read no day file once the entry is current
    READS["n"] = 0
    with app.test_request_context("/", headers={"X-Role": "analyst"}):
        _who()
        many = host_table.rows([{"src_ip": ip, "src_city": "", "src_asn": "64512", "src_ref": "x", "infection": "a", "_t": 1}
                                for ip in hosts])
    ok(f"label: {len(hosts)} rows through host_table.rows read no day file (read {READS['n']}), one label",
       READS["n"] == 0 and [x["ip"] for x in many if x.get("label")] == [hosts[0]], READS["n"])
    # a newer day file appears: new shared and possibly shared addresses
    new_day = dict(latest, day="2026-12-09", shared=[{"ip": addr(505), "asn": NETS[0]}], possibly_shared=[hosts[1]])
    dump(os.path.join(days_dir, "2026-12-09.json"), new_day)
    step("after a newer day file", {addr(505): "Abnormal issue count", shared_ip: None, hosts[0]: None, hosts[1]: "Raised issue count"})
    # a partial newer day: days() skips it, so the labels stay those of 2026-12-09
    dump(os.path.join(days_dir, "2026-12-10.json"), dict(new_day, day="2026-12-10", partial=True, possibly_shared=[hosts[2]]))
    step("after a partial newer day (not kept)", {hosts[1]: "Raised issue count", hosts[2]: None}, max_reads=2)
    # the latest kept day rewritten in place (its modification time moved on, whatever its size)
    p9 = os.path.join(days_dir, "2026-12-09.json")
    dump(p9, dict(new_day, possibly_shared=[hosts[3]]))
    bump(p9, 5)
    step("after the latest kept day is rewritten", {hosts[3]: "Raised issue count", hosts[1]: None}, max_reads=2)
    # an older day rewritten: the key moves, the labels stay those of the latest kept day
    p1 = os.path.join(days_dir, f"{DAYS[0]}.json")
    with open(p1, encoding="utf-8") as f:
        d1 = json.load(f)
    dump(p1, dict(d1, possibly_shared=[hosts[4]]))
    bump(p1, 7)
    step("after an older day is rewritten", {hosts[3]: "Raised issue count", hosts[4]: None}, max_reads=2)
    # no day files at all: no label, never raises
    for f in os.listdir(days_dir):
        os.remove(os.path.join(days_dir, f))
    step("with no day file", {shared_ip: None, hosts[3]: None}, max_reads=0)
    for role in ("researcher", "nobody"):
        with app.test_request_context("/", headers={"X-Role": role}):
            _who()
            ok(f"label: none for {role}", host_table.LABEL_OF(shared_ip) is None)
    with app.app_context():
        ok("label: none outside a request (never raises)", host_table.LABEL_OF(shared_ip) is None)


if __name__ == "__main__":
    main()
