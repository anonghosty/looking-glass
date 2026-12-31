# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""LG Activity: attack patterns, behaviour that several hosts share or one host repeats (the user, 2026-12-29). Seven kinds, each by
one rule that stands on the page. A pattern names no tool and no actor: hosts alike are no proof of one hand behind them.

Pure: no file, no clock, no route. The entries are activity.py's rows (e key kind asked client hour) in the order of time, its texts
plain and cut already. The work is a few passes over them, whatever a stranger wrote into the log. What a page gets of it has its
most everywhere, and says how many more there are.

    found(rows, net_of) -> [Found], the widest first      told(found, all, start, end, usual) -> for the page      table(found) -> for the CSV"""
import collections
import hashlib

import followup_signs
import signin_watch

SHOWN = 12                                   # patterns on the page; the CSV has all
IPS, PRINTED, MARKS = 50, 8, 160             # addresses named in one, hosts drawn, marks of one host
SIGNATURE = 40                               # characters of a client signature
STEPS, SAME_STEPS = 8, 4                     # resources of an order that are named; so many alike make it one
PARTS = 24                                   # parts of a trend
REGULAR = 0.5                                # how much even gaps may vary, as followup_signs.signs
SEQ_HOSTS, AUTH_HOSTS, TLS_TIMES, PACE_TIMES, LOW_TIMES, RATE_TIMES, SIG_NETS = 2, 3, 10, 10, 6, 5, 3
SLOW = 1200                                  # seconds between two events of a host that keeps below every limit
WIDE = 6                                     # a host more counts as much as so many events
KINDS = {      # name, rule, ATT&CK technique
    "seq": ("Identical resource sequence", "Two or more hosts asked for the same resources in the same order.", "T1595.003"),
    "auth": ("Distributed authentication attempts", "Three or more hosts with failed sign-ins and the same client signature.", "T1110.001"),
    "tls": ("Repeated TLS failure", "One network, the same failure reason, ten times or more.", "T1595.001"),
    "pace": ("Regular interval", "One host at an even pace, ten connections or more.", "T1595.002"),
    "low": ("Low-rate probing", "One host that waits 20 minutes or more between probes.", "T1595.002"),
    "rate": ("Request burst", "Hosts that went over the request limit.", "T1595.002"),
    "sig": ("Shared client signature", "The same client signature from three or more networks.", "T1595.002")}
TECHNIQUES = {"T1595.001": "Active Scanning: Scanning IP Blocks", "T1595.002": "Active Scanning: Vulnerability Scanning",
              "T1595.003": "Active Scanning: Wordlist Scanning", "T1190": "Exploit Public-Facing Application", "T1110": "Brute Force",
              "T1110.001": "Brute Force: Password Guessing", "T1110.003": "Brute Force: Password Spraying", "T1078": "Valid Accounts"}
COLUMNS = ["Pattern", "Rule", "Detail", "Hosts", "Networks", "Events", "First (UTC)", "Last (UTC)", "ATT&CK"]
SIGN_IN, WRONG_PASSWORD = "/login", 401      # what a failed sign-in is in the web server's log

Found = collections.namedtuple("Found", "id kind detail rows hosts nets steps")      # hosts: [(key, its rows)], the busiest first


def failed_signin(r):
    return r.e.method == "POST" and r.e.path == SIGN_IN and r.e.status == WRONG_PASSWORD


def kind_of(r):
    """The kind of an entry in a pattern: activity.py's, and a failed sign-in by its own name."""
    return "signin" if failed_signin(r) else r.kind


def grouped(rows, of):
    out = collections.defaultdict(list)
    for r in rows:
        out[of(r)].append(r)
    return out


def duration(s):
    return f"{round(s)} seconds" if s < 90 else signin_watch._span(0, s)


def order(rows):
    """The first STEPS different resources of a host, as it asked for them."""
    out = []
    for r in rows:
        if r.kind in ("file", "limited") and r.asked not in out:
            out.append(r.asked)
            if len(out) == STEPS:
                break
    return out


def _made(kind, key, rows, detail, net_of, steps=()):
    hosts = sorted(grouped(rows, lambda r: r.key).items(), key=lambda x: (-len(x[1]), x[0]))
    ident = hashlib.sha256("\n".join((kind, *key)).encode("ascii", "backslashreplace")).hexdigest()[:12]
    return Found(f"{kind}-{ident}", kind, detail, rows, hosts, len({net_of(k) for k, _rs in hosts}), list(steps))


def _alike(hosts, net_of):
    """The same resources in the same order."""
    same = collections.defaultdict(list)
    for k, rs in hosts.items():
        steps = order(rs)
        if len(steps) >= SAME_STEPS:
            same[tuple(steps[:SAME_STEPS])].append((k, steps))
    for key, xs in same.items():
        if len(xs) >= SEQ_HOSTS:
            rows = sorted((r for k, _s in xs for r in hosts[k] if r.kind in ("file", "limited")), key=lambda r: r.e.t)
            steps = min(xs, key=lambda x: (-len(x[1]), x[0]))[1]
            yield _made("seq", key, rows, " > ".join(steps), net_of, steps)


def _paced(hosts, net_of):
    """One host at an even pace, or slower than any limit."""
    for k, rs in hosts.items():
        if len(rs) < LOW_TIMES:
            continue
        gap, varies = followup_signs.rhythm([r.e.t for r in rs])
        if gap is None:
            continue
        if varies < REGULAR and len(rs) >= PACE_TIMES:
            yield _made("pace", (k,), rs, f"about every {duration(gap)}", net_of)
        elif gap >= SLOW and any(r.kind == "file" for r in rs):
            yield _made("low", (k,), rs, f"about every {duration(gap)}", net_of)


def _shared(bad, net_of, unknown):
    """The same signature, reason or answer."""
    for sig, rs in grouped((r for r in bad if r.client and failed_signin(r)), lambda r: r.client).items():
        if len({r.key for r in rs}) >= AUTH_HOSTS:
            yield _made("auth", (sig,), rs, f"client signature: {_cut(sig)}", net_of)
    for (net, why), rs in grouped((r for r in bad if r.kind == "tls"), lambda r: (net_of(r.key), r.asked)).items():
        if len(rs) >= TLS_TIMES and net != unknown:                 # hosts of no known network are not one network
            yield _made("tls", (net, why), rs, why, net_of)
    over = [r for r in bad if r.kind == "limited"]
    if len(over) >= RATE_TIMES:
        yield _made("rate", ("all",), over, f"{len(over)} answered with 429", net_of)
    for sig, rs in grouped((r for r in bad if r.client), lambda r: r.client).items():
        if len({net_of(r.key) for r in rs} - {unknown}) >= SIG_NETS:
            yield _made("sig", (sig,), rs, f"client signature: {_cut(sig)}", net_of)


def _cut(text):
    return text if len(text) <= SIGNATURE else text[:SIGNATURE] + "…"


def found(rows, net_of, unknown="Unknown"):
    """Every pattern in these rows. net_of(key): the network's name."""
    bad = [r for r in rows if r.kind in ("file", "tls", "limited") or failed_signin(r)]
    hosts = grouped(bad, lambda r: r.key)
    out = [*_alike(hosts, net_of), *_paced(hosts, net_of), *_shared(bad, net_of, unknown)]
    return sorted(out, key=lambda p: (-(len(p.hosts) * WIDE + len(p.rows)), p.id))


def trend(ts, start, end, parts=PARTS):
    """How many of these moments fall into each equal part of the time."""
    out, width = [0] * parts, max(1e-9, (end - start) / parts)
    for t in ts:
        out[min(parts - 1, max(0, int((t - start) // width)))] += 1
    return out


def _marks(p, rs):
    """One host's marks from its first event on; of an order, each step where it came first."""
    first = rs[0].e.t
    if p.kind != "seq":
        return [[round(r.e.t - first, 1), kind_of(r), None] for r in rs[:MARKS]]
    at = {}
    for r in rs:
        at.setdefault(r.asked, r)
    return [[round(at[s].e.t - first, 1), at[s].kind, i] for i, s in enumerate(p.steps) if s in at]


def told(p, start, end, usual=None):
    """One pattern for the page. usual: its events in the usual period of the same length."""
    name, rule, technique = KINDS[p.kind]
    return {"id": p.id, "kind": p.kind, "name": name, "rule": rule, "detail": p.detail, "technique": technique, "technique_name": TECHNIQUES[technique],
            "hosts": len(p.hosts), "networks": p.nets, "events": len(p.rows), "usual": usual, "first": p.rows[0].e.t, "last": p.rows[-1].e.t,
            "kinds": dict(collections.Counter(map(kind_of, p.rows))), "trend": trend((r.e.t for r in p.rows), start, end), "steps": p.steps,
            "ips": [k for k, _rs in p.hosts[:IPS]], "ips_more": max(0, len(p.hosts) - IPS),
            "print": [{"ip": k, "n": len(rs), "marks": _marks(p, rs)} for k, rs in p.hosts[:PRINTED]]}


def table(patterns, when):
    """The rows of the CSV, all of them. when(t): a time in words."""
    for p in patterns:
        name, rule, technique = KINDS[p.kind]
        yield [name, rule, p.detail, len(p.hosts), p.nets, len(p.rows), when(p.rows[0].e.t), when(p.rows[-1].e.t), technique]
