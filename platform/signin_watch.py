# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sign-ins worth a look (Audit portal, Authentication tab, "Suspicious"), judged each time the log is read and from the
audit log alone: nothing is stored, no entry is added or changed, nobody is locked out.

judge(records, now) -> findings [{"rows": [positions in records], "level": "first"|"look", "reasons": [fixed words]}]:
* unfinished: the password was accepted and no finish is recorded. Someone may know the password, or the person gave up:
  the log cannot tell which, and the words say only what it holds. An account's repeats are one finding with a count.
* tried: many wrong or locked tries under a real account's name. Anyone can write those rows, so the words are about
  whoever tried, with the address, never about the account's owner, and they never reach the first level.

What auth.py writes for it: the step the server opened next (STEPS, on the password_ok entry; never told from the
detail text, which only says whether the page's script sent the form) and a flow id, random, made by the server when the
password is accepted, kept in its own step and in the expired-password step, never sent to the browser or read from it.
An entry without a step (from before this) is not judged.

A start is settled when its own flow finished or was refused, or when the same account signed in soon after from the same
address (a retry, a second tab), or from the same browser if the start's own address is one the account finished a sign-in
from before (Wi-Fi to mobile). Current browsers send the same text on many computers, so that text alone never settles a
start from a new address: a leaked password tried by someone else, then the owner signing in as usual, stays listed. Wrong
answers or a lock at the second step do not settle it either: whoever gave them had the password.
The address (IPv6 by its /64, addr_key), the browser text and the server's clock are all the log holds: no network number,
no country. A restart is known only when it was asked for on the Configuration page or came with an update.

Settings (.env): AUDIT_STALL_MINUTES, AUDIT_STALL_REPEAT, AUDIT_STALL_ACCOUNTS, AUDIT_STALL_WINDOW_MIN,
AUDIT_TRIED_COUNT, AUDIT_FAMILIAR_DAYS (config()). None of the defaults is measured: they are starting points.
"""
import bisect
import collections
import functools
import ipaddress
import os

STEP_SECONDS = 600    # how long a sign-in step stays open (auth.py uses this too: the waiting time is never shorter)
MARGIN = 60           # seconds on top: a finish at the very end is written a moment later
AGAIN = 60            # seconds: the page's script sends the form again when the next step needs a page of its own
START = "password_ok"
# the step auth.py opened after the password, in words. "none": no second step, signed in at once (never judged)
STEPS = {"passkey": "Password accepted, passkey step not finished: no finish recorded",
         "code": "Password accepted, authenticator code step not finished: no finish recorded",
         "setup": "Password accepted, authenticator set-up not finished: no finish recorded",
         "again": "Password accepted, and nothing was sent after it",
         "none": ""}
# the second step was passed: signed in, the authenticator set up, or on to the page that replaces an expired password
FINISHED = ("login", "mfa_enrolled", "password_expired")
REFUSED = "login_refused"                                  # the same flow closed by the server: its own entry says so
TRIED = ("login_failed", "login_locked")
UPDATED = ("update_done", "update_rolled_back")
SHOWN = 3                                                  # addresses named in one sentence


def _setting(name, default, least, most):
    try:
        v = int(float(os.environ.get(name, "") or default))
    except (ValueError, OverflowError):
        v = default
    return max(least, min(most, v))


def config():
    """The thresholds, read at every judgement. The waiting time is never under the step's own life and a margin."""
    least = -(-(STEP_SECONDS + MARGIN) // 60)
    return {"wait": _setting("AUDIT_STALL_MINUTES", 15, least, 1440) * 60,
            "repeat": _setting("AUDIT_STALL_REPEAT", 3, 2, 1000),
            "accounts": _setting("AUDIT_STALL_ACCOUNTS", 3, 2, 10000),
            "window": _setting("AUDIT_STALL_WINDOW_MIN", 60, 1, 1440) * 60,
            "tried": _setting("AUDIT_TRIED_COUNT", 10, 2, 100000),
            "familiar": _setting("AUDIT_FAMILIAR_DAYS", 90, 1, 3650) * 86400}


def addr_key(ip):
    """The address a sign-in is counted and compared by (auth.py uses it too): an IPv4 address as it is, an IPv4-mapped
    IPv6 address as its IPv4 address, any other IPv6 address as the first address of its /64 (one network hands out a whole
    /64 to one connection); this computer's own ::1 stays ::1. Anything that is no address is returned as it is."""
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return ip
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        if a.is_loopback:
            return str(a)
        return str(ipaddress.ip_network(f"{a}/64", strict=False).network_address)
    return str(a)


_net = functools.lru_cache(maxsize=8192)(addr_key)         # the log holds the same addresses over and over


def _t(r):
    try:
        return float(r.get("t") or 0)
    except (TypeError, ValueError):
        return 0.0


def browser(ua):
    """The browser and system in words, as the page shows them (static/js/audit.js shortUA): an update of the same browser
    is not a new one."""
    ua = str(ua or "")
    b = next((n for k, n in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Chrome/", "Chrome"), ("Firefox/", "Firefox"),
                             ("Safari/", "Safari")) if k in ua), ua[:40])
    s = next((n for k, n in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"), ("iPad", "iOS"),
                             ("Mac OS", "macOS"), ("Linux", "Linux")) if k in ua), "")
    return (b, s)


def _span(a, b):
    m = max(1, round((b - a) / 60))
    for size, unit in ((1440, "days"), (60, "hours")):
        if m >= 2 * size:
            return f"{round(m / size)} {unit}"
    return f"{m} minute{'s' if m != 1 else ''}"


def _addresses(ips):
    ips = sorted(ips)
    more = len(ips) - SHOWN
    return ", ".join(ips[:SHOWN]) + (f" and {more} more" if more > 0 else "")


def _runs(items, gap):
    """Sorted items (time first) in runs: a new run after a quiet time longer than gap."""
    run = []
    for x in items:
        if run and x[0] - run[-1][0] > gap:
            yield run
            run = []
        run.append(x)
    if run:
        yield run


def _read(records):
    """One pass: per account its starts, finishes and tries; per flow how it went; the holes in the log."""
    starts, done, tried = (collections.defaultdict(list) for _ in range(3))
    ended, refused, locked, wrong, holes, before = set(), set(), set(), collections.Counter(), [], None
    for i, r in enumerate(records):
        e, user, t = r.get("event"), str(r.get("user") or ""), _t(r)
        if e == "audit_write_failed":                      # nothing was written between the entry before it and this one
            holes.append((before if before is not None else t, t, "The log has a gap at that time, so a finish may be missing"))
        elif e == "service_restarted":                     # open steps live in memory
            holes.append((t, t, "The service was restarted at that time, which ends every open sign-in"))
        elif e in UPDATED:
            holes.append((t, t, "An update restarted the service at that time, which ends every open sign-in"))
        before = t
        if not user:
            continue
        flow, ip, ua = str(r.get("flow") or ""), str(r.get("ip") or ""), str(r.get("ua") or "")
        if e == START:
            if r.get("step") in STEPS:
                starts[user].append((t, i, r["step"], flow, ip, ua))
        elif e in FINISHED:
            if e == "login":
                done[user].append((t, ip, ua))
            if flow:
                ended.add((user, flow))
        elif flow:                                         # inside a sign-in: that sign-in's own, not a try from outside
            if e == REFUSED:
                refused.add((user, flow))
            elif e == "login_failed":
                wrong[(user, flow)] += 1
            elif e == "login_locked":
                locked.add((user, flow))
        elif e in TRIED:
            tried[user].append((t, i, ip))
    return starts, done, tried, ended, refused, locked, wrong, holes


def _open(user, starts, done, ended, refused, cfg, now):
    """One account's starts that nothing settled, oldest first. Walked from the newest back, so a retry that ended in a
    sign-in settles the tries before it, without comparing every pair. Only a finish makes an address familiar or a
    browser count: an unsettled start never settles another one."""
    line = [(t, 1, (ip, ua)) for t, ip, ua in done] + [(s[0], 0, s) for s in starts]
    line.sort(key=lambda x: (x[0], x[1]), reverse=True)
    by_ip, by_ua, sent, out, never = {}, {}, {}, [], float("inf")
    homes = collections.defaultdict(list)                  # address -> when the account finished a sign-in from it
    for t, ip, _ua in sorted(done):
        homes[_net(ip)].append(t)

    def familiar(net, t):
        ts = homes.get(net, ())
        k = bisect.bisect_left(ts, t)
        return k > 0 and t - ts[k - 1] <= cfg["familiar"]

    for t, login, x in line:
        if login:
            by_ip[_net(x[0])] = by_ua[x[1]] = t
            continue
        _t0, _i, step, flow, ip, ua = x
        if step == "again" and sent.get((ip, ua), never) - t <= AGAIN:
            continue                                       # the same sign-in, sent again by the page: that entry is judged
        sent[(ip, ua)] = t
        if step == "none" or (flow and (user, flow) in refused):   # nothing was left open; its own entries say how it ended
            continue
        net, own = _net(ip), bool(flow) and (user, flow) in ended
        if own:
            by_ua[ua] = t
        if (own or (net and by_ip.get(net, never) - t <= cfg["wait"])
                or (ua and by_ua.get(ua, never) - t <= cfg["wait"] and familiar(net, t))):
            by_ip[net] = t
        elif now - t >= cfg["wait"]:                       # younger (or dated ahead of the clock): not judged yet
            out.append(x)
    return out[::-1]


def judge(records, now):
    """records: audit entries, oldest first (any iterable, read once)."""
    cfg = config()
    starts, done, tried, ended, refused, locked, wrong, holes = _read(records)
    left = {u: _open(u, s, done.get(u, ()), ended, refused, cfg, now) for u, s in starts.items()}
    # per address, the accounts with an unfinished sign-in from it
    at = collections.defaultdict(list)
    for u, xs in left.items():
        for x in xs:
            if x[4]:
                at[_net(x[4])].append((x[0], u))
    wide = {}                                              # (address, account) -> most accounts from it in one run
    for ip, xs in at.items():
        for run in _runs(sorted(xs), cfg["window"]):
            who = {u for _t0, u in run}
            for u in who:
                wide[(ip, u)] = max(wide.get((ip, u), 0), len(who))
    out = []
    for u, xs in left.items():
        logins = sorted(done.get(u, ()))
        for run in _runs(xs, cfg["window"]):
            out.append(_unfinished(u, run, logins, locked, wrong, wide, holes, cfg))
    for u, xs in tried.items():
        logins = sorted(done.get(u, ()))
        for run in _runs(sorted(xs), cfg["window"]):
            if len(run) >= cfg["tried"]:
                out.append(_tried(run, logins, cfg))
    return out


def _unfinished(user, run, logins, locked, wrong, wide, holes, cfg):
    first, last = run[0][0], run[-1][0]
    n, ips = len(run), {x[4] for x in run if x[4]}
    nets = {_net(ip) for ip in ips}
    reasons, first_level = [], False
    for step in dict.fromkeys(x[2] for x in run):
        reasons.append(STEPS[step])
    if n > 1:
        reasons.append(f"{n} times within {_span(first, last)}")
        first_level = n >= cfg["repeat"]
    miss = sum(wrong.get((user, x[3]), 0) for x in run if x[3])
    if miss:
        reasons.append(f"The second step was answered wrongly {miss} time{'s' if miss != 1 else ''}")
    if any((user, x[3]) in locked for x in run if x[3]):
        reasons.append("The authenticator code step was locked after too many wrong codes")
    known = logins[bisect.bisect_left(logins, (first - cfg["familiar"],)):bisect.bisect_left(logins, (first,))]
    days = cfg["familiar"] // 86400
    if not known:
        reasons.append(f"No finished sign-in of this account in the {days} days before to compare with")
    else:
        kip, kua = {_net(x[1]) for x in known}, {browser(x[2]) for x in known}
        new = {(bool(x[4]) and _net(x[4]) not in kip, browser(x[5]) not in kua) for x in run}
        if any(a for a, _b in new):
            reasons.append(("New address" if len(nets) == 1 else "At least one address is new")
                           + f": none of this account's sign-ins in the {days} days before came from it")
        if any(b for _a, b in new):
            reasons.append(f"New browser or system: not in this account's sign-ins in the {days} days before")
        first_level = first_level or (True, True) in new
    k = bisect.bisect_right(logins, (last, "\uffff"))
    after = logins[k] if k < len(logins) and logins[k][0] - last <= 86400 else None
    if after and _net(after[1]) not in nets and after[2] not in {x[5] for x in run}:
        reasons.append("The same account signed in later from another address and browser")
        # phone in the evening, desk in the morning is daily life: with a history, only a start new in both is the first
        # level (set above)
        first_level = first_level or not known
    people = max((wide.get((net, user), 0) for net in nets), default=0)
    if people >= cfg["accounts"]:
        reasons.append(f"Unfinished sign-ins of {people} accounts from the same address")
        first_level = True
    if ips:
        reasons.append(f"From {_addresses(ips)}")
    gaps = list(dict.fromkeys(w for a, b, w in holes if any(a <= x[0] + cfg["wait"] and b >= x[0] for x in run)))
    reasons.extend(gaps)
    # every missing finish has a plain explanation: never the first level. One update in a long run explains only its own
    if all(any(a <= x[0] + cfg["wait"] and b >= x[0] for a, b, _w in holes) for x in run):
        first_level = False
    return {"rows": [x[1] for x in run], "level": "first" if first_level else "look", "reasons": reasons}


def _tried(run, logins, cfg):
    ips = {x[2] for x in run if x[2]}
    nets = {_net(ip) for ip in ips}
    reasons = [f"Someone tried this account {len(run)} times within {_span(run[0][0], run[-1][0])} (wrong password or code, or locked out)"
               + (f", from {_addresses(ips)}" if ips else "")]
    a, b = bisect.bisect_left(logins, (run[0][0],)), bisect.bisect_right(logins, (run[-1][0] + cfg["wait"],))
    if any(_net(x[1]) in nets for x in logins[a:b]):
        reasons.append("A sign-in to this account from one of these addresses followed")
    return {"rows": [x[1] for x in run], "level": "look", "reasons": reasons}
