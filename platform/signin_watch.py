# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Sign-ins worth a look (Audit portal, Authentication tab, "Suspicious"), judged each time the log is read and from the
audit log alone: nothing is stored, no entry is added or changed, nobody is locked out. BELL: the first level, for the
administrators' bell, worked out in a thread of its own.

judge(records, now, own) -> findings [{"rows": [positions in records], "level": "first"|"look", "reasons": [fixed words]}]:
* unfinished: the password was accepted and no finish is recorded. Someone may know the password, or the person gave up:
  the log cannot tell which, and the words say only what it holds. An account's repeats are one finding with a count.
* tried: many wrong or locked tries under a real account's name. Anyone can write those rows, so the words are about
  whoever tried, with the address, never about the account's owner, and they never reach the first level.
* unknown: sign-ins and password resets with names that do not exist, by address; several addresses of one IPv4 /24 are
  one finding, never wider. The names are not in the log (auth.py: one is often a password typed in the wrong box), so
  only the number and the addresses are said. Never the first level either.
* decoy: a try at a name kept as a decoy (decoy_names.py), always the first level. The entry says that it was one, never
  which, and the words don't either. The bell has one message a day for them all.
One visitor is one finding: unknown names tried from an address that also tried an account often enough for its own line
(tried) are told on that line; otherwise its few tries on accounts are told with the unknown names.
own(record): the self-tests' entries (auth.Audit.is_selftest) are kept in findings of their own, so they never add to or
hide a visitor's.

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
AUDIT_TRIED_COUNT, AUDIT_UNKNOWN_COUNT, AUDIT_FAMILIAR_DAYS (config()). None of the defaults is measured: they are starting points.
"""
import bisect
import collections
import functools
import ipaddress
import os
import re
import time

import audit_verifier
import decoy_names
import stored_text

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
UNKNOWN = (*TRIED, "reset_requested", "reset_failed")      # without an account on the entry: the name does not exist
UPDATED = ("update_done", "update_rolled_back")
NOT_BACK = "could NOT be put back"                         # update_failed after the restart (deploy/update_run.py, back())
SHOWN = 3                                                  # addresses named in one sentence


# what a program that does not hide calls itself: how its browser text begins -> the name shown. Never the text itself
CLAIMS = (("python-requests/", "Python requests"), ("Python-urllib/", "Python urllib"), ("python-httpx/", "Python httpx"),
          ("Python/", "Python aiohttp"), ("curl/", "curl"), ("Wget/", "Wget"), ("Go-http-client/", "Go"), ("okhttp/", "OkHttp"),
          ("Java/", "Java"), ("libwww-perl/", "Perl"), ("Ruby", "Ruby"), ("axios/", "axios"), ("node", "Node.js"),
          ("PostmanRuntime/", "Postman"), ("sqlmap/", "sqlmap"))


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
            "unknown": _setting("AUDIT_UNKNOWN_COUNT", 3, 2, 100000),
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


@functools.lru_cache(maxsize=8192)
def _network(ip):
    """What tries with unknown names are grouped by: an IPv4 address's /24 (never wider), an IPv6 address's /64 (_net);
    "" for a text that is no address: such entries have nothing in common."""
    try:
        a = ipaddress.ip_address(_net(ip))
    except ValueError:
        return ""
    return str(a) if a.version == 6 else str(ipaddress.ip_network(f"{a}/24", strict=False))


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


@functools.lru_cache(maxsize=1024)
def claim(ua):
    """The tool a try says it is, one of CLAIMS, or "": a program that says it is a browser gets no word."""
    return next((name for start, name in CLAIMS if ua.startswith(start)), "")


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


def _times(n):
    return f"{n} time{'s' if n != 1 else ''}"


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


def _read(records, own):
    """One pass: per account its starts, finishes and tries; per flow how it went; the holes in the log; per network the
    tries with names that do not exist. A try: (time, position, address, whether own() says it is a self-test's)."""
    starts, done, tried, unknown, decoys = (collections.defaultdict(list) for _ in range(5))
    ended, refused, locked, wrong, holes, before = set(), set(), set(), collections.Counter(), [], None
    claims = {}                                            # position -> the tool that entry's browser text names
    shut = set()                                           # positions of the tries a lock refused
    for i, r in enumerate(records):
        e, user, t = r.get("event"), str(r.get("user") or ""), _t(r)
        if e == "audit_write_failed":                      # nothing was written between the entry before it and this one
            holes.append((before if before is not None else t, t, "The log has a gap at that time, so a finish may be missing"))
        elif e == "service_restarted":                     # open steps live in memory
            holes.append((t, t, "The service was restarted at that time, which ends every open sign-in"))
        elif e in UPDATED or (e == "update_failed" and NOT_BACK in str(r.get("detail") or "")):
            holes.append((t, t, "An update restarted the service at that time, which ends every open sign-in"))
        before = t
        said = claim(str(r.get("ua") or "")[:40])
        if said:
            claims[i] = said
        if e == "login_locked":
            shut.add(i)
        if not user:
            ip = str(r.get("ip") or "")
            network = _network(ip) if e in UNKNOWN else ""
            if r.get("decoy") is True:
                decoys[(_network(ip), bool(own(r)))].append((t, i, ip))
                continue
            if network:
                test = bool(own(r))
                unknown[(network, test)].append((t, i, ip, test))
            continue
        flow, ip, ua = str(r.get("flow") or ""), str(r.get("ip") or ""), str(r.get("ua") or "")
        if e == START:
            if r.get("step") in STEPS:
                starts[user].append((t, i, r["step"], flow, ip, ua, bool(own(r))))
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
            tried[user].append((t, i, ip, bool(own(r))))
    return starts, done, tried, unknown, decoys, ended, refused, locked, wrong, holes, claims, shut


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
        _t0, _i, step, flow, ip, ua, _test = x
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


def judge(records, now, own=lambda _r: False):
    """records: audit entries, oldest first (any iterable, read once)."""
    cfg = config()
    starts, done, tried, unknown, decoys, ended, refused, locked, wrong, holes, claims, shut = _read(records, own)
    left = {u: _open(u, s, done.get(u, ()), ended, refused, cfg, now) for u, s in starts.items()}
    # per address, the accounts with an unfinished sign-in from it, the self-tests' counted apart
    at = collections.defaultdict(list)
    for u, xs in left.items():
        for x in xs:
            if x[4]:
                at[(_net(x[4]), x[6])].append((x[0], u))
    wide = {}                                              # (address, account) -> most accounts from it in one run
    for (ip, _test), xs in at.items():
        for run in _runs(sorted(xs), cfg["window"]):
            who = {u for _t0, u in run}
            for u in who:
                wide[(ip, u)] = max(wide.get((ip, u), 0), len(who))
    out = []
    for u, xs in left.items():
        logins = sorted(done.get(u, ()))
        for run in _runs(xs, cfg["window"]):
            out.append(_unfinished(u, run, logins, locked, wrong, wide, holes, cfg))
    out += _outside(tried, unknown, done, cfg)
    out += [_decoyed(run) for xs in decoys.values() for run in _runs(sorted(xs), cfg["window"])]
    for f in out:                                          # last, and words only: the level stands
        held = sum(i in shut for i in f["rows"])
        if held:
            f["reasons"].append(f"A lock refused {held} of the {len(f['rows'])} tries without a look at the password or code")
        said = sorted({claims[i] for i in f["rows"] if i in claims})
        if said:
            f["reasons"].append(f"Tried with a program that calls itself {', '.join(said)}; anyone can write that")
    return out


def _outside(tried, unknown, done, cfg):
    """The tries from outside, on accounts and with names that do not exist: each try is told in one finding at most."""
    lines, out = [], []                                    # lines: [an account's run, its sign-ins, unknown-name tries joined]
    near = collections.defaultdict(list)                   # (address, self-test) -> tries on accounts, with their line or -1
    for u, xs in tried.items():
        logins = sorted(done.get(u, ()))
        for run in _runs(sorted(xs), cfg["window"]):
            line = -1
            if len(run) >= cfg["tried"]:
                line = len(lines)
                lines.append((run, logins, []))
            for t, i, ip, test in run:
                near[(_net(ip), test)].append((t, i, line))
    for xs in near.values():
        xs.sort()
    told = set()
    for (_where, test), xs in unknown.items():
        for run in _runs(sorted(xs), cfg["window"]):
            if len(run) < cfg["unknown"]:
                continue
            a, b = (run[0][0] - cfg["window"],), (run[-1][0] + cfg["window"], float("inf"))
            also = []                                      # tries on accounts, from these addresses, in the same run
            for net in {_net(x[2]) for x in run}:
                ts = near.get((net, test), ())
                also += ts[bisect.bisect_left(ts, a):bisect.bisect_right(ts, b)]
            line = min((x[2] for x in also if x[2] >= 0), default=-1)
            if line >= 0:
                lines[line][2].extend(run)
                continue
            also = [x for x in also if x[1] not in told]   # two runs of one address may both be near a try
            told.update(x[1] for x in also)
            out.append(_unknown(run, also, cfg))
    return [_tried(run, logins, more, cfg) for run, logins, more in lines] + out


def _group(attack):
    """Under which of the two headings a finding stands on the Audit portal. By what was done, never by the program it was
    done with; the level, which the bell follows, is another question."""
    return "attack" if attack else "look"


def _unfinished(user, run, logins, locked, wrong, wide, holes, cfg):
    first, last = run[0][0], run[-1][0]
    n, ips = len(run), {x[4] for x in run if x[4]}
    nets = {_net(ip) for ip in ips}
    reasons, first_level, attack = [], False, False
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
        attack = any(x[4] and _net(x[4]) not in kip and x[3] and (wrong.get((user, x[3])) or (user, x[3]) in locked) for x in run)
        if attack:
            reasons.append("The second step failed from an address that is new to this account")
    k = bisect.bisect_right(logins, (last, "\uffff"))
    after = logins[k] if k < len(logins) and logins[k][0] - last <= 86400 else None
    if after and _net(after[1]) not in nets and after[2] not in {x[5] for x in run}:
        reasons.append("The same account signed in later from another address and browser")
        # phone in the evening, desk in the morning is daily life: with a history, only a start new in both is the first
        # level (set above)
        first_level = first_level or not known
    people, many = max((wide.get((net, user), 0) for net in nets), default=0), False
    if people >= cfg["accounts"]:
        reasons.append(f"Unfinished sign-ins of {people} accounts from the same address")
        first_level = many = True
    if ips:
        reasons.append(f"From {_addresses(ips)}")
    gaps = list(dict.fromkeys(w for a, b, w in holes if any(a <= x[0] + cfg["wait"] and b >= x[0] for x in run)))
    reasons.extend(gaps)
    # every missing finish has a plain explanation: never the first level. One update in a long run explains only its own
    if all(any(a <= x[0] + cfg["wait"] and b >= x[0] for a, b, _w in holes) for x in run):
        first_level = many = False
    return {"rows": [x[1] for x in run], "level": "first" if first_level else "look", "group": _group(attack or many), "reasons": reasons}


def _with_unknown_names(run, how="sign-in or password reset"):
    """How often names that do not exist were tried and from where. The names are not in the log."""
    ips = {x[2] for x in run}
    nets = {_net(ip) for ip in ips}
    networks = {_network(ip) for ip in ips}
    if len(nets) > 1 and len(networks) == 1:
        where = f"{len(nets)} addresses of one network ({networks.pop()})"
    else:
        where = _addresses(ips)
    return f"{_times(len(run))} within {_span(run[0][0], run[-1][0])} ({how}), from {where}"


def _where(run):
    """Whose list of names belongs to a finding (tried_names.near): the addresses, the first and the last try."""
    return sorted({_net(x[2]) for x in run}), min(x[0] for x in run), max(x[0] for x in run)


def _unknown(run, also, cfg):
    reasons = [f"Someone tried names that do not exist here {_with_unknown_names(run)}"]
    if also:
        reasons.append(f"Accounts that exist were tried {_times(len(also))} from there in the same period")
    return {"rows": [x[1] for x in sorted([*run, *also])], "level": "look", "group": _group(len(run) >= cfg["tried"]),
            "reasons": reasons, "where": _where(run)}


def _decoyed(run):
    """Tries at a decoy name (decoy_names.py), one network's in one run: nobody has such a name, so one try is enough."""
    return {"rows": [x[1] for x in run], "level": "first", "group": _group(True), "decoy": True,
            "reasons": [f"A decoy name, which belongs to nobody, was tried {_with_unknown_names(run, 'sign-in, password reset or sign-up')}"]}


def _tried(run, logins, more, cfg):
    ips = {x[2] for x in run if x[2]}
    nets = {_net(ip) for ip in ips}
    reasons = [f"Someone tried this account {len(run)} times within {_span(run[0][0], run[-1][0])} (wrong password or code, or locked out)"
               + (f", from {_addresses(ips)}" if ips else "")]
    a, b = bisect.bisect_left(logins, (run[0][0],)), bisect.bisect_right(logins, (run[-1][0] + cfg["wait"],))
    followed = any(_net(x[1]) in nets for x in logins[a:b])
    reasons.append("A sign-in to this account from one of these addresses followed" if followed
                   else "No sign-in to this account from there followed")
    if more:
        reasons.append(f"Names that do not exist were tried too, {_with_unknown_names(sorted(more))}")
    return {"rows": [x[1] for x in sorted([*run, *more])], "level": "look", "group": _group(not followed or len(more) >= cfg["tried"]),
            "reasons": reasons,
            **({"where": _where(more)} if more else {})}


# ------------------------------------------------------------------ the administrators' bell (system_alerts.py)
RECENT = 7 * 86400         # seconds a finding stays in the bell after its last try, as the bell's other account alerts
EVERY = 300                # seconds between two looks at the log
SLACK = 120                # seconds on top of the waiting time: an update's own entry is queued and added a minute later
RETRY = 3600               # seconds between two looks while a file of the log cannot be read, or a line of it is no entry
LATEST = 600               # seconds after a start by which there is an answer, or the bell says there is none
SINGLE = 10                # findings with a message of their own; the rest share one
KEY = "signin-first:"      # how the keys of the findings' items start
# the only entries judge() needs for the first level (json.dumps writes them this way; the line is parsed after)
_NEEDED = re.compile(r'"event": "(?:password_ok|login|mfa_enrolled|password_expired|login_refused|audit_write_failed'
                     r'|service_restarted|update_done|update_rolled_back|update_failed)"'
                     r'|"event": "login_(?:failed|locked)".*"flow": "|"decoy": true')


def _entry(line):
    return stored_text.written_out(audit_verifier.entry(line) or {}, line)


def _looks_whole(line):
    """Whether this line is text and begins and ends as an entry does: cheap, for every line of the log. Of the others
    audit_verifier.entry() has the last word."""
    try:
        return line[:1] == "{" and line[-1:] == "}" and (line.isascii() or bool(line.encode("utf-8")))
    except UnicodeEncodeError:
        return False


def _accounted(line, after):
    """Whether the log itself accounts for this line, which is no entry: it holds a whole one (audit_verifier.glued), or
    the next entry says that it was cut off (audit_chain._settle; the bell told of it then)."""
    told = audit_verifier.entry(after) or {}
    said = told.get("damaged") if told.get("event") == audit_verifier.DAMAGED_EVENT else None
    return bool(audit_verifier.glued(line)) or (isinstance(said, dict) and said.get("sha256") == audit_verifier.sha(line))


def _needed(lines, damaged):
    """The entries of these lines that judge() needs, and the time of the one before a gap: the gap starts there.
    damaged: a list that gets the hash of each line met that is no entry and not _accounted(). Never the last line: it can
    be half written, and the next entry tells of it."""
    before = ""
    for line, after in zip(lines, [*lines[1:], ""]):
        needed = _NEEDED.search(line)
        if needed or not _looks_whole(line):
            r = _entry(line)
            if not r and after and not _accounted(line, after):
                damaged.append(audit_verifier.sha(line))
            if needed:
                if r.get("event") == "audit_write_failed" and before:
                    yield {"t": _entry(before).get("t")}
                yield r
        before = line


class Bell:
    """What the bell says of the first level. watch() works it out in a thread of its own; items() reads memory only.
    Nothing is stored: after a start it is worked out again. It never takes the log's lock, so no sign-in waits for it. A
    look that fails, or cannot read the current file, keeps the last findings (items() lets them age) and is said."""

    def __init__(self):
        self.born, self.changed, self.tried, self.good = time.time(), 0.0, 0.0, 0.0
        self.found, self.unread, self.damaged, self.failed = [], [], [], False
        self.decoys = []                                   # (time, address) of each try at a decoy name

    def note(self, event, decoy=False):
        """auth.Audit.add tells: only these can make a finding or raise its level."""
        if decoy or event in (START, "login"):
            self.changed = time.time()

    def watch(self, audit, log=None):
        import tried_names                                 # here: it imports this module
        while True:
            time.sleep(60)
            self.look(audit, log)
            tried_names.STORE.tend(audit, log)

    def _due(self, now):
        import loader_gate
        # a sign-in since then could have become a finding by now, or there is no good answer yet
        new = self.failed or not self.good or self.good < self.changed + config()["wait"] + SLACK
        if not (new or self.unread or self.damaged) or now - self.tried < (EVERY if new else RETRY):
            return False
        return not loader_gate.busy() or now - max(self.born, self.tried) >= LATEST

    def look(self, audit, log=None, now=None):
        """Judge the log again when a sign-in since the last look can have changed the answer. Never raises."""
        now = now or time.time()
        try:
            if not self._due(now):
                return
            self.tried, unread = now, []
            lines = audit.chain.lines(unread, hold=False)
            found, damaged, decoys = [], [], []
            if os.path.basename(audit.chain.path) in unread:       # the last days are not known: the answers before stay
                lines, found, damaged, decoys = [], self.found, self.damaged, self.decoys
            records = [r for r in _needed(lines, damaged) if not audit.is_selftest(r)]
            for f in judge(records, now - SLACK):
                rows = [records[i] for i in f["rows"]] if f["level"] == "first" else []
                if f.get("decoy"):
                    decoys += [(_t(r), _net(str(r.get("ip") or ""))) for r in rows if now - _t(r) < RECENT]
                elif rows:
                    found.append((str(rows[0]["user"]), _t(rows[0]), _t(rows[-1]), len(rows)))
            self.found, self.unread, self.damaged, self.failed, self.good = found, unread, damaged, False, now
            self.decoys = decoys
        except Exception:                                  # noqa: BLE001  said in the bell; the thread goes on
            self.failed = True
            if log:
                log.exception("The bell's look at unfinished sign-ins failed")

    def _missing(self, now):
        """Why the bell may lack a finding, in words, "" when it does not."""
        if self.failed:
            return "The unfinished sign-ins could not be worked out just now (the service log says why)"
        if self.unread:
            return f"The audit log could not be read in full ({', '.join(self.unread[:3])})"
        return "" if self.good or now - self.born < LATEST else "The audit log was not read yet since the start"

    def _decoy_items(self, now, common):
        """One message for each day with tries at a decoy name; its numbers grow. The key holds how many addresses there were,
        up to 5: a new address rings again after the message was cleared, a flood does not."""
        days = collections.defaultdict(list)
        for t, ip in self.decoys:
            if now - t < RECENT:
                days[time.strftime("%Y-%m-%d", time.gmtime(t))].append((t, ip))
        out = [{**common, "key": f"signin-decoy:{day}:{min(5, len({ip for _t0, ip in xs}))}", "title": f"A decoy name was tried ({_times(len(xs))})",
                "text": f"On {day} (UTC), from {len({ip for _t0, ip in xs})} address(es). The name belongs to nobody, so this is a sign of "
                        "an attack. No try got further than one with an unknown name. Suspicious on the Audit portal lists them.",
                "at": max(t for t, _ip in xs), "link": "/audit#suspicious"} for day, xs in days.items()]
        if decoy_names.STORE.broken():
            out.append({**common, "key": "signin-decoy-file:" + time.strftime("%Y-%m-%d", time.gmtime(now)), "title": "The decoy names cannot be read",
                        "text": "data/decoy_names.json is damaged, so no name counts as a decoy now. Add the names again on LG Activity, "
                                "Access locks, or put the file back from the backup.", "at": now - now % 86400, "link": "/activity#locked"})
        return out

    def items(self, now, who, code, when):
        """The bell items: at most SINGLE + 1, and one a day for the decoy names. who(sign-in name): how a person is shown,
        code(sign-in name): their person code, for the key; when(time): the time shown. Administrators only: both
        permissions are theirs alone."""
        common = {"problem": True, "perms": ("users",), "perms_all": ("audit",)}
        rows = sorted((f for f in self.found if now - f[2] < RECENT), key=lambda f: f[2], reverse=True)
        out, missing = [], self._missing(now)
        if missing:
            kind = "failed" if self.failed else "|".join(self.unread[:3]) or "start"
            out.append({**common, "key": f"signin-unread:{kind}", "title": "Sign-ins could not be checked",
                        "text": f"{missing}, so an unfinished sign-in may be missing here. The Audit portal's integrity check "
                                "says more.", "at": self.tried or self.born, "link": "/audit#evidence"})
        if self.damaged:                                   # one message however many lines; another one when they change
            lines = audit_verifier.sha("".join(self.damaged))
            out.append({**common, "key": f"signin-damaged:{lines[:16]}",
                        "title": "The audit log holds a damaged line",
                        "text": "Something in the audit log can no longer be read as an entry, so it does not count here as a "
                                "sign-in. A disk fault or a change to the file can cause this. The Audit portal's integrity check says more.",
                        "at": self.tried, "link": "/audit#evidence"})
        single = rows[:SINGLE - len(out)]
        for user, first, last, n in single:
            many = n > 1
            out.append({**common, "key": f"{KEY}{code(user)}:{round(first * 1000)}:{int((last - first) // 86400)}",
                        "title": f"Right password, sign-in not finished: {who(user)}" + (f" ({n} times)" if many else ""),
                        "text": (f"The password of this account was accepted {f'{n} times between {when(first)} and' if many else 'at'} "
                                 f"{when(last)} and the audit log has no finished sign-in for {'them' if many else 'it'}. {ASK}"),
                        "at": last, "link": "/audit#suspicious"})
        rest = rows[len(single):]
        if rest:
            out.append({**common, "key": f"{KEY}more:{round(max(f[1] for f in rest) * 1000)}",
                        "title": f"{len(rest)} more right passwords without a finished sign-in",
                        "text": f"The latest {len(single)} have a message of their own. {ASK}", "at": rest[0][2],
                        "link": "/audit#suspicious"})
        return out + self._decoy_items(now, common)


ASK = ("The person may have given up, or someone else may know the password: the log cannot tell which. Ask them. If it was "
       "not them, have them change the password now. The Audit portal lists the reasons (Authentication, Suspicious).")
BELL = Bell()
