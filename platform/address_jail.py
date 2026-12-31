# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""How long one address stays locked after too many failed sign-ins (auth.Throttle, the address lock), and what the bell
says of it (the user, 2026-12-27: "it should be incremental like fail to ban").

The first lock lasts the address window (LOGIN_ADDRESS_WINDOW_MIN). An address locked again within REMEMBER of its last
lock's end gets the next of STEPS, up to LOGIN_ADDRESS_LOCK_MAX_HOURS. MACHINE tries at a locked address are no person's:
that lock lasts MACHINE_LOCK from its start. This computer's own address and private ones can be everybody's, behind a
proxy or gateway: they, and the place of an account's known browsers, stay at HELD at most, and tries while locked change
nothing there, or the staff's own would be the hundred (the user, 2026-12-27). The cap only bounds how long ONE lock
lasts, and is never below the window.

A lock is kept among the Throttle's counters under (KEY, address) as two times, [start, end], so it is saved, read
back, cleared and lifted with them. told: {day: [locks, tries refused, the last one's time]}, counts only, in the same file.
Only arithmetic here: no file, no clock, no address."""
import time

KEY = "address-lock"
HOUR, DAY = 3600, 86400
STEPS = (4 * HOUR, DAY, 7 * DAY)
REMEMBER = 30 * DAY            # after a lock's end: how long the next one still counts as a repeat
HELD = 4 * HOUR
KEPT = 5000                    # locks kept: past that the ones that ended first are forgotten, never a running one
MACHINE, MACHINE_LOCK = 100, DAY
TOLD_DAYS = 7


def until(marks, now):
    """When the running lock ends, or 0 when none runs."""
    return marks[1] if marks and len(marks) == 2 and marks[1] > now else 0


def lock(marks, now, window, cap):
    """The new lock's [start, end], from the last one's (marks: [start, end], or None)."""
    length = window
    if marks and len(marks) == 2 and now - marks[1] < REMEMBER:
        length = max(window, next((s for s in STEPS if s > marks[1] - marks[0]), STEPS[-1]))
    return [now, now + min(length, max(cap, window))]


def lengthened(marks, cap):
    """The running lock after MACHINE tries at it: never shorter than it was."""
    return [marks[0], max(marks[1], marks[0] + min(MACHINE_LOCK, cap))]


def surplus(locks, now):
    """Which of these ({key: marks}) to forget, so that a flood from very many addresses does not fill memory and file."""
    over = len(locks) - KEPT
    return [k for _end, k in sorted((m[1], k) for k, m in locks.items() if m[1] <= now)[:over]] if over > 0 else []


def clean(marks, now, cap):
    """The two times as read back from the file, held to what a lock can be now (a lowered cap, a clock set back)."""
    if len(marks) != 2:
        return []
    start, length = min(marks[0], now), marks[1] - marks[0]
    return [start, start + min(length, cap)] if length >= 0 else []     # backwards, or no number: no lock of ours


def words(minutes):
    """A wait as a person reads it, rounded up: minutes below two hours, hours below two days, then days."""
    n, unit = (minutes, "minute") if minutes < 120 else (-(-minutes // 60), "hour") if minutes < 2880 else (-(-minutes // 1440), "day")
    return f"{n} {unit}{'' if n == 1 else 's'}"


def tell(told, now, place):
    """One more lock (place 0) or refused try (place 1) of today (UTC)."""
    row = told.setdefault(time.strftime("%Y-%m-%d", time.gmtime(now)), [0, 0, now])
    row[place] += 1
    row[2] = now
    today = time.strftime("%Y-%m-%d", time.gmtime(now))
    for day in [d for d in told if d > today] + sorted(d for d in told if d <= today)[:-TOLD_DAYS]:      # d > today: the clock was ahead
        del told[day]


def told_of(kept):
    """told as read back from the file; what is no such row is left out."""
    return {d: [r[0], r[1], r[2]] for d, r in (kept.items() if isinstance(kept, dict) else ()) if isinstance(r, list) and len(r) == 3
            and all(isinstance(x, (int, float)) and 0 <= x < 1e12 for x in r)}


def bell(kept, now):
    """One message for each day with a lock; its numbers grow, a flood does not ring again. Never an address."""
    out, today = [], time.strftime("%Y-%m-%d", time.gmtime(now))
    for day, (locks, refused, last) in told_of(kept).items():
        if locks and day <= today and now - last < TOLD_DAYS * DAY:
            out.append({"problem": True, "perms": ("users",), "perms_all": ("audit",), "key": f"signin-locked:{day}",
                        "title": "Too many failed sign-ins: " + (f"{locks:,} locks of addresses" if locks > 1 else "an address was locked"),
                        "text": f"On {day} (UTC). " + (f"While locked, at least {refused:,} more tries came from there. " if refused else "")
                                + "Many tries are a machine's; a few can be a person who forgot their password. Suspicious on the Audit portal says what was tried.",
                        "at": min(last, now), "link": "/activity#locked"})
    return out
