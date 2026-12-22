# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""How long one address stays locked after too many failed sign-ins (auth.Throttle, the address lock).

The first lock lasts the address window (LOGIN_ADDRESS_WINDOW_MIN). An address that is locked again within REMEMBER of
its last lock's end waits twice as long as the last time, up to LOGIN_ADDRESS_LOCK_MAX_HOURS. The cap only bounds how
long ONE lock lasts, and is never below the window: guessing on locks the address again.

A lock is kept among the Throttle's counters under (KEY, address) as two times, [start, end], so it is saved, read
back, cleared and lifted with them. Only arithmetic here: no file, no clock, no address."""

KEY = "address-lock"
REMEMBER = 24 * 3600           # after a lock's end: how long the next one still counts as a repeat


def until(marks, now):
    """When the running lock ends, or 0 when none runs."""
    return marks[1] if marks and len(marks) == 2 and marks[1] > now else 0


def lock(marks, now, window, cap):
    """The new lock's [start, end], from the last one's (marks: [start, end], or None)."""
    length = window
    if marks and len(marks) == 2 and now - marks[1] < REMEMBER:
        length = max(window, 2 * (marks[1] - marks[0]))
    return [now, now + min(length, max(cap, window))]


def clean(marks, now, cap):
    """The two times as read back from the file, held to what a lock can be now (a lowered cap, a clock set back)."""
    if len(marks) != 2:
        return []
    start, length = min(marks[0], now), marks[1] - marks[0]
    return [start, start + min(length, cap)] if length >= 0 else []     # backwards, or no number: no lock of ours
