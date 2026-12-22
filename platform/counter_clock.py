# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A wall clock set back must not lengthen a sign-in lock (auth.Throttle).

The counters hold wall-clock times. Set back six hours, the clock put every one of them in the future, and a lock lasted
its window plus those six hours. The computer's own steady clock tells how far the wall clock went back, and the times
are moved back with it. The two clocks' last readings are kept in the counters file, so a restart on the same start of
the computer knows it too. A clock set forward is left alone: a lock may end early once, as before. Put right again it
is a clock set back like any other: the counts and locks from before the jump move back too, and may end at once."""

STEP = 1.0                     # seconds: less is reading noise, not a clock set back


def boot():
    """This start of the computer (the steady clock counts from it), or "" where that is not known."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
            return fh.read().strip()
    except OSError:
        return ""


class Clock:
    def __init__(self, wall, steady):
        """wall, steady: functions giving the two clocks' seconds."""
        self.wall, self.steady, self.boot = wall, steady, boot()
        self.last = (wall(), steady())

    def back(self):
        """Seconds the wall clock was set back since the last call (0: it was not)."""
        now = (self.wall(), self.steady())
        gone = (now[1] - self.last[1]) - (now[0] - self.last[0])
        self.last = now
        return gone if gone > STEP else 0

    def state(self):
        return [*self.last, self.boot]

    def restore(self, state):
        """Go on from a kept state(), when it is from this same start of the computer."""
        if (isinstance(state, list) and len(state) == 3 and self.boot and state[2] == self.boot
                and all(isinstance(x, (int, float)) and abs(x) < 1e12 for x in state[:2]) and state[1] <= self.steady()):
            self.last = (state[0], state[1])
