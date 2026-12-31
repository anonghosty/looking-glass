# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What the administrators' bell says of the attack stories of LG Activity (the user, 2026-12-29). Off until an administrator
switches it on in LG Activity, or ACTIVITY_BELL=1 stands in the server's .env (activity_switches.py): how often it would ring wrongly
shows only with real visitors. A value that is not understood is off and said (switches.py).

activity.py works the stories out once a minute, in a thread of its own, from the reading there is already, and hands them over here;
which of them need a person is activity_story.bell's word. No page and no question changes anything here, so opening a page never
rings. items() reads memory only. No address and no account in it.

One line for each of the most urgent stories. Its key changes when the story got worse or went on after closing, never because time
passed. The rest share one line. That one rings again when a story is in it that no line has told of yet, at most once an hour: who
cleared it hears of every new story, a little later at worst.

What was told is kept in data/activity_bell.json (ids of stories), so a start of the service rings for nothing old. A file that cannot
be read counts as nothing told: it rings once too often rather than not at all. After a start nothing is known until the first look:
holds() keeps the marks of who cleared what until then, for system_alerts.py."""
import json
import logging
import os
import threading
import time

import activity_switches
from findings import write_json

FILE = "activity_bell.json"
EVERY, HOUR = 60, 3600                       # seconds between two looks, as often as the log is read; between two rings of the shared line
KEY = "story:"                               # activity_story.bell's keys begin so
MORE = KEY + "more:"
MEANS = "Nobody has taken this case, or it got worse since. It opens on LG Activity."
MEANS_REST = "The most urgent ones have a message of their own. LG Activity lists all of them."
_log = logging.getLogger("looking-glass")


def on(env=None):
    return activity_switches.STORE.on("bell", env)


class Bell:
    def __init__(self, clock=time.time):
        self.clock, self.path, self.thread = clock, None, None
        self.good, self.lines, self.keys = False, [], frozenset()
        self.rang, self.told = 0, frozenset()                    # when the shared line rang last; the keys of the stories some line told of

    def open(self, data_dir):
        """Take up what was told before the start."""
        self.path = os.path.join(data_dir, FILE)
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            self.rang, self.told = int(d["rang"]), frozenset(str(x) for x in d["told"])
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, OverflowError):
            _log.warning("LG Activity: %s cannot be read, so the bell may tell of a story once more", FILE)

    def _keep(self):
        try:
            if self.path:
                write_json(self.path, {"rang": self.rang, "told": sorted(self.told)})
        except OSError:
            _log.warning("LG Activity: %s cannot be written, so after a start the bell may tell of a story once more", FILE)

    def look(self, due, since, worse, most):
        """due: activity_story.bell's line of each story that needs a person, the most urgent first; since: {story: when it last did
        something}; worse: {story: how often it got worse}, of all that are remembered; most: so many get a line of their own."""
        now, single, rest = self.clock(), due[:most], due[most:]
        known = frozenset(f"{KEY}{i}:{n}" for i, n in worse.items())
        rang, told, waiting = self.rang, (self.told & known) | {x["key"] for x in single}, {x["key"] for x in rest}
        if waiting - told and not 0 <= now - rang < HOUR:        # a clock that was set back does not silence it
            rang, told = int(now), told | waiting
        was = {x["key"]: x["at"] for x in self.lines}
        common = {"problem": True, "perms": ("settings",), "perms_all": ("audit",)}
        lines = [{**common, "key": x["key"], "title": f"Attack story: {x['title']}", "text": f"{x['text']} {MEANS}", "at": was.get(x["key"]) or since[x["story"]],
                  "link": f"/activity#story={x['story']}"} for x in single]
        if rest:
            n = len(rest)
            lines.append({**common, "key": f"{MORE}{rang}", "title": f"{n} more attack {'story needs' if n == 1 else 'stories need'} a decision", "text": MEANS_REST,
                          "at": rang or now, "link": "/activity"})
        changed = (rang, told) != (self.rang, self.told)
        self.rang, self.told, self.lines, self.good = rang, told, lines, True
        self.keys = known | {x["key"] for x in lines} | {f"{MORE}{rang}"}
        if changed:
            self._keep()

    def rest(self):
        """The alerts are off: the lines of before are not shown again when they are on; the next look makes them anew."""
        self.lines = []

    def items(self, env=None):
        return list(self.lines) if on(env) else []

    def holds(self, key):
        """Whether somebody's mark on this line is still needed: also of a story that is among the rest now, or that somebody took."""
        return key.startswith(KEY) and (not self.good or key in self.keys)


BELL = Bell()


def watch(look, sleep=time.sleep):
    """The thread's loop. A look that fails is said in the service log and leaves the lines as they are."""
    while True:
        sleep(EVERY)
        try:
            look()
        except Exception:
            _log.exception("LG Activity: the attack stories could not be looked at for the bell")


def start(look, data_dir, serving):
    """The one thread, only in the process that answers visitors (there is one: gunicorn.conf.py refuses more workers). It runs with
    the alerts off too, and looks at nothing then: they can be switched on at any time. A daemon: it ends with the server. None when
    there is nothing to start."""
    if not serving or BELL.thread:
        return None
    BELL.open(data_dir)
    BELL.thread = threading.Thread(target=watch, args=(look,), daemon=True, name="activity-bell")
    BELL.thread.start()
    return BELL.thread
