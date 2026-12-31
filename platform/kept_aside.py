# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A damaged file in data/ is never written over (2026-12-29).

A page reads such a file as empty, and the next write then replaced it: its history was lost for good. A writer calls
before_write() first, or aside() when it knows from its own reading (auth.Throttle, auth.Sessions): the damaged file is
kept beside the new one as <name>.damaged. Only when something is written, so no page reads more than before."""
import json
import logging
import os

ENDING = ".damaged"
# at most three copies of a file: the first one for good (it holds the most), then the newest and the one before it
ENDINGS = (ENDING, ENDING + ".2", ENDING + ".3")
# the files that are looked after here, under data/: the bell looks for their kept copies
FILES = ("signup_conflicts.json", "tried_names.json", "lock_lifts.json", "much_viewed.json", "seen_names.json",
         "hostpat/findings.json", "hostpat/asks_history.json", "login_counters.json", "sessions.json")
_LOG = logging.getLogger(__name__)


def aside(path):
    """The damaged file moved beside itself, never onto the first copy. The copy's name."""
    first, newest, before = (path + e for e in ENDINGS)
    copy = newest if os.path.lexists(first) else first
    if copy == newest and os.path.lexists(newest):
        os.replace(newest, before)
    os.replace(path, copy)                               # the file itself: its owner and mode stay; a link there is replaced, not followed
    _LOG.error("%s is damaged: it is kept as %s and a new file is started", path, os.path.basename(copy))
    return os.path.basename(copy)


def before_write(path, whole):
    """Call it before the new file is written, under the writer's own lock. whole(data) raises, or answers False, when data
    is not what this file holds: the file is then moved aside. No file: nothing to do. One that
    cannot be opened: OSError, and nothing is written."""
    try:
        with open(path, encoding="utf-8") as f:
            good = whole(json.load(f))
    except FileNotFoundError:
        return
    except OSError as e:
        _LOG.error("%s cannot be read (%s): it stays as it is and nothing is written", path, type(e).__name__)
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        good = False
    if good is False:
        aside(path)


def bell(data_dir):
    """One bell item for each damaged file that was kept, while a copy is there; a new one when it was damaged again."""
    out = []
    for name in FILES:
        copies = {}
        for e in ENDINGS:
            try:
                copies[f"data/{name}{e}"] = os.lstat(os.path.join(data_dir, name + e))
            except OSError:
                continue
        if copies:
            newest = max(copies.values(), key=lambda st: st.st_mtime)
            out.append({"key": f"kept-aside:{name}:{int(newest.st_mtime)}", "problem": True, "title": "A damaged file was set aside",
                        "text": f"data/{name} was damaged. It is kept as {', '.join(copies)} and a new file was started, so what it "
                                "held may be missing. Look at what was kept, then remove it: it is not removed by itself. "
                                "docs/TROUBLESHOOTING.md says how to put it back.",
                        "at": newest.st_ctime, "link": "/settings#monitor"})
    return out
