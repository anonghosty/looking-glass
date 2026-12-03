#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The local copy of the library files (deploy/safe_libraries.py, its third source) moves, once, from the home folder
(~/looking-glass/libraries) to the update helper's own state folder (/var/lib/<its unit's name>/libraries), the one
place that unit can write besides the Looking Glass folder: the update helper sees nothing of the home.

  deploy/library_copy.py --from OLD --to NEW [--log FILE]
        move OLD's files into NEW once (NEW made 700), leave a note in OLD saying where they went (MOVED.txt), and say
        what was done in one line (also appended to FILE). Nothing to move (OLD missing, empty, or only the note): says
        so and does nothing. NEW already holds files: OLD is left as it is (both are said; nothing is lost). Exit 0
        whenever nothing was lost, 1 when the move failed part way (what is where is said).
deploy/update_helper.sh install runs it. Updates never break over it: safe_libraries.py finds nothing in an empty or
missing local copy and takes the other two sources. Standard library only."""
import os
import shutil
import stat
import sys
import time

NOTE = "MOVED.txt"


def _entries(d):
    try:
        return [n for n in os.listdir(d) if n != NOTE]
    except FileNotFoundError:
        return []


def _writable(path):
    """Owner write on every folder and file under path (the copy is kept read-only), so it can be removed after a copy."""
    for d, dirs, files in os.walk(path):
        for n in [d] + [os.path.join(d, f) for f in files]:
            try:
                if not os.path.islink(n):
                    os.chmod(n, stat.S_IMODE(os.lstat(n).st_mode) | stat.S_IWUSR | (stat.S_IXUSR if os.path.isdir(n) else 0))
            except OSError:
                pass


def move_once(old, new, say=print):
    """("moved" | "nothing" | "both" | "failed", the line said)."""
    old, new = os.path.abspath(old), os.path.abspath(new)
    if os.path.islink(old) or os.path.islink(new):
        line = f"library copy: {old if os.path.islink(old) else new} is a symbolic link: nothing moved"
        say(line)
        return "failed", line
    have = _entries(old)
    if not have:
        line = f"library copy: nothing to move from {old} (missing or empty); the update helper keeps its copy in {new}"
        say(line)
        return "nothing", line
    if _entries(new):
        line = (f"library copy: {new} already holds files: {old} left as it is ({len(have)} entries). Both work; remove "
                f"{old} once you have checked")
        say(line)
        return "both", line
    os.makedirs(os.path.dirname(new), exist_ok=True)
    try:
        if os.path.isdir(new):
            os.rmdir(new)                                  # empty (checked above): renamed into its place
        try:
            os.rename(old, new)
        except OSError:                                    # another file system: copied, then the old one removed
            shutil.copytree(old, new, symlinks=True)
            _writable(old)
            shutil.rmtree(old)
        os.chmod(new, 0o700)
        os.makedirs(old, exist_ok=True)
        with open(os.path.join(old, NOTE), "w", encoding="utf-8") as fh:
            fh.write(f"The library files that were here moved on {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())} to\n"
                     f"{new}\n(the update helper's own folder: it sees nothing of the home folder). deploy/library_copy.py\n")
    except OSError as e:
        line = f"library copy: the move from {old} to {new} stopped ({e.strerror}): look at both before the next update"
        say(line)
        return "failed", line
    line = f"library copy: moved {len(have)} entries from {old} to {new} (a note is left in {old})"
    say(line)
    return "moved", line


def main(argv):
    opts = dict(zip(argv[::2], argv[1::2]))
    if not opts.get("--from") or not opts.get("--to"):
        print(__doc__)
        return 2
    log = opts.get("--log")

    def say(line):
        print(line)
        if log:
            try:
                with open(log, "a", encoding="utf-8") as fh:
                    fh.write(time.strftime("%Y-%m-%dT%H:%M:%SZ ", time.gmtime()) + line + "\n")
            except OSError:
                pass
    state, _ = move_once(opts["--from"], opts["--to"], say)
    return 1 if state == "failed" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
