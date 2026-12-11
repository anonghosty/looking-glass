# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""data/ more open than 0700 (data_mode_check.py, system_alerts.note_start and Alerts._data_mode; tracking row 34v).
Made-up folders in a temporary directory only; no database, no network, nothing of the installation is read.

Run: python3 -I -B tests/check_data_mode_check.py       exit 0 = every check passed
"""
import logging
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
FAILED = []


def ok(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f": {detail}"))
    if not cond:
        FAILED.append(name)


class Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


import data_mode_check as DM  # noqa: E402
import system_alerts as SA  # noqa: E402

lines = Lines()
logging.getLogger("looking-glass.system_alerts").addHandler(lines)
tmp = tempfile.mkdtemp(prefix="lg-34v-")
try:
    plat = os.path.join(tmp, "plat")
    data = os.path.join(plat, "data")
    os.makedirs(plat, mode=0o700)
    now = 1_800_000_000.0

    # data/ missing: nothing, no error
    ok("missing data/: no bell item", DM.bell(plat, now) == [])

    # the code's own data/ creation (system_alerts.note_passkey_change, row 34v item 1) makes it 0700, any umask
    old = os.umask(0o022)
    try:
        SA.note_passkey_change(data, "someone", "added", "Key", now=now)
    finally:
        os.umask(old)
    ok("note_passkey_change makes data/ 0700 (umask 022)", (os.stat(data).st_mode & 0o777) == 0o700,
       oct(os.stat(data).st_mode & 0o777))

    # 0700: no item, no log line
    lines.lines.clear()
    SA.note_start(data, now=now)
    ok("0700 at start: no log line", not any("data folder" in x for x in lines.lines), lines.lines)
    ok("0700: no bell item", DM.bell(plat, now) == [] and SA.Alerts(plat)._data_mode(now) == [])

    # 0755 (live's case): a log line at start, one bell item for administrators
    os.chmod(data, 0o755)
    lines.lines.clear()
    SA.note_start(data, now=now + 10)
    ok("0755 at start: one warning line naming the mode",
       sum("data folder" in x and "0755" in x for x in lines.lines) == 1, lines.lines)
    items = SA.Alerts(plat)._data_mode(now + 20)
    ok("0755: one bell item through system_alerts", len(items) == 1, items)
    it = items[0] if items else {}
    ok("item: a problem, administrators only, Task monitor link",
       it.get("problem") is True and it.get("perms") == ("settings",) and it.get("link") == "/settings#monitor", it)
    ok("item: the key carries the mode and the start", it.get("key") == f"data-mode-open:0755:{round(now + 10)}", it)
    ok("item: says the fix", "chmod 700 data" in it.get("text", ""), it)
    ok("item: no path of this computer in the text", tmp not in it.get("text", "") + it.get("title", ""), it)

    # 0750 (group may read): also too open
    os.chmod(data, 0o750)
    ok("0750: an item too", len(DM.bell(plat, now)) == 1)

    # fixed by hand: the item goes without a restart
    os.chmod(data, 0o700)
    ok("chmod 700: the item goes", DM.bell(plat, now) == [])

    # a link instead of the folder: not followed, no item, no error
    os.chmod(data, 0o755)
    shutil.move(data, data + ".real")
    os.symlink(data + ".real", data)
    ok("a link: not followed, no item", DM.bell(plat, now) == [] and DM.look(data)[0] is None, DM.look(data))
    ok("a link at start: never raises", DM.at_start(data, now)[0] is None)
    os.unlink(data)
    os.chmod(data + ".real", 0o700)

    # the bell never breaks: an unreadable base gives []
    ok("a bad base_dir: no item, no error", DM.bell(os.path.join(tmp, "none\0x"), now) == [])
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("RESULT " + ("PASS" if not FAILED else f"FAIL ({len(FAILED)}: {', '.join(FAILED)})"))
sys.exit(1 if FAILED else 0)
