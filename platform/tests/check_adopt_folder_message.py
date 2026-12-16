#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""deploy/update_run.py names the folder it really could not make (2026-12-16): the adopt step builds its git work
folder .lg-adopt.git in the folder above platform/, so the message when git cannot make it says so, never "data/update"
(a user tested the update on a working copy and was sent to the wrong folder). Static, on the shipped file.
Run: .venv/bin/python -B tests/check_adopt_folder_message.py"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "deploy", "update_run.py")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


text = open(SRC, encoding="utf-8").read()
m = re.search(r'work = os\.path\.join\(top, "(\.lg-adopt\.git)"\)', text)
ok("the adopt work folder is .lg-adopt.git in the folder above platform/", m is not None)
i = text.find("git could not make its folder")
ok("the message for a git init that failed is there", i >= 0)
msg = text[i:i + 300]
ok("it does not send the user to data/update", "data/update" not in msg, msg)
ok("it names the work folder and the folder above platform/", "os.path.basename(work)" in msg and "above" in msg
   and "platform/" in msg, msg)
ok("it still says nothing was changed", "Nothing was changed." in msg, msg)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
