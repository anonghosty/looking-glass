#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
"""The Overview's greeting (greetings.py), in-process, on a throwaway file: the first time it says "Greetings, <first
name>! Welcome to Looking Glass", after that one of the 30 greetings; always the person's name, never their username
(no name entered: "there", and only the greetings that open with a salutation); a name with markup is shown as text; every greeting is short enough to fit.
Usage: tests/check_greetings.py"""
import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-greetings")   # every write lands in a temporary copy of the platform
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import app as A  # noqa: E402
import greetings  # noqa: E402
import auth  # noqa: E402
import secrets  # noqa: E402
from flask import g, render_template  # noqa: E402
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))   # this run's made-up people: lg-test-<random>-<who>
IKE, NONAME, EVIL = f"{RUN}-ike", f"{RUN}-noname", f"{RUN}-evil"

fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


tmp = tempfile.mkdtemp(prefix="lg-greet-")
W = A.GREETED
real_path, real_name = W.path, A.people.name
W.path = os.path.join(tmp, "greetings.json")
NAMES = {IKE: "Ike Owuraku Amponsah", NONAME: "", EVIL: "<script>x</script> Smith"}
A.people.name = lambda u, d="": NAMES.get(u, d) if u in NAMES else real_name(u, d)


def greet(user):
    with A.app.test_request_context("/overview"):
        g.user = {"user": user, "role": "researcher", "perms": {"definitions"}, "csrf": "t", "created": 1.0}
        return A.app.jinja_env.globals["lg_greeting"]()


try:
    first = greet(IKE)
    ok("the first time: Greetings, <first name>! Welcome to Looking Glass", first[3] and "".join(first[:3]) == "Greetings, Ike! Welcome to Looking Glass",
       "".join(first[:3]))
    seen = set()
    for _ in range(80):
        x = greet(IKE)
        seen.add(x[0] + "{name}" + x[2])
    ok("after that, the random greetings of the person's role (by name, never the first-time one)",
       all(s in greetings.ROLE_GREETINGS["researcher"] for s in seen) and len(seen) > 10, f"{len(seen)} different in 80 visits")
    every = [s for lst in list(greetings.ROLE_GREETINGS.values()) + [greetings.GREETINGS] for s in lst]
    ok("each built-in role has its own 30, and none is shared between roles (2026-11-14)",
       set(greetings.ROLE_GREETINGS) == {"admin", "analyst", "researcher", "management", "advisor", "auditor"}
       and all(len(v) == 30 for v in greetings.ROLE_GREETINGS.values()) and len(every) == len(set(every)) == 210,
       f"{len(every)} greetings, {len(set(every))} different")
    ok("…an external viewer or a custom role gets the general 30", greetings.for_role("external") is greetings.GREETINGS
       and greetings.for_role("my-custom-role") is greetings.GREETINGS)
    ok("…always the first name", all(greet(IKE)[1] == "Ike" for _ in range(5)))
    x = greet(NONAME)
    ok("no name entered: never the username", x[1] == "there" and NONAME not in "".join(x[:3]), "".join(x[:3]))
    odd = {x[0] + "{name}" + x[2] for x in (greet(NONAME) for _ in range(120)) if not x[0]}
    ok("…and only greetings that open with a salutation (never a sentence starting 'there,')", not odd, ", ".join(sorted(odd))[:200])
    few = {r: len(greetings.without_name(v)) for r, v in list(greetings.ROLE_GREETINGS.items()) + [("general", greetings.GREETINGS)]}
    ok("…every role keeps at least 8 of them, so the greeting still varies", min(few.values()) >= 8, str(few))
    with A.app.test_request_context("/overview"):
        g.user = {"user": EVIL, "role": "researcher", "perms": {"definitions"}, "csrf": "t"}
        html = render_template("overview.html", lg_perms=["definitions"], lg_user=EVIL, lg_role="researcher", lg_csrf="t", lg_peace=False)
    ok("a name with markup is shown as text", "<script>x</script>" not in html and "&lt;script&gt;" in html)
    ok("30 greetings per list, each with the name once", len(greetings.GREETINGS) == 30 and all(s.count("{name}") == 1 for s in every))
    longest = max(len(s.replace("{name}", "Bartholomew")) for s in every + [greetings.FIRST])
    ok("each short enough to fit the title (a long name in it: at most 52 characters)", longest <= 52, f"longest {longest}")
    # data/ full or not writable (here: its folder is a file): the greeting still comes, the usual one (B08-4: a 500)
    open(os.path.join(tmp, "not-a-folder"), "w").close()
    W.path = os.path.join(tmp, "not-a-folder", "greetings.json")
    try:
        x, err = greet(f"{RUN}-full"), ""
    except Exception as exc:                       # noqa: BLE001
        x, err = None, repr(exc)
    ok("the greetings file cannot be written: no error, the usual greeting (not called the first time)",
       x is not None and not x[3], err or str(x))
finally:
    W.path = real_path
    A.people.name = real_name
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} greeting checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
