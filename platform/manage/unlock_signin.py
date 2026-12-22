#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
HELP = """Lift a sign-in lock on the server, for when no administrator can reach Admin > Locked sign-ins.

  list                    what is locked now
  unlock ADDRESS          lift the lock of a whole address
  unlock ADDRESS NAME     lift one account's lock from that address (an unknown name: its key from list)
  unlock any NAME         lift one account's lock on authenticator codes, which counts every address

Administrators only: unlock asks for an administrator's name, password and authenticator code, and writes who lifted
which lock to the audit log. An administrator without an authenticator sets one up first: manage/manage_users.py mfa NAME.
It writes the data folder itself, so it refuses while the service runs (the service keeps the locks in memory and would
write them back). Run it in the platform folder as the owner of data/, the service's user; list first, which works while
the service runs, and stop the service only when that answers:

  sudo -u "$(stat -c %U data)" manage/unlock_signin.py list
  sudo systemctl stop looking-glass
  sudo -u "$(stat -c %U data)" manage/unlock_signin.py unlock 203.0.113.7
  sudo systemctl start looking-glass
"""
import getpass
import ipaddress
import os
import re
import subprocess  # nosec B404
import sys
import time

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
import auth  # noqa: E402
import config_page  # noqa: E402
import lockouts  # noqa: E402

DATA = os.path.join(BASE, "data")
STOPPED = ("inactive", "failed")        # systemctl is-active: anything else, or no answer, counts as running
WHO = "manage/unlock_signin.py"


def service_running():
    """Why the service counts as running ("" when it is stopped). What cannot be told counts as running."""
    name = (os.environ.get("LG_SERVICE") or "looking-glass").strip()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9@._-]*", name):
        return "LG_SERVICE in .env is not a service name"
    try:
        r = subprocess.run(["systemctl", "is-active", name + ".service"], capture_output=True, text=True,  # nosec B603 B607
                           timeout=20, check=False)
        state = r.stdout.strip() or "no answer"
    except (OSError, subprocess.TimeoutExpired):
        state = "no answer"
    if state not in STOPPED:
        return f"systemctl says of {name}: {state}"
    try:                                           # and one started by hand, or under another service name
        pids = [p for p in os.listdir("/proc") if p.isdigit() and int(p) != os.getpid()]
    except OSError:
        return "the running processes cannot be listed"
    for pid in pids:
        try:
            if os.path.realpath(f"/proc/{pid}/cwd") != os.path.realpath(BASE):
                continue
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmd = fh.read()
        except OSError:
            continue
        if b"gunicorn" in cmd or b"app.py" in cmd:
            return f"process {pid} serves this folder"
    return ""


def stop_if_running():
    why = service_running()
    if why:
        sys.exit(f"Refused: the service is running ({why}). Lift the lock on Admin > Locked sign-ins, or stop the "
                 "service first.")


def administrator(users, audit):
    """The name of the administrator who signs in here: name, password and authenticator code, as on the web. Wrong tries
    are audited but not limited: whoever runs this is the service's own user, who can edit the counters anyway."""
    name = input("Administrator: ").strip()
    pw = getpass.getpass("Password: ")
    code = getpass.getpass("Authenticator code: ")
    u = users.get(name) if auth.NAME_RE.match(name) else None
    right = auth.check_password_hash((u or {}).get("hash") or auth._DUMMY_HASH, pw)
    step = auth.totp_check((u or {}).get("totp"), code, (u or {}).get("totp_last"))
    if not (u and right and step is not None and u.get("status", "active") == "active" and u.get("role") == "admin"):
        audit.add("login_failed", user=name if u else "", ip="", ua="unlock_signin",
                  detail=f"no administrator's sign-in ({WHO})")
        sys.exit("Refused: that is not an active administrator's name, password and current code. Nothing changed.")
    with users.lock:                               # each code works once, here too
        users._load()
        users.data["users"][name]["totp_last"] = step
        users.save()
    return name


def damaged(throttle):
    return f"data/login_counters.json is damaged ({throttle.damaged})"


def show(throttle):
    rows = throttle.lockouts()
    for r in rows:
        left = max(1, round((r["until"] - time.time()) / 60))
        name = f"{r['name']} ({r['key']})" if r["key"].startswith("?") else r["name"] or "every account"
        print(f"  {r['kind']:10s} {r.get('range') or r['ip']:24s} {name:30s} {left} min left")
    if throttle.damaged:
        sys.exit(f"{damaged(throttle)}: " + ("there may have been more locks." if rows else "no lock in it can be read."))
    if not rows:
        print("Nothing is locked.")


def main(a):
    if not a or a[0] not in ("list", "unlock") or (a[0] == "unlock" and len(a) not in (2, 3)):
        print(HELP)
        return 0 if not a or a[0] in ("-h", "--help", "help") else 2
    if os.geteuid() != os.stat(DATA).st_uid:     # another user cannot read the counters, or would leave files the service cannot
        sys.exit("Refused: run this as Looking Glass's own user (the owner of data/), so the files stay its own.")
    config_page.apply(BASE)                        # the limits the service runs with
    users = auth.Users(os.path.join(DATA, "users.json"))
    known = lambda n: any(x.lower() == n.lower() for x in users.all())  # noqa: E731
    path = os.path.join(DATA, "login_counters.json")
    if a[0] == "list":
        show(auth.Throttle(path, known=known))
        return 0
    stop_if_running()
    users._load()
    if users.unread:
        sys.exit(f"The accounts file cannot be read ({users.unread}). Nothing changed: see Accounts file in docs/TROUBLESHOOTING.md.")
    name = a[2] if len(a) == 3 else None
    if a[1] == "any" and name:
        ip = auth.Throttle.EVERY_ADDRESS
    else:
        try:
            ip = str(ipaddress.ip_address(a[1]))
        except ValueError:
            sys.exit("Not an address.")
    if name is not None and not 0 < len(name) <= 64:
        sys.exit("Not an account name.")

    def held(t):
        key = t._unlock_key(name) if name else ""
        return [r for r in t.lockouts() if r["ip"] == auth.addr_key(ip) and r["key"] == key]
    before = auth.Throttle(path, known=known)
    if not held(before):
        if before.damaged:
            sys.exit(f"{damaged(before)}, and no such lock can be read from it. Nothing changed. Start the service: it "
                     "goes on with what can be read.")
        if name and before.locked(ip, name):
            sys.exit(f"Nothing is locked for that name: the whole address is. Lift it with: unlock {ip}")
        sys.exit("Nothing is locked for that. See: list")
    audit = auth.Audit(os.path.join(DATA, "audit.log"))
    who = administrator(users, audit)
    stop_if_running()                              # started again while the password was typed
    throttle = auth.Throttle(path, known=known)
    broken = damaged(throttle) if throttle.damaged else ""
    _, target, detail = lockouts.lift(throttle, ip, name)
    if not os.path.exists(path):
        sys.exit("The counters file could not be written, and the old one is now login_counters.json.damaged in data/: "
                 "check the disk. No sign-in lock is kept.")
    if throttle.damaged or held(auth.Throttle(path, known=known)):
        sys.exit("The counters file could not be written: the lock stays. Check the disk.")
    if broken:                                     # the file is whole again now, so the service's start will not say it
        print(f"{broken}: what could be read was kept, the damaged file is beside it as login_counters.json.damaged.")
        audit.add("login_counters_damaged", user="Looking Glass", target="data/login_counters.json", ip="", ua="unlock_signin",
                  detail=f"{broken}: other sign-in locks may be lost; the file is kept as login_counters.json.damaged ({WHO})")
    audit.add("login_unlocked", user=who, target=target, detail=f"{detail} ({WHO})", ip="", ua="unlock_signin")
    if audit.failing:
        sys.exit("The lock is lifted, but the audit entry could not be written: check the disk.")
    if name and throttle.locked(ip, name):
        sys.exit(f"That lock is lifted, but the whole address {ip} is locked too, so the person still waits. Lift it with: "
                 f"unlock {ip}")
    print("Unlocked and written to the audit log. Start the service again.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
