#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""An accounts file (data/users.json) that is there but cannot be read is never replaced, by any request (auth.Users).
For a damaged file, one that is no accounts file, an empty one and one of another owner, each at the service's start:
the file stays byte for byte the same after the sign-in, sign-up and forgotten-password pages; every one answers 503 and
says so; no setup code is made (it is not an installation without an administrator); a session is not ended; the log
says why, once. Readable again: the accounts are back at the next request, without a restart. The same when the file is
damaged while the service runs. A missing file is still a new installation.
The passkeys file (data/passkeys.json) the same way: damaged, of a wrong shape or of another owner, no change is saved
over it, by the store or by manage_users.py passkeys NAME; reading answers "none".
In-process on a temporary folder with made-up accounts; no database, no network.
Run: ./tests/check_accounts_unreadable.py"""
import contextlib
import importlib.util
import io
import json
import logging
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
os.environ.setdefault("LG_QUIET", "1")
os.environ["TRUST_PROXY"] = "0"
from flask import Flask  # noqa: E402
import auth  # noqa: E402
import passkeys  # noqa: E402
import signin_assets  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


class Lines(logging.Handler):
    def __init__(self):
        super().__init__()
        self.said = []

    def emit(self, record):
        self.said.append(record.getMessage())


log = Lines()
logging.getLogger("auth").addHandler(log)
NAME, PW, UA = auth.CHECK_PREFIX + "unreadable", "Steady-Harbour-Lantern-63!", {"User-Agent": "lg-check-unreadable"}
GOOD = json.dumps({"users": {NAME: {"hash": auth.generate_password_hash(PW), "role": "admin", "status": "active", "changed": 0,
                                    "totp": auth.totp_new_secret(), "created": 1, "pw_set_at": int(time.time())}}}).encode()


def denied(path, *a, **k):
    """open() as another owner's file answers it (the check may run as root, who can read everything)."""
    if str(path).endswith(("users.json", "passkeys.json")):
        raise PermissionError(13, "Permission denied")
    return open(path, *a, **k)


def write(path, content):
    with open(path, "wb") as fh:
        fh.write(content)


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def service(base):
    app = Flask("unreadable", root_path=PLAT)
    app.secret_key = "unit-test"
    kept = auth.install(app, base, logging.getLogger("t"))
    signin_assets.install(app, {"base_dir": PLAT})
    return app, kept


def asked(client):
    """Every way a visitor makes the service save accounts: (page, status, the page says so) of each."""
    out = []
    for path, form in (("/forgot", {"mode": "ask", "username": NAME}), ("/forgot", {"mode": "ask", "username": "nobody-here"}),
                       ("/forgot", {"username": NAME, "code": "123456", "recovery": "x", "password": PW, "password2": PW}),
                       ("/login", {"username": NAME, "password": PW}), ("/register", {"username": "someone-new"})):
        r = client.post(path, data=form, headers=UA)
        out.append((path, r.status_code, "accounts file cannot be read" in r.get_data(as_text=True)))
    return out


def refused(users):
    try:
        users.save()
    except auth.AccountsUnreadable:
        return True
    return False


def one_file(content, owner):
    base = tempfile.mkdtemp(prefix="lg-unreadable-")
    path = os.path.join(base, "data", "users.json")
    try:
        os.makedirs(os.path.dirname(path))
        write(path, content)
        log.said.clear()
        if owner:
            auth.open = denied
        app, kept = service(base)
        client, signed_in = app.test_client(), app.test_client()
        signed_in.set_cookie("lg_session", kept["sessions"].create(NAME, "127.0.0.1", UA["User-Agent"]))
        said = asked(client)
        ok("every page answers 503 and says so", all(code == 503 and told for _, code, told in said), said)
        ok("the file is byte for byte as it was", read(path) == content)
        ok("no setup code: this is not a new installation", not os.path.exists(os.path.join(base, "data", "setup_code")))
        r = signed_in.get("/api/admin/users", headers=UA)
        ok("a signed-in person is told too, and the session is not ended", r.status_code == 503 and len(kept["sessions"].list()) == 1,
           r.status_code)
        ok("the log says why, once for each reader", 1 <= len(log.said) <= 2 and "cannot be read" in log.said[0], log.said)
        ok("a save is refused where it is made, whoever asks", refused(kept["users"]) and read(path) == content)
        auth.__dict__.pop("open", None)
        write(path, GOOD)
        r = signed_in.get("/api/admin/users", headers=UA)
        ok("readable again: the accounts are back at the next request, without a restart", r.status_code == 200
           and [u["name"] for u in r.json["users"]] == [NAME], r.status_code)
        r = client.post("/forgot", data={"mode": "ask", "username": NAME}, headers=UA)
        ok("...and changes are saved again", r.status_code == 200 and b"reset_requested" in read(path), r.status_code)
        write(path, b"{damaged")
        said = asked(client)
        ok("damaged while the service runs: the same", all(code == 503 and told for _, code, told in said)
           and read(path) == b"{damaged", said)
    finally:
        auth.__dict__.pop("open", None)
        shutil.rmtree(base, ignore_errors=True)


for what, content, owner in (("a damaged file", GOOD[:-40], False), ("a file that is no accounts file", b"[1, 2]", False),
                             ("an empty file", b"", False), ("a file of another owner", GOOD, True)):
    print(f"== {what}, at the start")
    one_file(content, owner)
print("== no file: a new installation, as before")
new = tempfile.mkdtemp(prefix="lg-unreadable-")
try:
    os.makedirs(os.path.join(new, "data"))
    app, kept = service(new)
    ok("a setup code is made and the sign-up page opens", os.path.exists(os.path.join(new, "data", "setup_code"))
       and app.test_client().get("/register", headers=UA).status_code == 200)
    ok("the first save makes the file", not refused(kept["users"]) and os.path.exists(os.path.join(new, "data", "users.json")))
finally:
    shutil.rmtree(new, ignore_errors=True)
    logging.getLogger("auth").removeHandler(log)

SECOND = auth.CHECK_PREFIX + "second"
KEYS = json.dumps({"users": {person: [{"id": person + "-0123456789abcdef", "pk": "x", "count": 0, "name": "Key"}]
                             for person in (NAME, SECOND)}}).encode()
SHORT = (NAME + "-0123456789abcdef")[:16]
CHANGES = {"reset": lambda st: st.reset(NAME), "add": lambda st: st.add(NAME, "new-id", "pk", 0, "New"),
           "rename": lambda st: st.rename(NAME, SHORT, "Other"), "remove": lambda st: st.remove(NAME, SHORT),
           "used": lambda st: st.used(NAME, NAME + "-0123456789abcdef", 1)}


def stopped(change, store):
    """What the store said when it refused this change, "" when it made it."""
    try:
        change(store)
    except ValueError as e:
        return str(e)
    return ""


def reset_command(base):
    """manage_users.py passkeys NAME on this folder: what it printed, and why it stopped."""
    spec = importlib.util.spec_from_file_location("lg_manage_users_unreadable", os.path.join(PLAT, "manage", "manage_users.py"))
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    tool.PATH = os.path.join(base, "users.json")
    tool.users, out = auth.Users(tool.PATH), io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            tool.main(["passkeys", NAME])
        except SystemExit as e:
            print(e.code)
    return out.getvalue()


def passkeys_file(content, owner):
    base = tempfile.mkdtemp(prefix="lg-unreadable-")
    path, people = os.path.join(base, "passkeys.json"), os.path.join(base, "users.json")
    try:
        write(path, content)
        write(people, GOOD)
        if owner:
            passkeys.open = denied
        store = passkeys.Store(path)
        ok("reading answers none, and does not fail", (store.of(NAME), store.count(SECOND), store.public_list(NAME)) == ([], 0, []))
        for what_, change in CHANGES.items():
            write(path, content)
            said = stopped(change, store)
            ok(f"{what_}: refused in plain words, the file byte for byte as it was", "passkeys file cannot be read" in said
               and read(path) == content, said)
        write(path, content)
        said = reset_command(base)
        ok("the command: the same words, the passkeys and the accounts untouched, no audit entry",
           "The passkeys file cannot be read. Nothing changed." in said and read(path) == content and read(people) == GOOD
           and not os.path.exists(os.path.join(base, "audit.log")), said)
        passkeys.__dict__.pop("open", None)
        write(path, KEYS)
        said = reset_command(base)
        ok("readable again: the command removes that person's, and the second person's passkey is still there",
           "1 passkey(s) removed" in said and (store.count(NAME), store.count(SECOND)) == (0, 1), said)
    finally:
        passkeys.__dict__.pop("open", None)
        shutil.rmtree(base, ignore_errors=True)


for what, content, owner in (("a damaged file", KEYS[:-20], False), ("a list", b"[1, 2]", False),
                             ("no users in it", b'{"people": {}}', False), ("users that are a list", b'{"users": []}', False),
                             ("an empty file", b"", False), ("a file of another owner", KEYS, True)):
    print(f"== the passkeys file: {what}")
    passkeys_file(content, owner)
print("== the passkeys file: none yet")
none = tempfile.mkdtemp(prefix="lg-unreadable-")
try:
    st = passkeys.Store(os.path.join(none, "passkeys.json"))
    ok("the first passkey makes the file", not stopped(CHANGES["add"], st) and st.count(NAME) == 1)
finally:
    shutil.rmtree(none, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} unreadable accounts file checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
