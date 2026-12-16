#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
HELP = """Looking Glass accounts (data/users.json). Run on the server; passwords are typed here, never on a web page.

  add NAME [--admin]      create an account (asks for the password), set up its authenticator app and recovery codes;
                          a deleted account's name is refused unless --reuse-name (the same person coming back)
  passwd NAME             change the password (ends the account's sessions)
  mfa NAME                set up (or replace) the authenticator app; new recovery codes (ends the account's sessions)
  role NAME ROLE        change the role (external, analyst, admin or a custom role)
  remove NAME             delete the account (ends its sessions)
  list                    accounts, roles, MFA status, recovery codes left

Usage: ./manage/manage_users.py add alice --admin
"""
import getpass
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from auth import LOWEST_ROLE, PASSWORD_RULES, NAME_RE, NEW_NAME_RE, NEW_NAME_RULE, Users, new_recovery_codes, password_problem, totp_check, totp_new_secret, totp_uri  # noqa: E402
from auth import CHECK_PREFIX, TEST_PREFIX  # noqa: E402
import signup_conflicts  # noqa: E402

CHECK_NAMES = (TEST_PREFIX, CHECK_PREFIX)      # names kept for the checks and the security retest

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "users.json")
users = Users(PATH)


def audit(event, name, detail):
    """Account changes made here go in the audit log like the Admin page's (audit 2026-11-27, 5-12): the same events,
    made by the "manage script" on the server, never a password or a key."""
    import auth
    auth.Audit(os.path.join(os.path.dirname(PATH), "audit.log")).add(event, user="manage script", target=name,
                                                                     detail=detail, ip="", ua="manage_users")


def ask_password(name):
    """The same rules as the web pages (auth.password_problem)."""
    print(PASSWORD_RULES)
    for _ in range(3):
        p1 = getpass.getpass(f"New password for {name}: ")
        problem = password_problem(name, p1)
        if problem:
            print(problem); continue
        if getpass.getpass("Repeat it: ") != p1:
            print("The two entries differ."); continue
        return p1
    sys.exit("No password set.")


def setup_mfa(name):
    secret = totp_new_secret()
    print("\nSet up the authenticator app (Google / Microsoft Authenticator, Aegis, FreeOTP...):")
    print("  Google Authenticator: + > Enter a setup key > Account: Looking Glass " + name + ", Key: the line below, Type: Time based")
    print("  Type the key exactly as shown: capital letters and digits, NO spaces. Keep it private (never paste it into chats or tickets).")
    print(f"\n     {secret}\n")
    print("  (for checking what you typed, the same key in groups of 4: " + " ".join(secret[i:i + 4] for i in range(0, len(secret), 4)) + ")")
    print("  Or open this link on the phone (it contains the key):")
    print(f"     {totp_uri(secret, name)}")
    for _ in range(3):
        code = input("\nType the 6-digit code the app now shows: ").strip()
        if totp_check(secret, code) is not None:
            break
        print("That code does not match: check the key and that the phone's clock is right.")
    else:
        sys.exit("Authenticator not confirmed; nothing changed.")
    codes, hashes = new_recovery_codes()
    users._load()
    u = users.data["users"][name]
    u.update(totp=secret, totp_last=None, recovery=hashes, changed=int(time.time()))
    users.save()
    print("\nRecovery codes (each works once if the phone is lost). Store them somewhere safe; they are not shown again:")
    for c in codes:
        print("   ", c)


def need(name, exists=True):
    if not NAME_RE.match(name or "") or (not exists and not NEW_NAME_RE.match(name or "")):
        sys.exit(f"Names: {NEW_NAME_RULE}.")
    if exists and not users.get(name):
        sys.exit(f"No account {name}.")
    if not exists and any(n.lower() == name.lower() for n in users.all()):
        sys.exit(f"Account {name} already exists.")
    if not exists and name.lower().startswith(CHECK_NAMES):
        # the checks' and the security retest's names: their entries count as the checks' own, so a person's account
        # under such a name would be hidden with them (2026-11-29)
        sys.exit(f"Names starting with {' or '.join(CHECK_NAMES)} are kept for Looking Glass's own checks. Choose another.")


def reserved(name):
    """A deleted account's name stays reserved: a new account under it would inherit the old one's findings, notes,
    channels and audit history (review 2026-11-13). Only this server-side tool can give it out again (--reuse-name)."""
    users._load()
    return name.lower() in (users.data.get("deleted_names") or ())


def reserve(name):
    users._load()
    gone = users.data.setdefault("deleted_names", [])
    if name.lower() not in gone:
        gone.append(name.lower())


def keep_email(name, u):
    """As the Admin page's Delete (auth.py keep_deleted_email, item 9): the account's e-mail address kept as a keyed
    hash for DELETED_EMAIL_KEEP_MONTHS months, never the address; the expired ones dropped. (words, dropped count)"""
    entries, gone = signup_conflicts.fresh(users.data.get("deleted_emails"))
    em, note = str((u.get("profile") or {}).get("email") or "").strip().lower(), ""
    if em and not name.lower().startswith(CHECK_NAMES):
        try:
            import person_code
            key = person_code._key()
        except (RuntimeError, OSError):
            key = None
        if key:
            entries.append({"hash": signup_conflicts.email_hash(em, key), "name": name, "deleted_at": int(time.time())})
            until = time.strftime("%Y-%m-%d", time.gmtime(time.time() + signup_conflicts.keep_seconds()))
            note = f"; its e-mail address is kept as a keyed hash until {until} (a sign-up with it makes no account)"
        else:
            note = "; its e-mail address is not kept (the key data/person_code.key could not be read)"
    users.data["deleted_emails"] = entries
    return note, gone


def main(a):
    if not a or a[0] in ("-h", "--help"):
        print(HELP); return
    cmd = a[0]
    if cmd == "list":
        for n, u in sorted(users.all().items()):
            print(f"  {n:20s} {u.get('role', LOWEST_ROLE):10s} MFA {'on ' if u.get('totp') else 'OFF'}  recovery codes left: {len(u.get('recovery', []))}")
        return
    name = a[1] if len(a) > 1 else ""
    if cmd == "add":
        need(name, exists=False)
        reuse = reserved(name)
        if reuse and "--reuse-name" not in a:
            sys.exit(f"{name} belonged to a deleted account; its findings, notes and audit history still name it. "
                     "Choose another name, or add --reuse-name if this is the same person.")
        role = "admin" if "--admin" in a else LOWEST_ROLE   # "viewer" was renamed "external"
        pw = ask_password(name)                             # asked first: no password given, the name stays reserved
        released = False
        try:
            # read users.json again (reserved() loads it): the web may have changed it while the password was typed,
            # and saving the earlier copy would undo that; a name no longer listed is not removed again
            released = reuse and reserved(name)
            if released:
                users.data["deleted_names"].remove(name.lower()); users.save()
            users.set_password(name, pw, role)
            print(f"Account {name} ({role}) created.")
            setup_mfa(name)
        except (SystemExit, KeyboardInterrupt, EOFError, OSError) as stop:
            # no authenticator confirmed (or a stop before it): the account goes again, never left with a password and
            # no second factor (external review, 2026-11-12); a name released here is reserved again (Ponytail B09-1,
            # 2026-12-15). One fresh read of users.json, both changes, one save: nothing the web wrote is undone.
            if released:
                reserve(name)                               # reads users.json afresh
            else:
                users._load()
            users.data["users"].pop(name, None); users.save()
            sys.exit(("Authenticator not confirmed" if isinstance(stop, SystemExit) else f"Stopped ({type(stop).__name__})")
                     + f": account {name} was not kept. Run add again.")
        audit("registered", name, f"created on the server (manage_users.py), role {role}")
    elif cmd == "passwd":
        need(name); users.set_password(name, ask_password(name)); print("Password changed; the account's sessions have ended.")
        audit("password_reset", name, "password set on the server (manage_users.py)")
    elif cmd == "mfa":
        need(name); setup_mfa(name); print("Authenticator set up; the account's sessions have ended.")
        audit("user_reset_mfa", name, "authenticator set up again on the server (manage_users.py)")
    elif cmd == "role":
        need(name)
        import json as _json
        rp = os.path.join(os.path.dirname(PATH), "roles.json")
        known = set(_json.load(open(rp))) if os.path.exists(rp) else {"external", "analyst", "researcher", "management", "admin"}
        if len(a) < 3 or a[2] not in known:
            sys.exit("role NAME " + "|".join(sorted(known)))
        users._load(); old = users.data["users"][name].get("role", LOWEST_ROLE)
        users.data["users"][name]["role"] = a[2]; users.save(); print(f"{name} is now {a[2]}.")
        audit("user_role", name, f"{old} -> {a[2]}")
    elif cmd == "remove":
        need(name); users._load()
        note, purged = keep_email(name, users.data["users"].get(name) or {})
        users.data["users"].pop(name, None); reserve(name); users.save()
        print(f"Account {name} removed; its sessions have ended. The name stays reserved"
              + ("; its e-mail address is kept as a keyed hash, so a sign-up with it makes no account." if "keyed hash" in note else "."))
        audit("user_delete", name, "removed on the server (manage_users.py)" + note)
        if purged:
            audit("deleted_emails_purged", "", signup_conflicts.purge_words(purged))
    else:
        print(HELP)


if __name__ == "__main__":
    main(sys.argv[1:])
