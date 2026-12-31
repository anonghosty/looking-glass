#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
# runs itself with the project's own Python (.venv), from wherever it is called
''''exec "$(dirname -- "$0")/../.venv/bin/python" -X pycache_prefix=/dev/null/looking-glass-no-pycache "$0" "$@" # '''
HELP = """Looking Glass accounts (data/users.json). Run on the server; passwords are typed here, never on a web page.
Everything but help, list and first without a name only as Looking Glass's own user (manual installation: sudo -u lookingglass ...).

  add NAME [--admin]      create an account (asks for the password), set up its authenticator app and recovery codes;
                          a deleted account's name is refused unless --reuse-name (the same person coming back);
                          with --admin, the very first account can be marked as the first administrator too: the script says so
  passwd NAME             change the password (ends the account's sessions)
  mfa NAME                set up (or replace) the authenticator app; new recovery codes (ends the account's sessions)
  role NAME ROLE        change the role (external, analyst, admin or a custom role)
  remove NAME             delete the account (ends its sessions)
  passkeys NAME           remove every passkey (all lost): NAME signs in with the authenticator code, then adds new ones
  first                   who is the first administrator, or the administrators to choose from (--quiet: no names)
  first NAME              mark NAME as the first administrator, or move the mark to NAME (type the name to confirm):
                          nobody can remove this account on the platform, only this script can;
                          the marked account itself, when it is disabled or waiting: makes it active again
  remove NAME --first NEW, role NAME ROLE --first NEW
                          the first administrator: the mark moves to NEW, then NAME is removed or gets the role
  list                    accounts, roles, MFA status, recovery codes left

Usage: ./manage/manage_users.py add alice --admin
"""
import getpass
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from auth import LOWEST_ROLE, PASSWORD_RULES, NAME_RE, NEW_NAME_RE, NEW_NAME_RULE, Users, end_sessions, new_recovery_codes, password_problem, totp_check, totp_new_secret, totp_uri  # noqa: E402
from auth import CHECK_PREFIX, TEST_PREFIX  # noqa: E402
import audit_chain  # noqa: E402
import audit_checkpoint  # noqa: E402
import audit_queue  # noqa: E402
import audit_verifier  # noqa: E402
import decoy_names  # noqa: E402
import first_administrator  # noqa: E402
import people  # noqa: E402
import signup_conflicts  # noqa: E402
from system_alerts import KEPT_NAMES  # noqa: E402

CHECK_NAMES = (TEST_PREFIX, CHECK_PREFIX)      # names kept for the checks and the security retest

ME = "manage script"                           # who an entry written here names
OWN_WORK = people.SYSTEM | {ME, *KEPT_NAMES, *audit_queue.ACTORS.values()}      # who else writes entries of its own, no account
# entries of that work whose target (days, a file) could be read as a sign-in name
NO_NAME = (audit_chain.RETENTION_EVENT, audit_checkpoint.CHECKPOINT_EVENT, "backup_signed")

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "users.json")
users = Users(PATH)


def audit(event, name, detail):
    """Account changes made here go in the audit log like the Admin page's (audit 2026-11-27, 5-12): the same events,
    made by the "manage script" on the server, never a password or a key."""
    import auth
    log = auth.Audit(os.path.join(os.path.dirname(PATH), "audit.log"))
    log.add(event, user=ME, target=name, detail=detail, ip="", ua="manage_users")
    if log.failing:
        print("WARNING: the audit entry could not be written: check the disk.")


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


SETTLE_S = 2
LOST = "not kept: something else saved the accounts at the same moment (manage_users.py)"


def settled(*changes):
    """Look again after a moment. Each change: (name, holds(the account, {} when it is gone), entry(words) in the audit log).
    A service still running an older version does not know the accounts' lock, and could write the copy it had read back over
    this change. The change's own entry is written before this wait, so a stop here leaves none out; a lost one gets a second."""
    time.sleep(SETTLE_S)
    lost = [entry for name, holds, entry in changes if not holds(users.get(name) or {})]
    for entry in lost:
        entry(LOST)
    if lost:
        sys.exit("NOT DONE: something else saved the accounts at the same moment and this change is lost. Run the command again.")


def setup_mfa(name, entry=None):
    """entry(words): the change's audit entry (none for a new account: add writes its own)."""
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
    with users.lock:
        users._load(); need(name)                           # deleted while the code was typed: said in words
        u = users.data["users"][name]
        u.update(totp=secret, totp_last=None, recovery=hashes)
        end_sessions(u)
        users.save()
    if entry:
        entry("authenticator set up again on the server (manage_users.py)")
    print("\nRecovery codes (each works once if the phone is lost). Store them somewhere safe; they are not shown again:")
    for c in codes:
        print("   ", c)

    def lost(words):
        print("\nThe recovery codes above are NOT valid.")
        if entry:
            entry(words)
    settled((name, lambda u: u.get("totp") == secret, lost))


def need(name, exists=True):
    if not NAME_RE.match(name or "") or (not exists and not NEW_NAME_RE.match(name or "")):
        sys.exit(f"Names: {NEW_NAME_RULE}.")
    if exists and not users.get(name):
        sys.exit(f"No account {name}.")
    if not exists and any(n.lower() == name.lower() for n in users.all()):
        sys.exit(f"Account {name} already exists.")
    if not exists and name.lower() in (*KEPT_NAMES, *people.SYSTEM):
        sys.exit("That name is kept for Looking Glass itself. Choose another.")
    decoys = decoy_names.Store()
    decoys.path = os.path.join(os.path.dirname(users.path), decoy_names.FILE)
    if not exists and decoys.holds(name):
        sys.exit("That is a decoy name, which must belong to nobody (LG Activity, Access locks). Choose another, or remove it there first.")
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


def own_user():
    """Another user (root too) would leave a file the service cannot read (as unlock_signin.py)."""
    if os.geteuid() != os.stat(os.path.dirname(PATH)).st_uid:
        sys.exit("Refused: run this as Looking Glass's own user (the owner of data/), so the files stay its own.")


def may_be_first(name):
    if name not in first_administrator.admins(users.data) or not users.data["users"][name].get("totp"):
        sys.exit(f"{name} is not an active administrator with an authenticator app. Nothing changed.")


def confirm(name, what):
    print(what)
    try:
        typed = input(f"Type {name} to go on: ").strip()
    except (EOFError, KeyboardInterrupt):
        typed = ""
    if typed != name:
        sys.exit("Not confirmed. Nothing changed.")


def set_first(name, old, change=None, done=None):
    """Give the mark to name; change() alters the account that had it, in the same save, and done() writes that change's
    entry and returns it as settled() takes it. Everything is read and checked again first: the web, or another run of this
    script, may have changed the file while the name was typed."""
    with users.lock:
        users._load()
        may_be_first(name)
        if first_administrator.name_of(users.data) != old:
            sys.exit("The first administrator was changed meanwhile. Nothing changed here: run it again.")
        if change:
            change()
        users.data[first_administrator.KEY] = name
        users.save()
    if old:
        audit("first_admin_moved", old, "the mark was given to another administrator (manage_users.py)")
    audit("first_admin_set", name, "chosen on the server (manage_users.py)")
    settled((name, lambda _u: first_administrator.name_of(users.data) == name, lambda words: audit("first_admin_set", name, words)),
            *([done()] if done else []))
    print(f"{name} is now the first administrator.")


def show_first(quiet):
    users._load()
    first = first_administrator.name_of(users.data)
    if quiet:                                           # deploy/update.sh: its output is kept, so no sign-in names
        print(first_administrator.nobody(users.data) or first_administrator.stuck(users.data) or "The first administrator is marked.")
        return
    if first:
        print(f"First administrator: {first} ({users.data['users'][first].get('status')}). Only this script can remove or "
              "change this account.")
        return
    print("No first administrator is marked, so nobody is protected. The active administrators:")
    day = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t)) if isinstance(t, (int, float)) else "unknown"  # noqa: E731
    for n in first_administrator.admins(users.data):
        u = users.data["users"][n]
        print(f"  {n:20s} created {day(u.get('created'))}  approved by {u.get('approved_by') or 'nobody'}")
    print("You decide which one: manage/manage_users.py first NAME")


def free_first(name):
    """The marked account is disabled or waiting (an older version did that): active again, nothing else changes."""
    status = users.get(name).get("status")
    if not users.get(name).get("totp"):
        sys.exit(f"{name} has no authenticator app. Run mfa {name} first, then this again. Nothing changed.")
    confirm(name, f"{name} is the first administrator, and the account is {status}. It becomes active again.")
    with users.lock:
        users._load()
        if not first_administrator.stuck(users.data) or first_administrator.name_of(users.data) != name:
            sys.exit("The account was changed meanwhile. Nothing changed here: run it again.")
        u = users.data["users"][name]
        u["status"] = "active"
        u.pop("status_before", None)
        users.save()
    audit("user_restore", name, f"{status} -> active on the server (manage_users.py)")
    settled((name, lambda u: u.get("status") == "active", lambda words: audit("user_restore", name, words)))
    print(f"{name} is active again and can sign in.")


def choose_first(name):
    need(name)
    old = first_administrator.name_of(users.data)
    if name == old and first_administrator.stuck(users.data):
        free_first(name); return
    may_be_first(name)
    if name == old:
        print(f"{name} is the first administrator already."); return
    confirm(name, f"{name} becomes the first administrator" + (f" instead of {old}, who loses the protection." if old else ".")
            + " Nobody can remove this account on the platform, only this script can.")
    set_first(name, old)


def names_nobody(r):
    """Whether an audit entry is Looking Glass's own work and about no account. Everything a page or a visitor caused has an
    address, a failed sign-in under a name that never existed too, so an account called like one of OWN_WORK is seen."""
    about = str(r.get("target") or "")
    return r.get("user") in OWN_WORK and not r.get("ip") and (r.get("event") in NO_NAME or not NAME_RE.match(about))


def log_names_nobody():
    """Whether the audit log shows that no account was ever here: there is none yet, or it is whole by its own check, has no
    older part, and no entry names an account. What cannot be read or checked shows nothing."""
    data = os.path.dirname(users.path)
    if not any(os.path.lexists(os.path.join(data, n)) for n in ("audit.log", "audit.log.1", "audit.head", "audit_archive")):
        return True
    bad = []
    try:
        chain = audit_chain.Chain(os.path.join(data, "audit.log"))
        if os.path.lexists(chain.dir) and os.listdir(chain.dir):
            return False
        v = chain.verify()
        entries = [audit_verifier.entry(line) for line in chain.lines(bad)]
        whole = v["ok"] and audit_verifier.word(v) == "whole" and v["head_file"] and not v["removed_archives"] and not bad
        return bool(whole and entries) and all(r is not None and names_nobody(r) for r in entries)
    except Exception:                                   # whatever stops the check: then it did not say that nobody was here
        return False


def nobody_yet():
    """No account was ever here: the accounts' file (read under users.lock) names none, no deleted one and no first
    administrator, and the audit log names none either. A missing or empty file alone can be a lost or an emptied one."""
    known = users.unread or any(users.data.get(k) for k in ("users", "deleted_names", first_administrator.KEY))
    return not known and log_names_nobody()


def keep_last(name):
    if first_administrator.admins(users.data) == [name]:
        sys.exit("This is the last administrator: give another account the admin role first. Nothing changed.")


def successor(a, name, what):
    """Before `name` stops being an administrator here: "" when it is an ordinary account; the new first administrator
    (--first NEW, confirmed) when it is the first one. The last administrator is always kept."""
    new = a[a.index("--first") + 1] if "--first" in a[:-1] else ""
    if name != first_administrator.name_of(users.data):
        if "--first" in a:
            sys.exit(f"--first is only for the first administrator, and {name} is not. Nothing changed.")
        keep_last(name)
        return ""
    if not new or new == name:
        sys.exit(f"{name} is the first administrator. Move the mark first (first NEW), or in one step: add --first NEW, "
                 "an active administrator. Nothing changed.")
    need(new)
    may_be_first(new)
    confirm(name, f"{name} is the first administrator. {new} becomes the first administrator, then {name} {what}.")
    return new


def main(a):
    if not a or a[0] in ("-h", "--help", "help"):
        print(HELP); return
    cmd = a[0]
    users._load()
    if users.unread:
        sys.exit(f"The accounts file cannot be read ({users.unread}). Nothing changed: see Accounts file in docs/TROUBLESHOOTING.md.")
    if cmd == "list":
        first = first_administrator.name_of(users.data)
        for n, u in sorted(users.all().items()):
            print(f"  {n:20s} {u.get('role', LOWEST_ROLE):10s} MFA {'on ' if u.get('totp') else 'OFF'}  recovery codes left: {len(u.get('recovery', []))}" + ("  first administrator" if n == first else ""))
        return
    if cmd not in ("add", "passwd", "mfa", "passkeys", "first", "role", "remove"):
        print(HELP); return
    name = a[1] if len(a) > 1 else ""
    if cmd == "first" and name in ("", "--quiet"):          # only reads, like list: anyone who can read the accounts
        show_first(quiet=bool(name)); return
    own_user()
    if cmd == "add":
        need(name, exists=False)
        reuse = reserved(name)
        if reuse and "--reuse-name" not in a:
            sys.exit(f"{name} belonged to a deleted account; its findings, notes and audit history still name it. "
                     "Choose another name, or add --reuse-name if this is the same person.")
        role = "admin" if "--admin" in a else LOWEST_ROLE   # "viewer" was renamed "external"
        pw = ask_password(name)                             # asked first: no password given, the name stays reserved
        released = first = False
        try:
            # read users.json again (reserved() loads it): the web may have changed it while the password was typed,
            # and saving the earlier copy would undo that; a name no longer listed is not removed again
            with users.lock:
                users._load()
                first = role == "admin" and nobody_yet()
                released = reuse and reserved(name)
                if released:
                    users.data["deleted_names"].remove(name.lower())
                # a mark left from an account of that name that is gone is not the new account's: first NAME gives one
                stale = users.data.get(first_administrator.KEY) == name
                if stale:
                    users.data.pop(first_administrator.KEY)
                if first:
                    users.data[first_administrator.KEY] = name      # as the setup code does: no other administrator can remove them
                if released or stale or first:
                    users.save()
                users.set_password(name, pw, role, made_by="server")
            print(f"Account {name} ({role}) created.")
            setup_mfa(name)
        except (SystemExit, KeyboardInterrupt, EOFError, OSError) as stop:
            # no authenticator confirmed (or a stop before it): the account goes again, never left with a password and
            # no second factor (external review, 2026-11-12); a name released here is reserved again (Ponytail B09-1,
            # 2026-12-15). One fresh read of users.json, both changes, one save: nothing the web wrote is undone.
            with users.lock:
                if released:
                    reserve(name)                           # reads users.json afresh
                else:
                    users._load()
                users.data["users"].pop(name, None)
                if first:
                    users.data.pop(first_administrator.KEY, None)
                users.save()
            sys.exit(("Authenticator not confirmed" if isinstance(stop, SystemExit) else f"Stopped ({type(stop).__name__})")
                     + f": account {name} was not kept. Run add again.")
        users._load()
        if first and first_administrator.name_of(users.data) == name:      # one entry says both: made here, and marked
            audit("first_admin_set", name, "created on the server (manage_users.py), role admin, before any other account")
            print(f"{name} is the first administrator: nobody can remove this account on the platform, only this script can.")
        else:
            audit("registered", name, f"created on the server (manage_users.py), role {role}")
        if role == "admin" and not first_administrator.name_of(users.data):
            print(f"No first administrator is marked yet. To protect this account: first {name}")
    elif cmd == "passwd":
        need(name)
        pw = ask_password(name)
        with users.lock:
            users._load(); need(name)                       # deleted while it was typed: never made again
            users.set_password(name, pw)
            now = users.data["users"][name]["hash"]
        audit("password_reset", name, "password set on the server (manage_users.py)")
        settled((name, lambda u: u.get("hash") == now, lambda words: audit("password_reset", name, words)))
        print("Password changed; the account's sessions have ended.")
    elif cmd == "mfa":
        need(name); setup_mfa(name, lambda words: audit("user_reset_mfa", name, words))
        print("Authenticator set up; the account's sessions have ended.")
    elif cmd == "passkeys":
        need(name)
        import passkeys
        try:
            n = passkeys.Store(os.path.join(os.path.dirname(PATH), "passkeys.json")).reset(name)
        except passkeys.Unreadable as e:
            sys.exit(str(e))
        with users.lock:
            users._load(); need(name)
            u = users.data["users"][name]
            end_sessions(u); users.save()
            mark = u["sessions_mark"]
        audit("passkeys_reset", name, f"{n} passkey(s) removed on the server (manage_users.py)")
        settled((name, lambda u: u.get("sessions_mark") == mark, lambda words: audit("passkeys_reset", name, words)))
        print(f"{n} passkey(s) removed; the account's sessions have ended.")
    elif cmd == "first":
        choose_first(name)
    elif cmd == "role":
        need(name)
        import json as _json
        rp = os.path.join(os.path.dirname(PATH), "roles.json")
        known = set(_json.load(open(rp))) if os.path.exists(rp) else {"external", "analyst", "researcher", "management", "admin"}
        if len(a) < 3 or a[2] not in known:
            sys.exit("role NAME " + "|".join(sorted(known)))
        new = successor(a, name, f"gets the role {a[2]}") if a[2] != "admin" else ""
        old = users.get(name).get("role", LOWEST_ROLE)

        def role_done():
            audit("user_role", name, f"{old} -> {a[2]}")
            return name, lambda u: u.get("role") == a[2], lambda words: audit("user_role", name, f"{old} -> {a[2]} {words}")
        if new:
            set_first(new, name, lambda: users.data["users"][name].update(role=a[2]), role_done)
        else:
            with users.lock:
                users._load()
                if a[2] != "admin":
                    keep_last(name)
                users.data["users"][name]["role"] = a[2]; users.save()
            settled(role_done())
        print(f"{name} is now {a[2]}.")
    elif cmd == "remove":
        need(name)
        new = successor(a, name, "is deleted")
        mail = []                                  # keep_email's answer: (words, dropped count)

        def delete():
            reserve(name)                          # reads users.json afresh, so before the changes
            mail.extend(keep_email(name, users.data["users"].get(name) or {}))
            users.data["users"].pop(name, None)

        def delete_done():
            note, purged = mail
            audit("user_delete", name, "removed on the server (manage_users.py)" + note)
            if purged:
                audit("deleted_emails_purged", "", signup_conflicts.purge_words(purged))
            return name, lambda u: not u, lambda words: audit("user_delete", name, words)
        if new:
            set_first(new, name, delete, delete_done)
        else:
            with users.lock:
                users._load(); keep_last(name)
                delete(); users.save()
            settled(delete_done())
        print(f"Account {name} removed; its sessions have ended. The name stays reserved"
              + ("; its e-mail address is kept as a keyed hash, so a sign-up with it makes no account." if "keyed hash" in mail[0] else "."))


if __name__ == "__main__":
    main(sys.argv[1:])
