# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The on/off settings of .env that switch a protection, read by one rule (2026-12-21: IMAP_VERIFY_TLS=true with a
comment behind it was read as off).

Each has the words that mean on and off, what it is when not set, and its safe side: a value that is none of its words
counts as the safe side and is named in the log and by the bell (problems). The same file is in database/ and
platform/, kept identical (platform/tests/check_switches.py). MONGO_TLS and what goes with it: db_connect.py, which
refuses to connect instead. Standard library only.
"""
import os

ON, OFF = ("1", "true", "yes", "on"), ("0", "false", "no", "off")
# name: (when not set, the safe side, words for on, words for off); the first word is the one to write
SWITCHES = {
    # the pipeline's .env
    # no choice any more (2026-12-22): off, the mailbox is not read (mail_sources.py) and the bell says so
    "IMAP_VERIFY_TLS": (True, True, ("true",) + ON, ("false",) + OFF),
    # the platform's .env
    "MFA_REQUIRED": (True, True, ON, ("0",)),
    "REGISTRATION": (True, False, ON, OFF),
    "DATA_ACCESS_LOG": (True, True, ON, ("0",)),
    "DBSC": (True, True, ("on",) + ON, ("off",) + OFF),
    "PUBLIC_DEMO": (False, True, ON, OFF),
    # on is the safe side: behind a proxy, off makes every visitor look like this computer (proxy_guard.py)
    "TRUST_PROXY": (False, True, ON, OFF),
    "ALLOW_INSECURE_REMOTE_LOGIN": (False, False, ("1",), OFF),
    "CSP_REPORT_ONLY": (False, False, ("1",), OFF),
    # on, addresses are locked by it: only when plainly asked for
    "ABUSE_LOCK": (False, False, ("1",), OFF),
    # on, the administrators' bell tells of attack stories: only when plainly asked for
    "ACTIVITY_BELL": (False, False, ("1",), OFF),
    # these two tighten, but bind every name under the domain: only when plainly asked for
    "HSTS_INCLUDE_SUBDOMAINS": (False, False, ("1",), OFF),
    "HSTS_PRELOAD": (False, False, ("1",), OFF),
}
SPACES_OK = ("IMAP_VERIFY_TLS", "DBSC")       # spaces inside quotes were always dropped for these two only
PIPELINE = ("IMAP_VERIFY_TLS", "MAIL_AUTH")
PLATFORM = tuple(n for n in SWITCHES if n not in PIPELINE)


def read(name, value):
    """(on, clear) for this value of the setting; clear is False when the value is none of its words."""
    unset, safe, on_words, off_words = SWITCHES[name]
    v = str("" if value is None else value).lower()
    if not v.strip():
        return unset, True
    if name in SPACES_OK:
        v = v.strip()
    if v in on_words:
        return True, True
    return (False, True) if v in off_words else (safe, False)


def on(name, env=None):
    return read(name, (os.environ if env is None else env).get(name))[0]


def plainly_on(name, env=None):
    """True only when the value is written as on: for evidence, which an unclear value must not count towards."""
    return read(name, (os.environ if env is None else env).get(name)) == (True, True)


def mail_auth(value):
    """(mode, clear) of MAIL_AUTH: log (when not set), enforce or off. A value that is none of its words counts as
    enforce: whoever wrote one asked for a check, and what is held back wrongly can be released, while a forged report
    that was let in cannot be taken back. Only "log" with a comment behind it stays log (not clear, so it is named);
    "off" with one counts as enforce."""
    v = str("" if value is None else value).strip().lower() or "log"
    if v in ("off", "0", "false", "no"):
        return "off", True
    if v in ("enforce", "block", "on"):
        return "enforce", True
    return ("log" if v.partition("#")[0].strip() == "log" else "enforce"), v == "log"


def problems(names, env=None):
    """One sentence for each of these settings whose value is not clear (never the value itself)."""
    env, out = os.environ if env is None else env, []
    for name in names:
        if name == "MAIL_AUTH":
            mode, clear = mail_auth(env.get(name))
            if not clear:
                out.append(f"MAIL_AUTH is neither log, enforce nor off, so it counts as {mode}: write one of the three")
            continue
        if name == "IMAP_VERIFY_TLS" and (env.get("MAIL_PROVIDER") or "imap").strip().lower() != "imap":
            continue
        is_on, clear = read(name, env.get(name))
        if not clear:
            _, _, on_words, off_words = SWITCHES[name]
            write = "remove the line or write IMAP_VERIFY_TLS=true" if name == "IMAP_VERIFY_TLS" else (
                f"write {name}={on_words[0]} or {name}={off_words[0]}")
            out.append(f"{name} is neither on nor off, so it counts as {'on' if is_on else 'off'}: {write}")
    return out
