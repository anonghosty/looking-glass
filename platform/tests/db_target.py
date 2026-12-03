# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where a check may connect: the ONE place every check and test helper asks for the database's host and port and the
running service's port. The checks ship to other teams, and on a production computer a check that guessed would reach
that computer's live database or service. So:

  nothing set      MONGO_HOST and MONGO_PORT (or LG_PORT for the service) not set in the environment or in .env: no
                   default is ever used. A check that needs the database or the service is SKIPPED (exit SKIP_EXIT, 77,
                   one line saying why; with LG_NO_SKIP=1 the suite counts that as a failure), and the in-process
                   checks get the no-database stub (lg_no_db_fast.py).
  a live port      MONGO_PORT 27017 (MongoDB's standard port) or LG_PORT 5000 / 5001 (Looking Glass's standard ports),
                   set explicitly, or a request to such a port on this computer; and ANY port read from the installed
                   platform's own .env (not the environment), whatever its number: REFUSED (exit REFUSED_EXIT, 3, counted
                   as a FAILURE by tests/run_all_checks.sh, never as a skip), unless LG_TEST_SYSTEM=1 says this computer
                   holds no live data. refusal() is the one rule.
  LG_LIVE_READONLY=1  a narrower switch for go-live: honoured only by the checks named in LIVE_READONLY_CHECKS, and only
                   when the check's own source holds no database write call (writes_in()); every other check still
                   refuses the live ports with it set.

    import db_target
    host, port = db_target.mongo()                 # or exits (77 nothing set, 3 refused)
    t = db_target.mongo(need=False)                # None when nothing is set (the caller uses no database)
    port = db_target.web_port()                    # LG_PORT, or exits the same way
    why = db_target.refusal("MONGO_PORT", 27017)   # "" when allowed, else the refusal in words

Only the standard library; no connection is ever made here."""
import io
import os
import re
import sys
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)

SKIP_EXIT = 77            # nothing set: the check cannot run here (run_all_checks.sh: skipped; failed with LG_NO_SKIP=1)
REFUSED_EXIT = 3          # a live port refused: run_all_checks.sh counts every exit but 0 and 77 as a FAILURE
LIVE_PORTS = {"MONGO_PORT": {27017: "MongoDB's standard port, where a live database usually runs"},
              "LG_PORT": {5000: "Looking Glass's standard port, where a live service usually runs",
                          5001: "Looking Glass's second standard port, where a live service usually runs"}}
TEST_SYSTEM = "LG_TEST_SYSTEM"          # =1: this computer holds no live data (a test system)
LIVE_READONLY = "LG_LIVE_READONLY"      # =1: the go-live read-only checks below may read a live database

# ------------------------------------------------------------------------------------------------------------------
# LIVE_READONLY_CHECKS: the checks LG_LIVE_READONLY=1 lets read a live database (report-only), by file name. The two
# data-guard checks; the go-live tooling (r13) adds its smoke checks here, by name. A name here is honoured only while
# its source holds no database write call (writes_in()).
LIVE_READONLY_CHECKS = (
    "check_field_classes.py",
    "check_never_mask.py",
    "check_front_door_not_local.py",        # the front door is never "this computer" (go-live smoke, reads only)
    # r13 smoke checks: added by the go-live tooling
)
# ------------------------------------------------------------------------------------------------------------------

# database write calls (pymongo's names, and the shell's), looked for in a check's code (not its comments)
WRITE_CALLS = frozenset("""insert_one insert_many update_one update_many replace_one delete_one delete_many
bulk_write drop drop_collection drop_database drop_index drop_indexes create_collection create_index create_indexes
create_search_index create_search_indexes rename find_one_and_delete find_one_and_replace find_one_and_update
createUser dropUser dropDatabase""".split())
DOCS = ' See "Two switches for the test suite" in docs/OPERATIONS.md.'   # ends every refusal
WRITE_STRINGS = ("$out", "$merge", "createUser", "dropDatabase", "dropUser")


def _dotenv(base=None):
    """KEY=value lines of <platform>/.env (no library: a quoted value unquoted, comments and blank lines skipped)."""
    out = {}
    try:
        with open(os.path.join(base or PLATFORM, ".env"), encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                if s.startswith("export") and s[6:7].isspace():
                    s = s[6:].lstrip()
                k, v = s.split("=", 1)
                v = v.strip()
                out[k.strip()] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v
    except OSError:
        pass
    return out


def setting(name, base=None):
    """The environment's value, else .env's; "" when neither sets it. Never a default."""
    return setting_from(name, base)[0]


ENVIRONMENT = "the environment"


def setting_from(name, base=None):
    """(value, where it came from): ENVIRONMENT, or the path of the installed platform's .env it was read from; ("", "")
    when neither sets it."""
    v = os.environ.get(name)
    if v is not None and v.strip():
        return v.strip(), ENVIRONMENT
    v = str(_dotenv(base).get(name) or "").strip()
    return (v, os.path.join(base or PLATFORM, ".env")) if v else ("", "")


def _caller(caller):
    return os.path.abspath(caller or (sys.argv[0] if sys.argv and sys.argv[0] else ""))


def writes_in(path):
    """[(name, line)] of the database write calls in the code of the file at path (comments left out): a NAME of
    WRITE_CALLS followed by "(", or a string holding one of WRITE_STRINGS. Unreadable or not Python: [("unreadable", 0)]."""
    try:
        with open(path, encoding="utf-8") as fh:
            src = fh.read()
        toks = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (OSError, SyntaxError, tokenize.TokenError, UnicodeDecodeError):
        return [("unreadable", 0)]
    found = []
    for i, t in enumerate(toks):
        if t.type == tokenize.NAME and t.string in WRITE_CALLS:
            j = i + 1
            while j < len(toks) and toks[j].type in (tokenize.NL, tokenize.COMMENT):
                j += 1
            prev = toks[i - 1].string if i else ""
            before = toks[i - 2].string if i > 1 else ""
            if j < len(toks) and toks[j].string == "(" and prev == "." and not (t.string == "rename" and before == "os"):
                found.append((t.string, t.start[0]))
        elif t.type == tokenize.STRING and any(w in t.string for w in WRITE_STRINGS):
            found.append((next(w for w in WRITE_STRINGS if w in t.string), t.start[0]))
    return found


def refusal(kind, port, caller=None, source=ENVIRONMENT):
    """THE rule for a live port: "" when this check may use kind (MONGO_PORT or LG_PORT) = port, else the refusal in
    plain words. (The one place where the rule for a live port is decided.) Live: MongoDB's and Looking Glass's
    standard ports (LIVE_PORTS), and ANY port read from an installed platform's own settings (source: a .env file,
    not the environment), whatever its number. Allowed all the same with LG_TEST_SYSTEM=1, or with LG_LIVE_READONLY=1
    for a check named in LIVE_READONLY_CHECKS whose code holds no database write."""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return f"{kind} is {port!r}, not a port number: refused.{DOCS}"
    what = LIVE_PORTS.get(kind, {}).get(port)
    from_file = bool(source) and source != ENVIRONMENT
    if not what and not from_file:
        return ""
    if os.environ.get(TEST_SYSTEM) == "1":
        return ""
    head = (f"{kind} {port} comes from {source} (an installed platform's own settings, treated as live)" if from_file
            else f"{kind} is {port} ({what})")
    if os.environ.get(LIVE_READONLY) == "1":
        path = _caller(caller)
        name = os.path.basename(path)
        if name in LIVE_READONLY_CHECKS:
            w = writes_in(path)
            if not w:
                return ""
            return (f"{head} and {name} holds a database write ({w[0][0]} at line {w[0][1]}): "
                    f"refused under {LIVE_READONLY}=1, which lets read-only checks only.{DOCS}")
        return (f"{head}: refused. {LIVE_READONLY}=1 is honoured only by "
                f"{', '.join(LIVE_READONLY_CHECKS)}; set {TEST_SYSTEM}=1 only on a machine that holds no live data.{DOCS}")
    return f"{head}: refused. Set {TEST_SYSTEM}=1 only on a machine that holds no live data.{DOCS}"


def refuse(why):
    """Say why in one line and stop with REFUSED_EXIT (a failure, never a skip)."""
    print(f"REFUSED: {why}")
    sys.stdout.flush()
    sys.exit(REFUSED_EXIT)


def skip(why):
    print(f"SKIPPED: {why}")
    sys.stdout.flush()
    sys.exit(77)            # SKIP_EXIT, written out so tests/check_suite_split.py sees the skip counted


NOT_SET_DB = ("MONGO_HOST and MONGO_PORT are not set, so this check uses no database. Set both to a test database "
              "(never a live one) to run it.")
NOT_SET_WEB = ("LG_PORT is not set, so no running service is asked. Set it to a test service's port (never a live "
               "one) to run this check.")


def mongo(need=True, caller=None, base=None):
    """(host, port) of the database this check may use. Nothing set: None when need is False, else SKIPPED (exit 77).
    A live port (refusal()): REFUSED (exit 3)."""
    host, (port, source) = setting("MONGO_HOST", base), setting_from("MONGO_PORT", base)
    if not host or not port:
        if need:
            skip(NOT_SET_DB)
        return None
    why = refusal("MONGO_PORT", port, caller, source)
    if why:
        refuse(why)
    return host, int(port)


def web_port(need=True, caller=None, base=None):
    """LG_PORT of the running service this check may ask. Nothing set: None when need is False, else SKIPPED (exit 77).
    A live port: REFUSED (exit 3)."""
    port, source = setting_from("LG_PORT", base)
    if not port:
        if need:
            skip(NOT_SET_WEB)
        return None
    why = refusal("LG_PORT", port, caller, source)
    if why:
        refuse(why)
    return int(port)


def url_refusal(url, caller=None):
    """"" when url may be asked, else the refusal: a URL on this computer at a live service port (5000, 5001)."""
    m = re.match(r"^\w+://(?:\[::1\]|localhost|127\.[0-9.]+)(?::(\d+))?(?:/|$)", str(url or ""))
    if not m or not m.group(1):
        return ""
    why = refusal("LG_PORT", int(m.group(1)), caller)
    return why.replace("LG_PORT is", f"{url.split('/')[2]} is at port", 1) if why else ""
