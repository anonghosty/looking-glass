#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The checks' made-up accounts carry the reserved test names, and the checks that run the app in-process run it on a
temporary copy of the platform (2026-11-29: earlier checks wrote "grace" and "daniel" into the real audit log of every
installation that ran the suite; tests/check_left_no_trace.py catches such a record afterwards, this catches the code
that would write one).

A source check over tests/*.py (read as text, never run). Each FAILS with file:line:
1. A call that makes a session or an account, adds an audit entry or writes a copy seal with a name, and the name is
   written in the file and is not a reserved test name:
  - <sessions>.create(NAME, ...)                     (auth.Sessions; also auth.Sessions(...).create)
  - <audit>.add(EVENT, user=NAME, ...)               (auth.Audit: AUTH["audit"], audit, Au, aud.., auth.Audit(..).add)
  - <users>.data["users"][NAME] = ..., <users>.data["users"].setdefault(NAME, ...), <users>.add(NAME, ...),
    <users>.set_password(NAME, ...)
  - {"users": {NAME: ...}}, {"users": ACC} (ACC a dict literal, or a dict comprehension, in the file)
  - <sealer>.write({"user": NAME, ...}), <chain>.append({"user": NAME, ...})   (insider.Sealer, audit_chain.Chain)
  - lg_inproc.accounts(A, auth, tmp, PREFIX, ...)    (its accounts are PREFIX-<role>)
  - g.user = {"user": NAME, ...} (also flask.g.user, setattr(g, "user", ...), dict(...), X if c else None), and the
    acting user kept in a variable named who: who = {"user" or "u": NAME}, who["user"] = NAME, g.user = who
    (for these, NAME is also followed through a function's parameter: its default and what the file's calls of that
    function pass, call(..., user=NAME) or **dict(user=NAME); and through D["user"] of a dict D in the file)
   A name is looked up through assignments and through for-loops (and comprehensions) over tuple/list literals.
   A reserved name: a literal starting with lg-test- (auth.CHECK_PREFIX), the empty name (no person), the code's own
   names (CODE_NAMES: "Looking Glass", automation, ...), or an expression
   built from auth.CHECK_PREFIX (or a variable assigned from it). lg-selftest- (auth.TEST_PREFIX, the security retest's
   own accounts) only in the checks that test the retest's own path (SELFTEST_FILES); elsewhere it FAILS: use lg-test-.
   A name the file cannot tell (a function's parameter, a value read at run time) is not judged here.
2. A check that imports app in-process (import app, import app as X, from app import ..., importlib.import_module
   ("app")) calls lg_inproc.platform_copy( before that import (the earlier line), so every write lands in a temporary
   copy of the platform (COPY_FILES: the checks that make such a copy themselves). The call must always run: at module
   level (a statement of the module body, or of a top-level try/with block), never inside a function, a class, an
   if/loop/except branch or a conditional expression, where the import could run without it.
3. A check that imports app in-process names the running service's clients ("LookingGlass-checks",
   "LookingGlass-retest") only when CLIENT_FILES says why: an in-process record with that name would pass the no-trace
   guard as the service's own.
Names stay judged in the checks that run on a platform copy too: the owner's rule is lg-test-<random> for every
made-up name, the copy holds a copy of the real accounts (a made-up "daniel" can meet a real one there), and a later
edit that moves the import above platform_copy would make the name real again.
Each allow-list entry says why; an entry whose file exists but no longer needs it FAILS (take it off the list).
No database, no network.  Run: .venv/bin/python tests/check_test_names.py"""
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# the platform's own modules (a .py file at the platform's top): a check on a platform copy imports none before the copy
PLATFORM_MODULES = frozenset(n[:-3] for n in os.listdir(os.path.dirname(HERE)) if n.endswith(".py"))
CHECK_START, SELFTEST_START = "lg-test-", "lg-selftest-"
CLIENT_NAMES = ("LookingGlass-checks", "LookingGlass-retest")
# (file, name as written): why this name may stay. Keep it short: an entry is a promise the name never reaches real data.
# (file, name as written, text): the same, only where the finding's line holds that text (the one call or loop meant).
ALLOWED = {
    ("check_audit_checkpoint.py", "f'user{i}'"): "entries of a throwaway chain in a tempfile.mkdtemp() folder (its own Audit)",
    ("check_audit_checkpoint.py", "'later'"): "the same throwaway chain: one more entry after a checkpoint",
    ("check_first_administrator.py", "'manage script'", '"user_delete"'): "the name manage_users.py gives itself in the audit log: the first-day question must know "
                                                                         "its entries, in the check's own log in its temporary folder",
    ("check_fix_b02.py", "'a'"): "audit_checkpoint._CliAudit of a folder under the check's own temporary folder",
    ("check_fix_b02.py", "f'u{i}'"): "the same temporary _CliAudit: a busy log after the first checkpoint",
    ("check_tried_names.py", "'example-person'"): "an ordinary sign-in the names of an attack must respect (an lg-test- name "
                                                  "is passed over as a self-test), in the check's own log in its temporary folder",
    ("check_system_alerts.py", "'someone'"): "an ordinary account the reserved-names alert must NOT list (an lg-test- "
                                             "name would be listed), in the check's temporary users.json only",
    ("check_cov_auth_routes.py", "'cov-new'"): "a sign-up name (sign-up refuses lg-test-*), written only into the "
                                               "check's temporary users.json (tempfile.mkdtemp)",
    # people whose entries must count as the platform's own (tabs, key figures, per address, control checks): lg-test-*
    # entries are self-test entries the portal hides; written only to the temporary audit log of its platform copy
    ("check_auditor_portal.py", "'made-up-person'"): "an entry that must count as the platform's own (the portal hides lg-test-*)",
    ("check_auditor_portal.py", "'made-up-admin'"): "an entry that must count as the platform's own (the portal hides lg-test-*)",
    ("check_auditor_portal.py", "'made-up-analyst'"): "an entry that must count as the platform's own (the portal hides lg-test-*)",
    ("check_auditor_portal.py", "'x'"): "the same rows' second person (the portal hides lg-test-*), temporary audit log",
    ("check_cov_audit_portal.py", "'made-up-reader'"): "entries that must count as people's own in the overview's figures (it leaves lg-test-* out), temporary audit log",
    ("check_stored_text.py", "'made-up-one'"): "entries that must count as people's own, temporary audit log (the page and the bell leave lg-test-* out)",
    ("check_stored_text.py", "'made-up-two'"): "entries that must count as people's own, temporary audit log (the page and the bell leave lg-test-* out)",
    ("check_stored_text.py", "'made-up-three'"): "entries that must count as people's own, temporary audit log (the page and the bell leave lg-test-* out)",
    ("check_stored_text.py", "'made-up-@@'"): "the same log's damaged entries: the name whose bytes are spoiled",
    ("check_fix_b02.py", "'b02-grace'"): "the portal must list these 60 entries by name (lg-test-* would be hidden as the "
                                         "checks' own); a temporary audit log and a stand-in Users",
    ("check_fix_b02.py", "'b02-rachel'"): "the same 60 entries' second person, temporary audit log and stand-in Users",
    # the wrong-codes bell leaves out the checks' own lg-test-* accounts (system_alerts._wrong_codes): people's accounts
    # in a users.json of a tempfile.mkdtemp() folder, read by a stand-in Alerts, never the platform copy's
    ("check_account_alerts.py", "'acct-wrong'"): "a person's account the wrong-codes alert must name (not lg-test-*), "
                                                 "in a tempfile.mkdtemp() users.json",
    ("check_account_alerts.py", "'acct-told'"): "the same, told at sign-in; tempfile.mkdtemp() users.json",
    ("check_account_alerts.py", "'acct-few'"): "the same, too few wrong codes; tempfile.mkdtemp() users.json",
    ("check_account_alerts.py", "'acct-reset'"): "the same, a cancelled reset; tempfile.mkdtemp() users.json",
    ("check_auth_offline.py", "'chk-external'"): "a sign-up name (sign-up refuses lg-test-*), in the check's temporary "
                                                 "users.json of its platform copy",
}
# file: why its names are the very names under test (written only to that check's temporary stores)
NAMES_UNDER_TEST = {
    "check_trace_skips_checks.py": "Trace a leak's skip is the subject: people's names next to the old check names "
                                   "(lgsu-*, lgrr-*, lgsnq*) and the reserved prefixes, in a temporary Sealer and users.json",
    "check_left_no_trace_cases.py": "the guard's own cases: the temporary installation's real person must NOT be a reserved "
                                    "name (lg-test-* never counts as a person since 2026-11-29), so it is case-real-*, in "
                                    "a temporary users.json",
}
# the code's own names (people.SYSTEM and the audit chain's "Looking Glass"): never a made-up account
CODE_NAMES = {"looking glass", "looking-glass", "automation", "token", "schedule", "system", "lg-selftest"}
# file: why its lg-selftest- (auth.TEST_PREFIX) names are the security retest's own path under test
SELFTEST_FILES = {
    "check_auditor_portal.py": "tests auth.Audit.is_selftest (the tick that hides the retest's own entries) on the "
                               "temporary audit log of its platform copy",
    "check_cov_auth_units.py": "tests auth.Audit.is_selftest on a temporary audit log: the retest's entries hidden",
    "check_retest_reset.py": "tests retest_reset.py: the retest's own accounts and counters cleared after it ends",
    "check_accounts.py": "tests that the self-test's temporary accounts are never announced (system alerts)",
    "check_account_alerts.py": "tests the bell's alert for a retest account left active (system_alerts), in the "
                               "users.json of a tempfile.mkdtemp() folder",
    "check_retest_cleanup.py": "tests that security_retest.py removes its own lg-selftest-* accounts at its start and "
                               "when stopped, in the users.json of a stand-in platform in a temporary folder",
    "check_much_viewed.py": "tests that the self-test's accounts are not counted (much_viewed.saw), in memory, on no platform",
    "check_audit_tab_values.py": "tests that a self-test account's view of the sign-up conflicts writes no audit entry "
                                 "(auth.Audit.is_selftest, A3), on the temporary audit log of its platform copy",
}
# file: why it imports app without lg_inproc.platform_copy (claim checked by reading the file, 2026-11-29)
COPY_FILES = {
    "check_baseline_concurrency.py": "copies the whole platform into a temporary folder itself (shutil.copytree) and "
                                     "imports app from there",
    "check_past_days.py": "copies the whole platform into a temporary folder itself (shutil.copytree) and imports app "
                          "from there",
    "browser_checks.py": "its one app import (in the route check) comes right after lg_inproc.platform_copy in the same "
                         "block; app is imported nowhere else in the file",
    "check_arrive_holds.py": "its one app import (run_with_server, which check_arrive_logo_loop.py also uses) comes right "
                             "after lg_inproc.platform_copy in the same block; app is imported nowhere else in the file",
    "check_fix_b02.py": "platform_copy unless LG_B02_ROOT names another folder to test (a scratch copy); it refuses "
                        "LG_B02_ROOT naming this installation",
    "check_fix_r4.py": "platform_copy unless LG_R4_ROOT names another folder to test (a scratch copy); it refuses "
                       "LG_R4_ROOT naming this installation",
}
# file: why an in-process check names the running service's clients
CLIENT_FILES = {
    "check_auditor_portal.py": "tests auth.Audit.is_selftest: the retest's client name from this computer is hidden, "
                               "from outside it is not (temporary audit log of its platform copy)",
    "check_signin_watch.py": "tests that tries with names that do not exist, by the retest's client from this computer, "
                             "are listed only with the self-tests' tick (audit log in its own temporary folder)",
}
KINDS = {"Sessions": "sessions", "Audit": "audit", "Users": "users", "Sealer": "seals", "Chain": "chain"}


def terminal(node):
    """The last name of a receiver: sessions, A.AUTH["sessions"] -> sessions, self.audit -> audit."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
        return node.slice.value
    return ""


def is_users_key(node):
    """<anything>["users"]"""
    return isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == "users"


WHO_KEYS = ("user", "u")


def is_g(node):
    """g or flask.g (the request's signed-in user lives in g.user)"""
    return (isinstance(node, ast.Name) and node.id == "g") or (isinstance(node, ast.Attribute) and node.attr == "g")


def top_level_calls(body, name):
    """Lines of calls to NAME (f(...) or x.f(...)) that always run when the module is imported: in a statement of the
    module body itself or of a top-level try/with block (its body, a try's finally), never inside a function, a class,
    an if/loop/except branch, a lambda or a conditional expression (a if c else b, a and b)."""
    out = []

    def scan(node):
        if isinstance(node, (ast.Lambda, ast.IfExp, ast.BoolOp, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                             ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return
        if isinstance(node, ast.Call):
            f = node.func
            if (isinstance(f, ast.Attribute) and f.attr == name) or (isinstance(f, ast.Name) and f.id == name):
                out.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            scan(child)

    for st in body:
        if isinstance(st, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            # a try that catches errors may swallow a failed copy and go on with the live platform: its body does not
            # count then, only its finally (review 2026-11-29)
            out += top_level_calls((st.body if not st.handlers else []) + st.finalbody, name)
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            out += top_level_calls(st.body, name)
            for item in st.items:
                scan(item.context_expr)
        elif isinstance(st, (ast.Expr, ast.Assign, ast.AnnAssign, ast.AugAssign)):
            scan(st)
    return out


class File:
    def __init__(self, path):
        self.name = os.path.basename(path)
        self.tree = ast.parse(open(path, encoding="utf-8", errors="replace").read(), path)
        self.values, self.made = {}, {}                  # name -> [assigned expressions]; name -> classes it was made from
        self.inproc = set()                              # what lg_inproc is called in this file
        self.app_imports, self.copies, self.docstrings, self.platform_imports = [], [], set(), []
        self.params, self.funcs, self.keyed = {}, {}, {}  # param -> [defaults, call-site args]; def name -> [arg names];
        self.acting, calls = [], []                      # (name, key) -> [values of NAME[key] = ...]; (line, how, expr)
        loops = []
        for n in ast.walk(self.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                a = n.args
                pos = [x.arg for x in a.posonlyargs + a.args]
                self.funcs.setdefault(n.name, []).append((pos, [x.arg for x in a.kwonlyargs]))
                for arg, d in zip(pos[len(pos) - len(a.defaults):], a.defaults):
                    self.params.setdefault(arg, []).append(d)
                for arg, d in zip(a.kwonlyargs, a.kw_defaults):
                    if d is not None:
                        self.params.setdefault(arg.arg, []).append(d)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
                calls.append(n)
            if isinstance(n, ast.Assign):                # g.user = X, flask.g.user = X; who = {...}; who["user"] = X
                for t in n.targets:
                    if isinstance(t, ast.Attribute) and t.attr == "user" and is_g(t.value):
                        self.acting.append((n.lineno, "g.user", n.value, False))
                    elif isinstance(t, ast.Name) and t.id.lower() == "who":
                        self.acting.append((n.lineno, t.id, n.value, False))
                    elif (isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and isinstance(t.slice, ast.Constant)
                          and isinstance(t.slice.value, str)):
                        self.keyed.setdefault((t.value.id, t.slice.value), []).append(n.value)
                        if t.value.id.lower() == "who" and t.slice.value in WHO_KEYS:
                            self.acting.append((n.lineno, f"{t.value.id}[{t.slice.value!r}]", n.value, True))
            elif (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "setattr" and len(n.args) == 3
                  and is_g(n.args[0]) and isinstance(n.args[1], ast.Constant) and n.args[1].value == "user"):
                self.acting.append((n.lineno, "g.user", n.args[2], False))
        self.top_copies = sorted(top_level_calls(self.tree.body, "platform_copy"))
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if a.name == "lg_inproc":
                        self.inproc.add(a.asname or a.name)
                    if a.name == "app":
                        self.app_imports.append(n.lineno)
                    if a.name.split(".")[0] in PLATFORM_MODULES:
                        self.platform_imports.append(n.lineno)
            elif isinstance(n, ast.ImportFrom) and not n.level and n.module:
                if n.module == "app":
                    self.app_imports.append(n.lineno)
                if n.module.split(".")[0] in PLATFORM_MODULES:
                    self.platform_imports.append(n.lineno)
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    self._bind(t, n.value)
            elif isinstance(n, (ast.AnnAssign, ast.NamedExpr)) and n.value is not None:
                self._bind(n.target, n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                loops.append(n)
            elif isinstance(n, ast.Call):
                f = n.func
                if (isinstance(f, ast.Attribute) and f.attr == "platform_copy") or (isinstance(f, ast.Name) and f.id == "platform_copy"):
                    self.copies.append(n.lineno)
                elif (ast.unparse(f) in ("importlib.import_module", "__import__", "import_module") and n.args
                      and isinstance(n.args[0], ast.Constant) and n.args[0].value == "app"):
                    self.app_imports.append(n.lineno)
            if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body:
                first = n.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                    self.docstrings.add(id(first.value))
        for _ in range(2):                               # loops over loops' names: twice is enough for the checks
            for n in loops:
                for v in self.elements(n.iter):
                    self._bind(n.target, v)
        for c in calls:                                  # call(..., user="x"), call(..., **dict(user="x")): the params' values
            for pos, kwonly in self.funcs.get(c.func.id, []):
                for arg, v in zip(pos, [a for a in c.args if not isinstance(a, ast.Starred)]):
                    self.params.setdefault(arg, []).append(v)
                for kw in c.keywords:
                    if kw.arg in pos or kw.arg in kwonly:
                        self.params.setdefault(kw.arg, []).append(kw.value)
                    elif kw.arg is None:                 # **D: D a dict literal or dict(...) in the file
                        for k, v in self.dict_items(kw.value):
                            if k in pos or k in kwonly:
                                self.params.setdefault(k, []).append(v)

    def _bind(self, target, value):
        if isinstance(target, ast.Name):
            vals = self.values.setdefault(target.id, [])
            if not any(v is value for v in vals):
                vals.append(value)
            if isinstance(value, ast.Call):
                self.made.setdefault(target.id, set()).add(terminal(value.func))
        elif isinstance(target, (ast.Tuple, ast.List)):
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
                for t, v in zip(target.elts, value.elts):
                    self._bind(t, v)

    def elements(self, e, seen=frozenset()):
        """The items of a tuple/list/set literal, through names assigned from one and + of such; [] if not one."""
        if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
            return [x for x in e.elts if not isinstance(x, ast.Starred)]
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            return self.elements(e.left, seen) + self.elements(e.right, seen)
        if isinstance(e, ast.Name) and e.id not in seen:
            out = []
            for v in self.values.get(e.id, []):
                out += self.elements(v, seen | {e.id})
            return out
        return []

    def dicts(self, e, seen=frozenset()):
        """The dict literals (or dict comprehensions) an expression is, through names assigned from one."""
        if isinstance(e, (ast.Dict, ast.DictComp)):
            return [e]
        if isinstance(e, ast.Name) and e.id not in seen:
            out = []
            for v in self.values.get(e.id, []):
                out += self.dicts(v, seen | {e.id})
            return out
        return []

    def dict_items(self, e, seen=frozenset()):
        """[(str key, value)] of the dict(s) an expression is: {...}, dict(k=v), dict(X), X if c else Y, through names."""
        if isinstance(e, ast.Dict):
            return [(k.value, v) for k, v in zip(e.keys, e.values) if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        if isinstance(e, ast.IfExp):
            return self.dict_items(e.body, seen) + self.dict_items(e.orelse, seen)
        if isinstance(e, ast.Call) and isinstance(e.func, ast.Name) and e.func.id == "dict":
            out = [(kw.arg, kw.value) for kw in e.keywords if kw.arg]
            for a in e.args:
                out += self.dict_items(a, seen)
            return out
        if isinstance(e, ast.Name) and e.id not in seen:
            out = []
            for v in self.values.get(e.id, []) + self.params.get(e.id, []):
                out += self.dict_items(v, seen | {e.id})
            return out
        return []

    def leaves(self, e, seen=frozenset()):
        """The expressions a name can be, through assignments, loops, a function's defaults and the arguments its calls
        in this file pass (call(..., user="x")), NAME["k"] (the dicts NAME is, NAME["k"] = ...) and X if c else Y."""
        if isinstance(e, ast.IfExp):
            return self.leaves(e.body, seen) + self.leaves(e.orelse, seen)
        if isinstance(e, ast.Name) and e.id not in seen:
            vals = self.values.get(e.id, []) + self.params.get(e.id, [])
            out = []
            for v in vals:
                out += self.leaves(v, seen | {e.id})
            return out or [e]
        if (isinstance(e, ast.Subscript) and isinstance(e.value, ast.Name) and isinstance(e.slice, ast.Constant)
                and (e.value.id, e.slice.value) not in seen):
            key = (e.value.id, e.slice.value)
            vals = [v for k, v in self.dict_items(e.value) if k == e.slice.value] + self.keyed.get(key, [])
            out = []
            for v in vals:
                out += self.leaves(v, seen | {key})
            return out or [e]
        return [e]

    def kind(self, recv):
        """sessions / audit / users / seals / chain / '' for a call's receiver."""
        if isinstance(recv, ast.Call):                   # auth.Audit(path).add(...)
            return KINDS.get(terminal(recv.func), "")
        t = terminal(recv)
        made = self.made.get(t, set()) if isinstance(recv, ast.Name) else set()
        for cls, k in KINDS.items():
            if cls in made:
                return k
        if re.fullmatch(r"(?i)sessions?|sess|S_?", t or "-"):
            return "sessions"
        if re.fullmatch(r"(?i)audit\w*|aud\w*|Au|AUD\w*", t or "-"):
            return "audit"
        if re.fullmatch(r"(?i)users?", t or "-"):
            return "users"
        if re.fullmatch(r"(?i)seal(er|s)?\w*", t or "-"):
            return "seals"
        if re.fullmatch(r"(?i)chain\w*|ch", t or "-"):
            return "chain"
        return ""

    @staticmethod
    def _start(text):
        t = str(text).lower()
        return "ok" if t.startswith(CHECK_START) else "selftest" if t.startswith(SELFTEST_START) else "bad"

    def judge(self, e, seen=frozenset()):
        """'ok', 'selftest' (lg-selftest- / auth.TEST_PREFIX), 'bad' or '?' (cannot tell) for a name expression."""
        if isinstance(e, ast.Constant):
            if not isinstance(e.value, str):
                return "?"
            return "ok" if e.value == "" or e.value.lower() in CODE_NAMES else self._start(e.value)
        if isinstance(e, (ast.Attribute, ast.Name)):
            n = e.attr if isinstance(e, ast.Attribute) else e.id
            if n == "CHECK_PREFIX":
                return "ok"
            if n == "TEST_PREFIX":
                return "selftest"
            if isinstance(e, ast.Attribute) or n in seen or n not in self.values:
                return "?"
            got = {self.judge(v, seen | {n}) for v in self.values[n]}
            return ("bad" if "bad" in got else "selftest" if "selftest" in got else "ok" if got == {"ok"} else "?")
        if isinstance(e, ast.BinOp) and isinstance(e.op, ast.Add):
            return self.judge(e.left, seen)              # the name's start decides
        if isinstance(e, ast.JoinedStr) and e.values:
            first = e.values[0]
            if isinstance(first, ast.Constant):
                return self._start(first.value)
            if isinstance(first, ast.FormattedValue):
                return self.judge(first.value, seen)
        return "?"

    def user_of(self, e):
        """The "user" values of the dict(s) an expression is."""
        out = []
        for d in self.dicts(e):
            if isinstance(d, ast.Dict):
                out += [v for k, v in zip(d.keys, d.values) if isinstance(k, ast.Constant) and k.value == "user"]
        return out

    def findings(self):
        """[(line, what, name as written, 'bad' | 'selftest')] of rule 1."""
        out = []

        def hit(node, what, e):
            # every value the name can have: through variables, and a function's parameter through what the file's own
            # calls pass (review 2026-11-29: def client(user): sessions.create(user) with client("daniel") was missed)
            for leaf in self.leaves(e):
                j = self.judge(leaf)
                if j in ("bad", "selftest"):
                    out.append((getattr(leaf, "lineno", node.lineno), what, ast.unparse(leaf), j))

        def store_keys(node, val):
            for d in self.dicts(val):
                for k2 in (d.keys if isinstance(d, ast.Dict) else [d.key]):
                    if k2 is not None:
                        hit(node, "writes an account store with", k2)

        for line, how, e, is_name in self.acting:       # g.user = {"user": NAME}, who = {"user"/"u": NAME}, who["u"] = NAME
            keys = ("user",) if how == "g.user" else WHO_KEYS
            for v in [e] if is_name else [v for k, v in self.dict_items(e) if k in keys]:
                for leaf in self.leaves(v):
                    j = self.judge(leaf)
                    if j in ("bad", "selftest"):
                        out.append((getattr(leaf, "lineno", line), f"acts as the signed-in user ({how}, line {line})",
                                    ast.unparse(leaf), j))
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                k, attr, recv = self.kind(n.func.value), n.func.attr, n.func.value
                if attr == "create" and k == "sessions" and n.args:
                    hit(n, "makes a session for", n.args[0])
                elif attr == "add" and k == "audit":
                    for kw in n.keywords:
                        if kw.arg == "user":
                            hit(n, "adds an audit entry by", kw.value)
                    if len(n.args) >= 2:
                        hit(n, "adds an audit entry by", n.args[1])
                elif attr in ("add", "set_password") and k == "users" and n.args:
                    hit(n, "adds an account" if attr == "add" else "sets the password of", n.args[0])
                elif attr == "setdefault" and is_users_key(recv) and n.args:   # <users>.data["users"].setdefault(NAME, ..)
                    hit(n, "adds an account", n.args[0])
                elif attr == "write" and k == "seals" and n.args:
                    for u in self.user_of(n.args[0]):
                        hit(n, "writes a copy seal by", u)
                elif attr == "append" and k == "chain" and n.args:
                    for u in self.user_of(n.args[0]):
                        hit(n, "appends an audit entry by", u)
                elif attr == "accounts" and isinstance(recv, ast.Name) and recv.id in self.inproc:
                    pre = n.args[3] if len(n.args) >= 4 else next((kw.value for kw in n.keywords if kw.arg == "prefix"), None)
                    if pre is not None:
                        hit(n, "makes accounts named", pre)
            elif isinstance(n, ast.Assign):
                for t in n.targets:              # <users>.data["users"][NAME] = ...
                    if isinstance(t, ast.Subscript) and is_users_key(t.value):
                        hit(n, "adds an account", t.slice)
            elif isinstance(n, ast.Dict):               # {"users": {NAME: {...}}}, {"users": ACC}
                for key, val in zip(n.keys, n.values):
                    if isinstance(key, ast.Constant) and key.value == "users":
                        store_keys(n, val)
        return sorted(set(out))

    def inproc_app(self):
        return bool(self.app_imports)

    def copy_missing(self):
        """The first line that imports app with no platform_copy( on an earlier line, or None. In a file that makes a
        platform copy, the copy must also come before the first import of ANY platform module: some fix their data/
        paths when imported (pdf_refs, ss_attack, services; review 2026-11-29)."""
        if not self.app_imports:
            return None
        first = min(self.app_imports + (self.platform_imports if self.copies else []))
        return None if self.top_copies and self.top_copies[0] < first else first

    def client_names(self):
        return sorted({(n.lineno, n.value) for n in ast.walk(self.tree)
                       if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in self.docstrings
                       and any(c in n.value for c in CLIENT_NAMES)})


def main():
    bad, files, used = [], 0, set()
    for f in sorted(os.listdir(HERE)):
        if not f.endswith(".py"):
            continue
        files += 1
        try:
            F = File(os.path.join(HERE, f))
        except SyntaxError as e:
            bad.append(f"tests/{f}:{e.lineno}: cannot be read as Python ({e.msg})")
            continue
        on_copy = " (on a platform copy)" if F.copies else ""
        src = open(os.path.join(HERE, f), encoding="utf-8", errors="replace").read().split("\n")
        for line, what, shown, j in F.findings():
            text = src[line - 1] if 0 < line <= len(src) else ""
            key = next((k for k in ALLOWED if k[:2] == (f, shown) and (len(k) == 2 or k[2] in text)), None)
            if key:                                      # the name as written in the file, e.g. 'later' or f'u{i}'
                used.add(("names",) + key)
                continue
            if f in NAMES_UNDER_TEST:
                used.add(("tested", f))
                continue
            if j == "selftest":
                if f in SELFTEST_FILES:
                    used.add(("selftest", f))
                    continue
                bad.append(f"tests/{f}:{line}: {what} {shown}{on_copy}: an lg-selftest- name (auth.TEST_PREFIX, the "
                           "security retest's own) outside the retest's checks: use lg-test-<random> (auth.CHECK_PREFIX)")
                continue
            bad.append(f"tests/{f}:{line}: {what} {shown}{on_copy}: not a reserved test name (lg-test-*, auth.CHECK_PREFIX)")
        line = F.copy_missing()
        if line is not None:
            if f in COPY_FILES:
                used.add(("copy", f))
            else:
                where = (" (its platform_copy( is inside a function or a branch: it must be a module-level call that "
                         "always runs)") if F.copies else ""
                bad.append(f"tests/{f}:{line}: imports app in-process without lg_inproc.platform_copy( before it{where}: "
                           "the app would read and write this installation's own data/")
        if F.inproc_app():
            for line, text in F.client_names():
                if f in CLIENT_FILES:
                    used.add(("client", f))
                    continue
                bad.append(f"tests/{f}:{line}: names the running service's client ({text!r}) in a check that runs the "
                           "app in-process: such a record would pass the no-trace guard as the service's own")
    exists = lambda name: os.path.exists(os.path.join(HERE, name))
    for key in ALLOWED:
        if exists(key[0]) and ("names",) + key not in used:
            where = f" on a line with {key[2]!r}" if len(key) > 2 else ""
            bad.append(f"ALLOWED names {key[0]} {key[1]!r}{where}, which no longer appears: take it off the list")
    for tag, title, lst in (("selftest", "SELFTEST_FILES", SELFTEST_FILES), ("copy", "COPY_FILES", COPY_FILES),
                            ("client", "CLIENT_FILES", CLIENT_FILES), ("tested", "NAMES_UNDER_TEST", NAMES_UNDER_TEST)):
        for f in lst:
            if exists(f) and (tag, f) not in used:
                bad.append(f"{title} lists {f}, which no longer needs it: take it off the list")
    for b in bad:
        print("  FAIL", b)
    print(f"{files} test files read; " + ("every made-up name is a reserved test name and every in-process check runs "
                                          "on a copy" if not bad else f"{len(bad)} finding(s)"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
