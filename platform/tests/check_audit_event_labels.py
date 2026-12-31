#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every audit event the platform writes has a readable name and a tab in the Audit portal (audit_portal.LABEL and
TAB_OF), so no entry shows as a bare code or lands on no tab.

The platform's code (every .py file outside tests/) is read, never run. An event is the first argument of an audit
write: .add(...) on an audit log (audit, self.audit, ctx["audit"], AUTH["audit"], auth.Audit(...)), or the event
argument of the wrappers that pass it on (WRAPPERS). Its name must be written out where it is written: a string, a
choice between strings (a if c else b), a string joined to such a choice, or a module constant holding a string.
A name built from a variable anywhere else FAILS, unless DECLARED lists that exact expression in that file with every
name it can take (each of which must then appear in the file's text and have a label and a tab).
No database, no network. Run: .venv/bin/python tests/check_audit_event_labels.py"""
import ast
import itertools
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, PLAT)
os.environ.setdefault("LG_QUIET", "1")

# (file, function): the argument that carries the event name (position, keyword). Calls of these in that file (any
# file for "*") are checked at the call; inside the wrapper the event is a parameter.
WRAPPERS = {
    ("manage/manage_users.py", "audit"): (0, "event"),
    ("deploy/update_run.py", "audit"): (0, "event"),
    ("manage/fetch_offline_names.py", "audit_event"): (1, "event"),
    ("dbsc.py", "note"): (0, "event"),
    ("visitor_reports.py", "note"): (0, "event"),
    ("data_access.py", "audit_add"): (0, "event"),
    ("activity.py", "note"): (0, "event_name"),
    ("activity_switches.py", "note"): (0, "event"),
    ("*", "check_own_password"): (1, "failed_event"),
    ("deploy/stale_files.py", "audit_from_tool"): (2, "entries"),     # [(event, target, detail), ...]
}
# where an event is a wrapper's parameter passed straight on (checked at the wrapper's calls)
PASS_ON = {("manage/manage_users.py", "audit"), ("manage/fetch_offline_names.py", "audit_event"), ("dbsc.py", "note"), ("visitor_reports.py", "note"),
           ("password_policy.py", "check_own_password"), ("app.py", "<lambda>"), ("deploy/stale_files.py", "audit_from_tool"),
           ("deploy/update_run.py", "audit"), ("data_access.py", "__init__"), ("activity.py", "note"), ("activity_switches.py", "note")}
# (file, expression as written): (every name it can take, the file that spells the choices, the choices as spelled
# there): the choices must stay exactly these, so a new one cannot come in unlabelled
DECLARED = {
    ("auth.py", "f'user_{action}'"): (
        ["user_approve", "user_role", "user_revoke", "user_restore", "user_reset_mfa", "user_allow_reset", "user_kick",
         "user_delete"], "auth.py", None),
    ("advisory.py", "'advisory_attack_' + b['action']"): (
        ["advisory_attack_confirm", "advisory_attack_remove", "advisory_attack_restore"], "advisory_attack.py",
        'DECIDE = ("confirm", "remove", "restore")'),
    ("deploy/update_run.py", "{'done': 'update_done', 'failed': 'update_failed', 'rolled_back': 'update_rolled_back', "
                             "'checked': 'update_checked'}.get(state, 'update_' + state)"): (
        ["update_done", "update_failed", "update_rolled_back", "update_checked"], "deploy/update_run.py", None),
    ("activity.py", "visitors.VIEW_EVENT"): (["visitors_viewed"], "visitors.py", 'VIEW_EVENT = "visitors_viewed"'),
    ("activity_cases.py", "EVENTS[body['do']]"): (
        ["activity_case_taken", "activity_case_closed", "activity_case_opened"], "activity_cases.py",
        'EVENTS = {"take": "activity_case_taken", "close": "activity_case_closed", "open": "activity_case_opened", "again": '),
    ("activity_cases.py", "EVENTS['again']"): (["activity_case_again"], "activity_cases.py", '"again": "activity_case_again",'),
    ("activity_cases.py", "EVENTS['purge']"): (["activity_cases_purged"], "activity_cases.py", '"purge": "activity_cases_purged"}'),
}

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:2500]}]" if info != "" and not cond else ""), flush=True)


def consts_of(tree):
    out = {}
    for n in tree.body:
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = n.value.value
    return out


def resolve(node, consts):
    """The set of names an expression can take, or None when it is built from something else."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.IfExp):
        a, b = resolve(node.body, consts), resolve(node.orelse, consts)
        return a | b if a is not None and b is not None else None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = resolve(node.left, consts), resolve(node.right, consts)
        return {x + y for x, y in itertools.product(a, b)} if a is not None and b is not None else None
    if isinstance(node, ast.Name) and node.id in consts:
        return {consts[node.id]}
    return None


def is_audit_log(recv):
    """audit, self.audit, ctx['audit'], AUTH['audit'], auth.Audit(...): an audit log (not a set named audited...)."""
    s = ast.unparse(recv)
    return bool(re.search(r"(?:^|\.)audit$|\[['\"]audit['\"]\]$", s)) or bool(re.search(r"(?:^|\.)Audit\(.*\)$", s))


def callee_name(fn):
    return fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""


def wrapper_of(rel, name):
    return WRAPPERS.get((rel, name)) or WRAPPERS.get(("*", name))


def scan():
    names, bad, declared_used, files = {}, [], set(), 0
    for root, dirs, fs in os.walk(PLAT):
        dirs[:] = sorted(d for d in dirs if d not in ("tests", ".venv", "__pycache__", "node_modules", "data", "backups",
                                                      "logs", "static", "templates", "docs", "site"))
        for f in sorted(fs):
            if not f.endswith(".py"):
                continue
            path = os.path.join(root, f)
            rel = os.path.relpath(path, PLAT).replace(os.sep, "/")
            src = open(path, encoding="utf-8").read()
            tree = ast.parse(src, path)
            files += 1
            consts = consts_of(tree)
            parents = {}
            for p in ast.walk(tree):
                for c in ast.iter_child_nodes(p):
                    parents[c] = p

            def enclosing(n):
                while n in parents:
                    n = parents[n]
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        return n.name, {a.arg for a in n.args.args + n.args.kwonlyargs}
                    if isinstance(n, ast.Lambda):
                        return "<lambda>", {a.arg for a in n.args.args}
                return "", set()

            def take(arg, node, where):
                got = resolve(arg, consts)
                expr = ast.unparse(arg)
                if got is None:
                    fn, params = enclosing(node)
                    if isinstance(arg, ast.Name) and arg.id in params and (rel, fn) in PASS_ON:
                        return
                    if (rel, expr) in DECLARED:
                        declared_used.add((rel, expr))
                        got = set(DECLARED[(rel, expr)][0])
                    else:
                        bad.append(f"{rel}:{node.lineno} {where}: {expr}")
                        return
                for nm in got:
                    names.setdefault(nm, set()).add(f"{rel}:{node.lineno}")

            for n in ast.walk(tree):
                if not isinstance(n, ast.Call):
                    continue
                fn = n.func
                if isinstance(fn, ast.Attribute) and fn.attr == "add" and is_audit_log(fn.value) and n.args:
                    take(n.args[0], n, "audit write")
                    continue
                w = wrapper_of(rel, callee_name(fn))
                if not w:
                    continue
                pos, kw = w
                arg = n.args[pos] if len(n.args) > pos else next((k.value for k in n.keywords if k.arg == kw), None)
                if arg is None:
                    continue
                if kw == "entries":                       # a list of (event, target, detail)
                    elts = arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg.elt] if isinstance(arg, ast.ListComp) else []
                    if not elts or isinstance(arg, ast.Name):
                        fnm, params = enclosing(n)
                        if not (isinstance(arg, ast.Name) and arg.id in params and (rel, fnm) in PASS_ON):
                            bad.append(f"{rel}:{n.lineno} entries of {callee_name(fn)}: {ast.unparse(arg)}")
                        continue
                    for e in elts:
                        if isinstance(e, ast.Tuple) and e.elts:
                            take(e.elts[0], n, "entry")
                        else:
                            bad.append(f"{rel}:{n.lineno} entry of {callee_name(fn)}: {ast.unparse(e)}")
                    continue
                take(arg, n, f"{callee_name(fn)}()")
    return names, bad, declared_used, files


names, bad, declared_used, files = scan()
print(f"== {files} files read, {len(names)} audit events found")
ok("the scan finds the audit writes (more than 150 events)", len(names) > 150, len(names))
ok("every event name is written out where it is written (no name built from a variable outside DECLARED)", not bad, bad)
unused = sorted(set(DECLARED) - declared_used)
ok("every DECLARED expression is still in its file (an entry no longer needed: take it off)", not unused, unused)
missing_text = []
for (rel, expr), (lst, spelled_in, exact) in DECLARED.items():
    text = open(os.path.join(PLAT, spelled_in), encoding="utf-8").read()
    if exact is not None:
        if exact not in text:
            missing_text.append(f"{spelled_in}: no longer {exact}")
        continue
    for nm in lst:
        if f'"{nm}"' not in text and f'"{nm.split("_", 1)[1]}"' not in text:
            missing_text.append(f"{spelled_in}: {nm}")
ok("…and each name it lists is spelled where the choice is made", not missing_text, missing_text)
src = open(os.path.join(PLAT, "auth.py"), encoding="utf-8").read()
acts = set(re.findall(r'action == "([a-z_]+)"', src[src.find("def admin_user_action"):src.find("def admin_user_action") + 9000]))
ok("…the account actions are exactly the user_* names listed", acts == {n[5:] for n in DECLARED[("auth.py", "f'user_{action}'")][0]},
   sorted(acts))
import audit_portal  # noqa: E402
no_label = sorted(n for n in names if n not in audit_portal.LABEL)
no_tab = sorted(n for n in names if n not in audit_portal.TAB_OF)
ok("every audit event has a readable name in the Audit portal (LABEL)",
   not no_label, {n: sorted(names[n])[:2] for n in no_label})
ok("…and a tab (TAB_OF)", not no_tab, {n: sorted(names[n])[:2] for n in no_tab})
tabs = {t for t, _ in audit_portal.TABS}
ok("every TAB_OF names one of the portal's tabs", all(t in tabs for t in audit_portal.TAB_OF.values()),
   sorted({t for t in audit_portal.TAB_OF.values() if t not in tabs}))
kept = (("password_changed_self", "Changed own password (Your account)", "accounts"),
        ("password_change_failed", "Own password change refused (wrong current password)", "auth"),
        ("quarterly_purge_password_failed", "Quarterly purge switch: wrong password", "config"))
moved = [e for e, label, tab in kept if (audit_portal.LABEL.get(e), audit_portal.TAB_OF.get(e)) != (label, tab)]
ok("own password and the purge switch's password keep their name and tab", not moved, moved)
ok("no label is left empty", all(str(v).strip() for v in audit_portal.LABEL.values()))
views = getattr(audit_portal, "DATA_VIEWS", frozenset())
ok("host-level data shown (not downloaded) is on the data tab and kept out of the export count (DATA_VIEWS)",
   {"data_viewed", "intelligence_reveal", "intelligence_host"} <= set(views)
   and all(audit_portal.TAB_OF.get(v) == "data" for v in views), sorted(views))

print(f"\n{checks - len(fails)} of {checks} audit event label checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
