#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The rule over the checks: no check switches the masking off. A check proves what masked viewers get only while the
maskers it calls are the shipped ones, so no test file may set, patch or stub them:
  privacy: free_text, kept_value, kept_name, _kept, mask_event, mask_text, mask_host_value, viewer_sees_free_text,
           reduced_form, use_scope, in_constituency, scope_key, _scope_index, _scope_sources, _block,
           KNOWN_PLACES_EXTRA (no longer shipped: setting it is flagged all the same)
  findings: staff_text, staff_text_mode, masked_mode, mask_text, viewer_sees_hosts
  management: kept_hidden, portal_text, guard_answer, banner_text
  quarterly: shown_kept
  hostmask: mask, mask_hosts, mask_field
Read by the syntax tree (ast) of every file in platform/tests and database/tests: an assignment to module.name (also
augmented and annotated), setattr(module, "name", ...), monkeypatch.setattr(...), and mock.patch("module.name") /
patch.object(module, "name"). A file may do it only when it is on ALLOW below, with its reason. Made-up data must pass
the rules instead (shipped threat names, places registered as confirmed, valid shapes).
Controls: made-up sources that stub each way must be found. No database, no server.
Run: .venv/bin/python tests/check_no_masking_stubs.py"""
import ast
import os
import sys

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


PROTECTED = {
    "privacy": {"free_text", "kept_value", "kept_name", "_kept", "mask_event", "mask_text", "mask_host_value",
                "viewer_sees_free_text", "reduced_form", "use_scope", "in_constituency", "scope_key", "_scope_index",
                "_scope_sources", "_block", "KNOWN_PLACES_EXTRA"},
    "findings": {"staff_text", "staff_text_mode", "masked_mode", "mask_text", "viewer_sees_hosts"},
    "management": {"kept_hidden", "portal_text", "guard_answer", "banner_text"},
    "quarterly": {"shown_kept"},
    "hostmask": {"mask", "mask_hosts", "mask_field"},
}
# file -> reason. Keep it short: every entry is a place where a check runs with a masker that is not the shipped one.
ALLOW = {
    "check_masked_event_fields.py": "fault injection: hostmask.mask_hosts is wrapped to RAISE for one made-up value (the "
                                    "real masker for every other) to prove mask_event fails closed, then put back",
    "check_place_confirmed.py": "sets privacy.KNOWN_PLACES_EXTRA (not a shipped name) to prove the masker ignores it",
}


def stubs(source, name="<source>"):
    """[(line, what)] of every place the source sets or patches a protected masker."""
    try:
        tree = ast.parse(source, name)
    except SyntaxError as exc:
        return [(exc.lineno or 0, f"cannot be read: {exc.msg}")]
    alias = {}                                   # local name -> module
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mod = a.name.split(".")[0]
                if mod in PROTECTED:
                    alias[a.asname or a.name] = mod
    found = []

    def target_hit(t):
        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name):
            mod = alias.get(t.value.id) or (t.value.id if t.value.id in PROTECTED else None)
            if mod and t.attr in PROTECTED[mod]:
                return f"{mod}.{t.attr}"
        if isinstance(t, (ast.Tuple, ast.List)):
            for e in t.elts:
                h = target_hit(e)
                if h:
                    return h
        return None

    def module_of(expr):
        if isinstance(expr, ast.Name):
            return alias.get(expr.id) or (expr.id if expr.id in PROTECTED else None)
        if isinstance(expr, ast.Call) and getattr(expr.func, "id", "") == "__import__" and expr.args \
                and isinstance(expr.args[0], ast.Constant):
            return str(expr.args[0].value).split(".")[0] if str(expr.args[0].value).split(".")[0] in PROTECTED else None
        if isinstance(expr, ast.Subscript) and isinstance(expr.value, ast.Attribute) and expr.value.attr == "modules":
            key = expr.slice.value if isinstance(expr.slice, ast.Constant) else None
            return key if key in PROTECTED else None
        return None

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            for t in (node.targets if isinstance(node, ast.Assign) else [node.target]):
                h = target_hit(t)
                if h:
                    found.append((node.lineno, f"assigns {h}"))
        elif isinstance(node, ast.Call):
            fn = node.func
            fname = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            args = node.args
            if fname in ("setattr", "object") and len(args) >= 2 and isinstance(args[1], ast.Constant):
                mod = module_of(args[0])
                if mod and args[1].value in PROTECTED[mod]:
                    found.append((node.lineno, f"{fname}({mod}, {args[1].value!r})"))
            if fname in ("patch", "setattr") and args and isinstance(args[0], ast.Constant) and isinstance(args[0].value, str):
                parts = args[0].value.split(".")
                if len(parts) >= 2 and parts[-2] in PROTECTED and parts[-1] in PROTECTED[parts[-2]]:
                    found.append((node.lineno, f"{fname}({args[0].value!r})"))
    return found


print("1. Controls: every way of stubbing is found")
CONTROLS = {
    "assignment through an alias (quarterly.shown_kept = identity)": "import quarterly as QY\nQY.shown_kept = lambda f, v: v\n",
    "assignment (management.kept_hidden = lambda d: {})": "import management as M\nM.kept_hidden = lambda d: {}\n",
    "assignment of privacy.free_text": "import privacy\nprivacy.free_text = str\n",
    "setattr": "import findings\nsetattr(findings, 'staff_text', lambda *a, **k: a[0])\n",
    "monkeypatch.setattr with a dotted name": "def t(monkeypatch):\n    monkeypatch.setattr('privacy.kept_value', lambda *a: a[1])\n",
    "mock.patch": "from unittest import mock\nwith mock.patch('hostmask.mask', lambda s: s):\n    pass\n",
    "patch.object": "import privacy as P\nfrom unittest import mock\nmock.patch.object(P, 'use_scope', lambda *a: None)\n",
    "through sys.modules": "import sys\nsetattr(sys.modules['privacy'], 'mask_text', str)\n",
}
for what, src in CONTROLS.items():
    ok(f"found: {what}", bool(stubs(src)), stubs(src))
ok("not found: calling a masker, reading it, or registering a confirmed place for made-up data",
   not stubs("import privacy as P\nP.use_scope(None, None)\nx = P.free_text('a', 'b')\n"
             "import confirmed_places\nconfirmed_places.confirm(['Town A'])\n"))
ok("found: setting a place list on privacy (no such hook is shipped)",
   bool(stubs("import privacy as P\nP.KNOWN_PLACES_EXTRA = {'Town A'}\n")))

print("2. Every check file")
here = os.path.dirname(os.path.abspath(__file__))
roots = [here]
db_tests = os.path.join(os.path.dirname(os.path.dirname(here)), "database", "tests")
if os.path.isdir(db_tests):
    roots.append(db_tests)
read, bad = 0, []
for root in roots:
    for fn in sorted(os.listdir(root)):
        if not fn.endswith(".py") or fn == os.path.basename(__file__):
            continue
        read += 1
        for line, what in stubs(open(os.path.join(root, fn), encoding="utf-8").read(), fn):
            if fn not in ALLOW:
                bad.append(f"{fn}:{line} {what}")
ok(f"the check files are read ({read})", read > 100, read)
ok("no check sets, patches or stubs a masker (privacy, findings, management, quarterly, hostmask) outside ALLOW",
   not bad, bad)
ok("ALLOW names only files that exist, each with a reason",
   all(os.path.exists(os.path.join(here, f)) and r for f, r in ALLOW.items()), ALLOW)

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
