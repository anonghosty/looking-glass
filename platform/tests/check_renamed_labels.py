#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Renamed labels stay renamed (lgolink3c; the user, 2026-12-09: "thats supposed to be abnormal you see developer is
sabotaging"). The agreed rename (lgolink, DOCS_PATCH.md: every user-visible "Shared address(es)" is "Abnormal issue
count(s)", "Possibly shared" is "Raised issue count") checked over the WHOLE platform tree, wherever a person can see
the text: page templates, JavaScript strings, Python strings (a page, a CSV, an alarm, a job's name, an audit line),
the guides (docs/ and the release copies), the glossary, the tour, the systemd units' descriptions and .env.example.
Comments, docstrings and Jinja comments are not shown to anyone and are not read here; tests are not shown either.

Run from the platform's folder: .venv/bin/python tests/check_renamed_labels.py [tree]   (default: this platform)

Internal names are not a label and are KEPT (the old wording matches them only with an underscore, which the check
does not match): ALLOW below lists each, with where it is used and why it stays.
"""
import ast
import os
import re
import sys

OLD = {"Shared address": "Abnormal issue count", "Possibly shared": "Raised issue count"}
# lgolink3c S9 (the lead asked: "should cross-organisation matches show even when an organisation has fewer than 5
# hosts? I recommend yes, with the count reading 'fewer than 5'"; the user: "yes"): the old cross-organisation floor
# sentences are old wording too
OLD_FLOOR = ["same exact set in 5 or more hosts of each", "No exact set on 5 or more hosts in each",
             "an organisation counts when 5 or more", "in 2 or more organisations at the floor",
             # lgolink3c (the user: "ten it should start from 5 infections"; the lead: ""Raised issue count" stays for
             # 3-4 names"): the old 10-name line and the 3-to-9 band are old wording too
             "10 or more infection names", "3 to 9 infection names",
             # the lead (lgolink3c): the old row name
             "Abnormal infection combination", "Infection combination"]
RX = re.compile(r"shared[ -]address|possibly[ -]shared|" + "|".join(re.escape(s).replace(r"\ ", r"\s+") for s in OLD_FLOOR), re.I)
# internal ids kept, each with its reason (none of them is ever shown as words)
ALLOW = [
    ("static/js/glossary.js", 'key: "shared_address"', "the glossary entry's key: tour.js, check_feature_coverage and "
     "links name the entry by it; its shown term is \"Abnormal issue count\""),
    ("hostpat_detect.py", '"shared_addresses"', "the researchers' answer's key (hostpat.py, org-patterns.js, hostpat_more "
     "counts route read it); an API key, never shown"),
    ("static/js/app.js", '"hp-shared"', "the pill's CSS class (static/css/app.css); a class, never shown"),
    ("hostpat_detect.py", '"HOSTPAT_SHARED_HOURS"', "the setting's name in .env (installations already set it); the "
     "guides say what it stands for"),
    ("hostpat_detect.py", '"shared_zero"', "the data-scale alarm's key (status.json, check_hostpat); its words are shown"),
]
SKIP_DIRS = {"data", ".venv", ".venvs", "node_modules", ".git", "logs", "backups", "tests", "__pycache__", "live_before"}


def visible_text(rel, src):
    """The text a person can see or be sent: Jinja comments, JS/CSS comments and Python comments/docstrings out."""
    if rel.endswith(".html"):
        s = re.sub(r"\{#.*?#\}", "", src, flags=re.S)
        return re.sub(r"<!--.*?-->", lambda m: "\n" * m.group(0).count("\n"), s, flags=re.S)
    if rel.endswith(".js"):
        s = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), src, flags=re.S)
        return "\n".join(re.sub(r"(^|\s)//.*$", "", ln) for ln in s.splitlines())
    if rel.endswith(".py"):                                # string literals only, docstrings out (line numbers kept)
        tree = ast.parse(src)
        docs = {id(n.body[0].value) for n in ast.walk(tree)
                if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                and n.body and isinstance(n.body[0], ast.Expr) and isinstance(getattr(n.body[0], "value", None), ast.Constant)}
        lines = [""] * (src.count("\n") + 2)
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                lines[n.lineno - 1] += " " + n.value.replace("\n", " ")
        return "\n".join(lines)
    return src                                             # guides, glossary, units, .env.example: all of it


def files(root):
    """Every file of the tree a person can see the text of."""
    for d, dirs, fs in os.walk(root):
        rel_d = os.path.relpath(d, root)
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
        if rel_d.startswith("tools") and not rel_d.replace(os.sep, "/").startswith("tools/release_root/docs"):
            if rel_d != "tools":
                continue
        for f in fs:
            rel = os.path.normpath(os.path.join(rel_d, f)).replace(os.sep, "/")
            if rel.startswith("tools/") and not rel.startswith("tools/release_root/docs/"):
                continue
            if (rel.endswith((".html", ".js", ".py", ".md")) or rel.startswith("deploy/") and ".service" in rel
                    or rel == ".env.example"):
                yield rel


def hits(root):
    """[(file:line, the line)] where an old wording is still shown."""
    out = []
    for rel in sorted(files(root)):
        try:
            src = open(os.path.join(root, rel), encoding="utf-8").read()
            text = visible_text(rel, src)
        except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
            continue
        lines = set()
        for n, ln in enumerate(text.splitlines(), 1):
            if RX.search(ln):
                out.append((f"{rel}:{n}", ln.strip()[:160]))
                lines.add(n)
        for m in RX.finditer(text):                        # a sentence over two lines of a guide
            n = text.count("\n", 0, m.start()) + 1
            if n not in lines:
                out.append((f"{rel}:{n}", " ".join(m.group(0).split())))
                lines.add(n)
    return out


# Across answers whose report names are already titles where they are built (no "labels" needed), each with its reason
TITLED_ACROSS = [
    ("intel.py", "Intel gathered's sets name each report by labels() (the collection's report name) when they are counted"),
    ("combos.py", "each set is shown through T(r), the report's title, in its own \"label\""),
]


def across_without_labels_src(src):
    """[line] of each dict literal with a "report_sets" key where neither it nor a dict around it has "labels" (an
    Across answer whose report ids would reach the page raw)."""
    tree = ast.parse(src)
    parent = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    keys = lambda d: {k.value for k in d.keys if isinstance(k, ast.Constant)}  # noqa: E731
    out = []
    for n in ast.walk(tree):
        # services_intel.py's internal per-report index (its "hosts_in_other_reports" shape) is never sent: its answer
        # (services_intel.intel_view) rebuilds the sets under a dict with "labels", which this rule checks
        if isinstance(n, ast.Dict) and "report_sets" in keys(n) and "hosts_in_other_reports" not in keys(n):
            p, titled = n, False
            while p is not None and not titled:
                titled = isinstance(p, ast.Dict) and "labels" in keys(p)
                p = parent.get(p)
            if not titled:
                out.append(n.lineno)
    return out


def across_without_labels(root):
    out = []
    for rel in sorted(files(root)):
        if rel.endswith(".py") and rel not in {r for r, _ in TITLED_ACROSS}:
            try:
                out += [f"{rel}:{n}" for n in across_without_labels_src(open(os.path.join(root, rel), encoding="utf-8").read())]
            except (OSError, UnicodeDecodeError, SyntaxError, ValueError):
                continue
    return out


def js_state_without_labels_src(src):
    """[line] of each `st = { d: { ... }` whose d holds an across answer but no labels."""
    out = []
    for m in re.finditer(r"\bst\s*=\s*\{\s*d:\s*\{([^\n]*)", src):
        if re.search(r"\bacross:", m.group(1)) and not re.search(r"\blabels:", m.group(1)):
            out.append(src.count("\n", 0, m.start()) + 1)
    return out


def js_state_without_labels(root):
    out = []
    for rel in sorted(files(root)):
        if rel.endswith(".js"):
            try:
                out += [f"{rel}:{n}" for n in js_state_without_labels_src(open(os.path.join(root, rel), encoding="utf-8").read())]
            except (OSError, UnicodeDecodeError):
                continue
    return out


if __name__ == "__main__":
    ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    checks, fails = 0, []

    def ok(name, cond, detail=""):
        global checks
        checks += 1
        print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{str(detail)[:2000]}]"))
        if not cond:
            fails.append(name)

    found = hits(ROOT)
    n_files = sum(1 for _ in files(ROOT))
    for h, ln in found:
        print(f"    old wording shown: {h}: {ln}")
    ok(f"no old wording ({', '.join(repr(k) for k in OLD)}) shown anywhere in {n_files} files of the tree", n_files > 100 and not found,
       [h for h, _ in found])
    read = lambda rel: open(os.path.join(ROOT, rel), encoding="utf-8").read() if os.path.exists(os.path.join(ROOT, rel)) else ""  # noqa: E731
    app = read("static/js/app.js")
    ok("the analysis window's tile reads \"Abnormal issue counts\"", 'tile(j.shared, "Abnormal issue counts",' in app)
    ok("the map's pill tooltip: \"may belong\", not stated as fact (the Architect's point 2)",
       '"Often many devices behind this address (not proven): its infections may belong to different devices"' in app
       and "its infections belong to different devices" not in app)
    more = read("hostpat_more.py")
    ok("the host label the server sends: \"Abnormal issue count\" / \"Raised issue count\"",
       'return "Abnormal issue count" if ip in c["shared"] else "Raised issue count" if ip in c["possible"] else None' in more)
    sent = re.search(r'return "([^"]+)" if ip in c\["shared"\] else "([^"]+)" if ip in c\["possible"\]', more)
    ok("the map pill's tip tests the label the server sends (hostpat_more), so each label gets its own tip",
       bool(sent) and f'a.title = h.label === "{sent.group(1)}" ?' in app, sent and sent.groups())
    # lgolink3c (the lead: "Never a raw report id: use title_of. The whole-tree guard ... must cover that path too, and
    # FAIL on a raw report id there"): every Across reports answer in the tree (a dict with "report_sets") carries
    # "labels" (each report's title), and every window state built on an Across answer hands those labels to rn()
    ok("whole tree: every Across reports answer (a dict with \"report_sets\") also carries \"labels\" (titles, never raw ids)",
       not across_without_labels(ROOT), across_without_labels(ROOT))
    ok("NEGATIVE: an Across answer without \"labels\" is caught",
       across_without_labels_src('def f(s):\n    return {"report_sets": s, "devices": 1}\n') == [2]
       and across_without_labels_src('def f(s):\n    return {"report_sets": s, "labels": {}}\n') == []
       and across_without_labels_src('def f(s):\n    return {"labels": {}, "across": {"report_sets": s}}\n') == []
       and across_without_labels_src('def f(s):\n    return {"name": 1, "across": {"report_sets": s, "devices": 2}}\n') == [2])
    for rel, why in TITLED_ACROSS:
        ok(f"titled where built, kept: {rel} ({why[:60]}...)", '"report_sets"' in read(rel), rel)
    ok("whole tree: every window state built on an Across answer (st = { d: { ... across: ...) passes its labels to rn()",
       not js_state_without_labels(ROOT), js_state_without_labels(ROOT))
    ok("NEGATIVE: a window state with across but no labels is caught",
       js_state_without_labels_src('st = { d: { name: c, across: a.across || null, days: [] } };') == [1]
       and js_state_without_labels_src('st = { d: { name: c, across: a.across, labels: a.across.labels } };') == [])
    for rel, needle, why in ALLOW:
        ok(f"internal, kept: {needle} in {rel} ({why[:60]}...)", needle in read(rel), rel)
    print(f"\n{checks - len(fails)}/{checks} passed")
    sys.exit(1 if fails else 0)
