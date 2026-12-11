#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every module the platform runs is shipped (suitefix 2026-12-10). The update's clean-up (deploy/stale_files.py) moves
aside code files that are not on the release's list (.release_files) and the code check flags them, so a module the
web service or a worker imports must be on that list, or a later update breaks the service. The modules are found by
reading the code (no import, offline): app.py (gunicorn's app:app) and gunicorn.conf.py, and every script the units
run (each @PROJECT@/<x>.py in deploy/*.service.template: the workers, the sandbox self-check, the update), then every
local module they import, transitively: import x, from x import y, imports inside functions, importlib.import_module
and __import__ with a literal name, and a file loaded by its literal name (spec_from_file_location, run_path).
Then:
  - an installation or a release (.release_files here): each module is on the list, or on live_edits/ADDED beside the
    installation (the designed path for a file added on this server: shipped by the next release, never moved);
  - the maintainer's copy (tools/make_release.py here): each module is one the release builder copies (not left out
    by its skip rules, the maintainer's own list or a link), so the next release's list holds it;
  - neither: FAILS (no skip).
Planted negatives prove each rule fails. Run: .venv/bin/python tests/check_release_files_closure.py"""
import ast, glob, importlib.util, os, re, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "deploy"))
import stale_files  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


LOADERS = {"spec_from_file_location", "run_path", "SourceFileLoader"}


def _resolve(root, here, name):
    """The local file (relative to root) a module name names, or None (the standard library or an installed one)."""
    first = name.split(".")[0]
    for base in (here, root):
        for cand in (os.path.join(base, first + ".py"), os.path.join(base, first, "__init__.py")):
            if os.path.isfile(cand) and os.path.realpath(cand).startswith(os.path.realpath(root) + os.sep):
                return os.path.relpath(cand, root).replace(os.sep, "/")
    return None


def imports_of(root, rel):
    """The local files one file imports or loads by name (see the docstring), relative to root."""
    path = os.path.join(root, rel)
    here = os.path.dirname(path)
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=rel)
    except (OSError, SyntaxError, UnicodeDecodeError, ValueError):
        return set()
    out = set()

    def add(name):
        r = _resolve(root, here, name) if name else None
        if r:
            out.add(r)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                add(a.name)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            add(node.module)
            first = node.module.split(".")[0]
            pkg = os.path.join(root, first)
            if os.path.isdir(pkg):                                   # from package import module
                for a in node.names:
                    if os.path.isfile(os.path.join(pkg, a.name + ".py")):
                        out.add(f"{first}/{a.name}.py")
        elif isinstance(node, ast.Call):
            fn = node.func
            fname = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
            if fname in ("import_module", "__import__") and node.args and isinstance(node.args[0], ast.Constant) \
                    and isinstance(node.args[0].value, str):
                add(node.args[0].value)
            elif fname in LOADERS:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and sub.value.endswith(".py"):
                        for base in (here, root):
                            cand = os.path.join(base, sub.value)
                            if os.path.isfile(cand):
                                out.add(os.path.relpath(cand, root).replace(os.sep, "/"))
                                break
    out.discard(rel)
    return out


def entry_points(root):
    """app.py (gunicorn app:app), gunicorn.conf.py (gunicorn reads it from the working folder) and every script a unit
    template runs (@PROJECT@/<x>.py)."""
    eps = [p for p in ("app.py", "gunicorn.conf.py") if os.path.isfile(os.path.join(root, p))]
    for t in sorted(glob.glob(os.path.join(root, "deploy", "*.service.template"))):
        for m in re.finditer(r"@PROJECT@/([\w./-]+\.py)\b", open(t, encoding="utf-8").read()):
            if m.group(1) not in eps and os.path.isfile(os.path.join(root, m.group(1))):
                eps.append(m.group(1))
    return eps


def closure(root, eps):
    """{file: the file that first brought it in} for every local file the entry points need."""
    seen, todo = {e: "(entry point)" for e in eps}, list(eps)
    while todo:
        cur = todo.pop()
        for dep in sorted(imports_of(root, cur)):
            if dep not in seen:
                seen[dep] = cur
                todo.append(dep)
    return seen


def write_list(folder, rels):
    with open(os.path.join(folder, stale_files.LIST_NAME), "w", encoding="utf-8") as fh:
        fh.write("# Looking Glass: planted list\n# files: %d\n" % len(rels) + "".join(r + "\n" for r in sorted(rels)))


def listed_or_added(folder):
    """(the files on folder's .release_files, plus the platform/ files on ../live_edits/ADDED; or None, which ADDED)."""
    listed = stale_files.read_list(folder)
    if listed is None:
        return None, set()
    added = {k[len("platform/"):] for k in stale_files.read_added(os.path.join(os.path.dirname(os.path.abspath(folder)), "live_edits", "ADDED"))
             if k.startswith("platform/")}
    return listed | added, added


def not_listed(folder, mods):
    allowed, _ = listed_or_added(folder)
    return sorted(m for m in mods if m not in allowed)


def builder(root):
    spec = importlib.util.spec_from_file_location("lg_make_release_closure", os.path.join(root, "tools", "make_release.py"))
    mr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mr)
    return mr


def not_shipped(mr, root, mods, local_skip):
    """The modules the release builder would leave out (its skip rules, the maintainer's own list, a link)."""
    out = []
    for m in sorted(mods):
        parts = m.split("/")
        if (any(p in mr.PLATFORM_SKIP_DIRS for p in parts[:-1]) or parts[0] in mr.PLATFORM_SKIP_TOP or m in local_skip
                or mr.skipped(m) or os.path.islink(os.path.join(root, m))):
            out.append(m)
    return out


print("1. The entry points and their modules (read from the code)")
eps = entry_points(ROOT)
mods = closure(ROOT, eps)
workers = [e for e in eps if e not in ("app.py", "gunicorn.conf.py")]
ok("app.py and the units' scripts are found (at least 4 workers or helpers)", "app.py" in eps and len(workers) >= 4, eps)
ok("the closure is the real one: more than 50 modules, system_alerts.py and features.py among them",
   len(mods) > 50 and {"system_alerts.py", "features.py"} <= set(mods), len(mods))
for m in ("data_mode_check.py", "signup_conflicts_audit.py"):
    ok(f"{m} is in it (imported by {mods.get(m, 'nothing')})", m in mods)

print("2. Every import form is followed (a planted tree)")
with tempfile.TemporaryDirectory() as tmp:
    os.makedirs(os.path.join(tmp, "deploy")); os.makedirs(os.path.join(tmp, "pkg"))
    for n in ("a", "b", "c", "d", "e", "f", "g"):
        open(os.path.join(tmp, n + ".py"), "w").write("")
    open(os.path.join(tmp, "pkg", "__init__.py"), "w").write("")
    open(os.path.join(tmp, "pkg", "mod.py"), "w").write("")
    open(os.path.join(tmp, "deploy", "helper.py"), "w").write("")
    open(os.path.join(tmp, "app.py"), "w").write(
        "import os, a\nfrom b import x\ndef f():\n    import c\n    from pkg import mod\n"
        "import importlib\nimportlib.import_module('d')\n__import__('e')\n"
        "spec = importlib.util.spec_from_file_location('n', os.path.join(os.path.dirname(__file__), 'f.py'))\n")
    open(os.path.join(tmp, "deploy", "w.py"), "w").write("import helper\nimport g\n")
    open(os.path.join(tmp, "deploy", "x.service.template"), "w").write("ExecStart=@PROJECT@/.venv/bin/python @PROJECT@/deploy/w.py\n")
    got = set(closure(tmp, entry_points(tmp)))
    want = {"app.py", "a.py", "b.py", "c.py", "d.py", "e.py", "f.py", "pkg/__init__.py", "pkg/mod.py", "deploy/w.py", "deploy/helper.py", "g.py"}
    ok("import, from-import, in a function, import_module, __import__, a file by name, a unit's script and its folder",
       got == want, f"missing {sorted(want - got)}, extra {sorted(got - want)}")

print("3. Planted lists: a missing module fails, ADDED beside an installation counts, a link to ADDED does not")
with tempfile.TemporaryDirectory() as tmp:
    plat = os.path.join(tmp, "platform"); os.makedirs(plat); os.makedirs(os.path.join(tmp, "live_edits"))
    write_list(plat, set(mods))
    ok("the whole closure listed: nothing missing", not_listed(plat, mods) == [])
    write_list(plat, set(mods) - {"data_mode_check.py"})
    ok("one module left off the list: FAILS, naming it", not_listed(plat, mods) == ["data_mode_check.py"], not_listed(plat, mods))
    with open(os.path.join(tmp, "live_edits", "ADDED"), "w") as fh:
        fh.write("# planted\nplatform/data_mode_check.py sha256:" + "0" * 64 + "\n")
    ok("...on live_edits/ADDED beside it (added on this server, shipped by the next release): counted",
       not_listed(plat, mods) == [])
    os.rename(os.path.join(tmp, "live_edits", "ADDED"), os.path.join(tmp, "ADDED.real"))
    os.symlink(os.path.join(tmp, "ADDED.real"), os.path.join(tmp, "live_edits", "ADDED"))
    ok("...an ADDED that is a link is not read: FAILS again", not_listed(plat, mods) == ["data_mode_check.py"])

print("4. This folder")
has_list = os.path.isfile(os.path.join(ROOT, stale_files.LIST_NAME))
has_builder = os.path.isfile(os.path.join(ROOT, "tools", "make_release.py"))
ok("this folder is an installation or a release (.release_files) or the maintainer's copy (tools/make_release.py)",
   has_list or has_builder, "neither: nothing to compare with")
refused = None
if has_list:
    try:
        stale_files.read_list(ROOT)
    except stale_files.ListRefused as e:
        refused = str(e)
    ok(f"{stale_files.LIST_NAME} is read by the updater's own reader (not refused)", refused is None, refused)
    # one call writes both (stale_files.write_list): the list never names a file the fingerprints do not, nor the
    # reverse; a file added on this server goes to live_edits/ADDED, never into the release's list by hand
    try:
        fp, lst = set(stale_files.read_fingerprints(ROOT) or ()), set(stale_files.read_list(ROOT) or ())
    except stale_files.ListRefused as e:
        fp, lst = {str(e)}, set()
    ok(f"{stale_files.LIST_NAME} names exactly the files {stale_files.FINGERPRINTS_NAME} names (as the release wrote them)",
       fp == lst, f"only on the list: {sorted(lst - fp)[:5]}; only fingerprinted: {sorted(fp - lst)[:5]}")
if has_list and refused is None:
    _all, added = listed_or_added(ROOT)
    miss = not_listed(ROOT, mods)
    ok(f"every module the platform runs is on {stale_files.LIST_NAME} or live_edits/ADDED ({len(mods)} modules)", miss == [],
       [f"{m} (imported by {mods[m]})" for m in miss])
    on_added = sorted(m for m in mods if m in added and m not in (stale_files.read_list(ROOT) or ()))
    if on_added:
        print(f"      note: {len(on_added)} of them are on live_edits/ADDED only (shipped by the next release): {on_added}")
if has_builder:
    mr = builder(ROOT)
    local_skip, stops = mr.local_skip_paths(ROOT) if os.path.isfile(os.path.join(ROOT, mr.MAINTAINER_LIST)) else (set(), [])
    left = not_shipped(mr, ROOT, mods, local_skip)
    ok(f"every module the platform runs is one the release builder ships ({len(mods)} modules)", left == [], left)
    ok("...and the rule catches one it would leave out (planted on the maintainer's list)",
       not_shipped(mr, ROOT, mods, local_skip | {"data_mode_check.py"}) == ["data_mode_check.py"])

print(f"\n{checks - len(fails)}/{checks} release list closure checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
