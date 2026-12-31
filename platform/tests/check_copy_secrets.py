#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The checks' throwaway copies of the platform (and the pipeline) never take the installation's secrets: .env and
every copy of it (an editor's swap file, a .env.bak), env_backups/, secrets/, keys, certificates, key stores, SSH and
signing keys and credential files, in any case
(tests/_secret_names.py; review 2026-12-15, B21-1 and the copies found after it).
0. tests/_secret_names.py's ignore() itself, on a planted made-up tree.
1. For each copy listed in SITES: its shutil.copytree call is found in the file (a copy that is gone or renamed fails),
   each _secret_names name its ignore= uses is imported from _secret_names (never a local stand-in), its ignore= is
   rebuilt from the file as written (with the module-level names it uses) for the planted tree's own folder, and used
   for a REAL copy of that tree (.env, ..env.swp, .env.bak, env_backups/, secrets/, keys/, *.key, *.pem and more beside
   code files): the copy holds none of them (by name and by each planted path), and keeps the code.
2. Every copytree call in tests/*.py and deploy/*.py (shutil.copytree, x.copytree, a bare copytree, and a name bound
   to it, chains included) is in SITES or in NOT_PLATFORM (with its reason); so is every other reference to copytree
   (passed on, as to functools.partial; getattr(x, "copytree")) and every Path.copy()/copy_into() of the platform's
   folder; and every NOT_PLATFORM entry still exists: a new copy of the platform cannot go unchecked.
3. tests/check_pipeline_secret_files.py's SKIP (its copy of the pipeline), read with ast, holds every SECRET_NAMES
   pattern.
No secret is read: the planted files are made up.
Usage: tests/check_copy_secrets.py [platform folder to read the checks from, default this one]"""
import ast
import fnmatch
import glob
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _secret_names as SN  # noqa: E402

PLAT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(HERE)
# (file, the copy's source as written: a name, "database" for os.path.join(..., "database"), else the expression)
SITES = (("tests/_system_units.py", "PLAT"), ("tests/_system_units.py", "database"),
         ("tests/check_feed_verify_sandbox.py", "PLAT"), ("tests/check_baseline_concurrency.py", "SRC"),
         ("tests/check_feed_received_only.py", "ROOT"), ("tests/check_isolated_python.py", "PLAT"),
         ("tests/check_start_check_locale.py", "PLATFORM"), ("tests/check_tools_no_pyc.py", "PLAT"),
         ("tests/e2e_test.py", "SRC"), ("tests/check_past_days.py", "SRC"),
         ("tests/check_pipeline_secret_files.py", "DB_SRC"), ("tests/check_backup_sh.py", "proj"))
# check_pipeline_secret_files' copy of the pipeline: ignore=_skip over SKIP = _secret_names.SECRET_NAMES + the
# pipeline's data (row 3 reads SKIP). The key files it plants (deploy-key.pem, secrets/kept.pem) are written into the
# copy after it is made, so leaving *.pem out of the copy does not touch them. Its "only the planted one" is exact
# (paths == {"deploy-key.pem"}) only on a release tree, with database/.release_fingerprints; without that file the
# shipped pipeline's own check is not run and the file exits 77 (NOT_HERE)
DB_COPY = "tests/check_pipeline_secret_files.py"
# every other copytree in tests/ and deploy/, and why it is no copy of the platform or the pipeline to check here
NOT_PLATFORM = {
    ("tests/_system_units.py", "src"): "the Python environment (LG_PROBE_VENV or sys.prefix) for the probe's copy",
    ("tests/check_audit_checkpoint.py", "signer.dir"): "a made-up signer's folder made by the check",
    ("tests/check_auditor_portal.py", "sd"): "the check's own made-up audit folder, copied to damage it",
    ("tests/check_backup_scripts.py", "os.path.join(proj, 'manage')"): "four backup scripts the check copied there by name",
    ("tests/check_backup_scripts.py", "inst"): "the check's own made-up installation: those scripts and the platform's *.py, no .env, no data/",
    ("tests/check_code_integrity.py", "rel_dir"): "a release the check builds in its temporary folder",
    ("tests/check_code_links.py", "os.path.join(plat, 'templates')"): "templates/ only",
    ("tests/check_compiled_python.py", "os.path.join(PLAT, 'deploy')"): "deploy/ only",
    ("tests/check_copy_secrets.py", "src"): "this check's own planted made-up tree",
    ("tests/check_cov_audit.py", "src"): "the check's own made-up audit log folders",
    ("tests/check_cov_audit.py", "base"): "the check's own made-up audit log folder",
    ("tests/check_definition_names.py", "os.path.join(os.path.dirname(A.__file__), 'reference')"): "reference/ only",
    ("tests/check_no_default_db.py", "src"): "tests/ only (the rest of its copy are links, .env* left out)",
    ("tests/check_pipeline_shared_reads.py", "p / 'shared'"): "shared/ of the check's own made-up pipeline",
    ("tests/check_qr_local.py", "os.path.join(PLATFORM, d)"): "templates/ and static/ only",
    ("tests/check_set_aside_readers.py", "os.path.join(PLATFORM, 'reference')"): "reference/ only",
    ("tests/check_stepup.py", "os.path.join(os.path.dirname(A.__file__), 'templates')"): "templates/ only",
    ("tests/check_units_compared.py", "os.path.join(PLAT, 'deploy')"): "deploy/ only",
    ("tests/check_units_install_all.py", "os.path.join(PLAT, 'deploy')"): "deploy/ only",
    ("tests/check_verify_constituency_rule.py", "os.path.join(ROOT, name)"): "tests/ only (name == 'tests', ignore "
    "__pycache__); every other entry of the platform is a link to the installation's own, never a copy; .env, every "
    ".env*, data, logs and backups are neither copied nor linked; the copy gets its own made-up .env and empty data/",
    ("tests/lg_inproc.py", "src"): "data/ of the in-process copy (code entries are links), by design (its docstring)",
    ("deploy/library_copy.py", "old"): "a library folder moved across file systems",
}
SN_NAMES = ("ignore", "secret_name", "SECRET_NAMES")
PLANTED = (".env", "..env.swp", ".env.bak", "env_backups/old", "secrets/s", "keys/k", "feed.key", "tls.pem",
           "deploy/x.key", "database/.env", "database/..env.swp", "database/secrets/s", ".ENV", "FEED.KEY", "x.pem.bak",
           "store.p12", "id_ed25519", "deploy/id_rsa.pub", ".netrc", ".git-credentials", "credentials.json",
           "feed_signing_ed25519", "vault.kdbx", "note.gpg", "x.swn")
CODE = ("app.py", "deploy/service_unit.py", "pipeline_secrets.py", "counting_keys.py", "database/worker.py")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


def source_of(call):
    a = call.args[0] if call.args else None
    if a is None:
        return None
    if isinstance(a, ast.Name):
        return a.id
    if isinstance(a, ast.Call) and a.args and isinstance(a.args[-1], ast.Constant) and a.args[-1].value == "database":
        return "database"
    return ast.unparse(a)


def copytree_names(tree):
    """copytree and every name bound to it: from shutil import copytree as y; y = <x>.copytree, y: T = ..., a tuple
    target, and chains (z = y), until nothing new is found."""
    names = {"copytree"}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "shutil":
            names |= {a.asname for a in n.names if a.name == "copytree" and a.asname}
    pairs = []
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple) and len(t.elts) == len(n.value.elts):
                    pairs += list(zip(t.elts, n.value.elts))
                else:
                    pairs.append((t, n.value))
    while True:
        new = {t.id for t, v in pairs if isinstance(t, ast.Name) and t.id not in names
               and ((isinstance(v, ast.Attribute) and v.attr == "copytree") or (isinstance(v, ast.Name) and v.id in names))}
        if not new:
            return names
        names |= new


def all_copies(tree):
    """Every copytree call: shutil.copytree(...), x.copytree(...), a bare copytree(...), and y(...) for every name y
    bound to it (copytree_names)."""
    names = copytree_names(tree)
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and ((isinstance(n.func, ast.Attribute) and n.func.attr == "copytree")
                 or (isinstance(n.func, ast.Name) and n.func.id in names))]


PLAT_NAMES = {"PLAT", "SRC", "ROOT", "PLATFORM", "DB_SRC", "HERE"}


def other_copies(tree):
    """[(line, key)]: every other way to copy a folder: any reference to copytree that is not the function of a call
    (an alias, an argument as to functools.partial or a retry, an attribute or tuple target), from shutil import
    copytree as y, getattr(x, "copytree"), and Python 3.14's Path.copy()/copy_into() on a path whose expression names
    the platform's or the pipeline's folder (PLAT_NAMES)."""
    names = copytree_names(tree)
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    out = []
    for n in ast.walk(tree):
        if id(n) in called and not isinstance(n, ast.Call):
            continue
        if isinstance(n, ast.Attribute) and n.attr == "copytree":
            out.append((n.lineno, f"ref: {ast.unparse(n)}"))
        elif isinstance(n, ast.Name) and n.id in names and isinstance(n.ctx, ast.Load):
            out.append((n.lineno, f"ref: {n.id}"))
        elif isinstance(n, ast.ImportFrom) and n.module == "shutil":
            out += [(n.lineno, f"ref: from shutil import copytree as {a.asname}") for a in n.names
                    if a.name == "copytree" and a.asname]
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "getattr" and len(n.args) > 1 \
                and isinstance(n.args[1], ast.Constant) and n.args[1].value == "copytree":
            out.append((n.lineno, f"ref: {ast.unparse(n)}"))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("copy", "copy_into") \
                and {x.id for x in ast.walk(n.func.value) if isinstance(x, ast.Name)} & PLAT_NAMES:
            out.append((n.lineno, f"{n.func.attr}: {ast.unparse(n.func.value)}"))
    return out


def module_defs(tree):
    defs = {}
    for n in tree.body:
        if isinstance(n, ast.FunctionDef):
            defs[n.name] = n
        elif isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            defs[n.targets[0].id] = n
    return defs


def needed(node, defs, have):
    """The module-level definitions node uses (and theirs), in the order to run them."""
    out = []
    for nm in sorted({x.id for x in ast.walk(node) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load)}):
        if nm in defs and nm not in have:
            have.add(nm)
            out += needed(defs[nm], defs, have) + [defs[nm]]
    return out


def sn_imports(tree):
    """(names imported with from _secret_names import <name>, names the module itself is imported as)."""
    names, mods = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "_secret_names":
            names |= {a.name for a in n.names if a.asname in (None, a.name)}
        elif isinstance(n, ast.Import):
            mods |= {a.asname or a.name for a in n.names if a.name == "_secret_names"}
    return names, mods


def rebuild(tree, path, call):
    """(make, problem): make(src) rebuilds the copy's ignore= as the file writes it, with src as the folder its
    source names (SRC, PLAT, ROOT, PLATFORM, HERE); problem is a _secret_names name used and not imported from it."""
    kw = next((k.value for k in call.keywords if k.arg == "ignore"), None)
    if kw is None:
        return (lambda src: None), ""
    imported, mods = sn_imports(tree)
    defs = module_defs(tree)
    base_names = {"os", "shutil", "fnmatch", "SRC", "PLAT", "ROOT", "PLATFORM", "HERE"} | imported | mods
    deps = sorted(needed(kw, defs, set(base_names)), key=lambda n: n.lineno)
    used = {x.id for node in [kw] + deps for x in ast.walk(node) if isinstance(x, ast.Name)
            and isinstance(x.ctx, ast.Load) and x.id in SN_NAMES and x.id not in defs}
    missing = sorted(used - imported)

    def make(src):
        ns = {"os": os, "shutil": shutil, "fnmatch": fnmatch, "SRC": src, "PLAT": src, "ROOT": src, "PLATFORM": src,
              "HERE": src}
        ns.update({n: getattr(SN, n) for n in imported if hasattr(SN, n)})
        ns.update({m: SN for m in mods})
        for node in deps:
            exec(compile(ast.Module([node], []), path, "exec"), ns)
        return eval(compile(ast.Expression(kw), path, "eval"), ns)
    return make, (f"uses {', '.join(missing)} without from _secret_names import" if missing else "")


def planted_copy(make):
    """A REAL copy of a planted made-up tree, its ignore made by make(the tree's own folder): (secret names it took,
    code it left out)."""
    t = tempfile.mkdtemp(prefix="lg-check-copy-secrets-")
    try:
        src = os.path.join(t, "src")
        for rel in PLANTED + CODE:
            p = os.path.join(src, *rel.split("/"))
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("made-up\n")
        fn = make(src)
        if fn is None:
            return ["no ignore="], []
        dst = os.path.join(t, "dst")
        shutil.copytree(src, dst, symlinks=True, ignore=fn)
        got = {os.path.relpath(os.path.join(dp, x), dst).replace(os.sep, "/") for dp, dn, fn_ in os.walk(dst)
               for x in dn + fn_}
        # each planted secret by its own path too, not only through secret_name() (a list gone wrong is not its own judge)
        took = {g for g in got if any(map(SN.secret_name, g.split("/")))} | (set(PLANTED) & got)
        return sorted(took), sorted(set(CODE) - got)
    finally:
        shutil.rmtree(t, ignore_errors=True)


print("0. The shared list itself, on the planted tree")
took, lost = planted_copy(lambda src: SN.ignore())
ok("_secret_names.ignore(): none of the planted secret names copied, the code kept", not took and not lost, (took, lost))

print(f"1. Each throwaway copy of the platform or the pipeline (read from {PLAT})")
for rel, source in SITES:
    path = os.path.join(PLAT, *rel.split("/"))
    if not os.path.isfile(path):
        ok(f"{rel}: there", False, path)
        continue
    tree = ast.parse(open(path, encoding="utf-8").read(), path)
    calls = [c for c in all_copies(tree) if source_of(c) == source]
    if not calls:
        ok(f"{rel}: its copy of {source} is found (copytree)", False, "not found: moved or renamed?")
        continue
    for call in calls:
        where = f"{rel}:{call.lineno}"
        make, problem = rebuild(tree, path, call)
        ok(f"{where}: every _secret_names name its ignore= uses is imported from _secret_names", not problem, problem)
        try:
            took, lost = planted_copy(make)
        except Exception as e:                       # an ignore= this check cannot rebuild fails, in words
            ok(f"{where}: its ignore= could be rebuilt here", False, f"{type(e).__name__}: {e}")
            continue
        ok(f"{where}: the copy of {source} leaves out .env, its copies, env_backups/, secrets/ and keys; the code is "
           "kept", not took and not lost, (took, lost))

print("2. Every copytree in tests/ and deploy/ is checked above or named as no copy of the platform")
found, unlisted = set(), []
for path in sorted(glob.glob(os.path.join(PLAT, "tests", "*.py")) + glob.glob(os.path.join(PLAT, "deploy", "*.py"))):
    rel = os.path.relpath(path, PLAT).replace(os.sep, "/")
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), path)
    except (SyntaxError, UnicodeDecodeError) as e:
        ok(f"{rel}: read", False, f"{type(e).__name__}: {e}")
        continue
    for call in all_copies(tree):
        key = (rel, source_of(call))
        found.add(key)
        if key not in SITES and key not in NOT_PLATFORM:
            unlisted.append(f"{rel}:{call.lineno} copytree({key[1]})")
    for line, what in other_copies(tree):              # never in SITES: a copy this check cannot rebuild
        found.add((rel, what))
        if (rel, what) not in NOT_PLATFORM:
            unlisted.append(f"{rel}:{line} {what}")
ok(f"every copytree in tests/*.py and deploy/*.py ({len(found)} sources and other references) is in SITES or "
   "NOT_PLATFORM; no other reference to copytree, no Path.copy()/copy_into() of the platform", not unlisted, unlisted)
gone = sorted(f"{a}: {b}" for a, b in NOT_PLATFORM if (a, b) not in found)
ok("…and every NOT_PLATFORM entry still exists (the list stays exact)", not gone, gone)


def patterns_of(node, names, mods):
    """The patterns of an expression of tuples joined by +: literal tuples or lists of strings, and SECRET_NAMES (as
    <module>.SECRET_NAMES of an import of _secret_names, or a name imported from it); None for anything else."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = patterns_of(node.left, names, mods), patterns_of(node.right, names, mods)
        return None if a is None or b is None else a + b
    if (isinstance(node, ast.Attribute) and node.attr == "SECRET_NAMES" and isinstance(node.value, ast.Name)
            and node.value.id in mods) or (isinstance(node, ast.Name) and node.id == "SECRET_NAMES" and node.id in names):
        return tuple(SN.SECRET_NAMES)
    try:
        v = ast.literal_eval(node)
    except ValueError:
        return None
    return tuple(v) if isinstance(v, (tuple, list)) and all(isinstance(x, str) for x in v) else None


print(f"3. {DB_COPY}'s SKIP, read as written")
path = os.path.join(PLAT, *DB_COPY.split("/"))
if not os.path.isfile(path):
    ok(f"{DB_COPY}: there", False, path)
else:
    tree = ast.parse(open(path, encoding="utf-8").read(), path)
    names, mods = sn_imports(tree)
    node = next((n.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                 and isinstance(n.targets[0], ast.Name) and n.targets[0].id == "SKIP"), None)
    skip = patterns_of(node, names, mods) if node is not None else None
    missing = sorted(set(SN.SECRET_NAMES) - set(skip or ()))
    ok(f"{DB_COPY}: SKIP (read with ast, SECRET_NAMES taken from _secret_names) holds every SECRET_NAMES pattern "
       "(.env, .env.*, env_backups, secrets, *.key, *.swp, *.swn among them), lower case as _skip matches them",
       skip is not None and not missing and all(s == s.lower() for s in skip),
       "SKIP not found or not tuples of strings joined by +" if skip is None else missing or skip)

print(f"\n{checks - len(fails)} of {checks} copy-secrets checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
