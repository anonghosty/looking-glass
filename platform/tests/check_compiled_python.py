#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""What Python could load from the code folders before any daily check runs, and compiled Python beside the code.

A. The start check (deploy/verify_install.py --links-only, every unit's ExecCondition and the pipeline's run.sh)
   refuses (exit 4) an entry at the top of the platform's or the pipeline's folder that the release does not list and
   Python would import: a folder named like an installed or standard module (json/), a folder holding Python code
   (flask/__init__.py, .hidden/__init__.py), a top-level .py, .so or .pth file. Another unlisted entry (notes/) is named,
   the start goes on. Compiled Python (__pycache__/, *.pyc) is named, the start goes on.
B. The daily check and verify_install.py report compiled Python beside the code as HIGH (platform/__pycache__/json.*.pyc
   included); the update's step moves it aside (never deleted).
C. The units and the pipeline's run keep compiled Python in a private folder: every service template sets
   RuntimeDirectory=%N-pycache and PYTHONPYCACHEPREFIX=%t/%N-pycache, and gives every python -I command the same folder
   with -X pycache_prefix; run.sh does the same with logs/.pycache, made empty at each run. One template, by name, keeps none at
   all: the evidence feed's folders on /run outlive a run (its status), so every Python start there gets the path under /dev/null.
D. A forged compiled file beside an untouched module, both kinds Python trusts (a timestamp header matching the
   source's time and size; an unchecked hash-based file, flags 0b01), runs without the private folder (the control)
   and does NOT run with the units' environment (Environment= lines of the template) nor with -I -X pycache_prefix.
E. The release builder ships no compiled Python (tools/make_release.py: the maintainer's copy only).
Run: .venv/bin/python tests/check_compiled_python.py"""
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PLAT)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
os.environ.setdefault("LG_QUIET", "1")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if info and not cond else ""), flush=True)


def put(root, rel, text=None):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text if text is not None else f"content of {rel}\n")
    return p


import stale_files as SF  # noqa: E402
import verify_install as VI  # noqa: E402

W = tempfile.mkdtemp(prefix="lg-compiled-")
TAG = sys.implementation.cache_tag


def layout(name, part="platform"):
    root = os.path.join(W, name)
    files = (["app.py", "auth.py", "static/js/app.js", "templates/index.html", "deploy/update_libraries.sh"]
             if part == "platform" else ["shadowserver_pipeline.py", "run.sh", "bin/shadowserver", "tests/test_x.py"])
    for r in files:
        put(root, r)
    SF.write_list(root, history=[])
    return root


def run_sh_places(env):
    """Where the pipeline's run.sh is looked for: beside the platform, then $LG_PIPELINE_DIR when it is set."""
    return [os.path.join(PLAT, "..", "database", "run.sh")] + (
        [os.path.join(env["LG_PIPELINE_DIR"], "run.sh")] if env.get("LG_PIPELINE_DIR") else [])


def start(root, part="platform"):
    lines = []
    code = getattr(VI, "links_only", lambda *a, **k: None)(root, part, out=lines.append)
    return code, "\n".join(lines)


try:
    print("A. The start check")
    for label, part, plant in (
            ("a folder named like a standard module (json/, empty)", "platform", ["json/"]),
            ("a folder holding __init__.py, named like a library (flask/)", "platform", ["flask/__init__.py"]),
            ("a hidden folder holding __init__.py (.hidden/)", "platform", [".hidden/__init__.py"]),
            ("a folder holding a .py (evilpkg/mod.py)", "platform", ["evilpkg/mod.py"]),
            ("a top-level .py the release does not list (evil.py)", "platform", ["evil.py"]),
            ("a top-level .pth", "platform", ["x.pth"]),
            ("a top-level .so", "platform", ["x.so"]),
            ("the pipeline's folder: pymongo/__init__.py", "database", ["pymongo/__init__.py"]),
            ("the pipeline's folder: lib/x.py", "database", ["lib/x.py"])):
        root = layout("a_" + re.sub(r"\W", "_", label)[:40], part)
        for r in plant:
            if r.endswith("/"):
                os.makedirs(os.path.join(root, r), exist_ok=True)
            else:
                put(root, r)
        code, text = start(root, part)
        ok(f"{label}: refused, exit 4, named", code == 4 and plant[0].split("/")[0] in text, (code, text))
    root = layout("a_notes")
    put(root, "notes/readme.txt")
    code, text = start(root)
    ok("an unlisted folder without code (notes/): named, the start goes on (exit 0)", code == 0 and "notes/" in text,
       (code, text))
    root = layout("a_pyc")
    put(root, f"__pycache__/json.{TAG}.pyc", "x")
    code, text = start(root)
    ok("compiled Python at the top (__pycache__/json.*.pyc): named as HIGH, the start goes on", code == 0
       and "compiled Python" in text and "HIGH" in text, (code, text))
    clean = layout("a_clean")
    code, text = start(clean)
    ok("a clean folder: exit 0, nothing said", code == 0 and not text, (code, text))

    print("\nB. The daily check, verify_install.py and the update's step")
    root = layout("b_pyc")
    put(root, f"__pycache__/json.{TAG}.pyc", "x")
    put(root, f"__pycache__/auth.{TAG}.pyc", "x")
    put(root, "deploy/stray.pyc", "x")
    lines = []
    code = VI.run(root, "platform", out=lines.append)
    text = "\n".join(lines)
    ok("verify_install.py: each compiled file NOT IN THE RELEASE and HIGH, exit 1",
       code == VI.DIFFERENT and all(re.search(r"HIGH\s+" + re.escape(r) + ":", text) for r in
                                    (f"__pycache__/json.{TAG}.pyc", f"__pycache__/auth.{TAG}.pyc", "deploy/stray.pyc")), text)
    ents = {e["rel"]: e for e in getattr(SF, "unlisted_entries", lambda *a, **k: [])(root, "platform", SF.read_list(root))}
    ok("the one definition (unlisted_entries) names them HIGH, compiled",
       all(ents.get(r, {}).get("high") and ents.get(r, {}).get("compiled")
           for r in (f"__pycache__/json.{TAG}.pyc", "deploy/stray.pyc")), sorted(ents))
    lines = []
    SF.run(root, "platform", out=lines.append)
    bk = os.path.join(root, "backups")
    ok("the update's step moves them aside (never deleted), the source untouched",
       not os.path.exists(os.path.join(root, "__pycache__")) and not os.path.exists(os.path.join(root, "deploy", "stray.pyc"))
       and os.path.isfile(os.path.join(root, "auth.py"))
       and os.path.isdir(bk)                     # no backups/ at all: a failed row, not a crash of the whole check
       and any(os.path.isfile(os.path.join(bk, x, "__pycache__", f"json.{TAG}.pyc")) for x in os.listdir(bk)), "\n".join(lines))

    print("\nC. The units and the pipeline's run keep compiled Python in a private folder")
    tdir = os.path.join(PLAT, "deploy")
    temps = sorted(f for f in os.listdir(tdir) if f.endswith(".service.template"))
    none, nowhere = "looking-glass-evidence.service.template", "-I -X pycache_prefix=/dev/null/looking-glass-no-pycache @PROJECT@/"

    def keeps_none(t):
        """Every Python start of this unit, with -I or not, keeps no compiled file, and no other folder for them is named."""
        starts = [ln for ln in t.splitlines() if re.match(r"Exec\w+=", ln) and re.search(r"python|\.py\b", ln)]
        return bool(starts) and all(re.fullmatch(r"Exec\w+=-?@PROJECT@/\.venv/bin/python " + re.escape(nowhere) + r"[^;]+", ln) for ln in starts) \
            and "PYTHONPYCACHEPREFIX" not in t and "-pycache" not in t.replace(nowhere, "")
    bad = [] if none in temps else [f"{none}: not there"]
    for f in temps:
        t = open(os.path.join(tdir, f), encoding="utf-8").read()
        if f == none:
            bad += [] if keeps_none(t) else [f"{f}: a Python start that could keep or read compiled files"]
            continue
        if "RuntimeDirectory=%N-pycache" not in t or "Environment=PYTHONPYCACHEPREFIX=%t/%N-pycache" not in t:
            bad.append(f"{f}: no private folder")
        for ln in t.splitlines():
            if re.search(r"python3?\s+-I\b", ln) and "-X pycache_prefix=%t/%N-pycache" not in ln:
                bad.append(f"{f}: {ln.strip()[:80]}")
    ok(f"every service template ({len(temps)}) sets the private folder, and every python -I gets it; the evidence feed's keeps none at all", temps and not bad, bad)
    t = open(os.path.join(tdir, none), encoding="utf-8").read()
    ok("...and that rule sees a start without it, one more without it, a folder of its own and a variable", keeps_none(t) and not any(map(keeps_none, (
        t.replace(nowhere, "-I @PROJECT@/"), t.replace(nowhere, "@PROJECT@/"), t + "\nExecStartPre=/usr/bin/python3 -I @PROJECT@/x.py\n",
        t.replace(nowhere, nowhere.replace("/dev/null/looking-glass-no-pycache", "%t/%N/x")), t + "\nRuntimeDirectory=%N-pycache\n", t + "\nEnvironment=PYTHONPYCACHEPREFIX=%t/%N\n"))))
    rs = None
    ok("an empty LG_PIPELINE_DIR names no run.sh (never /run.sh)", "/run.sh" not in run_sh_places({"LG_PIPELINE_DIR": ""})
       and run_sh_places({"LG_PIPELINE_DIR": "/x/p"})[-1] == "/x/p/run.sh", run_sh_places({"LG_PIPELINE_DIR": ""}))
    for c in run_sh_places(os.environ):
        if os.path.isfile(c):
            rs = open(c, encoding="utf-8").read()
            break
    if rs is None:
        ok("the pipeline's run.sh found (beside the platform, or LG_PIPELINE_DIR)", False)
    else:
        before, _, after = rs.partition('\npycache="$(pwd -P)/logs/.pycache"\n')
        before, after = before.splitlines(), after.splitlines()
        ok("run.sh: PYTHONPYCACHEPREFIX set, made empty at each run, and every python3 -I gets it", len(after) > 20
           and 'export PYTHONPYCACHEPREFIX="$pycache"' in rs and 'rm -rf -- "$pycache"' in rs
           and all('-X pycache_prefix="$pycache"' in ln for ln in after if re.search(r"python3 -I\b", ln)),
           [ln for ln in after if "python3 -I" in ln])
        # before that folder exists (a start as root in another account's folder) nothing compiled is kept at all
        ok("...one before the folder is made keeps none", all("-X pycache_prefix=/dev/null/looking-glass-no-pycache" in ln
                                                              for ln in before if re.search(r"python3 -I\b", ln)), before[-3:])

    print("\nD. A forged compiled file beside an untouched module")
    from importlib import _bootstrap_external as BE  # noqa: E402  (the standard library's own pyc writer)
    mod = os.path.join(W, "d_mod")
    src = put(mod, "auth.py", "X = 'source'\n")
    marker = os.path.join(W, "forged-ran")
    forged = compile(f"X = 'forged'\nopen({marker!r}, 'w').write('ran')\n", src, "exec")
    st = os.stat(src)
    unit = open(os.path.join(tdir, "looking-glass.service.template"), encoding="utf-8").read()
    envs = {}
    for ln in unit.splitlines():
        if ln.startswith("Environment="):
            for kv in ln[len("Environment="):].split():
                k, _, v = kv.partition("=")
                envs[k] = v.replace("%t", os.path.join(W, "run")).replace("%N", "looking-glass")
    for kind, data in (("a timestamp header (source time and size match)",
                        BE._code_to_timestamp_pyc(forged, int(st.st_mtime), st.st_size)),
                       ("an unchecked hash-based file (flags 0b01)",
                        BE._code_to_hash_pyc(forged, importlib.util.source_hash(open(src, "rb").read()), checked=False))):
        cache = os.path.join(mod, "__pycache__")
        os.makedirs(cache, exist_ok=True)
        with open(os.path.join(cache, f"auth.{TAG}.pyc"), "wb") as fh:
            fh.write(data)
        os.utime(src, (st.st_atime, st.st_mtime))

        def run(env_extra, args=()):
            if os.path.exists(marker):
                os.remove(marker)
            env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
            env.update(env_extra)
            # -S: no site.py, so no .pth file of the environment (deploy/safe_libraries.py lg_no_pycache.pth sets a
            # pycache_prefix in every start) hides the forged file; the env and -X given here are the only difference
            r = subprocess.run([sys.executable, "-S", *args, "-c", f"import sys; sys.path.insert(0, {mod!r}); import auth; "
                                "print(auth.X)"], cwd=mod, env=env,
                               capture_output=True, text=True, timeout=60)
            return r.stdout.strip(), os.path.exists(marker)
        out0, ran0 = run({"PYTHONDONTWRITEBYTECODE": "1"})
        ok(f"{kind}: the control, no private folder: the forged file runs", out0 == "forged" and ran0, (out0, ran0))
        out1, ran1 = run(dict(envs, PYTHONDONTWRITEBYTECODE="1"))
        ok(f"{kind}: with the unit's Environment= lines (PYTHONPYCACHEPREFIX): the source runs, the forged file not",
           out1 == "source" and not ran1 and "PYTHONPYCACHEPREFIX" in envs, (out1, ran1, envs))
        out2, ran2 = run({}, ("-I", "-X", "pycache_prefix=" + os.path.join(W, "run", "x-pycache")))
        ok(f"{kind}: with -I -X pycache_prefix (the units' python -I commands): the forged file does not run",
           out2 == "source" and not ran2, (out2, ran2))
        out3, ran3 = run({}, ("-I", "-X", "pycache_prefix=/dev/null/looking-glass-no-pycache"))
        ok(f"{kind}: with the path under /dev/null (the evidence feed): the forged file does not run", out3 == "source" and not ran3, (out3, ran3))
    root = layout("d_start")
    os.makedirs(os.path.join(root, "__pycache__"))
    shutil.copy2(os.path.join(mod, "__pycache__", f"auth.{TAG}.pyc"), os.path.join(root, "__pycache__", f"auth.{TAG}.pyc"))
    code, text = start(root)
    ok("the start check names the forged file", "compiled Python" in text and f"auth.{TAG}.pyc" in text, (code, text))

    print("\nE. The release builder ships no compiled Python")
    mr = os.path.join(PLAT, "tools", "make_release.py")
    if os.path.isfile(mr):
        src_mr = open(mr, encoding="utf-8").read()
        skip = re.search(r"PLATFORM_SKIP = \[(.*?)\]\n", src_mr, re.S)
        dirs = re.search(r"PLATFORM_SKIP_DIRS = \{(.*?)\}", src_mr)
        db = re.search(r"DATABASE_FILES = \[(.*?)\]", src_mr, re.S)
        ok("make_release.py: *.pyc left out of the platform, __pycache__ folders not walked, no compiled file named "
           "for the pipeline", skip and '"*.pyc"' in skip.group(1) and dirs and '"__pycache__"' in dirs.group(1)
           and db and ".pyc" not in db.group(1) and "__pycache__" not in db.group(1))
    else:
        print("  (tools/make_release.py is the maintainer's: on an installation this part has nothing to look at)")
    tgz = os.environ.get("LG_RELEASE_TGZ", "")
    if tgz:
        import tarfile
        with tarfile.open(tgz) as tf:
            bad = [n for n in tf.getnames() if "__pycache__" in n.split("/") or n.endswith((".pyc", ".pyo"))]
        ok(f"the release file {os.path.basename(tgz)} holds no compiled Python", not bad, bad[:5])
    print("\nF. A release never refuses its own modules: lists absent, unreadable, or not this code")

    def planted_start(name, setup):
        root = layout("f_" + name)
        os.makedirs(os.path.join(root, "json"))
        put(root, "asn_prefixes.py", "NEW = 1\n")                  # the release's own new module (not on old lists)
        setup(root)
        return start(root)
    cases = (
        ("an update stopped between the code and the lists (new code, old lists)",
         lambda r: put(r, "auth.py", "changed by the new release\n")),
        ("no lists", lambda r: [os.remove(os.path.join(r, n)) for n in (SF.LIST_NAME, SF.HISTORY_NAME, SF.FINGERPRINTS_NAME)]),
        ("unreadable lists (the count line does not match)",
         lambda r: open(os.path.join(r, SF.FINGERPRINTS_NAME), "a").write("0" * 64 + "  extra.py\n")),
        ("lists newer than the code (a file they list is not here yet)",
         lambda r: os.remove(os.path.join(r, "templates", "index.html"))))
    for label, setup in cases:
        code, text = planted_start(re.sub(r"\W", "_", label)[:30], setup)
        # without readable lists a top-level file cannot be told from the release's own: only folders are named
        files_too = label.startswith(("an update stopped", "lists newer"))
        ok(f"{label}: nothing refused (exit 0); json/{' and asn_prefixes.py' if files_too else ''} named HIGH with why "
           "they are not refused",
           code == 0 and "json" in text and ("asn_prefixes.py" in text or not files_too) and "not refused" in text
           and "HIGH" in text, (code, text))
    root = layout("f_match")
    put(root, "asn_prefixes.py", "NEW = 1\n")
    code, text = start(root)
    ok("lists that describe the code: an unlisted top-level module is refused (exit 4)", code == 4, (code, text))
    t0 = __import__("time").monotonic()
    getattr(SF, "lists_match", lambda f: None)(PLAT if os.path.isfile(os.path.join(PLAT, SF.FINGERPRINTS_NAME)) else root)
    took = __import__("time").monotonic() - t0
    ok(f"lists_match() reads every listed file in well under a second ({took:.2f} s)", took < 1.0, took)

    print("\nG. The update refuses before anything changes (incoming release's lists)")
    import hashlib
    top = os.path.join(W, "g_repo")
    plat_g = os.path.join(top, "platform")
    for r in ("app.py", "auth.py", "static/js/app.js", "templates/index.html"):
        put(plat_g, r)
    SF.write_list(plat_g, history=[])

    def git(*a):
        return subprocess.run(["git", "-C", top, *a], capture_output=True, text=True,
                              env=dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
                                       GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
                                       GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org"))
    if not shutil.which("git"):
        ok("git is here (the update's preflight reads the incoming release with it)", False)
    else:
        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "r1")
        put(plat_g, "asn_prefixes.py", "NEW = 1\n")              # the next release adds a module
        SF.write_list(plat_g)
        git("add", "-A")
        git("commit", "-q", "-m", "r2")
        git("tag", "v2026.12.02")
        git("checkout", "-q", "HEAD~1")                          # the installation is still on r1
        os.makedirs(os.path.join(plat_g, "json"))
        put(plat_g, "json/__init__.py", "x = 1\n")               # a top-level json/ folder
        put(plat_g, "admin_tool.py", "print('mine')\n")          # an administrator's own script at the top

        def tree_hash():
            h = hashlib.sha256()
            for cur, dirs, files in os.walk(top):
                dirs[:] = sorted(d for d in dirs if d != ".git")
                for f in sorted(files):
                    p = os.path.join(cur, f)
                    h.update(os.path.relpath(p, top).encode() + b"\0" + open(p, "rb").read())
            return h.hexdigest()
        before = tree_hash()
        sys.path.insert(0, os.path.join(PLAT, "deploy"))
        import update_run as UR                                    # noqa: E402
        UR.PROJECT = plat_g
        try:
            bad = UR.incoming_refusals(top, "refs/tags/v2026.12.02")
        except Exception as e:                                     # noqa: BLE001
            bad = [("error", "", type(e).__name__, str(e))]
        rels = sorted(b[2] for b in bad)
        ok("json/ and the administrator's own admin_tool.py would be refused by the new release: the update says so",
           rels == ["admin_tool.py", "json"], bad)
        ok("...the release's own new module (asn_prefixes.py, on the incoming list) is not", "asn_prefixes.py" not in rels)
        txt = UR.refusal_text(bad, "v2026.12.02") if bad and bad[0][0] != "error" else ""
        ok("...the message names each and the exact command that moves it aside, and says the code was not changed",
           all(f"--quarantine {r}" in txt for r in ("json", "admin_tool.py")) and "The code was not changed" in txt, txt)
        here, UR.HERE = UR.HERE, "/srv/looking glass/platform/deploy"
        try:
            txt = UR.refusal_text([("platform", "/srv/looking glass/platform", "my tool.py", "a made-up reason")], "v2026.12.02")
        finally:
            UR.HERE = here
        ok("...in a folder whose path holds a space, a shell reads that command as it is meant",
           shlex.split(txt.split("Move it aside with: ", 1)[1].split(". The code was not changed", 1)[0])
           == ["python3", "/srv/looking glass/platform/deploy/verify_install.py", "--folder", "/srv/looking glass/platform", "--part", "platform",
               "--quarantine", "my tool.py"], txt)
        ok("...nothing in the folders changed (byte for byte)", tree_hash() == before)
        src_ur = open(os.path.join(PLAT, "deploy", "update_run.py"), encoding="utf-8").read()
        upd = src_ur[src_ur.index("def update(run):"):]
        ok("update(): the check runs before the code moves", "incoming_refusals(" in upd
           and upd.index("incoming_refusals(") < upd.index('"moving the code'))

    print("\nH. install.sh checks before it changes anything")
    inst = os.path.join(PLAT, "..", "install.sh")
    if not os.path.isfile(inst):
        ok("install.sh found beside the platform", False)
    else:
        isrc = open(inst, encoding="utf-8").read()
        a = isrc.find("# before anything is changed: what the start check would refuse")
        b = isrc.find("# copies of .env an earlier installer")
        ok("the check comes before the first change (the .env copies' move)", 0 < a < b, (a, b))
        block = isrc[a:b]
        root = os.path.join(W, "h_root")
        hp = os.path.join(root, "platform")
        for r in ("app.py", "auth.py"):
            put(hp, r)
        shutil.copytree(os.path.join(PLAT, "deploy"), os.path.join(hp, "deploy"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        SF.write_list(hp, history=[])
        os.makedirs(os.path.join(hp, "json"))
        log = os.path.join(W, "h.log")
        r = subprocess.run(["bash", "-c", f'set -Eeuo pipefail\nPF_DIR="{hp}"; DB_DIR="{root}/database"; LOG="{log}"\n'
                            f'. "{hp}/deploy/pycache.sh"\n' + block + "\necho went-on"],
                           capture_output=True, text=True, timeout=120)
        ok("install.sh on an installation with a top-level json/: stops (exit 4), names it and the command, changes nothing",
           r.returncode == 4 and "json" in r.stdout and "--quarantine json" in r.stdout and "went-on" not in r.stdout
           and "Nothing was changed" in r.stdout, (r.returncode, r.stdout[-800:], r.stderr[-400:]))
        os.rmdir(os.path.join(hp, "json"))
        r = subprocess.run(["bash", "-c", f'set -Eeuo pipefail\nPF_DIR="{hp}"; DB_DIR="{root}/database"; LOG="{log}"\n'
                            f'. "{hp}/deploy/pycache.sh"\n' + block + "\necho went-on"],
                           capture_output=True, text=True, timeout=120)
        ok("...and without it, the installer goes on", r.returncode == 0 and "went-on" in r.stdout, (r.returncode, r.stdout[-400:]))

    print("\nI. --quarantine moves a whole unlisted folder aside")
    root = layout("i_q")
    put(root, "json/__init__.py", "x = 1\n")
    put(root, "evilpkg/__init__.py", "x = 1\n")
    put(root, "evilpkg/sub/mod.py", "x = 2\n")
    put(root, ".hidden/__init__.py", "x = 3\n")
    code, _ = start(root)
    ok("before: the start is refused", code == 4, code)
    for rel in ("json", "evilpkg/", ".hidden"):
        lines = []
        rc = VI.quarantine(root, "platform", rel, out=lines.append)
        name = rel.rstrip("/")
        moved = [d for d in os.listdir(os.path.join(root, "backups")) if d.startswith("quarantine-")] \
            if os.path.isdir(os.path.join(root, "backups")) else []
        logs = "".join(open(os.path.join(root, "backups", d, "moved.log")).read() for d in moved
                       if os.path.isfile(os.path.join(root, "backups", d, "moved.log")))
        ok(f"{rel}: moved whole (exit 0), not in the folder any more, moved.log names its files",
           rc == 0 and not os.path.lexists(os.path.join(root, name)) and f"platform/{name}/__init__.py" in logs
           and any(os.path.isdir(os.path.join(root, "backups", d, name)) for d in moved), (rc, lines, logs[-500:]))
    ok("evilpkg/sub/mod.py moved with it", "platform/evilpkg/sub/mod.py" in logs, logs[-500:])
    code, text = start(root)
    ok("after: the start check passes (exit 0)", code == 0, (code, text))
    lines = []
    ok("a shipped file or a named folder is not moved this way (data/, auth.py)",
       VI.quarantine(root, "platform", "data", out=lines.append) != 0 and os.path.isfile(os.path.join(root, "auth.py")))

    print("\nJ. The pipeline's own check (shared mode, database/shared_files.py)")
    jroot = os.path.join(W, "j")
    jp, jd = os.path.join(jroot, "platform"), os.path.join(jroot, "database")
    put(jp, "app.py")
    os.makedirs(os.path.join(jp, "deploy"))
    shutil.copy2(os.path.join(PLAT, "deploy", "stale_files.py"), os.path.join(jp, "deploy", "stale_files.py"))
    for r in ("shadowserver_pipeline.py", "run.sh", "bin/shadowserver", "tests/test_x.py"):
        put(jd, r)
    SF.write_list(jd, history=[])
    put(jd, "pymongo/__init__.py", "x = 1\n")
    put(jd, f"__pycache__/shadowserver_pipeline.{TAG}.pyc", "x")
    put(jd, "attachments_backup/x.csv")
    sfp = os.path.join(PLAT, "..", "database", "shared_files.py")
    if not os.path.isfile(sfp):
        ok("database/shared_files.py found beside the platform", False)
    else:
        spec = importlib.util.spec_from_file_location("lg_shared_files_t", sfp)
        SH = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(SH)
        # whether the platform's code may be started has its own rows (database/tests/test_shared_files.py, part 8)
        SH.platform_code = lambda _pdir, env: (SH.Path(env["PLATFORM_DIR"]) / "deploy" / "stale_files.py", "")
        res = SH.code_check(jd, {"PLATFORM_DIR": jp})
        fs = {f["rel"]: f for f in res["findings"]}
        ok("pymongo/__init__.py and the compiled file: HIGH findings; the report folder is not",
           fs.get("pymongo/__init__.py", {}).get("high") and fs.get(f"__pycache__/shadowserver_pipeline.{TAG}.pyc", {}).get("high")
           and not any(k.startswith("attachments_backup") for k in fs), sorted(fs))

    print("\nK. The public front door says only that the service is not available")
    cf = open(os.path.join(PLAT, "deploy", "caddy_front.sh"), encoding="utf-8").read()
    m = re.search(r'respond @down "([^"]*)" 503', cf)
    door = m.group(1) if m else ""
    ok("Caddy's answer when Looking Glass is down (502/503/504) is the one generic line", door ==
       "This service is not available just now; the administrator has been told." and "@down expression" in cf, door)
    ok("...it holds no product name, path, file name, version, unit name or command",
       door and not re.search(r"[/\\]|\.(py|sh|json|service)\b|\bv?\d+\.\d+|looking.glass|caddy|journalctl|systemctl|code",
                              door, re.I),
       door)

    print("\nL. A refused start reaches the administrators' bell once the service runs again")
    root = layout("l_bell")
    os.makedirs(os.path.join(root, "data"))
    os.makedirs(os.path.join(root, "json"))
    os.environ["LG_START_RECORD"] = "1"
    try:
        start(root)
    finally:
        os.environ.pop("LG_START_RECORD", None)
    rec = os.path.join(root, "data", "start_check.json")
    ok("the refused start is written to data/start_check.json", os.path.isfile(rec)
       and "json" in open(rec).read(), os.listdir(os.path.join(root, "data")))
    told = os.path.join(W, "told.json")
    ok("a unit with an account of its own: the kind and the place alone, in its own file", VI.links_only(root, "platform", out=lambda _line: None, own=told) == 4
       and json.load(open(told, encoding="utf-8")) == {"kind": "foreign module", "path": "json"})
    try:
        import code_integrity as CI  # noqa: E402
        items = [a for a in CI.bell(root) if a["key"].startswith("code-integrity-start-refused:")]
        ok("...and the bell (administrators, Settings) says it, with the reason", len(items) == 1
           and "json" in items[0]["text"] and items[0]["perms"] == ("settings",), items)
    except ImportError as e:
        ok(f"code_integrity loads ({e})", False)
except Exception as e:                                    # noqa: BLE001
    import traceback
    traceback.print_exc()
    ok(f"the check ran to its end ({type(e).__name__}: {e})", False)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
