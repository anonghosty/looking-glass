#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""tools/looking-glass-release publish (2026-12-17): nothing is tagged or published unless every GitHub check on the
commit has finished green, and the Release is made with the commit's SBOM and its .sha256 attached. RUN offline: a
made-up repository and its bare "origin" in a temporary folder, a throwaway SSH signing key, and a gh stand-in on PATH
that answers from files and records what it is asked. Cases: all green (published, both files attached, the .sha256
right); a check still running, one failed, none at all, a commit status pending (refused: no tag here or at origin,
no Release); no SBOM, another release's SBOM (refused before the tag); the Release listing one file (a loud stop).
Temporary folders only. Run: .venv/bin/python -B tests/check_release_tool_gates.py"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(HERE, "tools", "looking-glass-release")
if not os.path.isfile(TOOL):             # a maintainer check (tests/maintainer_rows.txt): a release ships no such tool
    print("SKIPPED: not the maintainer's copy (no tools/looking-glass-release); a maintainer check, run with LG_SUITE=all")
    sys.exit(77)
passed = failed = 0
for tool in ("git", "ssh-keygen"):
    if not shutil.which(tool):
        print(f"FAIL: {tool} is not installed here (needed; not a skip)")
        sys.exit(1)


def ok(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}" + (f": {str(detail)[:500]}" if detail else ""))


GH = r'''#!/bin/bash
echo "gh $*" >> "$T/calls.log"
case "$1 $2" in
  "api "*check-runs*) cat "$T/check_runs.json" ;;
  "api "*/status) cat "$T/status.json" ;;
  "release create")
    for a in "$@"; do case "$(basename "$a")" in looking-glass-sbom-*) ;; *) continue ;; esac; [ -f "$a" ] && { basename "$a" >> "$T/assets"; cp "$a" "$T/uploaded/"; }; done
    [ -f "$T/drop_one" ] && sed -i '$d' "$T/assets"; exit 0 ;;
  "release view")
    python3 -c 'import json,sys; print(json.dumps({"assets": [{"name": n.strip()} for n in open(sys.argv[1]) if n.strip()]}))' "$T/assets" ;;
  *) exit 0 ;;
esac'''


def g(cwd, *a, env=None):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, env=env)


def world(sbom_name="looking-glass 2026.12.17", with_sbom=True):
    T = tempfile.mkdtemp(prefix="lg-reltool-")
    home = os.path.join(T, "home"); os.makedirs(home); os.makedirs(os.path.join(T, "stub")); os.makedirs(os.path.join(T, "uploaded"))
    key = os.path.join(home, "sign")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test", "-f", key], check=True)
    pub = open(key + ".pub").read().split()
    with open(os.path.join(home, "allowed"), "w") as f:
        f.write(f"t@t.invalid {pub[0]} {pub[1]}\n")
    with open(os.path.join(home, ".gitconfig"), "w") as f:
        f.write(f"[user]\n\tname = t\n\temail = t@t.invalid\n\tsigningkey = {key}\n[gpg]\n\tformat = ssh\n"
                f"[gpg \"ssh\"]\n\tallowedSignersFile = {home}/allowed\n[init]\n\tdefaultBranch = main\n")
    os.makedirs(os.path.join(T, "tmp"))
    env = {**os.environ, "HOME": home, "GIT_CONFIG_NOSYSTEM": "1", "T": T, "TMPDIR": os.path.join(T, "tmp"),
           "PATH": os.path.join(T, "stub") + ":" + os.environ.get("PATH", ""),
           "LG_PRIVATE_TERMS": os.path.join(home, "terms"), "GITHUB_DIR": os.path.join(T, "clone")}
    open(os.path.join(home, "terms"), "w").write("a-made-up-private-term\n")
    with open(os.path.join(T, "stub", "gh"), "w") as f:
        f.write(GH + "\n")
    os.chmod(os.path.join(T, "stub", "gh"), 0o755)
    origin, clone = os.path.join(T, "origin.git"), os.path.join(T, "clone")
    g(T, "init", "-q", "--bare", origin, env=env)
    g(T, "init", "-q", clone, env=env)
    open(os.path.join(clone, "CHANGELOG.md"), "w").write("# Changelog\n\n## 2026-12-17\n\n- A made-up change.\n")
    if with_sbom:
        json.dump({"spdxVersion": "SPDX-2.3", "name": sbom_name, "packages": [], "relationships": []},
                  open(os.path.join(clone, "looking-glass-sbom.spdx.json"), "w"))
    g(clone, "add", "-A", env=env); g(clone, "commit", "-qm", "c", env=env)
    g(clone, "remote", "add", "origin", origin, env=env); g(clone, "push", "-q", "origin", "main", env=env)
    green(T)
    open(os.path.join(T, "assets"), "w").close()
    return T, env, clone, origin


def green(T, runs=None, status=None):
    runs = runs if runs is not None else [("unit", "completed", "success"), ("CodeQL", "completed", "skipped")]
    json.dump({"total_count": len(runs), "check_runs": [{"name": n, "status": s, "conclusion": c} for n, s, c in runs]},
              open(os.path.join(T, "check_runs.json"), "w"))
    json.dump(status or {"state": "success", "total_count": 2}, open(os.path.join(T, "status.json"), "w"))


def publish(env, clone):
    r = subprocess.run([sys.executable, "-I", "-B", TOOL, "publish", "2026-12-17", "main", "--latest"], cwd=clone,
                       capture_output=True, text=True, env=env, timeout=120)
    return r.returncode, r.stdout + r.stderr


def tagged(env, clone, origin):
    return (g(clone, "rev-parse", "-q", "--verify", "refs/tags/v2026.12.17", env=env).returncode == 0,
            g(origin, "rev-parse", "-q", "--verify", "refs/tags/v2026.12.17", env=env).returncode == 0)


def left(T):
    """The tool's assets folders left behind in this world's TMPDIR (none, whatever the outcome)."""
    return [n for n in os.listdir(os.path.join(T, "tmp")) if n.startswith("lg-release-assets-")]


def created(T):
    return "release create" in (open(os.path.join(T, "calls.log")).read() if os.path.exists(os.path.join(T, "calls.log")) else "")


def main():
    made = []
    try:
        print("1. all green, the SBOM in the commit")
        T, env, clone, origin = world(); made.append(T)
        rc, out = publish(env, clone)
        names = sorted(open(os.path.join(T, "assets")).read().split())
        ok("published (exit 0), the tag here and at origin", rc == 0 and tagged(env, clone, origin) == (True, True), out[-400:])
        ok("…the Release made WITH the SBOM and its .sha256 (one create call, both files in it)",
           names == ["looking-glass-sbom-v2026.12.17.spdx.json", "looking-glass-sbom-v2026.12.17.spdx.json.sha256"], names)
        up = os.path.join(T, "uploaded", "looking-glass-sbom-v2026.12.17.spdx.json")
        sha_line = open(up + ".sha256").read() if os.path.exists(up + ".sha256") else ""
        ok("…the .sha256 is the SBOM's, as sha256sum writes it", os.path.exists(up)
           and sha_line == f"{hashlib.sha256(open(up, 'rb').read()).hexdigest()}  looking-glass-sbom-v2026.12.17.spdx.json\n", sha_line)
        ok("…the SBOM attached is the commit's own", os.path.exists(up)
           and open(up, "rb").read() == g(clone, "show", "main:looking-glass-sbom.spdx.json", env=env).stdout.encode())
        ok("…no assets folder left behind", not left(T), left(T))

        print("2. refused: not green")
        for label, runs, status in (
                ("a check still running", [("unit", "in_progress", None)], None),
                ("a check failed", [("unit", "completed", "success"), ("database", "completed", "failure")], None),
                ("no check ran at all", [], None),
                ("a commit status pending (Cloudflare, the docs site)", None, {"state": "pending", "total_count": 2})):
            T, env, clone, origin = world(); made.append(T)
            green(T, runs, status)
            rc, out = publish(env, clone)
            ok(f"{label}: refused, nothing tagged here or at origin, no Release", rc != 0 and "not all green" in out
               and tagged(env, clone, origin) == (False, False) and not created(T), out[-300:])

        print("3. refused: the SBOM")
        T, env, clone, origin = world(with_sbom=False); made.append(T)
        rc, out = publish(env, clone)
        ok("no SBOM in the commit: refused before the tag", rc != 0 and "is not in" in out
           and tagged(env, clone, origin) == (False, False) and not created(T), out[-300:])
        T, env, clone, origin = world(sbom_name="looking-glass 2026.12.16"); made.append(T)
        rc, out = publish(env, clone)
        ok("another release's SBOM: refused before the tag", rc != 0 and "is not the SBOM of v2026.12.17" in out
           and tagged(env, clone, origin) == (False, False) and not created(T), out[-300:])
        ok("…no assets folder left behind after a refusal", not left(T), left(T))

        print("4. the Release lists one of the two files")
        T, env, clone, origin = world(); made.append(T)
        open(os.path.join(T, "drop_one"), "w").close()
        rc, out = publish(env, clone)
        ok("a loud stop that names it and says a new release is the repair (an immutable Release takes nothing)",
           rc != 0 and "1 of the 2 SBOM files" in out and "the only repair is a new release" in out, out[-300:])
        ok("…no assets folder left behind", not left(T), left(T))
    finally:
        for d in made:
            shutil.rmtree(d, ignore_errors=True)
    print()
    print(f"{passed}/{passed + failed} checks passed" + (f"; {failed} FAILED" if failed else ""))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
