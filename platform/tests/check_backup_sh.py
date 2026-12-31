#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""manage/backup.sh on a throwaway copy of the platform's folder: refused as root (exit 2, naming the user to run it
as; root stood in for by an `id` that says 0), the in-tree backups/ (pre-update backups, old unit files) left out of
the archive, BACKUP_DIR in .env as the default folder (a relative one refused), and a signed backup with data/
read-only but for data/update/ (the backup unit's write set): status and audit entry there, nothing else written.
Run: .venv/bin/python tests/check_backup_sh.py"""
import json
import os
import pwd
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from _secret_names import ignore  # noqa: E402  (the copy below never takes a secret: tests/check_copy_secrets.py)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


W = tempfile.mkdtemp(prefix="lg-backup-sh-")
try:
    proj = os.path.join(W, "platform")
    for sub in ("data", "manage", "deploy", "backups/before-update-20261201-000000"):
        os.makedirs(os.path.join(proj, sub))
    for f in ("manage/backup.sh", "manage/backup_crypt.sh", "at_rest.py", "audit_checkpoint.py", "backup_files.py",
              "backup_db.py", "db_connect.py", "audit_chain.py", "audit_verifier.py", "filesig.py", "stored_text.py", "backup_fresh.py", "deploy/pycache.sh",
              "audit_key_place.py", "audit_queue.py"):
        if os.path.isfile(os.path.join(PLAT, f)):
            shutil.copy(os.path.join(PLAT, f), os.path.join(proj, f))
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n")
    for n in ("made-up.json", "tried_names.json", "tried_names.json.7.tmp", "tried_names.json.damaged", "signup_conflicts.json.damaged", "signup_conflicts.json.damaged.3", "known_browsers.json", "activity_payload.jsonl", "activity_payload.jsonl.tmp", "activity_cases.json", "activity_groups.json", "activity_groups.json.7.tmp", "outside_sources.json", "outside_settings.json"):      # .7.tmp: what a stopped write leaves
        open(os.path.join(proj, "data", n), "w").write("{}")
    switches = '{"lock": {"on": true, "at": 1798500000, "by": "made-up"}, "bell": {"on": false, "at": 1798500000, "by": "made-up"}}'
    with open(os.path.join(proj, "data", "activity_switches.json"), "w") as fh:
        fh.write(switches)
    os.chmod(os.path.join(proj, "data", "activity_switches.json"), 0o600)
    open(os.path.join(proj, "backups", "before-update-20261201-000000", "platform-old.tar.gz"), "w").write("NESTED")
    me = pwd.getpwuid(os.getuid()).pw_name
    os.makedirs(os.path.join(W, "no-system-key"))
    env = dict(os.environ, HOME=os.path.join(W, "home"), LG_AUDIT_KEY_DIR=os.path.join(W, "no-system-key"))
    bs = os.path.join(proj, "manage", "backup.sh")
    print("1. Root is refused")
    fake = os.path.join(W, "fakebin")
    os.makedirs(fake)
    with open(os.path.join(fake, "id"), "w") as fh:
        fh.write('#!/bin/sh\nif [ "${1:-}" = -u ]; then echo 0; else exec /usr/bin/id "$@"; fi\n')
    os.chmod(os.path.join(fake, "id"), 0o755)
    dest = os.path.join(W, "asroot")
    r = subprocess.run(["bash", bs, "--unencrypted", dest], capture_output=True, text=True, timeout=300,
                       env=dict(env, PATH=fake + os.pathsep + env.get("PATH", "")))
    ok("as root (id -u says 0): exit 2, refused, no archive", r.returncode == 2 and "refused as root" in r.stderr
       and not os.path.exists(dest), (r.returncode, r.stderr[-300:]))
    ok("…naming the user to run it as (the owner of data/)", f"sudo -u {me} " in r.stderr, r.stderr[-300:])
    print("2. backups/ is left out")
    dest = os.path.join(W, "b")
    r = subprocess.run(["bash", bs, "--unencrypted", dest], capture_output=True, text=True, timeout=300, env=env)
    arc = [f for f in os.listdir(dest) if f.endswith(".tar.gz")] if os.path.isdir(dest) else []
    names = tarfile.open(os.path.join(dest, arc[0])).getnames() if arc else []
    ok("a backup is made", r.returncode == 0 and len(arc) == 1, (r.returncode, r.stderr[-300:]))
    ok("…without the in-tree backups/ (no backup nested in the next)", names and not any(
        n == "platform/backups" or n.startswith("platform/backups/") for n in names), [n for n in names if "backups" in n])
    ok("…with data/ and .env", "platform/data/made-up.json" in names and "platform/.env" in names)
    ok("…with the copies of a damaged file (kept_aside.py)", {f"platform/data/signup_conflicts.json{e}" for e in (".damaged", ".damaged.3")} <= set(names))
    back = os.path.join(W, "restored")                            # unpacked as manage/restore_check.sh does it
    os.makedirs(back)
    if arc:
        subprocess.run(["tar", "-xzf", os.path.join(dest, arc[0]), "-C", back], check=True, timeout=300)
    again = os.path.join(back, "platform", "data", "activity_switches.json")
    ok("…with the two switches of LG Activity (activity_switches.py): restored as they were, the owner's alone", os.path.isfile(again)
       and open(again).read() == switches and os.stat(again).st_mode & 0o777 == 0o600)
    ok("…without the browsers accounts are known to: a restored copy would bring back ended ones", names and not any("known_browsers" in n for n in names))
    ok("…without the names an attack tried, nor what a stopped write of them leaves", names and not any("tried_names" in n for n in names), [n for n in names if "tried_names" in n])
    ok("…without what followed the \"?\" of visitors' requests", names and not any("activity_payload" in n for n in names), [n for n in names if "activity_payload" in n])
    ok("…without LG Activity's attack stories, nor what external sources answered of visitors", names and not any(
        x in n for n in names for x in ("activity_cases", "outside_sources.json")), [n for n in names if "activity_cases" in n or "outside_sources" in n])
    ok("…without the traces of linked hosts, which a backup would keep past their time", names and not any("activity_groups" in n for n in names), [n for n in names if "activity_groups" in n])
    ok("…with the switches of external sources, which a restored system keeps", any(n.endswith("/data/outside_settings.json") for n in names), len(names))
    # NB3: data/asns.json.lock, data/connectors.json.lock and data/users.json.lock, empty lock files, one held (flock) while the backup runs
    import fcntl
    for n in ("asns.json.lock", "connectors.json.lock", "users.json.lock"):
        open(os.path.join(proj, "data", n), "w").close()
    held = open(os.path.join(proj, "data", "asns.json.lock"), "r+")
    fcntl.flock(held.fileno(), fcntl.LOCK_EX)
    try:
        dest = os.path.join(W, "locks")
        r = subprocess.run(["bash", bs, "--unencrypted", dest], capture_output=True, text=True, timeout=300, env=env)
    finally:
        held.close()
    arc = [f for f in os.listdir(dest) if f.endswith(".tar.gz")] if os.path.isdir(dest) else []
    mem = {m.name: m for m in tarfile.open(os.path.join(dest, arc[0])).getmembers()} if arc else {}
    ok("NB3: the empty lock files in data/ (one held): exit 0, all in the archive, empty, nothing said about them",
       r.returncode == 0 and all(mem.get(f"platform/data/{n}") is not None and mem[f"platform/data/{n}"].size == 0
                                 for n in ("asns.json.lock", "connectors.json.lock", "users.json.lock"))
       and "lock" not in r.stderr and "changed" not in r.stderr, (r.returncode, r.stderr[-300:], sorted(mem)[:5]))
    print("The keys of outside sources")
    secret, sub = "ab" * 32, """import os, sys
sys.path.insert(0, sys.argv[1])
import source_keys as S
b = S.Box(sys.argv[2], {"CONNECTOR_KEY_SECRET": sys.argv[3]})
if sys.argv[4:]:
    b.save("nvd", sys.argv[4:], "Made-up Person", 1)
print(b.parts("nvd")[0], b.problem() or "well")
"""

    def keys(data, *new):
        r = subprocess.run([sys.executable, "-B", "-c", sub, PLAT, os.path.join(data, "source_keys.enc"), secret, *new], capture_output=True, text=True, timeout=60)
        return r.stdout.strip() or r.stderr[-300:]
    ok("a key is saved in the copy's data/", keys(os.path.join(proj, "data"), "made-up-key-0123456789") == "made-up-key-0123456789 well")
    dest, back = os.path.join(W, "keys"), os.path.join(W, "keys-restored")
    r = subprocess.run(["bash", bs, "--unencrypted", dest], capture_output=True, text=True, timeout=300, env=env)
    arc = [f for f in os.listdir(dest) if f.endswith(".tar.gz")] if os.path.isdir(dest) else []
    os.makedirs(back)
    subprocess.run(["tar", "-xzf", os.path.join(dest, arc[0]) if arc else "none", "-C", back], capture_output=True, timeout=60)
    have = {n: os.path.join(back, "platform", "data", n) for n in ("source_keys.enc", "source_keys.json", "source_keys.enc.lock")}
    ok("the backup has the keys, the list of whose they are, and the lock file, empty as every lock file", r.returncode == 0 and all(os.path.isfile(p) for p in have.values())
       and os.path.getsize(have["source_keys.enc.lock"]) == 0, (r.returncode, r.stderr[-300:]))
    ok("...encrypted, and the owner's only once unpacked", all(b"made-up-key" not in open(p, "rb").read() and os.stat(p).st_mode & 0o077 == 0 for p in have.values() if os.path.isfile(p)))
    ok("restored: the key is read, with the same secret", keys(os.path.dirname(have["source_keys.enc"])) == "made-up-key-0123456789 well")
    if os.path.isfile(have["source_keys.enc.lock"]):
        os.remove(have["source_keys.enc.lock"])
    ok("...also without the lock file: it is made again when a key is saved", keys(os.path.dirname(have["source_keys.enc"]), "made-up-key-9876543210") == "made-up-key-9876543210 well"
       and os.path.isfile(have["source_keys.enc.lock"]))
    print("3. BACKUP_DIR")
    bd = os.path.join(W, "elsewhere")
    open(os.path.join(proj, ".env"), "w").write(f"ACCESS_MODE=local\nBACKUP_DIR={bd}\n")
    r = subprocess.run(["bash", bs, "--unencrypted"], capture_output=True, text=True, timeout=300, env=env)
    ok("no folder given: BACKUP_DIR from .env", r.returncode == 0 and os.path.isdir(bd)
       and any(f.endswith(".tar.gz") for f in os.listdir(bd)), (r.returncode, r.stderr[-300:]))
    spaced = os.path.join(W, "usb disk", "lg")
    open(os.path.join(proj, ".env"), "w").write(f"ACCESS_MODE=local\nBACKUP_DIR=\"{spaced}\"  \n")
    r = subprocess.run(["bash", bs, "--unencrypted"], capture_output=True, text=True, timeout=300, env=env)
    ok("a folder with a space in its name, in quotes: that folder, not one without the space", r.returncode == 0 and os.path.isdir(spaced)
       and any(f.endswith(".tar.gz") for f in os.listdir(spaced)) and not os.path.exists(os.path.join(W, "usbdisk")), (r.returncode, r.stderr[-300:]))
    # the pipeline where the suite finds it (run_all_checks.sh, DBDIR); none: this row alone fails, the rest runs
    places = [os.path.join(d, "web_settings.py") for d in (os.environ.get("LG_DB_DIR"), os.path.join(PLAT, "..", "database"),
                                                  os.path.join(PLAT, "..", "shadowserver")) if d]
    found = next((p for p in places if os.path.isfile(p)), "")
    open(os.path.join(W, ".env"), "w").write("PLATFORM_DIR='/srv/our lg/platform' \n")
    read = "import runpy, sys; print(runpy.run_path(sys.argv[1])['read_env'](sys.argv[2])['PLATFORM_DIR'], end='')"
    r = subprocess.run([sys.executable, "-I", "-B", "-c", read, found, os.path.join(W, ".env")], capture_output=True, text=True, timeout=30)
    ok("the pipeline reads PLATFORM_DIR the same way", r.stdout == "/srv/our lg/platform",
       (r.stdout, r.stderr[-300:]) if found else f"no web_settings.py found: {', '.join(places)}")
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\nBACKUP_DIR=relative/place\n")
    r = subprocess.run(["bash", bs, "--unencrypted"], capture_output=True, text=True, timeout=300, env=env, cwd=W)
    ok("a relative BACKUP_DIR: refused (exit 2), nothing written there", r.returncode == 2
       and not os.path.exists(os.path.join(W, "relative")), (r.returncode, r.stderr[-300:]))
    home = env["HOME"]
    # never "/" here (the old script, run on both trees, would try it): the root is refused in backup_dir()'s rows
    for bad, why in ((home, "the home itself"), (os.path.join(home, ".lg-dot"), "a dot-folder"),
                     (proj, "the platform folder"), (os.path.join(proj, "data", "bk"), "a folder in it"),
                     (W, "above it"), (os.path.join(proj, "backups", "..", "bk2"), "in it, through ..")):
        for how in ("arg", "env"):
            open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n" + (f"BACKUP_DIR={bad}\n" if how == "env" else ""))
            mark = {f for f in os.listdir(W)}
            r = subprocess.run(["bash", bs, "--unencrypted"] + ([bad] if how == "arg" else []), capture_output=True,
                               text=True, timeout=300, env=env)
            ok(f"S1: {bad} ({why}, {'given' if how == 'arg' else 'BACKUP_DIR'}): refused (exit 2) before anything is made",
               r.returncode == 2 and "refused as the backup folder" in r.stderr and {f for f in os.listdir(W)} == mark
               and not os.path.exists(os.path.join(proj, "data", "bk")) and not os.path.exists(os.path.join(proj, "bk2"))
               and not os.path.exists(os.path.join(home, ".lg-dot")), (r.returncode, r.stderr[-300:]))
    # BK round 5 (S1): links resolved (to the home, into data/), and "/" (only where the script has the rule: the old
    # one, run on both trees, would try to use it)
    os.makedirs(home, exist_ok=True)
    os.symlink(home, os.path.join(W, "ln-home"))
    os.symlink(os.path.join(proj, "data"), os.path.join(W, "ln-data"))
    bad_more = [(os.path.join(W, "ln-home"), "a link to the home"), (os.path.join(W, "ln-data"), "a link into data/")]
    if "bk_dest_refusal" in open(bs, encoding="utf-8").read():
        bad_more.append(("/", "the root folder"))
    for bad, why in bad_more:
        for how in ("arg", "env"):
            open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n" + (f"BACKUP_DIR={bad}\n" if how == "env" else ""))
            mark = sorted(os.listdir(os.path.join(proj, "data")))
            r = subprocess.run(["bash", bs, "--unencrypted"] + ([bad] if how == "arg" else []), capture_output=True,
                               text=True, timeout=300, env=env)
            ok(f"S1: {bad} ({why}, {'given' if how == 'arg' else 'BACKUP_DIR'}): refused (exit 2) before anything is made",
               r.returncode == 2 and "refused as the backup folder" in r.stderr
               and sorted(os.listdir(os.path.join(proj, "data"))) == mark
               and not [f for f in os.listdir(home) if f.endswith((".tar.gz", ".age"))], (r.returncode, r.stderr[-300:]))
    # a platform inside a dot-folder of the home: its own backups/ is still allowed (backups/ is checked first)
    hid = os.path.join(home, ".hidden", "platform")
    shutil.copytree(proj, hid, symlinks=True, ignore=ignore("backups"))
    open(os.path.join(hid, ".env"), "w").write("ACCESS_MODE=local\n")
    r = subprocess.run(["bash", os.path.join(hid, "manage", "backup.sh"), "--unencrypted", os.path.join(hid, "backups", "daily")],
                       capture_output=True, text=True, timeout=300, env=env)
    ok("S1: a platform in a dot-folder of the home (~/.hidden/platform): its own backups/daily allowed",
       r.returncode == 0 and any(f.endswith(".tar.gz") for f in os.listdir(os.path.join(hid, "backups", "daily"))),
       (r.returncode, r.stderr[-300:]))
    shutil.rmtree(os.path.join(home, ".hidden"))
    for n in ("ln-home", "ln-data"):
        os.remove(os.path.join(W, n))
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n")
    upd = os.path.join(proj, "backups", "before-update-20261215-000000")
    r = subprocess.run(["bash", bs, "--unencrypted", upd], capture_output=True, text=True, timeout=300, env=env)
    ok("S1: the update's own place, backups/before-update-<time>/ in the platform folder: allowed",
       r.returncode == 0 and any(f.endswith(".tar.gz") for f in os.listdir(upd)), (r.returncode, r.stderr[-300:]))
    try:
        st = json.load(open(os.path.join(proj, "data", "update", "backup_status.json"), encoding="utf-8"))
    except (OSError, ValueError) as e:
        st = {"error": str(e)}
    ok("N5: a signed backup's status says signed: true", st.get("signed") is True, st)
    print("4. The unit's write set: data/ read-only but for data/update/ (as the backup unit grants it)")
    open(os.path.join(proj, ".env"), "w").write("ACCESS_MODE=local\n")
    data = os.path.join(proj, "data")
    ok("the earlier backups were signed (the key exists in data/audit_signing/, the chain in data/audit.log)",
       os.path.isfile(os.path.join(data, "audit_signing", "signing_key")) and os.path.isfile(os.path.join(data, "audit.log")),
       sorted(os.listdir(data)))

    def snap():
        return {os.path.relpath(os.path.join(a, n), data): os.lstat(os.path.join(a, n)).st_mtime_ns
                for a, ds, fs in os.walk(data) if not os.path.relpath(a, data).startswith("update") for n in ds + fs
                if not (a == data and n == "update")}
    before = snap()
    for a, ds, fs in os.walk(data):
        if os.path.relpath(a, data).startswith("update"):
            continue
        for n in fs:
            os.chmod(os.path.join(a, n), 0o400)
        os.chmod(a, 0o500)
    try:
        dest = os.path.join(W, "ro")
        r = subprocess.run(["bash", bs, "--unencrypted", dest], capture_output=True, text=True, timeout=300, env=env)
        sigs = [f for f in os.listdir(dest) if f.endswith(".sha256.sig")] if os.path.isdir(dest) else []
        try:
            q = open(os.path.join(data, "update", "audit_queue.jsonl"), encoding="utf-8").read()
            st = open(os.path.join(data, "update", "backup_status.json"), encoding="utf-8").read()
        except OSError as e:
            q, st = "", str(e)
        ok("backup.sh: exit 0, the checksum signed", r.returncode == 0 and len(sigs) == 1 and "NOT signed" not in r.stderr,
           (r.returncode, r.stderr[-400:]))
        ok("...its status in data/update/backup_status.json, the backup_signed entry queued in data/update/audit_queue.jsonl",
           '"ok": true' in st and '"backup_signed"' in q, (st[:200], q[-200:]))
        ok("...nothing else in data/ written", snap() == before, set(snap().items()) ^ set(before.items()))
    finally:
        for a, ds, fs in os.walk(data):
            os.chmod(a, 0o700)
            for n in fs:
                os.chmod(os.path.join(a, n), 0o600)
finally:
    for a, ds, fs in os.walk(W):
        for n in ds:
            try:
                os.chmod(os.path.join(a, n), 0o700)
            except OSError:
                pass
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} backup.sh checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
