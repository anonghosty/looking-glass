#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""uninstall.sh: removes only what belongs to its own folder, keeps data unless asked, never deletes without a
confirmation. Runs against a scratch installation with stand-ins for sudo, systemctl and crontab: nothing on this
computer is touched. No database needed."""
import json
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
CANDIDATES = [HERE / "tools" / "release_root" / "uninstall.sh", HERE.parent / "uninstall.sh"]
SCRIPT = next((p for p in CANDIDATES if p.is_file()), None)
# the pipeline's run lock, each case run with both: shared/.pipeline.lock (run.sh's, checked first) and the older
# installation's .pipeline.lock in the pipeline's folder (the fallback); the older one keeps its labels as they were
LOCKS = (("database/shared/.pipeline.lock", " (shared/.pipeline.lock, the lock run.sh takes)"), ("database/.pipeline.lock", ""))
results = []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""))


def stub(d, name, body):
    p = d / name
    p.write_text("#!/usr/bin/env bash\n" + body + "\n")
    p.chmod(p.stat().st_mode | stat.S_IXUSR)


def setup(tmp, cmd_owner="self", mongo_conf=None):
    root = tmp / "looking-glass"
    for d in ("database/bin", "platform/deploy", "sys/systemd", "sys/etc-lg", "sys/bin", "sys/man", "sys/compl", "stubs"):
        (root / d if not d.startswith(("sys", "stubs")) else tmp / d).mkdir(parents=True, exist_ok=True)
    shutil.copy(SCRIPT, root / "uninstall.sh")
    (root / "install.sh").write_text("#!/bin/sh\n")
    (root / "database/bin/shadowserver").write_text("#!/bin/sh\n")
    shutil.copy(HERE / "db_connect.py", root / "database/db_connect.py")       # the same file as the pipeline's
    (root / "database/.env").write_text("MONGO_DB=shadowserver\nMONGO_USER=lookingglass_pipeline\n")
    pf = root / "platform"
    sysd = tmp / "sys/systemd"
    (sysd / "looking-glass.service").write_text(f"[Service]\nWorkingDirectory={pf}\n")
    (sysd / "other-app.service").write_text("[Service]\nWorkingDirectory=/srv/other\n")
    target = root / "database/bin/shadowserver" if cmd_owner == "self" else Path("/srv/elsewhere/database/bin/shadowserver")
    (tmp / "sys/bin/shadowserver").write_text(f'#!/bin/sh\nexec "{target}" "$@"\n')
    (tmp / "sys/man/shadowserver.1").write_text("man")
    (tmp / "sys/compl/shadowserver").write_text("compl")
    (tmp / "sys/etc-lg/mongo-admin.env").write_text("MONGO_USER=admin\n")
    conf = tmp / "sys/mongod.conf"
    if mongo_conf:
        conf.write_text(mongo_conf.replace("@DB@", str(root / "database")))
    cron = tmp / "cron.txt"
    cron.write_text(f"*/30 * * * * {root}/database/run.sh --quiet # shadowserver-pipeline\n"
                    "0 5 * * * /srv/elsewhere/database/run.sh # shadowserver-pipeline\n"
                    # the platform's weekly refresh of MISP Galaxy / MITRE ATT&CK (manage/fetch_offline_names.py --schedule)
                    f"17 4 * * 1  {root}/platform/manage/fetch_offline_names.py --by schedule >/dev/null 2>&1 # looking-glass-name-sources\n"
                    "17 4 * * 1  /srv/elsewhere/platform/manage/fetch_offline_names.py --by schedule # looking-glass-name-sources\n"
                    "15 3 * * * /usr/bin/backup-job\n")
    st = tmp / "stubs"
    log = tmp / "calls.log"
    # the stand-in sudo runs what it is given as the user, inside the throwaway folders only: anything naming a real
    # system path is logged and NOT run (2026-11-13: an old uninstaller under test reached rm -rf /var/lib/mongodb; it
    # was refused by the folder's permissions, nothing was lost, but a check must never be able to try)
    stub(st, "sudo", f'echo "sudo $*" >> "{log}"; [ "$1" = -n ] && shift; [ "$1" = -v ] && exit 0; '
                     'for a in "$@"; do case "$a" in /var/*|/etc/*|/usr/*|/lib/*|/opt/*|/boot/*|*" /var/"*|*" /etc/"*|*" /usr/"*) '
                     f'echo "refused (real system path): $*" >> "{log}"; exit 0;; esac; done; "$@"')
    stub(st, "systemctl", f'echo "systemctl $*" >> "{log}"')
    stub(st, "mandb", "true")
    stub(st, "apt-get", f'echo "apt-get $*" >> "{log}"')
    stub(st, "pgrep", "exit 1")
    stub(st, "crontab", f'f="{cron}"; case "$1" in -l) [ -f "$f" ] && cat "$f" || exit 1 ;; -r) rm -f "$f" ;; -) cat > "$f" ;; esac')
    if mongo_conf is not None:
        stub(st, "mongod", "true")
    env = dict(os.environ, PATH=f"{st}:/usr/bin:/bin", HOME=str(tmp),
               LG_UNINSTALL_SYSTEMD_DIR=str(sysd), LG_UNINSTALL_ETC_DIR=str(tmp / "sys/etc-lg"),
               LG_UNINSTALL_BIN=str(tmp / "sys/bin/shadowserver"), LG_UNINSTALL_MAN=str(tmp / "sys/man/shadowserver.1"),
               LG_UNINSTALL_COMPLETION=str(tmp / "sys/compl/shadowserver"), LG_UNINSTALL_MONGOD_CONF=str(conf),
               LG_AUDIT_KEY_DIR=str(tmp / "sys/etc-audit"), LG_UNINSTALL_CADDYFILE=str(tmp / "sys/Caddyfile"),
               LG_UNINSTALL_CA_COPY_DIR=str(tmp / "sys/etc-ca"),
               LG_UNINSTALL_DOOR=str(tmp / "sys/lg-door"), LG_UNINSTALL_EVIDENCE_DIR=str(tmp / "sys/etc-evidence"), TMPDIR=str(tmp))
    return root, env, cron, log


def run(root, env, *args):
    return subprocess.run(["bash", str(root / "uninstall.sh"), *args], env=env, cwd=root, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=120)


def run_tty(root, env, args, typed="", timeout=90):
    """uninstall.sh in a terminal of its own (a pseudo-terminal): what is typed is sent at once (the terminal keeps it
    until a question reads it). Returns (exit code, everything the terminal showed)."""
    import pty
    import select
    m, s = pty.openpty()
    p = subprocess.Popen(["bash", str(root / "uninstall.sh"), *args], env=env, cwd=root, stdin=s, stdout=s, stderr=s,
                         start_new_session=True)
    os.close(s)
    if typed:
        os.write(m, typed.encode())
    out, end = b"", time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([m], [], [], 0.3)
        if r:
            try:
                d = os.read(m, 65536)
            except OSError:
                break
            if not d:
                break
            out += d
        elif p.poll() is not None:
            break
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill(); p.wait()
    os.close(m)
    return p.returncode, out.decode("utf-8", "replace")


def stand_in_database(tmp, root):
    """The pipeline's Python with a stand-in pymongo that only writes down what it is asked: no database is reached."""
    fake, asked = tmp / "fake" / "pymongo", tmp / "database.log"
    fake.mkdir(parents=True)
    (fake / "errors.py").write_text("class OperationFailure(Exception):\n    code = 0\n")
    (fake / "__init__.py").write_text(
        "def _log(*a):\n"
        f"    with open({str(asked)!r}, 'a', encoding='utf-8') as f:\n"
        "        f.write(' '.join(a) + '\\n')\n"
        "class _Db:\n"
        "    def __init__(self, name): self.name = name\n"
        "    def command(self, *a): _log(self.name, *a)\n"
        "class MongoClient:\n"
        "    def __init__(self, **kw):\n"
        "        self.admin = _Db('admin')\n"
        "        _log('client', repr(sorted(kw.items())))\n"
        "    def __getitem__(self, name): return _Db(name)\n"
        "    def list_database_names(self): return ['shadowserver']\n"
        "    def drop_database(self, name): _log('drop', name)\n")
    venv = root / "database/.venv/bin"
    venv.mkdir(parents=True)
    stub(venv, "python", f'exec "{sys.executable}" -I -c "import sys; sys.path.insert(0, sys.argv[1]); exec(sys.stdin.read())" "{tmp / "fake"}"')
    return asked


MANAGED = "# Managed by @DB@/deploy.sh - edit .env\n"
OURS = MANAGED + "# Installed by deploy.sh: MongoDB came with Looking Glass on this computer\n"
TAKEN = MANAGED + "# Taken over by deploy.sh (MONGO_TAKE_OVER): MongoDB was installed before Looking Glass\n"
ELSEWHERE = "# Managed by /srv/elsewhere/database/deploy.sh - edit .env\n"


def administrator_cases():
    """--remove-database and the MongoDB administrator account (/etc/looking-glass/mongo-admin.env, its only copy): it
    stays as long as a MongoDB a Looking Glass folder's deploy.sh manages stays, else it goes with the database."""
    for label, conf, orig, keeps in (
            ("installed by Looking Glass", OURS, None, True),
            ("taken over", TAKEN, None, True),
            ("taken over by an older installation (its original configuration kept)", MANAGED, "net:\n  port: 27017\n", True),
            ("set up by another Looking Glass folder", ELSEWHERE, None, True),
            ("another program's", "# someone else's\nnet:\n  port: 27017\n", None, False),
            ("none on this computer", None, None, False)):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            root, env, _, _ = setup(tmp, mongo_conf=conf)
            if orig:
                (tmp / "sys/mongod.conf.orig").write_text(orig)
            asked = stand_in_database(tmp, root)
            etc = tmp / "sys/etc-lg"
            r = run(root, env, "--yes", "--remove-database", "--i-understand-data-loss")
            removed, _, kept = r.stdout.partition("Kept\n")
            kept = kept.partition("\n\n")[0]
            check(f"--remove-database, MongoDB {label}: the database goes, its administrator account "
                  + ("stays" if keeps else "goes"), r.returncode == 0 and "drop shadowserver" in asked.read_text()
                  and (etc / "mongo-admin.env").exists() == keeps, (r.stdout + r.stderr)[-500:])
            check("…and the three Looking Glass accounts, each where it was made", all(f"{where} dropUser {user}\n" in asked.read_text()
                  for where, user in (("admin", "lookingglass_pipeline"), ("shadowserver", "lookingglass_ro"),
                                      ("shadowserver", "lookingglass_backup"))) and "lookingglass_backup" in removed, asked.read_text())
            check("…the plan says that another Looking Glass folder may use the database only when MongoDB is another folder's",
                  ("another Looking Glass folder on this computer may use this database" in removed) == (conf == ELSEWHERE), removed)
            check("…and the plan says so", (f"• {etc} (" in kept) == keeps and (f"• {etc} (" in removed) != keeps
                  and (f"{etc} removed" in r.stdout) != keeps, r.stdout[:1500])
    with tempfile.TemporaryDirectory() as t:       # the plan only: never a real removal of MongoDB
        tmp = Path(t)
        root, env, _, _ = setup(tmp, mongo_conf=OURS)
        r = run(root, env, "--dry-run", "--remove-database", "--remove-mongodb")
        removed, _, kept = r.stdout.partition("Kept\n")
        etc = tmp / "sys/etc-lg"
        check("MongoDB removed too: its administrator account goes with it", r.returncode == 0 and f"• {etc} (" in removed
              and str(etc) not in kept.partition("\n\n")[0], r.stdout[:1500])
        check("…after its packages, not before", -1 < r.stdout.find("apt-get purge") < r.stdout.find(f"sudo rm -rf {etc}\n"),
              r.stdout[-1500:])
    with tempfile.TemporaryDirectory() as t:       # MongoDB only (the plan only), in a folder with a space
        tmp = Path(t) / "my lg"
        tmp.mkdir()
        root, env, _, _ = setup(tmp, mongo_conf=OURS)
        r = run(root, env, "--dry-run", "--remove-mongodb")
        told = next((ln.partition("account): ")[2] for ln in r.stdout.splitlines() if "kept (the MongoDB administrator account)" in ln), "")
        check("--remove-mongodb alone: the administrator account is kept, with a command that works pasted",
              r.returncode == 0 and shlex.split(told.removesuffix(" removes it")) == ["sudo", "rm", "-r", str(tmp / "sys/etc-lg")], told)
    with tempfile.TemporaryDirectory() as t:       # the packages cannot be removed (a stand-in apt-get): it stops there
        tmp = Path(t)
        root, env, _, _ = setup(tmp, mongo_conf=OURS)
        asked = stand_in_database(tmp, root)
        stub(tmp / "stubs", "apt-get", "exit 100")
        r = run(root, env, "--yes", "--remove-database", "--remove-mongodb", "--i-understand-data-loss")
        check("MongoDB's packages not removed: said so with the next command, its administrator account stays",
              r.returncode != 0 and "drop shadowserver" in asked.read_text() and "NOT removed" in r.stderr
              and "./uninstall.sh --remove-mongodb" in r.stderr and (tmp / "sys/etc-lg/mongo-admin.env").exists()
              and "/var/lib/mongodb" not in (tmp / "calls.log").read_text(), (r.stdout + r.stderr)[-700:])
    for label, conf in (("taken over", TAKEN), ("of another Looking Glass folder", ELSEWHERE)):
        with tempfile.TemporaryDirectory() as t:   # such a MongoDB stays even when its removal is asked for
            tmp = Path(t)
            root, env, _, _ = setup(tmp, mongo_conf=conf)
            r = run(root, env, "--dry-run", "--all")
            etc = tmp / "sys/etc-lg"
            check(f"--all with a MongoDB {label}: it stays, and so does its administrator account", r.returncode == 0
                  and "apt-get purge" not in r.stdout and f"• {etc} (" in r.stdout.partition("Kept\n")[2], r.stdout[:1500])


def audit_key_cases():
    """The audit signing key outside the folder (/etc/looking-glass-audit): never deleted, named in the plan under Kept,
    with the command that removes it only when it is this folder's and the folder goes too. In a folder with a space."""
    for label, whose, args, says, command in (
            ("--all, this folder's", "self", ["--dry-run", "--all"], "this installation's audit signing key", True),
            ("no option, this folder's", "self", ["--dry-run"], "this installation's audit signing key", False),
            ("--all, another installation's", "other", ["--dry-run", "--all"], "cannot tell that it is this folder's", False),
            ("--remove-files, this folder's", "self", ["--yes", "--remove-files", "--i-understand-data-loss"],
             "this installation's audit signing key", True)):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t) / "my lg"
            tmp.mkdir()
            root, env, _, _ = setup(tmp)
            shutil.copy(HERE / "audit_key_place.py", root / "platform/audit_key_place.py")
            keys = tmp / "sys/etc-audit"
            keys.mkdir()
            (keys / "signing_key").write_text("made up\n")
            data = os.path.realpath(root / "platform/data") if whose == "self" else "/srv/elsewhere/platform/data"
            (keys / "meta.json").write_text(json.dumps({"data": data}))
            r = run(root, env, *args)
            kept = r.stdout.partition("Kept\n")[2].partition("\n\n")[0]
            check(f"the audit signing key, {label}: named under Kept" + (", with the command that removes it" if command else ""),
                  r.returncode == 0 and f"• {keys} (" in kept and says in kept and ("sudo rm -r" in kept) == command, r.stdout[:1800])
            if command:
                told = next((ln.partition("none of them: ")[2] for ln in kept.splitlines() if says in ln), "").removesuffix(")")
                check("…a command that works pasted from a folder with a space", shlex.split(told) == ["sudo", "rm", "-r", str(keys)], told)
            check("…and still there", (keys / "signing_key").exists() and (keys / "meta.json").exists())


def tls_cases():
    """--remove-database with MongoDB on another server: signed in to as the pipeline is (db_connect.py), so with TLS when
    it is set, and never unencrypted unless that is allowed for that server. Nothing is connected to."""
    for label, stored, here, refused in (
            ("TLS stored with the account", "MONGO_HOST=10.0.0.5\nMONGO_TLS=1\nMONGO_TLS_CA_FILE=@CA@\n", "", ""),
            ("an account stored without its TLS lines: the ones in .env", "MONGO_HOST=10.0.0.5\n",
             "MONGO_TLS=1\nMONGO_TLS_CA_FILE=@CA@\n", ""),
            ("no TLS anywhere", "MONGO_HOST=10.0.0.5\n", "", "MONGO_TLS is off"),
            ("no TLS, allowed in .env for another server only", "MONGO_HOST=10.0.0.6\n", "MONGO_ALLOW_PLAINTEXT=1\n", "MONGO_TLS is off"),
            ("a public address, with TLS", "MONGO_HOST=192.0.2.10\nMONGO_TLS=1\n", "", "has a public address"),
            ("a port that is no number", "MONGO_HOST=10.0.0.5\nMONGO_PORT=abc\nMONGO_TLS=1\n", "", "is not a number")):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            root, env, _, _ = setup(tmp)
            ca, admin = tmp / "ca.pem", tmp / "sys/etc-lg/mongo-admin.env"
            ca.write_text("made up\n")
            admin.write_text("MONGO_USER=admin\n" + stored.replace("@CA@", str(ca)))
            (root / "database/.env").write_text("MONGO_DB=shadowserver\nMONGO_USER=lookingglass_pipeline\nMONGO_HOST=10.0.0.5\n"
                                                + here.replace("@CA@", str(ca)))
            asked = stand_in_database(tmp, root)
            r = run(root, env, "--yes", "--remove-database", "--i-understand-data-loss")
            did = asked.read_text() if asked.exists() else ""
            if not refused:
                check(f"--remove-database, {label}: over TLS, with its CA file", r.returncode == 0 and "drop shadowserver" in did
                      and "('tls', True)" in did and f"('tlsCAFile', '{ca}')" in did, (did, (r.stdout + r.stderr)[-500:]))
            else:
                check(f"--remove-database, {label}: refused, no connection made, the account file stays", r.returncode != 0
                      and not did and refused in r.stderr and admin.exists(), (did, (r.stdout + r.stderr)[-500:]))


def caddy_cases():
    """Caddy in front: said to be removed only when its tool did it (the exit code); when it did not, --remove-files
    leaves the folder, which holds that tool. In a folder with a space; stand-ins for the tool and for ufw."""
    gone, left = "Caddy in front: its Looking Glass configuration and certificate copy removed", "Caddy in front: NOT removed"
    for rc, args in ((0, ["--yes"]), (1, ["--yes"]), (0, ["--yes", "--remove-files"]), (1, ["--yes", "--remove-files"]),
                     (1, ["--dry-run", "--remove-files"])):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t) / "my lg"
            tmp.mkdir()
            root, env, _, log = setup(tmp)
            caddyfile = tmp / "sys/Caddyfile"
            caddyfile.write_text("# Managed by Looking Glass (deploy/caddy_front.sh)\nhttps://lg.example.org:8443 {\n"
                                 "\treverse_proxy https://127.0.0.1:5001 {\n\t}\n}\n")
            (root / "platform/.env").write_text("LG_PORT=5001\n")
            tool = root / "platform/deploy/caddy_front.sh"
            tool.write_text(f'echo "caddy_front $*" >> "{log}"\nexit {rc}\n')
            stub(tmp / "stubs", "ufw", 'echo "Status: active"')
            r = run(root, dict(env, LG_UNINSTALL_CADDYFILE=str(caddyfile)), *args, "--i-understand-data-loss")
            detail = (r.returncode, (r.stdout + r.stderr)[-700:])
            files, what = "--remove-files" in args, " ".join(args)
            if "--dry-run" in args:
                check(f"{what}: the tool is not run, the plan reads as before", r.returncode == 0 and not log.exists()
                      and "(would be) " + gone in r.stdout and left not in r.stdout and f"(would be) {root} deleted" in r.stdout, detail)
            elif rc == 0:
                check(f"{what}, Caddy's tool removed it: said so" + (", the folder deleted" if files else ""),
                      r.returncode == 0 and "caddy_front remove" in log.read_text() and gone in r.stdout and left not in r.stdout
                      and "Looking Glass is uninstalled." in r.stdout and root.exists() != files, detail)
            else:
                check(f"{what}, Caddy's tool stopped: said to be NOT removed, with the private key copy, never 'uninstalled' alone",
                      r.returncode == 1 and "caddy_front remove" in log.read_text() and left in r.stdout and gone not in r.stdout
                      and "private key" in r.stdout and "Looking Glass is uninstalled." not in r.stdout, detail)
                told = next((ln.partition(", run: ")[2] for ln in r.stdout.splitlines() if left in ln), "")
                check("…the command to run is that tool's, also pasted from a folder with a space",
                      shlex.split(told) == ["sudo", str(tool), "remove"], told)
                check("…and the folder with that tool stays", tool.exists() and ("NOT deleted" in r.stdout) == files, detail)


def door_cases():
    """The door: said to be removed only when its own command did it; when it stopped, visitors may still be shut out. In a
    folder with a space, with a stand-in for that command."""
    for rc, args, whose in ((0, ["--yes", "--remove-files"], "self"), (1, ["--yes"], "self"), (1, ["--yes", "--remove-files"], "self"),
                            (1, ["--dry-run"], "self"), (1, ["--yes"], "another")):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t) / "my lg"
            tmp.mkdir()
            root, env, _, log = setup(tmp)
            tool, files, what = tmp / "sys/lg-door", "--remove-files" in args, " ".join(args)
            stub(tmp / "sys", "lg-door", f'echo "lg-door $*" >> "{log}"\nexit {rc}')
            of = os.path.realpath(root / "platform") if whose == "self" else "/srv/elsewhere/platform"
            (tmp / "sys/systemd/lg-door.service").write_text(f"# Looking Glass: {of}\n[Unit]\n")
            r = run(root, env, *args, "--i-understand-data-loss")
            calls, detail = log.read_text() if log.exists() else "", (r.returncode, (r.stdout + r.stderr)[-700:])
            if "--dry-run" in args or whose == "another":
                check(f"{what}, {whose}'s door: its command is not run", r.returncode == 0 and "lg-door remove" not in calls and "NOT removed" not in r.stdout, detail)
            elif rc == 0:
                check(f"{what}, the door went: said so", r.returncode == 0 and "\nlg-door remove\n" in calls and "the door removed" in r.stdout
                      and "Looking Glass is uninstalled." in r.stdout and root.exists() != files, detail)
            else:
                check(f"{what}, the door's command stopped: said to be NOT removed and what that means, exit 1, never 'uninstalled' alone",
                      r.returncode == 1 and "\nlg-door remove\n" in calls and "the door: NOT removed" in r.stdout and "may still be shut out" in r.stdout
                      and "Looking Glass is uninstalled." not in r.stdout and "except the door" in r.stdout, detail)
                told = next((ln.partition(", run: ")[2] for ln in r.stdout.splitlines() if "the door: NOT" in ln), "")
                check("…with the command, also pasted from a folder with a space, and the folder stays", shlex.split(told) == ["sudo", str(tool), "remove"]
                      and root.exists() and ("NOT deleted" in r.stdout) == files, told)


def evidence_cases():
    """The copy to a second computer (deploy/evidence_feed.sh): its key, salt and account. A removal that stopped is said and tried
    again at the next run, when the unit is gone already; a key without a unit is found; another installation's is never touched."""
    def place(t, whose, unit, rc):
        tmp = Path(t) / "my lg"
        tmp.mkdir()
        root, env, _, log = setup(tmp)
        keys, tool = tmp / "sys/etc-evidence", root / "platform/deploy/evidence_feed.sh"
        keys.mkdir()
        (keys / "key").write_text("made up\n")
        of = {"self": os.path.realpath(root / "platform"), "another": "/srv/elsewhere/platform"}.get(whose)
        if of:
            (keys / "folder").write_text(of + "\n")
        if unit:
            (tmp / "sys/systemd/looking-glass-evidence.service").write_text(f"[Service]\nWorkingDirectory={root / 'platform'}\n")
        stand_in(tool, log, keys, rc)
        return tmp, root, env, log, keys, tool

    def stand_in(tool, log, keys, rc):
        stub(tool.parent, tool.name, f'echo "evidence_feed $*" >> "{log}"\n[ {rc} = 0 ] || exit {rc}\nrm -f "{keys}/key" "{keys}/folder"; rmdir "{keys}"')

    def outcome_of(root, env, log, *args):
        r = run(root, env, *args, "--i-understand-data-loss")
        return r, (log.read_text() if log.exists() else "").count("\nevidence_feed remove\n"), (r.returncode, (r.stdout + r.stderr)[-900:])
    for args in (["--yes"], ["--yes", "--remove-files"]):
        with tempfile.TemporaryDirectory() as t:
            tmp, root, env, log, keys, tool = place(t, "self", True, 1)
            r, ran, detail = outcome_of(root, env, log, *args)
            what, files = " ".join(args), "--remove-files" in args
            check(f"{what}, the second computer's removal stopped: said to be NOT removed, with the key and the account, exit 1",
                  r.returncode == 1 and ran == 1 and "the copy to the second computer: NOT removed" in r.stdout and str(keys) in r.stdout
                  and "lg-evidence" in r.stdout and "Looking Glass is uninstalled." not in r.stdout, detail)
            told = next((ln.partition(", run: ")[2] for ln in r.stdout.splitlines() if "second computer: NOT" in ln), "")
            check("…with the command, also pasted from a folder with a space, and the folder with that tool stays",
                  shlex.split(told) == ["sudo", str(tool), "remove"] and tool.exists() and ("NOT deleted" in r.stdout) == files, told)
            stand_in(tool, log, keys, 0)
            gone = not (tmp / "sys/systemd/looking-glass-evidence.service").exists()
            r, ran, detail = outcome_of(root, env, log, *args)
            check("…the next run, its unit gone already, tries again: key and folder gone, uninstalled", gone and r.returncode == 0 and ran == 2
                  and not keys.exists() and "Looking Glass is uninstalled." in r.stdout and root.exists() != files, detail)
    for whose, args, runs, says in (("self", ["--yes"], 1, "its key and account removed"), ("self", ["--dry-run"], 0, "would look whose"),
                                    ("another", ["--yes", "--remove-files"], 0, "belongs to the installation in /srv/elsewhere/platform"),
                                    ("nobody", ["--yes"], 0, "cannot tell whose it is")):
        with tempfile.TemporaryDirectory() as t:
            tmp, root, env, log, keys, tool = place(t, whose, False, 0)
            r, ran, detail = outcome_of(root, env, log, *args)
            check(f"{' '.join(args)}, a key without a unit, {whose}'s: " + ("removed" if runs else "not touched") + ", said so, the plan names it",
                  r.returncode == 0 and ran == runs and keys.exists() != bool(runs) and says in r.stdout and "only if they are this folder's" in r.stdout, detail)
    with tempfile.TemporaryDirectory() as t:
        tmp, root, env, log, keys, tool = place(t, "another", True, 0)
        r, ran, detail = outcome_of(root, env, log, "--yes")
        check("a unit of this folder, the key another installation's: the unit goes, the key stays", r.returncode == 0 and ran == 0 and (keys / "key").exists()
              and not (tmp / "sys/systemd/looking-glass-evidence.service").exists(), detail)


def dialog_stub(tmp, answers):
    """A stand-in whiptail: logs how it was called (and whether install.sh's colours came with it) and gives the next
    answer: for a yes/no window "yes" or "no", for a typing window the text ("<keep>": the Keep it button)."""
    st = tmp / "stubs"
    ans, calls = tmp / "whiptail.answers", tmp / "whiptail.calls"
    ans.write_text("".join(a + "\n" for a in answers))
    # one line per window (the window's text has line breaks: logged as " | ")
    body = ('all="$*"; printf "%s\\n" "whiptail ${all//$\'\\n\'/ | } NEWT=${NEWT_COLORS:+set}" >> "@CALLS@"; '
            'a=$(head -n1 "@ANS@"); sed -i 1d "@ANS@"; '
            'case " $* " in *" --yesno "*) [ "$a" = yes ]; exit $? ;; '
            '*" --inputbox "*) [ "$a" = "<keep>" ] && exit 1; printf "%s" "$a" >&2; exit 0 ;; esac; exit 0')
    stub(st, "whiptail", body.replace("@CALLS@", str(calls)).replace("@ANS@", str(ans)))
    return calls


def outcome(tmp, root, cron):
    """What is left after a run: the folder, the service's unit, the global command, the schedule."""
    return (root.exists(), (tmp / "sys/systemd/looking-glass.service").exists(), (tmp / "sys/bin/shadowserver").exists(),
            cron.read_text() if cron.exists() else "")


def dialog_cases():
    """Item 10 (2026-12-08): the questions in whiptail windows, as install.sh asks them, with the text questions kept
    for no whiptail or no terminal. Run in a pseudo-terminal; TERM=dumb is the text path (whiptail needs a real one)."""
    if not hasattr(os, "openpty"):
        print("  FAIL  no pseudo-terminal here: the dialog cases could not run"); results.append(False); return
    seen = {}
    for how in ("text", "dialog"):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t); root, env, cron, log = setup(tmp)
            calls = dialog_stub(tmp, ["yes", "looking-glass"])
            env = dict(env, TERM="dumb" if how == "text" else "xterm")
            rc, out = run_tty(root, env, ["--remove-files"], "yes\nlooking-glass\n" if how == "text" else "")
            asked = calls.read_text() if calls.exists() else ""
            seen[how] = (rc, outcome(tmp, root, cron))
            if how == "text":
                check("text questions (no whiptail window): Go ahead, then the folder's name typed: deleted", rc == 0
                      and not root.exists() and not asked and "Go ahead? [no] yes/no" in out and "Type " in out, (rc, asked, out[-400:]))
            else:
                check("dialog: the plan in a window with Go ahead / Cancel (No the default), then the name typed in an "
                      "input window, never a yes/no button: deleted", rc == 0 and not root.exists()
                      and asked.count("--yesno") == 1 and "--yes-button Go ahead" in asked and "--defaultno" in asked
                      and "--inputbox" in asked and "Delete for good" in asked, (rc, asked, out[-400:]))
                check("…install.sh's look: its colours (NEWT_COLORS), the title line (--backtitle), sized windows",
                      all("NEWT=set" in ln and "--backtitle Looking Glass uninstaller" in ln for ln in asked.splitlines())
                      and bool(re.search(r" \d+ \d+ NEWT=", asked.splitlines()[0])), asked)
                check("…the plan in the window has no colour codes", "\x1b[" not in asked.splitlines()[0], asked[:300])
    check("the text and the dialog questions end the same (folder, service, command, schedule)",
          seen.get("text") == seen.get("dialog"), seen)

    for how in ("text", "dialog"):          # a mismatched word: the data stays, nothing at all is changed
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t); root, env, cron, log = setup(tmp)
            before = cron.read_text()
            dialog_stub(tmp, ["yes", "looking-glas"])
            env = dict(env, TERM="dumb" if how == "text" else "xterm")
            rc, out = run_tty(root, env, ["--remove-files"], "yes\nlooking-glas\n" if how == "text" else "")
            check(f"{how}: a mismatched word keeps the folder and changes nothing (service, schedule, command stay)",
                  rc != 0 and "not confirmed" in out and outcome(tmp, root, cron) == (True, True, True, before), (rc, out[-300:]))
    for answers, label in ((["yes", "<keep>"], "Keep it in the typing window"), (["no"], "Cancel on the plan")):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t); root, env, cron, log = setup(tmp)
            before = cron.read_text()
            dialog_stub(tmp, answers)
            rc, out = run_tty(root, dict(env, TERM="xterm"), ["--remove-files"])
            check(f"dialog: {label} changes nothing", outcome(tmp, root, cron) == (True, True, True, before)
                  and ((rc == 0 and "Nothing was changed" in out) if answers == ["no"] else rc != 0), (rc, out[-300:]))
    with tempfile.TemporaryDirectory() as t:   # the database's and MongoDB's words are asked the same way
        tmp = Path(t); root, env, cron, log = setup(tmp, mongo_conf="# Managed by @DB@/deploy.sh - edit .env\n"
                                                                    "# Installed by deploy.sh: MongoDB came with Looking Glass on this computer\n")
        calls = dialog_stub(tmp, ["yes", "shadowserver", "wrong"])
        rc, out = run_tty(root, dict(env, TERM="xterm"), ["--remove-database", "--remove-mongodb"])
        asked = calls.read_text() if calls.exists() else ""
        check("dialog: the database's name and 'remove-mongodb' each typed in their own window; a wrong one stops "
              "before anything is changed", asked.count("--inputbox") == 2 and rc != 0 and "MongoDB and all its databases kept" in out
              and outcome(tmp, root, cron)[1] and (tmp / "sys/etc-lg/mongo-admin.env").exists(), (rc, asked, out[-300:]))
    with tempfile.TemporaryDirectory() as t:   # --yes: no window, no terminal needed, as before
        tmp = Path(t); root, env, cron, log = setup(tmp)
        calls = dialog_stub(tmp, [])
        r = run(root, dict(env, TERM="xterm"), "--yes")
        check("--yes with no terminal (whiptail here too): runs, asks nothing, opens no window", r.returncode == 0
              and not calls.exists() and not (tmp / "sys/systemd/looking-glass.service").exists(), (r.stdout + r.stderr)[-300:])
    with tempfile.TemporaryDirectory() as t:   # --yes in a terminal: no Go ahead window; the typed word still needed
        tmp = Path(t); root, env, cron, log = setup(tmp)
        calls = dialog_stub(tmp, ["looking-glass"])
        rc, out = run_tty(root, dict(env, TERM="xterm"), ["--yes", "--remove-files"])
        asked = calls.read_text() if calls.exists() else ""
        check("--yes in a terminal: no Go ahead window, the folder's name still typed (in a window)", rc == 0
              and "--yesno" not in asked and asked.count("--inputbox") == 1 and not root.exists(), (rc, asked, out[-300:]))
    with tempfile.TemporaryDirectory() as t:   # a dry run asks nothing and opens no window, terminal or not
        tmp = Path(t); root, env, cron, log = setup(tmp)
        calls = dialog_stub(tmp, [])
        rc, out = run_tty(root, dict(env, TERM="xterm"), ["--dry-run", "--all"])
        check("--dry-run in a terminal: no window, nothing changed", rc == 0 and not calls.exists() and root.exists()
              and "Dry run finished" in out, (rc, out[-300:]))
    with tempfile.TemporaryDirectory() as t:   # --i-understand-data-loss: no typing window, as no typed prompt before
        tmp = Path(t); root, env, cron, log = setup(tmp)
        calls = dialog_stub(tmp, ["yes"])
        rc, out = run_tty(root, dict(env, TERM="xterm"), ["--remove-files", "--i-understand-data-loss"])
        asked = calls.read_text() if calls.exists() else ""
        check("--i-understand-data-loss in a terminal: the Go ahead window only, no typing window; deleted", rc == 0
              and asked.count("--yesno") == 1 and "--inputbox" not in asked and not root.exists(), (rc, asked, out[-300:]))


def real_database_case():
    """--remove-database against a throwaway mongod in a scratch folder: the reports database and the three Looking Glass
    accounts go, another database and another account stay. Not run where mongod or pymongo is missing (the run then
    exits 77)."""
    mongod = shutil.which("mongod")
    try:
        from pymongo import MongoClient
    except ImportError:
        MongoClient = None
    if not mongod or MongoClient is None:
        print("  not run here: real database deletion (no mongod or pymongo here)")
        NOT_HERE.append("real database deletion (no mongod or pymongo here)")
        return
    import socket
    import time
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); dbpath = tmp / "mongo"; dbpath.mkdir()
        proc = subprocess.Popen([mongod, "--dbpath", str(dbpath), "--port", str(port), "--bind_ip", "127.0.0.1",
                                 "--quiet", "--logpath", str(tmp / "mongod.log")],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            c = MongoClient(host="127.0.0.1", port=port, serverSelectionTimeoutMS=20000)
            c.admin.command("ping")
            c["lgu_reports"]["scan_x"].insert_one({"a": 1})
            c["keep_me"]["other"].insert_one({"b": 1})
            c.admin.command("createUser", "lookingglass_pipeline", pwd="x", roles=[{"role": "readWrite", "db": "lgu_reports"}])
            c["lgu_reports"].command("createUser", "lookingglass_ro", pwd="x", roles=[{"role": "read", "db": "lgu_reports"}])
            c["lgu_reports"].command("createUser", "lookingglass_backup", pwd="x", roles=[{"role": "read", "db": "lgu_reports"}])
            c.admin.command("createUser", "someone_else", pwd="x", roles=[{"role": "read", "db": "keep_me"}])
            root, env, cron, log = setup(tmp)
            (root / "database/.env").write_text(f"MONGO_DB=lgu_reports\nMONGO_HOST=127.0.0.1\nMONGO_PORT={port}\n"
                                                "MONGO_USER=lookingglass_pipeline\n")
            (tmp / "sys/etc-lg/mongo-admin.env").write_text(f"MONGO_HOST=127.0.0.1\nMONGO_PORT={port}\n")  # no auth here
            venv = root / "database/.venv/bin"; venv.mkdir(parents=True)
            stub(venv, "python", f'exec "{sys.executable}" "$@"')
            r = run(root, env, "--yes", "--remove-database", "--i-understand-data-loss")
            out = (r.stdout + r.stderr)[-500:]
            users = {u["user"] for u in c.admin.command("usersInfo", {"forAllDBs": True})["users"]}
            check("real database: run exits 0", r.returncode == 0, out)
            check("real database: reports database deleted", "lgu_reports" not in c.list_database_names(), out)
            check("real database: other database kept", "keep_me" in c.list_database_names())
            check("real database: the three Looking Glass accounts removed",
                  not users & {"lookingglass_pipeline", "lookingglass_ro", "lookingglass_backup"}, str(users))
            check("real database: other account kept", "someone_else" in users, str(users))
            check("real database: administrator file removed", not (tmp / "sys/etc-lg").exists())
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
            time.sleep(0.5)


def main():
    if SCRIPT is None:
        print("uninstall.sh not found"); return 1
    if os.geteuid() == 0:
        print("SKIPPED: run as an ordinary user (the uninstaller refuses root)"); return 77
    print(f"uninstall.sh: {SCRIPT}")
    r = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True)
    check("bash syntax", r.returncode == 0, r.stderr)

    with tempfile.TemporaryDirectory() as t:   # dry run changes nothing
        tmp = Path(t); root, env, cron, log = setup(tmp)
        before = cron.read_text()
        r = run(root, env, "--dry-run", "--all")
        check("dry run exits 0", r.returncode == 0, r.stderr[-300:])
        check("dry run names the service, schedule and command",
              all(s in r.stdout for s in ("looking-glass.service", "pipeline schedule", "'shadowserver' command")))
        check("dry run changes nothing", (tmp / "sys/systemd/looking-glass.service").exists() and cron.read_text() == before
              and (tmp / "sys/bin/shadowserver").exists() and root.exists() and not log.exists())

    with tempfile.TemporaryDirectory() as t:   # default: system parts removed, data and folder kept
        tmp = Path(t); root, env, cron, log = setup(tmp)
        r = run(root, env, "--yes")
        out = r.stdout + r.stderr
        check("default run exits 0", r.returncode == 0, out[-400:])
        calls = log.read_text() if log.exists() else ""
        check("service stopped and disabled", "systemctl disable --now looking-glass.service" in calls, calls)
        check("its unit file removed", not (tmp / "sys/systemd/looking-glass.service").exists())
        check("another program's unit kept", (tmp / "sys/systemd/other-app.service").exists())
        c = cron.read_text() if cron.exists() else ""
        check("this folder's cron line removed", str(root) not in c, c)
        check("another installation's cron line kept", "/srv/elsewhere/database/run.sh" in c, c)
        check("this folder's weekly refresh of the name sources removed", f"{root}/platform/manage/fetch_offline_names.py" not in c, c)
        check("another installation's name-sources refresh kept", "/srv/elsewhere/platform/manage/fetch_offline_names.py" in c, c)
        check("unrelated cron job kept", "/usr/bin/backup-job" in c, c)
        check("command, man page, completion removed", not any((tmp / p).exists() for p in
              ("sys/bin/shadowserver", "sys/man/shadowserver.1", "sys/compl/shadowserver")))
        check("folder kept", (root / "database/.env").exists())
        check("administrator account file kept (database kept)", (tmp / "sys/etc-lg/mongo-admin.env").exists())
        check("no package removed", "apt-get" not in calls)

    # the run lock: shared/.pipeline.lock (the one run.sh takes since the pipeline's shared/ folder) and .pipeline.lock in
    # the pipeline's folder itself (an older installation's, the fallback uninstall.sh also checks)
    for rel, tag in LOCKS:
        with tempfile.TemporaryDirectory() as t:   # a pipeline run going on (review 2026-11-13: it was never found)
            tmp = Path(t); root, env, cron, log = setup(tmp)
            lock = root / rel
            lock.parent.mkdir(parents=True, exist_ok=True)
            # as run.sh does: it holds the lock while it runs, the script named by a relative path
            holder = subprocess.Popen(["flock", str(lock), "sleep", "8"], cwd=root / "database")
            time.sleep(0.5)
            t0 = time.time()
            r = run(root, env, "--yes")
            waited = time.time() - t0
            holder.wait(timeout=30)
            check("a run in progress (holding the pipeline's lock) is found and waited for" + tag,
                  r.returncode == 0 and "a pipeline run is in progress" in r.stdout and waited >= 5,
                  f"{waited:.1f} s; {r.stdout[-200:]}")

    with tempfile.TemporaryDirectory() as t:   # a command that runs another folder's pipeline is left alone
        tmp = Path(t); root, env, cron, log = setup(tmp, cmd_owner="other")
        r = run(root, env, "--yes")
        check("other folder's command kept", r.returncode == 0 and (tmp / "sys/bin/shadowserver").exists(), r.stdout[-300:])

    with tempfile.TemporaryDirectory() as t:   # deleting the folder needs a typed confirmation
        tmp = Path(t); root, env, cron, log = setup(tmp)
        r = run(root, env, "--yes", "--remove-files")
        check("folder not deleted without typed confirmation", r.returncode != 0 and root.exists()
              and "typed confirmation" in r.stderr, r.stderr[-300:])
        check("refused before anything was changed", (tmp / "sys/systemd/looking-glass.service").exists())

    with tempfile.TemporaryDirectory() as t:   # ...and with it, the folder goes
        tmp = Path(t); root, env, cron, log = setup(tmp)
        r = run(root, env, "--yes", "--remove-files", "--i-understand-data-loss")
        check("folder deleted when confirmed", r.returncode == 0 and not root.exists(), (r.stdout + r.stderr)[-300:])

    with tempfile.TemporaryDirectory() as t:   # a MongoDB Looking Glass did not install is never removed
        tmp = Path(t); root, env, cron, log = setup(tmp, mongo_conf="# someone else's\nnet:\n  port: 27017\n")
        r = run(root, env, "--dry-run", "--remove-mongodb")
        check("foreign MongoDB not removed", "NOT removed" in r.stdout and "apt-get purge" not in r.stdout, r.stdout[-400:])

    with tempfile.TemporaryDirectory() as t:   # ...one it did install is, when asked
        tmp = Path(t); root, env, cron, log = setup(tmp, mongo_conf="# Managed by @DB@/deploy.sh - edit .env\n")
        r = run(root, env, "--dry-run", "--remove-mongodb")
        check("Looking Glass's MongoDB removed when asked", "apt-get purge" in r.stdout, r.stdout[-400:])

    with tempfile.TemporaryDirectory() as t:   # database removal without the means to do it stops, keeps data
        tmp = Path(t); root, env, cron, log = setup(tmp)
        r = run(root, env, "--yes", "--remove-database", "--i-understand-data-loss")
        check("database removal stops cleanly without Python/pymongo", r.returncode != 0 and "NOT deleted" in r.stderr
              and (tmp / "sys/etc-lg/mongo-admin.env").exists(), (r.stdout + r.stderr)[-300:])

    administrator_cases()
    audit_key_cases()
    tls_cases()
    caddy_cases()
    door_cases()
    evidence_cases()
    real_database_case()

    with tempfile.TemporaryDirectory() as t:   # an odd database name is refused before anything happens
        tmp = Path(t); root, env, cron, log = setup(tmp)
        (root / "database/.env").write_text("MONGO_DB=x;rm -rf ~\n")
        r = run(root, env, "--yes")
        check("unsafe MONGO_DB refused", r.returncode != 0 and (tmp / "sys/systemd/looking-glass.service").exists())

    # review 2026-11-13: MongoDB's own databases, a unit installed through a symlink, a run that will not stop
    for name in ("admin", "Local", "config"):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t); root, env, cron, log = setup(tmp)
            (root / "database/.env").write_text(f"MONGO_DB={name}\n")
            r = run(root, env, "--yes", "--remove-database", "--i-understand-data-loss")
            check(f"MONGO_DB={name} (MongoDB's own database) refused before anything is changed", r.returncode != 0
                  and "MongoDB's own databases" in r.stderr and (tmp / "sys/systemd/looking-glass.service").exists(), (r.stdout + r.stderr)[-300:])
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); root, env, cron, log = setup(tmp)
        link = tmp / "lg-link"; link.symlink_to(root)
        (tmp / "sys/systemd/looking-glass.service").write_text(f"[Service]\nWorkingDirectory={link}/platform/\n")
        r = run(root, env, "--yes")
        check("a unit installed through a symlink (with a trailing slash) is found and removed", r.returncode == 0
              and not (tmp / "sys/systemd/looking-glass.service").exists() and (tmp / "sys/systemd/other-app.service").exists(),
              (r.stdout + r.stderr)[-300:])
    # review 2026-11-13 (second list): a folder with a space keeps no schedule; a taken-over MongoDB is never removed
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t) / "my lg"; tmp.mkdir(); root, env, cron, log = setup(tmp)
        # as bin/shadowserver writes it: printf %q of the path, a space escaped with a backslash
        cron.write_text("*/30 * * * * " + str(root / "database/run.sh").replace(" ", "\\ ") + " --quiet >/dev/null 2>&1 # shadowserver-pipeline\n"
                        # as fetch_offline_names.py --schedule writes it: shlex.quote, single quotes around a path with a space
                        "17 4 * * 1  '" + str(root / "platform/manage/fetch_offline_names.py") + "' --by schedule >/dev/null 2>&1 # looking-glass-name-sources\n"
                        "15 3 * * * /usr/bin/backup-job\n")
        r = run(root, env, "--yes")
        left = cron.read_text() if cron.exists() else ""
        check("a folder with a space: its schedule (written shell-quoted) is removed, other jobs kept",
              r.returncode == 0 and "shadowserver-pipeline" not in left and "backup-job" in left, (r.stdout + r.stderr)[-300:] + " | " + left)
        check("...and its name-sources refresh (single-quoted) too", "looking-glass-name-sources" not in left, left)
    for how, orig, note in (("marked", None, True), ("older install, original kept", "# someone else's config\nnet:\n  port: 27017\n", False)):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t)
            root, env, cron, log = setup(tmp, mongo_conf="# Managed by @DB@/deploy.sh - edit .env\n"
                                                         + ("# Taken over by deploy.sh (MONGO_TAKE_OVER): MongoDB was installed before Looking Glass\n" if note else ""))
            if orig:
                (tmp / "sys/mongod.conf.orig").write_text(orig)
            r = run(root, env, "--dry-run", "--remove-mongodb")        # the plan only: never a real removal
            check(f"a MongoDB taken over ({how}): NOT removed by --remove-mongodb", r.returncode == 0 and "apt-get purge" not in r.stdout
                  and "taken over" in r.stdout and "would remove /etc/apt" not in r.stdout, (r.stdout + r.stderr)[-300:])
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); root, env, cron, log = setup(tmp, mongo_conf="# Managed by @DB@/deploy.sh - edit .env\n")
        (tmp / "sys/mongod.conf.orig").write_text("# Managed by /old/database/deploy.sh\n")
        r = run(root, env, "--dry-run", "--remove-mongodb")
        check("…while one Looking Glass installed itself is still removed when asked", "apt-get purge" in r.stdout, r.stdout[-300:])
    # 2026-11-26 (a fresh installation kept its MongoDB after uninstall.sh --all): deploy.sh copies the package's own
    # default mongod.conf to mongod.conf.orig when it installs MongoDB; its "Installed by deploy.sh" mark makes it ours
    pkg_default = "# mongod.conf\n\n# for documentation of all options, see:\n#   http://docs.mongodb.org/manual/reference/configuration-options/\n"
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        root, env, cron, log = setup(tmp, mongo_conf="# Managed by @DB@/deploy.sh - edit .env\n"
                                                     "# Installed by deploy.sh: MongoDB came with Looking Glass on this computer\n")
        (tmp / "sys/mongod.conf.orig").write_text(pkg_default)
        r = run(root, env, "--dry-run", "--remove-mongodb")
        check("a MongoDB deploy.sh installed (marked so): removed when asked, though the package's default is kept as .orig",
              r.returncode == 0 and "apt-get purge" in r.stdout and "taken over" not in r.stdout, (r.stdout + r.stderr)[-300:])
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        root, env, cron, log = setup(tmp, mongo_conf="# Managed by @DB@/deploy.sh - edit .env\n"
                                                     "# Taken over by deploy.sh (MONGO_TAKE_OVER): MongoDB was installed before Looking Glass\n"
                                                     "# Installed by deploy.sh: MongoDB came with Looking Glass on this computer\n")
        r = run(root, env, "--dry-run", "--remove-mongodb")
        check("…but 'taken over' always wins over 'installed by': never removed", r.returncode == 0 and "apt-get purge" not in r.stdout
              and "taken over" in r.stdout, (r.stdout + r.stderr)[-300:])
    with tempfile.TemporaryDirectory() as t:                     # two accounts: the platform's was let into shared/ by an ACL
        tmp = Path(t)
        root, env, cron, log = setup(tmp)
        shared = root / "database/shared"
        (shared / "lib").mkdir(parents=True)
        (shared / "held.json").write_text("{}")
        (shared / ".pipeline.lock").write_text("")
        for n in ("shared_files.py", "trusted_place.py"):
            shutil.copy(HERE.parent / "database" / n, root / "database" / n)
        paths, none = [shared, *shared.rglob("*")], 0xFFFFFFFF
        for x in paths:
            d = int(x.is_dir())
            os.setxattr(x, "system.posix_acl_access", struct.pack("<I" + "HHI" * 5, 2, 1, 6 + d, none, 2, 4 + d, os.geteuid() + 1, 4, 0, none,
                                                                  16, 4 + d, none, 32, 0, none))
        r = run(root, env, "--yes")
        check("the folder is kept: shared/ is this account's alone again (700 and 600), with no ACL left on it, and its files are as they were",
              r.returncode == 0 and "kept: " in r.stdout and not any("system.posix_acl_access" in os.listxattr(x) for x in paths)
              and all(x.stat().st_mode & 0o777 == (0o700 if x.is_dir() else 0o600) for x in paths)
              and (shared / "held.json").read_text() == "{}", (r.stdout + r.stderr)[-300:])
    for what in ("the lock closed to this account", "shared/ closed to this account", "a link in the lock's place"):
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t); root, env, cron, log = setup(tmp)
            stub(tmp / "stubs", "sleep", "true")
            lock = root / LOCKS[0][0]
            lock.parent.mkdir(parents=True, exist_ok=True); lock.write_text("")
            if what.startswith("a link"):
                lock.rename(tmp / "elsewhere")
                lock.symlink_to(tmp / "elsewhere")
            else:
                (lock if what.startswith("the lock") else lock.parent).chmod(0)
            r = run(root, env, "--yes", "--remove-files", "--i-understand-data-loss")
            kept = (root / "install.sh").exists() and lock.parent.is_dir()
            if kept:
                lock.parent.chmod(0o700)
            check(f"whether a run is on cannot be told ({what}): stopped, said, the folder NOT deleted", r.returncode != 0
                  and "cannot be told" in r.stderr and kept, (r.stdout + r.stderr)[-300:])
    for rel, tag in LOCKS:
        with tempfile.TemporaryDirectory() as t:
            tmp = Path(t); root, env, cron, log = setup(tmp)
            lock = root / rel
            lock.parent.mkdir(parents=True, exist_ok=True); lock.write_text("")
            # detached: its own session and no shared output, so nothing waits on it; killed as a group afterwards
            holder = subprocess.Popen(["flock", str(lock), "sleep", "400"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                stub(tmp / "stubs", "sleep", "true")             # the 5-minute wait passes at once
                r = run(root, env, "--yes", "--remove-files", "--i-understand-data-loss")
                check("a run that still holds the lock: stopped there, the folder NOT deleted" + tag, r.returncode != 0
                      and "NOT touched" in r.stderr and (root / "install.sh").exists(), (r.stdout + r.stderr)[-300:])
            finally:
                import signal
                try:
                    os.killpg(holder.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                holder.wait()

    dialog_cases()

    print(f"{sum(results)}/{len(results)} checks passed")
    if NOT_HERE and all(results):
        print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
        return 77
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
