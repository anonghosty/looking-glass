#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pipeline's own archive (manage/backup.sh --with-pipeline, backup_pipeline.py, manage/restore_pipeline.sh), in temporary
folders with made-up values and a stand-in age: exactly the named files, never through a link, never unencrypted, nothing
readable left; two accounts: not set up; its own status, bell, pruning and place in "the newest"; the daily unit binds those
files by name and read-only; the way back keeps what is there unless told, and this computer's database account always.
Run: .venv/bin/python -B tests/check_backup_pipeline.py"""
import fcntl
import hashlib
import io
import json
import os
import pwd
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path[:0] = [PLAT, os.path.join(PLAT, "deploy")]
import backup_files  # noqa: E402
import backup_fresh  # noqa: E402
import backup_pipeline as BP  # noqa: E402
import sandbox_selfcheck as SC  # noqa: E402
import service_unit as SU  # noqa: E402
import task_monitor  # noqa: E402

checks, fails = 0, []
MARK = "MADE-UP-MAILBOX-WORD"
ME = pwd.getpwuid(os.geteuid()).pw_name


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info != "" and not cond else ""), flush=True)


AGE = r"""#!/bin/sh
# stand-in age (never real encryption): a header line, then the letters rotated; -d undoes it
case "${1:-}" in
  -R) grep -q "^age1" "$2" || exit 2; printf "age-encryption.org/v1 STAND-IN\n"; tr "A-Za-z" "N-ZA-Mn-za-m" ;;
  -d) [ "$2" = -i ] && grep -q "^AGE-SECRET-KEY-" "$3" || exit 2; tail -n +2 "$4" | tr "A-Za-z" "N-ZA-Mn-za-m" ;;
  *) exit 2 ;;
esac
"""


def write(path, text, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, mode)


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def record(path, rows):
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE seen (id TEXT)")
    db.executemany("INSERT INTO seen VALUES (?)", [(f"message-{i}",) for i in range(rows)])
    db.commit()
    db.close()


W = os.path.realpath(tempfile.mkdtemp(prefix="lg-backup-pipeline-"))
try:
    proj, pdir, home, dest, tmp, bin_ = (os.path.join(W, *p) for p in (("lg", "platform"), ("pipe",), ("home",), ("dest",), ("tmp",), ("bin",)))
    for d in (os.path.join(proj, "data"), os.path.join(pdir, "secrets"), os.path.join(pdir, "shared"), os.path.join(pdir, "env_backups"), home, tmp):
        os.makedirs(d)
    for f in ("manage/backup.sh", "manage/backup_crypt.sh", "manage/verify_backup.sh", "manage/restore_pipeline.sh", "at_rest.py", "audit_checkpoint.py",
              "audit_chain.py", "audit_verifier.py", "backup_files.py", "backup_fresh.py", "backup_gpg.py", "backup_pipeline.py", "filesig.py", "pipeline_link.py", "stored_text.py",
              "deploy/pycache.sh", "deploy/service_unit.py", "deploy/trusted_place.py", "deploy/env_backups.py"):
        os.makedirs(os.path.dirname(os.path.join(proj, f)), exist_ok=True)
        shutil.copy(os.path.join(PLAT, f), os.path.join(proj, f))
    write(os.path.join(bin_, "age"), AGE, 0o755)
    keyf = os.path.join(W, "key.txt")
    write(keyf, "AGE-SECRET-KEY-1STANDINMADEUPNOTAKEY\n")
    pub = os.path.join(proj, "backup_public_key")
    write(pub, "age1standinmadeupnotakey\n")
    write(os.path.join(proj, ".env"), "ACCESS_MODE=local\n")
    write(os.path.join(pdir, "shadowserver_pipeline.py"), "# stand-in\n")
    ENV = (f"IMAP_SERVER=mail.example.org\nIMAP_PASSWORD={MARK}\nGMAIL_SERVICE_ACCOUNT_FILE=secrets/gmail-service-account.json\n"
           "IMAP_TLS_CA_FILE=/etc/ssl/mail.pem\nMONGO_USER=pipe\nMONGO_PASSWORD=saved-word\nDATA_DIR=\n")
    write(os.path.join(pdir, ".env"), ENV)
    write(os.path.join(pdir, "secrets", "gmail-service-account.json"), '{"made": "up"}')
    write(os.path.join(pdir, "secrets", "mail_certificate.json"), '{"seen": "good"}')
    write(os.path.join(pdir, "secrets", "notes.txt"), "no setting names this one")
    write(os.path.join(pdir, "env_backups", ".env.before-x"), "OLD=1\n")
    record(os.path.join(pdir, ".mail_state.sqlite"), 50)
    record(os.path.join(pdir, "shared", "mail_state.sqlite"), 0)      # the platform's copy: without what was handled
    WANT = ["pipeline/.env", "pipeline/.mail_state.sqlite", "pipeline/secrets/gmail-service-account.json", "pipeline/secrets/mail_certificate.json"]
    BASE = dict(os.environ, HOME=home, TMPDIR=tmp, PATH=bin_ + os.pathsep + os.environ.get("PATH", ""))
    BASE.pop("LG_BACKUP_PIPELINE", None)

    def script(name, *args, **env):
        return subprocess.run(["bash", os.path.join(proj, "manage", name), *args], capture_output=True, text=True, timeout=300,
                              env=dict(BASE, **env))

    def backup(*args, where=pdir, **env):
        return script("backup.sh", "--with-pipeline", *args, dest, **env, **({"LG_BACKUP_PIPELINE": where} if where else {}))

    def status(name="pipeline_backup_status.json"):
        try:
            return json.loads(read(os.path.join(proj, "data", "update", name)))
        except (OSError, ValueError):
            return {}

    def archives(kind="-pipeline-"):
        return sorted(f for f in os.listdir(dest) if kind in f and not f.endswith((".sha256", ".sig"))) if os.path.isdir(dest) else []

    def opened(name):
        plain = subprocess.run([os.path.join(bin_, "age"), "-d", "-i", keyf, os.path.join(dest, name)], capture_output=True, timeout=60).stdout
        with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tar:
            return {m.name: (tar.extractfile(m).read(), m.mode) for m in tar}

    print("0. A private key in the public one's place: no archive, and why. The stand-in age would take it")
    long_key, secret = "age1pq1" + "qpzry9x8gf2tvdw0s3jn54khce6mua7l" * 61, "AGE-SECRET-KEY-PQ-1" + "Q" * 58
    asked, older = os.path.join(W, "age-asked"), read(pub).decode()
    crypt = os.path.join(proj, "manage", "backup_crypt.sh")

    def three():
        return [status(n) for n in ("backup_status.json", "db_backup_status.json", "pipeline_backup_status.json")]

    def shell(words):
        return subprocess.run(["bash", "-c", f'. "$1"; {words}', "_", crypt, pub], input="a made-up line", capture_output=True, text=True, timeout=60, env=BASE)

    def nothing_there():
        return not (os.path.isdir(dest) and os.listdir(dest))
    write(os.path.join(bin_, "age"), f"#!/bin/sh\necho x >> '{asked}'\nexec cat\n", 0o755)
    for label, text in (("a private post-quantum key", secret), ("a private key of the older kind", "# public key: age1made-up\nAGE-SECRET-KEY-1STANDINMADEUPNOTAKEY"), ("the same, saved on Windows", "\ufeffAGE-SECRET-KEY-1STANDINMADEUPNOTAKEY\r")):
        write(pub, text + "\n")
        r = backup("--with-db")
        ok(f"{label}: exit 3, nothing written, age not asked, the reason said and in all three results", r.returncode == 3 and "NOT BACKED UP: the file for" in r.stderr and nothing_there() and not os.path.exists(asked)
           and all(x.get("ok") is False and "PRIVATE key" in x["why"] for x in three()), (r.returncode, r.stderr, three()))
        ok("...nothing of the key is repeated", "SECRET-KEY" not in r.stdout + r.stderr + json.dumps(three()), r.stderr)
        r = shell('bc_encrypt "$2"')
        ok("...the encryption by itself, as the evidence feed starts it: nothing comes out", r.returncode == 2 and r.stdout == "" and "PRIVATE key" in r.stderr and not os.path.exists(asked), (r.returncode, r.stdout, r.stderr))

    print("0b. A post-quantum key that is in place: age decides")
    refuses = "#!/bin/sh\ngrep -q '^age1pq1' \"$2\" && { echo \"made-up refusal\" >&2; exit 1; }\nprintf 'age-encryption.org/v1 STAND-IN\\n'; exec tr A-Za-z N-ZA-Mn-za-m\n"
    write(os.path.join(bin_, "mongodump"), "#!/bin/sh\necho PLAIN-DUMP\n", 0o755)
    write(os.path.join(proj, "backup_db.py"), "import sys\nopen(sys.argv[3], 'w').close()\nprint('made_up')\n")
    for label, text in (("such a key", long_key), ("one beside a key of the older kind", older + long_key)):
        write(os.path.join(bin_, "age"), refuses, 0o755)
        write(pub, text + "\n")
        r = backup("--with-db")
        ok(f"{label}, an age that refuses it: exit 3, no copy of any of the three, the cause said and in each result", r.returncode == 3 and nothing_there() and "NOT BACKED UP: this system's age cannot seal" in r.stderr
           and all(x.get("ok") is False and "cannot seal to the backup key, a post-quantum key" in x["why"] and "older kind" in x["why"] for x in three()), (r.returncode, r.stderr, three()))
        told = [b["text"] for b in backup_fresh.bell(proj, unit_dir=os.path.join(W, "no-units"))]
        ok("...the bell has the cause for each, and nothing of the key is repeated", len(told) == 3 and all("make one of the older kind" in x for x in told) and long_key[:24] not in r.stdout + r.stderr + json.dumps([told, three()]), told)
    write(pub, older)
    ok("the same age with a key of the older kind: the cause is not named, the copy is made", shell('bc_encrypt "$2"').returncode == 0)
    write(pub, long_key + "\n")
    write(os.path.join(bin_, "age"), "#!/bin/sh\n[ \"$(wc -c)\" = 0 ] || exit 1\n", 0o755)
    r = shell('bc_encrypt "$2"')
    ok("an age that takes the key and fails for another cause: not laid on the key", r.returncode == 1 and r.stdout == "" and "post-quantum" not in r.stderr, (r.returncode, r.stderr))
    r = shell('bc_refused "$2"; echo "|"; bc_refused "$2" new')
    ok("where a key is set it is refused, in place it is not", r.stdout.startswith("|\n") and "does not support these yet" in r.stdout and long_key[:24] not in r.stdout, r.stdout)
    write(os.path.join(bin_, "age"), AGE.replace("exit 2; printf", "exit 2; echo 'age: warning: made up' >&2; printf"), 0o755)
    r = backup("--with-db")
    made = {f: read(os.path.join(dest, f)) for f in os.listdir(dest) if f.endswith(".age")} if os.path.isdir(dest) else {}
    ok("an age that takes it: exit 0, three sealed copies, none open, no new words", r.returncode == 0 and len(made) == 3 and all(x.startswith(b"age-encryption.org/v1") and MARK.encode() not in x and b"PLAIN-DUMP" not in x for x in made.values())
       and all(x.get("ok") is True for x in three()) and "post-quantum" not in r.stdout + r.stderr and "older kind" not in r.stdout + r.stderr, (r.returncode, list(made), r.stderr, three()))
    ok("...and its warning is no failure and not in the log of a run without a terminal", "warning" not in r.stdout + r.stderr, r.stderr)
    shutil.rmtree(dest)
    shutil.rmtree(os.path.join(proj, "data", "update"))
    os.remove(os.path.join(bin_, "mongodump"))
    os.remove(os.path.join(proj, "backup_db.py"))
    write(pub, older)
    write(os.path.join(bin_, "age"), AGE, 0o755)

    print("1. What the archive holds")
    r = backup()
    arc = archives()
    ok("exit 0, one archive of its own with its checksum", r.returncode == 0 and len(arc) == 1 and arc[0].startswith("platform-pipeline-")
       and os.path.isfile(os.path.join(dest, arc[0] + ".sha256")), (r.returncode, arc, r.stderr))
    held = opened(arc[0]) if arc else {}
    ok("exactly .env, the key file a setting names, the certificate's record and the mail record, each 600", sorted(held) == WANT
       and all(mode == 0o600 for _data, mode in held.values()), sorted(held))
    ok("the .env as it is", held.get(WANT[0], (b"",))[0] == ENV.encode(), "")
    copy = os.path.join(W, "copy.sqlite")
    with open(copy, "wb") as fh:
        fh.write(held.get(WANT[1], (b"",))[0])
    db = sqlite3.connect(copy)
    ok("the mail record opens and has every row: the pipeline's own, not the copy in shared/", db.execute("SELECT count(*) FROM seen").fetchone() == (50,))
    db.close()
    os.remove(copy)
    st = status()
    ok("its status: ok, its file, and the key file outside secrets/ named by its setting", st.get("ok") is True and st.get("file") == arc[0]
       and "IMAP_TLS_CA_FILE names a file outside secrets/" in st.get("why", ""), st)
    ok("the platform's own status and archive stand beside it", status("backup_status.json").get("ok") is True and len(archives()) + 1 == len(archives("platform-")))
    left = [os.path.join(d, f) for top in (dest, tmp, proj) for d, _s, fs in os.walk(top) for f in fs if MARK.encode() in read(os.path.join(d, f))]
    ok("the mailbox password stands readable in no file of the run", not left, left)
    ok("...nor in what it prints or in the status", MARK not in r.stdout + r.stderr + json.dumps(st))

    print("2. Not taken, failed, not set up")
    write(os.path.join(W, "other.json"), "elsewhere")
    gmail = os.path.join(pdir, "secrets", "gmail-service-account.json")
    os.rename(gmail, gmail + ".real")
    os.symlink(os.path.join(W, "other.json"), gmail)
    out = io.BytesIO()
    os.environ["LG_BACKUP_PIPELINE"] = pdir
    said = BP.pack(proj, out)
    with tarfile.open(fileobj=io.BytesIO(out.getvalue()), mode="r:gz") as tar:
        names = tar.getnames()
    ok("a key file that is a link: left out and named, the rest saved", WANT[2] not in names and WANT[0] in names
       and any("gmail-service-account.json: a link" in s for s in said), (names, said))
    os.remove(gmail)
    os.rename(gmail + ".real", gmail)
    real = os.path.join(pdir, ".mail_state.sqlite")
    os.rename(real, real + ".real")
    write(real, "no database, only text " * 60)
    out = io.BytesIO()
    said = BP.pack(proj, out)
    ok("a damaged mail record: named, the settings saved", any(".mail_state.sqlite: " in s for s in said) and len(out.getvalue()) > 0, said)
    os.replace(real + ".real", real)
    link = BP.pipeline_link
    with mock.patch.object(BP, "read_own", wraps=BP.read_own) as direct, mock.patch.object(link, "mail_record", wraps=link.mail_record) as through:
        BP.pack(proj, io.BytesIO())
    ok("the mail record is read by pipeline_link alone; only .env and the files in secrets/ are read here", through.call_args_list == [mock.call(pdir)]
       and sorted(c.args[0] for c in direct.call_args_list) == sorted(os.path.join(pdir, w.removeprefix("pipeline/")) for w in WANT if w != WANT[1]),
       (through.call_args_list, direct.call_args_list))

    def not_read(folder):
        said = []
        for ask in (link.mail_record, link.mail_record_as_is):
            try:
                said.append(ask(folder))
            except link.NotRead as e:
                said.append(str(e))
        return said
    linked = os.path.join(W, "linked")
    os.makedirs(linked)
    ok("...none there: none", not_read(linked) == [None, None])
    os.symlink(real, os.path.join(linked, ".mail_state.sqlite"))
    with mock.patch.object(os, "geteuid", lambda: os.getuid() + 1):
        other = not_read(pdir)
    ok("...never through a link, never another account's", not_read(linked) == ["a link or not a file"] * 2 and other == ["another account's"] * 2, other)
    del os.environ["LG_BACKUP_PIPELINE"]
    before = archives()
    os.rename(os.path.join(pdir, ".env"), os.path.join(pdir, "env.real"))
    os.symlink("env.real", os.path.join(pdir, ".env"))
    r = backup()
    ok("a .env that is a link: exit 5, no archive, the status says failed", r.returncode == 5 and archives() == before
       and status().get("state") == "failed" and "PIPELINE NOT BACKED UP" in r.stderr, (r.returncode, status(), archives()))
    os.replace(os.path.join(pdir, "env.real"), os.path.join(pdir, ".env"))
    r = backup("--unencrypted")
    ok("--unencrypted: never", r.returncode == 5 and archives() == before and "never saved unencrypted" in status().get("why", ""), (r.returncode, status()))
    os.rename(pub, pub + ".away")
    r = backup()
    ok("no public key: refused as the platform's, nothing written", r.returncode == 3 and archives() == before and "no public key" in status().get("why", ""), (r.returncode, status()))
    os.rename(pub + ".away", pub)
    stp = os.path.join(proj, "data", "update", "pipeline_backup_status.json")
    os.remove(stp)
    r = backup(where="not-shown")
    ok("two accounts (the unit was not given the files): exit 0, 'not set up', and what to copy yourself", r.returncode == 0 and archives() == before
       and status().get("state") == "not set up" and "secrets/ yourself" in status().get("why", ""), (r.returncode, status()))
    ok("...no bell for that, a row in Task monitor", not [b for b in backup_fresh.bell(proj, unit_dir=W) if b["key"].startswith("backup-pipeline:")]
       and "is not set up" in (task_monitor.pipeline_backup_row(os.path.join(proj, "data")) or {}).get("detail", ""))
    mine = os.geteuid()
    with mock.patch.dict(os.environ, LG_BACKUP_PIPELINE=pdir), mock.patch.object(os, "geteuid", lambda: mine + 1):
        got = BP.folder(proj)
    ok("...by hand too: files of another account are not read", got[0] is None and "another account" in got[1], got)
    os.remove(stp)
    r = backup(where=None)
    ok("no pipeline on this computer: exit 0, no status, no archive, nothing said", r.returncode == 0 and not status() and archives() == before
       and "pipeline's settings" not in r.stderr, (r.returncode, r.stderr))
    r = script("backup.sh", dest, LG_BACKUP_PIPELINE=pdir)
    ok("a run without --with-pipeline makes none", r.returncode == 0 and archives() == before and not status(), r.stderr)

    print("3. The bell, pruning, the newest")
    now = time.time()
    for label, st, want in (("failed", {"at": now, "ok": False, "state": "failed", "why": "made up"}, "FAILED"),
                            ("too old", {"at": now - 30 * 3600, "ok": True}, "older than"), ("unsigned", {"at": now, "ok": True, "signed": False}, "NOT signed"),
                            ("no longer set up after a good one", {"at": now, "ok": False, "state": "not set up", "why": "x", "last_ok": now - 9e5}, "is not set up"),
                            ("good", {"at": now, "ok": True}, "")):
        write(stp, json.dumps(st))
        b = [x for x in backup_fresh.bell(proj, now, W) if x["key"].startswith("backup-pipeline:")]
        ok(f"{label}: {'the bell' if want else 'no bell'}", (len(b) == 1 and want in b[0]["text"]) if want else b == [], b)
    os.remove(stp)
    write(os.path.join(W, backup_fresh.TIMER), "[Timer]\n")
    ok("the timer installed and no status of the pipeline: no bell (there may be no pipeline)",
       not [x for x in backup_fresh.bell(proj, now, W) if x["key"].startswith("backup-pipeline:")])
    old = "platform-pipeline-20260101-044000UTC.tar.gz.age"
    for f in (old, old + ".sha256", "platform-20260101-044000UTC.tar.gz.age"):
        write(os.path.join(dest, f), "x")
    gone = backup_files.prune(dest, "platform", "pipeline", 1, 0)
    ok("pruning takes the pipeline's older ones with their checksums, and no other kind", {old, old + ".sha256"} <= set(gone)
       and all("-pipeline-" in f for f in gone) and len(archives()) == 1, gone)
    write(os.path.join(proj, ".env"), f"ACCESS_MODE=local\nBACKUP_DIR={dest}\n")
    os.utime(os.path.join(dest, archives()[0]), (now + 60, now + 60))
    newest = subprocess.run(["bash", "-c", '. "$1/manage/backup_crypt.sh"; bc_newest "$1" platform', "_", proj], capture_output=True, text=True, env=BASE, timeout=60)
    ok("the pipeline's archive is never taken for the platform's newest", os.path.basename(newest.stdout.strip()) == "platform-20260101-044000UTC.tar.gz.age", newest.stdout + newest.stderr)
    import audit_chain  # noqa: E402
    import audit_checkpoint  # noqa: E402
    lines = [json.dumps({"event": "backup_signed", "target": t, "t": i, "detail": "x"}) for i, t in enumerate(
        ("platform-20260101-044000UTC.tar.gz.age", "platform-pipeline-20260101-044000UTC.tar.gz.age", "platform-db-20260101-044000UTC.archive.gz.age"))]
    with mock.patch.object(audit_chain, "Chain") as log:
        log.return_value.lines.return_value = lines
        fresh = [audit_checkpoint.backup_freshness(W, json.loads(ln)["target"])["is_newest"] for ln in lines]
    ok("the three archives of one run are each the newest of their kind", fresh == [True] * 3, fresh)

    print("4. The daily unit")
    with open(os.path.join(PLAT, "deploy", "looking-glass-backup.service.template"), encoding="utf-8") as fh:
        template = fh.read()

    def unit(user=ME, where=pdir, **kw):
        return SU.render_unit(template, "backup", user, proj, name="looking-glass-backup", pdir=where, **kw)
    text = unit()
    d = SU.directives(text)
    binds = [p for p in SU.paths_of(d, "BindReadOnlyPaths") if p.startswith(pdir + "/")]
    ok("bound in: shared/ and exactly the archive's files by name (the record's journal with it), read-only", sorted(binds) == sorted(
        [f"{pdir}/shared", *(os.path.join(pdir, w.removeprefix("pipeline/")) for w in WANT), f"{pdir}/.mail_state.sqlite-journal"])
        and not any(p.startswith(pdir) for p in SU.paths_of(d, "BindPaths") + SU.paths_of(d, "ReadWritePaths")), binds)
    ok("the rest of the folder is not there, env_backups/ hidden by name", f"TemporaryFileSystem={pdir}:ro" in text
       and f"{pdir}/env_backups" in SU.paths_of(d, "InaccessiblePaths") and f"{pdir}/.env" not in SU.paths_of(d, "InaccessiblePaths"))
    ok("the run is told the folder", f"LG_BACKUP_PIPELINE={pdir}" in d.get("Environment", []), d.get("Environment"))
    other = unit("root" if mine else "nobody")
    ok("another account's files: none bound, all three hidden, 'not set up'", "Environment=LG_BACKUP_PIPELINE=not-shown" in other
       and f"InaccessiblePaths=-{pdir}/.env -{pdir}/env_backups -{pdir}/secrets" in other and f"BindReadOnlyPaths=-{pdir}/.env" not in other)
    os.chmod(os.path.join(pdir, ".env"), 0o000)                 # as the update helper's sandbox shows it
    ok("compared where .env is hidden (an update from Settings): the installed lines count, never a false 'out of date'", unit(installed=text) == text)
    ok("...an older unit without them is out of date", "LG_BACKUP_PIPELINE=not-shown" in unit(installed=text.replace("LG_BACKUP_PIPELINE", "X")))
    os.chmod(os.path.join(pdir, ".env"), 0o600)
    ok("no pipeline: a comment", SU.NO_PIPELINE in unit(where="") and "LG_BACKUP_PIPELINE" not in unit(where=""))
    with open(SU.TEMPLATE, encoding="utf-8") as fh:
        web = SU.render(fh.read(), ME, proj, "127.0.0.1:5000", pdir=pdir)
    ok("the web service still sees none of them", f"InaccessiblePaths=-{pdir}/.env -{pdir}/env_backups -{pdir}/secrets" in web and "LG_BACKUP_PIPELINE" not in web)
    write(os.path.join(pdir, ".env"), ENV.replace("DATA_DIR=\n", f"DATA_DIR={W}/with space\n"))
    ok("a DATA_DIR no unit can carry: that file is left out, the unit is still written", "with space" not in unit() and f"BindReadOnlyPaths=-{pdir}/.env" in unit())
    write(os.path.join(pdir, ".env"), ENV)
    os.environ["LG_BACKUP_PIPELINE"] = pdir
    try:
        items = {i["item"]: i for i in SC.probe("backup", os.path.join(W, "none"), home=os.path.join(W, "none"), pdir=pdir)}
        ok("its self-check tries to write them, for it may read them: no sandbox here, so both are said", items["pipeline_env"]["tried"] == "write"
           and not items["pipeline_env"]["pass"] and not items["pipeline_secrets"]["pass"] and "writing" in items["pipeline_env"]["what"], items)
        ok("...and changes nothing", read(os.path.join(pdir, ".env")) == ENV.encode() and not [n for n in os.listdir(os.path.join(pdir, "secrets")) if n.startswith(".sandbox")])
        if mine:
            os.chmod(os.path.join(pdir, ".env"), 0o400)
            os.chmod(os.path.join(pdir, "secrets"), 0o500)
            os.chmod(os.path.join(pdir, "env_backups"), 0o000)
            items = {i["item"]: i["pass"] for i in SC.probe("backup", os.path.join(W, "none"), home=os.path.join(W, "none"), pdir=pdir)}
            ok("readable and not writable: it passes", all(items.values()), items)
            items = {i["item"]: i["pass"] for i in SC.probe("unusual", os.path.join(W, "none"), home=os.path.join(W, "none"), pdir=pdir)}
            ok("...for the daily backup only: another service that can read them fails", not items["pipeline_env"] and not items["pipeline_secrets"], items)
    finally:
        del os.environ["LG_BACKUP_PIPELINE"]
        os.chmod(os.path.join(pdir, ".env"), 0o600)
        for n in ("secrets", "env_backups"):
            os.chmod(os.path.join(pdir, n), 0o700)

    print("5. The way back")
    for f in os.listdir(dest):
        os.remove(os.path.join(dest, f))
    backup()
    arch = os.path.join(dest, archives()[0])
    signed = [] if os.path.isfile(arch + ".sha256.sig") else ["--allow-unsigned"]
    new = os.path.join(W, "new")
    write(os.path.join(new, "shadowserver_pipeline.py"), "# stand-in\n")

    def back(*args, archive=arch, key=keyf):
        return script("restore_pipeline.sh", *args, *signed, "--identity", key, archive, new)

    def files():
        return {os.path.relpath(os.path.join(p, f), new): read(os.path.join(p, f)) for p, _s, fs in os.walk(new) for f in fs}
    r = back()
    got = files()
    ok("into a new folder: every file, 600, secrets/ 700, exit 0", r.returncode == 0 and set(got) == {w.removeprefix("pipeline/") for w in WANT} | {"shadowserver_pipeline.py"}
       and got[".env"] == ENV.encode() and all(stat.S_IMODE(os.stat(os.path.join(new, w.removeprefix("pipeline/"))).st_mode) == 0o600 for w in WANT)
       and stat.S_IMODE(os.stat(os.path.join(new, "secrets")).st_mode) == 0o700, (r.returncode, r.stdout, r.stderr))
    ok("...again: the same already, nothing changed", back().returncode == 0 and files() == got)
    HERE_ENV = "IMAP_PASSWORD=new-word\nMONGO_USER=pipe\nMONGO_PASSWORD=this-computers-word\nMONGO_PORT=27999\n"
    write(os.path.join(new, ".env"), HERE_ENV)
    r = back()
    ok("a .env that is there is kept, named, exit 3", r.returncode == 3 and "THERE ALREADY" in r.stdout and files()[".env"] == HERE_ENV.encode(), (r.returncode, r.stdout))
    r = back("--replace")
    env = files()[".env"].decode()
    kept = os.listdir(os.path.join(new, "env_backups"))
    ok("--replace: the saved .env, the one before in env_backups/", r.returncode == 0 and f"IMAP_PASSWORD={MARK}\n" in env and len(kept) == 1
       and kept[0].startswith(".env.before-restore-") and read(os.path.join(new, "env_backups", kept[0])) == HERE_ENV.encode(), (r.returncode, r.stdout, kept))
    ok("...with this computer's database account, each key once", "MONGO_PASSWORD=this-computers-word\n" in env and "MONGO_PORT=27999\n" in env
       and "saved-word" not in env and env.count("MONGO_USER=") == 1, env)
    ok("no value is printed", MARK not in r.stdout + r.stderr and "this-computers-word" not in r.stdout + r.stderr)
    got = files()
    write(os.path.join(new, ".mail_state.sqlite"), "another")
    write(os.path.join(new, ".mail_state.sqlite-journal"), "half")
    r = back("--replace")
    ok("a run stopped half-way through the mail record: it is left as it is, exit 3", r.returncode == 3 and "did not finish" in r.stdout
       and files()[".mail_state.sqlite"] == b"another", (r.returncode, r.stdout))
    os.remove(os.path.join(new, ".mail_state.sqlite-journal"))
    write(os.path.join(new, ".env"), HERE_ENV)
    was = files()
    write(os.path.join(new, "shared", ".pipeline.lock"), "")
    with open(os.path.join(new, "shared", ".pipeline.lock"), encoding="utf-8") as held_:
        fcntl.flock(held_, fcntl.LOCK_EX)
        r = back("--replace")
        ok("while a run is on: refused, nothing changed", r.returncode == 2 and "a pipeline run is on" in r.stderr and files()[".env"] == was[".env"], (r.returncode, r.stderr))
    wrong = os.path.join(W, "wrong.txt")
    write(wrong, "no key\n")
    r = back("--replace", key=wrong)
    ok("the wrong key: nothing changed", r.returncode not in (0, 3) and files()[".env"] == was[".env"], (r.returncode, r.stderr))
    bad = os.path.join(dest, "platform-pipeline-20260102-044000UTC.tar.gz.age")
    shutil.copy(arch, bad)
    for ext in (".sha256", ".sha256.sig"):
        if os.path.isfile(arch + ext):
            shutil.copy(arch + ext, bad + ext)
    with open(bad, "ab") as fh:
        fh.write(b"x")
    r = back("--replace", archive=bad)
    ok("an archive that is not the signed one: refused before it is opened", r.returncode == 2 and "signature or checksum" in r.stderr and files()[".env"] == was[".env"], (r.returncode, r.stderr))
    # the same archive as a GnuPG copy: a stand-in gpg that opens nothing but may refuse
    copy = os.path.join(dest, "platform-pipeline-20260103-044000UTC.tar.gz.gpg")
    with open(copy, "wb") as fh:
        fh.write(subprocess.run([os.path.join(bin_, "age"), "-d", "-i", keyf, arch], capture_output=True, timeout=60).stdout)
    write(copy + ".sha256", f"{hashlib.sha256(read(copy)).hexdigest()}  {os.path.basename(copy)}\n")
    write(os.path.join(bin_, "gpgconf"), "#!/bin/sh\nexit 0\n", 0o755)
    for label, refuse, at in (("refused once: put back at the second try, and counted", "1", "opened at try 2 of "), ("refused each time: nothing changed, gpg's own words", "99", "NOT OPENED: gpg on this computer refused, at try ")):
        write(os.path.join(new, ".env"), HERE_ENV)
        seen = os.path.join(W, f"seen-{refuse}")
        write(os.path.join(bin_, "gpg"), f"#!/bin/bash\ncase \" $* \" in *\" --decrypt \"*) echo x >> \"{seen}\"\n"
              f"  if [[ \"$(wc -l < \"{seen}\")\" -le {refuse} ]]; then echo 'gpg: public key decryption failed: Bad secret key' >&2; exit 2; fi; cat \"${{@: -1}}\" ;; esac\n", 0o755)
        r = script("restore_pipeline.sh", "--replace", "--allow-unsigned", "--identity", keyf, copy, new)
        ok(label, at in r.stderr and ((r.returncode == 0 and MARK.encode() in files()[".env"]) if refuse == "1" else
                                      (r.returncode not in (0, 3) and files()[".env"] == HERE_ENV.encode() and "Bad secret key" in r.stderr and "nothing came out of the archive: the reason is above" in r.stderr
                                       and "wrong key" not in r.stderr)), (r.returncode, r.stdout, r.stderr))
    for label, names in (("a name outside", [".env", "../x"]), ("a full path", [".env", "/etc/x"]), ("a folder more", [".env", "secrets/a/b"]), ("no .env", ["secrets/a"])):
        blob = io.BytesIO()
        with tarfile.open(fileobj=blob, mode="w:gz") as tar:
            for n in names:
                tar.addfile(tarfile.TarInfo("pipeline/" + n), io.BytesIO())
        try:
            BP.unpack(blob.getvalue())
            refused = False
        except BP.Refused:
            refused = True
        ok(f"an archive with {label}: refused whole", refused)
finally:
    shutil.rmtree(W, ignore_errors=True)
print(f"\n{checks - len(fails)} of {checks} pipeline backup checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
