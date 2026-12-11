# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The one-run MongoDB account for the throwaway-database tests, made and dropped AS ROOT on a real installation
(PLANTED-ACCT, the lead and the Architect 2026-12-10: "a SHIPPED runner on real installations uses the SYSTEM Python
with a root-owned driver for create/drop").

Run only by tests/run_admin_db_tests.sh, which copies this file into a root-owned folder (root 700, the file root 700)
and starts that copy with the system Python, isolated: `sudo /usr/bin/python3 -I -B <copy> create|drop|verify ...`.
So root runs nothing the service account can change while it runs: this file only (the standard library, no import from
the installation, no package from its .venv), and MongoDB's own shell (mongosh, root-owned, installed with MongoDB). It
refuses to run when it is not that: not isolated (-I), its own file not owned by the account running it or writable by
others.

The administrator account is read from /etc/looking-glass/mongo-admin.env (root 600: store_mongo_admin.sh) and handed to
mongosh only inside a script file in the root-owned folder (mode 600), never on a command line. The account made:
user lg_tw_<R>, role lg_tw_<R>_role with exactly PRIVILEGES on the run's databases lg_tw_<R>_1..n (MongoDB has no
database-name wildcards) and nothing else; the tests' file (--out, 600) holds MONGO_USER, MONGO_PASSWORD,
MONGO_AUTH_SOURCE=admin, LG_THROWAWAY_DBS, LG_THROWAWAY_RUN. tests/_throwaway_account.py (the tests' own self-started
servers) uses the same names and privileges from here (one definition).

  create --out FILE [--n 8]   prints the run id (RUN=<R>) and the names, never a password
  drop   --run R [--n 8]      the run's databases, its user and role dropped, then verify
  verify --run R [--n 8]      "left behind: 0", or each thing left named (exit 1)
"""
import sys
sys.dont_write_bytecode = True
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import secrets  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
from urllib.parse import quote  # noqa: E402

ADMIN_FILE = "/etc/looking-glass/mongo-admin.env"
ACTIONS = ["find", "insert", "update", "remove", "createCollection", "createIndex", "dropIndex", "dropCollection",
           "dropDatabase", "listCollections", "listIndexes", "collStats", "dbStats", "killCursors"]
RUN_RX = re.compile(r"^[0-9a-f]{8}$")
N_DEFAULT = 8
STANDARD_PORT = 27017                    # MongoDB's standard port: never (tests/db_target.py LIVE_PORTS)


def names_of(run, n=N_DEFAULT):
    return [f"lg_tw_{run}_{i}" for i in range(1, n + 1)]


def privileges(run, n=N_DEFAULT):
    """The role's privileges: exactly the run's databases, exactly ACTIONS (no cluster, no other database)."""
    return [{"resource": {"db": d, "collection": ""}, "actions": list(ACTIONS)} for d in names_of(run, n)]


def read_env(path):
    """KEY=value lines (an "export " in front and quotes allowed), as store_mongo_admin.sh writes them."""
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        sys.exit(f"STOP: {path} is not a regular file")
    if st.st_mode & 0o077 or st.st_uid != os.geteuid():
        sys.exit(f"STOP: {path} must be the running account's own, mode 600")
    e = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh.read().split("\n"):
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().removeprefix("export ").strip()
            v = v.strip()
            e[k] = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v
    if not (e.get("MONGO_USER") and e.get("MONGO_PASSWORD")):
        sys.exit(f"STOP: {path} names no MONGO_USER and MONGO_PASSWORD")
    return e


def self_check():
    """Root runs only an isolated, root-owned copy of this file (the runner's)."""
    if not sys.flags.isolated:
        sys.exit("STOP: run isolated (python3 -I)")
    st = os.stat(os.path.abspath(__file__))
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        sys.exit("STOP: this file must be owned by the account running it and writable by no one else")


def uri(e):
    port = int(e.get("MONGO_PORT") or 0)
    if not port or port == STANDARD_PORT:
        sys.exit(f"STOP: MONGO_PORT {port or '(none)'}: MongoDB's standard port (or none) is never used for test accounts")
    host = e.get("MONGO_HOST") or "127.0.0.1"
    q = {"authSource": e.get("MONGO_AUTH_SOURCE") or "admin", "serverSelectionTimeoutMS": "8000"}
    if e.get("MONGO_TLS") == "1":
        q["tls"] = "true"
        for k, name in (("MONGO_TLS_CA_FILE", "tlsCAFile"), ("MONGO_TLS_CERT_KEY_FILE", "tlsCertificateKeyFile")):
            if e.get(k):
                q[name] = e[k]
    return (f"mongodb://{quote(e['MONGO_USER'], safe='')}:{quote(e['MONGO_PASSWORD'], safe='')}@{host}:{port}/admin?"
            + "&".join(f"{k}={quote(str(v), safe='')}" for k, v in q.items()))


def mongosh(e, body, work):
    """body (JavaScript) with the administrator's connection as `c`, from a 600 script file in work (never on a
    command line); the last line of its output, parsed as JSON."""
    exe = shutil.which("mongosh", path="/usr/bin:/bin:/usr/local/bin")
    if not exe:
        sys.exit("STOP: mongosh is not installed (it comes with MongoDB); the one-run account cannot be made here")
    js = os.path.join(work, "run.js")
    fd = os.open(js, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(f"const c = connect({json.dumps(uri(e))});\nconst adm = c.getSiblingDB('admin');\n{body}\n")
    try:
        r = subprocess.run([exe, "--quiet", "--nodb", "--norc", js], capture_output=True, text=True, timeout=120,
                           env={"HOME": work, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    finally:
        os.unlink(js)
    lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
    if r.returncode != 0 or not lines:
        err = (r.stderr or r.stdout).replace(e["MONGO_PASSWORD"], "<password>")[-300:]
        raise RuntimeError(f"mongosh exit {r.returncode}: {err}")
    return json.loads(lines[-1])


def js_drop(run, n):
    return (f"const names = {json.dumps(names_of(run, n))};\n"
            "for (const d of names) { try { c.getSiblingDB(d).dropDatabase(); } catch (x) {} }\n"
            f"try {{ adm.dropUser({json.dumps('lg_tw_' + run)}); }} catch (x) {{}}\n"
            f"try {{ adm.dropRole({json.dumps('lg_tw_' + run + '_role')}); }} catch (x) {{}}\n")


def js_verify(run, n):
    return (f"const want = {json.dumps(names_of(run, n))};\n"
            "const have = c.getMongo().getDBNames();\n"
            f"print(JSON.stringify({{user: !!adm.getUser({json.dumps('lg_tw_' + run)}), "
            f"role: !!adm.getRole({json.dumps('lg_tw_' + run + '_role')}), "
            "dbs: want.filter(d => have.includes(d))}));\n")


def report(got, run):
    left = (["user lg_tw_" + run] if got.get("user") else []) + (["role lg_tw_" + run + "_role"] if got.get("role") else []) \
        + [f"database {d}" for d in got.get("dbs") or []]
    print(f"left behind: {len(left)}" + (f" ({', '.join(left)})" if left else ""))
    return 1 if left else 0


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("what", choices=("create", "drop", "verify"))
    ap.add_argument("--admin-file", default=ADMIN_FILE)
    ap.add_argument("--out")
    ap.add_argument("--run")
    ap.add_argument("--n", type=int, default=N_DEFAULT)
    a = ap.parse_args(argv)
    self_check()
    if not 1 <= a.n <= 16:
        sys.exit("STOP: --n 1..16")
    e = read_env(a.admin_file)
    work = tempfile.mkdtemp(prefix="lg-tw-root-")
    try:
        if a.what == "create":
            if not a.out:
                sys.exit("STOP: create needs --out")
            run = secrets.token_hex(4)
            user, role, pw = f"lg_tw_{run}", f"lg_tw_{run}_role", secrets.token_urlsafe(32)
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                mongosh(e, f"adm.createRole({{role: {json.dumps(role)}, privileges: {json.dumps(privileges(run, a.n))}, roles: []}});\n"
                           f"adm.createUser({{user: {json.dumps(user)}, pwd: {json.dumps(pw)}, roles: [{{role: {json.dumps(role)}, db: 'admin'}}]}});\n"
                           "print(JSON.stringify({ok: 1}));", work)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(f"# one-run MongoDB account {user} (deploy/throwaway_account_root.py), dropped at the end of the run\n"
                             f"MONGO_HOST={e.get('MONGO_HOST') or '127.0.0.1'}\nMONGO_PORT={e.get('MONGO_PORT')}\n"
                             f"MONGO_USER={user}\nMONGO_PASSWORD={pw}\nMONGO_AUTH_SOURCE=admin\n"
                             f"LG_THROWAWAY_DBS={','.join(names_of(run, a.n))}\nLG_THROWAWAY_RUN={run}\n")
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                try:
                    mongosh(e, js_drop(run, a.n) + "print(JSON.stringify({ok: 1}));", work)
                except Exception:  # noqa: BLE001
                    pass
                raise
            print(f"created run {run}: user {user}, role {role}, databases {', '.join(names_of(run, a.n))}")
            print(f"RUN={run}")
            return 0
        if not (a.run and RUN_RX.match(a.run)):
            sys.exit("STOP: --run <8 hex> (the run id create printed)")
        if a.what == "drop":
            mongosh(e, js_drop(a.run, a.n) + "print(JSON.stringify({ok: 1}));", work)
            print(f"dropped the databases {', '.join(names_of(a.run, a.n))}, user lg_tw_{a.run}, role lg_tw_{a.run}_role")
        return report(mongosh(e, js_verify(a.run, a.n), work), a.run)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
