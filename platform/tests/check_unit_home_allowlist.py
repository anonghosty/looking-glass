#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The units see nothing of the user's home but what each one needs, by name (an allow-list):
1. the web service, the connectors and the unusual-activity workers: ProtectHome=tmpfs (an empty read-only folder in
   place of the home folders), the platform's folder bound back read-only and data/ writable, the pipeline's folder an
   empty read-only folder with only shared/ bound back (TemporaryFileSystem=, BindReadOnlyPaths=), and only the named
   extras (the certificate files .env names, those files only). No other path of the home
   in any Bind*/ReadOnly/ReadWrite line; no ProtectHome=read-only left
2. the update helper: the Looking Glass folder bound back writable, nothing else of the home; git with a home of its own
   (StateDirectory, HOME=%S/<name>), GIT_CONFIG_GLOBAL=/dev/null, GIT_CONFIG_NOSYSTEM=1, no prompt
3. with the update unit's own environment, git reads neither a ~/.gitconfig nor ~/.git-credentials: a planted
   gitconfig names a credential helper that would leave a marker file, and a local server asks for a login; the marker
   never appears (with the planted home as HOME, the same command does leave it: the probe works), and update_run says
   the one plain sentence (NEEDS_LOGIN), which the administrators' bell shows
4. every rendered unit passes systemd-analyze verify
Throwaway folders only, no sudo, no systemd unit started. Run: .venv/bin/python tests/check_unit_home_allowlist.py"""
import http.server
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(PLAT, "deploy"))
sys.path[:0] = [PLAT, HERE]
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
import service_unit as SU  # noqa: E402

NO_SKIP = os.environ.get("LG_NO_SKIP") == "1"
checks, fails = 0, []
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info != "" and not cond else ""), flush=True)


NO_PROMPT = {"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true", "SSH_ASKPASS": "true"}


class Result:
    def __init__(self, rc, out, err):
        self.returncode, self.stdout, self.stderr = rc, out, err


def run_g(argv, env, timeout=60):
    """A command in its own process group, no terminal and no input (stdin /dev/null, setsid: git cannot prompt), ended
    whole (killpg) at the timeout: a FAIL, never a hang. Returns a Result (returncode 124 on the timeout)."""
    import signal
    p = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                         start_new_session=True)
    try:
        out, err = p.communicate(timeout=timeout)
        return Result(p.returncode, out, err)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            out, err = p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            out, err = "", ""
        return Result(124, out, (err or "") + f"\n(stopped after {timeout} s)")


def last(d, key):
    return (d.get(key) or [""])[-1]


me = pwd.getpwuid(os.getuid())
home = me.pw_dir.rstrip("/")
W = tempfile.mkdtemp(prefix="lg-unit-home-")
try:
    top = os.path.join(W, "lg")
    plat, db = os.path.join(top, "platform"), os.path.join(top, "database")
    os.makedirs(os.path.join(plat, "deploy"))
    os.makedirs(os.path.join(plat, "data"))
    os.makedirs(os.path.join(db, "shared"))
    open(os.path.join(db, "shadowserver_pipeline.py"), "w").write("# stand-in\n")
    for f in os.listdir(os.path.join(PLAT, "deploy")):
        if f.endswith(".template") or f in ("service_unit.py", "trusted_place.py", "update_run.py", "verify_install.py", "stale_files.py"):
            shutil.copy(os.path.join(PLAT, "deploy", f), os.path.join(plat, "deploy", f))
    os.makedirs(os.path.join(plat, ".venv", "bin"))
    for exe in ("python", "gunicorn"):
        p = os.path.join(plat, ".venv", "bin", exe)
        open(p, "w").write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)
    ca = os.path.join(home, "made-up-ca", "ca.pem")
    ckey = os.path.join(W, "client", "client.pem")                     # the client certificate and key, 600, ours
    os.makedirs(os.path.dirname(ckey))
    open(ckey, "w").write("made-up certificate and key\n")
    os.chmod(ckey, 0o600)
    open(os.path.join(plat, ".env"), "w").write(f"ACCESS_MODE=local\nMONGO_TLS_CA_FILE={ca}\nMONGO_TLS_CERT_KEY_FILE={ckey}\n")
    tpl = {k: open(os.path.join(PLAT, "deploy", f"{v}.service.template"), encoding="utf-8").read()
           for k, v in SU.HELPER_TEMPLATES.items()} if hasattr(SU, "HELPER_TEMPLATES") else {}
    units = {"web": SU.render(open(SU.TEMPLATE, encoding="utf-8").read(), me.pw_name, plat, "127.0.0.1:5000")}
    if hasattr(SU, "render_unit"):
        for k in ("connectors", "unusual"):
            units[k] = SU.render_unit(tpl[k], k, me.pw_name, plat, name=f"looking-glass-{k}")
        units["update"] = SU.render_unit(tpl["update"], "update", me.pw_name, plat, root=top, name="looking-glass-update")
    else:
        ok("deploy/service_unit.py renders the helpers' units (render_unit)", False)
    rp = os.path.realpath
    pdir = rp(db)

    print("1. The web service and the two workers: the home by allow-list")
    for k in ("web", "connectors", "unusual"):
        u = units.get(k, "")
        d = SU.directives(u)
        ok(f"{k}: ProtectHome=tmpfs (nothing of the home folders but what is bound back)", last(d, "ProtectHome") == "tmpfs"
           and "read-only" not in d.get("ProtectHome", []), d.get("ProtectHome"))
        ok(f"{k}: the platform's folder bound back read-only, data/ writable",
           plat in SU.paths_of(d, "BindReadOnlyPaths") and f"{plat}/data" in SU.paths_of(d, "BindPaths"), d.get("BindPaths"))
        ok(f"{k}: the pipeline's folder an empty read-only folder, only shared/ bound back",
           f"{pdir}:ro" in d.get("TemporaryFileSystem", []) and f"{pdir}/shared" in SU.paths_of(d, "BindReadOnlyPaths")
           and pdir not in SU.paths_of(d, "BindReadOnlyPaths") + SU.paths_of(d, "BindPaths"), (d.get("TemporaryFileSystem"), d.get("BindReadOnlyPaths")))
        allowed = {plat, f"{plat}/data", f"{pdir}/shared", ca, ckey}
        if k == "web":
            # n15 (2026-12-08): the web service alone sees live_edits/ADDED beside the platform's folder, that one file,
            # read-only (service_unit.added_list_line: Settings -> Code check shows a listed file as kept); nothing
            # wider of live_edits/, and never writable
            added = os.path.join(os.path.dirname(plat), "live_edits", "ADDED")
            ok("web: live_edits/ADDED bound read-only by its exact name, and only that file of live_edits/",
               f"BindReadOnlyPaths=-{added}" in u.splitlines()
               and not [p for key in ("BindPaths", "ReadWritePaths", "BindReadOnlyPaths", "ReadOnlyPaths", "ExecPaths")
                        for p in SU.paths_of(d, key) if "live_edits" in p and p.split(":")[0] != added]
               and added not in SU.paths_of(d, "BindPaths") + SU.paths_of(d, "ReadWritePaths"),
               [ln for ln in u.splitlines() if "live_edits" in ln and not ln.startswith("#")])
            allowed.add(added)
        seen = set()
        for key in ("BindPaths", "BindReadOnlyPaths", "ReadWritePaths", "ReadOnlyPaths", "ExecPaths"):
            seen |= {p.split(":")[0] for p in SU.paths_of(d, key)}
        extra = sorted(p for p in seen if p not in allowed and (p.startswith(home + "/") or p == home or p.startswith(top)))
        ok(f"{k}: no other path of the home or the installation is made visible", not extra, extra)
        ok(f"{k}: the certificate file .env names is bound read-only, by name", ca in SU.paths_of(d, "BindReadOnlyPaths"))
        ok(f"{k}: no placeholder left", not re.search(r"@[A-Z_]+@", u), re.findall(r"@[A-Z_]+@", u))

    for k in ("web", "connectors", "unusual", "update"):
        ok(f"{k}: the client certificate and key bound read-only by its exact name (it connects to MongoDB)",
           ckey in SU.paths_of(SU.directives(units.get(k, "")), "BindReadOnlyPaths")
           and os.path.dirname(ckey) not in SU.paths_of(SU.directives(units.get(k, "")), "BindReadOnlyPaths"))

    print("1b. The certificate files: refused when they are not what their setting says")
    PEMK = "-----BEGIN " + "PRIVATE KEY-----\nmadeup\n-----END " + "PRIVATE KEY-----\n"     # made up, built here
    tmpl = open(SU.TEMPLATE, encoding="utf-8").read()

    def render_with(env_text, user=me.pw_name):
        open(os.path.join(plat, ".env"), "w").write("ACCESS_MODE=local\n" + env_text)
        try:
            return SU.render(tmpl, user, plat, "127.0.0.1:5000")
        except ValueError as e:
            return f"REFUSED {e}"
    cafile = os.path.join(W, "ca", "ca.pem")
    os.makedirs(os.path.dirname(cafile))
    open(cafile, "w").write("-----BEGIN CERTIFICATE-----\nmadeup\n-----END CERTIFICATE-----\n")
    u = render_with(f"MONGO_TLS_CA_FILE={cafile}\n")
    ok("a CA file with certificates only: bound, that file alone", not u.startswith("REFUSED") and f"BindReadOnlyPaths=-{cafile}" in u
       and f"BindReadOnlyPaths=-{os.path.dirname(cafile)}\n" not in u, u[:200])
    open(cafile, "a").write(PEMK)
    u = render_with(f"MONGO_TLS_CA_FILE={cafile}\n")
    copy = SU.ca_copy_path(plat)                  # the installation's own copy (one per installation)
    ok("MONGO_TLS_CA_FILE holding a private key: the certificates-only copy (root's, outside every writable folder) "
       "is bound over that path; the file itself is never bound",
       not u.startswith("REFUSED") and f"BindReadOnlyPaths={copy}:{cafile}" in u and f"BindReadOnlyPaths=-{cafile}" not in u
       and not any(p.split(":")[0] == cafile for p in SU.paths_of(SU.directives(u), "BindReadOnlyPaths") + SU.paths_of(SU.directives(u), "BindPaths")),
       u[:200])
    ok("…the copy's folder is not one a unit may write", not any(p.lstrip("-+").startswith(SU.CA_COPY_DIR)
       for p in SU.paths_of(SU.directives(u), "ReadWritePaths") + SU.paths_of(SU.directives(u), "BindPaths")))
    u = render_with(f"CONNECTOR_CA_FILE={cafile}\n")
    ok("the connectors' CA file holding a private key: still refused, nothing written", u.startswith("REFUSED") and "private key" in u, u[:200])
    u = render_with(f"MONGO_TLS_CA_FILE={os.path.dirname(cafile)}\n")
    ok("a CA setting that names a folder: refused (never a folder bound)", u.startswith("REFUSED") and "folder" in u, u[:200])
    os.chmod(ckey, 0o640)
    u = render_with(f"MONGO_TLS_CERT_KEY_FILE={ckey}\n")
    ok("the client certificate and key readable by its group: refused (it must be 600)", u.startswith("REFUSED") and "600" in u, u[:200])
    os.chmod(ckey, 0o604)
    ok("…readable by others: refused", render_with(f"MONGO_TLS_CERT_KEY_FILE={ckey}\n").startswith("REFUSED"))
    os.chmod(ckey, 0o600)
    u = render_with(f"MONGO_TLS_CERT_KEY_FILE={ckey}\n", user="root" if me.pw_uid != 0 else "nobody")
    ok("…owned by another user than the service's: refused", u.startswith("REFUSED") and "belongs to another user" in u, u[:200])
    ok("…600 and the service user's: bound by its exact name", f"BindReadOnlyPaths=-{ckey}" in render_with(f"MONGO_TLS_CERT_KEY_FILE={ckey}\n"))
    open(os.path.join(plat, ".env"), "w").write(f"ACCESS_MODE=local\nCONNECTOR_CA_FILE={cafile}\n")
    r = run_g([sys.executable, os.path.join(plat, "deploy", "service_unit.py"), "render", "--user", me.pw_name, "--project", plat,
               "--bind", "127.0.0.1:5000", "--out", os.path.join(W, "refused.service")], dict(os.environ), timeout=60)
    ok("service_unit.py render refuses it on the command line: exit 1, said, no file written",
       r.returncode == 1 and "Not written" in r.stdout and not os.path.exists(os.path.join(W, "refused.service")), (r.returncode, r.stdout[-300:], r.stderr[-300:]))
    open(os.path.join(plat, ".env"), "w").write(f"ACCESS_MODE=local\nMONGO_TLS_CA_FILE={ca}\nMONGO_TLS_CERT_KEY_FILE={ckey}\n")

    print("2. The update helper: the Looking Glass folder and a home of its own")
    du = SU.directives(units.get("update", ""))
    env = {}
    for v in du.get("Environment", []):
        for item in v.split():
            k_, _, val = item.partition("=")
            env[k_] = val
    ok("update: ProtectHome=tmpfs", last(du, "ProtectHome") == "tmpfs", du.get("ProtectHome"))
    ok("update: the Looking Glass folder bound back writable, nothing else of the home",
       SU.paths_of(du, "BindPaths") == [top] and not [p for p in SU.paths_of(du, "BindReadOnlyPaths") if p not in (ca, ckey)], du)
    ok("update: the local copy of the library files is in its own state folder (LG_LIBRARIES_DIR)",
       env.get("LG_LIBRARIES_DIR") == "%S/looking-glass-update/libraries", env)
    ok("update: git's home is its own state folder, never the user's", env.get("HOME") == "%S/looking-glass-update"
       and last(du, "StateDirectory") == "looking-glass-update", env)
    ok("update: no global or system git configuration, no prompt", env.get("GIT_CONFIG_GLOBAL") == "/dev/null"
       and env.get("GIT_CONFIG_NOSYSTEM") == "1" and env.get("GIT_TERMINAL_PROMPT") == "0", env)

    print("3. git with the update unit's environment reads no login from the home")
    git = shutil.which("git")
    if not git:
        if NO_SKIP:
            ok("git is installed here", False)
        NOT_HERE.append("3, git with the update unit's environment (git is not installed here)")
    else:
        fake_home = os.path.join(W, "planted-home")
        os.makedirs(fake_home)
        marker = os.path.join(W, "helper-ran")
        helper = os.path.join(W, "helper.sh")
        open(helper, "w").write(f"#!/bin/sh\necho ran >> {marker}\necho username=made-up\necho password=made-up-pass\n")
        os.chmod(helper, 0o755)
        open(os.path.join(fake_home, ".gitconfig"), "w").write(f"[credential]\n\thelper = {helper}\n")
        open(os.path.join(fake_home, ".git-credentials"), "w").write("http://made-up:made-up-pass@127.0.0.1\n")

        class Ask(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="made-up"')
                self.end_headers()

            def log_message(self, *a):
                pass
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ask)     # this computer only: no network
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{srv.server_address[1]}/made-up.git"
        base = {k_: v for k_, v in os.environ.items() if not k_.startswith("GIT_")}
        r = run_g([git, "ls-remote", url], dict(base, HOME=fake_home, **NO_PROMPT), timeout=30)
        ok("the probe works: with the planted home as HOME, git runs its credential helper", os.path.exists(marker),
           r.stderr[-300:])
        if os.path.exists(marker):
            os.remove(marker)
        state = os.path.join(W, "state", "looking-glass-update")
        os.makedirs(state)
        unit_env = dict(base, **{k_: v.replace("%S", os.path.join(W, "state")) for k_, v in env.items()})
        unit_env["HOME"] = unit_env.get("HOME") or fake_home
        # (an older unit sets none of the prompt variables: the test adds them, so an older one fails here, never waits)
        unit_env = dict(NO_PROMPT, **unit_env)
        r = run_g([git, "ls-remote", url], unit_env, timeout=30)
        ok("with the update unit's environment the planted ~/.gitconfig and ~/.git-credentials are not read (no marker)",
           env.get("HOME", "").startswith("%S/") and not os.path.exists(marker) and r.returncode != 0
           and unit_env.get("HOME") != fake_home, (env.get("HOME"), r.returncode, r.stderr[-300:]))
        try:
            import update_run as UR
        except Exception as e:  # noqa: BLE001
            UR = None
            ok("deploy/update_run.py loads", False, repr(e))
        if UR is not None:
            ok("update_run knows a login request when git says one", hasattr(UR, "needs_login") and UR.needs_login(r.stderr),
               r.stderr[-200:])

            # update_run.remote_tags in a child process of its own (killed whole at its time limit), with the unit's
            # environment, against the local server that asks for a login
            code = ("import json, sys; sys.path.insert(0, sys.argv[1]); import update_run as UR; UR.VI.REPO = sys.argv[2]\n"
                    "class R: status = {}\n"
                    "try:\n    UR.remote_tags(R); said = \"\"\n"
                    "except RuntimeError as e:\n    said = str(e)\n"
                    "print(json.dumps({\"said\": said, \"needs_login\": R.status.get(\"needs_login\"), "
                    "\"want\": getattr(UR, \"NEEDS_LOGIN\", None)}))\n")
            rr = run_g([sys.executable, "-c", code, os.path.join(PLAT, "deploy"), url], unit_env, timeout=60)
            try:
                got = json.loads(rr.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                got = {}
            said = got.get("said", "")
            ok("the update stops with the one plain sentence: the public repository, this folder's remote needs a login",
               got.get("want") and said == got.get("want") and got.get("needs_login") is True, (rr.returncode, rr.stdout[-300:], rr.stderr[-300:]))
            ok("…and never reads the planted home meanwhile (no marker)", not os.path.exists(marker))
            try:
                import system_alerts
                os.makedirs(os.path.join(plat, "data", "update"), exist_ok=True)
                json.dump({"state": "failed", "needs_login": True, "result": said, "ended": 1}, open(os.path.join(plat, "data", "update", "status.json"), "w"))
                al = [a for a in system_alerts.Alerts(plat, env={}).current() if a["key"].startswith("update-needs-login")]
                ok("the administrators' bell says it (update-needs-login)", len(al) == 1 and "login" in al[0]["title"]
                   and al[0].get("perms") == ("settings",), al)
            except Exception as e:  # noqa: BLE001
                ok("the administrators' bell says it (update-needs-login)", False, repr(e))
        srv.shutdown()

    print("4. systemd-analyze verify on every rendered unit")
    sa = shutil.which("systemd-analyze")
    if not sa:
        if NO_SKIP:
            ok("systemd-analyze is installed here", False)
        NOT_HERE.append("4, systemd-analyze verify (systemd-analyze is not installed here)")
    else:
        for k, u in units.items():
            path = os.path.join(W, f"lg-check-{k}.service")
            open(path, "w").write(u)
            r = run_g([sa, "verify", path], dict(os.environ), timeout=60)
            bad = [ln for ln in (r.stdout + r.stderr).splitlines() if ln.strip() and path in ln and
                   re.search(r"(?i)unknown|invalid|failed to parse|not valid|ignoring", ln)]
            ok(f"{k}: systemd-analyze verify finds nothing wrong in it", not bad, bad)
finally:
    shutil.rmtree(W, ignore_errors=True)

print(f"\n{checks - len(fails)} of {checks} home allow-list checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
    sys.exit(77)
sys.exit(1 if fails else 0)
