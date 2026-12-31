# Troubleshooting

Every known problem and its fix, by area; the one page for it. Commands run in the platform folder as the
installation's user unless said otherwise.

## Install and update

### Quick answers

| What you see | Cause and fix |
|---|---|
| `install.sh`: Python too old | An [Ubuntu LTS release](INSTALLATION.md#what-you-need), or a newer `python3` |
| Update: "the installed files are not exactly any of the newest signed releases" | Put back the file it names, or install the new release file by hand, then `deploy/update.sh --units-only` |
| Update: "…/.lg-adopt.git is there and was not made by an update" | A run stopped midway: remove `.lg-adopt.git` beside `platform/`, then update again |
| Update from a release file: "not a git checkout" | Install the current release file by hand once, then `deploy/update.sh --units-only`; later updates work from Settings |
| Settings → Update asks to confirm it is you, again and again | v2026.12.11 and earlier: update once with `deploy/update.sh` (git) or the new release file |
| Update: "NOT BACKED UP: no public key" | No backup key yet: [Making the backup key](OPERATIONS.md#making-the-backup-key-step-by-step), "Existing installation", then update |
| `create_pipeline_db_user.py`: No such file or directory | It is in the `database` folder, not `platform` ([The pipeline's own database account](INSTALLATION.md#the-pipelines-own-database-account)) |
| The service does not start | `journalctl -u looking-glass -n 50`; usually `.env` (MongoDB address or account) or a path in the service file. `Looking Glass not started:`: see [Skipped due to exec condition](#skipped-due-to-exec-condition) |
| After an update: every page opened on the server answers 400, the mail server is refused, or registration, masking or the sender check changed | Values that count differently: [Before updating](INSTALLATION.md#before-updating) |
| After an update went back: `[SECRETS] shared/lib/switches.py` in the pipeline's log | Placed by the newer release, no secret: `rm ../database/shared/lib/switches.py`. Then **Going back to an older release** below |
| `service_unit.py`: "Not started, nothing was changed", or an update: "could NOT be put back" | Files of two releases: run what the update's result names (without git: unpack the release file again) |
| Pages load but show no data | No reports for the replay day yet: `shadowserver status`, `tools/diagnose_reports.py` |
| A line that ends in `(Looking Glass was stopping)` | A stop or restart cut that work short |

### A library file does not match

The install or update stops with "Nothing was changed" and names the library:
[When a library file does not match](INSTALLATION.md#when-a-library-file-does-not-match), then
[Reporting suspected library files](INSTALLATION.md#reporting-suspected-library-files).

### "The download failed for" a library, or "Your connection is slow"

"Your connection is slow (22 KB/s) ... Nothing is stuck." needs nothing from you. "retrying (1 of 3)" ending in
"The download failed for: ... Nothing was changed." means the connection stopped: wait for a steadier one (or until
`pgrep -af 'bin/unattended-upgrade( |$)'` shows nothing) and run `./install.sh` again; what was set up is kept
([On a slow connection](INSTALLATION.md#on-a-slow-connection)).

### The uninstaller's windows look broken, or the keys do nothing

The terminal does not handle `whiptail`. Esc or **Cancel** changes nothing. Use a normal terminal, or
`TERM=dumb ./uninstall.sh` ([Uninstalling](INSTALLATION.md#uninstalling)).

### No pattern day yet

"No pattern day yet: the detection has not run on this installation." (and "No asks yet"): the hourly timer of
`hostpat_worker.py` is missing or has not run. It needs sudo, so an update from Settings, an unfinished install or
`LG_SKIP_UNITS` in `.env` leaves it out. Once:

```bash
deploy/update.sh --units-only          # adds the missing timer (one sudo), starts it, then health
deploy/hostpat_timer.sh status         # installed, and its last run
deploy/hostpat_timer.sh run            # optional: the first run now, through its service (asks for sudo)
```

If `hostpat` is in `LG_SKIP_UNITS`, take it out first, or run `sudo deploy/hostpat_timer.sh install`. "The asks
list and the day file differ" clears after the next run; "The list
changed since the page drew it": reload and choose again.

### A worker's files belong to root

A worker's page (Organisational patterns, Unusual activity, Connectors) stays empty and `ls -l data/hostpat` (or
`data/unusual`) shows `root`: the worker ran as root. Once:

```bash
sudo chown -R "$(stat -c %U .)": data/hostpat   # or data/unusual
deploy/hostpat_timer.sh run                     # through its service, as the installation's user
```

### A timer is not running

`deploy/service_unit.py health` says `ERROR <service>-hostpat.timer: not active` (or `not enabled`, `no next run`), or
a timer script's `install` ended with `WARNING: ... is not running`, exit 6. (`next run after the run going now` is
fine.)

```bash
sudo systemctl enable --now looking-glass-hostpat.timer   # your service's name in place of looking-glass
deploy/service_unit.py health                             # ok, with its next run
```

### A worker is not installed

The bell says "The organisational patterns worker is not installed" (or the unusual-activity worker, or the update
helper): its unit files are not on this server, and `deploy/service_unit.py install --all` never adds one. Once:

```bash
sudo deploy/hostpat_timer.sh install    # the organisational patterns worker
sudo deploy/unusual_timer.sh install    # the unusual-activity worker
sudo deploy/update_helper.sh install    # the update helper (Settings → Update)
deploy/hostpat_timer.sh status          # installed, and when it runs next (the same for the others)
```

The bell also says when a worker has not run by its time after a restart (patterns: an hour, plus up to 5, plus 10
minutes); check `systemctl list-timers`.

### Skipped due to exec condition

`systemctl status looking-glass` (or a worker, or the update helper) shows `inactive (dead)`, and
`journalctl -u looking-glass -n 20` holds:

```
looking-glass.service: Skipped due to 'exec-condition'.
Condition check resulted in looking-glass.service being skipped.
```

just below a line `Looking Glass not started:`. Health, `deploy/reload.sh`, the installer and Settings → Update call it
an ERROR, "skipped due to exec condition"; systemd does not retry, though `systemctl start` returns success. A worker
whose timer has not fired yet is only "not run yet".

Each start first runs `deploy/verify_install.py --links-only`, which refuses, outside `data/`, `logs/`, `backups/` and
the pipeline's report copies: a symbolic link at any depth (`.venv/` and `.venvs/` included), a hard link, a pipe,
socket or device, or a `data/tls/` certificate link (`cert.pem`, `key.pem`, `chain.pem`, `fullchain.pem`) not leading
to a root-owned file under `/etc/letsencrypt/live/` or `/etc/letsencrypt/archive/`.

The `Looking Glass not started:` line names the entry and the command; run it in the Looking Glass folder:

```bash
python3 deploy/verify_install.py --folder <platform folder> --part platform --quarantine <path>
```

It moves the entry to `backups/quarantine-<time>/`. Put back a file the release ships with
`git checkout <tag> -- platform/<path>`. Then `sudo systemctl start looking-glass` and `deploy/service_unit.py health`.
The sender to a second computer (`looking-glass-evidence`) also refuses code its account cannot read: `chmod o+r` it.
All entries: `python3 deploy/verify_install.py --links-only`. A link inside a data folder is reported in the
bell and the audit log; move it aside the same way if it is not yours.

### Looking Glass does not start: "HIGH: platform/<name>: a folder '<name>' at the top that the release does not ship"

An unshipped folder at the top that Python would import (named like a module, such as `json`, or holding Python), or an
unshipped `.py`, `.so` or `.pth` file, stops the start. Move it aside with the command in the message
(`deploy/verify_install.py --quarantine`), then start again.

### Looking Glass does not start: "HIGH: platform/secrets/__init__.py: Python inside secrets/, a data folder at the top"

A `.py`, `.pyc`, `.so`, `.pth` or `__pycache__` directly inside a data folder (`data/`, `secrets/`, `shared/`, `logs/`,
`backups/`, `env_backups/`, the pipeline's report folders), or a file named like a module (`json.py`) in `deploy/`,
`manage/`, `tools/`, `tests/` or `security_testing/`, stops the start. Move it with
`deploy/verify_install.py --quarantine <path>`, then start again.

### The start check names entries as HIGH

The release's lists are missing or do not match the code, for example after an update that stopped midway. Run
`platform/deploy/verify_install.py --fetch`, then the update or the guided installer again.

### The web address shows "This service is not available just now; the administrator has been told"

Caddy's line when Looking Glass does not answer. The reason is in `journalctl -u looking-glass` and, once it runs again,
the bell ("Looking Glass was stopped at its start by the code check") with the command.

### A page says "The report database cannot be read just now"

MongoDB is stopped, unreachable, or refuses `MONGO_USER` / `MONGO_PASSWORD` / `MONGO_AUTH_SOURCE` in `platform/.env`
(503). The journal says why, once a minute at most ("Report database unavailable: ..."). `platform/tools/envcheck.sh`
says whether `MONGO_HOST` / `MONGO_PORT` answers (not the account).

### A page says "The people codes cannot be read just now"

`data/person_code.key` is damaged or unreadable, so pages with people codes (map pins, Findings, Notes) answer 503. The
bell says which: "The key for the people codes is damaged" (remove it, then `deploy/reload.sh`) or "The key for the
people codes cannot be read" (make it a file the service's account can read). First read the caution in
[Backups](OPERATIONS.md#backups).

### Settings, Update says "Not updated: <release> would not start here, because of what Python would import"

At the top of the platform's or pipeline's folder is an unshipped entry Python would import (a folder like `json/` or
with Python code, or your own `.py`, `.so`, `.pth`). Nothing was changed. Move each with
`deploy/verify_install.py --quarantine <name>` (logged with its SHA-256 in `backups/quarantine-<time>/moved.log`), or
move your scripts out of the Looking Glass folder, then update again.

### A unit file is out of date

The update, the bell or Security → Service files names it (copying needs sudo). Run `deploy/service_unit.py install
--all` (`--dry-run` first): one sudo, old files kept in `backups/service-<time>/`, changed units restarted. Then
`deploy/service_unit.py health`.

### The bell says "The daily code check found no release lists: not checked"

The folder lacks `.release_files`, `.release_files_history` and `.release_fingerprints`. Update from a release
(Settings, Update, or the guided installer), then run `platform/deploy/verify_install.py --fetch`.

### The bell says "HIGH: code the release does not ship, where Python imports or the web server serves"

An unshipped file or folder at the top of the platform's or pipeline's folder, or under `static/`. Move it to quarantine
(Security, Code check, gives the command), then run `platform/deploy/verify_install.py --fetch`. Looking Glass's own
folders are listed in `deploy/stale_files.py` (TOP_NAMED); Python or executables in `docs/` are still reported.

### "HIGH: compiled Python beside the code"

Services keep compiled Python in a private folder on `/run` (the pipeline: `logs/.pycache`), emptied at each start, so
each starts about a second slower. A `__pycache__` or `.pyc` in the code folders came from a start by hand (for example
`python app.py`) and is never read. The next update moves them to `backups/compiled-<time>/`; or, in Security, Code
check: **Mark all N compiled files to move**, run the command in the box above the list (dry run first), then
`sudo systemctl restart looking-glass`.

### Code check: files marked "not ours" do not leave the list

The service cannot move its own code: run the command in **N files marked, waiting to be moved.** (first with
`--dry-run`). A file changed since it was marked is left and named.

### Code check: a file landed on this server is still HIGH

Its `live_edits/ADDED` line has no SHA-256 or no longer matches, or another account can change the file:
[OPERATIONS.md, the code check](OPERATIONS.md#the-code-check-security--code-check).

### verify_install.py says "not compared: tools/release_root/ ..."

Only a maintainer's working copy has this folder. On any other server, move `tools/release_root/` out of the platform
folder and run `deploy/verify_install.py --fetch`.

### MongoDB certificate

From the installer, Settings → Update, the pipeline log or the "MongoDB certificate" bell
(`python3 platform/deploy/mongo_tls_check.py` shows the same). "Stops" halts the installer's step, the update, the
pipeline's run and the daily check; "Warns" shows in the bell daily. Settings:
[CONFIGURATION.md, Database](CONFIGURATION.md#database).

| Message | Stops or warns | Fix |
|---|---|---|
| ... is on another computer and MONGO_TLS is off | Stops | TLS on the server (`net.tls` in mongod.conf), `MONGO_TLS=1` and `MONGO_TLS_CA_FILE` in `.env`. Trusted link only: `MONGO_ALLOW_PLAINTEXT=1` |
| MONGO_ALLOW_PLAINTEXT=1: ... unencrypted | Warns | Turn on TLS as above and remove `MONGO_ALLOW_PLAINTEXT` |
| ... cannot be reached over TLS | Stops | mongod with `net.tls.mode: requireTLS` on that port; the firewall must let this computer in |
| the server's certificate does not verify against ... | Stops | Its signing certificate in `MONGO_TLS_CA_FILE` (self-signed: the server's certificate, without its key) |
| the server's certificate does not name ... | Stops | Remake it with `subjectAltName=IP:<address>` or `DNS:<name>`, or set `MONGO_HOST` to a name it holds |
| the ... certificate expired on ... / is not valid yet | Stops | Make a new one (server: mongod.conf; CA: `MONGO_TLS_CA_FILE`; client: `MONGO_TLS_CERT_KEY_FILE`), restart; not valid yet: check both clocks |
| the ... certificate expires in N day(s) | Warns | Renew it before then |
| the ... key is too weak | Warns | Remake with RSA 2048 or more (`-newkey rsa:3072`) or EC P-256 (`-newkey ec -pkeyopt ec_paramgen_curve:P-256`) |
| MONGO_TLS_CA_FILE ... holds a private key | Warns | Keep only the `BEGIN CERTIFICATE` blocks, then `platform/deploy/service_unit.py install --all`; if the key was copied elsewhere, make a new key and certificate |
| the certificates in MONGO_TLS_CA_FILE ... changed since the copy ... was made | Warns | `platform/deploy/service_unit.py install --all` (better: split the file first) |
| MONGO_TLS_CA_FILE ... does not hold certificates that can be read / cannot be read | Stops | The CA (or self-signed server) certificate as PEM, readable by the service's user |
| MONGO_TLS_CERT_KEY_FILE ... has mode ... / is owned by ... | Stops | `chmod 600 <file>; chown <service user> <file>`, then run again |
| the private key in MONGO_TLS_CERT_KEY_FILE ... does not belong to the client certificate / holds no private key / no client certificate | Stops | The client certificate and its own key in this one PEM file |
| ... is protected by a passphrase | Stops | `openssl pkey -in <file> -out <new file>`, add the certificate, mode 600 |
| REFUSED: the certificates-only copy of ... was not written | Stops `install --all` | The CA file must be a regular file, at most 1 MiB, of PEM certificates |

### Accounts file

"The accounts file cannot be read" on the sign-in page (and in the service's log, with the reason): `data/users.json` is
damaged or belongs to another account. Looking Glass keeps the file as it is; nobody can sign in and no change is saved.

- **Another owner** (`ls -l data/users.json`; often a command run as root): as root,
  `chown --reference=data data/users.json`.
- **Damaged:** keep a copy, then put back `data/users.json` from the newest backup ([OPERATIONS.md](OPERATIONS.md)).

It works again at the next request; no restart is needed.

"A damaged file was set aside" in the bell: the file is kept in `data/` with `.damaged` at its end, and a new one was
started. Damaged again, the first copy stays and the two newest are `.damaged.2` and `.damaged.3`, never more. To put it
back, stop the service, copy the file from the newest backup over the new one (what came since is then lost) and start the
service. Then remove the copies: they hold what the file held (names, addresses), no keeping time applies to them, and the
backup takes them along, except those of `tried_names.json`. Put neither `login_counters.json` nor `sessions.json` back: with the first some sign-in
locks may be gone, after the second everyone signs in again.

"The passkeys file cannot be read": the same two steps for `data/passkeys.json`. Until then no passkey is added, renamed or
removed, and the file stays as it is.

### Lock files in data/

"lock file ... unusable (...): this process's own lock only" (a warning): `data/asns.json.lock`,
`data/users.json.lock` or `data/connectors.json.lock` belongs to another account (a manual run as root). As root, chown it to the installation's
account.

### Settings → Update says "not checked yet" or "not known"

The page shows the update helper's last record. Press **Check for an update** once; it rewrites
`data/update/installed.json`, also repairing "Not known". "A commit after vX (no release tag of its own)": the code was
pulled from `main`; only releases after vX are offered.

### An update said a shipped file was missing

"N shipped file(s) are missing here": the log gives each file's command ("put it back: git -C <folder> checkout HEAD --
<file>"). Run them, then update again.

### The installer stops at "Waiting for mongod"

The processor has no AVX; the installer now says so before it installs MongoDB. If mongod loops (`status=4/ILL`):
`sudo systemctl disable --now mongod`. Have the host enable AVX (CPU model `host-passthrough` or `x86-64-v3`) or choose
a plan with it, then run the installer again.

## Sign-in and passkeys

| What you see | Cause and fix |
|---|---|
| "Unknown host name" (400) | Add the name to `ALLOWED_HOSTS` (or `*`) |
| "Looking Glass is not available from your network" (403) | `ACCESS_MODE` is `local`, or the address is not in `VIEWER_NETWORKS` |
| The connection is not encrypted | Other computers must use HTTPS ([INSTALLATION.md](INSTALLATION.md), A8 / B5) |
| Authenticator: "illegal character" | Type the key without spaces |
| No QR code; the log says "…qrcode-generator-1.4.4.min.js is not the file it was pinned as (sha384)" | Put the release's file back in `static/js/vendor/` (Security → Code check names it), then `deploy/reload.sh`; never another copy |
| The code is always "wrong" | Turn on automatic time on the phone |
| "Too many failed attempts", "Sign-in is locked" | Wait for `LOGIN_ACCOUNT_LOCK_MIN` (15 minutes; codes: `LOGIN_CODE_WINDOW_MIN`; a whole address: 1 hour to 7 days), use a [browser your account knows](SECURITY.md#known-browsers), or an administrator lifts it on LG Activity → Access locks or, when none can sign in, with `manage/unlock_signin.py` ([CONFIGURATION.md](CONFIGURATION.md#access-and-security)) |
| Everyone in one office is locked out | An administrator lifts it (row above). Many people behind one address: raise `LOGIN_ADDRESS_FAILS`. Behind a reverse proxy: set `TRUST_PROXY=1`, so visitors are told apart |
| "Too many requests from your network just now" | The page goes on by itself. Often, with many people behind one address: raise `ABUSE_BURST` and `ABUSE_PER_SECOND` in `.env`, then `deploy/reload.sh`. Behind a reverse proxy: `TRUST_PROXY=1` |
| Signed out unexpectedly | Idle or maximum time (what counts as use: [`SESSION_IDLE_MINUTES`](CONFIGURATION.md#access-and-security)), a password change, or another address or browser |

### Everyone is asked for passkeys: "Passkeys need the site's host name, not an IP address"

Passkeys are asked only on a public installation with Caddy for a domain. When nobody can sign in, set
`SIGNIN_CHECK=code` in the platform's `.env` (Security → Sign-in check: Authenticator code); for an internal network,
also these lines (private addresses only). Then `deploy/reload.sh`:

```
ACCESS_MODE=private
VIEWER_NETWORKS=internal
```

## HTTPS and Caddy

### The bell says "This internal installation has no Caddy in front"

Nothing is broken. Once, on the server: `sudo deploy/caddy_front.sh adopt`
([Caddy in front of a running installation](INSTALLATION.md#b4c-caddy-in-front-of-a-running-installation-security)).

### caddy_front.sh: "the firewall table inet lg_caddy here is for port …"

Caddy is already in front on that port. This installation's own: `sudo deploy/caddy_front.sh remove`, then set the
new port up. Another's sharing this network stack (WSL distributions share one): only one can, so remove it there
first or use another machine.

### `sudo deploy/caddy_front.sh adopt` answers with nothing at all

`.env` has no `LG_SERVICE` line. Add it (your service's name, if changed), then run adopt again:
`grep -q '^LG_SERVICE=' .env || echo 'LG_SERVICE=looking-glass' >> .env`

### With Caddy in front, pages load slowly, blank or half drawn, then work again a few minutes later

A Caddyfile from an earlier release may lack a connection setting. Add it (`deploy/caddy_front.sh sync` or `setup` keeps
it):

```bash
sudo cp -p /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-cap
grep -q 'max_conns_per_host' /etc/caddy/Caddyfile || sudo sed -i '/tls_server_name /a\			max_conns_per_host 6' /etc/caddy/Caddyfile
grep -q 'keepalive_idle_conns_per_host' /etc/caddy/Caddyfile || sudo sed -i '/max_conns_per_host 6/a\			keepalive_idle_conns_per_host 6' /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo systemctl restart caddy
```

### Every page says only "Bad Request.", and the journal says a request "did not carry X-Forwarded-For"

With `TRUST_PROXY=1`, a request to `<your port>` without `X-Forwarded-For` gets a plain 400 (journalled every
10 minutes); `/healthz` is exempt.

- **Through the proxy:** it must send `X-Forwarded-For`. Caddy does; for nginx keep the
  `proxy_set_header X-Forwarded-For` line ([HTTPS with a reverse proxy](INSTALLATION.md)).
- **A local program calling `<your port>`:** have it send `X-Forwarded-For: 127.0.0.1`.
- **An SSH tunnel to `<your port>`:** use the proxy's address instead.

### Typing `http://` shows "Client sent an HTTP request to an HTTPS server"

The Caddyfile is from an earlier release. Run `sudo deploy/caddy_front.sh update`: it writes the current one
(the old one returns if a step fails) and reloads Caddy. Without Caddy, Looking Glass answers `https://` only.

### The certificate no longer matches this computer's address

`cd platform && deploy/make_tls_cert.sh <the name or address people use>`
([When the server's address changes](OPERATIONS.md#when-the-servers-address-changes), also for `MONGO_BIND`).

## Pipeline, mail and the database

### A report is listed as "not processed yet"

Usually it has no `filename` index. With an administrator account, in `mongosh`:

```js
use shadowserver
db.<collection>.createIndex({ filename: 1 })
```

### "Loaded <day>: 0 events" in the journal

Its reports are not in MongoDB yet (or none is in your constituency); it loads once rows arrive. Repeating every minute
after an update: run the update again. Still empty later: read the pipeline's journal.

### The mailbox check

`.venv/bin/python shadowserver_pipeline.py --test-mail` and `shadowserver check`
([MAIL_SETUP.md, Checking it](MAIL_SETUP.md#checking-it)):

| Message | Fix |
|---|---|
| `login refused ... (Gmail needs an app password ...)` | an app password ([MAIL_SETUP.md](MAIL_SETUP.md), A) |
| `Microsoft refused the app ... Value, not its Secret ID` | copy the secret's Value again |
| `... the client secret has expired` | a new secret (C3) in `MS_CLIENT_SECRET` |
| `... Mail.Read and grant admin consent` | C2, with *Grant admin consent* |
| `... a Conditional Access policy of your tenant blocks this app` (AADSTS53003) | the Entra admin excludes the app or allows this server's public address |
| `... this app has no client secret` (AADSTS700026) | C3 |
| `... the tenant ID is wrong` | `MS_TENANT_ID`: the Directory (tenant) ID or the domain |
| `... no app with this client ID in this tenant` | `MS_CLIENT_ID` (C1), in that tenant |
| `Google refused ... domain-wide delegation is missing` | B4, then wait a few minutes |
| `certificate of <server> is not trusted`, `is self-signed` or `is signed by an authority this computer does not know` | the server's own certificate or authority: its file in `IMAP_TLS_CA_FILE` ([MAIL_SETUP.md](MAIL_SETUP.md), D) |
| `comes from an authority this computer's Python does not accept any more` | the server's own certificate, not the authority's, in `IMAP_TLS_CA_FILE`, and again when the server gets a new one ([MAIL_SETUP.md](MAIL_SETUP.md), D) |
| `certificate ... has expired` | whoever runs the mail server renews it; if that cannot wait: **Settings → Workers** ([MAIL_SETUP.md](MAIL_SETUP.md), D) |
| `IMAP_VERIFY_TLS is off in .env, but that setting is gone` | name the server's own certificate in `IMAP_TLS_CA_FILE` first, if it has one; then remove the line ([MAIL_SETUP.md](MAIL_SETUP.md), D) |
| `IMAP_TLS_CA_FILE ... does not exist` or `could not be read as a certificate` | a PEM file the pipeline's account can read; nothing is fetched until then |

### "Looking Glass's account cannot read the pipeline's shared/ folder"

The pipeline has another account and finds no platform, or two. Write `PLATFORM_DIR=<the platform folder>` into its `.env`:
the next run opens `shared/` to this account ([B1](INSTALLATION.md#b1-system-and-database)). An account with a new number waits for
the next run. Otherwise, and for "cannot read the pipeline's run lock", the log's `[SHARED]` line says why.

### "The pipeline's folder is not used", "The platform's code was not started", "requests are not read"

The line, or in `platform` `deploy/service_unit.py pipeline-code shadowserver_pipeline.py`, names what another account can
change: `chmod go-w` or `chown` it, or name the folder: `PLATFORM_DIR` (above), `PIPELINE_DIR` in the platform's `.env`. The
platform's `env_backups/` must be a folder, not a link. Then run `deploy/update_libraries.sh`.

### A report e-mail is "not checked"

With blocking on it is held back; an administrator can release it (Audit portal, Sender check).

| The reason says | Meaning |
|---|---|
| `more than 10 DKIM signatures: not checked` | it passed through many mail systems, or is not a report |
| `the signature names more than 200 headers` | that signature is not used |

If your own mail server adds the headers: have the reports delivered unchanged.

### A report run does not end

1. `shadowserver status` says `Running: YES`; `shadowserver logs` shows the last step. While it moves, wait: a large
   first load can take hours.
2. No new line for an hour: stop that run, on the pipeline's account.

   ```bash
   pkill -f shadowserver_pipeline.py
   ```
3. To see where a run waits: `shadowserver run --stage email` prints date and subject of each e-mail it has read,
   oldest first. `Another pipeline run is in progress`: the schedule was first; repeat step 2. If it waits at the same
   place again, stop it (Ctrl-C) and move the e-mail after the last one printed to another folder of the mailbox.
4. The next run continues there: nothing is lost or loaded twice.

### A report run ends with problems where it used to say ok

Read **What went wrong** and **To check** on the Task monitor card, rename or remove the files it names; the next run
loads what it can ([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)).

**"e-mail(s) could not be processed: each is held":** the copy is
`held-message.eml` in `quarantine/mail_auth/<id>/files/`, never released as a report.
Update Looking Glass, then have every such e-mail that Shadowserver validly signed, held since a time (UTC), read again at the
next run, on the pipeline's account in its folder:

```bash
python3 mail_auth.py again 2026-12-21T06:00
```

- They come from the mailbox, so a purged copy does not matter. One older than `EMAIL_DAYS` needs
  `shadowserver run --days N`; the bell counts those deleted or moved, and a request ends after `QUARANTINE_KEEP_DAYS`.
- One e-mail, signed or not: `python3 mail_auth.py again <id>`, its whole folder name (`python3 mail_auth.py held`, or the
  log).

**"held e-mail(s) are kept without their files":** no room in the quarantine or on the disk. Do not delete them from
the mailbox. Free disk, raise `QUARANTINE_MAX_MB` or wait for the purge; then move the e-mail to another folder and back
(Gmail: `shadowserver run --all --days N` instead): that run, or the next, holds it with its files.

**"e-mail(s) were not read, because 3 e-mails signed by Shadowserver ... could not be processed":** update
Looking Glass or report it; the rest is read next. Then read the held ones as above.
Not validly signed, or with `MAIL_AUTH=off`: read them with `again <id>`, or all of the last N days with
`shadowserver run --all --days N` (slower; with blocking on, an e-mail you had released is held back again).

**Going back to an older release:** it does not know `again`, may offer the held e-mails for release (do not release
them there) and copies the links still to be fetched and the ids of waiting e-mails to `shared/`, which it may open to
other accounts.
If the pipeline then says that a file is not in its release, run the command it prints.
Before: read the held ones. After going back, while no run is active (`shadowserver status`), on the pipeline's account
in its data folder (`DATA_DIR` in its `.env`, else its own folder):

```bash
python3 -c "import sqlite3; c = sqlite3.connect('file:.mail_state.sqlite?mode=rw', uri=True); c.execute('DROP TABLE wanted'); c.execute('DROP TABLE refused'); c.execute('DROP TABLE waiting'); print('Removed')"
```

`unable to open database file` or `no such table`: the wrong folder, or already done. After `Removed`, that `--all`
command fetches those reports and makes a new copy.

The older release also cannot make the report of a finding for one organisation with ticked infections or CVEs/issues,
approved with the analyst's views: download it before going back.

**"folder(s) of quarantine/mail_auth/ could not be opened or purged":** usually made by a run as root. In the
pipeline's data folder: `sudo chown -R <pipeline account>: quarantine`.

**"report(s) arrived broken and no whole copy came since":** can come early after a run by hand over fewer days
(`--days`) or a broken connection; the next full run takes it back if the report is there.

### Older logs after an unclean stop

journald may set a damaged journal aside: `sudo journalctl --file '/var/log/journal/<machine id>/system@<id>.journal~'
-u looking-glass`.

## The report feed

A daily read that fails, or none for two days, puts the error in the bell daily (a new report may lack its mapping):
check that the server reaches `raw.githubusercontent.com`. A feed downloaded but not taken: "A downloaded report feed
was refused" with a reason below. The map in use stays; the Task monitor shows the last read. "using the release's map;
no newer signed map published yet" is not a problem.

| The bell says | What to do |
|---|---|
| the feed has no signature ... | Do not use it. On your mirror (`REPORT_MAP_FEED_URL`), copy `report_feed.json.sig` too |
| the feed's signature is not an SSH signature | A proxy or mirror serves something else: check it |
| the feed's signature is not good for a key in this release's code | Do not use it. Copy both files to the mirror again, unchanged; after a key change, update Looking Glass |
| the feed's serial is not higher ... / generated earlier than the feed in use | Nothing if it clears; else refresh the mirror's old copy |
| the generated time is in the future (more than 10 minutes) | Check the clock (`timedatectl`; enable time sync) |
| the feed was generated more than 90 days ago | Refresh the mirror or wait; an update ships a newer copy |
| OpenSSH is missing / too old | `sudo apt install openssh-client` (needs `/usr/bin/ssh-keygen`, 8.1 or later) |
| the signature check did not finish | Check the server's load; the next read retries |
| the signature check could not run | Check `/usr/bin/ssh-keygen -?` runs |
| the temporary folder ... is inside a data folder | Unset `TMPDIR` for the service (`sudo systemctl edit looking-glass`) |
| too few report types / another format / no serial / no generated time | Update Looking Glass; on a mirror, copy both files again |
| a newer signed feed is in use | Not an error |

## Connectors

A target whose checks fail, or that failed three runs in a row, is paused with the reason in the bell
([When a target pauses](CONNECTORS.md#when-a-target-pauses)). Fix it, then turn the target on again.

| The message says (in short) | What to do |
|---|---|
| the certificate is not trusted | your authority's certificate in `CONNECTOR_CA_FILE`, then `deploy/reload.sh` |
| the collection is not known, or its ingester is stopped | OpenCTI: Data → Ingestion → TAXII Push: check the id, start the ingester |
| the key was refused | issue a new key, then **New key** on the target |
| more rights than Looking Glass needs | MISP: the custom role ([CONNECTORS.md](CONNECTORS.md#setting-up-misp)) |
| the tlp taxonomy is not enabled | MISP: Event Actions → Taxonomies, enable tlp |
| what was sent before cannot be read | `data/connectors_state.json` from a backup, or turn it on without: the last days are sent again |

### "This target has no usable key: enter it again"

A key stored on Settings → Connectors works only for the address it was stored for: enter it again with **New key**.
Keys in `.env` (`LG_TARGET_<ID>_KEY`) are not affected.

## PDFs and downloads

### A card says Looking Glass could not be reached

The service restarted or the connection dropped. The card retries, then offers **Retry**. If you had just saved or sent
something, reopen the page to check before trying again. Act only if it keeps happening
([The service](OPERATIONS.md#the-service)).

### A quarterly report is NOT VALID, or a quarterly PDF is not made

The bell names the failed checks (Settings → Quarterly, **Accuracy checks**). No permit is written, so nothing is
deleted ([OPERATIONS.md, The quarterly report and the purge](OPERATIONS.md#the-quarterly-report-and-the-purge)):

- *collection could not be read*: MongoDB could not answer (a broken view, a permissions change). Fix it, then **Make it
  again**;
- *3 independent recount*: rows changed while counting (a pipeline run). Make it again after the run;
- *8 no address in any output*: a text carried an address (for example a comment the masking missed), so every output
  was removed. Tell the Looking Glass maintainers; do not copy the text anywhere.

A report over `QUARTERLY_PDF_MAX_PAGES` pages (600) is not made and says so.

## Performance and memory

| What you see | Cause and fix |
|---|---|
| The map is blank | Check the Mapbox token (Settings → Keys) and the browser console; it needs WebGL 2 (browsers from about 2021) |
| Something is blocked by the browser | `CSP_REPORT_ONLY=1`, restart, read the console, set it back to 0 |
| A page is slow on a small server | [How much memory](INSTALLATION.md#how-much-memory); lower `MGMT_PAST_RECORDS` |
| "decoding skipped (busy)" | The beacon decoder's budget (`BEACON_DECODE_REQUEST_BUDGET`, `BEACON_DECODE_INDEX_BUDGET`) was spent; the rest come later ([CONFIGURATION.md](CONFIGURATION.md#advanced)) |
| Intel gathered is slower the first time after a long pause | Answers unasked for `BEACON_KEEP_DAYS` (120) days, or past `BEACON_KEEP_MAX`, are decoded again. Reading older days often: raise `BEACON_KEEP_DAYS` |

### Memory grows slowly over weeks

Lower the cap that fits in `.env` and restart: `COMBO_HELD_MAX`, `AUDIT_CACHE_ARCHIVES`, `GEO_CACHE_MAX`,
`FINDING_WATCH_KEEP`, `TASK_MONITOR_USERS_MAX`, `BEACON_KEEP_MAX`, `BEACON_KEEP_DAYS`, `COPY_LIMIT_PEOPLE_MAX`,
`CVE_CACHE_MAX_ENTRIES` ([Configuration](CONFIGURATION.md#advanced)).

### The copy limit of a person seems to start again early

Set `COPY_LIMIT_PEOPLE_MAX` (10,000) above the number of people who copy or trace in a day, and restart. Recorded copies
stay in the audit log.

### An analysis window says "Analysing..." or "Loading the details..." for several seconds

The first opening per loaded day, view and selection is worked out, then kept. Slow every time: the Task
monitor's slow requests (`data/slow_requests.jsonl`, `manage/slow_requests.py`) name the route, time and concurrent
requests.

### After a restart a card says "being worked out", or a request answers 503

The warm-up is counting: "The services definitions are being worked out", or `503` with `{"working": true, ...}` and
`Retry-After: 3` from `/api/intel/summary`, `/api/intel/leads` or `/api/kb/services` after `LG_WORK_BOUND_S` (90 s). Ask
again; past about ten minutes, look in the Task monitor for a failed count.

### A services combination code takes several seconds to look up, or every item says "held"

For viewers who do not see hosts, `LG-C-...` and `LG-X-...` codes are checked against the warm-up's "services codes
(days in memory)" counts, so the first lookup after a start is slow. Not ready within `LG_WORK_BOUND_S`, or failed:
every item is held. Try again after
"Warm-up after a change of the days in memory: ..." in the log; still held: look for a failed services count in the
Task monitor.

## Running

### A worker has not checked its sandbox since the restart

The unusual-activity or connectors worker checks when its timer runs; none by its interval plus 10 minutes means the
timer is probably off: `systemctl list-timers looking-glass-unusual.timer looking-glass-connectors.timer`, then
`deploy/unusual_timer.sh install` or `deploy/connectors_timer.sh install`.

### The sandbox self-check failed

The bell says "The web service is not in its sandbox" (or a worker, the update helper, the daily backup) with the
failed item, and the journal `sandbox self-check:` ... `FAILED`: the unit file is old or changed by hand.

1. `deploy/service_unit.py install --all`: shows each change, one sudo, old files kept in `backups/`, changed units
   restarted.
2. `deploy/service_unit.py health`.
3. The next start checks again (a timer worker: its next run, or `sudo systemctl start looking-glass-unusual.service`).
4. Remove any `sudo systemctl edit` line in `/etc/systemd/system/<unit>.d/` that binds or opens the home or pipeline
   folder.

### The backup needs a look

The bell says why. Run `manage/backup.sh --with-db --with-pipeline` as the service's user; the exit code names the part:
- 2: refused: run as root, or `BACKUP_DIR` relative or refused ([Backups](OPERATIONS.md#backups));
  `deploy/service_unit.py check --all` then exits 7.
- 3: no `backup_public_key`
  ([Making the backup key](OPERATIONS.md#making-the-backup-key-step-by-step)), or the archive or encryption failed.
- 4: the dump failed (mongodump missing or refused); not set up (exit 0, the bell says so):
  `sudo deploy/backup_timer.sh db-account`.
- 5: the pipeline's settings failed: the line "PIPELINE NOT BACKED UP" says why. "Not set up" in Task monitor: its files
  belong to another account, or came after the unit (`deploy/service_unit.py install --all`).
- "backup stopped: timeout": over 40 minutes, or stopped.

"NOT signed": no signing key yet, or `openssh-client` missing; the archive is whole. No run at all:
`deploy/backup_timer.sh status`; an unmounted `BACKUP_DIR` share (in /etc/fstab) stops it.

### The bell says "Report day <day> is not complete yet" (Start of work)

With a start of work set (Settings > Country), reports missing at the ready time, or far below usual size, are named;
pages keep the previous day ("Yesterday's reports are not complete yet"). The day changes when every report received on
each of the previous 7 days is in (a small one never holds it), within about a minute (patterns: the hour), at the
latest at start of work. A report that never comes: Settings > Workers (last run, mailbox). To change on time anyway:
**Switch on time** under "If yesterday's reports are late".

### The bell says "The server's clock looks wrong"

It is not synchronised, or over 2 minutes from the database server or administrators' browsers. `sudo timedatectl
set-ntp true`, then `timedatectl status` should say "System clock synchronized: yes" (on a separate database
computer too). The alert clears within 10 minutes.

### The bell says "The data folder is open to other accounts"

`data/` is more open than 0700, so other accounts may read accounts, sessions and the audit log. As the
installation's account, run `chmod 700 data`; the alert clears without a restart.

### The bell says "a platform folder not in use still has a copy of .env"

An earlier platform folder holds the MongoDB administrator password. As its owner:
`deploy/env_backups.py --blank <MONGO_USER in that copy> <that folder>`. It empties the password there: note it
first if you still need it.

### The bell says "N definitions set aside"

A name in Settings / Definitions looks like an address, host name, e-mail or hardware address, so it is used nowhere
and listed in `data/definitions_flagged.json`. On the Definitions page, give it the threat's or issue's own name, or
remove it.

### The bell says reference files were kept aside

Changed reference files moved to `data/legacy-reference-<date>/` and are no longer read. Write what you still
need as site definitions on the Definitions page.

### A status code shows as masked (AS-number-only mode)

A number in a host's place (after `://`, `@` or `host=`, or in a host field) is masked on purpose:
[SECURITY.md, Numbers in report text](SECURITY.md#numbers-in-report-text).

### Malware names show "No definition yet" or no ATT&CK techniques

The name lists (MISP Galaxy, MITRE ATT&CK, MITRE CTID's KEV mappings) are missing. From the `platform` folder:
```bash
manage/fetch_offline_names.py --status
manage/fetch_offline_names.py --force --schedule
```
A refused download keeps the old copy (`data/names_refresh.log`). `api.github.com` limits the KEV part per address: behind a
shared one it can fail alone ("PARTLY DOWNLOADED", exit code 3) until the next refresh.
Names no source explains wait for researchers to define them.

### Host labels changed after an update or restart

Masked labels (`Host 3f9a2c41b07e`), record references and "Unlisted network" names come from `REF_SECRET` in `.env`.
A new secret makes new labels; old links, exports and PDFs no longer open, so open or download again. Labels new at
every restart: `REF_SECRET` is missing; set one (`openssl rand -hex 32`) and restart.

Audit entries name hosts as `host <12 hex>`. A secret renewed on purpose is sealed in
`env_backups/REF_SECRET.audit-key-before-<time>` (owner only, in the encrypted backup). To find an address in older
entries, compute its old reference from the `platform` folder (the key is never shown) and search for `host` plus it:
```bash
python3 -I -c 'import hmac,hashlib,sys; k=open(sys.argv[1]).read().split("=",1)[1].strip().encode(); print(hmac.new(k,sys.argv[2].encode(),hashlib.sha256).hexdigest()[:12])' env_backups/REF_SECRET.audit-key-before-<time> 198.51.100.7
```
Delete the sealed file only when those entries never need matching again.

### An administrator is not offered in a "Send to" list

Their Peace of mind is on (by design); findings sent anyway are refused (**Recipient refused** in the audit log). Ask them to
switch it off, or send to someone else.

### Peace of mind does not switch on

Findings are waiting on you (the Admin page names them). Hand each on in Findings, then switch it on; refusals are logged as
**Peace of mind refused**.

## The checks

### A test stops with "REFUSED: MONGO_PORT is 27017 ... See "Two switches for the test suite" in docs/OPERATIONS.md."

The suite refuses standard and installed ports so it cannot touch live data; a refusal is a FAILED check (exit 3)
([OPERATIONS.md, Two switches for the test suite](OPERATIONS.md#two-switches-for-the-test-suite)).

- Test machine with made-up data only: set `LG_TEST_SYSTEM=1`, or give its ports (`MONGO_PORT=<your port>`,
  `LG_PORT=<your port>`), and run again.
- Live server: do not run the suite, and never set `LG_TEST_SYSTEM=1`.

`tools/check_reports.py` and `tools/malpedia_check.py` ask this installation's own service and are not refused. With
`MONGO_HOST` and `MONGO_PORT`, or `LG_PORT`, unset, a check says SKIPPED (exit 77, a failure with `LG_NO_SKIP=1`).

### The security self-test stops with "REFUSED: the security self-test writes to the service it tests ... Set LG_LIVE_RETEST=1"

Run it on purpose: `LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py` (or `--live`). The
installer's last step and the go-live check set it themselves
([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).

### A check says "SKIPPED: not asking https://127.0.0.1:<your port>"

Checks using `tests/lgauth.py` ask only this installation's service: the address named for the run (`LG_PORT`,
`LG_BASE`, `LG_SIGNED_OUT_BASE`, `LG_BROWSER_BASE`) or one accepting `data/automation.key`. Run from the installation's
folder or name it: `LG_PORT=<your port> .venv/bin/python tests/check_signed_out.py`. With `LG_NO_SKIP=1` it fails.

### A row FAILED with "compared nothing (its last line says 0 of 0)"

`check_past_days`, `verify_replayed`, `verify_totals` and `verify_beacon_decode` exit 77 with no data, and a row whose
last line says 0 of 0 fails. Load reports for the days the check reads, then run it again.

### The fresh check ("confirm it is you") is asked although LG_STEPUP_TESTS_OFF=1 is set

`LG_STEPUP_TESTS_OFF` is not read; nothing turns the fresh check off on a running service. Remove the line from `.env`.

### `tests/run_admin_db_tests.sh` fails at once

It needs `/etc/looking-glass/mongo-admin.env` (read once with sudo) and the pipeline's folder beside the platform
([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).
