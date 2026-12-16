# Troubleshooting

Every known problem and its fix, grouped by area. Other pages link here; this is the one page for it.

- [Install and update](#install-and-update)
- [Sign-in and passkeys](#sign-in-and-passkeys)
- [HTTPS and Caddy](#https-and-caddy)
- [Pipeline, mail and the database](#pipeline-mail-and-the-database)
- [The report feed](#the-report-feed)
- [Connectors](#connectors)
- [PDFs and downloads](#pdfs-and-downloads)
- [Performance and memory](#performance-and-memory)
- [Running](#running)
- [The checks](#the-checks)

## Install and update

### Quick answers

| What you see | Cause and fix |
|---|---|
| `install.sh`: Python too old | Ubuntu 24.04 or later (Desktop or Server), or install a newer `python3` |
| Update: "the installed files are not exactly any of the newest signed releases" | The file changed here is named: put it back, or install the new release file by hand, then `deploy/update.sh --units-only` |
| Update: "…/.lg-adopt.git is there and was not made by an update" | A run stopped while it made the checkout: remove the folder `.lg-adopt.git` beside `platform/`, then update again |
| Update on a server from a release file: "not a git checkout" | Install the current release file by hand once, then `deploy/update.sh --units-only`; later updates work from Settings |
| The service does not start | `journalctl -u looking-glass -n 50`; usually `.env` (MongoDB address or account) or a path in the service file. A line `Looking Glass not started:` is the start check: see [Skipped due to exec condition](#skipped-due-to-exec-condition) |
| Pages load but show no data | No reports for the replay day yet: check the pipeline (`shadowserver status`) and `tools/diagnose_reports.py` |
| `cannot schedule new futures after interpreter shutdown` in the log | Written while the service stops or restarts; nothing is lost. Check `systemctl status looking-glass` |

### After `git pull`, the service restarts every few seconds

`systemctl status looking-glass` shows `activating (auto-restart)` with exit status 3. A `git pull` is not an update: the
new code needs the libraries its locks name. In the platform folder, as Looking Glass's user:
`deploy/update_libraries.sh`, then `deploy/reload.sh` ([Updating](INSTALLATION.md#updating)).

### `git pull` stopped with "untracked working tree files would be overwritten by merge: platform/deploy/looking-glass-unusual.timer"

Run `git pull` again. If it names the file as a local change instead, run
`git checkout -- deploy/looking-glass-unusual.timer` in the platform folder, then `git pull`.

### A library file does not match

The installation or update stops with "Nothing was changed" and names the library:
[When a library file does not match](INSTALLATION.md#when-a-library-file-does-not-match). Report the file as
[Reporting suspected library files](INSTALLATION.md#reporting-suspected-library-files) says.

### "The download failed for" a library, or "Your connection is slow"

You see `Your connection is slow (22 KB/s); this step may take about 6 minutes. Nothing is stuck.`, or
`cryptography 50.0.2: the download failed (Read timed out.); retrying (1 of 3)`, and finally
`The download failed for: cryptography 50.0.2 (PyPI: Read timed out.) ... Nothing was changed.` The connection brought
too little, or stopped. A file that arrives and does not match the lock is
[A library file does not match](#a-library-file-does-not-match).

Do nothing while it says it is slow. If it stopped, wait for a steadier connection (or until
`pgrep -af 'bin/unattended-upgrade( |$)'` shows nothing), then run `./install.sh` again: what was set up is kept. See
[On a slow connection](INSTALLATION.md#on-a-slow-connection).

### The uninstaller's windows look broken, or the keys do nothing

`./uninstall.sh` draws stray characters, or the arrow keys and Enter do not move between **Go ahead** and **Cancel**:
the terminal does not handle `whiptail`'s windows. Press Esc or choose **Cancel** (or **Keep it**): nothing is changed.
Then use a normal terminal, or the text questions: `TERM=dumb ./uninstall.sh` ([Uninstalling](INSTALLATION.md#uninstalling)).

### No pattern day yet

You see "No pattern day yet: the detection has not run on this installation." on the Organisational patterns card, and
"No asks yet" on its Looking Glass asks tab. Cause: the hourly timer of the organisational patterns worker
(`hostpat_worker.py`) is not installed or has not run (it needs your sudo password, so an update from Settings, an
install whose last step did not run, or `LG_SKIP_UNITS` in `.env` leaves it out). Once, in the platform folder, as the
installation's user:

```bash
deploy/update.sh --units-only          # adds the missing timer (one sudo), starts it, then health
deploy/hostpat_timer.sh status         # installed, and its last run
deploy/hostpat_timer.sh run            # optional: the first run now, through its service (asks for sudo)
```

If `hostpat` is in `LG_SKIP_UNITS`, take it out first, or run `sudo deploy/hostpat_timer.sh install`. The first run
reads every kept day, so it is slower ([Updating](INSTALLATION.md#updating)).

**"The asks list and the day file differ: reload after the next run."** The next run writes both. **"The list changed
since the page drew it."** Reload the page and choose the rows again.

### A worker's files belong to root

A page that reads a worker's results (Organisational patterns, Unusual activity, Connectors) stays empty, and
`ls -l data/hostpat` (or `data/unusual`) shows files owned by `root`: the worker ran as root and wrote files the
service cannot read. Once, in the platform folder:

```bash
sudo chown -R "$(stat -c %U .)": data/hostpat   # or data/unusual; Looking Glass never does this by itself
deploy/hostpat_timer.sh run                     # through its service (systemctl start --wait), as the installation's user
```

### A timer is not running

`deploy/service_unit.py health` says `ERROR <service>-hostpat.timer: not active` (or `not enabled`, or `no next run`),
or a timer script's `install` ended with `WARNING: ... is not running` and exit 6. The timer was stopped or disabled, or
systemd could not start it, so its worker never runs. (`next run after the run going now` is not this.) In the platform
folder:

```bash
sudo systemctl enable --now looking-glass-hostpat.timer   # your service's name in place of looking-glass
deploy/service_unit.py health                             # ok, with its next run
```

### A worker is not installed

The bell (administrators) says "The organisational patterns worker is not installed" (or the unusual-activity worker,
or the update helper), with a command. Its unit files are not on this server, so it never runs.
`deploy/service_unit.py install --all` updates installed units and never adds one. The note is not shown for the
connectors worker (only OpenCTI or MISP installations need it). Once, in the platform folder:

```bash
sudo deploy/hostpat_timer.sh install    # the organisational patterns worker
sudo deploy/unusual_timer.sh install    # the unusual-activity worker
sudo deploy/update_helper.sh install    # the update helper (Settings → Update)
deploy/hostpat_timer.sh status          # installed, and when it runs next (the same for the others)
```

After a restart the bell also says when a worker has not run by its time (patterns worker: an hour, plus up to 5
minutes, plus 10 minutes); check `systemctl list-timers`.

### Skipped due to exec condition

`systemctl status looking-glass` shows `inactive (dead)` for Looking Glass (or a worker, or the update helper), and
`journalctl -u looking-glass -n 20` holds:

```
looking-glass.service: Skipped due to 'exec-condition'.
Condition check resulted in looking-glass.service being skipped.
```

with, just above, a line beginning `Looking Glass not started:`. `deploy/service_unit.py health`, `deploy/reload.sh`, the
installer and Settings → Update call it an ERROR: "skipped due to exec condition". systemd does not retry, and
`systemctl start` still returns success. A worker whose timer has not fired yet is only "not run yet".

Cause: before every start, each unit runs `deploy/verify_install.py --links-only`, which refuses the start when it
finds, outside the data folders (`data/`, `logs/`, `backups/`, the pipeline's report copies):

- a symbolic link at any depth (the libraries in `.venv/` and `.venvs/` included);
- a file with a second name (a hard link);
- an entry that is neither a file nor a folder (a pipe, a socket, a device);
- a certificate link `data/tls/cert.pem`, `key.pem`, `chain.pem` or `fullchain.pem` that does not lead to a root-owned
  file under `/etc/letsencrypt/live/` or `/etc/letsencrypt/archive/`.

Fix: the `Looking Glass not started:` line names the entry and the command that moves it aside:

```bash
python3 deploy/verify_install.py --folder <platform folder> --part platform --quarantine <path>
```

Run it in the Looking Glass folder as the installation's user. It moves the entry to `backups/quarantine-<time>/`
(nothing a link points to is touched). If the release ships a file at that path, put it back with
`git checkout <tag> -- platform/<path>`. Then `sudo systemctl start looking-glass` and `deploy/service_unit.py health`.
To see every entry: `python3 deploy/verify_install.py --links-only`. A symbolic link inside a data folder does not stop
the start: it is a journal line, an audit entry and a bell alert; move it aside the same way if it is not yours.

### Looking Glass does not start: "HIGH: platform/<name>: a folder '<name>' at the top that the release does not ship"

A folder at the top that the release does not ship and that Python would import (named like a module such as `json` or
`flask`, or holding a `.py` file or an `__init__.py`), or a `.py`, `.so` or `.pth` file the release does not ship,
stops the start. Move it aside with the command in the message (`deploy/verify_install.py --quarantine`), then start
again. Any other unlisted entry is only named.

### Looking Glass does not start: "HIGH: platform/secrets/__init__.py: Python inside secrets/, a data folder at the top"

The data folders (`data/`, `secrets/`, `shared/`, `logs/`, `backups/`, `env_backups/`, the pipeline's report folders)
hold no code. A Python file directly inside one (`.py`, `.pyc`, `.so`, `.pth`, or a `__pycache__` folder) stops the
start, as does a file in `deploy/`, `manage/`, `tools/`, `tests/` or `security_testing/` named like a module Python
imports (`json.py`, `os.py`). Move it aside with `deploy/verify_install.py --quarantine <path>`, then start again.
Files deeper inside a data folder (`data/<folder>/x.py`) are not looked at.

### The start check names entries as HIGH but did not stop Looking Glass

The start check stops Looking Glass only when the release's lists describe the code that is there. When the lists are
missing or do not match the code (an update stopped midway), it stops nothing (a release never refuses its own modules)
and names what it would have stopped. Run `platform/deploy/verify_install.py`, then the update or the guided installer
again.

### The web address shows "This service is not available just now; the administrator has been told"

Caddy shows this one line whenever Looking Glass does not answer; it never says why and does not name Looking Glass. The reason is in
`journalctl -u looking-glass` and, once it runs again, in the bell ("Looking Glass was stopped at its start by the code
check"), which names the entry and the command that moves it aside.

### A page says "The report database cannot be read just now"

MongoDB is stopped, cannot be reached, or refuses the account in `platform/.env` (`MONGO_USER` / `MONGO_PASSWORD` /
`MONGO_AUTH_SOURCE`). The page and the API answer only this line (503); the journal says why, at most once a minute
("Report database unavailable: ..."). Run `platform/tools/envcheck.sh`: it says whether MongoDB at `MONGO_HOST` /
`MONGO_PORT` answers (it does not try the account).

### A page says "The people codes cannot be read just now"

The key `data/person_code.key` is damaged or unreadable. Pages that need a person's code (the map's pins, Findings,
Notes) answer only this line (503) and nothing is sent. The bell names the fix: "The key for the people codes is
damaged" (shorter than a key: remove it and restart) or "The key for the people codes cannot be read" (a folder in its
place, or no permission: make it a file the service's account can read). See the caution on `data/person_code.key` in
[OPERATIONS.md](OPERATIONS.md) (Backups).

### Settings, Update says "Not updated: <release> would not start here, because of what Python would import"

Before changing anything, the update found an entry at the top of the platform's or the pipeline's folder that the new
release does not ship and Python would import (a folder such as `json/`, a folder holding Python code, or a `.py`,
`.so` or `.pth` file of your own). Nothing was changed. The message names each entry and the command
(`deploy/verify_install.py --quarantine <name>`; nothing is deleted, the files are listed with their SHA-256 in
`backups/quarantine-<time>/moved.log`). Move each, or move your own scripts out of the Looking Glass folder, then update
again.

### A unit file is out of date

After an update, its output, the bell or Security → Service files names unit files as out of date: an update cannot
copy unit files into the system without your sudo password. In the platform folder, as the installation's user:
`deploy/service_unit.py install --all` (`--dry-run` first to only see the changes). It asks once for sudo, keeps the old
files in `backups/service-<time>/` and restarts what changed. Then `deploy/service_unit.py health`.

### The bell says "The daily code check found no release lists: not checked"

The daily code check compares every code file with the lists that come with each release (`.release_files`,
`.release_files_history`, `.release_fingerprints`, in the platform's and the pipeline's folders). This folder has none.
Update from a release (Settings, Update, or the guided installer), then run `platform/deploy/verify_install.py --fetch`.
The installer scripts at the top of the folder are not checked: compare them with the release before running them again.

### The bell says "HIGH: code the release does not ship, where Python imports or the web server serves"

A folder or file at the top of the platform's or the pipeline's folder, or under `static/`, is not in the release. Move
it to quarantine (Security, Code check, gives the command), then run `platform/deploy/verify_install.py --fetch`. The
folders Looking Glass itself uses are named in `deploy/stale_files.py` (TOP_NAMED); a Python or executable file in
`docs/` is still reported.

### "HIGH: compiled Python beside the code"

Services keep compiled Python in a private folder on `/run` (the pipeline: `logs/.pycache`), emptied at each start. A
`__pycache__` folder or `.pyc` file inside the code folders was made by something else (a Python command run by hand)
and is never read by Looking Glass. The next update moves them to `backups/compiled-<time>/` (never deleted), or move them aside
yourself.

**"Compiled Python beside the code" in the bell after a start.** Looking Glass was started outside its service unit
(for example `python app.py`). In Security, Code check: **Mark all N compiled files to move**, then run the command in the
box above the list (dry run first), then `sudo systemctl restart looking-glass`.

### Code check: files marked "not ours" do not leave the list

Marking a file only records the decision: the service cannot move its own code. The box above the list, **N files
marked, waiting to be moved.**, gives the command. Run it as the installation's user, first with `--dry-run`, then
without. A file changed since it was marked is left and named.

### Code check: a file landed on this server is still HIGH

A file in `live_edits/ADDED` folds into **N files added here for the next release** only when its line carries the
SHA-256 it was landed with and the file still has it; otherwise the row says **Listed in ADDED, but not as it was
landed**. `live_edits/ADDED` must belong to the installation's user and not be writable by group or others. Format:
[OPERATIONS.md, the code check](OPERATIONS.md#the-code-check-security--code-check).

### verify_install.py says "not compared: tools/release_root/ ..."

The folder holds `tools/release_root`, so it is a maintainer's working copy. Left out, each named with its reason: all
of `tools/release_root/`, the files in `tools/` and `tests/` the release does not list, and the paths in
`.maintainer_paths`. A file the release lists is compared wherever it is.

### MongoDB certificate

Messages come from the guided installer, Settings → Update, the pipeline log and the "MongoDB certificate" bell alerts;
`python3 platform/deploy/mongo_tls_check.py` shows the same. A rule that stops stops the installer's step, the update,
the pipeline's run and the daily check; a warning goes on and shows in the bell daily. Settings:
[CONFIGURATION.md, Database](CONFIGURATION.md#database).

| Message | Stops or warns | Fix |
|---|---|---|
| MongoDB at ... is on another computer and MONGO_TLS is off | Stops | Turn on TLS on the server (`net.tls` in mongod.conf), set `MONGO_TLS=1` and `MONGO_TLS_CA_FILE` in `.env`. Only on a trusted link: `MONGO_ALLOW_PLAINTEXT=1` |
| MONGO_ALLOW_PLAINTEXT=1: the MongoDB account's password and every report cross the network ... unencrypted | Warns | Turn on TLS, set `MONGO_TLS=1` and `MONGO_TLS_CA_FILE`, remove `MONGO_ALLOW_PLAINTEXT` |
| MongoDB at ... cannot be reached over TLS | Stops | mongod must run with `net.tls.mode: requireTLS` on that port, and the firewall must let this computer in |
| the server's certificate does not verify against ... | Stops | Put the signing certificate in `MONGO_TLS_CA_FILE` (self-signed: the server's certificate itself, without its key) |
| the server's certificate does not name ... | Stops | Make it again with `subjectAltName=IP:<address>` or `DNS:<name>`, or set `MONGO_HOST` to a name or address it holds |
| the ... certificate expired on ... | Stops | Make a new one: the server's in mongod.conf, the CA's in `MONGO_TLS_CA_FILE`, the client's in `MONGO_TLS_CERT_KEY_FILE`. Restart mongod or Looking Glass |
| the ... certificate is not valid yet | Stops | Check both clocks, or make it again with a start date in the past |
| the ... certificate expires in N day(s) | Warns | Renew it before then |
| the ... key is too weak | Warns | Make it again with RSA 2048 bits or more (`-newkey rsa:3072`) or EC P-256 (`-newkey ec -pkeyopt ec_paramgen_curve:P-256`) |
| MONGO_TLS_CA_FILE ... holds a private key | Warns | Keep only the `BEGIN CERTIFICATE` blocks, then `platform/deploy/service_unit.py install --all`. If the key was copied elsewhere, make a new key and certificate |
| the certificates in MONGO_TLS_CA_FILE ... changed since the copy ... was made | Warns | Run `platform/deploy/service_unit.py install --all`; better, split the file first |
| MONGO_TLS_CA_FILE ... does not hold certificates that can be read | Stops | Put the CA certificate (or the server's self-signed one) in it as PEM |
| MONGO_TLS_CA_FILE ... cannot be read | Stops | Make it readable by the service's user |
| MONGO_TLS_CERT_KEY_FILE ... has mode ...; it is not used / is owned by ..., not by ...; it is not used | Stops | `chmod 600 <file>; chown <service user> <file>`, then update or run again |
| the private key in MONGO_TLS_CERT_KEY_FILE ... does not belong to the client certificate in it / holds no private key / no client certificate | Stops | Put the client certificate and its own private key in this one PEM file |
| the private key in MONGO_TLS_CERT_KEY_FILE ... is protected by a passphrase | Stops | Store it without one (`openssl pkey -in <file> -out <new file>`), add the certificate, set mode 600 |
| REFUSED: the certificates-only copy of ... was not written | Stops `install --all` | The CA file must be a regular file (not a link or pipe), at most 1 MiB, holding PEM certificates |

### Lock files in data/

| Message | Stops or warns | Fix |
|---|---|---|
| lock file ... unusable (...): this process's own lock only | Warns | The named file (data/asns.json.lock or data/connectors.json.lock), made on first use, belongs to another account, e.g. after a manual run as root: as root, chown it to the installation's account |

### Settings → Update says "not checked yet" or "not known"

The web service cannot read the folder's git checkout (its sandbox shows only the platform folder), so the page shows
what the update helper last recorded. Press **Check for updates** once: the helper records the installed release in
`data/update/installed.json` and the page shows it. "Not known" means that record is damaged: a Check writes it again. "A commit after vX (no release tag of its own)" means the code
was pulled from `main` after release vX: only releases after vX are offered.

### Settings → Update asks to confirm it is you, again and again

On v2026.12.11 and earlier the check before an update never lets it through. Update once with `deploy/update.sh` (git
installations) or the new release file (release-file installations); from then on Settings → Update works.

### An update said a shipped file was missing

A `git pull` never brings back a file deleted from the folder. An update stops with "N shipped file(s) are missing
here" and names each in its log with the command that puts it back ("missing here: <file> (put it back: git -C
<folder> checkout HEAD -- <file>)"). Run those commands, then update again.

### The installer stops at "Waiting for mongod"

`systemctl status mongod` shows `status=4/ILL` in a restart loop: the processor has no AVX, which MongoDB needs.
`grep -o -m1 -w avx /proc/cpuinfo` then prints nothing. Stop the loop with `sudo systemctl disable --now mongod`, have
the host enable AVX/AVX2 (CPU model `host-passthrough` or `x86-64-v3`) or choose a plan that has it, then run the
installer again.
## Sign-in and passkeys

| What you see | Cause and fix |
|---|---|
| "Unknown host name" (400) | Add the name in the address bar to `ALLOWED_HOSTS` (or `*` for any name) |
| "Looking Glass is not available from your network" (403) | `ACCESS_MODE` is `local`, or the address is not in `VIEWER_NETWORKS` |
| The sign-in page says the connection is not encrypted | Other computers must use HTTPS ([INSTALLATION.md](INSTALLATION.md), A8 / B5) |
| Authenticator: "illegal character" | Type the key without spaces |
| Two-step set-up: no QR code; the log says "…qrcode-generator-1.4.4.min.js is not the file it was pinned as (sha384)" | The library in `static/js/vendor/` was changed. Put the release's file back (Security → Code check names it), then `deploy/reload.sh`. Never replace it with another copy: its hash is pinned |
| The code is always "wrong" | The phone's clock is off: turn on automatic time |
| "Too many failed attempts" | Wait until the lock ends (`LOGIN_ACCOUNT_LOCK_MIN`, 15 minutes by default; wrong authenticator codes: the `LOGIN_CODE_WINDOW_MIN` window), or ask an administrator to lift it on Admin → Locked sign-ins ([CONFIGURATION.md](CONFIGURATION.md#access-and-security)) |
| Signed out unexpectedly | Idle or maximum time reached, password changed, or the session was used from another address or browser |

### Everyone is asked for passkeys: "Passkeys need the site's host name, not an IP address"

Passkeys are asked for only on a public installation with Caddy in front for a domain. When nobody can sign in, set
`SIGNIN_CHECK=code` in the platform's `.env` (Security → Sign-in check: Authenticator code), then `deploy/reload.sh`. If
the installation serves your internal network, also set these two lines, then run `deploy/reload.sh`:

```
ACCESS_MODE=private
VIEWER_NETWORKS=internal
```

`internal` means any computer on your internal network (private addresses only), never the internet.

## HTTPS and Caddy

### The bell says "This internal installation has no Caddy in front"

Nothing is broken. Put Caddy in front once, on the server, in the platform folder: `sudo deploy/caddy_front.sh adopt`
([Caddy in front of a running installation](INSTALLATION.md#b4c-caddy-in-front-of-a-running-installation-security)).

### `sudo deploy/caddy_front.sh adopt` answers with nothing at all

The platform's `.env` has no `LG_SERVICE` line. As Looking Glass's user in the platform folder (your service's name, if
you changed it), then run adopt again:
`grep -q '^LG_SERVICE=' .env || echo 'LG_SERVICE=looking-glass' >> .env`

### With Caddy in front, pages load slowly, blank or half drawn, then work again a few minutes later

Caddy opened more connections than Looking Glass has threads. `deploy/caddy_front.sh` writes a limit
(`max_conns_per_host`) into the Caddyfile. On an older Caddyfile, add it (each line is added once):

```bash
sudo cp -p /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-cap
grep -q 'max_conns_per_host' /etc/caddy/Caddyfile || sudo sed -i '/tls_server_name /a\			max_conns_per_host 6' /etc/caddy/Caddyfile
grep -q 'keepalive_idle_conns_per_host' /etc/caddy/Caddyfile || sudo sed -i '/max_conns_per_host 6/a\			keepalive_idle_conns_per_host 6' /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo systemctl restart caddy
```

`deploy/caddy_front.sh sync` or `setup` writes the Caddyfile again and keeps the limit.

### Every page says only "Bad Request.", and the journal says a request "did not carry X-Forwarded-For"

With `TRUST_PROXY=1` (behind a reverse proxy), a request to `<your port>` without `X-Forwarded-For` gets a plain 400
page: every visitor would look like the server itself. The journal says what to fix, once every 10 minutes:

- **Through the proxy:** the proxy must send `X-Forwarded-For`. Caddy does; for nginx keep the
  `proxy_set_header X-Forwarded-For` line ([HTTPS with a reverse proxy](INSTALLATION.md)).
- **A program on this computer calling `<your port>` directly:** have it send `X-Forwarded-For: 127.0.0.1`.
- **An SSH tunnel to `<your port>`:** it carries no such header; use the proxy's address instead.

`/healthz` answers without the header.

### Typing `http://` shows "Client sent an HTTP request to an HTTPS server"

Caddy was set up by an earlier release, and an update cannot rewrite Caddy's configuration without your sudo password.
In the platform folder, `sudo deploy/caddy_front.sh update`. It writes the current Caddyfile (the old one is put back if
a step fails) and reloads Caddy; the address and certificate stay. Without Caddy, Looking Glass's own port answers
`https://` only.

### The certificate no longer matches this computer's address

The bell warns administrators when the address no longer matches the self-signed certificate or MongoDB's listening
address (`MONGO_BIND`). For the certificate: `cd platform && deploy/make_tls_cert.sh <the name or address people use>`
([When the server's address changes](OPERATIONS.md#when-the-servers-address-changes)).

## Pipeline, mail and the database

### A report is listed as "not processed yet"

Usually it has no `filename` index. Create one (with an administrator account) in `mongosh`:

```js
use shadowserver
db.<collection>.createIndex({ filename: 1 })
```

### "Loaded <day>: 0 events" in the journal

`Loaded <day>: 0 events from 0 collections` for the replay day or the day after: that day's report files are not in
MongoDB yet (or none of their rows is in your constituency). It is checked every minute and loaded as soon as rows
arrive. Do nothing while the pipeline has not delivered. If the line repeats every minute after an update, the update
did not finish: run it again. If the day stays empty after the report should have arrived, read the pipeline's journal.

### The mailbox check

`.venv/bin/python shadowserver_pipeline.py --test-mail` and `shadowserver check`
([MAIL_SETUP.md, Checking it](MAIL_SETUP.md#checking-it)) answer with one of these:

| Message | Fix |
|---|---|
| `login refused ... (Gmail needs an app password ...)` | use an app password ([MAIL_SETUP.md](MAIL_SETUP.md), A), not the account password |
| `Microsoft refused the app ... Value, not its Secret ID` | copy the secret's Value again |
| `... the client secret has expired` | create a new secret (C3) and update `MS_CLIENT_SECRET` |
| `... Mail.Read and grant admin consent` | C2, including *Grant admin consent* |
| `... a Conditional Access policy of your tenant blocks this app` (AADSTS53003) | ask the Entra admin to exclude the app from the policy or to allow this server's public address |
| `... this app has no client secret` (AADSTS700026) | C3: create a client secret |
| `... the tenant ID is wrong` | check `MS_TENANT_ID`: the Directory (tenant) ID, or the organisation's domain |
| `... no app with this client ID in this tenant` | check `MS_CLIENT_ID` (C1) and that tenant and app belong together |
| `Google refused ... domain-wide delegation is missing` | B4 (and wait a few minutes) |
| `certificate of <server> is not trusted` | the server's certificate is self-signed: `IMAP_VERIFY_TLS=false` |

### A report run ends with problems where it used to say ok

A run that refused, failed or quarantined a report, could not use the API, or met a CSV whose name is not a report
file name says so on the bell and on Settings → Task monitor. Read **What went wrong** and **To check** on the card,
rename or remove the files it names; the next run loads what it can
([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)).

### Older logs after an unclean stop

After a crash, journald may set a damaged journal aside as `system@<id>.journal~` in `/var/log/journal/<machine id>/`.
Read it with `sudo journalctl --file '/var/log/journal/<machine id>/system@<id>.journal~' -u looking-glass`.

## The report feed

The administrators' bell says "A downloaded report feed was refused" with one of the reasons below. The map in use
stays; Settings → Task monitor shows the last read. Not a problem: the Services page says "using the release's map; no
newer signed map published yet" when nothing is published yet; the next day it looks again.

| What the bell says | What to do |
|---|---|
| the feed has no signature ... it was published unsigned (no `report_feed.json.sig` beside it) | Do not use that feed. On your own mirror (`REPORT_MAP_FEED_URL`), copy the `.sig` file too |
| the feed's signature is not an SSH signature (the `.sig` is something else, such as a proxy's error page) | Check a proxy or mirror between this server and the feed address |
| the feed's signature is not good for a key in this release's code | Do not use that feed. On a mirror, copy both files again, unchanged. After a key change, update Looking Glass |
| the feed's serial is not higher than the one in use / the feed was generated earlier than the feed in use | Nothing if it clears at the next read. If it stays, a mirror serves an old copy: refresh it |
| the generated time is in the future (more than 10 minutes) | Check this server's clock (`timedatectl`; enable time sync) |
| the feed was generated more than 90 days ago | The map in use stays. Refresh the mirror or wait for the next feed; updating ships a newer copy |
| OpenSSH is missing / too old (`ssh-keygen` not at `/usr/bin/ssh-keygen`, or older than 8.1) | `sudo apt install openssh-client` |
| the signature check did not finish (took over 20 seconds) | Check the server's load; the next daily read tries again |
| the signature check could not run | Check `/usr/bin/ssh-keygen` exists and runs (`/usr/bin/ssh-keygen -?`) |
| the temporary folder for the signature check is inside a data folder (`TMPDIR` points into `data/`) | Unset `TMPDIR` for the service (`sudo systemctl edit looking-glass`) |
| too few report types / another format / no serial / no generated time | Update Looking Glass; on a mirror, copy both files again |
| a newer signed feed is in use (status text) | Not an error |

## Connectors

A target whose checks fail, or that failed three runs in a row, is paused, and the bell says why
([When a target pauses](CONNECTORS.md#when-a-target-pauses)). Fix the cause, then turn the target on again.

| The message says (in short) | What to do |
|---|---|
| the certificate is not trusted | add your authority's certificate to `CONNECTOR_CA_FILE`, then `deploy/reload.sh` |
| the collection is not known, or its ingester is stopped | OpenCTI: Data → Ingestion → TAXII Push, check the id and start the ingester |
| the key was refused | issue a new key on the platform and use **New key** on the target |
| more rights than Looking Glass needs | MISP: give the user the custom role ([CONNECTORS.md](CONNECTORS.md#setting-up-misp)) |
| the tlp taxonomy is not enabled | MISP: Event Actions → Taxonomies, enable tlp |

### "This target has no usable key: enter it again"

A key stored on Settings → Connectors works only for the address it was stored for. Enter it again with **New key** on
the target's card (also after changing the target's address). A key kept in `.env` as `LG_TARGET_<ID>_KEY` is not
affected.

## PDFs and downloads

### A card says Looking Glass could not be reached

The service was restarting or the connection dropped. The card tries a few times, then offers **Retry**; a download
tries once more on its own. Act only if it keeps happening ([The service](OPERATIONS.md#the-service)).

### A quarterly report is NOT VALID, or a quarterly PDF is not made

See [OPERATIONS.md, The quarterly report and the purge](OPERATIONS.md#the-quarterly-report-and-the-purge). A report that
would need more than `QUARTERLY_PDF_MAX_PAGES` pages (600 by default) is not made and says so.

## Performance and memory

| What you see | Cause and fix |
|---|---|
| The map is blank | Check `MAPBOX_TOKEN` and the browser console; the map needs WebGL 2 (a browser from about 2021 on) |
| Something is blocked by the browser | Set `CSP_REPORT_ONLY=1`, restart, look at the browser console, and set it back to 0 |
| A page is slow on a small server | See [How much memory](INSTALLATION.md#how-much-memory); lower `MGMT_PAST_RECORDS` in `.env` |
| Intel gathered says "decoding skipped (busy)" | The beacon decoder's time for one page (`BEACON_DECODE_REQUEST_BUDGET`) or one count (`BEACON_DECODE_INDEX_BUDGET`) was spent; the rest are decoded later ([CONFIGURATION.md](CONFIGURATION.md#advanced)) |

### Memory grows slowly over weeks

Long-lived lists have caps in `.env`: `COMBO_HELD_MAX`, `AUDIT_CACHE_ARCHIVES`, `GEO_CACHE_MAX`, `FINDING_WATCH_KEEP`,
`TASK_MONITOR_USERS_MAX`, `BEACON_KEEP_MAX`, `BEACON_KEEP_DAYS`, `COPY_LIMIT_PEOPLE_MAX`, `CVE_CACHE_MAX_ENTRIES`
([Configuration](CONFIGURATION.md#advanced)). The days in memory are the largest part. Lower the cap that fits in `.env`
and restart the service.

### The copy limit of a person seems to start again early

A person who reached "At most 30 copies a minute" or the daily copy limit can copy again sooner than expected, where
very many accounts copy or trace on the same day: the limits count at most `COPY_LIMIT_PEOPLE_MAX` people at once
(default 10,000), and past it the oldest are let go. Every copy and trace is still in the audit log. Set
`COPY_LIMIT_PEOPLE_MAX` in `.env` above the number of accounts that copy or trace in a day, and restart.

### Intel gathered is slower the first time after a long pause

A decoded beacon answer nobody asked for in `BEACON_KEEP_DAYS` days (default 120) is let go (past `BEACON_KEEP_MAX` the
longest unasked go first), so `data/beacon_summaries.json` shrinks and the line is decoded again. Do nothing. If you
often read days older than four months, raise `BEACON_KEEP_DAYS`.

### An analysis window says "Analysing..." or "Loading the details..." for several seconds

Each analysis is worked out once per loaded copy of the day, per masking view and selection, then kept (see "Analyses
kept per day and viewer, and the warm-up" in TECHNICAL_REFERENCE.md); the second opening is quick. The Intelligence
counts cover the last 8 report days (the latest every 2 minutes; "Intelligence counts" in TECHNICAL_REFERENCE.md). If it
waits long every time, see Settings, Task monitor: the slow requests list (`data/slow_requests.jsonl`,
`manage/slow_requests.py`) names the route, the time and how many requests ran at once.

### After a restart a card says "being worked out", or a request answers 503

For the first minutes after a start, the Services card on the Definitions page may say "The services definitions are
being worked out", and a script asking for `/api/intel/summary`, `/api/intel/leads` or `/api/kb/services` may get `503`
with `{"working": true, ...}` and `Retry-After: 3`. The warm-up is working out the heavy counts, and a request is never
made to count them itself for minutes: a page that polls gets `202` within 2 s, and a request without `X-LG-Poll: 1`
waits at most `LG_WORK_BOUND_S` (90 s), then gets `503` (see "After a start: the warm-up first" in
TECHNICAL_REFERENCE.md). Ask again after a few seconds. If it stays so for about ten minutes, look at Settings, Task
monitor for a count that failed.

### A services combination code takes several seconds to look up, or every item says "held"

A researcher or manager looks up a services combination code (`LG-C-...` or `LG-X-...`) and the first answer after a
start takes several seconds (analysts get it at once), or every item is held back. For a viewer who does not see hosts,
items are checked against the services counts over every day in memory, worked out by the warm-up job "services codes
(days in memory)". If the counts cannot be had in time (past `LG_WORK_BOUND_S`, or the count failed), every item is held,
and the log says: "Combination code LG-...: every item held for a viewer who does not see hosts, ...". Look it up again
after the log line "Warm-up after a change of the days in memory: ...". If every item stays held, look at Settings,
Task monitor for a services count that failed.

### A service takes about a second longer to start

Each service compiles its Python afresh at every start (see "HIGH: compiled Python beside the code" above). This is
expected.

## Running

### A worker has not checked its sandbox since the restart

A bell alert: the unusual-activity worker or the connectors worker has not checked its sandbox since the restart. Each
worker checks when its timer starts it; if it has not run by its interval plus 10 minutes after the web service started,
its timer is probably off. `systemctl list-timers looking-glass-unusual.timer looking-glass-connectors.timer`; install
a missing timer with `deploy/unusual_timer.sh install` or `deploy/connectors_timer.sh install` in the platform folder.

### The sandbox self-check failed

A bell alert "The web service is not in its sandbox" (or the unusual-activity worker, the connectors worker, the update
helper, the daily backup), for example "list the home's .ssh folder (allowed)", and a journal line
starting `sandbox self-check:` with `FAILED`: the service runs with an older or hand-changed unit file.

1. In the platform folder: `deploy/service_unit.py install --all`. It shows each change, asks once for sudo, keeps the
   old unit files in `backups/` and restarts what changed.
2. `deploy/service_unit.py health` shows every unit's state.
3. The next start checks again; for a timer worker, that is its next run (or
   `sudo systemctl start looking-glass-unusual.service`).
4. If you added lines with `sudo systemctl edit`, look in `/etc/systemd/system/<unit>.d/` for one that binds or opens
   the home folder or the pipeline's folder, and remove it.

### The backup needs a look

The bell says why. Run `manage/backup.sh --with-db` as the service's user; its exit code names the part:
- 2: refused: run as root, or `BACKUP_DIR` is relative or a refused folder ([Backups](OPERATIONS.md#backups));
  `deploy/service_unit.py check --all` then exits 7.
- 3: no `backup_public_key`, or the archive or its encryption failed.
- 4: the dump failed (mongodump missing or refused); not set up (exit 0, the bell says so):
  `sudo deploy/backup_timer.sh db-account`.
- "backup stopped: timeout": past its 40 minutes, or stopped.

"NOT signed": the web service has not made its signing key yet, or `openssh-client` is missing; the archive is whole.
No run at all: `deploy/backup_timer.sh status`; a `BACKUP_DIR` share not mounted (in /etc/fstab) stops it.

### The bell says "Report day <day> is not complete yet" (Start of work)

With a start of work set (Settings > Country), a bell alert for administrators names the reports not in at the ready
time or far below their usual size; pages still show the previous day, and the map says "Yesterday's reports are not
complete yet". The new day changes only once every report you received on each of the 7 days before has arrived;
Shadowserver may deliver late, or the pipeline has not fetched it. A report with fewer records than usual never holds
the day. Usually do nothing: the day changes within about a minute of the report arriving (the pattern pages within the
hour), and at the latest when work starts. If a report does not come, check Settings > Workers (its last run, and the
mailbox). To change day on time with what is there, choose **Switch on time** under "If yesterday's reports are late".

### The bell says "The server's clock looks wrong"

A bell alert for administrators, and a line under Settings > Country > Start of work: the server's clock is not
synchronised with network time, or is more than 2 minutes from the database server's or the administrators' browsers'.
The day changes by the server's clock. Run `sudo timedatectl set-ntp true`, then `timedatectl status` should say
"System clock synchronized: yes" (also on the database computer if it is another). Looking Glass never changes a clock;
the alert goes at its next check (every 10 minutes).

### The bell says "The data folder is open to other accounts"

`data/` in the platform folder has a mode more open than 0700, so every account on the computer may read the accounts,
sessions and audit log; the journal has a warning line beginning "data folder". In the platform folder, as the
installation's account, run `chmod 700 data`. The alert goes once done; no restart. Looking Glass never changes the mode
itself.

### The bell says "N definitions set aside"

A name in Settings / Definitions looks like an address, a host name, an e-mail address or a hardware address. It is set
aside: not used or shown, never sent to a connector or put in the quarterly report, and listed in
`data/definitions_flagged.json`. Rename each to the threat's or issue's own name on the Definitions page, or remove it.

### The bell says reference files were kept aside

Changed reference files in `data/` were kept in `data/legacy-reference-<date>/` and are no longer read: the release's
copies are used. Compare your changes with the release's copy, and write what you still need as this site's definitions
on the Definitions page.

### A status code shows as masked (AS-number-only mode)

A bare decimal number (an uptime, a byte count) and a 32-bit hexadecimal code (such as 0xC0000201) in report text are
shown as they are in every mode. A number is masked only where it stands in a host's place (after `://`, after `@`,
after `host=`, or in a field that holds one host): that is on purpose. Why:
[SECURITY.md, Numbers in report text](SECURITY.md#numbers-in-report-text).

### Malware names show "No definition yet" or no ATT&CK techniques

The malware name lists (MISP Galaxy, MITRE ATT&CK and MITRE CTID's KEV to ATT&CK mappings) are not installed: skipped,
or the download failed. From the `platform` folder:
```bash
manage/fetch_offline_names.py --status
manage/fetch_offline_names.py --force --schedule
```
A refused download keeps the old copy; the reason is in `data/names_refresh.log`. The KEV part uses one listing from
`api.github.com`, which GitHub limits per address: behind an address many computers share it can fail alone ("PARTLY DOWNLOADED", exit
code 3) and is tried again at the next refresh. A name no source explains still shows "No definition yet": researchers
can define it on the Research page.

### Host labels changed after an update or restart

Masked pages show `Host 3f9a2c41b07e`-style labels, record references and "Unlisted network" names made with
`REF_SECRET` from `.env`. When it changes, every label is new: an old link, bookmark, export or PDF shows the old label,
which no longer opens. Nothing is lost: open or download again. If labels change at every restart, `REF_SECRET` is
missing from `.env`: set one (`openssl rand -hex 32`) and restart.

**Audit entries from before the change.** Entries name a host as `host <12 hex>`. When the secret is renewed on purpose,
the previous value is kept sealed in `env_backups/REF_SECRET.audit-key-before-<time>` (owner only, inside the encrypted
backup). To find an address in older entries, work out its old reference on the server, from the `platform` folder (the
key is never shown):
```bash
python3 -I -c 'import hmac,hashlib,sys; k=open(sys.argv[1]).read().split("=",1)[1].strip().encode(); print(hmac.new(k,sys.argv[2].encode(),hashlib.sha256).hexdigest()[:12])' env_backups/REF_SECRET.audit-key-before-<time> 198.51.100.7
```
and search the audit log for `host` followed by the 12 characters. Delete the sealed file only if those entries never
need to be matched again.

### An administrator is not offered in a "Send to" list

The administrator has switched Peace of mind on, so they are in no list (by design). A finding sent to them anyway is
refused, and the audit log records **Recipient refused**. Ask them to switch Peace of mind off, or send it to someone
else.

### Peace of mind does not switch on

Findings are waiting on you. The Admin page names each by number and title (for example "#12 Made-up beacon review").
Hand each one on (Findings), then switch Peace of mind on. The audit log records each refusal as **Peace of mind
refused**.

## The checks

### A test stops with "REFUSED: MONGO_PORT is 27017 ... See "Two switches for the test suite" in docs/OPERATIONS.md."

The full message: "REFUSED: MONGO_PORT is 27017 (MongoDB's standard port, where a live database usually runs):
refused. Set LG_TEST_SYSTEM=1 only on a machine that holds no live data. See "Two switches for the test suite" in
docs/OPERATIONS.md." The same refusal names `LG_PORT` for the platform's standard web port 5000 or second port 5001, and
a port read from an installed platform's own `.env` (`platform/.env`, `database/.env`, the pipeline's `.env`) counts as
live whatever its number. The suite never connects to those standard ports otherwise, so it cannot touch live data by
mistake. A refused port counts as a FAILED check (exit 3), not a skip.

- On a test machine with no live data (made-up data only): set `LG_TEST_SYSTEM=1` for the run, or give the test system's
  port in the environment of the run (`MONGO_PORT=<your port>`, `LG_PORT=<your port>`), and run it again.
- On a live server: do not run the test suite there at all. Never set `LG_TEST_SYSTEM=1` on a live server.
- After an update, the go-live check sets `LG_LIVE_READONLY=1` itself, never set by hand: a check not on its short
  read-only list refuses (the honoured ones: `check_field_classes.py`, `check_never_mask.py`,
  `check_front_door_not_local.py`) ([OPERATIONS.md, Two switches for the test suite](OPERATIONS.md#two-switches-for-the-test-suite)).

`tools/check_reports.py` and `tools/malpedia_check.py` are not refused: they ask this installation's own service. When
`MONGO_HOST` and `MONGO_PORT`, or `LG_PORT`, are not set at all, the check says SKIPPED and exits 77, which a release
run (`LG_NO_SKIP=1`) counts as a failure. Set them to a test database or a test service's port, never a live one.

### The security self-test stops with "REFUSED: the security self-test writes to the service it tests ... Set LG_LIVE_RETEST=1"

The self-test (`security_testing/security_retest.py`) creates and removes its own test accounts, signs in and out, and
writes audit entries, so it runs only on purpose. In the platform folder:
`LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py` (or `--live`). The installer's last step and
the go-live check set the switch themselves
([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).

### A check says "SKIPPED: not asking https://127.0.0.1:<your port>"

Checks that ask the running service (`tests/lgauth.py`) ask only this installation's own service: the address named for
the run (`LG_PORT`, `LG_BASE`, `LG_SIGNED_OUT_BASE` or `LG_BROWSER_BASE`), or a service that accepts its automation key
(`data/automation.key`). Run from the installation's own folder, or name the address, for example
`LG_PORT=<your port> .venv/bin/python tests/check_signed_out.py`. With `LG_NO_SKIP=1` this counts as a failure.

### A row FAILED with "compared nothing (its last line says 0 of 0)"

A check that compared nothing does not pass. `check_past_days`, `verify_replayed`, `verify_totals` and
`verify_beacon_decode` stop with exit 77 when the data gave them nothing, and the suite fails any row whose last line
says 0 of 0. Load reports for the days the check reads, then run it again.

### The fresh check ("confirm it is you") is asked although LG_STEPUP_TESTS_OFF=1 is set

`LG_STEPUP_TESTS_OFF` is not read. Nothing turns the fresh check off on a running service. Remove the line from `.env`.

### `tests/run_admin_db_tests.sh` fails at once

It needs the MongoDB administrator account in `/etc/looking-glass/mongo-admin.env` (read once with sudo) and the
pipeline's folder beside the platform. A skipped part, or no pipeline folder, fails it
([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).
