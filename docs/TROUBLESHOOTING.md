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
| Update: "the installed files are not exactly any of the newest signed releases" | A server installed from a release file becomes a git checkout on its first update only when every file is the release's. The file changed here is named: put it back, or install the new release file by hand, then `deploy/update.sh --units-only` |
| Update: "…/.lg-adopt.git is there and was not made by an update" | A run stopped while it made the checkout, before it marked its folder: remove the folder `.lg-adopt.git` beside `platform/`, then update again |
| Update on a server from a release file: "not a git checkout" | Its release is older than the update that makes the checkout: install the current release file by hand once, then `deploy/update.sh --units-only`; later updates work from Settings |
| The service does not start | `journalctl -u looking-glass -n 50`; usually `.env` (MongoDB address or account) or a path in the service file. A line `Looking Glass not started:` is the start check: see [Skipped due to exec condition](#skipped-due-to-exec-condition) |
| Pages load but show no data | The database has no reports for the replay day yet: check the pipeline (`shadowserver status`), and `tools/diagnose_reports.py` |
| `cannot schedule new futures after interpreter shutdown` in the log | Written while the service stops or restarts (an update, a reload); nothing is lost. Check that it started again: `systemctl status looking-glass` |

### After `git pull`, the service restarts every few seconds

**What you see.** `systemctl status looking-glass` shows `activating (auto-restart)` with exit status 3, again every
few seconds.

**Why.** A `git pull` on its own is not an update: the new code needs the libraries its locks name.

**Fix.** In the platform folder, as Looking Glass's user: `deploy/update_libraries.sh`, then `deploy/reload.sh`
([Updating](INSTALLATION.md#updating)).

### `git pull` stopped with "untracked working tree files would be overwritten by merge: platform/deploy/looking-glass-unusual.timer"

Run `git pull` again. The update of 30 November 2026 no longer ships that file, so the pull goes through. The timer
kept running all the while. If the pull names that file as a local change instead (you ran
`deploy/unusual_timer.sh install` after the update of 28 November), run
`git checkout -- deploy/looking-glass-unusual.timer` in the platform folder, then `git pull`.

### A library file does not match

The installation or the update stops with "Nothing was changed" and names the library. What happens and where it is
recorded: [When a library file does not match](INSTALLATION.md#when-a-library-file-does-not-match). Report the file
as [Reporting suspected library files](INSTALLATION.md#reporting-suspected-library-files) says.

### "The download failed for" a library, or "Your connection is slow"

**What you see.** The installer says `Your connection is slow (22 KB/s); this step may take about 6 minutes. Nothing
is stuck.`, or a line such as `cryptography 50.0.2: the download failed (Read timed out.); retrying (1 of 3)`, and
it may stop with `The download failed for: cryptography 50.0.2 (PyPI: Read timed out.) ... Nothing was changed.`

**Why.** The connection brought too little, or stopped, while a library downloaded (another download at the same
time, such as Ubuntu's automatic updates, makes it slower). The file itself is fine: a file that arrives and does not
match the lock is said differently ([A library file does not match](#a-library-file-does-not-match)).

**What to do.** Nothing, while it says it is slow: the live line shows the file still arriving. If it stopped, wait
until the connection is steadier (or Ubuntu's automatic update has finished: `pgrep -af 'bin/unattended-upgrade( |$)'`
shows nothing), then run `./install.sh` again. Nothing was changed, and what was already set up (MongoDB, its user, your
answers) is found and kept. [On a slow connection](INSTALLATION.md#on-a-slow-connection) explains the live line and
the retries.

### The uninstaller's windows look broken, or the keys do nothing

**What you see.** `./uninstall.sh` draws its windows with stray characters or lines out of place, or the arrow keys
and Enter do not move between **Go ahead** and **Cancel**.

**Why.** The terminal (or a tool in between, such as some web consoles) does not handle `whiptail`'s windows.

**What to do.** Press Esc or choose **Cancel** (or **Keep it**): nothing is changed. Then run it in a normal terminal,
or ask for the text questions instead: `TERM=dumb ./uninstall.sh` (with the same options). The questions and the typed
words are the same in both. A word typed wrong keeps the data and stops before anything is changed
([Uninstalling](INSTALLATION.md#uninstalling)).

### No pattern day yet

**What you see.** The Organisational patterns card says "No pattern day yet: the detection has not run on this
installation.", and its Looking Glass asks tab says "No asks yet". An administrator also sees the step below there.

**Why.** The organisational patterns worker (`hostpat_worker.py`) runs every hour from its own timer, and the timer
is not installed or has not run yet. `deploy/install.sh` and `deploy/update.sh` set it up (`deploy/service_unit.py
install --all` adds every missing unit), but a unit needs your sudo password, so an update from Settings, an install
whose last step did not run, or `LG_SKIP_UNITS` in `.env` leaves it out.

**What to do.** Once, in the platform folder, as the installation's user:

```bash
deploy/update.sh --units-only          # adds the missing timer (one sudo), starts it, then health
deploy/hostpat_timer.sh status         # installed, and its last run
deploy/hostpat_timer.sh run            # optional: the first run now, through its service (asks for sudo)
```

If `hostpat` is in `LG_SKIP_UNITS`, take it out first, or install it yourself: `sudo deploy/hostpat_timer.sh install`.

The first run reads every kept report day, so it takes longer than the daily ones. The card fills in after it.
[Updating](INSTALLATION.md#updating) says the same for every update.

**"The asks list and the day file differ: reload after the next run."** The asks list was written by a run before the
day file was written again; the next run writes both. **"The list changed since the page drew it."** A run wrote a new
Abnormal issue count list after the page was opened: reload the page and choose the rows again.

### A worker's files belong to root

**What you see.** A page that reads a worker's results stays empty or says it cannot read them (Organisational
patterns, Unusual activity, Connectors), although the worker ran. `ls -l data/hostpat` (or `data/unusual`) shows
files owned by `root`.

**Why.** An older release's `deploy/hostpat_timer.sh run` (and `unusual_timer.sh run`, `connectors_timer.sh run`)
started the worker in your own shell. Run with sudo, the worker ran as root and wrote its files as root, mode 0600,
which the service cannot read. From this release, `run` starts the worker's own service instead
(`systemctl start --wait`): it runs as the installation's user, in its sandbox, also when you use sudo.

**What to do.** Once, in the platform folder, give the files back to the installation's user (the folder's owner),
then run the worker again through its service:

```bash
sudo chown -R "$(stat -c %U .)": data/hostpat   # or data/unusual; Looking Glass never does this by itself
deploy/hostpat_timer.sh run                     # through its service, as the installation's user
```

### A timer is not running

**What you see.** `deploy/service_unit.py health` says `ERROR <service>-hostpat.timer: not active` (or `not enabled`,
or `no next run`), or a timer script's `install` ended with `WARNING: ... is not running` and exit 6.

**Why.** The timer was stopped or disabled after its install (`systemctl stop`, `disable`), or systemd could not
start it. Its worker then never runs. A timer whose worker is running at that moment is not this: systemd gives it no
next run until the run ends (the first run starts at once after `enable --now`), and health says `next run after the
run going now`.

**What to do.** In the platform folder:

```bash
sudo systemctl enable --now looking-glass-hostpat.timer   # your service's name in place of looking-glass
deploy/service_unit.py health                             # ok, with its next run
```

### A worker is not installed

**What you see.** The bell (administrators) has a note "The organisational patterns worker is not installed" (or the
unusual-activity worker, or the update helper), with a command.

**Why.** This release ships the worker, but its unit files are not on this server, so it never runs.
`deploy/service_unit.py install --all` updates unit files that are already installed and never adds one. The note is
not shown for the connectors worker (only installations that send to OpenCTI or MISP need it) or where the web
service itself is not run by systemd.

**What to do.** Once, in the platform folder, the command the note names, then its status:

```bash
sudo deploy/hostpat_timer.sh install    # the organisational patterns worker
sudo deploy/unusual_timer.sh install    # the unusual-activity worker
sudo deploy/update_helper.sh install    # the update helper (Settings → Update)
deploy/hostpat_timer.sh status          # installed, and when it runs next (the same for the others)
```

The note goes away once both unit files are installed. After a restart the bell also says when a worker has not
run by its time (for the patterns worker: an hour, plus up to 5 minutes, plus 10 minutes; with the older daily timer, 06:00 UTC plus up to 30 minutes plus 10 minutes); then check its
timer with `systemctl list-timers` and the name the bell gives.

### Skipped due to exec condition

**What you see.** Looking Glass (or one of its workers, or the update helper) does not run. `systemctl status
looking-glass` shows `inactive (dead)`, and the journal (`journalctl -u looking-glass -n 20`) holds:

```
looking-glass.service: Skipped due to 'exec-condition'.
Condition check resulted in looking-glass.service being skipped.
```

with, just above them, one line from Looking Glass's start check that begins `Looking Glass not started:`.
`deploy/service_unit.py health`, `deploy/reload.sh`, the installer and Settings → Update name it as an ERROR:
"skipped due to exec condition". systemd does not try again by itself (`NRestarts=0`), and `systemctl start` still
returns success, so look at the state, not at that command's answer.

**Why.** Before every start, each Looking Glass unit runs `deploy/verify_install.py --links-only`. It refuses the start
when it finds, outside the data folders (`data/`, `logs/`, `backups/` and the pipeline's report copies), any of:

- a symbolic link, with any name, at any depth, the libraries in `.venv/` and `.venvs/` included (a link there may
  stay inside its own environment, or lead to a system file such as `/usr/bin/python3`);
- a file with a second name (a hard link);
- an entry that is neither a file nor a folder (a named pipe, a socket, a device);
- a certificate link `data/tls/cert.pem`, `key.pem`, `chain.pem` or `fullchain.pem` that does not lead to a file owned
  by root under `/etc/letsencrypt/live/` or `/etc/letsencrypt/archive/`, in folders only root may change, and that the
  service's account cannot write (the private key: no group or other account may write it).

Python, the web server and the templates would read code through such an entry, from wherever it leads.

**Fix.** The `Looking Glass not started:` line names the entry and the command that moves it aside, for example:

```bash
python3 deploy/verify_install.py --folder <platform folder> --part platform --quarantine <path>
```

Run it in the Looking Glass folder as the installation's user. It moves the entry to `backups/quarantine-<time>/`
(a link is taken out and its target written in `moved.log`; nothing it points to is touched). If the release ships a
file at that path, put it back with `git checkout <tag> -- platform/<path>`. Then start Looking Glass
(`sudo systemctl start looking-glass`) and check with `deploy/service_unit.py health`. To see every entry at once:
`python3 deploy/verify_install.py --links-only`.

A symbolic link inside a data folder does not stop the start: it is one line in the journal, an entry in the audit log
and an alert in the administrators' bell. Look at who made it, and move it aside the same way if it is not yours.

### Looking Glass does not start: "HIGH: platform/<name>: a folder '<name>' at the top that the release does not ship"

Before every start (and before each pipeline run) Looking Glass looks at the top of its folders. A folder there that
the release does not ship and that Python would import (named like a standard or installed module such as `json` or
`flask`, or holding a `.py` file or an `__init__.py`), or a `.py`, `.so` or `.pth` file the release does not ship,
stops the start: Python would load it before any other check runs. Move it aside with the command in the message
(`deploy/verify_install.py --quarantine`), then start Looking Glass again. Any other unlisted entry at the top is only
named, and the start goes on.

### Looking Glass does not start: "HIGH: platform/secrets/__init__.py: Python inside secrets/, a data folder at the top"

The folders Looking Glass keeps its data in (`data/`, `secrets/`, `shared/`, `logs/`, `backups/`, `env_backups/`,
and the pipeline's report folders) hold no code. Python looks for modules in the Looking Glass folder first, so a
Python file directly inside one of them, most of all `secrets/__init__.py`, would be loaded in place of a module of the
same name. Such a file (`.py`, `.pyc`, `.so`, `.pth`, or a `__pycache__` folder there) stops the start and is HIGH in
the code check. The same goes for a file in `deploy/`, `manage/`, `tools/`, `tests/` or `security_testing/` (the
pipeline's `bin/` and `tests/`) named like a module Python imports (`json.py`, `os.py`...): the scripts there run with
their own folder first on the import path. Move it aside with the command in the message
(`deploy/verify_install.py --quarantine <path>`), then start Looking Glass again. Files deeper inside a data folder
(`data/<folder>/x.py`) are not looked at.

### The start check names entries as HIGH but did not stop Looking Glass

The start check stops Looking Glass only when the release's lists describe the code that is there. When the lists are
missing, cannot be read, or do not match the code (an update that stopped between the code and the lists, or lists
older or newer than the code), it stops nothing: a release never refuses its own modules. It then names what it would
have stopped as HIGH, with that reason. Run `platform/deploy/verify_install.py` to see the difference, and the update
or the guided installer again to put the lists and the code back together.

### The web address shows "This service is not available just now; the administrator has been told"

The page in front of Looking Glass (Caddy) shows this one line whenever Looking Glass does not answer; it never says
why, and it does not name Looking Glass, so the public page gives nothing away about what runs behind it. The reason
is in the journal (`journalctl -u looking-glass`) and, once Looking Glass runs again, in the administrators' bell
("Looking Glass was stopped at its start by the code check"). When the start check stopped it, the journal line
names the entry and the command that moves it aside.

### A page says "The report database cannot be read just now"

Looking Glass could not read MongoDB: it is stopped, cannot be reached, or refuses the account in `platform/.env`.
The page and the API answer only this line (503); the reason is in the journal (`journalctl -u looking-glass`,
the line "Report database unavailable: ...", at most once a minute): either "MongoDB refuses the account in
platform/.env (MONGO_USER / MONGO_PASSWORD / MONGO_AUTH_SOURCE)" or "MongoDB at <host>:<port> (<how it is
reached>) cannot be reached". Run `platform/tools/envcheck.sh`: it says whether MongoDB at `MONGO_HOST` /
`MONGO_PORT` answers (it does not try the account).

### A page says "The people codes cannot be read just now"

The installation's key for the people codes, `data/person_code.key`, is damaged: shorter than a key, or it cannot be
read. Pages and actions that need a person's code (the map's pins, Findings and sending a finding, Notes) answer only
this line (503) and nothing is sent; the line names no file. The administrators' bell names the file and how to mend
it: "The key for the people codes is damaged" when it is shorter than a key (remove it and restart), "The key for the
people codes cannot be read" when it cannot be read, with the kind of error (a folder in its place, or no permission
for the service's account: make it a file that account can read). An unreadable key also writes an error line in the
journal, at most once a minute. Neither names anything of the key itself. See also the caution on
`data/person_code.key` in docs/OPERATIONS.md (Backups).

### Settings, Update says "Not updated: <release> would not start here, because of what Python would import"

The update looked at the top of the platform's and the pipeline's folders against the new release's file lists before
changing anything. An entry there that the new release does not ship and Python would import (a folder such as
`json/`, a folder holding Python code, or a `.py`, `.so` or `.pth` file of your own) would stop Looking Glass at its
next start, so the update was refused and nothing was changed. The message names each entry and the command that moves
it aside (`deploy/verify_install.py --quarantine <name>`, a whole folder included; nothing is deleted, the moved files
are listed with their SHA-256 in `backups/quarantine-<time>/moved.log`). Move each, or move your own scripts out of the
Looking Glass folder, then update again. The guided installer does the same check before it changes anything.

### A unit file is out of date

**What you see.** After an update, the update's output, the bell or Security → Service files names one or more
Looking Glass unit files as out of date.

**Why.** An update cannot copy unit files into the system without your sudo password.

**Fix.** In the platform folder, as the installation's user: `deploy/service_unit.py install --all` (add `--dry-run`
first to only see the changes). It asks once for sudo, keeps the old files in `backups/service-<time>/`, reloads
systemd and restarts what changed. Then `deploy/service_unit.py health`. While they differ, the bell says so again every
day.

### The bell says "The daily code check found no release lists: not checked"

The daily code check compares every code file with the lists that come with each release (`.release_files`,
`.release_files_history` and `.release_fingerprints`, in the platform's folder and in the database pipeline's folder).
This folder has none, so nothing was compared. It happens when Looking Glass was copied in place rather than installed
or updated from a release, or when the release installed is older than r91. The item comes back every day until the
lists are there. Fix: update from a release (Settings, Update, or the guided installer), then run
`platform/deploy/verify_install.py --fetch` in the Looking Glass folder to compare with the signed release.

The code check covers platform/ and the pipeline; the installer scripts at the top of the folder are not checked:
compare them with the release before running them again.

### The bell says "HIGH: code the release does not ship, where Python imports or the web server serves"

The daily code check found a folder or file at the top of the platform's or the pipeline's folder, or a file under
`static/`, that the release does not ship. Python looks for modules in those folders first and the web server serves
`static/`, so it is reported as HIGH and cannot be kept as yours. Move it to quarantine (Security, Code check, gives
the command), then run `platform/deploy/verify_install.py --fetch`. The folders Looking Glass itself uses there (data,
logs, backups, the report folders, the library folders and the code folders) are named in `deploy/stale_files.py`
(TOP_NAMED), each with its reason; a Python file or an executable file in `docs/` is still reported.

### "HIGH: compiled Python beside the code"

Every Looking Glass service keeps its compiled Python in a private folder of its own on `/run`, emptied at each start,
and the pipeline's run keeps it in `logs/.pycache`, emptied at each run. A `__pycache__` folder or a `.pyc` file inside
the code folders was made by something else (for example a Python command run by hand in the folder) and is never read
by Looking Glass. The daily code check and `deploy/verify_install.py` list each one; the next update moves them to
`backups/compiled-<time>/` (never deleted). To clear them now, run the update, or move them aside yourself.

**"Compiled Python beside the code" in the bell after a start.** Looking Glass was started outside its service unit
(for example `python app.py` from a terminal). The code check reports the files as one audit entry and one bell item,
with the count and the first paths. Move the files aside (Security, Code check: **Mark all N compiled files to move**,
then the command in the box above the list, the dry run first), then start it with `sudo systemctl restart looking-glass`.

### Code check: files marked "not ours" do not leave the list

Marking a file only records the decision: the service cannot move its own code. The box above the list, **N files
marked, waiting to be moved.**, gives the command. Run it on the server as the installation's user, first with
`--dry-run`, then without. Moved files leave the list on their own; a file changed since it was marked is left where it
is and named.

### Code check: a file landed on this server is still HIGH

A file in `live_edits/ADDED` folds into **N files added here for the next release** only when its line carries the
SHA-256 it was landed with and the file still has that SHA-256. The row says **Listed in ADDED, but not as it was
landed** when the line has no hash, or the file changed since. Also check that `live_edits/ADDED` belongs to the
installation's user and is not writable by group or others: otherwise its hashes are not used. The format is in
[OPERATIONS.md, the code check](OPERATIONS.md#the-code-check-security--code-check).

### verify_install.py says "not compared: tools/release_root/ ..."

The folder holds `tools/release_root`, so it is a maintainer's working copy (where releases are made). It is checked
like any installation. Only the maintainer's own paths are left out, each named with its reason: everything under
`tools/release_root/`, the files in `tools/` and `tests/` that the release does not list, and the files the working
copy's own `.maintainer_paths` names. A file the release lists is compared wherever it is, a shipped tool or test
included.

### MongoDB certificate

The messages come from the guided installer, Settings → Update, the pipeline log, and the "MongoDB certificate" alerts
in the bell. `python3 platform/deploy/mongo_tls_check.py` shows the same messages. A rule that stops stops the
installer's step, the update (before it changes anything), the pipeline's run and the daily check; a warning lets
everything go on and is shown in the bell every day until it is fixed. The settings:
[CONFIGURATION.md, Database](CONFIGURATION.md#database).

| Message | Stops or warns | Fix |
|---|---|---|
| MongoDB at ... is on another computer and MONGO_TLS is off | Stops | Turn on TLS on the MongoDB server (`net.tls` in mongod.conf) and set `MONGO_TLS=1` and `MONGO_TLS_CA_FILE` in `.env`. Only on a link you trust: `MONGO_ALLOW_PLAINTEXT=1` |
| MONGO_ALLOW_PLAINTEXT=1: the MongoDB account's password and every report cross the network ... unencrypted | Warns | Turn on TLS on the server, set `MONGO_TLS=1` and `MONGO_TLS_CA_FILE`, and take `MONGO_ALLOW_PLAINTEXT` out of `.env` |
| MongoDB at ... cannot be reached over TLS | Stops | Check that mongod runs with `net.tls.mode: requireTLS` on that port and that the firewall lets this computer in |
| the server's certificate does not verify against ... | Stops | Put the certificate that signed the server's certificate in `MONGO_TLS_CA_FILE`. For a self-signed one, that is the server's certificate itself, without its key |
| the server's certificate does not name ... | Stops | Make the server's certificate again with `subjectAltName=IP:<address>` (an address) or `DNS:<name>` (a name), or set `MONGO_HOST` to a name or address it holds |
| the ... certificate expired on ... | Stops | Make a new certificate and put it in place: the server's in mongod.conf, the CA's in `MONGO_TLS_CA_FILE`, the client's in `MONGO_TLS_CERT_KEY_FILE`. Restart mongod or Looking Glass |
| the ... certificate is not valid yet | Stops | Check the clock on both computers, or make the certificate again with a start date in the past |
| the ... certificate expires in N day(s) | Warns | Renew it before then, as above |
| the ... key is too weak | Warns | Make the certificate again with RSA 2048 bits or more (`-newkey rsa:3072`) or EC P-256 (`-newkey ec -pkeyopt ec_paramgen_curve:P-256`) |
| MONGO_TLS_CA_FILE ... holds a private key | Warns | Take the key out of the file (keep only the `BEGIN CERTIFICATE` blocks), then run `platform/deploy/service_unit.py install --all`. Until then the services use a copy holding only the certificates. If the key was copied to other computers, make a new key and certificate |
| the certificates in MONGO_TLS_CA_FILE ... changed since the copy ... was made | Warns | Run `platform/deploy/service_unit.py install --all`; better, split the file first |
| MONGO_TLS_CA_FILE ... does not hold certificates that can be read | Stops | Put the CA certificate, or the server's self-signed certificate, in it as PEM |
| MONGO_TLS_CA_FILE ... cannot be read | Stops | Make it readable by the service's user (it holds only public certificates) |
| MONGO_TLS_CERT_KEY_FILE ... has mode ...; it is not used | Stops | `chmod 600 <file>; chown <service user> <file>`, then update or run again |
| MONGO_TLS_CERT_KEY_FILE ... is owned by ..., not by ...; it is not used | Stops | `chmod 600 <file>; chown <service user> <file>`, then update or run again |
| the private key in MONGO_TLS_CERT_KEY_FILE ... does not belong to the client certificate in it | Stops | Put the client certificate together with its own private key in the file |
| MONGO_TLS_CERT_KEY_FILE ... holds no private key / no client certificate | Stops | Put the client certificate and its private key in this one PEM file |
| the private key in MONGO_TLS_CERT_KEY_FILE ... is protected by a passphrase | Stops | Store the key without a passphrase (`openssl pkey -in <file> -out <new file>`), add the certificate, set mode 600 |
| REFUSED: the certificates-only copy of ... was not written | Stops `install --all` | The CA file must be a regular file (not a link or a pipe), at most 1 MiB, holding PEM certificates |

## Sign-in and passkeys

| What you see | Cause and fix |
|---|---|
| "Unknown host name" (400) | The name in the address bar is not allowed: add it to `ALLOWED_HOSTS` (or `*` for any name) |
| "Looking Glass is not available from your network" (403) | `ACCESS_MODE` is `local`, or the address is not in `VIEWER_NETWORKS` |
| The sign-in page says the connection is not encrypted | Other computers must use HTTPS ([INSTALLATION.md](INSTALLATION.md), A8 / B5) |
| Authenticator: "illegal character" | Type the key without spaces |
| Two-step set-up: no QR code; the service log says "…qrcode-generator-1.4.4.min.js is not the file it was pinned as (sha384)" | The library shipped in `static/js/vendor/` was changed. Put the release's file back (Security → Code check names it), then `deploy/reload.sh`. Never replace it with another copy: its hash is pinned |
| The code is always "wrong" | The phone's clock is off: turn on automatic time |
| "Too many failed attempts" | Wait until the lock ends (`LOGIN_ACCOUNT_LOCK_MIN`, 15 minutes by default; wrong authenticator codes: the `LOGIN_CODE_WINDOW_MIN` window), or ask an administrator to lift it on Admin → Locked sign-ins. Locks are kept across restarts ([CONFIGURATION.md](CONFIGURATION.md#access-and-security)) |
| Signed out unexpectedly | Idle or maximum time reached, password changed, or the session was used from another address or browser |

### Everyone is asked for passkeys: "Passkeys need the site's host name, not an IP address"

The release of 2026-11-25 asked for passkeys on every installation set to `ACCESS_MODE=public`. Later releases ask for
them only on a public installation with Caddy in front for a domain, so after updating such an installation signs in
with the authenticator code again (Security → Sign-in check: Authenticator code). When nobody can sign in,
set `SIGNIN_CHECK=code` in the platform's `.env`, then `deploy/reload.sh`. If the installation serves your internal
network, also set these two lines in `.env`, then run `deploy/reload.sh`:

```
ACCESS_MODE=private
VIEWER_NETWORKS=internal
```

`internal` means any computer on your internal network (private addresses only), never the internet. Before
19 November the installer had no such choice, so `public` was the way to let a whole office network in.

## HTTPS and Caddy

### The bell says "This internal installation has no Caddy in front"

Nothing is broken. Put Caddy in front once, on the server, in the platform folder: `sudo deploy/caddy_front.sh adopt`
([Caddy in front of a running installation](INSTALLATION.md#b4c-caddy-in-front-of-a-running-installation-security)).

### `sudo deploy/caddy_front.sh adopt` answers with nothing at all

Your platform's `.env` has no `LG_SERVICE` line (installations made before the installer wrote it), and adopt took a
helper job for the web service. Add the line, as Looking Glass's user in the platform folder, then run adopt again:
`grep -q '^LG_SERVICE=' .env || echo 'LG_SERVICE=looking-glass' >> .env` (your service's name, if you changed it).

### With Caddy in front, pages load slowly, blank or half drawn, then work again a few minutes later

Caddy opened as many connections to Looking Glass as a page's requests asked for, more than its threads, and new
requests then waited for minutes. `deploy/caddy_front.sh` now writes a limit (`max_conns_per_host`) into the
Caddyfile. On a Caddyfile written by an older release, add the limit yourself (each line is added only once, so running it again changes nothing):

```bash
sudo cp -p /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-cap
grep -q 'max_conns_per_host' /etc/caddy/Caddyfile || sudo sed -i '/tls_server_name /a\			max_conns_per_host 6' /etc/caddy/Caddyfile
grep -q 'keepalive_idle_conns_per_host' /etc/caddy/Caddyfile || sudo sed -i '/max_conns_per_host 6/a\			keepalive_idle_conns_per_host 6' /etc/caddy/Caddyfile
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile && sudo systemctl restart caddy
```

`deploy/caddy_front.sh sync` or `setup` writes the Caddyfile again; a release that writes the limit itself keeps it.

### Every page says only "Bad Request.", and the journal says a request "did not carry X-Forwarded-For"

With `TRUST_PROXY=1` (Looking Glass behind a reverse proxy), a request from this computer to `<your port>` that does
not say who the visitor is gets a plain 400 page: without that header every visitor would look like the server
itself. The page names nothing, on purpose; the journal (`journalctl -u looking-glass`, your service's name) says
what to fix, once every 10 minutes:

- **Through the proxy:** the proxy must send `X-Forwarded-For`. Caddy does by itself; for nginx keep the
  `proxy_set_header X-Forwarded-For` line ([HTTPS with a reverse proxy](INSTALLATION.md)).
- **A program or script on this computer that calls `<your port>` directly:** have it send
  `X-Forwarded-For: 127.0.0.1`, as the platform's own tools and checks do.
- **An SSH tunnel to `<your port>`:** it carries no such header; use the proxy's address instead.

`/healthz` answers without the header, so the service checks keep working.

### Typing `http://` shows "Client sent an HTTP request to an HTTPS server"

**What you see:** the address typed with `http://` instead of `https://` shows that one line instead of the page.

**Why:** Caddy was set up by an earlier release. Since 2026-12-11 Looking Glass's Caddyfile sends an `http://`
request on the HTTPS port to the same address with `https://` (the path kept), but an update cannot rewrite Caddy's
configuration without your sudo password.

**What to do:** in the platform folder, `sudo deploy/caddy_front.sh update`. It writes the Caddyfile as this release
does (the old one is put back if a step fails) and reloads Caddy; people keep the same address and certificate. Then
`http://<your address>:<your port>` opens the `https://` page. Without Caddy in front, Looking Glass's own port
answers `https://` only.

### The certificate no longer matches this computer's address

The bell warns administrators when this computer's address no longer matches the self-signed certificate or
MongoDB's listening address (`MONGO_BIND`), and says how to fix it. For the certificate:
`cd platform && deploy/make_tls_cert.sh <the name or address people use>`
([When the server's address changes](OPERATIONS.md#when-the-servers-address-changes)).

## Pipeline, mail and the database

### A report is listed as "not processed yet"

Usually it has no `filename` index. Create one (with an administrator account) in `mongosh`:

```js
use shadowserver
db.<collection>.createIndex({ filename: 1 })
```

The pipeline creates these indexes for every report it loads.

### "Loaded <day>: 0 events" in the journal

**What you see.** The service's journal shows `Loaded <day>: 0 events from 0 collections` for the replay day or the day
after it.

**Why.** That day's report files are not in MongoDB yet (or none of their rows is in your constituency). The day is
loaded once; after that it is only checked every minute, and loaded again as soon as MongoDB counts rows for it. Older
versions loaded it again every minute, all night.

**Fix.** Nothing to do while the pipeline has not delivered that day. If the line keeps repeating every minute after
an update, the update did not finish: run the update again. If the day stays empty after the report should have
arrived, look at the pipeline's journal.

### The mailbox check

`.venv/bin/python shadowserver_pipeline.py --test-mail` and `shadowserver check`
([MAIL_SETUP.md, Checking it](MAIL_SETUP.md#checking-it)) answer with one of these when something is wrong:

| Message | Fix |
|---|---|
| `login refused ... (Gmail needs an app password ...)` | use an app password ([MAIL_SETUP.md](MAIL_SETUP.md), A), not the account password |
| `Microsoft refused the app ... Value, not its Secret ID` | copy the secret's Value again |
| `... the client secret has expired` | create a new secret (C3) and update `MS_CLIENT_SECRET` |
| `... Mail.Read and grant admin consent` | C2, including *Grant admin consent* |
| `... a Conditional Access policy of your tenant blocks this app` (AADSTS53003) | ask the Entra admin to exclude the app from the policy (Conditional Access for workload identities) or to allow this server's public address |
| `... this app has no client secret` (AADSTS700026) | C3: create a client secret |
| `... the tenant ID is wrong` | check `MS_TENANT_ID`: the Directory (tenant) ID, or the organisation's domain |
| `... no app with this client ID in this tenant` | check `MS_CLIENT_ID` (C1) and that tenant and app belong together |
| `Google refused ... domain-wide delegation is missing` | B4 (and wait a few minutes) |
| `certificate of <server> is not trusted` | the server's certificate is self-signed: `IMAP_VERIFY_TLS=false` |

### A report run ends with problems where it used to say ok

A run that refused, failed or quarantined a report, could not use the API, or met a CSV whose name is not a report file
name says so on the bell and on Settings → Task monitor. Read what the card lists under **What went wrong** and **To
check**, then rename or remove the files it names, or fix what it says, and the next run loads what it can
([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)).

### Older logs after an unclean stop

After a power cut or a crash, journald may set a damaged journal file aside under a name like
`system@<id>.journal~` in `/var/log/journal/<machine id>/`. `journalctl` does not read such a file by itself. Read it
with `journalctl --file <that file>` (with sudo), for example
`sudo journalctl --file '/var/log/journal/<machine id>/system@<id>.journal~' -u looking-glass`.

## The report feed

The administrators' bell says "A downloaded report feed was refused" with one of the reasons below. The map in use
stays in every case; Settings → Task monitor shows the last read.

Not a problem, no bell: the Services page says "using the release's map; no newer signed map published yet" when
nothing is published at the feed address yet (not found, an empty file, or a copy from before feeds were signed).
Looking Glass keeps the map that shipped with the release and looks again the next day.

| What the bell says | What it means | What to do |
|---|---|---|
| the feed has no signature ... it was published unsigned | a feed naming a newer serial is at the address, but no `report_feed.json.sig` next to it | Do not use that feed. If `REPORT_MAP_FEED_URL` points to your own mirror, copy the `.sig` file too |
| the feed's signature is not an SSH signature | the `.sig` file is something else (an error page from a proxy) | Check a proxy or mirror between this server and the feed address |
| the feed's signature is not good for a key in this release's code | signed with another key, for another purpose, or changed after signing | Do not use that feed. If you use your own mirror (`REPORT_MAP_FEED_URL`), copy both files again, unchanged. After a key change, update Looking Glass to the release that lists the new key |
| the feed's serial is not higher than the one in use | an older or the same feed | Nothing to do if it clears at the next read. If it stays, a mirror is serving an old copy: refresh it |
| the feed was generated earlier than the feed in use | an older feed with a new number | As above: refresh the mirror |
| the generated time is in the future (more than 10 minutes) | this server's clock, or the feed's, is off | Check this server's clock (`timedatectl`; enable time sync) |
| the feed was generated more than 90 days ago | the feed is stale | The map shown is the one in use (the release's copy when no newer feed was taken). Refresh the mirror or wait for the next published feed; updating Looking Glass ships a newer copy |
| OpenSSH is missing / too old | `ssh-keygen` is not at `/usr/bin/ssh-keygen`, or OpenSSH is older than 8.1 | `sudo apt install openssh-client` (Ubuntu 24.04 and later ship a recent one) |
| the signature check did not finish | `ssh-keygen` took longer than 20 seconds | Check the server's load; the next daily read tries again |
| the signature check could not run | `ssh-keygen` could not be started | Check `/usr/bin/ssh-keygen` exists and runs (`/usr/bin/ssh-keygen -?`) |
| the temporary folder for the signature check is inside a data folder | `TMPDIR` points into `data/` | Unset `TMPDIR` for the service (`sudo systemctl edit looking-glass`) |
| too few report types / another format / no serial / no generated time | a signed feed that is not a usable feed | Update Looking Glass; if you run a mirror, copy both files again |
| a newer signed feed is in use (status text) | not an error: the release's shipped copy is older than the feed in use | Nothing to do |

## Connectors

A target whose checks fail, or that failed three runs in a row, is paused, and the bell says why
([When a target pauses](CONNECTORS.md#when-a-target-pauses)). Fix the cause on the platform, then turn the target on
again.

| The message says (in short) | What to do |
|---|---|
| the certificate is not trusted | add your authority's certificate to `CONNECTOR_CA_FILE`, then `deploy/reload.sh` |
| the collection is not known, or its ingester is stopped | OpenCTI: Data → Ingestion → TAXII Push, check the id and start the ingester |
| the key was refused | issue a new key on the platform and use **New key** on the target |
| more rights than Looking Glass needs | MISP: give the user the custom role ([CONNECTORS.md](CONNECTORS.md#setting-up-misp)) |
| the tlp taxonomy is not enabled | MISP: Event Actions → Taxonomies, enable tlp |

### "This target has no usable key: enter it again"

A key stored on Settings → Connectors works only for the address it was stored for. After this update, each target's
key is asked for once more: enter it again with **New key** on the target's card. A key kept in `.env` as
`LG_TARGET_<ID>_KEY` is not affected. Changing a target's address also asks for its key again.

## PDFs and downloads

### A card says Looking Glass could not be reached

The service was restarting or the connection dropped. The card tries again a few times, then offers **Retry**; a
download tries once more on its own. Nothing needs doing on the server unless it keeps happening (then check the
service: [The service](OPERATIONS.md#the-service)).

### A quarterly report is NOT VALID, or a quarterly PDF is not made

What each accuracy check means and what to do: [OPERATIONS.md, The quarterly report and the purge](OPERATIONS.md#the-quarterly-report-and-the-purge).
A report that would need more than `QUARTERLY_PDF_MAX_PAGES` pages (600 by default) is not made and says so.

## Performance and memory

| What you see | Cause and fix |
|---|---|
| The map is blank | Check `MAPBOX_TOKEN` and the browser console; the map needs WebGL 2 (a browser from about 2021 on) |
| Something is blocked by the browser | Set `CSP_REPORT_ONLY=1`, restart, look at the browser console, and set it back to 0 |
| A page is slow on a small server | See [How much memory](INSTALLATION.md#how-much-memory); lower `MGMT_PAST_RECORDS` in `.env` to use less |
| Intel gathered says "decoding skipped (busy)" | The beacon decoder's time for one page (`BEACON_DECODE_REQUEST_BUDGET`) or one count (`BEACON_DECODE_INDEX_BUDGET`) was spent; the rest are decoded at a later look ([CONFIGURATION.md](CONFIGURATION.md#advanced)) |

### Memory grows slowly over weeks

**What you see.** The service's memory keeps rising over days or weeks of running.

**Why.** Long-lived lists have caps, set in `.env` with generous defaults: `COMBO_HELD_MAX`, `AUDIT_CACHE_ARCHIVES`,
`GEO_CACHE_MAX`, `FINDING_WATCH_KEEP`, `TASK_MONITOR_USERS_MAX`, `BEACON_KEEP_MAX`, `BEACON_KEEP_DAYS`,
`COPY_LIMIT_PEOPLE_MAX`, `CVE_CACHE_MAX_ENTRIES` (see [Configuration](CONFIGURATION.md#advanced)). The days in memory
themselves are the largest part.

**Fix.** Lower the cap that fits your installation in `.env` and restart the service.

### The copy limit of a person seems to start again early

**What you see.** A person who reached "At most 30 copies a minute" or the daily copy limit can copy again sooner
than expected, on an installation where very many accounts copy or trace on the same day.

**Why.** The copy and Trace a leak limits keep count for at most `COPY_LIMIT_PEOPLE_MAX` people at once (default
10,000). Past it, the people whose last copy or trace is oldest are let go first, and their counts start again.
Every copy is still recorded and sealed, and every copy and trace is still in the audit log.

**Fix.** Set `COPY_LIMIT_PEOPLE_MAX` in `.env` above the number of accounts that copy or trace in one day, and restart
the service.

### Intel gathered is slower the first time after a long pause

**What you see.** After weeks without use, the first count of an older day takes longer, and
`data/beacon_summaries.json` is smaller than before.

**Why.** A decoded beacon answer nobody asked for in `BEACON_KEEP_DAYS` days (default 120) is let go, and past
`BEACON_KEEP_MAX` answers the ones asked for longest ago go first. A request line whose answer was let go is decoded
again when it turns up, and kept again.

**Fix.** Nothing to do. For an installation that often reads days older than four months, raise `BEACON_KEEP_DAYS`.

### An analysis window says "Analysing..." or "Loading the details..." for several seconds

**What you see.** The first time an analysis window is opened after the day was loaded again (the hourly refresh, new
reports), it waits several seconds before its figures or lists show. Opening it again is quick.

**Why.** Each analysis is worked out once per loaded copy of the day, per masking view and per selection, then kept
(see "Analyses kept per day and viewer, and the warm-up" in TECHNICAL_REFERENCE.md). After a reload the first person
asking pays for the working out. The Services "The whole day" analysis (the "Records yesterday" figure) is worked out
ahead by the warm-up for every masking view (hosts shown, masked, and the researchers' masked view with the report
text), so it is ready. Other selections and the map's analyses and their lists are worked out when first asked.

The Intelligence figures (the Executive portal's Intelligence counts) count the last 8 report days in the database:
the latest day again every 2 minutes, an earlier day only when rows were added to its report since it was counted
(see "Intelligence counts" in TECHNICAL_REFERENCE.md). A file of an earlier day that arrives late shows in their
counts within 2 minutes.

**Fix.** Nothing to do: the second opening is served from the kept answer. If a window waits long every time, look
at Settings, Task monitor: the slow requests list (`data/slow_requests.jsonl`, `manage/slow_requests.py`) names the
route, how long it took and how many requests ran at once; a busy computer (other jobs on it) makes the first
working out slower.

### After a restart a card says "being worked out", or a request answers 503

**What you see.** For the first minutes after Looking Glass starts, the Services card on the Definitions page may say "The services
definitions are being worked out", then fill in on its own. A script or tool that asks for `/api/intel/summary`,
`/api/intel/leads` or `/api/kb/services` may get `503` with `{"working": true, ...}` and `Retry-After: 3`.

**Why.** After a start the days are loaded first, then the warm-up works out the heavy counts (Intel gathered, the
services definitions, the sinkholes per report) and the answers people ask for first. Until they are in, a request
is never made to count them itself for minutes: a page that polls gets `202` within 2 s, and a request without
`X-LG-Poll: 1` waits at most `LG_WORK_BOUND_S` (90 s), then gets `503`. That keeps every answer well inside the
reverse proxy's 120 s; an answer cut there shows in the browser as `ERR_HTTP2_PROTOCOL_ERROR`. The service log says
when the warm-up started ("the start-up's day loads are done after ...") and how long each job took. See "After a
start: the warm-up first" in TECHNICAL_REFERENCE.md.

**Fix.** Nothing to do: ask again after a few seconds (`Retry-After`). If it stays so for more than about ten
minutes after a start, look at Settings, Task monitor for a count that failed (its error is named there and in the
service log).

### A services combination code takes several seconds to look up, or every item says "held"

**What you see.** A researcher or a manager looks up a services combination code (`LG-C-...` or `LG-X-...`) and the
answer takes several seconds the first time after a start or a reload of the days; analysts get it at once. Or the
answer lists no item of the code and counts them all as held back.

**Why.** For a viewer who does not see hosts, a services code's items are checked against the services counts over
every day in memory (an item shared by too few hosts is held back). The warm-up works those counts out after each
change of the days in memory (its job "services codes (days in memory)"), so after it a look-up takes milliseconds.
A look-up made before the warm-up has run (the first minutes after a start, while the days load) works them out once
itself. When the counts cannot be had in time (still being worked out past `LG_WORK_BOUND_S`, or the count failed),
the answer holds every item rather than show one it cannot check, and the service log says so, one line per look-up:
"Combination code LG-...: every item held for a viewer who does not see hosts, ...".

**Fix.** Nothing to do: look the code up again after the warm-up's line in the service log ("Warm-up after a change of
the days in memory: ..."). If every item stays held, look at Settings, Task monitor for a services count that failed.

### A service takes about a second longer to start

Each service compiles its Python afresh at every start, into a private folder emptied at each start (see
"HIGH: compiled Python beside the code" above). This is expected.

## Running

### A worker has not checked its sandbox since the restart

**What you see.** An alert in the bell: the unusual-activity worker or the connectors worker has not checked its
sandbox since the restart, with the time it should have run by.

**Why.** Each worker checks its sandbox when its timer starts it (every hour, and every 15 minutes). If it has not run
by its timer's interval plus 10 minutes after the web service started, its timer is probably off.

**Fix.** On the server: `systemctl list-timers looking-glass-unusual.timer looking-glass-connectors.timer`. A timer that
is not listed is installed again with `deploy/unusual_timer.sh install` or `deploy/connectors_timer.sh install` in the
platform folder. The alert goes once the worker has run and checked its sandbox.

### The sandbox self-check failed

**What you see:** a bell alert "The web service is not in its sandbox" (or the unusual-activity worker, the
connectors worker, the update helper), naming what it could reach, for example "list the home's .ssh folder
(allowed)". The service's journal has a line starting `sandbox self-check:` with `FAILED`.

**Why:** the service runs with an older unit file, or one that was changed by hand, so its sandbox is not this
release's.

**What to do:**

1. In the platform's folder, run `deploy/service_unit.py install --all`. It shows each change, asks once for your sudo
   password, keeps the old unit files in `backups/` and restarts what changed.
2. Run `deploy/service_unit.py health` to see every unit's state.
3. The next start of each service checks again; the alert goes once every item is refused. For a worker that runs on a
   timer, that is its next run (or start it now: `sudo systemctl start looking-glass-unusual.service`).
4. If you added lines of your own with `sudo systemctl edit`, look in `/etc/systemd/system/<unit>.d/` for one that
   binds or opens the home folder or the pipeline's folder, and remove it.

### The bell says "Report day <day> is not complete yet" (Start of work)

**What you see:** with a start of work set (Settings > Country), a bell alert for administrators naming the reports
that were not in at the ready time, or far below their usual size; every page still shows the previous day, and the
map says "Yesterday's reports are not complete yet".

**Why:** the new day changes only once every report you received on each of the 7 days before has arrived, and the
pattern pages are built from those reports (with the hourly pattern timer). Shadowserver sometimes delivers a report
later than usual, or the pipeline has not fetched it yet. A report with fewer records than usual never holds the day.

**What to do:** usually nothing: the day changes by itself within about a minute of the report arriving (the pattern
pages within the hour), and at the latest when work starts, saying what is still missing. If a report does not come,
check the pipeline (Settings > Workers: its last run, and the mailbox). If you would rather change day on time with
what is there, choose **Switch on time** under "If yesterday's reports are late": the day then changes at the ready
time and the bell says which reports are still missing until they arrive.

### The bell says "The server's clock looks wrong"

**What you see:** a bell alert for administrators, and the line under Settings > Country > Start of work, saying the
server's clock is not synchronised with network time, or is more than 2 minutes away from the database server's clock
or from the browsers' clocks.

**Why:** the day changes by the server's clock, so a wrong clock moves the ready time for everyone.

**What to do:** turn on network time on the server: `sudo timedatectl set-ntp true`, then `timedatectl status` should
say "System clock synchronized: yes". If the database runs on another computer, do the same there. Looking Glass never
changes a clock itself; the alert goes at its next check (every 10 minutes) once the clocks agree.

### The bell says "The data folder is open to other accounts"

**What you see:** a bell alert for administrators, "The data folder is open to other accounts": `data/` in the
platform folder has a mode more open than 0700 (for example 0755). At the start, the service's journal has a warning
line beginning "data folder" that names the mode and the fix.

**Why:** every account on the computer may then read the accounts, the sessions and the audit log in `data/`.
`deploy/install.sh` makes `data/` 0700, but a `data/` made by hand, by an earlier release or by a copy can be more
open.

**What to do:** in the platform folder, as the installation's account, run `chmod 700 data`. The alert goes once it is
done (the folder is looked at again each time the bell is read); nothing needs a restart. Looking Glass never changes
the mode itself.

### The bell says "N definitions set aside"

A name in Settings / Definitions, saved on this site by an earlier version, looks like an address, a host name, an
e-mail address or a hardware address. It is set aside when the definitions are loaded: not used or shown, never sent
to a connector or put in the quarterly report, and listed in `data/definitions_flagged.json`. The bell item names
each one. Rename each to the threat's or issue's own name on the Definitions page, or remove it.

### The bell says reference files were kept aside

An earlier release kept reference files in `data/` that were changed on this computer. The update kept them in
`data/legacy-reference-<date>/` and no longer reads them: the release's own copies are used. Compare your changes
with the release's copy, and write the ones you still need as this site's definitions on the Definitions page.

### A status code shows as masked (AS-number-only mode)

In this release a bare decimal number (an uptime, a byte count) and a 32-bit hexadecimal code (a Windows status code
such as 0xC0000201) in report text are shown as they are, in every mode, AS numbers only included. A number is
masked only where it stands in a host's place: after `://`, after `@`, after `host=` and the like, or in a field that
holds one host. Such a number is masked on purpose. Dotted IPv4 addresses, IPv6 addresses in every spelling, mapped
addresses, hardware (MAC) addresses and e-mail addresses are masked as before. Why: [SECURITY.md, Numbers in report
text](SECURITY.md#numbers-in-report-text).

### Malware names show "No definition yet" or no ATT&CK techniques

The malware name lists (MISP Galaxy, MITRE ATT&CK and MITRE CTID's KEV to ATT&CK mappings) are not installed: they were skipped at installation, or the
download failed (no internet). From the `platform` folder, see what is there, then download them and schedule the
weekly refresh:
```bash
manage/fetch_offline_names.py --status
manage/fetch_offline_names.py --force --schedule
```
A refused download (invalid, too small, or under 70% of the copy in use) keeps the old copy; the reason is in
`data/names_refresh.log`. The KEV mappings are found through one listing from `api.github.com`, which is not signed
in; GitHub limits such requests per address, so behind an address many computers share the KEV part can fail on its
own while the other lists arrive (the command then ends with "PARTLY DOWNLOADED" and exit code 3). It is tried again
at the next refresh. A name that no source explains still shows "No definition yet": the researchers can
define it on the Research page.

### Host labels changed after an update or restart

Masked pages show `Host 3f9a2c41b07e`-style labels, record references and "Unlisted network" names made with `REF_SECRET` from `.env`. When `REF_SECRET` changes (an update that renews it, or a new value set by hand), every label is new: a link, bookmark, export or PDF from before shows the old label, which no longer opens. Nothing is lost: open the page again or download again. If labels change at every restart, `REF_SECRET` is missing from `.env`: set one (`openssl rand -hex 32`) and restart.

**Audit entries from before the change.** The audit log keeps what it recorded: views and downloads name a
host as `host <12 hex>`, made with the `REF_SECRET` of that time. When the secret is renewed on purpose, its
previous value is kept sealed in `env_backups/REF_SECRET.audit-key-before-<time>` (owner only, hidden from the
web service, inside the encrypted backup). To find an address in entries written before `<time>`, an auditor
or administrator works out its old reference on the server, from the `platform` folder (the key is never shown):
```bash
python3 -I -c 'import hmac,hashlib,sys; k=open(sys.argv[1]).read().split("=",1)[1].strip().encode(); print(hmac.new(k,sys.argv[2].encode(),hashlib.sha256).hexdigest()[:12])' env_backups/REF_SECRET.audit-key-before-<time> 198.51.100.7
```
and searches the audit log for `host` followed by the 12 characters it prints. Delete the sealed file only if
those entries never need to be matched again.

### An administrator is not offered in a "Send to" list

The administrator has switched Peace of mind on: they have stepped out of the work, so they are in no list. This is by
design. A finding sent to them anyway (picked before Peace of mind went on) is refused when it is sent, and the audit
log records **Recipient refused**. Ask them to switch Peace of mind off, or send the finding to someone else.

### Peace of mind does not switch on

Findings are waiting on you. The Admin page names each one by number and title (for example "#12 Made-up beacon
review"). Hand each one on (Findings), then switch Peace of mind on. The audit log records each refused switch as
**Peace of mind refused**.

## The checks

### A test stops with "REFUSED: MONGO_PORT is 27017 ... See "Two switches for the test suite" in docs/OPERATIONS.md."

The full message: "REFUSED: MONGO_PORT is 27017 (MongoDB's standard port, where a live database usually runs):
refused. Set LG_TEST_SYSTEM=1 only on a machine that holds no live data. See "Two switches for the test suite" in
docs/OPERATIONS.md." The same refusal names `LG_PORT` when a check was pointed at the platform's standard web port
5000, or its second standard port 5001.

The test was pointed at one of those standard ports on a machine that is not marked as a test system. The suite never
connects to them unless `LG_TEST_SYSTEM=1` is set, so it cannot touch live data by mistake. A refused port counts as a
FAILED check (exit 3), not a skip.

A second form of the same refusal names a port read from a settings file, for example: "REFUSED: MONGO_PORT 27018
comes from <path>/.env (an installed platform's own settings, treated as live): refused. Set LG_TEST_SYSTEM=1 only on a
machine that holds no live data. See "Two switches for the test suite" in docs/OPERATIONS.md." The test took its port
from an installed platform's own `.env` (`platform/.env`, `database/.env`, the pipeline's `.env`), and such a port
counts as live whatever its number. The fix is the same: set `LG_TEST_SYSTEM=1` only on a machine that holds no live
data, or give the test system's port directly in the environment of the run (`MONGO_PORT=<your port>`,
`LG_PORT=<your port>`), which is used as given.

`tools/check_reports.py` and `tools/malpedia_check.py` are not refused: they are operator tools that ask this
installation's own service, and they read `LG_PORT` themselves.

When `MONGO_HOST` and `MONGO_PORT`, or `LG_PORT`, are not set at all, the check says SKIPPED and that it uses no
database or asks no running service, and exits 77: a skip, which a release run (`LG_NO_SKIP=1`) counts as a failure.
Set them to a test database or a test service's port, never a live one.

Under `LG_LIVE_READONLY=1` (the go-live check only), a check that is not on its short read-only list refuses and names
the checks the switch is honoured for (`check_field_classes.py`, `check_never_mask.py`, `check_front_door_not_local.py`);
a listed check whose code holds a database write refuses and names that write and its line. Each refusal ends by
pointing to "Two switches for the test suite" in docs/OPERATIONS.md.

- On a test machine with no live data (made-up data only): set `LG_TEST_SYSTEM=1` for the run and run it again.
- On a live server: do not run the test suite there at all. Never set `LG_TEST_SYSTEM=1` on a live server.
- After an update, the go-live check sets `LG_LIVE_READONLY=1` itself for its short list of read-only checks; it is
  never set by hand ([OPERATIONS.md, Two switches for the test suite](OPERATIONS.md#two-switches-for-the-test-suite)).

### The security self-test stops with "REFUSED: the security self-test writes to the service it tests ... Set LG_LIVE_RETEST=1"

The security self-test (`security_testing/security_retest.py`) creates and removes its own self-test accounts, signs
in and out, and writes audit entries on the service it tests, so it runs only when asked to on purpose. Run it as
`LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py` (or with `--live`) in the platform folder.
The installer's last step and the go-live check set the switch themselves for their own named step
([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).

### A check says "SKIPPED: not asking https://127.0.0.1:<your port>"

The checks that ask the running service (`tests/lgauth.py`) ask only this installation's own service: the address
named for the run (`LG_PORT`, `LG_BASE`, `LG_SIGNED_OUT_BASE` or `LG_BROWSER_BASE` in the environment), or a service
that accepts this installation's automation key (`data/automation.key`). The port in `.env` alone names no service.
Run the checks from the installation's own folder, where the key is the service's, or name the address for the run,
for example `LG_PORT=<your port> .venv/bin/python tests/check_signed_out.py`. With `LG_NO_SKIP=1` the suite counts
this as a failure.

### A row FAILED with "compared nothing (its last line says 0 of 0)"

A check that compared nothing does not pass. `check_past_days`, `verify_replayed`, `verify_totals` and
`verify_beacon_decode` stop with exit 77 when the day's data gave them nothing to compare (no records on the days they
read, or no decoded check-in), and the suite fails any row whose last line says 0 of 0. Load reports for the days the
check reads, then run it again.

### The fresh check ("confirm it is you") is asked although LG_STEPUP_TESTS_OFF=1 is set

`LG_STEPUP_TESTS_OFF` is no longer read. Only the suite's in-process checks switch the fresh check off, inside their own
process. No environment variable, `.env` line, unit line or Settings value turns it off on a running service. Remove
the line from `.env` if an older version left it there.

### `tests/run_admin_db_tests.sh` fails at once

It needs the MongoDB administrator account in `/etc/looking-glass/mongo-admin.env` (read once with sudo) and the
pipeline's folder beside the platform. A part that is skipped, or no pipeline folder to run its checks in, fails it
([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).
