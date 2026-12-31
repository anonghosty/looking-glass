# Running Looking Glass day to day

Run commands in the platform folder as the service's user. Scripts marked ▶ start with the project's Python (`.venv`);
run the others with `.venv/bin/python <script>`. Problems and fixes: [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

## Folders

| Folder | What is in it |
|---|---|
| `deploy/` | installing and running the service: `install.sh`, the service template, HTTPS certificate, reload, read-only database account |
| `manage/` | accounts, backups, network names, infection knowledge base, region maps |
| `security_testing/` | the security documentation and the installation's security check |
| `tests/` | the installation check: both platforms against the database |
| `tools/` | diagnostics for the database and the reports |
| `docs/` | these guides |

## The service

| Task | Command |
|---|---|
| Restart after a change (no sudo) | `deploy/reload.sh` |
| Status, start, stop | `systemctl status looking-glass`, `sudo systemctl start|stop|restart looking-glass` |
| Logs (live) | `journalctl -u looking-glass -f` |
| Health | `curl -s localhost:<your port>/healthz` (with HTTPS: `curl -sk https://localhost:<your port>/healthz`; `<your port>` is `LG_PORT` in `.env`); this computer only |
| HTTPS certificate for other screens | `deploy/make_tls_cert.sh [extra names or addresses]` ▶ (as the service's user; run again to renew; with Caddy in front it asks for sudo to hand Caddy the certificate; `NOT FINISHED`: run what it prints) |
| Caddy in front (public installations) | `sudo deploy/caddy_front.sh status`; to update now: `sudo deploy/caddy_front.sh update` |
| MongoDB's own log | `/var/log/mongodb/mongod.log`, rotated daily (or past 100 MB), 14 kept, by `/etc/logrotate.d/looking-glass-mongod`. An older installation adds it once: `sudo database/mongo_log_rotation.sh --now` |

The replay waits for each day's reports, then replays the day. The service writes only to `data/`; "Read-only file
system" in its log means something tried to write elsewhere: please report it as an issue.

### Watching it: Settings → Task monitor

**Settings → Task monitor** (refreshed every five seconds) shows the service's memory, CPU, threads, uptime, requests,
background jobs and slowest requests (slower than `SLOW_REQUEST_S`, by route only); kept answers; MongoDB's memory; the
computer's load, memory, swap and disk; the pipeline's last run; recent starts, sign-in locks and admin alerts; and
**In front of Looking Glass**: whether Caddy is in front, or the command that puts it there
([INSTALLATION.md, B4c](INSTALLATION.md#b4c-caddy-in-front-of-a-running-installation-security)). Two actions, each with
a fresh sign-in and audit-logged:

- **Keep heavy answers for** (off, 30 s … 30 min; default 3 min, or `CACHE_TTL_S`): the Definitions lists, Intel summary
  and leads and the ATT&CK panel are kept that long. New reports show within it; anyone's change shows at once.
- **Clear kept answers now**: the next visit computes afresh.

From a terminal: `./manage/slow_requests.py [--days N]` and `./tools/resource_check.py` (disk and memory against the
budgets in `.env`). A failed recount of Intel gathered or the services patterns keeps the earlier counts and is
retried after 30 s, a report day that did not load after 15 s; a bell alert shows until it works.

### The report pipeline's runs

Each run writes `pipeline_status.json` in its data folder, shown on the Task monitor's **Report pipeline** card and the
bell. A run **fails** (exit code 1, "had problems") when a report, file or rows were not loaded. Usual causes:
[not processed yet](TROUBLESHOOTING.md#a-report-is-listed-as-not-processed-yet),
[the mailbox check](TROUBLESHOOTING.md#the-mailbox-check),
[a run that ends with problems](TROUBLESHOOTING.md#a-report-run-ends-with-problems-where-it-used-to-say-ok). Others:

| Cause | What to do |
|---|---|
| Full API list | raise `REPORT_API_LIST_LIMIT` in the pipeline's `.env` |
| A name that cannot be a report name | moved to `quarantine/report-names/` |
| Password-protected zip | quarantined with its reason, never retried |
| Zip that cannot be unpacked, or over a limit | quarantined; a broken one is fetched again |
| A file that stops its loader even alone (out of memory, crash) | retried once; on the second run moved to `quarantine/loader/<report>/` with a `.reason.txt`. To retry (more memory or fewer `WORKERS`), move it back to the path the `.reason.txt` names, `sorting_backup/<report>/<its own name>` (with its own name, or its rows are stored twice); stored rows are skipped |

**One run at a time:** every run takes `shared/.pipeline.lock`; a second stops with "Another pipeline run is in
progress - exiting." and exit code 1. Run it as the account its folder belongs to. Started from root's crontab it changes to
that account by itself and gives it the files earlier runs as root left; with sudo at a terminal it stops and prints the
command. If the bell says it could not go on as that account, take the line out of root's crontab, give the
files back in the installation's folder (`sudo chown -hR --reference=database database`), and, as that account,
`shadowserver schedule 06:30`.

**To check** lists what needs a look without failing the run: unreadable or missing timestamps, rows with the same row
hash as another, files sent again, and CSV files whose name is not a report file name. **Such a CSV is never loaded**
and is named every run until you rename or remove it. Shadowserver's **domain (TLD) reports** (country code then
`_tld`) are genuine: leave them; a later update loads them. **Settings → Workers → Reports not loaded** lists every
report file kept and not loaded.

**The sender check's quarantine** (`quarantine/mail_auth/`) holds reports held back by `MAIL_AUTH=enforce` until an
administrator releases them, and e-mails neither validly signed by `MAIL_AUTH_DOMAIN` nor sent From it, never loaded; and, whatever
`MAIL_AUTH` says, a copy of each e-mail that could not be processed, to be read again ([TROUBLESHOOTING](TROUBLESHOOTING.md)).
Files older than `QUARANTINE_KEEP_DAYS` (10) are purged each run, their record kept (`QUARANTINE_RECORD_DAYS`); a confirmed
release is taken first. Without room (`QUARANTINE_MAX_MB`, `ZIP_KEEP_FREE_MB`) only the record is kept
([how to get the files](TROUBLESHOOTING.md)).
An e-mail released again replaces its earlier folder in `quarantine/mail_auth/released/`.
A release request not taken within the keep time lapses. A purged report, one using a reserved attachment name (`RELEASE`, `meta.json`, `held-message.eml`) or one with no file left is never
released (`mail_auth.py release` refuses too).

**Rows.** A file changed under a loaded name is loaded again; stored rows are refused as copies. The card accounts for
every row read (new, already stored, repeated, same hash, unreadable timestamp, not written and retried). A row that is
not valid CSV (a field over 16 MB, or a broken line) counts as `rows_bad_csv`; the rest of its file loads. A column
named `_id` is stored as `csv_id`. A file with only a header is noted once.

### Changing settings without a terminal: Settings → Configuration

Every `.env` setting is listed with its value, source and default ([CONFIGURATION.md](CONFIGURATION.md)). Tuning
settings change within a safe range: **Save**, then **Restart now** (about a minute). Security, audit and database
settings show the `.env` line to change; secrets are never shown. Saves and restarts need a recent sign-in and are
audit-logged. **Use the default** undoes a kept value, as does deleting `data/config.json` and running
`deploy/reload.sh`.

## Accounts

Normally on the **Admin** page ([USER_GUIDE.md](USER_GUIDE.md#8-administration)). For recovery:

```bash
manage/manage_users.py list                 # accounts, roles, MFA, recovery codes left
manage/manage_users.py add NAME --admin     # new administrator (asks for the password, shows the QR key)
manage/manage_users.py help                 # every command: passwd, mfa, passkeys, first, role, remove
```

**Lifting a sign-in lock.** Two ways, both for administrators only and audited:

- **LG Activity → Access locks**, inside the running Looking Glass: any administrator who signed in within the last
  12 hours, also from the locked address itself, where a [known browser](SECURITY.md#known-browsers) can still sign in. It asks
  for a fresh code or passkey each time; a lift from a locked address rings the administrators' bell for 7 days. An address
  locked as a visitor too: lift the sign-in lock first, then the one under Locked visitors. With [the door](CONFIGURATION.md#the-door)
  on, the website stays closed to it: use another address, or `sudo lg-door never ADDRESS` on the server.
- **`manage/unlock_signin.py`** on the server, when no administrator can get in. It writes the data folder itself, so it
  refuses while the service runs; it asks for an administrator's name, password and code. In the platform folder, `list`
  first; stop the service only when that answers:

```bash
sudo -u "$(stat -c %U data)" manage/unlock_signin.py list                 # as the owner of data/, the service's user
sudo systemctl stop looking-glass
sudo -u "$(stat -c %U data)" manage/unlock_signin.py unlock 203.0.113.7   # -h: every form
sudo systemctl start looking-glass
```

### The first administrator

No other administrator can remove this account; only this script can ([SECURITY.md](SECURITY.md#the-first-administrator)).
After an update from a release without it, choose one once (Admin says so until then, and the bell reminds every day):

```bash
~/looking-glass/platform/manage/manage_users.py first NAME                                        # guided installer
sudo -u lookingglass /opt/looking-glass/src/platform/manage/manage_users.py first NAME            # manual installation
```

It runs only as Looking Glass's own user, as above, and refuses anyone else, root too. `first` alone shows who it is, or
the administrators to choose from; `first OTHER` moves the mark. To remove or demote the first administrator, name the
next one: `remove NAME --first OTHER` or `role NAME analyst --first OTHER`.

If the first administrator loses something, only this script helps: the authenticator `mfa NAME`, every
passkey `passkeys NAME`, the password `passwd NAME` (or themselves, with an authenticator code and a recovery code on the
sign-in page). If the account is disabled or waiting for approval (after going back to an older version), Admin and
the bell say so, and `first NAME` makes it active again. If their sign-in is locked, another administrator or
`manage/unlock_signin.py` lifts it.

## The HTTPS certificate

Renewing a bought certificate:
[INSTALLATION.md, B4a](INSTALLATION.md#b4a-https-with-a-certificate-bought-for-a-domain-security).

**Caddy** updates itself through Ubuntu's automatic updates. If the bell says it did not, run
`sudo deploy/caddy_front.sh update`: it checks the repository key's pinned fingerprint (changes nothing if it differs),
updates Caddy only and checks the site. Looking Glass needs Caddy 2.9.0 or later: with an older one, setup stops
and says how to update it; a renewed certificate still goes through.

**Who asked for what, from outside:** Caddy keeps its own log in `/var/log/looking-glass-caddy/`: `requests.log` (address,
time, page, result, also while Looking Glass is down) and `tls-refused.log` (connections that ended before a request). It
keeps the browser's name for itself (User-Agent) and the connection's TLS version, cipher and protocol, each cut, and one word:
`led` when the browser said how it came here, `alone` when nothing was said; from where is not kept. It
leaves out what follows a `?`, cookies and all other headers; for a page that does not exist, Looking Glass itself keeps what
follows the `?` for 7 days, and a report its own extract until 30 days after its case is closed ([data folder](CONFIGURATION.md#files-in-data)). At most 30 days and 130 MiB. Read it with
`sudo less /var/log/looking-glass-caddy/requests.log`. It holds visitors' addresses: treat it as personal data.
Requests answered 429 stand in it too; the service's journal has one line a minute for them instead: how many, from how
many addresses.

**The report feed:** [CONFIGURATION.md](CONFIGURATION.md#the-report-feed); the Task monitor shows the last read. Bell
messages: [TROUBLESHOOTING.md](TROUBLESHOOTING.md#the-report-feed).

### When the server's address changes

Looking Glass follows its own addresses. Two things do not; the bell warns when they stop matching (as does
`tests/check_addresses.py`):

- **The self-signed certificate.** Make it again, then trust it again on each screen:
  ```bash
  deploy/make_tls_cert.sh <the name or address people use>
  ```
  With Caddy in front, it also runs `sudo deploy/caddy_front.sh sync`. If it says
  `NOT FINISHED`, run the commands it prints at once: until then visitors get an error (502).
- **MongoDB on a network address** (`MONGO_BIND` in the pipeline's `.env`) cannot start on an address the server no
  longer has. Give the address back, or set `MONGO_BIND` to the new one, run `database/deploy.sh`, and change
  `MONGO_HOST` in the platform's `.env`.

Best: a fixed address (a DHCP reservation) or a name.

## Backups

**Daily** at 04:40 UTC (plus up to 20 minutes), `deploy/backup_timer.sh` runs `manage/backup.sh --with-db --with-pipeline
--prune` as the service's user, in a sandbox that may write only the backup folder and `data/update/`. It saves the
platform folder (not `.venv` or `backups/`), the report database (`mongodump`, read-only account from
`sudo deploy/backup_timer.sh db-account`) and the pipeline's `.env`, key files in `secrets/` and mail record, each
encrypted, with a signed `.sha256`. **Not saved:** report files, `quarantine/`, key files outside `secrets/` (named in Task monitor), and
LG Activity's attack stories with their cases (`activity_cases.json`), what it keeps of linked hosts (`activity_groups.json`:
a backup would keep it past its 180 days) and external sources' answers (`outside_sources.json`).
A pipeline of another account is "not set up": copy its `.env` and `secrets/` yourself, encrypted. Only this run prunes:
the newest `BACKUP_KEEP` (7) and all younger than `BACKUP_KEEP_DAYS` (14) stay. The bell and Task monitor warn when a backup
failed, is unsigned, not set up or older than `BACKUP_STALE_HOURS` (26)
([what to do](TROUBLESHOOTING.md#the-backup-needs-a-look)). `deploy/backup_timer.sh status`, `run` or `remove`.

**Where:** `BACKUP_DIR` in `.env` (a full path; default `~/backups`), ideally another disk or a share mounted in
/etc/fstab, or sent to [a second computer](#a-second-computer). Refused: `/`, the home or its dot-folders, and the platform folder (except
`backups/`), inside or above it. Purged rows stay in the dumps until pruned.

> **Condition: no public key, no backup.** `manage/backup.sh` refuses (exit code 3, "NOT BACKED UP") until your public
> key is in `platform/backup_public_key` (or `BACKUP_PUBLIC_KEY` in `platform/.env`), and prints how to make one.

**By hand,** as the service's user (root is refused):

```bash
manage/backup.sh [--with-db] [--with-pipeline] [folder]            # default BACKUP_DIR; a second one in the same second: -2
manage/verify_backup.sh [--identity KEY] [archive] [key.pub]       # the signature and checksum; with your private key, .env and the files
manage/restore_check.sh --identity KEY [--checkpoint FILE] [archive] [key.pub]   # rehearse a restore
```
A file that changes while being read is noted; any other failure leaves no archive. `--checkpoint` compares the audit
log with a [signed checkpoint](#audit-checkpoints) kept off this server, its `.sig` beside it: give one made **before**
the backup.

**The key.** The server keeps only the public key; the private key stays with you, off the server: no restore without it
([step by step](#making-the-backup-key-step-by-step)). The pipeline's archive holds the mailbox password, the report API's
secret and its database password, and is encrypted like the others: the key opens them too, so guard it like them.
The guided installer adds `age` when available, else `sudo apt install age`. `--unencrypted` makes a plain
platform archive (not recommended; never the database or the pipeline).

**Signed.** The checksum is signed with the [audit checkpoints](#audit-checkpoints) key and audit-logged ("Backup
checksum signed"). Keep a copy of `data/audit_signing/signing_key.pub` with your backups for `verify_backup.sh` and
`restore_check.sh` elsewhere; both fail without the signature, that key or the `.sha256` (`--allow-unsigned` for an
archive from before signing).

**Rehearse the restore** regularly and after each backup change, as the service's user (root is refused):
`manage/restore_check.sh --identity <your private key>`
checks `.env`, accounts, roles, settings, whether saved keys open, the TLS certificate and the audit log in a
temporary folder. It ends with "RESULT: restorable" or what is missing.
"NOT OPENED" does not say that the archive is damaged (the checksum does): keep archive and key, and do what it says next.

**Restore.**
1. Check the archive: `manage/verify_backup.sh --identity <your private key> <archive> <signing_key.pub>`.
2. Stop the service (`sudo systemctl stop looking-glass`) and move the current folder aside.
3. Unpack it in the parent folder, age or GnuPG alike: `bash <the folder moved aside, or the release's platform folder>/manage/backup_crypt.sh
   <archive> <your private key> | tar -xz` (an unencrypted one: `tar -xzf <archive>`).
4. Run `deploy/install.sh` (recreates `.venv`, keeps `.env`) and start the service. Then
   `manage/manage_users.py first`: a backup from before the first administrator was chosen has none marked.
5. Sign in, open **Audit portal → Integrity and evidence** and verify the log; note the new signing key's fingerprint.
6. The report database, with an account that may write: `bash manage/backup_crypt.sh <name>-db-<time>.archive.gz.age
   <your private key> | mongorestore --archive --gzip` (with GnuPG the name ends in `.gpg`).
7. With a second computer: `sudo deploy/evidence_feed.sh install` again ([why](#a-second-computer)).
8. The pipeline: install it again, then `manage/restore_pipeline.sh --replace --identity <your private key>
   <name>-pipeline-<time>.tar.gz.age`. What was there goes to its `env_backups/`; its `MONGO_` lines stay.

LG Activity starts its cases anew: a story still in the log is a new case, also one that was closed. What it kept of
linked hosts is lost: it tells of no earlier visitor any more. External sources keep their switches and start the
day's counts anew.
`data/users.json` put back signs out everyone whose account differs in it.
The audit log comes back as at backup time; later checkpoints point past its end.
Note the restore and both key fingerprints with the audit papers.

> **Caution: keep `data/person_code.key` with `data/`.** It makes the people codes pages show instead of sign-in names,
> and the deleted accounts' address hashes. It is a secret like `.env`; never copy it elsewhere or delete it. A new key
> (deleted, or `data/` restored from before it existed) clears everyone's map pins once, lets deleted addresses sign up
> again, and puts "A new key for the people codes was made" in the bell and audit log. If nobody did that, treat it as
> the server's files taken: check access, the audit log and `deploy/verify_install.py --fetch`. A damaged
> key: [TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-page-says-the-people-codes-cannot-be-read-just-now).

### Making the backup key, step by step

Make the key **once**. The **private key** opens every backup and never goes on the server.

**On Linux or macOS**

1. Install age: `sudo apt install age` or `brew install age`.
2. On your own computer: `age-keygen -o looking-glass-backup-key.txt`.
3. `age-keygen -y looking-glass-backup-key.txt > backup_public_key`.
4. Put the public key on the server:
   - **New installation:** Paste the `age1` line when `install.sh` asks.
   - **Existing installation** (already running): on the server,
     `systemctl show -p User -p WorkingDirectory looking-glass.service` names the service user (`User`) and the
     platform folder (`WorkingDirectory`): with the guided installer, the account that ran it and usually
     `~/looking-glass/platform`; with the manual install, `lookingglass` and `/opt/looking-glass/src/platform`.
     Copy the file (`scp backup_public_key server:`), then on the server, as that user:
     `cp ~/backup_public_key <platform folder>/ && chmod 644 <platform folder>/backup_public_key`;
     from another account: `sudo install -o <service user> -m 644 backup_public_key <platform folder>/`.
5. Run `manage/backup.sh` once (first `sudo apt install age` there if it is missing); it should end with an `.age` file.
6. Keep `looking-glass-backup-key.txt` off the server (a password manager or encrypted USB stick), plus a second copy.
   Made it on the server by mistake? Copy it to your computer, then `shred -u looking-glass-backup-key.txt` there.
7. `manage/restore_check.sh --identity /path/to/looking-glass-backup-key.txt` should end with "RESULT: restorable".
   Then remove the key.

**On Windows, with Looking Glass in WSL**

1. In PowerShell: `winget install FiloSottile.age`, then open a new PowerShell.
2. `age-keygen -o looking-glass-backup-key.txt`
3. `age-keygen -y looking-glass-backup-key.txt | Out-File -Encoding ascii backup_public_key`
4. In WSL: `cp /mnt/c/Users/<you>/backup_public_key ~/looking-glass/platform/` (or the `WorkingDirectory` that
   `systemctl show -p WorkingDirectory looking-glass.service` names).
5. In WSL, run `manage/backup.sh` once (first `sudo apt install age` there if it is missing); it should end with an `.age` file.
6. `manage/restore_check.sh --identity /mnt/c/Users/<you>/looking-glass-backup-key.txt` should end with "RESULT:
   restorable".
7. Move `looking-glass-backup-key.txt` off the computer (plus a second copy) and delete it from the Windows folder.

Key files saved on Windows (byte-order mark, UTF-16, Windows line endings) work as they are.
A post-quantum key of age (its public line starts with `age1pq1`) is not supported yet: make one of the older kind.

**With GnuPG:** `gpg --export --armor you@example.org > backup_public_key`, copied the same way; to open a backup,
export your secret key (`gpg --export-secret-keys --armor you@example.org`) to a file given with `--identity`.
For a new key choose age, or RSA or NIST P-256 without a passphrase: on Ubuntu 26.04 these opened each time in what was tried. There GnuPG may refuse a right key of its
usual kind (ed25519/cv25519): without a passphrase Looking Glass goes round that, with one it cannot always, and GnuPG then says "Bad passphrase", typed right or not.
If a backup does not open, open it by hand on the computer where the key was made: `gpg --decrypt <archive> | tar -xz`.
A passphrase is asked for on the terminal. Meanwhile your key is in a private folder in `/tmp`, also when `TMPDIR` is set; it is removed at the end.

**Lost private key:** make a new pair, replace `backup_public_key` and back up at once; older backups stay locked.

## A second computer

It keeps a copy of the audit log, the web requests and the encrypted backups. What arrived there before a break-in stays as it was:
[what it is for, and what is sent](AFTER_A_BREAK_IN.md). Optional. You need a [backup key](#making-the-backup-key-step-by-step) and
another Ubuntu or Debian computer that this server reaches by SSH, with its own administrators and passwords and, if you can, in
another place.

1. **On the server,** in `platform/`: `sudo deploy/evidence_feed.sh key`. It prints a line.
2. **On the second computer:** download `lg_keep.py` from the page of the release you run, never from the server. Compare
   `sha256sum lg_keep.py` with the sum on that page. Then `sudo python3 -B lg_keep.py setup`: paste the line, give a mailbox
   that does not depend on the server. It sends a test mail and prints a line.
3. **On the server:** `sudo deploy/evidence_feed.sh install`, and paste that line.
4. **Try the alarm:** `sudo systemctl stop looking-glass-evidence`, wait 20 minutes for the mail, then `start`.

`deploy/evidence_feed.sh status` (without `sudo`) says how it is; `remove` takes it away. After a restore run `install` again: the second
computer reports that the log does not fit, which is true. Say there that you know why: `sudo lg-keep settled`. When a mail
says "does not take" after an update, fetch the new `lg_keep.py` and run `setup` again.

## Encryption at rest

MongoDB Community, the report copies and `data/` are not encrypted by themselves. Use an **encrypted volume**:

- **Linux:** LUKS for the database, report copies and Looking Glass (Ubuntu's installer offers "encrypt the disk"; on
  an existing server, a new LUKS volume for `/var/lib/mongodb` and the install folder), unlocked at boot by a typed
  key, the TPM or Clevis and Tang.
- **Windows with WSL:** BitLocker (or Device encryption) on the drive that holds WSL.

**Settings → Task monitor → Encryption at rest** shows which of these are on an encrypted volume (every 10 minutes;
`at_rest.py`); WSL cannot see BitLocker, so check in Windows. Backups are encrypted on their own
([Backups](#backups)). Together these meet NIST SP 800-53 SC-28.

## Audit checkpoints

Daily (`AUDIT_CHECKPOINT_HOURS`, default 24) the service writes a signed checkpoint of the audit log's head to
`data/audit_checkpoints/` ([AUDIT_LOG_PROOF.md](AUDIT_LOG_PROOF.md#between-audits-signed-checkpoints)). It protects only
once a copy is kept **away from this server**:

- **A copy folder:** set `AUDIT_CHECKPOINT_COPY_DIR` to a mounted folder of another computer (ideally one the service's
  user can add to but not change), and allow it in the service's sandbox once:
  ```bash
  sudo systemctl edit looking-glass      # add the two lines below, save, then: sudo systemctl restart looking-glass
  [Service]
  ReadWritePaths=-/mnt/lg-checkpoints
  ```
  Keep the `-`, or Looking Glass does not start while the share is unmounted. Not under `/tmp` or `/var/tmp` (the
  service has private ones). A failed copy is in the audit log and retried at the next checkpoint.
- **Fetched by another computer,** regularly, with a read-only account:
  ```bash
  rsync -a --ignore-existing lgcopy@looking-glass-server:/path/to/platform/data/audit_checkpoints/ ~/lg-checkpoints/
  ```

Make one now, or show the public key and fingerprint:

```bash
.venv/bin/python audit_checkpoint.py now
.venv/bin/python audit_checkpoint.py key
```

Without `ssh-keygen` (package `openssh-client`) checkpoints are unsigned, and the Audit portal says so.

## The code check (Security → Code check)

Each release lists the SHA-256 of every file it ships. A few minutes after each start, after the pipeline's next run, then
daily, Looking Glass compares its code files (and the pipeline's on the same computer) with it and names files
**Changed** or **Not in the release**. Before you run an installer script at the top, compare it with the signed release.
Each finding is audit-logged once, with one bell alert while any stands. An unfinished check is said on the page, in the
bell and daily in the audit log. With their password, an administrator chooses per file:

| Button | What it does |
|---|---|
| **This is ours, keep it.** | Approves the file as it is; a later change is found again (**Changed again since it was kept as yours**). Not for HIGH files (code Python imports or the web server serves) or symbolic links. Takes back a not-ours mark |
| No button | An editor's temporary copy of `.env`, it can hold passwords: close the editor |
| **Not ours, move to quarantine.** | Records the decision and gives the command to run as the installation's account: `python3 deploy/verify_install.py --quarantine <path>` (moves it to `backups/quarantine-<time>/`, never deletes). On a HIGH row: **Not ours: move this imported file out**, with a warning that a HIGH file you added belongs in `live_edits/ADDED`. A marked file that changes loses its mark |
| **Move this compiled file out** | The same for compiled Python |
| **Undo: don't move it.** | With your password, takes the mark back until the command has run |

For many files: **Check now** (no password, changes nothing), **Not ours: move all N added files to quarantine** (not
HIGH or `live_edits/ADDED` files), **Keep all N changed files as ours** (not HIGH; cleared when the file equals the
release again or a new release is installed; listed under **N files kept as ours**) and **Mark all N compiled files to
move**. Each bulk action takes one password, lists the SHA-256s and audit-logs each file.

Marked files wait under **N files marked, waiting to be moved.** Run the command shown as the installation's
user, first with `--dry-run`: `python3 deploy/quarantine_run.py`. It moves only files whose SHA-256 is still the marked
one, never deletes and never runs as root.

Then check the installation against the signed release (`deploy/verify_install.py --fetch`, see
[Checking a release's signature](INSTALLATION.md#checking-a-releases-signature)). Put a shipped file back with
`git checkout <tag> -- platform/<path>`, then restart. The daily check reads files only and connects nowhere.

**A HIGH file you added on purpose** goes in `live_edits/ADDED` beside the installation, one line per file, so it is
never moved; its row reads **Listed in ADDED: kept until the next release**. The service reads that file read-only
(`BindReadOnlyPaths=-<the Looking Glass folder>/live_edits/ADDED`); if `python3 deploy/service_unit.py check` reports the
service file out of date, `python3 deploy/service_unit.py install` writes it. Append with `>>` (an editor that replaces
the file is seen only after a restart). Lines:

- `platform/<path>`: kept until the next release, still HIGH;
- `platform/<path> sha256:<64 hex digits>`: while the file has that SHA-256 it moves to **N files added here for the
  next release (live_edits/ADDED)**, with one low bell line, **N files landed on this server for the next release**;
  otherwise it stays HIGH: **Listed in ADDED, but not as it was landed**.

The path is the first word (no spaces); `#` starts a comment. Hashes count only if the file belongs to the
installation's user, no other account can write it, and it stays the same file (inode). A link, non-regular, oversized
or non-UTF-8 file lists nothing.

**Compiled Python** (`__pycache__/` beside the code, from a start outside the service unit) is HIGH, with one audit
entry (**Compiled Python beside the code**) and one bell item.

Without the release's lists the check says "no release lists: not checked", daily in the bell.
Messages: [TROUBLESHOOTING.md, Install and update](TROUBLESHOOTING.md#install-and-update).

### What the service loaded, and the services' own sandbox checks

At each start the web service writes the fingerprints of the files it loads to `data/served_build.json` (shown nowhere),
which an update compares with its release (**Served build** in
[TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md#security-accounts-and-deployment)).

Each service checks its own sandbox at start (`data/sandbox_selfcheck.json`). Timer workers check at their next run:
unusual activity within 1 hour, connectors within 15 minutes, each plus 10 minutes, else a bell alert
([TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-worker-has-not-checked-its-sandbox-since-the-restart)). The update helper
checks when an update runs.

## The quarterly report and the purge

Looking Glass counts every ended quarter and keeps the result. **The quarterly purge is off until an administrator
turns it on** in Settings → Quarterly; while off, no report rows are deleted. Once on, raw report rows are kept for about
a quarter and a month.

**Turn on the quarterly purge** (administrators with the Settings permission) shows the purge day, the cutoff and the
rows the newest VALID report counted, and asks for your password (a wrong one counts as a failed sign-in). It stays on.
**Turn off the quarterly purge** also removes any waiting purge permit. Both are audit-logged. The switch is
`data/quarterly/purge_confirmed.json`: do not edit it. Turned on after a purge day, it waits for the next.

The cycle (example: October to December 2026):

1. **After 00:00 UTC on the next quarter's 3rd day (3 January 2027), once the last day's reports are in:** the service
   makes the management PDF and summary CSV, the advisor PDF and three CSVs, and the administrators' purge CSV, each
   marked **VALID** or **NOT VALID** and with the purge on or off.
2. **At once:** management, advisors and administrators each get a bell alert: "2026Q4 reports ready; download before
   Thursday 21 January 2027; the raw report rows older than Tuesday 22 December 2026 are deleted on Friday 22 January
   2027". With the purge off it says nothing is deleted.
3. **15 working days (Monday to Friday, holidays not counted):** management downloads from the Executive portal,
   advisors from the advisory portal, administrators only the purge CSV from Settings → Quarterly. Each download is
   sealed, stamped and audit-logged.
4. **Purge day (22 January 2027):** the pipeline's next run deletes report rows before the cutoff (purge day minus 31
   days), older quarters' too.
5. **After:** the bell, the audit log ("Quarterly purge") and Settings → Quarterly say how many rows went, from which
   collections.

The last day's reports usually arrive the next morning: then use **Make it again**, before purge day.

**Never deleted:** findings, cases, advisories, notes, the audit log, the platform's `data/` and the quarterly reports
(`data/quarterly/<YYYYQn>/`); back up `data/` ([Backups](#backups)). `files_*` and `discovered_fields_*` stay.

**Who deletes:** only the database pipeline, on its own account. The service writes a *purge permit*
(`data/quarterly/<YYYYQn>/purge_permit.json`) only for a VALID report made before purge day with the purge on. The
pipeline works out the dates itself and refuses anything else: purge off ("refused: the purge is not turned on in
Settings → Quarterly"), no or not VALID permit, wrong dates, a cutoff within 31 days of today, or a quarter already
purged.

**Confirmed on the server, every quarter** (until then "waits for confirmation on the server"). In the database folder, on the pipeline's own account:

```bash
./confirm_purge.sh             # the quarter due (and the next one): its purge day, its cutoff, whether it waits
./confirm_purge.sh 2026Q4      # shows that quarter and its VALID permit, asks, then confirms it (--yes: no question)
```

Confirm any time; nothing is deleted before purge day. The
confirmation (`confirmed_purges/<quarter>.json` in the pipeline's `DATA_DIR`) holds the permit's SHA-256, so after
**Make it again** confirm again. A purge that cannot run never stops the pipeline. Status: `cat <pipeline
DATA_DIR>/quarterly_purge_status.json` (`outcome` done, refused or failed, with `why`) and `[PURGE]` log lines.

**A report NOT VALID** writes no permit, so nothing is deleted:
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-quarterly-report-is-not-valid-or-a-quarterly-pdf-is-not-made).

**Make it again** (Settings → Quarterly; audit-logged "Quarterly report made") replaces the report of one of the last
four ended quarters with report rows (`data/quarterly/state.json`, refreshed every six hours). VALID before purge day,
it writes the permit; after it, the next purge covers those rows. A purged quarter cannot be counted again.

**No overlap:** a report waits for a pipeline load (retried after 10 minutes) and blocks new runs; the purge waits for a
report. Make it again then says "The database pipeline is loading reports now: try again in a few minutes."

The portal and Settings cards show the state today; the PDFs and purge CSV keep what was true when made, and say so. A
card that could not reach Looking Glass:
[TROUBLESHOOTING.md, PDFs and downloads](TROUBLESHOOTING.md#pdfs-and-downloads).

## Keeping Ubuntu and MongoDB up to date

Update every week, and at once when a security flaw is announced, but not while reports load:

```bash
sudo apt update && sudo apt upgrade
[ -f /var/run/reboot-required ] && echo "Restart the computer now" || echo "No restart needed"
```

MongoDB gets its updates this way too. Looking Glass pauses while it restarts.

**Upgrading to a newer Ubuntu LTS:** restart first if the line above asks for it. Looking Glass does not start until you run, after the upgrade:

1. In the platform folder `deploy/update_libraries.sh`, then `deploy/reload.sh`: the libraries fit one Python version.
2. MongoDB's own package source, which the upgrade switches off (Caddy's too: `caddy-stable.list`). Without it no security update
   arrives; the bell says so:

   ```bash
   cd /etc/apt/sources.list.d && sudo mv mongodb-org-8.0.list.disabled mongodb-org-8.0.list
   sudo sed -i 's/^# *deb /deb /' mongodb-org-8.0.list && sudo apt update
   ```

A mail server with an authority of its own may be refused by the newer Python: name the server's own certificate
([MAIL_SETUP.md](MAIL_SETUP.md), D).

**December 2026:** MongoDB 8.0 must be 8.0.40 or later (a security fix); `mongod --version` shows yours. New flaws:
[MongoDB's security bulletins](https://www.mongodb.com/resources/products/mongodb-security-bulletins).

## Updating from Settings (`deploy/update_helper.sh`)

Settings → Update writes `data/update/request.json`; the update helper's path unit then starts `deploy/update_run.py` as
the installation's user (install it once with `sudo deploy/update_helper.sh install`; also `status`, `remove`). The run
backs up (`backups/before-update-<time>/`), fetches the release tag from GitHub and checks its signature
([Checking a release's signature](INSTALLATION.md#checking-a-releases-signature)), fast-forwards the code, then runs
`deploy/update_libraries.sh` and `deploy/reload.sh` with its health check. A failure before the code moves changes
nothing; after, the previous commit and its libraries are put back with a restart, or the result names the commands.
It refuses an older release, a tag not signed by that key, a request older than 15 minutes, a folder without `.release_fingerprints`, and changed shipped files (`git status`). One run at a time.

The page shows `data/update/status.json` and `data/update/log.jsonl` (last 2,000 lines). The audit log gets
`update_requested`, `update_check_requested`, `update_done`, `update_failed`, `update_rolled_back` or `update_checked`.
From the server: `deploy/update_helper.sh check`; its journal: `journalctl -u <service>-update`.

## Updating the libraries on purpose

How installations use the lock files:
[INSTALLATION.md, The libraries](INSTALLATION.md#the-libraries-only-files-that-match-the-lock). To change a library:

1. **Change the range, if needed,** in the `requirements.txt` beside the lock (up to the next major version; a raised
   cap stays only once step 3 passes).
2. **Make the locks again** (needs the internet; from the platform folder):
   ```bash
   tools/lock_requirements.sh              # adds or removes what requirements.txt changed; other versions stay
   tools/lock_requirements.sh --upgrade    # every library's newest version in its range
   ```
   It writes the three locks and checks them for Python 3.12, 3.13 and 3.14 on x86_64 and aarch64. Its pip-tools come
   from `tools/lock_tools.lock` (`--tools` remakes it after a change in `tools/lock_tools.in`).
3. **Run the full release checklist**, `tests/run_all_checks.sh` among it. The page sweep needs 5 GB of free memory,
   else it waits and never counts as passed. Fuzz the sender check, 10 minutes, no network
   (`database/tests/fuzz_readers.py`).
4. **Check for known vulnerabilities** (GitHub checks too: last weekly `dependencies` run green,
   under 8 days old):
   ```bash
   pip-audit --require-hashes --disable-pip -r requirements.lock -r ../database/requirements.lock -r ../docs/requirements.lock
   pip-audit --require-hashes --disable-pip -r requirements.lock -r ../database/requirements.lock -r ../docs/requirements.lock -s osv   # known-malicious packages too
   ```
5. **Build the release's library bundle** (offline computers too):
   ```bash
   tools/build_wheelhouse.sh <release tag> <output folder>
   ```
   It downloads the locked files for the six supported computers, checks each, writes `SHA256SUMS` and stops if one
   lacks a ready-built file.
6. **Installations update** with `deploy/update_libraries.sh` (INSTALLATION.md, Updating).

Withdrawing a release (the maintainer only) removes its library bundle and `.sha256` from the library repository the
same day. Never install a library into `.venv` by hand: updates rebuild it from the lock. `.venvs/` is not backed up.

## Reference data

### Network names (`data/asns.json`)
Company names, network types and stable demo aliases for AS numbers:
```bash
.venv/bin/python manage/asn_registry.py 7      # add the AS numbers seen in the last 7 days
```
New numbers come from RIPEstat (`stat.ripe.net`) with `"reviewed": false`. To correct one, edit `name` and set `"reviewed": true`.

### Infection knowledge base (`data/infections.json`)
What each infection is and the recommended action.
```bash
.venv/bin/python manage/infections_missing.py 7   # infections seen in 7 days with no entry yet
```
It writes stubs to `data/infections_missing.json`; write the entries (title, type, description, action, confidence)
into `data/infections.json` (pages pick them up within 10 minutes). Simpler: give a person the **Researcher/TI** role;
the **Definitions** page lists names Malpedia does not know and saves definitions to `data/definitions.json`, which
overrides `data/infections.json` and is kept by upgrades and backups.

Updates replace `data/infections.json` and `data/issues.json` and never touch the site's own `data/definitions.json`,
`data/notes.json`, `data/combo_codes.json`, `data/findings.json` and `data/seen_names.json` (all backed up). To use a
shipped definition instead of the site's, delete the site's entry.

### Researchers' notes (`data/notes.json`) and last seen (`data/seen_names.json`)
Notes: [USER_GUIDE.md](USER_GUIDE.md#5-analysis-and-follow-up).
The last-seen record fills itself from the last 14 days, then from each replay day, and keeps 30 days; to rebuild,
delete it and `data/seen_names.json.done`.

### Combination codes (`data/combo_codes.json`) and findings (`data/findings.json`)
The twenty thousand most recent codes shown to researchers are kept, so analysts can resolve them later. Findings are
never deleted; closed ones stay under *All*.

### Report definitions (`data/service_reports.json`)
Each Shadowserver report's definition, severity and link. For a new report type, add an entry keyed by its collection.

### Region maps (`static/data/adm1/`)
Maps for every country and territory (`index.json`): about 200 with first-level regions (geoBoundaries ADM1), the rest
one area (ADM0 or Natural Earth), each with its licence. `manage/fetch_world_boundaries.py --out static/data/adm1`
downloads them again; `manage/region_aliases.py` re-links report region names (needs `iso-codes`).

### Offline name sources (`data/names_misp_galaxy.json`, `data/names_attack.json`)
What they add: [INSTALLATION.md](INSTALLATION.md#malware-name-lists-misp-galaxy-and-mitre-attck).
```bash
manage/fetch_offline_names.py [--force | --status | --full | --only kev | --only location | --schedule | --unschedule]
```
It downloads at most once a week (`--force` now; `--full` ignores `data/names_sources_state.json`; `--schedule` adds
Mondays 04:17 to the crontab, tagged `# looking-glass-name-sources`, removed by the uninstaller). An invalid, too small
or under-70% download is refused and the old copy kept (`data/names_refresh.log`, `data/names_refresh.json`; each
refresh audit-logged). Administrators can also use **Refresh sources** on the Definitions page (once an hour). It also
fetches MITRE CTID's KEV → ATT&CK mappings (`data/attack_kev.json`); a new ATT&CK version sends affected report mappings
back to "please check" (`data/attack_mappings.json`, rules in `data/attack_rules.json`).
`--only location`: DB-IP City Lite and the two network lists (`data/location_refresh.json` says how it went). While they are on, the
service also looks once an hour and renews what is 8 days old. Switched off, the files stay unused; to free the space delete
`data/dbip-city-lite.mmdb` and `data/networks.idx`.

## Checking your installation

**On your live server**, read only (none runs the test suite):

| Command | What it checks | Time |
|---|---|---|
| `database/check.sh` | the pipeline's setup: the MongoDB service and its memory limits, MongoDB sign-in, indexes, the records' structure, the data folders and the mailbox sign-in | 1 min |
| `tools/envcheck.sh` | Python, the libraries' folder, and whether MongoDB is reachable | seconds |
| `deploy/verify_install.py` | every installed code file against the release's file list (`--fetch`: against the signed release on GitHub; it connects) | seconds |
| `deploy/verify_install.py --links-only` | the start check run before every start | seconds |
| Settings | the code check, the service files, the Task monitor, the MongoDB certificate and the other checks there | at once |

**The security self-test** is not read only: `security_testing/security_retest.py` ▶ runs about 120 checks of every
protection against the running service (about 10 minutes) and must end with ALL PASSED; a check it could not run fails
the run (exit code 1). It creates and removes its own test accounts and writes audit entries, but changes none of your
data. By hand:

```bash
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
```

**On a test system with made-up data only, never on a live server**, the full test suite:

| Command | What it checks | Time |
|---|---|---|
| `tests/run_all_checks.sh` | every figure, statistic and filter of both platforms and the Executive portal against MongoDB, the replay, downloads, CSV formula safety, masking (fails on any leak), privacy and roles | 4 min |
| `tests/run_admin_db_tests.sh` | the checks that need a throwaway database (the quarterly report and purge, the pipeline's database checks), with the MongoDB administrator account read once with sudo from `/etc/looking-glass/mongo-admin.env`. A skipped part, or no pipeline folder beside the platform, fails it | a few min |

To run them in the test system's platform folder: set `MONGO_HOST`, `MONGO_PORT` and `LG_PORT` to its own database and
service, and `LG_TEST_SYSTEM=1` (below). Checks use throwaway databases and the local automation key (`data/automation.key`,
accepted from this computer only).

### Two switches for the test suite

**`LG_TEST_SYSTEM=1`: this machine is a test system.** The suite connects only to the database and web port set for
the run; with nothing set it skips (exit 77, a failure in a release run with `LG_NO_SKIP=1`). MongoDB's standard port
27017, the web ports 5000 and 5001, and any port read from an installed `platform/.env`, `database/.env` or the
pipeline's `.env` count as live and are refused (a failed check, exit 3) unless it is set. Set it ONLY
on a machine with made-up data, never on your live server.

**`LG_LIVE_READONLY=1`: the go-live check after an update.** Set only by the go-live check, never by hand. It lets a
short list of read-only checks read the live database: `check_field_classes.py` and `check_never_mask.py` (they only
count), `check_front_door_not_local.py`, and the read-only checks the go-live check names. Every other test still
refuses, and a listed check refuses if its code writes to the database.

When a test refuses: [TROUBLESHOOTING.md, The checks](TROUBLESHOOTING.md#the-checks).

## Diagnostics (`tools/`)

| Script | Shows |
|---|---|
| `tools/envcheck.sh` | Python, venv, and whether MongoDB is reachable |
| `tools/quickcheck.py` | connection, indexes, collection size, a timed sample query |
| `tools/diagnose_reports.py [collection...]` | which reports are used, and what the others lack |
| `tools/discover.py`, `tools/show_srcdst.py` | a survey of every collection (`data/discovery.json`, owner-only; every value from a record is masked) |
| `tools/analyze_services.py` | the fields of the services reports |
| `tools/daysize.py YYYY-MM-DD` | the size of one day |
| `tools/report_arrivals.py [day]` | when each report of a day arrived in MongoDB |
| `tools/check_reports.py [day]` | MongoDB against what the running service has loaded |
| `tools/list_infections.py [day]` | every infection of a day with counts |
| `tools/malpedia_check.py` | which infections Malpedia knows |
