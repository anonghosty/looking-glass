# Running Looking Glass day to day

Commands are run in the platform folder as the user the service runs as. Scripts marked ▶ start themselves with the
project's Python (`.venv`); run the others with `.venv/bin/python <script>`.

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
| Health | `curl -s localhost:<your port>/healthz` (or `curl -sk https://localhost:<your port>/healthz` with HTTPS; `<your port>` is `LG_PORT` in `.env`); this computer only, others get "Not Found" |
| HTTPS certificate for other screens | `deploy/make_tls_cert.sh [extra names or addresses]` ▶ (as the service's user; run again to renew; with Caddy in front it asks for sudo to hand Caddy the certificate, and exits with code 3, `NOT FINISHED`, when it could not) |
| Caddy in front (public installations) | `sudo deploy/caddy_front.sh status`; to update now: `sudo deploy/caddy_front.sh update` |
| MongoDB's own log | `/var/log/mongodb/mongod.log`, rotated daily (or past 100 MB), 14 kept, by `/etc/logrotate.d/looking-glass-mongod`. An older installation adds it once: `sudo database/mongo_log_rotation.sh --now` |

The replay needs nothing from you: it waits for each day's reports ("Waiting for the reports of …"), then replays the
day. The service writes only to `data/`; "Read-only file system" in its log means something tried to write elsewhere:
please report it as an issue.

### Watching it: Settings → Task monitor

Administrators watch the service on **Settings → Task monitor** (refreshed every five seconds while open): web service
memory, CPU, threads, uptime; requests now and per minute; background jobs; the slowest requests of the last day
(slower than `SLOW_REQUEST_S`, by route only); kept answers; MongoDB's memory; the computer's load, memory, swap and
disk; the pipeline's last run and schedule; recent starts, sign-in locks and admin alerts; and **In front of Looking
Glass**: whether Caddy is in front, or the command that puts it there (`sudo deploy/caddy_front.sh adopt`,
[INSTALLATION.md, B4c](INSTALLATION.md#b4c-caddy-in-front-of-a-running-installation-security)). A person is shown by
full name, else person code (`p-` and 20 letters and digits), never sign-in name.

Two actions, each needing a fresh sign-in and audit-logged:

- **Keep heavy answers for** (off, 30 s … 30 min; default 3 min, or `CACHE_TTL_S`): the Definitions lists, Intel summary
  and leads and the ATT&CK panel are kept that long and computed for one person at a time. New reports show within it;
  anyone's change shows at once.
- **Clear kept answers now**: the next visit computes afresh.

From a terminal: `./manage/slow_requests.py [--days N]` and `./tools/resource_check.py` (disk and memory against the
budgets in `.env`).

If Intel gathered or the services patterns could not be counted again, the earlier counts stay, it is retried after 30 s,
and a bell alert shows until it works; details in `journalctl -u looking-glass`.

### The report pipeline's runs

Each run writes `pipeline_status.json` in its data folder, read by the Task monitor's **Report pipeline** card and the
bell. A run **fails** (exit code 1, "had problems") when a report, file or rows were not loaded. Usual causes:
[not processed yet](TROUBLESHOOTING.md#a-report-is-listed-as-not-processed-yet),
[the mailbox check](TROUBLESHOOTING.md#the-mailbox-check),
[a run that ends with problems](TROUBLESHOOTING.md#a-report-run-ends-with-problems-where-it-used-to-say-ok). Others:

| Cause | What to do |
|---|---|
| Full API list | raise `REPORT_API_LIST_LIMIT` in the pipeline's `.env` |
| Report file or folder whose name cannot be a report name | moved to `quarantine/report-names/` |
| Password-protected zip | can never be unpacked: quarantined with its reason, not retried |
| Zip that cannot be unpacked, or over a limit | quarantined; a broken one is deleted and fetched again |
| Report file that stopped its loader process even alone (out of memory, crash) | first time a file error, retried next run. On 2 runs it moves to `quarantine/loader/<report>/` with a `.reason.txt`; some rows may be stored. To retry (more memory or fewer `WORKERS`), move it back to the path the `.reason.txt` names, `sorting_backup/<report>/<its own name>`; rows already stored are skipped. A file kept with a number in front of its name must get its own name back, or it loads as another file and its rows are stored twice |

**One run at a time.** Every run, also one by hand or from your own cron line, takes `shared/.pipeline.lock`.
A run that starts while another holds it stops with "Another pipeline run is in progress - exiting." and exit code 1,
changing nothing.

Loaded but needing a look, listed under **To check** (the run does not fail): CSV files whose name is not a report file
name, rows whose timestamp could not be read, rows with the same row hash as another row of their file, rows without a
timestamp (stored, shown on no page), files sent again under a name already loaded. **A CSV file whose name is not a
report file name is never loaded**; every run names it again (log `[NOT MATCHED]`, card, bell) until you rename or
remove it. Shadowserver's **domain (TLD) reports** (names with the country code followed by `_tld`) are genuine: leave
them in place. They are not loaded yet; a later update loads them. **Settings → Workers → Reports not loaded** lists
every report file kept and not loaded, with where and its size (a CSV too).

**The sender check's quarantine** (`quarantine/mail_auth/`) holds reports held back by `MAIL_AUTH=enforce` until an
administrator releases them, and e-mails neither validly signed by `MAIL_AUTH_DOMAIN` nor sent From it (unsigned too),
quarantined whatever the setting and never loaded. Every run purges the files of each e-mail older than
`QUARANTINE_KEEP_DAYS` days (10 unless set) and keeps its record (`quarantine/mail_auth/purged/` and the mail state);
the log says how many. A folder whose files cannot be removed is not marked purged: the next run retries. A release
confirmed on the server is never purged before the run takes it. A held-back report purged this way can no longer be
released (the mail server still holds the message). A report whose attachments use a name the quarantine reserves
(`RELEASE`, `meta.json` and the like), or none of whose files is in quarantine, is never released: Settings → Workers
offers no release, and the release request and `mail_auth.py release <id>` refuse it. A release that was asked but never
taken, or could not be taken, within the keep time is dropped with a log line saying which, and its files are purged.

**A file that changed under a name already loaded** is loaded again: rows already stored are refused as copies, new
ones added. A file only touched or copied again, same content, is not loaded again.

**Rows read.** The card and log account for every row: new, already in the database, repeated in the same file (stored
once), same row hash as another row (not stored), timestamp not readable (not stored), not written (retried next run).
These add up to the rows read. A CSV that starts with a byte-order mark gets its dates, and a row is never cut in two at an unusual line break.

- **A row that cannot be read as CSV** (a field over 16 MB, MongoDB's row limit, or a broken line) is counted as
  `rows_bad_csv`, listed under **To check**, not stored; the rest of its file loads.
- **A column named `_id`** is stored as `csv_id`.
- **A file with a header line and no rows** is noted once and not read again unless it changes.

### Changing settings without a terminal: Settings → Configuration

Every `.env` setting is listed there with the value in use, its source and default ([CONFIGURATION.md](CONFIGURATION.md)).
Tuning settings change within a safe range: **Save**, then **Restart now** when it suits (about a minute). Security,
audit and database settings show the exact `.env` line to change; passwords and tokens are never shown. Each save and
restart needs a recent sign-in and is audit-logged. **Use the default** undoes a kept value, as does deleting
`data/config.json` and running `deploy/reload.sh`.

## Accounts

Normally on the **Admin** page ([USER_GUIDE.md](USER_GUIDE.md)): approve sign-ups (the bell tells every
administrator), or invite with **Users → Add a person** (one-time sign-up link, 72 hours, `INVITE_HOURS`). **Disable**
stops an account signing in and keeps what it made; **Enable** restores its status. Deleting an account (Admin page or
`manage_users.py remove`) keeps its e-mail address only as a keyed hash for `DELETED_EMAIL_KEEP_MONTHS` months (default
24), so a sign-up with it makes no account; expired hashes are removed when the account list is written and after each
quarterly purge, with an audit entry giving the count. For recovery, on the command line:

```bash
manage/manage_users.py list                 # accounts, roles, MFA, recovery codes left
manage/manage_users.py add NAME --admin     # new administrator (asks for the password, shows the QR key)
manage/manage_users.py help                 # every command: passwd, mfa, role, remove
```

## The HTTPS certificate

A certificate bought for a domain (INSTALLATION.md, B4a) is renewed with `manage/install_cert.sh`, as Looking Glass's
user. It checks the new certificate first (key, domain, dates, chain) and changes nothing if a check fails; otherwise it
keeps the previous pair in `data/tls/previous-<time>/`, audit-logs the renewal, reloads the service and checks the site
over HTTPS. The bell warns administrators 30, 14 and 3 days before expiry, and once expired.
`manage/install_cert.sh --status` shows the certificate and its days left.

**Caddy.** On a public installation Caddy updates itself through Ubuntu's automatic updates. The bell says when a newer
Caddy is available or its updates do not install; then run `sudo deploy/caddy_front.sh update`. It checks the
repository's key against the pinned fingerprint first and changes nothing if it differs, updates Caddy only, keeps
Looking Glass's configuration, and checks the site through Caddy.

**The report feed.** Daily after 06:30 GMT, Looking Glass reads the signed report feed from GitHub. If that fails, or
has not happened for two days, the bell tells administrators daily, with the error; the last good copy is used meanwhile
(a new Shadowserver report may show without its mapping). Check the server reaches `raw.githubusercontent.com`;
Settings → Task monitor shows the last read. The feed's "built" time is not a warning sign.

### When the server's address changes

Looking Glass follows its own addresses (read every minute). Two settings do not; the bell warns administrators when
they stop matching (as does `tests/check_addresses.py`):

- **The self-signed certificate** names the addresses it was made with, so other computers get a name warning. Make it
  again, then trust it once more on each screen:
  ```bash
  deploy/make_tls_cert.sh <the name or address people use>
  ```
  With Caddy in front of an internal installation, the script also hands the certificate to Caddy
  (`sudo deploy/caddy_front.sh sync`; sudo may ask for your password). When sudo cannot be used or the hand-over fails,
  it says `NOT FINISHED` with the reason, exits with code 3 and prints that command: run it at once, because until then
  visitors get an error (502).
- **MongoDB on a network address** (`MONGO_BIND` in the pipeline's `.env`) cannot start on an address the server no
  longer has. Give the server its address back, or set `MONGO_BIND` to the new one, run `database/deploy.sh`, and change
  `MONGO_HOST` in the platform's `.env`.

Best: a fixed address (a DHCP reservation) or a name people use.

## Backups

**Daily.** The installer adds `deploy/backup_timer.sh`: at 04:40 UTC (plus up to 20 minutes) it runs
`manage/backup.sh --with-db --prune` as the service's user, in a sandbox that may write only the backup folder and
`data/update/`. It saves the platform folder (not `.venv` or `backups/`) and the report database (`mongodump`, read-only
account from `sudo deploy/backup_timer.sh db-account`), each streamed into encryption with a `.sha256` and its
signature. Only this run prunes: the newest `BACKUP_KEEP` (7) and all younger than `BACKUP_KEEP_DAYS` (14) stay. The
bell and Settings → Task monitor warn when a backup failed, is unsigned, not set up, or older than `BACKUP_STALE_HOURS`
(26) ([what to do](TROUBLESHOOTING.md#the-backup-needs-a-look)). `deploy/backup_timer.sh status`, `run` or `remove`.

**Where.** `BACKUP_DIR` in `.env` (a full path; default `~/backups`): another disk or a mounted share
(in /etc/fstab: the run needs it), or copy the files off the server. Refused: `/`, the home itself or its dot-folders,
and the platform folder (except `backups/`), a folder in it or above it. Rows the quarterly purge removed stay in the
dumps until pruned.

> **Condition: no public key, no backup.** `manage/backup.sh` refuses (exit code 3, "NOT BACKED UP") until your public
> key is in `platform/backup_public_key` (or `BACKUP_PUBLIC_KEY` in `platform/.env`), and prints how to make one.

**By hand,** as the service's user (root is refused):

```bash
manage/backup.sh [--with-db] [folder]                              # default BACKUP_DIR; a second one in the same second: -2
manage/verify_backup.sh [--identity KEY] [archive] [key.pub]       # the signature and checksum; with your private key, .env and the files
manage/restore_check.sh --identity KEY [archive] [key.pub]         # rehearse a restore, without touching this installation
```
A file that changes while being read is noted and the archive kept; any other failure or
a stop leaves no half-made archive.

**The key.** The server keeps only the public key; the private key stays with you, off the server: no restore without it
([step by step](#making-the-backup-key-step-by-step)).
The guided installer adds `age` when available, else `sudo apt install age`. `--unencrypted` makes a plain
platform archive (not recommended; never the database).

**Signed.** The checksum is signed with the installation's key (the one for the
[audit checkpoints](#audit-checkpoints)) and audit-logged ("Backup checksum signed"). The private key is **not** in the
backup; keep a copy of `data/audit_signing/signing_key.pub` with your backups for `verify_backup.sh` and
`restore_check.sh` on another computer. Both fail without the signature, the public key or the `.sha256` beside the
archive (`--allow-unsigned`, first, for one made before backups were signed).

**Rehearse the restore.** `manage/restore_check.sh --identity <your private key>` opens the archive into a temporary
folder and checks `.env`, the accounts, roles, settings, the TLS certificate and the audit log. It ends with "RESULT:
restorable" or says what is missing. Do it after each change to the backups, and now and then.

**Restore.**
1. Check the archive: `manage/verify_backup.sh --identity <your private key> <archive> <signing_key.pub>`.
2. Stop the service (`sudo systemctl stop looking-glass`) and move the current folder aside.
3. Unpack it in the parent folder: `age -d -i <your private key> <archive> | tar -xz` (or
   `gpg --decrypt <archive> | tar -xz`; an unencrypted one: `tar -xzf <archive>`).
4. Run `deploy/install.sh` (it recreates `.venv` and keeps `.env`) and start the service.
5. Sign in, open **Audit portal → Integrity and evidence** and verify the log; note the new signing key's fingerprint.
6. The report database, with an account that may write: `age -d -i <your private key> <name>-db-<time>.archive.gz.age |
   mongorestore --archive --gzip`.

> **Caution: keep `data/person_code.key` with `data/`.** It makes the per-account codes pages use instead of sign-in
> names. Never copy it to another installation, a ticket or a chat, and never delete it. Deleting it,
> or restoring `data/` from a backup made before it existed, makes a new key, clears everyone's map pins once and puts
> "A new key for the people codes was made" in the bell and audit log. If nobody removed the key or restored a backup,
> treat it as someone having had the server's files: check who has access, the audit log and
> `deploy/verify_install.py --fetch`. A damaged key (empty or cut) is also in the bell; pages that name people do not open until it is removed and Looking Glass is restarted
> (`deploy/reload.sh`). It is a secret like `.env` (whoever
> reads it can work out the code of a sign-in name they know); backups hold it encrypted. It also makes the hashes of
> deleted accounts' e-mail addresses (`deleted_emails` in `data/users.json`): with a new key they no longer match, so a
> deleted person's address can sign up again until deleted once more.

A restore brings the audit log back as it was at backup time; later entries are gone. Checkpoints noted after
the backup then point past the restored log's end; the verifier says so: the restore, not tampering. Note the restore
and the old and new key fingerprints with the audit papers.

### Making the backup key, step by step

Make the key **once**: the **private key** opens every backup and never goes on the server; the server locks each
backup with the **public key**.

**On Linux or macOS**

1. Install age: `sudo apt install age` (Debian or Ubuntu) or `brew install age` (macOS).
2. On your own computer, not the server: `age-keygen -o looking-glass-backup-key.txt`.
3. Take out the public half: `age-keygen -y looking-glass-backup-key.txt > backup_public_key` (one line starting with
   `age1`).
4. Copy `backup_public_key` beside `platform/.env` on the server, owned by the service's user (for example
   `scp backup_public_key server:`, then `sudo install -o <service user> -m 644 backup_public_key <platform folder>/`).
5. Run `manage/backup.sh` once (first `sudo apt install age` there if it is missing); it should end
   with an `.age` file.
6. Keep `looking-glass-backup-key.txt` safe off the server (a password manager or an encrypted USB stick), with a
   second copy elsewhere.
7. Rehearse a restore: `manage/restore_check.sh --identity /path/to/looking-glass-backup-key.txt` should end with
   "RESULT: restorable". Then remove the key.

**On Windows, with Looking Glass in WSL**

1. In PowerShell, install age for yourself: `winget install FiloSottile.age` (open a new PowerShell afterwards).
2. Make the key in your own folder: `age-keygen -o looking-glass-backup-key.txt`.
3. Take out the public half: `age-keygen -y looking-glass-backup-key.txt | Out-File -Encoding ascii backup_public_key`.
4. Copy it beside `platform/.env`. From the WSL terminal, with your Windows folder under `/mnt/c/Users/...`:
   `cp /mnt/c/Users/<you>/backup_public_key ~/<looking glass folder>/platform/backup_public_key`.
5. Run `manage/backup.sh` once in WSL (first `sudo apt install age` there if it is missing) and check that
   it ends with an `.age` file.
6. Rehearse a restore, reading the private key from Windows:
   `manage/restore_check.sh --identity /mnt/c/Users/<you>/looking-glass-backup-key.txt`. It should end with
   "RESULT: restorable".
7. Move `looking-glass-backup-key.txt` off the computer (a password manager or an encrypted USB stick, with a second
   copy elsewhere) and delete it from the Windows folder.

A key file saved on Windows works as it is: a byte-order mark, UTF-16 (what PowerShell's `>` writes) and Windows line
endings are accepted, for the public key and for the private key given with `--identity`.

**With GnuPG instead:** export your public key with `gpg --export --armor you@example.org > backup_public_key` and copy
it the same way; to open a backup, export your secret key (`gpg --export-secret-keys --armor you@example.org`) to a
file you give with `--identity`.

**If the private key is lost:** make a new pair, replace `backup_public_key` and make a fresh backup at once: older
backups stay locked to the lost key.

## Encryption at rest

MongoDB Community, the pipeline's report copies and `data/` are not encrypted by themselves. Use an **encrypted
volume**:

- **Linux:** put the database, report copies and Looking Glass on a LUKS volume (Ubuntu's installer offers "encrypt the
  disk"; for an existing server, a new LUKS volume for `/var/lib/mongodb` and the install folder). The key is typed at
  boot, or unlocked by the TPM or a key server (Clevis and Tang) for unattended restarts.
- **Windows with WSL:** turn on BitLocker (or Device encryption) for the Windows drive that holds WSL.

**Settings → Task monitor → Encryption at rest** shows whether the database, report copies, Looking Glass's data and
backups are on an encrypted volume (checked every 10 minutes; `at_rest.py`); the guided installer says so at the end.
Inside WSL it cannot see BitLocker: check in Windows. Backups are encrypted on their own, to your key
([Backups](#backups)). Together these meet NIST SP 800-53 SC-28.

## Audit checkpoints

Daily (`AUDIT_CHECKPOINT_HOURS`, default 24) the service writes a signed checkpoint of the audit log's head to
`data/audit_checkpoints/` and logs it ([AUDIT_LOG_PROOF.md](AUDIT_LOG_PROOF.md#between-audits-signed-checkpoints)).
Checkpoints only protect once a copy is kept **away from this server**; choose one way:

- **A copy folder:** set `AUDIT_CHECKPOINT_COPY_DIR` to a folder on another computer, mounted here, ideally a share
  where the service's user can write new files but not change or delete them. Add the folder to the service's sandbox
  once (it writes only to `data/` otherwise):
  ```bash
  sudo systemctl edit looking-glass      # add the two lines below, save, then: sudo systemctl restart looking-glass
  [Service]
  ReadWritePaths=-/mnt/lg-checkpoints
  ```
  Keep the `-` in front of the folder: without it, Looking Glass does not start at all while the share is not mounted.
  Use a folder outside `/tmp` and `/var/tmp`: the service has its own private ones, so a folder there is never the one
  it sees. A failed copy is said in the audit log; the next checkpoint retries.
- **Fetched by another computer:** from a computer of your own, copy the folder regularly (for example daily) with an
  account that can only read it:
  ```bash
  rsync -a --ignore-existing lgcopy@looking-glass-server:/path/to/platform/data/audit_checkpoints/ ~/lg-checkpoints/
  ```

To make one now, or to see the public key and its fingerprint:

```bash
.venv/bin/python audit_checkpoint.py now
.venv/bin/python audit_checkpoint.py key
```

Checkpoints need `ssh-keygen` (package `openssh-client`, on Ubuntu servers by default); without it they are written
unsigned and the Audit portal says so.

## The code check (Security → Code check)

Every release lists the SHA-256 of every file it ships. Daily at 03:45 UTC, and a few minutes after each start, Looking
Glass compares its code files (and the pipeline's, if on the same computer) with that list. It names:
- **Changed**: a shipped file whose content is now different;
- **Not in the release**: a file in a code folder that the release does not list.

It covers platform/ and the pipeline; the installer scripts at the top of the folder are not checked: compare them with
the release before running them again. Each finding is audit-logged once, and administrators see one bell alert while
any stands. An administrator confirms with their password and chooses, per file:

| Button | What it does |
|---|---|
| **This is ours, keep it.** | Keeps the file and its fingerprint as approved; found again if it changes. A file marked HIGH (code Python imports or the web server serves) and a symbolic link cannot be kept (plain line instead). Keeping a file marked not ours takes the mark back. A kept file that changed again shows **Changed again since it was kept as yours** and leaves the kept list until kept again |
| **Not ours, move to quarantine.** | Records the decision; the page gives the command to run on the server as the installation's account: `python3 deploy/verify_install.py --quarantine <path>`. The file is moved to `backups/quarantine-<time>/`, never deleted. On a HIGH row the only button is **Not ours: move this imported file out**, and its password window warns first: a HIGH file you added yourself belongs in `live_edits/ADDED`. A file listed there cannot be marked. A marked file that changes before it is moved loses its mark at the next check (audit-logged) |
| **Move this compiled file out** | The same for compiled Python |
| **Undo: don't move it.** | Shown on a row already marked not ours, until the command has run: with your password the mark is taken back (audit-logged); the file stays, undecided |

A wrong password or other refusal shows inside the password window, which stays open. What an action did is said under
**Last checked**, with how many more files that check found.

**A HIGH file you added on purpose** goes in `live_edits/ADDED` beside the installation, one line per file, so the
quarantine command never moves it; its row then reads **Listed in ADDED: kept until the next release**, with no button,
until a release ships the file. The service reads only that one file, read-only (its service file binds it:
`BindReadOnlyPaths=-<the Looking Glass folder>/live_edits/ADDED`; the `-` means no error when absent). Add lines with
`>>`; an editor that writes a new file in its place is seen only after the next restart. On an installation set up
before this line was in the template, `python3 deploy/service_unit.py check` reports the service file out of date;
`python3 deploy/service_unit.py install` writes it, with sudo.

Line format:
- `platform/<path>`: listed, kept until the next release, still HIGH;
- `platform/<path> sha256:<64 hex digits>`: listed with the SHA-256 it was landed with. While the file still has it, it
  leaves the HIGH alert and main list for the closed section **N files added here for the next release
  (live_edits/ADDED)**, and the bell keeps one low line, **N files landed on this server for the next release**. A file
  without a hash, or changed since it landed, stays HIGH with **Listed in ADDED, but not as it was landed**.

The key is the first word, so a path with a space cannot be listed; `#` starts a comment; a second word that is not a
hash counts as no hash. Hashes count only when the file belongs to the installation's own user and no other account can
write it; otherwise every line is a plain listing. A link, a non-regular file, a file over the reader's size limit or
text that is not UTF-8 lists nothing. The file must stay the same file (same inode).

To act on many files at once:

| Button | What it does |
|---|---|
| **Check now** | Runs the daily check at once; changes no code, no password |
| **Not ours: move all N added files to quarantine** | Marks the files not in the release as not ours, one password; the confirmation lists each file with its SHA-256. HIGH files (not compiled) and files listed in `live_edits/ADDED` are never in it: those stay one by one. Each file is audit-logged |
| **Keep all N changed files as ours** | Keeps every changed release file (not those reported HIGH), one password; the confirmation lists SHA-256s; **N files kept as ours** shows the list later. An approval ends when the file equals the release again; all are cleared when a new release is installed |
| **Mark all N compiled files to move** | Marks every compiled Python file on the list as not ours, one password; each audit-logged |

While any file is marked, a box says **N files marked, waiting to be moved.** and gives the command: run it once on the
server as the installation's user, first with `--dry-run` (says what would move, changes nothing), then without:
`python3 deploy/quarantine_run.py`. It moves each file only while its SHA-256 is still the marked one (a changed file is
left and named), never deletes anything and never runs as root. A moved file leaves the list on its own. When nothing is
waiting the page says **Nothing left to move**.

Then check the whole installation against the signed release (`deploy/verify_install.py --fetch`, see
[Checking a release's signature](INSTALLATION.md#checking-a-releases-signature)). Put back a changed or moved shipped
file with `git checkout <tag> -- platform/<path>`, then restart. The daily check reads files only and makes no outside
connection.

**Compiled Python.** When Looking Glass is started outside its service unit (for example `python app.py`), Python can
write `__pycache__/` beside the code. The check reports them as HIGH, as one audit entry (**Compiled Python beside the
code**) and one bell item, with the count and first paths; Security → Code check still lists each file with its SHA-256.
Move them aside with the command Settings gives, then start Looking Glass through its service.

The daily check, `deploy/verify_install.py` (with or without `--fetch`) and the update's old-file step treat a
maintainer's working copy (a folder with `tools/release_root`) like any installation, except these maintainer paths are
named and left out: `tools/release_root/`, files in `tools/` and `tests/` the release does not list, and files named in
the working copy's `.maintainer_paths` (a plain file, not a link, not group- or other-writable; a line that breaks these
rules exempts nothing and is shown). The update never moves those files. A folder without the release's lists is
reported as "no release lists: not checked", and the bell says so daily until they are there. What each message means:
[TROUBLESHOOTING.md, Install and update](TROUBLESHOOTING.md#install-and-update).

### What the service loaded, and the services' own sandbox checks

At every start the web service writes `data/served_build.json` (mode 600, shown nowhere): the fingerprint of every file
it loads (Python modules, `templates/`, `static/js/`, `static/css/`) and one over them. An update compares it with the
release it installed. `tests/run_admin_db_tests.sh` records its result beside it, in `data/admin_db_tests.json`, with the
fingerprint of the code it ran on.

Each service checks its own sandbox at start (`data/sandbox_selfcheck.json`). The two timer workers check at their next
run: the unusual-activity worker within its timer's interval (1 hour) and the connectors worker within 15 minutes, each
plus 10 minutes. If one has not checked since the web service last started by then, administrators see a bell alert (see
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-worker-has-not-checked-its-sandbox-since-the-restart)). The update helper
checks its sandbox when an update runs.

## The quarterly report and the purge

Looking Glass counts every ended quarter and keeps the result. **The quarterly purge is off on every installation until
an administrator turns it on** in Settings → Quarterly: while off, no report rows are deleted (the reports and bell say
so) and raw Shadowserver report rows are kept for good. Once on, raw rows are kept for about a quarter and a month, then
deleted.

**Turning it on or off:** Settings → Quarterly, the card at the top (administrators with the Settings permission).
**Turn on the quarterly purge** shows what will be deleted and when (the purge day, the cutoff and the rows the newest
VALID report counted; the last 31 days are kept; findings, cases, advisories and the quarterly reports never) and asks
for your own password (a wrong one counts like a failed sign-in). Done once, it stays on for every quarter. **Turn off
the quarterly purge** is there while it is on, with the same checks, and removes any waiting purge permit. Each change
is audit-logged ("Quarterly purge turned on" or "turned off": who, when, the rows it would delete then). The switch is
in `data/quarterly/purge_confirmed.json` (owner-only); do not edit it by hand. Turned on after a quarter's purge day,
nothing is deleted for that quarter: the next quarter's purge covers its rows.

The cycle, for every quarter once the purge is on (example: October to December 2026):

1. **The first check after 00:00 UTC on the next quarter's 3rd day (3 January 2027), once the last day's reports have
   arrived:** the service makes the reports: management PDF and summary CSV, advisor PDF and three CSVs, the purge CSV
   for administrators. Every accuracy check runs; outputs say **VALID** or **NOT VALID** at the top, and whether the
   purge was on or off.
2. **At once:** management, advisors and administrators each get one bell alert: "2026Q4 reports ready; download before
   Thursday 21 January 2027; the raw report rows older than Tuesday 22 December 2026 are deleted on Friday 22 January
   2027". With the purge off it says no report rows are deleted, and administrators get one more: "The quarterly purge
   is off: turn it on in Settings → Quarterly, or leave it off to keep every report row".
3. **The 15 working days (Monday to Friday) after the quarter:** people download their own copies: management its
   report and summary on the Executive portal, advisors theirs on the advisory portal, administrators only the purge CSV
   in Settings → Quarterly (administrators do not download the management or advisor reports; previewing a portal, they
   see the card with a note). Each download is sealed, its CSV stamped with who and when, and audit-logged.
4. **The next working day (purge day, 22 January 2027):** the pipeline's next run deletes report rows dated before the
   cutoff (purge day minus 31 days; the last 31 days stay), older quarters' rows too.
5. **After the purge:** the bell says how many rows were deleted, from how many collections, before which day; the audit
   log has a "Quarterly purge" entry; Settings → Quarterly shows it.

Public holidays are not counted. The report is made from the reports loaded by then; the last day's reports usually
arrive the next morning, so use **Make it again** in Settings → Quarterly once they are loaded (before the purge day).

**What is never deleted:** findings, cases, advisories, notes, the audit log, everything in the platform's `data/`
folder, and the quarterly reports (`data/quarterly/<YYYYQn>/`, with `summary.json`). Include `data/` in your backups
([Backups](#backups)). Only the pipeline's report collections lose old rows; `files_*` and `discovered_fields_*` stay.

**Who deletes:** the database pipeline, on its own account, never the web service. The service only writes a *purge
permit* to `data/quarterly/<YYYYQn>/purge_permit.json`, only when the report is VALID, made before the purge day **and**
the purge is on. The pipeline reads it and `data/quarterly/purge_confirmed.json`, works out the dates itself and refuses
anything else: purge not turned on ("refused: the purge is not turned on in Settings → Quarterly", logged once per
quarter), no permit, a permit that is not VALID, dates that are not the rule's, a cutoff within 31 days of today, or a
quarter already purged.

**Confirmed on the server, every quarter:** each quarter's purge also waits for a person on the server ("waits for
confirmation on the server"). In the database folder, on the pipeline's own account:

```bash
./confirm_purge.sh             # the quarter due (and the next one): its purge day, its cutoff, whether it waits
./confirm_purge.sh 2026Q4      # shows that quarter and its VALID permit, asks, then confirms it (--yes: no question)
```

A quarter can be confirmed once its permit is there and VALID, also before its purge day. The command deletes nothing:
the purge runs at the pipeline's first run on or after the purge day. The confirmation (pipeline `DATA_DIR`,
`confirmed_purges/<quarter>.json`) holds the SHA-256 of the permit it confirmed: a permit made again (**Make it again**)
needs `./confirm_purge.sh <quarter>` again. The result is in `quarterly_purge_status.json` there and in the log
(`[PURGE]` lines); a purge that cannot run never stops the pipeline's run. To check: `cat <pipeline
DATA_DIR>/quarterly_purge_status.json` shows the last check (`outcome` done, refused or failed, with `why`) and every
purge, per collection.

**When a report is NOT VALID:** the bell names the failed checks; no permit is written, so nothing is deleted for that
quarter. In Settings → Quarterly, open the report's **Accuracy checks** (also
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-quarterly-report-is-not-valid-or-a-quarterly-pdf-is-not-made)):
- *collection could not be read*: MongoDB could not answer (a broken view, a permissions change). Fix it, then **Make it
  again**;
- *3 independent recount*: rows arrived or were removed while counting (a pipeline run at the same moment). Make it
  again once the run has finished;
- *8 no address in any output*: a text carried an address (for example a decision's comment the masking missed): every
  output was removed. Tell the Looking Glass maintainers; do not copy the text anywhere.
Made again and VALID before the purge day, the report writes the permit (purge on) and the purge runs on its day. Made
after the purge day, it writes no permit: the next quarter's purge covers those rows.

**Making a report again:** Settings → Quarterly → **Make it again** (administrators; audit-logged as "Quarterly report
made"). It replaces the kept report of an ended quarter, and offers only ended quarters of the last four with report
rows (from the oldest report day in the database on; kept in `data/quarterly/state.json`, refreshed every six hours,
after a report is made and after a purge). A quarter whose raw rows were purged cannot be counted again: its kept report
stays the record.

**The report, the purge and the pipeline never overlap.** A report waits for a running pipeline load and is retried 10
minutes later; while one is made, no pipeline run starts. The purge is skipped while a report is being made and retried
at the next run. Make it again says "The database pipeline is loading reports now: try again in a few minutes." while a
load runs.

**What the cards say:** the cards on the Executive portal, the advisory portal and Settings → Quarterly say what is true
now: the purge's switch today, each quarter's purge as it stands (for example "No purge for this quarter: its purge day
(Thursday 22 October 2026) had passed when it was made"), where a quarter stands even before any report exists, and a
quarter with no report rows in plain words. The PDFs and the purge CSV keep what was true when the report was made and
say so; a quarter with no report rows says so on every PDF page and on its CSVs' first lines. A card that says Looking
Glass could not be reached: see [TROUBLESHOOTING.md, PDFs and downloads](TROUBLESHOOTING.md#pdfs-and-downloads).

## Updating from Settings (`deploy/update_helper.sh`)

Settings → Update writes `data/update/request.json`; the update helper's path unit starts `deploy/update_run.py` as the
installation's user (`deploy/update_helper.sh install`, once, with sudo; `status` and `remove` as for the other
helpers). The run, in this order: the backup (`manage/backup.sh` into `backups/before-update-<time>/`), the release tag
fetched from GitHub and its signature checked against the maintainer's key (fingerprint in
[Checking a release's signature](INSTALLATION.md#checking-a-releases-signature)), the code moved to it (a fast-forward,
so a later `git pull` still works), `deploy/update_libraries.sh`, `deploy/reload.sh` and its health check. A failure
before the code moved changes nothing; after it, the previous commit, its libraries and a restart are put back. It
refuses an older release, a tag not signed by that key, a request older than 15 minutes, a folder not installed from a
release (no `.release_fingerprints`), and shipped files changed here (`git status`). One run at a time.

Every step and printed line goes to `data/update/log.jsonl` (last 2,000 lines kept) and `data/update/status.json`, which
the page shows. The audit log gets `update_requested` or `update_check_requested` from the page and `update_done`,
`update_failed`, `update_rolled_back` or `update_checked` from the run. To look for a release from the server:
`deploy/update_helper.sh check`; the helper's journal: `journalctl -u <service>-update`.

## Updating the libraries on purpose

Installations take their Python libraries from the lock files only (`requirements.lock` of the platform and pipeline,
`docs/requirements.lock` for the documentation site), every file checked against its sha256
([INSTALLATION.md, The libraries](INSTALLATION.md#the-libraries-only-files-that-match-the-lock)). A library changes
only when someone makes the locks again, on purpose, and commits the result:

1. **Change the range, if needed,** in the `requirements.txt` beside the lock (each library up to its next major
   version). A raised cap is kept only once the new major version passes the full checklist (step 3).
2. **Make the locks again** (needs the internet; from the platform folder):
   ```bash
   tools/lock_requirements.sh              # adds or removes what requirements.txt changed; other versions stay
   tools/lock_requirements.sh --upgrade    # the newest version of every library inside its range
   ```
   It writes the three locks, checks every locked version is inside its range and every library's dependencies are in
   the lock for Python 3.12, 3.13 and 3.14 on x86_64 and aarch64. It installs its own tool (pip-tools) from
   `tools/lock_tools.lock`; `tools/lock_requirements.sh --tools` remakes that lock after a change in
   `tools/lock_tools.in`.
3. **Run the full release checklist**, `tests/run_all_checks.sh` among it (`tests/check_libraries.py`: what the
   platform uses of each library; `tests/check_installer_supply.py`: the locks against their ranges and every install
   path; `tests/check_requirements_complete.py`: each `requirements.txt` names every library its code imports, and only
   those, each with an upper bound). The page sweep opens every page of every role in a browser on a test installation
   with made-up data, with two click-through steps: an analyst sends an organisation alone to management, and
   management opens a review on its own past day (a day older than the days kept says it could not be loaded). It runs
   only on a test computer keeping at least 5 GB of memory available while the browser is up, checked before and during;
   otherwise the stage waits and is never counted as passed.
4. **Check the locked versions for known vulnerabilities:**
   ```bash
   pip-audit --require-hashes --disable-pip -r requirements.lock -r ../database/requirements.lock -r ../docs/requirements.lock
   ```
   (GitHub's checks run the same on every change.)
5. **Build the release's library bundle** for the library repository and for computers without internet:
   ```bash
   tools/build_wheelhouse.sh <release tag> <output folder>
   ```
   It downloads exactly the locked files for the six supported computers, checks each against its lock, writes
   `SHA256SUMS` and stops if a library has no ready-built file for one. The release attaches
   `looking-glass-libraries-<release>.tar.gz` to that release in the library repository.
6. **Installations then update** with `deploy/update_libraries.sh` (INSTALLATION.md, Updating). The update moves files
   the release no longer ships into a backup folder; see Updating.

**Withdrawing a release.** Only the maintainer withdraws a release. Its library bundle goes with it, the same day: the
release of the same tag in the library repository, with `looking-glass-libraries-<release>.tar.gz` and its `.sha256`,
is removed too.

Never install a library into `.venv` by hand: the next update replaces the environment from the lock. The environments
in `.venvs/` (the one in use and the one before) are rebuilt from the locks when needed and are not backed up.

## Reference data

### Network names (`data/asns.json`)
Turns AS numbers into company names, and gives each network a type and a stable demo alias:
```bash
.venv/bin/python manage/asn_registry.py 7      # add the AS numbers seen in the last 7 days
```
New numbers are looked up in RIPEstat and added with `"reviewed": false`. To correct a name, edit `name` and set
`"reviewed": true`; the service picks it up by itself.

### Infection knowledge base (`data/infections.json`)
What each infection is and the recommended action, shown in the details and analyses.
```bash
.venv/bin/python manage/infections_missing.py 7   # infections seen in 7 days with no entry yet
```
It writes stubs to `data/infections_missing.json`. Write the entries (title, type, description, action, confidence) into
`data/infections.json`; open pages pick them up within 10 minutes.

Simpler: give a person the **Researcher/TI** (researcher or threat intelligence analyst) role. The **Definitions** page
lists the names Malpedia does not know (new report names appear by themselves) and saves definitions with references to
`data/definitions.json`, which takes precedence over `data/infections.json`, is never part of a release (upgrades keep
it) and is in the backups.

Updates replace `data/infections.json` and `data/issues.json` (shipped definitions, signed *Looking Glass*) and never
touch what a site wrote: `data/definitions.json`, `data/notes.json` (researchers' notes), `data/combo_codes.json`
(combination codes), `data/findings.json` (findings and history) and `data/seen_names.json` (where and when each name
was last seen), all in the backups. A site definition still overrides a shipped one of the same name; to take the
shipped one, delete the site's entry from `data/definitions.json`.

### Researchers' notes (`data/notes.json`) and last seen (`data/seen_names.json`)
Notes are written on the Definitions page and shown on every card and in the PDF reports; the author or an
administrator removes them there. The last-seen record fills itself: once from the last 14 days (in the background
after the first start; `data/seen_names.json.done` marks it done, delete both files to rebuild) and then from every
replay day. It keeps 30 days.

### Combination codes (`data/combo_codes.json`) and findings (`data/findings.json`)
Every code a researcher is shown is written to `data/combo_codes.json` (the twenty thousand most recent), so an analyst
can resolve it after its days have left memory. A history search reads at most 31 days, one day at a time, only the
reports of that name, in a background thread (one search at a time per analyst); a finished search is held for an hour,
in memory and in `data/combo_exports/` (owner-only), then deleted. Findings are never deleted by the platform; a closed
finding stays under *All*.

### Report definitions (`data/service_reports.json`)
Plain-language definitions of every Shadowserver report, with its severity and a link to its page. When Shadowserver
adds a report type, add an entry with the collection name as key.

### Region maps (`static/data/adm1/`)
A map for every country and territory, grouped by continent in `index.json`: about 200 countries with first-level
regions (geoBoundaries ADM1), the rest one area (geoBoundaries ADM0, or Natural Earth). Each file carries its own source
licence. `manage/fetch_world_boundaries.py --out static/data/adm1` downloads them again; `manage/region_aliases.py`
re-links region names found in reports to map regions (needs Ubuntu's `iso-codes` package). Where a report spells a
region the map does not know, an administrator links it on the Settings page (Region names, "Match"); choices are kept
in `data/region_matches.json`.

### Offline name sources (`data/names_misp_galaxy.json`, `data/names_attack.json`)
MISP Galaxy and MITRE ATT&CK explain names that neither the researchers nor Malpedia explain, shown under "Also
described by" on every card (see the User Guide, Definitions).
```bash
manage/fetch_offline_names.py [--force | --status | --full | --only kev | --schedule | --unschedule]
```
It downloads at most once a week (`--force` now, `--status` what is installed, `--full` ignores
`data/names_sources_state.json`, `--schedule` adds Mondays 04:17 to the user's crontab tagged
`# looking-glass-name-sources`, one line per installation folder, which the uninstaller removes). An invalid, too small
or under-70% download is refused and the old copy kept (reason in `data/names_refresh.log` and
`data/names_refresh.json`; every refresh is audit-logged). Administrators can also use **Refresh sources** on the
Definitions page (once an hour). The script also downloads MITRE CTID's KEV → ATT&CK mappings (`data/attack_kev.json`);
a new ATT&CK version sends the report mappings it touches back to "please check" (`data/attack_mappings.json`; rules in
the shipped `data/attack_rules.json`), with one notice on the Definitions page and one audit entry.

## Checking your installation

**On your live server**, these read only, and none runs the test suite:

| Command | What it checks | Time |
|---|---|---|
| `database/check.sh` | the pipeline's setup: the MongoDB service and its memory limits, MongoDB sign-in, indexes, the records' structure, the data folders and the mailbox sign-in | 1 min |
| `tools/envcheck.sh` | Python, the libraries' folder, and whether MongoDB is reachable | seconds |
| `deploy/verify_install.py` | every installed code file against the release's file list (`--fetch`: against the signed release on GitHub, signature checked; it connects) | seconds |
| `deploy/verify_install.py --links-only` | the start check the service runs before every start (no link and no unshipped entry in the code folders) | seconds |
| Settings (the checks there) | the code check, the service files, the Task monitor, the MongoDB certificate and the other checks Settings shows | at once |

**The security self-test**, listed apart because it is not read only: `security_testing/security_retest.py` ▶ runs about
120 checks of every security protection against the running service and must end with ALL PASSED; a check it could not
run fails the run (exit code 1) and is named with what it needs (about 2 minutes). It creates and removes its own
self-test accounts, signs in and out, and writes audit entries; it changes none of your data. The go-live check runs it
after each update, as a named step, with the maintainer's approval; you may also run it by hand:

```bash
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
```

It refuses to run without `LG_LIVE_RETEST=1` (or `--live`). After each update the go-live check also runs its own short
list of read-only checks against the live database ([Two switches for the test suite](#two-switches-for-the-test-suite));
you do not run them by hand.

**On a test system with made-up data only, never on a live server**, the full test suite:

| Command | What it checks | Time |
|---|---|---|
| `tests/run_all_checks.sh` | replay schedule, new reports on both platforms, consistency of every figure, totals against MongoDB, every statistic and filter of both platforms and the Executive portal against MongoDB, report downloads, CSV formula safety, masking (fails on any leak), privacy and roles, Intel gathered, researchers' notes, cross-report filters | 4 min |
| `tests/run_admin_db_tests.sh` | the checks that need a throwaway database (new collections, the quarterly report and purge, the pipeline's own database checks), with the MongoDB administrator account read once with sudo from `/etc/looking-glass/mongo-admin.env`. A skipped part, or no pipeline folder to run its checks in, fails it | a few min |

**To run the suite on a test system** (its own machine or separate installation, made-up data only):
1. Point the checks at the test system's own database and service: `MONGO_HOST` and `MONGO_PORT` for its MongoDB,
   `LG_PORT` for its Looking Glass service, in the environment of the run.
2. Set `LG_TEST_SYSTEM=1` only on a machine that holds no live data. Without it, the suite refuses MongoDB's standard
   port 27017 and the platform's standard web ports 5000 and 5001.
3. Run `bash tests/run_all_checks.sh` in that installation's platform folder, then `tests/run_admin_db_tests.sh`.

Never point the suite at a machine that holds live data, and never set `LG_TEST_SYSTEM=1` there. Checks that create
reports use throwaway databases and drop them. They reach the API with the local automation key
(`data/automation.key`), accepted from this computer only.

### Two switches for the test suite

**`LG_TEST_SYSTEM=1`: this machine is a test system.** The suite never connects to a database or web port you have not
set for it; with nothing set, the database tests take their no-database path or stop with a clear message. Pointed at
MongoDB's standard port 27017 or the platform's standard web ports 5000 and 5001, they refuse unless `LG_TEST_SYSTEM=1`
is set. Set it ONLY on a machine that holds no live data: a test or demo system with made-up data. Never set it on your
live server. A port read from an installed platform's own settings files (`platform/.env`, `database/.env`, the
pipeline's `.env`) counts as live, whatever its number, and is refused unless `LG_TEST_SYSTEM=1` is set. A port given
directly in the environment for the run is used as given; 27017, 5000 and 5001 are refused as before. A refused port is
a failed check (exit 3), never a skip; "nothing set" is a skip (exit 77), which a release run (`LG_NO_SKIP=1`) counts as
a failure.

**`LG_LIVE_READONLY=1`: the go-live check after an update.** Set only by the go-live check, never by hand. It lets a
short, named list of read-only checks read the live database: `check_field_classes.py` and `check_never_mask.py` (they
only count and report), `check_front_door_not_local.py` (the front door is never treated as this computer), and the
read-only checks the go-live check names. Every other test still refuses. A listed check refuses to run if its code
holds any write to the database.

What to do when a test refuses: [TROUBLESHOOTING.md, The checks](TROUBLESHOOTING.md#the-checks).

## Diagnostics (`tools/`)

| Script | Shows |
|---|---|
| `tools/envcheck.sh` | Python, venv, and whether MongoDB is reachable |
| `tools/quickcheck.py` | connection, indexes, collection size, a timed sample query |
| `tools/diagnose_reports.py [collection...]` | which reports are used, and what the others lack |
| `tools/discover.py`, `tools/show_srcdst.py` | a survey of every collection (written to `data/discovery.json`, owner-only; every value taken from a record is masked: no address, host name or e-mail) |
| `tools/analyze_services.py` | the fields of the services reports |
| `tools/daysize.py YYYY-MM-DD` | the size of one day |
| `tools/report_arrivals.py [day]` | when each report of a day arrived in MongoDB |
| `tools/check_reports.py [day]` | MongoDB against what the running service has loaded |
| `tools/list_infections.py [day]` | every infection of a day with counts |
| `tools/malpedia_check.py` | which infections Malpedia knows |

A report listed as "not processed yet", and every other known problem with its fix:
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-report-is-listed-as-not-processed-yet).
