# Running Looking Glass day to day

Commands are run in the platform folder as the user the service runs as. Scripts marked ▶ start themselves with the
project's Python (`.venv`); run the others with `.venv/bin/python <script>`.

## Folders

| Folder | What is in it |
|---|---|
| `deploy/` | installing and running the service: `install.sh`, the service template, HTTPS certificate, reload, read-only database account |
| `manage/` | looking after a running installation: accounts, backups, network names, infection knowledge base, region maps |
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
| Health | `curl -s localhost:<your port>/healthz` (or `curl -sk https://localhost:<your port>/healthz` with HTTPS; `<your port>` is the port you selected, `LG_PORT` in `.env`); on this computer only, others get "Not Found" |
| HTTPS certificate for other screens | `deploy/make_tls_cert.sh [extra names or addresses]` ▶ (run as the service's user; renews by running it again; with Caddy in front it asks for sudo to hand Caddy the new certificate, and exits with code 3, `NOT FINISHED`, when it could not) |
| Caddy in front (public installations) | `sudo deploy/caddy_front.sh status`; to update now: `sudo deploy/caddy_front.sh update` |
| MongoDB's own log | `/var/log/mongodb/mongod.log`, rotated daily (or past 100 MB), 14 kept, by `/etc/logrotate.d/looking-glass-mongod`. Installed with MongoDB from 2026-11-17; an older installation adds it once: `sudo database/mongo_log_rotation.sh --now` |

The replay needs nothing from you: it waits for each day's reports, then replays the day. The intro page and the
top bar show "Waiting for the reports of …" while it waits.

The service may read its code but not change it: its folder is read-only for it, and `data/` is the one place it
writes. If you see "Read-only file system" in its log, something tried to write outside `data/`. Please report it as an
issue.

### Watching it: Settings → Task monitor

Administrators can watch the service without a terminal on **Settings → Task monitor**, refreshed every five seconds
while the tab is open: the web service's memory, CPU, threads and uptime; requests running now and per minute over
the last hour; whether each background job is running; the slowest requests of the last day (every request slower
than `SLOW_REQUEST_S`, by route only); the kept answers; MongoDB's memory; the computer's load, memory, swap and disk;
the pipeline's last run and schedule; recent starts, sign-in locks and the admins' alerts; and **In front of Looking
Glass**: whether Caddy is in front, or, when Looking Glass answers the network itself, the one command that puts Caddy
in front of it (`sudo deploy/caddy_front.sh adopt`, [INSTALLATION.md, B4c](INSTALLATION.md#b4c-caddy-in-front-of-a-running-installation-security)).
Where the tab names a person (a request running now, a sign-in lock, an alert), it shows their full name, else their
person code (`p-` and 20 letters and digits), never their sign-in name.

Two actions are there, each needing a fresh sign-in and written to the audit log:

- **Keep heavy answers for** (off, 30 s … 30 min; default 3 min, or `CACHE_TTL_S`). The Definitions lists, Intel
  summary and leads and the ATT&CK panel take seconds to compute with a lot of data; Looking Glass keeps each answer for
  that time and computes it for one person at a time. A kept answer is exactly what was computed: always correct, only
  as recent as the time chosen. New reports show within it; anyone's change shows at once.
- **Clear kept answers now**: the next visit computes afresh.

From a terminal: `./manage/slow_requests.py [--days N]` (the slow requests) and `./tools/resource_check.py` (disk and
memory against the budgets in `.env`).

If Intel gathered or the services patterns could not be counted again (a record no rule expected, say), the earlier
counts stay on screen, it is tried again after 30 s, and an alert shows on the administrators' bell and here until it
works; the details are in the service log (`journalctl -u looking-glass`).

### The report pipeline's runs

Each run of the database pipeline writes how it went to `pipeline_status.json` in its data folder, which the Task
monitor's **Report pipeline** card and the administrators' bell read. A run **fails** (exit code 1, "had problems")
whenever a report, a file or rows were not loaded:

- a file that could not be loaded, or rows that could not be written (both tried again next run);
- the mailbox that could not be read, or the Shadowserver API that could not be used with no other way working;
- a report that could not be downloaded from the API, a full API list (raise `REPORT_API_LIST_LIMIT` in the
  pipeline's `.env`), an e-mail attachment that could not be saved, or a report link that could not be downloaded;
- a zip file that could not be unpacked, one moved to quarantine (a limit, or a file that cannot be unpacked), or a
  broken one that was deleted to be fetched again;
- a report file or folder whose name cannot be a report name, moved to `quarantine/report-names/`;
- a zip file encrypted with a password: it can never be unpacked, so it is moved to quarantine with its reason and
  not tried again at every run;
- a report that could not be read from the sorted folder;
- a report file that stopped its loader process even when loaded on its own (out of memory, or a crash): the first
  time it is a file error, and it is tried again on the next run (the system can end a loader process when the whole
  computer is short of memory, whatever file it was loading). Only a file that does so on 2 runs is moved to
  `quarantine/loader/<report>/` with a `.reason.txt` beside it; the other files load as usual. Some of its rows may
  already be stored. To try it again, for example with more memory or fewer `WORKERS`, move it back to the path its
  `.reason.txt` names, `sorting_backup/<report>/<its own name>`: the next run loads it again and skips the rows
  already stored. A file kept in quarantine with a number in front of its name (one of the same name was there
  already) must get its own name back, or it is loaded as another report file and its rows are stored twice.

**One run at a time.** Every run takes the pipeline folder's run lock, `.pipeline.lock`, also when the pipeline is
started by hand or from your own cron line rather than by `run.sh`. A run that starts while another holds it stops at
once with "Another pipeline run is in progress - exiting." and exit code 1, and changes nothing.

What loaded but needs a look is listed under **To check** and does not fail the run: among others, CSV files whose
name is not a report file name, rows whose timestamp could not be read, rows with the same row hash as another row of
their file, rows without a timestamp (stored, but no page shows them), and files sent again under a name already
loaded. **A CSV file whose name is not a report file name is never loaded**, and every run names it again (in the log
as `[NOT MATCHED]`, on the card and on the bell) until you rename it to a report file name or remove it once checked.
Shadowserver's **domain (TLD) reports** (names holding the country code followed by `_tld`) are among these files but
are genuine reports: leave them in place. Looking Glass does not load them yet and a later update loads them; the
run's warning and log name each as "a domain (TLD) report, not loaded yet", not as a file to rename, the bell names
them for what they are, and **Settings → Workers → Reports not loaded** lists every report file kept and not
loaded, with where it is kept and its size (a CSV of the list too).

**The sender check's quarantine** (`quarantine/mail_auth/`) holds two kinds of e-mail: reports held back by blocking
(`MAIL_AUTH=enforce`) until an administrator releases them, and e-mails neither validly signed by `MAIL_AUTH_DOMAIN`
nor sent From it (unsigned mail too), which are quarantined whatever the blocking setting and never loaded. Every run
purges the files of each quarantined e-mail older than `QUARANTINE_KEEP_DAYS` days (10 unless set otherwise) and keeps
its record (`quarantine/mail_auth/purged/` and the mail state); the log says how many. A folder whose files cannot be
removed is not marked purged: the log names it and the next run tries again. A release confirmed on the server is
never purged before the run takes it. A held-back report purged this way can no longer be released; the mail server
still holds the message. A held-back report whose attachments use a name the quarantine reserves (`RELEASE`,
`meta.json` and the like) is never released: Settings → Workers offers no release for it, and the release request
and `mail_auth.py release <id>` refuse it with that reason; so is one none of whose files is in quarantine (an earlier
purge stopped halfway, or its files could not be saved), and the next purge finishes it. A release that was asked but
never taken, or could not be taken, within the keep time is dropped with a log line saying which, and its files are
purged.
**A file that changed under a name already loaded** (a report sent again with other content) is loaded again: the rows
already stored are refused as copies and the new ones are added. A file only touched or copied again, with the same
content, is not loaded again.

**Rows read.** The card and the log account for every row read: new, already in the database, repeated in the same
file (stored once), the same row hash as another row (not stored), a timestamp that could not be read (not stored)
and not written (tried again next run). These parts add up to the rows read. A CSV that starts with a byte-order mark
gets its dates, and a row is never cut in two at an unusual line break.

- **A row that cannot be read as CSV** (a field larger than 16 MB, MongoDB's own limit for a row, or a broken line)
  is counted as `rows_bad_csv`, is part of the rows read and is listed under **To check**; it is not stored, and the
  rest of its file is loaded.
- **A column named `_id`** in a report is stored as `csv_id`, so its values no longer collide with the database's
  own row ids.
- **A file with a header line and no rows** is noted once and not read again at every run, unless the file changes.

### Changing settings without a terminal: Settings → Configuration

Every setting in `.env` is listed there in plain words, with the value in use, where it comes from and its default
([CONFIGURATION.md](CONFIGURATION.md)). The tuning settings (replay, loading, memory and speed, findings, alerts) can
be changed within a safe range: **Save**, then **Restart now** when it suits (about a minute while the days are loaded
again; everyone's pages pause, then carry on). The security, audit and database settings are shown with the exact line
to change in `.env` on the server; passwords and tokens are never shown. Each save and restart needs a recent sign-in
and is in the audit log. A value kept there can be undone with **Use the default**, or by deleting `data/config.json`
and running `deploy/reload.sh`.

## Accounts

Normally done on the **Admin** page ([USER_GUIDE.md](USER_GUIDE.md)): approve people who signed up (the bell tells
every administrator), or invite someone with **Users → Add a person** (a one-time sign-up link, 72 hours,
`INVITE_HOURS`). **Disable** stops an account signing in and keeps everything it made; **Enable** gives it back the
status it had. Deleting an account (the Admin page or `manage_users.py remove`) keeps its e-mail address only as a
keyed hash for `DELETED_EMAIL_KEEP_MONTHS` months (default 24, in `.env`), so a sign-up with it makes no account;
expired hashes are removed whenever the account list is written and after each quarterly purge, with an audit entry giving the count. On the
command line, for recovery:

```bash
manage/manage_users.py list                 # accounts, roles, MFA, recovery codes left
manage/manage_users.py add NAME --admin     # new administrator (asks for the password, shows the QR key)
manage/manage_users.py help                 # every command: passwd, mfa, role, remove
```

## The HTTPS certificate

A certificate bought for a domain (INSTALLATION.md, B4a) is renewed with `manage/install_cert.sh`, run as Looking
Glass's user. It checks the new certificate first (key, domain, dates, chain) and changes nothing if a check fails;
otherwise it keeps the previous pair in `data/tls/previous-<time>/`, records the renewal in the audit log, reloads the
service and checks the site over HTTPS. The bell warns administrators 30, 14 and 3 days before expiry, and once it has
expired. `manage/install_cert.sh --status` shows the installed certificate and its days left.

**Caddy.** On a public installation Caddy updates itself through Ubuntu's automatic updates. The bell tells
administrators when a newer Caddy is available or when its updates do not install by themselves; then run
`sudo deploy/caddy_front.sh update`. It checks the repository's key against the pinned fingerprint first and changes
nothing if it differs, updates Caddy only, keeps Looking Glass's configuration, and checks the site through Caddy.

**The report feed.** Once a day after 06:30 GMT, Looking Glass reads the published, signed report feed (Shadowserver's
report types, their pages and how each one is mapped) from GitHub. If that read fails, or has not happened for two days,
the bell tells administrators every day, with the error; the last good copy is used meanwhile, so a new Shadowserver
report may show without its mapping until the read works again. Check that the server reaches
`raw.githubusercontent.com`; Settings → Task monitor shows the last read. The feed's own "built" time is not a warning
sign: it only changes when Shadowserver's reports change.

### When the server's address changes

Looking Glass follows its own addresses by itself (it reads them again every minute). Two settings do not, and the bell
warns administrators when they stop matching (the installation check, `tests/check_addresses.py`, says the same):

- **The self-signed certificate** names the server's addresses as they were when it was made, so other computers get a
  name warning. Make it again, then trust it once more on each screen:
  ```bash
  deploy/make_tls_cert.sh <the name or address people use>
  ```
  (A certificate made before 2026-11-19 also names the product; making it again replaces that too.) With Caddy in
  front of an internal installation, the script also hands the new certificate to Caddy itself
  (`sudo deploy/caddy_front.sh sync`; sudo may ask for your password), and says when Caddy answers with it. When sudo
  cannot be used or the hand-over fails, it says `NOT FINISHED` with the reason, exits with code 3 and prints that
  command: run it at once, because until then visitors get an error (502).
- **MongoDB on a network address** (the pipeline here, the platform on another computer: `MONGO_BIND` in the
  pipeline's `.env`) cannot start on an address the server no longer has. Give the server its address back, or set
  `MONGO_BIND` to the new one, run `database/deploy.sh`, and change `MONGO_HOST` in the platform's `.env`.

Best: give the server a fixed address (a DHCP reservation on your DHCP server or router) or a name people use.

## Backups

Run these as the service's own user (the owner of `data/`):

```bash
manage/backup.sh [folder]                                          # default ~/backups; encrypted, mode 600, a .sha256 file and its signature (a second one in the same second: -2)
manage/verify_backup.sh [--identity KEY] [archive] [key.pub]       # the signature and checksum; with your private key, .env and the files
manage/restore_check.sh --identity KEY [archive] [key.pub]         # rehearse a restore, without touching this installation
```
The archive holds the code, `.env` and all of `data/` (accounts, sessions, audit log, settings, certificates), not
`.venv`. Those are secrets, so the archive is **encrypted to your own key** and copied to safe storage off the computer,
with its `.sha256` and `.sha256.sig`.

The service keeps running during a backup. When a file changes while it is being read (the service was writing it),
the backup goes on and prints a note: "a file changed while it was being read (the service was writing it); the backup
holds it as it was then". It is still checksummed and signed. Any other failure stops it with "NOT BACKED UP" (exit
code 3) and leaves no half-made archive.

> **Condition: no public key, no backup.** `manage/backup.sh` refuses to run until your public key is in
> `data/backup_public_key` (or `BACKUP_PUBLIC_KEY` in `.env`): it exits with "NOT BACKED UP" (exit code 3) and
> prints how to make one. Do this once, right after installing or updating. A scheduled backup made before
> 2026-11-15 also stops until the key is there: check its output.

**Encrypted.** The server keeps only a public key; the private key stays with you, off the server, so a backup that
leaves the server, or the server itself if it is broken into, cannot be read with what is on it. Make a key once, on
your own computer, with [age](https://age-encryption.org) or GnuPG (step by step below):

```bash
age-keygen -o looking-glass-backup-key.txt                         # keep this file safe: it opens every backup
age-keygen -y looking-glass-backup-key.txt > backup_public_key     # the public half, for the server
#   or, with GnuPG:  gpg --export --armor you@example.org > backup_public_key
```
Copy `backup_public_key` to `data/backup_public_key` on the server (or point `BACKUP_PUBLIC_KEY` in `.env` at it).

`backup.sh` then streams the archive straight into encryption (`.tar.gz.age` or `.tar.gz.gpg`): no readable copy is
ever written. Without a public key it refuses, and says how to make one; `manage/backup.sh --unencrypted` makes a
plain archive on purpose (not recommended). `age` is `sudo apt install age`; GnuPG is on most servers already. Keep the
private key where you keep other recovery secrets: without it the backups cannot be restored.

**Signed.** The checksum is signed with the installation's key (the same key as the
[audit checkpoints](#audit-checkpoints)) and each backup is recorded in the audit log ("Backup checksum signed", with
its SHA-256). The private key is **not** in the backup; its public key is (`data/audit_signing/signing_key.pub`) and in
the audit log. Keep a copy of `signing_key.pub` with your backups, and give it to `verify_backup.sh` or
`restore_check.sh` when you check a backup on another computer. Both check that the signed checksum is for the very
archive you give them (its name and its SHA-256), and both fail for a backup with no signature or no public key to
check it; for a backup made before backups were signed, add `--allow-unsigned` (first) and they say it was accepted.
Keep the `.sha256` file beside its archive: without it, both say "no checksum file" and fail (the archive cannot be
checked), and `restore_check.sh` still ends with its RESULT line.

The signature and checksum are over the encrypted file, so `verify_backup.sh` checks them without any private key;
give it `--identity <your private key>` to also open the archive, compare `.env` with the live one and count the files.

**Rehearse the restore.** `manage/restore_check.sh --identity <your private key>` checks the signature and checksum,
opens the archive straight into a temporary folder, and checks what a restore needs: `.env`, the accounts (at least one administrator), roles, settings,
the TLS certificate, and the audit log, with the same verifier an auditor runs (chain and signed checkpoints). It ends
with "RESULT: restorable" or says what is missing, and removes the temporary folder. Do it after each change to how
backups are made, and from time to time.

**Restore.**
1. Check the archive: `manage/verify_backup.sh --identity <your private key> <archive> <signing_key.pub>`.
2. Stop the service (`sudo systemctl stop looking-glass`) and move the current folder aside.
3. Open and unpack the archive in the parent folder: `age -d -i <your private key> <archive> | tar -xz` (or
   `gpg --decrypt <archive> | tar -xz`; an unencrypted one: `tar -xzf <archive>`).
4. Run `deploy/install.sh` (it recreates `.venv` and keeps `.env`) and start the service.
5. Sign in, open **Audit portal → Integrity and evidence** and verify the log. The restored installation makes a new
   signing key on first use, recorded in the audit log: note its fingerprint.

> **Caution: keep `data/person_code.key` with `data/`.** It is the installation's key for the per-account codes
> that pages use instead of sign-in names (map pins in the browser, Notes, the people a finding can be sent to).
> Never copy it to another installation, never put it in a ticket or a chat, and do not delete it: deleting it, or
> restoring `data/` from a backup made before this key existed, makes a new key, clears everyone's map pins once and
> puts a notice in the administrators' bell and the audit log ("A new key for the people codes was made"). If you
> see that notice and nobody on your team removed the key or restored a backup, treat it as someone having had the
> server's files: check who has access, the audit log and `deploy/verify_install.py --fetch`. A damaged key (an
> empty or cut file) is also in the bell; pages that name people do not open until it is removed and Looking Glass
> is restarted (`deploy/reload.sh`). Whoever can read the key can work out the code of a sign-in name they already
> know, so it is a secret like `.env`: backups hold it encrypted. The same key makes the hashes of deleted accounts'
> e-mail addresses (`deleted_emails` in `data/users.json`): with a new key those no longer match, so a deleted
> person's address can sign up again until it is deleted once more (the check fails open; nothing else breaks).

A restore brings the audit log back as it was when the backup was made: what was written after it is gone (the backup's
own "Backup checksum signed" entry is written just after the archive, so it is always one of those). Checkpoints and
heads noted after the backup then point beyond the end of the restored log, and the verifier says so. That is the
restore, not tampering: note the restore, the archive and the old and new key fingerprints with the audit papers.

MongoDB itself is backed up with the pipeline ([../../database/README.md](../database/README.md)).

### Making the backup key, step by step

You make the key **once**. It has two halves: the **private key**, which opens every backup and never goes on the
server, and the **public key**, which the server uses to lock each backup.

**On Linux or macOS**

1. Install age: `sudo apt install age` (Debian or Ubuntu) or `brew install age` (macOS).
2. On your own computer, not the server, make the key: `age-keygen -o looking-glass-backup-key.txt`.
3. Take out the public half: `age-keygen -y looking-glass-backup-key.txt > backup_public_key`. It is one line
   starting with `age1`.
4. Copy `backup_public_key` to the server as `data/backup_public_key` in the Looking Glass folder, owned by the
   service's user (for example `scp backup_public_key server:` and then `sudo -u <service user> cp ...`).
5. Run `manage/backup.sh` once and check that it ends with an `.age` file.
6. Put `looking-glass-backup-key.txt` somewhere safe and off the server: a password manager, or an encrypted USB stick
   kept with your other recovery secrets. Keep a second copy somewhere else. Without it the backups cannot be opened.
7. Rehearse a restore with it: `manage/restore_check.sh --identity /path/to/looking-glass-backup-key.txt`, which should
   end with "RESULT: restorable". Then take the key away again.

**On Windows, with Looking Glass in WSL**

1. In the WSL terminal, install age for the server: `sudo apt install age`.
2. In PowerShell on Windows, install age for yourself: `winget install FiloSottile.age` (open a new PowerShell
   afterwards so it is found).
3. In PowerShell, make the key in your own folder: `age-keygen -o looking-glass-backup-key.txt`.
4. Take out the public half: `age-keygen -y looking-glass-backup-key.txt | Out-File -Encoding ascii backup_public_key`.
5. Copy it into Looking Glass's `data` folder. From the WSL terminal, with your Windows folder under `/mnt/c/Users/...`:
   `cp /mnt/c/Users/<you>/backup_public_key ~/<looking glass folder>/data/backup_public_key`.
6. Run `manage/backup.sh` once in WSL and check that it ends with an `.age` file.
7. Rehearse a restore, reading the private key from Windows:
   `manage/restore_check.sh --identity /mnt/c/Users/<you>/looking-glass-backup-key.txt`. It should end with
   "RESULT: restorable".
8. Move `looking-glass-backup-key.txt` off the computer (a password manager or an encrypted USB stick, with a second
   copy elsewhere) and delete it from the Windows folder.

A key file saved on Windows works as it is: a byte-order mark, UTF-16 (what PowerShell's `>` writes) and Windows line
endings are all accepted, for the public key and for the private key given with `--identity`.

**With GnuPG instead:** export your public key with `gpg --export --armor you@example.org > backup_public_key` and copy
it the same way; to open a backup, export your secret key (`gpg --export-secret-keys --armor you@example.org`) to a
file you give with `--identity`.

**If the private key is lost:** the public key is safe to show; the private key is not. If you lose the private key, make a new
pair, replace `data/backup_public_key` and make a fresh backup at once: the older backups stay locked to the lost key.

## Encryption at rest

MongoDB Community does not encrypt its files, and neither do the pipeline's report copies or Looking Glass's `data/`
(accounts, sessions, audit log, settings). On a server they are protected at rest by an **encrypted volume**:

- **Linux:** put the database, the report copies and Looking Glass on a LUKS volume (the installer of Ubuntu and most
  distributions offers "encrypt the disk"; for an existing server, a new LUKS volume for `/var/lib/mongodb` and the
  install folder). An encrypted server needs its key to start: typed at boot, or unlocked by the machine's TPM or a key
  server on your network (Clevis and Tang) for unattended restarts.
- **Windows with WSL:** turn on BitLocker (or Device encryption) for the Windows drive that holds WSL: WSL's disk is a
  file on it.

**Settings → Task monitor → Encryption at rest** shows, for the database, the report copies, Looking Glass's data and
the backups, whether each is on an encrypted volume (looked at every 10 minutes; `at_rest.py`), and the guided
installer says so at the end. Inside WSL it cannot see BitLocker and says to check it in Windows. Backups are
encrypted on their own, to your key ([Backups](#backups)), wherever they are kept. NIST SP 800-53 SC-28 (protection of
information at rest) is met by these two together.

## Audit checkpoints

Every day (`AUDIT_CHECKPOINT_HOURS`, default 24) the service writes a signed checkpoint of the audit log's head to
`data/audit_checkpoints/`, and records it in the log. How it proves the log was not rewritten:
[AUDIT_LOG_PROOF.md](AUDIT_LOG_PROOF.md#between-audits-signed-checkpoints). The checkpoints only protect once a copy is
kept **away from this server**; choose one way:

- **A copy folder:** set `AUDIT_CHECKPOINT_COPY_DIR` to a folder on another computer, mounted here (a network share, a
  disk). Best is a share where the service's user can write new files but not change or delete them. The service may
  write only to `data/` unless told otherwise, so add the folder to its sandbox once:
  ```bash
  sudo systemctl edit looking-glass      # add the two lines below, save, then: sudo systemctl restart looking-glass
  [Service]
  ReadWritePaths=-/mnt/lg-checkpoints
  ```
  Keep the `-` in front of the folder: without it, Looking Glass does not start at all while the share is not mounted
  (after a restart, for example). With it, Looking Glass starts and the checkpoint says the copy failed. Use a folder
  outside `/tmp` and `/var/tmp`: the service has its own private ones, so a folder there is never the one it sees.
  A copy that fails (the share is not mounted, or not writable) is said in the audit log; the next checkpoint tries
  again.
- **Fetched by another computer:** from a computer of your own, copy the folder regularly with an account that can only
  read it, for example once a day:
  ```bash
  rsync -a --ignore-existing lgcopy@looking-glass-server:/path/to/platform/data/audit_checkpoints/ ~/lg-checkpoints/
  ```

To make one now, or to see the public key and its fingerprint:

```bash
.venv/bin/python audit_checkpoint.py now
.venv/bin/python audit_checkpoint.py key
```

Checkpoints need `ssh-keygen` (package `openssh-client`, on Ubuntu servers by default). Without it they are written
unsigned and the Audit portal says so.

## The code check (Security → Code check)

Every release lists the fingerprint (SHA-256) of every file it ships. Once a day, at 03:45 UTC, and a few minutes after
each start, Looking Glass compares its code files, and the database pipeline's if it is on the same computer, with that
list. It names:
- **Changed**: a file the release shipped whose content is now different;
- **Not in the release**: a file in a code folder that the release does not list.

The code check covers platform/ and the pipeline; the installer scripts at the top of the folder are not checked:
compare them with the release before running them again.

Each finding is written to the audit log once, and administrators see one alert in the bell while any finding stands.
In Security → Code check, an administrator confirms with their password and chooses, per file:
- **This is ours, keep it.** The file and its fingerprint are kept as approved. If it changes again, it is found again.
  A file marked HIGH (code that Python imports or the web server serves) and a symbolic link cannot be kept: their row
  shows a plain line instead of this button. A HIGH file you added on purpose goes in `live_edits/ADDED` beside the
  installation, one `platform/<path>` per line, so the quarantine command never moves it; its row then reads
  **Listed in ADDED: kept until the next release**, with no button, until a release ships the file. A line that also
  carries the SHA-256 the file was landed with (see the format below) does more: while the file still has that
  SHA-256, it leaves the HIGH alert and the main list for the closed section **N files added here for the next release
  (live_edits/ADDED)**, and the bell keeps one low line for them, **N files landed on this server for the next
  release**. A listed file without a hash, or one that changed since it landed, stays HIGH in the main list, with
  **Listed in ADDED, but not as it was landed**. Keeping a file
  that was marked not ours takes the mark back, so the quarantine command leaves it. A file kept earlier that changed
  again is listed with **Changed again since it was kept as yours** and leaves the kept list until it is kept again.
- **Not ours, move to quarantine.** The decision is recorded and the page gives the command to run on the server, as
  the account that owns the installation: `python3 deploy/verify_install.py --quarantine <path>`. The file is moved to
  `backups/quarantine-<time>/`, never deleted. Looking Glass cannot move it itself, because its code is read-only for
  it. On a HIGH row this is the only button, labelled **Not ours: move this imported file out**, and its password
  window warns first: a HIGH file you added yourself belongs in `live_edits/ADDED`, not in quarantine. A file listed
  there cannot be marked. Compiled Python has its own line and button, **Move this compiled file out**. A marked file
  that changes before it is moved loses its mark at the next check, written to the audit log, and is listed again.
- **Undo: don't move it.** Shown on a row already marked not ours, until the command has run. With your password the
  mark is taken back and written to the audit log; the file stays where it is and stays on the list, undecided.

A wrong password, or any other refusal, is shown inside the password window, which stays open. What an action did is
said right under **Last checked**, together with how many more files that check found.

How Looking Glass reads `live_edits/ADDED`: the service sees that one file, read-only, and nothing else of
`live_edits/` (its service file binds it in: `BindReadOnlyPaths=-<the Looking Glass folder>/live_edits/ADDED`; the
`-` means no error when the file is not there). Without the file, or when it cannot be read, every row works as before.
Add lines with `>>` (an editor that writes a new file in its place is seen only after the next restart of Looking Glass).
On an installation set up before this line was in the template, `python3 deploy/service_unit.py check` reports the
service file out of date; `python3 deploy/service_unit.py install` writes it, with sudo.

The format of `live_edits/ADDED`, one file per line:
- `platform/<path>`: listed, kept until the next release, still HIGH;
- `platform/<path> sha256:<64 hex digits>`: listed with the SHA-256 it was landed with (folded away while unchanged).

The key is the first word of the line, so a path with a space in it cannot be listed; `#` starts a comment, to the end
of the line. A second word that is not such a hash counts as no hash. The hashes count only when the file belongs to
the installation's own user and no other account can write it (not group- or other-writable); otherwise every line
counts as a plain listing. A link, anything but a regular file, a file over the reader's size limit or text that is not
UTF-8 lists nothing at all. Add lines with `>>`, as above; the file must stay the same file (same inode).

To act on many files at once:
- **Check now** runs the daily check at once. It changes no code, so it asks for no password.
- **Not ours: move all N added files to quarantine** marks the files not in the release as not ours, with your
  password once. The confirmation lists each file with its SHA-256. A file Python imports or the web server serves
  (HIGH, not compiled) and a file listed in `live_edits/ADDED` are never in it: those stay one by one. Each file is
  still written to the audit log on its own.
- **Keep all N changed files as ours** keeps every changed release file (not those reported as HIGH), with your
  password once. The confirmation lists each file with its SHA-256; **N files kept as ours** shows the list later. An
  approval ends when the file equals the release again, and all approvals are cleared when a new release is installed.
- **Mark all N compiled files to move** marks every compiled Python file on the list as not ours, with your password
  once; each is written to the audit log on its own.

While any file is marked, a box above the list says **N files marked, waiting to be moved.** and gives the command:
the service cannot move its own code, so run it once on the server, as the installation's user, first with
`--dry-run` (it says what would move and changes nothing), then without.

The files marked not ours are moved by one command on the server, as the account that owns the installation:
`python3 deploy/quarantine_run.py`. It moves each file only while its SHA-256 is still the one marked (a file changed
since is left and named), never deletes anything and never runs as root. A moved file leaves the list on its own:
the page checks again when a marked file has left its folder, so **Check now** is not needed. When nothing is waiting,
the page says **Nothing left to move**.

Then check the whole installation against the signed release (`deploy/verify_install.py --fetch`, see
[Checking a release's signature](INSTALLATION.md#checking-a-releases-signature)). A shipped file that was changed or
moved is put back with `git checkout <tag> -- platform/<path>`, followed by a restart. The daily check reads files only
and makes no outside connection.

**Compiled Python.** When Looking Glass is started outside its service unit (for example `python app.py` from a
terminal), Python can write compiled files (`__pycache__/`) beside the code. The code check reports them as HIGH, but
as one audit entry, **Compiled Python beside the code**, and one bell item, both with the count and the first paths.
Security → Code check still lists each file with its SHA-256. Move them aside with the command Settings gives, then
start Looking Glass through its service.

The daily code check, `deploy/verify_install.py` (with or without `--fetch`) and the update's old-file step check a
maintainer's working copy (a folder with `tools/release_root`) the same way as any installation. The maintainer's own
paths are named and left out: `tools/release_root/`, the files in `tools/` and `tests/` that the release does not
list, and the files the working copy names in its own `.maintainer_paths` (a plain file, not a link, not writable by
group or others; a line that breaks these rules exempts nothing and is shown). The update never moves those files. A
folder without the release's lists is reported as "no release lists: not checked", and the administrators' bell says
so every day until the lists are there. What each message means:
[TROUBLESHOOTING.md, Install and update](TROUBLESHOOTING.md#install-and-update).

### What the service loaded, and the services' own sandbox checks

At every start the web service writes `data/served_build.json`: the fingerprint of every file it loads (its Python
modules, `templates/`, `static/js/`, `static/css/`) and one fingerprint over them. Only the installation's account can
read it (mode 600), and no page or address shows it. An update compares it with the release it installed, so a
service that did not start again, or runs other files, is found at once. `tests/run_admin_db_tests.sh` records its
result beside it, in `data/admin_db_tests.json`, with the fingerprint of the code it ran on.

Each service also checks its own sandbox at its start (`data/sandbox_selfcheck.json`). The two timer workers check
theirs at their next run: the unusual-activity worker within its timer's interval (1 hour) and the connectors worker
within 15 minutes, each plus 10 minutes. If one has not checked since the web service last started by then,
administrators see an alert in the bell (see [TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-worker-has-not-checked-its-sandbox-since-the-restart)).
The update helper checks its sandbox when an update runs.

## The quarterly report and the purge

Looking Glass counts every quarter once it has ended and keeps the result. **The quarterly purge is off on every
installation until an administrator turns it on** in Settings → Quarterly: while it is off, no report rows are deleted,
the reports and the bell say so, and the raw Shadowserver report rows are kept for good. Once it is on, the raw rows are
kept for about a quarter and a month, then deleted.

**Turning it on or off:** Settings → Quarterly, the card at the top (administrators with the Settings permission).
**Turn on the quarterly purge** shows what will be deleted and when (the purge day, the cutoff and the rows the newest
VALID report counted; the last 31 days are kept; findings, cases, advisories and the quarterly reports never), and asks
for your own password; a wrong one counts like a failed sign-in. It is done once: it then stays on for every quarter.
**Turn off the quarterly purge** is always there while it is on, with the same checks; turning it off removes any waiting
purge permit, so a purge that has not run yet does not run. Each change is in the audit log ("Quarterly purge turned
on" or "turned off": who, when, the rows it would delete then). The switch is kept in
`data/quarterly/purge_confirmed.json` (owner-only); do not edit it by hand. Turned on after a quarter's purge day,
nothing is deleted for that quarter: the next quarter's purge covers its rows.

The cycle, for every quarter once the purge is on (example: October to December 2026):

| When | What happens |
|---|---|
| The first check after 00:00 UTC on the next quarter's 3rd day (3 January 2027), when the quarter's last day's reports have arrived | The service makes the quarter's reports by itself: the management PDF and summary CSV, the advisor PDF and three CSVs, the purge CSV for administrators. Every accuracy check is run; the outputs say **VALID** or **NOT VALID** at the top, and whether the purge was on or off when they were made |
| At once | Management, advisors and administrators each get one alert in the bell: "2026Q4 reports ready; download before Thursday 21 January 2027; the raw report rows older than Tuesday 22 December 2026 are deleted on Friday 22 January 2027". With the purge off, it says instead that no report rows are deleted, and administrators get one more alert: "The quarterly purge is off: turn it on in Settings → Quarterly, or leave it off to keep every report row" |
| The 15 working days (Monday to Friday) after the quarter | People download their own copies: the management role its report and summary on the Executive portal, advisors theirs on the advisory portal, administrators only the purge CSV in Settings → Quarterly (administrators do not download the management or advisor reports; previewing a portal, they see the card with a note instead). Each download is sealed, its CSV stamped with who and when, and in the audit log |
| The next working day (the purge day, 22 January 2027) | The database pipeline's next run deletes the report rows dated before the cutoff (the purge day minus 31 days: the last 31 days stay). Older quarters' rows go too |
| After the purge | The administrators' bell says how many rows were deleted, from how many collections, before which day; the audit log has a "Quarterly purge" entry; Settings → Quarterly shows it |

The cycle is the same every quarter; public holidays are not counted. The quarter's report is made from the reports
loaded by then: the last day's reports usually arrive on the next morning, so if you want them in, use **Make it
again** in Settings → Quarterly once they are loaded (any time before the purge day).

**What is never deleted:** findings, cases, advisories, notes, the audit log, everything in the platform's `data/`
folder, and the quarterly reports themselves (`data/quarterly/<YYYYQn>/`, with `summary.json`, the counts the next
quarter compares against). Include `data/` in your backups ([Backups](#backups)): after the purge, these are the
quarter's record. Only the pipeline's report collections lose their old rows; `files_*` and `discovered_fields_*` stay.

**Who deletes:** the database pipeline, on its own account, never the web service. The service only writes a *purge
permit* into its own `data/quarterly/<YYYYQn>/purge_permit.json`, and only when the report is VALID and made before
the purge day **and** the purge is turned on. The pipeline reads it and `data/quarterly/purge_confirmed.json`, works
out the dates again itself and refuses anything else: the purge not turned on ("refused: the purge is not turned on in
Settings → Quarterly", logged once per quarter), no permit, a permit that is not VALID, dates that are not the rule's,
a cutoff within 31 days of today, or a quarter already purged.

**Confirmed on the server, every quarter:** besides the switch in Settings → Quarterly, each quarter's purge waits for
a person on the server ("waits for confirmation on the server"). In the database folder, on the pipeline's own
account:

```bash
./confirm_purge.sh             # the quarter due (and the next one): its purge day, its cutoff, whether it waits
./confirm_purge.sh 2026Q4      # shows that quarter and its VALID permit, asks, then confirms it (--yes: no question)
```

A quarter can be confirmed once its permit is there and VALID, also before its purge day. Nothing is deleted by the
command: the purge runs at the pipeline's first run on or after the purge day. The confirmation (in the pipeline's
`DATA_DIR`, `confirmed_purges/<quarter>.json`) holds the SHA-256 of the permit it confirmed: a permit made again after
it (**Make it again**) needs `./confirm_purge.sh <quarter>` again.

The pipeline's
result is in its `DATA_DIR`, `quarterly_purge_status.json`, and in its log (`[PURGE]` lines); a purge that cannot run
never stops the pipeline's run.

**When a report is NOT VALID:** the administrators' bell says so and names the checks that failed; no permit is written,
so nothing is deleted for that quarter. In Settings → Quarterly, open the report's **Accuracy checks** to see which
check failed and why:
- *collection could not be read*: MongoDB could not answer for that report (a broken view, a permissions change). Fix
  it, then **Make it again**;
- *3 independent recount*: rows arrived or were removed while it was counting (a pipeline run at the same moment). Make
  it again once the run has finished;
- *8 no address in any output*: a text carried an address (for example a decision's comment the masking missed): every
  output was removed. Tell the Looking Glass maintainers; do not copy the text anywhere.
A report made again and VALID before the purge day writes the permit (when the purge is on), and the purge runs on its day. Made after the
purge day, it writes no permit: the next quarter's purge covers those rows, so nothing is lost.

**Making a report again:** Settings → Quarterly → **Make it again** (administrators; in the audit log as "Quarterly
report made"). It replaces the kept report of an ended quarter. It offers only ended quarters of the last four that
have report rows: from the oldest report day in the database on (looked up with one indexed query per report
collection, kept in `data/quarterly/state.json`, refreshed every six hours, after a report is made and after a purge).
A quarter whose raw rows were already purged cannot be counted again: its kept report stays the record.

**The report, the purge and the pipeline never overlap.** A report waits for a pipeline load that is running and is
tried again 10 minutes later; while it is being made, no pipeline run starts. The purge is skipped while a report is
being made and is tried again at the next run. Make it again says "The database pipeline is loading reports now: try
again in a few minutes." while a load is running.

**What the cards say, and what the files say:** the cards on the Executive portal, the advisory portal and Settings →
Quarterly say what is true now: the purge's switch today, each quarter's purge as it stands (for example "No purge for
this quarter: its purge day (Thursday 22 October 2026) had passed when it was made"), where the quarter stands even
before any report exists, and a quarter with no report rows in plain words. The PDFs keep what was true when the
report was made and say so; the purge CSV keeps it too, unchanged. A quarter with no report rows says so on every PDF
page and on its CSVs' first lines.

A card that says Looking Glass could not be reached: see
[TROUBLESHOOTING.md, PDFs and downloads](TROUBLESHOOTING.md#pdfs-and-downloads).

**Checking the pipeline's side:** `cat <pipeline DATA_DIR>/quarterly_purge_status.json` shows the last check (`outcome`
done, refused or failed, with `why`) and every purge done, per collection.

## Updating from Settings (`deploy/update_helper.sh`)

Settings → Update writes a request, `data/update/request.json`; the update helper's path unit sees it and starts
`deploy/update_run.py` as the installation's user (`deploy/update_helper.sh install`, once, with sudo; `status` and
`remove` as for the other helpers). The run, in this order: the backup (`manage/backup.sh` into
`backups/before-update-<time>/`), the release tag fetched from GitHub and its signature checked against the
maintainer's key (the fingerprint in [Checking a release's signature](INSTALLATION.md#checking-a-releases-signature)),
the code moved to it (a fast-forward on the branch, so a later `git pull` still works), `deploy/update_libraries.sh`,
`deploy/reload.sh` and its health check. A failure before the code moved changes nothing; after it, the previous
commit, its libraries and a restart are put back. It refuses an older release, a tag that is not signed by that key,
a request older than 15 minutes, a folder not installed from a release (no `.release_fingerprints`), and shipped files
changed here (`git status`). One run at a time.

Every step and every line the commands print go to `data/update/log.jsonl` (the last 2,000 lines kept) and
`data/update/status.json`, which the page shows. The audit log gets `update_requested` or `update_check_requested`
from the page and `update_done`, `update_failed`, `update_rolled_back` or `update_checked` from the run. To look for
a release from the server: `deploy/update_helper.sh check`; the helper's own journal: `journalctl -u
<service>-update`.

## Updating the libraries on purpose

Installations take their Python libraries from the lock files only (`requirements.lock` of the platform and of the
database pipeline, `docs/requirements.lock` for the documentation site), every file checked against its sha256 value
([INSTALLATION.md, The libraries](INSTALLATION.md#the-libraries-only-files-that-match-the-lock)). A library therefore
changes only when someone makes the locks again, on purpose, with the one tool for it, and commits the result:

1. **Change the range, if needed,** in the `requirements.txt` beside the lock (each library up to its next major
   version). A raised cap is kept only once the new major version passes the full checklist (step 3).
2. **Make the locks again** (needs the internet; run from the platform folder):
   ```bash
   tools/lock_requirements.sh              # adds or removes what requirements.txt changed; other versions stay
   tools/lock_requirements.sh --upgrade    # the newest version of every library inside its range
   ```
   It writes the three locks, checks that every locked version is inside its range, and that every library's
   dependencies are in the lock for Python 3.12, 3.13 and 3.14 on x86_64 and aarch64. It installs its own tool
   (pip-tools) from `tools/lock_tools.lock`, with hashes too; `tools/lock_requirements.sh --tools` makes that lock again
   after a change in `tools/lock_tools.in`.
3. **Run the full release checklist**, `tests/run_all_checks.sh` among it (`tests/check_libraries.py` checks what the
   platform uses of each library; `tests/check_installer_supply.py` checks the locks against their ranges and every
   install path; `tests/check_requirements_complete.py` checks that each `requirements.txt` names every library its
   code imports, and only those, each with an upper bound). The checklist's page sweep opens every page of every role
   in a browser on a test installation with made-up data, and two click-through steps are part of it: an analyst
   sends an organisation alone to management, and management opens a review on its own past day (a day older than
   the days kept says it could not be loaded). The sweep runs only on a test computer that keeps at least 5 GB of
   memory available while the browser is up, checked before and during the run; otherwise the stage waits for a
   computer that can, and is never counted as passed.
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
   `SHA256SUMS` and stops if a library has no ready-built file for one of them. The release attaches
   `looking-glass-libraries-<release>.tar.gz` to that release in the library repository.
6. **Installations then update** with `deploy/update_libraries.sh` (INSTALLATION.md, Updating). The update moves
   files the release no longer ships into a backup folder; see Updating.

**Withdrawing a release.** A release is withdrawn only by the maintainer. Its library bundle is withdrawn with it, the
same day: the release of the same tag in the library repository, with `looking-glass-libraries-<release>.tar.gz` and
its `.sha256`, is removed too, so no installer looks for the libraries of a release that no longer exists, and no
bundle is left without its release.

Never install a library into `.venv` by hand: the next update replaces the environment from the lock anyway, and the
library would be in no lock. The environments in `.venvs/` (the one in use and the one before) are rebuilt from the locks
whenever needed and are not backed up.

## Reference data

### Network names (`data/asns.json`)
Turns AS numbers into company names ("AS64500" → the operator's name), and gives each network a type and a stable
demo alias. Built from your own data:
```bash
.venv/bin/python manage/asn_registry.py 7      # add the AS numbers seen in the last 7 days
```
New numbers are looked up in RIPEstat and added with `"reviewed": false`. To correct a name, edit `name` and set
`"reviewed": true`; the service picks the change up by itself.

### Infection knowledge base (`data/infections.json`)
What each infection is and the recommended action, shown in the details and analyses.
```bash
.venv/bin/python manage/infections_missing.py 7   # infections seen in 7 days with no entry yet
```
It writes stubs to `data/infections_missing.json`. Research and write the entries (title, type, description,
action, confidence), then add them to `data/infections.json`; open pages pick them up within 10 minutes.

Simpler: give a person the **Researcher/TI** (researcher or threat intelligence analyst) role. The **Definitions** page lists the names Malpedia does not know (new
report names appear by themselves) and saves definitions with references to `data/definitions.json`. That file takes
precedence over `data/infections.json`, is never part of a release (so upgrades keep it) and is in the backups.

Updates replace `data/infections.json` and `data/issues.json` (the shipped definitions, signed *Looking Glass*) and
never touch what a site wrote: `data/definitions.json` (site definitions), `data/notes.json` (researchers' notes),
`data/combo_codes.json` (combination codes), `data/findings.json` (findings and their history) and
`data/seen_names.json` (where and when each name was last seen) are run-time files, all in the backups. A site
definition still overrides a shipped one of the same name after an update; to take the shipped one instead, delete the
site's entry from `data/definitions.json`.

### Researchers' notes (`data/notes.json`) and last seen (`data/seen_names.json`)
Notes are written on the Definitions page and shown on every card and in the PDF reports; the author or an
administrator removes them there. The last-seen record fills itself: once from the last 14 days (in the background
after the first start; `data/seen_names.json.done` marks it done, delete both files to rebuild it) and then from every
replay day. It keeps 30 days.

### Combination codes (`data/combo_codes.json`) and findings (`data/findings.json`)
Every code a researcher is shown is written to `data/combo_codes.json`, so an analyst can still resolve it after the days
that produced it have left memory (a code not found there is looked for in memory again). It keeps the twenty thousand most
recently shown. A history search reads at most 31 days, one day at a time, only the reports of that name, in a background
thread (two searches cannot run at once for one analyst); a finished search is held for an hour, in memory and in
`data/combo_exports/` (owner-only files, so a service restart before the download loses nothing), then deleted.
Findings are never deleted by the platform; a closed finding stays under *All*.

### Report definitions (`data/service_reports.json`)
Plain-language definitions of every Shadowserver report, with Shadowserver's severity and a link to its page. When
Shadowserver adds a report type, add an entry with the collection name as key.

### Region maps (`static/data/adm1/`)
A map for every country and territory in the world, grouped by continent in `index.json`. About 200 countries have
first-level regions (geoBoundaries ADM1); the rest are drawn as one area (geoBoundaries ADM0, or Natural Earth for the
few geoBoundaries lacks). Each file carries its own source licence. `manage/fetch_world_boundaries.py --out
static/data/adm1` downloads them all again, and `manage/region_aliases.py` re-links the region names found in reports
to the map regions (needs Ubuntu's `iso-codes` package). Where a report spells a region in a way the map does not
know, an administrator links it on the Settings page (Region names, "Match"); the choices are kept in
`data/region_matches.json`.

### Offline name sources (`data/names_misp_galaxy.json`, `data/names_attack.json`)
MISP Galaxy (Malpedia, Botnet and Tool clusters) and MITRE ATT&CK (malware and tools) explain names that neither the
researchers nor Malpedia explain, and appear under "Also described by" on every card (see the User Guide, Definitions).
`manage/fetch_offline_names.py` downloads them (at most once a week; `--force` now, `--status` to see what is installed).
Downloads are conditional: each file's ETag, Last-Modified and SHA-256 from the last saved download are kept in
`data/names_sources_state.json` and sent back, so a source whose files have not changed is not downloaded again or
rebuilt; when one file of a source changed, the whole source is downloaded again. The state is written only after a
source is saved. `--full` ignores it and downloads everything in full. The installer downloads the first copies (about a minute; an install without internet goes on without them and says so)
and schedules the refresh weekly (`--schedule`: Mondays 04:17 in the user's crontab, tagged `# looking-glass-name-sources`,
one line per installation folder; the uninstaller removes this folder's line;
`--unschedule` removes it). A download that is invalid, too small, or under 70% of the copy in use is refused and the old
copy kept; the reason is in `data/names_refresh.log` and `data/names_refresh.json`, and every refresh (with counts and the
ATT&CK version) is in the audit log. Administrators can also refresh from the Definitions page (**Refresh sources**,
at most once an hour). Look-ups only read these files. The same script downloads MITRE CTID's KEV → ATT&CK mappings
(`data/attack_kev.json`, `--only kev`), and when a new ATT&CK version arrives it compares it with the old one: the report
mappings it touches go back to "please check" (`data/attack_mappings.json`; the rule table that suggests them is the
shipped `data/attack_rules.json`), one notice appears on the Definitions page and one entry in the audit log.

## Checking your installation

**On your live server**, these read only, and none of them runs the test suite:

| Command | What it checks | Time |
|---|---|---|
| `database/check.sh` | the pipeline's setup: the MongoDB service and its memory limits, MongoDB sign-in, indexes, the records' structure, the data folders and the mailbox sign-in | 1 min |
| `tools/envcheck.sh` | Python, the libraries' folder, and whether MongoDB is reachable | seconds |
| `deploy/verify_install.py` | every installed code file against the release's file list (`--fetch`: against the signed release on GitHub, the signature checked; it connects) | seconds |
| `deploy/verify_install.py --links-only` | the start check the service itself runs before every start (no link and no unshipped entry in the code folders) | seconds |
| Settings (the checks there) | the code check, the service files, the Task monitor, the MongoDB certificate and the other checks Settings shows | at once |

**The security self-test**, listed apart because it is not read only: `security_testing/security_retest.py` ▶ runs
about 120 checks of every security protection against the running service and must end with ALL PASSED; a check it
could not run fails the run (exit code 1) and is named with what the installation needs for it (about 2 minutes). It
creates and removes its own self-test accounts, signs in and out, and writes audit entries; it changes none of your
data. The go-live check runs it after each update with the maintainer's approval, as a named step, and sets the switch
for it; you may also run it by hand:

```bash
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
```

It refuses to run without `LG_LIVE_RETEST=1` (or `--live`), so no stray run or other tool can start it by accident.

After each update, the go-live check also runs its own short list of read-only checks against the live database by
itself ([Two switches for the test suite](#two-switches-for-the-test-suite)); you do not run them by hand.

**On a test system with made-up data only, never on a live server**, the full test suite:

| Command | What it checks | Time |
|---|---|---|
| `tests/run_all_checks.sh` | replay schedule, new reports on both platforms, consistency of every figure, totals against MongoDB, every statistic and filter of both platforms and the Executive portal against MongoDB, report downloads, CSV formula safety, masking (fails on any leak), privacy and roles, Intel gathered, researchers' notes, cross-report filters | 4 min |
| `tests/run_admin_db_tests.sh` | the checks that need a throwaway database (new collections, the quarterly report and purge, the pipeline's own database checks), with the MongoDB administrator account read once with sudo from `/etc/looking-glass/mongo-admin.env`. A part that is skipped, or no pipeline folder to run its checks in, fails it | a few min |

**To run the suite on a test system** (a machine of its own, or a separate installation, holding made-up data only):
1. Point the checks at the test system's own database and service: `MONGO_HOST` and `MONGO_PORT` for its MongoDB,
   `LG_PORT` for its Looking Glass service, in the environment of the run.
2. Set `LG_TEST_SYSTEM=1` only on a machine that holds no live data. Without it, the suite refuses MongoDB's standard
   port 27017 and the platform's standard web ports 5000 and 5001.
3. Run `bash tests/run_all_checks.sh` in that installation's platform folder, then `tests/run_admin_db_tests.sh`.

Never point the suite at a machine that holds live data, and never set `LG_TEST_SYSTEM=1` there
([Two switches for the test suite](#two-switches-for-the-test-suite)). Checks that create reports use throwaway
databases and drop them. The checks reach the API with the local automation key (`data/automation.key`), accepted
from this computer only.

### Two switches for the test suite

**`LG_TEST_SYSTEM=1`: this machine is a test system.** The test suite never connects to a database or web port you
have not set for it. With nothing set, the database tests take their no-database path or stop with a clear message.
If you point the tests at MongoDB's standard port 27017, or at the platform's standard web ports 5000 and 5001, they
refuse unless `LG_TEST_SYSTEM=1` is set. Set it ONLY on a machine that holds no live data: a test or demo system with
made-up data. Never set it on your live server. A database or service port the tests read from an installed
platform's own settings files (`platform/.env`, `database/.env`, the pipeline's `.env`) counts as live, whatever its
number, and is refused unless `LG_TEST_SYSTEM=1` is set. A port given directly in the environment for the run is used
as given; the standard ports 27017, 5000 and 5001 are refused as before. A refused port counts as a failed check
(exit 3), never as a skip;
"nothing set" is a skip (exit 77), which a release run (`LG_NO_SKIP=1`) counts as a failure.

**`LG_LIVE_READONLY=1`: the go-live check after an update.** It is set only by the go-live check, never by hand. It
lets a short, named list of read-only checks read the live database: `check_field_classes.py` and
`check_never_mask.py`, which only count and report, `check_front_door_not_local.py` (the front door is never treated as
this computer), and the read-only checks the go-live check names. Every other test still refuses. A listed check refuses to run if its code holds any
write to the database.

What to do when a test refuses: [TROUBLESHOOTING.md, The checks](TROUBLESHOOTING.md#the-checks).

## Diagnostics (`tools/`)

| Script | Shows |
|---|---|
| `tools/envcheck.sh` | Python, venv, and whether MongoDB is reachable |
| `tools/quickcheck.py` | connection, indexes, collection size, a timed sample query |
| `tools/diagnose_reports.py [collection...]` | which reports are used, and what the others lack |
| `tools/discover.py`, `tools/show_srcdst.py` | a survey of every collection (written to `data/discovery.json`, readable by the owner only; every value taken from a record is masked: no address, host name or e-mail) |
| `tools/analyze_services.py` | the fields of the services reports |
| `tools/daysize.py YYYY-MM-DD` | the size of one day |
| `tools/report_arrivals.py [day]` | when each report of a day arrived in MongoDB |
| `tools/check_reports.py [day]` | MongoDB against what the running service has loaded |
| `tools/list_infections.py [day]` | every infection of a day with counts |
| `tools/malpedia_check.py` | which infections Malpedia knows |

A report listed as "not processed yet", and every other known problem with its fix:
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#a-report-is-listed-as-not-processed-yet).
