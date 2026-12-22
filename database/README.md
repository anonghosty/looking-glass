# Shadowserver Pipeline (Looking Glass database)

Pulls your CSIRT's Shadowserver report e-mails, unzips and sorts the reports by service, and loads them into MongoDB
for the Looking Glass platform (`../platform`). Any country works: report files are named after your report profile
(`...-ghana-geo.csv`, `...-south-africa-geo.csv`).

One restartable pipeline writes **exactly the same database structure** as the two original scripts, which are no
longer shipped:

| Before | Now |
|---|---|
| `pull_emails_and_create_services.py` (step 1) | `shadowserver run --stage email` |
| `mongo_added_json.py` (step 2) | `shadowserver run --stage load` |
| both, one after the other | `shadowserver run` |

No script holds a password; every setting comes from `.env`.

---

## 1. Quick start

The installer (`../install.sh`) asks for the mailbox and MongoDB settings, checks them and does this for you. By hand:

```bash
cd looking-glass/database      # this folder
cp .env.example .env && chmod 600 .env && nano .env   # mailbox (docs/MAIL_SETUP.md) and MongoDB (section 6)
./deploy.sh                     # first time: installs everything (asks for your sudo password)
shadowserver run                # pull e-mails, sort, load into MongoDB
shadowserver status             # how did it go?
shadowserver run --days 8       # catch up on the last 8 days of e-mail
shadowserver run --stage load   # (re)load report files already on disk, no e-mail
shadowserver schedule every 30m # run automatically every 30 minutes (recommended)
shadowserver logs -f            # watch a run in progress
shadowserver check              # verify the whole setup
shadowserver help               # all commands (man shadowserver: the full manual)
```

Requirements: Ubuntu 24.04 or later (Desktop or Server; on the computer, in a virtual machine or on WSL 2) with
systemd (on WSL: `/etc/wsl.conf` → `[boot] systemd=true`), Python 3.12, 3.13 or 3.14, an x86_64 or aarch64 processor,
internet access, sudo rights for `deploy`, and a mailbox that receives your Shadowserver reports (sign up for free at
https://www.shadowserver.org/what-we-do/network-reporting/). `deploy.sh` refuses anything else before installing.

Python libraries come only from `requirements.lock`, each file checked against its sha256; a new `.venv` is used only
when every file matched (`safe_libraries.py`). A mismatch is refused and recorded in `suspected-packages.txt` (the
platform's docs/INSTALLATION.md, "When a library file does not match").

---

## 2. How it works

```mermaid
%%{init: {"themeVariables": {"fontSize": "13px"}, "flowchart": {"curve": "basis", "nodeSpacing": 24, "rankSpacing": 34, "padding": 10, "wrappingWidth": 240}}}%%
flowchart TD
    I("<b>The mailbox</b>, read-only<br/>IMAP, Gmail API or Microsoft Graph"):::src
    A["<b>attachments_backup/</b><br/>attachments, and files downloaded from Shadowserver"]:::pipe
    S["<b>sorting_backup/#lt;service#gt;/</b><br/>report CSVs, one folder per service"]:::pipe
    U["<b>unzipped_backup/#lt;zip name#gt;/</b><br/>the other files of each zip"]:::people
    M[("<b>MongoDB</b> · database shadowserver<br/>#lt;service#gt;: one document per unique CSV row<br/>discovered_fields_#lt;service#gt;: one per column<br/>files_#lt;service#gt;: one per file")]:::db
    I -- "step 1 · e-mail" --> A
    A -- "step 2 · unzip and sort" --> S
    A -. "not a report" .-> U
    S -- "step 3 · load" --> M
    classDef src fill:#0369a1,stroke:#075985,color:#fff
    classDef pipe fill:#4f46e5,stroke:#4338ca,color:#fff
    classDef db fill:#0f766e,stroke:#115e59,color:#fff
    classDef people fill:#475569,stroke:#334155,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

**Step 1, e-mail.** The mailbox is read-only (messages stay unread), over IMAP, the Gmail API or Microsoft Graph
(`MAIL_PROVIDER`, see [docs/MAIL_SETUP.md](../docs/MAIL_SETUP.md)). Each run fetches the last `EMAIL_DAYS` days
(default 7), 25 per round trip, skipping e-mails and links already handled (`.mail_state.sqlite`). New attachments go
to `attachments_backup/`. An e-mail with no new report attachment (zip or CSV, not an inline logo) has its
`https://dl.shadowserver.org/...` links downloaded instead, 4 at a time.

**Step 2, unzip and sort.** Each zip is extracted once. Files named

```
YYYY-MM-DD-<service>[-<number>]-<country>-geo[_asNNNN].csv
```

go to `sorting_backup/<service>/`, replacing an older copy (`<number>`: your CSIRT's id at Shadowserver;
`<country>`: Shadowserver's spelling, such as `cote-d-ivoire`). The last part may be `-asn`,
`-netblock` or `-domain` instead of `-geo`: reports without an IP address usually come through a domain filter. With
the default suffix, a name this does not take loads under the type the API listed for that file, or under a known type
followed by `-` and any last word (`-ip`, `-rhost`; not after `-geo` and the like; logged); other names: set `REPORT_SUFFIX`. The rest of a zip goes to
`unzipped_backup/<zip name>/`; corrupt zips are deleted; report CSVs that arrived unzipped are sorted the same way.

**Special reports** (`YYYY-MM-DD-special[-<name>]-...`, dated the day shared, times often 00:00) load into their own
collection, `special_<name>` (`special` without a name; hyphens become underscores). The platform never replays them or counts
them in a day's totals or the Executive 7-day comparison; it lists them apart on its intro page.

**Step 3, load.** New files load in 6 worker processes, biggest first. Each CSV row becomes one document; duplicate
rows in a file are dropped, and the unique index rejects rows already stored. If the e-mail step fails, the run still sorts and loads what is on disk.

**Step 4, the quarterly purge.** After loading, every run checks whether a purge is due (`quarterly_purge.py`). It is
**off** until an administrator turns it on in Looking Glass (Settings → Quarterly, with their password), which keeps
`data/quarterly/purge_confirmed.json`. After a quarter ends, Looking Glass makes its quarterly reports and, when every
accuracy check passed (VALID) and the purge is on, writes `data/quarterly/<YYYYQn>/purge_permit.json`. The pipeline
reads both read-only (never through a symbolic link) and checks everything again:

- **Turned on:** without `"enabled": true` (missing or malformed counts as off) nothing is deleted: "refused: the
  purge is not turned on in Settings → Quarterly", logged once per quarter.
- **When:** the *purge day* is the next working day after 15 working days (Monday to Friday; public holidays are not counted)
  from the quarter's last day. Once per quarter.
- **What:** report rows whose file name starts with a day before the *cutoff* (purge day minus 31 days), older
  quarters included. Only report collections (with the row index starting with `filename`), one at a time; never
  `files_*`, `discovered_fields_*` or the platform's findings, cases, advisories and quarterly reports.
- **Refused** (deleting nothing, saying why): no permit, not VALID, made after its purge day, a quarter, purge day or
  cutoff that differs from the rule here, or a cutoff within 31 days of today.
- **Recorded** in `quarterly_purge_status.json` in `DATA_DIR` (owner-only: rows deleted per collection, cutoff,
  time), shown in Settings → Quarterly and the administrators' bell, and audited. A purge that cannot run is logged
  (`[PURGE]`) and never stops the run.
- **Afterwards:** files dated before the cutoff are not loaded again; `SORTED_KEEP_DAYS` removes their sorted copies.

The timing has no setting; a forged permit can only start the purge the rules allow, on their day.

---

## 3. Command reference

After `./deploy.sh`, `shadowserver` works from any folder, with tab completion. In the project folder `./run.sh`,
`./check.sh` and `./deploy.sh` do the same.

### `shadowserver run [options]`: run the pipeline

| Option | Meaning | Default |
|---|---|---|
| `--stage all` | e-mail → unzip/sort → load | ✔ |
| `--stage email` | only e-mail and unzip/sort | |
| `--stage load` | only load `sorting_backup/` into MongoDB | |
| `--days N` | pull e-mails from the last `N` days | `EMAIL_DAYS`, else 7 |
| `--workers N` | parallel loader processes (~100 to 200 MB RAM each) | `WORKERS` = 6 |
| `-q`, `--quiet` | summary lines only (used by the schedule) | |
| `-v`, `--verbose` | also attachments already saved, plus debug info | |
| `--check` | run the setup checks and exit | |
| `--env-file PATH` | use another settings file | `./.env` |
| `-h`, `--help` / `--man` | short help / full manual | |

Options alone mean `run`. Only one run at a time: a second prints `Another pipeline run is in progress - exiting.`
and stops.

**Exit codes:** `0` success · `1` a file failed to load, the e-mail step or a check failed, or another run was active
· `130` stopped with Ctrl-C.

### `shadowserver status`: one-screen overview

```
MongoDB:       active (enabled at boot), memory 104 MB
Database:      shadowserver: 90 services, 750,000 rows
Files:         800 report CSV files in sorting_backup/
Running:       no
Last log:      /home/analyst/looking-glass/database/logs/pipeline-2026-11-06.log
               ... Done in 225.0s
Schedule:      every day at 06:30 (shadowserver schedule off to remove)
```

(Invented numbers.)

### `shadowserver check`: full setup check

`OK` / `WARN` / `FAIL` for MongoDB (installed, running, memory, `/etc/mongod.conf` localhost-only with login), the
pipeline (`.env` mode 600 and complete, packages, data folders, free memory, MongoDB login, cache size), the data
(unique indexes, document structure, row total, unloaded folders, interrupted loads), a real read-only IMAP login and
the schedule. Exit code 1 if any check fails. No sudo.

### Other commands

- `shadowserver logs [-f] [N]`: the last `N` lines (default 40) of the newest log; `-f` follows it (Ctrl-C stops
  following, not the run).
- `shadowserver schedule [HH:MM | off | show]`: see [section 5](#5-scheduling-the-runs).
- `shadowserver help` · `man` · `version`: short help, the full manual (also `man shadowserver`), the version and
  project folder.
- `shadowserver deploy [options]`: install or update everything (sudo); safe to repeat.

| `deploy` option | Meaning |
|---|---|
| *(none)* | install or update what is out of date: MongoDB, its config and memory limit, the MongoDB user, the Python environment, data folders, the global command, man page and completion; then `check` |
| `--schedule HH:MM` / `--unschedule` | set / remove the daily run (as `shadowserver schedule`) |
| `--remove-container` | delete the old Docker MongoDB container and its volume (only after its data was migrated) |
| `--uninstall-commands` | remove the global command, man page and completion (project files stay) |
| `-h`, `--help` | show these options |

---

## 4. Reading the output

Every action gets a line (illustrative):

```
IMAP: 1200 message(s) in 'inbox' since 29-Oct-2026 (user@...)
[EMAIL 12/1200] Thu, 05 Nov 2026 03:12:44 +0000 | <subject> | 1 new attachment(s)
    [ATTACHMENT] saved 2026-11-05-scan_http-country-geo.zip (412.3 KB)
[UNZIP 2/12] 2026-11-05-scan_http-country-geo.zip -> 1 report CSV(s)
    [SORT] 2026-11-05-scan_http-country-geo.csv -> scan_http      (OVERWRITE = replaced an older copy)
[LOAD 5/412] scan_http/2026-11-05-scan_http-country-geo.csv: 1,200 rows inserted (0.1s)
Load: 412 files, ... rows inserted, ... duplicates skipped, ... (12.3s)
Done in 226.5s
```

**WARNING / ERROR** lines name the file and the reason; failures are retried next run. `already in DB` on a `[LOAD]`
line means rows the unique index rejected (normal on a reload); `bad timestamp skipped` counts unreadable `timestamp`
values. `--quiet` keeps only summaries; `-v` adds `[SKIP]` lines. Everything also goes to
`logs/pipeline-YYYY-MM-DD.log`.

---

## 5. Scheduling the runs

Shadowserver sends reports all day; every 30 minutes is recommended.

```bash
shadowserver schedule every 30m # minutes: 5 10 15 20 30; or every 1/2/3/4/6/8/12h
shadowserver schedule 06:30     # or once a day (24-hour clock); a new schedule replaces the old
shadowserver schedule           # show it
shadowserver schedule off       # remove it
```

It is a cron job for your own user, no sudo (`crontab -l`, marked `# shadowserver-pipeline`; other cron jobs are left
alone). It runs `run.sh --quiet` over the last `EMAIL_DAYS` days (7 recommended; fetched e-mails are skipped, so it
catches up after the computer was off), and skips itself while a manual run is going.

> **On WSL:** cron only fires while WSL runs, and WSL shuts down when nothing uses it. Keep a WSL terminal open at (or start WSL
> before) the scheduled time, or catch up with `shadowserver run --days N`.

---

## 6. Configuration (`.env`)

All settings are in `.env` in the project folder, mode `600` (it holds the passwords); `.env.example` is the template.

- Values are read **literally** (no shell expansion), so `$`, `#` and `@` in passwords are fine. Quotes are optional;
  the installer single-quotes a value with a space, `#`, `$`, `"` or a backtick.
- **No value may contain `${` or a line break, and no password or key a single quote (`'`):** the platform's
  python-dotenv expands `${` even in quotes. The installer refuses such values; change such a password at its source.
- Changes apply on the next run; MongoDB settings after `shadowserver deploy`.

| Setting | Meaning | Default |
|---|---|---|
| `REPORT_SOURCE` | `email` (the mailbox) or `api` (the report API); if one fails and the other is set up, the run uses the other | `email` |
| `MAIL_PROVIDER` | `imap`, `gmail_api` or `microsoft_graph` ([docs/MAIL_SETUP.md](../docs/MAIL_SETUP.md)) | `imap` |
| `GMAIL_SERVICE_ACCOUNT_FILE`, `GMAIL_USER`, `GMAIL_LABEL` | Gmail API: service account key, mailbox, label | none, none, `INBOX` |
| `MS_TENANT_ID`, `MS_CLIENT_ID`, `MS_CLIENT_SECRET`, `MS_MAILBOX`, `MS_FOLDER` | Microsoft Graph app registration and mailbox | none, none, none, none, `inbox` |
| `IMAP_SERVER` | mail server | none |
| `IMAP_USER` / `IMAP_PASSWORD` | mailbox login | none |
| `IMAP_FOLDER` | folder to read (every message in it is read; best one for Shadowserver only) | `inbox` |
| `IMAP_VERIFY_TLS` | verify the mail server certificate; keep it `true` | `true` in `.env.example` |
| `IMAP_TLS_CA_FILE` | the certificate file (PEM) of a mail server with its own certificate or authority: that file alone is trusted, name and dates still checked | none |
| `MAIL_AUTH` | sender check (section 13): `log` records DKIM results; `enforce` also holds back reports that fail; `off` | `log` |
| `SHADOWSERVER_API_KEY` / `SHADOWSERVER_API_SECRET` | report API key and secret, saved from Settings → Workers | none |
| `SHADOWSERVER_API_URL` | report API address, `https://` only; redirects never followed | `https://transform.shadowserver.org/api2/` |
| `REPORT_API_LIST_LIMIT` | most reports in one day's list (100 to 100000); reaching it is warned about | `5000` |
| `PLATFORM_DIR` | where the platform is when not beside the pipeline (`../platform` or `../threatmap`); each run applies its Settings → Workers requests | none |
| `MAIL_AUTH_DOMAIN` | the domain that must have signed a genuine report | `shadowserver.org` |
| `QUARANTINE_KEEP_DAYS` | days a quarantined e-mail keeps its files (1 to 3650, else 10); the record stays; a shorter time from Settings → Workers waits for `./confirm_request.sh` | `10` (also when unset) |
| `EMAIL_DAYS` | default for `--days` | `7` (also when unset; asked by the installer) |
| `MONGO_HOST` / `MONGO_PORT` | MongoDB address | `127.0.0.1` / `27017` |
| `MONGO_USER` / `MONGO_PASSWORD` | MongoDB login (`deploy` creates a root user) | none |
| `MONGO_AUTH_SOURCE` | authentication database | `admin` |
| `MONGO_DB` | database name | `shadowserver` |
| `MONGO_LOCAL` | `true`: MongoDB here (installed by `deploy`); `false`: an internal MongoDB elsewhere | `true` |
| `MONGO_TLS`, `MONGO_TLS_CA_FILE`, `MONGO_TLS_CERT_KEY_FILE` | TLS to a MongoDB on another server (required there), its CA, a client certificate and key; certificate and name always checked | `0`, empty, empty |
| `MONGO_ALLOW_PLAINTEXT` | `1`: no TLS to an internal MongoDB elsewhere, on a trusted link only; a public address is always refused | `0` |
| `MONGO_BIND` | addresses the local MongoDB listens on (add this server's when the platform runs elsewhere; firewall it) | `127.0.0.1` |
| `MONGO_TAKE_OVER` | `true` lets `deploy` reconfigure an existing MongoDB; otherwise it refuses, and you use that MongoDB as it is with `MONGO_LOCAL=false` | `false` |
| `MONGO_SERIES` | MongoDB release installed by `deploy` | `8.0` |
| `MONGO_CACHE_GB` | WiredTiger cache size | `1.5` |
| `MONGO_MEMORY_LIMIT` | hard memory cap for the `mongod` service | `3g` |
| `DATA_DIR` | where the three data folders live (empty = project folder) | project folder |
| `WORKERS` | parallel loader processes | `6` |
| `INSERT_CHUNK` | rows per bulk insert | `2000` |
| `DOWNLOAD_THREADS` | parallel link downloads | `4` |
| `IMAP_FETCH_BATCH` | e-mails per IMAP round trip | `25` |
| `REPORT_SUFFIX` | regular expression for the file name part after the service | any `<name>-geo` (or `-asn`, `-netblock`, `-domain`) |
| `ZIP_MAX_UNPACKED_MB` | largest unpacked size of one zip | `2048` |
| `ZIP_MAX_RATIO` | highest compression ratio (report CSVs stay under 50, zip bombs pass 1000) | `200` |
| `ZIP_MAX_FILES` | most files in one zip (Shadowserver sends one) | `100` |
| `ZIP_KEEP_FREE_MB` | disk kept free while unpacking, else the zip waits for the next run | `1024` |

**Unpacking limits (zip bombs).** Real bytes are counted (a zip's stated sizes can be forged) and unpacking stops at
the first limit passed. Unpacking goes into a `.partial` folder, so a refused zip leaves nothing behind; it moves to
`quarantine/` with a `.reason.txt` naming the limit, and is not retried. For a genuine report, raise that limit and
move the zip back into `attachments_backup/`. A zip with password-encrypted files, or packed in
another way than stored or deflate, is quarantined too. File names inside a zip can never place a file outside its folder.

---

## 7. MongoDB: install, layout and administration

### How it is installed

`deploy` installs MongoDB **natively** (no Docker), following
<https://www.mongodb.com/docs/v8.0/tutorial/install-mongodb-on-ubuntu/>:

- **Packages:** `mongodb-org` 8.0 from `repo.mongodb.org` (`mongod` 8.0.34, `mongosh` 2.14.1, `mongodump`/`mongorestore` 100.20.1). On Ubuntu 26.04, until MongoDB publishes packages for it, the official **24.04 (noble)** build.
- **Signing key:** `/usr/share/keyrings/mongodb-server-8.0.gpg`. **Source list:** `/etc/apt/sources.list.d/mongodb-org-8.0.list`.
- **Config:** `/etc/mongod.conf`, written by `deploy` (original kept as `/etc/mongod.conf.orig`): `127.0.0.1` only, port 27017, `authorization: enabled`, WiredTiger cache 1.5 GB, data in `/var/lib/mongodb`, log in `/var/log/mongodb/mongod.log`.
- **Service:** systemd `mongod`, starting with WSL. The drop-in `/etc/systemd/system/mongod.service.d/shadowserver.conf` adds `MemoryMax=3G`, `LimitNOFILE=64000` and restart-on-failure.
- **User:** `MONGO_USER` from `.env`, with the `root` role in `admin`.

### Database layout (identical to the original scripts)

Database `shadowserver`:

| Collection | One document per | Fields |
|---|---|---|
| `<service>` (e.g. `scan_http`) | unique CSV row | all CSV columns (as text) + `filename`, `category` (= service), `line_hash` (SHA-256 of the row's values joined with `,`), and, when `timestamp` is `YYYY-MM-DD HH:MM:SS`: `logged_date` (text) and `extracted_date` (date) |
| `discovered_fields_<service>` | CSV column seen | `category`, `field_name` |
| `files_<service>` | file in the service folder | `filename`, `category`, `path` |

- **Index:** `<service>` has a unique index on `(filename, category, line_hash)`.
- **Known limits of `line_hash`** (kept: every stored hash depends on them): only the header's fields go in, so rows
  differing only beyond the header count as one; values are joined with `,` without CSV quoting, so `"x,y","z"` and
  `"x","y,z"` in one file count as one row. `tests/test_line_hash.py` pins both.
- **Rows that cannot be written** (not duplicates) fail the run: exit code 1, the platform's bell gives the count, and
  the next run retries the file (stored rows are skipped).
- **JSON files** in a service folder become one document each: `filename`, `category`, `line_hash` (of the whole file) plus the JSON fields.

### Everyday administration

```bash
sudo systemctl status mongod                 # service state
sudo systemctl restart mongod                # restart
sudo tail -f /var/log/mongodb/mongod.log     # MongoDB's own log
mongosh -u <MONGO_USER> --authenticationDatabase admin shadowserver   # shell (asks for the password)
```

```javascript
show collections
db.scan_http.countDocuments()
db.scan_http.find({ extracted_date: { $gte: ISODate("2026-11-01") } }).count()
db.discovered_fields_scan_http.find({}, { field_name: 1, _id: 0 })
```

### Backup and restore

```bash
mkdir -p backups                 # in this folder
mongodump  -u <MONGO_USER> --authenticationDatabase admin --db shadowserver \
           --archive=backups/shadowserver-$(date +%F).archive.gz --gzip
mongorestore -u <MONGO_USER> --authenticationDatabase admin \
           --archive=backups/shadowserver-2026-11-06.archive.gz --gzip
```

Both ask for the password. Without a backup, `shadowserver run --stage load` rebuilds the database from the files on
disk (about 15 s for 800 files). From an old server: `mongodump` there, `mongorestore` here.

### The earlier Docker container

If the first setup's container (`shadowserver-mongo`) exists, `deploy` exports its data to `backups/`, restores it
into the native MongoDB, checks the document counts and stops the container; `--remove-container` then deletes it and
its volume, only once that move is verified.

---

## 8. Folders and files

```
database/
├── shadowserver_pipeline.py      the pipeline (all three steps + --check, --test-mail)
├── mail_sources.py               reading the mailbox: IMAP, Gmail API, Microsoft Graph
├── docs/MAIL_SETUP.md            how to create the mailbox credentials (Google, Microsoft, IMAP)
├── run.sh                        the pipeline, with a lock and a log
├── check.sh                      setup checks (MongoDB + pipeline --check)
├── deploy.sh                     installs/updates everything (sudo)
├── apt_wait.sh                   waits while the package manager is busy (deploy.sh, ../install.sh)
├── mongo_log_rotation.sh         rotates MongoDB's log (set up by deploy.sh; older installs: sudo ./mongo_log_rotation.sh --now)
├── bin/
│   ├── shadowserver              the global command (linked from /usr/local/bin)
│   └── shadowserver-completion.bash   tab completion (linked from /etc/bash_completion.d)
├── docs/shadowserver.1           the manual (linked from /usr/local/share/man/man1)
├── .env                          settings + passwords (mode 600, never share)
├── .env.example                  documented template
├── requirements.txt              Python packages and their caps (edited by hand)
├── requirements.lock             exact versions and sha256 values (made by tools/lock_requirements.sh)
├── safe_libraries.py             installs only files matching the lock (copy of the platform's deploy/ tool)
├── .venv                         link to the Python environment in use, in .venvs/
├── attachments_backup/           saved attachments and downloaded link files
├── unzipped_backup/<zip>/        non-report files from each zip
├── sorting_backup/<service>/     report CSVs by service: the load step's input
├── quarantine/                   refused zips, mail held by the sender check, odd report names
│   └── loader/<service>/         files that stopped the loader alone on 2 runs (with a .reason.txt)
├── logs/pipeline-YYYY-MM-DD.log  run logs (appended per day)
├── backups/                      database exports made by deploy
├── .pipeline_state.sqlite        interrupted loads (resumed next run)
└── shared/                       the files the platform reads
    └── .pipeline.lock            one run at a time (mode 0644)
```

Installed outside the project by `deploy`: the links `/usr/local/bin/shadowserver`,
`/usr/local/share/man/man1/shadowserver.1` and `/etc/bash_completion.d/shadowserver` (into the project, so changes
show at once); MongoDB's files (section 7); and, if you set a schedule, your user's crontab.

---

## 9. Performance and memory

| | Original scripts | New pipeline |
|---|---|---|
| Load 600k rows (120 files), same data | 21.2 s | **4.9 s (4.4× faster)**, ~123,000 rows/s |
| Re-run with nothing new | one query + one `files_` insert per file, every run | **0.0 s** |
| A full run, `--days 8` | none | loading takes seconds; most of the few minutes is downloading report links |

Why: parallel loaders, biggest files first; one query per service, and `files_` / `discovered_fields_` written in
bulk for new entries only; CSVs streamed 2,000 rows at a time (flat memory); timestamps parsed about 4.6× faster;
batched e-mail, parallel downloads and unzipping; each zip extracted once.

| Memory | Limit |
|---|---|
| MongoDB cache | 1.5 GB (`MONGO_CACHE_GB`) |
| MongoDB total | hard cap 3 GB (`MONGO_MEMORY_LIMIT`); idle about 100 MB |
| Loader workers | 6 × ~100 to 200 MB (`WORKERS`) |
| E-mail step | about 25 messages at a time (`IMAP_FETCH_BATCH`) |

Together under about 5 GB. Short of memory, lower `WORKERS`, or `MONGO_CACHE_GB` with `MONGO_MEMORY_LIMIT` (then
`shadowserver deploy`); raise them when there is room.

---

## 10. Compatibility with the original scripts

**Unchanged:** database, collection and field names, field order, value types, `line_hash` values, the unique index,
the `discovered_fields_` / `files_` documents, service names from file names, duplicate rows dropped, unreadable
`timestamp` rows skipped, files already stored not reloaded, the download-link fallback, corrupt zips deleted, a
newer copy replacing the older.

**Deliberate changes:** the mailbox is read-only and its certificate verified by default (`IMAP_VERIFY_TLS=true`,
also when missing); one `files_<service>` entry per file, not one more every run; a row with more values than headers
keeps its header columns, and non-UTF-8 bytes are replaced, each with a warning (both used to fail); interrupted loads
finish next run (they used to count as loaded); downloads use a temporary name until complete, and nameless link files
get a stable name from the URL; attachment names are cleaned (a `/` could write outside the folder); an unreachable mail server is logged and files on disk are still loaded.

**Same limitation as before:** files that don't match the report pattern stay in `attachments_backup/` unloaded (e.g. `...-ex_tld-rhost.csv`).

---

## 11. Reliability

- **No overlapping runs:** `run.sh` and the pipeline both take `shared/.pipeline.lock` (`run.sh` passes it on as
  `LG_RUN_LOCK_FD=9`), so a second run, also from your own cron line, stops with exit code 1. The lock ends with the
  process, even after a crash. The file is mode 0644 and opened read-only, so the platform (another Linux user) can
  see a run, and one left by `sudo ./run.sh` blocks nothing. A symbolic link in its place is refused.
- **One e-mail does not stop the others:** one that cannot be processed is held whole in `quarantine/mail_auth/`, counted on
  the bell and named in the log ([TROUBLESHOOTING](../docs/TROUBLESHOOTING.md)).
- **A message the mailbox does not hand over** is counted, the others are read; the next run asks for it after the newer ones.
- **A zip that arrives broken**, as an attachment or by a link, is deleted and fetched again up to 3 times. One still
  broken then, or not there again within a day, is an error of every run for 7 days, or until it is there, with its name:
  ask Shadowserver to send it again.
- **One bad row or file does not stop a report:** an unreadable CSV row (a field over 16 MB, a broken line) is counted
  (`rows_bad_csv`, "To check" on the platform) and the rest loads. A file whose loader stops (out of memory, a crash)
  is retried alone after the others, and next run. One with over 2,000 columns, or one that stops its loader alone on 2 runs, goes to
  `quarantine/loader/<service>/` with a `.reason.txt`, is named on the bell and not tried again (some rows may be
  stored). To retry it (say with fewer `WORKERS`), move it back to `sorting_backup/<service>/<its own name>`, as the
  `.reason.txt` says; a file kept under another name than its own must get its own name back, or its rows
  are stored twice: the `.reason.txt` names it (`<start of the name>-<time>.csv`; up to v2026.12.18.2 the number was in front). `SORTED_KEEP_DAYS` keeps its sorted copy until it loads whole.
- **Empty files are read once:** a report with a header and no rows is noted in `.pipeline_state.sqlite` and skipped
  unless it changes.
- **A message deleted or moved while the mailbox is read** is a warning (`emails_gone`); a batch the server refuses to
  hand over is an error (`emails_not_fetched`), retried next run.
- **A report column named `_id`** is stored as `csv_id`, never replacing MongoDB's own row id.
- **Resume:** loads in progress are recorded in `.pipeline_state.sqlite` and completed by the next run after Ctrl-C, a
  crash or a WSL shutdown. Link downloads are retried 3 times, a dropped MongoDB connection with back-off.
- **No half-written files:** downloads go to `.part` files and zips to `.partial` folders until complete.

---

## 12. Troubleshooting

Every problem and its fix, the pipeline's included, is on one page: [Troubleshooting](../docs/TROUBLESHOOTING.md).
For details on any run: `shadowserver logs 200`, or open `logs/pipeline-YYYY-MM-DD.log`.

---

## 13. Security notes

- `.env` (mode `600`, in `.gitignore`) holds the passwords; never share or commit it. Scripts never put passwords on
  the command line (`deploy` uses environment variables and mode-600 temporary files), so `ps` does not show them.
- MongoDB listens on `127.0.0.1` only and requires a login. The mailbox is never changed, moved or deleted from.
- **Reports by API** (`REPORT_SOURCE=api`): each run lists the last `EMAIL_DAYS` days (`reports/list`, signed with the
  secret in the `HMAC2` header) and downloads new files from `dl.shadowserver.org` over HTTPS into
  `attachments_backup/`. Shadowserver publishes no checksum, so each file is checked here (safe CSV name, not empty, a
  header line, at most `ZIP_MAX_UNPACKED_MB`), written to a `.part` file and recorded with size and SHA-256
  (`.mail_state.sqlite`, table `api_files`, with its report type), never downloaded twice. Fallback: `REPORT_SOURCE`.
- **Settings from the platform** (`worker_settings.py`; platform side: [SECURITY.md](../docs/SECURITY.md#pipeline-settings-from-the-web-app-settings--workers)).
  Settings → Workers never writes this folder; it leaves a request in `data/pipeline_requests/`. Each run re-checks
  every request (only some settings, never a password, the mailbox or the server; one line each), applies valid ones
  to its own `.env` (or releases a held-back report), writes the result to `data/pipeline_requests/done/` and deletes
  the request. A failing request changes nothing; its result says why.
- **A less strict request waits for a person here**, on the pipeline's account, since the web app could be buggy or
  taken over: sender check lowered (Block → Record only → Off), another expected signer, mail certificate check off,
  `REPORT_SOURCE` api → email, an unzip limit loosened, a new Shadowserver API key, a held-back report released. A
  malformed request cannot be confirmed; control characters are removed from every field shown.

  ```bash
  ./confirm_request.sh              # what waits, who asked, and why it waits
  ./confirm_request.sh <id>         # show one and confirm it (type yes)
  ```

  The confirmation goes to `confirmed_requests/` (mode 600; the web service cannot write it) with the request's
  SHA-256, so a request changed afterwards is refused; unconfirmed ones are refused after 7 days. Tightening, folders
  and performance apply at the next run. Nothing in the requests folder is trusted: no symlinks (one stops the step),
  plain small files only, fixed result fields, and a change is judged by its meaning (`MAIL_AUTH=block` is Block, a `0`
  unzip limit is its default).
- **New report types** (`report_types.py`): a type never seen before (`.mail_state.sqlite`, table `report_types`) is
  logged as `NEW REPORT TYPE`, and the Audit portal (Sender check) lists it with whether the definitions know it. The
  first run records the starting point.
- **Who sent a report.** Anyone can e-mail the mailbox. Shadowserver signs its reports with DKIM, so `mail_auth.py`
  checks each downloaded message against Shadowserver's public key in DNS (your mail server needs no DKIM), recording
  the result in `.mail_state.sqlite`; anything but `pass` is a warning:
  - `pass`: valid signature by `MAIL_AUTH_DOMAIN` over the single From header, From in that domain or a subdomain.
  - `other`: signed by another domain, or more From, Content-Type, Content-Transfer-Encoding or MIME-Version headers
    than the signature covers (an unsigned one may appear once; Shadowserver does not sign Content-Type or
    MIME-Version).
  - `fail`: changed or forged. `none`: not signed. `temperror`: DNS did not answer. `permerror`: cannot be checked,
    including headers Python's e-mail parser would read differently from the check.
  - `MAIL_AUTH=log` only records, since a footer or forwarding rule also breaks a genuine signature. Results:
    `python3 mail_auth.py 7` (last 7 days).
- **Blocking** (`MAIL_AUTH=enforce`, asked by the installer, or Settings → Workers): a report not validly signed by
  `MAIL_AUTH_DOMAIN` (`fail`, `none`, `other`, `permerror`) is held in `quarantine/mail_auth/` (attachments there, links
  only noted) and not loaded; `temperror` is retried next run. An administrator releases a genuine one in Settings →
  Workers, or here (`python3 mail_auth.py held`, then `release <id>`); the next run loads it. Released folders stay in
  `quarantine/mail_auth/released/`, until the same e-mail is released again: the earlier folder is then removed, with any file
  left in it.
- **Mail neither validly signed by nor From `MAIL_AUTH_DOMAIN`** (spam, unsigned mail, a failing signature) is not a
  report: with `log` or `enforce` it is quarantined in `quarantine/mail_auth/` whatever the blocking setting; links are
  noted and never fetched, attachments recorded by name, size and SHA-256 (kept in the folder's `files/`). Mail From
  `MAIL_AUTH_DOMAIN` re-signed by a gateway or forwarder is an ordinary `other`: loaded with blocking off, held with it
  on, and the bell names the re-signing domains. A weak algorithm or key (rsa-sha1, or RSA under 1024 bits) is noted. A
  held-back e-mail with an attachment named `RELEASE`, `meta.json`, `meta.json.tmp`, `held-message.eml` or `READ_AGAIN` is never released.
- **Quarantine keep time** (`QUARANTINE_KEEP_DAYS`): every run, even if the mailbox cannot be read, purges older
  quarantined files and keeps the record (`quarantine/mail_auth/purged/`, the mail state). If blocking is on and the
  check cannot run, no e-mail is read that run: the bell and Task monitor say why, files on disk are loaded, and the API
  is used when a key is saved. **Recommended for production:** switch to blocking once the
  record shows every genuine report passes, or use `REPORT_SOURCE=api`.
- **The pipeline's own MongoDB account**, `lookingglass_pipeline`, has the role `lookingglass_pipeline_on_<MONGO_DB>`
  (read, add, change and delete rows, create and list collections and indexes) and read-only server status. It cannot
  drop or rename a collection or index (MongoDB's `readWrite` could, letting code run through a hostile e-mail wipe
  every report; the purge only deletes rows), touch another database, create accounts or change the server.
  `deploy.sh` creates the administrator (`root`) account the first time; `./create_pipeline_db_user.py` (run by the
  installer) makes the pipeline's account, checks its rights from MongoDB's own answer and switches `.env` to it.
- **An earlier version's account has `readWrite`:** if `.env` uses `MONGO_USER=lookingglass_pipeline`, run once here
  `sudo cat /etc/looking-glass/mongo-admin.env | ./create_pipeline_db_user.py --update-rights`. It keeps the password,
  reads the administrator account from standard input and checks the new rights. The pipeline works until then.
- **The administrator account is readable by root only** (`/etc/looking-glass/mongo-admin.env`, mode 600).
  `create_pipeline_db_user.py` moves it there with `./store_mongo_admin.sh` (sudo), checks it signs in (over TLS when
  `MONGO_TLS=1`; a remote MongoDB without TLS is refused unless `MONGO_ALLOW_PLAINTEXT=1`), removes the copy here and
  blanks the password in older `.env` backups, so the pipeline's and platform's Linux user, and a hostile e-mail,
  cannot read it. Root and passwordless sudo still can (`sudo cat` it); tighter still, keep it in a password manager and
  `sudo rm` the file (a re-install asks for it).
- **A MongoDB run by someone else:** `./create_pipeline_db_user.py --print` shows the commands for its administrator
  (for an earlier account: a `db.createRole`, then a password-keeping `db.updateUser`); they never give you their
  password; put the account they create into `.env`. Without the `clusterMonitor` role in them, only the cache-size check warns.
- The platform has its own read-only account: `platform/deploy/create_readonly_db_user.py` (`--print` for a remote
  MongoDB too).

---

## 14. Uninstalling

The whole installation: `./uninstall.sh` at the top of the Looking Glass folder (`--dry-run` shows the plan; the
platform's docs/INSTALLATION.md, Uninstalling). The pipeline alone:

```bash
shadowserver schedule off                    # stop the daily run
shadowserver deploy --uninstall-commands     # remove the global command, man page, completion
```

To remove MongoDB too, as in MongoDB's guide. **This deletes all data:**

```bash
sudo systemctl stop mongod
sudo apt-get purge 'mongodb-org*'
sudo rm -r /var/log/mongodb /var/lib/mongodb
sudo rm -f /etc/apt/sources.list.d/mongodb-org-8.0.list /etc/systemd/system/mongod.service.d/shadowserver.conf
```

None of this touches this folder; delete it yourself if you no longer need the reports.
