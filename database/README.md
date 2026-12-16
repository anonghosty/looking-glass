# Shadowserver Pipeline (Looking Glass database)

Pulls your CSIRT's Shadowserver report e-mails, unzips and sorts the reports by service, and loads them into MongoDB,
where the Looking Glass platform (`../platform`) reads them. It works for any country: Shadowserver names each report
file after your report profile (`...-ghana-geo.csv`, `...-kenya-geo.csv`, `...-south-africa-geo.csv`), and the pipeline
accepts them all.

It is one restartable pipeline that writes **exactly the same database structure** as the two original scripts:

| Before | Now |
|---|---|
| `pull_emails_and_create_services.py` (step 1) | `shadowserver run --stage email` |
| `mongo_added_json.py` (step 2) | `shadowserver run --stage load` |
| both, one after the other | `shadowserver run` |

The original scripts are no longer shipped. No password is written in any script; every setting comes from `.env`.

---

## Contents

1. [Quick start](#1-quick-start)
2. [How it works](#2-how-it-works)
3. [Command reference](#3-command-reference)
4. [Reading the output](#4-reading-the-output)
5. [Scheduling the runs](#5-scheduling-the-runs)
6. [Configuration (`.env`)](#6-configuration-env)
7. [MongoDB: install, layout and administration](#7-mongodb-install-layout-and-administration)
8. [Folders and files](#8-folders-and-files)
9. [Performance and memory](#9-performance-and-memory)
10. [Compatibility with the original scripts](#10-compatibility-with-the-original-scripts)
11. [Reliability](#11-reliability)
12. [Troubleshooting](#12-troubleshooting)
13. [Security notes](#13-security-notes)
14. [Uninstalling](#14-uninstalling)

---

## 1. Quick start

The simplest way is the installer at the top of the repository (`../install.sh`): it asks for the mailbox and
MongoDB settings, checks them, and runs everything below for you. By hand:

```bash
cd looking-glass/database      # this folder
cp .env.example .env && chmod 600 .env && nano .env   # mailbox (docs/MAIL_SETUP.md) and MongoDB (section 6)
./deploy.sh                     # first time: installs everything (asks for your sudo password)
shadowserver run                # pull e-mails, sort, load into MongoDB
shadowserver status             # how did it go?
```

Other things you will use often:

```bash
shadowserver run --days 8       # catch up on the last 8 days of e-mail
shadowserver run --stage load   # (re)load report files already on disk, no e-mail
shadowserver schedule every 30m # run automatically every 30 minutes (recommended)
shadowserver logs -f            # watch a run in progress
shadowserver check              # verify the whole setup
shadowserver help               # all commands     |  man shadowserver  for the full manual
```

Requirements: Ubuntu 24.04 or later, Desktop or Server, on the computer itself, in a virtual machine or as Ubuntu on WSL 2 on Windows, with systemd (on WSL:
`/etc/wsl.conf` → `[boot] systemd=true`), Python 3.12, 3.13 or 3.14, an x86_64 or aarch64 processor, internet access,
sudo rights for `deploy`, and a mailbox that receives your Shadowserver reports (sign up for free at
https://www.shadowserver.org/what-we-do/network-reporting/). `deploy.sh` checks the system, Python and processor first
and refuses anything else before it installs anything.

The Python libraries come only from `requirements.lock`: every file is checked against its sha256 value, a new `.venv`
is built beside the running one and used only when every file matched (`safe_libraries.py`). A file that does not
match is refused and recorded in `suspected-packages.txt`; see the platform's docs/INSTALLATION.md, "When a library
file does not match".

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
    classDef app fill:#6d28d9,stroke:#5b21b6,color:#fff
    classDef people fill:#475569,stroke:#334155,color:#fff
    classDef ext fill:#b45309,stroke:#92400e,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

**Step 1, e-mail.** The pipeline reads the mailbox **read-only** (messages stay unread) over IMAP, the Gmail API (Google Workspace) or Microsoft Graph (Microsoft 365): `MAIL_PROVIDER`, set up as described in [docs/MAIL_SETUP.md](../docs/MAIL_SETUP.md). E-mails and links already handled are skipped (`.mail_state.sqlite`). It fetches all messages received in the last `N` days (`EMAIL_DAYS`, default 7), 25 per round trip. New attachments are saved to `attachments_backup/`; ones already there are skipped. If an e-mail brought no new attachment, its `https://dl.shadowserver.org/...` links are downloaded instead, 4 at a time. Only a report attachment (a zip or CSV) counts, so an e-mail with an inline logo still has its report links downloaded.

**Step 2, unzip and sort.** Each zip is extracted once; a zip already extracted on an earlier run is skipped. Files whose name matches the report pattern

```
YYYY-MM-DD-<service>[-<number>]-<country>-geo[_asNNNN].csv
```

(`<number>` is Shadowserver's id for the receiving CSIRT, any number of digits, for example `123`; `<country>` is the country as Shadowserver names it, for example `cote-d-ivoire` or `south-africa`. The last part may also be `-asn`, `-netblock` or `-domain` instead of `-geo`:
reports without an IP address, such as Compromised Account, Ransomware Victim and Sandbox-DNS, usually reach a CSIRT
through a domain filter. If your reports are named differently, set `REPORT_SUFFIX` in `.env`.)

go straight to `sorting_backup/<service>/`, replacing an older copy. Everything else in the zip goes to `unzipped_backup/<zip name>/`. Corrupt zips are deleted. Report CSVs that arrived unzipped are moved to their service folder the same way.

**Special reports.** Shadowserver's one-off Special Reports are named `YYYY-MM-DD-special[-<name>]-...`, the date being the day they were shared; their times are often a placeholder (00:00 on every row). They are loaded like any report, each into its own collection: `special_<name>` (`special` when it has no name; a hyphenated name becomes one with underscores). The name ends where the country part begins; since a country can hold hyphens too (`south-africa-geo`), that point is learnt from the ordinary reports, whose names never do, or else taken as the last word before `-geo`. The platform never replays them nor counts them in a day's totals or the Executive 7-day comparison; it lists them apart on its intro page.

**Step 3, load.** For each service folder, one query finds which files are already in MongoDB. Only new files are loaded, by 6 worker processes in parallel, biggest files first. Each CSV row becomes one document; duplicate rows within a file are dropped, and the database's unique index rejects rows that are already stored.

If the e-mail step fails (mail server down, network), the pipeline logs the error and still sorts and loads what is already on disk.

**Step 4, the quarterly purge (once a quarter).** After loading, every run checks whether a quarterly purge is due
(`quarterly_purge.py`). The purge is **off** until an administrator turns it on in Looking Glass (Settings → Quarterly,
with their own password), which keeps `data/quarterly/purge_confirmed.json`. Looking Glass makes its quarterly reports
once a quarter has ended and, when every accuracy check passed (VALID) and the purge is on, writes a purge permit
(`data/quarterly/<YYYYQn>/purge_permit.json`). The pipeline reads both read-only (never through a symbolic link) and
checks everything again itself:

- **Turned on:** unless `purge_confirmed.json` says `"enabled": true`, nothing is deleted: "refused: the purge is not
  turned on in Settings → Quarterly" (logged once per quarter). Missing, unreadable or malformed counts as off.
- **When:** 15 working days (Monday to Friday; public holidays are not counted) after the quarter's last day, the purge
  runs on the next working day, the *purge day*. Not before it, and only once per quarter.
- **What:** the report rows whose file name starts with a day before the *cutoff*, the purge day minus 31 days: the last
  31 days are always kept. Older quarters' rows go too. Only report collections are touched (with the row index that
  starts with `filename`), one at a time through that index. Never `files_*`, `discovered_fields_*` or anything of the
  platform's: findings, cases, advisories and the quarterly reports stay.
- **Refused:** without a permit, with one that is not VALID, made after its purge day, or whose quarter, purge day or
  cutoff differ from the rule worked out here, and when the cutoff would fall within 31 days of today. A refusal deletes
  nothing and says why.
- **Recorded:** `quarterly_purge_status.json` in `DATA_DIR` (owner-only): per collection the rows deleted, the cutoff and
  the time. Looking Glass shows it in Settings → Quarterly and in the administrators' bell, and writes it to its audit
  log. A purge that cannot run is recorded and logged (`[PURGE]`) and never stops the run.
- **Afterwards:** files dated before the cutoff are not loaded again, and `SORTED_KEEP_DAYS` removes their sorted
  copies like any loaded file.

The timing has no setting: neither the platform's administrators nor this `.env` can change it. A forged permit can
only start the purge the rules allow, on the day they allow it.

---

## 3. Command reference

After `./deploy.sh`, the `shadowserver` command works from any folder and has tab completion: type `shadowserver <Tab>`. Inside the project folder the scripts `./run.sh`, `./check.sh` and `./deploy.sh` do the same jobs and take the same options.

### `shadowserver run [options]`: run the pipeline

| Option | Meaning | Default |
|---|---|---|
| `--stage all` | e-mail → unzip/sort → load | ✔ |
| `--stage email` | only e-mail and unzip/sort, no database | |
| `--stage load` | only load `sorting_backup/` into MongoDB, no e-mail | |
| `--days N` | pull e-mails from the last `N` days | `EMAIL_DAYS`, else 7 |
| `--workers N` | parallel loader processes (~100 to 200 MB RAM each) | `WORKERS` = 6 |
| `-q`, `--quiet` | summary lines only (used by the daily schedule) | |
| `-v`, `--verbose` | also list attachments that were already saved, plus debug info | |
| `--check` | run the setup checks and exit | |
| `--env-file PATH` | use another settings file | `./.env` |
| `-h`, `--help` | short help | |
| `--man` | full manual | |

Options without a command mean `run`, so `shadowserver --days 8` is the same as `shadowserver run --days 8`.

Only one run can be active at a time. A second run (for example the scheduled one while you run it by hand) prints `Another pipeline run is in progress - exiting.` and stops.

**Exit codes:** `0` success · `1` a file failed to load, the e-mail step failed, a check failed, or another run was active · `130` stopped with Ctrl-C (unfinished files resume next run).

### `shadowserver status`: one-screen overview

```
MongoDB:       active (enabled at boot), memory 104 MB
Database:      shadowserver: 90 services, 750,000 rows
Files:         800 report CSV files in sorting_backup/
Running:       no
Last log:      /home/analyst/looking-glass/database/logs/pipeline-2026-11-06.log
               ... E-mail: 0 attachments saved, 1100 skipped | links: 1150 downloaded, 40 skipped, 0 failed (210.0s)
               ... Load: 800 files, 750,000 rows inserted, 0 duplicates skipped, ... (14.0s)
               ... Done in 225.0s
Schedule:      every day at 06:30 (shadowserver schedule off to remove)
```

(The numbers are invented for illustration.)

### `shadowserver check`: full setup check

Prints `OK` / `WARN` / `FAIL` for each:

- **MongoDB:** `mongod`, `mongosh` and the database tools are installed; the `mongod` service is running and starts with WSL; its memory limit and use, and `/etc/mongod.conf` (localhost only, login required).
- **Pipeline:** `.env` exists with mode 600 and all required settings; Python packages; the three data folders; free memory; MongoDB login; cache size.
- **Data:** every service collection has the unique index, a sample document has the expected structure, and the row total; service folders not yet loaded; interrupted loads waiting to resume.
- **E-mail:** a real IMAP login (read-only).
- **Schedule:** the daily run time.

Exit code 1 if any check fails. Needs no sudo.

### `shadowserver logs [-f] [N]`

Shows the last `N` lines (default 40) of the newest log. `-f` keeps following it live; Ctrl-C stops following, not the run.

### `shadowserver schedule [HH:MM | off | show]`

Sets, shows or removes the daily automatic run. See [section 5](#5-scheduling-the-runs).

### `shadowserver deploy [options]`: install or update everything

Safe to run as often as you like; it only changes what is out of date. It asks for sudo.

| Option | Meaning |
|---|---|
| *(none)* | install/update MongoDB, its config and memory limit, the MongoDB user, the Python environment, data folders, the global command, its man page and tab completion; then run `check` |
| `--schedule HH:MM` | also set the daily run (same as `shadowserver schedule HH:MM`) |
| `--unschedule` | remove the daily run (same as `shadowserver schedule off`) |
| `--remove-container` | delete the old Docker MongoDB container and its volume (only allowed after its data was migrated) |
| `--uninstall-commands` | remove the global command, man page and completion (project files stay) |
| `-h`, `--help` | show these options |

### `shadowserver help` · `shadowserver man` · `shadowserver version`

Short help, the full manual (also `man shadowserver`), and the version with the project folder.

---

## 4. Reading the output

By default every action gets a line:

```
IMAP: 1200 message(s) in 'inbox' since 29-Oct-2026 (user@...)
[EMAIL 12/1200] Thu, 05 Nov 2026 03:12:44 +0000 | <subject> | 1 new attachment(s)
    [ATTACHMENT] saved 2026-11-05-scan_http-country-geo.zip (412.3 KB)
[EMAIL 13/1200] ... | 1 already saved, 1 new link(s)
-- progress: 100/1200 e-mails (8%) | attachments: 37 new, 60 already saved | links found: 12 | 4s
[LINK 3/53] downloaded 2026-10-30-scan_vnc-123-country-geo.csv (88.1 KB)
[LINK 4/53] already exists: 2026-10-30-scan_ssl-123-country-geo.csv
Unzip: 40 zip(s) in attachments_backup, 12 new to extract, 28 already extracted earlier
[UNZIP 2/12] 2026-11-05-scan_http-country-geo.zip -> 1 report CSV(s)
    [SORT] 2026-11-05-scan_http-country-geo.csv -> scan_http      (OVERWRITE = replaced an older copy)
[MOVE] 2026-10-30-scan_vnc-123-country-geo.csv -> scan_vnc      (report CSV that arrived unzipped)
Service folders populated: 90 (800 CSV files)
  - scan_http: 9 file(s)
[SCAN] scan_http                     9 file(s):     8 already in MongoDB,     1 to load
[LOAD 5/412] scan_http/2026-11-05-scan_http-country-geo.csv: 1,200 rows inserted (0.1s)
  120/412 files | 360,000 rows inserted | 98000 rows/s
Load: 412 files, ... rows inserted, ... duplicates skipped, ... (12.3s)
Done in 226.5s
```

(File names and counts in this sample are illustrative.)

- **WARNING / ERROR** lines name the file and the reason. Anything that failed is retried on the next run.
- `already in DB` on a `[LOAD]` line means rows rejected by the unique index; this is normal when a file is reloaded.
- `bad timestamp skipped` counts rows whose `timestamp` could not be read.
- `--quiet` keeps only the summary lines; `-v` adds `[SKIP]` lines for attachments already saved.

Everything is also appended to `logs/pipeline-YYYY-MM-DD.log`.

---

## 5. Scheduling the runs

Shadowserver sends reports throughout the day, so run the pipeline often; every 30 minutes is recommended.

```bash
shadowserver schedule every 30m # every 30 minutes (minutes: 5 10 15 20 30; or every 1/2/3/4/6/8/12h)
shadowserver schedule 06:30     # or once a day at 06:30 (24-hour clock); a new schedule replaces the old
shadowserver schedule           # show the current schedule
shadowserver schedule off       # remove it
```

- It is a cron job for your own user: no sudo needed. See it with `crontab -l` (marked `# shadowserver-pipeline`). Other cron jobs are left alone.
- It runs `run.sh --quiet`: the e-mail of the last `EMAIL_DAYS` days (the installer asks for it; 7 recommended; e-mails already fetched are skipped, so a run catches up by itself after the computer was off), then unzip/sort, then load. Output goes to `logs/pipeline-YYYY-MM-DD.log`; read it with `shadowserver logs` or `shadowserver status`.
- If a manual run is still going at that time, the scheduled run skips itself.

> **Important on WSL:** cron only fires while WSL is running. WSL shuts itself down when no terminal or app uses it. Keep a WSL terminal open at the scheduled time, or start WSL before it. If a day was missed, catch up with `shadowserver run --days N`.

---

## 6. Configuration (`.env`)

All settings live in `.env` in the project folder, mode `600` (it holds the passwords). `.env.example` is the documented template.

- Values are read **literally**, with no shell expansion, so `$`, `#` and `@` in passwords are fine.
- Quotes around values are optional. The Looking Glass installer writes a value with a space, `#`, `$`, `"` or a
  backtick in single quotes.
- **No value may contain `${` or a line break, and a password or key may not contain a single quote (`'`).** The
  platform reads its own `.env` with python-dotenv, which expands `${` even in quotes, so a shared value would be read
  differently there. The installer refuses such a value as it is typed; if an existing MongoDB or mailbox password has
  one, change it where it is set and give the installer the new one.
- Changes apply on the next run. MongoDB settings apply after `shadowserver deploy`.

| Setting | Meaning | Default |
|---|---|---|
| `REPORT_SOURCE` | `email` (the mailbox) or `api` (Shadowserver's report API); if the chosen way fails and the other is set up, that run uses the other and logs why | `email` |
| `MAIL_PROVIDER` | `imap`, `gmail_api` or `microsoft_graph` ([docs/MAIL_SETUP.md](../docs/MAIL_SETUP.md)) | `imap` |
| `GMAIL_SERVICE_ACCOUNT_FILE`, `GMAIL_USER`, `GMAIL_LABEL` | Gmail API: service account key, mailbox, label | none, none, `INBOX` |
| `MS_TENANT_ID`, `MS_CLIENT_ID`, `MS_CLIENT_SECRET`, `MS_MAILBOX`, `MS_FOLDER` | Microsoft Graph app registration and mailbox | none, none, none, none, `inbox` |
| `IMAP_SERVER` | mail server | none |
| `IMAP_USER` / `IMAP_PASSWORD` | mailbox login | none |
| `IMAP_FOLDER` | folder to read, best one only for Shadowserver's reports (every message in it is read) | `inbox` |
| `IMAP_VERIFY_TLS` | verify the mail server certificate (`false` only for a self-signed one) | `true` in `.env.example` |
| `MAIL_AUTH` | sender check: `log` verifies and records each report e-mail's DKIM signature without holding anything back; `enforce` also holds back reports that do not pass; `off` switches it off | `log` |
| `SHADOWSERVER_API_KEY` / `SHADOWSERVER_API_SECRET` | report API key and secret, saved from Settings → Workers after Shadowserver accepted them | none |
| `SHADOWSERVER_API_URL` | the report API's address: must start with `https://`; answers are never followed to another address | `https://transform.shadowserver.org/api2/` |
| `REPORT_API_LIST_LIMIT` | reports one day's list may return (100 to 100000); a day reaching it is warned about in the run log | `5000` |
| `PLATFORM_DIR` | where the platform is when not beside the pipeline (`../platform` or `../threatmap`); each run applies its Settings → Workers requests | none |
| `MAIL_AUTH_DOMAIN` | the domain that must have signed a genuine report | `shadowserver.org` |
| `QUARANTINE_KEEP_DAYS` | days a quarantined e-mail keeps its files, 1 to 3650 (other values mean 10), then they are purged and the record stays; a shorter time set in Settings → Workers waits for `./confirm_request.sh` | `10` (also when unset) |
| `EMAIL_DAYS` | default for `--days`: how many days back every run looks | `7` (also when unset; asked by the installer) |
| `MONGO_HOST` / `MONGO_PORT` | MongoDB address | `127.0.0.1` / `27017` |
| `MONGO_USER` / `MONGO_PASSWORD` | MongoDB login (`deploy` creates a root user) | none |
| `MONGO_AUTH_SOURCE` | authentication database | `admin` |
| `MONGO_DB` | database name | `shadowserver` |
| `MONGO_LOCAL` | `true`: MongoDB on this computer (installed by `deploy`); `false`: an internal MongoDB on another server, nothing installed here | `true` |
| `MONGO_TLS`, `MONGO_TLS_CA_FILE`, `MONGO_TLS_CERT_KEY_FILE` | TLS to a MongoDB on another server (needed there), the CA that signed its certificate, a client certificate and key; certificate and name are always checked | `0`, empty, empty |
| `MONGO_ALLOW_PLAINTEXT` | `1`: no TLS to an internal MongoDB on another server, only on a link you trust; a public address is refused whatever this says | `0` |
| `MONGO_BIND` | addresses the local MongoDB listens on (add this server's address when the platform runs elsewhere; firewall it) | `127.0.0.1` |
| `MONGO_TAKE_OVER` | `true` lets `deploy` reconfigure a MongoDB installed before Looking Glass; otherwise it refuses and that MongoDB is used as it is with `MONGO_LOCAL=false` | `false` |
| `MONGO_SERIES` | MongoDB release installed by `deploy` | `8.0` |
| `MONGO_CACHE_GB` | WiredTiger cache size | `1.5` |
| `MONGO_MEMORY_LIMIT` | hard memory cap for the `mongod` service | `3g` |
| `DATA_DIR` | where the three data folders live (empty = project folder) | project folder |
| `WORKERS` | parallel loader processes | `6` |
| `INSERT_CHUNK` | rows per bulk insert | `2000` |
| `DOWNLOAD_THREADS` | parallel link downloads | `4` |
| `IMAP_FETCH_BATCH` | e-mails fetched per IMAP round trip | `25` |
| `REPORT_SUFFIX` | regular expression for the part of report file names after the service | any `<name>-geo` (or `-asn`, `-netblock`, `-domain`) |
| `ZIP_MAX_UNPACKED_MB` | largest unpacked size of one report zip, all files together | `2048` |
| `ZIP_MAX_RATIO` | most a file may be compressed (unpacked / packed); report CSVs stay under 50, zip bombs pass 1000 | `200` |
| `ZIP_MAX_FILES` | most files in one zip (Shadowserver sends one CSV per zip) | `100` |
| `ZIP_KEEP_FREE_MB` | disk space that must stay free while unpacking; if it runs out the zip is tried again next run | `1024` |

**Unpacking limits (zip bombs).** The real bytes are counted while a zip is unpacked (the sizes a zip states about
itself can be forged), and unpacking stops the moment a limit is passed. Everything is unpacked into a `.partial`
folder first and only moved into `sorting_backup/` once the whole zip is done, so a refused zip leaves nothing behind.
A refused zip is moved to `quarantine/` in the data folder with a `.reason.txt` saying which limit it broke; it is
not deleted and not retried. If it is a genuine report, raise that limit in `.env` and move the zip back into
`attachments_backup/`. A zip with password-encrypted files can never be unpacked here: it is moved to `quarantine/`
the same way. The defaults are generous on purpose. File names inside a zip can never place a file outside its folder.

---

## 7. MongoDB: install, layout and administration

### How it is installed

`deploy` installs MongoDB **natively** (no Docker), following MongoDB's official guide
<https://www.mongodb.com/docs/v8.0/tutorial/install-mongodb-on-ubuntu/>:

- **Packages:** `mongodb-org` 8.0 from `repo.mongodb.org` (`mongod` 8.0.34, `mongosh` 2.14.1, `mongodump`/`mongorestore` 100.20.1). MongoDB does not publish packages for Ubuntu 26.04 yet, so `deploy` uses the official **Ubuntu 24.04 (noble)** build, which runs on 26.04, and switches to native packages once published.
- **Signing key:** `/usr/share/keyrings/mongodb-server-8.0.gpg`. **Source list:** `/etc/apt/sources.list.d/mongodb-org-8.0.list`.
- **Config:** `/etc/mongod.conf`, written by `deploy`; the original is kept as `/etc/mongod.conf.orig`. It sets:
  - listen on `127.0.0.1` only, port 27017
  - `authorization: enabled`
  - WiredTiger cache 1.5 GB
  - data in `/var/lib/mongodb`, log in `/var/log/mongodb/mongod.log`
- **Service:** systemd `mongod`, enabled so it starts with WSL. The drop-in `/etc/systemd/system/mongod.service.d/shadowserver.conf` adds `MemoryMax=3G`, `LimitNOFILE=64000` and restart-on-failure.
- **User:** `MONGO_USER` from `.env`, with the `root` role in `admin`.

### Database layout (identical to the original scripts)

Database `shadowserver`:

| Collection | One document per | Fields |
|---|---|---|
| `<service>` (e.g. `scan_http`) | unique CSV row | all CSV columns (as text) + `filename`, `category` (= service), `line_hash` (SHA-256 of the row's values joined with `,`), and, when `timestamp` is `YYYY-MM-DD HH:MM:SS`: `logged_date` (text) and `extracted_date` (date) |
| `discovered_fields_<service>` | CSV column seen | `category`, `field_name` |
| `files_<service>` | file in the service folder | `filename`, `category`, `path` |

- **Index:** `<service>` has a unique index on `(filename, category, line_hash)`.
- **Known limits of `line_hash`** (kept, because every stored hash depends on them): only the header's fields go into
  it, so two rows that differ only in values beyond the header count as one; and the values are joined with `,`
  without CSV quoting, so `"x,y","z"` and `"x","y,z"` in the same file count as one row. `tests/test_line_hash.py` pins both.
- **Rows that cannot be written** (not duplicates) make the run fail: exit code 1, the platform's bell says how many,
  and the next run tries the file again (its rows already stored are skipped).
- **JSON files:** a JSON file in a service folder becomes one document: `filename`, `category`, `line_hash` (of the whole file) plus the JSON fields.

### Everyday administration

```bash
sudo systemctl status mongod                 # service state
sudo systemctl restart mongod                # restart
sudo tail -f /var/log/mongodb/mongod.log     # MongoDB's own log
mongosh -u <MONGO_USER> --authenticationDatabase admin shadowserver   # shell (asks for the password)
```

Example `mongosh` queries:

```javascript
show collections
db.scan_http.countDocuments()
db.scan_http.find({ ip: "192.0.2.10" }).limit(5)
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

Both ask for the password.

**Rebuilding without a backup:** the database can always be rebuilt from the report files on disk with `shadowserver run --stage load` (about 15 s for 800 files).

To bring over data from the **old server**, run `mongodump` there and `mongorestore` here. The structure is the same.

### The earlier Docker container

`deploy` looks for the container of the very first setup (`shadowserver-mongo`). If it finds it, it exports its data to
`backups/`, restores it into the native MongoDB, checks that the document counts match, and stops the container.
`shadowserver deploy --remove-container` then deletes the container and its volume, and refuses until that move has
been verified. If the container no longer exists, nothing is done; reload from the files instead.

---

## 8. Folders and files

```
database/
├── shadowserver_pipeline.py      the pipeline (all three steps + --check, --test-mail)
├── mail_sources.py               reading the mailbox: IMAP, Gmail API, Microsoft Graph
├── docs/MAIL_SETUP.md            how to create the mailbox credentials (Google, Microsoft, IMAP)
├── run.sh                        runs the pipeline with a lock and a log file
├── check.sh                      setup checks (MongoDB service + pipeline --check)
├── deploy.sh                     installs/updates everything (sudo)
├── apt_wait.sh                   waits (and says what for) while the system's package manager is busy (deploy.sh, ../install.sh)
├── mongo_log_rotation.sh         rotates MongoDB's own log (run by deploy.sh; older installs: sudo ./mongo_log_rotation.sh --now)
├── bin/
│   ├── shadowserver              the global command (linked from /usr/local/bin)
│   └── shadowserver-completion.bash   tab completion (linked from /etc/bash_completion.d)
├── docs/shadowserver.1           the manual (linked from /usr/local/share/man/man1)
├── .env                          settings + passwords (mode 600, never share)
├── .env.example                  documented template
├── requirements.txt              Python packages and their caps (edited by people)
├── requirements.lock             the exact versions and sha256 values installed (tools/lock_requirements.sh makes it)
├── safe_libraries.py             installs only files that match the lock (a copy of the platform's deploy/ tool)
├── .venv                         link to the Python environment in use, in .venvs/ (made by deploy)
├── attachments_backup/           saved attachments and downloaded link files
├── unzipped_backup/<zip>/        non-report files from each zip (a zip is extracted only once)
├── sorting_backup/<service>/     report CSVs by service - the input of the load step
├── quarantine/                   refused zips, mail held back by the sender check, odd report names, and
│   └── loader/<service>/         report files that stopped the loader when loaded alone, on 2 runs (each with a .reason.txt)
├── logs/pipeline-YYYY-MM-DD.log  run logs (appended per day)
├── backups/                      database exports made by deploy
├── .pipeline_state.sqlite        files whose load was interrupted (resumed next run)
└── shared/                       the files the platform reads
    └── .pipeline.lock            prevents two runs at once (run.sh and the pipeline; mode 0644)
```

Installed outside the project by `deploy`:

- **Global links:** `/usr/local/bin/shadowserver`, `/usr/local/share/man/man1/shadowserver.1`, `/etc/bash_completion.d/shadowserver`. They are links into the project, so changes to the project files show up immediately.
- **MongoDB:** `/etc/mongod.conf`, `/etc/systemd/system/mongod.service.d/shadowserver.conf`, `/etc/apt/sources.list.d/mongodb-org-8.0.list`, data in `/var/lib/mongodb`.
- **Schedule:** your user's crontab, only if you set a daily run.

---

## 9. Performance and memory

### Measured

| | Original scripts | New pipeline |
|---|---|---|
| Load 600k rows (120 files), same data | 21.2 s | **4.9 s (4.4× faster)**, ~123,000 rows/s |
| Re-run with nothing new | one query + one `files_` insert per file, every run | **0.0 s** |
| A full run, `--days 8` | none | loading takes seconds; most of the time (a few minutes) is spent downloading the report links |

### Why it is faster

- **Parallel loading:** files load in 6 worker processes, biggest first.
- **One query per service** finds the files already in MongoDB; `files_` and `discovered_fields_` are written in bulk, only for new entries.
- **Streaming:** CSVs are read line by line and inserted 2,000 rows at a time, so memory stays flat.
- **Faster timestamps** (about 4.6×, same result), **faster e-mail** (25 messages per round trip; downloads and unzipping in parallel threads) and **extract once**.

### Memory budget

| Part | Limit |
|---|---|
| MongoDB cache | 1.5 GB (`MONGO_CACHE_GB`) |
| MongoDB total | hard cap 3 GB (`MONGO_MEMORY_LIMIT`); idle about 100 MB |
| Loader workers | 6 × ~100 to 200 MB (`WORKERS`) |
| E-mail step | about 25 messages in memory at a time (`IMAP_FETCH_BATCH`) |

Everything together stays under about 5 GB.

- **Tight on memory:** lower `WORKERS`, or `MONGO_CACHE_GB` together with `MONGO_MEMORY_LIMIT`.
- **Memory to spare:** raise them.
- After changing the MongoDB values, run `shadowserver deploy`.

---

## 10. Compatibility with the original scripts

**Unchanged:** database name, collection names, document fields and order, value types, `line_hash` values, the unique index, the `discovered_fields_` / `files_` documents, how the service name is taken from a file name (any country), duplicate rows dropped, rows with an unreadable `timestamp` skipped, a file with rows already in MongoDB not loaded again, the download-link fallback, corrupt zips deleted, a newer copy replacing the older.

**Deliberate changes:**

- Mailbox opened read-only (e-mails stay unread, not marked read).
- Mail server certificate verified by default (`IMAP_VERIFY_TLS=true`, also when missing); `false` only for a self-signed one.
- One `files_<service>` entry per file (not one more every run).
- A row with more values than headers is stored with its header columns and a warning (it used to fail the bulk insert).
- A file with non-UTF-8 bytes loads with the bad bytes replaced and a warning (it used to crash the run).
- Interrupted loads finish on the next run (they used to stay half-loaded and count as loaded).
- Downloads use a temporary name, renamed when complete; nameless link files get a stable name from the URL.
- Attachment names are cleaned (a `/` could write outside the folder). Passwords live in `.env` (mode 600), not in scripts.
- An unreachable mail server is logged; files on disk are still sorted and loaded.

**Same limitation as before:** files that don't match the report pattern stay in `attachments_backup/` and are not loaded. Example: `...-ex_tld-rhost.csv`.

---

## 11. Reliability

- **No overlapping runs:** `run.sh` and the pipeline itself take the lock `shared/.pipeline.lock`, so a run started by hand or from your own cron line cannot run beside another either: the second one stops with "Another pipeline run is in progress - exiting." and exit code 1. The lock is released automatically when the process ends, even after a crash, so it never needs cleaning up. The lock file is mode 0644 and opened read-only: the platform, running as another Linux user, can open it to see that a run is in progress, and a lock file left by a run as root (`sudo ./run.sh`) does not stop later runs. `run.sh` tells the pipeline which open file holds its lock (`LG_RUN_LOCK_FD=9`). A symbolic link in the lock file's place is refused.
- **One bad row or file does not stop a report:** a row that cannot be read as CSV (a field larger than 16 MB, or a broken line) is counted (`rows_bad_csv`, under "To check" on the platform) and the rest of its file is loaded. A report file whose loader process stops (out of memory, or a crash) is tried again on its own once the others are loaded, and again on the next run: the system can end a loader process because the whole computer is short of memory. Only a file that stops its loader when loaded alone on 2 runs is moved to `quarantine/loader/<service>/` with a `.reason.txt` and named on the platform's bell; the next runs do not try it again. Some of its rows may already be stored. To try it again (for example with fewer `WORKERS`), move it back to the path its `.reason.txt` names, `sorting_backup/<service>/<its own name>`; stored rows are skipped. A file with a number in front of its name (same name quarantined before) must get its own name back, or it loads as another report file and its rows are stored twice. Until it is loaded whole, `SORTED_KEEP_DAYS` keeps its sorted copy.
- **Files with nothing to load are read once:** a report file with a header line and no rows is noted in `.pipeline_state.sqlite` and not read again unless it changes.
- **A message deleted while the mailbox is read** (deleted or moved after listing, before fetching) is a warning (`emails_gone`), not an error. A batch the mail server refuses to hand over stays an error (`emails_not_fetched`) and is tried again next run.
- **A column named `_id`** in a report is stored as `csv_id`, so its values never take the place of MongoDB's own row id.
- **Resume after interruption:** files whose load started are recorded in `.pipeline_state.sqlite` until they finish. After Ctrl-C, a crash or a WSL shutdown, the next run completes them. The unique index prevents duplicate rows.
- **Retries:** a link download is retried 3 times. A dropped MongoDB connection is retried with back-off.
- **Partial work is invisible:** downloads and attachments are written to `.part` files, and zips are extracted into `.partial` folders, then renamed: an interrupted run never leaves a half-written file under its final name.
- **MongoDB restarts itself** if it crashes (systemd `Restart=on-failure`) and starts with WSL.

---

## 12. Troubleshooting

Every problem and its fix, the pipeline's included, is on one page: [Troubleshooting](../docs/TROUBLESHOOTING.md).
For details on any run: `shadowserver logs 200`, or open `logs/pipeline-YYYY-MM-DD.log`.

---

## 13. Security notes

- `.env` holds the mailbox and database passwords. It is mode `600`, listed in `.gitignore`, and should never be shared or committed.
- MongoDB listens on `127.0.0.1` only (not reachable from the network) and requires a login.
- Passwords are never put on the command line by the scripts. `deploy` passes them through environment variables and temporary mode-600 files, so they don't show up in `ps`.
- The mail server's certificate is verified (`IMAP_VERIFY_TLS=true`, also when the setting is missing). Set it to
  `false` only for a mail server with a self-signed certificate: without the check, someone on the network path could
  read the mailbox and its password.
- The mailbox is opened read-only; the pipeline never changes, moves or deletes e-mails.
- **Reports by API instead of e-mail** (`REPORT_SOURCE=api`). Every run asks Shadowserver's report API for the last
  `EMAIL_DAYS` days (`reports/list`, each request signed with the secret in the `HMAC2` header) and downloads new files
  from `dl.shadowserver.org` over HTTPS into `attachments_backup/`. Shadowserver publishes no checksum, so each file is
  checked here (safe CSV name, not empty, a header line, at most `ZIP_MAX_UNPACKED_MB`), written to a `.part` file, and
  recorded with size and SHA-256 (`.mail_state.sqlite`, table `api_files`) so it is never downloaded twice. If the API
  cannot be used (no key, key refused, unreachable) and a mailbox is set up, that run reads the mailbox; with
  `REPORT_SOURCE=email` and a saved key, a run that cannot read the mailbox uses the API.
- **Settings from the platform** (`worker_settings.py`; platform side: [SECURITY.md](../docs/SECURITY.md#pipeline-settings-from-the-web-app-settings--workers)).
  Settings → Workers never writes this folder (its service may only write its own `data/`); a change is a request in
  `data/pipeline_requests/`. At the start of each run the pipeline re-checks every request (which settings may change;
  never a password, the mailbox or the server; one line each), applies the valid ones to its own `.env` (or releases a
  held-back report), writes the result to `data/pipeline_requests/done/` and deletes the request. A request that fails
  the checks changes nothing, and its result says why.
- **A request that makes the pipeline less strict waits for a person here**, on the pipeline's own account, because
  the web app could be buggy or taken over: sender check lowered (Block → Record only → Off), another expected signer,
  mail certificate check off, API given up for the mailbox (`REPORT_SOURCE` api → email), an unzip limit loosened
  (a larger unpacked size, ratio or file count, or less disk kept free), a new Shadowserver API key, a held-back report
  released. A malformed request is listed as such and cannot be confirmed; control characters are removed from every
  field shown.

  ```bash
  ./confirm_request.sh              # what waits, who asked, and why it waits
  ./confirm_request.sh <id>         # show one and confirm it (type yes)
  ```

  The confirmation is written to `confirmed_requests/` (mode 600; the hardened web service cannot write it) with the
  request's SHA-256: a request changed afterwards is refused. Unconfirmed requests are refused after 7 days.
  Tightening (Record only → Block, certificate check on, e-mail → API, stricter unzip limits), folders and performance
  apply at the next run. The requests folder is the web app's, so nothing in it is trusted: no symlinks (one stops the
  step and is logged), plain small files only, fixed result fields, and a change is judged by its meaning
  (`MAIL_AUTH=block` is Block, a `0` unzip limit is its default).
- **New report types are noticed** (`report_types.py`), however they arrive. After each run's sorting, the report types
  present are compared with every type that arrived before (`.mail_state.sqlite`, table `report_types`); one arriving
  for the first time is logged as `NEW REPORT TYPE`, and the platform's Audit portal (Sender check) lists it with
  whether the report definitions know it yet. The first run records the starting point.
- **Who sent a report.** Anyone who knows the mailbox address can e-mail it. Shadowserver signs its report e-mails with
  DKIM, so `mail_auth.py` checks each signature on the message as downloaded, with Shadowserver's public key from DNS
  (your mail server needs no DKIM). Each message gets a result in `.mail_state.sqlite`; anything but `pass` is a warning:
  - `pass`: valid signature by `MAIL_AUTH_DOMAIN` over the single From header, From in that domain or a subdomain.
  - `other`: signed by another domain, or more From, Content-Type, Content-Transfer-Encoding or MIME-Version headers
    than the signature covers (a header it does not cover may appear once: an added copy above a signed one would be
    the one the pipeline reads). Shadowserver signs Date, From (twice), To, Subject and List-*, not Content-Type or
    MIME-Version, so requiring those signed is impossible.
  - `fail`: changed or forged. `none`: not signed. `temperror`: DNS did not answer. `permerror`: cannot be checked,
    including a header block that Python's e-mail parser would read differently from the check (for example a line
    without a colon above the headers): the check and the pipeline must see the same message.
  - `MAIL_AUTH=log` only records; no report is held back, since a footer or forwarding rule also breaks a genuine
    signature. See results: `python3 mail_auth.py 7` (the last 7 days).
- **Blocking** (`MAIL_AUTH=enforce`, asked by the installer, or Settings → Workers): a report not validly signed by
  `MAIL_AUTH_DOMAIN` (`fail`, `none`, `other`, `permerror`) is held in `quarantine/mail_auth/` (attachments there, links
  only noted) and not loaded. `temperror` is tried again next run. An administrator releases a genuine one in
  Settings → Workers (after their password), or here: `python3 mail_auth.py held` lists, `python3 mail_auth.py release <id>`
  releases; the next run loads it. Released folders stay in `quarantine/mail_auth/released/`.
- **Mail neither validly signed by `MAIL_AUTH_DOMAIN` nor sent From it** (spam, unsigned mail, a failing signature) is
  not a report: with `log` or `enforce` (not `off`) it is quarantined in `quarantine/mail_auth/` whatever the blocking
  setting; nothing is taken from it, links are noted and never fetched, attachments are recorded by name, size and
  SHA-256 (kept in the folder's `files/`). Mail From `MAIL_AUTH_DOMAIN` re-signed by a gateway or forwarder is an
  ordinary `other`: loaded with blocking off, held with blocking on, and the bell names the re-signing domains. Each
  e-mail's algorithm and key size are recorded; a weak one (rsa-sha1, or an RSA key under 1024 bits) is said so. A
  held-back e-mail with an attachment named `RELEASE`, `meta.json` or `meta.json.tmp` is never released.
- **The quarantine's keep time** (`QUARANTINE_KEEP_DAYS`, default 10): at the start of every run, whatever the report
  source and even if the mailbox cannot be read, files of quarantined e-mails older than that are purged and the record
  kept (`quarantine/mail_auth/purged/`, the mail state). With blocking on and the check unable to run (for example its
  record cannot be opened), no e-mail is read that run: messages stay in the mailbox, the bell and Task monitor say
  why, files already on disk are loaded, and the API is used when a key is saved. **Recommended for production:**
  switch to blocking once the record shows for a few days that every genuine report passes, or use `REPORT_SOURCE=api`.
- **The pipeline has its own MongoDB account**, `lookingglass_pipeline`, with the role
  `lookingglass_pipeline_on_<MONGO_DB>` (read, add, change, delete rows, create collections and indexes, list them) and
  read-only server status, nothing else. It cannot drop or rename a collection or index (MongoDB's `readWrite` could, so
  code run through a hostile e-mail could have wiped every report; the pipeline never drops anything, and the quarterly
  purge deletes rows), change another database, create accounts or change the server. `deploy.sh` creates the
  administrator (`root`) account the first time; `./create_pipeline_db_user.py` makes the pipeline's account, checks its
  rights from MongoDB's own answer and switches `.env` to it (the installer does this for you).
- **An account made by an earlier version has `readWrite`:** give it the new role once, keeping its password, in this
  folder: `sudo cat /etc/looking-glass/mongo-admin.env | ./create_pipeline_db_user.py --update-rights`. The administrator
  account is read from standard input, never from the command line; the script then signs in as the pipeline's account
  and checks its rights. Needed only when `.env` uses
  `MONGO_USER=lookingglass_pipeline`; the pipeline works until then. Someone else's MongoDB: `--print` shows the commands
  (a `db.createRole`, then a `db.updateUser` that keeps the password).
- **The administrator account is kept where only root can read it:** `/etc/looking-glass/mongo-admin.env` (root, mode
  600). `create_pipeline_db_user.py` moves it there with `./store_mongo_admin.sh` (asks for sudo), checks that it signs
  in (over TLS when `MONGO_TLS=1`; a MongoDB on another computer without TLS is refused unless
  `MONGO_ALLOW_PLAINTEXT=1`), removes the copy from this folder and blanks the password in older `.env` backups. The
  pipeline's and platform's Linux user cannot read it, so code run through a hostile e-mail cannot take it. Read it
  again with `sudo cat /etc/looking-glass/mongo-admin.env`. This does not stop root: a user with passwordless sudo can
  read it too. Even tighter: keep the password in a password manager and `sudo rm` the file (a re-install asks for it).
- **MongoDB on another server, run by someone else:** `./create_pipeline_db_user.py --print` shows the commands for its
  administrator to run (they never give you their password); put the account they create into `.env`. The
  `clusterMonitor` role in those commands only lets `shadowserver check` read the cache size: without it that one check
  warns and everything else works.
- The Looking Glass platform does not use this account: `platform/deploy/create_readonly_db_user.py` gives it its own
  read-only account (`--print` for a remote MongoDB, too).

---

## 14. Uninstalling

To remove the whole Looking Glass installation (platform service, schedule, global command, and optionally the reports
database, MongoDB and the folder), use `./uninstall.sh` at the top of the Looking Glass folder (`--dry-run` shows the
plan first; see the platform's docs/INSTALLATION.md, Uninstalling). For the pipeline alone:

```bash
shadowserver schedule off                    # stop the daily run
shadowserver deploy --uninstall-commands     # remove the global command, man page, completion
```

To remove MongoDB as well, as in MongoDB's guide. **This deletes all data:**

```bash
sudo systemctl stop mongod
sudo apt-get purge 'mongodb-org*'
sudo rm -r /var/log/mongodb /var/lib/mongodb
sudo rm -f /etc/apt/sources.list.d/mongodb-org-8.0.list /etc/systemd/system/mongod.service.d/shadowserver.conf
```

This folder is untouched by all of the above. Delete it yourself if you no longer need the reports.
