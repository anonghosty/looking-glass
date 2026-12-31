# Configuration

Looking Glass is configured in three places:

- **`.env`** in the platform folder: database, tokens, security and advanced settings. Made from `.env.example` by
  `deploy/install.sh`, mode 600, never committed. However the app is started (the service or `python app.py`), no
  setting is read before `.env` is loaded; after a change run `deploy/reload.sh`. A number
  setting that holds no number (a word, `nan`) counts as not set; those of the replay, the loading of days and the
  sessions also below 0, and the service log names them.
- **The Settings page** (administrators): country and constituency, in `data/settings.json`, applied at once.
  `COUNTRY`, `CONSTITUENT_ASNS` and `CONSTITUENT_CIDRS` in `.env` are only starting values until Settings is saved.
- **Settings → Configuration** (administrators) shows every setting below. The [tuning settings](#advanced) can be
  changed there within a safe range (recent sign-in, audit-logged), kept in `data/config.json`, win over `.env` and
  apply after **Restart now**. Passwords and tokens show only as set or not. To undo: **Use the default**, or delete
  `data/config.json` and restart.
  "Settings kept on this page are NOT in use" (the page) or "Settings kept on Configuration are NOT in use" (the bell):
  applying failed at start (journal: `Settings → Configuration NOT applied at start`), `data/config.json` is
  unreadable, or the app started without `gunicorn.conf.py`. Then `.env` and the defaults apply.

The database pipeline has its own `.env` in `../database` ([../../database/README.md](../database/README.md)).

**Values in `.env`** may not contain `${` or a line break, and a password or key may not contain `'`. Put a value with
a space, `#`, `$`, `"` or a backtick in single quotes. A comment goes on its own line. A sign-in, masking, proxy
or mail check setting that is neither on nor off counts as its safe side (`MAIL_AUTH`: `enforce`); the log and the bell
name it. `MONGO_TLS` and `MONGO_ALLOW_PLAINTEXT` are on only as `1`, `true`, `yes` or `on`; else off, and a database on
another server is refused or, with `MONGO_ALLOW_PLAINTEXT=1`, reached unencrypted (audit log, daily bell).

## Database

| Setting | Default | Meaning |
|---|---|---|
| `MONGO_HOST`, `MONGO_PORT` | `127.0.0.1`, `27017` | where MongoDB runs; a public address is refused |
| `MONGO_TLS` | `0` | `1`: TLS, needed on another server; certificate and name always checked |
| `MONGO_TLS_CA_FILE` | empty | CA (PEM) that signed the database's certificate; empty = system CAs |
| `MONGO_TLS_CERT_KEY_FILE` | empty | client certificate and key (one PEM file), if the database asks |
| `MONGO_ALLOW_PLAINTEXT` | `0` | `1`: no TLS to an internal MongoDB on another server; trusted link only, never a public address |
| `MONGO_USER`, `MONGO_PASSWORD` | empty | the account: read-only `lookingglass_ro` from `deploy/create_readonly_db_user.py` |
| `MONGO_AUTH_SOURCE` | `admin` | database the account is defined in |
| `MONGO_DB` | `shadowserver` | database the pipeline fills |
| `MONGO_COLLECTIONS` | empty | empty = every compatible report (recommended), else a comma-separated list |
| `EXCLUDE_COLLECTIONS` | `outdated_dnssec_key` | reports never used (comma separated) |

**MongoDB on another computer.** The TLS and plaintext settings come from `.env` only and are checked at installation,
before every update, on every pipeline run and daily:

- The certificate must verify against `MONGO_TLS_CA_FILE`, name `MONGO_HOST` in its subjectAltName (IP entry for an
  address, DNS entry for a name) and be within its dates. Key: RSA 2048 bits or more, EC P-256, P-384 or P-521, Ed25519
  or Ed448; smaller keys and DSA are weak.
- `MONGO_TLS_CA_FILE` holds no private key. If it does, a daily warning, and the services read a certificates-only copy
  written by `deploy/service_unit.py install --all` (run it again after changing the original).
- `MONGO_TLS_CERT_KEY_FILE` (client certificates only): one PEM file, no passphrase, mode 600, owned by the service's
  user.

What stops and what warns: [TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate). Making
the certificate: [INSTALLATION.md](INSTALLATION.md#mongodb-on-another-computer-the-certificate).

## The report feed

Daily after 06:30 GMT, Looking Glass reads the signed report feed; its public key is in `platform/report_map.py`.

| Setting | Default | Meaning |
|---|---|---|
| `REPORT_MAP_FEED_URL` | the repository's `feed` branch | where `report_feed.json` is read (signature: same address plus `.sig`); `https://` only; never changes the trusted key |
| `REPORT_MAP_FETCH` | `1` | `0`: no outside access; the release's copy is used |

Each release ships a copy (`platform/data/report_feed.json`, SHA-256 in the code) for first start and when no newer
feed can be taken. Needs OpenSSH 8.1 or later. A refused feed:
[TROUBLESHOOTING.md, The report feed](TROUBLESHOOTING.md#the-report-feed).

## Map, look-ups and replay

The installer asks for the tokens and keys below; an empty answer keeps the one in `platform/.env`. **Settings → Keys**
adds, replaces and removes them without a restart, tested first. One in `.env` wins and is removed there (empty its line,
then `deploy/reload.sh`).

| Setting | Default | Meaning |
|---|---|---|
| `NETWORK_LISTS` | `no` | `yes`: two public lists from `github.com`, once a week, for the estimated network and country of an address in LG Activity; a label only, nothing about a visitor is sent. Each list ([ip-location-db](https://github.com/sapics/ip-location-db)): published by its maker under PDDL 1.0; compiled from the registries' data and operators' geofeeds, which have their own terms |
| `REGION_FILE` | `no` | `yes`: DB-IP City Lite from `download.db-ip.com`, once a month, for the estimated region of an address; needs `NETWORK_LISTS`, whose country decides. Nothing about a visitor is sent. Your own `data/GeoLite2-City.mmdb`, under your agreement with MaxMind, comes first on the LG Activity page and is never used in a report. **Switching this on is your agreement, as administrator, to DB-IP's licence:** CC BY 4.0, [db-ip.com/db/download/ip-to-city-lite](https://db-ip.com/db/download/ip-to-city-lite) |
| `LOCATION_DATA_SET_BY` | - | `installer`: the installer wrote the two lines above, so Settings may change them (`data/location_data.json`). Without it your two lines win over Settings. |
| `MAPBOX_TOKEN` | empty | public Mapbox token (`pk.…`) for map tiles and place look-ups (cached in `data/geocache.json`); restrict it to your site's address |
| `MALPEDIA_TOKEN` | empty | optional, for the **Look up** buttons; answers cached a week |
| `NVD_API_KEY` | empty | optional, free (nvd.nist.gov/developers/request-an-api-key): 50 CVE look-ups per 30 s instead of 5 |
| `GREYNOISE_API_KEY`, `ABUSEIPDB_API_KEY` | empty | optional, for LG Activity. A key switches nothing on: an administrator does |
| `GEOLITE_ACCOUNT_ID`, `GEOLITE_LICENSE_KEY` | empty | optional, your own MaxMind account, both or neither: the region of a visitor's address, for LG Activity only. Its terms are yours to accept |
| `REPLAY_OFFSET_HOURS` | `24` | hours the replay runs behind real time (24 = yesterday at today's clock time) |
| `REPORT_SETTLE_SECONDS` | `600` | once a day's reports arrive, wait this long without a new one, then replay from 00:00 |
| `MAX_EVENTS_PER_POLL` | `400` | most events per browser poll (extra sampled) |

Replay details: [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md).

## Country and constituency (also on the Settings page)

| Setting | Default | Meaning |
|---|---|---|
| `COUNTRY` | `GH` | ISO 3166-1 two-letter code of any country or territory (`GH`, `KE`, `BR`...); drawn as one area, no first-level regions |
| `TIMEZONE` | the country's usual zone | display zone: an IANA name of the country's own (`Africa/Nairobi`, `America/Sao_Paulo`...) or `UTC`; stored times stay UTC; Settings > Country wins |
| `OPS_START` | empty (off) | team start of work, `HH:MM` in `TIMEZONE` (Settings > Country wins; [what it does](USER_GUIDE.md#7-settings-administrators), once pattern pages are built). Empty: a day replays once its reports arrived and `REPORT_SETTLE_SECONDS` passed |
| `OPS_MISSING` | `wait` | reports incomplete at ready time: `wait` or `switch` (**Wait** and **Switch on time** there). Both name the missing reports in the bell |
| `CONSTITUENT_ASNS` | empty | your AS numbers, comma separated, stored without "AS" and leading zeros. Empty = whole country. Everything follows the constituency (both platforms, Executive portal, findings, advisories, research pages, exports, quarterly reports) except the quarterly purge, which covers the whole database |
| `CONSTITUENT_CIDRS` | empty | your address ranges: on the Settings page, blocks ticked under **Some address blocks** plus the **Other address ranges** box (**The whole network** goes in `CONSTITUENT_ASNS`). An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) matches as IPv4 |
| `SETTINGS_TOKEN` | (removed) | not used; an old line can be deleted |

## Access and security

| Setting | Default | Meaning |
|---|---|---|
| `ACCESS_MODE` | `local` | who reaches the sign-in page: `local` (this computer), `private` (plus `VIEWER_NETWORKS`), `public` (anyone) |
| `VIEWER_NETWORKS` | empty | allowed in `private` mode, comma separated (`10.20.0.0/24, 192.168.1.40`). `internal` = every private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7), never the internet; `any` or `*` = public; never `0.0.0.0` (nobody gets in) |
| `ALLOWED_HOSTS` | empty | extra host names people type; `*` = any. Always allowed: this computer's addresses, name and `/etc/hosts` name |
| `MFA_REQUIRED` | `1` | authenticator code at every sign-in; `0` only in a closed lab |
| `SIGNIN_CHECK` | (empty) | `passkey` or `code`; wins over Security → Sign-in check (whose default is `passkey` only for `public` with Caddy for a domain). `code` plus `deploy/reload.sh` is the way back when nobody can register a passkey |
| `REGISTRATION` | `1` | **Create an account** on the sign-in page (approval needed). `0` = invited people only (Admin → Users → Add a person): recommended, the installer's default for new installations; kept on update. The first administrator always uses the setup code |
| `INVITE_HOURS` | `72` | hours a sign-up link works (1 to 720); once only |
| `DELETED_EMAIL_KEEP_MONTHS` | `24` | months a deleted account's e-mail is kept, as a keyed hash only (a sign-up with it makes no account); expired ones go when the account list is written and after each quarterly purge |
| `SESSION_IDLE_MINUTES` | `60` | unused minutes before a session ends. Pressing, typing, scrolling and opening a page are use; what an open page asks by itself (the bell, new figures) is not, except while a search or report is being made. A wall screen uses "Stay signed in" |
| `SESSION_MAX_HOURS` | `12` | hours before it ends anyway; "Stay signed in" lasts up to 5 days (fixed) |
| `DBSC` | `on` | device-bound sessions for supporting browsers (Chrome on Windows with a TPM); `off`: bound sessions become ordinary at the next start |
| `DBSC_REQUIRE_ROLES` | (empty) | roles that may only use a device-bound session, e.g. `admin` (then no phones or computers without a TPM) |
| `DBSC_BOUND_MINUTES` | `10` | bound cookie lifetime before the browser renews it (5 to 30) |
| `TRUST_PROXY` | `0` | `1` when a reverse proxy on this computer does HTTPS (Caddy, nginx); it must send `X-Forwarded-For`; requests without it are refused (except `/healthz`) |
| `ALLOW_INSECURE_REMOTE_LOGIN` | `0` | `1`: other computers sign in over plain HTTP, passwords readable on the network; closed lab only |
| `PUBLIC_DEMO` | `0` | `1` masks everything for everyone (public screens) |
| `CSP_REPORT_ONLY` | `0` | `1`: the Content-Security-Policy reports instead of blocks (diagnostics) |
| `LOGIN_ACCOUNT_FAILS`, `LOGIN_ACCOUNT_LOCK_MIN` | `5`, `15` | wrong tries for one account from one address before it locks (3 to 20); minutes locked (5 to 240) |
| `LOGIN_ADDRESS_FAILS`, `LOGIN_ADDRESS_WINDOW_MIN` | `20`, `60` | failures from one address, tries at a locked name included, within the window (15 to 1440 min) before it locks (10 to 500); raise it when many people share one address |
| `LOGIN_ADDRESS_LOCK_MAX_HOURS` | `168` | longest lock of one address, in hours (1 to 168, never below the window): locked again within 30 days, it waits 4 hours, 24 hours, then 7 days, up to this; 100 tries while locked make it 24 hours at once. The server's own and private addresses: 4 hours at most, whatever the tries |
| `LOGIN_CODE_FAILS`, `LOGIN_CODE_WINDOW_MIN` | `10`, `60` | wrong authenticator codes for one account, any address, within the window (15 to 1440 min) before that step locks (5 to 50) |

Locks survive restarts (`data/login_counters.json`, which keeps a locked address for 30 days after its lock, until the next failed sign-in then; a damaged one is kept as `.damaged` and audited); lifting one:
[OPERATIONS.md](OPERATIONS.md#accounts). Values out of bounds take the nearest bound. What each protection does: [SECURITY.md](SECURITY.md).

## Connectors (OpenCTI and MISP)

Set up on Settings → Connectors: [CONNECTORS.md](CONNECTORS.md).

| Setting | Default | Meaning |
|---|---|---|
| `CONNECTOR_KEY_SECRET` | set by the installer | 64 hex characters encrypting the keys of Settings → Connectors and Keys; changing it makes them unreadable: enter them again |
| `CONNECTOR_CA_FILE` | empty | your CA (PEM) for an OpenCTI or MISP it signed, with the key usage extension; empty = system CAs |
| `CONNECTOR_BACKFILL_DAYS` | `30` | past report days a target receives when turned on (1 to 90) |
| `LG_TARGET_<ID>_KEY` | not set | a target's key in `.env` instead of the encrypted store; exact name on the target's card |

## Unusual activity

Counted hourly by its own service (`deploy/unusual_timer.sh install`; the guided installer sets it up).

| Setting | Default | Meaning |
|---|---|---|
| `UNUSUAL_WINDOW_DAYS` | `28` | report days the normal is worked out from (7 to 90) |
| `UNUSUAL_MIN_DEVICES` | `10` | fewest devices for a suggestion |
| `UNUSUAL_RATIO` | `2.0` | times its normal a thread must be |
| `UNUSUAL_Z` | `4.0` | how far outside its usual day-to-day spread |
| `UNUSUAL_MIN_HISTORY_DAYS` | `7` | a thread with fewer earlier days is not judged yet |
| `UNUSUAL_MIN_LIFT` | `2.0` | two reports together: times more often than chance |
| `UNUSUAL_MAX_SECONDS`, `UNUSUAL_MAX_DEVICES` | `1800`, `3000000` | limits for one count; a day cut short is counted again next run |

## Organisational patterns

Worked out hourly by `hostpat_worker.py` on its own timer (`sudo deploy/hostpat_timer.sh install`; by hand:
`.venv/bin/python hostpat_worker.py`).

| Setting | Default | Meaning |
|---|---|---|
| `HOSTPAT_SHARED_HOURS` | `12` | an address with an abnormal issue count seen in at least this many hours of the day (1 to 24) |
| `HOSTPAT_SHARED_PORT_SHARE` | `0.8` | ...with a different source port on at least this share of its events |
| `HOSTPAT_SHARED_NAMES` | `5` | ...and at least this many infection names |
| `HOSTPAT_POSSIBLE_NAMES` | `3` | hours and ports met with this many names but fewer than `HOSTPAT_SHARED_NAMES`: labelled "raised issue count" (stays a host) |
| `HOSTPAT_SHARED_DAYS` | `3` | all three signs on this many of the last 7 days: shared on the others too |
| `HOSTPAT_SIMILAR` | `0.7` | how alike two sets must be to be grouped |
| `HOSTPAT_FLOOR` | `5` | hosts a network needs in a pattern to be named and get its own report; researchers see fewer as "fewer than 5" |
| `HOSTPAT_QUIET_DAYS` | `7` | a finding not seen this many days closes |
| `HOSTPAT_KEEP_CLOSED_DAYS` | `31` | days after last seen a closed finding is removed; 1 to 31, never longer than the retention purge |
| `HOSTPAT_KEEP_HOSTS_DAYS` | `31` | days any finding keeps its host addresses, then only its count and a keyed hash (`data/hostpat/retention.key`); 1 to 31 |
| `HOSTPAT_MAX_SECONDS` | `1800` | one run stops after this long; a day cut short is read again next run |
| `HOSTPAT_ASKS_MIN_HOSTS` | `5` | Looking Glass asks: a pair of items needs this many hosts carrying both (2 to 1000) |
| `HOSTPAT_ASKS_FDR` | `0.01` | ...false-discovery rate of the day's test (Benjamini-Hochberg; 0.0001 to 0.2) |
| `HOSTPAT_ASKS_LIFT` | `5` | ...and at least this many times what chance gives (1 to 1000) |
| `HOSTPAT_ASKS_Z` | `3.5` | an ask: this many robust standard deviations above usual (1 to 20) |
| `HOSTPAT_ASKS_POISSON` | `0.01` | flat history: asked when today's count is this unlikely (0.0001 to 0.2) |
| `HOSTPAT_ASKS_HISTORY_DAYS` | `28` | days the usual is the median of (7 to 31) |
| `HOSTPAT_ASKS_MIN_HISTORY` | `7` | days of history before a pair can be asked about (1 to 28) |
| `HOSTPAT_POLL_PER_VIEWER` | `32` | patterns-page answers kept per person and question (1 to 1000) |
| `HOSTPAT_POLL_TOTAL` | `512` | ...and for all people together (1 to 100000) |
| `HOSTPAT_ASKS_SHOWN` | `10` | asks shown before **Show the other** (1 to 100) |

The data-scale alarms (`HOSTPAT_GUARD_*`) flag a day unlike the usual: abnormal-count addresses over 1% of the
addresses, none on a full day, distinct sets outside 300 to 3,000, under 90% of the hosts with several items in a
pattern of 2 or more, patterns at 2 or more networks outside 15 to 150, or a move of more than half against the recent
median.

## The database pipeline from the platform

Settings → Workers and the Audit portal's Sender check only read the pipeline beside the platform (`../database` or
`../shadowserver`); a Settings → Workers change is a request in `data/pipeline_requests/` that the pipeline applies at
its next run.

| Setting | Default | Meaning |
|---|---|---|
| `PIPELINE_DIR` | empty | the pipeline's folder, when not beside the platform; on another computer leave empty |
| `PLATFORM_DIR` (pipeline `.env`) | empty | the platform's folder; needed when neither `../platform` nor `../threatmap` |
| `SHADOWSERVER_API_URL` | `https://transform.shadowserver.org/api2/` | Shadowserver's report API, used to check an API key before saving; `https://` only, no redirect away from it |

Set in the pipeline's `.env` (or Settings → Workers):

| Setting | Default | Meaning |
|---|---|---|
| `MAIL_AUTH` | `log` | the sender check: `log` records each report e-mail's DKIM result; `enforce` holds back reports that fail until an administrator releases them; `off` |
| `MAIL_AUTH_DOMAIN` | `shadowserver.org` | the expected signer |
| `MAIL_AUTH_DNS_SERVERS` | `1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4` | if this server's resolver does not answer, the DKIM key's TXT record is asked over HTTPS from these in order, certificates checked, only the key's name sent; `none` = off. A missing key is not asked elsewhere |
| `QUARANTINE_KEEP_DAYS` | `10` | days a quarantined e-mail's files are kept (1 to 3650, else 10), then purged: no release is possible after. A confirmed release is never purged first. A shorter value from Settings → Workers needs `./confirm_request.sh <request id>` |
| `QUARANTINE_RECORD_DAYS` | `0` | days its record is kept once the files are gone: `0` for good, or 90 to 3650. A number for `0`, or a smaller one, needs the same |
| `QUARANTINE_MAX_MB` | `20480` | most MB of held e-mails' files; raise it if the bell asks for room |
| `EMAIL_DAYS` | `7` | days back each run looks (Settings → Workers → *Days back per run*). 0 counts as 7, and the log and bell say so (`--days 0` reads today's e-mails only) |
| `REPORT_SUFFIX` | built in | a regular expression for the part after the report name, for other file names; used exactly as written |

What the check quarantines, and when it cannot run:
[SECURITY.md, Report intake](SECURITY.md#service-hardening). **For production use `enforce`** (Block), which holds
back reports that fail the check, or the report API (`REPORT_SOURCE=api`, no e-mail). Start with `log` for
a week; the card ([USER_GUIDE.md](USER_GUIDE.md#workers-the-database-pipeline)) and the bell say when blocking can be
switched on.

**Report file names.** A CSV loads only under a report file name,
`YYYY-MM-DD-<report>[-<number>]-<country>-geo[_asNNNN][_N].csv` (`-asn`, `-netblock` or `-domain` may replace `-geo`;
the extension and the country part in any case). Other names and domain (TLD) reports: **Reports not loaded**
([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)).

## Quarterly report and purge

Nothing to set in `.env`; the timing is fixed so no one can make raw rows go sooner. The quarterly report uses
`EXCLUDE_COLLECTIONS` and finds the pipeline by `PIPELINE_DIR`. The purge's switch (off by default), the confirmation on
the server, timing and a report that is NOT VALID: [OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge).

## Day loads: the pages keep answering

A day loads in the web service's own process (`loader_gate.py`).

| Setting | Default | Meaning |
|---|---|---|
| `LOADER_POOL` | `2` | reports read at once while a day loads (1 to 16) |
| `LOADER_GEO_POOL` | `2` | places looked up at once while a day loads (1 to 16) |
| `LOADER_YIELD_ROWS` | `50` | rows read before a page may answer; `0` = never |
| `LOADER_GATE_WAIT_S` | `30` | seconds a load waits for the one before it, then runs anyway (1 to 100) |
| `LOADER_GC_GEN0`, `LOADER_GC_GEN1`, `LOADER_GC_GEN2` | `50000`, `20`, `100` | Python's memory clean-up thresholds; days in memory are set aside after each load |
| `LOADER_START_S` | `600` | first seconds after a start: clean-up waits while a day loads; days loaded then set the size later clean-up compares against |
| `LG_WARM_QUIET_S` | `12` | after a start, seconds with days unchanged and no day load before first answers are worked out ahead (2 to 120) |
| `LG_WARM_READY_MAX_S` | `300` | longest the first warm-up waits for that quiet (30 to 1800) |
| `LG_WORK_BOUND_S` | `90` | a page that cannot say "being worked out" waits this long, then gets 503 "being worked out" (5 to 110) |

## Executive portal: 7-day baseline

| Setting | Default | Meaning |
|---|---|---|
| `EXEC_BASELINE_WORKERS` | `2` | baselines (the 7 days before) built at once in the background |
| `EXEC_BASELINE_QUEUE` | `20` | baselines waiting; when full the page shows "building" and asks again at its next refresh |
| `SPIKE_RATIO` | `1.5` | the Overview's spike notice (latest report day against the day before, counts from MongoDB): this many times the day before or more, or a drop by the same factor |
| `SPIKE_MIN_EVENTS` | `500` | ...and at least this many records difference |
| `SPIKE_CACHE_SECONDS` | `600` | how long the comparison is kept |

## Audit portal and the audit log

Set these to what your audits and laws require; the defaults suit a yearly IT audit. Control checks give evidence, not
a pass or fail: the conclusion is the auditor's.

| Setting | Default | Meaning |
|---|---|---|
| `SIGNUP_CONFLICT_KEEP_DAYS` | `90` | days what was typed at a sign-up that made no account (full name, e-mail, sign-in name) is kept in `data/signup_conflicts.json`, 7 to 400; also the Sign-up conflicts tab's period (auditor, administrators). Older entries go on every new one, once a day and after each quarterly purge, and those beyond the newest 200 on every new one, counts audit-logged (an entry with no usable time is kept); earlier backups still hold them. Shown in Settings → Configuration, read only |
| `AUDIT_RETENTION_DAYS` | `400` | days archived audit entries (`data/audit_archive/`) and copy seals are kept (below 1 or not a number: 400); each deleted archive's last link is noted, so the integrity check covers the rest |
| `AUDIT_GAP_DAYS` | `30` | days without an entry after a removed archive before the auditor is told |
| `AUDIT_ROTATE_MB` | `5` | size at which `data/audit.log` is archived and a new file started; the chain continues |
| `AUDIT_CHECKPOINT_HOURS` | `24` | hours between signed checkpoints in `data/audit_checkpoints/` (`0` = never; [OPERATIONS.md](OPERATIONS.md#audit-checkpoints)) |
| `AUDIT_CHECKPOINT_COPY_DIR` | empty | a folder on another computer, mounted here, that receives a copy of every checkpoint (never replacing a file) |
| `AUDIT_DORMANT_DAYS` | `45` | LG-02 (NIST AC-2(3)): an active account unused this long is dormant; above 45 (CIS 5.3's figure), 5.3 shows as "related", not backed |
| `AUDIT_MAX_ADMINS` | `3` | LG-03 (NIST AC-6(5)): the administrator limit the check names |
| `AUDIT_PENDING_DAYS` | `7` | LG-04 (NIST AC-2): registrations waiting longer are listed |
| `AUDIT_WORK_HOURS` | `07-19` | working hours in UTC; sign-ins outside them are counted on the dashboard |
| `AUDIT_FAIL_ALERT` | `10` | LG-06 (NIST AC-7): whether this many failed sign-ins from one address in one day was reached |
| `AUDIT_REVIEW_DAYS` | `7` | LG-13 (NIST AU-6): the review interval; above 7 (CIS 8.11's figure), 8.11 shows as "related", not backed |
| `AUDIT_STALL_MINUTES` | `15` | *Suspicious* (Authentication tab): a right password without a recorded finish for this long (11 to 1440) |
| `AUDIT_STALL_REPEAT` | `3` | *look at this first* and bell from this many unfinished sign-ins of one account |
| `AUDIT_STALL_ACCOUNTS` | `3` | the same from this many accounts at one address |
| `AUDIT_TRIED_COUNT` | `10` | wrong or locked tries on one account together, listed as one line |
| `AUDIT_UNKNOWN_COUNT` | `3` | tries together with names that do not exist, listed as one line; raise it if the list is too long |
| `AUDIT_STALL_WINDOW_MIN` | `60` | quiet minutes that separate one group of tries from the next |
| `AUDIT_FAMILIAR_DAYS` | `90` | an address (IPv6: its /64) or browser not in the account's sign-ins of this many days before is new |
| `FINDING_ACT_DAYS` | `30` | days after its devices were last seen that an unacted finding closes ("Time to act expired"; never one approved, with the advisor or awaiting its advisory); `0` = never |
| `FINDING_GRACE_DAYS` | `7` | never closed this way sooner than this many days after opening |
| `DATA_ACCESS_LOG` | `1` | `0` stops logging views of host-level data; downloads are always logged. Off, CIS 3.14 shows as "related", not backed |
| `VIEW_HOSTS_CHECK` | `record` | unusually many different hosts shown to one person within an hour: an audit entry and the administrators' bell; `off` = no count |
| `VIEW_HOSTS_FLOOR`, `VIEW_HOSTS_SHARE` | `33000`, `120` | unusual is more than this many hosts or this share (%; over 100 is more than a whole day's) of the day's, whichever is larger: set both to your size |
| `COPY_SEAL_KEY` | empty | key sealing every copy and download (for Trace a leak); empty: made at first start in `data/copy_seal.key`. Back it up: a lost key's seals cannot be traced |
| `COPY_TEXT_MAX` | `2000000` | most characters one copy may carry; more: download it |
| `COPY_SEAL_CHARS`, `COPY_ITEMS_MAX` | `200000`, `20000` | size limits (characters; lines and addresses) for the detailed fingerprint of one copy; the defaults suit normal use |
| `COPY_PER_DAY`, `COPY_CHARS_PER_DAY` | `2000`, `50000000` | per person per 24 hours: most copies, most characters |
| `SMALL_TRACE_ALERT` | `20` | small Trace a leak searches per person in 24 hours before a bell alert to administrators, again every further this many; at least 2 |

## Advanced

| Setting | Default | Meaning |
|---|---|---|
| `REF_SECRET` | random at each start | secret for masked host references; set a long random value (`openssl rand -hex 32`) to keep them across restarts. Changing it renews every masked label and reference, so older links and downloads stop opening, and drops what LG Activity keeps of linked hosts (without a value it keeps nothing of them); keep the old value, sealed ([Troubleshooting](TROUBLESHOOTING.md#host-labels-changed-after-an-update-or-restart)) |
| `DAY_RELOAD_SECONDS` | `600` | how often a loaded day is checked against MongoDB |
| `DAY_MAX_AGE_SECONDS` | `3600` | a loaded day is read again in full at least this often (a day without events: every minute) |
| `SETTLE_MAX_SECONDS` | `120` | new rows load once counts stop changing (two checks), or at least this often during a pipeline run; only changed reports are re-read |
| `COUNT_EVERY_SECONDS` | `600` | with the pipeline's marks (`lg_load_stamps`), the 15-second check counts a report's rows only when a mark moved, or this often |
| `MGMT_PAST_RECORDS` | `3000000` | past-day records the Executive portal keeps in memory (about 200 to 300 MB per million); older days load when needed |
| `REGISTRY_REFRESH_SECONDS` | `3600` | full re-check of the report list (new reports are found within 15 s anyway) |
| `HEAVY_PER_USER` | `3` | heavy views (statistics, map, analysis, drill-down lists) running per person; more wait; `0` = no limit |
| `HEAVY_PER_MINUTE` | `240` | heavy views per person per minute; more get 429 with Retry-After; `0` = no limit |
| `HEAVY_WAIT_S` | `20` | seconds a heavy view waits for its turn before 429 |
| `ABUSE_PER_SECOND`, `ABUSE_BURST` | in `.env.example` | requests from one address a second, and at once after a pause, signed in or not. More get 429, and the page asks again by itself. The same for everybody. `ABUSE_PER_SECOND=0`: no limit. Many people behind one address: raise both |
| `ABUSE_LOCK`, `ABUSE_LOCK_OVER` | empty; in `.env.example` | the automatic lock for an address that goes on all the same, by [the door](#the-door), each time for longer. Empty: an administrator switches it on in LG Activity → Abuse protection. **To switch it off:** `ABUSE_LOCK=0`, then `deploy/reload.sh`; it stays off when the line goes again |
| `ACTIVITY_BELL` | empty | the administrators' bell tells of each attack story of LG Activity that needs a decision, once, and again only when it got worse or went on after its case was closed. Empty: an administrator switches it on and off in LG Activity; while it is off again, every administrator's bell says since when and by whom. While it is off nobody is told, but the stories are still worked out, once an hour, so that cases and linked hosts are kept. `1` or `0` here wins over that |
| `ANALYST_DAY_KEEP` | `3` | older days kept for analyst codes, each about a day in memory (about 4.3 KB per Sinkhole record, 3.2 KB per services record). Small server (6 GB): `1`; `0` keeps none |
| `ANALYST_DAY_KEEP_S` | `1800` | seconds such a day is kept (30 to 3600) |
| `NAME_LEVELS_DELAY_S` | `120` | seconds after a start before every report is read once (infection, issues, tags, severity only) for the PDFs' References section and the severity map (once per installation); `0` = never |
| `ANALYST_WARM_DELAY_S` | `30` | seconds after a start before open findings' analyst-code device counts are worked out; `0` = never ahead |
| `BEACON_KEEP_MAX` | `200000` | decoded beacon answers (format, operator, version, OS family only) kept in `data/beacon_summaries.json`, about 220 bytes each in memory; past it the longest-unasked go |
| `BEACON_KEEP_DAYS` | `120` | days an unasked beacon answer is kept; at least `1` |
| `SLOW_REQUEST_S` | `2` | requests slower than this (seconds) are listed in Settings → Task monitor |
| `COMBO_HELD_MAX` | `100000` | unrecorded combination codes held so a combination keeps its code; past it the oldest go |
| `COPY_LIMIT_PEOPLE_MAX` | `10000` | people the copy and Trace a leak limits count at once (idle a day, then oldest, go first); set above the accounts that copy or trace in one day; at least `100` |
| `AUDIT_CACHE_ARCHIVES` | `60` | newest archived audit files kept in memory; `0` = none |
| `GEO_CACHE_MAX` | `200000` | places kept in memory and `data/geocache.json`; past it the longest-unused go |
| `FINDING_WATCH_KEEP` | `20000` | findings whose reported days and repeats stay in memory; past it the oldest go |
| `TASK_MONITOR_USERS_MAX` | `5000` | accounts Task monitor counts at once; those idle 15 minutes go anyway |
| `CACHE_TTL_S` | `180` | seconds a few heavy read-only answers are kept; `0` = off; Task monitor's own choice wins |
| `BEACON_DECODE_REQUEST_BUDGET` | `1` | seconds of beacon decoding per page request (0.05 to 5); then "decoding skipped (busy)" |
| `BEACON_DECODE_INDEX_BUDGET` | `30` | seconds of decoding per count of the day's request lines (1 to 300) |
| `LOOKUP_JOBS_PER_USER`, `LOOKUP_JOBS_TOTAL` | `20`, `500` | look-up jobs kept in memory, per person and in all; oldest finished go first |
| `CVE_CACHE_MAX_ENTRIES`, `CVE_CACHE_MAX_BYTES` | `50000`, `200000000` | the CVE cache (`data/cve_cache.json`): records per source, size in bytes; oldest go first |
| `COMMENT_STRIP_CACHE_FILES`, `COMMENT_STRIP_CACHE_MB` | `2000`, `64` | JavaScript and CSS files kept in memory without comments: files, total MB; at least `1` each |
| `QUARTERLY_PDF_MAX_PAGES` | `600` | pages one quarterly PDF may have; a longer report is not made and says so |
| `EXEC_BASELINE_MAX` | `5000` | day summaries the Executive baselines keep (`data/mgmt_baseline.json`; none older than 30 days) |
| `SPIKE_COMPLETE_SHARE` | `0.8` | a day still arriving is not compared for the spike notice below this share of the previous day's reports |
| `HSTS_MAX_AGE` | `31536000` | Strict-Transport-Security seconds on HTTPS answers (`0` = forget); `HSTS_INCLUDE_SUBDOMAINS=1`, `HSTS_PRELOAD=1` only when every name under the domain is on HTTPS for good |
| `BACKUP_PUBLIC_KEY` | `backup_public_key` | the backup public key, age or GnuPG; a relative path is from `.env`'s folder ([OPERATIONS.md](OPERATIONS.md#backups)) |
| `BACKUP_DIR`, `BACKUP_KEEP`, `BACKUP_KEEP_DAYS`, `BACKUP_STALE_HOURS` | `~/backups`, `7`, `14`, `26` | daily backup: folder (full path), archives kept, days kept, hours until the bell warns |
| `BACKUP_MONGO_USER`, `BACKUP_MONGO_PASSWORD` | set by `backup_timer.sh db-account` | its read-only database account |
| `FALLBACK_SCAN` | `0` | `1` loads reports without a `filename` index by `extracted_date`: **every row of the report is read** per day. Leave it off; create the `filename` index ([OPERATIONS.md](OPERATIONS.md)) |
| `LG_PORT` | the port you selected | the service's port (`<your port>` in these guides), from the installer or `deploy/install.sh --port`. The test suite refuses 5000 and 5001 unless the machine is marked as a test system ([OPERATIONS.md](OPERATIONS.md#two-switches-for-the-test-suite)) |
| `LG_CITY_GUARD_MAX` | `2000` | test systems only: most distinct values a city field may hold before `tests/check_field_classes.py` flags it |
| `PORT` | the port you choose | port for `python app.py` (development only) |

**The tuning settings**, changeable on Settings → Configuration: `REPLAY_OFFSET_HOURS`, `REPORT_SETTLE_SECONDS`,
`MAX_EVENTS_PER_POLL`, `DAY_RELOAD_SECONDS`, `DAY_MAX_AGE_SECONDS`, `SETTLE_MAX_SECONDS`, `COUNT_EVERY_SECONDS`,
`REGISTRY_REFRESH_SECONDS`, `BEACON_KEEP_MAX`, `ANALYST_DAY_KEEP`, `ANALYST_DAY_KEEP_S`, `NAME_LEVELS_DELAY_S`,
`ANALYST_WARM_DELAY_S`, `MGMT_PAST_RECORDS`, `EXEC_BASELINE_WORKERS`, `EXEC_BASELINE_QUEUE`, `LOADER_*`, `HEAVY_*`
(at least 1 there; "no limit" only in `.env`), `SLOW_REQUEST_S`, `FINDING_ACT_DAYS`, `FINDING_GRACE_DAYS`,
`SPIKE_RATIO`, `SPIKE_MIN_EVENTS`, `SPIKE_CACHE_SECONDS` and `PIPELINE_STALE_HOURS`. Every other setting is set in
`.env` only.

**Memory.** Up to four days per platform (the day before, the replay day, the next, the target), plus one during a full
reload: roughly 1 GB per million records held, plus the Executive portal's past records.

## Files in `data/`

Private to the service's user, never committed.

- **Accounts:** `users.json`, `roles.json` (scrypt password hashes, authenticator keys, recovery code hashes, roles);
  `sessions.json` (cookie hashes only); `login_counters.json`; `lock_lifts.json`, `first_admin_refused.json` (locks
  lifted from a locked address, tries against the first administrator: for the bell, 7 days); `much_viewed.json` (who was
  shown unusually many hosts, no host: the bell, 7 days); `invites.json` (only each
  sign-up link's SHA-256); `tour_seen.json`; `automation.key` (the local check scripts' key). To replace it, remove the
  file and run `deploy/reload.sh`: the start makes a new one, which the scripts read. After a restore, replace it the
  same way.
- **Known browsers:** `known_browsers.json`, 90 days, in no backup ([Security](SECURITY.md#known-browsers)).
- **Visitors remembered:** `visitor_memory.json` (addresses, 30 days after the last sign; a lock for good until Unlock) and `visitor_locks.txt`, which [the door](#the-door) reads.
- **Tried names:** `tried_names.json`, 30 days, in no backup ([Security](SECURITY.md#tried-names)).
- **Decoy names:** `decoy_names.json` ([Security](SECURITY.md#decoy-names)).
- **Audit:** `audit.log`, `audit.head`, `audit_archive/`; `copy_seals.jsonl` (keyed fingerprints only, kept as long
  as audit archives), `copy_seal.key` (when `COPY_SEAL_KEY` is unset); `trace_watch.json` (times only). With [a second
  computer](OPERATIONS.md#a-second-computer), `data/` is 2700 and the log, its archives and the encrypted backups are readable for the group `lg-evidence`; its settings are in `/etc/looking-glass-evidence/`, not in `.env`.
- **Settings:** `settings.json`, `schedule.json`, `region_matches.json`, `config.json`.
- **Research:** `name_kinds.json`, `name_ratings.json`, `definitions.json`, `notes.json`, `asns.json`,
  `combo_codes.json` (no address), `acodes/` (record IDs behind analyst codes), `findings.json`, `seen_names.json`.
- **Keys of outside sources:** `source_keys.enc`, encrypted with `CONNECTOR_KEY_SECRET`; `source_keys.json`: whose.
- **Caches:** `geocache.json`, `malpedia_cache.json`, `beacon_summaries.json` (the beacon decoder's public answers,
  hashes of request lines only; safe to delete).
- **Connectors:** `connectors.json` (targets, no keys), `connector_keys.enc` (keys encrypted with
  `CONNECTOR_KEY_SECRET`), `connectors_state.json`, `connectors_sent/` (objects sent to OpenCTI, kept to revoke them),
  `connectors_log.jsonl`.
- **Unusual activity:** `unusual/days/` (counts only, no address), `unusual/suggestions.json`, `unusual/decisions.json`.
- **Quarterly:** `quarterly/<YYYYQn>/` (each quarter's PDFs and CSVs, `status.json` VALID or NOT VALID,
  `summary.json` with counts and no address, kept for ever, `purge_permit.json` and `purge_result.json`),
  `quarterly/purge_confirmed.json` (the purge's switch), `quarterly/state.json` (the day the quarterly report was first
  installed; only later quarters are made by themselves).
- **LG Activity:** `activity_cases.json`; `activity_groups.json` (days, numbers and keyed marks of linked hosts, no address; 180 days, in no backup); `activity_reports/` (removed 30 days after the case closes); `outside_settings.json`,
  `outside_sources.json` (answers, 24 hours); `location_data.json` (on or off); `activity_place.json` (where Looking Glass stands on the map, typed by an administrator);
  `activity_bell.json` (which attack stories the bell told of); `activity_switches.json` (the automatic lock and the alerts); `activity_payload.jsonl` (address, page and what
  followed the `?`, only of requests for pages that do not exist from somebody not signed in; parts named like a password, token, key,
  code or session are removed first; 7 days, in no backup; a report keeps its own extract until 30 days after its case is closed). Two optional files of your own: `activity_weights.json`, the points of the abuse score, 0 to 100 under the names in
  `platform/reference/activity_weights.json`; and `GeoLite2-City.mmdb`, MaxMind's file under your own agreement with them:
  LG Activity then takes region and city from it instead of DB-IP's file (`REGION_FILE`); reports never do.
- **Other:** `tls/` (HTTPS certificate and key, `deploy/make_tls_cert.sh`).

Shipped with the code and replaced by updates: `infections.json`, `issues.json`, `service_reports.json` and `port_reports.json`.

### The door

Closes the website (TCP 80 and 443, nothing else) to the visitors on the list of locks. Optional; for a server whose web
address is its own (with Caddy in front, B4a). It changes the server's firewall: a table of its own, no other is touched.
SSH stays as it is. In `platform/`:

```bash
sudo apt install nftables        # if nft is missing
python3 deploy/verify_install.py --fetch      # the files against the signed release; go on only when it finds nothing
sudo install -o root -g root -m 755 deploy/door.py /usr/local/sbin/lg-door
sudo lg-door look                # who would be shut out; changes nothing
sudo lg-door setup               # start; a service with another name: setup NAME
```

- Read what `look` prints before `setup`. An address you know: `sudo lg-door never ADDRESS`, or an exception on LG Activity → Access locks.
- `sudo lg-door state` says how it is; `sudo lg-door off` opens the website to everybody at once; `sudo lg-door remove` takes it away.
- It looks at the list every minute, also after a restart. **Unlock** on LG Activity → Access locks counts from the next look.
- Do not try it from your own address: you would shut yourself out. The way back is **Unlock** from another address, or
  `sudo lg-door never ADDRESS` on the server.
- A scanner of Shadowserver, known by its name, is not shut out.
- It runs as root, so it must not run from `platform/`, where the web service's user can write. After an update that brings a
  newer door (LG Activity says so), run `install` and `setup` again.

### AS numbers only: the address ranges of your networks

With AS numbers and no address ranges in the Constituency, Settings → Constituency (permission `settings`) shows each
AS number's announced ranges (from the signed report feed) and lets you add one it does not announce (at least /8 for
IPv4, /19 for IPv6; confirmed, audit-logged by fingerprint, kept in `data/asn_ranges_added.json`, sent nowhere). They
do not change masking ([SECURITY.md, Numbers in report text](SECURITY.md#numbers-in-report-text)).
