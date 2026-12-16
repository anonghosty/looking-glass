# Configuration

Looking Glass is configured in three places:

- **`.env`** in the platform folder: database, tokens, security and advanced settings. Created from `.env.example` by
  `deploy/install.sh`, private (mode 600, never committed), read at service start: run `deploy/reload.sh` after changing
  it. Every setting takes its value from it however the app is started (the service, or `python app.py`): no setting is read
  before `.env` is loaded. If `GEO_CACHE_MAX`, `SETTLE_MAX_SECONDS`, `COUNT_EVERY_SECONDS` or `DAY_MAX_AGE_SECONDS` is
  not a whole number, the service log names it and its default is used.
- **The Settings page** (administrators): country and constituency, in `data/settings.json`, applied at once.
  `COUNTRY`, `CONSTITUENT_ASNS` and `CONSTITUENT_CIDRS` in `.env` are only starting values until Settings is saved.
- **Settings → Configuration** (administrators): every setting below in plain words, with the value in use, its source
  (`.env`, this page or the default) and its default. The **tuning** settings (marked *page* below) can be changed
  there within a safe range. They are kept in `data/config.json`, win over `.env`, and apply after a restart:
  **Restart now** on that tab (about a minute), or `deploy/reload.sh`. Changing them needs a recent sign-in and is
  audit-logged. The **security**, **audit** and **database** settings are shown only, with the exact `.env` line to
  change on the server. Passwords and tokens are never shown, only whether one is set. To undo a kept value, use **Use
  the default**, or delete `data/config.json` and restart.
  When the values kept on that page are not in use, the page says so at the top ("Settings kept on this page are NOT
  in use", with the reason) and the administrators' bell has an alert, "Settings kept on Configuration are NOT in
  use". Either applying them failed when the service started (the journal has the error, `Settings → Configuration
  NOT applied at start`), or `data/config.json` cannot be read, or values are kept there but the app was started
  without the service's start file (`gunicorn.conf.py`). Until it is fixed, the service runs on `.env` and the
  defaults. Fix the cause and restart.

The database pipeline has its own `.env` in `../database` ([../../database/README.md](../database/README.md)).

**What a value in `.env` may hold.** No value in either `.env` may contain `${` or a line break, and a password or
key may not contain a single quote (`'`). A value with a space, `#`, `$`, `"` or a backtick is written in single
quotes. The guided installer does this and refuses the others; follow the same rules when you edit by hand.

## Database

| Setting | Default | Meaning |
|---|---|---|
| `MONGO_HOST`, `MONGO_PORT` | `127.0.0.1`, `27017` | where MongoDB runs; a public address is refused |
| `MONGO_TLS` | `0` | `1`: TLS to the database, needed on another server; certificate and name always checked |
| `MONGO_TLS_CA_FILE` | empty | CA certificate (PEM) that signed the database's certificate; empty = system CAs |
| `MONGO_TLS_CERT_KEY_FILE` | empty | client certificate and key (one PEM file), if the database asks |
| `MONGO_ALLOW_PLAINTEXT` | `0` | `1`: no TLS to an internal MongoDB on another server, trusted link only; never a public address |
| `MONGO_USER`, `MONGO_PASSWORD` | empty | the account used: read-only `lookingglass_ro` from `deploy/create_readonly_db_user.py` |
| `MONGO_AUTH_SOURCE` | `admin` | database the account is defined in |
| `MONGO_DB` | `shadowserver` | database the pipeline fills |
| `MONGO_COLLECTIONS` | empty | empty = every compatible report (recommended); else a comma-separated list |
| `EXCLUDE_COLLECTIONS` | `outdated_dnssec_key` | reports never used (comma separated) |

New report types are picked up within about 15 seconds.

**MongoDB on another computer.** The four TLS and plaintext settings are read from `.env` only, and checked at
installation, before every update, on every pipeline run and daily:

- The certificate must verify against `MONGO_TLS_CA_FILE`, name `MONGO_HOST` in its subjectAltName (IP entry for an
  address, DNS entry for a name) and be within its dates. Key: RSA 2048 bits or more, EC P-256 or stronger (P-384,
  P-521), Ed25519 or Ed448; RSA under 2048, EC P-192 or P-224, and DSA are weak.
- `MONGO_TLS_CA_FILE` holds certificates and no private key. If it holds one anyway, Looking Glass warns daily and the
  services read a copy with only the certificates, written as root by `deploy/service_unit.py install --all` to
  `/etc/looking-glass-ca/<id>/mongo_ca.pem`, one per installation. After changing the original, run `install --all`
  again; `uninstall.sh` removes this installation's copy.
- `MONGO_TLS_CERT_KEY_FILE`, only when MongoDB requires client certificates: one PEM file, no passphrase, mode 600,
  owned by the service's user.
- `MONGO_ALLOW_PLAINTEXT=1` is audit-logged and warned about in the bell daily.

What stops and what warns: [TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate).
Making the certificate: [INSTALLATION.md](INSTALLATION.md#mongodb-on-another-computer-the-certificate).

## The report feed

Daily after 06:30 GMT, Looking Glass reads the signed report feed and its signature. The public key that checks it is
in the code (`platform/report_map.py`).

| Setting | Default | Meaning |
|---|---|---|
| `REPORT_MAP_FEED_URL` | the repository's `feed` branch | where `report_feed.json` is read; signature = same address plus `.sig`. `https://` only; never changes the trusted key |
| `REPORT_MAP_FETCH` | `1` | `0`: no outside access; the copy shipped with the release is used |

Every release ships a copy (`platform/data/report_feed.json`, SHA-256 in the code), used at first start and when no
newer feed can be taken. OpenSSH 8.1 or later is needed (`ssh-keygen` checks the signature). When a feed is refused:
[TROUBLESHOOTING.md, The report feed](TROUBLESHOOTING.md#the-report-feed).

## Map and look-ups

| Setting | Default | Meaning |
|---|---|---|
| `MAPBOX_TOKEN` | empty | public Mapbox token (`pk.…`) for map tiles and place look-ups (cached in `data/geocache.json`); restrict it to your site's address |
| `MALPEDIA_TOKEN` | empty | optional Malpedia API token for the **Look up** buttons; stays on the server; answers cached a week |
| `NVD_API_KEY` | empty | optional free NIST NVD key (nvd.nist.gov/developers/request-an-api-key): CVE look-ups 50 per 30 s, else 5. CISA KEV and EPSS need none |

## Replay

| Setting | Default | Meaning |
|---|---|---|
| `REPLAY_OFFSET_HOURS` | `24` | how far behind real time the replay runs (24 = yesterday at today's clock time) |
| `REPORT_SETTLE_SECONDS` | `600` | once a day's reports start arriving, wait this long without a new one, then replay from 00:00 |
| `MAX_EVENTS_PER_POLL` | `400` | most events sent to a browser per poll (extra sampled) |

Looking Glass waits for a day's reports ("Waiting for the reports of …"), then replays the day. Details:
[TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md).

## Country and constituency (also on the Settings page)

| Setting | Default | Meaning |
|---|---|---|
| `COUNTRY` | `GH` | your CSIRT's country: ISO 3166-1 two-letter code of any country or territory (`GH`, `KE`, `NG`, `BR`, `DE`, `IN`, `JM`...); no first-level regions: drawn as one area |
| `TIMEZONE` | the country's usual zone | display zone (IANA name, the country's own or `UTC`: `Africa/Nairobi`, `Africa/Lagos`, `Africa/Kinshasa` or `Africa/Lubumbashi` for DR Congo, `America/Sao_Paulo`, `Europe/Berlin`...); stored times stay UTC; Settings > Country wins |
| `OPS_START` | empty (off) | team start of work, `HH:MM` in `TIMEZONE`; Settings > Country > Start of work wins. Yesterday's report day is ready one hour before, for every role, once every report of each of the 7 days before is in and pattern pages are built (a report with fewer records than usual does not hold it); daylight saving followed. Empty: a day replays once its reports arrived and `REPORT_SETTLE_SECONDS` passed |
| `OPS_MISSING` | `wait` | with `OPS_START`, if reports are incomplete at ready time: `wait` keeps the previous day until they are in, at most until start of work; `switch` changes day on time. Both name the missing reports and tell the bell |
| `CONSTITUENT_ASNS` | empty | AS numbers you are responsible for, comma separated, stored without "AS" and leading zeros ("AS064500" becomes "64500"). Empty = whole country. Everything follows the constituency (both platforms, Executive portal, findings, advisories, research pages, exports, quarterly reports); only the quarterly purge works on the whole database |
| `CONSTITUENT_CIDRS` | empty | address ranges you are responsible for. On the Settings page: blocks ticked under **Some address blocks** in the Constituent column plus the **Other address ranges** box; **The whole network** goes in `CONSTITUENT_ASNS`. An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) matches as IPv4 |
| `SETTINGS_TOKEN` | (removed) | no longer used; an old line does nothing and can be deleted |

## Access and security

| Setting | Default | Meaning |
|---|---|---|
| `ACCESS_MODE` | `local` | who reaches the sign-in page: `local` (this computer), `private` (plus `VIEWER_NETWORKS`), `public` (anyone) |
| `VIEWER_NETWORKS` | empty | allowed in `private` mode, comma separated (`10.20.0.0/24, 192.168.1.40`). `internal` = every private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7), any computer on the internal network, never the internet. `any` or `*` = public. Never `0.0.0.0` (nobody gets in) |
| `ALLOWED_HOSTS` | empty | extra host names people type (the computer's own names and addresses always allowed); `*` = any |
| `MFA_REQUIRED` | `1` | authenticator code at every sign-in; `0` only in a closed lab |
| `SIGNIN_CHECK` | (empty) | `passkey` or `code`. Empty: Security → Sign-in check decides (default `passkey` only for `public` with Caddy in front for a domain). Set here, it wins: `code` and `deploy/reload.sh` is the way back when nobody can register a passkey |
| `REGISTRATION` | `1` | **Create an account** on the sign-in page (needs approval; the bell tells administrators). `0` = invited people only (Admin → Users → Add a person): recommended and the installer's default for new installations; an existing value is kept on update. A taken name or e-mail is never revealed: the sign-up ends without an account and the bell tells administrators. The first administrator always signs up with the setup code |
| `INVITE_HOURS` | `72` | how long a sign-up link works (1 to 720 hours); it works once either way |
| `DELETED_EMAIL_KEEP_MONTHS` | `24` | months a deleted account's e-mail is kept, only as a keyed hash (a sign-up with it makes no account); expired ones removed when the account list is written and after each quarterly purge |
| `SESSION_IDLE_MINUTES` | `60` | a normal session ends after this many unused minutes |
| `SESSION_MAX_HOURS` | `12` | and after this many hours in any case; "Stay signed in" lasts up to 5 days (fixed) |
| `DBSC` | `on` | device-bound sessions: `on` offers them to supporting browsers (Chrome on Windows with a TPM); `off` never does and bound sessions become ordinary at the next start. A bound session needs its fresh bound cookie, from the address it was bound at, on every page and API except the two binding routes and sign-out |
| `DBSC_REQUIRE_ROLES` | (empty) | roles that may only use a device-bound session, for example `admin` (then not from phones or computers without a TPM) |
| `DBSC_BOUND_MINUTES` | `10` | how long the bound cookie lasts before the browser renews it (5 to 30) |
| `TRUST_PROXY` | `0` | `1` when a reverse proxy on the same computer does HTTPS (Caddy, nginx); it must send `X-Forwarded-For`, direct requests without it are refused (except `/healthz`) |
| `ALLOW_INSECURE_REMOTE_LOGIN` | `0` | `1` lets other computers sign in over plain HTTP; closed lab only: passwords cross the network readable |
| `PUBLIC_DEMO` | `0` | `1` masks everything for everyone (public screens): no IP addresses, network or host names |
| `CSP_REPORT_ONLY` | `0` | diagnostics: `1` reports, not blocks, what the Content-Security-Policy forbids |
| `LOGIN_ACCOUNT_FAILS`, `LOGIN_ACCOUNT_LOCK_MIN` | `5`, `15` | wrong tries for one account from one address before it locks (3 to 20), and minutes locked (5 to 240) |
| `LOGIN_ADDRESS_FAILS`, `LOGIN_ADDRESS_WINDOW_MIN` | `20`, `60` | failures from one address within the window (15 to 1440 min) before it locks (10 to 500); raise it when many people share one public address |
| `LOGIN_CODE_FAILS`, `LOGIN_CODE_WINDOW_MIN` | `10`, `60` | wrong authenticator codes for one account, all addresses, within the window (15 to 1440 min) before its authenticator step locks (5 to 50); password reset counts its own apart |

Sign-in locks are kept across restarts (`data/login_counters.json`); administrators see and lift them on Admin →
Locked sign-ins. A value outside the bounds is taken as the nearest bound. What each protection does:
[../docs/SECURITY.md](SECURITY.md).

## Connectors (OpenCTI and MISP)

Set up on Settings → Connectors; steps: [CONNECTORS.md](CONNECTORS.md).

| Setting | Default | Meaning |
|---|---|---|
| `CONNECTOR_KEY_SECRET` | set by the installer | 64 hex characters encrypting keys entered on Settings → Connectors (`data/connector_keys.enc`); without it none can be stored. Changing it makes stored keys unreadable: enter them again with **New key** |
| `CONNECTOR_CA_FILE` | empty | your certificate authority (PEM) for an OpenCTI or MISP it signed; empty = system authorities; needs the key usage extension |
| `CONNECTOR_BACKFILL_DAYS` | `30` | past report days a target receives when turned on (1 to 90) |
| `LG_TARGET_<ID>_KEY` | not set | a target's key in `.env` instead of the encrypted store, used in its place; the exact name is on the target's card |

## Unusual activity

Counted hourly by its own service (`deploy/unusual_timer.sh install`; the guided installer sets it up).

| Setting | Default | Meaning |
|---|---|---|
| `UNUSUAL_WINDOW_DAYS` | `28` | report days the normal is worked out from (7 to 90) |
| `UNUSUAL_MIN_DEVICES` | `10` | a smaller thread is never suggested |
| `UNUSUAL_RATIO` | `2.0` | how many times its normal a thread must be |
| `UNUSUAL_Z` | `4.0` | how far outside its usual day-to-day spread |
| `UNUSUAL_MIN_HISTORY_DAYS` | `7` | a thread with fewer earlier days is not judged yet |
| `UNUSUAL_MIN_LIFT` | `2.0` | two reports together: how many times more often than chance |
| `UNUSUAL_MAX_SECONDS`, `UNUSUAL_MAX_DEVICES` | `1800`, `3000000` | limits for one count; a day cut short is counted again next run |

## Organisational patterns

Worked out by `hostpat_worker.py` hourly by its own timer (`sudo deploy/hostpat_timer.sh install`; by hand:
`.venv/bin/python hostpat_worker.py`). Every cut-off is here and nowhere else.

| Setting | Default | Meaning |
|---|---|---|
| `HOSTPAT_SHARED_HOURS` | `12` | an address with an abnormal issue count is seen in at least this many hours of the day (1 to 24) |
| `HOSTPAT_SHARED_PORT_SHARE` | `0.8` | ...with a different source port on at least this share of its events |
| `HOSTPAT_SHARED_NAMES` | `5` | ...and at least this many infection names |
| `HOSTPAT_POSSIBLE_NAMES` | `3` | hours and ports with this many names up to one under the line above: "raised issue count" (a label; stays a host) |
| `HOSTPAT_SHARED_DAYS` | `3` | all three signs on this many of the last 7 days: shared on the others too |
| `HOSTPAT_SIMILAR` | `0.7` | how alike two sets must be to be grouped |
| `HOSTPAT_FLOOR` | `5` | hosts a network needs in a pattern to be named and get its own report; researchers see smaller counts as "fewer than 5" |
| `HOSTPAT_QUIET_DAYS` | `7` | a finding not seen this many days closes |
| `HOSTPAT_KEEP_CLOSED_DAYS` | `31` | a closed finding is removed this many days after last seen; 1 to 31, never longer than the retention purge |
| `HOSTPAT_KEEP_HOSTS_DAYS` | `31` | any finding keeps its host addresses this many days; then the analyst sees its count and "host list no longer kept" (known by a keyed hash, `data/hostpat/retention.key`); 1 to 31 |
| `HOSTPAT_MAX_SECONDS` | `1800` | one run stops after this long; a day cut short is read again next run |
| `HOSTPAT_ASKS_MIN_HOSTS` | `5` | Looking Glass asks: a pair of items needs this many hosts carrying both (2 to 1000) |
| `HOSTPAT_ASKS_FDR` | `0.01` | ...false-discovery rate of the day's test (Benjamini-Hochberg; 0.0001 to 0.2) |
| `HOSTPAT_ASKS_LIFT` | `5` | ...and at least this many times what chance gives (1 to 1000) |
| `HOSTPAT_ASKS_Z` | `3.5` | an ask: this far above usual, in robust standard deviations (1.4826 x median absolute deviation; 1 to 20) |
| `HOSTPAT_ASKS_POISSON` | `0.01` | flat history: asked when today's count is this unlikely (0.0001 to 0.2) |
| `HOSTPAT_ASKS_HISTORY_DAYS` | `28` | days the usual is the median of (7 to 31) |
| `HOSTPAT_ASKS_MIN_HISTORY` | `7` | days of history before a pair can be asked about (1 to 28) |
| `HOSTPAT_POLL_PER_VIEWER` | `32` | patterns-page answers kept per person and question; oldest finished dropped first (1 to 1000) |
| `HOSTPAT_POLL_TOTAL` | `512` | ...and for all people together (1 to 100000) |
| `HOSTPAT_ASKS_SHOWN` | `10` | asks shown before **Show the other** (1 to 100) |

The data-scale alarms (`HOSTPAT_GUARD_*`) say when a day looks unlike the usual: addresses with an abnormal issue
count over 1% of the addresses, none on a full day, distinct sets outside 300 to 3,000, under 90% of the hosts with
several items in a pattern of 2 or more, patterns at 2 or more networks outside 15 to 150, or a move of more than half
against the median of the last days.

## The database pipeline from the platform

Settings → Workers shows the pipeline's settings and the Audit portal's Sender check reads its results; both find the
pipeline beside the platform (`../database` or `../shadowserver`) and only read it. A change in Settings → Workers is a
request in `data/pipeline_requests/`, applied to the pipeline's `.env` at its next run. The pipeline finds the platform
beside it (`../platform` or `../threatmap`), or by `PLATFORM_DIR`.

| Setting | Default | Meaning |
|---|---|---|
| `PIPELINE_DIR` | empty | the pipeline's folder, when not beside the platform; on another computer leave empty |
| `PLATFORM_DIR` (pipeline `.env`) | empty | the platform's folder, for the pipeline; empty = beside it |
| `SHADOWSERVER_API_URL` | `https://transform.shadowserver.org/api2/` | Shadowserver's report API, used to check an API key before saving; `https://` only, no redirect away from it |

The sender check is set in the pipeline's `.env` (or Settings → Workers): `MAIL_AUTH` = `log` (record each report
e-mail's DKIM result, hold nothing back), `enforce` (hold back reports that do not pass until an administrator
releases them) or `off`; `MAIL_AUTH_DOMAIN` = the expected signer (`shadowserver.org`). With `enforce`, if the check
cannot run (its log cannot be opened, say), no e-mail is read that run: messages stay in the mailbox, the bell and
Settings → Task monitor give the reason, files already on disk are loaded, and the report API is used if set up.

Whatever `MAIL_AUTH` says (`off` aside), an e-mail that does not pass and is neither validly signed by
`MAIL_AUTH_DOMAIN` nor sent From it (or a subdomain) is not a report (unsigned mail, or a forged signature of that
domain beside another domain's valid one). It is quarantined in `quarantine/mail_auth/`, no report is taken, links are
never fetched, attachments recorded by name, size and SHA-256 (Audit portal → Sender check). An e-mail sent From
`MAIL_AUTH_DOMAIN` whose only valid signature is another domain's (a gateway re-signed it) is a report that did not
pass: loaded with `log`, held back with `enforce` until released.

| Setting (pipeline `.env`) | Default | Meaning |
|---|---|---|
| `QUARANTINE_KEEP_DAYS` | `10` | days the quarantine keeps a quarantined e-mail's files (1 to 3650; else 10); then files are purged at the next run, the record stays. A held-back report not released by then cannot be released; the mail server still holds it. A release confirmed on the server is never purged before the run takes it, even when older than this. Settings → Workers → *Days the quarantine keeps files*: longer applies next run; shorter waits for server confirmation (`./confirm_request.sh <request id>` on the pipeline's account) |

`EMAIL_DAYS` in the pipeline's `.env` (Settings → Workers → *Days back per run*) sets how far back each run looks: **7**
days when not set. Handled messages and reports are never loaded twice.

The check looks up the signer's public key in DNS (a TXT record, for example `mail._domainkey.shadowserver.org`) via
this server's resolver first. If it does not answer, the key is asked over HTTPS (DNS over HTTPS) from
`MAIL_AUTH_DNS_SERVERS`: IP addresses in order, default `1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4`, certificates checked; only
the key's name is sent. `none` switches it off. A key that does not exist is never asked again elsewhere.

**Recommended for production: `enforce`** (Block), or the report API instead of e-mail. Start with `log` for a week:
**Settings → Workers → Sender check, last 7 days** counts passed and failed report e-mails per day. When every e-mail
has passed on each of the 7 days, the card and bell say blocking can be switched on, and the card's button ticks it.
With `log`, a forged report e-mail would be loaded and only flagged. `REPORT_SOURCE=api` does not use e-mail at all.

**Report file names.** The pipeline loads a CSV only when its name is a report file name:
`YYYY-MM-DD-<report>[-<number>]-<country>-geo[_asNNNN][_N].csv`; `-asn`, `-netblock` or `-domain` may replace `-geo`.
The extension may be in any case (`.CSV`), the country part in capitals (`-Kenya-geo`), and a number may follow the AS
number (`_as64500_2.csv`); it loads under the same name ending `.csv`. A name that cannot be a report name is moved to
quarantine and counted. For other names set `REPORT_SUFFIX` in the pipeline's `.env`: a regular expression for the part
after the report name, used exactly as written. A CSV whose name still does not match is not loaded, and every run lists
it ([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)). Shadowserver's domain (TLD) reports, whose names hold
the country code followed by `_tld` (for example `YYYY-MM-DD-<report>-<number>-<cc>_tld.csv`), are not loaded yet
either: the pipeline keeps them, Settings → Workers → **Reports not loaded** lists every one, and a later update loads
them.

## Quarterly report and purge

Nothing to set in `.env`. The quarterly purge is off until an administrator turns it on in Settings → Quarterly (with
their own password; kept in `data/quarterly/purge_confirmed.json`). The timing is fixed on purpose, so no one can make
the raw rows go sooner: once on, 15 working days (Monday to Friday) after a quarter ends, it runs on the next working
day and deletes raw report rows older than 31 days, once a person has also confirmed that quarter on the server
(`./confirm_purge.sh <quarter>` in the database folder, on the pipeline's account). Public holidays are not counted.
The quarterly report uses `EXCLUDE_COLLECTIONS` like the platforms and finds the pipeline by `PIPELINE_DIR`. Details,
and what to do when a report is NOT VALID: [OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge).

## Day loads: the pages keep answering

A day loads in the one service process that also answers the pages. These settings (`loader_gate.py`) keep it answering:
one heavy load at a time, few threads per load, a turn for the pages every few rows.

| Setting | Default | Meaning |
|---|---|---|
| `LOADER_POOL` | `2` | reports read at once while a day loads (1 to 16) |
| `LOADER_GEO_POOL` | `2` | places looked up at once while a day loads (1 to 16) |
| `LOADER_YIELD_ROWS` | `50` | rows read before a page may answer; `0` = never |
| `LOADER_GATE_WAIT_S` | `30` | seconds a load waits for the one before it, then runs anyway (1 to 100) |
| `LOADER_GC_GEN0`, `LOADER_GC_GEN1`, `LOADER_GC_GEN2` | `50000`, `20`, `100` | Python's memory clean-up thresholds (its own: 700, 10, 10; Python 3.14: 2000, 10, third unused); days in memory are set aside after each load |
| `LOADER_START_S` | `600` | first seconds after a start: clean-up waits while a day loads; days loaded in this time set the size later clean-up compares against |
| `LG_WARM_QUIET_S` | `12` | after a start: days unchanged and no day load for this many seconds, then start-up is done and first answers are worked out ahead (2 to 120) |
| `LG_WARM_READY_MAX_S` | `300` | longest the first warm-up waits for that quiet (30 to 1800) |
| `LG_WORK_BOUND_S` | `90` | a page that cannot say "being worked out" waits this long, then gets 503 "being worked out" (5 to 110) |

## Executive portal: 7-day baseline

The Executive page compares each figure with the 7 days before; a selection seen for the first time builds that
baseline in the background.

| Setting | Default | Meaning |
|---|---|---|
| `EXEC_BASELINE_WORKERS` | `2` | baselines built at once (each reads up to 7 days) |
| `EXEC_BASELINE_QUEUE` | `20` | baselines waiting beyond those; when full the page shows "building" and asks again at its next refresh |

The Overview's spike notice compares the latest report day with the day before (counts only, from MongoDB).

| Setting | Default | Meaning |
|---|---|---|
| `SPIKE_RATIO` | `1.5` | a spike at this many times the day before or more (a drop: the day before is this many times the day) |
| `SPIKE_MIN_EVENTS` | `500` | and the difference is at least this many records |
| `SPIKE_CACHE_SECONDS` | `600` | how long the comparison is kept |

## Audit portal and the audit log

Set these to what your audits and laws require; the defaults suit a yearly IT audit.

| Setting | Default | Meaning |
|---|---|---|
| `SIGNUP_CONFLICT_KEEP_DAYS` | `90` | days what was typed at a sign-up that made no account (full name, e-mail, sign-in name) is kept in `data/signup_conflicts.json`, 7 to 400; also the Sign-up conflicts tab's period (auditor, administrators). Older entries go on every new one, once a day and after each quarterly purge, and those beyond the newest 200 on every new one, counts audit-logged (an entry with no usable time is kept); earlier backups still hold them. Shown in Settings → Configuration, read only |
| `AUDIT_RETENTION_DAYS` | `400` | days archived audit entries (`data/audit_archive/`) and copy seals are kept; below 1 or not a number counts as 400; each deleted archive's last link is noted, so the integrity check covers the rest |
| `AUDIT_GAP_DAYS` | `30` | a removed archive followed by this many days with no entry is reported for the auditor |
| `AUDIT_ROTATE_MB` | `5` | size at which `data/audit.log` is archived and a new file started; the chain continues |
| `AUDIT_CHECKPOINT_HOURS` | `24` | hours between signed checkpoints in `data/audit_checkpoints/` (`0` = never); see [OPERATIONS.md](OPERATIONS.md#audit-checkpoints) |
| `AUDIT_CHECKPOINT_COPY_DIR` | empty | folder on another computer, mounted here, receiving a copy of every checkpoint (never replacing a file); empty = no copy |
| `AUDIT_DORMANT_DAYS` | `45` | control check LG-02 (NIST AC-2(3)): an active account unused this long is dormant. 45 is CIS's figure (5.3); above it, 5.3 shows as "related", not backed |
| `AUDIT_MAX_ADMINS` | `3` | control check LG-03 (NIST AC-6(5)): the administrator limit the check names |
| `AUDIT_PENDING_DAYS` | `7` | control check LG-04 (NIST AC-2): registrations waiting longer are listed |
| `AUDIT_WORK_HOURS` | `07-19` | working hours in UTC: sign-ins outside them are counted on the dashboard |
| `AUDIT_FAIL_ALERT` | `10` | control check LG-06 (NIST AC-7): whether this many failed sign-ins from one address in one day was reached |
| `FINDING_ACT_DAYS` | `30` | days after a finding's devices were last seen before an unacted finding closes ("Time to act expired"); never one approved, with the advisor or with an advisory not yet sent; `0` never closes one |
| `FINDING_GRACE_DAYS` | `7` | a finding is never closed this way sooner than this many days after opening |
| `DATA_ACCESS_LOG` | `1` | `0` stops logging views of host-level data (host activity, host lists, record details, analyses); downloads always logged. Off, CIS 3.14 shows as "related", not backed |
| `COPY_SEAL_KEY` | empty | secret key sealing every copy and download (keyed fingerprints, for Trace a leak). Empty: made at first start in `data/copy_seal.key` (owner-only). Keep it with your backups: seals made with a lost key cannot be traced. Never shown |
| `COPY_TEXT_MAX` | `2000000` | most characters one copy may carry; more: download it |
| `COPY_SEAL_CHARS`, `COPY_ITEMS_MAX` | `200000`, `20000` | of one copy, this many first characters are fingerprinted line by line and address by address (the rest as one), at most this many lines and addresses |
| `COPY_PER_DAY`, `COPY_CHARS_PER_DAY` | `2000`, `50000000` | per person per 24 hours: most copies, and most characters copied |
| `SMALL_TRACE_ALERT` | `20` | Trace a leak searches of at most 3 lines one person may run in 24 hours before a bell alert to administrators (again at every further this many); at least 2. Only person and times kept (`data/trace_watch.json`) |
| `AUDIT_REVIEW_DAYS` | `7` | control check LG-13 (NIST AU-6): the review interval the check names. 7 is CIS's figure (8.11); above it, 8.11 shows as "related", not backed |

The control checks give evidence, not a pass or fail: the conclusion is the auditor's.

## Advanced

| Setting | Default | Meaning |
|---|---|---|
| `REF_SECRET` | random at each start | secret for short host references shown when masked. Set a long random value (`openssl rand -hex 32`) to keep them across restarts. Changing it renews every masked label, record reference and "Unlisted network" name; older links and downloads stop opening, and earlier audit entries keep old references: keep the previous value, sealed ([Troubleshooting](TROUBLESHOOTING.md#host-labels-changed-after-an-update-or-restart)) |
| `DAY_RELOAD_SECONDS` | `600` | how often a loaded day is checked against MongoDB; kept while rows are the same |
| `DAY_MAX_AGE_SECONDS` | `3600` | a loaded day is read again in full at least this often; a day without events is checked every minute and loaded once MongoDB has rows |
| `SETTLE_MAX_SECONDS` | `120` | new rows load once counts stop changing (two checks), or at least this often while a pipeline run adds them; only changed reports are re-read |
| `COUNT_EVERY_SECONDS` | `600` | with the pipeline's marks (`lg_load_stamps`), the 15-second check counts a report's rows only when a mark moved, or this often |
| `MGMT_PAST_RECORDS` | `3000000` | past-day records the Executive portal keeps in memory for baselines (about 200 to 300 MB per million); above it, older days load when needed |
| `REGISTRY_REFRESH_SECONDS` | `3600` | how often the report list is fully re-checked (new reports found within 15 s anyway) |
| `HEAVY_PER_USER` | `3` | heavy views (statistics, map, analysis, drill-down lists, regions, reports) one person may have running; more wait. `0`: no limit |
| `HEAVY_PER_MINUTE` | `240` | heavy views one person may ask for per minute; more get 429 with Retry-After. `0`: no limit |
| `HEAVY_WAIT_S` | `20` | how long a heavy view waits for its turn before 429 |
| `ANALYST_DAY_KEEP` | `3` | older days kept for analyst codes, shared by both platforms and every code. Each costs about a day in memory: about 4.3 KB per Sinkhole record, 3.2 KB per services record (about 215 MB for 50,000 records, 650 MB for three days). Small server (6 GB): `1`; `0` keeps none. Dropped when the constituency or stored data change |
| `ANALYST_DAY_KEEP_S` | `1800` | seconds such a day is kept (30 to 3600); memory is bounded by `ANALYST_DAY_KEEP`, not by this |
| `NAME_LEVELS_DELAY_S` | `120` | seconds after a start before every report's records are read once (infection, issues, tags, severity only) for the PDFs' References section and the severity map; once per installation (`data/name_levels.done`); `0` = never |
| `ANALYST_WARM_DELAY_S` | `30` | seconds after a start before open findings' analyst-code device counts are worked out in the background; `0` = never ahead |
| `BEACON_KEEP_MAX` | `200000` | decoded beacon answers (format, operator, version, OS family only) kept in `data/beacon_summaries.json`, about 220 bytes each in memory; past it the longest-unasked go first. Raise it for many check-ins a day |
| `BEACON_KEEP_DAYS` | `120` | days a kept beacon answer stays unasked before it is let go, in memory and file; at least `1` |
| `SLOW_REQUEST_S` | `2` | a request slower than this many seconds is listed in Settings → Task monitor |
| `COMBO_HELD_MAX` | `100000` | combination codes counted on a page but not recorded, held so a combination keeps its code; past it the oldest go. A code let go was never recorded, so looking it up says the code is unknown. Recorded codes are unaffected |
| `COPY_LIMIT_PEOPLE_MAX` | `10000` | people the copy and Trace a leak limits count at once; people idle a day go anyway, then oldest first (counts restart). Set above the accounts that copy or trace in one day; at least `100` |
| `AUDIT_CACHE_ARCHIVES` | `60` | newest archived audit files kept read in memory; older are read from file when needed; `0` keeps none |
| `GEO_CACHE_MAX` | `200000` | places kept in memory and `data/geocache.json`; past it the longest-unused go and are looked up again |
| `FINDING_WATCH_KEEP` | `20000` | findings whose reported days and repeats stay worked out in memory; past it the oldest go |
| `TASK_MONITOR_USERS_MAX` | `5000` | accounts Settings → Task monitor counts at once; accounts idle 15 minutes go anyway |
| `CACHE_TTL_S` | `180` | seconds a few heavy read-only answers (Definitions lists, Intel summary and leads, ATT&CK) are kept, worked out one at a time; any change starts afresh. `0` = off. Task monitor's own choice wins |
| `BEACON_DECODE_REQUEST_BUDGET` | `1` | seconds of beacon decoding one page request may spend on undecoded request lines (0.05 to 5); then the page says "decoding skipped (busy)" |
| `BEACON_DECODE_INDEX_BUDGET` | `30` | seconds of decoding one count of the day's request lines may spend (Intel gathered, beacon labels; 1 to 300) |
| `LOOKUP_JOBS_PER_USER`, `LOOKUP_JOBS_TOTAL` | `20`, `500` | look-up jobs kept in memory, per person and in all; oldest finished go first |
| `CVE_CACHE_MAX_ENTRIES`, `CVE_CACHE_MAX_BYTES` | `50000`, `200000000` | the CVE cache (`data/cve_cache.json`): most records per source, and largest size in bytes; oldest go first |
| `COMMENT_STRIP_CACHE_FILES`, `COMMENT_STRIP_CACHE_MB` | `2000`, `64` | JavaScript and CSS files kept in memory without comments: most files, and largest total MB; longest-unused goes first; at least `1` each |
| `QUARTERLY_PDF_MAX_PAGES` | `600` | most pages one quarterly PDF may have; a longer report is not made and says so |
| `EXEC_BASELINE_MAX` | `5000` | most day summaries the Executive baselines keep (`data/mgmt_baseline.json`; newest kept, none older than 30 days) |
| `SPIKE_COMPLETE_SHARE` | `0.8` | a day still arriving is not compared for the spike notice while below this share of the previous day's reports |
| `HSTS_MAX_AGE` | `31536000` | Strict-Transport-Security seconds on HTTPS answers (`0` = forget); `HSTS_INCLUDE_SUBDOMAINS=1`, `HSTS_PRELOAD=1` only when every name under the domain is on HTTPS for good |
| `BACKUP_PUBLIC_KEY` | `backup_public_key` | the backup public key, age or GnuPG; a relative path is from `.env`'s folder ([OPERATIONS.md](OPERATIONS.md#backups)) |
| `BACKUP_DIR`, `BACKUP_KEEP`, `BACKUP_KEEP_DAYS`, `BACKUP_STALE_HOURS` | `~/backups`, `7`, `14`, `26` | daily backup: folder (full path), archives kept, days kept, hours until the bell warns |
| `BACKUP_MONGO_USER`, `BACKUP_MONGO_PASSWORD` | set by `backup_timer.sh db-account` | its read-only database account |
| `FALLBACK_SCAN` | `0` | `1` loads reports without a `filename` index by `extracted_date` (no index): **every row of the report is read** per day. Leave it off; create the `filename` index instead ([OPERATIONS.md](OPERATIONS.md)) |
| `LG_PORT` | the port you selected | the service's port (`<your port>` in these guides); set by the installer's **Port** question or `deploy/install.sh --port`; the security self-test reads it. The test suite refuses 5000 and 5001 on a machine not marked as a test system ([OPERATIONS.md, Two switches for the test suite](OPERATIONS.md#two-switches-for-the-test-suite)) |
| `LG_CITY_GUARD_MAX` | `2000` | test-system setting, read only by `tests/check_field_classes.py`: most distinct values a city field (`src_city`, `city`, `dst_city`) may hold before the data check flags it; a serving installation ignores it |
| `PORT` | the port you choose | port for `python app.py` (development only) |

**Which of these Settings → Configuration can change.** The tuning settings: `REPLAY_OFFSET_HOURS`,
`REPORT_SETTLE_SECONDS`, `MAX_EVENTS_PER_POLL`, `DAY_RELOAD_SECONDS`, `DAY_MAX_AGE_SECONDS`, `SETTLE_MAX_SECONDS`,
`COUNT_EVERY_SECONDS`, `REGISTRY_REFRESH_SECONDS`, `BEACON_KEEP_MAX`, `ANALYST_DAY_KEEP`, `ANALYST_DAY_KEEP_S`,
`NAME_LEVELS_DELAY_S`, `ANALYST_WARM_DELAY_S`, `MGMT_PAST_RECORDS`, `EXEC_BASELINE_WORKERS`, `EXEC_BASELINE_QUEUE`,
`LOADER_*`, `HEAVY_*`, `SLOW_REQUEST_S`, `FINDING_ACT_DAYS`, `FINDING_GRACE_DAYS`, `SPIKE_RATIO`, `SPIKE_MIN_EVENTS`,
`SPIKE_CACHE_SECONDS` and `PIPELINE_STALE_HOURS` (the page allows at least 1 for `HEAVY_*`: "no limit" is set in `.env`
only). `HSTS_*`, `FALLBACK_SCAN` and `LG_PORT` are shown there with the `.env` line to change. Every other setting is
set in `.env` only.

**Switches of the checks.** The suite's own switches are read only by the checks; a serving installation ignores them.
`LG_STEPUP_TESTS_OFF` is not read at all. Every setting that loosens a check is listed, with what it loosens, who can
set it and its guard, in `tests/check_loosening_switches.py`; a new one fails the checks until listed there.

**Memory.** Up to four days are held per platform (the day before, the replay day, the next, and the target). A full
reload briefly adds about one day's size. Roughly 1 GB of web-service memory per million records held, plus the
Executive portal's past records above.

## Files in `data/`

Created and kept by the service; private to its user, never committed:

| File | Holds |
|---|---|
| `users.json`, `roles.json` | accounts (scrypt password hashes, authenticator keys, recovery code hashes), roles, permissions |
| `sessions.json`, `automation.key` | signed-in sessions (cookie hashes only), the key the local check scripts use |
| `login_counters.json` | failed sign-ins per address and account (the sign-in locks) |
| `region_matches.json` | the administrator's region matches (Settings → Country) |
| `audit.log`, `audit.head`, `audit_archive/` | sign-ins, account and settings changes, exports, findings, advisories, each chained to the previous by SHA-256. Archived at `AUDIT_ROTATE_MB`, kept `AUDIT_RETENTION_DAYS`; `audit.head` holds the newest link and entry count |
| `copy_seals.jsonl`, `copy_seal.key` | seals of every copy and download: who, when, what, keyed fingerprints (never text or addresses); the key (when `COPY_SEAL_KEY` is unset). Owner-only; kept as long as audit archives |
| `name_kinds.json`, `name_ratings.json` | every name the reports carried with its kind, and researchers' ratings of names no record rates (names only) |
| `invites.json` | open and recent sign-up links (Add a person): role, who made it, when; only each link's SHA-256, never a working link. Owner-only |
| `tour_seen.json` | guided tour: per person, tours taken or skipped, and *Don't show again*. Owner-only |
| `trace_watch.json` | times of each person's small Trace a leak searches in the last 24 hours (for the bell's alert), never what was traced. Owner-only |
| `signin_look.json` | no longer used; may be deleted |
| `settings.json`, `schedule.json` | Settings page values, replay schedule |
| `config.json` | tuning values kept on Settings → Configuration (win over `.env`; delete and restart to go back) |
| `beacon_summaries.json` | the beacon decoder's public answers (hashes of request lines, never the lines; safe to delete) |
| `geocache.json`, `malpedia_cache.json` | look-up caches |
| `asns.json` | network names for AS numbers (`manage/asn_registry.py`, editable on the Definitions page) |
| `definitions.json` | definitions written on this site (win over shipped ones) |
| `notes.json` | researchers' notes on names, with author, date, combination codes |
| `combo_codes.json` | what each combination code shown to a researcher stands for (no address; twenty thousand most recent) |
| `acodes/` | exact record IDs behind each analyst code (one owner-only file per code) |
| `findings.json` | findings, from first look to advisory, with status history |
| `seen_names.json` (+ `.done`) | where and when each name was last seen (30 days) |
| `tls/` | HTTPS certificate and key (`deploy/make_tls_cert.sh`) |
| `quarterly/<YYYYQn>/` | each quarter's reports (two PDFs, five CSVs), `status.json` (VALID or NOT VALID, every accuracy check, dates), `summary.json` (counts per network and report the next quarter compares against; no address; kept for ever), `purge_permit.json` (only while a VALID report allows the purge and it is on), `purge_result.json` (what the purge deleted); beside them `purge_confirmed.json`, the purge's switch. Owner-only. Back up with `data/` |
| `quarterly/state.json` | the day the quarterly report was first installed (only later quarters are made by themselves) |
| `connectors.json` | the connector targets (no keys) |
| `connector_keys.enc` | connector keys, encrypted with `CONNECTOR_KEY_SECRET`. Owner-only |
| `connectors_state.json` | what was sent, per target and day |
| `connectors_sent/` | objects sent to OpenCTI, kept to revoke them later. Owner-only |
| `connectors_log.jsonl` | every send, retry, revocation and failure |
| `unusual/days/` | one summary per report day for unusual activity: counts only, no address |
| `unusual/suggestions.json` | the latest unusual-activity suggestions |
| `unusual/decisions.json` | confirmed, dismissed, and what each report learned. Owner-only |

Shipped with the code (curated reference data, replaced by updates): `infections.json`, `issues.json` (the services
issues that are not CVEs) and `service_reports.json`.

### AS numbers only: the address ranges of your networks

When the Constituency lists AS numbers and no address ranges, Settings, Constituency (administrators, the settings
permission) shows, per AS number, the ranges it announces (read only, from the address ranges table in the signed daily
report feed), and a field "Add a range we use that isn't announced" (at least /8 for IPv4, /19 for IPv6). Adding or
removing one asks you to confirm who you are again and is audit-logged with who, when and a short fingerprint of the
range (shown beside each added range), not the range itself. Added ranges are kept in `data/asn_ranges_added.json` and
sent nowhere.

Numbers and status codes in report text (a bare decimal such as 3221225985, a code such as 0xC0000201) are shown as they
are in every mode, AS numbers only included, so these ranges do not change what is masked
([SECURITY.md, Numbers in report text](SECURITY.md#numbers-in-report-text)). When the Constituency lists address
ranges, those ranges decide what belongs to it.
