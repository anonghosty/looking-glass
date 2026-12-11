# Configuration

Looking Glass is configured in two places:

- **`.env`** in the platform folder: the database, tokens, security and advanced settings. It is created from
  `.env.example` by `deploy/install.sh`, must stay private (mode 600, never committed) and is read when the service
  starts: run `deploy/reload.sh` after changing it. Every setting of this `.env` takes its value from it however the
  app is started (the service, or `python app.py` for development): no setting is read before `.env` is loaded. If
  `GEO_CACHE_MAX`, `SETTLE_MAX_SECONDS`, `COUNT_EVERY_SECONDS` or `DAY_MAX_AGE_SECONDS` is not a whole number, the
  service log names it and its default is used.
- **The Settings page** (administrators): the country and the constituency. It is stored in `data/settings.json`
  and applies at once, without a restart. `COUNTRY`, `CONSTITUENT_ASNS` and `CONSTITUENT_CIDRS` in `.env` are only
  the starting values until Settings is saved.
- **Settings → Configuration** (administrators): every setting below in plain words, with the value in use, where it
  comes from (`.env`, this page or the default) and its default. The **tuning** settings (replay, loading and
  counting, memory and speed, findings, alerts: marked *page* below) can be changed there within a safe range. They are
  kept in `data/config.json`, take precedence over `.env`, and apply after a restart: **Restart now** on that tab
  (about a minute while the days are loaded again), or `deploy/reload.sh`. Changing them needs a recent sign-in, and
  every change and restart is in the audit log. The **security**, **audit** and **database** settings are shown only,
  with the exact `.env` line to change on the server, so a stolen administrator session cannot weaken them.
  Passwords and tokens are never shown, only whether one is set. To undo a value kept on the page, use **Use the
  default** there, or delete `data/config.json` and restart.
  When the values kept on that page are not in use, the page says so at the top ("Settings kept on this page are NOT
  in use", with the reason) and the administrators' bell has an alert, "Settings kept on Configuration are NOT in
  use". Either applying them failed when the service started (the journal has the error, `Settings → Configuration
  NOT applied at start`), or `data/config.json` cannot be read, or values are kept there but the app was started
  without the service's start file (`gunicorn.conf.py`). Until it is fixed, the service runs on `.env` and the
  defaults. Fix the cause and restart.

The database pipeline has its own `.env` in `../database` ([../../database/README.md](../database/README.md)).

**What a value in `.env` may hold.** No value in either `.env` may contain `${` or a line break, and a password or
key may not contain a single quote (`'`): the platform reads `.env` with python-dotenv, which expands `${` even in
quotes, and the pipeline reads it with its own loader, so the two would see different values. A value with a space,
`#`, `$`, `"` or a backtick is written in single quotes. The guided installer writes every value this way and refuses
the others with the reason. When you edit `.env` by hand, follow the same rules.

## Database

| Setting | Default | Meaning |
|---|---|---|
| `MONGO_HOST`, `MONGO_PORT` | `127.0.0.1`, `27017` | where MongoDB runs: this computer, or an internal server of your network. A public address (or a name that resolves to one) is refused; the platform and the pipeline do not start |
| `MONGO_TLS` | `0` | `1`: TLS to the database. Needed for MongoDB on another server; its certificate and name are always checked |
| `MONGO_TLS_CA_FILE` | empty | the CA certificate (PEM) that signed the database's certificate; empty = the system's trusted CAs |
| `MONGO_TLS_CERT_KEY_FILE` | empty | a client certificate and key (one PEM file), when the database asks for one |
| `MONGO_ALLOW_PLAINTEXT` | `0` | `1`: allow an internal MongoDB on another server without TLS, only on a link you trust. Never allows a public address |
| `MONGO_USER`, `MONGO_PASSWORD` | empty | the account Looking Glass uses. Use the read-only `lookingglass_ro` made by `deploy/create_readonly_db_user.py` |
| `MONGO_AUTH_SOURCE` | `admin` | the database the account is defined in |
| `MONGO_DB` | `shadowserver` | the database the pipeline fills |
| `MONGO_COLLECTIONS` | empty | empty = every compatible report found (recommended); otherwise a comma-separated list |
| `EXCLUDE_COLLECTIONS` | `outdated_dnssec_key` | reports never to use (comma separated) |

New report types that Shadowserver starts sending are picked up by themselves within about 15 seconds.

**MongoDB on another computer.** `MONGO_TLS`, `MONGO_TLS_CA_FILE`, `MONGO_TLS_CERT_KEY_FILE` and
`MONGO_ALLOW_PLAINTEXT` are read from `.env` only: the Configuration page, Settings → Workers and the pipeline's
settings cannot set them. The rules, checked at installation, before every update, on every pipeline run and once a
day:

- The server's certificate must verify against `MONGO_TLS_CA_FILE`, name `MONGO_HOST` in its subjectAltName (an IP
  entry for an address, a DNS entry for a name) and be within its dates. Its key should be RSA 2048 bits or more, EC
  P-256 or stronger (P-384, P-521), Ed25519 or Ed448; RSA under 2048 bits, EC P-192 or P-224, and DSA are weak.
- `MONGO_TLS_CA_FILE` holds one or more PEM certificates and no private key (it is public). If it holds a key anyway,
  Looking Glass warns every day and the services read a copy holding only the certificates, which
  `deploy/service_unit.py install --all` writes as root to `/etc/looking-glass-ca/mongo_ca.pem`. A change to the
  original file is reported but not copied until you run `install --all` again; `uninstall.sh` removes the copy.
- `MONGO_TLS_CERT_KEY_FILE`, only when MongoDB requires client certificates: one PEM file with this computer's client
  certificate and its own private key, without a passphrase, mode 600, owned by the user the service runs as;
  otherwise it is not used.
- `MONGO_ALLOW_PLAINTEXT=1` is recorded in the audit log and warned about in the bell every day.

What stops and what warns, message by message: [TROUBLESHOOTING.md, MongoDB certificate](TROUBLESHOOTING.md#mongodb-certificate).
How to make the certificate: [INSTALLATION.md](INSTALLATION.md#mongodb-on-another-computer-the-certificate).

## The report feed

Once a day, after 06:30 GMT, Looking Glass reads the report feed (the list of Shadowserver report types and what each
report page says) and its signature. The feed is signed; the public key that checks it is in the code
(`platform/report_map.py`), so it changes only with a release.

| Setting | Default | Meaning |
|---|---|---|
| `REPORT_MAP_FEED_URL` | the repository's `feed` branch | where the feed is read from (`report_feed.json`); the signature is read from the same address with `.sig` added. Only `https://` addresses are used. Changing the address never changes which key is trusted |
| `REPORT_MAP_FETCH` | `1` | `0`: no outside access; the copy shipped with the release is used |

Every release ships a copy of the feed (`platform/data/report_feed.json`, its SHA-256 in the code). It is used at
first start and whenever no newer feed can be taken, also without a network. OpenSSH 8.1 or later is needed
(`ssh-keygen` checks the signature); the guided installer checks this. When a feed is refused:
[TROUBLESHOOTING.md, The report feed](TROUBLESHOOTING.md#the-report-feed).

## Map and look-ups

| Setting | Default | Meaning |
|---|---|---|
| `MAPBOX_TOKEN` | empty | public Mapbox token (`pk.…`): map tiles in the browser and place look-ups on the server (each place once, cached in `data/geocache.json`). Restrict it to your site's address in the Mapbox account |
| `MALPEDIA_TOKEN` | empty | optional Malpedia API token: Malpedia then joins the sources behind the **Look up** buttons (the researchers' definitions, MISP Galaxy and MITRE ATT&CK answer without it). Stays on the server; answers are cached for a week |
| `NVD_API_KEY` | empty | optional NIST NVD API key (free, nvd.nist.gov/developers/request-an-api-key). CVE look-ups work without it at 5 per 30 seconds; with it, 50. CISA KEV and EPSS need no key |

## Replay

| Setting | Default | Meaning |
|---|---|---|
| `REPLAY_OFFSET_HOURS` | `24` | how far behind real time the replay runs: 24 = yesterday's events at today's clock time |
| `REPORT_SETTLE_SECONDS` | `600` | once a day's reports start arriving, how long without a new report before that day replays from 00:00 |
| `MAX_EVENTS_PER_POLL` | `400` | most events sent to a browser per poll (extra ones are sampled) |

Shadowserver delivers a day's reports during the next day. Looking Glass waits for them ("Waiting for the reports
of …"), then replays the whole day from 00:00 to 24:00. Details: [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md).

## Country and constituency (also on the Settings page)

| Setting | Default | Meaning |
|---|---|---|
| `COUNTRY` | `GH` | the country your CSIRT covers: ISO 3166-1 two-letter code of any country or territory in the world (`GH`, `KE`, `NG`, `BR`, `DE`, `IN`, `JM`...). Sets the regions map and labels of the services platform; a country without first-level regions in the open map data is drawn as one area |
| `TIMEZONE` | the country's usual zone | the time zone times are also shown in (IANA name, one of the country's own or `UTC`: `Africa/Nairobi`, `Africa/Lagos`, `Africa/Kinshasa` or `Africa/Lubumbashi` for DR Congo, `America/Sao_Paulo`, `Europe/Berlin`...). Display only: days and stored times stay UTC, as Shadowserver's. Settings > Country changes it and takes precedence |
| `OPS_START` | empty (off) | when your team starts work, `HH:MM` on the 24-hour clock in `TIMEZONE` (the installer asks it; Settings > Country > Start of work changes it and takes precedence). Yesterday's report day is ready one hour before, for every role at once (map replay from 00:00, Executive portal, analysts, the researchers' pattern pages), once every report received on each of the 7 days before is in and the pattern pages are built from those reports (a report with fewer records than usual does not hold it). Daylight saving is followed. Empty: each day starts replaying when its reports have arrived and `REPORT_SETTLE_SECONDS` have passed, as before |
| `OPS_MISSING` | `wait` | with `OPS_START`, when yesterday's reports are not complete at the ready time: `wait` keeps the previous day until they are in, at most until the start of work itself, then changes day and says which are still missing; `switch` changes day on time and says which reports are still missing. Both tell the administrators' bell |
| `CONSTITUENT_ASNS` | empty | AS numbers your CSIRT is responsible for, comma separated. Each is stored as the reports write it, without "AS" and without leading zeros ("AS064500" is kept as "64500"), so every spelling matches. Empty = the whole country. Every part of Looking Glass follows the constituency (both platforms, the Executive portal, findings and advisories, combinations, the research pages, every export and the quarterly reports); only the quarterly purge works on the whole database, since it clears old stored rows |
| `CONSTITUENT_CIDRS` | empty | address ranges you are responsible for (for example a government network without its own AS number). On the Settings page these are the address blocks ticked under **Some address blocks** in the network list's Constituent column, plus the **Other address ranges** box; a network chosen as **The whole network** goes in `CONSTITUENT_ASNS`. An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) matches as the IPv4 address it is |
| `SETTINGS_TOKEN` | (removed) | no longer used: it never let a script in without a signed-in session. Settings are changed by an account with the Settings permission; an old line in `.env` does nothing and can be deleted |

## Access and security

| Setting | Default | Meaning |
|---|---|---|
| `ACCESS_MODE` | `local` | who can reach the sign-in page: `local` (this computer), `private` (plus `VIEWER_NETWORKS`), `public` (anyone) |
| `VIEWER_NETWORKS` | empty | addresses and ranges allowed in `private` mode, comma separated (`10.20.0.0/24, 192.168.1.40`). `internal` = every private range (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7): any computer on the internal network, never the internet. `any` or `*` = public. Never `0.0.0.0` (that is one address no computer has: nobody gets in) |
| `ALLOWED_HOSTS` | empty | extra host names people type to reach it (the computer's own names and addresses are always allowed). `*` = any |
| `MFA_REQUIRED` | `1` | authenticator code at every sign-in. `0` only in a closed lab |
| `SIGNIN_CHECK` | (empty) | how sign-in and high-value actions are checked: `passkey` or `code`. Empty: Security → Sign-in check decides (by default `passkey` only for `public` with Caddy in front for a domain). Set here, it wins over the page: `code` and `deploy/reload.sh` is the way back when nobody can register a passkey |
| `REGISTRATION` | `1` | **Create an account** on the sign-in page (accounts wait for an administrator's approval; the administrators are told in the bell). `0` = only people an administrator invites (Admin → Users → Add a person): recommended, and the guided installer's default answer for new installations. An installation that has the setting keeps its value on an update. Open sign-up never tells a visitor that a name or e-mail address is taken: such a sign-up ends like any other, without an account, and the administrators are told in the bell. The first administrator always signs up with the setup code, whatever this says |
| `INVITE_HOURS` | `72` | how long a sign-up link from Add a person works (1 to 720 hours); it works once either way |
| `DELETED_EMAIL_KEEP_MONTHS` | `24` | how many months a deleted account's e-mail address is kept, only as a keyed hash, so a sign-up with it makes no account; expired ones are removed when the account list is written and after each quarterly purge |
| `SESSION_IDLE_MINUTES` | `60` | a normal session ends after this many minutes without use |
| `SESSION_MAX_HOURS` | `12` | and after this many hours in any case. "Stay signed in" sessions last up to 5 days (fixed) |
| `DBSC` | `on` | device-bound sessions: `on` offers them to browsers that support them (Chrome on Windows with a TPM); `off` never does, and sessions already bound become ordinary ones at the next start. Other browsers are not affected either way. A device-bound session is served only with its fresh bound cookie, from the address it was bound at, on every page and API except the two device-binding routes and sign-out |
| `DBSC_REQUIRE_ROLES` | (empty) | roles that may only use a device-bound session, for example `admin`. Empty: none. Those accounts then cannot be used from phones or computers without a TPM |
| `DBSC_BOUND_MINUTES` | `10` | how long the bound cookie of a device-bound session lasts before the browser renews it with its key (5 to 30) |
| `TRUST_PROXY` | `0` | `1` when a reverse proxy on the same computer does HTTPS (Caddy, nginx): the client address and https come from its headers. The proxy must send `X-Forwarded-For`; direct requests without it are refused (except `/healthz`) |
| `ALLOW_INSECURE_REMOTE_LOGIN` | `0` | `1` lets other computers sign in over plain HTTP. Only in a closed lab: passwords cross the network readable |
| `PUBLIC_DEMO` | `0` | `1` masks everything for everyone (public screens): no IP addresses, network names or host names |
| `CSP_REPORT_ONLY` | `0` | diagnostics: `1` makes the browser report, not block, what the Content-Security-Policy forbids |
| `LOGIN_ACCOUNT_FAILS`, `LOGIN_ACCOUNT_LOCK_MIN` | `5`, `15` | wrong tries for one account from one address before it is locked (3 to 20), and for how many minutes (5 to 240) |
| `LOGIN_ADDRESS_FAILS`, `LOGIN_ADDRESS_WINDOW_MIN` | `20`, `60` | failures from one address within the window (minutes, 15 to 1440) before the whole address is locked (10 to 500). Raise it when many people sign in from one public address (an office, a partner behind one gateway) |
| `LOGIN_CODE_FAILS`, `LOGIN_CODE_WINDOW_MIN` | `10`, `60` | wrong authenticator codes for one account, from every address together, within the window (minutes, 15 to 1440) before that account's authenticator step is locked (5 to 50). The password reset page counts its own codes the same way, apart |

The sign-in locks are kept across restarts (`data/login_counters.json`); administrators see and can lift them on
Admin → Locked sign-ins. The bounds keep guessing slow: a value outside them is taken as the nearest bound. Settings → Configuration
shows these with the `.env` line to change.

What each protection does: [../docs/SECURITY.md](SECURITY.md).

## Connectors (OpenCTI and MISP)

Set up on Settings → Connectors; how, step by step: [CONNECTORS.md](CONNECTORS.md).

| Setting | Default | Meaning |
|---|---|---|
| `CONNECTOR_KEY_SECRET` | set by the installer | 64 hex characters: the keys entered on Settings → Connectors are stored encrypted with it (`data/connector_keys.enc`). Without it no key can be stored, and the page says so. Changing it makes the stored keys unreadable: enter them again with **New key** |
| `CONNECTOR_CA_FILE` | empty | your organisation's certificate authority (PEM), for an OpenCTI or MISP whose certificate it signed; empty = the system's trusted authorities. The authority's certificate needs the key usage extension |
| `CONNECTOR_BACKFILL_DAYS` | `30` | how many past report days a target receives when it is turned on (1 to 90) |
| `LG_TARGET_<ID>_KEY` | not set | a target's key kept in `.env` instead of the encrypted store; the exact name is on the target's card. Used in place of the stored key |

## Unusual activity

Counted every hour by its own service (`deploy/unusual_timer.sh install`; the guided installer sets it up).

| Setting | Default | Meaning |
|---|---|---|
| `UNUSUAL_WINDOW_DAYS` | `28` | the report days the normal is worked out from (7 to 90) |
| `UNUSUAL_MIN_DEVICES` | `10` | a thread smaller than this is never suggested |
| `UNUSUAL_RATIO` | `2.0` | how many times its normal a thread must be (before the team's decisions move it) |
| `UNUSUAL_Z` | `4.0` | how far outside its usual day-to-day spread it must be |
| `UNUSUAL_MIN_HISTORY_DAYS` | `7` | a thread with fewer earlier days is not judged yet |
| `UNUSUAL_MIN_LIFT` | `2.0` | two reports together: how many times more often than chance |
| `UNUSUAL_MAX_SECONDS`, `UNUSUAL_MAX_DEVICES` | `1800`, `3000000` | limits for one count; a day cut short is counted again at the next run |

## Organisational patterns

Worked out by `hostpat_worker.py`, every hour by its own timer (once a day at 06:00 UTC before 2026-12-11; `sudo deploy/hostpat_timer.sh install`; by hand: `.venv/bin/python hostpat_worker.py`). Every cut-off is here and
nowhere else.

| Setting | Default | Meaning |
|---|---|---|
| `HOSTPAT_SHARED_HOURS` | `12` | an address with an abnormal issue count is seen in at least this many hours of the day (1 to 24) |
| `HOSTPAT_SHARED_PORT_SHARE` | `0.8` | ...with a different source port on at least this share of its events |
| `HOSTPAT_SHARED_NAMES` | `5` | ...and at least this many infection names (it was 10); the row states the address's services issues and CVEs too |
| `HOSTPAT_POSSIBLE_NAMES` | `3` | hours and ports with this many names up to one under the line above (3 to 4 names by default): "raised issue count" (a label; it stays a host) |
| `HOSTPAT_SHARED_DAYS` | `3` | an address with all three signs on this many of the last 7 days is shared on the others too |
| `HOSTPAT_SIMILAR` | `0.7` | how alike two sets must be to be grouped (the share of items they have in common) |
| `HOSTPAT_FLOOR` | `5` | hosts a network needs in a pattern to be named and to get its own report; researchers see every smaller count as "fewer than 5" |
| `HOSTPAT_QUIET_DAYS` | `7` | a finding not seen for this many days closes |
| `HOSTPAT_KEEP_CLOSED_DAYS` | `31` | a closed finding (it holds the addresses it was made from) is removed this many days after it was last seen; 1 to 31, never longer than the retention purge keeps data (31 days) |
| `HOSTPAT_KEEP_HOSTS_DAYS` | `31` | any finding, open or closed, keeps its host addresses this many days after it was made; then the analyst sees its count and "host list no longer kept" (an abnormal-issue-count or host finding is then known by a keyed hash, `data/hostpat/retention.key`, so the same address seen again continues it); 1 to 31, never longer |
| `HOSTPAT_MAX_SECONDS` | `1800` | one run stops after this long; a day cut short is read again at the next run |
| `HOSTPAT_ASKS_MIN_HOSTS` | `5` | Looking Glass asks: a pair of items needs this many hosts that carry both (2 to 1000) |
| `HOSTPAT_ASKS_FDR` | `0.01` | ...the false-discovery rate of the day's test (Benjamini-Hochberg; 0.0001 to 0.2) |
| `HOSTPAT_ASKS_LIFT` | `5` | ...and at least this many times the hosts chance would give (1 to 1000) |
| `HOSTPAT_ASKS_Z` | `3.5` | an ask: this far above its usual, in robust standard deviations (1.4826 x the median absolute deviation; 1 to 20) |
| `HOSTPAT_ASKS_POISSON` | `0.01` | a flat history (no spread): asked when today's count is this unlikely around its usual (0.0001 to 0.2) |
| `HOSTPAT_ASKS_HISTORY_DAYS` | `28` | the days the usual is the median of (7 to 31) |
| `HOSTPAT_ASKS_MIN_HISTORY` | `7` | days of history before a pair can be asked about (1 to 28) |
| `HOSTPAT_POLL_PER_VIEWER` | `32` | the patterns page's answers kept for its "being worked out" polls, per person and question; the oldest finished one is dropped first and made again when asked (1 to 1000) |
| `HOSTPAT_POLL_TOTAL` | `512` | ...and for all people together (1 to 100000) |
| `HOSTPAT_ASKS_SHOWN` | `10` | asks shown before **Show the other** (1 to 100) |

The data-scale alarms (`HOSTPAT_GUARD_*`) say when a day looks unlike the usual: addresses with an abnormal issue count over 1% of the
addresses, none on a full day, distinct sets outside 300 to 3,000, under 90% of the hosts with several items in a
pattern of 2 or more, patterns at 2 or more networks outside 15 to 150, or a move of more than half against the
median of the last days.

## The database pipeline from the platform

Settings → Workers shows the pipeline's settings and the Audit portal's Sender check reads its results; both find the
pipeline beside the platform (`../database` or `../shadowserver`) and only read it. A change made in Settings → Workers
is a request in the platform's own `data/pipeline_requests/`; the pipeline checks it again and applies it to its own
`.env` at the start of its next run. The pipeline finds the platform beside it (`../platform` or `../threatmap`), or
by `PLATFORM_DIR` in the pipeline's `.env`.

| Setting | Default | Meaning |
|---|---|---|
| `PIPELINE_DIR` | empty | the pipeline's folder, when it is not beside the platform. On another computer: leave empty, its settings stay in its own `.env` |
| `PLATFORM_DIR` (pipeline `.env`) | empty | the platform's folder, for the pipeline. Empty: the platform's folder beside the pipeline (above). Set it when the platform is elsewhere, or to name it explicitly |
| `SHADOWSERVER_API_URL` | `https://transform.shadowserver.org/api2/` | Shadowserver's report API, used to check an API key before it is saved. Must start with `https://`; a redirect away from https is refused |

The pipeline's sender check is set in the pipeline's `.env` (or Settings → Workers): `MAIL_AUTH` = `log` (record each
report e-mail's DKIM result, hold nothing back), `enforce` (hold back reports that do not pass until an administrator
releases them) or `off`; `MAIL_AUTH_DOMAIN` = the expected signer (`shadowserver.org`). With `enforce`, when the
check itself cannot run on a run (its log cannot be opened, for example), no e-mail is read that run, so nothing
unchecked is loaded: the messages stay in the mailbox for the next run, the bell and Settings → Task monitor give the
reason, the report files already on disk are still loaded, and the Shadowserver report API is used for that run when
it is set up.

Whatever `MAIL_AUTH` says (`off` aside), an e-mail that does not pass and is neither validly signed by
`MAIL_AUTH_DOMAIN` nor sent From it (or a subdomain of it) is not a report: unsigned mail and mail with a forged
signature of that domain beside another domain's valid one among it. It is quarantined in the pipeline's
`quarantine/mail_auth/`, no report is taken from it, its links are never fetched, and its attachments are recorded by
name, size and SHA-256 (Audit portal → Sender check). An e-mail sent From `MAIL_AUTH_DOMAIN` whose only valid
signature is another domain's (a gateway signed it again) is not one of these: it is a report that did not pass,
loaded with `log` and held back with `enforce` until an administrator releases it.

| Setting (pipeline `.env`) | Default | Meaning |
|---|---|---|
| `QUARANTINE_KEEP_DAYS` | `10` | days the quarantine keeps a quarantined e-mail's files (1 to 3650; anything else counts as 10). It applies to every quarantined e-mail: mail neither validly signed by `MAIL_AUTH_DOMAIN` nor sent From it, and reports held back by `enforce`. Then the files are purged at the next run and the record of what each e-mail was stays. A held-back report not released by then can no longer be released; the mail server still holds the message. A release confirmed on the server is never purged before the run takes it, even when older than this. Settings → Workers → *Days the quarantine keeps files* (Sender check): a longer time applies at the pipeline's next run; a shorter one deletes files sooner, so it waits for confirmation on the server (`./confirm_request.sh <request id>` on the pipeline's account; the page shows the command). In the pipeline's `.env.example` as `QUARANTINE_KEEP_DAYS=10` |

How far back each run looks is `EMAIL_DAYS` in the pipeline's `.env` (Settings → Workers → *Days back per run*):
**7** days when it is not set. Messages and reports already handled are never loaded twice.

The check looks up the signer's public key in DNS (a TXT record, for example `mail._domainkey.shadowserver.org`). It
asks this server's own resolver first. Some networks drop DNS TXT look-ups (a rule against DNS tunnelling); when the
resolver does not answer, the key is asked over HTTPS (DNS over HTTPS) from `MAIL_AUTH_DNS_SERVERS`: IP addresses, in
order, default `1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4` (Cloudflare and Google), with their certificates checked. Only the
key's name is sent, nothing about the reports. `none` switches the HTTPS look-up off. A key that does not exist is
never asked again elsewhere.

**Recommended for production: `enforce`** (Block), or the report API instead of e-mail. Start with `log` for a week:
**Settings → Workers → Sender check, last 7 days** counts, day by day, the report e-mails that passed and those that did
not, with what each failure usually means. When every e-mail has passed on each of the 7 days (no footer, gateway or
forwarding rule breaks the signatures on the way), the card and the bell say blocking can be switched on, and the card's
button ticks it for you. With `log`, a forged report e-mail would be loaded
and only flagged. `REPORT_SOURCE=api` (Shadowserver's report API) does not use e-mail at all, so the question does not
arise; the e-mail path stays as a fallback.

**Report file names.** The pipeline loads a CSV only when its name is a report file name:
`YYYY-MM-DD-<report>[-<number>]-<country>-geo[_asNNNN][_N].csv`, where the last part may also be `-asn`, `-netblock`
or `-domain` instead of `-geo`. The extension may be written in any case (`.CSV` too), the country part may be in
capitals (`-Kenya-geo`), and a number may follow the AS number (`_as64500_2.csv`); the file is sorted and loaded under
the same name ending in `.csv`. The report name itself is used as it is written, and one that cannot be a report name
is moved to quarantine and counted. When your reports are named differently, set `REPORT_SUFFIX` in the pipeline's
`.env`: a regular expression for the part after the report name, used exactly as you write it (it is not made
case-insensitive for you). A CSV whose name still does not match is not loaded, and every run lists it
([OPERATIONS.md](OPERATIONS.md#the-report-pipelines-runs)). Shadowserver's domain (TLD) reports, whose names hold the
country code followed by `_tld` (for example `YYYY-MM-DD-<report>-<number>-<cc>_tld.csv`), are not loaded yet either:
the pipeline keeps them, Settings → Workers → **Reports not loaded** lists every one, and a later update loads them.

## Quarterly report and purge

Nothing to set in `.env`. The quarterly purge is off until an administrator turns it on in Settings → Quarterly (with
their own password; kept in `data/quarterly/purge_confirmed.json`). The timing is fixed on purpose, so no one (an
administrator, a stolen session, a changed `.env`) can make the raw rows go sooner: once the purge is on, 15 working
days (Monday to Friday) after a quarter ends, it runs on the next working day and deletes the raw report rows older
than 31 days, once a person has also confirmed that quarter on the server (`./confirm_purge.sh <quarter>` in the
database folder, on the pipeline's account). Public holidays are not counted. The quarterly report
uses `EXCLUDE_COLLECTIONS` like the platforms, and finds the pipeline by `PIPELINE_DIR` like Settings → Workers.
How it works and what to do when a report is NOT VALID: [OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge).

## Day loads: the pages keep answering

A day is loaded in the one service process that also answers the pages. These settings keep the pages answering
while it loads (`loader_gate.py`): one heavy load at a time, few threads per load, and a turn for the pages every few
rows. Measured on a test system while three days loaded: the slowest page answer went from 14.6 s to 0.25 s, and the
loads finished sooner.

| Setting | Default | Meaning |
|---|---|---|
| `LOADER_POOL` | `2` | reports read at the same time while a day loads (1 to 16) |
| `LOADER_GEO_POOL` | `2` | places looked up at the same time while a day loads (1 to 16) |
| `LOADER_YIELD_ROWS` | `50` | rows a load reads before it lets a page answer; `0` = never |
| `LOADER_GATE_WAIT_S` | `30` | seconds a load waits for the one before it, then runs anyway (1 to 100), so none waits behind several |
| `LOADER_GC_GEN0`, `LOADER_GC_GEN1`, `LOADER_GC_GEN2` | `50000`, `20`, `100` | Python's memory clean-up thresholds (its own are 700, 10, 10; from Python 3.14 2000, 10, and the third is not used); after each load the days in memory are set aside, so a full clean-up no longer scans them |
| `LOADER_START_S` | `600` | the first seconds after a start: while a day loads Python's clean-up waits (rows a load makes stay), and the days loaded in this time set the size the later clean-up compares against, so a start causes no full clean-up of its own |
| `LG_WARM_QUIET_S` | `12` | after a start: the days in memory unchanged and no day load for this many seconds, and the start-up counts as done (the pages' first answers are then worked out ahead; 2 to 120) |
| `LG_WARM_READY_MAX_S` | `300` | the longest that first warm-up waits for the quiet above (30 to 1800) |
| `LG_WORK_BOUND_S` | `90` | a page that cannot be told "being worked out" waits for its answer at most this many seconds, then gets 503 "being worked out", well inside the web server's 120 s (5 to 110) |

## Executive portal: 7-day baseline

The Executive page compares each figure with the 7 days before; a selection seen for the first time builds that
baseline in the background.

| Setting | Default | Meaning |
|---|---|---|
| `EXEC_BASELINE_WORKERS` | `2` | baselines built at the same time (each reads up to 7 days of data) |
| `EXEC_BASELINE_QUEUE` | `20` | baselines waiting their turn beyond those; when the list is full the page shows "building" and asks again on its next refresh |

The Overview's spike notice compares the latest report day with the day before (counts only, from MongoDB).

| Setting | Default | Meaning |
|---|---|---|
| `SPIKE_RATIO` | `1.5` | a day is a spike at this many times the day before or more (a drop: the day before is this many times the day) |
| `SPIKE_MIN_EVENTS` | `500` | and the difference is at least this many records, so a small report doubling is not a spike |
| `SPIKE_CACHE_SECONDS` | `600` | how long the comparison is kept before it is counted again |

## Audit portal and the audit log

Set these to what your own audits and laws require; the defaults suit a yearly IT audit.

| Setting | Default | Meaning |
|---|---|---|
| `SIGNUP_CONFLICT_KEEP_DAYS` | `90` | how many days what was typed at a sign-up that made no account (full name, e-mail address, sign-in name) is kept in `data/signup_conflicts.json`, 7 to 400; also the period of the Audit portal's Sign-up conflicts tab. The auditor (Audit portal → Sign-up conflicts) and the administrators see it. Older entries are removed on every new one, once a day and after each quarterly purge, and those beyond the newest 200 on every new one, with the counts in the audit log (an entry with no usable time is kept); backups made earlier still hold them until those backups are removed. Shown in Settings → Configuration, read only |
| `AUDIT_RETENTION_DAYS` | `400` | days archived audit entries are kept (compressed, `data/audit_archive/`) before they are deleted. The last link of each deleted archive is noted, so the integrity check still covers what is left |
| `AUDIT_GAP_DAYS` | `30` | a removed archive followed by this many days without any entry is reported for the auditor (an archive removed and its note's dates faked to look old leaves such a jump; real use writes more often) |
| `AUDIT_ROTATE_MB` | `5` | size at which `data/audit.log` is archived and a new file started; the tamper-evident chain goes on across files |
| `AUDIT_CHECKPOINT_HOURS` | `24` | how often a signed checkpoint of the log's head is written to `data/audit_checkpoints/` (`0` = never). See [OPERATIONS.md](OPERATIONS.md#audit-checkpoints) |
| `AUDIT_CHECKPOINT_COPY_DIR` | empty | a folder on another computer, mounted here, that gets a copy of every checkpoint (never replacing a file there). Empty: no copy; fetch `data/audit_checkpoints/` from another computer instead |
| `AUDIT_DORMANT_DAYS` | `45` | control check LG-02 (NIST AC-2(3)): an active account unused this long is listed as dormant. 45 is CIS's figure (safeguard 5.3); above it, 5.3 shows as "related", not backed |
| `AUDIT_MAX_ADMINS` | `3` | control check LG-03 (NIST AC-6(5)): the administrator limit the check names |
| `AUDIT_PENDING_DAYS` | `7` | control check LG-04 (NIST AC-2): registrations waiting longer than this are listed |
| `AUDIT_WORK_HOURS` | `07-19` | working hours in UTC: sign-ins outside them are counted on the dashboard |
| `AUDIT_FAIL_ALERT` | `10` | control check LG-06 (NIST AC-7): the evidence says whether this many failed sign-ins from one address in one day was reached |
| `FINDING_ACT_DAYS` | `30` | days after a finding's devices were last seen before a finding nobody is acting on closes on its own ("Time to act expired"); never one approved, with the advisor or with an advisory not yet sent; `0` never closes one |
| `FINDING_GRACE_DAYS` | `7` | a finding is never closed this way sooner than this many days after it was opened (a review of older records) |
| `DATA_ACCESS_LOG` | `1` | `0` stops logging views of host-level data (one host's activity, host lists, record details, analyses) in the audit log; downloads (host lists, drill-down lists, reports) are always logged. Off, CIS safeguard 3.14 shows as "related", not backed |
| `COPY_SEAL_KEY` | empty | the secret key that seals every copy and download (keyed fingerprints, for Trace a leak). Empty: Looking Glass makes one at the first start in `data/copy_seal.key` (owner-only) and uses it. Keep the key with your backups: seals made with a lost key can no longer be traced. Never shown anywhere |
| `COPY_TEXT_MAX` | `2000000` | the most characters one copy with a copy button may carry; more: download it instead |
| `COPY_SEAL_CHARS`, `COPY_ITEMS_MAX` | `200000`, `20000` | of one copy, this many first characters are fingerprinted line by line and address by address (the rest as one), and at most this many lines and addresses |
| `COPY_PER_DAY`, `COPY_CHARS_PER_DAY` | `2000`, `50000000` | per person and 24 hours: the most copies, and the most characters copied in all |
| `SMALL_TRACE_ALERT` | `20` | Trace a leak searches of at most 3 lines each that one person may run within 24 hours before the administrators get an alert in the bell (and again at every further this many); at least 2. Only the person and the times are kept (`data/trace_watch.json`) |
| `AUDIT_REVIEW_DAYS` | `7` | control check LG-13 (NIST AU-6): the review interval the check names (integrity check or evidence export). 7 is CIS's figure (weekly, safeguard 8.11); above it, 8.11 shows as "related", not backed |

The control checks give evidence, not a pass or fail: the conclusion is the auditor's.

## Advanced

| Setting | Default | Meaning |
|---|---|---|
| `REF_SECRET` | random at each start | secret for the short host references shown instead of addresses when masked. Set a long random value (`openssl rand -hex 32`) to keep references the same across restarts. Changing it renews every masked label, record reference and "Unlisted network" name; links and downloads from before no longer open. Audit entries written before the change keep their old host references and name fingerprints: keep the previous value, sealed, to match them ([Troubleshooting](TROUBLESHOOTING.md#host-labels-changed-after-an-update-or-restart)) |
| `DAY_RELOAD_SECONDS` | `600` | how often a loaded day is checked against MongoDB; it is kept, with every answer worked out from it, while the database holds the same rows |
| `DAY_MAX_AGE_SECONDS` | `3600` | a loaded day is read again in full at least this often, even with the same rows. A day without events (its report not in yet) is checked every minute and loaded as soon as MongoDB holds rows for it; while the counts stay the same it is not loaded again |
| `SETTLE_MAX_SECONDS` | `120` | new rows are loaded once their counts stop changing (two checks in a row), or at least this often while a pipeline run keeps adding them; only the reports that changed are read again |
| `COUNT_EVERY_SECONDS` | `600` | with the pipeline's marks (`lg_load_stamps`), the 15-second check counts every report's rows only when a mark moved, or at least this often |
| `MGMT_PAST_RECORDS` | `3000000` | records of past days the Executive portal keeps in memory for its 7-day baselines (roughly 200 to 300 MB per million); above it, older days are loaded from MongoDB when needed |
| `REGISTRY_REFRESH_SECONDS` | `3600` | how often the list of reports is fully re-checked (new reports are found within 15 s anyway) |
| `HEAVY_PER_USER` | `3` | heavy views (statistics, map, analysis, drill-down lists, regions, reports) one person may have worked on at once; more wait their turn. `0`: no limit |
| `HEAVY_PER_MINUTE` | `240` | heavy views one person may ask for in a minute; more get 429 with Retry-After. `0`: no limit |
| `HEAVY_WAIT_S` | `20` | how long a heavy view waits for its turn before 429 |
| `ANALYST_DAY_KEEP` | `3` | older days (not among the days in memory) kept for analyst codes, so a code's page, its records and its device counts share one load from the database instead of loading the day again each time. Both platforms and every code share these days. Each kept day costs about as much memory as a day in memory: about 4.3 KB per Sinkhole record and 3.2 KB per services record, so about 215 MB for a 50,000-record day and about 650 MB for three. On a small server (6 GB) set `1`; `0` keeps none (every request loads the day again). A kept day is dropped as soon as the constituency or the stored data change, and a code spanning many days is still read one day at a time |
| `ANALYST_DAY_KEEP_S` | `1800` | seconds such a day is kept (30 to 3600). Memory stays bounded by `ANALYST_DAY_KEEP` (the number of days kept), not by this time; a longer time only means a code opened again within half an hour does not load its days again |
| `NAME_LEVELS_DELAY_S` | `120` | seconds after a start before every report's records are read once (only their infection, issues, tags and severity, in batches with pauses) to learn each name's criticality for the PDFs' References section and every name for the severity map; it runs once per installation (`data/name_levels.done` marks it done), the day loads keep it current after that; `0` = never |
| `ANALYST_WARM_DELAY_S` | `30` | seconds after a start before the device counts of every open finding's analyst code are worked out in the background (both viewer levels, kept apart), so the Findings page does not wait for them; `0` = never ahead |
| `BEACON_KEEP_MAX` | `200000` | decoded beacon answers (format, operator, version, OS family only) kept in `data/beacon_summaries.json` so a restart does not decode the day's request lines again; about 220 bytes each in memory. Past it the answers asked for longest ago are let go (decoded again when their request line turns up). Raise it for a country with many check-ins a day |
| `BEACON_KEEP_DAYS` | `120` | days a kept beacon answer stays without being asked for; after that it is let go, in memory and in the file (its request line is in no day the platform still reads). At least `1` |
| `SLOW_REQUEST_S` | `2` | a request taking longer than this many seconds is listed in Settings → Task monitor |
| `COMBO_HELD_MAX` | `100000` | combination codes counted on a page but not recorded, kept in memory so the same combination gets the same code; past it the oldest are let go (given again, a combination gets the same code, as after a restart). A code of its own (two combinations on one code's hash) is kept longest, and let go only when such codes alone pass the cap. A code let go was never recorded, so looking it up says the code is unknown, as before. Recorded codes are not affected |
| `COPY_LIMIT_PEOPLE_MAX` | `10000` | people the copy and Trace a leak limits (copies a minute and a day, traces a minute and a day) keep count of at once; people with no copy or trace in the last day are let go anyway. Past it the people whose last copy or trace is oldest are let go first, so their counts start again. Only signed-in accounts are counted: set it above the number of accounts that copy or trace in one day. At least `100` |
| `AUDIT_CACHE_ARCHIVES` | `60` | archived audit files kept read in memory (the newest ones); an older archive is read from its file again when needed. `0` keeps none |
| `GEO_CACHE_MAX` | `200000` | places (country, region, city) kept in memory and in `data/geocache.json`; past it the places looked up longest ago are let go and looked up again when they turn up |
| `FINDING_WATCH_KEEP` | `20000` | findings whose reported days and repeats are kept worked out in memory; past it the oldest results are let go and worked out again when asked |
| `TASK_MONITOR_USERS_MAX` | `5000` | accounts Settings → Task monitor counts at once; accounts with nothing in the last 15 minutes are let go anyway |
| `CACHE_TTL_S` | `180` | a few heavy read-only answers (Definitions lists, Intel summary and leads, ATT&CK) are kept this many seconds and worked out one at a time; any change starts afresh. `0` = off. Settings → Task monitor keeps its own choice, which wins |
| `BEACON_DECODE_REQUEST_BUDGET` | `1` | seconds of beacon decoding one page request may spend on request lines not decoded before (0.05 to 5). Once spent, the rest wait for a later look, and the page says "decoding skipped (busy)" |
| `BEACON_DECODE_INDEX_BUDGET` | `30` | seconds of decoding one count of the day's request lines may spend (Intel gathered, the beacon labels; 1 to 300) |
| `LOOKUP_JOBS_PER_USER`, `LOOKUP_JOBS_TOTAL` | `20`, `500` | look-up jobs kept in memory, per person and for everyone together; the oldest finished go first |
| `CVE_CACHE_MAX_ENTRIES`, `CVE_CACHE_MAX_BYTES` | `50000`, `200000000` | the CVE cache (`data/cve_cache.json`): the most records per source, and its largest size in bytes; the oldest go first |
| `COMMENT_STRIP_CACHE_FILES`, `COMMENT_STRIP_CACHE_MB` | `2000`, `64` | the JavaScript and CSS files kept in memory without their comments (as they are served): the most files, and their largest size together in MB; the file used longest ago goes first and is stripped again when asked for. At least `1` each |
| `QUARTERLY_PDF_MAX_PAGES` | `600` | the most pages one quarterly PDF may have; a report that would need more is not made and says so |
| `EXEC_BASELINE_MAX` | `5000` | the most day summaries the Executive portal's baselines keep (in `data/mgmt_baseline.json`; the newest kept, none older than 30 days) |
| `SPIKE_COMPLETE_SHARE` | `0.8` | a day still arriving is not compared for the spike notice while it holds fewer than this share of the reports the day before had |
| `HSTS_MAX_AGE` | `31536000` | Strict-Transport-Security on answers over HTTPS, in seconds (`0` tells browsers to forget it); `HSTS_INCLUDE_SUBDOMAINS=1`, `HSTS_PRELOAD=1` only when every name under the domain is on HTTPS for good |
| `BACKUP_PUBLIC_KEY` | `data/backup_public_key` | the public key backups are encrypted to (an age recipient or a GnuPG public key; [OPERATIONS.md](OPERATIONS.md#backups)) |
| `FALLBACK_SCAN` | `0` | `1` loads reports without a `filename` index by `extracted_date`, which has no index: **every row of the report is read** for each day. Leave it off; create the `filename` index instead ([OPERATIONS.md](OPERATIONS.md)) |
| `LG_PORT` | the port you selected | the port the service listens on (`<your port>` in these guides). Set by the installer's **Port** question or `deploy/install.sh --port`; the security self-test reads it. The test suite runs only on a test system and refuses 5000 and 5001 on a machine not marked as one ([OPERATIONS.md, Two switches for the test suite](OPERATIONS.md#two-switches-for-the-test-suite)) |
| `LG_CITY_GUARD_MAX` | `2000` | a test-system setting, read only by `tests/check_field_classes.py`: the most distinct values a city field (`src_city`, `city`, `dst_city`) may hold before the data check flags it as not place-shaped. Raise it for a constituency with very many towns. A serving installation does not read it |
| `PORT` | the port you choose | port for `python app.py` (development only) |

**Which of these Settings → Configuration can change.** The tuning settings: `REPLAY_OFFSET_HOURS`,
`REPORT_SETTLE_SECONDS`, `MAX_EVENTS_PER_POLL`, `DAY_RELOAD_SECONDS`, `DAY_MAX_AGE_SECONDS`, `SETTLE_MAX_SECONDS`,
`COUNT_EVERY_SECONDS`, `REGISTRY_REFRESH_SECONDS`, `BEACON_KEEP_MAX`, `ANALYST_DAY_KEEP`, `ANALYST_DAY_KEEP_S`,
`NAME_LEVELS_DELAY_S`, `ANALYST_WARM_DELAY_S`, `MGMT_PAST_RECORDS`, `EXEC_BASELINE_WORKERS`, `EXEC_BASELINE_QUEUE`,
`LOADER_*`, `HEAVY_*`, `SLOW_REQUEST_S`, `FINDING_ACT_DAYS`, `FINDING_GRACE_DAYS`, `SPIKE_RATIO`, `SPIKE_MIN_EVENTS`,
`SPIKE_CACHE_SECONDS` and `PIPELINE_STALE_HOURS` (the page allows at least 1 for the `HEAVY_*` limits: "no limit" is
set in `.env` only). `HSTS_*`, `FALLBACK_SCAN` and `LG_PORT` are shown there with the `.env` line to change. Every other
setting in this table is set in `.env` only.

**Switches of the checks.** The suite's own switches (for example a folder of its own for a key it makes) are read
only by the checks; a serving installation ignores them, and they are not settings. `LG_STEPUP_TESTS_OFF` is no longer
read at all: an older `.env` line with it does nothing and can be deleted. Every setting that loosens a check is
listed, with what it loosens, who can set it and its guard, in one place: `tests/check_loosening_switches.py`; a new
setting of that kind fails the checks until it is listed there.

**Memory.** Up to four days are held per platform (the day before, the replay day, the next, and the target). A full
reload builds the new copy beside the old one, so memory briefly rises by about one day's size; reloading only the
reports that changed keeps that small. Roughly 1 GB of web-service memory per million records held, plus the Executive
portal's past records above.

## Files in `data/`

Created and kept by the service; private to its user and never committed:

| File | Holds |
|---|---|
| `users.json`, `roles.json` | accounts (scrypt password hashes, authenticator keys, recovery code hashes), roles and permissions |
| `sessions.json`, `automation.key` | signed-in sessions (only hashes of the cookies), the key the local check scripts use |
| `login_counters.json` | failed sign-ins per address and account (the sign-in locks), kept across restarts; only failures within the longest lock window |
| `region_matches.json` | the administrator's region matches (Settings → Country) |
| `backup_public_key` | the public key backups are encrypted to (you put it there; [OPERATIONS.md](OPERATIONS.md#backups)) |
| `audit.log`, `audit.head`, `audit_archive/` | sign-ins, account and settings changes, exports, findings and advisories; each entry chained to the one before by its SHA-256 (tamper evident). Archived at `AUDIT_ROTATE_MB`, kept for `AUDIT_RETENTION_DAYS`; `audit.head` holds the newest link and the number of entries |
| `copy_seals.jsonl`, `copy_seal.key` | the seals of every copy made with a copy button and every file downloaded: who, when, what, and keyed fingerprints (never the text or an address); the key that makes them (when `COPY_SEAL_KEY` is not set). Owner-only; seals older than `AUDIT_RETENTION_DAYS` are removed |
| `name_kinds.json`, `name_ratings.json` | every name the reports carried with its kind, and the researchers' ratings of names no record rates (the severity map; names only) |
| `invites.json` | the open and recent sign-up links (Add a person): role, who made it, when; only each link's SHA-256, never a working link. Owner-only |
| `tour_seen.json` | the guided tour: for each person, which pages' tours were taken or skipped, and *Don't show again*. Nothing else. Owner-only |
| `trace_watch.json` | the times of each person's small Trace a leak searches in the last 24 hours (for the bell's alert); never what was traced. Owner-only |
| `signin_look.json` | no longer used (the sign-in pages show no logo since 2026-11-19); it may be deleted |
| `settings.json`, `schedule.json` | Settings page values, replay schedule |
| `config.json` | the tuning values kept on Settings → Configuration (they take precedence over `.env`; delete it and restart to go back to `.env`) |
| `beacon_summaries.json` | the beacon decoder's public answers kept across restarts (hashes of the request lines, never the lines; safe to delete) |
| `geocache.json`, `malpedia_cache.json` | look-up caches |
| `asns.json` | network names for AS numbers (built by `manage/asn_registry.py`, editable on the Definitions page) |
| `definitions.json` | definitions written on this site (take precedence over the shipped ones) |
| `notes.json` | researchers' notes on names, with author, date and combination codes |
| `combo_codes.json` | what each combination code shown to a researcher stands for (no address; the twenty thousand most recent are kept) |
| `acodes/` | the exact record IDs behind each analyst code (one owner-only file per code) |
| `findings.json` | findings: notes tracked from the first look to the advisory, with their status history |
| `seen_names.json` (+ `.done`) | where and when each name was last seen (30 days) |
| `tls/` | HTTPS certificate and key (`deploy/make_tls_cert.sh`) |
| `quarterly/<YYYYQn>/` | each quarter's reports (two PDFs, five CSVs), `status.json` (VALID or NOT VALID, every accuracy check, the dates), `summary.json` (the counts per network and report the next quarter compares against; no address; kept for ever), `purge_permit.json` (only while a VALID report allows the purge and the purge is turned on) and `purge_result.json` (what the purge deleted); beside them `purge_confirmed.json`, the purge's switch (off until an administrator turns it on in Settings → Quarterly). Owner-only. Back it up with the rest of `data/`: after the purge, these reports are the quarter's record |
| `quarterly/state.json` | the day the quarterly report was first installed (only quarters ending after it are made by themselves) |
| `connectors.json` | the connector targets (no keys) |
| `connector_keys.enc` | the connector keys, encrypted with `CONNECTOR_KEY_SECRET`. Owner-only |
| `connectors_state.json` | what was sent, per target and day |
| `connectors_sent/` | the objects sent to OpenCTI, kept to revoke them later. Owner-only |
| `connectors_log.jsonl` | every send, retry, revocation and failure |
| `unusual/days/` | one summary per report day for unusual activity: counts only, no address |
| `unusual/suggestions.json` | the latest unusual-activity suggestions |
| `unusual/decisions.json` | confirmed, dismissed, and what each report learned. Owner-only |

Shipped with the code (curated reference data, replaced by updates): `infections.json` (what each infection is and
what to do about it, with evidence), `issues.json` (the services issues that are not CVEs) and `service_reports.json`
(plain-language definitions of every Shadowserver report).

### AS numbers only: the address ranges of your networks

When the Constituency lists AS numbers and no address ranges, Settings, Constituency (administrators, the settings
permission) shows, per AS number, the ranges it announces (read only, from the address ranges table carried in the
signed daily report feed), and a field "Add a range we use that isn't announced". A range must be at least /8 (IPv4)
or /19 (IPv6). Adding or removing one is a Settings change: it asks you to confirm who you are again, and it is
written to the audit log with who, when and a short fingerprint of the range (shown next to each added range on the
card, so you can match an audit line to it), not the range itself. The added ranges are kept on the server in
`data/asn_ranges_added.json` and are not sent anywhere.

In this release numbers and status codes in report text (a bare decimal such as 3221225985, a code such as
0xC0000201) are shown as they are in every mode, AS numbers only included, so these ranges do not change what is
masked ([SECURITY.md, Numbers in report text](SECURITY.md#numbers-in-report-text)). Settings no longer shows a note
about them. When the Constituency lists address ranges, those ranges decide what belongs to the constituency, as
before.
