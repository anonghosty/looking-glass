# Looking Glass: security

How Looking Glass protects its data, how to run it safely and how to report a vulnerability. Installing:
[INSTALLATION.md](INSTALLATION.md). Parts, trust boundaries and threat model: [Architecture and threat model](ARCHITECTURE.md).

---

## 1. Accounts, sign-in and administration

### First run
- With no administrator, the sign-in page shows only **Let's get started** and asks for a **one-time setup code**
  (`cat data/setup_code`, mode 600, never logged or shown). The first account made with it becomes the **active
  administrator**, and the code is deleted. From another computer this works over HTTPS only; repeated wrong codes block
  the address for a while, all audited (`first_run.py`, `auth.py`).
- Behind a reverse proxy (`TRUST_PROXY=1`), X-Forwarded-* headers are believed only from the proxy on this computer,
  and a request from it without X-Forwarded-For is refused, except `/healthz` (`proxy_guard.py`).
- Too many requests from one address are answered 429 before sign-in or anything else is looked at, for everybody alike
  (`abuse_gate.py`; `ABUSE_*` in [CONFIGURATION.md](CONFIGURATION.md)). An administrator can switch the automatic lock on in
  LG Activity; it is switched off on the server only. While LG Activity's alerts are off after having been on, every
  administrator's bell says since when and by whom; nobody can clear that.

### Creating an account (sign-in page → Create an account)
Details and a password ([Password rules](#password-rules)), an authenticator (the QR code is drawn in the browser) and 8
one-time recovery codes, shown once: store them offline.

- New accounts are **pending**, and answer a sign-in like a wrong password, until an administrator approves them with a
  role. The last administrator is always kept, and no other administrator can remove the
  [first one](#the-first-administrator).
- Sign-ups and their e-mail domain look-ups are limited per address, waiting sign-ups also in all: decide on them
  promptly, or switch registration off and use sign-up links.
- A sign-up here with a taken name or e-mail address (any letter case, deleted accounts' too) goes through the usual
  steps to the usual last page: no account, administrators told (bell, audit log).
- What was typed is cut to a fixed length and kept only in `data/signup_conflicts.json` (owner-only, never in the audit
  log) for `SIGNUP_CONFLICT_KEEP_DAYS` days (default 90, 7 to 400). Only administrators (permission `users`) and the
  auditor (Audit portal → Sign-up conflicts, permission `audit`, checked on the server) see it, never in the auditor's bell. Each view of the
  auditor's tab is audited without values (`DATA_ACCESS_LOG=0` does not turn it off). Older entries are removed on
  every new one, daily and after each quarterly purge, and those beyond the newest 200 on every new one, counts
  audited; earlier backups keep them until those backups are removed.
- A deleted account's e-mail is kept only as an HMAC-SHA256 (`data/person_code.key`) for `DELETED_EMAIL_KEEP_MONTHS`
  months (default 24), matched in constant time; with the key unreadable nothing is kept or matched. Approving an
  account with a disabled or deleted account's address asks first.
- `REGISTRATION=0` switches registration off (accounts then come from sign-up links or `manage/manage_users.py`); the
  guided installer's default.

### Password rules
Enforced on the server for every password and shown live: 12 to 200 characters with upper and lower case, a number and
a symbol; not containing the user name, the person's name, the e-mail name or the organisation; no common words or
patterns (password, admin, qwerty, 123456, the platform's name, also with digits for letters); no character four times
in a row. Optional expiry (Security → Password policy, off by default, administrator's password, audited) has the
password replaced during sign-in, before any session exists; it cannot be reused and other sessions end.

### Signing in
Password, then the app's 6-digit code or a recovery code (each works once; 30 seconds of clock drift either side), then
a new session ID. Wrong names and passwords get the same answer and timing; letter case does not make a new name.
Repeated failures lock the account for that address, then the address itself, for longer each time it happens again
within 30 days, up to 7 days (4 hours for a private address); the bell tells administrators. The server remembers a
locked address for 30 days after its lock; the first failed sign-in after that removes it. Values: [CONFIGURATION.md](CONFIGURATION.md). Where many people share one
address, raise `LOGIN_ADDRESS_FAILS` or lower `LOGIN_ADDRESS_LOCK_MAX_HOURS`, so that one person's mistakes do not hold up the others;
[known browsers](#known-browsers) can still sign in. A locked address gets only a page that says so; people signed in
there work on. The page shows no text from its address but its own notices. Disabled accounts are told so only after the
right password. TOTP is offline and seen by no outside service.

### No sign-in names in the pages
Pages, answers, PDFs and downloads show the full name, else an opaque person code (a keyed hash with the random
`data/person_code.key`, resolved only on the server), never a sign-in name; exceptions: the person's own Account page,
the audit trail, Trace a leak's user column and the Admin users table (`tests/check_no_signin_names.py`). Looking Glass
never changes the key; a new or damaged key is normally in the administrators' bell (a new one audited, a damaged one
never used). Keep it with `data/` only ([OPERATIONS.md](OPERATIONS.md#backups),
[ARCHITECTURE.md](ARCHITECTURE.md#6-what-remains)).

### Settings → Update
The page only writes a request. A helper running as the installation's user (never root), writing only the Looking
Glass folder, installs only a newer release tag signed with the maintainer's key (fingerprint fixed in
`deploy/verify_install.py`), refuses a folder whose shipped files were changed, backs up first and rolls back if the
new release does not answer. It asks for the every-time confirmation; everything is audited.

### Sign-in page name: nothing to recognise before sign-in
No logo, tab icon or product name before sign-in, only the optional **Sign-in page name** (Security page,
`signin_name.py`; permission `settings`, recent sign-in, audited; `<`, `>` and control characters refused).
Nothing under /static/ before sign-in: styles, scripts and globe are in the page, renamed per installation
(`signin_assets.py`); every /static/ file needs a session. JavaScript and CSS are served without comments (`comment_strip.py`).

### Passkeys and the fresh check
- **Passkeys (WebAuthn / FIDO2)** replace the code where the Sign-in check is Passkey (Security → Sign-in check,
  `signin_check.py`; default for a public installation with Caddy for a domain; `SIGNIN_CHECK` in `.env` wins). Each
  person registers two. Only an administrator on the site's host name over HTTPS with their own two can choose Passkey,
  and changing the check asks for confirmation, so a stolen session cannot switch back to codes. Passkeys are bound to
  the real site, so a relaying look-alike fails; only public keys and counters are kept (`data/passkeys.json`); user verification is required.
- **A fresh check before high-value actions** (a passkey where in force, else a code), valid 10 minutes; changes to
  accounts, roles, sign-up links, passwords and their policy, connectors, keys, passkeys, the sign-in check, the pipeline's API
  key, the quarterly purge's switch, tried names and decoy names, updating, and accepting an expired mail certificate ask every time. Checked on the
  server before every request (`stepup.py`), audited; wrong codes count towards the lock. A locked
  address stops it too, except for a signed-in administrator lifting a sign-in lock: that one request only, the
  account's own locks still count, audited, and the administrators' bell rings.
- A `local` or `private` installation seeing sign-ins from public addresses says so in the bell: close it off, or make
  it public with Caddy and Passkey. Passkey changes after the first two show in the owner's bell for 7 days.
- **Do this:** register both passkeys as soon as the account exists, so that they are yours, and prefer a hardware key,
  which keeps its secret to itself. Block browser extensions on computers used for administration, or use a separate
  profile without any. No SMS, no weaker way back, no device-code sign-in; the exact host name and origin are checked.

### Forgot password
- **Use my authenticator:** a code from the app, **one recovery code** and a new password, so a stolen phone alone is
  not enough.
- **Ask an administrator:** the request shows in Admin → Users with its address, location and browser for 7 days;
  after that the person asks again. Once the administrator clicks **Allow password reset**, the user has 24 hours to
  set a new password with the authenticator code alone.
- The answers never reveal whether a name exists. Every reset ends the account's sessions and is audited.

### Roles and permissions
Permissions are fixed; roles are sets of them (Admin → Roles & permissions; roles in use cannot be removed; `admin`
has everything).

| Permission | Allows |
|---|---|
| `view` | both platforms; addresses, network and host names masked unless `unmasked` |
| `unmasked` | real IP addresses, network names and host names |
| `export` | CSV files and complete lists |
| `malpedia` | Malpedia look-ups |
| `settings` | Settings (country, constituency) |
| `users` | accounts, roles and sessions |
| `audit` | the Audit portal and LG Activity, read only |

| Role | Permissions and what it sees |
|---|---|
| **external** | `view`: everything masked, no Demo buttons, export, Malpedia or changes. New accounts start here |
| **analyst** | `view`, `unmasked`, `export`, `malpedia`: all data unmasked, the Demo switch; no Settings or accounts |
| **auditor** | `audit`, fixed: the Audit portal and LG Activity, read only; never the platforms or the data of the reports. LG Activity shows this role visitors' addresses, whoever they belong to, and does not say whether one is a constituent's |
| **admin** | everything |

Permanent roles (`auth.FIXED_ROLES`: management, Researcher/TI, advisor, auditor, external) keep their permissions.
Exclusive permissions (`auth.EXCLUSIVE_PERMS`: *management*, *definitions*, *advisory*, *audit*, *users*, *settings*):
their own role and admin only, on the server.

**Masking**, all on the server: every address becomes an opaque label (`Host 3f9a2c41b07e`, also inside URLs and
banners), an HMAC under `REF_SECRET` (`host_label.py`), not reversible without the secret. Network names become
aliases (Telco 1...), host names are removed, an unlisted network gets a keyed hash of its AS number. `demo=0` does not
unmask an external account; APIs answer 403 without the permission. Report fields follow their
[class](#report-fields-three-classes).

**Researchers** never get a constituent's IP address (masked everywhere, also inside values, by `ip_find.py`). They see
network names, AS numbers, banners and product, vendor and version (a host's own name, address or e-mail inside
masked), bot URLs, user agents, DNS look-ups, SNI values and the C2 domain. A Spam URL link host in the constituency is
masked. **Management**'s Executive portal names each C2 / sinkhole domain, one that spells an IP address as "IP address
1, 2…". A pattern under 5 hosts has no lasting code for external viewers and demo mode (`small_codes.py`). Notes and
free text mask host names, e-mail addresses, dates and long IDs (`hostmask.py`).

### Report fields: three classes

Every report field has a class (`field_classes.py`) deciding what masked viewers (researchers, advisors, management,
external accounts, demo mode) see; a new field stays hidden until listed.
- **NEVER-MASK, shown as reported:** closed vocabularies, geolocation and routing (places, sectors, NAICS, threat names
  and tags, protocol and certificate flags, ports, AS numbers, CVE and ATT&CK ids). Hidden only if the value is an
  address in any spelling the masker knows, a hardware address or an e-mail address, or breaks its shape.
- **HOST-IDENTITY, masked whole:** host names, URLs, certificate subjects, hardware addresses, banners, accounts.
- **FREE-TEXT, masked by the rules** for researchers (addresses, host names, e-mail addresses, IDs; plain machine names
  such as FINANCE-WS shown by design); hidden for advisors, management, external accounts and demo mode.

**The C2 domain** (`http_host` in `event4_sinkhole_http`, `event4_sinkhole_http_referer`,
`event4_microsoft_sinkhole_http`, `event6_sinkhole_http`, `event6_sinkhole_http_referer`) is shown to researchers and
management unless it is or holds an address; masked in demo mode; HOST-IDENTITY in every other type, new ones too.

**Staff text** (notes, notifications, finding titles and replies, advisories): as typed for roles that see hosts and
advisors, masked by the rules for researchers and management, hidden for external accounts and demo mode.

**Masking goes by field and by form** ([Numbers in report text](#numbers-in-report-text)). Before giving someone masked
access, look at your own reports through such an account and report any value that should be hidden.

**The data guard** (`tests/check_field_classes.py`, `tests/check_never_mask.py`) fails when a never-mask field holds
an address, an e-mail address, a dotted name, or twelve or 32 hex digits, or a city field holds a host name, a digit or
more distinct values than `LG_CITY_GUARD_MAX` (default 2,000, [CONFIGURATION.md](CONFIGURATION.md#advanced)): hard on
the demo data, report-only elsewhere, `LG_DATA_GUARD_REQUIRE=hard` in release runs, counts only, in
`LG_DATA_GUARD_OUT` (never `data/`). At go-live a hit gives administrators one HIGH bell item per field, never a value; dismissing it is per account.

### Numbers in report text

A decimal or 32-bit hex number in report text (an uptime, 0xC0000201) is not read as an address and is shown in every
mode, unless it stands in a host's place (after `://`, `@`, `host=`) or in a one-host field. Dotted IPv4, IPv6,
IPv4-mapped, MAC and e-mail addresses stay masked. `tests/check_bare_numbers.py` fails if such a number matches an
address in the same reports.

### AS-number-only mode: the address ranges

In AS-number-only mode, numbers and status codes are masked only where they are in every mode
([Numbers in report text](#numbers-in-report-text)). The ranges table comes only from the signed report feed or the
release's copy (pinned by SHA-256), is shape-checked (prefixes no shorter than /8 or /19; at most 32,768 per AS number,
170,000 and 3,000,000 bytes in all) and expires after 14 days. Only your own AS numbers' entries are used; never shown
to masked viewers, logged or exported. No outside contact.

### Organisational patterns: what a researcher sees, and known limits

Researchers see counts only, never an address, host field or one-address label. Every count is 5 or more or reads
"fewer than 5", also after ticking; a network is named only with 5 or more hosts; 1 to 4 hosts outside named networks make the total "N or more"; only issues 5 or more hosts carry can
be listed or ticked. Give the researcher role only to people you trust with detail close to a host.

### Admin page (Admin button in the top bar)
- **Users:** details, status, role, MFA, last sign-in, open sessions; approve, change role, revoke, restore, allow
  password reset, reset authenticator or passkeys, end sessions, delete. Nobody can revoke, delete or reset their own
  account; the last administrator cannot be removed or demoted, nor the [first one](#the-first-administrator) by anyone
  here. A sign-up link is shown once and can be revoked.
- **Audit log** (`data/audit.log`, mode 600): sign-ins, failed or refused, account, role and permission changes,
  session misuse, password resets, recovery-code use, Settings changes, each with time, account, address, location and
  browser.
  - **Tamper evident:** each entry carries the SHA-256 of the one before (`audit_chain.py`); `data/audit.head` catches
    entries cut from the end; pre-chain entries are sealed once (`data/audit.seal`). Archived at `AUDIT_ROTATE_MB`,
    kept `AUDIT_RETENTION_DAYS` (default 400). Against a full rewrite: the auditor's proof package and an earlier head
    kept off the server ([How the audit log proves itself](AUDIT_LOG_PROOF.md)).
  - **Audit portal** (`audit_portal.py`): tabs per event kind, dashboard, 15 control checks (evidence, no pass or fail),
    access review, Verify, evidence exports, each audited. Self-test entries stay in the chain.
  - **LG Activity** shows Caddy's own log and the audit log's sign-ins: strangers' text, as plain text only, read from plain
    files and never through a link. Of how a request came the log keeps one word (`led` or `alone`), never from where. Of linked hosts it keeps days, numbers and marks keyed with `REF_SECRET`, without an address, for 180 days. Addresses that behaved like a scanner are remembered for 30 days, one locked for good until
    Unlock (personal data in many countries); before one is put on the list of locks, the name service is asked for its name.
    Otherwise an outside service learns a visitor's address only from a source an administrator enabled
    ([External sources](USER_GUIDE.md#lg-activity)).
  - **Control checks LG-01…LG-15** map to NIST SP 800-53 Rev. 5 (Release 5.2.0): IA-2(1), IA-2(2), AC-2, AC-2(3),
    AC-2(7), AC-5, AC-6(5), AC-6(9), AC-7, AC-12, SC-23, SC-8, SC-8(1), AU-2, AU-3, AU-6, AU-8, AU-9, AU-9(3), AU-9(4),
    AU-11, AU-12, each with the related CIS Controls v8.1 safeguards (CIS's official mapping) and our reading: backed,
    related or not backed (`control_map.py`). CIS Controls are voluntary best practice; CIS issues no certificate.
- **Data access logging:** every export and every view of host-level data, with who, when, where and every filter
  (`data_access.py`; `DATA_ACCESS_LOG=0` turns view logging off). Downloads are sealed. Unusually many different hosts
  shown to one person within an hour: an audit entry and the administrators' bell (`much_viewed.py`; set its numbers to
  [your size](CONFIGURATION.md)).

**Location** is "This computer", "Local network" or "Internet"; addresses go to no online service.

### The first administrator
The account made with the setup code is marked in `data/users.json` (`first_admin`). The server refuses every other
administrator, and the automation key, that tries to delete, disable, demote or sign out this account, reset its
authenticator or passkeys, or allow it a password reset (`first_administrator.py`); each try is audited
(`first_admin_refused`) and rings the bell. Their own password, passkeys and sessions work as for anyone. The mark is
never worked out: an installation without one is told to choose on the server
([OPERATIONS.md](OPERATIONS.md#the-first-administrator)). Give the admin role to few people, and protect the server's
own accounts too: this protection covers neither. If the sign-in check was changed and you are locked out:
`SIGNIN_CHECK=code` in `.env` ([TROUBLESHOOTING.md](TROUBLESHOOTING.md)).

### Known browsers
A sign-in completed with the second step gives the browser a random mark (cookie `lg_known`, on HTTPS `__Host-lg_known`, 90 days, new at every sign-in);
the server keeps its SHA-256, the account and the last use (`data/known_browsers.json`, in no backup). It only lets
that account's sign-in go on where the address is locked: password and code are asked as always, and tries are limited
there too. A wrong, ended or foreign mark gets the locked page, like none. It ends with a new password, role or
authenticator, a removed passkey, a disabled account, *End sessions*, or **Your account → Known browsers → Forget them
all**. Making, use and forgetting are audited. Use HTTPS, and on a shared computer choose **Forget them all** before you
leave: a normal sign-out keeps the mark.

### Tried names
The audit log never holds a name that is no account: it may be a password typed into the wrong box. *Suspicious* lists such
names from a file of its own (`tried_names.py`) when the tries from an address look like guessing. Only what has the shape
of a name and breaks the password rules is listed: a password that meets them never is. Treat a list as confidential and
remove it (LG Activity → Access locks) when you have dealt with it, as people sometimes type a password there; otherwise it
goes after 30 days. Of a typed password nothing is kept but whether it met the rules, as a count per address.
A list also says how many **shapes** the requests had (how many kinds of browser or tool they look like), and a finding
names a tool that **calls itself** one (curl, Python). Read both as hints: they never raise a finding's level and lock
nobody. Kept are two counts, no header and no browser name.

### Decoy names
An administrator can keep sign-in names that belong to nobody (LG Activity → Access locks; none to begin with). A try
at one stands under *Signs of an attack* and is told in the administrators' bell, which does not repeat itself for every
try: look at the list too. Whoever tries gets the answer of any unknown name, and the locks count it as one. The names are
in `data/decoy_names.json` (in the backup) and on that page only: the audit log and the auditor see that a decoy was
tried, never which. A sign-up with one ends on the usual page, makes no account and counts as a try; administrators see
who it said it was under *Sign-up conflicts*. Choose names no scanner tries, so that a try means something.

### Command line (server)
`manage/manage_users.py` (for example if every administrator is locked out): `add NAME [--admin]`, `passwd`, `mfa`,
`passkeys`, `first`, `role`, `remove`, `list`. Accounts it creates are active at once. `manage/unlock_signin.py` lifts a
sign-in lock: for administrators only (password and code), only while the service is stopped, audited with who and which lock.

### Pipeline settings from the web app (Settings → Workers)
The web app never writes the pipeline's files: a change is a request in `data/pipeline_requests/`, re-checked by the
pipeline at its next run. Only **stricter** changes apply on their own. A weakening one (sender check lowered or its signer changed,
API given up for the mailbox, an unzip limit loosened, a shorter quarantine, a new API key, a
held-back report released) waits for `./confirm_request.sh <id>` on the pipeline's account, in a folder the web service cannot write, bound to
the request's SHA-256, and is refused after 7 days. One exception: accepting the mail server's expired certificate for now
asks for a fresh sign-in check, not for the server: only the certificate the request names, when the mail server itself
shows it, for a short time ([MAIL_SETUP.md](MAIL_SETUP.md), D). The request folder is untrusted:
plain files, no symlinks, one-line values, control characters removed; a malformed request cannot be confirmed, and what is
shown is exactly what is hashed.

### Connectors (Settings → Connectors)
Outbound only, to your own OpenCTI or MISP: administrators only, a fresh check for every change, HTTPS with the
certificate checked; keys encrypted (AES-GCM, `CONNECTOR_KEY_SECRET`), never sent back. Only Looking Glass's own analysis goes, never raw rows, findings or notes;
every send is audited. [Connecting OpenCTI and MISP](CONNECTORS.md).

### Keys of outside sources (Settings → Keys)
As above; a key goes only to its own source, and no page, log or audit entry shows it. Mapbox's public token goes to the
browsers of the map pages.

## 2. Session hijacking defences

- **Server-side sessions:** the browser holds a random 256-bit ID, `data/sessions.json` only its SHA-256; a new ID at
  every login. Cookies: `HttpOnly`, `SameSite=Strict`; over HTTPS `Secure` and `__Host-`.
- **Bound to the address and browser** it was made on; any other use ends it, logged. A phone or tablet switched to "Desktop
  site" stays signed in where its browser's maker publishes the exact name it then sends; the first switch each way is logged.
  A browser that updates itself during a session sends a new name: the session ends, logged as used from another browser.
- **Device-bound sessions (DBSC):** where supported (Chrome on Windows with a TPM), every page and API (but the two
  binding routes and sign-out) also needs a bound cookie (`DBSC_BOUND_MINUTES`, 10 by default) renewable only by the key in that chip, so a stolen cookie is refused
  even from the same address; a move to another address is carried by the key's signature, else refused. Where every
  administrator has a supported computer, set `DBSC_REQUIRE_ROLES=admin` ([Configuration](CONFIGURATION.md)).
- **Timeouts:** `SESSION_IDLE_MINUTES` (default 60), `SESSION_MAX_HOURS` (default 12). **Stay signed in**: at most 5
  days, the ID replaced every 12 hours, changes need a fresh sign-in after 12 hours.
- **Every POST, PUT, PATCH and DELETE** needs the session's CSRF token (the seven exceptions, each with its reason:
  `tests/check_csrf_routes.py`), **Logout** too; password changes and removed accounts end sessions at once.
- **No plain-HTTP logins from other computers**, unless `ALLOW_INSECURE_REMOTE_LOGIN=1`.
- **CSP:** nonce, no eval, inline handlers or styles, report data inserted as text, no `wasm-unsafe-eval` (the map's
  "WebAssembly compilation ... blocked" console entries are expected). **`Cache-Control: no-store`** on the API, the
  login page and Settings.

### Service hardening
- **systemd sandbox, web service:** `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` (in the home folders
  only its folder, the pipeline's `shared/` and files named in the unit, read-only), writable only `data/`, `PrivateTmp`,
  `UMask=0077` (check: `systemd-analyze security looking-glass`). At every start it checks that the sandbox refuses
  `~/.ssh`, a home file, the pipeline's `.env`, `env_backups/` and `secrets/`, and writing the code folder
  (The sandbox self-check, `data/sandbox_selfcheck.json`; the daily backup reads the first and third, never writes them); a failure shows in the bell.
- **Limits:** request line, headers (gunicorn) and body. Caddy in front on `private` and `public`, with time and
  connection limits; Looking Glass listens on `127.0.0.1` only. Errors answer in plain words.
- **Database accounts:** the platform's is read-only. The pipeline's role (`lookingglass_pipeline_on_<database>`) can
  read, add, change and delete rows and create collections and indexes, never drop or rename them
  ([older installations](INSTALLATION.md#the-pipelines-own-database-account)). The administrator account is root-only in
  `/etc/looking-glass/` (`store_mongo_admin.sh --check`).
- **Report intake:** unzip limits (a password-protected zip is quarantined); report names checked; one run at a time.
  With the DKIM check (`MAIL_AUTH`) on, mail neither validly signed by the expected signer nor From its domain (or a subdomain)
  is quarantined: nothing loaded, links never fetched, attachments recorded by name, size and SHA-256, weak algorithms or
  keys named. A report From that domain re-signed by a gateway counts as failed; `enforce` holds it back. With blocking on, a held report is
  freed only by a release confirmed on the server (never one carrying a reserved file name such as `RELEASE`), and if the check cannot
  run, no mail is read (it stays in the mailbox). A file that stops the loader goes to `quarantine/loader/`; a run that leaves anything out fails
  and says what in the bell. The Quarantined e-mail PDF and CSV (permission `audit`) are audited like every download.

### Signed report feed

A downloaded feed is taken only if its signature (`ssh-keygen -Y verify`, namespace `lg-report-feed`) is good for a key
in the code, checked before anything is read; its serial is higher than the one in use; and it is at most 10 minutes
in the future, 90 days old, and not older than the feed in use. Otherwise the map in use stays and the bell says why.
Nothing in `data/` is read as a key; a release or tag signed with the feed key is refused; a key change ships both
keys for a while ([CONFIGURATION.md, The report feed](CONFIGURATION.md#the-report-feed)).

## 3. Operator checklist

Details: [INSTALLATION.md](INSTALLATION.md).
- [ ] Install the hardened service unit (the installer does; `deploy/install.sh` on a manual installation).
- [ ] Create the administrator: on the sign-in page click **Let's get started** and type the code from
      `data/setup_code`. Approve registered accounts in Admin → Users with the right role.
- [ ] Use the read-only MongoDB account for the platform and the pipeline's own account (the installer does both;
      `deploy/create_readonly_db_user.py` and `database/create_pipeline_db_user.py` by hand).
- [ ] Update Ubuntu and MongoDB every week
      ([OPERATIONS.md](OPERATIONS.md#keeping-ubuntu-and-mongodb-up-to-date)).
- [ ] Keep MongoDB internal: on 127.0.0.1, or on your own network over TLS (`MONGO_TLS=1`); never a public address.
- [ ] Once genuine Shadowserver mail passes the sender check, block what fails it (`MAIL_AUTH=enforce`), or use
      Shadowserver's API.
- [ ] Harden the server's SSH access: [SSH hardening guide](https://github.com/anonghosty/ssh-hardening-guide).
- [ ] Other screens: choose `ACCESS_MODE` (`private` with `VIEWER_NETWORKS`, or `public`), switch on HTTPS, open the
      firewall to match (WSL: remove Windows firewall rules no screen needs).
- [ ] Restrict the Mapbox token to your host names.
- [ ] Wall screens: an external account (always masked) with "Stay signed in for 5 days"; `PUBLIC_DEMO=1` on public
      displays.
- [ ] Check the installation (below), take a backup (`manage/backup.sh`) and keep a copy off the server.

## 4. Checking your installation

After installing or updating:
```bash
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
../database/check.sh
```
The first tests the protections against the running service with its own self-test accounts (removed again) and
changes none of your data; it leaves about 10 failed sign-ins in the lockout counter, so wait a few minutes before a
rerun. It uses `data/automation.key` (mode 600) and refuses to run without `LG_LIVE_RETEST=1`. The second checks the
pipeline's setup, read only. The full test suite runs only on a test system with made-up data, never on your live
server ([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)). Logs:
`journalctl -u looking-glass`; who did what is in the audit log.

## 5. Supported versions and changes

Only the latest release is supported; security fixes are made on the `main` branch.
Update: [INSTALLATION.md](INSTALLATION.md#updating).

## 6. Reporting a vulnerability

- **In Looking Glass itself:** report it privately through the repository's Security tab (**Report a vulnerability**),
  not in a public issue, with the steps to reproduce and the version (commit). This is the preferred channel.
- **No GitHub account?** E-mail **security@p-l-g.org** with the same details, but no addresses from your reports,
  tokens or passwords.
- **In an installation:** report it to the CSIRT team that runs it.

### How a report is handled

1. **Acknowledged** within 5 working days.
2. **Assessed** within 14 days (is it a vulnerability, which versions, CVSS severity); you are told the outcome and why.
3. **Fixed** on the latest version: critical or high within 30 days, medium 60, low 90; if longer, you are told why.
4. **Released and disclosed together:** a *Security* CHANGELOG entry and a GitHub security advisory, with a CVE when
   one applies. Details stay private until then unless agreed otherwise.

Please give us that time before disclosing. Reporters are credited by the name or handle they choose in the CHANGELOG and
the advisory, unless they ask not to be.

## 7. The project's secrets and credentials

The keys and accounts that make and publish Looking Glass (an installation's own secrets: above and
[OPERATIONS.md](OPERATIONS.md)). These are the project's rules from 2026-12-09.

- No project secret in the repository, a release, the docs or an issue. GitHub secret scanning and push protection
  must stay on; every release is scanned for secrets ([For reviewers](REVIEWERS.md)); GitHub's checks use only a
  read-only token.
- Every project secret is held by the maintainer only ([Governance](GOVERNANCE.md#access-to-sensitive-resources)),
  outside the repository. Tokens: smallest scope, with an expiry date.
- Every account below must have two-factor sign-in.
- Every secret is reviewed yearly with the access review (first by 2027-12-09) and replaced at once on a leak, a lost
  device, or someone no longer entitled.
- A leak, or a suspected one, is handled as a vulnerability (section 6). For any account: change the password, end
  sessions, revoke tokens, check its settings and history, and publish an advisory if anything changed.

| Secret | What, where | Also on a leak |
|---|---|---|
| **Release signing key** | SSH key signing release tags and the maintainer's commits; fingerprint in [Checking a release's signature](INSTALLATION.md#checking-a-releases-signature). Held by the maintainer only, never on a server, in CI or in a shared backup; a new key is announced in the first release it signs | Remove it from GitHub; publish a new fingerprint and an advisory naming the leak time and every tag and commit signed since |
| **Feed signing key** | Signs report feeds only; held by the maintainer only, apart from the release key; its public part is in the code | Stop publishing feeds, release code without the key and ask every installation to update at once |
| **GitHub** | The account owning `anonghosty/looking-glass`, `looking-glass-libraries` and `http-requests-decoding`; the maintainer is the only collaborator | Check collaborators, deploy keys, webhooks, rulesets, apps and every commit, tag and release since |
| **Cloudflare**; **Read the Docs** while its older copy is on | Builds and serves docs.p-l-g.org from `main` (`docs/_headers`) | Rebuild from a known `main` |
| **OpenSSF Best Practices** | The [bestpractices.dev](https://www.bestpractices.dev/projects/16699) entry | Check answers and history |
| **Mail provider**, **the domain p-l-g.org** | The project's addresses (among them security@p-l-g.org), registrar and DNS | Check forwarding, DNS and transfer lock; tell reporters whose unpublished reports could have been read |
| **YouTube channel** | The project's films | Take down anything not the maintainer's |

## 8. Dependency policy

Covers the Python libraries in `platform/requirements.lock`, `database/requirements.lock` and `docs/requirements.lock`,
the CI tools (`.github/ci-tools/*.lock`) and the GitHub Actions (pinned by commit).

**Known vulnerabilities.** pip-audit checks the locked libraries on every push and pull request, weekly, and before
every release. **`dependencies` red on main without a change:** a new vulnerability, or an exception no longer needed;
its last lines say which. [Update the library](OPERATIONS.md#updating-the-libraries-on-purpose) or record in VEX
why it does no harm; never silence it. Time to fix: critical 7 days, high 14, medium 30, low 90. No release
with an open critical or high one unless VEX shows no effect. The maintainer checks this.

**Licences.** OSI-approved and compatible with AGPL-3.0, checked when a dependency is added or relicensed;
otherwise not added, or replaced before the next release.

**Malicious packages.** Libraries install only from the lock files, each file checked against its sha256, ready-built
only ([When a library file does not match](INSTALLATION.md#when-a-library-file-does-not-match)); pip-audit also asks
OSV (`-s osv`), which lists known-malicious packages. A dependency named there is removed at once, with an advisory if
a release shipped it.

**VEX.** Findings that do not affect Looking Glass are recorded as OpenVEX in `.github/vex/looking-glass.openvex.json`,
published with the release.
