# Looking Glass: security

How Looking Glass protects its data, how to run it safely and how to report a vulnerability. Installing:
[INSTALLATION.md](INSTALLATION.md). Parts, trust boundaries and threat model: [Architecture and threat model](ARCHITECTURE.md).

---

## 1. Accounts, sign-in and administration

### First run
- With no administrator, the sign-in page shows only **Let's get started** and asks for a **one-time setup code**:
  `cat data/setup_code` in the platform folder (mode 600, never logged or shown; the installer prints the command). The
  first account made with it becomes the **active administrator**, and the code is deleted.
- From another computer the first administrator is created over HTTPS only. Wrong codes are audited; 10 from one
  address block it for an hour (`first_run.py`, `auth.py`).
- Behind a reverse proxy (`TRUST_PROXY=1`), X-Forwarded-* headers are believed only from the proxy on this computer,
  and a request from it without X-Forwarded-For is refused, except `/healthz` (`proxy_guard.py`).

### Creating an account (sign-in page → Create an account)
1. **Details:** full name, organisation, work email (unique), country, user name, password twice
   ([Password rules](#password-rules)).
2. **Authenticator:** scan the QR code (drawn in the browser; the key goes to no outside service) and confirm a code.
3. **Recovery codes:** 8 one-time codes, shown once. Store them offline.

- New accounts are **pending** until an administrator approves them with a role. Only a pending account can be
  approved; Role changes an active one and keeps the last administrator. A pending account answers a sign-in like a
  wrong password.
- Limits: 5 new accounts per address per hour; 100 sign-ups waiting from the last 7 days (pending accounts plus sign-ups
  that made no account, so the limit tells nothing about taken names); e-mail domain DNS look-ups at
  most 30 per address per hour, failures included.
- Registration never tells which names or e-mail addresses are taken (any letter case, also a deleted account's name
  or address): same steps and last page, no account made, administrators told (bell, audit log,
  `data/signup_conflicts.json`, with the matched account's state).
- What was typed is cut to a fixed length and kept only in `data/signup_conflicts.json` (owner-only, never in the audit
  log) for `SIGNUP_CONFLICT_KEEP_DAYS` days (default 90, 7 to 400). Shown as text only to administrators (permission
  `users`) and the auditor (Audit portal → Sign-up conflicts, permission `audit`, checked on the server), never in the
  auditor's bell. Each view of the auditor's tab is audited (never a value), always (`DATA_ACCESS_LOG=0` does not turn
  it off). Older entries are removed on every new one, daily and after each quarterly purge, and those beyond the newest
  200 on every new one, counts audited; earlier backups keep them until those backups are removed. A random key ties
  each entry to its audit entry.
- A deleted account's e-mail address is kept only as an HMAC-SHA256 with `data/person_code.key` in `data/users.json`
  for `DELETED_EMAIL_KEEP_MONTHS` months (default 24), removed after that with the count audited; matching takes the
  same time either way. If the key cannot be read, nothing is kept or matched (fails open). Approving a pending account
  with a disabled or deleted account's address asks first, and the server refuses it otherwise.
- `REGISTRATION=0` switches registration off (accounts then come from sign-up links or `manage/manage_users.py`); the
  guided installer's default is No.

### Password rules
Enforced on the server for every password (account, reset, `manage/manage_users.py`) and shown live:
- 12 to 200 characters; upper and lower case, a number and a symbol;
- not containing the user name, the person's name, the email name or the organisation;
- no common words or patterns (password, welcome, admin, qwerty, 123456, the platform's name, also with digits for
  letters); no character four times in a row.

### Password expiry (optional)
Off by default. Security → Password policy (`password_policy.py`): expire after N days, or "every account now"; both
need the administrator's password and are audited. An expired password is replaced inside the sign-in, after password
and code, before any session exists; it cannot be reused, other sessions end, and the change is logged.

### Signing in
The sign-in card offers **Sign in**, **Create an account** and **Forgot password?**
1. User name and password.
2. The 6-digit code from the app, or a recovery code. Each works once, checked again when recorded; 30 seconds of clock
   drift either side is accepted.
3. On success, a new session ID.

- Wrong names and passwords get the same answer and timing. Names and e-mail addresses differing only in letter case
  are one.
- Lock: 5 failures per account and address, then 15 minutes; 20 per address an hour. The page says how many are left
  and shows no text from its address but Looking Glass's own notices.
- Disabled accounts are told so only after the right password.

### No sign-in names in the pages
- Pages, answers, PDFs and downloads never carry a sign-in name: they show the full name, else an opaque person code (a
  keyed hash with the installation's random `data/person_code.key`, never turned back into a name outside the server;
  codes are compared in constant time and resolved only among the people the page was offered),
  also for removed accounts and as a new passkey's user handle. Exceptions: the person's own Account page, the Audit
  portal's audit trail, Trace a leak's user column and the Admin users table. `tests/check_no_signin_names.py` fails on
  any sign-in name in any page for any role.
- The key (mode 600) is never changed by Looking Glass. A new key where one had been goes to the audit log
  (`person_code_key_new`) and the administrators' bell; a damaged key is never used and is in the bell. Keep it with
  `data/` and never copy it elsewhere ([OPERATIONS.md](OPERATIONS.md#backups)); limits:
  [ARCHITECTURE.md](ARCHITECTURE.md#6-what-remains).

### Settings → Update
The web service cannot write its own code, so the page only writes a request. A helper running as the installation's
user (never root), writing only the Looking Glass folder, installs only a newer release tag signed with the maintainer's
key (fingerprint fixed in `deploy/verify_install.py`). It refuses a folder whose shipped files were changed, backs up
first and restores the previous release if the new one does not answer. Installing asks for the every-time
confirmation; every request and outcome is audited.

### Sign-in page name: nothing to recognise before sign-in
- No logo, tab icon or product name before sign-in; only the **Sign-in page name** if an administrator sets one
  (Settings → General, `signin_name.py`, empty by default). It needs the `settings` permission, the CSRF token and a
  recent sign-in, is audited with old and new name, and refuses `<`, `>` and control characters (never shown even if written into the file by hand).
- Nothing under /static/ before sign-in: styles, scripts and globe are in the page, renamed per installation from its
  secret key (`signin_assets.py`). Every /static/ file needs a session.
- JavaScript and CSS are served without comments, licence notices kept (`comment_strip.py`); page notes are
  template comments, never sent.

### Passkeys and the fresh check
- **Passkeys (WebAuthn / FIDO2)** where the Sign-in check is Passkey (Security → Sign-in check, `signin_check.py`;
  default for a public installation with Caddy for a domain): they replace the code at sign-in, and each person
  registers two first. Only an administrator on the site's host name over HTTPS with their own two can choose Passkey;
  every change of the sign-in check asks for confirmation, so with passkeys in force a stolen session cannot switch back to codes
  without a passkey.
  `SIGNIN_CHECK` in `.env` wins. Passkeys are bound to the real site, so a relaying look-alike site fails. Only public
  keys and counters are kept (`data/passkeys.json`, mode 600); user verification is required.
- **A fresh check before high-value actions** on every installation (a passkey where in force, else a fresh code): valid
  10 minutes; changes to accounts, roles, sign-up links, connectors, passkeys, the sign-in check and updating ask every
  time, used once. One server table (`stepup.py`), checked before every request; all outcomes audited; wrong codes count
  towards the lock. A change the account may not make at all is refused before asking, where the
  needed permission is certain (a permitted change never skips the check).
- **Internal installation reached from outside:** a `local` or `private` installation seeing sign-ins from public
  addresses says so in the administrators' bell. Close it off, or make it public with Caddy and Passkey.
- **Passkey changes** (other than the first two) show in the owner's own bell for 7 days and in the audit log.
- **Not covered:** a malicious browser extension (use a profile with no extensions to administer); malware with a
  cloud-synced passkey manager (prefer a hardware key; with two passkeys, one can be); whoever holds the password and
  code can register passkeys on an account that has none yet, so register them straight away. No SMS, no weaker way
  back, no device-code sign-in; the exact host name and origin are checked.

### Forgot password
- **Use my authenticator:** user name + a code from the app + **one recovery code** + a new password. Both are needed,
  so a stolen phone alone is not enough.
- **Ask an administrator:** the request appears in Admin → Users ("Password reset requested", with the address,
  location and browser it came from) for 7 days; an older request is no longer shown, and the person asks again. The
  administrator clicks **Allow password reset**; for 24 hours the user can then set a new password with the
  authenticator code alone.
- The answers never reveal whether a name exists. Every reset ends the account's sessions, and is audited.

### Roles and permissions
Permissions are fixed; roles are sets of them (Admin → Roles & permissions; custom roles can be added; roles in use
cannot be removed; `admin` always has everything).

| Permission | Allows |
|---|---|
| `view` | see both platforms; real addresses, network and host names masked unless `unmasked` |
| `unmasked` | see real IP addresses, network names and host names |
| `export` | download CSV files and complete lists |
| `malpedia` | look up malware families and samples on Malpedia |
| `settings` | change Settings (country, constituency) |
| `users` | manage accounts, roles and sessions |
| `audit` | the Audit portal, read only: the audit log by tab, dashboard and control checks, access review, integrity, evidence exports |

| Role | Permissions and what it sees |
|---|---|
| **external** | `view`: everything masked, no Demo buttons, no export, Malpedia or changes. New accounts start here |
| **analyst** | `view`, `unmasked`, `export`, `malpedia`: all data unmasked, exports, the Demo switch; no Settings or accounts |
| **auditor** | `audit`, fixed: the Audit portal only, never host data; nobody can change its permission |
| **admin** | everything |

Permanent roles (`auth.FIXED_ROLES`: management, Researcher/TI, advisor, auditor, external) keep their permissions and
cannot be removed. Exclusive permissions (`auth.EXCLUSIVE_PERMS`: *management*, *definitions*, *advisory*, *audit*,
*users*, *settings*): their own role and admin only, on the server.

**Masking.** Every address becomes an opaque label (`Host 3f9a2c41b07e`, also inside URLs and banners), an HMAC under
`REF_SECRET` (`host_label.py`): stable on one server, not reversible without the secret. Set `REF_SECRET` in `.env` (the
installer does). Network names become aliases (Telco 1...); host names are removed; an unlisted network gets a keyed
hash of its AS number; no network reads "Unknown network". A report's own fields reach masked viewers only from an
allowlist of technical details (`masked_fields.py`), with names, addresses, e-mail addresses, dates and long IDs masked
inside; a field a report adds later stays hidden until listed. Classes: [three classes](#report-fields-three-classes).
All on the server: `demo=0` does not unmask an external account, and exports, Malpedia, Settings and admin APIs answer
403 without the permission.

**Researchers** get threat data, never a constituent's IP address (masked everywhere, also inside values, by the one
address finder `ip_find.py`). They see network names and AS numbers as they are; banners and product, vendor and
version (a host's own name, address or e-mail inside masked); bot URLs, user agents, DNS look-ups and SNI values; and
the C2 domain (`http_host` in the sinkhole types under [Report fields](#report-fields-three-classes)) unless it is or
holds an address. A Spam URL link host in the constituency is masked. **Management**'s Executive portal names each C2 /
sinkhole domain; one that is or spells an IP address reads "IP address 1, 2…". A pattern under 5 hosts has no lasting
code for external viewers and demo mode (`small_codes.py`); researchers get it. Team notes and free text also mask host
names, e-mail addresses, dates and long IDs (`hostmask.py`). External viewers and demo mode get the same product,
vendor and version lines as researchers.

### Admin page (Admin button in the top bar)
- **Users:** details, status, role, MFA and recovery codes left, registration and last sign-in (where, which browser),
  open sessions. Actions: approve (with a role), change role, revoke, restore, allow password reset, reset authenticator
  (set up again and approved again), reset passkeys (ends the person's sessions), kick (end all sessions), delete. No
  administrator can revoke, delete or reset their own account; the last administrator cannot be removed or demoted. A
  sign-up link is shown once and can be revoked until it is used.
- **Sessions:** every live session; **End session**.
- **Audit log** (`data/audit.log`, mode 600): sign-ins and failures, lockouts, registrations, approvals, role and
  permission changes, revocations, kicks, session misuse and timeouts, password resets, recovery-code use, Settings
  changes; each with time, account, address, location and browser.
  - **Tamper evident:** each entry carries the SHA-256 of the one before (`audit_chain.py`); `data/audit.head` catches
    entries cut from the end; pre-chain entries are sealed once (`data/audit.seal`): later changes are detected,
    but nothing proves they were unchanged before the seal, and the evidence says so. Retention: rotated at
    `AUDIT_ROTATE_MB` into `data/audit_archive/`, kept `AUDIT_RETENTION_DAYS` (default 400), each removed archive's last
    link noted.
  - **Against a full rewrite on the server:** the auditor's **proof package** (`audit_proof.py`, verified off the server
    with `audit_verifier.py`) and an earlier head kept off the server ([How the audit log proves itself](AUDIT_LOG_PROOF.md)).
  - **Audit portal** (`audit_portal.py`): tabs per event kind, dashboard, 15 control checks (evidence, no pass or
    fail), access review, Verify, evidence exports, each audited. Self-test entries stay in the chain, shown with
    *Include self-test events*. The Quarantined e-mail PDF and CSV (permission `audit`) and Settings → Workers →
    Reports not loaded (permission `settings`, file names and sizes only, writing nothing to the pipeline's folders) are audited and sealed like every download.
  - **Control checks LG-01…LG-15** map to NIST SP 800-53 Rev. 5 (Release 5.2.0): IA-2(1), IA-2(2), AC-2, AC-2(3),
    AC-2(7), AC-5, AC-6(5), AC-6(9), AC-7, AC-12, SC-23, SC-8, SC-8(1), AU-2, AU-3, AU-6, AU-8, AU-9, AU-9(3), AU-9(4),
    AU-11, AU-12. Each also lists the related CIS Controls v8.1 safeguards (CIS's official mapping) with our own reading,
    backed, related or not backed with the reason (`control_map.py`), for example LG-10 → 3.11 encryption at rest: not
    backed. CIS Controls are voluntary best practice; CIS issues no certificate.
- **Data access logging:** every export and every view of host-level data is audited with who, when, where and every
  filter, hosts by reference (`data_access.py`; `DATA_ACCESS_LOG=0` turns view logging off).

**Location** is "This computer", "Local network" or "Internet"; addresses go to no online service (optional
`maxminddb` with `data/GeoLite2-City.mmdb`).

### Command line (server)
`manage/manage_users.py` (for example if every administrator is locked out): `add NAME [--admin]`, `passwd`, `mfa`,
`role`, `remove`, `list`. Accounts it creates are active at once.

### Pipeline settings from the web app (Settings → Workers)
- The web app never writes the pipeline's files: a change is a request in `data/pipeline_requests/`, re-checked by the
  pipeline at its next run. Only **stricter** changes apply on their own.
- A weakening one (sender check lowered or another signer, mail certificate check off, API given up for the mailbox,
  an unzip limit loosened, a shorter quarantine, a new Shadowserver API key, a held-back report released) waits for
  `./confirm_request.sh <id>` on the pipeline's account, in a folder the web service cannot write, bound to the request's
  SHA-256; unconfirmed ones are refused after 7 days.
- The request folder is untrusted: no symlinks, plain files only, fixed result fields, control characters removed
  before display, one-line values only; a malformed request cannot be confirmed, what is shown is exactly what is
  hashed, and results never take a refused file's id. `.env` is read strictly line by line.

### Connectors (Settings → Connectors)
Outbound only, to the CSIRT's own OpenCTI or MISP: administrators only, every change asks for a passkey or code, saved
only after its test passed; HTTPS with the certificate checked; no redirects; this computer, link-local and cloud
metadata addresses refused; keys encrypted (AES-GCM, `CONNECTOR_KEY_SECRET`), never sent back. Only Looking Glass's own
analysis goes, never Shadowserver's raw rows, findings or notes; every send is audited and on the Data sent out tab.
[Connecting OpenCTI and MISP](CONNECTORS.md).

### Why TOTP, and what about OAuth / single sign-on
TOTP is free, offline and seen by no outside service. Single sign-on through OpenID Connect (Entra ID, Google
Workspace, Keycloak, Authentik) is the next step; the login module (`auth.py`) is separate so it can be added.

## 2. Session hijacking defences

- **Server-side sessions:** the browser holds a random 256-bit ID; `data/sessions.json` (mode 600) holds only its
  SHA-256. A new ID at every login.
- **Cookies:** `HttpOnly`, `SameSite=Strict`, `Path=/`; over HTTPS `Secure` and `__Host-`.
- **Bound to the address and browser** it was made on; any other use ends it for everyone holding it, logged as
  "Session of NAME ended: used from another …".
- **Device-bound sessions (DBSC):** where supported (Chrome on Windows with a TPM), every request also needs a bound
  cookie (`DBSC_BOUND_MINUTES`, 10 by default) renewable only by the key in that chip, so a stolen cookie is refused
  even from the same address and a renewal signed with another key is refused and recorded; a move to another address
  is carried by the key's signature and recorded, else refused. Other browsers keep the binding above. Limits: malware on the person's computer; the
  standard is an early draft. Settings: `DBSC`, `DBSC_REQUIRE_ROLES`, `DBSC_BOUND_MINUTES`
  ([Configuration](CONFIGURATION.md)).
- **Timeouts:** `SESSION_IDLE_MINUTES` (default 60), `SESSION_MAX_HOURS` (default 12).
- **Stay signed in for 5 days:** capped at 5 days, every other protection kept; ID replaced every 12 hours; changes need a fresh sign-in after 12
  hours.
- **Logout** (`POST /logout`) needs the session's CSRF token. Password changes and removed accounts end sessions at once.
- **No plain-HTTP logins from other computers**, unless `ALLOW_INSECURE_REMOTE_LOGIN=1`.
- **CSP:** nonce, no eval, no inline handlers, report data inserted as text, no `wasm-unsafe-eval`. The map library's
  "WebAssembly compilation ... blocked" console entries are expected; do not add `wasm-unsafe-eval`.
- **`Cache-Control: no-store`** on the API, the login page and Settings.

### Service hardening
- **systemd sandbox:** `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, writable only `data/`,
  `PrivateTmp`, `UMask=0077`. Check: `systemd-analyze security looking-glass`.
- **Limits:** request line, header count and size (gunicorn), 64 KB body.
- **Slow connections:** Caddy in front on `private` and `public` (headers within 10 seconds, 100 connections per
  address); Looking Glass listens on `127.0.0.1` only.
- **Error answers** show only words written for the reader; other detail goes to the log.
- **Database accounts:** the platform's is read-only. The pipeline's role (`lookingglass_pipeline_on_<database>`) can
  read, add, change and delete rows and create collections and indexes, never drop or rename them. Older installations, in the database
  folder: `sudo cat /etc/looking-glass/mongo-admin.env | ./create_pipeline_db_user.py --update-rights`. The
  administrator account is root-only in `/etc/looking-glass/` (`store_mongo_admin.sh --check`, over TLS).
- **Report intake:** unzip limits (a password-protected zip is refused and quarantined); report names checked; one run
  at a time (`shared/.pipeline.lock`). Optional DKIM check: if blocking is on and the check cannot run, no mail is read;
  with the check on, mail neither validly signed by the expected signer nor From its domain is quarantined (nothing
  loaded, links never fetched, attachments recorded by name, size and SHA-256, a weak algorithm or key such as rsa-sha1
  or RSA under 1024 bits named); a report From the expected domain re-signed by a gateway counts as not passed (loaded
  with record only, held back with blocking on) and the bell names the re-signer. Quarantined attachments sit in
  `files/`; only a release confirmed on the server frees a held e-mail, never one carrying a file named `RELEASE`,
  `meta.json` or another reserved name. Files are purged at the start of a run after `QUARANTINE_KEEP_DAYS` (default
  10), records kept; a folder that cannot be removed is retried, and a confirmed release goes first. An unreadable CSV row is counted, the rest loads; a file that stops
  the loader goes to `quarantine/loader/`. A run that leaves anything out fails (exit code 1) and the bell and Settings
  → Task monitor say what.

## 3. Operator checklist

Do this on every installation (details in [INSTALLATION.md](INSTALLATION.md)):
- [ ] Install the hardened service unit (the installer does this; `deploy/install.sh` on a manual installation).
- [ ] Create the administrator account: open the sign-in page, click **Let's get started**, and type the setup code
      from `data/setup_code`.
- [ ] Approve registered accounts in Admin → Users with the right role.
- [ ] Use the read-only MongoDB account for the platform and the pipeline's own account (the installer does both;
      `deploy/create_readonly_db_user.py` and `database/create_pipeline_db_user.py` on a manual installation).
- [ ] Keep MongoDB internal: on 127.0.0.1, or on a server of your own network reached over TLS (`MONGO_TLS=1`).
      Never give it a public address or open its port to the internet; Looking Glass refuses a public one.
- [ ] Check the mail server's certificate (`IMAP_VERIFY_TLS=true`, the default) and, once genuine Shadowserver mail
      passes the sender check, block what fails it (`MAIL_AUTH=enforce`), or take the reports by Shadowserver's API.
- [ ] WSL only: remove Windows firewall rules that open the port to the network, unless other screens need it.
- [ ] Other screens: choose `ACCESS_MODE` (`private` with `VIEWER_NETWORKS`, or `public`), switch on HTTPS, and open
      the firewall accordingly.
- [ ] Restrict the Mapbox token to your host names in the Mapbox account.
- [ ] Wall screens: an external account (always masked) with "Stay signed in for 5 days", and `PUBLIC_DEMO=1` for
      public displays.
- [ ] Check the installation (below).
- [ ] Take a backup (`manage/backup.sh`) and keep a copy off the server.

## 4. Checking your installation

After installing or updating:
```bash
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
../database/check.sh
```
- The first tests the protections against the running service. It makes and removes its own self-test accounts, signs
  in and out and writes audit entries, and changes none of your data; it leaves about 10 failed sign-ins in the lockout counter, so wait a few minutes before a
  rerun. It uses `data/automation.key` (mode 600, this computer only) and refuses to run without `LG_LIVE_RETEST=1`.
- The second checks the pipeline's setup, read only.
- The full test suite (`tests/run_all_checks.sh`) runs only on a test system with made-up data, never on your live
  server ([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).

**Logs:** `journalctl -u looking-glass` (sign-ins, lockouts, misused sessions, recovery codes, settings changes); who
did what is in the audit log.

## 5. Supported versions and changes

Only the latest release is supported. Each release is supported until the next is published; it stops receiving
security updates that day. Security fixes are made on the latest version (the `main` branch). Update with the steps in
[INSTALLATION.md](INSTALLATION.md#updating).

## 6. Reporting a vulnerability

- **In Looking Glass itself:** report it privately through the repository's Security tab (**Report a vulnerability**,
  GitHub private vulnerability reporting), not in a public issue. Include the steps to reproduce and the version
  (commit) you run. This is the preferred channel.
- **No GitHub account?** E-mail the security contact, **security@p-l-g.org**, with the same details. Please do not put
  addresses from your reports, tokens or passwords in the e-mail.
- **In an installation:** report it to the CSIRT team that runs it.

### How a report is handled

1. **Acknowledged** within 5 working days.
2. **Assessed** within 14 days (is it a vulnerability, which versions, CVSS severity); you are told the outcome and why.
3. **Fixed** on the latest version: critical or high within 30 days, medium 60, low 90. If longer, you are told why
   and when.
4. **Released and disclosed together:** a *Security* entry in the CHANGELOG and a GitHub security advisory, with a CVE
   when one applies. Details stay private until then unless we agree otherwise.

Please give us the time above before disclosing it yourself.

### Credit

Reporters are credited by the name or handle they choose, in the release's CHANGELOG entry and in the security
advisory, unless they ask not to be. Reports that turn out not to be vulnerabilities are answered too, but not listed.

### Report fields: three classes

Every Shadowserver report field has a class (`field_classes.py`), which decides what masked viewers (researchers,
advisors, management, external accounts, demo mode) see:
- **NEVER-MASK, shown as reported:** closed vocabularies and the address's geolocation and routing (places, sectors,
  NAICS, threat names and tags, protocol and certificate flags and codes, ports, AS numbers, CVE and ATT&CK ids). Hidden
  only if the value is an address (any spelling the masker knows: dotted, dashed, IPv6 also with dashes, IPv4-mapped,
  .in-addr.arpa and .ip6.arpa names), a hardware address (six pairs, dotted groups, six short groups) or an e-mail
  address (an @ or full-width @ followed by a name, user@localhost too), or breaks its shape (port 1 to 5 digits, AS number and NAICS digits, country two letters).
- **HOST-IDENTITY, masked whole:** host names, URLs, certificate subjects, hardware addresses, banners, accounts.
- **FREE-TEXT, masked by the rules:** for researchers, addresses, host names after a host word, numbered and fully
  qualified names, e-mail addresses and IDs are masked; plain machine names (FINANCE-WS) are shown by design. Hidden for
  advisors, management, external accounts and demo mode.

**The C2 domain:** `http_host` in `event4_sinkhole_http`, `event4_sinkhole_http_referer`,
`event4_microsoft_sinkhole_http`, `event6_sinkhole_http` and `event6_sinkhole_http_referer` is shown to researchers and
management unless it is or holds an address; masked for everyone in demo mode; HOST-IDENTITY in every other type,
including new ones until listed.

**Staff text** (notes, notifications, finding titles and replies, advisories): as typed for roles that see hosts and
advisors, masked by the rules for researchers and management, hidden for external accounts and demo mode
(`findings.staff_text_mode`).

**Accepted limits, shown as reported:** dotted names, machine-name-shaped values and plain words in never-mask fields;
bare decimal or 0x addresses ([Numbers in report text](#numbers-in-report-text)); twelve hex digits, unseparated or as two groups of six (an id); 32 hex
digits (a hash); two or three dotted numbers (a version).

**The data guard:** `tests/check_field_classes.py` and `tests/check_never_mask.py` fail when a never-mask field holds
an address, an e-mail address, a dotted name, or twelve or 32 hex digits, or a city field (`src_city`, `city`,
`dst_city`) holds a host name or a digit or more distinct values than `LG_CITY_GUARD_MAX` (default 2,000,
[CONFIGURATION.md](CONFIGURATION.md#advanced)); no field named for a hash or fingerprint may be never-mask. Hard on the
frozen demo data, report-only elsewhere (planted cases fail everywhere);
`LG_DATA_GUARD_REQUIRE=hard` in release runs. Counts go to `LG_DATA_GUARD_OUT` (a folder; never `data/`), never a value.
At go-live, a hit gives administrators (permission *settings*) one HIGH bell item per field
(`data/data_guard_report.json`): the field and the count, never a value, not shown in demo mode. Dismissing it is per
account and not audited; it comes back if a later check reports something different for that field.

### Numbers in report text

Bare numbers are not read as addresses in this release: a decimal or 32-bit hex number (an uptime, 0xC0000201) in report
text is shown, in every mode, unless it stands in a host's place (after `://`, `@`, `host=`) or in a one-host field.
Dotted IPv4, IPv6, IPv4-mapped, MAC and e-mail addresses stay masked. `tests/check_bare_numbers.py` fails if such a
number ever matches an address in the same reports.

### AS-number-only mode: the address ranges

In AS-number-only mode, numbers and status codes are masked only where they are in every mode: in a host's place or in
a one-host field ([Numbers in report text](#numbers-in-report-text)). Announced and added ranges are shown to
administrators and do not change masking in this release. The ranges table comes only from the signed report feed or
the release's copy (pinned by SHA-256), is shape-checked (prefixes no shorter than /8 or /19; at most 32,768 per AS
number, 170,000 and 3,000,000 bytes in all) and expires after 14 days. Only your own AS numbers' entries are used, only
for masking; never shown to masked viewers, logged or exported, and no alias depends on it. No outside contact.

### Signed report feed

A downloaded feed is taken only if its signature (`ssh-keygen -Y verify`, namespace `lg-report-feed`) is good for a key
listed in the code, checked before anything is read; its serial is higher than the one in use (and the shipped one);
and it is at most 10 minutes in the future, 90 days old, and not older than the feed in use. Otherwise the map in use
stays and the bell says why. Nothing in `data/` is read as a key; a release or tag signed with the feed key is refused.
A key change ships with both keys for a while; a removed key is refused after the update.
[CONFIGURATION.md, The report feed](CONFIGURATION.md#the-report-feed).

### The sandbox self-check

At every start, the web service, the unusual-activity and connectors workers and the update helper try to list `~/.ssh`,
open a home file, open the pipeline's `.env` and list its `env_backups/` and `secrets/`, and (not the update helper)
create a file in the code folder. Each must be refused; nothing is read, and the result goes to
`data/sandbox_selfcheck.json`. An attempt not refused shows in the administrators' bell with the fix. The update
helper's unit also hides the pipeline's `.env`, `env_backups/` and `secrets/`.

### Organisational patterns: what a researcher sees, and known limits

Researchers see counts only, never an address, host field or one-address label. Every count is 5 or more or reads
"fewer than 5", also after ticking; a network is named only with 5 or more hosts; 1 to 4 hosts outside named networks
make the total "N or more"; only issues 5 or more hosts carry can be listed or ticked. Analysts' views are in the
data-access log. **Accepted limit:** differencing by ticks or across days is not prevented (12 hosts reading 11 with one
tick means one host lacks it), with nothing more about that host.

## 7. The project's secrets and credentials

The keys and accounts that make and publish Looking Glass; an installation's own secrets are covered above and in
[OPERATIONS.md](OPERATIONS.md). Applies from 2026-12-09; "must" is a requirement on the maintainer, not a statement that
it was checked.

- No project secret in the repository, a release, the docs or an issue. GitHub secret scanning and push protection are
  on and must stay on; every release is scanned for secrets ([For reviewers](REVIEWERS.md)). GitHub's checks use no
  secret (read-only token).
- Every project secret is held by the maintainer only
  ([Governance](GOVERNANCE.md#access-to-sensitive-resources)), outside the repository, and shared with nothing that does
  not need it.
- Two-factor sign-in is on (the maintainer's confirmation, not checked by the project) and must stay on for GitHub, Read the Docs, Cloudflare, the
  mail provider, the domain's registrar (also its DNS) and the video channel; OpenSSF Best Practices must get it too.
- Tokens: smallest scope, with an expiry date.
- Every secret is reviewed yearly with the access review (first by 2027-12-09) and replaced at once on a leak, a lost or
  unwiped device, or someone no longer entitled.
- A leak, or a suspected one, is handled as a vulnerability (section 6): fixed first, then disclosed in a security
  advisory and the release notes when users have to act.

| Secret | What, where | On a leak |
|---|---|---|
| **Release signing key** | SSH key signing every release tag and the maintainer's commits (GitHub's merge commits on `main` are signed by GitHub); fingerprint in [Checking a release's signature](INSTALLATION.md#checking-a-releases-signature) and on the maintainer's GitHub profile. Only on the maintainer's computer, never on a server, in CI or a shared backup (any program running as that user can read it). A new key is announced in the first release it signs | Remove it from GitHub's signing keys; publish a new fingerprint and an advisory naming the leak time and every tag and commit signed since, checked against the maintainer's copy (tags cannot be moved or deleted, so they stay visible) |
| **Feed signing key** | Signs report feeds only (never accepted for a release); in a private folder on the maintainer's computer, apart from the release key; only its public part is in the code | Stop publishing feeds; release code with a new key and without the leaked one; an advisory naming the leak time tells installations to update at once (until then they accept it) |
| **GitHub** | The account owning `anonghosty/looking-glass`, `looking-glass-libraries` and `http-requests-decoding`; the maintainer is the only collaborator; tool tokens only on the maintainer's computer | Revoke tokens or sessions, change the password, check two-factor, the security log, collaborators, deploy keys, webhooks, rulesets, apps and every commit, tag and release since; advisory if anything changed |
| **Read the Docs** | Builds and serves https://docs.p-l-g.org/ until the move to Cloudflare Pages | Change password, end sessions, check maintainers, webhook, settings and builds; rebuild from `main` |
| **Cloudflare** | Pages project building the docs from `main` (`docs/_headers`); API tokens expire | Change password, end sessions, revoke tokens; check settings, domain and deployments; roll back to a known `main` build |
| **OpenSSF Best Practices** | The [bestpractices.dev](https://www.bestpractices.dev/projects/16699) entry | End sessions, change the sign-in; check answers and history |
| **Mail provider** | The project's p-l-g.org addresses, among them security@p-l-g.org | Change password, end sessions; check forwarding, aliases, recovery; tell reporters whose unpublished reports could have been read, and treat those reports as possibly public |
| **The domain p-l-g.org** | Registrar and DNS: where docs and mail point; renewal date and transfer lock reviewed too | Change password, end sessions; check DNS, contacts, transfer lock; advisory if mail or docs were redirected |
| **YouTube channel** | Where the project's films are published | Change password, end sessions; check managers and videos; take down anything not the maintainer's |

## 8. Dependency policy

Covers the Python libraries in `platform/requirements.lock`, `database/requirements.lock` and `docs/requirements.lock`,
the CI tools (`.github/ci-tools/*.lock`) and the GitHub Actions (pinned by commit).

**Known vulnerabilities.** pip-audit checks the locked libraries on every push and pull request and before every
release ([Updating the libraries on purpose](OPERATIONS.md#updating-the-libraries-on-purpose)). A known vulnerability
must be fixed (update, replace or remove) within these limits, changed only by changing this table:

| Severity | Fixed within |
|---|---|
| Critical | 7 days |
| High | 14 days |
| Medium | 30 days |
| Low | 90 days |

No release with an open critical or high one, unless shown not to affect Looking Glass (VEX); medium and low ones do
not hold up a release. The maintainer checks this before each release: no build step enforces it, and GitHub's pip-audit
run fails on any severity but does not stop a release. A finding is never silenced without a VEX statement.

**Licences.** OSI-approved and compatible with AGPL-3.0, checked when a dependency is added or relicensed; otherwise not
added, or replaced before the next release.

**Malicious packages.** Libraries install only from the lock files, each file checked against its sha256, ready-built
only ([When a library file does not match](INSTALLATION.md#when-a-library-file-does-not-match)). pip-audit's PyPI source
lacks OSV's malicious-package entries; `pip-audit -s osv` is planned. A dependency named in one is removed at once, with
an advisory if a release shipped it.

**VEX.** Findings that do not affect Looking Glass are recorded as OpenVEX with the reason in
`.github/vex/looking-glass.openvex.json`, published with the release (none so far, so the file does not exist yet).
