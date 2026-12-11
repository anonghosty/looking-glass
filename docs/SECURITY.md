# Looking Glass: security

How Looking Glass protects the data it holds, how to run it safely, and how to report a vulnerability. To install it,
see [INSTALLATION.md](INSTALLATION.md); for the parts, trust boundaries and threat model, see
[Architecture and threat model](ARCHITECTURE.md).

---

## 1. Accounts, sign-in and administration

### First run
When no administrator exists, the sign-in page shows only **Let's get started**, and it asks for a **one-time setup
code** that only someone with access to the server can read: `cat data/setup_code` in the platform folder (mode 600,
written when the app starts without an administrator, never logged or shown in a page; the installer prints the
command). The first account created with that code becomes the **active administrator**, and the code is deleted.
Being on "this computer" is not enough on its own: a reverse proxy set up wrongly can make every visitor look local.
From another computer (through the reverse proxy) the first administrator is created over HTTPS only. Wrong codes
are in the audit log, and 10 wrong codes from one address block it for an hour (`first_run.py`, `auth.py`).

Behind a reverse proxy (`TRUST_PROXY=1`), the X-Forwarded-* headers are believed only from the proxy on this
computer, and a request from it without X-Forwarded-For is refused, except `/healthz` (`proxy_guard.py`). Without
this, a proxy that forgot the header would make every visitor look like 127.0.0.1.

### Creating an account (sign-in page → Create an account)
1. **Details:** full name, organisation, work email (unique), country, user name, and a password (asked twice; see
   [Password rules](#password-rules)). These details are stored with the account (`profile`), shown to administrators, and
   available for future features.
2. **Authenticator:** scan the QR code with Google Authenticator, Microsoft Authenticator or a similar app, and
   confirm with a code. The QR code is drawn in the browser, so the key never goes to an outside QR service. "Can't
   scan?" shows the key, to type in without spaces.
3. **Recovery codes:** 8 one-time codes are shown once (with a Copy button). Store them offline.

New accounts are **pending** until an administrator approves them and chooses their role; only a pending account can
be approved, so approving never changes an active account's role (Role does that, and keeps the last administrator).
Registration accepts at most 5 new accounts per address per hour and 100 sign-ups waiting from the last 7 days
(accounts waiting for approval and sign-ups that ended without an account, both counted over the same 7 days, so the
limit says nothing about which names are taken); the e-mail domain
of a sign-up is looked up in DNS at most 30 times per address per hour, failed attempts included. Registration never
tells which names or e-mail addresses have accounts: a taken one (any letter case, also a deleted account's name, and
a deleted account's e-mail address, below) gets the same steps and the same last page as a free one, no account is
made, and the administrators are told (the bell, the audit log, `data/signup_conflicts.json`). Each entry records the
state of the account it matched: active, waiting for approval, disabled or deleted (entries from before this was kept say "not recorded").
What was typed (full name, e-mail address, sign-in name) is cut to a fixed length when it is recorded, kept only in
`data/signup_conflicts.json` (owner-only, never in the audit log) for `SIGNUP_CONFLICT_KEEP_DAYS` days (default 90, 7
to 400), and shown to the administrators and to the auditor (Audit portal → Sign-up conflicts, permission `audit`,
checked on the server; every other role is refused). It is set as text on the page, never as markup or in a link,
and never in the auditor's bell. Each view of the auditor's tab is in the audit log (who, when, how many rows, never a
value), always (`DATA_ACCESS_LOG=0` does not turn it off). Older entries are removed on every new one, once a day and
after each quarterly purge, and those beyond the newest 200 on every new one, with the counts in the audit log;
backups made earlier still hold older entries until those backups are removed. Each entry is tied to its audit entry
by a random key in both (an entry from before the key only when exactly one fits each way), so one person's values
are never shown against another's sign-up.

A deleted account's e-mail address is kept only as a keyed hash: HMAC-SHA256 with the installation's own key
(`data/person_code.key`, the one the person codes use; it is in the backup), never the address itself, in
`data/users.json`, for `DELETED_EMAIL_KEEP_MONTHS` months (default 24). Expired hashes are removed whenever the list is
written and after each quarterly purge, and the removal is in the audit log (with the count). The deletion's own audit entry says until when the
hash is kept. Every sign-up computes the hash, so a match takes the same time as no match. This covers accounts
deleted from now on (no earlier address was kept). If the key cannot be read, no hash is kept or matched and sign-up
works as before (it fails open). Approving an account waiting for approval whose e-mail address is a disabled or a
deleted account's asks the administrator first; the server refuses it without that, and the approval's audit entry
says it was approved anyway. Only administrators (permission `users`) see the list of these
sign-ups, in Admin → Users, with the sign-in name typed: the Admin users table is where sign-in names are shown, and
the sign-in page itself still tells nothing. An account waiting for approval answers a sign-in like a wrong password,
so signing in with the password just chosen tells nothing either. Registration can be switched off with
`REGISTRATION=0` (accounts are then created by administrators only, with sign-up links, or with
`manage/manage_users.py`); the guided installer's default answer is now No.

### Password rules
Enforced on the server for every password (create account, password reset, `manage/manage_users.py`), and shown
live on the page with a strength meter and a checklist; the form cannot be sent until they are met:
- at least 12 characters (at most 200);
- upper-case and lower-case letters, a number and a symbol;
- not containing the user name, the person's name, the email name or the organisation;
- no common password words or patterns (password, welcome, admin, qwerty, 123456, the platform's name, and others,
  also with digits standing in for letters);
- no character four times in a row.

Every password field has an eye button to show or hide what was typed.

### Password expiry (optional)
An administrator can make passwords expire (Security → Password policy, `password_policy.py`): after N days, and
"every account now" at any time. Both need the administrator's own password and are in the audit log. An expired
password is replaced inside the sign-in, after the password AND the authenticator code and before any session exists:
the new one follows the rules above and cannot be the expired one; the session then opens, the account's other sessions
end, and the change is logged. Off by default. (NIST SP 800-63B advises against periodic changes without a sign of
compromise; the option exists for the audits and regulators that still require them.)

### Signing in
The sign-in card opens on a choice: **Sign in** or **Create an account**, plus **Forgot password?**
1. User name and password.
2. The 6-digit code from the app (or a recovery code). Each code works once; codes from up to 30 seconds either side
   are accepted to allow for clock drift.
3. On success, a new session ID is issued.

- Wrong names and wrong passwords get the same answer and take the same time.
- User names and e-mail addresses that differ only in letter case are one: "Grace" cannot register beside "grace".
- An authenticator code works once, checked again at the moment it is recorded, so two sign-ins with the same code at
  the same moment cannot both pass. The sign-in page shows no text from its address other than Looking Glass's own
  notices.
- The page says how many attempts are left before the 15-minute lock (5 per account and address; 20 per address an
  hour).
- Disabled accounts are told they have been disabled (only after the right password); a pending account answers like
  a wrong password (above).

### No sign-in names in the pages
- A sign-in name is half of what signs someone in, so no page or answer carries one: page attributes, the Notes
  window and the lists of people a finding can be sent to use an opaque code per account (a keyed hash with the
  installation's own random key, `data/person_code.key`, so a guessed name gives nothing; different on every
  installation, never turned back into a name outside the server), and headers
  show full names. Wherever a page, answer, PDF or download names a person, it uses their full name, else their
  person code, never the sign-in name, also for an account removed since; a new passkey's user handle is the person
  code too (passkeys made earlier keep working). The exceptions are the person's own Account page, the Audit portal's
  audit trail, Trace a leak's user column and the users table on the Admin page. `tests/check_no_signin_names.py` signs in as every role, opens every page and answer, and fails
  on any sign-in name.
- The key behind the codes (`data/person_code.key`, mode 600) is made once and never changed by Looking Glass. A key
  made again where one had been (removed, replaced, or `data/` restored from an older backup) goes to the audit log
  (`person_code_key_new`) and the administrators' bell; a damaged key is never used and is in the bell too. Keep it
  with `data/` and never copy it elsewhere ([OPERATIONS.md](OPERATIONS.md#backups)); what this does and does
  not protect against: [ARCHITECTURE.md](ARCHITECTURE.md).

### Settings → Update
- The web service cannot change its own code (its code folders are read-only for it), so the page only writes a
  request. A separate helper does the update as the installation's own user, never as root, allowed to write only the
  Looking Glass folder. Whatever a request says, it installs only a release tag signed with the maintainer's key (the
  fingerprint is fixed in `deploy/verify_install.py`) and newer than the installed one: someone who can write the
  request file can ask for a signed release, never choose other code. It refuses a folder whose shipped files were
  changed, makes a backup first, and puts the previous release back when the new one does not answer. Installing
  asks for the every-time confirmation; every request and how it ended are in the audit log.

### Sign-in page name: nothing to recognise before sign-in
- The sign-in pages show no logo, no tab icon and no product name. They show a name only when an administrator sets the
  **Sign-in page name** (Settings → General, `signin_name.py`), its own setting, apart from the organisation's name on
  the advisories; it is empty by default, so a scanner sees only "Sign in". Setting it needs the 'settings'
  permission, the page's CSRF token and a recent sign-in, and every change is in the audit log with the old and new
  name. A name with `<`, `>` or a control character is refused, and never shown even if written into the file by hand.
- Nothing under /static/ before sign-in: the sign-in pages carry their styles, scripts and globe in the page itself,
  built for this installation (`signin_assets.py`) with the platform's own names replaced by names made from the
  installation's secret key, so two installations' sign-in pages share no file and no name. Every file under
  /static/ needs a signed-in session.
- No file the browser receives carries the developers' notes: every JavaScript and CSS file is served without its
  comments (`comment_strip.py`), only licence notices kept, and the pages' notes are template comments, never sent.

### Passkeys and the fresh check
- **Passkeys (WebAuthn / FIDO2)** where the sign-in check is Passkey (Security → Sign-in check, one setting
  for sign-in and the fresh check, `signin_check.py`; by default a public installation with Caddy in front for a
  domain): at sign-in they replace the authenticator code, and each person registers two before anything else opens.
  Changing the sign-in check asks for a confirmation every time, so with passkeys in force a stolen session cannot
  switch back to codes without a passkey; passkeys can be chosen only by an administrator on the site's host name
  over HTTPS who has their own two, so nobody is locked out. `SIGNIN_CHECK` in `.env` wins over the page (the way
  back from the server). A passkey is bound to
  the site's real address by the browser, so a look-alike site that relays a password and a code in real time
  (adversary in the middle) cannot relay a passkey. Looking Glass keeps only public keys and counters
  (`data/passkeys.json`, mode 600): a stolen copy lets nobody sign in. User verification (a PIN or biometric on the
  device) is required.
- **A fresh check before high-value actions**, on every installation, against malware riding a signed-in browser:
  a passkey where passkeys are in force, otherwise a fresh authenticator code. One check covers 10 minutes; changes
  to accounts, roles, sign-up links, connectors, passkeys, the sign-in check and updating Looking Glass ask every time, and that confirmation is used once, for
  that one request. The list of actions is one table on the server (`stepup.py`), checked before every request, so
  no page can forget it. Confirmations, failures and refusals are in the audit log, and wrong codes count towards
  the sign-in lock. A change the account may not make at all (a Settings change without the Settings permission) is
  refused straight away, without asking it to confirm first. This is done only where the permission a change needs is
  certain, so a permitted change is never let through without the check.
- **An internal installation that is reached from outside.** When an installation set to `local` or `private` sees
  sign-ins from public internet addresses, the administrators' bell says so: it is reachable from outside (a port
  forward, a proxy) but checks people with codes a look-alike site can relay. Close it off, or make it a public
  installation with Caddy in front for a domain and the sign-in check set to Passkey.
- **Your bell when a passkey changes.** When a passkey is added to or removed from your account, other than the first
  two you register right after signing in, your own bell says so for 7 days, with its name and when. Only you see it;
  the audit log records it too.
- **What a passkey does not cover, and what to do about it.**
  - *Your own browser.* A malicious browser extension, or a script running inside your own browser, can intercept a
    passkey request. No website can stop that. Looking Glass's Content-Security-Policy blocks scripts injected into
    its pages from elsewhere, but not an extension. Use a browser profile with no extensions for administering
    Looking Glass.
  - *Your own computer.* Malware on the computer can misuse a passkey manager that syncs passkeys to the cloud. Prefer
    a hardware security key, or a passkey kept on one device only. Where the sign-in check is Passkey, every account
    registers two, so one of them can be a hardware key.
  - *Adding a passkey to someone else's account.* Once an account has its first two passkeys, adding or removing one
    asks for the fresh check every time. The owner's bell says so, and the change is in the audit log. There is no SMS
    or other weaker way back in. The remaining gap: whoever holds an account's password and its authenticator code
    can register passkeys on an account that has none yet. So new accounts should register theirs straight away.
  - *Look-alike sites.* A passkey works only for the host name it was made on. Looking Glass checks the exact host
    name and origin of every passkey sign-in and registration. There is no sign-in by device code, so a message asking
    you to "update your passkey" on another site cannot be used to sign in here.

### Forgot password
- **Use my authenticator:** user name + a code from the app + **one recovery code** + a new password. Both are needed,
  so a stolen phone alone is not enough.
- **Ask an administrator:** the request appears in Admin → Users ("Password reset requested", with the address,
  location and browser it came from) for 7 days; an older request is no longer shown, and the person asks again. The
  administrator clicks **Allow password reset**; for 24 hours the user can then set a new password with the
  authenticator code alone.
- The answers never reveal whether a name exists. Every reset ends the account's sessions, and is audited.

### Roles and permissions
Permissions are fixed; roles are sets of them, edited by an administrator in Admin → Roles & permissions (custom roles
can be added; roles in use cannot be removed; `admin` always has everything).

| Permission | Allows |
|---|---|
| `view` | see both platforms; real addresses, network and host names masked unless `unmasked` |
| `unmasked` | see real IP addresses, network names and host names |
| `export` | download CSV files and complete lists |
| `malpedia` | look up malware families and samples on Malpedia |
| `settings` | change Settings (country, constituency) |
| `users` | manage accounts, roles and sessions |
| `audit` | the Audit portal, read only: the audit log by tab, dashboard and control checks, access review, integrity, evidence exports |

Default roles (described on the admin page too):
- **external** (`view`): people outside the security team, such as partners or visitors. They see both platforms with IP
  addresses, network names and host names always masked, cannot switch masking off (no Demo buttons at all), and cannot
  export, use Malpedia or change anything. New accounts start here until an administrator chooses their role.
- **analyst** (`view`, `unmasked`, `export`, `malpedia`): CSIRT analysts. All data unmasked for analysis, exports,
  Malpedia, and the Demo switch for presentations. No Settings, no account management.
- **auditor** (`audit`, fixed): the Audit portal only, read only; never the platforms or host data. Its permission
  cannot be changed by anyone, so what an auditor may do never depends on the people being audited.
- **admin** (all): everything, including Settings, accounts, roles and permissions, sessions and the audit log.

Permanent roles (`auth.FIXED_ROLES`): management, Researcher/TI (researcher or threat intelligence analyst), advisor, auditor and external keep exactly their permissions and
cannot be removed; admin always has every permission. Exclusive permissions (`auth.EXCLUSIVE_PERMS`): *management*,
*definitions*, *advisory* and *users* belong to their own role (and admin) only. Both are enforced on the server when
roles are loaded and saved; the Roles page shows them locked.

(The lowest role was called "viewer" before 2026-11-07; existing roles and accounts were renamed automatically.)

**Masking** shows no part of an IP address: every address becomes an opaque label such as `Host 3f9a2c41b07e`, also
inside URLs and banners (`host_label.py`). The label is an HMAC of the address under the server's `REF_SECRET`: the
same address always gets the same label on one server, so a viewer can follow one host across the screens and
"analyse this host" still works, but the address cannot be read or computed back from the label without the
server's secret. (Earlier versions kept two of the four parts, `x.161.x.34`; in a constituency of a few address
blocks, with the network alias, region and port next to it, that left too few candidates.) Network names become
aliases (Telco 1, Bank 2...) and host names are removed. A network missing from the network list gets its own alias,
"Unlisted network" and a tag that is a keyed hash of its AS number under the same secret, so a masked viewer can tell
two such networks apart and filter on one, but cannot read the AS number from the alias. A record without a network is
"Unknown network", never an alias. Set `REF_SECRET` in `.env` (the installer does) so labels
stay the same across restarts.
A report's own fields (the "specific fields" in a details window) are shown to masked viewers only when they are on an
allowlist of technical details (protocol, software, versions, ciphers, capability flags; `masked_fields.py`), and even
those values have host names, addresses, e-mail addresses, dates and long IDs masked. Every other field is hidden:
system and workstation names, DNS and LDAP names, MAC addresses, user names, descriptions, locations, keys,
fingerprints, serials and banners. A field a report adds later stays hidden until it is added to the allowlist. How
each report field is treated, class by class: [Report fields: three classes](#report-fields-three-classes).
Everything is enforced on the server: an external account gets masked data even if the address asks for `demo=0`, and exports,
Malpedia, Settings and the admin APIs answer 403 without the permission.

**What researchers see (a deliberate rule, decided 2026-11-12 after the external review).** Researchers study threats,
so they get the threat data itself; what they never get is who the constituents are.
- **Never a constituent's IP address.** Addresses are masked everywhere researchers look, also inside report values.
- **Network names and AS numbers, as they are.** Researchers keep the network registry correct (AS number, name,
  country, how many records), so they see it unmasked. A network is not a host: no address or host name comes with it.
- **Report data as reported:** service banners and the product, vendor and version taken from them (with a host's own
  name, address or e-mail inside them masked, since 2026-11-13); bot URLs, user
  agents, DNS look-ups and SNI values in Intel gathered; patterns, including those only one or a few hosts carry. IP
  addresses inside these values are masked (in Intel gathered's threat values as `x.161.x.34`, found by the one
  address finder every masker shares, `ip_find.py`); nothing else in them is removed, because it is the intelligence
  the research depends on. **The one exception: the C2 domain itself** (the contacted host, `http_host`, in the
  sinkhole and event report types listed under [Report fields](#report-fields-three-classes)) is shown as reported,
  because researchers need the C2 servers for their analysis; a C2 server is the threat's side, never a constituent's
  host. A value that is or holds an address is not shown, and in every other report type `http_host` stays masked. (A Spam URL record has no C2: its constituent is the spam relay
  that sent the message, and the host of a link in the spam is a "Spam link host", masked when it is in the
  constituency.) Management sees no C2 host: it decides on numbers, so the
  Executive portal lists each C2 / sinkhole domain by its name, so the executive can tell what the devices call; a C2 host that is, or holds, an IP address is never shown and reads "IP address 1, 2…", also when the name spells the address (ec2-203-0-113-7.compute.amazonaws.com, an IPv6 address with dashes, a decimal or hex number) (decided 2026-11-13; before, every domain was numbered, which made no sense to the executives). A pattern fewer than 5 hosts carry is shown
  without a lasting code to external viewers and in demo mode (`small_codes.py`), so it cannot be followed back to a host
  over time there; researchers get its code (the CSIRT's choice of 2026-12-10: a small code can be followed day to day).
- **Team notes and free text** (what people write, not what reports contain) mask more: host names, IP addresses,
  e-mail addresses, dates and long IDs (`hostmask.py`).
The difference is intended: report data is threat intelligence, notes are analysts' own text and may name a
constituent. External viewers and demo mode get the same product, vendor and version lines as researchers; these are
software names (for example "nginx 1.18", "Cisco IOS 15.2"), and a device that puts its own host name there is rare.

### Admin page (Admin button in the top bar)
- **Users:** user name, full name, organisation, email, country; status; role; MFA and recovery codes left; when, where
  (address and location) and with which browser the account registered and last signed in; open sessions. Actions:
  approve (with a role), change role, revoke, restore, allow password reset, reset authenticator (the user sets it up
  again at the next sign-in and needs approval again), reset passkeys (removes them and ends the person's sessions; they
  register new ones at their next sign-in), kick (end all sessions), delete. An administrator cannot revoke,
  delete or reset their own account, and the last administrator cannot be removed or demoted. A sign-up link is shown
  once and can be revoked until it is used.
- **Sessions:** every live session with user, address, location, browser, start and last activity; **End session**.
- **Audit log:** searchable; sign-ins and failures, lockouts, registrations, approvals, role and permission changes,
  revocations, kicks, session misuse, sessions ended by the idle timeout or the maximum age, password resets,
  recovery-code use and Settings changes, each with time, account, address, location and browser. Stored in `data/audit.log` (mode 600). **Tamper evident:** each entry
  carries the SHA-256 of the entry before it (`audit_chain.py`); changing, inserting or removing an entry breaks the
  chain, and `data/audit.head` (newest link and entry count) catches entries cut from the end. **Retention:** at
  `AUDIT_ROTATE_MB` the file is compressed into `data/audit_archive/` and kept `AUDIT_RETENTION_DAYS` (default 400);
  the last link of every archive removed by the retention is noted, so the check still covers what is left. Read in the
  Audit portal (`audit_portal.py`): tabs per kind of event, dashboard, 15 control checks (evidence, no pass or fail),
  access review, Verify, and evidence exports (CSV, PDF report with the head), each check and export itself audited.
  Self-test entries stay in the chain and keep their own event's tab, hidden until *Include self-test events* is
  ticked; the System and self-test tab lists all of them. The Sender check's Quarantined e-mail PDF and CSV
  (permission `audit`) are evidence exports like the others: each one is an audit entry and sealed like every
  download. Settings → Workers → Reports not loaded (permission `settings`) reads file names and sizes only, never a
  file's content, and writes nothing to the pipeline's folders; its CSV is logged and sealed the same way.
  The chain proves integrity against later editing of the file; someone with full control of the server could still
  rewrite the whole chain. Against that, the auditor takes the **proof package** (`audit_proof.py`): the log's files
  as stored, their SHA-256s and an independent verifier (`audit_verifier.py`, standard library only) to run on their
  own computer, and keeps its head (hash@entry) outside the server. At the next audit the earlier head must still be
  at its entry number (`--earlier`, or the portal's comparison); a rewrite cannot keep it there. The full logic:
  [How the audit log proves itself](AUDIT_LOG_PROOF.md).
  Entries written before the chain existed (older versions) are **sealed** once: their count, time span and SHA-256 go
  to `data/audit.seal`, and the seal is recorded in the chain. Changing them afterwards is detected; nothing can prove
  they were unchanged before the seal, and the evidence says so.
  The control checks (LG-01…LG-15) are mapped to NIST SP 800-53 Rev. 5, Release 5.2.0 (titles read from NIST's OSCAL
  catalog): IA-2(1), IA-2(2), AC-2, AC-2(3), AC-2(7), AC-5, AC-6(5), AC-6(9), AC-7, AC-12, SC-23, SC-8, SC-8(1), AU-2,
  AU-3, AU-6, AU-8, AU-9, AU-9(3), AU-9(4), AU-11, AU-12. Through CIS's official mapping each check also lists the
  CIS Controls v8.1 safeguards related to those NIST controls, exactly as CIS publishes them, and beside each Looking
  Glass's own reading, labelled as ours: backed, related or not backed with the reason (for example LG-10 → 3.11
  encryption at rest: not backed, Looking Glass does not encrypt its data at rest). One table holds the reading
  (`control_map.py`: BACKED, NOT_BACKED). The CIS Controls are used here as a map, to guide Looking Glass's security and make the auditor's work easier. They are voluntary best practice, not a law or a requirement, and CIS issues no certificate for meeting them: organisations measure themselves with CIS's free Self Assessment Tool (CSAT) or with an auditor, and those that need a formal certificate usually go for ISO 27001 or SOC 2, with the CIS Controls as a guide.
- **Data access logging:** every export, and every view of host-level data (the map's events, the services page's
  records, one host's activity, the hosts behind a figure, a record's details, an analysis), is an audit entry with
  who, when, from where and what, every filter of the view included; hosts appear by their reference, never their
  address (`data_access.py`; `DATA_ACCESS_LOG=0` turns view logging off).
- **Roles & permissions:** the matrix above, editable.

**Location** is "This computer", "Local network" or "Internet". Addresses are never sent to an online service; to add
country and city, install the `maxminddb` package and put a GeoLite2-City database at `data/GeoLite2-City.mmdb`.

### Command line (server)
`manage/manage_users.py` creates and repairs accounts without the web pages (for example if every administrator is
locked out): `add NAME [--admin]`, `passwd`, `mfa`, `role`, `remove`, `list`. Accounts it creates are active at once.

### Pipeline settings from the web app (Settings → Workers)
The web app never writes the pipeline's files: a change is a request in its own `data/pipeline_requests/`, which the
pipeline checks again and applies at its next run. Requests may only make the pipeline **stricter** on their own. One
that weakens it (the sender check lowered or another expected signer, the mail server's certificate check off, the
API given up for the mailbox, an unzip limit loosened, the quarantine kept for fewer days, a new Shadowserver API key,
a held-back report released) is held
until someone confirms it on the server, on the pipeline's
account (`./confirm_request.sh <id>` in the pipeline's folder). The confirmation lives in the pipeline's folder, which
the hardened web service cannot write, and is bound to the request's SHA-256, so a request changed afterwards is
refused; unconfirmed ones are refused after 7 days. The confirmation screen and the pipeline's log print every field
of a request with its control characters removed, and a malformed request cannot be confirmed, so a forged request
cannot redraw the screen to look harmless; what is shown is read once and is exactly what is hashed. Nothing in the
web app's request folder is trusted: it and its `done/` are never followed through a symlink, a request must be a
plain file, results carry a fixed list of fields and are never named after an id a refused file claims (so a forged
"result" cannot become a confirmation), and each change is judged by what its value means to the pipeline. So a bug in the web app or a takeover of its account cannot use
this route to switch the pipeline's checks off or reach the mailbox password. Every value must be one line, with no
control characters (refused otherwise, at the request and again by the pipeline), and the pipeline and the platform
read `.env` strictly line by line, so a value can never read back as a second setting.

### Connectors (Settings → Connectors)
Outbound only, to the CSIRT's own OpenCTI or MISP. Only administrators set one up, every change asks for a passkey or
code, and a target is saved only after its test passed. Every connection is HTTPS with the certificate checked, to an
address looked up once; this computer, link-local and cloud metadata addresses are refused, and no redirect is
followed. Keys are stored encrypted (AES-GCM under `CONNECTOR_KEY_SECRET`) and never sent back to the page. Only
Looking Glass's own analysis goes out, with the devices as victims, never Shadowserver's raw rows, findings or notes;
every send is in the audit log and on the Audit portal's Data sent out tab. Details:
[Connecting OpenCTI and MISP](CONNECTORS.md).

### Why TOTP, and what about OAuth / single sign-on
TOTP is built in: it is free, works offline and no outside service sees your sign-ins. If your staff already have
central accounts, single sign-on through OpenID Connect is the next step: Microsoft Entra ID or Google Workspace (MFA
and leavers managed centrally), or a self-hosted Keycloak or Authentik. The login is a separate module (`auth.py`), so
an OpenID Connect provider can be added later. Where the sign-in check is Passkey (recommended on installations open
to the internet), passkeys are required on top of it (above).

## 2. Session hijacking defences

- **Server-side sessions.**
  - The browser holds only a random 256-bit ID.
  - The server stores its SHA-256 hash in `data/sessions.json` (mode 600), so a copy of that file can't be replayed.
  - Sessions survive a service restart.
- **New ID at every login**, so an attacker can't plant a known ID beforehand (session fixation).
- **Cookie flags:**
  - `HttpOnly`: scripts can't read the cookie.
  - `SameSite=Strict`: the cookie isn't sent on cross-site requests.
  - `Path=/`.
  - Over HTTPS: `Secure` and the `__Host-` prefix.
- **Bound to the device.** A session works only from the address and browser it was created on. Any other use ends the session for everyone holding it, and is logged as "Session of NAME ended: used from another …".
- **Device-bound sessions (DBSC).** Where the browser supports it (Chrome on Windows with a security chip, the TPM),
  the session is also tied to a key the browser makes for it and keeps in that chip, where it cannot be copied off
  the computer. Looking Glass keeps only the public half, with the session; no e-mail and no certificate is involved.
  Every request then needs a short-lived bound cookie (10 minutes by default) that names the address it was issued
  to, and only the browser holding the key can renew it, by signing a fresh challenge. A stolen session cookie is
  refused even from the same address (an office network or the same Wi-Fi), and a renewal signed with any other key
  is refused and written down. When such a session moves to another address (Wi-Fi to mobile data), the device's
  signature carries it over and the move is written down; without it, the request is refused. Browsers without DBSC,
  phones included, keep the binding described just above, unchanged. Limits: malware running on the person's own
  computer can still act through their browser, and the standard is an early draft (W3C, November 2026).
  Settings: `DBSC`, `DBSC_REQUIRE_ROLES`, `DBSC_BOUND_MINUTES` ([Configuration](CONFIGURATION.md)).
- **Timeouts:** a normal session is a browser-session cookie (gone when the browser closes) that ends after
  `SESSION_IDLE_MINUTES` without use (default 60) and after `SESSION_MAX_HOURS` (default 12).
- **Stay signed in for 5 days** (checkbox on the sign-in form): a 5-day cookie, capped at 5 days whatever the settings.
  It keeps every other protection (bound to address and browser, server-side, HttpOnly, Secure, SameSite=Strict),
  and adds two: the session ID is **replaced every 12 hours**, so a copied cookie stops working on its own; and once
  the sign-in is **older than 12 hours, changes need a fresh sign-in** (admin actions and Settings answer "sign in
  again"), while viewing continues. Admin → Sessions shows each session's type and expiry, and can end any of them.
- **Logout** is a button (`POST /logout`) and ends the session on the server. A link can't log you out, and neither
  can another site: the form must carry the session's own CSRF token, or the session stays and the browser goes back to
  the home page.
- **Password changes and removed accounts** end that account's sessions immediately.
- **No plain-HTTP logins from other computers**, unless `ALLOW_INSECURE_REMOTE_LOGIN=1`, so passwords and cookies aren't sent in clear over the network.
- **Script injection, the main way cookies are stolen, is contained:** strict CSP (nonce, no eval, no inline handlers), all report data inserted as text, and `HttpOnly` cookies.
- **No WebAssembly either, on purpose.** The CSP has no `wasm-unsafe-eval`, so no page can compile WebAssembly: code
  that someone managed to put on a page could not run hidden, fast binary code, and the browser's WebAssembly engine
  (where exploited browser bugs have been found) stays out of reach. The map's library (deck.gl) tries WebAssembly for
  optional extras the map does not use, so the browser's developer tools show a few *Content Security Policy* entries
  in the Issues panel ("WebAssembly compilation ... blocked") on the map pages. They are expected; every map feature
  works without it. Do not add `wasm-unsafe-eval` to make them go away.
- **`Cache-Control: no-store`** on the API, the login page and Settings, so data doesn't stay in browser or proxy caches.

### Service hardening
- **systemd sandbox:** `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=read-only`, writable only `data/`,
  `PrivateTmp`, `UMask=0077` and more. Check it with `systemd-analyze security looking-glass`.
- **Request limits:** request line, number of header fields and field size (gunicorn), and a 64 KB body limit.
- **Slow connections:** on every installation other computers can reach (`private` and `public`), Caddy is in front.
  It reads each request in full under strict time limits (its headers within 10 seconds) before Looking Glass sees
  it, and holds each address to 100 connections at once, so a few deliberately slow connections, from the internet
  or from inside, cannot hold Looking Glass up. Looking Glass itself listens on `127.0.0.1` only.
- **Error answers:** an answer shows an error's words only when Looking Glass wrote them for the reader; a library's
  or Python's own text gets a fixed message, and the detail goes to the service's log or the audit.
- **Separate database accounts:** the platform reads with a read-only MongoDB account; the pipeline has its own
  account limited to its database, with a role of its own (`lookingglass_pipeline_on_<database>`) that can read,
  add, change and delete rows and create collections and indexes, but not drop or rename them (MongoDB's `readWrite`
  could), so code run inside the pipeline cannot wipe every report at once. An installation made earlier gives its
  account that role once, in the database folder: `sudo cat /etc/looking-glass/mongo-admin.env |
  ./create_pipeline_db_user.py --update-rights`. The administrator account is kept root-only in
  `/etc/looking-glass/`, and its sign-in check (`store_mongo_admin.sh --check`) uses TLS and the same rules as the
  pipeline.
- **Report intake:** unpacking limits against oversized or malicious archives (a zip encrypted with a password is
  refused and quarantined), report names checked before they become collections, one run at a time
  (`.pipeline.lock`), and an optional DKIM check of every report e-mail, with blocking and quarantine. With blocking on
  and the check unable to run, no e-mail is read that run. With the check on (record only or blocking), an e-mail
  neither validly signed by the expected signer nor sent From its domain (unsigned mail, or a forged signature of the
  expected domain beside another domain's valid one, among it) is not treated as a report: it is quarantined, nothing
  from it is loaded, its links are never fetched, and its attachments are recorded by name, size and SHA-256, with a
  weak algorithm or key (rsa-sha1, an RSA key under 1024 bits) stated. A report From the expected domain that a mail
  gateway or forwarder signed again is treated like any report that did not pass (loaded with record only, held back
  with blocking on), and the bell names who re-signed it and which of the two happened.
  A quarantined e-mail's attachments are kept in its folder's `files/` subfolder, and only an administrator's release
  (Settings → Workers, confirmed on the server) releases a held-back e-mail: one carrying a file named `RELEASE`,
  `meta.json` or another name the quarantine reserves is never released, and the page, the release request and
  `mail_auth.py release <id>` say why. The quarantine keeps every e-mail's files for `QUARANTINE_KEEP_DAYS` days (10 by
  default), then purges them at the start of every run and keeps the record (a folder that cannot be removed is not
  marked purged and is tried again; a confirmed release is taken first); shortening that time is a weakening
  request and waits for the confirmation on the server. A row that cannot be read as CSV is counted and the rest of
  its file loads; a file that stops the loader even on its own is moved to `quarantine/loader/` with its reason. A run that leaves a
  report, a file or rows out fails (exit code 1), and the administrators' bell and Settings → Task monitor say what was
  not loaded, so no report goes missing without a word.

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

After installing or updating, check that every protection is in place on your own server:
```bash
LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py
../database/check.sh
```
- The first is the security self-test: it checks the protections against the running service (sign-in, MFA, sessions,
  roles and permissions, administration, the audit log, password reset, request and browser protections). It creates
  and removes its own self-test accounts, signs in and out, and writes audit entries; it changes none of your data. It
  leaves about 10 failed sign-ins from this computer in the lockout counter, so leave a few minutes before running it
  again. It reaches the API with the local automation key (`data/automation.key`, mode 600, accepted from this
  computer only). It refuses to run without `LG_LIVE_RETEST=1`, so no stray run or other tool can start it by
  accident. The go-live check runs it after each update with the maintainer's approval, as a named step, and sets the
  switch for it.
- The second checks the pipeline's setup (MongoDB, its sign-in and indexes, the data folders, the mailbox), read only.
- The full test suite (`tests/run_all_checks.sh`) runs only on a test system with made-up data, never on your live
  server ([OPERATIONS.md, Checking your installation](OPERATIONS.md#checking-your-installation)).

**Logs:**
```bash
journalctl -u looking-glass
```
They record sign-ins, failed sign-ins and lockouts; sessions ended because they were used from another address or
browser; recovery-code use; and settings changes. The audit log (Audit portal) records who did what, and how to prove
it was not changed is in [How the audit log proves itself](AUDIT_LOG_PROOF.md).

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

1. **Acknowledged** within 5 working days, in the private report (or by e-mail, for a report sent by e-mail).
2. **Assessed** within 14 days: whether it is a vulnerability, which versions it affects and how severe it is (CVSS).
   You are told the outcome and the reason.
3. **Fixed** on the latest version: critical or high severity within 30 days, medium within 60 days, low within 90
   days. When a fix takes longer, you are told why and when to expect it.
4. **Released and disclosed together:** the fix ships in a release whose CHANGELOG has a *Security* entry, and the
   GitHub security advisory is published with it, with a CVE when one applies. Details stay private until the fix is
   out, unless we agree otherwise.

Please give us the time above before disclosing it yourself.

### Credit

Reporters are credited by the name or handle they choose, in the release's CHANGELOG entry and in the security
advisory, unless they ask not to be. Reports that turn out not to be vulnerabilities are answered too, but not listed.

### Report fields: three classes

Every field a Shadowserver report carries is in one of three classes (`field_classes.py`; the list with each field's
value source is checked by `tests/check_never_mask.py` and, against the demo data, `tests/check_field_classes.py`).
The class decides what a masked viewer (researchers, advisors, management, external accounts, demo mode) sees:

- **NEVER-MASK: shown as reported.** Fields whose values are a closed vocabulary or the geolocation and routing of the
  address, never text a device sends. A value is hidden only when it is literally an address (every spelling the masker
  knows) or an e-mail address, never because it is dotted, hyphenated or unfamiliar. Shape rules on top: in a port
  field anything that is not 1 to 5 digits is hidden; in an AS number field anything that is not digits; in a country
  field anything that is not two letters; in a NAICS field anything that is not digits. The fields, by group:
  - **places and sectors:** country, region and city of the source and the destination, sector, device sector and
    NAICS code;
  - **threat names and tags:** infection, family, tag, severity, the report's own source and feed names, the
    application and device type labels;
  - **protocol and certificate flags and codes:** the protocol, the ciphers, versions, algorithms and the yes/no flags a
    service answers with, certificate validity, length and self-signed flags, status and error codes, message and
    packet types;
  - **ports and AS numbers:** every port field and every AS number field;
  - **CVE and ATT&CK ids:** vulnerability ids, classes, scores and severities, ATT&CK tactic and technique ids.
- **HOST-IDENTITY: masked as a whole.** Fields that name one host or device: host names, URLs, certificate subjects,
  hardware addresses, banners, accounts and the like. The whole value is masked for every masked viewer.
- **FREE-TEXT: masked by the rules.** Everything else a report writes in its own words. For researchers the rules mask
  addresses in every spelling, host names after a host word, numbered and fully qualified names, e-mail addresses and
  IDs, and leave the rest; plain machine names written in such text (for example FINANCE-WS or reception) are shown to
  researchers by design (the maintainer's decision), since they say how critical a device is without saying where it
  is. Free-text names are researcher-only: for advisors, management, external accounts and demo mode, report free
  text is hidden.

**The C2 domain, per report type (the maintainer's decision).** In the sinkhole and event report types whose
`http_host` is the domain a bot asked for (`event4_sinkhole_http`, `event4_sinkhole_http_referer`,
`event4_microsoft_sinkhole_http`, `event6_sinkhole_http`, `event6_sinkhole_http_referer`) it is shown as reported to
researchers and management, unless it is or holds an address. In demo mode it is masked for every account,
management and admins too. In every other report type it is HOST-IDENTITY and masked. A new report type is masked
until it is listed.

**Staff text (the maintainer's decision).** Text people write in Looking Glass (notes, notification texts, finding
titles, texts and replies, advisories) is shown as typed to roles that see hosts and to advisors, masked by the rules
for researchers and management, and hidden for external accounts and demo mode (`findings.staff_text_mode`).

**Known limits.** A dotted name in a never-mask field is shown, as is a machine-name-shaped value or a plain word
there: the rule hides only addresses and e-mail addresses in these fields. An address written as a bare decimal number
or a 0x code is not detected in this release ([Numbers in report text](#numbers-in-report-text)).

**What a masked viewer never sees in a never-mask field.** A value is hidden when it holds:
- an address in any spelling the masker knows (dotted, dashed, IPv6, IPv4-mapped), including a reverse-lookup name
  (a documentation address written backwards with .in-addr.arpa after it, or a name ending in .ip6.arpa) and an IPv6 address written with dashes
  (2001-db8--7);
- a hardware address: six pairs (00:1a:2b:3c:4d:5e), dotted groups (001a.2b3c.4d5e) or six short groups
  (0:1a:2b:3c:4d:5e);
- an e-mail address in any form: an @ (or a full-width one) followed by a name, so user@localhost, user@example and
  addresses in any script are hidden too.

**Accepted limits: these are shown as reported.**
- Twelve hex digits with no separator, or as two groups of six (001a2b-3c4d5e): read as an id, not a hardware address.
- 32 hex digits: read as an MD5 hash, not an IPv6 address.
- Two or three dotted numbers (192.519, 192.0.519): read as a version; every HTTP version and server version looks
  like this (1.1, 2.0, 10.0.19045).

**The data guard.** `tests/check_field_classes.py` and `tests/check_never_mask.py` check the database itself. They
fail the day a never-mask field (nested values included) holds twelve hex digits, 32 hex digits, an address, an
e-mail address or a dotted name, and no field named for a hash or a fingerprint may be a never-mask field. The city
fields (`src_city`, `city`, `dst_city`) are shown as reported and checked too: a value that is an address, an e-mail
address, a dotted host name with a real top-level domain (pc17.example.org) or holds a digit (pc17, FILESRV01) fails,
while real place names with dots or hyphens pass (Washington D.C., St.Petersburg, Sekondi-Takoradi, Aix-en-Provence);
so does a city field with more distinct values than `LG_CITY_GUARD_MAX` (default 2,000,
[CONFIGURATION.md](CONFIGURATION.md#advanced)).
- **Two modes.** On the frozen demo data these checks are hard: a finding fails them. On any other database they only
  report: one line says "data guard: report-only, database is not the frozen demo, N trips", and the findings are
  counted per field and shape, never a value. The made-up test records and planted cases inside the checks fail
  everywhere.
- **Release runs** set `LG_DATA_GUARD_REQUIRE=hard`: a check that did not run hard (the database was not the frozen
  demo) then fails instead of reporting.
- **The results files.** `LG_DATA_GUARD_OUT` is a folder, not a file (the suite's output folder). Each data check
  writes its counts (field, shape, count; never a value) to its own file `data_guard_<check>.json` inside it, for
  example `data_guard_check_field_classes.json`. Without `LG_DATA_GUARD_OUT`, the files go to the system's temporary
  folder; never to `data/`.
- **The bell.** When the go-live check finds a never-mask field holding address- or e-mail-shaped values, it writes
  its report to `data/data_guard_report.json`, and administrators (permission *settings*) get one HIGH bell item per
  field: "A never-mask field holds address- or e-mail-shaped values (N in field). They are hidden from masked roles,
  but the field should be reviewed." It names the field and the count, never a value, and is not shown in demo mode.
  An administrator can dismiss it from the bell for their own account only (not audited, like every system alert); it
  comes back if a later data check reports something different for that field.

### Numbers in report text

Bare numbers are not read as addresses (the maintainer's decision for this release). A decimal number (an uptime, a
byte count, a time) or a 32-bit hexadecimal number (a Windows status code such as 0xC0000201) in report text is shown
as it is, in every mode, unless it stands in a host's place (after `://`, after `@`, after `host=` and the like) or in
a field that holds one host. The evidence: a sample of the newest records of every report type held no such number
that was an address, while many such numbers were times, counters and sizes that the earlier rule hid. Dotted IPv4
addresses, IPv6 addresses in every spelling, IPv4-mapped addresses, hardware (MAC) addresses and e-mail addresses stay
masked as before. A data check (`tests/check_bare_numbers.py`) compares the numbers in report text with the addresses
the same reports hold, and fails if one ever matches.

### AS-number-only mode: the address ranges

In AS-number-only mode, numbers and status codes are masked only where they are in every mode: in a host's place or in
a field that holds one host ([Numbers in report text](#numbers-in-report-text)). The ranges your AS numbers announce
and the ranges you add on Settings are kept and shown to administrators, and do not change what is masked in this
release.

The address ranges table comes only from the signed report feed (the same signature, serial and date checks as the
rest of the feed) or from the copy shipped with the release, which the release's code pins by its SHA-256. Its shape
is checked before use: valid AS numbers, prefixes in canonical form no shorter than /8 (IPv4) or /19 (IPv6), at most
32,768 prefixes per AS number, 170,000 prefixes and 3,000,000 bytes in all, which fits inside the feed's 4,000,000-byte
cap. The table has its own age limit of 14 days. Only the entries for your own AS numbers are used, and only to decide
masking: the table is never shown to a masked viewer, written to a log or included in an export, and no network
alias depends on it. Installations make no outside contact for it.

### Signed report feed

A downloaded report feed is taken only when all of these hold; otherwise the map in use stays and the administrators'
bell says why:

- its signature (`ssh-keygen -Y verify`, namespace `lg-report-feed`) is good for a public key listed in the code;
- its serial is higher than the one in use (never lower than the serial of the copy shipped with the release);
- its generated time is no more than 10 minutes in the future, no more than 90 days old, and not earlier than the
  feed in use.

The signature is checked over the exact bytes before anything in the feed is read. The list of trusted keys is part
of the code: nothing in `data/` is read as a key. The feed signing key signs feeds only; a release or tag signed with
it is refused by the code check and the update. A key change ships in a release that lists both keys for a while; a
key removed from the code is refused after the update. Settings: [CONFIGURATION.md, The report feed](CONFIGURATION.md#the-report-feed).

### The sandbox self-check

Every Looking Glass service checks its own sandbox from inside, each time it starts: the web service, the
unusual-activity worker, the connectors worker and the update helper. Each one tries to:

- list the home folder's `.ssh` folder;
- open a file of the home folder for reading (`.profile`, `.bashrc`, `.bash_history`);
- open the database pipeline's `.env` for reading, and list its `env_backups/` and `secrets/` folders;
- create a file in the platform's code folder (not the update helper, whose task is to install the code).

Each attempt must be refused. A file is only opened and closed again, a folder is only opened as a folder: nothing is
read, and nothing found is written down but the item's name and the error's name. The result goes to
`data/sandbox_selfcheck.json` (readable by the service's user only), one entry per service, with the time, the unit's
name and the build it ran. So on every start each service proves that it cannot read the home's secrets or the
pipeline's secrets and cannot change its own code. The check takes at most a few seconds and never holds up the start.

When an attempt is not refused, administrators see it in the bell, with what could be reached and the fix. The update
helper's unit also hides the pipeline's `.env`, `env_backups/` and `secrets/` (it installs code and reads none of them).

### Organisational patterns: what a researcher sees, and known limits

Researchers see organisational patterns as counts only: never an address, a host field or a label for one address.
Every count is 5 or more, or reads "fewer than 5"; a network is named only with 5 or more hosts. When a pattern's
hosts outside the named networks number 1 to 4, its total reads "N or more" (for example "10 or more"), so the rest
cannot be worked out by subtracting the named networks from the total. A drill-down lists, and lets a researcher tick,
only the issues 5 or more of the pattern's hosts carry; when the ticked issues leave fewer than 5 hosts, the answer is
"fewer than 5" and nothing else. An analyst's view of these pages, with addresses, is in the data-access log.

**Known limits.** Differencing by ticks is not prevented: a pattern of 12 hosts that reads 11 with one issue ticked
tells a researcher that exactly one host lacks that issue. The researcher learns nothing more about that host (no
address, network or other issue of it), and every count stays at the floor of 5 or above. The same holds across days:
repeated narrow questions on different days are not prevented. This is an accepted remaining risk.

## 7. The project's secrets and credentials

This section is about the project's own secrets: the keys and accounts that make and publish Looking Glass. The
secrets of an installation (its `.env` files, its keys in `data/`) belong to the CSIRT that runs it and are covered in
sections 1 to 4 and in [OPERATIONS.md](OPERATIONS.md).

This policy applies from 2026-12-09. Where a line below says "must", it is a requirement the maintainer is bound to;
it is not a statement that each requirement has already been checked.

**General rules.**

- A project secret must never be in the repository, in a release, in the documentation or in an issue. GitHub secret
  scanning and push protection are on for the repository (checked through GitHub's API on 2026-12-09) and must stay
  on, and every release is scanned for secrets before it is
  published ([For reviewers](REVIEWERS.md)).
- GitHub's checks use no secret at all: the workflow runs with a read-only token and reads no stored secret.
- Every project secret is held by the maintainer only (see [Governance, Access to sensitive
  resources](GOVERNANCE.md#access-to-sensitive-resources)). A secret must not be shared with a contributor, a service
  or a tool that does not need it.
- Two-factor sign-in is on for each of these accounts: GitHub, Read the Docs, Cloudflare, the mail provider's
  account for the project's addresses, the domain's registrar (which also hosts its DNS) and the video channel's
  account (confirmed by the maintainer, 2026-12-09; this is the maintainer's confirmation, not something the project
  checked) and must stay on. The OpenSSF Best Practices sign-in is not covered by that confirmation: it must have
  two-factor sign-in switched on.
- Every access token must have the smallest scope that does the job and an expiry date.
- Every secret must be reviewed once a year, with the yearly access review: who holds it, whether it is still needed,
  and whether it should be replaced. First review: by 2027-12-09. A secret must be replaced at once when it may have
  leaked, when a device that held it is lost or replaced without being wiped, or when someone who had access no longer
  should.
- A leak, or a suspected one, is handled as a vulnerability (section 6): fixed first, then disclosed in a security
  advisory and in the release notes when users have to act.

### Release signing key

- **What it is:** the maintainer's SSH key that signs every release tag and the maintainer's own commits. Merge
  commits that GitHub makes on `main` are signed by GitHub, not with this key. Its public part and fingerprint are
  published in [Checking a release's signature](INSTALLATION.md#checking-a-releases-signature) and on the
  maintainer's GitHub profile.
- **Where it is kept:** it must be kept on the maintainer's own computer only, never on a server or in GitHub's
  checks, and it must never be in a backup that others can read. Note: every program that runs as the maintainer's
  user on that computer can read the key file.
- **Who has access:** must be the maintainer only.
- **Rotation:** must be reviewed yearly (first review by 2027-12-09) and replaced at once on a leak or a suspected
  leak. A new key is announced in the release notes of the first release it signs, and its fingerprint replaces the
  old one in the documentation.
- **On a leak:** remove the key from the GitHub account (signing keys) so GitHub no longer shows its signatures as
  verified; make a new key and publish its fingerprint; publish a security advisory that names the time of the leak
  and every tag and commit signed after it; check those tags and commits against the maintainer's own copy. Release
  tags cannot be moved or deleted (a GitHub ruleset), so a tag made with the stolen key stays visible and is named in
  the advisory.

### Feed signing key

- **What it is:** the key that signs the report feed (see [Signed report feed](#signed-report-feed)). It signs feeds
  only: the release check (`deploy/verify_install.py`) never accepts a release or tag signed with it.
- **Where it is kept:** on the maintainer's own computer, in a private key folder that only the maintainer's account
  can open, apart from the release signing key. Only its public part is in the code.
- **Who has access:** the maintainer only.
- **Rotation:** must be reviewed yearly (first review by 2027-12-09) and replaced at once on a leak or a suspected
  leak. A planned change ships in a release that lists both public keys for a while, as described in Signed report
  feed.
- **On a leak:** stop publishing feeds; publish a release whose code lists a new public key and no longer the leaked
  one (installations refuse feeds signed with a removed key once updated); publish a security advisory that tells
  installations to update at once and names the time of the leak: until an installation updates, it still accepts a
  feed signed with the leaked key.

### GitHub

- **What it is:** the account that owns the repositories (`anonghosty/looking-glass`, `looking-glass-libraries`,
  `http-requests-decoding`), their settings, rulesets, releases and security advisories, and the access tokens the
  maintainer's own tools use.
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository; access tokens must
  be kept only on the maintainer's own computer.
- **Who has access:** the maintainer only (the only collaborator, with the admin role).
- **Rotation:** tokens must expire and be renewed with the smallest scope needed; the account, its tokens, its SSH
  keys, its authorised applications and the repositories' collaborators, deploy keys and webhooks must be reviewed
  yearly (first review by 2027-12-09).
- **On a leak:** revoke the token or sign out every session and change the password; check two-factor authentication
  and the recovery codes; read the account's security log; check the collaborators, deploy keys, webhooks, rulesets,
  authorised applications, and every commit, tag and release made since the leak; publish a security advisory if
  anything was changed.

### Read the Docs

- **What it is:** the account that builds the documentation site from the repository and serves it at
  https://docs.p-l-g.org/ until the site moves to Cloudflare Pages.
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository.
- **Who has access:** the maintainer only.
- **Rotation:** must be reviewed yearly with the access review (first review by 2027-12-09).
- **On a leak:** change the password and sign out every session; check the project's maintainers, its connection to
  GitHub (webhook), its settings and recent builds; build the site again from `main`.

### Cloudflare

- **What it is:** the account whose Cloudflare Pages project builds the documentation site from `main` and serves
  it at the project's Cloudflare Pages address. https://docs.p-l-g.org/ is served by Read the Docs until the move.
  The response headers in `docs/_headers` apply to the Pages site once that file is on `main`, and to
  https://docs.p-l-g.org/ after the move.
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository; any API token must
  be kept only on the maintainer's own computer.
- **Who has access:** the maintainer only.
- **Rotation:** API tokens must expire and be renewed; the account must be reviewed yearly with the access review
  (first review by 2027-12-09).
- **On a leak:** change the password, sign out every session and revoke every API token; check the Pages project's
  settings, its connection to GitHub, its custom domain and its recent deployments; roll back to a deployment built
  from a known commit of `main` if anything else was published.

### OpenSSF Best Practices

- **What it is:** the project's entry on [bestpractices.dev](https://www.bestpractices.dev/projects/16699).
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository.
- **Who has access:** the maintainer only.
- **Rotation:** the sign-in and the entry's answers must be reviewed with each yearly access review (first review by
  2027-12-09).
- **On a leak:** sign out every session and change the sign-in (or revoke bestpractices.dev's authorisation, where it
  signs in through another account), then check the entry's answers and its change history against the
  documentation.

### The mail provider's account

- **What it is:** the mail provider's account for the project's addresses on p-l-g.org, among them the security
  contact security@p-l-g.org (section 6). Reports sent there can hold vulnerability details before a fix is out.
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository.
- **Who has access:** the maintainer only.
- **Rotation:** must be reviewed yearly with the access review (first review by 2027-12-09).
- **On a leak:** change the password and sign out every session; check forwarding rules, aliases and recovery
  settings; tell the reporters whose unpublished reports could have been read, and treat those reports as possibly
  public.

### The domain p-l-g.org

- **What it is:** the account at the domain's registrar, which also hosts its DNS. It controls where docs.p-l-g.org
  points and where mail for the project's addresses goes.
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository.
- **Who has access:** must be the maintainer only.
- **Rotation:** must be reviewed yearly with the access review (first review by 2027-12-09), with the domain's
  renewal date and its transfer lock.
- **On a leak:** change the password and sign out every session; check the DNS records (the docs site's and the mail
  records), the contact details, the transfer lock and any pending transfer; if mail or the docs site was pointed
  elsewhere, publish a security advisory that says from when to when.

### The films' YouTube channel

- **What it is:** the video channel's account: the YouTube channel the project's films are published on (the docs
  site embeds them).
- **Where it is kept:** the sign-in must be held by the maintainer alone, outside the repository.
- **Who has access:** must be the maintainer only.
- **Rotation:** must be reviewed yearly with the access review (first review by 2027-12-09).
- **On a leak:** change the password and sign out every session; check the channel's managers, its videos and their
  descriptions; take down anything that was not published by the maintainer.

## 8. Dependency policy

It covers every third-party component a release depends on: the Python libraries in the lock files
(`platform/requirements.lock`, `database/requirements.lock`, `docs/requirements.lock`), the tools GitHub's checks
install (`.github/ci-tools/*.lock`) and the GitHub Actions the checks use (pinned by commit).

**Known vulnerabilities.** pip-audit checks the locked libraries on every push and pull request, and again before
every release ([Updating the libraries on purpose](OPERATIONS.md#updating-the-libraries-on-purpose)). A known
vulnerability in a dependency must be fixed (by updating, replacing or removing the dependency) within these limits
from the day it is known, by the advisory's severity. The limits are set by the maintainer (decided 2026-12-09) and
are changed only by changing this table:

| Severity | Fixed within |
|---|---|
| Critical | 7 days |
| High | 14 days |
| Medium | 30 days |
| Low | 90 days |

A release must not be published while a known critical or high vulnerability in a locked dependency is open, unless
it is shown not to affect Looking Glass (VEX, below). Medium and low ones follow their limits above and do not hold
up a release. The maintainer checks this before each release: no build step enforces it, and GitHub's pip-audit run
fails on a finding of any severity but does not stop a release. A finding must never be silenced in the checks
without that statement.

**Licences.** Every dependency must have an OSI-approved licence that is compatible with the AGPL-3.0, the project's
own licence. The maintainer must check the licence when a dependency is added or an update changes it. A dependency
whose licence does not qualify must not be added, or must be replaced before the next release.

**Malicious packages.** Libraries are installed only from the lock files, every file checked against its sha256 value
and only as a ready-built file, so a changed or swapped file is refused
([When a library file does not match](INSTALLATION.md#when-a-library-file-does-not-match)). GitHub's checks run
pip-audit against PyPI's advisory service, which does not carry OSV's malicious-package advisories (the MAL entries),
so those are not read today; a run against OSV (`pip-audit -s osv`) is planned. A dependency named in a
malicious-package advisory must be removed at once, and a security advisory published if a release shipped it.

**Findings that do not affect Looking Glass (VEX).** When a known vulnerability is reported in a dependency but does
not affect Looking Glass (the vulnerable code is not used, or cannot be reached), that is recorded as an OpenVEX
statement with the reason, in `.github/vex/looking-glass.openvex.json`, published with the release. That file is not
yet created: no such finding has been made so far.
