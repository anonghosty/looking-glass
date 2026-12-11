# Architecture and threat model

This page describes how Looking Glass is built and where its trust boundaries are. It names what an attacker would
want, who that attacker might be, and what stops each attack. It also
lists the risks that remain. It describes the code as it is now; when the code changes, this page should change with it.

The details of each control are in [Security](SECURITY.md), and the logic of the audit log is in
[How the audit log proves itself](AUDIT_LOG_PROOF.md).

---

## 1. The parts

Looking Glass is two programs that share one database. By default everything except the browsers runs on one server;
the database can instead be an internal MongoDB on another server of your network (see below):

```mermaid
%%{init: {"themeVariables": {"fontSize": "13px"}, "flowchart": {"curve": "basis", "nodeSpacing": 24, "rankSpacing": 34, "padding": 10, "wrappingWidth": 240}}}%%
flowchart TD
    SS(["<b>Shadowserver</b>"]):::src
    subgraph DB["database/ · the pipeline"]
        F1["<b>Pipeline</b> · cron, its own database account<br/>fetch · check the sender (DKIM)<br/>unzip within limits · sort · load"]:::pipe
    end
    M[("<b>MongoDB</b><br/>127.0.0.1 by default, or an internal server over TLS<br/>never a public address · login required")]:::db
    subgraph PF["platform/ · the web app · a sandboxed systemd service"]
        W["<b>Looking Glass</b><br/>data/: accounts, sessions, audit log, findings, advisories"]:::app
    end
    B("<b>The CSIRT's staff</b>, one role each<br/>Researcher/TI · analyst · management · advisor · auditor · admin"):::people
    E("<b>External viewers</b>, masked<br/>a constituent or another CSIRT · 3 pages"):::ext
    C(["<b>Your OpenCTI or MISP</b>"]):::ext
    SS -- "e-mail to the mailbox, or the report API (HTTPS)" --> F1
    F1 -- "read and write, its own database only" --> M
    M -- "read only" --> W
    W -- "HTTPS · Caddy in front on private and public<br/>password + TOTP, or a passkey (public)" --> B
    W -- "HTTPS · masked, read only" --> E
    W -. "connectors · HTTPS, outbound only" .-> C
    classDef src fill:#0369a1,stroke:#075985,color:#fff
    classDef pipe fill:#4f46e5,stroke:#4338ca,color:#fff
    classDef db fill:#0f766e,stroke:#115e59,color:#fff
    classDef app fill:#6d28d9,stroke:#5b21b6,color:#fff
    classDef people fill:#475569,stroke:#334155,color:#fff
    classDef ext fill:#b45309,stroke:#92400e,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
    style DB fill:transparent,stroke:#6366f1,stroke-width:1.5px,stroke-dasharray:6 4,color:#6366f1
    style PF fill:transparent,stroke:#8b5cf6,stroke-width:1.5px,stroke-dasharray:6 4,color:#8b5cf6
```

| Part | What it does | Runs as | Can write |
|---|---|---|---|
| **Pipeline** (`database/`) | On its schedule (every 30 minutes recommended): fetches the reports (mailbox read-only, or Shadowserver's report API), checks who sent each e-mail, unzips within limits, sorts and loads each CSV row into MongoDB | the installing user's cron, outside the web app's sandbox | its folders, and its own database through `lookingglass_pipeline` |
| **MongoDB** | Holds the reports: one document per row, per report type | `mongod`, bound to 127.0.0.1 (or an internal server: see below) | n/a |
| **Platform** (`platform/`) | The web app: the map, services, Intel gathered, findings, the Executive portal, advisories and the Audit portal | a systemd service with `NoNewPrivileges`, `ProtectSystem=strict` and `ProtectHome=tmpfs` (the home folder is hidden; only the Looking Glass folder and the list of files added on this server, read-only, are brought back in); writable only in `data/`, and nothing in `data/` can be run | only `data/`; the database through the read-only account `lookingglass_ro` |
| **Unusual activity counter** (`unusual_worker.py`) | Every hour: counts each network's and report's records against its own normal, for the Unusual activity page; counts only, never an address | its own systemd timer and service, in the same sandbox as the web app | only `data/` |
| **Connector sender** (`connectors_worker.py`) | Every 15 minutes, only when an administrator has set up and turned on a target: sends Looking Glass's own analysis of each report day to the CSIRT's own OpenCTI or MISP | its own systemd timer and service, in the same sandbox as the web app | only `data/` |
| **Update helper** (`deploy/update_run.py`) | Only when an administrator asks for an update in Settings: installs the release tag signed with the maintainer's key | its own systemd path and service, started by a request file in `data/update/` | the Looking Glass folder, as the installation's user; `data/` read-only except `data/update/` |
| **Browser** | Shows the pages; all report data is inserted as text, under a strict Content-Security-Policy | the user's computer | nothing on the server, except through the signed-in API |

**Where the database may be.** On this server (127.0.0.1, the default), or an internal MongoDB on another server of
your own network. Both programs refuse anything else: a database whose address, or any address its name resolves to,
is public is never used, and there is no setting that allows it. A database on another server is reached over TLS
(`MONGO_TLS=1`, its certificate and name always checked); without TLS it is refused unless `MONGO_ALLOW_PLAINTEXT=1`
says the link between the two servers is trusted. A local MongoDB listens on 127.0.0.1, plus an internal address of
the server only when the platform runs on another computer. The installer checks that an existing database has the
Looking Glass structure; if it holds something else it offers a new database for Looking Glass on that server, or
MongoDB on this computer instead. Looking Glass never writes into another program's data.

**One Linux user.** The platform and the pipeline run as the same Linux user: the ordinary user who ran the installer
(never root). What keeps them apart is the platform's systemd sandbox (it can write only its `data/`, and can't see
`/run/user` or D-Bus) and their separate database accounts, not two Linux users. Someone who gets a shell as that user,
outside the sandbox, has the pipeline's account: guard it as you would any administrator login.

There is one way back from the web app to the pipeline: Settings → Workers. The web app can't write the pipeline's
folder. A setting change is a request file in the web app's own `data/pipeline_requests/`, which the pipeline checks
again at its next run. A request that would make the pipeline **less strict** waits until someone confirms it on the
server, on the pipeline's own account ([Security, section 1](SECURITY.md#pipeline-settings-from-the-web-app-settings--workers)).

## 2. From a report to an advisory

1. **Arrives.** A Shadowserver e-mail, or a file from the report API. In both cases only the pipeline touches it.
2. **Checked.** The sender's DKIM signature is checked on the message exactly as it was downloaded. Zips are unpacked
   within limits counted on the real bytes, and file names inside a zip can't leave its folder. One-off special
   reports are loaded apart.
3. **Stored.** One document per CSV row. Duplicates are refused by a unique index.
4. **Seen.** Each role sees only its part:
   - Analysts see addresses.
   - Researchers see the threat data with every constituent address masked. Patterns carried by fewer than 5 hosts
     have their lasting code too (the CSIRT's choice, 2026-12-10; see What remains).
   - Management sees numbers and the C2 / sinkhole domains by name; a C2 host that is an IP address reads
     "IP address 1, 2…", never the address.
   - External viewers see everything masked, on three pages only (external_access.py).
   - The auditor sees only the audit log and its evidence.
5. **Followed up.** A finding is a channel. Every hand-over names a person, and only the people in it (and admins)
   can open it.
6. **Advised.** The advisor drafts one advisory per organisation and generates the PDF, then marks it as sent. Every
   step goes into the audit log.
7. **Audited.** Every sign-in, change, export and view of host-level data goes into a hash-chained audit log (views
   can be turned off on the server only; exports and downloads are always logged). The
   auditor takes a proof package and verifies it offline on their own computer.

## 3. Trust boundaries

| # | Boundary | What crosses it | What is checked there |
|---|---|---|---|
| B1 | Internet → pipeline | e-mails and report files | DKIM signature by the expected signer; zip limits; safe file names; HTTPS to Shadowserver, with each API request signed with the secret (`HMAC2`) |
| B2 | Pipeline → database | report rows | the pipeline's own account with a role of its own (`lookingglass_pipeline_on_<database>`): read, add, change and delete rows and create collections and indexes on its database only; no dropping or renaming (no `readWrite`), nothing on other databases, no account management |
| B3 | Database → platform | report rows | a read-only account; every value is treated as untrusted text (it came from scanned hosts) |
| B4 | Network → platform | HTTP requests | `ACCESS_MODE` and the allow list; the host-name check (against DNS rebinding); HTTPS for remote sign-in; a 64 KB request limit; Caddy in front on private and public installations (each request read in full under time limits); Looking Glass itself listens on 127.0.0.1 only |
| B5 | Signed-in user → data | API calls | role permissions enforced on the server; masking done on the server; CSRF token and same-origin checks on changes |
| B6 | Platform → pipeline | setting requests | re-checked by the pipeline; loosening needs a confirmation on the server, bound to the request's SHA-256 |
| B7 | Platform and pipeline → outside services | look-ups | only what each service needs: AS numbers (PeeringDB, RIPEstat), CVE IDs (NVD, FIRST, CISA), malware hashes and families (Malpedia), place names (Mapbox geocoding); the pipeline asks Cloudflare and Google over HTTPS (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, by IP address, certificates checked) for Shadowserver's DKIM key when the network drops DNS TXT look-ups, sending only that key's name (`MAIL_AUTH_DNS_SERVERS`). No constituent IP address is sent to any of them |
| B8 | Server → auditor | the proof package | the auditor's own verifier, standard library only, run off the server; an earlier head kept by the auditor; signed daily checkpoints, optionally copied to another computer (`AUDIT_CHECKPOINT_COPY_DIR`), which the verifier and the proof package check |
| B9 | Analyst → the Looking Glass creator | a decoding request | sent by hand, never by Looking Glass: only the HTTP request lines (up to 5) with their infection names, each keeping only its undecoded value (every other parameter value reads `<value>`, any address `<address>`; the path keeps only its shape, best effort: plain path words and file names stay, any other segment reads `<seg>`, `<n>`, `<long>`, `<address>` or `<email>`, `;` parameters lose their values and keep only plain-word names; a name that is itself a plain word stays, so the administrator checks the exact lines), no host, address, user agent or count; the analyst confirms the TLP rules allow it; recorded as an export; pasted into a private report on the separate [HTTP Requests Decoding](https://github.com/anonghosty/http-requests-decoding) repository, never a public issue |
| B10 | Platform → pipeline | the quarterly purge permit | written only for a VALID quarterly report and only while an administrator has turned the purge on in Settings → Quarterly (their own password again; `purge_confirmed.json`); the pipeline also requires that confirmation, read-only, and refuses without it; the pipeline works out the quarter's dates itself and refuses a permit that differs, one made after its purge day, or a cutoff within 31 days of today; it deletes only report rows dated before the cutoff, from report collections only, once per quarter |
| B11 | Platform → the CSIRT's own OpenCTI or MISP | Looking Glass's own analysis of each report day: the devices' addresses as victims (never as indicators to block), their malware, CVEs and ATT&CK links; never Shadowserver's raw rows, findings, notes, names, time to act or combination codes | only administrators set a target up, and every change asks for a passkey or code; saved only after its test passed; HTTPS only, the certificate always checked; the address looked up once and refused when it is this computer, link-local, cloud metadata or reserved; no redirects, 20 seconds, 1 MB; the key stored encrypted (AES-GCM under `CONNECTOR_KEY_SECRET`) and never sent back to the page; every send in the audit log and on the Audit portal's Data sent out tab |

## 4. What an attacker would want

| Asset | Where | Why it matters |
|---|---|---|
| **Constituent identities**: IP addresses, host names and network names of the organisations in the reports | MongoDB; shown to analysts | A list of vulnerable or infected hosts in the country is a target list |
| **Credentials**: mailbox and database passwords, the Shadowserver API key, `REF_SECRET`, `CONNECTOR_KEY_SECRET`, TLS key, session store | `.env`, `data/` (mode 600), `/etc/looking-glass/mongo-admin.env` (root only) | They open everything else. `REF_SECRET` is what makes masked host labels unguessable |
| **The audit log** | `data/audit.log`, its archives, `audit.head`, `audit.seal`, the checkpoint signing key (`data/audit_signing/`) and the signed checkpoints (`data/audit_checkpoints/`) | It is the evidence an auditor and the CSIRT rely on |
| **The integrity of the reports** | the pipeline's intake, MongoDB | Forged reports would send analysts and advisories after the wrong hosts |
| **Pipeline settings** | the pipeline's `.env` | Turning the sender check or the unzip limits off would open the intake |
| **Findings and advisories** | `data/findings.json`, `data/advisories/` | They say who is affected and what to do; they are not for every role |
| **Accounts and roles** | `data/users.json`, roles | A role change is a way into everything above |
| **Passkeys** | `data/passkeys.json` (public keys and counters only, mode 600) | A passkey added to an account is a lasting way to sign in as that person |
| **Connector keys** | `data/connector_keys.enc` (mode 600), encrypted under `CONNECTOR_KEY_SECRET` | They let whoever holds them write into the CSIRT's OpenCTI or MISP |
| **The code book** | `data/combo_codes.json` | It holds the selection behind every code; an analyst's selection can hold an address |

## 5. Who might attack, and what stops them

Each row below names a threat and the control that stops it.

### A1. Someone on the network, with no account

| Threat | Control |
|---|---|
| Reach pages or the API without signing in | Every page and API needs a sign-in: password (scrypt) plus an authenticator code, or a passkey where the sign-in check is Passkey |
| Replay an authenticator code, or reuse a recovery code | Each code works once, checked again when it is recorded; recovery codes are removed when used |
| Guess passwords | 5 failures per account and address, then a lock of 15 minutes by default (`LOGIN_ACCOUNT_LOCK_MIN`, 5 to 240); 20 per address per hour; same answer and timing for wrong names |
| Steal or plant a session | Server-side sessions (only a hash is stored); a new ID at sign-in; HttpOnly, SameSite=Strict, Secure, `__Host-`; bound to address and browser; device-bound (DBSC) where the browser supports it |
| Make a signed-in user's browser change things (CSRF, DNS rebinding) | CSRF token, JSON only, `Origin` and `Sec-Fetch-Site` checks, host-name allow list; signing out also needs the session's own CSRF token, so another site cannot sign someone out |
| Become the first administrator | A one-time setup code readable only on the server; over HTTPS only from another computer; a wrongly set up reverse proxy can't make everyone look local |
| Inject script through report values (banners come from scanned hosts) | Everything inserted as text; CSP with a per-request nonce, no eval, no inline handlers; CSV cells that look like formulas are neutralised |
| Relay a password and a code through a look-alike site, in real time | On `public` installations everyone signs in with a passkey, which the browser binds to the real site; an internal installation that sees sign-ins from the internet says so in the administrators' bell |
| Hold the service up with a few deliberately slow connections | Caddy in front of `private` and `public` installations reads each request in full under time limits, 100 connections per address at most; Looking Glass listens on this computer only. An installation made before that is reminded daily (also when set to `public`) and gets Caddy with one root command (`deploy/caddy_front.sh adopt`): it changes nothing without asking, keeps copies first and puts everything back if a step fails, refuses a Caddyfile someone else wrote, and writes the audit log as the service's own user |
| Learn internal details from error messages | An answer shows only messages Looking Glass wrote for the reader (`user_words.py`); a library's or Python's own text gets a fixed message, and its detail goes to the service's log or the audit |
| Learn about the server from its health check | `/healthz` answers this computer only and says only that the service is up (and the time its replay shows); any other caller gets the plain not-found page |

### A2. Someone who can send e-mail to the mailbox

| Threat | Control |
|---|---|
| Send a forged "Shadowserver" report | DKIM checked on the message as downloaded, with the From header bound to the signer's domain; a message the parser would read differently from the check is `permerror`; `MAIL_AUTH=enforce` holds back anything that does not pass |
| Mail the mailbox something signed by a domain of their own (spam, or a file made to look like a report) | With the check on (record only or blocking), an e-mail neither validly signed by the expected signer nor sent From its domain (unsigned, or a forged signature beside another domain's valid one, too) is quarantined whatever the blocking setting: nothing from it is loaded, its links are never fetched, its attachments are recorded by name, size and SHA-256 and a weak algorithm or key is stated. The Audit portal counts it apart (Not from Shadowserver) and lists it in the Quarantined e-mail PDF and CSV. The quarantine keeps its files `QUARANTINE_KEEP_DAYS` days (10), then purges them and keeps the record |
| Add a header above a genuine signed report (a Content-Type of their own, read first by the parser) | More From, Content-Type, Content-Transfer-Encoding or MIME-Version headers than the signature covers: not a pass |
| A zip bomb, or names that climb out of the folder | Limits counted on the real bytes (unpacked size, ratio, files, free disk); a bomb is quarantined with its reason; a zip encrypted with a password is refused and quarantined |
| A report made to stop the loading for good (a huge field, a broken line, a file that exhausts the loader's memory) | A row that cannot be read as CSV is counted and the rest of the file loads; a file that stops its loader process even when loaded alone on 2 runs is moved to `quarantine/loader/` with its reason (a file error, tried again, the first time), and the other files load; one run at a time (`.pipeline.lock`, taken by the pipeline itself) |
| Wipe every report at once through code run inside the pipeline | The pipeline's database account cannot drop or rename collections or indexes (its own role, not `readWrite`); installations made earlier get the role with `create_pipeline_db_user.py --update-rights` |
| Links to somewhere other than Shadowserver, or huge downloads | Only `https://dl.shadowserver.org/` links are followed (`LINK_RE` in `shadowserver_pipeline.py`); a download is capped at the unzip size limit |
| A report type made to skew the day's figures | One-off special reports are loaded apart, never replayed or counted in the totals and trends |
| A report left out without a word (a file name the pipeline does not know, a refused or quarantined zip or report) | The run fails (exit code 1) when a report, file or rows were not loaded, and the administrators' bell and Settings → Task monitor say what; a CSV whose name is not a report file name is named again at every run until it is renamed or removed; domain (TLD) reports, kept and not loaded yet, are named as such and listed file by file in Settings → Workers → Reports not loaded (administrators only, file names only, its CSV logged and sealed); a report type that arrives but no page reads is named on the bell; every row read is accounted for |

### A3. A signed-in user stepping outside their role

| Threat | Control |
|---|---|
| A researcher or external viewer reads constituent addresses | Masking on the server, with HMAC labels under `REF_SECRET`; network filters accept only aliases; a network missing from the network list gets its own alias, a keyed hash of its AS number under the same secret, never the number; report fields only from an allowlist; the one address finder every masker shares |
| Follow one rare host over time | External viewers and demo mode: patterns carried by fewer than 5 hosts get no lasting code. Researchers get it (the CSIRT's choice, 2026-12-10; section 6) |
| Test a guessed address against an analyst code | A new analyst code is random and holds nothing of its selection; it is found again only through the code book |
| A researcher singles out a host through organisational patterns (ticking items until one host is left) | Researchers get counts only, never an address, a host field or a label for one address; every count under 5 reads "fewer than 5", also after ticking, and then nothing else is shown; only items that 5 or more hosts carry are listed or may be ticked; a network is named only with 5 or more hosts; an analyst's view is in the data-access log |
| Open a finding or advisory they are not part of | Findings are channels: only participants and admins |
| Change Settings, roles or accounts | Permissions checked on the server; exclusive and fixed roles; the last administrator kept; on a 5-day session, changes need a fresh sign-in after 12 hours |
| Look at or download host data quietly | Every export, and every view of host-level data with every filter of it, is an audit entry, with hosts by reference (views can be turned off on the server only; exports and downloads are always logged) |
| Read who tried to sign up with a taken name, or the quarantine's evidence, without the role | The list of sign-ups that made no account needs the `users` permission (administrators), Reports not loaded the `settings` permission, the Quarantined e-mail PDF and CSV the `audit` permission; all are checked on the server, every download is an audit entry and sealed |
| Hide their own activity among the self-test entries | Self-test entries are recognised by the checks' own reserved names and fixed markers only; they stay in the chain and on their own event's tab, shown with *Include self-test events* on every tab and all together on System and self-test |
| Tie up the server's CPU with one request (a long run of colons for the address finder) | The finder reads candidates of at most 45 characters; logged values are cut before it reads them |
| Slow everyone down with many heavy requests (one process answers everyone) | At most 3 heavy requests of one person at a time and 240 a minute (`HEAVY_PER_USER`, `HEAVY_PER_MINUTE`); more get 429 with Retry-After |
| Get another role's answer out of a cache | The response cache's key holds the role, the permissions (masking), Peace of mind and the full address; answers that differ per person are never cached. The day-results cache is keyed on the loaded day, the filters and the masked mode |
| A researcher reads a device's decoded beacon (its MAC address, hardware ID, CPU id) | Decoding is answered only with the *unmasked* permission; researchers get the threat-side parts (format, operator, version, OS) once 5 or more devices carry them; masked views read `<clogin beacon>` or `<encoded value>`; the devices of a hand-over open only for analysts and admins, and each opening is logged |
| Send an organisation a report that no longer says what the advisory's record says (edited text or TLP) | The report keeps a fingerprint of its text; drafted and sent are refused until it is generated again |
| Register a look-alike name ("Grace" beside "grace") | Names and e-mail addresses that differ only in letter case are one |
| Use a session left signed in, or malware in a signed-in browser, for a high-value action | A fresh check (a passkey, or a fresh authenticator code) before complete or unmasked downloads, unmasking, tracing, settings, the purge and advisories, valid 10 minutes; changes to accounts, roles, sign-up links, connectors and passkeys ask every time, as do changing your own password and changing how sign-in is checked, the confirmation used once for that one request. One table on the server (`stepup.py`), checked before every request. A change the account may not make at all (Settings without the Settings permission) is refused at once, before any confirmation is asked |
| Add their own passkey to someone's account from such a session, or remove theirs | Adding or removing a passkey asks every time (except the first two registered right after signing in); the person's own bell says so for 7 days; the audit log records it |
| Send constituent data out through a connector | Only administrators, every change asks every time; only Looking Glass's own analysis goes, to a target that passed its test; every send is in the audit log, and the auditor sees every target and everything sent |
| Read addresses through Unusual activity | Counts only; the devices and the Confirm and Dismiss buttons need the *unmasked* permission; researchers see the suggestions without devices |

### A4. A takeover of the web app through a bug

| Threat | Control |
|---|---|
| Switch off the sender check or the unzip limits, swap the API key, or empty the quarantine early | Requests that loosen the pipeline (a shorter quarantine keep time among them) wait for a confirmation on the pipeline's account, bound to the request's SHA-256. The request folder is untrusted (no symlinks, plain small files, fixed result fields), and control characters are removed before display |
| A held-back e-mail releases itself (an attachment named like the release request) | A quarantined e-mail's attachments are kept in a `files/` subfolder, apart from the folder's own `RELEASE` and `meta.json`; a folder whose e-mail carried a file with one of those names is never released, and the page and the release request say why. Only an administrator's release, confirmed on the server, releases a held-back e-mail |
| Write to the database | The platform's account is read-only; `deploy/create_readonly_db_user.py` checks that it can't write |
| Read the database administrator's password | It is kept in `/etc/looking-glass/mongo-admin.env`, which only root can read |
| Write outside `data/` | systemd sandbox (checked with `systemd-analyze verify`); `/run/user` and D-Bus are hidden from it, so it can't confirm its own requests |
| Forge a purge permit to delete the reports database | The pipeline also requires the administrator's confirmation (`purge_confirmed.json`, written only after their password was checked again; the purge is off until then) and refuses without it. It trusts no date in the permit: it recomputes the purge day and cutoff, keeps the last 31 days, deletes only from report collections and only once per quarter; findings, cases, advisories and the quarterly reports are never deleted. Every purge is in the audit log |
| Make the platform connect somewhere it should not (a connector address that points inside) | `connector_net.py`: HTTPS only with the certificate checked, the address looked up once and connected to exactly (no DNS rebinding in between), this computer, link-local, cloud metadata, multicast and reserved addresses refused, no redirects, 20 seconds, 1 MB |
| A shell as the Linux user, outside the sandbox | **Not stopped by these controls.** Platform and pipeline share that user, so it can edit the pipeline's `.env` and confirm requests itself. Protect the account (SSH keys, no shared password, no passwordless sudo); see section 6 |

### A5. Someone who edits the audit log

| Threat | Control |
|---|---|
| Change, insert or remove an entry | Each entry carries the SHA-256 of the one before it; `audit.head` catches entries cut from the end; archives removed by retention leave their last link |
| Delete an archive and plant notes to hide it | The chain must be whole from the seal to the head, in the portal and in the standalone verifier alike; notes are matched to their archive's rotation entry by last link and name, and every kept rotation entry must have its archive or a matching note |
| Rewrite the whole chain, with full control of the server | Not preventable on the server itself. A signed checkpoint of the head is made every day and, when `AUDIT_CHECKPOINT_COPY_DIR` is set, copied to another computer; the auditor also keeps an earlier head. At the next audit each must still be at its entry number. The signing key is on the server, so only copies kept elsewhere can't be redone ([How the audit log proves itself](AUDIT_LOG_PROOF.md)) |

## 6. What remains

These risks are known and accepted, or left to the operator. They are listed here so nobody has to discover them.

- **A small code can be followed day to day.** Since 2026-12-10 researchers get the lasting code of a pattern fewer
  than 5 hosts carry (the CSIRT's choice; the user: "should researchers get codes under 5 too? yes"), reversing
  option 2 of the external review of 2026-11-11 for researchers. Such a code is in practice a name for one or two
  devices: a researcher can follow it day after day without seeing an address. The external role and demo mode
  still get no code under 5 (`small_codes.py`).
- **Root on the server can do anything.** It can read every secret and every report, and it can rewrite the audit log.
  The audit log's protection against that lies off the server: an earlier head kept by the auditor. A user with
  passwordless sudo counts as root.
- **Data at rest is not encrypted by Looking Glass, except the backups.** MongoDB and `data/` rely on file permissions
  (mode 600 and 700): use disk encryption on the server (the Task monitor and the guided installer show whether the
  volume is encrypted). Backups (`manage/backup.sh`) are encrypted to your own public key (age or GnuPG) as they are
  written, and refused without one unless you ask for `--unencrypted`. The CIS map says the same (LG-10 → 3.11).
- **One Linux user runs both programs.** A shell as that user, outside the web app's sandbox, can change the
  pipeline's settings and confirm its own requests. Keep that account as guarded as an administrator's.
- **The sender check only records by default** (`MAIL_AUTH=log`). Until an installation switches to `enforce`, a
  forged e-mail that claims Shadowserver without a valid signature would be loaded and only flagged in the run log and
  the Audit portal (mail signed only by another domain is quarantined even then). For production, switch to
  `enforce` once the Sender check shows every genuine report passing, or use the report API, which avoids the mailbox
  altogether ([CONFIGURATION.md](CONFIGURATION.md)).
- **Advisories carry no digital signature.** The PDF names the CSIRT, but an organisation can't check cryptographically
  that it came from the CSIRT. It has to trust the channel the advisory arrives by.
- **`REF_SECRET` is the key to masking.** The address space of a constituency is small, so anyone who holds the secret
  can compute the label of every address and unmask the views. Treat it like a password: keep it in `.env` only, and
  change it if it leaks (the labels then change too).
- **Legitimate access is logged, not prevented.** An analyst may see addresses, and does. Views are logged; downloads
  and exports are always logged. View logging can be turned off only on the server (`DATA_ACCESS_LOG=0` in `.env`,
  never from the browser), which the Audit portal then states.
  - **Accounted for:** what a person may see is set by their role, and an administrator can act on what the log shows,
    beyond signing them out. Give them a role without the *unmasked* or *export* permission (masked views only, no
    complete lists), or a custom role with fewer permissions; change their role (their sessions end, and they come back
    with the new one); disable the account (a disabled account has no permissions, its sessions end, and Enable gives
    back its earlier state); end one session or every session; remove their authenticator or their passkeys, so they
    set them up again; or delete the account (its name is never given out again). Each of these asks the administrator
    for a fresh check every time and is in the audit log; the last administrator can't be disabled, demoted or deleted.
    For everyone, complete or unmasked downloads, unmasking and tracing ask for a fresh check first; copies are recorded
    before they happen and capped per person per day (`COPY_PER_DAY`, `COPY_CHARS_PER_DAY`); and the Audit portal's
    access review lists every account's role, permissions and last sign-in, with dormant accounts named.
  - **Not accounted for:** nothing stops a person from reading what their role shows, or writing it down or
    photographing the screen. A role sees the whole constituency: there is no limit per person to some networks or
    organisations. No alert is raised on many views or downloads by one person; misuse is found by reading the log
    (or by Trace a leak, once a copy turns up).
- **The browser contacts outside hosts.** The map tiles come from Mapbox and some libraries from unpkg (pinned, with integrity hashes), after sign-in only; nothing before sign-in comes from an outside host. Those hosts see the viewer's IP address and when the
  page was opened, but no report data.
- **"Devices" are IP addresses.** One address behind NAT can be many devices, and one device on DHCP can be several
  addresses over a week. The Executive portal and its PDF say so beside the figures.
- **One server.** There is no failover. Availability depends on the server, and recovery on the backups
  (`manage/backup.sh`) being taken and kept elsewhere.
- **Where the sign-in check is Authenticator code, people are checked with codes**, which a look-alike site can relay
  in real time. Passkeys are required only where an administrator chose Passkey (the default only for a public
  installation with Caddy in front for a domain); elsewhere people may add them. The administrators' bell says when an
  internal installation sees sign-ins from the internet.
- **The sign-in check is changed from the browser** (Security → Sign-in check), with a confirmation every
  time: with passkeys in force, switching back to codes needs a passkey, so a stolen session alone cannot weaken it.
  Someone with the server can always change it (`SIGNIN_CHECK` in `.env`), as they can every other setting.
- **A fresh check lasts 10 minutes.** Within that window a session can repeat the window's actions (downloads,
  unmasking, settings) without asking again; changes to accounts, roles, sign-up links, connectors, passkeys, the
  sign-in check, one's own password and updating Looking Glass always ask.
- **Updating from Settings trusts the maintainer's signing key and GitHub's copy of it.** The update helper installs
  only a release tag signed with the key whose fingerprint is fixed in the code, read from GitHub's list of the
  maintainer's keys. If that key were stolen, a signed bad release could be installed from the page as from the
  command line; the fingerprint check stops a key that GitHub serves but is not the one in the code. The helper writes
  only the Looking Glass folder, as the installation's user, and the web service still cannot change its own code.
- **Sign-in names stay on the server.** Pages carry an opaque code per account (a keyed hash with the installation's
  own random key, `data/person_code.key`), so a saved page, a screenshot of the browser's developer tools or an
  extension that reads pages does not hand over half of a sign-in. Pages, answers, PDFs and downloads name people by
  their full name, else by that code, also for an account removed since; a new passkey's user handle is the code too.
  Only the Audit portal's audit trail, Trace a leak's user column and the Admin page (its users table with each
  account's sessions, locked sign-ins and Sign-up conflicts) show sign-in names,
  to the roles that manage or audit accounts. Whoever can read that key (the server, a backup) can compute the codes of
  the names they already know, as with `REF_SECRET`.
  - **Accounted for:** nobody can change the key from the website (no page, setting or API touches it), so only
    someone with the server's files can. A key made where one had been before (removed, replaced, or `data/` restored
    from an older backup) is recorded in the audit log and shown in the administrators' bell; a damaged key is shown
    too and is never used (a weak key would make the codes guessable). Codes are compared in constant time and turned
    back into an account only among the people the page was offered.
  - **Not accounted for:** someone with the server's files who replaces the key *and* removes the record that the
    installation had one (`data/person_code.made`) makes the change look like a first key: no notice. Restoring a
    backup made before this release also brings no notice. That person could read the accounts and `.env` anyway,
    so the notice is a tripwire for mistakes and careless access, not a defence against an intruder on the server.
    The codes protect the pages; they do not protect the server.
- **No page tells which names or e-mail addresses have accounts.** After a wrong password or code the sign-in and
  password reset pages bring the name box back empty for every name, with the same message. Sign-up gives a taken name
  or e-mail address (any letter case, also a deleted account's name or e-mail address) the same steps and last page as
  a free one and makes no account. An account waiting for approval answers a sign-in exactly like a wrong password,
  so signing up and then signing in tells nothing either.
  Informational: a name alone gives no password, code, access or data; signing in needs the password and the
  authenticator code or passkey, with lockouts after repeated failures, and the reset does not use e-mail.
  - **Accounted for:** the same reply at every step and the same counting of failed tries; open sign-up is off by
    default for new installations (sign-up links instead). Someone testing names is seen: every such sign-up is in
    the audit log and in the administrators' bell, and the Admin page's Sign-up conflicts tab lists the last
    7 days with the name, e-mail address and sign-in name typed, why no account was made and the state of the account
    it matched. The Audit portal's Sign-up conflicts tab gives the auditor the last `SIGNUP_CONFLICT_KEEP_DAYS` days
    (90 by default, 7 to 400) from the audit log (when, why, the account whose name was used, whether a sign-up link
    was used, a count per day), with what was typed, kept as long: older entries are removed on every new one, once
    a day and after the quarterly purge, and those beyond the newest 200 on every new one, with the counts in the
    audit log (`signup_entries_purged`); an entry with no usable time is kept and shown as "time unknown"; each view
    of the tab is in the audit log (`signup_values_viewed`, never a value), whatever `DATA_ACCESS_LOG` says; backups
    made earlier still hold older entries until those backups are removed. It names 10 or more in one hour as a sign
    of someone testing names. A sign-up link is used up by such a sign-up, so its
    holder tests one name per link. An account waiting for approval whose e-mail address is a disabled or deleted
    account's is marked on the Admin page, and approving it asks again.
  - **Not accounted for:** a person who picks a taken name by mistake is not told; their sign-up waits like any
    other until an administrator sees the bell and invites them. Two people still learn one fact, by design: the
    holder of a sign-up link (a free name ends "active", a taken one "waiting"; the link works once) and the holder
    of the first-run setup code (told plainly, as they control the server). A deleted account's e-mail address is
    kept, as a keyed hash only, for `DELETED_EMAIL_KEEP_MONTHS` (24 months); after that, or for an account deleted
    before this release, or when the key `data/person_code.key` can't be read, the address is free again.
- **What a connector sends is then protected by the receiving platform.** It goes to the CSIRT's own OpenCTI or MISP
  with its TLP and, in MISP, shared with your organisation only and never published; who can read it there is that
  platform's to decide. Whoever can read `.env` (`CONNECTOR_KEY_SECRET`) can decrypt the stored connector keys.
- **Peace of mind hides the bell**, so an administrator using it does not see the notice of a passkey added to their
  account; the audit log still records it.
- **Dependencies come from PyPI and the CDNs**, pinned to exact versions with their hashes (Python libraries
  installed with `--require-hashes`; browser libraries with integrity hashes), with an SBOM attached to every release.
  The checks on GitHub run `pip-audit` against known advisories; a compromised upstream package with no advisory yet
  is not something Looking Glass would catch.
- **The audit portal shows evidence, not verdicts.** Its 15 control checks give the facts, and the auditor decides.
- **Device-bound sessions depend on the browser.** Where the browser supports device-bound sessions (DBSC), a session is
  tied to a key the browser keeps in the computer's security chip, and a short-lived cookie that only that key can renew
  must come with every request. A browser without that support keeps the ordinary session cookie, still bound to its
  address and browser.
- **The report feed is signed with one key.** An installation takes a newer report feed only when it is signed with the
  key whose public half is in the code (`report_map.py`). Whoever holds the private key can sign a feed that
  installations accept; a new key comes only with a release.
- **Changed code files can be kept in bulk on the Code check.** An administrator can keep every changed file the
  release ships at once, with their own password, after a confirmation that lists each file. A kept file stays kept
  only while its content is unchanged, and every approval is cleared when a new release is installed. Code the release
  does not ship, at the top of a code folder or under `static/`, can never be kept. A file the administrator lists in
  `live_edits/ADDED` is shown as kept until the next release and is never moved.
- **Organisational patterns show researchers counts from 5 hosts up.** Below 5 a count reads "fewer than 5", also
  after ticking items (`HOSTPAT_FLOOR`). Counts at 5 or more are shown as numbers (some as "10 or more"), so comparing them is not prevented: a
  pattern's count on two days, or with and without one more ticked item, tells by how many hosts it differs.
  No address, host field or network under 5 hosts comes with it.
- **A person can change their own password.** It takes the current password and a fresh check (a passkey or an
  authenticator code) every time; the current password and the last five are refused. Someone who holds both the
  password and the second factor can still change it.

## 7. Why the security requirements are met

This is the assurance case. The threat model (sections 4 and 5) and the trust boundaries (section 3) are above; this
section argues that secure design principles were applied and that common implementation weaknesses are countered.

### Secure design principles

- **Least privilege.** The platform reads the database with a read-only account; the pipeline's account reaches its
  own database only, and there can add, change and delete rows but never drop or rename a collection or index; the web service runs in a systemd sandbox that can write only `data/`; each role gets only the
  permissions it needs, and management, Researcher/TI (researcher or threat intelligence analyst), advisor and auditor are exclusive roles.
- **Fail-safe defaults.** Every page needs a sign-in with a second factor; the service listens on this computer only
  until an administrator opens it to the network; roles without the *unmasked* permission see masked addresses;
  pipeline settings are locked; no backup is made without an encryption key; the quarterly purge stays off until an
  administrator confirms it, and even then never without a VALID quarterly report.
- **Complete mediation.** Every request is checked for its permission on the server, and every change for its CSRF
  token; nothing relies on the page hiding a button.
- **Separation of privilege.** Only the pipeline writes the database; a request that loosens the pipeline needs a
  second confirmation on the server; the auditor role is kept apart from administrators.
- **Economy of mechanism.** One shared function for each sensitive job: one address finder for every masker, one CSV
  writer that neutralises formulas, one audit log.
- **Open design.** The code is public (AGPL-3.0); security rests on keys (`REF_SECRET`, TOTP secrets, TLS and signing
  keys), not on the secrecy of the code.
- **Defence in depth.** Report values are inserted as text and the Content Security Policy blocks scripts that slip
  through; a bug in the web app still meets the read-only account and the sandbox; the audit log's chain is checked
  again offline by the auditor.

### Common implementation weaknesses (OWASP Top 10, 2021)

| Weakness | How Looking Glass counters it |
|---|---|
| A01 Broken access control | Permissions and masking on the server, findings as channels; the access checks in the test suite |
| A02 Cryptographic failures | scrypt passwords, TLS 1.2 and newer, SHA-256 and HMAC-SHA-256, encrypted backups |
| A03 Injection | No request value reaches a database query as an operator; values are written into pages as text, with a per-request CSP nonce; CSV cells that look like formulas are neutralised |
| A04 Insecure design | This threat model, kept true with every release (section 8), and outside reviews |
| A05 Security misconfiguration | A hardened service unit, security headers, plain error pages, error answers that show only messages written for the reader, and an installer that refuses to open the service to the whole internet without HTTPS |
| A06 Vulnerable and outdated components | Python and browser libraries pinned with hashes, `pip-audit` on every push, an SBOM with every release |
| A07 Identification and authentication failures | A second factor for every account, passkeys on public installations, a fresh check before high-value actions, lockouts, sessions bound to their browser and address; device-bound sessions (DBSC) where the browser keeps a key in its security chip, so a copied session cookie is refused even from the same network |
| A08 Software and data integrity failures | Signed commits and tags, CI actions pinned to a commit, DKIM-checked report e-mails; a release holds exactly the files it lists, never a service unit or other file an installation writes for itself (a check refuses one) |
| A09 Security logging and monitoring failures | A hash-chained audit log and the administrators' bell |
| A10 Server-side request forgery | Looking Glass contacts a fixed list of services, plus the OpenCTI or MISP an administrator sets up as a connector (HTTPS, certificate checked, never this computer or a metadata address, no redirects), and follows only Shadowserver's download links; a guard in CI fails any check that tries to reach anywhere else |

Static analysis (Bandit, CodeQL, Ruff, ShellCheck) and the full test suite run before every release.

## 8. Keeping this page true

- A new feature that crosses a boundary in section 3, or touches an asset in section 4, adds its row to section 5,
  with its control, in the same release.
- A risk that is fixed moves from section 6 to section 5. A new one is added to section 6 before the release, not
  after.
- The security check (`platform/security_testing/security_retest.py`) and the test suite
  (`platform/tests/run_all_checks.sh`, on a test system with made-up data) must pass before a release.
- After every release, this page and Security are checked against the release's CHANGELOG, in the repository and on
  the documentation site (built from these same files).
