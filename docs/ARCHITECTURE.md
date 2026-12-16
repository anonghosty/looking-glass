# Architecture and threat model

How Looking Glass is built, its trust boundaries, what an attacker would want, what stops each attack, and the risks
that remain. Control details: [Security](SECURITY.md); the audit log's logic:
[How the audit log proves itself](AUDIT_LOG_PROOF.md).

---

## 1. The parts

Two programs share one database, by default all on one server:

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
| **Pipeline** (`database/`) | On its schedule (every 30 minutes recommended): fetches the reports (mailbox read-only, or Shadowserver's report API), checks the sender, unzips within limits, loads each CSV row into MongoDB | the installing user's cron, outside the web app's sandbox | its folders, and its own database through `lookingglass_pipeline` |
| **MongoDB** | One document per report row | `mongod` on 127.0.0.1, or an internal server | n/a |
| **Platform** (`platform/`) | The web app: map, services, Intel gathered, findings, Executive portal, advisories, Audit portal | systemd service with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` (home hidden; only the Looking Glass folder and the server's added-files list, read-only, brought back); nothing in `data/` can be run | only `data/`; the database through the read-only `lookingglass_ro` |
| **Unusual activity counter** (`unusual_worker.py`) | Hourly counts per network and report against its own normal; never an address | own timer, same sandbox | only `data/` |
| **Connector sender** (`connectors_worker.py`) | Every 15 minutes, only with a target an administrator turned on: sends Looking Glass's own analysis to the CSIRT's OpenCTI or MISP | own timer, same sandbox | only `data/` |
| **Update helper** (`deploy/update_run.py`) | Only on an administrator's request in Settings: installs the release tag signed with the maintainer's key | own systemd path unit, started by a request in `data/update/` | the Looking Glass folder, as the installation's user; `data/` read-only except `data/update/` |
| **Browser** | Shows the pages; report data inserted as text under a strict Content-Security-Policy | the user's computer | nothing, except through the signed-in API |

**Where the database may be:** on this server (127.0.0.1, the default) or an internal MongoDB on your own network. A
database whose address, or any address its name resolves to, is public is refused, with no setting to allow it. A remote
one needs TLS (`MONGO_TLS=1`, certificate and name checked) unless `MONGO_ALLOW_PLAINTEXT=1` says the link is trusted. A
local MongoDB adds an internal address only when the platform runs elsewhere. Looking Glass never writes into another
program's data.

**One Linux user** (the installer's, never root) runs both programs; they are kept apart only by the platform's systemd
sandbox (writes only `data/`, no `/run/user` or D-Bus) and separate database accounts. A shell as that user outside the
sandbox has the pipeline's account: guard it like an administrator login.

The only way back from the web app to the pipeline is Settings → Workers: a request file in `data/pipeline_requests/`,
re-checked by the pipeline; a **less strict** one waits for a confirmation on the server
([Security](SECURITY.md#pipeline-settings-from-the-web-app-settings--workers)).

## 2. From a report to an advisory

1. **Arrives:** a Shadowserver e-mail or report API file; only the pipeline touches it.
2. **Checked:** DKIM on the message as downloaded; zips unpacked within limits counted on the real bytes, names kept in
   their folder; one-off special reports loaded apart.
3. **Stored:** one document per CSV row; duplicates refused by a unique index.
4. **Seen:** analysts see addresses; researchers threat data with addresses masked (and lasting codes for patterns under
   5 hosts); management numbers and C2 / sinkhole domains by name, an IP-address C2 as "IP address 1, 2…"; external
   viewers everything masked on three pages (`external_access.py`); the auditor only the audit log and its evidence.
5. **Followed up:** a finding is a channel; every hand-over names a person; only its people (and admins) open it.
6. **Advised:** the advisor drafts one advisory per organisation, generates the PDF and marks it sent; every step is
   audited.
7. **Audited:** every sign-in, change, export and host-level view goes into a hash-chained audit log (views can be
   turned off on the server only; exports and downloads always logged); the auditor verifies a proof package offline.

## 3. Trust boundaries

| # | Boundary | What crosses it | What is checked there |
|---|---|---|---|
| B1 | Internet → pipeline | e-mails and report files | DKIM by the expected signer; zip limits; safe file names; HTTPS to Shadowserver, API requests signed (`HMAC2`) |
| B2 | Pipeline → database | report rows | own role (`lookingglass_pipeline_on_<database>`): rows, collections and indexes on its database only; no drop or rename (no `readWrite`), no other databases, no account management |
| B3 | Database → platform | report rows | read-only account; every value treated as untrusted text |
| B4 | Network → platform | HTTP requests | `ACCESS_MODE` and allow list; host-name check (DNS rebinding); HTTPS for remote sign-in; 64 KB limit; Caddy in front on private and public; Looking Glass on 127.0.0.1 only |
| B5 | Signed-in user → data | API calls | permissions and masking on the server; CSRF token and same-origin checks on changes |
| B6 | Platform → pipeline | setting requests | re-checked by the pipeline; loosening needs a server-side confirmation bound to the request's SHA-256 |
| B7 | Platform and pipeline → outside services | look-ups | only what each needs: AS numbers (PeeringDB, RIPEstat), CVE IDs (NVD, FIRST, CISA), malware hashes and families (Malpedia), place names (Mapbox); Shadowserver's DKIM key name over HTTPS to 1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4 (certificates checked) when DNS TXT is dropped (`MAIL_AUTH_DNS_SERVERS`). No constituent IP address |
| B8 | Server → auditor | the proof package | the auditor's own standard-library verifier off the server; an earlier head kept by the auditor; signed daily checkpoints, optionally copied elsewhere (`AUDIT_CHECKPOINT_COPY_DIR`) |
| B9 | Analyst → the Looking Glass creator | a decoding request | sent by hand only: up to 5 request lines with infection names, other values as `<value>`, addresses as `<address>`, the path reduced to its shape (best effort: plain path words and file names stay, other segments read `<seg>`, `<n>`, `<long>`, `<address>` or `<email>`; a plain-word name stays, so the administrator checks the exact lines); no host, user agent or count; TLP confirmed; recorded as an export; to a private report on [HTTP Requests Decoding](https://github.com/anonghosty/http-requests-decoding), never a public issue |
| B10 | Platform → pipeline | the quarterly purge permit | only for a VALID quarterly report while an administrator has turned the purge on (password again, `purge_confirmed.json`, also required by the pipeline); the pipeline recomputes the dates, refuses a differing or late permit or a cutoff within 31 days, deletes only report rows before the cutoff, once per quarter |
| B11 | Platform → the CSIRT's OpenCTI or MISP | own analysis per report day: devices as victims, malware, CVEs, ATT&CK; never raw rows, findings, notes, names, time to act or combination codes | administrators only, passkey or code on every change; saved after a passed test; HTTPS, certificate checked; address resolved once, this computer, link-local, cloud metadata and reserved refused; no redirects, 20 seconds, 1 MB; key encrypted (`CONNECTOR_KEY_SECRET`), never sent back; every send audited and on the Data sent out tab |

## 4. What an attacker would want

| Asset | Where | Why it matters |
|---|---|---|
| **Constituent identities**: IP addresses, host and network names | MongoDB; shown to analysts | A target list of vulnerable or infected hosts |
| **Credentials**: mailbox and database passwords, the Shadowserver API key, `REF_SECRET`, `CONNECTOR_KEY_SECRET`, TLS key, session store | `.env`, `data/` (mode 600), `/etc/looking-glass/mongo-admin.env` (root only) | They open everything else; `REF_SECRET` makes masked labels unguessable |
| **The audit log** | `data/audit.log`, archives, `audit.head`, `audit.seal`, `data/audit_signing/`, `data/audit_checkpoints/` | The evidence auditor and CSIRT rely on |
| **Report integrity** | the pipeline's intake, MongoDB | Forged reports send people after the wrong hosts |
| **Pipeline settings** | the pipeline's `.env` | Turning off the sender check or unzip limits opens the intake |
| **Findings and advisories** | `data/findings.json`, `data/advisories/` | Who is affected and what to do; not for every role |
| **Accounts and roles** | `data/users.json`, roles | A role change opens everything above |
| **Passkeys** | `data/passkeys.json` (public keys, mode 600) | An added passkey is a lasting way in |
| **Connector keys** | `data/connector_keys.enc` (mode 600, under `CONNECTOR_KEY_SECRET`) | They write into the CSIRT's OpenCTI or MISP |
| **The code book** | `data/combo_codes.json` | The selection behind every code, possibly an address |

## 5. Who might attack, and what stops them

### A1. Someone on the network, with no account

| Threat | Control |
|---|---|
| Reach pages or the API without signing in | Sign-in everywhere: password (scrypt) plus authenticator code, or a passkey |
| Replay an authenticator or recovery code | Each works once, checked again when recorded |
| Guess passwords | 5 failures per account and address lock 15 minutes (`LOGIN_ACCOUNT_LOCK_MIN`, 5 to 240); 20 per address an hour; same answer and timing |
| Steal or plant a session | Server-side hashed sessions; new ID at sign-in; HttpOnly, SameSite=Strict, Secure, `__Host-`; bound to address and browser; DBSC where supported |
| CSRF or DNS rebinding | CSRF token, JSON only, `Origin` and `Sec-Fetch-Site` checks, host allow list; sign-out needs the CSRF token too |
| Become the first administrator | One-time setup code readable only on the server; HTTPS only from another computer; a misconfigured proxy can't make everyone local |
| Inject script through report values | Inserted as text; CSP with nonce, no eval, no inline handlers; formula-like CSV cells neutralised |
| Relay a password and code through a look-alike site | Passkeys on `public` installations; an internal installation seeing internet sign-ins says so in the bell |
| Slow connections | Caddy on `private` and `public`, time limits, 100 connections per address; older installations reminded daily and adopt it with `deploy/caddy_front.sh adopt` (asks first, keeps copies, rolls back, refuses a foreign Caddyfile, audited) |
| Learn internals from errors | Only messages written for the reader (`user_words.py`); detail to the log |
| Probe the health check | `/healthz` answers this computer only; others get not-found |

### A2. Someone who can send e-mail to the mailbox

| Threat | Control |
|---|---|
| A forged "Shadowserver" report | DKIM on the message as downloaded, From bound to the signer; a parser mismatch is `permerror`; `MAIL_AUTH=enforce` holds back failures |
| Mail signed by their own domain | With the check on (record only or blocking), quarantined whatever the blocking setting (nothing loaded, links not fetched, attachments hashed, weak keys named); counted apart (Not from Shadowserver) and in the Quarantined e-mail PDF and CSV; files purged after `QUARANTINE_KEEP_DAYS` (10), records kept |
| An extra header above a genuine signed report | More From, Content-Type, Content-Transfer-Encoding or MIME-Version headers than signed: not a pass |
| Zip bomb or path climbing | Limits on real bytes (size, ratio, files, free disk), bombs quarantined; password-protected zips refused and quarantined |
| A report that stops loading for good | Bad rows counted, the rest loads; a file killing its loader alone on 2 runs goes to `quarantine/loader/`; one run at a time (`shared/.pipeline.lock`) |
| Wipe every report through code in the pipeline | Its account cannot drop or rename (not `readWrite`); older installations: `create_pipeline_db_user.py --update-rights` |
| Other links or huge downloads | Only `https://dl.shadowserver.org/` links (`LINK_RE`), capped at the unzip limit |
| A report type that skews the figures | Special reports loaded apart, never in totals or trends |
| A report left out silently | The run fails (exit code 1); bell and Task monitor say what; unknown CSV names repeated every run; TLD reports listed in Reports not loaded (administrators, names only, logged and sealed); unread report types named on the bell |

### A3. A signed-in user stepping outside their role

| Threat | Control |
|---|---|
| A researcher or external viewer reads addresses | Server-side masking, HMAC labels under `REF_SECRET`; alias-only network filters; unlisted networks a keyed hash of the AS number; allowlisted report fields; the one address finder every masker shares |
| Follow one rare host over time | No lasting code under 5 hosts for external viewers and demo mode; researchers get it (section 6) |
| Test a guessed address against an analyst code | Random codes, resolved only through the code book |
| Single out a host through organisational patterns | Counts only; under 5 reads "fewer than 5", also after ticking; only items 5 or more hosts carry; networks named from 5 hosts; analysts' views logged |
| Open someone else's finding or advisory | Participants and admins only |
| Change Settings, roles or accounts | Server-side permissions; exclusive and fixed roles; last administrator kept; 5-day sessions need a fresh sign-in after 12 hours |
| Read or download host data quietly | Every export and host-level view audited with filters (views off on the server only; exports always logged) |
| See sign-up conflicts or quarantine evidence without the role | `users`, `settings` and `audit` permissions checked on the server; every download audited and sealed; the auditor's Sign-up conflicts tab keeps `SIGNUP_CONFLICT_KEEP_DAYS` days (90 by default, 7 to 400), removes those beyond the newest 200 on every new one (`signup_entries_purged`) and audits each view (`signup_values_viewed`) |
| Hide among self-test entries | Recognised by reserved names and markers only; kept in the chain; shown with *Include self-test events* |
| Tie up the CPU via the address finder | Candidates of at most 45 characters; logged values cut first |
| Flood heavy requests | 3 at once and 240 a minute per person (`HEAVY_PER_USER`, `HEAVY_PER_MINUTE`), then 429 |
| Get another role's answer from a cache | Keys hold role, permissions, Peace of mind and full address; per-person answers never cached; day-results keyed on day, filters and masking |
| Read a decoded beacon's device ids | Only with *unmasked*; researchers get threat-side parts from 5 devices; hand-over devices for analysts and admins, logged |
| Send a report that no longer matches the advisory | Text fingerprint; drafted and sent refused until regenerated |
| Register "Grace" beside "grace" | Case-insensitive names and e-mail addresses |
| Abuse a left-open session or malware in the browser | Fresh check, valid 10 minutes, before complete or unmasked downloads, unmasking, tracing, settings, the purge and advisories; every time for accounts, roles, sign-up links, connectors, passkeys, own password and the sign-in check; one table (`stepup.py`); forbidden changes refused first |
| Add or remove someone's passkey | Asks every time (except the first two); owner's bell for 7 days; audited |
| Send constituent data out through a connector | Administrators only, confirmed every time; own analysis only; every send audited and visible to the auditor |
| Read addresses through Unusual activity | Counts only; devices and Confirm and Dismiss need *unmasked* |

### A4. A takeover of the web app through a bug

| Threat | Control |
|---|---|
| Loosen the pipeline (sender check, unzip limits, API key, quarantine time) | Server-side confirmation bound to the SHA-256; untrusted request folder (no symlinks, plain files, fixed fields, control characters removed) |
| A held-back e-mail releases itself | Attachments in `files/`; a reserved name (`RELEASE`, `meta.json`) blocks release; only an administrator's confirmed release |
| Write to the database | Read-only account, verified by `deploy/create_readonly_db_user.py` |
| Read the database administrator's password | Root-only `/etc/looking-glass/mongo-admin.env` |
| Write outside `data/` | systemd sandbox (`systemd-analyze verify`); no `/run/user` or D-Bus, so no self-confirmation |
| Forge a purge permit | The pipeline needs the administrator's confirmation (`purge_confirmed.json`), recomputes dates, keeps 31 days, deletes only report collections once per quarter; findings, cases, advisories and quarterly reports never deleted; audited |
| Point a connector inside | `connector_net.py`: HTTPS, certificate checked, address pinned, internal, metadata, multicast and reserved refused, no redirects, 20 seconds, 1 MB |
| A shell as the Linux user, outside the sandbox | **Not stopped.** It can edit the pipeline's `.env` and confirm requests. Protect the account (SSH keys, no shared password, no passwordless sudo); section 6 |

### A5. Someone who edits the audit log

| Threat | Control |
|---|---|
| Change, insert or remove an entry | Hash chain; `audit.head` for cut ends; removed archives leave their last link |
| Delete an archive and plant notes | Chain whole from seal to head in portal and verifier; notes matched to rotation entries |
| Rewrite the whole chain with server control | Not preventable on the server: daily signed checkpoints copied off the server (`AUDIT_CHECKPOINT_COPY_DIR`) and the auditor's earlier head; the signing key is on the server, so only copies kept elsewhere cannot be redone ([How the audit log proves itself](AUDIT_LOG_PROOF.md)) |

## 6. What remains

Known and accepted risks, or left to the operator:

- **A small code can be followed day to day:** researchers get lasting codes for patterns under 5 hosts, in practice a name for one or two devices; external and demo mode do not (`small_codes.py`).
- **Root on the server can do anything:** read every secret and report and rewrite the audit log; only the auditor's off-server head counters that. Passwordless sudo counts as root.
- **Data at rest is not encrypted, except backups:** MongoDB and `data/` rely on modes 600 and 700, so use disk encryption; backups (`manage/backup.sh`) are encrypted to your public key (age or GnuPG) unless `--unencrypted` (CIS map: LG-10 → 3.11).
- **One Linux user runs both programs (the users are not split):** a shell as that user outside the sandbox can change the pipeline's settings and confirm its own requests; guard it like an administrator account.
- **The sender check only records by default** (`MAIL_AUTH=log`): a forged unsigned "Shadowserver" e-mail is loaded and flagged until you switch to `enforce` or use the report API ([CONFIGURATION.md](CONFIGURATION.md)).
- **Advisories carry no digital signature:** recipients trust the channel they arrive by.
- **`REF_SECRET` is the key to masking:** whoever holds it can compute every label; keep it in `.env` only and change it if it leaks.
- **Legitimate access is logged, not prevented:** nothing stops a person reading, noting or photographing what their role shows (whole constituency, no alert on many views); misuse is found in the log or by Trace a leak, copies are capped (`COPY_PER_DAY`, `COPY_CHARS_PER_DAY`), and view logging can be turned off only on the server (`DATA_ACCESS_LOG=0`), never from the browser, which the Audit portal then states.
- **The browser contacts outside hosts after sign-in:** Mapbox tiles and pinned unpkg libraries see the viewer's IP address and time, no report data.
- **"Devices" are IP addresses:** NAT and DHCP skew counts; the Executive portal says so.
- **One server, no failover:** recovery depends on backups kept elsewhere.
- **Authenticator codes can be relayed** by a look-alike site where the sign-in check is not Passkey (Passkey is the default only for a public installation with Caddy for a domain).
- **The sign-in check is changed from the browser:** confirmed every time, a passkey needed to leave Passkey; `SIGNIN_CHECK` in `.env` changes it on the server.
- **A fresh check lasts 10 minutes:** within it, downloads, unmasking and settings do not ask again (account, role, sign-up link, connector, passkey, sign-in check, own password and update changes always ask).
- **Updating from Settings trusts the maintainer's signing key:** a stolen key could sign a bad release; the fixed fingerprint stops any other key GitHub serves.
- **Sign-in names stay on the server, but whoever reads `data/person_code.key` can compute known names' codes:** a replaced key plus a removed `data/person_code.made`, or a restore of a pre-release backup, raises no notice; a tripwire, not a defence against an intruder on the server. The codes protect the pages; they do not protect the server.
- **Account names can leak to two people:** a sign-up link holder (a taken name ends "waiting") and the setup-code holder; a person who picks a taken name is not told, 10 or more taken-name sign-ups in one hour are flagged, and a deleted account's e-mail hash is kept only `DELETED_EMAIL_KEEP_MONTHS` (24 months; none for accounts deleted before this release or with an unreadable key).
- **What a connector sends is then protected by the receiving platform;** it goes with its TLP and, in MISP, shared with your organisation only and never published; who can read it there is that platform's to decide; whoever can read `CONNECTOR_KEY_SECRET` can decrypt the stored connector keys.
- **Peace of mind hides the bell,** including a passkey-added notice; the audit log still records it.
- **Dependencies come from PyPI and CDNs,** pinned with hashes and an SBOM; a compromised package with no advisory yet is not caught.
- **The audit portal shows evidence, not verdicts:** the auditor decides on the 15 control checks.
- **Device-bound sessions depend on the browser:** without DBSC support the session is bound to address and browser only.
- **The report feed is signed with one key** (public half in `report_map.py`); its holder can sign an accepted feed, and a new key comes only with a release.
- **Changed code files can be kept in bulk on the Code check** (own password, each file listed); kept only while unchanged and until the next release; unshipped code at a code folder's top or under `static/` never; `live_edits/ADDED` files show as kept until the next release and are never moved.
- **Organisational pattern counts from 5 up can be compared** (two days, or one more tick) to learn differences (`HOSTPAT_FLOOR`); no address, host field or network under 5 comes with it.
- **A person can change their own password** with the current one and a fresh check (the last five refused); whoever holds both factors can too.

## 7. Why the security requirements are met

### Secure design principles

- **Least privilege:** read-only platform database account; pipeline account without drop or rename; sandbox writing only `data/`; exclusive roles (management, Researcher/TI, advisor, auditor).
- **Fail-safe defaults:** second factor everywhere; listening on this computer until opened; masked without *unmasked*; pipeline settings locked; no backup without an encryption key unless asked; purge off until confirmed and only with a VALID quarterly report.
- **Complete mediation:** permission and CSRF checked on the server for every request.
- **Separation of privilege:** only the pipeline writes the database; loosening needs a server-side confirmation; the auditor apart from administrators.
- **Economy of mechanism:** one address finder, one formula-safe CSV writer, one audit log.
- **Open design:** public code (AGPL-3.0); security rests on keys, not secrecy.
- **Defence in depth:** text insertion plus CSP; read-only account plus sandbox; the audit chain re-checked offline.

### Common implementation weaknesses (OWASP Top 10, 2021)

| Weakness | How Looking Glass counters it |
|---|---|
| A01 Broken access control | Server-side permissions and masking, findings as channels, access tests |
| A02 Cryptographic failures | scrypt, TLS 1.2 and newer, SHA-256 and HMAC-SHA-256, encrypted backups |
| A03 Injection | No request value as a query operator; text insertion with a CSP nonce; formula-safe CSV |
| A04 Insecure design | This threat model, kept true every release, and outside reviews |
| A05 Security misconfiguration | Hardened unit, security headers, plain errors, no opening to the whole internet without HTTPS |
| A06 Vulnerable and outdated components | Hash-pinned libraries, `pip-audit` on every push, an SBOM per release |
| A07 Identification and authentication failures | Second factor, passkeys on public installations, fresh checks, lockouts, bound sessions, DBSC |
| A08 Software and data integrity failures | Signed commits and tags, commit-pinned CI actions, DKIM-checked reports; a release holds exactly its listed files |
| A09 Security logging and monitoring failures | Hash-chained audit log and the administrators' bell |
| A10 Server-side request forgery | A fixed list of services plus checked connectors; only Shadowserver download links; a CI guard fails any other outbound call |

Static analysis (Bandit, CodeQL, Ruff, ShellCheck) and the full test suite run before every release.

## 8. Keeping this page true

- A feature crossing a boundary (section 3) or touching an asset (section 4) adds its section 5 row in the same release.
- A fixed risk moves from section 6 to section 5; a new one is added before the release.
- `platform/security_testing/security_retest.py` and `platform/tests/run_all_checks.sh` (test system, made-up data)
  must pass before a release.
- After every release, this page and Security are checked against the CHANGELOG.
