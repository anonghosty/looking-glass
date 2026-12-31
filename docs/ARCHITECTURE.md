# Architecture and threat model

Controls: [Security](SECURITY.md); the audit log: [How the audit log proves itself](AUDIT_LOG_PROOF.md).

---

## 1. The parts

Two programs share one database, by default on one server:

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
| **Pipeline** (`database/`) | Fetches, checks, unzips and loads the reports (every 30 minutes recommended; mailbox read-only, or the report API) | the installer's cron, outside the sandbox | its folders; its database through `lookingglass_pipeline` |
| **MongoDB** | One document per report row | `mongod` | n/a |
| **Platform** (`platform/`) | The web app and its portals; starts its own `manage/fetch_offline_names.py` for public lists | systemd with `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=tmpfs` (only its folder, `shared/` and named files, read-only); nothing in `data/` can be run | only `data/`; the database through the read-only `lookingglass_ro` |
| **Unusual activity counter** (`unusual_worker.py`) | Hourly counts against each network's own normal; no address | own timer, same sandbox | only `data/` |
| **Connector sender** (`connectors_worker.py`) | Every 15 minutes, to targets an administrator turned on | own timer, same sandbox | only `data/` |
| **Update helper** (`deploy/update_run.py`) | Installs a release tag signed with the maintainer's key, on request in Settings | own systemd path unit, started by a request in `data/update/` | the Looking Glass folder; `data/` read-only except `data/update/` |
| **Browser** | Shows report data as text under a strict Content-Security-Policy | the user's computer | nothing, except through the signed-in API |

**The database** is on this server (127.0.0.1, the default) or an internal network; a public address, or a name
resolving to one, is always refused. A remote one needs TLS (`MONGO_TLS=1`) unless `MONGO_ALLOW_PLAINTEXT=1`.

**One Linux user** (never root) runs both programs, kept apart by the sandbox and separate database accounts.

The web app reaches the pipeline only through Settings → Workers requests (`data/pipeline_requests/`; B6,
[Security](SECURITY.md#pipeline-settings-from-the-web-app-settings--workers)).

## 2. From a report to an advisory

1. **Arrives** by e-mail or the report API; only the pipeline touches it.
2. **Checked:** DKIM, zip limits; special reports loaded apart.
3. **Stored:** one document per CSV row; duplicates refused by a unique index.
4. **Seen** by role: analysts see addresses; researchers masked threat data; management numbers; external viewers
   three masked pages (`external_access.py`); the auditor the audit log and LG Activity.
5. **Followed up** as a finding (a channel; every hand-over names a person), then **advised:** one advisory per
   organisation.
6. **Audited** in a hash-chained log the auditor verifies offline.

## 3. Trust boundaries

| # | Boundary | What crosses it | What is checked there |
|---|---|---|---|
| B1 | Internet → pipeline | e-mails and report files | DKIM; file and zip limits; safe file names; API requests signed (`HMAC2`) |
| B2 | Pipeline → database | report rows | own role (`lookingglass_pipeline_on_<database>`) on its database only; no drop or rename (no `readWrite`), no account management |
| B3 | Database → platform | report rows | read-only account; every value untrusted text |
| B4 | Network → platform | HTTP requests | `ACCESS_MODE` and allow list; host-name check; HTTPS for remote sign-in; size limits; Caddy in front, Looking Glass on 127.0.0.1 |
| B5 | Signed-in user → data | API calls | permissions and masking on the server; CSRF token and same-origin checks |
| B6 | Platform → pipeline | setting requests | re-checked by the pipeline; loosening needs a server-side confirmation bound to the request's SHA-256, except the mail server's expired certificate (A4) |
| B7 | Platform and pipeline → outside services | look-ups | only AS numbers, CVE IDs, malware hashes and families, place names, and Shadowserver's DKIM key name (over HTTPS from Cloudflare or Google when DNS TXT is dropped, `MAIL_AUTH_DNS_SERVERS`), and a visitor's address to an external source an administrator enabled (`outside_sources.py`); no constituent IP address, as the constituency's AS numbers or ranges tell it; a key only to its own source (Settings → Keys) |
| B8 | Server → auditor | the proof package | verified off the server against an earlier head and signed daily checkpoints (copies: `AUDIT_CHECKPOINT_COPY_DIR`) |
| B9 | Analyst → the Looking Glass creator | a decoding request | by hand only: up to 5 request lines, values as `<value>`, addresses as `<address>`, path segments as `<seg>`, `<n>`, `<long>` or `<email>` (best effort: the administrator checks the lines); no host, user agent or count; TLP confirmed; logged as an export; a private report on [HTTP Requests Decoding](https://github.com/anonghosty/http-requests-decoding) |
| B10 | Platform → pipeline | the quarterly purge permit | only for a VALID quarterly report, purge confirmed (`purge_confirmed.json`); the pipeline recomputes the dates, refuses a late or differing permit or a cutoff within 31 days, deletes only report rows, once per quarter |
| B11 | Platform → the CSIRT's OpenCTI or MISP | own analysis per report day; never raw rows, findings, notes, names or codes | administrators only, a fresh check on every change; HTTPS, certificate checked, address pinned, internal and reserved refused; no redirects, 20 seconds, 1 MB; key encrypted (`CONNECTOR_KEY_SECRET`); every send audited |
| B12 | Server → the second computer (optional) | audit entries, web requests, encrypted backups | SSH, host key pinned, one key that starts one program which only adds; an account of its own that reads only these; names and details sealed to the backup key ([After a break-in](AFTER_A_BREAK_IN.md)) |

## 4. What an attacker would want

| Asset | Where | Why it matters |
|---|---|---|
| **Constituent identities**: addresses, host and network names | MongoDB; shown to analysts | A target list |
| **Credentials**: mailbox and database passwords, the API key, `REF_SECRET`, `CONNECTOR_KEY_SECRET`, TLS key, session store | `.env`, `data/` (mode 600), `/etc/looking-glass/mongo-admin.env` (root only) | They open everything else |
| **The audit log** | `data/audit.log`, archives, `audit.head`, `audit.seal`, `data/audit_signing/`, `data/audit_checkpoints/` | The evidence |
| **Report integrity** | the pipeline's intake, MongoDB | Forged reports misdirect follow-up |
| **Pipeline settings** | the pipeline's `.env` | Loosened checks open the intake |
| **Findings and advisories** | `data/findings.json`, `data/advisories/` | Who is affected and what to do |
| **Accounts and roles** | `data/users.json`, roles | A role change opens everything above |
| **Passkeys** | `data/passkeys.json` (mode 600) | An added passkey is a lasting way in |
| **Connector keys** | `data/connector_keys.enc` (mode 600, under `CONNECTOR_KEY_SECRET`) | They write into the CSIRT's OpenCTI or MISP |
| **Keys of outside sources** | `data/source_keys.enc` (the same) | Look-ups in the CSIRT's name |
| **The code book** | `data/combo_codes.json` | The selection behind every code |

## 5. Who might attack, and what stops them

### A1. Someone on the network, with no account

| Threat | Control |
|---|---|
| Reach pages without signing in | Password (scrypt) plus authenticator code, or a passkey, everywhere |
| Replay an authenticator or recovery code | Each works once |
| Guess passwords | Repeated failures lock the account for that address, then the address itself, for longer each time it happens again within 30 days ([Configuration](CONFIGURATION.md)); same answer and timing |
| Lock everyone out behind a shared address | A browser that completed a sign-in in the last 90 days may still sign in to its account, with password and code ([Security](SECURITY.md#known-browsers)). An administrator can lift a lock |
| Use a stolen password | The second factor; a suspicious unfinished sign-in shows in the bell for 7 days |
| Steal or plant a session | Hashed server-side sessions, new ID at sign-in; HttpOnly, SameSite=Strict, Secure, `__Host-`; bound to the browser; DBSC |
| CSRF or DNS rebinding | CSRF token (sign-out too), JSON only, `Origin` and `Sec-Fetch-Site` checks, host allow list |
| Become the first administrator | One-time setup code readable only on the server; HTTPS from another computer |
| Inject script through report values | Inserted as text; CSP with nonce for scripts and styles, no eval; formula-safe CSV |
| Relay a password and code through a look-alike site | Passkeys on `public` installations; internet sign-ins to an internal installation reported in the bell |
| Harmful text in a request, read later in the visitors' log | Shown as text, unusual characters as numbers; the log's size is limited |
| Two strangers are taken for one visitor | Shown only as a clue, in a host's window |
| Slow connections | Caddy, with time and connection limits; where the bell says it is missing, `deploy/caddy_front.sh adopt` |
| Learn internals from errors | Only messages written for the reader (`user_words.py`) |
| Probe the health check | `/healthz` answers this computer only |

### A2. Someone who can send e-mail to the mailbox

| Threat | Control |
|---|---|
| A forged "Shadowserver" report | DKIM on the message as downloaded, From bound to the signer; a parser mismatch is `permerror`; `MAIL_AUTH=enforce` holds back failures |
| Mail signed by their own domain | Quarantined, nothing loaded, counted apart (Not from Shadowserver); files kept up to `QUARANTINE_MAX_MB`, purged after `QUARANTINE_KEEP_DAYS`; records kept (`QUARANTINE_RECORD_DAYS`) |
| A genuine signed report changed on the way | More of a header the pipeline reads than signed, or a needed one unsigned: not a pass |
| Zip bomb, full disk or path climbing | Limits on real bytes (size, ratio, files) and name length; `ZIP_KEEP_FREE_MB` of disk kept free, attachments included; bombs and password-protected zips quarantined |
| A report that stops loading for good | Bad rows counted, the rest loads; a file that kills its loader twice goes to `quarantine/loader/`; one run at a time (`shared/.pipeline.lock`) |
| Wipe every report through code in the pipeline | Its account cannot drop or rename; after an update from an older release run `create_pipeline_db_user.py --update-rights` once |
| Other links or huge downloads | Only `https://dl.shadowserver.org/` links (`LINK_RE`), capped at the unzip limit |
| A report type that skews the figures | Special reports never in totals or trends |
| A report left out silently | The run fails (exit code 1) and the bell and Task monitor say why; unknown and unread report types named |

### A3. A signed-in user stepping outside their role

| Threat | Control |
|---|---|
| A researcher or external viewer reads addresses | Server-side masking with HMAC labels under `REF_SECRET`; allowlisted fields; one address finder for every page |
| Follow one rare host over time | No lasting code under 5 hosts for external viewers and in demo mode |
| Test a guessed address against an analyst code | Random codes, resolved only through the code book |
| Single out a host through organisational patterns | Counts only; under 5 reads "fewer than 5"; networks named from 5 hosts |
| Open someone else's finding or advisory | Participants and admins only |
| Change Settings, roles or accounts | Server-side permissions; exclusive and fixed roles; last administrator kept; the first one removed only on the server |
| Read or download host data quietly | Every export and host-level view audited (views off on the server only) |
| See sign-up conflicts or quarantine evidence without the role | `users`, `settings` and `audit` permissions checked on the server; every download audited and sealed; the auditor's Sign-up conflicts tab keeps `SIGNUP_CONFLICT_KEEP_DAYS` days (90 by default, 7 to 400), removes those beyond the newest 200 on every new one (`signup_entries_purged`) and audits each view (`signup_values_viewed`) |
| Hide among self-test entries | They stay in the chain, so the auditor can check them too |
| Tie up the CPU via the address finder | Candidates have a length limit |
| Send text that cannot be stored | Refused (`stored_text.py`) |
| Flood heavy requests | Limited per person (`HEAVY_PER_USER`, `HEAVY_PER_MINUTE`) |
| Get another role's answer from a cache | Keys hold role, permissions, Peace of mind and full address; per-person answers never cached |
| Read a decoded beacon's device ids | Only with *unmasked*; researchers get threat-side parts from 5 devices |
| Send a report that no longer matches the advisory | Text fingerprint; refused until regenerated |
| Register "Grace" beside "grace" | Case-insensitive names and e-mail addresses |
| Abuse a left-open session or malware in the browser | A fresh check (`stepup.py`) before sensitive downloads and changes |
| Find a password typed at the sign-in | Never in the audit log. Of a password only whether it met the rules is counted, per address; `data/tried_names.json` (30 days) leaves out what meets them ([Security](SECURITY.md#tried-names)) |
| Learn which names are [decoys](SECURITY.md#decoy-names) | A try gets the answer of any unknown name, and the locks count it as one; only administrators see the names on a page, after a fresh check to change them. Keep backups encrypted: they hold the names |
| Pass for another tool or a colleague at the sign-in | *Suspicious* goes by what was done. What a request says of its program, and its shape, are hints beside it: they never change a level or lock anybody |
| Read out host data with a signed-in account | Views and exports audited; unusually many hosts in an hour ring the bell; complete lists ask for a code or passkey |
| Have a script press buttons in an open session | High-value actions refuse simple scripted clicks (audited) and ask for a code or passkey |
| Lift a sign-in lock with an administrator's open session | A fresh code or passkey every time; from a locked address also the bell for 7 days; audited |
| Add or remove someone's passkey | Asks every time (except the first two); owner's bell for 7 days; audited |
| Send constituent data out through a connector | See B11 |
| Read addresses through Unusual activity | Counts only; devices and Confirm and Dismiss need *unmasked* |

### A4. A takeover of the web app through a bug

| Threat | Control |
|---|---|
| Loosen the pipeline (sender check, unzip limits, API key, quarantine time) | See B6; request files untrusted (no symlinks, fixed fields) |
| Have an expired mail certificate accepted | A forged request gains only the one certificate it names, within limits ([MAIL_SETUP.md](MAIL_SETUP.md), D); every administrator is told; the bell also warns before a certificate ends |
| A held-back e-mail releases itself | A reserved name (`RELEASE`, `meta.json`) blocks release, attachments kept in `files/`; only an administrator's confirmed release |
| Write to the database | Read-only account, verified by `deploy/create_readonly_db_user.py` |
| Read the database administrator's password | Root-only `/etc/looking-glass/mongo-admin.env` |
| Write outside `data/` | systemd sandbox (`systemd-analyze verify`); no `/run/user` or D-Bus, so no self-confirmation |
| Forge a purge permit | Needs the administrator's confirmation; see B10; audited |
| Point a connector inside | `connector_net.py`: the B11 network checks |
| Have the location data download start something else, or without end | Our own script, a fixed list of words, no shell; one at a time, one start an hour |
| A shell as the Linux user, outside the sandbox | The operator's part: protect that account (section 6) |

### A5. Someone who edits the audit log

| Threat | Control |
|---|---|
| Change, insert or remove an entry | Hash chain; its end compared with `audit.head` before each new entry, a mismatch recorded; removed archives leave their last link |
| Delete an archive and plant notes | Chain checked from seal to head; notes matched to rotations |
| Rewrite the whole chain with server control | Checkpoints copied off the server (`AUDIT_CHECKPOINT_COPY_DIR`) and the auditor's earlier head show it, for the entries up to them; [a second computer](AFTER_A_BREAK_IN.md) for each entry that arrived there before |

## 6. What remains

Accepted, or left to the operator:

- **Give root and sudo to as few people as possible,** and keep an audit head outside the server (A5).
- **Use disk encryption on the server,** and make backups to your public key (`manage/backup.sh`).
- **Protect the installation's Linux account** (SSH keys, no shared password, no passwordless sudo): it runs both programs (A4).
- **Keep Looking Glass on a Linux file system where only root and its own accounts can write** (not a Windows drive): the pipeline's code checks and Settings → Workers need it.
- **Set `MAIL_AUTH=enforce`** once genuine Shadowserver mail passes the check, so that failing mail is held back, or use the report API.
- **Send advisories over a channel the recipient already knows,** with a contact they can call back.
- **Keep `REF_SECRET` and `CONNECTOR_KEY_SECRET` in `.env` only,** and change them after a leak, the second together with the keys stored under it.
- **Give each person the smallest role that does the job, and review the data access log:** exports, copies and host-level views are in it. Trace a leak looks for who copied a leaked text.
- **After sign-in the browser contacts Mapbox and unpkg:** they see the viewer's address and time, no report data. The service itself asks Mapbox for each new place name while a day loads, also with nobody on the map.
- **"Devices" are IP addresses:** NAT and DHCP skew counts.
- **One server, no failover:** keep backups elsewhere.
- **Choose Passkey as the sign-in check** (`SIGNIN_CHECK`) wherever people sign in over the internet: a passkey works only on the real site.
- **Updates trust the maintainer's signing key:** before an update, compare its fingerprint with the [published one](INSTALLATION.md#checking-a-releases-signature).
- **Keep `data/person_code.key` with `data/` only:** it stands behind every person code.
- **Give sign-up links only to the person they are for,** and revoke unused ones.
- **What a connector sends is then the receiving platform's to protect.**
- **Dependencies are pinned with hashes:** their fixes come with a release, so update soon.
- **The audit portal shows evidence, not verdicts:** the auditor decides on the 15 control checks.
- **When in doubt, follow the guides inside the signed release:** the documentation site is built and served by Cloudflare.
- **The report feed is signed with one key** (public half in `report_map.py`); a new key comes only with a release.
- **Keep a changed code file on the Code check only if you made the change yourself.** The bell and the audit log name an unfinished check.
- **Give the researcher role only to people you trust with detail close to a host.**

## 7. Why the security requirements are met

### Secure design principles

- **Least privilege:** read-only platform account; pipeline account without drop or rename; sandbox; exclusive roles.
- **Fail-safe defaults:** second factor; listening on this computer until opened; masked by default; pipeline settings locked; purge off.
- **Complete mediation:** permission and CSRF checked on the server for every request.
- **Separation of privilege:** only the pipeline writes the database; loosening confirmed on the server; the auditor apart.
- **Economy of mechanism:** one address finder, one CSV writer, one audit log.
- **Open design:** public code; security rests on keys, not secrecy.
- **Defence in depth:** text insertion plus CSP; the audit chain re-checked offline.

### Common implementation weaknesses (OWASP Top 10, 2021)

| Weakness | How Looking Glass counters it |
|---|---|
| A01 Broken access control | Server-side permissions and masking, findings as channels, access tests |
| A02 Cryptographic failures | scrypt, TLS 1.2 and newer, SHA-256 and HMAC-SHA-256, encrypted backups |
| A03 Injection | No request value as a query operator; text insertion; formula-safe CSV |
| A04 Insecure design | This threat model, kept true every release, and outside reviews |
| A05 Security misconfiguration | Hardened unit, security headers, plain errors, no opening to the internet without HTTPS |
| A06 Vulnerable and outdated components | Hash-pinned libraries, `pip-audit` weekly and on every push, an SBOM per release |
| A07 Identification and authentication failures | Second factor, passkeys, fresh checks, lockouts, bound sessions |
| A08 Software and data integrity failures | Signed commits and tags, pinned CI actions, DKIM-checked reports |
| A09 Security logging and monitoring failures | Hash-chained audit log and the administrators' bell |
| A10 Server-side request forgery | A fixed list of services plus checked connectors; a CI guard fails any other outbound call |

Static analysis (Bandit, CodeQL, Ruff, ShellCheck) and the full test suite run before every release.

## 8. Keeping this page true

A feature crossing a boundary or touching an asset adds its section 5 row at once; a fixed risk moves from
section 6 to 5. [How a release is checked](REVIEWERS.md#6-how-a-release-is-checked); this page and Security are checked
against the CHANGELOG.
