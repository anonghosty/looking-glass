# Changelog

Notable changes, newest first. Releases are named by date (2026-11-15 is tagged `v2026.11.15`, a second one that day `v2026.11.15.2`); notes are on GitHub's [Releases](https://github.com/anonghosty/looking-glass/releases) page. To update, follow [Updating](docs/INSTALLATION.md#updating).

## 2026-12-23

### Before updating
- **Mail stops if the certificate check was off:** `IMAP_VERIFY_TLS` is gone; the mail server's certificate is always checked. While `false`, `no`, `off` or `0` stands in the pipeline's `.env`, no e-mail is read; the reports wait in the mailbox and the bell says so. Name a server's own certificate in `IMAP_TLS_CA_FILE`, then remove the line ([MAIL_SETUP.md](docs/MAIL_SETUP.md), D).
- **If the mail server's certificate has expired:** no e-mail is read until it is renewed. When that cannot wait, an administrator can verify that one certificate in **Settings → Workers** and accept it for now, at most 90 days after its last day; its issuer and the server's name are still checked. Meanwhile whoever holds its key and sits between the two servers can read the mailbox's sign-in: have it renewed ([MAIL_SETUP.md](docs/MAIL_SETUP.md), D). The bell says so daily, and it turns itself off once the certificate is good.
- **A second platform on the same server:** If someone runs a second Looking Glass platform on the same server under a different user account, next to the pipeline's own platform, that second platform can no longer read the pipeline's reports. There is no setting to turn this off. It has to run under the pipeline's account instead.
- **Number settings of the pipeline:** a value that is not a number above 0 counts as the default; the log and the bell name it. `EMAIL_DAYS=0` counts as 7; for today only, run `shadowserver run --days 0`. `WORKERS=0` still means automatic.
- **Scripts that read `_other_categories.csv`:** the category "infection (calling sinkholes)" is now "infection (network communications)".
- **Then:** run `deploy/update.sh` (git installations) or install the new release file. From v2026.12.18.2 or earlier, read [Before updating](docs/INSTALLATION.md#before-updating) first.

### Security
Everyone: update now, to exactly this version (v2026.12.23). It has security fixes. Affected: v2026.12.21 and earlier. What they fix is in the [security advisories](https://github.com/anonghosty/looking-glass/security/advisories) and in the notes of this version on the [Releases](https://github.com/anonghosty/looking-glass/releases) page.

### Changed
- Reports and pages say "network communications reports" where the reports are not only sinkholes.
- Intel gathered: every row of "Reports seeing the same devices" has its own code and Move to notes.
- Combinations: a result names the days that were not searched, not read to the end, or without reports of one platform.
- An advisory over several days says under its table which days its facts are of.
- Audit portal: Suspicious also lists tries with names that do not exist (`AUDIT_UNKNOWN_COUNT`).
- Pages say what could not be loaded, and the bell names a report day that did not load.
- Settings asks about choices not applied yet before you log out, follow a link or close the tab.
- Settings → Update shows the steps of the last run and what is left to do on the server.
- PDF reports: in the References, only http(s) addresses are links.
- Installer: run again, it keeps the service's name, finishes an interrupted MongoDB installation and keeps a self-signed certificate that still fits. A processor without AVX is named before MongoDB is installed.
- Uninstaller: keeps the audit signing key, and a MongoDB administrator account still in use.

### Fixed
- Combinations: a search of an LG-X code over days no longer in memory could count devices that do not match, and a services code about an issue could list the wrong devices. If you made a finding or an advisory from one, run the search again.
- Combinations: the list across reports names each report by its title.
- Combinations: the card of a services report's code says that it is one, and what "Exactly" compares.
- An advisory over several days shows each approved CVE, issue and infection on the devices it was chosen for.
- An infection an analyst ticked is in the advisory only when management approved the analyst's view.
- Combinations and other pages that scroll as a whole: an open list was cut off and the rest of the window stayed black.
- Combinations: the analysis of a selection fits a phone's window.
- On phones and narrow windows, most pages hid the bell, Findings, your account and the Tutorial in the top bar.
- On a phone the bell's list opens inside the window.
- Settings → Update could say an update was done while the old version was still running.
- Findings over time: a report that comes in later is counted, and the card says when the latest day is not loaded yet.

### Known limits
- Combinations: a search over days no longer in memory takes longer and needs more memory than before.
- On the report day, a services code that asks for network communications can be compared with the network communications reports of another day; the result says so. Choose the day by its date to read that day's own.
- A row of network communications reports only, on a services report, shows its devices; its code finds none, and the result says so.
- Combinations: the card of a services report's code shows the report's short name (for example scan_ssh), not its title.
- Two people changing a finding's status at the same time: the later change counts, and both are in the history.
- Map page in windows about 1440 to 1665 pixels wide, and slightly at 1280, when higher than 820: the stream's column titles are wider than the stream and stick out on the right.
- Services page on a very low screen with the list hidden: a notice on the regions view can be hidden, or on a narrow screen reach the zoom buttons. Showing the list again helps.
- Pillow 13.0.0 (CVE-2026-137940) had no fixed version at the time of this release; a later release brings it.

## 2026-12-21
- **Updating from v2026.12.18.2 or earlier:** read [Before updating](docs/INSTALLATION.md#before-updating) first: some on/off settings can count differently now. Then run `deploy/update.sh` (git installations) or install the new release file.

### Security
Update now. This release fixes 12 faults in report loading, Combinations, accounts, settings, certificate checks and the installer: 4 High, 3 Medium, 5 Low. Affected: v2026.12.18.2 and earlier. See the [security advisories](https://github.com/anonghosty/looking-glass/security/advisories).

### After updating
- **Private installation with Caddy and ufw:** run the two commands in [One-time steps](docs/INSTALLATION.md#one-time-steps-when-updating-from-an-older-release).
- **Name the first administrator once**, on the server: `manage/manage_users.py first NAME` ([OPERATIONS.md](docs/OPERATIONS.md#the-first-administrator)).
- **A mail server with its own certificate:** name its file in `IMAP_TLS_CA_FILE` ([MAIL_SETUP.md](docs/MAIL_SETUP.md)).
- **After an update from Settings → Update:** run `deploy/update.sh --units-only` once on the server.
- **Advisories not sent yet:** generate them again.

### Changed
- Sign-in: repeat locks last longer, Audit portal → Authentication shows suspicious sign-ins, and only the server can remove the first administrator.
- Across reports: each device is counted in one group, so the figures add up everywhere.
- Questions are asked in Looking Glass's own window.
- E-mails that could not be processed are kept and can be read again.
- Reliability improvements.

## 2026-12-18 (2)
- **Updating:** run `deploy/update.sh` (git installations) or install the new release file.
- New installations: the installer asks for your backup key's public line (`age1...`) and writes `platform/backup_public_key`, so the first backup and Settings → Update work at once. Existing installations: [OPERATIONS.md](docs/OPERATIONS.md#backups).

## 2026-12-18
- **Updating:** run `deploy/update.sh` (git installations) or install the new release file.
- Phones and tablets: the top bar's buttons wrap, so the account button and log-out stay in reach; the Settings tabs wrap; Findings cards keep their width.
- Organisational patterns and the Services page: issues follow the Shadowserver mapping, known exploited CVEs first and marked; red Issues chips. Figures and PDFs made before this release stay as made and are not comparable one to one.
- Report names: a file the name pattern misses still loads when the API listed its type, or when it is a known report type under a new last word. Renamed copies of files already loaded are not taken. A fix for the reporter on [Reported and fixed](docs/THANKS.md) is in this release.
- ALLOWED_HOSTS: this computer's own addresses, its name and its /etc/hosts name are always allowed; a name only DNS knows must be listed (see [CONFIGURATION](docs/CONFIGURATION.md)).
- Internal installs with Caddy: `deploy/caddy_front.sh` stops if the firewall table it manages belongs to another port.
- Security and reliability improvements.

## 2026-12-11 (2)
- **Updating from v2026.12.11 or earlier:** run `deploy/update.sh` on the server (git installations), or install the new release file (release-file installations). Settings → Update works again from this release on.
- Organisational patterns: update.
- Update: release files.
- Update: the Audit portal's Sender check gives one "did not pass" count in its figure and its list (a DNS that did not answer is not in it), and counts DMARC alignment by the pipeline's own rule.
- Update: a daily encrypted backup of the platform and the report database, with a bell when it is stale or failed ([OPERATIONS.md](docs/OPERATIONS.md#backups)); only its timer prunes.
- Update: service names. A new installation refuses a `.` or `@`; `deploy/service_unit.py name-check` shows how to rename an installed one.
- **Settings → Update shows the installed release**, or "not checked yet" before the update helper's first run.
- **No older release offered as newer**, also to a server on an untagged commit.
- **Missing files named**, each with the command that puts it back.
- **Installer waits only for a real lock**, not an idle PackageKit.
- Existing installations: `sudo apt install age` once (for an age key).
- The library download shows each file and drops a dead connection after 30 seconds.
- City list: flags only where the country is certain.
- `deploy/reload.sh` stops waiting after 2 minutes (`LG_RELOAD_WAIT`) instead of hanging while a large installation starts.

## 2026-12-11
- Security and reliability improvements.
- **Nothing from an outside site before sign-in:** the two-step set-up page's QR code comes from qrcode-generator 1.4.4, shipped and hash-checked.
- **Updates for installations from a release file:** Settings → Update checks every file against the signed release and makes the folder a git checkout. A server on an older release installs this one by hand once ([INSTALLATION.md](docs/INSTALLATION.md#updating-by-hand)).
- **After updating:** run `sudo platform/deploy/hostpat_timer.sh install` once for the organisational patterns' daily timer; until then the card says "No pattern day yet" ([TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md#no-pattern-day-yet)).
- **Cross-organisation patterns as a table** for analysts, one row per pattern and network; its download gives the same rows.
- **The bell names a worker that is not installed**, with the command that installs it ([TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md#a-worker-is-not-installed)); the patterns worker is watched after a restart like the others.
- **Masked host labels were renewed:** links and downloads made earlier show the old labels, which no longer open.
- **The auditor sees what was typed at sign-ups that made no account.** The Sign-up conflicts tab shows the full name, e-mail address and sign-in name typed, for 90 days by default (`SIGNUP_CONFLICT_KEEP_DAYS`, 7 to 400); each view is audited.

### Added
- **Change your own password** in Your account → Password; the last five cannot be reused. External accounts too.
- **Clearer page addresses:** `/` is the Overview, then `/network-communications` and `/publicly-accessible-services`; old `/services` links still work.
- **Code check:** **Check now**, mark all added files not ours, **Keep all changed files as ours**, and `deploy/quarantine_run.py` to move every file marked not ours.
- **Sign-in:** the Overview fades in after the welcome animation.

### Changed
- **One Overview for every role:** one layout, no map loading behind it (the map is on Network communications).
- **The Overview's logo is seen drawing**, also on a refresh and a return.
- **Page to page without a flicker:** the loading logo stays until the new page is drawn, also after a reload or an outside link.

### Fixed
- **Settings read from `.env` in every start mode:** `GEO_CACHE_MAX`, `SETTLE_MAX_SECONDS`, `COUNT_EVERY_SECONDS` and `DAY_MAX_AGE_SECONDS` kept their defaults when started without the service's start file.
- **Settings → Configuration says when its values are not in use**, at the top of the page and in the administrators' bell.
- **Escape closes one thing at a time**, top-most first.

## Older releases

One line each.

## 2026-11-29
Sign-up no longer says a user name is taken (new installations: `REGISTRATION=0`); checks leave no audit entries; the bell lists alerts newest first.

## 2026-11-28 (2)
Sign-in and password reset no longer reveal which names are accounts.

## 2026-11-28
A password typed as a name stays out of Locked sign-ins and the audit log; the pipeline's account cannot drop collections; Log out needs a CSRF token; no sign-in names on pages or downloads.

## 2026-11-26
Settings → Update; ATT&CK for nearly every report; sign-in by passkey or authenticator code; one-command Caddy.

## 2026-11-25 (2)
Error messages show only Looking Glass's own words; the bell notes added or removed passkeys.

## 2026-11-25
Connectors to OpenCTI or MISP; passkeys and fresh checks; Unusual activity; Caddy for internal installations.

## 2026-11-24 (2)
`app.py` split into modules, behaviour unchanged.

## 2026-11-24
Readable report field names; Shadowserver's ATT&CK and CVE per event; certificate and TLS facts; Caddy kept current.

## 2026-11-23 (2)
ATT&CK and impact checked against Shadowserver's pages; internal collections not listed as reports; file changes noticed within a clock tick.

## 2026-11-23
Caddy in front of a public installation with a bought certificate; one HTTPS choice for `public`; a Caddy setup check.

## 2026-11-22 (6)
The user guide: trust a self-signed certificate rather than click past it; no sign-in links are ever sent; three security tests.

## 2026-11-22 (5)
The documentation home page tells the idea behind Looking Glass, with a short film.

## 2026-11-22 (4)
The film Teardown (5:11) on the documentation site.

## 2026-11-22 (3)
External accounts no longer see ransomware victims.

## 2026-11-22 (2)
External accounts see less in Abused or Compromised; two repository tests tightened.

## 2026-11-22
Heavy jobs never overlap; nothing the service writes can be run; Settings → Code check; each release lists its libraries; source files state their licence.

## 2026-11-21 (6)
No browser error text on pages; Findings for the team only; external accounts open three pages only; Updating tidies old files.

## 2026-11-21 (5)
The constituency chosen in one place; every download audited; `DATA_ACCESS_LOG=0` stops only view logging; quarterly downloads on the first click.

## 2026-11-21 (4)
Screenshots match the pages; the quarterly purge is off until an administrator turns it on.

## 2026-11-21 (3)
GitHub's checks run again.

## 2026-11-21 (2)
Libraries only from lock files, every file checked; new environments built beside the running one.

## 2026-11-21
The quarterly report and purge; a flaky certificate test fixed; Developer Certificate of Origin.

## 2026-11-20 (9)
The security assurance case.

## 2026-11-20 (8)
Small Trace a leak searches always counted; the sign-in globe shows every country again; two code-scanning alerts fixed.

## 2026-11-20 (7)
Governance names Community instead of Continuity.

## 2026-11-20 (6)
The guides use the port you selected.

## 2026-11-20 (5)
A second CLogin check-in layout decodes; uniform drop-downs; coding rules checked on every change; no error's own text in an answer.

## 2026-11-20 (4)
The infection filter shows what else devices carry; the loading animation on every page; every route refuses signed-out requests.

## 2026-11-20 (3)
A guided tour everywhere; an alert for many small leak traces; the advisor chooses an advisory's look; ATT&CK mitigations grouped.

## 2026-11-20 (2)
Settings → Organisation sizes and crops the logo; ATT&CK reasons not repeated, codes in order.

## 2026-11-20
Hover labels on header and portal buttons; no picture on the sign-in pages.

## 2026-11-19 (9)
Advisories: Add insights, a look per advisory, each ATT&CK technique once; Settings → Constituency picks address blocks from the reports.

## 2026-11-19 (8)
Trace a leak cannot test guessed addresses; at most 30 recorded copies a minute per person; a sign-up link never gives an administrator or auditor role.

## 2026-11-19 (7)
Every port an IP address was seen open on; an Impact section in the analysts' PDF; one code per infection, CVE and issue.

## 2026-11-19 (6)
Codes and Move to notes for CVEs and issues; Combinations across reports cards say what devices carry.

## 2026-11-19 (5)
The installer: Back on every question, network-name look-ups, no ports browsers refuse; the bell tells administrators of sign-ups.

## 2026-11-19 (4)
Someone not signed in can no longer tell what runs here.

## 2026-11-19 (3)
Every copy recorded first; sealed copies and downloads, and Trace a leak; headers name the person signed in.

## 2026-11-19 (2)
The severity map on the Definitions page.

## 2026-11-19
Documentation for CSIRTs in every country; memory and disk measured again.

## 2026-11-18 (8)
Every PDF ends with References by criticality; the advisory preview names who opened it.

## 2026-11-18 (7)
An Abused or Compromised check against MongoDB; an outside-connection guard for the checks.

## 2026-11-18 (6)
An advisory's Affected lists every infection, issue and CVE of its devices.

## 2026-11-18 (5)
Findings no longer wait for device counts after a restart; PDF ATT&CK techniques say Observed or Possible.

## 2026-11-18 (4)
Two page checks before every release; large advisories point to their devices CSV; Generate report gives advisory and CSV together.

## 2026-11-18 (3)
Advisory PDF layout fixes.

## 2026-11-18 (2)
Findings pages keep up on their own; reviews show researcher and analyst side by side; cases grouped as case, finding, sub-findings.

## 2026-11-18
Settings → Configuration in plain words; `SETTLE_MAX_SECONDS` and `DAY_MAX_AGE_SECONDS` from `.env` used.

## 2026-11-17 (11)
Intel gathered no longer waits for a recount; less memory per day; MongoDB's log rotated; minimum memory stated (4 GB).

## 2026-11-17 (10)
Every page usable by keyboard; same-second backups no longer overwrite each other.

## 2026-11-17 (9)
Record details open at once for masked viewers; Special Reports counted in the background.

## 2026-11-17 (8)
The researcher's words appear once on a review.

## 2026-11-17 (7)
The Combinations search counts the report day by default; each device shows its other days.

## 2026-11-17 (6)
sustat named a campaign token; flyermobi's `/dzzb` request named; a busy server no longer fails a decode.

## 2026-11-17 (5)
Masked viewers get less of each record; the security retest repeats the 2026-11-17 probes.

## 2026-11-17 (4)
AI attack frameworks are an issue; the spike notice waits for a day's reports; the Task monitor cache time re-read.

## 2026-11-17 (3)
The spike notice counts a day as the map does; the Special Reports list follows the constituency.

## 2026-11-17 (2)
Stricter path folding in decoding requests.

## 2026-11-17
A decoding request carries only the path's shape; `check_password_policy` steady under load.

## 2026-11-16 (14)
More CLogin check-ins decode, every decode rechecked; more families; a daily decoder check; decoded values are data, never instructions.

## 2026-11-16 (13)
A spike notice; the Glossary; undecoded known families can be asked for; features install from `features.py`.

## 2026-11-16 (12)
The film Decoded beacons (3:10) on the documentation site.

## 2026-11-16 (11)
Each step of a decoding request is rechecked as saved.

## 2026-11-16 (10)
An approval covers exactly the decoding request lines shown; a section for reviewers.

## 2026-11-16 (9)
An administrator approves every decoding request; each beacon family says what its value is.

## 2026-11-16 (8)
A beacon code (`LG-B-...`) reaches only those who may see it; decoding requests mask every request shape.

## 2026-11-16 (7)
A decoding request keeps only the undecoded value; beacons on the analyst's map.

## 2026-11-16 (6)
An analyst code's device counts kept per viewer level.

## 2026-11-16 (5)
A beacon finding's label names no beacon part while fewer than 5 devices carry it.

## 2026-11-16 (4)
A hand-made beacon code answers a researcher like an unknown code; Management sees beacon findings normally.

## 2026-11-16 (3)
Governance and roadmap; vulnerability handling; checking a release's signature; decoded beacons go to notes.

## 2026-11-16 (2)
Decoded beacons, with generic fallback and a list of undecoded requests; never in a masked view; page files not executable.

## 2026-11-16
The sender check works where DNS TXT is dropped; held-back reports chosen one by one or all.

## 2026-11-15 (14)
The pipeline's marks used from the start; Explore follows each viewer's code rule.

## 2026-11-15 (13)
The audit verifier's `--key` fails closed without an `ssh-ed25519` key; four code-scanning findings fixed; Windows-saved backup keys work.

## 2026-11-15 (12)
Encrypted backups; Strict-Transport-Security; heavy views limited per person; failed sign-ins kept across a restart; gunicorn 26.2 or newer (below 27).

## 2026-11-15 (11)
Faster when idle and while reports arrive; host look-up in Abused or Compromised; region matches accept JSON only.

## 2026-11-15 (10)
Every country in the world, with region matches, regions zoom and time zones.

## 2026-11-15 (9)
Settings → Workers: Sender check, last 7 days; the sender check explains failures; report API calls https only.

## 2026-11-15 (8)
Bandit on every push, pull request and release; Security → Policy; the OpenSSF Best Practices badge; report addresses https only.

## 2026-11-15 (7)
The installer sets up HTTPS with a bought certificate; Explore on each Looking Glass asks match; README Quick start "Before you hand it to anyone".

## 2026-11-15 (6)
Signed date-named release tags; cards animate until their data is there; the README credits ICHI; NIST SP 800-53 credited.

## 2026-11-15 (5)
Checking a backup ties the signed checksum to the archive.

## 2026-11-15 (4)
Signed daily audit checkpoints; signed backups, with a restore rehearsal.

## 2026-11-15 (3)
An analyst code whose parent chain cannot be followed opens for administrators only.

## 2026-11-15 (2)
A code ticked on an analyst code's page opens only for its parent finding's people.

## 2026-11-15
An internal database on another server; CVEs and issues tickable on analyst code pages; community files; WCAG 2.2 AA checks.

## 2026-11-14
Abused or Compromised; findings show report day and repeat devices; every role lands on its Overview; Settings → Task monitor; ATT&CK on CVE and issue cards.

## 2026-11-13
One-off special reports; MISP Galaxy and MITRE ATT&CK beside Malpedia; the threat model page; host-level views and downloads audited.

## 2026-11-12
Reports by API or e-mail with fallback, every e-mail DKIM-checked; Settings → Workers; password expiry; uninstaller; the pipeline's own database account.

## 2026-11-11
The advisor role and advisories (cases, TLP 2.0); notifications; the Audit portal and tamper-evident log; masked field allowlist; a one-time setup code.

## 2026-11-10
Combination codes, analyst codes and findings; the report map from Shadowserver's schema; the documentation site.

## 2026-11-09
First public release, for testing: Shadowserver reports replayed as two live platforms.
