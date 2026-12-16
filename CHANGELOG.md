# Changelog

Notable changes to Looking Glass, newest first. Releases are named by date (2026-11-15 is tagged `v2026.11.15`, a second one that day `v2026.11.15.2`); notes are on GitHub's [Releases](https://github.com/anonghosty/looking-glass/releases) page. To update, follow [Updating](docs/INSTALLATION.md#updating).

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
- **Nothing from an outside site before sign-in.** The two-step set-up page draws its QR code with qrcode-generator 1.4.4 shipped in the platform and checked against its pinned hash.
- **Updates for installations from a release file.** Settings → Update now updates a server installed from a release file too (`deploy/update.sh` refuses a folder that is not a git checkout): the first update from Settings checks every file against the signed release and makes the folder a git checkout of it. A server on an older release installs this release by hand once ([INSTALLATION.md](docs/INSTALLATION.md#updating-by-hand)).
- **After updating:** run `sudo platform/deploy/hostpat_timer.sh install` once, for the organisational patterns' daily timer (new installations do it themselves). Until then the Organisational patterns card says "No pattern day yet" ([TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md#no-pattern-day-yet)).
- **Cross-organisation patterns as a table.** For analysts, the Cross-organisation tab of the Organisational patterns card is one table with a row per pattern and network (Pattern code, Issues, Network, Hosts in this network, Total hosts, Days seen); its download gives the same rows. The pattern figures on the map each open their own tab of the card.
- **The bell names a worker that is not installed.** Administrators get a note when this release ships a worker (the unusual-activity worker, the organisational patterns worker or the update helper) whose unit files are not on the server, with the command that installs it ([TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md#a-worker-is-not-installed)). The patterns worker is watched after a restart like the others: if it has not run by its daily time (06:00 UTC, plus up to 30 minutes, plus 10 minutes), the bell says so.
- **Masked host labels were renewed.** Labels such as `Host 3f9a2c41b07e`, masked record references and "Unlisted network" names are new; links and downloads made before this update show the old ones, which no longer open.
- **The auditor sees what was typed at sign-ups that made no account.** The Audit portal's Sign-up conflicts tab shows the full name, e-mail address and sign-in name typed, for 90 days by default (`SIGNUP_CONFLICT_KEEP_DAYS`, 7 to 400; the tab covers the same days). Older entries are removed once a day; earlier backups still hold them until removed. Each view of the tab is in the audit log.

### Added
- **Change your own password** in Your account → Password, with the sign-up page's strength meter; your last five passwords cannot be reused. External accounts can change theirs too.
- **Clearer page addresses:** `/` is the Overview, the map is `/network-communications`, the services page is `/publicly-accessible-services`; old `/services` links still work.
- **Code check:** **Check now**, one button to mark all added files not ours, **Keep all changed files as ours**, and one command (`deploy/quarantine_run.py`) that moves every file marked not ours.
- **Sign-in:** the Overview fades in after the welcome animation, with no loading screen.

### Changed
- **One Overview for every role.** Same layout for every role (the logo, the greeting, Your pages); the map no longer loads behind it. Analysts, admins and external accounts still see the day's figures, the reports and the Glossary on it; the map is on Network communications.
- **The Overview's logo is seen drawing.** It starts drawing once the page shows, on a refresh and on a return.
- **Page to page without a flicker:** the loading logo stays on screen from the new page's first moment and fades out once the page is drawn; cards still loading show their own loading lines. A reload, a typed address or a link from outside shows the loading screen too. The map holds still while the logo draws, and the tutorial's "New here?" box no longer shows above the loading screen.

### Fixed
- **Settings read from `.env` in every start mode:** `GEO_CACHE_MAX`, `SETTLE_MAX_SECONDS`, `COUNT_EVERY_SECONDS` and `DAY_MAX_AGE_SECONDS` kept their defaults when the app was started without the service's start file (for example `python app.py`); they now take their `.env` value.
- **Settings → Configuration says when its values are not in use** (a failure at start, an unreadable `data/config.json`, or a start without the service's start file): the page shows it at the top and the administrators' bell has an alert.
- **Escape closes one thing at a time:** notifications, a header menu, a list, a button's label, a window, top-most first.

## Older releases

One line each.

## 2026-11-29
Sign-up no longer says a user name is taken (new installations default to `REGISTRATION=0`); checks no longer leave entries in an installation's audit log; the bell lists alerts newest first.

## 2026-11-28 (2)
The sign-in and password reset pages no longer reveal which names are accounts (very low risk, informational).

## 2026-11-28
A password typed in the name box stays out of Locked sign-ins and the audit log; the pipeline's database account can no longer drop collections; Log out needs a CSRF token; no sign-in names on pages or downloads.

## 2026-11-26
Settings → Update updates Looking Glass from the page; ATT&CK for nearly every report; sign-in check by passkey or authenticator code; one-command Caddy for a running installation.

## 2026-11-25 (2)
Error messages show only what Looking Glass wrote; the bell says when a passkey is added or removed.

## 2026-11-25
Connectors send analysis to your own OpenCTI or MISP; passkeys and a fresh check before high-value actions; Unusual activity; Caddy in front of internal installations too.

## 2026-11-24 (2)
`app.py` split into modules, behaviour unchanged.

## 2026-11-24
Readable names for every report field; Shadowserver's own ATT&CK and CVE for an event; certificate and TLS facts; Caddy kept up to date.

## 2026-11-23 (2)
ATT&CK and impact checked against each report's Shadowserver page; internal collections no longer listed as reports; file changes noticed within the same clock tick.

## 2026-11-23
A public installation with a bought certificate has Caddy in front; `public` offers one HTTPS choice; a check of Caddy's setup.

## 2026-11-22 (6)
The user guide says to trust a self-signed certificate rather than click past the warning, and that Looking Glass never sends a sign-in link; three security tests added.

## 2026-11-22 (5)
The documentation site's home page tells the idea behind Looking Glass, with a short film.

## 2026-11-22 (4)
The film Teardown (5:11, narrated, with captions) on the documentation site.

## 2026-11-22 (3)
External accounts no longer see ransomware victims.

## 2026-11-22 (2)
External accounts see less in Abused or Compromised; two repository tests tightened.

## 2026-11-22
Heavy jobs never run at the same time; nothing the service writes can be run; Settings → Code check; each release lists its libraries; source files state their licence (AGPL-3.0-only).

## 2026-11-21 (6)
Pages no longer show the browser's own error text; each page is offered once; Findings are for the team only; external accounts open three pages only; Updating tidies old files.

## 2026-11-21 (5)
The constituency is chosen in one place; every download is in the audit log; `DATA_ACCESS_LOG=0` stops only the logging of views; quarterly downloads arrive on the first click.

## 2026-11-21 (4)
Documentation screenshots match the current pages; the quarterly purge is off until an administrator turns it on.

## 2026-11-21 (3)
GitHub's checks run again.

## 2026-11-21 (2)
Libraries are installed only from lock files, every file checked; new environments are built beside the running one; the computer is checked first.

## 2026-11-21
The quarterly report and the quarterly purge, with tutorials and glossary; a certificate check in the tests no longer fails at random; Developer Certificate of Origin.

## 2026-11-20 (9)
The security assurance case.

## 2026-11-20 (8)
Small Trace a leak searches are counted however they are sent; the sign-in globe showed one country only (fixed); two test-code alerts from code scanning fixed.

## 2026-11-20 (7)
Governance names Community instead of Continuity.

## 2026-11-20 (6)
The guides use the port you selected.

## 2026-11-20 (5)
A second layout of the CLogin check-in decodes; every drop-down uses the Looking Glass design; coding rules are checked on every change; no error's own text reaches an answer.

## 2026-11-20 (4)
The map's infection filter shows what else the devices carry, with smoother filtering; every page opens with the loading animation; new checks that every route refuses signed-out requests.

## 2026-11-20 (3)
A guided tour on every platform and portal; an alert for many small leak traces; the advisor chooses an advisory's look and page name; ATT&CK mitigations grouped by technique.

## 2026-11-20 (2)
Settings → Organisation: size and crop the logo; an advisory's ATT&CK reasons are no longer repeated per report; ATT&CK codes in code order.

## 2026-11-20
The sign-in moves, with hover labels on header and portal buttons; no logo or picture on the sign-in pages.

## 2026-11-19 (9)
Advisories: Add insights; the advisory PDF's look and page name are chosen per advisory; each ATT&CK technique listed once; Settings → Constituency picks address blocks from the reports.

## 2026-11-19 (8)
Trace a leak can no longer be used to test guessed addresses; copies recorded: at most 30 a minute per person; a sign-up link never gives an administrator or auditor role.

## 2026-11-19 (7)
Every port an IP address was seen open on, with the service; the analysts' PDF has an Impact section; one code per infection, CVE and issue.

## 2026-11-19 (6)
CVEs and issues get codes and Move to notes; each Combinations across reports card says what its devices carry; Overview tooltips no longer open underneath it.

## 2026-11-19 (5)
The guided installer has a Back button on every question, offers to look up network names, and no longer accepts ports browsers refuse; the bell tells administrators when someone signs up.

## 2026-11-19 (4)
Someone who is not signed in can no longer tell what runs here.

## 2026-11-19 (3)
Every copy is recorded before it happens; sealed copies and downloads, and Trace a leak; page headers name the person signed in by full name.

## 2026-11-19 (2)
The severity map on the Definitions page (researchers and administrators only).

## 2026-11-19
Documentation: written for CSIRTs in every country; memory and disk measured again.

## 2026-11-18 (8)
Every PDF ends with a References section ordered by criticality; the advisory's preview names who opened it and when.

## 2026-11-18 (7)
A check of Abused or Compromised against MongoDB; an outside-connection guard for the checks.

## 2026-11-18 (6)
An advisory's Affected lists every infection, issue and CVE its devices show, from every report; its definitions count the devices that have each issue.

## 2026-11-18 (5)
The Findings page no longer waits for device counts after a restart; PDF ATT&CK techniques say only Observed or Possible; "Why it is in this advisory" counts IP addresses for Observed techniques too.

## 2026-11-18 (4)
Two new page checks before every release; an advisory with more than 10 affected IP addresses points to its devices CSV; Generate report gives the advisory and CSV together.

## 2026-11-18 (3)
Advisory PDF layout fixes: heading kept with its table, long names break at hyphens, wider Other days column.

## 2026-11-18 (2)
Findings pages keep up on their own; the review page shows researcher and analyst side by side; a case is grouped as case, finding, sub-findings.

## 2026-11-18
Settings → Configuration: every setting in plain words, without a terminal; `SETTLE_MAX_SECONDS` and `DAY_MAX_AGE_SECONDS` set in `.env` are now used.

## 2026-11-17 (11)
Intel gathered and the combination filters no longer wait for a recount; loading a day takes less memory; MongoDB's log is rotated; the installation guide states the memory needed (minimum 4 GB).

## 2026-11-17 (10)
Every page can be used with the keyboard alone; two backups in the same second no longer overwrite each other.

## 2026-11-17 (9)
A record's details open at once for masked viewers; Special Reports are counted in the background.

## 2026-11-17 (8)
The researcher's words appear once on a review.

## 2026-11-17 (7)
The Combinations search counts the report day by default; each device says what else it is and what it did on other days.

## 2026-11-17 (6)
sustat is named a campaign token; flyermobi's `/dzzb` request is named too; a busy server no longer makes a check-in "did not decode".

## 2026-11-17 (5)
Masked viewers get less of each record; the security retest repeats the 2026-11-17 probes on every release.

## 2026-11-17 (4)
AI attack frameworks are an issue; the spike notice waits for a day's reports; the Task monitor cache time is re-read when its file changes.

## 2026-11-17 (3)
The spike notice counts a day as the map does; the Special Reports list on the Overview follows the constituency.

## 2026-11-17 (2)
Stricter path folding in decoding requests, with its limit stated plainly.

## 2026-11-17
A decoding request carries only the path's shape; `check_password_policy` no longer fails now and then under load.

## 2026-11-16 (14)
More CLogin check-ins decode and every decode is rechecked; more families named; a daily decoder check; a decoded value that reads like instructions is marked as data, never an instruction.

## 2026-11-16 (13)
A spike notice on the Overview's buttons; the Glossary; known families not yet decoded can be asked for; new features install themselves from `features.py`.

## 2026-11-16 (12)
The film Decoded beacons (3:10, narrated, with captions) on the documentation site; the user guide's Playback line shows as a list item again.

## 2026-11-16 (11)
Each step of a decoding request (asked, approved, sent) is rechecked as it is saved.

## 2026-11-16 (10)
An administrator's approval of a decoding request covers exactly the lines on their screen; a section for reviewers.

## 2026-11-16 (9)
An administrator approves every decoding request; each beacon family says what its value is; a decoding request keeps the undecoded value only up to the first raw space.

## 2026-11-16 (8)
A beacon code (`LG-B-...`) reaches only those who may see it; a decoding request masks every request shape.

## 2026-11-16 (7)
A decoding request keeps only the value that could not be decoded; beacons on the analyst's map; opening a decoded beacon no longer empties the shared cache.

## 2026-11-16 (6)
Device counts behind an analyst code's page are kept per viewer level.

## 2026-11-16 (5)
A beacon finding's analyst selection names no part of the beacons in its label while fewer than 5 devices carry them.

## 2026-11-16 (4)
A beacon code worked out by hand answers a researcher like an unknown code; Management sees a beacon finding the normal way.

## 2026-11-16 (3)
Governance and roadmap; how vulnerability reports are handled; checking a release's signature; decoded beacons go to notes like other patterns, and a beacon finding's title says what it is.

## 2026-11-16 (2)
Decoded beacons, with generic fallback decoding and a list of requests that could not be decoded; encoded beacons never reach a masked view; page files no longer marked executable.

## 2026-11-16
The sender check works on networks that drop DNS TXT look-ups; installing a bought certificate twice in one second no longer stops; held-back reports chosen one by one or all.

## 2026-11-15 (14)
The pipeline's marks are used from the start; Explore follows each viewer's code rule.

## 2026-11-15 (13)
The audit verifier's `--key` fails closed on a key file with no `ssh-ed25519` key; four code-scanning findings fixed; Explore shows exactly the match; backup keys saved on Windows work as they are.

## 2026-11-15 (12)
Encrypted backups; encryption at rest; Strict-Transport-Security; heavy views limited per person; failed sign-ins kept across a restart; gunicorn 26.2 or newer (below 27).

## 2026-11-15 (11)
Faster while nothing changes and while reports arrive; the Definitions page opens quickly; host look-up in Abused or Compromised; saving a region match accepts JSON only.

## 2026-11-15 (10)
Every country in the world, with region matches (Settings → Country), zoom on the regions map, and time zones; maps open where the records are.

## 2026-11-15 (9)
Settings → Workers: Sender check, last 7 days; the sender check explains its failures and says when it has stopped working; report API calls use https only.

## 2026-11-15 (8)
Static code analysis on every push, pull request and release (Bandit); a security policy shown under Security → Policy; the OpenSSF Best Practices badge; report addresses must use https.

## 2026-11-15 (7)
Guided installer: HTTPS with a certificate bought for a domain; an Explore button on each Looking Glass asks match; README Quick start step 6, "Before you hand it to anyone".

## 2026-11-15 (6)
Each release has a signed tag named by its date; cards show the loading animation until their data is there; the README credits ICHI; licence notes credit NIST SP 800-53.

## 2026-11-15 (5)
Checking a backup ties the signed checksum to the archive being checked.

## 2026-11-15 (4)
Signed audit checkpoints (the log's head signed daily with the installation's own key); signed backups, with a restore rehearsal.

## 2026-11-15 (3)
An analyst code whose chain of parent codes cannot be followed opens for administrators only.

## 2026-11-15 (2)
A code made by ticking a CVE on an analyst code's page opens only for the people of its parent's finding.

## 2026-11-15
Internal database on another server for the installer; CVEs and issues can be ticked on an analyst code's page; community files (code of conduct, contributing guide, accessibility statement); WCAG 2.2 AA checks.

## 2026-11-14
Abused or Compromised; findings show report day and devices reported again; every role lands on its own Overview; Settings → Task monitor; ATT&CK techniques on CVE and issue cards.

## 2026-11-13
One-off special reports; MISP Galaxy and MITRE ATT&CK beside Malpedia; Architecture and threat model page; host-level views and host-list downloads recorded in the audit log.

## 2026-11-12
Reports by Shadowserver's API or e-mail with automatic fallback, and a DKIM check of every report e-mail; Settings → Workers; password expiry policy; uninstaller; the pipeline has its own limited database account.

## 2026-11-11
Advisor role and advisories per organisation (cases, TLP 2.0); notifications; Audit portal with a tamper-evident audit log; masked viewers see an allowlist of fields; the first administrator needs a one-time setup code.

## 2026-11-10
Combination codes, analyst codes and findings; the report map kept current from Shadowserver's schema; documentation site with the films.

## 2026-11-09
First public release, for testing: Shadowserver reports replayed as two live platforms.
