# Changelog

Notable changes, newest first. Releases are named by date (2026-11-15 is tagged `v2026.11.15`, a second one that day `v2026.11.15.2`); notes are on GitHub's [Releases](https://github.com/anonghosty/looking-glass/releases) page. To update, follow [Updating](docs/INSTALLATION.md#updating).

## 2026-12-31

### Fixed
- **Settings → Keys:** a good key of GreyNoise's free plan was refused.
- Fields for a key or an API secret are no longer password fields.
- A session tied to its computer was refused for up to 10 minutes after its network address changed.
- The page right after signing in could stay black: after 6 seconds it now says "Still loading", with a link to the Overview.
- LG Activity: a filter set or removed shows at once, before the new figures are in.
- Publicly accessible / vulnerable services: with a report, family or issue ticked, its list kept counting the whole day. It now counts how many of the chosen hosts are in each other one too, as the map does for infections, and **Show their other reports** turns the bubbles to those.

## 2026-12-30

### After updating
- **Caddy in front:** version 2.9.0 or later is needed. Run `sudo deploy/caddy_front.sh update` once: it updates Caddy, whose log then holds what LG Activity and the stricter locks below need ([what it holds](docs/OPERATIONS.md#the-https-certificate)).
- **Wall screens:** sign in with **Stay signed in**. A page left open no longer keeps you signed in by itself; pressing, typing and scrolling do.

### Added
- [LG Activity](docs/USER_GUIDE.md#lg-activity), for administrators and the auditor: who visited this Looking Glass, what they asked for and what became of it. Attack stories are followed as cases. Locked sign-ins, decoy names and Visitors moved there; old links lead to it. The auditor does not read there whether a visitor is a constituent, or in your Shadowserver reports.
- LG Activity names how each host behaved, with the signs behind it, and shows which hosts are linked, also with earlier visitors: for 180 days, without their addresses.
- LG Activity says in a host's window when another host opened the sign-in page this one was sent to: a clue, not proof.
- LG Activity keeps what followed the "?" of a request for a page that does not exist for 7 days, without what is named like a password or a key.
- LG Activity, External sources (optional, off at first): what Shodan InternetDB, AbuseIPDB, GreyNoise and MaxMind GeoLite know about an attacking host. Set your AS numbers or address ranges first: they tell which addresses are your constituency's and are not sent.
- LG Activity, activity reports: attacking hosts are reported to other CSIRTs (PDF and log lines), confirmed by an analyst and approved by management.
- LG Activity, Access locks: search the locked visitors and unlock several at once. The auditor sees the list too.
- [Incident assessment](docs/USER_GUIDE.md#incident-assessment-administrators), for administrators: seven questions after a break-in, answered from this server's own records, with a timeline, PDF and CSV. It says what cannot be known from this server.
- Too many requests from one address are slowed down, for everybody alike. In LG Activity an administrator can switch on an automatic lock, and alerts of attack stories in the bell.
- [The door](docs/CONFIGURATION.md#the-door), optional: closes the website to the visitors on the list of locks.
- [A second computer](docs/AFTER_A_BREAK_IN.md), optional: it keeps a copy of the audit log, the web requests and the encrypted backups. What arrived there before a break-in stays as it was.
- Location data (optional): the estimated network, country and region of an address, from lists on your own server. The installer asks once; after an update, enable it in Settings → General.
- **Settings → Keys:** the keys of Mapbox, Malpedia, NVD, GreyNoise, AbuseIPDB and MaxMind, tested with their source, stored encrypted and used without a restart. A key in `.env` still wins.
- Audit portal, Integrity and evidence: damaged lines of the audit log are listed, and an administrator can have one recorded as known by this server. The log stays not verified. `manage/restore_check.sh` says it too, and compares the log with a checkpoint kept elsewhere (`--checkpoint`).
- A **Back** button returns to the page before as you left it, without search text or a chosen host. Older browsers do not show it.
- Every page has the **Glossary** in its header, with a search. With Peace of mind on too.
- Region maps zoom and move.
- The daily backup also saves the pipeline's settings, key files and mail record, encrypted; `manage/restore_pipeline.sh` puts them back.
- `shadowserver special-copies` lists Special Reports stored under two names and can remove the second copy when both are the same.
- `QUARANTINE_RECORD_DAYS`: how long the record of a quarantined e-mail is kept (for good unless set).

### Changed
- The page you asked for no longer stands in the sign-in page's web address.
- Visitors who behave like scanners are locked by stricter rules.
- Sign-ins, changes to accounts, roles and settings, and exports are on the disk in the audit log before they are answered.
- A visitor's address, an account's name, and what you search for in the audit log no longer stand in a web address.
- Text you have not saved stays readable when the session ends.
- A phone or tablet switched to "Desktop site" stays signed in where its browser's maker publishes the exact name it then sends.
- Every pop-up window has one design and fits phones.
- PDFs: long names break after a sign, not inside a word; in the audit evidence each SHA-256 has its own line; service reports speak of issues, not infections; without your own logo an advisory shows the Looking Glass mark. The quarterly report says how many decisions are asked and how many wait.
- Region maps: names corrected in several countries, and more spellings find their region. A city drawn inside its neighbour, or sharing its name, is one region with it (such as Budapest).
- Installing again unattended goes on when only the date of the mail server's certificate is wrong; no e-mail is read until it is renewed.
- The update's log names new settings that your `.env` does not have, from the next update on.
- Code check: an editor's temporary copy of `.env` is named, with what to do.
- The check for secrets left in the pipeline's folder knows more kinds of keys.

### Fixed
- From midnight UTC until a day's reports came in, pages said the day had none, and the Executive portal, its PDF and its CSV files compared it with the week before and could say "Went quiet". These now say that the reports are still awaited.
- Executive portal and management's review: when only part of the day's records was looked at, the first sentence could say that none of the hosts has a concrete issue, for hosts with an issue in the day's other records. Both numbers are said now, and a line under the figures of a selection says what they count, in the PDFs too.
- Analysis of a selection: hosts with issues and repeat intervals say that only the selection's own records count, and how many of its hosts have an issue elsewhere in the day.
- Services: records without an address no longer count as one more host with issues, with multiple issues or in several reports, and the filters for the last two leave them out.
- Findings: "Send the reply" no longer touches the field above it. Admin: the audit permission names LG Activity.
- Argentina's map: Entre Ríos was missing and shown as Buenos Aires, and La Rioja was misspelt.
- Executive portal: the line under the regions map, "show the whole country", could not be pressed with the pointer.
- A page with entries that are not saved: if you chose to stay, the logo stayed over it.
- In a window with tabs, the Tab key could leave the window.
- "New here?", the offer of a page's tour, no longer covers the bar with "Apply settings".
- With an old Caddy, a renewed certificate could stay unused. It goes through now, and setup and the bell name the old Caddy.
- A search sent to an organisation holds that organisation's own records only, also of a device two organisations report.
- Visitors: after a restored backup, the list of locks is written again from the memory.
- Shadowserver's scanners stay off that list also while the name service gives no answer.
- An OPTIONS request is answered at once.
- Settings: a number that is none no longer stops the start (its default is used, and the log names it); `CONNECTOR_BACKFILL_DAYS` in `.env` counts.
- The weekly refresh of the name lists runs every week, also after installing again without the malware name lists. Map, Malpedia and NVD keys left empty then stay.
- A backup is compared with the newest of its own kind.
- Restore checks: an encrypted backup that does not open is no longer called lost or its key wrong. The tool's own words are shown, and the guide restores age and GnuPG backups in one way. GnuPG on Ubuntu 26.04 can refuse the right key ("Bad secret key"): a key of the usual kind without a passphrase is now handed to it in its own form, without the import that fails; other keys are tried again, and each try is counted.
- Backups: a post-quantum key of age is not supported yet. The installer and the set-up of a second computer say so; a backup that this system's age cannot seal to such a key names the cause.
- The bell says when e-mails could not be noted as waiting for room on the disk.
- The spike notice tries again a minute after a failed count, not at every page.
- Looking Glass's own collections are no longer counted as reports in the quarterly administrator CSV and `shadowserver status`.
- The audit log records each removed archive once, also after a stop in between, and its check names an archive that is there again.
- A server clock set back while the audit log starts a new archive no longer makes the log read as broken; nothing was lost.
- The names Looking Glass uses for itself can no longer be registered.
- Connectors: a day is taken back at the target only when it was really removed here.
- Activity reports stay when the list of findings cannot be read.
- A damaged file in `data/` is kept beside the new one, and the bell says so.
- Small ones: a long drop-down on a phone stays open above the keyboard; a window that asks for your password stays until its answer is there; Locked visitors says when its list could not be read again after a change; one rounding difference between the Executive and the analysis report.

## 2026-12-28

### Added
- Audit portal, Visitors: what is remembered about visitors that behave like scanners, with the reason, and who is on the list of locks. Admin → Locked sign-ins: Unlock, and exceptions for addresses that may scan. A scanner of Shadowserver, known by its name, is not put on it. Files of other systems have their own column.

## 2026-12-27

### Before updating
- **How long an address stays locked:** without a setting of your own, an internet address that is locked again and again now stays locked for up to 7 days instead of 4 hours. If your `.env` says `LOGIN_ADDRESS_LOCK_MAX_HOURS=4`, it stays at 4 hours: set 168 for the new steps. If many people share one internet address, read [the sign-in lock](docs/CONFIGURATION.md) first.
- **From v2026.12.23 or earlier:** read the notes of 2026-12-26 below too, *Before updating* and *After updating*.

### Changed
- Sign-in: an internet address that is locked again within 30 days stays locked longer each time: 1 hour, 4 hours, 24 hours, 7 days. Many tries while locked make it 24 hours at once, and the audit log says so. Addresses of a local network and the server's own stay at 4 hours at most.
- The administrators' bell says when addresses were locked: one message a day, with how many locks.
- Audit portal, Suspicious: how many of the tries a lock refused without a look at the password or code.
- The time left of a lock is said in hours and days when it is long.
- Audit portal, Visitors: two quick presses no longer show one address's requests under another; the list is read anew at once when Caddy's log begins.
- `caddy_front.sh update` says where Caddy keeps its log.

## 2026-12-26

### Before updating
- **Ubuntu and MongoDB:** update them too; MongoDB 8.0 should be 8.0.40 or later ([how](docs/OPERATIONS.md#keeping-ubuntu-and-mongodb-up-to-date)).
- **Patterns and the 7-day baseline:** nothing to do; they are worked out again once after the update, in the background. The baseline took under a minute on a test machine.
- **Then:** run `deploy/update.sh` (git installations) or install the new release file. From v2026.12.18.2 or earlier, read [Before updating](docs/INSTALLATION.md#before-updating) first.

### Security
Everyone: update now, to exactly this version (v2026.12.26). It has security fixes; the [advisories](https://github.com/anonghosty/looking-glass/security/advisories) say what they fix. Affected: v2026.12.23 and earlier.

### After updating
- **Tried names:** treat the list as confidential, for it holds what was typed; remove it when you no longer need it (Admin → Locked sign-ins).
- **Caddy in front:** run `sudo deploy/caddy_front.sh update` once; Caddy then keeps a log of requests, 30 days at most ([where, and what it holds](docs/OPERATIONS.md#the-https-certificate)).
- **A second platform folder beside the pipeline:** remove old copies of `.env` there by hand; they can hold passwords.
- **Root's crontab:** take a line for the pipeline out and use the pipeline's own schedule; it needs no root rights ([how](docs/OPERATIONS.md#the-report-pipelines-runs)).
- **Pipeline and platform under two accounts:** keep the pipeline on a file system with access lists (ACLs), so that `shared/` can be closed to others; the log says when it is not.

### Changed
- Audit log: entries and their checks revised, with a new verifier ([its SHA-256](docs/AUDIT_LOG_PROOF.md)); the log's own check takes over a quarter less time.
- Sign-in: the lock of an address is stricter, and people already signed in there work on. The Audit portal says which lock refused a try, and when that lock ends.
- Sign-in: a browser you finished a sign-in with in the last 90 days can still sign in to your account while your address is locked, with password and code as always ([known browsers](docs/SECURITY.md#known-browsers)). It becomes known at your next sign-in.
- Audit portal, Suspicious stands under two headings: *Signs of an attack* and *Worth a look*, by what was done. The bell and the counts are as before; the CSV gains a column, `suspicious_group`, after the reasons.
- Audit portal, Suspicious: beside the names of an attack, how many shapes of request came from its address and how many browser names one of them gave; and the tool a try says it is. Read them as hints, not as proof.
- Administration, Locked sign-ins: [decoy names](docs/SECURITY.md#decoy-names), sign-in names that belong to nobody. One try at one is a sign of an attack and rings the bell. Add your own.
- Caddy starts again by itself after a fault.
- Audit portal, new tab *Visitors*: who asked for what from outside, from Caddy's own log, and which addresses are worth a look. For auditors and administrators; needs Looking Glass's Caddy in front.
- Unusually many different hosts shown to one person within an hour stand in the audit log and ring the administrators' bell; nothing is refused ([settings](docs/CONFIGURATION.md)).
- High-value actions refuse simple scripted clicks. Test connection (connectors) is limited per person.
- Turning the quarterly purge on or off, a new API key for the pipeline and the password policy ask for a code or passkey every time.
- The sender check is stricter with changed e-mails.
- Files from e-mails are saved only while enough disk is free, else at a later run; those of held e-mails have a limit of their own ([settings](database/README.md)). Keep disk space free.
- An e-mail whose reports found no room on the disk is read once there is room, for up to 60 days; after that a warning says it was given up.
- `shadowserver check` names Special Report files listed under more than one report; the bell says when Looking Glass's own Caddy is in front but `TRUST_PROXY` is off.
- Code check: messages revised; it also runs after the pipeline's first run following a start.
- The bell warns before the mail server's certificate ends, of a suspicious unfinished sign-in after a right password, and of a damaged line in the audit log.
- Text with a character that cannot be stored is refused; `manage/check_saved_text.py` finds it in text saved earlier.
- A name is called malware only when a malware field of the reports gave it.
- Reports about IPv6 say so in their name.
- Combinations: when the report day is not loaded, the newest day is searched and its date shown. Short searches are shown sooner.
- Map: it shows one world. A page that waits for a script says "Still loading" and links to a page that opens; "Try again" when the map's libraries cannot be reached.
- PDFs: in a wide list words stay whole; such a table gets smaller letters.
- Executive portal: C2 / sinkhole domains stand in the order of the devices that called them.
- Audit portal: the access review flags active accounts without a recorded approval; accounts made on the server or with the setup code say so. Recent privileged changes use the full width.
- Two people changing a finding's status at the same time: the second is told, and nothing is overwritten.
- Sign-in pages by keyboard: Tab reaches the button that shows a password; the authenticator set-up opens at its heading, where a typed or pasted code goes to its field by itself, and a wrong code leads back to it.
- The pages' security policy no longer has `'unsafe-inline'` for styles.
- Pipeline and platform under two accounts: only these two open the pipeline's `shared/` folder and its run lock (an ACL), and a quarterly report waits while the platform cannot read the lock. A second platform or a monitor under a further account loses its view: run it under the platform's account; with more than one platform, `PLATFORM_DIR` in the pipeline's `.env` names the one that counts. An access entry added to `shared/` by hand goes at the next run.
- Pipeline and platform use each other's folder only when no further account can change it; else the run or the update goes on without it, and the bell says so ([what to do](docs/TROUBLESHOOTING.md#the-pipelines-folder-is-not-used-the-platforms-code-was-not-started-requests-are-not-read)). The first `PLATFORM_DIR` in the pipeline's `.env` counts, and when it names no platform, the one beside is not taken instead. `confirm_purge.sh` and `confirm_request.sh` stop when the platform is not clearly the pipeline's own.
- A pipeline run started once with `sudo` no longer stops the scheduled runs after it. From root's crontab a run goes on as the account its folder belongs to; where it cannot, the bell says what to do; with `sudo` at a terminal it stops and prints the command ([what to do](docs/OPERATIONS.md#the-report-pipelines-runs)).
- **Settings → Workers** says "Not known" where the pipeline could not be read (it said "None held back"); the bell's list stays inside a narrow window.
- `store_mongo_admin.sh` cleans old copies of `.env` in the pipeline's own platform only; for another account's it prints the command, as `deploy/update_libraries.sh` does for the libraries of another account's pipeline. Follow its warnings about copies it leaves.
- Ubuntu: use an LTS release (24.04 or 26.04); the installer warns on any other and goes on. After an upgrade to a newer LTS release, `deploy/update_libraries.sh` makes the Python libraries anew. Such an upgrade also switches off the package sources of MongoDB and Caddy: the bell now says so, with the command ([what to do](docs/OPERATIONS.md#keeping-ubuntu-and-mongodb-up-to-date)). A mail server whose own authority the newer Python refuses gets a message that says what helps.
- Installer: run again without questions, it keeps a certificate you bought. Its security check also uses the day before the shown one, and says NOT COMPLETE, no longer FAIL, while neither has records: run it again after the next daily report. An update keeps the Python environment that was in use until then.
- pymongo 4.20.3: it closes CVE-2026-135898, CVE-2026-135146 and CVE-2026-149921.
- Project: a weekly check of the libraries, a monthly notice of newer GitHub Actions, a fuzz test of the sender check.

### Fixed
- Phones and narrow windows: words, addresses (with their port) and dates in tables stay whole, only a long IPv6 address may break; buttons, figures and cards stay inside their box and in view. In most wide tables a row is a card on a phone or tablet: each value beside its title, the buttons below. In Settings, Connectors, each choice of what a target receives stands beside its words.
- PDFs: numbers and dates stay whole, no heading or note is repeated or empty, an ATT&CK technique is listed once, with each name after the certainty (Observed, Possible, Known) that holds for it. They say when a figure counts the whole day, and name Malpedia only where it is set up.
- Counts: "In other reports" counts only the others, the combination PDF counts its cities correctly, and one of a thing is written as one: "1 device". The audit checks do so too.
- Patterns: a host that was only scanned is no longer said to beacon, and a day of more than 2,000 hosts shows its exact number.
- Pages: the lists of patterns and a combination's across-report patterns load their counts only.
- Combinations: a code that no loaded day holds is looked for in new days only, and in all of them once an hour.
- Combinations: a services report's code shows the report's title, in the PDF too. The line shown after a finding is sent with nothing ticked reads correctly.
- Regions map: a figure no longer stands under another region's name.
- Settings: a value that is not a number counts as the default in more places, for example `PIPELINE_STALE_HOURS`.
- An update from Settings no longer empties the lists of held and not loaded reports when the pipeline has its own `DATA_DIR`.
- Peace of mind: the bell stays, with the system's messages and your own; only the findings' stop, as the page says.
- Administration: the half-minute refresh waits while the keyboard or the mouse is in the locks or the tried names.
- A damaged line of the audit log no longer stops the exports, and an older version's count of such a line is put right once, with an entry.
- Installer: run again, it no longer stops because reports are loaded, or because the malware name lists were downloaded within the last week. Another port for people, while Caddy stands in front on the earlier one, is refused before anything of Looking Glass is changed, with what to do; it stopped near the end.
- Evidence report: no heading stands alone at the end of a page, and LG-05 no longer says that every request of the Audit portal is a GET: the leak trace is not, though it changes nothing.
- Executive PDF of the exposed services: the References link the page of every report that has one; many were left out.
- Findings, notes, reviews and advisories open at once; what a combination code stands for follows when it is worked out.
- Findings: a history, reply box or pattern panel you opened stays open when the list is drawn anew.
- 7-day baseline: a day without reports is left out of the average.
- A failed look-up says why in plain words; the details are in the log.
- A pipeline run's loaders end with their run, and keep its lock until then.
- When the service does not take a new certificate, the commands left to run are printed in order. Work cut short by a restart is one line in the log.

### Known limits
- Up to v2026.12.23, a Special Report that came again could be stored twice, under two report names. This version stops that and leaves what is stored: a Special Report under two names for one day counts twice.
- Narrow windows: how a screen reader reads some tables is not tested.
- On a computer that draws the map slowly, the map page's loading screen can stay for up to 8 seconds. The page loads two libraries from the internet; on a slow line it opens late.
- The map library also sends messages of its own to the map service (Mapbox); what is in them has not been examined.
- PDFs: a single word longer than a quarter of its table can still break.
- Python 3.13 is accepted, not tested. The upgrade from Ubuntu 24.04 to 26.04 was tested on a test machine, by the guide's steps.
- Pillow stays at 13.0.0: the version that fixes CVE-2026-137940 is not out yet. Looking Glass does not use the part concerned.
- Held e-mails: a small record of each stays for good; the files of one deleted from the mailbox are gone. Getting files back: not tried against a real Microsoft 365 mailbox.
- The complete-list PDF is about 1.5 s faster.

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
- Audit portal: Suspicious also lists tries with names that do not exist (`AUDIT_UNKNOWN_COUNT`), the names themselves when it looks like an attack, and how many tries used a weak password.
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
