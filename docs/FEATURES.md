# What is new in Looking Glass

What Looking Glass does, by the release that brought it, newest first (UTC dates). History: [Changelog](../CHANGELOG.md).

## 2026-11-13: special reports, the Executive Reports card, CIS backing by the evidence

- **Special reports kept apart:** loaded, never replayed or counted in a day's totals or the 7-day comparison.
- **Executive Reports card:** the selection's reports ranked by devices; click one to focus on it.
- **CIS backing follows the evidence:** "backed" only while the system meets CIS's own figure (MFA, 90 days of audit
  records, dormant accounts after 45 days and none active, weekly log reviews); otherwise "related", saying what
  differs. ([User guide](USER_GUIDE.md#the-audit-portal-audit))
- **tzdata** is required, so local times work on a server without time-zone data.
- **Views of host-level data are logged** (Data access and exports): who, when, what, hosts by reference, never
  their address. LG-15 backs CIS 3.14, Log Sensitive Data Access.
- **The Executive report prints every label and key finding in full.**
- **The story film** *The devices that kept calling* (4:54), on the documentation home page and in the README.

## 2026-11-12 (night): local times, Executive figures by devices, every report on the Overview

- **Time zone (Settings > Country):** UTC for days, storage and totals; every time also shown in your zone, daylight
  saving included.
- **Executive portal ranked by devices:** networks, regions, reports, services, sectors, infections and issues by
  distinct devices (IP addresses), records breaking ties.
- **7-day baseline complete:** each past day keeps every infection and issue, so an item seen all week is never "New
  this week"; one missing from an older summary counts as unknown, not zero.
- **Every report on the Overview**, in as many columns as fit.
- **CIS wording kept exact (Audit portal and report).** Beside each safeguard, a badge marked as ours gives Looking
  Glass's conservative reading: backed, related, or not backed with the reason
  (LG-10 → 3.11 encryption at rest, LG-15 → DNS, URL, command-line and service provider logs, LG-01 → 6.4 VPN MFA).
  The CIS Controls are a voluntary map, not a law or a certificate.

## 2026-11-12 (evening): uninstaller

- **`./uninstall.sh`** undoes what `./install.sh` set up (the service, the pipeline's schedule, the `shadowserver`
  command): only what belongs to its folder, the database and files only if asked, each removal confirmed.
  `--dry-run` shows the plan. Details: docs/INSTALLATION.md, Uninstalling.

## 2026-11-12 (later): security fixes

- **Settings → Workers:** requests cannot forge a server confirmation.
- **Sender check (DKIM):** headers readable two ways are not trusted; a pass needs a signed From in the signer's
  domain; Block mode fails closed.
- **Advisories:** chosen by the organisation's ASNs, never widened to everyone; a closed finding's advisories cannot
  be changed or sent.
- **Masking:** one address finder for every masker; lasting codes for patterns on fewer than 5 hosts held back.
- **Audit log:** the portal and the auditor's verifier share one implementation
  ([How the audit log proves itself](AUDIT_LOG_PROOF.md)).
- **Accounts:** the forgot-password form reveals nothing before identity is proven; recovery codes, authenticator and
  expired-password steps hardened.

## 2026-11-12: audit evidence (NIST and CIS), report intake checks, the pipeline from Settings, password expiry

- **LG → NIST → CIS.** Each control check (LG-01 to LG-15) names the NIST SP 800-53 Rev. 5 controls it supports and,
  through CIS's mapping, the CIS v8.1 safeguards and their relationship. Evidence only; the auditor concludes. ([User guide](USER_GUIDE.md#the-audit-portal-audit))
- **The audit log as CSV in the proof package**, numbered as in the chain; the verifier catches a changed CSV.
  ([How the audit log proves itself](AUDIT_LOG_PROOF.md))
- **Sender check (DKIM)** against Shadowserver's key in DNS: record only, or hold back what fails until an
  administrator releases it. Mail signed by another domain is quarantined either way (files kept 10 days by default,
  each attachment's SHA-256 for the auditor). The mail certificate is checked by default (`IMAP_VERIFY_TLS=true`).
- **Reports from Shadowserver's API** instead of the mailbox; if one fails, the other is used.
- **Settings → Workers:** the pipeline's settings from the web app, behind the administrator's password, as requests
  the pipeline checks at its next run; a less strict one also needs `./confirm_request.sh` on the server. ([User guide](USER_GUIDE.md#workers-the-database-pipeline))
- **Password expiry (optional, off by default).** ([User guide](USER_GUIDE.md#password-policy))
- **The constituency from the network list:** each network has a *Constituent* tick box.
- The web app runs hardened (read-only system, only `data/` writable). Only pending accounts can be approved.

## 2026-11-11: advisories, cases, an Overview for every role, the Audit portal

- **The advisor role and advisories.** One advisory per organisation (network): the advisor writes the description
  and actions, chooses the TLP and generates the report, signed by the CSIRT, never a person, with no internal codes
  or notes. ([User guide](USER_GUIDE.md#advisories-the-advisor))
- **TLP 2.0** per advisory (TLP:AMBER by default), printed on every page.
  ([User guide](USER_GUIDE.md#tlp-how-far-an-advisory-may-travel))
- **Cases and sub-findings.** Several networks open a case, one sub-finding per organisation, each decided alone:
  approved to a named advisor or rejected with a reason. A sub-finding closes when its advisory is marked as sent, the
  case when all have closed.
  ([User guide](USER_GUIDE.md#findings-cases-and-who-holds-them))
- **Case → finding → sub-findings in one card**, state pills naming who holds each.
- **Findings pages update themselves** within about 15 seconds, never while you type.
- **The role an administrator played** is named on each step (*Administrator acting as Researcher/TI*, and so on).
- **The advisor's dashboard**, **notifications** (a bell for every role) and **loading animations** wherever data
  loads.
- **An Overview for every role**: a greeting by first name and *Your pages*. Log out is always last in the header.
- **Peace of mind** for administrators: Admin, Audit, Settings and the Overview only, no findings notifications.
- **The Audit portal** (`/audit`): the audit log and the sessions, which an auditor reads but only `users` can end.

## 2026-11-10: combination codes, the analyst's combination search and findings

- **Combination codes:** `LG-C-…` for one report, `LG-X-…` across reports. No address, so safe to pass on. ([User guide](USER_GUIDE.md#combination-codes-the-combination-search-and-findings))
- **A Notes window**, from a **Notes** button on every row. Codes in a note are picked, built or pasted and checked,
  never typed.
- **The analyst's combination search** (`/combinations`): paste a code, search the days in memory or up to 31 days of
  history, download a ZIP with a PDF and two CSV files. A finished search survives a restart for an hour. Off in Demo
  mode; every search is audited.
- **Findings** (`/findings`): a note tracked as a finding, with a number and a status (*With
  management → Back with the researcher → With the analyst → With the advisor → Closed*). Each move records who, when
  and a comment. People see only their own findings, never an address.
- **Analyst codes (LG-A) and replies.** Any analysis selection becomes an analyst code and a finding; researchers open
  it at `/intel/LG-A-…`, never seeing an address, and reply with codes.
- **A report per network provider** (**Report for** on Combinations): PDF + CSV for one operator.
- **Show in Executive**: the Executive portal filtered to a finding's combination, counts only.
- **Definitions tables** sort by any column; **Across its own reports** flags names in more than one.
- **Network names stay editable** after review; an empty review queue offers *Show every network*.

## 2026-11-09: researchers' intel, notes and a page of their own

- **Intel gathered:** per infection and issue, what the reports carry (C2 domains, DNS lookups, URLs, user agents,
  CVEs, tags, products and more), with records, share and host counts; hosts are never shown.
  ([User guide](USER_GUIDE.md#5-analysis-and-follow-up), [Technical reference](TECHNICAL_REFERENCE.md#researchers-intel-notes-and-where-a-name-was-seen))
- **Combinations, repeating hosts** and **Across reports** (a name in several reports).
- **Looking Glass asks: can you look into this?** The same indicator under two names, in two reports or on both
  platforms; values common to everything are never raised.
- **Researchers' notes**: dated, signed, apart from the definitions, printed in the PDF reports.
- **Seen in** as report cards; **Last seen in *report* on *date*** for names not in today's reports.
- **Adding people**: sign-up on the sign-in page or a one-time link from Admin; people set their own password and
  authenticator. A sign-up with a taken name or e-mail address makes no account and is listed for administrators.
- **A guided installer that lets you go back** and explains its choices.
- **Nothing to recognise from outside:** signed out, pages name no product, framework or library version.
  ([Installation, Updating](INSTALLATION.md#updating))
- **A guided tour on every page**, offered on first visit. ([User guide](USER_GUIDE.md#the-guided-tour))
- **Every copy recorded, every copy and download sealed, Trace a leak.** Copying works only through the copy buttons,
  and only once recorded. Auditors can trace a copy or file found outside to who made it, and when.
  ([User guide](USER_GUIDE.md#everything-is-recorded-under-your-name))
- **The severity map**: each infection and issue with its criticality and source. Researchers rate only what no record
  rates; Shadowserver's ratings never change. ([User guide](USER_GUIDE.md#5-analysis-and-follow-up))
- **The Definitions page stands on its own** (`/definitions`).
- **Full names** for people in definitions, notes, network corrections, reports and the audit log.
- **A checked knowledge base:** every infection carries evidence; shipped entries are signed *Looking Glass*.
- **Documentation in one place**: every guide is in `docs/`.

## 2026-11-09: security fixes

- **Safe CSV exports:** no cell can run as a spreadsheet formula.
- **Masked views accept only aliases**, so a viewer cannot learn whether a network is in the data.
- **Pinned events** belong to the account and are deleted at log-out.
- **Release builds** publish only after a clean scan (image and PDF metadata, curated data, documentation links).

([SECURITY.md](SECURITY.md#5-supported-versions-and-changes))

## 2026-11-09: faster platforms and a sharper Executive portal

- **Shared results:** figures computed once for everyone viewing the same day and filters.
- **Executive portal:** "Top findings" combinations filter the whole portal when clicked.
- **Event stream:** clear messages while a report waits for replay.

## 2026-11-08: Executive portal, 7-day baseline, vulnerabilities and network types

- **Executive portal** for management: aggregated figures only, never an address, with executive PDF reports.
- **7-day baseline:** every figure against its own previous 7-day average, graded on a stated scale.
- **Vulnerabilities explained in batches** (CISA KEV, EPSS, CVE.org, NVD); reports as a ZIP of PDF and CSV.
- **Network names and types (sectors)** for researchers; a site can add types.
- **Licence:** GNU AGPL-3.0.

## 2026-11-07: definitions, the researcher role and PDF reports

- **Definitions** with references for names Malpedia does not know, and the **Researcher/TI** role that writes them.
- **PDF reports** on every list behind an analysis figure.
