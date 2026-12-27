# What is new in Looking Glass

What Looking Glass does, by the release that brought it, newest first (UTC dates). History: [Changelog](../CHANGELOG.md).

## 2026-11-13: special reports, the Executive Reports card, CIS backing by the evidence

- **Special reports kept apart:** loaded, never replayed or counted in a day's totals or the 7-day comparison.
- **Executive Reports card:** the selection's reports ranked by devices; click one to focus on it.
- **CIS backing follows the evidence:** "backed" only while the system meets CIS's own figure (MFA, 90 days of audit
  records, dormant accounts after 45 days and none active, weekly log reviews); otherwise "related", saying what
  differs. ([User guide](USER_GUIDE.md#the-audit-portal-audit))
- **tzdata** is required, so local times work on a server without time-zone data.
- **Views of host-level data are logged** ([User guide](USER_GUIDE.md#the-audit-portal-audit)). LG-15 backs CIS 3.14,
  Log Sensitive Data Access.
- **The Executive report prints every label and key finding in full.**
- **The story film** *The devices that kept calling* (4:54), on the documentation home page and in the README.

## 2026-11-12 (night): local times, Executive figures by devices, every report on the Overview

- **Time zone (Settings > Country):** every time also shown in your zone.
- **Executive portal ranked by devices**, records breaking ties.
- **7-day baseline complete:** each past day keeps every infection and issue, so an item seen all week is never "New
  this week"; a missing item counts as unknown, not zero.
- **Every report on the Overview**, in as many columns as fit.
- **CIS wording kept exact**, with Looking Glass's own reading beside each safeguard.

## 2026-11-12 (evening): uninstaller

- **`./uninstall.sh`** undoes what `./install.sh` set up ([Uninstalling](INSTALLATION.md#uninstalling)).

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

- **LG → NIST → CIS:** each control check names the controls and safeguards it supports.
  ([User guide](USER_GUIDE.md#the-audit-portal-audit))
- **The audit log as CSV in the proof package**, numbered as in the chain; the verifier catches a changed CSV.
  ([How the audit log proves itself](AUDIT_LOG_PROOF.md))
- **Sender check (DKIM)**, **reports from Shadowserver's API** and **Settings → Workers**, the pipeline's settings from
  the web app. The mail server's certificate is always checked. ([User guide](USER_GUIDE.md#workers-the-database-pipeline))
- **Password expiry (optional, off by default).** ([User guide](USER_GUIDE.md#password-policy))
- **The constituency from the network list:** each network has a *Constituent* tick box.
- The web app runs hardened (read-only system, only `data/` writable). Only pending accounts can be approved.

## 2026-11-11: advisories, cases, an Overview for every role, the Audit portal

- **The advisor role and advisories**, one per organisation (network). ([User guide](USER_GUIDE.md#advisories-the-advisor))
- **TLP 2.0** per advisory (TLP:AMBER by default), printed on every page.
  ([User guide](USER_GUIDE.md#tlp-how-far-an-advisory-may-travel))
- **Cases and sub-findings** in one card: one sub-finding per organisation, each decided alone.
  ([User guide](USER_GUIDE.md#findings-cases-and-who-holds-them))
- **Findings pages update themselves** within about 15 seconds, never while you type.
- **The role an administrator played** is named on each step (*Administrator acting as Researcher/TI*, and so on).
- **The advisor's dashboard**, **notifications** (a bell for every role) and **loading animations** wherever data
  loads.
- **An Overview for every role.** Log out is always last in the header.
- **Peace of mind** for administrators.
- **The Audit portal** (`/audit`): the audit log and the sessions, which an auditor reads but only `users` can end.

## 2026-11-10: combination codes, the analyst's combination search and findings

- **Combination codes:** `LG-C-…` for one report, `LG-X-…` across reports. No address, so safe to pass on. ([User guide](USER_GUIDE.md#combination-codes-the-combination-search-and-findings))
- **A Notes window**, from a **Notes** button on every row.
- **The analyst's combination search** (`/combinations`). A finished search survives a restart for an hour.
- **Findings** (`/findings`): a note tracked with a number and a status (*With
  management → Back with the researcher → With the analyst → With the advisor → Closed*).
- **Analyst codes (LG-A) and replies**, **a report per network provider** and **Show in Executive**.
- **Definitions tables** sort by any column; **Across its own reports** flags names in more than one.
- **Network names stay editable** after review; an empty review queue offers *Show every network*.

## 2026-11-09: researchers' intel, notes and a page of their own

- **Intel gathered:** per infection and issue, what the reports carry; hosts are never shown.
  ([User guide](USER_GUIDE.md#5-analysis-and-follow-up), [Technical reference](TECHNICAL_REFERENCE.md#researchers-intel-notes-and-where-a-name-was-seen))
- **Combinations, repeating hosts** and **Across reports** (a name in several reports).
- **Looking Glass asks: can you look into this?**
- **Researchers' notes.**
- **Seen in** as report cards; **Last seen in *report* on *date*** for names not in today's reports.
- **Adding people**: sign-up on the sign-in page or a one-time link from Admin.
- **A guided installer that lets you go back** and explains its choices.
- **Nothing to recognise from outside:** signed out, pages name no product, framework or library version.
  ([Installation, Updating](INSTALLATION.md#updating))
- **A guided tour on every page**, offered on first visit. ([User guide](USER_GUIDE.md#the-guided-tour))
- **Every copy recorded, every copy and download sealed, Trace a leak.**
  ([User guide](USER_GUIDE.md#everything-is-recorded-under-your-name))
- **The severity map.** ([User guide](USER_GUIDE.md#5-analysis-and-follow-up))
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
