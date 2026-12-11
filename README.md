<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="platform/static/img/logo-mark.svg">
    <img src="platform/static/img/logo-mark-light.svg" alt="Looking Glass" width="160">
  </picture>
</p>

<h1 align="center">Looking Glass</h1>

<p align="center"><b>Your Shadowserver reports, replayed as a living picture of your country.</b><br>
Free and open source (AGPL-3.0) · built in Africa, for CSIRTs in every country<br>
<sub>Built by <a href="https://www.linkedin.com/in/iowuraku">Ike Owuraku Amponsah</a>, Cybersecurity Threat Intelligence Analyst</sub></p>

<p align="center"><a href="https://www.bestpractices.dev/projects/16699"><img src="https://www.bestpractices.dev/projects/16699/badge" alt="OpenSSF Best Practices"></a></p>

<p align="center"><a href="https://phosvista.org"><img src="docs/assets/phosvista-community-badge.svg" alt="PhosVista Community: an enlightened perspective on cyber threats" height="64"></a></p>

> [!NOTE]
> **prod stable is out.** The first production release, tested in full: use it for your constituency. Install it with
> `git clone`, as [Installing](docs/INSTALLATION.md) shows: a clone gets every patch, the matching libraries bundle and
> new features through [Updating](docs/INSTALLATION.md#updating). The prod stable release is still on the Releases
> page, but the clone is the preferred way. Releases called **prod experimental** carry new features still being tried
> out, and say so on their release page.

> [!IMPORTANT]
> **For reviewers: what this is, in one minute.** Looking Glass turns a national CSIRT's free daily
> [Shadowserver](https://www.shadowserver.org/) reports into one place to see, follow up and act: a replayed map of
> the country, analysis, findings handed between named people, and advisories to the affected organisations.
> - **It is not** a scanner (it never touches a device), a SIEM (it reads only Shadowserver's reports, not your own
>   logs) or a mailer (advisories are sent by people, not by Looking Glass).
> - **Two programs, one database:** a pipeline that fetches and checks the reports, and a web platform that reads them
>   through a read-only account. Each role sees only its part, and the masking is done on the server.
> - **Read in this order:** [For reviewers](docs/REVIEWERS.md) ·
>   [Architecture and threat model](docs/ARCHITECTURE.md) · [Security](docs/SECURITY.md) ·
>   [How the audit log proves itself](docs/AUDIT_LOG_PROOF.md) ·
>   [Checking a release's signature](docs/INSTALLATION.md#checking-a-releases-signature)

<p align="center">
  <a href="https://docs.p-l-g.org/"><b>Documentation</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#features">Features</a> ·
  <a href="docs/USE_CASES.md">Use cases</a> ·
  <a href="docs/COMPARISON.md">Comparison</a> ·
  <a href="docs/USER_GUIDE.md">User guide</a> ·
  <a href="docs/GLOSSARY.md">Glossary</a> ·
  <a href="#security">Security</a>
</p>


> [!NOTE]
> **Coverage:** **every country and territory in the world.** In Settings (and the guided installer) choose the
> continent, then the country. Countries with first-level regions in the open map data (about 200) get their regions
> map; the others are drawn as one area. Shadowserver's own spelling of a region is matched to the map, and where it
> differs, Settings suggests the closest region for the administrator to confirm.

---

> **Updated recently and a page or the service does not work as before?** The service restarting after `git pull`,
> everyone asked for passkeys on an internal network, Caddy to put in front of a running installation, pages slow or
> blank with Caddy in front, or `caddy_front.sh adopt` answering with nothing: see
> [Troubleshooting, Install and update](docs/TROUBLESHOOTING.md#install-and-update).

## Contents

1. [Why Looking Glass](#why-looking-glass)
2. [Features](#features)
3. [How it works](#how-it-works)
4. [Quick start](#quick-start)
5. [Using it, step by step](#using-it-step-by-step)
6. [Roles](#roles)
7. [Security](#security)
8. [Looking Glass, IntelMQ and Elastic](#looking-glass-intelmq-and-elastic)
9. [Requirements](#requirements)
10. [Documentation](#documentation)
11. [Contributing and reporting problems](#contributing-and-reporting-problems)
12. [Licence and credits](#licence-and-credits)
13. [Author](#author)
14. [Acknowledgements](#acknowledgements)

---

## Why Looking Glass

The [Shadowserver Foundation](https://www.shadowserver.org/what-we-do/network-reporting/) sends free daily reports to over
**201 national CSIRTs in 176 countries**, in **more than 80 report types**. They are invaluable, and hard to use by
hand: a national CSIRT can receive **well over a hundred report e-mails and tens of thousands of rows a day**, each report with its own
columns, in formats that change over time. A folder of zipped CSV files is not a picture.

Free tools exist: [IntelMQ](https://docs.intelmq.org/) routes and notifies, the [Elastic Stack](https://www.elastic.co/)
searches everything. But **the resources to run them** (servers, storage, skilled staff, time) are scarce for many
teams, especially across Africa. Looking Glass needs **one modest server and a guided installer**, and is useful on day one.

> Looking Glass **complements** IntelMQ and Elastic; it does not replace them. See the
> [honest comparison](docs/COMPARISON.md), with sources.

**The story behind it.** Botnets get taken down; the infected devices don't get cleaned. When a takedown silences the
command servers, the devices keep calling, now to a sinkhole, and Shadowserver reports those calls to national CSIRTs
every day. Looking Glass began with a question its creator kept hearing from CSIRT teams across Africa: how do we
process the Shadowserver data? (4:54, narrated, with captions; animation with made-up data)

[![Watch The devices that kept calling: the story of Looking Glass (4:54) on YouTube](docs/media/films/origin-story.jpg)](https://www.youtube.com/watch?v=PndLu4TlK3A)

## Features

<table>
<tr>
<td width="50%"><a href="docs/media/screens/20-comms-map.png"><img src="docs/media/screens/20-comms-map.png" alt="Reported network communications"></a></td>
<td width="50%"><a href="docs/media/screens/30-services.png"><img src="docs/media/screens/30-services.png" alt="Publicly accessible / vulnerable services"></a></td>
</tr>
<tr>
<td><b>Reported network communications.</b> Infected and attacking hosts in your country and what caught them
(botnet sinkholes and honeypots), replayed on a 3D map one day later, with filters, live charts and an event
stream.</td>
<td><b>Publicly accessible / vulnerable services.</b> What anyone on the internet can reach in your constituency
(open databases, remote desktop, vulnerable devices, compromised and blocklisted hosts), by service, region, network
and issue.</td>
</tr>
<tr>
<td><a href="docs/media/screens/21-comms-insight.png"><img src="docs/media/screens/21-comms-insight.png" alt="Analysis"></a></td>
<td><a href="docs/media/screens/40-executive-comms.png"><img src="docs/media/screens/40-executive-comms.png" alt="Executive portal"></a></td>
</tr>
<tr>
<td><b>One click to analyse.</b> Every figure, bubble, region and row opens an analysis: key findings, breakdowns and
the hosts to follow up first, with CSV and PDF reports.</td>
<td><b>Executive portal.</b> Aggregated figures only, never an address, with a one-click executive report (PDF in
the dashboard's design, plus CSVs).</td>
</tr>
<tr>
<td colspan="2"><a href="docs/media/screens/40-executive-comms-baseline.png"><img src="docs/media/screens/40-executive-comms-baseline.png" alt="7-day baseline"></a></td>
</tr>
<tr>
<td colspan="2"><b>7-day baseline.</b> Every figure, infection and issue compared with its own average over the previous 7
days, graded on a stated scale (Normal (within ±10%), Slight rise / drop, Caution, Danger, Clear drop, Unusual drop /
Went quiet), with plain words on what to do. In the key findings and the executive report too.</td>
</tr>
<tr>
<td><a href="docs/media/screens/32-services-insight.png"><img src="docs/media/screens/32-services-insight.png" alt="Issues explained"></a></td>
<td><a href="docs/media/screens/26-comms-demo.png"><img src="docs/media/screens/26-comms-demo.png" alt="Demo mode"></a></td>
</tr>
<tr>
<td><b>Issues and infections explained.</b> CVEs with CISA KEV (actively exploited), CVSS and EPSS; infections with
Malpedia families and threat actors, or definitions with references, and your researchers' notes on new findings.</td>
<td><b>Demo mode and masked views.</b> Network names, AS numbers and addresses concealed on the server, for public
screens, partners and presentations.</td>
</tr>
<tr>
<td colspan="2"><b>Intel for researchers.</b> On the Definitions page, every infection and issue shows what the reports
carry for it (C2 domains, DNS lookups, URLs, user agents, other CVEs, tags, fingerprints), report by report, with the
exact combinations and how many hosts keep repeating them. Looking Glass raises matches between names and reports
("can you look into this?"), and researchers share dated, signed notes that appear on every card and report.</td>
</tr>
<tr>
<td><a href="docs/media/screens/62-definitions-leads.png"><img src="docs/media/screens/62-definitions-leads.png" alt="Looking Glass asks"></a></td>
<td><a href="docs/media/screens/63-issues-across.png"><img src="docs/media/screens/63-issues-across.png" alt="Sorting and the across-reports flag"></a></td>
</tr>
<tr>
<td><b>Looking Glass asks.</b> Every morning it compares every indicator across names, reports and both platforms,
and puts the matches worth a researcher's eye at the top: a sinkholed domain that is also the certificate name of a
server in your country, a name with no definition sharing a URL with a known family, a pattern seen in two reports.</td>
<td><b>Sort, then follow the flag.</b> Every table sorts by hosts, status or name, and the <b>⇄ Across reports</b>
flag marks names and issues whose devices appear in more than one report, so the buried, serious finding rises
above the noisy one.</td>
</tr>
<tr>
<td><a href="docs/media/screens/64-intel-combinations.png"><img src="docs/media/screens/64-intel-combinations.png" alt="Combination codes"></a></td>
<td><a href="docs/media/screens/65-notes-codes.png"><img src="docs/media/screens/65-notes-codes.png" alt="Notes with combination codes"></a></td>
</tr>
<tr>
<td><b>Combination codes.</b> Every exact set of indicators that travels together gets a short code: <code>LG-C-…</code>
for one report, <code>LG-X-…</code> for a pattern across reports. A code stands for exactly those devices and
carries no address, so it is safe to pass between roles.</td>
<td><b>Notes with codes, picked, not typed.</b> A researcher's note attaches the exact combinations from a list (by
report, or across reports), and can be tracked as a finding with one tick.</td>
</tr>
<tr>
<td><a href="docs/media/screens/66-findings.png"><img src="docs/media/screens/66-findings.png" alt="Findings"></a></td>
<td><a href="docs/media/screens/67-executive-code.png"><img src="docs/media/screens/67-executive-code.png" alt="Executive filtered by a code"></a></td>
</tr>
<tr>
<td><b>Findings, with a name on every hand-over.</b> A ticket tree: a case with one sub-finding per organisation, each
pill naming who holds it. Management approves to a named advisor or rejects with a reason; only the people a finding
passed through see it. An analyst can ask first: <b>Make analyst code</b> turns a selection into an
<code>LG-A-…</code> code the researchers answer.</td>
<td><b>The Executive, filtered by a code.</b> Management applies a finding's code to its own portal: how many devices,
where, which networks, the trend: counts only, never an address.</td>
</tr>
<tr>
<td colspan="2"><a href="docs/media/screens/68-combinations.png"><img src="docs/media/screens/68-combinations.png" alt="Combinations: the devices behind a code"></a></td>
</tr>
<tr>
<td colspan="2"><b>Combinations: send the needle, not the haystack.</b> The analyst searches a code (or picks an analyst
code from a searchable list) and gets exactly those devices: statistics, a regions map that shows the addresses on
hover, networks, cities and the busiest devices. Then <b>one report per network provider</b> (PDF + CSV) to attach
to the advisory. The two ways it is used are told step by step in <a href="docs/USE_CASES.md">Use cases</a>.</td>
</tr>
<tr>
<td><a href="docs/media/screens/72-advisory.png"><img src="docs/media/screens/72-advisory.png" alt="Writing an advisory"></a></td>
<td><a href="docs/media/screens/73-advisory-report.png"><img src="docs/media/screens/73-advisory-report.png" alt="The advisory report"></a></td>
</tr>
<tr>
<td><b>Advisories that carry the analysis.</b> One per organisation, never from a blank page: the advisor adds a short
description and the actions, and the report brings the <b>insights</b> (the analysis behind the finding: the pattern
across reports, networks and regions) and the organisation's devices.</td>
<td><b>Every weakness defined.</b> <b>Technical details</b> carry the researchers' definitions of each weakness and tag,
with their references, then the Shadowserver report references. Signed by your CSIRT, at the TLP the advisor
chooses; no internal codes or notes.</td>
</tr>
<tr>
<td><a href="docs/media/screens/74-advisor-dashboard.png"><img src="docs/media/screens/74-advisor-dashboard.png" alt="The advisor's dashboard"></a></td>
<td><a href="docs/media/screens/11-overview-roles.png"><img src="docs/media/screens/11-overview-roles.png" alt="Every role has an Overview"></a></td>
</tr>
<tr>
<td><b>Closing the loop.</b> Marked as sent, the sub-finding closes, then the case when all of them are closed, each
step logged. The advisor's dashboard shows what went out, to whom, and what is still open.</td>
<td><b>An Overview for every role.</b> A greeting by first name, <i>Your pages</i> for that role only, and a bell that
says what changed and takes you there. Administrators can tick <b>Peace of mind</b> to step out of the operations.</td>
</tr>
</table>

**Also:** every country in the world, chosen by continent, with its regions map · your constituency only (networks and address ranges) ·
network names and sectors (network types) identified automatically · one counting rule on every page, PDF and CSV,
with every cut list and share said plainly ("Top 8 of 23", "<1%") · works on TVs, tablets and phones · PDF reports on every list ·
a tamper-evident audit log with control checks mapped to NIST SP 800-53 and CIS Controls.

## How it works

```mermaid
%%{init: {"themeVariables": {"fontSize": "13px"}, "flowchart": {"curve": "basis", "nodeSpacing": 24, "rankSpacing": 34, "padding": 10, "wrappingWidth": 240}}}%%
flowchart TD
    S(["<b>Shadowserver</b> · e-mails or the report API"]):::src
    P["<b>Pipeline</b> · fetch, unzip, sort, load<br/>every 30 minutes"]:::pipe
    M[("<b>MongoDB</b> · one collection per report")]:::db
    L["<b>Looking Glass</b> · the platform"]:::app
    S --> P --> M
    M -- "read only" --> L
    IN("<b>The CSIRT</b>, one role each<br/>Researcher/TI · analyst · management<br/>advisor · auditor · admin"):::people
    E("<b>External viewer</b>, masked<br/>a constituent or another CSIRT<br/>3 pages, read only"):::ext
    O("<b>The organisation</b><br/>its advisory: its own devices only"):::ext
    L -- "HTTPS" --> IN
    L -- "HTTPS" --> E
    IN -. "the advisor sends it" .-> O
    classDef src fill:#0369a1,stroke:#075985,color:#fff
    classDef pipe fill:#4f46e5,stroke:#4338ca,color:#fff
    classDef db fill:#0f766e,stroke:#115e59,color:#fff
    classDef app fill:#6d28d9,stroke:#5b21b6,color:#fff
    classDef people fill:#475569,stroke:#334155,color:#fff
    classDef ext fill:#b45309,stroke:#92400e,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

1. **Collect.** The database pipeline fetches your Shadowserver reports with your Shadowserver API key, or reads the
   mailbox that receives them (Gmail / Google Workspace, Microsoft 365 or any IMAP server), falling back from one to the
   other when needed. It skips what it already has.
2. **Load.** Each report goes into MongoDB, one collection per report type, without duplicates.
3. **Replay.** Shadowserver sends a day's reports during the next day; Looking Glass replays that day **in full, at
   the same time of day**, so the map always shows a living picture.
4. **Analyse and share.** Analysts drill down and export; management gets aggregates; external viewers (a
   constituent or another CSIRT) see three pages, masked.

| Folder | What it is | Start here |
|---|---|---|
| [`database/`](database) | the Shadowserver pipeline: installs MongoDB, fetches the reports (API or e-mail), loads them | [database/README.md](database/README.md) |
| [`platform/`](platform) | the Looking Glass web platform | [platform/README.md](platform/README.md) |
| [`docs/`](docs) | glossary, comparison and screenshots | [docs/GLOSSARY.md](docs/GLOSSARY.md) |

## Quick start

**You need:** Ubuntu 24.04 or later, Desktop or Server (on the computer itself, in a virtual machine, or Ubuntu on WSL 2 on Windows 10/11) · your Shadowserver API key, or
the mailbox that receives your Shadowserver reports · at least 6 GB RAM · about 250 MB of disk for the code and its Python environments,
plus room for your reports in MongoDB · a free [Mapbox](https://account.mapbox.com/) token · optionally a [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) token.
No Shadowserver reports yet? [Sign up your CSIRT](https://www.shadowserver.org/what-we-do/network-reporting/get-reports/): it is free.

1. **Get the code**
   ```bash
   git clone https://github.com/anonghosty/looking-glass.git
   cd looking-glass
   ```
2. **Run the guided installer**
   ```bash
   ./install.sh
   ```
3. **Answer its questions.** What to install, where MongoDB runs, how to reach the mailbox (with step-by-step help for
   Google, Microsoft or IMAP credentials), how often to fetch and **how many days each run looks back**, your
   country, tokens, who may open the platform, and the port. **Every answer is checked on the spot**: a real mailbox
   login, real token checks, a real MongoDB login, port conflicts. **For the mailbox, give it a folder (or Gmail label)
   only for Shadowserver's reports**, filled by a mail rule: Looking Glass reads every message in that folder, so other
   mail is never read and anything that does not belong stands out.
4. **Let it install.** System packages, MongoDB, Python environments, services and the scheduled fetch; then, if you
   ask it to, it checks the installation and shows the result.
5. **Open the address it shows** and choose **Let's get started** to create the first administrator with an
   authenticator app. It asks for a one-time setup code: `cat platform/data/setup_code` (the installer shows this). On **Ubuntu Server** (no browser on the machine), create the first administrator through an SSH
   tunnel: `ssh -L <your port>:127.0.0.1:<your port> user@server`, then open `http://localhost:<your port>` on your own
   computer (`<your port>` is the port you selected in the installer).
6. **Before you hand it to anyone.** The installer already sets up the hardened service, the read-only database
   account and the pipeline's own account. These are left to you:
   - [ ] Approve each new account in **Admin → Users** with the right role, and no more.
   - [ ] Once genuine Shadowserver mail passes the sender check, block what fails it (`MAIL_AUTH=enforce`), or take
         the reports by Shadowserver's API instead.
   - [ ] Restrict your Mapbox token to your host names in your Mapbox account.
   - [ ] Other screens: choose who may open it (`ACCESS_MODE`), switch on HTTPS, and open the firewall for those
         only. On WSL, remove any Windows firewall rule that opens the port wider than that.
   - [ ] Give the server a fixed address (a DHCP reservation) or a name people use. The self-signed HTTPS certificate
         names the server's addresses as they were when it was made: after an address change (or to replace a
         certificate which names the product), make it again, then trust it once more on each
         screen. Looking Glass warns administrators in the bell when it no longer matches.
         ```bash
         cd platform && deploy/make_tls_cert.sh <the name or address people use>
         ```
   - [ ] Check the installation: `LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py` in the
         platform folder (it refuses without that switch, so no stray run can start it).
   - [ ] Take a backup (`platform/manage/backup.sh`) and keep a copy off the server.

   The whole list: [SECURITY.md → Operator checklist](docs/SECURITY.md#3-operator-checklist).

`./install.sh --text` asks the same questions as plain prompts; `./install.sh --answers FILE` installs unattended
(see [`install.answers.example`](install.answers.example)). Manual installation:
[docs/INSTALLATION.md](docs/INSTALLATION.md).

**Uninstalling:** `./uninstall.sh` stops and removes the services, the schedule and the `shadowserver` command and
keeps your data; `--remove-database`, `--remove-mongodb`, `--remove-files` or `--all` remove more, each after a typed
confirmation. `./uninstall.sh --dry-run` shows what would happen first.
[Details](docs/INSTALLATION.md#uninstalling).

## Using it, step by step

| | |
|---|---|
| <img src="docs/media/screens/00-login.png" alt="Sign in" width="420"> | **1. Sign in** with your password and the 6-digit code from your authenticator app. New accounts wait for an administrator's approval. |
| <img src="docs/media/screens/10-overview.png" alt="Overview" width="420"> | **2. Read your Overview:** a greeting by your first name, yesterday at a glance, every monitored report, and *Your pages* for your role. The **Glossary** tab explains every term. |
| <img src="docs/media/screens/20-comms-map.png" alt="Map" width="420"> | **3. Explore the network communications map.** Filter on the left, watch the charts on the right, follow events in the stream. |
| <img src="docs/media/screens/23-comms-event.png" alt="Event details" width="420"> | **4. Open any event** for its source, destination, infection and the raw request, with Malpedia enrichment. |
| <img src="docs/media/screens/31-services-view-kenya-regions.png" alt="Regions" width="420"> | **5. Switch to the services platform** and its regions view to see exposure by region and city. |
| <img src="docs/media/screens/33-services-host.png" alt="Host details" width="420"> | **6. Follow a host up:** every service, issue and report for it, ready to export. |
| <img src="docs/media/screens/41-executive-services.png" alt="Executive" width="420"> | **7. Share with management:** the Executive portal and its one-click report. |
| <img src="docs/media/screens/62-definitions-leads.png" alt="Definitions and Looking Glass asks" width="420"> | **8. Researchers define what the reports name** on the Definitions page. *Looking Glass asks* shows indicators shared by two names, two reports or both platforms; **Explore** opens the intel gathered on one. |
| <img src="docs/media/screens/64-intel-combinations.png" alt="Combinations and codes" width="420"> | **9. Find the combinations that travel together:** each exact set of tags and CVEs gets a code (`LG-C-…`), which an analyst looks up to get exactly those devices, with a PDF and CSV. |
| <img src="docs/media/screens/70-findings-case.png" alt="A finding moving through the team" width="420"> | **10. Hand it on as a finding:** from the analyst to a named person in management, who approves it to an advisor or rejects it. Only the people it passed through see it. |
| <img src="docs/media/screens/73-advisory-report.png" alt="Advisory" width="420"> | **11. Send the advisory:** the advisor writes one per organisation, with its TLP, signed by the CSIRT, and the finding closes. |
| <img src="docs/media/screens/90-abused-compromised.png" alt="Abused or Compromised" width="420"> | **12. Watch what is abused or compromised:** what Shadowserver's Intelligence reports say about your constituency, each group on the latest report day against the 7 days before, for analysts. |
| <img src="docs/media/screens/52-admin-audit.png" alt="Audit portal" width="420"> | **13. Let the auditor check it:** the Audit portal with the tamper-evident log, the sessions and the control checks LG-01 to LG-15, read only. |

The complete guide, with every screen and button: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Roles

| Role | Sees | Can |
|---|---|---|
| **External** | three pages only: network communications, publicly accessible / vulnerable services and Abused or Compromised, always masked | view only |
| **Analyst** | everything, unmasked | analyse, export CSV and PDF, Malpedia, Demo mode |
| **Researcher/TI** (researcher or threat intelligence analyst) | only the Definitions page (no addresses) | define malware names and issues with references, study the intel gathered from the reports, share notes, correct network names |
| **Management** | the Executive portal (aggregates, never addresses) and the findings it decides | filter, explain, download executive reports; approve findings to a named advisor or reject them |
| **Advisor** | the Advisory portal and the findings sent to them | write and send one advisory per organisation, signed by the CSIRT |
| **Auditor** | only the Audit portal (never the platforms or host data) | read the audit log, control checks, access review and integrity; export evidence. Changes nothing |
| **Admin** | everything | also Settings (with the password policy and the pipeline's Workers settings), accounts, roles, the Audit portal and every portal (the Definitions page included: researchers write definitions); Peace of mind to step out of the operations |

Every role has an Overview. Researchers, management, analysts, advisors and admins also have the Findings they take
part in; external accounts and the auditor do not. The auditor's permission is fixed, so what an auditor may do never
depends on the people being audited. Administrators can build custom roles from the other permissions.
Details: [User guide → Roles](docs/USER_GUIDE.md#roles).

## Security

<img src="docs/media/screens/53-admin-roles.png" alt="Roles and permissions" width="100%">

- **Two-factor sign-in for everyone** (authenticator app), strong passwords, lock-out after failed attempts, recovery codes.
  Optional **password expiry**, set by an administrator (off by default, as NIST SP 800-63B advises).
- **Sessions** bound to the browser, ended after inactivity; administrators see and end any session.
- **Roles and permissions** enforced on the server; masking is done **on the server**, so hidden values never reach the browser.
- **Executive portal** that cannot return an address.
- **Audit portal** of its own: the audit log (sign-ins, failures, settings, accounts, definitions, notes, findings,
  decisions, advisories and report downloads, naming people as *Full Name (username)*) and who is signed in, readable
  by an auditor who can change nothing.
- **A tamper-evident audit log:** every entry is chained to the one before it. Auditors take away a **proof package**
  (the log's files, the whole log as CSV and a short Python verifier) and check it on their own computer, without
  trusting Looking Glass.
- **Control checks LG-01 to LG-15**, each mapped to the **NIST SP 800-53 Rev. 5** controls it supports and, through
  CIS's official mapping, to the **CIS Controls v8.1** safeguards (LG → NIST → CIS), with evidence and no verdict: the
  conclusion is the auditor's. In the portal and in the evidence report (PDF). Next to CIS's safeguards, shown exactly
  as CIS publishes them, Looking Glass gives its own reading, labelled as ours: **backed** (the check produces evidence
  for the safeguard as CIS words it), **related** (CIS's mapping relates it; nothing more is claimed) or **not backed**
  (with the reason, for example DNS query logs or encryption at rest). **The CIS Controls are used here as a map, to guide Looking Glass's security and make the auditor's work easier. They are voluntary best practice, not a law or a requirement, and CIS issues no certificate for meeting them: organisations measure themselves with CIS's free Self Assessment Tool (CSAT) or with an auditor, and those that need a formal certificate usually go for ISO 27001 or SOC 2, with the CIS Controls as a guide.** The CIS Controls apply to your whole environment, not to one
  application. (The CIS Benchmarks, hardening guides for Ubuntu, MongoDB and so on, are a different thing; Looking
  Glass's servers have not been scored against one.)
- **Report intake checked:** report e-mails are checked for Shadowserver's DKIM signature (record, or hold back what
  does not pass), or reports come straight from Shadowserver's report API; zip bombs are refused.
- **The web app cannot weaken the pipeline:** a Workers change that would make it less strict also needs someone to
  confirm it on the server (`./confirm_request.sh`).
- **Findings are channels:** only the people a finding passed through (and administrators) can see it.
- **Peace of mind** for administrators: Admin, Audit, Settings and the Overview only, no findings notifications.
- **Safe exports:** no CSV cell can run as a spreadsheet formula.
- **Hardened web layer:** HTTPS for remote access, a strict content security policy (per-request nonce, no eval),
  CSRF tokens and same-origin checks, HttpOnly / SameSite=Strict / Secure cookies, frames refused, network allow lists.
- **Nothing to recognise from the outside:** signed out, the pages name no product, framework or library version; the
  sign-in pages carry your organisation's name and logo.
- **Installation check:** [`security_retest.py`](platform/security_testing/security_retest.py)
  checks each protection on your own installation: it creates and removes its own self-test accounts, signs in and
  out, and writes audit entries; it changes none of your data. Run it as `LG_LIVE_RETEST=1 .venv/bin/python
  security_testing/security_retest.py`: it refuses without that switch, so no stray run or other tool can start it by
  accident. See [SECURITY.md](docs/SECURITY.md).
- **No secrets in the code:** credentials live only in `.env` files, which `.gitignore` keeps out of the repository.

Please report security problems **privately** through the repository's Security tab
([Report a vulnerability](https://github.com/anonghosty/looking-glass/security/advisories/new)), not in a public issue.
Without a GitHub account, e-mail the security contact, **security@p-l-g.org**. See the [security policy](.github/SECURITY.md).

## Looking Glass, IntelMQ and Elastic

| | IntelMQ | Elastic Stack | **Looking Glass** |
|---|:---:|:---:|:---:|
| Free to use | ✅ | ✅ Basic tier | ✅ |
| Ready-made views of Shadowserver data | no | ◐ build them | ✅ |
| Everything installed in one go, ready for production | ◐ the core, then the Manager, API, Redis and add-ons, each on its own | ◐ Elasticsearch, Kibana, then Logstash or Agent, each on its own (start-local is for testing) | ✅ one guided installer |
| Useful straight after installing | ◐ configure bots | ◐ build dashboards | ✅ |
| Executive reports and dashboard | no | ◐ build them | ✅ |
| Unusual activity against each network's own normal | no | ◐ machine learning, paid tiers | ✅ |
| Follow-up: findings, cases, advisories | ◐ separate add-ons (Mailgen, certbund-contact, Fody), each with its own install and database | ◐ case management | ✅ |
| Into MISP or OpenCTI | ✅ MISP | ◐ build it | ✅ both, its own analysis |
| Automatic notification of constituents | ✅ | no | no |
| Many feeds besides Shadowserver | ✅ | ✅ | no |
| Search across any data, at scale | no | ✅ | no |

✅ built in · ◐ partly, or with work · no: not its job.
**Use them together:** Looking Glass complements IntelMQ and Elastic, it does not compete with them: IntelMQ
notifies, Elastic searches, Looking Glass shows, and its connectors add its analysis to your OpenCTI or MISP. Full comparison with sources:
[docs/COMPARISON.md](docs/COMPARISON.md).

## Requirements

| | |
|---|---|
| Countries | **every country and territory** (ISO 3166-1), chosen by continent; regions maps for about 200 of them, the rest drawn as one area |
| Operating system | **Ubuntu 24.04 or later, Desktop or Server**, only: on the computer itself, in a virtual machine, or Ubuntu on WSL 2 on Windows 10/11. On Ubuntu Server, create the first administrator through an SSH tunnel (`ssh -L <your port>:127.0.0.1:<your port> user@server`, then open `http://localhost:<your port>`, with the port you selected in the installer) |
| Python and processor | **Python 3.12, 3.13 or 3.14** (the one Ubuntu brings), on an **x86_64** (Intel, AMD) or **aarch64** (64-bit ARM) processor. The installer checks the system, Python and processor first and refuses anything else before it installs anything |
| Libraries | installed only from the lock files, each file checked against its sha256 value; a file that does not match is refused and reported ([When a library file does not match](docs/INSTALLATION.md#when-a-library-file-does-not-match)) |
| Memory and disk | **6 GB RAM minimum** for the whole server, enough for about 50,000 records a day; more records a day need more, see [How much memory](docs/INSTALLATION.md#how-much-memory). Disk: about 70 MB to download (about 45 MB with `--depth 1`); the files take about 70 MB, of which the code is about 6 MB and the rest screenshots, film posters and the world maps; the two Python environments add about 115 MB; MongoDB needs space for your reports |
| Network | the mailbox (IMAP, Gmail API or Microsoft Graph) or Shadowserver's report API, Mapbox for the map tiles; optional Malpedia, RIPEstat, PeeringDB, NVD, CISA KEV and EPSS look-ups |
| Browsers | current Chrome, Edge, Firefox or Safari; TVs and phones supported |

## Documentation

**Read it online: [docs.p-l-g.org](https://docs.p-l-g.org/)**, every guide below in one
searchable site, with the films. The same guides are in the [`docs/`](docs) folder:

| Topic | Document |
|---|---|
| **Use case scenarios: a needle through the haystack** | [docs/USE_CASES.md](docs/USE_CASES.md) |
| Every feature, explained | [docs/FEATURES.md](docs/FEATURES.md) |
| Screenshots | [docs/media](docs/media) |
| Every term, in plain language | [docs/GLOSSARY.md](docs/GLOSSARY.md) |
| Comparison with IntelMQ and Elastic | [docs/COMPARISON.md](docs/COMPARISON.md) |
| Installing (Windows/WSL and Linux, HTTPS, firewall) | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| Connecting the mailbox (Gmail, Google Workspace, Microsoft 365, IMAP) | [docs/MAIL_SETUP.md](docs/MAIL_SETUP.md) |
| Using the platforms, step by step | [docs/USER_GUIDE.md](docs/USER_GUIDE.md) |
| Every setting | [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| Day-to-day running, backups, checks | [docs/OPERATIONS.md](docs/OPERATIONS.md) |
| Every known problem and its fix | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| How it works inside | [docs/TECHNICAL_REFERENCE.md](docs/TECHNICAL_REFERENCE.md) |
| Security | [docs/SECURITY.md](docs/SECURITY.md) |
| What changed in each release | [CHANGELOG.md](CHANGELOG.md) |
| Contributing (how changes are reviewed) | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Code of conduct | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) |
| Accessibility statement | [ACCESSIBILITY.md](ACCESSIBILITY.md) |
| The database pipeline | [database/README.md](database/README.md) |

## Contributing and reporting problems

- **Something not working?** Look in [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) first.
- **Questions and bugs:** open an issue with what you did, what you expected and what happened (never paste
  addresses from your reports, tokens or passwords).
- **Improvements:** fork, branch, and open a pull request; run the checks first on a test system with made-up data,
  never on a live server (`platform/tests/run_all_checks.sh` and `platform/security_testing/security_retest.py`).
- **Security problems:** report privately to the maintainers.

## Licence and credits

Copyright © 2026 Ike Owuraku Amponsah. Looking Glass is free and open source software under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0).

- **You may** use it for any purpose, study it, modify it and share it, changed or not.
- **If you share it, or a modified version**, you must share the complete source code under the same AGPL-3.0 licence,
  keep the copyright and licence notices, and state what you changed.
- **If you run a modified version as a service** (users reach it over a network), you must offer those users its
  complete source code under AGPL-3.0, too. Nobody can turn Looking Glass into a closed product or a closed hosted
  service.
- It comes with **no warranty** (sections 15–16 of the licence).

The browser libraries keep their own licences: deck.gl (MIT) and Mapbox GL JS (Mapbox terms of service), loaded from
their own sites after sign-in, and qrcode-generator 1.4.4 (MIT), shipped in the platform (`static/js/vendor/`, its
licence file beside it). The sign-in page's globe uses the land map of
[world-atlas](https://github.com/topojson/world-atlas) 2.0.2 (ISC), made from Natural Earth (public domain), served by
Looking Glass itself (`platform/static/data/land-110m.json`).

Data and services keep their own terms: region boundaries from [geoBoundaries](https://www.geoboundaries.org/)
(Runfola et al., 2020), each country under the open licence its source gives (CC BY, CC BY-SA, ODbL, public domain
and national open licences; every map file in `platform/static/data/adm1/` names its source and licence, and
`index.json` lists them all); maps that are CC BY-SA or ODbL stay under those terms, also in their simplified form.
A few small territories come from [Natural Earth](https://www.naturalearthdata.com/) (public domain). Credit
geoBoundaries when you show the maps. Shadowserver reports, Mapbox, RIPEstat, PeeringDB, Malpedia,
NVD, CISA KEV and FIRST EPSS under their providers' terms.

The Audit portal and its report cite **CIS Critical Security Controls® v8.1** safeguard numbers and titles, unchanged,
as given by CIS's official mapping to NIST SP 800-53 Rev. 5 (`platform/control_map.py`). That content is © Center for
Internet Security, Inc., under [CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/), **not** under
AGPL-3.0: keep the notice, do not alter it, and ask CIS before any commercial use of the CIS Controls.

**NIST SP 800-53 Rev. 5** is a publication of the U.S. National Institute of Standards and Technology. As a work of the
U.S. Government it is not subject to copyright in the United States, and anyone may adopt it, for any purpose and
without permission. The control identifiers and titles the Audit portal shows are quoted from NIST's official catalogue
(Release 5.2.0); please credit NIST as the source.

**Credits:** data: the Shadowserver Foundation (mappings, report definitions) · region boundaries: geoBoundaries, Natural Earth ·
maps: Mapbox · 3D arcs: deck.gl · network names: RIPEstat and PeeringDB · malware look-ups: Malpedia (Fraunhofer FKIE).

**Global context (third-party): ICHI.** To see how things look globally, the
[Internet Cyber Health Index (ICHI)](https://ichi.global), maintained by Joe Bernik, publishes a free composite score of
global cyber-risk conditions, updated through the day, with its sources and methodology. It is global and outside-in:
it says nothing about your own constituency, which is what Looking Glass shows. Looking Glass does not call ICHI, use its
score or show its data; this is a pointer for readers who want the wider picture. Credit: ICHI, the Internet Cyber Health
Index (https://ichi.global).

## Author

Looking Glass was built by **Ike Owuraku Amponsah**, Cybersecurity Threat Intelligence Analyst.

[LinkedIn: linkedin.com/in/iowuraku](https://www.linkedin.com/in/iowuraku)

## Acknowledgements

My sincere gratitude to my mentor, **Kwadwo Osafo-Maafo**, who mentored me over a period of years. He helped me build
my critical thinking skills and the habit of deliberating carefully on ideas and systems. He helped me build on my skills,
pointed out what I should learn, and showed me which aspects of cyber threat intelligence to take seriously.

<sub>All screenshots use **dummy data**: documentation IP ranges (RFC 5737 / RFC 2544 / RFC 3849),
private AS numbers and fictional network names.</sub>
