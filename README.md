<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="platform/static/img/logo-mark.svg">
    <img src="platform/static/img/logo-mark-light.svg" alt="Looking Glass" width="160">
  </picture>
</p>

<h1 align="center">Looking Glass</h1>

<p align="center"><b>Your Shadowserver reports, replayed as a living picture of your country or constituency.</b><br>
Free and open source (AGPL-3.0) · built in Africa, for CSIRTs in every country<br>
<sub>Built by <a href="https://www.linkedin.com/in/iowuraku">Ike Owuraku Amponsah</a>, Cybersecurity Threat Intelligence Analyst</sub></p>

<p align="center">
  <a href="https://www.bestpractices.dev/projects/16699">
    <img src="https://www.bestpractices.dev/projects/16699/badge"
         alt="OpenSSF Best Practices">
  </a>
  <a href="https://www.bestpractices.dev/projects/16699">
    <img src="https://www.bestpractices.dev/projects/16699/baseline"
         alt="OpenSSF Baseline">
  </a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/anonghosty/looking-glass">
    <img src="https://api.scorecard.dev/projects/github.com/anonghosty/looking-glass/badge"
         alt="OpenSSF Scorecard">
  </a>
  <a href="https://sonarcloud.io/summary/overall?id=anonghosty_looking-glass">
    <img src="https://sonarcloud.io/api/project_badges/measure?project=anonghosty_looking-glass&amp;metric=alert_status"
         alt="SonarCloud quality gate">
  </a>
  <a href="https://insights.linuxfoundation.org/project/anonghosty-looking-glass">
    <img src="https://insights.linuxfoundation.org/api/badge/health-score?project=anonghosty-looking-glass"
         alt="LFX Insights health score">
  </a>
</p>

<p align="center"><a href="https://phosvista.org"><img src="docs/assets/phosvista-community-badge.svg" alt="PhosVista Community: an enlightened perspective on cyber threats" height="64"></a></p>

> [!NOTE]
> **prod stable is the release to install.** Get it with `git clone` ([Installing](docs/INSTALLATION.md)):
> [Updating](docs/INSTALLATION.md#updating) then brings every fix, new feature and the matching libraries bundle.
> **prod experimental** releases carry features still being tried out.

> [!IMPORTANT]
> **For reviewers, in one minute.** Looking Glass turns a national CSIRT's free daily
> [Shadowserver](https://www.shadowserver.org/) reports into a replayed map of the country, analysis, findings handed
> between named people, and advisories to the affected organisations.
> - **It is not** a scanner (it never touches a device), a SIEM (it reads only Shadowserver's reports) or a mailer
>   (people send the advisories).
> - **Two programs, one database:** a pipeline that fetches and checks the reports, and a web platform that reads them
>   through a read-only account. Each role sees only its part; masking is done on the server.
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

> **A page or the service does not work as before after an update?** See
> [Troubleshooting, Install and update](docs/TROUBLESHOOTING.md#install-and-update).

## Why Looking Glass

The [Shadowserver Foundation](https://www.shadowserver.org/what-we-do/network-reporting/) sends free daily reports to over
**201 national CSIRTs in 176 countries**, in **more than 80 report types**: for one CSIRT, **well over a hundred report
e-mails and tens of thousands of rows a day**. A folder of zipped CSV files is not a picture.

[IntelMQ](https://docs.intelmq.org/) routes and notifies and the [Elastic Stack](https://www.elastic.co/) searches
everything, but many teams, especially across Africa, lack the resources to run them. Looking Glass needs **one modest
server and a guided installer**, and **complements** them ([honest comparison](docs/COMPARISON.md), with sources).

**The story behind it.** Botnets get taken down; the infected devices keep calling, now to a sinkhole, and Shadowserver
reports those calls every day. Looking Glass began with a question CSIRT teams across Africa kept asking its creator: how
do we process the Shadowserver data? (4:54, narrated, with captions; animation with made-up data)

[![Watch The devices that kept calling: the story of Looking Glass (4:54) on YouTube](docs/media/films/origin-story.jpg)](https://www.youtube.com/watch?v=PndLu4TlK3A)

## Features

- **Reported network communications.** Infected and attacking hosts in your country and what caught them (sinkholes and
  honeypots), replayed on a 3D map one day later, with filters, live charts and an event stream
  ([the map](docs/USER_GUIDE.md#3-reported-network-communications-the-map)).
- **Publicly accessible / vulnerable services** in your constituency, by service, region, network and issue
  ([services](docs/USER_GUIDE.md#4-publicly-accessible--vulnerable-services)).
- **One click to analyse.** Every figure, region and row opens key findings, breakdowns and the hosts to follow up
  first, with CSV and PDF reports ([analysis](docs/USER_GUIDE.md#5-analysis-and-follow-up)).
- **Executive portal and 7-day baseline.** Aggregates only, never an address, each graded against its own 7-day
  average, with a one-click executive report ([Management portal](docs/USER_GUIDE.md#management-portal-executive)).
- **Intel for researchers.** The Definitions page shows what the reports carry for every infection and issue;
  researchers share dated, signed notes, and *Looking Glass asks* raises matches worth a look.
- **Combination codes.** Each exact set of indicators gets a code (`LG-C-…` for one report, `LG-X-…` across reports)
  that carries no address. An analyst searches it and gets those devices, then **one report per network provider**
  (PDF + CSV) ([codes and findings](docs/USER_GUIDE.md#combination-codes-the-combination-search-and-findings),
  [Use cases](docs/USE_CASES.md)).
- **Findings, with a name on every hand-over.** One sub-finding per organisation, each naming who holds it; only the
  people it passed through see it. **Make analyst code** turns a selection into an `LG-A-…` code
  ([findings](docs/USER_GUIDE.md#findings-cases-and-who-holds-them)).
- **Advisories that carry the analysis.** One per organisation, signed by your CSIRT, at the TLP the advisor chooses,
  with no internal codes or notes ([advisories](docs/USER_GUIDE.md#advisories-the-advisor)).
- **Demo mode and masked views,** concealed on the server ([Demo mode](docs/USER_GUIDE.md#6-demo-mode-and-public-screens)).
- **An Overview for every role,** with a bell that says what changed; administrators can tick **Peace of mind** to
  step out of the operations.
- **Also:** every country and territory, chosen by continent (regions maps for about 200) · one counting rule on every
  page, PDF and CSV · TVs, tablets and phones · a tamper-evident audit log with control checks mapped to NIST SP 800-53
  and CIS Controls.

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

1. **Collect.** The pipeline fetches your reports with your Shadowserver API key, or reads the mailbox (Gmail / Google
   Workspace, Microsoft 365 or IMAP), falling back from one to the other and skipping what it has.
2. **Load** into MongoDB, one collection per report type, without duplicates.
3. **Replay.** A day's reports arrive during the next day; Looking Glass replays that day **in full, at the same time of
   day**.
4. **Analyse and share.** Analysts drill down and export; management gets aggregates; external viewers see three
   masked pages.

| Folder | What it is | Start here |
|---|---|---|
| [`database/`](database) | the Shadowserver pipeline: installs MongoDB, fetches the reports, loads them | [database/README.md](database/README.md) |
| [`platform/`](platform) | the Looking Glass web platform | [platform/README.md](platform/README.md) |
| [`docs/`](docs) | glossary, comparison and screenshots | [docs/GLOSSARY.md](docs/GLOSSARY.md) |

## Quick start

**You need:** Ubuntu 24.04 LTS or 26.04 LTS, [never an interim release](docs/INSTALLATION.md#what-you-need), Desktop or Server (also in a virtual machine or WSL 2 on Windows
10/11) · your Shadowserver API key, or the mailbox that receives the reports · at least 6 GB RAM · about 250 MB of disk
plus room for your reports · a free [Mapbox](https://account.mapbox.com/) token · optionally a
[Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) token. No reports yet?
[Sign up your CSIRT](https://www.shadowserver.org/what-we-do/network-reporting/get-reports/): it is free.

**See it first:** a demonstration with made-up data runs at [vista.p-l-g.org](https://vista.p-l-g.org). Ask for an account
at security@p-l-g.org.

1. **Get the code and run the guided installer**
   ```bash
   git clone https://github.com/anonghosty/looking-glass.git
   cd looking-glass
   ./install.sh
   ```
2. **Answer its questions** (each checked on the spot): what to install, where MongoDB runs, the mailbox (with help for
   Google, Microsoft or IMAP credentials), how often to fetch and how many days to look back, your country, tokens, who
   may open the platform, and the port. **Give the mailbox a folder (or Gmail label) only for Shadowserver's reports**,
   filled by a mail rule: every message in it is read, and nothing else.
3. **Let it install** packages, MongoDB, Python environments, services and the scheduled fetch, then check the result.
4. **Open the address it shows** and choose **Let's get started** to create the first administrator with an
   authenticator app, using the setup code from `cat platform/data/setup_code`. On **Ubuntu Server**, use an SSH tunnel:
   `ssh -L <your port>:127.0.0.1:<your port> user@server`, then open `http://localhost:<your port>`.
5. **Before you hand it to anyone** (the installer already sets up the hardened service and the separate database
   accounts):
   - [ ] Approve each new account in **Admin → Users** with the right role, and no more.
   - [ ] Once genuine Shadowserver mail passes the sender check, set `MAIL_AUTH=enforce`, or use Shadowserver's API.
   - [ ] Restrict your Mapbox token to your host names.
   - [ ] Choose who may open it (`ACCESS_MODE`), switch on HTTPS, and open the firewall for those only (on WSL, also
         the Windows firewall).
   - [ ] Give the server a fixed address or name. The self-signed certificate names the addresses it was made for:
         after a change, make it again and trust it on each screen (the bell warns administrators).
         ```bash
         cd platform && deploy/make_tls_cert.sh <the name or address people use>
         ```
   - [ ] Check it: `LG_LIVE_RETEST=1 .venv/bin/python security_testing/security_retest.py` in the platform folder.
   - [ ] Take a backup (`platform/manage/backup.sh`) and keep a copy off the server.

   The whole list: [SECURITY.md → Operator checklist](docs/SECURITY.md#3-operator-checklist). To harden SSH on the
   server itself, see the separate [SSH hardening guide](https://github.com/anonghosty/ssh-hardening-guide).

`./install.sh --text` asks as plain prompts; `./install.sh --answers FILE` installs unattended
([`install.answers.example`](install.answers.example)). Manual installation: [docs/INSTALLATION.md](docs/INSTALLATION.md).
**Uninstalling:** `./uninstall.sh` removes the services, the schedule and the `shadowserver` command and keeps your data;
`--remove-database`, `--remove-mongodb`, `--remove-files` or `--all` remove more after a typed confirmation, and
`--dry-run` shows what would happen ([Details](docs/INSTALLATION.md#uninstalling)).

## Using it, step by step

1. **Sign in** with your password and authenticator code; new accounts wait for an administrator's approval.
2. **Read your Overview:** yesterday at a glance and *Your pages* for your role; the **Glossary** (the book in every header) explains every term.
3. **Explore the map** and the services platform; open any event or host for its details, with Malpedia enrichment.
4. **Researchers define what the reports name**; an analyst looks up a code (`LG-C-…`) to get exactly those devices.
5. **Hand it on as a finding:** analyst → management (approve to an advisor, or reject) → one advisory per organisation.
6. **Let the auditor check** the Audit portal: the tamper-evident log, the sessions and control checks LG-01 to LG-15.

The complete guide: [docs/USER_GUIDE.md](docs/USER_GUIDE.md).

## Roles

| Role | Sees | Can |
|---|---|---|
| **External** | three pages only: network communications, publicly accessible / vulnerable services and Abused or Compromised, always masked | view only |
| **Analyst** | everything, unmasked | analyse, export CSV and PDF, Malpedia, Demo mode |
| **Researcher/TI** (researcher or threat intelligence analyst) | only the Definitions page (no addresses) | define malware names and issues with references, study the intel gathered, share notes, correct network names |
| **Management** | the Executive portal (aggregates, never addresses) and the findings it decides | filter, explain, download executive reports; approve findings to a named advisor or reject them |
| **Advisor** | the Advisory portal and the findings sent to them | write and send one advisory per organisation, signed by the CSIRT |
| **Auditor** | only the Audit portal and LG Activity (never the platforms or the data of the reports). LG Activity shows this role visitors' addresses, whoever they belong to, and does not say whether one is a constituent's | read the audit log, control checks, access review and integrity; export evidence. Changes nothing |
| **Admin** | everything | also Settings, accounts, roles, the Audit portal and every portal; Peace of mind to step out of the operations |

Every role has an Overview; all but external accounts and the auditor have the Findings they take part in. The
auditor's permission is fixed. Administrators can build custom roles ([User guide → Roles](docs/USER_GUIDE.md#roles)).

## Security

<img src="docs/media/screens/53-admin-roles.png" alt="Roles and permissions" width="100%">

- **Two-factor sign-in for everyone** (authenticator app), strong passwords, lock-out, recovery codes, optional password
  expiry (off by default, as NIST SP 800-63B advises). Sessions are bound to the browser and end after inactivity.
- **Roles, permissions and masking enforced on the server**, so hidden values never reach the browser. The Executive
  portal cannot return an address. **Findings are channels:** only the people a finding passed through (and
  administrators) see it.
- **A tamper-evident audit log** in an Audit portal of its own: every entry is chained to the one before. Auditors take
  away a **proof package** (the log's files, a CSV and a short Python verifier) and check it without trusting Looking
  Glass.
- **Control checks LG-01 to LG-15**, each mapped to **NIST SP 800-53 Rev. 5** and, through CIS's official mapping, to
  **CIS Controls v8.1** safeguards, with evidence and no verdict. **The CIS Controls are used here as a map: voluntary best
  practice, not a law or a requirement, and CIS issues no certificate for meeting them.** They apply to your whole
  environment: score your own servers against the CIS Benchmarks if you need that.
- **Report intake checked:** Shadowserver's DKIM signature, or the report API; zip bombs refused. Making the pipeline
  less strict from the web app needs confirming on the server (`./confirm_request.sh`).
- **Hardened web layer:** HTTPS, a strict content security policy, CSRF tokens, HttpOnly / SameSite=Strict / Secure
  cookies, frames refused, network allow lists. **Safe exports:** no CSV cell runs as a formula.
- **Installation check:** [`security_retest.py`](platform/security_testing/security_retest.py) checks each protection
  with its own self-test accounts, changing none of your data ([SECURITY.md](docs/SECURITY.md)).
- **No secrets in the code:** credentials live only in `.env` files.

Please report security problems **privately** through the repository's Security tab
([Report a vulnerability](https://github.com/anonghosty/looking-glass/security/advisories/new)), not in a public issue.
Without a GitHub account, e-mail the security contact, **security@p-l-g.org**. See the [security policy](.github/SECURITY.md).

## Looking Glass, IntelMQ and Elastic

**IntelMQ notifies, Elastic searches, Looking Glass shows**, and its connectors add its analysis to your OpenCTI or
MISP. Looking Glass adds ready-made views of Shadowserver data, executive reports, unusual-activity detection and
follow-up, in one guided installer; it does not notify constituents automatically, read other feeds or search data at
scale ([docs/COMPARISON.md](docs/COMPARISON.md)).

## Requirements

| | |
|---|---|
| Countries | **every country and territory** (ISO 3166-1), chosen by continent; regions maps for about 200 of them |
| Operating system | **Ubuntu 24.04 LTS or 26.04 LTS** only, [never an interim release](docs/INSTALLATION.md#what-you-need), Desktop or Server; also in a virtual machine or WSL 2 on Windows 10/11 |
| Python and processor | **Python 3.12 or 3.14** (Ubuntu's own), on **x86_64** or **aarch64**; the installer checks first |
| Libraries | only from the lock files, each checked against its sha256 value ([When a library file does not match](docs/INSTALLATION.md#when-a-library-file-does-not-match)) |
| Memory and disk | **6 GB RAM minimum**, enough for about 50,000 records a day ([How much memory](docs/INSTALLATION.md#how-much-memory)). Disk: about 70 MB to download, 70 MB of files, 115 MB of Python environments, plus your reports |
| Network | the mailbox (IMAP, Gmail API or Microsoft Graph) or Shadowserver's report API, Mapbox; optional Malpedia, RIPEstat, PeeringDB, NVD, CISA KEV and EPSS |
| Browsers | current Chrome, Edge, Firefox or Safari; TVs and phones supported |

## Documentation

**Read it online: [docs.p-l-g.org](https://docs.p-l-g.org/)**, one searchable site with the films; the same guides are
in [`docs/`](docs):

| Topic | Document |
|---|---|
| **Use case scenarios: a needle through the haystack** | [docs/USE_CASES.md](docs/USE_CASES.md) |
| Every feature, explained | [docs/FEATURES.md](docs/FEATURES.md) |
| Screenshots | [docs/media](docs/media) |
| Every term, in plain language | [docs/GLOSSARY.md](docs/GLOSSARY.md) |
| Comparison with IntelMQ and Elastic | [docs/COMPARISON.md](docs/COMPARISON.md) |
| Installing (Windows/WSL and Linux, HTTPS, firewall) | [docs/INSTALLATION.md](docs/INSTALLATION.md) |
| Connecting the mailbox | [docs/MAIL_SETUP.md](docs/MAIL_SETUP.md) |
| Using the platforms | [docs/USER_GUIDE.md](docs/USER_GUIDE.md) |
| Every setting | [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| Running, backups, checks | [docs/OPERATIONS.md](docs/OPERATIONS.md) |
| Every known problem and its fix | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |
| How it works inside | [docs/TECHNICAL_REFERENCE.md](docs/TECHNICAL_REFERENCE.md) |
| Security | [docs/SECURITY.md](docs/SECURITY.md) |
| What changed in each release | [CHANGELOG.md](CHANGELOG.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Code of conduct | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) |
| Accessibility statement | [ACCESSIBILITY.md](ACCESSIBILITY.md) |
| The database pipeline | [database/README.md](database/README.md) |

## Contributing and reporting problems

- **Something not working?** Look in [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) first.
- **Questions and bugs:** open an issue with what you did, expected and saw (never addresses from your reports, tokens
  or passwords).
- **Improvements:** fork, branch and open a pull request; run the checks on a test system with made-up data, never on a
  live server (`platform/tests/run_all_checks.sh`, `platform/security_testing/security_retest.py`).

## Licence and credits

Copyright © 2026 Ike Owuraku Amponsah. Looking Glass is free and open source software under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0): use, study, modify and share it; if you share it, or run a
modified version as a network service, offer its complete source under AGPL-3.0 with the notices kept and your changes
stated. It comes with **no warranty** (sections 15 and 16).

Libraries keep their licences: deck.gl (MIT) and Mapbox GL JS (Mapbox terms), loaded after sign-in;
qrcode-generator 1.4.4 (MIT) in `static/js/vendor/`; [world-atlas](https://github.com/topojson/world-atlas) 2.0.2
(ISC, from Natural Earth) for the sign-in globe (`platform/static/data/land-110m.json`).

Region boundaries come from [geoBoundaries](https://www.geoboundaries.org/) (Runfola et al., 2020), each under its
source's open licence (named in each file of `platform/static/data/adm1/`, listed in `index.json`); CC BY-SA and ODbL
maps keep those terms when simplified. Used here with region names corrected: Argentina's (three) and
Brazil's (two), [CC BY 2.5](https://creativecommons.org/licenses/by/2.5/), after Wikimedia's maps of their provinces and states; South
Africa's (one), [CC BY 3.0 IGO](https://creativecommons.org/licenses/by/3.0/igo/), after OCHA and its Municipal Demarcation Board; Latvia's
(two) and Myanmar's (one), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); Guyana's, Somalia's and Nicaragua's (one each), Oman and Yemen with one region more, [ODbL 1.0](https://opendatacommons.org/licenses/odbl/1-0/); Turkmenistan's, China's and Bangladesh's (one each), public domain. A few small territories come from [Natural Earth](https://www.naturalearthdata.com/).
Credit geoBoundaries when you show the maps. Estimated regions and towns, when switched on:
[IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0). With your own MaxMind account: this product includes GeoLite Data
created by MaxMind, available from https://www.maxmind.com. Shadowserver reports and the look-up services are under their providers'
terms.

The Audit portal and its report cite **CIS Critical Security Controls® v8.1** safeguard numbers and titles, unchanged,
from CIS's official mapping to NIST SP 800-53 Rev. 5 (`platform/control_map.py`). That content is © Center for Internet
Security, Inc., under [CC BY-NC-ND 4.0](https://creativecommons.org/licenses/by-nc-nd/4.0/), **not** AGPL-3.0: keep the
notice, do not alter it, and ask CIS before any commercial use of the CIS Controls.

**NIST SP 800-53 Rev. 5**, a U.S. Government work, is not subject to copyright in the United States; the control
identifiers and titles are quoted from NIST's official catalogue (Release 5.2.0). Please credit NIST as the source.

**Credits:** data: the Shadowserver Foundation · region boundaries: geoBoundaries, Natural Earth · maps: Mapbox · 3D
arcs: deck.gl · network names: RIPEstat and PeeringDB · malware look-ups: Malpedia (Fraunhofer FKIE).

**Global context (third-party): ICHI.** The [Internet Cyber Health Index (ICHI)](https://ichi.global), maintained by Joe
Bernik, publishes a free global cyber-risk score with its sources and methodology: a pointer for the wider picture.
Looking Glass does not use its score or data.

## Author

Looking Glass was built by **Ike Owuraku Amponsah**, Cybersecurity Threat Intelligence Analyst.

[LinkedIn: linkedin.com/in/iowuraku](https://www.linkedin.com/in/iowuraku)

## Acknowledgements

My sincere gratitude to my mentor, **Kwadwo Osafo-Maafo**, who mentored me over a period of years. He helped me build
my critical thinking skills and the habit of deliberating carefully on ideas and systems, pointed out what I should
learn, and showed me which aspects of cyber threat intelligence to take seriously.

<sub>The screenshots of Looking Glass show **made-up data**: documentation and test IP ranges (RFC 5737, RFC 2544, RFC
3849), shared address space (RFC 6598), documentation and private AS numbers and fictional network names.</sub>
