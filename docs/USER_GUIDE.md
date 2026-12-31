# Using Looking Glass

Looking Glass replays your country's Shadowserver reports from the previous day, at the same time of day, as two
live platforms:

- **Reported network communications** (the map): infected devices calling botnet sinkholes and attackers caught by
  honeypots, drawn as arcs on a 3D map.
- **Publicly accessible / vulnerable services**: hosts in your country with exposed or vulnerable services.

It is built for national and sector CSIRTs. The screenshots show **made-up data**. New terms are in the
[glossary](GLOSSARY.md).

## Contents

- [Common tasks, step by step](#common-tasks-step-by-step)
- [1. Signing in](#1-signing-in) · [With the keyboard only](#with-the-keyboard-only) · [Roles](#roles)
- [2. The intro page](#2-the-intro-page)
- [3. Reported network communications (the map)](#3-reported-network-communications-the-map)
- [4. Publicly accessible / vulnerable services](#4-publicly-accessible--vulnerable-services)
- [5. Analysis and follow-up](#5-analysis-and-follow-up) · [How lists, shares and counts read](#how-lists-shares-and-counts-read) · [Findings and cases](#findings-cases-and-who-holds-them)
- [Abused or Compromised (analysts)](#abused-or-compromised-analysts)
- [Management portal (Executive)](#management-portal-executive)
- [Advisories (the advisor)](#advisories-the-advisor) · [TLP](#tlp-how-far-an-advisory-may-travel)
- [Notifications (the bell)](#notifications-the-bell)
- [6. Demo mode and public screens](#6-demo-mode-and-public-screens)
- [7. Settings (administrators)](#7-settings-administrators)
- [8. Administration](#8-administration)
- [9. Good practice](#9-good-practice)

## Common tasks, step by step

**See what happened yesterday:** sign in (the intro page shows yesterday; the **Glossary** tab explains any term),
then open either platform's card under Your pages.

**Look into one host:** click its row in the stream, or its address in any list; **Explain the names** or **Explain issues** explain what you see.

**Find the hosts to follow up first:** click a figure in the top bar (for example **Critical**). The analysis lists
**the hosts to follow up first**; **Details ›** on a tile gives the full list, with **Download CSV** or **Download
report (PDF + CSV)**.

**Give management a report:** a **management** account opens into **Executive**; choose the day and any filter, then
**Executive report** (a PDF plus CSV files).

**Send a finding on several networks to management (analyst):** on **Combinations**, search the code, tick the
across-report patterns, pick the networks and **Send to management**. One network opens a finding, several open a
**case** with one sub-finding each.

**Decide a finding (management):** open the review from **Findings** (the bell shows it). **Approve** and name the
advisor, or **Reject** with the reason (it closes). Where the analyst drilled down, choose the researcher's or the
analyst's view: either way the report covers exactly the devices drilled down to.

**Follow what is abused or compromised (analyst):** open **Abused or Compromised**, compare today with the usual on the
group tiles, then **Open the records**, **Export CSV**, or make an analyst code from the view.

**Send an advisory to an organisation (advisor):** open the finding from the **Advisory portal**, write it, choose the
**TLP**, **Generate the report** and **Mark as drafted**; mail the PDF and the devices CSV; then **Mark as sent** on
**Findings** ([Advisories](#advisories-the-advisor)).

**Add a colleague:** they use **Create an account** (where sign-up is open) and an administrator approves them in
**Admin → Users** with a role (until then, signing in answers as for a wrong password); or **Admin → Users → Add a
person** makes a one-time sign-up link ([Administration](#8-administration)).

---

## 1. Signing in

![The sign-in page](media/screens/00-login.png)

The card turns over between **Sign in** and **Create an account**. After sign-in the view dives into the globe and
your Overview (or the linked page) opens; reduced motion skips this. The sign-in pages show no logo, picture or tab
icon, and no name unless an administrator set one ([Sign-in page name](#sign-in-page-name)).

### First time on a new installation
The first visit shows only **Let's get started**: give the one-time setup code from the server (`cat
data/setup_code` in the platform folder), create the first administrator and link an authenticator app. Keep the
recovery codes safe and offline. This works whether sign-up is open or closed (`REGISTRATION`).

### Getting an account
**Create an account**: full name, organisation, email, country, a user name (2-40 letters, digits, dot, dash or
underscore, not starting with a dash) and a password; scan the QR code with an authenticator app. The account waits
until an administrator approves it with a role. With a **sign-up link** the account works at once, with the chosen
role; a link works once, for 72 hours (a used, revoked or expired one says so).

Passwords need at least 12 characters with upper and lower case letters, a digit and a symbol, and must not contain
your name or common words.

### On a phone, tablet or TV

The sign-in globe turns with a finger (pinch to zoom, tap to launch an attack) or a TV remote: the first arrow press
goes to **Sign in**, Up / Down move through the form, Up from the first item reaches the globe.

### With the keyboard only

Every page works without a mouse; a blue ring shows where you are. Chart legends are buttons (Enter analyses one). On
an hourly or 15-minute chart, pick a time with **Left** / **Right** (**Home** / **End**) and press **Enter**. A folded
section opens with Enter on its heading.

| Where | Keys | What they do |
|---|---|---|
| Any page | **Tab** / **Shift+Tab** | Next or previous control |
| | **Enter**, **Space** | Act on the control |
| | **Escape** | Close a dialog, a menu or a drop-down |
| The map | **L** | Show or hide the event list |
| | **Arrow keys**, **+** / **-** | Move and zoom the map |
| The event and record lists | **Up** / **Down** | Move between rows |
| | **Enter** or **Space** | Open the row's details |
| Drop-down lists | **Up** / **Down**, **Home** / **End** | Move through the choices |
| | Typing | Search a long list |
| | **Enter** / **Escape** | Choose, or close without changing |
| Intel gathered | **/** | Go to the search box |
| | **]** or **Right** / **Down**, **[** or **Left** / **Up** | Next or previous report |
| The guided tour | **Right** / **Left** | Next or previous step |
| The sign-in globe | **Arrow keys**, **+** / **-** | Turn and zoom the globe |

**Confirming it's you** opens with the focus in the code box (or on **Use your passkey**): type the code, press
**Enter**; **Escape** or **Cancel** stops the action.

### Signing in
**Sign in** asks for your user name and password, then the 6-digit authenticator code, or your **passkey** where the
administrators chose passkeys (see [Your account and passkeys](#your-account-and-passkeys)). Tick **Stay signed in**
only on a computer only you use (up to 5 days); otherwise the session ends when the browser closes, after an hour
without use, or after 12 hours. After several failed attempts, wait or ask an administrator.

**Page addresses.** `/` is the Overview, `/network-communications` the map, `/publicly-accessible-services` the services
page; old links lead there.

**Log out** (right-most in every header) works only from Looking Glass's own pages.

**Looking Glass never sends you a link to sign in.** Open it only from your bookmark or the address your administrator
gave you; a message with a sign-in link is phishing, so report it.

### Forgot password
**Forgot password?** (right of Sign in) offers two ways:
- **Reset it yourself:** with an authenticator code plus one of your recovery codes.
- **Ask an administrator:** one of them allows a reset in **Admin → Users**, and you then set a new password with your
  authenticator code. A request is shown to them for 7 days: if nobody has allowed it by then, ask again. For the first
  administrator only a command on the server does it.

### Device-bound sessions

In Chrome on a Windows computer with a security chip (TPM), your session is tied to a key kept in that chip. You do
nothing; you stay signed in across networks, and a copied session is useless to anyone else. Other browsers keep the
usual protection. An administrator may require such a session for some roles; those accounts then work only from such
a browser.

### Your account and passkeys
**Your account** (in the menu of every page) shows your passkeys. A passkey is kept by your device (Windows Hello,
Touch ID or Face ID, your phone, or a security key); Looking Glass keeps only its public half, and a look-alike site
cannot use it.

- **Sign-in check Passkey** (recommended on the internet): everyone signs in with a passkey. The first time, only Your
  account opens until you have registered **two**, so losing one device does not lock you out; you cannot go below two.
- **Sign-in check Authenticator code** (recommended on an internal network): you sign in with your code, and may add a
  passkey to confirm with.

Passkeys work only on a site opened by its **host name** (not `10.0.0.20`) over **HTTPS with a trusted certificate**;
Your account says when that is not the case.

**Adding a passkey:** in **Your account**, type a name (for example "Office laptop") and press **Add a passkey**; keep
it on **this computer**, **a security key**, or **a phone** (*Use a phone or tablet*, scan the code; Bluetooth on,
on both).

**Rename** or **Remove** a passkey after confirming it's you. Your bell tells you when a further passkey is added, or one
is removed. Lost all your devices? An administrator uses **Reset passkeys** (Admin → Users); you register new ones
at your next sign-in. (For the first administrator: a command on the server.)

### Changing your password
**Your account → Password**: your **Current password**, the **New password** twice, then **Change password**. None of
your last five passwords can be reused (also for **Forgot password?** and an expired password). Your bell tells you of
the change. External accounts can change their own password too.

### Known browsers
After each sign-in with your code or passkey, that browser is known to your account for 90 days, by itself. If sign-in is
locked at your address, you can still sign in with it, as always with password and code.
**Your account → Known browsers → Forget them all** ends it: do that after using a computer you share.

### Confirming it's you
Before a high-value action, Looking Glass asks you to confirm with a passkey (sign-in check Passkey) or a fresh
authenticator code (or a passkey, if you added one). One confirmation covers 10 minutes of: downloading a complete or
unmasked list; showing leaked accounts unmasked; tracing a leak; changing the constituency or the configuration;
generating or sending an advisory.

Every other high-value action asks **every time**, such as changing accounts, passkeys, connectors, the password policy
or the pipeline's API key, and turning the quarterly purge on or off. Each confirmation, and each failed one, is
audited; wrong codes count towards the sign-in lock. Press the button yourself: simple scripted clicks are refused.

### Roles
| Role | Sees | Can |
|---|---|---|
| **External** | three pages only: network communications, publicly accessible / vulnerable services and Abused or Compromised, always masked | View only: no Demo switch, downloads, look-ups or copying; every other page is refused |
| **Analyst** | everything, unmasked | analyse, export CSV, look up Malpedia, switch Demo on |
| **Management** (managers, executives or team leads) | only the **management portal** (Executive, `/management`): aggregated figures, never individual addresses | filter, explain infections and vulnerabilities, download executive PDF reports. No other role can be given this portal (admins can preview it) |
| **Researcher/TI** (researcher or threat intelligence analyst) | only the **Definitions** page (no platforms or addresses) | define malware names Malpedia does not know and issues that are not CVEs, with references; add notes to CVEs; correct network names and types |
| **Advisor** | the **Advisory portal** and the findings management sends them | write each organisation's advisory, generate its report, mark it drafted and sent |
| **Auditor** | only the **Audit portal** (`/audit`) and **LG Activity** (`/activity`) | read and export evidence for a period; never the platforms or the data of the reports. LG Activity shows this role visitors' addresses, whoever they belong to, and does not say whether one is a constituent's |
| **Admin** | everything | also Settings, accounts, roles, LG Activity, the Audit portal, and every portal; **Peace of mind** steps out of the operations |

Every role has an **Overview**. Researchers, management, analysts, advisors and admins also have **Findings** (only
the findings they take part in).

**Masking.** Masked roles see addresses as an opaque label (`Host 3f9a2c41b07e`) and networks as aliases ("Telco 1");
host names, organisations, accounts and e-mail addresses are hidden. Details per report field:
[SECURITY.md, Report fields](SECURITY.md#report-fields-three-classes).

**Permanent roles.** Admin, Management, Researcher/TI, Advisor, Auditor and External cannot be removed or changed. Some
permissions belong to one role only: *definitions* (Researcher/TI), *advisory* (Advisor), *audit* (Auditor),
*management* (Management), *users* and *settings* (Admin). Custom roles take the others (view, unmasked data, export,
Malpedia, networks).

### Everything is recorded under your name

Every header names you by your full name, and the Overview says: *Everything you view, copy or export on Looking Glass
is recorded under your name.*

- **Copying is only through the copy buttons** (Copy JSON, Copy the addresses, Intel gathered's copy icons, Copy the
  code); page text cannot be selected or dragged out, except in fields you type in. Each copy is recorded **before** it
  is made (who, what, how many lines and addresses, which page, when); if it cannot be recorded, **nothing is copied**
  and the button says why.
- **Every copy and download is sealed** with keyed fingerprints of the whole, each line and each address (a download
  also its SHA-256), never the text, so an auditor can trace a leaked list back (*Trace a leak*).
- **Every downloaded CSV** ends each row with **Downloaded by** (full name with your person code: `p-` and 20 letters
  and digits; never your sign-in name) and **Downloaded at** (UTC). A quarterly CSV carries this under its first line.
- **How people are named:** by full name, or person code when none was registered (also for a removed account); never
  by sign-in name, except in the Audit portal's audit trail, the user column of *Trace a leak* and the Admin users
  table.

### The guided tour

Every page with a header has a **Tutorial** button (a question mark, before the bell). It lights up one part of the
page at a time, then the header's buttons. **Next** / **Back** (or **Right** / **Left**) move through it; **Skip the
tour** or **Escape** ends it. The first time you open a page, a box offers **Take the tour**, **Skip**, or **Don't show
again** (for every page), kept for your account.

---

## 2. The intro page

![The intro page: yesterday at a glance](media/screens/10-overview.png)

Every role starts on its own **Overview** (the map is its own page, **Network communications**). The first time it
greets you by your first name, then with one of thirty greetings. It uses the full name, never the user name, so
sign-up refuses a full name equal to the user name.

![Every role has its own Overview](media/screens/11-overview-roles.png)

**Your pages** lists what your role opens, in groups: the platforms, your work (Findings, Combinations, the Advisory
portal, Executive, Definitions) and administration (Admin, Audit, Settings).

Roles that see the platforms (analysts, admins, external accounts) also get the report day: the figures, the activity,
the mix of attack types, every monitored report and the **Glossary** tab. At the top right: the **bell** (see
[Notifications](#notifications-the-bell)), **Tutorial** and **Log out**. **Display** quality (Auto / Full / Lite, see
section 6) is under Filters on either platform.

![Every monitored report on the intro page, and the busiest time in local time too](media/screens/12-overview-reports.png)

**Special reports.** A one-off Shadowserver **Special Report** is kept **out of the replay, the day's totals and the
Executive 7-day comparison**; a **Special reports** card lists each one.

The **Glossary** tab, and the book in every header, explain every term. The **Overview** button in every header brings you back.

## 3. Reported network communications (the map)

![Reported network communications](media/screens/20-comms-map.png)

- **Top bar:** the day's figures (events yesterday, replayed so far, source hosts, reports, hosts in several
  reports, critical); each opens an analysis. The clocks show the replay time and the current time (UTC).
- **Map:** every connection of the day with the active filters, plus an arc for each event as it replays. Hover to see
  what it is; click to analyse it.
- **Filters** (left): attack type, report, severity, infection, affected city, target country, source and destination
  network (grouped by company), tag, port and protocol. Analysts and admins also get **Beacon**: the day's decoded
  beacons by kind and system (for example *CLogin check-in, Windows*) with their record counts; picking one limits
  everything to those records. A newly loaded day is decoded in the background, usually within a minute or two.
- **Ticking an infection** makes the list count **devices** and greys with 0 those none of them carries. Tick **two or
  more** and only devices carrying **every one** are shown, everywhere.
- **Intel** (right): attack types, events by hour, severity mix, networks, infections, cities, C2 domains...; every
  line is clickable.
- **Stream** (bottom): every event as it replays. Click a row for the full details (raw request, infected host,
  destination, report file); pin rows with 📌; drag the top edge to resize; **L** hides it. The stream shows only what
  has replayed, while figures, Intel and map cover the whole day; when a filter's events come later, it says when. With
  nothing for your constituency it says "No records for your constituency on &lt;day&gt;." (the services stream too).
- **Decoded beacon** (in the details, under *HTTP request (as seen by the sinkhole)*; analysts and admins): some bots
  pack what they know about the machine into one encoded query value. The known format, the **CLogin check-in**
  (`GET /CLogin?key=…`, under *android.badbox2*), is decoded on the server: format, operator, version, operating
  system, the **XOR key**, **notes** and the **whole decoded JSON**. An operating system that contradicts the
  infection's name gets a note, as a lead; the block never says what to do. Other families are named but **not
  decoded**. Other values go through the **generic fallback** (hex, Base64, zlib/gzip/deflate, one-byte XOR, up to
  three layers) and show as **Generic decode** if readable, else **Unknown encoding** (listed on the Findings page).
  **Hand over these beacons** sends every record of that beacon to an analyst or a manager as a finding. In Demo mode
  and for the external role the request line shows `<clogin beacon>` (or the like), as it decodes to the device's MAC
  address, hardware UUID and CPU id.

  **Shadowserver's mapping for this event.** Some reports, mostly honeypot scanner events, carry Shadowserver's own
  ATT&CK, CVE and device tags per event, shown in their own section.

  ![An event's details](media/screens/23-comms-event.png)

- **Playback:** pause, speed (1×, 5×, 15×, 60×) and **Catch up**. A hidden browser tab pauses itself and resumes.

**Decoded beacons, in 3 minutes:** the Beacon filter, an event's Decoded beacon, the Decoded beacons figure, a finding
with its LG-B code, and what happens to a request not decoded yet.

[![Watch Decoded beacons (3:10) on YouTube](media/films/decoded-beacons.jpg)](https://www.youtube.com/watch?v=d5JWSGn_gt8) <!-- film: decoded-beacons -->

## 4. Publicly accessible / vulnerable services

![Services constellation](media/screens/30-services.png)

The same layout, without a map:
- **Services constellation:** one bubble per service, sized by its records; click one to analyse it.
- **Regions map:** regions coloured by records; hover for what makes up a region, click to analyse it. Scroll or pinch
  to zoom, drag to move, or use +, − and Fit. When the records sit in a small part of the country, the map opens framed
  on them and says so (the Executive portal and its PDF too); Fit shows the whole country.
- **Filters:** only hosts with issues, report family (exposed, population, identified device, compromised,
  blocklisted), report, severity, issue (CVE, POODLE, expired certificate, exposed admin panel...), region, city,
  network, port, vendor, device type, **Industry (Shadowserver)**, **Hosts in several reports** and **Hosts with
  multiple issues**. Counts follow the other filters. Tick a report, family or issue and its list counts **hosts**: how
  many of the chosen ones are in each other choice too (several ticked: hosts of any of them). **Show their other reports** turns the bubbles to those.
- **Sectors and industries:** a record's sector is its network's type, set in Settings (**Sectors (network type)**).
  Shadowserver's own sector column is kept apart as **Industry (Shadowserver)** (own list, own filter after Device
  type, own line in a record's details); rows without it read "Not given".
- **Intel and stream** as on the map, with the report's definition in every record's details.
- **Certificate and TLS** (a record's details): expiry (and whether expired when scanned), self-signed, Shadowserver's
  validity check, browser trust, SSLv3 still on, TLS 1.3 supported; the ones to act on are marked. Researchers see
  them without dates and without the browser's reason, which can name the host.

![The regions view](media/screens/31-services-view-regions.png)

## 5. Analysis and follow-up

![An analysis](media/screens/21-comms-insight.png)

Clicking any figure, bubble, region, chart line or row opens the **analysis**: key findings, charts, breakdowns and
the hosts to follow up first, ranked by reasons such as "10 issues · critical · 5 reports". Each tile has **Details ›**
(the list behind it) and **Download CSV** (all rows; analysts and admins). Clicking inside narrows it; **Filter the
view** applies the selection to the whole platform. **Hosts in several reports** and **Hosts with multiple issues**
compare each host across its reports of the day.

### How lists, shares and counts read

On every page, PDF and CSV, for every role:

- **A cut list says so** ("Top 8 of 23 networks"); rings and bars use the real total, the rest being **Other**. A CSV that
  says it is complete holds every row; filter menus list every value.
- **A PDF prints text whole**; nothing ends in "..." or points to the CSV.
- **Shares never mislead:** a part with records reads "<1%" (or "<0.1%"), never "0%"; a part never reads "100%" but
  ">99%" (or ">99.9%"). Shares round half up, so a page and its PDF agree.
- **What is not counted is said:** **Unknown network** and **Unknown region** rows (records without one) are listed,
  never counted as one, with a line saying how many. On the services page a record without an address is not a host.
- **A row is counted once**, even when a country file and a network file carry it. Rows dated outside the days a file
  can be shown on, or without a time, are shown on no day; the page says how many.
- **One spelling per region and network:** regions as the map names them, with the administrator's region matches
  ("NAIROBI" and "Nairobi" are one row); a region named as the country itself is "Unknown region". Networks count by
  company; names differing only in spaces or case are one. In masked views each network missing from the network list
  gets its own alias ("Unlisted network" and a short tag).

**Decoded beacons** (analysts and admins): **Details ›** lists each beacon kind with its **Status** (*Decoded*;
*Encoded, cannot be decoded*; *Encoded, not decoded yet*; *Not encoded*), operators, versions, records and devices.
Not for researchers or Demo mode.

**Explaining names** (analysts and admins; permission *malpedia*): **Explain the names** on host lists looks up each
infection once (the researchers' definitions, Malpedia with a token, MISP Galaxy, MITRE ATT&CK) and adds *What it is*
and *Source* columns; the CSV gets *What it is*, *Description and references*, *Source* (with the licence) and *Also
described by*. A host's analysis looks up all its infections; **Look up** in an event's details explains one name.
Without a Malpedia token these use the researchers' definitions, the built-in knowledge base and the offline copies
(`manage/fetch_offline_names.py`), else "No definition yet".

![The Definitions page (Researcher/TI role)](media/screens/61-definitions.png)

**The Research page.** The page with the definitions, Intel gathered, the Organisational patterns card, the
researchers' notes and the network names is called **Research** in the header; its address is still `/definitions`.

**Definitions for names no source knows** (researchers write them; administrators open the page with the
**Definitions** button on the intro page, both platforms and Settings). The **Definition / sources** column shows
which sources know each name. Names no source (Malpedia, MISP Galaxy, MITRE ATT&CK) matches are under **No source
knows**; names new reports bring in are under **New, not checked yet**, checked with Malpedia every 30 minutes (or at
once with **Look up names**). Activities such as scanning are left out. **Define** opens an editor with the other
sources' text and licence above it (**Add as reference** copies a link):

- **Name in Malpedia** (optional): if Malpedia lists it under another name, **Find in Malpedia** and pick the family
  (for example `lumma-stealer-beacon` → `win.lumma`). Threat actors (such as `tick`) are found automatically (search
  `actor:tick`).
- **Title, type and a plain description**, and **References (evidence)**: at least one `http(s)` link.

Everyone then sees the definition first (badge *Looking Glass definition*) everywhere, including CSV and PDFs. A
source never overwrites it; every change is audited. Site definitions are in `data/definitions.json` (kept on
upgrades, in backups).

**One card per name, every source side by side** (also in the advisories' **Technical Details**): the researchers'
definition, **Malpedia** (with a token), **MISP Galaxy** and **MITRE ATT&CK** (local copies). Names
match by name or alternative name, ignoring case. The first match is the headline; **Also described by** lists the others.
When none does: **No source knows this name** (an issue: **No definition yet**); the card explains it from the reports and what to do (advisories:
Recommended Actions). Licences: Malpedia **CC
BY-NC-SA 3.0**; MISP Botnet and Tool clusters CC0 1.0 / BSD 2-Clause; ATT&CK carries MITRE's notice (© The MITRE
Corporation, reproduced and distributed with its permission).

**References in the PDFs.** Every PDF ends with **References**: numbered links per name, then the **Shadowserver
reports** used, ordered by criticality (a CVE by CVSS, with **Actively exploited** ones first in their level).

**The severity map** (Definitions page, permission *definitions*) lists every infection and issue with its criticality:
**Rated by Shadowserver**, **Not rated** or **Rated by researchers**. A researcher rates a name with the picker in its
row (Critical to Info) or takes it back; PDFs flag it **Researcher/TI rating**; audited (`severity_rated`).
Shadowserver's ratings are never changed, and win once it rates a name. CVEs are rated by CVSS and are not on the map.

**The advisory's preview** carries "PREVIEW · NOT FOR DISTRIBUTION · name · date and time · reference" on every page
and a faint watermark, so a screenshot shows who took it. The generated report carries none of it.

**Keeping the copies current.** The line above the Definitions table shows each copy's entries, date and ATT&CK
version. The weekly refresh, **Refresh sources** and the command line: [OPERATIONS.md](OPERATIONS.md#reference-data).

**MITRE ATT&CK techniques.** Cards, documents and the Definitions page show the techniques a name, report or CVE stands
for, with how sure that is (PDFs show only **Observed** or **Possible**):

| Certainty | Example |
|---|---|
| **Observed** (the report saw it) | a device that contacted a sinkholed C2 server over HTTP: *T1071.001 Web Protocols* |
| **Known for this malware** | the techniques MITRE links to the matching ATT&CK Software entry, with the groups MITRE says use it |
| **Possible** (an exposure an attacker could use) | an open DNS resolver: *T1498.002*; an open RDP service: *T1133, T1021* |
| **CVEs** | the techniques MITRE's Center for Threat-Informed Defense (CTID) maps to CISA KEV vulnerabilities (Mappings Explorer, Apache 2.0) |

Every Shadowserver report has a **mapping**, *suggested* on arrival from a shipped rule table
(`data/attack_rules.json`) until a researcher reviews it. **Looking Glass asks: which MITRE ATT&CK techniques fit these
reports?** (Definitions page) lists reports to look at (*please check*, *suggested*, *not mapped yet*). **Confirm**
accepts the suggestion; **Change** offers 5 to 10 fitting techniques, then a search of all of ATT&CK; choose several,
or **No ATT&CK technique fits**, with an optional note. **Confirm all N** (*Suggested*) and **Use recommended for all
N** (*Please check*) work on a whole tab after listing what will change. A reviewed mapping is never replaced by a
suggestion; it returns to *please check* only when Shadowserver changes the report's type or description, or MITRE
retires one of its techniques. **Shadowserver tagged N events of this report with** shows Shadowserver's own
techniques for the events: a check, never a change.

Every technique carries MITRE's short definition and up to three MITRE mitigations, also in the advisory. **Only
reviewed mappings go to recipients**: the advisor confirms or removes each *suggested* one before the report can be
generated. PDFs and CSVs name their ATT&CK version (*MITRE ATT&CK v18*).

**Intel gathered** (button on every infection and issue): what the reports carry for that name, as **name › report ›
what comes with it there**:

- infections: C2 domains contacted, DNS lookups, TLS server names, URLs, user agents, request patterns and the
  usernames brute-force bots tried;
- issues: other CVEs on the same hosts, tags, products, certificate names and fingerprints;
- **Combinations**: the exact sets that occur together on one record (for example *iot + router-os + winbox*), with
  records, share, devices and how many devices **repeat** it (↻): a set many devices repeat is a pattern, not a
  one-off;
- every value shows records, share and devices, and can be copied (one value, one set, or a whole card).

Researchers never see the hosts; addresses inside URLs and banners are masked. **Decoded beacons:** Intel gathered
lists **Beacon format**, **Beacon operator**, **Beacon version** and **Beacon OS** (family only), with records and
devices. The XOR key changes with every check-in, so it is no indicator. Researchers see a value only when 5 or more
devices carry it, never the rest of the beacon (MAC address, hardware UUID, CPU id, memory); their *URL* card reads
`<clogin beacon>`.

**Looking Glass asks: can you look into this?** The card at the top of the Definitions page lists matches:
- the same indicator under two names (one family under two names, or shared infrastructure);
- the same indicator in two reports for one name;
- an infection's C2 domain that is also the certificate name of a service in the constituency;
- **Beacon vs name**: decoded beacons whose operating system contradicts their name (for researchers from 5 devices,
  for analysts and admins at once);
- **Unusual activity**: a network and report, or two reports together, well above its own normal on the latest day;
  **Explore** opens its chart and numbers.

Each match shows its kind, the indicator (with copy) and **where Looking Glass saw it**; the conclusions are the
researcher's. Common values (stock user agents, "/", *root*) are never raised. **Explore** analyses the match over
**only the records that carry the indicator**; **Side by side** gives each place a column. Devices are counted, never
listed.

**Across reports**: **combinations across reports**, **reports seeing the same devices** and **indicators in more than
one report** (hashes, SSH host keys and free text from 5 devices). Each device is in one group, its exact set of reports,
with one number beside each report; the groups and the lines below add up to all devices. A code covering more devices
than its group says so. Addresses, host names, MAC addresses and serial numbers are never
shown to anyone who does not see hosts. **In every other category** shows the same devices in the other reports, each
with **one code** and **Move to notes** (no code for the external role and demo mode).

The Intel window shows combinations as a **List** or a **Matrix**; **Focus** (click a value) dims everything without
it, and **search** (`/`) covers all cards.

**Notes.** Every row of both tables has a **Notes** button beside Define. A note is saved at once, dated and signed,
shown on every card of that name and in the PDFs as **Notes shared by Researcher/TI: *full name* (*date*)**. Notes are
in `data/notes.json`, never replaced by an update, removed by the author or an administrator; both audited. For a CVE
the button reads *Add context*: your organisation's remarks beside NVD's description. A CVE's title is CISA's name,
else its issuer's title, else its description's first sentence.

### Combination codes, the combination search and findings

Who does what: [Use case scenarios: Who does what](USE_CASES.md#3-who-does-what); two walk-throughs:
[Use case scenarios: a needle through the haystack](USE_CASES.md).

**Combination codes.** Each combination carries a code: **`LG-C-…`** (one combination in one
report), **`LG-X-…`** (a cross-report pattern or set of reports) or **`LG-B-…`** (decoded beacons under a name). A code carries no
address; click it to copy. A beacon code is worked on in *Findings*, not on the Combinations page.

**Ticking a CVE.** On an analyst code's page, a CVE or issue under *CVEs and issues* can be ticked like a combination: it becomes a code of exactly this selection's devices that carry it.

![CVEs ticked on an analyst code's page](media/screens/94-cve-tick.png)

**Attaching codes to a note.** The Notes window's **Combinations for this note** takes **Move to notes** from Intel
gathered or a pasted code (LG-C, LG-X, LG-B, or a pattern LG-O, LG-XO, LG-AB, LG-KP), checked before it is attached.
**Track as a finding** sends the note to a manager; otherwise it is only shared. The codes print with the note on
every card and PDF.

**The buttons, per role.** Every finding is on **Findings** (`/findings`) with a number (#1, #2…) and a status, goes to
the person named (see [Findings, cases and who holds them](#findings-cases-and-who-holds-them)), never shows an
address, and takes replies (text and codes) from everyone on it.

| Researcher/TI | What happens |
|---|---|
| **Track as a finding** (Notes window, with a short title) | the note becomes a finding, sent to the manager you name |
| **Open as Researcher/TI** (or `/intel/LG-A-…`) | an analyst code's selection in words (a host is "1 host", never its address), the analyst's note, and each name's definition, combinations and cross-report patterns with their codes. Analyst codes only: other codes open on the Combinations page |
| **Send the reply** | the codes you ticked go into the finding's history |

| Analyst | What happens |
|---|---|
| **Make analyst code** (any analysis window) | the current selection becomes an **`LG-A-…`** code of exactly its records that day, and a finding with your title and note |
| **Search** | the combination search below, with the code |
| **Search within the selection** (a researcher's reply to your analyst code) | the researcher's code limited to your analyst code's devices; the review, report and advisory carry only those |
| **Report (PDF + CSV)** | the code's PDF + CSV for the advisory, as in the searchable **Analysts' codes** list at the top of the Combinations page |

| Management | What happens |
|---|---|
| **Show in Executive** | the Executive portal filtered to exactly that code (a *Combination code* chip; counts only; no 7-day comparison); for an analyst code, on the code's day. A pattern of services issues opens on *Exposure & vulnerabilities*; switching sides keeps the code |

**The combination search (analysts).** The **Combinations** page (`/combinations`), for roles that see addresses and
may export:
1. Paste the code and **Look up**: what it stands for, the name, the report(s) and the researchers' notes.
2. Choose where to look: **the report day** (default: exactly the devices the researcher counted), **the days in
   memory**, or **a date range of the stored history** (up to 31 days). A device counts on a day it carried the whole
   combination. If the report day is not loaded, the newest day is searched; the result says so.
3. The result: key figures, a regions **map**, **the busiest devices** (**infections**, **issues** and **CVEs** of
   the last day with the code) and **across reports**, each pattern with its `LG-X` code. A **pattern code** (`LG-O`,
   `LG-XO`, `LG-AB`, `LG-KP`) runs the analysis **across every category**, with the organisations to tick; a **Known
   pattern** (`LG-KP`) counts every device carrying every item of its set, in any network. **Send this one**: tick
   what the report should carry, then the organisations (none ticked: the whole pattern).
4. **Download PDF + CSV (ZIP)**: a PDF (overview, devices with addresses, explanations, the researchers' notes, an
   **Impact** section) and two CSVs, one row per record and one per device; across-report patterns add `_patterns.csv`. A
   search older than an hour is run again before download.
5. **A report for one network provider**: choose it in **Report for**, or click it in the *Networks* card.
6. **Send to management** (devices in two or more reports: the download waits for this): tick the
   across-report patterns, write a title and comment, name the manager, **pick the networks**. None: an overview, and
   the advisor picks the organisations later. One: a finding for that organisation. Several: a **case** with one
   sub-finding per organisation, each decided on its own. Under **every category for these devices** you can also tick
   **infections** and **CVEs and issues**; management sees names and counts, never an address.
7. **Management decides** on the review page. What you ticked is the drill-down: the report and advisory cover exactly
   those devices, whichever view is approved:
   - **Use the researcher's view:** those devices, with the combination's own analysis only;
   - **Use the analyst's view:** those devices, plus your ticked patterns, infections and CVEs/issues;
   - **Reject and close**, with the reason.

   With nothing ticked, management approves or rejects the whole combination. **What the Researcher/TI is saying**
   lists the researchers' finding and notes. The review's Executive view keeps its **Infections & attacks** /
   **Exposure & vulnerabilities** switch; a platform without the drill-down's devices is greyed out.

"Exactly" means these indicators and no other of the kinds compared. The search is off in Demo mode, downloadable
for an hour by the analyst who ran it, and audited.

![Issues on the services platform](media/screens/32-services-insight.png)

**Issues explained** (services; permission *malpedia*). **Explain issues** looks CVEs up in NIST's NVD (description,
CVSS, weakness, references), CISA's Known Exploited Vulnerabilities catalog (**actively exploited**, ransomware use,
required action) and FIRST EPSS (probability of exploitation in 30 days). Other issues use their definition.

**Network names and types** (Definitions page, researchers and admins; permission *networks*; read-only in Settings).
Correct a network's company name, type (sector) and note; the change is marked reviewed and never overwritten by
look-ups. Types come from PeeringDB's categories and the company name; **Add a type** adds a missing sector.

**Reports (PDF + CSV).** Every list behind an analysis figure has **Download report (PDF + CSV)** beside **Download
CSV** (permission *export*): a ZIP with a PDF (executive summary, key figures, priorities, breakdowns, definitions) and the complete CSV. In Demo mode the PDF is masked like the page. Each download is audited (`report_pdf`). A CSV cell that would start
a formula (`=`, `+`, `-`, `@`) gets a leading apostrophe.

### Findings, cases and who holds them

![A case with one sub-finding per organisation](media/screens/70-findings-case.png)

**Every hand-over names a person**, and **findings are channels**: only the people a finding has passed through (and
administrators) see it. A finding closes once every organisation in it has its advisory sent; a case once all its
sub-findings are closed.

**Send to: who is offered** (active accounts only):

| List | Who is offered |
|---|---|
| A manager | accounts whose role holds the *management* permission |
| A researcher | accounts whose role holds the *definitions* permission |
| An analyst | accounts whose role holds both *unmasked* and *export* |
| An advisor | accounts whose role holds the *advisory* permission |

Administrators are in every list unless Peace of mind is on; custom roles holding the permissions are offered too. The
server checks every send and refuses (HTTP 403, audited as **Recipient refused**) an administrator in Peace of mind, a
role that does not do that job, a disabled account and an unknown person code.

**Requests Looking Glass could not decode** (analysts and admins, below the findings): encoded request values that
nothing decodes yet, grouped by request shape (family). **What would be sent** shows the exact lines. Nothing goes to the
Looking Glass creator until an administrator approves it:

| Button | What happens |
|---|---|
| **Ask to send to the Looking Glass creator** (analyst or admin, with the reason) | the administrators' bell says *A decoding request waits for your approval* |
| **Approve sending / Do not approve** (administrators) | a refusal's reason goes to the analyst. An approval covers exactly the lines on screen |
| **Send to the Looking Glass creator** (once approved) | downloads the *decoding request*: a JSON file of up to 5 of the family's requests. Check your rules (TLP) allow sharing it; audited as an export |
| **Mark as sent** | after you open a private report titled *Decoding request* on the separate **HTTP Requests Decoding** repository with the file's contents |
| **Not a beacon** | puts away a session token, an ID or the like; **Reopen** brings it back |

![A finding with the day it was reported, its devices in the latest report and its time to act](media/screens/92-finding-watch.png)

**Time to act.** A finding nobody acts on yet (new, with management, back with the researcher, or with the analyst)
closes on its own `FINDING_ACT_DAYS` days (30 unless set in `.env`; `0` turns it off) after its devices were last
seen; while the latest report still shows them, the clock restarts. Findings approved by management, with the advisor,
or with an advisory not yet sent never close this way, and every finding gets at least `FINDING_GRACE_DAYS` (7) days
from opening. Its history then says *Time to act expired*, and its channel's bells show it.

**The review.** Management's final look at a combination the analyst sent, each view on the day its records were reported.

![A review: the drill-down and the views as the Executive portal shows them](media/screens/93-review-drilldown.png)

**The page is a ticket tree.** A case shows one sub-finding per organisation beneath it; closed ones fold into their
own group. The **state pill** says where each stands and who holds it (*With management · Efua Owusu*).

## Abused or Compromised (analysts)

![Abused or Compromised: each group today against the usual](media/screens/90-abused-compromised.png)

Shadowserver's **Intelligence** reports cover compromised systems, hosted malicious content, block-listed or targeted
addresses, leaked accounts and attacker infrastructure. **Abused or
Compromised** (`/intelligence`) is for analysts and administrators, and for external accounts masked (no free text, no
ransomware victims report, no downloads, host look-ups or accounts); it is closed in Demo mode.

- **Group tiles:** today's records per group against the median of the 7 days before, with the 8 days as bars. While
  files are still coming in: "still arriving: N of the usual M reports".
- **One card per report received**, today against the usual. **Open the records** shows a day's records, with filters
  on that report's own fields and a search over every field.

![A report's records, laid out like the platforms' analysis window](media/screens/91-abused-records.png)

- **An address** opens what else that host carries: the week's other Intelligence reports and the services categories.
- **Export CSV** downloads every record of the view (audited).
- **Leaked accounts** (Compromised Account) stay masked until **Show the accounts** (audited).
- **Make an analyst code** from a view: its devices go to the researcher you choose.
- **Not received this week** lists missing reports with the likely reason. Reports without an IP address (Compromised
  Account, Ransomware Victim, Sandbox-DNS) need a domain filter: ask Shadowserver to add the constituency's domains.

Hosts outside the constituency are left out. Management sees each group's totals and their 7 days on the Executive
portal, never a host.

## Unusual activity (analysts)

**Unusual activity** (`/unusual`, analysts and administrators) lists what is well above its normal on the latest
report day: a network and report, a report over the whole constituency, or two reports together.

**The normal** is the middle value of the thread's device counts over the last 28 report days (days a report did not
arrive left out). A thread is suggested only at twice its normal or more, clearly outside its usual spread, and 10
devices or more.

**Each card** says it in words, for example *AS64514 Lakeside, Sinkhole HTTP: 48 devices, normally about 11 (4.4x).*,
with the thread's chart (latest day red, the normal dashed).

- **Show the devices**: the addresses behind the card that day.
- **Open on the map** / **Open on the services platform**: the platform filtered to that report and network.
- **Confirm**: name it as your team does; it moves to **Watched by your team**, and a new jump reads *Growing again
  today*. **Stop watching** ends that.
- **Dismiss**: quiet for 30 days, unless it doubles.

**It learns from your team:** every Dismiss raises the report's bar a step, every Confirm lowers it; both are audited. The count runs hourly, over the constituency. Researchers see the
suggestions, without devices, in **Looking Glass asks**; management sees **Unusual this week**.

## Organisational patterns (analysts and researchers)

Hosts carrying the very same set of issues on one report day form a pattern: their infection names, one item per
services report they are in, and their CVE ids. Sets 70% the same or more join the largest. A pattern keeps its code
(`LG-O-` and 8 characters), so it is one finding updated daily; it closes after 7 quiet days and reopens if it returns. What a researcher sees, and known limits:
[SECURITY.md](SECURITY.md#organisational-patterns-what-a-researcher-sees-and-known-limits).

**Abnormal issue counts.** One address with 5 or more infection names, seen in 12 or more hours of a day with a
different source port on 80% or more of its events: often many devices behind one address, not proven. It is listed on its
own with its full set. With only 3 or 4 names it is a **Raised issue count** and stays a host (`HOSTPAT_SHARED_NAMES`,
`HOSTPAT_POSSIBLE_NAMES`: [CONFIGURATION.md](CONFIGURATION.md#organisational-patterns)).

**Who sees what.** Analysts and administrators see everything. Researchers see counts only, never an address: a pattern's
items, total and a count per network with 5 or more of its hosts (the rest "other networks"); counts under 5 read "fewer than
5", and the issues to tick are only those 5 or more devices carry. The **Cross-organisation patterns** and **Abnormal issue
counts** tabs have no such floor: every organisation is named with its exact count, even 1. Advisors, auditors and
external accounts do not open patterns or Looking Glass asks.

**Where you see them.** The **Organisational patterns** card is on the Definitions page for researchers and on
Unusual activity for analysts (administrators see both). Opening a pattern lists its items; ticking some narrows it to hosts carrying all of them.
Its tabs:

- **Looking Glass asks:** **Indicators** (Intel gathered's indicators seen today for two names, or in two reports of
  one name) and **Organisational patterns** (pairs of issues together on far more hosts than chance; see below);
  **Every kind** shows both. Ten are shown; **Show the other** lists the rest.
- **Organisational patterns:** patterns of ONE organisation, one row per pattern and organisation: code,
  **Infections**, **Issues** (hosts each), **CVEs** (**KEV**, **possible** marked), **Services and reports**, hosts and
  **Organisations affected** ("Name (AS number)" and count); order: KEV, infections, issues, other CVEs, reports. A row
  needs 5 hosts. A set on 5 or more hosts in each of 2 or more organisations is on **Cross-organisation patterns**
  instead (with fewer hosts elsewhere, on both). Analysts also see the days seen and **New today**, **Growing** or
  **Known**.
- **Known patterns:** pairs of issues that travel together day after day. Opening one shows, per issue, the analysis
  on the pattern's hosts (combinations, values and their `LG-C` codes, **Move to notes**), **Across reports** and
  **Organisations**.
- **Abnormal issue counts:** one row per combination: the full set seen on abnormal addresses, the exact number of
  addresses, even 1, and **Organisations affected**. A row opens it in Intel gathered (its `LG-AB-` key, **Move to
  notes**); ticking values gives an `LG-C-` or `LG-X-` code. Analysts see each address with its network, names, hours,
  share of events from a different source port and days.
- **Cross-organisation patterns:** the same exact set matched in 2 or more organisations: code, items and
  **Organisations affected** with their host counts, ordered as on Organisational patterns, then by organisations.
  Search finds a code, whole or in part. In every pattern window **Across reports** lists every combination and set of
  reports, even on 1 or 2 hosts (names and counts). **Drill down into** an organisation (click it in the rail) opens
  its hosts; **‹ The whole pattern** goes back. Researchers see an organisation's part of a Known pattern only from 5
  hosts.

**The pattern's hosts (analysts).** **Open the pattern** shows the latest day's hosts that carry exactly its set,
grouped by network (**Every network** picks one). The **Abnormal issue count** and **Raised issue count** pills also show in
the map's **Most active source hosts** table.

**A pattern in the analysis window (analysts).** The pattern tiles of the map's All events window, Services' **The
whole day** window and Abused or Compromised open a pattern window: **The whole pattern**, **Across reports** and one
button per infection, issue, CVE and organisation, with **Download CSV**, **Download report (PDF + CSV)**, **Explain
the names** and **Make analyst code** for the section shown.

**Downloads.** **Download this list (CSV)** (the current tab), **Download the counts (CSV)** (an open pattern) and
**Download the hosts (CSV)** (analysts); each audited. Researchers never see the host table; none of it shows in demo
mode.

**On the map.** The whole day's panel on Network communications (nothing selected) adds **Organisational patterns**,
**Abnormal issue counts** and **Cross-organisation patterns**; each opens the card on its tab.

**Make analyst code (analysts).** From the latest day's host table (not over 5,000 hosts), or ticked rows of the
Abnormal issue counts tab (1 to 5,000 addresses), **Make analyst code** passes exactly those hosts to a researcher as
an `LG-A-` code and a finding; the page never sends an address. The researcher replies with a combination code, which
you search **within the selection**.

**Cross-organisation code (LG-XO).** A cross-organisation match has the code `LG-XO-` (8 characters), a Known pattern
`LG-KP-` (10); **Move to notes** attaches them, and **Show in Executive** opens the hosts carrying every issue.
A pattern's own code (**LG-O**, **LG-XO** or **LG-AB**) pasted on the Combinations page finds exactly the devices whose
whole set equals the pattern's (report day, days in memory or up to 31 days of history); such a search goes to
management **for the advisory**, without the **Send to management as a finding** box.

**On the finding.** A finding made from a pattern shows a closed panel **Organisational pattern LG-O-…** with the
counts as researchers see them (under 5 as "fewer than 5"); auditors and external accounts see no panel.

**The advisory.** When the pattern has 5 or more hosts in 2 or more other networks, a new advisory's Description
starts "This pattern is also seen at other networks." (the advisor may remove it).

**Looking Glass asks.** A pair of issues that 5 or more hosts carry together is asked about when it is at least 5 times as
common as chance and well above its own usual (the median of its last 28 days; 7 days of history needed), the furthest above
first. Always asked once when new: an infection and a CVE on one host, a CVE on CISA's known exploited list, abnormal issue
counts, and a pattern at 2 or more networks. Researchers and management see counts only (5 or more, no network named).

**Indicators in the asks.** Management sees an indicator only as its kind ("An indicator (C2 domain)") and how many
names and reports.

**Where the asks are.** In the patterns card's asks tab. The Overview has no asks card, for any role.

## Management portal (Executive)

![The Executive portal](media/screens/40-executive-comms.png)

**Management** accounts open into the **Executive** portal (`/management`); admins reach it with **Executive** on the
intro page and in the top bar. Two views:

- **Infections & attacks** (network communications): affected devices, infections, devices with several infections or
  in more than one report, regions, networks, sectors, attack types and the countries infected devices connect to.
- **Exposure & vulnerabilities** (services): internet-facing hosts, hosts with an issue, hosts with **actively
  exploited** vulnerabilities (CISA KEV), critical CVEs, exposed services, regions, sectors and industries.

**Sectors (network type)** come from Settings (Network names & types); a network without a type is Unknown.
Shadowserver's own sector column has its own card, **Industry (Shadowserver)**. A device in two regions or sectors
counts in each, so parts can exceed the whole.

![The Executive portal's Reports card: every report, ranked by devices](media/screens/42-executive-reports.png)

Every figure is aggregated: no address, host name or host list is ever sent. Choose a **report day** and filters, or
click any bar, slice or region to focus every chart on it (**Reset all** clears). Click an infection or issue to have
it **explained** (CVEs: CISA KEV with the required action, CVSS, EPSS); **Explain all** explains the top names.
**Executive report** downloads a ZIP: a PDF of exactly what is on screen, plus CSVs with every combination behind the
top findings. **Click a combination** to focus the portal and its report on exactly those devices; its chip, or ×,
undoes it. **Demo** replaces network names with aliases.

### The 7-day baseline

![The 7-day baseline and how changes are graded](media/screens/40-executive-comms-baseline.png)

Figures are compared with their average over the **7 days before the report day**: figure tiles, the **7-day
baseline** card and every row of **Top infections** / **Top issues** show a trend line, the average and a grade, and
the **key findings** name each flagged one. A day without reports is left out. Filters and combinations have
their own baseline. The report has a **7-day baseline** page and a `seven-day-trend` CSV.

**Grades:** change = (today − 7-day average) ÷ 7-day average.

| Grade | Change | What it means |
|---|---|---|
| Normal (grey) | within ±10% | the usual day-to-day change; also when numbers are too small to read anything into (under 20, or fewer than 10 apart) |
| Slight rise / Slight drop (blue) | 10% to 25% | a small change: keep an eye on it |
| Caution (amber) | 25% to 50% up | clearly above the usual level: look into it today |
| Danger (red) | 50% or more up, or new this week (20 or more) | extreme: investigate now |
| Clear drop (green) | 25% to 50% down | clearly below the usual level: often clean-up working |
| Unusual drop / Went quiet (amber) | 50% or more down, or none today (after 10 or more a day) | check before reading it as good news: a takedown, a sinkhole change or a report that did not arrive |

### Unusual this week

The **Unusual this week** card shows, per day of the week, how many networks and reports were well above their normal,
and the strongest of the latest day in words, for the whole constituency whatever the filters.

## Advisories (the advisor)

[![Watch From finding to advisory (5:32) on YouTube](media/films/finding-to-advisory.jpg)](https://www.youtube.com/watch?v=BUv13KMQSEM) <!-- film: finding-to-advisory -->

![The advisor's dashboard](media/screens/74-advisor-dashboard.png)

The **Advisory portal** (`/advisory`) shows **Waiting**, **In progress**, **Sent** (with recipients), **Findings**,
**Days to send** (average, from management's decision) and charts per recipient, month and impact.

**One advisory per organisation.** A finding opens with its organisation chosen and its addresses picked by the
organisation's network numbers (ASNs); if none are left in its records, the advisory is refused. It shows the reports,
what the devices are (*Seen as*), their CVEs and weaknesses (*issues*), their infections, **Other days** and each
report's **impact**.

**You write only the description and the actions.** The report adds **INSIGHTS** (only with **Add insights** ticked:
the analyst's report on this organisation's devices), **TECHNICAL DETAILS** (every weakness and tag defined, with
references) and **REFERENCES** (the Shadowserver report pages).

![The advisory page: the organisation it goes to, and its data](media/screens/72-advisory.png)

**Writing it:**
1. Choose the **TLP** (default TLP:AMBER).
2. Write the **heading** (empty: *"<your CSIRT> Security Advisory"*), the **Description** and the **Recommended
   Actions** (**B**, **• List**, **1. List**; a preview shows the result).
3. **Generate the report** (generating again replaces it), then **Mark as drafted**.

Changing the heading, subject, TLP, Description, Recommended Actions, the look or **Add insights** after generating
marks the report **out of date**: it cannot be marked drafted or sent until generated again.

**The report**: **ADVISORY** pages (devices, impact, description, actions), then **INSIGHTS**, **TECHNICAL DETAILS**,
**REFERENCES**. It is signed by your CSIRT (name and logo from Settings), never a person, carries no internal code or
researcher's note, and shows the TLP on every page. **The PDF's look** (*Designed* or *Plain* for printing) and **The
name at the top of its pages** (*Looking Glass*, *the organisation's name*, or *no name*) are chosen per advisory.

![The advisory report, signed by the CSIRT](media/screens/73-advisory-report.png)

**What goes to the organisation.** The download is one archive, `CSIRT_organisation_title_yyyymmdd`. Extract it and
mail the **PDF** and the **devices CSV** as two attachments, never the archive (a zipped attachment looks like
phishing). **Export JSON** is for your own tools.

**Mark as sent** on Findings once it has gone out. If two people change an advisory or a
finding's status at once, the second is refused ("changed meanwhile"): reopen it, redo it.

### TLP: how far an advisory may travel

The Traffic Light Protocol 2.0 (FIRST):

| Level | Who may receive it |
|---|---|
| **TLP:RED** | the named recipients only, in the meeting or exchange it was given in |
| **TLP:AMBER+STRICT** | the recipient's own organisation only, those who need to know |
| **TLP:AMBER** | the recipient's organisation **and its clients** who need to know: the default, since an advisory lists the organisation's addresses |
| **TLP:GREEN** | peers and partners in the recipient's community, not published |
| **TLP:CLEAR** | anyone; may be published |

## Notifications (the bell)

The **bell** counts changes in the findings you take part in (sent to you, a decision, a reply, an advisory sent);
click one to go there. **Clear all** clears your own list. Peace of mind stops findings notifications. Management,
advisors and administrators are told when a quarter's reports are ready ([Quarterly reports](#quarterly-reports));
everyone is told when a further passkey is added to their account, or one removed.

Administrators also get platform alerts: a report run with problems, in the pipeline's words (a report refused,
failed, quarantined or not downloaded, or the mailbox unreadable); **The last report run has something to check**;
daily, while the mailbox is not read because `IMAP_VERIFY_TLS` is still off, or the mail server's
certificate has expired, is accepted expired, or ends soon (first said 14 days before; **Settings → Workers**); and:

- **A sign-up used a name or e-mail address that already has an account**: leads to **Admin → Sign-up conflicts**
  ([Administration](#8-administration)).
- **Report types arrive that Looking Glass does not use yet**: a type loaded in the last 7 days that no page reads. Nothing
  is lost.
- **Domain (TLD) reports that Looking Glass does not load yet**, and CSV files without a report file name: see
  **Settings → Workers → Reports not loaded** ([Workers](#workers-the-database-pipeline)).

## Quarterly reports

On the next quarter's 3rd day, just after midnight UTC, Looking Glass counts the quarter. Counts only, no address. Each report says **VALID** (every
accuracy check passed) or **NOT VALID**. Counting follows the rules of [How lists, shares and counts
read](#how-lists-shares-and-counts-read). **Make it again** recounts with the current rules.

| Who | Where | What they download |
|---|---|---|
| Management | Executive portal, **Quarterly reports** at the bottom | the management report (PDF): records, infections and CISA KEV per report, network, region and sector, cases and decisions (no person's name), advisories, accuracy checks; and its summary (CSV) |
| Advisors | advisory portal, **Quarterly reports** below the portal | the advisor report (PDF): advisories per month, each organisation with its open cases and how many named devices were still seen afterwards, the top issues and CVEs per network; and three CSVs |
| Administrators | Settings → **Quarterly** | only the purge CSV, each report's accuracy checks, the purge's status and switch, and **Make it again** |

Each role downloads only its own files. The reports count only the constituency and say so
("Counted for: 3 networks and 1 address range (the constituency set in Settings)"); after changing it, **Make it
again**.

**Download your copy in time.** Once an administrator turns the quarterly purge on, the bell says until when (the 15th
working day after the quarter); the next working day the raw report rows older than 31 days are deleted, so the
platforms can no longer show those days. Quarterly reports, findings, cases and advisories are kept. See [Quarterly
(reports and the purge)](#quarterly-reports-and-the-purge).

## 6. Demo mode and public screens

![Demo mode](media/screens/26-comms-demo.png)

**Demo** in the top bar masks the data on the server: IP addresses become opaque labels (`Host 3f9a2c41b07e`), network names become
stable aliases ("Telco 1", "Bank 2"), host names disappear. External accounts are always masked; `PUBLIC_DEMO=1` masks
everyone. Masked filters accept only aliases and opaque host references.

For a TV or wall screen: sign in with an external account, tick **Stay signed in**, open the platform full screen
(`?perf=lite` forces the light display).

## 7. Settings (administrators)

![Settings](media/screens/60-settings.png)

**Settings** (gear on the intro page, or the top bar button):
- **Continent and country:** any country or territory. **Regions in the reports and on the map** lists each region
  name in yesterday's reports; one the map does not know gets a suggestion: **Use** it, choose another region, or mark
  it as the country itself (audited).
- **Time zone:** times stay UTC as in the reports, and are **also** shown in this zone ("12:15:41 UTC (15:15:41
  Nairobi time)"). See `TIMEZONE` in [CONFIGURATION.md](CONFIGURATION.md#country-and-constituency-also-on-the-settings-page).
- **Start of work:** yesterday's report day is ready **one hour before** it, for every role, once every report of the
  7 days before is in. **If yesterday's reports are late:** **Wait** (default) keeps the previous day, at most until
  work starts; **Switch on time** changes day anyway. A late report is added to the day. **Off** turns it off. See
  `OPS_START` in [CONFIGURATION.md](CONFIGURATION.md#country-and-constituency-also-on-the-settings-page).
- **Constituency:** **Whole country**, or **Only selected networks and address ranges**. Everything follows it except
  the quarterly purge, which works on the whole database.
- **Organisation:** your CSIRT's name and logo (PNG or JPEG), which sign the advisories. **Choose a logo** opens a
  sizing step for the 2:1 frame (about 464 × 232 pixels recommended; shrunk to at most 40 KB in your browser).
- **Location data:** lists on this server that give the network, country and region of an attacking host in [LG
  Activity](#lg-activity), always as an estimate. Enabling it agrees to their terms ([CONFIGURATION.md](CONFIGURATION.md)).

**Apply settings** applies at once for everyone. **Network names and types** are read-only here (**Edit on the
Definitions page**).

**Choosing the constituency.** Each network's **Constituent** drop-down: **Not in**, **The whole network** (its AS
number) or **Some address blocks**, which opens the row: every /24 block with records yesterday, busiest first, each
with a tick box. **Add a block** takes an unlisted one (for example 192.0.2.0/24).

Under the table, **Other address ranges** holds ranges of no listed network (a single address or a block such as
198.51.100.0/22). Choosing either switches to **Only selected networks and address ranges**. Nothing is looked up
outside Looking Glass.

A network not looked up yet is **Not reviewed**: type its name and type, or **Look up all** (administrators and
researchers; ten at a time, about 30 seconds per ten), then check and Save. A look-up never changes a reviewed network.
**Identify networks** names and types every unidentified network from PeeringDB and RIPEstat (only AS numbers are
sent).

### Back

**← Back**, top left, returns to the page before as you left it; so does the browser's arrow. Search text and a chosen host or
network are not kept.

### The header menus

The header groups the pages: **Monitor** (Network communications, Publicly accessible
services, Abused or Compromised, Unusual activity), **Research** (Definitions), **Reports** (Advisory, Executive),
**Investigate** (Combinations), **Findings**, **Your account** and **Settings**, the gear (Settings, Security, Admin,
LG Activity, Incident assessment, Audit portal), then **Log out**. The book before the gear is the **Glossary**, on every page; on a narrow screen it can stand in a menu. A menu lists only the pages your role opens. The Overview offers them as **Your pages** cards.

### Security page (administrators)

**Security** (gear menu or Overview card; administrators only) holds the sign-in check, the sign-in page name, the
password policy, the code check and the service files.

### Incident assessment (administrators)

**Incident assessment** (gear menu or Overview card) answers seven questions from this server's own records: how they got
in, since when, what was affected, whether data was taken, whether it was a supplier's vulnerability, whether a way back in
is left, and whether it is ransomware.

1. Select a starting point: an address, an account code, a time or an attack story of LG Activity. Press **Assess**.
2. Read the line above it first: whether a second computer keeps a copy. **Evidential value** tells what these records cannot show.
3. Each question has a tile: **Seen here**, **Nothing seen** or **Cannot be known**. Select one for its entries, what settles
   it and the action required. The timeline shows the whole case; select a mark to go to its entry.
4. **Was it you?** appears while a change made at the server's command line waits. Press **Review**, and confirm only what
   your team did. A team with one administrator, or an installation begun with `add --admin`, can sometimes
   only close it with a typed reason: no fault.
5. **PDF** and **CSV** save the assessment. Keep the SHA-256 shown after the download with the file.

![An incident assessment: seven questions, answered from this server's records](media/screens/104-incident.png)

It never says that nothing happened. Report data that was only looked at stands apart from downloads. Confirming, closing and
both files ask you to confirm it's you; these and each look are audited.

### Sign-in check

**Security → Sign-in check**: **Passkey** (recommended on the internet) or **Authenticator code** (recommended on an
internal network), then **Save the sign-in check**. Passkeys can be chosen only on the site's host name over HTTPS,
once you have registered your own two; each person then registers two at their next sign-in ([Your account and
passkeys](#your-account-and-passkeys)). `SIGNIN_CHECK` in `.env` wins over the page and is the way back when nobody can
register a passkey ([CONFIGURATION.md](CONFIGURATION.md#access-and-security)). Audited.

### Sign-in page name

**Security → Sign-in page name** is the only name the sign-in pages show (browser tab "Sign in · your name" and above
the card). Empty by default, which gives an internet scanner nothing to match; on an internal network a short name
helps. It is separate from the organisation's name on advisories. At most 120 characters, no `<` or `>`; **Save the
sign-in page name** (audited).

### Password policy

**Security → Password policy**: tick **Make passwords expire**, set the days, and **Save the policy** (with your
password). **Every account then chooses a new password at its next sign-in**, and again once it is older than that.
**Require every account to change its password at next sign-in** does it at once, for example after a suspected leak.
The card shows how many accounts must change. The person's other sessions end. NIST SP 800-63B advises against forced
periodic changes without a sign of exposure.

### Code check

**Security → Code check** lists code files that differ from the release or that it does not ship, with SHA-256: keep
each as yours, or mark it not ours (quarantine). Marked files move when the command shown is run on the server:
[OPERATIONS.md, the code check](OPERATIONS.md#the-code-check-security--code-check).

### Workers (the database pipeline)

The **Workers** tab holds the pipeline's settings. **Edit** asks for *your own* sign-in password and unlocks it for 10
minutes; **Save the settings** locks it again. A save is a **request**: the pipeline checks and applies it at its next
run (within about 30 minutes: [CONFIGURATION.md](CONFIGURATION.md#the-database-pipeline-from-the-platform)); the tab
shows what is waiting, **applied** or **refused**. Everything is audited. Mailbox and database **passwords are never
shown or changed here**.

**[Changes that make the pipeline less strict](SECURITY.md#pipeline-settings-from-the-web-app-settings--workers) also need
the server.** Someone with server access runs, on the pipeline's account in its folder:

```bash
./confirm_request.sh <id>
```

Unconfirmed, a request is refused after 7 days.

- **Getting the reports:** *By e-mail* or *Shadowserver report API* (save the API key first); if your choice cannot be
  used, a run uses the other way when it is set up. *Days back per run* defaults to 7.
- **The mail server's certificate**: grey while good, with the last check. Expired: [MAIL_SETUP.md](MAIL_SETUP.md), D.
- **Sender check (DKIM)**: *Check the sender of every report* verifies each e-mail's signature (Audit portal → Sender
  check). First let it run for 7 days and correct what breaks genuine signatures (a footer, a forwarding rule); then
  turn on *Block reports that do not pass*, which holds back a report not validly signed by the *Expected signer*
  (`shadowserver.org`) until an administrator releases it. An e-mail the check finds to be **not from Shadowserver** is
  quarantined, and its links are never fetched. *Days the quarantine keeps files* (`QUARANTINE_KEEP_DAYS`, 10)
  applies to every quarantined e-mail; after it, a held-back report can no longer be released.
- **Sender check, last 7 days:** per day, passed, not passed and not checkable, with what each failure usually means.
  After 7 clean days with blocking off, a button ticks blocking. **The check is not working** means neither this
  server's DNS nor the HTTPS resolvers (`MAIL_AUTH_DNS_SERVERS`) answered for Shadowserver's signing key.
- **E-mail settings:** mailbox folder (or Gmail label), messages per fetch and the timeout.
- **Loading performance:** loader processes, records per insert, download threads.
- **Unzip limits:** the largest unpacked size, compression ratio and file count, and the disk space kept free.
- **Shadowserver report API:** paste the key and secret; **Check with Shadowserver and save** saves them only if
  Shadowserver accepts them. They are never shown again. **Check with Shadowserver now** rechecks.
- **Reports held back by the sender check:** each held-back e-mail with its report files by their Shadowserver names
  and why; a file not named like a report is flagged. Tick reports (or **Select all**), **Process selected** (with your
  password), then one server confirmation releases them. Process only reports you know are genuine.
- **Reports not loaded:** report files the pipeline keeps but does not load. **Domain (TLD) reports** (file names with
  the country code and `_tld`) wait for a later update: nothing to do. **Not a report file name**: rename the CSV to a
  report file name, or remove it once checked. **Download the list (CSV)** (audited) lists names and sizes.

**Settings → Task monitor, Report pipeline** says when the last run finished, accounts for every row (**Rows read**),
and lists **What went wrong** and **To check**. When the pipeline runs on another computer, its settings stay in its
own `.env`.

### Quarterly (reports and the purge)

The card turns the quarterly purge on and off, and shows what it would delete and when. While it is off and a VALID
report exists, administrators get one bell alert per quarter. Below: every kept quarter with its purge CSV, **VALID** or
**NOT VALID**, its checks and its purge. **Make it again** needs two clicks. The switch, the cycle, and what to do with
a NOT VALID report: [OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge).

### Keys

**Settings → Keys** adds, replaces and removes the keys of outside sources, such as Mapbox. **Test and save** saves a key only
if its source accepts it. A key alone switches nothing on.

### Update

**Settings → Update** shows the installed release. **Check for an update** looks on GitHub and offers **Update to
v…**: it backs up, checks the maintainer's signature, installs, restarts and checks that Looking Glass is up. If a step
fails, the release you have now is kept or put back, or the result says what to do. What is left to do on the server
stands under it. Only a signed, newer release is installed; each run is audited.

**Verify against the signed release** shows files changed or added on this server. It changes nothing.
If you suspect the server itself, do not rely on this page alone.

A helper does the work as the installation's own user, never root. Until installed, the tab shows the command:
`deploy/update_helper.sh install` (it asks for sudo). Updating by hand: [INSTALLATION.md](INSTALLATION.md#updating).

## 8. Administration

![Admin: users](media/screens/50-admin-users.png)

**Admin** in the top bar (administrators):
- **Users:** approve waiting accounts with a role, change roles, **Disable** or **Enable**, reset an authenticator,
  allow a password reset, end sessions, delete. **Disable** signs the person out at once and keeps their data;
  **Enable** gives back the earlier status. You cannot remove the last administrator or your own account. The
  **First administrator** can only be removed on the server ([OPERATIONS.md](OPERATIONS.md#the-first-administrator)). A waiting
  account whose e-mail address belongs to a disabled or deleted account is marked, and **Approve** asks first. A
  deleted account's e-mail address is kept only as a keyed hash for `DELETED_EMAIL_KEEP_MONTHS` months (default 24),
  so a new sign-up with it makes no account ([SECURITY.md](SECURITY.md)).
- **Users → Add a person:** a one-time sign-up link for any role but administrator or auditor. **Make a sign-up link**
  and copy it (shown once); send it by a secure channel. It works once, for 72 hours (`INVITE_HOURS`); open links can
  be revoked. Audited.
- **Admin → Sign-up conflicts:** the last 7 days' sign-ups that used a sign-in name or e-mail address that already has
  an account, with what was typed and why no account was made. A real person gets a sign-up link; many in a short time can
  mean someone is trying out names.
- **Roles & permissions:** each role's permissions, and custom roles.
- **Peace of mind** (just for you): the platforms, Findings, Definitions, Combinations and the Executive and Advisory
  portals close for you, and nobody can send you a finding; you keep Admin, the Audit portal, Settings, the
  Overview and the Glossary. It cannot be switched on while findings wait on you: hand them on first. Audited.

![With Peace of mind on: Admin, Settings and the Overview](media/screens/56-peace-of-mind.png)

### The Audit portal (`/audit`)

For the **Auditor** role and administrators (permission *audit*). The **period** at the top (7 days, 30
days, 90 days, 12 months, or any two dates, in UTC) applies to every tab.

- **Overview:** key figures (sign-ins, failed or refused, privileged changes, exports, sign-ins outside working
  hours), charts, and the **control checks** LG-01 to LG-15: automated checks of Looking Glass's own controls,
  **mapped to the NIST SP 800-53 Rev. 5 (Release 5.2.0) controls** they support (for example LG-06 → AC-7), and
  through CIS's official mapping to the **CIS Critical Security Controls v8.1 safeguards** (**LG → NIST → CIS**), with
  **Looking Glass's own reading**: **backed**, **not backed** or **related**. The CIS Controls are a map, not a
  requirement; they are © Center for Internet Security, Inc., cited unchanged under CC BY-NC-ND 4.0. Each check gives
  evidence, **no pass or fail**; click it for the records. Summary:
  [SECURITY.md, Admin page](SECURITY.md#admin-page-admin-button-in-the-top-bar); the pairs are in
  `platform/control_map.py`.

  ![Control checks: NIST controls, CIS's safeguards as published, and Looking Glass's own reading beside each](media/screens/57-audit-cis.png)
- **One tab per kind of event:** Authentication, Accounts and access, Sessions, Configuration changes, Data access and
  exports, Workflow, and System and self-test, each with a search, *Alerts only*, *Include self-test events* and
  **Export CSV**. **Suspicious** (Authentication) lists what may need a look, with reasons, under two
  headings. **Signs of an attack**: a try at a [decoy name](SECURITY.md#decoy-names); many tries with unknown names, or
  on one account with no sign-in from there after them; unfinished sign-ins of several accounts from one address; a
  right password, then a wrong or locked second step, from an address new to the account. **Worth a look**: the rest,
  often a person's own mistake. For a right password without a recorded finish, ask the person; if it was not them,
  have it changed. When it looks like an attack, the names tried can be listed, with how many tries used a weak
  password; an administrator removes such a list on LG Activity → Access locks. Repeats are one line; *look at this first*
  also stays 7 days in the administrators' bell. The numbers are set in `.env` ([Configuration](CONFIGURATION.md)).
  **Data access and exports** holds exports and **views of host-level data** (who, when, from where, every filter;
  hosts by reference). Repeated views share an entry; every download has its own.
- **Copies:** every copy made with a copy button (who, what, how many lines and addresses, page, time, seal reference
  S-…; never the text), and every leak traced.
- **Trace a leak:** text or a file found outside (even renamed) is matched against the seals of
  every copy and download: who, when, what, how closely. No match does not prove
  that nothing was copied. The input is not kept.
- **Access review:** each account's role, permissions, last sign-in and approver, with flags (such as no authenticator or
  dormant), and the roles matrix.
- **Signed in now:** every session with its address, location, browser and expiry.
- **Sign-up conflicts:** the sign-ups that made no account because the sign-in name or e-mail address already had one:
  figures, then each with its time, the reason and the matched account's state, with what was typed. Not the period at the
  top: the tab covers `SIGNUP_CONFLICT_KEEP_DAYS` (90 days by default, 7 to 400); what was typed is then removed, as
  is any entry beyond the newest 200. An entry that cannot be tied to one audit entry is listed as "no matching audit
  entry", one without a usable time as "time unknown". Opening the tab is audited (who and how many rows, never what was
  typed), even with `DATA_ACCESS_LOG=0`. Self-test entries are left out.
- **Sender check:** the pipeline's DKIM results for the period: mode, reports checked, passed, failed, held back or
  released, per day, the signing keys seen, and settings changes. **Not from Shadowserver** counts the quarantined
  e-mails apart. **Quarantined e-mail (PDF)** (the newest 2,000) and **Quarantined e-mail (CSV)** list each: sending
  domain, signer, result, subject, attachments (name, size, SHA-256). Removed quarantine records are counted per month.
  Evidence only, no verdict.
- **Data sent out:** each OpenCTI or MISP target (Settings → Connectors) as set up, then every send, resend, revocation
  and failure of the period, and each question to an [external source](#lg-activity). To the targets goes Looking Glass's own analysis only: never raw report rows, findings, notes, names or keys.
- **Integrity and evidence:** **Verify the audit log** walks the chain and says where it breaks. Orange: whole now, with
  a past event. It lists damaged lines; an administrator can record one as known by this server. It shows the **head** (hash@entry) and the **signed checkpoints**
  ([AUDIT_LOG_PROOF.md](AUDIT_LOG_PROOF.md#between-audits-signed-checkpoints)). Download the **evidence report (PDF)**
  or **every event (CSV)** for the period, with the file's SHA-256.
- **Proof to take away:** the **proof package (ZIP)** lets the auditor check the log without trusting Looking Glass, on
  their own computer. The auditor keeps the package's SHA-256 and its head; next time, **Compare with an earlier audit** shows
  whether the log up to it is unchanged. Step by step: [How the audit log proves itself](AUDIT_LOG_PROOF.md).

Entries are archived, not deleted (kept `AUDIT_RETENTION_DAYS`, default 400 days); thresholds are in `.env`
([CONFIGURATION.md](CONFIGURATION.md)).

![The Audit portal: the audit log](media/screens/52-admin-audit.png)

![The Audit portal: who is signed in, read only for an auditor](media/screens/55-audit-sessions.png)

Changes need a recent sign-in: in a 5-day session older than 12 hours, Looking Glass asks you to sign in again first.

## LG Activity

**LG Activity** (`/activity`, in the Settings menu) shows what is done to this Looking Glass itself, from its own logs.
Administrators work with it; the auditor only reads. The visitors come from the log of Looking Glass's Caddy; without it the
page says what is missing. The period and the filters hold for the whole page, and pressing a figure, country or host narrows them.

![LG Activity: key metrics and attack stories](media/screens/100-activity.png)

- **Activity:** key metrics, attack stories, their impact, the timeline, a map of where the hosts are, patterns, each host's
  profile and the event log. An **attack story** groups events that likely belong together, not proof of one actor; a host's
  owner may be a victim. Each story is a case: **Assign to me**, then **Close case** with a resolution and a note. It
  opens again by itself when the activity recurs. **Export CSV** asks for a recent sign-in.

  ![An attack story and its case](media/screens/101-activity-case.png)
- **Classification:** each host has a name for how it behaved here, with how sure it is. It does not say who is behind the host.
  The host's window lists the signs behind the name; select one to see its events. *Not yet classified* is not a clean bill:
  the window says why there is no name. Select a name above the attack stories to filter the page.
- **Linked hosts:** hosts of an attack story that left the same traces, each on its own line of one clock. Footprints lead to a
  host that began after the one above it had ended. Alike is a clue, not proof of one person, and a link locks nobody. A
  *forgotten visitor* came earlier: its address is deleted after 30 days, its traces, without an address, after 180 days.
- **Followed within seconds:** in a host's window, when another host opened the sign-in page this one was sent to. Company
  networks and link checkers can look like this too.
- **Access locks:** locked visitors, for the auditor too; search by address, network range or reason. For administrators
  **Unlock** (tick several to unlock them together), locked sign-ins, exceptions that may scan, the names an attack
  tried, and [decoy names](SECURITY.md#decoy-names).
- **Visitors:** (under Access locks, for the auditor too) who asked for what from outside, up to 30 days back, signed in or not;
  *Worth a look* comes first, with its reason. **What is remembered** lists who behaved like a scanner and who is on the list of
  locks. The list alone blocks nobody. [The door](CONFIGURATION.md#the-door) does.
- **Abuse protection:** too many requests are slowed down, for everybody alike. An administrator can switch on the automatic lock
  (off again on the server only) and the bell's alerts of attack stories.

What followed the "?" of a request for a page that does not exist is kept 7 days, without what is named like a password or
key. An activity report keeps its own extract until 30 days after its case closes.

**External sources.** What other services know about an attacking host: Shodan InternetDB, AbuseIPDB, GreyNoise and MaxMind
GeoLite. Each is off until an administrator enables it; all but the first need your own [key](#keys). The question before a query
says what it discloses. Once enabled, InternetDB is also asked by itself about the hosts of an attack, if your AS numbers or
address ranges are set. Set them first: without them an estimated country decides which addresses are your constituency's and
are not sent. Answers are kept for 24 hours, are not verified, and are no part of the abuse score. Whether they may go into
reports is a switch of its own: check that your agreement with the source allows it. MaxMind's never do.

**Activity reports.** **Report this address** or **Report this pattern** (administrators) hands hosts over to other CSIRTs: one
finding with one code (`LG-T-…`) and a report for each receiver, with its own hosts only. The receiver is the country's CSIRT,
or the network's owner when the host is a constituent's or its country is not known.

1. The **analyst** confirms the techniques and the Shadowserver reports to check.
2. **Management**, who sees numbers in the place of addresses, approves each receiver with its TLP, or rejects with a reason.
   It can change the recipient, for example to the provider, or give one of a country's networks its own report.
3. The **advisor** writes and generates the report (a ZIP: PDF and log lines), sends it by mail outside Looking Glass, and marks
   it as sent. The finding closes when every report has gone out.

![An activity report as management sees it: numbers in the place of addresses](media/screens/103-activity-report.png)

## 9. Good practice

- Use an **external** account for anything shown to people outside the CSIRT.
- Treat CSV exports as confidential: they contain unmasked addresses.
- Never share recovery codes or the authenticator key; sign out on shared computers.
