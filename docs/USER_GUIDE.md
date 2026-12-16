# Using Looking Glass

Looking Glass replays your country's Shadowserver reports from the previous day, at the same time of day, as two
live platforms:

- **Reported network communications** (the map): infected devices calling botnet sinkholes and attackers caught by
  honeypots, drawn as arcs on a 3D map.
- **Publicly accessible / vulnerable services**: hosts in your country with exposed or vulnerable services.

It is built for national and sector CSIRTs: analysts follow up affected hosts; managers and partners see the
country's situation at a glance. Every screenshot uses **dummy data**. New terms are in the [glossary](GLOSSARY.md).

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

**See what happened yesterday**
1. Sign in; the intro page opens with yesterday at a glance. The **Glossary** tab explains any term.
2. Choose **Explore the platform** on either platform.

**Look into one host:** click its row in the stream, or its address in any list; **Explain the names** or **Explain issues** explain what you see.

**Find the hosts to follow up first**
1. Click a figure in the top bar (for example **Critical** or **Hosts with issues**).
2. The analysis lists **the hosts to follow up first**. Open **Details ›** on a tile for the full list; **Download
   CSV** or **Download report (PDF + CSV)**.

**Give management a report:** a **management** account opens straight into **Executive**; choose the day and any
filter, then **Executive report** (a PDF in the dashboard's design plus CSV files).

**Send a finding on several networks to management (analyst):** on **Combinations**, search the code, tick the
across-report patterns, pick the networks and **Send to management**. One network opens a finding for that
organisation, several open a **case** with one sub-finding each.

**Decide a finding (management):** the bell shows it; open the review from **Findings**. **Approve** and name the
advisor (it goes straight to them), or **Reject** with the reason (it closes). Where the analyst drilled down, choose
the researcher's view or the analyst's view: either way the report covers exactly the devices drilled down to.

**Follow what is abused or compromised (analyst):** open **Abused or Compromised**; compare today with the usual on the
group tiles, then **Open the records** of a report, **Export CSV**, or make an analyst code from the view.

**Send an advisory to an organisation (advisor)**
1. Open the finding from the **Advisory portal**; its organisation and devices are already there.
2. Write the heading, **Description** and **Recommended Actions**, choose the **TLP**, then **Generate the report**.
3. **Mark as drafted**. Download the report, extract it, and mail the PDF and the devices CSV (two attachments, never
   the archive).
4. On **Findings**, **Mark as sent**: the sub-finding closes, then its case once every sub-finding is closed.

**Add a colleague**
- They sign up themselves, where sign-up is open: **Create an account**, with an authenticator app. Every
  administrator is told in the bell (*"... asks for an account"*); one approves them in **Admin → Users** with a role,
  or refuses. Until then, signing in answers as for a wrong password. The page never says that a name or e-mail address is already taken. A sign-up with a name or e-mail address that
  already has an account makes no account; the bell says so and leads to **Admin → Sign-up conflicts**, which lists
  each one of the last 7 days. If it was a real person, invite them.
- Or an administrator invites them: **Admin → Users → Add a person** makes a one-time sign-up link (their role, 72
  hours). It works even when sign-up on the sign-in page is closed.

---

## 1. Signing in

![The sign-in page](media/screens/00-login.png)

The card turns over between **Sign in** and **Create an account** (and **Back**). After sign-in the view dives into the
globe and your Overview opens (or the page your link asked for); reduced motion skips this. The sign-in pages show no
logo, picture or tab icon, and no name unless an administrator set one ([Sign-in page name](#sign-in-page-name)).

### First time on a new installation
The first visit shows only **Let's get started**: it asks for the one-time setup code from the server (`cat
data/setup_code` in the platform folder), then creates the first administrator and links an authenticator app with a
QR code. Keep the recovery codes somewhere safe and offline. This works whether sign-up on the sign-in page is open or
closed (`REGISTRATION`).

### Getting an account
Choose **Create an account**, fill in your full name, organisation, email, country, a user name (2-40 letters,
digits, dot, dash or underscore, not starting with a dash) and a password, and scan the QR code with an authenticator
app. Your account waits until an administrator approves it and gives it a role.

With a **sign-up link** from an administrator, do the same; your account works as soon as you finish, with the role
chosen. A link works once, for 72 hours; a used, revoked or expired one says so: ask for a new one.

Passwords need at least 12 characters with upper and lower case letters, a digit and a symbol, and must not contain
your name or common words.

### On a phone, tablet or TV

The sign-in globe turns with a finger (pinch to zoom, tap to launch an attack) or a TV remote: the first arrow press
goes to **Sign in**, Up / Down move through the form, Up from the first item reaches the globe.

### With the keyboard only

Every page works without a mouse; a blue ring shows where you are. Chart legends are buttons: Tab to one and press
Enter to analyse it. On an hourly or 15-minute chart, choose a time with the **Left** and **Right** arrows (**Home**
and **End** for the first and last) and press **Enter**. A folded section opens with Enter on its heading.

**Shortcuts**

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

**Confirming it's you** opens a dialog with the focus in the code box (or on **Use your passkey**): type the code and
press **Enter**. **Escape** or **Cancel** stops the action. On **Unusual activity**, each card's actions (**Show the
devices**, **Confirm**, **Dismiss**, **Stop watching**) are ordinary buttons.

### Signing in
**Sign in** asks for your user name and password, then the 6-digit code from your authenticator app. Where the
administrators chose passkeys (Settings → General → **Sign-in check**), a **passkey** takes the place of the code once
you have registered yours (see [Your account and passkeys](#your-account-and-passkeys)). Tick **Stay signed in** on a
computer only you use (up to 5 days); otherwise the session ends when the browser closes, after an hour without use,
or after 12 hours. After 5 failed attempts the account waits 15 minutes.

**Page addresses.** `/` is the Overview, `/network-communications` the map and `/publicly-accessible-services` the
services page. Old links (`/services`, `/` with map filters) lead to the new addresses.

**Log out** (right-most in every header) ends your session and works only from Looking Glass's own pages.

**Looking Glass never sends you a link to sign in.** Open it only from your bookmark or the address your administrator
gave you; a message with a sign-in link is phishing, so report it.

### Forgot password
**Forgot password?** (right of the Sign in button) offers two ways:
- **Reset it yourself:** with a code from your authenticator app plus one of your recovery codes.
- **Ask an administrator:** the administrators are notified; one of them allows a reset in **Admin → Users**, and
  you then set a new password with your authenticator code. A request is shown to them for 7 days: if nobody has
  allowed it by then, ask again.

### Device-bound sessions

In Chrome on a Windows computer with a security chip (TPM), your session is tied to a key your browser keeps in that
chip. You do nothing; you stay signed in when the computer changes network, and a copied session is useless to anyone
else. Other browsers keep the usual protection. An administrator may require such a session for some roles; those
accounts then work only from such a browser.

### Your account and passkeys
**Your account** (in the menu of every page) shows your passkeys. A passkey is kept by your device (Windows Hello,
Touch ID or Face ID, your phone, or a security key); Looking Glass keeps only its public half, and a look-alike site
cannot use it.

- **Where the sign-in check is Passkey** (recommended for an internet installation), everyone signs in with a passkey.
  The first time, Looking Glass opens only Your account until you have registered **two** passkeys, so losing one
  device does not lock you out. You cannot remove a passkey if that leaves fewer than two.
- **Where it is Authenticator code** (recommended for an internal network) you sign in with your code, and may add a
  passkey to use instead when Looking Glass asks you to confirm.

Browsers allow passkeys only on a site opened by its **host name** (not `10.0.0.20`) over **HTTPS with a trusted
certificate**. Your account says when that is not the case.

**Adding a passkey:**
1. Open Looking Glass by its host name, sign in, and open **Your account**.
2. Type a name you will recognise, for example "Office laptop", and press **Add a passkey**.
3. Your browser asks where to keep it: **this computer** (Windows Hello, or Touch ID on a Mac), **a security key**
   (plug it in and touch it), or **a phone** (choose *Use a phone or tablet*, scan the code with the phone's camera
   and confirm; Bluetooth on, on both).
4. Confirm. The passkey appears in the list.

**Rename** a passkey or **Remove** one you no longer have; both ask you to confirm it's you first. Your bell tells you
when a passkey is added or removed (except your first two). Lost all your devices? An administrator uses **Reset
passkeys** on your account (Admin → Users); at your next sign-in you register new ones.

### Changing your password
**Your account → Password**: type your **Current password**, then the **New password** twice, and press **Change
password**. A password you used in your last five cannot be used again (also for **Forgot password?** and an expired
password). Your bell tells you when your password was changed. External accounts can change their own password too.

### Confirming it's you
Before a high-value action, Looking Glass asks you to confirm it's you: with a passkey where the sign-in check is
Passkey, otherwise with a fresh authenticator code (or a passkey, if you added one). One confirmation covers 10
minutes of these actions:

- downloading a complete or unmasked list;
- showing leaked accounts unmasked;
- tracing a leak;
- changing the constituency or the configuration;
- running the quarterly purge;
- generating or sending an advisory.

These ask **every time**: changing accounts, roles or sign-up links, turning on or changing a connector, adding or
removing a passkey, and changing the sign-in check. Each confirmation, and each failed one, is in the audit log; wrong
codes count towards the sign-in lock.

### Roles
| Role | Sees | Can |
|---|---|---|
| **External** | three pages only: network communications, publicly accessible / vulnerable services and Abused or Compromised, always masked | View only: no Demo switch, downloads, look-ups or copying; every other page is refused |
| **Analyst** | everything, unmasked | analyse, export CSV, look up Malpedia, switch Demo on |
| **Management** (managers, executives or team leads) | only the **management portal** (Executive, `/management`): aggregated figures, never individual addresses | filter, explain infections and vulnerabilities, download executive PDF reports. No other role can be given this portal (admins can preview it) |
| **Researcher/TI** (researcher or threat intelligence analyst) | only the **Definitions** page (no platforms or addresses) | define malware names Malpedia does not know and issues that are not CVEs, with references; add notes to CVEs; correct network names and types |
| **Advisor** | the **Advisory portal** and the findings management sends them | write each organisation's advisory, generate its report, mark it drafted and sent |
| **Auditor** | only the **Audit portal** (`/audit`) | read and export evidence for a period; never the platforms or any host data |
| **Admin** | everything | also Settings, accounts, roles, the Audit portal, and every portal; **Peace of mind** steps out of the operations |

Every role has an **Overview**. Researchers, management, analysts, advisors and admins also have the **Findings** page
(only the findings they take part in).

**Masking.** Masked roles see addresses as an opaque label (`Host 3f9a2c41b07e`) and networks as aliases ("Telco 1");
host names, organisations, accounts and e-mail addresses are hidden. What each masked role sees in a report's fields
and in text people write: [SECURITY.md, Report fields](SECURITY.md#report-fields-three-classes).

**Permanent roles.** Admin, Management, Researcher/TI, Advisor, Auditor and External cannot be removed or changed (no
Remove button, boxes locked). Some permissions belong to one role only: *definitions* (Researcher/TI), *advisory*
(Advisor), *audit* (Auditor), *management* (Management), *users* and *settings* (Admin). Custom roles take the
others (view, unmasked data, export, Malpedia, networks).

### Everything is recorded under your name

Every page's header names you by your full name, and the Overview says: *Everything you view, copy or export on
Looking Glass is recorded under your name.*

- **Copying is only through the copy buttons** (Copy JSON, Copy the addresses, the copy icons of Intel gathered, Copy
  the code). Text on the pages cannot be selected or dragged out, except in fields you type in. Each copy button
  records the copy **before** it copies: who, what, how many lines and addresses, which page, when. If it cannot be
  recorded, **nothing is copied** and the button says why.
- **Every copy and every downloaded file is sealed:** keyed fingerprints of the whole, of each line and of each address
  (a download also its SHA-256), never the text itself, so an auditor can trace a leaked list back (*Trace a leak*).
- **Every downloaded CSV says who downloaded it and when:** two columns at the end of every row, **Downloaded by** (your
  full name with your person code: `p-` and 20 letters and digits; never your sign-in name) and **Downloaded at**
  (UTC). A quarterly CSV carries its stamp under its first line.
- **How people are named.** Pages, the bell, PDFs and downloads name a person by full name, or by person code when
  none was registered (also for an account removed since); never by sign-in name. Only the Audit portal's audit trail, the user column of *Trace a leak*
  and the users table on the Admin page show sign-in names.

### The guided tour

Every page with a header has a **Tutorial** button (a question mark, before the bell and Log out). It lights up one
part of the page at a time, then the header's buttons. **Next** and **Back** (or the **Right** and **Left** arrows)
move through it; **Skip the tour** or **Escape** ends it. The first time you open a page, a small box offers **Take
the tour**, **Skip**, or **Don't show again** (for every page); your answer is kept for your account.

---

## 2. The intro page

![The intro page: yesterday at a glance](media/screens/10-overview.png)

Every role starts on its own **Overview** after signing in (the map is its own page, **Network communications**). The first time it greets you by your first name; after
that it picks one of thirty greetings. It uses the full name, never the user name, so sign-up refuses a full name equal
to the user name.

![Every role has its own Overview](media/screens/11-overview-roles.png)

**Your pages** lists exactly what your role opens, in titled groups: the platforms, your work (Findings, Combinations,
the Advisory portal, Executive, Definitions) and administration (Admin, Audit, Settings).

Roles that see the platforms (analysts, admins and external accounts) also get the report day on the Overview: the
figures, the activity, the mix of attack types, every monitored report and the **Glossary** tab. At the top right:
the **bell** (see [Notifications](#notifications-the-bell)), **Tutorial** and **Log out**. **Display** quality (Auto /
Full / Lite, see section 6) is set under Filters on either platform.

![Every monitored report on the intro page, and the busiest time in local time too](media/screens/12-overview-reports.png)

**Special reports.** Shadowserver sometimes shares a one-off **Special Report**, dated the day it was shared, often
with a placeholder time (00:00). Looking Glass loads it but keeps it **out of the replay, the day's totals and the
Executive 7-day comparison**. A **Special reports** card lists each one.

The **Glossary** tab explains every term and Shadowserver report, with links to Shadowserver's own pages. The
**Overview** button in every header brings you back.

## 3. Reported network communications (the map)

![Reported network communications](media/screens/20-comms-map.png)

- **Top bar:** the day's figures (events yesterday, replayed so far, source hosts, reports, hosts in several
  reports, critical). Every figure opens an analysis. The clocks show the replay time and the current time (UTC).
- **Map:** every connection of the day with the active filters, plus the live replay: an arc for each event as it
  happens. Hover to see what it is; click to analyse it.
- **Filters** (left): attack type, report, severity, infection, affected city, target country, source and destination
  network, tag, port and protocol. Networks are grouped by company. Analysts and admins also get **Beacon**: the
  beacons Looking Glass decoded that day, each as its kind and system (for example *CLogin check-in, Windows*) with
  how many records carry it; picking one limits the map, stream, Intel and figures to those records. A newly loaded
  day's beacons are decoded in the background, usually within a minute or two.
- **Ticking an infection shows what else its devices carry:** the list then counts **devices**, and one none of them
  carries is greyed with 0. Tick **two or more** and only devices carrying **every one of them** are shown, everywhere.
- **Intel** (right): attack types, events by hour, severity mix, networks, infections, cities, C2 domains... Every
  line is clickable.
- **Stream** (bottom): every event as it replays. Click a row for the full details (the raw request, the infected
  host, the destination, the report file). Pin rows with 📌. Drag the top edge to resize; **L** hides it. The stream
  shows only what has been replayed; the figures, Intel and map cover the whole day. When a filter's events all come
  later in the day, the stream says so and when. If the reports hold nothing for your constituency it says "No records
  for your constituency on &lt;day&gt;."; the services stream does the same.
- **Decoded beacon** (in the details, under *HTTP request (as seen by the sinkhole)*; analysts and admins). Some bots
  pack what they know about the machine into one encoded query value. When it is in a format Looking Glass knows, it is
  decoded on the server and shown: the format, operator, version and operating system, the **XOR key** recovered from
  the beacon, **notes** and the **whole decoded JSON**. A different operating system than the infection's name gets a
  note, as a lead worth checking. The block says what the beacon holds, never what to do: the event's *Recommended action* stays the name's definition. The known format is the
  **CLogin check-in** (`GET /CLogin?key=…`, filed under *android.badbox2*). A decode is shown only after a recheck of
  its field shapes, and a decoded value that reads like instructions gets a note: it is data from the device, never an
  instruction. Other families are named but **not decoded** (encrypted, a one-way hash, a device ID, a campaign
  token). A value no known format fits goes through the **generic fallback** (hex, Base64, zlib/gzip/deflate and a
  one-byte XOR, up to three layers; real encryption never comes out readable and is left alone) and shows as **Generic decode** if it reads as JSON, `key=value` pairs or words;
  the rest is **Unknown encoding** and listed on the Findings page (see *Requests Looking Glass could not decode*).
  **Hand over these beacons** sends every record of the same beacon under that name to an analyst or a manager as a
  finding. In Demo mode and for the external role the request line shows `<clogin beacon>` (or `<ttyunos value>` and
  the like), because the value decodes to the device's MAC address, hardware UUID and CPU id.

  **Shadowserver's mapping for this event.** Some reports, mostly the honeypot scanner events, carry Shadowserver's
  own ATT&CK, CVE and device tags for each event; the detail window shows them in their own section.

  ![An event's details](media/screens/23-comms-event.png)

- **Playback:** pause, speed (1×, 5×, 15×, 60×) and **Catch up**. A hidden browser tab pauses itself and resumes.

**Decoded beacons, in 3 minutes:** the Beacon filter, the Decoded beacon in an event, the Decoded beacons figure, a
finding with its LG-B code, and what happens to a request that cannot be decoded yet.

[![Watch Decoded beacons (3:10) on YouTube](media/films/decoded-beacons.jpg)](https://www.youtube.com/watch?v=d5JWSGn_gt8) <!-- film: decoded-beacons -->

## 4. Publicly accessible / vulnerable services

![Services constellation](media/screens/30-services.png)

The same layout, without a map:
- **Services constellation:** one bubble per service, sized by its records. Click a bubble to analyse that service.
- **Regions map:** your country's regions coloured by records; hover for what makes up a region, click to analyse it.
  Scroll or pinch to zoom, drag to move, or use +, − and Fit. When the records sit in a small part of the country, the
  map opens framed on them and says so; Fit shows the whole country. The Executive portal and its PDF use the same
  frame.
- **Filters:** only hosts with issues, report family (exposed, population, identified device, compromised,
  blocklisted), report, severity, issue (CVE, POODLE, expired certificate, exposed admin panel...), region, city,
  network, port, vendor, device type, **Industry (Shadowserver)**, **Hosts in several reports** and **Hosts with
  multiple issues**. Their counts follow the other filters.
- **Sectors and industries:** a record's sector is the type of its network, set per network in Settings (**Sectors
  (network type)**). Shadowserver's own sector column is shown beside it as **Industry (Shadowserver)**, never mixed (own list in an analysis, own filter menu right after Device type, own line in a record's details)
  in; rows without it read "Not given".
- **Intel and stream** as on the map, with the report's definition in every record's details.
- **Certificate and TLS** (a record's details): the certificate's expiry (and whether it had expired when scanned),
  whether it is self-signed, passed Shadowserver's validity check and is trusted by browsers, and whether SSLv3 is
  still on and TLS 1.3 is supported. The ones to act on are marked. Researchers see them without dates and without the
  browser's reason, which can name the host.

![The regions view](media/screens/31-services-view-kenya-regions.png)

## 5. Analysis and follow-up

![An analysis](media/screens/21-comms-insight.png)

Clicking any figure, bubble, region, chart line or row opens the **analysis**: key findings, charts, breakdowns and
the hosts to follow up first, ranked by reasons such as "10 issues · critical · 5 reports". Each tile has
**Details ›** with the list behind it and **Download CSV** (all rows; analysts and admins). Clicking inside the
analysis narrows it; **Filter the view** applies that selection to the whole platform. **Hosts in several reports**
and **Hosts with multiple issues** compare each host across all its reports of the day.

### How lists, shares and counts read

The same rules hold on every page, PDF and CSV, for every role:

- **A cut list says so** ("Top 8 of 23 networks"), also in its PDF and CSV. Rings and bars are drawn of the real
  total: what the rows leave out is their **Other** part. Short lists (regions, sectors, report families, severities,
  attack types) are never cut: every one is listed. A CSV that says it is complete holds every row; filter menus list every value.
- **A PDF prints text whole** (a quarterly report's **Read me** notes too): long cells in full, long rows continued on the next page, long words broken. Nothing
  ends in "..." or points to the CSV for the rest.
- **Shares never mislead.** A part with records never reads "0%" but "<1%" (or "<0.1%"); a part never reads "100%"
  but ">99%" (or ">99.9%"). Shares round half up, so a page and its PDF agree.
- **What is not counted is said beside the figures.** The **Unknown network** and **Unknown region** rows are records
  without a network or region: listed, never counted as one, with a line saying how many. On the services page a record
  without an address is not a host.
- **A row is counted once.** A country file and a network file of the same day carry the same rows. Rows dated outside
  the days a file can be shown on, or without a time, are shown on no day; the page says how many.
- **One spelling for each region and network.** Regions are spelled as the map names them, with the administrator's
  region matches applied ("NAIROBI" and "Nairobi" are one row); a region name that is the country itself is "Unknown
  region". Networks are counted by company; names differing only in spaces or case are one organisation. In masked
  views each network missing from the network list has its own alias ("Unlisted network" and a short tag).

**Decoded beacons** (analysts and admins): **Details ›** lists each beacon kind with its **Status** (*Decoded*;
*Encoded, cannot be decoded*; *Encoded, not decoded yet*; *Not encoded*), its operators, versions, records and devices. Researchers and Demo mode do not get it.

**Explaining names** (analysts and admins; permission *malpedia*): **Explain the names** on host lists with infections
looks up each infection once (the researchers' definitions, Malpedia with a token, MISP Galaxy, MITRE ATT&CK) and adds
*What it is* and *Source* columns; the CSV gets *What it is*, *Description and references*, *Source* (with the licence)
and *Also described by*. A host's own analysis looks up all its infections at once; **Look up** in an event's details
explains one name. Without a Malpedia token these still work from the researchers' definitions, the built-in
knowledge base and the offline copies (`manage/fetch_offline_names.py`), else "No definition yet".

![The Definitions page (Researcher/TI role)](media/screens/61-definitions.png)

**The Research page.** The page with the definitions, Intel gathered, the Organisational patterns card, the
researchers' notes and the network names is called **Research** in the header; its address is still `/definitions`.

**Definitions for names no source knows** (researchers write definitions; administrators open it with the
**Definitions** button on the intro page, the map, the services platform and Settings): the **Definitions** page
(`/definitions`). The **Definition / sources** column shows which sources know each name. Names no source (Malpedia, MISP Galaxy, MITRE ATT&CK) matches are under **No source knows**; names new
reports bring in are under **New, not checked yet** and are checked with Malpedia every 30 minutes (or at once with
**Look up names**). Activities such as scanning are not malware and are left out. **Define** opens an editor, with the
other sources' text and licence above the form (**Add as reference** copies a link):

- **Name in Malpedia** (optional): if Malpedia lists the malware under another name, use **Find in Malpedia** and pick
  the family (for example `lumma-stealer-beacon` → `win.lumma`). Threat actors (such as `tick`) are found automatically
  (search `actor:tick`).
- **Title, type and a plain description**, and **References (evidence)**: at least one `http(s)` link to supporting
  research.

Everyone then sees the definition first (badge *Looking Glass definition*, with references, author and date) in the
stream, host lists, analysis, CSV and PDFs. A researcher's definition is never overwritten by a source. Every change
is in the audit log. Site definitions are in `data/definitions.json` (kept on upgrades, in backups); the shipped ones
in `data/infections.json` and `data/issues.json`.

**One card per name, every source side by side** (also in the advisories' **Technical Details**). In order: the researchers' definition, **Malpedia** (with a token),
**MISP Galaxy** and **MITRE ATT&CK** (Looking Glass keeps a copy of the last two). Names match by name or alternative name, ignoring case; only entries with a description count; activities, general labels and old software are never matched. The first that knows the name is the
headline; **Also described by** lists the others. When none knows it, the card says **No source knows this name** and
explains it from the reports. Licences: Malpedia **CC BY-NC-SA 3.0**; MISP Botnet and Tool clusters CC0 1.0 / BSD
2-Clause; ATT&CK carries MITRE's notice (© The MITRE Corporation, reproduced and distributed with its permission).

**References in the PDFs.** Every PDF (analysis, combination, Executive, advisory) ends with a **References** section:
numbered links per name, then the **Shadowserver reports** it draws on. All is ordered by criticality (CRITICAL, HIGH,
MEDIUM, LOW, INFO, then NOT RATED): a CVE by NVD's CVSS severity (one CISA lists as actively exploited is flagged
**Actively exploited** and comes first in its level); an infection or issue by the highest severity Shadowserver gave
its records; a report by the severity Shadowserver gives that report type.

**The severity map** (Definitions page, permission *definitions*) lists every infection and issue with its criticality
and source: **Rated by Shadowserver**, **Not rated** or **Rated by researchers**. A researcher rates a name with the
picker in its row (Critical, High, Medium, Low or Info) or takes the rating back; the PDFs flag it **Researcher/TI
rating**. Each change is audited (`severity_rated`). Shadowserver's ratings are never changed: when it later rates a name, its level is used and the researcher's is shown as replaced. CVEs are rated by CVSS
and are not on the map. Ratings are in `data/name_ratings.json` (no host, address or count).

**The advisory's preview** carries "PREVIEW · NOT FOR DISTRIBUTION · name · date and time · reference" on every page
and a faint watermark, so a screenshot shows who took it. The generated report carries none of it.

**Keeping the copies current.** The installer downloads the first copies and schedules a weekly refresh (Mondays
04:17). A download that is invalid, too small or under 70% of the copy in use is refused; the old copy stays and the
reason is logged. The line above the Definitions table shows each copy's entries, download date, ATT&CK version and the
last refresh; administrators (permission *settings*) have **Refresh sources** (at most once an hour). Scheduling and
files: [OPERATIONS.md](OPERATIONS.md#reference-data). From the command line:

```
manage/fetch_offline_names.py            # download (skipped if the copy is less than 7 days old)
manage/fetch_offline_names.py --status   # what is installed, when it was downloaded, the versions
manage/fetch_offline_names.py --force    # download now (only what changed since the last download)
manage/fetch_offline_names.py --full     # download everything in full
```

**MITRE ATT&CK techniques.** Cards, documents and the Definitions page show the techniques a name, report or CVE stands
for, with how sure that is (PDFs show only **Observed** or **Possible**):

| Certainty | Example |
|---|---|
| **Observed** (the report saw it) | a device that contacted a sinkholed C2 server over HTTP: *T1071.001 Web Protocols* |
| **Known for this malware** | the techniques MITRE links to the matching ATT&CK Software entry, with the groups MITRE says use it |
| **Possible** (an exposure an attacker could use) | an open DNS resolver: *T1498.002*; an open RDP service: *T1133, T1021* |
| **CVEs** | the techniques MITRE's Center for Threat-Informed Defense (CTID) maps to CISA KEV vulnerabilities (Mappings Explorer, Apache 2.0) |

Every Shadowserver report has a **mapping**, *suggested* on arrival by a shipped rule table (`data/attack_rules.json`)
until a researcher reviews it. **Looking Glass asks: which MITRE ATT&CK techniques fit these reports?** (Definitions
page) lists reports to look at (*please check*, *suggested*, *not mapped yet*). **Confirm** accepts the suggestion;
**Change** offers 5 to 10 fitting techniques, then a search of all of ATT&CK; choose several, or **No ATT&CK technique
fits**, with an optional note. **Confirm all N** (on *Suggested*) and **Use recommended for all N** (on *Please check*)
work on a whole tab after a list of what will change. A reviewed mapping is never replaced by a suggestion; it goes back to *please check* only when
Shadowserver changes the report's type or description, or MITRE retires one of its techniques. **Shadowserver tagged N events of this report with** shows the techniques Shadowserver gave the events: a check, never a change.

Every technique carries MITRE's short definition and up to three MITRE mitigations (**What it is and how to defend**).
The advisory's **MITRE ATT&CK techniques** section gives each technique's ID, name, tactic and certainty; **What it is
(MITRE)**; **Why it is in this advisory (Looking Glass)**; **How to defend (MITRE mitigations)**; and the
attack.mitre.org link. **Only reviewed mappings go to recipients**: the advisor confirms or removes each *suggested*
one, and until all are decided the server refuses to generate the report. PDFs and CSVs name their ATT&CK version
(*MITRE ATT&CK v18*) and are never rewritten.

**Intel gathered** (button on every infection and issue): what the reports carry for that name, as **name › report ›
what comes with it there**:

- infections: the C2 domains contacted, DNS lookups, TLS server names, URLs, user agents, request patterns and the
  usernames tried by brute-force bots;
- issues: the other CVEs on the same hosts, tags, products, certificate names and fingerprints;
- **Combinations**: the exact sets that occur together on one record (for example *iot + router-os + winbox*), with
  records, share, devices and how many devices **repeat** it (↻). A combination many devices keep repeating is a
  pattern, not a one-off;
- every value shows records, share and devices, and can be copied (one value, one set, or a whole card).

Researchers never see the hosts, and addresses inside URLs and banners are masked. **Decoded beacons:** Intel gathered
lists **Beacon format**, **Beacon operator**, **Beacon version** and **Beacon OS** (family only), each with records and
devices. The XOR key is new in every check-in, so it is no indicator. A researcher sees a value only when 5 or more
devices carry it; the rest of the beacon (MAC address, hardware UUID, CPU id, memory) is never shown to researchers,
and the *URL* card reads `<clogin beacon>`.

**Looking Glass asks: can you look into this?** The card at the top of the Definitions page lists matches:
- the same indicator under two names (one family under two names, or shared infrastructure);
- the same indicator in two reports for one name;
- an infection's C2 domain that is also the certificate name of a service in the constituency;
- **Beacon vs name**: decoded beacons whose operating system contradicts their name (for researchers once 5 or more
  devices carry it, for analysts and admins at once);
- **Unusual activity**: a network and report, or two reports together, well above its own normal on the latest day;
  **Explore** opens its chart and numbers.

Each match shows its kind, the indicator (with copy), **where Looking Glass saw it** and what it saw, in words; the
conclusions are the researcher's. Values common to everything (stock browser user agents, "/", usernames such as
*root*) are never raised. **Explore** works out every name and report of the match over **only the records that carry
the indicator**; **Side by side** gives each place a column; open one place, or **All of** *name*. Devices are counted,
never listed.

**Across reports** (first in the report rail when a name is in two or more reports): **combinations across reports**
(exactly what each device seen in more than one report carried in each, with the number of devices), the **reports
seeing the same devices** and the **indicators in more than one report**. Names and counts only, from 1 device. A
certificate's or web page's hash, an SSH host key and free text such as a banner need 5 devices, because one can point
at a single host. Addresses, host names, MAC addresses and serial numbers are never shown to anyone who does not see
hosts. **In every other category** shows the same devices in the services reports; each has **one code** and **Move to
notes** (the external role and demo mode see no code).

The Intel window shows combinations as a **List** or a **Matrix**; **Focus** (click a value) dims everything that does
not carry it, **search** (`/`) works across all cards, `[` and `]` switch report, and Esc clears the search, then the
focus, then closes. *Devices* counts distinct devices, never shown.

**Notes.** Every row of both tables has a **Notes** button beside Define. A note is saved at once, dated and signed,
shown on every card of that name and in the PDFs as **Notes shared by Researcher/TI: *full name* (*date*)**. Notes are
kept in `data/notes.json`, never replaced by an update, and removed by the author or an administrator; both are
audited. For a CVE the button reads *Add context*: your organisation's remarks beside NVD's description. A CVE's title
comes from CISA's name, else its issuer's title, else its description's first sentence.

### Combination codes, the combination search and findings

The researcher names what was found, management decides it matters, the analyst pulls exactly those devices, and the
advisor writes the advisory management approved. Who does what and the life of a finding are drawn in
[Use case scenarios: Who does what](USE_CASES.md#3-who-does-what); two walk-throughs are in
[Use case scenarios: a needle through the haystack](USE_CASES.md).

**Combination codes.** Every combination in Intel gathered carries a code: **`LG-C-…`** (one exact combination in one
report), **`LG-X-…`** (a cross-report pattern) and **`LG-B-…`** (decoded beacons under a name). A code carries no
address; click it to copy. A beacon code is worked on in *Findings*, not on the Combinations page.

**Ticking a CVE.** On an analyst code's page, a CVE or issue under *CVEs and issues* can be ticked like a combination: it becomes a code of exactly this selection's devices that carry it.

![CVEs ticked on an analyst code's page](media/screens/94-cve-tick.png)

**Attaching codes to a note.** The Notes window's **Combinations for this note** takes **Move to notes** from Intel
gathered, or a pasted code from another note or colleague (LG-C, LG-X, LG-B, or a pattern LG-O, LG-XO, LG-AB, LG-KP),
checked before it is attached. Tick **Track as a finding** to send the note to a manager; without it, the note is only
shared. The note's codes are printed with it on every card and in the PDFs.

**The buttons, per role.** Every finding is on the **Findings** page (`/findings`) with a number (#1, #2…) and a
status, and goes to the person named (see [Findings, cases and who holds them](#findings-cases-and-who-holds-them)).
No address is ever shown there. Any finding takes replies (text and codes) from everyone who works on it.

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

**The combination search (analysts).** The **Combinations** page (`/combinations`) is for roles that see addresses and
may export:
1. Paste the code and **Look up**: what it stands for, the name, the report(s), and the researchers' notes.
2. Choose where to look: **the report day** (the default: exactly the devices the researcher counted), **the days in
   memory**, or **a date range of the stored history** (up to 31 days, one day at a time). A device counts on a day
   when it carried the whole combination that day.
3. The result: key figures (devices, records, repeating, on several days, in other reports, networks, regions, cities,
   peak hour); a **map** of the regions coloured by devices; networks, cities, activity by hour, device types and
   ports; **the busiest devices** (address, network, region, city, records, last seen, that day's **infections**,
   **issues** and **CVEs**, other reports and **Other days**); and **across reports**, each pattern with its own
   `LG-X` code. For a **pattern code** (`LG-O`, `LG-XO`, `LG-AB`, `LG-KP`) the analysis **across every category** runs
   on its own, with the organisations to tick. A **Known pattern** (`LG-KP`) counts every device carrying every item of
   its set, in any network. Each infection, CVE or issue and across-report pattern has a **Send this one** tick: tick
   what the report should carry, then the organisations it is for (none ticked: the whole pattern).
4. **Download PDF + CSV (ZIP)**. The PDF (Executive report design) holds the overview, key findings, region map, the
   devices with their addresses, across reports, the explanations of the name and of every CVE with references, the
   researchers' notes, and an **Impact** section as in an advisory. Two CSVs with fixed column names: one row per
   record, one per device (`ports` the selection's own ports, `all_ports_and_services` every port open that day). The
   devices CSV, the file an advisory sends, also has a column per value the pattern analysis groups by (certificate
   SHA-256, subject and issuer, JARM, HASSH, SSH and server software, page hash, usernames and passwords tried, SSH
   client, request pattern). An expired search (after an hour) is run again, then downloaded.
5. **A report for one network provider**: choose it in **Report for** next to the download button, or click the network
   in the *Networks* card. The PDF and both CSVs then cover only that provider.
6. **Send to management** (when the devices turn up in other reports, the download waits for this): tick the
   across-report patterns, write a title and a comment, name the manager, and **pick the networks**. No network: an
   overview, and the advisor picks the organisations later. One network: a finding for that organisation. Several: a
   **case** with one sub-finding per organisation, each decided on its own. Under **every category for these devices**
   you can also tick **infections** and **CVEs and issues**; management sees names and counts, never an address.
7. **Management decides** on the review page. What you ticked is the drill-down: the report and advisory cover exactly
   those devices, whichever view is approved:
   - **Use the researcher's view:** those devices, with the combination's own analysis and nothing added;
   - **Use the analyst's view:** those devices, with your ticked patterns, infections and CVEs/issues added;
   - **Reject and close**, with the reason.

   With nothing ticked, management approves the whole combination or rejects it. **What the Researcher/TI is saying**
   lists the researchers' finding and notes. The Executive view on the review page keeps its **Infections & attacks** /
   **Exposure & vulnerabilities** switch; a platform with none of the drill-down's devices is greyed out.

"Exactly" means the record carries these indicators and no other indicator of the kinds compared (C2 domain, DNS
lookup, TLS name, user agent and tags; for services, the associated tags and CVEs). The search is off in Demo mode, can
be downloaded for an hour by the analyst who ran it, and is in the audit log.

![Issues on the services platform](media/screens/32-services-insight.png)

**Issues explained** (services; permission *malpedia*). **Explain issues** looks CVEs up in the NIST National
Vulnerability Database (description, CVSS, weakness, references), CISA's Known Exploited Vulnerabilities catalog
(**actively exploited**, date added, ransomware use, required action) and FIRST EPSS (probability of exploitation in
the next 30 days). Issues that are not CVEs (Exposed admin panel, Expired certificate, POODLE...) are never looked up: they use their definition
and references. A progress window shows each step (the look-up continues if you close it): CVE.org records at once,
NVD's analysis in the background within minutes. **Explain the names** uses the same window.

**Network names and types** (Definitions page, researchers and admins; permission *networks*; Settings shows them
read-only). Correct a network's company name, type (sector) and note; the change is marked reviewed and never
overwritten by automatic look-ups. Types come from PeeringDB's categories and the company name; if a sector is missing,
**Add a type** (kept in `data/network_types.json`, offered everywhere). The Records column counts each network's
records on the day the map shows, before the constituency.

**Reports (PDF + CSV).** Every list behind an analysis figure has **Download report (PDF + CSV)** next to **Download
CSV** (permission *export*): a ZIP with the PDF and the complete list as CSV. The PDF has a cover block (report day,
selection, constituency, who generated it and when), an **executive summary**, key figures, **priorities**,
**breakdowns** with charts, the Shadowserver report definitions, and the explained **infections and categories** or
**issues** (actively exploited CVEs first, each with CVSS, EPSS, CISA KEV status and required action). In Demo mode the
PDF is masked like the page. Each download is in the audit log (`report_pdf`). A CSV cell that would start a formula
(`=`, `+`, `-`, `@`) gets a leading apostrophe.

### Findings, cases and who holds them

![A case with one sub-finding per organisation](media/screens/70-findings-case.png)

**Every hand-over names a person**, and **findings are channels**: only the people a finding has passed through (and
administrators) see it. A researcher who answers an analyst's request with a code follows it on, through management's
decision and the advisory. A finding closes once every organisation in it has its advisory sent; a case closes once all
its sub-findings are closed. Every step is in the finding's history and the audit log.

**Send to: who is offered.** Looking Glass offers the active accounts that do that job:

| List | Who is offered |
|---|---|
| A manager | accounts whose role holds the *management* permission |
| A researcher | accounts whose role holds the *definitions* permission |
| An analyst | accounts whose role holds both *unmasked* and *export* |
| An advisor | accounts whose role holds the *advisory* permission |

Administrators are in every list, except one with Peace of mind on. A custom role is offered when it holds the list's
permissions. The server checks the person every time something is sent, and refuses an administrator in Peace of
mind, an account whose role does not do that job, a disabled account and an unknown person code (HTTP 403); the audit
log records **Recipient refused**.

**Requests Looking Glass could not decode** (analysts and admins, below the findings): encoded request values in the
days in memory that no known format or the generic fallback decodes, and those of a known family not decoded yet,
with their *Known family*. Encrypted values, hashes, IDs and tokens are not listed. A family is one request shape,
with its C2 hosts, names, reports, days, records and devices (counted, never listed). **What would be sent** shows the
exact request lines. Nothing goes to the Looking Glass creator until an administrator approves it:

| Button | What happens |
|---|---|
| **Ask to send to the Looking Glass creator** (analyst or admin, with the reason) | every administrator's bell says *A decoding request waits for your approval* |
| **Approve sending / Do not approve** (administrators, after checking the lines) | a refusal's reason is shown to the analyst, who can ask again. An approval covers exactly the lines on screen; if new ones arrived, it asks to be reloaded |
| **Send to the Looking Glass creator** (once approved) | downloads the *decoding request*: a JSON file of the family's HTTP requests (up to 5), each with its infection name, no host, address, user agent or count. Only the undecoded value is kept: other parameters read `<value>`, any address `<address>`. Confirm your organisation's rules (TLP) allow sharing it; the download is audited as an export |
| **Mark as sent** | after you open the private report on the separate **HTTP Requests Decoding** repository, title it *Decoding request* and paste the file's contents. Looking Glass sends nothing itself |
| **Not a beacon** | puts away a session token, an ID or the like (*Sent or put away*, with who asked, approved and sent); **Reopen** brings it back |

![A finding with the day it was reported, its devices in the latest report and its time to act](media/screens/92-finding-watch.png)

**Time to act.** A finding nobody is acting on yet (new, with management, back with the researcher, or with the
analyst) closes on its own `FINDING_ACT_DAYS` days (30 unless set in `.env`; `0` turns it off) after its devices were
last seen; while the latest report still shows them, the clock starts again. A finding approved by management, with
the advisor, or with an advisory not yet sent never closes this way, and every finding has at least
`FINDING_GRACE_DAYS` (7) days from the day it was opened. Its history then says *Time to act expired*; everyone in its
channel sees it in the bell.

**The review.** Management's final look at a combination the analyst sent: what the researcher says, what the analyst
ticked, and the drill-down, the whole combination and the analyst's view as the Executive portal shows them, each on
the day its records were reported.

![A review: the drill-down and the views as the Executive portal shows them](media/screens/93-review-drilldown.png)

**The page is a ticket tree.** A case shows its sub-findings beneath it, one per organisation; closed ones fold into
their own group. The **state pill** says where each one stands and who holds it (*With management · Efua Owusu*). The
filters at the top count each state; **Open** and **All** switch between work in progress and everything.

## Abused or Compromised (analysts)

![Abused or Compromised: each group today against the usual](media/screens/90-abused-compromised.png)

Shadowserver sends **Intelligence** reports beside the two platforms: compromised systems and victims, malicious
content hosted in the constituency, block-listed or targeted addresses, leaked accounts and attacker infrastructure.
The **Abused or Compromised** page (`/intelligence`) is for analysts and administrators, and for external accounts in
a masked view (no free text, no ransomware victims report, no downloads, host look-ups or accounts); it is closed in
Demo mode.

- **Group tiles:** today's records in each group against the median of the 7 days before, with the 8 days as bars.
  While files are still coming in, the page says "still arriving: N of the usual M reports".
- **One card per report received**, with today against the usual. **Open the records** shows a day's records with
  filters on that report's own fields and a search over every field.

![A report's records, laid out like the platforms' analysis window](media/screens/91-abused-records.png)

- **An address** opens what else that host carries: the week's other Intelligence reports and the services categories.
- **Export CSV** downloads every record of the view (audited).
- **Leaked accounts** (Compromised Account) are masked until you choose **Show the accounts** (audited).
- **Make an analyst code** from a view: its devices go to the researcher you choose.
- **Not received this week** lists the reports that did not arrive, with the likely reason. Reports without an IP
  address (Compromised Account, Ransomware Victim, Sandbox-DNS) reach a CSIRT through a domain filter: ask Shadowserver
  to add the constituency's domains.

Hosts outside the constituency (Settings) are left out. Management sees the totals per group and their 7 days on the
Executive portal, never a host.

## Unusual activity (analysts)

**Unusual activity** (`/unusual`, for analysts and administrators) lists what is well above its normal on the latest
report day: a network and report, a report over the whole constituency, or two reports together. It answers *what
changed*, not *what something is*.

**How the normal is worked out.** For each thread Looking Glass takes the number of devices on each of the last 28
report days; the normal is the middle value. A thread is suggested only when it is at least twice its normal, clearly
outside its usual spread, and 10 devices or more. Two reports together need their devices in both at least twice as
often as chance. Days a report did not arrive are left out.

**Each card** says it in words, for example *AS64514 Lakeside, Sinkhole HTTP: 48 devices, normally about 11 (4.4x).*,
with the thread's chart (the latest day in red, the normal dashed).

- **Show the devices**: the addresses behind the card on that day.
- **Open on the map** / **Open on the services platform**: the platform filtered to that report and network.
- **Confirm**: give it a name your team uses. It moves to **Watched by your team**; when it jumps again its card says
  *Growing again today*. **Stop watching** ends that.
- **Dismiss**: the thread stays quiet for 30 days, unless it doubles.

**It learns from your team.** Each report has its own bar: every Dismiss raises it a step, every Confirm lowers it,
never below three quarters or above twice the starting bar, and the card says why. Confirm, Dismiss and Stop watching
are audited. The count runs every hour on its own, follows the constituency and keeps counts only. Researchers see the
same suggestions, without devices, in **Looking Glass asks** on the Definitions page; management sees **Unusual this
week** on the Executive portal.

## Organisational patterns (analysts and researchers)

Hosts that carry the very same set of issues on one report day form a pattern: their infection names, one item for
each services report they are in, and the CVE ids in their records. Sets 70% the same or more are grouped with the
largest. A pattern keeps the same code (`LG-O-` and 8 characters) on every day and in every report, so it is one
finding updated day by day, never a new one each day; it closes after 7 quiet days and opens again if it comes back.
What a researcher sees, and the known limits: [SECURITY.md](SECURITY.md#organisational-patterns-what-a-researcher-sees-and-known-limits).

**Abnormal issue counts.** One address with 5 or more infection names, seen in 12 or more hours of a day with a
different source port on 80% or more of its events. Often many devices behind one address (a carrier, a campus); not
proven. It is listed on its own, with its full set (infections plus services issues and CVEs). With the hours and
ports but only 3 or 4 names it is labelled **Raised issue count** and stays a host (`HOSTPAT_SHARED_NAMES`, 5, and
`HOSTPAT_POSSIBLE_NAMES`, 3, in CONFIGURATION.md).

**Who sees what.** Analysts and administrators see everything, including each abnormal address, each pattern's hosts and
networks, and patterns seen at 2 or more networks. Researchers see counts only, never an address: a pattern shows its
items, its total and a count for each network with 5 or more of its hosts (the rest is "other networks"); every count
under 5 reads "fewer than 5", and the list of issues to tick shows only issues 5 or more devices carry. On the
**Cross-organisation patterns** and **Abnormal issue counts** tabs there is no such floor: every organisation is named
with its exact count, even 1. Advisors, auditors and external accounts do not open patterns or Looking Glass asks.

**Where you see them.** The **Organisational patterns** card is on the Definitions page for researchers and on the
Unusual activity page for analysts (administrators see both). Opening a pattern lists its items with tick boxes:
nothing ticked shows the whole pattern, ticks narrow it to the hosts carrying all ticked items. Its figures are tabs:

- **Looking Glass asks:** **Indicators** (Intel gathered's indicators seen today for two names, or in two reports of
  one name) and **Organisational patterns** (pairs of issues seen together on far more hosts than chance; see
  below). **Every kind** shows both. Ten are shown; **Show the other** lists the rest.
- **Organisational patterns:** patterns that belong to ONE organisation, one row per pattern and organisation (never
  one row over several): code, issues grouped as **Infections**, **Issues** and **CVEs**, hosts, and **Organisations
  affected** ("Name (AS number)" and count). An organisation gets a row when 5 or more of the pattern's hosts are in it.
  A pattern whose exact set is on 5 or more hosts in each of 2 or more organisations is on **Cross-organisation
  patterns** instead (with fewer hosts elsewhere, on both). Analysts also see the days seen and **New today**,
  **Growing** or **Known**.
- **Known patterns:** pairs of issues that travel together day after day. Opening one shows, per issue, the analysis on
  the pattern's hosts (combinations, values and their `LG-C` codes, **Move to notes**), **Across reports** and
  **Organisations**.
- **Abnormal issue counts:** one row per combination: the full set seen on abnormal addresses, the exact number of
  addresses carrying it, even 1, and **Organisations affected**. A row opens the combination in Intel gathered (its
  `LG-AB-` key, **Move to notes**); ticking values gives an `LG-C-` or `LG-X-` code. Analysts see each address with its
  network, names, hours, share of events from a different source port and days, labelled **Abnormal issue count**.
- **Cross-organisation patterns:** the same exact set (no more, no fewer) matched in 2 or more organisations: code,
  issues, and **Organisations affected** with their own host counts. Rows are grouped (sets with an infection, then
  issues, then CVEs only), most organisations first. The search box finds a row by its code, whole or in part. In every
  pattern window **Across reports** lists every combination and set of reports, even on 1 or 2 hosts: names and counts
  only. **Drill down into** an organisation (click it in the rail) opens the window on its hosts; **‹ The whole
  pattern** goes back. A researcher sees an organisation's part of a Known pattern only from 5 hosts.

**The pattern's hosts (analysts).** **Open the pattern** shows the hosts that carry exactly its set; **Close the
pattern** closes it. Analysts see the host table for the latest day (Host IP, Events, Infections / categories, City,
ASN, First seen, Last seen, grouped by network; **Every network** picks one), and the **Abnormal issue count** and
**Raised issue count** pills also show in the map's **Most active source hosts** table.

**A pattern in the analysis window (analysts).** Analysts open a pattern window
from the pattern tiles of the map's All events window, of Services' **The whole day** window and of Abused or
Compromised: **The whole pattern**, **Across reports** and one button per infection, issue, CVE and organisation, with
**Download CSV**, **Download report (PDF + CSV)**, **Explain the names** and **Make analyst code** for the section
shown.

**Downloads.** Lists have **Download this list (CSV)** (the tab you are on), **Download the counts (CSV)** (an open pattern's
counts) and **Download the hosts (CSV)** (analysts); each is audited. Researchers never see the host table; none of it
shows in demo mode.

**On the map.** The whole day's panel on Network communications (nothing selected) has three more figures,
**Organisational patterns**, **Abnormal issue counts** and **Cross-organisation patterns**; each opens the card on its own tab.

**Make analyst code (analysts).** From the host table of the latest day (not an earlier day, not over 5,000
hosts), or from ticked rows of the Abnormal issue counts tab (1 to 5,000 addresses), **Make analyst code** passes
exactly those hosts to a researcher as an `LG-A-` code and a finding; the page never sends an address. The researcher
replies with a combination code, which you search **within the selection**.

**Cross-organisation code (LG-XO).** A cross-organisation match has the code `LG-XO-` (8 characters) and a Known pattern `LG-KP-`
(10); **Move to notes** attaches them, and **Show in Executive** then opens the hosts carrying every issue.
A pattern's own code (**LG-O**, **LG-XO** or **LG-AB**) pasted on the Combinations page finds exactly the devices whose whole set equals the
pattern's, on the report day, the days in memory or up to 31 days of stored history; such a search goes to management
**for the advisory**, with no **Send to management as a finding** box.

**On the finding.** A finding made from a pattern shows a closed
panel **Organisational pattern LG-O-…** with the counts as researchers see them (every count under 5 as "fewer than
5"); auditors and external accounts see no panel.

**The advisory.** When the pattern has 5 or more hosts in 2 or more other networks, a
new advisory's Description starts with "This pattern is also seen at other networks." (the advisor may remove it).

**Looking Glass asks.** Looking Glass looks at every pair of issues that 5 or more hosts carry together on a report
day and asks about a pair when:

1. It is at least 5 times as common as chance (the hosts that would carry both if the issues were unrelated), with a
   statistical test keeping false alarms under 1 in 100 over the day.
2. It is well above its own usual: today's host count against the median of its last 28 days. A pair needs 7 days of
   history first. When its count has been the same every day, it is asked about only if today's count would happen
   less than 1 time in 100 around that usual (taken as at least 1).
3. Asks are ranked by how far above their usual they are, for example "Seen together on 41 hosts; 3 expected. Up from a
   usual 4. 80% in one network."

Always important, asked once when new and again only when well above its usual: an infection and a CVE on the same
host, a CVE on CISA's known exploited list, abnormal issue counts, and a pattern at 2 or more networks. Researchers and
management see the same asks as counts only (every count 5 or more, no network named).

**Indicators in the asks.** Management sees an indicator
only as its kind ("An indicator (C2 domain)") and how many names and reports, never the indicator itself.

**Where the asks are.** Looking Glass asks are on the research page (Definitions) and on Unusual activity, in the
patterns card's asks tab. The Overview has no asks card, for any role.

## Management portal (Executive)

![The Executive portal](media/screens/40-executive-comms.png)

Accounts with the **management** role open straight into the **Executive** portal (`/management`); admins reach it with
**Executive** on the intro page and in the top bar. It has two views:

- **Infections & attacks** (network communications): affected devices, infections, devices with several infections,
  devices seen by more than one report, regions, networks, sectors, attack types and the countries infected devices
  connect to.
- **Exposure & vulnerabilities** (services): internet-facing hosts, hosts with an issue, hosts with **actively
  exploited** vulnerabilities (CISA KEV), critical CVEs, exposed services, regions, sectors and industries.

**Sectors (network type)** are set per network in Settings (Network names & types), the same on every page, PDF and
CSV; a network without a type counts as Unknown. On the exposure view (never mixed into the sectors), Shadowserver's own sector column has its own
card, **Industry (Shadowserver)**. A device seen in two regions or in networks of two types counts in each, so parts
can add up to more than the whole; the cards say so.

![The Executive portal's Reports card: every report, ranked by devices](media/screens/42-executive-reports.png)

Every figure is aggregated: no address, host name or host list is ever sent. Choose a **report day** and the filters
at the top, or click any bar, slice or region to focus every chart on it; the chips show what is focused and **Reset
all** clears it. Click an infection or an issue to have it **explained** (for CVEs: CISA KEV with the required action,
CVSS, EPSS and the official records); **Explain all** looks up the top names. **Executive report** downloads a ZIP: a
PDF of exactly what is on screen (key figures, activity, regions with cities, sectors, top infections or issues, deeper
insight, explanations), plus CSV files with every combination behind the top findings (the dashboard shows the top 10,
the CSVs all). **Click a combination** to focus the whole portal, and the executive report, on exactly those devices
or hosts; the chip at the top, or ×, undoes it. **Demo** replaces network names with aliases.

### The 7-day baseline

![The 7-day baseline and how changes are graded](media/screens/40-executive-comms-baseline.png)

Every figure is compared with its own average over the **7 days before the report day**. The figure tiles, the **7-day
baseline** card and every row of **Top infections** / **Top issues** show a trend line, the 7-day average and a grade;
the **key findings** explain it in words and name every flagged infection or issue. Any filter or clicked combination
gets its own baseline in about a second. The executive report has a **7-day baseline** page and a `seven-day-trend`
CSV.

**How changes are graded:** change = (today − 7-day average) ÷ 7-day average:

| Grade | Change | What it means |
|---|---|---|
| Normal (grey) | within ±10% | the usual day-to-day change; also when numbers are too small to read anything into (under 20, or fewer than 10 apart) |
| Slight rise / Slight drop (blue) | 10% to 25% | a small change: keep an eye on it |
| Caution (amber) | 25% to 50% up | clearly above the usual level: look into it today |
| Danger (red) | 50% or more up, or new this week (20 or more) | extreme: investigate now |
| Clear drop (green) | 25% to 50% down | clearly below the usual level: often clean-up working |
| Unusual drop / Went quiet (amber) | 50% or more down, or none today (after 10 or more a day) | check before reading it as good news: a takedown, a sinkhole change or a report that did not arrive |

The management role has this portal, its Overview and the Findings it decides: it cannot see the platforms, lists,
Settings or Definitions, and the permission cannot be given to any other role.

### Unusual this week

The **Unusual this week** card shows, for each day of the week, how many networks and reports were well above their
own normal, and the strongest of the latest day in words, for the whole constituency whatever the filters. Analysts
confirm or dismiss them (see Unusual activity).

## Advisories (the advisor)

[![Watch From finding to advisory (5:32) on YouTube](media/films/finding-to-advisory.jpg)](https://www.youtube.com/watch?v=BUv13KMQSEM) <!-- film: finding-to-advisory -->

![The advisor's dashboard](media/screens/74-advisor-dashboard.png)

The **advisor** role turns approved findings into advisories for the organisations concerned. Its **Advisory portal**
(`/advisory`) shows **Waiting**, **In progress** (drafts and advisories marked drafted), **Sent** (and the
recipients), **Findings** (open and closed), **Days to send** (on average, from management's decision) and charts of
sent per recipient, per month and the impacts carried.

**One advisory per organisation.** Open a finding and its organisation is already chosen, with its IP addresses, picked
by the organisation's network numbers (ASNs) kept on the finding. If none are left in the finding's records the
advisory is refused rather than made about anyone else's devices. The finding shows the reports they appear in, what
the devices are (*Seen as*), their CVEs and weaknesses (*issues*), the infections they call sinkholes as, **Other
days**, and the **impact** of each report.

**Never from a blank page.** The advisor writes only a description and the actions to take. The report brings:
- **INSIGHTS** (only when **Add insights** is ticked; a new advisory starts without it): the analyst's report on this
  organisation's devices (pattern across reports, networks, regions, cities, busiest devices).
- **TECHNICAL DETAILS:** every weakness and tag defined, with references. Always included.
- **REFERENCES:** the Shadowserver report pages for each report involved. Always included.

![Writing the advisory: TLP, heading, Description, Recommended Actions](media/screens/72-advisory.png)

**Writing it:**
1. Choose the **TLP** (see below); TLP:AMBER unless you choose otherwise.
2. Write the **heading**, the title on the first page. Left empty, it reads *"<your CSIRT> Security Advisory"*.
3. Write the **Description** (what was found and what it means) and the **Recommended Actions**, with the **B**, **•
   List** and **1. List** buttons. A preview shows the result. Changing a MITRE ATT&CK technique keeps what you typed.
4. **Generate the report.** Generating again replaces it: there is only ever one download.
5. **Mark as drafted** when it is ready to go out.

If you change the heading, subject, TLP, Description or Recommended Actions after generating, the report is marked
**out of date** and cannot be marked as drafted or sent until you generate it again. Putting the text back as it was
makes it current again.

**The report** opens with the **ADVISORY** pages (devices, impact, description, actions), then **INSIGHTS**,
**TECHNICAL DETAILS** and **REFERENCES**. It is signed by your CSIRT (name and logo from Settings), never by a person
(who wrote it is in the audit log; the advisory history names each person by full name or person code), carries no internal code and no researcher's note, and every page shows the TLP.

**How the PDF looks** is the advisor's choice for each advisory, beside **Add insights**: **The PDF's look**
(*Designed*, dark pages, or *Plain*, white pages for printing; the TLP label keeps its colour) and **The name at the
top of its pages** (*Looking Glass*, *the organisation's name*, or *no name*). A new advisory starts with the designed
look and Looking Glass. Changing the look, the name or **Add insights** marks a generated report out of date. Each
change is in the history and audit log.

![The advisory report, signed by the CSIRT](media/screens/73-advisory-report.png)

**What goes to the organisation.** The download is one archive, named `CSIRT_organisation_title_yyyymmdd`. Extract it
and mail its two files as attachments: the **PDF** and the **devices CSV**. Never send the archive itself: a zipped
attachment from outside looks like phishing. **Export JSON** is for your own tools and is not in the archive.

**Mark as sent** on the Findings page once it has gone out. The organisation's sub-finding closes, then its case when
every sub-finding is closed. If two people change the same advisory at once, the second change is refused with
"changed meanwhile": open the advisory again, then make the change. A sent advisory stays sent.

### TLP: how far an advisory may travel

The Traffic Light Protocol 2.0 (FIRST) is chosen on the advisory page and explained there and on the Definitions page.

| Level | Who may receive it |
|---|---|
| **TLP:RED** | the named recipients only, in the meeting or exchange it was given in |
| **TLP:AMBER+STRICT** | the recipient's own organisation only, those who need to know |
| **TLP:AMBER** | the recipient's organisation **and its clients** who need to know: the default, since an advisory lists the organisation's addresses |
| **TLP:GREEN** | peers and partners in the recipient's community, not published |
| **TLP:CLEAR** | anyone; may be published |

## Notifications (the bell)

Every role has a **bell** in its header. It counts what changed in the findings you take part in: a finding sent to
you, a decision, a reply, an advisory sent. Click one to go straight to it. **Clear all** clears your own list only.
With Peace of mind on, an administrator gets no findings notifications. Management, advisors and administrators also
get one alert when a quarter's reports are ready ([Quarterly reports](#quarterly-reports)). Everyone's bell says when a
passkey is added to or removed from their own account.

Administrators' bells also carry platform alerts: a report run that had problems, in the pipeline's own words (a report
refused, failed, quarantined or not downloaded, or the mailbox unreadable, for example *the mail server's certificate
has expired*); **The last report run has something to check** (for example CSV files whose name is not a report file
name, or a file sent again under the same name and loaded again); and, every day while it lasts, that the mail server's
certificate is not checked (Settings → Workers → **Check the mail server's certificate**). Among the others:

- **A sign-up used a name or e-mail address that already has an account**: no account was made; leads to **Admin →
  Sign-up conflicts** ([Administration](#8-administration)).
- **Report types arrive that Looking Glass does not use yet**: a report type that reached the pipeline in the last 7
  days and is loaded, but that no page reads (for example one left out by `EXCLUDE_COLLECTIONS` or `MONGO_COLLECTIONS`
  in `.env`). It names each type, its files and why. Nothing is lost; the alert returns only when another type joins.
- **Domain (TLD) reports that Looking Glass does not load yet**: Shadowserver's reports about the domain names under
  your country's top-level domain. The pipeline keeps them and a later update loads them; nothing needs to be done. CSV files without a report file name are counted in the same alert. It
  leads to **Settings → Workers → Reports not loaded** ([Workers](#workers-the-database-pipeline)).

## Quarterly reports

Once a quarter has ended (on the next quarter's 3rd day, a little after midnight UTC), Looking Glass counts it:
records and unique addresses per month, report, network, region and sector; infections and actively exploited CVEs;
findings, cases and management's decisions (one per organisation of a case); advisories and their follow-up. Counts
only: no report names an address. Every report says **VALID** (every accuracy check passed) or **NOT VALID** at the
top. Sectors are the network types; Shadowserver's own sector column has its own table, **Industry (Shadowserver)**.
Records without a network are the last row, **Unknown network**; records without an address are counted apart; a row
in both a country and a network file is counted once. A report made before an update keeps what it said; **Make it
again** counts it with the current rules.

| Who | Where | What they download |
|---|---|---|
| Management | Executive portal, **Quarterly reports** at the bottom | the management report (PDF): the quarter at a glance, reports and networks, regions, sectors, infections and CISA KEV, cases and management's decisions (reason and date, no person's name), advisories in summary, retention dates and accuracy checks; and its summary (CSV) |
| Advisors | advisory portal, **Quarterly reports** below the portal | the advisor report (PDF): advisories per month and their impacts, each organisation with its open cases and how many named devices were still seen afterwards, the top issues and CVEs per network; and three CSVs (networks and reports, organisations and follow-up, every issue and CVE per network) |
| Administrators | Settings → **Quarterly** | only the purge CSV, each report's accuracy checks, the purge's status and switch, and **Make it again**; not the management or advisor reports |

Each role downloads only its own files. An administrator who opens the Executive or advisory portal sees where each
quarter stands, with the note "Quarterly reports are for management only" (or "for advisors only"). Researchers,
analysts, auditors and external accounts do not get the quarterly reports. Every list keeps the past quarters.

**Counted for your constituency.** The reports count only hosts in the constituency (Settings → Constituency), and
each says so ("Counted for: the whole country", or "Counted for: 3 networks and 1 address range (the constituency set
in Settings)"). A comparison with a quarter counted for another constituency says so; after changing the constituency,
**Make it again**. The purge figures in Settings → Quarterly cover all networks in the database.

**Download your copy in time.** If Looking Glass cannot be reached (for example while it restarts), a download tries once more, then says "The download did not finish ... Try again."; a card that cannot reach it offers **Retry**. The quarterly purge is off until an administrator turns it on in Settings → Quarterly;
while off, no report rows are deleted and the bell and reports say so. Once on, the bell says until when: the 15th
working day (Monday to Friday) after the quarter. On the next working day the pipeline deletes the raw report rows
older than 31 days, so the platforms can no longer show those days. The quarterly reports stay, and findings, cases and
advisories are never deleted. Each download is recorded under your name; a CSV carries who downloaded it and when on its
second line.

## 6. Demo mode and public screens

![Demo mode](media/screens/26-comms-demo.png)

**Demo** in the top bar masks the data while it keeps playing: IP addresses lose their 1st and 3rd parts, network names
become stable aliases ("Telco 1", "Bank 2"), host names disappear. Masking happens on the server, so hidden values
never reach the browser. External accounts are always masked; `PUBLIC_DEMO=1` masks everyone. While masked, filters
accept only the aliases and opaque host references, so a viewer cannot find out whether a real network or host is in
the data.

For a TV or wall screen: sign in with an external account, tick **Stay signed in**, and open the platform full screen.
The display adapts to weaker devices by itself (`?perf=lite` forces the light mode).

## 7. Settings (administrators)

![Settings](media/screens/60-settings.png)

**Settings** (gear on the intro page, or the button in the top bar):
- **Continent and country:** any country or territory. The services platform shows its regions (or the whole country
  as one area where the map data has none). Below the map, **Regions in the reports and on the map** lists each region
  name in yesterday's reports as Shadowserver spells it; a name the map does not know gets a suggestion: **Use** it,
  choose another region, or say it is the country itself. Each choice is audited.
- **Time zone:** the zone your team reads times in (starts at the country's usual zone; UTC can always be chosen).
  Days and times stay UTC as in Shadowserver's reports; Looking Glass **also** shows each time in this zone ("12:15:41
  UTC (15:15:41 Nairobi time)"), with daylight saving. See `TIMEZONE` in
  [CONFIGURATION.md](CONFIGURATION.md#country-and-constituency-also-on-the-settings-page).
- **Start of work:** when your team starts work, in the time zone above. Yesterday's report day is then ready **one
  hour before**, for every role at once, once every report received on each of the 7 days before is in (a report with
  fewer records than usual does not hold the day). **If yesterday's reports are late:** **Wait** (the default) keeps
  the previous day, at most until work starts; **Switch on time** changes day at the ready time. Both say which
  reports are missing, and a report arriving later is added to the day. The line under it says when the next day is
  ready and whether the server's clock is right (more than 2 minutes off is reported here and in the administrators'
  bell; Looking Glass never changes the clock). **Off**, the first hour, turns it off. See
  `OPS_START` in [CONFIGURATION.md](CONFIGURATION.md#country-and-constituency-also-on-the-settings-page).
- **Constituency:** **Whole country**, or **Only selected networks and address ranges**. Every part of Looking Glass
  follows it (platforms, Executive portal, findings, advisories, combinations, research pages, exports and quarterly
  reports, each saying "Counted for: …"); only the quarterly purge works on the whole database. Networks and blocks are
  chosen in the **Constituent** column of **Network names & types** (below).
- **Organisation:** your CSIRT's name and logo (PNG or JPEG), which sign the advisories. **Choose a logo** opens a
  sizing step: the advisory's 2:1 logo frame, **Trim empty margins**, a size slider, dragging (or arrow keys), a
  background for see-through parts, and previews. It recommends about 464 × 232 pixels and shrinks the logo to at most
  40 KB in your browser; nothing is sent until you save.

**Apply settings** saves and applies at once for everyone. Settings lists the **network names and types** read-only;
correct them on the Definitions page (**Edit on the Definitions page**).

**Choosing the constituency.** The **Constituent** column has a drop-down on every network: **Not in**, **The whole
network** (every address of its AS number) or **Some address blocks** (only the blocks you tick). **Some address
blocks** opens the network's row: every /24 block with records yesterday, busiest first, after the blocks already
chosen, each with its record count and a tick box. A chosen block stays chosen until you untick it. **Add a block**
takes an unlisted block (for example 192.0.2.0/24, or a single address for its /24). The first 50 are shown; **Show all
N blocks** shows the rest, and the search box finds one. **Close** folds the row ("3 of 120 blocks chosen").

Under the table, **Other address ranges** holds ranges of no listed network, one per row (add in the box, remove with
×): a single address or a block such as 198.51.100.0/22. Choosing a network or adding a range switches the card to
**Only selected networks and address ranges**. Nothing is looked up outside Looking Glass. **Apply settings** saves
whole networks as AS numbers, and ticked blocks and other ranges as address ranges. Accounts without the Settings
permission see the choices in words.

The list holds every network in the reports. One not looked up yet is **Not reviewed**: type its name and type
yourself, or press **Look up all** (administrators and researchers), which looks up every unnamed network, ten at a
time, about 30 seconds per ten (networks not reached wait for the next look-up), saving its finds as not reviewed
for you to check and Save. A look-up never changes a reviewed network. **Identify networks** (top of the list) names
and types every unidentified network from PeeringDB and RIPEstat (only AS numbers are sent), with a progress window;
failed look-ups are retried.

### The header menus

Header buttons beside the two platforms are grouped: **Monitor** (Network communications, Publicly accessible
services, Abused or Compromised, Unusual activity), **Research** (the Definitions page), **Reports** (Advisory,
Executive), **Investigate** (Combinations), **Findings**, **Your account** and **Settings**, the gear, which holds the
administration pages (Settings, Security, Admin, Audit portal), then **Log out**, last. A menu lists only the pages
your role opens, and a menu with one page left is that page's plain button. On the Overview the header has no page
buttons: its **Your pages** cards offer each page. The two platforms' headers have the same gear.

### Security page (administrators)

**Security** (in the gear menu, or its card on the Overview) holds the sign-in check, the sign-in page name, the
password policy, the code check and the service files. Only administrators open it.

### Sign-in check

**Security → Sign-in check** chooses how people sign in and confirm high-value actions: **Passkey** (recommended for a
site on the internet) or **Authenticator code** (recommended for an internal network). Pick one and press **Save the
sign-in check**; it asks you to confirm every time. Passkeys can be chosen only on the site's host name over HTTPS,
once you have registered your own two; the card says why when you cannot yet. With passkeys chosen, each person
registers two at their next sign-in ([Your account and passkeys](#your-account-and-passkeys)). The card says where the
choice comes from: this page, the installation's default (passkeys only for a public installation with Caddy in front
for a domain), or `SIGNIN_CHECK` in `.env`, which wins over the page. If nobody can register a passkey (for example
people reach the site by an IP address), set `SIGNIN_CHECK=code` in `.env` and run `deploy/reload.sh`. Every change is
audited.

### Sign-in page name

**Security → Sign-in page name** is the one name the sign-in pages show, in the browser tab ("Sign in · your name") and
above the card, to everyone. It is empty by default, and then the pages show only "Sign in": nothing an internet
scanner can match to your organisation. That is safer for an internet site; on an internal network a short name helps.
It is separate from the organisation's name (Settings → Organisation), which only the advisories carry. Type the name,
or clear it, and press **Save the sign-in page name**; at most 120 characters, without `<` or `>`. Saving asks you to
confirm it's you when your sign-in is not recent, and is audited.

### Password policy

**Security → Password policy**: tick **Make passwords expire**, set how many days a password lasts, and **Save the
policy** (with your own password). **Every account then chooses a new password at its next sign-in**, and again
whenever its password is older than that. **Require every account to change its password at next sign-in** does the
same at any moment, for example after a suspected leak. The card shows how many accounts must choose a new password,
and when every account was last asked and by whom. An expired password is replaced at sign-in, before the platform
opens (not by the expired one); the person's other sessions end. NIST SP 800-63B advises against forced periodic
changes without a sign of exposure; some audits still require them. The choice is the installation's.

### Code check

**Security → Code check** lists the code files that differ from the release or that the release does not ship, each
with its SHA-256, and what you can do with each (keep it as yours, or mark it not ours to be moved to quarantine).
**Mark all N compiled files to move** marks every compiled Python file at once, with your password. Marked files wait
in a box above the list until the command it gives is run on the server (the dry run first). Details:
[OPERATIONS.md, the code check](OPERATIONS.md#the-code-check-security--code-check).

### Workers (the database pipeline)

The **Workers** tab of Settings holds the pipeline's own settings, so its `.env` need not be edited. It is **locked**:
**Edit** asks for *your own* sign-in password and unlocks it for 10 minutes, in this session only; **Save the
settings** locks it again. A save is a **request**: the web app never writes the pipeline's files; the pipeline checks
it again and applies it at the start of its next run (within about 30 minutes; how:
[CONFIGURATION.md](CONFIGURATION.md#the-database-pipeline-from-the-platform)). The tab shows what is **waiting for the
pipeline's next run** and what it **applied** or **refused**. A wrong password counts like a failed sign-in; every
unlock, change (old → new value) and result is audited. Mailbox and database **passwords are never shown or changed
here**: they stay in the pipeline's `.env`, set by the installer. Every value must be one line, with no control
characters.

**Changes that make the pipeline less strict also need the server**: turning the sender check down (Block → Record
only → Off), changing the expected signer, turning the mail server's certificate check off, going back from the
Shadowserver API to e-mail, loosening an unzip limit, keeping the quarantine's files for fewer days, saving a new
Shadowserver API key and releasing a held-back report. The tab marks them **waits for confirmation on the server** and
shows the command, which someone with server access runs on the pipeline's account, in the pipeline's folder:

```bash
./confirm_request.sh <id>
```

The next run applies it; the audit log records who requested and who confirmed it. Unconfirmed, it is refused after 7
days. Stricter settings, folders and performance need no confirmation.

- **Getting the reports:** *By e-mail* or *Shadowserver report API* (with the API key below; save the key first). Every
  run fetches only what is new; if your choice cannot be used and the other way is set up, that run uses the other way
  and its log says why. *Days back per run* applies to both (7 when never set).
- **Sender check (DKIM)**, for reports by e-mail: *Check the sender of every report* verifies each e-mail's signature
  against the sender's public key from DNS and records the result (Audit portal → Sender check). *Block reports that do
  not pass* also holds back a report not validly signed by the *Expected signer* (`shadowserver.org`) until an
  administrator releases it. Start with blocking off: a footer or forwarding rule on the way breaks a genuine signature
  too. An e-mail **neither validly signed by the expected signer nor sent From its domain** is not a Shadowserver
  report: it is quarantined whatever the blocking setting, no report is taken from it and its links are never fetched.
  A report sent From `shadowserver.org` but re-signed by another domain is treated like any report that did not pass.
  *Days the quarantine keeps files* (`QUARANTINE_KEEP_DAYS`, 10 unless set otherwise) applies to **every** quarantined
  e-mail; a held-back report not released by then can no longer be released here, and a release confirmed on the server
  is never purged before the run takes it. A shorter time waits for confirmation on the server; a longer one does not.
- **Sender check, last 7 days:** per day, how many report e-mails passed, did not pass or could not be checked (days
  without mail, or whose e-mails could not be checked, do not count), and what each failure usually means (for example
  *the body was changed after it was signed*: a gateway or forwarding rule, so deliver Shadowserver's mail unmodified).
  When every e-mail passed on each of the 7 days and blocking is off, the card offers a button that ticks blocking
  (save to apply). If the newest e-mails could not be checked at all, the card and the bell say **the check is not
  working**: neither this server's DNS nor the HTTPS resolvers (`MAIL_AUTH_DNS_SERVERS`) answered the look-up of
  Shadowserver's signing key (a TXT record).
- **E-mail settings:** mailbox folder (or Gmail label), messages per fetch, the mail server's certificate check, the
  timeout. Keep **Check the mail server's certificate** on. Switch it off only for a mail server that has always used
  its own (self-signed) certificate, or briefly while an expired certificate is renewed: while it is off, someone on
  the network path could pretend to be the mail server, read the mailbox password and hand over forged reports, so keep
  **Block reports that do not pass** on meanwhile. The administrators' bell says so every day. Switching it back on
  needs no confirmation.
- **Loading performance:** loader processes, records per insert, download threads.
- **Unzip limits:** the largest unpacked size, compression ratio and file count, and the disk space kept free.
- **Shadowserver report API:** paste the API key and secret. **Check with Shadowserver and save** asks Shadowserver
  first (is the key accepted, which report lists may it fetch) and saves only if it accepts; afterwards the page says
  only that they are set and when last checked, never the values. **Check with Shadowserver now** checks them again.
- **Reports held back by the sender check:** each held-back e-mail with its report files **by their Shadowserver
  names**, why it was held back and what that usually means. A file not named like a Shadowserver report is flagged:
  check that e-mail first. Tick the reports (or **Select all**), then **Process selected** (after your password); one
  confirmation on the server lets them all through at the next run. Process only reports you know are genuine. A
  report that *cannot be released* (reserved attachment names, or no files left in quarantine) says so and has no tick.
- **Reports not loaded:** every report file the pipeline keeps but does not load, grouped by kind and report type. Two
  kinds: **Domain (TLD) reports** (*.xx domain (TLD) report*, file names with the country code and `_tld`), which stay
  in the pipeline's folders until a later update loads them: nothing to do; and **Not a report file name**: any other
  CSV the file-name rule does not take; rename it to a report file name, or remove it once checked. **Download the list
  (CSV)** gives one row per file (audited); it reads names and sizes only, never content, and never changes the
  pipeline's folders.

**Settings → Task monitor, Report pipeline** says when the last run finished and whether it had problems. **Rows read**
accounts for every row (new, already stored, repeated, not stored, not written); **What went wrong** lists each
problem that made the run fail and **To check** what loaded but needs a look, in the same words as the bell
([Notifications](#notifications-the-bell)). When the pipeline runs on another computer, the tab says so and its
settings stay in its own `.env`.

### Quarterly (reports and the purge)

**The quarterly purge** card is at the top. The purge is **off** until an administrator turns it on ("The quarterly
purge is off on this installation: no report rows are deleted."); the card then shows what it would do once on: the
purge day, the cutoff and the rows it would delete (counted by the newest VALID quarterly report). **Turn on the
quarterly purge** shows exactly what will be deleted and when, and asks for your sign-in password; once on, the card
says "On since <day>, confirmed by <full name>." with the next purge's day and rows. **Turn off the quarterly purge** is
there while it is on. While it is off and a VALID report exists, administrators get one bell alert per quarter. What is
deleted, what is kept, the checks and the alerts: [OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge).

Below it: where the quarter stands, then every kept quarter with its purge CSV, **VALID** or **NOT VALID**, its
accuracy checks, its purge as it stands and the purge's result once the pipeline has run it. **Make it again** counts
an ended quarter again (for example after a NOT VALID run); click twice to confirm. It offers only ended quarters of
the last four that have report rows and were not purged. The timing of the purge cannot be changed:
[OPERATIONS.md](OPERATIONS.md#the-quarterly-report-and-the-purge) explains the cycle and what to do when a report is
NOT VALID.

### Update

**Settings → Update** shows the release installed now. **Check for an update** looks for a newer release on GitHub;
when there is one, **Update to v…** appears. Updating asks you to confirm every time, then makes a backup, fetches the
release, checks that the maintainer signed it, installs it, restarts Looking Glass and checks that it answers. If a
step after the code moved fails, the release you had is put back. Only a signed release newer than the installed one
is installed; each run is audited.

**Verify against the signed release** compares every code file with the release the maintainer signed on GitHub and
shows drift (a file changed or added on this server). It changes nothing, and run by this installation's own copy it
is not proof for a server someone else already controls.

A small helper does the work, as the installation's own user, never as root. Until it is installed the tab shows the
command: `deploy/update_helper.sh install` in the platform folder (it asks for sudo). A folder not installed from a
release is not updated from here. Updating by hand: [INSTALLATION.md](INSTALLATION.md#updating).

## 8. Administration

![Admin: users](media/screens/50-admin-users.png)

**Admin** in the top bar (administrators):
- **Users:** approve accounts waiting for approval with a role, change roles (**Role**, which never removes the last
  administrator), **Disable** or **Enable**, reset an authenticator, allow a password reset, end someone's sessions,
  delete. **Disable** signs the person out at once; their data and history stay. **Enable** gives the account back its
  earlier status. **All / Active / Pending approval / Disabled** above the table shows one status, with counts. You
  cannot remove the last administrator or your own account. The bell announces sign-ups (*"N people are waiting for
  your approval"*). An account waiting for approval whose e-mail address belongs to a disabled or deleted account is
  marked, and **Approve** asks before it goes ahead (it may be the same person again; the audit log says it was
  approved anyway). Deleting an account keeps its e-mail address only as a keyed hash, never the address, for `DELETED_EMAIL_KEEP_MONTHS`
  months (default 24), so a new sign-up with it makes no account ([SECURITY.md](SECURITY.md)).
- **Users → Add a person:** a one-time sign-up link (any role but administrator or auditor, who sign up on the sign-in
  page and are approved here). Choose the role (and, if you like, their name for the list), **Make a sign-up link** and
  copy it (shown once; the copy is recorded, never the link). Send it by your organisation's usual secure channel.
  They set their own password and authenticator. The link works once, for 72 hours (`INVITE_HOURS`), even when sign-up
  on the sign-in page is closed; open links are listed with **Revoke**. Making, using and revoking a link are audited.
- **Admin → Sign-up conflicts:** its own tab, next to *Locked sign-ins*, with the count of the last 7 days on it. It
  lists the sign-ups of the last 7 days that used a sign-in name or an e-mail address that already has an account,
  newest first: the time (UTC), the full name, e-mail address and sign-in name typed, why no account was made (*The
  sign-in name already has an account* or *The e-mail address already has an account*), and the state of the account it
  matched (*Active*, *Disabled*, *Deleted*, or *Not recorded*). The visitor saw the same pages as for any sign-up, so
  the sign-in page never tells anyone which names are taken. If one is a real person, give them a sign-up link (**Add a
  person**). Many in a short time can mean someone is trying out names. Administrators only (permission *users*).
- **Roles & permissions:** the permissions of each role, and custom roles.
- **Peace of mind** (just for you): steps you out of the day-to-day work. The two platforms, Findings, Definitions,
  Combinations and the Executive and Advisory portals close for you, and no findings notification comes in. You keep
  Admin, the Audit portal, Settings and the Overview. It changes only your own account; each switch is audited. While it
  is on, nobody can send you a finding (you are in no "Send to" list, and the server refuses one sent anyway). It
  cannot be switched on while findings wait on you: the page names each by number and title and asks you to hand them
  on first (Findings); the audit log records **Peace of mind refused**.

![With Peace of mind on: Admin, Settings and the Overview](media/screens/56-peace-of-mind.png)

### The Audit portal (`/audit`)

For the **Auditor** role and administrators (permission *audit*); **read only**. The **period** at the top (7 days, 30
days, 90 days, 12 months, or any two dates, in UTC) applies to every tab.

- **Overview:** key figures (sign-ins, failed sign-ins and failure rate, lockouts, privileged changes, exports,
  sign-ins outside working hours), sign-ins per day and hour, events by kind, failed sign-ins by address, exports by
  person, recent privileged changes, and the **control checks** LG-01 to LG-15: automated checks of Looking Glass's own
  controls, **mapped to the NIST SP 800-53 Rev. 5 (Release 5.2.0) controls** they support, by official title (for
  example LG-01 → IA-2(1), IA-2(2); LG-06 → AC-7; LG-10 → AU-9, AU-9(3); LG-11 → AU-11). LG numbers are Looking Glass's
  own. Each check also lists the **CIS Critical Security Controls v8.1 safeguards** that CIS's official mapping relates
  to its NIST controls (**LG → NIST → CIS**, for example LG-09 → AU-3 → 8.5 *Collect Detailed Audit Logs*,
  Equivalent), as CIS publishes them, with a separate badge that gives **Looking Glass's own reading**: **backed**
  (the check produces evidence for the safeguard on this system, now, and meets CIS's figure), **not backed** (the
  check does not look at its subject) or **related**. The CIS Controls are a map, not a requirement, and CIS issues no
  certificate for them; they are © Center for Internet Security, Inc., cited unchanged under CC BY-NC-ND 4.0. Each
  check gives evidence and **no pass or fail**. Click a check for the records behind it. Summary:
  [SECURITY.md, Admin page](SECURITY.md#admin-page-admin-button-in-the-top-bar); the pairs are in `platform/control_map.py`.

  ![Control checks: NIST controls, CIS's safeguards as published, and Looking Glass's own reading beside each](media/screens/57-audit-cis.png)
- **One tab per kind of event:** Authentication, Accounts and access, Sessions, Configuration changes, Data access and
  exports, Workflow, and System and self-test. Each has its count, a search, *Alerts only*, *Include self-test events*
  and **Export CSV**, which holds exactly what the tab shows (**every event (CSV)** below holds everything). Self-test
  events (`lg-selftest-` and `lg-test-` accounts, which sign-up refuses) are hidden until *Include self-test events*
  is ticked (a real person's action is never hidden this way). **Data access and exports** holds every export and every **view of host-level data**: who, when, from
  where and what (every filter), hosts by reference, never address. The same view again within 10 minutes is logged
  once; every download is logged. `DATA_ACCESS_LOG=0` in `.env` turns view logging off; downloads are always logged.
- **Copies:** every copy made with a copy button, recorded before it was copied: who, what, how many lines and
  addresses, which page, when, and its seal's reference (S-…); never the copied text. Also every leak traced.
- **Trace a leak:** text or a file found outside Looking Glass (a pasted list, a CSV, a ZIP) is matched against the
  seals of every copy and download: who, when, what, and how closely; a file inside a ZIP matches even renamed and
  zipped again. The input is fingerprinted in memory and thrown away; each trace is audited (never what was searched);
  at most 5 a minute and 100 a day per person. A copy or download is shown (guessed addresses never match) when it is exactly what you gave, or holds at
  least half of its lines or addresses (partial matches up to 1,000 lines and 1,000 addresses). When one person runs 20
  small traces within 24 hours (`SMALL_TRACE_ALERT`) the administrators get a bell alert.
- **Access review:** every account with its role and what it may do, its authenticator, last sign-in, who approved it
  and flags (no authenticator, dormant, pending too long, every permission), and the roles matrix.
- **Signed in now:** every session with its address, location, browser and expiry (read only).
- **Sign-up conflicts:** the sign-ups that made no account because the sign-in name or e-mail address already had one,
  always over the keeping time below (not the period at the top): how many, for a name and for an e-mail address, with a
  one-time sign-up link, per day, the most in any one hour (10 or more in an hour is pointed out: someone may be testing
  which names have accounts), and how many matched an active, pending, disabled or deleted account. Each is listed
  with its time, why no account was made, with what was typed. The tab covers `SIGNUP_CONFLICT_KEEP_DAYS` (90 days by
  default, 7 to 400); what was typed is then removed, as is any entry beyond the newest 200. An entry that cannot be tied to
  one audit entry is listed as "no matching audit entry", one without a usable time as "time unknown". Opening the tab
  is audited (who and how many rows, never what was typed), even with `DATA_ACCESS_LOG=0`. Self-test entries are left out.
- **Sender check:** the pipeline's DKIM results for the period: the mode (record only or blocking), reports checked
  and the share validly signed by the expected domain, those that did not pass, held back or released; results per
  day; the signing keys seen; every report that did not pass and what happened to it; settings changes and releases.
  **Not from Shadowserver** counts apart the e-mails neither validly signed by the expected domain nor sent From it
  (quarantined whatever the blocking setting). **Quarantined e-mail (PDF)** (the newest 2,000 of the period) and
  **Quarantined e-mail (CSV)** list every quarantined e-mail with its sending domain, signer, result, subject and each
  attachment's name, size and SHA-256; the files are purged after the keep time (10 days unless set in Settings →
  Workers) and the record stays. **New report types** are listed with the day each first arrived and *new report, no
  definition yet* until the definitions carry it. Evidence only, no verdict (RFC 6376, 8301, 8463, 7489, NIST SP
  800-177 Rev. 1 and SP 800-53 Rev. 5 SI-7 are the standards behind it).
- **Data sent out:** what Looking Glass sent to the CSIRT's own OpenCTI and MISP (Settings → Connectors): each target as
  set up (platform, address, TLP, what it receives, on, off or paused, who added it and when), then for the period
  every send (report day, devices, objects, TLP), resend, revocation and failure, with totals. Looking Glass's own
  analysis only: never raw report rows, findings, notes, names or keys. Evidence only.
- **Integrity and evidence:** **Verify the audit log** walks every entry; each carries the SHA-256 of the one before,
  so a changed, inserted or removed entry breaks the chain and the check says where. It shows the **head**
  (hash@entry) and the **signed checkpoints** (daily signed copies of the head, the signing key's fingerprint, and
  whether a copy goes away from the server: [AUDIT_LOG_PROOF.md](AUDIT_LOG_PROOF.md#between-audits-signed-checkpoints)).
  Download the **evidence report (PDF)** or **every event (CSV)** for the period; the page shows the file's SHA-256.
- **Proof to take away:** the **proof package (ZIP)** lets the auditor check the log without trusting Looking Glass: the
  log's files as stored, `audit_log.csv` (every entry, numbered as in the chain), `MANIFEST.json` with each file's
  SHA-256, and `verify_audit_log.py`, a standard-library Python verifier that recomputes the chain on the auditor's
  computer (`python verify_audit_log.py`). The auditor keeps the package's SHA-256 and its head. Next time, **Compare
  with an earlier audit** (or `python verify_audit_log.py --earlier HASH@ENTRY`): if the earlier head is still at its
  entry number, the log up to it is unchanged. Step by step, and what it does not cover:
  [How the audit log proves itself](AUDIT_LOG_PROOF.md).

Entries are archived, not deleted, when the log grows (kept `AUDIT_RETENTION_DAYS`, default 400 days); the checks'
thresholds are in `.env` ([CONFIGURATION.md](CONFIGURATION.md)).

![The Audit portal: the audit log](media/screens/52-admin-audit.png)

![The Audit portal: who is signed in, read only for an auditor](media/screens/55-audit-sessions.png)

Changes need a recent sign-in: in a 5-day session older than 12 hours, Looking Glass asks you to sign in again before
changing anything.

## 9. Good practice

- Use an **external** account for anything shown to people outside the CSIRT.
- Treat CSV exports as confidential: they contain unmasked addresses.
- Send an advisory as two attachments (the PDF and the devices CSV), never the archive, and at the TLP it carries.
- Never share recovery codes or the authenticator key.
- Sign out (top bar) on shared computers.
- If a page says "Looking Glass could not be reached just now (it may be restarting)", the server did not answer.
  Pages that read data try again on their own and offer Retry. If you had just saved or sent something, open the page
  again at http://localhost:<your port> to check whether it went through before trying again.
