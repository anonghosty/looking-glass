# Glossary

Every term, figure and report name used in Looking Glass, in plain language. The same definitions are built into
the platform: the **Glossary** tab on the overview page and the **Glossary** button on both platforms.

## Contents

- [The basics](#the-basics) (8 terms)
- [Who and where](#who-and-where) (18 terms)
- [Threats](#threats) (30 terms)
- [Numbers and measures](#numbers-and-measures) (14 terms)
- [Using the platform](#using-the-platform) (38 terms)
- [Accounts, roles and permissions](#accounts-roles-and-permissions) (54 terms)
- [Publicly accessible / vulnerable services](#publicly-accessible--vulnerable-services) (14 terms)
- [Security, audit and the pipeline](#security-audit-and-the-pipeline) (80 terms)
- [Related tools](#related-tools)
- [A–Z index](#az-index)

## The basics

**Event**  
One recorded communication or attack attempt in a Shadowserver report. For example: one infected device calling a sinkhole, or one password guess against a honeypot.

**Replay (minus 24 h)**  
Looking Glass plays yesterday's events at the same time of day today. Shadowserver delivers each day's reports the following day, so nothing on screen is live: it is a complete, verified day played back 24 hours later.

**Event time (UTC)**  
When the event actually happened, taken from the report's extracted_date field, in Coordinated Universal Time (UTC); add your country's offset for local time. Open any event to see it. It is never the current clock time.

**Replay time (UTC)**  
The event time (extracted_date) of the events being played right now, with its date: normally yesterday. It moves forward as the event stream plays, and each row in the stream shows its own replay time. Each day is replayed in full from 00:00 to 24:00, starting when Shadowserver's report for that day has arrived, or, with a start of work set in Settings, at the ready time an hour before work starts.

**Current time (UTC)**  
The real date and time now. It is separate from the replay time: the replay is at least a day behind, and more when a day's report arrived late (the replay then starts that day from 00:00 when the report arrives).

**Report**  
One Shadowserver data feed, stored as one database collection, for example Sinkhole HTTP or Honeypot Brute Force. Each report covers one kind of observation. Looking Glass finds every report that records a source and a destination automatically.

**Shadowserver**  
The Shadowserver Foundation, a non-profit that scans the internet, runs sinkholes and honeypots, and sends free daily reports to national CSIRTs and network owners.

**CSIRT**  
Computer Security Incident Response Team: the team that receives these reports and helps affected organisations clean up.

[↑ Back to contents](#contents)

## Who and where

**Source host**  
The unique IP address that started the communication. In botnet reports it is usually an infected device; in honeypot reports it is the machine doing the attacking.

**Destination**  
Where the communication went: a sinkhole server, a honeypot sensor or an attack target.

**Destination IPs**  
How many different destination addresses were contacted, for example distinct sinkhole servers or honeypot sensors.

**Affected city**  
The city of the source host, according to Shadowserver's geolocation of its IP address. It shows where in the country the problem is.

**Target country**  
The country of the destination. For botnet reports this is where the sinkhole runs, not a victim country.

**Network (ASN)**  
The company that operates the internet connection, such as an ISP, a university or a hosting provider. Each operator has an Autonomous System Number (ASN); Looking Glass shows the company name instead of the number. Networks are counted by company (two numbers of one company are one network); a record without a network number is shown as Unknown network and not counted as a network.

**Sectors (network type)**  
What kind of organisation a network belongs to, as you set it per network in Settings (Telco / ISP, Government, Bank, University / research, Health care and the others, or a type you add). Every page, PDF and CSV counts sectors this one way: a record's sector is its network's type, and a network without a type is Unknown. A device seen on networks of two types counts in each.

**Industry (Shadowserver)**  
The sector Shadowserver writes into its own report rows (for example Communications or Government): its view of the address owner's industry, which you cannot change. Shown beside Sectors (network type) so nothing is lost, never mixed with it; rows without it read Not given.

**Constituent (column)**  
In Settings, the column of Network names & types where the constituency is chosen, one network at a time: Not in, The whole network (all its addresses), or Some address blocks (only the blocks you tick). Apply settings saves the choice for everyone.

**Records (network list)**  
The records with the network on either side on the day the map shows, both platforms, before the constituency.

**Address block**  
A group of 256 neighbouring IPv4 addresses (a /24, for example 192.0.2.0/24); for IPv6, a /48. In Settings, Some address blocks lists every block a network had records in yesterday (either side), busiest first, with that network's record counts; the blocks you chose come first and stay chosen until you untick them, with or without records.

**Other address ranges**  
In Settings, the list under Network names & types for address ranges or single addresses that belong to no listed network, for example a government network without its own AS number, and for ranges not seen in the reports yet. One row each, with a button to remove it.

**Announced ranges**  
When the constituency lists AS numbers only: the address ranges each of your AS numbers announces, from the table in the signed daily report feed, shown read only on Settings to administrators, with any ranges you add there.

**Service files**  
On the Security page, for administrators: the systemd unit files installed on this server compared with this release's. It names any that are out of date, shows what changed and gives the one command that updates them, deploy/service_unit.py install --all, which asks once for your sudo password.

**Target port**  
The network port (service) that was contacted, for example 80 for web, 22 for SSH, 23 for Telnet or 445 for Windows file sharing. It shows which service was being used or attacked.

**User agent**  
The name a program sends to identify itself in web requests, for example a browser or an Android device model. Malware often uses unusual or fixed user agents.

**Request path**  
The part of a web address the device asked for, such as /v4.php. Repeating paths often identify a malware family's check-in.

**IP address**  
The numeric internet address of a device or connection. Home connections often share one public IP between many devices (NAT).

[↑ Back to contents](#contents)

## Threats

**Infection / category**  
The malware family or type of activity Shadowserver assigned to the event, for example android.badbox2 (a TV-box botnet) or ssh-brute-force. Open any event for a description and a recommended action.

**Attack type**  
Looking Glass groups reports into broad types: Botnet C2, Brute force, Scanning, DDoS, Initial access, IP spoofing and Spam.

**Botnet C2**  
Infected devices trying to contact their botnet's command-and-control server, which has been taken over (sinkholed). Every such device is infected.

**Brute force**  
Repeated password guessing against a login service (for example SSH or Telnet) on a honeypot. The source is usually a compromised server or IoT device.

**Scanning**  
A host probing honeypots for vulnerable services or web pages. Often an infected device looking for new victims.

**DDoS**  
Distributed denial of service: flooding a target with traffic to knock it offline. Reports show local hosts taking part, or local networks being targeted.

**Botnet**  
A network of infected devices that criminals control remotely, for example to send spam, run proxies or attack websites.

**C2 (command and control)**  
The server a piece of malware contacts to receive instructions and report back.

**C2 / sinkhole domains**  
Distinct domain names the hosts tried to reach for command and control. Zero means the report records only IP addresses, not domain names (normal for some reports).

**Sinkhole**  
A server taken over by security researchers or law enforcement that receives the traffic meant for criminals' servers. Devices that contact it are infected, and nothing harmful is sent back.

**Honeypot**  
A decoy system set up to attract attackers and record what they do. Anything that attacks it is behaving maliciously.

**Severity**  
Shadowserver's rating of how serious an event is: critical, high, medium, low or info. Unrated means the report gives no rating.

**Critical**  
Events rated critical: usually confirmed infections or active attacks that need action.

**Severity map**  
On the Definitions page (researchers' work; administrators can open every portal): every infection and issue the reports carried, with its criticality and where it comes from. Rated by Shadowserver: the highest severity Shadowserver gave the records that carry the name. Not rated: no record rates it. Rated by researchers: a researcher gave a not-rated name a level; Shadowserver's own ratings are never changed. CVEs are rated by their CVSS score and are not on the map.

**Sign-up link**  
A one-time link an administrator makes on the Admin page (Users, Add a person) to add someone with a chosen role. The person opens it and sets their own password and authenticator; the account works at once. It works once, for 72 hours, and can be revoked. Making, using and revoking one are in the audit log, never the link itself.

**Sign-up that made no account**  
A sign-up with a sign-in name or an e-mail address that already has an account. The visitor sees the usual pages, so nobody learns which names are taken, but no account is made. The bell tells the administrators, and Admin → Sign-up conflicts lists those of the last 7 days: what was typed, why, and the state of the account it matched (a deleted account's e-mail address counts for DELETED_EMAIL_KEEP_MONTHS, 24 months). A real person gets a sign-up link. The auditor sees them too, with what was typed, in the Audit portal's Sign-up conflicts tab: what was typed is kept for SIGNUP_CONFLICT_KEEP_DAYS days (90 by default) and then removed. Backups keep what they held when they were made.

**Visitors**  
In LG Activity, Access locks (administrators and the auditor): the addresses that asked this Looking Glass for something from outside, signed in or not. "Worth a look" gives its reason: a sign, not proof. Below it: who behaved like a scanner, who is on the list of locks and why, and the exceptions that may scan. The door, if the server's administrator set it up, closes the website to those on the list.

**Decoy name**  
A sign-in name that belongs to nobody, kept by an administrator (LG Activity → Access locks). One try at it is a sign of an attack: it stands under Suspicious and rings the administrators' bell. Whoever tries sees nothing special.

**Internal network (any computer on it)**  
An access choice: besides this computer, any computer with a private (internal) address may reach the sign-in page, never one on the internet. For a CSIRT's operations network. In .env: VIEWER_NETWORKS=internal.

**Copy (recorded)**  
Copying on Looking Glass is only through the copy buttons. Each one records the copy first, under your name (what, how many lines and addresses, which page, when), and copies only when that is done: if it cannot be recorded, nothing is copied. The copied text itself is never recorded. Auditors see every copy in the Audit portal's Copies tab.

**Seal**  
Keyed fingerprints made when something is copied or downloaded: of the whole text, of each line and of each address, and a downloaded file's SHA-256. No text or address can be read back from a seal, and without the secret key it cannot be tested against guesses. Each seal has a reference such as S-1a2b3c4d.

**Trace a leak**  
In the Audit portal (auditors and administrators): text or a file found outside Looking Glass is matched against the seals of every copy and download, to say who copied or downloaded it, when, and how closely it matches. What is traced is not kept, and each trace is in the audit log (never what was searched).

**Quarterly report**  
Made on the next quarter's 3rd day: the quarter's records and unique addresses per month, report, network, region and sector, infections, actively exploited CVEs, findings, cases, decisions and advisories. Counts only, never an address. Only the management role downloads the management report, and only advisors the advisor report; administrators get the purge's figures and the accuracy checks. It says VALID when every accuracy check passed, NOT VALID otherwise, and says so when a quarter has no report rows.

**Quarterly purge**  
Off until an administrator turns it on in Settings → Quarterly, after reading what it deletes, with their own password; it can be turned off there the same way. Once on: on the working day after the 15th working day (Monday to Friday) after a quarter, the pipeline deletes the raw report rows older than 31 days, once per quarter and only when that quarter's report is VALID; never findings, cases, advisories or the quarterly reports. Download your copy of the quarterly report before it.

**Researcher/TI rating**  
A level a researcher gave, on the severity map, to a name no Shadowserver record rates. The PDFs' References section uses it and flags it "Researcher/TI rating". When Shadowserver later rates the name, Shadowserver's level is used instead.

**Tag**  
An extra label from the report, often a campaign name or an alternative family name.

**Encoded request**  
An HTTP request to a sinkhole that carries a long encoded string in one of its values (for example Base64, or text scrambled with a key). Some bots pack what they know about the device into it. Looking Glass reads it where it can and says what the request holds, never what to do about it: that is the analyst's call.

**Decoded beacon**  
What Looking Glass read out of an encoded request: the format (for example a CLogin check-in), the operator and version, the operating system the request reports, notes, and the decoded data itself. It says what the request says: "the decoded request says Windows" is a fact about the request, not proof of what the device is. A decoded value that reads like instructions to a person or an AI tool is marked as data, never an instruction. Analysts and admins see it in an event's details.

**Beacon status**  
What a family's value is. Decoded: Looking Glass read it. Encoded, cannot be decoded: encrypted with a key kept in the malware, not in the request. Encoded, not decoded yet: a known family Looking Glass cannot read yet. Did not decode: a known format, but this value was cut short or is a new variant. Not encoded: a one-way hash, a device ID or a campaign token, with nothing in it to decode.

**Residential proxy**  
Software that lets strangers route their internet traffic through a subscriber's connection, often hidden in free apps or cheap devices. Abuse then appears to come from that subscriber.

[↑ Back to contents](#contents)

## Numbers and measures

**Events yesterday**  
Every record Shadowserver reported for yesterday, across all reports, from 00:00 to 24:00 UTC. It is a fixed total for the day and does not grow as the map replays events. This includes infections calling sinkholes as well as attacks such as brute force and scanning.

**Replayed so far**  
How many of yesterday's events have been replayed in the event stream so far: every record with an event time up to the replay position, counted exactly from the database (with any active filters). It grows as the replay runs, stops while paused, and reaches the Events yesterday total at the end of the day.

**Reports**  
How many different reports contain these events yesterday.

**Cross-report hosts**  
Source hosts in more than one report on the same day, for example a device that is infected and also scanning: strong candidates for follow-up.

**Hosts with multiple threats**  
Source hosts seen with more than one infection or category yesterday. One device can carry several pieces of malware.

**Share of all events**  
This selection's events as a percentage of all events of the replayed day. For example 42.9% means almost half of everything seen yesterday.

**Median**  
The middle value when all values are sorted from smallest to largest. Unlike an average, a few extreme values do not distort it, so it shows what is typical.

**Median repeat interval**  
For hosts seen at three or more different times, the typical time between their events (the median of the gaps). Short and regular intervals point to automated malware checking in, known as beaconing.

**Beaconing**  
Malware contacting its server at regular intervals to ask for instructions. Regular repeat intervals are a sign of it.

**Decoded beacons**  
In an analysis: how many records of the selection carry a beacon Looking Glass decoded. Its Details list gives each kind of beacon with its status, operators, versions, records, devices, the names Shadowserver filed it under and its C2 domains. Analysts and admins only.

**Spike notice**  
On the Overview's cards: the latest report day against the day before. A spike is at least one and a half times the day before and at least 500 more; a drop the other way round. It names what is behind it: the infections that moved, with their report, or the reports that moved; also one that jumped while the total is steady. Counts and names only, inside the constituency when one is set.

**Activity level**  
How busy the last 5 replayed minutes were compared with the whole day's average per minute. More filled bars means busier than usual; it says nothing about how dangerous the events are.

**Activity by 15 minutes**  
A bar for every 15 minutes of yesterday showing how many events happened in it, for the whole day. The white bar marks where the replay is now.

**Peak**  
The busiest hour or 15-minute period so far.

[↑ Back to contents](#contents)

## Using the platform

**Header menus**  
The buttons at the top of the pages: Monitor, Research, Reports, Investigate, Findings, Your account, Glossary and Settings (the gear), then Log out. A menu lists only the pages your role opens; a menu with one page is that page's plain button. Click it, or press Enter, to open it; Escape or a click elsewhere closes it. On a narrow screen the Glossary stands in a menu when the row is full.

**Back**  
The button at the top left of a page: to the page you were on before, as you left it. It appears once there is one.

**Unusual activity**  
A network and report, or two reports together, well above its own normal on the latest report day. Analysts and administrators see it on the Unusual activity page with the devices behind it; management as Unusual this week.

**A thread's normal**  
The middle number of devices of one network and report (or two reports together) over its last 28 report days. One odd day does not move it. A thread is suggested when it is at least twice its normal, clearly outside its usual spread, and 10 devices or more.

**Watched thread**  
A suggestion your team confirmed under a name of its own: followed every day against its normal, and marked Growing again today when it jumps.

**Learned bar**  
How readily Looking Glass asks about one report, learned from your team: each Dismiss of one of its threads raises the bar a step, each Confirm lowers it, within limits. The card says when the bar has moved, and why.

**Organisational pattern**  
Hosts that carry the very same set of issues on one report day (their infections, the services reports they are in and the CVEs in their records), or sets alike enough (70% the same or more). Each pattern has a code (LG-O-) that stays the same on every day. A network with 5 or more hosts in a pattern gets a report of its own hosts only; researchers see counts only, each 5 or more or "fewer than 5".

**Ticking a pattern's issues**  
In the Organisational patterns card (Definitions page for researchers, Unusual activity for administrators): open a pattern, then tick issues. Nothing ticked shows the whole pattern; ticks narrow it to the hosts that carry all the ticked issues, over every kept day. Researchers see counts only and may tick only issues 5 or more of the pattern's hosts carry; when the ticks leave fewer than 5 hosts, the card says "fewer than 5" and shows nothing more.

**Abnormal issue count**  
One address with many infection names, seen in 12 or more hours of a day, with a different source port on 80% or more of its events, and with at least the set number of infection names (HOSTPAT_SHARED_NAMES; the Abnormal tab shows the number in use). Often many devices behind one address (a carrier, a campus); not proven, so the infections may belong to different devices. Kept out of the patterns and listed here on its own, with its full set. Analysts see the address labelled Abnormal issue count (or Raised issue count, with fewer names); researchers see one row per combination, with exact counts and every organisation named, never an address.

**Looking Glass asks**  
Pairs of issues seen together on 5 or more hosts, far more than chance would give (at least 5 times) and well above their own usual of the last 28 days, each with its reason in numbers, for example "Seen together on 41 hosts; 3 expected. Up from a usual 4." An infection and a CVE on one host, a known-exploited CVE, abnormal issue counts and a pattern at 2 or more networks are always important: asked once when new, again only when they grow. On the Organisational patterns card; researchers see counts only; management has no asks.

**Known pattern**  
A pair of issues that travels together (far above chance) day after day with no change worth asking about. Listed in its own tab of the Organisational patterns card, next to Looking Glass asks.

**New, Growing, Known (a pattern's label)**  
An organisational pattern's label for analysts: New today when it was on none of the earlier kept days, Growing when it has far more hosts than on its earlier kept days (the same rule as the asks), else Known.

**Cross-organisation pattern**  
The same exact set of issues and infections matched in 2 or more organisations on one day: each host carries that set, no more and no fewer. An organisation counts with any number of its hosts, and is named with its exact count for every role, even 1. Analysts and researchers see them on a tab of the Organisational patterns card, one row per set; Looking Glass asks when one is new. Its own code is LG-XO- and 8 characters (the organisational pattern keeps LG-O-).

**Organisations affected**  
The organisations (networks) a pattern or combination is seen in, each with its own count of hosts.

**Abnormal issue count**  
The full set seen on an address with an abnormal issue count: its infections, with its issues, CVEs and services reports, as one row of the Abnormal issue counts tab, keyed LG-AB- and 10 characters (an older A- key still opens it). Its window takes each infection, issue and CVE of it as its own item.

**Organisational pattern (window item)**  
The first item of the Intel gathered window opened from a pattern: the pattern's counts (issues by kind, networks, days seen) with its code (LG-O- or LG-XO-). Move to notes sends the whole pattern on as one finding.

**The window's rail figures**  
What each figure in the Intel gathered window's rail counts: a report "N records · N kinds"; a pattern's issue "N records · N hosts in memory · N kinds"; Across reports "N devices in more than one report · N combinations in its own reports".

**Across reports: how devices are matched**  
By exact IP address on the report day; a changed address, or IPv4 in one report and IPv6 in the other, is not matched. A report and its IPv6 twin count as one. A code goes by the values more devices share, so it can cover more devices than a group: the group says how many. Services and infections have their own days, named when they differ.

**Kind of ask (Indicators, Organisational patterns)**  
Looking Glass asks is one list with two kinds. Indicators are Intel gathered's indicators seen today for two names, on both platforms, or in two reports of one name, in Intel gathered's own order and counted in records. Organisational patterns are pairs of issues far above chance and their usual, and what is always important when new. The buttons above the list (Every kind, Indicators, Organisational patterns) pick one; management sees an indicator only by its kind and counts.

**Make analyst code (from a pattern)**  
On a pattern's host table, analysts pass exactly the hosts it shows (the ticked issues, the network picked, the latest report day; in the analysis window, the section shown) to a researcher as an analyst code (LG-A-) and a finding. Looking Glass picks the hosts itself; no address is sent or shown to the researcher. The code reads "Organisational pattern LG-O-…" and the hosts as a count, and goes the way of every analyst code.

**Pattern code (on the Combinations page)**  
An organisational pattern (LG-O-…), cross-organisation pattern (LG-XO-…) or abnormal issue count (LG-AB-…; an old A-… opens the same row) or Known pattern (LG-KP-…: every host carrying all its issues) code pasted on the Combinations page: it finds exactly the devices whose whole set equals the pattern's set, on the report day, the days in memory or up to 31 stored days. It is already the researchers' finding, so it goes to management for the advisory only, with the organisations ticked.

**Organisational pattern (on a finding)**  
A finding made from a pattern shows the pattern's counts in a panel under its card: the total, its issues, days and networks by AS number, every count under 5 as "fewer than 5". The same for everyone in the finding, with no tick boxes and no address.

**"This pattern is also seen at other networks"**  
The one sentence an organisation's advisory may start with when its review was searched within an analyst code made from a pattern, and the pattern has 5 or more hosts in 2 or more networks other than that organisation's. It names no network and gives no count; the advisor may change or remove it. The rest of the advisory is made as any advisory, from the same hosts.

**Pattern figures on the map**  
In the whole day's panel on Network communications, analysts see how many organisational patterns, abnormal issue counts and cross-organisation patterns the latest day has; each figure opens the Organisational patterns card on its own tab. Not in demo mode.

**Research page**  
The page with the definitions, Intel gathered, the Organisational patterns card, the researchers' notes and the network names, for researchers and administrators. It was called Definitions; its address is still /definitions, so older links keep working.

**A pattern's host table**  
For analysts, below an open organisational pattern: its hosts on the latest report day with Host IP, Events, Infections / categories, City, ASN, First seen and Last seen, grouped by network, narrowed by the ticks, with a network filter and a CSV download (written to the audit log). Researchers never see it.

**A pattern in the analysis window (analysts)**  
A pattern opened from a pattern tile (the map's All events, Services, Abused or Compromised), or by an administrator from Unusual activity, gets the map's analysis window. The hosts are those whose set of issues is exactly the row's on that report day. The section buttons show one part at once: the whole pattern, one infection, issue or CVE, Across reports or one organisation. The downloads, Explain the names and Make analyst code take the section shown.

**Event stream**  
The table at the bottom listing each event as it plays. Click a row for full details, or pin it to keep it.

**Analysis view**  
Opens when you click any item in Intel, on the map or in a breakdown. It summarises that city, infection, network, report, host or time window with numbers, findings and charts. Clicking anything inside it narrows it further (a deep dive, for example an infection, then one network, then one port, then one hour). The parts are shown as chips under the title: click one to open it on its own, or × to remove it. Filter map applies the whole selection to the map, stream and Intel.

**Follow-up (details lists)**  
Click any figure in the analysis view to see the list behind it. Hosts are ranked for follow-up: several kinds of activity (for example botnet C2 and attacks) count most, then appearing in several reports or with several infections, then regular beaconing and critical events. Hosts marked Monitor show no strong signs beyond this selection. Each list can be downloaded as a CSV file.

**Key findings**  
Plain-language observations Looking Glass calculates from the data, such as what dominates or how many hosts appear in several reports.

**Filters**  
Narrow the map, stream and statistics to what you choose, for example one attack type or one city. The bar above the stream shows what is active.

**Intel**  
The right-hand panel of charts and top lists for all of yesterday's records (whole-day totals, not just what has been replayed). Click any entry to analyse it.

**Pin**  
Keeps an event at the top of the stream and on the map in this browser.

**Demo mode**  
For public presentations. Network names become aliases such as Telco 1, AS numbers and hostnames are hidden and IP addresses become opaque labels. Locations stay visible. The server applies it, so the hidden values never reach the screen.

**All of the day's connections (map)**  
Faint lines and circles that stay on the map: every source place (sized by events), every destination (white rings) and every connection of the whole day, thicker for more events. They follow the filters. The bright arcs on top are the events playing right now. Click a line, a place or an arc to analyse it. Events without a destination location (for example Sinkhole DNS) show only their source place. Turn it off under Filters > Display.

**Display quality (Auto / Full / Lite)**  
Full shows every effect: 3D tilt, glowing arcs, camera drift and see-through panels. Lite is for smart TVs and older computers: a flat map, fewer arcs and solid panels, so playback stays smooth. Auto (the default) switches to Lite on TV browsers, very low-power devices, or when the map draws slowly. The data and counts are the same. Set it under Filters on either platform, or add ?perf=lite to the address; the choice is remembered on this device and applies to every page.

**Playback speed**  
Speed 1x plays yesterday's events at their original pace, 24 hours later. Faster speeds compress time for demonstrations; choose Speed 1x to return to the normal replay.

[↑ Back to contents](#contents)

## Accounts, roles and permissions

**Role**  
What an account may see and do on Looking Glass. Each role is a set of permissions; administrators assign a role to every account (Admin → Users) and can create their own roles from the permissions (Admin → Roles).

**External (role)**  
People outside the security team, such as partners, visitors or a public screen. They open three pages only: network communications, publicly accessible / vulnerable services, and Abused or Compromised, with the Overview and this glossary. Everything they see is masked: addresses become host labels, networks their alias, and host names, organisations, accounts and e-mail addresses are hidden. They cannot switch masking off, export, run look-ups, open a host's records or change anything.

**Analyst (role)**  
The security team's analysts. They see all data unmasked, analyse it, download lists, CSV files and reports (PDF + CSV), look up malware on Malpedia and vulnerabilities (CVEs), and switch Demo mode on for presentations. They cannot change Settings or manage accounts.

**Researcher/TI (role)**  
TI stands for threat intelligence: the organisation's security researchers and threat intelligence analysts. They work on the Definitions page only: they define, with references, the malware names Malpedia does not know and the issues that are not CVEs, study the indicators the reports carry (Intel gathered) and the matches Looking Glass raises, share notes, and correct network names (AS numbers). Their definitions and notes are shown to every user, signed with their full name. They do not see the platforms or host addresses.

**Management (role)**  
Managers, executives or team leads. They use the management portal only: aggregated figures of both platforms with filters, explanations of infections and vulnerabilities, and executive PDF reports of what they filtered. They never see individual addresses or host lists. This portal cannot be given to any other role; admins can open it to preview it.

**Management portal (Executive)**  
The dashboard of the management role at /management. Every figure is aggregated (counts, shares, trends): click any bar, slice or region to focus every chart on it, click an infection or a CVE to have it explained, and download an executive report (PDF) of exactly what is on screen.

**Advisor (role)**  
Writes the advisories. Their Advisory portal (/advisory) shows what waits for an advisory, what is in progress and what was sent, to whom. They open a finding management approved to them, write the description and recommended actions for one organisation, generate its report and mark it sent. They see the affected organisation's devices for that advisory, nothing else of the platforms.

**Auditor (role)**  
An internal or external auditor. They use the Audit portal (/audit) and LG Activity, both read only. They never see the platforms or the data of the reports. LG Activity shows this role visitors' addresses, whoever they belong to, and does not say whether one is a constituent's. No one can change what this role may do, so it never depends on the people being audited.

**Admin (role)**  
Administrators. Everything the other roles can do, plus Settings (country, constituency, the password policy, the pipeline's Workers settings), accounts, roles, sessions and the Audit portal. Peace of mind lets an administrator step out of the day-to-day findings.

**First administrator**  
The administrator who set Looking Glass up with the setup code, marked in data/users.json. No other administrator can remove, disable or change this account, or end its sessions: only manage/manage_users.py on the server can. Where none is marked (an installation from before this existed), Admin and the bell say so until someone chooses one there with: manage/manage_users.py first NAME.

**Disabled account**  
An account an administrator turned off with Disable (Admin → Users). The person is signed out at once and cannot sign in; everything the account made, and its history, stays. Enable gives the account back the status it had before: one that was waiting for approval waits again.

**Deleted account's e-mail address (keyed hash)**  
When an account is deleted, its e-mail address is kept for 24 months (DELETED_EMAIL_KEEP_MONTHS) only as a keyed hash, never as the address, so a new sign-up with it makes no account and the administrators see it among the sign-ups that made no account. Approving a waiting account whose address matches a disabled or a deleted account asks first.

**Permission**  
One thing a role allows: view (see the platforms), unmasked (real addresses and names), export (CSV files, complete lists and reports), malpedia (malware and vulnerability look-ups), settings, networks (correct network names), audit (the Audit portal), and four that belong to one role only: management (Executive portal), definitions (Researcher/TI), advisory (Advisor) and users (Admin: accounts and roles).

**Looking Glass definition**  
A description of a malware name or an issue that Malpedia or the vulnerability databases do not cover, with references (evidence). The definitions that come with Looking Glass are signed Looking Glass; those written by a security researcher of the organisation carry the researcher's full name. It is shown to every user in look-ups, lists, CSV files and reports.

**Intel gathered**  
On the Definitions page: what the reports carry for an infection or an issue, report by report, as name › report › what comes with it there. For infections: the C2 domains contacted, DNS lookups, TLS server names, URLs, user agents and the usernames brute-force bots tried. For issues: the other CVEs on the same hosts, associated tags, products, certificate names and fingerprints. Indicators only: the hosts themselves are never shown.

**Indicator**  
A trace of a threat that can be searched for elsewhere: a C2 domain, a URL, a user agent, a file or certificate fingerprint, a username a bot tries. Looking Glass collects them from the reports for researchers (Intel gathered).

**Spam link host**  
In Intel gathered, from Shadowserver's Spam URL report: the host of a link found in a spam message. The report is about the server that sent the spam (the spam relay); the link may point to a spammer's site or to a legitimate one. It is never a C2, and when it points into the constituency it is masked like any constituent's host.

**Combination**  
The exact set of indicators that occur together on one record, for example iot + router-os + winbox, or a C2 domain with a particular user agent. Combinations explain why one indicator counts fewer records than another, and show which variants exist.

**Devices and repeating devices (↻)**  
In Intel gathered: how many distinct devices carry a value or a combination, and how many of them carry it in more than one record. A combination many devices keep repeating is a pattern (the same malware or campaign behaving the same way), not a one-off. Devices are counted, never shown.

**Looking Glass asks (lead)**  
A match the platform found in the reports and asks a researcher to look into: the same indicator under two names (possibly one family under two names, or shared infrastructure), in two reports for one name (a probable indicator of that name, worth putting in its notes), or an infection's C2 domain that is also a certificate name on a service in the constituency. Values common to everything (stock browser user agents, usernames such as root) are never raised.

**Note (researcher)**  
A new finding a researcher records on a name (the C2 moved, seen together with another family…), dated and signed. It appears on every card of that name and in the PDF reports as Notes shared by Researcher/TI: full name (date). Notes are kept apart from the definitions and are never replaced by an update.

**Combination code (LG-C, LG-X)**  
A short code for one exact combination Intel gathered shows: LG-C-… for one report (the records that carry exactly these indicators), LG-X-… for a cross-report pattern (what a device carried in each of several reports) or one row of Reports seeing the same devices. The same combination always has the same code, without an address, so it can go in notes; an analyst pastes it on the Combinations page to get exactly those devices.

**Combination search**  
The analysts' page (/combinations) that turns a combination code into the devices behind it, over the days in memory or up to 31 days of stored history, with a PDF summary and CSV files of the devices and records. It lists real addresses, so it is only for roles that see them and may export, and is off in Demo mode.

**Pattern columns**  
In a combination's devices and records CSVs: the values the pattern analysis groups devices by (certificate fingerprints and names, JARM, HASSH, software, page hash, the usernames and passwords tried). A network provider can use them to find the same devices in their own network.

**Analyst code (LG-A)**  
A code for exactly the records of an analyst's selection on one day (for example a network and one host), made in an analysis window. It becomes a finding: researchers open it without any address and answer with their own codes, management filters the Executive portal by it, and analysts report on it again from the Combinations page. The code's digits are drawn at random: nothing of the selection (a host, a network, a day) can be worked out from it.

**Beacon code (LG-B)**  
A code for the decoded beacons under one name that share a part (for example every beacon that says Windows under android.badbox2). Researchers move it to their notes, and a finding about decoded beacons shows it with what it means. Below 5 devices it is shown only to analysts and admins. Show in Executive opens the Executive portal on exactly those records.

**Decoding request**  
For a family of encoded requests Looking Glass cannot decode yet (never encrypted values, hashes, IDs or tokens): an analyst asks, with a reason, to send it to the Looking Glass creator; an administrator checks the exact request lines and approves, or does not with a reason. Only then is it downloaded and pasted into a private report on the HTTP Requests Decoding repository, so a later release decodes it. It holds only the request lines, each with its infection name: every other value in them, and any address, is replaced by a placeholder.

**Needle through the haystack**  
The way Looking Glass is meant to be used: instead of forwarding a network operator thousands of reported addresses, narrow the day's reports step by step (actively exploited, seen by several reports, the same exact combination on many devices, repeating) to the few devices most likely to matter, send that operator a short explained report, then take the next. The numbers drop day by day.

**Report per network provider**  
On the Combinations page, the PDF and CSV files for one operator only (Report for, or a click on the network): every figure, the map and both CSV files cover just that provider's devices, ready to attach to the advisory sent to it.

**Reply (on a finding)**  
An answer added to a finding's history, with text and codes: a researcher answering an analyst's code with combination codes, or anyone in the loop adding what they found. The status stays as it is.

**Finding**  
Something the team follows up, with a number (#1, #2…): a researcher's note or an analyst's combination, sent by name to a manager, who approves it to a named analyst or advisor or rejects it with a reason. Every hand-over names a person, and only the people a finding has passed through (and administrators) see it. A case holds one sub-finding per organisation; it closes when every organisation's advisory is sent. Each step records who, when and a comment, and no address is shown on the Findings page.

**Advisory**  
The report an advisor sends one organisation about its affected devices: the advisory pages (devices, impact, description, recommended actions), then the insights behind it, technical details with every weakness defined, and the Shadowserver references. It is signed by the CSIRT (name and logo from Settings), never by a person, and carries its TLP on every page. It goes out as a PDF and a devices CSV.

**Drafted / Sent (advisory)**  
An advisory's states after it is written. Drafted: finished and ready to go out, its report generated. Sent: marked as sent to its recipients on the Findings page, with exactly which file went to them; a sent advisory can no longer be changed, so the record of what the organisation received stays exact.

**Report out of date (advisory)**  
An advisory whose title, TLP, Description or Recommended Actions changed after its report was generated: the file no longer says what the advisory says. It cannot be marked drafted or sent until the report is generated again, so the organisation always receives what the record shows.

**TLP (Traffic Light Protocol)**  
FIRST's TLP 2.0 labels how far an advisory may travel: RED (the named recipients only), AMBER+STRICT (the recipient's organisation only), AMBER (the organisation and its clients who need to know; the default, since an advisory lists the organisation's addresses), GREEN (the recipient's community, not published) and CLEAR (anyone).

**Seen in / Last seen**  
The reports a name appears in. Each report shows whether it carries intel for the name (intel · N kinds) or only the name. A name not in today's reports shows where and when it was last seen (the last 30 days are remembered).

**Malpedia**  
The malware encyclopedia of Fraunhofer FKIE (malpedia.caad.fkie.fraunhofer.de): malware families and threat actors with descriptions and references. Looking Glass looks infections up there when a Malpedia API token is set, after the researchers' own definitions and before MISP Galaxy and MITRE ATT&CK. Its content is licensed CC BY-NC-SA 3.0.

**ATT&CK technique**  
One way attackers act, as MITRE ATT&CK names it, with an ID such as T1071.001 (Web Protocols) and its tactic (the goal, such as Command and Control). Cards and documents show the techniques a report, a malware name or a CVE stands for, with the ATT&CK version used.

**Observed / Known for this malware / Possible**  
How sure an ATT&CK technique is. Observed: the report saw it happen. Known for this malware: MITRE links it to that malware. Possible: an exposure an attacker could use. The wording says the constituent's part: "this device was used for it", "this address was the target of it", "attackers can use this exposure for it".

**ATT&CK mapping**  
Which ATT&CK techniques a Shadowserver report stands for. Looking Glass suggests one from the report's type; researchers confirm or change it on the Definitions page, or record that none fits. A reviewed mapping never changes by itself: a new ATT&CK version or a changed report only puts it back to "please check".

**Shadowserver's mapping for an event**  
The MITRE ATT&CK techniques and tactics, the CVE (with its CVSS score) and the device targeted that Shadowserver tags some events with, mostly in its honeypot scanner reports. Shown as Shadowserver's statement about that one event, apart from Looking Glass's suggestion for the whole report, which it never changes.

**Certificate and TLS facts**  
What a scan says about a service's certificate and encryption: whether the certificate had expired when it was scanned, is self-signed, passed Shadowserver's validity check and is trusted by browsers, and whether SSLv3 (old and broken) is still on and TLS 1.3 supported. Facts only, as Shadowserver gives them; researchers see them without dates.

**CTID mapping (CVE techniques)**  
MITRE's Center for Threat-Informed Defense (CTID) maps the vulnerabilities in CISA's Known Exploited Vulnerabilities list to ATT&CK techniques (Mappings Explorer, Apache License 2.0): how attackers exploit it, what they gain first, what they can do next. CVE and issue cards show them; in advisories they are suggestions the advisor confirms, unless an administrator trusts CTID's mappings (off by default, audited).

**Mitigation (How to defend)**  
MITRE ATT&CK's name for a defence against a technique, with an ID such as M1035 (Limit Access to Resource Over Network). Advisories and cards show up to three for each technique, the ones that suit the kind of report first.

**No source knows this name**  
None of the sources (the researchers' definitions, Malpedia, MISP Galaxy, MITRE ATT&CK) describes the name. The card explains it from the reports and says what to do. The name is listed on the Definitions page for researchers to define.

**Also described by**  
On a card explaining a name: the other sources that know it, besides the one in the headline, each folded with its own text, references and licence. The researchers' definition, when there is one, is always the headline.

**MISP Galaxy**  
Free, public lists of malware, botnets and tools kept by the MISP Project (github.com/MISP/misp-galaxy). Looking Glass keeps a copy on the server and uses it for names that neither the researchers nor Malpedia explain. Its Malpedia cluster is Malpedia's content (CC BY-NC-SA 3.0); the card says which list answered.

**MITRE ATT&CK**  
MITRE's public knowledge base of attacker behaviour, including descriptions of malware and tools (attack.mitre.org). Looking Glass keeps a copy of its malware and tool entries on the server and uses it after MISP Galaxy. © The MITRE Corporation, reproduced with its permission.

**Threat actor**  
A group of attackers (for example Tick, also called BRONZE BUTLER) rather than a malware program. When a name is a group, the look-up shows the group, its aliases, suspected origin, targets and the malware it uses.

**CVE**  
Common Vulnerabilities and Exposures: the public identifier of a known security flaw, such as CVE-2023-48795. Issues that are CVEs are looked up automatically in NVD, CISA KEV and EPSS.

**CVSS score**  
The Common Vulnerability Scoring System rates how severe a flaw is, from 0 to 10: low, medium, high (7 or more) or critical (9 or more). From the US National Vulnerability Database (NVD).

**Actively exploited (CISA KEV)**  
The vulnerability is in the Known Exploited Vulnerabilities catalog of the US Cybersecurity and Infrastructure Security Agency (CISA): attackers are confirmed to be exploiting it. Hosts with these should be patched first. Not being in the catalog does not mean a flaw is safe.

**EPSS**  
The Exploit Prediction Scoring System (FIRST.org): the estimated probability that a vulnerability will be exploited in the next 30 days, for example 94% for CVE-2023-48795.

**Report (PDF + CSV)**  
The Download report button on every list behind an analysis figure gives a ZIP file with a PDF report (executive summary, key figures, priorities, the infections or issues explained, breakdowns, report definitions) and the complete list as a CSV file, which the PDF refers to.

[↑ Back to contents](#contents)

## Publicly accessible / vulnerable services

**Publicly accessible / vulnerable services**  
The second Looking Glass platform (/services). It replays the single-host Shadowserver reports: services in your constituency that anyone on the internet can reach (scans), fingerprinted devices, compromised hosts and blocklisted addresses. As on the map, but with a services constellation or a heatmap of the regions of the country chosen in Settings.

**Record**  
One host and service seen in a single-host report, for example one open RDP server or one fingerprinted router. Records yesterday is the whole day's total.

**Exposed host**  
A distinct IP address with at least one internet-reachable service or finding in the reports.

**Issue**  
A weakness on a host, as the report's Shadowserver page names it: a CVE, an end-of-life product, weak encryption, an expired certificate, a service open without login, an exposed admin panel, an implant or a compromise. Product and protocol tags are not issues.

**AI attack framework**  
An issue: Shadowserver fingerprinted an agentic AI attack framework on the host (ARTEX, CyberStrike, PentestCode, VXControl's tools and others), software in which AI agents carry out attacks largely on their own. It comes in the Device Identification report as device type ai-attack-framework, with severity high; the framework's name is the device's model. The host is not a victim but runs attack tooling: an authorised test, or someone using the network to attack others. If it is not expected, investigate it.

**Hosts with multiple issues**  
Hosts carrying more than one issue across all their reports of the day, for example several CVEs, or a CVE plus an exposed admin panel. They have the largest attack surface. Filter the view shows them with all their reports; a filter added afterwards narrows to those reports.

**Hosts in several reports**  
Hosts that appear in more than one Shadowserver report on the same day, for example an exposed admin panel and an outdated SSH server on the same address. Filter the view shows them with all their reports; a filter added afterwards narrows to those records.

**Report family**  
Exposed service (scan reports: a service reachable from the internet), Service population (every host answering a protocol), Identified device (devices fingerprinted by vendor, type and model), Compromised (devices or websites showing compromise) and Blocklisted (addresses on public abuse lists).

**DNS Open Resolvers**  
DNS servers that answer anyone's questions. Attackers use them to amplify denial-of-service attacks; recursion should be limited to your own users.

**Population report**  
A report listing every host that answers a protocol (for example Accessible ISAKMP or Open BGP Service (population)), whether or not it has a known problem. Useful as an inventory of what is exposed.

**Constituency (Settings)**  
The networks (AS numbers) and address ranges your CSIRT is responsible for, chosen on the Settings page (the Constituent column of Network names & types, and Other address ranges). When set, every part of Looking Glass, its exports and its quarterly reports show only records whose host is in the constituency; the top bar then shows 'Constituency: N networks'. Only the quarterly purge works on the whole database. Without it everything shows the whole country.

**Country (Settings)**  
The country your CSIRT covers, chosen on the Settings page by continent, then country: any country or territory in the world. The publicly accessible / vulnerable services platform draws its regions map for it (boundaries from geoBoundaries, open data; a country without first-level regions there is drawn as one area).

**Regions heatmap**  
The first-level regions of the country chosen in Settings (provinces, regions, states or counties), coloured by records with the active filters. Hover a region to see which reports, issues, cities and networks make it up; click it to analyse it. Records whose location is known only at country level are counted as Region unknown.

**Services constellation**  
One bubble per report, sized by its records for the day. A dot flies into a bubble each time one of its records replays, coloured by severity.

[↑ Back to contents](#contents)

## Security, audit and the pipeline

**Passkey**  
A sign-in key kept by your device (Windows Hello, Touch ID or Face ID, a phone, a security key), unlocked with your PIN or fingerprint. Looking Glass keeps only its public half. Your browser offers it to the real site only, so a look-alike site cannot use it. Works only on the site's host name over trusted HTTPS, never an IP address. Required at sign-in, two per person, where the sign-in check is Passkey.

**Caddy in front**  
Caddy, a web server, answers the network for Looking Glass and reads every request in full first. Keep it in front: Settings → Task monitor shows whether it is, and one command on the server adds it (sudo deploy/caddy_front.sh adopt), keeping the address and certificate.

**Security page**  
The administrator's security settings on a page of their own, opened from the header's Settings menu (the gear) or its card on the Overview: the sign-in check, the sign-in page name, the password policy, the code check and the service files. They were on Settings → General before and work as before; older links to them open this page.

**Sign-in check**  
On the Security page: how people sign in and confirm high-value actions after their password. Passkey (recommended for a site on the internet) or Authenticator code (recommended for an internal network). Changing it asks you to confirm every time, and it is in the audit log.

**Sign-in page name**  
On the Security page: the one name the sign-in pages show, in the browser tab and above the sign-in card, to everyone who opens them. Empty by default: the sign-in pages then show no name at all, only "Sign in", so an internet scanner has nothing to recognise. It is separate from the organisation's name, which only the advisories carry. Only administrators set it; saving it asks you to confirm it's you, and every change is in the audit log.

**Update (Settings)**  
Settings → Update: Check for an update looks for a newer release; Update backs up, checks the maintainer's signature, installs with its libraries, restarts and checks that Looking Glass is up. If a step fails, the release you have now is kept or put back, or the result says what to do. Verify against the signed release compares every code file with it and changes nothing. Only a signed, newer release is installed; each run is in the audit log.

**People codes**  
What pages carry instead of sign-in names: an opaque code per account, made with this installation's own key, kept on the server. A saved page or a screenshot of the browser's developer tools then gives away no half of a sign-in. Nobody can change the key from the website; if it is made again, the administrators' bell and the audit log say so.

**Update helper**  
The small service that does Settings → Update on the server, as the installation's own user, never as root. Installed once, in the platform folder: deploy/update_helper.sh install (it asks for sudo). Until then Settings → Update shows that command.

**Device-bound session**  
A session tied to a key your browser keeps in your computer's security chip (TPM), offered by Chrome on Windows. The key never leaves the computer, so a copied session cookie does not work anywhere else, not even on the same network, and moving between networks does not sign you out. Nothing to set up; other browsers keep the usual protection.

**Bound cookie**  
The short-lived cookie (10 minutes by default) of a device-bound session. It names the address it was issued to, and only the browser holding the session's key can renew it, by signing a fresh challenge from Looking Glass.

**Desktop site**  
A setting in the browser of a phone or tablet: pages then look as on a computer, and the browser gives itself another name. You stay signed in where its maker publishes the exact name it then sends.

**Idle session**  
A sign-in that nobody uses ends by itself. Pressing, typing and scrolling are use; a page that only stands open is not. Text you have not saved stays readable.

**Confirm it's you (fresh check)**  
The question Looking Glass asks before a high-value action: a passkey where the sign-in check is Passkey, otherwise a fresh code from your authenticator app (or a passkey you added). It stops malware that has taken over a signed-in browser. One confirmation covers 10 minutes of high-value actions.

**Every-time action**  
A high-value action that asks you to confirm it's you each time, even within the 10 minutes: changing accounts, roles or sign-up links, the password policy, the pipeline's API key, a connector, a key of an outside source, a passkey or the sign-in check, turning the quarterly purge on or off, updating Looking Glass.

**Reset passkeys**  
An administrator's action on Admin → Users for someone who lost their devices: their passkeys are removed, and at their next sign-in they register new ones. It asks the administrator to confirm it's them, and it is in the audit log.

**Connector**  
Looking Glass sending its own analysis of the reports to the CSIRT's own OpenCTI or MISP, set up by an administrator on Settings → Connectors. It only sends; nothing comes back. Shadowserver's raw rows, findings, notes, names of people, time to act and combination codes are never sent, and the devices go as victims, never as indicators to block.

**Connector target**  
One OpenCTI or MISP that receives: its address, its key (stored encrypted, never shown again), its TLP (AMBER unless chosen) and what it receives (networks, address blocks, ranges; nothing until something is ticked). It is saved only after its test passed, and saved off.

**Paused target**  
A target that stopped sending because its checks before a send failed, or three runs in a row failed (a send or a withdrawal the target refused). Settings → Connectors says why; once the cause is fixed on the platform, an administrator turns it on again.

**Key of an outside source**  
What a source such as Mapbox knows this installation by. An administrator adds it in Settings → Keys, where it is tested and stored encrypted.

**LG Activity**  
The page about Looking Glass itself, in the Settings menu (administrators; the auditor reads only): who asked this server for what, the attack stories, who is locked, and how too many requests are slowed down.

**Attack story**  
In LG Activity: a group of events that likely belong together. Each is a case that an administrator takes and closes with a result. Likely, not proven: the owner of an attacking host may be a victim.

**Classification (LG Activity)**  
In LG Activity: a name for how a host behaved here, and how sure it is. It does not say who is behind the host. "Not yet classified" is not a clean bill: the host's window says why it has no name.

**Linked hosts**  
In LG Activity: hosts that left the same traces, drawn on one clock in their attack story. Alike is a clue, not proof of one person, and a link locks nobody. An earlier visitor can be among them, without an address.

**Followed within seconds**  
One host was sent to the sign-in page, and another one opened it moments later. A clue, not proof of one person.

**Attack pattern**  
In LG Activity: behaviour that several hosts share or one host repeats. A likeness, not proof that the same person is behind them.

**Hostile event**  
In LG Activity: a request or sign-in attempt that looks like an attack, for example a guessed password or a search for a file that has no place here.

**Foreign resource probe**  
A request for a page or file of a product that does not run here. It shows what was tried, not that it worked.

**Payload**  
In LG Activity: what followed the "?" in a request for a page that does not exist here. It shows what the sender was after, is only ever shown as text and is kept for 7 days. What is named like a password or key is left out.

**Impact assessment**  
In LG Activity: how far the attacking hosts got: pages served, data returned, sign-ins and open sessions.

**Host compromise assessment**  
How likely it is that an attacking host is itself broken into. Read from its behaviour here and from public data; nothing is sent to the host.

**Abuse score**  
LG Activity's own estimate of how strongly a host's behaviour here points to an attack.

**Baseline**  
What is usual for a figure: the middle value of the periods before it that are just as long.

**Client signature**  
How a visitor's program introduces itself. It can send any name, so the same one is a likeness, never proof.

**Communications map**  
The map in LG Activity with a line from each host to this Looking Glass. The places are estimates.

**Heat map**  
The map in LG Activity that glows where most of the hostile events come from. The activity heatmap beside it shows the weekdays and hours instead.

**Abuse protection**  
Too many requests from one address are slowed down (rate limited), for everybody alike, so that the site stays usable. An administrator can also have such an address locked by itself.

**Access lock**  
An address or account that cannot sign in for now, because of what was seen from it. An administrator can lift it.

**External sources**  
In LG Activity: services outside that may know something about an attacking host (Shodan InternetDB, AbuseIPDB, GreyNoise, MaxMind GeoLite). Each is off until an administrator enables it, and asking one discloses the host's address to it. Looking Glass does not verify what they say, and it is no part of the abuse score.

**Activity report**  
A report to another CSIRT, or to a network's owner, about hosts seen attacking this Looking Glass: a PDF and the log lines. An administrator starts it in LG Activity (code LG-T-…), an analyst confirms, management approves, an advisor writes it and sends it by mail. Each receiver's report holds its own hosts only.

**Location data**  
Lists on this server that give the network, country, region and city of an address in LG Activity: DB-IP City Lite (CC BY 4.0) and two public network lists. Always an estimate, and a city is often wrong. Off until an administrator agrees, in the installer or in Settings → General → Location data.

**OpenCTI and MISP**  
Two free, open-source threat intelligence platforms many CSIRTs run: OpenCTI (by Filigran) and MISP (the MISP Project). Looking Glass sends to OpenCTI in STIX 2.1 over TAXII, the OASIS standards for threat information and for sending it, and to MISP through its own API.

**Data sent out**  
The Audit portal's tab for the connectors: every OpenCTI and MISP target as it is set up, and everything Looking Glass sent, sent again, revoked or failed to send in the period, with totals. Read only; never a key.

**Revoked (OpenCTI)**  
Marked as no longer valid, without being deleted. Looking Glass revokes what it sent for a report day when it is no longer true for that day (a device taken out of what the target receives) or when the quarterly purge removed the day; in MISP that day's tags are removed or its event deleted.

**Masking**  
What viewers without the unmasked permission see instead of real data: every IP address becomes an opaque label (Host 3f9a2c41b07e) that cannot be turned back into the address, network names become aliases (Telco 1) and host names are removed. Researchers never see a constituent's IP address; report data (banners, URLs, user agents, DNS and SNI values, patterns) is shown to them as reported with the addresses in it masked, while team notes and free text also mask host names, e-mail addresses and IDs.

**Authenticator code (two-step sign-in)**  
Every account signs in with its password and a six-digit code from an authenticator app (TOTP), which changes every 30 seconds. Each code works once. Recovery codes, shown once when the authenticator is set up, replace a lost phone.

**Password expiry**  
An optional policy an administrator sets on the Security page: passwords expire after a number of days, and turning it on (or Every account now) makes every account choose a new password at its next sign-in. After the password and the authenticator code, the person sets a new password and goes straight in. Off by default, as NIST SP 800-63B advises against forced periodic changes.

**CIS mapping (not a certification)**  
Looking Glass uses the CIS Controls v8.1 as a map, to guide its security and make the auditor's work easier. The CIS safeguards next to each control check come from CIS's own mapping of the check's NIST controls and are shown exactly as CIS publishes them; beside each, as a separate badge, Looking Glass's own reading: backed (the check produces evidence for the safeguard as CIS words it), related (CIS's mapping relates it; nothing more is claimed) or not backed (the check does not look at its subject, with the reason). The CIS Controls are voluntary best practice, not a law or a requirement, and CIS issues no certificate for meeting them.

**Special report**  
A one-off dataset Shadowserver shares outside its daily reports (a campaign's victims, a historical botnet, a newly found exposure), named by the day it was shared (YYYY-MM-DD-special). Its times are often a placeholder, 00:00 on every row, and its columns differ from one special report to the next. Looking Glass loads it but keeps it out of the replay, the day's totals and the Executive 7-day comparison, so it never shows as a false spike; the intro page lists it with its rows and hosts.

**Start of work (ready time)**  
Set in Settings next to the time zone, and asked by the installer: when the team starts work. Yesterday's report day is then ready one hour before, for every role and page at once, but only when it is complete: every report received on each of the 7 days before is in, and the pattern pages are built. If not complete, Wait keeps the previous day, at most until work starts; Switch on time changes day anyway. Both say what is missing, and a later report is added and announced. Off (empty): each day starts when its reports have arrived.

**Time zone (display)**  
Chosen in Settings next to the country (for example Nairobi, UTC+3; DR Congo offers Kinshasa and Lubumbashi). Shadowserver writes every time in UTC and its day runs 00:00 to 24:00 UTC, so the platform keeps that and also shows each time in this zone, daylight saving included. For a zone at UTC (Ghana, for example) only UTC is shown.

**Audit portal**  
The auditor's page (/audit), read only: the audit log by tab (sign-ins, accounts, sessions, configuration, data access and exports, workflow, system), a dashboard of key figures, the control checks, the access review, the log's integrity, the sender check, and evidence to take away (CSV, the evidence report, the proof package).

**Code check (fingerprints)**  
A daily comparison of the installed code files with the list of fingerprints the release shipped. It names files that were changed or added, so an administrator can keep them or move them to quarantine.

**Sign-in without a recorded finish**  
A right password after which the audit log holds no finished sign-in. Ask the person; if it was not them, have the password changed. Listed on the Audit portal, Authentication, Suspicious; the ones to look at first are also in the administrators' bell.

**Incident assessment**  
Seven questions after a break-in, answered from this server's own records: yes, seen here; nothing seen; or cannot be known from this server. Nothing seen means only that the records that were read hold no such line.

**Audit log (hash chain)**  
The record of who did what, when and from where on Looking Glass. Each entry holds the hash of the entry before it, so changing, inserting or removing any entry breaks the chain from that point; archives and removals by the retention period are recorded in the chain too. The Audit portal checks it, and anyone can check it independently with the proof package.

**Data access log**  
The audit log's record of who looked at host-level data: the map's events, the services records, one host's activity, the hosts behind a figure, a record's details, an analysis, and every download of host lists. Each entry says who, when, from where and what was selected (every filter of the view); hosts appear by their reference, never their IP address. Repeated views share an entry; every download is recorded, the same list downloaded twice included.

**Unusually many hosts shown**  
One person was shown more different hosts within an hour than the limit set in .env (VIEW_HOSTS_FLOOR, VIEW_HOSTS_SHARE). It stands in the audit log and in the administrators' bell. Nothing is refused: ask the person what they were working on.

**Scripted click refused**  
A high-value action was started by a script in the page, such as a browser extension, and not by a person's click or key. Looking Glass refuses simple scripted clicks and notes them in the audit log. Press the button yourself.

**Retention note and rotation entry**  
When the audit log grows, its older entries are moved to a compressed archive, and the move is recorded in the chain itself (the rotation entry: the archive's name, entry count, dates and last link). When the retention period removes an archive, a retention note keeps its last link, so the chain can still be checked from there. An archive that is missing with no matching note, or a note that does not match the archive's rotation entry, breaks the chain.

**Control check (LG-01 … LG-15)**  
An automated check of one of Looking Glass's own controls (for example LG-01 multi-factor authentication, LG-06 failed sign-ins, LG-10 audit log protection), with the evidence from its records. Each is mapped to the NIST SP 800-53 controls it supports and, through them, to CIS Controls safeguards. They give evidence, not a pass or fail: the conclusion is the auditor's.

**NIST SP 800-53**  
The US National Institute of Standards and Technology's catalogue of security and privacy controls (Revision 5, release 5.2.0), for example IA-2(1) multi-factor authentication or AU-9 protection of audit information. The control checks cite the controls they support by their official titles.

**CIS Controls (safeguard)**  
The Center for Internet Security's Critical Security Controls v8.1: prioritised safeguards such as 8.5 Collect Detailed Audit Logs. Looking Glass lists, for each control check, the safeguards CIS's own official mapping relates to its NIST controls, with CIS's relationship (equivalent, subset or superset), so one chain reads LG → NIST → CIS. CIS Controls © Center for Internet Security, used under CC BY-NC-ND 4.0.

**Proof package**  
A ZIP the auditor downloads from the Audit portal: the audit log's files exactly as stored, the whole log as a spreadsheet (audit_log.csv, one row per entry, numbered as in the chain), a manifest with the SHA-256 of every file, and a short verifier in plain Python that recomputes the chain on the auditor's own computer, without trusting Looking Glass.

**Head (continuity check)**  
The hash of the newest entry in the audit log and its entry number. An auditor keeps it with the evidence; at the next audit, if that hash is still at that entry number, every entry up to it is unchanged, even against someone able to rewrite the whole log on the server.

**Second computer**  
An optional computer beside the server that keeps a copy of the audit log and the web requests, a few seconds after they happen, and the encrypted backups (After a break-in in the guides). The server can add to it but not change or read it back: what arrived before a break-in stays as it was. It writes a mail when the server goes silent, sends no new entry for 48 hours, or its log no longer fits the copy.

**Evidence report (PDF)**  
The Audit portal's report for a period: scope and method, key figures, the integrity of the audit log, every control check with its NIST and CIS mapping and its evidence, the access review and the privileged changes.

**Database pipeline**  
The separate program that fetches Shadowserver's reports on a schedule (usually every 30 minutes), checks and unpacks them, and loads them into MongoDB for the platforms to read. It runs on its own account and keeps its own settings and passwords.

**Report source (e-mail or Shadowserver API)**  
How the pipeline gets the reports: from the mailbox they are e-mailed to, or straight from Shadowserver's report API with an API key. If the chosen way cannot be used on a run and the other is set up, that run uses the other and its log says why. Report types Shadowserver adds later are fetched like any other.

**Sender check (DKIM)**  
For reports that arrive by e-mail: the pipeline checks each message's DKIM signature with the sender's public key from DNS, to tell genuine Shadowserver reports from forged ones. Record only keeps every result for the Audit portal; Block also holds back a report that is not validly signed by the expected signer (shadowserver.org).

**Held-back report (quarantine)**  
A report e-mail the sender check stopped: kept apart and not loaded. An administrator who knows it is genuine releases it in Settings → Workers, and it is loaded at the pipeline's next run. Released reports stay on record. One not released within the quarantine keep time (10 days unless set otherwise) has its files purged and can no longer be released; its record stays.

**Workers (Settings)**  
The Settings tab for the pipeline's own settings: how reports are fetched, the sender check, the mailbox folder, unzip limits, the Shadowserver API key, held-back reports and the reports not loaded. It is locked behind the administrator's own password; a change is a request the pipeline checks again and applies at its next run. Passwords are never shown there.

**Confirmation on the server**  
A Workers change that makes the pipeline less strict (the sender check lowered or another signer, the API given up for e-mail, a looser unzip limit, a shorter quarantine keep time, a new API key, a release) also needs someone on the server to run ./confirm_request.sh with its number on the pipeline's account. The changes listed here therefore need someone on the server as well. Accepting the mail server's expired certificate for now is asked for in Settings → Workers and checked by the pipeline itself.

**New report type**  
A Shadowserver report arriving for the first time. The pipeline notices it however it arrives and logs it, and the Audit portal's sender check lists it with whether Looking Glass's report definitions know it yet.

**Report type not used yet**  
A Shadowserver report type that arrives and is loaded into the database, but that no page of Looking Glass reads yet: for example a report with no IP address that is not an Intelligence report, or one left out in the platform's .env (EXCLUDE_COLLECTIONS, MONGO_COLLECTIONS). The administrators' bell names each such type with its files of the last 7 days and why; nothing is lost, the rows are kept.

**TLD report**  
A Shadowserver report about the domain names under your country's top-level domain (for example scan results for every .xx domain), sent beside the country reports. Its file name holds the country code followed by _tld. Looking Glass does not load TLD reports yet: the pipeline keeps them in its folders, Settings → Workers → Reports not loaded lists them, and a later update loads them.

**Reports not loaded**  
The Settings → Workers list of every report file the pipeline keeps but does not load: TLD reports, and CSV files that do not have a report file name. Grouped by kind and report type, with the first and last day, each file name in full, where it is kept and its size; the list can be downloaded as a CSV (recorded in the audit log). It reads file names only, never their content. The bell links here.

**Re-signed report**  
A report e-mail sent From shadowserver.org whose only valid DKIM signature is another domain's: a mail gateway or forwarder changed it on the way and signed it again, so Shadowserver's own signature no longer checks out. It did not pass the sender check, and the administrators' bell names the domain that signed it again. Turn on blocking once genuine reports pass (Settings → Workers).

**Not from Shadowserver**  
An e-mail in the report mailbox that the sender check finds is not Shadowserver's, such as spam. It is not a report: the check quarantines it, no report is taken from it and its links are never fetched. For a report that a mail gateway signed again, see Re-signed report. Its attachments are recorded by name, size and SHA-256. The Audit portal's Sender check counts these apart and lists them as Quarantined e-mail (PDF or CSV).

**Weak algorithm (DKIM)**  
A DKIM signature made with rsa-sha1, which RFC 8301 forbids, or with an RSA key under 1024 bits. The sender check does not accept rsa-sha1, and the Audit portal's Sender check and its Quarantined e-mail PDF and CSV say so for each e-mail where it applies.

**Quarantine keep time**  
How many days the quarantine keeps an e-mail's files: 10 unless set otherwise (QUARANTINE_KEEP_DAYS; Settings → Workers → Sender check). After that a held-back report can no longer be released; the mail server still holds the message. The record of what each e-mail was stays for good, or as many days as set beside it (QUARANTINE_RECORD_DAYS). Whatever deletes sooner is confirmed on the server first.

[↑ Back to contents](#contents)

## Related tools

Tools that CSIRTs often use alongside Looking Glass (see the [comparison](COMPARISON.md)).

**Shadowserver Foundation**  
A non-profit that scans the internet, runs sinkholes and honeypots, and sends free daily reports to network owners and national CSIRTs about the threats seen in their networks.

**IntelMQ**  
A free, open-source tool from CERT.at for collecting, parsing, enriching and distributing security feeds, including Shadowserver's, and for notifying the owners of affected hosts automatically.

**Elastic Stack (Elasticsearch, Kibana, Logstash)**  
A search and analytics platform with a free self-managed tier. It stores and searches any data at scale; dashboards for Shadowserver reports are designed in Kibana by each team.

**Shadowserver Dashboard**  
Shadowserver's public website of country-level statistics (up to two years), with nothing to install.

**MongoDB**  
The database Looking Glass uses: one collection per Shadowserver report type, loaded by the database pipeline.

**Malpedia**  
Fraunhofer FKIE's reference library of malware families and threat actors, used to explain infections.

**geoBoundaries**  
Open boundaries of every country's first-level regions, each under its own licence, used for the regions maps.

[↑ Back to contents](#contents)

## A–Z index

["This pattern is also seen at other networks"](#using-the-platform) · 
[A pattern in the analysis window (analysts)](#using-the-platform) · 
[A pattern's host table](#using-the-platform) · 
[A thread's normal](#using-the-platform) · 
[Abnormal issue count](#using-the-platform) · 
[Abnormal issue count](#using-the-platform) · 
[Abuse protection](#security-audit-and-the-pipeline) · 
[Abuse score](#security-audit-and-the-pipeline) · 
[Access lock](#security-audit-and-the-pipeline) · 
[Across reports: how devices are matched](#using-the-platform) · 
[Actively exploited (CISA KEV)](#accounts-roles-and-permissions) · 
[Activity by 15 minutes](#numbers-and-measures) · 
[Activity level](#numbers-and-measures) · 
[Activity report](#security-audit-and-the-pipeline) · 
[Address block](#who-and-where) · 
[Admin (role)](#accounts-roles-and-permissions) · 
[Advisor (role)](#accounts-roles-and-permissions) · 
[Advisory](#accounts-roles-and-permissions) · 
[Affected city](#who-and-where) · 
[AI attack framework](#publicly-accessible--vulnerable-services) · 
[All of the day's connections (map)](#using-the-platform) · 
[Also described by](#accounts-roles-and-permissions) · 
[Analysis view](#using-the-platform) · 
[Analyst (role)](#accounts-roles-and-permissions) · 
[Analyst code (LG-A)](#accounts-roles-and-permissions) · 
[Announced ranges](#who-and-where) · 
[ATT&CK mapping](#accounts-roles-and-permissions) · 
[ATT&CK technique](#accounts-roles-and-permissions) · 
[Attack pattern](#security-audit-and-the-pipeline) · 
[Attack story](#security-audit-and-the-pipeline) · 
[Attack type](#threats) · 
[Audit log (hash chain)](#security-audit-and-the-pipeline) · 
[Audit portal](#security-audit-and-the-pipeline) · 
[Auditor (role)](#accounts-roles-and-permissions) · 
[Authenticator code (two-step sign-in)](#security-audit-and-the-pipeline) · 
[Back](#using-the-platform) · 
[Baseline](#security-audit-and-the-pipeline) · 
[Beacon code (LG-B)](#accounts-roles-and-permissions) · 
[Beacon status](#threats) · 
[Beaconing](#numbers-and-measures) · 
[Botnet](#threats) · 
[Botnet C2](#threats) · 
[Bound cookie](#security-audit-and-the-pipeline) · 
[Brute force](#threats) · 
[C2 (command and control)](#threats) · 
[C2 / sinkhole domains](#threats) · 
[Caddy in front](#security-audit-and-the-pipeline) · 
[Certificate and TLS facts](#accounts-roles-and-permissions) · 
[CIS Controls (safeguard)](#security-audit-and-the-pipeline) · 
[CIS mapping (not a certification)](#security-audit-and-the-pipeline) · 
[Classification (LG Activity)](#security-audit-and-the-pipeline) · 
[Client signature](#security-audit-and-the-pipeline) · 
[Code check (fingerprints)](#security-audit-and-the-pipeline) · 
[Combination](#accounts-roles-and-permissions) · 
[Combination code (LG-C, LG-X)](#accounts-roles-and-permissions) · 
[Combination search](#accounts-roles-and-permissions) · 
[Communications map](#security-audit-and-the-pipeline) · 
[Confirm it's you (fresh check)](#security-audit-and-the-pipeline) · 
[Confirmation on the server](#security-audit-and-the-pipeline) · 
[Connector](#security-audit-and-the-pipeline) · 
[Connector target](#security-audit-and-the-pipeline) · 
[Constituency (Settings)](#publicly-accessible--vulnerable-services) · 
[Constituent (column)](#who-and-where) · 
[Control check (LG-01 … LG-15)](#security-audit-and-the-pipeline) · 
[Copy (recorded)](#threats) · 
[Country (Settings)](#publicly-accessible--vulnerable-services) · 
[Critical](#threats) · 
[Cross-organisation pattern](#using-the-platform) · 
[Cross-report hosts](#numbers-and-measures) · 
[CSIRT](#the-basics) · 
[CTID mapping (CVE techniques)](#accounts-roles-and-permissions) · 
[Current time (UTC)](#the-basics) · 
[CVE](#accounts-roles-and-permissions) · 
[CVSS score](#accounts-roles-and-permissions) · 
[Data access log](#security-audit-and-the-pipeline) · 
[Data sent out](#security-audit-and-the-pipeline) · 
[Database pipeline](#security-audit-and-the-pipeline) · 
[DDoS](#threats) · 
[Decoded beacon](#threats) · 
[Decoded beacons](#numbers-and-measures) · 
[Decoding request](#accounts-roles-and-permissions) · 
[Decoy name](#threats) · 
[Deleted account's e-mail address (keyed hash)](#accounts-roles-and-permissions) · 
[Demo mode](#using-the-platform) · 
[Desktop site](#security-audit-and-the-pipeline) · 
[Destination](#who-and-where) · 
[Destination IPs](#who-and-where) · 
[Device-bound session](#security-audit-and-the-pipeline) · 
[Devices and repeating devices (↻)](#accounts-roles-and-permissions) · 
[Disabled account](#accounts-roles-and-permissions) · 
[Display quality (Auto / Full / Lite)](#using-the-platform) · 
[DNS Open Resolvers](#publicly-accessible--vulnerable-services) · 
[Drafted / Sent (advisory)](#accounts-roles-and-permissions) · 
[Encoded request](#threats) · 
[EPSS](#accounts-roles-and-permissions) · 
[Event](#the-basics) · 
[Event stream](#using-the-platform) · 
[Event time (UTC)](#the-basics) · 
[Events yesterday](#numbers-and-measures) · 
[Every-time action](#security-audit-and-the-pipeline) · 
[Evidence report (PDF)](#security-audit-and-the-pipeline) · 
[Exposed host](#publicly-accessible--vulnerable-services) · 
[External (role)](#accounts-roles-and-permissions) · 
[External sources](#security-audit-and-the-pipeline) · 
[Filters](#using-the-platform) · 
[Finding](#accounts-roles-and-permissions) · 
[First administrator](#accounts-roles-and-permissions) · 
[Follow-up (details lists)](#using-the-platform) · 
[Followed within seconds](#security-audit-and-the-pipeline) · 
[Foreign resource probe](#security-audit-and-the-pipeline) · 
[Head (continuity check)](#security-audit-and-the-pipeline) · 
[Header menus](#using-the-platform) · 
[Heat map](#security-audit-and-the-pipeline) · 
[Held-back report (quarantine)](#security-audit-and-the-pipeline) · 
[Honeypot](#threats) · 
[Host compromise assessment](#security-audit-and-the-pipeline) · 
[Hostile event](#security-audit-and-the-pipeline) · 
[Hosts in several reports](#publicly-accessible--vulnerable-services) · 
[Hosts with multiple issues](#publicly-accessible--vulnerable-services) · 
[Hosts with multiple threats](#numbers-and-measures) · 
[Idle session](#security-audit-and-the-pipeline) · 
[Impact assessment](#security-audit-and-the-pipeline) · 
[Incident assessment](#security-audit-and-the-pipeline) · 
[Indicator](#accounts-roles-and-permissions) · 
[Industry (Shadowserver)](#who-and-where) · 
[Infection / category](#threats) · 
[Intel](#using-the-platform) · 
[Intel gathered](#accounts-roles-and-permissions) · 
[Internal network (any computer on it)](#threats) · 
[IP address](#who-and-where) · 
[Issue](#publicly-accessible--vulnerable-services) · 
[Key findings](#using-the-platform) · 
[Key of an outside source](#security-audit-and-the-pipeline) · 
[Kind of ask (Indicators, Organisational patterns)](#using-the-platform) · 
[Known pattern](#using-the-platform) · 
[Learned bar](#using-the-platform) · 
[LG Activity](#security-audit-and-the-pipeline) · 
[Linked hosts](#security-audit-and-the-pipeline) · 
[Location data](#security-audit-and-the-pipeline) · 
[Looking Glass asks](#using-the-platform) · 
[Looking Glass asks (lead)](#accounts-roles-and-permissions) · 
[Looking Glass definition](#accounts-roles-and-permissions) · 
[Make analyst code (from a pattern)](#using-the-platform) · 
[Malpedia](#accounts-roles-and-permissions) · 
[Management (role)](#accounts-roles-and-permissions) · 
[Management portal (Executive)](#accounts-roles-and-permissions) · 
[Masking](#security-audit-and-the-pipeline) · 
[Median](#numbers-and-measures) · 
[Median repeat interval](#numbers-and-measures) · 
[MISP Galaxy](#accounts-roles-and-permissions) · 
[Mitigation (How to defend)](#accounts-roles-and-permissions) · 
[MITRE ATT&CK](#accounts-roles-and-permissions) · 
[Needle through the haystack](#accounts-roles-and-permissions) · 
[Network (ASN)](#who-and-where) · 
[New report type](#security-audit-and-the-pipeline) · 
[New, Growing, Known (a pattern's label)](#using-the-platform) · 
[NIST SP 800-53](#security-audit-and-the-pipeline) · 
[No source knows this name](#accounts-roles-and-permissions) · 
[Not from Shadowserver](#security-audit-and-the-pipeline) · 
[Note (researcher)](#accounts-roles-and-permissions) · 
[Observed / Known for this malware / Possible](#accounts-roles-and-permissions) · 
[OpenCTI and MISP](#security-audit-and-the-pipeline) · 
[Organisational pattern](#using-the-platform) · 
[Organisational pattern (on a finding)](#using-the-platform) · 
[Organisational pattern (window item)](#using-the-platform) · 
[Organisations affected](#using-the-platform) · 
[Other address ranges](#who-and-where) · 
[Passkey](#security-audit-and-the-pipeline) · 
[Password expiry](#security-audit-and-the-pipeline) · 
[Pattern code (on the Combinations page)](#using-the-platform) · 
[Pattern columns](#accounts-roles-and-permissions) · 
[Pattern figures on the map](#using-the-platform) · 
[Paused target](#security-audit-and-the-pipeline) · 
[Payload](#security-audit-and-the-pipeline) · 
[Peak](#numbers-and-measures) · 
[People codes](#security-audit-and-the-pipeline) · 
[Permission](#accounts-roles-and-permissions) · 
[Pin](#using-the-platform) · 
[Playback speed](#using-the-platform) · 
[Population report](#publicly-accessible--vulnerable-services) · 
[Proof package](#security-audit-and-the-pipeline) · 
[Publicly accessible / vulnerable services](#publicly-accessible--vulnerable-services) · 
[Quarantine keep time](#security-audit-and-the-pipeline) · 
[Quarterly purge](#threats) · 
[Quarterly report](#threats) · 
[Re-signed report](#security-audit-and-the-pipeline) · 
[Record](#publicly-accessible--vulnerable-services) · 
[Records (network list)](#who-and-where) · 
[Regions heatmap](#publicly-accessible--vulnerable-services) · 
[Replay (minus 24 h)](#the-basics) · 
[Replay time (UTC)](#the-basics) · 
[Replayed so far](#numbers-and-measures) · 
[Reply (on a finding)](#accounts-roles-and-permissions) · 
[Report](#the-basics) · 
[Report (PDF + CSV)](#accounts-roles-and-permissions) · 
[Report family](#publicly-accessible--vulnerable-services) · 
[Report out of date (advisory)](#accounts-roles-and-permissions) · 
[Report per network provider](#accounts-roles-and-permissions) · 
[Report source (e-mail or Shadowserver API)](#security-audit-and-the-pipeline) · 
[Report type not used yet](#security-audit-and-the-pipeline) · 
[Reports](#numbers-and-measures) · 
[Reports not loaded](#security-audit-and-the-pipeline) · 
[Request path](#who-and-where) · 
[Research page](#using-the-platform) · 
[Researcher/TI (role)](#accounts-roles-and-permissions) · 
[Researcher/TI rating](#threats) · 
[Reset passkeys](#security-audit-and-the-pipeline) · 
[Residential proxy](#threats) · 
[Retention note and rotation entry](#security-audit-and-the-pipeline) · 
[Revoked (OpenCTI)](#security-audit-and-the-pipeline) · 
[Role](#accounts-roles-and-permissions) · 
[Scanning](#threats) · 
[Scripted click refused](#security-audit-and-the-pipeline) · 
[Seal](#threats) · 
[Second computer](#security-audit-and-the-pipeline) · 
[Sectors (network type)](#who-and-where) · 
[Security page](#security-audit-and-the-pipeline) · 
[Seen in / Last seen](#accounts-roles-and-permissions) · 
[Sender check (DKIM)](#security-audit-and-the-pipeline) · 
[Service files](#who-and-where) · 
[Services constellation](#publicly-accessible--vulnerable-services) · 
[Severity](#threats) · 
[Severity map](#threats) · 
[Shadowserver](#the-basics) · 
[Shadowserver's mapping for an event](#accounts-roles-and-permissions) · 
[Share of all events](#numbers-and-measures) · 
[Sign-in check](#security-audit-and-the-pipeline) · 
[Sign-in page name](#security-audit-and-the-pipeline) · 
[Sign-in without a recorded finish](#security-audit-and-the-pipeline) · 
[Sign-up link](#threats) · 
[Sign-up that made no account](#threats) · 
[Sinkhole](#threats) · 
[Source host](#who-and-where) · 
[Spam link host](#accounts-roles-and-permissions) · 
[Special report](#security-audit-and-the-pipeline) · 
[Spike notice](#numbers-and-measures) · 
[Start of work (ready time)](#security-audit-and-the-pipeline) · 
[Tag](#threats) · 
[Target country](#who-and-where) · 
[Target port](#who-and-where) · 
[The window's rail figures](#using-the-platform) · 
[Threat actor](#accounts-roles-and-permissions) · 
[Ticking a pattern's issues](#using-the-platform) · 
[Time zone (display)](#security-audit-and-the-pipeline) · 
[TLD report](#security-audit-and-the-pipeline) · 
[TLP (Traffic Light Protocol)](#accounts-roles-and-permissions) · 
[Trace a leak](#threats) · 
[Unusual activity](#using-the-platform) · 
[Unusually many hosts shown](#security-audit-and-the-pipeline) · 
[Update (Settings)](#security-audit-and-the-pipeline) · 
[Update helper](#security-audit-and-the-pipeline) · 
[User agent](#who-and-where) · 
[Visitors](#threats) · 
[Watched thread](#using-the-platform) · 
[Weak algorithm (DKIM)](#security-audit-and-the-pipeline) · 
[Workers (Settings)](#security-audit-and-the-pipeline)
