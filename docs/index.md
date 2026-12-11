---
title: Looking Glass
hide:
  - navigation
  - toc
---

!!! note "prod stable is out"
    The first production release, tested in full: use it for your constituency. Install it with `git clone`, as
    [Installing](INSTALLATION.md) shows: a clone gets every patch, the matching libraries bundle and new features
    through [Updating](INSTALLATION.md#updating). The prod stable release is still on the Releases page, but the clone
    is the preferred way. Releases called **prod experimental** carry new features still being tried out, and say so
    on their release page.

<div class="lg-hero" markdown>

<div class="lg-hero-mark" aria-hidden="true"><svg class="lgh-logo" viewBox="0 0 32 32" width="88" height="88">
<defs><linearGradient id="lgh-arc" x1="8" y1="18" x2="20" y2="11" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#5b8def"/><stop offset="1" stop-color="#e5484d"/></linearGradient><clipPath id="lgh-lens"><circle cx="14" cy="14" r="8.9"/></clipPath></defs>
<circle class="lgh-glass" cx="14" cy="14" r="8.9" fill="#141417"/>
<g class="lgh-grid" clip-path="url(#lgh-lens)" fill="none" stroke="#ededef" stroke-opacity=".18" stroke-width=".8"><ellipse cx="14" cy="14" rx="9" ry="3.4"/><ellipse cx="14" cy="14" rx="3.6" ry="9"/></g>
<path class="lgh-arc" d="M8.4 18.2 Q12.4 6.6 19.4 11.6" fill="none" stroke="url(#lgh-arc)" stroke-width="1.7" stroke-linecap="round" pathLength="100"/>
<circle class="lgh-src" cx="8.4" cy="18.2" r="1.5" fill="#5b8def"/>
<circle class="lgh-ring" cx="19.4" cy="11.6" r="2.7" fill="none" stroke="#e5484d" stroke-width=".8"/>
<circle class="lgh-hit" cx="19.4" cy="11.6" r="1.5" fill="#e5484d"/>
<circle class="lgh-rim" cx="14" cy="14" r="10" fill="none" stroke="#ededef" stroke-width="2" pathLength="100"/>
<path class="lgh-handle" d="M21.4 21.4 L27.6 27.6" stroke="#ededef" stroke-width="3" stroke-linecap="round" pathLength="100"/>
</svg></div>

<p class="lg-eyebrow">Free and open source · built in Africa, for CSIRTs in every country</p>

# Your Shadowserver reports, replayed as a living picture of your country

<p class="lg-lede">Looking Glass turns the daily Shadowserver reports into two live platforms, analysis that finds
the few devices that matter, and reports you can send. One modest server and a guided installer: useful on day one.</p>

[Install it](INSTALLATION.md){ .md-button .md-button--primary }
[Read the user guide](USER_GUIDE.md){ .md-button }
[See it used](USE_CASES.md){ .md-button }

<p class="lg-badges"><a href="https://www.bestpractices.dev/projects/16699"><img src="https://www.bestpractices.dev/projects/16699/badge" alt="OpenSSF Best Practices"></a></p>

<p align="center"><a href="https://phosvista.org"><img src="assets/phosvista-community-badge.svg" alt="PhosVista Community: an enlightened perspective on cyber threats" height="64"></a></p>

</div>

<div class="lg-hero-film" markdown>
<!-- film: overview compact -->
</div>

## Where to start

Not sure which role you are? [Who does what](ROLES.md) maps each Looking Glass role to the roles of a CSIRT, a SOC
and a cybersecurity division with GRC, with sources.

<div class="grid cards" markdown>

-   :material-download-circle-outline:{ .lg-ic .blue } **Install**

    ---

    Ubuntu 24.04 or later, on a server, a virtual machine or WSL 2. The installer asks, checks every answer on the
    spot, and installs everything.

    [Installation](INSTALLATION.md) · [Connecting the mailbox](MAIL_SETUP.md)

-   :material-radar:{ .lg-ic .violet } **Analysts**

    ---

    The two platforms, one-click analysis, the hosts to follow up first, and a report per network provider to
    attach to an advisory.

    [User guide](USER_GUIDE.md) · [Use cases](USE_CASES.md)

-   :material-flask-outline:{ .lg-ic .amber } **Researchers**

    ---

    The Definitions page: what the reports carry for every name, the exact combinations, notes with codes, and
    what Looking Glass asks you to look into.

    [Use cases](USE_CASES.md) · [Glossary](GLOSSARY.md)

-   :material-chart-box-outline:{ .lg-ic .teal } **Management**

    ---

    The Executive portal: aggregated figures only, never an address, compared with a 7-day baseline, with a
    one-click executive report.

    [User guide](USER_GUIDE.md) · [Features](FEATURES.md)

-   :material-email-fast-outline:{ .lg-ic .blue } **Advisors**

    ---

    Write the advisory for each organisation, with its devices, impact and recommended actions, and send it.

    [Advisories](USER_GUIDE.md#advisories-the-advisor) · [Who does what](ROLES.md)

-   :material-clipboard-check-outline:{ .lg-ic .slate } **Auditors and GRC**

    ---

    The Audit portal: who did what and when, the access review, the controls mapping and Trace a leak, never the
    threat data.

    [How the audit log proves itself](AUDIT_LOG_PROOF.md) · [Who does what](ROLES.md)

-   :material-eye-outline:{ .lg-ic .teal } **Constituents and other CSIRTs**

    ---

    A masked, read-only view to compare trends: no address, host name or real network name.

    [Who does what](ROLES.md)

-   :material-shield-lock-outline:{ .lg-ic .red } **Administrators**

    ---

    Accounts, roles, two-factor sign-in, sessions, the audit log, backups and the checks that prove each
    protection on your own installation.

    [Operations](OPERATIONS.md) · [Security](SECURITY.md)

-   :material-scale-balance:{ .lg-ic .slate } **Comparing tools**

    ---

    Looking Glass complements IntelMQ and the Elastic Stack: IntelMQ notifies, Elastic searches, Looking Glass
    shows.

    [The honest comparison](COMPARISON.md)

</div>

## The story behind it

Botnets get taken down; the infected devices don't get cleaned. When Google moved against the XCPE botnet on
2 November 2026, its command servers went dark, but the malware sat in the TV boxes' firmware, so the boxes kept
calling. Emotet, Qakbot and BadBox tell the same story, and Shadowserver reports those calls every day, free, to
national CSIRTs. Someone still has to find each device and reach the network it sits on.

Looking Glass began with a question its creator kept hearing from CSIRT members across Africa: how do we process the
Shadowserver data? This film tells how that question became a web that connects every report, so a CSIRT can go for
the device that tugs on the most threads.

<!-- film: origin-story -->

Every scene is animation with made-up data: every IP address, network name and AS number in it is fictional. The
sources for each fact are in the film's description on YouTube.

## The idea behind it: the orb-weaver

An orb-weaver does not watch for prey. It waits at the hub and feels the vibrations in its threads, and can tell what
has been caught from the way they tremble. Looking Glass works the same way: each report is a thread, the same address
joins them, and the team moves on the tug. Even the husks it leaves in the web stay behind as a record of every catch,
the way the Looking Glass audit system keeps a record of every action: each entry is chained to the one before it, a
signed checkpoint of the chain is made every day, and an auditor checks it with their own verifier against the copies
kept off the server, so an entry taken out or changed shows ([How the audit log proves itself](AUDIT_LOG_PROOF.md)).
This short film by the Butterfly Pavilion shows a real orb-weaver at work.

<!-- film: orb-weaver -->

The film belongs to the Butterfly Pavilion and plays from its own YouTube channel, not the Looking Glass creator's
channel.

## See it working

First the use cases, a needle through the haystack; then the new role, the advisor, from finding to advisory; then
decoded beacons, what an encoded request holds.

<div class="lg-films" markdown>
<!-- film: use-cases compact -->
<!-- film: finding-to-advisory compact -->
<!-- film: decoded-beacons compact -->
</div>

The chapters of each film are on its page: the use cases at the top of [Use cases](USE_CASES.md), From finding
to advisory under
[Advisories](USER_GUIDE.md#advisories-the-advisor) in the user guide, and Decoded beacons under
[the map](USER_GUIDE.md#3-reported-network-communications-the-map) in the user guide.

## How it works

The teardown film takes Looking Glass apart, piece by piece: a Shadowserver report and its fields, the web that links
the same addresses across reports, the team that shares the work, and the system itself.

<!-- film: teardown -->

Every address, website and network name in the film is fictional.

<div class="lg-steps" markdown>

1. **Collect.** The database pipeline fetches your Shadowserver reports with your Shadowserver API key, or reads the
   mailbox that receives them (Gmail / Google Workspace, Microsoft 365 or any IMAP server), falling back from one to
   the other when needed. It skips what it already has.
2. **Load.** Each report goes into MongoDB, one collection per report type, without duplicates.
3. **Replay.** Shadowserver sends a day's reports during the next day; Looking Glass replays that day in full, at
   the same time of day, so a wall screen always shows a living picture.
4. **Analyse and share.** Analysts drill down and export; researchers define and explain; executives get
   aggregates; advisors write the advisories; constituents and other CSIRTs compare trends, masked.

</div>

## A needle through the haystack

Instead of forwarding a network operator thousands of reported addresses, narrow the day's reports step by step
(actively exploited, seen by several reports, the same exact combination on many devices, repeating) to the few
devices most likely to matter, send that operator a short, explained report, then take the next.

<div class="lg-pair" markdown>
![Looking Glass asks: the matches worth a researcher's eye](media/screens/62-definitions-leads.png)
![Combinations: the devices behind a code](media/screens/68-combinations.png)
</div>

[Follow the use cases step by step](USE_CASES.md){ .md-button .md-button--primary }

## Acknowledgements

The creator of Looking Glass is deeply grateful to the mentor **Kwadwo Osafo-Maafo**, over a period of years, for helping
build critical thinking skills and careful deliberation on ideas and systems, for building on those skills, and for pointing
out what to learn and which aspects of cyber threat intelligence to take seriously.

<p class="lg-fine">Every screenshot uses dummy data: documentation IP ranges (RFC 5737 / RFC 2544 / RFC 3849), private AS
numbers and fictional network names. Looking Glass is free software under the
<a href="https://github.com/anonghosty/looking-glass/blob/main/LICENSE">GNU AGPL-3.0</a>.</p>
