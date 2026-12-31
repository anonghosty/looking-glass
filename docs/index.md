---
title: Looking Glass
hide:
  - navigation
  - toc
---

!!! note "prod stable is the release to install"
    Get it with `git clone` ([Installing](INSTALLATION.md)): [Updating](INSTALLATION.md#updating) then brings every fix,
    new feature and the matching libraries bundle. **prod experimental** releases carry features still being tried out.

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

# Your Shadowserver reports, replayed as a living picture of your country or constituency

<p class="lg-lede">Looking Glass turns the daily Shadowserver reports into two live platforms, analysis that finds
the few devices that matter, and reports you can send. One modest server and a guided installer: useful on day one.</p>

[Install it](INSTALLATION.md){ .md-button .md-button--primary }
[Read the user guide](USER_GUIDE.md){ .md-button }
[See it used](USE_CASES.md){ .md-button }

<p align="center">
  <a href="https://www.bestpractices.dev/projects/16699"><img src="https://www.bestpractices.dev/projects/16699/badge" alt="OpenSSF Best Practices" height="20"></a>&nbsp;&nbsp;<a href="https://www.bestpractices.dev/projects/16699"><img src="https://www.bestpractices.dev/projects/16699/baseline" alt="OpenSSF Baseline" height="20"></a>&nbsp;&nbsp;<a href="https://scorecard.dev/viewer/?uri=github.com/anonghosty/looking-glass"><img src="https://api.scorecard.dev/projects/github.com/anonghosty/looking-glass/badge" alt="OpenSSF Scorecard" height="20"></a>&nbsp;&nbsp;<a href="https://sonarcloud.io/summary/overall?id=anonghosty_looking-glass"><img src="https://sonarcloud.io/api/project_badges/measure?project=anonghosty_looking-glass&amp;metric=alert_status" alt="SonarCloud quality gate" height="20"></a>&nbsp;&nbsp;<a href="https://insights.linuxfoundation.org/project/anonghosty-looking-glass"><img src="https://insights.linuxfoundation.org/api/badge/health-score?project=anonghosty-looking-glass" alt="LFX Insights health score" height="20"></a>
</p>

<p align="center"><a href="https://phosvista.org"><img src="assets/phosvista-community-badge.svg" alt="PhosVista Community: an enlightened perspective on cyber threats" height="64"></a></p>

</div>

<div class="lg-hero-film" markdown>
<!-- film: overview compact -->
</div>

## Where to start

Not sure which role you are? See [Who does what](ROLES.md).

<div class="grid cards" markdown>

-   :material-download-circle-outline:{ .lg-ic .blue } **Install**

    ---

    Ubuntu 24.04 LTS or 26.04 LTS, on a server, virtual machine or WSL 2, with a guided installer.

    [Installation](INSTALLATION.md) · [Connecting the mailbox](MAIL_SETUP.md)

-   :material-radar:{ .lg-ic .violet } **Analysts**

    ---

    The two platforms, one-click analysis, and a report per network provider to attach to an advisory.

    [User guide](USER_GUIDE.md) · [Use cases](USE_CASES.md)

-   :material-flask-outline:{ .lg-ic .amber } **Researchers**

    ---

    The Definitions page: what the reports carry for every name, the exact combinations, and notes with codes.

    [Use cases](USE_CASES.md) · [Glossary](GLOSSARY.md)

-   :material-chart-box-outline:{ .lg-ic .teal } **Management**

    ---

    The Executive portal: aggregates only, never an address, against a 7-day baseline.

    [User guide](USER_GUIDE.md) · [Features](FEATURES.md)

-   :material-email-fast-outline:{ .lg-ic .blue } **Advisors**

    ---

    One advisory per organisation, with its devices, impact and recommended actions.

    [Advisories](USER_GUIDE.md#advisories-the-advisor) · [Who does what](ROLES.md)

-   :material-clipboard-check-outline:{ .lg-ic .slate } **Auditors and GRC**

    ---

    The Audit portal: who did what and when, the access review and the controls mapping, never the threat data.

    [How the audit log proves itself](AUDIT_LOG_PROOF.md) · [Who does what](ROLES.md)

-   :material-eye-outline:{ .lg-ic .teal } **Constituents and other CSIRTs**

    ---

    A masked, read-only view to compare trends: no address, host name or real network name.

    [Who does what](ROLES.md)

-   :material-shield-lock-outline:{ .lg-ic .red } **Administrators**

    ---

    Accounts, roles, two-factor sign-in, sessions, the audit log, backups and the checks.

    [Operations](OPERATIONS.md) · [Security](SECURITY.md)

-   :material-scale-balance:{ .lg-ic .slate } **Comparing tools**

    ---

    IntelMQ notifies, Elastic searches, Looking Glass shows.

    [The honest comparison](COMPARISON.md)

</div>

## The story behind it

Botnets get taken down; the infected devices keep calling, and Shadowserver reports those calls to national CSIRTs
every day. Someone still has to find each device and reach its network. Looking Glass began with a question CSIRT
members across Africa kept asking its creator: how do we process the Shadowserver data?

<!-- film: origin-story -->

Animation with made-up data; sources in the film's description on YouTube.

## The idea behind it: the orb-weaver

An orb-weaver waits at the hub and feels the vibrations in its threads. In Looking Glass each report is a thread, the
same address joins them, and the team moves on the tug; like the husks left in the web, the chained audit log keeps
every action ([How the audit log proves itself](AUDIT_LOG_PROOF.md)). A short film by the Butterfly Pavilion:

<!-- film: orb-weaver -->

The film belongs to the Butterfly Pavilion and plays from its own YouTube channel.

## See it working

Use cases, finding to advisory, and decoded beacons.

<div class="lg-films" markdown>
<!-- film: use-cases compact -->
<!-- film: finding-to-advisory compact -->
<!-- film: decoded-beacons compact -->
</div>

The chapters of each film are on its page: [Use cases](USE_CASES.md),
[Advisories](USER_GUIDE.md#advisories-the-advisor) and
[the map](USER_GUIDE.md#3-reported-network-communications-the-map) in the user guide.

## How it works

The teardown film takes Looking Glass apart piece by piece.

<!-- film: teardown -->

<div class="lg-steps" markdown>

1. **Collect** your reports with your Shadowserver API key, or from the mailbox (Gmail / Google Workspace,
   Microsoft 365 or IMAP).
2. **Load** them into MongoDB, one collection per report type, without duplicates.
3. **Replay** each day in full, at the same time of day, the day after.
4. **Analyse and share.** Analysts drill down and export; researchers define and explain; executives get
   aggregates; advisors write the advisories; constituents and other CSIRTs compare trends, masked.

</div>

## A needle through the haystack

Instead of forwarding thousands of addresses, narrow the day's reports (actively exploited, seen by several reports,
the same exact combination, repeating) to the few devices that matter, and send a short, explained report.

<div class="lg-pair" markdown>
![Looking Glass asks: the matches worth a researcher's eye](media/screens/62-definitions-leads.png)
![Combinations: the devices behind a code](media/screens/68-combinations.png)
</div>

[Follow the use cases step by step](USE_CASES.md){ .md-button .md-button--primary }

## Acknowledgements

The creator of Looking Glass is deeply grateful to the mentor **Kwadwo Osafo-Maafo** for years of help with critical
thinking, careful deliberation and which aspects of cyber threat intelligence to take seriously.

People whose reports led to a fix are thanked on [Reported and fixed](THANKS.md).

<p class="lg-fine">The screenshots of Looking Glass show made-up data: documentation and test IP ranges (RFC 5737, RFC
2544, RFC 3849), shared address space (RFC 6598), documentation and private AS numbers and fictional network names. A
demonstration with made-up data runs at <a href="https://vista.p-l-g.org">vista.p-l-g.org</a>; ask for an account at
security@p-l-g.org. Looking Glass is free software under the
<a href="https://github.com/anonghosty/looking-glass/blob/main/LICENSE">GNU AGPL-3.0</a>.</p>
