# Use case scenarios: a needle through the haystack

How a CSIRT team turns a day of Shadowserver reports into a few advisories an operator can act on, instead of a
spreadsheet of thousands of addresses. Figures and names come from the shipped **demonstration data** (fictional
networks, documentation address ranges, real public CVEs). The three stories, on screen:

[![Watch the use case scenarios (11:24) on YouTube](media/films/use-cases.jpg)](https://www.youtube.com/watch?v=TyIG8su7vNQ) <!-- film: use-cases -->

## 1. The problem: a full dump is not an advisory

In the demonstration data, one day's publicly accessible services alone are **tens of thousands of records on well over ten thousand hosts, in dozens of networks**, plus tens of thousands of sinkhole and
honeypot events; one network has **thousands of affected addresses**. Its engineer cannot tell which ten addresses
are tomorrow's ransomware incident, nothing is fixed, and the constituency learns to ignore CSIRT mail.

| What the operator receives | What happens |
|---|---|
| Thousands of addresses, every report type mixed | No starting point |
| No explanation of each finding | The risk is neither understood nor prioritised |
| The same addresses again next week | The CSIRT's mail is filtered out |
| No view of progress | Nobody knows if anything improved |

## 2. The approach: most probable first, then the next

Each step cuts the list, down to what the operator can act on today:

```mermaid
%%{init: {"themeVariables": {"fontSize": "13px"}, "flowchart": {"curve": "basis", "nodeSpacing": 24, "rankSpacing": 34, "padding": 10, "wrappingWidth": 240}}}%%
flowchart TD
    A["<b>tens of thousands of records</b><br/>well over ten thousand hosts · the day's services reports"]:::people
    B["<b>over a thousand hosts</b><br/>with a concrete issue"]:::pipe
    C["<b>82 hosts</b><br/>an actively exploited vulnerability (CISA KEV)"]:::pipe
    D["<b>46 hosts</b><br/>CVE-2025-22224 (VMware ESXi)"]:::pipe
    E["<b>42 hosts</b><br/>seen by two different reports"]:::pipe
    F["<b>21 hosts</b><br/>exactly the same five CVEs on end-of-life ESXi · code LG-C-1F7E2005"]:::pipe
    G("<b>14 hosts at one operator</b><br/>one advisory, one PDF, one CSV"):::db
    A --> B --> C --> D --> E --> F --> G
    classDef pipe fill:#4f46e5,stroke:#4338ca,color:#fff
    classDef db fill:#0f766e,stroke:#115e59,color:#fff
    classDef people fill:#475569,stroke:#334155,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

What makes a finding *probable* rather than noise:

| Signal | Where Looking Glass shows it | Why it matters |
|---|---|---|
| **Actively exploited** (CISA KEV), high CVSS, high EPSS | badges on every CVE; Definitions table; Executive | attackers are using it now |
| **Across reports** (⇄) | *Across reports* in the Definitions tables and Intel gathered | two independent sensors see the same device |
| **Exact combinations** | Intel gathered's *Combinations* (with codes) | the same flaws or indicators on many devices: one campaign, product line or fix |
| **Repeating devices** (↻) | combinations and values | not a scanning artefact |
| **Severity and peak hour** | the analysis windows, the Executive portal | what is critical, and when it is active |
| **Trend** (7-day baseline) | the Executive portal | rising problems first; a fall shows the advisories work |

Handle the top first, the next one the next day.

## 3. Who does what

| Role | Sees | Does |
|---|---|---|
| **Researcher/TI** | names, definitions, indicators, combinations; **never an address** | finds patterns, writes notes with combination codes (LG-C, LG-X), tracks a note as a finding, answers analysts |
| **Analyst** | everything, with addresses | makes analyst codes (LG-A), pulls the exact devices behind a code, sends them to management for the advisory |
| **Management** | aggregated figures, trends, regions; **never an address** | weighs a finding against the trends, decides, names who is next |
| **Advisor** | the findings approved for them, and their organisations | writes each organisation's advisory, generates the PDF, marks it sent |

They meet on **Findings** (`/findings`): each finding has a number, a status (*With management, Back with
the researcher, With the analyst, With the advisor, Closed*) and a history of every move and reply. Each hand-over
names its person, and only the people in a finding see it.

### The life of a finding

```mermaid
%%{init: {"themeVariables": {"fontSize": "13px"}, "flowchart": {"curve": "basis", "nodeSpacing": 22, "rankSpacing": 38, "padding": 10, "wrappingWidth": 230}}}%%
flowchart TD
    RN("<b>Researcher/TI</b><br/>Track as a finding"):::research
    AN("<b>Analyst</b><br/>Make analyst code"):::analyst
    M["<b>With management</b>"]:::mgmt
    R["<b>Back with the researcher</b>"]:::research
    A["<b>With the analyst</b>"]:::analyst
    V["<b>With the advisor</b>"]:::advisor
    O("<b>The organisation</b><br/>its advisory"):::ext
    C(["<b>Closed</b>"]):::closed
    T("time to act runs out<br/>30 days after its devices were last seen"):::closed
    RN -- "names a manager · LG-C, LG-X, LG-B" --> M
    AN -- "names a researcher · LG-A" --> R
    R -- "Reply to the analyst · LG-C, LG-X" --> A
    R -- "No combination of interest" --> C
    M -- "Decide: approve, names an analyst" --> A
    M -- "Decide: reject, with the reason" --> C
    A -- "Send to management, the ticked views or for the advisory" --> M
    M -- "decides the report's views, names an advisor" --> V
    V -- "Mark as sent" --> O
    O -- "every organisation's advisory sent" --> C
    T -. "Looking Glass closes it" .-> C
    classDef research fill:#0369a1,stroke:#075985,color:#fff
    classDef analyst fill:#4f46e5,stroke:#4338ca,color:#fff
    classDef mgmt fill:#6d28d9,stroke:#5b21b6,color:#fff
    classDef advisor fill:#be185d,stroke:#9d174d,color:#fff
    classDef closed fill:#475569,stroke:#334155,color:#fff
    classDef ext fill:#b45309,stroke:#92400e,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

### An analyst's view

```mermaid
%%{init: {"themeVariables": {"fontSize": "13px"}, "flowchart": {"curve": "basis", "nodeSpacing": 24, "rankSpacing": 34, "padding": 10, "wrappingWidth": 240}}}%%
flowchart TD
    W("<b>The map or the services platform</b><br/>a selection of devices"):::analyst
    K["<b>Make analyst code</b> · LG-A<br/>names a researcher"]:::analyst
    R(["<b>Back with the researcher</b>"]):::research
    D("<b>With the analyst</b><br/>approved by management, with its directive"):::mgmt
    Y("<b>With the analyst</b><br/>the researcher's reply · LG-C, LG-X"):::research
    S["<b>Search</b> on Combinations<br/>exactly the devices behind the code"]:::analyst
    V["<b>Tick the views</b> across reports<br/>drill down to what matters"]:::analyst
    G["<b>Send the ticked views to management</b><br/>or, with nothing ticked, Send to management for the advisory<br/>one organisation: a review · several: a case"]:::analyst
    M(["<b>With management</b>"]):::mgmt
    P("<b>The advisory report</b><br/>exactly these devices, per organisation"):::advisor
    W --> K --> R
    R -. "the researcher replies" .-> Y
    D -- "LG-C, LG-X or LG-B" --> S
    Y --> S
    S --> V --> G --> M
    M -. "approved: the advisor writes it" .-> P
    classDef research fill:#0369a1,stroke:#075985,color:#fff
    classDef analyst fill:#4f46e5,stroke:#4338ca,color:#fff
    classDef mgmt fill:#6d28d9,stroke:#5b21b6,color:#fff
    classDef advisor fill:#be185d,stroke:#9d174d,color:#fff
    linkStyle default stroke:#94a3b8,stroke-width:2px
```

With **Move it on**, management sends any open finding to a manager, researcher, analyst or advisor, or closes it. An analyst can ask a named manager for analysis across reports on a code's devices. An administrator can do any
role's work; the history names the role played.

## 4. Scenario one: the researcher finds the needle

**1. Researcher/TI: spot it.** On **Definitions**, sort the issues by **Hosts** (click the heading: ▲ ▼):
*Exposed admin panel* tops it with thousands of records, real but broad. Sort by **Across reports** instead:
**CVE-2025-22224** has the ⇄ flag (42 hosts in two reports) and the badges *Actively exploited · CISA KEV*.

**2. Researcher/TI: look closer.** **Intel gathered** on CVE-2025-22224: 21 hosts carry exactly *CVE-2024-22252 +
CVE-2024-37085 + CVE-2025-41236 + CVE-2025-41237 + CVE-2025-41238 + end-of-life VMware ESXi*, 12 in more than one
record; *Across reports* shows 19 hosts with the same set in both reports (`LG-X-C5CDB416`).

**3. Researcher/TI: write it down.** Open **Notes** on the row; in *Combinations for this note*, pick
`LG-C-1F7E2005` from *Seen in the reports* (no typing, no typos). Write what it means, tick **Track as a
finding**, give a title (*Exploited ESXi hypervisors, end of life*) and name the manager. It becomes **Finding #1**,
*With management*.

**4. Management: weigh it.** **Show in Executive** on the finding filters the portal to the code: 21 hosts, Nairobi
and Mombasa, the networks, the severity. Management uses **Decide**: approve, with the directive
(*Prioritise: ransomware exposure*), and names the analyst. It is now *With the analyst*.

**5. Analyst: pull the devices.** **Search** on the finding opens **Combinations** with the code: devices, records,
the region map (hover for addresses), networks, ports, busiest hosts. In **Report for**, choose the operator with most:
**Tsavo Wireless, 14 hosts**. Download the PDF + CSV.

**6. Analyst: send it for the advisory.** Tick the views that matter and **Send the ticked views to management**: a
review of exactly those 14 hosts.

**7. Management: decide the report.** Keep the analyst's view and name an advisor: *With the advisor*.

**8. Advisor: write and send.** **Write the advisory** for Tsavo Wireless, **Generate the report** and **Mark as
sent**: 14 hosts, not thousands. The other operators get theirs the same way.

## 5. Scenario two: the analyst asks first

**1. Analyst: notice something.** On the map, an analysis of one network and infection (*Lakeside Broadband ·
android.badbox2*) shows devices calling several sinkholes: worth a researcher's view first.

**2. Analyst: ask with a code.** **Make analyst code** in the analysis window, with a title and question (*Which of
these call the same sinkholed C2 domains? Check before I send*): exactly those records become `LG-A-…` and **Finding #2**.

**3. Researcher/TI: answer without seeing an address.** **Open as Researcher/TI** on the finding: the selection in
words ("1 host, address held back"), its names, definitions, combinations and cross-report patterns with codes. Tick
the codes that answer and **Send the reply** to the finding's history.

**4. Management: read both sides.** **Show in Executive** works with the analyst's code too (that day, counts).

**5. Analyst: send it on.** Search the reply's code for exactly the devices calling the same sinkholed domain, then
send it to management for the advisory, as in scenario one.

## 6. The next days: watching the numbers fall

- Search a code again over **a date range of the stored history** (up to 31 days) on Combinations: devices per day
  show whether the operator fixed them.
- Filtered by the code, the **Executive portal** shows management the drop against the 7-day average.
- A finding closes once every organisation's advisory is sent, or by itself 30 days after its devices were last seen.

## 7. Writing the advisory

On the finding's advisory page (`/advisory/<number>`), once management approved it, one organisation at a time:

1. **Pick the organisation**: a network in the finding's search, with its device and record counts.
2. **See its data**: addresses with ports, reports, CVEs, issues, and the reports' impact.
3. **Write** the subject, the **Description** (the impact) and the **Recommended Actions** (patch, isolate, replace
   end-of-life systems, and by when). Bold, bullets and numbering are kept in the PDF.
4. **Generate the report**, after confirming it's you: the advisory (your organisation's name and logo, the affected
   addresses, CVEs and issues, the reports' impact, your text), the analyst's report on that organisation's devices
   only (definitions under Technical Details) and the Shadowserver references. Each report is kept, with its download.
5. **Mark as sent**, then the next organisation.

## 8. Checklists

**Researcher/TI, every day**
- [ ] Sort by *Across reports* and *Hosts*; read the *Looking Glass asks* card
- [ ] Intel gathered on the top names; note repeating exact combinations
- [ ] Note the combination's code; track the strongest as a finding
- [ ] Answer analysts' codes on Findings

**Management**
- [ ] New findings: **Show in Executive**, the trend, the regions
- [ ] Move each finding on with a short comment

**Analyst**
- [ ] Search the code; report per operator; send short advisories
- [ ] An analyst code when a selection needs a researcher's eye
- [ ] Re-search after a few days; close what is fixed

## 9. The codes at a glance

| Code | Made by | Stands for | Carries an address? |
|---|---|---|---|
| `LG-C-…` | Researcher/TI (Intel gathered, Notes) | one exact combination in one report | no |
| `LG-X-…` | Researcher/TI | one exact pattern across reports | no |
| `LG-A-…` | analyst (analysis window) | the exact records of an analysis selection on one day | no |

Codes carry no address, so researchers and management can pass them on. Only the analyst's **Search** on Combinations turns one into devices, and only the advisory report sends devices out, to
their own organisation.

See also: [User guide](USER_GUIDE.md#combination-codes-the-combination-search-and-findings) ·
[What is new](FEATURES.md) · [Glossary](GLOSSARY.md)
