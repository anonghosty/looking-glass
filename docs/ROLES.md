# Who does what: the roles at a CSIRT, a SOC and a cybersecurity division

Looking Glass gives each person only what their job needs. This page maps its roles to published CSIRT and SOC
frameworks; the mapping is ours, the framework roles are quoted from the sources at the end.

## In one line

**Researcher/TI** (researcher or threat intelligence analyst) finds the pattern → **Analyst** finds the devices →
**Management** decides → **Advisor** tells the organisation → **Auditor** checks it was done properly.
**Administrators** run the platform; **external viewers** compare trends, masked.

Why split: **privacy** (identities stay with the few who need them), **separation of duties** (who sees the devices
does not decide alone) and **accountability** (every step recorded for an auditor).

## The roles in Looking Glass

| Role | Their question | What they do in Looking Glass | What they never see |
|---|---|---|---|
| **Researcher/TI** | What is this threat, and what pattern is it? | Studies the threats in the reports: Definitions, Intel gathered, exact combinations, notes with codes; opens a finding when action is needed. | Who is affected: IP addresses, host names, organisations' devices. They see network names and AS numbers, and keep them correct. |
| **Analyst** | Which devices are affected, and where? | Turns a pattern into real devices: the Combinations search, analyst codes, drill-downs, CSV and PDF reports; sends the evidence to management. | Nothing: this role sees addresses. |
| **Management** | Does this matter, and do we act? | The Executive portal (trends, a 7-day baseline, figures only); approves or rejects findings, decides what the advisory carries and names the advisor. | Addresses: counts and trends only. |
| **Advisor** | What do we tell the organisation? | Writes the advisory (subject, description, recommended actions), generates each organisation's PDF and CSV, marks it sent. | Only the devices of the findings handed to them. |
| **Auditor** | Was everything done properly? | The Audit portal: who did what and when, access review, controls mapping, Trace a leak; LG Activity. | The threat data. |
| **Administrator** | Does the platform run? | Accounts and roles, settings, installation and updates; can act in any role (recorded as such). | Nothing. |
| **External viewer** | How do the trends compare? | A constituent or another CSIRT's member: three read-only pages: network communications, publicly accessible / vulnerable services, and Abused or Compromised. | Addresses, host names, organisations, e-mail addresses, free-text details and real network names (masked); no ransomware victims; no downloads, look-ups or other pages. |

External viewers see the whole constituency's trends, other organisations as aliases. Any role whose only permission
is "view" gets exactly these three pages.

### Report fields and written text, by role

Report fields come in three classes ([SECURITY.md, Report fields](SECURITY.md#report-fields-three-classes)):
**NEVER-MASK** (places, sectors, threat names and tags, protocol and certificate flags and codes, ports, AS numbers,
CVE and ATT&CK ids) is shown to every role as reported, except a literal address or e-mail address, and ports, AS
numbers, country codes and NAICS codes must have their own shape; **HOST-IDENTITY** (host names, URLs, certificate
subjects, hardware addresses, banners) is masked whole for every role that does not see hosts; **FREE-TEXT** (a
report's own words) reaches researchers masked by the rules (plain machine names such as FINANCE-WS shown by design)
and is hidden for advisors, management, external viewers and demo mode.

The C2 domain of the listed sinkhole and event report types is shown to researchers and management as reported
(unless it is or holds an address; never in demo mode); elsewhere, and in a new type until listed, it is masked. Text people write (notes, notifications, findings and replies, advisories) is
masked by the rules for researchers and management, hidden for external viewers and demo mode, and shown as typed to
advisors. Before giving someone masked access, check through such an account yourself.

## A CSIRT and a SOC: what the sources say

**A CSIRT** is "a team that is assigned to handle computer security … incidents" (ENISA): incident handling, and now
coordination across organisations, sectors and countries. Its four mandatory roles: the **duty officer** takes "all in-coming requests" and gives every incident an owner; the **triage officer** decides
whether the team handles an incident, when, and who; the **incident handler** analyses, resolves and communicates with
the constituents; the **incident manager** coordinates "all incident handling activities" and represents the team.
Optional: public relations and legal officers, team manager, hotline operator; also researchers, and senior
specialists who write advisories.

**A SOC** "provides an incident detection service by observing technical events" (ENISA). It may handle incidents
too, but in large organisations often only detects and hands them to a CSIRT; in small ones the two are often one team ("SOC is the first line, they receive all alerts", a sector CSIRT quoted by ENISA).

SOC tiers (industry practice, not a standard): **Tier 1** monitors and triages alerts by playbook; **Tier 2**
investigates, confirms or refutes Tier 1, contains threats; **Tier 3** hunts threats, handles forensics and major
incidents; specialists (threat intelligence, SOC engineering, digital forensics) work alongside.

## Looking Glass roles mapped to them

| Looking Glass | At a CSIRT (ENISA) | ENISA skills profile (ECSF) | At a SOC | NICE work role (NIST) |
|---|---|---|---|---|
| **Researcher/TI** | Threat intelligence and research (optional roles) | Cyber Threat Intelligence Specialist | Threat intelligence; Tier 3 threat hunter | Threat Analysis (PD-WRL-006) |
| **Analyst** | Triage officer and incident handler | Cyber Incident Responder | Tier 1 and Tier 2 analyst | Incident Response (PD-WRL-003) |
| **Management** | Incident manager; team manager; team leads | Chief Information Security Officer (CISO), the closest | SOC manager; team leads | Executive Cybersecurity Leadership (OG-WRL-007), for the team's head |
| **Advisor** | Incident handler's communication with constituents; senior specialist writing advisories | Cyber Incident Responder (communication part) | The responder telling IT what to fix | Incident Response (communication part) |
| **Auditor** | Outside the core CSIRT roles | Cybersecurity Auditor | Outside the SOC | Security Control Assessment (OG-WRL-012) |
| **Administrator** | Not a core role (often IT support) | Cybersecurity Implementer | SOC engineering | Defensive Cybersecurity (PD-WRL-001) |
| **External viewer** | A constituent, or another CSIRT sharing information | none | Another team with a read-only view | none |

**Why Researcher/TI.** The role studies threats, patterns and TTPs, threat intelligence as much as research. Of
ECSF's two profiles, Cyber Threat Intelligence Specialist and Cybersecurity Researcher, it matches the first (no
research and development). Saudi Arabia's SCyWF shows the two as one career path, each a step to the other at the
same level.

The key difference: **a CSIRT warns other organisations** about *their* networks and fixes nothing itself (the
advisor is central); **a SOC protects its own organisation** (the "advisory" is usually a ticket to its IT team).

## Which CSIRT services Looking Glass supports (FIRST)

FIRST's CSIRT Services Framework describes **services**, not job roles ("no CSIRT is expected to provide all
described services", section 1). Where Looking Glass helps in its five areas:

| FIRST service area | Services (FIRST v2.1) | In Looking Glass |
|---|---|---|
| Information Security Event Management | 5.2 Event analysis | Both platforms, Intel gathered, Combinations search |
| Information Security Incident Management | 6.2 Incident analysis; 6.5 Incident coordination (6.5.1 communication, 6.5.2 notification distribution) | Findings, management's review, each organisation's advisory |
| Situational Awareness | Data acquisition; analysis and synthesis; communication | The pipeline, the Executive portal, the masked view for constituents and other CSIRTs |
| Knowledge Transfer | 9.4 Technical and policy advisory | The advisory's recommended actions |
| Vulnerability Management | Coordination and disclosure, among others | In part: CVEs on constituents' devices, with CISA KEV and EPSS; no discovery or disclosure |

No 5.1 *Monitoring and detection*: Looking Glass reads what Shadowserver detected.

## In a full cybersecurity division (CSIRT or SOC, and GRC)

[![A cybersecurity division (security operations and GRC) with the Looking Glass role for each part](media/roles-division.svg)](media/roles-division.svg)

??? note "Show the diagram as text"

    ```text
    Head of cybersecurity / CISO                      NICE: Executive Cybersecurity Leadership
    │
    ├── Security operations (CSIRT / SOC)             finds and fixes
    │     SOC tiers 1 → 2 → 3                         detect and triage
    │     CSIRT: incident handlers, incident manager  handle, coordinate, warn others
    │     Threat intelligence / researchers           study the threats
    │     SOC engineering                             run the tools
    │     Team leads                                  may hold the Executive portal (Management)
    │
    └── GRC: governance, risk and compliance          sets the rules and checks them
          Policy and planning                         NICE: Cybersecurity Policy and Planning (OG-WRL-002)
          Risk management                             decide what risk is acceptable
          Control assessment / internal audit         NICE: Security Control Assessment (OG-WRL-012)
          Privacy compliance                          NICE: Privacy Compliance (OG-WRL-008)
    ```

**Security operations** use Looking Glass daily (researchers, analysts, advisors); **the head of the
division**, senior managers or **team leads** the Executive portal (Management), so not every decision waits on
management; **GRC** uses the Audit portal and LG Activity (Auditor), read only, never the data of the reports: the separation of duties
it checks. LG Activity shows this role visitors' addresses, whoever they belong to, and does not say whether one is a
constituent's.

## Sources

- ENISA, [Good Practice Guide for Incident Management](https://www.enisa.europa.eu/sites/default/files/publications/Incident_Management_guide.pdf), chapter 6 "Roles" (pp. 28 to 30).
- ENISA, [How to set up CSIRT and SOC](https://www.enisa.europa.eu/publications/how-to-set-up-csirt-and-soc) (December 2020), §1.4 "Definitions of CSIRT and SOC" (pp. 6 to 7).
- ENISA, [Recruitment of CSIRT staff (toolset)](https://enisa.europa.eu/topics/trainings-for-cybersecurity-specialists/online-training-material/documents/2016-resources/recruitment_of_csirt_staff-toolset).
- FIRST, [CSIRT Services Framework v2.1](https://www.first.org/standards/frameworks/csirts/csirt_services_framework_v2.1): sections 1 and 5 to 9.
- NIST / CISA NICCS, [NICE Framework work roles](https://niccs.cisa.gov/workforce-development/nice-framework), among them [Cybersecurity Policy and Planning](https://niccs.cisa.gov/tools/nice-framework/work-role/cybersecurity-policy-and-planning), [Executive Cybersecurity Leadership](https://niccs.cisa.gov/tools/nice-framework/work-role/executive-cybersecurity-leadership) and [Threat Analysis (PD-WRL-006)](https://niccs.cisa.gov/tools/nice-framework/work-role/threat-analysis).
- ENISA, [European Cybersecurity Skills Framework, role profiles](https://www.enisa.europa.eu/publications/european-cybersecurity-skills-framework-role-profiles) (September 2022): 2.4 Cyber Threat Intelligence Specialist, 2.9 Cybersecurity Researcher and the other profiles above.
- National Cybersecurity Authority (Saudi Arabia), [Saudi Cybersecurity Workforce Framework (SCyWF)](https://nca.gov.sa/en/regulatory-documents/frameworks-and-standard-list/scywf/), Career Progression: Cybersecurity Researcher (pp. 47 to 50) and Threat Intelligence Analyst (pp. 136 to 138).
- SOC tiers (industry practice): [Palo Alto Networks, SOC roles and responsibilities](https://paloaltonetworks.com/cyberpedia/soc-roles-and-responsibilities).
