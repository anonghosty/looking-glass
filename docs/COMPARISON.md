# Looking Glass, IntelMQ and the Elastic Stack

An honest comparison of the free tools a CSIRT can use with its [Shadowserver](https://www.shadowserver.org/what-we-do/network-reporting/)
reports, and how they work **together**: each does a different job, and Looking Glass sits beside IntelMQ and the
Elastic Stack, not in their place. Every figure is sourced. In 2½ minutes:

[![Watch the overview (2:35) on YouTube](media/films/overview.jpg)](https://www.youtube.com/watch?v=emxvs2wKADc) <!-- film: overview start=130 -->

## The problem

The Shadowserver Foundation sends free daily reports to network owners and **201 national CSIRTs covering 176
countries** ([Shadowserver, 2024 year in review][ss-2024]), in **more than 80 report types**
([Shadowserver report overview][ss-overview]), each covering the previous 24 hours. Excellent, but heavy by hand:

- **Volume.** **Well over a hundred report e-mails a day** for a national CSIRT: **tens of thousands of rows**.
- **Many shapes.** Each report type has its own columns ([report schemas][ss-schema]).
- **Formats change**, which Shadowserver acknowledged can confuse recipients ([2021 notice][ss-2021]); parsers must
  follow ([IntelMQ mailing list][imq-schema]).
- **No picture.** A ZIP of CSV files does not show what is happening, where, or what to fix first.

## The tools today

### IntelMQ

Free, open-source feed collection and processing from CERT.at and the CSIRT community ([docs.intelmq.org][imq-docs]),
as a pipeline of *bots*: **collectors** (mailbox, API) → **parsers**
(including Shadowserver CSV and JSON) → **experts** (enrichment, contact look-up) → **outputs** (files, databases,
e-mail). Around it: IntelMQ Manager (web interface), certbund-contact and Mailgen (route events to the right contact
and e-mail them, PGP-signed), Fody (contacts and sent tickets) and Tuency (constituency portal) ([IntelMQ universe][imq-universe]).

Releases: [GitHub][imq-rel]. For Shadowserver it has a Reports API collector and a parser that can
download Shadowserver's schema itself when `auto_update` is on; it can send events on to Elasticsearch (version 7) and
to MISP, through the MISP API or as a MISP feed ([bots][imq-bots]). Dashboards are left to other tools, such as the
Grafana-based Stats Portal ([overview][imq-overview]).

The IntelMQ Manager and IntelMQ API are optional packages beside IntelMQ (the Manager needs the API); the operator
installs Redis ([installation][imq-install]). Mailgen, certbund-contact and Fody are separate Intevation projects, each
with its own installation and a PostgreSQL database set up by hand ([certbund-contact][imq-cbc]).

| Strengths | What it needs |
|---|---|
| Free, open source, mature; used by many national CERTs | **Resources**: a Linux server and several services to keep updated (Redis message queue, databases, bots); at least 4 GB RAM, 2 CPUs, 10 GB disk plus data ([hardware requirements][imq-hw]) |
| Automates notifying affected hosts' owners | Staff to configure the bots and apply Shadowserver format updates |
| Handles many feeds, not only Shadowserver | Another tool to visualise the results |

### Elastic Stack (Elasticsearch, Kibana, Logstash)

A search and analytics platform with a **free self-managed tier**, its built-in security features included
([Elastic pricing FAQ][es-faq]); since August 2024 the source is also under the open-source AGPL
([Elastic announcement][es-agpl]). Shadowserver publishes a script loading its reports into Elasticsearch
([api_utils][ss-es]).

The free Basic tier ([subscriptions][es-subs]) includes dashboards, the Maps app, Discover, the SIEM, case management and Kibana alerting with its Server Log and
Index connectors. Machine learning anomaly detection, the email and webhook alert connectors, and field- and
document-level security are in the paid tiers; Platinum is now for existing customers only.

Elasticsearch and Kibana are separate installs, with Logstash or Elastic Agent to get data in, all on one version
([installing Elasticsearch][es-install]); the one-line start-local script is for local development and testing only.

| Strengths | What it needs |
|---|---|
| Free self-managed tier, security features included | **Resources**: memory-hungry nodes (rule of thumb: 8 GB RAM and 4 cores per production node, [Opster][es-size]), storage, and a cluster to run, secure and upgrade |
| Very fast search across all reports and other data | Every Shadowserver dashboard built in Kibana and kept up to date by the team (each report has its own fields) |
| Scales to very large volumes; any visualisation you can build | Specialist skills to tune and maintain it |

### Shadowserver Dashboard

Up to two years of **aggregated, country-level** statistics, nothing to install ([dashboard][ss-dash]); not your
constituency's individual hosts, and no follow-up.

### Looking Glass

Free, open source (AGPL-3.0), for one job: turning a CSIRT's Shadowserver reports into a usable picture.

| Strengths | Limits (honestly) |
|---|---|
| Ready-made views of every Shadowserver report: live map, services platform, analysis, host lists, PDF and CSV reports | Shadowserver reports only, not a general feed or log platform |
| One guided installer sets up and checks everything (MongoDB, the pipeline with the first days of reports, the platform, HTTPS, Caddy, Unusual activity), then runs the security check and compares both platforms with the database | Replays the previous day, as Shadowserver delivers it; no real-time ingestion |
| Unusual activity built in: every network, report and pair of reports against its own normal of the last 28 report days | Does not e-mail constituents automatically (IntelMQ does) |
| Follow-up in one place: findings, cases, advisories (PDF), quarterly reports | No free-text search across arbitrary data (Elasticsearch does) |
| Sends its own analysis to your OpenCTI or MISP, beside what IntelMQ feeds there | A young project: one maintainer team, single-server design |
| One server with 6 GB RAM for about 50,000 records a day ([installation guide](INSTALLATION.md)) | |
| Executive portal and reports (aggregates only); masked views for partners and public screens; an Audit portal | |
| Security on by default: MFA for everyone, passkeys when open to the internet, a fresh check before high-value actions, roles, a hash-chained audit log | |

## Side by side

| | IntelMQ | Elastic Stack | **Looking Glass** |
|---|:---:|:---:|:---:|
| Free to use | ✅ | ✅ Basic tier | ✅ |
| Ready-made views of Shadowserver data | no | ◐ build them | ✅ |
| Everything installed in one go, ready for production | ◐ the core, then the Manager, API, Redis and add-ons, each on its own | ◐ Elasticsearch, Kibana, then Logstash or Agent, each on its own | ✅ one guided installer |
| Useful straight after installing | ◐ configure bots | ◐ build dashboards | ✅ |
| Executive reports and dashboard | no | ◐ build them | ✅ |
| Unusual activity against each network's own normal | no | ◐ machine learning, paid tiers | ✅ |
| Follow-up: findings, cases, advisories | ◐ separate add-ons (Mailgen, certbund-contact, Fody), each with its own install and database | ◐ case management | ✅ |
| Into MISP or OpenCTI | ✅ MISP | ◐ build it | ✅ both, its own analysis |
| Automatic notification of constituents | ✅ | no | no |
| Many feeds besides Shadowserver | ✅ | ✅ | no |
| Search across any data, at scale | no | ✅ | no |

✅ built in · ◐ partly, or with work · no: not its job

## Why it matters for smaller teams

The tools are free; **the servers, storage, skilled staff and time to run them are not**.

- About **59 % of African states have a national CSIRT** ([UNIDIR policy brief, 2025][unidir]); many are young teams.
- Africa's cybersecurity workforce shortage: about **23 %** (BCG and the Global Cybersecurity Forum, 2024, via
  [African Arguments][aa]).
- INTERPOL finds **capacity gaps widespread**, with threats outpacing response capacity
  ([INTERPOL Africa Cyberthreat Assessment 2025][interpol]).

Looking Glass is built for that: one modest server, a guided installer, views useful on day one, and room for IntelMQ
and Elastic as the team grows.

## Using them together

| | Job |
|---|---|
| **IntelMQ** | collects many feeds, notifies affected hosts' owners, feeds MISP and Elasticsearch |
| **Elastic Stack** | searches everything you keep, for investigation and hunting |
| **Looking Glass** | shows what is happening, where, what is unusual and what to fix first, for analysts, management and advisors; sends its analysis to your OpenCTI or MISP |

Looking Glass reads the mailbox, the report API or an existing MongoDB and changes nothing upstream, so it runs next
to IntelMQ or Elastic.

## Sources

Checked in November 2026.

[ss-2024]: https://www.shadowserver.org/news/shadowserver-2024-highlights-of-the-year-in-review/
[ss-overview]: https://www.shadowserver.org/wp-content/uploads/2022/06/Overview_of_Shadowserver_Reports_March_2022.pdf
[ss-schema]: https://github.com/The-Shadowserver-Foundation/report_schema
[ss-2021]: https://www.shadowserver.org/hp-rewrite/d1e0210d9617036984b6d00c24aff269
[imq-schema]: https://lists.cert.at/mailman3/hyperkitty/list/intelmq-users@lists.cert.at/thread/MWY3375RGHAGJLAMZ5AUWOG2VU7IT3Q5/
[imq-docs]: https://docs.intelmq.org/latest/admin/intro/
[imq-universe]: https://intelmq.readthedocs.io/en/latest/user/universe.html
[imq-hw]: https://intelmq.readthedocs.io/en/latest/user/hardware-requirements.html
[imq-rel]: https://github.com/certtools/intelmq/releases
[imq-bots]: https://docs.intelmq.org/latest/user/bots/
[imq-overview]: https://docs.intelmq.org/latest/overview/
[imq-install]: https://docs.intelmq.org/latest/admin/installation/linux-packages/
[imq-cbc]: https://github.com/Intevation/intelmq-certbund-contact
[es-install]: https://www.elastic.co/docs/deploy-manage/deploy/self-managed/installing-elasticsearch
[es-subs]: https://www.elastic.co/subscriptions
[es-faq]: https://www.elastic.co/pricing/faq
[es-agpl]: https://www.businesswire.com/news/home/20240829537786/en
[ss-es]: https://github.com/The-Shadowserver-Foundation/api_utils/tree/main/elasticsearch
[es-size]: https://opster.com/faq/elasticsearch-minimum-requirements
[ss-dash]: https://www.shadowserver.org/statistics/
[unidir]: https://unidir.org/wp-content/uploads/2025/12/UNIDIR_Strengthening_National_CSIRT_Cooperation_Domestic_Setups_International_Networks.pdf
[aa]: https://africanarguments.org/2026/10/cybersecurity-is-the-infrastructure-africa-is-forgetting-to-build/
[interpol]: https://www.interpol.int/content/download/23094/file/INTERPOL_Africa_Cyberthreat_Assessment_Report_2025.pdf

