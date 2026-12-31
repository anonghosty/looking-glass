# For reviewers

For anyone assessing Looking Glass (security reviewer, auditor, partner CSIRT, AI tool): what it is, how it is built
and checked, with links.

---

## 1. What it is

A free, open-source (AGPL-3.0) platform for **national CSIRTs** receiving the
[Shadowserver Foundation](https://www.shadowserver.org/what-we-do/network-reporting/)'s free daily reports: a replayed
country map, analysis (hosts, patterns, combinations, decoded beacons), findings passed between people,
advisories per organisation with their TLP, and a tamper-evident audit trail.

## 2. What it is not

| It is not | Because |
|---|---|
| A scanner, a SIEM or an IDS | It reads only Shadowserver's reports and its own server's logs, and never connects to a constituent's device. |
| A mailer | People send advisories; Looking Glass makes the document and records it was sent. |
| A data broker | Look-ups send only an AS number, CVE ID, malware name or hash, or place name; and, where an administrator enabled an external source, the address of a visitor of this website that the AS numbers or ranges set (else the estimated country) do not place in the constituency. |
| A replacement for IntelMQ or Elastic | See [Comparison](COMPARISON.md). |

## 3. How it is built

A pipeline (`database/`, own database account) fetches, DKIM-checks, unzips within limits and loads the reports into
MongoDB (local or internal over TLS, never public). The platform (`platform/`) is a sandboxed systemd service with a
**read-only** database account, writing only `data/`; the browser gets report data as text under a strict
Content-Security-Policy. Details: [Architecture, sections 1 and 2](ARCHITECTURE.md#1-the-parts).

## 4. Who sees what

One role per person; permissions and **masking are enforced on the server**: hidden values never reach the browser.

| Role | Sees |
|---|---|
| Analyst | Everything, with addresses |
| Researcher/TI (threat intelligence) | Threat data, every constituent address and host name masked |
| Management | Aggregates and C2 / sinkhole domains, never a constituent address |
| Advisor | The findings sent to them for an advisory |
| Auditor | Only the audit log, its evidence and LG Activity, read only; never the data of the reports. LG Activity shows this role visitors' addresses, whoever they belong to, and does not say whether one is a constituent's |
| External | Everything masked |
| Admin | Everything, plus settings and accounts |

Selections travel as codes (`LG-A-…` analyst selection, `LG-C-…` combination, `LG-B-…` decoded beacons), shown per
role.

## 5. Trust boundaries and threats

[Architecture and threat model, sections 3 to 6](ARCHITECTURE.md#3-trust-boundaries): boundaries and their checks,
assets, five kinds of attacker and their controls, remaining risks. Often asked: the web app cannot weaken
the pipeline (loosening needs a confirmation on the server), and nothing goes out by itself (an undecoded request
reaches its creator only by hand, after an administrator approves the exact lines: values masked, path reduced to its
shape, best effort, so a plain-word name can stay).

## 6. How a release is checked

1. **The full test suite** (privacy per role, CSRF on every write route, masking, caches, findings, the pipeline) on
   made-up data.
2. **GitHub's checks:** unit and database tests, made-up PDFs (`platform/tests/pdf_pages_check.py`), dependency audit,
   Ruff, Bandit, ShellCheck, CodeQL.
3. **Before some releases; the release page says which:** security self-check
   (`platform/security_testing/security_retest.py`), resource check, WCAG 2.2 AA scan of every page, every PDF, every
   page by eye.
4. **Every page for every role in a browser** (`platform/tests/browser_checks.py`: keyboard, no traps, nothing cut off,
   no errors).
5. **A scan of what is published** for secrets, keys, private terms.
6. **A signed commit and tag**: [Checking a release's signature](INSTALLATION.md#checking-a-releases-signature).
7. **After publishing:** GitHub's checks pass; each point of an AI-assisted security review that holds against the
   code is fixed in the next release.

Practices: [OpenSSF Best Practices](https://www.bestpractices.dev/projects/16699). Access to sensitive resources:
[Governance](GOVERNANCE.md#access-to-sensitive-resources).

## 7. Where to go next

Security controls: [Security](SECURITY.md). The audit log's proof: [How the audit log proves itself](AUDIT_LOG_PROOF.md).
Settings: [Configuration](CONFIGURATION.md). Screens: [User guide](USER_GUIDE.md). Modules:
[Technical reference](TECHNICAL_REFERENCE.md). Decisions: [Governance](GOVERNANCE.md). Changes: [Changelog](../CHANGELOG.md).

**Reporting a problem:** a vulnerability privately via GitHub's
[Report a vulnerability](https://github.com/anonghosty/looking-glass/security/advisories/new)
([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)) or by e-mail to **security@p-l-g.org**; anything
else as a GitHub issue.
