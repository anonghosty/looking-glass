# For reviewers

For anyone assessing Looking Glass (security reviewer, auditor, partner CSIRT, AI tool): what it is, how it is built
and how a release is checked, with links to the detail.

---

## 1. What it is

A free, open-source (AGPL-3.0) platform for **national CSIRTs** receiving the
[Shadowserver Foundation](https://www.shadowserver.org/what-we-do/network-reporting/)'s free daily reports. It loads
them and gives the team a replayed map of the country, analysis (hosts, patterns, combinations, decoded beacons),
findings handed from person to person, advisories per organisation with their TLP, and a tamper-evident audit trail.

## 2. What it is not

| It is not | Because |
|---|---|
| A scanner | It never connects to a constituent's device; everything comes from Shadowserver's reports. |
| A SIEM or an IDS | It reads only Shadowserver's reports. |
| A mailer | People send advisories; Looking Glass makes the document and records the sending. |
| A data broker | No constituent address goes to any outside service; look-ups send only an AS number, CVE ID, malware name or hash, or place name. |
| A replacement for IntelMQ or Elastic | See [Comparison](COMPARISON.md). |

## 3. How it is built

A pipeline (`database/`, its own database account) fetches, DKIM-checks, unzips within limits and loads the reports
into MongoDB (127.0.0.1 or an internal server over TLS, never public). The platform (`platform/`) is a sandboxed systemd
service with a **read-only** database account, writing only `data/`; the browser gets all report data as text under a
strict Content-Security-Policy. Details: [Architecture, sections 1 and 2](ARCHITECTURE.md#1-the-parts).

## 4. Who sees what

One role per person; permissions and **masking are enforced on the server**, so a hidden value never reaches the browser.

| Role | Sees |
|---|---|
| Analyst | Everything, with addresses |
| Researcher/TI (researcher or threat intelligence analyst) | Threat data, every constituent address and host name masked; patterns under 5 devices keep their lasting code |
| Management | Aggregates and C2 / sinkhole domains, never a constituent address |
| Advisor | The findings sent to them, to write advisories |
| Auditor | Only the audit log and its evidence, never host data |
| External | Everything masked |
| Admin | Everything, plus settings and accounts |

Selections travel as codes (`LG-A-…` an analyst's selection, `LG-C-…` a combination, `LG-B-…` decoded beacons); whoever
opens one sees what their role allows.

## 5. Trust boundaries and threats

[Architecture and threat model, sections 3 to 6](ARCHITECTURE.md#3-trust-boundaries): every boundary and its checks,
the assets, five kinds of attacker and their controls, and the risks that remain. Two often asked about:
- **The web app cannot weaken the pipeline:** a loosening change also needs a confirmation on the server.
- **Nothing goes out by itself:** an undecoded request reaches its creator only by hand, after an administrator
  approves the exact lines (values masked, path reduced to its shape, best effort: a plain-word name such as `jmensah`
  stays).

## 6. How a release is checked

1. **The full test suite** (privacy per role, CSRF on every write route, masking, caches, findings, the pipeline) on a
   test installation with made-up data.
2. **GitHub's checks:** unit and database tests, dependency audit, Ruff, Bandit, ShellCheck, CodeQL.
3. **The security self-check** (`platform/security_testing/security_retest.py`) and a resource check.
4. **Every page for every role in a browser** (`platform/tests/browser_checks.py`: keyboard, no traps, nothing cut off,
   no errors; needs Playwright, `LG_BROWSER_BASE`, `LG_BROWSER_ACCOUNTS`, else skips), a WCAG 2.2 AA scan, every PDF
   rendered and checked (`platform/tests/pdf_pages_check.py`, also in CI), then every page looked at by eye.
5. **A scan of what is published** for secrets, keys and private terms.
6. **A signed commit and tag**; check it yourself: [Checking a release's signature](INSTALLATION.md#checking-a-releases-signature).
7. **After publishing:** GitHub's checks must pass, and an AI-assisted security review is read; each point is checked
   against the code and, if it holds, fixed in the next release.

Practices: [OpenSSF Best Practices](https://www.bestpractices.dev/projects/16699). Access to sensitive resources:
[Governance](GOVERNANCE.md#access-to-sensitive-resources).

## 7. Where to go next

| To check | Read |
|---|---|
| Each security control | [Security](SECURITY.md) |
| How the audit log proves it was not changed | [How the audit log proves itself](AUDIT_LOG_PROOF.md) |
| Every setting | [Configuration](CONFIGURATION.md) |
| Every screen and button | [User guide](USER_GUIDE.md) |
| The code, module by module | [Technical reference](TECHNICAL_REFERENCE.md) |
| How decisions are made | [Governance](GOVERNANCE.md) |
| What changed | [Changelog](../CHANGELOG.md) |

**Reporting a problem:** a vulnerability privately through GitHub's
[Report a vulnerability](https://github.com/anonghosty/looking-glass/security/advisories/new)
([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)) or by e-mail to the security contact,
**security@p-l-g.org**; anything else as a GitHub issue.
