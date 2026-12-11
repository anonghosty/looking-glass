# Governance

How decisions about Looking Glass are made, who does what, and how to take part.

## How decisions are made

Looking Glass has one maintainer today, who makes the final decision on every change, release and security fix. The
maintainer decides in the open where the subject allows it: in issues and pull requests on
[GitHub](https://github.com/anonghosty/looking-glass), with the reason written down. Security matters are discussed
privately until a fix is released ([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)).

A proposal is judged on:

- whether it helps a CSIRT act on Shadowserver reports;
- whether it keeps constituent data safe: masking for roles that must not see host identities, audit-log entries for
  sensitive actions, no real report data outside an installation;
- whether it follows the [contribution guide](https://github.com/anonghosty/looking-glass/blob/main/CONTRIBUTING.md):
  its own test, its security checks, documentation in the same change.

A declined proposal always gets its reason.

## Roles

| Role | Who | What they do |
|---|---|---|
| **Maintainer** | [@anonghosty](https://github.com/anonghosty), the owner of the GitHub repository | Reviews and merges changes, makes releases (signed commits and tags), answers security reports, keeps the documentation and the docs site current, and owns the project's settings on GitHub, Read the Docs, Cloudflare Pages and the OpenSSF Best Practices entry |
| **Contributor** | anyone | Opens issues and pull requests following the contribution guide, under the [code of conduct](https://github.com/anonghosty/looking-glass/blob/main/CODE_OF_CONDUCT.md) |
| **Security reporter** | anyone | Reports a vulnerability privately; is credited when it is fixed, unless they ask not to be |
| **CSIRT operator** | each installation's team | Runs their own installation and its data; reports a problem in an installation to that team, never here |

Every change, including the maintainer's own, passes the automated checks on GitHub and an automated security review
before it is released.

## Contact

The project contact is **security@p-l-g.org**, for questions that do not fit a public issue. Security reports go through
GitHub private vulnerability reporting first; the same address is the security contact for anyone without a GitHub
account ([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)).

## Access to sensitive resources

Only [@anonghosty](https://github.com/anonghosty), the maintainer, holds access to the project's sensitive
resources. No one else has access to any of them:

| Resource | What the access allows |
|---|---|
| GitHub: the repositories `anonghosty/looking-glass`, `anonghosty/looking-glass-libraries` and `anonghosty/http-requests-decoding` (admin) | changing code, settings, rulesets, releases and security advisories, and reading private vulnerability reports |
| The release signing key | signing release tags and the maintainer's own commits |
| The feed signing key | signing the report feed installations take |
| Read the Docs | building and serving the documentation site |
| Cloudflare Pages | building and serving the documentation site |
| The OpenSSF Best Practices entry | changing the project's answers on bestpractices.dev |

These must also be held by the maintainer only: the mail provider's account for the project's addresses (reading
security reports sent to security@p-l-g.org), the account at the domain's registrar, which also hosts the DNS of
p-l-g.org (where docs.p-l-g.org and the project's mail point), and the films' YouTube channel (the films the docs site
embeds).

How each of these secrets is kept, rotated and handled on a leak: [Security, section
7](SECURITY.md#7-the-projects-secrets-and-credentials).

## Granting write or admin access

Write or admin access to a repository, and access to any resource above, is granted only by the maintainer, and only
to someone who needs it for their work on the project. Before granting it, the maintainer reviews the person's history
with the project (their contributions, reviews and conduct, over a period of time) and confirms their identity. The
grant is the smallest that does the job, and it is recorded in the table above.

This policy applies from 2026-12-09. Access must be reviewed once a year: every person and every token with write or
admin access, or access to a resource above, must be checked, and access that is no longer needed must be removed.
First review: by 2027-12-09. Access must also be removed at once when someone steps down or when it may have been
misused.

## Related repositories

| Repository | Its role | Part of a release? |
|---|---|---|
| [anonghosty/looking-glass-libraries](https://github.com/anonghosty/looking-glass-libraries) | Holds each release's library bundle, `looking-glass-libraries-<release>.tar.gz`: the third-party Python libraries the lock files name, ready-built for every supported computer. Installers fall back on it when PyPI cannot give a matching file, and check every file in it against the main repository's lock files ([Installation](INSTALLATION.md)). | Yes. Every release of Looking Glass has its library bundle released under the same tag there, and a release that is withdrawn has its bundle withdrawn too. |
| [anonghosty/http-requests-decoding](https://github.com/anonghosty/http-requests-decoding) | Where encoded check-ins that Looking Glass cannot decode yet are sent in privately, so the format can be worked out ([Roadmap](ROADMAP.md)). | No. Nothing from it ships; a format worked out there becomes a decoder written and tested in this repository, in a later release. |

## Community

- **Everything is open.** The code, its full history, the documentation sources and the release notes are in the
  public repository, under the AGPL-3.0 licence. Anyone who runs a changed version as a service shares those changes
  under the same licence.
- **Installations stand on their own.** Updates come from the public repository, and using a release needs no secret
  held by one person ([Installation, Updating](INSTALLATION.md#updating)).
- **Contributions are welcome.** CSIRTs that use Looking Glass are invited to send fixes and improvements as pull
  requests ([contribution guide](https://github.com/anonghosty/looking-glass/blob/main/CONTRIBUTING.md)) and to report
  security issues privately ([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)). Every change is reviewed
  before it reaches the main repository.
- **Looking for collaboration.** I'm looking for CSIRTs and people who want to work on Looking Glass together.

## Changing this page

Changes to how the project is governed are made by pull request to this page and noted in the
[CHANGELOG](https://github.com/anonghosty/looking-glass/blob/main/CHANGELOG.md).
