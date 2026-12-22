# Governance

How decisions about Looking Glass are made, who does what, and how to take part.

## How decisions are made

Looking Glass has one maintainer, who decides every change, release and security fix, in the open where possible: in
issues and pull requests on [GitHub](https://github.com/anonghosty/looking-glass), with the reason written down.
Security matters stay private until a fix is released ([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)).

A proposal is judged on whether it:

- helps a CSIRT act on Shadowserver reports;
- keeps constituent data safe: masking for roles that must not see host identities, audit-log entries for sensitive
  actions, no real report data outside an installation;
- follows the [contribution guide](https://github.com/anonghosty/looking-glass/blob/main/CONTRIBUTING.md): its own
  test, its security checks, documentation in the same change.

A declined proposal always gets its reason.

## Roles

| Role | Who | What they do |
|---|---|---|
| **Maintainer** | [@anonghosty](https://github.com/anonghosty), the owner of the GitHub repository | Reviews and merges changes, makes releases (signed commits and tags), answers security reports, keeps the documentation and the docs site current, and owns the project's settings on GitHub, Cloudflare Pages, Read the Docs (while its older copy is on) and the OpenSSF Best Practices entry |
| **Contributor** | anyone | Opens issues and pull requests following the contribution guide, under the [code of conduct](https://github.com/anonghosty/looking-glass/blob/main/CODE_OF_CONDUCT.md) |
| **Security reporter** | anyone | Reports a vulnerability privately; credited when it is fixed, unless they ask not to be |
| **CSIRT operator** | each installation's team | Runs their own installation and its data; problems in an installation go to that team, never here |

Every change, the maintainer's own included, passes GitHub's automated checks and an automated security review before
release.

## Contact

**security@p-l-g.org** is the project contact for questions that do not fit a public issue. Security reports go
through GitHub private vulnerability reporting first; the same address serves anyone without a GitHub account
([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)).

## Access to sensitive resources

Only [@anonghosty](https://github.com/anonghosty), the maintainer, has access to the project's sensitive resources:

| Resource | What the access allows |
|---|---|
| GitHub: the repositories `anonghosty/looking-glass`, `anonghosty/looking-glass-libraries` and `anonghosty/http-requests-decoding` (admin) | changing code, settings, rulesets, releases and security advisories, and reading private vulnerability reports |
| The release signing key | signing release tags and the maintainer's own commits |
| The feed signing key | signing the report feed installations take |
| Cloudflare Pages; Read the Docs while its older copy is on | building and serving the documentation site |
| The OpenSSF Best Practices entry | changing the project's answers on bestpractices.dev |

The maintainer alone must also hold the mail provider's account for the project's addresses (security reports sent to
security@p-l-g.org), the registrar account for the domain (which also hosts the DNS of p-l-g.org), and the films'
YouTube channel.

How each secret is kept, rotated and handled on a leak: [Security, section
7](SECURITY.md#7-the-projects-secrets-and-credentials).

## Granting write or admin access

Only the maintainer grants write or admin access to a repository, or access to any resource above, and only to
someone whose work on the project needs it, after reviewing their history with it (contributions, reviews and conduct,
over time) and confirming their identity. The grant is the smallest that does the job, recorded in the table above.

This policy applies from 2026-12-09. Once a year, every person and token with write or admin access, or access to a
resource above, must be reviewed, and access no longer needed removed (first review by 2027-12-09). Access must also
be removed at once when someone steps down or it may have been misused.

## Related repositories

| Repository | Its role | Part of a release? |
|---|---|---|
| [anonghosty/looking-glass-libraries](https://github.com/anonghosty/looking-glass-libraries) | Each release's bundle, `looking-glass-libraries-<release>.tar.gz`, of the locked third-party Python libraries, ready-built for every supported computer: the installers' fallback when PyPI has no matching file, every file checked against the main repository's locks ([Installation](INSTALLATION.md)). | Yes, under the same tag; withdrawn with its release. |
| [anonghosty/http-requests-decoding](https://github.com/anonghosty/http-requests-decoding) | Where encoded check-ins Looking Glass cannot decode yet are sent in privately ([Roadmap](ROADMAP.md)). | No; decoders are written and tested in this repository. |

## Community

- **Everything is open:** the code, its history, the documentation sources and the release notes are in the public
  repository under the AGPL-3.0 licence. Anyone running a changed version as a service shares those changes under it.
- **Installations stand on their own:** updates come from the public repository, and using a release needs no secret
  held by one person ([Installation, Updating](INSTALLATION.md#updating)).
- **Contributions are welcome:** pull requests ([contribution guide](https://github.com/anonghosty/looking-glass/blob/main/CONTRIBUTING.md))
  and private security reports ([Security, section 6](SECURITY.md#6-reporting-a-vulnerability)), each change reviewed
  before it reaches the main repository.
- **Looking for collaboration:** I'm looking for CSIRTs and people who want to work on Looking Glass together.

## Changing this page

Governance changes are made by pull request to this page and noted in the
[CHANGELOG](https://github.com/anonghosty/looking-glass/blob/main/CHANGELOG.md).
