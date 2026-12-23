# Security policy

## Reporting a vulnerability

- **In Looking Glass itself:** report it privately through this repository's Security tab:
  [**Report a vulnerability**](https://github.com/anonghosty/looking-glass/security/advisories/new) (GitHub private
  vulnerability reporting). Please do not open a public issue. Include the steps to reproduce and the version (release
  tag or commit) you run. This is the preferred channel.
- **No GitHub account?** E-mail the security contact, **security@p-l-g.org**, with the same details. Please do not put
  addresses from your reports, tokens or passwords in the e-mail.
- **In an installation:** report it to the CSIRT team that runs it.

Fixed vulnerabilities are listed under **Security** in the release notes, and in [CHANGELOG.md](../CHANGELOG.md) with
the next release at the latest.

## Supported versions

Only the latest release is supported. Each release is supported until the next is published; it stops receiving
security updates that day. Security fixes are made on the latest release (the `main` branch).
Update with the steps in [INSTALLATION.md → Updating](../docs/INSTALLATION.md#updating).

## More

How Looking Glass protects accounts, sessions and data, the operator checklist and how to check an installation:
[docs/SECURITY.md](../docs/SECURITY.md). How the project keeps its own secrets and keys:
[section 7](../docs/SECURITY.md#7-the-projects-secrets-and-credentials). How dependencies are kept free of known
vulnerabilities, unsuitable licences and malicious packages: [section 8](../docs/SECURITY.md#8-dependency-policy).
