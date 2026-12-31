# Contributing to Looking Glass

Looking Glass handles data about vulnerable and compromised devices in a country, so every contribution is held to a
security-first standard. Read this page before opening an issue or a pull request. Everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Before you start

- **Security problems are never public issues.** Report them privately through the repository's Security tab
  (**Report a vulnerability**), as the [security policy](docs/SECURITY.md) describes.
- **Never post real data**: no real IP addresses, host names, e-mail addresses, constituents' network names or
  Shadowserver report extracts, in issues, pull requests, screenshots, tests or examples. Use the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and `example.org`.
- **Accessibility counts:** page changes follow the [accessibility statement](ACCESSIBILITY.md).
- For a larger change, open an issue first to agree on the approach.

## Opening a good issue

Use the forms under **New issue** (bug report, feature request, accessibility barrier), one problem or idea per issue.
A bug: the version (commit), what you did, expected and got, and the relevant log lines without constituent data. A
feature: the problem it solves for a role, before the solution.

How decisions are made: [Governance](docs/GOVERNANCE.md). What is planned: [Roadmap](docs/ROADMAP.md).

## Setting up

Follow [docs/INSTALLATION.md](docs/INSTALLATION.md) on a test machine, never on an installation holding real reports.
The demo data (`lg_demo`) is enough for nearly every change.

## Making a change

- **One change per pull request**, with a clear title and its reason.
- **New features go in their own module**, called from `app.py` / `app.js`; large existing files get small fixes only.
- **Every feature carries its security checks**: permission and channel checks on the server, the CSRF token on every
  change, masking for masked roles (researchers never see host identities), and audit-log entries for sensitive
  actions.
- **Every feature carries its own test** in `platform/tests/`, added to `tests/run_all_checks.sh` and to the CI list
  in `.github/workflows/checks.yml`, with made-up data only.
- **Text shows in full** (no cut-off text on pages or in PDFs; lists wrap), with **readable names, not internal
  identifiers**.
- **Documentation** changes in the same pull request as the behaviour or setting.
- **Screenshots follow the pages.** `docs/media/screens/manifest.json` records the page files (template, scripts,
  styles) each screenshot shows, and `tests/check_screenshots.py` names screenshots a change may have outdated. Retake
  each with made-up data, or confirm it still matches, then record it:
  `cd platform && python3 tools/screens_manifest.py --update 60-settings.png` (`--status` lists those needing
  attention). A new screenshot goes in that tool's `SCREENS`, with its address, before `--update`.
- **New files are safe in your clone:** never shipped, so `deploy/update_libraries.sh` leaves them in place, named
  "Not part of Looking Glass, left in place". Never edit `.release_files` or `.release_files_history`: the release
  builder writes both.
- **Licence lines in every new source file:** two comment lines in the file's own syntax,
  `SPDX-License-Identifier: AGPL-3.0-only` and `SPDX-FileCopyrightText: the Looking Glass contributors` (scripts: after
  `#!`; JavaScript and CSS: a `/* */` comment at the top; page templates: a `{# ... -#}` comment at the very top).
  `tests/check_spdx_headers.py` fails on a shipped source file without them. A file copied from another project keeps
  its own licence, listed in that check. Scripts and styles the sign-in page loads before sign-in
  (`auth.PUBLIC_STATIC`) never name the product: their second line is
  `SPDX-FileCopyrightText: the project's contributors`.
- **The service writes only in `data/`;** its code folders are read-only for it. `tests/check_code_readonly.py` fails
  on a feature writing elsewhere.
- **Code standard:** Python passes [Ruff](https://docs.astral.sh/ruff/) ([ruff.toml](ruff.toml)) and
  [Bandit](https://bandit.readthedocs.io/) with no medium or high finding; shell scripts pass
  [ShellCheck](https://www.shellcheck.net/) with no warning. CI runs all three. A finding kept on purpose is marked in
  place with the reason: `# noqa: F401  # why`, `# nosec B310  # why` or `# shellcheck disable=SC2024  # why`. Layout
  follows the file you change (PEP 8 for new Python modules).
- **No new code smells:** `platform/tests/check_code_smells.py` fails on the kinds SonarCloud found here that a plain
  reading finds for certain (in shell, `[[ ... ]]` instead of `[ ... ]`; in scripts, `Number.parseInt`, `.sort()` with
  a compare function). The old places that stay are counted in it, by kind: a number may only go down. It also fails
  on characters that show nothing in an editor or a diff: write one as its number (`\u200b`).

## Checks to run

```bash
cd platform && tests/run_all_checks.sh
```

With the outside-connection guard, as GitHub runs it: only this computer and the database can be reached; any other
connection or name look-up is refused, listed, and fails the run if Looking Glass has no reason to reach it
(`platform/tests/no_outside/`).

```bash
cd platform && LG_NO_OUTSIDE=1 tests/run_all_checks.sh
```

```bash
cd database && .venv/bin/python -m unittest discover -s tests
```

The coding rules, from the top of the repository (`pip install ruff==0.17.6`, CI's version):

```bash
ruff check platform database
```

The spelling in the guides is checked in CI with [codespell](https://github.com/codespell-project/codespell): `codespell docs/ *.md`. The project words it allows are listed in `.codespellrc`.

CI runs the same checks on pull requests; they must pass.

## Changing the libraries

Installations take Python libraries only from the lock files (`platform/requirements.lock`,
`database/requirements.lock`, `docs/requirements.lock`), each file checked against its sha256. If you add, remove or
re-range a library in a `requirements.txt`, remake the locks in the same pull request:

```bash
cd platform && tools/lock_requirements.sh      # needs the internet; locked versions stay
```

Never edit a lock by hand; add `--upgrade` only when updating every library is the point.
`tests/check_installer_supply.py` fails when a lock no longer fits its `requirements.txt`. Full procedure: OPERATIONS.md,
"Updating the libraries on purpose".

Dependabot's monthly pull request for GitHub Actions is a notice, never merged: a maintainer makes the change and a new
component list (`tools/make_sbom.py`).

## Commits

- **Signed commits** (SSH or GPG) are required; unsigned commits are not merged.
- **Signed off, under the Developer Certificate of Origin**, for every outside contribution: each commit carries a
  `Signed-off-by:` line with your name and e-mail, matching the commit's author (`git commit -s`). With it you certify
  the [Developer Certificate of Origin 1.1](https://developercertificate.org/): you wrote the change, or otherwise may
  submit it under the project's licence (AGPL-3.0). A commit not signed off by its author fails the "Commits signed
  off" check; `git commit --amend -s` (or `git rebase --signoff`) fixes it.
- Messages in plain words: what changed and why.

## How your contribution is reviewed

1. **A maintainer reads the whole change**: what it does, what it touches, and whether it follows this guide.
2. **An automated security review** runs on it, and each finding is checked by hand.
3. **The checks above** must pass, and changed pages are looked at on a test installation.

A change may be asked to be split, reworked or declined, always with the reason. By contributing you agree that your
contribution is licensed under the project's licence ([LICENSE](LICENSE)).
