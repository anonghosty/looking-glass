# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Where a check reads a guide, in the maintainer's copy and in a release (one shared function for every check).
The maintainer's copy names each guide twice: docs/X and tools/release_root/docs/X (docs/SECURITY.md
beside tools/release_root/docs/SECURITY.md; tools/release_root/CHANGELOG.md). A release has neither docs/ in
platform/ nor tools/release_root: make_release.py ships every guide once, at ../docs/X, and the CHANGELOG at
../CHANGELOG.md. guide(root, rel) gives the file to read: rel itself when it is there, else the shipped copy when
root is a release's platform/, else rel (so the check reading it FAILS on the missing text: never a skip).
guides(root, rels) gives each file once, so a release reads its one copy once."""
import os

_MAINTAINER = ("docs/", "tools/release_root/docs/", "security_testing/")


def guide(root, rel):
    rel = rel.replace(os.sep, "/")
    if os.path.isfile(os.path.join(root, rel)):
        return rel
    name = rel.rsplit("/", 1)[-1]
    if rel.startswith(_MAINTAINER):
        shipped = "../docs/" + name
    elif rel == "tools/release_root/" + name:
        shipped = "../" + name
    else:
        return rel
    return shipped if os.path.isfile(os.path.join(root, shipped)) else rel


def guides(root, rels):
    seen = []
    for r in rels:
        g = guide(root, r)
        if g not in seen:
            seen.append(g)
    return seen
