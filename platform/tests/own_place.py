# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A place for a test's temporary folders that no further account can change: only there does the platform use a pipeline
(deploy/trusted_place.py), a stand-in one too. Imported before the first temporary folder is made: TMPDIR stays when it is such a
place, else /tmp, /var/tmp or the home folder. Programs start there (/tmp may be mounted noexec). When there is none nothing is
changed, and the rows that need a pipeline fail."""
import os
import pwd
import stat
import tempfile
from pathlib import Path


def fits(place):
    above = [Path(place).resolve(), *Path(place).resolve().parents]
    return os.access(above[0], os.W_OK | os.X_OK) and not os.statvfs(above[0]).f_flag & os.ST_NOEXEC and all(
        st.st_uid in (0, os.geteuid()) and (not st.st_mode & 0o022 or st.st_mode & stat.S_ISVTX) for st in map(os.stat, above))


PLACE = next((d for d in (tempfile.gettempdir(), "/tmp", "/var/tmp", pwd.getpwuid(os.geteuid()).pw_dir) if fits(d)), None)
if PLACE:
    tempfile.tempdir = os.environ["TMPDIR"] = PLACE
