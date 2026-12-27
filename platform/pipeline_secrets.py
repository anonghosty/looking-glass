# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Files of the database pipeline that look like they hold a secret, for the administrators' bell.

Passwords, keys and accounts of the pipeline belong in its .env, env_backups/ or secrets/, which no service of the
platform can read. The pipeline's content check (secrets_gate.py in its folder) looks at every other file of its
folder at the end of each run and writes what it found into shared/secrets_check.json. Once a day the platform's code
check also runs it over shared/ (daily(), called by code_integrity.py), the only part of the pipeline's folder the web
service sees: a file there that is not one of the shared files, cannot be read or parsed, or holds a secret, is found.

  daily(base_dir, audit=None, now=None)   the check of shared/, its result in data/pipeline_secrets.json, each new
                                          finding once in the audit log
  findings(base_dir)                      [(finding, where it was found)] of the two results
  bell(base_dir, now=None)                one alert per finding (administrators): which file, why, since when it was
                                          readable, and the fix: move it into secrets/; and one while daily() ended
                                          with an error: what it found before stays listed
"""
import json
import os
import time

import pipeline_link
from system_alerts import day_start

STATE = "pipeline_secrets.json"
SYSTEM_USER = "looking-glass"
DID_NOT_RUN = "the check did not run"
RUN_STALE_S = 3 * 86400                  # a pipeline run result older than this is still shown (the file may stand)


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _write_json(path, d):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(d, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def check_now(base_dir):
    """The content check as the web service can run it: shared/ only (with the pipeline's own secrets_gate from
    shared/lib/), else, without shared/ (a developer copy, an older pipeline), the pipeline's whole folder with its
    secrets_gate. {checked: bool, why, result}."""
    pdir = pipeline_link.find_dir(base_dir)
    if not pdir:
        return {"checked": False, "why": "no database pipeline on this computer", "result": None}
    sg = pipeline_link.module(pdir, "secrets_gate")
    if sg is None:
        return {"checked": False, "why": pipeline_link.not_written(pdir), "result": None}
    if pipeline_link.shared_mode(pdir):
        res = sg.check_shared(str(pipeline_link.shared_path(pdir, "")))
    else:
        res = sg.check(str(pdir))
    return {"checked": True, "why": "", "result": res, "shared_only": pipeline_link.shared_mode(pdir)}


def daily(base_dir, audit=None, now=None):
    """The daily part (code_integrity.check calls it): check_now(), kept in data/pipeline_secrets.json, each finding
    written to the audit log once (by path and kind). Never raises; returns the state written."""
    now = now or time.time()
    path = os.path.join(base_dir, "data", STATE)
    st = _read_json(path) or {}
    try:
        got = check_now(base_dir)
    except Exception as e:                       # noqa: BLE001  (said by the bell; what it found last stays)
        got = dict(st, checked=False, why=f"{DID_NOT_RUN}: {type(e).__name__}")
    audited = set(st.get("audited") or [])
    for f in ((got.get("result") or {}).get("findings") or []):
        mark = f"{f.get('path')}|{f.get('kind')}"
        if audit is not None and mark not in audited:
            try:
                audit.add("pipeline_secret_file", user=SYSTEM_USER, target=f"database/{f.get('path')}",
                          detail=f"{f.get('kind')}: {f.get('why')}; move it into secrets/")
                audited.add(mark)
            except Exception:                    # noqa: BLE001, S110 (the bell still says it)
                pass
    st.update(at=now, checked=got["checked"], why=got.get("why") or "", result=got.get("result"),
              shared_only=bool(got.get("shared_only")), audited=sorted(audited)[-500:])
    try:
        _write_json(path, st)
    except OSError:
        pass
    return st


def findings(base_dir):
    """[(finding, "the pipeline's run" or "the daily check")]: each path once (the newer result first)."""
    out, seen = [], set()
    pdir = pipeline_link.find_dir(base_dir)
    run = pipeline_link.shared_json(pdir, "secrets_check.json") if pdir else None
    day = (_read_json(os.path.join(base_dir, "data", STATE)) or {}).get("result")
    pairs = [(day, "the daily check"), (run, "the pipeline's run")]
    pairs.sort(key=lambda p: -float((p[0] or {}).get("at") or 0))
    for res, where in pairs:
        for f in (res or {}).get("findings") or []:
            if isinstance(f, dict) and f.get("path") and f["path"] not in seen:
                seen.add(f["path"])
                out.append((f, where))
    return out


def _when(t):
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t)) if t else "an unknown time"


def readable_text(f):
    """Who could read the file, and since when."""
    since = _when(f.get("since"))
    if str(f.get("path") or "").startswith("shared/"):
        return (f"It is in shared/, which the web service and the workers read: it has been readable by the web "
                f"service since it appeared ({since}).")
    return (f"With this release's service files the web service cannot read it (it sees only shared/); with an older "
            f"service file (deploy/service_unit.py check says so) it was readable by the web service since it "
            f"appeared ({since}).")


def bell(base_dir, now=None):
    """One alert per finding, administrators only (permission 'settings'); before them one a day while the daily check
    ends with an error."""
    out, now = [], now or time.time()
    st = _read_json(os.path.join(base_dir, "data", STATE)) or {}
    if str(st.get("why") or "").startswith(DID_NOT_RUN):
        day = day_start(now)                 # how things stand, not an event
        out.append({"key": f"pipeline-secrets-unread:{round(day)}", "problem": True,
                    "title": "The daily check of the pipeline's shared folder did not run",
                    "text": f"{st['why']}, at {_when(st.get('at'))}. It looks for passwords and keys in shared/, which the "
                            "web service reads; what it found before stays listed. To look now, run python3 "
                            "secrets_gate.py in the pipeline's folder.",
                    "at": day, "link": "/security#cardCode", "perms": ("settings",)})
    for f, found_by in findings(base_dir):
        path = str(f.get("path"))
        if f.get("kind") == "secret":
            title = "A file of the pipeline looks like it holds a secret"
            fix = f"Move it into secrets/ (owner only): mv {path} secrets/ in the pipeline's folder."
        elif f.get("kind") in ("unreadable", "unparsable"):
            title = "A file of the pipeline that the web service reads cannot be read" \
                if path.startswith("shared/") else "A file of the pipeline could not be checked"
            fix = ("Look at it: if it holds a secret, move it into secrets/ (owner only); the pipeline writes its shared "
                   "files again at its next run.")
        else:
            title = "A file in the pipeline's shared folder is not one of its shared files"
            fix = f"If it holds a secret, move it into secrets/ (owner only), else remove it: {path} in the pipeline's folder."
        out.append({"key": f"pipeline-secret:{path}:{f.get('kind')}", "problem": True, "title": title,
                    "text": f"database/{path}: {f.get('why')} (found by {found_by}). {readable_text(f)} {fix}",
                    # Security -> Code check lists them (the maintainer, 2026-12-02: #monitor showed nothing)
                    "at": float(f.get("since") or now), "link": "/security#cardCode",
                    "perms": ("settings",)})
    return out
