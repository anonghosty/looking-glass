#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Move every file an administrator marked "Not ours" in Security -> Code check to quarantine, in one go (the
maintainer, 2026-12-02: one click instead of one command per file).

  deploy/quarantine_run.py            move them (run on the server as the installation's user)
  deploy/quarantine_run.py --dry-run  say what would move, change nothing

Only what was decided on the page (data/code_integrity.json "decided"), and only while the file still has the
SHA-256 it had when it was marked: a file changed since is left where it is and said. A link mark (a symbolic link,
a file with two names, a special entry) moves only what is still such an entry; a symbolic link only while it still
points where it did when it was marked. Each one is moved by the release's own tool (deploy/verify_install.py
quarantine: <folder>/backups/quarantine-<time>/<path> with moved.log; never deleted). The decisions themselves are already in the audit log (code_integrity_quarantine_decided); this tool
does not write the audit log (the service owns its chain). Afterwards Security -> Code check notices each moved file
and drops it from the list on its own (code_integrity.moved_since; its removal goes in the audit log there). Files
listed in live_edits/ADDED (added on this server for the next release) are never moved. Exit 0: everything decided was moved or was already gone; 2: something was not moved."""
import sys
sys.dont_write_bytecode = True        # never a compiled file beside the code (2026-12-02: a run wrote three, which the
                                      # code check then flagged); before any other import
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PLATFORM = os.path.dirname(HERE)
sys.path.insert(0, PLATFORM)
sys.path.insert(0, HERE)
import verify_install  # noqa: E402


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def folders():
    out = {"platform": PLATFORM}
    try:
        import pipeline_link
        pdir = pipeline_link.find_dir(PLATFORM)
        if pdir:
            out["database"] = os.path.abspath(str(pdir))
    except Exception:                                    # noqa: BLE001  (no pipeline here)
        pass
    return out


def keep_list():
    """Files added on this server that the next release ships (a live edit, the maintainer 2026-12-02: "Move all" also
    marked the new own_password.py, and moving it would break the password change): one "<part>/<path>" per line in
    live_edits/ADDED beside the installation ('#' starts a comment). Never moved, whatever the page decided. The
    service cannot write that folder (outside its sandbox); only the installation's user does. Read by
    deploy/stale_files.py read_added, the one reader (Security -> Code check reads it the same way): never through a
    symbolic link, a regular file of at most 64 KB."""
    import stale_files
    return stale_files.read_added(os.path.join(os.path.dirname(PLATFORM), "live_edits", "ADDED"))


def republish(pdir):
    """The pipeline's own code check, again, now (shared_files.py's publish step, the same call: shared/code_check.json
    only), so the platform's page sees the moved pipeline files gone (the service reads only shared/ in shared mode).
    True when written; a failure is said, never covered by a result written here."""
    try:
        import importlib.util
        import service_unit
        path, why = service_unit.pipeline_code(PLATFORM, "shared_files.py", pdir)
        if not path:
            raise OSError(why or "it is not there")
        spec = importlib.util.spec_from_file_location("lg_pipeline_shared_files", path)
        sf = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sf)
        from pathlib import Path
        sf.write_json(Path(pdir), "code_check.json", sf.code_check(Path(pdir), {"PLATFORM_DIR": os.path.realpath(PLATFORM)}))
        print("The pipeline's code check was published again (shared/code_check.json).")
        return True
    except Exception as e:                                # noqa: BLE001  (said, and the exit code is 2)
        print(f"The pipeline's code check could not be published again ({type(e).__name__}: {e}); the page shows the moved "
              "pipeline files until the pipeline's next run.")
        return False


def main(argv):
    dry = "--dry-run" in argv
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")     # a name that is not UTF-8: in plain characters
    if os.geteuid() == 0:
        print("Run it as the installation's user, not as root: the files are that account's.")
        return 2
    try:
        with open(os.path.join(PLATFORM, "data", "code_integrity.json"), encoding="utf-8") as f:
            st = json.load(f)
        decided = (st.get("decided") or {}) if isinstance(st, dict) else None
    except (OSError, ValueError) as e:
        print(f"The code check's state cannot be read ({type(e).__name__}): nothing was moved.")
        return 2
    if not isinstance(decided, dict):
        print("The code check's state is not in the expected form: nothing was moved.")
        return 2
    if not decided:
        print("Nothing is marked \"Not ours\" in Security -> Code check.")
        return 0
    fl, bad, moved, gone, keep, moved_parts = folders(), 0, 0, 0, keep_list(), set()
    for key, d in sorted(decided.items()):
        if key in keep:
            print(f"Kept: {key} (added on this server for the next release: live_edits/ADDED).")
            continue
        part, _, rel = key.partition("/")
        folder = fl.get(part)
        if not folder or not rel:
            print(f"Skipped: {key}: its folder is not found here.")
            bad += 1
            continue
        path = os.path.join(folder, *rel.split("/"))
        if not os.path.lexists(path):
            gone += 1
            moved_parts.add(part)                         # moved earlier: the pipeline's check may still list it
            continue
        # a mark moves only the file it was made on: without its fingerprint nothing is moved (never a shipped file)
        if not isinstance(d, dict) or not isinstance(d.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", d["sha256"]):
            print(f"Not moved: {key}: its mark holds no fingerprint (mark it again on the page).")
            bad += 1
            continue
        # a link mark (kind "link": a symbolic link, a file with two names, a special entry) holds the link's own
        # fingerprint, not the content's: it moves only what is still such an entry, never a plain file put there since
        if d.get("kind") == "link":
            try:
                to = os.readlink(path) if os.path.islink(path) else None      # read once: compared as read
                still = (bool(to) and hashlib.sha256(b"symlink\0" + os.fsencode(to)).hexdigest() == d["sha256"]) \
                    if to is not None else \
                    (os.path.isfile(path) and os.lstat(path).st_nlink > 1) or not (os.path.isfile(path) or os.path.isdir(path))
            except OSError:                               # gone or unreadable since the check above: not moved, said
                still = False
            if not still:
                print(f"Not moved: {key} changed since it was marked (look at it again on the page).")
                bad += 1
                continue
        elif not os.path.islink(path) and os.path.isfile(path) and sha256(path) != d["sha256"]:
            print(f"Not moved: {key} changed since it was marked (look at it again on the page).")
            bad += 1
            continue
        elif not os.path.islink(path) and verify_install.as_shipped(folder, rel, d["sha256"]):   # said here for --dry-run
            print(f"Not moved: {key} is exactly the file the release ships.")
            bad += 1
            continue
        elif not os.path.islink(path) and os.path.isfile(path) and verify_install.SF.stays(path, rel):
            print(f"Not moved: {verify_install.STAYS.format(key=key)}")
            bad += 1
            continue
        if dry:
            print(f"Would move: {key}")
            moved += 1
            continue
        rc = verify_install.quarantine(folder, part, rel)
        if rc == 0:
            moved += 1
            moved_parts.add(part)
        else:
            bad += 1
    if not dry and "database" in moved_parts and fl.get("database") and not republish(fl["database"]):
        bad += 1
    print(f"{'Would move' if dry else 'Moved'}: {moved}; already gone: {gone}; "
          f"not moved: {bad}." + ("" if dry else " Security -> Code check clears the moved files on its own "
                                                "(within 15 seconds while it is open, or when it is next opened)."))
    return 2 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
