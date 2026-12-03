#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The gate: deploy/service_unit.py and the unit templates ship only as the real-unit probes last passed them.
Each probe (tests/_system_units.py record_result) writes its result with the SHA-256 of every file it exercised
(PROBE_FILES) into LG_PROBE_RESULTS (else /var/tmp/lg-probe-results; never part of the release). This fails when a
probe has no result there, did not pass, or passed on other contents of any of those files than the ones here.
The release checklist copies the results from the test machine and sets LG_PROBE_RESULTS; without them: FAIL.
Run: LG_PROBE_RESULTS=<folder> .venv/bin/python tests/check_unit_probe_gate.py"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _system_units as SYS  # noqa: E402

PROBES = ("check_unit_sandbox_probe.py", "check_unit_skipped.py", "check_feed_verify_sandbox.py",
          "check_update_unit_narrow_probe.py", "check_service_unit_as_user_root.py",
          # the release run's reach step (check_unit_sandbox_probe.py with LG_PROBE_REACH=1): the shipped update unit
          # reaches its source; "waiting for network" when it could not be judged, never a pass
          "check_update_unit_reach")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:700]}]" if info and not cond else ""), flush=True)


d = SYS.results_dir()
here = SYS.probe_shas()
ok(f"the files the probes exercise are all here ({len(here)})", all(here.values()), [k for k, v in here.items() if not v])
ok(f"the probes' results are there ({d}; LG_PROBE_RESULTS)", os.path.isdir(d), d)
for p in PROBES:
    try:
        res = json.load(open(os.path.join(d, p + ".json"), encoding="utf-8"))
    except (OSError, ValueError) as e:
        ok(f"{p}: a result", False, e)
        continue
    differ = sorted(k for k in here if (res.get("files") or {}).get(k) != here[k])
    if res.get("passed") is None:
        ok(f"{p}: waiting for network (it could not be judged; run the release-run step again with the network up)", False,
           {"passed": None, "differ": differ})
        continue
    ok(f"{p}: passed, on exactly these files (service_unit.py {here['deploy/service_unit.py'][:12]}...)",
       res.get("passed") is True and not differ, {"passed": res.get("passed"), "differ": differ})
print(f"\n{checks - len(fails)}/{checks} passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
