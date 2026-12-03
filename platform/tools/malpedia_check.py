# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Look up every infection seen in the replay day on Malpedia (through the running app) and show what matched.

Usage: .venv/bin/python tools/malpedia_check.py
       .venv/bin/python tools/malpedia_check.py --where   (says which service it asks, and stops)
Useful when reviewing the knowledge base: low-score or missing matches need a person to check them. It asks this
installation's own service only (tools/local_service.py: LG_PORT as the service takes it, its automation key, its
certificate).
"""
import json
import sys
import urllib.parse
import urllib.request

import local_service  # this installation's own service: its port, its automation key, its certificate

BASE = local_service.base()
if sys.argv[1:2] in (["--help"], ["-h"]):
    print(__doc__)
    sys.exit(0)
if sys.argv[1:2] == ["--where"]:
    print(f"asks {BASE} (this installation's own service), nothing else")
    sys.exit(0)
local_service.install_opener()
# this installation's own address and port (local_service.base(): LG_PORT, https when HTTPS is on)
get = lambda p: json.load(urllib.request.urlopen(BASE + p, timeout=120))  # nosec B310  # this computer's own service
facets = get("/api/facets")
names = [r["value"] for r in facets["infection"]]
print(f"{len(names)} infections on {facets['day']}\n")
print(f"{'infection':30} {'events':>7}  {'Malpedia family':28} matched by")
counts = {r["value"]: r["count"] for r in facets["infection"]}
found = 0
for n in names:
    r = get("/api/malpedia?field=infection&value=" + urllib.parse.quote(n))
    f = r.get("family")
    m = (r.get("matches") or [{}])[0]
    found += bool(f)
    print(f"{n[:30]:30} {counts[n]:7,}  {(f['id'] if f else '-')[:28]:28} {m.get('matched_by', 'no match') if f else 'no match'}")
print(f"\n{found} of {len(names)} infections matched a Malpedia family.")
