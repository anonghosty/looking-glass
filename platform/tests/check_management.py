# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Management portal: aggregated answers only. Checks every management API answer (both platforms, with and without
filters, and an executive PDF) for IP addresses, host references or host names, and that other roles are refused.

Usage: .venv/bin/python tests/check_management.py      (uses the app in-process; no server needed)
"""
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))     # tests/, for lg_inproc
import lg_inproc  # noqa: E402   (tests/lg_inproc.py)
PLAT = lg_inproc.platform_copy("lg-test-management")   # every write lands in a temporary copy (also the working folder)
import needs_db  # noqa: E402
needs_db.require()
import app as A  # noqa: E402
import audit_chain  # noqa: E402
import secrets  # noqa: E402
import auth  # noqa: E402
import tempfile  # noqa: E402
from flask import g  # noqa: E402

# the installation's data/ is never written: the executive report's "report_pdf" entries go to a temporary audit log,
# copy seals (if any) to a temporary record, the place cache and the Malpedia misses list to the temporary folder
_TMP = tempfile.mkdtemp(prefix="lg-mgmt-")
_audit = A.AUTH["audit"]
_audit.path = os.path.join(_TMP, "audit.log"); _audit.chain = audit_chain.Chain(_audit.path)
_sealer = (getattr(A, "FEATURES", {}) or {}).get("insider", {}).get("sealer")
if _sealer:
    _sealer.path = os.path.join(_TMP, "copy_seals.jsonl")
A.geocoder.cache_path, A._MISSES_PATH = os.path.join(_TMP, "geocache.json"), os.path.join(_TMP, "malpedia_names.json")

IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I)
bad = 0


def ok(label, cond, info=""):
    global bad
    bad += not cond
    print(f"  {'ok  ' if cond else 'FAIL'} {label}{f'  [{info}]' if info else ''}")


A.store.get(A.replay_now()); A.svc["store"].get(A.replay_now())
known_ips = {e["src_ip"] for e in A.store.get(A.replay_now()).events if e["src_ip"]} | {e["ip"] for e in A.svc["store"].get(A.replay_now()).events}
RUN = auth.CHECK_PREFIX + str(secrets.randbelow(10**9))      # the made-up accounts' names: lg-test-<random>, once per run
MGMT = {"user": f"{RUN}-management", "role": "management", "perms": {"management"}, "csrf": None}
# the opaque references of the day's hosts, as the platforms give them (a sample is enough: each is unique to a host)
known_refs = {A.host_refs.ref(ip) for ip in list(known_ips)[:500]}
HOST_KEYS = {"ref", "refs", "src_ref", "ip_ref", "src_ip", "dst_ip", "ip", "ips", "hostname", "src_hostname"}


def host_keys(o, found=None):
    """Every key in the answer that would carry a host (at any depth)."""
    found = set() if found is None else found
    if isinstance(o, dict):
        for k, v in o.items():
            if k in HOST_KEYS:
                found.add(k)
            host_keys(v, found)
    elif isinstance(o, list):
        for v in o:
            host_keys(v, found)
    return found


def call(path, args, user=MGMT):
    with A.app.test_request_context(path, query_string=args):
        g.user = dict(user)
        ep = A.app.url_map.bind("localhost").match(path)
        r = A.app.view_functions[ep[0]](**ep[1])
        return (r[0], r[1]) if isinstance(r, tuple) else (r, r.status_code)


print("Management portal: aggregated answers only")
for platform, filt in (("comms", {}), ("comms", {"attack": "Botnet C2"}), ("services", {}), ("services", {"family": "Exposed service"})):
    t = time.time()
    r, code = call(f"/api/mgmt/{platform}", filt)
    body = r.get_data(as_text=True)
    leaked = [x for x in set(IPV4.findall(body)) | set(IPV6.findall(body)) if x in known_ips]
    d = json.loads(body)
    ok(f"{platform} {filt or 'everything'}: answers ({time.time() - t:.1f}s, {len(body) // 1024} KB)", code == 200, str(code))
    ok(f"{platform} {filt or 'everything'}: no IP address in the answer", not leaked, ", ".join(leaked[:3]))
    # the answer's fields, not its text: a real C2 domain named "refurnharj.cfd" made the old text search ('"ref')
    # fail on live data (2026-11-22). A host reference is a key (ref, refs, src_ip, ip...) or the reference value of a
    # host of the day (host_refs.ref), which is looked for anywhere in the answer.
    bad_keys = sorted(host_keys(d))
    host_ref_values = [v for v in known_refs if v and v in body]
    ok(f"{platform} {filt or 'everything'}: no host references", not bad_keys and not host_ref_values,
       f"keys {bad_keys[:5]}, references {host_ref_values[:3]}")
    k = d.get("kpis", {})
    print("       ", {x: k[x] for x in list(k)[:6]})
    if platform == "comms":
        top = (d.get("c2") or {}).get("top") or []
        # domains by their name (the user, 2026-11-13), an IP address never: "IP address N" instead. Minutes into a
        # replay day nothing may have contacted a C2 domain yet (2026-11-15: the release gate ran at 00:10 replay time):
        # an empty list is right only when the same answer counts no C2 domain either
        none_yet = not top and not (d.get("c2") or {}).get("domains")
        ok(f"{platform} {filt or 'everything'}: C2 domains by name, never an IP address"
           + (" (none replayed yet this day)" if none_yet else ""),
           none_yet or top and all(not IPV4.search(str(x.get("value"))) and not IPV6.search(str(x.get("value"))) and x.get("value") == x.get("label")
                       and not re.fullmatch(r"Domain \d+", str(x.get("value"))) for x in top), json.dumps(top[:3])[:200])
print("Ranked by devices, every value in the menus, the 7-day memory complete, the time zone (review, 2026-11-12)")
nonincr = lambda rows: all(a.get("hosts", 0) >= b.get("hosts", 0) for a, b in zip(rows, rows[1:]))
for platform in ("comms", "services"):
    d = json.loads(call(f"/api/mgmt/{platform}", {})[0].get_data(as_text=True))
    items = d["infections"] if platform == "comms" else d["issues"]
    ok(f"{platform}: {'infections' if platform == 'comms' else 'issues'} ranked by devices", nonincr(items), str([r.get("hosts") for r in items][:8]))
    for key in ("networks", "regions") + (("reports",) if platform == "comms" else ("services", "sectors")):
        rows = [r for r in (d.get(key) or []) if "hosts" in r]
        ok(f"{platform}: {key} ranked by devices, not records", nonincr(rows), str([(r.get('hosts'), r.get('count')) for r in rows][:6]))
    fac = d["facets"]["infection" if platform == "comms" else "issue"]
    ok(f"{platform}: the filter menu lists every value of the day ({len(fac)})", len(fac) >= d["kpis"]["infections" if platform == "comms" else "issues"],
       f"{len(fac)} vs {d['kpis']['infections' if platform == 'comms' else 'issues']}")
    ok(f"{platform}: the display time zone comes with the data", isinstance(d.get("tz"), dict) and bool(d["tz"].get("zone")), str(d.get("tz")))
from management import item_count  # noqa: E402
full = {"items": {"a": 30}, "all": True}
old80 = {"items": {f"x{i}": 100 - i for i in range(80)}}
ok("baseline: an item a complete day did not have counts as 0", item_count(full, "b") == 0)
ok("baseline: an item missing from an old top-80 summary is unknown, not 0 (no false 'New this week')", item_count(old80, "b") is None)
ok("baseline: an item present counts its devices", item_count(old80, "x3") == 97 and item_count(full, "a") == 30)
ok("baseline: a day without reports is unknown", item_count({"none": True, "items": {}}, "a") is None and item_count(None, "a") is None)
ok("baseline: a short old summary (under 80) was complete: 0", item_count({"items": {"a": 1}}, "b") == 0)
import io, zipfile  # noqa: E401,E402
for label, args in (("services", {"platform": "services"}), ("communications, filtered", {"platform": "comms", "attack": "Botnet C2"})):
    r, code = call("/api/mgmt/report", args)
    z = zipfile.ZipFile(io.BytesIO(r.get_data())) if code == 200 else None
    names = z.namelist() if z else []
    pdfs = [n for n in names if n.endswith(".pdf")]
    csvs = [n for n in names if n.endswith(".csv")]
    combos = [n for n in csvs if "combinations" in n]
    trend = [n for n in csvs if n.endswith("seven-day-trend.csv")]
    ok(f"executive report ({label}): PDF, combination CSVs and the 7-day trend",
       bool(pdfs) and len(combos) == 2 and len(trend) == 1 and len(csvs) == 3 and z.read(pdfs[0])[:4] == b"%PDF",
       ", ".join(n[-32:] for n in names))
    text = " ".join(z.read(n).decode("utf-8-sig") for n in csvs) if z else ""
    leaked = [x for x in set(IPV4.findall(text)) | set(IPV6.findall(text)) if x in known_ips]
    ok(f"executive report ({label}): no IP address in the CSVs", not leaked, ", ".join(leaked[:3]))
for role, perms in (("analyst", {"view", "unmasked", "export", "malpedia"}), ("researcher", {"definitions", "networks"}), ("external", {"view"})):
    r, code = call("/api/mgmt/comms", {}, {"user": f"{RUN}-{role}", "role": role, "perms": perms, "csrf": None})
    ok(f"{role}: management portal refused", code == 403, str(code))
# role rules, on a temporary copy of the roles file (the real one is never written)
import shutil, tempfile  # noqa: E401,E402
from auth import Roles  # noqa: E402
tmpdir = tempfile.mkdtemp()
if os.path.exists(A.AUTH["roles"].path):      # a fresh installation (the GitHub checks) has the built-in roles only
    shutil.copy(A.AUTH["roles"].path, os.path.join(tmpdir, "roles.json"))
open(os.path.join(tmpdir, ".roles_networks_added"), "w").close()
roles = Roles(os.path.join(tmpdir, "roles.json"))
roles.save({**roles.roles, "analyst": list(roles.roles.get("analyst", [])) + ["management"], "custom-x": ["view", "management"],
            "management": ["management", "view", "unmasked"]})
ok("the management permission cannot be given to another role", "management" not in roles.roles.get("analyst", []) and "management" not in roles.roles.get("custom-x", []))
ok("the management role keeps exactly the portal (no platforms, no unmasked lists)", roles.roles.get("management") == ["management"], str(roles.roles.get("management")))
shutil.rmtree(tmpdir)
shutil.rmtree(_TMP, ignore_errors=True)
print(f"\n{'ALL PASSED' if not bad else f'{bad} FAILED'}")
sys.exit(1 if bad else 0)
