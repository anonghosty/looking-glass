#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A made-up week of reports for the checks that need report data (the GitHub checks' throwaway MongoDB; review of
d82a436: check_combos, check_combo_review, check_acodes, check_management and check_ticked_names ran only on servers).

Documentation addresses only (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), private AS numbers (RFC 6996:
64500-64511), made-up names. Nothing here is real data. For each of the last 8 days and today (UTC): three communications reports
(devices calling sinkholes, an HTTP sinkhole, a honeypot) and four services reports (HTTP, RDP, SSH, Telnet), with
devices seen in several reports, several infections on a device, and CVEs on hosts; the indexes the pipeline makes.
Also 36 pattern devices with one issue set in AS 64496-64498 (documentation AS numbers, RFC 5398), so the hostpat
worker finds an organisational pattern in 3 networks (PATTERN_NETS below; tests/check_pattern_review_flow.py).

It writes into MONGO_DB (default shadowserver) on the server of tests/_throwaway_mongo.py, and refuses a database that
already holds report rows (never on a real installation's data).
--scale N (n18f, the Architect 2026-12-09; default 1, at most 50): each device's rows of a day are written N times, at
other times of that day, so the day loads take longer. Only for the timing row check_load_latency, which runs alone and
needs loads that last 3 s or more to judge; every other check uses the default size (the same devices, names, CVEs).
Usage: python tests/ci_seed.py [--days 8] [--scale N]"""
import datetime as dt
import hashlib
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _throwaway_mongo  # noqa: E402

DAYS = int(sys.argv[sys.argv.index("--days") + 1]) if "--days" in sys.argv else 8
SCALE = max(1, min(50, int(sys.argv[sys.argv.index("--scale") + 1]))) if "--scale" in sys.argv else 1
COMMS = ("event4_sinkhole", "event4_sinkhole_http", "event4_honeypot_brute_force")
SERVICES = ("scan_http", "scan_rdp", "scan_ssh", "scan_telnet")
INFECTIONS = ("examplebot", "samplerat", "demoloader", "testworm", "mockminer")
REGIONS = (("GREATER ACCRA", "ACCRA"), ("ASHANTI", "KUMASI"), ("NORTHERN", "TAMALE"), ("WESTERN", "TAKORADI"), ("VOLTA", "HO"))
CVES = ("CVE-2023-44487", "CVE-2021-44228", "CVE-2024-3400", "CVE-2022-1388")
ROW_INDEX = [("filename", 1), ("category", 1), ("line_hash", 1)]


def hosts():
    out = [f"192.0.2.{i}" for i in range(1, 255)] + [f"203.0.113.{i}" for i in range(1, 255)]
    return out


SHARED_HOSTNAME = "shared-gw.example.org"


def hostname_of(i):
    """The services host name of device i (RFC 2606 names only), in the two shapes real reports hold: every tenth device
    a name of its own (one address), every tenth from 2 one name shared by many devices (a provider's or a default
    name), the rest none. check_masked_hostname needs a name of one address; masking must hold for both (2026-12-09)."""
    if i % 10 == 0:
        return f"host-{i}.example.com"
    if i % 10 == 2:
        return SHARED_HOSTNAME
    return ""


# Pattern devices (item 11, the Architect, 2026-12-09): one issue set on 36 more made-up devices, so the hostpat worker
# finds a real organisational pattern in 3 networks at the floor, one of them with 20+ hosts
# (tests/check_pattern_review_flow.py). Documentation values only: AS numbers 64496-64498 (RFC 5398; no other device
# here uses them), addresses 203.0.113.47-82 (RFC 5737; hosts()[300:336], which the other devices never use), the
# infection and report names the other devices already have. Their rows are written AFTER the other rows of each
# report and day, with their own random numbers and their own line hashes, and are not repeated by --scale: every row
# the seed made before is unchanged, byte for byte, at every scale (S/ciseed_rows_diff.py compares them).
PATTERN_NETS = ((64496, 24), (64497, 6), (64498, 6))
PATTERN_FIRST = 300                                   # hosts()[300:336]
PATTERN_SEED = 20261209


def pattern_rows(day, rnd):
    """{report: [rows]} of the pattern devices on one day: each device has two Devices-calling-sinkholes rows
    (mockminer) and one RDP row tagged with CVE-2022-1388, so its issue set is {mockminer, scan_rdp, CVE-2022-1388}."""
    H, out, j = hosts(), {COMMS[0]: [], "scan_rdp": []}, 0
    for asn, n in PATTERN_NETS:
        for _ in range(n):
            ip = H[PATTERN_FIRST + j]
            region, city = REGIONS[j % len(REGIONS)]
            for _k in range(2):
                t = day + dt.timedelta(seconds=rnd.randint(0, 86399))
                out[COMMS[0]].append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None),
                                      "src_ip": ip, "src_port": rnd.randint(1024, 65000), "src_asn": asn, "src_geo": "GH",
                                      "src_region": region, "src_city": city, "dst_ip": f"198.51.100.{1 + j % 250}",
                                      "dst_port": 80, "dst_asn": 64511, "dst_geo": "US", "infection": "mockminer",
                                      "tag": "botnet", "severity": "medium", "protocol": "tcp", "http_host": "",
                                      "dst_hostname": "c2-a.example.com", "http_url": "", "http_agent": "", "family": "mockminer"})
            t = day + dt.timedelta(seconds=rnd.randint(0, 86399))
            out["scan_rdp"].append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None),
                                    "ip": ip, "port": 3389, "asn": asn, "geo": "GH", "region": region, "city": city,
                                    "protocol": "tcp", "hostname": "", "sector": "Communications", "severity": "high",
                                    "tag": "rdp;CVE-2022-1388", "http_server": ""})
            j += 1
    return out


_CLOGIN = {}


def clogin_url(i):
    """A made-up CLogin check-in request of device i, the same every day: tests/beacon_samples.py's own made-up check-in
    (every device value invented there, a fixed seed), encoded the way the decoder's tests encode it. No value from a real
    report. verify_beacon_decode needs decodable CLogin requests on the newest day (2026-12-09)."""
    if i not in _CLOGIN:
        import beacon_samples as BS                     # tests/beacon_samples.py (this folder is on sys.path)
        _CLOGIN[i] = BS.line(BS.encode(BS.made_up(i), BS.rkey()))
    return _CLOGIN[i]


def main():
    if os.environ.get("LG_CI_SEED") != "1":                 # never by accident on an installation
        print("REFUSED: ci_seed.py writes made-up reports; it runs only with LG_CI_SEED=1 (the GitHub checks set it)")
        return 2
    import db_target  # noqa: E402  (tests/db_target.py: MONGO_HOST/MONGO_PORT, never a default; live ports refused)
    _DB = db_target.mongo()
    client = _throwaway_mongo.client(*_DB, name=os.environ.get("MONGO_DB", "shadowserver"))   # a one-run account: its own only
    if client is None:
        print("SKIPPED: no MongoDB account that may write (tests/_throwaway_mongo.py)")
        return 77
    db = client[os.environ.get("MONGO_DB", "shadowserver")]
    if any(db[c].estimated_document_count() for c in COMMS + SERVICES if c in db.list_collection_names()):
        print("REFUSED: this database already holds report rows; ci_seed.py writes only into an empty one")
        return 2
    rnd = random.Random(20261115)
    rnd_p = random.Random(PATTERN_SEED)                     # the pattern devices' own: rnd's sequence is untouched
    H = hosts()
    today = dt.datetime.now(dt.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    total = named_own = named_shared = clogins = pattern_n = 0
    for back in range(DAYS, -1, -1):
        day = today - dt.timedelta(days=back)
        ds = day.strftime("%Y-%m-%d")
        per = {c: [] for c in COMMS + SERVICES}
        for i, ip in enumerate(H[:300]):
            region, city = REGIONS[i % len(REGIONS)]
            # not i % 12: the CVEs go to every sixth device, so each CVE pair fell in ONE network and the checks of
            # several organisations (check_combo_review) had one to pick from (2026-11-17)
            asn = 64500 + (i // 3) % 12
            infections = [INFECTIONS[i % 5]] + ([INFECTIONS[(i + 2) % 5]] if i % 4 == 0 else [])
            reports = [COMMS[0]] + ([COMMS[1]] if i % 3 == 0 else []) + ([COMMS[2]] if i % 7 == 0 else [])
            for rep in reports:
                for inf in infections:
                    t = day + dt.timedelta(seconds=rnd.randint(0, 86399))
                    # what a device keeps doing varies, so each name has several combinations, each shared by 5+ devices:
                    # the C2 it calls (RFC 2606 example domains), its client, its tags
                    c2 = ("c2-a.example.com", "c2-b.example.net", "c2-c.example.org")[i % 3]
                    per[rep].append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None),
                                     "src_ip": ip, "src_port": rnd.randint(1024, 65000), "src_asn": asn, "src_geo": "GH",
                                     "src_region": region, "src_city": city, "dst_ip": f"198.51.100.{1 + i % 250}",
                                     "dst_port": (80, 8080, 443)[i % 3] if rep != COMMS[2] else 22, "dst_asn": 64511, "dst_geo": "US",
                                     "infection": inf if rep != COMMS[2] else "",
                                     "tag": "ssh-brute-force" if rep == COMMS[2] else ("botnet" if i % 2 else "botnet;loader"),
                                     "severity": "medium" if rep != COMMS[2] else "high", "protocol": "tcp",
                                     "http_host": c2 if rep == COMMS[1] else "", "dst_hostname": c2 if rep == COMMS[0] else "",
                                     "http_url": (clogin_url(i) if i % 30 == 3 else "/gate.php") if rep == COMMS[1] else "",
                                     "http_agent": ("Mozilla/5.0 (made-up A)", "Mozilla/5.0 (made-up B)")[i % 2] if rep == COMMS[1] else "",
                                     "family": inf if rep != COMMS[2] else ""})
            if i % 2 == 0:                                          # every other device also exposes services
                for j, rep in enumerate(SERVICES):
                    if (i + j) % 3:
                        continue
                    t = day + dt.timedelta(seconds=rnd.randint(0, 86399))
                    tags = [rep.split("_")[1]] + ([CVES[i % len(CVES)], CVES[(i + 1) % len(CVES)]] if i % 6 == 0 else []) \
                        + (["openssl"] if i % 4 == 0 else [])
                    per[rep].append({"timestamp": t.strftime("%Y-%m-%d %H:%M:%S"), "extracted_date": t.replace(tzinfo=None),
                                     "ip": ip, "port": {"scan_http": 80, "scan_rdp": 3389, "scan_ssh": 22, "scan_telnet": 23}[rep],
                                     "asn": asn, "geo": "GH", "region": region, "city": city, "protocol": "tcp",
                                     "hostname": hostname_of(i), "sector": "Communications", "severity": "high" if len(tags) > 1 else "medium",
                                     "tag": ";".join(tags), "http_server": "ExampleServer/1.0" if rep == "scan_http" else ""})
        if SCALE > 1:                                               # n18f: the same rows again, at other times of the day
            for rep in per:
                base = list(per[rep])                               # the day's own rows, copied once (not the growing list)
                for _ in range(SCALE - 1):
                    for r in base:
                        t = day + dt.timedelta(seconds=rnd.randint(0, 86399))
                        per[rep].append(dict(r, timestamp=t.strftime("%Y-%m-%d %H:%M:%S"), extracted_date=t.replace(tzinfo=None),
                                             **({"src_port": rnd.randint(1024, 65000)} if "src_port" in r else {})))
        extra = pattern_rows(day, rnd_p)                    # not scaled: the same at every --scale
        for rep, rows in per.items():
            new = extra.get(rep) or []
            if not rows and not new:
                continue
            fn = f"{ds}-{rep}-example-geo.csv"
            for k, r in enumerate(rows):
                r.update(filename=fn, category=rep, line_hash=hashlib.sha256(f"{fn}|{k}".encode()).hexdigest())
            for k, r in enumerate(new):                     # their own line hashes: never one of the rows above
                r.update(filename=fn, category=rep, line_hash=hashlib.sha256(f"{fn}|pattern|{k}".encode()).hexdigest())
            db[rep].insert_many(rows + new, ordered=False)
            pattern_n += len(new)
            total += len(rows)
            named_own += sum(1 for r in rows if r.get("hostname", "").startswith("host-"))
            named_shared += sum(1 for r in rows if r.get("hostname") == SHARED_HOSTNAME)
            clogins += sum(1 for r in rows if "/CLogin?" in r.get("http_url", ""))
    for rep in COMMS + SERVICES:
        db[rep].create_index(ROW_INDEX, unique=True)
        db[rep].create_index([("ip", 1), ("filename", 1)], name="ip_filename", partialFilterExpression={"ip": {"$exists": True}})
    print(f"made-up rows written: {total} in {len(COMMS + SERVICES)} reports, {DAYS + 1} days{f', scale {SCALE}' if SCALE > 1 else ''}, into {db.name}; "
          f"services rows with a host name of one address: {named_own}, with the shared one: {named_shared}; "
          f"made-up CLogin requests: {clogins}; pattern devices' rows (not scaled): {pattern_n}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
