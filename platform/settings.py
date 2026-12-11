# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Settings shared by both platforms (network communications map and publicly accessible / vulnerable services).

  country       ISO-3166 alpha-2 code of the country the CSIRT covers (default GH): any country in the world, chosen by
                continent then country. The services platform draws that country's regions (static/data/adm1/
                <ISO2>.json; a country without first-level regions in the open data is one area) and labels; region
                values equal to the country name (in any of its spellings) mean "region unknown".
  networks      the constituency: AS numbers the CSIRT is responsible for. Empty = the whole country (everything
                in the reports).
  cidrs         extra address ranges in the constituency (for example a government network without its own AS).

A record is in the constituency when its host's AS number is in `networks` or its address is in `cidrs`
(communications: the source or the destination side). Both platforms apply this while loading a day, so every
figure, list, analysis and export reflects it.

Defaults come from the environment (.env) at deployment: COUNTRY, CONSTITUENT_ASNS (comma separated AS numbers),
CONSTITUENT_CIDRS. Saving on the /settings page writes data/settings.json, which then takes precedence.
"""
import ipaddress
import json
import os
import threading
import time

import schedule as ops_day  # Operations start lives in schedule.py
import timezones

# what data/settings.json holds (ops_start, ops_missing: Operations start, 2026-12-11)
SAVED_KEYS = ("country", "timezone", "networks", "cidrs", "ops_start", "ops_missing", "updated_at")


def _csv(v):
    return [x.strip() for x in (v or "").split(",") if x.strip()]


ASN_MAX = 4294967295          # AS numbers are 32 bits


def asn_key(a):
    """An AS number as the reports write it: "AS064500", "as 64500", " 64500", 64500 -> "64500"; anything that is not
    a number comes back stripped, unchanged (count audit 2026-11-26: "064500" was stored and never matched "64500")."""
    s = str(a).strip()
    if s[:2].upper() == "AS":
        s = s[2:].strip()
    return str(int(s)) if s.isascii() and s.isdigit() else s


def address_key(ip):
    """An address as one form: stray spaces off, an IPv4 address written as IPv6 ("::ffff:192.0.2.1") as IPv4.
    Returns an ipaddress object, or None when it is not an address."""
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return None
    return a.ipv4_mapped or a if a.version == 6 else a


def _network_key(n):
    """An IPv4 range written as IPv6 (::ffff:10.0.0.0/104) as the IPv4 range it is (10.0.0.0/8); others unchanged."""
    if n.version == 6 and n.prefixlen >= 96 and n.network_address.ipv4_mapped is not None:
        return ipaddress.ip_network(f"{n.network_address.ipv4_mapped}/{n.prefixlen - 96}", strict=False)
    return n


class Settings:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.version = 0
        self.data = self._defaults()
        self._load()
        self._compile()

    @staticmethod
    def _defaults():
        country = (os.environ.get("COUNTRY") or "GH").upper()
        zone = os.environ.get("TIMEZONE") or timezones.default_zone(country)
        ops = (os.environ.get("OPS_START") or "").strip()
        miss = (os.environ.get("OPS_MISSING") or "wait").strip().lower()
        return {"country": country,
                "timezone": zone if timezones.valid(country, zone) else timezones.default_zone(country),
                "networks": [a.upper().replace("AS", "") for a in _csv(os.environ.get("CONSTITUENT_ASNS"))],
                "cidrs": _csv(os.environ.get("CONSTITUENT_CIDRS")),
                # Operations start (ops_day.py): "" = off; "HH:MM" in the time zone above (installer: OPS_START)
                "ops_start": ops if ops_day.valid_time(ops) else "",
                "ops_missing": miss if miss in ops_day.MISSING_CHOICES else "wait",
                "updated_at": None, "source": "environment (.env)"}

    def _load(self):
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, encoding="utf-8") as f:
                saved = json.load(f)
            self.data.update({k: saved[k] for k in SAVED_KEYS if k in saved})
            self.data["source"] = "settings page (data/settings.json)"
        except (OSError, ValueError):
            pass
        # a file saved before time zones existed, or a zone not (or no longer) offered: the country's usual zone
        if not timezones.valid(self.data["country"], self.data.get("timezone")):
            self.data["timezone"] = timezones.default_zone(self.data["country"])
        if not (self.data.get("ops_start") == "" or ops_day.valid_time(self.data.get("ops_start"))):
            self.data["ops_start"] = ""
        if self.data.get("ops_missing") not in ops_day.MISSING_CHOICES:
            self.data["ops_missing"] = "wait"

    def _compile(self):
        # one form on both sides (in_scope): a list saved before validate wrote str(int(a)) ("064500") still matches
        self.asns = {asn_key(a) for a in self.data["networks"]} - {""}
        nets = []
        for c in self.data["cidrs"]:
            try:
                nets.append(_network_key(ipaddress.ip_network(str(c).strip(), strict=False)))
            except ValueError:
                pass
        self.nets = nets
        self.restricted = bool(self.asns or self.nets)

    MAX_NETWORKS, MAX_CIDRS = 2000, 500

    @staticmethod
    def validate(d, countries=None):
        """Clean a submitted settings dict; returns (clean, errors). `countries`: the accepted country codes."""
        errors = []
        country = str(d.get("country") or "GH").upper()
        if len(country) != 2 or not country.isalpha():
            errors.append("country must be a two-letter code")
        elif countries and country not in countries:
            errors.append(f"country {country} is not a country Looking Glass knows (ISO 3166-1, {len(countries)} countries)")
        # the time zone: one of the country's own (or UTC); not given = the country's usual zone
        zone = d.get("timezone")
        if zone in (None, ""):
            zone = timezones.default_zone(country)
        elif not isinstance(zone, str) or not timezones.valid(country, zone):
            errors.append(f"time zone must be one of {', '.join(timezones.choices(country))} for {country}")
            zone = timezones.default_zone(country)
        # Operations start (ops_day.py): "" or absent = off; HH:MM on the 24-hour clock; late reports: wait or switch
        ops = d.get("ops_start")
        ops = "" if ops in (None, "", "off") else ops
        if ops and not ops_day.valid_time(ops):
            errors.append("the start of work must be HH:MM on the 24-hour clock (for example 08:00), or empty for off")
            ops = ""
        miss = d.get("ops_missing") or "wait"
        if miss not in ops_day.MISSING_CHOICES:
            errors.append("if the reports are late: wait or switch")
            miss = "wait"
        base = {"country": country, "timezone": zone, "networks": [], "cidrs": [], "ops_start": ops, "ops_missing": miss}
        if not isinstance(d.get("networks") or [], list) or not isinstance(d.get("cidrs") or [], list):
            errors.append("networks and cidrs must be lists")
            return base, errors
        if len(d.get("networks") or []) > Settings.MAX_NETWORKS:
            errors.append(f"at most {Settings.MAX_NETWORKS} AS numbers")
        if len(d.get("cidrs") or []) > Settings.MAX_CIDRS:
            errors.append(f"at most {Settings.MAX_CIDRS} address ranges")
        if errors:
            return base, errors
        networks = []
        for raw in d.get("networks") or []:
            a = asn_key(raw)                 # "AS064500" -> "64500", the form the reports write (count audit 2026-11-26)
            if a.isascii() and a.isdigit() and int(a) <= ASN_MAX:
                networks.append(a)
            elif a:
                errors.append(f"not an AS number: {str(raw).strip()}")
        cidrs = []
        for c in d.get("cidrs") or []:
            c = str(c).strip()
            if not c:
                continue
            try:
                cidrs.append(str(_network_key(ipaddress.ip_network(c, strict=False))))
            except ValueError:
                errors.append(f"not an address range: {c}")
        return {"country": country, "timezone": zone, "networks": sorted(set(networks), key=int), "cidrs": cidrs,
                "ops_start": ops, "ops_missing": miss}, errors

    def save(self, clean):
        with self.lock:
            self.data.update(clean, updated_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), source="settings page (data/settings.json)")
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({k: self.data[k] for k in SAVED_KEYS if k in self.data}, f, indent=2)
            os.replace(tmp, self.path)
            self._compile()
            self.version += 1

    def in_scope(self, asn, ip):
        """Is a host (AS number, address) in the constituency? Always true without a restriction."""
        if not self.restricted:
            return True
        if asn:
            k = asn if type(asn) is str else str(asn)
            if k in self.asns:                       # the usual case: "64500" as the reports write it
                return True
            k2 = asn_key(k)                          # "AS64501", " 64501", "064501": one form (count audit 2026-11-26)
            if k2 != k and k2 in self.asns:
                return True
        if ip and self.nets:
            a = address_key(ip)                      # "::ffff:192.0.2.1", " 192.0.2.1 "
            if a is None:
                return False
            return any(a in n for n in self.nets if n.version == a.version)
        return False

    def public(self):
        return {**self.data, "restricted": self.restricted, "version": self.version}

    def tz(self, at=None):
        """The display time zone at a moment (timezones.info): {"zone", "city", "offset", "same_as_utc", ...}."""
        return timezones.info(self.data.get("timezone") or timezones.UTC_NAME, at)
