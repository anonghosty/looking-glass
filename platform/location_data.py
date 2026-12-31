# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Location data: one switch for DB-IP City Lite and the two network lists (offline_regions.py, offline_networks.py).

The installer asks once (question()); on a server that was updated an administrator enables it in Settings. Enabling says yes to
the makers' terms and starts manage/fetch_offline_names.py --only location apart from the request, one at a time and at most once
in GAP, whoever presses. The files stay when it is disabled: nothing reads them then, they say nothing about a visitor, and enabling again needs no new download.

The weekly check: the crontab's line, where there is one, asks for these files too while they are on. The web service cannot
write the crontab (its unit's NoNewPrivileges), so it looks itself once an hour and downloads what no weekly line renewed.
Standard library only at import: the installer reads question() before the platform's libraries are there."""
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import location_switch
import offline_networks
import offline_regions

GAP = 3600                   # seconds between two starts, also after a restart of the service
SIZE_MB = 125                # measured 2026-12-29: 60 (DB-IP, packed) + 39 + 27 (the two lists)
DAY = 86400
RENEW_DAYS = 8               # a day after the weekly line had its turn
FIRST_LOOK, EVERY = 600, 3600
TARGET = "Location data"
ROWS = (("regions", "REGION_FILE", "Regions and cities", "DB-IP City Lite", offline_regions),
        ("networks", "NETWORK_LISTS", "Networks and countries", "Two public lists", offline_networks))
# said by the installer and in Settings, once here
WHAT = (f"Downloads DB-IP City Lite from {urlsplit(offline_regions.BASE).hostname} and two public network lists from "
        f"{offline_networks.HOSTS[0]}, about {SIZE_MB} MB.")
RHYTHM = "Checked every week: a network list is downloaded again when it changed, DB-IP's file when there is a new one, once a month."
PRIVATE = "Nothing about your visitors is sent."


def terms():
    """What a yes agrees to, in the words of the two modules: [{"text", "url"}]."""
    return [{"text": f"{offline_regions.AGREEMENT}.", "url": offline_regions.AGREEMENT.rsplit(" ", 1)[1]},
            {"text": f"Each network list (github.com/sapics/ip-location-db): {offline_networks.LICENCE}.", "url": "https://github.com/sapics/ip-location-db"}]


def question():
    """The installer's question (install.sh, LOCATION_DATA)."""
    return ("Download location data? It shows the network, country and region of an attacking host, always as an estimate.\n"
            f"{WHAT}\n{RHYTHM}\n{PRIVATE}\n\nChoosing Yes means you agree to the makers' terms:\n" + "\n".join(f"  • {t['text']}" for t in terms())
            + "\n\nIf you choose No: no network, country or region is shown from these lists. An administrator can enable it later in Settings.")


def _time(iso):
    try:
        return datetime.fromisoformat(str(iso)).timestamp()
    except ValueError:
        return 0.0


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _date(t):
    return datetime.fromtimestamp(t, timezone.utc).date().isoformat() if t else ""


class LocationData:
    def __init__(self, base_dir, python=sys.executable):
        self.base, self.python = base_dir, python
        self.data = location_switch.folder()
        self.lock, self.proc = threading.Lock(), None

    def running(self):
        return self.proc is not None and self.proc.poll() is None

    def files(self):
        """[{"key", "name", "source", "on", "hand" (set in .env), "there", "date", "good", "tried", "said"}]. good, tried: when it was last found up to date, and last asked for."""
        try:
            tried = location_switch.read(location_switch.TRIED)
        except (OSError, ValueError):
            tried = {}
        out = []
        for key, setting, name, source, module in ROWS:
            try:
                head = module.head(os.path.join(self.data, module.FILE))
            except (OSError, ValueError, KeyError, TypeError):
                head = {}
            last = tried.get(key) if isinstance(tried.get(key), dict) else {}
            at, fetched = _time(last.get("at")), _time(head.get("fetched"))
            out.append({"key": key, "name": name, "source": source, "on": location_switch.on(setting), "hand": location_switch.by_hand(setting), "there": bool(head),
                        "date": str(head.get("date") or head.get("fetched") or "")[:10], "tried": at,
                        "good": max(fetched, at if last.get("ok") else 0) if head else 0,
                        "said": "" if last.get("ok", True) else str(last.get("message") or "")[:200]})
        return out

    def state(self):
        files = self.files()
        wanted, free = [f for f in files if f["on"]], [f for f in files if not f["hand"]]
        missing = [f for f in wanted if not f["there"]]
        stopped = self.proc is not None and self.proc.poll() not in (None, 0, 1, 3)       # its other ends are not a download's
        said = ""
        if not wanted:
            state = "off"
        elif self.running():
            state = "downloading"
        elif not missing:
            state = "ready"
        elif stopped or any(f["said"] for f in missing):
            state = "failed"
            said = " ".join(f"{f['name']}: {f['said']}." for f in missing if f["said"]) or "The download stopped before it was done."
        else:
            state = "waiting"
        good = [f["good"] for f in wanted if f["good"]]
        return {"on": all(f["on"] for f in free or files), "state": state, "said": said,
                "rows": [{k: f[k] for k in ("key", "name", "source", "on", "there", "date", "said")} for f in files],
                "next": _date(min(good) + RENEW_DAYS * DAY) if state == "ready" else "",
                "fixed": [n for n in location_switch.NAMES if location_switch.by_hand(n)], "locked": not free,
                "about": [WHAT, RHYTHM, PRIVATE], "terms": terms()}

    def due(self, now):
        """Whether a file is missing or was not found up to date for RENEW_DAYS, and was not asked for within a day."""
        return any(f["on"] and now - f["good"] > RENEW_DAYS * DAY and now - f["tried"] > DAY for f in self.files())

    def wait(self, now):
        """Seconds until the download may be started again: GAP after the last start here, or the last attempt of any of its runs."""
        try:
            started = location_switch.read(location_switch.STARTED).get("at")
        except (OSError, ValueError):
            started = ""
        last = max(_time(started), *(f["tried"] for f in self.files()))
        return max(0, int(last + GAP - now)) if last <= now else 0

    def start(self, by):
        """Starts the download unless one runs or GAP is not over; it says itself how it went (location_switch.TRIED, the audit
        log). by: "Settings" or "schedule", never a name, as every local account can read a running program's words."""
        with self.lock:
            if self.running() or self.wait(time.time()):
                return False
            self._keep(location_switch.STARTED, {"at": _now()})         # OSError: not started, or the time between two would not hold
            script = os.path.join(self.base, "manage", "fetch_offline_names.py")
            self.proc = subprocess.Popen([self.python, script, "--only", "location", "--by", by], cwd=self.base,
                                         env=dict(os.environ, LG_OFFLINE_NAMES_DIR=self.data), stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True

    def _keep(self, name, what):
        from findings import write_json
        write_json(os.path.join(self.data, name), what)

    def choose(self, to):
        with self.lock:
            self._keep(location_switch.FILE, {"on": to, "at": _now()})
            location_switch.forget()


def install(app, ctx):
    """ctx: base_dir, has_perm, csrf_ok, fresh, audit, throttle (optional), public_demo, serving, logger, python (optional)."""
    from flask import abort, g, jsonify, make_response, request
    import lockouts
    import reqjson
    place = LocationData(ctx["base_dir"], ctx.get("python") or sys.executable)

    def refuse():
        if not ctx["has_perm"]("settings"):
            abort(make_response(jsonify(error="Location data is for administrators (the 'settings' permission)."), 403))
        if ctx["public_demo"]() or request.args.get("demo") == "1":
            abort(make_response(jsonify(error="Location data is not changed or shown in demo mode."), 403))

    @app.route("/api/admin/location-data")
    def api_location_data():
        refuse()
        return jsonify(place.state())

    @app.route("/api/admin/location-data", methods=["POST"])
    def api_location_data_change():
        refuse()
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            return jsonify(error="Reload the page and try again."), 403
        if not ctx["fresh"]():
            return jsonify(error=lockouts.old_session(ctx.get("throttle"), request.remote_addr or ""), reauth=True), 403
        body = reqjson.obj()
        to = body.get("on")
        if not isinstance(to, bool):
            return jsonify(error='Send {"on": true} or {"on": false}.'), 400
        if to and body.get("agreed") is not True:
            return jsonify(error="Agree to the terms of DB-IP and of the two network lists first."), 400
        if all(location_switch.by_hand(n) for n in location_switch.NAMES):
            return jsonify(error=f"{' and '.join(location_switch.NAMES)} are set in platform/.env: change them there, then restart the service."), 409
        if to and not place.running() and (left := place.wait(time.time())) and not all(f["there"] for f in place.files()):
            return jsonify(error=f"The download was asked for a short while ago. Try again in {left // 60 + 1} minutes.", **place.state()), 429
        who = (getattr(g, "user", None) or {}).get("user", "")
        try:
            place.choose(to)
        except OSError:
            return jsonify(error="The choice could not be saved on the server."), 503
        ctx["audit"].add("location_data_changed", user=who, target=TARGET,
                         detail="enabled; agreed to the terms of DB-IP City Lite (CC BY 4.0) and of the two network lists" if to else "disabled; the files stay, unused")
        if to:
            try:
                place.start("Settings")
            except OSError as e:
                ctx["logger"].warning("the location data's download did not start: %s", type(e).__name__)
                return jsonify(error="Enabled, but the download did not start. Looking Glass tries again by itself.", **place.state()), 503
        return jsonify(ok=True, **place.state())

    def loop():
        time.sleep(FIRST_LOOK)
        while True:
            try:
                if place.due(time.time()):
                    place.start("schedule")
            except Exception as e:                               # noqa: BLE001  (the next hour looks again)
                ctx["logger"].warning("the location data's own check failed: %s", type(e).__name__)
            time.sleep(EVERY)

    if ctx["serving"] and not ctx["public_demo"]():
        threading.Thread(target=loop, name="location-data", daemon=True).start()
    return place
