# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The key box: an administrator adds, replaces and removes the keys of the outside sources in Settings → Keys, and adds one in
LG Activity → External sources, through the same window and these routes. source_keys.py keeps them.

"Test and save" is one press: the form of the key, then one question to the source's own server with the key held in memory
only, and it is saved at a plain yes. Any other answer, or none, saves nothing, and the key before stays in use. The questions
are those of the installer (install.sh) for Mapbox, Malpedia and NVD; GreyNoise's is its ping, which exists to check a key;
AbuseIPDB and MaxMind are asked about ADDRESS, a public name server, never about a visitor.

Of an answer only yes, no or neither is taken. No key is in an answer of ours, the audit log, a log or an error: what a failed
test raised may hold one, so only its kind is written down. Mapbox takes its token in the address of the question and no other
way; that token is public, and the map pages give it to every signed-in browser.

Routes ('settings', never in demo mode): GET /api/admin/keys; POST /api/admin/keys/save and /remove (stepup.py asks every time,
before anything is sent)."""
import contextlib
import json
import re
import threading
import time
from urllib.parse import quote

from flask import abort, g, jsonify, make_response, request

import connector_net
import outside_sources
import reqjson
import source_keys
from insider import count_in_window
from key_vault import SECRET

TARGET = "Settings, Keys"
ADDRESS = "8.8.8.8"
TRIES, WINDOW, SECONDS = 10, 600, 15           # tests of one person in ten minutes; the most one test may take
YES, NO, LIMIT, UNCLEAR, SILENT = "accepted", "not accepted", "the source's limit is reached", "no clear answer", "not reached"
PUBLIC_TOKEN = re.compile(r"pk\.[A-Za-z0-9_.-]{8,500}")
PLAIN = re.compile(r"[!-~]{8,200}")
NO_SECRET = (f"Keys cannot be saved here yet: {SECRET} is not set in .env (64 random hex characters, for example from: openssl rand -hex 32). "
             "Set it and restart, or put the keys into .env.")
IN_ENV = "This key is in the settings file (.env), which has priority over this page. Change or remove it there, then restart."


def _by_status(status, no=(401, 403)):
    return YES if status == 200 else NO if status in no else LIMIT if status in (402, 429) else UNCLEAR


def _get(url, headers):
    status, body, _headers = connector_net.request("GET", url, {"User-Agent": outside_sources.AGENT, "Accept": "application/json", **headers}, public=True, seconds=SECONDS)
    return status, body


def _object(body):
    d = json.loads(body)
    return d if isinstance(d, dict) else {}


def ask_mapbox(key):
    status, body = _get(f"https://api.mapbox.com/tokens/v2?access_token={quote(key[0], safe='')}", {})
    if status != 200:
        return _by_status(status)
    code = _object(body).get("code")
    return YES if code == "TokenValid" else NO if code in ("TokenInvalid", "TokenExpired", "TokenRevoked", "TokenMalformed") else UNCLEAR


def ask_malpedia(key):
    return _by_status(_get("https://malpedia.caad.fkie.fraunhofer.de/api/check/apikey", {"Authorization": f"apitoken {key[0]}"})[0])


def ask_nvd(key):
    return _by_status(_get("https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1", {"apiKey": key[0]})[0], no=(401, 403, 404))


def ask_greynoise(key):
    """Yes only when the answer names the key's plan: a server that answers anybody says nothing about the key. No end of the key
    is asked for: the answer to a key of the free plan has none (seen on 2026-12-31)."""
    status, body = _get("https://api.greynoise.io/ping", {"key": key[0]})
    if status != 200:
        return _by_status(status)
    d = _object(body)
    return YES if d.get("message") == "pong" and isinstance(d.get("plan"), str) and d["plan"].strip() else UNCLEAR


def ask_address(source, key):
    """The source's own question of LG Activity, about ADDRESS."""
    s = outside_sources.SOURCES[source]
    status, body = outside_sources.send(s, ADDRESS, key)
    if status != 200:
        return _by_status(status)
    return YES if outside_sources.answer(s, status, body)["state"] == "ok" else UNCLEAR


ASK = {"mapbox": ask_mapbox, "malpedia": ask_malpedia, "nvd": ask_nvd, "greynoise": ask_greynoise,
       "abuseipdb": lambda key: ask_address("abuseipdb", key), "geolite": lambda key: ask_address("geolite", key)}


def wrong_form(source, key):
    """Why this cannot be a key of the source, in words; "" when it can."""
    k = source_keys.KEYS[source]
    if source == "mapbox":
        if key[0].startswith("sk."):
            return "This is a secret token (sk.). It must never be on a web page: use a public one, it starts with pk."
        return "" if PUBLIC_TOKEN.fullmatch(key[0]) else "A public token of Mapbox starts with pk. Copy the whole token."
    if source in outside_sources.SOURCES:
        good = outside_sources.key_of(outside_sources.SOURCES[source], key)
    else:
        good = PLAIN.fullmatch(key[0])
    both = "the account ID (numbers only) and the whole license key" if len(k.envs) > 1 else f"the whole {k.word}"
    return "" if good else f"This does not have the form of a {k.word} of {k.name}. Copy {both}."


def install(app, ctx):
    """ctx: has_perm, csrf_ok, fresh, old_session, audit, people_name (user -> full name or ""), public_demo, data_dir, logger."""
    audit, store, box = ctx["audit"], outside_sources.Store(ctx["data_dir"]), source_keys.BOX
    tried, lock = {}, threading.Lock()

    def who():
        return (getattr(g, "user", None) or {}).get("user", "")

    def display_name():
        import people
        return (ctx["people_name"](who()) or "").strip() or people.person_label(who())

    def stop(words, status, **more):
        abort(make_response(jsonify(error=words, **more), status))

    def allowed():
        if not ctx["has_perm"]("settings"):
            stop("Only administrators manage the keys (the 'settings' permission).", 403)
        if ctx["public_demo"]() or request.args.get("demo") == "1":
            stop("The keys are not managed in demo mode.", 403)

    def change():
        """(source, the request's body), after every check of a change."""
        allowed()
        if request.mimetype != "application/json" or not ctx["csrf_ok"]():
            stop("Reload the page and try again.", 403)
        if not ctx["fresh"]():
            stop(ctx["old_session"]("Sign in again first (sessions older than 12 hours can only view)."), 403, reauth=True)
        b = reqjson.body()
        source = b.get("source")
        if not isinstance(source, str) or source not in source_keys.KEYS:
            stop("Not one of the keys of this page.", 400)
        return source, b

    def may_save(source):
        if box.where(source) == "env":
            stop(IN_ENV, 400)
        if not box.vault.ready():
            stop(NO_SECRET, 400)
        if box.shut():
            stop(box.shut(), 503)

    def typed(source, b):
        key, n = b.get("key"), len(source_keys.KEYS[source].envs)
        if not isinstance(key, list) or len(key) != n or not all(isinstance(x, str) for x in key):
            stop("Fill in every field.", 400)
        key = tuple(x.strip() for x in key)
        if why := wrong_form(source, key):
            stop(why, 400)
        return key

    def counted(source):
        """Before anything is sent: this person's tries, and the source's own number of the day."""
        with lock:
            if count_in_window(tried, who(), TRIES, WINDOW):
                stop(f"At most {TRIES} tests in ten minutes. Wait, then try again.", 429)
        if source not in outside_sources.SOURCES:
            return
        try:
            if not store.take(source, False, time.time()):
                stop(f"The day's {outside_sources.SOURCES[source].cap} queries of {source_keys.KEYS[source].name} are used, and a test is one of them. Nothing was saved. Try again tomorrow.", 429)
        except outside_sources.Damaged:
            stop(outside_sources.DAMAGED, 503)
        except OSError:
            stop("Nothing can be written down on the server, so nothing is asked.", 503)

    def tested(source, key):
        try:
            return ASK[source](key)
        except connector_net.Refused:
            return SILENT
        except Exception as e:  # noqa: BLE001  its text could hold the key
            ctx["logger"].warning("the test of a key of %s failed: %s", source_keys.KEYS[source].name, type(e).__name__)
            return UNCLEAR

    def refusal(source, said):
        k = source_keys.KEYS[source]
        return {NO: f"{k.name} did not accept this {k.word}.",
                LIMIT: f"{k.name}'s own limit is reached, so the {k.word} could not be tested. Try again later.",
                SILENT: f"{k.name} could not be reached: check this server's way out (DNS, firewall, proxy).",
                UNCLEAR: f"{k.name} gave no clear answer, so the {k.word} is not tested."}[said] + " Nothing was saved."

    def card(source, day):
        k, saved, s = source_keys.KEYS[source], box.saved(source), outside_sources.SOURCES.get(source)
        by, at = saved or ("", None)
        cost = {"cap": s.cap, "left": max(0, s.cap - day["used"].get(source, {"all": 0})["all"]) if day else 0} if s else {}
        return {"source": source, "name": k.name, "word": k.word, "account": len(k.envs) > 1, "where": box.where(source), "saved": bool(saved), "by": by, "at": at, **cost}

    def view():
        try:
            day = store.read(time.time())
        except outside_sources.Damaged:
            day = None
        return {"keys": [card(s, day) for s in source_keys.KEYS], "note": "" if box.vault.ready() else NO_SECRET, "problem": box.problem()}

    @app.route("/api/admin/keys")
    def api_admin_keys():
        allowed()
        return jsonify(view())

    @app.route("/api/admin/keys/save", methods=["POST"])
    def api_admin_keys_save():
        source, b = change()
        name = source_keys.KEYS[source].name
        may_save(source)
        key = typed(source, b)
        counted(source)
        said, before = tested(source, key), box.saved(source)
        if said != YES:
            audit.add("source_key_not_saved", user=who(), target=TARGET, detail=f"{name}: {said}")
            return jsonify(error=refusal(source, said)), 400
        try:
            box.save(source, key, display_name(), time.time())
        except (OSError, ValueError):
            return jsonify(error=f"{name} accepted it, but it could not be saved on the server. Nothing was changed."), 503
        audit.add("source_key_saved", user=who(), target=TARGET, detail=f"{name}: {'replaced' if before else 'added'}, tested first")
        if source in outside_sources.SOURCES:
            with contextlib.suppress(outside_sources.Damaged, OSError):      # the key is saved; the source then waits until tomorrow
                store.again(source, time.time())
        return jsonify(ok=True, **view())

    @app.route("/api/admin/keys/remove", methods=["POST"])
    def api_admin_keys_remove():
        source, _b = change()
        name = source_keys.KEYS[source].name
        if box.shut():
            stop(box.shut(), 503)
        if not box.saved(source):
            stop("No key of this source is saved here.", 400)
        off = source in outside_sources.SOURCES and box.where(source) != "env"      # one in .env stays in use, and so does the source
        try:
            if off:                                        # first: a source without its key asks nothing
                store.switch(source, "on", False, display_name(), time.time())
            box.remove(source)
        except (OSError, ValueError):
            return jsonify(error="The key could not be removed on the server. Try again."), 503
        audit.add("source_key_removed", user=who(), target=TARGET, detail=f"{name}: removed{', the source is disabled' if off else ''}")
        return jsonify(ok=True, **view())
    return {"box": box, "store": store, "tried": tried}
