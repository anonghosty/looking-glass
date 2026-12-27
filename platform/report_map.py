# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Report map: where every Shadowserver report type belongs, kept up to date from Shadowserver's own schema.

Shadowserver publishes its report types in https://github.com/The-Shadowserver-Foundation/report_schema:
reports.json (for each type its classification, taxonomy / type from the CSIRT incident scheme, and its fields) and
types.md (title, current default severity, and the page on shadowserver.org that describes it). From those this module
works out, for every report type:

* the platform, by the shape of its records (the platforms' own rule): any source or destination field -> Network
  communications; one ip -> Publicly accessible services; no IP address -> none yet (e-mail accounts, victims);
* the researchers' section, by meaning: Infections, Attacks seen, Services or Intelligence, and a group inside the last
  two (reference/report_map_rules.json: our own choices, applied after the classification; an administrator's moves in
  data/report_map_local.json win over both);
* the affected thing: a host, an e-mail account, an organisation, a URL.

The report feed is published once (feed/report_feed.json and its signature report_feed.json.sig on the repository's
"feed" branch), so that Shadowserver is asked once, not by every installation. Every INSTALLATION (ReportMap; loop()
started by app.py): once a day, after 06:30 GMT, one conditional request for the feed and one for its signature; the
map is rebuilt locally from its facts with this installation's rules. Every 30 minutes, the report collections in the
database: one the map does not know is placed from its fields and flagged. An installation never contacts Shadowserver.

Two ways a feed is taken:
* The copy this release ships (data/report_feed.json) and its SHA-256 in this file's code (FEED_SHA256, written with
  tools/pin_feed.py with its serial and generated time; tools/make_release.py refuses a release whose copy, FEED_SHA256
  and SHIPPED_FEED_SERIAL do not agree, and the release tag is signed). It is the first-start and offline map: no
  network is needed. With FEED_SHA256 empty (a working copy before its first pin) the shipped copy is not used.
* A download, taken only when (verify_feed, then check_feed_order) its signature is good for one of the public keys in
  FEED_SIGNERS below (ssh-keygen -Y verify, namespace lg-report-feed, the signers file written from this code for each
  check in a private temporary folder), and only then read as JSON; its serial is higher than the one in use (the
  higher of data/report_feed_state.json and SHIPPED_FEED_SERIAL); its generated time is at most FEED_SKEW_S in the
  future, at most FEED_MAX_AGE_S old and not earlier than the feed in use. Anything else is refused: the current map
  stays and the reason is in the status and the administrators' bell. OpenSSH 8.1 or later is needed; without it every
  download is refused (never taken unchecked).
The trust is part of the code, which the service can read but not change; nothing in data/ is read as a key or a pin.
REPORT_MAP_FEED_URL in .env changes where the download comes from (the signature is read from the same address plus
".sig"), never which keys are trusted.

Files (installation): reference/report_map_rules.json, reference/report_map_snapshot.json and data/report_feed.json
(shipped), data/report_map.json (the map, its facts, status and events), data/report_feed_state.json (the serial and
generated time of the feed in use),
data/report_map_local.json (administrators' moves), data/shadowserver_reports.json (what the feed says about each
report page).

Command line (from the platform folder):
  .venv/bin/python report_map.py --update [--force] [--arrivals]     pull the feed now (installation) and print a summary
  .venv/bin/python report_map.py --snapshot                          write the shipped snapshot (maintainers)
  .venv/bin/python tools/pin_feed.py FEED_FILE                       ship this feed with the next release (maintainers)
"""
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

import https_only
import filesig  # noqa: E402

REPO = "The-Shadowserver-Foundation/report_schema"     # where the facts in the feed come from (never asked from here)
SS_BASE ="https://www.shadowserver.org/what-we-do/network-reporting/"
FEED_URL = "https://raw.githubusercontent.com/anonghosty/looking-glass/feed/feed/report_feed.json"   # the "feed" branch
SIG_SUFFIX = ".sig"                       # the signature: the feed's address plus this
FEED_FORMAT = 1
FEED_COPY = "report_feed.json"            # data/: the feed this release ships and vouches for
FEED_STATE = "report_feed_state.json"     # data/: the serial and generated time of the feed in use
# The SHA-256 of that feed: the pin of the shipped copy. Written by tools/pin_feed.py before a release (one line,
# exactly this form); tools/make_release.py and tests/check_feed_pin_code.py check it against data/report_feed.json.
FEED_SHA256 = "269ac00aae26ccb410f78cefeb6abe45307d34c7eff43fe7003da1ae896fef39"
# The serial and generated time of that shipped copy (tools/pin_feed.py writes them with the pin; tools/make_release.py
# checks them against the copy). A download is taken only with a higher serial: this floor is in the code, so a lost or
# changed data/report_feed_state.json never lets an older feed back in.
SHIPPED_FEED_SERIAL = 1
SHIPPED_FEED_GENERATED = "2026-11-24T06:00:07Z"
# The public keys whose signature makes a downloaded feed acceptable: (the public key line, its SHA256 fingerprint as
# ssh-keygen -l prints it). The only source of trust for downloads: a key is added or removed only by a release; while
# the key changes, a release lists both. The key signs feeds only (never a release or a commit): tools/make_release.py
# refuses a release where a fingerprint here is the release key's, or where an entry is a placeholder.
FEED_SIGNERS = (
    ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBwiRTJUNdqDwUKT9VaPKLxbBPgVzOb0L2xWDlqtQXlJ report feed signing",
     "SHA256:IGuMFCwffkLOwKbZymVVuO6+H1xjdxosQ5L/0xQcMxc"),
)
FEED_NONE_YET = "using the release's map; no newer signed map published yet"   # a note, not a problem
FEED_SIG_NAMESPACE = "lg-report-feed"     # ssh-keygen -Y sign/verify -n: a signature for anything else never verifies
FEED_PRINCIPAL = "lg-report-feed"         # the one name in the signers file written for each check
FEED_SKEW_S = 10 * 60                     # a generated time at most 10 minutes in the future (clocks differ a little)
FEED_MAX_AGE_S = 90 * 86400               # a feed generated more than 90 days ago is refused
FEED_SIG_MAX = 16384                      # a signature larger than this is refused unread
SSH_KEYGEN = "/usr/bin/ssh-keygen"        # the verifier: an absolute path, never looked up on PATH
SSH_BIN = "/usr/bin/ssh"                  # asked for the OpenSSH version (ssh -V)
OPENSSH_MIN = (8, 1)                      # ssh-keygen -Y verify needs OpenSSH 8.1 or later
VERIFY_TIMEOUT = 20                       # seconds for each verifier call; then its process group is stopped
FEED_WAITING = "a newer feed is waiting for the next release"
FEED_NO_PIN = "this release carries no feed hash (report_map.FEED_SHA256 is empty): the shipped copy is not used, the current map is kept"
UA ="LookingGlass-report-map/1 (+https://github.com/anonghosty/looking-glass)"
MAX_BYTES = 4_000_000                     # a feed larger than this is not what we expect
MIN_REPORTS = 100                         # a feed with fewer report types than this is refused
FEED_READ_AT = (6, 30)                    # installations: the feed once a day, after 06:30 GMT (it is published at 06:00)
ARRIVALS_EVERY = 30 * 60
EVENTS_KEPT = 300
NO_REPORT = ("files_", "discovered_fields_", "system.", "lg_")   # lg_: Looking Glass's own collections (e.g. lg_load_stamps)
PLATFORM_COMMS, PLATFORM_SVC, PLATFORM_NONE = "Network communications", "Publicly accessible services", "none yet (no IP address)"
UNPLACED = "Not yet placed: check"


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _age(stamp):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))).total_seconds()
    except ValueError:
        return float("inf")


def _read(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False, sort_keys=True)
    os.replace(tmp, path)


def _get(url, headers=None, timeout=25):
    """(status, body bytes, response headers); 304 gives an empty body. Raises on network errors."""
    # REPORT_MAP_FEED_URL comes from .env: https only, redirects included (https_only.py; NotHttps is a ValueError)
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    try:
        with https_only.open(req, timeout=timeout) as r:
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError(f"{url}: larger than {MAX_BYTES} bytes")
            return r.status, body, dict(r.headers)
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return 304, b"", dict(e.headers or {})
        raise


def _h(headers, name):
    return next((v for k, v in (headers or {}).items() if k.lower() == name.lower()), "")


# ------------------------------------------------------------------ the facts in a feed

def check_facts(facts):
    ok = isinstance(facts, dict) and len(facts) >= MIN_REPORTS and \
        sum(1 for f in facts.values() if isinstance(f, dict) and f.get("fields")) >= MIN_REPORTS
    return [] if ok else [f"the facts hold {len(facts) if isinstance(facts, dict) else 0} report types (expected at least {MIN_REPORTS})"]


# ------------------------------------------------------------------ the pinned feed (one per release)

PIN_LINE = re.compile(r'^FEED_SHA256 = "([0-9a-f]{64}|)"$', re.M)   # the line tools/pin_feed.py rewrites


def code_pin():
    """FEED_SHA256 when it is one SHA-256 (lowercase hex), else None (no feed is taken). Read from the code only."""
    v = FEED_SHA256
    return v if isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) else None


def sha256_hex(body):
    return hashlib.sha256(body).hexdigest()


def parse_feed(body):
    """(feed, problems): a feed's bytes read as JSON and checked (format, facts). Used only on bytes whose SHA-256 is
    the pinned one."""
    try:
        feed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return None, [f"the feed is not JSON: {exc}"]
    if not isinstance(feed, dict) or feed.get("format") != FEED_FORMAT:
        return None, [f"feed format {feed.get('format') if isinstance(feed, dict) else '?'} (this installation reads {FEED_FORMAT})"]
    probs = check_facts(feed.get("facts"))
    return (None, probs) if probs else (feed, [])


def _asn_prefixes():
    """asn_prefixes.py beside this file (also when this file was loaded from another folder by a tool)."""
    try:
        import asn_prefixes
        return asn_prefixes
    except ImportError:
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "asn_prefixes", os.path.join(os.path.dirname(os.path.abspath(__file__)), "asn_prefixes.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def pin_problems(platform_dir):
    """What is wrong with the feed a platform folder ships ([] when it is fine): its report_map.py holds exactly one
    FEED_SHA256 line with a SHA-256, data/report_feed.json is there, its SHA-256 is that pin, and it is a usable feed.
    The release builder and tests/check_feed_pin_code.py ask this (of any platform folder, without importing it)."""
    try:
        with open(os.path.join(platform_dir, "report_map.py"), encoding="utf-8") as f:
            code = f.read()
        pins = PIN_LINE.findall(code)
    except (OSError, UnicodeDecodeError):
        return ["report_map.py is missing"]
    if len(pins) != 1 or not pins[0]:
        return ["report_map.py holds no FEED_SHA256 (exactly one line, one SHA-256): run tools/pin_feed.py"]
    pin = pins[0]
    try:
        with open(os.path.join(platform_dir, "data", FEED_COPY), "rb") as f:
            body = f.read(MAX_BYTES + 1)
    except OSError:
        return [f"data/{FEED_COPY} is missing"]
    if len(body) > MAX_BYTES:
        return [f"data/{FEED_COPY} is larger than {MAX_BYTES} bytes"]
    if sha256_hex(body) != pin:
        return [f"the SHA-256 of data/{FEED_COPY} ({sha256_hex(body)[:12]}) is not FEED_SHA256 ({pin[:12]}): run tools/pin_feed.py"]
    feed, probs = parse_feed(body)
    if probs:
        return probs
    asn_prefixes = _asn_prefixes()             # its address ranges table, when it carries one: the same shape rules
    if asn_prefixes.SECTION in feed:
        probs = [f"data/{FEED_COPY}: {p}" for p in asn_prefixes.problems(feed[asn_prefixes.SECTION])]
        if probs:
            return probs
    return shipped_order_problems(feed, code)


SERIAL_LINE = re.compile(r"^SHIPPED_FEED_SERIAL = (\d{1,12})$", re.M)           # tools/pin_feed.py rewrites these two
GENERATED_LINE = re.compile(r'^SHIPPED_FEED_GENERATED = "([0-9TZ:-]{0,20})"$', re.M)


def shipped_order_problems(feed, code):
    """The serial and generated time of the shipped copy against SHIPPED_FEED_SERIAL / SHIPPED_FEED_GENERATED in the
    code text (one line each, the same values); [] when they agree."""
    serials, gens = SERIAL_LINE.findall(code), GENERATED_LINE.findall(code)
    if len(serials) != 1 or len(gens) != 1:
        return ["report_map.py holds no single SHIPPED_FEED_SERIAL / SHIPPED_FEED_GENERATED line: run tools/pin_feed.py"]
    try:
        serial, _ = feed_order(feed)
    except FeedRefused as why:
        return [f"data/{FEED_COPY}: {why}"]
    if int(serials[0]) != serial or gens[0] != feed.get("generated"):
        return [f"SHIPPED_FEED_SERIAL / SHIPPED_FEED_GENERATED ({serials[0]}, {gens[0]}) are not the shipped copy's "
                f"({serial}, {feed.get('generated')}): run tools/pin_feed.py"]
    return []


# ------------------------------------------------------------------ the signed feed (downloads)

GENERATED_RX = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
KEY_LINE_RX = re.compile(r"\Assh-ed25519 ([A-Za-z0-9+/]{68}={0,2})(?: [A-Za-z0-9._@ -]{1,64})?\Z")
FP_RX = re.compile(r"\ASHA256:[A-Za-z0-9+/]{43}\Z")


class FeedRefused(Exception):
    """A downloaded feed that is not taken; the message is the reason the status and the bell show."""


def _ts(stamp):
    """A feed's generated time (YYYY-MM-DDTHH:MM:SSZ) as a UTC datetime, else None."""
    if not isinstance(stamp, str) or not GENERATED_RX.match(stamp):
        return None
    try:
        return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def key_fingerprint(b64):
    """The SHA256:... fingerprint of an SSH public key (its base64 blob), as ssh-keygen -l prints it."""
    import base64
    blob = base64.b64decode(b64.encode("ascii"), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")


def feed_signers(signers=None):
    """[(key type, base64, fingerprint)]: the entries of FEED_SIGNERS that are an ed25519 public key line whose
    fingerprint is the one written next to it. A placeholder or a mismatch is left out (and named by signer_problems)."""
    out = []
    for entry in (FEED_SIGNERS if signers is None else signers):
        try:
            line, fp = entry
            m = KEY_LINE_RX.match(line)
            if m and FP_RX.match(fp) and key_fingerprint(m.group(1)) == fp:
                out.append(("ssh-ed25519", m.group(1), fp))
        except (TypeError, ValueError, UnicodeError):
            continue
    return out


def signer_problems(signers=None):
    """What is wrong with FEED_SIGNERS for a release ([] when fine): no entry, a placeholder, a line that is not an
    ed25519 public key, or a fingerprint that is not that key's."""
    signers = FEED_SIGNERS if signers is None else signers
    if not signers:
        return ["FEED_SIGNERS lists no feed signing key"]
    probs = []
    for i, entry in enumerate(signers):
        text = " ".join(str(x) for x in entry) if isinstance(entry, (tuple, list)) else str(entry)
        if "PLACEHOLDER" in text.upper():
            probs.append(f"FEED_SIGNERS entry {i + 1} is the placeholder: put the feed signing key's public line and its "
                         "fingerprint there")
        elif not feed_signers([entry]):
            probs.append(f"FEED_SIGNERS entry {i + 1} is not an ed25519 public key line with its own SHA256 fingerprint")
    return probs


def _run_bounded(args, data=b"", cwd=None, timeout=None):
    """(exit code, stdout+stderr text) of a program run with an argument list (no shell), an environment holding only
    LC_ALL=C (no HOME, no SSH settings), its own process group, and a timeout after which that whole group is stopped
    (subprocess.TimeoutExpired is raised then)."""
    import signal
    import subprocess
    timeout = VERIFY_TIMEOUT if timeout is None else timeout
    p = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd,
                         env={"LC_ALL": "C"}, close_fds=True, start_new_session=True)
    try:
        out, err = p.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        p.communicate()
        raise
    return p.returncode, (out + err).decode("utf-8", "replace")


def openssh_problem(timeout=None):
    """'' when OpenSSH 8.1 or later is here (ssh-keygen at SSH_KEYGEN, its version from SSH_BIN -V), else a plain
    sentence saying what is missing. The installer and the daily read both ask this."""
    import subprocess
    want = ".".join(str(x) for x in OPENSSH_MIN)
    for p in (SSH_KEYGEN, SSH_BIN):
        if not (os.path.isabs(p) and os.path.isfile(p) and os.access(p, os.X_OK)):
            return f"OpenSSH is missing ({p} not found): install it (sudo apt install openssh-client), version {want} or later"
    try:
        _, said = _run_bounded([SSH_BIN, "-V"], timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"the OpenSSH version could not be read ({type(exc).__name__}): version {want} or later is needed"
    m = re.search(r"OpenSSH_(\d+)\.(\d+)", said)
    if not m:
        return f"the OpenSSH version could not be read: version {want} or later is needed"
    if (int(m.group(1)), int(m.group(2))) < OPENSSH_MIN:
        return f"OpenSSH {m.group(1)}.{m.group(2)} is too old: version {want} or later is needed to check signed feeds"
    return ""


def _tmp_dir(avoid=()):
    """A private temporary folder (0700) for one check, never under any of avoid (data/, the pipeline's folder)."""
    import tempfile
    d = tempfile.mkdtemp(prefix="lg-feed-check-")
    real = os.path.realpath(d)
    for a in avoid:
        a = os.path.realpath(a)
        if real == a or real.startswith(a.rstrip("/") + "/"):
            import shutil
            shutil.rmtree(d, ignore_errors=True)
            raise FeedRefused("the temporary folder for the signature check is inside a data folder: TMPDIR must not "
                              "point there")
    os.chmod(d, 0o700)
    return d


def _new_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def verify_feed(body, sig, avoid=(), signers=None):
    """Raise FeedRefused unless sig is a good signature over exactly these bytes, made in the namespace
    FEED_SIG_NAMESPACE by a key listed in FEED_SIGNERS (the code). Returns the signing key's fingerprint. The bytes are
    not parsed here (nor anywhere before this)."""
    import shutil
    import subprocess
    if not isinstance(body, (bytes, bytearray)) or len(body) > MAX_BYTES:
        raise FeedRefused(f"the feed is larger than {MAX_BYTES} bytes")
    if not isinstance(sig, (bytes, bytearray)) or not sig.strip():
        raise FeedRefused("the feed has no signature (report_feed.json.sig is missing or empty)")
    if len(sig) > FEED_SIG_MAX:
        raise FeedRefused(f"the feed's signature is larger than {FEED_SIG_MAX} bytes")
    if not sig.lstrip().startswith(b"-----BEGIN SSH SIGNATURE-----"):
        raise FeedRefused("the feed's signature is not an SSH signature")
    keys = feed_signers(signers)
    if not keys:
        raise FeedRefused("this release carries no feed signing key (report_map.FEED_SIGNERS): no download is taken")
    why = openssh_problem()
    if why:
        raise FeedRefused(why)
    tmp = _tmp_dir(avoid)
    try:
        allowed, sig_p = os.path.join(tmp, "allowed_signers"), os.path.join(tmp, "report_feed.json.sig")
        _new_private(allowed, "".join(f'{FEED_PRINCIPAL} namespaces="{FEED_SIG_NAMESPACE}" {kt} {b64}\n'
                                      for kt, b64, _ in keys).encode("ascii"))
        _new_private(sig_p, bytes(sig))
        try:
            rc, said = _run_bounded([SSH_KEYGEN, "-Y", "verify", "-f", allowed, "-I", FEED_PRINCIPAL,
                                     "-n", FEED_SIG_NAMESPACE, "-s", sig_p], data=bytes(body), cwd=tmp)
        except subprocess.TimeoutExpired:
            raise FeedRefused(f"the signature check did not finish within {VERIFY_TIMEOUT} seconds") from None
        except OSError as exc:
            raise FeedRefused(f"the signature check could not run ({type(exc).__name__})") from None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    good = re.search(r'Good "' + re.escape(FEED_SIG_NAMESPACE) + r'" signature for ' + re.escape(FEED_PRINCIPAL)
                     + r" with \S+ key (SHA256:[A-Za-z0-9+/]{43})", said)
    if rc != 0 or not good or good.group(1) not in {fp for _, _, fp in keys}:
        raise FeedRefused("the feed's signature is not good for a key in this release's code (wrong key, another "
                          "namespace, or the feed changed after signing)")
    return good.group(1)


def verified_feed(body, sig, in_use_serial, in_use_generated, avoid=(), now=None):
    """The one way a downloaded feed's bytes become a feed: (feed dict, serial, signing key's fingerprint), or
    FeedRefused. In this order: the signature over exactly these bytes (verify_feed), then JSON and the feed's shape
    (parse_feed), then its serial and generated time against the feed in use (feed_order, check_feed_order). A check of
    a further section of the feed goes after this call, on the dict it returns."""
    signer = verify_feed(body, sig, avoid=avoid)
    feed, probs = parse_feed(body)
    if probs:
        raise FeedRefused("; ".join(probs))
    serial, gen = feed_order(feed)
    check_feed_order(serial, gen, in_use_serial, in_use_generated, now=now)
    return feed, serial, signer


def feed_order(feed):
    """(serial, generated datetime) of a parsed feed, or raise FeedRefused when either is missing or malformed."""
    serial = feed.get("serial") if isinstance(feed, dict) else None
    if isinstance(serial, bool) or not isinstance(serial, int) or not 0 < serial < 10 ** 12:
        raise FeedRefused("the feed carries no serial (a whole number above 0)")
    gen = _ts(feed.get("generated"))
    if gen is None:
        raise FeedRefused("the feed carries no generated time (YYYY-MM-DDTHH:MM:SSZ, UTC)")
    return serial, gen


def check_feed_order(serial, generated, in_use_serial, in_use_generated, now=None):
    """Raise FeedRefused unless a feed with this serial and generated time may replace the feed in use."""
    now = now or datetime.now(timezone.utc)
    if serial <= in_use_serial:
        raise FeedRefused(f"the feed's serial {serial} is not higher than the one in use ({in_use_serial}): an older or "
                          "the same feed")
    if generated > now + timedelta(seconds=FEED_SKEW_S):
        raise FeedRefused(f"the feed's generated time {generated:%Y-%m-%dT%H:%M:%SZ} is in the future (more than "
                          f"{FEED_SKEW_S // 60} minutes of clock difference are not accepted): check this server's clock")
    if now - generated > timedelta(seconds=FEED_MAX_AGE_S):
        raise FeedRefused(f"the feed was generated {generated:%Y-%m-%d}, more than {FEED_MAX_AGE_S // 86400} days ago: "
                          "the map shown stays the one in use (this release's copy when no newer feed was taken)")
    if in_use_generated and generated < in_use_generated:
        raise FeedRefused(f"the feed's generated time {generated:%Y-%m-%dT%H:%M:%SZ} is earlier than the feed in use "
                          f"({in_use_generated:%Y-%m-%dT%H:%M:%SZ})")


# ------------------------------------------------------------------ the placement logic

def sibling(k):
    """The IPv4 report an IPv6 one mirrors (scan6_rdp -> scan_rdp). Any other name, an IPv4 report's too, gives itself."""
    s = re.sub(r"^(scan|population)6_", r"\1_", k)
    s = re.sub(r"^event6_", "event4_", s).replace("device_id6", "device_id")
    return re.sub(r"^(compromised_\w+?|targeted_host)6$", r"\1", s)


def shown_title(k, title):
    """A report's title as people read it: an IPv6 report's says IPv6 (one that already does, or is only the key, stays)."""
    return title if not title or sibling(k) == k or "IPv6" in title or title == k else f"{title} (IPv6)"


def _shape(fields):
    f = set(fields)
    pair = any(x.startswith(("src_", "dst_")) for x in f) or "http_referer_ip" in f
    has_ip = "ip" in f or pair
    return pair, has_ip


def classify(k, facts):
    """(taxonomy, type, how): the report's own classification, else its IPv4 sibling's, else from its name."""
    a = facts.get(k) or {}
    if a.get("taxonomy"):
        return a["taxonomy"], a.get("type"), "schema"
    s = sibling(k)
    if s != k and (facts.get(s) or {}).get("taxonomy"):
        return facts[s]["taxonomy"], facts[s].get("type"), f"from {s}"
    if re.search(r"sinkhole", k):
        return "malicious-code", "infected-system", "name (sinkhole)"
    if re.search(r"vulnerable|exchange", k):
        return "vulnerable", "vulnerable-system", "name (vulnerable)"
    return None, None, "unclassified"


def place(k, facts, rules, local=None):
    """One report's entry in the map."""
    a = facts.get(k) or {}
    fields = a.get("fields") or []
    tax, typ, how = classify(k, facts)
    pair, has_ip = _shape(fields)
    platform = PLATFORM_COMMS if pair else PLATFORM_SVC if has_ip else PLATFORM_NONE
    f = set(fields)
    affected = ("host (source of the traffic)" if pair and "http_referer_ip" not in f
                else "website linking to a sinkholed domain" if "http_referer_ip" in f
                else "e-mail account" if "email" in f
                else "organisation / website" if "entity_name" in f
                else "host" if has_ip else "malware sample" if f & {"md5", "sha256"} else "unknown")
    section, group = None, ""
    intel = {(t, y): g for t, y, g in rules.get("intelligence_by_class", [])}
    if pair:
        section = "Infections" if (tax == "malicious-code" or re.search(r"sinkhole", k)) else "Attacks seen"
    elif (tax, typ) in intel:
        section, group = "Intelligence", intel[(tax, typ)]
    elif tax in ("intrusions", "information-content-security", "abusive-content", "malicious-code", "fraud"):
        section, group = "Intelligence", UNPLACED
    elif tax and any(t == tax and y in ("*", typ) for t, y in rules.get("services_by_class", [])):
        section = "Services"
    elif not tax and re.match(r"^(scan6?|population6?|device_id)", k):
        section = "Services"
    elif not tax:
        section, group = ("Intelligence" if not has_ip else "Services"), (UNPLACED if not has_ip else "")
    else:
        section, group = "Intelligence", UNPLACED
    if section == "Services" and not group:
        base = sibling(k)
        group = next((g["group"] for g in rules.get("service_groups", []) if re.search(g["pattern"], base)),
                     rules.get("service_default_group", "Services"))
    placed_by = "rules"
    for src, ov in (("ours", (rules.get("overrides") or {}).get(k) or (rules.get("overrides") or {}).get(sibling(k))),
                    ("administrator", ((local or {}).get("overrides") or {}).get(k))):
        if ov:
            section, group, placed_by = ov.get("section", section), ov.get("group", group), src
    return {"report": k, "title": a.get("title") or k, "severity": a.get("severity") or "", "url": a.get("url") or "",
            "taxonomy": tax, "type": typ, "classified": how, "platform": platform, "section": section, "group": group,
            "affected": affected, "has_ip": has_ip, "placed_by": placed_by, "in_schema": True}


def build(facts, rules, local=None):
    return {k: place(k, facts, rules, local) for k in sorted(facts)}


def diff(old, new, when):
    """Events between two maps: a report type that is new, and one whose place or rating changed."""
    ev = []
    for k, e in new.items():
        o = old.get(k)
        if o is None:
            ev.append({"at": when, "kind": "new_report", "report": k, "title": e["title"],
                       "text": f"New report type: {e['title']} ({k}), placed in {e['section']}"
                               + (f" → {e['group']}" if e["group"] else "") + ". Check its place."})
            continue
        ch = [f"{lbl} {o.get(f) or '–'} → {e.get(f) or '–'}" for f, lbl in
              (("section", "section"), ("group", "group"), ("severity", "severity"), ("title", "title"), ("platform", "platform"))
              if (o.get(f) or "") != (e.get(f) or "")]
        if ch:
            ev.append({"at": when, "kind": "changed", "report": k, "title": e["title"],
                       "text": f"{e['title']} ({k}): " + "; ".join(ch) + "."})
    return ev


# ------------------------------------------------------------------ an installation's map

class ReportMap:
    def __init__(self, base_dir, collections=None, fields_of=None, logger=None, feed_url=None):
        d = os.path.join(base_dir, "data")
        # the shipped rules and snapshot from reference/ (part of the code, never data/); this installation's own in data/
        ref = os.path.join(base_dir, "reference")
        self.paths = {"rules": os.path.join(ref, "report_map_rules.json"), "snapshot": os.path.join(ref, "report_map_snapshot.json"),
                      "map": os.path.join(d, "report_map.json"), "local": os.path.join(d, "report_map_local.json"),
                      "pages": os.path.join(d, "shadowserver_reports.json"), "lock": os.path.join(d, ".report_map.lock"),
                      "feed_copy": os.path.join(d, FEED_COPY), "feed_state": os.path.join(d, FEED_STATE)}
        # the signature check's temporary files never go under data/ or the pipeline's folder
        self.avoid = (d, os.path.join(os.path.dirname(os.path.abspath(base_dir)), "database"))
        self.collections, self.fields_of, self.log = collections, fields_of, logger
        self.feed_url = feed_url or os.environ.get("REPORT_MAP_FEED_URL") or FEED_URL
        self.lock = threading.RLock()
        self._cache = {"mtime": None, "data": None}
        self._rebuilding = False

    # ---- reading
    def rules(self):
        return _read(self.paths["rules"], {}) or {}

    def local(self):
        return _read(self.paths["local"], {}) or {}

    def rules_hash(self):
        try:
            with open(self.paths["rules"], "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()[:16]
        except OSError:
            return ""

    def get(self):
        """The current map: the run-time one, else the shipped snapshot. {reports, facts, status, events}
        A map built with other rules (an update shipped new ones) is rebuilt first, quietly: our own regrouping is not
        news from Shadowserver."""
        cur = self._get()
        if not self._rebuilding and os.path.exists(self.paths["map"]) and cur.get("reports") and \
                (cur.get("status") or {}).get("rules_hash") != self.rules_hash() and self.lock.acquire(blocking=False):
            # (a map from before rules were recorded has none: rebuilt once too)
            self._rebuilding = True
            try:
                self.rebuild(quiet=True, note="rebuilt with updated rules")
            finally:
                self._rebuilding = False
                self.lock.release()
            cur = self._get()
        return cur

    def _get(self):
        for key in ("map", "snapshot"):
            p = self.paths[key]
            try:
                m = (p, filesig.sig(p))
            except OSError:
                continue
            if self._cache["mtime"] != m:
                d = _read(p)
                if not d or not d.get("reports"):
                    continue
                d.setdefault("status", {}); d.setdefault("events", [])
                d["status"]["source"] = "updated here" if key == "map" else "shipped snapshot"
                self._cache = {"mtime": m, "data": d}
            return self._cache["data"]
        return {"reports": {}, "facts": {}, "status": {"source": "none"}, "events": []}

    def entry(self, name):
        return self.get()["reports"].get(name)

    def descriptions(self):
        return _read(self.paths["pages"], {}) or {}

    def description(self, name):
        e = self.entry(name) or {}
        return (self.descriptions().get("pages") or {}).get(e.get("url") or "")

    # ---- writing
    def _facts(self):
        cur = self._get()
        if cur.get("facts"):
            return cur["facts"], (cur.get("status") or {}).get("schema_commit", "")
        snap = _read(self.paths["snapshot"], {}) or {}
        return snap.get("facts") or {}, (snap.get("status") or {}).get("schema_commit", "")

    def _save(self, data):
        data = dict(data)
        data["status"] = {k: v for k, v in (data.get("status") or {}).items() if k != "source"}
        _write(self.paths["map"], data)
        self._cache = {"mtime": None, "data": None}

    def rebuild(self, facts=None, commit=None, note=None, events=None, quiet=False):
        """Build the map from the facts with the current rules and the administrators' moves; record what changed
        (not when quiet: a rebuild for new rules of our own)."""
        with self.lock:
            if facts is None:
                facts, commit = self._facts()
            cur = self._get()
            extra = {k: v for k, v in (cur.get("facts_db") or {}).items() if k not in facts}   # seen only in the database
            reports = build({**facts, **extra}, self.rules(), self.local())
            for k in extra:
                reports[k].update(in_schema=False, flag="not in Shadowserver's schema: placed from its fields")
            when = _now()
            ev = (events or []) + (diff(cur.get("reports") or {}, reports, when) if cur.get("reports") and not quiet else [])
            status = dict(cur.get("status") or {}, schema_commit=commit or (cur.get("status") or {}).get("schema_commit", ""),
                          built=when, reports=len(reports), rules_hash=self.rules_hash())
            if note:
                status["note"] = note
            self._save({"status": status, "reports": reports, "facts": facts, "facts_db": extra,
                        "events": (ev + (cur.get("events") or []))[:EVENTS_KEPT]})
            return ev

    def _status(self, **kw):
        with self.lock:
            if not os.path.exists(self.paths["map"]):
                self.rebuild()
            cur = self.get()
            self._save(dict(cur, status=dict(cur.get("status") or {}, **kw)))

    def feed_pin(self):
        """The SHA-256 of the feed this release vouches for (FEED_SHA256, in the code), or None (no feed is taken)."""
        return code_pin()

    def _vouched(self, body, pin):
        """Is this feed the one the release vouches for? Only then are its bytes read as a feed."""
        return bool(pin) and sha256_hex(body) == pin

    def feed_state(self):
        """{serial, generated, sha256} of the feed in use (data/report_feed_state.json), {} when missing or unreadable.
        Read without following a link, at most 4 KB. Only a floor that the code's SHIPPED_FEED_SERIAL raises."""
        try:
            fd = os.open(self.paths["feed_state"], os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            return {}
        try:
            with os.fdopen(fd, "rb") as f:
                raw = f.read(4097)
            d = json.loads(raw.decode("utf-8")) if len(raw) <= 4096 else None
        except (OSError, ValueError, UnicodeDecodeError):
            return {}
        if not isinstance(d, dict):
            return {}
        s = d.get("serial")
        return {"serial": s if isinstance(s, int) and not isinstance(s, bool) and 0 <= s < 10 ** 12 else 0,
                "generated": d.get("generated") if _ts(d.get("generated")) else "",
                "sha256": str(d.get("sha256") or "")[:64]}

    def _write_state(self, serial, generated, sha):
        """data/report_feed_state.json, written whole: a new file (0600, never through a link) renamed into place."""
        path = self.paths["feed_state"]
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            os.unlink(tmp)
        except OSError:
            pass
        _new_private(tmp, json.dumps({"serial": serial, "generated": generated, "sha256": sha}, sort_keys=True).encode())
        os.replace(tmp, path)

    def _none_published(self):
        """No signed feed is published yet (nothing at the address, an empty file, or a feed with no signature that
        names no newer serial): the map in use stays, a calm note in the status (no bell, not an error)."""
        note = FEED_NONE_YET if (self.get().get("status") or {}).get("feed_source") != "download" else \
            "the last signed map stays in use; no newer signed map published yet"
        self._status(feed_checked=_now(), feed_error="", feed_etag="", feed_refused="", feed_refused_at="", feed_info=note)
        return note

    def _unsigned_newer(self, body):
        """Does a feed that came without a signature name a serial newer than the one in use? Only to tell "nothing
        signed published yet" (a note) from "published unsigned" (a refusal): the bytes are looked at for that one
        number, never parsed as a feed, kept or used. The release's own copy (its SHA-256 is FEED_SHA256) is never
        newer."""
        if code_pin() and sha256_hex(body) == code_pin():
            return False
        m = re.search(rb'"serial"\s*:\s*(\d{1,12})\b', bytes(body[:MAX_BYTES]))
        floor = max(self.feed_state().get("serial", 0), SHIPPED_FEED_SERIAL)
        return bool(m) and int(m.group(1)) > floor

    def _refuse(self, why):
        """A downloaded feed not taken: the current map stays; the reason goes to the status (the page and the
        administrators' bell). Its ETag is not kept, so the next daily read looks at the feed again."""
        self._status(feed_checked=_now(), feed_error="", feed_etag="", feed_refused=why[:300], feed_refused_at=_now(),
                     feed_info="")
        if self.log:
            self.log.warning("Report map: a downloaded feed was refused, the current map is kept: %s", why)
        return f"feed refused, the current map is kept: {why}"

    def _apply(self, feed, sha, st, force=False):
        """Take a pinned feed (already checked): its pages for the cards, the map rebuilt from its facts when anything
        in it is new. Returns the number of events."""
        events = self._take_pages(feed.get("pages") or {}, bool(feed.get("text_included")))
        if feed.get("schema_commit") != st.get("schema_commit") or force or events or sha != st.get("feed_sha") \
                or not os.path.exists(self.paths["map"]):
            self.rebuild(feed["facts"], feed.get("schema_commit", ""), events=events)
        # its address ranges table (asn_prefixes.py): kept when its shape and age are right; never part of the map
        try:
            took = _asn_prefixes().take(feed, sha, os.path.dirname(self.paths["map"]))
        except Exception as exc:                                   # noqa: BLE001  (the map is taken either way)
            took = f"address ranges table not taken ({type(exc).__name__})"
        self._status(asn_prefixes=took[:300])
        return len(events)

    def take_installed(self, force=False):
        """The feed this release ships (data/report_feed.json), taken when its SHA-256 is the pin and the map is not
        already built from it. No network. Never raises: a copy that is missing or does not match is left alone."""
        pin = self.feed_pin()
        if not pin:
            return FEED_NO_PIN
        try:
            with open(self.paths["feed_copy"], "rb") as f:
                body = f.read(MAX_BYTES + 1)
        except OSError:
            return "no shipped feed copy (data/report_feed.json)"
        if not self._vouched(body, pin):
            return "the shipped feed copy is not the one this release vouches for: not used"
        st = self.get().get("status") or {}
        if st.get("feed_sha") == pin and os.path.exists(self.paths["map"]) and not force:
            return "the shipped feed is in use"
        used = self.feed_state()
        if used.get("serial", 0) > SHIPPED_FEED_SERIAL and st.get("feed_sha") and os.path.exists(self.paths["map"]):
            return f"a newer signed feed is in use (serial {used['serial']}; the shipped copy is {SHIPPED_FEED_SERIAL})"
        feed, probs = parse_feed(body)
        if probs:
            return "the shipped feed copy is not usable: " + "; ".join(probs)
        try:
            n = self._apply(feed, pin, st, force)
            self._write_state(SHIPPED_FEED_SERIAL, SHIPPED_FEED_GENERATED, pin)
            # a feed downloaded before this release is judged again at the next daily read (its ETag is dropped)
            self._status(feed_sha=pin, feed_source="shipped copy", feed_built=feed.get("built", ""),
                         feed_waiting="", feed_etag="", feed_serial=SHIPPED_FEED_SERIAL,
                         feed_generated=SHIPPED_FEED_GENERATED)
        except Exception as exc:                                   # noqa: BLE001  (keep the last good copy)
            if self.log:
                self.log.warning("Report map: shipped feed not taken: %s", exc)
            return f"shipped feed not taken: {exc}"
        return f"shipped feed {str(feed.get('schema_commit', ''))[:7]} (built {feed.get('built', '?')}) taken: {len(feed['facts'])} report types, {n} change(s)"

    def update_feed(self, force=False):
        """The shipped feed first (take_installed). Then once a day: the published feed (one conditional request) and
        its signature, taken only when verify_feed and check_feed_order accept it. The map is rebuilt from its facts; what
        it says about each report page is kept for the cards. A feed that cannot be read keeps the last good copy; a
        refused one keeps the current map and its reason goes to the status and the administrators' bell."""
        local = self.take_installed(force)
        took = local.startswith("shipped feed ") and " taken: " in local
        st = self.get().get("status") or {}
        now = datetime.now(timezone.utc)
        mark = now.replace(hour=FEED_READ_AT[0], minute=FEED_READ_AT[1], second=0, microsecond=0)
        if mark > now:
            mark -= timedelta(days=1)                  # the latest 06:30 GMT that has passed
        if not force and _age(st.get("feed_checked", "")) < (now - mark).total_seconds():
            return (local + "; " if took else "") + "feed already read since the last 06:30 GMT"
        why = openssh_problem()                        # the daily check: no verifier, no download taken (bell)
        if why:
            return (local + "; " if took else "") + self._refuse(why)
        try:
            hdr = {"If-None-Match": st["feed_etag"]} if st.get("feed_etag") and not force else {}
            try:
                code, body, h = _get(self.feed_url, hdr)
            except urllib.error.HTTPError as exc:
                if exc.code == 404:                            # nothing published there yet: a note, not a problem
                    return (local + "; " if took else "") + self._none_published()
                raise
            if code == 304:
                self._status(feed_checked=_now(), feed_error="")
                return (local + "; " if took else "") + "feed unchanged"
            if not body.strip():                               # an empty file: nothing published yet
                return (local + "; " if took else "") + self._none_published()
            try:
                # 1. the bytes: size (capped by _get), then the signature over exactly these bytes (the signature from
                #    the same address); nothing is parsed or kept before it is good
                try:
                    _, sig, _ = _get(self.feed_url + SIG_SUFFIX)
                except Exception as exc:                       # noqa: BLE001  (no signature: never taken unchecked)
                    if not self._unsigned_newer(body):
                        # no signed feed yet (the release's own copy, or a copy from before feeds were signed)
                        return (local + "; " if took else "") + self._none_published()
                    raise FeedRefused(f"the feed has no signature: report_feed.json.sig could not be downloaded "
                                      f"({'HTTP %s' % exc.code if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__}),"
                                      " while the feed there names a newer serial: it was published unsigned") from None
                # 2. then JSON and its shape, then its order against the feed in use (verified_feed)
                used = self.feed_state()
                feed, serial, signer = verified_feed(
                    body, sig[:FEED_SIG_MAX + 1], max(used.get("serial", 0), SHIPPED_FEED_SERIAL),
                    max(x for x in (_ts(used.get("generated")), _ts(SHIPPED_FEED_GENERATED),
                                    datetime.min.replace(tzinfo=timezone.utc)) if x is not None), avoid=self.avoid)
            except FeedRefused as why:
                return (local + "; " if took else "") + self._refuse(str(why))
            sha = sha256_hex(body)
            n = self._apply(feed, sha, st, force)
            self._write_state(serial, feed["generated"], sha)
            self._status(feed_checked=_now(), feed_error="", feed_etag=_h(h, "ETag"), feed_built=feed.get("built", ""),
                         feed_sha=sha, feed_source="download", feed_waiting="", feed_refused="", feed_refused_at="", feed_info="",
                         feed_serial=serial, feed_generated=feed["generated"], feed_signer=signer)
            return (local + "; " if took else "") + \
                f"feed {str(feed.get('schema_commit', ''))[:7]} (serial {serial}, generated {feed['generated']}): {len(feed['facts'])} report types, {n} change(s)"
        except Exception as exc:                                   # noqa: BLE001  (keep the last good copy)
            self._status(feed_checked=_now(), feed_error=f"{type(exc).__name__}: {str(exc)[:200]}")
            if self.log:
                self.log.warning("Report map: feed not read, last good copy kept: %s", exc)
            return f"feed not read, last good copy kept: {exc}"

    def _take_pages(self, pages, text):
        """Keep what the feed says about each report page; a changed description becomes an event."""
        store = self.descriptions()
        old = store.get("pages") or {}
        ev = [{"at": _now(), "kind": "description_changed", "url": u, "title": p.get("title", ""),
               "text": f"Shadowserver updated the description of {p.get('title') or u}."}
              for u, p in pages.items() if (old.get(u) or {}).get("hash") and p.get("hash") and old[u]["hash"] != p["hash"]]
        _write(self.paths["pages"], {"pages": pages, "text_included": text, "updated": _now()})
        return ev

    def check_arrivals(self):
        """The report collections in the database that the map does not know: placed from their fields and flagged."""
        if not self.collections:
            return "no database"
        known = self.get().get("reports") or {}
        new = {}
        for n in self.collections():
            if n.startswith(NO_REPORT) or n in known or not re.match(r"^[a-z0-9_]+$", n):
                continue
            fields = sorted(self.fields_of(n)) if self.fields_of else []
            new[n] = {"taxonomy": None, "type": None, "fields": [f for f in fields if f != "_id"], "name": "",
                      "url": "", "title": n, "severity": ""}
        # a collection placed before it was known not to be a report (lg_load_stamps, 2026-11-23) leaves the map again
        stale = [k for k in (self.get().get("facts_db") or {}) if k.startswith(NO_REPORT)]
        if not new and not stale:
            return "every report collection is in the map"
        with self.lock:
            cur = self.get()
            kept = {k: v for k, v in (cur.get("facts_db") or {}).items() if not k.startswith(NO_REPORT)}
            self._save(dict(cur, facts_db={**kept, **new}))
        if not new:
            self.rebuild(note="removed collections that are not reports: " + ", ".join(sorted(stale)))
            return f"removed {len(stale)} collection(s) that are not reports: {', '.join(sorted(stale))}"
        ev = self.rebuild(note="placed report collections found only in the database")
        return f"{len(new)} report collection(s) not in the schema, placed and flagged: {', '.join(sorted(new))} ({len(ev)} event(s))"

    def snapshot(self):
        """The shipped snapshot: the map and the schema facts it was built from (no description text)."""
        facts, commit = self._facts()
        reports = build(facts, self.rules())
        _write(self.paths["snapshot"], {
            "_about": "Shipped with Looking Glass: where each Shadowserver report type belongs (report_map.py), and the "
                      "facts from Shadowserver's report_schema it was built from. Replaced on each installation by "
                      "data/report_map.json once the daily feed has been read.",
            "status": {"schema_commit": commit, "built": _now(), "reports": len(reports)},
            "facts": facts, "reports": reports, "events": []})
        return f"snapshot: {len(reports)} report types, schema {commit[:7]}"

    # ---- background
    def loop(self):
        """Started by app.py when it serves: the feed once a day, the database every 30 minutes."""
        import fcntl
        time.sleep(150)
        while True:
            try:
                with open(self.paths["lock"], "w") as lf:
                    try:
                        fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError:
                        lf = None
                    if lf:
                        if os.environ.get("REPORT_MAP_FETCH", "1") != "0":
                            self.update_feed()                 # the shipped feed first, then the daily download
                        else:
                            self.take_installed()              # no outside access: the shipped feed only
                        self.check_arrivals()
            except Exception as exc:                               # never let the background job stop the platform
                if self.log:
                    self.log.warning("Report map: %s", exc)
            time.sleep(ARRIVALS_EVERY)


def _cli():
    import argparse
    import sys
    ap = argparse.ArgumentParser(description="Where each Shadowserver report type belongs (report_map.py).")
    ap.add_argument("--update", action="store_true", help="installation: read the feed now")
    ap.add_argument("--force", action="store_true", help="read even if nothing seems changed")
    ap.add_argument("--arrivals", action="store_true", help="installation: also check the database for unknown report collections")
    ap.add_argument("--snapshot", action="store_true", help="write reference/report_map_snapshot.json (maintainers, before a release)")
    ap.add_argument("--pin-feed", metavar="FEED_FILE", help="maintainers: use tools/pin_feed.py FEED_FILE (it writes the feed's "
                    "SHA-256 into this file's FEED_SHA256 and the feed to data/report_feed.json)")
    a = ap.parse_args()
    base = os.path.dirname(os.path.abspath(__file__))
    if a.pin_feed:
        print(f"not pinned: the pin is part of the code now; run: .venv/bin/python tools/pin_feed.py {a.pin_feed}")
        sys.exit(2)
    cols = fields = None
    if a.arrivals:
        from dotenv import dotenv_values
        from pymongo import MongoClient
        env = dotenv_values(os.path.join(base, ".env"))
        import db_connect
        db = MongoClient(**db_connect.kwargs(env.get), username=env.get("MONGO_USER"),
                         password=env.get("MONGO_PASSWORD"), authSource=env.get("MONGO_AUTH_SOURCE", "admin"),
                         serverSelectionTimeoutMS=8000)[env.get("MONGO_DB", "shadowserver")]
        cols = db.list_collection_names
        fields = lambda n: list((db[n].find_one(sort=[("_id", -1)]) or {}).keys())
    rm = ReportMap(base, cols, fields)
    if a.update:
        print(rm.update_feed(force=a.force))
    if a.arrivals:
        print(rm.check_arrivals())
    if a.snapshot:
        print(rm.snapshot())
    m = rm.get()
    st = m.get("status") or {}
    counts = {}
    for e in (m.get("reports") or {}).values():
        counts[(e["section"], e["group"])] = counts.get((e["section"], e["group"]), 0) + 1
    print(f"map: {len(m.get('reports') or {})} report types · source: {st.get('source')} · schema {str(st.get('schema_commit', ''))[:7]}"
          f" · feed checked {st.get('feed_checked', '–')}{' · error: ' + st['feed_error'] if st.get('feed_error') else ''}"
          f"{' · ' + st['feed_waiting'] if st.get('feed_waiting') else ''}")
    for (s, g), n in sorted(counts.items(), key=lambda x: (str(x[0][0]), str(x[0][1]))):
        print(f"  {s:14s} {g or '':74s} {n:>4}")
    for e in (m.get("events") or [])[:8]:
        print("  event:", e["at"], e["text"])
    sys.exit(0)


if __name__ == "__main__":
    _cli()
