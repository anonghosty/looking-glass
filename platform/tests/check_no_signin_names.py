#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""No page or answer holds a sign-in name (person_code.py): a sign-in name is half of what signs someone in.

Every GET route of the app is called in-process as each built-in role (administrators aside: they manage the accounts
by sign-in name), with a colleague account in every role. No answer may contain the viewer's own sign-in name or any
colleague's: not in the page source, a data- attribute, a script or a JSON answer. Allowed: the person's own Account
page, and the audit portal for the auditor (the audit trail and the access review name accounts by sign-in name on
purpose: audit evidence, the owner 2026-11-27). Pages are the
held copies in LG_HELD_DIR when there are any (the release that ships next), then templates/.

Nothing is written: the account, session, counter and role stores are temporary files (lg-test-<random number>
accounts), the audit log is a list, the pipeline beside it is a temporary copy of its code (no data, no records), and
while the routes run every file write outside the temporary folder, every database write, every new process and every
connection to another computer is refused. Routes that need the reports database answer from none where there is none.
A PDF that cannot be read is never taken as one without names: without pypdfium2 the run names that part and exits 77
(a failure with LG_SUITE=all); with it, a PDF that does not open or gives no text is a failure.
Run: .venv/bin/python tests/check_no_signin_names.py"""
import base64, builtins, json, os, re, secrets, shutil, socket, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # tests/ (lg_inproc), however the check is run
import own_place  # noqa: E402,F401  (tests/own_place.py: where a stand-in pipeline is used)
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-no-signin-names")   # before app is imported: every write lands in a temporary copy of the platform
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
os.environ["TRUST_PROXY"] = "0"
HERE = os.path.dirname(os.path.abspath(__file__))
# the pipeline beside the platform, as the pages see it: a temporary folder with a copy of its code only (never its data,
# .env or records: quarterly_purge_status.json, pipeline_status.json, the mail state), so nothing here can read or write
# the real pipeline's records (2026-11-29: a per-row snapshot saw its purge record change during this row)
import pipeline_link  # noqa: E402
from pathlib import Path  # noqa: E402
_real_pipe = pipeline_link.find_dir(os.path.dirname(HERE))
PIPE = Path(tempfile.mkdtemp(prefix="lg-no-signin-names-pipeline-"))
if _real_pipe:
    for _n in os.listdir(_real_pipe):
        if _n.endswith(".py") and os.path.isfile(os.path.join(_real_pipe, _n)):
            shutil.copyfile(os.path.join(_real_pipe, _n), PIPE / _n)
(PIPE / ".env").write_text("", encoding="utf-8")       # no DATA_DIR: its data folder is the temporary folder
os.environ["PIPELINE_DIR"] = str(PIPE)
pipeline_link.find_dir = lambda base_dir: PIPE.resolve() if (PIPE / "shadowserver_pipeline.py").exists() else None
import app as A  # noqa: E402
import stepup  # noqa: E402
stepup.harness_off()   # the fresh check before high-value actions off for the app this check builds
import auth  # noqa: E402
import person_code  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402

sys.path.insert(0, HERE)
import lg_no_db_fast  # noqa: E402

if lg_no_db_fast.apply(os.path.dirname(HERE)):
    print("no database answers here: database calls fail at once")

HELD = os.environ.get("LG_HELD_DIR", "")
if HELD:                                      # the templates that ship next (<name>.new), the rest from templates/
    from jinja2 import ChoiceLoader, FunctionLoader

    def _held(name):
        p = os.path.join(HELD, name + ".new")
        return open(p, encoding="utf-8").read() if os.path.exists(p) else None
    A.app.jinja_env.loader = ChoiceLoader([FunctionLoader(_held), A.app.jinja_env.loader])

checks, fails = 0, []


import io, zipfile  # noqa: E401,E402
import test_tools  # noqa: E402
PDFIUM = test_tools.find_pypdfium2()     # the PDFs' own text (this Python's, else the maintainer's)
# the PDFs' text is read in the maintainer's suite (LG_SUITE=all: pypdfium2 is there, and missing it is a FAIL); an
# installation's own run has no pypdfium2 (not one of its libraries) and checks the pages, the JSON answers and the text
# files inside the ZIPs (2026-11-28: the fresh install's check stopped on the missing library), then exits 77
MAINT = os.environ.get("LG_SUITE") == "all"
READ = {"pdf": 0, "zip": 0}
UNREAD = []             # the PDFs whose text could not be read, by path: never counted as PDFs without names
NOT_HERE = []           # parts that cannot run here: the run then exits 77 (counted as skipped), never a pass


def _pdf_text(data, where):
    """A PDF's own text and properties; one that cannot be read, or holds no text at all, is named in UNREAD."""
    try:
        doc = PDFIUM.PdfDocument(data)
        meta = " ".join(str(v) for v in (doc.get_metadata_dict() or {}).values())
        pages = "\n".join(doc[i].get_textpage().get_text_range() for i in range(len(doc)))
    except Exception as e:                      # noqa: BLE001 (no pypdfium2, a damaged or locked PDF)
        UNREAD.append(f"{where}: {type(e).__name__}")
        return ""
    if not pages.strip():
        UNREAD.append(f"{where}: no text on its pages")
    return meta + "\n" + pages


def answer_text(r, where):
    """An answer as text: pages, JSON and scripts as they are; a PDF's own text and properties; every file of a ZIP
    (a PDF in it read as a PDF). where: the answer's path, for the PDFs that could not be read (UNREAD)."""
    mt, data = r.mimetype or "", r.get_data()
    if mt == "application/pdf" or data[:5] == b"%PDF-":
        READ["pdf"] += 1
        return _pdf_text(data, where)
    if mt == "application/zip" or data[:4] == b"PK\x03\x04":
        READ["zip"] += 1
        out = []
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                b = z.read(n)
                if n.lower().endswith(".csv") and b.count(b"\n") > 1:
                    READ["csv_rows"] = READ.get("csv_rows", 0) + 1     # a CSV member with records in it was read
                is_pdf = b[:5] == b"%PDF-" or n.lower().endswith(".pdf")
                out += [n, _pdf_text(b, f"{where}, {n}") if is_pdf else b.decode("utf-8", "replace")]
        return "\n".join(out)
    if mt.startswith("text/") or "json" in mt or "javascript" in mt or "csv" in mt:
        return r.get_data(as_text=True)
    return ""


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:2000]}]" if info and not cond else ""), flush=True)


print("1. The code")
import hashlib, hmac, stat, threading  # noqa: E401,E402
kdir = tempfile.mkdtemp(prefix="lg-person-code-")
person_code.configure(kdir)
a, b = person_code.code("lgsnq-one"), person_code.code("lgsnq-two")
kf = os.path.join(kdir, person_code.KEY_FILE)
ok("the installation's own key is made once, 32 random bytes, owner-only", os.path.getsize(kf) == 32
   and stat.S_IMODE(os.stat(kf).st_mode) == 0o600)
ok("one account, one code; two accounts, two codes", a == person_code.code("lgsnq-one") and a != b and a.startswith("p-"), (a, b))
ok("the code does not hold the sign-in name", "lgsnq" not in a)
ok("…and is not the hash of the name without the key (a guessed name gives nothing)",
   a[2:] not in (hashlib.sha256(b"lg-person:lgsnq-one").hexdigest(), hmac.new(b"", b"lg-person:lgsnq-one", hashlib.sha256).hexdigest()))
person_code.configure(kdir)
ok("the same key after a restart (read back from the file), so the same code", person_code.code("lgsnq-one") == a)
ok("a code turns back into its account only among the accounts offered",
   person_code.user_of(a, ["lgsnq-two", "lgsnq-one"]) == "lgsnq-one" and person_code.user_of(a, ["lgsnq-two"]) is None
   and person_code.user_of("lgsnq-one", ["lgsnq-one"]) is None and person_code.user_of("", ["x"]) is None)
k2 = tempfile.mkdtemp(prefix="lg-person-code-")
person_code.configure(k2)
ok("another installation (another key) gives another code", person_code.code("lgsnq-one") != a)
k3 = tempfile.mkdtemp(prefix="lg-person-code-")
got = []


def _start():
    person_code.configure(k3)                  # each "worker" reads the key itself
    got.append(open(os.path.join(k3, person_code.KEY_FILE), "rb").read() if person_code.code("x") else b"")


ts = [threading.Thread(target=_start) for _ in range(8)]
[t.start() for t in ts]; [t.join() for t in ts]  # noqa: E702
ok("workers starting together agree on one whole key", len(set(got)) == 1 and len(got[0]) == 32
   and not [n for n in os.listdir(k3) if n.endswith(".tmp")], [len(x) for x in got])
open(os.path.join(k2, person_code.KEY_FILE), "wb").close()
person_code.configure(k2)
try:
    person_code.code("x"); weak = True       # noqa: E702
except RuntimeError:
    weak = False
ok("an empty key file is refused, never used as a weak key", not weak)
ENV_DIR = os.environ.get("LG_PERSON_CODE_DIR")
os.environ["LG_PERSON_CODE_DIR"] = k2
dmg = person_code.bell("/nonexistent", 1.0)
ok("…and the administrators' bell says the key is damaged and what to do", any(x["key"] == "person-code-damaged"
   and "remove that file" in x["text"] for x in dmg), dmg)

print("   a new key where one had been: the audit log and the bell")
k4 = tempfile.mkdtemp(prefix="lg-person-code-")
heard = []
person_code.on_new = lambda at: heard.append(at)
person_code.configure(k4)
person_code.code("x")
os.environ["LG_PERSON_CODE_DIR"] = k4
ok("the first key on an installation is silent (the update that brings it)", not heard and not person_code.bell("/x", 1.0)
   and os.path.exists(os.path.join(k4, person_code.MADE_FILE)))
first_code = person_code.code("lgsnq-one")
os.remove(os.path.join(k4, person_code.KEY_FILE))
person_code.configure(k4)
second = person_code.code("lgsnq-one")
alerts = person_code.bell("/x", 2.0)
ok("the key removed: a new one is made, the codes change", second != first_code)
ok("…the audit hook is told once", len(heard) == 1, heard)
ok("…and the administrators' bell says a new key was made, that nobody can do it from the website, and where to look",
   len(alerts) == 1 and alerts[0]["key"].startswith("person-code-new:") and "Nobody can do this from the website" in alerts[0]["text"]
   and alerts[0]["link"] == "/audit", alerts)
person_code.configure(k4)
person_code.code("y")
ok("reading the key again (a restart) is not a new key", len(heard) == 1)
k5 = tempfile.mkdtemp(prefix="lg-person-code-")
with open(os.path.join(k5, person_code.KEY_FILE), "wb") as fh:
    fh.write(os.urandom(32))
person_code.configure(k5)
person_code.code("x")
ok("a key from before the record existed is adopted silently (and recorded)", len(heard) == 1
   and os.path.exists(os.path.join(k5, person_code.MADE_FILE)))
import features  # noqa: E402
src_f = open(features.__file__, encoding="utf-8").read()
ok("the app sends a new key to the audit log (person_code_key_new)", "person_code.on_new = _code_key_new" in src_f
   and '"person_code_key_new"' in src_f)
import system_alerts  # noqa: E402
ok("the bell asks person_code for its alerts", "person_code.bell(self.base_dir, now)" in open(system_alerts.__file__, encoding="utf-8").read())
person_code.on_new = None
if ENV_DIR is None:
    os.environ.pop("LG_PERSON_CODE_DIR", None)
else:
    os.environ["LG_PERSON_CODE_DIR"] = ENV_DIR
person_code.configure(kdir)

print("2. The pages and answers, per role")
_seen_pipe = pipeline_link.find_dir(os.path.dirname(HERE))
ok("the pipeline the pages see is a temporary copy of its code, its data folder temporary too (its real records are "
   "never read or written)", (_seen_pipe is None and not _real_pipe) or (_seen_pipe == PIPE.resolve()
   and pipeline_link.data_dir(_seen_pipe) == PIPE.resolve()), (_seen_pipe, _real_pipe))
tmp = tempfile.mkdtemp(prefix="lg-no-signin-names-")
AU = A.AUTH
users, sessions, throttle, audit, roles = AU["users"], AU["sessions"], AU["throttle"], AU["audit"], AU["roles"]
audit.add = lambda ev, **k: None
sessions.path, throttle.path, roles.path = (os.path.join(tmp, n) for n in ("sessions.json", "login_counters.json", "roles.json"))
AU["setup"].path = os.path.join(tmp, "setup_code")
sessions.s.clear(); throttle.fail.clear()
ROLES = sorted((set(auth.DEFAULT_ROLES) | set(auth.FIXED_ROLES)) - {"admin"})
H = generate_password_hash("Steady-Harbour-Lantern-63!")
# every sign-in name below holds it; no other text does: lg-test-<random number>- (auth.CHECK_PREFIX, reserved), per run
TAG = f"{auth.CHECK_PREFIX}{secrets.randbelow(10**9)}-"
ACC = {}
for i, role in enumerate(ROLES):
    for j in ("a", "b"):                       # the viewer and a colleague in the same role
        ACC[f"{TAG}{i}{j}"] = {"hash": H, "role": role, "status": "active", "totp": base64.b32encode(os.urandom(20)).decode().rstrip("="),
                               "changed": 0, "created": 1, "pw_set_at": int(time.time()),
                               "profile": {"full_name": f"Person {chr(65 + i)}{j.upper()}"}}
with open(os.path.join(tmp, "users.json"), "w") as fh:
    json.dump({"users": ACC}, fh)
users.path, users.mtime = os.path.join(tmp, "users.json"), None
UA = "lg-check-no-signin-names"
CL = {}
for i, role in enumerate(ROLES):
    name = f"{TAG}{i}a"
    tok = sessions.create(name, "127.0.0.1", UA)
    c = A.app.test_client(); c.set_cookie("lg_session", tok)
    CL[role] = (c, name)

tmp_real, real_open, refused = os.path.realpath(tmp), builtins.open, []


def guarded_open(file, mode="r", *a, **k):
    # a write outside the temporary folder goes nowhere (os.devnull), so pages that keep a little state as they are
    # shown (the first-visit greeting, the geocoder's cache) still answer, and nothing is written
    if any(ch in str(mode) for ch in "wax+") and isinstance(file, (str, bytes, os.PathLike)):
        p = os.path.realpath(os.fsdecode(file))
        if not p.startswith(tmp_real + os.sep):
            refused.append("write")
            return real_open(os.devnull, "w" if "b" not in str(mode) else "wb")
    return real_open(file, mode, *a, **k)


def refuse(what):
    def f(*a, **k):
        refused.append(what)
        raise PermissionError("check_no_signin_names: " + what)
    return f


builtins.open = guarded_open
real_fdopen = os.fdopen
for fn in ("rename", "remove", "unlink", "rmdir", "mkdir", "chmod"):
    setattr(os, fn, refuse("os." + fn))
# moving a written file into place: a no-op outside the temporary folder (the file went to os.devnull)
os.replace = lambda src, dst, *a, **k: refused.append("os.replace")
os.open = (lambda real: lambda p, flags, *a, **k: real(os.devnull, os.O_WRONLY) if (flags & (os.O_WRONLY | os.O_RDWR))
           and not os.path.realpath(os.fsdecode(p)).startswith(tmp_real + os.sep) else real(p, flags, *a, **k))(os.open)
os.makedirs = lambda p, *a, **k: None if os.path.isdir(p) else refuse("os.makedirs")()
shutil.rmtree, shutil.move, shutil.copy, shutil.copy2, shutil.copyfile = (refuse("shutil") for _ in range(5))
subprocess.Popen = refuse("a new process")
real_connect = socket.socket.connect


def local_only(self, addr, *a, **k):
    host = addr[0] if isinstance(addr, tuple) else addr
    if isinstance(host, str) and (host.startswith("127.") or host in ("::1", "localhost") or host.startswith("/")):
        return real_connect(self, addr, *a, **k)
    refused.append("a connection to another computer")
    raise PermissionError("check_no_signin_names: no outside connections")


socket.socket.connect = local_only
try:
    import pymongo.collection as PC
    for m in ("insert_one", "insert_many", "update_one", "update_many", "replace_one", "delete_one", "delete_many",
              "bulk_write", "drop", "create_index", "find_one_and_update", "find_one_and_delete", "find_one_and_replace"):
        setattr(PC.Collection, m, refuse("a database write"))
except ImportError:
    pass

OWN = ("/account", "/api/account", "/api/me")  # the person's own account (page, and "who am I" for scripts)
AUDIT = ("/audit", "/api/audit", "/api/admin/sessions")   # the audit trail names accounts by sign-in name, for the auditor
NAME_RX = re.compile(re.escape(TAG) + r"\d+[ab]")
rules = sorted(A.app.url_map.iter_rules(), key=lambda r: r.rule)
paths = sorted({re.sub(r"<(?:[^:>]+:)?[^>]+>", "1", r.rule) for r in rules if "GET" in (r.methods or ())
                and not r.rule.startswith("/static/") and not r.rule.startswith(("/logout",))})
t0, hits, seen, errors, broken = time.time(), [], 0, [], set()
for role, (c, me) in CL.items():
    for path in paths:
        try:
            r = c.get(path, headers={"User-Agent": UA})
        except Exception as e:                  # noqa: BLE001 (a refused write, no database)
            errors.append(f"{role} {path}: {type(e).__name__}")
            continue
        if r.status_code >= 500:
            broken.add(path)
        if r.status_code in (401, 403) or r.status_code >= 500:
            continue
        seen += 1
        body = answer_text(r, f"{role} GET {path}")
        names = set(NAME_RX.findall(body))
        if path.startswith(OWN):
            names.discard(me)
        if role == getattr(auth, "AUDITOR_ROLE", "auditor") and path.startswith(AUDIT):
            names = set()
        if names:
            hits.append(f"{role} GET {path}: {sorted(names)} ({'own' if me in names else 'a colleague'})")
# answers that name colleagues: whom a finding can go to (every kind), and a colleague's note (temporary notes file)
notes_file = os.path.join(tmp, "notes.json")
with real_open(notes_file, "w", encoding="utf-8") as fh:
    json.dump({"infections": {"lg-check-family": [{"id": "abc123abc123", "text": "A colleague's note.", "user": f"{TAG}0b",
                                                    "role": "researcher", "name": "Person AB", "at": 1.0, "date": "2026-11-25"}]}}, fh)
A.NOTES.path, A.NOTES.mtime = notes_file, None
# the reports' downloads (ZIP: PDF and CSV) from made-up records of the replay day, held in memory, so they are built
# and read without a database (both platforms' day stores answer with these days)
import sources  # noqa: E402
from datetime import timedelta  # noqa: E402
_d0 = A.day_start(A.replay_now())
_evs = []
for _i in range(12):
    _t = _d0 + timedelta(minutes=5 + 7 * _i)
    _e = {f: "" for f in sources.STD_FIELDS}
    _e.update(id=f"event4_sinkhole_http:{_i:04x}", source="event4_sinkhole_http", source_label="Sinkhole HTTP",
              attack_class="Botnet C2", infection="lg-check-family", family="lg-check-family", tag="botnet",
              severity="high", protocol="tcp", src_ip=f"192.0.2.{20 + _i}", src_port=40000 + _i, src_asn="64500",
              src_geo="GH", src_region="Greater Accra", src_city="Accra", dst_ip="198.51.100.9", dst_port=80,
              dst_asn="64511", dst_geo="US", timestamp=_t.isoformat(), extracted_date=_t.isoformat(), _t=_t.timestamp(),
              filename=f"{_d0.date()}-event4_sinkhole_http-made-up.csv", extras={})
    _evs.append(_e)
_DAY = A.Day(_d0, _evs)
A.store.get = lambda *a, **k: _DAY
try:
    import services as _SV  # noqa: E402
    _svs = [{"id": f"s{_i}", "ip": f"192.0.2.{60 + _i}", "asn": "64500", "region": "Greater Accra", "city": "Accra",
             "geo": "GH", "service": "Accessible HTTP", "report": "scan_http", "family": "Exposed service", "issues": [],
             "tags": ["http"], "severity": "medium", "sector": "Communications", "vendor": "", "device_type": "",
             "_t": (_d0 + timedelta(minutes=9 + _i)).timestamp(), "port": 80, "protocol": "tcp", "vulnerable": False,
             "product": "", "version": "", "hostname": "", "naics": "", "ip_ref": A.host_refs.ref(f"192.0.2.{60 + _i}"),
             "extracted_date": (_d0 + timedelta(minutes=9 + _i)).isoformat(),
             "timestamp": (_d0 + timedelta(minutes=9 + _i)).isoformat()} for _i in range(8)]
    _SDAY = _SV.Day(_d0, _svs)
    A.svc["store"].get = lambda *a, **k: _SDAY
except Exception as _exc:                           # noqa: BLE001  (said below: the services ZIP is then not read)
    print(f"   the services platform's made-up day could not be made: {type(_exc).__name__}: {_exc}")
extra = [f"/api/findings/people?kind={k}" for k in ("management", "researcher", "analyst", "advisor")] + \
        ["/api/notes?section=infections&name=lg-check-family"] + \
        [p + q for p in ("/api/insight/report?all=1&kind=infection&value=lg-check-family&metric=hosts", "/api/svc/report?all=1&metric=hosts")
         for q in ("", "&format=pdf")]       # the analysis reports, as a ZIP (PDF and CSV) and as a PDF alone
got_note = got_people = False
for role, (c, me) in CL.items():
    for path in extra:
        r = c.get(path, headers={"User-Agent": UA})
        if r.status_code != 200:
            continue
        seen += 1
        text = answer_text(r, f"{role} GET {path}")     # a PDF or ZIP as its own text
        got_note = got_note or "A colleague's note." in text
        got_people = got_people or (path.startswith("/api/findings/people") and bool((r.get_json(silent=True) or {}).get("people")))
        names = set(NAME_RX.findall(text))
        if names:
            hits.append(f"{role} GET {path}: {sorted(names)}")
print(f"   {seen} answers read in {time.time() - t0:.0f}s ({len(paths)} GET routes x {len(CL)} roles; errors past the check: {len(errors)})")
ok("no page or answer holds the viewer's or a colleague's sign-in name (own Account page and the auditor's audit trail aside)",
   not hits, "\n    " + "\n    ".join(hits[:40]))
ok("the walk read pages for every role", seen >= len(CL) * 5, seen)
ok("…including a colleague's note and the people a finding can go to (so those checks are not empty)", got_note and got_people,
   (got_note, got_people))
print(f"   not read (an error without the reports database or a refused write): {sorted(broken)}")
ok("...including PDF and ZIP answers (so the downloads are checked too)", READ["pdf"] > 0 and READ["zip"] > 0, READ)
if PDFIUM is not None:
    ok("...each PDF among them, in a ZIP too, was opened and its own text read", not UNREAD, UNREAD[:20])
elif MAINT:
    ok("pypdfium2 is there to read the PDFs' own text", False, f"{len(UNREAD)} PDFs not read")
else:
    NOT_HERE.append(f"sign-in names in the PDFs' own text, {len(UNREAD)} PDFs (needs pypdfium2: a maintainer's part, "
                    "run by LG_SUITE=all)")
ok("...and a ZIP's CSV member with made-up records in it was opened and scanned (no database needed)",
   READ.get("csv_rows", 0) > 0, READ)

print("2b. The reader itself, on made-up PDFs")
from reportlab.pdfgen import canvas  # noqa: E402


def made_pdf(line):
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 700, line)
    c.showPage()
    c.save()
    return buf.getvalue()


def in_zip(data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("made-up.pdf", data)
    return buf.getvalue()


def read_made(data, mt):
    """(the sign-in names found, was it named as not read) of a made-up answer, read as the walk reads one."""
    n = len(UNREAD)
    text = answer_text(A.app.response_class(data, mimetype=mt), "a made-up answer")
    return set(NAME_RX.findall(text)), len(UNREAD) > n


NAMED, CLEAN, DAMAGED, BLANK = made_pdf(f"Prepared by {TAG}0b"), made_pdf("Prepared by Person AB"), b"%PDF-1.7\nnot a PDF\n", made_pdf("")
for what, wrap, mt in (("a PDF", bytes, "application/pdf"), ("a PDF in a ZIP", in_zip, "application/zip")):
    if PDFIUM is not None:                      # without it: NOT_HERE above, or its failure with LG_SUITE=all
        got = read_made(wrap(NAMED), mt)
        ok(f"{what} with a sign-in name on its page: the name is found", got == ({f"{TAG}0b"}, False), got)
        got = read_made(wrap(CLEAN), mt)
        ok(f"{what} without one: read, nothing found", got == (set(), False), got)
    for kind, data in (("damaged", DAMAGED), ("without any text", BLANK)):
        got = read_made(wrap(data), mt)
        ok(f"{what}, {kind}: named as not read, never as one without names", got == (set(), True), got)
real_pdfium, PDFIUM = PDFIUM, None
got = read_made(NAMED, "application/pdf")
PDFIUM = real_pdfium
ok("without pypdfium2 a PDF is named as not read, never as one without names", got == (set(), True), got)

print("3. The page sources")
tdir = os.path.join(os.path.dirname(HERE), "templates")
names = sorted(set(os.listdir(tdir)) | ({n[:-4] for n in os.listdir(HELD) if n.endswith(".html.new")} if HELD else set()))
uses = []
for n in names:
    if not n.endswith(".html") or n == "admin.html":      # admin: account management, by sign-in name
        continue
    p = os.path.join(HELD, n + ".new") if HELD and os.path.exists(os.path.join(HELD, n + ".new")) else os.path.join(tdir, n)
    if os.path.exists(p) and "lg_user" in real_open(p, encoding="utf-8").read():
        uses.append(n)
ok("no page template prints lg_user (pages use lg_me, the code, or lg_name, the full name)", not uses, uses)

print(f"\n{checks - len(fails)} of {checks} sign-in name checks passed" + (f"; FAILED: {fails}" if fails else ""))
if NOT_HERE and not fails:
    print("SKIPPED: not run here: " + "; ".join(NOT_HERE))
sys.stdout.flush(); sys.stderr.flush()
os._exit(1 if fails else 77 if NOT_HERE else 0)
