#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Text that cannot be written as UTF-8 (a lone surrogate such as "\\ud800", which a JSON request may carry) never
breaks the findings, notes or code book stores:
- it is refused where it comes in (a note, a finding's title, a reply, a decision, a beacon hand-over): 400, nothing
  saved, and the next change saves as before;
- when a store's write fails anyway (findings._save, notes._save, CodeBook._save), memory is put back to what the file
  holds, so memory and file never differ and every later save still works; the routes answer with an error, never a
  half-made change;
- the gate: none of these modules writes JSON to a file other than through findings.write_json (which makes the whole
  text before writing).
In-process, throwaway files, made-up people. Run from the platform's folder: .venv/bin/python tests/check_store_unencodable.py
"""
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from flask import Flask, g  # noqa: E402

import beacon_findings  # noqa: E402
import combos  # noqa: E402
import findings  # noqa: E402
import notes  # noqa: E402

checks, fails = 0, []


def ok(name, cond, detail=""):
    global checks
    checks += 1
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + ("" if cond else f"  [{detail}]"))
    if not cond:
        fails.append(name)


BAD = "x\ud800y"
REFUSED_WORDS = "cannot be stored"
RUN = "lg-test-g3store"
R, M = f"{RUN}-researcher", f"{RUN}-manager"
PERMS = {R: {"definitions", "networks"}, M: {"management"}}
base = tempfile.mkdtemp(prefix="lg-g3store-")
os.makedirs(os.path.join(base, "data"))
FPATH, NPATH = os.path.join(base, "data", "findings.json"), os.path.join(base, "data", "notes.json")


class People:
    def name(self, u, default=None):
        return "Check person"

    def full_name(self, u):
        return "Check person"


class Audit:
    def add(self, *a, **k):
        pass


app = Flask(__name__)
WHO = {"u": R}


@app.before_request
def _who():
    g.user = {"user": WHO["u"], "role": "researcher" if WHO["u"] == R else "management", "perms": set(PERMS[WHO["u"]]),
              "automation": True}


def hp(p):
    return p in (getattr(g, "user", None) or {}).get("perms", ())


F = findings.install(app, {"people": People(), "audit": Audit(), "fresh": lambda: True, "csrf_ok": lambda: True,
                           "has_perm": hp, "describe": lambda c: "", "base_dir": base, "known": lambda c: True})
F.people_of = lambda kind: [{"user": M, "name": "Check manager", "role": "management"}] if kind == "management" else []
N = notes.install(app, {"people": People(), "audit": Audit(), "allowed": lambda: True, "change_allowed": lambda: True,
                        "fresh": lambda: True, "base_dir": base})
N.findings = F


class Store:
    days = {}


beacon_findings.install(app, {"store": Store(), "labels": lambda: {}, "findings": F, "has_perm": hp, "book": None,
                              "sees_hosts": lambda: True, "csrf_ok": lambda: True, "fresh": lambda: True, "audit": Audit()})
c = app.test_client()


def post(path, body, who=R):
    WHO["u"] = who
    r = c.post(path, json=body)
    return r.status_code, (r.get_json(silent=True) or {})


def disk(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


print("== refused where it comes in")
st, d = post("/api/notes", {"section": "infections", "name": "g3.family", "text": "A note.", "finding": {"title": BAD, "to": M}})
ok("a finding's title with a lone surrogate: refused (400)", st == 400 and REFUSED_WORDS in d.get("error", ""), (st, d))
ok("…no note and no finding saved", not N.list("infections", "g3.family") and not F.data["items"], F.data)
st, d = post("/api/notes", {"section": "infections", "name": "g3.family", "text": BAD})
ok("a note's text with one: refused (400)", st == 400 and REFUSED_WORDS in d.get("error", ""), (st, d))
st, d = post("/api/notes", {"section": "infections", "name": "g3.family", "text": "A note.", "finding": {"title": "A finding", "to": M}})
ok("a normal note tracked as a finding: saved", st == 200 and F.get("1") is not None, (st, d))
st, d = post("/api/findings/1/reply", {"text": BAD})
ok("a reply with one: refused (400)", st == 400 and REFUSED_WORDS in d.get("error", ""), (st, d))
st, d = post("/api/findings/1/decision", {"decision": "reject", "text": BAD}, who=M)
ok("a decision with one: refused (400)", st == 400 and REFUSED_WORDS in d.get("error", ""), (st, d))
st, d = post("/api/findings/1/reply", {"text": "A normal reply."})
ok("…and the next reply saves as before", st == 200 and (disk(FPATH) or {}).get("items", {}).get("1", {}).get("history", [{}])[-1].get("comment") == "A normal reply.", (st, d))
st, d = post("/api/beacon/finding", {"name": "g3.family", "title": BAD, "kind": "management", "to": M})
ok("a beacon hand-over's title with one: refused (400)", st == 400 and REFUSED_WORDS in d.get("error", ""), (st, d))
st, d = post("/api/beacon/finding", {"name": "g3" + BAD, "kind": "management", "to": M})
ok("…and a selection part with one: refused (400)", st == 400 and REFUSED_WORDS in d.get("error", ""), (st, d))

print("== a failed write leaves memory as the file is")
seq0, items0 = F.data["seq"], json.dumps(F.data["items"], sort_keys=True)
try:
    F.create({"id": "n9", "text": "t", "codes": []}, "infections", "g3.family", BAD, R, "researcher", M, "management")
    raised = None
except Exception as exc:  # noqa: BLE001
    raised = exc
ok("findings: a write that cannot be encoded raises an error", raised is not None, raised)
ok("findings: …and memory is what the file holds (no half-made finding)", F.data["seq"] == seq0
   and json.dumps(F.data["items"], sort_keys=True) == items0 and disk(FPATH)["seq"] == seq0, (F.data["seq"], seq0))
item = F.create({"id": "n10", "text": "t", "codes": []}, "infections", "g3.family", "A later finding", R, "researcher", M, "management")
ok("findings: a later change saves as before", disk(FPATH)["items"].get(item["id"], {}).get("title") == "A later finding")
WHO["u"] = R
r = c.post("/api/findings/1/reply", json={"text": "fine"})
ok("findings: the routes still work after it", r.status_code == 200, r.status_code)
with F.lock:
    F._load()
    F.data["items"]["1"]["history"][-1]["comment"] = BAD    # as if some other code had put it there
WHO["u"] = R
r = c.post("/api/findings/1/reply", json={"text": "one more"})
ok("findings: a route whose save fails answers with an error, not a crash page", r.status_code == 503
   and "could not be saved" in (r.get_json(silent=True) or {}).get("error", ""), (r.status_code, r.get_json(silent=True)))
ok("findings: …and memory is back to the file", F.data == disk(FPATH), F.data["items"]["1"]["history"][-1])

N.add("infections", "g3.family", "A first note.", R, "researcher")
saved_notes = disk(NPATH)
try:
    N.add("infections", "g3.family", BAD, R, "researcher")
    raised = None
except Exception as exc:  # noqa: BLE001
    raised = exc
ok("notes: a note that cannot be encoded raises an error", raised is not None)
ok("notes: …memory is what the file holds", N.data == disk(NPATH) == saved_notes, N.data)
N.add("infections", "g3.family", "A second note.", R, "researcher")
ok("notes: a later note saves as before", [n["text"] for n in disk(NPATH)["infections"]["g3.family"]][-2:] == ["A first note.", "A second note."],
   [n["text"] for n in disk(NPATH)["infections"]["g3.family"]])
N.data["infections"]["g3.family"][0]["text"] = BAD          # the store's own write fails: put back, error raised
try:
    with N.lock:
        N._save()
    raised = None
except Exception as exc:  # noqa: BLE001
    raised = exc
ok("notes: a failed write raises and puts memory back to the file", raised is not None and N.data == disk(NPATH), N.data)

book = combos.CodeBook(os.path.join(base, "data", "combo_codes.json"))
book.put("LG-A-00000001", {"kind": "a", "label": "first"})
book.put("LG-A-00000002", {"kind": "a", "label": BAD})
ok("code book: an entry that cannot be written is not kept in memory", book.get("LG-A-00000002") is None, book.get("LG-A-00000002"))
book.put("LG-A-00000003", {"kind": "a", "label": "third"})
on_disk = disk(os.path.join(base, "data", "combo_codes.json")) or {}
ok("code book: later entries save as before", set(on_disk) == {"LG-A-00000001", "LG-A-00000003"}, sorted(on_disk))

print("== the gate: no JSON written to a file except through findings.write_json")
for mod in ("findings.py", "notes.py", "notifications.py", "unusual.py", "beacon_findings.py", "combos.py", "acodes.py"):
    src = open(os.path.join(ROOT, mod), encoding="utf-8").read()
    bad = [m.group(0) for m in re.finditer(r"json\.dump\([^\n]*ensure_ascii\s*=\s*False", src)]
    ok(f"{mod}: no json.dump(..., ensure_ascii=False) to a file", not bad, bad)

print(f"\n{checks - len(fails)} of {checks} unencodable-text checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
