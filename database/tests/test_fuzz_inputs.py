#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The saved inputs of the fuzzing run (fuzz_readers.py) through the reader once each, without Atheris: what must hold
holds, each within its time, and none carries a real address or name. A copy of the reader with one planted fault is
found out, so the judgement itself works. Run: .venv/bin/python tests/test_fuzz_inputs.py"""
import ipaddress
import re
import sys
import time
import types
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fuzz_readers as fz  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def broken(raw, auth=None):
    """What does not hold for this input ("": all holds)."""
    try:
        fz.judge(raw, auth)
    except Exception as exc:                        # noqa: BLE001  (any error is what this row looks for)
        return f"{type(exc).__name__}: {exc}"
    return ""


DOMAINS = {"example.org", "example.com", "example.net", "shadowserver.org"}
NAMES = {"", "Shadowserver", "Example"}
NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def real_data(raw):
    """[each address or name in these bytes that is not a made-up one]."""
    text = raw.decode("latin-1")
    out = [a for a in re.findall(r"[\w.+-]+@[\w.-]+", text) if a.rpartition("@")[2].rstrip(".").lower() not in DOMAINS]
    out += [n for n in re.findall(r"(?im)^(?:from|to|cc|reply-to|sender):[ \t]*\"?([^<\"\r\n@]*?)\"?[ \t]*<", text) if n not in NAMES]
    out += [d for d in re.findall(r"(?i)(?:https?://|\bd=)([\w.-]+)", text) if d.lower() not in DOMAINS]
    return out + [a for a in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", text)
                  if not any(ipaddress.ip_address(a) in n for n in NETS)]


inputs = {**fz.seeds(), **fz.SAVED}
slow, bad = [], []
for name, raw in inputs.items():
    t0 = time.monotonic()
    why = broken(raw)
    if why:
        bad.append(f"{name}: {why}")
    if time.monotonic() - t0 > 2:
        slow.append(name)
ok(f"what must hold holds for each of the {len(inputs)} saved inputs", len(inputs) >= 10 and not bad, "; ".join(bad))
ok("…each within 2 seconds and the size a run allows", not slow and all(len(r) <= fz.INPUT_MAX for r in inputs.values()), ", ".join(slow))
results = {n: fz.judge(r)["result"] for n, r in fz.seeds().items()}
ok("the starting mails reach every result of the sender check", set(results.values()) == set(sys.modules["mail_auth"].RESULTS), str(results))
real = {n: real_data(r) for n, r in inputs.items() if real_data(r)}
ok("no saved input carries a real address or name", not real, str(real))
ok("planted: a real-looking address, name, link and number are each found",
   all(len(real_data(p)) == 1 for p in (b"To: a@agency.test\r\n", b"To: Jo Doe <a@example.org>\r\n", b"https://agency.test/x", b"at 198.18.0.1 now")))

auth = types.ModuleType("planted")
exec(compile(fz.planted(), "planted", "exec"), auth.__dict__)       # noqa: S102  (our own file with one line changed)
changed = fz.seeds()["signed"].replace(b"Attached", b"attached")
ok("a mail changed after signing does not pass, and the judgement agrees", not broken(changed) and fz.judge(changed)["result"] == "fail")
ok("planted: with the fault in, the starting mails still hold, and the changed mail is found out",
   not any(broken(r, auth) for r in fz.seeds().values()) and "not signed so" in broken(changed, auth), broken(changed, auth))

# Python's parser fails on some mails, on which ones depends on the Python: a stand-in fails here on every mail
ma = sys.modules["mail_auth"]
checker = ma.Checker(fz.EXPECT, resolver=fz.dns)
checker.clock = lambda: fz.NOW
good, other = fz.seeds()["signed"], b"From: a@example.org\r\nSubject: x\r\n\r\nx"
with mock.patch("email.message_from_bytes", side_effect=TypeError("made up")):
    unread, stranger, why = checker.check(good), checker.check(other), broken(good)
with mock.patch.object(ma, "_own_name_header", side_effect=TypeError("made up")):
    unread_name = checker.check(good)
with mock.patch.object(ma, "_by_parser", return_value=None):
    own_fault = checker.check(good)
ok("a mail the parser cannot read is answered so, in plain words, never an error inside the check",
   not why and all((r["result"], r["reason"]) == ("permerror", ma.UNREADABLE) for r in (unread, stranger, unread_name)), f"{why} {unread} {unread_name}")
ok("…its From is told all the same: from Shadowserver, or not", (unread["from_domain"], stranger["from_domain"]) == ("shadowserver.org", "example.org")
   and not ma.not_from_expected(unread) and ma.not_from_expected(stranger), f"{unread} {stranger}")
ok("…and that From gives no trust: validly signed or not, it is no pass, counts as not signed, and is held when blocking is on",
   all(r["result"] in ma.BLOCK and not ma.valid_expected(r) and not r["signer"] and not r["signers"] for r in (unread, unread_name)), str(unread))
ok("…an error of the check itself names no From, as before", (own_fault["result"], own_fault["from_domain"]) == ("permerror", ""), str(own_fault))

print(f"\n{checks - len(fails)}/{checks} checks passed")
sys.exit(1 if fails else 0)
