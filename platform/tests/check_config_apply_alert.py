#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Values kept on Settings → Configuration that are NOT in use are said on that page and in the administrators' bell
(tracking row 20, the Architect: a failed apply was a journal line only, and the page said "applies after a restart").

1. config_page.snapshot()["apply_problem"] names the cause, for each way the kept values can be out of use:
   apply() failed at start (gunicorn.conf.py's marker), data/config.json cannot be read, values kept but never applied;
   and is empty when they were applied, or when nothing is kept
2. the bell (system_alerts.Alerts.current) has the alert in the same three cases, with the page's words and a link to
   the Configuration tab, and not in the other two
3. gunicorn.conf.py, when apply() raises, leaves the marker for the page and the bell with the kind of error only: the
   error's own words (which could quote a file or a value) stay in the journal
4. the page shows it first, built as text (config-page.js), with its style (pipeline-settings.css)
Throwaway folders and made-up values only; no database, no network.
Run: .venv/bin/python tests/check_config_apply_alert.py [platform folder, default: this one]"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

CODE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, CODE)
TMP = tempfile.mkdtemp(prefix="lg-cfg-alert-")
os.environ.setdefault("LG_QUIET", "1")
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
checks, fails = 0, []
MARK = "LG_CONFIG_APPLY_ERROR"


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info and not cond else ""), flush=True)


def part(label, fn):
    """One part; a part that cannot run fails (never skipped)."""
    print(label, flush=True)
    try:
        fn()
    except Exception as exc:                         # noqa: BLE001
        ok(f"{label}: runs", False, f"{type(exc).__name__}: {exc}")


def base(name, config=None):
    """A throwaway platform folder with data/config.json as given (dict: written as JSON; str: written as is)."""
    b = tempfile.mkdtemp(prefix=f"{name}-", dir=TMP)      # a new folder at each call (parts 1 and 2 build their own)
    os.makedirs(os.path.join(b, "data"))
    if config is not None:
        with open(os.path.join(b, "data", "config.json"), "w", encoding="utf-8") as f:
            f.write(config if isinstance(config, str) else json.dumps(config))
    return b


KEPT = {"version": 1, "values": {"HEAVY_WAIT_S": "30"}}


def cases():
    import config_page as C
    applied_env = {}
    b_ok = base("applied", KEPT)
    C.apply(b_ok, applied_env)
    return [
        # name, base, environ, the words expected (None: no problem)
        ("apply failed at start", base("failed", KEPT), {MARK: "RuntimeError; the cause is in the service log"},
         ("failed when the service started", "RuntimeError")),
        ("data/config.json cannot be read", base("damaged", "{not json"), {"LG_CONFIG_APPLIED": "{}"},
         ("data/config.json cannot be read",)),
        ("values kept, never applied (no gunicorn.conf.py)", base("never", KEPT), {},
         ("without gunicorn.conf.py",)),
        ("values kept and applied", b_ok, applied_env, None),
        ("nothing kept, nothing failed", base("empty"), {}, None),
    ]


def part1():
    import config_page as C
    for name, b, env, words in cases():
        got = C.snapshot(b, env).get("apply_problem")
        if words is None:
            ok(f"page, {name}: no warning", not got, f"got {got!r}")
        else:
            ok(f"page, {name}: the warning names the cause", bool(got) and all(w in got for w in words), f"got {got!r}")


def part2():
    import system_alerts as SA
    for name, b, env, words in cases():
        al = [a for a in SA.Alerts(b, env=env).current() if str(a.get("key", "")).startswith("config-not-applied")]
        if words is None:
            ok(f"bell, {name}: no alert", not al, f"{al!r}"[:300])
            continue
        a = al[0] if al else {}
        ok(f"bell, {name}: one alert for the administrators", len(al) == 1 and a.get("problem") is True, f"{al!r}"[:300])
        ok(f"bell, {name}: it says the kept settings are NOT in use, why, and to fix it and restart",
           "Settings kept on this page are NOT in use" in a.get("text", "") and all(w in a.get("text", "") for w in words)
           and "fix it and restart" in a.get("text", ""), a.get("text", "")[:300])
        ok(f"bell, {name}: it leads to the Configuration tab", a.get("link") == "/settings#config", a.get("link"))


def part3():
    folder = os.path.join(TMP, "conf")
    os.makedirs(folder)
    shutil.copy2(os.path.join(CODE, "gunicorn.conf.py"), folder)
    with open(os.path.join(folder, "config_page.py"), "w", encoding="utf-8") as f:
        f.write("def apply(base_dir, environ=None):\n    raise RuntimeError('made-up words QX7-not-for-the-page')\n")
    probe = ("import os, runpy, sys; runpy.run_path(sys.argv[1]); "
             "print('MARK=' + os.environ.get('LG_CONFIG_APPLY_ERROR', '(none)'))")
    env = {k: v for k, v in os.environ.items() if k not in (MARK, "LG_CONFIG_APPLIED")}
    r = subprocess.run([sys.executable, "-I", "-B", "-c", probe, os.path.join(folder, "gunicorn.conf.py")], cwd=folder,
                       env=env, capture_output=True, text=True, timeout=60)
    mark = next((ln[5:] for ln in r.stdout.splitlines() if ln.startswith("MARK=")), "(none)")
    ok("a failed apply leaves the marker for the page and the bell", r.returncode == 0 and "RuntimeError" in mark,
       f"exit {r.returncode}, marker {mark!r}")
    ok("...with the kind of error only, never its words", "QX7" not in mark, mark)
    ok("...while its words are in the journal (stderr)", "QX7" in r.stderr, r.stderr.strip()[:200])


def part4():
    js = open(os.path.join(CODE, "static", "js", "config-page.js"), encoding="utf-8").read()
    css = open(os.path.join(CODE, "static", "css", "pipeline-settings.css"), encoding="utf-8").read()
    ok("the page shows the warning when there is one", "S.apply_problem" in js
       and "Settings kept on this page are NOT in use: ${S.apply_problem}; fix it and restart." in js)
    ok("...first, before the settings", "out.unshift(warn)" in js)
    ok("...built as text, announced to screen readers", 'el("p", "cf-alert"' in js and 'setAttribute("role", "alert")' in js
       and "innerHTML" not in js)
    ok("...with its own style", ".cf-alert {" in css)


def part5():
    """Every bell link to /settings#<x> lands: x is one of the page's tabs (settings.html data-st-tab, which
    pipeline-settings.js shows) or an element of the page (it scrolls there). #configuration was neither: General."""
    import re
    tpl_dir = os.path.join(CODE, "templates")
    html = open(os.path.join(tpl_dir, "settings.html"), encoding="utf-8").read()
    for inc in re.findall(r'{%-?\s*include\s+"([^"]+)"', html):
        p = os.path.join(tpl_dir, inc)
        if os.path.exists(p):
            html += open(p, encoding="utf-8").read()
    tabs = set(re.findall(r'data-st-tab="([^"]+)"', html))
    ids = set(re.findall(r'\bid="([^"{}]+)"', html))
    src = open(os.path.join(CODE, "system_alerts.py"), encoding="utf-8").read()
    links = sorted(set(re.findall(r'/settings#([A-Za-z0-9_-]+)', src)))
    ok("the Configuration tab is #config", "config" in tabs, ", ".join(sorted(tabs)))
    bad = [x for x in links if x not in tabs and x not in ids]
    ok(f"every bell link to Settings lands on a tab or an element ({len(links)} links)", bool(links) and not bad,
       "lands nowhere: " + ", ".join(f"#{x}" for x in bad))


try:
    part("1. The Configuration page says when the kept values are NOT in use", part1)
    part("2. The administrators' bell says it too", part2)
    part("3. gunicorn.conf.py leaves the marker, kind of error only", part3)
    part("4. The page's script and style", part4)
    part("5. The bell's links to Settings land on a tab", part5)
finally:
    shutil.rmtree(TMP, ignore_errors=True)
print(f"{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
