#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The content security policy names outside sources by their exact files, never a whole site (review 2026-11-13 for
scripts; 2026-11-15 for fetches: connect-src allowed all of cdn.jsdelivr.net for one map file). The sign-in page's globe
reads its land map from Looking Glass itself, and the file is the one its integrity hash pins. No service needed.
No inline style either: style-src allows this server, the map's style sheet and a <style> with the page's nonce, and no
template, script or answer built in Python writes another one.
Run: .venv/bin/python tests/check_csp_sources.py"""
import ast, base64, glob, hashlib, os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import comment_strip  # noqa: E402
import neutral  # noqa: E402
import security  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond: fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{info}]" if info else ""), flush=True)


# hosts that serve anyone's files: allowed only with a path to one file or one folder of a named version
OPEN_CDNS = ("cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "esm.sh", "raw.githubusercontent.com")
policy = {d.split()[0]: d.split()[1:] for d in (x.strip() for x in security.CSP.split(";")) if d}
print("Outside sources")
for directive in ("script-src", "connect-src", "img-src", "style-src", "font-src"):
    whole = [s for s in policy.get(directive, []) if any(re.fullmatch(rf"https://{re.escape(c)}/?", s) for c in OPEN_CDNS)]
    ok(f"{directive}: no whole public CDN", not whole, " ".join(whole))
ok("connect-src: jsdelivr is gone", not any("jsdelivr" in s for s in policy.get("connect-src", [])))

print("Inline styles")
for name, text in (("signed in (security.CSP)", security.CSP), ("before sign-in (neutral.PRE_SIGNIN_CSP)", neutral.PRE_SIGNIN_CSP)):
    styles = next((d.split()[1:] for d in text.split(";") if d.split()[:1] == ["style-src"]), [])
    ok(f"{name}: style-src has the page's nonce and never 'unsafe-inline'",
       "'nonce-{nonce}'" in styles and "unsafe-inline" not in text, " ".join(styles))
# what the policy blocks: a style attribute, a <style> without the nonce, and the same made by a script
# (element.style.x = ... is not blocked; cssText is not used either: MDN lists it as blocked)
INLINE = re.compile(r"""<style\b(?![^>]*\bnonce=)|[\s"'`]style\s*=\s*\\?["'`{$]|\.cssText\b"""
                    r"""|createElement\(\s*["']style|setAttribute\(\s*["']style""", re.I)


def page_text(path):
    # what the file can put in a page: its comments left out, and of Python only the texts that are not documentation
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    if path.endswith(".html"):
        return re.sub(r"\{#.*?#\}", "", src, flags=re.S)
    if path.endswith(".js"):
        return comment_strip.strip_js(src)
    tree = ast.parse(src)
    notes = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    return "\n".join(n.value for n in ast.walk(tree)
                     if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in notes)


pages = sorted(p for part in ("templates/*.html", "static/js/*.js", "*.py") for p in glob.glob(os.path.join(ROOT, part)))
inline = [f"{os.path.relpath(p, ROOT)}: {m.group(0)}" for p in pages for m in INLINE.finditer(page_text(p))]
ok(f"no inline style in any template, script or answer ({len(pages)} files; static/js/vendor is not ours)",
   len(pages) > 200 and not inline, "; ".join(inline))
PLANTED = ('<p style="color:red">', "<p style='x'>", "<style>p{}</style>", 'e.style.cssText = "x"', 'createElement("style")',
           'setAttribute("style", x)')
FINE = ('<style nonce="{{ csp_nonce }}">', 'e.style.color = "red"', "Object.assign(e.style, { top: 0 })", 'rel="stylesheet"', '<path fill="none">')
ok("…a planted one of each kind is found, what the policy allows is not",
   all(INLINE.search(x) for x in PLANTED) and not any(INLINE.search(x) for x in FINE))

print("The sign-in globe's land map (the page file that ships: the held copy in $LG_HELD_DIR when there is one)")
sys.path.insert(0, os.path.join(ROOT, "tests"))
import page_harness as PH  # noqa: E402
js = PH.page_src("auth-bg.js")
url = re.search(r'LAND_URL\s*=\s*"([^"]+)"', js)
sri = re.search(r'LAND_SRI\s*=\s*"sha384-([^"]+)"', js)
ok("auth-bg.js reads it from Looking Glass itself", url and url.group(1).startswith("/static/"), url and url.group(1))
path = os.path.join(ROOT, url.group(1).lstrip("/")) if url else ""
ok("the file is there", path and os.path.isfile(path))
got = None
if path and os.path.isfile(path):
    with open(path, "rb") as fh:
        got = base64.b64encode(hashlib.sha384(fh.read()).digest()).decode()
# no LAND_SRI, or no file: this row fails too (before, it was not run at all)
ok("it is the file the integrity hash pins (LAND_SRI)", bool(sri) and got is not None and got == sri.group(1),
   "no LAND_SRI in auth-bg.js" if not sri else got)

print("The sign-in globe marks countries all over the world (the user, 2026-11-20: a global tool, not one country)")
ok("no single fixed country to aim at", "const HUB =" not in js and "ll(7.9, -1.0)" not in js)
# node runs the globe's own hub picking on its own cities, turned through a whole day, twenty times
bare = re.sub(r";[ \t]+//[^\n]*$", ";", js, flags=re.M)           # a one-line const with a comment after it, as one line
R, raw = PH.run(PH.extract(bare, ["TAU", "ll", "yaw", "rot", "SOURCES", "HUB_COUNT", "hubs", "near", "pickHub", "keepHubs", "liveHubs", "facing"]) + r"""
const reduce = false; const seen = new Set(); let counts = [], apart = true, twice = false;
for (let run = 0; run < 20; run++) {
  hubs.length = 0;
  for (let step = 0; step < 48; step++) {
    yaw = step * TAU / 48; keepHubs(step * 7000);
    const live = liveHubs(); counts.push(live.length);
    if (new Set(live).size !== live.length) twice = true;
    for (let a = 0; a < live.length; a++) for (let b = a + 1; b < live.length; b++) if (near(live[a], live[b])) apart = false;
    for (const v of live) seen.add(SOURCES.indexOf(v));
  }
}
console.log(JSON.stringify({ max: Math.max(...counts), three: counts.filter((n) => n === 3).length, steps: counts.length, apart, twice, seen: seen.size, all: SOURCES.length }));
""") if PH.NODE else (None, "no node")
if PH.NODE:
    R = R or {}
    ok("three countries marked at a time (never more), most of the time all three", R.get("max") == 3 and R.get("three", 0) > R.get("steps", 1) // 2,
       str(R) if R else raw[-300:])
    ok("...never the same city twice, never two close together", R.get("apart") is True and R.get("twice") is False, str(R))
    ok("...picked at random: over a day's turn the marks move round most of the cities", R.get("seen", 0) >= R.get("all", 99) * 3 // 4, str(R))
else:
    PH.no_node(ok, "node runs the sign-in globe's own hub picking")
cities = [(float(a), float(b)) for a, b in re.findall(r"\[(-?\d+(?:\.\d+)?), (-?\d+(?:\.\d+)?)\]", js.split("const SOURCES", 1)[1].split(".map(", 1)[0])]
regions = {"the Americas": any(lon < -30 for _lat, lon in cities), "Europe": any(lat > 35 and -30 < lon < 45 for lat, lon in cities),
           "Africa": any(-35 < lat < 35 and -20 < lon < 52 for lat, lon in cities), "Asia": any(lat > 0 and lon > 60 for lat, lon in cities),
           "Oceania": any(lat < -10 and lon > 110 for lat, lon in cities)}
ok("the marked cities come from every inhabited continent", len(cities) >= 15 and all(regions.values()),
   f"{len(cities)} cities; missing: {[k for k, v in regions.items() if not v]}")
ok("…never the installation's own country (the page says nothing about the installation before sign-in)",
   not re.search(r"COUNTRY|data-country|dataset\.country", js))

print("The check that opens every page")
own = subprocess.run([sys.executable, "-B", os.path.join(ROOT, "tests", "browser_checks.py"), "--layout-keys"], capture_output=True, text=True, timeout=60)
bad = [ln.strip() for ln in own.stdout.splitlines() if ln.startswith("  FAIL")]
ok("its own rules hold: it collects what the policy refuses, and a planted inline style fails it", own.returncode == 0 and "9. anything" in own.stdout,
   " | ".join(bad) or own.stderr[-200:])

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
