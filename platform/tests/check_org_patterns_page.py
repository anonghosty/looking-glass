#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The Organisational patterns card (P2 front end of hostpat.py), read from the files (the held copies when there
are some, LG_HELD_DIR/<name>.new):
1. where it is: templates/_patterns_card.html, included on the Definitions page inside its "definitions" permission
   block and on Unusual activity (analysts); both pages load static/js/org-patterns.js and static/css/org-patterns.css;
2. what it asks: only /api/intel/patterns (one pattern, its analysts' host table, the asks), /api/networks,
   /api/kb/services; nothing that writes; every download through the route with download=1 (logged), then saveBlob;
3. what it draws: an address only in the analysts' parts (the host table, its CSV, the analysts' shared list), each
   reached only when the answer says analyst; no other address field read (top_ports, possibly_shared, leads, items_of,
   asn_of, ticked, a pattern's hosts list); a day's hosts are only counted; text only as text (no innerHTML);
   the tabs: asks, patterns, known patterns, shared addresses, cross-organisation (analysts only); no Today card (lgolink3b: removed with /api/mgmt/asks);
4. CSP: no inline script, no style or on...= attribute in the card, no style set from the script, no eval;
5. its tutorial steps (/definitions, /unusual), its glossary entry, its documentation (USER_GUIDE, TECHNICAL_REFERENCE,
   both copies) and its two checks in run_all_checks.sh; no em dash in its files.
DB-free. Run from the platform's folder: .venv/bin/python tests/check_org_patterns_page.py"""
import os
import re
import sys

PF = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELD = os.environ.get("LG_HELD_DIR", "")
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:400]}]" if info != "" and not cond else ""), flush=True)


def read(rel):
    held = os.path.join(HELD, os.path.basename(rel) + ".new") if HELD else ""
    path = held if held and os.path.isfile(held) else os.path.join(PF, rel)
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def gdoc(rel):
    """Where a guide is read: as named in the maintainer's copy (docs/X, tools/release_root/docs/X); in a release,
    which ships no docs/ in platform/ and no tools/release_root, the one shipped copy at ../docs/X (make_release.py
    relocates every guide there). Nothing found: the name as given, so the check reading it FAILS (never a skip).
    The one shared function: tests/lg_guides.py."""
    sys.path.insert(0, os.path.join(PF, "tests"))
    import lg_guides
    return lg_guides.guide(PF, rel)


CARD, JS, CSS = read("templates/_patterns_card.html"), read("static/js/org-patterns.js"), read("static/css/org-patterns.css")
DEFS, UNU = read("templates/definitions.html"), read("templates/unusual.html")

print("1. Where it is")
ok("the card, its script and its styles exist", bool(CARD and JS and CSS), [bool(CARD), bool(JS), bool(CSS)])
ok("the card is #cardPat, hidden until the route answers", re.search(r'<section[^>]*id="cardPat"[^>]*\bhidden\b', CARD) is not None)
m = re.search(r'{%\s*if\s+"definitions"\s+in\s+lg_perms\s*%}(.*?){%\s*endif\s*%}', DEFS, re.S)
ok("Definitions page: included inside the \"definitions\" permission block", bool(m) and '{% include "_patterns_card.html" %}' in m.group(1))
ok("...and only there on that page", DEFS.count("_patterns_card.html") == 1)
ok("Unusual activity (analysts): included", '{% include "_patterns_card.html" %}' in UNU)
for name, t in (("Definitions", DEFS), ("Unusual activity", UNU)):
    ok(f"{name}: loads js/org-patterns.js after js/loader.js, and css/org-patterns.css",
       "filename='js/org-patterns.js'" in t and "filename='css/org-patterns.css'" in t
       and t.find("js/loader.js") < t.find("js/org-patterns.js"))
ok("the script mounts only where the card is", 'if (!card) return;' in JS and 'getElementById(id)' in JS and '$("cardPat")' in JS)

print("\n2. What it asks")
code = re.sub(r"/\*.*?\*/", "", JS, flags=re.S)
code = "\n".join(re.sub(r"(^|\s)//.*$", "", ln) for ln in code.splitlines())
urls = sorted(set(re.findall(r"""(?:get|fetch)\(\s*[`"'](/[^`"'?$]*)""", code)))
ok("it asks only the patterns routes, the network registry and the services list",
   urls and set(urls) <= {"/api/intel/patterns", "/api/intel/patterns/", "/api/intel/patterns/asks", "/api/networks", "/api/kb/services"}, urls)
ok("...the analysts' host table by its own route, with the ticks and the network filter",
   "`/api/intel/patterns/${encodeURIComponent(o.row.code || o.row.id)}/hosts?" in code and "asn=${encodeURIComponent(o.asn)}" in code)
ok("...the host table asked only when the answer says analyst",
   re.search(r"if \(analyst && HOSTS_PAGE\) \{\s*try \{ const h = await get\(hostsUrl\(o\)\)", code) is not None)
ok("every download through its route with download=1, then saved (LGLoader.fetchForFile, saveBlob)",
   "`${url}${sep}download=1`" in code and "L.saveBlob(blob, file)" in code and code.count("download(") >= 4)
ok("...one pattern by its code or id, ticks as repeated tick= (encoded)",
   "`/api/intel/patterns/${encodeURIComponent(o.row.code || o.row.id)}" in code and "`tick=${encodeURIComponent(t)}`" in code)
ok("nothing that writes (no POST, no CSRF header)", not re.search(r"method:\s*[\"']POST|X-CSRF-Token", code))

print("\n3. What it draws")
bad = re.findall(r"\.(top_ports|possibly_shared|leads|items_of|asn_of|ticked|operator)\b", code)
ok("no other address field of the analysts' answer is read", not bad, bad)


def owner(pos):
    """The named function a place in the script belongs to (the nearest "function NAME(" before it)."""
    names = [(m.start(), m.group(1)) for m in re.finditer(r"function (\w+)\(", code) if m.start() < pos]
    return names[-1][1] if names else ""


ip_in = sorted({owner(m.start()) for m in re.finditer(r"\.ip\b", code)})
ok("an address (.ip) is read only in the analysts' parts: hostTable, hostsCsv, drawShared", ip_in and set(ip_in) <= {"hostTable", "hostsCsv", "drawShared"}, ip_in)
ok("...drawShared lists addresses only from the analysts' answer", "const list = analyst ? ((data.result || {}).shared || []) : null;" in code)
ok("...and hostTable is drawn only for analysts", "if (analyst && HOSTS_PAGE) box.append(hostTable(o));" in code)
hosts = [ln.strip() for ln in code.splitlines() if re.search(r"\b(p|j|res|row|o\.row)\.hosts\b|\.hosts\s*[\[.]", ln)]
ok("\".hosts\" never a pattern's host list (only counts: a network's, an ask's)", not hosts, hosts)
# lgolink3 (the confirmed spec): the Cross-organisation tab for researchers too
ok("the tabs: asks, patterns, known, shared, cross-organisation (every role that sees the card)",
   all(f'data-pat="{k}"' in CARD for k in ("asks", "patterns", "known", "shared", "cross")) and '$g("patCrossTab").hidden = false;' in code
   and not re.search(r'id="patCrossTab"[^>]*\bhidden\b', CARD))
ok("the Growing / New / Known label from the asks file's trend", 'growing: ["Growing", "warn"]' in code and "asks.trend" in code)

print("\n3b. Every tab works like the Organisational one (lgolink, the user 2026-12-09)")


def fn(name):
    """the body of one function of the script (to the next top-level function)"""
    i = code.find(f"function {name}(")
    j = code.find("\n  function ", i + 1)
    return code[i:j if j > 0 else len(code)] if i >= 0 else ""


cb = fn("codeBtn")
ok("a pattern's code is a real button (type=button) that opens the pattern, labelled \"Open the pattern <code>\"",
   'el("button", "op-code op-codelink mono", r.xo || r.code)' in cb and 'b.type = "button";' in cb   # a cross row: its LG-XO (lgolink3)
   and 'b.addEventListener("click", () => showPattern(r));' in cb and 'b.setAttribute("aria-label", `Open the pattern ${r.xo || r.code}`);' in cb, cb[:200])
ok("...used in the pattern rows and the asks / known rows", "codeBtn(r)" in fn("issuesCell") and "codeBtn(r)" in fn("askRow"))
ro = fn("rowOpens")
ok("a click on a row opens its pattern, not when the click is on a control of the row",
   'e.target.closest("input, button, a, select, label")' in ro and "showPattern(r)" in ro
   and "rowOpens(tr, r);" in fn("drawList") and "rowOpens(tr, r);" in fn("askRow"))
ok("each row has its \"Open the pattern\" action; a row without a pattern has it disabled with the reason as its title",
   "tr.append(openCell(r, r.code));" in fn("drawList") and "tr.append(openCell(r, name, why));" in fn("askRow")
   # lgolink3d: an analyst's abnormal row opens its combination in the analysis window (r null without it: disabled)
   and "tr.append(openCell(r, `abnormal issue count ${i + 1}`, ABN_WHY));" in fn("drawShared")
   and "b.disabled = true; b.title = why || NO_ROUTE;" in fn("openCell"))
ok("analysts: a tick box per row on every tab (patterns, cross, asks, known, the abnormal issue counts)",
   "if (analyst) tr.append(tickCell(" in fn("drawList") and "if (analyst) tr.append(tickCell(" in fn("askRow")
   and "const tc = tickCell(`s|${i}`" in fn("drawShared") and "tr.append(tc);" in fn("drawShared") and 'cb.type = "checkbox";' in fn("tickCell"))
ok("the selection bar above the tables: Select all, N selected, Open the pattern, Make analyst code, Clear",
   all(f'id="{x}"' in CARD for x in ("patSelBar", "patSelAll", "patSelN", "patSelOpen", "patSelAcode", "patSelClear"))
   and CARD.find('id="patSelBar"') < CARD.find('id="patListWrap"') and "bar.hidden = !analyst;" in fn("syncBar"))
ok("...Make analyst code only through the pattern's drill-down (pattern-acode.js's button), never its own request",
   '$g("patDrill").querySelector(".op-acode button")' in code and code.count('fetch(') == 1)
ok("...abnormal issue count rows: their infection combination opens (lgolink3d, the lead: \"An Abnormal row opens its whole "
   "infection combination\"); their own Make analyst code slot for ticked rows (pairroute part 2)",
   "{ id: s.combination, code: s.combination, keys, nets: [], abn: true }" in fn("drawShared")
   and "{ r, asn: \"\", why: ABN_WHY }" in fn("drawShared") and 'new CustomEvent("lg:abnormal-rows"' in fn("drawShared"))
# pairroute's PAGE_PATCH (67a5ffc7), applied here: the pair's host route by its key, the abnormal rows by their
# places only, the pattern POST body byte for byte as before
ACJ = read("static/js/pattern-acode.js")
ok("a pair without a code: its host route by the row's key (encoded), its CSV under a fixed name",
   "`/api/intel/pattern-pairs/hosts?${[`key=${encodeURIComponent(o.row.key)}`" in code and '"looking-glass-asks-pair-hosts.csv"' in code
   and '["pattern", "infection_cve", "kev"].includes(a.kind)' in fn("askRow"))
ok("the abnormal rows' event: indexes and the digest only, never an address",
   'chosen: () => [...sb.querySelectorAll("input.op-abn:checked")].map((x) => Number(x.value))' in fn("drawShared")
   and 'box.value = String(i);' in fn("drawShared") and not re.search(r"\.ip\b", ACJ))
# lgolink3d: the three bodies written once with their shared words (said); the analysis window adds its section only
ok("pattern-acode.js: a pair, the abnormal rows, and the pattern body unchanged (plus the window's section)",
   "if (!d.slot || !(d.code || d.pair)) return;" in ACJ and 'card.addEventListener("lg:abnormal-rows"' in ACJ
   and 'const said = { title: t.value.trim(), text: n.value.trim(), to: toR ? toR.value() : "" };' in ACJ
   and "{ pattern: a.pattern, ticks: a.ticks, asn: a.asn, ...said }" in ACJ
   and "{ abnormal: a.abnormal, digest: a.digest, ...said }" in ACJ and "{ pair: a.pair, asn: a.asn, ...said }" in ACJ
   and "if (a.section) body.section = a.section;" in ACJ and "body: JSON.stringify(body) });" in ACJ)
ok("the cross tab is the Organisational table (no second table), every network as a chip",
   'cross: "patListWrap"' in code and "patCross\"" not in CARD and "drawCross" not in code
   and 'const SHOW = tab === "cross" ? Infinity : 4;' in code)
# lgolink3 (the confirmed spec): the Issues column is the kind chips, an issue by its readable report title
ok("no \"In report \" before issue names in the tables; the CSV keeps itemText (unchanged)",
   "kindChips(r)" in fn("issuesCell") and "repTitles[x] || x" in fn("kindChips") and "In report" not in fn("kindChips")
   and "map(shortLabel)" in fn("askRow")
   and "r.keys.map(csvItem).join(\"; \")" in fn("listCsv") and "const csvItem = (k) => (isKev(k) ? `${itemText(k)} (KEV)` : itemText(k));" in code)
ok("indicators still counting: \"counting…\", asked again from 5 s, backing off (at most 10 tries), not a stuck 0",
   'asks.indicators_ready === false' in fn("drawKinds") and '"counting…"' in fn("drawKinds") and "refetchAsks();" in fn("drawKinds")
   # lgolink3d (the lead on live: polled about every 6 s, redrawn every time): backing off, at most 10 tries, an
   # unchanged answer draws nothing, a changed one redraws only the asks (redrawAsks), never the whole card
   and "}, asksDelay(asksTries));" in fn("refetchAsks") and "asksTries >= 10" in fn("refetchAsks")
   and "if (sig === asksSig)" in fn("refetchAsks") and "redrawAsks();" in fn("refetchAsks") and "render(" not in fn("refetchAsks")
   and ":hover" in fn("redrawAsks") and "render(" not in fn("redrawAsks"))
neg = fn("refetchAsks").replace("redrawAsks();", "render(false);")
ok("NEGATIVE: a refetch that redraws the whole card (live's render(false)) is caught", "render(" in neg)
# lgolink3d (the lead on live: "Accessible HTTP" and three more chips twice on the Cross tab): one chip per readable
# name, matching every key behind it (the IPv6 twins: scan6_http, device_id6, ...); NEGATIVE: one chip per key
chip = fn("drawFilter")
ok("the filter chips: one per kind and readable name (chipOf), a chip matches any of its keys (chipKeys), ticks kept per chip",
   "const chipOf = (k) => `${kindRank(k)}|${shortItem(k)}`;" in code and "fkeysOf(r).some((k) => (chipKeys.get(c)" in code
   and "xs.findIndex((y) => chipOf(y) === chipOf(k)) === i" in chip and "filt.add(c)" in chip)
# lgolink3d (the lead on live: one slow item held the window on "Gathering…" over a minute): each item drawn as it
# arrives, a slow one said so on its own line; NEGATIVE: live's Promise.all over the items is caught
IJ = read("static/js/intel.js")
opn = IJ[IJ.find("async function openPattern("):IJ.find("function drawPattern(")]
each = lambda s: "Promise.all" not in s and "ITEM_SLOW_MS" in s and "redraw()" in s and "drawPattern(code, o, j, keys, parts, across, gen);" in s  # noqa: E731
ok("the pattern window: each item drawn as it arrives, a per-item slow line, never all awaited together", each(opn))
ok("NEGATIVE: the items awaited together (live's Promise.all) are caught", not each(opn + "parts = await Promise.all(keys.map((k) => get(o.intelUrl(k))));"))
# svcwarm4's contract: both page scripts poll with X-LG-Poll: 1 and never hand a 202 {working} body on as data
ok("202 being worked out: intel.js and org-patterns.js send X-LG-Poll: 1, ask again after retry_after, a working body never returned",
   all('"X-LG-Poll": "1"' in s and "retry_after" in s and "continue;" in s for s in (IJ, code)))
one_per_key = chip.replace(".filter((k, i, xs) => xs.findIndex((y) => chipOf(y) === chipOf(k)) === i)", "").replace("filt.add(c)", "filt.add(k)")
ok("NEGATIVE: live's chips (one per key, the twins twice) are caught", not ("xs.findIndex((y) => chipOf(y) === chipOf(k)) === i" in one_per_key and "filt.add(c)" in one_per_key))
ok("the code button's style: pointer, underline, a focus ring; the tick column and the bar",
   "button.op-codelink" in CSS and "button.op-codelink:focus-visible" in CSS and ".op-selbar" in CSS and "td.op-tick" in CSS)

print("\n3c. Never the analysts' host table on Definitions (the user, 2026-12-09: by page, every role)")
ok("only Unusual activity marks the card as the host table's page (pat_hosts); Definitions does not",
   '{% with pat_hosts=True %}{% include "_patterns_card.html" %}{% endwith %}' in UNU and "pat_hosts" not in DEFS
   and '{% if pat_hosts %} data-hosts="1"{% endif %}' in CARD)
ok("the script reads the page's mark; the host route and the host table only on that page",
   'const HOSTS_PAGE = !!card && card.dataset.hosts === "1";' in code and "if (analyst && HOSTS_PAGE) {" in fn("fetchDrill")
   and "if (analyst && HOSTS_PAGE) box.append(hostTable(o));" in fn("drawDrill")
   and code.count("get(hostsUrl(o))") == 1 and code.count("box.append(hostTable(o))") == 2
   and code.count("if (analyst && HOSTS_PAGE) box.append(hostTable(o));") == 2)
ok("...elsewhere every patterns request asks the researcher's view (?view=researcher)",
   'get(pv("/api/intel/patterns"), (what) =>' in code and 'get(pv("/api/intel/patterns/asks"))' in code
   and "const drillUrl = (o) => pv(" in code and 'const url = pv(tab === "asks"' in code)
HP, HM = read("hostpat.py"), read("hostpat_more.py")
ok("the routes: ?view=researcher only narrows (hostpat.py full_view; the asks route the same)",
   # four uses, the definition not counted (2026-12-11: demo_refused's use made the old count of 4 with the def wrong
   # already in rel1210h; every use reads the same narrowing function)
   'return analyst() and request.args.get("view") != "researcher"' in HP
   and HP.count("full_view()") - HP.count("def full_view()") == 4
   and 'asks_answer("analyst" if analyst() and request.args.get("view") != "researcher" else "researcher")' in HM)

print("\n3d. \"Abnormal issue count\" (the Architect, 2026-12-09, word for word)")
# lgolink3c (the user: "ten it should start from 5 infections"; the lead: "Accept Abnormal from 5+ names")
# lgolink3c E4: the cut-off is the day's HOSTPAT_SHARED_NAMES (${names}), never fixed text
ONE = ("One address with ${names} or more infection names, seen most of the day from changing source ports. Often many devices "
       "behind one address (a carrier, a campus); not proven.")
ok("the tab, the badge and the one-line note (and the reason it is kept out of the patterns)",
   "<span>Abnormal issue counts</span>" in CARD and '"Abnormal issue count")' in code
   and ONE.replace("Often many devices ", "Often many devices `\n      + \"") in JS and "Kept out of the patterns: listed here on its own." in JS)
DET = read("hostpat_detect.py")
ok("...its figures are the settings' defaults (5 names, 12 hours of 24, 80% of events)",
   '"shared_names": _env_num("HOSTPAT_SHARED_NAMES", 5,' in DET and '"shared_hours": _env_num("HOSTPAT_SHARED_HOURS", 12,' in DET
   and '"shared_port_share": _env_num("HOSTPAT_SHARED_PORT_SHARE", 0.8,' in DET)
ok("hostpat_detect.SHARED_WORDS: \"may belong\", not stated as fact",
   "The infections listed may belong to different devices " in DET and "listed belong to different" not in DET)
HMORE = read("hostpat_more.py")
ok("the host label: \"Abnormal issue count\" / \"Raised issue count\"",
   'return "Abnormal issue count" if ip in c["shared"] else "Raised issue count" if ip in c["possible"] else None' in HMORE
   and 'row["label"] = "Raised issue count"' in HMORE)


def visible_text(rel, src):
    """the text a person can see or be sent: Jinja comments, JS/CSS comments and Python comments/docstrings out"""
    if rel.endswith(".html"):
        return re.sub(r"\{#.*?#\}", "", src, flags=re.S)
    if rel.endswith(".js"):
        s = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        return "\n".join(re.sub(r"(^|\s)//.*$", "", ln) for ln in s.splitlines())
    if rel.endswith(".py"):                                # string literals only, docstrings out
        import ast
        out = []
        tree = ast.parse(src)
        docs = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef))
                and n.body and isinstance(n.body[0], ast.Expr) and isinstance(getattr(n.body[0], "value", None), ast.Constant)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                out.append(n.value)
        return "\n".join(out)
    return src


# lgolink3c: the WHOLE tree (tests/check_renamed_labels.py: every page, guide, glossary, tour, unit description and
# sent text; internal ids only on its own allow-list, each with its reason); no "not scanned" list any more
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_renamed_labels as _ren  # noqa: E402
left = _ren.hits(PF)
ok("no user-visible \"Shared address\" or \"Possibly shared\" anywhere in the tree (check_renamed_labels.hits)", not left, left)
# lgolink3b (the user, 2026-12-09: "this shouldnt be on overview"; management gets NO Looking Glass asks)
ok("the Today card is gone: no _asks_today.html, no asks-today.js, no /api/mgmt/asks route",
   not read("templates/_asks_today.html") and not read("static/js/asks-today.js")
   and '@app.route("/api/mgmt/asks")' not in read("hostpat_more.py"))
ok("the asks tab stays on the research and TI analyst pages (the patterns card's asks tab)",
   'data-pat="asks"' in CARD and '_patterns_card.html' in read("templates/definitions.html") and '_patterns_card.html' in read("templates/unusual.html"))
ok("a day's hosts come as their number", "const perDay = (j) => (analyst ? j.days : j.per_day) || {};" in code and "[latest(j)] || 0" in code)
ok("text only as text: no innerHTML, outerHTML or insertAdjacentHTML", not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write", code))
ok("a researcher's counts are shown as the server sent them (its words kept, no arithmetic on them)",
   'const count = (v) => (typeof v === "number" ? fmt(v) : String(' in code)
ok("Network names \"Name (AS number)\"", "`${netNames[a]} (AS${a})`" in code)

print("\n4. CSP")
ok("the card has no inline script, style= or on...= attribute",
   not re.search(r"<script|\sstyle\s*=|\son[a-z]+\s*=", CARD, re.I), re.findall(r"<script|\sstyle\s*=|\son[a-z]+\s*=", CARD, re.I))
ok("the script sets no style and runs no text as code",
   not re.search(r"\.style\b|setAttribute\(\s*[\"']style|cssText|\beval\(|new Function|setTimeout\(\s*[\"'`]", code))
ok("no outside address in the card's files", not re.search(r"https?://", CARD + code + CSS))

print("\n5. Tutorial, glossary, docs, checks")
tour = read("static/js/tour.js")
for pg in ("/definitions", "/unusual"):
    blk = re.search(rf'"{re.escape(pg)}": \[(.*?)\n    \],', tour, re.S)
    ok(f"tutorial step #cardPat on {pg}", bool(blk) and '["#cardPat", "Organisational patterns"' in blk.group(1))
gl = read("static/js/glossary.js")
ok("glossary: org_pattern, shared_address and org_pattern_ticks", all(f'key: "{k}"' in gl for k in ("org_pattern", "shared_address", "org_pattern_ticks")))
# the maintainer's two copies each; in a release both names lead to its one shipped copy (../docs/), read once
for rel in sorted({gdoc(r) for r in ("docs/USER_GUIDE.md", "tools/release_root/docs/USER_GUIDE.md")}):
    t = read(rel)
    ok(f"{rel}: where the card is", "**Where you see them.** The **Organisational patterns** card" in t and "**Open the pattern**" in t)
for rel in sorted({gdoc(r) for r in ("docs/TECHNICAL_REFERENCE.md", "tools/release_root/docs/TECHNICAL_REFERENCE.md")}):
    t = read(rel)
    ok(f"{rel}: the card's files and checks", "`static/js/org-patterns.js`" in t and "tests/check_org_patterns_browser.py" in t)
runner = read("tests/run_all_checks.sh")
ok("run_all_checks.sh runs both checks", "tests/check_org_patterns_page.py" in runner and "tests/check_org_patterns_browser.py" in runner)
new_text = CARD + JS + CSS + read("tests/check_org_patterns_browser.py")
new_text += "".join(re.findall(r"\*\*Where you see them\.\*\*.*?(?=\n## |\Z)", read(gdoc("docs/USER_GUIDE.md")), re.S))
new_text += "".join(re.findall(r"The page side is one card.*?\n", read(gdoc("docs/TECHNICAL_REFERENCE.md"))))
new_text += "".join(re.findall(r'key: "org_pattern_ticks".*?\n', gl)) + "".join(re.findall(r'\["#cardPat".*?\n', tour))
ok("no em dash in the card's files, its docs, glossary and tutorial text", chr(0x2014) not in new_text)

print(f"\n{checks - len(fails)}/{checks} organisational patterns card checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
