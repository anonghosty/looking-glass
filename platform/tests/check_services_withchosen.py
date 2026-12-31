#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Services page filters (static/js/services.js; the held copy $LG_HELD_DIR/services.js.new when there is one): node
runs the page's own withChosen, chips and checklist on made-up facets. A value the person chose stays in its menu even
when the new facets (after another filter changed) no longer have it: listed with 0, shown as chosen, so it can be seen
and taken off; once taken off it is gone. A value the facets do have is listed once (a number and its text are the same
value), with its own count. Run: .venv/bin/python tests/check_services_withchosen.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info and not cond else ""))


if not H.NODE:
    print("SKIPPED: no node to run the page with"); sys.exit(77)

JS = H.extract(H.page_src("services.js"), ["el", "withChosen", "inOrder", "chips", "checklist", "select", "buildFilters"]) + r"""
const shownOrder = new Map(); let overFilters = false, held = false;
let changed = 0; const filtersChanged = () => { changed++; };
const fmt = (n) => Number(n || 0).toLocaleString("en-US");
const attachTip = () => {}; const defOf = () => null; const tipLine = (x) => x;
const state = { filters: { family: new Set(["Made-up family B"]), service: new Set(["Made-up report Z", "Made-up report A"]), issue: new Set(["443"]) } };
const R = {};
R.rows = withChosen([{ value: "Made-up family A", label: "Made-up family A", count: 12 }], "family");
R.none = withChosen([{ value: "Made-up family A", label: "Made-up family A", count: 12 }, { value: "Made-up family B", label: "Made-up family B", count: 3 }], "family");
R.num = withChosen([{ value: 443, label: "443", count: 7 }], "issue");
R.untouched = withChosen([{ value: "x", label: "x", count: 1 }], "family") && [...state.filters.family];
const box = document.createElement("div");
chips(box, "family", [{ value: "Made-up family A", label: "Made-up family A", count: 12 }], () => "#000");
R.chips = box.children.map((b) => [lines(b).join(" | "), b.getAttribute("aria-pressed")]);
box.children.find((b) => b.dataset.fv === "Made-up family B").click();
R.after = { changed, chosen: [...state.filters.family] };
chips(box, "family", [{ value: "Made-up family A", label: "Made-up family A", count: 12 }], () => "#000");
R.gone = box.children.map((b) => b.dataset.fv);
const ul = document.createElement("ul");
checklist(ul, "service", [{ value: "Made-up report A", label: "Made-up report A", count: 5 }], "", () => "#000");
R.list = ul.children.map((li) => [lines(li).join(" | "), li.querySelector("input").checked]);
checklist(ul, "service", [{ value: "Made-up report A", label: "Made-up report A", count: 5 }], "report z", () => "#000");
R.search = ul.children.map((li) => lines(li).join(" | "));
checklist(ul, "service", [], "nothing like it", () => "#000");
R.empty = lines(ul);
// a ticked report: the list by the hosts it shares, as the answer gives it (services_api.shared_rows)
const parts = {}, $ = (id) => (parts[id] ??= Object.assign(document.createElement("div"), { value: "" }));
const titleCase = (x) => x, famColor = () => "#000", sevColor = () => "#000", valueLabel = (k, v) => v, industryMenu = () => null;
const row = (value, count) => ({ value, label: value, count });
const none = { severity: [], issue: [], region: [], city: [], network: [], port: [], vendor: [], device_type: [] };
shownOrder.clear();
state.filters = { family: new Set(), service: new Set(["Report A"]), severity: new Set(), issue: new Set(), cross: false };
state.svcFamily = new Map();
const names = () => $("fService").children.map((li) => [lines(li).join(" | "), li.classList.contains("f-zero")]);
const day = [{ label: "Report A", rows: 900 }, { label: "Report B", rows: 800 }, { label: "Report C", rows: 700 }];
state.facets = { filtered: true, by_host: ["service"], reports: day, facets: { ...none, family: [row("F", 9)], service: [row("Report A", 5), row("Report C", 2), row("Report B", 0)] } };
buildFilters();
R.shared = { rows: names(), head: $("srcCount").textContent, fam: $("famCount").textContent, button: [$("btnOthers").hidden, $("btnOthers").textContent] };
overFilters = true;
state.facets.facets.service = [row("Report B", 4), row("Report A", 3), row("Report C", 1)];
buildFilters(); R.held = names().map((x) => x[0]);
state.filters.service.add("Report C"); buildFilters(); R.two = $("srcCount").textContent; state.filters.service.delete("Report C");
overFilters = false; buildFilters(); R.left = names().map((x) => x[0]);
state.filters.cross = true; buildFilters(); R.cross = $("btnOthers").hidden;
state.filters.cross = false; state.filters.service.clear(); state.facets = { filtered: false, by_host: [], reports: day, facets: { ...none, family: [row("F", 9)], service: [] } };
buildFilters(); R.plain = { rows: names().map((x) => x[0]), head: $("srcCount").textContent, button: $("btnOthers").hidden };
console.log(JSON.stringify(R));
"""
R, raw = H.run(JS)
R = R or {}
ok("the page's filter functions run", bool(R), raw[-400:])
ok("a chosen value the new facets lack stays listed, with 0", R.get("rows") == [{"value": "Made-up family A", "label": "Made-up family A", "count": 12},
   {"value": "Made-up family B", "label": "Made-up family B", "count": 0}], R.get("rows"))
ok("...one the facets have is listed once, with its own count", R.get("none") == [{"value": "Made-up family A", "label": "Made-up family A", "count": 12},
   {"value": "Made-up family B", "label": "Made-up family B", "count": 3}], R.get("none"))
ok("...a number and its text are the same value (listed once)", R.get("num") == [{"value": 443, "label": "443", "count": 7}], R.get("num"))
ok("...and listing it changes nothing that was chosen", R.get("untouched") == ["Made-up family B"], R.get("untouched"))
ok("the chips show it as chosen, with 0", R.get("chips") == [["Made-up family A | 12", "false"], ["Made-up family B | 0", "true"]], R.get("chips"))
ok("...so it can be taken off (the filters change)", R.get("after") == {"changed": 1, "chosen": []}, R.get("after"))
ok("...and once taken off it is no longer listed", R.get("gone") == ["Made-up family A"], R.get("gone"))
ok("the report checklist keeps both chosen reports, ticked, the missing one with 0",
   R.get("list") == [["Made-up report A | 5", True], ["Made-up report Z | 0", True]], R.get("list"))
ok("...its search finds a chosen report the facets lack", R.get("search") == ["Made-up report Z | 0"], R.get("search"))
ok("...a search that matches nothing says so", R.get("empty") == ["No match"], R.get("empty"))
ok("a ticked report: the others by the hosts they share with it, one that shares none greyed with 0 and kept",
   (R.get("shared") or {}).get("rows") == [["Report A | 5", False], ["Report C | 2", False], ["Report B | 0", True]], R.get("shared"))
ok("...the heading says that it counts hosts; the family list, not ticked, does not",
   (R.get("shared") or {}).get("head") == "(2) · hosts that are also in each" and (R.get("shared") or {}).get("fam") == "", R.get("shared"))
ok("...and a button offers their other reports", (R.get("shared") or {}).get("button") == [False, "Show their other reports (1)"], R.get("shared"))
ok("...with the pointer over the filters the numbers change and no row moves", R.get("held") == ["Report A | 3", "Report C | 1", "Report B | 4"], R.get("held"))
ok("...two ticked: the heading says hosts of any of them", R.get("two") == "(3) · hosts of any ticked one that are also in each", R.get("two"))
ok("...once it has left, most first", R.get("left") == ["Report B | 4", "Report A | 3", "Report C | 1"], R.get("left"))
ok("...with several reports on, the button is gone", R.get("cross") is True, R.get("cross"))
ok("nothing ticked: the whole day's records, as before", R.get("plain") == {"rows": ["Report A | 900", "Report B | 800", "Report C | 700"],
   "head": "(3 with data yesterday, of 3)", "button": True}, R.get("plain"))

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
