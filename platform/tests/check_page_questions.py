#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every question, message and name is asked in the platform's own window (static/js/confirm-list.js), never in the
browser's. No database, no network: node runs the page scripts (tests/page_harness.py).

1. Gate: no page script and no template calls a native confirm, alert or prompt or hands one on (planted ones are found;
   plain words are not), and every page whose scripts use the window loads confirm-list.js before them; no Close button is a character (LGLoader.closeIcon).
2. The window: its words as text, its roles, where the focus starts and goes back to; Cancel, Close, Escape and the
   backdrop are No; a held Enter answers nothing; a second question waits for the first; one that cannot open is No;
   Escape reaches nothing under it, and is left to a window above it.
3. Where it is used: Admin's Delete sends nothing before Yes, and no address it asks for holds an account's name; a connector's Delete is off while its request runs;
   Settings -> Configuration asks before a link, a bell item or Log out leaves changes not saved; what changes how
   everyone signs in, or which reports are accepted, starts on Cancel.
The same window in a real browser: check_escape_layers_browser.py.
Run: tests/check_page_questions.py   (its own #! line: compiled files kept away from the code)"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import page_harness as H  # noqa: E402

checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:500]}]" if info and not cond else ""), flush=True)


print("1. Gate")
ASK, OF = r"(?:confirm|alert|prompt)", r"(?:window|self|top|parent|frames|globalThis|defaultView)"
# in the whole file, comments and page text too
NATIVE = re.compile(rf"""(?<![\w$.]){ASK}(?:\?\.)?\(|\b{OF}\s*(?:\?\.|\.)\s*{ASK}\b|\[\s*["'`]{ASK}["'`]\s*\]""")
# in the code only (no comment, no string, no page text): a space or a new line before the bracket, handed on, renamed
LOOSE = re.compile(rf"""(?<![\w$.]){ASK}\s*(?:(?:\?\.)?\s*\(|\.\s*(?:call|apply|bind)\b)|(?:[(,=\[]|=>)\s*{ASK}\s*[),;\]]"""
                   rf"""|\{{[^{{}}]*\b{ASK}\b[^{{}}]*\}}\s*=\s*{OF}\b""")
NOT_CODE = re.compile(r"""("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*.*?\*/""", re.S)
IN_PAGE = re.compile(r"""<script\b[^>]*>(.*?)</script\b[^>]*>|\son\w+="([^"]*)\"""", re.S | re.I)
SCRIPT = re.compile(r"filename='js/([\w.-]+\.js)'")


def template(name):
    held = os.path.join(H.HELD, name + ".new") if H.HELD else ""
    with open(held if held and os.path.isfile(held) else os.path.join(H.PF, "templates", name), encoding="utf-8") as fh:
        return fh.read()


def code(name, text):
    """The script's code with its strings emptied and its comments out; of a template, only what its scripts hold."""
    if name.endswith(".html"):
        text = "\n;".join(a or b for a, b in IN_PAGE.findall(text))
    return NOT_CODE.sub(lambda m: '""' if m.group(1) else " ", text)


def native(files):
    return [f"{n}: {m.group(0)}" for n, text in files.items()
            for m in [*NATIVE.finditer(text), *LOOSE.finditer(code(n, text))]]


def late(templates, users):
    """The pages that load a script of `users` without confirm-list.js before it."""
    out = []
    for n, text in templates.items():
        order = SCRIPT.findall(text)
        first = min((i for i, s in enumerate(order) if s in users), default=None)
        if first is not None and "confirm-list.js" not in order[:first]:
            out.append(n)
    return out


JS = {n: H.page_src(n) for n in sorted(os.listdir(os.path.join(H.PF, "static", "js"))) if n.endswith(".js")}
PAGES = {n: template(n) for n in sorted(os.listdir(os.path.join(H.PF, "templates"))) if n.endswith(".html")}
found = native({**JS, **PAGES})
ok("no page script or template asks with the browser's own window", len(JS) > 50 and len(PAGES) > 20 and not found, found)
PLANTED = ['if (!confirm("Sure?")) return;', "x || alert(e)", 'const n = window.prompt("Name");', "window\n  .confirm(t)", "const c = window.confirm;",
           'window["alert"](t)', "confirm?.(t)", '<button onclick="return confirm(\'Sure?\')">', "load().catch(alert);", "list.forEach(alert)",
           "const ask = confirm;", 'confirm.call(window, "x")', '(0, confirm)("x")', 'if (confirm\n    ("Sure?")) go();', "return confirm (t);",
           "const { confirm } = window;", 'document.defaultView.confirm("x")', "frames.alert(t)"]
missed = [p for p in PLANTED if not native({"planted": p})]
ok("planted: each way to call one is found", not missed, missed)
ok("planted: one in a script tag in capitals, closed with a space, is found", len(native({"planted.html": '<SCRIPT>confirm ("x")</SCRIPT >'})) == 1)
FINE = ["LGConfirmList.open({ confirm: 'Process' })", "confirmAll(x)", "d.alerts.map(f)", "the browser's confirm, alert or prompt", "yes: confirm || 'Confirm'",
        "// type it again to confirm (optional)", "/* the browser's\n   prompt (tests/x.py) */", 'el("p", null, "Type it again to confirm (optional)")',
        "({ title, rows, confirm }) => rows"]
wrong = [p for p in FINE if native({"fine": p})] + native({"fine.html": "<p>Type it again to\n confirm (optional)</p>"})
ok("...and what only looks like one is not", not wrong, wrong)
USERS = {n for n, text in JS.items() if "LGConfirmList." in text and n not in ("confirm-list.js", "loader.js")}
ok("every page whose scripts use the window loads confirm-list.js before them", len(USERS) > 10 and not late(PAGES, USERS), late(PAGES, USERS))
ok("...loader.js, which stands before it, asks only once it is there", JS["loader.js"].count("LGConfirmList.") == 1
   and 0 < JS["loader.js"].find("if (!window.LGConfirmList) {") < JS["loader.js"].find("LGConfirmList."))
UNSAVED = {n for n, text in JS.items() if 'addEventListener("beforeunload"' in text and n != "loader.js"}
ok("...and every page that can hold unsaved entries has it", len(UNSAVED) > 1 and not late(PAGES, UNSAVED), late(PAGES, UNSAVED))
# loader.js sends the pages' beforeunload listeners a made event before it shows its logo: it hears a "no" only by preventDefault, and a
# listener that saved, stopped or hid something would do so on a page that stays
MAY = {"config-page.js": {"unsaved", "setTimeout", "window.LGLoader?.hide?."}}      # hide: a loading screen is taken down where the person stays; with a made event none is up


def leaving(files):
    """What is wrong with the beforeunload listeners of these files: one that is set another way, does not call preventDefault, or does more than answer."""
    out = []
    for n, text in files.items():
        text = text if n.endswith(".html") else NOT_CODE.sub(lambda m: m.group(0) if m.group(1) else " ", text)
        for m in re.finditer(r"""onbeforeunload|(addEventListener\(\s*)?["'`]beforeunload["'`]""", text):
            if not m.group(1):
                out.append(f"{n}: set another way")
                continue
            end, depth = m.end(), 1
            while depth and end < len(text):
                depth += {"(": 1, ")": -1}.get(text[end], 0)
                end += 1
            calls = set(re.findall(r"([\w$.?]+)\(", text[m.end():end])) - {"if"}
            says = {c for c in calls if re.fullmatch(r"\w+\.preventDefault", c)}
            if not says:
                out.append(f"{n}: does not call preventDefault")
            out += [f"{n}: calls {c}" for c in sorted(calls - says - MAY.get(n, set()))]
    return out


ok("each listener that asks before the page is left calls preventDefault, and does nothing but answer", not leaving({n: t for n, t in {**JS, **PAGES}.items() if n != "loader.js"}),
   leaving({n: t for n, t in {**JS, **PAGES}.items() if n != "loader.js"}))
ok("...loader.js has one, which only keeps a second question away, and the made event", JS["loader.js"].count('"beforeunload"') == 2 and "onbeforeunload" not in JS["loader.js"]
   and 'window.addEventListener("beforeunload", (b) => { if (anew) { anew = false; b.stopImmediatePropagation(); } }, { capture: true });' in JS["loader.js"]
   and 'window.dispatchEvent(new Event("beforeunload", { cancelable: true }))' in JS["loader.js"])
FORGOT = ["addEventListener('beforeunload', (e) => { if (typed()) e.returnValue = 'Not saved'; });", "window.onbeforeunload = () => 'Not saved';", 'addEventListener("beforeunload", save);',
          'addEventListener("beforeunload", (e) => { e.preventDefault(); stream.close(); });', 'for (const w of ["beforeunload", "pagehide"]) addEventListener(w, stop);']
ok("planted: one that only sets a text, one set as a property, one named elsewhere, one that ends a stream and one in a list are found", all(leaving({"planted.js": p}) for p in FORGOT)
   and leaving({"planted.html": '<body onbeforeunload="return 1">'}) and not leaving({"fine.js": 'addEventListener("beforeunload", (e) => { if (TYPED.size) e.preventDefault(); });'}),
   [p for p in FORGOT if not leaving({"planted.js": p})])
ok("planted: a page that loads it too late, or not at all, is found",
   late({"a": "filename='js/admin.js' filename='js/confirm-list.js'", "b": "filename='js/admin.js'"}, {"admin.js"}) == ["a", "b"])


def close_characters(files):
    """The buttons labelled Close whose X is a character: in a script (the button built with it or given it, its label set
    nearby) or in a template."""
    out = []
    for n, text in files.items():
        for m in re.finditer(r"""\b(\w+)(?:\s*=\s*el\("button",[^;\n]*?|\.textContent\s*=\s*)["'`][×✕✖]["'`]""", text):
            if re.search(rf"""\b{m.group(1)}\.setAttribute\("aria-label", ["'`]Close""", text[max(0, m.start() - 300):m.end() + 300]):
                out.append(f"{n}: {m.group(0)}")
        out += [f"{n}: {m.group(0)}" for m in re.finditer(r'<button\b[^>]*aria-label="Close[^>]*>\s*(?:[×✕✖]|&times;|&#)', text)]
    return out


found = close_characters({**JS, **PAGES})
ok("no Close button's X is a character: it is the drawn icon", not found, found)
OLD = ['const x = el("button", "icon-btn", "×"); x.type = "button"; x.setAttribute("aria-label", "Close");',
       'const c = el("button", "icon-btn"); c.setAttribute("aria-label", "Close"); c.textContent = "✕";',
       '<button class="mg-close" type="button" aria-label="Close">×</button>']
missed = [p for p in OLD if not close_characters({"planted": p})]
ok("planted: each of the old ones is found; a filter chip's × is not", not missed
   and not close_characters({"chip": 'const x = el("button", null, "×"); x.setAttribute("aria-label", "Remove Port");'}), missed)

DOM = r"""
const docOn = {}, winOn = {}; let broken = false;
document.addEventListener = (t, f) => { (docOn[t] = docOn[t] || []).push(f); };
document.removeEventListener = (t, f) => { docOn[t] = (docOn[t] || []).filter((x) => x !== f); };
window.addEventListener = (t, f) => { (winOn[t] = winOn[t] || []).push(f); };
window.removeEventListener = (t, f) => { winOn[t] = (winOn[t] || []).filter((x) => x !== f); };
Object.defineProperty(N.prototype, "isConnected", { get() { let n = this; while (n.parent) n = n.parent; return n === document.body; } });
N.prototype.focus = function () { document.activeElement = this; }; N.prototype.select = function () { this.selected = true; };
N.prototype.showModal = function () { if (broken) throw new Error("no window"); this.open = true; this.setAttribute("open", ""); };
N.prototype.close = function () { this.open = false; this.removeAttribute("open"); };
const tick = () => new Promise((r) => setTimeout(r, 5));
// an event sent to the window's listeners, then the document's; true when one of them stopped the browser's own answer to it
const send = (t, more) => { const e = { type: t, stopped: false, ended: false, preventDefault() { this.stopped = true; }, stopPropagation() { this.ended = true; },
    stopImmediatePropagation() { this.ended = true; }, ...more };
  for (const on of [winOn, docOn]) if (!e.ended) for (const f of [...(on[t] || [])]) f(e);
  return e.stopped; };
const win = () => document.body.querySelector("dialog");
const button = (root, text) => root.querySelectorAll("button").find((b) => b.textContent === text);
const byId = (id) => win().all().find((n) => n.id === id);
const closer = () => win().querySelectorAll("button").find((b) => b.getAttribute("aria-label") === "Close");
""" + H.extract(H.page_src("loader.js"), ["closeIcon"]) + "window.LGLoader.closeIcon = closeIcon;\n"


def play(what, js):
    out, raw = H.run(DOM + "(async () => { const out = {};\n" + js + "\nout.errs = ERRS; console.log(JSON.stringify(out)); })();")
    ok(f"{what}: runs", bool(out) and not out["errs"], out and out["errs"] or raw[-400:])
    return out or {}


def window_checks():
    o = play("the window", H.page_src("confirm-list.js") + r"""
  const L = window.LGConfirmList, opener = document.createElement("button"); document.body.append(opener); opener.focus();
  const D = { title: "Delete the account a?", text: "One <b>.\n\nTwo.", yes: "Delete", danger: true };
  const after = async (o, how) => { const p = L.ask(o); await tick(); how(); return [await p, !!win(), document.activeElement === opener]; };
  let p = L.ask(D); await tick();
  const d = win(), said = d.getAttribute("aria-describedby").split(" ").map((id) => byId(id).textContent);
  out.shown = [d.open, d.getAttribute("role"), d.getAttribute("aria-modal"), byId(d.getAttribute("aria-labelledby")).textContent, said];
  out.danger = [document.activeElement.textContent, button(d, "Delete").className];
  button(d, "Cancel").click(); out.cancel = [await p, !!win(), document.activeElement === opener];
  out.yes = await after(D, () => button(win(), "Delete").click());
  out.x = await after(D, () => { out.icon = [closer().textContent, closer().querySelectorAll("svg").map((s) => [s.getAttribute("width"), s.getAttribute("aria-hidden")])]; closer().click(); });
  out.back = await after(D, () => win().querySelector(".pop-back").click());
  out.esc = await after(D, () => { out.escStopped = send("keydown", { key: "Escape" }); });
  p = L.ask({ title: "Enable a?", yes: "Enable" }); await tick();
  out.plain = [document.activeElement.textContent, win().getAttribute("role"), button(win(), "Enable").className];
  out.held = [send("keydown", { key: "Enter", repeat: true }), !!win()]; button(win(), "Enable").click(); await p;
  p = L.ask({ title: "Enable it?", text: "One.\n\nLast.", yes: "Enable it", change: { name: "<b>Lock", from: "Off", to: "On" }, points: ["first", "second"] }); await tick();
  const says = () => win().getAttribute("aria-describedby").split(" ").map((id) => byId(id));
  out.change = [says().map((x) => x.textContent), says()[0].getAttribute("aria-label"), says()[2].querySelectorAll("li").length]; button(win(), "Cancel").click(); out.change.push(await p);
  const old = document.createElement("button"), anew = document.createElement("button"); old.dataset.k = anew.dataset.k = "switch lock"; document.body.append(old); old.focus();
  out.redrawn = await after(D, () => { old.remove(); document.body.append(anew); button(win(), "Cancel").click(); }); out.redrawn.push(document.activeElement === anew); anew.remove(); opener.focus();
  // this one stays open for the rows on Escape
  p = L.ask({ title: "Block them?", yes: "Block", careful: true }); await tick();
  out.careful = [document.activeElement.textContent, win().getAttribute("role"), button(win(), "Block").className];
  let under = 0; document.addEventListener("keydown", () => { under++; });
  const over = document.createElement("dialog"); document.body.append(over); over.showModal();
  out.above = [send("keydown", { key: "Escape" }), under, !!button(win(), "Block")]; over.close(); over.remove();
  send("keydown", { key: "Escape" }); out.alone = [await p, under, !!win()];
  const a = L.ask({ title: "First" }), b = L.ask({ title: "Second" }); await tick();
  const title = () => document.body.querySelectorAll("dialog").map((x) => x.querySelector("h2").textContent);
  out.queue = [title()]; button(win(), "Confirm").click(); await tick(); out.queue.push(title()); button(win(), "Cancel").click(); out.queue.push([await a, await b]);
  console.warn = () => {}; broken = true; out.broken = [await L.ask(D), await L.name({ title: "N", label: "L", max: 5 }), !!win()]; broken = false;
  p = L.tell({ title: "Said", text: "Words." }); await tick(); out.tell = win().querySelector(".cl-foot").querySelectorAll("button").map((x) => x.textContent);
  button(win(), "OK").click(); await p; out.told = !win();
  p = L.name({ title: "Rename", label: "A new name", value: "abcdefgh", max: 5, yes: "Rename" }); await tick();
  const f = win().querySelector("input"), go = button(win(), "Rename");
  out.field = [f.value, f.maxLength, f.selected, document.activeElement === f, f.closest("label").textContent];
  f.value = "  "; f.fire("input"); f.fire("keydown"); await tick(); out.empty = [go.disabled, !!win()];
  f.value = " new "; f.fire("input"); f.fire("keydown"); out.name = await p;
  p = L.name({ title: "Rename", label: "A new name", value: "a", max: 5 }); await tick(); send("keydown", { key: "Escape" }); out.noName = await p;
  p = L.open({ title: "All", intro: "What changes.", rows: [{ title: "r1", techs: [{ id: "T1", name: "x" }] }, { title: "r2" }], confirm: "Process" }); await tick();
  out.list = [win().querySelectorAll("li").length, win().querySelector(".cl-count").textContent]; button(win(), "Process").click(); out.list.push(await p);
""")
    ok("its title and paragraphs are text, named to a screen reader; a dangerous one is an alertdialog",
       o.get("shown") == [True, "alertdialog", "true", "Delete the account a?", ["One <b>.", "Two."]], o.get("shown"))
    ok("a dangerous one: the red button, the focus on Cancel", o.get("danger") == ["Cancel", "lg-btn danger"], o.get("danger"))
    ok("any other: the focus on its own button", o.get("plain") == ["Enable", "dialog", "lg-btn primary"], o.get("plain"))
    ok("a careful one: the focus on Cancel, its button not red", o.get("careful") == ["Cancel", "alertdialog", "lg-btn primary"], o.get("careful"))
    ok("the page drew itself anew meanwhile: the focus goes to the same button in its new form", o.get("redrawn") == [False, False, False, True], o.get("redrawn"))
    ok("what changes stands above the text, the points under its first paragraph, all of it text and named to a screen reader",
       o.get("change") == [["<b>LockOff\u2192On", "One.", "firstsecond", "Last."], "<b>Lock: from Off to On.", 2, False], o.get("change"))
    ok("Escape is left to a window above it; else it closes the question and reaches nothing under it",
       o.get("above") == [False, 1, True] and o.get("alone") == [False, 1, False], o)
    ok("Cancel, Close, the backdrop and Escape are No, its own button Yes; the window goes, the focus goes back",
       [o.get(k) for k in ("cancel", "x", "back", "esc")] == [[False, False, True]] * 4 and o.get("yes") == [True, False, True] and o.get("escStopped") is True, o)
    ok("Close shows the drawn icon, hidden from a screen reader (its label says Close)", o.get("icon") == ["", [["16", "true"]]], o.get("icon"))
    ok("Enter still held from the button that opened it answers nothing", o.get("held") == [True, True], o.get("held"))
    ok("a second question waits for the first; each gets its own answer", o.get("queue") == [["First"], ["Second"], [True, False]], o.get("queue"))
    ok("a window that cannot open is No, and leaves nothing behind", o.get("broken") == [False, None, False], o.get("broken"))
    ok("a message has one OK button", o.get("tell") == ["OK"] and o.get("told") is True, o)
    ok("a name: the current one selected, cut to the most the server keeps, with its label", o.get("field") == ["abcde", 5, True, True, "A new name"], o.get("field"))
    ok("...an empty one is not taken, Enter gives the typed one, Escape none",
       o.get("empty") == [True, True] and o.get("name") == "new" and o.get("noName", "") is None, o)
    ok("the list of what will change, as before", o.get("list") == [2, "2 in total", True], o.get("list"))


def place_checks():
    # the scripts' own line comments after a statement would hide the end of a definition from extract()
    admin = re.sub(r";[ \t]+//[^\n]*$", ";", H.page_src("admin.js"), flags=re.M)
    o = play("Admin's Delete", r"""
  const acts = [], act = async (name, action) => { acts.push([name, action]); return true; }, drawRoleLegend = () => {}, usersWrap = null, csrf = "t";
  let asked = null, answer = null; window.LGConfirmList = { ask: (q) => { asked = q; return new Promise((r) => { answer = r; }); } };
  document.getElementById("usersTable").append(document.createElement("tbody"));
  ROUTES.push(["/api/admin/users", 200, { roles: ["analyst"], names: {}, info: {}, users: [
    { name: "a", status: "active", role: "analyst", profile: {}, registered: {}, last_login: {}, sessions: 0, mfa: false }] }]);
""" + H.extract(admin, ["$", "el", "fmtT", "shortUA", "banner", "getJSON", "roleNames", "shown", "CHOSEN", "STATUS", "FILTER", "drawFilter", "applyFilter", "loadUsers"]) + r"""
  await loadUsers(); const del = button(IDS.usersTable, "Delete");
  del.click(); await tick(); out.open = [asked.title, asked.danger, del.disabled, acts.length];
  answer(false); await tick(); out.no = [del.disabled, acts.length];
  del.click(); await tick(); answer(true); await tick(); out.yes = acts;
""")
    ok("nothing is sent while the question is open, and its button takes no second click", o.get("open") == ["Delete the account a?", True, True, 0], o.get("open"))
    ok("No sends nothing and gives the button back; Yes sends it once", o.get("no") == [False, 0] and o.get("yes") == [["a", "delete"]], o)
    # every button and the role box, pressed on made-up accounts: what the page sends, and where
    o = play("Admin's requests", r"""
  const sent = [], csrf = "t", drawRoleLegend = () => {}, banner = () => {}, usersWrap = null, asIs = globalThis.fetch;
  const fetch = (url, how) => { sent.push([String(url), how?.body ? JSON.parse(how.body) : null]); return asIs(url); };
  window.LGConfirmList = { ask: async () => true };
  document.getElementById("usersTable").append(document.createElement("tbody"));
  const person = (name, status, more) => ({ name, status, role: "analyst", profile: {}, registered: {}, last_login: {}, sessions: 1, mfa: true, ...more });
  ROUTES.push(["/api/admin/users/", 200, { ok: true }], ["/api/admin/users", 200, { roles: ["analyst", "external"], names: {}, info: {},
    users: [person("planted.on", "active"), person("planted.new", "pending", { matches: "deleted" }), person("planted.off", "disabled")] }]);
""" + H.extract(admin, ["$", "el", "fmtT", "shortUA", "getJSON", "post", "roleNames", "shown", "CHOSEN", "STATUS", "FILTER", "drawFilter", "applyFilter",
                        "showUsers", "loadUsers", "act"]) + r"""
  await loadUsers();
  for (const b of ["Kick", "Allow password reset (24 h)", "Disable", "Reset authenticator", "Reset passkeys", "Delete", "Approve", "Enable"]) { button(IDS.usersTable, b).click(); await tick(); }
  const role = IDS.usersTable.querySelectorAll("select")[0]; role.value = "external"; role.fire("change"); await tick();
  out.where = [...new Set(sent.map(([u]) => u))].sort(); out.what = sent.filter(([, b]) => b).map(([u, b]) => [u.split("/").pop(), b.name, b.action || ""]);
""")
    ok("no address the Admin page asks for holds an account's name: it goes in the body",
       o.get("where") == ["/api/admin/users", "/api/admin/users/change", "/api/admin/users/passkeys/reset"], o.get("where"))
    ok("...each button and the role box names its account there", o.get("what") == [["change", "planted.on", "kick"], ["change", "planted.on", "allow_reset"],
       ["change", "planted.on", "revoke"], ["change", "planted.on", "reset_mfa"], ["reset", "planted.on", ""], ["change", "planted.on", "delete"],
       ["change", "planted.new", "approve"], ["change", "planted.off", "restore"], ["change", "planted.on", "role"]], o.get("what"))
    o = play("a connector's Delete", r"""
  let answer = null; window.LGConfirmList = { ask: () => new Promise((r) => { answer = r; }) };
  const refused = ["/api/connectors/t1/delete", 500]; let del = null;
  Object.defineProperty(refused, 2, { get() { out.during = del.disabled; return { error: "no" }; } });
  ROUTES.push(refused, ["/api/connectors", 200, { vault_ready: true, sender_installed: true, tlps: ["amber"],
    targets: [{ id: "t1", name: "a", kind_name: "MISP", address: "https://misp.test", tlp: "amber", on: true, key: "stored", env_name: "X", last: null, scope: {} }] }]);
""" + H.page_src("connectors-admin.js") + r"""
  send("lg:settings-tab", { detail: "connectors" }); await tick(); del = button(IDS.cnBody, "Delete");
  // a button of the stand-in page has no `disabled` until a script sets it; a real one starts with false
  del.disabled = false; del.click(); await tick(); answer(false); await tick(); out.no = [del.disabled, "during" in out];
  del.click(); await tick(); answer(true); await tick(); out.after = del.disabled;
""")
    ok("off while its request runs, back when it was refused; No sends nothing",
       o.get("no") == [False, False] and o.get("during") is True and o.get("after") is False, o)
    everyone = {"password-policy.js": ["Switch the password policy on?", "Require new passwords", "Ask everyone for a passkey?", "Go back to the authenticator code?"],
                "pipeline-settings.js": ["Block reports that do not pass the sender check?"], "config-page.js": ["Restart Looking Glass now?"]}
    plain = [t for n, titles in everyone.items() for t in titles if not re.search(rf'title: "{re.escape(t)}", yes: "[^"]*", careful: true\b', JS[n])]
    ok("what changes something for everyone at once starts on Cancel", not plain, plain)
    o = play("leaving Settings -> Configuration", r"""
  location.origin = "http://localhost"; location.pathname = "/settings"; location.href = "http://localhost/settings";
  window.LGLoader.pane = async (p, t, work) => work();
  let asks = 0, answer = false; window.LGConfirmList = { ask: async () => { asks++; return answer; } };
  ROUTES.push(["/api/admin/config", 200, { groups: ["Limits"], pending_restart: false, items: [
    { key: "K", label: "K", group: "Limits", editable: true, kind: "int", min: 1, max: 600, default: 30, value: 30, source: "default" }] }]);
""" + H.page_src("config-page.js") + r"""
  send("lg:settings-tab", { detail: "config" }); await tick();
  const type = () => { const i = IDS.cfBody.querySelector(".cf-input"); i.value = "45"; i.fire("input"); };
  const link = (to) => { const a = document.createElement("a"); a.setAttribute("href", to); a.href = new URL(to, location.href).href; a.went = 0; a.addEventListener("click", () => { a.went++; }); return a; };
  const out1 = link("/findings"), here = link("#config"), form = document.createElement("form"); form.setAttribute("action", "/logout"); form.requestSubmit = () => { form.sent = true; };
  const bell = document.createElement("div"), item = link("/settings#monitor"); bell.className = "lg-notif-list"; bell.append(item);
  const press = (a, more) => send("click", { target: a, button: 0, ...more });
  const guard = () => { let held = false; for (const f of winOn.beforeunload) f({ preventDefault() { held = true; } }); return held; };
  out.clean = [press(out1), asks, guard()];
  type(); out.here = [press(here), asks]; out.held = press(out1); await tick(); out.no = [asks, out1.went, guard()];
  answer = true; press(out1); await tick(); out.yes = [out1.went, guard(), IDS.cfBody.querySelector(".cf-input").value];
  answer = false; type(); out.bell = [press(item), press(item, { ctrlKey: true })]; await tick(); out.bell.push(item.went, guard());
  answer = true; press(item); await tick(); out.bell.push(item.went, guard());
  type(); out.logout = send("submit", { target: form }); await tick(); out.sent = [form.sent, guard()];
""")
    ok("nothing changed, or a place on the same page: no question", o.get("clean") == [False, 0, False] and o.get("here") == [False, 0], o)
    ok("a link with changes not saved asks; No stays, the changes kept and the browser's own guard still on",
       o.get("held") is True and o.get("no") == [1, 0, True], o)
    ok("...Yes drops them and goes, so the browser does not ask again", o.get("yes") == [1, False, 30], o.get("yes"))
    ok("...an item in the bell asks too, also one for a place on this page (it opens the page anew)",
       o.get("bell") == [True, True, 0, True, 1, False], o.get("bell"))
    ok("...Log out asks the same way", o.get("logout") is True and o.get("sent") == [True, False], o)


if H.NODE:
    print("2. The window")
    window_checks()
    print("3. Where it is used")
    place_checks()
else:
    H.no_node(ok, "node is there to run the page scripts")

print(f"\n{checks - len(fails)}/{checks} checks passed" + (f"; FAILED: {', '.join(fails)}" if fails else ""))
sys.exit(1 if fails else 0)
