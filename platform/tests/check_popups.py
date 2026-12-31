#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""One design for every pop-up (the user, 2026-12-29: "all popups should fit looking glass standards and enterprise").

The window is app.css's section "pop-ups" and dialog-focus.js's LGDialogs. Read here, in the files as they are:
1. no style sheet gives a window a backdrop, corners, a width, a place, a shadow or a movement of its own: only that section, and
   app.css's rules for the Lite display. The windows are found in the pages and scripts, so a new one is in the check from its first day;
2. the sizes are the four of the section, and only the windows named here take the wide one;
3. the movement: in and out by the two lengths of time of the section, none for who asked for less movement, none in Lite;
4. whatever says aria-modal is such a window, or is named here with the reason;
5. LGDialogs sets text as text, loads nothing from outside, writes no style into the page, and knows nothing of fields and keys;
6. the windows that ask for a password, and the fresh check, BY NAME: their own field, emptied when they close and after a refusal, the
   keyboard put into it by themselves, and no closing by a press outside where there was none;
7. dialog-focus.js, which builds those windows, stands before every script that calls it, on every page, and app.css with the look too;
8. in every window one part scrolls, between the head and the buttons, never the window: the scroll bar does not run over its round corners;
9. a window that is built after an answer has come is built once, however often its button is pressed meanwhile.
Each rule finds a planted fault. How the windows behave: check_popups_browser.py. No database, no network.
Run: .venv/bin/python -B tests/check_popups.py"""
import os
import re
import sys

PLAT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails, checks = [], 0


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:600]}]" if not cond and info != "" else ""), flush=True)


def texts(folder, end):
    out = {}
    for n in sorted(os.listdir(os.path.join(PLAT, folder))):
        if n.endswith(end):
            with open(os.path.join(PLAT, folder, n), encoding="utf-8") as fh:
                out[n] = fh.read()
    return out


CSS, JS, PAGES = texts("static/css", ".css"), texts("static/js", ".js"), texts("templates", ".html")
SIZES = {"pop": 860, "pop-s": 480, "pop-m": 560, "pop-w": 1240}
PARTS = {"pop-in", "pop-foot", "pop-ic", "pop-back", *SIZES}
WIDE = {"index.html insight", "services.html insight", "pattern-table.js pt-win", "intel.js ig-modal"}      # a table of many columns; a rail beside a matrix
NOT_A_WINDOW = {"app.js": "the filters' drawer on a small screen", "services.js": "the filters' drawer on a small screen", "tour.js": "the tour's card",
                "dialog-focus.js": "looks for windows, makes none",
                "loader.js": "the full cover once the session has ended, with the person's own unsaved text: nothing of the page may be seen or reached, so it is no window over it"}
OWN = re.compile(r"^(?:background(?!-(?:position|repeat)).*|(?:-webkit-)?backdrop-filter|border(?:-radius|-(?:top|bottom)-(?:left|right)-radius)?|box-shadow|(?:min-|max-)?width|inset.*|top|right|bottom|left|position|margin(?:-inline)?"
                 r"|transform|translate|scale|opacity|animation.*|transition.*)$")


def section(css):
    """app.css's section "pop-ups", up to the next one."""
    m = re.search(r"^/\* -{20,} pop-ups\n.*?(?=^/\* -{20,} )", css, re.M | re.S)
    return m[0] if m else ""


def rules(css):
    """[(selector, [(name, value)])] of a style sheet, those inside @media and its like too; no @keyframes, no @font-face."""
    css, out, stack, start = re.sub(r"/\*.*?\*/", " ", css, flags=re.S), [], [], 0
    for i, c in enumerate(css):
        if c == "{":
            stack.append((css[start:i].strip(), i + 1))
            start = i + 1
        elif c == "}" and stack:
            head, at = stack.pop()
            if head[:1] != "@" and not any(h.startswith("@keyframes") for h, _ in stack):
                out.append((head, [(n.strip().lower(), v.strip()) for n, _, v in (d.partition(":") for d in css[at:i].split(";")) if v.strip()]))
            start = i + 1
        elif c == ";" and not (stack and stack[-1][0][:1] != "@"):
            start = i + 1
    return out


def split(text, at):
    """text cut at each character of `at` that stands in no bracket."""
    out, deep, last = [], 0, 0
    for i, c in enumerate(text):
        deep += (c in "([") - (c in ")]")
        if not deep and c in at:
            out.append(text[last:i])
            last = i + 1
    return [x.strip() for x in [*out, text[last:]] if x.strip()]


def styled(selector):
    """The classes and ids a selector gives its look to: its last part, with what stands in :is() and :where(), without :not() and :has()."""
    names = set()
    for one in split(selector, ","):
        last = split(one, " >+~")[-1]
        if re.search(r"::(?!backdrop)", last):      # a part drawn in it, not the window
            continue
        names |= set(re.findall(r"[.#]-?[A-Za-z_][\w-]*", re.sub(r":(?:not|has)\([^()]*(?:\([^()]*\)[^()]*)*\)", "", last)))
    return names


def windows(js, pages):
    """{".class" or "#id": where}: every class of a window or a backdrop that a script makes or a page has, and its id."""
    out = {}
    for n, text in js.items():
        for made in re.findall(r"""\bel\("\w+", (["`])(.*?)\1[,)]""", text):
            names = made[1].split()
            if {"pop", "pop-back", "cl-top"} & set(names):
                ids = re.findall(r'\bid = "([\w-]+)"', text[text.index(made[1]):][:len(made[1]) + 60])
                out.update({x: n for x in [*(f".{c}" for c in names if re.fullmatch(r"[a-z][\w-]*", c)), *(f"#{i}" for i in ids)]})
    for n, text in pages.items():
        for tag in re.findall(r'<\w+ [^>]*class="(?:[^"]* )?(?:pop|pop-back)[ "][^>]*>', text):
            out.update({x: n for x in [*(f".{c}" for c in re.search(r'class="([^"]*)"', tag)[1].split()), *(f"#{i}" for i in re.findall(r'\bid="([^"]+)"', tag))]})
    return out


def own_looks(css, names):
    """What a style sheet gives a window that only the shared section may give it."""
    css = {n: t.replace(section(t), "") if n == "app.css" else t for n, t in css.items()}
    return [f"{n}: {sel} {{ {p}: {v} }}" for n, t in css.items() for sel, body in rules(t) if styled(sel) & names and not (n == "app.css" and all(s.startswith(".lite ") for s in split(sel, ",")))
            for p, v in body if OWN.match(p)]


found = windows(JS, PAGES)
NAMES = set(found)
print("1. One look")
want = {".pop", ".pop-back", ".cl-top", ".cl-modal", ".modal", ".modal-scrim", ".insight", ".wk-modal", ".q-modal", ".ac-back", ".ac-modal", ".lk-back", ".lk-modal", ".ig-back", ".ig-modal", ".kbn-back", ".kbn-modal", ".mg-dlg-back", ".mg-dlg",
        ".lt-dialog", ".lgp-win", ".it-host", ".kx-win", ".lg-stepup", "#modal", "#insight", ".gl-win", "#idModal", "#idBack", "#kbModal", "#kbBack", "#modalScrim", "#scrim", "#ptWin"}
ok("every window of the platform is found in the pages and scripts", want <= NAMES, sorted(want - NAMES))
wrong = own_looks(CSS, NAMES)
ok("no style sheet gives a window a backdrop, corners, a width, a place, a shadow or a movement of its own", not wrong, wrong)
PLANTED = (".q-modal { width: min(620px, 92vw); }", ".settings-page #idModal { border-radius: 4px; }", "@media (max-width: 700px) { .mg-dlg-back { background: rgba(0, 0, 0, .4); } }", "dialog.lg-stepup::backdrop { backdrop-filter: blur(3px); }",
           ".ig-modal[hidden], .x { opacity: 0; }", ":is(.wk-modal, .y) { animation: mine .2s; }", ".lk-modal { box-shadow: none; }", "body .pop { margin: 10vh auto; }", ".modal.insight:not([hidden]) { transition: transform .3s; }", ".lite .q-modal { width: 400px; }")
missed = [p for p in PLANTED if not own_looks({"planted.css": p}, NAMES)]
ok("planted: a window's own backdrop, corners, width, place, shadow and movement are each found", not missed, missed)
RIGHT = ".lgp-win .m-sec { border-radius: 14px; } .ac-modal { z-index: 121; display: grid; } .ig-modal > header::before { background: red; } .x:has(.q-modal) { width: 1px; } @keyframes k { from { opacity: 0; } } .q-modal .q-list { width: 100%; }"
ok("...a rule for what is in a window, its layer and its columns are not", not own_looks({"planted.css": RIGHT}, NAMES), own_looks({"planted.css": RIGHT}, NAMES))
shared = section(CSS["app.css"])
ok("...and in app.css outside the section too", bool(shared) and own_looks({"app.css": f"{shared}\n/* {'-' * 48} x */\n.wk-modal {{ width: 1px; }}"}, NAMES) == ["app.css: .wk-modal { width: 1px }"], shared[:80])

print("2. The sizes")
widths = {sel[1:]: v for sel, body in rules(shared) for p, v in body if p == "width" and sel[1:] in SIZES and sel[0] == "."}
first = {}
for sel, body in rules(shared):
    for p, v in body:
        if p == "width" and sel[1:] in SIZES:
            first.setdefault(sel[1:], v)
ok("four sizes, and each stays inside a small screen", first == {n: f"min({px}px, calc(100vw - 32px))" for n, px in SIZES.items()}, first)
ok("...on a phone every one leaves 10 px at each side", widths.get("pop") == "calc(100vw - 20px)", widths)


def sized(js, pages):
    """(windows with an unknown size, windows with the wide one), each as "file name"."""
    odd, wide = [], set()
    for n, text in {**js, **pages}.items():
        made = re.findall(r"""\bel\("\w+", (?:"([^"]*)"|`([^`]*)`)""", text) if n.endswith(".js") else re.findall(r'<\w+ [^>]*?class="([^"]*)"([^>]*)', text)
        for a, b in made:
            names = (a or b).split()
            if "pop" not in names:
                continue
            own = [c for c in names if c.startswith("pop-")]
            odd += [f"{n}: {a or b}" for c in own if c not in PARTS]
            if "pop-w" in own:
                at = re.search(r'\bid="([^"]+)"', b)
                wide.add(f"{n} {at[1] if at else next(c for c in reversed(names) if c not in PARTS)}")
    return odd, wide


odd, wide = sized(JS, PAGES)
ok("no window has a size outside the set", not odd, odd)
ok("only the windows named here take the wide one (a table of many columns, a rail beside a matrix)", wide == WIDE, sorted(wide ^ WIDE))
ok("planted: a size of its own, and one more wide window, are found", sized({"x.js": 'el("section", "pop pop-xl")'}, {})[0] and sized({}, {"x.html": '<section class="pop pop-w" id="mine">'})[1] == {"x.html mine"})

print("3. The movement")
moves = {sel: dict(body) for sel, body in rules(shared)}
main = next((b for s, b in moves.items() if s.startswith(".pop, .pop-back") and "opacity" in b.get("transition", "")), {}).get("transition", "")
ok("a window and its backdrop come in over --pop-in, 220 ms", "opacity var(--pop-in)" in main and "transform var(--pop-in)" in main and re.search(r"--pop-in: 220ms", shared), main)
gone = next((b for s, b in moves.items() if s.startswith(".pop[hidden], .pop-back[hidden]")), {})
ok("...and go over --pop-out, 150 ms, taking no press meanwhile", gone.get("transition-duration") == "var(--pop-out)" and gone.get("opacity") == "0" and gone.get("pointer-events") == "none", gone)
took = re.search(r"\bwait: (\d+)", JS["dialog-focus.js"])
ok("...as long as LGDialogs waits before it takes a window out", took and f"--pop-out: {took[1]}ms" in shared, took and took[0])
ok("no movement for who asked for less, for the window, its backdrop and a <dialog>'s", re.search(r"@media \(prefers-reduced-motion: reduce\) \{ \.pop, \.pop-back, \.cl-top, dialog\.pop::backdrop \{ transition: none; \} \}", shared))
ok("...and none in the Lite display", re.search(r"^\.lite \* \{ transition-duration: 0s !important; \}", CSS["app.css"], re.M) and re.search(r"^\.lite \.pop-back, \.lite dialog\.pop::backdrop \{[^}]*transition: none;", CSS["app.css"], re.M))

print("4. Every window is one")


def strangers(js, pages):
    """Files that call something a window (aria-modal), or lay a box over the whole screen, without making it one of these."""
    out = [n for n, t in js.items() if n not in NOT_A_WINDOW and re.search(r'setAttribute\("aria-modal"', t) and len(re.findall(r'setAttribute\("aria-modal"', t)) > len(re.findall(r"""\bel\("\w+", ["`](?:[^"`]* )?pop[ "`]""", t))]
    out += [n for n, t in js.items() if n not in NOT_A_WINDOW and re.search(r'position: "fixed", inset: "0"|\.inset = "0', t)]
    return out + [f"{n}: {tag[:90]}" for n, t in pages.items() for tag in re.findall(r'<[^>]*aria-modal="true"[^>]*>', t) if not re.search(r'class="(?:[^"]* )?pop[ "]', tag)]


wrong = strangers(JS, PAGES)
ok("whatever says aria-modal or covers the screen is one of these windows, or is named here as something else", not wrong, wrong)
ok("planted: a window built past them, in a script and in a page, is found", len(strangers({"x.js": 'const b = el("section", "my-box"); b.setAttribute("aria-modal", "true");', "y.js": 'make("div", { position: "fixed", inset: "0" })'}, {"x.html": '<section class="popup" role="dialog" aria-modal="true">'})) == 3)

GONE = re.compile(r"(?<![\w-])(?:st-modal(?:-back|-head)?|lk-head|kbn-mhead|ig-head|mg-dlg-acts|lt-acts)(?![\w-])")      # the parts of the windows before
left = sorted({f"{n}: {m}" for n, t in {**CSS, **JS, **PAGES}.items() for m in GONE.findall(t)})
ok("no page, script or style sheet uses the windows' parts from before", not left, left)
print("5. The shared part")
part = re.search(r"^  // ---- the window itself.*?^  const windows = \{[^\n]*\n", JS["dialog-focus.js"], re.M | re.S)
part = part[0] if part else ""
code = re.sub(r"/\*.*?\*/|//[^\n]*", "", part.replace("http://www.w3.org/2000/svg", ""), flags=re.S)
HTML = r"innerHTML|outerHTML|insertAdjacentHTML|DOMParser|createContextualFragment|document\.write"
OUTSIDE = r"https?:|\bfetch\(|\bimport\b|\burl\(|@import|\.src\b"
STYLE = r"cssText|setAttribute\(\"style\"|createElement\(\"(?:style|script)\"|\bon\w+="
ok("LGDialogs sets text as text, never as HTML", "textContent" in code and not re.search(HTML, code))
ok("...loads nothing: no font, picture or script, from here or outside; the section of the style sheet neither", bool(code) and not re.search(OUTSIDE, code) and not re.search(OUTSIDE, shared))
ok("...writes no style and no script into the page", not re.search(STYLE, code))
ok("...reads and empties no field, listens to no key and moves no focus: that stays with each window", not re.search(r"\.value\b|password|\"input\"|addEventListener|\.focus\(", code), re.findall(r".*(?:\.value\b|password|\"input\"|addEventListener|\.focus\().*", code))

print("6. The password windows and the fresh check, by name")
EMPTY = r"inp\.value = \"\";"
NAMED = {      # file: (the function, what stands in it)
    "code-integrity.js": ("askPassword", {"its field": r'inp\.type = "password"; inp\.autocomplete = "current-password"', "emptied when it closes": rf"const close = \(v\) => \{{ {EMPTY}", "emptied after a refusal, the keyboard back in it": rf"{EMPTY} go\.disabled = false; inp\.focus\(\);",
                                          "the keyboard in the field": r"LGDialogs\.show\(m, back\); inp\.focus\(\);"}),
    "password-policy.js": ("askPassword", {"its field": r'inp\.type = "password"; inp\.autocomplete = "current-password"', "emptied when it closes": rf"const close = \(v\) => \{{ {EMPTY}", "the keyboard in the field": r"LGDialogs\.show\(m, back\); inp\.focus\(\);"}),
    "pipeline-settings.js": ("askPassword", {"its field": r'inp\.type = "password"; inp\.autocomplete = "current-password"', "emptied when it closes": rf"const close = \(\) => \{{ {EMPTY}", "emptied once it was right": rf"password: inp\.value \}}\); {EMPTY}",
                                             "selected after a refusal": r"go\.disabled = false; inp\.select\(\);", "the keyboard in the field": r"LGDialogs\.show\(m, back\); inp\.focus\(\);"}),
    "quarterly.js": ("askToSwitch", {"its field": r'inp\.type = "password"; inp\.autocomplete = "current-password"', "emptied when it closes": rf"const close = \(\) => \{{ {EMPTY}", "emptied after a refusal, the keyboard back in it": rf"{EMPTY} inp\.focus\(\);",
                                     "the keyboard in the field": r"LGDialogs\.show\(m, back\); inp\.focus\(\);", "the keyboard back on its opener": r"opener\?\.focus\(\)"}),
    "lg-stepup.js": ("ask", {"its field": r'inp\.type = "text"; inp\.inputMode = "numeric"; inp\.autocomplete = "one-time-code"', "emptied when it closes": r'const done = \(res\) => \{ for \(const i of d\.querySelectorAll\("input"\)\) i\.value = "";',
                             "selected after a refusal": r"ok\.disabled = false; inp\.select\(\);", "the keyboard in the field, or on the passkey's button": r"LGDialogs\.show\(d\); inp\.focus\(\);[\s\S]*LGDialogs\.show\(d\); pk\.focus\(\);"}),
    "source-keys.js": ("show", {"its field": r'i\.autocomplete = type === "password" \? "new-password" : "off"[\s\S]*field\(s\.account \? "License key" : [^\n]*, "password", ', "emptied when it closes": r'"close", \(\) => \{[^\n]*\n\s*for \(const f of fields\) f\.value = "";\n\s*window\.LGDialogs\.leave\(host\);',
                                "emptied before it is sent": r'const key = fields\.map\([^\n]*\n\s*for \(const f of fields\) f\.value = "";\n[\s\S]*await api\(', "the keyboard back in it after a refusal": r"fields\[0\]\.focus\(\); return;",
                                "the keyboard in the field": r"LGDialogs\.show\(host\); fields\[0\]\.focus\(\);"}),
}


HELD = ("code-integrity.js", "pipeline-settings.js", "quarterly.js")      # their request runs while the window stands
for _name in HELD:
    NAMED[_name][1]["not closed by a press while its request runs"] = r"shut = \(\) => \{ if \(!busy\) close\((?:null)?\); \};[\s\S]*\[no, x\]\) b\.addEventListener\(\"click\", shut\); back\.addEventListener\(\"click\", shut\);[\s\S]*hold\(true\)[\s\S]*hold\(false\)"


def lacks(name, text):
    """What one of these windows no longer does."""
    func, wants = NAMED[name]
    at = re.search(rf"^( *)(?:function )?{func}\([^\n]*\{{\n.*?^\1\}}", text, re.M | re.S)
    body = at[0] if at else ""
    return [w for w, rx in wants.items() if not re.search(rx, body)]


for name in NAMED:
    ok(f"{name}: {', '.join(NAMED[name][1])}", not lacks(name, JS[name]), lacks(name, JS[name]))
    ok("...planted: its emptying taken out, it is caught", lacks(name, re.sub(r'\b(inp|i|f)\.value = "";', "", JS[name])))
ok("...planted: a press that closes one of the three while its request runs is caught", all(lacks(n, JS[n].replace("if (!busy) ", "")) for n in HELD))
OUTSIDE_PRESS = r"""\bback\.addEventListener\("click"|for \(const \w+ of \[[^\]]*\bback\b[^\]]*\]\)|\.target === \w+(?:\)| && \w+\.detail)"""
for name, what in (("lg-stepup.js", "the fresh check"), ("logo-tool.js", "the logo's window"), ("source-keys.js", "the window for a source's key")):
    ok(f"{name}: {what} does not close by a press outside it, as before", not re.search(OUTSIDE_PRESS, JS[name]), re.findall(OUTSIDE_PRESS, JS[name]))
ok("...planted: such a press is found", all(re.search(OUTSIDE_PRESS, p) for p in ('back.addEventListener("click", shut);', "for (const b of [x, back]) b.addEventListener", "if (ev.target === d) close();", "if (ev.target === d && ev.detail < 2) close();")))
kx = re.search(r"^  function show\(.*?^  \}", JS["source-keys.js"], re.M | re.S)[0]
used = re.findall(r"(?<![\w.])key\b", re.sub(r'"[^"\n]*"|`[^`]*`|//[^\n]*', "", kx))      # the name of what was typed, outside words and comments
ok("source-keys.js: one request, and what was typed goes into it alone, never into the page", len(re.findall(r"\b(?:api|fetch)\(", kx)) == 1 and "/save`, { source: s.source, key })" in kx and len(used) == 2, len(used))

print("7. The shared part is there before every script that calls it")


def whole(text, pages):
    """A page with the parts it takes in, without comments."""
    text = re.sub(r"\{#.*?#\}", "", text, flags=re.S)
    return re.sub(r'\{%-?\s*include "([^"]+)"[^%]*%\}', lambda m: whole(pages[m[1]], pages), text)


def late(js, pages):
    """(pages where a script that calls LGDialogs may run before it is there, or without its look; pages that leave it to loader.js)"""
    calls = {n for n, t in js.items() if n != "dialog-focus.js" and re.search(r"\bLGDialogs\b", t)} | {"loader.js"}      # loader.js brings the fresh check
    out, left_to_loader = [], []
    for n, t in pages.items():
        if n[0] == "_":
            continue
        t = whole(t, pages).replace('{% if nav_here == "account" %} defer{% endif %}', " defer" if 'set nav_here = "account"' in t else "")
        turns, there, look = {}, None, re.search(r"filename='css/app\.css'|for name in \(\"app\", [^\n]*\n[^\n]*'css/' ~ name", t)
        for m in re.finditer(r"<script\b[^>]*'js/([\w.-]*)'( ~ name)?[^>]*>", t):
            turn = (bool(re.search(r"\s(?:defer|async)\b", m[0])), m.start())      # one with defer waits for all those without
            inside = len(re.findall(r"\{%-?\s*(?:if|for)\b", t[:m.start()])) - len(re.findall(r"\{%-?\s*end(?:if|for)\b", t[:m.start()]))
            if m[1] == "dialog-focus.js" and not inside:
                there = there or turn
            for c in calls:
                if c == m[1] or m[2] and c.startswith(m[1]):      # a name a loop puts together: any that begins so
                    turns[c] = min(turn, turns.get(c, turn))
        if set(turns) == {"loader.js"} and not there and look:
            left_to_loader.append(n)
        elif turns and not (there and there < min(turns.values()) and look and look.start() < min(at for _wait, at in turns.values())):
            out.append(f"{n}: {', '.join(sorted(c for c, turn in turns.items() if not there or turn < there)) or 'without app.css'}")
    return out, left_to_loader


IN_TURN = re.compile(r'for \(const f of \["dialog-focus\.js", "lg-stepup\.js"[^\n]*\n(?:(?!^  \})[^\n]*\n)*?\s*s\.async = false;', re.M)
wrong, brought = late(JS, PAGES)
ok("on every page dialog-focus.js runs before every script that calls it, the fresh check's too, and app.css is there", not wrong, wrong)
ok("...only the page after signing in, which has no header, leaves it to loader.js", brought == ["welcome.html"], brought)
ok("...and loader.js has the scripts it adds run in its order, dialog-focus.js first", bool(IN_TURN.search(JS["loader.js"])) and not IN_TURN.search(JS["loader.js"].replace("s.async = false;", "s.defer = true;")))
TAG = re.search(r"<script\b[^>]*'js/dialog-focus\.js'[^>]*></script>\n", PAGES["_page_nav.html"])
TAG = TAG[0] if TAG else "no such line"
PLAIN = re.sub(r"\{% if.*?endif %\}", "", TAG)


def planted(page, change):
    return " ".join(late(JS, {**PAGES, page: change(PAGES[page])})[0])


WITH_HEADER = [n for n, t in PAGES.items() if n[0] != "_" and '"_page_nav.html"' in re.sub(r"\{#.*?#\}", "", t, flags=re.S)]
bare = planted("_page_nav.html", lambda t: t.replace(TAG, ""))
ok("planted: the line taken out of the header, the pages with one are named", all(f"{n}.html:" in bare for n in ("security", "settings", "account", "unusual", "activity")), bare)
waits = planted("_page_nav.html", lambda t: t.replace(TAG, PLAIN.replace("></script>", " defer></script>")))
ok("...made to wait (defer), the pages whose scripts do not wait", len(WITH_HEADER) > 15 and all(f"{n}:" in waits for n in WITH_HEADER if n != "account.html"), waits)
ok("...put behind the scripts, or under a condition, on a platform's page", all("index.html:" in planted("index.html", c) for c in (lambda t: t.replace(PLAIN, "") + PLAIN, lambda t: t.replace(PLAIN, "{% if lg_peace %}" + PLAIN + "{% endif %}"))))
ok("...a page without app.css", "security.html: without app.css" in planted("security.html", lambda t: t.replace("css/app.css", "css/other.css")))
ok("...and one more script that calls it, first on a page", "audit.html: new.js" in " ".join(late({**JS, "new.js": "LGDialogs.show(d);"}, {**PAGES, "audit.html": "<script src=\"{{ url_for('static', filename='js/new.js') }}\"></script>\n" + PAGES["audit.html"]})[0]))

print("8. Only the part between the head and the buttons scrolls")
look = {sel: [d for s, body in rules(shared) for d in body if s == sel] for sel in (".pop", ".pop-body")}
ok("the window itself does not scroll, its part pop-body does, and nothing in the section is held in place by sticky", ("overflow", "hidden") in look[".pop"] and ("overflow", "auto") in look[".pop-body"] and "sticky" not in shared)
CLASS = r'\bclass="(?:[^"]* )?%s[ "]'


def middles(js, pages):
    """Windows without exactly one part that scrolls, or with their head or buttons in it."""
    out = [f"{n}: {made} windows, {parts} parts that scroll" for n, t in js.items() for made, parts in
           [(len(re.findall(r"""\bel\("\w+", ["`](?:[^"`]* )?pop[ "`]""", t)), len(re.findall(r"""\bel\("\w+", "(?:[^"]* )?pop-body"\)""", t)))] if made != parts]
    for n, t in pages.items():
        for box in re.findall(rf"<section [^>]*{CLASS % 'pop'}.*?</section>", t, re.S):
            at, deep = re.search(rf"<div [^>]*{CLASS % 'pop-body'}[^>]*>", box), 0
            end = 0
            for m in re.finditer(r"<(/?)div\b", box[at.start():] if at else ""):
                deep += -1 if m[1] else 1
                if not deep:
                    end = at.start() + m.start()
                    break
            heads, feet = [m.start() for m in re.finditer(CLASS % "m-head", box)], [m.start() for m in re.finditer(CLASS % "(?:m-foot|pop-foot)", box)]
            if not end or len(re.findall(CLASS % "pop-body", box)) != 1 or not heads or heads[0] > at.start() or any(f < end for f in feet):
                out.append(f"{n}: {box[:110]}")
    return out


wrong = middles(JS, PAGES)
ok("every window, in the pages and in the scripts, has one such part, the head before it and the buttons after it", not wrong, wrong)
ONE = '<section class="pop" id="x"><header class="m-head"></header><div class="%s"><div>a</div>%s</div>%s</section>'
FOOT = '<footer class="m-foot"></footer>'
ok("planted: a window without it, one with its buttons in it and a script's window without it are found; a right one is not",
   all(middles({}, {"x.html": h}) for h in (ONE % ("m-body", "", FOOT), ONE % ("pop-body", FOOT, ""))) and middles({"x.js": 'el("section", "pop pop-s")'}, {}) and not middles({}, {"x.html": ONE % ("i-body pop-body", "", FOOT)}))

print("9. One press, one window")


def unguarded(js):
    """(functions that wait for an answer and then build a window, not one that a later press opens; those of them that a second press runs once more meanwhile)"""
    every, bare = [], []
    for n, t in js.items():
        if n == "dialog-focus.js":
            continue
        built = {m[2] for m in re.finditer(r"^( *)(?:async )?function (\w+)\([^\n]*\{\n.*?^\1\}", t, re.M | re.S) if "LGDialogs.show(" in m[0]}
        for m in re.finditer(r"^( *)async function (\w+)\([^\n]*\{\n(.*?)^\1\}", t, re.M | re.S):
            does, makes = re.sub(r"^( *)[^\n]*addEventListener\([^\n]*\{\n.*?^\1\}\);", "", m[3], flags=re.M | re.S), "|".join(built - {m[2]}) or "-"
            first, shown = re.search(rf"await (?!(?:{makes})\()", does), re.search(rf"LGDialogs\.show\(|(?<![\w.])(?:{makes})\(", does)
            if shown and first and first.start() < shown.start():
                every.append(f"{n} {m[2]}")
                before = does[:first.start()]
                if not re.search(r"if \(opening\) return\b", before) or "opening = true;" not in before or not re.search(r"finally \{ opening = false;", does):
                    bare.append(f"{n} {m[2]}")
    return every, bare


every, bare = unguarded(JS)
ok("the window for a source's key and the logo's are built after an answer, and a second press meanwhile does nothing", set(every) == {"source-keys.js open", "logo-tool.js open"} and not bare, (every, bare))
ok("...planted: without that they are found", len(unguarded({n: JS[n].replace("if (opening) return", "if (false) return") for n in ("source-keys.js", "logo-tool.js")})[1]) == 2)
ok("...the button of a key is busy meanwhile, not disabled, and free again whatever the answer was", re.search(r'opening = true; pressed\?\.setAttribute\("aria-busy", "true"\);[\s\S]*finally \{ opening = false; pressed\?\.removeAttribute\("aria-busy"\); \}\n    await window\.LGConfirmList\.tell', JS["source-keys.js"]))

print(f"\n{checks - len(fails)}/{checks} pop-up checks passed" + (f"; FAILED: {fails}" if fails else ""))
sys.exit(1 if fails else 0)
