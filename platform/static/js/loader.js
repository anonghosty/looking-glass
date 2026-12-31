/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · animated logo for loading and page transitions (shared by all pages).

   1. Loading: every element with class i-loading, stream-empty (while loading) or st-loading gets the animated logo
      in front of its text: the lens moves over lines of records as if searching them, the arc draws and the hit pulses.
   2. Transitions: LGLoader.go(url, label) shows a centred logo that draws itself with "Opening …", then navigates;
      on the next page LGLoader.arrive() shows the same logo and fades it out once the page is ready
      (LGLoader.ready() or after a short maximum). LGLoader.flash(label) is the same within one page
      (the intro opening the map).
   Lite display mode (html.lite, TVs / slow devices) and "reduce motion" get a still logo and no delays. */
(() => {
  "use strict";
  // the session ended (timeout, logout elsewhere, password changed): any API answer 401 goes to the login page,
  // and the same person comes back to the same place after signing in (keepPlace). Text typed and perhaps not saved is
  // not lost: it stays to be copied, and nothing else of the page does (keepText)
  const nativeFetch = window.fetch.bind(window);
  let leaving = false, staying = false;
  const typed = new Set();                       // the text fields the person wrote in
  document.addEventListener("input", (e) => { if (e.isTrusted && e.target.tagName === "TEXTAREA") typed.add(e.target); }, true);
  function signedOut() {
    leaving = true;
    dropPins();
    keepPlace();
    const signIn = () => { location.href = "/login"; };
    const texts = [...typed].filter((t) => t.isConnected && t.value.trim() && t.value !== t.defaultValue).map((t) => t.value);
    if (texts.length) keepText(texts, signIn); else signIn();
  }
  // this page with its "#" part, for this tab and with the person's opaque code: welcome.js takes it, for nobody else
  function keepPlace() {
    try {
      const who = document.body.dataset.user || document.getElementById("pageBack")?.dataset.who.split("|")[0];
      if (who) sessionStorage.setItem("lg.place", JSON.stringify([who, location.pathname + location.search + (location.hash || "")]));
    } catch { /* private mode, or a page without the code: the start page opens */ }
  }
  // The session has ended: the texts, the notice and Sign in are all that can be seen or reached, also by the keyboard and a
  // screen reader. The body is not drawn at all, nor is anything a script still puts into it; no window opens over this, and
  // window.fetch (below) sends nothing more. What a page sent another way, the server would refuse: the session is over
  function keepText(texts, signIn) {
    staying = true;
    document.title = "Signed out";
    HTMLDialogElement.prototype.showModal = () => {};
    for (const d of document.querySelectorAll("dialog[open]")) d.close();
    for (const f of document.querySelectorAll("iframe")) f.remove();
    document.body.style.setProperty("display", "none", "important");
    const make = (tag, style, more) => { const e = Object.assign(document.createElement(tag), more); Object.assign(e.style, style); return e; };
    const box = make("div", { position: "fixed", inset: "0", zIndex: "2147483647", overflow: "auto", boxSizing: "border-box", padding: "24px",
      display: "flex", flexDirection: "column", gap: "16px", background: "#1d1d22", color: "#ededef", font: "16px/1.5 system-ui, sans-serif" });
    const said = make("p", { margin: "0" }, { textContent: "You are signed out. Your text was perhaps not saved: copy it, then sign in." });
    said.setAttribute("role", "alert");
    const fields = texts.map((value, i) => {
      const t = make("textarea", { flex: "1 0 8em", boxSizing: "border-box", width: "100%", padding: "10px", resize: "vertical", background: "#26262d", color: "#ededef",
        border: "1px solid #6a6a76", borderRadius: "8px", font: "inherit" }, { value, readOnly: true });
      t.setAttribute("aria-label", texts.length > 1 ? `Your text, ${i + 1} of ${texts.length}` : "Your text");
      return t;
    });
    const go = make("button", { alignSelf: "flex-start", padding: "10px 18px", borderRadius: "8px", border: "1px solid #ededef", background: "#ededef", color: "#1d1d22", font: "inherit", cursor: "pointer" },
      { type: "button", textContent: "Sign in" });
    go.addEventListener("click", signIn);
    box.append(said, ...fields, go);
    document.documentElement.append(box);
    fields[0].focus();
  }
  // a person's press, key or scrolling is use of the session, whatever it asks of the server; what a page asks by itself is
  // not (auth.py, BY_ITSELF). Said once a minute at most; opening the page was use too. The wheel and the finger, never
  // "scroll": a script, a place found again and an animation cause that one too. "click": a screen reader's press has no other
  let usedAt = Date.now();
  function used(e) {
    if (!e.isTrusted || leaving || Date.now() - usedAt < 60000) return;
    usedAt = Date.now();
    window.fetch("/api/me", { cache: "no-store", lgRetry: false }).catch(() => { /* the next press says it again */ });
  }
  for (const what of ["pointerdown", "click", "keydown", "wheel", "touchmove"]) document.addEventListener(what, used, { capture: true, passive: true });
  // the map's pinned events (app.js, "tm.pins:<account>") hold full detail: removed when the session ends (an API
  // answer 401) and when the person logs out (any form posting to /logout), as well as on the login page (auth-card.js);
  // so are the notes of the Back button (page-back.js, "lg.back"), the leaving logo's words ("lg.arrive") and the page to come
  // back to ("lg.place"; an ended session notes its own after this)
  function dropPins() {
    try { for (const k of Object.keys(localStorage)) if (k === "tm.pins" || k.startsWith("tm.pins:")) localStorage.removeItem(k); }
    catch { /* private mode */ }
    try { sessionStorage.removeItem("lg.back"); sessionStorage.removeItem("lg.arrive"); sessionStorage.removeItem("lg.place"); }
    catch { /* private mode */ }
  }
  // not in the capture phase: a page that asks first (config-page.js) stops the form there, and Cancel keeps the pins
  document.addEventListener("submit", (e) => {
    const f = e.target;
    if (e.defaultPrevented) return;
    try { if (f && f.tagName === "FORM" && new URL(f.getAttribute("action") || "", location.href).pathname === "/logout") dropPins(); } catch { /* not a form address */ }
  });
  // Looking Glass could not be reached (r90: never the browser's own error text on a page): a READ (GET or HEAD) that
  // got no answer, or a gateway page instead of Looking Glass's answer (502, 503, 504 that is not JSON), is tried again
  // on its own after 2, 4, 8 and 15 s, saying so in plain words in a small line at the foot of the page (or through
  // the caller's lgWait(text)); after the last try that line offers Retry. An ACTION (POST, PUT, PATCH, DELETE) is
  // never sent again on its own: it could be done twice. The page words what happened with LGLoader.errorText.
  const UNREACH = "Looking Glass could not be reached just now (it may be restarting).";
  const WAITING = `${UNREACH} Trying again…`;
  const WAITS = [2000, 4000, 8000, 15000];
  // too many requests from this address (abuse_gate.py: 429, Retry-After 1): a read waits that long and up to a second more,
  // so that the pages behind one address do not all ask again at once. Longer times are other limits: their answer stands.
  const BUSY = "Many requests from your network at once.";
  const busyFor = (r) => { const s = r.status === 429 ? Number(r.headers.get("Retry-After")) : 0; return s > 0 && s <= 2 ? s : 0; };
  // the browsers' own words for a request that got no answer (Chrome and Edge, Firefox, Safari, older ones), for an
  // answer that was not JSON (a gateway or sign-in page instead of Looking Glass's answer) and a gateway's status line
  const NET_RE = /^(Failed to fetch|NetworkError when attempting to fetch resource|Load failed|Network request failed|The network connection was lost|The Internet connection appears to be offline|A network error occurred|net::ERR_)/i;
  const JSON_RE = /" is not valid JSON|^Unexpected token|^Unexpected end of JSON input|^Unexpected non-whitespace character|^JSON\.parse:|^JSON Parse error|^The string did not match the expected pattern|^Unrecognized token/i;
  const GATEWAY_RE = /^50[234]\b/;
  const msgOf = (e) => (typeof e === "string" ? e : String((e && e.message) || ""));
  /** true when no usable answer came from Looking Glass: no answer at all, or something that is not its JSON */
  function lost(e) {
    if (!e) return false;
    const m = msgOf(e);
    return e.unreachable === true || e.name === "SyntaxError" || e.name === "TimeoutError"
      || NET_RE.test(m) || JSON_RE.test(m) || GATEWAY_RE.test(m);
  }
  // a promise that failed and that nothing on the page caught (loader.js is on every page but the sign-in ones): it stays
  // an error in the browser's console, with one line in plain words (once for each error). Nothing is shown on the page:
  // what to say there belongs to the part that failed. A request or a page animation that was stopped is no error.
  // One exception: the question window (confirm-list.js) did not load. A button that asks first then does nothing, and
  // the foot of the page says so at every press.
  const told = new Set();
  function uncaught(e) {
    const why = e.reason, name = (why && why.name) || "", text = String((why && why.message) || why || "");
    if (name === "AbortError" || (/^(InvalidState|Timeout)Error$/.test(name) && /transition/i.test(text))) { e.preventDefault(); return; }
    if (name === "TypeError" && !window.LGConfirmList && [...document.scripts].some((s) => s.src.includes("/confirm-list.js")) && !lost(why)) {
      netLine("Part of this page did not load, so a button that asks you first does nothing. Reload the page, then try again.", false, true);
    }
    const key = `${name}: ${text}`;
    if (told.has(key) || told.size >= 20) return;
    told.add(key);
    console.warn("Looking Glass: a step on this page failed and no part of the page handled it. The error:", why);
  }
  window.addEventListener("unhandledrejection", uncaught);
  const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
  // the line at the foot of the page while reads are being tried again (built with the DOM: no HTML, no inline style
  // attribute; the CSSOM is allowed by the page's Content-Security-Policy)
  let netBar = null, netWaiting = 0, netKept = false;
  // keep: words that are not about the connection, so the next answer of the server does not take them away
  function netLine(text, retry, keep) {
    if (!document.body) return;
    netKept = keep === true;
    if (!netBar) {
      netBar = document.createElement("div"); netBar.className = "lg-net-bar"; netBar.setAttribute("role", "status");
      Object.assign(netBar.style, { position: "fixed", left: "50%", bottom: "16px", transform: "translateX(-50%)", zIndex: "2147483000",
        maxWidth: "calc(100vw - 32px)", boxSizing: "border-box", display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap",
        padding: "8px 14px", borderRadius: "10px", background: "#1d1d22", color: "#ededef", border: "1px solid #3a3a42",
        boxShadow: "0 6px 24px rgba(0,0,0,.35)", font: "14px/1.4 system-ui, sans-serif" });
    }
    const span = document.createElement("span"); span.textContent = text;
    netBar.replaceChildren(span);
    if (retry) {
      const b = document.createElement("button"); b.type = "button"; b.className = "pill-btn"; b.textContent = "Retry";
      b.title = "Opens this page again, which reads everything again";
      b.addEventListener("click", () => { span.textContent = WAITING; b.disabled = true; location.reload(); });
      netBar.append(b);
    }
    if (!netBar.isConnected) document.body.append(netBar);
  }
  const netHide = () => { if (netBar && !netWaiting && !netKept) netBar.remove(); };
  window.fetch = async (input, init) => {
    if (staying) return new Promise(() => {});    // signed out, and only the person's own text is left (keepText): no answer comes
    const opts = init || {};
    const method = String(opts.method || (input instanceof Request ? input.method : "GET")).toUpperCase();
    const again = (method === "GET" || method === "HEAD") && opts.lgRetry !== false;
    const onWait = typeof opts.lgWait === "function" ? opts.lgWait : null;
    if (window.LGHand?.scripted() && new URL(input instanceof Request ? input.url : String(input), location.href).origin === location.origin) {
      const headers = new Headers(opts.headers || (input instanceof Request ? input.headers : undefined));
      headers.set("X-LG-Scripted", "1");         // hand-click.js: a high-value action is then refused (stepup.py)
      init = { ...opts, headers };
    }
    let r = null, waited = false;
    try {
      for (let i = 0; ; i++) {
        let failed = null, busy = 0;
        try {
          r = await nativeFetch(input, init);
          if (again && i < WAITS.length && [502, 503, 504].includes(r.status) && !/json/i.test(r.headers.get("Content-Type") || "")) failed = "gateway";
          else if (again && i < WAITS.length && (busy = busyFor(r))) failed = "busy";
        } catch (e) {
          if (!again || !lost(e) || opts.signal?.aborted) throw e;
          if (i >= WAITS.length) {
            const out = new Error(UNREACH); out.unreachable = true; out.lgTried = true; out.cause = e;
            throw out;
          }
          failed = e;
        }
        if (!failed) break;
        const words = busy ? `${BUSY} Waiting a moment…` : WAITING;
        if (onWait) onWait(words);
        else { if (!waited) netWaiting++; netLine(words); }
        waited = true;
        await sleep(busy ? (busy + Math.random()) * 1000 : WAITS[i]);
        if (opts.signal?.aborted) throw new DOMException("The request was stopped.", "AbortError");
      }
    } catch (e) {
      if (waited && !onWait) { netWaiting--; if (e && e.lgTried) netLine(UNREACH, true); else netHide(); }
      throw e;
    }
    if (waited && !onWait) netWaiting--;
    if (r.ok) netHide();                         // Looking Glass answers again: the line goes
    else if (waited && !onWait && r.status >= 500) netLine(UNREACH, true);
    else if (waited && !onWait && busyFor(r)) netLine(BUSY, true);
    // a high-value action asks for a fresh check first (stepup.py, the user 2026-11-24): the person confirms with a
    // passkey or an authenticator code in a small dialog (lg-stepup.js), then the same request is sent once more,
    // with the one-time grant for an action that asks every time. Cancelled or failed: the refusal stands.
    if (r.status === 403 && !opts.lgStepupDone && /json/i.test(r.headers.get("Content-Type") || "")) {
      const info = await r.clone().json().catch(() => null);
      if (info && info.stepup && window.LGStepUp?.ask) {
        const path = new URL(input instanceof Request ? input.url : String(input), location.href).pathname;
        const res = await window.LGStepUp.ask(info, { method, path });
        if (res && res.ok) {
          const headers = new Headers(opts.headers || (input instanceof Request ? input.headers : undefined));
          if (res.grant) headers.set("X-LG-Stepup", res.grant);
          return window.fetch(input, { ...opts, headers, lgStepupDone: true });
        }
      }
    }
    if (r.status === 401 && !leaving) signedOut();
    return r;
  };
  const calm = () => document.documentElement.classList.contains("lite") || matchMedia("(prefers-reduced-motion: reduce)").matches;
  // the logo and the full-screen cover come from arrive-fade.js (LGLogo, in the <head> of every page that has this
  // file, tests/check_arrive_cover.py): the same logo, drawn from one place, also before this file runs (n21)
  const svg = (size = 28) => (window.LGLogo ? window.LGLogo.svg(size) : "");
  // the X of every Close button a script builds: drawn, as the templates have it, never a character (whose place in the
  // button depends on the font). 16 px; 18 in the map's large windows
  const closeIcon = (size = 16) => {
    const NS = "http://www.w3.org/2000/svg", icon = document.createElementNS(NS, "svg"), p = document.createElementNS(NS, "path");
    icon.setAttribute("viewBox", "0 0 24 24"); icon.setAttribute("width", size); icon.setAttribute("height", size); icon.setAttribute("aria-hidden", "true");
    p.setAttribute("fill", "currentColor"); p.setAttribute("d", "M6.4 5 12 10.6 17.6 5 19 6.4 13.4 12l5.6 5.6-1.4 1.4-5.6-5.6L6.4 19 5 17.6l5.6-5.6L5 6.4z");
    icon.append(p);
    return icon;
  };

  // ---- 1. loading messages get the searching logo
  // svc-loading, kbn-loading, mp-loading: the services, notes and Malpedia panes' own lines (2026-11-15: they had no logo)
  const SELECTOR = ".i-loading, .st-loading, .stream-empty, .lg-loading, .svc-loading, .kbn-loading, .mp-loading";
  function decorate(node) {
    if (!node || node.querySelector?.(":scope > .lg-logo-wrap")) return;
    if (node.classList.contains("stream-empty") && !/waiting|loading/i.test(node.textContent)) return;
    const wrap = document.createElement("span"); wrap.className = "lg-logo-wrap searching"; wrap.innerHTML = svg(node.classList.contains("i-loading") ? 34 : 26);
    node.prepend(wrap);
    node.classList.add("lg-has-logo");
  }
  function scan(root) {
    if (!(root instanceof Element)) return;
    if (root.matches(SELECTOR)) decorate(root);
    for (const n of root.querySelectorAll(SELECTOR)) decorate(n);
  }
  const mo = new MutationObserver((list) => {
    for (const m of list) {
      for (const n of m.addedNodes) scan(n);
      if (m.type === "characterData" || m.type === "childList") {
        const t = m.target instanceof Element ? m.target : m.target.parentElement;
        if (t && t.matches?.(SELECTOR)) decorate(t);
      }
    }
  });
  function start() { scan(document.body); mo.observe(document.body, { childList: true, subtree: true, characterData: true }); }
  if (document.body) start(); else document.addEventListener("DOMContentLoaded", start);

  // ---- 2. page transitions with the drawing logo
  function overlay() {
    let o = document.getElementById("lgTransition");
    if (!o) {
      if (window.LGLogo) o = window.LGLogo.cover();
      else {
        o = document.createElement("div"); o.id = "lgTransition"; o.className = "lg-transition"; o.setAttribute("role", "status");
        o.innerHTML = `<div class="lg-transition-box"><span class="lg-logo-wrap drawing"></span><div class="lg-transition-label"></div><div class="lg-transition-sub">Looking Glass</div></div>`;
      }
      document.body.append(o);
    }
    return o;
  }
  // the logo draws itself ONCE (2026-11-15: "it seems it loads twice"): already on screen, only its words change; arriving
  // from another page (which drew it as it left) it carries on, already drawn, instead of drawing again
  function show(label, carryOn) {
    const o = overlay(); o.querySelector(".lg-transition-label").textContent = label || "";
    const w = o.querySelector(".lg-logo-wrap");
    const already = o.classList.contains("on") && !o.classList.contains("leaving");
    // r26b: a cover going up sways from the clock's point (arrive-fade.js, LGLogo.phase); one already up keeps its own
    if (!o.classList.contains("on")) window.LGLogo?.phase?.(o);
    o.classList.remove("leaving"); o.classList.add("on");
    if (already && carryOn !== true) return o;
    // n21e: "still" (an arrival) keeps the drawn logo as it is; true (busy() over the arrival) starts it searching
    if (carryOn === "still") return o;
    if (carryOn) { w.classList.remove("drawing", "drawn"); w.classList.add("searching"); return o; }
    w.classList.remove("searching", "drawing", "drawn"); void w.offsetWidth; w.classList.add("drawing");
    return o;
  }
  // n21e: the drawing is always seen to its end (the rim, the handle, then the arc, ~1.05 s in app.css): the page being
  // left moves on, and a page that drew it on loading fades it out, only then. The drawing's end is its own (the arc's
  // animation finished), not a clock: on a busy page the drawing starts late, and a clock would cut it (measured on
  // the test system: the arc not begun after 1.2 s). Already ended, or no drawing: at once. Never longer than DRAW_MAX.
  const DRAW_MAX = 2500;
  function afterDrawing(o, then) {
    const arc = o && o.querySelector(".lg-logo-wrap.drawing .lgl-arc");
    const a = arc && arc.getAnimations ? arc.getAnimations()[0] : null;
    if (!a || calm() || a.playState === "finished") { then(); return; }
    let done = false;
    const go = () => { if (!done) { done = true; then(); } };
    a.finished.then(go, go);
    setTimeout(go, DRAW_MAX);
  }
  // away from this page, for go() and back() alike. Entries that are not saved are asked about here, before the logo: a page is not told
  // for certain how the browser's own question was answered. No question window here: the browser asks, and no logo is raised
  function leave(withLogo, plain) {
    if (window.dispatchEvent(new Event("beforeunload", { cancelable: true }))) { withLogo(() => {}); return; }
    if (!window.LGConfirmList) { plain(); return; }
    const answer = window.LGConfirmList.ask({ title: "Leave this page", text: "You have entries that are not saved yet. Leave without saving them?", yes: "Leave", danger: true });
    window.LGLoader.later(answer.then((yes) => { if (yes) withLogo(unasked); }), plain);
  }
  // Leave was the answer: the browser does not ask again, for this one leaving. An address that opens no page leaves this one standing: entries
  // made after that are new ones, and whatever makes them (a press, a key, words put in) has the browser ask as before
  function unasked() {
    anew = true;
    for (const what of ["pointerdown", "click", "keydown", "input"]) window.addEventListener(what, () => { anew = false; }, { capture: true, once: true });
  }
  // quick: an arrival's cover only fades out, over --motion-out (n21); otherwise the logo's own leaving (zoom and fade)
  function hide(quick) {
    document.documentElement.classList.remove("lg-arriving");
    const o = document.getElementById("lgTransition"); if (!o || !o.classList.contains("on")) return;
    o.classList.toggle("lg-quick", quick === true); o.classList.add("leaving");
    setTimeout(() => o.classList.remove("on", "leaving", "lg-quick"), calm() ? 0 : quick === true ? 130 : 520);
  }
  const LABELS = { "/advisory/": "Opening the advisory", "/advisory": "Opening the advisory portal", "/findings": "Opening the findings",
    "/review/": "Opening the review", "/combinations": "Opening the combination search", "/management": "Opening the Executive portal",
    "/intel/": "Opening the analyst's selection", "/intelligence": "Opening Abused or Compromised", "/audit": "Opening the Audit portal", "/activity": "Opening LG Activity", "/incident": "Opening the incident assessment", "/overview": "Opening the overview",
    "/publicly-accessible-services": "Opening publicly accessible / vulnerable services", "/services": "Opening publicly accessible / vulnerable services", "/network-communications": "Opening reported network communications", "/settings": "Opening settings", "/security": "Opening security",
    "/definitions": "Opening definitions and intel", "/admin": "Opening administration", "/?intro": "Opening the overview", "/": "Opening the overview" };
  const labelFor = (url) => LABELS[Object.keys(LABELS).find((k) => url.startsWith(k) && (k !== "/" || url === "/"))] || "Opening";
  let arrived = null, arriveTimer = null, fading = false, arriving = false;
  // the black cover of a sign-in arrival (arrive-fade.js): faded away when the page is ready (soft), or taken away at
  // once under the logo when the logo had to come (the logo then fades as on any other arrival)
  function uncover(soft) {
    const root = document.documentElement;
    if (!root.classList.contains("lg-fadein")) { fading = false; return; }
    if (!fading) return;
    fading = false;
    if (!soft) { root.classList.remove("lg-fadein", "lg-fadein-go"); return; }
    if (document.getElementById("lgTransition")?.classList.contains("on")) { root.classList.remove("lg-fadein"); hide(); return; }
    root.classList.add("lg-fadein-go");
    setTimeout(() => root.classList.remove("lg-fadein", "lg-fadein-go"), 800);
  }
  const pending = new Set();       // the cards still loading as the page fades in after signing in (LGLoader.wait)
  // r26: the first content of a page whose first view is one load (the map, app.js; the Executive, management.js),
  // handed over with LGLoader.holdArrival while the arrival's cover is up. The cover stays until it is in, never longer
  // than ARRIVE_MAX from arrive() (measured on the test machine: the map's slowest first view 5361 ms); past that the page's
  // cards show their own loading lines. A set of its own: wait() and the sign-in fade do not change.
  // Such a page says so in its markup (<body data-lg-hold-arrival>, the Architect 2026-12-09): arrive() reads it, so the
  // 150 ms timer never releases the cover before the page's script has had the chance to hand its content over, however
  // late that script runs. Pages without the attribute are as before.
  // The one pair of times: ARRIVE_MAX = 8000 ms here; arrive-fade.js's SAFETY = 10000 ms (ARRIVE_MAX + 2000) takes the
  // cover down even if this file fails.
  const held = new Set();
  const ARRIVE_MAX = 8000;
  let arriveAt = 0, arriveMax = null, declared = false, taken = false;
  window.LGLoader = {
    /** a card that loads when the page opens. Right after signing in (the black cover, arrive-fade.js) the page fades
        in only once it, and every other card registered this way, has its data. It never raises the full-screen logo
        (n21, the user 2026-12-08: "the loading animation breaks and loads again when the page is showing"): once the
        page is painted, a card shows its own loading line. Returns the promise it was given. */
    wait(p) {
      if (!fading) return p;
      // never longer than 15 s for one card: a request that hangs must not keep the page covered
      const q = Promise.race([Promise.resolve(p).catch(() => {}), new Promise((r) => setTimeout(r, 15000))]);
      pending.add(q);
      window.LGLoader.later(q.finally(() => pending.delete(q)));
      return p;
    },
    /** r26: the page's first content (p, a promise settled once it is drawn). While the arrival's cover is up it
        stays until p settles (a failed p counts as settled), never longer than ARRIVE_MAX from arrive(). It never
        raises a cover: once the cover is gone, or when there was none to keep (Lite and reduced motion take it down at
        once, a page without the head cover never had it), this does nothing. label names what is waited for, for the
        reader of the call only (nothing shows it). Returns the promise it was given. */
    holdArrival(p, label) {
      if (!arriving || calm()) return p;
      const left = Math.max(0, ARRIVE_MAX - (Date.now() - arriveAt));
      const q = Promise.race([Promise.resolve(p).catch(() => {}), new Promise((r) => setTimeout(r, left))]);
      held.add(q); taken = true;
      // the last of what is held is in: the cover goes then, whether or not the page calls ready() itself
      window.LGLoader.later(q.finally(() => { held.delete(q); if (arriving && !held.size) window.LGLoader.ready(); }));
      return p;
    },
    /** how long, at most, holdArrival keeps the arrival's cover (ms from arrive()) */
    ARRIVE_MAX,
    svg,
    closeIcon,
    /** leave for another page with the logo animation */
    go(url, label) {
      // a place on THIS page (only the #part differs, e.g. the bell's /settings#monitor while on Settings): the browser
      // would only scroll, nothing would arrive to take the logo down (2026-11-25: stuck on "Opening settings"). Open
      // the page again at that place instead, without the logo.
      const u = new URL(url, location.href);
      if (u.origin === location.origin && u.pathname === location.pathname && u.search === location.search) {
        if (u.hash && u.hash !== location.hash) location.hash = u.hash;
        location.reload();
        return;
      }
      const text = label || labelFor(url);
      leave((said) => {
        try { sessionStorage.setItem("lg.arrive", text); } catch { /* private mode */ }
        document.documentElement.classList.add("lg-leaving");      // n21f: the page's own frame loop stands still (app.js)
        afterDrawing(show(text), () => { said(); location.href = url; });
      }, () => { location.href = url; });
    },
    /** the same for the page the Back button goes to (page-back.js): step() asks the browser to go back in its history.
        Not gone after all, and the browser says so: the logo is taken down */
    back(step, path) {
      const text = labelFor(path), root = document.documentElement;
      const start = (stays) => {
        const { committed, finished } = step();
        finished.catch(() => {});                                // committed says it already
        committed.catch(stays);
      };
      leave((said) => {
        try { sessionStorage.setItem("lg.arrive", text); } catch { /* private mode */ }
        root.classList.add("lg-leaving");
        afterDrawing(show(text), () => {
          said();
          start(() => {
            try { sessionStorage.removeItem("lg.arrive"); } catch { /* private mode */ }
            root.classList.remove("lg-leaving"); anew = false; hide();
          });
        });
      }, () => start(() => {}));
    },
    /** on arrival: the logo the last page showed is already on screen (arrive-fade.js, from the first frame); it only
        fades out, as soon as the page is drawn (n21) */
    arrive() {
      let text = null;
      try { text = sessionStorage.getItem("lg.arrive"); sessionStorage.removeItem("lg.arrive"); } catch { /* */ }
      // n21e: no mark (a reload, a typed address, a link from outside) has the cover too (arrive-fade.js), below
      if (text === "fade") {        // right after signing in: the page fades in from black (arrive-fade.js), no logo
        const root = document.documentElement;
        if (!root.classList.contains("lg-fadein")) return;          // no cover (motion off, or a page without it)
        fading = true; arrived = Date.now();
        // slow to be ready: the logo after ~1.5 s, as the fallback only (the architect, 2026-12-02), over the cover
        arriveTimer = setTimeout(() => { if (fading) { show("Opening Looking Glass"); uncover(false); } }, 1500);
        // ready once the page has loaded and every card it registered (LGLoader.wait) has its data
        const go = () => setTimeout(() => window.LGLoader.ready(), 150);
        if (document.readyState === "complete") go(); else addEventListener("load", go, { once: true });
        return;
      }
      // n21 (measured in the user's Chrome: the page was painted, then the logo faded in over it again for ~1.3 s):
      // the cover is up from the first frame (arrive-fade.js, html.lg-arriving: full strength, no fade-in). Without it
      // (a page that does not have the head script) nothing is raised now: the page is already painted.
      if (!document.documentElement.classList.contains("lg-arriving")) return;
      // the cover as arrive-fade.js put it (drawn and still from another page; drawing itself on any other load): only
      // its words are set again
      show(text || document.querySelector("#lgTransition .lg-transition-label")?.textContent || "", "still");
      arrived = Date.now(); arriving = true; arriveAt = arrived;
      // r26: a page whose markup says it holds the arrival (data-lg-hold-arrival): decided here, before any timer
      // (Lite and reduced motion: never held, the cover goes at once as before)
      declared = !calm() && !!document.body?.hasAttribute("data-lg-hold-arrival"); taken = false;
      // a page that is ready at once loses the cover at once (its ready() call); any other one after ~150 ms at most,
      // its cards then show their own loading lines. Never a minimum time on screen on arrival.
      arriveTimer = setTimeout(() => window.LGLoader.ready(), calm() ? 0 : 150);
      // r26: a page that handed over its first content (holdArrival) keeps the cover until that is in; this timer
      // takes it down at ARRIVE_MAX all the same, even should a promise never settle
      clearTimeout(arriveMax);
      arriveMax = setTimeout(() => { if (!arriving) return; declared = false; held.clear(); window.LGLoader.ready(); }, ARRIVE_MAX);
    },
    /** the page has its data: the logo fades into the platform (arriving: at once; after busy(): at least ~0.7 s on
        screen, so an answer that comes quickly does not just flicker) */
    ready() {
      if (arrived == null) return;
      if (arriving) {                              // n21: the arrival's cover only fades out, over --motion-out
        // r26: first content still coming (holdArrival): the cover stays until it is in (ARRIVE_MAX at most); nothing
        // held: as before. A busy() meanwhile has taken the cover over: this then does nothing.
        if (held.size) { window.LGLoader.later(Promise.allSettled([...held]).then(() => { if (arriving) window.LGLoader.ready(); })); return; }
        // a page that declared its hold and has not taken it yet (its script still to run): the cover waits for it
        if (declared && !taken) return;
        arriving = false; arrived = null; clearTimeout(arriveTimer); clearTimeout(arriveMax);
        // n21e: a logo drawing itself (a reload) is seen to its end first, then the one fade
        afterDrawing(document.getElementById("lgTransition"), () => { if (arrived == null) hide(true); });   // busy() since: its logo stays
        return;
      }
      if (fading && pending.size) {                // after signing in: the black stays until the cards are in
        window.LGLoader.later(Promise.allSettled([...pending]).then(() => window.LGLoader.ready()));
        return;
      }
      if (fading) {                                // after signing in: the page is ready, the black fades away
        arrived = null; clearTimeout(arriveTimer); uncover(true);
        return;
      }
      const wait = calm() ? 0 : Math.max(0, 700 - (Date.now() - arrived));
      arrived = null; clearTimeout(arriveTimer);
      setTimeout(hide, wait);
    },
    /** a card that fills itself from the server (2026-11-15: "any card loading with data uses the loading animation,
        so cards never break"): it is shown at once with its loading line, its body hidden, and only drawn when
        everything it needs has come; hidden again if work() says there is nothing for this person (returns false) */
    async card(el, label, work) {
      if (!el) return work();
      el.hidden = false;
      let shown;
      await window.LGLoader.pane(el, label, async () => { shown = await work(); });
      if (shown === false) el.hidden = true;
      return shown;
    },
    /** something the person just did (save, verify, generate, open a record): the logo until ready() (at least ~0.7 s
        on screen). n21: never over a page that is opening (the user 2026-12-08: "the loading animation breaks and loads
        again when the page is showing"): with no click or key just before it (the browser's user activation), a page's
        own load shows its loading lines instead and this does nothing. {always: true}: a page that is itself only the
        animation (welcome.js, the dive after signing in). */
    busy(label, opts) {
      const acted = !navigator.userActivation || navigator.userActivation.isActive;
      if (!acted && !(opts && opts.always)) return;
      const carry = arriving;                      // the arrival's logo is still up: carry it on, do not draw again
      arriving = false; document.documentElement.classList.remove("lg-arriving");
      clearTimeout(arriveTimer); arrived = Date.now(); show(label, carry);
      arriveTimer = setTimeout(() => window.LGLoader.ready(), 20000);
    },
    /** within one page (intro -> map): logo, then the platform appears */
    flash(label, ms = 900) {
      show(label); setTimeout(hide, calm() ? 0 : ms);
    },
    /** a tab or pane that loads its data: its loading line with the searching logo under the heading, the rest of the
        pane hidden, until work() settles (at least ~0.45 s, so a quick answer does not just flicker) */
    async pane(el, label, work) {
      if (!el) return work();
      el.querySelector(":scope > .lg-pane-loading")?.remove();
      const line = document.createElement("div"); line.className = "st-loading lg-pane-loading"; line.setAttribute("role", "status");
      line.textContent = label || "Loading…";
      const head = el.querySelector(":scope > header, :scope > h2"); if (head) head.after(line); else el.prepend(line);
      el.classList.add("lg-pane-busy");
      const t0 = Date.now();
      try { return await work(); } finally {
        const wait = calm() ? 0 : Math.max(0, 450 - (Date.now() - t0));
        await new Promise((r) => setTimeout(r, wait));
        line.remove(); el.classList.remove("lg-pane-busy");
      }
    },
    hide,
    /** the plain words when the server could not be reached (a restart, a dropped connection), never the browser's
        own "Failed to fetch" */
    UNREACHABLE: UNREACH,
    /** the same while a read is tried again on its own (2, 4, 8, 15 s) */
    WAITING,
    /** an action (save, send, approve…) that got no usable answer: never sent again on its own (it could be done twice) */
    NOT_DONE: "Looking Glass could not be reached (it may be restarting), so this may not have been done. Try again in a moment; if you are not sure, open the page again to check first.",
    /** true for an error that means the request never got an answer (fetch's TypeError), not a refusal */
    unreachable(e) { return !!e && (e.name === "TypeError" || e.unreachable === true); },
    /** true when no usable answer came from Looking Glass: none at all (the browser's "Failed to fetch", "NetworkError
        when attempting to fetch resource.", "Load failed"), or one that is not its JSON (a gateway page) */
    lost,
    /** after a pressed Retry, which is gone or switched off by then: the keyboard goes on at `to` (the new Retry, else the
        loaded part or its heading), unless the person went somewhere else meanwhile */
    focusOn(to, pressed) {
      const at = document.activeElement;
      if (!to || (at && at !== document.body && at !== pressed)) return;
      if (!to.matches("button, a[href]")) to.tabIndex = -1;
      to.focus({ preventScroll: true });
    },
    /** A step nobody waits for (an event's own work, a refresh). When it fails, say(words) tells the person, where
        something of theirs stands still; the error itself is in the console either way, as for any promise nothing caught. */
    later(step, say) {
      step.catch((e) => {
        if (!say) { uncaught({ reason: e, preventDefault() {} }); return; }
        console.warn("Looking Glass: a step on this page failed, and the page says so. The error:", e);
        say(window.LGLoader.errorText(e, true));
      });
    },
    /** Words at the foot of the page, for what no part of the page in sight can say; they stay until the page is left. */
    foot: (text) => netLine(text, false, true),
    /** What a page says where a list is empty: `words`, or that the reports are still awaited when the answer names
        an awaited day (schedule.py awaited_words: the same words). how: "some" when a part of the day's reports is
        in, "short" under a figure or beside a name. */
    none(awaited, words, how) {
      if (!awaited) return words;
      if (how === "short") return "reports still awaited";
      return how === "some" ? `The reports of ${awaited} are still awaited: these figures hold only what has arrived so far.`
        : `Nothing yet: the reports of ${awaited} are still awaited.`;
    },
    /** The words a page shows for a caught error (r90: one shared function, tests/check_error_text.py). The server's
        own message (an Error the page made from its JSON "error") is kept as it is; the browser's own text never
        reaches the page: no answer or no JSON answer gives UNREACHABLE for a read and NOT_DONE for an action
        (action = true: the person clicked to change something); a fault in the page's script gives plain words. */
    errorText(e, action) {
      if (lost(e)) return action ? window.LGLoader.NOT_DONE : UNREACH;
      const m = msgOf(e).trim();
      const own = typeof e === "string" || !!e && (!e.name || e.name === "Error");     // words a page or the server wrote
      if (own && m) return m;
      return action ? "That did not work, so it may not have been done. Try again in a moment." : "Something went wrong on this page. Open it again to try once more.";
    },
    /** a request and its JSON answer ({r, j, tries}; j is {} when the answer is not JSON): a read is tried again on its
        own after 2, 4, 8 and 15 s when Looking Glass could not be reached (onWait(text) says so meanwhile, instead of
        the line at the foot of the page), then it throws an error that lost() knows; an action is sent once */
    async ask(url, opts, onWait) {
      let tries = 0;
      const r = await fetch(url, { credentials: "same-origin", ...opts, lgWait: (text) => { tries++; onWait?.(text); } });
      const j = await r.json().catch(() => ({}));
      return { r, j, tries };
    },
    /** a file from the server (r89, the user 2026-11-21: quarterly downloads failed with "Network error"): through
        fetch, a blob and a temporary link, never a plain <a href download> (on a self-signed certificate the browser's
        download manager makes its own request, which often fails before it reaches Looking Glass). The button shows
        that it is busy; the file name comes from Content-Disposition; when Looking Glass could not be reached it tries
        once more on its own. The server seals, stamps and audit-logs the file as before (the same route).
        Returns {ok, message}: message is plain words for the page to show. */
    /** Every download of the platform goes through here (r89: one shared function, tests/check_downloads.py).
        options: button (shown busy), busy (its words meanwhile), name (when the server gives none), method, body and
        headers (a POST with the CSRF token). Returns {ok, message, status, data, headers, name}: message is plain
        words for the page to show (empty on success); status and data (the server's JSON answer) let a page act on a
        refusal itself (a search that expired, a review that is not decided yet); headers and blob are the file's
        response headers and content (the Audit portal shows the package's head and SHA-256). */
    async download(url, { button, name, busy, method, body, headers } = {}) {
      const b = button || null;
      if (b && b.getAttribute("aria-busy") === "true") return { ok: false, message: "" };
      const kept = b ? [...b.childNodes] : [];
      if (b) {
        b.setAttribute("aria-busy", "true"); b.disabled = true;
        b.classList.add("lg-loading"); b.textContent = busy || "Downloading…";
      }
      const restore = () => {
        if (!b) return;
        b.classList.remove("lg-loading", "lg-has-logo"); b.replaceChildren(...kept);
        b.disabled = false; b.removeAttribute("aria-busy");
      };
      try {
        const r = await window.LGLoader.fetchOnceMore(url, { method: method || "GET", body, headers, credentials: "same-origin", cache: "no-store" });
        if (!r.ok) {
          let data = {};
          try { data = (await r.json()) || {}; } catch { /* not JSON */ }
          return { ok: false, status: r.status, data, message: window.LGLoader.downloadMessage(null, data.error || `Looking Glass answered ${r.status}`) };
        }
        const blob = await r.blob();
        const file = window.LGLoader.fileName(r.headers.get("Content-Disposition")) || name || "looking-glass-download";
        window.LGLoader.saveBlob(blob, file);
        return { ok: true, status: r.status, message: "", headers: r.headers, name: file, blob };
      } catch (e) {
        return { ok: false, status: 0, message: window.LGLoader.downloadMessage(e) };
      } finally { restore(); }
    },
    /** the data for a file the page builds itself (a drill-down list saved as CSV with saveBlob): fetched like
        download(), once more when Looking Glass could not be reached, with the same plain words.
        Returns {ok, status, data, message}. */
    async fetchForFile(url) {
      try {
        const r = await window.LGLoader.fetchOnceMore(url, { credentials: "same-origin", cache: "no-store" });
        let data = {};
        try { data = (await r.json()) || {}; } catch { /* not JSON */ }
        if (!r.ok) return { ok: false, status: r.status, data, message: window.LGLoader.downloadMessage(null, data.error || `Looking Glass answered ${r.status}`) };
        return { ok: true, status: r.status, data, message: "" };
      } catch (e) {
        return { ok: false, status: 0, data: {}, message: window.LGLoader.downloadMessage(e) };
      }
    },
    /** ask(): a fetch (X-LG-Poll: 1) whose figures may still be being worked out (being_worked.py): asked again until they
        are in, 3 minutes at most. on(): false once nobody waits for it. Returns the last answer, as fetch gives it. */
    async untilIn(ask, on) {
      const until = Date.now() + 180000;
      for (;;) {
        const r = await ask();
        if (r.status !== 202 || (on && !on()) || Date.now() > until) return r;
        await new Promise((ok) => setTimeout(ok, 3000));
      }
    },
    /** fetch, trying once more on its own when Looking Glass could not be reached (a restart takes seconds) */
    async fetchOnceMore(url, opts) {
      let r = null;
      for (let attempt = 0; attempt < 2 && !r; attempt++) {
        try { r = await fetch(url, opts); }
        catch (e) {
          if (!window.LGLoader.unreachable(e) || attempt || e.lgTried) throw e;     // lgTried: a read already tried 2, 4, 8, 15 s
          await new Promise((ok) => setTimeout(ok, 1500));
        }
      }
      return r;
    },
    /** the plain words for a download that did not finish: e (an error thrown) or why (the server's own words) */
    downloadMessage(e, why) {
      if (why) return `The download did not finish: ${why}`;
      return window.LGLoader.unreachable(e)
        ? "The download did not finish: Looking Glass could not be reached (it may be restarting). Try again."
        : "The download did not finish. Try again.";
    },
    /** the file name in a Content-Disposition header: filename* (RFC 6266, UTF-8) first, then filename="…" or filename=… */
    fileName(cd) {
      const h = cd || "";
      const star = /filename\*\s*=[^']*'[^']*'([^;]+)/i.exec(h);
      if (star) {
        try { return decodeURIComponent(star[1].trim().replace(/^"|"$/g, "")); } catch { /* badly encoded: the plain name */ }
      }
      const quoted = /filename\s*=\s*"((?:[^"\\]|\\.)*)"/i.exec(h);
      if (quoted) return quoted[1].replace(/\\(.)/g, "$1");
      const bare = /filename\s*=\s*([^;\s]+)/i.exec(h);
      return bare ? bare[1] : "";
    },
    /** save a file made in the browser (a drill-down list as CSV) or fetched by download(): a temporary link, removed */
    saveBlob(blob, file) {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob); a.download = file || "looking-glass-download"; a.hidden = true;
      document.body.append(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    },
    /** a path that answers with a file, never a page: the loader's link handling leaves it alone */
    isDownload(path) {
      return /\.(pdf|csv|zip|json|txt|png|svg)$/i.test(path) || /\/(report|preview|export|download|file)(\/|$)/.test(path);
    },
  };
  if (document.body) window.LGLoader.arrive(); else document.addEventListener("DOMContentLoaded", () => window.LGLoader.arrive());
  // Back (or Forward) to a page the browser kept as it was, the leaving logo still on it (2026-11-25: Back "hangs on
  // the loading screen"): take it down, and forget the label the next page would have carried on
  let anew = false;                                 // the browser asks its listeners in the order they came: this one stands before the pages' own
  window.addEventListener("beforeunload", (b) => { if (anew) { anew = false; b.stopImmediatePropagation(); } }, { capture: true });      // once: asked already
  window.addEventListener("pageshow", (e) => {
    if (!e.persisted) return;
    try { sessionStorage.removeItem("lg.arrive"); } catch { /* private mode */ }
    const o = document.getElementById("lgTransition");
    if (o) o.classList.remove("on", "leaving", "lg-quick");
    document.documentElement.classList.remove("lg-arriving", "lg-leaving");
    arriving = false; arrived = null; clearTimeout(arriveTimer);
    // r26: nor does a cover held for the first content stay (the page is already drawn): what it waited for is let go
    held.clear(); clearTimeout(arriveMax); declared = false;
    // ...and the page is loaded anew, every time: the browser's copy may hold what this person may no longer see. Nothing of
    // it is seen meanwhile (app.css, html.lg-asking); its tab and place come back as on any way back (page-back.js). A part
    // inside a page is loaded with that page. Entries left on the copy were asked about on leaving: not a second time
    if (window.top !== window) return;
    document.documentElement.classList.add("lg-asking");
    window.LGBack?.again();
    anew = true;
    location.reload();
  });

  // every page opens with the logo animation: the header's page buttons (templates/_page_nav.html) and any other link
  // to a page of the platform
  document.addEventListener("click", (e) => {
    // the page buttons of the platforms' headers and the overview too (account-btn: Executive, Admin, Definitions,
    // Combinations, Findings), so every page opens with the logo, also one without a loading line of its own
    // (Combinations opened plainly before, 2026-11-13)
    // …and every other link to another page of the platform (the user, 2026-11-20: Write the advisory, Open the review
    // and an advisory's Open on the Findings page "just appear"): downloads, files, the API, the sign-in pages and a
    // place on the same page are left to the browser
    const a = e.target.closest?.("a[href]");
    if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || a.target === "_blank") return;
    if (a.hasAttribute("download") || a.dataset.noLoader != null) return;
    const href = a.getAttribute("href");
    if (!href || !href.startsWith("/") || href.startsWith("//")) return;
    const u = new URL(href, location.href);
    if (u.origin !== location.origin) return;
    if (/^\/(api|static|login|logout|forgot|enrol|welcome|organisation\/logo)(\/|$)/.test(u.pathname)) return;
    if (window.LGLoader.isDownload(u.pathname)) return;     // a file (an advisory's report too): never "Opening …"
    if (u.pathname === location.pathname && u.search === location.search) return;     // a place on this page
    e.preventDefault();
    window.LGLoader.go(u.pathname + u.search + u.hash);
  });

  // keyboard focus for every dialog on every page (dialog-focus.js) and the fresh check before high-value actions
  // (lg-stepup.js, hand-click.js): loaded from here, which every page already has. Run in this order, whichever comes first:
  // the fresh check's window is built by dialog-focus.js, which every page with a header has before any script that needs it
  for (const f of ["dialog-focus.js", "lg-stepup.js", "hand-click.js"]) {
    if (document.querySelector(`script[src*="${f}"]`)) continue;
    const s = document.createElement("script");
    s.src = (document.currentScript?.src || "/static/js/loader.js").replace(/loader\.js(\?.*)?$/, `${f}$1`);   // the same ?v= (static_cache.py)
    s.async = false;
    document.head.append(s);
  }
})();

// every form field has a name and a label (the user, 2026-11-25: Chrome's Issues panel, "A form field element should
// have an id or name attribute" and "No label associated with a form field"). Page scripts build many fields; as each
// appears, one without an id or a name gets a name from what it is about, and one without a label gets a real <label
// for> holding the words a person sees beside it (its aria-label, placeholder, title, the table's column and row, or
// the text right before it), visually hidden so nothing moves. Fields of a form posted by the browser itself are left
// alone (their names are the server's). The DOM and the CSSOM only.
(() => {
  const FIELD = "input:not([type=hidden]):not([type=submit]):not([type=button]), select, textarea";
  let n = 0;
  const words = (s) => String(s || "").replace(/\s+/g, " ").trim().slice(0, 80);
  const slug = (s) => words(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "field";
  const labelled = (e) => (e.id && document.querySelector(`label[for="${CSS.escape(e.id)}"]`)) || e.closest("label");
  function about(e) {
    const own = e.getAttribute("aria-label") || e.getAttribute("placeholder") || e.getAttribute("title");
    if (own) return words(own);
    const by = (e.getAttribute("aria-labelledby") || "").split(/\s+/).map((id) => document.getElementById(id)?.textContent).filter(Boolean).join(" ");
    if (by) return words(by);
    const td = e.closest("td, th");
    if (td) {                                   // a field in a table: its column's heading and its row's first cell
      const tr = td.parentElement, table = td.closest("table");
      const col = table?.querySelector("thead tr")?.children[[...tr.children].indexOf(td)]?.textContent;
      const row = tr.children[0] !== td ? tr.children[0].textContent : "";
      if (col || row) return words([col, row].filter(Boolean).join(": "));
    }
    let p = e.previousElementSibling;           // the text right before it (a heading, a <b>, a span)
    while (p && !words(p.textContent)) p = p.previousElementSibling;
    if (p) return words(p.textContent);
    const box = e.closest("fieldset, section, article, [role=dialog]");
    return words(box?.querySelector("legend, h2, h3, h4")?.textContent) || (e.type === "checkbox" ? "Choose" : "Field");
  }
  const fix = (e) => {
    if (e.dataset.lgForm || e.closest("form[action]")) return;
    e.dataset.lgForm = "1";
    const what = about(e);
    if (!e.id && !e.name) e.name = `lg-${slug(what)}`;
    if (!labelled(e)) {
      if (!e.id) e.id = `lg-field-${++n}`;
      const l = document.createElement("label");
      l.htmlFor = e.id; l.textContent = what;
      box().append(l);             // a label works from anywhere in the page: none sits beside the field
    }
  };
  let holder = null;
  function box() {                 // one visually hidden holder at the end of the page for these labels
    if (holder && holder.isConnected) return holder;
    holder = document.createElement("div"); holder.className = "lg-sr-labels";
    Object.assign(holder.style, { position: "absolute", width: "1px", height: "1px", padding: "0", margin: "-1px", overflow: "hidden",
      clip: "rect(0 0 0 0)", clipPath: "inset(50%)", whiteSpace: "nowrap", border: "0" });
    document.body.append(holder);
    return holder;
  }
  const scan = (root) => {
    if (!root || !root.querySelectorAll) return;
    if (root.matches && root.matches(FIELD)) fix(root);
    for (const e of root.querySelectorAll(FIELD)) fix(e);
  };
  window.LGForms = { scan, about };
  // a field a page redraws goes away: its label goes too (a label for nothing is its own Issues entry)
  const prune = () => { if (holder) for (const l of [...holder.children]) if (!document.getElementById(l.htmlFor)) l.remove(); };
  const start = () => {
    scan(document);
    new MutationObserver((ms) => {
      let gone = false;
      for (const m of ms) {
        if (m.removedNodes.length) gone = true;
        for (const x of m.addedNodes) if (x.nodeType === 1 && !x.closest(".lg-sr-labels")) scan(x);
      }
      if (gone) prune();
    }).observe(document.body, { childList: true, subtree: true });
  };
  if (document.body) start(); else document.addEventListener("DOMContentLoaded", start);
})();

// a scrolling table or list the keyboard can reach (WCAG: scrollable region focusable; sweep 2026-11-14): any
// .table-wrap or scrolling list, as it appears, gets tabindex 0 and a name from its card's heading
(() => {
  const SEL = ".table-wrap, .cb-table-wrap, .av-ipwrap, .it-tablewrap, .intro-svc-reports";
  const mark = (root) => {
    for (const e of (root.querySelectorAll ? root.querySelectorAll(SEL) : [])) {
      if (e.hasAttribute("tabindex")) continue;
      e.tabIndex = 0; e.setAttribute("data-lg-scroll", "");
      if (!e.getAttribute("aria-label")) {
        const h = e.closest("section, article, .au-card, .card, div")?.querySelector("h2, h3, h4");
        e.setAttribute("aria-label", h ? h.textContent.trim().slice(0, 80) : "Scrolling table");
      }
    }
  };
  // devices are matched by IP address (external review follow-up, 2026-11-14): one sentence wherever Looking Glass links
  // reports by device; the same text as device_note.py (tests/check_device_note.py keeps them equal)
  window.LG_DEVICE_NOTE = "Devices are matched by IP address, as Shadowserver reports them: one address can sometimes be several devices (NAT, shared mobile connections).";
  window.lgDeviceNote = () => { const p = document.createElement("p"); p.className = "lg-device-note"; p.textContent = window.LG_DEVICE_NOTE; return p; };
  // Shares and cut lists in words that never mislead (the user, 2026-11-26: "nothing gets missing on the whole
  // platform"), the same rules as shares.py on the server, for every page:
  //   LGShare.pct(x, d)  a part that has records is never "0%", a part of the whole is never "100%": "<1%", ">99%"
  //                      (d decimals: "<0.1%", ">99.9%"); x is a fraction (0..1)
  //   LGShare.of(part, total, d)  the same for a count of a total (total 0: "0%")
  //   LGShare.cut(shown, total, noun)  "Top 8 of 23 networks" when a list is cut, "" when every one is shown
  //   LGShare.other(rows, total, key)  what the rows leave out of the total (an "Other" row's count), never below 0
  //   LGShare.count(n, one, many)  "1 host", "2 hosts" (many: a plural that is not one + "s"); n in words stays ("fewer than 5 hosts")
  // rounded half up, the same text as shares.py for the same share (Bend law f compares them)
  const digits = (r, d) => { if (!d) return String(r); const s = String(r).padStart(d + 1, "0"); return `${s.slice(0, -d)}.${s.slice(-d)}`; };
  const words = (r, d, pos, part) => {
    const whole = 100 * 10 ** d;
    if (pos && r <= 0) return `<${digits(1, d)}%`;
    if (part && r >= whole) return `>${digits(whole - 1, d)}%`;
    return `${digits(r, d)}%`;
  };
  // an element's words with every date, time or file ending beside it and CVE number in one piece: a line breaks at a hyphen else (app.css .one-line).
  // A date with its time is one piece too, but for a phone: there the line may break between them. For elements that hold only text: it takes any child element away
  const WHOLE = /(\d{4}-\d\d-\d\d(?: \d\d:\d\d|\.[a-z]{2,4}\b)?|CVE-\d{4}-\d+)/i;
  window.lgWhole = (e, parts = WHOLE) => {
    const whole = (...x) => { const s = document.createElement("span"); s.className = "one-line"; s.append(...x); return s; };
    e.replaceChildren(...e.textContent.split(parts).map((x, i) => {
      if (i % 2 === 0) return x;
      const [day, time] = x.split(" "); return time ? whole(whole(day), ` ${time}`) : whole(x);
    }));
    return e;
  };
  // an address and its port: a line breaks before the port, never in it
  window.lgPort = (e) => window.lgWhole(e, /(:\d{1,5})$/);
  // a long text with places to break a line, each after one of its own signs (after: which, as a look-behind); its words stay the same when copied
  window.lgBreak = (e, sign) => { e.replaceChildren(...e.textContent.split(sign).flatMap((x, i) => (i % 2 ? [x, document.createElement("wbr")] : [x]))); return e; };      // sign: a group, /(:)/
  window.LGShare = {
    pct(x, d = 0) { x = Number(x) || 0; return words(Math.floor(x * 100 * 10 ** d + 0.5), d, x > 0, x < 1); },
    of(part, total, d = 0) {
      part = Number(part) || 0; total = Number(total) || 0;
      return total > 0 ? words(Math.floor((2 * part * 100 * 10 ** d + total) / (2 * total)), d, part > 0, part < total) : "0%";
    },
    cut(shown, total, noun = "") {
      return total > shown ? `Top ${shown.toLocaleString()} of ${total.toLocaleString()}${noun ? " " + noun : ""}` : "";
    },
    count(n, one, many = `${one}s`) { return `${typeof n === "string" ? n : (Number(n) || 0).toLocaleString("en-US")} ${Number(n) === 1 ? one : many}`; },
    one: { devices: "device", events: "event", hosts: "host", records: "record" },      // the units the charts count in, each with its singular
    other(rows, total, key = "count") {
      return Math.max(0, (Number(total) || 0) - (rows || []).reduce((a, r) => a + (Number(r[key]) || 0), 0));
    },
  };
  const start = () => { mark(document); new MutationObserver((ms) => { for (const m of ms) for (const n of m.addedNodes) if (n.nodeType === 1) mark(n.parentElement || n); }).observe(document.body, { childList: true, subtree: true }); };
  if (document.body) start(); else document.addEventListener("DOMContentLoaded", start);
})();
