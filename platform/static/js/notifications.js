/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the notification bell in every page's header (notifications.py): what changed in the findings this
   person takes part in, the ones waiting for them first and highlighted. One click opens the place to act (the
   advisory, the review, the finding) and clears that notification; "Clear all" clears theirs. Refreshed every minute
   and when the page comes back into view. Texts are shown as text, links are this site's own paths only. */
(() => {
  "use strict";
  if (new URLSearchParams(location.search).get("embed") === "1") return;        // the portal framed inside the review page
  const css = document.createElement("link"); css.rel = "stylesheet"; css.href = `/static/css/notifications.css${((document.currentScript?.src || "").match(/\?v=[^&#]*/) || [""])[0]}`; document.head.append(css);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  // a path on this site only: no control characters or spaces at all, since browsers drop tabs and line breaks from a
  // link, so "/\t/evil.example" would become "//evil.example", another site (re-check 2026-11-13)
  const safe = (u) => typeof u === "string" && u.length < 500 && !/[\u0000- \u007f\\]/.test(u)
    && u.startsWith("/") && !u.startsWith("//");
  const bells = [];
  // n18 (the user, 2026-12-08: "its back now thats a bug"): no list until a good answer came (data null: "Checking"),
  // never "up to date" after a failed refresh (failed) or when the system's alerts could not be read (system_ok false)
  let data = null, failed = false, clearNote = "", panel = null, openFor = null;
  let inFlight = false, again = false;          // A5: at most one request in flight; one more after it if asked meanwhile
  // n20 (the user: "shouldnt they animate deliberate ... enterprise professional"): calm motion, CSS only
  // (notifications.css); this script only toggles classes, and sets the panel's height while its content changes,
  // cleared again at once after. Reduced motion or Lite display: nothing moves and no height is set.
  const calm = () => !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches)
    || document.documentElement.classList.contains("lite");
  let openTimer = 0, closeTimer = 0, sizeTimer = 0, loadingLine = null;
  let prevIds = null, lastSig = "";             // the previous answer (its ids, and itself), in memory only
  const fresh = new Set();                      // ids that were not in the previous answer, until shown once
  const isOpen = () => !!panel && !panel.hidden && !panel.classList.contains("closing");

  const BELL = "M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20a2 2 0 0 0 4 0";
  const SVG = "http://www.w3.org/2000/svg";
  function bellIcon() {                        // A6: built as elements, no HTML parsing anywhere in the bell
    const s = document.createElementNS(SVG, "svg");
    for (const [k, v] of [["viewBox", "0 0 24 24"], ["width", "16"], ["height", "16"], ["aria-hidden", "true"]]) s.setAttribute(k, v);
    const p = document.createElementNS(SVG, "path");
    for (const [k, v] of [["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "1.7"], ["stroke-linecap", "round"],
                          ["stroke-linejoin", "round"], ["d", BELL]]) p.setAttribute(k, v);
    s.append(p);
    return s;
  }
  function makeBell(host) {
    // it looks like the header's other buttons: an icon button beside the page icons, on every page (the Executive
    // portal's header has icon buttons too since 2026-11-13)
    const b = el("button", "demo-btn nav-ic lg-bell"); b.type = "button";
    b.title = "Notifications"; b.setAttribute("aria-label", "Notifications");   // named from the start, before its first count (2026-11-19)
    b.setAttribute("aria-haspopup", "dialog"); b.setAttribute("aria-expanded", "false");
    b.append(bellIcon());
    const badge = el("span", "lg-bell-n"); badge.hidden = true; b.append(badge, el("span", "lg-bell-label", "Notifications"));
    b.addEventListener("click", (e) => { e.stopPropagation(); isOpen() && openFor === b ? close() : open(b); });
    return b;
  }
  function place() {
    for (const host of document.querySelectorAll(".hud-right, .intro-gear-row, .mg-top-actions")) {
      if (host.querySelector(".lg-bell")) continue;
      const b = makeBell(host);
      // Settings then Log out close the header: the bell goes before Settings (or before Log out where there is none)
      // the map and Services headers' Settings is #btnSettings (in its own block: the bell goes before that block, so
      // the keyboard reaches the bell, then Settings, then Log out, as on screen; audit 2026-11-27, 13-10)
      let settings = host.querySelector('#introSettings, #btnSettings, details.nav-menu-settings, a.nav-ic[href="/settings"], button.nav-ic[data-go="/settings"]');
      while (settings && settings.parentElement && settings.parentElement !== host) settings = settings.parentElement;
      const logout = host.querySelector(":scope > .account-form, :scope > .mg-logout");
      settings ? settings.before(b) : logout ? logout.before(b) : host.append(b);
      bells.push(b);
    }
  }
  const sysDown = () => !!data && data.system_ok === false;
  function paint() {
    const count = data ? data.count : 0, waiting = data ? data.waiting : 0;
    for (const b of bells) {
      const n = b.querySelector(".lg-bell-n");
      const shown = n.hidden ? "" : n.textContent;
      // A3: a visible mark when the system's alerts could not be read, even with no count
      n.hidden = !count && !sysDown(); n.textContent = count ? (count > 99 ? "99+" : String(count)) : "!";
      if (!n.hidden && shown !== n.textContent) bump(n);
      b.classList.toggle("has-new", !!count); b.classList.toggle("has-waiting", !!waiting);
      b.classList.toggle("sys-fail", sysDown());
      b.title = (count ? `${count} notification${count === 1 ? "" : "s"}${waiting ? `, ${waiting} waiting for you` : ""}`
                 : data ? "No new notification" : "Notifications")
                + (sysDown() ? ". Some system alerts could not be read just now" : "");
      b.setAttribute("aria-label", b.title);
    }
    if (isOpen()) fill(true);
  }
  function bump(n) {                            // the count changed: one quiet settle (CSS), never a loop
    if (calm()) return;
    n.classList.remove("lgn-bump"); void n.offsetWidth; n.classList.add("lgn-bump");
    setTimeout(() => n.classList.remove("lgn-bump"), 400);
  }
  async function refresh() {
    if (document.hidden) return;                        // A5: nothing while the page is hidden
    if (inFlight) { again = true; return; }             // A5: never two requests at once from this page
    inFlight = true;
    try {
      const r = await fetch("/api/notifications", { cache: "no-store", credentials: "same-origin" });
      if (!r.ok) { failed = true; paint(); return; }
      const d = await r.json();
      // the same answer as the last one changes nothing on screen: no rebuild, so nothing replays or is cut short (M4)
      const sig = JSON.stringify(d);
      if (sig === lastSig && !failed) return;
      lastSig = sig;
      const ids = new Set((Array.isArray(d.items) ? d.items : []).map((x) => x.id));
      if (prevIds) for (const id of ids) if (!prevIds.has(id)) fresh.add(id);
      for (const id of fresh) if (!ids.has(id)) fresh.delete(id);
      prevIds = ids;
      data = d; failed = false; paint();
    } catch { failed = true; paint(); /* offline for a moment: said in the panel; the next refresh catches up */ }
    finally {
      inFlight = false;
      if (again) { again = false; void refresh(); }
    }
  }
  async function clear(body) {
    const r = await fetch("/api/notifications/clear", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (r.ok && data) { data.count = d.count; data.waiting = d.waiting; if ("system_ok" in d) data.system_ok = d.system_ok; clearNote = ""; }
    // A4: the server cleared nothing and says why, in its own fixed words
    else if (!r.ok) clearNote = typeof d.error === "string" ? d.error : "Nothing was cleared. Try again in a moment.";
    return r.ok;
  }
  function clearSize() {                        // B-2: the panel's height always back to auto
    clearTimeout(sizeTimer); sizeTimer = 0;
    if (panel) { panel.classList.remove("sizing"); panel.style.height = ""; }
  }
  function fill(resize) {
    const motion = !!resize && isOpen() && !calm();
    const h0 = motion ? panel.getBoundingClientRect().height : 0;     // B-3: read before any write
    clearSize();
    const before = loadingLine;
    loadingLine = null;
    panel.replaceChildren();
    const head = el("div", "lg-notif-head");
    const count = data ? data.count : 0, waiting = data ? data.waiting : 0;
    head.append(el("b", null, "Notifications"),
                el("span", "lg-notif-sub", !data ? "Checking…" : count ? `${count} new${waiting ? ` · ${waiting} waiting for you` : ""}` : "Nothing new"));
    if (data?.items?.some((n) => !n.stays)) {        // what stays, nobody clears (system_alerts.py)
      const all = el("button", "lg-notif-clear", "Clear all"); all.type = "button";
      all.addEventListener("click", async () => {          // a dropped connection must not leave it disabled (review 2026-11-13)
        all.disabled = true;
        try { if (await clear({ all: true })) { data.items = data.items.filter((n) => n.stays); } } catch { clearNote = "Nothing was cleared. Try again in a moment."; }
        finally { all.disabled = false; paint(); }
      });
      head.append(all);
    }
    panel.append(head);
    // the fixed words only (textContent): a failed refresh, the system's alerts unreadable, a clear that did nothing
    if (failed) panel.append(el("p", "lg-notif-warn", data ? "Could not refresh just now: this is the last list received. It tries again on its own."
                                                         : "Could not get your notifications just now. It tries again on its own."));
    if (sysDown()) panel.append(el("p", "lg-notif-warn", typeof data.system_note === "string" ? data.system_note : "Some system alerts could not be read just now."));
    if (clearNote) panel.append(el("p", "lg-notif-warn", clearNote));
    const list = el("div", "lg-notif-list");
    const items = data && Array.isArray(data.items) ? data.items : [];
    // "Checking…" with the app's own searching logo (loader.js decorates .lg-loading)
    if (!data) { if (!failed) { loadingLine = el("p", "lg-notif-empty lg-loading", "Checking for notifications…"); list.append(loadingLine); } }
    else if (!items.length && !failed && !sysDown()) list.append(el("p", "lg-notif-empty", "You are up to date: what changes in the findings you take part in shows here."));
    else if (!items.length) list.append(el("p", "lg-notif-empty", "No notification in the last list received."));
    for (const n of items) {
      const a = el("a", `lg-notif${n.waiting ? " waiting" : ""}${motion && fresh.has(n.id) ? " is-new" : ""}`);
      a.href = safe(n.link) ? n.link : "/findings";
      const top = el("div", "lg-notif-top");
      top.append(el("span", "lg-notif-no", n.case ? `Case ${n.number}` : n.number), el("b", null, n.network ? `${n.network}` : n.title));
      if (n.waiting) top.append(el("span", "lg-notif-tag", "Waiting for you"));
      a.append(top);
      if (n.network) a.append(el("span", "lg-notif-title", n.title));
      a.append(el("span", "lg-notif-text", `${n.by}: ${n.text}`),
               el("small", null, `${n.when} · ${n.status_label}${n.updates > 1 ? ` · ${n.updates} updates` : ""}`));
      a.addEventListener("click", async (e) => {
        e.preventDefault();
        await clear({ ids: [n.id] }).catch(() => {});
        const to = a.getAttribute("href");
        if (location.pathname === "/findings" && to.startsWith("/findings#")) { location.hash = to.slice(9); location.reload(); return; }
        window.LGLoader ? window.LGLoader.go(to) : (location.href = to);
      });
      list.append(a);
    }
    if (isOpen()) fresh.clear();                // highlighted once; a later refresh never runs it again (M4)
    if (motion && before && data) {
      // the first answer after "Checking…": the loading line fades out where it was, the items fade in (CSS)
      list.classList.add("arrive");
      before.classList.add("lgn-ghost"); before.setAttribute("aria-hidden", "true"); list.append(before);
      setTimeout(() => before.remove(), 300);
    }
    panel.append(list);
    if (motion && h0 > 0) {
      // option B (the user): from the old height to the new one, then back to auto; the panel's max-height still holds
      const h1 = panel.getBoundingClientRect().height;
      if (Math.abs(h1 - h0) > 1) {
        panel.style.height = `${h0}px`;
        void panel.offsetHeight;
        panel.classList.add("sizing");
        panel.style.height = `${h1}px`;
        sizeTimer = setTimeout(clearSize, 400);
      }
    }
  }
  function open(b) {
    if (!panel) {
      panel = el("div", "lg-notif-panel"); panel.setAttribute("role", "dialog"); panel.setAttribute("aria-label", "Notifications"); panel.hidden = true;
      document.body.append(panel);
      panel.addEventListener("click", (e) => e.stopPropagation());
      panel.addEventListener("transitionend", (e) => { if (e.target === panel && e.propertyName === "height") clearSize(); });
      panel.addEventListener("animationend", (e) => {
        if (e.animationName === "lgn-new") e.target.classList.remove("is-new");    // shown once, then gone
        if (e.target !== panel) return;
        if (panel.classList.contains("closing")) finishClose(); else panel.classList.remove("opening");
      });
    }
    // reopened while closing: back to open at once, no class left behind (M2)
    clearTimeout(closeTimer); closeTimer = 0; panel.classList.remove("closing"); panel.inert = false;
    openFor = b; panel.hidden = false; fill(false);
    const r = b.getBoundingClientRect();
    panel.style.top = `${Math.round(r.bottom + 8 + window.scrollY)}px`;
    // on a phone the bell stands far from the right edge: the panel stays inside the page (clientWidth counts the place kept for a scrollbar)
    const width = document.documentElement.getBoundingClientRect().width;
    panel.style.right = `${Math.max(8, Math.min(Math.round(width - r.right), width - panel.offsetWidth - 8))}px`;
    b.setAttribute("aria-expanded", "true");
    clearTimeout(openTimer); panel.classList.remove("opening");
    if (!calm()) {
      void panel.offsetWidth; panel.classList.add("opening");
      openTimer = setTimeout(() => panel && panel.classList.remove("opening"), 400);
    }
    void refresh();
    // focus into the list, so Tab from the bell reaches it (it sits at the end of the page; review 2026-11-13)
    setTimeout(() => panel.querySelector("a, button")?.focus({ preventScroll: true }), 0);
  }
  function close() {
    if (!isOpen()) return;
    const inside = panel.contains(document.activeElement);
    for (const b of bells) b.setAttribute("aria-expanded", "false");
    clearSize(); clearTimeout(openTimer); panel.classList.remove("opening");
    if (inside) openFor?.focus({ preventScroll: true });   // back to the bell, not lost to the page
    if (calm()) { panel.hidden = true; return; }
    // closed in meaning at once (M2): not focusable, not clickable; it fades out, then is hidden
    panel.inert = true; panel.classList.add("closing");
    closeTimer = setTimeout(finishClose, 200);
  }
  function finishClose() {
    clearTimeout(closeTimer); closeTimer = 0;
    if (!panel) return;
    clearSize();
    if (!panel.classList.contains("closing")) return;
    panel.classList.remove("closing"); panel.inert = false; panel.hidden = true;
  }
  document.addEventListener("click", close);
  // one Escape closes one layer (n20d, the user 2026-12-08: "esc button opens network communicatios"): only while the
  // panel is open, first (capture), and marked as used, so the page under it (the Overview's intro) does not close too
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || e.defaultPrevented || !isOpen()) return;
    e.preventDefault();
    const b = openFor;
    close();
    b?.focus({ preventScroll: true });
  }, true);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) void refresh(); });
  const start = () => { place(); void refresh(); setInterval(() => { if (!document.hidden) void refresh(); }, 60000); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
