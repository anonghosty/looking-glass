/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the glossary: the header's button on every page (_glossary_button.html), its window, and what the Overview's
   Glossary tab draws with it (LGGlossary). Nothing is fetched before the first press: then glossary.js, where the page has not
   loaded it for its hover labels, and for a role with 'view' the reports' own terms.
   A platform shows its own terms: window.LG_GLOSSARY_PAGE = { title, find, hint, link, terms(), reports() } (app.js, services.js). */
(() => {
  "use strict";
  const btn = document.getElementById("btnGlossary"), terms = `/static/js/glossary.js${((document.currentScript?.src || "").match(/\?v=[^&#]*/) || [""])[0]}`;
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
  const httpUrl = (u) => { try { return ["http:", "https:"].includes(new URL(u).protocol); } catch { return false; } };

  /* draws the groups whose terms hold the word q into a box -> how many terms; a report links to its page on shadowserver.org */
  function draw(box, groups, q, link = "Shadowserver report page ↗") {
    let shown = 0;
    box.replaceChildren();
    for (const g of groups) {
      const items = g.items.filter((it) => !q || it.term.toLowerCase().includes(q) || it.def.toLowerCase().includes(q));
      if (!items.length) continue;
      const sec = el("section", "gl-group"), dl = el("dl");
      for (const it of items) {
        const dd = el("dd", null, it.def);
        if (httpUrl(it.url) && it.url.startsWith("https://www.shadowserver.org/")) { const a = el("a", "gl-link", link); a.href = it.url; a.target = "_blank"; a.rel = "noopener noreferrer"; dd.append(" ", a); }
        dl.append(el("dt", null, it.term), dd);
      }
      shown += items.length; sec.append(el("h3", null, g.group), dl); box.append(sec);
    }
    if (!shown) box.append(el("p", "muted", "No matching terms."));
    return shown;
  }

  // ---- the terms of the reports the platforms detected, defined from Shadowserver's report pages; read once, again after a failure
  const once = (read) => { let got = null; return async () => { got ??= await read(); return got; }; };
  async function read(url) {
    const r = await fetch(url, { cache: "no-store", credentials: "same-origin" });
    if (!r.ok) throw new Error(`${r.status} ${r.statusText}`);
    return r.json();
  }
  const about = (r, awaited) => [r.def || "No definition yet.", r.why && `Why it matters: ${r.why}`, r.rating && `Shadowserver rating: ${r.rating}.`,
    r.rows ? `${window.LGShare.count(r.rows, "record")} on the replayed day.` : window.LGLoader.none(awaited, "No records on the replayed day.")].filter(Boolean).join(" ");
  const families = (list) => list.map((f) => ({ term: f.name, def: `${f.def[0].toUpperCase()}${f.def.slice(1)}.` }));
  const item = (awaited) => (r) => ({ term: r.title && r.title !== r.label ? `${r.label} (${r.title})` : r.label, url: r.url, def: about(r, awaited) });
  const comms = once(async () => {
    const { communications: list, awaited } = await read("/api/report_glossary");
    const byRows = (x, y) => (y.rows || 0) - (x.rows || 0) || x.label.localeCompare(y.label);
    return [{ group: `Network communication reports (${list.length}), defined from Shadowserver's report pages`, items: [...list].sort(byRows).map(item(awaited)) }];
  });
  const services = once(async () => {
    const d = await read("/api/svc/glossary");
    return [{ group: `Publicly accessible / vulnerable services reports (${d.reports.length})`, items: d.reports.map(item(d.awaited)) },
      { group: "Publicly accessible / vulnerable services: report families", items: families(d.families) }];
  });
  const reports = async () => (await Promise.all([comms(), services()])).flat();
  const lost = (err) => ` · could not load the reports' terms: ${window.LGLoader.errorText(err)}`;      // said beside the number of terms

  // ---- the window
  function loaded() {
    return new Promise((done, failed) => {
      if (window.LG_GLOSSARY) { done(); return; }
      const s = document.createElement("script");
      s.src = terms;      // the same ?v= (static_cache.py)
      s.addEventListener("load", done);
      s.addEventListener("error", () => { s.remove(); failed(new TypeError("Failed to fetch")); });
      document.head.append(s);
    });
  }
  const EVERY = { title: "Every term in plain words", find: "Search, for example sinkhole", hint: "",
    terms: async () => { await loaded(); return window.LG_GLOSSARY; }, reports };
  let win = null;
  async function open() {
    if (win) return;
    const page = window.LG_GLOSSARY_PAGE || EVERY, d = el("dialog", "gl-win pop"), body = el("div", "i-body pop-body"), badges = el("div", "m-badges");
    const { head, name, x } = window.LGDialogs.head({ kind: "Glossary", title: page.title, id: "glWinT", icon: "book", close: "Close glossary" });
    const count = el("span", "muted"), search = el("input", "search gl-search"), box = el("div", "gl-groups");
    let groups = null, said = "";
    const paint = () => { if (groups) count.textContent = `${window.LGShare.count(draw(box, groups, search.value.trim().toLowerCase(), page.link), "entry", "entries")}${said}`; };
    const keys = (e) => {      // one Escape, one layer: what lies under this window stays
      if (e.key !== "Escape" || e.defaultPrevented || window.LGDialogs.open().at(-1) !== d) return;
      e.preventDefault(); e.stopPropagation(); d.close();
    };
    win = d;
    d.setAttribute("aria-modal", "true"); d.setAttribute("aria-labelledby", name.id); count.setAttribute("role", "status");
    search.type = "search"; search.id = "glWinSearch"; search.placeholder = page.find; search.autocomplete = "off"; search.setAttribute("aria-label", "Search the glossary");
    box.append(el("p", "muted", "Loading the terms…"));
    badges.append(count); name.after(badges); body.append(search, box); if (page.hint) body.append(el("p", "gl-hint", page.hint)); d.append(head, body);
    x.addEventListener("click", () => d.close());
    d.addEventListener("click", (e) => { if (e.target === d && e.detail < 2) d.close(); });      // beside the window; the second click of a double click on the button is none
    d.addEventListener("close", () => { win = null; document.removeEventListener("keydown", keys, true); window.LGDialogs.leave(d); });
    document.addEventListener("keydown", keys, true); search.addEventListener("input", paint);
    window.LGDialogs.show(d); search.focus();
    try { groups = await page.terms(); } catch (err) {
      box.replaceChildren(el("p", "muted", `Could not load the terms: ${window.LGLoader.errorText(err)} Close this window and open it again to try once more.`)); return;
    }
    if (btn.dataset.reports == null) { paint(); return; }
    said = " · loading the reports' terms…"; paint();
    const own = groups;
    try { groups = [...own, ...await page.reports()]; said = ""; } catch (err) { said = lost(err); }
    paint();
  }

  // ---- the button. On a narrow screen whose row is full it goes into the header's own menu (the gear, else the last one): no new line
  function place() {
    const row = btn.parentElement, home = document.createComment(""), menus = row.querySelectorAll("details.nav-menu");
    const menu = row.querySelector("details.nav-menu-settings") || menus[menus.length - 1], bar = row.closest("header");
    if (!menu) return;
    btn.before(home);
    const inRow = (yes) => { btn.className = yes ? "demo-btn nav-ic" : "nav-menu-item"; if (yes) home.after(btn); else menu.querySelector(".nav-menu-list").append(btn); };
    const size = () => [row.offsetTop, row.offsetHeight, bar.offsetHeight].join();
    const seen = new MutationObserver(fit);
    function fit() {
      inRow(false);
      const without = size();
      inRow(true);
      if (size() !== without) inRow(false);
      seen.takeRecords();
    }
    fit();
    seen.observe(row, { childList: true });      // the bell comes in later (notifications.js)
    addEventListener("resize", fit);
  }
  btn?.addEventListener("click", () => {
    const menu = btn.closest("details");
    if (menu) { if (menu.contains(document.activeElement)) menu.querySelector("summary").focus(); menu.open = false; }      // where the keyboard goes back to
    window.LGLoader.later(open());
  });
  if (btn?.classList.contains("nav-ic")) place();

  window.LGGlossary = { draw, about, families, comms, reports, lost };
})();
