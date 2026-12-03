/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Settings → Workers → Reports not loaded (reports_not_loaded.py; the user's live test, 2026-11-29):
   the report files the pipeline keeps but does not load, grouped by kind (the .<cc> domain (TLD) reports, files that
   do not have a report file name), then report type: how many, the first and last day, and every file name in full,
   where it is kept and its size. The bell's alert links to /settings#not-loaded: this opens the Workers tab and
   scrolls here. Loaded before pipeline-settings.js, which sets the address to the tab it shows.
   The list (GET /api/admin/reports-not-loaded) is read when the Workers tab opens (again after 60 s), a group's files
   (GET /api/admin/reports-not-loaded/files) when the group is opened; its CSV goes through the one
   shared download helper (LGLoader.download), sealed, stamped and in the audit log on the server. Texts are set as
   text, never as HTML. */
(() => {
  "use strict";
  const box = document.getElementById("not-loaded");
  if (!box) return;
  const body = document.getElementById("nlBody");
  const wanted = (location.hash || "") === "#not-loaded";        // read before pipeline-settings.js changes it
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const size = (n) => (n >= 1073741824 ? `${(n / 1073741824).toFixed(1)} GB` : n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB`
    : n >= 1024 ? `${Math.round(n / 1024)} KB` : `${fmt(n)} bytes`);
  const plural = (n, one, many) => `${fmt(n)} ${n === 1 ? one : many}`;
  let loading = null, readAt = 0;
  const FRESH_MS = 60000;                                         // the server's own cache (CACHE_S["page"])

  function files(list) {
    const ul = el("ul", "nl-files");
    for (const f of list) {
      const li = el("li");
      li.append(el("span", "mono nl-name", f.name));
      const meta = [`kept in ${f.where}`];
      if (f.also) meta.push(`also kept as ${f.also}`);
      if (f.zip) meta.push("a zip, not unpacked yet");
      meta.push(size(f.bytes));
      li.append(el("span", "muted nl-meta", meta.join(" · ")));
      ul.append(li);
    }
    return ul;
  }

  function group(g) {
    const d = el("details", "nl-group");
    const s = el("summary");
    const what = g.kind === "tld" ? `${g.kind_label}: ${g.title}${g.report && g.title !== g.report ? ` (${g.report})` : ""}` : g.kind_label;
    const days = g.first_day ? (g.first_day === g.last_day ? `on ${g.first_day}` : `from ${g.first_day} to ${g.last_day}`) : "";
    s.append(el("b", null, what), el("span", "muted", ` · ${plural(g.count, "file", "files")}${days ? ` · ${days}` : ""} · ${size(g.bytes)}`));
    d.append(s);
    // the file names are read and drawn when the group is opened (review 2026-11-30: the list answer no longer carries
    // them; thousands of names at once would slow the tab down); a failure says why and is tried again on the next open
    let asking = false;
    d.addEventListener("toggle", async () => {
      if (!d.open || asking || d.children.length > 1) return;
      asking = true;
      const wait = el("p", "lg-loading", "Reading the file names…");
      d.append(wait);
      try {
        const q = new URLSearchParams({ kind: g.kind || "", cc: g.cc || "", report: g.report || "" });
        const { r, j } = await window.LGLoader.ask(`/api/admin/reports-not-loaded/files?${q}`, { cache: "no-store" });
        if (!r.ok) throw new Error(j.error || `Looking Glass answered ${r.status}`);
        wait.remove();
        d.append(files(Array.isArray(j.files) ? j.files : []));
      } catch (e) {
        wait.remove();
        const p = el("p", "fd-empty bad", window.LGLoader.errorText(e));
        d.append(p);
        d.addEventListener("toggle", () => { if (!d.open) p.remove(); }, { once: true });
      } finally {
        asking = false;
      }
    });
    return d;
  }

  function draw(d) {
    const out = [];
    if (!d.found) {
      out.push(el("p", "fd-empty", "The pipeline's folder is not on this computer, so its files cannot be listed here."));
      body.replaceChildren(...out);
      return;
    }
    if (d.not_written) {                                 // the pipeline has not written its list into shared/ yet
      body.replaceChildren(el("p", "fd-empty", d.message || "The pipeline has not written its shared files yet."));
      return;
    }
    if (!d.total) {
      out.push(el("p", "fd-empty", "Every report file the pipeline keeps is loaded: nothing to list."));
      body.replaceChildren(...out);
      return;
    }
    const kinds = (d.kinds || []).map((k) => (k.kind === "tld" ? `${fmt(k.count)} ${k.label} ${k.count === 1 ? "file" : "files"}`
      : `${fmt(k.count)} without a report file name`)).join(", ");
    out.push(el("p", null, `${plural(d.total, "file is", "files are")} kept and not loaded: ${kinds}. Counted at ${d.at}.`));
    if (d.tld_total) {
      out.push(el("p", "st-hint", "TLD reports are Shadowserver's reports about the domain names under your country's top-level "
        + "domain, sent beside the country reports. Looking Glass does not load them yet; they stay in the pipeline's folders, "
        + "and a later update loads them. Nothing needs to be done with them meanwhile."));
    }
    if (d.other_total) {
      out.push(el("p", "st-hint", "Files that do not have a report file name are not loaded: rename them to a report file name, "
        + "or remove them from the pipeline's folders once checked."));
    }
    if (d.cut) out.push(el("p", "bad", "This list is very long: only the first 200,000 files are shown; the counts are for all of them."));
    const bar = el("div", "nl-bar");
    const b = el("button", "pill-btn", "Download the list (CSV)"); b.type = "button";
    b.title = "Every file name, where it is kept and its size · downloading it is recorded under your name";
    const msg = el("span", "wk-msg"); msg.setAttribute("role", "status");
    b.addEventListener("click", async () => {
      msg.textContent = ""; msg.classList.remove("bad");
      const res = await window.LGLoader.download("/api/admin/reports-not-loaded.csv", { button: b, name: "reports-not-loaded.csv", busy: "Downloading the list…" });
      if (!res.ok && res.message) { msg.textContent = res.message; msg.classList.add("bad"); }
    });
    bar.append(b, msg);
    out.push(bar);
    for (const g of d.groups || []) out.push(group(g));
    body.replaceChildren(...out);
  }

  // read when the Workers tab opens; read again when it is opened again once the server's 60 s cache has run out
  // (review 2026-11-30: one success kept the first list for good)
  function load() {
    if (loading && (!readAt || Date.now() - readAt < FRESH_MS)) return loading;
    readAt = 0;                                                   // reading: a second open meanwhile waits for this one
    loading = (async () => {
      try {
        const { r, j } = await window.LGLoader.ask("/api/admin/reports-not-loaded", { cache: "no-store" });
        if (!r.ok) throw new Error(j.error || `Looking Glass answered ${r.status}`);
        draw(j);
        readAt = Date.now();
      } catch (e) {
        body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e)));
        loading = null;                                // tried again when the tab opens again
      } finally {
        window.LGLoader.ready();
      }
    })();
    return loading;
  }

  // the bell's link (Ponytail 2026-11-29): scrolled here once the cards above are drawn (the pipeline's settings, the
  // sender check's week and the held-back reports: their loading lines gone), and kept in view while they still grow;
  // stops at the person's own scrolling, at most 10 s
  const LOADING = ".st-loading, .lg-loading";
  function aboveDrawn() {
    const s = document.getElementById("wkBody");
    if (!s || s.querySelector(LOADING)) return false;
    if (!s.querySelector(".wk-lock")) return true;          // the settings could not be read: the two cards below stay empty
    return ["wkWeek", "wkHeld"].every((id) => { const c = document.getElementById(id); return !c || (c.children.length > 0 && !c.querySelector(LOADING)); });
  }
  function scrollWhenDrawn(root, drawn, limit = 10000) {
    const USER = ["wheel", "touchstart", "keydown", "mousedown"];
    let stop = false, settle = null, mo = null, cap = null;
    const end = () => { stop = true; mo?.disconnect(); clearTimeout(cap); clearTimeout(settle); for (const e of USER) window.removeEventListener(e, end, true); };
    const go = () => { if (Math.abs(box.getBoundingClientRect().top) <= 2) return false; box.scrollIntoView({ block: "start" }); return true; };
    const check = () => { if (stop || !drawn()) return; if (go() || !settle) { clearTimeout(settle); settle = setTimeout(end, 1500); } };
    for (const e of USER) window.addEventListener(e, end, { capture: true, passive: true });
    if (typeof MutationObserver === "function") { mo = new MutationObserver(check); mo.observe(root, { childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"] }); }
    cap = setTimeout(() => { if (!stop) { go(); end(); } }, limit);
    check();
  }

  document.addEventListener("lg:settings-tab", (e) => { if (e.detail === "workers") load(); });
  if (wanted) {
    const open = () => {
      const tab = document.querySelector('.st-tabs [data-st-tab="workers"]');
      if (tab && tab.getAttribute("aria-selected") !== "true") tab.click();
      load().then(() => scrollWhenDrawn(box.parentElement || document.body, aboveDrawn));
      try { history.replaceState(null, "", "#not-loaded"); } catch { /* */ }
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", open); else open();
  }
})();
