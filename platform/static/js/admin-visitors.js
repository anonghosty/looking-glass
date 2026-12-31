/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Access locks → Locked visitors (visitor_memory.py): who is on the list of locks and why. The server
   searches, sorts and cuts the list; this page gets one page of it. For administrators also Unlock, one or the ticked ones of a page,
   and the exceptions that may scan (checked on the server). Text from the server is set as text.
   window.LGVisitorLocks.load(quiet): activity-locks.js calls it with the locks. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  if (!$("visLocks")) return;
  const K = window.LGActivityKit, { el, btn, fmt } = K, many = (n) => `${fmt(n)} address${n === 1 ? "" : "es"}`;
  const changes = Boolean($("lkBar")), LOGGED = "It is written to the audit log, without the address.";
  const table = $("visLockTable"), tbody = table.querySelector("tbody"), pagers = [...$("visLocks").querySelectorAll("[data-pager]")];
  const error = (e, action) => window.LGLoader.errorText(e, action);
  function note(id, words) { $(id).textContent = words; $(id).hidden = !words; }

  // ---- what is asked, and what came
  let list = null, page = 0, oldest = false, asked = 0, typing = 0, busy = false;
  const chosen = new Set();      // addresses of the page one sees: another search, filter, order or page forgets them
  const OLD = "The list could not be read again and still shows what was before. Press Refresh.";
  /* gives why it failed, "" when it did not */
  async function read(quiet) {
    clearTimeout(typing);
    const mine = ++asked;
    try {
      const got = await K.ask("/api/audit/visitors/locks", { find: $("lkFind").value, why: $("lkWhy").value, term: $("lkTerm").value, order: oldest ? "oldest" : "", page });
      if (mine !== asked) return "";      // an answer to an earlier question
      list = got; page = got.page; window.LGMotion.keep(draw); return "";
    } catch (e) {
      if (mine !== asked) return "";
      page = list ? list.page : 0;
      if (!quiet) note("lkNote", `Could not load the locked visitors: ${error(e)}`);
      return error(e);
    }
  }
  /* after a change: a list that cannot be read is said, with what was done, for the old one stays */
  async function again(id, done) { const why = await read(true); if (why) note(id, `${done} ${OLD} ${why}`.trim()); }
  function forget() { chosen.clear(); marks(); }
  function first() { page = 0; forget(); return read(); }
  function order(old) { oldest = old; return first(); }

  // ---- the table
  function cell(part, cls) { const td = el("td", cls); td.append(part); return td; }
  function row(r) {
    const tr = el("tr"), cells = [cell(K.host(r.key, "lock visLockTable "), `mono${r.key.includes(":") ? "" : " one-line"}`), cell(r.why || "–"), cell(K.when(r.since), "one-line"),
      cell(r.until ? K.when(r.until) : "for good", "one-line"), cell(K.when(r.last), "one-line")];
    if (changes) {
      const label = el("label", "avl-box"), box = el("input"), open = btn("pill-btn", "Unlock", () => unlock([r.key]), `lk one ${r.key}`);
      box.type = "checkbox"; box.autocomplete = "off"; box.dataset.k = `lk box ${r.key}`; box.setAttribute("aria-label", `Choose ${r.key}`); open.setAttribute("aria-label", `Unlock: ${r.key}`);
      box.addEventListener("change", () => { if (box.checked) chosen.add(r.key); else chosen.delete(r.key); marks(); });
      label.append(box); cells.unshift(cell(label, "avl-tick")); cells.push(cell(open));
    }
    tr.append(...cells); K.rowOpens(tr); return tr;
  }
  function none() {
    const tr = el("tr"), td = el("td", "muted", list.locked ? `${list.wrong || "No locked address fits this choice."} ` : "No visitor is locked.");
    td.colSpan = table.querySelectorAll("th").length;
    if (list.locked) td.append(btn("pill-btn", "Show all", all, "lk all"));
    tr.append(td); return tr;
  }
  function all() {
    for (const id of ["lkFind", "lkWhy", "lkTerm"]) $(id).value = "";
    $("lkFind").focus({ preventScroll: true }); void first();
  }
  function reasons() {
    if ($("lkWhy").querySelectorAll("option").length > 1) return;
    $("lkWhy").append(...list.reasons.map(([kind, words]) => { const o = el("option", null, words); o.value = kind; return o; }));
  }
  function draw() {
    const { rows, found, each } = list, here = new Set(rows.map((r) => r.key));
    for (const k of chosen) if (!here.has(k)) chosen.delete(k);      // nobody is unlocked who is not in the list one sees
    reasons(); note("lkNote", ""); if (changes && $("visLockNote").textContent.includes(OLD)) note("visLockNote", "");
    tbody.replaceChildren(...(rows.length ? rows.map(row) : [none()]));
    for (const line of pagers) {
      line.hidden = !list.locked || (line.dataset.pager === "end" && !rows.length);
      line.querySelector(".avl-range").textContent = rows.length ? `${fmt(page * each + 1)} to ${fmt(page * each + rows.length)} of ${fmt(found)}` : "Nothing found";
      line.querySelector("[data-back]").disabled = page === 0; line.querySelector("[data-next]").disabled = (page + 1) * each >= found;
    }
    $("lkSeen").setAttribute("aria-sort", oldest ? "ascending" : "descending"); $("lkSeen").querySelector("button").textContent = `Last seen (UTC) ${oldest ? "▴" : "▾"}`;
    $("lkOrder").value = oldest ? "oldest" : ""; $("lkTools").hidden = !list.locked;
    $("visDoor").textContent = doorWords(list.door || {});
    note("lkFull", `${list.full ? `The list is full (${fmt(list.full)}). Nothing needs to be done. ` : ""}${list.early ? `${fmt(list.early.n)} locks ended early to make room, those quiet longest first, the last at ${list.early.at}.` : ""}`);
    if (changes) exceptions(list.exceptions);
    marks();
  }
  function doorWords(d) {
    if (d.late) return `The door has not looked${d.at ? ` since ${d.at}` : ""}: who was shut out may still be. On the server: sudo lg-door state.`;
    if (!d.at) return "The door is not on.";
    const parts = [`The door is on: ${d.out} shut out, last look ${d.at}.`];
    if (d.said) parts.push(`It says: ${d.said}.`);
    if (d.newer) parts.push("This release brings a newer door: install it and set it up again.");
    return parts.join(" ");
  }

  // ---- the tick boxes and the bar; nothing of the table is drawn anew for them
  const whole = () => [$("lkAll"), ...$("visLocks").querySelectorAll(".avl-all input")];      // the box of a whole page: in the table's head, or above the cards
  function marks() {
    if (!changes) return;
    const boxes = [...tbody.querySelectorAll(".avl-tick input")];
    for (const b of boxes) b.checked = chosen.has(b.dataset.k.slice("lk box ".length));      // the row's colour follows the box (:checked)
    for (const b of whole()) {
      b.checked = chosen.size > 0 && chosen.size === boxes.length; b.indeterminate = chosen.size > 0 && chosen.size < boxes.length; b.disabled = !boxes.length;
    }
    $("lkBar").hidden = !chosen.size; $("lkNone").checked = true;
    $("lkCount").textContent = `${fmt(chosen.size)} chosen`; $("lkGo").textContent = `Unlock ${many(chosen.size)}`;
  }
  function choosePage(on) { chosen.clear(); if (on) for (const r of list?.rows || []) chosen.add(r.key); marks(); }

  // ---- the pages
  async function turn(by, line) {
    page = Math.max(0, page + by); forget(); await read();
    if (line.querySelector(by > 0 ? "[data-next]" : "[data-back]").disabled) line.querySelector(".avl-range").focus({ preventScroll: true });
  }
  for (const line of pagers) {
    const top = line.dataset.pager === "top", range = el("span", "avl-range"), acts = el("div", "lga-acts");
    const way = (words, by, mark) => { const b = btn("pill-btn", words, () => turn(by, line), `lk ${mark} ${line.dataset.pager}`); b.dataset[mark] = "1"; b.setAttribute("aria-label", `${words} page`); return b; };
    range.tabIndex = -1; if (top) range.setAttribute("role", "status");
    acts.append(way("Previous", -1, "back"), way("Next", 1, "next")); line.append(range, acts);
    if (!top || !changes) continue;
    const label = el("label", "avl-phone avl-all"), box = el("input");
    box.type = "checkbox"; box.autocomplete = "off"; box.addEventListener("change", () => choosePage(box.checked)); label.append(box, "All of this page"); line.append(label);
  }

  // ---- Unlock: the question, the fresh check (loader.js), the answer
  async function unlock(keys) {
    const one = keys.length === 1, name = one ? keys[0] : many(keys.length), it = one ? "it" : "they";
    const which = keys.length <= 3 ? keys.join(", ") : `${keys.slice(0, 2).join(", ")} and ${fmt(keys.length - 2)} more`;
    if (busy || !await window.LGConfirmList.ask({ title: one ? "Unlock this visitor?" : `Unlock ${many(keys.length)}?`, yes: "Unlock", change: { name, from: "Locked", to: "Unlocked" }, text: one ? "What happens:" : `${which}.`,
      points: [`The website opens to ${one ? "this address" : "these addresses"} again.`, `What was seen before no longer counts, except a page ${it} opened.`, one ? LOGGED : "Each one is written to the audit log, without the address."] })) return;
    busy = true;
    try {
      const { unlocked, gone } = await K.ask("/api/admin/visitors/unlock", { keys });
      for (const k of keys) chosen.delete(k);
      marks();
      const left = gone.length ? ` Not locked any more before that: ${gone.length > 3 ? many(gone.length) : gone.join(", ")}.` : "";
      K.say(`Unlocked: ${unlocked.length === 1 ? unlocked[0] : many(unlocked.length)}.${left} What was seen before no longer counts, except a page ${unlocked.length === 1 ? "it" : "they"} opened.`);
      await again("lkNote", "Unlocked.");
      pagers[0].querySelector(".avl-range").focus({ preventScroll: true });
    } catch (e) { K.say(error(e, true)); await again("lkNote", ""); }      // also when none was locked any more: the list says who is
    busy = false;
  }

  // ---- the exceptions
  const sure = (q) => window.LGConfirmList.ask({ ...q, text: `${q.text}\n\n${LOGGED}` });
  async function change(body, button, done) {
    button.disabled = true;
    try {
      await K.ask("/api/admin/visitors/exceptions", body);
      note("visLockNote", done); if (body.add) $("newException").value = $("newExceptionNote").value = "";
      await again("visLockNote", done);
    } catch (e) { note("visLockNote", error(e, true)); }
    button.disabled = false;
  }
  function exception(x) {
    const tr = el("tr"), td = el("td", "mono", x.net), b = btn("pill-btn", "Remove", async () => {
      if (await sure({ title: "Remove this exception?", yes: "Remove", change: { name: x.net, from: "Exception", to: "No exception" }, text: "It is judged like any other address again." })) await change({ remove: x.net }, b, `Removed: ${x.net} is judged like any other again.`);
    }, `lk exception ${x.net}`);
    if (x.net.includes(":")) window.lgBreak(td, /(:)/);
    b.setAttribute("aria-label", `Remove: ${x.net}`);
    tr.append(td, el("td", null, x.note || "–"), window.lgWhole(el("td", null, x.at)), cell(b)); return tr;
  }
  function exceptions(rows) {
    const tr = el("tr"), td = el("td", "muted", "No exceptions."); td.colSpan = 4; tr.append(td);
    $("excTable").querySelector("tbody").replaceChildren(...(rows.length ? rows.map(exception) : [tr]));
  }

  // ---- the controls
  $("lkFind").addEventListener("input", () => { page = 0; forget(); clearTimeout(typing); typing = setTimeout(first, 250); });
  for (const id of ["lkWhy", "lkTerm"]) $(id).addEventListener("change", () => { void first(); });
  $("lkOrder").addEventListener("change", () => { void order($("lkOrder").value === "oldest"); });
  $("lkSeen").querySelector("button").addEventListener("click", () => { void order(!oldest); });
  if (changes) {
    $("lkAll").addEventListener("change", () => choosePage($("lkAll").checked));
    $("lkNone").addEventListener("change", () => { forget(); whole().find((b) => b.getClientRects().length)?.focus({ preventScroll: true }); });
    $("lkGo").addEventListener("click", () => unlock([...chosen]));
    $("addException").addEventListener("click", async () => {
      const add = $("newException").value.trim(), said = $("newExceptionNote").value.trim();
      if (add && await sure({ title: `Let ${add} scan?`, yes: "Add exception", danger: true, change: { name: add, from: "No exception", to: "Exception" }, text: "It is never locked while it stands here." })) await change({ add, note: said }, $("addException"), `Added: ${add} may scan.`);
    });
    window.addEventListener("pageshow", marks);      // a browser that puts old ticks back
  }
  window.LGVisitorLocks = { load: read };
})();
