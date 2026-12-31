/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the platform's own question windows, in the page's own style (dialog-focus.js, lg-btn), never the browser's
   confirm, alert or prompt: tests/check_page_questions.py. Text is always set as text.
   LGConfirmList.open({title, intro, rows: [{title, sub, techs: [{id, name}]}], confirm}) -> Promise<boolean>
     lists exactly what an action will change ("Confirm all")
   LGConfirmList.ask({title, text, yes, danger, careful, change, points}) -> Promise<boolean>
     yes or no; a blank line in text starts a paragraph. change {name, from, to}: what is changed, in a line above the text;
     points: a short list under its first paragraph. danger (something is lost, or people are signed out): the red
     button, and the focus starts on Cancel. careful (it changes at once how everyone signs in, or which reports are
     accepted): the focus starts on Cancel, the button stays blue
   LGConfirmList.tell({title, text}) -> Promise, once it is closed: one OK button
   LGConfirmList.name({title, label, value, max, yes}) -> Promise<string | null>: a text field, never empty
   Unlike the browser's own, these do not stop the page: whatever must hold still while one is open is up to the caller.
   Each is a <dialog> opened with showModal: above every other window of the page, which takes no click meanwhile.
   Tab trapping is dialog-focus.js's; Escape, Close and the backdrop cancel. One at a time: a second question waits for
   the first answer. One that cannot be shown is answered No. */
(() => {
  "use strict";
  if (window.LGConfirmList) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  let n = 0, last = Promise.resolve();

  function show(no, { title, said, body, field, yes, danger, careful, alone, wide }) {
    return new Promise((resolve) => {
      const id = `lgcl${++n}`;
      const host = el("dialog", "cl-top"), back = el("div", "pop-back"), box = el("section", `pop ${wide ? "pop-m" : "pop-s"} pop-in cl-modal`);
      host.setAttribute("role", danger || careful ? "alertdialog" : "dialog"); host.setAttribute("aria-modal", "true"); host.setAttribute("aria-labelledby", `${id}t`);
      said.forEach((p, i) => { p.id = `${id}p${i}`; });
      if (said.length) host.setAttribute("aria-describedby", said.map((p) => p.id).join(" "));
      const { head, x } = window.LGDialogs.head({ kind: alone ? "Note" : "Please confirm", title, id: `${id}t`, icon: danger ? "warn" : "ask", tone: danger ? "bad" : "" });
      const foot = el("div", "pop-foot cl-foot");
      const cancel = el("button", "lg-btn ghost", "Cancel"), go = el("button", `lg-btn ${danger ? "danger" : "primary"}`, yes);
      cancel.type = go.type = "button";
      foot.append(...(alone ? [go] : [cancel, go]));
      const parts = el("div", "pop-body"); parts.append(...said, ...body); box.append(head, parts, foot); host.append(back, box);
      let done = false;
      const pressed = document.activeElement, key = pressed?.dataset?.k;      // focus goes back here when the window closes
      // LG Activity draws itself anew meanwhile: the button then stands there once more, with the same data-k
      const openerNow = () => (pressed?.isConnected || !key ? pressed : [...document.querySelectorAll("[data-k]")].find((x) => x.dataset.k === key));
      const close = (v) => {
        if (done) return; done = true;
        window.removeEventListener("keydown", onKey, true);
        window.LGDialogs.leave(host);
        const opener = openerNow();
        if (opener && opener.isConnected && typeof opener.focus === "function") { try { opener.focus({ preventScroll: true }); } catch { /* gone */ } }
        resolve(v);
      };
      const sure = () => close(field ? field.value.trim() : true);
      const onKey = (e) => {
        if ([...document.querySelectorAll("dialog[open]")].at(-1) !== host) return;      // lg-stepup.js's window is above it: its key
        if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(no); }
        else if (e.key === "Enter" && e.repeat) { e.preventDefault(); e.stopPropagation(); }   // the key that opened it, still held: no answer
      };
      // on the window: before the page's own key listeners (an open menu, the bell), so one Escape closes this alone
      window.addEventListener("keydown", onKey, true);
      // the second click of a double click on the button that opened it: no answer either
      host.addEventListener("click", (e) => { if (e.detail > 1) e.stopPropagation(); }, true);
      host.addEventListener("cancel", (e) => { e.preventDefault(); close(no); });      // a phone's Back
      host.addEventListener("close", () => close(no));
      for (const b of [x, cancel, back]) b.addEventListener("click", () => close(no));
      go.addEventListener("click", sure);
      if (field) {
        const sync = () => { go.disabled = !field.value.trim(); };
        field.addEventListener("input", sync); sync();
        field.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); if (!go.disabled) sure(); } });
      }
      try {
        window.LGDialogs.show(host);
        (field || (danger || careful ? cancel : go)).focus();
        if (field) field.select();
      } catch (e) { done = true; window.removeEventListener("keydown", onKey, true); host.remove(); throw e; }
    });
  }
  function queue(no, make) {
    last = last.then(() => show(no, make())).catch((e) => { console.warn("Looking Glass: a question could not be shown, so its answer is No:", e); return no; });
    return last;
  }
  const paragraphs = (text) => String(text || "").split(/\n\s*\n/).filter((t) => t.trim()).map((t) => el("p", "st-hint cl-intro", t));

  function changed({ name, from, to }, danger) {
    const p = el("p", "cl-change"), arrow = el("span", "cl-arrow", "→");
    p.setAttribute("role", "img"); p.setAttribute("aria-label", `${name}: from ${from} to ${to}.`);
    p.append(el("b", null, name), el("span", "dz-pill", from), arrow, el("span", `dz-pill ${danger ? "warn" : "ok"}`, to)); return p;
  }
  function listed(points) { const u = el("ul", "cl-points"); u.append(...points.map((x) => el("li", null, x))); return u; }
  const ask = ({ title, text, yes, danger, careful, change, points }) => queue(false, () => {
    const [first, ...rest] = paragraphs(text), said = [change && changed(change, danger), first, points && listed(points), ...rest].filter(Boolean);
    return { title, said, body: [], yes: yes || "Confirm", danger, careful };
  });
  const tell = ({ title, text }) => queue(false, () => ({ title, said: paragraphs(text), body: [], yes: "OK", alone: true }));
  const name = ({ title, label, value, max, yes }) => queue(null, () => {
    const wrap = el("div", "st-form-stack"), lab = el("label", "st-field", label), field = el("input");
    field.type = "text"; field.autocomplete = "off"; field.maxLength = max; field.value = String(value || "").slice(0, max);
    lab.append(field); wrap.append(lab);
    return { title, said: [], body: [wrap], field, yes: yes || "Save" };
  });
  const open = ({ title, intro, rows, confirm }) => queue(false, () => {
    const list = el("ul", "cl-list");
    list.setAttribute("aria-label", `${rows.length} item${rows.length === 1 ? "" : "s"}`);
    for (const r of rows) {
      const li = el("li", "cl-row");
      li.append(el("b", "cl-title", r.title));
      if (r.sub) li.append(el("span", "cl-sub mono", r.sub));
      if (r.techs?.length) {
        const t = el("div", "cl-techs");
        for (const tt of r.techs) { const c = el("span", "cl-tech"); c.append(el("span", "cl-tid mono", tt.id), document.createTextNode(` ${tt.name}`)); t.append(c); }
        li.append(t);
      }
      list.append(li);
    }
    return { title, said: intro ? [el("p", "st-hint cl-intro", intro)] : [], body: [el("p", "cl-count", `${rows.length} in total`), list], yes: confirm || "Confirm", wide: true };
  });
  window.LGConfirmList = { open, ask, tell, name };
})();
