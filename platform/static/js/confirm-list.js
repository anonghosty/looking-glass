/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the platform's own question windows, in the page's own style (st-modal, lg-btn), never the browser's
   confirm, alert or prompt: tests/check_page_questions.py. Text is always set as text.
   LGConfirmList.open({title, intro, rows: [{title, sub, techs: [{id, name}]}], confirm}) -> Promise<boolean>
     lists exactly what an action will change ("Confirm all")
   LGConfirmList.ask({title, text, yes, danger, careful}) -> Promise<boolean>
     yes or no; a blank line in text starts a paragraph. danger (something is lost, or people are signed out): the red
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

  function show(no, { title, said, body, field, yes, danger, careful, alone }) {
    return new Promise((resolve) => {
      const id = `lgcl${++n}`;
      const host = el("dialog", "cl-top"), back = el("div", "st-modal-back"), box = el("section", "st-modal cl-modal");
      host.setAttribute("role", danger || careful ? "alertdialog" : "dialog"); host.setAttribute("aria-modal", "true"); host.setAttribute("aria-labelledby", `${id}t`);
      said.forEach((p, i) => { p.id = `${id}p${i}`; });
      if (said.length) host.setAttribute("aria-describedby", said.map((p) => p.id).join(" "));
      const head = el("div", "st-modal-head"), h = el("h2", null, title); h.id = `${id}t`;
      const x = el("button", "icon-btn"); x.type = "button"; x.setAttribute("aria-label", "Close"); x.append(window.LGLoader.closeIcon());
      head.append(h, x);
      const foot = el("div", "cl-foot");
      const cancel = el("button", "lg-btn ghost", "Cancel"), go = el("button", `lg-btn ${danger ? "danger" : "primary"}`, yes);
      cancel.type = go.type = "button";
      foot.append(...(alone ? [go] : [cancel, go]));
      box.append(head, ...said, ...body, foot); host.append(back, box);
      let done = false;
      const opener = document.activeElement;      // focus goes back here when the window closes
      const close = (v) => {
        if (done) return; done = true;
        window.removeEventListener("keydown", onKey, true);
        if (host.open) host.close();
        host.remove();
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
        document.body.append(host); host.showModal();
        (field || (danger || careful ? cancel : go)).focus();
        if (field) field.select();
      } catch (e) { done = true; window.removeEventListener("keydown", onKey, true); host.remove(); throw e; }
      window.LGDialogs?.sync();
    });
  }
  function queue(no, make) {
    last = last.then(() => show(no, make())).catch((e) => { console.warn("Looking Glass: a question could not be shown, so its answer is No:", e); return no; });
    return last;
  }
  const paragraphs = (text) => String(text || "").split(/\n\s*\n/).filter((t) => t.trim()).map((t) => el("p", "st-hint cl-intro", t));

  const ask = ({ title, text, yes, danger, careful }) => queue(false, () => ({ title, said: paragraphs(text), body: [], yes: yes || "Confirm", danger, careful }));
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
    return { title, said: intro ? [el("p", "st-hint cl-intro", intro)] : [], body: [el("p", "cl-count", `${rows.length} in total`), list], yes: confirm || "Confirm" };
  });
  window.LGConfirmList = { open, ask, tell, name };
})();
