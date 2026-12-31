/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the case of an attack story: assign, close with a result and a note, reopen (activity_cases.py). For
   administrators; an auditor reads it. The server checks every change and writes it to the audit log. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn } = K;
  const CASE_WORD = { new: "new", mine: "in progress", closed: "closed", again: "recurred" };
  const NAME = { new: "New", mine: "In progress", closed: "Closed", again: "Recurred" };
  const ABOUT = { nothing: "The attempts failed.", reached: "Requires the actions taken.", harmless: "Authorised test, a colleague or an internet survey.", unclear: "The available records do not settle it." };
  const NOTE_MOST = 500;

  async function change(body, done) {
    try { await K.ask("/api/admin/activity/case", body); } catch (e) { K.say(window.LGLoader.errorText(e, true)); return false; }
    K.say(done); await window.LGActivity.refresh(); return true;
  }
  /* a button that changes the case at once: it waits for the answer, so a second press sends nothing. After a good answer the page is drawn anew */
  function step(name, body, done, key) {
    const b = btn("pill-btn", name, async () => {
      b.disabled = true; b.setAttribute("aria-busy", "true");
      if (await change(body, done)) return;
      b.disabled = false; b.removeAttribute("aria-busy");
      if (document.activeElement === document.body) b.focus({ preventScroll: true });      // the browser took the focus off the disabled button
    }, key);
    return b;
  }
  function resultChoice(results, on) {
    const box = el("div", "lga-results"); box.setAttribute("role", "radiogroup"); box.setAttribute("aria-label", "Result");
    for (const [key, name] of Object.entries(results || {})) {
      const l = el("label", "lga-result"), i = el("input"), w = el("span"); i.type = "radio"; i.name = "lgaResult"; i.value = key; i.addEventListener("change", () => on(key));
      w.append(el("b", null, name), el("small", null, ABOUT[key] || "")); l.append(i, w); box.append(l);
    }
    return box;
  }
  function closeWindow(s, results) {
    B.openWindow("Close this case", s.title, [], (body) => {
      let result = "", changedPassword = !s.password;
      const note = el("textarea", "lga-note"), go = btn("lg-btn primary", "Close case", async () => {
        go.disabled = true;
        const ok = await change({ id: s.id, do: "close", result, note: note.value.trim(), password: changedPassword }, "Case closed. Resolution and note are recorded in the audit log.");
        if (ok) B.closeWindows(); else ready();
      }, "case go");
      const ready = () => { go.disabled = !result || !changedPassword || (result !== "nothing" && !note.value.trim()); };
      note.maxLength = NOTE_MOST; note.rows = 3; note.placeholder = "Findings and actions taken"; note.setAttribute("aria-label", "Analyst note"); note.addEventListener("input", ready);
      body.append(K.sec("Resolution", resultChoice(results, (k) => { result = k; ready(); })));
      if (s.password) {
        const l = el("label", "check-row"), i = el("input"); i.type = "checkbox"; i.addEventListener("change", () => { changedPassword = i.checked; ready(); });
        l.append(i, el("span", null, " A new password was set for the account whose valid password was used")); body.append(K.sec("Required before closure", l));
      }
      body.append(K.sec("Analyst note", note, el("p", "muted", `Required for all results except the first, at most ${NOTE_MOST} characters. Do not enter passwords.`)), el("p", "muted", "The case reopens by itself if the activity recurs."), go); ready();
    });
  }
  function caseWords(c) {
    if (c.state === "new") return " Unassigned.";
    const by = c.by ? `By ${c.by}, ` : "", since = c.at ? B.at(c.at) : "";
    if (c.state === "closed") return ` ${B.resultWords(c.result)}. ${by}${since}${c.note ? `: "${c.note}"` : "."}`;
    return ` ${by}since ${since}.`;
  }
  let results = {};
  function caseBar(s, a) {
    results = a.results || {};
    const c = s.case, r = el("div", `lga-case ${c?.state || ""}`), t = el("span"); r.append(t);
    if (!c) { t.append("The cases cannot be read at this moment."); return r; }
    t.append(el("b", null, NAME[c.state] || ""), caseWords(c)); if (s.news) t.append(` ${s.news}`);
    if (!K.mayChange()) { r.append(el("small", null, "Read only")); return r; }
    if (c.state === "new" || c.state === "again") r.append(step("Assign to me", { id: s.id, do: "take" }, "The case is assigned to you.", "case take"));
    if (c.state === "closed") r.append(step("Reopen case", { id: s.id, do: "open" }, "The case is open again.", "case open"));
    else r.append(btn("pill-btn lga-main", "Close case", () => closeWindow(s, results), "case close"));
    return r;
  }
  Object.assign(B, { CASE_WORD, caseBar, resultWords: (key) => results[key] || "Closed" });
})();
