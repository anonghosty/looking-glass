/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · the keys of the outside sources (key_box.py): the tab Settings → Keys, and the one window that adds or replaces a key,
   which LG Activity → External sources opens too: window.LGKeys.open(source, {place, done}).
   A key is typed into a password field. The press takes it out of the field, sends it once and keeps it nowhere: after a try, good or
   not, the page has no copy, and no answer of the server holds one. */
(() => {
  "use strict";
  const LIST = "/api/admin/keys";
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const btn = (c, x, go, k) => { const b = el("button", c, x); b.type = "button"; if (k) b.dataset.k = k; b.addEventListener("click", () => void go()); return b; };
  const kept = { "": "Missing", stored: "Saved, encrypted", env: "Saved in the settings file" };
  // of each card: what the key is for, what is missing without it, what to know about it
  const ABOUT = {
    mapbox: ["Draws the map pages.", "Map pages stay empty", "A public token (pk.), free. The map pages give it to the browser of everyone who opens them, as Mapbox requires."],
    malpedia: ["Adds \"Look up on Malpedia\" to malware families.", "No Malpedia look-up", "A free account for security professionals."],
    nvd: ["Faster look-ups of known vulnerabilities at NIST.", "5 look-ups in 30 seconds, not 50", "Free, an e-mail address is enough."],
    greynoise: ["Shows whether an attacking host scans the Internet.", "No GreyNoise answer", "For LG Activity. A key alone does not enable the source."],
    abuseipdb: ["Shows abuse reports by third parties.", "No AbuseIPDB answer", "For LG Activity. A key alone does not enable the source."],
    geolite: ["A second opinion on the region of a host.", "One source for regions", "For LG Activity. Needs an account ID and a license key. A key alone does not enable the source."],
  };
  const SERVER = [["Passwords", "Database and report mailbox"], ["Shadowserver", "The API key of the report pipeline"], ["Secrets", "The ones that protect sign-ins and saved keys"]];
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const wrong = (e, action) => window.LGLoader.errorText(e, action);
  async function api(url, body) {
    const r = await fetch(url, body === undefined ? { cache: "no-store" } : { method: "POST", cache: "no-store", headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || r.statusText);
    return d;
  }
  const day = (t) => (t ? `${new Date(t * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC` : "");
  const step = (kind, words) => { const p = el("p", `kx-step ${kind}`); p.append(el("i", null, { ok: "✓", bad: "✕" }[kind] || ""), el("span", null, words)); return p; };

  // ---- the window
  function show(s, { place, done }) {
    const again = s.where === "stored", opener = document.activeElement, k = opener?.dataset?.k;
    const host = el("dialog", "cl-top"), box = el("section", "pop pop-s pop-in cl-modal kx-win"), back = el("div", "pop-back");
    const { head, x } = window.LGDialogs.head({ kind: place, title: `${again ? "Replace the" : "Add your"} ${s.name} ${s.word}`, id: "kxTitle", icon: "lock" });
    const out = el("div", "kx-out"), foot = el("div", "pop-foot cl-foot"), rest = el("div", "kx-rest"), parts = el("div", "pop-body"), fields = [];
    let busy = false;
    const shut = () => { if (!busy) host.close(); };
    host.addEventListener("close", () => {      // also when the browser closes it by itself
      for (const f of fields) f.value = "";
      window.LGDialogs.leave(host);
      const to = opener?.isConnected ? opener : [...document.querySelectorAll("[data-k]")].find((e) => e.dataset.k === k);
      to?.focus({ preventScroll: true });
    });
    x.addEventListener("click", shut);
    host.setAttribute("aria-modal", "true"); host.setAttribute("aria-labelledby", "kxTitle");
    const full = () => fields.every((f) => f.value.trim());
    function field(label, type, hint) {
      const l = el("label", "st-field", label), i = el("input");
      i.type = type; i.placeholder = hint; i.autocomplete = type === "password" ? "new-password" : "off"; i.spellcheck = false; i.maxLength = 600;
      i.addEventListener("input", () => { go.disabled = busy || !full(); });
      i.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); if (!go.disabled) void send(); } });
      l.append(i); fields.push(i); rest.append(l);
    }
    function wait(on) {
      busy = on;
      for (const f of [...fields, no, x]) f.disabled = on;
      go.disabled = on || !full();
    }
    async function send() {
      const key = fields.map((f) => f.value.trim());
      for (const f of fields) f.value = "";
      wait(true);
      out.replaceChildren(step("run", `Asking ${s.name} whether it accepts the ${s.word}…`));
      let d;
      try { d = await api(`${LIST}/save`, { source: s.source, key }); } catch (e) {
        wait(false);
        out.replaceChildren(step("bad", wrong(e, true)), el("p", "st-hint", again ? `The ${s.word} you had before is still in use.` : `Check that you copied the whole ${s.word}, then paste it again.`));
        fields[0].focus(); return;
      }
      wait(false);
      rest.remove(); go.remove(); no.textContent = "Close";
      out.replaceChildren(step("ok", `${s.name} accepted the ${s.word}.`), step("ok", "Saved, encrypted. It cannot be shown again, only replaced or removed."));
      no.focus();
      await done?.(d);
    }
    const go = btn("lg-btn primary", "Test and save", send), no = btn("lg-btn ghost", "Cancel", shut);
    go.disabled = true;
    if (s.account) field("Account ID", "text", "Numbers only");
    field(s.account ? "License key" : s.word === "token" ? "Token" : "API key", "password", `Paste the ${s.word} here`);
    rest.append(el("p", "st-hint", s.cap ? `The test asks ${s.name} one question, about no visitor. It counts as one of the day's ${s.cap}, ${s.left} left today.` : `The test sends the ${s.word} to ${s.name} only.`),
      el("p", "st-hint", s.source === "greynoise" ? "GreyNoise does not say whether a key of its free plan passes this test. If yours does not, enter it in the settings file (.env)."
        : "Or enter it on the server: in the installer, or in the settings file (.env)."));
    out.setAttribute("role", "status");
    foot.append(no, go);
    parts.append(el("p", "st-hint cl-intro", `Paste the ${s.word} from your own ${s.name} account. It is tested first and saved only if ${s.name} accepts it.`), rest, out);
    box.append(head, parts, foot);
    host.append(back, box);
    host.addEventListener("cancel", (e) => { e.preventDefault(); shut(); });
    window.LGDialogs.show(host); fields[0].focus();
  }
  // the list is asked for before the window opens: a second press meanwhile would open a second window
  let opening = false;
  async function open(source, { place = "Settings · Keys", done } = {}) {
    if (opening) return;
    const pressed = [...document.querySelectorAll("[data-k]")].find((e) => e.dataset.k === `key ${source}`);
    opening = true; pressed?.setAttribute("aria-busy", "true");      // not disabled: that would take the keyboard off it
    let words;
    try {
      const d = await api(LIST), s = d.keys.find((x) => x.source === source);
      words = d.note || d.problem;
      if (s && !d.note) { show(s, { place, done }); return; }
    } catch (e) { words = wrong(e); } finally { opening = false; pressed?.removeAttribute("aria-busy"); }
    await window.LGConfirmList.tell({ title: "Keys", text: words });
  }
  window.LGKeys = { open };

  // ---- the tab
  const pane = document.getElementById("tabKeys"), body = document.getElementById("kxBody");
  if (!pane || !body) return;
  let D = null;
  async function remove(s) {
    const [, without] = ABOUT[s.source];
    const text = s.where === "env" ? "The one in the settings file stays in use." : `${without} until one is added again.${s.cap ? " The source is disabled in LG Activity." : ""}`;
    if (!await window.LGConfirmList.ask({ title: `Remove the ${s.name} ${s.word}?`, text, yes: `Remove ${s.word}`, danger: true })) return;
    try { draw(await api(`${LIST}/remove`, { source: s.source })); } catch (e) { draw(D, wrong(e, true)); }
  }
  const row = (k, v, c) => { const r = el("div", "kx-row"); r.append(el("span", null, k), el("b", c, v)); return r; };
  function card(s) {
    const c = el("article", "kx-card"), [gives, without, terms] = ABOUT[s.source], acts = el("div", "kx-acts"), word = s.word;
    c.append(el("h3", null, s.name), el("p", null, gives), row(word === "token" ? "Token" : "Key", kept[s.where], s.where ? "ok" : "no"));
    if (!s.where) c.append(row("Without it", without));
    if (s.where === "stored") c.append(row("Added", `${s.by}, ${day(s.at)}`));
    c.append(el("p", "muted", terms));
    if (s.where === "env") acts.append(el("p", "muted", `The settings file (.env) has priority over this page: change or remove it there, then restart.${s.saved ? ` A ${word} is saved here too and is not used.` : ""}`));
    else if (!D.note) acts.append(btn(s.where ? "pill-btn" : "lg-btn primary", `${s.where ? "Replace" : "Add"} ${word}`, () => open(s.source, { done: draw }), `key ${s.source}`));
    if (s.saved) acts.append(btn("pill-btn danger", `Remove ${word}`, () => remove(s), `remove ${s.source}`));
    c.append(acts);
    return c;
  }
  function draw(d, said) {
    D = d;
    const at = body.contains(document.activeElement) ? document.activeElement.dataset.k : "", grid = el("div", "kx-grid"), dl = el("dl", "kx-only");
    grid.append(...d.keys.map(card));
    for (const [k, v] of SERVER) dl.append(el("dt", null, k), el("dd", null, v));
    body.classList.remove("st-loading");
    const notes = [d.note, d.problem, said].filter(Boolean).map((x) => { const p = el("p", "st-access", x); p.setAttribute("role", "status"); return p; });
    body.replaceChildren(...notes, grid, el("h3", null, "Only on the server"), dl);
    if (at) [...body.querySelectorAll("[data-k]")].find((e) => e.dataset.k === at || e.dataset.k.split(" ")[1] === at.split(" ")[1])?.focus({ preventScroll: true });
  }
  async function load() {
    try { draw(await api(LIST)); } catch (e) { body.classList.remove("st-loading"); body.textContent = wrong(e); }
  }
  document.addEventListener("lg:settings-tab", (e) => { if (e.detail === "keys") void load(); });
  if (location.hash === "#keys") void load();
})();
