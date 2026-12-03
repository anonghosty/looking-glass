/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Settings → Code check (code_integrity.py, r91): the code files the daily check found changed or
   added, against the release's fingerprints. Per file: "This is ours, keep it" or "Not ours, move to quarantine", each
   with the administrator's own password; both are in the audit log. Then the command that checks the whole
   installation against the signed release. */
(() => {
  "use strict";
  const body = document.getElementById("ciBody");
  if (!body) return;
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  async function api(url, payload) {
    const r = await fetch(url, payload === undefined ? { cache: "no-store" } : { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(payload) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(d.error || `HTTP ${r.status}`); e.view = d.findings ? d : null; throw e; }
    return d;
  }

  // what the action does, then the administrator's own password, in a small window; resolves to the password or null
  function askPassword(title, text, listText) {
    return new Promise((resolve) => {
      const back = el("div", "st-modal-back"), m = el("section", "st-modal wk-modal");
      m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true"); m.setAttribute("aria-label", title);
      m.append(el("h2", null, title), el("p", "st-hint", text));
      if (listText) {                                // every file it applies to, scrollable (keep all, 2026-12-02)
        const pre = el("pre", "st-env mono", listText); pre.style.maxHeight = "40vh"; pre.style.overflow = "auto"; m.append(pre);
      }
      const f = el("form", "wk-pw"); const inp = el("input", "wk-in"); inp.type = "password"; inp.autocomplete = "current-password"; inp.required = true;
      inp.placeholder = "Your password"; inp.setAttribute("aria-label", "Your password");
      const go = el("button", "lg-btn primary", "Confirm"); go.type = "submit";
      const no = el("button", "pill-btn", "Cancel"); no.type = "button";
      f.append(inp, go, no); m.append(f);
      const close = (v) => { back.remove(); m.remove(); document.removeEventListener("keydown", esc); resolve(v); };
      const esc = (ev) => { if (ev.key === "Escape") close(null); };
      no.addEventListener("click", () => close(null)); back.addEventListener("click", () => close(null));
      document.addEventListener("keydown", esc);
      f.addEventListener("submit", (ev) => { ev.preventDefault(); close(inp.value); });
      document.body.append(back, m); inp.focus();
    });
  }

  let V = null;
  const msg = el("p", "wk-msg muted"); msg.setAttribute("role", "status");
  const say = (t, bad) => { msg.textContent = t || ""; msg.classList.toggle("bad", !!bad); };

  // a redraw replaces every button: the one used gets the focus back (same file, same action), else the status line that
  // says what happened (the keepFocus pattern of app.js; audit 2026-11-27, 9-8: the focus fell to the page's top)
  function keepFocus(build, from) {
    const k = from?.dataset?.fk, v = from?.dataset?.fv;
    build();
    if (k == null) return;
    const back = [...body.querySelectorAll("[data-fk]")].find((n) => n.dataset.fk === k && n.dataset.fv === v && !n.disabled);
    if (back) { back.focus({ preventScroll: true }); return; }
    msg.tabIndex = -1; msg.focus({ preventScroll: true });
  }

  async function act(f, kind, btn) {
    const keep = kind === "approve";
    const title = keep ? "Keep this file as yours" : "Not ours: move it to quarantine";
    const text = keep
      ? `${f.key} will be accepted with this exact content (SHA-256 ${f.sha256}). If it changes later, the code check finds it again. Confirm with the password you sign in with.`
      : `Your decision that ${f.key} is not yours is recorded. ${V.not_service} You then get the command that moves it to a quarantine folder (never deleted).`
        + (f.kind === "changed" ? " It is a file the release ships: until its released copy is put back (see below), Looking Glass may not start again." : "")
        + " Confirm with the password you sign in with.";
    const pw = await askPassword(title, text);
    if (pw == null) return;
    btn.disabled = true;
    try {
      const d = await api(keep ? "/api/admin/code-check/approve" : "/api/admin/code-check/quarantine", { key: f.key, sha256: f.sha256, password: pw });
      say(keep ? `Kept: ${f.key} is accepted as yours (recorded in the audit log).`
        : `Recorded in the audit log. Now run the command shown under ${f.key} on the server; the next check sees the file gone.`);
      V = d; keepFocus(draw, btn);
    } catch (e) {
      say(window.LGLoader.errorText(e, true), true);
      btn.disabled = false;
      if (e.view) { V = e.view; keepFocus(draw, btn); }
    }
  }

  function draw() {
    body.replaceChildren();
    const state = el("p", "pp-state");
    if (!V.checked) state.textContent = `Not checked: ${V.why || "nothing to check"}.`;
    else if (!V.findings.length) state.textContent = `Last checked ${V.at}: every code file is as the release shipped it` + (V.approved ? `, apart from ${V.approved} file${V.approved === 1 ? "" : "s"} kept as yours.` : ".");
    else state.textContent = `Last checked ${V.at}: ${V.findings.length} code file${V.findings.length === 1 ? " is" : "s are"} not as the release shipped ${V.findings.length === 1 ? "it" : "them"}.`;
    body.append(state);
    if (V.problem) body.append(el("p", "st-hint bad", `The check could not run: ${V.problem}.`));
    const parts = Object.entries(V.parts || {}).map(([k, p]) => `${k === "platform" ? "the platform" : "the database pipeline"}: ${p.checked ? `${p.files} code files checked` : p.why}`);
    if (parts.length) body.append(el("p", "st-hint", parts.join("; ") + `. Checked every ${V.every_hours} hours.`));
    // "Check now": the same check as the daily one, at once (the maintainer, 2026-12-02)
    const now = el("button", "pill-btn", "Check now"); now.type = "button"; now.dataset.fk = "*now*"; now.dataset.fv = "run";
    now.addEventListener("click", async () => {
      now.disabled = true; say("Checking the code folders…");
      try { V = await api("/api/admin/code-check/run", {}); say("Checked just now."); keepFocus(draw, now); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); now.disabled = false; }
    });
    body.append(now);
    // the files marked "Not ours": one command moves them all (deploy/quarantine_run.py), then "Check now"
    const marked = (V.findings || []).filter((f) => f.decided);
    if (marked.length) {
      const box = el("div", "ci-cmd");
      box.append(el("p", "st-hint", `${marked.length} file${marked.length === 1 ? " is" : "s are"} marked not ours. ${V.not_service} `
        + "One command on the server, as the installation's user, moves every one of them to quarantine (never deleted; a file changed since it was marked is left and said). Each moved file then leaves this list on its own:"),
        el("pre", "st-env mono", "deploy/quarantine_run.py"));
      body.append(box);
    }
    // a moved file clears on its own (the maintainer, 2026-12-02): while files wait to be moved, the list is read
    // again every 15 seconds while the page is in view; the server checks at once when a marked file has left
    clearTimeout(window.__ciWait);
    if (marked.length) {
      window.__ciWait = setTimeout(async function again() {
        if (document.hidden || !document.body.contains(body)) { window.__ciWait = setTimeout(again, 15000); return; }
        try {
          const d = await api("/api/admin/code-check");
          const left = (d.findings || []).filter((f) => f.decided).length;
          if (left !== marked.length) { V = d; if (left < marked.length) say(`${marked.length - left} moved file${marked.length - left === 1 ? "" : "s"} cleared from the list.`); draw(); return; }
        } catch (e) { /* the next try in 15 seconds */ }
        window.__ciWait = setTimeout(again, 15000);
      }, 15000);
    }
    // one click, one password for every added file not yet decided (the maintainer, 2026-12-02)
    const added = (V.findings || []).filter((f) => f.kind !== "changed" && !f.decided);
    if (added.length > 1) {
      const all = el("button", "lg-btn", `Not ours: move all ${added.length} added files to quarantine`); all.type = "button";
      all.dataset.fk = "*all*"; all.dataset.fv = "quarantine-all";
      all.addEventListener("click", async () => {
        const pw = await askPassword("Not ours: move all added files to quarantine",
          `${added.length} files the release does not ship are recorded as not yours, each in the audit log. ${V.not_service} You then get one list of commands that moves them to a quarantine folder (never deleted). Files the release ships and that changed stay one by one. Confirm with the password you sign in with.`);
        if (pw == null) return;
        all.disabled = true;
        try {
          const d = await api("/api/admin/code-check/quarantine-all", { password: pw });
          say(`Recorded in the audit log: ${d.count} files not ours. Run the commands shown under each file on the server, or all at once:\n${d.command}`);
          V = d; keepFocus(draw, all);
        } catch (e) {
          say(window.LGLoader.errorText(e, true), true); all.disabled = false;
          if (e.view) { V = e.view; keepFocus(draw, all); }
        }
      });
      body.append(all);
    }
    else if (!added.length && !marked.length && V.findings.length) body.append(el("p", "st-hint", "Nothing left to move."));
    // the release's own files that changed (live edits): keep them all as yours with one password (the maintainer,
    // 2026-12-02); the confirm lists every file with its SHA-256 (the architect); HIGH files are never in it
    const changed = (V.findings || []).filter((f) => f.kind === "changed" && !f.high);
    if (changed.length > 1) {
      const keepAll = el("button", "pill-btn", `Keep all ${changed.length} changed files as ours`); keepAll.type = "button";
      keepAll.dataset.fk = "*keepall*"; keepAll.dataset.fv = "approve-all";
      keepAll.addEventListener("click", async () => {
        const list = changed.map((f) => `${f.key}  ${f.sha256}`).join("\n");
        const pw = await askPassword(`Keep all ${changed.length} changed files as ours`,
          `These ${changed.length} files the release ships changed on this server. Each is kept as yours at exactly this SHA-256 and written to the audit log; a later change shows it here again, and installing a release clears every one. Confirm with the password you sign in with.`, list);
        if (pw == null) return;
        keepAll.disabled = true;
        try {
          const d = await api("/api/admin/code-check/approve-all", { password: pw, files: Object.fromEntries(changed.map((f) => [f.key, f.sha256])) });
          say(`Kept as yours: ${d.count} changed file${d.count === 1 ? "" : "s"}, each in the audit log.`);
          V = d; keepFocus(draw, keepAll);
        } catch (e) {
          say(window.LGLoader.errorText(e, true), true); keepAll.disabled = false;
          if (e.view) { V = e.view; keepFocus(draw, keepAll); }
        }
      });
      body.append(keepAll);
    }
    // what was kept as yours stays visible, folded (the architect: approved must not mean invisible)
    if ((V.approved_list || []).length) {
      const det = el("details", "ci-kept");
      det.append(el("summary", null, `${V.approved_list.length} file${V.approved_list.length === 1 ? "" : "s"} kept as ours (who and when: the audit log)`));
      const ul = el("ul", "mono");
      for (const a of V.approved_list) ul.append(el("li", null, `${a.key}  ${a.sha256}`));
      det.append(ul); body.append(det);
    }
    // files added on this server by the installation's own user (the maintainer's live edits, 2026-12-02): say plainly
    // what happens to them, so a listed file that will not move is not a surprise
    if (added.length || marked.length) {
      body.append(el("p", "st-hint", "A file you added on this server yourself: press \"This is ours, keep it\". A file Python imports or the web "
        + "server serves cannot be kept (it is marked HIGH): list it in live_edits/ADDED beside the installation and the move command keeps it "
        + "where it is; it stays on this list until a release ships it."));
    }
    if (V.findings.length) {
      const wrap = el("div", "table-wrap"); const t = el("table", "hosts ci-table");
      const hr = el("tr"); for (const h of ["File", "What was found", "SHA-256 now", "Found", "Action"]) hr.append(el("th", null, h));
      t.append(el("thead")); t.tHead.append(hr);
      const tb = el("tbody");
      for (const f of V.findings) {
        const tr = el("tr");
        tr.append(el("td", "mono", f.key));
        const what = el("td", null, f.kind_text + (f.former ? " (an earlier release shipped a file of this name)" : ""));
        if (f.expected) what.append(el("small", "muted mono ci-sha", ` The release lists ${f.expected}.`));
        tr.append(what, el("td", "mono ci-sha", f.sha256), el("td", null, f.first_seen));
        const acts = el("td", "ci-acts");
        const keep = el("button", "pill-btn", "This is ours, keep it"); keep.type = "button"; keep.dataset.fk = f.key; keep.dataset.fv = "approve";
        keep.addEventListener("click", () => act(f, "approve", keep));
        if (f.decided) {
          // decided "not ours": the service cannot move its own code; the administrator runs this on the server
          const box = el("div", "ci-cmd");
          box.append(el("strong", null, "Marked not ours: waiting to be moved"),
            el("small", "muted", ` by ${f.decided.by} (${f.decided.at}). ${V.not_service} Run on the server (or deploy/quarantine_run.py for all); it then leaves this list on its own:`),
            el("pre", "st-env mono", f.decided.command));
          acts.append(box, keep);
        } else {
          const out = el("button", "lg-btn", "Not ours, move to quarantine"); out.type = "button"; out.dataset.fk = f.key; out.dataset.fv = "quarantine";
          out.addEventListener("click", () => act(f, "quarantine", out));
          acts.append(keep, out);
        }
        tr.append(acts); tb.append(tr);
      }
      t.append(tb); wrap.append(t); body.append(wrap);
    }
    // the region maps rebuilt on the server (manage/fetch_world_boundaries.py, manage/region_aliases.py) and recorded
    const L = V.local || {};
    if (L.present) {
      body.append(el("h3", null, "Region maps rebuilt on this server"));
      body.append(el("p", "st-hint", `${L.name} in the platform's folder is written by the two map tools after a rebuild. `
        + (L.refused ? "It was not accepted, so no file is accepted from it." : `It holds ${L.lines} line${L.lines === 1 ? "" : "s"}; `
          + `${L.accepted.length} file${L.accepted.length === 1 ? " is" : "s are"} accepted from it.`)));
      if (L.refused) body.append(el("p", "st-hint bad", `Not accepted: ${L.refused}.`));
      for (const p of L.problems || []) body.append(el("p", "st-hint bad", `Line not accepted: ${p}`));
      if (L.accepted.length) {
        const wrap = el("div", "table-wrap"); const t = el("table", "hosts ci-table");
        const hr = el("tr"); for (const h of ["File", "SHA-256", "Rebuilt by", "Recorded"]) hr.append(el("th", null, h));
        t.append(el("thead")); t.tHead.append(hr);
        const tb = el("tbody");
        for (const a of L.accepted) {
          const tr = el("tr");
          const what = el("td", "mono", a.key);
          what.append(el("small", "muted", a.release ? " (differs from the release's copy)" : " (not shipped by the release)"));
          tr.append(what, el("td", "mono ci-sha", a.sha256), el("td", "mono", `manage/${a.tool}.py`), el("td", null, a.at));
          tb.append(tr);
        }
        t.append(tb); wrap.append(t); body.append(wrap);
      }
    }
    // the pipeline's files that look like they hold a secret (pipeline_secrets.py): the bell's alert links here
    // (the maintainer, 2026-12-02: its link showed nothing). File names and reasons only, never a file's content.
    if ((V.secrets || []).length) {
      body.append(el("h3", null, `Files of the pipeline that look like they hold a secret (${V.secrets.length})`));
      const ul = el("ul", "ci-secrets");
      for (const s of V.secrets) {
        const li = el("li"); li.append(el("b", null, s.title), el("p", "st-hint", s.text), el("small", "muted", `Since ${s.since}`));
        ul.append(li);
      }
      body.append(ul);
    }
    body.append(el("h3", null, "Checking against the signed release"), el("p", "st-hint", V.guide));
    const cmd = el("pre", "st-env mono", "platform/deploy/verify_install.py --fetch\nplatform/deploy/verify_install.py --fetch --folder database");
    body.append(cmd, msg);
  }

  window.LGLoader.wait(api("/api/admin/code-check").then((d) => { V = d; draw(); })
    .catch((e) => body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e)))), "Reading the last code check");
})();
