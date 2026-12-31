/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Security → Code check (code_integrity.py, r91): the code files the daily check found changed or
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
    if (!r.ok) { const e = new Error(d.error || `HTTP ${r.status}`); e.status = r.status; e.view = d.findings ? d : null; throw e; }
    return d;
  }

  // what the action does, then the administrator's own password, in a small window. run(password) sends it: a refusal
  // that redraws nothing (a wrong password, too many tries, a session to renew) is shown INSIDE the window, which stays
  // open with the password field emptied and focused (the architect, A, 2026-12-08: the window closed and the refusal
  // went to a line far below, out of sight: "keep did nothing"). Resolves to {d} on success, {e} for an answer that
  // redraws the card (it carries the list), or null when cancelled.
  function askPassword(title, text, listText, run) {
    return new Promise((resolve) => {
      const back = el("div", "pop-back"), m = el("section", "pop pop-s pop-in wk-modal"), { head, x } = window.LGDialogs.head({ kind: "Code check", title, icon: "lock" });
      m.setAttribute("role", "dialog"); m.setAttribute("aria-modal", "true"); m.setAttribute("aria-label", title);
      const parts = el("div", "pop-body"), field = el("div", "wk-ask"); parts.append(el("p", "st-hint", text));
      if (listText) {                                // every file it applies to, scrollable (keep all, 2026-12-02)
        const pre = el("pre", "st-env mono", listText); pre.style.maxHeight = "40vh"; pre.style.overflow = "auto"; parts.append(pre);
      }
      const f = el("form", "wk-pw"); const inp = el("input", "wk-in"); inp.type = "password"; inp.autocomplete = "current-password"; inp.required = true;
      inp.placeholder = "Your password"; inp.setAttribute("aria-label", "Your password");
      const go = el("button", "lg-btn primary", "Confirm"); go.type = "submit";
      const no = el("button", "pill-btn", "Cancel"); no.type = "button";
      const err = el("p", "wk-msg bad ci-pw-err"); err.setAttribute("role", "alert"); err.hidden = true;
      const foot = el("div", "pop-foot"); foot.append(no, go); field.append(inp, err); parts.append(field); f.append(parts, foot); m.append(head, f);
      const close = (v) => { inp.value = ""; window.LGDialogs.leave(m, back); document.removeEventListener("keydown", esc); resolve(v); };
      let busy = false;      // while its request runs the window stays, so that a refusal is read in it
      const hold = (on) => { busy = on; no.disabled = on; x.disabled = on; }, shut = () => { if (!busy) close(null); };
      const esc = (ev) => { if (ev.key === "Escape" && !ev.defaultPrevented) { ev.preventDefault(); shut(); } };
      for (const b of [no, x]) b.addEventListener("click", shut); back.addEventListener("click", shut);
      document.addEventListener("keydown", esc);
      f.addEventListener("submit", async (ev) => {
        ev.preventDefault();
        go.disabled = true; hold(true); err.hidden = true;
        try { close({ d: await run(inp.value) }); }
        catch (e) {
          if (e.view) { close({ e }); return; }      // the card redraws with the answer's list
          err.textContent = window.LGLoader.errorText(e, true); err.hidden = false;
          hold(false); inp.value = ""; go.disabled = false; inp.focus();
        }
      });
      window.LGDialogs.show(m, back); inp.focus();
    });
  }

  let V = null;
  const msg = el("p", "wk-msg muted ci-msg"); msg.setAttribute("role", "status"); msg.tabIndex = -1;
  // the status line sits right under "Last checked" (draw), and what it says is brought into view and focused
  // (the architect, A, 2026-12-08)
  const say = (t, bad) => {
    msg.textContent = t || ""; msg.classList.toggle("bad", !!bad);
    if (t && document.body.contains(msg)) { msg.scrollIntoView({ block: "nearest" }); msg.focus({ preventScroll: true }); }
  };
  // after any check: the files it found that were not on the list before (the architect, E, 2026-12-08)
  const newer = (before, d) => {
    const had = new Set((before?.findings || []).map((f) => `${f.key}|${f.sha256}`));
    const n = (d.findings || []).filter((f) => !had.has(`${f.key}|${f.sha256}`)).length;
    return n ? ` ${n} more file${n === 1 ? "" : "s"} found by this check.` : "";
  };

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
    const keep = kind === "approve", undo = kind === "undo";
    const title = keep ? "Keep this file as yours" : undo ? "Undo \"not ours\": don't move this file"
      : f.compiled ? "Move this compiled file out" : f.high ? "Move a file Python imports out of the code folder?" : "Not ours: move it to quarantine";
    const text = keep
      ? `${f.key} will be accepted with this exact content (SHA-256 ${f.sha256}). If it changes later, the code check finds it again. Confirm with the password you sign in with.`
      : undo
        ? `${f.key} is no longer marked "not ours": it stays where it is and stays on this list, undecided. Recorded in the audit log. Confirm with the password you sign in with.`
        : (f.compiled ? `${f.key} is compiled Python written by a start outside the service (Looking Glass keeps its own compiled files elsewhere). `
          : f.high ? `Python imports ${f.key} (or the web server serves it). If you added it on this server yourself, do NOT go on: `
          + "list it in live_edits/ADDED instead. Moving it can stop Looking Glass from starting. Only go on if nobody here added it. " : "")
          + `Your decision that ${f.key} is not yours is recorded. ${V.not_service} You then get the command that moves it to a quarantine folder (never deleted).`
          + (f.kind === "changed" ? " It is a file the release ships: until its released copy is put back (see below), Looking Glass may not start again." : "")
          + " Confirm with the password you sign in with.";
    const url = keep ? "/api/admin/code-check/approve" : undo ? "/api/admin/code-check/undo-quarantine" : "/api/admin/code-check/quarantine";
    const res = await askPassword(title, text, null, (pw) => api(url, { key: f.key, sha256: f.sha256, password: pw }));
    if (res == null) return;
    const before = V;
    if (res.e) { V = res.e.view; keepFocus(draw, btn); say(window.LGLoader.errorText(res.e, true), true); return; }
    V = res.d; keepFocus(draw, btn);
    say((keep ? `Kept: ${f.key} is accepted as yours (recorded in the audit log).`
      : undo ? `Taken back: ${f.key} is no longer marked "not ours" (recorded in the audit log).`
      : `Recorded in the audit log. Now run the command shown under ${f.key} on the server; the next check sees the file gone.`)
      + newer(before, res.d));
  }

  function draw() {
    body.replaceChildren();
    const state = el("p", "pp-state");
    if (!V.checked) state.textContent = `Not checked: ${V.why || "nothing to check"}.`;
    else if (!V.findings.length) state.textContent = `Last checked ${V.at}: every code file is as the release shipped it` + (V.approved ? `, apart from ${V.approved} file${V.approved === 1 ? "" : "s"} kept as yours.` : ".");
    else {
      const nl = V.findings.filter((f) => f.landed).length;
      state.textContent = `Last checked ${V.at}: ${V.findings.length} code file${V.findings.length === 1 ? " is" : "s are"} not as the release shipped ${V.findings.length === 1 ? "it" : "them"}`
        + (nl ? `, ${nl} of them landed here for the next release (folded below).` : ".");
    }
    body.append(state, msg);                         // what an action did, right under "Last checked" (A)
    if (V.problem) body.append(el("p", "st-hint bad", `The check could not run: ${V.problem}.`));
    const parts = Object.entries(V.parts || {}).map(([k, p]) => `${k === "platform" ? "the platform" : "the database pipeline"}: ${p.checked ? `${p.files} code files checked` : p.why}`);
    if (parts.length) body.append(el("p", "st-hint", parts.join("; ") + `. Checked every ${V.every_hours} hours.`));
    // "Check now": the same check as the daily one, at once (the maintainer, 2026-12-02)
    const now = el("button", "pill-btn", "Check now"); now.type = "button"; now.dataset.fk = "*now*"; now.dataset.fv = "run";
    now.addEventListener("click", async () => {
      now.disabled = true; say("Checking the code folders…");
      try { const before = V; V = await api("/api/admin/code-check/run", {}); keepFocus(draw, now); say("Checked just now." + newer(before, V)); }
      catch (e) {
        if (e.view) { V = e.view; keepFocus(draw, now); }       // a check that could not finish: the card says so too
        say(window.LGLoader.errorText(e, true), true); now.disabled = false;
      }
    });
    body.append(now);
    // the files marked "Not ours": one command moves them all (deploy/quarantine_run.py), then "Check now"
    const marked = (V.findings || []).filter((f) => f.decided);
    if (marked.length) {
      // one clear box above the list (the user, 2026-12-08: "after i selected all those in code check they didnt
      // disappear"): what is waiting, why the page cannot do it, and the one command, a dry run first
      const box = el("div", "ci-cmd ci-waiting");
      const run = V.quarantine_run || ["deploy/quarantine_run.py --dry-run", "deploy/quarantine_run.py"];
      box.append(el("strong", null, `${marked.length} file${marked.length === 1 ? "" : "s"} marked, waiting to be moved.`),
        el("p", "st-hint", "The service can't move its own code: run this once on the server, as the installation's user. "
          + "First the dry run (it says what would move and changes nothing), then the real run. Each file is moved to "
          + "quarantine, never deleted; a file changed since it was marked is left and said. Moved files leave this list on their own."),
        el("pre", "st-env mono", run.join("\n")));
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
          // redrawn when the marked files OR the list itself changed (E: a file found again showed no sign before)
          const more = newer(V, d);
          if (left !== marked.length || more) {
            V = d; draw();
            say((left < marked.length ? `${marked.length - left} moved file${marked.length - left === 1 ? "" : "s"} cleared from the list.` : "List updated.") + more);
            return;
          }
        } catch (e) { /* the next try in 15 seconds */ }
        window.__ciWait = setTimeout(again, 15000);
      }, 15000);
    }
    // one click, one password for every added file not yet decided (the maintainer, 2026-12-02). Never a file that is
    // HIGH but not compiled Python (Python imports it or the web server serves it: one by one, with its own warning) and
    // never one listed in live_edits/ADDED; the dialog lists every file (the architect, B, 2026-12-08; the server's
    // batch_movable picks the same files)
    const added = (V.findings || []).filter((f) => f.kind !== "changed" && !f.decided && !(f.high && !f.compiled) && !f.listed && !f.todo);
    const bulk = el("div", "st-row");      // the buttons for many files at once, in one row
    if (added.length > 1) {
      const all = el("button", "lg-btn", `Not ours: move all ${added.length} added files to quarantine`); all.type = "button";
      all.dataset.fk = "*all*"; all.dataset.fv = "quarantine-all";
      all.addEventListener("click", async () => {
        const list = added.map((f) => `${f.key}  ${f.sha256}`).join("\n");
        const res = await askPassword(`Not ours: move all ${added.length} added files to quarantine`,
          `These ${added.length} files the release does not ship are recorded as not yours, each in the audit log. ${V.not_service} You then get one list of commands that moves them to a quarantine folder (never deleted). Files the release ships and that changed, and files Python imports or the web server serves, stay one by one. Confirm with the password you sign in with.`,
          list, (pw) => api("/api/admin/code-check/quarantine-all", { password: pw, files: Object.fromEntries(added.map((f) => [f.key, f.sha256])) }));
        if (res == null) return;
        const before = V;
        if (res.e) { V = res.e.view; keepFocus(draw, all); say(window.LGLoader.errorText(res.e, true), true); return; }
        V = res.d; keepFocus(draw, all);
        say(`Recorded in the audit log: ${window.LGShare.count(res.d.count, "file")} not ours. Run the commands shown under each file on the server, or all at once:\n${res.d.command}` + newer(before, res.d));
      });
      bulk.append(all);
    }
    else if (!added.length && !marked.length && V.findings.length) body.append(el("p", "st-hint", "Nothing left to move."));
    // every compiled-Python row at once (the user, 2026-12-08: "there has to be move all compiled files out button"):
    // the per-file mark's own rule (compiled), not yet marked, not listed in ADDED; the dialog names the count and
    // lists every file with its SHA-256; the server marks only those, at that SHA-256 (mark-compiled)
    const compiled = (V.findings || []).filter((f) => f.compiled && !f.decided && !f.listed);
    if (compiled.length) {
      const mc = el("button", "lg-btn", `Mark all ${compiled.length} compiled file${compiled.length === 1 ? "" : "s"} to move`); mc.type = "button";
      mc.dataset.fk = "*compiled*"; mc.dataset.fv = "mark-compiled";
      mc.addEventListener("click", async () => {
        const list = compiled.map((f) => `${f.key}  ${f.sha256}`).join("\n");
        const res = await askPassword(`Mark all ${compiled.length} compiled file${compiled.length === 1 ? "" : "s"} to move`,
          `${compiled.length} compiled Python file${compiled.length === 1 ? " is" : "s are"} marked not ours, each in the audit log. ${V.not_service} You then run one command on the server (a dry run first) that moves them to a quarantine folder, never deleted. Confirm with the password you sign in with.`,
          list, (pw) => api("/api/admin/code-check/mark-compiled", { password: pw, files: Object.fromEntries(compiled.map((f) => [f.key, f.sha256])) }));
        if (res == null) return;
        const before = V;
        if (res.e) { V = res.e.view; keepFocus(draw, mc); say(window.LGLoader.errorText(res.e, true), true); return; }
        V = res.d; keepFocus(draw, mc);
        say(`Recorded in the audit log: ${res.d.count} compiled file${res.d.count === 1 ? "" : "s"} marked. Run on the server, the dry run first:\n${res.d.command}` + newer(before, res.d));
      });
      bulk.append(mc);
    }
    // the release's own files that changed (live edits): keep them all as yours with one password (the maintainer,
    // 2026-12-02); the confirm lists every file with its SHA-256 (the architect); HIGH files are never in it
    const changed = (V.findings || []).filter((f) => f.kind === "changed" && !f.high);
    if (changed.length > 1) {
      const keepAll = el("button", "pill-btn", `Keep all ${changed.length} changed files as ours`); keepAll.type = "button";
      keepAll.dataset.fk = "*keepall*"; keepAll.dataset.fv = "approve-all";
      keepAll.addEventListener("click", async () => {
        const list = changed.map((f) => `${f.key}  ${f.sha256}`).join("\n");
        const res = await askPassword(`Keep all ${changed.length} changed files as ours`,
          `These ${changed.length} files the release ships changed on this server. Each is kept as yours at exactly this SHA-256 and written to the audit log; a later change shows it here again, and installing a release clears every one. Confirm with the password you sign in with.`,
          list, (pw) => api("/api/admin/code-check/approve-all", { password: pw, files: Object.fromEntries(changed.map((f) => [f.key, f.sha256])) }));
        if (res == null) return;
        const before = V;
        if (res.e) { V = res.e.view; keepFocus(draw, keepAll); say(window.LGLoader.errorText(res.e, true), true); return; }
        V = res.d; keepFocus(draw, keepAll);
        say(`Kept as yours: ${res.d.count} changed file${res.d.count === 1 ? "" : "s"}, each in the audit log.` + newer(before, res.d));
      });
      bulk.append(keepAll);
    }
    if (bulk.children.length) body.append(bulk);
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
    const main = (V.findings || []).filter((f) => !f.landed);
    const held = (V.findings || []).filter((f) => f.landed);
    if (main.length) {
      const wrap = el("div", "table-wrap"); const t = el("table", "hosts ci-table"); t.classList.add("keep-last");
      const hr = el("tr"); for (const h of ["File", "What was found", "SHA-256 now", "Found", "Action"]) hr.append(el("th", null, h));
      t.append(el("thead")); t.tHead.append(hr);
      const tb = el("tbody");
      for (const f of main) {
        const tr = el("tr");
        tr.append(el("td", "mono", f.key));
        const what = el("td", null, f.kind_text + (f.former ? " (an earlier release shipped a file of this name)" : ""));
        if (f.expected) what.append(el("small", "muted mono ci-sha", ` The release lists ${f.expected}.`));
        tr.append(what, el("td", "mono ci-sha", f.sha256), window.lgWhole(el("td", null, f.first_seen)));
        const cell = el("td"), acts = el("div", "ci-acts"); cell.append(acts);
        // listed in live_edits/ADDED (the service reads that one file, read-only; the maintainer, 2026-12-08, G): kept
        // until the next release, never moved, so no button at all, HIGH or not (the lead, 2026-12-08: the server
        // refuses to mark a listed file not ours, 409, so a button there could only fail). Not listed: as before
        if (f.listed && !f.decided) {
          // in the main list only when not as landed (no landed hash, or changed since it landed): it stays HIGH
          acts.append(el("p", "ci-nokeep ci-listed", "Listed in ADDED, but not as it was landed (no landed SHA-256 there, or the file changed since): kept until the next release, and HIGH until it matches again"));
          tr.append(cell); tb.append(tr);
          continue;
        }
        if (f.todo && !f.decided) {                  // an editor's temporary copy of .env: neither kept nor moved
          acts.append(el("p", "ci-nokeep", f.todo));
          tr.append(cell); tb.append(tr);
          continue;
        }
        // a HIGH file or a link cannot be kept (the server refuses it): a plain line in place of the button, so pressing
        // it never looks like it did nothing (the maintainer, 2026-12-08). Compiled Python has its own words (the
        // architect, D, 2026-12-08): nobody lists it in live_edits/ADDED and no release ships it
        let keep;
        if (f.high || f.kind === "link") {
          keep = el("p", "ci-nokeep", f.kind === "link"
            ? "A symbolic link in a code folder can't be kept here: Python, the templates and the web server follow it. Move it to quarantine and put the file itself there."
            : f.compiled
              ? "Compiled Python written by a start outside the service: move it"
              : "Python imports this file (or the web server serves it), so it can't be kept here. Listed in live_edits/ADDED beside the installation, it won't be quarantined; this row goes away when a release ships it.");
        } else {
          keep = el("button", "pill-btn", "This is ours, keep it"); keep.type = "button"; keep.dataset.fk = f.key; keep.dataset.fv = "approve";
          keep.addEventListener("click", () => act(f, "approve", keep));
        }
        if (f.decided) {
          // decided "not ours": the service cannot move its own code; the administrator runs this on the server
          const box = el("div", "ci-cmd");
          box.append(el("strong", null, "Marked: waiting to be moved"),
            el("small", "muted", ` by ${f.decided.by} (${f.decided.at}). This row leaves the list after the command above (or this one) has run on the server. ${V.not_service}`),
            el("pre", "st-env mono", f.decided.command));
          // pressed by mistake (the maintainer, 2026-12-08): taken back before the command runs
          // the result is "undecided", not "kept as yours" (the architect, F, 2026-12-08)
          const undo = el("button", "pill-btn", "Undo: don't move it"); undo.type = "button";
          undo.dataset.fk = f.key; undo.dataset.fv = "undo-quarantine";
          undo.addEventListener("click", () => act(f, "undo", undo));
          acts.append(box, undo, keep);
        } else {
          // on a HIGH row this is the only button: its label says what it does to a file Python imports or the web
          // server serves (the maintainer pressed it by mistake on one, 2026-12-08)
          const out = el("button", "lg-btn", f.compiled ? "Move this compiled file out" : f.high ? "Not ours: move this imported file out" : "Not ours, move to quarantine"); out.type = "button"; out.dataset.fk = f.key; out.dataset.fv = "quarantine";
          out.addEventListener("click", () => act(f, "quarantine", out));
          acts.append(keep, out);
        }
        tr.append(cell); tb.append(tr);
      }
      t.append(tb); wrap.append(t); body.append(wrap); window.LGRowCards?.(t);
    }
    // files landed on this server for the next release, exactly as landed (listed in live_edits/ADDED with the SHA-256
    // they were landed with): their own section, closed by default, out of the main table (the user, 2026-12-08: "it
    // should be collapsable if its marked in next release"); still in the bell's count and in the audit log
    if (held.length) {
      const det = el("details", "ci-kept ci-landed");
      det.append(el("summary", null, `${held.length} file${held.length === 1 ? "" : "s"} added here for the next release (live_edits/ADDED)`));
      det.append(el("p", "st-hint", "Each is listed in live_edits/ADDED with the SHA-256 it was landed with, and is unchanged since. "
        + "A file that changes after it landed moves back to the list above as HIGH."));
      const ul = el("ul", "mono");
      for (const f of held) ul.append(el("li", null, `${f.key}  ${f.sha256}`));
      det.append(ul); body.append(det);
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
          const by = window.lgBreak(el("td", "mono", `manage/${a.tool}.py`), /(_)/);      // goes on after an underscore, not inside a word
          tr.append(what, el("td", "mono ci-sha", a.sha256), by, window.lgWhole(el("td", null, a.at)));
          tb.append(tr);
        }
        t.append(tb); wrap.append(t); body.append(wrap); window.LGRowCards?.(t);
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
    body.append(cmd);
  }

  window.LGLoader.wait(api("/api/admin/code-check").then((d) => { V = d; draw(); })
    .catch((e) => body.replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e)))), "Reading the last code check");
})();
