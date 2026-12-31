/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · Settings → Task monitor (task_monitor.py): the server right now, like a task manager, refreshed every
   five seconds while the tab is open and the page is in view. Two actions: forget the kept answers, and how long heavy
   answers are kept (response_cache.py). Everything is built as text, never as HTML. */
(() => {
  "use strict";
  const pane = document.getElementById("tabMonitor");
  if (!pane) return;
  const $ = (id) => document.getElementById(id);
  const el = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";
  const fmt = (n) => Number(n || 0).toLocaleString("en-US");
  const dur = (s) => { s = Math.max(0, Math.round(s || 0)); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : m ? `${m} min` : `${s} s`; };
  const gb = (mb) => mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${fmt(mb)} MB`;
  const PERIOD = 5000;
  let timer = null, paused = false, first = true, D = null;

  async function api(url, body) {
    const r = await fetch(url, body === undefined ? { cache: "no-store" } : { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }
  const say = (t, bad) => { const m = $("tmMsg"); m.textContent = t || ""; m.classList.toggle("bad", !!bad); };

  // ---------------- drawing
  function tile(label, value, sub, level) {
    const t = el("div", `tm-tile${level ? " tm-" + level : ""}`);
    t.append(el("span", "tm-label", label), el("b", "tm-value", value));
    if (sub) t.append(el("small", "muted", sub));
    return t;
  }
  function card(title, ...kids) { const c = el("section", "tm-card"); c.append(el("h3", null, title), ...kids); return c; }
  function bars(per) {                                   // requests per minute over the last hour, newest on the right
    const max = Math.max(1, ...per), ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 120 32"); svg.setAttribute("class", "tm-bars"); svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `Requests per minute over the last hour, at most ${max}`);
    per.forEach((v, i) => { const r = document.createElementNS(ns, "rect"); const h = Math.max(v ? 1.5 : 0, 30 * v / max);
      r.setAttribute("x", String(i * 2)); r.setAttribute("y", String(31 - h)); r.setAttribute("width", "1.4"); r.setAttribute("height", String(h)); svg.append(r); });
    return svg;
  }
  function meter(used, total) {
    const m = el("div", "tm-meter"), i = el("i"); const p = total ? Math.min(100, 100 * used / total) : 0;
    i.style.width = `${p}%`; if (p > 85) m.classList.add("tm-high"); m.append(i); return m;
  }

  function draw(d) {
    const s = d.service || {}, rq = d.requests || {}, mg = d.mongodb || {}, mc = d.machine || {}, c = d.cache || {};
    const load1 = (mc.load || [0])[0], cpus = mc.cpus || 1;
    const top = el("div", "tm-tiles");
    top.append(
      tile("Web service", s.memory_mb ? gb(s.memory_mb) : "?", `up ${dur(s.uptime_s)} · ${fmt(s.threads)} threads${s.cpu_percent != null ? ` · CPU ${s.cpu_percent}%` : ""}`),
      tile("Requests", `${fmt(rq.running)} running`, `${fmt(rq.last_minute)} in the last minute · ${fmt(rq.total)} since start`),
      tile("MongoDB", mg.running ? gb(mg.memory_mb) : "not running", mg.running ? `up ${dur(mg.uptime_s)}` : "the reports cannot be read", mg.running ? "" : "bad"),
      tile("Computer", `load ${load1}`, `${cpus} CPUs · ${load1 > cpus ? "busier than its CPUs" : "within its CPUs"}`, load1 > cpus ? "warn" : ""),
      tile("Memory free", mc.memory_available_mb != null ? gb(mc.memory_available_mb) : "?", mc.memory_total_mb ? `of ${gb(mc.memory_total_mb)} · swap ${fmt(mc.swap_used_mb)} MB used` : "",
        mc.memory_total_mb && mc.memory_available_mb < mc.memory_total_mb * 0.1 ? "warn" : ""),
      tile("Disk free", mc.disk_free_gb != null ? `${mc.disk_free_gb} GB` : "?", mc.disk_total_gb ? `of ${mc.disk_total_gb} GB` : "", mc.disk_free_gb != null && mc.disk_free_gb < 5 ? "bad" : ""));
    // encryption at rest (at_rest.py): the database, the report copies, Looking Glass's data and the backups
    const ar = d.at_rest || {};
    if (ar.summary) {
      const word = { "encrypted": "Encrypted", "not encrypted": "Not encrypted", "check Windows": "Check BitLocker", "unknown": "Unknown" }[ar.summary] || ar.summary;
      const t = tile("Encrypted at rest", word,
        ar.summary === "encrypted" ? "the database, report copies, data and backups are on encrypted volumes"
          : ar.summary === "check Windows" ? "inside WSL: turn on BitLocker for the Windows drive (see the details below)"
            : ar.summary === "not encrypted" ? "some of what Looking Glass keeps is on a plain disk (see the details below)"
              : "could not be checked (see the details below)",
        ar.summary === "not encrypted" ? "bad" : ar.summary === "encrypted" ? "" : "warn");
      top.append(t);
    }
    const mem = el("div", "tm-memrow");
    if (mc.memory_total_mb) { mem.append(el("span", "muted", "Memory in use"), meter(mc.memory_total_mb - mc.memory_available_mb, mc.memory_total_mb)); }

    const reqs = card("Requests per minute, last hour", bars(rq.per_minute || []),
      el("p", "muted tm-note", `${fmt(rq.this_minute)} so far this minute. A request slower than ${d.slow_limit_s} s is recorded below.`));

    const jobs = el("ul", "tm-jobs");
    for (const j of d.jobs || []) {
      const li = el("li", j.running ? "tm-ok" : j.once ? "tm-done" : "tm-bad");
      li.append(el("span", "tm-dot"), el("span", null, j.name), el("small", "muted", j.running ? "running" : j.once ? "finished (runs once at start)" : "not running: restart the service"));
      jobs.append(li);
    }

    const slow = el("div", "table-wrap");
    if ((d.slow || []).length) {
      const t = el("table", "hosts tm-slow"), th = el("tr");
      ["Request", "Times", "Typical", "Slowest", "Most at once", "Roles"].forEach((h) => th.append(el("th", null, h)));
      const thead = el("thead"); thead.append(th); const tb = el("tbody");
      for (const r of d.slow) {
        const tr = el("tr");
        tr.append(el("td", "mono", r.route), el("td", null, fmt(r.count)), el("td", null, `${r.median.toFixed(1)} s`),
          el("td", null, `${r.slowest.toFixed(1)} s`), el("td", null, fmt(r.running_max)), el("td", "muted", (r.roles || []).join(", ") || "–"));
        tb.append(tr);
      }
      t.append(thead, tb); slow.append(t);
    } else slow.append(el("p", "muted", `No request took longer than ${d.slow_limit_s} s in the last day.`));

    const p = d.pipeline || {}, last = p.last;
    const pipe = el("div", "tm-pipe");
    if (!p.found) pipe.append(el("p", "muted", "The report pipeline is not on this computer."));
    else {
      pipe.append(last ? el("p", last.ok ? "tm-okline" : "tm-badline",
        `Last run ${new Date(last.finished * 1000).toISOString().replace("T", " ").slice(0, 16)} UTC: ${last.ok ? "went well" : "had problems"}`
        + ` · ${fmt(last.rows_inserted)} new rows${last.file_errors ? ` · ${last.file_errors} file errors` : ""}${last.email_failed ? ` · mailbox not read${last.email_error ? `: ${last.email_error}` : ""}` : ""}`
        + (last.pruned_files ? ` · ${last.pruned_files} old copies removed (${last.pruned_mb} MB)` : ""))
        : el("p", "muted", "No run recorded yet (written after the next run)."));
      if (last && last.rows_read != null) {
        // every row read and where it went (the pipeline's run_problems, count audit 2026-11-26): the parts add up to the
        // rows read
        const parts = [[last.rows_inserted, "new"], [last.rows_duplicates, "already stored"],
          [last.rows_same_in_file, "repeated in the same file (stored once)"],
          [last.rows_same_hash, "not stored (same row hash as another row)"],
          [last.rows_bad_timestamp, "not stored (timestamp unreadable)"], [last.rows_bad_csv, "not stored (could not be read as CSV)"],
          [last.rows_failed, "not written (tried again next run)"]]
          .filter(([n]) => n).map(([n, w]) => `${fmt(n)} ${w}`);
        pipe.append(el("p", "muted", `Rows read: ${fmt(last.rows_read)}${parts.length ? `: ${parts.join(", ")}` : ""}.`
          + (last.rows_no_time ? ` ${fmt(last.rows_no_time)} of the stored rows have no timestamp, so no page shows them.` : "")));
      }
      // what went wrong (errors) and what to look at (warnings), in the pipeline's own words, every one of them
      for (const [list, cls, head] of [[(last && last.errors) || [], "tm-badline", "What went wrong:"],
        [(last && last.warnings) || [], null, "To check:"]]) {
        if (!list.length) continue;
        const ul = el("ul", "tm-plain");
        for (const x of list) ul.append(el("li", cls, String(x.text || "")));
        pipe.append(el("small", "muted", head), ul);
      }
      // the certificate check still switched off in .env: the mailbox is not read (system_alerts.mail_tls_off, the bell too)
      if (p.mail_tls_off) {
        // no role=alert: the page refreshes itself and would say it again
        pipe.append(el("p", "tm-badline", "The mailbox is not read: IMAP_VERIFY_TLS is off in the pipeline's .env, and that setting is gone (the mail server's certificate is always checked). On the server, if the mail server has its own certificate, name its file in IMAP_TLS_CA_FILE, then remove the line (docs/MAIL_SETUP.md, D)."));
      }
      const sch = el("ul", "tm-plain");
      for (const x of p.schedule || []) sch.append(el("li", null, `${x.what}: ${x.when}`));
      if (p.schedule_readable === false) {
        // the service's sandbox blocks crontab: that is not "no schedule"; the last run's time tells whether it runs
        const age = last ? (Date.now() / 1000 - last.finished) / 3600 : null;
        sch.append(el("li", age != null && age > 26 ? "tm-badline" : "muted",
          "The schedule cannot be read from inside the service (its security sandbox). "
          + (age == null ? "No run is recorded yet." : age > 26 ? `The last run was ${Math.round(age)} hours ago: check the schedule on the server (crontab -l).`
            : `The last run was ${age < 1 ? "less than an hour" : Math.round(age) + " hours"} ago, so it is running.`)));
      } else if (!(p.schedule || []).length) sch.append(el("li", "tm-badline", "No schedule found for this account: the reports are not fetched by themselves."));
      pipe.append(el("small", "muted", "Schedule (cron):"), sch);
    }

    const misc = el("div", "tm-misc");
    misc.append(el("p", null, (d.restarts || []).length ? `Started: ${d.restarts.join(" · ")}` : "No start recorded yet."));
    const locks = el("p"); locks.append(document.createTextNode(`Locked sign-ins now: ${fmt(d.locks)} `));
    if (d.locks) { const a = el("a", null, "see and lift them"); a.href = "/activity#locked"; locks.append(a); }
    misc.append(locks);
    const al = el("ul", "tm-plain");
    for (const a of d.alerts || []) al.append(el("li", a.problem ? "tm-badline" : null, a.title));
    misc.append(el("small", "muted", (d.alerts || []).length ? "In the admins' bell:" : "Nothing in the admins' bell."), al);

    // who answers the network: Caddy in front, or Looking Glass itself (task_monitor._front; the bell's reminder links here)
    const fr = d.front || {}, front = el("div", "tm-front");
    front.id = "tmFront";
    if (fr.caddy) front.append(el("p", "tm-okline", `Caddy is in front${fr.internal ? " (internal: this installation's own certificate)" : " (for the domain)"}: `
      + "it reads every request in full before Looking Glass sees it, so slow connections cannot hold Looking Glass up."));
    else if (!fr.needed) front.append(el("p", "muted", "Only this computer reaches Looking Glass (ACCESS_MODE=local): no Caddy is needed."));
    else {
      front.append(el("p", "tm-badline", "Looking Glass answers the network itself: a few deliberately slow connections could hold it up for everyone."),
        el("p", null, "Put Caddy in front once, on the server, in the platform folder. It reads this installation as it is, says what will "
          + "change and asks once; people keep the same address, and the same certificate. If a step fails, everything is put back."));
      const cmd = el("pre", "tm-cmd"); cmd.textContent = fr.command; front.append(cmd);
    }
    const grid = el("div", "tm-grid");
    grid.append(card("Background jobs", jobs), reqs, card("Report pipeline", pipe), card("Starts, locks and alerts", misc), card("In front of Looking Glass", front));
    const extra = [];
    if ((ar.rows || []).length) {                       // where each part of what Looking Glass keeps is, and whether encrypted
      const ul = el("ul", "tm-jobs");
      for (const r of ar.rows) {
        const li = el("li", r.state === "encrypted" ? "tm-ok" : r.state === "not encrypted" ? "tm-bad" : "tm-done");
        li.append(el("span", "tm-dot"), el("span", null, r.what), el("small", "muted", `${r.path}: ${r.detail}`));
        ul.append(li);
      }
      extra.push(card("Encryption at rest", ul, el("p", "muted tm-note",
        "MongoDB Community does not encrypt its files: an encrypted volume does (LUKS on Linux, BitLocker for Windows with WSL). "
        + "Backups are also encrypted to your own key by manage/backup.sh. How: docs/OPERATIONS.md, Encryption at rest.")));
    }
    const hl = d.heavy_limits;
    if (hl) extra.push(el("p", "muted tm-note", `Heavy views per person: at most ${hl.per_user || "any number"} at once and ${hl.per_minute || "any number"} a minute`
      + ` · ${fmt(hl.waited)} waited their turn · ${fmt(hl.refused_busy + hl.refused_rate)} refused since the start.`));
    const lim = d.address_limits;
    extra.push(el("p", "muted tm-note", lim ? `Requests from one address: ${fmt(lim.burst)} at once, then ${fmt(lim.per_second)} a second`
      + ` · ${window.LGShare.count(lim.slowed, "address", "addresses")} slowed down just now · ${fmt(lim.refused)} requests refused since the start`
      + ` · ${fmt(lim.went_on)} went on for three minutes.` : "Requests from one address: no limit (ABUSE_PER_SECOND=0)."));
    $("tmBody").replaceChildren(top, mem, grid, ...extra, card("Slowest requests, last day", slow));
    drawCache(c);
    $("tmAt").textContent = `Read at ${d.at}${paused ? " · paused" : ""}`;
  }

  // ---------------- kept answers: the time, with what it means, and clearing them
  let cacheDrawn = false;
  function drawCache(c) {
    const box = $("tmCache");
    const stats = `${fmt(c.entries)} answers kept · ${fmt(c.hit)} given from memory · ${fmt(c.stale)} given while one was being computed · ${fmt(c.miss)} computed`;
    if (cacheDrawn) { $("tmCacheStats").textContent = stats; $("tmCacheNow").textContent = now(c); return; }
    cacheDrawn = true;
    const sel = el("select", "lg-enhance"); sel.id = "tmTtl";
    for (const [v, t] of [[0, "Off: always compute"], [30, "30 seconds"], [60, "1 minute"], [180, "3 minutes (default)"], [600, "10 minutes"], [1800, "30 minutes"]]) {
      const o = el("option", null, t); o.value = String(v); if (v === c.ttl_s) o.selected = true; sel.append(o);
    }
    if (![0, 30, 60, 180, 600, 1800].includes(c.ttl_s)) { const o = el("option", null, `${c.ttl_s} seconds`); o.value = String(c.ttl_s); o.selected = true; sel.append(o); }
    const save = el("button", "lg-btn primary", "Save"); save.type = "button";   // the standard size (even controls)
    const clear = el("button", "lg-btn", "Clear kept answers now"); clear.type = "button";   // beside Save: the same height
    save.addEventListener("click", async () => {
      save.disabled = true;
      try { const r = await api("/api/admin/monitor/cache", { ttl: Number(sel.value) }); say(r.ttl_s ? `Heavy answers are now kept ${r.ttl_s} seconds.` : "The cache is off: every answer is computed."); void refresh(); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); } finally { save.disabled = false; }
    });
    clear.addEventListener("click", async () => {
      clear.disabled = true;
      try { const r = await api("/api/admin/monitor/cache", { action: "clear" }); say(`${window.LGShare.count(r.cleared, "kept answer")} forgotten: the next visit computes afresh.`); void refresh(); }
      catch (e) { say(window.LGLoader.errorText(e, true), true); } finally { clear.disabled = false; }
    });
    const row = el("div", "st-row st-tools tm-cache-row");
    const lab = el("label", "st-field"); lab.append(el("span", null, "Keep heavy answers for"), sel);
    row.append(lab, save, clear);
    box.replaceChildren(card("Kept answers (speed and freshness)",
      el("p", "st-hint", "The Definitions lists, Intel summary and leads and the ATT&CK panel take seconds to compute with a lot of data. "
        + "Looking Glass keeps each answer for a while and computes it for one person at a time, so nobody waits behind someone else. "
        + "A kept answer is exactly what was computed: it is always correct. Only how recent it is changes: new reports show "
        + "within the time chosen. Anyone's change (a definition, a note, a mapping) shows at once. Shorter is fresher, longer is faster."),
      row, el("p", "muted", now(c)), el("p", "muted", stats)));
    box.querySelectorAll("p.muted")[0].id = "tmCacheNow"; box.querySelectorAll("p.muted")[1].id = "tmCacheStats";
    try { window.LGSelect?.enhance?.(sel); } catch { /* the plain list still works */ }
  }
  const now = (c) => `Now: ${c.ttl_s ? `${c.ttl_s} seconds` : "off"} (${c.ttl_from_settings ? "chosen here" : `from the installation's .env, ${c.ttl_env_s} s`}).`;

  // ---------------- the inner tabs, like Task Manager: Overview (above), Processes, Performance, Users
  let TAB = "overview", PERF_SEL = "cpu";
  const tmTabs = [...pane.querySelectorAll("[data-tm]")];
  function showTm(which) {
    TAB = which;
    for (const b of tmTabs) b.setAttribute("aria-selected", String(b.dataset.tm === which));
    for (const p of pane.querySelectorAll("[data-tm-pane]")) p.hidden = p.dataset.tmPane !== which;
    if (D) drawTab(D);
  }
  for (const b of tmTabs) b.addEventListener("click", () => showTm(b.dataset.tm));
  window.LGBack?.keep("monitor", () => TAB, (v) => { if (tmTabs.some((b) => b.dataset.tm === v)) showTm(v); });
  function drawTab(d) {
    if (TAB === "processes") drawProcesses(d);
    else if (TAB === "performance") drawPerformance(d);
    else if (TAB === "users") drawUsers(d);
  }

  // a sortable table: rows of {key: value}; cols [{key, label, fmt?, cls?}]
  const SORT = {};
  function table(id, rows, cols, defKey, empty) {
    const st = SORT[id] || (SORT[id] = { key: defKey, desc: true });
    const sorted = [...rows].sort((a, b) => { const x = a[st.key], y = b[st.key];
      const c = typeof x === "number" && typeof y === "number" ? x - y : String(x ?? "").localeCompare(String(y ?? "")); return st.desc ? -c : c; });
    const wrap = el("div", "table-wrap"), t = el("table", "hosts tm-tm"), tr = el("tr");
    for (const c of cols) {
      const th = el("th", c.cls || null); const b = el("button", "tm-sort", c.label + (st.key === c.key ? (st.desc ? " ▾" : " ▴") : ""));
      b.type = "button"; b.addEventListener("click", () => { if (st.key === c.key) st.desc = !st.desc; else { st.key = c.key; st.desc = true; } const spot = focusSpot(); drawTab(D); refocus(spot); });
      th.append(b); tr.append(th);
    }
    const thead = el("thead"); thead.append(tr); const tb = el("tbody");
    if (!sorted.length) { const r = el("tr"); const td = el("td", "muted", empty); td.colSpan = cols.length; r.append(td); tb.append(r); }
    for (const row of sorted) {
      const r = el("tr", row._cls || null);
      for (const c of cols) { const v = c.fmt ? c.fmt(row) : row[c.key]; const td = el("td", c.cls || null); td.dataset.label = c.label; if (v instanceof Node) td.append(v); else td.textContent = v ?? "–"; r.append(td); }
      tb.append(r);
    }
    t.append(thead, tb); wrap.append(t); return wrap;
  }


  // ---------------- Processes: what the server is doing now (requests being answered, background jobs)
  function drawProcesses(d) {
    // who a request is for: the name the server words (user_label: the full name, else the person code), never the
    // sign-in name (audit 2026-11-27, 11-1); a request still signing in has none yet
    const who = (x) => x.user_label || (x.user && x.user !== "(signing in)" ? "a signed-in person" : "(signing in)");
    const rows = (d.processes || []).map((p) => ({ name: `${p.method} ${p.route}`, kind: "Request", user: who(p), role: p.role || "–", seconds: p.seconds,
      status: p.seconds > 10 ? "Slow" : "Running", _cls: p.seconds > 10 ? "tm-row-warn" : null }));
    for (const j of d.jobs || []) rows.push({ name: j.name, kind: "Background job", user: "Looking Glass", role: "–", seconds: -1,
      status: j.running ? "Running" : j.once ? "Finished" : "Stopped", _cls: !j.running && !j.once ? "tm-row-bad" : null });
    const s = d.service || {}, rq = d.requests || {};
    const head = el("div", "tm-proc-head");
    head.append(tile("Requests running", fmt(rq.running), `${fmt(rq.last_minute)} in the last minute`),
      tile("Web service", s.memory_mb ? gb(s.memory_mb) : "?", `CPU ${s.cpu_percent ?? "–"}% · ${fmt(s.threads)} threads`),
      tile("Background jobs", `${(d.jobs || []).filter((j) => j.running).length} running`, `${(d.jobs || []).length} in all`));
    $("tmProc").replaceChildren(head, table("proc", rows, [
      { key: "name", label: "Name", cls: "tm-wrap", fmt: (r) => el("span", r.kind === "Request" ? "mono" : null, r.name) }, { key: "kind", label: "Type" }, { key: "user", label: "User" }, { key: "role", label: "Role" },
      { key: "status", label: "Status" }, { key: "seconds", label: "Running for", fmt: (r) => (r.seconds < 0 ? "–" : `${r.seconds.toFixed(1)} s`) }],
      "seconds", "Nothing is running."),
      el("p", "muted tm-note", "Each request the server is answering right now, longest first, with the account it is for. A request over 10 s is marked slow; "
        + "the Users tab shows who used the most server time."));
  }

  // ---------------- Users: who is using the service, and how much of it
  function drawUsers(d) {
    // each person by the name the server words (user_label), never the sign-in name (audit 2026-11-27, 11-1)
    const who = (x) => x.user_label || (x.user && x.user !== "(signing in)" ? "a signed-in person" : "(signing in)");
    const rows = (d.users || []).map((u) => ({ ...u, user: who(u), last: u.last_ago == null ? "" : `${u.last_route} · ${dur(u.last_ago)} ago`,
      _cls: u.share >= 0.5 && (d.users || []).length > 1 ? "tm-row-warn" : null }));
    // the share is the raw fraction of the server's time (request_tracker.py), worded by LGShare.pct: a little time is
    // never "0%", nearly all of it never "100%" (2026-11-26)
    const top = rows[0], sh = (x) => window.LGShare.pct(x);
    const lead = el("p", "tm-note");
    lead.textContent = !rows.length ? "Nobody has used the service in the last " + d.users_window_min + " minutes."
      : top && top.share >= 0.5 && rows.length > 1 ? `${top.user} used ${sh(top.share)} of the server's time in the last ${d.users_window_min} minutes, mostly on ${top.slowest_route || top.last_route}.`
      : `Server time in the last ${d.users_window_min} minutes, heaviest first.`;
    const bar = (r) => { const w = el("span", "tm-share"); const i = el("i"); i.style.width = `${Math.min(100, Math.max(0, 100 * (r.share || 0)))}%`; w.append(i, el("small", null, sh(r.share))); return w; };
    $("tmUsers").replaceChildren(lead, table("users", rows, [
      { key: "user", label: "User" }, { key: "role", label: "Role" }, { key: "running", label: "Running now" },
      { key: "requests", label: "Requests" }, { key: "seconds", label: "Server time", fmt: (r) => `${r.seconds} s` },
      { key: "cpu_seconds", label: "CPU time", fmt: (r) => `${r.cpu_seconds} s` }, { key: "share", label: "Share", fmt: bar },
      { key: "slowest", label: "Slowest", fmt: (r) => (r.slowest ? `${r.slowest} s · ${r.slowest_route}` : "–"), cls: "tm-wrap" },
      { key: "last_ago", label: "Last", fmt: (r) => r.last || "–", cls: "tm-wrap" }], "seconds", "Nobody yet."),
      el("p", "muted tm-note", "Server time is how long the server spent answering that person's requests; CPU time is the computing part of it. "
        + "Each person by their full name (else their person code); no sign-in name and no address is shown."));
  }

  // ---------------- Performance: graphs like Task Manager's (the last two minutes, a reading every two seconds)
  const kb = (v) => (v >= 1024 ? `${(v / 1024).toFixed(1)} MB/s` : `${Math.round(v)} KB/s`);
  const PERF = {
    cpu: { name: "CPU", series: [["cpu", "All programs"], ["service_cpu", "Looking Glass"]], max: () => 100, val: (p) => `${p.cpu ?? 0}%`, unit: "%" },
    memory: { name: "Memory", series: [["memory_used_mb", "In use"]], max: (h) => (h.at(-1) || {}).memory_total_mb || 1, val: (p) => `${gb(p.memory_used_mb || 0)}`, unit: "MB" },
    disk: { name: "Disk", series: [["disk_read_kbs", "Read"], ["disk_write_kbs", "Write"]], max: null, val: (p) => kb((p.disk_read_kbs || 0) + (p.disk_write_kbs || 0)), unit: "KB/s" },
    network: { name: "Network", series: [["net_rx_kbs", "Received"], ["net_tx_kbs", "Sent"]], max: null, val: (p) => kb((p.net_rx_kbs || 0) + (p.net_tx_kbs || 0)), unit: "KB/s" },
    service: { name: "Looking Glass", series: [["service_mb", "Memory"]], max: null, val: (p) => gb(p.service_mb || 0), unit: "MB" },
    mongodb: { name: "MongoDB", series: [["mongodb_mb", "Memory"]], max: null, val: (p) => (p.mongodb_mb ? gb(p.mongodb_mb) : "–"), unit: "MB" },
  };
  function chart(hist, def, big) {
    const ns = "http://www.w3.org/2000/svg", W = big ? 600 : 120, H = big ? 220 : 36, n = 60;
    const svg = document.createElementNS(ns, "svg"); svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("class", big ? "tm-chart" : "tm-spark");
    svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("role", "img");
    const vals = hist.flatMap((p) => def.series.map(([k]) => p[k] || 0));
    const max = (def.max && def.max(hist)) || Math.max(1, ...vals) * 1.15;
    if (big) for (let i = 1; i < 4; i++) { const l = document.createElementNS(ns, "line"); l.setAttribute("x1", "0"); l.setAttribute("x2", String(W));
      l.setAttribute("y1", String(H * i / 4)); l.setAttribute("y2", String(H * i / 4)); l.setAttribute("class", "tm-grid-line"); svg.append(l); }
    def.series.forEach(([k], si) => {
      const pts = hist.map((p, i) => [W - (hist.length - 1 - i) * (W / (n - 1)), H - Math.min(H, (p[k] || 0) / max * H)]);
      if (!pts.length) return;
      const line = pts.map((q) => q.join(",")).join(" ");
      const area = document.createElementNS(ns, "polygon"); area.setAttribute("points", `${pts[0][0]},${H} ${line} ${pts.at(-1)[0]},${H}`);
      area.setAttribute("class", `tm-area s${si}`); svg.append(area);
      const pl = document.createElementNS(ns, "polyline"); pl.setAttribute("points", line); pl.setAttribute("class", `tm-line s${si}`); svg.append(pl);
    });
    svg.setAttribute("aria-label", `${def.name}, the last two minutes`);
    return svg;
  }
  function drawPerformance(d) {
    const hist = d.performance || [], last = hist.at(-1) || {};
    const list = el("div", "tm-perf-list");
    for (const [key, def] of Object.entries(PERF)) {
      const b = el("button", `tm-perf-item${key === PERF_SEL ? " on" : ""}`); b.type = "button";
      const txt = el("span", "tm-perf-txt"); txt.append(el("b", null, def.name), el("small", "muted", hist.length ? def.val(last) : "…"));
      b.append(chart(hist, def, false), txt);
      b.addEventListener("click", () => { PERF_SEL = key; const spot = focusSpot(); drawPerformance(D); refocus(spot); });
      list.append(b);
    }
    const def = PERF[PERF_SEL], mc = d.machine || {}, s = d.service || {}, mg = d.mongodb || {};
    const main = el("div", "tm-perf-main");
    const top = el("div", "tm-perf-top"); top.append(el("h3", null, def.name), el("b", "tm-perf-now", hist.length ? def.val(last) : "Collecting…"));
    const legend = el("div", "tm-legend");
    def.series.forEach(([k, label], si) => { const x = el("span", `tm-key s${si}`); x.append(el("i"), document.createTextNode(` ${label}: ${last[k] ?? "–"}${k.endsWith("kbs") ? " KB/s" : k.endsWith("mb") ? " MB" : "%"}`)); legend.append(x); });
    const facts = el("dl", "tm-facts");
    const add = (k, v) => { const f = el("div", "tm-fact"); f.append(el("dt", null, k), el("dd", null, v)); facts.append(f); };
    if (PERF_SEL === "cpu") { add("Load (1, 5, 15 min)", (mc.load || []).join(" · ")); add("CPUs", fmt(mc.cpus)); add("Looking Glass", `${last.service_cpu ?? "–"}% · ${fmt(s.threads)} threads`); add("Up", dur(s.uptime_s)); }
    if (PERF_SEL === "memory") { add("In use", gb(last.memory_used_mb || 0)); add("Available", gb(mc.memory_available_mb || 0)); add("Total", gb(mc.memory_total_mb || 0)); add("Swap in use", `${fmt(mc.swap_used_mb)} MB`); }
    if (PERF_SEL === "disk") { add("Free", `${mc.disk_free_gb} GB of ${mc.disk_total_gb} GB`); add("Read now", kb(last.disk_read_kbs || 0)); add("Write now", kb(last.disk_write_kbs || 0)); }
    if (PERF_SEL === "network") { add("Received now", kb(last.net_rx_kbs || 0)); add("Sent now", kb(last.net_tx_kbs || 0)); }
    if (PERF_SEL === "service") { add("Memory", gb(s.memory_mb || 0)); add("CPU", `${s.cpu_percent ?? "–"}%`); add("Threads", fmt(s.threads)); add("Up", dur(s.uptime_s)); add("Requests running", fmt((d.requests || {}).running)); }
    if (PERF_SEL === "mongodb") { add("Running", mg.running ? "yes" : "no"); add("Memory", mg.running ? gb(mg.memory_mb) : "–"); add("Up", mg.running ? dur(mg.uptime_s) : "–"); }
    main.append(top, chart(hist, def, true), legend, el("small", "muted", `The last two minutes, a reading every ${d.sample_s} seconds${hist.length < 3 ? " (collecting: readings start when this tab opens)" : ""}.`), facts);
    const wrap = el("div", "tm-perf"); wrap.append(list, main); $("tmPerf").replaceChildren(wrap);
  }

  // ---------------- refreshing while the tab shows (Performance more often, like Task Manager)
  // every refresh redraws the cards and the tables: the keyboard focus goes back to the same control (found by its
  // id, else by its place among the focusable elements of the nearest part with an id), so a sort button or a
  // Performance item being used keeps the focus (audit 2026-11-27, 11-4: it fell back to the page every 2 to 5 s)
  const FOCUSABLE = 'a[href], button, input, select, textarea, summary, [tabindex]:not([tabindex="-1"])';
  function focusSpot() {
    const a = document.activeElement;
    if (!a || a === document.body || !pane.contains(a) || !a.matches(FOCUSABLE)) return null;
    if (a.id) return { id: a.id };
    const host = a.parentElement?.closest("[id]");
    const i = host ? [...host.querySelectorAll(FOCUSABLE)].indexOf(a) : -1;
    return i < 0 ? null : { host: host.id, i };
  }
  function refocus(spot) {
    if (!spot) return;
    const a = document.activeElement;
    if (a && a !== document.body && a.isConnected) return;
    const n = spot.id ? document.getElementById(spot.id) : [...(document.getElementById(spot.host)?.querySelectorAll(FOCUSABLE) || [])][spot.i];
    n?.focus({ preventScroll: true });
  }
  async function refresh() {
    try { D = await api("/api/admin/monitor"); const spot = focusSpot(); draw(D); drawTab(D); refocus(spot); }
    catch (e) { if (first) $("tmBody").replaceChildren(el("p", "fd-empty", window.LGLoader.errorText(e))); else say(`Could not read the figures: ${window.LGLoader.errorText(e)}`, true); }
    finally { if (first) { first = false; window.LGLoader?.ready(); } }
  }
  let tick = 0;                                    // every 2 s on Performance (its graphs), every 5 s elsewhere
  function start() { stop(); void refresh(); timer = setInterval(() => { tick += 1;
    if (!paused && !document.hidden && (TAB === "performance" || tick % Math.round(PERIOD / 2000) === 0)) void refresh(); }, 2000); }
  function stop() { if (timer) clearInterval(timer); timer = null; }
  document.addEventListener("lg:settings-tab", (e) => (e.detail === "monitor" ? start() : stop()));
  $("tmPause").addEventListener("click", () => {
    paused = !paused; $("tmPause").setAttribute("aria-pressed", String(paused)); $("tmPause").textContent = paused ? "Resume" : "Pause";
    if (!paused) void refresh(); else if (D) $("tmAt").textContent = `Read at ${D.at} · paused`;
  });
  if (!pane.hidden) start();                      // opened straight on #monitor
})();
