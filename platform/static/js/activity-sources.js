/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Data sources: where the page gets its information. A row opens and says what the source is, what
   this page takes from it, what is missing without it, how long it is kept, its state with the gaps, and what to do.
   The state is the server's (sources of /api/activity); the explanations are ours, by the source's name. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id), K = window.LGActivityKit, { el, pill, sec } = K;
  // what it is, what this page takes from it, what is missing without it, how long it is kept, what to do; the button: its words, the view and the panel
  const HOSTS = ["Source hosts", "activity", "pHosts"], LOCKS = ["Access locks", "locked", ""];
  const ABOUT = {
    "Web server log": ["Every request to this server and every secure connection that failed, written by the web server Caddy.",
      "Events, attack stories, attack patterns, source hosts, maps and the heatmap.", "The page would show no visitor activity at all.", "30 days at most",
      "A gap cannot be filled later. If gaps repeat, check that Caddy is running and that the disk has room.", ["Event log", "activity", "pLog"]],
    "Audit log": ["The sealed record of sign-ins and changes made inside Looking Glass.", "Correlated configuration changes, sign-ins and failed sign-ins.",
      "Nobody could see whether an attack was followed by a change inside.", "As set for the audit log", "Open the Audit portal and run the check of the seal.", ["Show changes", "activity", "pInside"]],
    "Incomplete sign-ins": ["Sign-ins with a right password that stopped at the second factor, found in the audit log.", "The note that a valid password was used.",
      "A password that somebody else knows could be overlooked.", "As the audit log", "Reload the page. If it stays, the service log on the server has the reason.", HOSTS],
    "Failed sign-ins": ["Sign-in attempts that were refused, with the reason.", "Authentication failures, the pattern of distributed attempts and access locks.",
      "Password guessing would not be recognised.", "As the audit log", "Check that the platform can write to its data folder.", HOSTS],
    "Sign-up conflicts": ["Sign-ups with a name or e-mail address that is already registered.", "Attempts to find out which accounts exist.", "Such attempts would not be recognised.",
      "7 days", "Check that the platform can write to its data folder.", HOSTS],
    "Open sessions": ["Who is signed in at this moment.", "The impact assessment: whether a source host also holds a session.", "A successful entry could be overlooked.",
      "While the session is open", "Reload the page. If it stays, restart Looking Glass.", ["Impact assessment", "activity", "pSuccess"]],
    "Visitor memory": ["What each address did in the last 30 days, kept as indicators, not as full requests.", "The state of a host and the decision to lock an address.",
      "Every visit would be judged as if it were the first.", "30 days after the last sign; a lock for good until Unlock", "Check that the platform can write to its data folder.", HOSTS],
    "Lock register": ["Which addresses and accounts are locked, why and until when.", "Access locks and the state shown beside each host.", "Locks could not be shown or lifted here.",
      "Until the lock ends", "Open Access locks and compare the list.", LOCKS],
    "Server firewall": ["The firewall of this server. It turns locked addresses away before they reach Looking Glass.", "Whether a lock is in force on the server itself.",
      "A lock by the visitors' rules would stand on the list only: the website stays open to that address.", "Until the lock ends", "An administrator of the server checks the lock service.", LOCKS],
    "Exceptions": ["Addresses an administrator allows to scan, and Shadowserver's own scanners.", "They are never locked and never counted as attackers.", "Authorised scanners could be locked.",
      "Until removed", "Open Access locks and read the list of exceptions.", LOCKS],
    "Decoy accounts": ["Account names that belong to nobody. Whoever tries one is guessing.", "The indicator for guessed account names.", "Guessing would be noticed later.",
      "Until removed", "Open Access locks and read the list of decoy accounts.", LOCKS],
    "Abuse protection": ["The limit on requests for each address.", "Rate limited requests and who went on after it.", "A flood of requests would not be slowed down.",
      "Since the last start", "Open Abuse protection and check that it is on.", ["Abuse protection", "abuse", ""]],
    "Network lookup": ["A file on this server that names the network of an address. Nothing is asked outside.", "The organisation beside each host, and the receiver of a report.",
      "Hosts would appear without their network.", "Until the next file", "An administrator fetches a newer file.", HOSTS],
    "Location lookup": ["A file on this server that estimates the country, and where available the region, of an address. Nothing is asked outside.", "The communications map and the heat map.",
      "The maps would stay empty.", "Until the next file", "An administrator puts a newer file on the server. The page keeps working.", ["Open the map", "activity", "pMap"]],
    "Shadowserver reports": ["The reports Shadowserver sends for your constituency, already on this server.", "Whether a source host is listed in your own reports.",
      "The host compromise assessment would rest on behaviour alone.", "As set for reports", "Open the pipeline's state in the Admin panel.", HOSTS],
    "Cases": ["Who looks at an attack story, how it was closed and why.", "The state of each attack story.", "An attack story could not be assigned or closed.", "30 days after the last event",
      "Check that the platform can write to its data folder.", ["Attack stories", "activity", "pStory"]],
  };

  const WHY = { restart: "Looking Glass was started again", unreadable: "A part of the log could not be read", clock: "The server's clock was moved" };

  let gaps = [], opened = false;
  const gapsOf = (s) => (s.name === "Web server log" ? gaps : []);
  const FINE = { Healthy: "good", "Not configured": "" };
  const bad = (s) => !(s.state in FINE);
  const stateOf = (s) => pill(s.state, FINE[s.state] ?? (s.ok ? "warn" : "bad"));
  const updated = (s) => (s.at ? `${K.when(s.at)} UTC` : "–");

  function state(s) {
    const holes = gapsOf(s), box = sec("State");
    if (s.said) box.append(el("p", null, s.said));
    if (holes.length) {
      box.append(el("p", null, "In these periods something may be missing. A quiet stretch there does not mean that nobody came."),
        K.table([["From (UTC)", (g) => K.when(g[0])], ["To (UTC)", (g) => K.when(g[1])], ["Duration", (g) => K.dur(g[1] - g[0])], ["Reason", (g) => WHY[g[2]] || g[2]]], holes));
    } else if (!s.said) box.append(el("p", null, s.outdated ? "Older than a month: it counts as outdated." : s.state === "Not configured" ? "It is not set up on this server." : s.ok ? "It answers and is up to date." : "It does not answer."));
    return box;
  }
  function open(s) {
    const name = s.name, about = ABOUT[name];
    K.window("Data source", name, [stateOf(s), ...(s.at ? [el("span", "muted", `Last update ${updated(s)}`)] : [])], (b, close) => {
      if (!about) { b.append(state(s)); return; }
      const [what, gives, without, kept, act, [label, view, panel]] = about, a = el("div", "lga-acts");
      a.append(K.btn("lg-btn", label, () => { close(); window.LGActivity.show(view, panel); }));
      b.append(el("p", null, what), sec("Role on this page", K.facts([["Provides", gives], ["Without it", without], ["Retention", kept]])), state(s),
        sec(bad(s) ? "Recommended action" : "If it needs attention", el("p", null, act)), a);
    });
  }
  function draw(answer) {
    const box = $("pHealth"); if (!box) return;
    const all = answer.sources || [], sick = all.filter(bad).length, d = el("details", "lga-health"); gaps = answer.gaps || [];
    d.open = opened; d.addEventListener("toggle", () => { opened = d.open; });
    const name = el("summary", null, sick ? `Data sources: ${all.length - sick} of ${all.length} healthy, ${sick} ${sick === 1 ? "needs" : "need"} attention` : `Data sources: all ${all.length} healthy`);
    name.dataset.k = "sources";
    d.append(name,
      K.hint("Where this page gets its information. Select a source to see what it is, what it provides and what its state means."),
      K.table([["Source", (s) => K.link(s.name, () => open(s), `source ${s.name}`)], ["Provides", (s) => ABOUT[s.name]?.[1]], ["Last update", updated], ["State", stateOf]], all,
        { none: "No source is known.", tip: (s) => ({ t: s.name, sub: ABOUT[s.name]?.[0] || "", act: "Select to open" }) }));
    if (answer.sees_from) d.append(K.hint(`The log begins ${K.when(answer.sees_from)} UTC.`));
    box.replaceChildren(d);
  }
  window.LGActivity?.part("sources", { draw, open: (name) => { const s = window.LGActivity.answer?.sources?.find((x) => x.name === name); if (s) open(s); } });
})();
