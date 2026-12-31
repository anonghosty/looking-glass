/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Abuse protection: slowing down (abuse_gate.py), automatic lock and alerts, each with its state
   and one button that asks first, and what the limits would have done to the log that is there. All of it is `abuse` of the page's
   answer; null is not known and shown so, never as off.
   The hosts slowed down in the last 24 hours are asked for when the view is opened, never by the page's own live question. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id), K = window.LGActivityKit, { el, fmt, hint, pill } = K;
  const LIMITED = "limited", DAY = 86400;
  const onOff = (on, word) => (on == null ? pill("Not known", "warn") : on ? pill(word || "On", "good") : pill("Off", "warn"));
  const long = (s) => (s % DAY === 0 ? K.count(s / DAY, "day") : s % 3600 === 0 ? K.count(s / 3600, "hour") : K.count(Math.round(s / 60), "minute"));
  const ICON = { rate: "M4 18a9 9 0 1 1 16 0M12 14l4-5", lock: "M6 11h12v9H6zM8.5 11V8a3.5 3.5 0 0 1 7 0v3M12 14.5v2.5", bell: "M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15zM10 20.5h4" };
  function icon(kind) {
    const t = el("span", "lgp-ic"), s = K.sv("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
    s.append(K.sv("path", { d: ICON[kind] })); t.append(s); return t;
  }
  function card(kind, title, on, text, word) {
    const c = el("div", `au-card lgp-act${on ? " on" : on == null ? "" : " off"}`), h = el("div", "lgp-act-h");
    h.append(icon(kind), el("h3", null, title), onOff(on, word)); c.append(h, el("p", "au-sub", text)); return c;
  }

  /* the two switches. The words and figures of a question: the lock lengths (`steps`) and what the log says are the server's; what it
     did not send is left out. `may` says to what each may be switched here (activity_switches.py), `why` the reason when it may not */
  const SWITCH = { lock: { name: "Automatic lock", enable: "Enable automatic lock", said: "Automatic lock is" }, bell: { name: "Alerts", enable: "Enable alerts", said: "Alerts are" } };
  const lengths = (a) => (a.steps?.length ? a.steps.map(long).join(", then ") : "each time for longer");
  const inLog = (p, words) => (p ? `In the log from ${K.when(p.from)} to ${K.when(p.to)} UTC ${words}` : "The log holds no request to try it on.");
  const WORDS = {
    lock: {
      on: (a) => [inLog(a.preview, `it would have locked ${K.count(a.preview?.locked || 0, "host")}.`), [`Length of a lock: ${lengths(a)}`, "A host somebody signed in from is slowed down only", "An administrator can unlock anybody under Access locks. The lock itself is switched off on the server only"]],
    },
    bell: {
      on: (a) => [a.preview?.alerts == null ? "The bell then tells the administrators of attack stories that need a decision." : inLog(a.preview, `the bell would have told of ${K.count(a.preview.alerts, "attack story", "attack stories")}.`), ["For attack stories, not for each event", "Again when a story becomes more serious"]],
      off: () => ["Attack stories are still shown here; the bell stays silent about them.", ["Every administrator's bell then says since when alerts are off, and who switched them off", "That message stays until alerts are on again"]],
    },
  };
  let busy = false;
  async function flip(what, to, a) {
    const s = SWITCH[what], [text, points] = WORDS[what][to ? "on" : "off"](a), state = (on) => (on ? "On" : "Off");
    if (busy || !await window.LGConfirmList.ask({ title: `${to ? s.enable : `Disable ${s.name.toLowerCase()}`}?`, yes: to ? s.enable : "Disable", danger: !to, careful: to, points,
      change: { name: s.name, from: state(!to), to: state(to) }, text: `${text}\n\nIt is written to the audit log.` })) return;
    busy = true;
    try {
      await K.ask("/api/admin/activity/protection", { what, to });
      await window.LGActivity.refresh(); K.say(`${s.said} ${to ? "on" : "off"}.`);
    } catch (e) { K.say(window.LGLoader.errorText(e, true)); } finally { busy = false; }
  }
  function switched(what, a, text) {
    const s = SWITCH[what], on = a[what], c = card(what, s.name, on, text);
    if (on == null) return c;
    const free = a.may?.[what]?.includes(!on), why = !free ? a.why?.[what] || "It cannot be changed here." : K.mayChange() ? "" : "Only an administrator can change this.";
    const p = el("p", "muted", why); p.id = `lgpWhy-${what}`;
    if (!free) { p.tabIndex = -1; p.dataset.k = `switch ${what}`; c.append(p); return c; }      // the pressed button is gone: the keyboard goes to the reason
    const b = K.btn(`lg-btn${on ? "" : " primary"}`, on ? "Disable" : s.enable, () => window.LGLoader.later(flip(what, !on, a)), `switch ${what}`);
    if (on) b.setAttribute("aria-label", `Disable ${s.name.toLowerCase()}`);
    c.append(b);
    if (why) { b.disabled = true; b.setAttribute("aria-describedby", p.id); c.append(p); }
    return c;
  }
  function states(a) {
    const g = el("div", "lga-three");
    g.append(card("rate", "Rate limiting", a.rate, a.rate == null ? "Whether it is on is not known." : a.rate ? `${fmt(a.per_second)} requests a second for each address, ${fmt(a.burst)} at once. The client is asked to wait and receives no page until then. It cannot be switched off here.` : "No limit is set.", "Always on"),
      switched("lock", a, a.lock == null ? "Whether it is on is not known." : a.lock ? `Hosts that go on are locked: ${lengths(a)}. Each lock is under Access locks.` : "Hosts that go on are only slowed down. The simulation below shows what a lock would have done."),
      switched("bell", a, a.bell == null ? "Whether they are on is not known." : a.bell ? "The bell tells the administrators of attack stories that need a decision, and again when one becomes more serious." : "Attack stories are shown here; the bell stays silent about them.")); return g;
  }
  function floods(a) {
    const b = el("div"), now = a.refused == null ? "" : `${fmt(a.refused)} requests refused since the service started; ${K.count(a.slowed || 0, "host")} slowed down at this moment.`;
    b.append(el("h3", null, "Hosts that went on after they were slowed down"), hint([now, a.lock ? "They are handed over to the lock." : a.lock === false ? "Automatic lock is off: with it on, they would be locked." : ""].filter(Boolean).join(" ")));
    b.append(K.table([["Address", (f) => K.host(f.ip, "flood ")], ["Organisation", (f) => f.net], ["Lock number", (f) => fmt(f.step)], ["Since", (f) => `${K.dur(f.ago)} ago`], [a.lock ? "Lock ends in" : "Lock would end in", (f) => (f.left ? K.dur(f.left) : "over")]], a.floods || [], { none: "Nobody." }), K.more(a.floods_more)); return b;
  }
  /* what these limits would have done to the whole log, whatever is chosen on the page */
  function simulation(a, note) {
    const p = a.preview, b = el("div"), k = el("div", "au-kpis"); b.append(el("h2", null, "Simulation on existing log data"));
    if (!p) { b.append(el("p", "muted", "The log holds no request to try it on.")); return b; }
    k.append(K.tile("Requests in the log", fmt(p.asked), p.gaps ? `${K.count(p.gaps, "gap")} in the log` : "no gap in the log"), K.tile("Simulated refusals", fmt(p.refused), "requests"), K.tile("Simulated rate limits", fmt(p.slowed), "hosts"), K.tile("Simulated locks", fmt(p.locked), "hosts, with automatic lock on"));
    b.append(hint(`${K.when(p.from)} to ${K.when(p.to)} UTC, with ${p.own_limits ? "the limits set here" : "the usual limits, for none are set here"}: ${fmt(p.per_second)} a second, ${fmt(p.burst)} at once. It locks no host and raises no alert.`), k,
      K.table([["Address", (r) => K.host(r.ip, "simulated ")], ["Organisation", (r) => r.net], ["Refused", (r) => K.times(r.refused)], ["Simulated locks", (r) => fmt(r.locks)], ["First (UTC)", (r) => K.when(r.first)], ["Last (UTC)", (r) => K.when(r.last)], ["Remarks", (r) => (r.spared ? `Not locked: ${r.spared}` : "")]], p.rows, { none: "Nobody would have been slowed down." }),
      K.more(p.more), note ? hint(note) : ""); return b;
  }
  let limited = null;
  function hosts() {
    const b = el("div"); b.append(el("h3", null, "Rate-limited hosts, last 24 hours")); if (!limited) { b.append(el("p", "muted", "Read when this view is opened.")); return b; }
    if (limited.error) { b.append(el("p", "muted", limited.error)); return b; }
    const all = limited.hosts || [], STATE = { watch: "Watched", time: "Locked", good: "Locked until Unlock" };
    b.append(K.table([["Address", (h) => K.host(h.ip, "limited ")], ["Organisation", (h) => h.net], ["Rate limited", (h) => K.times(h.kinds?.[LIMITED] ?? h.n)], ["First (UTC)", (h) => K.when(h.first)], ["Last (UTC)", (h) => K.when(h.last)], ["State", (h) => pill(STATE[h.state] || "Not locked", h.state === "time" || h.state === "good" ? "bad" : "")]], all, { none: "Nobody was slowed down." }),
      K.more((limited.more?.hosts?.different || 0) - all.length)); return b;
  }
  function draw(answer) {
    const at = $("pAbuse"); if (!at || !answer) return;
    at.replaceChildren(K.head("Abuse protection"), hint("Too many requests are slowed down first, for everybody, administrators too. Who goes on is locked, each time for longer, once locking is on. A host somebody signed in from is slowed down only."),
      ...(answer.abuse ? [states(answer.abuse), floods(answer.abuse)] : [el("p", "muted", "The state of the abuse protection is not known at this moment.")]), hosts(), ...(answer.abuse ? [simulation(answer.abuse, answer.notes?.abuse_preview)] : []), hint("A lock ends by itself, by an administrator's Unlock, or by a command on the server."));
  }
  async function open() {
    const now = window.LGActivity.answer; draw(now); if (!now?.asof) return;
    try { limited = await K.ask("/api/activity", { kind: LIMITED, from: now.asof - DAY, to: now.asof, asof: now.asof }); } catch (e) { limited = { error: window.LGLoader.errorText(e) }; }
    window.LGActivity.keep(() => draw(window.LGActivity.answer));
  }
  window.LGActivity?.part("abuse", { draw, open: () => window.LGLoader.later(open()) });
})();
