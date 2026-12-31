/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity: the classification of the source hosts (activity_names.py names them) and what a host's window and its
   profile say of it: the name, the signs behind it, each with the way to its events, and the attack story it is linked in.
   A name says how a host behaved here, never who is behind it. */
(() => {
  "use strict";
  const K = window.LGActivityKit, B = window.LGActivityBase, { el, btn, fmt, count, hint, pill } = K;
  const TONE = { secrets: "#e5484d", guess: "#ffc53d", scan: "#f76b15", port: "#9e8cfc", calm: "#30a46c", open: "#8b8d98" };
  const SURE = { high: ["High", "bad"], medium: ["Medium", "warn"] }, LINK = { strong: "Strong", moderate: "Moderate" };
  const LOCKED = new Set(["time", "good"]);
  const MEMORY = { unset: "Earlier visitors are not remembered: REF_SECRET is not set on this server.", damaged: "The record of earlier visitors is damaged. It is left as it is, and earlier visitors are missing here.",
    off: "Earlier visitors are not remembered on this installation." };
  const answerNow = () => window.LGActivity.answer || {};

  const behaviourName = (key) => (answerNow().behaviours || []).find((b) => b.id === key)?.name || key;
  function nameOf(b) {
    if (!b?.name) return "–";
    const s = el("span", "nm-name"); s.style.setProperty("--tone", TONE[b.key] || TONE.open); s.append(el("i"), b.name); return s;
  }
  const linkWord = (strength) => LINK[strength] || "Moderate";
  const sureOf = (b) => (SURE[b?.confidence] ? pill(...SURE[b.confidence]) : "–");
  /* a day of the server, "YYYY-MM-DD", in words */
  const dayWords = (day) => (day ? new Date(`${day}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" }) : "an unknown day");
  /* a story has no number of its own: it is called by its place in the slider */
  function storyName(id) {
    const i = (answerNow().stories || []).findIndex((s) => s.id === id);
    return i < 0 ? "Attack story" : `Attack story ${i + 1}`;
  }
  /* what the server remembers of visitors whose addresses it no longer holds, and what it cannot */
  function memoryWords(a) {
    const g = a.groups; if (!g) return "";
    if (MEMORY[g.state]) return MEMORY[g.state];
    return `${g.from ? `Earlier visitors are remembered since ${dayWords(g.from)}.` : "No earlier visitor is remembered yet."}${g.full ? " The record is full: the visitor quiet for longest goes first." : ""}`;
  }

  // ---- the tiles
  /* how many of them are locked, only when every host of the choice is in the answer */
  function lockedOf(a, key) {
    const hosts = a.hosts || []; if (hosts.length < (a.numbers?.hosts || 0)) return "in this period";
    return `${fmt(hosts.filter((h) => h.behaviour?.key === key && LOCKED.has(h.state)).length)} locked`;
  }
  function nameTile(m, a) {
    const t = B.figureTile(m, TONE[m.id] || TONE.open, `name ${m.id}`, () => B.choose("behaviour", m.id), lockedOf(a, m.id));
    t.setAttribute("aria-pressed", String(B.chosen("behaviour", m.id))); return t;
  }
  function drawNames(a) {
    const all = a.behaviours || [], box = el("div", "au-kpis lga-kpis nm-kpis"); box.setAttribute("role", "group"); box.setAttribute("aria-label", "Classification");
    box.append(...all.map((m) => nameTile(m, a)));
    B.$("pNames").replaceChildren(K.head("Classification of source hosts"), hint(all.length ? "Hosts in this period, by how they behaved. Select a name to filter the page." : "The hosts could not be classified."), box,
      hint("\"Not yet classified\" is not a clean bill: the window of each host says why it has no name."));
  }

  // ---- one host
  /* everything of this host that the log holds: a sign counts all of it, whatever period and filters the page shows */
  function wholeOf(ip, a, look) {
    const only = Object.fromEntries(Object.keys(B.S.pick).map((field) => [field, undefined]));
    return { ...only, from: a.sees_from ?? undefined, to: a.sees_from == null ? undefined : a.asof + 1, host: ip, ...look };
  }
  const leads = (look) => Object.keys(look || {}).length > 0;
  function openSign(ip, a, text, look) {
    B.look({ kind: "Sign", title: text, extra: wholeOf(ip, a, look), kinds: look.kind ? [look.kind] : undefined, before: () => [hint(`All events of ${ip} behind this sign, as far back as the log reaches.`)] });
  }
  /* a sign: the whole row leads to its events; one whose question would bring other lines too leads there by its items alone */
  function signRow(ip, a, s) {
    const r = el("div", "nm-sign"), n = count(s.n, "event"), top = leads(s.look) ? K.link(s.text, () => openSign(ip, a, s.text, s.look), `sign ${ip} ${s.key}`) : el("b", null, s.text), items = el("div", "nm-items");
    r.append(top, el("span", "nm-n", `${n}${leads(s.look) ? " ›" : ""}`));
    if (!s.own) r.append(el("small", null, "Seen as well, not needed for the name."));
    for (const x of s.items || []) {
      const words = x.n > 1 ? `${x.text} (${fmt(x.n)})` : x.text;
      items.append(leads(x.look) ? K.link(words, () => openSign(ip, a, x.text, x.look), `sign ${ip} ${s.key} ${x.text}`, true) : el("span", "mono", words));
    }
    if (items.children.length) r.append(items, K.more(s.items_more));
    if (leads(s.look)) K.rowOpens(r);
    return r;
  }
  function whyOf(b) {
    if (b.why) return b.why;
    const own = (b.signs || []).filter((s) => s.own).length;
    return `${b.since == null ? "" : `Since ${B.at(b.since)} ${B.zone()}, `}${b.since == null ? "From" : "from"} ${count(own, "sign")}. The name says how the host behaved here, not who is behind it.`;
  }
  function nameBox(b) {
    const box = el("div", "nm-box"); box.style.setProperty("--tone", TONE[b.key] || TONE.open); box.append(el("b", null, b.name));
    if (SURE[b.confidence]) box.append(pill(`${SURE[b.confidence][0]} confidence`, SURE[b.confidence][1]));
    if (b.technique) { const t = el("span"); t.append(el("code", null, b.technique), ` ${b.technique_name || ""}`); box.append(t); }
    box.append(el("p", null, whyOf(b))); return box;
  }
  /* one host was sent to the sign-in page and another one opened it: what happened, never who (activity_followed.py) */
  function followedLine(f) {
    const other = K.host(f.ip, "followed "), [sent, opened] = f.first ? ["this host", other] : [other, "this host"], p = el("p");
    p.append("Followed within seconds: ", sent, ` was sent to the sign-in page and did not open it. ${count(f.after, "second")} later `, opened,
      " opened it, its only request, with the same client signature. Alike is a clue, not proof of one person.");
    return p;
  }
  function linkBox(h, a) {
    if (!h.link && h.followed) { const only = el("div", "nm-box"); only.append(followedLine(h.followed)); return only; }
    if (!h.link) return hint(h.signed_in ? "Somebody signed in from here: such a host is never linked." : "No linked host is known.");
    const box = el("div", "nm-box"), id = h.link.story, l = [...(a.stories || []), ...(answerNow().stories || [])].find((s) => s.id === id && s.link)?.link, others = l ? [l.hosts > 1 ? count(l.hosts - 1, "other address", "other addresses") : "", l.forgotten ? count(l.forgotten.hosts, "forgotten visitor") : ""].filter(Boolean).join(" and ") : "";
    box.style.setProperty("--tone", TONE.port);
    box.append(el("b", null, storyName(id)), pill(`${linkWord(h.link.strength)} link`), btn("pill-btn", "Open attack story", () => B.toStory(id), `link story ${h.ip}`), el("p", null, `${others || "Other addresses"} left the same traces. Alike is a clue, not proof of one person.`));
    if (h.followed) box.append(followedLine(h.followed));
    return box;
  }
  /* the three parts of a host's window and of its profile. h: the host of an answer, a: that answer */
  function classified(h, a) {
    const b = h?.behaviour; if (!b?.name) return [];
    const signs = b.signs || [], reach = a.sees_from == null ? "" : `The log reaches back to ${B.dayOf(a.sees_from)}: an older visit does not show here.`, memory = memoryWords(answerNow());
    const out = [K.sec("Classification", nameBox(b))];
    if (signs.length) out.push(K.sec("Evidence", hint("Select a sign to see its events in the log."), ...signs.map((s) => signRow(h.ip, a, s))));
    out.push(K.sec("Linked hosts", linkBox(h, a), hint([reach, memory].filter(Boolean).join(" ")))); return out;
  }
  Object.assign(B, { behaviourName, nameOf, sureOf, linkWord, dayWords, storyName, memoryWords, classified });
  window.LGActivity.part("names", { draw: drawNames, box: "pNames" });
})();
