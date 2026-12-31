/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* Looking Glass · LG Activity → Access locks: the locked sign-ins, the visitors, the exceptions and the decoy names, which stood on
   the Admin and Audit pages before. Their own scripts (admin-locks.js, admin-decoys.js, admin-visitors.js, visitors-audit.js) read,
   draw and change them as they did there: same routes, same rights, same step-up. This one opens them, and makes an address in
   their lists open the profile of the host. An auditor's page has the locked visitors, without Unlock, and the visitors (the template
   leaves the rest out).
   They are read when the view is opened, and again by Refresh: never by the page's own live question, which would keep a session
   alive that nobody uses. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id), K = window.LGActivityKit;
  const TABLES = ["locksTable", "triedTable", "visMemTable"];      // the locked visitors' own script does it for its rows
  // an address, IPv6 also as its /64; "0.0.0.0" stands for every address (auth.py) and is nobody's
  const ADDRESS = /^(?!0\.0\.0\.0$)(?:\d{1,3}(?:\.\d{1,3}){3}|(?=[0-9a-f]*:)[0-9a-f:]+(?:\/64)?)$/i;

  function opens(table) {
    for (const tr of table.querySelectorAll("tbody tr")) {
      const cell = [...tr.querySelectorAll("td.mono")].find((td) => ADDRESS.test(td.textContent.trim()));
      if (!cell || cell.querySelector("button")) continue;
      cell.replaceChildren(K.host(cell.textContent.trim(), `lock ${table.id} `)); K.rowOpens(tr);
    }
  }
  let watched = false;
  function watch() {
    if (watched) return; watched = true;
    for (const id of TABLES) {
      const t = $(id); if (!t) continue;
      opens(t); new MutationObserver(() => opens(t)).observe(t, { childList: true, subtree: true });
    }
  }
  /* each part only where the page has it (an auditor's page has two of them); one after the other, the locks first. Gives the first
     part's reading: the loading screen of /activity#locked stays for that one alone (activity-shell.js), never for the visitors' log */
  function load() {
    const box = $("pLocked"); box.style.minHeight = `${box.offsetHeight}px`;      // the lists empty themselves while they read: the page does not get shorter under the reader
    const [top, ...rest] = [["locksTable", window.LGLocks], ["visLockTable", window.LGVisitorLocks], ["decoyTable", window.LGDecoys], ["visTable", window.LGVisitors]].filter(([id]) => $(id)).map(([, part]) => part);
    const read = top?.load(false);
    const others = async () => { try { await read; for (const part of rest) await part?.load(false); } finally { box.style.minHeight = ""; } };
    window.LGLoader.later(others()); return read;
  }
  function open() { watch(); return load(); }
  $("locksRefresh")?.addEventListener("click", open);
  window.LGActivity?.part("locks", { draw() { watch(); }, open });
})();
