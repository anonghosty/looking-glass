/* SPDX-License-Identifier: AGPL-3.0-only
   SPDX-FileCopyrightText: the Looking Glass contributors */
/* On a narrow window a row of these tables is a card, one line per column (app.css, .row-cards): the people's tables
   on a phone, the audit and the settings' tables on a tablet too. Each cell gets its column's title from the
   table's own head, data-label, again whenever the rows or the head are drawn anew. The roles are the elements' own,
   written out: display: block takes them away from a screen reader. */
(() => {
  "use strict";
  const TABLES = [["#usersTable, #locksTable, #triedTable, #decoyTable, #visLockTable, #excTable", 700], ["#logTable, #visTable, #visAskedTable, #visMemTable, #visExcTable", 900], [".dz-table .keep-last", 1024]];      // which, and up to how many px
  const role = (e, name) => { if (!e.hasAttribute("role")) e.setAttribute("role", name); };
  const shown = (cells) => [...cells].filter((c) => !c.hidden);      // a column a role does not get: its title is hidden, its cell hidden or not there
  function name(table) {
    const head = table.tHead.rows[0], titles = shown(head.cells).map((th) => th.textContent.trim());
    role(table, "table");
    for (const part of [table.tHead, ...table.tBodies]) role(part, "rowgroup");
    for (const row of table.rows) role(row, "row");
    for (const th of head.cells) role(th, "columnheader");
    for (const row of [...table.tBodies].flatMap((body) => [...body.rows])) {
      const cells = shown(row.cells), whole = cells.length === titles.length;      // else one cell over the whole row
      cells.forEach((cell, i) => {
        role(cell, "cell");
        if (whole && titles[i]) cell.dataset.label = titles[i]; else delete cell.dataset.label;
      });
    }
  }
  for (const [which, most] of TABLES) {
    const narrow = window.matchMedia(`(max-width: ${most}px)`), tables = [...document.querySelectorAll(which)];
    const cards = () => tables.forEach((table) => table.classList.toggle("row-cards", narrow.matches));
    cards();
    narrow.addEventListener("change", cards);
    for (const table of tables) {
      name(table);
      new MutationObserver((changes) => { if (changes.some((m) => m.target.matches("thead, tbody, tr, th"))) name(table); })
        .observe(table, { childList: true, subtree: true, attributes: true, attributeFilter: ["hidden"] });
    }
  }
})();
