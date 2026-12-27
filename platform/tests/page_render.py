# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The pages that load settings.css, as the app itself gives them to each built-in role that may open them: made-up
accounts on a temporary copy of the platform, no database. Started by check_phone_fit_browser.py with the platform's
Python, because the test tools' Python has a browser and no Flask:  page_render.py OUT.json [ROLE,ROLE…]
With roles named: every page template for those roles, not only those that load settings.css, and "answers": what each
address of the API without a number or code in it gives the admin (check_narrow_pages_browser.py).
OUT.json: {"templates": found by searching templates/, "roles": [...], "pages": [{template, role, path, html}]}. A role
may open a page when the app answers it with that page's own template (never "denied", never a redirect)."""
import inspect
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lg_inproc  # noqa: E402
PLAT = lg_inproc.platform_copy("lg-test-pages")   # before app is imported: every write lands in a temporary copy
os.environ.setdefault("THREATMAP_SCHEDULE", "0")
import lg_no_db_fast  # noqa: E402
lg_no_db_fast.apply(lg_inproc.LIVE)
import app as A  # noqa: E402
import auth  # noqa: E402
from flask import template_rendered  # noqa: E402

UA = "Mozilla/5.0 (X11; Linux x86_64) lg-phone-fit-check"


def templates(every=False):
    """Every page template that loads settings.css: a search, so a new page is in the check from its first day."""
    folder = os.path.join(PLAT, "templates")
    texts = {n: open(os.path.join(folder, n), encoding="utf-8").read() for n in sorted(os.listdir(folder)) if n.endswith(".html")}
    return [n for n, t in texts.items() if "css/settings.css" in t or every and n[0] != "_"]


def addresses(wanted):
    """[(template, address)] of the routes that render one of them, a made-up code or number in the address."""
    out = []
    for rule in A.app.url_map.iter_rules():
        if "GET" not in rule.methods or rule.endpoint == "static":
            continue
        view = inspect.unwrap(A.app.view_functions[rule.endpoint])
        for name in re.findall(r'render_template\(\s*"([\w.]+)"', inspect.getsource(view)):
            if name in wanted:
                out.append((name, re.sub(r"<(?:\w+:)?(\w+)>", lambda m: "LG-A-0A0B0C0D" if m.group(1) == "code" else "1", rule.rule)))
    return sorted(set(out))


def main(target, only=()):
    every = bool(only)
    wanted, roles, pages, answers, drawn = templates(every), list(only) or lg_inproc.builtin_roles(auth), {}, {}, []
    note = lambda _app, template, **_k: drawn.append(template.name)  # noqa: E731
    template_rendered.connect(note, A.app)
    with tempfile.TemporaryDirectory(prefix="lg-test-pages-") as tmp:
        people = lg_inproc.accounts(A, auth, tmp, auth.CHECK_PREFIX + "pages", UA, roles)
        for name, path in addresses(wanted) + ([("index.html", "/network-communications")] if every else []):
            for role in roles:
                drawn.clear()
                r = people[role][0].get(path, base_url="https://localhost", headers={"User-Agent": UA})
                if r.status_code == 200 and drawn[:1] == [name]:
                    pages.setdefault((name, role), {"template": name, "role": role, "path": path, "html": r.get_data(as_text=True)})
        for rule in sorted(str(r) for r in A.app.url_map.iter_rules() if every and "GET" in r.methods and re.fullmatch(r"/api/[^<]+", str(r))):
            r = people["admin"][0].get(rule, base_url="https://localhost", headers={"User-Agent": UA})
            if r.status_code == 200 and r.is_json:
                answers[rule] = r.get_json()
    with open(target, "w", encoding="utf-8") as fh:
        json.dump({"templates": wanted, "roles": roles, "pages": list(pages.values()), "answers": answers}, fh)


if __name__ == "__main__":
    main(sys.argv[1], [r for a in sys.argv[2:] for r in a.split(",")])
    sys.stdout.flush()
    os._exit(0)                          # the app's own threads are not waited for
