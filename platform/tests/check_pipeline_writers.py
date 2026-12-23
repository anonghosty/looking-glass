#!/usr/bin/env -S python3 -X pycache_prefix=/dev/null/looking-glass-no-pycache
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""Every file the pipeline, the installer, the update and the manage tools write is on a named list.

The rule: in the pipeline's folder (database/) and the top of the platform's folder, only .env, env_backups/ and
secrets/ may hold a secret, and no service of the platform can read them. So every place these programs write a file
is listed here (WRITERS) with what it writes: one of the named non-secret files or folders (NON_SECRET), .env itself
(the settings, written only by the writers listed for it), a copy of a secret (written ONLY through
env_backups.keep_copy and its move_aside, the one function; database/env_backups.py is the same file as
platform/deploy/env_backups.py), or a place outside both folders (OUTSIDE). A writer that is not listed (a new one, or
one whose text changed, a new file name in it for example) fails, as does a listed one that is gone, so the list is
read again whenever a writer changes.

A writer is found by its form: in Python (read as code, ast) open() with a writing mode, os.open() with a writing flag,
shutil's copy and move, os.replace / rename / link / symlink / mkdir / makedirs, Path.write_text / write_bytes / mkdir
/ touch / symlink_to / hardlink_to, sqlite3.connect, tempfile's files and folders, extract / extractall; in the shell
a redirection into a file (> or >>, not /dev/null), and cp, mv, install, tee, touch, mkdir, ln, rsync, dd, truncate,
sed -i, tar x. Each is keyed by its file, the function it is in and its own text (spaces run together).

  .venv/bin/python tests/check_pipeline_writers.py           the check
  .venv/bin/python tests/check_pipeline_writers.py --list    every writer found, as a WRITERS line (to review)
"""
import ast
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PLAT = os.path.dirname(HERE)
ROOT = os.path.dirname(PLAT)
checks, fails = 0, []


def ok(label, cond, info=""):
    global checks
    checks += 1
    if not cond:
        fails.append(label)
    print(f"  {'ok  ' if cond else 'FAIL'} {label}" + (f"  [{str(info)[:3000]}]" if info != "" and not cond else ""), flush=True)


# ---------------------------------------------------------------------------------------------------- what is looked at
def scope():
    """[(relative path, kind)] of the programs that write in the pipeline's folder or the platform's top."""
    out = []
    db = os.path.join(ROOT, "database")
    for n in sorted(os.listdir(db)) if os.path.isdir(db) else []:
        if n.endswith(".py"):
            out.append((f"database/{n}", "py"))
        elif n.endswith(".sh"):
            out.append((f"database/{n}", "sh"))
    if os.path.isfile(os.path.join(db, "bin", "shadowserver")):
        out.append(("database/bin/shadowserver", "sh"))
    for rel, kind in (("install.sh", "sh"), ("platform/deploy/update_run.py", "py"), ("platform/deploy/env_backups.py", "py"), ("platform/deploy/library_copy.py", "py"),
                      ("platform/deploy/update_libraries.sh", "sh"), ("platform/deploy/update_helper.sh", "sh")):
        if os.path.isfile(os.path.join(ROOT, rel)):
            out.append((rel, kind))
    man = os.path.join(PLAT, "manage")
    for n in sorted(os.listdir(man)) if os.path.isdir(man) else []:
        if n.endswith(".py"):
            out.append((f"platform/manage/{n}", "py"))
        elif n.endswith(".sh"):
            out.append((f"platform/manage/{n}", "sh"))
    return out


PY_CALLS = {"shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.copytree", "shutil.move", "os.replace", "os.rename",
            "os.link", "os.symlink", "os.mkdir", "os.makedirs", "os.mknod", "os.mkfifo", "sqlite3.connect",
            "tempfile.mkstemp", "tempfile.mkdtemp", "tempfile.NamedTemporaryFile", "tempfile.TemporaryDirectory"}
PY_METHODS = {"write_text", "write_bytes", "touch", "symlink_to", "hardlink_to", "extractall", "extract", "mkdir"}
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND", "O_TRUNC")


def _name(f):
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        inner = _name(f.value)
        return f"{inner}.{f.attr}" if inner else f.attr
    return ""


def _mode(call):
    m = call.args[1] if len(call.args) > 1 else next((k.value for k in call.keywords if k.arg == "mode"), None)
    first = call.args[0] if call.args else None
    if m is None and isinstance(call.func, ast.Attribute) and isinstance(first, ast.Constant) and isinstance(first.value, str) \
            and re.fullmatch(r"[rwaxbtU+]{1,4}", first.value):
        m = first                                 # Path.open("w"): a method whose first argument is the mode
    return m.value if isinstance(m, ast.Constant) and isinstance(m.value, str) else ("?" if m is not None else "r")


FILE_NAME_RX = re.compile(r"^\.?[\w.@-]*\.(json|jsonl|sqlite|txt|log|lock|csv|zip|env|py|sh|gz|tmp|pem|key|asc|md)$"
                          r"|^\.env|^[\w.-]+/$|^[a-z_]+_(backup|dir)$|^(quarantine|logs|backups|secrets|env_backups|shared)$")


def _names_in(node, consts):
    """The file and folder names a function speaks of: its own string constants that look like one, and those of the
    module-level constants it uses (a writer's file name is often set a line before it, or at the top of the file)."""
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and FILE_NAME_RX.match(n.value):
            out.add(n.value)
        elif isinstance(n, ast.Name) and n.id in consts:
            out.add(consts[n.id])
    return out


def py_writers(rel, text):
    """[(function, text)] of every writer in a Python file. The text is the call's own, then the file names its
    function speaks of ([names: ...]): a listed writer given another file name is a new writer."""
    tree = ast.parse(text)
    consts = {}
    for st in tree.body:
        if isinstance(st, ast.Assign) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str) \
                and FILE_NAME_RX.match(st.value.value):
            for t in st.targets:
                if isinstance(t, ast.Name):
                    consts[t.id] = st.value.value
    out = []
    names_of = {}

    def tag(where, seg, scope_node):
        if where not in names_of:
            names_of[where] = sorted(_names_in(scope_node, consts)) if scope_node is not tree else []
        return seg + (f" [names: {', '.join(names_of[where])}]" if names_of[where] else "")

    def visit(node, where, scope_node=tree):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(ch, f"{where}.{ch.name}" if where != "<module>" else ch.name,
                      ch if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)) else scope_node)
                continue
            if isinstance(ch, ast.Call):
                n = _name(ch.func)
                last = n.rsplit(".", 1)[-1]
                hit = False
                if last == "open" and n in ("open", "io.open", "codecs.open") or (last == "open" and isinstance(ch.func, ast.Attribute)
                                                                               and n not in ("os.open",)):
                    hit = any(c in _mode(ch) for c in "wax+?")
                elif n == "os.open":
                    flags = (ast.get_source_segment(text, ch.args[1]) if len(ch.args) > 1 else "") or ""
                    # a writing flag, or flags handed in by the caller (a name that is not one of os's O_ flags)
                    names = [t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", re.sub(r"[\"'][^\"']*[\"']", "", flags))
                             if t not in ("os", "getattr", "0") and not t.startswith(("os.O_", "O_"))]
                    hit = any(f in flags for f in WRITE_FLAGS) or bool(names)
                elif n == "os.fdopen":
                    hit = False                     # the os.open before it is the writer
                elif n in PY_CALLS:
                    hit = True
                elif isinstance(ch.func, ast.Attribute) and last in PY_METHODS and not n.startswith(("os.", "str.")):
                    hit = True
                if hit:
                    seg = " ".join((ast.get_source_segment(text, ch) or n).split())
                    out.append((where, tag(where, seg[:300], scope_node)))
            visit(ch, where, scope_node)
    visit(tree, "<module>")
    return out


SH_CMDS = r"(?:cp|mv|install|tee|touch|mkdir|ln|rsync|dd|truncate)"
SH_CMD_RX = re.compile(r"(?:^|[;&|({!]\s*|\bthen\s+|\bdo\s+|\belse\s+|&&\s*|\|\|\s*|\$\(\s*|\bsudo\s+|\"\$\{SUDO\[@\]\}\"\s+|\bexec\s+)"
                       + SH_CMDS + r"\b(?!\s*=)")
SH_REDIR_RX = re.compile(r"(?<![0-9<>&=-])(?:[0-9]?>>?|&>>?)\s*(?!&|/dev/null\b|\s*$)(?!\(|=)")
SH_SED_I = re.compile(r"\bsed\s+(?:-[A-Za-z]*i|--in-place)")
SH_TAR_X = re.compile(r"\btar\s+-?[a-zA-Z]*x")


def sh_writers(rel, text):
    """[(function, text)] of every writer in a shell file (comments and here-documents left out)."""
    out, func, heredoc = [], "<top>", None
    for raw in text.splitlines():
        line = raw.strip()
        if heredoc:
            if line == heredoc:
                heredoc = None
            continue
        m = re.search(r"<<-?\s*['\"]?([A-Za-z_]+)['\"]?", line)
        if m and not line.startswith("#"):
            heredoc = m.group(1)
        if not line or line.startswith("#"):
            continue
        fm = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(\)\s*\{", line)
        if fm:
            func = fm.group(1)
        code = re.sub(r"(^|\s)#.*$", "", line)                   # a trailing comment
        quoted = re.sub(r"'[^']*'", "''", code)                  # single-quoted text is not a command
        dq = re.sub(r'"(?:[^"\\]|\\.)*"', '""', quoted)          # nor double-quoted text (a redirection in an echo)
        if (SH_CMD_RX.search(dq) or SH_REDIR_RX.search(dq.replace("<<", "")) or SH_SED_I.search(dq)
                or SH_TAR_X.search(dq)):
            out.append((func, " ".join(code.split())[:300]))
        if line == "}":
            func = "<top>"
    return out


def found():
    """{(file, function, text): count} of every writer now."""
    out = {}
    for rel, kind in scope():
        with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
            text = fh.read()
        for where, seg in (py_writers if kind == "py" else sh_writers)(rel, text):
            k = (rel, where, seg)
            out[k] = out.get(k, 0) + 1
    return out


# ---------------------------------------------------------------------------------------------------- the named list
# what may be written in the pipeline's folder (and the platform's top), none of it a secret
NON_SECRET = {
    "shared/": "the files the platform reads (shared_files.NAMES; secret-free)",
    "logs/": "the pipeline's logs", "sorting_backup/": "report files, sorted", "attachments_backup/": "report files received",
    "unzipped_backup/": "report files unpacked", "quarantine/": "report files held back", "data/": "report data folders",
    ".mail_state.sqlite": "the sender check's results", "pipeline_status.json": "the last run",
    "quarterly_purge_status.json": "the quarterly purge's record", ".pipeline.lock": "the run lock",
    "retention_removed.jsonl": "the names of report copies removed by age",
    "confirmed_requests/": "requests confirmed on the server", ".venv/": "the libraries", ".venvs/": "the libraries",
    "suspected-packages.json": "the library check's report", "backups/": "code and stale-file copies, backups",
    "zip state": "the unpacking's own state files", "download state": "report download records",
    ".release lists": "the release's file lists (.release_files, .release_fingerprints)",
    "install-logs/": "the installer's log (no secret)", "install.answers": "the installer's answers (no secret)",
    "data/ (platform)": "the platform's data folder", "the code": "the code itself (an update)",
    "deploy/*.service": "rendered unit files", "backup_public_key": "the backup's public key",
    "secrets/mail_certificate.json": "what the pipeline knows of the mail server's certificate: fingerprints (public), dates, and "
                                     "whether an expired one was switched on; no secret, there so that no other program reads it",
    "a temporary file": "a temporary file, renamed over a listed file or removed",
}
ENV = ".env (the settings, hidden by name)"
COPY = "a copy of a secret into env_backups/ or secrets/"
OUTSIDE = "outside the pipeline's folder and the platform's top"
TEXT = "not a writer (a > in a message, or a read)"
MADE = "env_backups/ made empty (700)"
BLANK = "a password blanked in a copy in env_backups/"
LABELS = set(NON_SECRET) | {ENV, COPY, OUTSIDE, TEXT, MADE, BLANK}
# the one function that writes a copy of a secret
COPY_WRITERS = {("platform/deploy/env_backups.py", "keep_copy"), ("platform/deploy/env_backups.py", "folder_of"),
                ("platform/deploy/env_backups.py", "move_aside"),
                ("database/env_backups.py", "keep_copy"), ("database/env_backups.py", "folder_of"),
                ("database/env_backups.py", "move_aside")}

# (file, function, text) -> what it writes. Built by reading every writer (--list prints them).
WRITERS = {}
WRITERS_FILE = os.path.join(HERE, "pipeline_writers.txt")


def load_writers():
    """tests/pipeline_writers.txt: one writer per line, "label<TAB>file<TAB>function<TAB>text" (# comments)."""
    out = {}
    with open(WRITERS_FILE, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 4:
                out[("?", "?", line)] = "?"
                continue
            out[(parts[1], parts[2], parts[3])] = parts[0]
    return out


def main(argv):
    now = found()
    if "--list" in argv:
        known = load_writers() if os.path.isfile(WRITERS_FILE) else {}
        for k in sorted(now):
            print(f"{known.get(k, 'TODO')}\t{k[0]}\t{k[1]}\t{k[2]}")
        return 0
    print("1. The programs looked at")
    files = scope()
    ok("the pipeline, the installer, the update and the manage tools are found", len(files) >= 20
       and any(f == "install.sh" for f, _ in files) and any(f == "platform/deploy/update_run.py" for f, _ in files), files)
    ok("writers are found in them (the finder works)", len(now) > 50, len(now))
    try:
        listed = load_writers()
    except OSError as e:
        ok("tests/pipeline_writers.txt (the named list) is there", False, str(e))
        listed = {}
    print("2. Every writer is on the named list")
    new = sorted(k for k in now if k not in listed)
    ok("no writer that is not on the list (a new writer, or a changed one: read it, then list it)", not new,
       "\n" + "\n".join("\t".join(k) for k in new))
    gone = sorted(k for k in listed if k not in now)
    ok("no listed writer that is gone (take it off the list)", not gone, "\n" + "\n".join("\t".join(k) for k in gone))
    bad = sorted((v, k) for k, v in listed.items() if v not in LABELS)
    ok("every listed writer writes a named thing (NON_SECRET, .env, a copy through keep_copy, or outside)", not bad, bad)
    print("3. A copy of a secret is written only through env_backups.keep_copy")
    copies = sorted(k for k, v in listed.items() if v == COPY and (k[0], k[1].split(".")[-1]) not in COPY_WRITERS
                    and not ("env_backups.py" in k[2] and "--keep" in k[2]))
    ok("every writer of a copy of a secret is env_backups.py's keep_copy, folder_of or move_aside (or a call of "
       "env_backups.py --keep)", not copies, copies)
    pd, dd = os.path.join(PLAT, "deploy", "env_backups.py"), os.path.join(ROOT, "database", "env_backups.py")
    same = os.path.isfile(pd) and os.path.isfile(dd) and open(pd, "rb").read() == open(dd, "rb").read()
    ok("database/env_backups.py is the same file as platform/deploy/env_backups.py (one function)", same)
    shells = [k for k in now if k[0].endswith((".sh", "shadowserver")) and re.search(r"env_backups/|/secrets/|\.env\.before", k[2])
              and listed.get(k) not in (OUTSIDE,)]
    ok("no shell line copies into env_backups/ or secrets/ itself (they call env_backups.py --keep)", not [
       k for k in shells if re.search(r"\b(cp|install -m|mv|tee)\b", k[2]) and "env_backups.py" not in k[2]], shells)
    print("4. A new writer is caught (the finder, on a pipeline script with one more writer)")
    rel = "database/retention.py"
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        text = fh.read()
    added = text + '\n\ndef keep_note(base_dir, text):\n    with open(os.path.join(base_dir, "notes.txt"), "w") as fh:\n        fh.write(text)\n'
    extra = [(rel, w, s) for w, s in py_writers(rel, added)]
    ok("a new open(..., 'w') in a pipeline script is a writer not on the list", any(
       k not in listed and k[1] == "keep_note" for k in extra), [k for k in extra if k not in listed])
    added = text + '\n\ndef keep_note2(base_dir, text):\n    with (pathlib.Path(base_dir) / "notes.txt").open("w") as fh:\n        fh.write(text)\n'
    extra = [(rel, w, s) for w, s in py_writers(rel, added)]
    ok("…and so is a Path.open('w') (the mode as its first argument)", any(k not in listed and k[1] == "keep_note2" for k in extra),
       [k for k in extra if k not in listed])
    renamed = text.replace("pipeline_status.json", "pipeline_state.json")
    extra = [(rel, w, s) for w, s in py_writers(rel, renamed)]
    ok("…and so is a listed writer given a new file name", text == renamed or any(k not in listed for k in extra))
    rel = "database/run.sh"
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        text = fh.read()
    extra = [(rel, w, s) for w, s in sh_writers(rel, text + '\ncp .env "notes/env-$(date +%F)"\n')]
    ok("a new cp in the pipeline's run.sh is a writer not on the list", any(k not in listed and "cp .env" in k[2] for k in extra),
       [k for k in extra if k not in listed])
    print(f"\n{checks - len(fails)} of {checks} writer checks passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
