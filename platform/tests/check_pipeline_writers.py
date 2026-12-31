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

A change of a mode in the pipeline's folder is listed too (MODES): in shared/ only shared_files.py makes one.
So is every place where the pipeline names a folder outside its own (ELSEWHERE) or loads a file by its path (LOADS): the code of a
platform only through shared_files.platform_code; and the platform the pipeline's only through service_unit.pipeline_code.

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


def substituted(code):
    """What stands inside each $( ... ) of a line, single-quoted text taken out: it is run, also between double quotes."""
    out = []
    for m in re.finditer(r"\$\((?!\()", code):
        depth, end = 1, m.end()
        while end < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[end], 0)
            end += 1
        out.append(code[m.end():end - (not depth)])
    return out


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
        # nor double-quoted text (a redirection in an echo), but for a $( ... ) in it
        parts = [re.sub(r'"(?:[^"\\]|\\.)*"', '""', part) for part in [quoted, *substituted(quoted)]]
        if any(SH_CMD_RX.search(dq) or SH_REDIR_RX.search(dq.replace("<<", "")) or SH_SED_I.search(dq)
               or SH_TAR_X.search(dq) for dq in parts):
            out.append((func, " ".join(code.split())[:300]))
        if line == "}":
            func = "<top>"
    return out


PY_MODES = {"chmod", "fchmod", "lchmod", "fchmodat", "setxattr", "removexattr", "copymode", "copystat"}
SH_MODE_RX = re.compile(r"\b(?:chmod|setfacl)\s+(?!\+x)([^;&|)>]+?)(?=\s*(?:\d?>|[;&|)]|$))")


def mode_changes(rel, kind, text):
    """{(file, function or the shell's own words)} of every change of a mode or an ACL (chmod +x is the code's own)."""
    out = set()
    if kind == "sh":
        for line in text.splitlines():
            out.update((rel, w) for w in SH_MODE_RX.findall(re.sub(r"(^|\s)#.*$", "", line.strip())))
        return out

    def visit(node, where):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, ast.Call) and _name(ch.func).rsplit(".", 1)[-1] in PY_MODES:
                out.add((rel, where))
            visit(ch, ch.name if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)) else where)
    visit(ast.parse(text), "<module>")
    return out


# where the pipeline's programs speak of a place outside their own folder, or start or load a file by its path. The code of a
# platform is started or loaded only from what shared_files.platform_code answered
ELSEWHERE_RX = re.compile(r"PLATFORM_DIR|\.\./|(?:^|[\s/=(])platform/|(?:^|/)platform$|threat" "map")
SOURCES_RX = re.compile(r"(?:^|[;&|{(]|\bthen|\bdo|\belse)\s*(?:\.|source)\s+[^\s;&|]+")
ASKS = "asks platform_code, the one question"
ELSEWHERE = {("database/shared_files.py", "_platforms"): "finds them", ("database/shared_files.py", "_platform_owner"): "the rule",
             ("database/shared_files.py", "_code_home"): "the rule",
             ("database/shared_files.py", "platform_code"): "the one question", ("database/shared_files.py", "<module>"): "its texts",
             ("database/shared_files.py", "settle"): "a text", ("database/shared_files.py", "export"): "a text",
             ("database/shadowserver_pipeline.py", "mongo_tls_rules"): ASKS + "; a text",
             ("database/shadowserver_pipeline.py", "run_problems"): "a text",
             ("database/safe_libraries.py", "main"): "the name of a part", ("database/worker_settings.py", "cli"): "a text",
             ("database/special_copies.py", "<module>"): "a text (LEFT_OUT: which backup does not hold its saves)",
             ("database/store_mongo_admin.sh", "for d in ../platform"): "says which one it leaves as it is"}
LOADS = {("database/shared_files.py", "_load"): "what it is given", ("database/shared_files.py", "<module>"): "its own trusted_place.py",
         ("database/shared_files.py", "code_check"): ASKS,
         ("database/shared_files.py", "storage"): ASKS, ("database/shared_files.py", "main"): "its own web_settings.py",
         ("database/shadowserver_pipeline.py", "mongo_tls_rules"): ASKS, ("database/web_settings.py", "_shared_files"): "its own shared_files.py",
         ("database/worker_settings.py", "_web_copy"): "its own web_settings.py", ("database/worker_settings.py", "<module>"): "its own switches.py",
         ("database/mail_auth.py", "<module>"): "its own switches.py", ("database/mail_sources.py", "<module>"): "its own worker_settings.py",
         ("database/deploy.sh", ". ./apt_wait.sh"): "its own", ("database/deploy.sh", ". /etc/os-release"): "the system's"}


def elsewhere(rel, kind, text):
    """({(file, function or the shell line)} that names a place outside the pipeline's folder, {the same} that loads a file by
    its path or sources one). Comments and docstrings are left out."""
    names, loads = set(), set()
    if kind == "sh":
        for raw in text.replace("\\\n", " ").splitlines():
            line = re.sub(r"(^|\s)#.*$", "", raw.strip())
            if ELSEWHERE_RX.search(line):
                names.add((rel, next((k[1] for k in ELSEWHERE if k[0] == rel and k[1] in line), line)))
            loads.update((rel, m.group(0).lstrip(";&|{( \t")) for m in SOURCES_RX.finditer(line))
        return names, loads

    def visit(node, where):
        doc = node.body[0] if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and ast.get_docstring(node) is not None else None
        for ch in ast.iter_child_nodes(node):
            if ch is doc:
                continue
            if isinstance(ch, ast.Constant) and isinstance(ch.value, str) and ELSEWHERE_RX.search(ch.value):
                names.add((rel, where))
            if isinstance(ch, ast.Call) and _name(ch.func).rsplit(".", 1)[-1] in ("spec_from_file_location", "_load", "run_path", "SourceFileLoader"):
                loads.add((rel, where))
            visit(ch, ch.name if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)) else where)
    visit(ast.parse(text), "<module>")
    return names, loads


# the other way: the pipeline's programs that the platform starts or loads by their name, only after pipeline_code answered. (Its
# modules in shared/lib/ are loaded by pipeline_link.module alone, which asks code_why.)
PIPELINE_PROGRAM_RX = re.compile(r"(?:^|/)(?:shared_files|store_mongo_admin|web_settings|secrets_gate|mail_auth|worker_settings)\.(?:py|sh)$")


def unasked(text):
    """[the function] of a platform program that names a program of the pipeline and does not ask pipeline_code."""
    tree, out = ast.parse(text), []
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    top = [n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.ClassDef))]
    for name, nodes in [("<module>", top)] + [(f.name, [f]) for f in functions]:
        found_ = any(isinstance(n, ast.Constant) and isinstance(n.value, str) and PIPELINE_PROGRAM_RX.search(n.value) for x in nodes for n in ast.walk(x))
        if found_ and not any("pipeline_code(" in ast.unparse(x) for x in nodes):
            out.append(name)
    return out


# what the pipeline starts of a platform
STARTED = ("deploy/verify_install.py", "deploy/stale_files.py", "deploy/mongo_tls_check.py", "at_rest.py")


def imports_of(plat, first):
    """({every file of the platform that these import, at any depth}, [an import from another folder of the platform])."""
    todo, seen, bad = list(first), set(), []
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.add(rel)
        with open(os.path.join(plat, rel), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            wanted = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
            wanted += [os.path.splitext(a.value)[0] for a in ast.walk(node) if isinstance(node, ast.Call) and _name(node.func).endswith("spec_from_file_location")
                       and isinstance(a, ast.Constant) and str(a.value).endswith(".py")]
            for name in wanted:
                top = name.split(".")[0]
                if not top or top in sys.stdlib_module_names:
                    continue
                here = [r for r in (f"deploy/{top}.py", f"{top}.py") if os.path.isfile(os.path.join(plat, r))]
                todo += here
                if not here and any(os.path.isdir(os.path.join(plat, d, top)) for d in ("", "deploy")):
                    bad.append(f"{rel}: {name}")
    return seen, bad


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
# what may change the mode or the ACL of a file in the pipeline's folder. shared/ is changed by shared_files.py alone (and its
# lock, when root made it, by run.sh): on a file with an ACL a chmod 600 from elsewhere would shut the platform out
MODES = {("database/create_pipeline_db_user.py", "write_env_file"): ".env", ("database/env_backups.py", "folder_of"): "env_backups/",
         ("database/env_backups.py", "keep_copy"): "env_backups/", ("database/env_backups.py", "move_aside"): "env_backups/",
         ("database/mail_sources.py", "_write_learned"): "secrets/", ("database/quarterly_purge.py", "write_server_confirmation"): "confirmed_purges/",
         ("database/safe_libraries.py", "_writable"): ".venv/", ("database/shared_files.py", "_set"): "shared/",
         ("database/shared_files.py", "_let_in"): "shared/", ("database/worker_settings.py", "write_env"): ".env",
         ("database/worker_settings.py", "make_request"): "data/ (platform)", ("database/worker_settings.py", "cli"): "confirmed_requests/",
         ("database/deploy.sh", "600 .env"): ".env", ("database/deploy.sh", '600 "$f"'): "a temporary file",
         ("database/deploy.sh", '600 "$DUMP"'): "backups/", ("database/deploy.sh", '-R go-rwx "$d"'): "the report folders and logs/",
         ("database/deploy.sh", "go-rwx .mail_state.sqlite .pipeline_state.sqlite"): "the pipeline's own state",
         ("database/deploy.sh", "0755 /usr/local/bin/shadowserver"): OUTSIDE,
         ("database/deploy.sh", "0644 docs/shadowserver.1 bin/shadowserver-completion.bash"): "the code",
         ("database/mongo_log_rotation.sh", '644 "$RULE.new"'): OUTSIDE, ("database/run.sh", "644 /dev/fd/9"): "shared/"}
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
    rule = [os.path.join(d, "trusted_place.py") for d in (os.path.join(PLAT, "deploy"), os.path.join(ROOT, "database"))]
    same = all(map(os.path.isfile, rule)) and open(rule[0], "rb").read() == open(rule[1], "rb").read()
    ok("database/trusted_place.py is the same file as platform/deploy/trusted_place.py (one rule)", same)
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
    inside = ['x="$(date 2>>"$LOG")"', 'if [[ "$(curl -w \'%{http_code}\' "$U" 2>> "$LOG" || true)" = 200 ]]; then', 'say "kept: $(cp a b)"']
    ok("…and a writer inside a $( ... ) between double quotes", all(len(sh_writers(rel, line)) == 1 for line in inside),
       [line for line in inside if len(sh_writers(rel, line)) != 1])
    reads = ['x="$(awk \'NR > 3\' "$LOG")"', 'x="$(date 2>/dev/null)"', 'x="$(date 2>&1)"', 'say "a > b $(date)"', 'n="$((2 > 1))"']
    ok("…but not one that only reads there", not any(sh_writers(rel, line) for line in reads),
       [line for line in reads if sh_writers(rel, line)])
    print("5. Every change of a mode in the pipeline's folder is on a named list (MODES), so none is made in shared/ from elsewhere")
    changes, source = set(), {}
    for rel, kind in files:
        if rel.startswith("database/"):
            with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
                source[rel] = fh.read()
            changes |= mode_changes(rel, kind, source[rel])
    ok("no change of a mode or an ACL that is not on the list, and none listed that is gone", changes == set(MODES),
       (sorted(changes - set(MODES)), sorted(set(MODES) - changes)))
    ok("in shared/ only shared_files.py, and run.sh on a lock root made", {k[0] for k, v in MODES.items() if v == "shared/"} == {
       "database/shared_files.py", "database/run.sh"})
    ok("the folders deploy.sh closes as a whole do not hold shared/",
       "for d in attachments_backup unzipped_backup sorting_backup quarantine logs; do" in source.get("database/deploy.sh", ""))
    rel = "database/retention.py"
    ok("a new os.chmod in a pipeline script is caught, and a chmod in run.sh", any(k[1] == "shut" for k in mode_changes(
       rel, "py", source[rel] + "\n\ndef shut(p):\n    os.chmod(p, 0o600)\n")) and ("database/run.sh", "600 shared/held.json") in mode_changes(
       "database/run.sh", "sh", "chmod 600 shared/held.json || true\n"))
    print("6. The pipeline starts and loads no code outside its own folder but through shared_files.platform_code")
    names, loads = set(), set()
    for rel, kind in files:
        if rel.startswith("database/"):
            n, ld = elsewhere(rel, kind, source[rel])
            names |= n
            loads |= ld
    ok("every place that names a folder outside the pipeline's is on the list (ELSEWHERE), and none listed is gone", names == set(ELSEWHERE),
       (sorted(names - set(ELSEWHERE)), sorted(set(ELSEWHERE) - names)))
    ok("every file loaded by its path, or sourced, is on the list (LOADS), and none listed is gone", loads == set(LOADS),
       (sorted(loads - set(LOADS)), sorted(set(LOADS) - loads)))
    asking = {k for k, v in {**ELSEWHERE, **LOADS}.items() if v.startswith(ASKS)}
    bodies = {(rel, n.name): ast.unparse(n) for rel in {k[0] for k in asking} for n in ast.walk(ast.parse(source[rel])) if isinstance(n, ast.FunctionDef)}
    ok("each that loads a platform's file asks platform_code first", asking and all("platform_code(" in bodies[k] for k in asking), sorted(asking))
    ok("run.sh starts verify_install.py only as --platform named it", source["database/run.sh"].count("verify_install.py") - len(re.findall(
       r"(?m)^#.*verify_install\.py", source["database/run.sh"])) == 1 and "shared_files.py --platform deploy/verify_install.py" in source["database/run.sh"])
    for rel, line in (("database/run.sh", '. "$c/deploy/pycache.sh"'), ("database/check.sh", 'for p in x; do [[ -f "$p/a.sh" ]] && { . "$p/a.sh"; break; }; done'),
                      ("database/deploy.sh", "python3 ../platform/deploy/safe_libraries.py"), ("database/check.sh", 'python3 "$PLATFORM_DIR/at_rest.py"'),
                      ("database/check.sh", "for f in a \\\n         ../platform/x.sh; do bash $f; done")):
        n, ld = elsewhere(rel, "sh", line + "\n")
        ok(f"a new line is caught: {line}", n - set(ELSEWHERE) or ld - set(LOADS), (n, ld))
    for code in ("def new(d):\n    return _load(d, 'x')\n", "def new():\n    return ['python3', '../platform/at_rest.py']\n"):
        n, ld = elsewhere("database/retention.py", "py", code)
        ok(f"…in Python too: {code.splitlines()[1].strip()}", n - set(ELSEWHERE) or ld - set(LOADS), (n, ld))
    seen, bad = imports_of(PLAT, STARTED)
    ok(f"what is started of the platform imports from its folder and its deploy/ alone, the two that platform_code looks at ({len(seen)} files)",
       len(seen) >= len(STARTED) and not bad, bad)
    print("7. The platform starts and loads nothing of the pipeline but through service_unit.pipeline_code and pipeline_link.module")
    bad = []
    for d in ("", "deploy", "manage"):
        for n in sorted(os.listdir(os.path.join(PLAT, d))):
            if n.endswith(".py"):
                with open(os.path.join(PLAT, d, n), encoding="utf-8") as fh:
                    bad += [f"{os.path.join(d, n)}: {where}" for where in unasked(fh.read())]
    ok("every function that names a program of the pipeline asks pipeline_code", not bad, bad)
    ok("…a new one is caught", unasked("def new(d):\n    return load(os.path.join(d, 'shared_files.py'))\n") == ["new"]
       and unasked("store = '../database/store_mongo_admin.sh'\n") == ["<module>"])
    with open(os.path.join(PLAT, "pipeline_link.py"), encoding="utf-8") as fh:
        module = next(ast.unparse(n) for n in ast.parse(fh.read()).body if isinstance(n, ast.FunctionDef) and n.name == "module")
    ok("pipeline_link.module asks code_why before it loads", "code_why(" in module and module.index("code_why(") < module.index("exec_module("))
    with open(os.path.join(PLAT, "deploy", "update_libraries.sh"), encoding="utf-8") as fh:
        said, _is, after = fh.read().partition('if is_pipe "$db" && [[ -f "$db/requirements.lock" ]]; then\n  stale ')
    ok("the update starts the pipeline's shared_files.py only where pipeline-code said yes", " shared_files.py" not in said and " shared_files.py" in after)
    print(f"\n{checks - len(fails)} of {checks} writer checks passed" + (f"; FAILED: {fails}" if fails else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
