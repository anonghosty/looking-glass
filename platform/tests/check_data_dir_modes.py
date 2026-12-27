# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""data/ is the installation's own folder, 0700 (deploy/install.sh). Code that creates it, or a folder directly in it,
must say the mode (0700 or tighter): os.makedirs(path, exist_ok=True) gives 0777 less the umask, 0755 on most systems,
so a data/ made by the code instead of the installer was readable by every account on the computer (tracking row 34v).

A static check (no import, no database): every os.makedirs / os.mkdir / Path.mkdir call in the product's Python whose
folder argument names the data folder ("data", data_dir, DATA_DIR, self.data ...) must pass a mode, and that mode must
be a number with no group or other bits. Tests, tools and virtual environments are not product code.
Limit: a folder held in a variable whose name says nothing of data/ is not seen (said in NOTE.md).

Run: python3 -I -B tests/check_data_dir_modes.py [ROOT]      exit 0 = every such call has a mode; 1 = not
"""
import ast
import os
import re
import sys

SKIP_DIRS = {"tests", "tools", "backups", ".venv", "venv", "node_modules", "__pycache__", ".git", "security_testing", "data"}
# the folder argument names the data folder: a "data" string, or a name for it
DATA_REF = re.compile(r"""(['"])data\1|\bdata_dir\b|\bDATA_DIR\b|\bself\.data\b|\bdata_path\b|\bDATA\b""")


def _call_name(func):
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _mode_arg(call, name):
    """The mode expression of a makedirs/mkdir call, or None when it has none."""
    for kw in call.keywords:
        if kw.arg == "mode":
            return kw.value
    if isinstance(call.func, ast.Attribute) and name == "mkdir" and not _is_os(call.func):
        return call.args[0] if call.args else None          # Path.mkdir(mode=..., parents=..., exist_ok=...)
    return call.args[1] if len(call.args) > 1 else None       # os.makedirs(name, mode) / os.mkdir(path, mode)


def _is_os(func):
    return isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os"


def _path_src(src, call, name):
    if isinstance(call.func, ast.Attribute) and name == "mkdir" and not _is_os(call.func):
        node = call.func.value                                 # Path(...).mkdir(): the path is the object
    else:
        node = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("name", "path")), None)
    return (ast.get_source_segment(src, node) or "") if node is not None else ""


def _mode_ok(node):
    """A whole number with no group/other bits (0o700, 0o750 is not), else False; a name or expression is refused."""
    return isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool) \
        and node.value & 0o077 == 0


def scan(root):
    """[(file, line, call source, why)] for every call that creates the data folder without a 0700-or-tighter mode."""
    bad = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and not x.startswith("."))
        for fn in sorted(files):
            if not fn.endswith(".py"):
                continue
            p = os.path.join(d, fn)
            try:
                with open(p, encoding="utf-8") as f:
                    src = f.read()
                tree = ast.parse(src, p)
            except (OSError, SyntaxError, UnicodeDecodeError) as e:
                bad.append((os.path.relpath(p, root), 0, "", f"not read: {type(e).__name__}"))
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                name = _call_name(node.func)
                if name not in ("makedirs", "mkdir"):
                    continue
                if not DATA_REF.search(_path_src(src, node, name)):
                    continue
                mode = _mode_arg(node, name)
                if mode is None or not _mode_ok(mode):
                    why = "no mode" if mode is None else f"mode {ast.get_source_segment(src, mode)} is not 0700 or tighter"
                    bad.append((os.path.relpath(p, root), node.lineno, ast.get_source_segment(src, node) or "", why))
    return bad


def main(argv):
    root = os.path.abspath(argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    bad = scan(root)
    for f, line, call, why in bad:
        print(f"FAIL {f}:{line}: {why}: {call[:160]}")
    if bad:
        print(f"RESULT FAIL: {len(bad)} call(s) create data/ or a folder in it without mode 0700 or tighter")
        return 1
    print("RESULT PASS: every call that creates data/ or a folder in it passes mode 0700 or tighter")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
