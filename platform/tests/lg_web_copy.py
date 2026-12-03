# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""For the checks that build a throwaway pipeline folder: write its settings for the web app (web_settings.json) from
its .env, with the pipeline's own database/web_settings.py, as the pipeline does at every run and after every change.
The platform reads only that copy (pipeline_link.settings), so a check that changes the throwaway .env calls write()
afterwards. Only the throwaway folder given is written, and web_settings.json goes into that folder itself (no shared/
folder: the platform then reads the pipeline's files where they are)."""
import importlib.util
import os
from pathlib import Path

_BASE = Path(__file__).resolve().parent.parent
_mod = None


def _source():
    cands = ([Path(os.environ["LG_TEST_PIPELINE_SRC"])] if os.environ.get("LG_TEST_PIPELINE_SRC") else []) + \
            [_BASE.parent / "database", _BASE.parent / "shadowserver"]
    for c in cands:
        if (c / "web_settings.py").exists():
            return c / "web_settings.py"
    raise FileNotFoundError("database/web_settings.py is not beside the platform")


def module():
    global _mod
    if _mod is None:
        spec = importlib.util.spec_from_file_location("lg_check_web_settings_writer", _source())
        _mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_mod)
    return _mod


def write(pipe_dir):
    """Write <pipe_dir>/web_settings.json from <pipe_dir>/.env (an empty copy when there is no .env)."""
    p = Path(pipe_dir)
    env = p / ".env"
    if not env.exists():
        import json
        out = p / module().NAME
        out.write_text(json.dumps(module().build({})), encoding="utf-8")
        return out
    # into the folder itself, as a pipeline without shared/ keeps it: these checks build the pipeline's data files by
    # hand, so the platform reads them where they are (pipeline_link without shared/); the shared/ way is checked by
    # tests/check_pipeline_shared_reads.py and the pipeline's tests/test_shared_files.py
    return module().write(env, p)
