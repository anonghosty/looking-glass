# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""A stop that reaches work still running: Python then refuses that work new threads ("cannot schedule new futures after
interpreter shutdown"). That is no failure of the work, so the log says in one line that Looking Glass was stopping, without a
traceback. Whether the work is done again is up to that work: the line does not say. Everything else is logged as before."""
import logging


def refused(ex):
    """Is this error only Python's answer to work that asks for a thread while Looking Glass stops?"""
    return isinstance(ex, RuntimeError) and "interpreter shutdown" in str(ex)


class _Plainly(logging.Filter):
    def filter(self, record):
        found = [record.exc_info[1]] if record.exc_info else list(record.args) if isinstance(record.args, tuple) else []
        if any(refused(ex) for ex in found):
            said = record.getMessage()
            # a warning, never less: a logger without a handler of its own (management.py's) shows nothing below it
            if record.levelno > logging.WARNING:
                record.levelno, record.levelname = logging.WARNING, logging.getLevelName(logging.WARNING)
            record.msg, record.args = "%s (Looking Glass was stopping)", (said,)
            record.exc_info = record.exc_text = None
        return True


def install(*loggers):
    for logger in loggers:
        logger.addFilter(_Plainly())
