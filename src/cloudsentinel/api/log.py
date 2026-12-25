"""The log file. It says what was called and what broke, never what was in it.

No contents, no account numbers, no names, no one-time code, and never the text of an exception: that may repeat a
policy or a key.
"""

import logging
import secrets
import traceback
from collections.abc import Callable
from contextlib import suppress
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

NAME = "log/cloudsentinel.log"
MOST_BYTES = 1_000_000  # then a new file begins. Two old ones stay


class Log:
    def __init__(self, folder: Path, clock: Callable[[], datetime]) -> None:
        file = folder / NAME
        file.parent.mkdir(mode=0o700, exist_ok=True)
        self._clock = clock
        self._file = _File(file, maxBytes=MOST_BYTES, backupCount=2, encoding="utf-8")

    def line(self, text: str) -> None:
        said = f"{self._clock():%Y-%m-%dT%H:%M:%SZ} {text}"
        self._file.handle(logging.makeLogRecord({"msg": said, "levelno": logging.INFO}))

    def bug(self, error: BaseException) -> str:
        """Its kind and where it happened. Gives the number that the person sees. The same error keeps its number."""
        known = getattr(error, "_in_our_log", None)
        if isinstance(known, str):
            return known
        ref = secrets.token_hex(4)
        self.line(f"bug {ref} {_places(error)}")
        with suppress(AttributeError):  # a few kinds of errors can't carry anything
            error._in_our_log = ref  # type: ignore[attr-defined]
        return ref

    def catch_others(self) -> None:
        """Libraries print whole errors to the terminal. Theirs go here too, without their text."""
        others = _Others(self)
        root = logging.getLogger()
        root.handlers = [others]
        for name in ("uvicorn", "uvicorn.error", "asyncio"):
            logging.getLogger(name).handlers = []
            logging.getLogger(name).propagate = True

    def close(self) -> None:
        self._file.close()


class _File(RotatingFileHandler):
    def handleError(self, record: logging.LogRecord) -> None:
        """When the disk is full, Python would print the error that we are just hiding."""


class _Others(logging.Handler):
    def __init__(self, log: Log) -> None:
        super().__init__(logging.WARNING)
        self._log = log

    def emit(self, record: logging.LogRecord) -> None:
        self._log.line(f"{record.levelname.lower()} from {record.name}, line {record.lineno}")
        if record.exc_info and record.exc_info[1]:
            self._log.bug(record.exc_info[1])


def _places(error: BaseException) -> str:
    if isinstance(error, BaseExceptionGroup):
        return f"{type(error).__name__}({'; '.join(_places(one) for one in error.exceptions)})"
    steps = [
        f"{Path(s.filename).name}:{s.lineno} {s.name}" for s in traceback.extract_tb(error.__traceback__)
    ]
    cause = error.__cause__ or error.__context__
    behind = f" after {_places(cause)}" if cause else ""
    return f"{type(error).__name__} at {' > '.join(steps) or 'an unknown place'}{behind}"
