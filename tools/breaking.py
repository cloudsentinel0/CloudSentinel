"""Tests for the tests: break one rule at a time in a copy, and see whether a test notices.

Used by the break_*.py tools.
"""

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MOST_SECONDS = 60  # a broken rule can make a test run for ever
TOO_LONG = -1
NOTHING_FAILED = 0
TESTS_FAILED = 1  # pytest's exit code. Others mean that the tests didn't run, which proves nothing


@dataclass(frozen=True, slots=True)
class Break:
    what: str
    file: str  # inside src/cloudsentinel
    old: str  # must stand there exactly once
    new: str


def _copy_all(copy: Path) -> None:
    """Also the files that tests compare with. Without them a test always fails, and every broken rule looks noticed."""
    for part in ("src", "tests", "tools", "docs", "web/src/api"):
        shutil.copytree(ROOT / part, copy / part, ignore=shutil.ignore_patterns("__pycache__", "mockup"))
    shutil.copy(ROOT / "pyproject.toml", copy)


def _fails_anyway(place: str) -> str | None:
    """A test that fails with nothing broken proves nothing."""
    with tempfile.TemporaryDirectory() as folder:
        _copy_all(Path(folder))
        code = _pytest(Path(folder), place)
    return None if code == NOTHING_FAILED else f"{place} ends with {code} although nothing is broken"


def _noticed(b: Break, tests: str, near: str | None) -> str | None:
    """None if a test failed, else what is wrong. `near` is where the rule is most likely tested, so it goes first."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder)
        _copy_all(copy)
        file = copy / "src" / "cloudsentinel" / b.file
        text = file.read_text()
        if text.count(b.old) != 1:
            return f"the text to break stands there {text.count(b.old)} times"
        file.write_text(text.replace(b.old, b.new))
        code = 0
        for place in (near, tests) if near else (tests,):
            code = _pytest(copy, place)
            if code == TESTS_FAILED:
                return None
    if code == TOO_LONG:
        return "a test ran for ever, or too long"
    return "NOT NOTICED" if code == 0 else f"the tests didn't run (exit code {code})"


def _pytest(copy: Path, tests: str) -> int:
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-x",
        "-m",
        "not slow",
        "-p",
        "no:cacheprovider",
        "-p",
        "no:xdist",
    ]
    more = {"PYTHONPATH": str(copy / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    tests_run = subprocess.Popen(
        [*command, *tests.split()],
        cwd=copy,
        env={**os.environ, **more},
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        return tests_run.wait(MOST_SECONDS)
    except subprocess.TimeoutExpired:
        return TOO_LONG  # not "noticed": slow tests that pass would look the same
    finally:
        # some tests start the real program, and a broken rule can leave it running
        with contextlib.suppress(ProcessLookupError):
            os.killpg(tests_run.pid, signal.SIGKILL)
        tests_run.wait()


def run(breaks: list[Break], tests: str, near: Mapping[str, str] | None = None) -> int:
    """`tests`: one or more places, with a space between. `near`: for a source file, the test file to run first.

    Words on the command line choose source files: `break_collect.py redact logins`. Without them all rules are broken.
    """
    if words := sys.argv[1:]:
        breaks = [b for b in breaks if any(word in b.file for word in words)]
    side_by_side = max(2, (os.cpu_count() or 4) // 2)
    with ThreadPoolExecutor(side_by_side) as pool:
        places = sorted({tests, *((near or {}).get(b.file, tests) for b in breaks)})
        if wrong := [w for w in pool.map(_fails_anyway, places) if w]:
            print("\n".join(wrong))
            return 1
        results = list(pool.map(lambda b: _noticed(b, tests, (near or {}).get(b.file)), breaks))
    for b, problem in zip(breaks, results, strict=True):
        if problem:
            print(f"{problem}: {b.what} ({b.file})")
    print(f"{len(breaks)} rules broken, {results.count(None)} noticed")
    return 0 if all(r is None for r in results) else 1
