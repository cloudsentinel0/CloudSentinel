"""Tests for the tests: break one rule at a time in a copy, and see whether a test notices.

Used by the break_*.py tools.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS_FAILED = 1  # pytest's exit code. Others mean that the tests didn't run, which proves nothing


@dataclass(frozen=True, slots=True)
class Break:
    what: str
    file: str  # inside src/cloudsentinel
    old: str  # must stand there exactly once
    new: str


def _noticed(b: Break, tests: str) -> str | None:
    """None if a test failed, else what is wrong."""
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder)
        for part in ("src", "tests", "tools"):
            shutil.copytree(ROOT / part, copy / part, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(ROOT / "pyproject.toml", copy)
        file = copy / "src" / "cloudsentinel" / b.file
        text = file.read_text()
        if text.count(b.old) != 1:
            return f"the text to break stands there {text.count(b.old)} times"
        file.write_text(text.replace(b.old, b.new))
        done = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-x", "-m", "not slow", "-p", "no:cacheprovider", tests],
            cwd=copy,
            env={**os.environ, "PYTHONPATH": str(copy / "src")},
            capture_output=True,
            text=True,
            check=False,
        )
    if done.returncode == TESTS_FAILED:
        return None
    return "NOT NOTICED" if done.returncode == 0 else f"the tests didn't run (exit code {done.returncode})"


def run(breaks: list[Break], tests: str) -> int:
    with ThreadPoolExecutor(
        max(2, (os.cpu_count() or 4) // 3)
    ) as pool:  # leaves room for a second tool beside it
        results = list(pool.map(lambda b: _noticed(b, tests), breaks))
    for b, problem in zip(breaks, results, strict=True):
        if problem:
            print(f"{problem}: {b.what} ({b.file})")
    print(f"{len(breaks)} rules broken, {results.count(None)} noticed")
    return 0 if all(r is None for r in results) else 1
