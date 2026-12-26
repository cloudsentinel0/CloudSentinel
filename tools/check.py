"""All checks, side by side, one line each: `uv run python tools/check.py`.

Needs no internet, no sign-in and no money. Ends with an error if one check fails.
"""

import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
CODE = ["src", "tests", "tools"]
NO_TESTS = 5  # pytest's exit code when nothing was selected
# The three test runs share the computer. If each took all of it, tests would fail because they wait too long
SHARE = str(max(2, (os.cpu_count() or 6) // 3))


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    command: list[str]
    may_be_empty: bool = False
    web: bool = False  # a tool of the page, from web/node_modules


CHECKS = [
    Check("format", ["ruff", "format", "--check", *CODE]),
    Check("lint", ["ruff", "check", *CODE]),
    Check("types", ["mypy"]),
    Check("quick tests", ["pytest", "-n", SHARE, "-m", "not slow"]),
    Check("slow tests", ["pytest", "-n", SHARE, "-m", "slow"], may_be_empty=True),
    Check("web types", ["tsc", "--noEmit"], web=True),
    Check(
        "web types are fresh",
        ["openapi-typescript", "src/api/openapi.json", "-o", "src/api/types.ts", "--check"],
        web=True,
    ),
    Check("web format and lint", ["biome", "ci", "."], web=True),
    Check("web tests", ["vitest", "run", f"--maxWorkers={SHARE}"], web=True),
]


def run(check: Check) -> tuple[bool, float, list[str]]:
    start = time.monotonic()
    tool, *rest = check.command
    if check.web and not (WEB / "node_modules").is_dir():
        return False, 0, ["not installed yet. In web/: npm ci --ignore-scripts"]
    command = [str(WEB / "node_modules" / ".bin" / tool)] if check.web else [sys.executable, "-m", tool]
    done = subprocess.run(
        [*command, *rest],
        cwd=WEB if check.web else ROOT,
        env={**os.environ, "NO_COLOR": "1"},
        capture_output=True,
        text=True,
        check=False,
    )
    seconds = time.monotonic() - start
    if check.may_be_empty and done.returncode == NO_TESTS:
        return True, seconds, ["none yet"]
    lines = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    return done.returncode == 0, seconds, lines or ["(no output)"]


def main() -> int:
    with ThreadPoolExecutor(len(CHECKS)) as pool:
        results = list(pool.map(run, CHECKS))
    for check, (ok, seconds, lines) in zip(CHECKS, results, strict=True):
        print(f"{'ok  ' if ok else 'FAIL'} {seconds:5.1f}s  {check.name}: {lines[-1].strip('= ')}")
        if not ok:
            print("\n".join(f"        {line}" for line in lines[-40:]))
    return 0 if all(ok for ok, _, _ in results) else 1


if __name__ == "__main__":
    sys.exit(main())
