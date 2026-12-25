"""The old analyst's text moved to backend/analyst_prompt.md in step 1. The old app must load it unchanged.

This file goes away together with the old app in step 30. It never starts a scanner, AWS or an AI.
"""

import hashlib
import re
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).parent.parent / "backend"
BEFORE = "ccebccfdd6726e0cd85e793200c28df4b45e081b875b9c88d44490a952286910"  # sha256 of the old CLAUDE.md

BUILD = """
import hashlib
from analysis_bridge import build_analysis_bundle
from scan_parser import parse_scan_text
scan = parse_scan_text("=== PRIMARY SERVICE: EC2 ===\\nmade up\\n")
prompt = build_analysis_bundle(scan, scan_source="made up")["llm_request"]["system_prompt"]
print(hashlib.sha256(prompt.encode()).hexdigest())
"""


def test_the_bundle_holds_the_same_prompt() -> None:
    # In its own process: the old backend has a module named `cloudsentinel` too.
    run = subprocess.run(  # noqa: S603
        [sys.executable, "-B", "-c", BUILD], cwd=BACKEND, capture_output=True, text=True, check=True
    )
    assert run.stdout.strip() == BEFORE


def test_the_pipeline_points_to_the_same_file() -> None:
    source = (BACKEND / "cloudsentinel.py").read_text()
    found = re.findall(r'claude_md = Path\(__file__\)\.parent / "(.+)"', source)
    assert found == ["analyst_prompt.md"]
    assert hashlib.sha256((BACKEND / found[0]).read_bytes()).hexdigest() == BEFORE
