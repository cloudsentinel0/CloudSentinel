"""Arrows between the parts of the backend go one way (docs/redesign/plan/01, "Who may import whom").

Why: `iam`, `network` and `engine` decide. They stay pure, so they can be tested thousands of times a second,
and nobody can slip a quick AWS call into a rule.
"""

import ast
from pathlib import Path

import pytest

PACKAGE = Path(__file__).parent.parent / "src" / "cloudsentinel"

BASE = {"answers", "ids", "errors", "settings"}
MAY_USE: dict[str, set[str]] = {
    "answers": set(),
    "ids": BASE,
    "errors": BASE,
    "settings": BASE,
    "iam": {"answers", "ids"},
    "network": {"answers", "ids"},
    "engine": {"answers"},
    "aws": BASE,
    "fixes": BASE | {"iam", "network.addresses", "account", "engine.result", "collect.asks"},
    "account": BASE
    | {"collect.asks", "collect.catalogue", "collect.refusals", "engine.result", "iam", "network"},
    "knowledge": BASE
    | {"account", "engine.result", "engine.rules", "engine.severity", "iam", "network", "collect.asks"},
    "analyse": BASE | {"account", "knowledge", "engine", "fixes", "collect.asks"},
    "report": BASE
    | {"account", "analyse", "engine", "knowledge", "network"}
    | {"collect.asks", "collect.catalogue", "collect.refusals"},
    "collect": BASE | {"aws", "store"},
    "scan": BASE | {"account", "analyse", "aws.caller", "collect", "outcome", "report.notices", "store"},
    "outcome": BASE
    | {"account.picture", "collect.follow", "collect.redact", "engine.result", "report", "store"},
    "store": BASE | {"collect.asks", "collect.catalogue", "engine.result"},
    "explain": BASE | {"engine.result", "engine.rules"},
    "api": BASE
    | {"scan", "outcome", "store", "analyse", "explain", "aws"}
    | {
        "collect.reader",
        "collect.progress",
        "fixes.trial",
        "engine.group",
        "engine.result",
        "account.coverage",
    },
    "__main__": BASE | {"api", "collect.live", "store"},
}

PURE = {"iam", "network", "engine"}
PURE_MAY_USE = set(
    [
        "__future__",
        "abc",
        "bisect",
        "collections",
        "dataclasses",
        "datetime",
        "enum",
        "fnmatch",
        "functools",
        "hashlib",
        "heapq",
        "ipaddress",
        "itertools",
        "json",
        "math",
        "operator",
        "re",
        "string",
        "types",
        "typing",
        "pydantic",  # shapes only
    ]
)
ONLY_IN = {
    "boto3": {"aws", "collect"},
    "botocore": {"aws", "collect"},
    "awscrt": {"aws"},
    "sqlite3": {"store"},
    "anthropic": {"explain"},
}


def imports(file: Path, module: str, modules: set[str]) -> list[tuple[int, str]]:
    """Every import as (line, full name). `from a.b import c` is a.b.c if c is a file of ours, else a.b."""
    found: list[tuple[int, str]] = []
    for node in ast.walk(ast.parse(file.read_text())):
        if isinstance(node, ast.Import):
            found += [(node.lineno, a.name) for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            start = node.module or ""
            if node.level:
                here = ["cloudsentinel", *module.split(".")]
                parents = here if file.name == "__init__.py" else here[:-1]
                parents = parents[: len(parents) - node.level + 1]
                start = ".".join([*parents, *([node.module] if node.module else [])])
            for a in node.names:
                full = f"{start}.{a.name}"
                found.append((node.lineno, full if full.removeprefix("cloudsentinel.") in modules else start))
    return found


def problems(package: Path) -> list[str]:
    files: dict[str, Path] = {}
    for file in sorted(package.rglob("*.py")):
        parts = file.relative_to(package).with_suffix("").parts
        files[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = file
    files.pop("", None)  # cloudsentinel/__init__.py holds one sentence

    bad: list[str] = []
    for module, file in files.items():
        part = module.split(".")[0]
        if part not in MAY_USE:
            bad.append(f"{module}: '{part}' has no line in MAY_USE. Decide what it may import")
            continue
        for line, name in imports(file, module, set(files)):
            top, _, ours = name.partition(".")
            if top == "cloudsentinel":
                same = ours.split(".")[0] == part
                if not same and not any(ours == ok or ours.startswith(ok + ".") for ok in MAY_USE[part]):
                    bad.append(f"{module}, line {line}: {part} may not import {ours or 'the whole package'}")
            elif part in PURE and top not in PURE_MAY_USE:
                bad.append(f"{module}, line {line}: {part} stays pure and may not import {top}")
            elif part not in ONLY_IN.get(top, {part}):
                bad.append(f"{module}, line {line}: only {', '.join(sorted(ONLY_IN[top]))} may import {top}")
        if part in PURE:
            for node in ast.walk(ast.parse(file.read_text())):
                if isinstance(node, ast.Name) and node.id in {"open", "__import__"}:
                    bad.append(f"{module}, line {node.lineno}: {part} stays pure and may not use {node.id}()")
    return bad


def test_the_arrows_go_one_way() -> None:
    assert problems(PACKAGE) == []


@pytest.mark.parametrize(
    ("file", "code", "complaint"),
    [
        ("iam/decide.py", "import boto3", "iam stays pure and may not import boto3"),
        ("iam/decide.py", "x = open('a')", "iam stays pure and may not use open()"),
        ("network/net.py", "from cloudsentinel.store import db", "network may not import store.db"),
        ("network/net.py", "from ..store.db import find", "network may not import store.db"),
        ("network/net.py", "from .. import errors", "network may not import errors"),
        ("engine/rank.py", "from cloudsentinel import ids", "engine may not import ids"),
        (
            "knowledge/loader.py",
            "from cloudsentinel.engine.discover import discover",
            "knowledge may not import engine.discover",
        ),
        ("fixes/trial.py", "import cloudsentinel.store.db", "fixes may not import store.db"),
        ("explain/facts.py", "import cloudsentinel", "explain may not import the whole package"),
        (
            "collect/follow.py",
            "from cloudsentinel.engine.rules import Rule",
            "collect may not import engine.rules",
        ),
        ("api/app.py", "import sqlite3", "only store may import sqlite3"),
        ("api/app.py", "def f():\n    import boto3", "only aws, collect may import boto3"),
        ("helpers.py", "", "'helpers' has no line in MAY_USE"),
    ],
)
def test_a_forbidden_import_is_noticed(tmp_path: Path, file: str, code: str, complaint: str) -> None:
    build(tmp_path, {file: code})
    found = problems(tmp_path)
    assert len(found) == 1
    assert complaint in found[0]


def test_allowed_imports_pass(tmp_path: Path) -> None:
    build(
        tmp_path,
        {
            "iam/decide.py": "import re\nfrom . import match\nfrom .match import x\nimport cloudsentinel.ids",
            "iam/match.py": "from collections.abc import Iterable",
            "store/replies.py": "import sqlite3\nfrom cloudsentinel.collect.asks import Ask",
            "knowledge/loader.py": "from ..engine import rules\nimport cloudsentinel.engine.rules",
            "aws/session.py": "import boto3\nfrom cloudsentinel import settings",
        },
    )
    assert problems(tmp_path) == []


def build(folder: Path, extra: dict[str, str]) -> None:
    empty = ["answers.py", "ids.py", "errors.py", "settings.py", "store/db.py", "collect/asks.py"]
    for name, code in {**dict.fromkeys([*empty, "engine/rules.py", "engine/result.py"], ""), **extra}.items():
        (folder / name).parent.mkdir(exist_ok=True)
        (folder / name).write_text(code)
