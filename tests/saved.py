"""The saved accounts in `tests/accounts`: `from saved import load`."""

from pathlib import Path

from cloudsentinel.collect.asks import Reply
from cloudsentinel.collect.replay import load_replies

ACCOUNTS = Path(__file__).parent / "accounts"


def load(name: str) -> list[Reply]:
    return load_replies(ACCOUNTS / name)


def names() -> list[str]:
    return sorted(folder.parent.name for folder in ACCOUNTS.glob("*/replies.json"))
