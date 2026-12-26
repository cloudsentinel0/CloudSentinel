"""Small words for whole sentences."""

from collections.abc import Sequence
from datetime import datetime

_NUMBERS = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")
MOST_NAMED = 2


def number(n: int) -> str:
    return _NUMBERS[n] if n < len(_NUMBERS) else f"{n:,}"


def many(n: int, one: str, more: str | None = None) -> str:
    """ "one path", "three paths"."""
    return f"{number(n)} {one if n == 1 else more or one + 's'}"


def joined(names: Sequence[str]) -> str:
    """All of them: "a, b and c"."""
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


def some(names: Sequence[str]) -> str:
    """At most two by name: "a and b", "a, b and 3 more"."""
    if len(names) <= MOST_NAMED:
        return joined(names)
    return f"{', '.join(names[:MOST_NAMED])} and {len(names) - MOST_NAMED} more"


def first_big(text: str) -> str:
    return text[:1].upper() + text[1:]


def day(moment: datetime) -> str:
    return f"{moment.day} {moment:%B}"


def month(moment: datetime, now: datetime) -> str:
    """With the year, if it isn't this one."""
    return f"{moment:%B}" if moment.year == now.year else f"{moment:%B %Y}"
