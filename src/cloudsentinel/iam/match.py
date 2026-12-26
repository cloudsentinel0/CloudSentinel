"""Does a pattern in a policy cover this action, this thing, this text?

Only * and ? are wildcards, and both also cross slashes. Python's fnmatch reads [2026] as "one of 2, 0, 6". IAM doesn't.
"""

import re
from collections.abc import Iterator
from functools import lru_cache

from cloudsentinel.answers import Answer, no, unknown, yes

from .request import ABSENT, CHOSEN, Known, Request

_VARIABLE = re.compile(r"\$\{([^}]*)\}")


def action_matches(pattern: str, action: str) -> bool:
    return like(pattern, action, ignore_case=True)


def like(pattern: str, text: str, *, ignore_case: bool = False) -> bool:
    return _regex(((pattern, True),), ignore_case).fullmatch(text) is not None


def resource_matches(pattern: str, arn: str, request: Request, variables: bool) -> Answer:
    """No: it doesn't cover the thing. Unknown: it has a variable whose value we don't know."""
    filled = fill(pattern, request, variables)
    if filled is None:
        return no()  # a variable without a value matches nothing
    if isinstance(filled, Answer):
        return filled
    return yes() if _regex(filled, False).fullmatch(arn) else no()


Pieces = tuple[tuple[str, bool], ...]  # text, and whether * and ? are wildcards in it


def fill(pattern: str, request: Request, variables: bool) -> Pieces | Answer | None:
    """Puts the values into ${...}. None: one has no value. An answer: we can't tell.

    A star that comes from a value is a plain star: a user named "*" doesn't get everybody's folder.
    """
    if not variables or "${" not in pattern:
        return ((pattern, True),)
    pieces: list[tuple[str, bool]] = []
    gap: Answer | None = None
    for text, variable in _split(pattern):
        if variable is None:
            pieces.append((text, True))
            continue
        if variable in ("*", "?", "$"):
            pieces.append((variable, False))
            continue
        key, _, default = variable.partition(",")
        value = request.value(key.strip())
        if value is ABSENT:
            if not default:
                return None
            pieces.append((default.strip().strip("'"), False))
        elif isinstance(value, Known) and len(value.values) == 1:
            pieces.append((value.values[0], False))
        else:
            why = "the caller picks it" if value is CHOSEN else getattr(value, "why", "it has several values")
            gap = unknown(key.strip(), why)
    return gap or tuple(pieces)


def text_of(pieces: Pieces) -> str:
    return "".join(text for text, _ in pieces)


def matches(pieces: Pieces, text: str) -> bool:
    return _regex(pieces, False).fullmatch(text) is not None


def _split(pattern: str) -> Iterator[tuple[str, str | None]]:
    end = 0
    for found in _VARIABLE.finditer(pattern):
        yield pattern[end : found.start()], None
        yield "", found[1]
        end = found.end()
    yield pattern[end:], None


@lru_cache(maxsize=20_000)
def _regex(pieces: Pieces, ignore_case: bool) -> re.Pattern[str]:
    out = "".join(
        ".*" if wild and c == "*" else "." if wild and c == "?" else re.escape(c)
        for text, wild in pieces
        for c in text
    )
    # Many stars in a row would make the search slow for nothing
    return re.compile(re.sub(r"(\.\*)+", ".*", out), re.DOTALL | (re.IGNORECASE if ignore_case else 0))
