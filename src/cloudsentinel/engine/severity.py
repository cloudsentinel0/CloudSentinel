"""How bad is it? How likely somebody gets there, times how much the target matters. No points, no decimals."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Literal

from .result import Level

Likelihood = Literal["very high", "high", "moderate", "low"]
Importance = Literal["high", "medium", "low"]

# AWS Security Hub's table. In the last corner it says "informational", we say low
TABLE: Mapping[tuple[Likelihood, Importance], Level] = {
    ("very high", "high"): "critical",
    ("very high", "medium"): "critical",
    ("very high", "low"): "high",
    ("high", "high"): "critical",
    ("high", "medium"): "high",
    ("high", "low"): "medium",
    ("moderate", "high"): "high",
    ("moderate", "medium"): "medium",
    ("moderate", "low"): "low",
    ("low", "high"): "medium",
    ("low", "medium"): "low",
    ("low", "low"): "low",
}
LEVELS: tuple[Level, ...] = ("critical", "high", "medium", "low")  # worst first

_PIECES = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")


@dataclass(frozen=True, slots=True)
class Words:
    """What makes a thing important. Lives in knowledge/targets.yaml."""

    tags: tuple[tuple[frozenset[str], frozenset[str]], ...] = ()  # (names of a tag, values that count)
    kinds: Mapping[str, Importance] = field(default_factory=dict)
    ports: Mapping[int, str] = field(default_factory=dict)  # 22 -> "logins"


@dataclass(frozen=True, slots=True)
class Opening:
    """Ports that somebody outside gets to."""

    first: int
    last: int
    wide: bool  # the whole internet, or a large part of it
    who: str  # "the whole internet"
    sure: bool = True


def likelihood(openings: Iterable[Opening] | None, words: Words) -> tuple[Likelihood, str]:
    """`openings`: of the door that the assumed step uses. None: the path assumes nothing. Empty: we couldn't tell."""
    if openings is None:
        return "very high", "Nothing has to be broken for this"
    found = list(openings)
    if not found:  # doubt never lowers a level
        return "high", "We couldn't read which ports are open, so the worst counts"
    wide = [o for o in found if o.wide]
    for one in wide:
        for port in sorted(words.ports):
            if one.first <= port <= one.last:
                is_ = "is" if one.sure else "may be"
                return "high", f"Port {port}, for {words.ports[port]}, {is_} open to {one.who}"
    one = (wide or found)[0]
    named = f"port {one.first}" if one.first == one.last else f"ports {one.first} to {one.last}"
    if one.wide:
        are = "may be" if not one.sure else "is" if one.first == one.last else "are"
        return "moderate", f"P{named[1:]} {are} open to {one.who}"
    return "low", f"Only {one.who} {'can' if one.sure else 'may'} reach {named}"


def importance(
    name: str,
    kind: str,
    *,
    words: Words,
    names: Iterable[str],
    tags: Mapping[str, str] | None = None,
    mark: Literal["important", "not_important"] | None = None,
) -> tuple[Importance, str]:
    """The first that fits wins. Tags and names only raise it: a wrong guess upward costs a look, a wrong guess
    downward hides something. So only the person can lower it."""
    if mark == "important":
        return "high", "You marked it as important"
    if mark == "not_important":
        return "low", "You marked it as not important"
    for tag, value in sorted((tags or {}).items()):
        if any(_plain(tag) in keys and value.strip().lower() in values for keys, values in words.tags):
            return "high", f"Its tag {tag} says {value.strip()}"
    if said := words_in(name, names):
        return "high", f"The name says {' and '.join(said)}"
    level = words.kinds.get(kind, "low")
    if level == "high":
        return "high", f"It is the whole {kind}"
    return level, f"It is a {kind.replace('_', ' ')}, and nothing says that it matters more"


def words_in(name: str, names: Iterable[str]) -> list[str]:
    """The words that stand in the name as a whole piece: "product" doesn't say "prod"."""
    wanted = {_one(w) for w in names}
    return list(dict.fromkeys(_one(p) for p in pieces(name) if _one(p) in wanted))


def pieces(name: str) -> list[str]:
    """ "acme-paymentsApi_prod" -> acme, payments, Api, prod."""
    return _PIECES.findall(name)


def _one(word: str) -> str:
    """ "Payments" -> "payment"."""
    small = word.lower()
    return small[:-1] if small.endswith("s") else small


def _plain(tag: str) -> str:
    """ "Data-Classification" -> "dataclassification"."""
    return re.sub(r"[^a-z0-9]", "", tag.lower())


def level(likely: Likelihood, matters: Importance) -> Level:
    return TABLE[likely, matters]
