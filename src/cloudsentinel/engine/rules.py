"""What an attack step looks like, and how the engine asks about the account.

A step says: if all `needs` are true, the attacker gains `gives`. A need is a fact the attacker must already have,
or a question about the account. Words that start with a capital letter are variables.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, NamedTuple, Protocol

from cloudsentinel.answers import Answer, Missing

Args = tuple[str, ...]  # all filled in
Open = tuple[str | None, ...]  # None: still open
Env = dict[str, str]  # variable -> the real thing

# Everything an attacker can have. All other names in a step are questions about the account
FACTS = frozenset({"outside", "holds", "runs_code", "boosted", "reads", "writes", "found", "admin"})


class Fact(NamedTuple):
    """Something the attacker has: runs_code(i-0abc)."""

    name: str
    args: Args

    def __str__(self) -> str:
        return f"{self.name}({', '.join(self.args)})"


@dataclass(frozen=True, slots=True)
class Options:
    """What a question could be about. May hold too many, never too few without saying so."""

    rows: tuple[Args, ...]
    not_read: tuple[Missing, ...] = ()


class Look(Protocol):
    """All that the engine sees of the account."""

    def options(self, name: str, args: Open) -> Options: ...
    def ask(self, name: str, args: Args) -> Answer: ...


@lru_cache(maxsize=1024)
def is_variable(word: str) -> bool:
    return re.fullmatch(r"[A-Z][A-Za-z0-9_]*", word) is not None


@dataclass(frozen=True, slots=True)
class Pattern:
    """One need, or the gain: a name, and variables or fixed words."""

    name: str
    args: Args

    @classmethod
    def read(cls, text: str) -> "Pattern":
        found = re.fullmatch(r"\s*(\w+)\(([^()]*)\)\s*", text)
        if not found:
            raise ValueError(f"can't read {text!r}")
        words = tuple(w.strip() for w in found[2].split(","))
        if not all(words):
            raise ValueError(f"an empty place in {text!r}")
        return cls(found[1], words)

    @property
    def variables(self) -> frozenset[str]:
        return frozenset(w for w in self.args if is_variable(w))

    def fill(self, env: Mapping[str, str]) -> Open:
        return tuple(env.get(w) if is_variable(w) else w for w in self.args)

    def filled(self, env: Mapping[str, str]) -> Args:
        return tuple(env[w] if is_variable(w) else w for w in self.args)

    def fit(self, args: Args, env: Mapping[str, str]) -> Env | None:
        """The variables, if these arguments fit what is known already."""
        if len(args) != len(self.args):
            return None
        more = dict(env)
        for word, value in zip(self.args, args, strict=True):
            if more.setdefault(word, value) != value if is_variable(word) else word != value:
                return None
        return more

    def __str__(self) -> str:
        return f"{self.name}({', '.join(self.args)})"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    needs: tuple[Pattern, ...]
    gives: Pattern
    who: str = ""  # the variable of the identity that acts
    say: str = ""  # one sentence, filled with the variables
    assumes: str = ""  # what AWS can never show. Empty: nothing is assumed
    changes: bool = False
    destructive: bool = False
    learn_more: tuple[str, ...] = ()
    stop: tuple[str, ...] = ()  # kinds of fixes that take one of the needs away
    setting: str = ""  # only if the person switched this on

    @classmethod
    def read(cls, about: Mapping[str, Any]) -> "Rule":
        name = about["id"]
        rule = cls(
            id=name,
            needs=tuple(map(Pattern.read, about["needs"])),
            gives=Pattern.read(about["gives"]),
            who=about.get("who", ""),
            say=about.get("say", ""),
            assumes=about.get("assumes", ""),
            changes=about.get("changes", False),
            destructive=about.get("destructive", False),
            learn_more=tuple(about.get("learn_more", ())),
            stop=tuple(about.get("stop", ())),
            setting=about.get("setting", ""),
        )
        known = frozenset[str]().union(*(n.variables for n in rule.needs))
        if loose := sorted(rule.gives.variables - known):
            raise ValueError(f"{name} gives {', '.join(loose)}, and no need names it")
        if rule.who and rule.who not in known:
            raise ValueError(f"{name} is done by {rule.who}, and no need names it")
        return rule
