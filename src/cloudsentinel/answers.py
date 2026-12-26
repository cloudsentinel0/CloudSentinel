"""Three answers, DENIED < UNKNOWN < ALLOWED, and how they join.

"Could not read it" must never look like "it isn't there". So there is a value of its own for it, and data that
AWS refused to give us is an `Unread`, which can't be mistaken for an empty list.
"""

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import IntEnum
from typing import Any, Literal, NoReturn, final


class Value(IntEnum):
    DENIED = 0
    UNKNOWN = 1
    ALLOWED = 2


@dataclass(frozen=True, slots=True)
class Proof:
    """Why we are sure: a sentence, and the place in a saved reply that shows it."""

    text: str  # "role policy 'app', statement 2 allows s3:GetObject on acme-customers/*"
    ask: str  # "iam GetAccountAuthorizationDetails global"
    pointer: str  # "/RoleDetailList/3/RolePolicyList/0/PolicyDocument/Statement/1"


@dataclass(frozen=True, slots=True)
class Missing:
    """Why we are not sure: one thing we could not read or decide."""

    what: str  # "policy of bucket acme-backups"
    cause: str  # "s3:GetBucketPolicy was refused"
    scope: Literal["step", "account"] = (
        "step"  # account: the same gap everywhere, for example organization limits
    )
    settle_by: str = ""  # what would answer it
    blind: bool = False  # nothing we read says yes, we only failed to look at a place that might


@dataclass(frozen=True, slots=True)
class Answer:
    value: Value
    because: tuple[Proof, ...] = ()  # proof of a yes, or what stops it for a no
    missing: tuple[Missing, ...] = ()  # only when unknown


def yes(*because: Proof) -> Answer:
    return Answer(Value.ALLOWED, because)


def no(*because: Proof) -> Answer:
    return Answer(Value.DENIED, because)


def unknown(
    what: str,
    cause: str,
    *,
    scope: Literal["step", "account"] = "step",
    settle_by: str = "",
    blind: bool = False,
) -> Answer:
    return Answer(Value.UNKNOWN, missing=(Missing(what, cause, scope, settle_by, blind),))


def ALL(*answers: Answer) -> Answer:
    """Every check must pass, so the lowest answer wins. Nothing to check means allowed."""
    return _those_with(min(a.value for a in answers), answers) if answers else yes()


def ANY(*answers: Answer) -> Answer:
    """One way is enough, so the highest answer wins. No way at all means denied."""
    if not answers:
        return no()
    best = _those_with(max(a.value for a in answers), answers)
    real = tuple(m for m in best.missing if not m.blind)
    return replace(best, missing=real) if real else best


def NOT(answer: Answer) -> Answer:
    """Swaps yes and no. Used for "does a Deny match?".

    A blind unknown stops being blind: "nothing we read matches the Deny" speaks *for* the attacker, so what is
    left is a real maybe. If it stayed blind, a possible path would vanish from the screen.
    """
    missing = tuple(replace(m, blind=False) for m in answer.missing)
    return Answer(Value(Value.ALLOWED - answer.value), answer.because, missing)


def _those_with(value: Value, answers: tuple[Answer, ...]) -> Answer:
    """The reasons of every answer with this value, each once, in the order they came."""
    same = [a for a in answers if a.value == value]
    return Answer(
        value,
        tuple(dict.fromkeys(p for a in same for p in a.because)),
        tuple(dict.fromkeys(m for a in same for m in a.missing)),
    )


class NotRead(Exception):
    """Code touched data we don't have. Only `guarded` may catch this."""

    def __init__(self, ask: str, what: str) -> None:
        super().__init__(f"{what}: {ask}")
        self.ask, self.what = ask, what


@final
class Unread:
    """Stands in for data we don't have. Looking at it in any way raises NotRead.

    `isinstance(x, dict)` raises too: a quiet False would send the code down the "nothing there" road.
    Two things can't be stopped. `x is None` is harmless. `match x: case {...}` or `case [...]` is not, it quietly
    skips to the next case, so tests/core/test_answers.py forbids both forms in the whole package.
    """

    __slots__ = ("_ask", "_what")

    def __init__(self, ask: str, what: str) -> None:
        self._ask, self._what = ask, what

    def __repr__(self) -> str:  # for debuggers and test output only
        return f"Unread({self._ask!r}, {self._what!r})"

    def _stop(self, *_: Any, **__: Any) -> NoReturn:
        raise NotRead(self._ask, self._what)

    def __getattr__(self, name: str) -> Any:
        self._stop()

    __class__ = property(_stop)
    __getitem__ = __setitem__ = __delitem__ = __contains__ = __iter__ = __next__ = __reversed__ = _stop
    __bool__ = __len__ = __int__ = __float__ = __index__ = _stop
    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __hash__ = _stop
    __str__ = __format__ = _stop
    __add__ = __radd__ = __or__ = __ror__ = __and__ = __rand__ = __sub__ = __rsub__ = __mul__ = __mod__ = (
        _stop
    )
    __call__ = __enter__ = __exit__ = _stop


def guarded[**P](check: Callable[P, Answer], *args: P.args, **kwargs: P.kwargs) -> Answer:
    """Runs one check. If it needs data we don't have, the answer is unknown and names the call."""
    try:
        return check(*args, **kwargs)
    except NotRead as gap:
        return unknown(gap.what, f"{gap.ask} was refused or not read")
