"""Three answers: DENIED < UNKNOWN < ALLOWED, and how to join them.

ALL  = every check must pass  -> the lowest answer wins
ANY  = one of several ways    -> the highest answer wins
NOT  = turns a "does the Deny match?" question round

Every answer carries its reasons, so a path can show proof and a "no" can name its blocker.
"""
from __future__ import annotations
from dataclasses import dataclass

DENIED, UNKNOWN, ALLOWED = 0, 1, 2
NAMES = {DENIED: "denied", UNKNOWN: "unknown", ALLOWED: "allowed"}


@dataclass(frozen=True)
class Missing:
    """One thing we could not read or decide."""
    what: str                 # "organization policies (SCPs)"
    cause: str = ""           # "organizations:DescribePolicy was refused"
    scope: str = "step"       # "step" = matters here only, "account" = same gap everywhere
    settle_by: str = ""       # what would answer it
    blind: bool = False       # True = nothing says yes, we only failed to read a place that might


class NotRead(Exception):
    """Raised when code touches data that AWS refused to give us. Never caught by accident: only `guarded` may."""

    def __init__(self, call, what=""):
        super().__init__(call)
        self.call, self.what = call, what or call


class Unread:
    """Stands in for data we do not have. Any use raises NotRead, so 'refused' can never look like 'empty'."""

    def __init__(self, call, what=""):
        self.__dict__["_e"] = (call, what)

    def _stop(self, *a, **k):
        raise NotRead(*self.__dict__["_e"])

    __getattr__ = __getitem__ = __iter__ = __len__ = __contains__ = __bool__ = __eq__ = _stop
    __hash__ = None


def guarded(fn, *args):
    """Run one check. If it touches unread data, the answer is unknown and names the call."""
    try:
        return fn(*args)
    except NotRead as e:
        return unknown(e.what, f"{e.call} was refused or not made")


@dataclass(frozen=True)
class Answer:
    value: int
    because: tuple[str, ...] = ()        # proof when allowed, blocker when denied
    missing: tuple[Missing, ...] = ()    # only when unknown

    @property
    def name(self) -> str:
        return NAMES[self.value]


def yes(*because: str) -> Answer:
    return Answer(ALLOWED, tuple(because))


def no(*because: str) -> Answer:
    return Answer(DENIED, tuple(because))


def unknown(what: str, cause: str = "", scope: str = "step", settle_by: str = "", blind: bool = False) -> Answer:
    return Answer(UNKNOWN, (), (Missing(what, cause, scope, settle_by, blind),))


def _merge(parts, value):
    because, missing = [], []
    for p in parts:
        if p.value == value:
            because += [b for b in p.because if b not in because]
            missing += [m for m in p.missing if m not in missing]
    return Answer(value, tuple(because), tuple(missing))


def ALL(*parts: Answer) -> Answer:
    """No parts = nothing to check = allowed."""
    if not parts:
        return yes()
    return _merge(parts, min(p.value for p in parts))


def ANY(*parts: Answer) -> Answer:
    """No parts = no way in = denied. A real "maybe" beats a place we simply could not look at."""
    if not parts:
        return no()
    a = _merge(parts, max(p.value for p in parts))
    seen = tuple(m for m in a.missing if not m.blind)
    return Answer(a.value, a.because, seen) if seen else a


def NOT(a: Answer) -> Answer:
    return Answer(ALLOWED - a.value, a.because, a.missing)
