"""Are the conditions of a statement true for this call?

One table of comparisons, and no code for single keys: a key that AWS invents tomorrow then gives "unknown", not a
wrong answer. A key that is absent has fixed results, and they surprise people: see `_without`.
"""

import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime

from cloudsentinel.answers import ALL, ANY, NOT, Answer, no, unknown, yes

from .document import Condition
from .match import fill, matches, text_of
from .request import ABSENT, CHOSEN, STRANGERS_ADDRESS, Carried, Request, Unclear

_WIDE_V4, _WIDE_V6 = 16, 32  # an attacker who rents servers may well have an address in so large a range


def holds(conditions: tuple[Condition, ...], request: Request, variables: bool) -> Answer:
    """All of them must be true. One that is surely false settles it, whatever is unknown about the others."""
    return ALL(*(_one(c, request, variables) for c in conditions))


def _one(c: Condition, request: Request, variables: bool) -> Answer:
    value = request.value(c.key)
    if value is CHOSEN:
        return unknown(c.key, "the caller picks its value")
    if isinstance(value, Unclear):
        if value.among:
            results = [_given(c, one, request, variables) for one in value.among]
            if len({r.value for r in results}) == 1:
                return results[0]
        return unknown(c.key, value.why)
    return _given(c, value, request, variables)


def _given(c: Condition, value: Carried, request: Request, variables: bool) -> Answer:
    if c.operator == "Null":
        wanted = c.values[0].lower() if c.values else ""
        if wanted not in ("true", "false"):
            return unknown(c.key, "we don't understand the condition on it")
        return _sure((value is ABSENT) == (wanted == "true"))
    if value is ABSENT:
        return _sure(_without(c))
    negated = "Not" in c.operator
    hits = [_any_of(c, carried, request, variables) for carried in value.values]
    if negated:
        hits = [NOT(h) for h in hits]  # "none of these", not "not one of these"
    return ANY(*hits) if c.of_set == "ForAnyValue" else ALL(*hits)


def _without(c: Condition) -> bool:
    """The call doesn't carry the key. "Is not vpce-1" is then true, and so is "all of the values are ..."."""
    if c.if_exists or c.of_set == "ForAllValues":
        return True
    return "Not" in c.operator and c.of_set != "ForAnyValue"


def _any_of(c: Condition, carried: str, request: Request, variables: bool) -> Answer:
    compare = _COMPARE.get(c.operator.replace("Not", ""))
    results: list[Answer] = []
    for written in c.values:
        filled = fill(written, request, variables)
        if isinstance(filled, Answer):
            results.append(filled)
        elif filled is not None:
            if compare is None:  # StringLike and StringNotLike
                results.append(_sure(matches(filled, carried)))
                continue
            if compare is _arn and any(not wild and set(text) & {"*", "?"} for text, wild in filled):
                results.append(unknown(c.key, "a value has a star in it"))
                continue
            try:
                results.append(compare(text_of(filled), carried))
            except ValueError:
                results.append(unknown(c.key, f"{written!r} can't be compared with {c.operator}"))
    return ANY(*results)


def _sure(true: bool) -> Answer:
    return yes() if true else no()


def _arn(written: str, carried: str) -> Answer:
    """Part by part, so a star in the account can't swallow the rest. Both words, Equals and Like, take stars."""
    a, b = written.split(":", 5), carried.split(":", 5)
    return _sure(len(a) == len(b) == 6 and all(matches(((x, True),), y) for x, y in zip(a, b, strict=True)))


def _address(written: str, carried: str) -> Answer:
    net, address = ipaddress.ip_network(written, strict=False), ipaddress.ip_address(carried)
    if address in net:
        return yes()
    wide = net.prefixlen <= (_WIDE_V4 if net.version == 4 else _WIDE_V6) and net.is_global
    if carried == STRANGERS_ADDRESS and wide:
        return unknown("aws:SourceIp", f"{written} is so large that the attacker may have an address in it")
    return no()


def _numbers(test: Callable[[float, float], bool]) -> Callable[[str, str], Answer]:
    return lambda written, carried: _sure(test(float(carried), float(written)))


def _dates(test: Callable[[datetime, datetime], bool]) -> Callable[[str, str], Answer]:
    return lambda written, carried: _sure(test(_date(carried), _date(written)))


def _date(text: str) -> datetime:
    """ "2026-12-25T12:00:00Z", or seconds since 1970."""
    if text.isdecimal() and len(text) > 4:
        return datetime.fromtimestamp(int(text), UTC)
    found = datetime.fromisoformat(text)
    return found if found.tzinfo else found.replace(tzinfo=UTC)


_COMPARE: dict[str, Callable[[str, str], Answer]] = {
    "StringEquals": lambda a, b: _sure(a == b),
    "StringEqualsIgnoreCase": lambda a, b: _sure(a.lower() == b.lower()),
    "BinaryEquals": lambda a, b: _sure(a == b),
    "Bool": lambda a, b: _sure(a.lower() == b.lower()),
    "IpAddress": _address,
    "ArnEquals": _arn,
    "ArnLike": _arn,
    "NumericEquals": _numbers(lambda a, b: a == b),
    "NumericLessThan": _numbers(lambda a, b: a < b),
    "NumericLessThanEquals": _numbers(lambda a, b: a <= b),
    "NumericGreaterThan": _numbers(lambda a, b: a > b),
    "NumericGreaterThanEquals": _numbers(lambda a, b: a >= b),
    "DateEquals": _dates(lambda a, b: a == b),
    "DateLessThan": _dates(lambda a, b: a < b),
    "DateLessThanEquals": _dates(lambda a, b: a <= b),
    "DateGreaterThan": _dates(lambda a, b: a > b),
    "DateGreaterThanEquals": _dates(lambda a, b: a >= b),
}
