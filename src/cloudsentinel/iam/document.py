"""Reads a policy document into statements.

What we don't understand is never skipped: the statement stays, marked as `odd`, and counts as "unknown" wherever
it might matter. A skipped Allow would hide a path, a skipped Deny would invent one.
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

Effect = Literal["Allow", "Deny"]
SetWord = Literal["", "ForAllValues", "ForAnyValue"]

COMPARES = {
    *("StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"),
    *("StringLike", "StringNotLike", "NumericEquals", "NumericNotEquals", "NumericLessThan"),
    *("NumericLessThanEquals", "NumericGreaterThan", "NumericGreaterThanEquals", "DateEquals"),
    *("DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals"),
    *("Bool", "BinaryEquals", "IpAddress", "NotIpAddress", "ArnEquals", "ArnNotEquals", "ArnLike"),
    *("ArnNotLike", "Null"),
}
_ELEMENTS = {
    *("Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction"),
    *("Resource", "NotResource", "Condition"),
}
_VARIABLE = re.compile(r"\$\{([^}]*)\}")


@dataclass(frozen=True, slots=True)
class Principals:
    everyone: bool  # "*" or {"AWS": "*"}
    aws: tuple[str, ...]  # accounts, roles, users, sessions, IDs of deleted roles
    services: tuple[str, ...]
    federated: tuple[str, ...]  # identity providers
    canonical: tuple[str, ...]  # an old kind of account ID, only in bucket policies


@dataclass(frozen=True, slots=True)
class Condition:
    operator: str  # "StringEquals"
    of_set: SetWord
    if_exists: bool
    key: str  # as it was written
    values: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Statement:
    effect: Effect
    sid: str | None
    actions: tuple[str, ...]
    not_actions: tuple[str, ...]
    resources: tuple[str, ...]  # none of both: "this resource", as in trust policies
    not_resources: tuple[str, ...]
    principals: Principals | None
    not_principals: Principals | None
    conditions: tuple[Condition, ...]
    pointer: str
    number: int  # as a person counts: 1 is the first
    odd: str | None = None  # something we don't understand

    @property
    def keys(self) -> frozenset[str]:
        """Every condition key it looks at, also those in ${...}, in small letters."""
        texts = [*self.resources, *self.not_resources, *(v for c in self.conditions for v in c.values)]
        inside = [name.partition(",")[0].strip() for t in texts for name in _VARIABLE.findall(t)]
        return frozenset(k.lower() for k in [*(c.key for c in self.conditions), *inside])


@dataclass(frozen=True, slots=True)
class Policy:
    name: str  # "role policy 'app'"
    ask: str  # the reply it stands in
    variables: bool  # ${...} is only a variable in version 2012-10-17
    statements: tuple[Statement, ...]


class _Odd(Exception):
    pass


def parse(
    raw: str | Mapping[str, Any], name: str, ask: str, at: str = "", *, identity: bool = False
) -> Policy:
    """`at` is where the document stands in the reply. `identity`: only there may an ARN be cut short."""
    try:
        document = _document(raw)
        listed = document.get("Statement")
        found = _list(listed)
        variables = document.get("Version") == "2012-10-17"
        if listed is None:
            raise _Odd("it has no statements")
    except _Odd as odd:
        return Policy(name, ask, False, _anything(at, 1, str(odd)))
    statements = [
        one
        for i, raw_one in enumerate(found)
        for one in _statement(
            raw_one, f"{at}/Statement/{i}" if isinstance(listed, list) else f"{at}/Statement", i + 1, identity
        )
    ]
    return Policy(name, ask, variables, tuple(statements))


def _document(raw: str | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw, object_pairs_hook=_no_twins)
        except ValueError:
            raise _Odd("it isn't valid JSON") from None
    if not isinstance(raw, Mapping):
        raise _Odd("it isn't a policy")
    return raw


def _no_twins(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Python keeps the last of two equal names, without a word. We don't know which one AWS keeps."""
    if len(dict(pairs)) != len(pairs):
        raise _Odd("a name stands in it twice")
    return dict(pairs)


def _anything(pointer: str, number: int, odd: str) -> tuple[Statement, ...]:
    """Stands for a statement we can't read: it may allow or deny anything."""
    everyone = Principals(True, (), (), (), ())
    return tuple(
        Statement(effect, None, ("*",), (), ("*",), (), everyone, None, (), pointer, number, odd)
        for effect in ("Allow", "Deny")
    )


def _statement(raw: object, pointer: str, number: int, identity: bool) -> tuple[Statement, ...]:
    if not isinstance(raw, Mapping):
        return _anything(pointer, number, "it isn't a statement")
    effect = raw.get("Effect")
    if effect != "Allow" and effect != "Deny":
        return _anything(pointer, number, "it neither allows nor denies")
    if unheard := sorted(set(raw) - _ELEMENTS):
        return _anything(pointer, number, f"we don't know its part {unheard[0]!r}")
    try:
        actions, not_actions = _texts(raw.get("Action")), _texts(raw.get("NotAction"))
        if bool(actions) == bool(not_actions):
            raise _Odd("it names no action")
        resources, not_resources = _texts(raw.get("Resource")), _texts(raw.get("NotResource"))
        if resources and not_resources:
            raise _Odd("it has Resource and NotResource")
        if not resources and not not_resources and (identity or {"Resource", "NotResource"} & set(raw)):
            raise _Odd("it names no resource")
        whom, not_whom = _principals(raw.get("Principal")), _principals(raw.get("NotPrincipal"))
    except _Odd as odd:
        return _anything(pointer, number, str(odd))
    conditions, strange = _conditions(raw.get("Condition"))
    whole = _whole if identity else tuple
    sid = raw.get("Sid")
    return (
        Statement(
            effect="Allow" if effect == "Allow" else "Deny",
            sid=sid if isinstance(sid, str) and sid else None,
            actions=actions,
            not_actions=not_actions,
            resources=whole(resources),
            not_resources=whole(not_resources),
            principals=whom,
            not_principals=not_whom,
            conditions=conditions,
            pointer=pointer,
            number=number,
            odd=strange,
        ),
    )


def _whole(arns: tuple[str, ...]) -> tuple[str, ...]:
    """ "arn:aws:sqs" means "arn:aws:sqs:*:*:*"."""
    return tuple(a + ":*" * (5 - a.count(":")) if a.startswith("arn:") else a for a in arns)


def _principals(raw: object) -> Principals | None:
    if raw is None:
        return None
    if raw == "*":
        return Principals(True, (), (), (), ())
    if not isinstance(raw, Mapping):
        raise _Odd("we don't understand whom it names")
    if set(raw) - {"AWS", "Service", "Federated", "CanonicalUser"}:
        raise _Odd("it names a kind of caller that we don't know")
    aws = _texts(raw.get("AWS"))
    return Principals(
        everyone="*" in aws,
        aws=tuple(a for a in aws if a != "*"),
        services=_texts(raw.get("Service")),
        federated=_texts(raw.get("Federated")),
        canonical=_texts(raw.get("CanonicalUser")),
    )


def _conditions(raw: object) -> tuple[tuple[Condition, ...], str | None]:
    """The conditions we understand, and what we don't. The first still count: one that is false settles it."""
    if raw is None:
        return (), None
    if not isinstance(raw, Mapping):
        return (), "we don't understand its condition"
    out: list[Condition] = []
    strange: str | None = None
    for written, keys in raw.items():
        word, _, rest = str(written).rpartition(":")
        name = rest.removesuffix("IfExists")
        if (
            word not in ("", "ForAllValues", "ForAnyValue")
            or name not in COMPARES
            or not isinstance(keys, Mapping)
        ):
            strange = f"we don't know the comparison {written!r}"
            continue
        of_set: SetWord = "ForAllValues" if word == "ForAllValues" else "ForAnyValue" if word else ""
        for key, values in keys.items():
            try:
                out.append(Condition(name, of_set, rest != name, str(key), _texts(values)))
            except _Odd as odd:
                strange = str(odd)
    return tuple(out), strange


def _list(raw: object) -> list[Any]:
    return [] if raw is None else raw if isinstance(raw, list) else [raw]


def _texts(raw: object) -> tuple[str, ...]:
    """One value or a list. JSON's true and 5 count as "true" and "5"."""
    out: list[str] = []
    for one in _list(raw):
        if isinstance(one, bool):
            out.append("true" if one else "false")
        elif isinstance(one, str | int | float):
            out.append(str(one))
        else:
            raise _Odd("a value in it is no text")
    return tuple(out)
