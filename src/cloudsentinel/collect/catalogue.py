"""Reads `catalogue.yaml`: every AWS call the app can make. What isn't in it can't be sent."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path
from string import Formatter
from types import MappingProxyType
from typing import Any

import yaml

from cloudsentinel.collect.asks import GLOBAL, Ask

FILE = Path(__file__).with_name("catalogue.yaml")
BATCHES = {1, 2, 3, 4, 5, "fix", "optional", "later"}
PLACES = {"region", "global", "item"}
# Where the permission has another first half than the call
SIGNED_AS = {
    "elbv2": "elasticloadbalancing",
    "elb": "elasticloadbalancing",
    "s3control": "s3",
    "apigatewayv2": "apigateway",
}


@dataclass(frozen=True, slots=True)
class ListOf:
    """A list of things whose names can be used again after they were deleted.

    What we know about "acme-backups" only counts for the bucket that has this name today.
    """

    service: str
    operation: str
    rows: str
    name: str  # the field with the name
    born: str  # the field with the creation time
    param: str  # calls about one of the things have this parameter


@dataclass(frozen=True, slots=True)
class Call:
    service: str
    operation: str
    batch: int | str
    about: str
    page: str
    group: str = ""  # the heading in the file, and the line on "What we read"
    rows: tuple[str, ...] = ()
    size: int | None = None
    send: Mapping[str, Any] = field(default_factory=dict)
    takes: tuple[str, ...] = ()
    none: frozenset[str] = frozenset()
    permission: str | None = None  # None: anyone may do it
    where: str = "region"
    born: tuple[ListOf, ...] = ()
    lane: str | None = None

    @property
    def name(self) -> str:
        return f"{self.service}:{self.operation}"

    def ask(self, region: str, /, **params: str | list[str] | tuple[str, ...]) -> Ask:
        """The question, with exactly the parameters it takes. `region`: where the scan runs, or where the thing is."""
        if set(params) != set(self.takes):
            raise ValueError(f"{self.name} takes {list(self.takes)}, not {sorted(params)}")
        if empty := [k for k, v in params.items() if not v]:
            raise ValueError(f"{self.name}: {empty[0]} is empty. AWS would read that as 'everything'")
        # A bucket's name is unique in the world, so its replies count for every region of the account.
        everywhere = self.where == "global" or (self.where == "item" and self.service == "s3")
        return Ask.make(self.service, self.operation, GLOBAL if everywhere else region, **params)

    def words(self, ask: Ask) -> str:
        """What the screen says: "policy of acme-customers"."""
        return self.about.format(**{k: v if isinstance(v, str) else ", ".join(v) for k, v in ask.params})


@cache
def load() -> Mapping[str, Call]:
    return MappingProxyType(read(FILE.read_text()))


def call(service: str, operation: str) -> Call:
    found = load().get(f"{service}:{operation}")
    if found is None:
        raise KeyError(f"{service}:{operation} is not in the catalogue")
    return found


@cache
def lists() -> tuple[ListOf, ...]:
    """Every list that tells which names are still the same thing."""
    return tuple(one for c in load().values() for one in c.born)


def read(text: str) -> dict[str, Call]:
    """Checks the file while reading it. A typo must stop the app, not quietly change what we read."""
    calls: dict[str, Call] = {}
    for heading, group in yaml.safe_load(text).items():
        for name, fields in group.items():
            if name in calls:
                raise ValueError(f"{name} is in the catalogue twice")
            try:
                calls[name] = _call(name, heading, dict(fields))
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{name} in the catalogue: {error}") from error
    return calls


def _call(name: str, group: str, f: dict[str, Any]) -> Call:
    service, operation = name.split(":")
    may = f.pop("may", f"{SIGNED_AS.get(service, service)}:{operation}")
    rows = f.pop("rows", [])
    call = Call(
        service,
        operation,
        batch=f.pop("batch"),
        about=f.pop("about"),
        page=f.pop("page"),
        group=group,
        rows=(rows,) if isinstance(rows, str) else tuple(rows),
        size=f.pop("size", None),
        send=MappingProxyType(f.pop("send", {})),
        takes=tuple(f.pop("takes", [])),
        none=frozenset(f.pop("none", [])),
        permission=None if may == "-" else may,
        where=f.pop("where", "region"),
        born=tuple(ListOf(service, operation, *one) for one in f.pop("born", [])),
        lane=f.pop("lane", None),
    )
    if f:
        raise ValueError(f"unknown field {sorted(f)}")
    if call.batch not in BATCHES or call.where not in PLACES:
        raise ValueError(f"batch {call.batch} or where {call.where} doesn't exist")
    if both := set(call.send) & set(call.takes):
        raise ValueError(f"{both} is sent and taken")
    if unknown := {part for _, part, _, _ in Formatter().parse(call.about) if part} - set(call.takes):
        raise ValueError(f"'about' names {unknown}, which the call doesn't take")
    if lost := {one.rows for one in call.born} - set(call.rows):
        raise ValueError(f"'born' names the list {lost}, which isn't in 'rows'")
    return call
