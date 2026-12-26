"""Made-up accounts for the engine: a table of questions with their answers."""

import random
from collections.abc import Iterable, Mapping
from typing import Any

from cloudsentinel.answers import Answer, Missing, no, unknown, yes
from cloudsentinel.engine.rules import Args, Fact, Open, Options, Rule

Table = Mapping[str, Mapping[Args, Answer]]
INTERNET = Fact("outside", ("internet",))
YES, NO = yes(), no()


def gap(what: str, *, blind: bool = False, everywhere: bool = False) -> Answer:
    return unknown(
        what, "refused", blind=blind, scope="account" if everywhere else "step", settle_by=f"read {what}"
    )


class TableLook:
    """What isn't in the table is a no. `dice`: lists everything in a random order."""

    def __init__(
        self,
        table: Table,
        *,
        not_read: Mapping[str, Missing] | None = None,
        dice: random.Random | None = None,
    ) -> None:
        self.table, self.not_read, self.dice = table, not_read or {}, dice
        self.asked: list[tuple[str, Args]] = []

    def options(self, name: str, args: Open) -> Options:
        rows = [r for r in self.table[name] if all(a in (None, b) for a, b in zip(args, r, strict=True))]
        if self.dice:
            self.dice.shuffle(rows)
        gone = self.not_read.get(name)
        return Options(tuple(rows), (gone,) if gone else ())

    def ask(self, name: str, args: Args) -> Answer:
        self.asked.append((name, args))
        return self.table[name].get(args, NO)


def rule(name: str, needs: str, gives: str, **more: Any) -> Rule:
    """`needs`: the needs, with a semicolon between them."""
    return Rule.read({"id": name, "needs": needs.split(";"), "gives": gives, **more})


RULES = [
    rule("ENTER", "outside(E); reaches(E, I)", "runs_code(I)", assumes="a login on {I}"),
    rule("SERVER-ROLE", "runs_code(I); carries(I, R)", "holds(R)"),
    rule("SWITCH", "holds(X); may_switch(X, R)", "holds(R)", who="X"),
    rule("CHANGE-CODE", "holds(X); may_change(X, F); runs_as(F, R)", "holds(R)", who="X", destructive=True),
    rule("LOGIN", "holds(X); runs_code(I); may_login(X, D); way_to(I, D)", "reads(D)", who="X"),
    rule("READ", "holds(X); may_read(X, B)", "reads(B)", who="X"),
]
NAMES = ("reaches", "carries", "may_switch", "may_change", "runs_as", "may_login", "way_to", "may_read")


def table(**rows: Mapping[Args, Answer]) -> dict[str, Mapping[Args, Answer]]:
    return {name: rows.get(name, {}) for name in (*NAMES, *rows)}


def random_table(dice: random.Random) -> dict[str, dict[Args, Answer]]:
    """Two servers, three roles, three functions, two buckets, and random answers between them."""
    servers, roles, functions, stores = ("s1", "s2"), ("r1", "r2", "r3"), ("f1", "f2", "f3"), ("b1", "b2")

    def rows(share: float, *kinds: Iterable[str]) -> dict[Args, Answer]:
        every: list[Args] = [()]
        for kind in kinds:
            every = [(*done, x) for done in every for x in kind]
        return {
            args: dice.choice([YES, YES, gap("/".join(args)), NO, gap("/".join(args), blind=True)])
            for args in every
            if dice.random() < share
        }

    return {
        "reaches": rows(0.6, ("internet",), servers),
        "carries": rows(0.4, servers, roles),
        "may_switch": rows(0.25, roles, roles),
        "may_change": rows(0.4, roles, functions),
        "runs_as": rows(0.4, functions, roles),
        "may_login": rows(0.3, roles, stores),
        "way_to": rows(0.5, servers, stores),
        "may_read": rows(0.3, roles, stores),
    }
