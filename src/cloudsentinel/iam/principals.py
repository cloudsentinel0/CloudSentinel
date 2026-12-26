"""Whom does a statement name? In one account the way it names the caller decides what else must say yes.

The caller is a session, not the role behind it. A policy that names the session, the user or everybody reaches the
caller directly. One that names the role reaches it through the role, so the role's limits count. One that names
the account only says "ask that account's own policies".
"""

from enum import StrEnum

from cloudsentinel.answers import ANY, NOT, Answer, no, unknown, yes

from .document import Principals, Statement
from .request import Caller


class Grant(StrEnum):
    DIRECT = "direct"
    ROLE = "role"
    ACCOUNT = "account"


ANYHOW = frozenset(Grant)
DIRECT = frozenset({Grant.DIRECT})


def names(statement: Statement, caller: Caller, how: frozenset[Grant], *, bounded: bool = False) -> Answer:
    """Does it name the caller in one of these ways? `bounded`: only for a Deny, the caller has a boundary."""
    if statement.not_principals is not None:
        if bounded:
            return yes()  # AWS: this hits everybody with a boundary, also those it wants to spare
        return NOT(_spared(statement.not_principals, caller)) if Grant.DIRECT in how else no()
    if statement.principals is None:
        return no()
    return _among(statement.principals, caller, how)


def _spared(named: Principals, caller: Caller) -> Answer:
    """AWS asks for the account and the role or user, or it may still hit. With only one of them we can't tell."""
    if named.everyone:
        return yes()
    itself = _among(named, caller, frozenset({Grant.DIRECT, Grant.ROLE}))
    account = _among(named, caller, frozenset({Grant.ACCOUNT}))
    if itself.value == account.value:
        return itself
    return unknown("a statement with NotPrincipal", "it names only the account or only the caller, not both")


def _among(named: Principals, caller: Caller, how: frozenset[Grant]) -> Answer:
    if named.everyone and Grant.DIRECT in how:
        return yes()
    if caller.kind == "anonymous":
        return no()
    canonical = [unknown("a policy", "it names an account by its canonical ID")] if named.canonical else []
    return ANY(*(named_as(name, caller, how) for name in named.aws), *canonical)


def named_as(name: str, caller: Caller, how: frozenset[Grant]) -> Answer:
    if name.startswith(("AROA", "AIDA")):
        # What is left in a policy when a role or user was deleted. A new one with the same name isn't meant
        way = Grant.ROLE if name.startswith("AROA") else Grant.DIRECT
        if way not in how or caller.kind == "outsider":
            return no()
        return _known(caller.id, name, "the caller's unique ID")
    account = name if name.isdecimal() else name.split(":")[4] if name.count(":") >= 5 else ""
    if not account or account != caller.account:
        return no()
    if caller.kind == "outsider":  # they can make a role of any name in their own account
        return yes() if Grant.DIRECT in how else no()
    if name.isdecimal() or name.endswith(":root"):
        return yes() if Grant.ACCOUNT in how else no()
    if ":assumed-role/" in name:
        role, _, session = name.partition(":assumed-role/")[2].partition("/")
        if Grant.DIRECT not in how or caller.kind != "role" or role != caller.arn.rpartition("/")[2]:
            return no()
        mine = caller.session_arn
        return _known(mine and mine.rpartition("/")[2], session, "the name of the caller's session")
    way = Grant.ROLE if caller.kind == "role" else Grant.DIRECT
    return yes() if name == caller.arn and way in how else no()


def _known(mine: str | None, theirs: str, what: str) -> Answer:
    if mine is None:
        return unknown(what, "we don't know it")
    return yes() if mine == theirs else no()
