"""One account in which an attack step works, and for each of its needs one where only that need is missing.

@case(step, start, gives)
def _(): yield near("can", change)
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from pictures import picture
from variants import (
    ACCOUNT,
    BACKUPS,
    CUSTOMERS,
    OPS,
    ROLE,
    SERVER,
    Change,
    Copy,
    block_public,
    internet_block,
    lab,
    open_ports,
    port,
    second_role,
    without_bucket,
)

from cloudsentinel.analyse import steps
from cloudsentinel.collect.asks import Ask
from cloudsentinel.engine.discover import Found, discover
from cloudsentinel.engine.rules import Fact
from cloudsentinel.knowledge.questions import Look
from cloudsentinel.settings import Settings


def _nothing(_: Copy) -> None:
    pass


@dataclass(frozen=True)
class Near:
    need: str  # the one that is false here
    change: Change = _nothing
    start: Fact | None = None  # the attacker has something else


@dataclass(frozen=True)
class Working:
    step: str
    start: Fact
    gives: Fact
    near: tuple[Near, ...]
    change: Change = _nothing


def fact(name: str, thing: str) -> Fact:
    return Fact(name, (thing,))


def near(need: str, change: Change = _nothing, start: Fact | None = None) -> Near:
    return Near(need, change, start)


WORKING: list[Working] = []


def case(step: str, start: Fact, gives: Fact) -> Callable[[Callable[[], Iterator[Near]]], None]:
    def add(nears: Callable[[], Iterator[Near]]) -> None:
        WORKING.append(Working(step, start, gives, tuple(nears())))

    return add


def run(step: str, start: Fact, account: Copy) -> tuple[Look, Found]:
    """Only this one step, with this one fact in hand."""
    rule = next(r for r in steps().rules if r.id == step)
    look = Look(picture(*account.replies.values()), ACCOUNT, Settings())
    return look, discover([rule], look, [start], note_blocked=True)


def is_sure(found: Found, gives: Fact) -> bool:
    return any(s.fact == gives and not s.missing for s in found.steps)


def replies_behind(look: Look, found: Found, gives: Fact) -> set[Ask]:
    made = [s for s in found.steps if s.fact == gives]
    return {a for s in made for n, _ in s.checks for a in look.rests_on(n.name, n.filled(s.env))}


# ---- batch 1


def bucket(name: str) -> str:
    return f"arn:aws:s3:::{name}"


INTERNET, ANYONE = fact("outside", "internet"), fact("outside", "anyone")


@case("NET-FOOTHOLD", INTERNET, fact("runs_code", SERVER))
def _() -> Iterator[Near]:
    yield near("outside", start=ANYONE)
    yield near("reaches", open_ports())
    yield near("reaches", internet_block())
    yield near("reaches", open_ports(port(22, "10.9.9.9/32")))
    yield near("reaches", lambda a: a.server.update(State={"Code": 80, "Name": "stopped"}))


OTHER_SERVER = SERVER.replace("60001", "60002")


@case("EC2-ROLE-CREDENTIALS", fact("runs_code", SERVER), fact("holds", ROLE))
def _() -> Iterator[Near]:
    yield near("runs_code", start=fact("runs_code", OTHER_SERVER))
    yield near("server_role", lambda a: a.server.pop("IamInstanceProfile"))
    yield near("metadata_on", lambda a: a.server["MetadataOptions"].update(HttpEndpoint="disabled"))


def weak_role(a: Copy) -> None:
    second_role()(a)
    a.iam["RoleDetailList"][-1]["RolePolicyList"] = []


@case("S3-READ", fact("holds", ROLE), fact("reads", bucket(CUSTOMERS)))
def _() -> Iterator[Near]:
    yield near("holds", weak_role, start=fact("holds", OPS))
    yield near("can", without_bucket(CUSTOMERS))


@case("S3-PUBLIC-READ", INTERNET, fact("reads", bucket(BACKUPS)))
def _() -> Iterator[Near]:
    yield near("outside", start=ANYONE)
    yield near("anyone_can", block_public(BACKUPS))
    yield near("anyone_can", lambda a: a.put("s3", "GetBucketPolicy", None, Bucket=BACKUPS))


def account_of(one: Working, near_miss: Near | None = None) -> tuple[Copy, Fact]:
    account = lab(one.change)
    if near_miss:
        near_miss.change(account)
    return account, (near_miss and near_miss.start) or one.start


def ids(value: object) -> str:
    return value.step if isinstance(value, Working) else getattr(value, "need", "")
