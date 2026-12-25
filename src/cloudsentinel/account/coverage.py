"""What was read, what wasn't, and why. Nothing we missed may look like "nothing there"."""

import re
from collections import defaultdict
from collections.abc import Iterable, Sequence
from functools import cache
from typing import Protocol

from pydantic import BaseModel

from cloudsentinel.collect.asks import COMPLETE, Ask, Status
from cloudsentinel.collect.catalogue import Call, call, load
from cloudsentinel.collect.refusals import advice, refused_by

MOST_NAMED = 8  # kinds of settings in one line
THINGS = {  # what the first parameter of a call names
    "ChildId": "account or folder",
    "TargetId": "account or folder",
    "PolicyId": "limit",
    "PrefixListId": "address list",
    "FirewallArn": "firewall",
    "FirewallPolicyArn": "firewall policy",
    "policyIdentifier": "firewall policy",
    "RuleGroupArn": "rule group",
    "TransitGatewayRouteTableId": "route table",
    "LoadBalancerArn": "load balancer",
    "ListenerArn": "listener",
    "TargetGroupArn": "target group",
    "targetGroupIdentifier": "target group",
    "VpcOriginId": "origin",
    "Id": "CloudFront site",
    "AcceleratorArn": "accelerator",
    "ServiceId": "endpoint service",
    "InstanceProfileName": "instance profile",
    "RoleName": "role",
    "UserName": "user",
    "PolicyArn": "policy",
    "Bucket": "bucket",
    "Name": "access point",
    "SecretId": "secret",
    "KeyId": "key",
    "FunctionName": "function",
    "ResourceArn": "thing",
    "PhysicalResourceId": "thing",
    "DBSnapshotIdentifier": "database copy",
    "DBClusterSnapshotIdentifier": "database copy",
    "TableName": "table",
    "SnapshotId": "disk copy",
    "ImageId": "image",
    "InstanceId": "server",
    "LaunchTemplateId": "launch template",
}
MANY = {"policy": "policies", "database copy": "database copies", "disk copy": "disk copies"}
MANY |= {"account or folder": "accounts or folders", "firewall policy": "firewall policies"}
PROMISES = {
    "S3 buckets": "No file was opened or listed.",
    "Secrets and parameters": "Never the values.",
}


class Answer(Protocol):
    """`store.replies.Answer` is one."""

    @property
    def ask(self) -> Ask: ...
    @property
    def status(self) -> Status: ...
    @property
    def error_code(self) -> str | None: ...
    @property
    def error_text(self) -> str | None: ...


class CallLine(BaseModel):
    group: str
    say: str
    answered: int
    missed: int


class Gap(BaseModel):
    what: str
    refused: bool  # False: no answer, or only half of one
    count: int  # how many settings of this kind
    cause: str
    permission: str | None  # what to add, when that helps


class Coverage(BaseModel):
    """What a gap means for the result comes in step 17, together with the regions and services we didn't look at."""

    calls: list[CallLine]
    not_read: list[Gap]
    missing_permissions: list[str]


def coverage(answers: Iterable[Answer]) -> Coverage:
    in_group: dict[str, list[Answer]] = defaultdict(list)
    for answer in sorted(answers, key=lambda a: _place(a.ask)):
        in_group[_call(answer.ask).group].append(answer)
    gaps = _gaps([a for group in in_group.values() for a in group if a.status not in COMPLETE])
    return Coverage(
        calls=[_line(group, inside) for group, inside in in_group.items()],
        not_read=gaps,
        missing_permissions=sorted({gap.permission for gap in gaps if gap.permission}),
    )


def _line(group: str, inside: Sequence[Answer]) -> CallLine:
    came = [a.ask for a in inside if a.status in COMPLETE]
    return CallLine(
        group=group,
        say=f"{_capital(_kinds(came))}. {PROMISES.get(group, '')}".strip() if came else "Nothing came back.",
        answered=len(came),
        missed=len(inside) - len(came),
    )


def _kinds(asks: Iterable[Ask]) -> str:
    """ "Names of all buckets, settings of 11 buckets": lists first, then how many things we asked more about."""
    lists: dict[str, None] = {}
    named: dict[str, set[object]] = defaultdict(set)
    for ask in asks:
        made = _call(ask)
        if about := named_in(made):
            named[THINGS[about]].add(dict(ask.params)[about])
        else:
            lists[made.words(ask)] = None
    return ", ".join(
        [*_first(list(lists)), *(f"settings of {_many(len(all_), n)}" for n, all_ in named.items())]
    )


def named_in(made: Call) -> str | None:
    """The parameter with the name of a single thing. None: the call is about the whole account or region."""
    return next((p for p in made.takes if "{" + p + "}" in made.about), None)


def _first(kinds: list[str]) -> list[str]:
    if len(kinds) <= MOST_NAMED + 1:
        return kinds
    return [*kinds[:MOST_NAMED], f"{len(kinds) - MOST_NAMED} more kinds"]


def _many(n: int, thing: str) -> str:
    return f"{n:,} {thing if n == 1 else MANY.get(thing, thing + 's')}"


def _gaps(missed: Iterable[Answer]) -> list[Gap]:
    """Refused for the same reason is one gap: 300 buckets need one permission, not 300 lines."""
    alike: dict[tuple[str, str], list[Answer]] = defaultdict(list)
    for a in missed:
        why = advice(a.status, a.error_text, _call(a.ask)) or f"AWS answered with an error: {a.error_code}."
        alike[_call(a.ask).name, why].append(a)
    return [_gap(why, same) for (_, why), same in alike.items()]


def _gap(why: str, same: Sequence[Answer]) -> Gap:
    one = same[0]
    refused = one.status is Status.DENIED
    helps = refused and refused_by(one.error_text) is None
    return Gap(
        what=_capital(_words([a.ask for a in same])),
        refused=refused,
        count=len(same),
        cause=why,
        permission=_call(one.ask).permission if helps else None,
    )


def _words(asks: Sequence[Ask]) -> str:
    """An ARN without its long beginning: "ports of loadbalancer/app/acme/50dc"."""
    first = re.sub(r"\barn:[^:\s]*:[^:\s]*:[^:\s]*:[^:\s]*:", "", _call(asks[0]).words(asks[0]))
    return first if len(asks) == 1 else f"{first} and {len(asks) - 1:,} more"


def _call(ask: Ask) -> Call:
    return call(ask.service, ask.operation)


def _place(ask: Ask) -> tuple[int, str]:
    """As in the catalogue, so the page always has the same order."""
    return _order()[_call(ask).name], str(ask)


@cache
def _order() -> dict[str, int]:
    return {name: at for at, name in enumerate(load())}


def _capital(text: str) -> str:
    return text[:1].upper() + text[1:]
