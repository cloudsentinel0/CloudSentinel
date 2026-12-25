"""How far does a scan follow connections? As far as somebody asks.

Look at what we have, read what was missing, look again. When nobody asks for anything new, the scan is done.
So there is no list of "connected services" and no fixed depth.
"""

import re
from collections.abc import Callable, Iterable
from threading import Event

from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import call, lists
from cloudsentinel.collect.progress import Progress, Round

# What a service shows on its own page. It is read completely, even if no rule asks for it.
FIRST = {
    "ec2": (
        "organizations:DescribeOrganization",
        "ec2:DescribeVpcBlockPublicAccessOptions",
        "ec2:DescribeVpcBlockPublicAccessExclusions",
        "ec2:GetManagedResourceVisibility",
        "iam:GetAccountAuthorizationDetails",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupVpcAssociations",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeRouteTables",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeManagedPrefixLists",
        "elbv2:DescribeLoadBalancers",
        "elbv2:DescribeTargetGroups",
        "s3:ListBuckets",
    )
}
# Services on the page of the chosen one. Settings that allow older facts never count for these.
OWN = {"ec2": {"ec2", "elbv2", "elb"}}

SHOWN = "What this service shows on its own page"
LED_TO = "What the last round led to"

NOT_THERE = re.compile(
    "NoSuch|NotFound"
)  # NoSuchBucket, InvalidInstanceID.NotFound, ResourceNotFoundException

LIMITS = {
    "DescribeOrganization",
    "ListParents",
    "ListPoliciesForTarget",
    "DescribePolicy",
    "DescribeVpcBlockPublicAccessOptions",
    "DescribeVpcBlockPublicAccessExclusions",
    "GetManagedResourceVisibility",
}


def first_list(service: str, region: str) -> list[Ask]:
    return [call(*name.split(":")).ask(region) for name in FIRST[service]]


def where_listed(reply: Reply, region: str) -> Ask | None:
    """AWS says that the thing we asked about doesn't exist (any more): the list that will show whether it's true."""
    if reply.status is not Status.FAILED or not NOT_THERE.search(reply.error_code or ""):
        return None
    params = {name for name, _ in reply.ask.params}
    for one in lists():
        if one.service == reply.ask.service and one.param in params:
            return call(one.service, one.operation).ask(region)
    return call("ec2", "DescribeInstances").ask(region) if "InstanceId" in params else None


def in_order(asks: Iterable[Ask]) -> list[Ask]:
    """The most useful half first, in case somebody stops: account-wide limits, IAM, whole lists, single things."""

    def rank(ask: Ask) -> tuple[int, str]:
        if ask.operation in LIMITS:
            return 0, str(ask)
        if ask.service == "iam":
            return 1, str(ask)
        return (3 if ask.params else 2), str(ask)

    return sorted(asks, key=rank)


class Follower:
    def __init__(
        self,
        look: Callable[[], Iterable[Ask]],
        read: Callable[[list[Ask]], None],
        *,
        limit: int,
        stop: Event,
        progress: Progress,
    ) -> None:
        """`look` gives what is still wanted. `limit` is a safety stop and not a depth."""
        self._look = look
        self._read = read
        self._limit = limit
        self._stop = stop
        self._progress = progress
        self._tried: set[Ask] = set()
        self.rounds = 0
        self.hit_limit = False

    def go(self, asks: Iterable[Ask], why: str) -> None:
        """Until nobody wants anything new. Each ask is made once, so a refused one can't keep us going."""
        while (new := in_order(set(asks) - self._tried)) and not self._stop.is_set():
            if self.rounds >= self._limit:
                self.hit_limit = True
                return
            self.rounds += 1
            self._progress(Round(number=self.rounds, calls=len(new), why=why))
            self._tried |= set(new)
            self._read(new)
            asks, why = self._look(), LED_TO
