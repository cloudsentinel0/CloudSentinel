"""Before there are rules: which things are there, and which names lead nowhere."""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from typing import Any, Literal

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.collect.asks import Ask
from cloudsentinel.collect.catalogue import call

SeenKind = Literal["network", "server", "load_balancer", "role", "bucket"]
IAM = ("iam", "GetAccountAuthorizationDetails")
MOST = 6  # of one kind. More panes in a column than that, and nobody reads them


@dataclass(frozen=True, slots=True)
class Seen:
    id: str
    kind: SeenKind
    name: str
    of: tuple[str, ...] = ()  # the things it belongs to


@dataclass(frozen=True, slots=True)
class Shown:
    """The map that grows while we read: servers, their roles, and the buckets those lead to."""

    things: tuple[Seen, ...]
    seen: dict[SeenKind, int]  # all there are, also what isn't on the map
    more: dict[SeenKind, int]  # belong on the map, and don't fit


def things_seen[K: Known](picture: Picture[K], leads: Iterable[tuple[str, str]] = ()) -> list[Seen]:
    """It says nothing about ways or risks. `leads`: role and bucket, both as ARN, for each one a role may open."""
    found = [Seen(v["VpcId"], "network", _name(v, "VpcId")) for v in picture.seen("ec2", "DescribeVpcs")]
    servers = [i for i in _servers(picture) if _alive(i)]
    found += [Seen(i["InstanceId"], "server", _name(i, "InstanceId"), _one(i.get("VpcId"))) for i in servers]
    found += [
        Seen(b["LoadBalancerArn"], "load_balancer", b["LoadBalancerName"], _one(b.get("VpcId")))
        for b in picture.seen("elbv2", "DescribeLoadBalancers")
    ]
    behind: dict[str, list[str]] = {}
    for i in servers:
        if "IamInstanceProfile" in i:
            behind.setdefault(i["IamInstanceProfile"]["Arn"], []).append(i["InstanceId"])
    opened_by: dict[str, list[str]] = {}
    for role, bucket in sorted(leads):
        opened_by.setdefault(bucket.rpartition(":")[2], []).append(role)
    found += [
        Seen(role["Arn"], "role", role["RoleName"], tuple(behind[profile["Arn"]]))
        for role in _roles(picture)
        for profile in role.get("InstanceProfileList", [])
        if profile["Arn"] in behind
    ]
    found += [
        Seen(b["Name"], "bucket", b["Name"], tuple(opened_by.get(b["Name"], ())))
        for b in picture.seen("s3", "ListBuckets")
    ]
    return found


def for_the_map(things: list[Seen]) -> Shown:
    """Picks along the connections, so that every line has both its ends. What leads far comes first."""

    def of_kind(kind: SeenKind) -> list[Seen]:
        return [t for t in things if t.kind == kind]

    buckets = [b for b in of_kind("bucket") if b.of]
    opens = {role for b in buckets for role in b.of}
    roles = [r for r in of_kind("role") if r.of]
    has_role = {server for r in roles for server in r.of}
    leads_far = {server for r in roles if r.id in opens for server in r.of}
    servers = _some(of_kind("server"), lambda s: (s.id not in leads_far, s.id not in has_role))
    some_roles = _some(_on(servers, roles), lambda r: r.id not in opens)
    some_buckets = _some(_on(some_roles, buckets), lambda _: False)
    shown = [*(replace(s, of=()) for s in servers), *some_roles, *some_buckets]
    seen: dict[SeenKind, int] = {}
    for thing in things:
        seen[thing.kind] = seen.get(thing.kind, 0) + 1
    left: dict[SeenKind, int] = {
        "server": len(of_kind("server")) - len(servers),
        "role": len(roles) - len(some_roles),
        "bucket": len(buckets) - len(some_buckets),
    }
    return Shown(tuple(shown), seen, {kind: n for kind, n in left.items() if n})


def _on(shown: list[Seen], things: list[Seen]) -> list[Seen]:
    ids = {s.id for s in shown}
    return [replace(t, of=of) for t in things if (of := tuple(o for o in t.of if o in ids))]


def _some(things: list[Seen], last: Callable[[Seen], Any]) -> list[Seen]:
    """The first few, and still in the order AWS gave them, so that nothing jumps when one more turns up."""
    chosen = {t.id for t in sorted(things, key=last)[:MOST]}
    return [t for t in things if t.id in chosen]


def _one(name: str | None) -> tuple[str, ...]:
    return (name,) if name else ()


def loose_ends[K: Known](picture: Picture[K], region: str) -> frozenset[Ask]:
    """Lists that don't hold something that another list names. It was probably made between the two calls.

    A list that was refused or cut is not here: reading it again changes nothing.
    """
    every_server = _servers(picture)
    servers = [i for i in every_server if _alive(i)]
    cards = picture.seen("ec2", "DescribeNetworkInterfaces")
    balancers = picture.seen("elbv2", "DescribeLoadBalancers")
    subnets = picture.seen("ec2", "DescribeSubnets")
    in_a_network = [*servers, *cards, *balancers, *subnets]
    named: dict[tuple[str, str], tuple[set[str], set[str]]] = {
        ("ec2", "DescribeSecurityGroups"): (
            {g["GroupId"] for s in servers for g in s.get("SecurityGroups", [])}
            | {g["GroupId"] for c in cards for g in c.get("Groups", [])}
            | {g for b in balancers for g in b.get("SecurityGroups", [])},
            {g["GroupId"] for g in picture.seen("ec2", "DescribeSecurityGroups")},
        ),
        ("ec2", "DescribeSubnets"): (
            {x["SubnetId"] for x in [*servers, *cards] if x.get("SubnetId")}
            | {z["SubnetId"] for b in balancers for z in b.get("AvailabilityZones", []) if z.get("SubnetId")},
            {s["SubnetId"] for s in subnets},
        ),
        ("ec2", "DescribeVpcs"): (
            {x["VpcId"] for x in in_a_network if x.get("VpcId")},
            {v["VpcId"] for v in picture.seen("ec2", "DescribeVpcs")},
        ),
        ("ec2", "DescribeNetworkInterfaces"): (
            {n["NetworkInterfaceId"] for s in servers for n in s.get("NetworkInterfaces", [])},
            {c["NetworkInterfaceId"] for c in cards},
        ),
        ("ec2", "DescribeInstances"): (
            {
                a["InstanceId"]
                for c in cards
                if (a := c.get("Attachment", {})).get("InstanceId") and _ours(c, a)
            },
            {s["InstanceId"] for s in every_server},
        ),
        IAM: (
            {s["IamInstanceProfile"]["Arn"] for s in servers if "IamInstanceProfile" in s},
            {p["Arn"] for r in _roles(picture) for p in r.get("InstanceProfileList", [])},
        ),
    }
    return frozenset(
        call(*where).ask(region)
        for where, (mentioned, listed) in named.items()
        if picture.complete(*where) and mentioned - listed
    )


def _ours(card: dict[str, Any], attachment: dict[str, Any]) -> bool:
    """A card can hang on something that AWS runs, or on a server of another account."""
    return bool(attachment.get("InstanceOwnerId") == card.get("OwnerId"))


def _alive(server: dict[str, Any]) -> bool:
    """AWS still lists a deleted server for about an hour."""
    return bool(server.get("State", {}).get("Name") != "terminated")


def _servers[K: Known](picture: Picture[K]) -> list[dict[str, Any]]:
    return [i for r in picture.seen("ec2", "DescribeInstances") for i in r["Instances"]]


def _roles[K: Known](picture: Picture[K]) -> list[dict[str, Any]]:
    return picture.seen(*IAM, "RoleDetailList")


def _name(thing: dict[str, Any], otherwise: str) -> str:
    names = [t["Value"] for t in thing.get("Tags", []) if t["Key"] == "Name" and t["Value"]]
    return str(names[0] if names else thing[otherwise])
