"""Before there are rules: which things are there, and which names lead nowhere."""

from dataclasses import dataclass
from typing import Any, Literal

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.collect.asks import Ask
from cloudsentinel.collect.catalogue import call

SeenKind = Literal["network", "server", "load_balancer", "role", "bucket"]
IAM = ("iam", "GetAccountAuthorizationDetails")


@dataclass(frozen=True, slots=True)
class Seen:
    id: str
    kind: SeenKind
    name: str
    of: str | None = None  # the thing it belongs to


def things_seen[K: Known](picture: Picture[K]) -> list[Seen]:
    """For the map that grows while we read. It says nothing about ways or risks."""
    found = [Seen(v["VpcId"], "network", _name(v, "VpcId")) for v in picture.seen("ec2", "DescribeVpcs")]
    servers = [i for i in _servers(picture) if _alive(i)]
    found += [Seen(i["InstanceId"], "server", _name(i, "InstanceId"), i.get("VpcId")) for i in servers]
    found += [
        Seen(b["LoadBalancerArn"], "load_balancer", b["LoadBalancerName"], b.get("VpcId"))
        for b in picture.seen("elbv2", "DescribeLoadBalancers")
    ]
    behind = {
        i["IamInstanceProfile"]["Arn"]: i["InstanceId"]
        for i in reversed(servers)
        if "IamInstanceProfile" in i
    }
    found += [
        Seen(role["Arn"], "role", role["RoleName"], behind[profile["Arn"]])
        for role in _roles(picture)
        for profile in role.get("InstanceProfileList", [])
        if profile["Arn"] in behind
    ]
    found += [Seen(b["Name"], "bucket", b["Name"]) for b in picture.seen("s3", "ListBuckets")]
    return found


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
