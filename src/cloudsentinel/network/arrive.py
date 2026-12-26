"""From a load balancer to its target: who arrives there, and does the target accept them?"""

from dataclasses import dataclass
from typing import Any

from cloudsentinel.answers import ANY, Answer, Proof, no, unknown, yes

from .addresses import EMPTY, Ranges, cidr, intersect, subtract, union
from .entry import find_groups
from .gates import sg_sources
from .inside import between, own_addresses
from .listener import Passed
from .net import Net, Proto

_ALWAYS_KEEP = ("UDP", "TCP_UDP", "QUIC", "TCP_QUIC")  # it can't be switched off for these


@dataclass(frozen=True, slots=True)
class Way:
    """One listener of a balancer that names a target group, and one target in it."""

    balancer: Any
    listener: Any
    group: Any
    target: Any


@dataclass(frozen=True, slots=True)
class End:
    """Where a balancer sends traffic: a card of the server, or another balancer in one of its subnets."""

    name: str
    subnet: str
    address: Ranges
    groups: tuple[str, ...]
    has_groups: bool = True  # a network balancer can have none, and then lets everybody in


def keeps_client(way: Way, client: int, target: int) -> bool:
    """Does the target see the real client's address? `client` and `target`: IPv4 or IPv6."""
    if way.balancer["Type"] != "network" or client != target:  # a changed IP version always hides the client
        return False
    kind = way.group.get("TargetType", "instance")
    if kind == "alb" or way.group.get("Protocol") in _ALWAYS_KEEP:
        return True
    written = way.group.get("Attributes", {}).get("preserve_client_ip.enabled")
    if written is not None:
        return str(written).lower() == "true"
    return bool(kind == "instance")


def balancer_addresses(net: Net, lb: Any, subnet: str) -> Ranges:
    """The balancer's own addresses in this subnet, else the whole subnet."""
    word = {"application": "app", "network": "net"}.get(lb["Type"], "")
    start = f"ELB {word}/{lb['LoadBalancerName']}/"
    cards = [
        c
        for c in net.enis.values()
        if str(c.get("Description", "")).startswith(start)
        and c["SubnetId"] == subnet
        and c["VpcId"] == lb["VpcId"]
    ]
    found = union(*(cidr(a) for c in cards for a in own_addresses(c)))
    if found:
        return found
    record = net.one("subnets", subnet)
    blocks = [record["CidrBlock"]] if "CidrBlock" in record else []
    return union(
        *map(cidr, blocks + [b["Ipv6CidrBlock"] for b in record.get("Ipv6CidrBlockAssociationSet", [])])
    )


def lb_to_server(net: Net, way: Way, proto: Proto, subnet: str, sources: Ranges, end: End) -> Passed:
    """No public address and no internet route is needed here. But the target must accept who arrives."""
    lb, port = way.balancer, way.target["Port"]
    family = end.address[0][0]
    keeps = keeps_client(way, sources[0][0], family)
    if keeps:
        arrive, who = sources, "the client's own address"
    else:
        arrive, who = (
            tuple(r for r in balancer_addresses(net, lb, subnet) if r[0] == family),
            lb["LoadBalancerName"],
        )
    accepted, unsure, proof = _accepted(net, lb, proto, port, arrive, end)
    whole, some = between(net, subnet, end.subnet, arrive, end.address, port, proto)
    sure, may = intersect(accepted, whole), intersect(arrive if unsure else accepted, some)
    place = end.groups[0] if end.groups else end.name
    if not may:
        refuses = "doesn't accept" if not (accepted or unsure) else "is behind a subnet filter that drops"
        return no(net.proof(f"{end.name} {refuses} {who} on {proto} {port}", place)), EMPTY, EMPTY
    ok = yes(*proof, net.proof(f"{end.name} accepts {who} on {proto} {port}", place))
    if keeps:  # each client for itself
        return (ok, sure, may) if sure else (_unsure(end, unsure), EMPTY, may)
    if not subtract(arrive, sure):  # all of the balancer's addresses get through
        return ok, sources, sources
    return _unsure(end, unsure), EMPTY, sources


def _unsure(end: End, unsure: list[Answer]) -> Answer:
    if unsure:
        return ANY(*unsure)
    return unknown("the balancer's exact address", f"{end.name} accepts only a part of its subnet")


def _accepted(
    net: Net, lb: Any, proto: Proto, port: int, arrive: Ranges, end: End
) -> tuple[Ranges, list[Answer], list[Proof]]:
    if not end.has_groups:
        return arrive, [], []
    groups, gaps = find_groups(net, end.groups)
    got, unread, rules = sg_sources(net, groups, proto, port, port, lb.get("SecurityGroups", []), arrive)
    why = "a security group names it, and its addresses were not read"
    gaps += [unknown(f"address list {name}", why) for name in sorted(set(unread))]
    proof = [net.proof(f"{g}, rule {n + 1}, lets it in", g, f"/IpPermissions/{n}") for g, n in rules]
    return intersect(got, arrive), gaps, proof
