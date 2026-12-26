"""Doors through a load balancer. The server behind it needs no public address and no way to the internet."""

from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

from cloudsentinel.answers import Answer, NotRead, Value, no, unknown, yes

from .addresses import EMPTY, INTERNET4, INTERNET6, Ranges, cidr, intersect, subtract, union
from .arrive import End, Way, balancer_addresses, lb_to_server
from .direct import GONE, STOPPED
from .entry import Entry, entry_gates
from .inside import groups_on, own_addresses
from .listener import listener_sources, names_group, protos, target_answer
from .net import Door, Gate, Net, Piece, Proto, cards_of

KIND = "load balancer"
_FAMILIES = {"dualstack": (4, 6), "dualstack-without-public-ipv4": (6,)}


def lb_doors(net: Net, server: str) -> list[Door]:
    state = net.instances[server]["State"]["Name"]
    if state in GONE:
        return []
    latent = state in STOPPED
    doors: list[Door] = []
    try:
        targets = list(_targets(net, server, latent))
    except NotRead as gap:
        return [_blind(server, gap, latent)]
    for group, target, card in targets:
        if isinstance(target, NotRead):
            doors.append(_blind(server, target, latent))
            continue
        end = End(server, card["SubnetId"], _address(card, target), groups_on(card))
        for way in lb_routes(net, server, latent, group, target):
            if isinstance(way, Door):
                doors.append(way)
            else:
                doors += _through(net, server, way, end, latent)
    return doors


def _blind(server: str, gap: NotRead, latent: bool, via: str = "") -> Door:
    """Nothing we read says that this way leads to the server. We only couldn't look."""
    why = unknown(gap.what, f"{gap.ask} was refused or not read", blind=True)
    return Door(KIND, server, via, (Gate(KIND, why),), latent=latent, via=via)


# ---- which balancers lead here


def _targets(net: Net, server: str, latent: bool) -> Iterator[tuple[Any, Any, Any]]:
    cards = cards_of(net, server)
    for group in net.target_groups.values():
        if group.get("TargetType") in ("lambda", "alb"):  # these never hold a server
            continue
        try:
            targets = list(group["Targets"])
        except NotRead as gap:
            yield group, gap, None
            continue
        for target in targets:
            try:
                if card := _card(net, server, cards, group, target):
                    yield group, target, card
            except NotRead as gap:  # the others may still lead here
                yield group, gap, None
    try:
        net.whole("target_groups")
    except NotRead as gap:
        yield None, gap, None


def _card(net: Net, server: str, cards: list[Any], group: Any, target: Any) -> Any:
    """By server ID: the first card. By address: the card with it, in the group's own network."""
    if target["Id"] == server:
        if not cards or cards[0]["Attachment"].get("DeviceIndex", 0) != 0:
            raise NotRead("its record", f"the first network card of {server}")
        return cards[0]
    try:
        wanted = cidr(target["Id"])
    except ValueError:  # the name of another server, a function, a balancer
        return None
    for card in cards:
        if group.get("VpcId", card["VpcId"]) == card["VpcId"] and intersect(wanted, _all_addresses(card)):
            return card
    net.whole("enis")
    return None


def _all_addresses(card: Any) -> Ranges:
    blocks = [p["Ipv4Prefix"] for p in card.get("Ipv4Prefixes", [])]
    blocks += [p["Ipv6Prefix"] for p in card.get("Ipv6Prefixes", [])]
    return union(*map(cidr, own_addresses(card) + blocks))


def _address(card: Any, target: Any) -> Ranges:
    try:
        return cidr(target["Id"])
    except ValueError:
        return cidr(card.get("PrivateIpAddress") or own_addresses(card)[0])


def lb_routes(net: Net, server: str, latent: bool, group: Any, target: Any) -> Iterator[Way | Door]:
    """Every listener that names this target group. A balancer we can't read is a door of its own, never a silence."""
    arn, linked = group["TargetGroupArn"], group.get("LoadBalancerArns")
    if linked is not None and not linked:
        return  # AWS says that no balancer uses this group
    try:
        for lb in net.load_balancers:
            if linked is not None and lb["LoadBalancerArn"] not in linked:
                continue
            if lb["Type"] == "gateway":
                continue  # it only passes traffic to appliances
            try:
                for listener in lb["Listeners"]:
                    if _may_name(listener, arn):
                        yield Way(lb, listener, group, target)
            except NotRead as gap:
                yield _blind(server, gap, latent, lb["LoadBalancerName"])
        net.whole("load_balancers")
    except NotRead as gap:
        yield _blind(server, gap, latent)


def _may_name(listener: Any, group: str) -> bool:
    try:
        return names_group(listener, group)
    except NotRead:
        return True  # `listener_sources` says what is missing


# ---- through one of them


def _through(net: Net, server: str, way: Way, end: End, latent: bool) -> list[Door]:
    others = way.group["Targets"]
    target = target_answer(net, way.group["TargetGroupArn"], way.target, others, stopped=latent)
    port = way.target["Port"]
    doors = []
    for proto in protos(way.listener):
        for family in _families(way.balancer):
            everyone = INTERNET4 if family == 4 else INTERNET6
            sides = _sides(net, way, proto, family, everyone, end)
            doors.append(_join(net, server, way, proto, port, sides, Gate("target", target), latent))
        doors += _behind_another(net, server, way, proto, end, Gate("target", target), latent)
    return doors


def _families(lb: Any) -> tuple[int, ...]:
    return _FAMILIES.get(lb.get("IpAddressType", "ipv4"), (4,))


@dataclass(frozen=True, slots=True)
class _Side:
    """One subnet of the balancer: its gates, who surely gets to the server, and who may."""

    gates: tuple[Gate, ...]
    sure: Ranges
    may: Ranges

    @property
    def value(self) -> Value:
        return min(g.answer.value for g in self.gates)


def _join(
    net: Net, server: str, way: Way, proto: Proto, port: int, sides: list[_Side], last: Gate, latent: bool
) -> Door:
    """One open subnet is enough. The door shows the gates of that one, and the sources of all that are as open."""
    best = max((s.value for s in sides), default=Value.DENIED)
    good = [s for s in sides if s.value == best]
    sure, may = union(*(s.sure for s in good)), union(*(s.may for s in sides if s.value is not Value.DENIED))
    shut = last.answer.value is Value.DENIED or best is Value.DENIED
    lb = way.balancer
    outside = way.listener["Port"]
    return Door(
        KIND,
        server,
        lb.get("DNSName", lb["LoadBalancerName"]),
        (*(good[0].gates if good else ()), last),
        (Piece(proto, port, port, sure),) if sure and not shut else (),
        (Piece(proto, port, port, more),) if (more := subtract(may, sure)) and not shut else (),
        latent,
        lb["LoadBalancerName"],
        (outside, outside),
    )


def _front(net: Net, lb: Any, family: int) -> Answer:
    name, arn = lb["LoadBalancerName"], lb["LoadBalancerArn"]
    if lb["Type"] not in ("application", "network"):
        return unknown(f"load balancer {name}", f"we don't know the type {lb['Type']}")
    if lb["Scheme"] != "internet-facing":
        return no(net.proof(f"{name} is internal", arn, "/Scheme"))
    if (state := _state(net, lb)).value is not Value.ALLOWED:
        return state
    if family == 6 and str(lb.get("Attributes", {}).get("ipv6.deny_all_igw_traffic")).lower() == "true":
        return no(net.proof(f"{name} drops IPv6 traffic from the internet", f"{arn} settings"))
    return yes(net.proof(f"{name} faces the internet", arn, "/Scheme"))


def _state(net: Net, lb: Any) -> Answer:
    name, code = lb["LoadBalancerName"], lb["State"]["Code"]
    if code in ("active", "active_impaired"):
        return yes()
    if code == "provisioning":
        return unknown(f"load balancer {name}", "it is being set up right now")
    return no(net.proof(f"{name} doesn't work, its state is {code}", lb["LoadBalancerArn"], "/State"))


def _sides(net: Net, way: Way, proto: Proto, family: int, everyone: Ranges, end: End) -> list[_Side]:
    try:
        front = _front(net, way.balancer, family)
    except NotRead as gap:
        front = unknown(gap.what, f"{gap.ask} was refused or not read")
    if front.value is Value.DENIED:
        return [_Side((Gate(KIND, front),), EMPTY, EMPTY)]
    sides = []
    for subnet in _subnets(way.balancer):
        entry = _entry(net, way.balancer, subnet, everyone, (proto, way.listener["Port"]))
        sure = union(*(p.sources for p in entry.ports))
        may = union(sure, *(p.sources for p in entry.maybe))
        first = (Gate(KIND, front), *entry.gates)
        sides.append(_onward(net, way, proto, subnet, everyone, end, _Side(first, sure, may)))
    return sides


def _entry(net: Net, lb: Any, subnet: str, everyone: Ranges, only: tuple[Proto, int]) -> Entry:
    groups = lb.get("SecurityGroups", [])
    needed = bool(groups) or lb["Type"] == "application"  # a network balancer without any lets everybody in
    return entry_gates(net, subnet, lb["VpcId"], groups, everyone, needed, only)


def _subnets(lb: Any) -> list[str]:
    return [z["SubnetId"] for z in lb["AvailabilityZones"]]


def _onward(net: Net, way: Way, proto: Proto, subnet: str, everyone: Ranges, end: End, side: _Side) -> _Side:
    """The listener, then the way to the target. Whoever is left at the end can connect."""
    listener = listener_sources(net, way.listener, way.group["TargetGroupArn"], everyone)
    try:
        arrives = lb_to_server(net, way, proto, subnet, everyone, end)
    except NotRead as gap:
        arrives = unknown(gap.what, f"{gap.ask} was refused or not read"), EMPTY, everyone
    gates, sure, may = side.gates, side.sure, side.may
    for name, (answer, surely, maybe) in (("listener", listener), (f"way to {end.name}", arrives)):
        gates = (*gates, Gate(name, answer))
        sure, may = intersect(sure, surely), intersect(may, maybe)
    if any(g.answer.value is Value.DENIED for g in gates) or sure:
        return _Side(gates, sure, may)
    name = way.balancer["LoadBalancerName"]
    if not may:
        why = "nobody gets through all of these gates: each lets in somebody else"
        together = no(net.proof(why, way.balancer["LoadBalancerArn"]))
        return _Side((*gates, Gate("all together", together)), EMPTY, EMPTY)
    if all(g.answer.value is Value.ALLOWED for g in gates):
        why = "some sources may get through all of these gates, none surely does"
        gates = (*gates, Gate("all together", unknown(f"who gets through {name}", why)))
    return _Side(gates, sure, may)


# ---- a public network balancer in front of an internal application balancer


def _behind_another(
    net: Net, server: str, inner: Way, proto: Proto, end: End, last: Gate, latent: bool
) -> list[Door]:
    lb = inner.balancer
    if lb["Type"] != "application" or proto != "tcp":
        return []
    doors: list[Door] = []
    groups = [g for g in net.target_groups.values() if g.get("TargetType") == "alb"]
    for group in groups:
        try:
            targets = [t for t in group["Targets"] if t["Id"] == lb["LoadBalancerArn"]]
        except NotRead as gap:
            doors.append(_blind(server, gap, latent, lb["LoadBalancerName"]))
            continue
        for target in targets:
            if target["Port"] != inner.listener["Port"]:
                continue
            for outer in lb_routes(net, server, latent, group, target):
                if isinstance(outer, Door):
                    doors.append(outer)
                else:
                    doors += _chained(net, server, outer, inner, end, last, latent)
    return doors


def _chained(net: Net, server: str, outer: Way, inner: Way, end: End, last: Gate, latent: bool) -> list[Door]:
    lb = inner.balancer
    name, groups = lb["LoadBalancerName"], tuple(lb.get("SecurityGroups", []))
    health = target_answer(
        net, outer.group["TargetGroupArn"], outer.target, outer.group["Targets"], stopped=False
    )
    works = Gate(f"{name} works", _state(net, lb))
    doors = []
    for family in _families(outer.balancer):
        everyone = INTERNET4 if family == 4 else INTERNET6
        sides = []
        for subnet in _subnets(lb):
            try:
                middle = End(name, subnet, balancer_addresses(net, lb, subnet), groups)
            except NotRead as gap:
                where = unknown(gap.what, f"{gap.ask} was refused or not read")
                sides.append(_Side((Gate(f"way to {name}", where),), EMPTY, everyone))
                continue
            for side in _sides(net, outer, "tcp", family, everyone, middle):
                if side.value is Value.DENIED:
                    sides.append(side)
                    continue
                here = _Side((*side.gates, Gate("target", health), works), side.sure, side.may)
                sides.append(_onward(net, inner, "tcp", subnet, everyone, end, here))
        door = _join(net, server, outer, "tcp", inner.target["Port"], sides, last, latent)
        doors.append(replace(door, via=f"{outer.balancer['LoadBalancerName']}, {name}"))
    return doors
