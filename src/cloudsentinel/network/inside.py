"""Inside one network: can this server open a connection to another server, or to a database?"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from cloudsentinel.answers import ALL, ANY, Answer, NotRead, Proof, Value, guarded, no, unknown, yes

from .addresses import EMPTY, Ranges, cidr, describe, intersect, subtract, union
from .entry import find_groups, readable
from .gates import nacl_pass, sg_sources
from .net import Net, Proto, cards_of, main_or_own_table, nacl_of, port_edges, routes


def part(passes: Ranges, possible: Ranges, passed: Proof, shut: Proof, doubt: str) -> Answer:
    """Often we know a range and not the exact address. Then only the whole range is a yes, and none of it a no."""
    if passes and not subtract(possible, passes):
        return yes(passed)
    if not intersect(passes, possible):
        return no(shut)
    return unknown(
        doubt, f"only {describe(intersect(passes, possible))} gets through, and we know the range only"
    )


# ---- subnet filters


def between(
    net: Net,
    start: str,
    end: str,
    from_ips: Ranges,
    to_ips: Ranges,
    port: int,
    proto: Proto,
    always: bool = False,
) -> tuple[Ranges, Ranges]:
    """Which of `from_ips` get through to all of `to_ips`, and which to some of them. One port for replies is enough."""
    if start == end and not always:  # filters act at the border of a subnet
        return from_ips, from_ips
    a, b = readable(nacl_of(net, start)), readable(nacl_of(net, end))
    reached, _ = nacl_pass(a, True, proto, port, port, to_ips)
    entered, _ = nacl_pass(b, False, proto, port, port, from_ips)
    whole, some = EMPTY, EMPTY
    for low, high in port_edges([], a, b):
        answered, _ = nacl_pass(b, True, proto, low, high, entered)
        home, _ = nacl_pass(a, False, proto, low, high, reached)
        if home:
            some = union(some, answered)
        if home == to_ips:
            whole = union(whole, answered)
    return whole, some


def nacl_between(
    net: Net,
    start: str,
    end: str,
    from_ips: Ranges,
    to_ips: Ranges,
    port: int,
    proto: Proto = "tcp",
    always: bool = False,
) -> Answer:
    """Any of `from_ips` is enough: they are the server's own, and it can pick one."""
    whole, some = between(net, start, end, from_ips, to_ips, port, proto, always)
    if start == end and not always:
        return yes(net.proof("both are in one subnet, so no subnet filter is in the way", start))
    if whole:
        return yes(net.proof(f"the subnet filters let port {port} through from {start} to {end}", end))
    if some:
        return unknown(
            f"the exact address in {end}", f"the subnet filters let port {port} through to some of it"
        )
    return no(net.proof(f"a subnet filter drops port {port}, or the replies, between {start} and {end}", end))


# ---- from a server to something


@dataclass(frozen=True, slots=True)
class End:
    name: str
    vpc: str
    subnet: str
    address: Ranges  # one address, or a range if we don't know better
    groups: tuple[str, ...]


def own_addresses(card: Mapping[str, Any]) -> list[str]:
    return [a["PrivateIpAddress"] for a in card.get("PrivateIpAddresses", [])] + [
        a["Ipv6Address"] for a in card.get("Ipv6Addresses", [])
    ]


def groups_on(card: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(g["GroupId"] for g in card["Groups"])


def inside(net: Net, server: str, to: str, port: int | None = None) -> Answer:
    """`to` is a server or a database. A database knows its own port."""
    return guarded(_inside, net, server, to, port)


def _inside(net: Net, server: str, to: str, port: int | None) -> Answer:
    if to in net.databases:
        record = net.databases[to]
        port = port or record["Endpoint"]["Port"]
        return _same(net, server, _ends_of_database(net, record), port)
    if port is None:
        raise ValueError("a server needs a port")
    ends = [
        End(to, card["VpcId"], card["SubnetId"], cidr(address), groups_on(card))
        for card in cards_of(net, to)
        for address in own_addresses(card)
    ]
    if not ends:
        return unknown(f"the network cards of {to}", "none of them is in AWS's list")
    return ANY(*(_reach(net, server, end, port) for end in ends))


def _same(net: Net, server: str, ends: list[End], port: int) -> Answer:
    """The database is in one of these places. If they give different answers, we don't know."""
    answers = [_reach(net, server, end, port) for end in ends]
    if not answers:
        return unknown("where the database is", "none of its subnets is known")
    if len({a.value for a in answers}) == 1:
        return ALL(*answers)
    where = ", ".join(sorted(e.subnet for e in ends))
    return unknown(f"in which subnet {ends[0].name} is", f"it can be any of {where}")


def _reach(net: Net, server: str, end: End, port: int) -> Answer:
    cards = cards_of(net, server)
    if not cards:
        return unknown(f"the network cards of {server}", "none of them is in AWS's list")
    ways = [_from_card(net, card, end, port) for card in cards]
    try:
        net.whole("enis")
    except NotRead as gap:
        ways.append(unknown(gap.what, f"{gap.ask} was refused or not read", blind=True))
    return ANY(*ways)


def _from_card(net: Net, card: Mapping[str, Any], end: End, port: int) -> Answer:
    if card["VpcId"] != end.vpc:
        what = f"the way from {card['VpcId']} to {end.vpc}"
        return unknown(what, "peering and transit gateways aren't read yet", blind=True)
    family = end.address[0][0]
    mine = tuple(r for r in union(*map(cidr, own_addresses(card))) if r[0] == family)
    if not mine:
        return no(
            net.proof(f"{card['NetworkInterfaceId']} has no IPv{family} address", card["NetworkInterfaceId"])
        )
    return ALL(
        guarded(_is_local, net, card["SubnetId"], end),
        guarded(_out, net, groups_on(card), end, port),
        guarded(nacl_between, net, card["SubnetId"], end.subnet, mine, end.address, port),
        guarded(_in, net, groups_on(card), mine, end, port),
    )


def _is_local(net: Net, subnet: str, end: End) -> Answer:
    table = main_or_own_table(net, subnet)
    name = table["RouteTableId"]
    known, unread = routes(net, table)
    left, local = end.address, EMPTY
    for _, route, ranges in known:
        hit, left = intersect(left, ranges), subtract(left, ranges)
        if route.get("GatewayId") == "local":
            local = union(local, hit)
    if any(not str(r.get("GatewayId", "")).startswith("vpce-") for _, r in unread):
        return unknown(f"the way to {end.name}", f"{name} names an address list we couldn't read")
    if local == end.address:
        return yes(net.proof(f"{name} keeps the traffic inside the network", name))
    return unknown(f"the appliance before {end.name}", f"{name} sends the traffic elsewhere first")


def _out(net: Net, mine: tuple[str, ...], end: End, port: int) -> Answer:
    """Rules on the way out. Easy to forget."""
    found, gaps = find_groups(net, mine)
    going_out = [{**g, "IpPermissions": g["IpPermissionsEgress"]} for g in found]
    allowed, unread, _ = sg_sources(net, going_out, "tcp", port, port, end.groups, end.address)
    names, door = ", ".join(mine) or "no group", f"port {port} of {end.name}"
    place = mine[0] if mine else "security_groups", "/IpPermissionsEgress"
    answer = part(
        allowed,
        end.address,
        net.proof(f"{names} lets this server open {door}", *place),
        net.proof(f"{names} doesn't let this server open {door}", *place),
        f"the exact address of {end.name}",
    )
    return _unless_unread(answer, unread, gaps)


def _in(net: Net, mine: tuple[str, ...], addresses: Ranges, end: End, port: int) -> Answer:
    found, gaps = find_groups(net, end.groups)
    allowed, unread, rules = sg_sources(net, found, "tcp", port, port, mine, addresses)
    if intersect(allowed, addresses):
        text = f"accepts this server on port {port}"
        return yes(*(net.proof(f"{g}, rule {n + 1}, {text}", g, f"/IpPermissions/{n}") for g, n in rules))
    shut = [
        net.proof(f"{g} doesn't accept this server on port {port}", g, "/IpPermissions") for g in end.groups
    ]
    return _unless_unread(no(*shut), unread, gaps)


def _unless_unread(answer: Answer, lists: Iterable[str], gaps: list[Answer]) -> Answer:
    """Groups add up, so an unread one can't take away a yes."""
    if answer.value is Value.ALLOWED:
        return answer
    why = "a security group names it, and its addresses were not read"
    return ANY(answer, *gaps, *(unknown(f"address list {name}", why) for name in lists))


# ---- databases


def _ends_of_database(net: Net, record: Mapping[str, Any]) -> list[End]:
    """A database shows no network card. It is in one of the subnets of its zone."""
    name, place = record["DBInstanceIdentifier"], record["DBSubnetGroup"]
    groups = _groups_of(record)
    subnets = _subnets_of(record)
    exact = [
        End(name, place["VpcId"], card["SubnetId"], cidr(card["PrivateIpAddress"]), groups)
        for card in _cards_like(net, record)
    ]
    if len(exact) == 1 and sum(1 for other in net.databases.values() if _looks_like(other, record)) == 1:
        return exact
    return [End(name, place["VpcId"], s, cidr(net.one("subnets", s)["CidrBlock"]), groups) for s in subnets]


def _groups_of(record: Mapping[str, Any]) -> tuple[str, ...]:
    return tuple(g["VpcSecurityGroupId"] for g in record["VpcSecurityGroups"] if g["Status"] == "active")


def _subnets_of(record: Mapping[str, Any]) -> list[str]:
    zone = record.get("AvailabilityZone")
    every = record["DBSubnetGroup"]["Subnets"]
    here = [s for s in every if zone and s.get("SubnetAvailabilityZone", {}).get("Name") == zone]
    return [s["SubnetIdentifier"] for s in here or every]


def _cards_like(net: Net, record: Mapping[str, Any]) -> list[Any]:
    """RDS makes the card, and AWS doesn't say for which database."""
    return [
        card
        for card in net.enis.values()
        if card.get("RequesterId") == "amazon-rds"
        and set(groups_on(card)) == set(_groups_of(record))
        and card["SubnetId"] in _subnets_of(record)
    ]


def _looks_like(other: Mapping[str, Any], record: Mapping[str, Any]) -> bool:
    same_groups = set(_groups_of(other)) == set(_groups_of(record))
    return same_groups and bool(set(_subnets_of(other)) & set(_subnets_of(record)))
