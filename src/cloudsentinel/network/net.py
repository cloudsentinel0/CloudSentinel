"""The network of one account in one region, as AWS describes it, and how to look things up in it.

Records keep AWS's own field names. A list we could not read is an `Unread`. A list of which only some pages came is
in `cut`: what is in it is there, but nothing may count as "not there".
"""

from collections.abc import Callable, Hashable, Iterable, Mapping
from dataclasses import dataclass, field
from itertools import pairwise
from typing import Any, Literal

from cloudsentinel.answers import ALL, Answer, NotRead, Proof, Value

from .addresses import Ranges, cidr, describe

Table = dict[str, Any]  # AWS's own records by ID
Proto = Literal["tcp", "udp"]
ALL_PORTS = (0, 65535)

WORDS = {
    "instances": "servers",
    "enis": "network cards",
    "subnets": "subnets",
    "vpcs": "networks",
    "route_tables": "route tables",
    "nacls": "subnet filters",
    "security_groups": "security groups",
    "internet_gateways": "internet gateways",
    "load_balancers": "load balancers",
    "target_groups": "target groups",
    "bpa_exclusions": "networks left out of the internet block",
}


@dataclass(frozen=True, slots=True)
class AddressList:
    """A managed prefix list. Only lists of which we have every address."""

    name: str
    owner: str
    ranges: Ranges


@dataclass(frozen=True, slots=True)
class Net:
    account: str = ""
    instances: Table = field(default_factory=dict)
    enis: Table = field(default_factory=dict)
    subnets: Table = field(default_factory=dict)
    vpcs: Table = field(default_factory=dict)
    route_tables: Table = field(default_factory=dict)
    nacls: Table = field(default_factory=dict)
    security_groups: Table = field(default_factory=dict)
    internet_gateways: Table = field(default_factory=dict)
    bpa: Table = field(default_factory=dict)
    bpa_exclusions: list[Any] = field(default_factory=list)
    prefix_lists: Table = field(default_factory=dict)  # name -> AddressList, only those we have read
    load_balancers: list[Any] = field(
        default_factory=list
    )  # each with Listeners, their Rules, and Attributes
    target_groups: Table = field(default_factory=dict)  # each with Targets and Attributes
    databases: Table = field(default_factory=dict)
    cut: Mapping[str, str] = field(default_factory=dict)  # name of a field here -> the call that was cut
    places: Mapping[str, tuple[str, str]] = field(
        default_factory=dict
    )  # ID, or name of a field -> (ask, pointer)
    _memo: dict[Hashable, Any] = field(default_factory=dict, compare=False, repr=False)

    def proof(self, text: str, thing: str, below: str = "") -> Proof:
        ask, pointer = self.places.get(thing, ("", ""))
        return Proof(text, ask, pointer + below)

    def one(self, table: str, thing: str) -> Any:
        """The record. If something names it and it isn't in the list, then we don't know it."""
        found = getattr(self, table).get(thing)
        if found is None:
            raise NotRead("its record", f"{thing} in the list of {WORDS[table]}")
        return found

    def whole(self, table: str) -> None:
        """Call this before "not in the list" may count as "not there"."""
        if table in self.cut:
            raise NotRead(self.cut[table], f"the whole list of {WORDS[table]}")

    def is_foreign(self, subnet: str) -> bool:
        """Shared with us by another account. We may not be allowed to see everything around it."""
        return bool(self.one("subnets", subnet).get("OwnerId", self.account) != self.account)

    def once[T](self, key: Hashable, work: Callable[[], T]) -> T:
        if key not in self._memo:
            self._memo[key] = work()
        found: T = self._memo[key]
        return found


@dataclass(frozen=True, slots=True)
class Piece:
    """A stretch of ports with one answer."""

    proto: Proto
    first: int
    last: int
    sources: Ranges
    lists: tuple[str, ...] = ()  # address lists these sources come from


@dataclass(frozen=True, slots=True)
class Gate:
    name: str  # "way back"
    answer: Answer


@dataclass(frozen=True, slots=True)
class Door:
    """One way in. A packet must get through all of its gates."""

    kind: str  # "direct", "load balancer"
    server: str
    address: str
    gates: tuple[Gate, ...]  # in the order a packet meets them
    ports: tuple[Piece, ...] = ()  # what arrives at the server, and from whom
    maybe: tuple[Piece, ...] = ()  # more ports and sources, if something we couldn't read says so
    latent: bool = False  # the server is stopped. This is how it will be when it runs
    via: str = ""
    outside: tuple[int, int] | None = None  # the port on the internet side, if it is another one

    @property
    def answer(self) -> Answer:
        return ALL(*(g.answer for g in self.gates))

    @property
    def shut_by(self) -> str | None:
        return next((g.name for g in self.gates if g.answer.value is Value.DENIED), None)


# ---- looking things up

_NUMBERS = {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58"}


def proto_ok(rule: Any, proto: str) -> bool:
    """Groups write "tcp", subnet filters "6". "-1" is everything."""
    number = _NUMBERS.get(str(rule), str(rule))
    return number in ("-1", _NUMBERS[proto])


def main_or_own_table(net: Net, subnet: str) -> Any:
    """A subnet without a table of its own uses the main one of its network. AWS shows no subnet ID there."""
    vpc = net.one("subnets", subnet)["VpcId"]
    main = None
    for table in net.route_tables.values():
        for link in table.get("Associations", []):
            if not is_linked(link):
                continue
            if link.get("SubnetId") == subnet:
                return table
            if link.get("Main") and table["VpcId"] == vpc:
                main = table
    return _fallback(net, "route_tables", subnet, main)


def nacl_of(net: Net, subnet: str) -> Any:
    """Its own filter, else the default one of the network."""
    vpc = net.one("subnets", subnet)["VpcId"]
    default = None
    for nacl in net.nacls.values():
        if any(link["SubnetId"] == subnet for link in nacl.get("Associations", [])):
            return nacl
        if nacl.get("IsDefault") and nacl["VpcId"] == vpc:
            default = nacl
    return _fallback(net, "nacls", subnet, default)


def _fallback(net: Net, table: str, subnet: str, found: Any) -> Any:
    net.whole(table)
    if found is None or net.is_foreign(subnet):
        raise NotRead("its record", f"which of the {WORDS[table]} belongs to {subnet}")
    return found


def is_linked(link: Mapping[str, Any]) -> bool:
    return link.get("AssociationState", {}).get("State", "associated") in ("associated", "associating")


def routes(net: Net, table: Mapping[str, Any]) -> tuple[list[tuple[int, Any, Ranges]], list[tuple[int, Any]]]:
    """The routes from narrow to wide, as AWS tries them, and those that name an address list we don't know."""
    known: list[tuple[tuple[int, int], int, Any, Ranges]] = []
    unread: list[tuple[int, Any]] = []
    for number, route in enumerate(table["Routes"]):
        written = route.get("DestinationCidrBlock") or route.get("DestinationIpv6CidrBlock")
        if written:
            parts, rank = cidr(written), 2 if route.get("Origin") == "EnableVgwRoutePropagation" else 0
        else:
            found = addresses_in(net, route.get("DestinationPrefixListId", ""))
            if found is None:
                unread.append((number, route))
                continue
            parts, rank = found, 1
        known += [((last - first, rank), number, route, ((f, first, last),)) for f, first, last in parts]
    known.sort(key=lambda k: k[:2])  # two of the same size: a written route, then a list, then a learned one
    return [(number, route, ranges) for _, number, route, ranges in known], unread


def addresses_in(net: Net, name: str) -> Ranges | None:
    found = net.prefix_lists.get(name)
    return found.ranges if type(found) is AddressList else None


def cards_of(net: Net, server: str) -> list[Any]:
    """The first card comes first."""
    cards = [e for e in net.enis.values() if e.get("Attachment", {}).get("InstanceId") == server]
    return sorted(cards, key=lambda e: (e["Attachment"].get("DeviceIndex", 0), e["NetworkInterfaceId"]))


# ---- ports


def port_edges(groups: Iterable[Mapping[str, Any]], *nacls: Mapping[str, Any]) -> list[tuple[int, int]]:
    """Cuts the ports wherever some rule starts or ends. Inside a piece, a rule covers all of it or nothing."""
    cuts = {0, ALL_PORTS[1] + 1}
    for group in groups:
        for rule in group["IpPermissions"]:
            if proto_ok(rule["IpProtocol"], "tcp") or proto_ok(rule["IpProtocol"], "udp"):
                first, last = ports_of(rule)
                cuts |= {first, last + 1}
    for nacl in nacls:
        for line in nacl["Entries"]:
            if span := line.get("PortRange"):
                cuts |= {span["From"], span["To"] + 1}
    return [(a, b - 1) for a, b in pairwise(sorted(c for c in cuts if 0 <= c <= ALL_PORTS[1] + 1))]


def ports_of(rule: Mapping[str, Any]) -> tuple[int, int]:
    if str(rule["IpProtocol"]) == "-1":  # then the ports are missing, or mean nothing
        return ALL_PORTS
    return rule.get("FromPort", ALL_PORTS[0]), rule.get("ToPort", ALL_PORTS[1])


def join(pieces: Iterable[Piece]) -> tuple[Piece, ...]:
    """Neighbours with the same sources become one."""
    out: list[Piece] = []
    for p in pieces:
        before = out[-1] if out else None
        if before and (before.proto, before.last + 1, before.sources, before.lists) == (
            *(p.proto, p.first, p.sources, p.lists),
        ):
            out[-1] = Piece(p.proto, before.first, p.last, p.sources, p.lists)
        else:
            out.append(p)
    return tuple(out)


def show_ports(pieces: Iterable[Piece]) -> str:
    return "; ".join(f"{p.proto} {span(p.first, p.last)} from {describe(p.sources)}" for p in pieces)


def span(first: int, last: int) -> str:
    if (first, last) == ALL_PORTS:
        return "on every port"
    return str(first) if first == last else f"{first}-{last}"
