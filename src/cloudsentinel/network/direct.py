"""Doors straight to a server: one for each of its public addresses."""

from typing import Any

from cloudsentinel.answers import Answer, NotRead, Value, no, unknown, yes

from .addresses import INTERNET4, INTERNET6, cidr, intersect
from .entry import entry_gates
from .net import Door, Gate, Net, cards_of, is_linked

GONE = ("terminated", "shutting-down")
STOPPED = ("stopped", "stopping")
KIND, ADDRESS = "direct", "address"


def public_addresses(net: Net, card: Any) -> list[tuple[str, int, Answer]]:
    """Gate 1: every address of this card that somebody outside could use, or one line that says why there is none.

    How an address looks says nothing: a network may use public-looking ranges inside. Only the partner counts.
    """
    name = card["NetworkInterfaceId"]
    found: list[tuple[str, int, Answer]] = []
    for number, own in enumerate(card.get("PrivateIpAddresses", [])):
        if public := own.get("Association", {}).get("PublicIp"):
            text = f"{public} belongs to {own['PrivateIpAddress']} on {name}"
            found.append((public, 4, yes(net.proof(text, name, f"/PrivateIpAddresses/{number}/Association"))))
    try:
        found += _own_pool(net, name)
    except NotRead as gap:
        if not found:
            what = f"whether an own address range leads to {name}"
            found.append(("", 4, unknown(what, f"{gap.ask} was refused or not read", blind=True)))
    v6 = [(x["Ipv6Address"], f"/Ipv6Addresses/{n}") for n, x in enumerate(card.get("Ipv6Addresses", []))]
    v6 += [(x["Ipv6Prefix"], f"/Ipv6Prefixes/{n}") for n, x in enumerate(card.get("Ipv6Prefixes", []))]
    found += [(address, 6, _is_public_v6(net, card, address, below)) for address, below in v6]
    if not found:
        text = f"{name} has no public address"
        inside = [a["PrivateIpAddress"] for a in card.get("PrivateIpAddresses", [])]
        first = card.get("PrivateIpAddress") or (inside[0] if inside else name)
        found.append((first, 4, no(net.proof(text, name))))
    return found


def _own_pool(net: Net, card: str) -> list[tuple[str, int, Answer]]:
    """An address range you brought to AWS: a route table on the gateway hands it to one card."""
    found = []
    for table in net.route_tables.values():
        links = [
            link for link in table.get("Associations", []) if "PublicIpv4Pool" in link and is_linked(link)
        ]
        for number, route in enumerate(table["Routes"] if links else []):
            if route.get("NetworkInterfaceId") == card and route.get("State", "active") == "active":
                block = route.get("DestinationCidrBlock", "")
                text = f"{table['RouteTableId']} hands {block} to {card}"
                found.append((block, 4, yes(net.proof(text, table["RouteTableId"], f"/Routes/{number}"))))
    net.whole("route_tables")
    return found


def _is_public_v6(net: Net, card: Any, address: str, below: str) -> Answer:
    name = card["NetworkInterfaceId"]
    if card.get("DenyAllIgwTraffic"):
        return no(net.proof(f"{name} drops all traffic from the internet", name, "/DenyAllIgwTraffic"))
    if not intersect(cidr(address), INTERNET6):
        return no(net.proof(f"{address} is a private address", name, below))
    try:
        blocks = net.one("vpcs", card["VpcId"]).get("Ipv6CidrBlockAssociationSet", [])
    except NotRead as gap:
        return unknown(f"whether {address} is public", f"{gap.ask} was refused or not read")
    around = [b for b in blocks if intersect(cidr(address), cidr(b["Ipv6CidrBlock"]))]
    kinds = {b.get("Ipv6AddressAttribute", "public") for b in around}
    if kinds == {"private"}:
        return no(
            net.proof(f"{address} comes from a private range", card["VpcId"], "/Ipv6CidrBlockAssociationSet")
        )
    if kinds - {"public"}:
        return unknown(f"whether {address} is public", f"its range says {', '.join(sorted(kinds))}")
    return yes(net.proof(f"{address} is a public address of {name}", name, below))


def direct_doors(net: Net, server: str) -> list[Door]:
    state = net.instances[server]["State"]["Name"]
    if state in GONE:
        return []
    latent = state in STOPPED
    try:
        cards = cards_of(net, server)
        doors = [door for card in cards for door in _card_doors(net, server, card, latent)]
        if latent and len(cards) == 1 and all(d.shut_by == ADDRESS for d in doors):
            doors += _next_start(net, server, cards[0])
        net.whole("enis")
    except NotRead as gap:
        why = unknown(gap.what, f"{gap.ask} was refused or not read")
        return [Door(KIND, server, "", (Gate(ADDRESS, why),), latent=latent)]
    if not cards:
        why = unknown(f"the network cards of {server}", "none of them is in AWS's list")
        return [Door(KIND, server, "", (Gate(ADDRESS, why),), latent=latent)]
    return doors


def _card_doors(net: Net, server: str, card: Any, latent: bool) -> list[Door]:
    doors = []
    for address, family, public in public_addresses(net, card):
        first = Gate(ADDRESS, public)
        if public.value is Value.DENIED:
            doors.append(Door(KIND, server, address, (first,), latent=latent))
            continue
        door = _behind(net, server, card, address, family, first, latent)
        if door.shut_by is None and any(m.blind for m in public.missing):
            door = Door(KIND, server, address, (first,), latent=latent)  # nothing we read says yes to it
        doors.append(door)
    return doors


def _behind(net: Net, server: str, card: Any, address: str, family: int, first: Gate, latent: bool) -> Door:
    everyone = INTERNET4 if family == 4 else INTERNET6
    entry = entry_gates(
        net, card["SubnetId"], card["VpcId"], [g["GroupId"] for g in card["Groups"]], everyone
    )
    return Door(KIND, server, address, (first, *entry.gates), entry.ports, entry.maybe, latent)


def _next_start(net: Net, server: str, card: Any) -> list[Door]:
    """AWS takes an automatic address back at the stop, and gives a new one at the start if there is only one card."""
    why = unknown(f"the next public address of {server}", "it may get one at the next start")
    door = _behind(net, server, card, "", 4, Gate(ADDRESS, why), latent=True)
    return [door] if door.shut_by is None else []
