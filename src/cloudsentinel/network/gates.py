"""The gates between the internet and a network card. Every gate can only take addresses away, never add any.

Each gate gives two sets: the addresses that surely get through, and those that may, because of something we couldn't
read. So a sure no at one gate still counts when another one is unread.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from cloudsentinel.answers import ANY, Answer, Value, no, unknown, yes

from .addresses import EMPTY, INTERNET, Ranges, cidr, intersect, subtract, union
from .net import (
    Net,
    addresses_in,
    is_linked,
    main_or_own_table,
    ports_of,
    proto_ok,
    routes,
)

# ---- gates that treat every source alike


def gate_igw(net: Net, subnet: str, vpc: str) -> Answer:
    for gateway in net.internet_gateways.values():
        for number, link in enumerate(gateway.get("Attachments", [])):
            if link["VpcId"] == vpc and link["State"] in ("available", "attached"):
                name = gateway["InternetGatewayId"]
                return yes(net.proof(f"{name} is attached to {vpc}", name, f"/Attachments/{number}"))
    net.whole("internet_gateways")
    if net.is_foreign(subnet):
        return unknown(f"the internet gateway of {vpc}", "the network belongs to another account")
    return no(net.proof(f"{vpc} has no internet gateway", "internet_gateways"))


_OFF = "Block Public Access is off"


def gate_bpa(net: Net, subnet: str, vpc: str) -> Answer:
    """The region-wide block. A subnet or a network can be left out of it."""
    if net.is_foreign(subnet):
        states = net.one("subnets", subnet).get("BlockPublicAccessStates", {})
        if states.get("InternetGatewayBlockMode") == "off":
            return yes(net.proof(_OFF, subnet, "/BlockPublicAccessStates"))
        return unknown(f"Block Public Access for {subnet}", "the network belongs to another account")
    mode = net.bpa["InternetGatewayBlockMode"]
    if net.bpa.get("State") == "update-in-progress":
        return unknown("Block Public Access", "it is being changed right now")
    if mode == "off":
        return yes(net.proof(_OFF, "bpa"))
    if mode not in ("block-bidirectional", "block-ingress"):
        return unknown("Block Public Access", f"we don't know its mode {mode}")
    left_out = [
        _left_out(net, number, x)
        for number, x in enumerate(net.bpa_exclusions)
        if x["ResourceArn"].rpartition("/")[2] in (subnet, vpc)
    ]
    answer = ANY(*left_out)
    if answer.value is not Value.DENIED:
        return answer
    net.whole("bpa_exclusions")
    return no(net.proof(f"Block Public Access is on ({mode})", "bpa"))


def _left_out(net: Net, number: int, exclusion: Mapping[str, Any]) -> Answer:
    mode, state = exclusion["InternetGatewayExclusionMode"], exclusion["State"]
    if mode == "allow-egress" or state in ("create-failed", "delete-complete", "disable-complete"):
        return no()
    name = exclusion["ResourceArn"].rpartition("/")[2]
    if mode == "allow-bidirectional" and state in ("create-complete", "update-complete"):
        return yes(net.proof(f"{name} is left out of Block Public Access", "bpa_exclusions", f"/{number}"))
    return unknown(f"whether {name} is left out of Block Public Access", f"it says {mode}, {state}")


def gate_igw_firewall(net: Net, subnet: str, vpc: str) -> Answer:
    """A firewall that sits on the internet gateway itself. AWS calls it Automated Internet Firewall."""
    kind = net.one("subnets", subnet).get("NetworkFirewallConnectivityType")
    if kind in (None, "exclude", "az-unsupported"):
        return yes()
    firewalls = net.one("vpcs", vpc).get("NetworkFirewallAssociations", [])
    watching = bool(firewalls) and all(f.get("FirewallMode") == "monitor" for f in firewalls)
    if watching and kind in ("bidirectional", "flexible"):
        return yes(net.proof("the firewall on the internet gateway only watches", vpc))
    settled = all(f.get("FirewallOnboardingStatus", "active") == "active" for f in firewalls)
    if kind == "outbound-only" and settled and not watching:
        text = f"the firewall on the internet gateway only lets {subnet} open connections from inside"
        return no(net.proof(text, subnet, "/NetworkFirewallConnectivityType"))
    return unknown("the firewall on the internet gateway", f"its rules decide for {subnet} ({kind})")


def gate_edge_route(net: Net, subnet: str, vpc: str, family: int) -> Answer:
    """A route table on the gateway can send traffic to an appliance before it comes to the subnet."""
    record = net.one("subnets", subnet)
    blocks = [record["CidrBlock"]] if family == 4 and "CidrBlock" in record else []
    if family == 6:
        blocks = [b["Ipv6CidrBlock"] for b in record.get("Ipv6CidrBlockAssociationSet", [])]
    # Without its range we can't compare. Then every route on the gateway may be meant.
    mine = union(*map(cidr, blocks)) or union(
        INTERNET, cidr("10.0.0.0/8"), cidr("172.16.0.0/12"), cidr("192.168.0.0/16")
    )
    for table in net.route_tables.values():
        links = table.get("Associations", [])
        if table["VpcId"] != vpc or not any(_on_gateway(link) for link in links):
            continue
        left = mine
        known, unread = routes(net, table)
        for number, route, ranges in known:
            hit, left = intersect(left, ranges), subtract(left, ranges)
            if hit and route.get("GatewayId") != "local":
                to = route.get("NetworkInterfaceId") or route.get("GatewayId") or "an appliance"
                sent = f"{table['RouteTableId']}, route {number + 1}, sends the traffic to {to} first"
                return unknown(f"the appliance in front of {subnet}", sent)
        if unread:
            return unknown(
                f"the way to {subnet}", f"{table['RouteTableId']} names an address list we couldn't read"
            )
    net.whole("route_tables")
    if net.is_foreign(subnet):
        return unknown(
            f"whether an appliance stands before {subnet}", "the network belongs to another account"
        )
    return yes()


def _on_gateway(link: Mapping[str, Any]) -> bool:
    return str(link.get("GatewayId", "")).startswith("igw-") and is_linked(link)


# ---- gates that depend on the source


def gate_route_back(net: Net, subnet: str, sources: Ranges) -> tuple[Answer, Ranges, Ranges]:
    """Who gets a reply: the answer, who surely does, and who may."""
    table = main_or_own_table(net, subnet)
    name = table["RouteTableId"]
    known, unread = routes(net, table)
    left, sure, used = sources, EMPTY, set()
    for number, route, ranges in known:
        hit, left = intersect(left, ranges), subtract(left, ranges)
        if hit and _to_internet(route):
            sure = union(sure, hit)
            used.add(number)
    may = sure
    for _, route in unread:
        if _to_internet(route):
            may = sources
        elif not str(route.get("GatewayId", "")).startswith("vpce-"):
            sure = EMPTY  # the list may take any address away. Lists of S3 and DynamoDB only hold their own
    if sure:
        text = f"{name} sends replies through an internet gateway"
        return yes(*(net.proof(text, name, f"/Routes/{n}") for n in sorted(used))), sure, may
    if may:
        lists = ", ".join(r.get("DestinationPrefixListId", "?") for _, r in unread)
        return (
            unknown(f"address list {lists}", f"{name} names it, and its addresses were not read"),
            sure,
            may,
        )
    return no(net.proof(f"{name} has no route to an internet gateway that works", name)), sure, may


def _to_internet(route: Mapping[str, Any]) -> bool:
    return str(route.get("GatewayId", "")).startswith("igw-") and route.get("State", "active") == "active"


def nacl_pass(
    nacl: Mapping[str, Any], egress: bool, proto: str, first: int, last: int, sources: Ranges
) -> tuple[Ranges, set[int]]:
    """The first line by number that fits decides, for each address. Also gives the lines that let somebody through."""
    left, ok, used = sources, EMPTY, set()
    for line in sorted((e for e in nacl["Entries"] if e["Egress"] == egress), key=lambda e: e["RuleNumber"]):
        if not proto_ok(line["Protocol"], proto):
            continue
        ports = line.get("PortRange")
        if str(line["Protocol"]) != "-1" and ports and not (ports["From"] <= first and last <= ports["To"]):
            continue
        ranges = cidr(line.get("CidrBlock") or line["Ipv6CidrBlock"])
        hit, left = intersect(left, ranges), subtract(left, ranges)
        if hit and line["RuleAction"] == "allow":
            ok = union(ok, hit)
            used.add(line["RuleNumber"])
    return ok, used


def sg_sources(
    net: Net,
    groups: Iterable[Mapping[str, Any]],
    proto: str,
    first: int,
    last: int,
    member_sgs: Iterable[str] = (),
    member_ips: Ranges = EMPTY,
) -> tuple[Ranges, list[str], list[tuple[str, int]]]:
    """Who the groups let in on these ports, address lists we couldn't read, and the rules that fit. Rules add up."""
    got, unread, rules = EMPTY, [], []
    for group in groups:
        for number, rule in enumerate(group["IpPermissions"]):
            low, high = ports_of(rule)
            if not proto_ok(rule["IpProtocol"], proto) or not (low <= first and last <= high):
                continue
            parts = [cidr(r["CidrIp"]) for r in rule.get("IpRanges", [])]
            parts += [cidr(r["CidrIpv6"]) for r in rule.get("Ipv6Ranges", [])]
            for named in rule.get("PrefixListIds", []):
                found = addresses_in(net, named["PrefixListId"])
                if found is None:
                    unread.append(named["PrefixListId"])
                else:
                    parts.append(found)
            # a rule that names a group means its members' private addresses, so never somebody outside
            parts += [
                member_ips for pair in rule.get("UserIdGroupPairs", []) if pair["GroupId"] in member_sgs
            ]
            if add := union(*parts):
                got = union(got, add)
                rules.append((group["GroupId"], number))
    return got, unread, rules
