"""Puts AWS's lists together into the network of one region."""

from typing import Any

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.answers import NotRead, Unread
from cloudsentinel.network.addresses import cidr, union
from cloudsentinel.network.net import AddressList, Net, Table

# field of Net: (call, name of the list, what identifies a record)
_LISTS = {
    "enis": ("DescribeNetworkInterfaces", "NetworkInterfaces", "NetworkInterfaceId"),
    "subnets": ("DescribeSubnets", "Subnets", "SubnetId"),
    "vpcs": ("DescribeVpcs", "Vpcs", "VpcId"),
    "route_tables": ("DescribeRouteTables", "RouteTables", "RouteTableId"),
    "nacls": ("DescribeNetworkAcls", "NetworkAcls", "NetworkAclId"),
    "security_groups": ("DescribeSecurityGroups", "SecurityGroups", "GroupId"),
    "internet_gateways": ("DescribeInternetGateways", "InternetGateways", "InternetGatewayId"),
}
_BLOCK = "VpcBlockPublicAccessOptions"
_LEFT_OUT = "VpcBlockPublicAccessExclusions"


class _Builder[K: Known]:
    def __init__(self, picture: Picture[K]) -> None:
        self.picture = picture
        self.places: dict[str, tuple[str, str]] = {}
        self.cut: dict[str, str] = {}

    def note(self, field: str, operation: str, pointer: str) -> str:
        """Where the list stands, and whether it is whole."""
        ask = str(self.picture.ask("ec2", operation))
        self.places[field] = (ask, pointer)
        if not self.picture.complete("ec2", operation):
            self.cut[field] = ask
        return ask

    def table(self, field: str) -> Table | Any:
        operation, rows, key = _LISTS[field]
        found = self.picture.rows("ec2", operation)
        ask = self.note(field, operation, f"/{rows}")
        if type(found) is Unread:
            return found
        self.places |= {r[key]: (ask, f"/{rows}/{n}") for n, r in enumerate(found)}
        return {r[key]: r for r in found}

    def servers(self) -> Table | Any:
        found = self.picture.rows("ec2", "DescribeInstances")
        ask = self.note("instances", "DescribeInstances", "/Reservations")
        if type(found) is Unread:
            return found
        servers = {}
        for n, reservation in enumerate(found):
            for m, server in enumerate(reservation["Instances"]):
                servers[server["InstanceId"]] = server
                self.places[server["InstanceId"]] = (ask, f"/Reservations/{n}/Instances/{m}")
        return servers

    def address_lists(self, groups: Table | Any, tables: Table | Any) -> dict[str, AddressList]:
        """Only lists that a rule or a route names. One we can't read, or only in part, is left out."""
        if not (names := _named_lists(groups, tables)):
            return {}
        about = self.picture.rows("ec2", "DescribeManagedPrefixLists")
        known = {} if type(about) is Unread else {x["PrefixListId"]: x for x in about}
        lists = {}
        for name in names:
            operation = "GetManagedPrefixListEntries"
            entries = self.picture.rows("ec2", operation, PrefixListId=name)
            if type(entries) is Unread or not self.picture.complete("ec2", operation, PrefixListId=name):
                continue
            record = known.get(name, {})
            ranges = union(*(cidr(e["Cidr"]) for e in entries))
            lists[name] = AddressList(record.get("PrefixListName", name), record.get("OwnerId", ""), ranges)
            self.places[name] = (str(self.picture.ask("ec2", operation, PrefixListId=name)), "/Entries")
        return lists


def _named_lists(groups: Table | Any, tables: Table | Any) -> list[str]:
    found: set[str] = set()
    if type(groups) is not Unread:
        rules = [
            r
            for g in groups.values()
            for way in ("IpPermissions", "IpPermissionsEgress")
            for r in g.get(way, [])
        ]
        found |= {x["PrefixListId"] for r in rules for x in r.get("PrefixListIds", [])}
    if type(tables) is not Unread:
        found |= {
            name for t in tables.values() for r in t["Routes"] if (name := r.get("DestinationPrefixListId"))
        }
    return sorted(found)


def build_net[K: Known](picture: Picture[K], account: str) -> Net:
    b = _Builder(picture)
    tables: dict[str, Any] = {field: b.table(field) for field in _LISTS}
    block = picture.get("ec2", "DescribeVpcBlockPublicAccessOptions")
    b.places["bpa"] = (str(picture.ask("ec2", "DescribeVpcBlockPublicAccessOptions")), f"/{_BLOCK}")
    exclusions = picture.rows("ec2", "DescribeVpcBlockPublicAccessExclusions")
    b.note("bpa_exclusions", "DescribeVpcBlockPublicAccessExclusions", f"/{_LEFT_OUT}")
    return Net(
        account=account,
        instances=b.servers(),
        **tables,
        bpa=_inside(block, _BLOCK, b.places["bpa"][0]),
        bpa_exclusions=exclusions,
        prefix_lists=b.address_lists(tables["security_groups"], tables["route_tables"]),
        cut=b.cut,
        places=b.places,
    )


def _inside(content: Any, name: str, ask: str) -> Any:
    try:
        found = content.get(name) if content is not None else None
    except NotRead:
        return content
    return Unread(ask, "Block Public Access") if found is None else found
