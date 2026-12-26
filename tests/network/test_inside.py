"""From a server to a server or a database: what the cases don't cover."""

from typing import Any

import pytest
from network_cases import net, world

from cloudsentinel.answers import Value
from cloudsentinel.network.inside import inside

YES, MAYBE, NO = Value.ALLOWED, Value.UNKNOWN, Value.DENIED


def answer(
    *changes: list[Any], who: str = "i-app", to: str = "db-1", port: int | None = None, **more: Any
) -> Value:
    return inside(net(world(*changes), **more), who, to, port).value


def opened(name: str, port: int, **who: Any) -> list[Any]:
    who = who or {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    return [
        "set",
        f"security_groups/{name}/IpPermissions",
        [{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **who}],
    ]


def line(
    number: int, action: str, block: str, egress: bool, ports: tuple[int, int] | None = None
) -> dict[str, Any]:
    made = {"RuleNumber": number, "Egress": egress, "Protocol": "6", "RuleAction": action, "CidrBlock": block}
    return made | ({"PortRange": {"From": ports[0], "To": ports[1]}} if ports else {})


def db_filter(*lines: dict[str, Any]) -> list[Any]:
    made = {
        "NetworkAclId": "acl-db",
        "VpcId": "vpc-1",
        "IsDefault": False,
        "Associations": [{"SubnetId": "subnet-db"}],
    }
    return ["set", "nacls/acl-db", made | {"Entries": list(lines)}]


OTHERS = ["set", "nacls/acl-default/Associations", [{"SubnetId": "subnet-pub"}, {"SubnetId": "subnet-app"}]]
IN, OUT = line(100, "allow", "0.0.0.0/0", False), line(100, "allow", "0.0.0.0/0", True)


def test_a_server_to_a_server() -> None:
    assert answer(who="i-web", to="i-app", port=8080) is NO
    assert answer(opened("sg-app", 8080), who="i-web", to="i-app", port=8080) is YES
    assert answer(opened("sg-app", 8080), who="i-web", to="i-app", port=22) is NO
    assert answer(who="i-web", to="i-new", port=22) is MAYBE  # a server we have no card of
    with pytest.raises(ValueError, match="needs a port"):
        answer(who="i-web", to="i-app")


def test_the_reply_must_get_back() -> None:
    assert answer(OTHERS, db_filter(IN, OUT)) is YES
    assert answer(OTHERS, db_filter(IN)) is NO


def test_a_filter_for_a_part_of_the_subnet() -> None:
    """The database is somewhere in its subnet. The server's filter only lets traffic out to one half."""
    half = [IN, line(90, "deny", "10.0.3.0/25", True), OUT]
    own = {
        "NetworkAclId": "acl-app",
        "VpcId": "vpc-1",
        "IsDefault": False,
        "Associations": [{"SubnetId": "subnet-app"}],
    }
    others = [
        "set",
        "nacls/acl-default/Associations",
        [{"SubnetId": "subnet-pub"}, {"SubnetId": "subnet-db"}],
    ]
    assert answer(others, ["set", "nacls/acl-app", own | {"Entries": half}]) is MAYBE


def test_a_network_with_the_same_addresses() -> None:
    """Many networks use 10.0.0.0/16. The same numbers don't make them one network."""
    changes = [["set", "enis/eni-app/VpcId", "vpc-2"], ["set", "vpcs/vpc-2", {"VpcId": "vpc-2"}]]
    assert answer(opened("sg-db", 3306)) is YES
    assert answer(opened("sg-db", 3306), *changes) is MAYBE


@pytest.mark.parametrize(
    ("target", "expected"),
    [({"NetworkInterfaceId": "eni-firewall"}, MAYBE), ({"GatewayId": "vpce-1"}, YES)],
)
def test_a_route_with_an_unread_list(target: dict[str, str], expected: Value) -> None:
    route = {"DestinationPrefixListId": "pl-unread", "State": "active", **target}
    assert answer(["append", "route_tables/rtb-main/Routes", route]) is expected


SECOND = {
    **{"NetworkInterfaceId": "eni-web2", "SubnetId": "subnet-app", "VpcId": "vpc-1", "Ipv6Addresses": []},
    "Attachment": {"InstanceId": "i-web", "Status": "attached", "DeviceIndex": 1},
    "Groups": [{"GroupId": "sg-app"}],
    "PrivateIpAddresses": [{"Primary": True, "PrivateIpAddress": "10.0.2.50"}],
}


def test_any_card_of_the_server_is_enough() -> None:
    assert answer(who="i-web") is NO
    assert answer(["set", "enis/eni-web2", SECOND], who="i-web") is YES
    assert answer(who="i-web", cut={"enis": "the call"}) is MAYBE


def test_a_lost_group() -> None:
    assert answer(["append", "enis/eni-web/Groups", {"GroupId": "sg-lost"}], who="i-web") is not YES
    lost = [
        ["set", "databases/db-1/VpcSecurityGroups", [{"VpcSecurityGroupId": "sg-lost", "Status": "active"}]]
    ]
    assert answer(*lost) is MAYBE


def test_a_group_that_is_being_taken_off() -> None:
    assert answer(["set", "databases/db-1/VpcSecurityGroups/0/Status", "removing"]) is NO


# ---- where the database is

TWO = [
    {"SubnetIdentifier": f"subnet-{n}", "SubnetAvailabilityZone": {"Name": z}}
    for n, z in (("db", "a"), ("pub", "b"))
]
IN_TWO = ["set", "databases/db-1/DBSubnetGroup/Subnets", TWO]
SHUT = [OTHERS, db_filter(OUT)]  # nothing gets into subnet-db


def rds_card(subnet: str, address: str, groups: str = "sg-db") -> list[Any]:
    card = {
        "NetworkInterfaceId": f"eni-{address}",
        "VpcId": "vpc-1",
        "SubnetId": subnet,
        "RequesterId": "amazon-rds",
    }
    card |= {"Groups": [{"GroupId": groups}], "PrivateIpAddress": address, "Ipv6Addresses": []}
    return ["set", f"enis/eni-{address}", card | {"PrivateIpAddresses": [{"PrivateIpAddress": address}]}]


def test_its_zone_says_which_subnet() -> None:
    assert answer(IN_TWO, *SHUT) is MAYBE
    assert answer(IN_TWO, *SHUT, ["set", "databases/db-1/AvailabilityZone", "a"]) is NO
    assert answer(IN_TWO, *SHUT, ["set", "databases/db-1/AvailabilityZone", "b"]) is YES


def test_its_card_says_where_it_is() -> None:
    there = rds_card("subnet-pub", "10.0.1.77")
    assert answer(IN_TWO, *SHUT, there) is YES
    assert (
        answer(IN_TWO, *SHUT, rds_card("subnet-pub", "10.0.1.77", "sg-web")) is MAYBE
    )  # of another database
    twin = world()["databases"]["db-1"] | {"DBInstanceIdentifier": "db-2"}
    assert answer(IN_TWO, *SHUT, there, ["set", "databases/db-2", twin]) is MAYBE  # which of the two is it?
