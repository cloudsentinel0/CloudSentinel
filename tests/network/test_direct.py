"""Doors straight to a server: what the shared cases don't cover."""

import copy
from typing import Any

import pytest
from network_cases import BASE, CASES, case, doors_to, net, of_case, shown, world

from cloudsentinel.answers import ANY, Unread, Value
from cloudsentinel.network.addresses import crowd
from cloudsentinel.network.gates import gate_bpa
from cloudsentinel.network.net import Door
from cloudsentinel.network.ways import NOT_BUILT, ways_in

YES, MAYBE, NO = Value.ALLOWED, Value.UNKNOWN, Value.DENIED
OURS = "subnets/subnet-pub"
RULE = "security_groups/sg-web/IpPermissions/0"
ROUTES = "route_tables/rtb-pub/Routes"
V6 = case("N46")["change"]


def doors(*changes: list[Any], **more: Any) -> list[Door]:
    return doors_to(net(world(*changes), **more), "i-web")


def answer(*changes: list[Any], **more: Any) -> Value:
    return ANY(*(d.answer for d in doors(*changes, **more))).value


def rule(**parts: Any) -> dict[str, Any]:
    return {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, **parts}


# ---- something is missing


TABLES = [
    *("enis", "subnets", "vpcs", "route_tables", "nacls", "security_groups", "internet_gateways"),
    *("bpa", "bpa_exclusions"),
]
DIRECT = [c for c in CASES if c["step"] == 13]


@pytest.mark.parametrize("table", TABLES)
def test_a_list_we_could_not_read_never_turns_an_answer_around(table: str) -> None:
    for c in DIRECT:
        whole = ANY(*(d.answer for d in doors(*c["change"]))).value
        assert answer(*c["change"], ["unread", table]) in (whole, MAYBE), c["id"]


@pytest.mark.parametrize("table", [t for t in TABLES if t != "bpa"])
def test_a_cut_list_never_turns_an_answer_around(table: str) -> None:
    """One record is on a page that didn't come."""
    for c in DIRECT:
        whole = ANY(*(d.answer for d in doors(*c["change"]))).value
        records = world(*c["change"])[table]
        if type(records) is Unread:
            continue
        for record in range(len(records)) if type(records) is list else list(records):
            got = answer(*c["change"], ["remove", f"{table}/{record}"], cut={table: "the call"})
            assert got in (whole, MAYBE), (c["id"], record)


def test_what_is_in_a_cut_list_is_there() -> None:
    assert answer(cut={"internet_gateways": "x", "security_groups": "x", "subnets": "x", "vpcs": "x"}) is YES
    assert answer(cut={"route_tables": "x"}) is MAYBE  # another table on the gateway may send it elsewhere


def test_other_kinds_of_doors_are_named_once_for_the_account() -> None:
    got = ways_in(net(world(["set", "security_groups/sg-web/IpPermissions", []])), "i-web")[1]
    assert got.value is MAYBE
    assert [m.what for m in got.missing] == list(NOT_BUILT)
    assert {(m.scope, m.blind) for m in got.missing} == {("account", True)}
    assert ways_in(net(world()), "i-web")[1].value is YES


def test_a_private_server_with_unread_route_tables_is_no_possible_way() -> None:
    changes = ["remove", "enis/eni-web/PrivateIpAddresses/0/Association"], ["unread", "route_tables"]
    got = ANY(*(d.answer for d in doors(*changes)))
    assert got.value is MAYBE
    assert all(m.blind for m in got.missing)
    assert answer(*changes, ["set", "security_groups/sg-web/IpPermissions", []]) is NO


# ---- address


def test_only_cards_of_a_server_are_doors() -> None:
    card = {**BASE["enis"]["eni-web"], "NetworkInterfaceId": "eni-nat", "InterfaceType": "natGateway"}
    without = {k: v for k, v in card.items() if k != "Attachment"}
    assert (
        answer(["set", "enis/eni-nat", without], ["remove", "enis/eni-web/PrivateIpAddresses/0/Association"])
        is NO
    )


def test_how_an_address_looks_says_nothing() -> None:
    public_look = ["set", "enis/eni-web/PrivateIpAddresses/0/PrivateIpAddress", "198.18.0.10"]
    assert answer(public_look) is YES
    assert answer(public_look, ["remove", "enis/eni-web/PrivateIpAddresses/0/Association"]) is NO


def test_a_server_without_cards_in_the_list() -> None:
    assert answer(["remove", "enis/eni-web"]) is MAYBE


@pytest.mark.parametrize(
    ("route", "link", "expected"),
    [
        ({}, {}, YES),
        ({"State": "blackhole"}, {}, NO),
        ({"NetworkInterfaceId": "eni-app"}, {}, NO),
        ({}, {"AssociationState": {"State": "disassociated"}}, NO),
    ],
)
def test_an_own_address_range(route: dict[str, Any], link: dict[str, Any], expected: Value) -> None:
    lose, (how, path, table) = copy.deepcopy(case("N96")["change"])
    table = {
        **table,
        "Routes": [{**table["Routes"][0], **route}],
        "Associations": [{**table["Associations"][0], **link}],
    }
    found = doors(lose, [how, path, table])
    assert ANY(*(d.answer for d in found)).value is expected
    if expected is YES:
        assert found[0].address == "203.0.113.64/28"


def test_addresses_of_version_6() -> None:
    block = "vpcs/vpc-1/Ipv6CidrBlockAssociationSet"
    assert answer(*V6) is YES
    assert answer(*V6, ["set", "enis/eni-web/DenyAllIgwTraffic", True]) is NO
    assert answer(*V6, ["set", "enis/eni-web/Ipv6Addresses/0/Ipv6Address", "fd00::10"]) is NO
    assert answer(*V6, ["set", f"{block}/0/Ipv6AddressAttribute", "reserved"]) is MAYBE
    # another range of the network is private, not the one of this address
    other = {"Ipv6Cidr": "", "Ipv6CidrBlock": "2600:1f18:9::/56", "Ipv6AddressAttribute": "private"}
    assert answer(*V6, ["append", block, other]) is YES
    edge = {
        "RouteTableId": "rtb-edge",
        "VpcId": "vpc-1",
        "Associations": [{"GatewayId": "igw-1"}],
        "Routes": [{"DestinationIpv6CidrBlock": "2001:db8:1234:1a00::/64", "NetworkInterfaceId": "eni-wall"}],
    }
    own = ["set", f"{OURS}/Ipv6CidrBlockAssociationSet", [{"Ipv6CidrBlock": "2001:db8:1234:1a00::/64"}]]
    other_own = ["set", f"{OURS}/Ipv6CidrBlockAssociationSet", [{"Ipv6CidrBlock": "2001:db8:1234:1a01::/64"}]]
    assert answer(*V6, own, ["set", "route_tables/rtb-edge", edge]) is MAYBE
    assert answer(*V6, other_own, ["set", "route_tables/rtb-edge", edge]) is YES


# ---- is it running?


@pytest.mark.parametrize(
    ("state", "latent"), [("running", False), ("pending", False), ("stopping", True), ("stopped", True)]
)
def test_a_stopped_server_is_judged_as_if_it_ran(state: str, latent: bool) -> None:
    (door,) = doors(["set", "instances/i-web/State/Name", state])
    assert (door.answer.value, door.latent) == (YES, latent)
    assert not doors(["set", "instances/i-web/State/Name", "shutting-down"])


def test_the_next_address_of_a_stopped_server() -> None:
    gone = case("N100")["change"]
    second = {**BASE["enis"]["eni-app"], "Attachment": {"InstanceId": "i-web", "DeviceIndex": 1}}
    assert answer(*gone) is MAYBE
    assert shown(doors(*gone)) == ["tcp 22"]
    assert answer(*gone, ["set", "enis/eni-2", second]) is NO  # with two cards AWS gives none
    assert answer(*gone, ["remove", f"{ROUTES}/1"]) is NO
    assert answer(gone[1]) is NO  # it runs without one


# ---- gateway, block, firewall


@pytest.mark.parametrize("state", ["attaching", "detaching", "detached"])
def test_a_gateway_that_is_not_attached(state: str) -> None:
    assert answer(["set", "internet_gateways/igw-1/Attachments/0/State", state]) is NO


def test_a_gateway_of_another_network() -> None:
    assert answer(["set", "internet_gateways/igw-1/Attachments/0/VpcId", "vpc-2"]) is NO


@pytest.mark.parametrize(
    ("mode", "state", "expected"),
    [
        ("allow-bidirectional", "create-complete", YES),
        ("allow-bidirectional", "update-complete", YES),
        ("allow-bidirectional", "update-in-progress", MAYBE),
        ("allow-bidirectional", "delete-in-progress", MAYBE),
        ("allow-bidirectional", "create-failed", NO),
        ("allow-bidirectional", "disable-complete", NO),
        ("allow-something", "create-complete", MAYBE),
        ("allow-egress", "update-in-progress", NO),
    ],
)
def test_who_is_left_out_of_the_block(mode: str, state: str, expected: Value) -> None:
    on, (how, path, (left_out,)) = case("N19")["change"]
    changed = {**left_out, "InternetGatewayExclusionMode": mode, "State": state}
    assert answer(on, [how, path, [changed]]) is expected
    assert (
        answer(on, [how, path, [{**changed, "ResourceArn": "arn:aws:ec2:us-east-1:1:subnet/subnet-app"}]])
        is NO
    )


def test_the_block_itself() -> None:
    assert answer(["set", "bpa/InternetGatewayBlockMode", "block-moonlight"]) is MAYBE
    assert answer(["set", "bpa/State", "update-in-progress"]) is MAYBE


@pytest.mark.parametrize(
    ("kind", "firewall", "expected"),
    [
        ("bidirectional", {"FirewallMode": "monitor"}, YES),
        ("flexible", {"FirewallMode": "enforce"}, MAYBE),
        ("outbound-only", {"FirewallMode": "enforce"}, NO),
        ("outbound-only", {"FirewallMode": "monitor"}, MAYBE),
        ("outbound-only", {"FirewallMode": "enforce", "FirewallOnboardingStatus": "pending"}, MAYBE),
        ("something-new", {"FirewallMode": "enforce"}, MAYBE),
        ("exclude", {"FirewallMode": "enforce"}, YES),
    ],
)
def test_the_firewall_on_the_gateway(kind: str, firewall: dict[str, str], expected: Value) -> None:
    changes = (
        ["set", "igw_firewall/subnet-pub", kind],
        ["set", "vpcs/vpc-1/NetworkFirewallAssociations", [firewall]],
    )
    assert answer(*changes) is expected


def test_a_route_table_on_the_gateway() -> None:
    (how, path, table) = case("N26")["change"][0]
    assert answer([how, path, table]) is MAYBE
    other = {**table, "Routes": [{"DestinationCidrBlock": "10.0.2.0/24", "GatewayId": "vpce-1"}]}
    assert answer([how, path, other]) is YES
    listed = {**table, "Routes": [{"DestinationPrefixListId": "pl-x", "GatewayId": "vpce-1"}]}
    assert answer([how, path, listed]) is MAYBE
    assert answer([how, path, {**table, "VpcId": "vpc-2"}]) is YES


# ---- another account's network


def test_a_subnet_of_another_account() -> None:
    theirs = ["set", f"{OURS}/OwnerId", "444455556666"]
    assert answer(theirs) is MAYBE  # we can't see whether an appliance stands in front
    assert answer(theirs, ["remove", f"{ROUTES}/1"]) is NO  # its route table is visible, and says no
    assert answer(theirs, ["remove", "route_tables/rtb-pub"]) is MAYBE
    assert (
        answer(theirs, ["set", f"{OURS}/BlockPublicAccessStates", {"InternetGatewayBlockMode": "off"}])
        is MAYBE
    )
    assert answer(["set", f"{OURS}/OwnerId", "111122223333"]) is YES


def test_our_own_block_says_nothing_about_another_account() -> None:
    def says(*changes: list[Any]) -> Value:
        theirs = ["set", f"{OURS}/OwnerId", "444455556666"]
        return gate_bpa(net(world(theirs, *changes)), "subnet-pub", "vpc-1").value

    assert says() is MAYBE
    assert says(["set", f"{OURS}/BlockPublicAccessStates", {"InternetGatewayBlockMode": "off"}]) is YES
    assert (
        says(["set", f"{OURS}/BlockPublicAccessStates", {"InternetGatewayBlockMode": "block-ingress"}])
        is MAYBE
    )


# ---- which table, which filter


def test_the_main_table_and_the_default_filter_of_this_network() -> None:
    """Records of another network come last, so they would win if nobody looked."""
    unlinked = ["remove", "route_tables/rtb-pub/Associations/0"]
    main = {
        **BASE["route_tables"]["rtb-pub"],
        "RouteTableId": "rtb-2",
        "VpcId": "vpc-2",
        "Associations": [{"Main": True}],
    }
    assert answer(unlinked, ["set", "route_tables/rtb-2", main]) is NO
    default = ["set", "nacls/acl-default/Associations", []]
    shut = {"NetworkAclId": "acl-2", "VpcId": "vpc-2", "IsDefault": True, "Associations": [], "Entries": []}
    assert answer(default, ["set", "nacls/acl-2", shut]) is YES


# ---- the way back


def test_a_company_network_is_not_the_internet() -> None:
    assert answer(["set", f"{ROUTES}/1/GatewayId", "vgw-1"]) is NO


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ({"GatewayId": "vpce-1"}, YES),  # S3 or DynamoDB: their list only holds their own addresses
        ({"TransitGatewayId": "tgw-1"}, MAYBE),  # this list can hold any address
        ({"GatewayId": "igw-1", "State": "blackhole"}, MAYBE),
        ({"GatewayId": "igw-1"}, YES),
    ],
)
def test_a_route_with_an_unread_address_list(target: dict[str, str], expected: Value) -> None:
    assert answer(["append", ROUTES, {"DestinationPrefixListId": "pl-x", **target}]) is expected


def test_two_routes_of_the_same_size() -> None:
    everything = ["set", "prefix_lists/pl-all", ["0.0.0.0/0"]]
    learned = {
        "DestinationCidrBlock": "0.0.0.0/0",
        "GatewayId": "vgw-1",
        "Origin": "EnableVgwRoutePropagation",
    }
    listed = {"DestinationPrefixListId": "pl-all", "NatGatewayId": "nat-1"}
    assert answer(everything, ["set", ROUTES, [learned, listed, *BASE_ROUTES]]) is YES
    assert answer(everything, ["set", ROUTES, [learned, listed]]) is NO
    by_list = {"DestinationPrefixListId": "pl-all", "GatewayId": "igw-1"}
    assert answer(everything, ["set", ROUTES, [learned, by_list]]) is YES


BASE_ROUTES = BASE["route_tables"]["rtb-pub"]["Routes"]


# ---- groups and filters


def test_a_group_we_do_not_have() -> None:
    both = ["set", "enis/eni-web/Groups", [{"GroupId": "sg-web"}, {"GroupId": "sg-lost"}]]
    (door,) = doors(both)
    assert door.answer.value is YES  # groups add up, so the one we have is enough
    assert shown([door]) == ["tcp 22"]
    assert door.maybe
    assert answer(["set", "enis/eni-web/Groups", [{"GroupId": "sg-lost"}]]) is MAYBE
    assert answer(["set", "enis/eni-web/Groups", []]) is NO


def test_an_unread_list_only_concerns_its_own_ports() -> None:
    (door,) = doors(["set", RULE, rule(FromPort=3389, ToPort=3389, PrefixListIds=[{"PrefixListId": "pl-x"}])])
    assert (door.answer.value, shown([door]), shown([door], maybe=True)) == (MAYBE, [], ["tcp 3389"])
    assert door.maybe[0].lists == ("pl-x",)
    assert [m.what for m in door.answer.missing] == ["address list pl-x"]


@pytest.mark.parametrize(
    "written",
    [
        {"IpProtocol": "6"},
        {"IpProtocol": "tcp"},
        {"IpProtocol": "-1"},
        {"IpProtocol": "-1", "FromPort": -1, "ToPort": -1},
    ],
)
def test_how_a_protocol_is_written(written: dict[str, Any]) -> None:
    assert answer(["set", RULE, rule(IpRanges=[{"CidrIp": "0.0.0.0/0"}], **written)]) is YES


def test_a_filter_with_a_word_we_do_not_know() -> None:
    assert answer(["set", "nacls/acl-default/Entries/0/RuleAction", "ponder"]) is MAYBE


def test_the_source_must_get_through_every_gate() -> None:
    """The group lets in one half of the internet, the filter the other one."""
    half = ["set", RULE, rule(IpRanges=[{"CidrIp": "0.0.0.0/1"}])]
    (door,) = doors(half, ["set", "nacls/acl-default/Entries/0/CidrBlock", "128.0.0.0/1"])
    assert (door.answer.value, door.shut_by) == (NO, "subnet filter")
    (door,) = doors(half, ["set", f"{ROUTES}/1/DestinationCidrBlock", "128.0.0.0/1"])
    assert (door.answer.value, door.shut_by) == (NO, "way back")


def test_ports_behind_an_unread_filter_are_only_possible() -> None:
    (door,) = doors(["unread", "nacls"])
    assert (shown([door]), shown([door], maybe=True)) == ([], ["tcp 22"])


# ---- what the door says


def test_the_text_of_each_gate() -> None:
    (door,) = doors()
    assert [(g.name, [p.text for p in g.answer.because]) for g in door.gates] == [
        ("address", ["203.0.113.10 belongs to 10.0.1.10 on eni-web"]),
        ("internet gateway", ["igw-1 is attached to vpc-1"]),
        ("region-wide block", ["Block Public Access is off"]),
        ("subnet filter", ["acl-default lets the traffic in (rule 100), and replies out (rule 100)"]),
        ("security groups", ["sg-web, rule 1: tcp 22 from 0.0.0.0/0"]),
        ("way back", ["rtb-pub sends replies through an internet gateway"]),
    ]


def test_one_office_is_not_called_the_internet() -> None:
    (door,) = doors_to(of_case(case("N36")), "i-web")
    assert crowd(door.ports[0].sources) == "some"
    assert "sg-web, rule 1: tcp 22 from 198.51.100.0/24" in [p.text for p in door.answer.because]


def test_a_shut_group_does_not_hide_a_shut_filter() -> None:
    (door,) = doors(["set", "security_groups/sg-web/IpPermissions", []], *case("N31")["change"])
    says_no = [g.name for g in door.gates if g.answer.value is NO]
    assert says_no == ["subnet filter", "security groups"]


def test_a_group_for_private_addresses_is_what_holds_it_shut() -> None:
    (door,) = doors_to(of_case(case("N37")), "i-web")
    assert door.shut_by == "security groups"
