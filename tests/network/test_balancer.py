"""Doors through a load balancer: what the cases don't cover."""

from typing import Any

import pytest
from network_cases import net, world

from cloudsentinel.answers import ANY, Value
from cloudsentinel.network.addresses import INTERNET4, INTERNET6
from cloudsentinel.network.balancer import lb_doors
from cloudsentinel.network.net import Door

YES, MAYBE, NO = Value.ALLOWED, Value.UNKNOWN, Value.DENIED
LB, TG = "load_balancers/0", "target_groups/arn:tg-1"
LISTENER = f"{LB}/Listeners/0"
FORWARD = [{"Type": "forward", "TargetGroupArn": "arn:tg-1"}]
FIXED = [{"Type": "fixed-response"}]
ANYBODY = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}


def doors(*changes: list[Any], server: str = "i-app", **more: Any) -> list[Door]:
    return lb_doors(net(world(*changes), **more), server)


def answer(*changes: list[Any], server: str = "i-app", **more: Any) -> Value:
    return ANY(*(d.answer for d in doors(*changes, server=server, **more))).value


def group(name: str, *rules: dict[str, Any]) -> list[Any]:
    return ["set", f"security_groups/{name}/IpPermissions", list(rules)]


def tcp(port: int, **who: Any) -> dict[str, Any]:
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, **(who or ANYBODY)}


def rule(number: int, actions: list[Any], *conditions: dict[str, Any]) -> dict[str, Any]:
    return {"Priority": str(number), "Conditions": list(conditions), "Actions": actions}


def office(block: str = "198.51.100.0/24") -> dict[str, Any]:
    return {"Field": "source-ip", "SourceIpConfig": {"Values": [block]}}


# ---- the front


@pytest.mark.parametrize(
    ("code", "expected"),
    [("active", YES), ("active_impaired", YES), ("provisioning", MAYBE), ("failed", NO)],
)
def test_the_state_of_the_balancer(code: str, expected: Value) -> None:
    assert answer(["set", f"{LB}/State/Code", code]) is expected


def test_other_types_of_balancers() -> None:
    assert doors(["set", f"{LB}/Type", "gateway"]) == []
    assert answer(["set", f"{LB}/Type", "something-new"]) is MAYBE


def everybody6(egress: bool) -> list[Any]:
    line = {
        "RuleNumber": 101,
        "Egress": egress,
        "Protocol": "-1",
        "RuleAction": "allow",
        "Ipv6CidrBlock": "::/0",
    }
    return ["append", "nacls/acl-default/Entries", line]


OUT6 = {"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-1", "State": "active"}
IPV6_FRONT = [
    ["set", "subnets/subnet-pub/Ipv6CidrBlockAssociationSet", [{"Ipv6CidrBlock": "2600:1f18::/64"}]],
    ["append", "route_tables/rtb-pub/Routes", OUT6],
    everybody6(egress=False),
    everybody6(egress=True),
    group("sg-lb", tcp(443)),
]


def families(kind: str, *changes: list[Any]) -> list[tuple[int, ...]]:
    found = doors(*IPV6_FRONT, ["set", f"{LB}/IpAddressType", kind], *changes)
    return [tuple(sorted({r[0] for p in d.ports for r in p.sources})) for d in found]


def test_each_ip_version_is_a_door_of_its_own() -> None:
    assert families("ipv4") == [(4,)]
    assert families("dualstack") == [(4,), (6,)]
    assert families("dualstack-without-public-ipv4") == [(6,)]


def test_a_balancer_can_keep_ipv6_out() -> None:
    switch = ["set", f"{LB}/Attributes", {"ipv6.deny_all_igw_traffic": "true"}]
    assert families("dualstack", switch) == [(4,), ()]


@pytest.mark.parametrize(("kind", "expected"), [("application", NO), ("network", YES)])
def test_a_balancer_without_a_group(kind: str, expected: Value) -> None:
    from_subnet = tcp(8080, IpRanges=[{"CidrIp": "10.0.1.0/24"}])
    changes = [["set", f"{LB}/Type", kind], ["set", f"{LB}/SecurityGroups", []], group("sg-app", from_subnet)]
    hidden = ["set", f"{TG}/Attributes", {"preserve_client_ip.enabled": "false"}]
    assert answer(*changes, hidden) is expected


# ---- the gates together


def one_office_at_the_front(block: str) -> list[Any]:
    return group("sg-lb", tcp(443, IpRanges=[{"CidrIp": block}]))


def test_each_gate_lets_in_somebody_else() -> None:
    rules = ["set", f"{LISTENER}/Rules", [rule(1, FORWARD, office())]]
    changes = [["set", f"{LISTENER}/DefaultActions", FIXED], rules]
    (door,) = doors(*changes, one_office_at_the_front("203.0.113.0/24"))
    assert door.answer.value is NO
    assert door.shut_by == "all together"
    (door,) = doors(*changes, one_office_at_the_front("198.51.0.0/16"))
    assert door.answer.value is YES
    assert door.ports[0].sources == ((4, *_span("198.51.100.0", 256)),)


def _span(first: str, count: int) -> tuple[int, int]:
    a, b, c, d = map(int, first.split("."))
    start = (a << 24) + (b << 16) + (c << 8) + d
    return start, start + count - 1


def test_who_gets_in_rests_on_something_unread() -> None:
    """One office surely gets through the front. Whether the listener's office does, an unread list decides."""
    listed = {"IpRanges": [{"CidrIp": "203.0.113.0/24"}], "PrefixListIds": [{"PrefixListId": "pl-unread"}]}
    rules = ["set", f"{LISTENER}/Rules", [rule(1, FORWARD, office())]]
    changes = [["set", f"{LISTENER}/DefaultActions", FIXED], rules, group("sg-lb", tcp(443, **listed))]
    (door,) = doors(*changes)
    assert door.answer.value is MAYBE
    assert door.ports == ()
    assert door.maybe != ()


# ---- which balancer leads here


def test_unread_targets_are_an_open_end() -> None:
    (door,) = doors(["unread", f"{TG}/Targets"])
    assert door.answer.value is MAYBE
    assert all(m.blind for m in door.answer.missing)


def test_a_target_by_address_without_all_cards() -> None:
    by_address = ["set", f"{TG}/Targets/0/Id", "10.0.2.99"]
    assert answer(by_address) is NO
    assert answer(by_address, cut={"enis": "the call"}) is MAYBE


def test_a_target_we_can_not_place_does_not_hide_the_next_one() -> None:
    targets = [
        {"Id": "10.0.2.99", "Port": 8080, "State": "healthy"},
        {"Id": "i-app", "Port": 8080, "State": "healthy"},
    ]
    found = doors(["set", f"{TG}/Targets", targets], cut={"enis": "the call"})
    assert {d.answer.value for d in found} == {MAYBE, YES}


def test_a_server_that_is_gone() -> None:
    assert doors(["set", "instances/i-app/State/Name", "terminated"]) == []


def test_the_first_card_is_on_a_page_that_did_not_come() -> None:
    second = ["set", "enis/eni-app/Attachment/DeviceIndex", 1]
    assert answer(second) is MAYBE


# ---- the listener


def listener(default: list[Any], *rules: dict[str, Any]) -> list[Any]:
    return doors(["set", f"{LISTENER}/DefaultActions", default], ["set", f"{LISTENER}/Rules", list(rules)])


def test_a_listener_for_tcp_and_udp() -> None:
    changes = [
        ["set", f"{LB}/Type", "network"],
        ["set", f"{LB}/SecurityGroups", []],
        ["set", f"{LISTENER}/Protocol", "TCP_UDP"],
        ["set", f"{TG}/Protocol", "TCP_UDP"],
        group("sg-app", tcp(8080), {**tcp(8080), "IpProtocol": "udp"}),
    ]
    assert [d.ports[0].proto for d in doors(*changes)] == ["tcp", "udp"]


def test_the_lowest_number_comes_first() -> None:
    """9 comes before 10, also when both are written as text."""
    everybody = {"Field": "path-pattern", "PathPatternConfig": {"Values": ["*"]}}
    assert listener(FIXED, rule(10, FORWARD), rule(9, FIXED, everybody))[0].answer.value is NO
    assert listener(FIXED, rule(9, FORWARD), rule(10, FIXED, everybody))[0].answer.value is YES


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ({"Field": "path-pattern", "PathPatternConfig": {"Values": ["/*"]}}, NO),
        ({"Field": "path-pattern", "Values": ["*"]}, NO),
        ({"Field": "path-pattern", "PathPatternConfig": {"Values": ["/admin*"]}}, YES),
        ({"Field": "host-header", "HostHeaderConfig": {"Values": ["*"]}}, NO),
        ({"Field": "host-header", "HostHeaderConfig": {"Values": ["acme.example"]}}, YES),
        ({"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X", "Values": ["*"]}}, YES),
    ],
)
def test_which_rule_uses_everybody_up(condition: dict[str, Any], expected: Value) -> None:
    """The client writes the path, the host and the headers. So such a rule keeps nobody from the default action."""
    assert listener(FORWARD, rule(1, FIXED, condition))[0].answer.value is expected


def test_a_network_balancer_tells_ip_versions_apart() -> None:
    only4 = {"Field": "source-ip", "SourceIpConfig": {"IpAddressType": "ipv4"}}
    rules = ["set", f"{LISTENER}/Rules", [rule(1, FORWARD, only4)]]
    kind = ["set", f"{LB}/IpAddressType", "dualstack"]
    found = doors(*IPV6_FRONT, kind, ["set", f"{LISTENER}/DefaultActions", FIXED], rules)
    assert [d.answer.value for d in found] == [YES, NO]


@pytest.mark.parametrize(("mode", "expected"), [("off", YES), ("passthrough", YES), ("verify", MAYBE)])
def test_a_client_certificate(mode: str, expected: Value) -> None:
    assert answer(["set", f"{LISTENER}/MutualAuthentication", {"Mode": mode}]) is expected


def test_unread_rules() -> None:
    (door,) = doors(["unread", f"{LISTENER}/Rules"])
    assert door.answer.value is MAYBE
    assert not all(m.blind for m in door.answer.missing)  # the default action sends to this server
    (door,) = doors(["unread", f"{LISTENER}/Rules"], ["set", f"{LISTENER}/DefaultActions", FIXED])
    assert door.answer.value is MAYBE
    assert all(m.blind for m in door.answer.missing)  # nothing we read does


def test_a_running_server_with_a_target_in_the_wrong_state() -> None:
    wrong = {"Id": "i-app", "Port": 8080, "State": "unused", "Reason": "Target.InvalidState"}
    assert answer(["set", f"{TG}/Targets/0", wrong]) is NO


def test_a_state_we_do_not_know() -> None:
    assert answer(["set", f"{TG}/Targets/0/State", "dancing"]) is MAYBE


def test_an_unhealthy_target_beside_a_healthy_one() -> None:
    other = {"Id": "i-web", "Port": 8080, "State": "healthy"}
    (door,) = doors(["set", f"{TG}/Targets/0/State", "unhealthy"], ["append", f"{TG}/Targets", other])
    assert door.answer.value is YES
    assert "sends nothing to it, because it is unhealthy" in door.gates[-1].answer.because[0].text


# ---- from the balancer to the server


def entry(number: int, action: str, block: str, egress: bool = False) -> dict[str, Any]:
    return {
        "RuleNumber": number,
        "Egress": egress,
        "Protocol": "-1",
        "RuleAction": action,
        "CidrBlock": block,
    }


def app_filter(*lines: dict[str, Any]) -> list[Any]:
    """The server's subnet gets a filter of its own."""
    own = {"NetworkAclId": "acl-app", "VpcId": "vpc-1", "IsDefault": False}
    return [
        "set",
        "nacls/acl-app",
        own | {"Associations": [{"SubnetId": "subnet-app"}], "Entries": list(lines)},
    ]


NOT_DEFAULT = [
    "set",
    "nacls/acl-default/Associations",
    [{"SubnetId": "subnet-pub"}, {"SubnetId": "subnet-db"}],
]
OPEN = [entry(100, "allow", "0.0.0.0/0"), entry(100, "allow", "0.0.0.0/0", True)]


def test_the_filter_of_the_servers_subnet() -> None:
    assert answer(NOT_DEFAULT, app_filter(*OPEN)) is YES
    assert answer(NOT_DEFAULT, app_filter(entry(90, "deny", "10.0.1.0/24"), *OPEN)) is NO
    assert answer(NOT_DEFAULT, app_filter(OPEN[0])) is NO  # no reply gets out


def test_a_balancer_in_the_servers_own_subnet() -> None:
    """No filter stands between them. The filter still acts on the way in from the internet."""
    lines = [*OPEN, entry(90, "deny", "10.0.1.0/24")]
    move = [["set", "enis/eni-app/SubnetId", "subnet-pub"], ["set", "nacls/acl-default/Entries", lines]]
    assert answer(*move) is YES


HALF = group("sg-app", tcp(8080, IpRanges=[{"CidrIp": "10.0.1.0/25"}]))


def balancer_card(address: str, name: str = "lb-1", subnet: str = "subnet-pub") -> list[Any]:
    card = {"NetworkInterfaceId": f"eni-{address}", "VpcId": "vpc-1", "SubnetId": subnet, "Groups": []}
    card |= {"Description": f"ELB app/{name}/50dc6c49", "PrivateIpAddresses": [{"PrivateIpAddress": address}]}
    return ["set", f"enis/eni-{address}", card]


def test_the_exact_address_of_the_balancer() -> None:
    assert answer(HALF) is MAYBE  # it may be in the other half of its subnet
    assert answer(HALF, balancer_card("10.0.1.20")) is YES
    assert answer(HALF, balancer_card("10.0.1.200")) is NO
    assert answer(HALF, balancer_card("10.0.1.20"), balancer_card("10.0.1.200")) is MAYBE
    assert answer(HALF, balancer_card("10.0.1.20", name="lb-10")) is MAYBE
    assert answer(HALF, balancer_card("10.0.1.20", subnet="subnet-db")) is MAYBE


OFFICE = group("sg-app", tcp(8080, IpRanges=[{"CidrIp": "198.51.100.0/24"}]))
SUBNET = group("sg-app", tcp(8080, IpRanges=[{"CidrIp": "10.0.1.0/24"}]))


@pytest.mark.parametrize(
    ("target", "keeps"),
    [
        ({"TargetType": "instance", "Protocol": "TCP"}, True),
        ({"TargetType": "ip", "Protocol": "TCP"}, False),
        ({"TargetType": "ip", "Protocol": "TLS"}, False),
        ({"TargetType": "ip", "Protocol": "TCP_UDP"}, True),
        (
            {
                "TargetType": "instance",
                "Protocol": "TCP",
                "Attributes": {"preserve_client_ip.enabled": "false"},
            },
            False,
        ),
        ({"TargetType": "ip", "Protocol": "TCP", "Attributes": {"preserve_client_ip.enabled": "true"}}, True),
        (
            {"TargetType": "ip", "Protocol": "UDP", "Attributes": {"preserve_client_ip.enabled": "false"}},
            True,
        ),
    ],
)
def test_whose_address_a_target_sees(target: dict[str, Any], keeps: bool) -> None:
    """https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html"""
    made = [["set", f"{LB}/Type", "network"], *(["set", f"{TG}/{k}", v] for k, v in target.items())]
    assert answer(*made, OFFICE) is (YES if keeps else NO)
    assert answer(*made, SUBNET) is (NO if keeps else YES)


def test_an_application_balancer_never_keeps_the_client() -> None:
    switch = ["set", f"{TG}/Attributes", {"preserve_client_ip.enabled": "true"}]
    assert answer(switch, OFFICE) is NO


def test_from_ipv6_to_ipv4_the_client_is_lost() -> None:
    both = [["set", f"{LB}/Type", "network"], ["set", f"{LB}/IpAddressType", "dualstack"]]
    (four, six) = doors(*IPV6_FRONT, *both, group("sg-app", tcp(8080, IpRanges=[{"CidrIp": "10.0.1.0/24"}])))
    assert (four.answer.value, six.answer.value) == (NO, YES)
    assert six.ports[0].sources == INTERNET6


def test_an_unread_list_in_the_servers_group() -> None:
    listed = group("sg-app", tcp(8080, PrefixListIds=[{"PrefixListId": "pl-unread"}]))
    assert answer(listed) is MAYBE


# ---- a balancer behind a balancer


OUTER = {
    **{
        "LoadBalancerArn": "arn:nlb",
        "LoadBalancerName": "nlb",
        "Scheme": "internet-facing",
        "Type": "network",
    },
    **{"VpcId": "vpc-1", "State": {"Code": "active"}, "SecurityGroups": []},
    "AvailabilityZones": [{"ZoneName": "a", "SubnetId": "subnet-pub"}],
    "Listeners": [
        {"Port": 80, "DefaultActions": [{"Type": "forward", "TargetGroupArn": "arn:tg-alb"}], "Rules": []}
    ],
}
MIDDLE = {
    **{"TargetGroupArn": "arn:tg-alb", "TargetType": "alb"},
    "Targets": [{"Id": "arn:lb-1", "Port": 443, "State": "healthy"}],
}
CHAIN = [
    ["set", f"{LB}/Scheme", "internal"],
    ["append", "load_balancers", OUTER],
    ["set", "target_groups/arn:tg-alb", MIDDLE],
]


def test_a_chain_of_two() -> None:
    (door,) = [d for d in doors(*CHAIN) if d.answer.value is YES]
    assert door.via == "nlb, lb-1"
    assert door.outside == (80, 80)
    assert door.ports[0].sources == INTERNET4


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (["set", "target_groups/arn:tg-alb/Targets/0/Port", 80], NO),  # the inner one doesn't listen there
        (["set", "target_groups/arn:tg-alb/Targets/0/State", "draining"], NO),
        (["set", f"{LB}/State/Code", "failed"], NO),
        (["set", f"{LB}/State/Code", "provisioning"], MAYBE),
        (["unread", "target_groups/arn:tg-alb/Targets"], MAYBE),
        (one_office_at_the_front("10.0.1.0/24"), NO),  # the inner one sees the real client
        (one_office_at_the_front("198.51.100.0/24"), YES),
    ],
)
def test_what_shuts_a_chain(change: list[Any], expected: Value) -> None:
    assert answer(*CHAIN, change) is expected


def test_the_inner_balancer_must_listen_on_the_targets_port() -> None:
    both = group("sg-lb", tcp(443), tcp(80))
    assert answer(*CHAIN, both) is YES
    assert answer(*CHAIN, both, ["set", "target_groups/arn:tg-alb/Targets/0/Port", 80]) is NO
