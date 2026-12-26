"""The network, put together from saved replies."""

from dataclasses import replace
from typing import Any

import pytest
from pictures import HERE, picture
from saved import load
from scans import changed, refused

from cloudsentinel.account.network import build_net
from cloudsentinel.answers import Proof, Value
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.network.inside import inside
from cloudsentinel.network.net import Door, Net, show_ports
from cloudsentinel.network.ways import ways_in

ACCOUNT, SERVER = "111122223333", "i-0a1b2c3d4e5f60001"
NOT_NEEDED = {
    "DescribeVpcs",
    "DescribeVpcBlockPublicAccessExclusions",
}  # the block is off, the address is IPv4
READ = [
    *(
        "DescribeInstances",
        "DescribeNetworkInterfaces",
        "DescribeSubnets",
        "DescribeVpcs",
        "DescribeRouteTables",
    ),
    *("DescribeNetworkAcls", "DescribeSecurityGroups", "DescribeInternetGateways"),
    *("DescribeVpcBlockPublicAccessOptions", "DescribeVpcBlockPublicAccessExclusions"),
]


def built(*replies: Reply) -> Net:
    return build_net(picture(*replies), ACCOUNT)


def ec2(operation: str, **params: str) -> Ask:
    return picture().ask("ec2", operation, **params)


def direct(doors: list[Door]) -> Door:
    (door,) = [d for d in doors if d.kind == "direct"]
    return door


def behind(replies: list[Reply]) -> Door:
    (door,) = [d for d in ways_in(built(*replies), SERVER)[0] if d.kind == "load balancer"]
    return door


def test_the_open_door_of_the_lab() -> None:
    doors, answer = ways_in(built(*load("lab1")), SERVER)
    door = direct(doors)
    assert answer.value is Value.ALLOWED
    assert door.address == "203.0.113.10"
    assert show_ports(door.ports) == "; ".join(f"tcp {n} from the whole internet" for n in (22, 3306, 8080))
    names = [
        "address",
        "internet gateway",
        "region-wide block",
        "subnet filter",
        "security groups",
        "way back",
    ]
    assert [g.name for g in door.gates] == names
    assert all(g.answer.because for g in door.gates)


def followed(proof: Proof, replies: list[Reply]) -> Any:
    at: Any = next(r.content for r in replies if str(r.ask) == proof.ask)
    for step in proof.pointer.split("/")[1:]:
        at = at[int(step)] if isinstance(at, list) else at[step]
    return at


def test_each_proof_leads_to_its_place() -> None:
    replies = load("lab1")
    door = direct(ways_in(built(*replies), SERVER)[0])
    found = {g.name: [followed(p, replies) for p in g.answer.because] for g in door.gates}
    assert found["address"][0]["PublicIp"] == "203.0.113.10"
    assert found["internet gateway"][0]["State"] in ("available", "attached")
    assert found["region-wide block"][0]["InternetGatewayBlockMode"] == "off"
    assert found["subnet filter"][0]["NetworkAclId"]
    assert {rule["FromPort"] for rule in found["security groups"]} == {22, 3306, 8080}
    assert found["way back"][0]["GatewayId"].startswith("igw-")


@pytest.mark.parametrize("operation", READ[1:])
@pytest.mark.parametrize("status", [Status.DENIED, None])
def test_a_refused_call_never_shuts_the_door(operation: str, status: Status | None) -> None:
    others = [r for r in load("lab1") if r.ask != ec2(operation)]
    more = [refused(ec2(operation))] if status else []
    _, answer = ways_in(built(*others, *more), SERVER)
    if operation in NOT_NEEDED:
        assert answer.value is Value.ALLOWED
        return
    assert answer.value is Value.UNKNOWN
    assert any(operation in m.cause for m in answer.missing)
    assert not all(m.blind for m in answer.missing)


@pytest.mark.parametrize("operation", [o for o in READ[1:-2] if o not in NOT_NEEDED])
def test_a_list_of_which_the_page_with_our_record_is_missing(operation: str) -> None:
    others = [r for r in load("lab1") if r.ask != ec2(operation)]

    def empty(content: dict[str, Any]) -> None:
        for rows in content.values():
            if isinstance(rows, list):
                rows.clear()

    cut = replace(changed(load("lab1"), ec2(operation), empty), status=Status.PARTIAL)
    doors, _ = ways_in(built(*others, cut), SERVER)
    assert direct(doors).answer.value is Value.UNKNOWN


def test_address_lists_are_read_when_something_names_them() -> None:
    entries = ec2("GetManagedPrefixListEntries", PrefixListId="pl-0a1b")

    def name_it(content: dict[str, Any]) -> None:
        for group in content["SecurityGroups"]:
            for rule in group["IpPermissions"]:
                rule["IpRanges"], rule["PrefixListIds"] = [], [{"PrefixListId": "pl-0a1b"}]

    groups = ec2("DescribeSecurityGroups")
    replies = [r for r in load("lab1") if r.ask != groups] + [changed(load("lab1"), groups, name_it)]
    p = picture(*replies)
    assert ways_in(build_net(p, ACCOUNT), SERVER)[1].value is Value.UNKNOWN
    assert entries in p.wanted

    offices = Reply(entries, Status.OK, {"Entries": [{"Cidr": "198.51.100.0/24"}]}, replies[0].read_at)
    door = direct(ways_in(built(*replies, offices), SERVER)[0])
    assert show_ports(door.ports[:1]) == "tcp 22 from 198.51.100.0/24"
    assert door.ports[0].lists == ("pl-0a1b",)
    cut = replace(offices, status=Status.PARTIAL)
    assert ways_in(built(*replies, cut), SERVER)[1].value is Value.UNKNOWN
    assert entries.region == HERE


def test_an_empty_account() -> None:
    net = built(*load("empty"))
    assert net.instances == {}
    assert net.cut == {}


# ---- the load balancer of the lab

BALANCER = next(
    r.content["LoadBalancers"][0] for r in load("lab1") if r.ask.operation == "DescribeLoadBalancers"
)
OF_BALANCER = [r.ask for r in load("lab1") if r.ask.service == "elbv2"]


def with_port_80(replies: list[Reply]) -> list[Reply]:
    """The balancer's group lets everybody in on the balancer's port, so its door is open."""
    groups = ec2("DescribeSecurityGroups")

    def let_in(content: dict[str, Any]) -> None:
        for group in content["SecurityGroups"]:
            if group["GroupId"] in BALANCER["SecurityGroups"]:
                rule = {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
                group["IpPermissions"].append(rule)

    return [r for r in replies if r.ask != groups] + [changed(replies, groups, let_in)]


def test_the_balancer_of_the_lab_is_shut_by_its_group() -> None:
    door = behind(load("lab1"))
    assert door.via == BALANCER["LoadBalancerName"]
    assert door.shut_by == "security groups"


def test_the_balancer_opens_once_its_group_does() -> None:
    replies = with_port_80(load("lab1"))
    door = behind(replies)
    assert door.answer.value is Value.ALLOWED
    assert show_ports(door.ports) == "tcp 8080 from the whole internet"
    assert door.outside == (80, 80)
    found = {g.name: [followed(p, replies) for p in g.answer.because] for g in door.gates}
    assert found["load balancer"] == ["internet-facing"]
    assert found["listener"][0][0]["Type"] == "forward"
    assert found["target"][0][0]["Target"]["Id"] == SERVER
    assert all(found.values())


@pytest.mark.parametrize("ask", OF_BALANCER, ids=lambda a: a.operation)
@pytest.mark.parametrize("status", [Status.DENIED, Status.PARTIAL, None])
def test_a_missing_reply_never_shuts_the_balancer(ask: Ask, status: Status | None) -> None:
    replies = with_port_80(load("lab1"))
    others = [r for r in replies if r.ask != ask]
    if status is Status.PARTIAL:

        def empty(content: dict[str, Any]) -> None:
            for rows in content.values():
                rows.clear()

        others.append(replace(changed(replies, ask, empty), status=status))
    elif status:
        others.append(refused(ask))
    doors = [d for d in ways_in(built(*others), SERVER)[0] if d.kind == "load balancer"]
    assert any(d.answer.value is not Value.DENIED for d in doors)
    # The default action already sends everybody to the server, and no setting matters to this balancer
    if ask.operation != "DescribeRules" and not ask.operation.endswith("Attributes"):
        assert all(d.answer.value is Value.UNKNOWN for d in doors)


def test_settings_become_a_dict() -> None:
    arn = BALANCER["LoadBalancerArn"]
    ask = picture().ask("elbv2", "DescribeLoadBalancerAttributes", LoadBalancerArn=arn)
    rows = {"Attributes": [{"Key": "ipv6.deny_all_igw_traffic", "Value": "true"}]}
    replies = load("lab1")
    network = built(*replies, Reply(ask, Status.OK, rows, replies[0].read_at))
    assert network.load_balancers[0]["Attributes"] == {"ipv6.deny_all_igw_traffic": "true"}


def test_databases_come_later() -> None:
    """Until step 25 a question about a database is unknown, not "there is none"."""
    answer = inside(built(*load("lab1")), SERVER, "acme-orders-db-prod-01", 3306)
    assert answer.value is Value.UNKNOWN
    assert answer.missing[0].what == "databases"


@pytest.mark.parametrize(("speaks", "looked_at"), [("ipv4", False), ("dualstack", True)])
def test_rules_of_a_network_balancer(speaks: str, looked_at: bool) -> None:
    """It has rules only if it speaks both IP versions."""
    balancers = picture().ask("elbv2", "DescribeLoadBalancers")

    def of_the_network(content: dict[str, Any]) -> None:
        content["LoadBalancers"][0] |= {"Type": "network", "IpAddressType": speaks}

    replies = [r for r in load("lab1") if r.ask != balancers and r.ask.operation != "DescribeRules"]
    p = picture(*replies, changed(load("lab1"), balancers, of_the_network))
    build_net(p, ACCOUNT)
    assert any(a.operation == "DescribeRules" for a in p.wanted) is looked_at
