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
from cloudsentinel.network.net import Net, show_ports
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


def test_the_open_door_of_the_lab() -> None:
    doors, answer = ways_in(built(*load("lab1")), SERVER)
    (door,) = doors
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
    (door,), _ = ways_in(built(*replies), SERVER)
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
    assert [d.answer.value for d in doors] == [Value.UNKNOWN]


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
    (door,), _ = ways_in(built(*replies, offices), SERVER)
    assert show_ports(door.ports[:1]) == "tcp 22 from 198.51.100.0/24"
    assert door.ports[0].lists == ("pl-0a1b",)
    cut = replace(offices, status=Status.PARTIAL)
    assert ways_in(built(*replies, cut), SERVER)[1].value is Value.UNKNOWN
    assert entries.region == HERE


def test_an_empty_account() -> None:
    net = built(*load("empty"))
    assert net.instances == {}
    assert net.cut == {}
