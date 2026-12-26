"""What must hold for every network: random mixes of the changes that the cases make."""

import random
from typing import Any

from hypothesis import given
from hypothesis import strategies as st
from network_cases import BUILT, CASES, doors_to, net, world

from cloudsentinel.answers import ANY, NotRead, Value
from cloudsentinel.network.addresses import EMPTY, cidr, intersect, subtract, union
from cloudsentinel.network.net import Net

CHANGES = [c["change"] for c in CASES if c["step"] <= BUILT and c["change"]]


@st.composite
def mixes(draw: st.DrawFn) -> dict[str, Any]:
    """Some changes don't fit together, for example two that remove the same thing. Those are left out."""
    changes: list[Any] = []
    for more in draw(st.lists(st.sampled_from(CHANGES), max_size=3)):
        try:
            made = world(*changes, *more)
            if any(b["Listeners"] is None for b in made["load_balancers"]):  # the same balancer twice
                continue
        except (KeyError, IndexError, TypeError, NotRead):
            continue
        changes += more
    return world(*changes)


def summary(network: Net) -> tuple[Value, set[Any]]:
    doors = doors_to(network, "i-web")
    return ANY(*(d.answer for d in doors)).value, {
        (d.address, d.answer.value, d.ports, d.maybe) for d in doors
    }


def shuffled(thing: Any, dice: random.Random) -> Any:
    if type(thing) is dict:
        return {k: shuffled(v, dice) for k, v in dice.sample(list(thing.items()), len(thing))}
    if type(thing) is list:
        return dice.sample([shuffled(v, dice) for v in thing], len(thing))
    return thing


@given(mixes(), st.randoms(use_true_random=False))
def test_the_order_never_matters(made: dict[str, Any], dice: random.Random) -> None:
    before = summary(net(made))
    assert summary(net(shuffled(made, dice))) == before


@given(mixes())
def test_the_internet_in_two_halves(made: dict[str, Any]) -> None:
    before = summary(net(made))
    if type(made["security_groups"]) is not dict:
        return
    for group in made["security_groups"].values():
        for rule in list(group["IpPermissions"]):
            if {"CidrIp": "0.0.0.0/0"} in rule["IpRanges"]:
                rule["IpRanges"] = [{"CidrIp": "0.0.0.0/1"}, {"CidrIp": "128.0.0.0/1"}]
            if rule.get("ToPort", 0) > rule.get("FromPort", 0) + 1 and rule["IpProtocol"] == "tcp":
                group["IpPermissions"].append({**rule, "FromPort": rule["FromPort"] + 1})
                rule["ToPort"] = rule["FromPort"]
    assert summary(net(made)) == before


def reach(network: Net) -> dict[tuple[str, int], Any]:
    """Who may come in, on some ports."""
    out: dict[tuple[str, int], Any] = {}
    for door in doors_to(network, "i-web"):
        if door.answer.value is not Value.DENIED:
            for p in (*door.ports, *door.maybe):
                for port in (22, 80, 443, 3389):
                    if p.first <= port <= p.last:
                        out[p.proto, port] = union(out.get((p.proto, port), EMPTY), p.sources)
    return out


@given(mixes(), st.data())
def test_less_allowed_never_opens_anything(made: dict[str, Any], data: st.DataObject) -> None:
    before = reach(net(made))
    what = data.draw(st.sampled_from(["rule", "line"]))
    if what == "rule" and type(made["security_groups"]) is dict:
        rules = made["security_groups"].get("sg-web", {}).get("IpPermissions", [])
        if rules:
            del rules[data.draw(st.integers(0, len(rules) - 1))]
    elif type(made["nacls"]) is dict:
        block = data.draw(st.sampled_from(["0.0.0.0/0", "0.0.0.0/2", "198.51.100.0/24"]))
        line = {"RuleNumber": data.draw(st.integers(1, 300)) * 2 + 1, "Egress": data.draw(st.booleans())}
        line |= {"Protocol": "-1", "RuleAction": "deny", "CidrBlock": block}
        made["nacls"]["acl-default"]["Entries"].append(line)
    for port, sources in reach(net(made)).items():
        assert not subtract(sources, before.get(port, EMPTY))


def front(made: dict[str, Any], via: str) -> list[str] | None:
    """The groups at the front of a door. None: it has none, and lets everybody in."""
    if not via:
        return [g["GroupId"] for e in made["enis"].values() for g in e["Groups"]]
    name = via.partition(",")[0]
    lb = next(b for b in made["load_balancers"] if b["LoadBalancerName"] == name)
    return lb.get("SecurityGroups") or None


@given(mixes())
def test_nobody_comes_in_whom_the_front_does_not_name(made: dict[str, Any]) -> None:
    if type(made["security_groups"]) is not dict or type(made["enis"]) is not dict:
        return
    for door in doors_to(net(made), "i-web") + doors_to(net(made), "i-app"):
        if not door.ports or (groups := front(made, door.via)) is None:
            continue
        rules = [r for g in groups for r in made["security_groups"].get(g, {}).get("IpPermissions", [])]
        named = EMPTY
        for rule in rules:
            named = union(named, *(cidr(r["CidrIp"]) for r in rule.get("IpRanges", [])))
            named = union(named, *(cidr(r["CidrIpv6"]) for r in rule.get("Ipv6Ranges", [])))
            for x in rule.get("PrefixListIds", []):
                named = union(named, *map(cidr, made["prefix_lists"].get(x["PrefixListId"], [])))
        for p in door.ports:
            assert intersect(p.sources, named) == p.sources
