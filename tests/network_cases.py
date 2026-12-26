"""Turns the cases in `tests/network/cases.json` into the shapes of the product."""

import copy
import json
from dataclasses import fields
from pathlib import Path
from typing import Any

from cloudsentinel.answers import ANY, Answer, Unread
from cloudsentinel.network.addresses import INTERNET4, cidr, size, union
from cloudsentinel.network.balancer import lb_doors
from cloudsentinel.network.direct import direct_doors
from cloudsentinel.network.inside import inside
from cloudsentinel.network.net import AddressList, Door, Net

_FILE = json.loads((Path(__file__).parent / "network" / "cases.json").read_text())
BASE: dict[str, Any] = _FILE["base"]
CASES: list[dict[str, Any]] = _FILE["cases"]
ACCOUNT = "111122223333"
BUILT = 14  # doors of later steps don't exist yet


def world(*changes: list[Any]) -> dict[str, Any]:
    """The small network with some changes: [set|append|remove|unread, path, value]."""
    made = copy.deepcopy(BASE)
    for how, path, *value in changes:
        *up, last = path.split("/")
        at: Any = made
        for step in up:
            at = at[int(step)] if type(at) is list else at[step]
        key: Any = int(last) if type(at) is list else last
        if how == "remove":
            del at[key]
        elif how == "append":
            at[key].append(copy.deepcopy(value[0]))
        else:
            at[key] = Unread(f"the call for {path}", path) if how == "unread" else copy.deepcopy(value[0])
    return made


def net(made: dict[str, Any], **more: Any) -> Net:
    made = copy.copy(made)
    lists = {
        name: AddressList(name, "", union(*map(cidr, ranges))) if type(ranges) is list else ranges
        for name, ranges in made["prefix_lists"].items()
    }
    for subnet, kind in made["igw_firewall"].items():  # AWS has it in the subnet's record
        if type(made["subnets"]) is dict and subnet in made["subnets"]:
            made["subnets"][subnet]["NetworkFirewallConnectivityType"] = kind
    known = {f.name for f in fields(Net)}
    return Net(
        **{k: v for k, v in made.items() if k in known} | {"account": ACCOUNT, "prefix_lists": lists} | more
    )


def of_case(case: dict[str, Any]) -> Net:
    return net(world(*case["change"]))


def case(number: str) -> dict[str, Any]:
    return next(c for c in CASES if c["id"] == number)


def shown(doors: list[Door], maybe: bool = False) -> list[str]:
    pieces = {p for d in doors for p in (d.maybe if maybe else d.ports)}
    return sorted({f"{p.proto} {p.first}" + (f"-{p.last}" if p.last > p.first else "") for p in pieces})


def problems(case: dict[str, Any], doors: list[Door], answer: Answer) -> list[str]:
    """Empty if the case is right."""
    best = [d for d in doors if d.answer.value is answer.value]
    got: dict[str, Any] = {"expect": answer.value.name.lower()}
    if doors and got["expect"] == "allowed":  # from server to server there are no doors
        got["ports"] = shown(best)
        most = max(size(p.sources) for d in best for p in d.ports)
        got["sources"] = "internet" if most == size(INTERNET4) else most
    got["maybe"] = shown(doors, maybe=True)
    got["unknown_doors"] = sum(d.answer.value.name == "UNKNOWN" for d in doors)
    got["latent"] = bool(best) and all(d.latent for d in best)
    got["blind"] = any(m.blind for m in answer.missing)
    return [f"{k}: {got.get(k)} instead of {case[k]}" for k in got if k in case and got[k] != case[k]] + [
        f"{k}: missing" for k in ("ports", "sources") if k in case and k not in got
    ]


def doors_to(network: Net, server: str) -> list[Door]:
    return [*direct_doors(network, server), *lb_doors(network, server)]


def ask(network: Net, question: str) -> tuple[list[Door], Answer]:
    who, to = question.split(" to ")
    if who == "internet":
        doors = doors_to(network, to)
        return doors, ANY(*(d.answer for d in doors))
    return [], inside(network, who, to)


def judge(case: dict[str, Any]) -> list[str]:
    return problems(case, *ask(of_case(case), case["ask"]))
