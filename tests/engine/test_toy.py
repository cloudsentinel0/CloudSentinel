"""A tiny account with 11 switches, in all 2,048 settings, against a second program that simply plays the attacker."""

import itertools
from collections import deque

import pytest
from looks import INTERNET, rule

from cloudsentinel.answers import Answer, no, yes
from cloudsentinel.engine.discover import discover
from cloudsentinel.engine.rules import Args, Fact, Open, Options

SWITCHES = (
    *("port_open", "send_command", "attach", "deny_attach", "ci_assume", "web_assume"),
    *("boundary", "web_pass", "web_run", "ci_run", "circle"),
)
ROLES = ("web-role", "ci-role", "batch-role", "admin-role")
CARRIES = {("web-01", "web-role"), ("ci-01", "ci-role")}
GOAL = Fact("reads", ("customer-data",))
Setting = dict[str, bool]

RULES = [
    rule("ENTER", "outside(E); reaches(E, I)", "runs_code(I)", assumes="a login on {I}"),
    rule("SERVER-ROLE", "runs_code(I); carries(I, R)", "holds(R)"),
    rule("SEND-COMMAND", "holds(X); can(X, ssm:SendCommand, I)", "runs_code(I)", who="X"),
    rule("ATTACH", "holds(X); can(X, iam:AttachRolePolicy, R)", "boosted(R)", who="X"),
    rule("USE-BOOSTED", "holds(R); boosted(R); stronger(R, B)", "holds(B)"),
    rule("ASSUME", "holds(X); can(X, sts:AssumeRole, R)", "holds(R)", who="X"),
    rule("LAUNCH", "holds(X); can(X, iam:PassRole, R); can(X, ec2:RunInstances, any)", "holds(R)", who="X"),
    rule("READ", "holds(X); can(X, s3:GetObject, B)", "reads(B)", who="X"),
]
THINGS = {
    "ssm:SendCommand": ("ci-01",),
    "iam:AttachRolePolicy": ROLES,
    "sts:AssumeRole": ROLES,
    "iam:PassRole": ROLES,
    "ec2:RunInstances": ("any",),
    "s3:GetObject": ("customer-data",),
}


class ToyLook:
    def __init__(self, on: Setting) -> None:
        self.on = on

    def options(self, name: str, args: Open) -> Options:
        first = args[0] or ""
        if name == "reaches":
            return Options((("internet", "web-01"),))
        if name == "carries":
            return Options(tuple(sorted(CARRIES)))
        if name == "stronger":
            return Options(((first, first + "+"),))
        return Options(tuple((first, str(args[1]), thing) for thing in THINGS[str(args[1])]))

    def ask(self, name: str, args: Args) -> Answer:
        if name == "can":
            return yes() if self.can(*args) else no()
        if name == "reaches":
            return yes() if self.on["port_open"] else no()
        if name == "carries":
            return yes() if args in CARRIES else no()
        return yes()

    def can(self, who: str, action: str, thing: str) -> bool:
        on, role = self.on, who.removesuffix("+")
        match action:
            case "ssm:SendCommand":
                return role == "web-role" and on["send_command"]
            case "iam:AttachRolePolicy":
                return (role, thing) == ("web-role", "batch-role") and on["attach"] and not on["deny_attach"]
            case "sts:AssumeRole":
                switches = {("ci-role", "batch-role"): "ci_assume", ("web-role", "batch-role"): "web_assume"}
                switches[("batch-role", "ci-role")] = "circle"
                return (role, thing) in switches and on[switches[(role, thing)]]
            case "iam:PassRole":
                return (role, thing) == ("web-role", "admin-role") and on["web_pass"]
            case "ec2:RunInstances":
                return (role == "web-role" and on["web_run"]) or (role == "ci-role" and on["ci_run"])
            case _:
                return role == "admin-role" or (who == "batch-role+" and not on["boundary"])


def play(on: Setting) -> bool:
    """Every order of single moves, each made by one identity. Shares no code with the engine."""
    if not on["port_open"]:
        return False
    start = (frozenset({"web-role"}), frozenset[str]())
    seen, todo = {start}, deque([start])
    while todo:
        mine, stronger = todo.popleft()
        for me in mine:
            if me == "admin-role" or (me == "batch-role" and me in stronger and not on["boundary"]):
                return True
            after = []
            if me == "web-role":
                if on["send_command"]:
                    after.append((mine | {"ci-role"}, stronger))
                if on["attach"] and not on["deny_attach"]:
                    after.append((mine, stronger | {"batch-role"}))
                if on["web_assume"]:
                    after.append((mine | {"batch-role"}, stronger))
                if on["web_pass"] and on["web_run"]:
                    after.append((mine | {"admin-role"}, stronger))
            if me == "ci-role" and on["ci_assume"]:
                after.append((mine | {"batch-role"}, stronger))
            if me == "batch-role" and on["circle"]:
                after.append((mine | {"ci-role"}, stronger))
            for state in after:
                if state not in seen:
                    seen.add(state)
                    todo.append(state)
    return False


@pytest.mark.parametrize("first", [False, True])
@pytest.mark.parametrize("second", [False, True])
def test_every_setting(first: bool, second: bool) -> None:
    real = 0
    for rest in itertools.product([False, True], repeat=len(SWITCHES) - 2):
        on = dict(zip(SWITCHES, (first, second, *rest), strict=True))
        truth = play(on)
        assert (GOAL in discover(RULES, ToyLook(on), [INTERNET]).facts) is truth, on
        real += truth
    assert (
        real
        == {(False, False): 0, (False, True): 0, (True, False): REAL[0], (True, True): REAL[1]}[first, second]
    )


REAL = (152, 164)
