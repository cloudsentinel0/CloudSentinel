"""What we say about a server, in every state, and what we never say."""

import re
from collections.abc import Iterator

import pytest
from pydantic import BaseModel
from results import Mark, finish
from variants import (
    BACKUPS,
    CUSTOMERS,
    EVERYBODY,
    NUMBER,
    Change,
    Copy,
    allow,
    block_public,
    both,
    boundary,
    bucket_policy,
    inner_balancer,
    lab,
    no_address,
    open_ports,
    port,
    second_server,
    stopped,
    without_bucket,
)

from cloudsentinel.engine.result import Result, ServerView
from cloudsentinel.report.notices import HowItEnded

NOTHING_BEHIND = both(
    without_bucket(CUSTOMERS), without_bucket(BACKUPS), block_public(BACKUPS), bucket_policy(BACKUPS)
)
SHUT = open_ports()
NOT_YET = (
    "Not looked at yet: Global Accelerator, CloudFront private origins, classic load balancers,"
    " API Gateway links, Verified Access."
)
READS = "Its role reads customer records and payments backups."


def refuse(service: str, operation: str, **params: str) -> Change:
    return lambda a: a.refuse(a.ask(service, operation, **params))


def server(*changes: Change) -> ServerView:
    return finish(lab(both(*changes))).servers[0]


def said(one: ServerView) -> tuple[str, str]:
    return one.state, one.title


def test_the_lab() -> None:
    one = server()
    assert said(one) == ("path", "Two ways to your data")
    assert one.say == f"Open to the internet on three ports. {READS}"
    assert one.next == "Nothing more to look at from here."
    assert [b.thing.name for b in one.behind] == [CUSTOMERS, BACKUPS]
    assert [(d.kind, d.answer, d.shut_by) for d in one.doors] == [
        ("direct", "allowed", None),
        ("load balancer", "denied", "security groups"),
    ]
    assert [p.ports for p in one.doors[0].ports] == ["22", "3306", "8080"]


@pytest.mark.parametrize(
    ("change", "text"),
    [
        (open_ports(port(22)), "Open to the internet on port 22."),
        (open_ports(port(22, "198.51.100.0/24")), "Open to 198.51.100.0/24 on port 22."),
        (
            open_ports({"IpProtocol": "-1", "IpRanges": [{"CidrIp": EVERYBODY}]}),
            "Open to the internet on every port.",
        ),
        (
            open_ports(port(8000) | {"ToPort": 8100}),
            "Open to the internet on ports 8000 to 8100.",
        ),
    ],
)
def test_the_way_in(change: Change, text: str) -> None:
    assert server(change).say.startswith(text)


@pytest.mark.row(71)
def test_only_one_office_may_connect() -> None:
    """Nothing about these paths may speak of the internet."""
    found = finish(lab(open_ports(port(22, "198.51.100.0/24"))))
    ways = [p for p in found.paths if p.through_server]
    assert [(p.severity.likelihood, p.start.name) for p in ways] == [("low", "198.51.100.0/24")] * 2
    for path in ways:
        shown = [t for t in texts(path) if "internet" in t.lower()]
        assert [t for t in shown if t != "internet"] == []  # the ID of the start
    assert "internet" not in found.servers[0].say


def texts(shape: object) -> Iterator[str]:
    """Everything a person may read in it. Proofs are about the network and may name its gateway."""
    if isinstance(shape, BaseModel):
        for name, value in shape:
            if name not in ("proofs", "learn_more"):
                yield from texts(value)
    elif isinstance(shape, list | tuple):
        for one in shape:
            yield from texts(one)
    elif isinstance(shape, dict):
        yield from texts(list(shape.values()))
    elif type(shape) is str:
        yield shape


@pytest.mark.row(97)
def test_open_with_nothing_behind_it() -> None:
    found = finish(lab(NOTHING_BEHIND))
    one = found.servers[0]
    assert found.paths == []
    assert said(one) == ("open", "Open, nothing behind it")
    assert one.say == "Open to the internet on three ports. Its role reaches nothing that we look at."
    assert "open-door" in {f.kind for f in found.findings if f.key in one.findings}


@pytest.mark.row(98)
@pytest.mark.parametrize(
    ("change", "first"),
    [
        (SHUT, "Only the closed ports keep people out."),
        (lambda a: a.routes.pop(), "Only the missing route to the internet keeps people out."),
        (
            both(SHUT, lambda a: a.routes.pop()),
            "Two things keep people out: the closed ports and the missing route to the internet.",
        ),
        (both(no_address, inner_balancer), "It has no public address."),
    ],
    ids=["ports", "route", "both", "address"],
)
def test_data_without_a_door(change: Change, first: str) -> None:
    one = server(change)
    assert said(one) == ("closed", "Shut, with data behind it")
    assert one.say == f"{first} {NOT_YET} {READS}"
    assert all(d.shut_by for d in one.doors)


@pytest.mark.row(80)
def test_a_shut_server_says_what_we_did_not_look_at() -> None:
    assert "Not looked at yet: Global Accelerator, CloudFront private origins" in server(SHUT).say


@pytest.mark.row(99)
def test_no_door_and_no_data() -> None:
    assert said(server(SHUT, NOTHING_BEHIND)) == ("quiet", "Nothing found")


@pytest.mark.row(99)
@pytest.mark.parametrize(
    "change",
    [
        refuse("iam", "GetAccountAuthorizationDetails"),
        lambda a: a.statements.append(allow("sqs:*")),
        lambda a: a.statements.append(allow("*", "arn:aws:dynamodb:*:*:table/x")),
    ],
    ids=["role not read", "a service that we don't cover", "anything on a table"],
)
def test_nothing_found_so_far(change: Change) -> None:
    """ "Nothing found" would be more than we know."""
    one = server(SHUT, NOTHING_BEHIND, change)
    assert said(one) == ("quiet", "Nothing found so far")
    assert "couldn't read" in one.say or "doesn't look at" in one.say or "only looks at" in one.say


@pytest.mark.row(72)
def test_a_stopped_server() -> None:
    found = finish(lab(stopped))
    one = found.servers[0]
    assert said(one) == ("closed", "Stopped, with data behind it")
    assert one.say == f"Stopped since March. Starting it again would open a way to your data. {READS}"
    assert not one.running
    assert (one.doors[0].answer, one.doors[0].shut_by) == ("denied", "stopped")
    seen = next(f for f in found.findings if f.kind == "stopped-but-open")
    assert (seen.title, seen.severity.level) == ("Would be open after a start", "medium")
    assert not any(p.through_server for p in found.paths)


@pytest.mark.row(73)
def test_a_stopped_server_whose_address_was_borrowed() -> None:
    one = server(stopped, no_address)
    assert one.state == "closed"
    assert "It may get a public address at the next start." in one.say


def test_a_door_that_we_could_not_read() -> None:
    """Never "shut", and the way stays possible."""
    one = server(refuse("ec2", "DescribeSecurityGroups"))
    assert said(one) == ("possible", "Two ways, if we're missing something")
    assert one.say.startswith("Perhaps open to the internet: we couldn't read security groups.")
    assert one.next.startswith("Allow ec2:DescribeSecurityGroups")
    unread = server(refuse("ec2", "DescribeNetworkInterfaces"))
    assert not unread.title.startswith("Shut")
    assert "couldn't read" in unread.say


def test_not_shut_if_we_did_not_see_every_way_in() -> None:
    one = server(SHUT, refuse("elbv2", "DescribeLoadBalancers"))
    assert said(one) == ("closed", "There is data behind it. We couldn't see every way in")
    assert "We couldn't read load balancers, so there may be a way in." in one.say
    assert one.next.startswith("Allow elasticloadbalancing:DescribeLoadBalancers")


def test_what_to_allow_to_settle_it() -> None:
    limit = {"PolicyArn": f"arn:aws:iam::{NUMBER}:policy/limit"}

    def cut(a: Copy) -> None:
        a.put("iam", "GetPolicy", None, **limit)
        a.refuse(a.ask("iam", "GetPolicy", **limit))

    assert server(boundary(), cut).next == "Allow iam:GetPolicy and scan again. It settles the possible path."


def test_stopped_with_nothing_behind_it() -> None:
    """Not "nothing found": it would be open again after a start."""
    one = server(stopped, NOTHING_BEHIND)
    assert said(one) == ("closed", "Stopped")
    assert "Starting it again would open it to the internet." in one.say


def test_the_worst_path_comes_first() -> None:
    found = finish(lab(), Mark(f"arn:aws:s3:::{BACKUPS}", "not_important"))
    assert [p.severity.level for p in found.paths] == ["critical", "high", "medium"]
    assert found.paths[0].title == "Through the server to customer records"


def test_a_permission_that_we_could_not_read() -> None:
    one = server(boundary(), bucket_policy(BACKUPS))
    assert said(one) == ("possible", "Two ways, if we're missing something")
    assert "may read customer records and payments backups" in one.say
    assert "Not settled: boundary 'limit'." in one.say


def test_who_comes_first() -> None:
    found = finish(lab(both(second_server(), lambda a: a.server.pop("IamInstanceProfile"))))
    assert [s.state for s in found.servers] == ["path", "open"]
    assert "It has no role." in found.servers[1].say
    assert found.servers[0].thing.name == "acme-second"
    assert found.paths[-1].title == "Through acme-second to payments backups"


# ---- the region


@pytest.mark.row(115)
def test_no_server_in_this_region() -> None:
    account = lab(lambda a: a.get("ec2", "DescribeInstances").update(Reservations=[]))
    found = finish(account, scanned={"eu-west-1": 3, "us-west-2": 0})
    notice = next(n for n in found.notices if n.kind == "no_servers")
    assert notice.text == "No servers in us-east-1. Earlier scans saw three servers in eu-west-1."
    assert found.servers == []
    assert [p.title for p in found.paths] == ["Straight to payments backups"]


def test_the_list_of_servers_is_refused() -> None:
    """Then there is nothing to say about servers, and "no servers" would be wrong."""
    found = finish(lab(refuse("ec2", "DescribeInstances")))
    assert [n.kind for n in found.notices] == ["servers_not_read"]
    assert found.notices[0].settle_by == "Allow ec2:DescribeInstances and scan again."
    assert any(e.permission == "ec2:DescribeInstances" for e in found.open_ends)


@pytest.mark.parametrize(
    ("ended", "kind"),
    [
        (HowItEnded("stopped"), "stopped"),
        (HowItEnded("partial"), "partial"),
        (HowItEnded("done", hit_limit=True), "limit"),
    ],
)
def test_a_scan_that_did_not_end_well(ended: HowItEnded, kind: str) -> None:
    found = finish(ended=ended)
    assert (found.complete, [n.kind for n in found.notices]) == (False, [kind])
    assert HowItEnded.read_from(found.notices) == ended


def test_things_changed_while_we_read() -> None:
    found = finish(ended=HowItEnded("done", unsettled=True))
    assert (found.complete, [n.kind for n in found.notices]) == (True, ["unsettled"])


def test_an_organization_is_said_once() -> None:
    org = {"Id": "o-acme", "MasterAccountId": "444455556666", "FeatureSet": "ALL"}
    found = finish(lab(lambda a: a.put("organizations", "DescribeOrganization", {"Organization": org})))
    assert [n.kind for n in found.notices] == ["organization"]
    assert {p.status for p in found.paths} == {"confirmed"}


# ---- words


@pytest.mark.parametrize(
    "found",
    [
        finish(),
        finish(lab(SHUT)),
        finish(lab(stopped)),
        finish(lab(NOTHING_BEHIND)),
        finish(lab(both(SHUT, NOTHING_BEHIND))),
        finish(lab(refuse("iam", "GetAccountAuthorizationDetails"))),
        finish(lab(), Mark(f"arn:aws:s3:::{BACKUPS}", "website")),
    ],
    ids=["lab", "shut", "stopped", "empty", "quiet", "refused", "website"],
)
def test_words_that_we_never_use(found: Result) -> None:
    every = "|".join(texts(found))
    assert re.findall(r"(?i)\b(safe|secure|secured|unused)\b", every) == []
    assert re.findall(r"\bNone\b|\{\w*\}|\.\.|\s\.|  ", every) == []
