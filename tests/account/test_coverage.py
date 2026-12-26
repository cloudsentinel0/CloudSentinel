"""What we read, what we didn't, and why. A gap must never look like "nothing there"."""

from dataclasses import replace

import pytest
from saved import load
from scans import BUCKETS, IAM, SERVERS, policy, refused

from cloudsentinel.account.coverage import THINGS, Coverage, Gap, coverage, named_in
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.catalogue import load as catalogue

BALANCER = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/acme-edge/50dc6c495c0c9188"


def lab(*instead: Reply) -> Coverage:
    known = {r.ask: r for r in load("lab1")} | {r.ask: r for r in instead}
    return coverage(known.values())


def line(found: Coverage, group: str) -> tuple[str, int, int]:
    one = next(c for c in found.calls if c.group == group)
    return one.say, one.answered, one.missed


def only_gap(found: Coverage) -> Gap:
    (gap,) = found.not_read
    return gap


def test_everything_answered() -> None:
    found = lab()
    assert (found.not_read, found.missing_permissions) == ([], [])
    assert sum(c.answered for c in found.calls) == len(load("lab1"))
    say, answered, missed = line(found, "S3 buckets")
    assert say == (
        "Names of all buckets, the account-wide switch against public buckets, settings of 3 buckets."
        " No file was opened or listed."
    )
    assert (answered, missed) == (18, 0)


def test_the_order_is_always_the_one_of_the_call_list() -> None:
    replies = load("lab1")
    assert coverage(reversed(replies)) == coverage(replies)
    assert [c.group for c in coverage(replies).calls][:3] == [
        "Account",
        "Organization",
        "Servers and network",
    ]


def test_a_long_line_is_cut() -> None:
    say, *_ = line(lab(), "Servers and network")
    assert say.startswith("Servers, network cards,")
    assert say.endswith("route tables, 2 more kinds.")


def test_a_refusal_names_the_setting_and_the_permission() -> None:
    found = lab(refused(policy("acme-legal-archive")))
    assert only_gap(found) == Gap(
        what="Policy of acme-legal-archive",
        refused=True,
        count=1,
        cause="Add the permission s3:GetBucketPolicy to your sign-in.",
        permission="s3:GetBucketPolicy",
    )
    assert found.missing_permissions == ["s3:GetBucketPolicy"]
    assert line(found, "S3 buckets")[2] == 1


def test_the_same_refusal_on_many_things_is_one_gap() -> None:
    found = lab(*[refused(policy(f"acme-{n:04}")) for n in range(1500)])
    gap = only_gap(found)
    assert (gap.what, gap.count) == ("Policy of acme-0000 and 1,499 more", 1500)
    assert line(found, "S3 buckets")[2] == 1500


def test_an_organization_that_refuses_needs_no_permission() -> None:
    no = replace(refused(SERVERS), error_text="with an explicit deny in a service control policy")
    found = lab(no, refused(IAM))
    assert [(g.what, g.permission) for g in found.not_read] == [
        ("Servers", None),
        ("Every role, user, group and policy", "iam:GetAccountAuthorizationDetails"),
    ]
    assert "Adding a permission won't help" in found.not_read[0].cause
    assert found.missing_permissions == ["iam:GetAccountAuthorizationDetails"]


@pytest.mark.parametrize(
    ("status", "words"),
    [
        (Status.THROTTLED, "slow down"),
        (Status.TIMEOUT, "didn't answer in time"),
        (Status.REGION_OFF, "switched off"),
        (Status.UNSUPPORTED, "doesn't offer"),
        (Status.FAILED, "AWS answered with an error: InternalFailure."),
    ],
)
def test_no_answer_is_no_refusal(status: Status, words: str) -> None:
    found = lab(refused(SERVERS, status, "InternalFailure"))
    gap = only_gap(found)
    assert words in gap.cause
    assert (gap.refused, gap.permission, found.missing_permissions) == (False, None, [])


def test_half_an_answer_is_a_gap_and_none_is_an_answer() -> None:
    half = next(replace(r, status=Status.PARTIAL) for r in load("lab1") if r.ask == BUCKETS)
    found = lab(half)
    assert "Only some of it came" in only_gap(found).cause
    assert "Names of all buckets" not in line(found, "S3 buckets")[0]
    assert Status.NONE in {r.status for r in load("lab1")}
    assert lab().not_read == []


def test_a_group_where_nothing_came_back_says_so() -> None:
    assert line(coverage([refused(BUCKETS)]), "S3 buckets") == ("Nothing came back.", 0, 1)


def test_a_long_arn_loses_its_beginning() -> None:
    ask = call("elbv2", "DescribeListeners").ask("us-east-1", LoadBalancerArn=BALANCER)
    assert only_gap(lab(refused(ask))).what == "Ports of loadbalancer/app/acme-edge/50dc6c495c0c9188"


def test_a_name_from_a_stranger_is_only_text() -> None:
    odd = Ask.make("iam", "GetRole", "global", RoleName="{0} arn: <b>")
    assert only_gap(coverage([refused(odd)])).what == "Role {0} arn: <b>"


def test_every_call_that_names_a_thing_has_a_word_for_it() -> None:
    assert {named_in(c) for c in catalogue().values()} - {None} == set(THINGS)
    assert all(c.group for c in catalogue().values())
