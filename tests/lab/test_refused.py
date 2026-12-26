"""AWS refuses a call. Nothing may be lost without a word, and nothing new may be confirmed."""

import pytest
from variants import (
    BACKUPS,
    CUSTOMERS,
    LOGS,
    NUMBER,
    Copy,
    allow,
    base,
    bucket_policy,
    count,
    deny,
    document,
    files,
    key,
    lab,
    look,
)

from cloudsentinel.analyse import Analysis
from cloudsentinel.answers import Missing
from cloudsentinel.collect.asks import Ask

ASKS = [a for a in lab().replies if a.service != "sts"]
SURE = {key(w) for w in base().ways}


def lost(found: Analysis) -> list[Missing]:
    """Where we lost the trail."""
    stops = [*found.outside.open_ends, *found.inside.open_ends]
    return list(dict.fromkeys(m for s in stops for m in s.answer.missing))


@pytest.mark.row(13)
@pytest.mark.parametrize("ask", ASKS, ids=str)
def test_one_refused_call(ask: Ask) -> None:
    account = lab()
    account.refuse(ask)
    found = look(account)
    now = {key(w): w.status for w in found.ways}
    if set(now) < SURE:
        assert lost(found)
    assert {k for k, s in now.items() if s.word == "confirmed"} <= SURE
    for status in now.values():
        assert all(ask.operation in m.cause for m in status.gaps)


@pytest.mark.row(14)
def test_every_call_is_refused() -> None:
    account = lab()
    for ask in ASKS:
        account.refuse(ask)
    found = look(account)
    assert found.ways == ()
    gaps = {m.what for m in lost(found)}
    assert "servers" in gaps
    assert "buckets that no policy names" in gaps or any("buckets" in g for g in gaps)


@pytest.mark.row(95)
def test_a_bucket_policy_that_nobody_may_read() -> None:
    """It could hold a Deny for the role. And whether it lets everybody in, nothing says so."""
    account = lab()
    account.refuse(account.ask("s3", "GetBucketPolicy", Bucket=CUSTOMERS))
    found = look(account)
    way = next(w for w in found.ways if CUSTOMERS in str(w.target))
    assert (way.status.word, [m.what for m in way.status.gaps]) == (
        "possible",
        [f"policy of bucket {CUSTOMERS}"],
    )
    assert way.steps[-1].rule.id == "S3-READ"
    ends = [s for s in found.outside.open_ends if s.rule.id == "S3-PUBLIC-READ"]
    assert [m.what for s in ends for m in s.answer.missing] == [f"policy of bucket {CUSTOMERS}"]


def test_the_list_of_buckets_is_refused() -> None:
    """Those that a policy names are still looked at. Of the others we say that we don't know them."""
    account = lab()
    account.refuse(account.ask("s3", "ListBuckets"))
    found = look(account)
    assert count(found) == (3, 0)
    assert any("buckets that no policy names" in m.what for m in lost(found))
    assert not any(LOGS in str(ask) for ask in found.wanted)


# ---- the organization


def member(a: Copy, *, features: str = "ALL", master: str = "444455556666") -> None:
    org = {"Id": "o-acme", "MasterAccountId": master, "FeatureSet": features}
    a.put("organizations", "DescribeOrganization", {"Organization": org})


@pytest.mark.row(94)
def test_limits_of_the_organization_that_nobody_may_read() -> None:
    """One gap for the whole account. Else every path of every member account would only be possible."""
    found = look(lab(member))
    assert count(found) == (3, 0)
    for way in found.ways:
        assert way.status.gaps == ()
        assert way.status.account_gaps


@pytest.mark.parametrize("more", [{"master": NUMBER}, {"features": "CONSOLIDATED_BILLING"}], ids=str)
def test_an_organization_without_limits_for_this_account(more: dict[str, str]) -> None:
    found = look(lab(lambda a: member(a, **more)))
    assert count(found) == (3, 0)
    assert [w.status.account_gaps for w in found.ways] == [(), (), ()]


def limited(a: Copy, *statements: dict[str, object]) -> None:
    """Every place of the organization can be read, and the unit has a policy of its own."""
    member(a)
    a.put(
        "organizations",
        "ListParents",
        {"Parents": [{"Id": "ou-1", "Type": "ORGANIZATIONAL_UNIT"}]},
        ChildId=NUMBER,
    )
    a.put("organizations", "ListParents", {"Parents": [{"Id": "r-1", "Type": "ROOT"}]}, ChildId="ou-1")
    for place in (NUMBER, "ou-1", "r-1"):
        for kind in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
            on = [{"Id": "p-Full", "Name": "Full"}]
            if place == "ou-1" and kind == "SERVICE_CONTROL_POLICY":
                on.append({"Id": "p-own", "Name": "own"})
            a.put("organizations", "ListPoliciesForTarget", {"Policies": on}, TargetId=place, Filter=kind)
    for name, content in (("p-Full", [allow("*")]), ("p-own", list(statements))):
        text = str(document(*content)).replace("'", '"')
        a.put("organizations", "DescribePolicy", {"Policy": {"Content": text}}, PolicyId=name)


def test_limits_that_we_can_read_are_judged() -> None:
    """They bind the role, not somebody who comes without signing in."""
    found = look(lab(lambda a: limited(a, deny("s3:Get*"))))
    assert [key(w)[1] for w in found.ways] == [("S3-PUBLIC-READ",)]
    assert count(look(lab(lambda a: limited(a, deny("s3:Put*"))))) == (3, 0)
    assert found.ways[0].status.account_gaps == ()


# ---- a boundary that isn't in the big reply


def test_nobody_reads_what_can_not_matter() -> None:
    """The switches against strangers are only asked for if a policy could let one in."""
    account = lab()
    for bucket in (CUSTOMERS, LOGS):
        account.replies.pop(account.ask("s3", "GetPublicAccessBlock", Bucket=bucket))
    assert look(account).wanted == frozenset()
    account = lab(bucket_policy(CUSTOMERS, allow("s3:GetObject", files(CUSTOMERS), Principal="*")))
    ask = account.ask("s3", "GetPublicAccessBlock", Bucket=CUSTOMERS)
    account.replies.pop(ask)
    assert look(account).wanted == {ask}
    assert BACKUPS not in str(ask)
