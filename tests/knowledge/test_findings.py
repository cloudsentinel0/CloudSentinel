"""Worth fixing, but not a path. Every kind has an account where it is true, and one where it only looks like it."""

from dataclasses import replace

import pytest
from results import finish
from variants import (
    BACKUPS,
    CUSTOMERS,
    EVERYBODY,
    LOGS,
    OTHER_GROUP,
    Change,
    Copy,
    allow,
    block_public,
    both,
    bucket_policy,
    files,
    lab,
    no_address,
    open_ports,
    port,
    stopped,
    without_bucket,
)

from cloudsentinel.collect.asks import Status
from cloudsentinel.engine.result import Finding

GONE = "AROAEXAMPLEGONE0000001"
NO_DATA = both(without_bucket(CUSTOMERS), without_bucket(BACKUPS), bucket_policy(BACKUPS))


def group(*rules: object, **more: object) -> Change:
    made = {
        "GroupId": OTHER_GROUP,
        "GroupName": "spare",
        "OwnerId": "111122223333",
        "IpPermissions": [*rules],
    }
    return lambda a: a.get("ec2", "DescribeSecurityGroups")["SecurityGroups"].append(made | more)


def names(who: str) -> Change:
    return bucket_policy(LOGS, allow("s3:GetObject", files(LOGS), Principal={"AWS": who}))


def half_the_cards(a: Copy) -> None:
    ask = a.ask("ec2", "DescribeNetworkInterfaces")
    a.replies[ask] = replace(a.replies[ask], status=Status.PARTIAL)


def flag(bucket: str, *, public: bool) -> Change:
    status = {"PolicyStatus": {"IsPublic": public}}
    return lambda a: a.put("s3", "GetBucketPolicyStatus", status, Bucket=bucket)


def no_groups_known(a: object) -> None:
    a.refuse(a.ask("ec2", "DescribeNetworkInterfaces"))  # type: ignore[attr-defined]


def of(kind: str, change: Change) -> list[Finding]:
    return [f for f in finish(lab(change)).findings if f.kind == kind]


REAL: list[tuple[str, Change, str, str]] = [
    ("open-door", NO_DATA, "medium", "Anyone can reach ports 22, 3306, 8080."),
    ("open-door", both(NO_DATA, open_ports(port(8080))), "low", "Anyone can reach port 8080."),
    ("metadata-v1", lambda a: None, "medium", ""),
    ("metadata-v1", no_address, "low", ""),
    ("stopped-but-open", stopped, "medium", "It is stopped. When it runs, anyone can reach ports 22, 3306, 8080."),
    ("stopped-but-open", both(stopped, NO_DATA), "low", ""),
    ("unused-open-group", group(port(22)), "low", ""),
    ("policy-points-nowhere", names(GONE), "low", ""),
    ("aws-says-otherwise", flag(BACKUPS, public=False), "low", "AWS calls its policy not public."),
    (
        "aws-says-otherwise",
        both(
            bucket_policy(BACKUPS, allow("s3:GetObject", files(BACKUPS), Principal={"AWS": "111122223333"})),
            flag(BACKUPS, public=True),
        ),
        "low",
        "AWS calls its policy public.",
    ),
]  # fmt: skip


@pytest.mark.parametrize(("kind", "change", "level", "says"), REAL)
def test_it_is_found(kind: str, change: Change, level: str, says: str) -> None:
    (found,) = of(kind, change)
    assert found.severity.level == level
    assert found.say.startswith(says)
    assert found.checks[0].proofs
    assert all(p.reply_id for c in found.checks for p in c.proofs)


NEAR: list[tuple[str, str, Change]] = [
    ("open-door", "a path goes through it", lambda a: None),
    ("open-door", "a website", both(NO_DATA, open_ports(port(80), port(443)))),
    ("open-door", "only an office", both(NO_DATA, open_ports(port(22, "198.51.100.0/24")))),
    ("open-door", "no address", both(NO_DATA, no_address)),
    ("open-door", "stopped", both(NO_DATA, stopped)),
    (
        "metadata-v1",
        "only version 2",
        lambda a: a.server["MetadataOptions"].update(HttpTokens="required"),
    ),
    ("metadata-v1", "switched off", lambda a: a.server["MetadataOptions"].update(HttpEndpoint="disabled")),
    ("stopped-but-open", "it runs", lambda a: None),
    ("stopped-but-open", "shut as well", both(stopped, open_ports())),
    ("unused-open-group", "in use", lambda a: None),
    ("unused-open-group", "not open", group(port(22, "198.51.100.0/24"))),
    ("unused-open-group", "of a network that is shared with us", group(port(22), OwnerId="444455556666")),
    ("unused-open-group", "we don't know what uses it", both(group(port(22)), no_groups_known)),
    (
        "unused-open-group",
        "a page is missing, and it may be in use there",
        both(group(port(22)), half_the_cards),
    ),
    ("policy-points-nowhere", "one of ours", names("AROAEXAMPLEROLE000001")),
    ("policy-points-nowhere", "an account", names("444455556666")),
    ("aws-says-otherwise", "both say public", lambda a: None),
    ("aws-says-otherwise", "the switch shuts it", both(block_public(BACKUPS), flag(BACKUPS, public=True))),
    ("aws-says-otherwise", "both say not public", both(names("444455556666"), flag(LOGS, public=False))),
    (
        "aws-says-otherwise",
        "AWS means another right than reading",
        both(
            bucket_policy(BACKUPS, allow("s3:PutObject", files(BACKUPS), Principal="*")),
            flag(BACKUPS, public=True),
        ),
    ),
]


@pytest.mark.parametrize(("kind", "why", "change"), NEAR, ids=lambda x: x if isinstance(x, str) else "")
def test_it_only_looks_like_it(kind: str, why: str, change: Change) -> None:
    assert of(kind, change) == [], why


def test_every_kind_has_both() -> None:
    kinds = {
        "open-door",
        "metadata-v1",
        "stopped-but-open",
        "unused-open-group",
        "policy-points-nowhere",
        "aws-says-otherwise",
    }
    assert {k for k, *_ in REAL} == {k for k, *_ in NEAR} == kinds


def test_open_in_two_halves_is_open() -> None:
    assert of("unused-open-group", group(port(22, "0.0.0.0/1", "128.0.0.0/1")))
    assert of("open-door", both(NO_DATA, open_ports(port(22, EVERYBODY))))
