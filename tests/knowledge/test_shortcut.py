"""With many roles and buckets nearly every pair is a no. The short way to that no must never change an answer."""

import random

import pytest
from many import many
from variants import (
    BACKUPS,
    CUSTOMERS,
    LOGS,
    ROLE,
    Change,
    Copy,
    allow,
    both,
    boundary,
    bucket_policy,
    deny,
    files,
    lab,
    look,
)

from cloudsentinel.answers import Value
from cloudsentinel.knowledge.questions.permissions import _Asked

THINGS = [
    *(files(b) for b in (CUSTOMERS, BACKUPS, LOGS)),
    *(
        "*",
        "arn:aws:s3:::*",
        "arn:aws:s3:::acme-*",
        "arn:aws:s3:::*/reports/*",
        "arn:aws:s3:::acme-customer?/*",
    ),
    *(f"arn:aws:s3:::{CUSTOMERS}", f"arn:aws:s3:::{CUSTOMERS}-old/*", f"arn:aws:s3:::{CUSTOMERS}/a/b.csv"),
    *(
        "arn:aws:s3:::${aws:PrincipalAccount}/*",
        "arn:aws:s3:::${aws:PrincipalTag/bucket}/*",
        "arn:aws:s3:::${*}/*",
    ),
    *("arn:aws:dynamodb:*:*:table/x", "arn:aws:s3:::"),
]
ACTIONS = ["s3:GetObject", "s3:Get*", "S3:*", "*", "s3:PutObject", "s3:ListBucket", "s3:Get?bject"]


def policies(*statements: dict[str, object]) -> Change:
    """The role may do this, and nothing else."""

    def change(a: Copy) -> None:
        a.statements[:] = [*statements]

    return change


def dice_policy(dice: random.Random) -> dict[str, object]:
    made = (allow if dice.random() < 0.75 else deny)(dice.choice(ACTIONS), dice.choice(THINGS))
    if dice.random() < 0.15:
        made["NotResource"] = made.pop("Resource")
    if dice.random() < 0.15:
        made["NotAction"] = made.pop("Action")
    if dice.random() < 0.15:
        made["Condition"] = {"StringEquals": {"aws:PrincipalTag/team": "web"}}
    return made


def rolled(seed: int) -> Change:
    dice = random.Random(seed)
    return policies(*(dice_policy(dice) for _ in range(dice.randint(0, 3))))


def answers(change: Change) -> dict[tuple[str, ...], Value]:
    seen = look(lab(change)).look
    who = [arn for (arn,) in seen.all("identity").rows]
    things = [arn for (arn,) in seen.all("bucket").rows]
    pairs = [(x, "s3:GetObject", t) for x in who for t in things]
    return {pair: seen.ask("can", pair).value for pair in pairs}


def tagged_role(a: Copy) -> None:
    """The name of the bucket comes from a tag of the role."""
    a.role["Tags"] = [{"Key": "bucket", "Value": CUSTOMERS}]
    a.statements[:] = [allow("s3:GetObject", "arn:aws:s3:::${aws:PrincipalTag/bucket}/*")]


def unread_policy(a: Copy) -> None:
    """The role has one more policy, and we don't have its text."""
    a.statements.clear()
    arn = "arn:aws:iam::111122223333:policy/x"
    a.role["AttachedManagedPolicies"] = [{"PolicyName": "x", "PolicyArn": arn}]


FIXED: list[Change] = [
    tagged_role,
    unread_policy,
    lambda a: None,
    boundary(),
    bucket_policy(CUSTOMERS, allow("s3:GetObject", files(CUSTOMERS), Principal={"AWS": "111122223333"})),
    lambda a: a.refuse(a.ask("iam", "GetAccountAuthorizationDetails")),
    lambda a: a.refuse(a.ask("s3", "GetBucketPolicy", Bucket=CUSTOMERS)),
    both(policies(), lambda a: a.refuse(a.ask("s3", "ListBuckets"))),
]


@pytest.mark.parametrize("change", [*FIXED, *(rolled(n) for n in range(80))], ids=lambda _: "")
def test_the_short_way_gives_the_same_answer(change: Change, monkeypatch: pytest.MonkeyPatch) -> None:
    short = answers(change)
    monkeypatch.setattr(_Asked, "nothing_could_allow", lambda *_: False)
    assert answers(change) == short


def test_a_name_from_a_tag_and_a_policy_without_text() -> None:
    assert answers(tagged_role)[ROLE, "s3:GetObject", f"arn:aws:s3:::{CUSTOMERS}"] is Value.ALLOWED
    assert answers(unread_policy)[ROLE, "s3:GetObject", f"arn:aws:s3:::{CUSTOMERS}"] is Value.UNKNOWN


def test_both_ways_are_really_tried() -> None:
    """Else the test above would compare nothing."""
    found = [v for c in (*FIXED, *map(rolled, range(80))) for v in answers(c).values()]
    assert {*found} == {*Value}


def test_a_big_account_the_long_way(monkeypatch: pytest.MonkeyPatch) -> None:
    account, _ = many(servers=30, roles=45, buckets=20, paths=8, near=8)
    short = [(w.target, w.status) for w in look(account).ways]
    monkeypatch.setattr(_Asked, "nothing_could_allow", lambda *_: False)
    assert [(w.target, w.status) for w in look(account).ways] == short
    assert len(short) == 8
