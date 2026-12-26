"""The real attack steps lead the scan: they say what else must be read, until nothing is missing."""

from collections.abc import Callable
from typing import Any

import pytest
from saved import load
from scans import ACCOUNT, IAM, WHO, Changing, Lab, Scanned, changed, policy, refused
from variants import BACKUPS, CUSTOMERS, Copy, allow, base, boundary, count, key

from cloudsentinel.account.picture import Picture
from cloudsentinel.analyse import Analysis, analyse, steps
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.follow import first_list
from cloudsentinel.scan import with_rules
from cloudsentinel.settings import Settings

HERE = "us-east-1"
LAB = load("lab1")
RULES = with_rules(ACCOUNT, Settings())
LIMIT = "arn:aws:iam::111122223333:policy/limit"


def result(lab: Lab) -> Analysis:
    saved = Picture(lab.known(), region=HERE, is_fresh=lambda _: True)
    return analyse(saved, account=ACCOUNT, settings=Settings(), rules=steps().rules)


def rounds(done: Scanned) -> list[int]:
    return [e.calls for e in done.told if e.kind == "round"]


def test_from_who_am_i_to_the_same_three_paths(lab: Lab) -> None:
    """Nobody reads everything up front. The rules find the buckets, and then what matters about them."""
    done = lab.scan(LAB, think=RULES)
    assert [key(w) for w in result(lab).ways] == [key(w) for w in base().ways]
    assert count(result(lab)) == (3, 0)
    assert result(lab).wanted == frozenset()
    assert (done.row["status"], done.row["hit_limit"]) == ("done", 0)
    assert rounds(done) == [len(first_list("ec2", HERE)), 19, 2]
    assert [a for a in done.asked if done.asked.count(a) > 1] == [IAM, IAM]


def test_nothing_is_read_that_no_rule_needs(lab: Lab) -> None:
    done = lab.scan(LAB, think=RULES)
    left = {r.ask for r in LAB} - set(done.asked)
    assert {(a.service, a.operation) for a in left} == {
        ("s3", "GetBucketEncryption"),
        ("ssm", "DescribeInstanceInformation"),
        ("rds", "DescribeDBInstances"),
        ("s3", "GetBucketTagging"),  # of the logs, which nobody gets to
    }
    assert call("s3", "GetPublicAccessBlock").ask(HERE, Bucket=BACKUPS) in done.asked


@pytest.mark.row(29)
def test_iam_changes_during_the_scan(lab: Lab) -> None:
    """The role loses its rights while we read. The second reading counts, and the rules run again."""

    def nothing(content: dict[str, Any]) -> None:
        content["RoleDetailList"][0]["RolePolicyList"] = []

    lab.scan(Changing(LAB, lab.time.now, {IAM: [changed(LAB, IAM, nothing)]}), think=RULES)
    found = result(lab)
    assert not any(CUSTOMERS in str(w.target) for w in found.ways)
    assert len(found.ways) == 2  # the public policy of the backups lets everybody in, the role too


@pytest.mark.row(30)
def test_what_lies_behind_a_path_keeps_changing(lab: Lab) -> None:
    """Read again two times at most. Then the scan ends with what it has."""

    def slow(picture: Picture[Any]) -> Any:
        lab.time.seconds += 11 * 60
        return RULES(picture)

    versions = [
        changed(LAB, policy(BACKUPS), lambda c, n=n: c.update(Policy=c["Policy"] + " " * n))  # type: ignore[misc]
        for n in range(1, 9)
    ]
    done = lab.scan(Changing(LAB, lab.time.now, {policy(BACKUPS): versions}), think=slow)
    assert done.asked.count(policy(BACKUPS)) == 3
    assert done.row["status"] == "done"
    assert count(result(lab)) == (3, 0)


def with_boundary(*extra: Callable[[Copy], object]) -> Copy:
    """The role has a limit whose text isn't in the big reply."""
    account = Copy(LAB)
    boundary()(account)
    for change in extra:
        change(account)
    return account


@pytest.mark.row(31)
def test_a_boundary_that_the_big_reply_leaves_out(lab: Lab) -> None:
    account = with_boundary()
    about = {"Policy": {"Arn": LIMIT, "DefaultVersionId": "v3"}}
    text = {"Version": "2012-10-17", "Statement": [allow("ec2:*")]}
    account.put("iam", "GetPolicy", about, PolicyArn=LIMIT)
    account.put(
        "iam",
        "GetPolicyVersion",
        {"PolicyVersion": {"Document": text, "VersionId": "v3"}},
        PolicyArn=LIMIT,
        VersionId="v3",
    )
    done = lab.scan(list(account.replies.values()), think=RULES)
    assert {a.operation for a in done.asked} >= {"GetPolicy", "GetPolicyVersion"}
    assert count(result(lab)) == (2, 0)  # the limit takes the customers' bucket away


@pytest.mark.row(31)
def test_a_boundary_that_nobody_may_read(lab: Lab) -> None:
    account = with_boundary()
    ask = account.ask("iam", "GetPolicy", PolicyArn=LIMIT)
    lab.scan([*account.replies.values(), refused(ask)], think=RULES)
    found = result(lab)
    assert count(found) == (1, 2)
    gaps = {m.what for w in found.ways for m in w.status.gaps}
    assert gaps == {"boundary 'limit'"}


@pytest.mark.row(36)
def test_the_rounds_were_not_enough(lab: Lab) -> None:
    """The scan says so. The three paths need three rounds, and only one is allowed."""
    done = lab.scan(LAB, think=RULES, settings=Settings(max_rounds=1))
    assert (done.row["rounds"], done.row["hit_limit"]) == (1, 1)
    found = result(lab)
    assert found.ways == () or count(found)[0] == 0
    assert found.wanted
    assert found.outside.open_ends


def test_a_key_in_another_region_is_read_there(lab: Lab) -> None:
    """The key sits where the bucket is, and that needn't be the region of the scan."""
    account = Copy(LAB)
    arn = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555"
    sse = {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": arn}
    rules = {"Rules": [{"ApplyServerSideEncryptionByDefault": sse}]}
    account.put("s3", "GetBucketEncryption", {"ServerSideEncryptionConfiguration": rules}, Bucket=CUSTOMERS)

    def there(operation: str) -> Ask:
        return call("kms", operation).ask("eu-west-1", KeyId=arn)

    root = {"AWS": "arn:aws:iam::111122223333:root"}
    own = str({"Version": "2012-10-17", "Statement": [allow("kms:*", Principal=root)]}).replace("'", '"')
    at = LAB[0].read_at
    of_key = [
        Reply(there("GetKeyPolicy"), Status.OK, {"Policy": own}, at),
        Reply(there("ListKeyPolicies"), Status.OK, {"PolicyNames": ["default"]}, at),
        Reply(there("ListGrants"), Status.OK, {"Grants": []}, at),
    ]
    account.role["RolePolicyList"][0]["PolicyDocument"]["Statement"].append(allow("kms:Decrypt", arn))
    done = lab.scan([*account.replies.values(), *of_key], think=RULES)
    assert there("GetKeyPolicy") in done.asked
    assert count(result(lab)) == (3, 0)
    assert result(lab).wanted == frozenset()


def test_who_am_i_comes_first_and_alone(lab: Lab) -> None:
    assert lab.scan(LAB, think=RULES).asked[0] == WHO
