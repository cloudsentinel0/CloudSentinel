"""Encryption keys and buckets, as a role or a stranger meets them."""

from dataclasses import replace
from typing import Any

import pytest
from pictures import Known, picture
from variants import (
    ACCOUNT,
    BACKUPS,
    CUSTOMERS,
    LOGS,
    NUMBER,
    ROLE,
    Copy,
    allow,
    bucket_policy,
    count,
    document,
    lab,
    look,
    may,
)

from cloudsentinel.account.buckets import for_strangers, is_ours, key_name, region_of
from cloudsentinel.account.keys import find_key, grants, key_policies
from cloudsentinel.account.picture import Picture
from cloudsentinel.answers import NotRead, Unread, Value
from cloudsentinel.collect.asks import Status

ID = "11111111-2222-3333-4444-555555555555"
KEY = f"arn:aws:kms:us-east-1:{NUMBER}:key/{ID}"
ROOT = {"AWS": f"arn:aws:iam::{NUMBER}:root"}


def seen(account: Copy) -> Picture[Known]:
    return picture(*account.replies.values())


def with_key(a: Copy, written: str | None = KEY, *, names: tuple[str, ...] = ("default",)) -> None:
    """The customers' bucket gives new files this key. Its policy leaves it to IAM who may use it."""
    sse = {"SSEAlgorithm": "aws:kms"} | ({"KMSMasterKeyID": written} if written else {})
    rules = {"Rules": [{"ApplyServerSideEncryptionByDefault": sse}]}
    a.put("s3", "GetBucketEncryption", {"ServerSideEncryptionConfiguration": rules}, Bucket=CUSTOMERS)
    text = str(document(allow("kms:*", Principal=ROOT))).replace("'", '"')
    a.put("kms", "GetKeyPolicy", {"Policy": text}, KeyId=KEY)
    a.put("kms", "ListKeyPolicies", {"PolicyNames": list(names)}, KeyId=KEY)
    a.put("kms", "ListGrants", {"Grants": []}, KeyId=KEY)
    a.put(
        "kms",
        "ListAliases",
        {
            "Aliases": [
                {"AliasName": "alias/other", "TargetKeyId": "9"},
                {"AliasName": "alias/data", "TargetKeyId": ID},
            ]
        },
    )


@pytest.mark.parametrize("written", [KEY, ID, "alias/data", f"arn:aws:kms:us-east-1:{NUMBER}:alias/data"])
def test_four_ways_to_name_one_key(written: str) -> None:
    assert find_key(seen(lab(with_key)), written, ACCOUNT, "us-east-1").arn == KEY


def test_names_that_lead_nowhere() -> None:
    p = seen(lab(with_key))
    for written in ("alias/gone", "arn:aws:kms:us-east-1:444455556666:alias/theirs"):
        with pytest.raises(NotRead):
            find_key(p, written, ACCOUNT, "us-east-1")


@pytest.mark.parametrize("written", ["alias/aws/s3", f"arn:aws:kms:us-east-1:{NUMBER}:alias/aws/s3"])
def test_the_key_that_aws_made_needs_no_call(written: str) -> None:
    p = seen(lab())
    key = find_key(p, written, ACCOUNT, "us-east-1")
    policies = key_policies(p, key)
    assert type(policies) is tuple
    assert len(policies) == 1
    assert grants(p, key) == ()
    assert p.wanted == frozenset()


def test_a_key_that_is_shared_in_a_second_way() -> None:
    p = seen(lab(lambda a: with_key(a, names=("default", "RAM"))))
    policies = key_policies(p, find_key(p, KEY, ACCOUNT, "us-east-1"))
    assert type(policies) is tuple
    assert [type(x) is Unread for x in policies] == [False, True]


# ---- what a key does to a path


def of_customers(change: Any) -> tuple[int, list[str]]:
    ways = [w for w in look(lab(change)).ways if CUSTOMERS in str(w.target)]
    return len(ways), [m.what for w in ways for m in w.status.gaps]


def test_a_role_that_may_use_the_key() -> None:
    def change(a: Copy) -> None:
        with_key(a)
        may(allow("kms:Decrypt", KEY))(a)

    assert of_customers(change) == (1, [])


def test_a_role_that_may_not_use_the_key() -> None:
    """New files are shut. Older ones needn't be, and we never look at single files."""
    assert of_customers(with_key) == (1, [f"the encryption of the single files in {CUSTOMERS}"])


def test_a_key_that_nobody_may_read() -> None:
    def change(a: Copy) -> None:
        with_key(a)
        a.refuse(a.ask("kms", "GetKeyPolicy", KeyId=KEY))
        a.refuse(a.ask("kms", "ListGrants", KeyId=KEY))

    ways, gaps = of_customers(change)
    assert ways == 1
    assert f"policy of key {ID}" in gaps


def test_the_key_of_aws_lets_a_role_in_and_a_stranger_out() -> None:
    def change(a: Copy) -> None:
        with_key(a, None)
        may(allow("kms:Decrypt", "*"))(a)

    assert of_customers(change) == (1, [])
    account = lab()
    sse = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]}
    account.put("s3", "GetBucketEncryption", {"ServerSideEncryptionConfiguration": sse}, Bucket=BACKUPS)
    public = next(w for w in look(account).ways if len(w.steps) == 1)
    assert public.status.word == "possible"


def test_a_grant_is_enough() -> None:
    def change(a: Copy) -> None:
        with_key(a)
        role = a.role["Arn"]
        a.put(
            "kms",
            "ListGrants",
            {"Grants": [{"GranteePrincipal": role, "Operations": ["Decrypt"]}]},
            KeyId=KEY,
        )

    assert of_customers(change) == (1, [])


# ---- buckets


def test_whose_bucket_is_it() -> None:
    p = seen(lab())
    assert (is_ours(p, LOGS), is_ours(p, "acme-of-somebody")) == (True, False)
    account = lab()
    account.refuse(account.ask("s3", "ListBuckets"))
    p = seen(account)
    assert (is_ours(p, LOGS), is_ours(p, "acme-of-somebody")) == (True, None)


@pytest.mark.parametrize(
    ("says", "region"), [(None, "us-east-1"), ("EU", "eu-west-1"), ("eu-north-1", "eu-north-1")]
)
def test_where_a_bucket_is(says: str | None, region: str) -> None:
    account = lab()
    for bucket in account.get("s3", "ListBuckets")["Buckets"]:
        bucket.pop("BucketRegion", None)
    account.put("s3", "GetBucketLocation", {"LocationConstraint": says}, Bucket=LOGS)
    assert region_of(seen(account), LOGS) == region


def test_the_switch_of_the_account_counts_even_if_that_of_the_bucket_is_unread() -> None:
    account = lab()
    account.refuse(account.ask("s3", "GetPublicAccessBlock", Bucket=BACKUPS))
    assert type(for_strangers(seen(account), BACKUPS, ACCOUNT, listing=False).restrict_public) is Unread
    on = dict.fromkeys(("IgnorePublicAcls", "RestrictPublicBuckets"), True)
    account.put("s3control", "GetPublicAccessBlock", {"PublicAccessBlockConfiguration": on}, AccountId=NUMBER)
    assert for_strangers(seen(account), BACKUPS, ACCOUNT, listing=False).restrict_public is True


def test_old_style_permissions_of_a_bucket() -> None:
    """Only asked for if they count, and only for calls that aren't about files."""
    account = lab()
    old = {"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}}
    account.put("s3", "GetBucketOwnershipControls", old, Bucket=BACKUPS)
    everyone = {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}
    account.put(
        "s3", "GetBucketAcl", {"Grants": [{"Grantee": everyone, "Permission": "READ"}]}, Bucket=BACKUPS
    )
    found = for_strangers(seen(account), BACKUPS, ACCOUNT, listing=True)
    assert type(found.acl) is tuple
    assert [(g.group, g.may) for g in found.acl] == [("everyone", "READ")]
    assert for_strangers(seen(account), BACKUPS, ACCOUNT, listing=False).acl == ()


def test_the_key_of_new_files() -> None:
    account = lab(with_key)
    assert key_name(seen(account), CUSTOMERS) == KEY
    assert key_name(seen(account), LOGS) is None
    account.refuse(account.ask("s3", "GetBucketEncryption", Bucket=LOGS))
    with pytest.raises(NotRead, match="encryption of bucket"):
        key_name(seen(account), LOGS)


def test_a_bucket_of_somebody_else_that_our_policy_names() -> None:
    account = lab(may(allow("s3:GetObject", "arn:aws:s3:::acme-of-somebody/*")))
    assert count(look(account)) == (3, 0)
    account.refuse(account.ask("s3", "ListBuckets"))
    found = look(account)
    assert [w.status.word for w in found.ways if "of-somebody" in str(w.target)] in ([], ["possible"])
    assert bucket_policy(LOGS)


def test_half_a_list_of_grants_is_not_the_list() -> None:
    """The grant that matters may be on the page we didn't get."""
    account = lab(with_key)
    ask = account.ask("kms", "ListGrants", KeyId=KEY)
    whole = seen(account)
    assert grants(whole, find_key(whole, KEY, ACCOUNT, "us-east-1")) == ()
    account.replies[ask] = replace(account.replies[ask], status=Status.PARTIAL)
    half = seen(account)
    assert type(grants(half, find_key(half, KEY, ACCOUNT, "us-east-1"))) is Unread


def test_a_bucket_of_somebody_else_is_a_no() -> None:
    """The role may read every bucket. This one isn't in our list, so its owner decides, and that isn't us."""
    found = look(lab(may(allow("s3:GetObject", "*"))))
    assert found.look.ask("can", (ROLE, "s3:GetObject", "arn:aws:s3:::not-ours")).value is Value.DENIED
    assert found.look.ask("can", (ROLE, "s3:GetObject", f"arn:aws:s3:::{LOGS}")).value is Value.ALLOWED
