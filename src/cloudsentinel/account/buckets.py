"""Buckets: whose they are, their policy, the switches against strangers, and how files are encrypted."""

from collections.abc import Mapping
from typing import Any

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.answers import NotRead, Unread
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.special import AclGrant, Bucket
from cloudsentinel.ids import split_account_id

ARN = ":s3:::"
GROUPS: Mapping[str, Any] = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "everyone",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "signed in",
}


def bucket_arn(account: str, name: str) -> str:
    return f"arn:{split_account_id(account)[0]}{ARN}{name}"


def bucket_name(arn: str) -> str:
    return arn.partition(ARN)[2].partition("/")[0]


def buckets[K: Known](picture: Picture[K]) -> dict[str, Any] | Unread:
    """Our own, by name."""
    return picture.once(("buckets",), lambda: _buckets(picture))


def _buckets[K: Known](picture: Picture[K]) -> dict[str, Any] | Unread:
    found = picture.rows("s3", "ListBuckets")
    return found if type(found) is Unread else {b["Name"]: b for b in found}


def is_ours[K: Known](picture: Picture[K], name: str) -> bool | None:
    """None: we can't tell. A policy can name buckets of anybody."""
    listed = buckets(picture)
    if type(listed) is not Unread:
        if name in listed:
            return True
        if picture.complete("s3", "ListBuckets"):
            return False
    # Without the list: AWS only shows a bucket's policy to the account that owns it
    return None if type(picture.get("s3", "GetBucketPolicy", Bucket=name)) is Unread else True


def region_of[K: Known](picture: Picture[K], name: str) -> str:
    listed = buckets(picture)
    if type(listed) is not Unread and (region := listed.get(name, {}).get("BucketRegion")):
        return str(region)
    where = picture.get("s3", "GetBucketLocation", Bucket=name)
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(
        place := where["LocationConstraint"], str(place)
    )


def policy_of[K: Known](picture: Picture[K], name: str) -> tuple[Policy, ...] | Unread:
    return picture.once(("policy of", name), lambda: _policy_of(picture, name))


def _policy_of[K: Known](picture: Picture[K], name: str) -> tuple[Policy, ...] | Unread:
    found = picture.get("s3", "GetBucketPolicy", Bucket=name)
    if type(found) is Unread:
        return Unread(str(picture.ask("s3", "GetBucketPolicy", Bucket=name)), f"policy of bucket {name}")
    if found is None:
        return ()
    ask = str(picture.ask("s3", "GetBucketPolicy", Bucket=name))
    return (parse(found["Policy"], f"policy of bucket {name}", ask, "/Policy"),)


def for_strangers[K: Known](picture: Picture[K], name: str, account: str, *, listing: bool) -> Bucket:
    """The switches. They only stop people from outside, so nobody asks for them because of a role of our own.

    Each one is only read if it can matter. `listing`: the call isn't about files. Files have old-style permissions
    of their own, so those of the bucket say nothing about them.
    """
    of = {"Bucket": name}
    kinds = picture.get("s3", "GetBucketOwnershipControls", **of)
    acls: bool | Unread
    if type(kinds) is Unread:
        acls = Unread(str(picture.ask("s3", "GetBucketOwnershipControls", **of)), f"who owns files in {name}")
    else:  # an old bucket without the setting still uses them
        rules = kinds["OwnershipControls"]["Rules"] if kinds else [{"ObjectOwnership": "ObjectWriter"}]
        acls = rules[0]["ObjectOwnership"] != "BucketOwnerEnforced"
    ignored: bool | Unread = False
    grants: tuple[AclGrant, ...] | Unread = ()
    if type(acls) is Unread or acls:
        ignored = _switch(picture, name, account, "IgnorePublicAcls")
        if listing and (type(ignored) is Unread or not ignored):
            grants = _grants(picture, name)
    policy = policy_of(picture, name)
    shut: bool | Unread = False
    if type(policy) is Unread or policy:  # it does nothing without a public policy
        shut = _switch(picture, name, account, "RestrictPublicBuckets")
    return Bucket(shut, ignored, acls, grants)


def _switch[K: Known](picture: Picture[K], name: str, account: str, which: str) -> bool | Unread:
    """The bucket has it, and the account. The stricter one wins, so one that is on settles it."""
    gap: Unread | None = None
    for service, of in (("s3", {"Bucket": name}), ("s3control", {"AccountId": split_account_id(account)[1]})):
        found = picture.get(service, "GetPublicAccessBlock", **of)
        if type(found) is Unread:
            whose = f"bucket {name}" if service == "s3" else "the account"
            ask = str(picture.ask(service, "GetPublicAccessBlock", **of))
            gap = Unread(ask, f"the switch against public access of {whose}")
        elif found and found["PublicAccessBlockConfiguration"].get(which):
            return True
    return False if gap is None else gap


def _grants[K: Known](picture: Picture[K], name: str) -> tuple[AclGrant, ...] | Unread:
    found = picture.get("s3", "GetBucketAcl", Bucket=name)
    ask = str(picture.ask("s3", "GetBucketAcl", Bucket=name))
    if type(found) is Unread:
        return Unread(ask, f"old-style permissions of {name}")
    return tuple(
        AclGrant(
            GROUPS.get(one["Grantee"].get("URI", ""), "somebody"), one["Permission"], ask, f"/Grants/{n}"
        )
        for n, one in enumerate(found["Grants"])
    )


def key_name[K: Known](picture: Picture[K], name: str) -> str | None:
    """The key that new files get, as the setting writes it. "" is AWS's own key for S3, None: S3's own keys."""
    found = picture.get("s3", "GetBucketEncryption", Bucket=name)
    if type(found) is Unread:
        raise NotRead(
            str(picture.ask("s3", "GetBucketEncryption", Bucket=name)), f"encryption of bucket {name}"
        )
    if found is None:
        return None
    rules = found["ServerSideEncryptionConfiguration"]["Rules"]
    chosen: Any = next((r["ApplyServerSideEncryptionByDefault"] for r in rules if _sets_a_key(r)), {})
    if not str(chosen.get("SSEAlgorithm", "")).startswith("aws:kms"):
        return None
    return str(chosen.get("KMSMasterKeyID", ""))


def _sets_a_key(rule: Any) -> bool:
    return bool(rule.get("ApplyServerSideEncryptionByDefault"))
