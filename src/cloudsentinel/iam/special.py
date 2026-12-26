"""Rules of single services: keys, queues, buckets. Everything else follows the general rules in decide.py."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from cloudsentinel.answers import ALL, ANY, NOT, Answer, Proof, Unread, Value, guarded, no, unknown, yes

from .document import Policy
from .match import action_matches
from .principals import Grant, named_as
from .public import is_public_policy
from .request import Request

# The only calls to a key that work from another account
_KEYS_FROM_OUTSIDE = (
    *("kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:GetPublicKey", "kms:Sign"),
    *("kms:Verify", "kms:GenerateMac", "kms:VerifyMac", "kms:DeriveSharedSecret", "kms:CreateGrant"),
    *("kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:ListGrants", "kms:RetireGrant", "kms:RevokeGrant"),
)
# Calls to a queue that never work from another account
_QUEUES_NOT_FROM_OUTSIDE = {
    *("addpermission", "cancelmessagemovetask", "createqueue", "deletequeue", "listmessagemovetasks"),
    *("listqueues", "listqueuetags", "removepermission", "setqueueattributes", "startmessagemovetask"),
    *("tagqueue", "untagqueue"),
}
_ONLY_SIGNED = {"kms", "secretsmanager", "sts", "dynamodb", "iam", "ec2", "ssm"}


@dataclass(frozen=True, slots=True)
class KeyGrant:
    """A third way to a key, beside both kinds of policies. It can only allow."""

    grantee: str
    operations: tuple[str, ...]  # "Decrypt"
    limited: bool  # only with a certain encryption context
    ask: str
    pointer: str


@dataclass(frozen=True, slots=True)
class AclGrant:
    """A permission of the old kind, on the bucket. Files have their own, and we don't read those."""

    group: Literal["everyone", "signed in", "somebody"]
    may: str  # READ, WRITE, READ_ACP, WRITE_ACP, FULL_CONTROL
    ask: str
    pointer: str


@dataclass(frozen=True, slots=True)
class Bucket:
    """Every field can be Unread."""

    restrict_public: bool | Unread = False  # the strictest of bucket, account and organization
    ignore_acls: bool | Unread = False
    acls: bool | Unread = False  # whether permissions of the old kind count at all
    acl: tuple[AclGrant, ...] | Unread = ()
    file_owner: str | Unread | None = None  # the account that owns the file. None: the bucket's


_ACL = {
    "READ": {"s3:listbucket", "s3:listbucketversions", "s3:listbucketmultipartuploads"},
    "WRITE": {"s3:putobject"},
    "READ_ACP": {"s3:getbucketacl"},
    "WRITE_ACP": {"s3:putbucketacl"},
}
_ACL["FULL_CONTROL"] = set().union(*_ACL.values())


def limits(q: Request, bucket: Bucket | None, resource: tuple[Policy | Unread, ...] | Unread) -> Answer:
    outside = q.caller.account != q.owner
    action = q.action.lower()
    if outside and q.service == "kms" and not any(action_matches(a, q.action) for a in _KEYS_FROM_OUTSIDE):
        return _never(q)
    if outside and q.service == "sqs" and action.partition(":")[2] in _QUEUES_NOT_FROM_OUTSIDE:
        return _never(q)
    if outside and action == "iam:passrole":
        return _never(q)
    if q.caller.kind == "anonymous" and q.service in _ONLY_SIGNED:
        return no(Proof(f"{q.service} only answers callers that sign in", "", ""))
    if q.service != "s3" or bucket is None:
        return yes()
    return ALL(guarded(_file_owner, q, bucket), _not_shut(q, bucket, resource) if outside else yes())


def _never(q: Request) -> Answer:
    return no(Proof(f"{q.action} never works from another account", "", ""))


def _file_owner(q: Request, bucket: Bucket) -> Answer:
    owner = bucket.file_owner
    if "/" not in q.resource or owner is None or owner == q.owner:
        return yes()
    if owner == q.caller.account:
        return unknown("permissions of the file", "the caller's own account wrote it, and we don't read them")
    return no(Proof("the file belongs to another account, so the bucket's owner can't open it", "", ""))


def _not_shut(q: Request, bucket: Bucket, resource: tuple[Policy | Unread, ...] | Unread) -> Answer:
    """RestrictPublicBuckets: one public statement, and everybody outside the account stays out, partners too."""
    shut = ALL(guarded(_is_on, bucket.restrict_public), guarded(is_public_policy, resource))
    if shut.value is Value.ALLOWED:
        return no(Proof("RestrictPublicBuckets is on, and the bucket's policy is public", "", ""))
    return NOT(shut)


def _is_on(switch: bool | Unread) -> Answer:
    if switch == True:  # noqa: E712 - an Unread must raise here
        return yes()
    return no()


def by_key_grant(q: Request, grants: Iterable[KeyGrant], identity: Answer, boundary: Answer) -> Answer:
    operation = q.action.partition(":")[2].lower()
    answers: list[Answer] = []
    for g in grants:
        if operation not in (o.lower() for o in g.operations):
            continue
        itself = named_as(g.grantee, q.caller, frozenset({Grant.DIRECT, Grant.ROLE}))
        account = ALL(named_as(g.grantee, q.caller, frozenset({Grant.ACCOUNT})), identity)
        doubts: list[Answer] = []
        if g.limited:
            doubts.append(unknown("a grant on the key", "it only works with a certain encryption context"))
        if boundary.value is not Value.ALLOWED:
            doubts.append(
                unknown("a grant on the key", "AWS doesn't say whether the caller's boundary limits it")
            )
        if q.caller.account != q.owner and identity.value is not Value.ALLOWED:
            doubts.append(
                unknown("a grant on the key", "AWS doesn't say whether the other account must agree")
            )
        proof = Proof(f"a grant on the key gives {g.grantee} {q.action}", g.ask, g.pointer)
        answers.append(ALL(ANY(itself, account), *doubts, yes(proof)))
    return ANY(*answers)


def by_acl(q: Request, bucket: Bucket) -> Answer:
    """Only for callers from outside. Roles of the account have better ways, and can also call without a sign-in."""
    if q.service != "s3" or not bucket.acls or bucket.ignore_acls:
        return no()
    action = q.action.lower()
    if action.startswith("s3:getobject"):
        return unknown(
            "permissions of the single files",
            "a file can be open by itself, and we don't read that",
            blind=True,
        )
    groups = ("everyone",) if q.caller.kind == "anonymous" else ("everyone", "signed in")
    return ANY(
        *(
            yes(Proof(f"the bucket's old-style permissions give {g.group} {g.may}", g.ask, g.pointer))
            for g in bucket.acl
            if g.group in groups and action in _ACL.get(g.may, ())
        )
    )
