"""Roles and users with everything that decides what they may do."""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from cloudsentinel.account.picture import Known, Picture
from cloudsentinel.account.servers import IAM
from cloudsentinel.answers import NotRead, Proof, Unread
from cloudsentinel.collect.asks import TAKEN_OUT
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.request import Unclear

OF_A_SERVICE = "/aws-service-role/"  # only that service can use them
LISTS: Mapping[str, Literal["role", "user"]] = {"RoleDetailList": "role", "UserDetailList": "user"}


@dataclass(frozen=True, slots=True)
class Identity:
    arn: str
    kind: Literal["role", "user"]
    name: str
    id: str
    tags: Mapping[str, str]
    unclear_tags: frozenset[str]  # a login stood in them and was taken out
    service_linked: bool
    policies: tuple[Policy | Unread, ...]  # its own, the attached ones, and for a user those of the groups
    boundary: Policy | Unread | None
    trust: Policy | None  # who may switch to it. None for a user
    profiles: tuple[str, ...]  # instance profiles that hold it
    ask: str
    pointer: str

    def proof(self, text: str, below: str = "") -> Proof:
        return Proof(text, self.ask, self.pointer + below)

    @property
    def carried(self) -> dict[str, Unclear]:
        """What a call carries that we can't tell."""
        why = Unclear("a login stood in this tag, so its value wasn't saved")
        return {f"aws:PrincipalTag/{name}": why for name in self.unclear_tags}


def identity_arns[K: Known](picture: Picture[K]) -> dict[str, tuple[str, int]] | Unread:
    """Every role and user, and where it stands: (list, number)."""
    return picture.once(("identity arns",), lambda: _arns(picture))


def _arns[K: Known](picture: Picture[K]) -> dict[str, tuple[str, int]] | Unread:
    found = picture.get(*IAM)
    if type(found) is Unread:
        return found
    return {one["Arn"]: (name, n) for name in LISTS for n, one in enumerate(found.get(name, []))}


def identity[K: Known](picture: Picture[K], arn: str) -> Identity:
    return picture.once(("identity", arn), lambda: _identity(picture, arn))


def _identity[K: Known](picture: Picture[K], arn: str) -> Identity:
    place = identity_arns(picture).get(arn)
    if place is None:
        raise NotRead(str(picture.ask(*IAM)), f"{arn.rpartition(':')[2]}, which something names")
    name, n = place
    everything = picture.get(*IAM)
    record, kind, at = everything[name][n], LISTS[name], f"/{name}/{n}"
    tags = {t["Key"]: t["Value"] for t in record.get("Tags", [])}
    policies = _Policies(picture, everything)
    title = "Role" if kind == "role" else "User"
    limit = record.get("PermissionsBoundary")
    return Identity(
        arn=arn,
        kind=kind,
        name=record[f"{title}Name"],
        id=record[f"{title}Id"],
        tags={k: v for k, v in tags.items() if v != TAKEN_OUT},
        unclear_tags=frozenset(k for k, v in tags.items() if v == TAKEN_OUT),
        service_linked=record.get("Path", "/").startswith(OF_A_SERVICE),
        policies=tuple(policies.of(record, title, at)),
        boundary=policies.managed(limit["PermissionsBoundaryArn"], "boundary") if limit else None,
        trust=policies.trust(record, at) if kind == "role" else None,
        profiles=tuple(p["Arn"] for p in record.get("InstanceProfileList", [])),
        ask=policies.ask,
        pointer=at,
    )


class _Policies[K: Known]:
    def __init__(self, picture: Picture[K], everything: Any) -> None:
        self.picture = picture
        self.everything = everything
        self.ask = str(picture.ask(*IAM))

    def of(self, record: Any, title: str, at: str) -> Iterator[Policy | Unread]:
        """`title`: Role, User or Group, as AWS names its fields."""
        inside = f"{title}PolicyList"
        for n, one in enumerate(record.get(inside, [])):
            name = f"{title.lower()} policy '{one['PolicyName']}'"
            yield self.parse(one["PolicyDocument"], name, f"{at}/{inside}/{n}/PolicyDocument")
        for one in record.get("AttachedManagedPolicies", []):
            yield self.managed(one["PolicyArn"], "policy")
        for group in record.get("GroupList", []):
            yield from self.of_group(group)

    def of_group(self, name: str) -> Iterable[Policy | Unread]:
        for n, group in enumerate(self.everything.get("GroupDetailList", [])):
            if group["GroupName"] == name:
                return self.of(group, "Group", f"/GroupDetailList/{n}")
        return [Unread(self.ask, f"policies of group {name}")]

    def managed(self, arn: str, what: str) -> Policy | Unread:
        """The version that counts. AWS's big reply can leave out a policy that is only used as a boundary."""
        name = f"{what} '{arn.rpartition('/')[2]}'"
        if found := self.picture.once(("managed policies",), self._managed).get(arn):
            return self.parse(found[0], name, found[1])
        about = self.picture.get("iam", "GetPolicy", PolicyArn=arn)
        if type(about) is Unread:
            return Unread(str(self.picture.ask("iam", "GetPolicy", PolicyArn=arn)), name)
        which = {"PolicyArn": arn, "VersionId": about["Policy"]["DefaultVersionId"]}
        text = self.picture.get("iam", "GetPolicyVersion", **which)
        ask = str(self.picture.ask("iam", "GetPolicyVersion", **which))
        if type(text) is Unread:
            return Unread(ask, name)
        return parse(text["PolicyVersion"]["Document"], name, ask, "/PolicyVersion/Document", identity=True)

    def _managed(self) -> dict[str, tuple[Any, str]]:
        """Policy -> the text that counts, and where it stands."""
        return {
            one["Arn"]: (version["Document"], f"/Policies/{n}/PolicyVersionList/{m}/Document")
            for n, one in enumerate(self.everything.get("Policies", []))
            for m, version in enumerate(one.get("PolicyVersionList", []))
            if version["IsDefaultVersion"] and "Document" in version
        }

    def trust(self, record: Any, at: str) -> Policy:
        document, name = record["AssumeRolePolicyDocument"], f"trust policy of {record['RoleName']}"
        return parse(document, name, self.ask, f"{at}/AssumeRolePolicyDocument")

    def parse(self, document: Any, name: str, at: str) -> Policy:
        return parse(document, name, self.ask, at, identity=True)
