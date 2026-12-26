"""One call, the way AWS sees it: who asks, for what, from where, and which values the call carries.

A condition looks at such values. For each of them there are four cases, and they must not be mixed up:
we know it, we know that the call doesn't carry it, the attacker picks it, or we can't tell.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum
from typing import Literal


@dataclass(frozen=True, slots=True)
class Known:
    values: tuple[str, ...]


class Absent(Enum):
    ABSENT = "absent"


class Chosen(Enum):
    CHOSEN = "chosen"


ABSENT = Absent.ABSENT  # we know that the call doesn't carry it
CHOSEN = Chosen.CHOSEN  # the attacker picks it: one good value is enough
Carried = Known | Absent


@dataclass(frozen=True, slots=True)
class Unclear:
    why: str
    among: tuple[Carried, ...] = ()  # if we know at least that it is one of these


Value = Carried | Chosen | Unclear


class Place(StrEnum):
    """Where the stolen login is used. The login is the same everywhere, but some values tell the place."""

    SERVER = "on the server itself"
    ENDPOINT = "on the server, through its VPC endpoint"
    ELSEWHERE = "on another computer"
    OWN_NETWORK = "from a VPC endpoint of the attacker's own"
    THROUGH_AWS = "by an AWS service, for the caller"


@dataclass(frozen=True, slots=True)
class Caller:
    arn: str  # of the role, never of its session. "" for somebody without a sign-in
    kind: Literal["role", "user", "outsider", "anonymous"]
    account: str  # 12 digits, "" for somebody without a sign-in
    session_arn: str | None = None  # None: we don't know the session's name
    id: str | None = None  # "AROA…", "AIDA…"
    tags: Mapping[str, str] | None = None  # None: not known. An empty one: we know there are none
    org: Value = Unclear("we don't know whether the account belongs to an organization")
    service_linked: bool = False  # a role that belongs to an AWS service. Organization limits skip it
    management: bool = False  # of the organization's first account. Its limits don't bind this one


ANONYMOUS = Caller(arn="", kind="anonymous", account="", tags={}, org=ABSENT)
# Somebody with an AWS account of their own, that no policy names
STRANGER = Caller(
    arn="arn:aws:iam::000000000000:role/of-the-attacker",
    kind="outsider",
    account="000000000000",
    org=Unclear(
        "the attacker's account may be in an organization of its own", (ABSENT, Known(("o-attacker",)))
    ),
)

# An address that stands for the attacker's own. It is reserved for examples, so nobody allows it by name.
STRANGERS_ADDRESS = "192.0.2.66"
STRANGERS_VPC = "vpc-of-the-attacker"
STRANGERS_ENDPOINT = "vpce-of-the-attacker"

_PLACE_KEYS = {"aws:sourceip", "aws:sourcevpc", "aws:sourcevpce", "aws:sourcevpcarn", "aws:vpcsourceip"} | {
    "aws:vpceaccount",
    "aws:vpceorgid",
    "aws:vpceorgpaths",
}
# Only calls that a service makes carry these. The attacker's own calls never do
_ONLY_FROM_SERVICES = {
    *("aws:sourcearn", "aws:sourceaccount", "aws:sourceorgid", "aws:sourceorgpaths"),
    *("aws:principalservicename", "aws:principalservicenameslist", "aws:calledvia"),
    *("aws:calledviafirst", "aws:calledvialast", "kms:viaservice"),
}
_PICKED = {
    *("sts:externalid", "sts:rolesessionname", "sts:sourceidentity", "sts:transitivetagkeys"),
    *("sts:durationseconds", "aws:useragent", "aws:referer", "aws:tagkeys", "aws:securetransport"),
    *("s3:tlsversion", "s3:prefix", "s3:delimiter", "s3:max-keys", "s3:versionid"),
}
_PICKED_FAMILIES = ("aws:requesttag/", "s3:x-amz-", "s3:requestobjecttag/")
_WRITTEN_INTO_THE_LOGIN = {  # where a server's login was issued. A copy of the login keeps them
    *("ec2:sourceinstancearn", "aws:ec2instancesourcevpc", "aws:ec2instancesourceprivateipv4"),
}
_ONE_REGION = {"iam", "organizations", "cloudfront", "route53", "budgets"}  # their calls count as us-east-1
_TAGS = re.compile(r"(aws|ec2|iam|secretsmanager|ssm|rds|lambda):resourcetag/(.+)")
_NO_TAGS_FROM_THERE = {"s3"}  # tags of a file aren't tags of its bucket


@dataclass(frozen=True, slots=True)
class Request:
    caller: Caller
    action: str
    resource: str
    owner: str  # whose account the thing is in. Many ARNs don't say it, and guessing it went wrong once
    place: Place | None = None  # None: we don't know
    extra: Mapping[str, object] = field(default_factory=dict)  # key -> text, texts, or a Value
    resource_tags: Mapping[str, str] | None = None
    picks: Mapping[str, Carried] = field(default_factory=dict)  # what the attacker picked, see decide.py

    @property
    def service(self) -> str:
        return self.action.partition(":")[0].lower()

    def picking(self, picks: Mapping[str, Carried]) -> "Request":
        return replace(self, picks=picks)

    def value(self, key: str) -> Value:
        """What the call carries under this name. A name we have never heard of is unclear, never "absent"."""
        name = key.lower()
        if self.action.lower() == "iam:passrole" and re.match(r"(iam|aws):resourcetag/", name):
            return Unclear("AWS says that conditions on role tags don't work reliably with iam:PassRole")
        given = next((v for k, v in self.extra.items() if k.lower() == name), None)
        found = self._own(name) if given is None else _as_value(given)
        return self.picks.get(name, CHOSEN) if found is CHOSEN else found

    def _own(self, name: str) -> Value:
        if name in _PLACE_KEYS:
            return self._from_place(name)
        if name in _ONLY_FROM_SERVICES:
            return ABSENT
        if name in _PICKED or name.startswith(_PICKED_FAMILIES):
            return CHOSEN
        if name in _WRITTEN_INTO_THE_LOGIN:
            if self.caller.kind == "role":
                return Unclear("we don't know on which server the login was issued")
            return ABSENT
        if tag := _TAGS.fullmatch(name):
            return self._resource_tag(tag[2])
        match name:
            case "aws:viaawsservice":
                return Known(("true" if self.place is Place.THROUGH_AWS else "false",))
            case "aws:principalisawsservice":
                return Known(("false",))
            case "aws:resourceaccount":
                return Known((self.owner,))
            case "aws:requestedregion":
                return self._region()
            case _:
                return self._from_caller(name)

    def _from_caller(self, name: str) -> Value:
        who = self.caller
        if who.kind == "anonymous":
            if name.startswith(("aws:principal", "aws:multifactorauth", "aws:userid", "aws:username")):
                return ABSENT
        elif who.kind == "outsider" and (name == "aws:principalarn" or name.startswith("aws:principaltag/")):
            return CHOSEN  # they name and tag the roles of their own account
        elif name.startswith("aws:principaltag/"):
            return _tag(who.tags, name.partition("/")[2], "we don't know the caller's tags")
        match name:
            case "aws:principalaccount" | "kms:calleraccount" if who.account:
                return Known((who.account,))
            case "aws:principalorgid":
                return who.org
            case "aws:principalorgpaths" if who.org is ABSENT:
                return ABSENT
            case "aws:principalarn" if who.arn:
                return Known((who.arn,))
            case "aws:principaltype" if who.kind in ("role", "user"):
                return Known(("AssumedRole" if who.kind == "role" else "User",))
            case "aws:username" if who.kind == "user":
                return Known((who.arn.rpartition("/")[2],))
            case "aws:username" if who.kind == "role":
                return ABSENT
            case "aws:userid" if who.id and who.kind == "user":
                return Known((who.id,))
            case "aws:userid" if who.kind == "role":
                if who.session_arn is None:
                    return Unclear("we don't know the name of the session")
                # Without the ID the session's name still says enough for most rules
                return Known((f"{who.id or 'AROA-NOT-READ'}:{who.session_arn.rpartition('/')[2]}",))
            case "aws:multifactorauthage" if who.kind in ("role", "user"):
                return ABSENT
            case "aws:multifactorauthpresent" if who.kind == "user":
                return ABSENT  # access keys never carry it
            case "aws:multifactorauthpresent" if who.kind == "role":
                return Unclear(
                    "AWS doesn't say whether a server's login carries it", (ABSENT, Known(("false",)))
                )
            case _:
                return Unclear("nothing we read gives its value")

    def _from_place(self, name: str) -> Value:
        address, private = name == "aws:sourceip", name == "aws:vpcsourceip"
        match self.place:
            case Place.SERVER if not address:
                return ABSENT
            case Place.ENDPOINT if address:
                return ABSENT
            case Place.ELSEWHERE:
                return Known((STRANGERS_ADDRESS,)) if address else ABSENT
            case Place.OWN_NETWORK:
                if private:
                    return CHOSEN  # the attacker's own network can use any private address
                theirs = {"aws:sourcevpc": STRANGERS_VPC, "aws:sourcevpce": STRANGERS_ENDPOINT}
                if name in theirs:
                    return Known((theirs[name],))
                return ABSENT if address else Unclear("it depends on the attacker's own account")
            case Place.THROUGH_AWS if not address:
                return ABSENT
            case None:
                return Unclear("it depends on where the call comes from")
            case _:
                return Unclear(f"we don't know its value {self.place}")

    def _region(self) -> Value:
        if self.service in _ONE_REGION:
            return Known(("us-east-1",))
        parts = self.resource.split(":")
        if len(parts) > 5 and parts[3] and "*" not in parts[3]:
            return Known((parts[3],))
        return Unclear("we don't know the bucket's region") if self.service == "s3" else CHOSEN

    def _resource_tag(self, tag: str) -> Value:
        if self.service in _NO_TAGS_FROM_THERE:
            return Unclear("we don't know the tags of a single file")
        return _tag(self.resource_tags, tag, "we don't know the thing's tags")


def _tag(tags: Mapping[str, str] | None, name: str, why: str) -> Value:
    """Tag names ignore capitals, their values don't."""
    if tags is None:
        return Unclear(why)
    found = [value for tag, value in tags.items() if tag.lower() == name]
    if len(found) > 1:
        return Unclear("two tags have this name, with other capitals")
    return Known((found[0],)) if found else ABSENT


def _as_value(given: object) -> Value:
    if isinstance(given, Known | Unclear) or given is ABSENT or given is CHOSEN:
        return given
    if isinstance(given, str):
        return Known((given,))
    if isinstance(given, list | tuple):
        return Known(tuple(map(str, given)))
    raise TypeError(f"not a value: {given!r}")
