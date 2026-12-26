"""What the organization says about this account. Most member accounts may not read it."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from cloudsentinel.account.picture import Known as KnownReply
from cloudsentinel.account.picture import Picture
from cloudsentinel.answers import NotRead, Unread
from cloudsentinel.iam.decide import Level
from cloudsentinel.iam.document import parse
from cloudsentinel.iam.request import ABSENT, Known, Unclear, Value
from cloudsentinel.ids import split_account_id

Levels = tuple[Level, ...] | Unread | None  # None: there are no limits


@dataclass(frozen=True, slots=True)
class Limits:
    org: Value  # its ID
    management: bool  # the organization's first account. No limit binds it
    scps: Levels  # what identities of this account may do at most
    rcps: Levels  # what may be done to things in this account at most


def limits[K: KnownReply](picture: Picture[K], account: str) -> Limits:
    return picture.once(("limits",), lambda: _limits(picture, split_account_id(account)[1]))


def _limits[K: KnownReply](picture: Picture[K], number: str) -> Limits:
    about = picture.get("organizations", "DescribeOrganization")
    if type(about) is Unread:
        why = "we couldn't read whether the account belongs to an organization"
        return Limits(Unclear(why), False, about, about)
    if about is None:
        return Limits(ABSENT, False, None, None)
    org = about["Organization"]
    known = Known((org["Id"],))
    if org["MasterAccountId"] == number:
        return Limits(known, True, None, None)
    if org["FeatureSet"] != "ALL":  # only the bill is shared
        return Limits(known, False, None, None)
    return Limits(
        known,
        False,
        _levels(picture, number, "SERVICE_CONTROL_POLICY"),
        _levels(picture, number, "RESOURCE_CONTROL_POLICY"),
    )


def _levels[K: KnownReply](picture: Picture[K], number: str, kind: str) -> Levels:
    try:
        levels = tuple(_level(picture, place, kind) for place in _places(picture, number))
    except NotRead as gap:
        return Unread(gap.ask, gap.what)
    # AWS keeps at least one limit at every place, unless this kind is switched off
    return levels if any(level.policies for level in levels) else None


def _places[K: KnownReply](picture: Picture[K], number: str) -> Iterator[str]:
    """The account, the units it sits in, and the root."""
    place = number
    while True:
        yield place
        parents = picture.rows("organizations", "ListParents", ChildId=place)
        place = parents[0]["Id"]
        if parents[0]["Type"] == "ROOT":
            yield place
            return


def _level[K: KnownReply](picture: Picture[K], place: str, kind: str) -> Level:
    of_place: dict[str, Any] = {"TargetId": place, "Filter": kind}
    listed = picture.rows("organizations", "ListPoliciesForTarget", **of_place)
    if not picture.complete("organizations", "ListPoliciesForTarget", **of_place):
        raise NotRead(
            str(picture.ask("organizations", "ListPoliciesForTarget", **of_place)), "organization limits"
        )
    return Level(place, tuple(_policy(picture, one) for one in listed))


def _policy[K: KnownReply](picture: Picture[K], listed: Any) -> Any:
    of = {"PolicyId": listed["Id"]}
    text = picture.get("organizations", "DescribePolicy", **of)["Policy"]["Content"]
    ask = str(picture.ask("organizations", "DescribePolicy", **of))
    return parse(text, f"organization limit '{listed['Name']}'", ask, "/Policy/Content")
