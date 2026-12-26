"""Worth fixing, but not a path. One small function per kind.

The plan had this in engine/. It needs to know what a port or a bucket is, and the engine doesn't.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any

from cloudsentinel.account.buckets import bucket_arn, bucket_name, buckets, for_strangers, policy_of
from cloudsentinel.account.identities import identity, identity_arns
from cloudsentinel.account.servers import Server, servers
from cloudsentinel.answers import Answer, NotRead, Proof, Unread, Value, yes
from cloudsentinel.engine.result import Level
from cloudsentinel.engine.severity import Opening
from cloudsentinel.iam.document import Policy
from cloudsentinel.ids import split_account_id
from cloudsentinel.network.addresses import Ranges, cidr, crowd, describe, subtract, union
from cloudsentinel.network.net import Door, Piece

from .questions import Look
from .questions.network import SWITCHED_OFF, doors_of, net_of, own_addresses
from .targets import targets

WIDE = ("everyone", "many")
_ID_OF_AN_IDENTITY = re.compile(r"(AROA|AIDA)[A-Z0-9]{12,}")
# What a stranger could do with a bucket. AWS's flag doesn't say which of them it means
_FOR_STRANGERS = ("s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:DeleteObject")


@dataclass(frozen=True, slots=True)
class Seen:
    kind: str
    thing: str  # ARN
    title: str
    say: str
    level: Level
    reason: str
    question: str  # what the proof answers
    answer: Answer


@dataclass(frozen=True, slots=True)
class About:
    """What the finished paths say already."""

    on_a_path: frozenset[str]  # servers
    way_in: frozenset[str]  # servers that somebody outside gets into, for sure or perhaps
    something_behind: frozenset[str]


Finder = Callable[[Look, About], Iterator[Seen]]


# ---- doors


def openings(look: Look, doors: Iterable[Door], *, sure: bool) -> list[Opening]:
    """The ports that strangers get to, as they are on the outside. `sure`: else those that might be open."""
    own = own_addresses(look)
    found = []
    for door in doors:
        if door.answer.value is Value.DENIED or (sure and door.answer.value is not Value.ALLOWED):
            continue
        pieces: tuple[Piece, ...] = door.ports if sure else (*door.ports, *door.maybe)
        for piece in pieces:
            sources = subtract(piece.sources, own)
            if not sources:
                continue
            first, last = door.outside or (piece.first, piece.last)
            found.append(Opening(first, last, crowd(sources) in WIDE, describe(sources), sure))
    return sorted(set(found), key=lambda o: (o.first, o.last, o.who))


def _every(look: Look) -> dict[str, Server]:
    found = servers(look.picture, look.account)
    return {} if type(found) is Unread else found


def _open_door(look: Look, about: About) -> Iterator[Seen]:
    words = targets().words
    for arn, one in _every(look).items():
        if arn in about.on_a_path or one.state in SWITCHED_OFF:
            continue
        doors, answer = doors_of(look, one.id)
        wide = [o for o in openings(look, doors, sure=True) if o.wide and not _is_website(o.first, o.last)]
        if not wide:
            continue
        risky = sorted({p for o in wide for p in words.ports if o.first <= p <= o.last})
        yield Seen(
            "open-door",
            arn,
            "Open to the internet, and no path goes through it",
            f"Anyone can reach {_list_ports(wide)}.",
            "medium" if risky else "low",
            f"Port {risky[0]} is for {words.ports[risky[0]]}"
            if risky
            else "Not a port for logins or databases",
            "reaches",
            answer,
        )


def _is_website(first: int, last: int) -> bool:
    return all(port in targets().websites for port in range(first, min(last, first + 2) + 1))


def _list_ports(found: list[Opening]) -> str:
    spans = list(dict.fromkeys(str(o.first) if o.first == o.last else f"{o.first}-{o.last}" for o in found))
    more = f" and {len(spans) - 5} more" if len(spans) > 5 else ""
    return f"port{'s' if len(spans) > 1 or '-' in spans[0] else ''} {', '.join(spans[:5])}{more}"


def _stopped_but_open(look: Look, about: About) -> Iterator[Seen]:
    for arn, one in _every(look).items():
        if one.state not in SWITCHED_OFF:
            continue
        doors, answer = doors_of(look, one.id)
        wide = [o for o in openings(look, doors, sure=True) if o.wide]
        if wide:
            behind = arn in about.something_behind
            yield Seen(
                "stopped-but-open",
                arn,
                "Would be open after a start",
                f"It is {one.state}. When it runs, anyone can reach {_list_ports(wide)}.",
                "medium" if behind else "low",
                "There is something behind it" if behind else "Nothing is behind it that we look at",
                "reaches",
                answer,
            )


def _metadata_v1(look: Look, about: About) -> Iterator[Seen]:
    for arn, one in _every(look).items():
        options = one.record.get("MetadataOptions", {})
        if options.get("HttpEndpoint") != "enabled" or options.get("HttpTokens") != "optional":
            continue
        role, way_in = "IamInstanceProfile" in one.record, arn in about.way_in
        yield Seen(
            "metadata-v1",
            arn,
            "Still accepts version 1 of the metadata service",
            "A flaw in a website on it can be enough to fetch the credentials of its role. Version 2 stops most of"
            " these tricks.",
            "medium" if role and way_in else "low",
            "It has no role to steal"
            if not role
            else "It can be reached, and it has a role"
            if way_in
            else "We found no way in from outside",
            "metadata_on",
            yes(one.proof("version 1 requests are allowed", "/MetadataOptions/HttpTokens")),
        )


def _unused_open_group(look: Look, about: About) -> Iterator[Seen]:
    net = net_of(look)
    net.whole("enis")
    net.whole("security_groups")
    used = {g["GroupId"] for card in net.enis.values() for g in card.get("Groups", [])}
    partition, number = split_account_id(look.account)
    for name, group in net.security_groups.items():
        if name in used or group.get("OwnerId", number) != number:
            continue
        rules = [(n, rule) for n, rule in enumerate(group["IpPermissions"]) if crowd(_sources(rule)) in WIDE]
        if rules:
            proofs = [
                net.proof(f"rule {n + 1} lets everyone in", name, f"/IpPermissions/{n}") for n, _ in rules
            ]
            yield Seen(
                "unused-open-group",
                f"arn:{partition}:ec2:{look.picture.region}:{number}:security-group/{name}",
                "Open to everyone, and attached to nothing",
                "Whoever attaches it to a server later opens that server to the internet.",
                "low",
                "Nothing uses it now",
                "group_open",
                yes(*proofs),
            )


def _sources(rule: Any) -> Ranges:
    return union(
        *(cidr(r["CidrIp"]) for r in rule.get("IpRanges", [])),
        *(cidr(r["CidrIpv6"]) for r in rule.get("Ipv6Ranges", [])),
    )


# ---- policies


def _policy_points_nowhere(look: Look, about: About) -> Iterator[Seen]:
    known = identity_arns(look.picture)
    if type(known) is Unread:
        return
    people = [identity(look.picture, arn) for arn in known]
    ids = {who.id for who in people}
    policies: list[tuple[str, Policy]] = [(who.arn, who.trust) for who in people if who.trust]
    for (bucket,) in look.all("bucket").rows:
        if type(found := policy_of(look.picture, bucket_name(bucket))) is not Unread:
            policies += [(bucket, p) for p in found]
    for arn, policy in policies:
        proofs = [
            Proof(f"{policy.name}, statement {s.number} names {name}", policy.ask, s.pointer)
            for s in policy.statements
            for principals in (s.principals, s.not_principals)
            if principals
            for name in principals.aws
            if _ID_OF_AN_IDENTITY.fullmatch(name) and name not in ids
        ]
        if proofs:
            yield Seen(
                "policy-points-nowhere",
                arn,
                "A policy still names somebody who was deleted",
                "AWS shows an ID in place of a name when the role or user is gone. That name fits nobody any more.",
                "low",
                "It only makes the policy harder to read",
                "names_nobody",
                yes(*proofs),
            )


def _aws_says_otherwise(look: Look, about: About) -> Iterator[Seen]:
    yield from compare_with_aws(look)


def compare_with_aws(look: Look) -> list[Seen]:
    """AWS has a flag of its own for a bucket's policy. Where it differs from our answer, somebody is wrong."""
    try:
        return list(_compare(look))
    except NotRead:
        return []


def _compare(look: Look) -> Iterator[Seen]:
    listed = buckets(look.picture)
    if type(listed) is Unread:
        return
    for name in sorted(listed):
        arn = bucket_arn(look.account, name)
        policy = policy_of(look.picture, name)
        if type(policy) is Unread or not policy:  # AWS's flag is only about the policy
            continue
        said = look.picture.get("s3", "GetBucketPolicyStatus", Bucket=name)
        if type(said) is Unread or said is None:
            continue
        public = bool(said["PolicyStatus"]["IsPublic"])
        ours = [look.ask("anyone_can", (_FOR_STRANGERS[0], arn))]
        if public and ours[0].value is Value.DENIED:
            if for_strangers(look.picture, name, look.account, listing=False).restrict_public is not False:
                continue  # the switch shuts it, or might. AWS's flag looks at the policy alone
            ours += [look.ask("anyone_can", (action, arn)) for action in _FOR_STRANGERS[1:]]
        differs = (
            all(a.value is Value.DENIED for a in ours)
            if public
            else any(a.value is Value.ALLOWED for a in ours)
        )
        if differs:
            ask = str(look.picture.ask("s3", "GetBucketPolicyStatus", Bucket=name))
            we = (
                "found nobody outside who can read, list or change its files"
                if public
                else "say that anyone can read it"
            )
            yield Seen(
                "aws-says-otherwise",
                arn,
                "AWS and CloudSentinel don't agree about this bucket",
                f"AWS calls its policy {'public' if public else 'not public'}. We {we}."
                " Please look at the policy yourself.",
                "low",
                "One of the two is wrong, and it may be us",
                "aws_calls_it_public",
                yes(Proof(f"AWS says {'public' if public else 'not public'}", ask, "/PolicyStatus/IsPublic")),
            )


FINDERS: tuple[Finder, ...] = (
    _open_door,
    _stopped_but_open,
    _metadata_v1,
    _unused_open_group,
    _policy_points_nowhere,
    _aws_says_otherwise,
)


def findings(look: Look, about: About) -> list[Seen]:
    """A list that we couldn't read ends that kind of finding. The gap itself is told under "What we read"."""
    found = []
    for finder in FINDERS:
        try:
            found += list(finder(look, about))
        except NotRead:
            continue
    return found
