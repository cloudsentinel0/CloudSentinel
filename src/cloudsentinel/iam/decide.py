"""One question, one answer: may this caller do this to that thing?

AWS adds up several kinds of policy. We do the same sum with three answers, and never stop at an unknown:
if a later check says no, the answer is a sure no.
"""

import itertools
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from typing import Any

from cloudsentinel.answers import ALL, ANY, NOT, Answer, Proof, Unread, Value, guarded, no, unknown, yes

from .conditions import holds
from .document import Effect, Policy, Statement
from .match import action_matches, resource_matches
from .principals import ANYHOW, DIRECT, Grant, names
from .request import ABSENT, CHOSEN, Carried, Known, Place, Request
from .special import Bucket, KeyGrant, by_acl, by_key_grant, limits

FREE = {"sts:getcalleridentity", "sts:getsessiontoken"}  # AWS asks no policy about these
MOST_PICKS = 256


RCP_SERVICES = {
    *("s3", "sts", "sqs", "sns", "kms", "secretsmanager", "dynamodb", "ecr", "logs", "ebs"),
    *("events", "elasticfilesystem", "aoss", "cognito-idp", "cognito-identity"),
}
# Services that aren't here and not known to be free of these limits count as "may be limited"
NO_RCP = {"lambda", "ec2", "iam", "ssm", "states", "glue", "sagemaker", "ecs", "cloudformation", "rds"}


@dataclass(frozen=True, slots=True)
class Level:
    """The limits at one place of the organization: the root, a unit, or the account."""

    name: str
    policies: tuple[Policy, ...]


@dataclass(frozen=True, slots=True)
class Policies:
    """All that has a say. Every field can be Unread. An empty one means: we looked, and there is none.

    In the first and the fourth also a single policy can be: then the others still count.
    """

    identity: (
        tuple[Policy | Unread, ...] | Unread
    ) = ()  # of the role or user, for a user also those of the groups
    boundary: Policy | Unread | None = None
    session: tuple[Policy, ...] | Unread = ()
    resource: tuple[Policy | Unread, ...] | Unread = ()  # of the thing. A key can have two
    scps: tuple[Level, ...] | Unread | None = None  # of the caller's account. None: there are no limits
    rcps: tuple[Level, ...] | Unread | None = None  # of the owner's account
    endpoint: Policy | Unread | None = None  # of the VPC endpoint, only used if the call goes through one
    gateway: bool = False  # the endpoint is a gateway. Only "*" lets somebody in there
    grants: tuple[KeyGrant, ...] | Unread = ()  # only for a key
    bucket: Bucket | None = None  # only for a bucket and its files


def decide(request: Request, policies: Policies) -> Answer:
    if request.action.lower() in FREE:
        return yes()
    answers: list[Answer] = []
    for picks in _picks(request, policies):
        if picks is None:
            answers.append(unknown("the values that the caller picks", "there are too many to try them all"))
            break
        answer = _decide(request.picking(picks), policies)
        if answer.value is Value.ALLOWED:
            sent = (Proof(f"the caller sends {key} = {_said(v)}", "", "") for key, v in picks.items())
            return yes(*answer.because, *sent)
        answers.append(answer)
    return ANY(*answers)


def _decide(q: Request, p: Policies) -> Answer:
    source = _source(q, p)
    whole = ALL(_no_deny(q, p), _organization(q, p), _endpoint(q, p), limits(q, p.bucket, p.resource), source)
    return _blind_if(only_gaps(source), whole)


# ---- 1. one Deny that matches ends it


def _no_deny(q: Request, p: Policies) -> Answer:
    bounded = p.boundary is not None
    own = (p.identity, p.boundary, p.session)
    return ALL(
        *(NOT(_look(some, "Deny", q)) for some in own),
        NOT(_look(p.resource, "Deny", q, ANYHOW, bounded=bounded)),
    )


# ---- 2. limits. They never give access, but each must say yes


def _organization(q: Request, p: Policies) -> Answer:
    who, answers = q.caller, []
    if p.scps is not None and who.kind in ("role", "user") and not (who.management or who.service_linked):
        answers.append(_account_wide(guarded(_levels, p.scps, q)))
    if p.rcps is not None and not who.service_linked and q.service not in NO_RCP:
        # Their Allow is always the one of AWS that allows everything, so only a Deny matters
        bound = _account_wide(NOT(guarded(_forbidden, p.rcps, q)))
        known = q.service in RCP_SERVICES or bound.value is not Value.DENIED
        answers.append(bound if known else unknown("organization limits", f"do they cover {q.service}?"))
    return ALL(*answers)


def _forbidden(levels: Iterable[Level], q: Request) -> Answer:
    return ANY(*(scan(level.policies, "Deny", q) for level in levels))


def _levels(levels: Iterable[Level], q: Request) -> Answer:
    """No level may forbid it, and each one must allow it."""
    all_ = tuple(levels)
    allowed = (scan(level.policies, "Allow", q, scoped=False) for level in all_)
    return ALL(NOT(_forbidden(all_, q)), *(_or_say(a, q, "service control policy") for a in allowed))


def _account_wide(answer: Answer) -> Answer:
    """What we can't read about the organization is one gap for the whole account, not one for each question."""
    return replace(answer, missing=tuple(replace(m, scope="account") for m in answer.missing))


def _endpoint(q: Request, p: Policies) -> Answer:
    if p.endpoint is None or q.place not in (Place.ENDPOINT, None):
        return yes()
    ways = DIRECT if p.gateway else ANYHOW
    allow = _or_say(_look(p.endpoint, "Allow", q, ways), q, "VPC endpoint policy")
    through = ALL(NOT(_look(p.endpoint, "Deny", q, ways)), allow)
    if q.place is None and through.value is not Value.ALLOWED:
        return unknown("the way of the call", "we don't know whether it goes through the VPC endpoint")
    return through


# ---- 3. something must say yes


def _source(q: Request, p: Policies) -> Answer:
    who = q.caller
    ways = {how: _look(p.resource, "Allow", q, frozenset({how})) for how in Grant}
    by_acl_too = no()
    if p.bucket and who.account != q.owner:  # if we can't look, nothing says yes
        by_acl_too = _blind_if(True, guarded(by_acl, q, p.bucket))
    if who.kind == "anonymous":
        return _or_say(ANY(ways[Grant.DIRECT], by_acl_too), q, "resource-based policy")
    # Somebody else's account: they give themselves whatever they need
    identity = yes() if who.kind == "outsider" else _look(p.identity, "Allow", q)
    boundary, session = yes(), yes()
    if p.boundary is not None:
        boundary = _or_say(_look(p.boundary, "Allow", q, blind=False), q, "permissions boundary")
    if type(p.session) is Unread or p.session != ():
        session = _or_say(_look(p.session, "Allow", q, blind=False), q, "session policy")
    own = ALL(_or_say(identity, q, "identity-based policy"), boundary, session)
    grant = no()
    if q.service == "kms":
        given = guarded(by_key_grant, q, p.grants, identity, boundary)
        grant = _blind_if(type(p.grants) is Unread, given)
    if who.account != q.owner:
        by_thing = ANY(*ways.values(), by_acl_too)
        return ANY(ALL(own, _or_say(by_thing, q, "resource-based policy")), grant)
    direct = ways[Grant.DIRECT]
    if _assumes_role(q) and who.kind == "user" and boundary.value is not Value.ALLOWED:
        # One AWS page says that the trust policy is enough here, another one that the boundary counts
        direct = ALL(
            direct, unknown("the user's boundary", "AWS's own pages disagree whether it counts here")
        )
    if _guards_itself(q):  # a key or a role only listens to the account if its own policy says so
        own = ALL(own, _or_say(ways[Grant.ACCOUNT], q, "resource-based policy"))
    return ANY(direct, ALL(ways[Grant.ROLE], boundary, session), own, grant)


def _assumes_role(q: Request) -> bool:
    return q.action.lower().startswith("sts:assumerole")


def _guards_itself(q: Request) -> bool:
    return _assumes_role(q) or (q.service == "kms" and ":key/" in q.resource)


def _look(
    some: tuple[Policy | Unread, ...] | Policy | Unread | None,
    effect: Effect,
    q: Request,
    ways: frozenset[Grant] | None = None,
    *,
    bounded: bool = False,
    blind: bool = True,
) -> Answer:
    """Like `scan`, also for policies that nobody could read. Those say nothing, so what is left is blind."""
    if type(some) is Unread:  # not isinstance: an Unread may not be looked at
        return _blind_if(blind, guarded(scan, some, effect, q))
    if some is None:
        return no()
    return scan((some,) if isinstance(some, Policy) else some, effect, q, ways, bounded=bounded)


def _or_say(answer: Answer, q: Request, kind: str) -> Answer:
    """A no in AWS's own words, so that somebody can compare it with a real error message."""
    if answer.value is not Value.DENIED or answer.because:
        return answer
    return no(Proof(f"no {kind} allows the {q.action} action", "", ""))


def only_gaps(ways: Answer) -> bool:
    """Nothing that we read says yes or maybe. We only failed to look at a place that might."""
    return ways.value is Value.UNKNOWN and all(m.blind for m in ways.missing)


def _blind_if(blind: bool, answer: Answer) -> Answer:
    if not blind:
        return answer
    return replace(answer, missing=tuple(replace(m, blind=True) for m in answer.missing))


# ---- statements


def scan(
    policies: Iterable[Policy | Unread],
    effect: Effect,
    request: Request,
    ways: frozenset[Grant] | None = None,
    *,
    bounded: bool = False,
    scoped: bool = True,
) -> Answer:
    """The best answer among all statements of one effect: is there one that surely, or maybe, matches?

    `ways`: only those that name the caller like this. None for policies that belong to the caller.
    `scoped`: whether an Allow for single things is known to work. AWS's page on limits says both.
    """
    answers = []
    for policy in policies:
        if type(policy) is Unread:
            answers.append(_blind_if(True, guarded(_says, policy)))
            continue
        for s in policy.statements:
            if s.effect != effect:
                continue
            answer = _matches(policy, s, request)
            if ways is not None and answer.value is not Value.DENIED:
                answer = ALL(names(s, request.caller, ways, bounded=bounded), answer)
            if not scoped and answer.value is Value.ALLOWED and s.resources != ("*",):
                answer = unknown(
                    policy.name, "AWS doesn't say clearly whether a limit may allow single things"
                )
            answers.append(answer)
    return ANY(*answers)


def _says(policy: Any) -> Answer:
    """Of a policy that nobody could read: looking at it raises, and `guarded` names the call."""
    return yes() if policy.statements else no()


def about(statement: Statement, action: str) -> bool:
    if statement.actions:
        return any(action_matches(a, action) for a in statement.actions)
    return not any(action_matches(a, action) for a in statement.not_actions)


def _matches(policy: Policy, s: Statement, request: Request) -> Answer:
    if not about(s, request.action):
        return no()
    where = [
        resource_matches(r, request.resource, request, policy.variables)
        for r in s.resources or s.not_resources
    ]
    covers = ANY(*where) if s.resources else NOT(ANY(*where)) if where else yes()
    odd = unknown(f"{policy.name}, statement {s.number}", s.odd) if s.odd else yes()
    found = ALL(covers, holds(s.conditions, request, policy.variables), odd)
    if found.value is not Value.ALLOWED:
        return found
    does = "allows" if s.effect == "Allow" else "denies"
    text = f"{policy.name}, statement {s.number} {does} {request.action} on {request.resource}"
    return yes(Proof(text, policy.ask, s.pointer))


# ---- what the attacker picks


def _picks(request: Request, policies: Policies) -> Iterator[dict[str, Carried] | None]:
    """Sets of values to try, for the keys that the attacker picks. One set must fit every check. None: too many.

    That is the opposite of a value we don't know: there, every value would have to give the same answer.
    """
    statements = [s for p in _every(policies) for s in p.statements if about(s, request.action)]
    keys = sorted({k for s in statements for k in s.keys if request.value(k) is CHOSEN})
    tried = [_worth_trying(key, statements, request) for key in keys]
    for i, values in enumerate(itertools.product(*tried)):
        if i == MOST_PICKS:
            yield None
            return
        picks = dict(zip(keys, values, strict=True))
        if _fit_together(picks):
            yield picks


def _worth_trying(key: str, statements: list[Statement], request: Request) -> list[Carried]:
    """Every value that a rule names, one that none names, and no value at all."""
    if key == "aws:securetransport":
        return [Known(("true",)), Known(("false",))]  # there is always one of the two
    written = [c for s in statements for c in s.conditions if c.key.lower() == key]
    texts = [v for c in written for v in c.values]
    if key == "aws:principalarn":
        return [Known((arn,)) for arn in dict.fromkeys([request.caller.arn, *_own_names(texts, request)])]
    if key == "aws:vpcsourceip":
        return [Known((t.partition("/")[0],)) for t in dict.fromkeys(["172.31.66.66", *texts])]
    near = [str(int(t) + d) for t in texts if t.isdecimal() for d in (-1, 1)]  # for "less than"
    texts = list(dict.fromkeys(t.replace("*", "x").replace("?", "x") for t in [*texts, *near]))
    values: list[Carried] = [ABSENT, Known(("something-else",)), *(Known((t,)) for t in texts)]
    if len(texts) > 1 and any(c.of_set for c in written):
        values.append(Known(tuple(texts)))
    return values


def _own_names(patterns: list[str], request: Request) -> Iterator[str]:
    """An outsider can give a role any name, but only in their own account."""
    for pattern in patterns:
        parts = pattern.split(":", 5)
        if len(parts) == 6:
            yield ":".join(
                [
                    "arn",
                    "aws",
                    "iam",
                    "",
                    request.caller.account,
                    parts[5].replace("*", "x").replace("?", "x"),
                ]
            )


def _fit_together(picks: dict[str, Carried]) -> bool:
    """aws:TagKeys lists the names of the tags that aws:RequestTag/... gives. The two must agree."""
    named = picks.get("aws:tagkeys")
    if named is None:
        return True
    names = {n.lower() for n in named.values} if isinstance(named, Known) else set()
    tags = {k.partition("/")[2]: v for k, v in picks.items() if k.startswith("aws:requesttag/")}
    return all((tag in names) == (value is not ABSENT) for tag, value in tags.items())


def _said(value: Carried) -> str:
    return ", ".join(value.values) if isinstance(value, Known) else "nothing"


def _every(policies: Policies) -> Iterator[Policy]:
    p = policies
    for some in (p.identity, p.boundary, p.session, p.resource, p.endpoint, p.scps, p.rcps):
        if type(some) is Unread or some is None:
            continue
        for one in (some,) if isinstance(some, Policy) else some:
            if type(one) is not Unread:
                yield from one.policies if isinstance(one, Level) else (one,)
