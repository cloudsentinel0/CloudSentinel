"""One question, one answer: may this caller do this to that thing?

AWS adds up several kinds of policy. We do the same sum with three answers, and never stop at an unknown:
if a later check says no, the answer is a sure no.
"""

import itertools
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace

from cloudsentinel.answers import ALL, ANY, NOT, Answer, Proof, Unread, Value, guarded, no, unknown, yes

from .conditions import holds
from .document import Effect, Policy, Statement
from .match import action_matches, resource_matches
from .request import ABSENT, CHOSEN, Carried, Known, Request

FREE = {"sts:getcalleridentity", "sts:getsessiontoken"}  # AWS asks no policy about these
MOST_PICKS = 256


@dataclass(frozen=True, slots=True)
class Policies:
    identity: tuple[Policy, ...] | Unread = ()  # of the role or user, for a user also those of the groups
    # Policies that also have a say, but steps 11 and 12 build the rules for them
    other_limits: tuple[str, ...] = ()
    other_ways: tuple[str, ...] = ()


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


def _decide(request: Request, policies: Policies) -> Answer:
    deny = NOT(_look(policies.identity, "Deny", request))
    allow = _look(policies.identity, "Allow", request)
    limits = [unknown(name, "it isn't judged yet") for name in policies.other_limits]
    ways = [unknown(name, "it isn't judged yet") for name in policies.other_ways]
    return _blind_if(only_gaps(allow), ALL(deny, *limits, *(ways or [allow])))


def _look(some: tuple[Policy, ...] | Unread, effect: Effect, request: Request) -> Answer:
    """Like `scan`, also for policies that nobody could read. Those say nothing, so what is left is blind."""
    answer = guarded(scan, some, effect, request)
    return _blind_if(type(some) is Unread, answer)  # not isinstance: an Unread may not be looked at


def only_gaps(ways: Answer) -> bool:
    """Nothing that we read says yes or maybe. We only failed to look at a place that might."""
    return ways.value is Value.UNKNOWN and all(m.blind for m in ways.missing)


def _blind_if(blind: bool, answer: Answer) -> Answer:
    if not blind:
        return answer
    return replace(answer, missing=tuple(replace(m, blind=True) for m in answer.missing))


# ---- statements


def scan(policies: Iterable[Policy], effect: Effect, request: Request) -> Answer:
    """The best answer among all statements of one effect: is there one that surely, or maybe, matches?"""
    return ANY(*(_matches(p, s, request) for p in policies for s in p.statements if s.effect == effect))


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
    tried = [_worth_trying(key, statements) for key in keys]
    for i, values in enumerate(itertools.product(*tried)):
        if i == MOST_PICKS:
            yield None
            return
        picks = dict(zip(keys, values, strict=True))
        if _fit_together(picks):
            yield picks


def _worth_trying(key: str, statements: list[Statement]) -> list[Carried]:
    """Every value that a rule names, one that none names, and no value at all."""
    if key == "aws:securetransport":
        return [Known(("true",)), Known(("false",))]  # there is always one of the two
    written = [c for s in statements for c in s.conditions if c.key.lower() == key]
    texts = [v for c in written for v in c.values]
    if key == "aws:vpcsourceip":
        return [Known((t.partition("/")[0],)) for t in dict.fromkeys(["172.31.66.66", *texts])]
    near = [str(int(t) + d) for t in texts if t.isdecimal() for d in (-1, 1)]  # for "less than"
    texts = list(dict.fromkeys(t.replace("*", "x").replace("?", "x") for t in [*texts, *near]))
    values: list[Carried] = [ABSENT, Known(("something-else",)), *(Known((t,)) for t in texts)]
    if len(texts) > 1 and any(c.of_set for c in written):
        values.append(Known(tuple(texts)))
    return values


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
    for some in (policies.identity,):
        if type(some) is not Unread:
            yield from some
