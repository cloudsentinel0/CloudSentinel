"""What a question is, and how the engine asks it.

A question has two halves. `find` lists what it could be about: too many is fine, too few is not. `check` judges
exactly one, and only the replies that it looks at count as proof.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from cloudsentinel.account.buckets import bucket_arn, buckets
from cloudsentinel.account.identities import identity, identity_arns
from cloudsentinel.account.picture import Old, Picture
from cloudsentinel.account.servers import IAM, servers
from cloudsentinel.answers import Answer, Missing, NotRead, Unread, Value, guarded
from cloudsentinel.collect.asks import Ask
from cloudsentinel.engine.rules import Args, Open, Options
from cloudsentinel.settings import Settings

INTERNET = "internet"  # somebody without an AWS account
ANYONE = "anyone"  # somebody with an AWS account of their own


@dataclass(frozen=True, slots=True)
class Question:
    name: str
    takes: tuple[str, ...]  # kinds in order: ("identity", "action", "thing")
    find: Callable[["Look", Open], Options]
    check: Callable[..., Answer]  # check(look, *args)
    say: str = ""  # "{0} may {1} {2}": true if the answer is yes


_ALL: dict[str, Question] = {}
QUESTIONS: Mapping[str, Question] = _ALL


def question(name: str, *takes: str, say: str = "") -> Callable[[Any], Question]:
    """For a class with the functions `find(look, args)` and `check(look, *args)`."""

    def add(halves: Any) -> Question:
        if name in _ALL:
            raise ValueError(f"there are two questions named {name}")
        _ALL[name] = Question(name, takes, halves.find, halves.check, say)
        return _ALL[name]

    return add


class Look:
    """All that a question may use, and all that the engine sees of the account."""

    def __init__(
        self,
        picture: Picture[Any],
        account: str,
        settings: Settings,
        questions: Mapping[str, Question] = QUESTIONS,
    ) -> None:
        self.picture = picture
        self.account = account  # "aws:111122223333"
        self.settings = settings
        self._questions = questions

    def all(self, kind: str) -> Options:
        """Every thing of that kind we know."""
        return self.picture.once(("all", kind), lambda: _KINDS[kind](self))

    def options(self, name: str, args: Open) -> Options:
        return self.picture.once(("find", name, args), lambda: self._find(name, args))

    def ask(self, name: str, args: Args) -> Answer:
        return self.picture.once(("ask", name, args), lambda: self._check(name, args))

    def rests_on(self, name: str, args: Args) -> frozenset[Ask]:
        """The replies behind one answer."""
        with self.picture.trace() as used:
            self.ask(name, args)
        return frozenset(used)

    def _find(self, name: str, args: Open) -> Options:
        try:
            return self._questions[name].find(self, args)
        except NotRead as gap:
            return Options((), (not_read(gap),))

    def _check(self, name: str, args: Args) -> Answer:
        with self.picture.trace() as used:
            answer = guarded(self._questions[name].check, self, *args)
        return _with_old_facts(answer, self.picture.old(used))


def not_read(gap: NotRead) -> Missing:
    """For the end of a list: we only couldn't look."""
    return Missing(gap.what, f"{gap.ask} was refused or not read", blind=True)


def _with_old_facts(answer: Answer, old: list[Old]) -> Answer:
    """What an earlier scan read may have changed. It is good enough for a maybe, never for a yes or a no."""
    if not old or (answer.value is Value.UNKNOWN and all(m.blind for m in answer.missing)):
        return answer
    gaps = tuple(_last_read(one, blind=answer.value is Value.DENIED) for one in old)
    # With its date it says more than "refused", and one gap shouldn't count twice
    rest = [m for m in answer.missing if not any(m.cause.startswith(f"{one.ask} ") for one in old)]
    return replace(answer, value=Value.UNKNOWN, missing=(*rest, *gaps))


def _last_read(old: Old, *, blind: bool) -> Missing:
    since = "today's check was refused" if old.refused else "not read again yet"
    cause = f"last read on {old.read_at.day} {old.read_at:%B}, {since}"
    if old.ask.service == "organizations":  # the same gap everywhere
        return Missing(old.words, cause, "account", blind=blind)
    return Missing(old.words, cause, blind=blind)


# ---- every thing of one kind


def _servers(look: Look) -> Options:
    found = servers(look.picture, look.account)
    if type(found) is Unread:
        return _gap(look, "ec2", "DescribeInstances", "servers")
    return Options(tuple((arn,) for arn in found), _cut(look, "ec2", "DescribeInstances", "servers"))


def _identities(look: Look) -> Options:
    found = identity_arns(look.picture)
    if type(found) is Unread:
        return _gap(look, *IAM, "roles and users")
    return Options(tuple((arn,) for arn in found), _cut(look, *IAM, "roles and users"))


def _buckets(look: Look) -> Options:
    """Without the whole list also those that a policy names. Better a few too many than one too few."""
    listed = buckets(look.picture)
    names = set[str]() if type(listed) is Unread else set(listed)
    gaps = _cut(look, "s3", "ListBuckets", "buckets that no policy names")
    if gaps:
        names |= _named_buckets(look)
    return Options(tuple((bucket_arn(look.account, name),) for name in sorted(names)), gaps)


def _named_buckets(look: Look) -> set[str]:
    named = set()
    for (arn,) in look.all("identity").rows:
        who = identity(look.picture, arn)
        for policy in who.policies:
            if type(policy) is Unread:
                continue
            for text in (r for s in policy.statements for r in (*s.resources, *s.not_resources)):
                name = text.partition(":s3:::")[2].partition("/")[0]
                if name and not set(name) & set("*?$"):
                    named.add(name)
    return named


def _gap(look: Look, service: str, operation: str, what: str) -> Options:
    return Options((), (not_read(NotRead(str(look.picture.ask(service, operation)), what)),))


def _cut(look: Look, service: str, operation: str, what: str) -> tuple[Missing, ...]:
    whole = look.picture.complete(service, operation)
    return () if whole else _gap(look, service, operation, f"the whole list of {what}").not_read


_KINDS: Mapping[str, Callable[[Look], Options]] = {
    "server": _servers,
    "identity": _identities,
    "bucket": _buckets,
}
