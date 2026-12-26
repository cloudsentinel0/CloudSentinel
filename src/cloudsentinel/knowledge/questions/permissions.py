"""Who may do what?"""

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import replace

from cloudsentinel.account.buckets import (
    bucket_name,
    for_strangers,
    is_ours,
    key_name,
    policy_of,
    region_of,
)
from cloudsentinel.account.identities import Identity, identity
from cloudsentinel.account.keys import aws_key, find_key, grants, key_policies
from cloudsentinel.account.limits import limits
from cloudsentinel.account.servers import Server, servers, short
from cloudsentinel.answers import ALL, ANY, Answer, Proof, Unread, Value, guarded, no, unknown, yes
from cloudsentinel.engine.rules import Open, Options
from cloudsentinel.iam.calls import Key, checks, may
from cloudsentinel.iam.decide import Policies, about
from cloudsentinel.iam.document import Policy
from cloudsentinel.iam.match import like
from cloudsentinel.iam.request import ANONYMOUS, Caller, Place, Request
from cloudsentinel.ids import split_account_id

from .base import Look, question

# The service in front of an action -> the kind of thing it works on
THING_OF: Mapping[str, str] = {"s3": "bucket"}
WORDS: Mapping[str, str] = {"s3:GetObject": "read files in"}  # for the screen
PLAIN = "any-file"  # stands for a file that no rule names
# A login works anywhere. Where it is used only matters to some conditions
ANYWHERE = (Place.ELSEWHERE, Place.OWN_NETWORK)
ON_A_SERVER = (*ANYWHERE, Place.SERVER, Place.ENDPOINT)


@question("can", "identity", "action", "thing", say="{0} may {1} {2}")
class Can:
    """X may make this call, with every check that AWS makes for it."""

    @staticmethod
    def find(look: Look, args: Open) -> Options:
        who, action, thing = args
        assert action is not None  # noqa: S101 - every step writes it down
        people = Options(((who,),)) if who else look.all("identity")
        things = Options(((thing,),)) if thing else look.all(kind_of(action))
        rows = tuple((x, action, t) for (x,) in people.rows for (t,) in things.rows)
        return Options(rows, (*people.not_read, *things.not_read))

    @staticmethod
    def check(look: Look, who: str, action: str, thing: str) -> Answer:
        one = identity(look.picture, who)
        places = ON_A_SERVER if _on_a_server(look, one) else ANYWHERE
        return _on_files(look, _caller(look, one), one, action, thing, places)


def kind_of(action: str) -> str:
    return THING_OF[action.partition(":")[0]]


def anyone(look: Look, action: str, thing: str) -> Answer:
    """Without signing in."""
    return _on_files(look, ANONYMOUS, None, action, thing, ANYWHERE)


# ---- files in a bucket


def _on_files(
    look: Look, caller: Caller, who: Identity | None, action: str, bucket: str, places: Iterable[Place]
) -> Answer:
    """We never list files. So we ask about made-up ones: one for each pattern in the policies, and a plain one."""
    name = bucket_name(bucket)
    ours = is_ours(look.picture, name)
    if ours is False:
        ask = str(look.picture.ask("s3", "ListBuckets"))
        return no(Proof(f"{name} isn't in this account's list of buckets", ask, "/Buckets"))
    asked = _Asked(look, who, name)
    if who and asked.nothing_could_allow(action, bucket):
        return no(Proof(f"no identity-based policy allows the {action} action", "", ""))
    files = {
        file: _best(asked.may(Request(caller, action, f"{bucket}/{file}", asked.owner, p)) for p in places)
        for file in _files(asked.written(), bucket)
    }
    plain = files[PLAIN]
    answer = plain if plain.value is Value.ALLOWED else _best(files.values())
    if answer.value is Value.ALLOWED and plain.value is not Value.ALLOWED:
        parts = ", ".join(file for file, a in files.items() if a.value is Value.ALLOWED)
        answer = yes(*answer.because, Proof(f"only part of the bucket: {parts}", "", ""))
    return answer


def _files(policies: Iterable[Policy], bucket: str) -> list[str]:
    """ "reports/*" gives "reports/x". A Deny counts too, or "everything but secret/*" would look like everything."""
    found = [PLAIN]
    for policy in policies:
        for text in (r for s in policy.statements for r in (*s.resources, *s.not_resources)):
            where, slash, file = text.partition("/")
            if slash and like(re.sub(r"\$\{[^}]*\}", "*", where), bucket):
                found.append(re.sub(r"\$\{[^}]*\}|[*?]", "x", file) or "x")
    return list(dict.fromkeys(found))


class _Asked:
    """All policies around one identity and one bucket."""

    def __init__(self, look: Look, who: Identity | None, bucket: str) -> None:
        self.look, self.who, self.bucket = look, who, bucket
        self.picture, self.account = look.picture, look.account
        self.owner = split_account_id(look.account)[1]
        self.limits = limits(look.picture, look.account)
        self.policy = policy_of(look.picture, bucket)

    def written(self) -> Iterator[Policy]:
        """Those that could name a part of the bucket."""
        own = (*self.who.policies, self.who.boundary) if self.who else ()
        rest = () if type(self.policy) is Unread else self.policy
        for policy in (*own, *rest):
            if type(policy) is not Unread and policy is not None:
                yield policy

    def nothing_could_allow(self, action: str, thing: str) -> bool:
        """A sure no without the whole sum. With 1,000 roles and 300 buckets nearly every pair is one.

        Only what we read counts, and only the beginning of a name, up to its first star or variable.
        """
        who = self.who
        if who is None or type(self.policy) is Unread or self.policy:
            return False
        named = self.picture.once(("may name", who.arn, action), lambda: _beginnings(who, action))
        inside = f"{thing}/"
        return named is not None and not any(n.startswith(inside) or inside.startswith(n) for n in named)

    def may(self, q: Request) -> Answer:
        q = replace(q, extra=self.who.carried if self.who else {})
        file = may((q,), self.about)
        if file.value is Value.DENIED or (file.value is Value.UNKNOWN and all(m.blind for m in file.missing)):
            return file  # the key can't change that, so nobody has to read it
        return ALL(file, _still_a_maybe(guarded(self.with_key, q)))

    def with_key(self, q: Request) -> Answer:
        written = key_name(self.picture, self.bucket)
        if written is None:
            return yes()
        region = region_of(self.picture, self.bucket)
        key = (
            find_key(self.picture, written, self.account, region)
            if written
            else aws_key(self.account, region, "s3")
        )
        on_key = [
            replace(c, extra={**c.extra, **(self.who.carried if self.who else {})})
            for c in checks(q, key=key)[1:]
        ]
        answer = may(tuple(on_key), lambda c: self.about_key(c, key))
        if answer.value is not Value.DENIED:
            return answer
        return unknown(
            f"the encryption of the single files in {self.bucket}",
            "new files get a key that the attacker can't use. Older ones, or files saved with another key, may be open",
            settle_by="look at the encryption of the files that matter",
        )

    def about(self, q: Request) -> Policies:
        outside = q.caller.account != q.owner
        listing = not q.action.lower().startswith("s3:getobject")
        return replace(
            self.around(q),
            resource=self.policy,
            bucket=for_strangers(self.picture, self.bucket, self.account, listing=listing)
            if outside
            else None,
        )

    def about_key(self, q: Request, key: Key) -> Policies:
        return replace(
            self.around(q), resource=key_policies(self.picture, key), grants=grants(self.picture, key)
        )

    def around(self, q: Request) -> Policies:
        """What counts for every thing: the caller's own policies, and the organization's limits."""
        ways = str(self.picture.ask("ec2", "DescribeVpcEndpoints"))
        theirs = Unread("", "the limits of the other account")
        return Policies(
            identity=self.who.policies if self.who else (),
            boundary=self.who.boundary if self.who else None,
            scps=self.limits.scps,
            rcps=self.limits.rcps if q.owner == self.owner else theirs,
            endpoint=Unread(ways, "policy of the VPC endpoint") if q.place is Place.ENDPOINT else None,
        )


def _beginnings(who: Identity, action: str) -> frozenset[str] | None:
    """How the names begin that the Allow statements of its own policies are about. None: we can't tell."""
    found = set()
    for policy in who.policies:
        if type(policy) is Unread:
            return None
        for s in policy.statements:
            if s.effect != "Allow" or not about(s, action):
                continue
            if s.odd or not s.resources:  # NotResource names what is left out
                return None
            found |= {re.split(r"[*?$]", r, maxsplit=1)[0] for r in s.resources}
    return frozenset(found)


def _still_a_maybe(key: Answer) -> Answer:
    """The bucket already says yes. So a key we can't look at makes a possible path, and no lost trail."""
    return replace(key, missing=tuple(replace(m, blind=False) for m in key.missing))


def _best(answers: Iterable[Answer]) -> Answer:
    """One way is enough. Among several maybes the one with the fewest gaps, because settling those is enough too."""
    every = tuple(answers)
    found = ANY(*every)
    if found.value is not Value.UNKNOWN:
        return next((a for a in every if a.value is Value.ALLOWED), found)
    maybe = [a for a in every if a.value is Value.UNKNOWN]
    return min(maybe, key=lambda a: (all(m.blind for m in a.missing), len(a.missing)))


# ---- who asks


def _caller(look: Look, one: Identity) -> Caller:
    return look.picture.once(("caller", one.arn), lambda: _as_caller(look, one))


def _as_caller(look: Look, one: Identity) -> Caller:
    around = limits(look.picture, look.account)
    where = _on_a_server(look, one)
    return Caller(
        arn=one.arn,
        kind=one.kind,
        account=split_account_id(look.account)[1],
        session_arn=_session(one.arn, short(where[0])) if len(where) == 1 else None,
        id=one.id,
        tags=one.tags,
        org=around.org,
        service_linked=one.service_linked,
        management=around.management,
    )


def _session(role: str, name: str) -> str:
    """AWS names the session of a server's role after the server."""
    head, _, rest = role.partition(":role/")
    return f"{head.replace(':iam:', ':sts:')}:assumed-role/{rest.rpartition('/')[2]}/{name}"


def _on_a_server(look: Look, one: Identity) -> list[str]:
    """The servers that carry this role."""
    return look.picture.once(("carriers", one.arn), lambda: _carriers(look, one))


def _carriers(look: Look, one: Identity) -> list[str]:
    found = servers(look.picture, look.account)
    if type(found) is Unread or not one.profiles:
        return []
    carried = look.picture.once(("servers by profile",), lambda: _by_profile(found.values()))
    here = {arn for profile in one.profiles for arn in carried.get(profile, ())}
    return [arn for arn in found if arn in here] if len(here) > 1 else [*here]


def _by_profile(found: Iterable[Server]) -> dict[str, list[str]]:
    by: dict[str, list[str]] = {}
    for one in found:
        if one.profile:
            by.setdefault(one.profile, []).append(one.arn)
    return by
