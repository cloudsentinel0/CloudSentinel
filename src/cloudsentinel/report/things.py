"""Things as the screen shows them. The engine only knows them as text."""

from collections.abc import Mapping
from functools import cached_property

from cloudsentinel.account.buckets import ARN, bucket_name
from cloudsentinel.account.servers import servers, short
from cloudsentinel.answers import Unread
from cloudsentinel.collect.asks import TAKEN_OUT
from cloudsentinel.engine.result import Kind, Thing
from cloudsentinel.ids import Arn, split_account_id, stable_server_id
from cloudsentinel.knowledge.questions import Look
from cloudsentinel.knowledge.questions.base import ANYONE, INTERNET
from cloudsentinel.knowledge.questions.permissions import WORDS
from cloudsentinel.knowledge.targets import plain_names

OUTSIDE = {
    INTERNET: (Kind.INTERNET, "the internet"),
    ANYONE: (Kind.ANYONE, "anyone with an AWS account"),
}
_KINDS: Mapping[tuple[str, str], Kind] = {
    ("ec2", "instance"): Kind.SERVER,
    ("ec2", "security-group"): Kind.SECURITY_GROUP,
    ("iam", "role"): Kind.ROLE,
    ("iam", "user"): Kind.USER,
}


class Things:
    def __init__(self, look: Look) -> None:
        self._look = look
        self._made: dict[str, Thing] = {}

    def __call__(self, name: str) -> Thing:
        """`name`: what stands in a fact. Mostly an ARN."""
        if name not in self._made:
            self._made[name] = self._thing(name)
        return self._made[name]

    def _thing(self, name: str) -> Thing:
        if name in OUTSIDE:
            kind, says = OUTSIDE[name]
            return Thing(id=name, kind=kind, name=says, account="", region=None, stable_id=name)
        if name == self._look.account:
            number = split_account_id(name)[1]
            return Thing(id=name, kind=Kind.ACCOUNT, name=number, account=name, region=None, stable_id=name)
        arn = Arn.parse(name)
        if arn is None:
            raise ValueError(f"we don't know what {name} is")
        kind = Kind.BUCKET if arn.service == "s3" else _KINDS[arn.service, arn.resource.partition("/")[0]]
        says, stable = short(name), name
        if kind is Kind.SERVER:
            tags = self._tags(name)
            says, stable = tags.get("Name") or says, stable_server_id(arn, tags)
        return Thing(
            id=name,
            kind=kind,
            name=says,
            account=self._look.account,
            region=arn.region or None,
            stable_id=stable,
        )

    def _tags(self, arn: str) -> dict[str, str]:
        found = servers(self._look.picture, self._look.account)
        if type(found) is Unread or arn not in found:
            return {}
        return {t["Key"]: t["Value"] for t in found[arn].record.get("Tags", []) if t["Value"] != TAKEN_OUT}

    def stable(self, name: str) -> str:
        return self(name).stable_id

    def plain(self, name: str) -> str:
        """ "customer records", when that is clear. Else the whole name."""
        return self._plain.get(name) or self(name).name

    @cached_property
    def _plain(self) -> dict[str, str]:
        names = {bucket_name(arn): arn for (arn,) in self._look.all("bucket").rows if ARN in arn}
        return {names[name]: text for name, text in plain_names(names).items()}

    def shown(self, word: str) -> str:
        """One word of a question or a step, for a sentence."""
        return WORDS.get(word) or (self(word).name if word in OUTSIDE or word.startswith("arn:") else word)

    @cached_property
    def one_server(self) -> bool:
        """Then "the server" says it all."""
        return len(self._look.all("server").rows) == 1
