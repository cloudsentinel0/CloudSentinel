"""Who are we? The first question of every scan."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.aws.session import AwsSession
from cloudsentinel.errors import UserProblem
from cloudsentinel.ids import Arn, account_id


@dataclass(frozen=True, slots=True)
class Caller:
    account: str  # "aws:111122223333"
    partition: str
    arn: str
    kind: Literal["user", "role", "federated"]
    name: str  # "CloudSentinelRead"

    @property
    def hint(self) -> str | None:
        """Its name only suggests what it may do. We never need more than reading, so this is no reason to stop."""
        if any(word in self.name.lower() for word in ("admin", "poweruser", "fullaccess")):
            return (
                "This sign-in can probably do much more than read."
                " CloudSentinel only sends calls that read, but a read-only role is safer."
            )
        return None


def who_am_i(session: AwsSession, now: datetime) -> Caller:
    try:
        sts: Any = session.client(
            "sts", session.home()
        )  # inside, because an ended sign-in can already show here
        arn = sts.get_caller_identity()["Arn"]
    except (BotoCoreError, ClientError) as error:
        if problem := session.problem(error, now):
            raise problem from error
        raise
    return read_arn(arn)


def read_arn(text: str) -> Caller:
    arn = Arn.parse(text)
    if arn is None:
        raise ValueError(f"AWS calls us {text}, which is not an ARN")
    if arn.resource == "root":
        raise UserProblem(
            "root_user",
            "This is the root user, which can do everything in the account.",
            "Please use a read-only role. 'Set up read access' shows how to make one.",
        )
    account = account_id(arn.partition, arn.account)
    kind, _, rest = arn.resource.partition("/")
    match kind:
        case "user":
            return Caller(account, arn.partition, text, "user", rest.rsplit("/", 1)[-1])  # the rest is a path
        case "assumed-role":
            return Caller(account, arn.partition, text, "role", rest.split("/")[0])  # then the session's name
        case "federated-user":
            return Caller(account, arn.partition, text, "federated", rest)
    raise ValueError(f"AWS calls us {text}, and we don't know that kind")
