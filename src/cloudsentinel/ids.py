"""Names of things in AWS: ARNs, account IDs, and names that survive a replacement."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Self

_PARTITION = re.compile(r"aws(-[a-z]+)*")
_NUMBER = re.compile(r"[0-9]{12}")


@dataclass(frozen=True, slots=True)
class Arn:
    """arn:partition:service:region:account:resource. Region and account are often empty, for buckets always."""

    partition: str
    service: str
    region: str
    account: str
    resource: str

    @classmethod
    def parse(cls, text: str) -> Self | None:
        """None if it isn't an ARN. Patterns with stars are fine: "arn:aws:s3:::acme-*"."""
        parts = text.split(":", 5)
        return cls(*parts[1:]) if len(parts) == 6 and parts[0] == "arn" else None

    def __str__(self) -> str:
        return f"arn:{self.partition}:{self.service}:{self.region}:{self.account}:{self.resource}"


def account_id(partition: str, number: str) -> str:
    """ "aws:111122223333". The partition is part of it, because China and GovCloud count on their own."""
    if not _PARTITION.fullmatch(partition) or not _NUMBER.fullmatch(number):
        raise ValueError("an account ID needs a partition and a number with 12 digits")
    return f"{partition}:{number}"


def split_account_id(account: str) -> tuple[str, str]:
    """ "aws:111122223333" -> ("aws", "111122223333")."""
    partition, _, number = account.partition(":")
    account_id(partition, number)
    return partition, number


def stable_server_id(server: Arn, tags: Mapping[str, str]) -> str:
    """The same for a server and the one that replaces it: its Auto Scaling group, else its template, else itself.

    AWS sets these two tags. Nobody else can, because the beginning "aws:" is reserved.
    """
    home = f"{account_id(server.partition, server.account)}/{server.region}"
    if group := tags.get("aws:autoscaling:groupName"):
        return f"{home}/server-group/{group}"
    if template := tags.get("aws:ec2launchtemplate:id"):
        return f"{home}/template/{template}"
    return str(server)
