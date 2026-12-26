"""One question to AWS, and what came back."""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Self

GLOBAL = "global"  # the region of replies that are the same everywhere: IAM, Organizations, the bucket list

# Stands in place of a tag or description that held a login. What a rule needs from it is then unknown
TAKEN_OUT = "[a login was taken out]"


class Status(StrEnum):
    OK = "ok"  # complete contents
    NONE = "none"  # AWS says: there is none, for example "this bucket has no policy"
    PARTIAL = "partial"  # some pages came, a later one failed
    DENIED = "denied"
    THROTTLED = "throttled"  # too many calls, also after all retries
    TIMEOUT = "timeout"
    REGION_OFF = "region_off"  # the account hasn't switched this region on
    UNSUPPORTED = "unsupported"  # the service doesn't exist in this region
    FAILED = "failed"  # anything else


WITH_CONTENT = frozenset({Status.OK, Status.PARTIAL})
COMPLETE = frozenset({Status.OK, Status.NONE})  # may prove that something is not there


@dataclass(frozen=True, slots=True)
class Ask:
    """One AWS call with its parameters. Two equal calls are one Ask, however they were written down."""

    service: str
    operation: str
    region: str
    params: tuple[tuple[str, str | tuple[str, ...]], ...] = ()

    @classmethod
    def make(cls, service: str, operation: str, region: str, /, **params: str | Iterable[str]) -> Self:
        return cls(
            service,
            operation,
            region,
            tuple((k, v if isinstance(v, str) else tuple(sorted(v))) for k, v in sorted(params.items())),
        )

    def __str__(self) -> str:
        """ "s3 GetBucketPolicy global Bucket=acme-customers", as proofs name it."""
        params = [f"{k}={v if isinstance(v, str) else ','.join(v)}" for k, v in self.params]
        return " ".join([self.service, self.operation, self.region, *params])


@dataclass(frozen=True, slots=True)
class Reply:
    """What came back. "Not tried" is not a status: it is an Ask without a Reply."""

    ask: Ask
    status: Status
    content: dict[str, Any] | None
    read_at: datetime
    error_code: str | None = None
    error_text: str | None = None
    pages: int = 1
    rows: int | None = None
    took_ms: int = 0

    def __post_init__(self) -> None:
        if (self.content is not None) != (self.status in WITH_CONTENT):
            raise ValueError(
                f"a reply with status {self.status} and content {self.content is not None} can't be"
            )
        if self.read_at.utcoffset() != timedelta(0):
            raise ValueError("times are always UTC, with a time zone")
