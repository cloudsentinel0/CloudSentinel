"""What an AWS error means for us. "Refused", "there is none" and "no connection" are three different things."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from botocore import exceptions as boto
from botocore.exceptions import ClientError

from cloudsentinel.aws.problems import WRONG_KEY
from cloudsentinel.collect.asks import Status
from cloudsentinel.collect.catalogue import Call
from cloudsentinel.errors import UserProblem

THROTTLED = {
    "Throttling",
    "ThrottlingException",
    "ThrottledException",
    "RequestThrottledException",
    "RequestThrottled",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "BandwidthLimitExceeded",
    "SlowDown",
    "PriorRequestNotComplete",
    "EC2ThrottledException",
    "ProvisionedThroughputExceededException",
    "LimitExceededException",
}
DENIED = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "AuthorizationError",
    "UnauthorizedException",
    "Forbidden",
}
LONGEST = 600  # characters of an error text that we keep


@dataclass(frozen=True, slots=True)
class Outcome:
    status: Status
    code: str
    text: str


def classify(
    error: Exception,
    call: Call,
    *,
    region_on: bool | None,
    in_region: bool,
    signing_in: Callable[[Exception], UserProblem | None],
) -> Outcome:
    """`region_on`: None if nobody could tell us. `in_region`: does boto3 know this service there?

    Raises the UserProblem when the sign-in has ended. That is never the answer to a question about the account.
    """
    if isinstance(error, ClientError):
        code = str(error.response.get("Error", {}).get("Code", ""))
        text = readable(str(error.response.get("Error", {}).get("Message", "")))
        number = int(error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0))
        return Outcome(_status(error, code, number, call, region_on, signing_in), code, text)

    code, text = type(error).__name__, str(error)
    if isinstance(error, boto.EndpointConnectionError) and not in_region:
        # Both together: no such address, and boto3 doesn't know the service here. Its list alone has gaps.
        return Outcome(Status.UNSUPPORTED, code, text)
    if isinstance(error, boto.EndpointProviderError | boto.UnknownEndpointError):
        return Outcome(Status.UNSUPPORTED, code, text)
    if isinstance(error, boto.ConnectionError | boto.HTTPClientError):
        return Outcome(Status.TIMEOUT, code, text)
    if problem := signing_in(error):
        raise problem from error
    return Outcome(Status.FAILED, code, text)


def _status(
    error: ClientError,
    code: str,
    number: int,
    call: Call,
    region_on: bool | None,
    signing_in: Callable[[Exception], UserProblem | None],
) -> Status:
    if code in call.none:
        return Status.NONE
    if code == "OptInRequired" or (code in WRONG_KEY and region_on is False):
        return Status.REGION_OFF
    if code in WRONG_KEY and region_on is None:
        return Status.FAILED  # the key, or the region? We can't tell, so we don't say "refused"
    if problem := signing_in(error):
        raise problem from error
    if code in THROTTLED or number == 429:
        return Status.THROTTLED
    if code in DENIED or number == 403:
        return Status.DENIED
    return Status.TIMEOUT if number >= 500 else Status.FAILED


def readable(text: str) -> str:
    """EC2 adds a very long coded message to a refusal. Nobody can read it."""
    return re.sub(r"\s*Encoded authorization failure message:.*", "", text, flags=re.S)


def shorten(text: str) -> str:
    """Only after logins are taken out: half a login would not be recognised any more."""
    return text if len(text) <= LONGEST else text[: LONGEST - 1] + "…"


Refuser = Literal["organization", "boundary", "session", "network"]
_REFUSERS: list[tuple[str, Refuser]] = [
    (r"(service|resource) control polic", "organization"),
    (r"permissions boundar", "boundary"),
    (r"session polic", "session"),
    (r"VPC endpoint polic", "network"),
]


def refused_by(text: str | None) -> Refuser | None:
    """Who said no, when AWS tells. None: AWS didn't say, or it is simply missing in the role."""
    return next((who for words, who in _REFUSERS if re.search(words, text or "", re.I)), None)


def advice(status: Status, text: str | None, call: Call) -> str | None:
    """One sentence for the list of calls: what helps?"""
    if status is Status.DENIED:
        match refused_by(text):
            case "organization":
                return "A rule of your organization blocks this. Adding a permission won't help."
            case "boundary":
                return f"The permissions boundary of your sign-in doesn't allow {call.permission}."
            case "session":
                return f"Your sign-in was limited when it was made, and doesn't include {call.permission}."
            case "network":
                return "The private connection to AWS that you use doesn't let this through."
        return f"Add the permission {call.permission} to your sign-in."
    return {
        Status.THROTTLED: "AWS asked us to slow down. The next scan tries again.",
        Status.TIMEOUT: "AWS didn't answer in time. The next scan tries again.",
        Status.REGION_OFF: "This region is switched off for your account, so we can't see into it.",
        Status.UNSUPPORTED: "AWS doesn't offer this service in this region.",
    }.get(status)
