"""Who refused a call, and what helps. In a file of its own, because it needs nothing of the AWS library."""

import re
from typing import Literal

from cloudsentinel.collect.asks import Status
from cloudsentinel.collect.catalogue import Call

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
        Status.PARTIAL: "Only some of it came. The next scan tries again.",
        Status.THROTTLED: "AWS asked us to slow down. The next scan tries again.",
        Status.TIMEOUT: "AWS didn't answer in time. The next scan tries again.",
        Status.REGION_OFF: "This region is switched off for your account, so we can't see into it.",
        Status.UNSUPPORTED: "AWS doesn't offer this service in this region.",
    }.get(status)
