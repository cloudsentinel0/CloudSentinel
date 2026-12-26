"""AWS's own meaning of "public" for a bucket policy. One public statement is enough for the whole policy.

It decides what the switch RestrictPublicBuckets does, so we need their meaning here, not ours.
"""

import ipaddress
from collections.abc import Iterable
from typing import Any

from cloudsentinel.answers import ANY, Answer, Unread, guarded, no, unknown, yes

from .document import Condition, Policy, Statement

# A statement for everybody isn't public if one of these is tied to a fixed value
_TIES = {
    *("aws:sourceip", "aws:sourcearn", "aws:sourcevpc", "aws:sourcevpce", "aws:sourceowner"),
    *("aws:sourceaccount", "aws:userid", "aws:principalarn", "aws:principalaccount", "aws:principalorgid"),
    *("s3:dataaccesspointarn", "s3:dataaccesspointaccount"),
}
_TYING = {"StringEquals", "StringLike", "ArnEquals", "ArnLike", "IpAddress"}
_BROAD_V4, _BROAD_V6 = 8, 32


def is_public_policy(policies: Iterable[Policy | Unread]) -> Answer:
    return ANY(*(guarded(_is_public, p) for p in policies))


def _is_public(policy: Any) -> Answer:
    return ANY(*(is_public(s) for s in policy.statements))


def is_public(statement: Statement) -> Answer:
    if statement.effect != "Allow":
        return no()
    if statement.odd:
        return unknown(f"statement {statement.number}", statement.odd)
    everyone = statement.principals is not None and statement.principals.everyone
    if not everyone and statement.not_principals is None:
        return no()
    maybe = False
    for c in statement.conditions:
        if c.key.lower() not in _TIES:
            continue
        if c.operator in _TYING and not c.of_set and not c.if_exists:
            if all(_fixed(c, value) for value in c.values):
                return no()
        else:
            maybe = True
    if maybe:
        return unknown(
            f"statement {statement.number}", "AWS doesn't say whether this condition makes it public"
        )
    return yes()


def _fixed(c: Condition, value: str) -> bool:
    if c.operator == "IpAddress":
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return False
        return net.prefixlen >= (_BROAD_V4 if net.version == 4 else _BROAD_V6)
    if c.key.lower() == "s3:dataaccesspointarn":  # here a star is fine in the name, not in the account
        parts = value.split(":")
        return len(parts) > 5 and parts[4].isdecimal()
    return not set(value) & {"*", "?"} and "${" not in value
