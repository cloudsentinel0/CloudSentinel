"""The 139 cases of docs/redesign/research/02-iam-decisions.md, put into the product's own shapes."""

import json
from pathlib import Path
from typing import Any

from cloudsentinel.answers import Answer
from cloudsentinel.iam.decide import Policies, decide
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.request import ABSENT, ANONYMOUS, CHOSEN, Caller, Request, Unclear

CASES: list[dict[str, Any]] = json.loads((Path(__file__).parent / "iam" / "cases.json").read_text())
MINE, THEIRS = "111122223333", "444455556666"


def answer(case: dict[str, Any]) -> Answer:
    return decide(request(case), policies(case))


def request(case: dict[str, Any]) -> Request:
    asked, facts = case["request"], case.get("facts", {})
    picked = set(facts.get("caller_chosen", ()))
    # In the cases, null means "the call doesn't carry it". A key that isn't listed isn't known
    extra: dict[str, object] = {
        key: CHOSEN if key in picked else ABSENT if value is None else value
        for key, value in asked["context"].items()
    }
    return Request(
        caller=caller(asked["principal"], asked.get("session_name"), facts),
        action=asked["action"],
        resource=asked["resource"],
        owner=owner(asked["resource"], facts),
        extra=extra,
    )


def caller(arn: str, session: str | None, facts: dict[str, Any]) -> Caller:
    if arn == "anonymous":
        return ANONYMOUS
    account, name = arn.split(":")[4], arn.rpartition("/")[2]
    return Caller(
        arn=arn,
        kind="role" if ":role/" in arn else "user",
        account=account,
        session_arn=f"arn:aws:sts::{account}:assumed-role/{name}/{session}" if session else None,
        id=facts.get("role_id"),
        org=Unclear("the case doesn't say"),
        service_linked="/aws-service-role/" in arn,
    )


def owner(resource: str, facts: dict[str, Any]) -> str:
    named = resource.split(":")[4] if resource.count(":") >= 5 else ""
    return named or facts.get("bucket", {}).get("account") or MINE


def policies(case: dict[str, Any]) -> Policies:
    given = case["policies"]
    limits = [k for k in ("boundary", "session", "scp", "rcp", "vpce") if given.get(k)]
    ways = [k for k in ("resource", "grants") if given.get(k)]
    if case["request"].get("also_requires"):
        limits.append("the other checks of this call")
    if "bucket" in case.get("facts", {}):
        limits.append("the rules for buckets")
    if case["request"]["principal"] == "anonymous" or THEIRS in str(case["request"]):
        limits.append("other accounts")
    own = documents(given.get("identity", []), "own policy")
    return Policies(identity=own, other_limits=tuple(limits), other_ways=tuple(ways))


def documents(raw: list[dict[str, Any]], name: str, *, identity: bool = True) -> tuple[Policy, ...]:
    return tuple(parse(d, f"{name} {i}", "iam", f"/{i}", identity=identity) for i, d in enumerate(raw, 1))
