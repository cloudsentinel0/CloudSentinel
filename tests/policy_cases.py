"""The 139 cases of docs/redesign/research/02-iam-decisions.md, put into the product's own shapes."""

import json
from pathlib import Path
from typing import Any

from cloudsentinel.answers import Answer, Unread
from cloudsentinel.iam.decide import Level, Policies, decide
from cloudsentinel.iam.document import Policy, parse
from cloudsentinel.iam.request import ABSENT, ANONYMOUS, CHOSEN, Caller, Request, Unclear

CASES: list[dict[str, Any]] = json.loads((Path(__file__).parent / "iam" / "cases.json").read_text())
UNREADABLE = "unreadable"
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
        management=facts.get("principal_account_is_management", False),
        service_linked="/aws-service-role/" in arn,
    )


def owner(resource: str, facts: dict[str, Any]) -> str:
    named = resource.split(":")[4] if resource.count(":") >= 5 else ""
    return named or facts.get("bucket", {}).get("account") or MINE


def policies(case: dict[str, Any]) -> Policies:
    given, asked, facts = case["policies"], case["request"], case.get("facts", {})
    later = ["vpce"] if given.get("vpce") else []
    if asked.get("also_requires"):
        later.append("the other checks of this call")
    if "bucket" in facts:
        later.append("the rules for buckets")
    if asked["action"].startswith(("sqs:", "kms:")) and MINE not in asked["principal"] + asked["resource"]:
        later.append("other accounts")
    if asked["action"].startswith(("sqs:", "kms:")) and THEIRS in asked["principal"] + asked["resource"]:
        later.append("other accounts")
    return Policies(
        identity=one_kind(given, "identity", identity=True),
        boundary=boundary(given.get("boundary")),
        session=one_kind(given, "session"),
        resource=of_thing(given.get("resource", []), asked["resource"]),
        scps=levels(given.get("scp"), asked["principal"].split(":")[4] if ":" in asked["principal"] else ""),
        rcps=levels(given.get("rcp"), owner(asked["resource"], facts)),
        other_limits=tuple(later),
        other_ways=("grants",) if given.get("grants") else (),
    )


def one_kind(given: dict[str, Any], name: str, *, identity: bool = False) -> tuple[Policy, ...] | Unread:
    found = given.get(name) or []
    return Unread(name, name) if found == UNREADABLE else documents(found, name, identity=identity)


def boundary(given: Any) -> Policy | Unread | None:
    if given == UNREADABLE:
        return Unread("boundary", "the boundary")
    return parse(given, "boundary", "iam", identity=True) if given else None


def of_thing(given: Any, thing: str) -> tuple[Policy, ...] | Unread:
    if given == UNREADABLE:
        return Unread("policy", "the thing's policy")
    is_s3 = thing.startswith("arn:aws:s3:")
    mine = [
        g for g in given if g["attached_to"] == thing or (is_s3 and thing.startswith(g["attached_to"] + "/"))
    ]
    return tuple(parse(g["document"], g.get("name", "policy of the thing"), g["attached_to"]) for g in mine)


def levels(given: Any, account: str) -> tuple[Level, ...] | Unread | None:
    if given == UNREADABLE:
        return Unread("organizations", "organization limits")
    mine = [g for g in given or [] if g["account"] == account]
    return tuple(Level(g["level"], documents(g["documents"], g["level"])) for g in mine) or None


def documents(raw: list[dict[str, Any]], name: str, *, identity: bool = False) -> tuple[Policy, ...]:
    return tuple(parse(d, f"{name} {i}", "iam", f"/{i}", identity=identity) for i, d in enumerate(raw, 1))
