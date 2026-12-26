"""Checks every call in the catalogue against boto3's own descriptions. No network, no AWS account.

    uv run python tools/check_catalogue.py              is every call, parameter, list and paging rule real?
    uv run python tools/check_catalogue.py --accept     after a boto3 update: the new fields were looked at
    uv run python tools/check_catalogue.py --actions F  F: folder with AWS's service reference. Checks permissions

boto3 drops fields that it doesn't know, without a word. So `known_fields.json` holds the fields of every reply we use.
Once a month: update boto3, run this, and look at each new field. It may be a new way in.
"""

import argparse
import json
import re
import sys
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from botocore.exceptions import UnknownServiceError
from botocore.model import OperationNotFoundError
from botocore.session import get_session

from cloudsentinel.collect.catalogue import Call, load
from cloudsentinel.collect.pages import CUT, TOKENS, token_parameter

KNOWN = Path(__file__).with_name("known_fields.json")
# GetX and friends only read. LookupEvents, SearchTransitGatewayRoutes and SimulatePrincipalPolicy too.
READS = re.compile(r"(Describe|Get|List|Lookup|Search|Simulate)[A-Z]")

core = get_session()


def find(shape: Any, path: str) -> Any:
    """ "VpcOriginList.Items" inside a shape, or None."""
    for part in path.split("."):
        if part not in getattr(shape, "members", {}):
            return None
        shape = shape.members[part]
    return shape


def paginator(call: Call) -> dict[str, Any] | None:
    try:
        pages = core.get_component("data_loader").load_service_model(call.service, "paginators-1")
    except Exception:
        return None
    found: dict[str, Any] | None = pages["pagination"].get(call.operation)
    return found


def problems(call: Call) -> Iterator[str]:
    if not READS.match(call.operation):
        yield "its name doesn't say that it only reads"
    try:
        model = core.get_service_model(call.service).operation_model(call.operation)
    except (UnknownServiceError, OperationNotFoundError):
        yield "boto3 doesn't know this call"
        return
    takes = model.input_shape.members if model.input_shape else {}
    needs = set(model.input_shape.required_members) if model.input_shape else set()
    sent = set(call.send) | set(call.takes)
    if odd := sent - set(takes):
        yield f"unknown parameters {sorted(odd)}"
    if left_out := needs - sent:
        yield f"AWS needs {sorted(left_out)}"
    if "IncludeManagedResources" in takes and call.send.get("IncludeManagedResources") is not True:
        yield "without IncludeManagedResources, servers that AWS manages would be missing"
    for rows in call.rows:
        shape = find(model.output_shape, rows)
        if shape is None or shape.type_name != "list":
            yield f"the reply has no list {rows}"
    for one in call.born:
        thing = getattr(find(model.output_shape, one.rows), "member", None)
        for name in (one.name, one.born):
            if find(thing, name) is None:
                yield f"{one.rows} has no field {name}"
    yield from _paging(call, model.output_shape, takes)


def _paging(call: Call, reply: Any, takes: Mapping[str, Any]) -> Iterator[str]:
    pages = paginator(call)
    if call.page == "auto":
        if pages is None:
            yield "boto3 can't page this one, name the token instead"
            return
        keys = pages["result_key"] if isinstance(pages["result_key"], list) else [pages["result_key"]]
        if set(call.rows) != set(keys):  # a list that isn't named would lose its second page
            yield f"boto3 pages through {keys}, we say {list(call.rows)}"
        if call.size:
            limit = pages.get("limit_key")
            most = takes[limit].metadata.get("max") if limit in takes else 0
            if most is not None and call.size > most:
                yield f"at most {most} entries per page, not {call.size}"
        return
    if call.size:
        yield "a size only works with page: auto"
    if call.page in {"all", "one"}:
        if pages:
            yield "it comes in pages, use page: auto"
        elif there := {*TOKENS, *CUT} & set(reply.members if reply else {}):
            yield f"the reply has {sorted(there)}, so it comes in pages"
    elif find(reply, call.page) is None:
        yield f"the reply has no token {call.page}"
    elif token_parameter(call.page) not in takes:
        yield f"the call takes no {token_parameter(call.page)}"
    elif not call.rows:
        yield "only the first page would be kept without 'rows'"


def fields(calls: Mapping[str, Call]) -> dict[str, list[str]]:
    """ "ec2 Instance" -> its fields, for everything that can be in a reply we use."""
    found: dict[str, list[str]] = {}

    def walk(service: str, shape: Any) -> None:
        match shape.type_name:
            case "list":
                walk(service, shape.member)
            case "map":
                walk(service, shape.value)
            case "structure" if f"{service} {shape.name}" not in found:
                found[f"{service} {shape.name}"] = sorted(shape.members)
                for member in shape.members.values():
                    walk(service, member)

    for call in calls.values():
        reply = core.get_service_model(call.service).operation_model(call.operation).output_shape
        if reply:
            walk(call.service, reply)
    return dict(sorted(found.items()))


def new_fields(known: Mapping[str, list[str]], now: Mapping[str, list[str]]) -> list[str]:
    return [
        f"{thing}.{name}"
        for thing, names in now.items()
        for name in names
        if name not in known.get(thing, [])
    ]


def wrong_permissions(calls: Mapping[str, Call], folder: Path) -> list[str]:
    """With AWS's service reference: does every permission exist, and does it only read?"""
    bad = []
    for call in calls.values():
        service, _, action = (call.permission or "").partition(":")
        file = folder / f"{service}.json"
        if not action or not file.exists():
            continue
        actions = {
            a["Name"]: a.get("Annotations", {}).get("Properties", {})
            for a in json.loads(file.read_text())["Actions"]
        }
        if action not in actions:
            bad.append(f"{call.name}: AWS has no permission {call.permission}")
        elif actions[action].get("IsWrite") or actions[action].get("IsPermissionManagement"):
            bad.append(f"{call.name}: {call.permission} does more than read")
    return bad


def main() -> int:
    options = argparse.ArgumentParser()
    options.add_argument("--accept", action="store_true")
    options.add_argument("--actions", type=Path)
    given = options.parse_args()

    calls = load()
    bad = [f"{name}: {text}" for name, call in calls.items() for text in problems(call)]
    if given.actions:
        bad += wrong_permissions(calls, given.actions)
    now = fields(calls)
    if given.accept:
        lines = [f"{json.dumps(thing)}: {json.dumps(names)}" for thing, names in now.items()]
        KNOWN.write_text("{\n" + ",\n".join(lines) + "\n}\n")
    new = new_fields(json.loads(KNOWN.read_text()), now)
    for line in [*bad, *(f"new field: {n}" for n in new)]:
        print(line)
    print(f"{len(calls)} calls, {len(bad)} problems, {len(new)} new fields")
    return 1 if bad or new else 0


if __name__ == "__main__":
    sys.exit(main())
