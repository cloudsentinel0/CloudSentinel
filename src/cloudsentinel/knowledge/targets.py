"""What matters in an account, and how a person calls things. Reads targets.yaml once."""

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from cloudsentinel.account.buckets import ARN, bucket_name
from cloudsentinel.account.identities import Identity
from cloudsentinel.answers import NotRead, Unread
from cloudsentinel.collect.asks import TAKEN_OUT
from cloudsentinel.engine.severity import Words
from cloudsentinel.ids import Arn

from .questions import Look

HERE = Path(__file__).parent
EVERYTHING = "every AWS service"
_REGION = re.compile(
    r"(?<![A-Za-z0-9])[a-z]{2}(?:-gov|-iso[a-z]?)?"
    r"-(?:north|south|east|west|central|northeast|northwest|southeast|southwest)-[0-9](?![A-Za-z0-9])"
)
_NUMBER = re.compile(r"(?<![A-Za-z0-9])[0-9]{12}(?![A-Za-z0-9])")


@dataclass(frozen=True, slots=True)
class Targets:
    words: Words
    not_in_a_name: frozenset[str]
    websites: frozenset[int]
    services: Mapping[str, str]
    covered: frozenset[str]


@cache
def targets() -> Targets:
    about: Any = yaml.safe_load((HERE / "targets.yaml").read_text())
    return Targets(
        Words(
            tuple((frozenset(t["names"]), frozenset(t["values"])) for t in about["tags"]),
            about["kinds"],
            {port: use for use, every in about["ports"].items() for port in every},
        ),
        frozenset(about["not_in_a_name"]),
        frozenset(about["websites"]),
        about["services"],
        frozenset(about["covered"]),
    )


@cache
def fingerprint() -> str:
    """Of everything we know about attacks. Another one means that a result may differ for the same account."""
    files = sorted(HERE.rglob("*.yaml"))
    text = b"".join(f.relative_to(HERE).as_posix().encode() + b"\n" + f.read_bytes() for f in files)
    return hashlib.sha256(text).hexdigest()


def tags_of(look: Look, arn: str) -> dict[str, str]:
    """Of a bucket. Not read: then we can't tell, and only its name counts."""
    if ARN not in arn:
        return {}
    found = look.picture.get("s3", "GetBucketTagging", Bucket=bucket_name(arn))
    if type(found) is Unread or found is None:
        return {}
    return {t["Key"]: t["Value"] for t in found["TagSet"] if t["Value"] != TAKEN_OUT}


def plain_names(names: Iterable[str]) -> dict[str, str]:
    """ "acme-customer-records-prod-111122223333-us-east-1" -> "customer records".

    Only if it is still clear which one is meant. Otherwise the name stays as it is.
    """
    every = list(dict.fromkeys(names))
    rest = {name: _split(_NUMBER.sub("", _REGION.sub("", name))) for name in every}
    first = {parts[0] for parts in rest.values() if parts}
    if len(every) > 1 and len(first) == 1:  # the company's name, on everything
        rest = {name: parts[1:] for name, parts in rest.items()}
    left_out = targets().not_in_a_name
    words = {name: " ".join(p for p in parts if p.lower() not in left_out) for name, parts in rest.items()}
    said = list(words.values())
    return {
        name: text if text and said.count(text) == 1 and text != name.replace("-", " ") else name
        for name, text in words.items()
    }


def _split(name: str) -> list[str]:
    return [p for p in re.split(r"[-_./]+", name) if p]


# ---- what a role names, and we don't look at


@dataclass(frozen=True, slots=True)
class Beyond:
    services: tuple[str, ...] = ()  # "SQS", or `EVERYTHING`
    regions: tuple[str, ...] = ()


def beyond(who: Identity) -> Beyond:
    """What its policies allow outside of what we cover. Only as they are written: a Deny may still stop it."""
    about = targets()
    services: set[str] = set()
    regions: set[str] = set()
    for policy in who.policies:
        if type(policy) is Unread:
            continue
        for statement in policy.statements:
            if statement.effect != "Allow":
                continue
            named = {a.partition(":")[0].lower() for a in statement.actions}
            if statement.not_actions or "*" in named:
                services.add(EVERYTHING)
            services |= {about.services.get(s, s) for s in named - about.covered - {"*"}}
            for resource in statement.resources:
                if (arn := Arn.parse(resource)) and re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]", arn.region):
                    regions.add(arn.region)
    if EVERYTHING in services:
        services = {EVERYTHING}
    return Beyond(tuple(sorted(services)), tuple(sorted(regions)))


def readable[T](look: Look, read: Any, otherwise: T) -> T:
    """For what is only shown. A gap in it is told somewhere else."""
    try:
        value: T = read(look)
    except NotRead:
        return otherwise
    return value
