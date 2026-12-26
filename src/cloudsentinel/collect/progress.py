"""What the screen hears while a scan runs. Each event has a `kind`, and the page builds itself only from them."""

from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, ConfigDict

from cloudsentinel.errors import Problem

Kind = Literal["network", "server", "load_balancer", "role", "bucket"]  # as in account/first_look.py


class _Event(BaseModel):
    model_config = ConfigDict(frozen=True)


class Started(_Event):
    kind: Literal["started"] = "started"
    scan: str
    account: str
    service: str
    region: str


class Round(_Event):
    kind: Literal["round"] = "round"
    number: int
    calls: int
    why: str


class ReplyCame(_Event):
    kind: Literal["reply"] = "reply"
    call: str  # "s3:GetBucketPolicy"
    about: str  # "policy of acme-customers"
    status: str
    rows: int | None
    ms: int


class SeenThing(_Event):
    id: str
    kind: Kind
    name: str
    of: tuple[str, ...]  # what it belongs to. Always things that are on the map too


class PictureGrew(_Event):
    kind: Literal["picture"] = "picture"
    things: list[SeenThing]
    seen: dict[Kind, int]  # how many there are in all
    more: dict[Kind, int]  # how many belong on the map and don't fit


class Waiting(_Event):
    kind: Literal["waiting"] = "waiting"
    lane: str
    seconds: float


class Settling(_Event):
    kind: Literal["settling"] = "settling"


class Done(_Event):
    """`analysis` is the result to go to. There is none before step 17."""

    kind: Literal["done"] = "done"
    analysis: str | None = None


class StoppedEarly(_Event):
    """By the person, or by a sign-in that ended. Then `problem` says how to go on."""

    kind: Literal["stopped"] = "stopped"
    problem: Problem | None = None
    analysis: str | None = None


class Failed(_Event):
    kind: Literal["failed"] = "failed"
    problem: Problem


Event = Started | Round | ReplyCame | PictureGrew | Waiting | Settling | Done | StoppedEarly | Failed
Progress = Callable[[Event], None]  # may be called from several threads. Appending to a list is enough
