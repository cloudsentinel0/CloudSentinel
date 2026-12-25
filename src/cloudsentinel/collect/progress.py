"""What the screen hears while a scan runs. Each event has a `kind`, and the page builds itself only from them."""

from collections.abc import Callable
from typing import Literal

from pydantic import BaseModel, ConfigDict

from cloudsentinel.errors import UserProblem

MOST_THINGS = 60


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
    about: str  # "policy of acme-customers"
    status: str
    rows: int | None
    ms: int


class SeenThing(_Event):
    id: str
    kind: str
    name: str
    of: str | None


class PictureGrew(_Event):
    kind: Literal["picture"] = "picture"
    things: list[SeenThing]
    more: int  # how many there are besides


class Waiting(_Event):
    kind: Literal["waiting"] = "waiting"
    lane: str
    seconds: float


class Settling(_Event):
    kind: Literal["settling"] = "settling"


class Problem(_Event):
    code: str
    what: str
    do: str
    command: str | None

    @classmethod
    def of(cls, problem: UserProblem) -> "Problem":
        return cls(code=problem.code, what=problem.what, do=problem.do, command=problem.command)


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
    problem: Problem | None = None  # None: a bug on our side


Event = Started | Round | ReplyCame | PictureGrew | Waiting | Settling | Done | StoppedEarly | Failed
Progress = Callable[[Event], None]  # may be called from several threads. Appending to a list is enough
