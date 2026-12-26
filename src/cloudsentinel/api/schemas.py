"""Shapes that only the API uses. The page's types are made from them."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field, JsonValue

from cloudsentinel.engine.result import (
    Accepted,
    BucketView,
    Change,
    Comparison,
    Finding,
    IdentityView,
    Level,
    MarkKind,
    MarkView,
    Notice,
    OpenEnd,
    Path,
    ServerView,
    State,
    Thing,
)
from cloudsentinel.errors import Problem

Service = Literal["ec2", "s3", "iam"]
SERVICES: tuple[Service, ...] = ("ec2", "s3", "iam")
RegionName = Annotated[str, Field(pattern=r"^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$", max_length=30)]
ProfileName = Annotated[str, Field(max_length=200)]  # "" stands for the keys that are set in the terminal


class CodeIn(BaseModel):
    code: Annotated[str, Field(max_length=200)]


class ProfileLine(BaseModel):
    name: str
    kind: Literal["login", "sso", "keys", "role", "process", "environment"]
    region: str | None


class CheckIn(BaseModel):
    profile: ProfileName
    region: RegionName


class ScanIn(CheckIn):
    service: Service


class ScanLine(BaseModel):
    id: str
    account: str
    service: str
    region: str
    status: Literal["running", "done", "partial", "stopped", "failed", "interrupted"]
    started_at: datetime
    ended_at: datetime | None
    rounds: int
    calls: dict[str, int]
    paths: int | None  # None until there is a result
    problem: Problem | None


class ScannedRegion(BaseModel):
    region: str
    last_scan: ScanLine


class AccountLine(BaseModel):
    id: str
    number: str
    name: str | None  # the sign-in it was last scanned with
    regions: list[ScannedRegion]


class RegionLine(BaseModel):
    name: str
    on: bool


class ServiceLine(BaseModel):
    id: Service
    ready: bool


class CheckOut(BaseModel):
    account: str
    number: str
    name: str
    who: str  # "role/CloudSentinelRead"
    kind: Literal["user", "role", "federated"]
    hint: str | None  # when the sign-in can probably do much more than read
    region: str
    regions: list[RegionLine] | None  # None: this sign-in may not list them
    services: list[ServiceLine]
    last_scan: ScanLine | None


# ---- a result, in short


class ServerLine(BaseModel):
    id: str  # "i-0a1b2c3d4e5f60001", for the address of its page
    thing: Thing
    running: bool
    state: State
    title: str
    say: str
    paths: list[str]  # path_keys
    findings: list[str]
    next: str


class PathLine(BaseModel):
    path_key: str
    variant_key: str
    title: str
    start: Thing
    target: Thing
    status: Literal["confirmed", "possible"]
    severity: Level
    steps: int
    assumptions: int
    through_server: str | None  # as in ServerLine.id
    change: Change
    accepted: Accepted | None


class GroupLine(BaseModel):
    """Paths that are alike and become one row. It opens."""

    title: str
    paths: list[str]  # variant_keys


class ResultView(BaseModel):
    """`Result` with servers and paths in short, so that it stays small with thousands of them."""

    account: str
    region: str
    service: str
    scan_id: str
    as_of: datetime
    complete: bool
    notices: list[Notice]
    servers: list[ServerLine]
    paths: list[PathLine]
    groups: list[GroupLine]
    buckets: list[BucketView]
    identities: list[IdentityView]
    findings: list[Finding]
    open_ends: list[OpenEnd]
    marks: list[MarkView]
    comparison: Comparison | None


class ServerPage(BaseModel):
    region: str
    as_of: datetime
    server: ServerView
    paths: list[Path]
    findings: list[Finding]


class PathSeen(BaseModel):
    """One scan that saw it."""

    scan: str
    region: str
    as_of: datetime
    status: Literal["confirmed", "possible"]
    severity: Level


class PathPage(BaseModel):
    path_key: str
    region: str
    as_of: datetime
    paths: list[Path]  # the same way with other evidence is one page
    gone: str | None  # a saved link still says what happened
    marks: list[MarkView]
    history: list[PathSeen]


class ReplyPiece(BaseModel):
    """The place in a saved reply that one proof is about. Logins were taken out before it was saved."""

    id: int
    ask: str
    status: str
    read_at: datetime
    pointer: str
    found: JsonValue
    too_long: bool


class MarkIn(BaseModel):
    """What it was said about is worked out here. The page can't say what the evidence was."""

    subject: Annotated[str, Field(min_length=1, max_length=2_048)]
    kind: MarkKind
    note: Annotated[str, Field(max_length=2_000)] = ""


class MarkOut(BaseModel):
    result_changed: bool
