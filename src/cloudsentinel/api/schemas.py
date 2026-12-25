"""Shapes that only the API uses. The page's types are made from them."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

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
