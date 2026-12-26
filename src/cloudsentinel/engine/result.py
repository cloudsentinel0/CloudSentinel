"""The shape of one finished result. The database, the API, the screens, the export and the tests all use this one."""

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict


class Kind(StrEnum):
    INTERNET = "internet"  # where an attacker starts
    ANYONE = "anyone"
    OUTSIDER = "outsider"
    SERVER = "server"
    ROLE = "role"
    USER = "user"
    USER_GROUP = "user_group"
    POLICY = "policy"
    ACCESS_KEY = "access_key"
    LOGIN = "login"
    ACCOUNT = "account"
    BUCKET = "bucket"
    SECRET = "secret"  # noqa: S105 - a kind of thing, no secret
    PARAMETER = "parameter"
    DATABASE = "database"
    TABLE = "table"
    DISK = "disk"
    SNAPSHOT = "snapshot"
    IMAGE = "image"
    KEY = "key"
    FUNCTION = "function"
    TEMPLATE = "template"
    SERVER_GROUP = "server_group"  # an Auto Scaling group
    STACK = "stack"
    CLUSTER = "cluster"
    SERVICE = "service"  # one of AWS's own
    SECURITY_GROUP = "security_group"  # these three are never on a path, only in fixes and findings
    NETWORK = "network"
    LOAD_BALANCER = "load_balancer"


Level = Literal["critical", "high", "medium", "low"]
State = Literal["path", "possible", "open", "closed", "quiet"]
Change = Literal["first", "new", "same", "changed", "came_back", "newly_visible", "rule_change"]
MarkKind = Literal["important", "not_important", "accepted", "i_fixed_it", "website", "audit_log"]


class _Shape(BaseModel):
    # What has a default is always there in a reply, so the page needn't ask
    model_config = ConfigDict(frozen=True, json_schema_serialization_defaults_required=True)


class Thing(_Shape):
    id: str  # the ARN where AWS has one
    kind: Kind
    name: str
    account: str
    region: str | None
    stable_id: str  # survives a replacement


class Proof(_Shape):
    text: str
    ask: str
    pointer: str
    reply_id: int | None
    read_at: datetime | None


class Missing(_Shape):
    what: str
    cause: str
    scope: Literal["step", "account"]
    settle_by: str


class Check(_Shape):
    question: str
    say: str
    answer: Literal["allowed", "unknown", "denied"]
    proofs: list[Proof]
    missing: list[Missing]


class Step(_Shape):
    rule: str
    say: str
    source: Thing
    target: Thing
    gives: str
    things: dict[str, Thing]  # every variable of the rule, filled in
    checks: list[Check]
    assumes: str | None
    changes: bool
    destructive: bool
    learn_more: list[str]


class Severity(_Shape):
    level: Level
    likelihood: str
    impact: str
    reasons: list[str]


class Accepted(_Shape):
    """The person said yes to it. `holds` is False when its evidence changed since then: it counts again."""

    on: datetime
    note: str
    holds: bool
    say: str


class Path(_Shape):
    variant_key: str
    path_key: str
    pair_key: str
    title: str
    start: Thing
    target: Thing
    status: Literal["confirmed", "possible"]
    severity: Severity
    steps: list[Step]
    assumptions: list[str]  # AWS can never show these
    unknowns: list[Missing]  # we couldn't read these
    also: list[Thing]  # what else this gives, for an administrator
    through_server: str | None  # None: "Also found, not through a server"
    fixes: list[str]
    oldest_fact: datetime | None
    change: Change
    accepted: Accepted | None

    @property
    def counts(self) -> bool:
        return self.accepted is None or not self.accepted.holds


class PortView(_Shape):
    ports: str
    sources: str


class DoorView(_Shape):
    kind: str
    address: str
    ports: list[PortView]
    maybe: list[PortView]
    answer: Literal["allowed", "unknown", "denied"]
    shut_by: str | None
    checks: list[Check]


class Behind(_Shape):
    thing: Thing
    how: str
    important: bool


class ServerView(_Shape):
    thing: Thing
    state: State
    title: str
    say: str
    running: bool
    doors: list[DoorView]
    role: Thing | None
    behind: list[Behind]
    paths: list[str]  # path_keys
    findings: list[str]
    next: str


class BucketView(_Shape):
    thing: Thing
    state: State
    title: str
    say: str
    who: list[Behind]
    paths: list[str]
    findings: list[str]
    next: str


class IdentityView(_Shape):
    thing: Thing
    state: State
    title: str
    say: str
    ways_in: list[Check]
    reaches: list[Behind]
    paths: list[str]
    findings: list[str]
    next: str


class Finding(_Shape):
    key: str
    kind: str
    thing: Thing
    title: str
    say: str
    severity: Severity
    checks: list[Check]
    fixes: list[str]
    change: Change
    accepted: Accepted | None

    @property
    def counts(self) -> bool:
        return self.accepted is None or not self.accepted.holds


class OpenEnd(_Shape):
    where: str
    cause: str
    permission: str | None


class Notice(_Shape):
    kind: str
    text: str
    settle_by: str


class CallLine(_Shape):
    group: str
    say: str
    answered: int
    missed: int


class Gap(_Shape):
    what: str
    refused: bool  # False: no answer, or only half of one
    count: int  # how many settings of this kind
    cause: str
    permission: str | None  # what to add, when that helps
    means: str = ""  # what it does to the result. Empty until there is one


class Coverage(_Shape):
    calls: list[CallLine]
    not_read: list[Gap]
    missing_permissions: list[str]
    regions_not_looked: list[str] = []  # these two only with a result
    services_not_covered: list[str] = []


class GonePath(_Shape):
    path_key: str
    title: str
    why: Literal["changed", "rule_change"]
    say: str
    proofs: list[Proof]


class Comparison(_Shape):
    before: str | None
    new: list[str]
    gone: list[GonePath]
    changed: list[str]
    not_checked: list[str]


class MarkView(_Shape):
    """Shown, so that it can be taken back."""

    subject: str
    kind: MarkKind
    name: str
    note: str
    created_at: datetime


class Versions(_Shape):
    app: str
    engine: str
    rules: str  # fingerprint of all knowledge files
    settings: str


class Result(_Shape):
    schema_version: int = 1  # not "schema": pydantic uses that name itself
    account: str
    region: str
    service: str
    scan_id: str
    as_of: datetime
    complete: bool  # False: stopped early, the sign-in ended, or the round limit was hit
    notices: list[Notice]
    servers: list[ServerView]
    paths: list[Path]
    findings: list[Finding]
    open_ends: list[OpenEnd]
    buckets: list[BucketView] = []  # from step 28 on
    identities: list[IdentityView] = []  # from step 29 on
    marks: list[MarkView]
    comparison: Comparison | None
    coverage: Coverage
    versions: Versions
