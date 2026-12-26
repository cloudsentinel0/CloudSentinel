"""Whole scans without AWS: `from scans import Lab, ...`. Every scan here reads from a saved account."""

import copy
import json
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from threading import Event
from typing import Any

from fake_aws import FakeTime

from cloudsentinel.account.picture import Picture
from cloudsentinel.answers import NotRead
from cloudsentinel.aws.caller import Caller
from cloudsentinel.collect.asks import GLOBAL, Ask, Reply, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.collect.progress import Event as Told
from cloudsentinel.collect.reader import AwsReader
from cloudsentinel.collect.replay import ReplayReader
from cloudsentinel.report.notices import HowItEnded
from cloudsentinel.scan import Look, run_scan
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store
from cloudsentinel.store.replies import Known, newest, tried

ACCOUNT = "aws:111122223333"
WHO = Ask.make("sts", "GetCallerIdentity", "us-east-1")
IAM = Ask.make("iam", "GetAccountAuthorizationDetails", GLOBAL)
BUCKETS = Ask.make("s3", "ListBuckets", GLOBAL)
GROUPS = Ask.make("ec2", "DescribeSecurityGroups", "us-east-1")
SERVERS = Ask.make("ec2", "DescribeInstances", "us-east-1")


class Ticking(FakeTime):
    """Real calls never happen in the same millisecond. Here each look at the clock takes one."""

    def __init__(self, start: datetime) -> None:
        super().__init__(start)
        self._lock = threading.Lock()

    def now(self) -> datetime:
        with self._lock:
            self.seconds += 0.001
            return super().now()


class Changing(ReplayReader):
    """An account that changes while we read. `later`: what comes back the second time, the third, ..."""

    def __init__(
        self, replies: Iterable[Reply], clock: Callable[[], datetime], later: dict[Ask, list[Reply]]
    ) -> None:
        super().__init__(replies, clock=clock)
        self._later = {ask: list(come) for ask, come in later.items()}
        self._at = clock

    def read(self, ask: Ask, stop: Event) -> Reply:
        again = ask in self.asked
        reply = super().read(ask, stop)
        if again and self._later.get(ask):
            self._replies[ask] = self._later[ask].pop(0)
            return replace(self._replies[ask], read_at=self._at())
        return reply


@dataclass
class Scanned:
    id: str
    told: list[Told]
    asked: list[Ask]
    row: dict[str, Any]  # its line in the database

    @property
    def problem(self) -> str | None:
        """The code of what went wrong."""
        return code_of(self.row)

    @property
    def kinds(self) -> list[str]:
        return [event.kind for event in self.told]


@dataclass
class Lab:
    store: Store
    time: Ticking
    told: list[Told] = field(default_factory=list)

    def scan(
        self,
        source: list[Reply] | AwsReader,
        *,
        region: str = "us-east-1",
        account: str = ACCOUNT,
        settings: Settings | None = None,
        **more: Any,
    ) -> Scanned:
        reader = ReplayReader(source, clock=self.time.now) if isinstance(source, list) else source
        before = len(getattr(reader, "asked", []))
        self.told = []
        number = account.split(":")[1]
        scan = run_scan(
            self.store,
            reader,
            **{
                "caller": Caller(account, "aws", f"arn:aws:iam::{number}:user/auditor", "user", "auditor"),
                "service": "ec2",
                "region": region,
                "settings": settings or Settings(),
                "progress": self.told.append,
                "stop": self.time.stop,
                "clock": self.time.now,
                "think": no_rules,
                "conclude": no_result,
                **more,
            },
        )
        return Scanned(scan, self.told, getattr(reader, "asked", [])[before:], self.row(scan))

    def row(self, scan: str) -> dict[str, Any]:
        with self.store.read() as db:
            return dict(db.execute("SELECT * FROM scan WHERE id = ?", (scan,)).fetchone())

    def last(self) -> dict[str, Any]:
        with self.store.read() as db:
            return dict(db.execute("SELECT * FROM scan ORDER BY rowid DESC LIMIT 1").fetchone())

    def tried(self, scan: str) -> set[Ask]:
        return tried(self.store, scan)

    def known(self, region: str = "us-east-1", account: str = ACCOUNT) -> dict[Ask, Known]:
        return newest(self.store, account, region)


def code_of(row: dict[str, Any]) -> str | None:
    return json.loads(row["error"])["code"] if row["error"] else None


def moved(replies: Iterable[Reply], region: str) -> list[Reply]:
    """The same account, seen from another region."""
    return [r if r.ask.region == GLOBAL else replace(r, ask=replace(r.ask, region=region)) for r in replies]


def changed(replies: Iterable[Reply], ask: Ask, change: Callable[[dict[str, Any]], object]) -> Reply:
    """A copy of one reply with something different in it."""
    old = next(r for r in replies if r.ask == ask)
    content = copy.deepcopy(old.content)
    assert content is not None
    change(content)
    return replace(old, content=content)


def refused(ask: Ask, status: Status = Status.DENIED, code: str = "AccessDenied") -> Reply:
    return Reply(ask, status, None, datetime.fromisoformat("2026-01-15T12:00:00+00:00"), code, "no")


def no_rules(_: Picture[Known]) -> Look:
    """Nobody asks for more than the first list."""
    return Look()


def no_result(scan: str, ended: HowItEnded) -> None:
    """For tests that are only about reading."""


def about_buckets(picture: Picture[Known]) -> Look:
    """Stands in for the rules: the policy of every bucket, then the switch of each bucket that has a policy."""
    for bucket in readable(lambda: list(picture.rows("s3", "ListBuckets"))) or []:
        name = bucket["Name"]
        if readable(lambda name=name: picture.get("s3", "GetBucketPolicy", Bucket=name)["Policy"]):
            picture.get("s3", "GetPublicAccessBlock", Bucket=name)
    return Look(picture.wanted)


def readable(look: Callable[[], Any]) -> Any:
    try:
        return look()
    except (NotRead, TypeError):  # not read, or there is none
        return None


def policy(bucket: str) -> Ask:
    return call("s3", "GetBucketPolicy").ask("us-east-1", Bucket=bucket)
