"""Asks AWS one question and brings back a reply. It never decides anything."""

from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime
from threading import Event, Lock
from typing import Any, Protocol

from botocore.client import BaseClient
from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.aws.problems import ENDED, WRONG_KEY
from cloudsentinel.aws.session import AwsSession
from cloudsentinel.collect.asks import GLOBAL, Ask, Reply, Status
from cloudsentinel.collect.catalogue import Call
from cloudsentinel.collect.catalogue import call as find_call
from cloudsentinel.collect.errors import THROTTLED, Outcome, classify, shorten
from cloudsentinel.collect.lanes import Lanes
from cloudsentinel.collect.pages import Pages, plain, read_pages
from cloudsentinel.collect.redact import Redactor


class AwsReader(Protocol):
    def read(self, ask: Ask, stop: Event) -> Reply:
        """Never raises for something AWS said about the account.

        Raises UserProblem when the sign-in has ended, and Stopped when nothing was read because of `stop`.
        """


class LiveReader:
    def __init__(
        self,
        session: AwsSession,
        lanes: Lanes,
        redactor: Redactor,
        clock: Callable[[], datetime],
        *,
        regions: Mapping[str, bool] | None = None,
        most: int = 200_000,
    ) -> None:
        """`regions`: which ones are on, or None if this sign-in may not know. `most`: rows per call."""
        self._session = session
        self._lanes = lanes
        self._redactor = redactor
        self._clock = clock
        self._regions = regions
        self._most = most
        self._bucket_regions: dict[str, str] = {}
        self._watched: set[int] = set()
        self._lock = Lock()

    def read(self, ask: Ask, stop: Event) -> Reply:
        reply = self._redactor.reply(self._read(ask, stop))
        return replace(reply, error_text=shorten(reply.error_text)) if reply.error_text else reply

    def _read(self, ask: Ask, stop: Event) -> Reply:
        call = find_call(ask.service, ask.operation)
        region = self._region(call, ask, stop)
        start = self._clock()  # the moment before: what AWS changes while we read isn't surely in the reply
        outcome: Outcome | None = None
        pages: Pages | None = None
        try:
            client = self._client(call, region)
            pages = self._pages(client, call, ask, region, stop)
            if pages.error:
                outcome = self._classify(pages.error, call, region)
        except (BotoCoreError, ClientError) as error:
            outcome = self._classify(error, call, region)

        took = round((self._clock() - start).total_seconds() * 1000)
        if pages is None:
            assert outcome is not None  # noqa: S101
            return Reply(ask, outcome.status, None, start, outcome.code, outcome.text, took_ms=took)
        self._remember_buckets(call, pages.content)
        return Reply(
            ask,
            Status.PARTIAL if pages.why_cut else Status.OK,
            plain(pages.content),
            start,
            outcome.code if outcome else None,
            f"{pages.why_cut}: {outcome.text}" if outcome else pages.why_cut,
            pages.count,
            pages.rows,
            took,
        )

    def _pages(self, client: BaseClient, call: Call, ask: Ask, region: str, stop: Event) -> Pages:
        lane = self._lanes.name(call)
        params = {**call.send, **{k: v if isinstance(v, str) else list(v) for k, v in ask.params}}

        def turn() -> None:
            self._lanes.wait(lane, region, stop)

        with self._lanes.place(lane, region, stop):
            return read_pages(client, call, params, most=self._most, stop=stop, turn=turn)

    def _client(self, call: Call, region: str) -> BaseClient:
        client = self._session.client(call.service, region)
        with self._lock:
            if id(client) not in self._watched:
                # boto3 tries again by itself and tells nobody. So we listen to every single answer.
                client.meta.events.register("response-received", self._listen(call.service, region))
                self._watched.add(id(client))
        return client

    def _listen(self, service: str, region: str) -> Callable[..., None]:
        def hear(parsed_response: Any = None, context: Any = None, event_name: str = "", **_: Any) -> None:
            code = (parsed_response or {}).get("Error", {}).get("Code")
            operation = event_name.rsplit(".", 1)[-1]
            if code in THROTTLED:
                self._lanes.slow_down(self._lanes.name(find_call(service, operation)), region)
            if code in ENDED | WRONG_KEY and (context or {}).get("retries", {}).get("attempt", 1) > 1:
                # One more try is right: boto3 may have got a new sign-in. Seven more only keep the person waiting.
                raise ClientError(parsed_response, operation)

        return hear

    def _classify(self, error: Exception, call: Call, region: str) -> Outcome:
        now = self._clock()
        return classify(
            error,
            call,
            region_on=True if region == self._session.home() else (self._regions or {}).get(region),
            in_region=self._session.offers(call.service, region),
            signing_in=lambda e: self._session.problem(e, now, first=False),
        )

    # ---- where?

    def _region(self, call: Call, ask: Ask, stop: Event) -> str:
        if call.where == "item" and call.service == "s3":
            return self._bucket_region(str(dict(ask.params)["Bucket"]), stop)
        return self._session.home(call.service) if ask.region == GLOBAL else ask.region

    def _bucket_region(self, bucket: str, stop: Event) -> str:
        if bucket not in self._bucket_regions:
            where = self.read(find_call("s3", "GetBucketLocation").ask(GLOBAL, Bucket=bucket), stop)
            if where.content is None:
                return self._session.home()  # then the call itself says what is wrong
            self._bucket_regions[bucket] = old_name(where.content.get("LocationConstraint"))
        return self._bucket_regions[bucket]

    def _remember_buckets(self, call: Call, content: Mapping[str, Any]) -> None:
        if call.name == "s3:ListBuckets":
            self._bucket_regions |= {
                b["Name"]: b["BucketRegion"] for b in content.get("Buckets", []) if b.get("BucketRegion")
            }


def old_name(location: str | None) -> str:
    """GetBucketLocation is older than most regions: nothing means us-east-1, and "EU" is Ireland."""
    return {None: "us-east-1", "": "us-east-1", "EU": "eu-west-1"}.get(location, location or "us-east-1")
