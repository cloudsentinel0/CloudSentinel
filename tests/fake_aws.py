"""Answers for real boto3 clients, one after the other. boto3's own parsing and trying again stay in place."""

import io
import json
from collections.abc import Iterator
from datetime import datetime, timedelta
from threading import Event
from typing import Any

from botocore.awsrequest import AWSResponse

from cloudsentinel.aws.session import AwsSession


class _Raw(io.BytesIO):
    def stream(self, **_: Any) -> Iterator[bytes]:
        yield self.read()


class FakeAws:
    """`say(...)` adds an answer. What was sent stands in `sent` as (host, body or address)."""

    def __init__(self) -> None:
        self.answers: list[AWSResponse | Exception] = []
        self.sent: list[tuple[str, str]] = []

    def say(self, body: str | dict[str, Any], status: int = 200, **headers: str) -> None:
        text = json.dumps(body) if isinstance(body, dict) else body
        raw: Any = _Raw(text.encode())
        self.answers.append(AWSResponse("https://aws", status, headers, raw))

    def fail(self, error: Exception) -> None:
        self.answers.append(error)

    def ec2_error(self, code: str, text: str = "", status: int = 400) -> None:
        error = f"<Errors><Error><Code>{code}</Code><Message>{text}</Message></Error></Errors>"
        self.say(f"<Response>{error}<RequestID>1</RequestID></Response>", status)

    def s3_error(self, code: str, text: str = "", status: int = 400) -> None:
        self.say(f"<Error><Code>{code}</Code><Message>{text}</Message></Error>", status)

    def vpcs(self, *names: str, more: str | None = None) -> None:
        items = "".join(f"<item><vpcId>{n}</vpcId></item>" for n in names)
        token = f"<nextToken>{more}</nextToken>" if more else ""
        self.say(f"<DescribeVpcsResponse><vpcSet>{items}</vpcSet>{token}</DescribeVpcsResponse>")

    def answer(self, request: Any, **_: Any) -> AWSResponse:
        body = request.body.decode() if isinstance(request.body, bytes) else str(request.body or "")
        self.sent.append((request.url.split("/")[2], f"{request.url} {body}"))
        if not self.answers:
            raise AssertionError(f"one call more than expected: {request.url}")
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def listen(self, session: AwsSession, *clients: tuple[str, str]) -> None:
        for service, region in clients:
            session.client(service, region).meta.events.register("before-send", self.answer)


class FakeTime:
    """A clock and a stop button. Waiting moves the clock, and takes no time."""

    def __init__(self, start: datetime) -> None:
        self.start = start
        self.seconds = 0.0
        self.stop = _Stop(self)

    def now(self) -> datetime:
        return self.start + timedelta(seconds=self.seconds)

    def monotonic(self) -> float:
        return self.seconds


class _Stop(Event):
    def __init__(self, time: FakeTime) -> None:
        super().__init__()
        self.time = time
        self.waits: list[float] = []

    def wait(self, timeout: float | None = None) -> bool:
        if not self.is_set():
            self.waits.append(timeout or 0)
            self.time.seconds += timeout or 0
        return self.is_set()
