"""An open store, and a way to save whole scans into it."""

from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from play_aws import Came, reply

from cloudsentinel.collect.asks import Ask
from cloudsentinel.store.db import Store, open_store
from cloudsentinel.store.replies import end_scan, save_reply, start_scan

Scan = Callable[..., str]


@pytest.fixture
def store(data_folder: Path, now: datetime) -> Iterator[Store]:
    opened = open_store(data_folder, now)
    yield opened
    opened.close()


@pytest.fixture
def scan(store: Store) -> Scan:
    """scan(at, {ask: what came back}) saves one whole scan. `end=None` leaves it running."""

    def run(
        at: datetime,
        came: dict[Ask, Came],
        *,
        account: str = "aws:111122223333",
        service: str = "ec2",
        region: str = "us-east-1",
        name: str | None = None,
        end: Any = "done",
    ) -> str:
        scan_id = start_scan(
            store,
            account=account,
            service=service,
            region=region,
            caller_arn="arn",
            redactor_version=1,
            now=at,
            name=name,
        )
        for ask, what in came.items():
            save_reply(store, scan_id, reply(ask, what, at))
        if end:
            end_scan(store, scan_id, end, now=at, rounds=1)
        return scan_id

    return run
