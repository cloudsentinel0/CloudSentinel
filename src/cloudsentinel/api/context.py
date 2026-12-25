"""What the routes work with."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cloudsentinel.api.door import Door
from cloudsentinel.api.log import Log
from cloudsentinel.api.runner import Aws, Runner
from cloudsentinel.settings import Settings
from cloudsentinel.store.db import Store


@dataclass(frozen=True, slots=True)
class Context:
    store: Store
    aws: Aws
    runner: Runner
    door: Door
    settings: Settings
    clock: Callable[[], datetime]
    log: Log
    pages: Path  # the built page. May be missing
