"""The app with a saved account behind it."""

from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scans import Ticking
from served import Served

from cloudsentinel.store.db import Store


@pytest.fixture
def pages(tmp_path: Path) -> Path:
    """A built page, as small as it can be."""
    folder = tmp_path / "web_dist"
    (folder / "assets").mkdir(parents=True)
    (folder / "index.html").write_text("<!doctype html><title>CloudSentinel</title>")
    (folder / "assets" / "app-1a2b.js").write_text("console.log(1)")
    return folder


@pytest.fixture
def served(store: Store, now: datetime, pages: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Served]:
    monkeypatch.setattr("cloudsentinel.scan.LET_IT_SETTLE", 0)
    app = Served(store, Ticking(now), pages)
    yield app
    app.close()


@pytest.fixture
def client(served: Served) -> TestClient:
    return served.connected()
