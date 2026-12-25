"""Writes the shapes of the API for the page: `uv run python tools/make_types.py`.

They are written once, in Python. `npm run types` in web/ calls this and then makes TypeScript from it.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, cast

from pydantic import Field, TypeAdapter

from cloudsentinel.api.app import build_routes
from cloudsentinel.api.context import Context
from cloudsentinel.api.door import Door
from cloudsentinel.collect.progress import Event
from cloudsentinel.settings import Settings

FILE = Path(__file__).resolve().parent.parent / "web" / "src" / "api" / "openapi.json"


def describe() -> str:
    """Nothing is started, and none of the missing parts is touched: only the shapes of the routes are read."""

    def now() -> datetime:
        return datetime.now(UTC)

    missing = cast(Any, None)
    door = Door(8750, now)
    context = Context(missing, missing, missing, door, Settings(), now, missing, Path())
    description = build_routes(context).openapi()
    description["info"] = {"title": "CloudSentinel", "version": "0"}  # or a new version changes this file

    shapes = description["components"]["schemas"]
    event: Any = Annotated[Event, Field(discriminator="kind")]
    events = TypeAdapter(event).json_schema(mode="serialization", ref_template="#/components/schemas/{model}")
    for name, shape in {**events.pop("$defs"), "Event": events}.items():
        for field in shape.get("properties", {}).values():
            if field.get("default", ...) is None:
                del field["default"]  # FastAPI leaves it out too, and Problem is in both
        if shapes.setdefault(name, shape) != shape:
            raise ValueError(f"two different shapes are called {name}")
    return json.dumps(description, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    FILE.write_text(describe(), encoding="utf-8")
