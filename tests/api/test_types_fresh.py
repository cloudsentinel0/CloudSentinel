"""The page's types are made from ours. Whoever changes a shape must make them again."""

import json

from make_types import FILE, describe


def test_the_description_is_fresh() -> None:
    assert FILE.read_text(encoding="utf-8") == describe(), "run `npm run types` in web/"


def test_the_page_knows_every_error_and_event() -> None:
    description = json.loads(describe())
    shapes = description["components"]["schemas"]
    kinds = {"started", "round", "reply", "picture", "waiting", "settling", "done", "stopped", "failed"}
    assert set(shapes["Event"]["discriminator"]["mapping"]) == kinds
    assert "HTTPValidationError" not in shapes  # FastAPI's own error shape. Ours is the only one
    for path, methods in description["paths"].items():
        for method, route in methods.items():
            (error,) = route["responses"]["default"][
                "content"
            ].values()  # the live events have a type of their own
            assert error["schema"] == {"$ref": "#/components/schemas/Problem"}, (method, path)
