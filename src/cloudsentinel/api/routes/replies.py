"""The piece of a saved reply behind one proof."""

import json
from typing import Annotated, Any

from fastapi import APIRouter, Path, Query

from cloudsentinel.api.context import Context
from cloudsentinel.api.runner import not_found
from cloudsentinel.api.schemas import ReplyPiece
from cloudsentinel.store.replies import saved_reply

MOST = 200_000  # characters. More would only freeze the page


def inside(context: Context) -> APIRouter:
    routes = APIRouter()

    @routes.get("/replies/{reply}")
    def piece(
        reply: Annotated[int, Path(ge=1, le=2**63 - 1)],
        pointer: Annotated[str, Query(max_length=2_000)] = "",
    ) -> ReplyPiece:
        found = saved_reply(context.store, reply)
        if found is None:
            raise not_found()
        try:
            there = look_up(found.content, pointer)
        except (LookupError, ValueError) as error:
            raise not_found() from error
        too_long = len(json.dumps(there, ensure_ascii=False)) > MOST
        return ReplyPiece(
            id=reply,
            ask=str(found.ask),
            status=found.status,
            read_at=found.read_at,
            pointer=pointer,
            found=None if too_long else there,
            too_long=too_long,
        )

    return routes


def look_up(content: Any, pointer: str) -> Any:
    """A JSON pointer (RFC 6901). It may go on inside a text that is JSON itself, as in a bucket's policy.

    Raises LookupError or ValueError if there is no such place.
    """
    if pointer and not pointer.startswith("/"):
        raise ValueError("a pointer begins with a slash")
    place = content
    for part in pointer.split("/")[1:]:
        name = part.replace("~1", "/").replace("~0", "~")
        if type(place) is str:
            place = json.loads(place)
        if type(place) is list:
            if not (name.isascii() and name.isdigit()):
                raise LookupError(name)
            place = place[int(name)]
        elif type(place) is dict:
            place = place[name]
        else:
            raise LookupError(name)
    return place
