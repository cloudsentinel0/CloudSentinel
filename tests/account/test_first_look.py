"""What the scan tells the page about the things it saw. The rest of `first_look.py` is tested with whole scans."""

from typing import get_args

from cloudsentinel.account.first_look import SeenKind
from cloudsentinel.collect.progress import SeenThing


def test_the_page_knows_every_kind_of_thing() -> None:
    """The list stands in two files, because `account` may not import the events. A kind too many would end a scan."""
    assert get_args(SeenThing.model_fields["kind"].annotation) == get_args(SeenKind)
