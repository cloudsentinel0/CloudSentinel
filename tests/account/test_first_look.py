"""What the scan tells the page about the things it saw. The rest of `first_look.py` is tested with whole scans."""

from random import Random
from typing import get_args

from cloudsentinel.account.first_look import MOST, Seen, SeenKind, for_the_map
from cloudsentinel.collect.progress import SeenThing


def test_the_page_knows_every_kind_of_thing() -> None:
    """The list stands in two files, because `account` may not import the events. A kind too many would end a scan."""
    assert get_args(SeenThing.model_fields["kind"].annotation) == get_args(SeenKind)


def servers(n: int) -> list[Seen]:
    return [Seen(f"i-{i}", "server", f"i-{i}", ("vpc",)) for i in range(n)]


def role(name: str, *of: str) -> Seen:
    return Seen(name, "role", name, of)


def bucket(name: str, *of: str) -> Seen:
    return Seen(name, "bucket", name, of)


def names(*things: Seen) -> list[str]:
    return [t.name for t in for_the_map(list(things)).things]


def test_what_leads_far_is_shown_and_nothing_jumps() -> None:
    """The last server leads to data, the one before it has a role. Both are there, in AWS's order."""
    all_ = [*servers(20), role("empty", "i-18"), role("reads", "i-19"), bucket("data", "reads")]
    assert names(*all_) == ["i-0", "i-1", "i-2", "i-3", "i-18", "i-19", "empty", "reads", "data"]


def test_data_counts_more_than_a_role() -> None:
    """Every server has a role, and only the last one leads to data. That is the one nobody may miss."""
    roles = [role(f"r{n}", f"i-{n}") for n in range(9)]
    assert names(*servers(9), *roles, bucket("data", "r8"))[-3:] == ["r4", "r8", "data"]


def test_only_what_belongs_to_a_server() -> None:
    found = for_the_map([*servers(1), role("r", "i-0"), bucket("in", "r"), bucket("alone")])
    assert [t.name for t in found.things] == ["i-0", "r", "in"]
    assert found.seen == {"server": 1, "role": 1, "bucket": 2}
    assert found.more == {}  # the other bucket isn't hidden, it just has no line


def test_every_line_has_both_ends_and_every_number_is_right() -> None:
    for seed in range(300):
        dice = Random(seed)
        some = servers(dice.randint(0, 12))
        roles = [
            role(f"r{n}", *(s.id for s in some if dice.random() < 0.2)) for n in range(dice.randint(0, 12))
        ]
        buckets = [
            bucket(f"b{n}", *(r.id for r in roles if dice.random() < 0.2)) for n in range(dice.randint(0, 12))
        ]
        found = for_the_map([*some, *roles, *buckets])
        shown = {t.id: t for t in found.things}
        for thing in found.things:
            assert set(thing.of) <= shown.keys()
            assert bool(thing.of) == (thing.kind != "server")
        belong = {"server": some, "role": [r for r in roles if r.of], "bucket": [b for b in buckets if b.of]}
        for kind, there in belong.items():
            here = [t for t in found.things if t.kind == kind]
            assert len(here) <= MOST
            assert len(here) + found.more.get(kind, 0) == len(there)  # type: ignore[call-overload]
