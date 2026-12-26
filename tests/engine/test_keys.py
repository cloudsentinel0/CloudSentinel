"""Names of paths that stay the same from scan to scan."""

import pytest
from results import finish
from variants import (
    EVERYBODY,
    LOGS,
    SECOND,
    allow,
    both,
    files,
    lab,
    may,
    open_ports,
    port,
    replaced,
    second_server,
    tagged,
)

from cloudsentinel.engine.group import groups
from cloudsentinel.engine.keys import finding_key

GROUP = {"aws:autoscaling:groupName": "acme-web"}


def through(found: object) -> dict[str, tuple[str, str]]:
    """Title -> (path_key, variant_key), for the paths through a server."""
    return {p.title: (p.path_key, p.variant_key) for p in found.paths if p.through_server}  # type: ignore[attr-defined]


@pytest.mark.row(109)
def test_a_group_replaces_its_server() -> None:
    before = finish(lab(tagged(**GROUP)))
    after = finish(lab(lambda a: (tagged(**GROUP)(a), replaced(a))))
    assert before.servers[0].thing.id != after.servers[0].thing.id
    assert [k for k, _ in through(before).values()] == [k for k, _ in through(after).values()]
    assert [v for _, v in through(before).values()] != [v for _, v in through(after).values()]


def test_a_new_server_without_a_group_is_another_path() -> None:
    assert through(finish()) != through(finish(lab(replaced)))
    old, new = ({k for k, _ in through(f).values()} for f in (finish(), finish(lab(replaced))))
    assert not old & new


def test_closing_one_port_of_three_is_the_same_path() -> None:
    assert through(finish()) == through(finish(lab(open_ports(port(8080, EVERYBODY)))))


def test_every_path_has_a_name_of_its_own() -> None:
    found = finish(lab(second_server()))
    assert len(found.paths) == 5
    assert len({p.variant_key for p in found.paths}) == len({p.path_key for p in found.paths}) == 5
    assert len({p.pair_key for p in found.paths}) == 2  # two buckets, from the internet
    assert finding_key("a", "bc") != finding_key("ab", "c")


def test_two_servers_of_one_group_are_one_path_with_two_variants() -> None:
    found = finish(lab(lambda a: (tagged(**GROUP)(a), second_server(**GROUP)(a))))
    ours = [p for p in found.paths if p.through_server]
    assert (len(ours), len({p.path_key for p in ours}), len({p.variant_key for p in ours})) == (4, 2, 4)
    assert {p.through_server for p in ours} == {s.thing.id for s in found.servers} >= {SECOND}
    assert [g.title for g in groups(found.paths)] == [
        "Through 2 servers of the group acme-web to customer records",
        "Through 2 servers of the group acme-web to payments backups",
    ]


def test_a_path_is_in_one_row_only() -> None:
    """Two servers and three buckets fit both ways of folding."""
    third = may(allow("s3:GetObject", files(LOGS)))
    found = finish(lab(both(second_server(), third)))
    rows = groups(found.paths)
    assert [len(g.paths) for g in rows] == [2, 2, 2]
    every = [key for g in rows for key in g.paths]
    assert len(every) == len(set(every))
    alone = groups(finish(lab(third)).paths)
    assert [(g.title, len(g.paths)) for g in alone] == [("Through the server to 3 buckets", 3)]
