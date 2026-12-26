"""Something is missing: the answer stays the same or becomes "unknown". It never turns around."""

import pytest
from network_cases import BUILT, CASES, ask, net, world

from cloudsentinel.answers import Unread, Value

TABLES = [
    *("enis", "subnets", "vpcs", "route_tables", "nacls", "security_groups", "internet_gateways"),
    *("bpa", "bpa_exclusions", "load_balancers", "target_groups", "databases"),
]
DUE = [c for c in CASES if c["step"] <= BUILT]


@pytest.mark.parametrize("table", TABLES)
def test_a_list_we_could_not_read(table: str) -> None:
    for c in DUE:
        whole = ask(net(world(*c["change"])), c["ask"])[1].value
        got = ask(net(world(*c["change"], ["unread", table])), c["ask"])[1].value
        assert got in (whole, Value.UNKNOWN), c["id"]


@pytest.mark.parametrize("table", [t for t in TABLES if t not in ("bpa", "databases")])
def test_one_record_is_on_a_page_that_did_not_come(table: str) -> None:
    for c in DUE:
        whole = ask(net(world(*c["change"])), c["ask"])[1].value
        records = world(*c["change"])[table]
        if type(records) is Unread:
            continue
        for record in range(len(records)) if type(records) is list else list(records):
            made = world(*c["change"], ["remove", f"{table}/{record}"])
            got = ask(net(made, cut={table: "the call"}), c["ask"])[1].value
            assert got in (whole, Value.UNKNOWN), (c["id"], record)
