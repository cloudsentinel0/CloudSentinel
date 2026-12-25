"""Address sets against Python's own library, and the words for how many can come in."""

import ipaddress
import random
from itertools import pairwise

import pytest

from cloudsentinel.network.addresses import (
    EMPTY,
    INTERNET,
    INTERNET4,
    INTERNET6,
    Ranges,
    cidr,
    crowd,
    describe,
    intersect,
    size,
    subtract,
    text,
    union,
)

Net = ipaddress.IPv4Network | ipaddress.IPv6Network


def random_nets(rng: random.Random) -> list[Net]:
    """Up to six networks, crowded into a small corner so that they often touch, overlap or repeat."""
    nets: list[Net] = []
    for _ in range(rng.randrange(7)):
        if rng.random() < 0.6:
            nets.append(
                ipaddress.ip_network((0x0A000000 + rng.randrange(256), rng.randint(24, 32)), strict=False)
            )
        else:
            nets.append(
                ipaddress.ip_network(
                    ((0x2001 << 112) + rng.randrange(256), rng.randint(120, 128)), strict=False
                )
            )
    if rng.random() < 0.05:
        nets.append(ipaddress.ip_network(rng.choice(["0.0.0.0/0", "::/0", "0.0.0.0/1", "8000::/1"])))
    return nets


def ours(nets: list[Net]) -> Ranges:
    return union(*(cidr(str(n)) for n in nets))


def as_python_joins_them(nets: list[Net]) -> list[Net]:
    v4 = [n for n in nets if isinstance(n, ipaddress.IPv4Network)]
    v6 = [n for n in nets if isinstance(n, ipaddress.IPv6Network)]
    return [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]


def as_blocks(s: Ranges) -> list[Net]:
    out: list[Net] = []
    for family, first, last in s:
        make = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
        out += ipaddress.summarize_address_range(make(first), make(last))
    return out


def tidy(s: Ranges) -> bool:
    """Sorted, not empty, and never touching."""
    return all(a <= b for _, a, b in s) and all(
        x[0] < y[0] or (x[0] == y[0] and x[2] + 1 < y[1]) for x, y in pairwise(s)
    )


@pytest.mark.parametrize("start", range(20))  # the starting number of 500 tries each
def test_10_000_random_sets_agree_with_python(start: int) -> None:
    rng = random.Random(start)  # noqa: S311
    for _ in range(500):
        left, right = random_nets(rng), random_nets(rng)
        a, b = ours(left), ours(right)
        assert as_blocks(a) == as_python_joins_them(left)

        both, only_a = intersect(a, b), subtract(a, b)
        assert tidy(a) and tidy(both) and tidy(only_a)
        # The answer can only change at the edge of a network, so those are the addresses to try.
        edges = {
            (n.version, value + d)
            for n in left + right
            for value in (int(n.network_address), int(n.broadcast_address))
            for d in (-1, 0, 1)
        }
        for family, value in edges:
            if not 0 <= value < 2 ** (32 if family == 4 else 128):
                continue
            ip = ipaddress.IPv4Address(value) if family == 4 else ipaddress.IPv6Address(value)
            in_a, in_b = any(ip in n for n in left), any(ip in n for n in right)
            point = ((family, value, value),)
            assert (intersect(both, point) != EMPTY) == (in_a and in_b)
            assert (intersect(only_a, point) != EMPTY) == (in_a and not in_b)


def test_reading_text() -> None:
    assert cidr("10.0.1.7") == cidr("10.0.1.7/32")
    assert cidr("10.0.1.7/24") == cidr("10.0.1.0/24")
    with pytest.raises(ValueError, match="does not appear"):
        cidr("not an address")


def test_writing_text() -> None:
    for t in ("10.0.1.0/24", "10.0.1.7", "2001:db8::/32", "2001:db8::1"):
        assert text(cidr(t)[0]) == t
    assert text(union(cidr("10.0.1.7"), cidr("10.0.1.8"))[0]) == "10.0.1.7-10.0.1.8"


def test_the_internet_has_no_private_addresses() -> None:
    for private in (
        "10.1.2.3",
        "172.31.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "fd00::1",
    ):
        assert intersect(INTERNET, cidr(private)) == EMPTY
    for public in ("8.8.8.8", "172.32.0.1", "2600::1"):
        assert intersect(INTERNET, cidr(public)) == cidr(public)


@pytest.mark.parametrize(
    ("ranges", "who", "said"),
    [
        ([], "nobody", "nobody"),
        (["0.0.0.0/0"], "everyone", "the whole internet"),
        (["0.0.0.0/1", "128.0.0.0/1"], "everyone", "the whole internet"),  # written as two halves
        (["::/0"], "everyone", "the whole internet"),
        (["2000::/3"], "everyone", "the whole internet"),
        (["0.0.0.0/0", "2001:db8::/64"], "everyone", "the whole internet"),
        (["0.0.0.0/1"], "many", "a large part of the internet"),
        (["3.0.0.0/8"], "many", "a large part of the internet"),
        (["3.0.0.0/9"], "some", "3.0.0.0/9"),
        (["2600::/31"], "many", "a large part of the internet"),
        (["2600::/32"], "some", "2600::/32"),
        (["10.0.0.0/8"], "some", "10.0.0.0/8"),  # big, but private
        (["10.0.0.0/8", "198.51.100.0/24"], "some", "10.0.0.0/8, 198.51.100.0/24"),
        (["fc00::/7"], "some", "fc00::/7"),
        (["198.51.100.7"], "some", "198.51.100.7"),
        ([f"198.51.100.{n}" for n in (1, 3, 5, 7, 9)], "some",
         "198.51.100.1, 198.51.100.3, 198.51.100.5, 198.51.100.7 and more"),
    ],
)  # fmt: skip
def test_how_many_can_come_in(ranges: list[str], who: str, said: str) -> None:
    s = union(*map(cidr, ranges))
    assert crowd(s) == who
    assert describe(s) == said


def test_everyone_but_one_is_not_everyone() -> None:
    for everyone, one in ((INTERNET4, "8.8.8.8"), (INTERNET6, "2600::1")):
        assert crowd(subtract(everyone, cidr(one))) == "many"


def test_size() -> None:
    assert size(cidr("10.0.0.0/24")) == 256
    assert size(cidr("2001:db8::/64")) == 0
    assert size(cidr("2001:db8::/64"), 6) == 2**64
