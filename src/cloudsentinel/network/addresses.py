"""Sets of IP addresses, as ranges of numbers.

Why not compare text: the internet can be written as 0.0.0.0/0, as two halves, or as a provider's list. Every gate on
the way to a server takes addresses away. Whoever is left at the end can connect.
"""

import ipaddress
from collections.abc import Iterable
from typing import Literal

Range = tuple[int, int, int]  # 4 or 6, first, last
Ranges = tuple[Range, ...]  # sorted, never overlapping or touching

EMPTY: Ranges = ()

_MANY_V4 = 2**24  # as many as a /8
_MANY_V6 = 2**96  # a /32, what one provider usually gets. Wider is more than one provider


def cidr(text: str) -> Ranges:
    """ "10.0.1.0/24", also "10.0.1.7" and "10.0.1.7/24"."""
    n = ipaddress.ip_network(text, strict=False)
    return ((n.version, int(n.network_address), int(n.broadcast_address)),)


def union(*sets: Ranges) -> Ranges:
    return _clean(r for s in sets for r in s)


def intersect(a: Ranges, b: Ranges) -> Ranges:
    return _clean((f, max(x, p), min(y, q)) for f, x, y in a for g, p, q in b if f == g)


def subtract(a: Ranges, b: Ranges) -> Ranges:
    left: list[Range] = []
    for family, first, last in a:
        for other, p, q in b:  # sorted, so what stays is found from left to right
            if other != family or q < first or p > last:
                continue
            left.append((family, first, p - 1))
            first = q + 1
        left.append((family, first, last))
    return _clean(left)


def size(s: Ranges, family: int = 4) -> int:
    return sum(last - first + 1 for f, first, last in s if f == family)


def _clean(ranges: Iterable[Range]) -> Ranges:
    """Sorts, drops empty ranges, joins those that overlap or touch."""
    out: list[Range] = []
    for family, first, last in sorted(ranges):
        if first > last:
            continue
        if out and out[-1][0] == family and first <= out[-1][2] + 1:
            out[-1] = (family, out[-1][1], max(out[-1][2], last))
        else:
            out.append((family, first, last))
    return tuple(out)


# Private, shared, loopback, link-local and reserved. Nobody on the internet has such an address.
_NOT_OUTSIDE = (
    "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16"
    " 0.0.0.0/8 224.0.0.0/4 240.0.0.0/4"
)
INTERNET4 = subtract(cidr("0.0.0.0/0"), union(*map(cidr, _NOT_OUTSIDE.split())))
INTERNET6 = cidr("2000::/3")
INTERNET = union(INTERNET4, INTERNET6)


def crowd(s: Ranges) -> Literal["everyone", "many", "some", "nobody"]:
    """How many can come in. Private addresses never make it "many"."""
    if not s:
        return "nobody"
    if any(not subtract(everyone, s) for everyone in (INTERNET4, INTERNET6)):
        return "everyone"
    outside = intersect(s, INTERNET)
    wide_v6 = any(family == 6 and last - first + 1 > _MANY_V6 for family, first, last in outside)
    return "many" if size(outside) >= _MANY_V4 or wide_v6 else "some"


def describe(s: Ranges) -> str:
    match crowd(s):
        case "everyone":
            return "the whole internet"
        case "many":
            return "a large part of the internet"
        case "nobody":
            return "nobody"
        case "some":
            return ", ".join(map(text, s[:4])) + (" and more" if len(s) > 4 else "")


def text(r: Range) -> str:
    """ "10.0.1.0/24", "10.0.1.7", or "10.0.1.7-10.0.1.9" if it is no whole block."""
    family, first, last = r
    make = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
    if first == last:
        return str(make(first))
    blocks = list(ipaddress.summarize_address_range(make(first), make(last)))
    return str(blocks[0]) if len(blocks) == 1 else f"{make(first)}-{make(last)}"
