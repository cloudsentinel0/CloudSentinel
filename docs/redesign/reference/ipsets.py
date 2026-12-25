"""Sets of addresses. A set is a tuple of (family, first, last) number ranges, sorted and never overlapping.

Why not compare text: '0.0.0.0/0' can be written as two halves, as a prefix list, or as a cloud
provider's ranges. Every network gate takes sources away. What is left at the end is the answer."""
from __future__ import annotations
import ipaddress

MAX = {4: 2**32 - 1, 6: 2**128 - 1}
EMPTY: tuple = ()


def _clean(ranges):
    out = []
    for f, a, b in sorted(ranges):
        if a > b:
            continue
        if out and out[-1][0] == f and a <= out[-1][2] + 1:
            out[-1] = (f, out[-1][1], max(out[-1][2], b))
        else:
            out.append((f, a, b))
    return tuple(out)


def cidr(text: str):
    n = ipaddress.ip_network(text, strict=False)
    return ((n.version, int(n.network_address), int(n.broadcast_address)),)


def union(*sets):
    return _clean(r for s in sets for r in s)


def intersect(a, b):
    return _clean((f, max(x, p), min(y, q)) for f, x, y in a for g, p, q in b if f == g and max(x, p) <= min(y, q))


def subtract(a, b):
    out = []
    for f, x, y in a:
        cur = x
        for g, p, q in sorted(b):
            if g != f or q < cur or p > y:
                continue
            if p > cur:
                out.append((f, cur, p - 1))
            cur = max(cur, q + 1)
        if cur <= y:
            out.append((f, cur, y))
    return _clean(out)


_PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4"]
INTERNET4 = subtract(cidr("0.0.0.0/0"), union(*[cidr(c) for c in _PRIVATE]))
INTERNET6 = cidr("2000::/3")
INTERNET = union(INTERNET4, INTERNET6)


def size(s, family=4):
    return sum(b - a + 1 for f, a, b in s if f == family)


def describe(s) -> str:
    """'the whole internet' / 'a large part of the internet' / the ranges themselves."""
    for fam, everyone in ((4, INTERNET4), (6, INTERNET6)):
        part = intersect(s, everyone)
        if part and not subtract(everyone, part):
            return "the whole internet"
    if size(s) >= 2**24:
        return "a large part of the internet"
    return ", ".join(text(r) for r in s[:4]) + (" and more" if len(s) > 4 else "") if s else "nobody"


def text(r) -> str:
    f, a, b = r
    mk = ipaddress.IPv4Address if f == 4 else ipaddress.IPv6Address
    nets = list(ipaddress.summarize_address_range(mk(a), mk(b)))
    return str(nets[0]) if len(nets) == 1 else f"{mk(a)}-{mk(b)}"
