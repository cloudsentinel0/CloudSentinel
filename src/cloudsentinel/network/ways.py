"""All ways from the internet to one server."""

from cloudsentinel.answers import ANY, Answer, Proof, Value, no, unknown

from .addresses import Ranges, subtract, union
from .balancer import lb_doors
from .direct import direct_doors
from .net import Door, Net

# Kinds of door we know of and don't look at yet. A server is never called shut without naming them.
NOT_BUILT = (
    "Global Accelerator",
    "CloudFront private origins",
    "classic load balancers",
    "API Gateway links",
    "Verified Access",
)


def ways_in(net: Net, server: str, own: Ranges = ()) -> tuple[list[Door], Answer]:
    """`own`: the person's own offices. A door that nobody else can use is no way in."""
    doors = [*direct_doors(net, server), *lb_doors(net, server)]
    later = [unknown(kind, "not looked at yet", scope="account", blind=True) for kind in NOT_BUILT]
    return doors, ANY(*(_for_strangers(d, own) for d in doors), *later)


def _for_strangers(door: Door, own: Ranges) -> Answer:
    sources = union(*(p.sources for p in (*door.ports, *door.maybe)))
    if own and sources and door.answer.value is not Value.DENIED and not subtract(sources, own):
        return no(Proof(f"only your own addresses can use {door.address}", "", ""))
    return door.answer
