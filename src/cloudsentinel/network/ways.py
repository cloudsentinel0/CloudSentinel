"""All ways from the internet to one server."""

from cloudsentinel.answers import ANY, Answer, unknown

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


def ways_in(net: Net, server: str) -> tuple[list[Door], Answer]:
    doors = [*direct_doors(net, server), *lb_doors(net, server)]
    later = [unknown(kind, "not looked at yet", scope="account", blind=True) for kind in NOT_BUILT]
    return doors, ANY(*(d.answer for d in doors), *later)
