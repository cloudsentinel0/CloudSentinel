"""From where to where does traffic get?"""

from cloudsentinel.account.network import build_net
from cloudsentinel.account.servers import server
from cloudsentinel.answers import Answer, Value, no
from cloudsentinel.engine.rules import Open, Options
from cloudsentinel.ids import split_account_id
from cloudsentinel.network.addresses import Ranges, cidr, union
from cloudsentinel.network.net import Door, Net
from cloudsentinel.network.ways import ways_in

from .base import INTERNET, Look, question

SWITCHED_OFF = ("stopped", "stopping", "shutting-down")


def net_of(look: Look) -> Net:
    return look.picture.once(("net",), lambda: build_net(look.picture, split_account_id(look.account)[1]))


def own_addresses(look: Look) -> Ranges:
    return union(*map(cidr, look.settings.own_addresses))


def doors_of(look: Look, server_id: str) -> tuple[list[Door], Answer]:
    """Every way in to one server that we look at, open or not."""
    return look.picture.once(
        ("doors", server_id), lambda: ways_in(net_of(look), server_id, own_addresses(look))
    )


@question("reaches", "outsider", "server", say="Traffic from {0} gets to {1}")
class Reaches:
    """Traffic from E gets to at least one port of server I, through any door."""

    @staticmethod
    def find(look: Look, args: Open) -> Options:
        if args[0] not in (None, INTERNET):
            return Options(())  # an AWS account opens no more doors
        found = look.all("server")
        return Options(tuple((INTERNET, arn) for (arn,) in found.rows), found.not_read)

    @staticmethod
    def check(look: Look, who: str, arn: str) -> Answer:
        one = server(look.picture, look.account, arn)
        if one.state in SWITCHED_OFF:
            return no(one.proof(f"{one.id} is {one.state}", "/State"))
        with look.picture.aside() as used:
            _, answer = doors_of(look, one.id)
        if answer.value is Value.ALLOWED:  # rests on the doors that are open, not on the whole network
            proven = {p.ask for p in answer.because}
            used = {ask for ask in used if str(ask) in proven}
        look.picture.rests_on(used)
        return answer
