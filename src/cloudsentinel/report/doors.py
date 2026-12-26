"""The ways in to one server: what is open, and what holds the rest shut."""

import re
from collections.abc import Iterable
from contextlib import suppress
from datetime import datetime

from cloudsentinel.account.servers import Server, servers
from cloudsentinel.answers import Missing, NotRead, Unread, Value
from cloudsentinel.engine.result import Check, DoorView, PortView
from cloudsentinel.engine.severity import Opening
from cloudsentinel.knowledge.findings import openings
from cloudsentinel.knowledge.questions import Look
from cloudsentinel.knowledge.questions.base import INTERNET
from cloudsentinel.knowledge.questions.network import SWITCHED_OFF, doors_of
from cloudsentinel.network.addresses import describe
from cloudsentinel.network.net import Door, Gate, Piece, span

from .checks import ANSWERS, Checks
from .words import joined, many, month, number

STOPPED = "stopped"
# What holds a door shut, and whether it is more than one thing
SHUT = {
    "address": ("the missing public address", False),
    "internet gateway": ("the missing internet gateway", False),
    "region-wide block": ("Block Public Access", False),
    "firewall on the gateway": ("the firewall on the gateway", False),
    "route table of the gateway": ("the route table of the gateway", False),
    "subnet filter": ("the subnet filter", False),
    "security groups": ("the closed ports", True),
    "way back": ("the missing route to the internet", False),
    "listener": ("the load balancer's settings", True),
    "target": ("the load balancer's list of targets", False),
}
_STOPPED_AT = re.compile(r"\((\d{4}-\d{2}-\d{2}) ")  # "User initiated (2026-03-04 10:00:00 GMT)"


class Doors:
    """All of one server."""

    def __init__(self, look: Look, checks: Checks, arn: str) -> None:
        found = servers(look.picture, look.account)
        if type(found) is Unread:
            raise NotRead("ec2 DescribeInstances", "servers")
        self.server: Server = found[arn]
        self.off = self.server.state in SWITCHED_OFF
        self._checks = checks
        self.answer = look.ask(
            "reaches", (INTERNET, arn)
        )  # as the attack steps see it: a stopped server is shut
        self._doors: list[Door] = []
        with suppress(NotRead):  # the answer says what is missing
            self._doors = doors_of(look, self.server.id)[0]
        self.sure = openings(look, self._doors, sure=True)
        self.all = openings(look, self._doors, sure=False)

    @property
    def openings(self) -> list[Opening]:
        """What a path may use: the sure ones, else those that might be open."""
        return self.sure or self.all

    @property
    def who(self) -> str:
        """Who can come in, if that isn't the whole internet."""
        found = self.openings
        return "" if not found or any(o.wide for o in found) else joined(_once(o.who for o in found))

    @property
    def maybe(self) -> bool:
        """Something says that somebody can get in, for sure or not."""
        blind = self.answer.value is Value.UNKNOWN and all(m.blind for m in self.answer.missing)
        return self.answer.value is not Value.DENIED and not blind

    @property
    def gaps(self) -> list[Missing]:
        """What we couldn't read about its doors."""
        return [m for m in self.answer.missing if m.scope != "account"]

    def views(self) -> list[DoorView]:
        return [self._view(door) for door in self._doors]

    def _view(self, door: Door) -> DoorView:
        shut_by, answer = door.shut_by, door.answer.value
        if self.off and answer is not Value.DENIED:
            shut_by, answer = STOPPED, Value.DENIED
        return DoorView(
            kind=door.kind,
            address=f"{door.via} ({door.address})" if door.via else door.address,
            ports=[_port(door, p) for p in door.ports],
            maybe=[_port(door, p) for p in door.maybe],
            answer=ANSWERS[answer],
            shut_by=shut_by,
            checks=[self._gate(g) for g in door.gates],
        )

    def _gate(self, gate: Gate) -> Check:
        return self._checks.plain(gate.name, gate.name, gate.answer)

    # ---- sentences

    def say(self, now: datetime, prize: str) -> str:
        """The first half of what we say about a server. `prize`: what a way in would lead to."""
        if self.off:
            return self._stopped(now, prize)
        if not self.maybe:
            return " ".join([self._shut(), *self._not_looked()])
        if self.sure:
            wide = [o for o in self.sure if o.wide]
            return f"Open to {'the internet' if wide else self.who} on {_ports(wide or self.sure)}."
        what = joined([m.what for m in self.gaps[:1]] or ["everything about its doors"])
        return f"Perhaps open to the internet: we couldn't read {what}."

    def _stopped(self, now: datetime, prize: str) -> str:
        reason = _STOPPED_AT.search(str(self.server.record.get("StateTransitionReason", "")))
        since = f" since {month(datetime.fromisoformat(reason[1]), now)}" if reason else ""
        text = f"Stopped{since}."
        if any(d.answer.value is Value.ALLOWED for d in self._doors):
            opens = f"open a way to {prize}" if prize else f"open it to {self.who or 'the internet'}"
            return f"{text} Starting it again would {opens}."
        if any(d.answer.value is Value.UNKNOWN and not d.address for d in self._doors):
            return f"{text} It may get a public address at the next start."
        if any(d.answer.value is Value.UNKNOWN for d in self._doors):
            return f"{text} We couldn't tell whether it would be open after a start."
        return f"{text} {self._shut()}"

    def _shut(self) -> str:
        shut = [[g.name for g in d.gates if g.answer.value is Value.DENIED] for d in self._doors]
        closest = min(
            ((names, len(d.gates)) for names, d in zip(shut, self._doors, strict=True) if names),
            key=lambda one: len(one[0]),
            default=None,
        )
        if closest is None:
            return "We found no way in."
        names, gates = closest
        if names == ["address"] and gates == 1:  # we look no further then, so it may not be the only one
            return "It has no public address."
        things = [SHUT.get(name, (f"the {name}", False)) for name in names]
        if len(things) == 1:
            what, several = things[0]
            return f"Only {what} {'keep' if several else 'keeps'} people out."
        return f"{number(len(things)).capitalize()} things keep people out: {joined([t for t, _ in things])}."

    def _not_looked(self) -> list[str]:
        """Never "shut" without saying what we didn't look at."""
        said = []
        if self.gaps:
            said.append(f"We couldn't read {self.gaps[0].what}, so there may be a way in.")
        if later := [m.what for m in self.answer.missing if m.scope == "account"]:
            said.append(f"Not looked at yet: {', '.join(later)}.")
        return said


def _port(door: Door, piece: Piece) -> PortView:
    first, last = door.outside or (piece.first, piece.last)
    text = "every port" if (first, last) == (0, 65535) else span(first, last)
    return PortView(
        ports=text if piece.proto == "tcp" else f"{piece.proto} {text}", sources=describe(piece.sources)
    )


def _ports(found: list[Opening]) -> str:
    """ "port 22", "ports 8000 to 8100", "three ports", "every port"."""
    spans = _once((o.first, o.last) for o in found)
    if (0, 65535) in spans:
        return "every port"
    if len(spans) == 1:
        first, last = spans[0]
        return f"port {first}" if first == last else f"ports {first} to {last}"
    return many(len({p for first, last in spans for p in range(first, last + 1)}), "port")


def _once[T](found: Iterable[T]) -> list[T]:
    return list(dict.fromkeys(found))
