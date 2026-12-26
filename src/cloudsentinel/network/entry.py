"""Gates 2 to 10 together, for one card of a server or a load balancer.

What each port lets in is worked out twice: who surely gets through, and who may because of something unread.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from cloudsentinel.answers import Answer, NotRead, Proof, Value, guarded, no, unknown, yes

from .addresses import EMPTY, Ranges, describe, intersect, subtract, union
from .gates import (
    gate_bpa,
    gate_edge_route,
    gate_igw,
    gate_igw_firewall,
    gate_route_back,
    nacl_pass,
    sg_sources,
)
from .net import (
    Gate,
    Net,
    Piece,
    Proto,
    addresses_in,
    join,
    main_or_own_table,
    nacl_of,
    port_edges,
    ports_of,
    span,
)

Rule = tuple[str, int]  # group, and which of its rules


@dataclass(frozen=True, slots=True)
class Entry:
    gates: tuple[Gate, ...]
    ports: tuple[Piece, ...]
    maybe: tuple[Piece, ...]


def entry_gates(
    net: Net,
    subnet: str,
    vpc: str,
    group_ids: Iterable[str],
    everyone: Ranges,
    sg_required: bool = True,
    only: tuple[Proto, int] | None = None,
) -> Entry:
    """Many servers share a subnet and groups, so the result is kept. `only`: one port, of a listener."""
    ids = tuple(sorted(set(group_ids)))
    key = ("entry", subnet, vpc, ids, everyone, sg_required, only)
    return net.once(key, lambda: _Row(net, subnet, vpc, ids, everyone, sg_required).entry(only))


@dataclass(slots=True)
class _Seen:
    """What the walk over all ports found."""

    ports: list[Piece] = field(default_factory=list)
    maybe: list[Piece] = field(default_factory=list)
    open_rules: set[Rule] = field(default_factory=set)  # they let somebody in, whatever the other gates say
    used_rules: set[Rule] = field(default_factory=set)  # and here somebody gets all the way
    lines_in: set[int] = field(default_factory=set)
    lines_out: set[int] = field(default_factory=set)
    lists: set[str] = field(default_factory=set)  # unread address lists that matter
    far: int = 0  # how many of groups, filter and way back the best source gets through
    groups_sure: bool = False  # some source is let in by a group for sure, and may get all the way
    filter_opens: bool = False  # the filter would let somebody in, if the groups did


class _Row:
    def __init__(
        self, net: Net, subnet: str, vpc: str, ids: tuple[str, ...], everyone: Ranges, sg_required: bool
    ) -> None:
        self.net, self.subnet, self.vpc, self.ids = net, subnet, vpc, ids
        self.everyone, self.sg_required = everyone, sg_required
        self.groups, self.lost = find_groups(net, ids) if sg_required else ([], [])
        self.nacl: Any = None
        self.no_filter: Answer | None = None
        try:
            self.nacl = readable(nacl_of(net, subnet))
        except NotRead as gap:
            self.no_filter = _gap(gap)
        try:
            self.back, self.replies, self.may_reply = gate_route_back(net, subnet, everyone)
        except NotRead as gap:
            self.back, self.replies, self.may_reply = _gap(gap), EMPTY, everyone

    def entry(self, only: tuple[Proto, int] | None) -> Entry:
        seen = _Seen()
        if only:
            self._walk(seen, only[0], only[1], only[1])
        else:
            protos: tuple[Proto, ...] = ("tcp", "udp")
            for proto in protos:
                for first, last in port_edges(self.groups, *([self.nacl] if self.nacl else [])):
                    self._walk(seen, proto, first, last)
        where = self.net, self.subnet, self.vpc
        answers = {
            "internet gateway": guarded(gate_igw, *where),
            "region-wide block": guarded(gate_bpa, *where),
            "firewall on the gateway": guarded(gate_igw_firewall, *where),
            "route table of the gateway": guarded(gate_edge_route, *where, self.everyone[0][0]),
            "subnet filter": self._filter_says(seen),
            "security groups": self._groups_say(seen),
            "way back": self._back_says(seen),
        }
        # a gate that isn't there has nothing to say
        gates = tuple(
            Gate(name, a) for name, a in answers.items() if a.value is not Value.ALLOWED or a.because
        )
        return Entry(gates, join(seen.ports), join(seen.maybe))

    def _walk(self, seen: _Seen, proto: Proto, first: int, last: int) -> None:
        let_in, unread, rules = sg_sources(self.net, self.groups, proto, first, last)
        let_in = intersect(let_in, self.everyone) if self.sg_required else self.everyone
        may_in = self.everyone if unread or self.lost else let_in
        passed, lines_in, lines_out = self._filtered(let_in, proto, first, last)
        may_pass = self._filtered(may_in, proto, first, last)[0]
        sure = EMPTY if self.no_filter else intersect(passed, self.replies)
        may = intersect(may_pass, self.may_reply)
        if let_in:
            seen.open_rules |= set(rules)
        seen.far = max(seen.far, sum(map(bool, (may_in, may_pass, may))))
        seen.groups_sure |= bool(intersect(passed, self.may_reply))
        seen.filter_opens |= bool(self._filtered(self.everyone, proto, first, last)[0])
        if sure:
            seen.ports.append(Piece(proto, first, last, sure, _lists(self.net, rules)))
            seen.used_rules |= set(rules)
            seen.lines_in |= lines_in
            seen.lines_out |= lines_out
        if more := subtract(may, sure):
            seen.maybe.append(Piece(proto, first, last, more, tuple(sorted(set(unread)))))
            seen.lists |= set(unread)

    def _filtered(
        self, sources: Ranges, proto: Proto, first: int, last: int
    ) -> tuple[Ranges, set[int], set[int]]:
        """Who the subnet filter lets in, and gets a reply out. Attackers choose the port they come from."""
        if self.nacl is None or not sources:
            return sources, set(), set()
        inside, lines_in = nacl_pass(self.nacl, False, proto, first, last, sources)
        out = EMPTY
        lines_out: set[int] = set()
        for low, high in port_edges([], self.nacl):  # so one open port for replies is enough
            some, lines = nacl_pass(self.nacl, True, proto, low, high, inside)
            out, lines_out = union(out, some), lines_out | lines
        return out, lines_in, lines_out

    # ---- what each gate says about all ports together

    def _groups_say(self, seen: _Seen) -> Answer:
        if not self.sg_required:
            return yes(self.net.proof("no security group is in the way", self.subnet))
        if seen.far == 0:
            shut = [
                self.net.proof(f"{g} lets nobody in from the internet", g, "/IpPermissions") for g in self.ids
            ]
            return no(*(shut or [Proof("there is no security group that lets anybody in", "", "")]))
        gaps = self.lost + [
            unknown(f"address list {name}", "a security group names it, and its addresses were not read")
            for name in sorted(seen.lists)
        ]
        if seen.ports or seen.groups_sure or not gaps:
            return yes(*(_open_rule(self.net, *rule) for rule in sorted(seen.used_rules or seen.open_rules)))
        return Answer(Value.UNKNOWN, missing=tuple(m for a in gaps for m in a.missing))

    def _filter_says(self, seen: _Seen) -> Answer:
        if self.no_filter:
            return self.no_filter
        name = self.nacl["NetworkAclId"]
        if seen.far == 1 or not seen.filter_opens:
            return no(self.net.proof(f"{name} drops the traffic, or the replies", name))
        text = f"{name} lets traffic in, and replies out"
        if seen.lines_in:
            lines = [", ".join(map(str, sorted(which))) for which in (seen.lines_in, seen.lines_out)]
            text = f"{name} lets the traffic in (rule {lines[0]}), and replies out (rule {lines[1]})"
        return yes(self.net.proof(text, name))

    def _back_says(self, seen: _Seen) -> Answer:
        if seen.far == 2 and self.back.value is not Value.DENIED:
            table = main_or_own_table(self.net, self.subnet)["RouteTableId"]
            return no(
                self.net.proof(f"{table} sends no replies to those who get through the other gates", table)
            )
        return self.back


def _gap(gap: NotRead) -> Answer:
    return unknown(gap.what, f"{gap.ask} was refused or not read")


def readable(nacl: Mapping[str, Any]) -> Mapping[str, Any]:
    if odd := {line["RuleAction"] for line in nacl["Entries"]} - {"allow", "deny"}:
        raise NotRead(f"the meaning of {', '.join(sorted(odd))}", f"subnet filter {nacl['NetworkAclId']}")
    return nacl


def find_groups(net: Net, ids: Iterable[str]) -> tuple[list[Any], list[Answer]]:
    """Those we have, and those we don't. Another group can only let in more, so what we have stays true."""
    found, gaps = [], []
    for name in ids:
        try:
            found.append(net.one("security_groups", name))
        except NotRead as gap:
            gaps.append(_gap(gap))
    return found, list(dict.fromkeys(gaps))


def _lists(net: Net, rules: Iterable[Rule]) -> tuple[str, ...]:
    named = [net.security_groups[g]["IpPermissions"][n].get("PrefixListIds", []) for g, n in rules]
    return tuple(sorted({x["PrefixListId"] for lists in named for x in lists}))


def _open_rule(net: Net, group: str, number: int) -> Proof:
    rule = net.security_groups[group]["IpPermissions"][number]
    ranges = [r["CidrIp"] for r in rule.get("IpRanges", [])] + [
        r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])
    ]
    for named in rule.get("PrefixListIds", []):
        if (found := addresses_in(net, named["PrefixListId"])) is not None:
            ranges.append(f"{named['PrefixListId']} ({describe(found)})")
    kind = "every protocol" if str(rule["IpProtocol"]) == "-1" else rule["IpProtocol"]
    text = f"{group}, rule {number + 1}: {kind} {span(*ports_of(rule))} from {', '.join(ranges)}"
    return net.proof(text, group, f"/IpPermissions/{number}")
