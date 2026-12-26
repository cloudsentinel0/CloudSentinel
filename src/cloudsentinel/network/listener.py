"""What a load balancer does with a request: which rule takes it, and which target gets it."""

from collections.abc import Mapping
from typing import Any

from cloudsentinel.answers import Answer, NotRead, Proof, no, unknown, yes

from .addresses import EMPTY, INTERNET4, INTERNET6, Ranges, cidr, intersect, subtract, union
from .net import Net, Proto

Passed = tuple[Answer, Ranges, Ranges]  # the answer, who surely gets through, who may

_PROTOS: dict[str, tuple[Proto, ...]] = {
    **{
        "UDP": ("udp",),
        "QUIC": ("udp",),
        "TCP_UDP": ("tcp", "udp"),
        "TCP_QUIC": ("tcp", "udp"),
        "GENEVE": (),
    },
}


def protos(listener: Mapping[str, Any]) -> tuple[Proto, ...]:
    return _PROTOS.get(listener.get("Protocol", ""), ("tcp",))


def names_group(listener: Mapping[str, Any], group: str) -> bool:
    """Does anything here send to this target group, even with weight 0? Raises NotRead if the rules are unread."""
    if any(group in _weights(a) for a in listener["DefaultActions"]):
        return True
    return any(group in _weights(a) for rule in listener.get("Rules", []) for a in rule["Actions"])


def listener_sources(net: Net, listener: Mapping[str, Any], group: str, sources: Ranges) -> Passed:
    """Rules by priority, the default action last. Whoever fits a rule completely never sees the later ones."""
    place = listener.get("ListenerArn", "")
    name = f"the listener on port {listener['Port']}"
    default = {"Actions": listener["DefaultActions"]}
    try:
        rules = [r for r in listener.get("Rules", []) if not r.get("IsDefault")]
    except NotRead as gap:
        nothing_says_yes = not _sends(default["Actions"], group)
        why = unknown(f"the rules of {name}", f"{gap.ask} was refused or not read", blind=nothing_says_yes)
        return why, EMPTY, sources
    left, sure, may = sources, EMPTY, EMPTY
    gates_in_front: set[str] = set()
    by: list[Proof] = []
    for rule in [*sorted(rules, key=_priority), default]:
        conditions = rule.get("Conditions", [])
        here = left
        for c in conditions:
            if c["Field"] == "source-ip":
                here = intersect(here, _from(c))
        if here and _sends(rule["Actions"], group):
            if first := sorted({a["Type"] for a in rule["Actions"]} - {"forward"}):
                gates_in_front |= set(first)
                may = union(may, here)
            else:
                sure = union(sure, here)
                by.append(_forwards(net, name, rule, place))
        if all(_fits_all(c) for c in conditions):
            left = subtract(left, here)
    if sure and (mode := listener.get("MutualAuthentication", {}).get("Mode", "off")) not in (
        "off",
        "passthrough",
    ):
        gates_in_front.add(f"a client certificate ({mode})")
        sure, may = EMPTY, union(sure, may)
    if sure:
        return yes(*by), sure, union(sure, may)
    if may:
        return (
            unknown(f"the sign-in at {name}", f"it asks for {', '.join(sorted(gates_in_front))} first"),
            sure,
            may,
        )
    return no(net.proof(f"{name} forwards nobody to this target group", place)), EMPTY, EMPTY


def _forwards(net: Net, name: str, rule: Mapping[str, Any], place: str) -> Proof:
    if "Priority" not in rule:
        return net.proof(f"{name} forwards to this target group", place, "/DefaultActions")
    text = f"{name}, rule {rule['Priority']}, forwards to this target group"
    return net.proof(text, rule.get("RuleArn", place))


def _priority(rule: Mapping[str, Any]) -> int:
    written = str(rule.get("Priority", "0"))
    return int(written) if written.isdigit() else 10**9


def _values(condition: Mapping[str, Any], config: str) -> list[str]:
    values: list[str] = condition.get(config, {}).get("Values") or condition.get("Values", [])
    return values


def _from(condition: Mapping[str, Any]) -> Ranges:
    """An application balancer names addresses, a network balancer only the IP version."""
    version = condition.get("SourceIpConfig", {}).get("IpAddressType")
    if version:
        return INTERNET6 if "6" in version else INTERNET4
    return union(*map(cidr, _values(condition, "SourceIpConfig")))


def _fits_all(condition: Mapping[str, Any]) -> bool:
    """Does every request of these sources fit? The client writes host, path and headers, so those protect nothing."""
    match condition["Field"]:
        case "source-ip":  # already cut down to these sources
            return True
        case "path-pattern":
            return bool({"*", "/*"} & set(_values(condition, "PathPatternConfig")))
        case "host-header":
            return "*" in _values(condition, "HostHeaderConfig")
        case _:
            return False


def _weights(action: Mapping[str, Any]) -> dict[str, int]:
    if action["Type"] != "forward":
        return {}
    groups = action.get("ForwardConfig", {}).get("TargetGroups") or [action]
    return {g["TargetGroupArn"]: g.get("Weight", 1) for g in groups if "TargetGroupArn" in g}


def _sends(actions: list[Mapping[str, Any]], group: str) -> bool:
    return any(_weights(a).get(group, 0) > 0 for a in actions)


def target_answer(
    net: Net, group: str, target: Mapping[str, Any], others: list[Any], *, stopped: bool
) -> Answer:
    state, reason = target.get("State", ""), target.get("Reason", "")
    place = f"{group} targets"
    port = f"port {target['Port']}"
    match state:
        case "healthy" | "initial" | "unavailable":
            return yes(net.proof(f"it goes to {port} of this server", place))
        case "unhealthy" | "unhealthy.draining":
            text = f"it goes to {port} of this server"
            if any(t.get("State") == "healthy" for t in others):
                text += ". Right now the balancer sends nothing to it, because it is unhealthy"
            return yes(net.proof(text, place))
        case "unused" if reason == "Target.InvalidState" and stopped:
            return yes(net.proof(f"it goes to {port} of this server when it runs", place))
        case "unused":
            return no(
                net.proof(f"the balancer doesn't use this target ({reason or 'no zone in common'})", place)
            )
        case "draining":
            return no(net.proof("the target is being taken out and gets no new requests", place))
        case _:
            return unknown("the state of the target", f"we don't know what {state or 'an empty state'} means")
