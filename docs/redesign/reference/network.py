"""Can the internet reach this server, and on which ports? Reads AWS-shaped records only.

A door is one way in. Its gates are in series (ALL). Doors are in parallel (ANY).
Gate numbers follow research/01-ec2-data.md, section 3.2."""
from __future__ import annotations
from dataclasses import dataclass, field
from answers import ALL, ANY, Answer, NotRead, guarded, yes, no, unknown, DENIED
import ipsets as ip


@dataclass
class Door:
    kind: str                     # "direct", "load balancer", ...
    instance: str
    address: str
    ports: list                   # [(protocol, first, last, sources)]
    answer: Answer
    latent: bool = False          # true when the server is stopped
    via: str = ""                 # load balancer name, accelerator ...
    outside_port: int | None = None


@dataclass
class Net:
    """The network records of one region, by ID. A table we could not read is an Unread object, not an empty dict."""
    instances: dict = field(default_factory=dict)
    enis: dict = field(default_factory=dict)
    subnets: dict = field(default_factory=dict)
    vpcs: dict = field(default_factory=dict)
    route_tables: dict = field(default_factory=dict)
    nacls: dict = field(default_factory=dict)
    security_groups: dict = field(default_factory=dict)
    internet_gateways: dict = field(default_factory=dict)
    prefix_lists: dict = field(default_factory=dict)       # id -> [cidr]
    bpa: dict = field(default_factory=lambda: {"InternetGatewayBlockMode": "off"})
    bpa_exclusions: list = field(default_factory=list)
    load_balancers: list = field(default_factory=list)     # each with Listeners[], Attributes{}
    target_groups: dict = field(default_factory=dict)      # arn -> group + Targets[]
    accelerators: list = field(default_factory=list)       # Global Accelerator, each with Listeners[].EndpointGroups[]
    vpc_origins: list = field(default_factory=list)        # CloudFront private origins, each with Distributions[]
    igw_firewall: dict = field(default_factory=dict)       # subnet id -> "exclude" | "outbound-only" | "bidirectional" | "flexible"
    databases: dict = field(default_factory=dict)          # name -> DBInstance


NAMES = {"tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58", "-1": "-1"}


def proto_ok(rule_proto, proto):
    p = NAMES.get(str(rule_proto), str(rule_proto))
    return p == "-1" or p == NAMES.get(proto, proto)


# ---------------------------------------------------------------- gates
def main_or_own_table(net: Net, subnet_id):
    vpc = net.subnets[subnet_id]["VpcId"]
    own = main = None
    for t in net.route_tables.values():
        for a in t.get("Associations", []):
            if a.get("AssociationState", {}).get("State", "associated") not in ("associated", "associating"):
                continue
            if a.get("SubnetId") == subnet_id:
                own = t
            if a.get("Main") and t["VpcId"] == vpc:
                main = t
    return own or main


def longest_match(table, rng):
    """Route for one address range. Splitting is done by the caller."""
    best = None
    for r in table["Routes"]:
        dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock")
        if not dest:
            continue
        d = ip.cidr(dest)
        if ip.intersect((rng,), d):
            width = d[0][2] - d[0][1]
            if best is None or width < best[0]:
                best = (width, r, d)
    return best


def gate_route_back(net: Net, subnet_id, sources):
    """Gate 10: the reply must leave through an active internet gateway route. Returns (answer, sources left)."""
    try:
        t = main_or_own_table(net, subnet_id)
    except NotRead as e:
        return unknown(e.what, f"{e.call} was refused or not made"), sources
    if t is None:
        return unknown("route table of the subnet", "no table was found"), sources
    left, ok = sources, ip.EMPTY
    routes = []
    for r in t["Routes"]:
        dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock")
        cidrs = [dest] if dest else net.prefix_lists.get(r.get("DestinationPrefixListId"), [])
        for c in cidrs:
            d = ip.cidr(c)
            routes.append((d[0][2] - d[0][1], d, r))
    for _, d, r in sorted(routes, key=lambda x: x[0]):         # narrowest route first = longest match
        hit = ip.intersect(left, d)
        if not hit:
            continue
        left = ip.subtract(left, d)
        if str(r.get("GatewayId", "")).startswith("igw-") and r.get("State", "active") == "active":
            ok = ip.union(ok, hit)
    if not ok:
        return no(f"{t['RouteTableId']} has no active route to an internet gateway"), ip.EMPTY
    return yes(f"{t['RouteTableId']} sends replies through an internet gateway"), ok


def gate_igw(net: Net, vpc_id):
    for g in net.internet_gateways.values():
        for a in g.get("Attachments", []):
            if a["VpcId"] == vpc_id and a["State"] in ("available", "attached"):
                return yes(f"{g['InternetGatewayId']} is attached to {vpc_id}")
    return no(f"{vpc_id} has no internet gateway")


def gate_bpa(net: Net, subnet_id, vpc_id):
    mode = net.bpa.get("InternetGatewayBlockMode", "off")
    if mode == "off":
        return yes("Block Public Access is off")
    for x in net.bpa_exclusions:
        if x["State"] in ("create-complete", "update-complete") and x["ResourceArn"].split("/")[-1] in (subnet_id, vpc_id) \
                and x["InternetGatewayExclusionMode"] == "allow-bidirectional":
            return yes(f"{x['ResourceArn'].split('/')[-1]} is excluded from Block Public Access")
    return no(f"Block Public Access is on ({mode})")


def gate_igw_firewall(net: Net, subnet_id):
    """Gate 4 (preview feature): a firewall that sits on the internet gateway itself."""
    kind = net.igw_firewall.get(subnet_id, "exclude")
    if kind == "exclude":
        return yes()
    if kind == "outbound-only":
        return no(f"the internet gateway firewall lets {subnet_id} open connections only from inside")
    return unknown("internet gateway firewall", f"its rules decide for {subnet_id}")


def gate_edge_route(net: Net, subnet_id, vpc_id):
    """Gate 5: a route table on the internet gateway can send traffic to an appliance first."""
    mine = ip.cidr(net.subnets[subnet_id]["CidrBlock"])
    for t in net.route_tables.values():
        if t["VpcId"] != vpc_id or not any(str(a.get("GatewayId", "")).startswith("igw-") for a in t.get("Associations", [])):
            continue
        hit = longest_match(t, mine[0])
        if hit and hit[1].get("GatewayId") != "local":
            target = hit[1].get("GatewayId") or hit[1].get("NetworkInterfaceId") or "an appliance"
            return unknown("the appliance in front of the subnet", f"{t['RouteTableId']} sends the traffic to {target} first")
    return yes()


def nacl_of(net: Net, subnet_id):
    vpc = net.subnets[subnet_id]["VpcId"]
    default = None
    for n in net.nacls.values():
        if any(a["SubnetId"] == subnet_id for a in n.get("Associations", [])):
            return n
        if n.get("IsDefault") and n["VpcId"] == vpc:
            default = n
    return default


def nacl_pass(nacl, egress, proto, first, last, sources):
    """First matching rule by number wins, per address. Ports [first,last] must lie inside one rule."""
    left, ok = sources, ip.EMPTY
    for e in sorted((e for e in nacl["Entries"] if e["Egress"] == egress), key=lambda e: e["RuleNumber"]):
        if not proto_ok(e["Protocol"], proto):
            continue
        pr = e.get("PortRange")
        if str(e["Protocol"]) != "-1" and pr and not (pr["From"] <= first and last <= pr["To"]):
            continue
        d = ip.cidr(e.get("CidrBlock") or e.get("Ipv6CidrBlock"))
        hit = ip.intersect(left, d)
        if e["RuleAction"] == "allow":
            ok = ip.union(ok, hit)
        left = ip.subtract(left, d)
    return ok


def port_edges(net, groups, nacl):
    """Cut the port line wherever some rule starts or ends, so every piece has one answer."""
    cuts = {0, 65536}
    for g in groups:
        for p in g["IpPermissions"]:
            if str(p["IpProtocol"]) in ("tcp", "udp", "6", "17"):
                cuts |= {p["FromPort"], p["ToPort"] + 1}
    for e in (nacl or {}).get("Entries", []):
        if e.get("PortRange"):
            cuts |= {e["PortRange"]["From"], e["PortRange"]["To"] + 1}
    c = sorted(x for x in cuts if 0 <= x <= 65536)
    return [(a, b - 1) for a, b in zip(c, c[1:])]


def sg_sources(net, groups, proto, first, last, member_sgs=(), member_ips=ip.EMPTY):
    """Addresses the security groups let in on these ports. Rules of all groups add up."""
    got, unread, rules = ip.EMPTY, [], []
    for g in groups:
        for p in g["IpPermissions"]:
            if not proto_ok(p["IpProtocol"], proto):
                continue
            if str(p["IpProtocol"]) != "-1" and not (p["FromPort"] <= first and last <= p["ToPort"]):
                continue
            add = ip.union(*[ip.cidr(r["CidrIp"]) for r in p.get("IpRanges", [])],
                           *[ip.cidr(r["CidrIpv6"]) for r in p.get("Ipv6Ranges", [])])
            for pl in p.get("PrefixListIds", []):
                entries = net.prefix_lists.get(pl["PrefixListId"])
                if entries is None:
                    unread.append(pl["PrefixListId"])
                else:
                    add = ip.union(add, *[ip.cidr(c) for c in entries])
            for pair in p.get("UserIdGroupPairs", []):
                if pair["GroupId"] in member_sgs:
                    add = ip.union(add, member_ips)
            if add:
                got = ip.union(got, add)
                rules.append(g["GroupId"])
    return got, unread, sorted(set(rules))


# ---------------------------------------------------------------- doors
def _entry_gates(net, subnet_id, vpc_id, group_ids, family, everyone, sg_required=True):
    """Gates 2-10 for one card (server or load balancer) in one subnet. Returns (answer, [(proto, a, b, sources)]).
    Each gate is guarded on its own, so a gate that says no still wins over a gate we could not read."""
    back, allowed_back = gate_route_back(net, subnet_id, everyone)
    fixed = [guarded(gate_igw, net, vpc_id), guarded(gate_bpa, net, subnet_id, vpc_id), guarded(gate_igw_firewall, net, subnet_id),
             guarded(gate_edge_route, net, subnet_id, vpc_id), back]
    nacl = None
    try:
        nacl = nacl_of(net, subnet_id)
    except NotRead as e:
        fixed.append(unknown(e.what, f"{e.call} was refused or not made"))
    try:
        groups = [net.security_groups[g] for g in group_ids if g in net.security_groups]
        lost = [g for g in group_ids if g not in net.security_groups]
    except NotRead as e:
        return ALL(*fixed, unknown(e.what, f"{e.call} was refused or not made")), []
    if lost:
        fixed.append(unknown(f"security group {lost[0]}", "it is mentioned but was not returned"))
    fixed_answer = ALL(*fixed)
    ports, used, unread_lists, nacl_blocked = [], [], [], False
    for proto in ("tcp", "udp"):
        for a, b in port_edges(net, groups, nacl):
            src, rules = everyone, []
            if sg_required:
                src, unread, rules = sg_sources(net, groups, proto, a, b)
                unread_lists += unread
            src = ip.intersect(ip.intersect(src, everyone), allowed_back or everyone)
            if not src:
                continue
            if nacl is not None:
                inside = nacl_pass(nacl, False, proto, a, b, src)
                reply = ip.EMPTY                                 # one open reply port is enough for an attacker
                for x, y in port_edges(net, [], nacl):
                    reply = ip.union(reply, nacl_pass(nacl, True, proto, x, y, inside))
                if not reply:
                    nacl_blocked = True
                    continue
                src = reply
            ports.append((proto, a, b, src))
            used += rules
    ports = _join(ports)
    if ports:
        why = f"{', '.join(sorted(set(used))) or 'no security group'} lets in {show_ports(ports)}"
        return ALL(fixed_answer, yes(why)), ports
    if unread_lists:
        return ALL(fixed_answer, unknown(f"prefix list {unread_lists[0]}", "its entries were not read")), []
    if nacl_blocked:
        return ALL(fixed_answer, no(f"{nacl['NetworkAclId']} drops the traffic")), []
    return ALL(fixed_answer, no(f"no rule in {', '.join(group_ids) or 'any group'} lets the internet in")), []


def _join(ports):
    out = []
    for p in ports:
        if out and out[-1][0] == p[0] and out[-1][2] + 1 == p[1] and out[-1][3] == p[3]:
            out[-1] = (p[0], out[-1][1], p[2], p[3])
        else:
            out.append(p)
    return out


def show_ports(ports):
    return "; ".join(f"{pr} {a if a == b else f'{a}-{b}'} from {ip.describe(s)}" for pr, a, b, s in ports)


def direct_doors(net: Net, instance_id):
    inst = net.instances[instance_id]
    state = inst["State"]["Name"]
    if state in ("terminated", "shutting-down"):
        return []
    doors = []
    try:
        cards = list(net.enis.values())
    except NotRead as e:
        return [Door("direct", instance_id, "", [], unknown(e.what, f"{e.call} was refused or not made"))]
    for e in cards:
        if e.get("Attachment", {}).get("InstanceId") != instance_id:
            continue
        gids = [g["GroupId"] for g in e["Groups"]]
        for pa in e["PrivateIpAddresses"]:
            public = pa.get("Association", {}).get("PublicIp")
            if not public:
                doors.append(Door("direct", instance_id, pa["PrivateIpAddress"], [], no(f"{pa['PrivateIpAddress']} has no public address")))
                continue
            a, ports = _entry_gates(net, e["SubnetId"], e["VpcId"], gids, 4, ip.INTERNET4)
            doors.append(Door("direct", instance_id, public, ports, ALL(yes(f"public address {public}"), a), state == "stopped"))
        for v6 in e.get("Ipv6Addresses", []):
            addr = v6["Ipv6Address"]
            if e.get("DenyAllIgwTraffic"):
                doors.append(Door("direct", instance_id, addr, [], no(f"{e['NetworkInterfaceId']} drops all internet gateway traffic")))
                continue
            try:
                blocks = net.vpcs[e["VpcId"]].get("Ipv6CidrBlockAssociationSet", [])
            except NotRead as x:
                doors.append(Door("direct", instance_id, addr, [], unknown("whether this IPv6 address is public", f"{x.call} was refused or not made")))
                continue
            private = any(ip.intersect(ip.cidr(addr), ip.cidr(b["Ipv6CidrBlock"])) and b.get("Ipv6AddressAttribute") == "private" for b in blocks)
            if private:
                doors.append(Door("direct", instance_id, addr, [], no(f"{addr} is a private IPv6 address")))
                continue
            a, ports = _entry_gates(net, e["SubnetId"], e["VpcId"], gids, 6, ip.INTERNET6)
            doors.append(Door("direct", instance_id, addr, ports, ALL(yes(f"public IPv6 address {addr}"), a), state == "stopped"))
    return doors


def lb_doors(net: Net, instance_id):
    try:
        return _lb_doors(net, instance_id)
    except NotRead as e:             # we do not know whether a load balancer leads here: nothing says it does
        return [Door("load balancer", instance_id, "", [], unknown(e.what, f"{e.call} was refused or not made", blind=True))]


def _lb_doors(net: Net, instance_id):
    doors = []
    for lb, port, tport, gates in lb_routes(net, instance_id):
        name = lb["LoadBalancerName"]
        front = [no(f"{name} is internal") if lb["Scheme"] != "internet-facing" else yes(f"{name} faces the internet")]
        needs_group = bool(lb.get("SecurityGroups")) or lb["Type"] == "application"      # a network load balancer may have none: then everyone gets in
        sides = []                                                                        # one open subnet is enough
        for z in lb["AvailabilityZones"]:
            ans, ports = _entry_gates(net, z["SubnetId"], lb["VpcId"], lb.get("SecurityGroups", []), 4, ip.INTERNET4, sg_required=needs_group)
            if ports and not any(p[0] == "tcp" and p[1] <= port <= p[2] for p in ports):
                ans = no(f"{', '.join(lb.get('SecurityGroups', []))} does not let the internet in on port {port}")
            sides.append(ans)
        a = ALL(*front, *gates, ANY(*sides))
        doors.append(_door(net, "load balancer", instance_id, lb.get("DNSName", name), tport, a, name, port))
    return doors


def _door(net, kind, instance_id, address, port, answer, via, outside_port):
    return Door(kind, instance_id, address, [("tcp", port, port, ip.INTERNET4)] if answer.value != DENIED else [], answer,
                net.instances[instance_id]["State"]["Name"] == "stopped", via, outside_port)


def cards_of(net, instance_id):
    return [e for e in net.enis.values() if e.get("Attachment", {}).get("InstanceId") == instance_id]


def lb_routes(net, instance_id):
    """Every (load balancer, listener port, target port, gates behind the front door) that leads to this server."""
    cards = cards_of(net, instance_id)
    ips = {p["PrivateIpAddress"] for e in cards for p in e["PrivateIpAddresses"]}
    for arn, tg in net.target_groups.items():
        for t in tg["Targets"]:
            if t["Id"] != instance_id and t["Id"] not in ips:
                continue
            for lb in net.load_balancers:
                for ls in lb["Listeners"]:
                    actions = ls["DefaultActions"] + [a for r in ls.get("Rules", []) for a in r["Actions"]]
                    fw = [g for a in actions if a["Type"] == "forward" for g in
                          (a.get("ForwardConfig", {}).get("TargetGroups") or [{"TargetGroupArn": a.get("TargetGroupArn"), "Weight": 1}])
                          if g["TargetGroupArn"] == arn]
                    if not fw:
                        continue
                    name, gates = lb["LoadBalancerName"], []
                    if lb["State"]["Code"] not in ("active", "active_impaired"):
                        gates.append(no(f"{name} is not active"))
                    if all(g.get("Weight", 1) == 0 for g in fw):
                        gates.append(no(f"{name} sends no traffic to this group (weight 0)"))
                    if t.get("State") == "unused":
                        gates.append(no(f"the server is registered but unused ({t.get('Reason', 'no zone in common')})"))
                    if any(a["Type"].startswith(("authenticate-", "jwt-")) for a in actions):
                        gates.append(unknown("sign-in at the load balancer", "a login step stands in front"))
                    gates.append(guarded(lb_to_server, net, lb, cards, t["Port"]))
                    yield lb, ls["Port"], t["Port"], gates


def lb_to_server(net, lb, cards, port):
    """The server must accept the load balancer: its group, its private addresses, or everyone."""
    zones = ip.union(*[ip.cidr(net.subnets[z["SubnetId"]]["CidrBlock"]) for z in lb["AvailabilityZones"]])
    parts = []
    for e in cards:
        groups = [net.security_groups[g["GroupId"]] for g in e["Groups"]]
        src, _, rules = sg_sources(net, groups, "tcp", port, port, set(lb.get("SecurityGroups", [])), zones)
        if not ip.intersect(src, zones):
            parts.append(no(f"{', '.join(g['GroupId'] for g in groups)} does not accept the load balancer on port {port}"))
            continue
        ways = []
        for z in lb["AvailabilityZones"]:
            ways.append(nacl_between(net, z["SubnetId"], e["SubnetId"], ip.cidr(net.subnets[z["SubnetId"]]["CidrBlock"]),
                                     ip.cidr(net.subnets[e["SubnetId"]]["CidrBlock"]), port, always=lb["Type"] == "classic"))
        parts.append(ALL(yes(f"{', '.join(rules)} accepts the load balancer on port {port}"), ANY(*ways)))
    return ANY(*parts)


def nacl_between(net, from_subnet, to_subnet, from_ips, to_ips, port, always=False):
    """Subnet filters act at the border of a subnet, so not inside one (a classic load balancer is the exception)."""
    if from_subnet == to_subnet and not always:
        return yes()
    a, b = nacl_of(net, from_subnet), nacl_of(net, to_subnet)
    if not (nacl_pass(a, True, "tcp", port, port, to_ips) and nacl_pass(b, False, "tcp", port, port, from_ips)):
        return no(f"a subnet filter drops port {port} between {from_subnet} and {to_subnet}")
    back = any(nacl_pass(b, True, "tcp", x, y, from_ips) and nacl_pass(a, False, "tcp", x, y, to_ips)
               for x, y in _two_filters(a, b))
    return yes() if back else no(f"a subnet filter drops the replies between {to_subnet} and {from_subnet}")


def _two_filters(a, b):
    cuts = {0, 65536} | {v for n in (a, b) for e in n["Entries"] if e.get("PortRange") for v in (e["PortRange"]["From"], e["PortRange"]["To"] + 1)}
    c = sorted(cuts)
    return [(x, y - 1) for x, y in zip(c, c[1:])]


def relay_doors(net: Net, instance_id):
    """Doors that need no public address and no route in the server's own subnet: Global Accelerator and CloudFront private origins."""
    try:
        return _relay_doors(net, instance_id)
    except NotRead as e:
        return [Door("relay", instance_id, "", [], unknown(e.what, f"{e.call} was refused or not made", blind=True))]


def _relay_doors(net, instance_id):
    doors, cards = [], cards_of(net, instance_id)
    behind = list(lb_routes(net, instance_id)) if len(net.accelerators) else []

    def open_to(who, group_ids, port, extra_groups=(), extra_lists=()):
        """Does one of these security groups accept `who` on this port? Prefix lists named in extra_lists count too."""
        groups = [net.security_groups[g] for g in group_ids]
        src, _, rules = sg_sources(net, groups, "tcp", port, port, set(extra_groups), who)
        named = any(pl["PrefixListId"] in extra_lists for g in groups for p in g["IpPermissions"]
                    if proto_ok(p["IpProtocol"], "tcp") and (str(p["IpProtocol"]) == "-1" or p["FromPort"] <= port <= p["ToPort"]) for pl in p.get("PrefixListIds", []))
        return yes(f"{', '.join(rules) or group_ids[0]} accepts it on port {port}") if ip.intersect(src, who) or named else no(f"{', '.join(group_ids)} does not accept it on port {port}")

    for acc in net.accelerators:
        for ls in acc["Listeners"]:
            for eg in ls["EndpointGroups"]:
                for ep in eg["EndpointDescriptions"]:
                    gates = [yes(f"accelerator {acc['Name']} listens on {ls['PortRanges'][0]['FromPort']}") if acc["Enabled"] else no(f"accelerator {acc['Name']} is off")]
                    if ep.get("Weight", 128) == 0:
                        gates.append(no("the accelerator gives this endpoint weight 0"))
                    for pr in ls["PortRanges"]:
                        port = next((o["EndpointPort"] for o in eg.get("PortOverrides", []) if o["ListenerPort"] == pr["FromPort"]), pr["FromPort"])
                        if ep["EndpointId"] == instance_id:                    # the real client address is kept, the subnet filter is skipped
                            for e in cards:
                                a = ALL(*gates, guarded(gate_igw, net, e["VpcId"]), guarded(gate_bpa, net, e["SubnetId"], e["VpcId"]),
                                        guarded(open_to, ip.INTERNET4, [g["GroupId"] for g in e["Groups"]], port))
                                doors.append(_door(net, "Global Accelerator", instance_id, acc.get("DnsName", ""), port, a, acc["Name"], pr["FromPort"]))
                        for lb, lport, tport, more in behind:
                            if ep["EndpointId"] == lb.get("LoadBalancerArn") and lport == port:
                                z = lb["AvailabilityZones"][0]["SubnetId"]
                                who = open_to(ip.INTERNET4, lb["SecurityGroups"], port) if lb.get("SecurityGroups") else yes()
                                doors.append(_door(net, "Global Accelerator", instance_id, acc.get("DnsName", ""), tport,
                                                   ALL(*gates, *more, who, guarded(gate_igw, net, lb["VpcId"]), guarded(gate_bpa, net, z, lb["VpcId"])), acc["Name"], pr["FromPort"]))
    for o in net.vpc_origins:
        live = [d for d in o["Distributions"] if d["Enabled"]]
        gates = [yes(f"distribution {live[0]['Id']} uses this server as a private origin") if live else no("no enabled distribution uses this origin")]
        for port in sorted({o["HTTPPort"], o["HTTPSPort"]}):
            if o["Arn"].endswith("/" + instance_id):
                for e in cards:
                    n = nacl_of(net, e["SubnetId"])                              # inbound rules are skipped, outbound ones are not
                    out = any(nacl_pass(n, True, "tcp", x, y, ip.INTERNET4) for x, y in _two_filters(n, n))
                    a = ALL(*gates, guarded(gate_igw, net, e["VpcId"]), guarded(gate_bpa, net, e["SubnetId"], e["VpcId"]),
                            yes() if out else no(f"{n['NetworkAclId']} lets no reply out"),
                            open_to(ip.INTERNET4, [g["GroupId"] for g in e["Groups"]], port, o.get("ServiceGroups", ()), o.get("CloudFrontLists", ())))
                    doors.append(_door(net, "CloudFront", instance_id, live[0]["Id"] if live else "", port, a, o["Id"], 443))
    return doors


# ---------------------------------------------------------------- inside the network
def inside(net: Net, instance_id, to, port):
    """Can this server open a connection to another server or a database in the same VPC?"""
    try:
        return _inside(net, instance_id, to, port)
    except NotRead as e:
        return unknown(e.what, f"{e.call} was refused or not made")


def _inside(net, instance_id, to, port):
    if to in net.databases:
        db = net.databases[to]
        port = port or db["Endpoint"]["Port"]
        groups = [g["VpcSecurityGroupId"] for g in db["VpcSecurityGroups"] if g["Status"] == "active"]
        ends = [(s["SubnetIdentifier"], None, groups) for s in db["DBSubnetGroup"]["Subnets"]]
        vpc = db["DBSubnetGroup"]["VpcId"]
    else:
        ends = [(e["SubnetId"], ip.union(*[ip.cidr(p["PrivateIpAddress"]) for p in e["PrivateIpAddresses"]]), [g["GroupId"] for g in e["Groups"]]) for e in cards_of(net, to)]
        vpc = cards_of(net, to)[0]["VpcId"]
    ways = []
    for a in cards_of(net, instance_id):
        if a["VpcId"] != vpc:
            ways.append(unknown("the link between the two VPCs", "peering and transit gateways are not read yet"))
            continue
        mine = ip.union(*[ip.cidr(p["PrivateIpAddress"]) for p in a["PrivateIpAddresses"]])
        my_groups = {g["GroupId"] for g in a["Groups"]}
        for subnet, addr, groups in ends:
            addr = addr or ip.cidr(net.subnets[subnet]["CidrBlock"])          # a database shows no address: any one in its subnet
            hit = longest_match(main_or_own_table(net, a["SubnetId"]), addr[0])
            local = yes() if hit and hit[1].get("GatewayId") == "local" else unknown("the appliance on the way", "a narrower route sends the traffic elsewhere first")
            egress = [dict(g, IpPermissions=g["IpPermissionsEgress"]) for g in (net.security_groups[x] for x in my_groups)]
            out, _, _ = sg_sources(net, egress, "tcp", port, port, set(groups), addr)
            into, _, rules = sg_sources(net, [net.security_groups[g] for g in groups], "tcp", port, port, my_groups, mine)
            ways.append(ALL(local, yes() if ip.intersect(out, addr) else no(f"{', '.join(sorted(my_groups))} lets nothing out to it on port {port}"),
                            yes(f"{', '.join(rules)} accepts this server on port {port}") if ip.intersect(into, mine) else no(f"{', '.join(groups)} does not accept this server on port {port}"),
                            nacl_between(net, a["SubnetId"], subnet, mine, addr, port)))
    return ANY(*ways)


def ways_in(net: Net, instance_id):
    """Every door with its answer. The server's own answer is the most open door."""
    doors = direct_doors(net, instance_id) + lb_doors(net, instance_id) + relay_doors(net, instance_id)
    return doors, ANY(*[d.answer for d in doors])
