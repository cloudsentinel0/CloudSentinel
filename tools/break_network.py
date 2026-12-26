"""Breaks the rules for the network, one at a time: `uv run python tools/break_network.py`."""

import sys

from breaking import Break, run

N, G, E, D, W = (f"network/{name}.py" for name in ("net", "gates", "entry", "direct", "ways"))
A = "account/network.py"
NEAR = {**dict.fromkeys((N, G, E, D), "tests/network/test_direct.py"), A: "tests/account/test_network.py"}

BREAKS = [
    # Gates that treat every source alike
    Break("no gateway is fine", G, 'return no(net.proof(f"{vpc} has no internet gateway", "internet_gateways"))', "return yes()"),
    Break("any state of a gateway", G, 'and link["State"] in ("available", "attached")', ""),
    Break("gateway of any network", G, 'if link["VpcId"] == vpc and', "if"),
    Break("another account's gateway is surely missing", G, 'return unknown(f"the internet gateway of {vpc}", "the network belongs to another account")', "return no()"),
    Break("the block is ignored", G, 'return no(net.proof(f"Block Public Access is on ({mode})", "bpa"))', "return yes()"),
    Break("left out for egress counts", G, 'if mode == "allow-egress" or state in', "if state in"),
    Break("a deleted exclusion counts", G, 'state in ("create-failed", "delete-complete", "disable-complete")', "False"),
    Break("a network can't be left out", G, "in (subnet, vpc)", "in (subnet,)"),
    Break("everybody is left out", G, 'if x["ResourceArn"].rpartition("/")[2] in (subnet, vpc)', "if True"),
    Break("a new mode of the block is on", G, 'if mode not in ("block-bidirectional", "block-ingress"):', "if False:"),
    Break("a block that is changing is settled", G, 'if net.bpa.get("State") == "update-in-progress":', "if False:"),
    Break("our block counts for another account", G, "    if net.is_foreign(subnet):\n        states", "    if False:\n        states"),
    Break("the gateway firewall is ignored", G, 'if kind in (None, "exclude", "az-unsupported"):', "if True:"),
    Break("a zone it can't cover is unknown", G, '"exclude", "az-unsupported"', '"exclude"'),
    Break("a watching firewall blocks", G, 'if watching and kind in ("bidirectional", "flexible"):', "if False:"),
    Break("its rules surely shut the door", G, 'if kind == "outbound-only" and settled and not watching:', "if settled and not watching:"),
    Break("a firewall being set up counts", G, 'if kind == "outbound-only" and settled and not watching:', 'if kind == "outbound-only" and not watching:'),
    Break("an appliance is ignored", G, 'if hit and route.get("GatewayId") != "local":', "if False:"),
    Break("an appliance for another subnet counts", G, 'if hit and route.get("GatewayId") != "local":', 'if route.get("GatewayId") != "local":'),
    Break("an unread list on the gateway is nothing", G, "        if unread:\n", "        if False:\n"),
    Break("another account has no appliance", G, "if net.is_foreign(subnet):\n        return unknown(\n            f\"whether", "if False:\n        return unknown(\n            f\"whether"),
    # Route tables
    Break("the main table is missed", N, 'if link.get("Main") and table["VpcId"] == vpc:', "if False:"),
    Break("the main table always counts", N, 'if link.get("SubnetId") == subnet:', "if False:"),
    Break("the main table of any network", N, 'if link.get("Main") and table["VpcId"] == vpc:', 'if link.get("Main"):'),
    Break("a dead route works", G, 'and route.get("State", "active") == "active"\n\n\ndef nacl_pass', "\n\n\ndef nacl_pass"),
    Break("any gateway leads out", G, 'return str(route.get("GatewayId", "")).startswith("igw-") and route', 'return "GatewayId" in route and route.get("GatewayId") != "local" and route'),
    Break("the wide route wins", N, "((last - first, rank), number,", "((first - last, rank), number,"),
    Break("learned routes come first", N, '2 if route.get("Origin")', "-1 if route.get(\"Origin\")"),
    Break("a list beats a written route", N, "parts, rank = found, 1", "parts, rank = found, -1"),
    Break("an unread list of a route is nothing", N, "unread.append((number, route))", "pass"),
    Break("an unread list can't take away", G, 'elif not str(route.get("GatewayId", "")).startswith("vpce-"):', "elif False:"),
    Break("S3's own list takes everything away", G, 'elif not str(route.get("GatewayId", "")).startswith("vpce-"):', "else:"),
    Break("the route doesn't cut the sources", E, "sure = EMPTY if self.no_filter else intersect(passed, self.replies)", "sure = EMPTY if self.no_filter else passed"),
    # Subnet filter
    Break("the order of lines doesn't matter", G, 'key=lambda e: e["RuleNumber"])', 'key=lambda e: e["RuleAction"])'),
    Break("the default filter is missed", N, 'if nacl.get("IsDefault") and nacl["VpcId"] == vpc:', "if False:"),
    Break("no reply is needed", E, "return out, lines_in, lines_out", "return inside, lines_in, lines_out"),
    Break("every reply port must be open", E, "out, lines_out = union(out, some), lines_out | lines", "out, lines_out = some, lines_out | lines"),
    Break("the filter's protocol is ignored", G, 'if not proto_ok(line["Protocol"], proto):', "if False:"),
    Break("the filter's port is ignored", G, 'if str(line["Protocol"]) != "-1" and ports and not', "if False and not"),
    Break("a new word in a filter is a deny", E, 'if odd := {line["RuleAction"] for line in nacl["Entries"]} - {"allow", "deny"}:', "if odd := ():"),
    Break("an unread filter is open", E, "sure = EMPTY if self.no_filter else", "sure ="),
    # Security groups
    Break("the group's protocol is ignored", G, 'if not proto_ok(rule["IpProtocol"], proto) or not', "if not"),
    Break("a named group is the internet", G, 'for pair in rule.get("UserIdGroupPairs", []) if pair["GroupId"] in member_sgs', 'or cidr("0.0.0.0/0") for pair in rule.get("UserIdGroupPairs", [])'),
    Break("an unread list lets nobody in", G, 'unread.append(named["PrefixListId"])', "pass"),
    Break("IPv6 rules are ignored", G, 'parts += [cidr(r["CidrIpv6"]) for r in rule.get("Ipv6Ranges", [])]', "pass"),
    Break("ports of a rule for everything count", N, 'if str(rule["IpProtocol"]) == "-1":', "if False:"),
    Break("a lost group is nothing", E, "gaps.append(_gap(gap))", "pass"),
    Break("a lost group hides the others", E, "found.append(net.one(\"security_groups\", name))", "found += [net.one(\"security_groups\", x) for x in ids if x == name and all(y in net.security_groups for y in ids)]"),
    Break("who is private can come from outside", E, "let_in = intersect(let_in, self.everyone) if", "let_in = let_in if"),
    # Addresses and state
    Break("DenyAllIgwTraffic is ignored", D, 'if card.get("DenyAllIgwTraffic"):', "if False:"),
    Break("a private range is public", D, 'if kinds == {"private"}:', "if False:"),
    Break("a local address is public", D, "if not intersect(cidr(address), INTERNET6):", "if False:"),
    Break("a new kind of range is public", D, 'if kinds - {"public"}:', "if False:"),
    Break("only the first address", D, 'enumerate(card.get("PrivateIpAddresses", [])):', 'enumerate(card.get("PrivateIpAddresses", [])[:1]):'),
    Break("an address prefix is missed", D, 'enumerate(card.get("Ipv6Prefixes", []))', "enumerate([])"),
    Break("an own pool is missed", D, 'if route.get("NetworkInterfaceId") == card and', "if False and"),
    Break("an own pool leads to every card", D, 'if route.get("NetworkInterfaceId") == card and', "if"),
    Break("a deleted server has doors", D, "if state in GONE:", "if False:"),
    Break("stopped isn't marked", D, "latent = state in STOPPED", "latent = False"),
    Break("no address at the next start", D, "if latent and len(cards) == 1 and", "if False and"),
    Break("an address at the next start with two cards", D, "if latent and len(cards) == 1 and", "if latent and"),
    Break("a server without cards has no door", D, "if not cards:", "if False:"),
    Break("a card of any server", N, 'if e.get("Attachment", {}).get("InstanceId") == server', 'if "Attachment" in e'),
    # What we don't know
    Break("what is not in a cut list isn't there", N, "if table in self.cut:", "if False:"),
    Break("a loose name is an empty record", N, "if found is None:\n            raise NotRead(\"its record\", f\"{thing} in", "if found is None:\n            return {}\n            raise NotRead(\"its record\", f\"{thing} in"),
    Break("cut cards are all cards", D, 'net.whole("enis")', "pass"),
    Break("other doors aren't named", W, "ANY(*(d.answer for d in doors), *later)", "ANY(*(d.answer for d in doors))"),
    Break("other doors look like a possible way", W, 'scope="account", blind=True', 'scope="account"'),
    Break("nothing is noted as cut", A, "self.cut[field] = ask", "pass"),
    Break("a cut address list counts as whole", A, " or not self.picture.complete(\"ec2\", operation, PrefixListId=name)", ""),
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/network", NEAR))
