# 05. "Can traffic get from here to there?"

Read this before steps 2, 13, 14 and 26 of `../PLAN.md`. The working models are `../reference/network.py` and `ipsets.py`. They
answer the 93 cases in `../research/network-cases.json` right. **But they are not right in 30 other situations**, found while writing
this part. Section 12 lists them, and they belong to the steps. Sources for the rules: `../research/01-ec2-data.md`, section 3.

## 1. The idea

- **Gates stand in a row.** A packet must get through every gate of a door. One shut gate shuts the door, even if we couldn't read
  another one. That is `ALL` from part 04.
- **Doors stand side by side.** A server can have several: its own address, a load balancer, an accelerator. The most open one
  counts. That is `ANY`.
- **We count addresses, we don't compare words.** The internet can be written as `0.0.0.0/0`, as two halves, or as a list. So every
  door starts with the set of all outside addresses, and every gate takes some away. Whoever is left can connect. **No gate ever
  puts addresses back.**

"Public address and port 22 open" is the usual check. It is wrong in both directions. Section 13 has 23 false alarms and 27 misses.

This part only says whether a connection can be made. Whether a program listens there and lets somebody in, AWS can't tell. That is
an assumption, and it stands on the path (06, `NET-FOOTHOLD`).

## 2. The shapes (`network/net.py`, step 13)

```python
Table = dict[str, dict]                # AWS's own records by ID, field names unchanged. Or an Unread

@dataclass(frozen=True, slots=True)
class Net:                             # the network of one account in one region
    account: str
    instances: Table; enis: Table; subnets: Table; vpcs: Table; route_tables: Table; nacls: Table
    security_groups: Table; internet_gateways: Table
    bpa: dict; bpa_exclusions: list[dict]
    prefix_lists: dict[str, AddressList]                 # name, owner, ranges. Only lists we have read
    load_balancers: list[dict]; target_groups: Table     # from step 14
    databases: Table                                     # from step 25
    accelerators: list[dict]; vpc_origins: list[dict]; classic: list[dict]; connect_endpoints: Table    # from step 26
    cut: Mapping[str, str]                               # lists of which only some pages came. Nothing may be "not there"
    places: Mapping[str, tuple[str, str]]                # ID or list -> (ask, pointer): where the record came from
    def proof(self, text: str, thing: str, below: str = "") -> Proof     # "/RouteTables/3" + "/Routes/1"

class Piece:                           # a stretch of ports with one answer
    proto: Literal["tcp", "udp"]; first: int; last: int
    sources: Ranges; lists: tuple[str, ...] = ()         # address lists these sources come from
class Gate: name: str; answer: Answer                    # "way back", and what we found there
class Door:
    kind: str                          # "direct", "load balancer", "Global Accelerator", "CloudFront" ...
    server: str; address: str
    ports: tuple[Piece, ...]           # what arrives at the server, and from whom
    gates: tuple[Gate, ...]            # in the order a packet meets them
    answer: Answer                     # ALL of the gates
    latent: bool = False               # the server is stopped. This is how it will be when it runs
    via: str = ""; outside: tuple[int, int] | None = None     # the balancer, and its port on the internet side
    maybe: tuple[Piece, ...] = ()      # more ports and sources, if something we couldn't read says so
    @property
    def shut_by(self) -> str | None    # the first gate that says no
```

The model has no `gates`, `maybe`, `lists` and `places`. The screens need them: each gate becomes one check of `DoorView` (00).

### Where the record comes from (`account/network.py`)

| Field | Calls | Step |
|---|---|---|
| `instances`, `enis` | `DescribeInstances`, `DescribeNetworkInterfaces`, both with `IncludeManagedResources` | 13 |
| `subnets`, `vpcs`, `route_tables`, `nacls`, `security_groups`, `internet_gateways` | The `Describe` call of that name | 13 |
| `bpa`, `bpa_exclusions` | `DescribeVpcBlockPublicAccessOptions`, `DescribeVpcBlockPublicAccessExclusions` | 13 |
| `prefix_lists` | `DescribeManagedPrefixLists` for the names, `GetManagedPrefixListEntries` for each list that a rule or a route names | 13 |
| `load_balancers` | `DescribeLoadBalancers`, and for each one its settings, listeners and rules | 14 |
| `target_groups` | `DescribeTargetGroups`, and for each one its settings and `DescribeTargetHealth` | 14 |
| `databases` | `DescribeDBInstances`, `DescribeDBClusters`. Until then `Unread`, so a question about one is unknown | 25 |
| `accelerators`, `vpc_origins`, `classic`, `connect_endpoints` | The batch 5 calls in the catalogue | 26 |

- A call that failed gives `Unread(call, "route tables")`, never an empty table. If only the rules of one listener failed, only that
  field is `Unread`.
- Records are not reshaped. One exception: settings that AWS sends as a list of `Key` and `Value` become a dict.
- The cases write the gateway firewall as `igw_firewall`. The test loader puts it where AWS has it: into the subnet's
  `NetworkFirewallConnectivityType`.

## 3. Files and functions

Names are the model's, so both can be read side by side. "New" means that the model doesn't have it.

```python
# network/addresses.py (step 2). Model: ipsets.py
Range = tuple[int, int, int]           # 4 or 6, first, last
Ranges = tuple[Range, ...]             # sorted, never overlapping or touching. The private _clean() takes care of it
EMPTY; INTERNET4; INTERNET6; INTERNET  # INTERNET4 leaves out private, shared, loopback, link-local and reserved ranges
def cidr(text: str) -> Ranges          # "10.0.1.0/24", also "10.0.1.7"
def union(*sets: Ranges) -> Ranges
def intersect(a: Ranges, b: Ranges) -> Ranges
def subtract(a: Ranges, b: Ranges) -> Ranges
def size(s: Ranges, family: int = 4) -> int
def crowd(s: Ranges) -> Literal["everyone", "many", "some", "nobody"]     # new, section 9
def describe(s: Ranges) -> str         # "the whole internet", "a large part of the internet", or the ranges. IPv6 too (the model: IPv4 only)
def text(r: Range) -> str

# network/net.py (step 13): the shapes above, and
def proto_ok(rule: str, proto: str) -> bool                               # "-1" is everything, "6" is "tcp"
def main_or_own_table(net, subnet) -> dict | None
def longest_match(table, address: Range) -> dict | None                   # the narrowest route
def nacl_of(net, subnet) -> dict | None                                   # its own filter, else the network's default one
def cards_of(net, server) -> list[dict]
def port_edges(groups, *nacls) -> list[tuple[int, int]]                   # also replaces the model's _two_filters
def join(pieces) -> tuple[Piece, ...]                                     # _join
def show_ports(pieces) -> str

# network/gates.py (step 13)
def gate_igw(net, vpc) -> Answer
def gate_bpa(net, subnet, vpc) -> Answer
def gate_igw_firewall(net, subnet, vpc) -> Answer
def gate_edge_route(net, subnet, vpc, family: int) -> Answer
def gate_route_back(net, subnet, sources) -> tuple[Answer, Ranges, Ranges]     # who surely gets a reply, and who may
def nacl_pass(nacl, egress: bool, proto, first, last, sources) -> tuple[Ranges, set[int]]      # and the lines used
def sg_sources(net, groups, proto, first, last, member_sgs=(), member_ips=EMPTY)
        -> tuple[Ranges, list[str], list[tuple[str, int]]]                # who gets in, lists not read, rules that fit

# network/entry.py (step 13)
def entry_gates(net, subnet, vpc, group_ids, everyone, sg_required=True) -> Entry      # gates 2 to 10, ports, maybe
        # Every port is worked out twice: who surely gets through, and who may because of something unread

# network/direct.py (step 13)
def public_addresses(net, card) -> list[tuple[str, int, Answer]]          # new: gate 1 for each address of a card
def direct_doors(net, server) -> list[Door]
def database_doors(net, database) -> list[Door]                           # new, step 25

# network/ways.py (step 13, grows in 14 and 26)
NOT_BUILT: tuple[str, ...]             # kinds of door we know of and don't look at yet
def ways_in(net, server) -> tuple[list[Door], Answer]

# network/balancer.py (step 14): which balancer leads here, and its front
def lb_doors(net, server) -> list[Door]
def lb_routes(net, server, latent, group, target) -> Iterator[Way | Door]     # a Door: a balancer we couldn't read

# network/listener.py (step 14): which rule takes a request, which target gets it
def protos(listener) -> tuple[Proto, ...]                                 # TCP_UDP is both
def listener_sources(net, listener, group, sources) -> tuple[Answer, Ranges, Ranges]     # section 5.2. Who surely, who may
def target_answer(net, group, target, others, *, stopped) -> Answer       # section 5.3

# network/arrive.py (step 14): from the balancer to its target
class Way: balancer; listener; group; target
class End: name; subnet; address: Ranges; groups; has_groups              # a server's card, or a second balancer
def keeps_client(way, client: int, target: int) -> bool                   # section 5.4. IPv4 or IPv6 on each side
def balancer_addresses(net, lb, subnet) -> Ranges
def lb_to_server(net, way, proto, subnet, sources, end) -> tuple[Answer, Ranges, Ranges]

# network/inside.py (step 14)
def part(passes, possible, passed, shut, doubt) -> Answer                 # section 8
def nacl_between(net, start, end, from_ips, to_ips, port, proto="tcp", always=False) -> Answer
def inside(net, server, to, port=None) -> Answer

# network/relays.py (step 26)
def relay_doors(net, server) -> list[Door]                                # with _relay_doors
def open_to(net, sources, group_ids, proto, port, extra_groups=(), extra_lists=()) -> tuple[Answer, Ranges]
def classic_doors(net, server) -> list[Door]                              # new
def tunnel(net, endpoint, server, port=22) -> Answer                      # new: Instance Connect endpoint

# account/network.py (steps 13, 14, 25, 26)
def build_net(picture: Picture, account: str) -> Net      # the picture knows its region
```

`network/` imports only `answers` and `ids`. No AWS, no settings, no clock. `entry_gates` remembers its result per subnet, set of
groups and address family, because many servers share them.

## 4. The direct door: ten gates

One door per public address. `direct_doors` goes through every card of the server, on every card through every private IPv4 address,
every IPv6 address and every IPv6 prefix. In the order a packet meets them:

| # | Gate, function | Passes if | Trap |
|---|---|---|---|
| 1 | **Address**, `public_addresses` | IPv4: this private address has a public partner (`Association.PublicIp`), or a route table with an own address pool (`PublicIpv4Pool`) sends a range to this card. IPv6: the block isn't marked `private`, and the card's `DenyAllIgwTraffic` isn't true | The server's `PublicIpAddress` shows only one address of one card. And how an address looks says nothing: a network may use public-looking ranges inside |
| 2 | **Internet gateway**, `gate_igw` | One is attached to the network (`available` or `attached`) | An egress-only gateway doesn't count |
| 3 | **Region-wide block**, `gate_bpa` | Mode `off`, or the subnet or the network has an exclusion `allow-bidirectional` in state `create-complete` or `update-complete` | `allow-egress` only lets traffic out. Deleted exclusions stay in the list for a while. A state that ends in `-in-progress`: unknown |
| 4 | **Firewall on the gateway** (preview), `gate_igw_firewall` | The subnet's `NetworkFirewallConnectivityType` is missing, `exclude` or `az-unsupported`, or the network's `FirewallMode` is `monitor` | `outbound-only`: no. `bidirectional`, `flexible`: unknown, its rules decide and we don't read them. `FirewallOnboardingStatus` `pending` or `disabling`: unknown |
| 5 | **Route table of the gateway**, `gate_edge_route` | No route there sends this subnet's traffic to an appliance | If one does: unknown, the appliance decides. Such a table looks like one without a subnet. Compare with the subnet's IPv4 or IPv6 range, whichever the door uses. An IPv6-only subnet has no `CidrBlock` |
| 6 | **Subnet filter, in**, `nacl_pass` | The first rule by number that fits says allow | A later rule changes nothing. No fitting rule = no. The subnet's own filter, else the network's default one |
| 7 | **Security groups, in**, `sg_sources` | Any rule of any group **on this card** lets the source in | The groups listed at the server are those of the first card only. A rule that names another group covers only its members' **private** addresses, so never the internet |
| 8 | Security groups, out | Always. Groups remember connections | No function. Don't check it by mistake |
| 9 | **Subnet filter, out**, `nacl_pass` | The reply may go to at least **one** port | Attackers choose the port they come from. One open port is enough |
| 10 | **Way back**, `gate_route_back` | For this source, the narrowest route is an `active` one to an `igw-` | The subnet's own table, else the network's **main** table. The API gives no subnet ID for the main one. A route for a small range makes the crowd smaller, it doesn't shut the door |

**Gate 10 in detail:** take the routes from narrow to wide. Each one takes its range out of what is left. Only active routes to an
internet gateway put it on the list of those who get a reply. Routes to a NAT gateway, a peering, an endpoint, and routes in state
`blackhole` or `filtered` take their range away and give nothing.

**Where matching goes wrong:**

- A group rule with protocol `-1` means all protocols and all ports. Then `FromPort` and `ToPort` are missing.
- For ICMP these two fields are type and code, not ports. "Only ping is open" is never a door.
- Subnet filters write the protocol as a number in text: `"6"` is TCP, `"17"` UDP, `"-1"` everything.
- Ports are cut into pieces wherever a rule starts or ends. Inside a piece, each rule covers all of it or nothing.
- IPv4 and IPv6 rules are separate lines in groups, filters and routes.
- **A value we don't know** (a new firewall type, a new action, a new condition) gives "unknown" with its name. Never "no".

What the lab's server gives, as the text of each gate:

```text
direct door at 203.0.113.10: allowed
  address              203.0.113.10 belongs to 10.0.1.10 on the server's card
  internet gateway     igw-0a1b… is attached to vpc-0a1b…
  region-wide block    Block Public Access is off
  subnet filter        lets the traffic in, and replies out
  security groups      sg-0a1b… lets in tcp 22, 3306 and 8080 from the whole internet
  way back             rtb-0a1b… sends replies through an internet gateway
load balancer door at acme-payments-edge-prod-alb: denied
  security groups      sg-0a1b… does not let the internet in on port 80
```

## 5. The load balancer door (step 14)

### 5.1 In order

| # | Check | Passes if | Trap |
|---|---|---|---|
| 1 | Front | `internet-facing`, state `active` or `active_impaired`. Type `gateway` is never a door | An internal balancer can have a public name. It leads to private addresses |
| 2 | Address family | `ipv4`: one door. `dualstack`: IPv4 and IPv6 are two doors. `dualstack-without-public-ipv4`: only IPv6 from outside. For IPv6, `ipv6.deny_all_igw_traffic` must be false | The model only looks at IPv4 |
| 3 | Gates 2 to 10 | `entry_gates` for each subnet **of the balancer**, with the balancer's groups, the listener's port and its protocol. One open subnet is enough, and the door shows the gates of that one | A network balancer without any group lets everyone in. The region-wide block may be lifted for one balancer subnet only: that is enough |
| 4 | Listener and rules | 5.2 | |
| 5 | Target | 5.3 | |
| 6 | Balancer to server | 5.4 | |

**The sources that are left after 3 and 4 are the sources of the door.** The model starts again with "everyone" here. So an internal
tool behind a balancer that only lets in one office was reported as open to the world (N103). This is common, get it right first.

The door shows both ports: "internet port 443 leads to port 8080 on this server". `UDP`, `TCP_UDP` and `QUIC` listeners are doors for
udp.

### 5.2 Listener rules (`listener_sources`)

Take the rules by priority and the default action last, like the lines of a subnet filter:

1. The rule's sources are what is left, cut down to its `source-ip` ranges if it has that condition.
2. It forwards to our target group with a weight above 0: these sources get in. Behind a sign-in (`authenticate-…`,
   `jwt-validation`) the answer for them is unknown. A redirect, a fixed answer or weight 0 lets nobody in.
3. Does **every** request from these sources fit the rule? Only if it has no other condition, or the path or host is `*` (or `/*`).
   Then the sources are used up, and later rules never see them.
4. All other conditions (host, path, header, method, query) are written by the client. The attacker decides whether they fit. So
   they protect nothing, and they use up nothing.

One rule with a login and another one without it: the door is open (N106). `MutualAuthentication` in mode `verify` wants a client
certificate: unknown for the whole listener. Mode `passthrough` checks nothing. On a network balancer, `source-ip` only tells IPv4
from IPv6 (`IpAddressType`), and there are rules only on a dualstack one. For the others `DescribeRules` isn't asked.

Two gates can each be open for somebody, and shut together: the group lets in office A, the rule only office B. Then a last gate
"all together" says no.

### 5.3 The target (`target_answer`)

| State | Answer |
|---|---|
| `healthy`, `initial`, `unavailable` | yes |
| `unhealthy`, `unhealthy.draining` | yes. If **all** are unhealthy, the balancer sends to all of them. If others are healthy, the text adds "right now the balancer sends nothing to it, because it is unhealthy" |
| `unused`, reason `Target.InvalidState`, and the server is stopped | yes, `latent` |
| `unused`, any other reason | no, with the reason: not registered, or a zone that the balancer doesn't use |
| `draining` | no: it is being taken out and gets no new requests |

### 5.4 From the balancer to the server (`lb_to_server`)

| Point | Rule |
|---|---|
| Port | The target's registered port, not the listener's |
| Which card | Registered by server ID: the **first card** (`DeviceIndex` 0) with its main address. By address: the card with that address **in the target group's network**. Many networks use the same private ranges, so the address alone may be another server |
| Who arrives | Application balancer: always the balancer. Network balancer: the **real client** if it keeps the address, else the balancer. It keeps it if `preserve_client_ip.enabled` says so. Not set: yes for targets by server ID, no for targets by address. For `UDP`, `TCP_UDP`, `QUIC`, `TCP_QUIC` and for `alb` targets always yes. From IPv6 to IPv4, or back, always no ([AWS](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)) |
| What the server's groups must accept | The balancer's group (always enough), or the address that arrives. With real client addresses, the door's sources are cut down to those the server's groups let in |
| The balancer's own addresses | From its network cards (description starts with `ELB app/` or `ELB net/` and the balancer's name). Not found: its subnets' ranges, with the "part" rule of section 8 |
| Subnet filters | `nacl_between`, from the balancer's subnet to the server's and back. With real client addresses, the server's filter must let in the client |

No public address and no internet route is needed on the server's side.

**A network balancer in front of an application balancer** (`TargetType` is `alb`): the front is the network balancer, the
application balancer may be internal. Its group must accept the client or the network balancer's group. Then go on at 5.2 with the
listener on the target's port. `via` names both.

**Built differently than planned:** the card of a target by server ID counts only if its `DeviceIndex` is 0. If the list of cards is cut
and the first one is missing, the answer is unknown, not the second card's.

**Each balancer is guarded alone.** A balancer we couldn't read gives one more, unknown door. It never hides an open one (N117).

## 6. Global Accelerator and CloudFront (step 26)

Both reach servers with no public address and no internet route. An attached internet gateway is enough.

| | Global Accelerator | CloudFront private origin |
|---|---|---|
| Switched on | `Enabled`, endpoint weight above 0, `TrafficDialPercentage` above 0 | At least one distribution that uses the origin is enabled |
| Region-wide block | Stops it | Stops it |
| Subnet filter | **Skipped** when the client's address is kept | In: **skipped**. Out: counts |
| Server's groups must accept | The real client, or the accelerator's own group | CloudFront's address list, or CloudFront's own group |
| Who gets in | Those the server's groups let in (N121) | Anyone, through CloudFront |
| Port | Listener port, unless `PortOverrides` changes it. A listener has **ranges**, so cut them like group rules (N122) | `HTTPPort`, `HTTPSPort` or both, as `OriginProtocolPolicy` says |
| Leads to | Server, load balancer or Elastic IP | Server or load balancer (N124). Behind a balancer go on at 5.2 |

- `ClientIPPreservationEnabled` is false: packets arrive from the accelerator's own addresses. A group that lets in only the
  accelerator's list is then open to anyone, through the accelerator.
- CloudFront's list may be unreadable. Its ID is enough, because we know what it stands for (N72).
- A group that names the whole CloudFront list also lets in other people's CloudFront sites. CloudFront's own group doesn't. Say so.
- Each accelerator and each origin is guarded alone (N123).

## 7. The other doors

| Door | Step | What this part says | What really decides |
|---|---|---|---|
| Classic load balancer | 26 | Like section 5, without rules and target groups. The subnet filter acts **even inside one subnet** (`always=True`, N83) | |
| API Gateway link | 26 | REST: the link names its network balancer, so unknown. HTTP: only the link's subnets and groups are known, so a blind unknown | The API's route and its authorizer. We don't read them |
| Verified Access | 26 | Unknown, also while the region-wide block is on | Its policy. Without one, everything is denied |
| Lattice | 26 | Not a door from the internet. A note: "other networks can reach it through Lattice" | Its policy, and which networks are connected |
| Endpoint service (PrivateLink) | 26 | A door for **other AWS accounts**, never for the internet | Who is allowed (`*` = any account), `AcceptanceRequired`. The balancer's groups only count if `EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic` is on |
| Instance Connect endpoint | 26 | `tunnel`: endpoint's group out, server's group in, subnet filter between them | A permission. Part of `ssh_open_for` (06) |
| Systems Manager | 22 | Nothing. It needs no open port | A permission, agent online. Own attack steps (06) |
| Launch template | 26 | Build a pretend card from the template and run `direct_doors` on a copy. Public address: the template's setting, else the subnet's `MapPublicIpOnLaunch` | Finding `next-server-exposed` (07) |
| Peering, transit gateway, VPN, own data centre | later | Unknown between two networks | |
| Serial console | not in version 1 | Nothing | Account switch, permission, a password on the machine |

## 8. Inside: from a server to a server or a database (step 14)

The question `inside(I, D)` (06) asks it from step 25 on. The function and its cases come in step 14. `reaches_db(E, D)` uses
`database_doors` instead.

| # | Check | Rule |
|---|---|---|
| 1 | Both ends | Every card of the server with every card of the target. One pair that works is enough |
| 2 | Same network | Another network: unknown, "peering and transit gateways aren't read yet" |
| 3 | Route | For the target's address the narrowest route in the server's table is `local`. Any other: unknown, an appliance stands in between |
| 4 | Server's groups, **out** | A rule on the way out names the target's address, its group, or a list with it. Easy to forget |
| 5 | Subnet filters | `nacl_between`: out of one, into the other, and one reply port back. Not inside one subnet |
| 6 | Target's groups, **in** | A rule names the server's private address, or a group that is on **this card** of the server |

**The "part" rule.** Often we know only a range, not the exact address. Then: the whole range passes = yes, nothing passes = no, a
part of it passes = unknown. The model said yes for a part (N120).

**Databases** (`DBInstance` shows no card):

| Point | Rule |
|---|---|
| Groups | `VpcSecurityGroups` with status `active` |
| Port | `Endpoint.Port` |
| Where it is | The subnets of its subnet group **in its own zone** (`AvailabilityZone`). If more than one is left and they give different answers: unknown (N119) |
| Exact address | A card with `RequesterId` `amazon-rds`, the same groups and a fitting subnet, if it fits only one database. Else the subnet's range |
| From the internet (`database_doors`, step 25) | `PubliclyAccessible` is true **and** gates 2 to 10 pass for its subnets, groups and port. The switch alone opens nothing |
| Aurora without a network, or with the Data API | No group protects it. Permissions do (06) |

The answer says "can connect", never "can read". Signing in is another step.

## 9. Adding up

| Most open door | Meaning for the server (state: 07, section 12) |
|---|---|
| allowed | There is a way in |
| unknown, and something we read says yes | A possible way in |
| only blind unknowns | No way in found. What we couldn't see is an open end |
| denied | No way in. `shut_by` of each door says what holds it shut |

**Kinds that aren't built yet** (`NOT_BUILT`) each add one blind unknown with `scope="account"` and **no server name** in `what`. So
they show up once under "What we read", not once per server. The text of a closed server says "Not looked at yet: Global
Accelerator, CloudFront private origins". Never silence.

**How many can come in** (`crowd`). The question takes `own_addresses` out first. Nothing left means no.

| `crowd` | When | Text | Rating (07) |
|---|---|---|---|
| everyone | Nothing is missing | "the whole internet" | by port |
| many | 2^24 IPv4 addresses or more, or an IPv6 range wider than /32, or CloudFront's list | "a large part of the internet", "anyone, through CloudFront" | by port. Anyone can rent a computer there |
| some | Less | The ranges themselves: "198.51.100.0/24" | low |

With "some", `reaches` still says yes, but no text may say "the internet".

**A stopped server** is judged as if it ran, and its doors are `latent`. Part 07 shows it as closed, with "stopped" as what holds it
shut.

- `stopping` counts as stopped, `pending` as running. `shutting-down` and `terminated` have no doors.
- An Elastic IP stays. An automatic public address is given back at the stop, and AWS gives a new one only if the server has a single card. So if a
  stopped server has no public address, and gates 2 to 10 of its first card are open: unknown, "it may get a public address at the
  next start" (N100). Not a no.

**After a fix:** a changed group rule doesn't cut connections that are already open, and AWS needs a moment to spread changes. The
fix text says: "New connections are shut out. Open ones can stay open."

## 10. When something can't be read

| Not read | Then |
|---|---|
| Network cards | Unknown for every server |
| Groups, route tables, subnet filters, gateways, region-wide block | Unknown, **unless another gate says a sure no** (N91) |
| An address list named by a group rule | Unknown only for that rule's ports. Ports that other rules open stay open, and the list's ports go into `maybe` (N99) |
| An address list named by a route | A route to a gateway endpoint: ignored, that list only holds S3's or DynamoDB's addresses (N95). A route to anything else: unknown, the list may take any address away. The internet route itself: unknown, not "no route" (N94) |
| A list in a rule on the way out, or into a database | Unknown, not no (N118) |
| A group on a card that AWS didn't return | Its ports are only possible. What the card's other groups open stays open: groups add up |
| A gateway, table or filter missing for a subnet of **another account** (`OwnerId`) | Unknown. We may not be allowed to see it (N101) |
| Only some pages of a list came | What is in it counts. Whatever would rest on "not in the list" is unknown (`Net.whole`) |
| Balancers, listeners, targets | A blind unknown for that balancer only (N92, N117) |
| Balancers, but no target group holds the server | Sure: no such door (N93) |
| Servers | Nothing can be judged. One open end: "servers" |

## 11. Words

| Say | Not |
|---|---|
| "The network lets the internet reach port 22 of acme-web-1" | "is hackable", "is exposed", "SSH is open", "can be broken into" |
| "The network lets 198.51.100.0/24 reach port 22" | "is public" |
| "Internet port 443 of acme-alb leads to port 8080 on acme-web-1" | "port 8080 is open" |
| "We found no way in from the internet" and what we didn't look at | "safe", "secure", "protected", "unreachable" |
| "We couldn't read the route tables, so this may be open" | "no route" |
| "Can connect to the database" | "can read the database" |
| "When it runs, the network lets ..." | anything that sounds like now |
| "Attached to nothing right now" | "unused" |

A proof names the record: "sg-01ab, rule 2: tcp 22 from 0.0.0.0/0". A no names the gate: "Shut by the way back: rtb-01ab has no route
to an internet gateway".

## 12. Where the model is wrong: 31 new cases

Tried on the model on 2026-12-25. Add each one to the case file **first**, see it fail, then write the rule. N95 is right already and
stays as a guard. The "right" column comes from the research and from AWS's field descriptions in boto3, not from a real account. They are ready to use in `../research/network-cases-new.json`, same format and same base network. `../reference/README.md` says how
to run them against the model. So
find AWS's page for each one when you add it, and put the link next to the case. If the page says something else, the page wins.

| Case | Step | Situation | Right | The model |
|---|---|---|---|---|
| N94 | 13 | The internet route names a list we couldn't read | unknown | denied |
| N95 | 13 | S3 route with an unread list, next to a normal internet route | allowed | allowed |
| N96 | 13 | Own address range is routed to the card (BYOIP) | allowed | denied |
| N97 | 13 | Card holds an IPv6 prefix, no single address | allowed | denied |
| N98 | 13 | Subnet with IPv6 only, open | allowed | crashes, no `CidrBlock` |
| N99 | 13 | Port 22 open, port 3389 names an unread list | allowed on 22, 3389 in `maybe` | says nothing about 3389 |
| N100 | 13 | Stopped server whose automatic address is gone | unknown | denied |
| N101 | 13 | Subnet of another account, no gateway visible | unknown | denied |
| N102 | 13 | Gateway firewall: `az-unsupported` | allowed | unknown |
| N103 | 14 | The balancer's group lets in one office | allowed, 256 addresses | the whole internet |
| N104 | 14 | A rule forwards only for one office (`source-ip`) | allowed, 256 addresses | the whole internet |
| N105 | 14 | First rule fits everything and gives a fixed answer | denied | allowed |
| N106 | 14 | Login on the default action, another rule without | allowed | unknown |
| N107 | 14 | Listener wants a client certificate | unknown | allowed |
| N108 | 14 | Client address kept, server accepts only the balancer's subnet | denied | allowed |
| N109 | 14 | Client address kept, server accepts one office | allowed, 256 addresses | denied |
| N110 | 14 | Public network balancer before an internal application balancer | allowed | denied |
| N111 | 14 | UDP listener | allowed, udp 8080 | denied |
| N112 | 14 | Balancer open over IPv6 only | allowed | denied |
| N113 | 14 | Stopped server behind a balancer | allowed, `latent` | denied |
| N114 | 14 | Target is `draining` | denied | allowed |
| N115 | 14 | Target by address, the server with that address is in another network | denied | allowed |
| N116 | 14 | Target by server ID, only the second card's group accepts | denied | allowed |
| N117 | 14 | One balancer open, the listeners of another refused | allowed, and one unknown door | unknown |
| N118 | 14 | Database accepts a list we couldn't read | unknown | denied |
| N119 | 14 | Database in one of two subnets, one is shut, zone not known | unknown | allowed |
| N120 | 14 | Server may only talk to one address in the database's subnet | unknown | allowed |
| N121 | 26 | Accelerator, the server's group lets in one office | allowed, 256 addresses | the whole internet |
| N122 | 26 | Accelerator listens on 8000 to 8100, the server on 8080 | allowed on 8080 | denied |
| N123 | 26 | One accelerator open, the ports of another refused | allowed, and one unknown door | unknown |
| N124 | 26 | CloudFront private origin is an internal balancer | allowed | denied |

## 13. Every false alarm and every miss

### False alarms: a simple check says "reachable", and it isn't

| # | Situation | Step | Cases |
|---|---|---|---|
| FP1 | Public address and open group, but no internet route | 13 | N03 |
| FP2 | Subnet without its own route table: the main one counts | 13 | N04, N05 |
| FP3 | Route is a `blackhole`, or leads to a NAT or egress-only gateway | 13 | N06, N07, N48 |
| FP4 | Internet route for a small range only | 13 | N08, N09 |
| FP5 | Subnet filter denies first, or lets no reply out | 13 | N27 to N31, N33 to N35 |
| FP6 | Region-wide block is on | 13 | N17 to N22 |
| FP7 | Gateway firewall, outgoing only | 13 | N24, N25, N102 |
| FP8 | Gateway's route table sends traffic to an appliance | 13 | N26: unknown |
| FP9 | The open group is on another card | 13, 14 | N14, N116 |
| FP10 | Card drops all internet traffic (`DenyAllIgwTraffic`) | 13 | N50 |
| FP11 | IPv6 address from a private block | 13 | N49 |
| FP12 | Server is stopped | 13, 14 | N15, N100, N113 |
| FP13 | Group lets in another group whose member has a public address | 13 | N38 |
| FP14 | Group named across regions, appliances or transit gateways | later | Until then unknown between two networks |
| FP15 | Internal balancer with a public name | 14 | N51 |
| FP16 | Listener only redirects, answers itself, or gives weight 0 | 14 | N52, N53, N105 |
| FP17 | Target in a zone the balancer doesn't use | 14 | N55 |
| FP18 | Classic balancer in the same subnet: the filter still acts | 26 | N83 |
| FP19 | A is peered with B, B with C. A doesn't reach C | later | Until then unknown |
| FP20 | Database is marked public, but sits in private subnets | 25 | Test of `database_doors` |
| FP21 | A NAT gateway has a public address | 13 | Only cards attached to a server are doors. Own test |
| FP22 | Own address range that isn't announced to the internet | later | We say reachable. Needs `ec2:DescribeByoipCidrs`, not in the catalogue |
| FP23 | Snapshot is public while "block all sharing" is on | 25 | Not network, see 06 |

### Misses: a simple check says "not reachable", and it is

| # | Situation | Step | Cases |
|---|---|---|---|
| FN1 | Private server behind Global Accelerator | 26 | N65 to N69, N121 to N123 |
| FN2 | Private server behind a CloudFront private origin | 26 | N70 to N75, N124 |
| FN3 | Private server behind a load balancer | 14 | N02, N54, N61, N63, N110 |
| FN4 | Network balancer without a group | 14 | N62 |
| FN5 | All targets are unhealthy | 14 | N56 |
| FN6 | Region-wide block is on, one balancer subnet is excluded | 14 | N23 |
| FN7 | Only IPv6 | 13, 14 | N46, N47, N97, N98, N112 |
| FN8 | Second card or second address holds the public address | 13 | N12, N13 |
| FN9 | Own address range routed to the card | 13 | N96 |
| FN10 | Rule for all protocols, or a wide range of ports | 13 | N39, N40 |
| FN11 | Rule names an address list | 13 | N43, N44, N99 |
| FN12 | The internet written in pieces, or as a provider's ranges | 2, 13 | N41, and `crowd` |
| FN13 | Several groups on one card add up | 13 | N42 |
| FN14 | Only one reply port is open | 13 | N32 |
| FN15 | Same subnet: the filter doesn't act | 14 | N81, N82 |
| FN16 | Servers that AWS manages are hidden by default | 4 | Always sent: `IncludeManagedResources` |
| FN17 | No open port, but Systems Manager is online | 22 | 06 |
| FN18 | No role, but Default Host Management gives one | 22 | 06 |
| FN19 | An Instance Connect endpoint | 26 | `tunnel` |
| FN20 | Behind an endpoint service: other accounts get in | 26 | Section 7 |
| FN21 | Group is shared with or linked to another network | 13, 14 | Membership is read from the cards. A group we can't see: unknown |
| FN22 | Gateway firewall type `flexible` gives a way **out** | later | Only the way out |
| FN23 | Aurora without a network, or with the Data API | 25 | Permissions decide |
| FN24 | The launch template is more open than the server | 26 | Section 7 |
| FN25 | Network uses unusual private ranges | 13 | Gate 1 asks for the public partner, never for the look. Own test |
| FN26 | Subnet belongs to another account | 13 | N101 |
| FN27 | `SourceDestCheck` is off: it may pass traffic on | later | A note on the server, no answer |

## 14. Built in three steps

What isn't built gives "unknown". So a half-finished version is useful and never wrong. The numbers come from running the model with
the later doors switched off.

| Step | Cases from the file | New cases | Of the 93: right | unknown | wrong |
|---|---|---|---|---|---|
| 13 | 55: N01, N03 to N22, N24 to N50, N85 to N91 | 9: N94 to N102 | 32 | 61 | 0 |
| 14 | 26: N02, N23, N51 to N64, N76 to N82, N84, N92, N93 | 18: N103 to N120 | 47 | 46 | 0 |
| 26 | 12: N65 to N75, N83 | 4: N121 to N124 | 93 | 0 | 0 |

The step's own cases are run against the doors that exist: in step 13 `direct_doors` alone, in step 14 with `lb_doors` and `inside`,
from step 26 on `ways_in`. With that, 55, then 81, then 93 are right.

**Order of work in each step:** new cases into the file, shapes, one gate at a time with its cases, `build_net`, the saved lab, broken
versions.

## 15. Tests

1. **The cases:** 93 and 31 new ones, one test per case, so a failure names the case.
2. **Address sets** (step 2): 10,000 random sets against Python's `ipaddress`, address by address in a small range.
3. **Broken on purpose:** `tools/break_network.py`, from `reference/checks/mutate_network.py`. Each broken version must make at least
   one case fail. The cases of its own step or an earlier one are enough, that was checked.

| Step | Broken versions | Where |
|---|---|---|
| 13 | 27 | Gates 2 to 5: 8. Route tables: 4. Subnet filter: 3. Joining the gates: 3. Groups: 4. Addresses and state: 5 |
| 14 | 17 | Front: 4. Listener, rules, target: 6. Balancer to server: 1. Between subnets: 2. Inside: 3. Unread balancers: 1 |
| 26 | 7 | Accelerator: 3. CloudFront: 3. Classic balancer: 1 |

   Every rule that a new case brings gets a broken version too.

4. **Rules that hold for every network** (Hypothesis, on random mixes of the cases' changes):
   - The order of records, rules and cards never matters.
   - `0.0.0.0/0` written as two halves gives the same answer. So does a port range cut in two.
   - Taking away an allow rule never opens anything. Adding a deny line to a subnet filter never does either.
   - **Making a table unreadable (all but the servers) gives the same answer or "unknown", never the opposite one.**
   - No door has a source that the groups at its front don't let in: for a direct door the server's, else the balancer's.
5. **The record:** `build_net` from the saved lab. Then every network call refused, one at a time: never a "no" that was a "yes".
6. **Against real life:** section 16.

## 16. AWS as the judge (owner only)

AWS's Reachability Analyzer answers the same question from the same settings. It costs $0.10 per question and creates two small
records in the account, so it needs an administrator sign-in, **not** CloudSentinel's. **Claude never runs it.** Only in the lab account.

```bash
aws ec2 create-network-insights-path --source <internet gateway ID> --destination <server ID> --protocol tcp --destination-port 22
aws ec2 start-network-insights-analysis --network-insights-path-id <path ID>
aws ec2 describe-network-insights-analyses --network-insights-analysis-ids <analysis ID>
aws ec2 delete-network-insights-analysis --network-insights-analysis-id <analysis ID>
aws ec2 delete-network-insights-path --network-insights-path-id <path ID>
```

1. After step 18, with the lab up: ask for the open door and for one shut by each of route, group and subnet filter. Four questions,
   $0.40. About 20 cover all IPv4 cases that can be built.
2. It can't judge IPv6, accelerators, CloudFront, target health and hidden servers. For those: start a small listener on the server
   and connect from outside. A silent port alone proves nothing, maybe nobody listens.
3. If they disagree: a real connection beats the analyzer, the analyzer beats our code. Our mistake becomes a new case.
4. Before a result is saved in `tests/`: account number to 111122223333, names to `acme`.

Turning on the region-wide block cuts off **every** server in that region. Never test it where something real runs.

## 17. Not sure even after reading AWS's pages

These stay "unknown", or carry a note, until the owner has tested them: a gateway firewall in `monitor` mode with an `outbound-only`
subnet, whether the region-wide block
stops API Gateway links and Lattice, which card an accelerator uses when a server has several, and balancers that don't send traffic
across zones (we may say open for a server in another zone). A web firewall (WAF) in front of a balancer isn't read. The door stays
open, and "What we read" says so.

## 18. Done when

**Step 2**
- [ ] 10,000 random address sets agree with `ipaddress`. `crowd` and `describe` are right for IPv4 and IPv6.

**Step 13**
- [x] 55 cases and N94 to N102 are right, all 93 give 0 wrong. All 27 broken versions are noticed.
- [x] The saved lab gives one open door: 203.0.113.10, tcp 22, 3306 and 8080, the whole internet, with a proof for each gate.
- [x] Each proof leads to the right place in the saved reply (`ask` and `pointer`).
- [x] Refusing any network call never turns the open door into a "no".

**Step 14**
- [x] 81 cases and N94 to N120 are right, 0 wrong. All 44 broken versions are noticed.
- [x] The lab's balancer door is shut, and `shut_by` says "security groups".
- [x] A balancer that lets in one office shows that office, not the internet.
- [x] `inside` is right for N76 to N82, N84 and N118 to N120.

**Step 26**
- [ ] All 124 cases are right. All 51 broken versions and the new ones are noticed.
- [ ] `NOT_BUILT` holds only what this file calls "later", and the closed server's text changed with it.
- [ ] No text uses a word from the right side of section 11.

**Always**
- [ ] `network/` imports nothing but `answers`, `ids` and Python's own library.
