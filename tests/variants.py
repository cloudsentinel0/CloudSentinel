"""Accounts that differ from the lab in one thing: `from variants import CASES, Copy, look`.

The 44 cases come from docs/redesign/reference/twins.py. The numbers are written by hand: how many paths are confirmed,
and how many are possible.
"""

import copy
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from functools import cache
from typing import Any

from pictures import picture
from saved import load

from cloudsentinel.analyse import Analysis, Way, analyse, steps
from cloudsentinel.collect.asks import Ask, Reply, Status
from cloudsentinel.collect.catalogue import call
from cloudsentinel.settings import Settings

ACCOUNT, NUMBER, REGION = "aws:111122223333", "111122223333", "us-east-1"
CUSTOMERS, BACKUPS, LOGS = (
    f"acme-{name}-prod-{NUMBER}-{REGION}" for name in ("customer-records", "payments-backups", "edge-logs")
)
ROLE = f"arn:aws:iam::{NUMBER}:role/acme-payments-api-prod-role"
OPS = f"arn:aws:iam::{NUMBER}:role/ops-admin"
SERVER = f"arn:aws:ec2:{REGION}:{NUMBER}:instance/i-0a1b2c3d4e5f60001"
PUBLIC_SUBNET, PUBLIC_ROUTES = "subnet-0a1b2c3d4e5f60001", "rtb-0a1b2c3d4e5f60001"
OTHER_GROUP = "sg-0a1b2c3d4e5f60009"
EVERYBODY = "0.0.0.0/0"


class Copy:
    """One saved account that a test may change."""

    def __init__(self, replies: Iterable[Reply]) -> None:
        self.replies = {r.ask: r for r in replies}
        self._mine: set[Ask] = set()

    def ask(self, service: str, operation: str, **params: str) -> Ask:
        return call(service, operation).ask(REGION, **params)

    def get(self, service: str, operation: str, **params: str) -> Any:
        """The contents. What you change in them is changed."""
        ask = self.ask(service, operation, **params)
        if ask not in self._mine:
            self._mine.add(ask)
            self.replies[ask] = replace(self.replies[ask], content=copy.deepcopy(self.replies[ask].content))
        return self.replies[ask].content

    def put(self, service: str, operation: str, content: dict[str, Any] | None, **params: str) -> None:
        """None: AWS says there is none."""
        ask = self.ask(service, operation, **params)
        status = Status.OK if content is not None else Status.NONE
        self.replies[ask] = Reply(ask, status, content, next(iter(self.replies.values())).read_at)

    def refuse(self, ask: Ask) -> None:
        at = self.replies[ask].read_at
        self.replies[ask] = Reply(ask, Status.DENIED, None, at, "AccessDenied", "no")

    # ---- the parts that change most

    @property
    def server(self) -> Any:
        return self.get("ec2", "DescribeInstances")["Reservations"][0]["Instances"][0]

    @property
    def group(self) -> Any:
        return self.get("ec2", "DescribeSecurityGroups")["SecurityGroups"][0]

    @property
    def card(self) -> Any:
        return self.get("ec2", "DescribeNetworkInterfaces")["NetworkInterfaces"][0]

    @property
    def filter(self) -> Any:
        return self.get("ec2", "DescribeNetworkAcls")["NetworkAcls"][0]

    @property
    def routes(self) -> Any:
        tables = self.get("ec2", "DescribeRouteTables")["RouteTables"]
        return next(t for t in tables if t["RouteTableId"] == PUBLIC_ROUTES)["Routes"]

    @property
    def iam(self) -> Any:
        return self.get("iam", "GetAccountAuthorizationDetails")

    @property
    def role(self) -> Any:
        return self.iam["RoleDetailList"][0]

    @property
    def statements(self) -> Any:
        return self.role["RolePolicyList"][0]["PolicyDocument"]["Statement"]


def lab(change: Callable[[Copy], object] = lambda _: None) -> Copy:
    account = Copy(load("lab1"))
    change(account)
    return account


def look(account: Copy, **settings: Any) -> Analysis:
    return analyse(
        picture(*account.replies.values()),
        account=ACCOUNT,
        settings=Settings(**settings),
        rules=steps().rules,
    )


def key(way: Way) -> tuple[str, tuple[str, ...]]:
    return str(way.target), tuple(s.rule.id for s in way.steps)


def count(found: Analysis) -> tuple[int, int]:
    sure = sum(w.status.word == "confirmed" for w in found.ways)
    return sure, len(found.ways) - sure


# ---- what can be changed

Change = Callable[[Copy], object]


def both(*changes: Change) -> Change:
    return lambda a: [change(a) for change in changes]


def port(number: int, *sources: str) -> dict[str, Any]:
    ranges = [{"CidrIp": s} for s in sources or (EVERYBODY,)]
    return {"IpProtocol": "tcp", "FromPort": number, "ToPort": number, "IpRanges": ranges}


def open_ports(*rules: dict[str, Any]) -> Change:
    return lambda a: a.group.update(IpPermissions=list(rules))


def allow(action: str, resource: Any = "*", **more: Any) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource, **more}


def deny(action: str, resource: Any = "*", **more: Any) -> dict[str, Any]:
    return allow(action, resource, **more) | {"Effect": "Deny"}


def document(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def files(bucket: str, below: str = "*") -> str:
    return f"arn:aws:s3:::{bucket}/{below}"


def may(*statements: dict[str, Any]) -> Change:
    return lambda a: a.statements.extend(statements)


def bucket_policy(bucket: str, *statements: dict[str, Any]) -> Change:
    text = {"Policy": json.dumps(document(*statements))} if statements else None
    public = any(s["Effect"] == "Allow" and s.get("Principal") in ("*", {"AWS": "*"}) for s in statements)
    flag = {"PolicyStatus": {"IsPublic": public}} if statements else None

    def change(a: Copy) -> None:
        a.put("s3", "GetBucketPolicy", text, Bucket=bucket)
        a.put("s3", "GetBucketPolicyStatus", flag, Bucket=bucket)  # as AWS would call it, more or less

    return change


def _blocked(on: bool) -> dict[str, Any]:
    names = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    return {"PublicAccessBlockConfiguration": dict.fromkeys(names, on)}


def block_public(bucket: str) -> Change:
    return lambda a: a.put("s3", "GetPublicAccessBlock", _blocked(True), Bucket=bucket)


def without_bucket(bucket: str) -> Change:
    """The role's own policy no longer names it."""

    def change(a: Copy) -> None:
        a.role["RolePolicyList"][0]["PolicyDocument"]["Statement"] = [
            s for s in a.statements if bucket not in s["Resource"]
        ]

    return change


def boundary(*statements: dict[str, Any]) -> Change:
    """Without statements: AWS's big reply doesn't bring its text."""
    arn = f"arn:aws:iam::{NUMBER}:policy/limit"

    def change(a: Copy) -> None:
        a.role["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": arn,
        }
        if statements:
            version = {"Document": document(*statements), "VersionId": "v1", "IsDefaultVersion": True}
            a.iam["Policies"].append(
                {"PolicyName": "limit", "Arn": arn, "DefaultVersionId": "v1", "PolicyVersionList": [version]}
            )

    return change


def filter_rule(number: int, *, out: bool, action: str, ports: tuple[int, int] | None = None) -> Any:
    rule = {"RuleNumber": number, "Egress": out, "Protocol": "-1", "RuleAction": action}
    more = {"Protocol": "6", "PortRange": {"From": ports[0], "To": ports[1]}} if ports else {}
    return rule | {"CidrBlock": EVERYBODY} | more


def filter_in_only(*more: Any) -> Change:
    return lambda a: a.filter.update(Entries=[e for e in a.filter["Entries"] if not e["Egress"]] + list(more))


def second_role(*, profile: bool = True) -> Change:
    """An administrator role that nobody has yet."""

    def change(a: Copy) -> None:
        role = copy.deepcopy(a.role)
        named = {"InstanceProfileName": "ops", "Arn": f"arn:aws:iam::{NUMBER}:instance-profile/ops"}
        role.update(
            RoleName="ops-admin",
            Arn=OPS,
            RoleId="AROAEXAMPLEROLE000002",
            RolePolicyList=[{"PolicyName": "p", "PolicyDocument": document(allow("*"))}],
            InstanceProfileList=[role["InstanceProfileList"][0] | named] if profile else [],
        )
        a.iam["RoleDetailList"].append(role)

    return change


def internet_block(*excluded: str) -> Change:
    """Block Public Access, with the ways that the public subnet is left out of it."""

    def change(a: Copy) -> None:
        options = a.get("ec2", "DescribeVpcBlockPublicAccessOptions")["VpcBlockPublicAccessOptions"]
        options["InternetGatewayBlockMode"] = "block-bidirectional"
        arn = f"arn:aws:ec2:{REGION}:{NUMBER}:subnet/{PUBLIC_SUBNET}"
        left_out = [
            {
                "ExclusionId": "vpcbpa-exclude-01",
                "InternetGatewayExclusionMode": mode,
                "State": "create-complete",
                "ResourceArn": arn,
            }
            for mode in excluded
        ]
        a.get("ec2", "DescribeVpcBlockPublicAccessExclusions")["VpcBlockPublicAccessExclusions"] = left_out

    return change


def no_address(a: Copy) -> None:
    a.card["PrivateIpAddresses"][0].pop("Association")


def stopped(a: Copy) -> None:
    a.server["State"] = {"Code": 80, "Name": "stopped"}
    a.server["StateTransitionReason"] = "User initiated (2026-03-04 10:00:00 GMT)"


SECOND = SERVER[:-1] + "2"


def second_server(**tags: str) -> Change:
    """Next to the first one, with the same role, the same groups and an address of its own."""

    def change(a: Copy) -> None:
        mine = {"InstanceId": SECOND.rpartition("/")[2]}
        server, card = copy.deepcopy(a.server), copy.deepcopy(a.card)
        named = [{"Key": k, "Value": v} for k, v in ({"Name": "acme-second"} | tags).items()]
        server.update(mine, Tags=named, PrivateIpAddress="10.0.1.11", PublicIpAddress="203.0.113.11")
        card.update(NetworkInterfaceId="eni-0a1b2c3d4e5f60002", PrivateIpAddress="10.0.1.11")
        card["Attachment"] |= mine
        address = card["PrivateIpAddresses"][0]
        address["PrivateIpAddress"] = "10.0.1.11"
        address["Association"]["PublicIp"] = "203.0.113.11"
        a.get("ec2", "DescribeInstances")["Reservations"].append({"Instances": [server]})
        a.get("ec2", "DescribeNetworkInterfaces")["NetworkInterfaces"].append(card)

    return change


def tagged(**tags: str) -> Change:
    return lambda a: a.server["Tags"].extend({"Key": k, "Value": v} for k, v in tags.items())


def replaced(a: Copy) -> None:
    """Another server took the place of the first one: new ID, everything else as before."""
    old, new = SERVER.rpartition("/")[2], "i-0fedcba9876543210"
    for ask, r in list(a.replies.items()):
        if r.content is not None:
            a.replies[ask] = replace(r, content=json.loads(json.dumps(r.content).replace(old, new)))
    a._mine.clear()


def inner_balancer(a: Copy) -> None:
    a.get("elbv2", "DescribeLoadBalancers")["LoadBalancers"][0]["Scheme"] = "internal"


def named(bucket: str, who: str) -> Change:
    return bucket_policy(bucket, allow("s3:GetObject", files(bucket), Principal={"AWS": who}))


@dataclass(frozen=True)
class Case:
    name: str
    change: Change
    paths: tuple[int, int]  # confirmed, possible
    later: tuple[int, int] | None = None  # when the steps of 22 and 23 are there


HALVES = port(22, "0.0.0.0/1", "128.0.0.0/1")
CLEAN = both(without_bucket(CUSTOMERS), without_bucket(BACKUPS), block_public(BACKUPS))
RUN, PASS = allow("ec2:RunInstances"), allow("iam:PassRole", OPS)
ON_CUSTOMERS = [f"arn:aws:s3:::{CUSTOMERS}", files(CUSTOMERS)]

CASES = [
    Case("nothing changed", lambda _: None, (3, 0)),
    # the door
    Case("no public address", no_address, (1, 0)),
    Case("no route to the internet", lambda a: a.routes.pop(), (1, 0)),
    Case("the internet route is a black hole", lambda a: a.routes[1].update(State="blackhole"), (1, 0)),
    Case("the internet written as two halves", open_ports(HALVES), (3, 0)),
    Case("SSH closed, 8080 and 3306 open", open_ports(port(8080), port(3306)), (3, 0)),
    Case("all three ports closed", open_ports(), (1, 0)),
    Case("only one office address", open_ports(port(22, "10.9.9.9/32")), (1, 0)),
    Case(
        "the subnet filter denies first",
        lambda a: a.filter["Entries"].insert(0, filter_rule(50, out=False, action="deny")),
        (1, 0),
    ),
    Case("subnet filter: no way out for replies", filter_in_only(), (1, 0)),
    Case(
        "subnet filter: one reply port is enough",
        filter_in_only(filter_rule(100, out=True, action="allow", ports=(443, 443))),
        (3, 0),
    ),
    Case("Block Public Access on", internet_block(), (1, 0)),
    Case("Block Public Access on, subnet excluded", internet_block("allow-bidirectional"), (3, 0)),
    Case("Block Public Access on, only egress excluded", internet_block("allow-egress"), (1, 0)),
    Case(
        "the open group sits on another card",
        lambda a: a.card.update(Groups=[{"GroupId": OTHER_GROUP, "GroupName": "default"}]),
        (1, 0),
    ),
    Case(
        "port 80 open: the balancer is a second door",
        both(open_ports(port(80), port(8080)), no_address),
        (3, 0),
    ),
    Case(
        "the balancer turned internal",
        both(open_ports(port(80), port(8080)), no_address, inner_balancer),
        (1, 0),
    ),
    # the server
    Case("the server is stopped", lambda a: a.server.update(State={"Code": 80, "Name": "stopped"}), (1, 0)),
    Case("no instance profile", lambda a: a.server.pop("IamInstanceProfile"), (1, 0)),
    Case(
        "metadata service off",
        lambda a: a.server["MetadataOptions"].update(HttpEndpoint="disabled"),
        (1, 0),
    ),
    Case(
        "IMDSv2 required, which closes nothing",
        lambda a: a.server["MetadataOptions"].update(HttpTokens="required"),
        (3, 0),
    ),
    # the role
    Case("customer bucket out of the role", without_bucket(CUSTOMERS), (2, 0)),
    Case("a Deny in the role", may(deny("s3:Get*")), (1, 0)),
    Case("a Deny for one folder only", may(deny("s3:GetObject", files(CUSTOMERS, "secret/*"))), (3, 0)),
    Case(
        "the role may read one folder only",
        lambda a: a.statements[1].update(Resource=files(CUSTOMERS, "reports/*")),
        (3, 0),
    ),
    # The public policy of the backups still lets the role in
    Case("the boundary allows only EC2", boundary(allow("ec2:*")), (2, 0)),
    # It could hold a Deny, and that would also stop what the public policy gives
    Case("the boundary can't be read", boundary(), (1, 2)),
    Case(
        "a condition on a tag the role doesn't have",
        lambda a: a.statements[1].update(Condition={"StringEquals": {"aws:PrincipalTag/team": "red"}}),
        (2, 0),
    ),
    Case(
        "only from one office",
        lambda a: a.statements[1].update(Condition={"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}}),
        (2, 1),
    ),
    Case("the role is administrator", may(allow("*")), (4, 0), later=(2, 0)),
    # a stronger role in the same account
    Case(
        "may hand a new server the stronger role", both(second_role(), may(RUN, PASS)), (3, 0), later=(4, 0)
    ),
    Case(
        "may start servers, but not hand over that role",
        both(second_role(), may(RUN, allow("iam:PassRole", f"{OPS}-old"))),
        (3, 0),
    ),
    Case("may hand over the role, but not start servers", both(second_role(), may(PASS)), (3, 0)),
    Case("the stronger role is in no profile", both(second_role(profile=False), may(RUN, PASS)), (3, 0)),
    Case(
        "may give itself the stronger rights",
        may(allow("iam:AttachRolePolicy", ROLE)),
        (3, 0),
        later=(4, 0),
    ),
    Case(
        "administrator, but a boundary keeps it to S3",
        both(may(allow("*")), boundary(allow("s3:*"))),
        (4, 0),
    ),
    Case("administrator, except for IAM", may(allow("*"), deny("iam:*")), (4, 0)),
    # the buckets
    Case("public access blocked on the backups", block_public(BACKUPS), (2, 0)),
    Case(
        "public access blocked for the account",
        lambda a: a.put("s3control", "GetPublicAccessBlock", _blocked(True), AccountId=NUMBER),
        (2, 0),
    ),
    Case(
        "the bucket denies the role",
        bucket_policy(CUSTOMERS, deny("s3:*", ON_CUSTOMERS, Principal={"AWS": ROLE})),
        (2, 0),
    ),
    Case(
        "the bucket lets the role in, the role says nothing",
        both(without_bucket(CUSTOMERS), named(CUSTOMERS, ROLE)),
        (3, 0),
    ),
    Case(
        "the bucket names another account only",
        both(without_bucket(CUSTOMERS), named(CUSTOMERS, "arn:aws:iam::444455556666:root")),
        (2, 0),
    ),
    # fixes together
    Case("role cleaned, backups blocked, public policy still there", CLEAN, (1, 0)),
    Case("role cleaned, backups blocked, public policy gone", both(CLEAN, bucket_policy(BACKUPS)), (0, 0)),
]


@cache
def base() -> Analysis:
    return look(lab())
