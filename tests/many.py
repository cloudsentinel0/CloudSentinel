"""A big made-up account whose truth is known: `from many import many`.

Every server is on its own. Planted are real paths, and near misses: like a real one, but for one thing.
"""

import copy
import random
from typing import Any

from saved import load
from variants import EVERYBODY, NUMBER, REGION, Copy, allow, deny, document, port

Pair = tuple[str, str, str]
LIMIT = f"arn:aws:iam::{NUMBER}:policy/limit"
NEAR = ("port", "address", "deny", "metadata", "action", "boundary", "stopped", "bucket")


def many(
    *, servers: int = 1_000, roles: int = 1_500, buckets: int = 300, paths: int = 40, near: int = 40
) -> tuple[Copy, dict[Pair, bool]]:
    """The account, and for every bucket whether somebody on the internet reads it."""
    dice = random.Random(17)
    a = Copy(load("lab1"))
    server, card, role = copy.deepcopy(a.server), copy.deepcopy(a.card), copy.deepcopy(a.role)
    group = copy.deepcopy(a.group)
    names = [f"acme-store-{n:04}" for n in range(buckets)]
    targets = names[: paths + near]
    plan: list[str | None] = [None] * paths + [NEAR[n % len(NEAR)] for n in range(near)]
    plan += ["nothing"] * (servers - len(plan))
    order = list(enumerate(plan))
    dice.shuffle(order)

    machines, cards, groups, people = [], [], [], []
    for at, miss in order:
        bucket = targets[at] if at < len(targets) else None
        machines.append(_server(server, at, miss))
        cards.append(_card(card, at, miss))
        groups.append(_group(group, at, open_=miss not in ("port", "nothing")))
        people.append(_role(role, at, bucket, miss))
    people += [_role(role, n, None, "nothing") for n in range(servers, roles)]
    # Half of the rest is there without a door: an open server without rights is one more near miss
    a.get("ec2", "DescribeInstances")["Reservations"] = [{"Instances": [m]} for m in machines]
    a.get("ec2", "DescribeNetworkInterfaces")["NetworkInterfaces"] = cards
    a.get("ec2", "DescribeSecurityGroups")["SecurityGroups"] = groups
    a.iam["RoleDetailList"] = people
    version = {"Document": document(allow("ec2:*")), "VersionId": "v1", "IsDefaultVersion": True}
    a.iam["Policies"].append(
        {"PolicyName": "limit", "Arn": LIMIT, "DefaultVersionId": "v1", "PolicyVersionList": [version]}
    )
    a.get("s3", "ListBuckets")["Buckets"] = [
        {"Name": n, "CreationDate": "2025-01-01T00:00:00+00:00", "BucketRegion": REGION} for n in names
    ]
    for name in names:
        a.put("s3", "GetBucketPolicy", None, Bucket=name)
        a.put("s3", "GetBucketEncryption", None, Bucket=name)
        a.put("s3", "GetBucketOwnershipControls", _owner(), Bucket=name)
        a.put("s3", "GetBucketTagging", None, Bucket=name)
    return a, {("internet", "reads", f"arn:aws:s3:::{n}"): at < paths for at, n in enumerate(names)}


def _server(like: Any, at: int, miss: str | None) -> dict[str, Any]:
    made = copy.deepcopy(like)
    made.update(
        InstanceId=f"i-{at:017x}",
        PrivateIpAddress=_inside(at),
        IamInstanceProfile={"Arn": f"arn:aws:iam::{NUMBER}:instance-profile/profile-{at:04}"},
        SecurityGroups=[{"GroupId": f"sg-{at:017x}"}],
        Tags=[{"Key": "Name", "Value": f"acme-{at:04}"}],
    )
    if miss == "metadata":
        made["MetadataOptions"]["HttpEndpoint"] = "disabled"
    if miss == "stopped":
        made["State"] = {"Code": 80, "Name": "stopped"}
    return made


def _card(like: Any, at: int, miss: str | None) -> dict[str, Any]:
    made = copy.deepcopy(like)
    address: dict[str, Any] = {"Primary": True, "PrivateIpAddress": _inside(at)}
    if miss != "address":
        outside = f"198.18.{at // 250}.{at % 250 + 1}"
        address["Association"] = {"PublicIp": outside, "IpOwnerId": "amazon"}
    made.update(
        NetworkInterfaceId=f"eni-{at:017x}",
        PrivateIpAddress=_inside(at),
        PrivateIpAddresses=[address],
        Groups=[{"GroupId": f"sg-{at:017x}"}],
    )
    made["Attachment"]["InstanceId"] = f"i-{at:017x}"
    return made


def _inside(at: int) -> str:
    return f"10.0.{at // 250 + 10}.{at % 250 + 4}"


def _group(like: Any, at: int, *, open_: bool) -> dict[str, Any]:
    made = copy.deepcopy(like)
    made.update(GroupId=f"sg-{at:017x}", GroupName=f"group-{at:04}")
    made["IpPermissions"] = [port(22, EVERYBODY if open_ else "10.0.0.0/8")]
    return made


def _role(like: Any, at: int, bucket: str | None, miss: str | None) -> dict[str, Any]:
    made = copy.deepcopy(like)
    arn = f"arn:aws:iam::{NUMBER}:role/role-{at:04}"
    statements = [allow("ec2:DescribeInstances")]
    if bucket:
        named = f"{bucket}-old" if miss == "bucket" else bucket
        action = "s3:GetBucketLocation" if miss == "action" else "s3:GetObject"
        statements.append(allow(action, f"arn:aws:s3:::{named}/*"))
        if miss == "deny":
            statements.append(deny("s3:Get*", f"arn:aws:s3:::{bucket}/*"))
    profile = {
        "InstanceProfileName": f"profile-{at:04}",
        "Arn": f"arn:aws:iam::{NUMBER}:instance-profile/profile-{at:04}",
    }
    profiles = made["InstanceProfileList"][0]
    made.update(
        RoleName=f"role-{at:04}",
        Arn=arn,
        RoleId=f"AROAEXAMPLE{at:010}",
        AttachedManagedPolicies=[],
        RolePolicyList=[{"PolicyName": "app", "PolicyDocument": document(*statements)}],
        InstanceProfileList=[profiles | profile],
    )
    if miss == "boundary":
        made["PermissionsBoundary"] = {
            "PermissionsBoundaryType": "Policy",
            "PermissionsBoundaryArn": LIMIT,
        }
    return made


def _owner() -> dict[str, Any]:
    return {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}
