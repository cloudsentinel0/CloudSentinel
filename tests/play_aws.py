"""A made-up AWS account that can change over time. For tests: `from play_aws import ...`."""

from datetime import datetime
from typing import Any

from cloudsentinel.collect.asks import GLOBAL, Ask, Reply, Status

# The example key of AWS's own documentation, as a profile has it
KEY = "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"

SERVERS = Ask.make("ec2", "DescribeInstances", "us-east-1")
BUCKETS = Ask.make("s3", "ListBuckets", GLOBAL)
POLICY = Ask.make("s3", "GetBucketPolicy", GLOBAL, Bucket="acme-backups")
ROLES = Ask.make("iam", "GetAccountAuthorizationDetails", GLOBAL)

# What came back for one call: contents, or how it failed.
Came = dict[str, Any] | Status


def reply(ask: Ask, came: Came, at: datetime) -> Reply:
    if isinstance(came, Status):
        return Reply(ask, came, None, at, error_code=None if came is Status.NONE else "AccessDenied")
    return Reply(ask, Status.PARTIAL if came.get("cut") else Status.OK, came, at)


def buckets(*named: tuple[str, str], cut: bool = False) -> dict[str, Any]:
    content: dict[str, Any] = {"Buckets": [{"Name": n, "CreationDate": born} for n, born in named]}
    return content | ({"cut": True} if cut else {})
