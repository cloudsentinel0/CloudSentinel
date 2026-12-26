"""Made-up logins, and an account that has one in every place where people can type.

They are put together here, so no file holds text that looks like a real login.
"""

import base64
import gzip
import json
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

from cloudsentinel.collect.asks import GLOBAL, Ask, Reply, Status

KEY_ID = "AKIA" + "QYLPMN5HEXAMPLE7"
SECRET = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
PEM_BODY = "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Q"
PEM = f"-----BEGIN RSA {'PRIVATE'} KEY-----\n{PEM_BODY}\n-----END RSA {'PRIVATE'} KEY-----"
GITHUB = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
SLACK = "xoxb-" + "123456789012-abcdefGHIJKL"


def password(number: int) -> str:
    return f"Plant3d-{number:02d}!x"


def b64(text: str | bytes) -> str:
    return base64.b64encode(text if isinstance(text, bytes) else text.encode()).decode()


def script(text: str | bytes) -> dict[str, Any]:
    """The reply with the start script of a server."""
    return {"InstanceId": "i-0a", "UserData": {"Value": b64(text)}}


def mail(*parts: str) -> str:
    whole = MIMEMultipart()
    for part in parts:
        whole.attach(MIMEText(part, "x-shellscript"))
    return whole.as_string()


def spellings(login: str) -> set[str]:
    """How a login could still stand in a saved file."""
    return {login, b64(login), b64(login)[:-4], login[::-1], json.dumps(login)[1:-1]}


def left(login: str, text: str) -> bool:
    return any(form and form in text for form in spellings(login))


def secrets_everywhere(now: datetime) -> tuple[list[Reply], list[str]]:
    """Replies as AWS would send them, and every login in them."""
    used: list[str] = [KEY_ID, SECRET, PEM_BODY, GITHUB]

    def plant() -> str:
        used.append(password(len(used)))
        return used[-1]

    def said(
        service: str, operation: str, content: dict[str, Any], region: str = "us-east-1", **params: str
    ) -> Reply:
        return Reply(Ask.make(service, operation, region, **params), Status.OK, content, now)

    def denied(text: str) -> Reply:
        ask = Ask.make("ec2", "DescribeVolumes", "us-east-1")
        return Reply(ask, Status.DENIED, None, now, "AccessDenied", text)

    tags = [{"Key": "db-password", "Value": plant()}, {"Key": "note", "Value": f"password: {plant()}"}]
    action = {
        "AuthenticateOidcConfig": {
            "ClientSecret": plant(),
            "AuthenticationRequestExtraParams": {"a": plant()},
        },
        "FixedResponseConfig": {"MessageBody": plant()},
    }
    conditions = [
        {"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X-Origin", "Values": [plant()]}},
        {"Field": "query-string", "QueryStringConfig": {"Values": [{"Key": "k", "Value": plant()}]}},
    ]
    variables = {"DB_PASSWORD": plant(), "ODD": plant(), "HOOK": f"https://hooks:{plant()}@x.example.com/a"}
    image = {"ImageConfig": {"Command": ["run", plant()], "EntryPoint": [plant()]}}
    header = {"HeaderName": "X-Origin", "HeaderValue": plant()}
    origins = {"Items": [{"Id": "o", "CustomHeaders": {"Items": [header]}}]}
    stack = {
        "Parameters": [
            {"ParameterKey": "MasterPassword", "ParameterValue": plant(), "ResolvedValue": plant()}
        ],
        "Outputs": [{"OutputKey": "Url", "OutputValue": f"redis://:{plant()}@cache:6379"}],
        "StackStatusReason": f"bad value for DbPassword: password={plant()}",
        "Tags": tags,
    }
    data = f"export AWS_ACCESS_KEY_ID={KEY_ID}\nexport AWS_SECRET_ACCESS_KEY={SECRET}\n{PEM}\n{GITHUB}\n{plant()}"
    template = {
        "LaunchTemplateData": {"UserData": b64(f"token={plant()}")},
        "VersionDescription": f"pwd: {plant()}",
    }
    rule = {"CidrIp": "0.0.0.0/0", "Description": f"temp, password: {plant()}"}
    event = {"userAgent": "terraform", "requestParameters": {"masterUserPassword": plant()}}
    function = {"FunctionName": "acme", "Environment": {"Variables": variables}, "ImageConfigResponse": image}
    database = {"DbiResourceId": "db-A", "PendingModifiedValues": {"MasterUserPassword": plant()}}
    events = {"Events": [{"EventName": "x", "CloudTrailEvent": json.dumps(event)}]}
    servers = {"Reservations": [{"Instances": [{"InstanceId": "i-0a", "Tags": tags}]}]}
    groups = {"SecurityGroups": [{"GroupId": "sg-0a", "IpPermissions": [{"IpRanges": [rule]}]}]}
    starts = {"LaunchConfigurations": [{"UserData": b64(plant())}]}
    listeners = {"Listeners": [{"DefaultActions": [action]}]}
    rules = {"Rules": [{"Actions": [action], "Conditions": conditions}]}
    replies = [
        said("ec2", "DescribeInstanceAttribute", script(data), InstanceId="i-0a"),
        said("ec2", "DescribeInstances", servers),
        said("ec2", "DescribeSecurityGroups", groups),
        said(
            "ec2",
            "DescribeLaunchTemplateVersions",
            {"LaunchTemplateVersions": [template]},
            LaunchTemplateId="lt",
        ),
        said("autoscaling", "DescribeLaunchConfigurations", starts),
        said("lambda", "ListFunctions", {"Functions": [function]}),
        said("cloudformation", "DescribeStacks", {"Stacks": [stack]}),
        said(
            "cloudfront",
            "GetDistributionConfig",
            {"DistributionConfig": {"Origins": origins}},
            GLOBAL,
            Id="E1",
        ),
        said("elbv2", "DescribeListeners", listeners, LoadBalancerArn="lb"),
        said("elbv2", "DescribeRules", rules, ListenerArn="l"),
        said("rds", "DescribeDBInstances", {"DBInstances": [database]}),
        said("cloudtrail", "LookupEvents", events, StartTime="t"),
        denied(f"could not use proxy http://me:{plant()}@proxy.example.com"),
    ]
    return replies, used


ZIPPED = gzip.compress(f"secret_token={password(90)}".encode(), mtime=0)
