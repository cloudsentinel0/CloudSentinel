"""Writes the read-only policy for the scanner's own AWS user or role: `uv run python tools/make_policy.py`.

Allows the calls of version 1 and nothing else. Denies everything that hands out contents, even if another policy allows
it, because a Deny always wins. A test builds it again and compares, so the file can't fall behind the catalogue.
"""

import json
from collections.abc import Iterable, Mapping
from fnmatch import fnmatchcase
from typing import Any

from cloudsentinel.collect.catalogue import FILE, Call, load

POLICY = FILE.with_name("scanner-policy.json")
LIMIT = 6144  # characters without white space that AWS takes in one policy

CONTENTS = [
    "s3:GetObject*",
    "secretsmanager:GetSecretValue",
    "secretsmanager:BatchGetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "ssm:GetParameterHistory",
    "kms:Decrypt",
    "dynamodb:GetItem",
    "dynamodb:BatchGetItem",
    "dynamodb:Query",
    "dynamodb:Scan",
    "dynamodb:PartiQLSelect",
    "lambda:GetFunction",
    "lambda:InvokeFunction",
    "ec2:GetConsoleOutput",
    "ec2:GetConsoleScreenshot",
    "ec2:GetPasswordData",
    "ebs:GetSnapshotBlock",
    "rds-data:*",
    "logs:GetLogEvents",
    "logs:FilterLogEvents",
    "sqs:ReceiveMessage",
    "sts:AssumeRole",
]


def build(calls: Mapping[str, Call], contents: Iterable[str] = CONTENTS) -> dict[str, Any]:
    denied = list(contents)
    need = sorted({c.permission for c in calls.values() if c.batch != "later" and c.permission})
    for action in need:
        if clash := [d for d in denied if fnmatchcase(action.lower(), d.lower())]:
            raise ValueError(f"the Deny on {clash[0]} would block {action}, which we need")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "ReadSettings", "Effect": "Allow", "Action": need, "Resource": "*"},
            {"Sid": "NeverReadContents", "Effect": "Deny", "Action": denied, "Resource": "*"},
        ],
    }
    if (size := len(json.dumps(policy, separators=(",", ":")))) > LIMIT:
        raise ValueError(f"the policy has {size} characters, AWS takes {LIMIT}")
    return policy


def as_text(policy: dict[str, Any]) -> str:
    return json.dumps(policy, indent=2) + "\n"


if __name__ == "__main__":
    made = build(load())
    POLICY.write_text(as_text(made))
    allow, deny = made["Statement"]
    print(f"{len(allow['Action'])} permissions allowed, {len(deny['Action'])} kinds of contents denied")
