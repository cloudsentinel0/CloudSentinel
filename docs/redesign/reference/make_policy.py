"""Writes the read-only policy for the scanner's own AWS user or role, straight from catalogue.yaml.
Usage: python make_policy.py [output file]
Allow: the calls of version 1, nothing else. Deny: everything that hands out contents, even if another policy allows it.
Checks itself: small enough for one AWS policy, and the Deny list never blocks a call we need."""
import fnmatch, json, pathlib, sys, yaml
SIGN = {"elbv2": "elasticloadbalancing", "elb": "elasticloadbalancing", "s3control": "s3", "apigatewayv2": "apigateway"}
LIMIT = 6144          # AWS counts the characters of a managed policy without white space
CONTENTS = ["s3:GetObject*", "secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath",
            "ssm:GetParameterHistory", "kms:Decrypt", "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:PartiQLSelect", "lambda:GetFunction",
            "lambda:InvokeFunction", "ec2:GetConsoleOutput", "ec2:GetConsoleScreenshot", "ec2:GetPasswordData", "ebs:GetSnapshotBlock", "rds-data:*", "logs:GetLogEvents",
            "logs:FilterLogEvents", "sqs:ReceiveMessage", "sts:AssumeRole"]


def permission(name, c):
    svc, op = name.split(":"); return c.get("may", f"{SIGN.get(svc, svc)}:{op}")


def policy(cat, parts):
    need = sorted({permission(n, c) for calls in cat.values() for n, c in calls.items() if c["batch"] in parts} - {"-"})
    blocked = [(a, d) for a in need for d in CONTENTS if fnmatch.fnmatchcase(a.lower(), d.lower())]
    if blocked: raise SystemExit(f"the Deny list would block calls we need: {blocked}")
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": "ReadSettings", "Effect": "Allow", "Action": need, "Resource": "*"},
        {"Sid": "NeverReadContents", "Effect": "Deny", "Action": CONTENTS, "Resource": "*"}]}


if __name__ == "__main__":
    cat = yaml.safe_load(open(pathlib.Path(__file__).with_name("catalogue.yaml")))
    p = policy(cat, {1, 2, 3, 4, 5, 6, "fix", "optional"}); size = len(json.dumps(p, separators=(",", ":")))
    text = json.dumps(p, indent=2)
    if len(sys.argv) > 1: open(sys.argv[1], "w").write(text + "\n")
    print(f"{len(p['Statement'][0]['Action'])} permissions allowed, {len(CONTENTS)} kinds of content denied, {size} of {LIMIT} characters")
    sys.exit(size > LIMIT)
