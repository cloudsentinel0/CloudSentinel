"""Fixes are changes to a copy of the saved answers. Apply one, look again, count what is gone and what is new.
Candidates come only from the proof of a path: what is not part of the proof cannot break the path."""
import copy, json
import lab1
from run_lab import paths, saved, short, status
from engine import Fact


def rec(a, svc, op, **p):
    return next(x for x in a if x["service"] == svc and x["operation"] == op and all(x["params"].get(k) == v for k, v in p.items()))


# ---- the changes: name, arguments -> new saved answers
def close_port(a, group, port):
    g = next(g for g in rec(a, "ec2", "DescribeSecurityGroups")["response"]["SecurityGroups"] if g["GroupId"] == group)
    g["IpPermissions"] = [p for p in g["IpPermissions"] if not (p.get("FromPort") == port and any(r["CidrIp"] == "0.0.0.0/0" for r in p["IpRanges"]))]


def role_loses(a, role, resource_part):
    r = next(r for r in rec(a, "iam", "GetAccountAuthorizationDetails")["response"]["RoleDetailList"] if r["Arn"] == role)
    for p in r["RolePolicyList"]:
        p["PolicyDocument"]["Statement"] = [s for s in p["PolicyDocument"]["Statement"] if resource_part not in json.dumps(s["Resource"])]


def require_v2(a, instance):
    for r in rec(a, "ec2", "DescribeInstances")["response"]["Reservations"]:
        for i in r["Instances"]:
            if i["InstanceId"] == instance: i["MetadataOptions"]["HttpTokens"] = "required"


def delete_public_statement(a, bucket):
    x = rec(a, "s3", "GetBucketPolicy", Bucket=bucket)
    d = json.loads(x["response"]["Policy"]); d["Statement"] = [s for s in d["Statement"] if s["Principal"] != "*"]
    x["response"] = {"Policy": json.dumps(d)} if d["Statement"] else {"_error": "NoSuchBucketPolicy"}


def block_public(a, bucket):
    rec(a, "s3", "GetPublicAccessBlock", Bucket=bucket)["response"] = {"PublicAccessBlockConfiguration": lab1.BLOCK(True)}


# ---- candidates for one path, read from its steps
def candidates(q, steps):
    out = []
    for s in steps:
        if s.rule.id == "NET-FOOTHOLD":
            i = s.env["I"]
            for e in q.net.enis.values():
                if e.get("Attachment", {}).get("InstanceId") == i:
                    for g in e["Groups"]:
                        ports = [p["FromPort"] for p in q.net.security_groups[g["GroupId"]]["IpPermissions"]]
                        out += [("stop it now", f"close port {p} in {g['GroupId']}", (close_port, g["GroupId"], p)) for p in ports]
                        out.append(("stop it now", f"close all {len(ports)} open ports in {g['GroupId']}", [(close_port, g["GroupId"], p) for p in ports]))
        if s.rule.id == "EC2-ROLE-CREDENTIALS":
            out.append(("lowers the risk", f"require IMDSv2 on {s.env['I']}", (require_v2, s.env["I"])))
        if s.rule.id == "S3-READ":
            b = s.env["B"]
            out.append(("fix the cause", f"take {short(b)} out of {short(s.env['X'])}", (role_loses, s.env["X"], b.split(":::")[1])))
        if s.rule.id in ("S3-PUBLIC-READ", "S3-READ"):
            b = s.env["B"].split(":::")[1]
            pol = q.a.get("s3", "GetBucketPolicy", Bucket=b)
            if pol and any(st["Principal"] == "*" for st in json.loads(pol["Policy"])["Statement"]):
                out.append(("fix the cause", f"delete the public statement on {short(b)}", (delete_public_statement, b)))
                out.append(("stop it now", f"block public access on {short(b)}", (block_public, b)))
    seen, uniq = set(), []
    for c in out:
        if c[1] not in seen: seen.add(c[1]); uniq.append(c)
    return uniq


def keyset(ps): return {(short(f.args[0]), tuple(s.rule.id for s in r)) for f, r in ps}


def try_fix(base, change):
    a = copy.deepcopy(base)
    for fn, *args in (change if isinstance(change, list) else [change]): fn(a, *args)
    before, after = keyset(paths(base)[2]), keyset(paths(a)[2])
    return before - after, after & before, after - before


if __name__ == "__main__":
    base = saved(); q, found, ps = paths(base)
    every = []
    for f, r in ps:
        for c in candidates(q, r):
            if c[1] not in [e[1] for e in every]: every.append(c)
    for kind, text, change in every:
        gone, left, new = try_fix(base, change)
        print(f"{kind:16s} {text:62s} closes {len(gone)} of {len(ps)}, left {len(left)}, new {len(new)}")
    both = [c for _, t, c in every if t.startswith("take") or t.startswith("delete the public")]
    print("together: role cleaned + public statement deleted ->", len(try_fix(base, both)[1]), "left")
