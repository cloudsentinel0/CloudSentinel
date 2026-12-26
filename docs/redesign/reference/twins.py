"""Change exactly one thing in the lab and look again. Then refuse each AWS call in turn.
Expected numbers are written by hand: (confirmed paths, possible paths)."""
import copy, json
import lab1
from lab1 import INST, SG, SGDEF, PUB, PUBB, DATA, VPC, IGW, ROLE, CUST, BACK, ACCT, REGION, RTPUB, RTMAIN, ACLDEF
from run_lab import paths, saved, find, line, short, NET, RULES
from engine import Fact, status
A4 = "0.0.0.0/0"


def inst(a): return find(a, "ec2", "DescribeInstances")["Reservations"][0]["Instances"][0]
def sg(a): return find(a, "ec2", "DescribeSecurityGroups")["SecurityGroups"][0]
def eni(a): return find(a, "ec2", "DescribeNetworkInterfaces")["NetworkInterfaces"][0]
def rt(a, i): return next(t for t in find(a, "ec2", "DescribeRouteTables")["RouteTables"] if t["RouteTableId"] == i)
def nacl(a): return find(a, "ec2", "DescribeNetworkAcls")["NetworkAcls"][0]
def iam(a): return find(a, "iam", "GetAccountAuthorizationDetails")
def role(a): return iam(a)["RoleDetailList"][0]
def stm(a): return role(a)["RolePolicyList"][0]["PolicyDocument"]["Statement"]
def refuse(svc, op, **p): return lambda a: [x.update(response={"_error": "AccessDenied"}) for x in a if x["service"] == svc and x["operation"] == op and all(x["params"].get(k) == v for k, v in p.items())]
def only_ports(*ports): return lambda a: sg(a).update(IpPermissions=[lab1.perm(p) for p in ports])
def doc(*st): return {"Version": "2012-10-17", "Statement": list(st)}
def allow(act, res="*", **k): return dict({"Effect": "Allow", "Action": act, "Resource": res}, **k)
def deny(act, res="*", **k): return dict({"Effect": "Deny", "Action": act, "Resource": res}, **k)
def bucket_policy(b, d): return lambda a: next(x for x in a if x["operation"] == "GetBucketPolicy" and x["params"]["Bucket"] == b).update(response={"Policy": json.dumps(d)})
def block_public(b): return lambda a: next(x for x in a if x["operation"] == "GetPublicAccessBlock" and x["params"].get("Bucket") == b).update(response={"PublicAccessBlockConfiguration": lab1.BLOCK(True)})
def boundary(d):
    def f(a):
        arn = f"arn:aws:iam::{ACCT}:policy/limit"
        role(a)["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": arn}
        if d: iam(a)["Policies"].append({"PolicyName": "limit", "Arn": arn, "DefaultVersionId": "v1", "PolicyVersionList": [{"Document": d, "VersionId": "v1", "IsDefaultVersion": True}]})
    return f
def drop_bucket(b): return lambda a: role(a)["RolePolicyList"][0]["PolicyDocument"].update(Statement=[s for s in stm(a) if b not in s["Resource"]])
def acl_rule(number, egress, action, cidr=A4, ports=None):
    e = {"RuleNumber": number, "Egress": egress, "Protocol": "6" if ports else "-1", "RuleAction": action, "CidrBlock": cidr}
    if ports: e["PortRange"] = {"From": ports[0], "To": ports[1]}
    return e
def second_role(d, profile=True, trust="ec2.amazonaws.com"):
    """Another role in the account, by default already sitting in an instance profile."""
    def f(a):
        r = copy.deepcopy(role(a)); arn = f"arn:aws:iam::{ACCT}:role/ops-admin"
        r.update(RoleName="ops-admin", Arn=arn, RoleId="AROAEXAMPLEROLE000002", RolePolicyList=[{"PolicyName": "p", "PolicyDocument": d}],
                 AssumeRolePolicyDocument=doc({"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": trust}}),
                 InstanceProfileList=[dict(r["InstanceProfileList"][0], InstanceProfileName="ops", Arn=f"arn:aws:iam::{ACCT}:instance-profile/ops")] if profile else [])
        iam(a)["RoleDetailList"].append(r)
    return f
OPS = f"arn:aws:iam::{ACCT}:role/ops-admin"
def may(*st): return lambda a: stm(a).extend(st)
def both(*fs): return lambda a: [f(a) for f in fs]
def bpa(mode, excl=()):
    def f(a):
        find(a, "ec2", "DescribeVpcBlockPublicAccessOptions")["VpcBlockPublicAccessOptions"]["InternetGatewayBlockMode"] = mode
        find(a, "ec2", "DescribeVpcBlockPublicAccessExclusions")["VpcBlockPublicAccessExclusions"] = [{"ExclusionId": "vpcbpa-exclude-01", "InternetGatewayExclusionMode": m, "State": "create-complete", "ResourceArn": f"arn:aws:ec2:{REGION}:{ACCT}:subnet/{s}"} for s, m in excl]
    return f


CASES = [
 ("nothing changed", lambda a: None, (3, 0)),
 # ---- the door
 ("no public address", lambda a: eni(a)["PrivateIpAddresses"][0].pop("Association"), (1, 0)),
 ("no route to the internet", lambda a: rt(a, RTPUB)["Routes"].pop(), (1, 0)),
 ("internet route is a black hole", lambda a: rt(a, RTPUB)["Routes"][1].update(State="blackhole"), (1, 0)),
 ("internet written as two halves", lambda a: sg(a).update(IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/1"}, {"CidrIp": "128.0.0.0/1"}]}]), (3, 0)),
 ("SSH closed, 8080 and 3306 open", only_ports(8080, 3306), (3, 0)),
 ("all three ports closed", only_ports(), (1, 0)),
 ("only one office address", lambda a: sg(a).update(IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.9.9.9/32"}]}]), (1, 0)),
 ("subnet filter denies first", lambda a: nacl(a)["Entries"].insert(0, acl_rule(50, False, "deny")), (1, 0)),
 ("subnet filter: no way out for replies", lambda a: nacl(a).update(Entries=[e for e in nacl(a)["Entries"] if not e["Egress"]]), (1, 0)),
 ("subnet filter: one reply port is enough", lambda a: nacl(a).update(Entries=[e for e in nacl(a)["Entries"] if not e["Egress"]] + [acl_rule(100, True, "allow", ports=(443, 443))]), (3, 0)),
 ("Block Public Access on", bpa("block-bidirectional"), (1, 0)),
 ("Block Public Access on, subnet excluded", bpa("block-bidirectional", [(PUB, "allow-bidirectional")]), (3, 0)),
 ("Block Public Access on, only egress excluded", bpa("block-bidirectional", [(PUB, "allow-egress")]), (1, 0)),
 ("open group sits on another card", lambda a: eni(a).update(Groups=[{"GroupId": SGDEF, "GroupName": "default"}]), (1, 0)),
 ("port 80 opened: the load balancer becomes a second door", both(only_ports(80, 8080), lambda a: eni(a)["PrivateIpAddresses"][0].pop("Association")), (3, 0)),
 ("load balancer turned internal", both(only_ports(80, 8080), lambda a: eni(a)["PrivateIpAddresses"][0].pop("Association"), lambda a: find(a, "elbv2", "DescribeLoadBalancers")["LoadBalancers"][0].update(Scheme="internal")), (1, 0)),
 # ---- the server
 ("the server is stopped", lambda a: inst(a).update(State={"Code": 80, "Name": "stopped"}), (1, 0)),
 ("no instance profile", lambda a: inst(a).pop("IamInstanceProfile"), (1, 0)),
 ("metadata service off", lambda a: inst(a)["MetadataOptions"].update(HttpEndpoint="disabled"), (1, 0)),
 ("IMDSv2 required (does not close it)", lambda a: inst(a)["MetadataOptions"].update(HttpTokens="required"), (3, 0)),
 # ---- the role
 ("customer bucket out of the role", drop_bucket(CUST), (2, 0)),
 ("explicit Deny in the role", lambda a: stm(a).append(deny("s3:Get*")), (1, 0)),
 ("Deny only for one folder", lambda a: stm(a).append(deny("s3:GetObject", f"arn:aws:s3:::{CUST}/secret/*")), (3, 0)),
 ("role may read one folder only", lambda a: stm(a)[1].update(Resource=f"arn:aws:s3:::{CUST}/reports/*"), (3, 0)),
 ("boundary allows only EC2", boundary(doc(allow("ec2:*"))), (2, 0)),     # the public bucket policy still lets the role in
 ("boundary cannot be read", boundary(None), (2, 1)),
 ("condition on an unknown tag", lambda a: stm(a)[1].update(Condition={"StringEquals": {"aws:PrincipalTag/team": "red"}}), (2, 1)),
 ("condition: only from one office", lambda a: stm(a)[1].update(Condition={"IpAddress": {"aws:SourceIp": "198.51.100.0/24"}}), (2, 1)),
 ("role is administrator: one path to the account, not one per bucket", lambda a: stm(a).append(allow("*")), (2, 0)),
 # a stronger role in the same account, and three ways to reach it or not
 ("may start servers and hand them the stronger role", both(second_role(doc(allow("*"))), may(allow("ec2:RunInstances"), allow("iam:PassRole", OPS))), (4, 0)),
 ("may start servers, but may not hand over that role", both(second_role(doc(allow("*"))), may(allow("ec2:RunInstances"), allow("iam:PassRole", OPS + "-old"))), (3, 0)),
 ("may hand over the role, but may not start servers", both(second_role(doc(allow("*"))), may(allow("iam:PassRole", OPS))), (3, 0)),
 ("the stronger role sits in no instance profile", both(second_role(doc(allow("*")), profile=False), may(allow("ec2:RunInstances"), allow("iam:PassRole", OPS))), (3, 0)),
 ("may give the stronger role's rights to itself", may(allow("iam:AttachRolePolicy", ROLE)), (4, 0)),
 ("administrator, but a boundary keeps it to S3", both(lambda a: stm(a).append(allow("*")), boundary(doc(allow("s3:*")))), (4, 0)),   # reads all three buckets, one of them public too
 ("almost an administrator: may not touch IAM", lambda a: stm(a).extend([allow("*"), deny("iam:*")]), (4, 0)),
 # ---- the buckets
 ("public access blocked on backups", block_public(BACK), (2, 0)),
 ("public access blocked for the whole account", lambda a: next(x for x in a if x["service"] == "s3control").update(response={"PublicAccessBlockConfiguration": lab1.BLOCK(True)}), (2, 0)),
 ("bucket policy denies the role", bucket_policy(CUST, doc(deny("s3:*", [f"arn:aws:s3:::{CUST}", f"arn:aws:s3:::{CUST}/*"], Principal={"AWS": ROLE}))), (2, 0)),
 ("bucket lets the role in, role says nothing", both(drop_bucket(CUST), bucket_policy(CUST, doc(allow("s3:GetObject", f"arn:aws:s3:::{CUST}/*", Principal={"AWS": ROLE})))), (3, 0)),
 ("bucket names another account only", both(drop_bucket(CUST), bucket_policy(CUST, doc(allow("s3:GetObject", f"arn:aws:s3:::{CUST}/*", Principal={"AWS": "arn:aws:iam::444455556666:root"})))), (2, 0)),
 # ---- fixes from the research, together
 ("fix: role cleaned, backups blocked, public policy still there", both(drop_bucket(CUST), drop_bucket(BACK), block_public(BACK)), (1, 0)),   # the policy still lets every role of this account in
 ("fix: role cleaned, backups blocked, public policy deleted", both(drop_bucket(CUST), drop_bucket(BACK), block_public(BACK), lambda a: next(x for x in a if x["operation"] == "GetBucketPolicy" and x["params"]["Bucket"] == BACK).update(response={"_error": "NoSuchBucketPolicy"})), (0, 0)),
]

if __name__ == "__main__":
    bad = 0
    for name, change, want in CASES:
        a = copy.deepcopy(saved()); change(a)
        q, found, ps = paths(a)
        got = (sum(status(r)[0] == "confirmed" for _, r in ps), sum(status(r)[0] == "possible" for _, r in ps))
        ok = got == want; bad += not ok
        print(f"{'ok  ' if ok else 'BAD '} {name:58s} confirmed {got[0]} possible {got[1]}" + ("" if ok else f"   expected {want}"))
        if not ok:
            for f, r in ps: print("        ", line(f, r))
    print("wrong:", bad, "of", len(CASES))

    print("\nREFUSE ONE CALL AT A TIME. Every path must stay (confirmed or possible), or an open end must say where we lost it. Nothing new may be confirmed.")
    key = lambda f, r: (str(f), tuple(s.rule.id for s in r))
    _, _, full = paths(saved()); base = {key(f, r) for f, r in full}; wrong = 0
    for x in saved():
        if x["service"] == "sts": continue
        a = copy.deepcopy(saved()); refuse(x["service"], x["operation"], **x["params"])(a)
        q, found, ps = paths(a)
        now = {key(f, r): status(r) for f, r in ps}
        lost = base - set(now); fresh = {k for k, s in now.items() if s[0] == "confirmed"} - base
        silent = bool(lost) and not q.open_ends; wrong += silent or bool(fresh)
        conf = sum(s[0] == "confirmed" for s in now.values())
        print(f"{'SILENT LOSS' if silent else 'INVENTED' if fresh else 'ok'} {x['service']}:{x['operation']} {short(str(list(x['params'].values())[:1]))[:44]}".ljust(92),
              f"confirmed {conf} possible {len(now) - conf}" + (" | org limits not checked" if any(s[2] for s in now.values()) else "") + (f" | open end: {list(q.open_ends)[0]}" if q.open_ends else ""))
    print("wrong:", wrong)

    print("\nREFUSE WHAT WE CHANGED. If other content of one call would close a path, refusing that call may not leave the path confirmed.")
    wrong = n = 0
    for name, change, _ in CASES:
        a = copy.deepcopy(saved()); change(a)
        diff = [x for x, y in zip(a, saved()) if x != y]
        if len(diff) != 1: continue
        n += 1
        there = {key(f, r) for f, r in paths(a)[2]}
        b = copy.deepcopy(saved()); refuse(diff[0]["service"], diff[0]["operation"], **diff[0]["params"])(b)
        q, _, ps = paths(b)
        sure = {key(f, r) for f, r in ps if status(r)[0] == "confirmed"}; seen = {key(f, r) for f, r in ps}
        if sure - there: wrong += 1; print("TOO SURE ", name, "| still confirmed:", [k[0][-46:] + " via " + ">".join(k[1]) for k in sure - there])
        if there - seen and not q.open_ends: wrong += 1; print("SILENT   ", name, there - seen)
    print("checked", n, "wrong", wrong)
