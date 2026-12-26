"""Turns saved AWS answers into something the rules can ask questions about.

One saved answer = {service, operation, params, region, response}. A refused call has response {"_error": code}.
Rule number one: get() returns None when a call was refused or never made. None is never treated as an empty list."""
from __future__ import annotations
import copy, json
from answers import ALL, ANY, Answer, Missing, Unread, NotRead, yes, no, unknown, ALLOWED, UNKNOWN, DENIED
from network import Net, ways_in, show_ports
import iam_reference as iam

NOT_SET = {"NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration", "OwnershipControlsNotFoundError",
           "ServerSideEncryptionConfigurationNotFoundError", "ResourceNotFoundException"}   # "there is none" is an answer
ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


class Account:
    def __init__(self, saved: list[dict]):
        self.saved = saved
        self.id = self.get("sts", "GetCallerIdentity")["Account"]

    def answers(self, service, operation, **params):
        return [a for a in self.saved if a["service"] == service and a["operation"] == operation
                and all(a["params"].get(k) == v for k, v in params.items())]

    def get(self, service, operation, **params):
        """The response, {} if AWS said "not set", None if we do not know."""
        hits = self.answers(service, operation, **params)
        if not hits:
            return None
        r = hits[0]["response"]
        if "_error" in r:
            return {} if r["_error"] in NOT_SET else None
        return r

    def rows(self, service, operation, key, **params):
        r = self.get(service, operation, **params)
        return None if r is None else r.get(key, [])

    # ------------------------------------------------------------ network
    def net(self) -> Net:
        def table(op, rows_key, key, what):
            rows = self.rows("ec2", op, rows_key)
            return Unread(f"ec2:{op}", what) if rows is None else {r[key]: r for r in rows}
        res = self.rows("ec2", "DescribeInstances", "Reservations") or []
        lbs = self.rows("elbv2", "DescribeLoadBalancers", "LoadBalancers")
        tgs = self.rows("elbv2", "DescribeTargetGroups", "TargetGroups")
        if lbs is None:
            lbs = Unread("elasticloadbalancing:DescribeLoadBalancers", "load balancers")
        else:
            lbs = copy.deepcopy(lbs)
            for lb in lbs:
                ls = self.rows("elbv2", "DescribeListeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"])
                lb["Listeners"] = Unread("elasticloadbalancing:DescribeListeners", f"listeners of {lb['LoadBalancerName']}") if ls is None else copy.deepcopy(ls)
                for x in ls and lb["Listeners"] or []:
                    r = self.rows("elbv2", "DescribeRules", "Rules", ListenerArn=x["ListenerArn"])
                    x["Rules"] = Unread("elasticloadbalancing:DescribeRules", f"rules of {lb['LoadBalancerName']}") if r is None else r
        if tgs is None:
            tgs = Unread("elasticloadbalancing:DescribeTargetGroups", "target groups")
        else:
            full = {}
            for g in tgs:
                h = self.rows("elbv2", "DescribeTargetHealth", "TargetHealthDescriptions", TargetGroupArn=g["TargetGroupArn"])
                full[g["TargetGroupArn"]] = dict(g, Targets=Unread("elasticloadbalancing:DescribeTargetHealth", f"targets of {g['TargetGroupName']}") if h is None
                                                 else [{"Id": x["Target"]["Id"], "Port": x["Target"]["Port"], "State": x["TargetHealth"]["State"]} for x in h])
            tgs = full
        bpa = self.get("ec2", "DescribeVpcBlockPublicAccessOptions")
        exc = self.rows("ec2", "DescribeVpcBlockPublicAccessExclusions", "VpcBlockPublicAccessExclusions")
        return Net(instances={i["InstanceId"]: i for r in res for i in r["Instances"]},
                   enis=table("DescribeNetworkInterfaces", "NetworkInterfaces", "NetworkInterfaceId", "network cards"),
                   subnets=table("DescribeSubnets", "Subnets", "SubnetId", "subnets"),
                   vpcs=table("DescribeVpcs", "Vpcs", "VpcId", "VPCs"),
                   route_tables=table("DescribeRouteTables", "RouteTables", "RouteTableId", "route tables"),
                   nacls=table("DescribeNetworkAcls", "NetworkAcls", "NetworkAclId", "network ACLs"),
                   security_groups=table("DescribeSecurityGroups", "SecurityGroups", "GroupId", "security groups"),
                   internet_gateways=table("DescribeInternetGateways", "InternetGateways", "InternetGatewayId", "internet gateways"),
                   bpa=bpa["VpcBlockPublicAccessOptions"] if bpa else Unread("ec2:DescribeVpcBlockPublicAccessOptions", "VPC Block Public Access"),
                   bpa_exclusions=Unread("ec2:DescribeVpcBlockPublicAccessExclusions", "Block Public Access exclusions") if exc is None else exc,
                   load_balancers=lbs, target_groups=tgs)

    # ------------------------------------------------------------ identities
    def identities(self):
        g = self.get("iam", "GetAccountAuthorizationDetails")
        if g is None:
            return None
        docs = {p["Arn"]: next(v["Document"] for v in p["PolicyVersionList"] if v["IsDefaultVersion"]) for p in g["Policies"]}
        out = {}
        for r in g["RoleDetailList"]:
            out[r["Arn"]] = dict(kind="role", inline=[p["PolicyDocument"] for p in r["RolePolicyList"]],
                                 attached=[docs.get(p["PolicyArn"]) for p in r["AttachedManagedPolicies"]],
                                 boundary=docs.get(r["PermissionsBoundary"]["PermissionsBoundaryArn"], "unreadable") if r.get("PermissionsBoundary") else None,
                                 trust=r["AssumeRolePolicyDocument"], id=r["RoleId"], profiles=[p["Arn"] for p in r["InstanceProfileList"]])
        for u in g["UserDetailList"]:
            out[u["Arn"]] = dict(kind="user", inline=[p["PolicyDocument"] for p in u.get("UserPolicyList", [])],
                                 attached=[docs.get(p["PolicyArn"]) for p in u["AttachedManagedPolicies"]], boundary=None, trust=None, id=u["UserId"], profiles=[])
        return out

    def scps(self):
        o = self.answers("organizations", "DescribeOrganization")
        if o and o[0]["response"].get("_error") == "AWSOrganizationsNotInUseException":
            return []
        return "unreadable"


PROBE = "cloudsentinel-made-up-name"          # stands for "any thing in the account" when we ask what an identity may do to everything


class Questions:
    """Everything the rules may ask. Each method yields (arguments, Answer)."""

    def __init__(self, acct: Account):
        self.a, self.net, self.who, self.scp = acct, acct.net(), acct.identities(), acct.scps()
        self.open_ends = {}                      # place -> why we lost the trail
        self.iam_read = self.who is not None
        self.who = self.who or {}
        b = acct.rows("s3", "ListBuckets", "Buckets")
        self.buckets = [x["Name"] for x in b or []]
        if b is None:                            # the list was refused, but policies name buckets
            self.open_ends["the list of buckets"] = "s3:ListAllMyBuckets was refused; only buckets named in a policy are checked"
            self.buckets = sorted({r[13:].split("/")[0] for x in self.who.values() for d in x["inline"] + x["attached"] if d for s in iam.aslist(d["Statement"])
                                   for r in iam.aslist(s.get("Resource")) if r.startswith("arn:aws:s3:::") and "*" not in r[13:].split("/")[0]})
        if acct.rows("ec2", "DescribeInstances", "Reservations") is None:
            self.open_ends["servers"] = "ec2:DescribeInstances was refused, so no server was looked at"
        self.memo = {}

    def table(self):
        return {n: getattr(self, n) for n in ("reaches", "server_role", "metadata_on", "can", "anyone_can", "ssm_online", "stronger_copy", "in_profile", "function_role", "is_admin")}

    # ---- network
    def reaches(self, e, i):
        for iid in [i] if i else self.net.instances:
            doors, total = ways_in(self.net, iid)
            for m in [m for d in doors for m in d.answer.missing if m.blind]:
                self.open_ends[f"{m.what} in front of {iid}"] = m.cause
            open_ = [d for d in doors if d.answer.value == total.value]
            if total.value != DENIED and all(d.latent for d in open_): yield ("internet", iid), no(f"{iid} is stopped"); continue
            yield ("internet", iid), total if total.value != ALLOWED else yes(*[f"{d.kind} door at {d.address}: {show_ports(d.ports)}" for d in open_], *total.because)

    # ---- server
    def server_role(self, i, r):
        for iid in [i] if i else self.net.instances:
            prof = self.net.instances[iid].get("IamInstanceProfile", {}).get("Arn")
            if not prof:
                yield (iid, None), no(f"{iid} has no instance profile"); continue
            roles = [arn for arn, x in self.who.items() if prof in x["profiles"]]
            if not roles:
                self.open_ends[f"the role behind {prof.split('/')[-1]}"] = "iam:GetAccountAuthorizationDetails was refused, so we cannot say what this server may do" if not self.iam_read else "the profile holds no role we know"
                yield (iid, "role behind " + prof), unknown("role of the instance profile", "IAM data was refused"); continue
            yield (iid, roles[0]), yes(f"instance profile {prof.split('/')[-1]} holds {roles[0].split('/')[-1]}")

    def metadata_on(self, i):
        m = self.net.instances[i]["MetadataOptions"]
        yield (i,), no("the metadata service is switched off") if m["HttpEndpoint"] == "disabled" else yes(f"metadata service is on, HttpTokens is {m['HttpTokens']}")

    def ssm_online(self, i):
        rows = self.a.rows("ssm", "DescribeInstanceInformation", "InstanceInformationList")
        for iid in [i] if i else self.net.instances:
            if rows is None:
                yield (iid,), unknown("Systems Manager status", "ssm:DescribeInstanceInformation was refused"); continue
            hit = [x for x in rows if x["InstanceId"] == iid]
            yield (iid,), yes(f"the Systems Manager agent on {iid} is online") if hit and hit[0]["PingStatus"] == "Online" else no(f"{iid} is not online in Systems Manager")

    # ---- permissions
    def resources(self, action):
        svc, op = action.split(":")
        reg = "us-east-1"
        if svc == "s3": return ["arn:aws:s3:::" + b for b in self.buckets]
        if action in ("sts:AssumeRole", "iam:PassRole") or (svc == "iam" and "Role" in op): return [a for a, x in self.who.items() if x["kind"] == "role"]
        if action == "ssm:SendCommand": return [f"arn:aws:ec2:{reg}:{self.a.id}:instance/{i}" for i in self.net.instances]
        if svc == "lambda": return [f["FunctionArn"] for f in self.a.rows("lambda", "ListFunctions", "Functions") or []]
        if svc == "secretsmanager": return [s["ARN"] for s in self.a.rows("secretsmanager", "ListSecrets", "SecretList") or []]
        return ["*"]

    def policies_on(self, arn):
        """(resource policy or None, extra facts, [names of what we could not read])."""
        if PROBE in arn: return None, {}, []                               # a made-up thing has no policy of its own
        if arn.startswith("arn:aws:s3:::"):
            b = arn[13:].split("/")[0]
            pol, bpa, own = (self.a.get("s3", op, Bucket=b) for op in ("GetBucketPolicy", "GetPublicAccessBlock", "GetBucketOwnershipControls"))
            acc = self.a.get("s3control", "GetPublicAccessBlock", AccountId=self.a.id)      # account switch and bucket switch: the stricter one wins
            on = {k: any((x or {}).get("PublicAccessBlockConfiguration", {}).get(k) for x in (bpa, acc)) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}
            facts = {"bucket": {"account": self.a.id, "block_public_access": on,
                                "object_ownership": ((own or {}).get("OwnershipControls") or {"Rules": [{"ObjectOwnership": "ObjectWriter"}]})["Rules"][0]["ObjectOwnership"], "object_owner": self.a.id}}
            gaps = [n for n, v in (("policy of bucket " + b, pol), ("public access block of " + b, bpa), ("public access block of the account", acc)) if v is None]
            if on["RestrictPublicBuckets"]: gaps = [g for g in gaps if not g.startswith("public access block")]   # one switch is on: the other cannot change it
            return (json.loads(pol["Policy"]) if pol else None), facts, gaps
        if arn in self.who and self.who[arn]["trust"]:
            return self.who[arn]["trust"], {}, []
        if ":secret:" in arn:
            p = self.a.get("secretsmanager", "GetResourcePolicy", SecretId=arn)
            return (json.loads(p["ResourcePolicy"]) if p and p.get("ResourcePolicy") else None), {}, ["policy of the secret"] if p is None else []
        if ":key/" in arn:
            p = self.a.get("kms", "GetKeyPolicy", KeyId=arn)
            return (json.loads(p["Policy"]) if p else None), {}, ["policy of the key"] if p is None else []
        return None, {}, []

    def decide(self, who, action, arn, context=None):
        """One permission question. What we could not read is tried with every content that matters:
        same result every time = a sure answer, otherwise unknown."""
        boosted = who.endswith("+"); base = who.rstrip("+")
        x = self.who.get(base)
        docs = [] if x is None else x["inline"] + [d for d in x["attached"] if d] + ([ADMIN_DOC] if boosted else [])
        doc, facts, gaps = self.policies_on(arn)
        owner = "arn:aws:s3:::" + arn[13:].split("/")[0] if arn.startswith("arn:aws:s3:::") else arn
        every = lambda effect: {"Version": "2012-10-17", "Statement": [{"Effect": effect, "Principal": "*", "Action": "*", "Resource": ["*"]}]}

        def ask(document, block, scp):
            f = dict(copy.deepcopy(facts), owner=self.a.id)                    # "*" and new things belong to this account
            if block is not None: f["bucket"]["block_public_access"] = {"RestrictPublicBuckets": block}
            pol = {"identity": docs, "resource": [{"attached_to": owner, "document": document}] if document else [], "scp": scp, "rcp": [] if scp == [] else "unreadable"}
            if x and x["boundary"]: pol["boundary"] = x["boundary"]
            return iam.call({"policies": pol, "facts": f, "request": {"principal": base, "session_name": "i-0session", "action": action, "resource": arn, "context": context or {}}})[0]

        docs_to_try = [None, every("Allow"), every("Deny")] if any(g.startswith("policy") for g in gaps) else [doc]
        blocks = [False, True] if any(g.startswith("public access block") for g in gaps) else [None]
        seen = [ask(d, b, self.scp) for d in docs_to_try for b in blocks]
        name = base.split("/")[-1] if base != "anonymous" else "anyone"
        what = f"{action} on {arn.split(':::')[-1] if ':::' in arn else arn.split('/')[-1]}"
        if set(seen) == {ALLOWED}: return yes(f"{name} may {what}")
        if set(seen) == {DENIED}: return no(f"{name} may not {what}")
        if ALLOWED not in [ask(d, b, []) for d in docs_to_try for b in blocks] and gaps == []:
            return unknown(f"a condition or limit on {what}", "the policy depends on something the scan cannot see")
        if gaps and len(set(ask(d, b, []) for d in docs_to_try for b in blocks)) > 1:
            blind = ask(docs_to_try[0], blocks[0], []) == DENIED          # without the unread part nothing says yes
            if blind: self.open_ends[gaps[0]] = "the call was refused, so we cannot rule out that it lets someone in"
            return unknown(gaps[0], "the call was refused", blind=blind)
        return unknown("organization policies (SCPs and RCPs)", "we cannot read them from this account", "account",
                       "read them from the management account, or ask IAM's policy simulator")

    def witnesses(self, who, bucket_arn):
        """We never list objects. Try one made-up name per pattern written in the policies, plus a plain one."""
        x = self.who.get(who.rstrip("+")); docs = [] if x is None else x["inline"] + [d for d in x["attached"] if d]
        docs = docs + [d for d in [self.policies_on(bucket_arn)[0]] if d]
        keys = {"any-file"}
        for d in docs:
            for s in iam.aslist(d["Statement"]):
                for r in iam.aslist(s.get("Resource")):
                    if r.startswith(bucket_arn + "/"):
                        keys.add(r[len(bucket_arn) + 1:].replace("*", "x").replace("?", "x") or "x")
        return sorted(keys)

    def can(self, x, action, r):
        for res in [r] if r else self.resources(action):
            k = (x, action, res)
            if k not in self.memo:
                if action == "s3:GetObject":
                    parts = [(w, self.decide(x, action, f"{res}/{w}")) for w in self.witnesses(x, res)]
                    a = ANY(*[p for _, p in parts])
                    if a.value == ALLOWED and next(p for w, p in parts if w == "any-file").value != ALLOWED:
                        a = yes(*a.because, "only part of the bucket: " + ", ".join(w for w, p in parts if p.value == ALLOWED))
                    self.memo[k] = a
                else:
                    self.memo[k] = self.decide(x, action, res)
            yield (x, action, res), self.memo[k]

    def anyone_can(self, action, r):
        for res in [r] if r else self.resources(action):
            yield (action, res), ANY(*[self.decide("anonymous", action, f"{res}/{w}") for w in self.witnesses("nobody", res)])

    def is_admin(self, x, a):
        """Controls the whole account: may do each of these things to anything. One missing thing means no."""
        acct = f"arn:aws:iam::{self.a.id}:"
        probes = [("iam:AttachUserPolicy", acct + "user/" + PROBE), ("iam:PutRolePolicy", acct + "role/" + PROBE), ("iam:CreateAccessKey", acct + "user/" + PROBE),
                  ("iam:CreatePolicyVersion", acct + "policy/" + PROBE), ("s3:GetObject", f"arn:aws:s3:::{PROBE}/file"),
                  ("secretsmanager:GetSecretValue", f"arn:aws:secretsmanager:us-east-1:{self.a.id}:secret:{PROBE}"), ("ec2:RunInstances", "*")]
        yield (x, self.a.id), ALL(*[self.decide(x, action, arn) for action, arn in probes])

    # ---- small lookups
    def stronger_copy(self, r, b):
        yield (r, r + "+"), yes()

    def in_profile(self, r):
        for arn in [r] if r else self.who:
            p = self.who.get(arn, {}).get("profiles")
            yield (arn,), yes(f"{p[0].split('/')[-1]} already holds this role") if p else no("no instance profile holds this role")

    def function_role(self, f, r):
        for fn in self.a.rows("lambda", "ListFunctions", "Functions") or []:
            if f in (None, fn["FunctionArn"]):
                yield (fn["FunctionArn"], fn["Role"]), yes(f"{fn['FunctionName']} runs as {fn['Role'].split('/')[-1]}")
