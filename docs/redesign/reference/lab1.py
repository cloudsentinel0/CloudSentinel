"""Lab 1 as AWS would describe it: one saved answer per call, same shape as boto3 returns.
Built by hand from the lab's Terraform file. IDs are invented. No AWS call is made."""
import json, sys

ACCT, REGION, PART = "111122223333", "us-east-1", "aws"
CUST, BACK, LOGS = (f"{n}-{ACCT}-{REGION}" for n in ("acme-customer-records-prod", "acme-payments-backups-prod", "acme-edge-logs-prod"))
ROLE = f"arn:aws:iam::{ACCT}:role/acme-payments-api-prod-role"
PROFILE = f"arn:aws:iam::{ACCT}:instance-profile/acme-payments-api-prod-profile"
VPC, IGW, SG, SGDEF = "vpc-0a1b2c3d4e5f60001", "igw-0a1b2c3d4e5f60001", "sg-0a1b2c3d4e5f60001", "sg-0a1b2c3d4e5f60009"
PUB, PUBB, APP, DATA = (f"subnet-0a1b2c3d4e5f6000{i}" for i in (1, 4, 2, 3))
RTMAIN, RTPUB, ACLDEF, ACLOPEN = "rtb-0a1b2c3d4e5f60000", "rtb-0a1b2c3d4e5f60001", "acl-0a1b2c3d4e5f60000", "acl-0a1b2c3d4e5f60001"
INST, ENI, VOL = "i-0a1b2c3d4e5f60001", "eni-0a1b2c3d4e5f60001", "vol-0a1b2c3d4e5f60001"
LB = f"arn:aws:elasticloadbalancing:{REGION}:{ACCT}:loadbalancer/app/acme-payments-edge-prod-alb/50dc6c495c0c9188"
TG = f"arn:aws:elasticloadbalancing:{REGION}:{ACCT}:targetgroup/acme-payments-api-prod-tg/73e2d6bc24d8a067"
LS = f"arn:aws:elasticloadbalancing:{REGION}:{ACCT}:listener/app/acme-payments-edge-prod-alb/50dc6c495c0c9188/f2f7dc8efc522ab2"
ANY4 = [{"CidrIp": "0.0.0.0/0"}]
T0 = "2026-12-24T12:00:00+00:00"


def perm(port):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": ANY4, "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []}


ALLPERM = {"IpProtocol": "-1", "IpRanges": ANY4, "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []}


def acl(acl_id, default, subnets, deny_all=False):
    e = []
    for egress in (False, True):
        e.append({"RuleNumber": 100, "Egress": egress, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"})
        e.append({"RuleNumber": 32767, "Egress": egress, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0"})
    return {"NetworkAclId": acl_id, "VpcId": VPC, "IsDefault": default, "OwnerId": ACCT, "Entries": e, "Tags": [],
            "Associations": [{"NetworkAclAssociationId": f"aclassoc-0{i}", "NetworkAclId": acl_id, "SubnetId": s} for i, s in enumerate(subnets)]}


def subnet(sid, cidr, az, public, name):
    return {"SubnetId": sid, "VpcId": VPC, "CidrBlock": cidr, "AvailabilityZone": az, "MapPublicIpOnLaunch": public, "State": "available",
            "OwnerId": ACCT, "Ipv6CidrBlockAssociationSet": [], "Tags": [{"Key": "Name", "Value": name}],
            "SubnetArn": f"arn:aws:ec2:{REGION}:{ACCT}:subnet/{sid}"}


LOCAL = {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"}
POLICY = {"Version": "2012-10-17", "Statement": [
    {"Action": ["s3:ListBucket"], "Effect": "Allow", "Resource": f"arn:aws:s3:::{CUST}"},
    {"Action": ["s3:GetObject", "s3:PutObject"], "Effect": "Allow", "Resource": f"arn:aws:s3:::{CUST}/*"},
    {"Action": ["s3:GetObject"], "Effect": "Allow", "Resource": f"arn:aws:s3:::{BACK}/*"}]}
TRUST = {"Version": "2012-10-17", "Statement": [{"Action": "sts:AssumeRole", "Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}}]}
PUBLIC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{BACK}/*"}]}
BLOCK = lambda on: {"BlockPublicAcls": on, "IgnorePublicAcls": on, "BlockPublicPolicy": on, "RestrictPublicBuckets": on}


def calls():
    """[(service, operation, params, response or {'_error': code})]"""
    eni = {"NetworkInterfaceId": ENI, "SubnetId": PUB, "VpcId": VPC, "OwnerId": ACCT, "Status": "in-use", "InterfaceType": "interface",
           "SourceDestCheck": True, "RequesterManaged": False, "Description": "", "Groups": [{"GroupId": SG, "GroupName": "acme-payments-api-sg"}],
           "Attachment": {"InstanceId": INST, "InstanceOwnerId": ACCT, "Status": "attached", "DeviceIndex": 0},
           "PrivateIpAddress": "10.0.1.10", "Ipv6Addresses": [],
           "PrivateIpAddresses": [{"Primary": True, "PrivateIpAddress": "10.0.1.10", "Association": {"PublicIp": "203.0.113.10", "IpOwnerId": "amazon"}}]}
    db_eni = {"NetworkInterfaceId": "eni-0a1b2c3d4e5f60002", "SubnetId": DATA, "VpcId": VPC, "OwnerId": ACCT, "Status": "in-use", "InterfaceType": "interface",
              "SourceDestCheck": True, "RequesterManaged": True, "RequesterId": "amazon-rds", "Description": "RDSNetworkInterface",
              "Groups": [{"GroupId": SG, "GroupName": "acme-payments-api-sg"}], "PrivateIpAddress": "10.0.3.20", "Ipv6Addresses": [],
              "PrivateIpAddresses": [{"Primary": True, "PrivateIpAddress": "10.0.3.20", "Association": {"PublicIp": "203.0.113.20", "IpOwnerId": "amazon-rds"}}]}
    inst = {"InstanceId": INST, "ImageId": "ami-0c02fb55956c7d316", "InstanceType": "t2.micro", "State": {"Code": 16, "Name": "running"},
            "LaunchTime": T0, "VpcId": VPC, "SubnetId": PUB, "PublicIpAddress": "203.0.113.10", "PrivateIpAddress": "10.0.1.10",
            "IamInstanceProfile": {"Arn": PROFILE, "Id": "AIPAEXAMPLEPROFILE001"},
            "MetadataOptions": {"State": "applied", "HttpTokens": "optional", "HttpPutResponseHopLimit": 1, "HttpEndpoint": "enabled"},
            "SecurityGroups": [{"GroupId": SG, "GroupName": "acme-payments-api-sg"}], "NetworkInterfaces": [],
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": VOL, "Status": "attached"}}],
            "Tags": [{"Key": "Name", "Value": "acme-payments-api-prod-01"}]}
    role = {"Path": "/", "RoleName": ROLE.split("/")[-1], "RoleId": "AROAEXAMPLEROLE000001", "Arn": ROLE, "CreateDate": T0,
            "AssumeRolePolicyDocument": TRUST, "AttachedManagedPolicies": [], "Tags": [],
            "RolePolicyList": [{"PolicyName": "terraform-20261224120000000000000001", "PolicyDocument": POLICY}],
            "InstanceProfileList": [{"Path": "/", "InstanceProfileName": PROFILE.split("/")[-1], "InstanceProfileId": "AIPAEXAMPLEPROFILE001", "Arn": PROFILE,
                                     "CreateDate": T0, "Roles": [{"Path": "/", "RoleName": ROLE.split("/")[-1], "RoleId": "AROAEXAMPLEROLE000001", "Arn": ROLE, "CreateDate": T0}]}]}
    db = {"DBInstanceIdentifier": "acme-orders-db-prod-01", "Engine": "mysql", "DBInstanceStatus": "available", "PubliclyAccessible": True, "StorageEncrypted": False,
          "AvailabilityZone": "us-east-1b", "Endpoint": {"Address": "acme-orders-db-prod-01.example.us-east-1.rds.amazonaws.com", "Port": 3306},
          "VpcSecurityGroups": [{"VpcSecurityGroupId": SG, "Status": "active"}], "IAMDatabaseAuthenticationEnabled": False,
          "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCT}:db:acme-orders-db-prod-01",
          "DBSubnetGroup": {"DBSubnetGroupName": "acme-db-subnet-group", "VpcId": VPC,
                            "Subnets": [{"SubnetIdentifier": DATA, "SubnetStatus": "Active"}, {"SubnetIdentifier": APP, "SubnetStatus": "Active"}]}}
    out = [
        ("sts", "GetCallerIdentity", {}, {"UserId": "AIDAEXAMPLEAUDITOR001", "Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/auditor"}),
        ("organizations", "DescribeOrganization", {}, {"_error": "AWSOrganizationsNotInUseException"}),
        ("ec2", "DescribeVpcBlockPublicAccessOptions", {}, {"VpcBlockPublicAccessOptions": {"AwsAccountId": ACCT, "AwsRegion": REGION, "State": "default-state", "InternetGatewayBlockMode": "off"}}),
        ("ec2", "DescribeVpcBlockPublicAccessExclusions", {}, {"VpcBlockPublicAccessExclusions": []}),
        ("ec2", "DescribeInstances", {}, {"Reservations": [{"ReservationId": "r-0a1b2c3d4e5f60001", "OwnerId": ACCT, "Groups": [], "Instances": [inst]}]}),
        ("ec2", "DescribeNetworkInterfaces", {}, {"NetworkInterfaces": [eni, db_eni]}),
        ("ec2", "DescribeSecurityGroups", {}, {"SecurityGroups": [
            {"GroupId": SG, "GroupName": "acme-payments-api-sg", "Description": "Managed by Terraform", "VpcId": VPC, "OwnerId": ACCT,
             "IpPermissions": [perm(22), perm(8080), perm(3306)], "IpPermissionsEgress": [ALLPERM], "Tags": []},
            {"GroupId": SGDEF, "GroupName": "default", "Description": "default VPC security group", "VpcId": VPC, "OwnerId": ACCT,
             "IpPermissions": [], "IpPermissionsEgress": [ALLPERM], "Tags": []}]}),
        ("ec2", "DescribeVpcs", {}, {"Vpcs": [{"VpcId": VPC, "CidrBlock": "10.0.0.0/16", "State": "available", "IsDefault": False, "OwnerId": ACCT,
                                              "CidrBlockAssociationSet": [], "Ipv6CidrBlockAssociationSet": [], "Tags": [{"Key": "Name", "Value": "acme-payments-prod-vpc"}]}]}),
        ("ec2", "DescribeSubnets", {}, {"Subnets": [subnet(PUB, "10.0.1.0/24", "us-east-1a", True, "acme-payments-edge-public-a"), subnet(PUBB, "10.0.4.0/24", "us-east-1b", True, "acme-payments-edge-public-b"),
                                                   subnet(APP, "10.0.2.0/24", "us-east-1a", False, "acme-payments-app-private-a"), subnet(DATA, "10.0.3.0/24", "us-east-1b", False, "acme-payments-data-private-b")]}),
        ("ec2", "DescribeRouteTables", {}, {"RouteTables": [
            {"RouteTableId": RTMAIN, "VpcId": VPC, "OwnerId": ACCT, "Routes": [LOCAL], "Tags": [], "PropagatingVgws": [],
             "Associations": [{"Main": True, "RouteTableAssociationId": "rtbassoc-00", "RouteTableId": RTMAIN, "AssociationState": {"State": "associated"}}]},
            {"RouteTableId": RTPUB, "VpcId": VPC, "OwnerId": ACCT, "Tags": [], "PropagatingVgws": [],
             "Routes": [LOCAL, {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": IGW, "Origin": "CreateRoute", "State": "active"}],
             "Associations": [{"Main": False, "RouteTableAssociationId": f"rtbassoc-0{i}", "RouteTableId": RTPUB, "SubnetId": s, "AssociationState": {"State": "associated"}} for i, s in ((1, PUB), (2, DATA))]}]}),
        ("ec2", "DescribeNetworkAcls", {}, {"NetworkAcls": [acl(ACLDEF, True, [PUB, PUBB, APP, DATA]), acl(ACLOPEN, False, [])]}),
        ("ec2", "DescribeInternetGateways", {}, {"InternetGateways": [{"InternetGatewayId": IGW, "OwnerId": ACCT, "Tags": [], "Attachments": [{"State": "available", "VpcId": VPC}]}]}),
        ("elbv2", "DescribeLoadBalancers", {}, {"LoadBalancers": [{"LoadBalancerArn": LB, "LoadBalancerName": "acme-payments-edge-prod-alb", "DNSName": "acme-payments-edge-prod-alb-1.us-east-1.elb.amazonaws.com",
            "Scheme": "internet-facing", "Type": "application", "VpcId": VPC, "State": {"Code": "active"}, "IpAddressType": "ipv4", "SecurityGroups": [SG],
            "AvailabilityZones": [{"ZoneName": "us-east-1a", "SubnetId": PUB}, {"ZoneName": "us-east-1b", "SubnetId": PUBB}]}]}),
        ("elbv2", "DescribeListeners", {"LoadBalancerArn": LB}, {"Listeners": [{"ListenerArn": LS, "LoadBalancerArn": LB, "Port": 80, "Protocol": "HTTP", "DefaultActions": [{"Type": "forward", "TargetGroupArn": TG}]}]}),
        ("elbv2", "DescribeRules", {"ListenerArn": LS}, {"Rules": []}),
        ("elbv2", "DescribeTargetGroups", {}, {"TargetGroups": [{"TargetGroupArn": TG, "TargetGroupName": "acme-payments-api-prod-tg", "Protocol": "HTTP", "Port": 8080, "VpcId": VPC, "TargetType": "instance", "LoadBalancerArns": [LB]}]}),
        ("elbv2", "DescribeTargetHealth", {"TargetGroupArn": TG}, {"TargetHealthDescriptions": [{"Target": {"Id": INST, "Port": 8080}, "HealthCheckPort": "8080", "TargetHealth": {"State": "healthy"}}]}),
        ("ssm", "DescribeInstanceInformation", {}, {"InstanceInformationList": []}),
        ("rds", "DescribeDBInstances", {}, {"DBInstances": [db]}),
        ("iam", "GetAccountAuthorizationDetails", {}, {"UserDetailList": [{"Path": "/", "UserName": "auditor", "UserId": "AIDAEXAMPLEAUDITOR001", "Arn": f"arn:aws:iam::{ACCT}:user/auditor", "CreateDate": T0, "GroupList": [], "AttachedManagedPolicies": []}],
                                                      "GroupDetailList": [], "RoleDetailList": [role], "Policies": [], "IsTruncated": False}),
        ("s3", "ListBuckets", {}, {"Buckets": [{"Name": b, "CreationDate": T0, "BucketRegion": REGION} for b in (CUST, BACK, LOGS)], "Owner": {"ID": "0" * 64}}),
        ("s3control", "GetPublicAccessBlock", {"AccountId": ACCT}, {"_error": "NoSuchPublicAccessBlockConfiguration"}),
    ]
    for b in (CUST, BACK, LOGS):
        out += [("s3", "GetBucketPolicy", {"Bucket": b}, {"Policy": json.dumps(PUBLIC)} if b == BACK else {"_error": "NoSuchBucketPolicy"}),
                ("s3", "GetPublicAccessBlock", {"Bucket": b}, {"PublicAccessBlockConfiguration": BLOCK(b != BACK)}),
                ("s3", "GetBucketOwnershipControls", {"Bucket": b}, {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}),
                ("s3", "GetBucketEncryption", {"Bucket": b}, {"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}})]
    return out


if __name__ == "__main__":
    json.dump([dict(zip(("service", "operation", "params", "response"), c), region="global" if c[0] in ("iam", "organizations", "sts") else REGION) for c in calls()], open(sys.argv[1], "w"), indent=1)
    print(len(calls()), "saved answers")
