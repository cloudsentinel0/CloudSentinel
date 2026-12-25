> Copied into the repo on 2026-12-24 as a research note. Facts were checked on that date; re-check anything dated before you rely on it.

# EC2 scan: what to collect, and how to decide whether something is reachable

Date: 24 December 2026. Method: reading only (AWS documentation, AWS policy documents, open-source code). No AWS command and no scanner was run. The repo was not changed.

How to read this report:

- A link after a statement is its source. "My inference" and "my design" mark things no source states.
- SA, VO and RO are the AWS managed policies [SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) (v96), [ViewOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html) (v50) and [ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html) (v193), as published on 9 December 2026. The yes/no columns were computed by script from those policy documents.
- ENI = network card of an instance (elastic network interface). SG = security group. NACL = network ACL (subnet filter). IGW = internet gateway. LB = load balancer. BPA = Block Public Access.
- "The scanner" means `backend/scanners/ec2_scanner.py`, read at commit ad725b9.

## Short version

1. **Use SecurityAudit.** It allows every read this blueprint needs, except two calls for a firewall that is still in preview. ViewOnlyAccess cannot read any IAM policy text, so it can never finish the step from instance to permissions. ReadOnlyAccess adds almost nothing useful here and lets the tool read file contents and stored parameters.
2. **Start from relations, not from a list of services.** The funnel is a good way to show results and a risky way to find them, because whatever is missing from the hand-made list disappears without a trace (section 2).
3. **Gates in series, doors in parallel.** Each way in is a door with several gates behind each other. One closed gate shuts a door. One open door makes the instance reachable. A gate that could not be read makes the answer "unknown", never "safe" (section 3).
4. **A private instance without a public IP can still be on the internet**, through a load balancer, Global Accelerator, a CloudFront VPC origin or an API Gateway link. Two of those skip the subnet filter as well.
5. **The present scanner drops most of the evidence it already receives.** `describe-instances` returns every network card, and the `--query` filter throws them away. A failed call is turned into an empty list, which reads as "nothing there" (section 6).

## 1. Collection blueprint

### Rules for every call

| Rule | Reason |
|---|---|
| Save the raw answer. Do not use `--query` while collecting | `--query` runs on your machine after the full answer has arrived, so it saves nothing at AWS and only loses evidence ([AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-filter.html)) |
| Ask for pages (`--page-size 1000` for most EC2 calls) | AWS "strongly" recommends paginated requests, because unpaginated ones are open to throttling and timeouts ([DescribeInstances](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstances.html)). The CLI adds a page size on its own only for volumes and snapshots ([CLI source](https://github.com/aws/aws-cli/blob/cfcb393d8897f79f4b8afb51ece016cc705ed68d/awscli/customizations/ec2/paginate.py)) |
| Never send an empty ID list | It becomes a "describe everything" call ([EC2 pagination](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-pagination.html)) |
| Add `--include-managed-resources` to calls for instances, ENIs, volumes and launch templates | Without it, resources that AWS manages for you can be missing from the list ([managed instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-managed-instances.html), [API parameter](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeNetworkInterfaces.html)) |
| Store a status with every answer: OK, DENIED, THROTTLED, TIMEOUT and so on | An empty list must mean "AWS said there are none" (section 5) |
| Store the AWS CLI or SDK version | See the note on old versions in section 5.6 |

The order below is by dependency: first what changes the meaning of later answers, then the instances, then the network, then what points at the instance from outside, then copies, then the role, then only the services that turned out to be connected.

### Phase 0. Who am I, and what will be hidden from me?

First, because these settings change how every later answer must be read. An account-wide block or a hidden instance cannot be noticed by looking at the instance list.

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 0.1 | `sts get-caller-identity` [API](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html) | Account, Arn | Is this the right account? Which principal is the scanner itself? | `sts:GetCallerIdentity` | Any Region | not needed | not needed | not needed |
| 0.2 | `ec2 describe-regions --all-regions` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRegions.html) | RegionName, OptInStatus | Which Regions exist, and which are switched off (so not visible, which is different from empty)? | `ec2:DescribeRegions` | Any one Region | yes | yes | yes |
| 0.3 | `ec2 get-managed-resource-visibility` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetManagedResourceVisibility.html) | Visibility.DefaultVisibility (`hidden` or `visible`) | Are AWS-managed instances left out of list calls here? | `ec2:GetManagedResourceVisibility` | Region | yes | yes | yes |
| 0.4 | `ec2 describe-vpc-block-public-access-options` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpcBlockPublicAccessOptions.html) | InternetGatewayBlockMode, State, ExclusionsAllowed, ManagedBy | Is internet traffic blocked for the whole Region? | `ec2:DescribeVpcBlockPublicAccessOptions` | Region | yes | yes | yes |
| 0.5 | `ec2 describe-vpc-block-public-access-exclusions` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpcBlockPublicAccessExclusion.html) | ResourceArn, InternetGatewayExclusionMode, State | Which VPCs or subnets escape that block? | `ec2:DescribeVpcBlockPublicAccessExclusions` | Region | yes | yes | yes |
| 0.6 | `ec2 get-instance-metadata-defaults` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceMetadataDefaultsResponse.html) | HttpTokens, HttpTokensEnforced, HttpPutResponseHopLimit, HttpEndpoint, ManagedBy | Will a rebuilt instance require IMDSv2? (Says nothing about existing ones.) | `ec2:GetInstanceMetadataDefaults` | Region | yes | yes | yes |
| 0.7 | `ec2 get-serial-console-access-status` [guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-access-to-serial-console.html) | SerialConsoleAccessEnabled | Is the console door open, which ignores security groups? | `ec2:GetSerialConsoleAccessStatus` | Region | yes | yes | yes |
| 0.8 | `ssm get-service-setting --setting-id arn:aws:ssm:REGION:ACCOUNT:servicesetting/ssm/managed-instance/default-ec2-instance-management-role` [guide](https://docs.aws.amazon.com/systems-manager/latest/userguide/fleet-manager-default-host-management-configuration.html) | SettingValue, Status | Do instances without a profile still get a Systems Manager role? | `ssm:GetServiceSetting` | Region | yes | **no** | yes |
| 0.9 | `ec2 get-snapshot-block-public-access-state; get-image-block-public-access-state` [snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/block-public-access-snapshots.html) [AMIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/block-public-access-to-amis.html) | State, ImageBlockPublicAccessState | Is a snapshot or image marked public really public? | `ec2:GetSnapshotBlockPublicAccessState`<br>`ec2:GetImageBlockPublicAccessState` | Region | yes | yes | yes |

### Phase 1. The instances

The starting points. Everything later is looked up from the IDs found here.

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 1.1 | `ec2 describe-instances --include-managed-resources` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Instance.html) [interfaces](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceNetworkInterface.html) | InstanceId, State, ImageId, KeyName, IamInstanceProfile (Arn, Id), MetadataOptions (all), VpcId, SubnetId, **NetworkInterfaces[] in full**, SecondaryInterfaces, BlockDeviceMappings, Platform, Operator, Tags, LaunchTime, reservation OwnerId | What exists, is it running, and which cards, addresses, disks and profile does it have? | `ec2:DescribeInstances` | Region | yes | yes | yes |
| 1.2 | `ec2 describe-iam-instance-profile-associations` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IamInstanceProfileAssociation.html) | AssociationId, InstanceId, IamInstanceProfile, State | Is the profile attached now, or still changing? | `ec2:DescribeIamInstanceProfileAssociations` | Region | yes | yes | yes |
| 1.3 | `ec2 describe-instance-attribute --attribute userData (one call per instance)` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceAttribute.html) | UserData.Value (base64) | Does the start-up script hold secrets, or show what was installed? | `ec2:DescribeInstanceAttribute` | Region | yes | yes | yes |
| 1.4 | `ssm describe-instance-information (no filter)` [API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_InstanceInformation.html) | InstanceId, PingStatus, LastPingDateTime, IamRole, ResourceType, SourceId, SourceType, PlatformType, AgentVersion | Which instances can be controlled with no open port? | `ssm:DescribeInstanceInformation` | Region | yes | **no** | yes |
| 1.5 | `ec2 describe-application-status-checks; describe-application-status` [guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/application-status-checks.html) | Protocol, port, path, device index; pass or fail | Where configured: is something answering on that port? | `ec2:DescribeApplicationStatusChecks`<br>`ec2:DescribeApplicationStatus` | Region | yes | yes | yes |

### Phase 2. Network facts for the whole Region

Do not filter these by the instance's VPC. What exposes an instance often sits elsewhere: a load balancer subnet, a peered VPC, a shared group. One full list also costs fewer requests than many filtered ones.

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 2.1 | `ec2 describe-network-interfaces --include-managed-resources` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NetworkInterface.html) | Attachment (InstanceId, InstanceOwnerId, Status), Groups, PrivateIpAddresses[] with Association (PublicIp, CarrierIp, CustomerOwnedIp), Ipv6Addresses, Ipv4Prefixes, Ipv6Prefixes, SubnetId, SourceDestCheck, **DenyAllIgwTraffic**, **InterfaceType**, **RequesterId**, RequesterManaged, Description, OwnerId, Operator | Every address and card, and which AWS services own a card in this network? | `ec2:DescribeNetworkInterfaces` | Region | yes | yes | yes |
| 2.2 | `ec2 describe-security-groups` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html) [group pairs](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_UserIdGroupPair.html) | IpPermissions and IpPermissionsEgress in full (IpRanges, Ipv6Ranges, PrefixListIds, UserIdGroupPairs with PeeringStatus and VpcPeeringConnectionId), VpcId, OwnerId | Who may talk to whom, on which ports? | `ec2:DescribeSecurityGroups` | Region | yes | yes | yes |
| 2.3 | `ec2 describe-security-group-vpc-associations` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_SecurityGroupVpcAssociation.html) | GroupId, VpcId, State, GroupOwnerId | Is a group also used in other VPCs? | `ec2:DescribeSecurityGroupVpcAssociations` | Region | yes | yes | yes |
| 2.4 | `ec2 describe-managed-prefix-lists; get-managed-prefix-list-entries for each list a rule or route names` [guide](https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html) | PrefixListName, OwnerId, AddressFamily, Version; Entries[].Cidr | What does `pl-...` really contain? | `ec2:DescribeManagedPrefixLists`<br>`ec2:GetManagedPrefixListEntries` | Region | yes | yes | yes |
| 2.5 | `ec2 describe-vpcs` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Vpc.html) [IPv6 block](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpcIpv6CidrBlockAssociation.html) | CidrBlockAssociationSet, Ipv6CidrBlockAssociationSet (Ipv6AddressAttribute, IpSource), BlockPublicAccessStates, NetworkFirewallAssociationSet, OwnerId | Which addresses belong to the VPC, are its IPv6 addresses public, is an internet firewall attached? | `ec2:DescribeVpcs` | Region | yes | yes | yes |
| 2.6 | `ec2 describe-subnets` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Subnet.html) | CidrBlock, Ipv6CidrBlockAssociationSet, AvailabilityZoneId, MapPublicIpOnLaunch, BlockPublicAccessStates, **NetworkFirewallConnectivityType**, OwnerId | Where does each card sit, and who owns the subnet? | `ec2:DescribeSubnets` | Region | yes | yes | yes |
| 2.7 | `ec2 describe-route-tables` [associations](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RouteTableAssociation.html) [routes](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Route.html) | Associations[] (Main, SubnetId, **GatewayId**, **PublicIpv4Pool**, AssociationState), Routes[] in full (every target field, State, Origin, **IgwFirewall**), OwnerId | Which table applies to a subnet, and does the reply go back to the internet gateway? | `ec2:DescribeRouteTables` | Region | yes | yes | yes |
| 2.8 | `ec2 describe-network-acls` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NetworkAclEntry.html) | Associations[].SubnetId, IsDefault, Entries[] (RuleNumber, Egress, Protocol, RuleAction, CidrBlock, Ipv6CidrBlock, PortRange) | What does the subnet filter drop, in both directions? | `ec2:DescribeNetworkAcls` | Region | yes | yes | yes |
| 2.9 | `ec2 describe-internet-gateways; describe-egress-only-internet-gateways; describe-nat-gateways` [IGW](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InternetGateway.html) [NAT](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NatGateway.html) | Attachments; NAT: State, SubnetId, ConnectivityType, AvailabilityMode, NatGatewayAddresses | Is the gateway attached, and which gateways only allow outbound? | `ec2:DescribeInternetGateways`<br>`ec2:DescribeEgressOnlyInternetGateways`<br>`ec2:DescribeNatGateways` | Region | yes | yes | yes |
| 2.10 | `ec2 describe-addresses` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Address.html) | PublicIp, NetworkInterfaceId, PrivateIpAddress, InstanceId, ServiceManaged, NetworkInterfaceOwnerId, PublicIpv4Pool, CarrierIp, CustomerOwnedIp | Which Elastic IP maps to which card and private address, and which belong to an AWS service? | `ec2:DescribeAddresses` | Region | yes | yes | yes |
| 2.11 | `ec2 describe-vpc-endpoints` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpcEndpoint.html) | VpcEndpointType, ServiceName, **PolicyDocument**, RouteTableIds, SubnetIds, Groups, NetworkInterfaceIds, PrivateDnsEnabled, State | Which services can be reached without internet, and does the endpoint policy narrow the role? | `ec2:DescribeVpcEndpoints` | Region | yes | yes | yes |
| 2.12 | `ec2 describe-vpc-endpoint-service-configurations; describe-vpc-endpoint-service-permissions` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ServiceConfiguration.html) [principals](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AllowedPrincipal.html) | NetworkLoadBalancerArns, AcceptanceRequired, ServiceState; AllowedPrincipals | Is the instance offered to other accounts? | `ec2:DescribeVpcEndpointServiceConfigurations`<br>`ec2:DescribeVpcEndpointServicePermissions` | Region | yes | yes | yes |
| 2.13 | `ec2 describe-vpc-peering-connections` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VpcPeeringConnection.html) | Status.Code; both sides: VpcId, OwnerId, Region, CidrBlockSet, Ipv6CidrBlockSet | Which other VPCs are one hop away? | `ec2:DescribeVpcPeeringConnections` | Region | yes | yes | yes |
| 2.14 | `ec2 describe-transit-gateways; describe-transit-gateway-vpc-attachments; describe-transit-gateway-route-tables; get-transit-gateway-route-table-associations; search-transit-gateway-routes (only if a route names tgw-)` [guide](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html) | SecurityGroupReferencingSupport on both, SubnetIds, State; routes: Type, State, attachment | Where does the hub send traffic, and is that route a black hole? | `ec2:DescribeTransitGateways`<br>`ec2:DescribeTransitGatewayVpcAttachments`<br>`ec2:DescribeTransitGatewayRouteTables`<br>`ec2:GetTransitGatewayRouteTableAssociations`<br>`ec2:SearchTransitGatewayRoutes` | Region | yes | yes | yes |
| 2.15 | `ec2 describe-instance-connect-endpoints` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Ec2InstanceConnectEndpoint.html) | VpcId, SubnetId, SecurityGroupIds, PreserveClientIp, State | Is there an IAM-guarded tunnel into this VPC? | `ec2:DescribeInstanceConnectEndpoints` | Region | yes | yes | yes |
| 2.16 | `network-firewall list-firewalls; describe-firewall; describe-firewall-policy; describe-rule-group (only if a route or VPC names one)` [list](https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_ListFirewalls.html) [describe](https://docs.aws.amazon.com/network-firewall/latest/APIReference/API_DescribeFirewall.html) | Firewall type, subnet mappings, status, rule groups. Pass the ARN: a lookup by name defaults to the classic type | Is traffic inspected on the way, and by which rules? | `network-firewall:ListFirewalls`<br>`network-firewall:DescribeFirewall`<br>`network-firewall:DescribeFirewallPolicy`<br>`network-firewall:DescribeRuleGroup` | Region | yes | **no** | yes |
| 2.17 | `network-security-manager list-policies; get-policy (preview, only if 2.5 shows a firewall)` [guide](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html) | Mode (monitor or enforce), default connectivity type, rules | What does the new internet-gateway firewall allow? | `network-security-manager:ListPolicies`<br>`network-security-manager:GetPolicy` | Not verified | **no** | **no** | **no** |

### Phase 3. Front doors

Resources that take traffic from the internet and pass it to an instance that looks private. They point at the instance; the instance does not point back at them, so they must be listed on purpose.

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 3.1 | `elbv2 describe-load-balancers; describe-load-balancer-attributes` [API](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_LoadBalancer.html) | Scheme, State, Type, VpcId, SecurityGroups, AvailabilityZones[].SubnetId, IpAddressType, EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic; attributes `ipv6.deny_all_igw_traffic`, `load_balancing.cross_zone.enabled` | Which load balancers face the internet, in which subnets? | `elasticloadbalancing:DescribeLoadBalancers`<br>`elasticloadbalancing:DescribeLoadBalancerAttributes` | Region | yes | yes | yes |
| 3.2 | `elbv2 describe-listeners; describe-rules` [rule actions](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-action-types.html) | Port, Protocol, DefaultActions, MutualAuthentication; Priority, Conditions, Actions (type, target group, weight) | Which public port leads to which target group, and is a login step in between? | `elasticloadbalancing:DescribeListeners`<br>`elasticloadbalancing:DescribeRules` | Region | yes | part (not `DescribeRules`) | yes |
| 3.3 | `elbv2 describe-target-groups; describe-target-group-attributes; describe-target-health` [group](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetGroup.html) [health](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetHealth.html) | TargetType, Protocol, Port, VpcId, LoadBalancerArns; `preserve_client_ip.enabled`; Target.Id, **Target.Port**, Target.AvailabilityZone, State, Reason | Is this instance (by ID or by any of its IPs) behind it, and on which real port? | `elasticloadbalancing:DescribeTargetGroups`<br>`elasticloadbalancing:DescribeTargetGroupAttributes`<br>`elasticloadbalancing:DescribeTargetHealth` | Region | yes | part (not `DescribeTargetGroupAttributes`) | yes |
| 3.4 | `elb describe-load-balancers (classic)` [guide](https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-internet-facing-load-balancers.html) | Scheme, ListenerDescriptions, Instances, Subnets, SecurityGroups | Same question for old load balancers | `elasticloadbalancing:DescribeLoadBalancers` | Region | yes | yes | yes |
| 3.5 | `cloudfront list-vpc-origins; list-distributions-by-vpc-origin-id; list-distributions` [API](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_VpcOriginSummary.html) [guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html) | OriginEndpointArn, Status, AccountId; distributions using it, enabled or not | Does CloudFront reach a private instance or load balancer? | `cloudfront:ListVpcOrigins`<br>`cloudfront:ListDistributionsByVpcOriginId`<br>`cloudfront:ListDistributions` | Global | yes | yes | yes |
| 3.6 | `globalaccelerator list-accelerators; list-listeners; list-endpoint-groups` [API guide](https://docs.aws.amazon.com/global-accelerator/latest/api/Welcome.html) [guide](https://docs.aws.amazon.com/global-accelerator/latest/dg/secure-vpc-connections.html) | Enabled, PortRanges, Protocol, EndpointId, ClientIPPreservationEnabled, port overrides | Does an accelerator reach a private instance? | `globalaccelerator:ListAccelerators`<br>`globalaccelerator:ListListeners`<br>`globalaccelerator:ListEndpointGroups` | Global, API in us-west-2 | yes | **no** | yes |
| 3.7 | `apigatewayv2 get-vpc-links; apigateway get-vpc-links` [guide](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-vpc-links-v2.html) | SubnetIds, SecurityGroupIds, target ARNs | Does a public API lead into the VPC? | `apigateway:GET` | Region | yes | yes | yes |
| 3.8 | `vpc-lattice list-target-groups; list-targets; list-service-network-vpc-associations; get-auth-policy` [guide](https://docs.aws.amazon.com/vpc-lattice/latest/ug/security-groups.html) | Targets (instance ID, IP, port), associations, auth type and policy | Is the instance published in a Lattice service? | `vpc-lattice:ListTargetGroups`<br>`vpc-lattice:ListTargets`<br>`vpc-lattice:ListServiceNetworkVpcAssociations`<br>`vpc-lattice:GetAuthPolicy` | Region | yes | yes | yes |
| 3.9 | `ec2 describe-verified-access-endpoints; get-verified-access-endpoint-policy; get-verified-access-group-policy` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_VerifiedAccessEndpoint.html) | Endpoint type and target, security groups, policy | Is there an identity-checked public address for it? | `ec2:DescribeVerifiedAccessEndpoints`<br>`ec2:GetVerifiedAccessEndpointPolicy`<br>`ec2:GetVerifiedAccessGroupPolicy` | Region | yes | yes | yes |

### Phase 4. Copies of the instance, and what rebuilds it

An attacker can read a copy instead of the machine, and a safe instance can be replaced by an unsafe one from a template.

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 4.1 | `autoscaling describe-auto-scaling-groups; describe-launch-configurations` [group](https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_AutoScalingGroup.html) | LaunchTemplate, MixedInstancesPolicy, LaunchConfigurationName, Instances, VPCZoneIdentifier, TargetGroupARNs, LoadBalancerNames, TrafficSources; launch configuration: UserData, IamInstanceProfile, SecurityGroups, AssociatePublicIpAddress | What will the next instance look like? | `autoscaling:DescribeAutoScalingGroups`<br>`autoscaling:DescribeLaunchConfigurations` | Region | yes | yes | yes |
| 4.2 | `ec2 describe-launch-templates; describe-launch-template-versions ($Default, $Latest and every pinned version)` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ResponseLaunchTemplateData.html) | IamInstanceProfile, NetworkInterfaces, SecurityGroupIds, MetadataOptions, **UserData**, ImageId, KeyName | Same, plus secrets left in old template versions | `ec2:DescribeLaunchTemplates`<br>`ec2:DescribeLaunchTemplateVersions` | Region | yes | yes | yes |
| 4.3 | `ec2 describe-images --image-ids (in use), and --owners self; describe-image-attribute launchPermission per own image` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Image.html) [sharing](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_LaunchPermission.html) | OwnerId, Public, ImdsSupport, SourceInstanceId, BlockDeviceMappings; launch permission: Group, UserId, OrganizationArn, OrganizationalUnitArn | Who built the image, and who else can start a copy? | `ec2:DescribeImages`<br>`ec2:DescribeImageAttribute` | Region | yes | yes | yes |
| 4.4 | `ec2 describe-volumes; describe-snapshots --owner-ids self; describe-snapshot-attribute createVolumePermission per own snapshot` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Snapshot.html) [sharing](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html) | Volume: Attachments, Encrypted, KmsKeyId, SnapshotId. Snapshot: VolumeId, Encrypted, KmsKeyId, OwnerId. Permission: Group, UserId | Can someone read the disk without touching the instance? | `ec2:DescribeVolumes`<br>`ec2:DescribeSnapshots`<br>`ec2:DescribeSnapshotAttribute` | Region | yes | yes | yes |
| 4.5 | `ec2 describe-key-pairs` [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeKeyPairs.html) | KeyName, KeyPairId, KeyType, CreateTime | Which instances share one launch key? | `ec2:DescribeKeyPairs` | Region | yes | yes | yes |

### Phase 5. From the instance profile to the role

The profile is only a container; the role inside it holds the permissions. The two names can differ, so never guess the role name from the profile name ([EC2 roles](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)).

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 5.1 | `iam get-account-authorization-details` [API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html) [role fields](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleDetail.html) | RoleDetailList[]: Arn, RoleId, AssumeRolePolicyDocument, InstanceProfileList, RolePolicyList, AttachedManagedPolicies, PermissionsBoundary, RoleLastUsed, Tags. Policies[]: PolicyVersionList (Document, IsDefaultVersion) | For every role at once: which profile holds it, who may assume it, what may it do, what limits it? | `iam:GetAccountAuthorizationDetails` | Global | yes | **no** | yes |
| 5.2 | `iam get-instance-profile; get-role; list-attached-role-policies; get-policy; get-policy-version; list-role-policies; get-role-policy (fallback, per role)` [API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetInstanceProfile.html) | As 5.1. Keep PermissionsBoundary and RoleLastUsed from get-role | Same, if 5.1 is denied | `iam:GetInstanceProfile`<br>`iam:GetRole`<br>`iam:ListAttachedRolePolicies`<br>`iam:GetPolicy`<br>`iam:GetPolicyVersion`<br>`iam:ListRolePolicies`<br>`iam:GetRolePolicy` | Global | yes | part (not `GetInstanceProfile`, `GetRole`, `GetPolicy`, `GetPolicyVersion`, `GetRolePolicy`) | yes |

### Phase 6. Only the services that turned out to be connected

Databases are always listed, because they are linked by network rules and passwords, not only by the role. All other services are read when the role, an interface or a policy names them (section 2).

| # | Call | Fields to keep | Question it answers | IAM action | Scope | SA | VO | RO |
|---|---|---|---|---|---|---|---|---|
| 6.1 | `rds describe-db-instances; describe-db-clusters; describe-db-subnet-groups` [instance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html) [cluster](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html) | VpcSecurityGroups, Endpoint.Port, DbInstancePort, PubliclyAccessible, DBSubnetGroup.Subnets, IAMDatabaseAuthenticationEnabled, MasterUserSecret, NetworkType, **HttpEndpointEnabled**, **InternetAccessGatewayEnabled**, **VPCNetworkingEnabled** | Which databases can the instance reach, by network or through an AWS API? | `rds:DescribeDBInstances`<br>`rds:DescribeDBClusters`<br>`rds:DescribeDBSubnetGroups` | Region | yes | yes | yes |
| 6.2 | `s3api list-buckets; get-bucket-policy; get-bucket-policy-status; get-public-access-block; get-bucket-ownership-controls`  | Policy document, block settings | Bucket named by the role, or a bucket policy naming the role? | `s3:ListAllMyBuckets`<br>`s3:GetBucketPolicy`<br>`s3:GetBucketPolicyStatus`<br>`s3:GetBucketPublicAccessBlock`<br>`s3:GetBucketOwnershipControls` | List is global, rest per bucket | yes | part (not `GetBucketPolicy`, `GetBucketPolicyStatus`, `GetBucketPublicAccessBlock`, `GetBucketOwnershipControls`) | yes |
| 6.3 | `secretsmanager list-secrets; describe-secret; get-resource-policy`  | Name, ARN, KmsKeyId, policy. Never the value | Which secrets exist, and who may read them? | `secretsmanager:ListSecrets`<br>`secretsmanager:DescribeSecret`<br>`secretsmanager:GetResourcePolicy` | Region | yes | **no** | yes |
| 6.4 | `ssm describe-parameters`  | Name, Type, KeyId. Never the value | Which parameters exist? | `ssm:DescribeParameters` | Region | yes | **no** | yes |
| 6.5 | `kms list-keys; describe-key; get-key-policy; list-grants`  | Key policy, grants | Can the role also decrypt? | `kms:ListKeys`<br>`kms:DescribeKey`<br>`kms:GetKeyPolicy`<br>`kms:ListGrants` | Region | yes | part (not `DescribeKey`, `GetKeyPolicy`, `ListGrants`) | yes |
| 6.6 | `lambda list-functions; get-function-configuration; get-policy`  | Role, VpcConfig, environment variable names, policy | Functions the role can call or change, and their roles | `lambda:ListFunctions`<br>`lambda:GetFunctionConfiguration`<br>`lambda:GetPolicy` | Region | yes | part (not `GetFunctionConfiguration`) | yes |
| 6.7 | `dynamodb list-tables; get-resource-policy. sqs list-queues; get-queue-attributes. sns list-topics; get-topic-attributes. ecr describe-repositories; get-repository-policy`  | Names and resource policies | Same question for the other common data services | `dynamodb:ListTables`<br>`dynamodb:GetResourcePolicy`<br>`sqs:ListQueues`<br>`sqs:GetQueueAttributes`<br>`sns:ListTopics`<br>`sns:GetTopicAttributes`<br>`ecr:DescribeRepositories`<br>`ecr:GetRepositoryPolicy` | Region | yes | yes | yes |

### Where the three policies differ, and why it matters

- **User data.** `ec2:DescribeInstanceAttribute`, `ec2:DescribeLaunchTemplateVersions` and `autoscaling:DescribeLaunchConfigurations` are allowed by all three policies, ViewOnlyAccess included. AWS says user data is not protected by authentication or cryptographic methods and should not hold passwords or keys ([instance metadata](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html)). So the scan itself will read secrets if people put them there. My design: keep a match type, a position and a hash, never the value.
- **IAM policy text.** ViewOnlyAccess can list roles and policies but has no `iam:Get*` for documents ([policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html)). SecurityAudit and ReadOnlyAccess have it.
- **Contents.** Only ReadOnlyAccess allows reading contents: `s3:GetObject`, `dynamodb:Scan`, `ssm:GetParameter`, `sqs:ReceiveMessage`, `lambda:GetFunction` (code download), log events, console output and console screenshots ([policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html)). None of the three allows `secretsmanager:GetSecretValue` or `kms:Decrypt`.
- **Load balancer rules, Global Accelerator, Network Firewall and Systems Manager node status** are in SecurityAudit and ReadOnlyAccess, but not in ViewOnlyAccess ([policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html)).

Result: attach SecurityAudit and add one small custom policy with `network-security-manager:ListPolicies` and `network-security-manager:GetPolicy`, only if the preview firewall is in use. Optional extras that SecurityAudit lacks: `ssm:GetInventory` and `ssm:GetConnectionStatus` (both only in ReadOnlyAccess).

### How many calls

The blueprint has 54 rows and 111 different IAM actions. Most rows are one paged list call per Region. Calls that repeat per item are: user data (per instance), launch permission (per own AMI), create-volume permission (per own snapshot), and listeners, rules, attributes and target health (per load balancer or target group).

## 2. Which services can be connected to an EC2 instance

### Is the funnel right?

The funnel is: all AWS services, then those that can matter for EC2, then those that can chain, then those truly connected in this account. The last step is right. Steps two and three should not be a hand-made filter.

- **The unit is wrong.** "S3 is connected" is true for almost every account. What matters is "this role can read this bucket". The link is between two resources, not between two services.
- **A hand-made list goes stale, and it fails silently.** AWS publishes [477 service files](https://servicereference.us-east-1.amazonaws.com/) in its machine-readable reference. New ways in keep appearing: CloudFront VPC origins, an Aurora database reached without a VPC ([Aurora express configuration](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/CHAP_GettingStartedAurora.AuroraPostgreSQL.ExpressConfig.html)), the internet-gateway firewall of November 2026. A filter drops what it does not know, and the result looks clean.
- **"Can chain" cannot be decided before "is connected".** Whether a service continues the path depends on what this role may do on this resource.
- **Some links cannot be seen from the instance at all.** A bucket policy can name the role. A CloudFront origin points at the instance. A user elsewhere can open a session on it.

**Better: follow relations outward from the instance.** The list of services becomes a result, not an input. Keep the funnel as the way to show it: "of 477 services, this role names 6; 5 were read; 1 could not be read".

A mature collector works this way. Cartography keeps [a file that maps permissions to edges](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/cartography/data/permission_relationships.yaml): for example a principal with `s3:GetObject` gets a CAN_READ edge to the bucket, and `ssm:StartSession` gives an edge to an instance only if that instance is really registered with Systems Manager.

### The four relations, and how each is found

| Relation | Question | Found from | Direction |
|---|---|---|---|
| Network | Who can send packets to it, and where can it send packets? | ENIs (`InterfaceType` and `RequesterId` tell which AWS service owns a card, [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NetworkInterface.html)), SG references, route targets, target groups, accelerators, VPC origins | Both |
| Identity | Which role does it carry, and which roles can that role become? | Profile to role (phase 5), `sts:AssumeRole` in the role's policies together with the other role's trust policy, the default Systems Manager role | Outward |
| Data | What can that role read or change? | The role's permissions, and resource policies that name the role, the account or everyone | Both |
| Management | Who can change or control the instance through an AWS API, without the network? | Other principals' permissions on the instance; services that launch or manage it (tags, `Operator`, Auto Scaling, SSM) | Inward |

### Method: three passes

**Pass 1. Direct references.** Follow every ID already collected: ENI, SG, subnet, route target, target group, volume, image, profile, tag. List all ENIs of the VPC and group them by `InterfaceType` and `RequesterId`. One call then shows which AWS services really live in this network. This replaces the guess "which services can matter" on the network side.

**Pass 2. Forward from the role.** Take the role's Allow statements, expand wildcards against [AWS's service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html), subtract what Deny, boundary and organisation policies remove (the IAM part of the project), and group what is left by service and resource. Then call only those services. If the role has `Action: "*"`, stop expanding: the finding is "administrator", and listing 477 services adds nothing.

**Pass 3. Backward to the instance and the role.** Needed because the first two passes cannot see these:
- *Resource policies.* In the same account, a resource policy alone can grant access, even if the role's own policy says nothing ([IAM evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)). Role trust policies and KMS key policies are stricter: they must always allow it themselves. IAM's own table lists 42 of 419 services with full or partial support for resource policies ([IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_aws-services-that-work-with-iam.html)). The ones that matter first: S3, KMS, Secrets Manager, SQS, SNS, Lambda, ECR, DynamoDB, EventBridge, CloudWatch Logs, EFS, API Gateway, OpenSearch.
- *Who can control the instance.* In AWS's reference only three services have actions that take an instance ARN: `ec2` (58 actions), `ssm` (20) and `ec2-instance-connect` (2). Services that pass a role to `ec2.amazonaws.com` are Auto Scaling, Batch, Bedrock AgentCore, Data Pipeline, EC2, EKS, EMR, IAM, Image Builder and Parallel Computing Service. I computed both lists from the [service reference files](https://servicereference.us-east-1.amazonaws.com/), so the tool can compute them too.
- *Front doors* (phase 3).

**Always print what was not examined.** "The role names CodeCommit; no collector exists" is a result. Leaving it out is a false "secure".

### Three warnings about pass 2

1. **AWS's own "data" label is not enough.** The reference marks actions with `IsDataPlane` ([definition](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)). In the files I read, these are *not* marked as data, although they hand out secrets or code: `ssm:GetParameter`, `lambda:GetFunction`, `ec2:DescribeInstanceAttribute` (user data), `ec2:DescribeLaunchTemplateVersions`, `ec2:GetPasswordData`, `ecr:BatchGetImage`. For others, such as `sqs:ReceiveMessage` and `rds-db:connect`, the label is missing. Keep a short own list of "looks harmless, returns secrets".
2. **A stolen role works away from the instance** unless a policy forbids it. AWS has condition keys such as `aws:Ec2InstanceSourceVpc` exactly to tie the credentials to the place they were delivered to ([IAM condition keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html)). So do not demand a network path from the instance to S3 before drawing the S3 edge. The reverse also holds: if a policy uses `aws:SourceVpc`, `aws:SourceVpce` or `aws:SourceIp`, the endpoint data of row 2.11 is needed to judge it.
3. **"No instance profile" is not "no role".** With Default Host Management turned on, Systems Manager gives a role to every instance in the Region that has none ([Default Host Management](https://docs.aws.amazon.com/systems-manager/latest/userguide/fleet-manager-default-host-management-configuration.html)).

### Starting list

| Relation | Services to support first | Why |
|---|---|---|
| Network, inward | ELB (all types), Global Accelerator, CloudFront, API Gateway links, VPC Lattice, Verified Access, PrivateLink services, EC2 Instance Connect endpoint, peering, transit gateway, VPN and Direct Connect | Each can deliver traffic to an instance without a public IP |
| Network, outward | RDS and Aurora, ElastiCache, MemoryDB, Redshift, OpenSearch, DocumentDB, Neptune, EFS, FSx, MSK, Amazon MQ, EKS, Lambda in a VPC, other instances | They sit behind SGs in the same network and often accept a password instead of a role |
| Network, gates | NACL, SG, BPA, Network Firewall, Gateway LB, internet-gateway firewall | They decide whether a door is open |
| Identity | IAM, STS (role to role), the default Systems Manager role, EKS node roles and pod identities, ECS instance and task roles | A container host can hold more than one role |
| Data | S3, Secrets Manager, Parameter Store, KMS, DynamoDB, SQS, SNS, ECR, Lambda, CloudWatch Logs, snapshots and AMIs, RDS sign-in through IAM, RDS Data API | Usual places for secrets and customer data. KMS decides whether encrypted data can be read |
| Management | Systems Manager, EC2 API (change user data, swap profile, copy disk), EC2 Instance Connect, serial console, Auto Scaling with launch templates, CloudFormation, CodeDeploy, Elastic Beanstalk, ECS, EKS, EMR, Batch, Image Builder, AWS Backup | Control without any open port |

### Safe to ignore at first

Billing, support, marketplace, contact centre, IoT, media, satellite, quantum, game and business applications. The reason is testable, not a feeling: they own no card in the VPC (pass 1), have no action that takes an instance ARN, and do not pass a role to EC2 (pass 3). If a role names one of them, pass 2 brings it back by itself. So "ignore" means "no collector yet, shown as not examined".

## 3. Reachability logic

### 3.1 The shape of the answer (my design)

A yes or no is too little. Return one record per door:

`door, address, IPv4 or IPv6, protocol, port, set of sources, status, evidence per gate, blockers, unread calls`

| Status | Meaning |
|---|---|
| REACHABLE | Every gate was read and lets some source through |
| CONDITIONAL | The network lets it through, but a login or inspection step we can see and cannot judge stands in between (IAM permission, sign-in at the LB, firewall rules) |
| UNKNOWN | No gate blocks, but at least one could not be read. The record names the missing call |
| BLOCKED | At least one gate was read and stops it. The record names the gate |

Two rules combine them:

- **Gates of one door are in series.** One BLOCKED gate closes the door, even if other gates are unknown. REACHABLE needs all gates read and open.
- **Doors are in parallel.** The instance gets the most open status of all its doors: REACHABLE, then CONDITIONAL, then UNKNOWN, then BLOCKED. A door type that was not examined counts as UNKNOWN.

Extra mark LATENT: closed now, open as soon as something starts (a stopped instance, an unhealthy target).

Work with sets of addresses, not with the text `0.0.0.0/0`. Every gate removes some sources; what is left at the end is the answer. This handles `0.0.0.0/1` plus `128.0.0.0/1`, narrow routes and prefix lists without special cases. Then name the size: whole internet, wide (for example a cloud provider's ranges, where anyone can rent a machine), or narrow.

### 3.2 Procedure A: can the internet reach port P on instance I?

**A1. State.** `running` or `pending`: go on. `stopped`: go on, but mark every result LATENT. An auto-assigned public IPv4 address is released at stop and a new one is given at start; the private IPv4 and the IPv6 address stay ([addressing](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html)). `terminated`: stop.

**A2. List every address.** For each attached ENI: every private IPv4 (first and secondary) with its public mapping, and every IPv6 address. Each ENI has its own subnet, its own SGs and its own flags. Run A3 for each address.

**A3. Direct door.** In the order a packet meets the gates, first in, then the reply out:

| Gate | IPv4 passes if | IPv6 passes if | Source |
|---|---|---|---|
| 1. Address | The private address has a public IPv4 mapping (auto-assigned or Elastic), **or** a BYOIP route on the IGW points at this ENI | The address lies in a block with `Ipv6AddressAttribute = public` and the ENI's `DenyAllIgwTraffic` is not true | [IGW](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html), [BYOIP](https://docs.aws.amazon.com/vpc/latest/userguide/igw-ingress-routing.html), [private IPv6](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-ip-addressing.html), [ENI](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NetworkInterface.html) |
| 2. Internet gateway | An IGW is attached to the VPC | Same. An egress-only gateway does not let the internet start a connection | [IGW](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html), [egress-only](https://docs.aws.amazon.com/vpc/latest/userguide/egress-only-internet-gateway.html) |
| 3. Block Public Access | Mode is `off`, or the subnet or VPC has an active `allow-bidirectional` exclusion | Same | [BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html) |
| 4. Internet-gateway firewall (preview) | None, or subnet type `exclude`, or monitor mode (AWS: it only logs; not verified for `outbound-only` subnets). Type `outbound-only` blocks. Types `bidirectional` and `flexible` with a public IP: CONDITIONAL, the rules decide | Same | [how it works](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html) |
| 5. Gateway route table | No edge route sends the subnet's traffic to an appliance. If one does: CONDITIONAL, and evaluate that firewall | Same | [gateway tables](https://docs.aws.amazon.com/vpc/latest/userguide/gateway-route-tables.html) |
| 6. NACL, inbound | First matching rule by number allows source, protocol and P. Read the ACL linked to the subnet, else the default ACL | Separate IPv6 rules | [NACL rules](https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html), [NACL](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html) |
| 7. SG, inbound | Any rule of any SG **on this ENI** allows it. Ranges and opened prefix lists count. A rule that names another SG never matches an internet client, because it only covers members' private addresses | `Ipv6Ranges` and IPv6 lists | [SG rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html) |
| 8. SG, outbound | Skip. SGs remember connections, so replies always pass | Skip | [SG](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html) |
| 9. NACL, outbound | The reply is allowed to **at least one** port of the client | IPv6 rules | [return ports](https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html) |
| 10. Way back | In the table linked to the subnet, else the VPC's main table, the longest matching route for that source is an active `igw-` | Same, for IPv6 routes | [tables](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html), [priority](https://docs.aws.amazon.com/vpc/latest/userguide/route-tables-priority.html) |

Matching details that are easy to get wrong:
- *SG protocol*: `-1` means every protocol and port. P matches if `FromPort <= P <= ToPort`. For ICMP the two fields hold type and code ([IpPermission](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html)).
- *NACL protocol*: a number written as text (`6` is TCP), `-1` means all ([NetworkAclEntry](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NetworkAclEntry.html)).
- *Gate 9*: AWS says the client chooses the port range. Normal clients need the whole ephemeral range. An attacker can pick one open port, for example 443. My inference: one allowed port is enough for "reachable".
- *Gate 10*: a scoped IGW route limits the set of sources, it does not close the door ([IGW](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html)).

**A4. Load balancer door.** For every LB, find target groups that hold this instance, by instance ID or by any of its IPs (also through an NLB whose target is an ALB). Then:

1. The LB is `internet-facing` and active. An internal LB can have a DNS name that resolves in public, to private addresses ([classic LB](https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-internet-facing-load-balancers.html)).
2. Run gates 2 to 10 for the **LB's own subnets and SGs**, with the listener port. For IPv6 the attribute `ipv6.deny_all_igw_traffic` must be false ([ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html)). An NLB without any SG lets all client traffic reach its listeners ([NLB SGs](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-security-groups.html)).
3. The listener or a rule *forwards* to this target group with a weight above 0. Redirect and fixed answers reach no target. A sign-in or token check makes it CONDITIONAL ([rule actions](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-action-types.html)). Host and path conditions do not count as protection: the client writes them (my inference).
4. The target is registered in a zone that the LB uses, and its state is not `unused`. If *all* targets are unhealthy, the LB sends traffic to all of them ([ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html), [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html)). So "unhealthy" is not "unreachable".
5. LB to instance: use procedure B with the **target's registered port**, not the listener port. The source is the LB's SG or private addresses, or the real client address if client IP preservation is on ([NLB attributes](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html)).

Report both ports: "internet port 443 leads to port 8080 on this instance".

**A5. Other doors.** Each skips different gates. This table is the reason a "public IP and open port" check fails.

| Door | Public IP needed | IGW route in the instance's subnet | Regional BPA stops it | Subnet filter (NACL) | Instance SG must allow | What decides instead |
|---|---|---|---|---|---|---|
| Load balancer | no | no | yes, unless an LB subnet is excluded ([BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html)) | LB to instance only | LB's SG, LB addresses or client | Listener, rule, target |
| Global Accelerator | no | no, an attached IGW is enough ([guide](https://docs.aws.amazon.com/global-accelerator/latest/dg/secure-vpc-connections.html)) | yes ([BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html)) | **not evaluated** with client IP preservation, and Network Firewall is skipped too ([guide](https://docs.aws.amazon.com/global-accelerator/latest/dg/preserve-client-ip-address.how-to-enable-preservation.html)) | client, or accelerator's SG | Listener port, endpoint group |
| CloudFront VPC origin | no | no, an attached IGW is enough ([guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html)) | yes ([BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html)) | **inbound not evaluated**, outbound is ([guide](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html)) | CloudFront's list or its service SG | Distribution enabled, its behaviours |
| API Gateway VPC link | no | no | not listed by AWS, not verified | yes (my inference) | SG of the link | API route and authorizer ([guide](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-vpc-links-v2.html)) |
| VPC Lattice | no | no | not listed, not verified | not verified | Lattice prefix list ([guide](https://docs.aws.amazon.com/vpc-lattice/latest/ug/security-groups.html)) | Auth policy, who is connected |
| Verified Access | no | no | **no** ([BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html)) | yes (my inference) | SG of the endpoint | Access policy; without one, everything is denied ([guide](https://docs.aws.amazon.com/verified-access/latest/ug/how-it-works.html)) |
| EC2 Instance Connect endpoint | no | no, not even an IGW ([guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html)) | not listed, not verified | yes, unless same subnet (my inference) | SG of the endpoint, or client | IAM permission |
| SSM Session Manager | no | no inbound port at all ([guide](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html)) | only by cutting the agent's way out (my inference) | outbound only | nothing | IAM permission, agent `Online` |
| Serial console | no | no | outside the VPC | ignored ([guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-access-to-serial-console.html)) | ignored | Account switch, IAM, a password on the machine |

For the last three, the question is not "is the port open" but "which principal may call this". Record them as CONDITIONAL and hand them to the IAM part.

**A6. Combine** the doors with the parallel rule. Always list the UNKNOWN doors next to the result.

### 3.3 Procedure B: can instance A reach instance B, or a database, on port P?

**B1. Pick the pairs.** Every ENI of A with every ENI of B. For RDS use `VpcSecurityGroups`, the subnets of the subnet group, and the port. The instance record contains no ENI ID ([DBInstance](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBInstance.html)), so match RDS cards through `RequesterId`, SG and subnet (my design).

**B2. Is there a path?** Take A's effective route table and the longest match for B's address:
- *Same VPC*: the `local` route. A more specific route may send traffic through an appliance: CONDITIONAL ([tables](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html)).
- *Peering*: status active, and a route on **both** sides. Peering is not transitive, and B cannot use the peer's IGW, NAT or gateway endpoint ([peering](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html)).
- *Transit gateway*: both VPCs attached, A's zone has an attachment subnet, the hub's table for A's attachment leads to B and is not a black hole, and the way back exists too ([transit gateways](https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html)).
- *PrivateLink*: the endpoint's SG allows A. B's side sees the private addresses of the load balancer, not A ([endpoint services](https://docs.aws.amazon.com/vpc/latest/privatelink/create-endpoint-service.html)), so B's SG must allow the load balancer.
- *Public addresses*: A reaches B's public address if procedure A holds for A's public or NAT address as the source. No peering is needed.

**B3. A's SG, outbound**, allows B (range, prefix list, or B's SG in the same or a peered VPC).

**B4. NACLs**: A's subnet outbound and B's subnet inbound for P. Skip both if A and B share a subnet, because NACLs are applied at the subnet border ([NACL](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html)). Exception: classic LBs apply them even inside one subnet ([analyzer codes](https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html)).

**B5. B's SG, inbound**, allows A's private address, or names an SG that is **on A's ENI**. An SG reference works in the same VPC, over active same-Region peering, and over a transit gateway only if the setting is on at both the gateway and the attachment. It does not work across Regions or through an appliance ([peering SGs](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html), [transit gateway](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html)).

**B6. The reply**: B's NACL outbound and A's NACL inbound allow at least one reply port. SGs let replies through.

**B7. Database extras.**
- `PubliclyAccessible` alone does not open anything. The subnets must be public and the SG must allow the client ([RDS in a VPC](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html)).
- An Aurora PostgreSQL cluster can run **without a VPC**. It is then reached over the internet through a gateway, and `rds-db:connect` decides ([express configuration](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/CHAP_GettingStartedAurora.AuroraPostgreSQL.ExpressConfig.html)). Fields: `VPCNetworkingEnabled`, `InternetAccessGatewayEnabled` ([DBCluster](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DBCluster.html)).
- With `HttpEndpointEnabled`, SQL can be sent through the RDS Data API, without a database connection ([Data API](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.html)). SGs do not matter then; the role does.
- A password login or IAM login is a separate gate. The network result says only "can connect".

### 3.4 Edge cases: a naive check says "reachable", and it is not (false positives)

| # | Situation | What is true | Proof |
|---|---|---|---|
| FP1 | Public IP and open SG, but no route to an IGW | No internet connection, "even if they have public IP addresses" | [IGW](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html) |
| FP2 | The subnet has no table of its own | The VPC's main table applies. The API returns no subnet ID for this case, so a search by subnet ID finds nothing. This can hide a route or invent one | [tables](https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html), [API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RouteTableAssociation.html) |
| FP3 | The route exists but its state is `blackhole`, or it targets an egress-only gateway or NAT gateway | Nobody outside can start a connection that way | [Route](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Route.html), [egress-only](https://docs.aws.amazon.com/vpc/latest/userguide/egress-only-internet-gateway.html), [NAT](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html) |
| FP4 | The IGW route covers only a small range | Only those sources get replies | [IGW](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html) |
| FP5 | The SG is open, the subnet filter is not: a deny with a lower number, or no way out for replies | NACLs keep no memory and stop at the first match, so both directions must be checked | [NACL](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html), [rules](https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html) |
| FP6 | Block Public Access is on for the Region | Everything through the IGW is dropped, unless excluded | [BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html) |
| FP7 | Internet-gateway firewall, subnet type `outbound-only` | Unsolicited inbound traffic is dropped | [firewall](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-how-it-works.html) |
| FP8 | An edge route on the IGW sends traffic to an appliance first | The appliance decides | [gateway tables](https://docs.aws.amazon.com/vpc/latest/userguide/gateway-route-tables.html) |
| FP9 | The open SG sits on another ENI than the public IP | SGs belong to ENIs. The SG list shown on the instance concerns the primary ENI only | [SGs and ENIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/changing-security-group.html) |
| FP10 | ENI flag `DenyAllIgwTraffic` is true | Internet traffic is dropped, although the ENI has an IPv6 address. Peered VPCs still reach it | [ENI](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_NetworkInterface.html) |
| FP11 | The IPv6 address is from a private block | Such addresses are dropped at the IGW edge | [private IPv6](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-ip-addressing.html) |
| FP12 | The instance is stopped | Closed now, may open at start | [addressing](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html) |
| FP13 | The SG allows another SG, and a member of that SG has a public IP | Only the members' private addresses match | [SG rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html) |
| FP14 | An SG reference across Regions, through an appliance, or over a transit gateway without the setting | The reference has no effect | [peering](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html), [transit gateway](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html) |
| FP15 | The name of an internal LB resolves in public DNS | It resolves to private addresses | [classic LB](https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-internet-facing-load-balancers.html) |
| FP16 | The listener only redirects, answers itself, or gives the group weight 0 | No target receives the request | [rule actions](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/rule-action-types.html) |
| FP17 | The target is registered in a zone the LB does not use, or its state is `unused` | It gets no traffic | [ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html), [TargetHealth](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_TargetHealth.html) |
| FP18 | A classic LB and its instance share a subnet | The subnet filter still applies here, unlike other traffic inside a subnet | [analyzer codes](https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html) |
| FP19 | VPC A is peered with B, and B with C | A does not reach C | [peering](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html) |
| FP20 | RDS says `PubliclyAccessible: true`, in private subnets | Not reachable from the internet | [RDS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html) |
| FP21 | A NAT gateway has a public IP | It accepts no connection from outside | [NAT](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html) |
| FP22 | The public IP comes from your own range (BYOIP) and is not advertised | Not reachable from the internet | [analyzer notes](https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html) |
| FP23 | A snapshot is marked public while "block all sharing" is on | Not public at the moment | [snapshots](https://docs.aws.amazon.com/ebs/latest/userguide/block-public-access-snapshots.html) |

### 3.5 Edge cases: a naive check says "not reachable", and it is (false negatives)

| # | Situation | What is true | Proof |
|---|---|---|---|
| FN1 | Private subnet, no public IP, no IGW route, but a Global Accelerator endpoint | Internet traffic arrives. With client IP preservation it also skips NACLs and Network Firewall | [private endpoints](https://docs.aws.amazon.com/global-accelerator/latest/dg/secure-vpc-connections.html), [skipped controls](https://docs.aws.amazon.com/global-accelerator/latest/dg/preserve-client-ip-address.how-to-enable-preservation.html) |
| FN2 | The same with a CloudFront VPC origin | Reached through CloudFront, inbound NACL rules not evaluated. An SG that allows the whole CloudFront list is weaker than the service SG, which AWS says limits traffic to *your* distributions | [VPC origins](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-vpc-origins.html) |
| FN3 | Private instance behind an internet-facing LB | Reachable on the target port through the listener port | [ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html) |
| FN4 | The NLB has no SG | All client traffic is let through to its listeners | [NLB SGs](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-security-groups.html) |
| FN5 | All targets are unhealthy | The LB sends traffic to all of them | [ALB](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html), [NLB](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/target-group-health-checks.html) |
| FN6 | BPA is on, but one LB subnet is excluded | The LB takes public traffic there and passes it to targets in subnets that are *not* excluded | [BPA](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html) |
| FN7 | IPv6 only: no public IPv4, but a public IPv6 address and `::/0` | Reachable. There is no "public IP" field to look at | [IGW](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html) |
| FN8 | A second ENI or a second private address has the public IP | Each has its own mapping, SGs and subnet. The instance-level field holds one address | [interfaces](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceNetworkInterface.html), [Instance](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_Instance.html) |
| FN9 | A BYOIP route on the IGW points at an ENI | Internet traffic arrives with no public IP on the ENI | [BYOIP routing](https://docs.aws.amazon.com/vpc/latest/userguide/igw-ingress-routing.html) |
| FN10 | Protocol `-1`, or a wide range such as 0 to 65535 | Includes P although P is never written | [IpPermission](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_IpPermission.html) |
| FN11 | The rule names a prefix list | The ranges are in another call. AWS-managed lists can stand for services that anyone can use, such as CloudFront | [lists](https://docs.aws.amazon.com/vpc/latest/userguide/managed-prefix-lists.html), [AWS lists](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-aws-managed-prefix-lists.html) |
| FN12 | The internet is written in pieces, or as a cloud provider's ranges | Sets of addresses are needed, not a text match | My inference |
| FN13 | Several SGs on one ENI | All their rules add up. No SG can take a permission away | [SG rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html) |
| FN14 | The outbound NACL allows one port only | An attacker can choose that port as the source port | [client chooses](https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html), rest is my inference |
| FN15 | A and B are in the same subnet, and the NACL denies it | NACLs do not act inside a subnet | [NACL](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html) |
| FN16 | AWS-managed instances (EKS Auto Mode, ECS managed instances and others) | List calls hide them by default in accounts that had none before the setting existed. Ask with `--include-managed-resources` | [managed instances](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/amazon-ec2-managed-instances.html) |
| FN17 | No open port at all, but Systems Manager is online | Full control through an AWS API | [Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html) |
| FN18 | No instance profile, but Default Host Management is on | The instance has a role from Systems Manager | [guide](https://docs.aws.amazon.com/systems-manager/latest/userguide/fleet-manager-default-host-management-configuration.html) |
| FN19 | An EC2 Instance Connect endpoint exists | A tunnel from the internet to private addresses, guarded by IAM | [guide](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html) |
| FN20 | The instance is behind an endpoint service | Other AWS accounts reach it. The NLB's SG can be switched off for this traffic | [endpoint services](https://docs.aws.amazon.com/vpc/latest/privatelink/configure-endpoint-service.html), [NLB SGs](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/load-balancer-security-groups.html) |
| FN21 | An SG is shared or linked to another VPC | Its members can be in a VPC you did not list | [SG in other VPCs](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-assoc.html) |
| FN22 | Firewall type `flexible`, instance without a public IP, subnet with an IGW route | The instance gains a way **out** to the internet, so data can leave | [existing setups](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall-existing-architectures.html) |
| FN23 | An Aurora cluster has no VPC, or its Data API is on | No SG protects it. IAM does | [express configuration](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/CHAP_GettingStartedAurora.AuroraPostgreSQL.ExpressConfig.html), [Data API](https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/data-api.html) |
| FN24 | The instance is fine, its launch template is not | The next instance from the group is exposed. A launch without a version uses the default version | [group](https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_AutoScalingGroup.html), [versions](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/manage-launch-template-versions.html) |
| FN25 | The VPC uses addresses outside the usual private ranges | "Not 10.x, 172.16.x or 192.168.x" does not mean public | [addressing](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-instance-addressing.html) |
| FN26 | The subnet is shared by another account | You cannot see that account's NAT and egress-only gateways. Say UNKNOWN for the way out | [shared VPC](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-share-limitations.html) |
| FN27 | `SourceDestCheck` is off | The instance can forward traffic for others (router, NAT, VPN). What it forwards is not visible in any API | [ENIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/using-eni.html), second part my inference |

Two cases matter after a fix. A changed SG rule does not cut connections that are already tracked, so "rule removed" is not "attacker gone" ([connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)). And IAM and EC2 changes take time to show up everywhere ([EC2](https://docs.aws.amazon.com/ec2/latest/devguide/eventual-consistency.html), [IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html)).

## 4. What read-only API data can never tell us

| Unknown | Why it stays unknown |
|---|---|
| Is a program listening on port P? | EC2 describes the machine from outside. The only exception is an application status check that someone configured ([checks](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/application-status-checks.html)) |
| Does the firewall inside the operating system drop it? | Not part of any EC2 answer. AWS's own analyzer also works from configuration only and sends no packets ([how it works](https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html)) |
| How is SSH set up: passwords, root login, extra keys? | `KeyName` shows only the key given at launch. Keys added later live on the disk (my inference) |
| Does the application have a flaw, such as one that lets an attacker read the metadata service? | Needs a scanner on the machine or a test of the application |
| Is a password found in user data still valid? | Only trying it would tell, and the tool must not do that |
| What does a third-party appliance or the other side of a peering or VPN allow? | Other owner, other API |

So the strongest honest sentence from API data is: **"the network lets the internet reach port 22 of this instance"**. Not "SSH is exposed", and not "can be broken into". Path texts should use the first wording.

### Optional sources

| Source | What it adds | Cost (us-east-1) | Permission | Writes or creates something? | Use as answer key |
|---|---|---|---|---|---|
| VPC Reachability Analyzer | The path hop by hop, or a code for the gate that blocks | $0.10 per analysis ([price](https://aws.amazon.com/vpc/pricing/)) | Create and start actions, which none of the three read policies has. The describe call for results is in all three. AWS also names `tiros` permissions ([permissions](https://docs.aws.amazon.com/vpc/latest/reachability/security_iam_required-API-permissions.html)), and RO has none of those, so read results with SA | **Yes**: a path and an analysis. Deleted by AWS after 120 days ([notes](https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html)) | **Best one.** IPv4 only, ignores target health ([notes](https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html)), no Global Accelerator ([policies page](https://docs.aws.amazon.com/vpc/latest/reachability/security-iam-awsmanpol.html)) |
| Network Access Analyzer | All paths that match a rule, for example "internet to any ENI" | $0.002 per ENI and run ([price](https://aws.amazon.com/vpc/pricing/)) | Create and start actions | **Yes**: scope and analysis | Good for "did we miss a door". One direction only, IPv4, does not judge firewall rules, no shared subnets ([limits](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/how-network-access-analyzer-works.html)) |
| Amazon Inspector | Open network paths from the VPC's edges, every 12 hours, plus known software flaws ([finding types](https://docs.aws.amazon.com/inspector/latest/user/findings-types.html)) | About $1.25 per instance and month with agent ([price](https://aws.amazon.com/inspector/pricing/)), about $1.75 without (from the price data behind that page) | Reading: SA and RO | Reading: no. Turning it on: **yes**, it creates SSM associations and, without agent, disk snapshots ([EC2 scans](https://docs.aws.amazon.com/inspector/latest/user/scanning-ec2.html)) | Partly. Its [service role](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonInspector2ServiceRolePolicy.html) calls the same `tiros` engine as the analyzers, so it is not a second opinion on them (my inference) |
| Systems Manager Inventory | Installed programs, network settings, services and more ([inventory](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-inventory.html)) | Not checked | `ssm:GetInventory`, only in RO | Reading: no. Turning it on: yes | No. It has no list of listening ports ([schema](https://docs.aws.amazon.com/systems-manager/latest/userguide/inventory-schema.html)) |
| VPC Flow Logs | Traffic that really happened, accepted or rejected. `reject-reason` shows BPA ([fields](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html)) | From $0.50 per GB sent to CloudWatch Logs ([price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonCloudWatch/current/us-east-1/index.json)) | Reading depends on where the logs go | Reading: no. Turning it on: yes | One way only. An ACCEPT proves a path was open. No record proves nothing: some records are skipped, and some traffic is never logged ([limits](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)) |
| Test from outside (a port check against your own public address) | The only real proof that port P answers | Almost nothing | None in AWS | No, but it sends real traffic | **The only truly independent one**, and the only one here for IPv6 and Global Accelerator. A silent port has two meanings: blocked, or nobody listening. Start a small listener in the test account first |

AWS allows customers to test their own EC2 instances, NAT gateways and load balancers without asking first. Denial-of-service tests and port flooding are not allowed ([policy](https://aws.amazon.com/security/penetration-testing/)). The owner must run such tests, never the tool on its own.

### Recommended answer key (my design)

1. Take the existing small test account layout and add one case per edge case above.
2. The owner runs Reachability Analyzer by hand for each IPv4 case (about 20 cases, about $2), and keeps the JSON results.
3. Save the raw API answers of the same moment as test files. Our code then runs offline against them, as often as needed, without AWS.
4. Compare. For IPv6, Global Accelerator, CloudFront origins, target health and hidden instances, the analyzer has no answer. Use a real connection test for those.
5. Where both exist, a real connection beats the analyzer, and the analyzer beats our code.

## 5. Failure handling

### 5.1 Throttling

EC2 limits apply **per account and Region**, and every other tool in the account draws from the same bucket ([EC2 throttling](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-throttling.html)). The error is `RequestLimitExceeded`.

| Kind of EC2 read | Burst | Refill per second |
|---|---|---|
| Normal, with filter or pages | 100 | 20 |
| Instances, ENIs, SGs, snapshots, volumes **without** filter and pages | 50 | 10 |
| Instances by a list of IDs | 250 | 250 |
| Stale SGs and SG references | 20 | 5 |

Source: [EC2 throttling](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-throttling.html). Load balancer reads: AWS's page contradicts itself (10 per second in the text, 50 per second in the table), so plan for 10 ([ELB throttling](https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/elb-api-throttling.html)).

For one account this is not a problem for a slow, one-by-one scan. It becomes one when many Regions and accounts run side by side: then one queue per account and Region.

The AWS CLI v2 retries 3 times in total with at most 20 seconds of waiting ([CLI retries](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-retries.html)). Set `AWS_RETRY_MODE=standard` and `AWS_MAX_ATTEMPTS=8` or so for a slow, complete scan (my recommendation; Steampipe uses 9 attempts, [source](https://github.com/turbot/steampipe-plugin-aws/blob/0954db82f3116466fba9c050626ebe8a158f1ead/aws/service.go)).

### 5.2 Pages

The CLI fetches all pages by itself. `--no-paginate` returns only the first page, and `--page-size` avoids timeouts ([CLI pagination](https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-pagination.html)). With an SDK, loop until there is no `NextToken`; a page can be shorter than asked, or empty, and still have a next one. IAM says the same: always check `IsTruncated` ([IAM](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html)).

### 5.3 Changes during the scan

Both EC2 and IAM are eventually consistent ([EC2](https://docs.aws.amazon.com/ec2/latest/devguide/eventual-consistency.html), [IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html)). A scan of some minutes also sees different moments. Therefore: write the time on every answer; if an ID is mentioned but not found, ask once more by ID; if it is still missing, keep it as "mentioned, not found" instead of dropping the path.

### 5.4 Regions

Regions launched after 20 March 2019 are off until someone turns them on. Turning a Region off does **not** delete what runs there; you only lose access to it ([account guide](https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html)). So "Region off" must be shown as "not visible".

### 5.5 Some calls denied

One denied call must close exactly the questions that depend on it, and nothing else. Example: NACLs denied. Every direct door becomes UNKNOWN unless another gate already blocks it. Roles and data stores are not affected. EC2 calls this error `UnauthorizedOperation` ([EC2 error codes](https://docs.aws.amazon.com/ec2/latest/devguide/errors-overview.html)); other services use names such as `AccessDenied`. A denial can also come from an organisation policy although SecurityAudit is attached ([IAM evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)), so keep the error text.

### 5.6 Old tools hide new fields

New fields such as `NetworkFirewallConnectivityType` exist only if the installed CLI or SDK knows them. The AWS SDK for Python, which the CLI is built on, copies only the fields it knows and leaves out all others without a warning ([botocore parser](https://github.com/boto/botocore/blob/e76edf0a7e1d3d20d50e38e8d120ba1bff17db1d/botocore/parsers.py)). So save the tool version, and refuse to say "no internet firewall" when the version is older than the feature.

### 5.7 What three mature collectors do

| Tool | On errors | What to copy |
|---|---|---|
| Prowler ([ec2_service.py](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/services/ec2/ec2_service.py), [service.py](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/lib/service/service.py)) | Logs the error and leaves the list empty, so a denied call gives **no finding at all**. Newer code remembers failed image lookups and says a check "must not pass what it never saw" | The newer rule, for every call |
| Cartography ([util.py](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/cartography/util.py), [load_balancer_v2s.py](https://github.com/cartography-cncf/cartography/blob/5f3d3e6d1db40e9c8c3b9ebf6f15e8f6f78a1c67/cartography/intel/aws/ec2/load_balancer_v2s.py)) | Older code: after a denial it logs a warning and returns `[]`. Newer LB code returns a special FETCH_FAILED object, "as distinct from `[]`", that raises an error if someone loops over it, and keeps the last good data | **The special object.** A forgotten check then crashes instead of lying |
| Steampipe ([errors.go](https://github.com/turbot/steampipe-plugin-aws/blob/0954db82f3116466fba9c050626ebe8a158f1ead/aws/errors.go), [config](https://github.com/turbot/steampipe-plugin-aws/blob/0954db82f3116466fba9c050626ebe8a158f1ead/config/aws.spc)) | A denied call makes the query fail loudly. Only "not found" is ignored. Users can choose to ignore more, and the documentation warns that results are then empty | Loud by default |

### 5.8 How to store missing data (my design)

```json
{ "call": "ec2.describe_network_acls", "account": "111122223333", "region": "us-east-1",
  "status": "DENIED", "error_code": "UnauthorizedOperation",
  "started_at": "...", "tool_version": "...", "pages_read": 0, "items": null }
```

Status is one of OK, DENIED, THROTTLED, TIMEOUT, REGION_OFF, UNSUPPORTED, PARTIAL, NOT_ATTEMPTED.

Rules that keep missing data from looking safe:

1. `items` is a list only when the status is OK. Otherwise it is `null`, and reading it as a list must raise an error.
2. PARTIAL (a later page failed) may prove that something exists. It may never prove that something is absent.
3. A gate without data is UNKNOWN. A door with an UNKNOWN gate is never "not reachable", unless another gate was read and blocks.
4. "0 findings" may appear only if every needed call is OK. Otherwise the scan status is `SCAN_INCOMPLETE`. The project's output contract already has this value, and `NEEDS_REVIEW` and `INFERRED` for single findings.
5. Every report starts with a coverage line: calls OK, calls failed, services named but not examined, Regions not visible.
6. A path that ends in UNKNOWN is shown with the missing permission. It is not dropped.

## 6. Gap list for the current scanner

Files: `backend/scanners/ec2_scanner.py` (927 lines) and `backend/aws_cli_runner.py` (229 lines), read at commit ad725b9. "Row" is the row of the blueprint in section 1.

### 6.1 Already collected and usable

| Data | Lines | Row |
|---|---|---|
| Instance ID, state, VPC, first subnet, profile ARN, metadata options, tags | 10-27, 519-523 | 1.1 |
| All SG rules in the Region, complete, both directions | 29-39, 530-535 | 2.2 |
| User data per instance | 601-614 | 1.3 |
| Route targets and route state (`Routes` is kept whole) for the instances' VPCs | 117-125, 847-860 | 2.7 |
| Internet gateways attached to those VPCs | 861-873 | 2.9 |
| Own snapshots and who may use them | 543-569 | 4.4 |
| Profile to role, trust policy, attached and inline policies with text | 632-734 | 5.2 |
| Systems Manager ping status, agent, platform | 199-211, 814-828 | 1.4 |
| S3 list, and for buckets named exactly: ACL, policy, public access block | 737-768 | 6.2 |

### 6.2 Received from AWS, then dropped by `--query`

These need **no new call**, only a wider or no projection.

| Call (lines) | Dropped | What goes wrong without it |
|---|---|---|
| `describe-instances` (10-27) | `NetworkInterfaces` (second ENIs, their SGs and subnets, second private addresses with public IPs, IPv6), `SecondaryInterfaces`, `SourceDestCheck` | FN7, FN8, FN27, FP9. IPv6 exposure cannot be seen at all |
| same | `ImageId`, `KeyName`, `BlockDeviceMappings` | AMIs, key pairs and volumes are fetched but cannot be joined to the instance |
| same | `Operator`, `Platform`, `Placement`, reservation `OwnerId`, `IamInstanceProfile.Id` | AWS-managed instances and zone checks |
| `describe-route-tables` (121) | `Associations[].GatewayId`, `PublicIpv4Pool`, `AssociationState`; also `OwnerId` | FP8 and FN9. An edge table looks like a table with no subnet |
| `describe-subnets` (106-115) | IPv6 blocks, `BlockPublicAccessStates`, `NetworkFirewallConnectivityType`, `OwnerId`, zone ID | FP6, FP7, FP11, FN26 |
| `describe-addresses` (93-104) | `ServiceManaged`, `NetworkInterfaceOwnerId`, `PublicIpv4Pool`, `CarrierIp`, `CustomerOwnedIp` | Addresses of a database or LB look like loose Elastic IPs |
| `describe-security-groups` (29-39) | `OwnerId` | Shared groups |
| `get-role` (143-152) | **`PermissionsBoundary`**, `RoleLastUsed` | The role looks stronger than it is; no hint whether it is in use |
| `describe-instance-information` (199-211) | `IamRole`, `SourceId`, `SourceType`, `PlatformType`, `AssociationStatus` | FN18 |
| `describe-images` (70-82) | `OwnerId`, `ImdsSupport`, `SourceInstanceId`, `DeprecationTime` | Origin of the image |
| `describe-snapshots` (56-68), `describe-volumes` (41-54) | `KmsKeyId` of snapshots; `DeleteOnTermination`, `MultiAttachEnabled`, zone of volumes | Whether a shared encrypted snapshot can be read |

### 6.3 Missing: never asked

| Priority | Missing call | Row | Closes |
|---|---|---|---|
| Needed for the direct door | NACLs | 2.8 | FP5 |
| | BPA options and exclusions | 0.4, 0.5 | FP6, FN6 |
| | Contents of prefix lists | 2.4 | FN11 |
| | `describe-network-interfaces` (`DenyAllIgwTraffic`, `InterfaceType`, `RequesterId`) | 2.1 | FP10, database and service discovery |
| | VPC attributes (IPv6 type, firewall association) | 2.5 | FP7, FP11 |
| | Hidden AWS-managed instances (setting and flag) | 0.3, 1.1 | FN16 |
| Needed for the other doors | LBs with listeners, rules, target groups, target health | 3.1 to 3.4 | FN3 to FN6 |
| | Global Accelerator, CloudFront VPC origins, API Gateway links | 3.5 to 3.7 | FN1, FN2 |
| | Default Host Management setting, Instance Connect endpoints, serial console status | 0.8, 2.15, 0.7 | FN17 to FN19 |
| | Endpoint services, VPC Lattice, Verified Access | 2.12, 3.8, 3.9 | FN20 |
| Needed for instance to instance or database | Peering, transit gateway, VPC endpoints with policies, NAT, egress-only gateways, SG links to other VPCs | 2.3, 2.9, 2.11, 2.13, 2.14 | FP14, FP19, FN21 |
| | RDS instances, clusters, subnet groups | 6.1 | FP20, FN23 |
| Needed for "what comes next" | Auto Scaling groups, launch templates and configurations | 4.1, 4.2 | FN24 |
| | AMI launch permissions; images in use that others own | 4.3 | AMIs shared with single accounts |
| | Account defaults for metadata; public-sharing blocks for snapshots and images | 0.6, 0.9 | FP23 |
| Later | Network Firewall and the preview firewall's rules | 2.16, 2.17 | FP7, FP8 |

Several of these calls already exist elsewhere in the repo, but each scanner runs alone and the results are never joined:
- `elb_scanner.py` lines 490 to 560: LBs, listeners, rules, target groups, target health, attributes.
- `vpc_scanner.py` lines 281 to 355: NACLs, NAT, endpoints with policies, peering, egress-only gateways, ENIs, RDS. Its ENI projection drops `DenyAllIgwTraffic` and `SourceDestCheck`.
- `ami_scanner.py` lines 213 to 375: launch permissions, launch templates (**without** user data, network interfaces and SGs), Auto Scaling groups, launch configurations.
- `ebs_scanner.py` line 182: snapshot block public access.
- `rds_scanner.py` lines 388 to 396: instances, clusters, subnet groups.

### 6.4 Logic that turns missing data into "nothing there"

1. **Errors become empty lists.** `parsed_stdout()` returns `None` for any failure (`aws_cli_runner.py` lines 34-40). `ensure_list(None)` then returns `[]` (`ec2_scanner.py` lines 251-256). If `describe-instances` is denied or times out, the scan finds zero instances and skips user data, IAM, S3, SSM and VPC without a word. The skipped calls are not listed anywhere. The error text and a count of failed commands go into the material for the LLM (`aws_cli_runner.py` lines 200-215, `analysis_bridge.py` line 79), so noticing the hole is left to the LLM. A check that objects to SECURE after failed commands exists (`analysis_validator.py` lines 537-544), but no other Python file in `backend` imports it.
2. **The same for IAM.** If `get-instance-profile` or `list-attached-role-policies` is denied, the role has no policies, and every connected service disappears (lines 318-344, 639-685).
3. **Fixed timeout of 60 seconds per command**, no retry setting, no error class for throttling or access denied (`aws_cli_runner.py` lines 49, 153-167).
4. **Finding connected services is by hand-written text matching** (lines 398-511): Deny statements, `NotAction`, `NotResource` and conditions are ignored; for S3 only ARNs that start with `arn:aws:` count; the action pattern `s3*` is not recognised as S3; a name with a wildcard such as `prod-*` is sent to AWS as if it were a real bucket. DynamoDB, KMS, RDS, SQS, ECR, `sts:AssumeRole` and `iam:PassRole` are never looked at.
5. **The SSM call passes all instance IDs in one filter** (line 824). AWS accepts at most 100 values ([API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_InstanceInformationStringFilter.html)), so it fails above 100 instances. Without a filter it would also show machines outside EC2.
6. **`lambda get-function`** (line 788) is not allowed by SecurityAudit, only by ReadOnlyAccess, because it hands out the code. Use `get-function-configuration`.
7. **One call is made twice**: lines 589-599 repeat `describe-instances` for metadata options, which the first call already returned.

### 6.5 Smallest order of work (my suggestion)

1. A new collector that saves raw answers with a status, without touching the existing scanner files.
2. The direct door only, for IPv4 and IPv6 (rows 0.3 to 0.5, 1.1, 2.1, 2.2, 2.4 to 2.9).
3. Check it against Reachability Analyzer in the test account.
4. Load balancers. Then the doors guarded by IAM. Then the rest.

## 7. What contradicts the current idea

1. **The funnel by service should not decide what is collected.** Let relations and the role decide, and show the funnel as a result (section 2).
2. **"Connected to EC2" has an inward side.** Front doors, people who can open a session, and resource policies that name the role point at the instance. Starting at the instance and only looking outward misses them.
3. **"Internet, then EC2, then role" is not the only start.** Systems Manager, Instance Connect and changed user data lead to the role with no open port. Default Host Management gives a role to an instance without a profile.
4. **"Public IP plus open port 22" is neither needed nor enough.** See FP1 to FP12 and FN1 to FN9.
5. **ReadOnlyAccess is not the safe choice for a security tool.** It can read contents. SecurityAudit covers the blueprint.
6. **us-east-1 only is fine for the start, with one exception.** CloudFront, Global Accelerator and IAM are global. An accelerator or a distribution must be read even in a one-Region scan.

## 8. Not verified

1. No statement here was tested in a live account. Everything comes from documentation, policy documents and source code.
2. Preview firewall: whether `outbound-only` subnets still drop inbound traffic in monitor mode; whether it sees Global Accelerator and CloudFront VPC-origin traffic; whether `network-security-manager` is regional or global. Its Regions differ between the [blog](https://aws.amazon.com/blogs/security/aws-network-firewall-introduces-automated-internet-firewall-mode-preview/) (all commercial Regions) and the [developer guide](https://docs.aws.amazon.com/network-firewall/latest/developerguide/internet-gateway-firewall.html) (without eu-south-1). The label `igw-firewall` on its addresses appears only in a [third-party test](https://dev.classmethod.jp/en/articles/network-firewall-automated-internet-firewall/). I saw the API names of the new fields, not real CLI output.
3. Whether `BlockPublicAccessStates` on a subnet already takes exclusions into account. The [API text](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_BlockPublicAccessStates.html) names only the mode. So calculate it from rows 0.4 and 0.5.
4. How Block Public Access treats API Gateway VPC links, VPC Lattice and the Instance Connect endpoint. The [BPA page](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa-basics.html) does not list them.
5. Whether NACLs apply to VPC Lattice traffic.
6. Whether a one-way packet (UDP) can arrive at a public IP in a subnet without an IGW route. AWS only says such instances cannot communicate with the internet.
7. "One open return port is enough for an attacker" is my reasoning from the documentation, not an AWS statement.
8. Snapshots of AWS-managed instances are named as affected by the visibility setting, but `DescribeSnapshots` documents no flag to include them.
9. Whether Inspector's network findings cover instances behind a Network Load Balancer. The [page](https://docs.aws.amazon.com/inspector/latest/user/findings-types.html) names Application and Classic Load Balancers.
10. The real ELB request limits, because AWS's page gives two different numbers.
11. The price of Systems Manager Inventory, and whether its service list exists for Linux.
12. Organisation policies (SCPs and RCPs) were left to the IAM part. Until they are read, every "the role can do X" is at best "allowed by the role's own policies".
