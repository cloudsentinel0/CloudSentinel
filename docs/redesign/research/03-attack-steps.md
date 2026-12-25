> Copied into the repo on 2026-12-24 as a research note. Facts were checked on that date; re-check anything dated before you rely on it.

# EC2 attack steps: what exists, what proves each one, and what attackers really do

Research date: 2026-12-24. Read-only research: no AWS call was made, no scanner was run, and no downloaded code was executed.

How to read this report:

- Every factual claim carries a link. Lines marked **(reasoning)** are my own conclusions from the linked facts.
- **Not verified** means I could not confirm it on a primary page.
- "pathfinding.cloud" means the local copy at commit `f1155e64` of 2026-12-22, [data/paths/aws](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws). IDs such as `ssm-002` are files in that folder.

Each step in a route gets one of three states:

| State | Meaning |
|---|---|
| **PROVEN** | The collected configuration is enough to show the step works. |
| **DEPENDS** | One named fact is missing, and configuration cannot supply it. |
| **BLOCKED** | The configuration shows the step fails, and the blocker is named. |

---

## 0. Main conclusions

1. **Configuration can prove control by permission, but it can never prove a break-in through a port.** `ssm:SendCommand` on a managed instance is provable. "Port 22 is open" only proves reachability. AWS's own technique catalogue lists an open security group, a network path and an active listener as prerequisites, not as a compromise ([TTC T1190.A019](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1190.A019.html)).
2. **pathfinding.cloud covers IAM escalation only, and data access is the larger problem.** Datadog's 2024 study found 17.6% of EC2 instances had excessive data access, against 2.8% with a route to admin ([Datadog 2024](https://www.datadoghq.com/state-of-cloud-security-2024/)).
3. **Leaked long-term keys are the top way in**, according to AWS's own incident team ([AWS, 2025-11-21](https://aws.amazon.com/blogs/security/practical-steps-to-minimize-key-exposure-using-aws-security-services/)). An exposed vulnerable application on an instance with a useful role comes next (section 5).
4. **The managed policy AWS recommends for Systems Manager exposes Parameter Store.** AWS points users of its older policy to `AmazonSSMManagedInstanceCore` ([policy note](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2RoleforSSM.html)). It allows `ssm:GetParameter` and `ssm:GetParameters` on `*` ([policy reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMManagedInstanceCore.html)). The default key `aws/ssm` lets every IAM principal in the account decrypt ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-restrict-decryption.html)). A second AWS page says the same: "All users within the customer account have access to the default AWS managed key" ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-setting-up.html)). So an instance with that policy can read any parameter in its account **if the name is known**, including `SecureString` values under the default key. An explicit Deny, a boundary or organisation policy that leaves these actions out, or a customer managed key the role cannot use would stop it (reasoning). See OUT-4.
5. **Two classic "safe because of encryption" rules became weaker in 2026.** Snapshots under the AWS managed key can now be shared once a customer key is associated ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/associated-kms-keys.html)). Whole volumes can also be shared for copying across accounts ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/share-volume.html)).
6. **IMDSv2 stops simple request forgery, not code on the host.** It needs a PUT request plus a token ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)), and code running on the machine can make that request (reasoning). Hugging Face's 2026 intrusion took the node role through IMDSv2 ([timeline](https://huggingface.co/blog/agent-intrusion-technical-timeline)).
7. **AWS documents a way around `iam:PassRole` that pathfinding.cloud does not list.** If an Auto Scaling group uses the `$Latest` or `$Default` version of a launch template, someone who can update the template "could potentially update it to pass an IAM role to an instance even if they don't have the `iam:PassRole` permission" ([AWS](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html)). `ec2-005` only covers templates that already carry a strong role. See IN-12.

### Changes in 2026 that an older rule set will miss

| Date | Change | Affects |
|---|---|---|
| 2026-02-24 | IMDSv2 can be enforced for a whole account, per Region ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)) | IN-3 |
| 2026-07-09 | A root volume can be replaced with an existing prepared volume ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)) | IN-15 |
| 2026-07-09 | `instant` fleets can override the instance profile, key pair and metadata options ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)) | IN-12, IN-18 |
| 2026-09 | Volumes can be shared for copying into another account ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/share-volume.html); the month comes from the [announcement](https://aws.amazon.com/about-aws/whats-new/2026/09/ebs-volume-clones-cross-account-copy/) address) | IN-14 |
| 2026-09-10 | CVE-2026-89049 in the Systems Manager agent ([AWS](https://aws.amazon.com/security/security-bulletins/2026-107-aws/)) | IN-6 |
| 2026-10-22 | `ImdsV1Enabled` metric ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)) | IN-3 |
| 2026-11-16 | A customer key can be associated with a snapshot, which makes default-key snapshots shareable ([AWS](https://aws.amazon.com/about-aws/whats-new/2026/11/ebs-snapshots-associate-kms-keys/)) | IN-14 |

---

## 1. Steps INTO an EC2 instance

### IN-1 Reach a port from the internet

- **Needs:** a public IPv4 or IPv6 address, and a subnet whose route table has a route to an internet gateway ([AWS](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html)). It also needs an inbound [security group rule](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html), [network ACL](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html) rules that allow the traffic, and no [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html) mode in the way.
- **Other ways to be reachable:** behind an Application or Classic Load Balancer, over VPC peering, or through a VPN gateway ([Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-ec2-instance.html)).
- **Proof:** instance addresses, subnet and security groups; the subnet's own route table, or the main one if none is associated; network ACLs; Block Public Access mode and exclusions; load balancer listeners and targets.
- **Stays unknown:** whether anything listens, the host firewall, the software version, and whether it has a flaw.
- **Close:** remove `0.0.0.0/0` and `::/0`, use Session Manager instead of SSH, turn on Block Public Access.
- **pathfinding.cloud:** not covered. **State:** PROVEN as "reachable" only.

### IN-2 Run code through a flaw in the application

- **Needs:** IN-1 plus an exploitable application. The AWS catalogue states it as "an Amazon EC2 instance hosting a vulnerable application" ([T1190.A016](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1190.A016.html)).
- **Proof:** none from AWS configuration. Supporting evidence is a vulnerability finding on software that is running and reachable (section 6).
- **Stays unknown:** the flaw itself, and any filter in front of it.
- **Speed matters:** AWS saw React2Shell exploited within hours of disclosure ([AWS, 2025-12-04](https://aws.amazon.com/blogs/security/china-nexus-cyber-threat-groups-rapidly-exploit-react2shell-vulnerability-cve-2025-55182/)).
- **pathfinding.cloud:** not covered. **State:** DEPENDS on a flaw.

### IN-3 Request forgery (SSRF) against the metadata service

This step does not put the attacker on the instance. It gives them the instance's role credentials from outside.

- **Needs:** a web flaw that makes the server fetch a chosen address, a role on the instance, the metadata endpoint enabled, and IMDSv1 allowed. The catalogue also names IMDSv2 being optional or not configured ([T1552.005](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1552.005.html)).
- **Why IMDSv2 matters:** it needs a PUT request and a token, and rejects PUT requests that carry an `X-Forwarded-For` header ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)).
- **Proof:** `HttpEndpoint = enabled`, `HttpTokens = optional`, and an instance profile ([options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)). Account defaults do not change existing instances ([options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)), so read the instance, not the account setting.
- **Stays unknown:** whether the application has such a flaw. IMDSv1 is not an entry by itself.
- **Detect:** the `ImdsV1Enabled` CloudWatch metric, added on 2026-10-22, shows instances that still allow IMDSv1 even if nobody calls it ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)).
- **Close:** set `HttpTokens = required`. Account-level enforcement exists since 2026-02-24 ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)).
- **pathfinding.cloud:** not covered. **State:** DEPENDS on a flaw.

### IN-4 SSH or RDP with a valid key or password

- **Needs:** reach to port 22 or 3389, plus a working credential (reasoning).
- **Proof:** reachability only. `KeyName` shows which key pair was chosen at launch. It does not show who holds the private key, what is in `authorized_keys`, or whether password login is on (reasoning).
- **Real example of the gap:** Darktrace saw a server with port 22 open to the world and brute force against it, then a miner. The telemetry still "did not confirm whether any inbound SSH connection resulted in successful authentication" ([Darktrace, 2026-07-09](https://www.darktrace.com/blog/when-ai-infrastructure-becomes-part-of-the-attack-surface)).
- **Detect:** `CreateKeyPair`, `ImportKeyPair` and `SendSSHPublicKey` events ([T1098.001](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1098.001.html)). **Close:** remove public access to 22 and 3389.
- **pathfinding.cloud:** not covered. **State:** DEPENDS on a credential.

### IN-5 Systems Manager Run Command

- **Needs:** `ssm:SendCommand` that covers the instance, and an instance managed by Systems Manager ([ssm-002](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/ssm/ssm-002.yaml)).
- **Trap:** pathfinding.cloud says the instance needs a profile. With Default Host Management Configuration an instance is managed with **no instance profile** ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/fleet-manager-default-host-management-configuration.html)). Command execution then still works, but there is no instance role to steal.
- **Check two resources, not one:** AWS's example policy allows the action on the **document** and on the **instance**, and narrows instances with `ssm:resourceTag` conditions ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command-setting-up.html)). A policy that covers only one of the two should not be reported as a path (reasoning).
- **Proof:** the caller's effective policy, plus the instance listed as online in `DescribeInstanceInformation`.
- **Stays unknown:** organisation policies the scanner cannot read.
- **Detect:** `SendCommand` events ([T1651](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1651.html)). **Close:** limit the allowed documents and instances.
- **Seen in real attacks:** [Fortinet 2026](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach), [Unit 42 2024](https://unit42.paloaltonetworks.com/cloud-lateral-movement-techniques/), [Datadog 2026](https://www.datadoghq.com/state-of-cloud-security/).
- **pathfinding.cloud:** `ssm-002`. **State:** PROVEN.

### IN-6 Session Manager

- **Needs:** `ssm:StartSession`; agent 2.3.68.0 or later (3.0.222.0 for port forwarding); outbound 443 to the Systems Manager endpoints or VPC endpoints. The session user `ssm-user` has root or administrator rights ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager-prerequisites.html)).
- **Proof:** effective policy, managed-instance status and agent version. No inbound rule is needed, so a "no open ports" instance can still be entered (reasoning).
- **New in 2026:** with an agent older than 3.3.4851.0, a user allowed only remote-host port forwarding could reach link-local addresses and potentially obtain the role's credentials ([CVE-2026-89049, bulletin 2026-107](https://aws.amazon.com/security/security-bulletins/2026-107-aws/)). Proof: `AgentVersion` plus permission on the document `AWS-StartPortForwardingSessionToRemoteHost`.
- **Detect:** `StartSession` events ([T1651](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1651.html)). **Close:** limit instances and documents, and update the agent.
- **pathfinding.cloud:** `ssm-001` for sessions; the port-forwarding case is not covered. **State:** PROVEN.

### IN-7 Other Systems Manager routes

- **What exists:** State Manager associations, maintenance windows, changed documents, Automation runbooks with a stored role, and switching on Default Host Management with a chosen role ([HackTricks Cloud](https://github.com/HackTricks-wiki/hacktricks-cloud/blob/master/src/pentesting-cloud/aws-security/aws-privilege-escalation/aws-ssm-privesc/README.md)).
- **Status of this knowledge:** a lead. I did not confirm each one in AWS documentation, so treat them as **not verified**.
- **pathfinding.cloud:** only `ssm-003` (PassRole with a new Automation document). `ssm:CreateAssociation` and `ssm:UpdateAssociation` appear nowhere in its 93 files.

### IN-8 EC2 Instance Connect

- **Needs:** `ec2-instance-connect:SendSSHPublicKey`, the package on the instance, and port 22 reachable. For the console, that means reachable from the service's prefix list ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-connect-prerequisites.html)).
- **Proof:** effective policy (note the `ec2:osuser` condition) and the network path. **Stays unknown:** whether the package is installed.
- **Detect:** `SendSSHPublicKey` events ([T1098.001](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1098.001.html)). **Close:** scope the action to named instances and OS users.
- **Seen in real attacks:** opening the security group and then pushing a key ([Unit 42 2024](https://unit42.paloaltonetworks.com/cloud-lateral-movement-techniques/)).
- **pathfinding.cloud:** `ec2instanceconnect-003`. **State:** DEPENDS on the package.

### IN-9 EC2 Instance Connect Endpoint

- **Needs:** `ec2-instance-connect:OpenTunnel` on an endpoint, and a security group path from the endpoint to the instance. It works for private instances and for RDP. The conditions `remotePort`, `privateIpAddress` and `maxTunnelDuration` can narrow it ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/permissions-for-ec2-instance-connect-endpoint.html)).
- **Trap:** the tunnel is a network path, not a login. The attacker still needs a key or password, or `SendSSHPublicKey` (reasoning).
- **Close:** use the three conditions above, and allow only the endpoint's security group on the instance.
- **pathfinding.cloud:** not covered. **State:** PROVEN as "reachable", DEPENDS for a login.

### IN-10 Serial console

- **Needs:** serial access enabled for the account and Region (off by default), and `ec2-instance-connect:SendSerialConsoleSSHPublicKey` ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configure-access-to-serial-console.html)). It also needs a supported running instance and, on Linux, an OS user with a password ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-serial-console-prerequisites.html)).
- **Proof:** `GetSerialConsoleAccessStatus`, effective policy, instance type. **Stays unknown:** whether any OS user has a password.
- **Security groups do not matter here** because no network path to the instance is used (reasoning).
- **Detect:** `EnableSerialConsoleAccess` and `SendSerialConsoleSSHPublicKey` events, both named by [Permiso](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud). **Close:** leave it off, and lock the setting with a declarative policy ([EC2 history](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)).
- **Seen in real attacks:** [Permiso on LUCR-3](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud), including the attacker switching the setting on, and [Unit 42](https://unit42.paloaltonetworks.com/cloud-lateral-movement-techniques/).
- **pathfinding.cloud:** not covered. **State:** DEPENDS on an OS password (Linux).

### IN-11 Changed user data

- **Needs:** `ec2:ModifyInstanceAttribute`, `ec2:StopInstances` and `ec2:StartInstances` ([ec2-002](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/ec2/ec2-002.yaml)). The instance must be stopped to change user data, the root volume must be EBS, and Linux scripts run as root ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html)).
- **Trap:** by default scripts run only at first boot ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html)). A specially built payload can still run on later starts ([ec2-002](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/ec2/ec2-002.yaml)).
- **Detect and close:** an unexpected stop, attribute change and start in sequence is the signal. Deny `ModifyInstanceAttribute` where it is not needed (reasoning).
- **pathfinding.cloud:** `ec2-002`. **State:** PROVEN, but noisy.

### IN-12 Launch template changes

- **Needs:** `ec2:CreateLaunchTemplateVersion` and `ec2:ModifyLaunchTemplate`, a template that already carries a strong instance profile, and something that launches from it ([ec2-005](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/ec2/ec2-005.yaml)).
- **Stronger variant, not in pathfinding.cloud:** the attacker puts a **different, stronger role** in the new version. Auto Scaling checks `iam:PassRole` only when someone creates or updates the group or starts a refresh. Later launches use the service's own role, even if the template has changed since. AWS says this could let a user pass a role without `iam:PassRole` ([AWS](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html)).
- **With `$Latest`,** `CreateLaunchTemplateVersion` alone should be enough, because no default has to change (reasoning).
- **Proof:** the group's launch template version setting, the caller's policy, and an instance profile whose role trusts EC2.
- **Trap:** it affects **new** instances only, and a group pinned to a numbered version is not affected ([ec2-005](https://github.com/DataDog/pathfinding.cloud/blob/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/ec2/ec2-005.yaml)).
- **Close:** pin groups to a numbered version, enforce that with the `autoscaling:LaunchTemplateVersionSpecified` condition, and limit who can create template versions ([AWS](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html)).
- **Also not covered:** launch configurations, `CreateAutoScalingGroup`, `UpdateAutoScalingGroup` and `StartInstanceRefresh`.
- **New in 2026:** `instant` fleets accept overrides for `IamInstanceProfile`, `KeyName` and `MetadataOptions` ([EC2 history, 2026-07-09](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)).
- **pathfinding.cloud:** `ec2-005` for the existing-role case only. **State:** PROVEN for future instances in that case. For the new-role variant AWS writes "could potentially", so use DEPENDS until it is tested in a lab account (reasoning).

### IN-13 Replaced instance profile

- **What it does:** swaps the role on a running or stopped instance ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html)). It is not an entry. It makes an instance the attacker already controls more powerful (reasoning).
- **Needs:** `ec2:AssociateIamInstanceProfile` or `ec2:ReplaceIamInstanceProfileAssociation`, and `iam:PassRole` for the new role ([HackTricks Cloud](https://github.com/HackTricks-wiki/hacktricks-cloud/blob/master/src/pentesting-cloud/aws-security/aws-privilege-escalation/aws-ec2-privesc/README.md)). A profile holds one role ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)).
- **Detect:** `ReplaceIamInstanceProfileAssociation` events. **Close:** limit which roles can be passed.
- **Seen in real attacks:** [Permiso on LUCR-3](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud).
- **pathfinding.cloud:** not covered. **State:** PROVEN.

### IN-14 Copy the disk: snapshots, volumes and clones

This reads the disk. It does not give running memory or metadata credentials ([Unit 42](https://unit42.paloaltonetworks.com/cloud-lateral-movement-techniques/)).

| Route | Needs | What blocks it |
|---|---|---|
| Snapshot, then a new volume | `CreateSnapshot`, `CreateVolume`, `AttachVolume` ([T1578.001](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1578.001.html)) | Explicit Deny, or a key the caller cannot use |
| Share a snapshot | `ModifySnapshotAttribute`. Only unencrypted snapshots can be public ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)) | [Block public access](https://docs.aws.amazon.com/ebs/latest/userguide/block-public-access-snapshots.html) stops public sharing, **not** private sharing |
| Read blocks directly | `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock` | A Deny on `CopySnapshot` or `CreateVolume` is **not** enough ([AWS warning](https://docs.aws.amazon.com/ebs/latest/userguide/ebsapi-permissions.html)) |
| Share a volume for copying (2026) | A Resource Access Manager share with the copy permission. The other account copies it in the same Availability Zone ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/share-volume.html)) | Volumes under the default AWS managed key cannot be shared |

- **New in 2026:** a customer key can be associated with a snapshot that uses the AWS managed key, which makes it shareable. The proof is `AssociatedKmsKeys` in `describe-snapshots` ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/associated-kms-keys.html)). A rule that says "default key, so it cannot be shared" is now wrong unless it also checks who can associate a key (reasoning).
- **Detect:** `CreateSnapshot` and `AttachVolume` events ([T1578.001](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1578.001.html)). **Close:** deny the `ebs:` read actions as well as the copy actions, and use customer keys.
- **Seen in real attacks:** [Unit 42 2024](https://unit42.paloaltonetworks.com/cloud-lateral-movement-techniques/), [Rapid7 2025](https://www.rapid7.com/blog/post/tr-crimson-collective-a-new-threat-group-observed-operating-in-the-cloud/).
- **pathfinding.cloud:** none of these is covered. **State:** PROVEN for the read, DEPENDS for what the disk holds.

### IN-15 Replaced root volume

- **What it does:** swaps the root disk without a stop, with an automatic reboot. The instance keeps its addresses and its IAM profile ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/replace-root.html)). An attacker who chooses the new disk therefore runs code with the old role (reasoning).
- **Needs:** `ec2:CreateReplaceRootVolumeTask`. The source can be the instance's own snapshot, an image, or an existing prepared volume (since [2026-07-09](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)).
- **Why it matters for a scanner:** a rule that looks for stop and start permissions misses it (reasoning).
- **Close:** deny `CreateReplaceRootVolumeTask` to anyone who does not patch servers (reasoning).
- **pathfinding.cloud:** not covered. No public incident found. **State:** PROVEN.

### IN-16 Machine image (AMI) routes

- **Taking a copy:** sharing an image exposes its disk ([Stratus technique](https://github.com/DataDog/stratus-red-team/blob/main/docs/attack-techniques/AWS/aws.exfiltration.ec2-share-ami.md)). Attackers created images in the 2023 SugarCRM cases ([Unit 42](https://unit42.paloaltonetworks.com/sugarcrm-cloud-incident-black-hat/)).
- **Planting one:** a poisoned build pipeline (`imagebuilder-001`), or a lookup by name, without naming the owner, that picks a stranger's image. Datadog estimated in 2025 that 1% of organisations using AWS were open to this ([whoAMI](https://securitylabs.datadoghq.com/articles/whoami-a-cloud-image-name-confusion-attack/)).
- **Close:** Allowed AMIs limits which images can be discovered and used ([EC2 history, 2024-12-01](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/DocumentHistory.html)).
- **pathfinding.cloud:** only `imagebuilder-001`. **State:** DEPENDS on who launches from the image.

### IN-17 GetPasswordData (Windows)

- **Needs:** `ec2:GetPasswordData` **and the private key file**. The password comes back encrypted with the launch key pair ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetPasswordData.html)).
- **Trap:** the permission alone proves nothing. It is a near miss unless the private key is also readable (reasoning).
- **pathfinding.cloud:** not covered. No public incident found. **State:** DEPENDS on the private key.

### IN-18 A new instance with a chosen role

- **Needs:** `iam:PassRole` on the role plus `RunInstances` (`ec2-001`) or `RequestSpotInstances` (`ec2-003`). The role must trust EC2 ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)), and it must sit in an instance profile ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)).
- **Not covered:** `CreateFleet` as the launcher, `RequestSpotFleet`, and `AddRoleToInstanceProfile`.
- **State:** PROVEN.

### IN-19 Opening the network first

- **Needs:** `AuthorizeSecurityGroupIngress` or `ModifySecurityGroupRules`. This turns a blocked step into a reachable one (reasoning).
- **Detect:** those two events ([T1562.007](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1562.007.html)). **Seen in real attacks:** [Fortinet 2026](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach), [Unit 42 2023](https://unit42.paloaltonetworks.com/sugarcrm-cloud-incident-black-hat/).
- **pathfinding.cloud:** not covered. **State:** PROVEN as an enabling step.

### IN-20 Deployment tools and CI runners

- **Covered:** `codedeploy-001` (`codedeploy:CreateDeployment`).
- **Not covered:** a build server that itself runs on EC2. Fortinet's 2026 case ran through a Jenkins runner on EC2 ([Fortinet](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach)).
- **State:** DEPENDS on who can change the pipeline, which AWS configuration does not show.

### IN-21 From a container to the host's role

- **Needs:** code in a container, and a metadata service that answers it. With IMDSv2 the default hop limit is 1 ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)). An AMI marked for IMDSv2 sets the hop limit to 2 ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)), which lets a container through (reasoning).
- **Real proof of both sides:** in SCARLETEEL 2.0 the IMDSv2 attempt failed from a container behind hop limit 1, while containers with IMDSv1 gave up credentials ([Sysdig](https://www.sysdig.com/blog/scarleteel-2-0)).
- **Proof:** `HttpTokens` and `HttpPutResponseHopLimit`. **Stays unknown:** container network mode, and network policy inside the cluster.
- **pathfinding.cloud:** not covered.

---

## 2. Steps OUT of an EC2 instance

All of these start from "an attacker runs code on the instance", which is itself an assumption or a proven IN step.

Four rules apply to every step below:

1. An explicit Deny in any policy that applies overrides an Allow ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
2. With a permissions boundary, the effective rights are the intersection of both policies ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)).
3. Across accounts, both accounts must allow the request ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)).
4. Service control policies and resource control policies also apply ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)). If the scanner cannot read them, the state is DEPENDS, never PROVEN (reasoning).

A fifth rule for reads (reasoning): **a role that can read but not list still needs the name.** Treat the parameter name, secret name, snapshot ID or object key as the named unknown, unless the scan finds it somewhere the role can already read.

### OUT-1 Role credentials from the metadata service

- **Needs:** an instance profile and an enabled endpoint. For code on the host, both IMDS versions work (reasoning).
- **What can limit stolen credentials:** a policy comparing `aws:SourceVpc` with `aws:Ec2InstanceSourceVpc`, which only works when requests go through a VPC endpoint ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html)). It hinders use from outside, not use from the instance (reasoning).
- **Detect:** two GuardDuty findings, `InstanceCredentialExfiltration.OutsideAWS` and `.InsideAWS`, fire when instance credentials are used from an outside address or from another AWS account ([AWS](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)). By that definition, use from the instance itself does not trigger them (reasoning).
- **pathfinding.cloud:** assumed inside several paths, not covered as its own step. **State:** PROVEN once code runs.

### OUT-2 S3

- **Needs:** `s3:GetObject`, usually with `s3:ListBucket`, and no Deny in the bucket policy. Objects under a KMS key also need `kms:Decrypt` ([AWS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)).
- **Trap:** S3 Block Public Access does not matter here, because the role is not a public caller (reasoning).
- **Seen in real attacks:** [Capital One](https://regmedia.co.uk/2019/07/29/capital_one_paige_thompson.pdf), [UNC2903](https://cloud.google.com/blog/topics/threat-intelligence/cloud-metadata-abuse-unc2903), [SCARLETEEL](https://www.sysdig.com/blog/cloud-breach-terraform-data-theft).
- **Close:** limit the role to the bucket and prefix it needs.
- **pathfinding.cloud:** not covered as data access. **State:** PROVEN.

### OUT-3 Secrets Manager

- **Needs:** `secretsmanager:GetSecretValue`, plus the key.
- **Key rule:** the AWS managed key `aws/secretsmanager` can be used by users only through Secrets Manager, and its policy is fixed. When a secret uses it, `DescribeSecret` returns no key identifier ([AWS](https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html)). With a customer key the caller needs `kms:Decrypt` as well. Cross-account reads need a customer key ([AWS](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_examples_cross.html)).
- **Seen in real attacks:** [Fortinet 2026](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach), [Permiso](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud).
- **pathfinding.cloud:** not covered. **State:** PROVEN.

### OUT-4 Parameter Store

- **Four separate actions can return a value:** `GetParameter`, `GetParameters`, `GetParameterHistory` and `GetParametersByPath`. Denying one does not stop the others. `GetParametersByPath` is checked against the requested path, not the parameters it returns, so a Deny on a single parameter does not stop a query on its parent path ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-retrieval-authorization.html)).
- **Decryption:** a `SecureString` needs `kms:Decrypt` on its key. The default key `aws/ssm` "grants `Decrypt` permission to all IAM principals in the AWS account" ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-restrict-decryption.html)). To stop that, "the IAM policies must explicitly deny access to the default key" ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-setting-up.html)). So a missing `kms:Decrypt` in the role's policy is **not** a blocker for the default key.
- **How serious the AWS managed policies are:**

| Managed policy | Reads parameters? | Judgement |
|---|---|---|
| [`AmazonSSMManagedInstanceCore`](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMManagedInstanceCore.html) | `GetParameter` and `GetParameters` on `*` | Reads any parameter **whose name is known**. It has no listing action. High, not critical, until a name is found (reasoning). |
| [`AmazonEC2RoleforSSM`](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonEC2RoleforSSM.html) (being deprecated) | `GetParameters` on `*` | Worse: it also has `s3:GetObject`, `s3:PutObject` and `s3:ListBucket` on `*`. |
| [`AmazonSSMManagedEC2InstanceDefaultPolicy`](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonSSMManagedEC2InstanceDefaultPolicy.html) | No | The cleaner choice, used through Default Host Management. |

- **How to report it (reasoning):** DEPENDS on the parameter's name. It becomes PROVEN when the scan finds that name somewhere the role can read. The first place to look is the instance's own user data, which the metadata service returns ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html)).
- **Close:** use a customer managed key for sensitive parameters, as AWS advises ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-restrict-decryption.html)). When denying, match all four actions with `ssm:GetParameter*` ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-retrieval-authorization.html)). Replace the managed policy with a smaller one.
- **pathfinding.cloud:** not covered. **State:** DEPENDS on the name, or PROVEN once the name is found.

### OUT-5 KMS keys

- **Rule:** if the key policy lacks the statement that trusts the account, IAM policies that allow use of the key are ineffective ([AWS](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)). Grants count as well ([AWS](https://docs.aws.amazon.com/kms/latest/developerguide/policy-evaluation.html)).
- **Proof:** key policy, grants and the role's own policy. If the scanner cannot read the key policy, the state is DEPENDS (reasoning).
- **pathfinding.cloud:** `kms:Decrypt`, `kms:CreateGrant` and `kms:PutKeyPolicy` are not covered. **State:** a condition on other steps more than a step of its own (reasoning).

### OUT-6 RDS

| Route | Needs | Note |
|---|---|---|
| IAM login | `rds-db:connect` for the database's resource ID and user ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.IAMPolicy.html)), IAM login enabled, and a network path | Which users exist inside the database stays unknown. CloudTrail and CloudWatch do not log this login ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html)). |
| Snapshot | Create, share or restore a snapshot | Encrypted snapshots cannot be public, and those under the default key cannot be shared ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ShareSnapshot.html)). |
| Password reset | `rds:ModifyDBInstance` | A password managed by Secrets Manager is not a full block: the same call can turn that management off and set a new password ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html)). |

- **Seen in real attacks:** password reset and snapshots in [SugarCRM 2023](https://unit42.paloaltonetworks.com/sugarcrm-cloud-incident-black-hat/) and [Crimson Collective 2025](https://www.rapid7.com/blog/post/tr-crimson-collective-a-new-threat-group-observed-operating-in-the-cloud/).
- **pathfinding.cloud:** none covered. **State:** IAM login DEPENDS on the database user; the other two are PROVEN.

### OUT-7 DynamoDB

- **Needs:** read actions such as `Scan`, or an export with `ExportTableToPointInTime`; Datadog treats both as excessive access when granted on `*` ([Datadog 2024](https://www.datadoghq.com/state-of-cloud-security-2024/)). Tables can also carry resource policies, including cross-account ones ([AWS](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/access-control-resource-based.html)).
- **pathfinding.cloud:** not covered. **State:** PROVEN.

### OUT-8 Other machines' disks

Same routes and blockers as IN-14, used from the instance role. **pathfinding.cloud:** not covered.

### OUT-9 Lambda

- **Read code and settings:** `lambda:GetFunction` returns the environment settings and a code download link valid for 10 minutes ([AWS](https://docs.aws.amazon.com/lambda/latest/api/API_GetFunction.html)). The default encryption key needs no extra KMS permission ([AWS](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars-encryption.html)). **Not covered** in pathfinding.cloud.
- **Take over the function's role:** `lambda:UpdateFunctionCode`, covered by `lambda-003`, `lambda-004` and `lambda-005` ([files](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws/lambda)). No `iam:PassRole` is needed, because the role is already attached.
- **Seen in real attacks:** reading in [SCARLETEEL](https://www.sysdig.com/blog/cloud-breach-terraform-data-theft), code change in [Sysdig 2026](https://www.sysdig.com/blog/ai-assisted-cloud-intrusion-achieves-admin-access-in-8-minutes).

### OUT-10 ECR

- **Needs:** `ecr:GetAuthorizationToken` from an IAM policy. For the rest, within one account, either the IAM policy or the repository policy is enough ([AWS](https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-policies.html)).
- **Two uses:** pull images to look for secrets, or push an image that something else will run (reasoning).
- **pathfinding.cloud:** `ecr:PutImage` is not covered. **State:** pull PROVEN; push DEPENDS on who deploys it.

### OUT-11 ECS

- **One container can mean every role on the host.** AWS states that for EC2 container instances "there is no task isolation and containers can potentially access credentials for other tasks on the same container instance". They can also reach the container instance role ([AWS](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)).
- **Model it as:** a compromised task on an EC2 host leads to the roles of all tasks placed on that host, plus the [container instance role](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/security-iam-roles.html) (reasoning).
- **Proof:** which tasks run on which container instance, and their task roles. **Stays unknown:** whether the container can be escaped, and the agent setting `ECS_AWSVPC_BLOCK_IMDS`, which stops `awsvpc` tasks from reading the instance role ([AWS](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)).
- **Close:** run strict-isolation workloads on Fargate, as AWS advises ([AWS](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html)).
- **pathfinding.cloud:** `ecs-001` to `ecs-009`. `ecs-006` is `ExecuteCommand`; `ecs-007` needs code on an instance plus `iam:PassRole`. Shared-host access is not covered. **State:** DEPENDS ("potentially" is AWS's own word).

### OUT-12 EKS

- **Node role to cluster:** an access entry links an IAM identity to Kubernetes rights ([AWS](https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html)). The node policy also covers the Pod Identity agent's credential call ([AWS](https://docs.aws.amazon.com/eks/latest/userguide/create-node-role.html)).
- **Proof:** access entries and their policies. **Stays unknown:** Kubernetes role bindings and the older `aws-auth` map.
- **How common:** 13% of EKS clusters have a dangerous node role ([Datadog 2025](https://www.datadoghq.com/state-of-cloud-security-2025/)). **Seen in real attacks:** [Hugging Face 2026](https://huggingface.co/blog/agent-intrusion-technical-timeline).
- **pathfinding.cloud:** no `eks:` action appears in any of the 93 files. **State:** DEPENDS on rights inside the cluster.

### OUT-13 CloudFormation

- **Trap:** once a stack has a service role, anyone who can operate on the stack uses that role, **with or without** `iam:PassRole` ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/using-iam-servicerole.html)).
- **Close:** give stack service roles only what the stack needs, and limit who can update the stack.
- **pathfinding.cloud:** `cloudformation-001` to `005`; `002` and `005` are the ones without PassRole. **State:** PROVEN.

### OUT-14 Assume another role

- **Same account:** either the caller's policy allows it and the role trusts the account, **or** the role's trust policy names the caller directly, with no caller policy needed. **Another account:** both sides are needed ([AWS](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)).
- **Trap:** conditions in the trust policy, such as MFA ([AWS](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)), can turn this into a near miss.
- **pathfinding.cloud:** `sts-001`. **State:** PROVEN.

### OUT-15 Pass a role to new compute

- **Needs:** `iam:PassRole` on a role that trusts the service, plus the service's create action ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)). The condition `iam:PassedToService` can restrict it ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)).
- **Detect:** PassRole creates no CloudTrail event of its own. Look at the event that created or changed the receiving resource ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)).
- **pathfinding.cloud:** its strongest area, with 47 paths. **State:** PROVEN.

### OUT-16 Change IAM directly

- **pathfinding.cloud:** `iam-001` to `iam-021`. An instance role is a role session, so actions that raise rights on users or groups do not raise its own rights. It can still take over a user (reasoning; mapping in section 3).

### OUT-17 Other instances through AWS APIs

Same as IN-5 to IN-18, called with the instance role. Datadog's lateral movement rule looks for four permission sets: `SendSSHPublicKey`, `StartSession`, `SendCommand`, and the serial console set ([Datadog 2024](https://www.datadoghq.com/state-of-cloud-security-2024/)).

### OUT-18 Other machines over the network

- **Needs:** a network path. A security group can name another group as its source, which allows every instance in that group over private addresses ([AWS](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)).
- **State:** PROVEN as "reachable" only. A login or a flaw is still needed, exactly as in IN-1.
- **pathfinding.cloud:** not covered.

### OUT-19 Other accounts

- **Routes:** a role in the other account, a resource policy that names this account, or a shared snapshot, image or volume.
- **Needs:** both accounts allow it ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)).
- **Stays unknown:** the other account's side, unless it is scanned too. Label it DEPENDS.
- **pathfinding.cloud:** only `sts-001`.

### OUT-20 Credentials left on the machine

- **What it is:** access keys in files, environment variables, user data or backups. This is one of the most common real steps: [SugarCRM 2023](https://unit42.paloaltonetworks.com/sugarcrm-cloud-incident-black-hat/), [ONUS 2021](https://cystack.net/research/the-attack-on-onus-a-real-life-case-of-the-log4shell-vulnerability), [Sygnia 2026](https://www.sygnia.co/blog/inside-an-ai-assisted-cloud-attack/). CrowdStrike saw unsecured credentials in 51% of 186 cloud cases ([talk, 2024](https://fwdcloudsec.org/assets/presentations/2024/europe/sebastian-walla-cloud-conscious-tactics-techniques-and-procedures-an-overview.pdf)).
- **Proof:** only for user data and launch templates, which AWS APIs return. Files on disk stay unknown.
- **pathfinding.cloud:** not covered. **State:** PROVEN for user data, DEPENDS for the disk.

---

## 3. Mapping to pathfinding.cloud

93 AWS paths: 47 new PassRole, 24 existing PassRole, 14 principal access, 8 self-escalation (counted from the [data folder](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws)). The appendix lists all 93.

### Steps it covers

IDs are files in the [data folder](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws). The grouping is mine.

| Step | IDs |
|---|---|
| Into: Run Command, Session Manager | `ssm-002`, `ssm-001` |
| Into: Automation with PassRole | `ssm-003` |
| Into: Instance Connect | `ec2instanceconnect-003` |
| Into: user data, launch template | `ec2-002`, `ec2-005` |
| Into: new instance with a role | `ec2-001`, `ec2-003` |
| Into: deployment and image build | `codedeploy-001`, `imagebuilder-001` |
| Services that run on EC2 | `ecs-005`, `ecs-007`, `batch-003`, `emr-001`, `gamelift-001`, `datapipeline-001` |
| Out: assume a role | `sts-001` |
| Out: pass a role, change IAM, change compute | all `iam-*`, `lambda-*`, `cloudformation-*`, `ecs-*` and the other service groups |

### What an EC2 role can use (reasoning)

- **Can use** every service path whose permissions it holds.
- **Can use on roles:** `iam-001`, `005`, `009`, `012`, `014`, `016`, `017`, `019`, `020`, `021`.
- **Can use to take over a user:** `iam-002`, `003`, `004`, `006`, `015`, `018`.
- **Gains nothing for itself:** `iam-007`, `008`, `010`, `011`, `013`. These raise a user's or group's rights, and the caller is a role session. They still matter if that user is already controlled.

### What is missing

I searched all 93 files in the [data folder](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws) for each action below. Unless a row says otherwise, none appears in any file.

| Gap | Missing actions | Where to get it |
|---|---|---|
| **Data access** | `secretsmanager:GetSecretValue`, `kms:Decrypt`, `dynamodb:GetItem`. `s3:GetObject` is a listed permission only in `omics-001` and `braket-001`. `ssm:GetParameter` is mentioned but never listed. | [Datadog's rule list](https://www.datadoghq.com/state-of-cloud-security-2024/), [Stratus](https://github.com/DataDog/stratus-red-team/tree/main/docs/attack-techniques/AWS) |
| **Databases** | `rds-db:connect`, `ModifyDBInstance`, `RestoreDBInstanceFromDBSnapshot` | [AWS on IAM login](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.IAMPolicy.html), [Unit 42](https://unit42.paloaltonetworks.com/sugarcrm-cloud-incident-black-hat/), [Rapid7](https://www.rapid7.com/blog/post/tr-crimson-collective-a-new-threat-group-observed-operating-in-the-cloud/) |
| **Disks** | `CreateSnapshot`, `ModifySnapshotAttribute`, `CreateVolume`, `AttachVolume`, `GetSnapshotBlock`, `ListSnapshotBlocks`, `CreateReplaceRootVolumeTask`, `ModifyImageAttribute` | [Stratus](https://github.com/DataDog/stratus-red-team/tree/main/docs/attack-techniques/AWS), AWS documentation |
| **Instance entry** | `OpenTunnel`, `CreateInstanceConnectEndpoint`, `SendSerialConsoleSSHPublicKey`, `EnableSerialConsoleAccess`, `GetPasswordData`, `ModifyInstanceMetadataOptions`, `CreateAssociation`, `UpdateAssociation` | [Permiso](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud), [Unit 42](https://unit42.paloaltonetworks.com/cloud-lateral-movement-techniques/), HackTricks as leads |
| **Instance profile** | `AssociateIamInstanceProfile`, `ReplaceIamInstanceProfileAssociation`, `AddRoleToInstanceProfile` | [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html) |
| **Launch template with a new role** | The variant where the template gets a stronger role than it had, without `iam:PassRole` | [AWS](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html) |
| **Auto Scaling and fleets** | `CreateLaunchConfiguration`, `CreateAutoScalingGroup`, `UpdateAutoScalingGroup`, `StartInstanceRefresh`, `RequestSpotFleet`. `CreateFleet` appears only as a GameLift action | [AWS](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-launch-template-permissions.html) |
| **Network** | `AuthorizeSecurityGroupIngress`, plus all reachability | [AWS catalogue](https://aws-samples.github.io/threat-technique-catalog-for-aws/Techniques/T1562.007.html), own network model |
| **Resource policies** | `PutBucketPolicy`, `PutKeyPolicy`, `PutResourcePolicy`, `CreateGrant` | [Hacking the Cloud](https://github.com/Hacking-the-Cloud/hackingthe.cloud/tree/main/content/aws/exploitation) |
| **Containers** | every `eks:` action, access entries, `ecr:PutImage`, other tasks' roles on the same ECS host | [AWS on ECS](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html), [Hugging Face timeline](https://huggingface.co/blog/agent-intrusion-technical-timeline) |
| **IAM details** | `SetDefaultPolicyVersion`, `DeleteRolePermissionsBoundary`, `DeleteUserPermissionsBoundary`, `AssumeRoot`, `GetSessionToken` | [Prowler](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/services/iam/lib/privilege_escalation.py) |
| **Reading secrets in settings** | `DescribeInstanceAttribute`, `GetLaunchTemplateData`, `GetConsoleOutput` | [Prowler's EC2 checks](https://github.com/prowler-cloud/prowler/tree/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/services/ec2) for secrets in user data and launch templates |

---

## 4. Where to gather the missing knowledge

| Source | What it adds | Structure | Last update seen | Licence |
|---|---|---|---|---|
| [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud) | IAM escalation with prerequisites | YAML with a schema | 2026-12-22 | Apache-2.0 |
| [Prowler](https://github.com/prowler-cloud/prowler) | Ready checks and graph queries | Python and openCypher | 2026-12-21 | Apache-2.0 |
| [Stratus Red Team](https://github.com/DataDog/stratus-red-team) | 47 AWS techniques, including the newest disk ones, linked to real cases | Markdown and Go | 2026-12-14 | Apache-2.0 |
| [AWS Threat Technique Catalog](https://aws-samples.github.io/threat-technique-catalog-for-aws/) | Only techniques AWS's incident team has seen, with event names | HTML page per technique | Entries to 2026-05-29 | MIT-0, plus a MITRE notice |
| [Datadog rule list](https://www.datadoghq.com/state-of-cloud-security-2024/) | Exact permission sets for "excessive data access" | Prose, easy to encode | 2024-10-21 | Not verified |
| [iam-dataset](https://github.com/iann0036/iam-dataset) | Which action each API call needs | JSON | 2026-12-24 | MIT |
| [Cloudsplaining](https://github.com/salesforce/cloudsplaining) | Lists of risky actions, data-leak actions included | Python data | 2026-12-15 | BSD-3 style |
| [Cartography](https://github.com/cartography-cncf/cartography) | A graph model of AWS, including exposure logic | Python and Cypher | 2026-12-24 | Apache-2.0 |
| [Pacu](https://github.com/RhinoSecurityLabs/pacu) | Which calls attackers' tools make | Python modules | 2026-11-19 | BSD-3 style |
| [CloudFox](https://github.com/BishopFox/cloudfox) | What to look for from an attacker's seat | Go | 2026-11-02 | MIT |
| [CloudGoat](https://github.com/RhinoSecurityLabs/cloudgoat) | Practice scenarios, useful as test cases | Terraform | 2026-11-19 | BSD-3-Clause |
| [IAM Vulnerable](https://github.com/BishopFox/iam-vulnerable) | Practice IAM paths | Terraform | 2025-09-11 | MIT |
| [Hacking the Cloud](https://github.com/Hacking-the-Cloud/hackingthe.cloud) | Clear write-ups of metadata, SSM and user data abuse | Markdown | 2026-12-08 | **CC BY-NC-SA 4.0**: non-commercial, share-alike |
| [HackTricks Cloud](https://github.com/HackTricks-wiki/hacktricks-cloud) | The widest list, including rare SSM and EC2 routes | Markdown | 2026-12-22 | **CC BY-NC 4.0**: non-commercial. Stated on the [project site](https://hacktricks.wiki/en/welcome/hacktricks-values-and-faq.html); the repository has no licence file |
| [MITRE ATT&CK](https://attack.mitre.org/) | Shared names for techniques, already used by Stratus and the AWS catalogue | Technique pages and data | Not checked | Free for research, development and commercial use [if MITRE's notice is kept](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) |
| [CISA known-exploited list](https://www.cisa.gov/known-exploited-vulnerabilities) | Which flaws are really used in attacks | List of CVE entries | Not checked | Not verified |
| [Customer incident list](https://github.com/ramimac/aws-customer-security-incidents) | Index of public AWS incidents | Markdown tables | 2026-12-23 | **GPL-3.0** |
| [AWSHound](https://github.com/AWSHound/AWSHound) | A careful policy evaluator with 156 edge kinds | Code and edge list | 2026-08-18 | Apache-2.0 |
| [Cleave](https://github.com/Piyush-4007/Cleave) | Honest handling of a foothold | Python | Not verified | MIT |

**How to reuse safely (reasoning, not legal advice)**

- Copy rules and data, with attribution, from the Apache, MIT and BSD sources.
- From Hacking the Cloud, HackTricks and the incident list, take only facts, write your own text, and link to the page.
- Some HackTricks pages come from an automated research log where techniques are marked as taken from documentation without a live test ([folder](https://github.com/HackTricks-wiki/hacktricks-cloud/tree/master/autonomous_research)). Confirm each in AWS documentation first.

**What the AWS catalogue tells you by its silence.** None of its 82 pages mentions Secrets Manager reads, `GetParameter`, `GetPasswordData`, the serial console, instance profile changes, `OpenTunnel`, root volume replacement or `GetSnapshotBlock` ([catalogue](https://aws-samples.github.io/threat-technique-catalog-for-aws/)). That does not mean they are unused: Permiso and Unit 42 saw some of them in real attacks (section 1).

**Prowler is useful, but copy its logic with care**

- `ec2_instance_internet_facing_with_instance_profile` fails on a public address plus a profile. It does not look at security groups or routes ([code](https://github.com/prowler-cloud/prowler/tree/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/services/ec2/ec2_instance_internet_facing_with_instance_profile)).
- The graph query for exposed EC2 with S3 access does not filter on Allow or Deny, and it misses policies written as `*` or `s3:*` ([code, lines 10–66](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/queries/aws.py#L10-L66)).
- Its escalation library states that conditions, organisation policies and multi-step chains are not handled yet ([code](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/services/iam/lib/privilege_escalation.py)).

---

## 5. Real incidents and what they say about priorities

### Incidents that started at or passed through EC2

| When | Chain | Source |
|---|---|---|
| 2018 (told 2019) | **Imperva:** reachable internal instance, AWS key on it, database snapshot | [Imperva](https://web.archive.org/web/20210620143023/https://www.imperva.com/blog/ceoblog/) |
| Mar–Apr 2019 | **Capital One:** misconfigured firewall server, role credentials, bucket list, data copy. The complaint never says "SSRF"; AWS said it believed SSRF was used | [Complaint copy](https://regmedia.co.uk/2019/07/29/capital_one_paige_thompson.pdf), [AWS letter](https://www.wyden.senate.gov/imo/media/doc/081319%20Amazon%20Letter%20to%20Sen%20Wyden%20RE%20Consumer%20Data.pdf) |
| Jun 2021 | **UNC2903:** SSRF in Adminer, IMDSv1, role credentials, S3 | [Google/Mandiant](https://cloud.google.com/blog/topics/threat-intelligence/cloud-metadata-abuse-unc2903) |
| Dec 2021 | **ONUS:** Log4Shell, AWS keys in a file, S3 full access, deletion and ransom. EC2 not stated | [CyStack](https://cystack.net/research/the-attack-on-onus-a-real-life-case-of-the-log4shell-vulnerability) |
| Feb 2023 | **SCARLETEEL:** container, IMDSv1, node role, Lambda code, S3, keys in Terraform state | [Sysdig](https://www.sysdig.com/blog/cloud-breach-terraform-data-theft) |
| 2023 | **SugarCRM cases:** application flaw, long-term keys on disk, RDS snapshots and password reset, new firewall rules | [Unit 42](https://unit42.paloaltonetworks.com/sugarcrm-cloud-incident-black-hat/) |
| 2023 | **LUCR-3 / Scattered Spider:** stolen identities, then profile replacement, serial console and secrets | [Permiso](https://permiso.io/blog/lucr-3-scattered-spider-getting-saas-y-in-the-cloud), [CISA](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a) |
| Mar 2025 | **SSRF campaign** against sites on EC2 with IMDSv1 | [F5 Labs](https://www.f5.com/labs/articles/campaign-targets-amazon-ec2-instance-metadata-via-ssrf) |
| May 2026 | **CI runner:** Jenkins on EC2, instance role, new admin user, database network opened, secrets, warehouse. No definitive proof of how it began | [Fortinet](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach) |
| Jun 2026 | **AI-assisted attack:** web flaw gave a key; secrets from many stores; reverse shells on EC2 | [Sygnia](https://www.sygnia.co/blog/inside-an-ai-assisted-cloud-attack/) |
| Jun 2026 | **Port 22 open to all:** brute force, then a miner; login never proven | [Darktrace](https://www.darktrace.com/blog/when-ai-infrastructure-becomes-part-of-the-attack-surface) |
| Jul 2026 | **Hugging Face:** worker pod, node role through IMDSv2, cluster credentials, host root, source control | [Hugging Face](https://huggingface.co/blog/agent-intrusion-technical-timeline) |

### Real near misses, useful as test cases

- **IMDSv2 stopped it:** the Pandoc SSRF attempt failed because IMDSv2 was enforced ([Wiz](https://www.wiz.io/blog/imds-anomaly-hunting-zero-day)).
- **Hop limit stopped it:** SCARLETEEL 2.0 ([Sysdig](https://www.sysdig.com/blog/scarleteel-2-0)).
- **Small role stopped it:** a stolen ECS task role allowed only `s3:*`, so launching instances was denied ([AWS CIRT](https://aws.amazon.com/blogs/security/two-real-life-examples-of-why-limiting-permissions-works-lessons-from-aws-cirt/)).
- **Read-only role limited it:** at Hugging Face "every mutating call was denied by the role's policy" ([Hugging Face](https://huggingface.co/blog/agent-intrusion-technical-timeline)).

### How AWS intrusions begin

| Data | Finding | Caution |
|---|---|---|
| [AWS, Nov 2025](https://aws.amazon.com/blogs/security/practical-steps-to-minimize-key-exposure-using-aws-security-services/) | Exposed long-term credentials "continue to be the top entry point" | No percentage given |
| [Expel, 2024 data](https://expel.com/wp-content/uploads/2025/01/Expel-Annual-Threat-Report-2025-013025.pdf) | Order: stolen credentials, server-side exploitation, SSRF. 86% of its cloud infrastructure incidents were in AWS | One vendor's customers |
| [CrowdStrike, 2021–2024](https://fwdcloudsec.org/assets/presentations/2024/europe/sebastian-walla-cloud-conscious-tactics-techniques-and-procedures-an-overview.pdf) | 186 cases: valid accounts 28%, exploited public application 16%, metadata service used in 18% | All clouds |
| [M-Trends 2025, 2024 data](https://services.google.com/fh/files/misc/m-trends-2025-en.pdf) | Phishing 39%, stolen credentials 35% | All clouds |
| [Google, second half of 2025](https://services.google.com/fh/files/misc/cloud_threat_horizons_report_h12026.pdf) | Software flaws 44.5%, weak or no credentials 27.2%, misconfiguration 21.0% | **Google Cloud, not AWS.** Software was only 2.9% [half a year earlier](https://services.google.com/fh/files/misc/cloud_threat_horizons_report_h22025.pdf) |

What instances look like today: IMDSv2 was enforced on 49% of EC2 instances in 2025, up from 32% the year before ([Datadog 2025](https://www.datadoghq.com/state-of-cloud-security-2025/)).

### Priorities (reasoning from the evidence above)

1. **First:** long-term keys that can reach EC2 or data; and a reachable application on an instance whose role reads data, with IMDSv1 or hop limit 2 making theft easier.
2. **Second:** `SendCommand` and `StartSession`; reads of S3, Secrets Manager and Parameter Store; RDS password reset and snapshots; snapshot copying; security group changes; EKS node role into the cluster.
3. **Real but rarer:** serial console, instance profile replacement.
4. **No public incident found in my search:** `GetPasswordData`, EBS direct APIs, root volume replacement, launch template versions, `OpenTunnel`, changed user data, associated snapshot keys, cross-account volume copies, CVE-2026-89049. Still report them when proven, but rank them lower.

---

## 6. The honest treatment of a foothold

### What existing tools do

| Tool | How it treats "reachable" |
|---|---|
| **Cleave** | Best model. "Reaching is not owning." A step that needs control, straight after one that only reaches, drops to Possible ([README](https://github.com/Piyush-4007/Cleave)). I confirmed this in its code, `backend/cleave/paths/search.py`. |
| **Prowler checks** | Say "exposed", never "compromised". The SSH check rates medium with no public address, high with one in a private subnet, critical in a public subnet ([code](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/prowler/providers/aws/services/ec2/lib/instance.py)). |
| **Prowler Attack Paths** | Joins exposure, role and bucket into one path without stating that a break-in is assumed ([code](https://github.com/prowler-cloud/prowler/blob/12cff743e8bf779d25098d0263caeccd5f9b6d5a/api/src/backend/api/attack_paths/queries/aws.py#L10-L66)). |
| **Security Hub exposure** | Likelihood times impact. "Impact alone doesn't generate an exposure finding" ([severity](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-findings-severity.html)). Ranks vulnerable software that is running above software that is not ([EC2 traits](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-ec2-instance.html)). |
| **Wiz** | Network analysis gives "potential exposures"; an outside scanner then connects to confirm the port ([Wiz](https://www.wiz.io/blog/wiz-enhances-dynamic-scanner-to-analyze-and-validate-external-exposure)). Confirmed still means reachable. |
| **AWSHound for BloodHound** | Does not model networking at all. It drops a Deny it cannot confirm and keeps an Allow it cannot disprove ([SpecterOps](https://specterops.io/blog/2026/08/19/awshound-opensource-aws-opengraph-collector/)). |

### What raises or lowers confidence

| Evidence | Effect | Why |
|---|---|---|
| Vulnerability finding on running, reachable software | Raises | Security Hub uses the same idea ([traits](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-ec2-instance.html)) |
| On the known-exploited list | Raises strongly | An entry needs "reliable evidence that the vulnerability has been actively exploited in the wild" ([CISA](https://www.cisa.gov/known-exploited-vulnerabilities)). It is evidence about the flaw, not about this server |
| Exploit prediction score (EPSS) | Raises a little; show the number | It estimates the next 30 days ([Security Hub](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-findings-severity.html)) |
| IMDSv1 allowed | Does **not** raise the chance of entry. It lowers what the attacker needs afterwards | SSRF alone becomes enough (IN-3) |
| Key-only SSH | Lowers | But AWS configuration cannot show it; it needs evidence from the host (reasoning) |
| Application behind a load balancer | Removes direct access to the instance's other ports. The application itself is still reachable | Security Hub counts instances behind load balancers as reachable ([traits](https://docs.aws.amazon.com/securityhub/latest/userguide/exposure-ec2-instance.html)) |
| Narrow source range, stopped instance, software not running | Lowers | Reasoning |

### Proposed labels

**For the starting point**

| Label | Use it when | Wording to show |
|---|---|---|
| **Control by permission** | An identity can run code there through AWS (IN-5, IN-6, IN-11) | "User X can run commands on this server." |
| **Reachable, known weakness** | Reachable, plus a vulnerability finding on software behind that port | "Reachable from the internet, and the software has a known flaw." Add "exploited in the wild" if listed. |
| **Reachable** | Only the network path is proven | "Reachable from the internet. We do not know if it can be broken into." |
| **Assumed compromise** | The user asks "what if this server is taken?" | "If an attacker runs code here, then…" |
| **Observed** | Detection data shows it, for example a GuardDuty finding | "This server's credentials were used from outside AWS." Never set this from configuration. Even GuardDuty says only that the instance "might be compromised" ([AWS](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html)). |

**For each hop:** PROVEN, DEPENDS on *a named unknown*, or BLOCKED by *a named blocker*.

**Three rules**

1. A path is only as certain as its weakest hop.
2. Show certainty and impact separately. Do not blend them into one score.
3. "Reachable" alone is a finding, not an attack path.

---

## 7. Eight worked examples

The resources are invented, so the evidence lines describe what a scan would need to find. The rules behind each hop are linked in sections 1 and 2.

### Example 1. A deploy user can read customer files (path, simple)

| Hop | State | Evidence | What breaks it |
|---|---|---|---|
| Start: attacker has the `deploy` user's access key | Assumed | An active long-term key exists | Delete the key; use temporary credentials |
| `deploy` runs a command on `i-app` | PROVEN | Policy allows `ssm:SendCommand` on the instance and document; instance is online in Systems Manager; no Deny or boundary | Limit documents and instances |
| Command reads the credentials of `app-role` | PROVEN | Instance profile set; metadata endpoint enabled | Remove the role if unused |
| `app-role` reads bucket `customer-exports` | PROVEN | `s3:ListBucket` and `s3:GetObject` allowed; no Deny in the bucket policy; no customer KMS key | Limit the role to the prefix it needs |

Label: **Control by permission**. pathfinding.cloud: `ssm-002` covers hop 2; the S3 read is not covered.

### Example 2. A web server exposes a database password (path with an assumed start)

| Hop | State | Evidence | What breaks it |
|---|---|---|---|
| Internet reaches port 443 on `i-web` | PROVEN, reachable only | Public address, route to an internet gateway, security group allows 443, no Block Public Access | Limit the source range if the site is not meant to be public |
| Attacker makes the application fetch an address of their choice | **DEPENDS** on a flaw | Nothing in AWS configuration shows this | Patch and filter outgoing requests |
| The request returns credentials of `web-role` | PROVEN if hop 2 holds | `HttpTokens = optional`, endpoint enabled, profile set | `HttpTokens = required` |
| `web-role` reads `/prod/db/password` | PROVEN | `AmazonSSMManagedInstanceCore` attached; the `SecureString` uses `aws/ssm`; no Deny; the scan found the parameter's name in the instance's own user data, which the metadata service also returns ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html)) | Customer managed key, and a smaller policy |

Label: **Reachable**. If the app's software has a known flaw, use **Reachable, known weakness**. Without the parameter's name, hop 4 would be DEPENDS. pathfinding.cloud: not covered.

### Example 3. SSH open to the world, but no way in (near miss: missing route)

| Hop | State | Evidence |
|---|---|---|
| Internet reaches port 22 on `i-batch` | **BLOCKED** by routing | The security group allows 22 from `0.0.0.0/0` and the instance has an Elastic IP. The subnet's route table has only the local route and a NAT gateway, so it is a [private subnet](https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html). |

- **What would make it real:** a route to the internet gateway, a load balancer in front, or peering from an exposed network.
- **Report it as:** a hygiene finding on the security group, not a path.
- **Common mistake:** reading the VPC's main route table when the subnet has its own.

### Example 4. A readable secret with an unusable key (near miss: encryption)

| Hop | State | Evidence |
|---|---|---|
| `report-role` calls `GetSecretValue` on `payroll-db` | Allowed | The role allows it on `*` |
| Decryption with the secret's key | **BLOCKED** by the key policy | `DescribeSecret` shows a customer key. Its policy names only `payroll-role` and has no account statement, so the role's own `kms:Decrypt` on `*` [has no effect](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html). No grant exists. |

- **What would make it real:** the account statement in the key policy, a grant, or a secret that uses `aws/secretsmanager`.
- **If the scanner cannot read the key policy:** the state is DEPENDS, not BLOCKED.

### Example 5. PassRole on paper (near miss: permissions boundary, with a twist)

| Hop | State | Evidence |
|---|---|---|
| `dev-role` passes `admin-role` to a new Lambda function | **BLOCKED** by the boundary | The role's policy allows `iam:PassRole` and `lambda:*`. Its boundary allows only `lambda:*`, `s3:*` and `logs:*`. Effective rights are [the intersection](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html), so PassRole is out. |
| `dev-role` changes the code of an **existing** function that already has a strong role | **PROVEN**, a different path | `lambda:UpdateFunctionCode` is inside both policies and needs no PassRole (`lambda-004`). The function's own role is not limited by the boundary on `dev-role` (reasoning) |

- **Lesson:** a blocker closes one path, not the goal. Test every route to the same target separately.
- SpecterOps uses the same boundary case: "The permission is on paper. The path is not there." ([SpecterOps](https://specterops.io/blog/2026/08/19/awshound-opensource-aws-opengraph-collector/))

### Example 6. A Deny that does not help (path that looks blocked)

| Hop | State | Evidence | What breaks it |
|---|---|---|---|
| Start: code on `i-backup` | Assumed | — | — |
| Reads the credentials of `backup-role` | PROVEN | Profile set, endpoint enabled | — |
| Reads a snapshot of the finance server's disk | PROVEN | The policy denies `CopySnapshot` and `CreateVolume` but allows `ec2:DescribeSnapshots`, `ebs:ListSnapshotBlocks` and `ebs:GetSnapshotBlock`. AWS [warns](https://docs.aws.amazon.com/ebs/latest/userguide/ebsapi-permissions.html) that this still gives access. The role can use the snapshot's key. | Deny the `ebs:` read actions, or restrict the key |
| Finds passwords on that disk | **DEPENDS** on the disk's contents | Configuration cannot show it | Keep secrets off disks |

Label: **Assumed compromise**. pathfinding.cloud: not covered.

### Example 7. A container that cannot reach the role (near miss: hop limit)

| Hop | State | Evidence |
|---|---|---|
| Code runs in a container on `i-node` | Assumed | — |
| The container asks the metadata service for the node role | **BLOCKED** by the hop limit | `HttpTokens = required` and `HttpPutResponseHopLimit = 1` ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)). A real attack failed for this reason ([Sysdig](https://www.sysdig.com/blog/scarleteel-2-0)). |

- **What would make it real:** hop limit 2, IMDSv1 allowed, a container sharing the host's network (not verified), or an escape to the host.
- **Unknown to list:** the container's network mode, which EC2 configuration does not show.

### Example 8. From a build server to the data warehouse (long path)

Modelled on [Fortinet's May 2026 case](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach).

| Hop | State | Evidence | What breaks it |
|---|---|---|---|
| Start: code runs in a build job on `i-ci` | Assumed | Who can change a pipeline is not in AWS configuration | Short-lived, isolated runners |
| Job reads the credentials of `ci-role` | PROVEN | Profile set, endpoint enabled. IMDSv2 does not stop local code | Give the runner no standing role |
| `ci-role` creates an admin user | PROVEN | `iam:CreateUser`, `iam:AttachUserPolicy` and `iam:CreateAccessKey` on `*`; no boundary or Deny | Remove IAM rights; add a boundary |
| New admin opens the warehouse to the internet | PROVEN | Admin includes `ModifyCluster` and `AuthorizeSecurityGroupIngress`; the subnet has a route to an internet gateway | Organisation policy; Block Public Access |
| Admin reads the warehouse password | PROVEN | `GetSecretValue`; the key policy trusts the account | Customer key limited to the application |
| Reads the tables | **DEPENDS** on the database user's rights | Rights inside the database are not in AWS configuration | Least privilege in the database |

- **Best single fix:** remove the IAM rights from `ci-role`. That breaks every later hop.
- **Detect:** `CreateUser` or `CreateAccessKey` called by an instance role, and role credentials used from outside AWS. The role was used from external addresses in the real case ([Fortinet](https://www.fortinet.com/blog/threat-research/from-ci-cd-to-cloud-data-how-shai-hulud-persistence-leads-to-redshift-breach)).
- pathfinding.cloud covers only the IAM hop; the closest entry is `iam-015` (`AttachUserPolicy` with `CreateAccessKey`).

---

## 8. What I could not verify

- The Justice Department's own copy of the Capital One complaint blocks automated access. I used The Register's copy.
- AWS's 66% and 13% entry-point figures from a [2024 conference talk](https://www.youtube.com/watch?v=VNlXYrJ677k): captions were blocked.
- Expel's exact percentages appear only inside a chart image.
- Wiz's product documentation is behind a login, so I used its public blog.
- Quadrant's incident page loaded, but I could not extract the relevant text. I did not open the CrowdStrike PHP-to-SSM and Lacework Grafana cases.
- HackTricks' rarer Systems Manager and EC2 routes were not checked one by one against AWS documentation.
- **Session Manager documents:** whether a policy that names only the port-forwarding document also blocks an ordinary shell session. AWS's page on this returned an error, and its [example policies](https://docs.aws.amazon.com/systems-manager/latest/userguide/getting-started-restrict-access-quickstart.html) do not settle it. Until checked, treat port-forward-only users as DEPENDS, not BLOCKED.
- **Default Parameter Store key and permissions boundaries:** whether a boundary that omits `kms:Decrypt`, without an explicit Deny, stops decryption under `aws/ssm`.
- The licence terms of the CISA list, the EPSS data and Datadog's articles.
- The announcement page for cross-account volume copies: I read the documentation page, not the announcement.
- Which of the read events above are written to CloudTrail by default.
- LexisNexis (2026): the breach is confirmed, but the route through React2Shell and 53 secrets is only the attacker's claim ([The Register](https://www.theregister.com/security/2026/03/04/lexisnexis-legal-professional-confirms-data-breach/4305422)).

---

## Appendix. All 93 AWS paths in pathfinding.cloud

IDs, names and categories come from the [data folder](https://github.com/DataDog/pathfinding.cloud/tree/f1155e64c81dda60a3f5f3c0aac1e41633a30cd6/data/paths/aws). The last two columns are my own classification (reasoning).

| ID | Permissions | Category | Relation to EC2 | Usable by an EC2 role? |
|---|---|---|---|---|
| `apprunner-001` | iam:PassRole + apprunner:CreateService | new PassRole | Out | Yes, with these permissions |
| `apprunner-002` | apprunner:UpdateService | existing PassRole | Out | Yes, with these permissions |
| `batch-001` | iam:PassRole + batch:RegisterJobDefinition + batch:SubmitJob | new PassRole | Out | Yes, with these permissions |
| `batch-002` | batch:SubmitJob | existing PassRole | Out | Yes, with these permissions |
| `batch-003` | iam:PassRole + batch:CreateComputeEnvironment + batch:CreateJobQueue + batch:RegisterJobDefinition + batch:SubmitJob | new PassRole | Runs on EC2 | Yes, with these permissions |
| `bedrock-001` | iam:PassRole + bedrock-agentcore:CreateCodeInterpreter + bedrock-agentcore:StartCodeInterpreterSession + bedrock-agentcore:InvokeCodeInterpreter | new PassRole | Out | Yes, with these permissions |
| `bedrock-002` | bedrock-agentcore:StartCodeInterpreterSession + bedrock-agentcore:InvokeCodeInterpreter | existing PassRole | Out | Yes, with these permissions |
| `bedrock-003` | iam:PassRole + bedrock-agentcore:CreateAgentRuntime + bedrock-agentcore:CreateAgentRuntimeEndpoint + bedrock-agentcore:CreateWorkloadIdentity + bedrock-agentcore:InvokeAgentRuntimeCommand | new PassRole | Out | Yes, with these permissions |
| `bedrock-004` | bedrock-agentcore:InvokeAgentRuntimeCommand | existing PassRole | Out | Yes, with these permissions |
| `bedrock-005` | iam:PassRole + bedrock-agentcore:CreateHarness + bedrock-agentcore:CreateAgentRuntime + bedrock-agentcore:CreateAgentRuntimeEndpoint + bedrock-agentcore:CreateWorkloadIdentity + bedrock-agentcore:GetAgentRuntime + bedrock-agentcore:GetHarness + bedrock-agentcore:InvokeAgentRuntimeCommand | new PassRole | Out | Yes, with these permissions |
| `bedrock-006` | iam:PassRole + bedrock-agentcore:CreateBrowser + bedrock-agentcore:StartBrowserSession + bedrock-agentcore:ConnectBrowserAutomationStream | new PassRole | Out | Yes, with these permissions |
| `bedrock-007` | bedrock-agentcore:StartBrowserSession + bedrock-agentcore:ConnectBrowserAutomationStream | existing PassRole | Out | Yes, with these permissions |
| `bedrock-008` | bedrock-agentcore:InvokeAgentRuntimeCommandShell | existing PassRole | Out | Yes, with these permissions |
| `braket-001` | iam:PassRole + braket:CreateJob | new PassRole | Out | Yes, with these permissions |
| `cloudformation-001` | iam:PassRole + cloudformation:CreateStack | new PassRole | Out | Yes, with these permissions |
| `cloudformation-002` | cloudformation:UpdateStack | existing PassRole | Out | Yes, with these permissions |
| `cloudformation-003` | iam:PassRole + cloudformation:CreateStackSet + cloudformation:CreateStackInstances | new PassRole | Out | Yes, with these permissions |
| `cloudformation-004` | iam:PassRole + cloudformation:UpdateStackSet | new PassRole | Out | Yes, with these permissions |
| `cloudformation-005` | cloudformation:CreateChangeSet + cloudformation:ExecuteChangeSet | new PassRole | Out | Yes, with these permissions |
| `codebuild-001` | iam:PassRole + codebuild:CreateProject + codebuild:StartBuild | new PassRole | Out | Yes, with these permissions |
| `codebuild-002` | codebuild:StartBuild | existing PassRole | Out | Yes, with these permissions |
| `codebuild-003` | codebuild:StartBuildBatch | existing PassRole | Out | Yes, with these permissions |
| `codebuild-004` | iam:PassRole + codebuild:CreateProject + codebuild:StartBuildBatch | new PassRole | Out | Yes, with these permissions |
| `codedeploy-001` | codedeploy:CreateDeployment | existing PassRole | Into | Yes, with these permissions |
| `cognitoidentity-001` | iam:PassRole + cognito-identity:SetIdentityPoolRoles | new PassRole | Out | Yes, with these permissions |
| `datapipeline-001` | iam:PassRole + datapipeline:CreatePipeline + datapipeline:PutPipelineDefinition + datapipeline:ActivatePipeline | new PassRole | Runs on EC2 | Yes, with these permissions |
| `ec2-001` | iam:PassRole + ec2:RunInstances | new PassRole | Into | Yes, with these permissions |
| `ec2-002` | ec2:ModifyInstanceAttribute + ec2:StopInstances + ec2:StartInstances | existing PassRole | Into | Yes, with these permissions |
| `ec2-003` | iam:PassRole + ec2:RequestSpotInstances | new PassRole | Into | Yes, with these permissions |
| `ec2-005` | ec2:CreateLaunchTemplateVersion + ec2:ModifyLaunchTemplate | existing PassRole | Into | Yes, with these permissions |
| `ec2instanceconnect-003` | ec2-instance-connect:SendSSHPublicKey | existing PassRole | Into | Yes, with these permissions |
| `ecs-001` | iam:PassRole + ecs:CreateCluster + ecs:RegisterTaskDefinition + ecs:CreateService | new PassRole | Out | Yes, with these permissions |
| `ecs-002` | iam:PassRole + ecs:CreateCluster + ecs:RegisterTaskDefinition + ecs:RunTask | new PassRole | Out | Yes, with these permissions |
| `ecs-003` | iam:PassRole + ecs:RegisterTaskDefinition + ecs:CreateService | new PassRole | Out | Yes, with these permissions |
| `ecs-004` | iam:PassRole + ecs:RegisterTaskDefinition + ecs:RunTask | new PassRole | Out | Yes, with these permissions |
| `ecs-005` | iam:PassRole + ecs:RegisterTaskDefinition + ecs:StartTask | new PassRole | Runs on EC2 | Yes, with these permissions |
| `ecs-006` | ecs:ExecuteCommand + ecs:DescribeTasks | existing PassRole | Out | Yes, with these permissions |
| `ecs-007` | iam:PassRole + ecs:StartTask + ecs:RegisterContainerInstance | new PassRole | Runs on EC2 | Yes, with these permissions |
| `ecs-008` | iam:PassRole + ecs:RunTask | new PassRole | Out | Yes, with these permissions |
| `ecs-009` | iam:PassRole + ecs:StartTask | new PassRole | Out | Yes, with these permissions |
| `emr-001` | iam:PassRole + elasticmapreduce:RunJobFlow | new PassRole | Runs on EC2 | Yes, with these permissions |
| `emrserverless-001` | iam:PassRole + emr-serverless:CreateApplication + emr-serverless:StartJobRun | new PassRole | Out | Yes, with these permissions |
| `gamelift-001` | iam:PassRole + gamelift:CreateBuild + gamelift:CreateFleet | new PassRole | Runs on EC2 | Yes, with these permissions |
| `glue-001` | iam:PassRole + glue:CreateDevEndpoint | new PassRole | Out | Yes, with these permissions |
| `glue-002` | glue:UpdateDevEndpoint | existing PassRole | Out | Yes, with these permissions |
| `glue-003` | iam:PassRole + glue:CreateJob + glue:StartJobRun | new PassRole | Out | Yes, with these permissions |
| `glue-004` | iam:PassRole + glue:CreateJob + glue:CreateTrigger | new PassRole | Out | Yes, with these permissions |
| `glue-005` | iam:PassRole + glue:UpdateJob + glue:StartJobRun | new PassRole | Out | Yes, with these permissions |
| `glue-006` | iam:PassRole + glue:UpdateJob + glue:CreateTrigger | new PassRole | Out | Yes, with these permissions |
| `glue-007` | iam:PassRole + glue:CreateSession + glue:RunStatement | new PassRole | Out | Yes, with these permissions |
| `iam-001` | iam:CreatePolicyVersion | self-escalation | Out | Yes, with these permissions |
| `iam-002` | iam:CreateAccessKey | principal access | Out | Yes, takes over a user |
| `iam-003` | iam:CreateAccessKey + iam:DeleteAccessKey | principal access | Out | Yes, takes over a user |
| `iam-004` | iam:CreateLoginProfile | principal access | Out | Yes, takes over a user |
| `iam-005` | iam:PutRolePolicy | self-escalation | Out | Yes, with these permissions |
| `iam-006` | iam:UpdateLoginProfile | principal access | Out | Yes, takes over a user |
| `iam-007` | iam:PutUserPolicy | self-escalation | Out | No gain for itself: raises a user or group |
| `iam-008` | iam:AttachUserPolicy | self-escalation | Out | No gain for itself: raises a user or group |
| `iam-009` | iam:AttachRolePolicy | self-escalation | Out | Yes, with these permissions |
| `iam-010` | iam:AttachGroupPolicy | self-escalation | Out | No gain for itself: raises a user or group |
| `iam-011` | iam:PutGroupPolicy | self-escalation | Out | No gain for itself: raises a user or group |
| `iam-012` | iam:UpdateAssumeRolePolicy | principal access | Out | Yes, with these permissions |
| `iam-013` | iam:AddUserToGroup | self-escalation | Out | No gain for itself: raises a user or group |
| `iam-014` | iam:AttachRolePolicy + sts:AssumeRole | principal access | Out | Yes, with these permissions |
| `iam-015` | iam:AttachUserPolicy + iam:CreateAccessKey | principal access | Out | Yes, takes over a user |
| `iam-016` | iam:CreatePolicyVersion + sts:AssumeRole | principal access | Out | Yes, with these permissions |
| `iam-017` | iam:PutRolePolicy + sts:AssumeRole | principal access | Out | Yes, with these permissions |
| `iam-018` | iam:PutUserPolicy + iam:CreateAccessKey | principal access | Out | Yes, takes over a user |
| `iam-019` | iam:AttachRolePolicy + iam:UpdateAssumeRolePolicy | principal access | Out | Yes, with these permissions |
| `iam-020` | iam:CreatePolicyVersion + iam:UpdateAssumeRolePolicy | principal access | Out | Yes, with these permissions |
| `iam-021` | iam:PutRolePolicy + iam:UpdateAssumeRolePolicy | principal access | Out | Yes, with these permissions |
| `imagebuilder-001` | iam:PassRole + imagebuilder:CreateComponent + imagebuilder:CreateImageRecipe + imagebuilder:CreateInfrastructureConfiguration + imagebuilder:CreateImage | new PassRole | Into | Yes, with these permissions |
| `kinesisanalytics-001` | iam:PassRole + kinesisanalytics:CreateApplication + kinesisanalytics:StartApplication | new PassRole | Out | Yes, with these permissions |
| `lambda-001` | iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction | new PassRole | Out | Yes, with these permissions |
| `lambda-002` | iam:PassRole + lambda:CreateFunction + lambda:CreateEventSourceMapping | new PassRole | Out | Yes, with these permissions |
| `lambda-003` | lambda:UpdateFunctionCode | existing PassRole | Out | Yes, with these permissions |
| `lambda-004` | lambda:UpdateFunctionCode + lambda:InvokeFunction | existing PassRole | Out | Yes, with these permissions |
| `lambda-005` | lambda:UpdateFunctionCode + lambda:AddPermission | existing PassRole | Out | Yes, with these permissions |
| `lambda-006` | iam:PassRole + lambda:CreateFunction + lambda:AddPermission | new PassRole | Out | Yes, with these permissions |
| `omics-001` | iam:PassRole + omics:CreateWorkflow + omics:StartRun | new PassRole | Out | Yes, with these permissions |
| `sagemaker-001` | iam:PassRole + sagemaker:CreateNotebookInstance | new PassRole | Out | Yes, with these permissions |
| `sagemaker-002` | iam:PassRole + sagemaker:CreateTrainingJob | new PassRole | Out | Yes, with these permissions |
| `sagemaker-003` | iam:PassRole + sagemaker:CreateProcessingJob | new PassRole | Out | Yes, with these permissions |
| `sagemaker-004` | sagemaker:CreatePresignedNotebookInstanceUrl | existing PassRole | Out | Yes, with these permissions |
| `sagemaker-005` | sagemaker:CreateNotebookInstanceLifecycleConfig + sagemaker:StopNotebookInstance + sagemaker:UpdateNotebookInstance + sagemaker:StartNotebookInstance | existing PassRole | Out | Yes, with these permissions |
| `sagemaker-006` | sagemaker:UpdateNotebookInstanceLifecycleConfig | existing PassRole | Out | Yes, with these permissions |
| `scheduler-001` | iam:PassRole + scheduler:CreateSchedule | new PassRole | Out | Yes, with these permissions |
| `ssm-001` | ssm:StartSession | existing PassRole | Into | Yes, with these permissions |
| `ssm-002` | ssm:SendCommand | existing PassRole | Into | Yes, with these permissions |
| `ssm-003` | iam:PassRole + ssm:CreateDocument + ssm:StartAutomationExecution | new PassRole | Into | Yes, with these permissions |
| `stepfunctions-001` | iam:PassRole + states:CreateStateMachine + states:StartExecution | new PassRole | Out | Yes, with these permissions |
| `stepfunctions-002` | states:UpdateStateMachine + states:StartExecution | existing PassRole | Out | Yes, with these permissions |
| `sts-001` | sts:AssumeRole | principal access | Out | Yes, with these permissions |
