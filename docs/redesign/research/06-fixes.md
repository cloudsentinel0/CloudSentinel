> Copied into the repo on 2026-12-24 as a research note. Facts were checked on that date; re-check anything dated before you rely on it.

# Getting things fixed when the scanner can only read

Research date: 2026-12-24. Research only: no AWS account was touched, no Terraform, scanner or downloaded code was run, and no repository was changed. The one live test was a set of signed-out web requests with made-up IDs (1.2).

**How to read this.** Facts carry a source link. "My reasoning" marks a conclusion no source states directly. "Not verified" marks something I could not confirm; section 9 lists them all. Text in `<ANGLE_BRACKETS>` is a placeholder you must replace.

## Short answer

1. A read-only tool cannot fix anything, and it does not need to. It hands a person a tested fix, and that person applies it with their own permissions. AWS made the same choice: "Security Hub describes the steps, and you apply them yourself. Security Hub doesn't change your resources for you" ([AWS](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-v2-remediation-plans.html)).
2. Show one **fix card** per path: what to change, a link to the exact resource, a command to look, a command to fix, a command to undo, the code version, who seems to manage the resource, what we could and could not see about its use, and how we will confirm it.
3. Code writes the commands from fixed templates. An LLM may explain them. It does not write them.
4. If the resource is managed by code, the lasting fix is a code change. A command only stops the problem until the next apply.
5. Never say "safe to remove". Say what was seen, where, over how long, and what could not be seen.
6. **Build first:** the fix card for two fixes on the lab path (the open SSH rule and the role's bucket access), tested on a copy of the scan data and confirmed by a rescan. No write access, no pull requests, no CloudFormation links yet.

---

## 1. Ways to deliver a fix

### 1.1 Comparison

Effort is relative: what we would have to build and keep running.

| # | Option | Who runs it, with whose permissions | Main ways it goes wrong | Undo | Effort | When |
|---|---|---|---|---|---|---|
| 1 | Copyable CLI commands | The customer, as themselves | Wrong account or Region; the next Terraform apply brings the problem back; unsafe text pasted into a shell (1.7) | A second command shown beside it | Small | First version |
| 2 | Console link to the exact resource | The customer, as themselves, by hand | Browser is signed in to another account; AWS changes the address format | By hand, using the old values on the card | Small | First version |
| 3 | Code change shown as text (Terraform, CloudFormation, CDK) | Their engineer, through their own pipeline | Does not match their real code unless we have read that code | Revert the commit and apply | Small as an example, medium as a real diff | Example first, real diff second |
| 4 | Ticket text, or a prefilled issue link | Whoever files it, as themselves | The finding leaks if the tracker is public | Close it | Small as text, medium for Jira or ServiceNow | Text in the first version |
| 5 | Pull request to their repository | Our app proposes, their reviewer merges, their pipeline applies | Merging can deploy straight to production; a stolen app key reaches every customer | Revert it | Large | Third stage |
| 6 | Link to an AWS-owned SSM Automation runbook | The customer starts it, with their permissions or a role they choose | A link can name anyone's public runbook; some fail on common setups | Rarely automatic | Small | Second stage, few cases |
| 7 | CloudFormation quick-create link | The customer creates a **new** stack, as themselves | Cannot change a resource that already exists; whoever controls the template file controls the result | Delete the stack | Small, plus hosting for as long as links exist | Only to set up our read-only role or a guard |
| 8 | AWS Automated Security Response (ASR) | The customer installs it, and its own roles make changes | Real bugs have removed valid rules; code drift | Rollback for some fixes | Small: we only point to it | Mention only |
| 9 | Preventive control (SCP, declarative policy, account setting) | Their organization admin | Hits every account under it. An SCP stops new changes but does not undo old ones (my reasoning) | Detach it | Small as text | Second stage |
| 10 | Separate opt-in write role | A worker using a role they create | Wrong fix, stale data, stolen access | Must be built per action | Very large | Later, only if customers ask |
| 11 | Prompt for the customer's own coding agent | Their agent, with their permissions | Text from the account can carry instructions for the agent (my reasoning) | Same as any code change | Small | Second stage |

Option 11 already exists elsewhere: Datadog lets users "copy a fix prompt into the coding agent you already use" ([Datadog](https://docs.datadoghq.com/security/cloud_security_management/code_locations/)).

### 1.2 Console links

**They work, but AWS does not document the formats.** I tested one general address on 2026-12-24 without signing in, using made-up IDs and AWS's example account number. `https://console.aws.amazon.com/go/view?arn=<URL_ENCODED_ARN>` returned a redirect to the resource page for each type below. The only public description I found is a [developer's gist](https://gist.github.com/DavidWells/394de3fb3bcf7e3fc09148f4303d814f). The open-source [link2aws](https://github.com/link2aws/link2aws.github.io/blob/master/link2aws.js) keeps a similar table of formats.

| Resource | Link format |
|---|---|
| EC2 instance | `https://<REGION>.console.aws.amazon.com/ec2/home?region=<REGION>#InstanceDetails:instanceId=<INSTANCE_ID>` |
| Security group | `https://<REGION>.console.aws.amazon.com/vpc/home?region=<REGION>#SecurityGroup:groupId=<SECURITY_GROUP_ID>` |
| EBS snapshot | `https://<REGION>.console.aws.amazon.com/ec2/home?region=<REGION>#Snapshots:snapshotId=<SNAPSHOT_ID>` |
| Launch template | `https://<REGION>.console.aws.amazon.com/ec2/home?region=<REGION>#LaunchTemplateDetails:launchTemplateId=<LAUNCH_TEMPLATE_ID>` |
| IAM role | `https://console.aws.amazon.com/iam/home#/roles/details/<ROLE_NAME>` |
| IAM policy | `https://console.aws.amazon.com/iam/home#/policies/details/<URL_ENCODED_POLICY_ARN>` |
| S3 bucket | `https://console.aws.amazon.com/s3/buckets/<BUCKET_NAME>` |
| RDS instance | `https://<REGION>.console.aws.amazon.com/rds/home?region=<REGION>#database:id=<DB_INSTANCE_ID>;is-cluster=false` |
| CloudFormation stack | `https://<REGION>.console.aws.amazon.com/cloudformation/home?region=<REGION>#/stacks/stackinfo?stackId=<STACK_ARN>` |

A link to a single security group rule only reached the list of groups, so link to the group and name the rule ID beside it. (Same test.)

**Wrong account.** A console link opens in whatever account the browser is signed in to. When several sessions are active, AWS adds an account-specific part to the address ([AWS](https://docs.aws.amazon.com/awsconsolehelpdocs/latest/gsg/multisession.html)). Two answers:
- Always print the account ID and Region next to the link.
- If the customer uses IAM Identity Center, build a shortcut link that names the account and permission set: `https://<SUBDOMAIN>.awsapps.com/start/#/console?account_id=<ACCOUNT_ID>&role_name=<PERMISSION_SET>&destination=<ENCODED_CONSOLE_URL>`. AWS notes "You cannot grant new access with shortcut links" ([AWS](https://docs.aws.amazon.com/singlesignon/latest/userguide/createshortcutlink.html)).

**Tampering.** A console link only opens a page. The person still has to make the change, so a changed link can mislead but not act (my reasoning).

**How far one click can go.** I found no documented link that opens the "Edit inbound rules" page directly, and none that opens CloudShell with a command already typed in. The nearest thing to one click is the resource link, or a copy button plus CloudShell, which is already signed in as that person ([AWS](https://docs.aws.amazon.com/cloudshell/latest/userguide/welcome.html)).

### 1.3 CloudFormation quick-create links

- **Format:** `https://<REGION>.console.aws.amazon.com/cloudformation/home?region=<REGION>#/stacks/create/review?templateURL=<S3_URL>&stackName=<NAME>&param_<PARAMETER>=<VALUE>`. The template must sit in an S3 bucket ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-console-create-stacks-quick-create-links.html)).
- **Nothing in the link is signed** (my reasoning from the format). Anyone can copy a real link, swap the template address, and send it on.
- **Known phishing trick.** The page by default shows only the stack name and template address, "both of which can easily be made to impersonate trusted sources". Companies can limit template sources with the `cloudformation:TemplateUrl` condition or block CloudFormation with an SCP ([ramimac](https://ramimac.me/aws-phishing)). The condition covers creating and updating stacks and change sets ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/control-access-with-iam.html)).
- **Hosting is a long-term duty.** Researchers re-registered about 150 abandoned S3 buckets and received more than 8 million requests in two months. Some requests were for CloudFormation templates, and one VPN vendor's "Launch stack" buttons still pointed at an abandoned bucket ([watchTowr](https://labs.watchtowr.com/8-million-requests-later-we-made-the-solarwinds-supply-chain-attack-look-amateur/)).
- **It makes a new stack.** So it fits onboarding, which is how Prowler uses it ([Prowler source](https://github.com/prowler-cloud/prowler/blob/master/ui/lib/external-urls.ts)). It does not fit changing a security group that already exists (my reasoning).

**Verdict:** do not use these links for fixes.

### 1.4 SSM Automation runbooks

- The customer can start a runbook from a link: `https://console.aws.amazon.com/systems-manager/automation/execute/<RUNBOOK_NAME>`. AWS prints these links in its own docs ([AWS](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-disablepublicaccessforsecuritygroup.html)).
- Without an assume role, it runs with the permissions of the person who starts it. With a service role, a person with few permissions can start a more powerful action ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-setup.html)).
- It costs $0.002 per step ([AWS pricing](https://aws.amazon.com/systems-manager/pricing/)), and the free tier has ended ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-automation.html)).
- **Link risk.** The link can carry the ARN of a public runbook owned by an attacker. A proof of concept used this to create an IAM user. The advice is to check that the owner is Amazon or your own account ([AWS Builders post, 2024](https://dev.to/aws-builders/get-phished-by-a-public-aws-systems-manager-automation-document-2die)). AWS also says to use shared documents only from trusted sources ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/documents-ssm-sharing.html)).
- **The one for open SSH would fail on the lab.** `AWS-DisablePublicAccessForSecurityGroup` fails with `InvalidPermission.NotFound` when the group is outside the default VPC and does not contain all four rule patterns it expects ([AWS](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-aws-disablepublicaccessforsecuritygroup.html)). The lab's group is in its own VPC and has only the IPv4 rule. I did not run it.
- The more careful `AWSSupportRemediator-*` runbooks need a paid support plan. The IMDSv2 one checks 42 to 455 days of metrics first and stops if it finds any IMDSv1 call or no data ([AWS](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-awssupportremediator-enableec2instanceimdsv2.html)). That is a good rule to copy.

**Verdict:** later, link to a short list of Amazon-owned runbooks. Never publish our own public runbook.

### 1.5 Pull requests

- **Access.** A GitHub App starts with no permissions, the owner picks the repositories, and its tokens are short-lived ([GitHub](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/deciding-when-to-build-a-github-app)). Its private key gives access to every place it is installed, and an app that users run themselves must not ship that key ([GitHub](https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app)). For an open-source tool this means each customer registers their own app or uses their own token (my reasoning).
- **Merging may equal deploying.** In a study of 127 public GitHub Terraform workflows, 96.9% skipped the interactive approval and 40.9% had no visible human gate ([arXiv 2612.39463](https://arxiv.org/abs/2612.39463)).
- **Opening a PR can run code.** `terraform plan` on untrusted code can execute it ([Atlantis](https://www.runatlantis.io/docs/security.html)).
- **A PR announces the hole.** AWS Security Agent does not open PRs on public repositories, "to avoid disclosing the vulnerability before it's fixed", and gives a downloadable diff instead ([AWS](https://docs.aws.amazon.com/securityagent/latest/userguide/remediate-code-scan-findings.html)).
- **Finding the reviewer is free.** GitHub asks code owners for review automatically, except on drafts ([GitHub](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners)).

**A simpler step before PRs:** the user points the tool at a local copy of their code, and it writes a patch file. No token, no app, no secrets to guard (my reasoning).

### 1.6 ASR, tickets, guards and a write role

**Automated Security Response (ASR).** AWS's installable solution, version 4.1.3 as of 2026-12-09, with a web page for 100+ controls and snapshot-based rollback that stops if the resource has changed since ([changelog](https://github.com/aws-solutions/automated-security-response-on-aws/blob/main/CHANGELOG.md)). AWS calls it "intended for emergent situations" and warns it causes CloudFormation drift ([AWS](https://docs.aws.amazon.com/solutions/latest/automated-security-response-on-aws/solution-overview.html)). AWS estimates about $14.70 a month for 10 accounts and $7,360 for 1,000 accounts in 10 Regions ([AWS](https://docs.aws.amazon.com/solutions/latest/automated-security-response-on-aws/cost.html)). Its bug history is the best argument for our own testing step:
- Asked to remove one open SSH rule, it also removed a valid internal rule ([issue 246](https://github.com/aws-solutions/automated-security-response-on-aws/issues/246)).
- It rewrote the first CloudFront origin, not the broken one, then disabled the site ([issue 327](https://github.com/aws-solutions/automated-security-response-on-aws/issues/327)).
- One fix reported success without changing anything, and for a time any IAM identity in the account could use its fix roles ([changelog](https://github.com/aws-solutions/automated-security-response-on-aws/blob/main/CHANGELOG.md)).

**Tickets.** GitHub accepts a prefilled issue link, `https://github.com/<OWNER>/<REPO>/issues/new?title=<TITLE>&body=<BODY>`, using the visitor's own permissions, and rejects links that are too long ([GitHub](https://docs.github.com/en/issues/tracking-your-work-with-issues/using-issues/creating-an-issue)). Plain copyable text works everywhere and needs no token.

**Preventive controls.** These stop the problem coming back.
- Declarative policies are enforced inside the AWS service itself and also bind service-linked roles. Detaching one restores the previous state ([AWS](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_declarative_policies.html)). For EC2 they cover IMDS defaults, public snapshots, public images and VPC internet access ([AWS](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_ec2.html)).
- SCPs do not affect the management account. AWS strongly recommends testing on a few accounts before attaching one to the whole organization ([AWS](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)).

**A separate write role.** If this is ever built, copy Wiz and Orca, where the change runs inside the customer's own cloud:
- Wiz runs each action "in its own lightweight container with strictly the permissions that single task requires", and saves a snapshot first for actions that can be reverted ([Wiz, December 2026](https://www.wiz.io/blog/wiz-cloud-remediation-and-response-generally-available)).
- Orca installs a stack in the customer's account, so "you do not need to provide write access to Orca" ([Orca, 2022](https://orca.security/resources/blog/manage-security-risks-auto-remediation/)).
- Datadog's preview takes the other route and adds each write permission to the same role that reads ([Datadog](https://docs.datadoghq.com/bits_ai/bits_remediation/infrastructure_actions/)). I would not copy that: one stolen role would then both see and change everything.
- A role used by an outside party needs a unique external ID per customer, or one customer could trick the tool into acting on another ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)).

### 1.7 Our copyable commands are an attack surface too

The tool reads names, tags and descriptions that other people wrote, then prints commands that an admin pastes into a shell. A security group name may contain `;`, `&`, `$`, `(` and `)` ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateSecurityGroup.html)). So a group with a crafted name could run an attacker's command on the admin's machine (my reasoning).

**Rule:** a command may only contain values that pass a strict pattern for their type, such as `sg-` followed by hex characters, or the letters AWS allows in a role or bucket name. Quote every value. Never put a security group name, tag or description into a command. Show those outside the command block, as plain text.

---

## 2. How products do it today

| Product | How the fix reaches the user | Worth copying | Known problems |
|---|---|---|---|
| **AWS Security Hub remediation plans** (October 2026) | One plan per resource and cause, with CLI, Terraform, CloudFormation, Python and CDK examples ([announcement](https://aws.amazon.com/about-aws/whats-new/2026/10/aws-security-hub-remediation-plans/)) | Phases (prerequisite, snapshot, fix, verify, done) and an undo for each step ([AWS](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-v2-remediation-plans.html)); its [data format](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetRemediationsV2.html) has fields for reversibility, needed permissions, expected end state and undo | Needs the paid Essentials plan. "Resolved" does not always mean the exposure is gone (same AWS page) |
| **Prowler** | Text and code snippets per check, plus a `--fixer` option that needs extra write permissions ([docs](https://docs.prowler.com/user-guide/cli/tutorials/fixer)) | Four formats per check | Fixers for about 8% of AWS checks (55 of 687, my count of [the code](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/aws/services)); several have deleted too much, see below |
| **Cleave** | Finds the cheapest set of cuts, using costs its author set by hand, and writes Terraform in a new folder ([code](https://github.com/Piyush-4007/Cleave)) | Applies the fix to a copy of the scan data and searches again; prints guidance only when it cannot write a correct patch | New files next to existing code can give a resource two owners (my reasoning). I found no check for who manages the resource or whether it is in use |
| **Wiz** (December 2026) | Finds the owner, writes contain, mitigate, fix and harden plans, opens PRs ([Wiz](https://www.wiz.io/blog/wiz-green-agent-generally-available)) | "Contain now, fix later" | Closed product; reviewers want clearer guidance and faster checking of fixes ([PeerSpot](https://www.peerspot.com/products/wiz-pros-and-cons)) |
| **Datadog** | Opens a PR, or copies a prompt ([docs](https://docs.datadoghq.com/security/cloud_security_management/review_remediate/remediate_with_ai/)); shows the exact file and line ([docs](https://docs.datadoghq.com/security/cloud_security_management/code_locations/)) | Allow, ask or deny rules where the strictest wins ([docs](https://docs.datadoghq.com/bits_ai/bits_remediation/guardrails/)) | Code locations cover Terraform only |
| **Orca** | Stack in the customer's account ([2022](https://orca.security/resources/blog/manage-security-risks-auto-remediation/)); PRs on GitHub, GitLab and Azure DevOps ([2025](https://orca.security/resources/blog/ai-driven-code-remediation/)) | No vendor write access | Reviewers say some suggested fixes do not exist in the affected cloud ([PeerSpot](https://www.peerspot.com/products/orca-security-pros-and-cons)) |
| **Checkov** | Fixes come from the vendor's paid service, which receives the whole file ([code](https://github.com/bridgecrewio/checkov/blob/main/checkov/common/bridgecrew/integration_features/features/fixes_integration.py)) | Nothing | Terraform and CloudFormation only |
| **Trivy** | One line of advice per check ([example](https://github.com/aquasecurity/trivy-checks/blob/main/checks/cloud/aws/ec2/no_public_ingress_sgr.rego)); no fix option in `trivy config` ([reference](https://github.com/aquasecurity/trivy/blob/main/docs/guide/references/configuration/cli/trivy_config.md)) | Nothing | No automatic fix |
| **Microsoft Defender for Cloud** | Splits steps that close the path from steps that only lower the risk ([Microsoft](https://learn.microsoft.com/en-us/azure/defender-for-cloud/how-to-manage-attack-path)) | That split, exactly | Not AWS-first |

**What goes wrong in practice (first-hand reports):**

- **Fixes that remove too much.** This is the failure I found most often.
  - Prowler's security group fixers removed the whole rule, including private ranges ([13039](https://github.com/prowler-cloud/prowler/issues/13039), fixed).
  - Its bucket fixer deleted the whole bucket policy ([13080](https://github.com/prowler-cloud/prowler/issues/13080), fixed). The same fault in Lambda, ECR, Glacier and OpenSearch is [still open](https://github.com/prowler-cloud/prowler/issues/13083).
- **Fixes that claim success and did nothing.** Prowler created a CloudTrail trail and never started logging ([13059](https://github.com/prowler-cloud/prowler/issues/13059), fixed).
- **Advice that is technically a fix and practically an outage.** Prowler's command for a privilege-escalation policy replaces it with "deny everything" ([metadata](https://github.com/prowler-cloud/prowler/blob/master/prowler/providers/aws/services/iam/iam_policy_allows_privilege_escalation/iam_policy_allows_privilege_escalation.metadata.json)). Everyone using that policy would lose all access.
- **Fixes that get undone.** A practitioner's review of remediation plans says console and CLI fixes on Terraform resources are reverted by the next apply ([AWS Builder post](https://builder.aws.com/content/3KD2iUC05Ls0WOQrggBDU4o9XmN/security-hub-remediation-plans-root-cause-remediation-dissected)). A consultant's guide describes a loop between a fixing bot and Terraform ([InfoDive](https://www.infodivelabs.com/blog/cloud-security-posture-management)).

PeerSpot pages are summaries of reviews, not first-hand posts. I found no first-hand Reddit threads.

---

## 3. The infrastructure-as-code problem

### 3.1 Why it matters

HashiCorp says not to change Terraform's resources by hand. When the two do not match, "Terraform will attempt to reconcile your infrastructure" ([HashiCorp](https://developer.hashicorp.com/terraform/tutorials/state/resource-drift)). So if the **code** still says "open to the world", the next apply puts the hole back (my reasoning; a practitioner says the same in section 2). The lab is exactly this case.

### 3.2 How a read-only tool can tell who manages a resource

| Signal | What it tells you | How far to trust it | Blind spots |
|---|---|---|---|
| Tags starting `aws:cloudformation:` | The stack name, stack ID and logical ID ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-resource-tags.html)) | **Certain when present.** Users cannot edit them | Not added to every type, so absence proves nothing |
| `DescribeStackResources` with the resource's ID | Which stack owns it ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DescribeStackResources.html)) | **Certain when it answers** | One Region at a time |
| `aws:cdk:path` in the stack's template | It came from CDK, and which construct made it ([AWS](https://docs.aws.amazon.com/cdk/v2/guide/configure-synth.html)) | Strong | Gives a construct path, not a file and line |
| Terraform state file the user supplies | The exact address in their code. Datadog calls this "a definitive match" ([Datadog](https://docs.datadoghq.com/security/cloud_security_management/code_locations/)) | **Certain**, if the file is current | Holds secrets in plain text ([HashiCorp](https://developer.hashicorp.com/terraform/language/state/sensitive-data)), so read it locally and keep only address and ID |
| CloudTrail user agent on the last change | The tool that made it. The AWS provider sends `HashiCorp/1.0 Terraform/<VERSION>` and `terraform-provider-aws/<VERSION>` ([code](https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/conns/config.go)). Pulumi sends `Pulumi/1.0 Pulumi-Aws/<VERSION>` ([code](https://github.com/pulumi/pulumi-aws/blob/master/patches/0016-update-apn-info.patch)) | Strong for who changed it last | 90 days only ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)); the client chooses this text, so it can be faked |
| `sessionCredentialFromConsole` in CloudTrail | A person clicked it in the console ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html)) | Strong | Same 90 days |
| Default text "Managed by Terraform" on a security group | Terraform **created** it. The description cannot be changed later ([provider docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group)). Pulumi has its own version ([code](https://github.com/pulumi/pulumi-aws/blob/master/patches/0009-Change-default-descriptions-to-Managed-by-Pulumi.patch)) | Strong for origin, medium for today | Missing if the author wrote a description |
| Tags such as `ManagedBy`, or Yor's `git_file` and `git_commit` | Team habit; Yor's tags even name the file ([Yor](https://github.com/bridgecrewio/yor)) | Medium, because anyone can edit them | Only where adopted |
| Tag `aws:autoscaling:groupName` | An Auto Scaling group made this instance ([AWS](https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-tagging.html)). Fix the launch template, or the next instance has the same problem | Certain when present | |

**One more hint about origin:** a name starting with `terraform-` and a long number. When the author gives no name, Terraform assigns a random one ([provider docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy)), and `terraform-` is the default prefix in its plugin library ([code](https://github.com/hashicorp/terraform-plugin-sdk/blob/main/helper/id/id.go)). The lab's role policy has no name in the code, so it should show up this way. I read this from code and did not check the account.

**OpenTofu looks like Terraform** in CloudTrail when it uses the same AWS provider, because it passes its version through the same field ([OpenTofu code](https://github.com/opentofu/opentofu/blob/main/internal/plugin/grpc_provider.go)). This is my reading of the code, not a test.

**Order to check:** CloudFormation tags, then the stack lookup, then a state file if the user gave one, then CloudTrail, then default text and tags. Stop at the first certain answer.

**Show one of three answers, with the reason:**
- "Managed by CloudFormation stack `<STACK_NAME>`."
- "Probably Terraform: the group's description is Terraform's default text."
- "We found no sign that code manages this. That does not prove it was made by hand."

### 3.3 Ask who owns the rule, not only the group

Terraform can hold security group rules in two ways, and they behave differently (behaviour inferred from the provider docs for [separate rules](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule), [inline rules](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group) and [exclusive rules](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_rules_exclusive)):

| How the code holds rules | The bad rule is in the code | The bad rule was added by hand |
|---|---|---|
| Inline `ingress` blocks (the lab does this) | Removing it with the CLI is undone at the next apply. Change the code | The next apply removes it. Tell them to run a plan |
| Separate rule resources | Same: change the code | Terraform cannot see it, so the CLI fix lasts. The exception is the exclusive resource, which removes rules not in the code |

The provider docs warn not to mix the two styles, because rules get overwritten ([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule)). So a suggested change must follow the style already in the file.

### 3.4 From a finding to a file and line

1. The state file gives the address, for example `module.web.aws_security_group.app`.
2. Terraform's plan output has addresses but no file or line. I searched [its format page](https://developer.hashicorp.com/terraform/internals/json-format) and found none.
3. HashiCorp's `terraform-config-inspect` reads a folder of code and returns a file name and line for every resource block ([code](https://github.com/hashicorp/terraform-config-inspect/blob/master/tfconfig/resource.go), MPL-2.0, last updated 2026-12-14).
4. Join the two on type and name.

Limits (my reasoning unless linked): it returns the block's first line, not the line of the wrong setting ([code](https://github.com/hashicorp/terraform-config-inspect/blob/master/tfconfig/source_pos.go)); `count` and `for_each` copies share one block; the value may be passed in from another file; modules from a registry are not in the repository.

**Without a state file**, match on names and attributes and say it is a guess. Datadog does the same and finds fewer matches ([Datadog](https://docs.datadoghq.com/security/cloud_security_management/code_locations/)).

**Pulumi** state has a field for the source position of each resource ([code](https://github.com/pulumi/pulumi/blob/master/sdk/go/common/apitype/core.go)). Whether every language fills it in is not verified.

### 3.5 Resources made by hand

Fix the hole first. Moving a resource into code is a separate, optional job.

- **Terraform:** `import` blocks plus `terraform plan -generate-config-out=<FILE>`. HashiCorp calls it experimental and the result a "best guess" ([HashiCorp](https://developer.hashicorp.com/terraform/language/import/generating-configuration)). `terraform query` finds resources in bulk ([HashiCorp](https://developer.hashicorp.com/terraform/language/import/bulk)).
- **CloudFormation:** the IaC generator scans an account and writes a template for resources no stack manages. Scans expire after 30 days ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/generate-IaC.html)). Starting a scan is a write action, so the customer must start it ([AWS](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html)).

---

## 4. Will the fix break something?

### 4.1 What read-only evidence shows use

"Audit policy" means AWS's `SecurityAudit` policy. I checked each call by name against [its published text](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html).

| Question | Evidence | Audit policy enough? | What it cannot tell you |
|---|---|---|---|
| Is the role used at all? | `RoleLastUsed`, last 400 days ([AWS](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleLastUsed.html)) | Yes | Which permission was used |
| Does it use this service? | Service last accessed, at least 400 days, shows up within about 4 hours ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed.html)) | Yes | It counts denied attempts too (same page) |
| Does it use this action? | Action last accessed, management actions only | Yes | **Not object reads.** The list has 113 S3 actions and no `s3:GetObject` ([AWS list](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_last-accessed-action-last-accessed.html), my count) |
| Is `iam:PassRole` used? | Not tracked and not logged. Look at the event that received the role, such as `CreateFunction` ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)) | Yes, through CloudTrail | Anything older than 90 days |
| Who made this call? | CloudTrail event history: 90 days, management events, one account and Region, one filter at a time ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html)) | Yes, at 2 requests a second ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html)) | Object reads, unless data events are turned on ([AWS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)) |
| Does anyone use this port? | VPC Flow Logs, only if already on, and some records can be missing ([AWS](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html)) | Only shows whether they are on. Reading them needs more access | An accepted connection on port 22 may be an internet scanner, not a colleague (my reasoning) |
| What else shares this security group? | Network interfaces that use it (`DescribeNetworkInterfaces`) | Yes | |
| Is there another way in than SSH? | Whether the SSM agent reports `Online` ([AWS](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_InstanceInformation.html)) | Yes | Whether people have permission to use it |
| Does anything still use IMDSv1? | CloudWatch `MetadataNoToken` ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-transition-to-version-2.html)) | Yes, through `GetMetricData` (not `GetMetricStatistics`) | Software that runs rarely |
| Does a load balancer need this port? | Target group port and health checks ([AWS](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html)) | Yes | |
| Does anyone connect to the database? | `DatabaseConnections` ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-metrics.html)) | Yes | Where they connect from |

**The uncomfortable result:** for "a role that reads a whole bucket", the central example, a read-only audit role usually **cannot** show whether the app needs it. The card must say so and ask the owner.

`ViewOnlyAccess` is not enough: it lacks the last-accessed, role-detail, bucket-policy and stack-lookup calls ([AWS](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html)). `ReadOnlyAccess` is too much, because it can read the customer's data ([AWS](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html)). `SecurityAudit` is the right fit.

### 4.2 Honest wording

| What we know | Say | Never say |
|---|---|---|
| Seen in use | "In use: last seen `<DATE>` in `<SOURCE>`. Narrow it, don't remove it." | |
| Looked, saw nothing | "No use seen in the last `<N>` days in `<SOURCE>`. A yearly job would not show up here." | "Unused" |
| Cannot see | "We can't tell whether the app reads this bucket. Object reads aren't visible with this access. Ask the owner." | "Safe to remove" |

### 4.3 Checks that exist before a change

| Check | What it proves | What it does not |
|---|---|---|
| Access Analyzer `ValidatePolicy`, free ([pricing](https://aws.amazon.com/iam/access-analyzer/pricing/)) | The policy is well formed | That the app still works |
| `CheckNoNewAccess`, $0.0020 a call | The new policy grants nothing the old one did not ([AWS](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckNoNewAccess.html)) | That enough was removed |
| `CheckAccessNotGranted`, $0.0020 a call | The new policy does not allow the listed actions ([AWS](https://docs.aws.amazon.com/access-analyzer/latest/APIReference/API_CheckAccessNotGranted.html)) | Access coming from another policy |
| IAM policy simulator | What the identity can do, including SCPs and boundaries, but not RCPs. Results can differ from the live account ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)) | |
| EC2 `--dry-run` | **Only that you have permission** to make the call ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RevokeSecurityGroupIngress.html)) | That the change is correct or harmless |
| `terraform plan`, run by the customer | Exactly what Terraform would change, after re-reading the real resources. It can go stale, so re-check before applying ([HashiCorp](https://developer.hashicorp.com/terraform/cli/commands/plan)) | Whether people depend on it |

The three Access Analyzer checks and the simulator are in the audit policy, so the tool could run them itself.

### 4.4 Test the fix on our own graph first

1. Copy the scan data, not the finished graph.
2. Apply the change to the copy. For SSH, remove that one rule.
3. Build the graph again and run the same search.
4. Accept the fix only if the path is gone, no new path appeared, and only the intended record changed.
5. Count how many other paths closed too, and list what is still open.

Cleave does this and it is the best idea in that project ([code](https://github.com/Piyush-4007/Cleave)).

### 4.5 Confirm by scanning again

"The finding disappeared" is not proof. The scan might have failed. Use five states (my design):

| State | Meaning |
|---|---|
| Open | The path exists |
| Changed, not confirmed | The user says it is done |
| Confirmed closed | A new scan **read that resource successfully** and the path is gone |
| Can't confirm | The new scan could not read it, for example access denied |
| Came back | It was closed and is open again. Suspect Terraform |

Wait and retry before deciding: IAM changes ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html)) and EC2 changes ([AWS](https://docs.aws.amazon.com/ec2/latest/devguide/eventual-consistency.html)) can take time to show.

---

## 5. Worked fixes

Versions checked: AWS provider [6.75.0](https://github.com/hashicorp/terraform-provider-aws/releases), Terraform [1.17.3](https://github.com/hashicorp/terraform/releases), AWS CLI reference 2.44.8. The lab locks provider 6.37.0. All commands come from the documentation; **none were run**.

### 5.0 The lab path

Read from the lab's `main.tf` only (the Terraform lab). I did not open its state files.

`Internet → port 22 → acme-payments-api-sg → acme-payments-api-prod-01 → acme-payments-api-prod-role → customer-records bucket`

Four facts in that file shape the fixes:

1. **One security group serves three things:** the instance (line 205), the database (line 320) and the load balancer (line 336).
2. **Its rules are inline** and open ports 22, 8080 and 3306 to the world (from line 163). The next apply would undo any CLI fix.
3. **The group has no description**, so AWS shows Terraform's default text. The tool can detect Terraform here.
4. **Other doors stay open.** The backups bucket is public by itself. The database is set to public, and whether the internet can reach it depends on which of its two subnets it is in. Fixing the SSH path touches neither.

What each change closes, worked out by hand from that file (my reasoning):

| Change | SSH to customer records | SSH to the backups bucket | Entry through port 8080 | Things touched |
|---|---|---|---|---|
| Narrow the SSH rule | Closed | Closed | Still open | One rule |
| Take the customer bucket out of the role | Closed | Still open, and that bucket is public anyway | Closed for customer records | One policy |
| Require IMDSv2 | **Still open** | **Still open** | Harder, not closed | One instance |

No single change closes everything, so the card shows two. Together they close the SSH path and protect customer records. The public backups bucket needs its own card.

**Why IMDSv2 does not close the SSH path:** software on the instance may ask for a token and then read the role's credentials. AWS documents the two commands ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-security-credentials.html)). Someone logged in over SSH can run them too. So IMDSv2 belongs under "lowers the risk".

### 5.1 SSH open to the world

**Look first** (changes nothing). Keep the output: it is the undo record.
```bash
aws ec2 describe-security-group-rules --region <REGION> \
  --filters Name="group-id",Values="<SECURITY_GROUP_ID>"

# What else uses this group?
aws ec2 describe-network-interfaces --region <REGION> \
  --filters Name=group-id,Values=<SECURITY_GROUP_ID>
```
If the instance has several groups, check each one. AWS combines their rules ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/changing-security-group.html)), so one open group is enough.

**Fix now, if nobody needs SSH from outside:** remove the one rule by its ID.
```bash
aws ec2 revoke-security-group-ingress --region <REGION> \
  --group-id <SECURITY_GROUP_ID> \
  --security-group-rule-ids <SECURITY_GROUP_RULE_ID>
```

**Fix now, if a known office or VPN needs it:** narrow the same rule in one step.
```bash
aws ec2 modify-security-group-rules --region <REGION> \
  --group-id <SECURITY_GROUP_ID> \
  --security-group-rules SecurityGroupRuleId=<SECURITY_GROUP_RULE_ID>,SecurityGroupRule='{Description=<SHORT_REASON_NO_COMMAS>,IpProtocol=tcp,FromPort=22,ToPort=22,CidrIpv4=<OFFICE_CIDR>}'
```

Why by rule ID: each rule has its own ([AWS](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)), so nothing else is touched. Removing by port and address is fragile. If the values do not match, a default VPC returns no error and removes nothing ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_RevokeSecurityGroupIngress.html)). Syntax: [revoke](https://docs.aws.amazon.com/cli/latest/reference/ec2/revoke-security-group-ingress.html), [modify](https://docs.aws.amazon.com/cli/latest/reference/ec2/modify-security-group-rules.html), [describe](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-security-group-rules.html).

IPv4 (`0.0.0.0/0`) and IPv6 (`::/0`) are separate rules. Fix both. If the rule covers more than port 22, show guidance only, because other traffic may depend on it.

**Fix in code.** Follow the style already in the file.

Inline rules, as in the lab (`main.tf`, line 171):
```diff
 resource "aws_security_group" "ec2_sg" {
   ingress {
     from_port   = 22
     to_port     = 22
     protocol    = "tcp"
-    cidr_blocks = ["0.0.0.0/0"]
+    cidr_blocks = ["<OFFICE_CIDR>"]
   }
```
To drop SSH fully, delete the block. **Trap:** if it is the only `ingress` block, deleting it does not remove the rule. You must write `ingress = []` ([provider docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group)).

Separate rules, the provider's current advice ([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/vpc_security_group_ingress_rule)):
```diff
 resource "aws_vpc_security_group_ingress_rule" "<RULE_NAME>" {
   security_group_id = aws_security_group.<GROUP_NAME>.id
-  cidr_ipv4         = "0.0.0.0/0"
+  cidr_ipv4         = "<OFFICE_CIDR>"
   from_port         = 22
   ip_protocol       = "tcp"
   to_port           = 22
 }
```

**Console:** open the security group link from 1.2, then **Actions → Edit inbound rules** ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/changing-security-group.html)).

**What could break**
- **Open SSH sessions can drop at once.** With outbound open to everything, as in the lab, AWS says existing SSH connections "are immediately dropped" when this rule goes ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)). Do not run the fix over that SSH session.
- Engineers, deploy jobs or vendors connecting from other addresses lose access, on every machine that shares the group.
- **Replacements:** Session Manager needs no inbound port ([AWS](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html)). EC2 Instance Connect Endpoint works without a public IP ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html)).

**Undo.** This reopens the hole. Use it only to restore access, then narrow.
```bash
# after a revoke (the rule comes back with a new ID)
aws ec2 authorize-security-group-ingress --region <REGION> --group-id <SECURITY_GROUP_ID> \
  --ip-permissions 'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=0.0.0.0/0}]'
```
After a modify, run the same modify command with the old address. In code, revert the commit.

**Confirm:** run the first command again. No inbound rule may cover port 22 from `0.0.0.0/0` or `::/0`. Then rescan: the path must be gone and no new one present.

### 5.2 IMDSv1 allowed

**Look first:** `aws ec2 describe-instances --instance-ids <INSTANCE_ID> --query "Reservations[].Instances[].MetadataOptions"`, and the CloudWatch metric `MetadataNoToken`, which counts IMDSv1 calls.

```bash
# fix
aws ec2 modify-instance-metadata-options --region <REGION> --instance-id <INSTANCE_ID> \
  --http-tokens required --http-endpoint enabled
# undo
aws ec2 modify-instance-metadata-options --region <REGION> --instance-id <INSTANCE_ID> \
  --http-tokens optional --http-endpoint enabled
```
Source: [AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html).

```diff
   metadata_options {
-    http_tokens = "optional"
+    http_tokens = "required"
   }
```
Applies to `aws_instance`, "at any time" ([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/instance)), and to `aws_launch_template`. A new launch template version does not change instances already running ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-transition-to-version-2.html)).

- **Console:** instance link, then **Actions → Instance settings → Modify instance metadata options** ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html)).
- **What could break:** old SDKs and scripts that ask without a token. Containers can fail with a hop limit of 1 ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)). The change is immediate and needs no restart ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-transition-to-version-2.html)).
- **Confirm:** `HttpTokens` is `required`, and `MetadataNoTokenRejected` stays at zero. A rising count means something still needs updating ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-transition-to-version-2.html)).

### 5.3 A role can read a whole bucket it does not need

**Look first**
```bash
aws iam list-role-policies --role-name <ROLE_NAME>
aws iam list-attached-role-policies --role-name <ROLE_NAME>
aws iam get-role-policy --role-name <ROLE_NAME> --policy-name <POLICY_NAME> \
  --query PolicyDocument --output json > policy-before.json
```

**Which command depends on the policy type.** Getting this wrong is how a fix hits other teams.

| Type | Fix | Undo |
|---|---|---|
| Inline (the lab) | `aws iam put-role-policy --role-name <ROLE_NAME> --policy-name <POLICY_NAME> --policy-document file://policy-after.json` ([syntax](https://docs.aws.amazon.com/cli/latest/reference/iam/put-role-policy.html)) | Same command with `policy-before.json`. IAM keeps no old versions of inline policies ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html)), so saving the file is essential |
| Your own managed policy | First see who else uses it. Then `aws iam create-policy-version --policy-arn <POLICY_ARN> --policy-document file://policy-after.json --set-as-default` ([syntax](https://docs.aws.amazon.com/cli/latest/reference/iam/create-policy-version.html)) | `aws iam set-default-policy-version --policy-arn <POLICY_ARN> --version-id <OLD_VERSION_ID>` ([syntax](https://docs.aws.amazon.com/cli/latest/reference/iam/set-default-policy-version.html)). Only five versions are kept |
| AWS managed policy | You cannot edit it. Attach a narrower policy, then detach this one | Attach it again |

**What the new policy should say.** If the app does not need the bucket, delete those statements. If it needs one folder:
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::<BUCKET_NAME>",
      "Condition": { "StringLike": { "s3:prefix": "<FOLDER_THE_APP_NEEDS>/*" } }
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::<BUCKET_NAME>/<FOLDER_THE_APP_NEEDS>/*"
    }
  ]
}
```
The `s3:prefix` condition limits listing to names that start with that folder ([AWS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html)). An app that lists the whole bucket will start to fail (my reasoning).

**Fix in code** (the lab's `aws_iam_role_policy.s3_access`, from line 129), if the app does not need customer records:
```diff
     Statement = [
-      {
-        Action   = ["s3:ListBucket"],
-        Effect   = "Allow",
-        Resource = "arn:aws:s3:::acme-customer-records-prod-${local.acct}-${local.region}"
-      },
-      {
-        Action   = ["s3:GetObject", "s3:PutObject"],
-        Effect   = "Allow",
-        Resource = "arn:aws:s3:::acme-customer-records-prod-${local.acct}-${local.region}/*"
-      },
       {
         Action   = ["s3:GetObject"],
         Effect   = "Allow",
         Resource = "arn:aws:s3:::acme-payments-backups-prod-${local.acct}-${local.region}/*"
       }
     ]
```
Current resources are `aws_iam_role_policy` and `aws_iam_role_policy_attachment`. The `inline_policy` and `managed_policy_arns` arguments on `aws_iam_role` are deprecated ([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role)).

- **Console:** the role link, then edit the policy on its permissions tab.
- **What could break:** the app gets "access denied", perhaps weeks later when a monthly job runs. Read-only data usually cannot rule this out (4.1), so the owner must confirm.
- **Confirm:** `aws accessanalyzer check-access-not-granted --policy-document file://policy-after.json --access actions="s3:GetObject",resources="arn:aws:s3:::<BUCKET_NAME>/*" --policy-type IDENTITY_POLICY` ([syntax](https://docs.aws.amazon.com/cli/latest/reference/accessanalyzer/check-access-not-granted.html)). Use this form when the bucket was removed completely. Then rescan: a bucket policy can still let the role in, and the rescan checks that too.

### 5.4 `iam:PassRole` on all roles

Not in the lab. The fix uses the same commands and undo as 5.3. Name the roles and the service:
```json
{
  "Effect": "Allow",
  "Action": "iam:PassRole",
  "Resource": "arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_THAT_MAY_BE_PASSED>",
  "Condition": { "StringEquals": { "iam:PassedToService": "ec2.amazonaws.com" } }
}
```
AWS recommends `iam:PassedToService` and warns against relying on resource tags here ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)).

- **In Terraform:** the same statement in `aws_iam_policy` or `aws_iam_role_policy`.
- **Console:** the role or policy link from 1.2.
- **Finding which roles to list:** look for events that received a role, such as `CreateFunction`. PassRole itself leaves no log (same AWS page).
- **What could break:** the next deployment that passes a role you did not list. It fails later, not at once.
- **Confirm:** `check-access-not-granted` for `iam:PassRole` on the most powerful role's ARN, then rescan.

### 5.5 Public S3 bucket

```bash
# look, and save the old settings (a "no such configuration" error means none were set)
aws s3api get-public-access-block --bucket <BUCKET_NAME> > bpa-before.json
aws s3api get-bucket-policy --bucket <BUCKET_NAME> --query Policy --output text > bucket-policy-before.json

# fix
aws s3api put-public-access-block --bucket <BUCKET_NAME> \
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
```
**Undo:** put the old four values back, or `aws s3api delete-public-access-block --bucket <BUCKET_NAME>` if none were set ([syntax](https://docs.aws.amazon.com/cli/latest/reference/s3api/delete-public-access-block.html)).

**Fix in code** (lab, from line 238). Change the four values **and** remove the public policy:
```diff
 resource "aws_s3_bucket_public_access_block" "backups_block" {
-  block_public_acls       = false
-  block_public_policy     = false
-  ignore_public_acls      = false
-  restrict_public_buckets = false
+  block_public_acls       = true
+  block_public_policy     = true
+  ignore_public_acls      = true
+  restrict_public_buckets = true
 }
-resource "aws_s3_bucket_policy" "public_backups" { ... }
```
Why both: the block does not delete the policy, and "removing a block public access setting causes a bucket or object with a public policy or ACL to again be publicly accessible" ([AWS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)). S3 also refuses to store a public policy while the block is on, so building this code from scratch would fail ([provider docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block)). If the policy has other statements, remove only the public one.

- **Console:** the bucket link, **Permissions** tab, **Block public access**.
- **What could break:** static websites and public downloads. While the policy is public, access from **other AWS accounts** stops too, except AWS services (same AWS page). Roles in the same account keep working.
- **Confirm:** all four values are `true`, then rescan.

### 5.6 Public snapshot

Not in the lab.
```bash
# look
aws ec2 describe-snapshot-attribute --region <REGION> --snapshot-id <SNAPSHOT_ID> --attribute createVolumePermission
# fix
aws ec2 modify-snapshot-attribute --region <REGION> --snapshot-id <SNAPSHOT_ID> \
  --attribute createVolumePermission --operation-type remove --group-names all
# undo: the same command with "--operation-type add"
```
Syntax: [modify](https://docs.aws.amazon.com/cli/latest/reference/ec2/modify-snapshot-attribute.html), [describe](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-snapshot-attribute.html).

- **In Terraform:** no resource describes a public snapshot. `aws_snapshot_create_volume_permission` takes an account ID only ([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/snapshot_create_volume_permission)). So the hole was probably made by hand, and the CLI fix lasts (my reasoning). Prevent the next one with:
```hcl
resource "aws_ebs_snapshot_block_public_access" "this" {
  state = "block-all-sharing"
}
```
([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/ebs_snapshot_block_public_access)). It applies per Region and does not cover images ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/block-public-access-snapshots.html)).
- **Console:** the snapshot link, then **Actions → Snapshot settings → Modify permissions → Private** ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)).
- **What could break:** outsiders who create volumes from it. Named accounts keep access.
- **Treat it as a possible leak, not only a setting.** Copies already made stay with whoever made them (my reasoning). Look in CloudTrail for `SharedSnapshotCopyInitiated` and `SharedSnapshotVolumeCreated` ([AWS](https://docs.aws.amazon.com/ebs/latest/userguide/ebs-modifying-snapshot-permissions.html)).
- **Confirm:** the first command no longer lists the group `all`, then rescan.

**RDS snapshots** can be public too, with a different command ([syntax](https://docs.aws.amazon.com/cli/latest/reference/rds/modify-db-snapshot-attribute.html)):
```bash
aws rds modify-db-snapshot-attribute --region <REGION> --db-snapshot-identifier <DB_SNAPSHOT_ID> \
  --attribute-name restore --values-to-remove all
```

### 5.7 Publicly accessible RDS instance

```bash
# look
aws rds describe-db-instances --region <REGION> --db-instance-identifier <DB_INSTANCE_ID> \
  --query "DBInstances[].[PubliclyAccessible,PendingModifiedValues,VpcSecurityGroups]"
# fix
aws rds modify-db-instance --region <REGION> --db-instance-identifier <DB_INSTANCE_ID> --no-publicly-accessible
# undo: the same command with --publicly-accessible
```
The change happens at once, ignores the "apply immediately" setting, and causes no downtime ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.Settings.html)). **Do not add `--apply-immediately`.** It also applies every other waiting change, which "can cause unexpected downtime" ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_ModifyInstance.ApplyImmediately.html)). Prowler's suggested command includes it ([metadata](https://github.com/prowler-cloud/prowler/blob/master/prowler/providers/aws/services/rds/rds_instance_no_public_access/rds_instance_no_public_access.metadata.json)).

```diff
 resource "aws_db_instance" "db" {
-  publicly_accessible = true
+  publicly_accessible = false
 }
```
([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/db_instance); for Aurora use `aws_rds_cluster_instance`.)

- **Console:** the database link, **Modify**, then the public access setting ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Overview.DBInstance.Modifying.html)).
- **What could break:** anyone connecting from outside the network, such as laptops and reporting tools. The name then resolves to a private address ([AWS](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_VPC.WorkingWithRDSInstanceinaVPC.html)).
- **A trap in the lab.** Port 3306 is open to the world on the group shared by the app and the database. That rule may also be what lets the app reach the database. **First** allow 3306 from the group itself, which is `self = true` in an inline block ([docs](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/security_group)). **Then** remove the public rule (my reasoning).
- **Confirm:** `PubliclyAccessible` is `false`, then rescan.

---

## 6. Which fix to show first

**The rule** (my proposal)

1. Test every candidate change on a copy of the data (4.4). Keep only those that close the path. List the rest under "Lowers the risk but doesn't close the path".
2. Split the keepers into two groups:
   - **At the door:** changes to how someone gets in, such as a network rule or a public setting.
   - **At the data:** changes to what can be reached once inside, such as role permissions.
3. Inside each group, sort by these four questions, using the next one only to break a tie:
   1. Is it least likely to break something? No use seen comes first, then unknown, then in use.
   2. Does it close the most paths?
   3. Is it the smallest change, with a one-step undo?
   4. Is there one clear owner or one known file?
4. Show the best of each group, at most two in total:
   - **Stop it now** is the best change at the door.
   - **Fix the cause** is the best change at the data. It still holds if someone finds another door.

If a group is empty, show one. It is plain sorting with no hidden score, so the card can always say why a fix came first.

**On the lab path**

| | Change | Why |
|---|---|---|
| Stop it now | Narrow the SSH rule | One rule, one-step undo. The database and load balancer share the group but neither uses port 22 |
| Fix the cause | Take the customer bucket out of the role | Protects customer records from entry through port 8080 as well. Needs the owner to confirm |
| Lowers the risk only | Require IMDSv2 | A person with a shell can still get the role's credentials |
| Separate cards | Public backups bucket, database set to public, ports 8080 and 3306 | Different paths |

**Why not calculate the best set for all paths at once?** Choosing the smallest set of changes that breaks every path is as hard as a classic problem called minimum hitting set, and researchers use a greedy method instead ([Jha, Sheyner and Wing](https://www.cs.cmu.edu/afs/cs/project/calder/www/tr02-109.html)). The greedy version is easy to explain: apply the best fix to the copy, search again, repeat. Cleave calculates a minimum cut, but with hand-set costs in a [policy file](https://github.com/Piyush-4007/Cleave), which are hard to justify to a customer.

---

## 7. What an LLM can safely do

### 7.1 The two numbers you gave me

| Claim | Result | Correction |
|---|---|---|
| One-shot Terraform fixes passed a rescan 27% of the time, and 78% with tools ([2607.11390](https://arxiv.org/abs/2607.11390)) | **Confirmed for one scanner only:** 26.6% to 78.4% with Checkov | With Trivy it was 44.8% to 72.4%. One small model (gpt-4o-mini), two deliberately broken repositories |
| Full IAM repairs fell from 84% to 2.5% as test requests rose from 10 to 50 ([2512.09957](https://arxiv.org/abs/2512.09957)) | **Confirmed:** 237 of 282, then 7 of 282 | CodeLlama-7B with extra help and up to five tries. Small open models and made-up requests, so it does not describe today's large models |

### 7.2 Stronger evidence: passing the scanner is not being fixed

- In the first paper, only 135 of 171 sampled fixes that **passed** the scanner (78.9%) were judged really correct. The one-shot model also claimed success far more often than it had it ([2607.11390](https://arxiv.org/abs/2607.11390)).
- **TerraProbe** checked first tries more deeply. With its main model (Gemini 2.5 Flash-Lite, 96 repairs), the target finding vanished 83.3% of the time, but only 10.4% gave a fully clean scan and 39.6% a valid plan ([2606.26590](https://arxiv.org/abs/2606.26590)).
- In the same paper, people checked 14 of that model's fixes to real-world code. Ten were "deceptive": the finding was gone and the weakness was not. In nine of the ten, the model had only moved an IAM `*` to where the scanner no longer looked. GPT-4o and Claude 3.5 Sonnet did no better in a statistically meaningful way (57.1% to 71.4% across the three). The sample is small.
- Repeating repairs broke something that already passed in 13.8% of 5,968 runs, or 3.3% by a stricter count. The authors suggest stopping at the third try ([2608.13404](https://arxiv.org/abs/2608.13404)).
- AWS's own helper for writing IAM policies gives coding assistants results from "deterministic code analysis" ([IAM Policy Autopilot](https://github.com/awslabs/iam-policy-autopilot)).

### 7.3 The split

| Stage | The LLM may | Code must |
|---|---|---|
| First version | Explain the path and the fix in plain words; write ticket text | Write every command and diff from templates; reject any resource ID in the text that is not in the scan; reject the words "safe" and "unused" |
| Later | Suggest a patch to a file the user gave us | Run all the checks below |
| Never | Run a command, decide that something is fixed, or decide that something is unused | |

**Checks on any LLM patch:** only the intended resource and setting changed; no `Deny` statement or condition was dropped (both were real failures in [2512.09957](https://arxiv.org/abs/2512.09957)); `CheckNoNewAccess` and `CheckAccessNotGranted` pass; the path is gone from our graph with no new one; the customer's own `terraform plan` shows only that change. Stop after three tries and hand it to a person.

This fits the owner's decision that the LLM writes text only in the first version.

---

## 8. Recommendation in stages

Each line is one small step that can be approved on its own. The steps need one saved scan of the lab, which only the owner runs.

**Stage 1: the fix card (build this first)**
1. Define the fix record: target, commands to look, fix, undo and confirm, old values, what it closes, evidence of use, and who manages it.
2. Write the SSH template and test it on a copy of the lab's scan data. Done when the SSH path disappears and the tool still reports port 8080, the public bucket and the database setting.
3. Add the role policy template. Done when the path to customer records is gone for both ports and the path to the backups bucket is still reported.
4. Show the card: explanation, console link, commands, Terraform example, ticket text.
5. Add the "who manages this" line, starting with CloudFormation tags and Terraform's default description.
6. Add "what we could see about its use", including "we can't tell".
7. Add the states from 4.5, so a later scan can confirm the fix.
8. Add the other five fixes, one at a time.

**Stage 2: fit their code**
- The user points to a local folder and, if they wish, a state file. Both stay on their machine. The tool shows a real diff with file and line, and writes a patch file.
- Suggested guards, such as blocking public snapshots per Region.
- Links to a short list of Amazon-owned runbooks.

**Stage 3: fit their team**
- Pull requests through an app the customer installs, editing the existing file and never adding a second copy of a resource.
- Jira and ServiceNow. Owner lookup from tags and code owners.

**Stage 4: only if customers ask**
- A separate write role in the customer's account: one narrow action each, approval every time, old state saved, undo tested.

**Never**
- Add write permissions to the scanning role.
- Apply a fix without a person deciding.
- Run, or show as ready to run, a command an LLM wrote.
- Upload a state file.
- Say "safe" or "unused".
- Call it fixed because a finding vanished or a command returned success.
- Publish our own public runbook, or depend on a template bucket we might one day abandon.

---

## 9. What I could not verify

**Not tested**
- No command, Terraform change, runbook or console page was run or opened in an AWS account. Commands follow AWS's documentation and examples.
- Console links: I saw the redirects, not the pages behind them. AWS does not document these formats, so check them before each release.
- That `AWS-DisablePublicAccessForSecurityGroup` fails on the lab's group. This comes from AWS's warning, not a run.
- That the lab shows Terraform's default description and a `terraform-` policy name. This comes from the code.
- OpenTofu looking like Terraform in CloudTrail. This comes from the code.

**Not found**
- A documented link to the "Edit inbound rules" page, to a bucket's Permissions tab, or to CloudShell with a command filled in.
- First-hand Reddit complaints about fixes in any of these products, or any public complaint about Datadog's.
- Independent research on which fix people should be shown first. The rule in section 6 is my proposal.

**Weak sources**
- PeerSpot pages summarise reviews. The remediation-plans critique and the drift-loop example each come from one author.
- Claims by Wiz, Orca and Datadog come from their own pages. I could not try the products.

**Still open**
- Whether leaving out the description in `modify-security-group-rules` clears the old one. The command here always writes one.
- Whether every Pulumi language records the source position.
- Whether `get-bucket-policy-status` still says "public" once the block is on. So section 5.5 confirms with the four settings instead.
- The audit-policy check compares call names only. It ignores any conditions in the policy.

## 10. Method

I opened the primary pages rather than relying on search snippets, except where section 9 says otherwise. Counts marked "my count" come from my own scripts over downloaded pages (work files, not kept in this folder). Issue states are as of 2026-12-24.
