> Copied into the repo on 2026-12-24 as a research note. Facts were checked on that date; re-check anything dated before you rely on it.

# Scaling the scanner: one laptop, one company, hosted service

Research report, 2026-12-24. Section numbers match the seven questions I was given.

## 0. Short answer

The analysis is the same at every stage. Three things change: how the scanner gets in, who shares the API limits with it, and whose data sits next to whose. If the first version stores its data the right way (section 7), each later stage swaps one part and leaves the rest alone.

1. **Access.** Stop taking pasted access keys now. Use `aws login` or an IAM Identity Center profile on a laptop, a read-only role in every account for one company, and a customer role with an external ID for a hosted service. An external ID alone is not enough: in the October 2026 Qubole incident, every AssumeRole request from the attacker included an external ID and succeeded ([Wiz](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild)).
2. **The first limit you will hit is IAM, not EC2.** For some IAM APIs, AWS counts calls against the account that called AssumeRole as well as the target account, and it names third-party access as the example ([AWS](https://aws.amazon.com/blogs/security/how-to-monitor-and-query-iam-resources-at-scale-part-2/)). So the customers of a hosted service would share a limit, and AWS does not publish its size.
3. **Edges.** Do not store "principal can reach resource" pairs. Mark admins with a flag and store grants as patterns. In my synthetic test of 500 accounts this cut 7.9 million edges to 0.24 million.
4. **Storage.** SQLite, then PostgreSQL. Raw evidence goes in files, then S3. The graph is rebuilt in memory for each account. No graph database until a measured need (section 3.3).
5. **Hosted comes last.** Offer a version that runs in the customer's own account first. It removes the standing access that makes a vendor a target.

| | 1. Laptop | 2. One company | 3. Hosted service |
|---|---|---|---|
| Size | 1 to about 10 accounts | about 10 to 500 accounts | many customers, 1,000 to 5,000 accounts |
| Access | `aws login` or Identity Center profile | role in a security account, read-only role in each account by StackSet | customer role with external ID, exact vendor role and fixed source network, or a collector the customer runs |
| Runs on | today's FastAPI, React and SQLite, one worker | one VM with PostgreSQL, plus S3; container workers later | one stack per customer first, shared platform later |
| Graph | in memory, one account at a time | the same, plus a small cross-account graph | the same, per customer |
| Monthly running cost | $0 of infrastructure, about $4 of AI text | about $95 (100 accounts, one VM) to $700 (500 accounts, redundant) | about $2,450 (1,000 accounts) to $4,700 (5,000 accounts), before audit and staff |
| Move on when | a second person needs it, scans must run unattended, or more than about 10 accounts | the first outside organisation's data arrives | |

**How numbers are marked.** *Measured* is a published result from someone's real run. *Vendor* is a company's claim about itself. *My test* is something I ran on synthetic data. *Estimate* is my arithmetic or judgement. Plain statements with a link are documentation. Section 8 lists what I could not verify.

---

## 1. Access at scale

### 1.1 The options

| Option | How long it lasts | Main weakness | Fit |
|---|---|---|---|
| Pasted access keys | until someone deletes them | They sit in the browser, request headers, server memory and possibly logs. AWS says a third party should get a role and never long-term IAM user credentials ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html)). | none |
| `aws login` | refreshed every 15 minutes, up to 12 hours; needs CLI 2.32.0 or later ([AWS](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html)) | It carries whatever the person can do in the console, which may be admin or root | laptop, one account |
| Identity Center profile | 1 hour by default, 12 hours at most per permission set ([AWS](https://docs.aws.amazon.com/singlesignon/latest/userguide/howtosessionduration.html)) | A person has to sign in, so it does not suit unattended scans (estimate) | laptop, people in a company |
| Cross-account role | 15 minutes to 12 hours ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)), but 1 hour when one role assumes another ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html)) | The scanner's own identity becomes the key to every account | company, hosted |
| Collector in the customer's account | its own role, inside the account | The customer has to run and update it | company, hosted |

Older SDKs can use an `aws login` session through `credential_process = aws configure export-credentials --profile NAME --format process` ([AWS](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html)).

### 1.2 What the current code does

Read in the project, not run:

- `backend/api.py` reads access keys from `X-AWS-*` request headers. It also accepts a profile name, has no authentication, allows any web origin, and its documented start command listens on all network interfaces (`--host 0.0.0.0`).
- In profile mode this means another machine on the network could start a scan with the user's AWS profile or read past results. A web page open in the same browser might too, unless the browser blocks local network requests. I did not test this.

Fix this in the first version, whatever the scale: listen on `127.0.0.1`, allow only the frontend's own origin, and require a token created at start-up.

### 1.3 The confused deputy, and what an external ID does

A hosted scanner can assume roles in many customer accounts. If customer B types in customer A's role ARN, the scanner could be tricked into reading A's account for B. That is the confused-deputy problem. The external ID stops it because A's role only answers when the scanner sends A's value ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)).

Rules for it:

- The service generates the value. The customer must not choose it. AWS recommends a unique value for each customer account in a multi-tenant service, and says it is not a secret ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html)).
- At onboarding, try the role with no external ID and with a wrong one. If either works, refuse to save the role ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html)). Repeat the test on a schedule, because customers edit roles later ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/securely-integrating-with-customers-aws-accounts/)).
- Look the value up on the server from the signed-in tenant. Never accept it from the request. Praetorian tested 90 vendors: 37% had implemented the external ID wrongly, and a further 15% did not validate it on the server ([Praetorian, archived](https://web.archive.org/web/20250113091455/https://www.praetorian.com/blog/aws-iam-assume-role-vulnerabilities/), measured).
- Allow an AWS account to belong to one tenant only ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/securely-integrating-with-customers-aws-accounts/)).

**What it does not do.** It does not protect customers when the vendor itself is compromised. Between 14 and 26 October 2026 an attacker used two IAM users in the vendor's AWS account to assume customer roles, with valid external IDs. They then read Lambda variables, Secrets Manager, SSM parameters and S3. Most of the roles were otherwise unused. Wiz says a source IP condition alone would have blocked every role assumption it saw ([Wiz](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild)). BleepingComputer reports tens of affected companies ([BleepingComputer](https://www.bleepingcomputer.com/news/security/hackers-exploit-trusted-aws-access-to-breach-multiple-cloud-environments/)).

### 1.4 What vendors ask customers to deploy

| Vendor | Trust | Read access | Write access |
|---|---|---|---|
| Wiz ([template in GitLab's public repository](https://gitlab.com/gitlab-com/gl-security/security-operations/infrastructure-security-public/aws-account-management/-/blob/main/terraform/aws-wiz-role/wiz_template/wiz-aws-standard-org.json), synced 2026-12-22) | one exact role ARN plus external ID | ViewOnlyAccess, SecurityAudit and about 630 further actions | creates and shares disk snapshots, creates KMS keys; reading customer data is off by default |
| Datadog ([setup](https://docs.datadoghq.com/integrations/guide/aws-manual-setup/)) | role plus an external ID Datadog generates; access keys only for GovCloud and China | its own list, plus SecurityAudit for resource collection | a few, for forwarding logs and events: `logs:PutSubscriptionFilter`, `logs:DeleteSubscriptionFilter`, `s3:PutBucketNotification`, `events:CreateEventBus` |
| Prowler Cloud ([template](https://github.com/prowler-cloud/prowler/blob/master/permissions/templates/cloudformation/prowler-scan-role.yml)) | its account, limited to role names starting `prowler`, plus external ID, 1 hour | SecurityAudit, ViewOnlyAccess and extra reads such as `lambda:GetFunction*` and `logs:FilterLogEvents` | `securityhub:BatchImportFindings` |
| Orca ([unofficial copy from 2023](https://gist.github.com/hisashiyamaguchi/70e0315778ba3aca38deaa15f8497aeb)) | not shown | includes `s3:Get*`, `ssm:GetParameter*` and `kms:Decrypt` on everything | snapshots, `kms:PutKeyPolicy` on everything. **Not verified as current.** |

AWS's own answer for third parties is a role with least privilege and an external ID ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html)). AWS also has a newer approval flow, IAM temporary delegation. It is open only to partners in the ISV Accelerate programme with a Marketplace listing, so it is not available to this project now ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies-temporary-delegation-partner-guide.html)).

### 1.5 Which permissions to request

I compared the three AWS managed policies action by action (published versions, edited 2026-12-09).

| Policy | Actions | Can it read data? |
|---|---|---|
| [ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html) | 3,327 | Yes: S3 objects, SSM parameter values, DynamoDB items, log events, SQS messages, console output |
| [SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) | 1,522 | None of those. It does return EC2 user data, Lambda and ECS environment variables, CodeBuild projects and CloudFormation templates, and these often hold secrets |
| [ViewOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html) | 1,138 | No, but it lacks `iam:GetAccountAuthorizationDetails`, which this scanner depends on |

Recommendation:

- Ship your own policy, generated from the calls the collector makes. Datadog's researchers advise against AWS managed policies here because they are too broad and change without notice ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/securely-integrating-with-customers-aws-accounts/)).
- Add an explicit Deny for data reads: S3 objects, secret values, parameter values, `kms:Decrypt`, DynamoDB items, log events, queue messages, Lambda code, container layers and console output. A Deny still holds if someone later attaches ReadOnlyAccess. A customer can check one short policy and know what the scanner cannot do.
- Never ask for ReadOnlyAccess.
- Store a hash of the granted policy with each scan (section 4.3). A path that disappears because a permission was removed is not a fix.

### 1.6 The scanner is itself a target

| Incident | What happened | Lesson |
|---|---|---|
| Qubole, 2026 ([Wiz](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild)) | IAM users in the vendor's account were used to enter customer accounts | No IAM users on the vendor side. Trust one role, from one network. Alert on your own AssumeRole calls. |
| CircleCI, 2022–23 ([CircleCI](https://circleci.com/blog/jan-4-2023-incident-report/)) | Malware on an engineer's laptop stole a signed-in SSO session; customer environment variables, tokens and keys were taken | Do not hold customer secrets. Staff laptops must not reach production data. |
| Sisense, 2024 ([Krebs](https://krebsonsecurity.com/2024/04/why-cisa-is-warning-cisos-about-a-breach-at-sisense/), citing two unnamed sources) | A credential in a code repository opened S3 buckets holding customer access tokens | No long-lived credentials in code. Encrypt per customer. |
| Trivy, 2026 ([Palo Alto Networks](https://www.paloaltonetworks.com/blog/cloud-security/trivy-supply-chain-attack/)) | An open-source security scanner's releases were poisoned; 75 of 76 version tags of its GitHub Action were moved to malicious code | Sign releases, pin by digest, protect the release pipeline. This applies from stage 1, because users run this tool with AWS access. |

There is a second reason to be careful. A list of working attack paths is more useful to an attacker than the raw configuration. Treat results as the most sensitive data in the system.

### 1.7 Safest option for each stage

**Laptop.** Use the standard AWS credential chain with an `aws login` or Identity Center profile, and remove the key fields. At the start, call `sts:GetCallerIdentity`, show the account and identity, and stop if it is root. Then assume a dedicated read-only role in the same account, which the project supplies as a small CloudFormation template, and use only that role for the scan. Apart from that one step, the tool never uses the person's full permissions.

**One company.**

- Create a role in a dedicated security account and a read-only role in every other account. Roll it out with a service-managed StackSet, which also covers new accounts ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html)). Cartography documents the same hub-and-spoke pattern ([Cartography](https://docs.cartography.dev/modules/aws/config.html)).
- StackSets do not deploy to the management account ([AWS](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html)). Add a separate stack there. Otherwise the most powerful account is a blind spot.
- Do not run the scanner in the management account. AWS advises against workloads there ([AWS](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_best-practices_mgmt-acct.html)).

**Hosted.** Prefer a collector that the customer runs (section 5.7). If you must assume a role, use this trust policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": "arn:aws:iam::<SCANNER_ACCOUNT>:role/<COLLECTOR_ROLE>"},
    "Action": "sts:AssumeRole",
    "Condition": {
      "StringEquals": {"sts:ExternalId": "<random value issued for this AWS account>"},
      "IpAddress": {"aws:SourceIp": ["<fixed address>/32"]}
    }
  }]
}
```

- If calls leave through a VPC endpoint, use `aws:SourceVpce` in place of the IP address ([Wiz](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild) names both).
- Keep the collector role in an AWS account that does nothing else, and pass a session policy that narrows each job ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/securely-integrating-with-customers-aws-accounts/)).
- An exact role ARN is safer than trusting the whole vendor account, but that role can then never be deleted and recreated ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/securely-integrating-with-customers-aws-accounts/)). Choose its name once.

---

## 2. Collection at scale

### 2.1 The limits that matter

| API | Published limit | What it means here |
|---|---|---|
| Most EC2 describe calls | bucket of 100, refilled at 20 a second, per account, Region and action ([AWS](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-throttling.html)) | The customer's own tools use the same bucket. |
| `DescribeInstances`, volumes, snapshots and similar without filter or paging | 50, refilled at 10 a second (same page) | Always page. AWS's example uses 1,000 per page ([AWS](https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-pagination.html)). |
| `DescribeInstances` with paging | 100, refilled at 100 a second (same page) | Not a problem. |
| User data | one `DescribeInstanceAttribute` call per instance, normal bucket | 1,000 instances take 45 seconds at full speed, 10,000 take 8 minutes. At a polite 5 a second: 3 and 33 minutes (estimate). |
| IAM | **not published**; for some APIs counted against the target account, the organisation *and* the account that called AssumeRole; not split by Region ([AWS](https://aws.amazon.com/blogs/security/how-to-monitor-and-query-iam-resources-at-scale-part-2/)) | The first real limit. See 2.2. |
| STS AssumeRole | 600 a second per account and Region, charged to the caller ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html)) | Not a problem. |
| Organizations | `ListAccounts` 8 a second (burst 12); policy lookups 5 a second; `DescribePolicy` 2 a second ([AWS](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html)) | At most 20 accounts a page ([AWS](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListAccounts.html)), so 5,000 accounts take about 30 seconds (estimate). |
| S3 bucket settings | **no published rate found** ([S3 quotas](https://docs.aws.amazon.com/general/latest/gr/s3.html)) | About five calls per bucket. Measure it. |
| CloudTrail `LookupEvents` | 2 a second per account and Region ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html)) | Good for one targeted question, not for polling. |

### 2.2 IAM is the first limit you will hit

AWS's own example is this product: a script in a central security account that assumes a role in 1,000 accounts and calls `GetAccountAuthorizationDetails` in all of them at once. It gets "Rate exceeded". AWS recommends going through accounts one after another and spreading them over 24 hours, about 41 an hour ([AWS](https://aws.amazon.com/blogs/security/how-to-monitor-and-query-iam-resources-at-scale-part-2/)).

What to do:

- **Use the bulk call.** `GetAccountAuthorizationDetails` returns users, groups, roles and policies in pages of up to 1,000 ([AWS](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html)). At about 5 pages an account, 5,000 accounts need 25,000 calls a day, or 0.3 a second. At about 75 separate IAM calls an account it would be 4.3 a second (estimate).
- **Use the credential report for user details.** It gives MFA, key age and last use for all users in one file, and IAM makes a new one at most every four hours ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_getting-report.html)). That replaces several calls per user.
- **Give IAM one lane per hub account.** EC2 and S3 can run in parallel across accounts. IAM should not. At one call a second, 25,000 calls finish in 7 hours (estimate).
- **Include the hub account in the rate-limit key.** A hosted service may later need several hub accounts. Customer-side collectors avoid the problem, because each one calls from inside its own account.

Organizations has a similar trap. Asking for the policies of each account takes about 33 minutes for 5,000 accounts and two policy types. Asking each policy for its targets takes about 2.5 minutes for 200 policies (estimate from the published rates).

### 2.3 Concurrency and retries

- Keep your own token bucket per target account, Region and action, set to about a quarter of the published refill rate (estimate). The rest belongs to the customer's own tools.
- Use the SDK's *standard* retry mode. AWS does not recommend *adaptive* as a general default, and advises against it for a client that serves several tenants or resources ([AWS](https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html)).
- When the SDK gives up on a throttled call, put that piece of work back in the queue with a delay. Do not retry in a tight loop.
- Count calls and stop at a limit. AWSHound has flags for a total (`--max-api-requests`) and for a rate per minute ([source](https://github.com/AWSHound/AWSHound)).
- Get fresh credentials for each piece of work, because a chained role session ends after 1 hour ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html)).
- Raise `RequestLimitExceeded` counts in the scan report. If a customer's account is throttling, halve your own rate.

### 2.4 Alternatives to describe calls

| Source | Cost | How fresh | What it misses | Use it for |
|---|---|---|---|---|
| **AWS Config** aggregator and advanced queries | Aggregators are free ([AWS](https://docs.aws.amazon.com/config/latest/developerguide/aggregate-data.html)). Recording is $0.003 per continuous item and $0.012 per daily item ([AWS](https://aws.amazon.com/config/pricing/)). About $7 a month per account (estimate, section 6.5). | Best effort, usually minutes ([AWS](https://docs.aws.amazon.com/config/latest/developerguide/how-does-config-work.html)); daily mode 24 hours; some default resources up to 12 hours ([AWS](https://docs.aws.amazon.com/config/latest/developerguide/faq.html)) | EC2 snapshots and AMIs are not on the supported list ([AWS](https://docs.aws.amazon.com/config/latest/developerguide/resource-config-reference.html)). No joins and nothing unrecorded ([AWS](https://docs.aws.amazon.com/config/latest/developerguide/querying-AWS-resources.html)). No AWS-managed policy documents ([AWS](https://aws.amazon.com/blogs/security/how-to-monitor-and-query-iam-resources-at-scale-part-1/)). | A cross-check and change history where the customer already pays for it. Do not switch it on for this product. |
| **Resource Explorer** | Free ([AWS](https://aws.amazon.com/resourceexplorer/faqs/)) | Up to 36 hours for the first index ([AWS](https://docs.aws.amazon.com/resource-explorer/latest/userguide/troubleshooting_search.html)) | Metadata only. Search stops at 1,000 results; `ListResources` does not (same page). 5 searches a second ([AWS](https://docs.aws.amazon.com/resource-explorer/latest/userguide/quotas.html)). | An independent count: did the scanner miss a resource type? |
| **Cloud Control API** | No extra charge for AWS types ([AWS](https://aws.amazon.com/cloudcontrolapi/pricing/)) | Live | Lists may return only identifiers, so one more call for each item, and some types need a parent ([AWS](https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html)) | Rare resource types later. Not the main collector. |
| **CloudTrail to EventBridge** | The first copy of management events is free ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html)); $1 per million events sent across accounts ([AWS](https://aws.amazon.com/eventbridge/pricing/)) | About 5 minutes on average for CloudTrail, not guaranteed ([AWS](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/how-cloudtrail-works.html)) | In rare cases an event is not delivered ([AWS](https://docs.aws.amazon.com/eventbridge/latest/ref/event-delivery-level.html)); duplicates are possible ([AWS](https://aws.amazon.com/cloudtrail/faqs/)); needs a trail ([AWS](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html)) | A hint about what to read again. |

### 2.5 Combining full scans and change-driven rescans

**An event is a hint. It is never evidence.** The rule is "something may have changed, so read it again", and only the new reading is stored.

1. A full scan runs every day and is the source of truth.
2. An event marks a resource as needing a new reading.
3. Wait two to five minutes and merge repeats. Reacting to each event with its own IAM call can itself cause throttling ([AWS](https://aws.amazon.com/blogs/security/how-to-monitor-and-query-iam-resources-at-scale-part-1/)), and a fresh change may not be visible yet ([EC2](https://docs.aws.amazon.com/ec2/latest/devguide/eventual-consistency.html), [IAM](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html)).
4. Read the resource again and store it as a new observation. For any IAM change, re-run the bulk IAM call for that account.
5. Recompute only what depends on it (section 3.5).
6. When the next full scan finds a change that no event reported, count it. This **missed-change rate** tells you whether the event path can be trusted. Do not lengthen the full-scan interval until it has stayed near zero for a month.

Datadog works in a similar way: it polls, and uses CloudTrail events to refresh resources between polls ([Datadog](https://docs.datadoghq.com/integrations/amazon_web_services/)). Leave step 2 onwards out until users ask for results fresher than a day.

### 2.6 A consistent snapshot when a scan takes an hour

AWS offers no "read everything as of 10:00". A snapshot is a set of readings taken at different times, so the design has to admit that and shrink the gap where it matters.

1. **Record the time of every reading** (`observed_at`) and the start and end of each snapshot.
2. **Read each account in one go.** Several accounts can run side by side, but one worker should start and finish an account without a break. Most hops stay inside an account, so a window of a few minutes there matters more than the hours for the whole company.
3. **Read IAM first and again at the end.** It is only a few calls. If the hash differs, use the second reading and evaluate again.
4. **Resolve loose ends.** If an instance names a security group or role that was not collected, read that item by ID, twice, with a pause. If it is still missing, mark the link as unknown and do not guess.
5. **Check the window.** Where permitted, ask `LookupEvents` for changes made during the window and re-read what they touched.
6. **Confirm before reporting.** For each path about to be shown, read its few resources again and evaluate it again if anything changed. One hundred paths of six hops need at most 600 calls. Every reported path then rests on readings minutes apart, although the scan took hours.
7. **Publish once.** Write the new snapshot to the side, then switch a single "current" pointer. Prowler does this: it builds a temporary graph for each scan and swaps it in when ready ([source](https://github.com/prowler-cloud/prowler/blob/master/api/src/backend/tasks/jobs/attack_paths/scan.py)).

All of these except step 5 are cheap enough for the first version.

### 2.7 What the scan adds to the customer's bill

At 600 calls per account per day (estimate), GuardDuty would charge about $0.07 a month per account, and each additional paid CloudTrail copy about $0.36. Unit prices are $0.000004 and $0.00002 per event ([GuardDuty price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonGuardDuty/current/us-east-1/index.json), [CloudTrail price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSCloudTrail/current/us-east-1/index.json)). For 5,000 accounts that is about $360 and $1,800 a month. Datadog warns its customers about the same effect ([Datadog](https://docs.datadoghq.com/integrations/amazon_web_services/)). Say so in your own documentation.

---

## 3. Storage and compute

### 3.1 How much data

| | 1 account | 100 accounts | 5,000 accounts |
|---|---|---|---|
| Resource records | 1,500 | 150,000 | 7.5 million |
| Raw JSON per scan | 3 MB | 300 MB | 15 GB |
| Raw, compressed, per scan | 0.4 MB | 38 MB | 1.9 GB |
| Raw, compressed, 90 daily scans | 34 MB | 3.4 GB | 169 GB |
| Database, one scan | 2 MB | 225 MB | 11 GB |
| Database, 90 days, changed rows only | 12 MB | 1.2 GB | 62 GB |
| Database, 90 days, a full copy each day | 200 MB | 20 GB | 1 TB |
| Edges, one per principal and resource | 21,000 | 2.1 million | 105 million |
| Edges in memory, NetworkX style | 5 MB | 0.5 GB | 24 GB |
| Grants stored as patterns | 500 | 50,000 | 2.5 million |
| API calls per scan | 600 | 60,000 | 3 million |

All of this is **estimate**. Assumptions: 1,500 records per account, 2 KB of raw JSON per record including policies and user data, 8:1 compression, 1.5 KB per database row, 5% of records changing per day, and 21,000 edges per account from AWSHound's published run. Large accounts can be 10 to 100 times bigger.

**My test** of the assumptions, on synthetic records modelled on the examples in the [AWS CLI documentation](https://github.com/aws/aws-cli/tree/develop/awscli/examples): 1,063 bytes per record, 11:1 compression, and 1,435 bytes per SQLite row with its key. Synthetic data compresses better than real data, so I planned with 8:1. One trap showed up: an SQLite `WITHOUT ROWID` table doubled the size to 2,782 bytes per row. Use an ordinary table with a unique index.

The totals are small. Even 5,000 accounts fit in one PostgreSQL server and a cheap S3 bucket, provided that pairs are not stored as edges.

### 3.2 Where each kind of data lives

| Data | Laptop | Company and hosted | Rule |
|---|---|---|---|
| Raw responses | compressed files | S3, encrypted, with expiry | Written once, never edited, secrets removed first |
| Normalised resources | SQLite, a full copy per scan | PostgreSQL | From stage 2, a new row only when the content changes |
| Coverage record | SQLite | PostgreSQL | One row per API operation, with its status |
| Grants, policy groups | SQLite | PostgreSQL | Rebuilt from normalised data |
| Graph | memory | memory in a worker | Never the source of truth; can always be rebuilt |
| Paths and findings | SQLite | PostgreSQL | Point at a snapshot and at rule versions |
| AI text | SQLite | PostgreSQL | Separate table, safe to delete and create again |

Today's `backend/scan_store.py` has a single `scans` table with the service, the Region and the model's JSON answer. It has no account ID, raw evidence, collector version or rule version, so an old result cannot be reproduced or fairly compared. This is the largest gap against section 7.

### 3.3 When an in-memory graph is no longer enough

Size is unlikely to be the reason. An average account is about 21,000 edges, or 5 MB. The main session's benchmark (synthetic; not re-run by me) put 1 million nodes and 2.54 million edges in 761 MB with NetworkX. That is about 300 bytes per edge including nodes. My own test gave 230 bytes per edge. AWSHound's whole 500-account graph of 10.5 million edges would therefore need about 2.4 to 3.1 GB, and far less when grants are stored as patterns.

Many people asking new cross-account questions interactively is the more likely reason. Move in this order:

| Step | Trigger (estimate) | Change |
|---|---|---|
| 1 | Building or searching the company graph takes over 10 minutes, or half the worker's memory | NetworkX to rustworkx. In the main session's benchmark it built 55 times faster (0.12 s against 6.6 s) and searched 5 times faster (0.29 s against 1.4 s). |
| 2 | 95% of interactive questions no longer finish within 2 seconds | Store the cross-account graph in PostgreSQL and use [recursive queries](https://www.postgresql.org/docs/current/queries-with.html), or a graph layer on PostgreSQL such as [DAWGS](https://github.com/SpecterOps/DAWGS) |
| 3 | Step 2 is still too slow, or customers need to write their own graph queries | A graph database. Amazon Neptune starts at about $403 a month for two `db.r8g.large` ([price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonNeptune/current/us-east-1/index.json), storage and I/O extra). |

BloodHound's makers now say PostgreSQL has "significant advantages over Neo4j" for query performance in their product ([BloodHound CE documentation](https://bloodhound.specterops.io/get-started/custom-installation), vendor). A graph database is a choice, not a requirement, for attack paths.

### 3.4 How real systems do it

| System | What is published | Lesson |
|---|---|---|
| **AWSHound** ([SpecterOps](https://specterops.io/blog/2026/08/19/awshound-opensource-aws-opengraph-collector/), measured, one run) | Over 500 accounts, about 160,000 nodes, about 10.5 million edges, 15 minutes of processing, 13 of them building edges. 156 kinds of edge, 36 usable for paths. | Edges are the cost. Most edge kinds are facts, not attack steps. |
| **Prisma Cloud** ([AWS blog](https://aws.amazon.com/blogs/database/how-prisma-cloud-built-infinity-graph-using-amazon-neptune-and-amazon-opensearch-service/), vendor) | Over 400 million nodes and 300 million edges a day in its busiest Region. For some customers over 60% of the data is not connected to anything. | Fewer edges than nodes is possible. Attributes live in OpenSearch, and only what needs traversal goes to Neptune. |
| **Wiz** ([AWS case study](https://aws.amazon.com/solutions/case-studies/wiz-neptune/), vendor) | Hundreds of billions of relationships and hundreds of Neptune clusters in more than 20 Regions. Data goes to Aurora first; only the required security data goes to Neptune. | The graph is a derived copy, even at the largest scale. Clusters are split. |
| **Prowler app** ([source](https://github.com/prowler-cloud/prowler)) | PostgreSQL, a Redis-type queue, and a Neo4j-type database with [one graph database per customer](https://github.com/prowler-cloud/prowler/pull/9955). Comments say scans on large tenants can run for more than a day. | The closest comparison. Its bug history is in section 4.5. |
| **BloodHound Enterprise** ([security overview](https://bloodhound.specterops.io/get-started/security-boundaries/enterprise-security-overview), vendor) | A separate database, API and interface for each customer | Single-tenant is a respectable design for this kind of data. |
| **Cartography** ([operations notes](https://github.com/cartography-cncf/cartography/blob/master/docs/root/ops.md)) | One Neo4j, accounts read one after another. The same resource type must not be synced twice at once for one account, because clean-up can delete the other job's data. | Never let "not seen this time" delete data by itself. I found no published numbers from large companies. |
| **JupiterOne** ([Neo4j story](https://neo4j.com/customer-stories/jupiterone/), vendor) | Hundreds of millions of nodes, billions of relationships; gave up running two stores side by side | Two sources of truth are expensive. |
| **Datadog** | Product posts only ([security graph](https://www.datadoghq.com/blog/datadog-security-graph/)) | No engineering numbers found. |

### 3.5 Stopping the edge explosion

**My test.** 500 synthetic accounts, each with about 99 principals and 210 resources. The pairwise count per account is 15,900 in the base case and 23,900 with many admins, so AWSHound's published average of 21,000 falls between the two.

| Design | Few admins (4%) | Base case (12%) | Many admins (20%) |
|---|---|---|---|
| A. One edge per principal, resource and capability | 3.6 million | 7.9 million | 12.0 million |
| B. A, with one edge to "account admin" for each admin | 2.0 million | 2.8 million | 2.9 million |
| C. B, with identical principals grouped | 1.1 million | 1.2 million | 1.2 million |
| D. C, with grants stored as resource patterns | 0.27 million | 0.24 million | 0.22 million |
| D against A | 13 times fewer | 33 times fewer | 54 times fewer |

In the base case admins cause 64% of all edges, and broad or read-only policies another 31%.

How to get there, most useful first:

1. **Admin is a flag, not edges.** Give an admin principal one edge to an "account admin" node. When someone asks who can reach a bucket, answer "these 4 principals, plus any of 12 admins".
2. **Store the grant, not its result.** One row means: this policy group may do these actions on this resource pattern, under these conditions. Expand it only while a search runs, and only for the starting points and targets that matter.
3. **Match by pattern.** Index grants by service, resource type and the fixed start of the ARN, then run the exact match. *My test*: 3,000 grants against 20,000 resources gave the same answer for all 3,000 with 5.5% of the comparisons, in 0.34 seconds against 4.3.
4. **Group principals with identical inputs.** This mostly saves evaluation time: 6,100 to 28,811 distinct policy sets for about 50,000 principals, depending on how much accounts share. *Trap:* two principals are only equal if their permission boundary, organisation policies and conditions are equal too. Policies that use `aws:PrincipalTag` or `${aws:username}` must not be grouped.
5. **Keep facts apart from attack steps.** "Instance is in subnet" is a fact. "Can start a session on instance" is a step. Search only the steps.
6. **Split by account, then join.** Cross-account edges come from a short list: role trust, resource policies that name another account, network peering and shared resources, and organisation administration. For each account keep only its entry and exit points, and join those. Represent "anyone in the organisation" and "account root" as one node each. Do not turn them into every principal.
7. **Recompute only what changed.** The result for a policy group depends on its inputs, the set of matching resources and the evaluator version. If none of the three changed, reuse it.

AWSHound shows the difference between computing and storing. Its evaluator already avoids repeating work for identical policies, but it still writes one edge per allowed principal for each resource ([source](https://github.com/AWSHound/AWSHound), `internal/eval/permissions.go` and `internal/build/edges/spec_driver.go`, my reading).

### 3.6 Are the main session's proportions reasonable?

Its model has 5,000 accounts with 150 roles and 600 resources each, giving 31.7 million pairs against 5.5 million with shared patterns and an admin flag.

| | Main session's model | Published or my test |
|---|---|---|
| Saving | 5.8 times | 6.5 times for design C, the closest match. Design D goes further, to 33 times. |
| Pairwise edges per account | 6,340 | about 21,000 (AWSHound, measured average) |
| Edges per node, pairwise | 8.5 | 66 (AWSHound); 0.75 (Prisma Cloud; it does not say how permissions are stored) |
| Compact size per account | 1,100 | 2,449 for design C, 481 for design D |

**The saving is reasonable and slightly cautious. The absolute pairwise number is probably too low.** At AWSHound's average, 5,000 accounts would give about 105 million edges, 3.3 times more. Part of the gap may be a counting difference, because AWSHound can store several kinds of edge for one pair and the model may count each pair once. AWSHound's figure also comes from a single environment. Plan for 105 million if you store pairs, and for 2.5 to 5.5 million if you do not.

---

## 4. Reliability and correctness

### 4.1 Jobs

- **The unit of work is one API operation in one account and Region.** Its key is the snapshot, account, Region and operation. A repeated run writes to the same file name and the same row, so running twice does no harm. At-least-once queues such as SQS can deliver a message twice ([AWS](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/standard-queues-at-least-once-delivery.html)).
- **PostgreSQL is enough as a queue.** Five thousand accounts at 60 units each is 300,000 units a day, or 3.5 a second (estimate). `FOR UPDATE SKIP LOCKED` exists for several workers reading a queue-like table ([PostgreSQL](https://www.postgresql.org/docs/current/sql-select.html)). Move to SQS when tenants must not slow each other down. Its [fair queues](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-fair-queues.html) are made for that.
- **Keep units short.** SQS hides a message for at most 12 hours ([AWS](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-visibility-timeout.html)), and Celery on Redis runs a task again when its timeout passes ([Celery](https://docs.celeryq.dev/en/stable/getting-started/backends-and-brokers/redis.html)). Units of seconds or minutes avoid both problems.
- **Analysis starts when every unit has finished, failed or passed a deadline.** One stuck account must not block the others.

### 4.2 Partial failures

Every unit ends in one of these states: `ok`, `denied`, `throttled`, `failed`, `region_disabled` or `not_attempted`. Three rules follow.

1. **"Not collected" is never "not there".** An empty list counts as empty only when its unit is `ok`.
2. A path that depends on a unit that is not `ok` is reported as unknown, with the missing permission named.
3. When a unit fails, show the last good reading marked as old. Do not drop it.

Some calls run once per item, such as a bucket policy or an instance's user data. Record the gaps per item there: one bucket can refuse while 49 others answer.

### 4.3 Reproducing an old result

Store these with every result: snapshot ID; collector version; hash of the granted permissions; schema version; rule pack version; IAM evaluator version; date of the AWS action reference data; and, for text, the model and prompt version. Also keep the text of AWS-managed policies as they were on the day, since AWS changes them without notice ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/securely-integrating-with-customers-aws-accounts/)).

The test for this is simple: run the analyser again on a saved snapshot and compare. The paths must be identical, byte for byte. Put it in the automated tests from the first version. It works without AWS access. The AI text will differ between runs, so keep it out of the comparison.

### 4.4 Comparing two scans

A path can appear or disappear for three reasons: the environment changed, the scanner's view changed, or the rules changed. Say which one.

| Seen | Units `ok` in both scans | Same rules and evaluator | Report as |
|---|---|---|---|
| Path gone | yes | yes | Fixed or removed |
| Path gone | no | any | Not re-checked; stays open |
| Path gone | yes | no | Rule change: run the new rules on the old snapshot to decide |
| New path | yes | yes | New |
| New path | not in the older scan | any | Newly visible |
| Same path, different evidence | yes | yes | Changed |

Give each path a stable fingerprint: a hash of the rule ID and the ordered hops, without times, severity or text. SARIF, the common format for scan results, has the same ideas: `partialFingerprints`, and a `baselineState` of new, unchanged, updated or absent ([SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)). Use its words.

**A trap for EC2.** Instances in an Auto Scaling group are replaced all the time and get new IDs. If the fingerprint uses the instance ID, every replacement looks like one path fixed and one path new. Use the group or launch template as the hop, and list the current instances as evidence.

### 4.5 What went wrong in real systems

| Problem | Where | Rule |
|---|---|---|
| Findings silently dropped because a node was keyed by short ID and not by ARN | [Prowler 10839](https://github.com/prowler-cloud/prowler/pull/10839) | Full identity on every record |
| Rows silently lost by `ON CONFLICT DO NOTHING` | [Prowler 10724](https://github.com/prowler-cloud/prowler/pull/10724) | Count what you write and compare |
| A repeated queue message duplicated findings in exported reports | [Prowler 12097](https://github.com/prowler-cloud/prowler/pull/12097) | Fixed keys for each unit |
| A query joined every node with every resource and timed out on accounts with many roles | [Prowler 12136](https://github.com/prowler-cloud/prowler/pull/12136) | Never pair everything with everything |
| A tenant filter was missing | [Prowler 10722](https://github.com/prowler-cloud/prowler/pull/10722) | The database enforces isolation, not each query |
| Clean-up for one account removed other accounts' data | [Cartography 503](https://github.com/cartography-cncf/cartography/issues/503) | Clean up only inside your own account's scope |
| A denied call, a timeout or a TLS error returns an empty list, and clean-up then removes the existing instances | Cartography [`util.py`](https://github.com/cartography-cncf/cartography/blob/master/cartography/util.py) and [`instances.py`](https://github.com/cartography-cncf/cartography/blob/master/cartography/intel/aws/ec2/instances.py), my reading, not run | Section 4.2, rule 1 |

---

## 5. Security and trust for a hosted version

### 5.1 Keeping customers apart

| Model | Meaning | For this product |
|---|---|---|
| Silo | One stack per customer | **Start here.** It is the same package as the self-hosted version, and a missing filter cannot leak data between customers. BloodHound Enterprise does this ([overview](https://bloodhound.specterops.io/get-started/security-boundaries/enterprise-security-overview)). |
| Bridge | One server, one schema or database per customer | A middle step |
| Pool | Shared tables with a tenant column | Move here at about 20 customers. My cost model has a fixed cost of about $2,000 a month for the shared platform, which equals about 20 small single-customer stacks (estimate). |

If you use shared tables, let PostgreSQL enforce the separation with row-level security. Table owners skip these rules unless `FORCE ROW LEVEL SECURITY` is set, and superusers always skip them ([PostgreSQL](https://www.postgresql.org/docs/current/ddl-rowsecurity.html)). Connect as a user that owns nothing ([AWS](https://aws.amazon.com/blogs/database/multi-tenant-data-isolation-with-postgresql-row-level-security/)). Prowler uses `FORCE` with a tenant setting ([source](https://github.com/prowler-cloud/prowler/blob/master/api/src/backend/api/rls.py)).

### 5.2 Encryption

One KMS key per customer costs $1 a month plus $0.03 per 10,000 requests ([AWS](https://aws.amazon.com/kms/pricing/)). It limits what one leaked permission exposes, and deleting a customer's key makes every copy encrypted with it unreadable. On a laptop, rely on disk encryption and strict file permissions.

### 5.3 Retention and deletion

Suggested defaults (estimate): raw evidence 30 days, normalised data 90 days, findings one year, access logs one year. Let the customer shorten them. On leaving, delete the customer's data and key, and provide a record of it. Do not keep raw data "just in case"; it is what an attacker would want.

### 5.4 Audit logs

Log every read of a customer's results, every role assumption, every export and every staff access. Store the logs where the application cannot change them. Alert when your collector role is used from an unexpected network, which is the signal that mattered in the Qubole case ([Wiz](https://www.wiz.io/blog/qubole-cross-account-access-abused-in-the-wild)). Show customers their own log.

### 5.5 Secrets that turn up in collected data

They will turn up. AWS says user data is not protected by authentication or encryption and should not hold passwords ([AWS](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html)), and recommends Secrets Manager over environment variables for credentials ([AWS](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html)). Those warnings exist because people do it anyway.

- **Remove secrets in the collector, before anything is written.** Sources: user data, launch template user data, Lambda and ECS environment variables, CloudFormation templates and parameters, CodeBuild variables, tags and descriptions.
- Store where the secret was found, its type and a keyed hash, never the value. The same secret in two places then still matches, and the hash is useless to others without the key.
- For user data, keep the detections and a hash of the script. Do not keep the script.
- The raw evidence is then "raw after redaction". Record the redactor's version with it.
- Never send user data, variables or policy text to the language model.

### 5.6 What buyers expect

The closest comparison is Prowler Cloud. It lists SOC 2 Type II, an AWS Foundational Technical Review, AES-256 at rest and TLS 1.2 or later ([Prowler](https://docs.prowler.com/security)), and a stable outbound address that customers can allow ([Prowler](https://docs.prowler.com/security/networking)).

- **SOC 2.** Audit fee: a median Type 2 quote of $9,000 for up to 50 employees ([SOC 2 Auditors](https://soc2auditors.org/insights/soc-2-audit-cost-for-startups/)). The same page cites $25,000 to $50,000 for the first year with everything included. Another firm says $30,000 to $150,000 ([Bright Defense](https://www.brightdefense.com/resources/soc-2-certification-cost/)). All of them sell in this market. The standard is also moving: the AICPA has published drafts of 2027 criteria ([AICPA](https://www.aicpa-cima.com/resources/landing/system-and-organization-controls-soc-suite-of-services)).
- **Also expect** single sign-on, a penetration test report, a list of subcontractors, a data processing agreement and a choice of Region (estimate, from common practice).
- **The AI provider is a subcontractor.** Claude Opus 5.6 and the Fable 5 models need 30-day data retention unless the organisation qualifies for an exemption. For models outside that group, conversation content is not retained by default. Retained data is not used for training without permission ([Anthropic](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention)). Offer an "AI text off" switch. The product must be complete without it, which fits the decision that the model only writes text.

### 5.7 Where the collector runs

| Option | What leaves the customer | Trade-off |
|---|---|---|
| **A. Customer runs everything** | Nothing | No standing access and almost no compliance work for you. You support many installations. |
| **B. Collector and analyser in the customer's account; only findings leave** | Path descriptions, resource names | Central view and history without raw data. New rules must be run again on the customer's side, and support is harder without the evidence. |
| **C. Collector in the customer's account; redacted configuration leaves** | Inventory and policies | You can re-run rules centrally, but you now hold a map of the customer. |
| **D. You assume a role** | A standing key to the account, plus everything in C | Easiest to try, highest risk |

This is normal in the market. Prowler sells a version that runs in the customer's account with "no access" for Prowler ([Prowler](https://docs.prowler.com/security)). Datadog ([agentless](https://docs.datadoghq.com/security/cloud_security_management/setup/agentless_scanning)), Wiz ([agentless scanning](https://www.wiz.io/blog/the-wiz-approach-to-agentless-scanning)) and Tenable ([in-account scanning](https://docs.tenable.com/cloud-exposure/Content/core-concepts/vulnerability-management/vulnerability-management-in-account-scanning.htm)) offer customer-side scanning for disk contents.

**Recommendation: A now, B as the first paid version, D only when customers ask for it.** The order suits a very small team. A and B also avoid the shared IAM limit from section 2.2.

A customer-side collector should only make outbound connections, show the customer exactly what it will send, and update from signed releases pinned by digest. The Trivy incident is the reason for the last point (section 1.6).

---

## 6. Stages, triggers and running cost

Prices are US list prices for us-east-1 from AWS's public price files (dated 2026-11-27 to 2026-12-18), with 730 hours a month. The model is `calc/plan.py`; every input is at the top of the file. Staff time is not included.

### 6.1 Stage 1: laptop

- **Components:** FastAPI, React, SQLite, compressed raw files, one worker process, graph in memory.
- **Left out:** queue, PostgreSQL, tenants, events, schedules, graph database, cloud hosting.
- **Cost:** no infrastructure. AI text at about $0.064 for each explained path (6,000 tokens in, 2,000 out, Claude Opus 5.6 at $4 and $20 per million, [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing)). Twenty paths a day cost about $39 a month if all are written again daily, or about $4 if only the 10% that changed are.
- **Move on when any of these is true:** a second person needs the results; a scan has to run while the laptop is closed; there are more than about 10 accounts; a full scan takes over 2 hours; two scans need to write at the same time.

### 6.2 Stage 2: one company

- **Components:** a dedicated security account; hub role and StackSet roles; PostgreSQL; S3; a job table; company single sign-on.
- **Start with one VM.** It runs the same containers as the laptop. People reach it through SSM port forwarding, so it needs no public entrance. At 10 minutes an account and three accounts at a time, 100 accounts take under 6 hours a day (estimate).
- **Left out:** shared tenancy, graph database, event-driven updates, SQS, Kubernetes.

| Line, per month | 100 accounts, one VM | 100 accounts, containers | 500 accounts, redundant |
|---|---|---|---|
| API and interface | $66 (`m8g.large`, runs everything) | $29 | $58 |
| Scan workers | included | $14 (3 minutes an account) | $236 (10 minutes an account) |
| PostgreSQL | on the VM, $8 for 100 GB of disk | $53 (`db.t4g.medium`) | $268 (`db.m8g.large`, two zones) |
| Raw evidence in S3 | $1 | $1 | $5 |
| Load balancer, NAT, fixed address | $4 | $59 | $61 |
| Keys, secrets, logs | $4 | $34 | $34 |
| AI text for new or changed paths | $13 (200 paths) | $13 | $32 (500 paths) |
| **Total** | **about $95** | **about $203** | **about $694** |

**Reality check.** Prowler publishes running costs for its customer-hosted product: about $400 a month as a base and about $0.50 for each hour of scanning, with about 10 minutes for an account of up to 2,000 resources ([Prowler](https://docs.prowler.com/getting-started/products/prowler-private-cloud-aws-marketplace), vendor estimate). My worker costs $0.09 an hour. At Prowler's rate the 500-account scans would cost about $1,250 a month and the total about $1,700. **Treat my figures as the low end.**

Add parts one at a time, inside this stage:

| Add | When (estimate) |
|---|---|
| Container workers | the daily scan uses more than half of its time window |
| Event-driven rescans | users need results fresher than 24 hours |
| A second hub account | over 1% of IAM calls are throttled although scans are spread over 24 hours |
| Graph database | section 3.3, step 3 |

- **Move on when:** any outside organisation's data arrives. This is a rule about trust, so it applies from the first customer, whatever the size.

### 6.3 Stage 3: hosted

- **3a. One stack per customer.** Ten customers of 100 accounts: about 10 × $95 to $203, so $950 to $2,030 a month, plus a small shared control plane. Same software as stage 2.
- **3b. Shared platform**, from about 20 customers:

| Line, per month | 10 customers, 1,000 accounts | 50 customers, 5,000 accounts |
|---|---|---|
| API and interface | $87 | $87 |
| Scan workers, 10 minutes an account daily | $472 | $2,362 |
| PostgreSQL, two zones, 500 GB | $813 | $813 |
| S3 | $10 | $49 |
| Load balancer, NAT, addresses | $148 | $164 |
| Queue, keys, secrets | $61 | $101 |
| Logs, detection, staging (allowances) | $800 | $800 |
| AI text | $64 | $320 |
| **Total** | **about $2,450** | **about $4,700** |
| Per account | $2.45 | $0.94 |

At Prowler's scan rate these columns would be about $4,500 and $15,000. A daily scan of 5,000 accounts at 10 minutes each needs 35 workers running all day.

Scan time and frequency drive this cost, not storage or the database (estimate, 5,000 accounts):

| Change | Monthly total |
|---|---|
| 3 minutes an account | $3,040 |
| 10 minutes an account (the table above) | $4,700 |
| 25 minutes an account | $8,240 |
| 10 minutes, scanned weekly | $2,670 |
| 10 minutes, scanned four times a day | $11,780 |

- **Compliance:** $25,000 to $50,000 in the first year (seller's figure, section 5.6) is $2,100 to $4,200 a month. For a small service that is as much as the servers, or more.
- **What the market pays:** Prowler lists $125 per account per month, or $2,000 for 25 accounts ([Prowler](https://docs.prowler.com/getting-started/products/prowler-private-cloud-aws-marketplace)).
- **Components:** dedicated outbound account, worker pools, queue with fair sharing, row-level security, a key per customer, audit log, deletion process, staging copy.
- **Left out until asked for:** several Regions, disk scanning, automatic fixes, customer-written queries.

Most of what this stage adds is operations, compliance and support. The analysis work is done in stages 1 and 2.

### 6.4 Measure from the first version

The triggers only work if these are recorded for every scan: duration, API calls and throttles by service, records and edges per account, peak memory, database size, and the share of units that are not `ok`.

### 6.5 AWS Config, if someone suggests switching it on

With 1,500 recorded resources and 5% changing each day: $4.50 for the first recording, then about $6.84 a month per account in continuous mode or $27.36 in daily mode. Daily mode is cheaper only for resources that change more than four times a day. At 5,000 accounts, continuous mode is about $34,000 a month (estimate from [Config prices](https://aws.amazon.com/config/pricing/)).

### 6.6 Inputs, so you can recalculate

Published unit prices, us-east-1:

| Item | Price | Source |
|---|---|---|
| Fargate, ARM | $0.03238 per vCPU-hour, $0.00356 per GB-hour | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonECS/current/us-east-1/index.json) |
| EC2 `m8g.large`, Linux | $0.08976 per hour | [EC2 on-demand price file](https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/US%20East%20%28N.%20Virginia%29/Linux/index.json) |
| EBS gp3 | $0.08 per GB-month | [EBS pricing](https://aws.amazon.com/ebs/pricing/) |
| RDS PostgreSQL | `db.t4g.medium` $0.065, `db.m8g.large` two zones $0.336, `db.r8g.xlarge` two zones $0.956 per hour; storage $0.115 or $0.23 per GB-month | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonRDS/current/us-east-1/index.json) |
| S3 | $0.023 per GB-month, $0.005 per 1,000 writes | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonS3/current/us-east-1/index.json) |
| Load balancer | $0.0225 per hour plus $0.008 per capacity unit-hour | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSELB/current/us-east-1/index.json) |
| NAT gateway | $0.045 per hour plus $0.045 per GB | [VPC pricing](https://aws.amazon.com/vpc/pricing/) |
| Public IPv4 address | $0.005 per hour | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonVPC/current/us-east-1/index.json) |
| SQS | $0.40 per million requests | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSQueueService/current/us-east-1/index.json) |
| KMS | $1 per key-month, $0.03 per 10,000 requests | [KMS pricing](https://aws.amazon.com/kms/pricing/) |
| Secrets Manager | $0.40 per secret-month | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AWSSecretsManager/current/us-east-1/index.json) |
| CloudWatch Logs | $0.50 per GB | [price file](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonCloudWatch/current/us-east-1/index.json) |
| Claude Opus 5.6 | $4 in, $20 out per million tokens; half price in batches | [Anthropic](https://platform.claude.com/docs/en/about-claude/pricing) |

My estimates, in the order they affect the total:

| Input | Value |
|---|---|
| Minutes per account per scan | 3 or 10, as stated in each table |
| Full scans | one a day, 30.4 days a month |
| Worker size | 2 vCPU, 8 GB, one account at a time |
| Stage 3 allowances | $300 for logs and detection, $500 for a staging copy |
| Paths explained | 200 to 500 a month in stage 2, 100 per customer in stage 3 |
| Tokens per explanation | 6,000 in, 2,000 out |
| Raw files | 60 per account per scan, 90 days kept |
| Data per account | as in section 3.1 |

The cost of an explanation follows the model's price: about $0.064 on Opus 5.6, $0.032 on Sonnet 5.6 and $0.002 on Haiku 5.5 with the same token counts. Test the quality before choosing.

---

## 7. Day-one decisions, and what to postpone

### 7.1 Get these right in the first version

1. **Full identity on every record:** tenant, partition, account, Region, service, type and native ID, plus the ARN. Some ARNs leave out the account and Region ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html)); S3 bucket ARNs are an example. For IAM, store the unique ID as well, because a deleted and recreated user has the same name but a different unique ID ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)). Use one constant tenant for now, and `global` as the Region for IAM and Organizations.
2. **Raw evidence, normalised data, conclusions and AI text are separate.** Each can be rebuilt from the one before it.
3. **A coverage record for every API operation,** so "denied" can never look like "empty".
4. **Versions stored with every result** (section 4.3).
5. **The collector and the analyser are separate programs** that meet at a saved snapshot. This makes offline tests, reproducing old results and a customer-side collector possible without a rewrite.
6. **Grants and an admin flag, not pairs** (section 3.5).
7. **Stable fingerprints for paths,** without times or text.
8. **`observed_at` on every record,** and a start and end on every snapshot.
9. **Secrets removed before anything is written.**
10. **No pasted keys.** Standard credential chain, a dedicated read-only role, and a local server that only the local user can reach.
11. **One function answers "give me the records of snapshot X".** Storage can then change from SQLite to PostgreSQL behind it.

A starting schema that covers these:

```sql
snapshot(id, tenant_id, partition, account_id, started_at, ended_at, status,
         collector_version, redactor_version, permission_policy_hash)
unit(snapshot_id, region, service, operation, status, started_at, ended_at,
     pages, record_count, raw_file, raw_sha256, error_code)
unit_gap(snapshot_id, region, service, operation, native_id, status, error_code)
resource(snapshot_id, tenant_id, partition, account_id, region, service, type, native_id,
         arn, unique_id, observed_at, content_sha256, props_json)
policy_group(fingerprint, tenant_id, inputs_json)
principal(snapshot_id, principal_arn, policy_group, is_admin)
access_grant(policy_group, effect, actions, resource_pattern, conditions_json, certainty)
analysis(id, rule_pack_version, evaluator_version, reference_data_date, created_at)
analysis_snapshot(analysis_id, snapshot_id)
path(analysis_id, fingerprint, rule_id, hops_json, certainty, evidence_units)
explanation(path_fingerprint, model, prompt_version, text, created_at)
```

`certainty` is `yes`, `conditional` or `unknown`. A result points at a snapshot, never at "latest". `unit_gap` holds only the items that could not be read. A full copy of `resource` for each scan is fine at stage 1 (about 2 MB per account); decision 11 lets stage 2 store only changes. Stage 2 also adds a table for cross-account edges.

### 7.2 Postpone on purpose

| Postpone | Until |
|---|---|
| Graph database | section 3.3, step 3 |
| PostgreSQL | stage 2 |
| Event-driven rescans | users need results fresher than a day |
| SQS, Kubernetes, several services | tenants slow each other down |
| Shared multi-tenant platform | about 20 customers |
| Hosted role assumption | customers refuse to run a collector |
| SOC 2 | a buyer asks for it in writing |
| Other Regions and services | EC2 in us-east-1 is accurate. Keep the Region field now. |
| AWS Config or Cloud Control API as a source | never as the main source; perhaps as a cross-check |
| Any write permission or automatic fixes | well after stage 2 |
| Disk and object content scanning | not planned; it changes the whole trust question |

---

## 8. Not verified

- **IAM request limits.** AWS does not publish them, or say which IAM APIs count against the calling account. The first multi-account scan should record the rate at which throttling starts.
- **S3 bucket-setting call rates.** No published number found.
- **Orca's current permissions.** Only an unofficial copy from 2023.
- **Datadog's internal scale,** and Cartography's numbers at large companies. Nothing published was found.
- **Whether Cloud Control API calls use the underlying service's limits.**
- **AWSHound's edges per pair.** Not published, so the comparison in 3.6 is partly inference.
- **Real compression, record sizes and change rates.** Mine come from synthetic data or judgement. Measure them on the first real scans.
- **Minutes per account.** I used 3 (a guess for EC2 and its neighbours) and 10 (Prowler's figure for its full checks). This input moves the cost most.
- **SOC 2 costs.** All sources sell audits or tools.
- **The main session's NetworkX and rustworkx timings.** I did not run them again.
- **The local web page risk in 1.2.** Read in the code, not tested.
- **All thresholds marked estimate.** They are starting points.

## 9. Method and files

The calculation scripts named below were throwaway work files and are not kept in this folder. No AWS command or scanner was run, no downloaded code was executed, and no repository was changed.

| File | What it does |
|---|---|
| `calc/plan.py`, `calc/plan.txt` | volumes, scan time and costs, with inputs |
| `calc/edges.py` | the edge comparison in 3.5 |
| `calc/patterns.py` | the pattern matching test in 3.5 |
| `calc/mem.py` | bytes per edge |
| `calc/volume.py`, `calc/sizes.py` | record sizes and compression |
| `calc/prices.py`, `calc/prices.txt` | unit prices read from AWS's price files |
| `pages/` | saved copies of the pages cited |

The 600 API calls per account break down as follows (estimate): 100 user data reads, 250 for 50 S3 buckets, 75 IAM, 50 Lambda policies, 40 secret policies, 40 KMS, 20 EC2 describes and 25 others.
