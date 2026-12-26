> Copied into the repo on 2026-12-24 as a research note. Facts were checked on that date; re-check anything dated before you rely on it.

# Can principal P do action A on resource R?

IAM half of the redesign research. Written 2026-12-24. Reading only: no AWS call, no scanner, no change to any repository.
Exact policies for every example are in `cases.json` next to this file.

| Section | What it answers |
|---|---|
| 1 | How AWS decides, as pseudocode, and how to join allowed / denied / unknown |
| 2 | Matching rules: wildcards, NotAction, variables, condition operators |
| 3 | Condition keys in three groups, for stolen EC2 role credentials |
| 4 | What a read-only caller can see, and what to do when SCPs are hidden |
| 5 | 139 edge cases, easiest first (the learning path) |
| 6 | How to prove the function is right |
| 7 | How small it can be, and the build stages |
| 8 | What is not verified, and decisions for the owner |

Words used here: **identity policy** = attached to the user or role. **Resource policy** = attached to the bucket, key, queue, or a role's trust policy. **Boundary** = permissions boundary. **SCP / RCP** = organization limits on principals / on resources. **Session** = the temporary login made when a role is assumed.

---

## 1. How AWS decides

### 1.1 Three answers, and how to join them

Order the answers: **denied < unknown < allowed**. Two small functions carry the whole evaluator:

```text
ALL(a, b, ...) = the lowest answer     every check must pass
ANY(a, b, ...) = the highest answer    one way in is enough
NOT(a)         = swaps allowed and denied; unknown stays unknown
```

**The rule for several required checks**

| S3 check | KMS check | Whole call | `missing` |
|---|---|---|---|
| allowed | allowed | allowed | none |
| allowed | unknown | unknown | the KMS item |
| unknown | allowed | unknown | the S3 item |
| unknown | unknown | unknown | both items |
| **unknown** | **denied** | **denied** | none; the reason is the missing `kms:Decrypt` |
| denied | anything | denied | none |

1. Denied if any required check is denied. Otherwise unknown if any is unknown. Otherwise allowed.
2. For alternative ways in it is the mirror image: allowed if any way is allowed, otherwise unknown if any is unknown, otherwise denied.
3. You may stop early only on *denied* (required checks) or *allowed* (alternatives). **Never stop on unknown.** Note it and continue with the next check.
4. `missing` is the full list of what is open in the checks that still decide the answer. If the answer is denied, give the certain reason first.

The offline test that returned "unknown" for the S3 condition before it looked at KMS broke point 3. The bold row is CASE-087 in `cases.json`. That a read of an object encrypted with a customer managed key needs both permissions is documented ([S3 actions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)); the joining rule itself is this report's design, tested in section 6.

**The same rule works inside one check.** A matching Deny with an unknown condition is a *possible* no: it lowers allowed to unknown, but it cannot rescue a request that nothing allows. An Allow with an unknown condition is a *possible* yes.

**Unknown facts and attacker choices are opposites.** For a fact we do not know, the answer is certain only if every possible value gives the same answer. For something the attacker picks (a header, an external ID), one good value is enough.

**Limit of the simple rule.** ALL and ANY treat unknowns as unrelated. If one check needs endpoint `vpce-1` and another needs `vpce-2`, the simple answer is unknown although no value works. That is safe, only less exact. Trying every relevant value fixes it; in my random test that settled 256 of 1,635 (16%) of the unknown answers. Build the simple version first.

**What `missing` should contain.** One entry per item, with a type: a condition key (`aws:SourceVpce`), a policy that was not read (`SCPs`, `boundary document`, `kms:ListGrants`), a fact (`object owner`), or a rule AWS leaves open. In the current hop labels, allowed maps to CONFIRMED, unknown to INFERRED with `missing` as the "what would confirm it" text, and denied means no hop.

**What `reason` should say.** Copy AWS's own wording: its access-denied messages name the policy type and say either "with an explicit deny in a ... policy" or "because no ... policy allows" the action ([message list](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html)). Then a real error message can be compared with the tool's answer directly.

### 1.2 Pseudocode

```text
can(P, A, R, request):
    checks = [(A, R, request)] + extra_checks(A, R)        # 1.6, e.g. kms:Decrypt
    return ALL( decide(P, a, r, q) for every (a, r, q) in checks )

decide(P, A, R, q):
    if A needs no permission (sts:GetCallerIdentity): return allowed
    same = account(P) == account(R)

    # Step 1. One matching Deny ends it, whatever else allows.
    no_deny = NOT( ANY matching Deny in: identity policies, boundary, session policies,
                   SCPs above P's account, RCPs above R's account, resource policy of R,
                   endpoint policy if the call goes through a VPC endpoint )

    # Step 2. Limits. They never give access. Each one must contain a matching Allow.
    scp      = allowed if P's account has no organization, or one with consolidated billing only,
                       or is the management account, or P is a service-linked role
               else ALL( matching Allow at this level, for each level root > OUs > account )
    endpoint = allowed if no endpoint is used, else matching Allow in its policy
    # RCPs: the default RCP allows everything and custom RCPs hold only Deny, so step 1 is enough.

    # Step 3. Ways to get permission.
    identity   = matching Allow in P's identity policies (for a user: groups too)
    boundary   = allowed if P has none, else matching Allow in it
    session    = allowed if no session policy was passed, else matching Allow in it
    by_direct  = matching Allow in R's policy that names the session ARN, the user ARN or "*"
    by_role    = matching Allow in R's policy that names the role ARN
    by_account = matching Allow in R's policy that names the account

    if P has no credentials (public access):
        source = by_direct                                  # only a grant to "*" can match
    elif same:
        door   = by_account if R is a KMS key or an IAM role, else allowed
        source = ANY( by_direct,
                      ALL(by_role, boundary, session),
                      ALL(identity, boundary, session, door) )
    else:
        source = ALL( identity, boundary, session, ANY(by_direct, by_role, by_account) )

    # Step 4. Service rules (1.5).
    if R is a KMS key:  source = ANY(source, KMS grant for P with this operation)   # with a boundary: section 8
    if not same and A is on the service's "not across accounts" list:  source = denied
    extra = S3 Block Public Access and object ownership, else allowed

    return ALL(no_deny, scp, endpoint, source, extra)
```

Sources: [evaluation order](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html), [cross-account logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html), [boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html), [SCP evaluation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html), [RCP evaluation](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_evaluation.html), [KMS evaluation](https://docs.aws.amazon.com/kms/latest/developerguide/policy-evaluation.html).

### 1.3 The part most tools get wrong: whom the resource policy names

Same account. In every row an explicit Deny and the SCPs/RCPs still apply.

| The resource policy names | Identity policy needed? | Limited by a missing Allow in the boundary or session policy? |
|---|---|---|
| the role **session** ARN (`assumed-role/app/i-...`) | no | **no** |
| the **user** ARN | no | **no** |
| `*`, also with a condition on `aws:PrincipalArn` | no | **no** |
| the **role** ARN | no | **yes, both** |
| the **account** (ID or `:root`) | yes | yes |

Sources: [evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html), [boundary rules](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html#access_policies_boundaries-eval-logic), [role principals](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-roles).

- **Why role and session differ.** The caller is the session, not the role. A grant to the session reaches it directly; a grant to the role passes through the role's limits first ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
- **For EC2 the session is predictable.** `aws:userid` is `role-id:instance-id` for an EC2 role ([variables table](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)), so the session ARN ends in the instance ID (derived from that format).
- **Consequence for "denied".** A boundary without an Allow is a certain no only after the resource policy was read, because a session, user or `*` grant goes around it.
- **`GetFederationToken` sessions** behave like roles here: a grant to the user's ARN is limited by a missing Allow in the user's boundary and the session policy ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)).
- **An explicit Deny in the boundary always counts**, whichever row applies ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html)).
- **Across accounts** the shortcuts disappear: the caller's own side is always checked in full, and the resource policy must allow too ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)).
- **`:root` means the account, not the root user**, in `Principal`. In `aws:PrincipalArn` it means only the root user ([account principals](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-accounts), [key description](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-principalarn)).
- **Deleted and recreated roles.** AWS stores the unique ID (`AROA...`) in `Principal`; a new role with the same name does not inherit the grant. ARNs in conditions are not converted, so those keep working ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-roles)).
- **NotPrincipal with Deny** always hits a principal that has a boundary, even if it is listed as an exception ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)).
- **Role paths.** Session ARNs have the form `assumed-role/role-name/session-name`, without the path ([identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html)).

### 1.4 What each policy type can do

| Policy type | Can it give access? | Applies to | Does not apply to |
|---|---|---|---|
| Identity policy | yes | its user or role | - |
| Resource policy | yes | callers it names | with S3, objects owned by another account (only its Deny counts) ([S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html)) |
| Boundary | no, limit | its user or role | grants that name the session, the user or `*` |
| Session policy | no, limit | that session | grants that name the session or `*` |
| SCP | no, limit | users and roles in member accounts | management account, service-linked roles, callers from outside ([SCP](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)) |
| RCP | no, limit | resources in member accounts, whoever calls | management account resources, service-linked roles, AWS managed KMS keys, services not on its list ([RCP](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)) |
| VPC endpoint policy | no, limit | calls that travel through that endpoint | calls made any other way ([endpoint policies](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html)) |

- **SCP syntax grew.** Allow statements can now carry `Condition`, `NotAction` and `NotResource` according to the element table. The same page says elsewhere that an Allow may use only `"Resource": "*"`, so a scoped Allow is not certain ([SCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html)).
- **RCP services.** Listed: S3, STS, SQS, SNS, KMS, Secrets Manager, DynamoDB, ECR, Logs, EBS, EventBridge, EFS and more. Not listed: Lambda, EC2, IAM, Systems Manager parameters, Step Functions, Glue, SageMaker, ECS, CloudFormation, RDS ([list](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)).
- **RCP form.** Custom RCPs contain only Deny, with `Principal: "*"`; `RCPFullAWSAccess` cannot be removed ([RCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html)).
- **Gateway endpoints (S3, DynamoDB)** need `Principal: "*"` plus `aws:PrincipalArn`. Naming the account there gives access only to its root user ([source](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html#vpc-endpoint-policies-gateway)).
- An endpoint policy does not contain stolen credentials: outside the VPC it is never consulted (derived).

### 1.5 Service exceptions that matter for attack paths

**Assuming roles (STS)**
- The trust policy is required; an identity Allow alone is never enough. In one account it is enough on its own if it names the caller; if it names only the account, the caller also needs `sts:AssumeRole`. Across accounts both sides are needed ([AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)). Two people confirmed the same-account part with real roles ([IAMSpy issue 25](https://github.com/ReversecLabs/IAMSpy/issues/25)).
- **AWS disagrees with itself on one case:** trust policy names a *user* whose boundary lacks `sts:AssumeRole`. The trust policy page says the boundary must allow it ([page](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_update-role-trust-policy.html)); the evaluation page says such a grant skips the boundary ([page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)). Answer unknown until tested.
- A role does not trust itself; its trust policy must name the role or the account ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_update-role-trust-policy.html)).
- Passing session tags needs `sts:TagSession` as well ([session tags](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html)). An attacker can simply not pass tags, unless the trust policy asks for them (derived).
- `sts:ExternalId` and `sts:RoleSessionName` are values the caller sends ([STS keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)).
- Besides the role's credentials, an instance also holds instance identity credentials (`assumed-role/aws:ec2-instance/i-...`). They are not subject to any identity or resource policy and work with only a few services ([EC2 roles](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)). Do not evaluate them as the instance role.

**KMS keys and grants**
- A key policy does not trust its account by itself. Without the account statement, identity Allows have no effect but identity Denies still do ([default key policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)).
- **Grants** are a third way in, separate from both policies. They can only allow, so any Deny still wins ([key policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)). They can be tied to an encryption context, can name a role, a session or a whole account, in this or another account, and are visible with `kms:ListGrants` ([grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)).
- The grant for an encrypted EBS volume goes to `assumed-role/aws:ec2-infrastructure/i-...`, not to the instance role ([examining grants](https://docs.aws.amazon.com/kms/latest/developerguide/determining-access-grants.html)).
- **Shared through RAM (since November 2026):** the key gets a second key policy named `AWS_RAM` beside `default`. Either can allow; a Deny in `default` wins. The key's owner sees it with `ListKeyPolicies` and `GetKeyPolicy(PolicyName=AWS_RAM)`; the other account cannot read it but can list shared keys, and still needs identity policies ([sharing keys](https://docs.aws.amazon.com/kms/latest/developerguide/key-sharing-ram.html)). Grants that AWS services created while the key was shared stay in effect after sharing ends, until they are retired or revoked (same page).
- Across accounts only cryptographic operations and a few others work (`CreateGrant`, `DescribeKey`, `GetKeyRotationStatus`, `GetPublicKey`, `ListGrants`, `RetireGrant`, `RevokeGrant`) ([list](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)).
- AWS managed keys such as `aws/s3` accept every principal of their own account, but only through that service ([S3 and KMS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)).
- In `Resource`, only key ARNs match key operations; alias ARNs do not ([source](https://docs.aws.amazon.com/kms/latest/developerguide/cmks-in-iam-policies.html)).

**S3**
- **Owner of the object.** If another account owns the object, the bucket policy cannot grant it (only deny); the object's ACL must ([source](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html)). With Object Ownership `BucketOwnerEnforced`, ACLs are off and the bucket owner owns everything, so the question disappears ([Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html)).
- **Block Public Access** ([all from this page](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)): `BlockPublicAcls` and `BlockPublicPolicy` only reject new settings. `IgnorePublicAcls` ignores existing ACLs. `RestrictPublicBuckets` acts on existing policies: if any statement is public, every other account is shut out, also a partner named in a non-public statement. The strictest of organization, account, bucket and access point settings applies. None of them stops roles of the same account.
- ACL group `AuthenticatedUsers` means anyone with any AWS account ([ACLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/acl-overview.html)).
- An access point works only if both the access point and the bucket allow, or the bucket delegates to it ([source](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-policies.html)).

**Lambda**
- Since August 2026 a function can carry a full policy, with Deny and with control actions such as `UpdateFunctionCode` ([launch](https://aws.amazon.com/about-aws/whats-new/2026/08/aws-lambda-full-iam-resource-based-policies/), [guide](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html)). That adds a new attack step: a role with no identity policy at all may change a function's code.
- Functions, versions and aliases each have their own policy, so read all of them ([GetResourcePolicy](https://docs.aws.amazon.com/lambda/latest/api/API_GetResourcePolicy.html)).
- Function URLs created since October 2025 need both `lambda:InvokeFunctionUrl` and `lambda:InvokeFunction` ([function URLs](https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html)).

**Secrets Manager.** In one account an identity Allow is enough, plus `kms:Decrypt` if a customer managed key is used ([GetSecretValue](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html)). Across accounts it needs a resource policy, an identity policy and a customer managed key whose policy lets the caller in ([source](https://docs.aws.amazon.com/secretsmanager/latest/userguide/auth-and-access_examples_cross.html)).

**SQS and SNS.** In one account either side is enough. SQS lists actions for which cross-account permission has no effect, among them `SetQueueAttributes`, `AddPermission` and `DeleteQueue` ([list](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-limitations-of-custom-policies.html)). Topic policies often use `Principal: "*"` with `aws:SourceOwner`. AWS describes that key only for calls made by services ([source](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html#source-account-versus-source-owner)), so for a direct call the answer is unknown (section 8). `sns:ConfirmSubscription` and `sns:Unsubscribe` need no permission ([source](https://docs.aws.amazon.com/sns/latest/dg/sns-using-identity-based-policies.html)).

**iam:PassRole** works only within one account and is a permission, not an API call of its own. AWS says conditions on role tags do "not have reliable results" with it, so answer unknown ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)).

### 1.6 Calls that need several checks

| Call | Also needs | Source |
|---|---|---|
| `s3:GetObject`, customer managed key | `kms:Decrypt` on the key | [S3 actions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html) |
| `s3:PutObject`, customer managed key | `kms:GenerateDataKey`; multipart also `kms:Decrypt` | same |
| `s3` read with a version ID | `s3:GetObjectVersion` instead of `s3:GetObject` | same |
| `secretsmanager:GetSecretValue`, customer managed key | `kms:Decrypt` | [API](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html) |
| `secretsmanager:BatchGetSecretValue` | `GetSecretValue` for each secret, `ListSecrets` with filters | [API](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html) |
| `ssm:GetParameter`, SecureString | `kms:Decrypt` | [SecureString](https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html) |
| `ec2:RunInstances` | the same action on image, subnet, security group and more; `iam:PassRole` if a role is attached | [IfExists example](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_IfExists), [passing roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html) |

**The opposite also exists: a call that is not checked on what it returns.** `ssm:GetParametersByPath` is authorised only for the *path* in the request. With `Recursive` it returns every parameter below that path, even one that a policy explicitly denies ([API](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html)). So "can P read parameter X?" is an ANY question: `GetParameter` on X, or `GetParametersByPath` on any path above X.

When S3 calls KMS for the caller, the request is a *forward access session*: the caller still needs the KMS permission, `aws:ViaAWSService` is true, and `aws:SourceVpce`, `aws:SourceVpc` and `aws:VpcSourceIp` from the first call are not used ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html)). A key policy that asks for the endpoint therefore blocks reads through S3 even from the right endpoint (derived).

AWS publishes a machine-readable list of actions, resource types, condition keys and the actions behind each API operation. It leaves out permissions needed through forward access sessions, so the KMS rows above must be your own table ([service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)).

---

## 2. Matching rules

| Topic | Rule | Source |
|---|---|---|
| Action | service prefix and name ignore case; `*` and `?` anywhere in the name | [Action](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html) |
| Resource | case-sensitive names; `*` and `?` are the only wildcards and also match `/` | [Resource](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) |
| Short ARN | identity policies fill missing fields with `*`; session policies reject it | [grammar](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html) |
| One or many | `Statement`, `Action`, `Resource`, condition values: one item or a list | [grammar](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html) |
| NotAction | with Allow: everything except the list | [NotAction](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html) |
| NotResource | with Allow: every other resource, a very wide grant | [NotResource](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html) |
| NotPrincipal | only with Deny, only in resource policies | [NotPrincipal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notprincipal.html) |
| Principal | no partial wildcards, no groups | [Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html) |
| Version | only `2012-10-17` turns `${...}` into variables; missing or `2008-10-17` keeps plain text | [Version](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_version.html) |
| Variable without value | in Resource: matches nothing; default written as `${key, 'text'}` | [variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html) |
| Actions without resource types | match only `"Resource": "*"`; with an ARN the statement never applies, a Deny included | [reading the tables](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) |

**Conditions**

| Topic | Rule | Source |
|---|---|---|
| Joining | operators AND, keys AND, values OR; under a negated operator the list means "none of these" | [multiple keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html) |
| Key absent | positive operator: false. Negated operator (`StringNotEquals`, `NotIpAddress`, ...): **true** | [operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) |
| `...IfExists` | true if the key is absent | [IfExists](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_IfExists) |
| `Null: true` | true if the key is absent | [Null](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_Null) |
| `ForAllValues` | true if there are no values: dangerous in an Allow | [multivalued keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html) |
| `ForAnyValue` | false if there are no values: useless in a Deny | same |
| Case | key names and tag keys ignore case; values follow the operator | [Condition](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html) |
| Wildcards | `StringEquals` has none; `StringLike` and the ARN operators do | [operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) |
| Wrong operator type | the statement never applies | [reading the tables](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) |

**Absent is not unknown.** Absent means "this request does not carry the key" and has the fixed results above. Unknown means "we cannot tell". Keep them apart in the data from the first day: `null` for absent, no entry for unknown.

One table on the operators page shows the opposite result for a missing key under `ForAllValues:StringNotLike` ([page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)). The general rule and Lambda's organization example ([page](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html)) agree with the rows above; follow those.

---

## 3. Condition keys, for someone holding an EC2 role's credentials

### 3.1 Where the attacker stands

The credentials are the same everywhere, but some keys describe the *place* of the call. An attacker can call from up to three places:

| Key | On the instance, no endpoint | On the instance, through a VPC endpoint | Credentials copied elsewhere |
|---|---|---|---|
| [`aws:SourceIp`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourceip) | public IP of the instance or NAT | **absent** | the attacker's IP |
| [`aws:VpcSourceIp`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-vpcsourceip) | absent | private IP | absent, or any private IP from the attacker's own VPC |
| [`aws:SourceVpc`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourcevpc), [`aws:SourceVpce`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourcevpce) | **absent** | the VPC / endpoint ID | absent, or the attacker's own IDs |
| [`ec2:SourceInstanceARN`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-ec2-source-instance-arn) | instance ARN | same | **same** |
| [`aws:Ec2InstanceSourceVpc`](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-ec2instancesourcevpc) | instance's VPC | same | **same** |
| `aws:PrincipalArn`, `aws:PrincipalTag/*`, `aws:PrincipalOrgID` | same everywhere | same | same |

- Keys written into the credentials (`ec2:SourceInstanceARN`, `aws:Ec2InstanceSourceVpc`) describe where they were *issued*. Alone they do not stop a thief. AWS's sample Deny compares the issuing VPC with the VPC of the call, and that does ([sample](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-ec2instancesourcevpc)).
- `aws:VpcSourceIp` alone can be met from an attacker's own VPC with the same private range; AWS warns to combine it with `aws:SourceVpc` or `aws:SourceVpce` ([note](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-vpcsourceip)).
- Whether calls use an endpoint can be read from the route tables and endpoints the network part collects.

### 3.2 The three groups and their rules

| Group | Keys | Rule |
|---|---|---|
| **1. Known from collected data** | `aws:PrincipalArn` (the role ARN, never the session), `aws:PrincipalAccount`, `aws:userid`, `aws:PrincipalTag/*` (role tags), `aws:PrincipalOrgID` (from `DescribeOrganization`), `aws:ResourceAccount`, `aws:ResourceTag/*` where the service supports it, `iam:PassedToService` (fixed by the path), `ec2:SourceInstanceARN`, `aws:Ec2InstanceSourceVpc` | Fill in the value and answer yes or no. |
| 1b. Known to be **absent** in the attacker's own calls | `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceOrgID`, `aws:PrincipalServiceName` (only when an AWS service calls), `kms:ViaService`, `aws:CalledVia` (only in calls a service makes for you), `aws:username` (users only), MFA (see below) | Mark as absent and apply the absent-key rules. |
| 1c. **Chosen** by the attacker | `s3:x-amz-*` headers, `s3:TlsVersion`, `sts:ExternalId`, `sts:RoleSessionName`, `aws:RequestTag/*`, `aws:TagKeys`, `aws:UserAgent`, `aws:Referer`, `aws:RequestedRegion` (IAM calls always count as us-east-1) | Pick one set of values for the whole call. If one set works, answer allowed and list it as a requirement. |
| **2. Depends on where the attacker stands** | `aws:SourceIp`, `aws:VpcSourceIp`, `aws:SourceVpc`, `aws:SourceVpce`, `aws:SourceVpcArn`, `aws:VpceAccount`, `aws:VpceOrgID` | Evaluate once per position the attacker has, join with ANY, and write the position into the result. |
| **3. Not knowable in advance** | `aws:TokenIssueTime`, `aws:MultiFactorAuthAge`, future `aws:CurrentTime`, session tags of other sessions, `iam:ResourceTag` with `iam:PassRole`, any key your table does not know | Answer unknown and name the key, unless every value gives the same answer. |

Key descriptions: [global keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html), [IAM and STS keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html), [KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html). The grouping is this report's.

- **Which positions does the attacker have?** Code running on the instance gives all three columns, because the credentials can also be copied out. A flaw that only leaks the credentials (such as SSRF) gives only the last column (derived).
- **MFA.** The key exists only for temporary credentials ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-multifactorauthpresent)). An instance role never used MFA. An Allow that needs `true` never matches it, and the recommended Deny with `BoolIfExists` `false` always hits it. Only a Deny with plain `Bool` `false` is open: it hits if the key is `false` and misses if the key is absent. Which of the two applies is not verified, so answer unknown there.
- **`iam:PassedToService`** is published per API operation in the [service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html). All 46 paths that use `iam:PassRole` have at least one operation with a published value (my count over the files in section 7).
- **New keys keep coming.** An unrecognised key must give unknown, never false.
- **Later refinement.** If your table knows a service key, but the service reference does not list it for this action or its resource types, the request can never carry it. Then it is absent, not unknown. iam-simulate switched to this in November 2026 ([PR 223](https://github.com/act-security-labs/iam-simulate/pull/223)). AWS does not promise that the lists are complete, so do this last.

### 3.3 Which keys are used most

**I found no published ranking.** Two searches for a study or an AWS statistic that counts condition keys in real policies found none. Three lists by AWS are the best substitute:

| List | Keys |
|---|---|
| Keys AWS's external access analyzer considers ([filter keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-filter-keys.html), named as examples in [concepts](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html)) | `aws:PrincipalArn`, `aws:PrincipalOrgID`, `aws:PrincipalOrgPaths`, `aws:SourceIp`, `aws:SourceVpc`, `aws:SourceVpcArn`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths`, `aws:UserId`, `kms:CallerAccount`, app IDs of four identity providers |
| Keys AWS recommends for data perimeters ([source](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_data-perimeters.html)) | *Who:* `aws:PrincipalOrgID`, `aws:PrincipalOrgPaths`, `aws:PrincipalAccount`, `aws:PrincipalIsAWSService`, `aws:SourceOrgID`, `aws:SourceOrgPaths`, `aws:SourceAccount`. *What:* `aws:ResourceOrgID`, `aws:ResourceOrgPaths`, `aws:ResourceAccount`. *Where from:* `aws:SourceIp`, `aws:SourceVpc`, `aws:SourceVpce`, `aws:VpceAccount`, `aws:VpceOrgID`, `aws:VpceOrgPaths`, `aws:ViaAWSService` |
| Keys that make a bucket policy count as non-public if the value is fixed ([source](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html)) | `aws:SourceIp`, `aws:SourceArn`, `aws:SourceVpc`, `aws:SourceVpce`, `aws:SourceOwner`, `aws:SourceAccount`, `aws:userid`, `s3:DataAccessPointArn`, `s3:DataAccessPointAccount`, fixed principals such as `aws:PrincipalOrgID` |

- **Do not write code per key.** The 223 actions of section 7 can carry 482 different service-specific keys, and there are 85 global keys (my count over the [service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)). One set of operators plus "no value means unknown" handles all of them. Only supplying the *values* takes work.
- **Measure your own usage.** After the first collection, count the condition keys in the policies you collected and supply values for the most frequent ones first.

---

## 4. What a read-only caller can see

### 4.1 GetAccountAuthorizationDetails (GAAD)

One paged call returns users, groups, roles and policies. `MaxItems` is 100 by default and 1,000 at most, so follow `IsTruncated` and `Marker`. Policy documents are URL-encoded ([API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountAuthorizationDetails.html)).

| Object | What you get | Source |
|---|---|---|
| Role | ARN, path, role ID, trust policy, inline policies, attached policy ARNs, instance profiles, **boundary ARN only**, tags, last used | [RoleDetail](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleDetail.html) |
| User | ARN, user ID, inline policies, attached policy ARNs, group names, boundary ARN, tags | [UserDetail](https://docs.aws.amazon.com/IAM/latest/APIReference/API_UserDetail.html) |
| Group | ARN, inline policies, attached policy ARNs | [GroupDetail](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GroupDetail.html) |
| Managed policy | ARN, default version, all versions with documents, how often it is attached or used as a boundary | [ManagedPolicyDetail](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ManagedPolicyDetail.html) |

**Not in it:** SCPs, RCPs, any resource policy except role trust policies, access keys, console passwords, MFA devices, identity providers, session policies, session tags, and which instance uses which instance profile (that comes from EC2) (derived from the field lists above).

**Trap.** Policies used *only* as a boundary may be missing. IAMSpy's README warns about it ([README](https://github.com/ReversecLabs/IAMSpy)), and PMapper crashes on it ([issue 121](https://github.com/nccgroup/PMapper/issues/121)). AWS does not state it. So: for each boundary ARN without a document, call `GetPolicy` and `GetPolicyVersion`; if that fails, the boundary is unknown.

### 4.2 SCPs and RCPs

| Question | Answer | Source |
|---|---|---|
| Can a member account list or read SCPs/RCPs? | No. `ListPolicies`, `ListPoliciesForTarget`, `DescribePolicy`, `ListParents` work only from the management account or a delegated administrator. | [ListPoliciesForTarget](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html), [DescribePolicy](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribePolicy.html) |
| Does `DescribeEffectivePolicy` help? | No. It covers management policies, not SCPs or RCPs. | [API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeEffectivePolicy.html) |
| Can access be delegated? | Yes. The management account can allow a member account to read them through a resource-based delegation policy. | [examples](https://docs.aws.amazon.com/organizations/latest/userguide/security_iam_resource-based-policy-examples.html) |
| What can every member account see? | `DescribeOrganization`: organization ID, feature set, management account ID. An error says the account is in no organization. | [API](https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html) |
| A yes/no per action? | **Yes.** `SimulatePrincipalPolicy` returns `AllowedByOrganizations`, although the SCP text stays hidden. It does not cover RCPs. | [field](https://docs.aws.amazon.com/IAM/latest/APIReference/API_OrganizationsDecisionDetail.html), [limits](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) |
| Is there a new way to read the text? | **Partly, since November 2026.** The Access Troubleshooter returns the recorded SCPs and RCPs for one denied request, also to member accounts without `organizations:DescribePolicy`. | [Access Troubleshooter](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied-authorization-id.html) |

Limits of the Access Troubleshooter: it needs a real denied request, in the same Region, kept for at least 24 hours; it returns only the parts that matter for that service; and it covers some APIs of CodeDeploy, IAM, KMS, STS, Step Functions, EC2, ECR, Kinesis Data Streams and SQS, not S3, Lambda or Secrets Manager (same page). Causing a denied call on purpose is a decision for the owner, not a default.

**How the tool should behave when SCPs cannot be read**

1. Certain cases first, all from `DescribeOrganization`. No organization, or `FeatureSet` is `CONSOLIDATED_BILLING`: there are no SCPs or RCPs ([SCP](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html), [RCP](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)). This is the management account: SCPs do not limit its users and roles, RCPs do not limit its resources (same pages). Answer normally.
2. Otherwise add one unknown check named `SCPs` to every decision, and one named `RCPs` if the resource's service supports RCPs.
3. The joining rule does the rest: anything that is a certain no stays **denied**; anything that looks allowed becomes **unknown, "allowed unless an SCP or RCP blocks it"**.
4. Optional: ask the simulator for `AllowedByOrganizations` on the few actions of a finished path. A *no* makes the hop denied. A *yes* removes `SCPs` from `missing`; `RCPs` stays.
5. Show it once at the top of the result as well, so the reader does not see the same warning on every hop.

### 4.3 Which policies and settings need their own call

| Item | Call | SecurityAudit | ViewOnlyAccess | ReadOnlyAccess |
|---|---|---|---|---|
| IAM users, roles, policies | `iam:GetAccountAuthorizationDetails` | yes | **no** | yes |
| Boundary documents | `iam:GetPolicyVersion` | yes | **no** | yes |
| SCP yes/no | `iam:SimulatePrincipalPolicy` | yes | **no** | yes |
| Recorded SCP/RCP text of a denied call | `iam:GetRequestAuthorizationPolicy` | yes | **no** | yes |
| Organization ID | `organizations:DescribeOrganization` | yes | **no** | yes |
| Bucket policy | `s3:GetBucketPolicy` | yes | **no** | yes |
| Object Ownership | `s3:GetBucketOwnershipControls` | yes | **no** | yes |
| Bucket ACL | `s3:GetBucketAcl` | yes | **no** | yes |
| Block Public Access, bucket | `s3:GetBucketPublicAccessBlock` | yes | **no** | yes |
| Block Public Access, account | `s3:GetAccountPublicAccessBlock` | yes | **no** | yes |
| Default encryption key | `s3:GetEncryptionConfiguration` | yes | **no** | yes |
| Access point policy | `s3:GetAccessPointPolicy` | yes | **no** | yes |
| Key policy names (`default`, `AWS_RAM`) | `kms:ListKeyPolicies` | yes | **no** | yes |
| Key policies | `kms:GetKeyPolicy` | yes | **no** | yes |
| KMS grants | `kms:ListGrants` | yes | **no** | yes |
| Lambda policy, old call | `lambda:GetPolicy` | yes | yes | yes |
| Lambda policy, full | `lambda:GetResourcePolicy` | yes | yes | yes |
| Lambda aliases and versions | `lambda:ListAliases` | yes | yes | yes |
| Secret policy | `secretsmanager:GetResourcePolicy` | yes | **no** | yes |
| Secret's key and tags | `secretsmanager:DescribeSecret` | yes | **no** | yes |
| Queue policy | `sqs:GetQueueAttributes` | yes | yes | yes |
| Topic policy | `sns:GetTopicAttributes` | yes | yes | yes |
| Repository policy | `ecr:GetRepositoryPolicy` | yes | yes | yes |
| Table policy | `dynamodb:GetResourcePolicy` | yes | yes | yes |
| Event bus policy | `events:DescribeEventBus` | yes | **no** | yes |
| Log resource policies | `logs:DescribeResourcePolicies` | yes | yes | yes |
| File system policy | `elasticfilesystem:DescribeFileSystemPolicy` | yes | **no** | yes |
| Backup vault policy | `backup:GetBackupVaultAccessPolicy` | yes | **no** | yes |
| Glue catalog policy | `glue:GetResourcePolicy` | yes | **no** | yes |
| CodeArtifact policy | `codeartifact:GetRepositoryPermissionsPolicy` | yes | **no** | yes |
| Shared parameters policy | `ssm:GetResourcePolicies` | **no** | **no** | yes |
| Endpoint policies | `ec2:DescribeVpcEndpoints` | yes | yes | yes |
| Resource shares | `ram:GetResourceShares` | yes | **no** | yes |
| Policies of shares | `ram:GetResourcePolicies` | **no** | **no** | yes |
| *Data: object content* | `s3:GetObject` | **no** | **no** | yes |
| *Data: parameter value* | `ssm:GetParameter` | **no** | **no** | yes |
| *Data: function code* | `lambda:GetFunction` | **no** | **no** | yes |
| *Data: secret value* | `secretsmanager:GetSecretValue` | **no** | **no** | **no** |

Policies read from AWS's reference pages: [SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) v96, [ViewOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html) v50, [ReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ReadOnlyAccess.html) v193, all edited 2026-12-09. The table was made by matching each action against these documents with a script. AWS marks 34 services as fully and 8 as partly supporting resource policies ([service table](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_aws-services-that-work-with-iam.html), counted by script); the rows above cover those that matter for the paths.

- **SecurityAudit fits best.** It has GAAD, the simulator, bucket, key, grant, queue, topic, secret and function policies, and no access to stored data. Missing: `ssm:GetResourcePolicies` and `ram:GetResourcePolicies`.
- **ViewOnlyAccess is not enough.** It cannot read IAM policy documents, bucket policies or key policies.
- **ReadOnlyAccess is more than needed.** It can read S3 objects, Parameter Store values and Lambda code.
- `lambda:GetResourcePolicy` works only if the caller also has `lambda:GetPolicy` ([API](https://docs.aws.amazon.com/lambda/latest/api/API_GetResourcePolicy.html)).
- **A failed call is not an empty policy.** "No policy exists" and "access denied" must be stored as different facts; the first means none, the second means unknown.

---

## 5. Edge cases

139 cases, ordered as a learning path. The level is also the build stage at which a case should pass (section 7).

- Caller: `role/app` in account 111111111111, held by an EC2 instance, unless the case says otherwise. `111...` and `222...` are two accounts.
- Snippets are shortened. The exact policies, request and context are in `cases.json`.
- In `context`: a value means known, `null` means known to be absent, and a key that is not listed is not known. A policy type that is not listed does not exist; `"unreadable"` means it exists but was not read.
- `basis`: *documented* = an AWS page states the rule. *derived* = follows from documented rules, no page shows this exact example. *conflict* = AWS pages disagree.
- "Often wrong" notes marked "seen in its source, not run" come from reading Cleave's code at [commit 1fbb5ab](https://github.com/Piyush-4007/Cleave/tree/1fbb5ab27da7e8349f1ff672a129e07783c3c672).

### Level 1: Match one statement

| ID | Case | Policies | Request | Answer | Why |
|---|---|---|---|---|---|
| 001 | Nothing matches | identity: `Allow s3:ListAllMyBuckets on *` | `s3:GetObject` on `data/a.csv` | **denied** | No statement covers the action. The starting point is always 'no' (implicit deny). [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| 002 | One matching Allow | identity: `Allow s3:GetObject on data/*` | `s3:GetObject` on `data/a.csv` | **allowed** | One Allow matches action and resource, and no Deny matches. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| 003 | Deny beats Allow | identity: `Allow s3:* on *`<br>identity: `Deny s3:GetObject on data/secret/*` | `s3:GetObject` on `data/secret/k.txt` | **denied** | An explicit Deny always wins, wherever the Allow is. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| 004 | Action names ignore upper and lower case | identity: `Allow S3:getobject on data/*` | `s3:GetObject` on `data/a.csv` | **allowed** | The service prefix and the action name are both case-insensitive. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html) |
| 005 | Wildcard in the middle of an action | identity: `Allow iam:*AccessKey* on *` | `iam:CreateAccessKey` on `user/alice` | **allowed** | * can stand anywhere in the action name, so this also covers creating keys, not only listing them. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html) |
| 006 | User names in ARNs are case-sensitive | identity: `Allow iam:CreateAccessKey on user/bob` | `iam:CreateAccessKey` on `user/Bob` | **denied** | In Resource, the IAM user name is case-sensitive: 'bob' does not match the real user 'Bob'. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) |
| 007 | Bucket ARN is not object ARN | identity: `Allow s3:GetObject on data` | `s3:GetObject` on `data/a.csv` | **denied** | GetObject is checked on the object ARN (bucket/key). The bucket ARN alone does not cover objects. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html) |
| 008 | * also crosses slashes | identity: `Allow s3:GetObject on data/*` | `s3:GetObject` on `data/2026/12/a.csv` | **allowed** | * matches any characters, slashes included. IAM has no folder levels. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) |
| 009 | Square brackets are plain text | identity: `Allow s3:GetObject on data/[2026]/*` | `s3:GetObject` on `data/[2026]/a.csv` | **allowed** | Only * and ? are wildcards. [ ] has no special meaning in IAM. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html) *(derived)*<br>*Often wrong:* Python's fnmatch reads [2026] as 'one of 2, 0, 6' and answers denied. Cleave uses fnmatch (seen in its source, not run): https://github.com/Piyush-4007/Cleave/blob/main/backend/cleave/iam/evaluator.py |
| 010 | One statement written without a list | identity: `Allow s3:GetObject on data/*` | `s3:GetObject` on `data/a.csv` | **allowed** | Statement, Action and Resource may each be one value or a list. A parser that expects lists silently loses this Allow. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html) |
| 011 | NotAction with Allow means everything else | identity: `Allow NotAction iam:* on *` | `lambda:UpdateFunctionCode` on `function:billing` | **allowed** | NotAction + Allow grants every action except the listed ones, in every service. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html) |
| 012 | NotAction * matches nothing | identity: `Allow NotAction * on *` | `s3:GetObject` on `data/a.csv` | **denied** | 'Everything except everything' is empty, so this Allow never matches. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html) *(derived)*<br>*Often wrong:* A pathfinding-labs scenario has a boundary like this, but its README describes it differently: https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-effective-permissions-evaluation |
| 013 | NotResource with Allow is very wide | identity: `Allow s3:GetObject on NotResource website/*` | `s3:GetObject` on `payroll/2026.csv` | **allowed** | NotResource + Allow grants the action on every resource except the listed one. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notresource.html) |
| 014 | Judge all policies together | identity: `Allow NotAction iam:* on *`<br>identity: `Allow iam:* on *` | `iam:CreateUser` on `user/new` | **allowed** | Neither policy is admin alone; together they allow everything. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(derived)*<br>*Often wrong:* Checks that look at one policy at a time miss split admins. Tested by pathfinding-labs: https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-effective-permissions-evaluation |
| 015 | A user also gets group policies | identity: `Allow sqs:SendMessage on *` | as `user/alice`: `sqs:SendMessage` on `sqs:jobs`<br>identity policy source: group:operators | **allowed** | The only Allow comes from a group. A user's identity policies are their own plus those of every group they are in. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-basics.html)<br>*Often wrong:* PMapper once left group memberships out of its check: https://github.com/nccgroup/PMapper/issues/78 |
| 016 | Action without resource-level permissions, Allow | identity: `Allow ec2:DescribeInstances on arn:aws:ec2:*:*:instance/*` | `ec2:DescribeInstances` on `*` | **denied** | DescribeInstances has no resource type, so it only matches Resource "*". With an ARN the statement never applies. [doc](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) |
| 017 | Action without resource-level permissions, Deny | identity: `Allow ec2:* on *`<br>identity: `Deny ec2:DescribeInstances on arn:aws:ec2:*:*:instance/*` | `ec2:DescribeInstances` on `*` | **allowed** | The same trap in a Deny: the statement never applies, so the Deny protects nothing. [doc](https://docs.aws.amazon.com/service-authorization/latest/reference/reference_policies_actions-resources-contextkeys.html) *(derived)* |
| 018 | Short ARN in an identity policy | identity: `Allow sqs:SendMessage on arn:aws:sqs` | `sqs:SendMessage` on `sqs:jobs` | **allowed** | In identity policies AWS fills missing ARN fields with *. arn:aws:sqs means every queue. (Session policies reject short ARNs.) [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html) |
| 019 | No Version, so variables are plain text | identity (no Version): `Allow s3:GetObject on home/${aws:username}/*` | as `user/alice`: `s3:GetObject` on `home/alice/x` | **denied** | Without Version 2012-10-17, ${aws:username} is ordinary text and never becomes 'alice'. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_version.html) |
| 020 | Variable without a value matches nothing | identity: `Allow s3:GetObject on home/${aws:username}/*` | `s3:GetObject` on `home/app/x` | **denied** | aws:username does not exist for role sessions. A Resource with an empty variable matches nothing. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html) |
| 021 | Variable with a default value | identity: `Allow s3:GetObject on data/${aws:PrincipalTag/team, 'shared'}/*` | `s3:GetObject` on `data/shared/x`<br>`aws:PrincipalTag/team = absent` | **allowed** | The role has no team tag, so the default text 'shared' is used. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html) |
| 022 | A call that needs no permission | identity: `Deny * on *` | `sts:GetCallerIdentity` on `*` | **allowed** | GetCallerIdentity works even with an explicit Deny. An attacker can always learn who the stolen credentials belong to. [doc](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)<br>*Often wrong:* iam-simulate judged the similar call GetSessionToken by policies until October 2026: https://github.com/act-security-labs/iam-simulate/pull/206 |

### Level 2: Conditions with three answers

| ID | Case | Policies | Request | Answer | Why |
|---|---|---|---|---|---|
| 023 | Key value not known | identity: `Allow secretsmanager:GetSecretValue on secret:db-AbCdEf if IpAddress aws:SourceIp = 203.0.113.0/24` | `secretsmanager:GetSecretValue` on `secret:db-AbCdEf` | **unknown**<br>missing: aws:SourceIp | The only Allow depends on where the caller is, and that was not given. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html) *(derived)* |
| 024 | Key known to be absent, StringEquals | identity: `Allow s3:GetObject on * if StringEquals aws:SourceVpce = vpce-1` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = absent` | **denied** | Absent is not the same as unknown. A positive operator on an absent key is false, so the Allow does not apply. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) |
| 025 | Key absent, StringNotEquals in a Deny | identity: `Allow s3:* on *`<br>identity: `Deny s3:* on * if StringNotEquals aws:SourceVpce = vpce-1` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = absent` | **denied** | A negated operator on an absent key is true, so the Deny applies to every call made outside the endpoint. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) |
| 026 | MFA Deny that long-term keys walk past | identity: `Allow * on *`<br>identity: `Deny * on * if Bool aws:MultiFactorAuthPresent = false` | as `user/alice`: `s3:GetObject` on `data/a.csv`<br>`aws:MultiFactorAuthPresent = absent` | **allowed** | With a user access key the MFA key is absent, so Bool is false and the Deny never applies. AWS calls this check not reliable. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-multifactorauthpresent) |
| 027 | MFA Allow that is not MFA | identity: `Allow s3:GetObject on * if BoolIfExists aws:MultiFactorAuthPresent = true` | as `user/alice`: `s3:GetObject` on `data/a.csv`<br>`aws:MultiFactorAuthPresent = absent` | **allowed** | ...IfExists is true when the key is absent, so plain access keys pass a rule that looks like 'MFA required'. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-multifactorauthpresent) |
| 028 | MFA Deny against an instance role | identity: `Allow * on *`<br>identity: `Deny * on * if BoolIfExists aws:MultiFactorAuthPresent = false` | `s3:GetObject` on `data/a.csv`<br>`aws:MultiFactorAuthPresent = absent` | **denied** | An instance role never signs in with MFA. Whether the key is absent or false, BoolIfExists false is true and the Deny applies. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-multifactorauthpresent) *(derived)*<br>*Often wrong:* PMapper gives misleading MFA results for roles: https://github.com/nccgroup/PMapper/issues/116 |
| 029 | Null asks whether the key is missing | identity: `Allow secretsmanager:* on *`<br>identity: `Deny secretsmanager:* on * if Null aws:SourceVpce = true` | `secretsmanager:GetSecretValue` on `secret:db-AbCdEf`<br>`aws:SourceVpce = absent` | **denied** | Null:true means 'the key is not in the request'. The call used no endpoint, so the Deny applies. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_Null) |
| 030 | ForAllValues is true when there are no values | identity: `Allow sqs:CreateQueue on * if ForAllValues:StringEquals aws:TagKeys = team` | `sqs:CreateQueue` on `sqs:jobs`<br>`aws:TagKeys = absent` | **allowed** | No tags were sent. 'All of zero values match' is true, so the Allow applies. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html) |
| 031 | ForAnyValue is false when there are no values | identity: `Allow sqs:CreateQueue on *`<br>identity: `Deny sqs:CreateQueue on * if ForAnyValue:StringEquals aws:TagKeys = prod` | `sqs:CreateQueue` on `sqs:jobs`<br>`aws:TagKeys = absent` | **allowed** | No tag was sent, so no value matches and the Deny does not apply. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html) |
| 032 | Several values under a negated operator | identity: `Allow s3:* on *`<br>identity: `Deny s3:* on * if StringNotEquals aws:SourceVpce = vpce-1, vpce-2` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = vpce-2` | **allowed** | For negated operators the list means 'none of these'. The value is on the list, so the Deny does not apply. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html) |
| 033 | StringEquals does not expand wildcards | identity: `Allow s3:GetObject on * if StringEquals aws:PrincipalArn = role/*` | `s3:GetObject` on `data/a.csv` | **denied** | With StringEquals the * is a normal character. StringLike or ArnLike would match. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) |
| 034 | Tag key ignores case, tag value does not | identity: `Allow secretsmanager:GetSecretValue on * if StringEquals aws:ResourceTag/Env = prod` | `secretsmanager:GetSecretValue` on `secret:db-AbCdEf`<br>`aws:ResourceTag/env = Prod` | **denied** | The tag is env=Prod. The key name matches in any case, but 'Prod' is not 'prod'. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html) *(derived)* |
| 035 | Session ARN in aws:PrincipalArn never matches | identity: `Allow s3:GetObject on * if ArnEquals aws:PrincipalArn = assumed-role/app/i-0123` | `s3:GetObject` on `data/a.csv` | **denied** | For role sessions aws:PrincipalArn holds the role ARN, never the session ARN. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-principalarn) |
| 036 | aws:userid holds the instance ID | identity: `Allow s3:GetObject on * if StringLike aws:userid = *:i-0123` | `s3:GetObject` on `data/a.csv`<br>role id: AROAEXAMPLEAPP | **allowed** | For an EC2 role aws:userid is role-id:instance-id, so the tool can work it out from collected data. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html) |
| 037 | Decimal numbers in conditions | identity: `Allow s3:* on *`<br>identity: `Deny s3:* on * if NumericLessThan s3:TlsVersion = 1.2` | `s3:GetObject` on `data/a.csv`<br>`s3:TlsVersion = 1.3` | **allowed** | 1.3 is not below 1.2, so the Deny does not apply. The caller chooses the TLS version. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html)<br>*Often wrong:* IAMSpy once accepted only whole numbers: https://github.com/ReversecLabs/IAMSpy/issues/22 |
| 038 | The caller picks the value | identity: `Allow s3:PutObject on data/* if StringEquals s3:x-amz-server-side-encryption = AES256` | `s3:PutObject` on `data/a.csv`<br>`s3:x-amz-server-side-encryption = AES256` | **allowed** | This key is a request header the attacker sends. Choose the value that works and record it as a requirement of the step. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/amazon-s3-policy-keys.html) *(derived)* |
| 039 | IAM calls count as us-east-1 | identity: `Allow * on *`<br>identity: `Deny * on * if StringNotEquals aws:RequestedRegion = eu-west-1` | `iam:CreateAccessKey` on `user/alice`<br>`aws:RequestedRegion = us-east-1` | **denied** | IAM is a global service whose calls carry aws:RequestedRegion = us-east-1, whatever Region the attacker works in. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-requestedregion) |
| 040 | False beats unknown inside one Condition | identity: `Allow s3:GetObject on * if StringEquals aws:PrincipalTag/team = red and StringEquals aws:SourceVpce = vpce-1` | `s3:GetObject` on `data/a.csv`<br>`aws:PrincipalTag/team = blue` | **denied** | All keys must match. The team tag is known to be 'blue', so the unknown endpoint cannot save the statement. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-logic-multiple-context-keys-or-values.html) *(derived)* |
| 041 | A sure Allow beats an unknown Allow | identity: `Allow s3:GetObject on * if StringEquals aws:SourceVpce = vpce-1`<br>identity: `Allow s3:Get* on data/*` | `s3:GetObject` on `data/a.csv` | **allowed** | One of two Allows is certain, so the unknown one does not matter. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(derived)* |
| 042 | A possible Deny over a sure Allow | identity: `Allow s3:* on *`<br>identity: `Deny s3:* on * if StringNotEquals aws:SourceVpc = vpc-1` | `s3:GetObject` on `data/a.csv` | **unknown**<br>missing: aws:SourceVpc | The Allow is certain, but the Deny depends on where the caller is. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(derived)* |
| 043 | A possible Deny when nothing allows | identity: `Allow sqs:* on *`<br>identity: `Deny s3:* on * if StringNotEquals aws:SourceVpc = vpc-1` | `s3:GetObject` on `data/a.csv` | **denied** | No Allow could ever apply, so the unknown Deny changes nothing. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(derived)* |
| 044 | A key your table does not know | identity: `Allow s3:GetObject on * if StringEquals aws:SomeFutureKey = x` | `s3:GetObject` on `data/a.csv` | **unknown**<br>missing: aws:SomeFutureKey | AWS keeps adding keys. An unrecognised key must give unknown, never true or false. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html) *(derived)* |
| 045 | SourceIp rule, call from the instance over the internet | identity: `Allow s3:GetObject on * if IpAddress aws:SourceIp = 198.51.100.10/32` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceIp = 198.51.100.10`<br>position: on instance, no endpoint | **allowed** | On the instance and without an endpoint, aws:SourceIp is the public address the instance or its NAT gateway uses. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourceip) |
| 046 | SourceIp rule, call from the instance through an S3 endpoint | identity: `Allow s3:GetObject on * if IpAddress aws:SourceIp = 198.51.100.10/32` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceIp = absent`; `aws:VpcSourceIp = 10.0.1.20`; `aws:SourceVpce = vpce-1`; `aws:SourceVpc = vpc-1`<br>position: on instance, through endpoint | **denied** | Through a VPC endpoint aws:SourceIp is absent (aws:VpcSourceIp appears instead), so the same rule now fails. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourceip) |
| 047 | SourceIp rule, credentials copied elsewhere | identity: `Allow s3:GetObject on * if IpAddress aws:SourceIp = 198.51.100.10/32` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceIp = 192.0.2.66`<br>position: off instance | **denied** | The attacker's own address is not on the list. This is one of the few rules that stops copied credentials. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourceip) |
| 048 | SourceInstanceArn does not stop copied credentials | identity: `Allow s3:GetObject on * if ArnEquals ec2:SourceInstanceARN = instance/i-0123` | `s3:GetObject` on `data/a.csv`<br>`ec2:SourceInstanceARN = instance/i-0123`; `aws:SourceIp = 192.0.2.66`<br>position: off instance | **allowed** | The instance ARN is written into the role session when EC2 creates it, so it stays the same wherever the credentials are used. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-ec2-source-instance-arn) *(derived)* |
| 049 | AWS 'same VPC' Deny, call from the instance through an endpoint | identity: `Allow s3:GetObject on *`<br>identity: `Deny * on * if StringNotEquals aws:SourceVpc = ${aws:Ec2InstanceSourceVpc} and Null ec2:SourceInstanceARN = false and BoolIfExists aws:ViaAWSService = false` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpc = vpc-1`; `aws:SourceVpce = vpce-1`; `aws:Ec2InstanceSourceVpc = vpc-1`; `ec2:SourceInstanceARN = instance/i-0123`; `aws:ViaAWSService = false`<br>position: on instance, through endpoint | **allowed** | aws:SourceVpc equals the VPC written into the credentials, so the Deny does not apply. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-ec2instancesourcevpc) |
| 050 | AWS 'same VPC' Deny, credentials copied elsewhere | identity: `Allow s3:GetObject on *`<br>identity: `Deny * on * if StringNotEquals aws:SourceVpc = ${aws:Ec2InstanceSourceVpc} and Null ec2:SourceInstanceARN = false and BoolIfExists aws:ViaAWSService = false` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpc = absent`; `aws:SourceVpce = absent`; `aws:Ec2InstanceSourceVpc = vpc-1`; `ec2:SourceInstanceARN = instance/i-0123`; `aws:ViaAWSService = false`<br>position: off instance | **denied** | Outside the VPC aws:SourceVpc is absent, the negated operator is true, and the Deny applies. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-ec2instancesourcevpc) |

### Level 3: Limits: boundary, session policy, SCP

| ID | Case | Policies | Request | Answer | Why |
|---|---|---|---|---|---|
| 051 | A boundary limits an administrator | identity: `Allow * on *`<br>boundary: `Allow s3:*, ec2:* on *` | `iam:CreateUser` on `user/new` | **denied** | Identity policy and boundary must both allow. The boundary does not mention IAM. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)<br>*Often wrong:* PMapper queries ignore boundaries: https://github.com/nccgroup/PMapper/issues/129 |
| 052 | A boundary gives nothing by itself | identity: `Allow sqs:* on *`<br>boundary: `Allow s3:* on *` | `s3:GetObject` on `data/a.csv` | **denied** | A boundary is a limit, not a grant. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) |
| 053 | A boundary with only Deny statements | identity: `Allow * on *`<br>boundary: `Deny iam:* on *` | `s3:GetObject` on `data/a.csv` | **denied** | A boundary must contain an Allow for the action. With only Deny statements it allows nothing at all. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) *(derived)* |
| 054 | The boundary document is missing from the data | identity: `Allow s3:GetObject on *`<br>boundary: not read | `s3:GetObject` on `data/a.csv` | **unknown**<br>missing: boundary policy document | GetAccountAuthorizationDetails gives only the boundary's ARN on the role. If the document was not collected, the limit exists but its content is not known. [doc](https://docs.aws.amazon.com/IAM/latest/APIReference/API_RoleDetail.html) *(derived)*<br>*Often wrong:* PMapper crashes when a policy is used only as a boundary: https://github.com/nccgroup/PMapper/issues/121 |
| 055 | A session policy cuts the role down | identity: `Allow s3:* on *`<br>session: `Allow s3:ListBucket on *` | `s3:GetObject` on `data/a.csv` | **denied** | A session's rights are the overlap of the role's policies and the session policy. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html#policies_session) |
| 056 | A session policy with a Deny | identity: `Allow s3:* on *`<br>session: `Allow * on *`<br>session: `Deny s3:GetObject on *` | `s3:GetObject` on `data/a.csv` | **denied** | A session policy can hold a Deny too, and it wins like any other Deny. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html) |
| 057 | An SCP Deny stops an administrator | identity: `Allow * on *`<br>SCP 111 root: `Allow * on *`<br>SCP 111 account: `Allow * on *`<br>SCP 111 account: `Deny iam:Create* on *` | `iam:CreateUser` on `user/new` | **denied** | SCPs limit every user and role of a member account, administrators and the root user included. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)<br>*Often wrong:* PMapper went on showing such paths for administrators (closed in October 2021): https://github.com/nccgroup/PMapper/issues/94 |
| 058 | One organization level without an Allow | identity: `Allow * on *`<br>SCP 111 root: `Allow * on *`<br>SCP 111 ou: `Allow ec2:* on *`<br>SCP 111 account: `Allow * on *` | `s3:GetObject` on `data/a.csv` | **denied** | Every level from the root to the account must allow the action. The OU level allows only EC2. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_evaluation.html) |
| 059 | An SCP Allow with a condition | identity: `Allow sqs:SendMessage on *`<br>SCP 111 root: `Allow * on *`<br>SCP 111 account: `Allow * on * if StringEquals aws:RequestedRegion = us-east-1` | `sqs:SendMessage` on `sqs(eu-west-1):jobs`<br>`aws:RequestedRegion = eu-west-1` | **denied** | SCP Allow statements can now carry conditions. The queue is in eu-west-1, so the account level has no matching Allow. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps_syntax.html) |
| 060 | SCPs do not limit the management account | identity: `Allow s3:GetObject on *`<br>SCP 111 root: `Allow * on *`<br>SCP 111 root: `Deny s3:* on *` | `s3:GetObject` on `data/a.csv`<br>account 111 is the management account | **allowed** | SCPs never apply to users and roles in the management account. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html) |
| 061 | SCPs do not limit service-linked roles | identity: `Allow ec2:DescribeInstances on *`<br>SCP 111 root: `Allow * on *`<br>SCP 111 account: `Allow * on *`<br>SCP 111 account: `Deny ec2:* on *` | as `role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling`: `ec2:DescribeInstances` on `*` | **allowed** | SCPs never affect service-linked roles, so an SCP does not stop a path that runs through one. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html)<br>*Often wrong:* PMapper applied SCPs to them too (closed in January 2022): https://github.com/nccgroup/PMapper/issues/104 |
| 062 | SCPs exist but cannot be read | identity: `Allow s3:GetObject on *`<br>SCPs: not read<br>RCPs: not read | `s3:GetObject` on `data/a.csv` | **unknown**<br>missing: SCPs, RCPs | Everything visible allows it, but the account is in an organization and a member account cannot read the SCPs or RCPs. [doc](https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html) *(derived)* |
| 063 | SCPs settled, RCPs still hidden | identity: `Allow s3:GetObject on *`<br>SCP 111 root: `Allow * on *`<br>SCP 111 account: `Allow * on *`<br>RCPs: not read | `s3:GetObject` on `data/a.csv` | **unknown**<br>missing: RCPs | The policy simulator can answer for SCPs but does not support RCPs. S3 is covered by RCPs, so one item stays open. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html) *(derived)* |
| 064 | Unreadable SCPs do not hide a sure no | identity: `Allow s3:* on *`<br>identity: `Deny s3:GetObject on *`<br>SCPs: not read<br>RCPs: not read | `s3:GetObject` on `data/a.csv` | **denied** | The explicit Deny is certain. Whatever the SCPs say, the answer stays denied. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(derived)* |
| 065 | Unreadable SCPs and a boundary that lacks the action | identity: `Allow * on *`<br>boundary: `Allow ec2:* on *`<br>SCPs: not read<br>RCPs: not read | `s3:GetObject` on `data/a.csv` | **denied** | The boundary is a required check and is a certain no, so the unknown SCPs do not matter. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) *(derived)* |
| 066 | Unreadable SCPs, service that RCPs do not cover | identity: `Allow lambda:UpdateFunctionCode on function:billing`<br>SCPs: not read | `lambda:UpdateFunctionCode` on `function:billing` | **unknown**<br>missing: SCPs | Lambda is not on the list of services that RCPs support, so only the SCPs are missing here. Name exactly what is missing. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html) *(derived)*<br>*Often wrong:* Cleave treats unreadable SCPs as 'no SCPs' and adds a note to the scan (seen in its source, not run) |

### Level 4: Resource policies and trust in one account

| ID | Case | Policies | Request | Answer | Why |
|---|---|---|---|---|---|
| 067 | Bucket policy names the role, no identity policy | policy of data: `Allow s3:GetObject on data/* for role/app` | `s3:GetObject` on `data/a.csv` | **allowed** | In one account a resource policy that names the caller is enough on its own. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| 068 | Same, but the role has a boundary without S3 | policy of data: `Allow s3:GetObject on data/* for role/app`<br>boundary: `Allow sqs:*, ec2:* on *` | `s3:GetObject` on `data/a.csv` | **denied** | A grant to the role ARN is still limited by the role's boundary (and by a session policy). [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html#access_policies_boundaries-eval-logic)<br>*Often wrong:* iam-simulate had an open fix for boundary conditions on role grants on 2026-12-23: https://github.com/act-security-labs/iam-simulate/pull/246 |
| 069 | Bucket policy names the role session, boundary without S3 | policy of data: `Allow s3:GetObject on data/* for assumed-role/app/i-0123`<br>boundary: `Allow sqs:*, ec2:* on *` | `s3:GetObject` on `data/a.csv` | **allowed** | A grant to the session ARN goes straight to the session. A missing Allow in boundary or session policy does not limit it. For EC2 the session name is the instance ID. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| 070 | Bucket policy names the user, boundary without S3 | policy of data: `Allow s3:GetObject on data/* for user/alice`<br>boundary: `Allow sqs:*, ec2:* on *` | as `user/alice`: `s3:GetObject` on `data/a.csv` | **allowed** | A grant to a user ARN is not limited by a missing Allow in the user's boundary. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html#access_policies_boundaries-eval-logic) |
| 071 | Principal * with aws:PrincipalArn, boundary without S3 | policy of data: `Allow s3:GetObject on data/* for * if ArnEquals aws:PrincipalArn = role/app`<br>boundary: `Allow sqs:*, ec2:* on *` | `s3:GetObject` on `data/a.csv` | **allowed** | This looks the same as naming the role, but boundaries and session policies do not limit it unless they contain a Deny. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-roles)<br>*Often wrong:* iam-simulate corrected this in March 2026: https://github.com/act-security-labs/iam-simulate/releases/tag/v0.1.120 . Cleave still applies the boundary (seen in its source, not run) |
| 072 | Principal * meant for another role | policy of data: `Allow s3:GetObject on data/* for * if ArnEquals aws:PrincipalArn = role/other` | `s3:GetObject` on `data/a.csv` | **denied** | It looks public, but the Condition lets in only role/other. For role/app nothing matches. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-roles)<br>*Often wrong:* IAMSpy does not enforce this condition (open since 2023): https://github.com/ReversecLabs/IAMSpy/issues/17 |
| 073 | A boundary Deny stops a grant to the session | policy of data: `Allow s3:GetObject on data/* for assumed-role/app/i-0123`<br>boundary: `Allow * on *`<br>boundary: `Deny s3:GetObject on *` | `s3:GetObject` on `data/a.csv` | **denied** | A grant to the session goes around a missing Allow in the boundary, but never around a Deny in it. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html) |
| 074 | Bucket policy names only the account | policy of data: `Allow s3:GetObject on data/* for account 111` | `s3:GetObject` on `data/a.csv` | **denied** | Naming the account hands the decision to that account's identity policies. The role has none, so nothing is granted. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-accounts) |
| 075 | A bucket policy Deny stops an administrator | identity: `Allow * on *`<br>policy of data: `Deny s3:* on data, data/* for role/app` | `s3:GetObject` on `data/a.csv` | **denied** | A Deny counts in every policy type, whoever holds AdministratorAccess. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)<br>*Often wrong:* Tested by pathfinding-labs: https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-bucket-policy |
| 076 | A grant to the session does not skip SCPs | policy of data: `Allow s3:GetObject on data/* for assumed-role/app/i-0123`<br>SCP 111 root: `Allow * on *`<br>SCP 111 account: `Allow ec2:* on *` | `s3:GetObject` on `data/a.csv` | **denied** | SCPs are checked before the resource policy. Only the boundary and session steps are skipped. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) |
| 077 | Principal * that only a service can use | policy of sqs:jobs: `Allow sqs:SendMessage on sqs:jobs for * if ArnEquals aws:SourceArn = sns:events` | `sqs:SendMessage` on `sqs:jobs`<br>`aws:SourceArn = absent` | **denied** | aws:SourceArn exists only when an AWS service calls for a resource. In the attacker's own call it is absent, so this queue is not public. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourcearn) |
| 078 | NotPrincipal Deny and a role with a boundary | identity: `Allow s3:* on *`<br>policy of data: `Deny s3:* on data, data/* for NotPrincipal role/app, account 111`<br>boundary: `Allow * on *` | `s3:GetObject` on `data/a.csv` | **denied** | Deny + NotPrincipal always hits a principal that has a boundary, even when the principal is listed as an exception. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)<br>*Often wrong:* Cleave skips NotPrincipal statements, so it loses this Deny (seen in its source, not run) |
| 079 | Policy still points at a deleted role | policy of data: `Allow s3:GetObject on data/* for AROAEXAMPLEDELETED` | `s3:GetObject` on `data/a.csv`<br>role id: AROAEXAMPLENEWROLE | **denied** | AWS stores the role's unique ID. A new role with the same name has another ID, so the old grant does not reach it. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-roles) |
| 080 | Role with a path, session ARN without it | policy of data: `Allow s3:GetObject on data/* for assumed-role/app/i-0123` | as `role/service/app`: `s3:GetObject` on `data/a.csv` | **allowed** | Session ARNs leave out the role path, so role/service/app appears as assumed-role/app/... Compare account and role name, not the full text. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html) *(derived)*<br>*Often wrong:* iam-simulate fixed this in June 2026: https://github.com/act-security-labs/iam-simulate/pull/164 |
| 081 | Identity policy allows AssumeRole, trust policy names someone else | identity: `Allow sts:AssumeRole on role/admin`<br>trust: `Allow sts:AssumeRole for role/deployer` | `sts:AssumeRole` on `role/admin` | **denied** | A role is the exception to 'identity policy is enough in one account'. The trust policy must let the caller in. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)<br>*Often wrong:* The policy simulator said allowed; a real call was denied: https://github.com/ReversecLabs/IAMSpy/issues/25 |
| 082 | Trust policy names the caller's role, no identity policy | trust: `Allow sts:AssumeRole for role/app` | `sts:AssumeRole` on `role/admin` | **allowed** | In one account a trust policy that names the caller directly is enough. No sts:AssumeRole permission is needed. [doc](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) *Published test:* https://github.com/ReversecLabs/IAMSpy/issues/25<br>*Often wrong:* The policy simulator said denied, and pathfinding-labs expects denied for the user version: https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-assume-role-edges |
| 083 | Trust policy names only the account, no identity policy | trust: `Allow sts:AssumeRole for account 111` | `sts:AssumeRole` on `role/admin` | **denied** | Naming the account means 'whoever this account allows'. The caller still needs its own Allow for sts:AssumeRole. [doc](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) |
| 084 | A role that tries to assume itself | identity: `Allow sts:AssumeRole on role/app`<br>trust: `Allow sts:AssumeRole for ec2.amazonaws.com` | `sts:AssumeRole` on `role/app` | **denied** | A role does not trust itself automatically. Its trust policy must name the role or the account. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_update-role-trust-policy.html) |
| 085 | External ID in a trust policy | identity: `Allow sts:AssumeRole on role/admin`<br>trust: `Allow sts:AssumeRole for account 111 if StringEquals sts:ExternalId = x-42` | `sts:AssumeRole` on `role/admin`<br>`sts:ExternalId = x-42` | **allowed** | The caller sends the external ID, and its value is readable in the trust policy. Record it as a requirement, not as a blocker. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) *(derived)* |

### Level 5: Several checks and service rules

| ID | Case | Policies | Request | Answer | Why |
|---|---|---|---|---|---|
| 086 | Encrypted object, no kms:Decrypt | identity: `Allow s3:GetObject on *`<br>key policy default: `Allow kms:* on * for account 111` | `s3:GetObject` on `data/a.csv` + `kms:Decrypt` on `key/K`<br>object encryption: SSE-KMS with the customer managed key key/K | **denied** | Reading an object encrypted with a customer managed key needs s3:GetObject and kms:Decrypt. The second is missing. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html) |
| 087 | Unknown S3 check, certain KMS no | identity: `Allow s3:GetObject on * if StringEquals aws:SourceVpce = vpce-1`<br>key policy default: `Allow kms:* on * for account 111` | `s3:GetObject` on `data/a.csv` + `kms:Decrypt` on `key/K`<br>object encryption: SSE-KMS with the customer managed key key/K | **denied** | The S3 check is unknown (endpoint not given) but the KMS check is a certain no. Both are required, so the call can never work. Do not stop at the first unknown. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html) *(derived)*<br>*Often wrong:* Returning 'unknown' as soon as the S3 condition cannot be decided hides the missing KMS permission |
| 088 | Certain S3 yes, unknown KMS check | identity: `Allow s3:GetObject on *`<br>identity: `Allow kms:Decrypt on key/K if IpAddress aws:SourceIp = 203.0.113.0/24`<br>key policy default: `Allow kms:* on * for account 111` | `s3:GetObject` on `data/a.csv` + `kms:Decrypt` on `key/K`<br>object encryption: SSE-KMS with the customer managed key key/K | **unknown**<br>missing: aws:SourceIp | Nothing is a certain no, and one required check is open. The answer names the open key. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html) *(derived)* |
| 089 | Object encrypted with the AWS managed key | identity: `Allow s3:GetObject on *`<br>key policy default: `Allow kms:Decrypt, kms:GenerateDataKey* on * for * if StringEquals kms:CallerAccount = account 111 and StringEquals kms:ViaService = s3.us-east-1.amazonaws.com` | `s3:GetObject` on `data/a.csv` + `kms:Decrypt` on `key/aws-managed-s3`<br>object encryption: SSE-KMS with aws/s3 | **allowed** | The policy of aws/s3 already lets every principal of the account decrypt through S3, so no kms permission is needed. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html) |
| 090 | Key policy without the account statement | identity: `Allow kms:Decrypt on key/K`<br>key policy default: `Allow kms:* on * for role/key-admin` | `kms:Decrypt` on `key/K` | **denied** | For a KMS key an identity Allow counts only if the key policy hands the decision to the account. This one does not. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html) |
| 091 | Key policy names the role | key policy default: `Allow kms:* on * for role/key-admin`<br>key policy default: `Allow kms:Decrypt on * for role/app` | `kms:Decrypt` on `key/K` | **allowed** | A key policy that names the role directly is enough in the same account. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html) |
| 092 | Identity Deny against a key policy grant | identity: `Deny kms:* on *`<br>key policy default: `Allow kms:Decrypt on * for role/app` | `kms:Decrypt` on `key/K` | **denied** | Without the account statement identity Allows are useless, but identity Denies still work. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)<br>*Often wrong:* Cleave returns allowed for a direct key policy grant before it looks at identity Denies, boundary or SCPs (seen in its source, not run) |
| 093 | Access through a KMS grant only | key policy default: `Allow kms:* on * for role/key-admin`<br>grant: `Decrypt to role/app` | `kms:Decrypt` on `key/K` | **allowed** | Neither the key policy nor an identity policy allows this; a grant does. Grants are visible only with kms:ListGrants. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)<br>*Often wrong:* Tools that skip ListGrants miss this path. Cleave's source says a read-only scan cannot see grants, but SecurityAudit allows kms:List* |
| 094 | A Deny beats a KMS grant | identity: `Deny kms:Decrypt on key/K`<br>key policy default: `Allow kms:* on * for role/key-admin`<br>grant: `Decrypt to role/app` | `kms:Decrypt` on `key/K` | **denied** | Grants only add permission. AWS: access needs an Allow in a key policy, IAM policy or grant, and no Deny in any of them. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html) |
| 095 | The volume grant is not the instance role's | key policy default: `Allow kms:* on * for role/key-admin`<br>grant: `Decrypt to assumed-role/aws:ec2-infrastructure/i-0123` | `kms:Decrypt` on `key/K` | **denied** | For encrypted volumes EC2 receives a grant under aws:ec2-infrastructure. That is a different principal from the instance role. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/determining-access-grants.html) *(derived)* |
| 096 | Grants were not collected | key policy default: `Allow kms:* on * for role/key-admin`<br>KMS grants: not read | `kms:Decrypt` on `key/K` | **unknown**<br>missing: kms:ListGrants result for the key | The key policy gives nothing, but a grant could. Without ListGrants the tool cannot say no. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/determining-access-grants.html) *(derived)* |
| 097 | Alias ARN as the resource | identity: `Allow kms:Decrypt on alias/app`<br>key policy default: `Allow kms:* on * for account 111` | `kms:Decrypt` on `key/K` | **denied** | Key operations are checked on the key ARN. An alias ARN in Resource never matches them. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/cmks-in-iam-policies.html) |
| 098 | kms:ViaService, attacker calls KMS directly | identity: `Allow s3:GetObject on *`<br>identity: `Allow kms:Decrypt on key/K if StringEquals kms:ViaService = s3.us-east-1.amazonaws.com`<br>key policy default: `Allow kms:* on * for account 111` | `kms:Decrypt` on `key/K`<br>`kms:ViaService = absent` | **denied** | kms:ViaService exists only when a service calls KMS for you. In a direct call it is absent. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-via-service) |
| 099 | kms:ViaService, attacker reads through S3 | identity: `Allow s3:GetObject on *`<br>identity: `Allow kms:Decrypt on key/K if StringEquals kms:ViaService = s3.us-east-1.amazonaws.com`<br>key policy default: `Allow kms:* on * for account 111` | `s3:GetObject` on `data/a.csv` + `kms:Decrypt` on `key/K`<br>object encryption: SSE-KMS with the customer managed key key/K | **allowed** | The same policy works when S3 makes the KMS call, so the data is still readable. Check the call the attacker would really make. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html#conditions-kms-via-service) |
| 100 | Endpoint condition on the key policy | identity: `Allow s3:GetObject on *`<br>key policy default: `Allow kms:Decrypt on * for role/app if StringEquals aws:SourceVpce = vpce-1` | `s3:GetObject` on `data/a.csv` + `kms:Decrypt` on `key/K`<br>`aws:SourceVpce = vpce-1`<br>object encryption: SSE-KMS with the customer managed key key/K | **denied** | The object is read through vpce-1, but S3's own call to KMS does not carry aws:SourceVpce. The key policy never matches. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_forward_access_sessions.html) *(derived)* |
| 101 | Old object versions need another action | identity: `Allow s3:GetObject on *` | `s3:GetObjectVersion` on `data/a.csv` | **denied** | Reading with a versionId is checked as s3:GetObjectVersion, which s3:GetObject does not include. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html) |
| 102 | PassRole limited to another service | identity: `Allow iam:PassRole on role/admin if StringEquals iam:PassedToService = lambda.amazonaws.com` | `iam:PassRole` on `role/admin`<br>`iam:PassedToService = ec2.amazonaws.com` | **denied** | The path launches an EC2 instance, so the value is ec2.amazonaws.com. The path decides this value, so it is known in advance. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html) |
| 103 | PassRole limited by role tags | identity: `Allow iam:PassRole on * if StringEquals iam:ResourceTag/tier = app` | `iam:PassRole` on `role/admin`<br>`iam:ResourceTag/tier = app`; `iam:PassedToService = ec2.amazonaws.com` | **unknown**<br>missing: AWS gives no reliable rule for ResourceTag with iam:PassRole | AWS says ResourceTag conditions with iam:PassRole do not give reliable results, so do not answer yes or no. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html) |
| 104 | RunInstances allowed only on instances | identity: `Allow ec2:RunInstances on arn:aws:ec2:*:*:instance/*` | `ec2:RunInstances` on `instance/*` + `ec2:RunInstances` on `arn:aws:ec2:us-east-1::image/ami-1` and 4 more<br>`ec2:InstanceType = t3.micro` | **denied** | One RunInstances call is checked on the image, subnet, security group, network interface and volume too. All must be allowed. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_IfExists) *(derived)* |
| 105 | Instance type rule without IfExists | identity: `Allow ec2:RunInstances on * if StringLike ec2:InstanceType = t3.*` | `ec2:RunInstances` on `instance/*` + `ec2:RunInstances` on `arn:aws:ec2:us-east-1::image/ami-1` and 4 more<br>`ec2:InstanceType = t3.micro` | **denied** | The key exists only for the instance. For the image and the other resources it is absent, so StringLike is false and no launch works. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_IfExists) |
| 106 | Block Public Access does not stop the account's own roles | identity: `Allow s3:GetObject on *` | `s3:GetObject` on `data/a.csv`<br>BPA on: all four | **allowed** | All four settings are on, but they only act against public and cross-account access. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) |
| 107 | Object written by another account | identity: `Allow s3:GetObject on *`<br>policy of data: `Allow s3:GetObject on data/* for role/app` | `s3:GetObject` on `data/a.csv`<br>object ownership: ObjectWriter; object owner: 222222222222 | **denied** | With Object Ownership 'ObjectWriter' the writer owns the object. The bucket policy cannot grant it; only the object's ACL can, and it does not. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-s3-evaluates-access-control.html)<br>*Often wrong:* Easy to miss: the owner of the bucket is not always the owner of the object |
| 108 | Object owner not known | identity: `Allow s3:GetObject on *` | `s3:GetObject` on `data/a.csv`<br>object ownership: ObjectWriter; object owner: not collected | **unknown**<br>missing: object owner | ACLs are still enabled on this bucket, so objects may belong to other accounts. The policies alone cannot settle it. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html) *(derived)* |
| 109 | Lambda policy that allows changing the code | policy of function:billing: `Allow lambda:UpdateFunctionCode on function:billing for role/app` | `lambda:UpdateFunctionCode` on `function:billing` | **allowed** | Since August 2026 a function's policy can allow control actions such as UpdateFunctionCode. In one account no identity policy is needed. [doc](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html) *(derived)*<br>*Often wrong:* Code written before that date may look only for invoke permissions in Lambda policies |
| 110 | Deny in a Lambda policy | identity: `Allow * on *`<br>policy of function:billing: `Deny lambda:InvokeFunction on function:billing for *` | `lambda:InvokeFunction` on `function:billing` | **denied** | Function policies can now contain Deny. Code written before August 2026 may look only for Allow. [doc](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html) *(derived)* |
| 111 | Policy on a Lambda alias | policy of function:billing:prod: `Allow lambda:InvokeFunction on function:billing:prod for role/app` | `lambda:InvokeFunction` on `function:billing` | **denied** | The policy belongs to the alias prod. A call to the function without a qualifier is another resource. [doc](https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html) *(derived)* |
| 112 | Topic open to * with aws:SourceOwner | policy of sns:alerts: `Allow sns:Publish on sns:alerts for * if StringEquals aws:SourceOwner = account 111` | `sns:Publish` on `sns:alerts` | **unknown**<br>missing: aws:SourceOwner | AWS says some services set this key when they publish. It does not say whether a direct call carries it. If it does, every role in the account may publish without an identity policy. [doc](https://docs.aws.amazon.com/sns/latest/dg/sns-access-policy-use-cases.html#source-account-versus-source-owner) *(derived)* |
| 113 | Batch call that needs the single action too | identity: `Allow secretsmanager:BatchGetSecretValue on *` | `secretsmanager:BatchGetSecretValue` on `*` + `secretsmanager:GetSecretValue` on `secret:db-AbCdEf` | **denied** | BatchGetSecretValue also needs GetSecretValue for each secret. [doc](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_BatchGetSecretValue.html) |
| 114 | Path call that ignores a Deny on one parameter | identity: `Allow ssm:GetParametersByPath on parameter/app*`<br>identity: `Deny ssm:* on parameter/app/secret` | `ssm:GetParametersByPath` on `parameter/app`<br>recursive: yes; returned: parameter/app/secret | **allowed** | The call is checked only for the path /app. With Recursive it returns every parameter below, also /app/secret, although a policy denies that one. The mirror image of the batch case: here the single item is never checked. [doc](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html)<br>*Often wrong:* Asking only GetParameter on /app/secret and answering no. iam-simulate has an open fix for this: https://github.com/act-security-labs/iam-simulate/pull/243 |
| 115 | Path call allowed only on one parameter | identity: `Allow ssm:GetParametersByPath on parameter/app/secret` | `ssm:GetParametersByPath` on `parameter/app`<br>recursive: yes; wanted: parameter/app/secret | **denied** | The Allow names the parameter, but the call is checked for the path /app. No path call returns this parameter. [doc](https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParametersByPath.html) *(derived)* |

### Level 6: Other accounts, RCPs, endpoints, open questions

| ID | Case | Policies | Request | Answer | Why |
|---|---|---|---|---|---|
| 116 | Other account, only the bucket policy allows | policy of data: `Allow s3:GetObject on data/* for 222:role/partner` | as `222:role/partner`: `s3:GetObject` on `data/a.csv` | **denied** | Across accounts both sides must allow. The partner role has no identity policy for it. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html) *Published test:* https://github.com/ReversecLabs/IAMSpy/issues/27<br>*Often wrong:* IAMSpy accepted one side until February 2026: https://github.com/ReversecLabs/IAMSpy/pull/28 |
| 117 | Other account, only the identity policy allows | identity: `Allow * on *` | as `222:role/partner`: `s3:GetObject` on `data/a.csv` | **denied** | An administrator in another account has no access until the bucket policy lets that account in. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html) *Published test:* https://github.com/ReversecLabs/IAMSpy/issues/27<br>*Often wrong:* PMapper reported access when no resource policy was passed in: https://github.com/nccgroup/PMapper/issues/102 |
| 118 | Other account, both sides allow | identity: `Allow s3:GetObject on data/*`<br>policy of data: `Allow s3:GetObject on data/* for account 222` | as `222:role/partner`: `s3:GetObject` on `data/a.csv` | **allowed** | Both accounts allow it. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html) |
| 119 | Other account, caller's boundary blocks | identity: `Allow * on *`<br>policy of data: `Allow s3:GetObject on data/* for 222:role/partner`<br>boundary: `Allow sqs:*, ec2:* on *` | as `222:role/partner`: `s3:GetObject` on `data/a.csv` | **denied** | Across accounts the caller's own side is always checked in full, boundary included. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html) |
| 120 | SCP of the bucket's account and an outside caller | identity: `Allow s3:GetObject on *`<br>policy of data: `Allow s3:GetObject on data/* for account 222`<br>SCP 111 account: `Allow * on *`<br>SCP 111 account: `Deny s3:* on *` | as `222:role/partner`: `s3:GetObject` on `data/a.csv` | **allowed** | SCPs limit the principals of their own account. The caller lives in another account. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html) |
| 121 | RCP and an outside caller | identity: `Allow s3:GetObject on *`<br>policy of data: `Allow s3:GetObject on data/* for account 222`<br>RCP 111 root: `Allow * on * for *`<br>RCP 111 root: `Deny s3:* on * for * if StringNotEqualsIfExists aws:PrincipalOrgID = o-1 and BoolIfExists aws:PrincipalIsAWSService = false` | as `222:role/partner`: `s3:GetObject` on `data/a.csv`<br>`aws:PrincipalOrgID = o-2`; `aws:PrincipalIsAWSService = false` | **denied** | RCPs protect resources of the account from every caller, including outsiders. This is the usual organization fence. [doc](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html) |
| 122 | Principal * limited to the organization | identity: `Allow s3:GetObject on *`<br>policy of data: `Allow s3:GetObject on data/* for * if StringEquals aws:PrincipalOrgID = o-1` | as `222:role/partner`: `s3:GetObject` on `data/a.csv`<br>`aws:PrincipalOrgID = o-1` | **allowed** | The caller's account is in o-1 and its identity policy allows the action, so every such role in the organization can read. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-principalorgid) |
| 123 | KMS key shared through RAM | identity: `Allow kms:Decrypt on 222:key/K`<br>key policy default: `Allow kms:* on * for account 222`<br>key policy AWS_RAM: `Allow kms:Encrypt, kms:Decrypt, kms:DescribeKey on 222:key/K for account 111` | `kms:Decrypt` on `222:key/K` | **allowed** | Since November 2026 a key can have a second policy named AWS_RAM. Either policy can allow. Reading only 'default' gives the wrong answer. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/key-sharing-ram.html) |
| 124 | Default key policy denies what RAM allows | identity: `Allow kms:Decrypt on 222:key/K`<br>key policy default: `Allow kms:* on * for account 222`<br>key policy default: `Deny kms:Decrypt on * for account 111`<br>key policy AWS_RAM: `Allow kms:Encrypt, kms:Decrypt, kms:DescribeKey on 222:key/K for account 111` | `kms:Decrypt` on `222:key/K` | **denied** | Both key policies are evaluated together, so a Deny in 'default' beats the Allow in AWS_RAM. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/policy-evaluation.html) |
| 125 | KMS action that never works across accounts | identity: `Allow kms:* on 222:key/K`<br>key policy default: `Allow kms:* on * for account 111` | `kms:ScheduleKeyDeletion` on `222:key/K` | **denied** | Across accounts only a short list of KMS actions works. Deleting a key is not on it, whatever the policies say. [doc](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html) |
| 126 | Other account's object encrypted with aws/s3 | identity: `Allow s3:GetObject, kms:Decrypt on *`<br>policy of partner-data: `Allow s3:GetObject on partner-data/* for role/app`<br>key policy default: `Allow kms:Decrypt on * for * if StringEquals kms:CallerAccount = 222222222222 and StringEquals kms:ViaService = s3.us-east-1.amazonaws.com` | `s3:GetObject` on `partner-data/a.csv` + `kms:Decrypt` on `222:key/aws-managed-s3`<br>account: 222222222222; object encryption: SSE-KMS with aws/s3 | **denied** | The AWS managed key accepts only callers of its own account, and its policy cannot be changed. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html) |
| 127 | SQS action that never works across accounts | identity: `Allow sqs:* on *`<br>policy of sqs:jobs: `Allow sqs:* on sqs:jobs for 222:role/partner` | as `222:role/partner`: `sqs:SetQueueAttributes` on `sqs:jobs` | **denied** | AWS lists SQS actions for which cross-account permission has no effect. SetQueueAttributes is one of them. [doc](https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-limitations-of-custom-policies.html) |
| 128 | Public policy, RestrictPublicBuckets on | policy of data: `Allow s3:GetObject on data/* for *` | as `anonymous`: `s3:GetObject` on `data/a.csv`<br>BPA on: RestrictPublicBuckets | **denied** | The policy is public, and RestrictPublicBuckets shuts out everyone except AWS services and the owner's account. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) |
| 129 | One public statement closes the partner's door too | identity: `Allow s3:GetObject on *`<br>policy of data: `Allow s3:GetObject on data/public/* for *`<br>policy of data: `Allow s3:GetObject on data/shared/* for 222:role/partner` | as `222:role/partner`: `s3:GetObject` on `data/shared/x`<br>BPA on: RestrictPublicBuckets | **denied** | One public statement makes the whole policy public. RestrictPublicBuckets then blocks all other accounts, also the partner named in a non-public statement. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) |
| 130 | BlockPublicPolicy switched on later | policy of data: `Allow s3:GetObject on data/* for *` | as `anonymous`: `s3:GetObject` on `data/a.csv`<br>BPA on: BlockPublicPolicy | **allowed** | BlockPublicPolicy only rejects new public policies. The one that is already there keeps working. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) |
| 131 | Public ACL on a bucket with ACLs disabled | none | as `anonymous`: `s3:GetObject` on `data/a.csv`<br>object ownership: BucketOwnerEnforced; acl: public-read | **denied** | With BucketOwnerEnforced, ACLs no longer grant anything. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html) |
| 132 | Access point allows, bucket does not | identity: `Allow s3:GetObject on *`<br>policy of accesspoint/partner-ap: `Allow s3:GetObject on accesspoint/partner-ap/object/* for 222:role/partner` | as `222:role/partner`: `s3:GetObject` on `accesspoint/partner-ap/object/a.csv` + `s3:GetObject` on `data/a.csv` | **denied** | Access point and bucket must both allow. The bucket policy says nothing about the partner or the access point. [doc](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-points-policies.html) |
| 133 | Endpoint policy blocks on the instance | identity: `Allow s3:GetObject on *`<br>endpoint policy: `Allow s3:* on logs, logs/* for *` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = vpce-1`<br>position: on instance, through endpoint | **denied** | The traffic goes through an endpoint whose policy allows only the logs bucket. [doc](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html) |
| 134 | The same endpoint policy after the credentials are copied | identity: `Allow s3:GetObject on *`<br>endpoint policy: `Allow s3:* on logs, logs/* for *` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = absent`<br>position: off instance | **allowed** | Elsewhere the attacker does not use that endpoint, so its policy is never checked. An endpoint policy does not contain stolen credentials. [doc](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html) *(derived)* |
| 135 | An endpoint policy with a Deny | identity: `Allow s3:GetObject on *`<br>endpoint policy: `Allow * on * for *`<br>endpoint policy: `Deny s3:* on * for * if StringNotEquals aws:ResourceAccount = 222222222222` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = vpce-1`; `aws:ResourceAccount = account 111`<br>position: on instance, through endpoint | **denied** | An endpoint policy can hold a Deny too. This one blocks every bucket outside account 222222222222. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html) |
| 136 | Gateway endpoint policy that names the account | identity: `Allow s3:GetObject on *`<br>endpoint policy: `Allow s3:* on * for account 111` | `s3:GetObject` on `data/a.csv`<br>`aws:SourceVpce = vpce-1`<br>endpoint type: gateway | **denied** | In gateway endpoint policies (S3, DynamoDB) an account as Principal means only its root user. Use Principal * with aws:PrincipalArn. [doc](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-access.html#vpc-endpoint-policies-gateway) |
| 137 | Public function URL with half of the permissions | policy of function:billing: `Allow lambda:InvokeFunctionUrl on function:billing for *` | as `anonymous`: `lambda:InvokeFunctionUrl` on `function:billing` + `lambda:InvokeFunction` on `function:billing` | **denied** | Function URLs created since October 2025 need lambda:InvokeFunctionUrl and lambda:InvokeFunction. [doc](https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html) |
| 138 | Trust policy names a user whose boundary lacks sts:AssumeRole | trust: `Allow sts:AssumeRole for user/alice`<br>boundary: `Allow sqs:*, ec2:* on *` | as `user/alice`: `sts:AssumeRole` on `role/admin` | **unknown**<br>missing: a real test: AWS pages disagree | AWS documents both answers. The evaluation rules say a grant to a user ARN skips the boundary; the trust policy page says the boundary must allow sts:AssumeRole. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_update-role-trust-policy.html) [other page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(conflict)* |
| 139 | Two unknowns that cannot both be true | identity: `Allow s3:GetObject on * if StringEquals aws:SourceVpce = vpce-1`<br>policy of data: `Deny s3:* on data, data/* for * if StringNotEquals aws:SourceVpce = vpce-2` | `s3:GetObject` on `data/a.csv` | **denied**<br>(unknown is acceptable) | Through vpce-1 the Deny applies, and through any other endpoint or none the Allow is missing. No value works. A simple evaluator says unknown, which is safe but less exact. [doc](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html) *(derived)* |


---

## 6. How to prove the function is right

### 6.1 The IAM policy simulator

**Covers today:** identity policies, boundaries, SCPs, and one resource policy that you pass in ([guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)). `SimulateCustomPolicy` accepts plain policy text and SCPs ordered by level, up to 7 levels ([API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html)). The July 2026 release moved it into the IAM console, added SCP input, and reports identity and resource policy separately for cross-account requests ([launch](https://aws.amazon.com/about-aws/whats-new/2026/07/iam-policy-simulator-iam-console/)).

**Differs from real behaviour:**
- **No resource policies for roles.** "Simulation of resource-based policies isn't supported for IAM roles" ([API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html)). That is exactly our main case. A published test shows it: for `sts:AssumeRole` the simulator denied a role that really could, and allowed one that really could not ([IAMSpy issue 25](https://github.com/ReversecLabs/IAMSpy/issues/25)).
- No RCPs, and results can differ for VPC endpoint policies, role chaining and several resource policies ([guide](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html)).
- Missing context keys are returned in `MissingContextValues`, and the decision treats the statement as not matching, so its "denied" can mean "unknown" ([API](https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html)).

**Use it for** levels 1 to 3 with `SimulateCustomPolicy`. It is an AWS call, so only the owner runs it.

### 6.2 IAM Access Analyzer

| Feature | Use here | Limit | Source |
|---|---|---|---|
| `ValidatePolicy` | catches broken test policies | checks grammar and best practice, not access | [validation](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-policy-validation.html) |
| `CheckAccessNotGranted`, `CheckNoNewAccess`, `CheckNoPublicAccess` | second opinion on one policy; `CheckNoNewAccess` fits the property "removing an Allow grants nothing new" | they look at one policy, not at a whole request; new-access checks are charged per check | [custom checks](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html) |
| Internal access analyzer | the closest thing to an answer key: AWS evaluates identity, resource, boundary, SCP and RCP together | must be created and is charged per resource; only S3 buckets, S3 directory buckets, RDS snapshots and DynamoDB | [concepts](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html), [resource types](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html) |
| External access analyzer | public and cross-account exposure | prefers a false alarm when unsure; ignores the other account's policies | [concepts](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-concepts.html) |

### 6.3 Expected answers in pathfinding-labs

DataDog's [pathfinding-labs](https://github.com/DataDog/pathfinding-labs) (Apache-2.0) has 11 scenarios under `modules/scenarios/aws/tool-testing`. I read the README and Terraform of each, at commit `7c43b5f` (2026-12-22).

| Scenario | What it tests |
|---|---|
| [test-direct-and-indirect-bucket-access-multi-path](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-direct-and-indirect-bucket-access-multi-path) | three routes to one bucket: direct, through a role that trusts the user, through a role whose trust policy the user can change |
| [test-effective-permissions-evaluation](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-effective-permissions-evaluation) | 39 principals, 15 admin and 24 not: managed, inline, group and split policies, denies, NotAction, boundaries |
| [test-reverse-blast-radius-assume-role-edges](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-assume-role-edges) | when a "can assume" edge exists: trust side, identity side, both |
| [test-reverse-blast-radius-bucket-policy](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-bucket-policy) | access only through a bucket policy; a bucket policy Deny stops an administrator |
| [test-reverse-blast-radius-direct-and-indirect-through-admin](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-direct-and-indirect-through-admin) | a user reaches the bucket through an admin role that has no S3 statement |
| [test-reverse-blast-radius-escalation](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-escalation) | who can read now and who could after `CreateAccessKey` or `AttachUserPolicy` |
| [test-reverse-blast-radius-hop-depth](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-hop-depth) | zero, one and two AssumeRole hops |
| [test-reverse-blast-radius-identity-side-block](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-identity-side-block) | an explicit Deny and an EC2-only boundary remove access |
| [test-reverse-blast-radius-implicit-admin-access](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-reverse-blast-radius-implicit-admin-access) | administrators count for read and write; an admin role trusted only by EC2 |
| [test-s3-access-via-policy-attachment-type](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-s3-access-via-policy-attachment-type) | inline or managed, user or role: same result |
| [test-s3-read-write-delete-permission-edges](https://github.com/DataDog/pathfinding-labs/tree/main/modules/scenarios/aws/tool-testing/test-s3-read-write-delete-permission-edges) | eight principals with separate read, write and delete rights |

None of them uses a Condition, KMS, SCP, RCP, VPC endpoint, second account, NotResource or NotPrincipal (my search in the files). They cover levels 1, 3 and 4 of section 5.

**Do not copy these answers blindly:**
- `test-reverse-blast-radius-assume-role-edges` expects *denied* for a user that the trust policy names directly but that has no identity policy. AWS documents *allowed* ([AssumeRole](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html)), and a real test with roles got *allowed* ([issue 25](https://github.com/ReversecLabs/IAMSpy/issues/25)).
- In `test-effective-permissions-evaluation` two README texts do not match the Terraform: `split-boundary-mismatch` is said to keep `iam:*` but the policies leave nothing, and `boundary-na-ec2only` really has `NotAction ["*"]`. Read the expected answers from the Terraform.

### 6.4 Other evaluators for comparison

| Tool | Licence | Useful for | Limits found |
|---|---|---|---|
| [iam-simulate](https://github.com/act-security-labs/iam-simulate) | **AGPL-3.0** | the most complete: identity, resource, SCP, RCP, boundary, cross-account, explanations; very active | session policies "coming soon" (README). Run it as a separate program; do not copy code. |
| [IAMSpy](https://github.com/ReversecLabs/IAMSpy) | Apache-2.0 | GAAD input, resource policies, boundaries, SCPs; uses a solver | by default it assumes condition values that make access possible; trust policies not used for AssumeRole until [PR 32](https://github.com/ReversecLabs/IAMSpy/pull/32) is merged |
| [Cleave](https://github.com/Piyush-4007/Cleave) | MIT | closest in design: certain / possible / denied, 78 JSON fixtures | see the notes in section 5; no cross-account S3 or secrets, no KMS grants |
| [iamprover](https://github.com/UTKARSH698/iamprover) | Apache-2.0 | solver, over-approximates on purpose | README rules for boundaries and RCPs differ from AWS's; no date operators ([issue 1](https://github.com/UTKARSH698/iamprover/issues/1)) |
| [AWSHound](https://github.com/AWSHound/AWSHound) | Apache-2.0 | works offline from a GAAD file, own evaluator in Go | README and wiki front page do not describe its rules; not checked further. Account-level Block Public Access still open in [PR 4](https://github.com/AWSHound/AWSHound/pull/4) |
| [PMapper](https://github.com/nccgroup/PMapper) | **AGPL-3.0** | historic reference | last push 2024-08; boundaries ignored in queries ([129](https://github.com/nccgroup/PMapper/issues/129)) |

### 6.5 Published mistakes worth copying as tests

| Mistake | Where | Our case |
|---|---|---|
| Cross-account access accepted with one side only | [IAMSpy 27](https://github.com/ReversecLabs/IAMSpy/issues/27), [PMapper 102](https://github.com/nccgroup/PMapper/issues/102) | 116, 117 |
| AssumeRole: trust policy not used, so every request is denied | [IAMSpy 32](https://github.com/ReversecLabs/IAMSpy/pull/32), open; the opposite mistake, demanding both sides in one account, was proposed in [12](https://github.com/ReversecLabs/IAMSpy/pull/12) and not merged | 082 |
| Conditions in resource policies not enforced (`aws:PrincipalArn`) | [IAMSpy 17](https://github.com/ReversecLabs/IAMSpy/issues/17), open | 072 |
| Boundary treated wrongly for wildcard principals and role grants | [iam-simulate v0.1.120](https://github.com/act-security-labs/iam-simulate/releases/tag/v0.1.120), [246](https://github.com/act-security-labs/iam-simulate/pull/246) | 068, 071 |
| Numeric comparisons turned around | [iam-simulate 150](https://github.com/act-security-labs/iam-simulate/pull/150) | 037 |
| Role path lost in session ARNs | [iam-simulate 164](https://github.com/act-security-labs/iam-simulate/pull/164) | 080 |
| Regular expression characters not escaped | [iam-simulate 175](https://github.com/act-security-labs/iam-simulate/pull/175) | 009 |
| Short ARNs misread | [iam-simulate v0.1.131](https://github.com/act-security-labs/iam-simulate/releases/tag/v0.1.131) | 018 |
| SCP Deny missed for administrators; SCPs applied to service-linked roles | [PMapper 94](https://github.com/nccgroup/PMapper/issues/94), [104](https://github.com/nccgroup/PMapper/issues/104), both closed | 057, 061 |
| Path call judged on the parameter instead of the path | [iam-simulate 243](https://github.com/act-security-labs/iam-simulate/pull/243), open | 114, 115 |
| Boundary ignored in queries | [PMapper 129](https://github.com/nccgroup/PMapper/issues/129), open | 051 |
| MFA conditions and roles | [PMapper 116](https://github.com/nccgroup/PMapper/issues/116) | 028 |

### 6.6 Test methods

**How much does each method catch?** I broke 56 rules in my own evaluator, one at a time, and ran every test against each broken version.

| Test | Broken rules noticed |
|---|---|
| Properties of the kind "never increases" or "never changes" | 8 of 56 |
| The same plus properties with a known answer | 27 of 56 |
| The cases of section 5 | all 56 |

The property I was given to test, "adding a Deny never increases access", noticed **none**. An evaluator that ignores every Deny passes it, because nothing increases. So the cases carry the weight and the properties support them. Two limits of this measurement: I chose the broken rules myself, and I added cases until all were noticed.

**1. The cases of section 5.** I checked all 139 expected answers with a separately written evaluator that follows section 1.2: no disagreement. That proves the cases and the pseudocode agree with each other. It does not prove that AWS behaves this way.

**2. Properties on random policies.** Each of these held for 20,000 random sets of small policies on the correct evaluator. The sets cover one `s3:GetObject` call, one account and two, boundary, session policy, SCP levels and two condition keys, known or unknown.

*Known answer (the strong kind):*
- A Deny on everything, placed in any policy type that applies, gives denied.
- A policy that does not apply changes nothing: an SCP or RCP of a third account, the policy of an endpoint that is not used.
- Across accounts, removing either side gives denied.
- Without a resource policy, a boundary or session policy that lacks the action gives denied. The same goes for any organization level.
- With only a resource policy and a boundary that lacks the action: grants to the session or `*` give allowed, a grant to the role ARN gives denied.
- Unreadable SCPs or RCPs never give allowed.

*Never changes:*
- **The order of the required checks never matters.** This catches the bug from the offline test (stopping at the first unknown).
- **A certain answer never changes when an unknown value becomes known.** This catches code that treats unknown as absent, true or false.
- The order of statements and policies never matters; one policy or several with the same statements give the same answer; upper or lower case in action names never matters; account ID and `:root` ARN in `Principal` are the same.

*Never increases (the weak kind):*
- Adding a Deny, a boundary, a session policy, an organization level or a required check never increases access.
- Adding an Allow, or removing the Condition from one, never decreases access. *Real exception:* with `RestrictPublicBuckets` on, adding a public statement shuts out other accounts. Test S3 separately.

**3. Try all values.** For a small policy, replace each unknown by every value the policies mention, plus "something else" and "absent". If all runs agree, that is the exact answer. It is slow but simple, and a good judge for the fast version.

**4. Break it on purpose.** Change one rule in the evaluator and run all cases. If none fails, a case is missing. This paid off here: six broken rules went unnoticed at first (a Deny in an SCP, boundary, session policy or endpoint policy; service-linked roles; RCPs hidden while SCPs are known), so I added those cases. The appendix lists every broken rule and the cases that notice it.

**5. Compare with others.** Run the same cases through two other evaluators, offline. A disagreement means "read the AWS page", not "the majority is right".

**6. Ask AWS, owner only.** `SimulateCustomPolicy` for levels 1 to 3; one lab account for the open questions in section 8.

---

## 7. Small enough to build

### 7.1 How many actions matter

Counted by script over the 93 path files of [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud) (local copy at commit `f1155e6`, 2026-12-22), and checked with a second method.

| Set | Actions |
|---|---|
| Required by at least one path | **115** in 27 services |
| Listed as helpful ("additional") only | 120 |
| Both together | 235 in 29 services |
| Read or change sensitive data (my own selection) | 109 (57 read, 52 change), one of them already in the 115 |
| **Required + sensitive data** | **223** |
| plus 13 for limits and sessions (boundary changes, `SetDefaultPolicyVersion`, ...) | 236 |

- For scale: the 48 service files I downloaded define 5,102 actions, and the published index lists 477 services ([service reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html)).
- `iam:PassRole` appears in 46 of the 93 paths; no other action is in more than 5.
- 17 of the 115 required actions have no resource types, so they match only `"Resource": "*"`.
- A small set goes far: 5 actions are enough to judge 11 of the 93 paths, 10 for 18, 20 for 30, 30 for 41 and 50 for 61 (greedy count over the required actions; a different order may do slightly better).
- **The number of actions is not the work.** One generic function handles all of them, and resource types and condition keys come from AWS's service reference file. The work is in the service rules of 1.5 and 1.6: roles, KMS, S3, Lambda.

### 7.2 Build stages

Two rules for every stage:
1. **What is not supported yet gives unknown, never silence.** The table shows why.
2. **A stage is done** when all cases up to its level pass and no later case gets a wrong *certain* answer.

I scored each stage on all 139 cases, once ignoring what is missing and once saying unknown:

| Stage | Gaps ignored: right | wrongly allowed | wrongly denied | Gaps reported as unknown: right | unknown | wrong |
|---|---|---|---|---|---|---|
| 1 | 69 | 50 | 20 | 46 | 93 | 0 |
| 2 | 87 (+1 unknown) | 37 | 14 | 70 | 69 | 0 |
| 3 | 101 (+1 unknown) | 23 | 14 | 82 | 57 | 0 |
| 4 | 115 (+1 unknown) | 21 | 2 | 106 | 33 | 0 |
| 5 | 130 | 9 | 0 | 118 | 21 | 0 |
| 6 | 139 | 0 | 0 | 139 | 0 | 0 |

These cases are hard on purpose, so the numbers compare the two styles; they say nothing about a real account.

**Stage 1. Identity policies.** Parse, match action and resource, Deny / Allow / nothing. Write `ALL`, `ANY` and `NOT` first, with their own tests, and return a reason with every answer.
*Still open:* every statement with a Condition is unknown. "No identity Allow" is not a final no for roles, keys, buckets, queues, functions or secrets, because their own policy may let the caller in.

**Stage 2. Conditions.** Three-valued operators, absent versus unknown, and a request context for an EC2 role in three positions (section 3).
*Still open:* "allowed" may still be blocked by a boundary or SCP.

**Stage 3. Limits.** Boundary, session policy, SCPs if readable, otherwise the unknown check of 4.2.
*Still open:* a boundary without an Allow is not a final no until the resource policy was read.

**Stage 4. Resource policies and trust, one account.** The table in 1.3, role trust policies, bucket, queue, topic, secret, key and function policies.
*This is the first version worth connecting to paths:* EC2 role to AssumeRole, PassRole and data in one account.
*Still open:* encrypted data, KMS grants, objects owned by others.

**Stage 5. Several checks and service rules.** The table in 1.6, KMS grants, S3 ownership and Block Public Access, `RunInstances`, Lambda aliases.
*Still open:* any caller or resource in another account stays unknown.

**Stage 6. Other accounts.** Both sides, RCPs, endpoint policies, the KMS and SQS lists, keys shared through RAM.
*Still open:* the questions in section 8, S3 Access Grants, OIDC and SAML callers, root user credentials, unknowns that depend on each other.

Suggested first step for learning: write `ALL`, `ANY`, `NOT` and the wildcard match, and make the first ten cases pass. Everything else builds on those.

---

## 8. Not verified, and decisions for the owner

**Not verified**

1. **`aws:SourceOwner` on direct SNS calls.** If a direct call carries this key, every role in the account may use such topics without an identity policy. A search result says SNS puts this condition into the policy it creates by default; I did not open that page. Worth an early real test.
2. **KMS grants and limits.** AWS does not say whether a missing Allow in a boundary or session policy limits a grant, or whether a grant to a whole account also needs an identity policy. Until tested, count a grant as allowed only if it names the role or its session and no boundary or session policy lacks the action. Otherwise answer unknown.
3. **Trust policy that names a user whose boundary lacks `sts:AssumeRole`.** Two AWS pages contradict each other (1.5). Answer unknown.
4. **SCP Allow with a specific `Resource`.** The syntax page contradicts itself (1.4). Answer unknown.
5. **Boundary-only policies missing from GAAD.** Reported for two tools, not stated by AWS (4.1).
6. **MFA key for instance roles:** absent or false (3.2). It matters only for a condition with plain `Bool`; answer unknown there.
7. **`iam:PassedToService` for App Runner.** The service reference gives only `bullet.amazonaws.com`, which I could not confirm elsewhere.
8. **37 cases are *derived*:** they follow from documented rules, but no AWS page shows that exact example. Nothing in this report was run against AWS.
9. **Undocumented condition keys.** A search result points to [research on them](https://www.upwind.io/blog/research/aws-iam-undocumented-condition-keys); the page did not load, so I did not read it.
10. **AWSHound and [IAMGraph](https://github.com/ReversecLabs/IAMGraph).** I did not check their evaluation rules.
11. **Cleave's mistakes** come from reading its source at one commit, not from running it.

**Decisions for the owner**

1. **Audit role.** I suggest SecurityAudit plus `ssm:GetResourcePolicies` and `ram:GetResourcePolicies`, not ReadOnlyAccess.
2. **Simulator for SCPs.** May the tool call `iam:SimulatePrincipalPolicy` (it changes nothing) for the actions of a finished path? I suggest yes, as an optional step.
3. **Denied call on purpose** to read SCPs with the Access Troubleshooter. I suggest no in the first version: it is an extra call that shows up in CloudTrail.
4. **Real tests** in a lab account for the open rules above. Only the owner can run them.
5. **Telling pathfinding-labs** about the three mismatches in 6.3. That is public, so it is the owner's call.

---

## 9. How this was made

- AWS documentation was read as saved copies, and every documentation link in this report and in `cases.json` was checked against them. Two pages were read online only: `GetParametersByPath` and the Access Analyzer filter keys.
- Downloaded projects were read, never run. Statements about AGPL projects describe behaviour; no code was copied.
- My scripts are in `tools/` next to this file. `check_cases.py` contains a full evaluator, so leave it closed if you want to write the function yourself first.

## Appendix: the 56 broken rules

| Broken rule | Noticed by |
|---|---|
| Stop at the first unknown check | 087 |
| Forget the extra checks of a call | 086, 087, 088, 100, 104, 105 and 4 more |
| Treat an unknown Deny as no Deny | 042 |
| Treat an unknown Deny as a sure Deny | 042 |
| Absent key = unknown key | 024, 025, 026, 027, 028, 030 and 7 more |
| Negated operator on an absent key = false | 025, 050 |
| Ignore ...IfExists | 027, 028 |
| ForAllValues on an absent key = false | 030 |
| List under a negated operator means 'any' | 032 |
| Ignore permissions boundaries | 051, 053, 065, 068, 119, 138 |
| Boundary limits every resource policy grant | 069, 070, 071, 138 |
| Boundary does not limit grants to the role ARN | 068 |
| Account as Principal counts as a grant | 074, 083, 086, 087, 088, 097 and 2 more |
| Identity policy alone opens KMS keys and roles | 081, 084, 090 |
| Both sides needed for AssumeRole in one account | 082, 138 |
| Other account treated like the same account | 116, 117, 125, 127, 129, 132 |
| SCPs also limit callers from other accounts | 120 |
| SCPs also limit the management account | 060 |
| One organization level with an Allow is enough | 057, 058, 059, 076 |
| Unreadable SCPs treated as 'no SCPs' | 066 |
| Ignore RCPs | 121 |
| Ignore KMS grants | 093, 096 |
| Read only the 'default' key policy | 123 |
| Any KMS action works across accounts | 125 |
| Any SQS action works across accounts | 127 |
| Square brackets as wildcards (fnmatch) | 009 |
| Action names case-sensitive | 004 |
| Variables work without Version | 019 |
| Ignore NotPrincipal | 078 |
| Compare the full role ARN with session ARNs | 080 |
| Ignore the object owner | 107, 108 |
| Ignore RestrictPublicBuckets | 128, 129 |
| Ignore VPC endpoint policies | 133, 135, 136 |
| Endpoint policy checked from everywhere | 134 |
| Session policy ignored | 055, 056 |
| Expect Statement to be a list | 010 |
| KMS grant wins over a Deny | 094 |
| Judge a path call on the parameter, not on the path | 114, 115 |
| Unreadable grants treated as 'no grants' | 096 |
| Ignore Deny in an identity policy | 003, 025, 028, 029, 039, 042 and 4 more |
| Ignore Deny in a resource policy | 075, 078, 110, 124 |
| Ignore Deny in an SCP | 057 |
| Ignore Deny in a boundary | 073 |
| Ignore Deny in a session policy | 056 |
| Ignore Deny in an endpoint policy | 135 |
| SCPs also limit service-linked roles | 061 |
| Deny counts only if it names the caller directly | 075, 124 |
| Resource wildcard stops at a slash | 008 |
| Resource names ignore case | 006 |
| Session ARN not recognised in Principal | 069, 080 |
| Unread boundary treated as no boundary | 054 |
| Unread boundary treated as a no | 054 |
| Unreadable RCPs treated as 'no RCPs' | 063 |
| Treat an unknown key as absent | 023, 042, 044, 088, 112 |
| Treat an unknown condition as true | 023, 042, 044, 088, 112 |
| Ignore conditions in resource policies | 072, 077, 100, 112, 126 |
