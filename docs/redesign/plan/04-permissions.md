# 04. "May X do A on R?"

Read this before steps 2, 10, 11 and 12 of `../PLAN.md`. The working model is `../reference/iam_reference.py`: right, but short
and hard to read. The product version is written properly and must give the same answers. The rules with their sources are in
`../research/02-iam-decisions.md`, the 139 cases in `../research/iam-cases.json`.

## 1. The idea

Most attack steps come down to one question: may this identity do this to that thing? AWS decides it from up to eight kinds of
policy. We do the same sum, with one difference: we can't always read everything. So there are three answers, not two.

## 2. Three answers (`answers.py`, step 2)

```python
class Value(IntEnum): DENIED = 0; UNKNOWN = 1; ALLOWED = 2

@dataclass(frozen=True, slots=True)
class Proof:                     # why we are sure
    text: str                    # "role policy 'app', statement 2 allows s3:GetObject on acme-customers/*"
    ask: str                     # which reply, for example "iam GetAccountAuthorizationDetails global"
    pointer: str                 # where in it: "/RoleDetailList/3/RolePolicyList/0/PolicyDocument/Statement/1"

@dataclass(frozen=True, slots=True)
class Missing:                   # why we are not
    what: str                    # "policy of bucket acme-backups"
    cause: str                   # "s3:GetBucketPolicy was refused"
    scope: Literal["step", "account"] = "step"     # account = the same gap everywhere, for example organization limits
    settle_by: str = ""          # what would answer it
    blind: bool = False          # nothing says yes, we only failed to look at a place that might

@dataclass(frozen=True, slots=True)
class Answer: value: Value; because: tuple[Proof, ...] = (); missing: tuple[Missing, ...] = ()
```

| Function | Rule |
|---|---|
| `ALL(*answers)` | The lowest wins: every check must pass. Nothing to check = allowed |
| `ANY(*answers)` | The highest wins: one way is enough. No way = denied. A real "maybe" beats a blind one |
| `NOT(answer)` | Swaps yes and no. Unknown stays unknown, but is no longer blind: "nothing we read matches the Deny" speaks for the attacker |
| `yes(...)`, `no(...)`, `unknown(...)` | Make an answer |
| `Unread(ask, what)` | Stands in for data we don't have. Looking at it in any way raises `NotRead`, so it can never pass for an empty list. `match` with `{...}` or `[...]` is the one thing Python lets through, so a test forbids it in the package |
| `guarded(fn, *args)` | Runs one check. `NotRead` becomes "unknown", with the name of the call |

**Never stop at the first unknown.** Go on with the next check. If a later one says no, the answer is a sure no. (Case 087:
the S3 part is unknown, the key part is a sure no, so the whole answer is no.)

## 3. Files and functions

```python
# iam/document.py (step 10)
@dataclass(frozen=True, slots=True)
class Statement:
    effect: Literal["Allow", "Deny"]; sid: str | None
    actions: tuple[str, ...]; not_actions: tuple[str, ...]
    resources: tuple[str, ...]; not_resources: tuple[str, ...]
    principals: Principals | None; not_principals: Principals | None
    conditions: tuple[Condition, ...]
    pointer: str
    odd: str | None              # something we don't understand. The statement then counts as "unknown", it is never skipped
class Policy: name: str; ask: str; variables: bool; statements: tuple[Statement, ...]
def parse(raw: str | dict, name: str, ask: str, at: str = "", *, identity: bool = False) -> Policy
    # `at`: where it stands in the reply. `identity`: only there AWS fills up an ARN that is cut short

# iam/match.py (step 10)
def action_matches(pattern: str, action: str) -> bool
def resource_matches(pattern: str, arn: str, request: Request, variables: bool) -> Answer

# iam/request.py (step 10 the values, step 11 the callers)
class Known: values: tuple[str, ...]        # we know what the call carries
ABSENT                                       # we know that the call doesn't carry it
CHOSEN                                       # the attacker picks it: one good value is enough
class Unclear: why: str; among: tuple      # we can't tell. `among`: but we know that it is one of these
class Caller: arn: str; kind: Literal["role", "user", "outsider", "anonymous"]; account: str; session_arn: str | None; id: str | None; tags; org: str | None; service_linked: bool
class Place(StrEnum): SERVER; ENDPOINT; ELSEWHERE; OWN_NETWORK; THROUGH_AWS        # section 6. None: not known
class Request: caller: Caller; action: str; resource: str; owner: str; place: Place; extra: Mapping[str, object]
    def value(self, key: str) -> Known | ABSENT | CHOSEN | Unclear

# iam/conditions.py (step 10)
def holds(conditions, request) -> Answer     # one table of operators, no code per key

# iam/principals.py (step 11)
class Grant(StrEnum): DIRECT; ROLE; ACCOUNT
def names(statement: Statement, caller: Caller, how: frozenset[Grant], *, bounded=False) -> Answer     # three answers: we may not know the session

# iam/decide.py (step 11, finished in step 12)
class Policies:                              # every field can be Unread
    identity: tuple[Policy, ...]; boundary: Policy | None; session: tuple[Policy, ...]
    scps: tuple[Level, ...] | None; rcps: tuple[Level, ...] | None         # None = no organization limits here
    resource: tuple[Policy, ...]             # a key can have two
    endpoint: Policy | None; gateway: bool; grants: tuple[KeyGrant, ...]
def decide(request: Request, policies: Policies) -> Answer

# iam/calls.py (step 12)
def checks(q: Request, *, key=None, secrets=()) -> tuple[Request, ...]     # everything AWS checks for one call
def start_server(q, *, subnet, group, role) -> tuple[Request, ...]         # ec2:RunInstances
def ways_to_read_parameter(q) -> tuple[Request, ...]                       # here one yes is enough
def may(questions, policies: Callable[[Request], Policies]) -> Answer      # all checks of one call
# iam/special.py (step 12)    KMS, S3, SQS, PassRole. STS is in decide.py, Lambda in calls.py
class KeyGrant; class AclGrant; class Bucket     # facts of keys and buckets that aren't policies
# iam/public.py  (step 12)
def is_public(statement: Statement) -> Answer                  # AWS's own meaning of "public"
```

`Request.owner` must always be given. Bucket ARNs, `*` and things that don't exist yet carry no account number. The model once
guessed here, and then took a real administrator for somebody who is not. Now it is a required field.

## 4. How one question is decided

The full version with sources is in 02-iam-decisions.md, section 1.2.

1. **Any matching Deny ends it.** Identity policies, boundary, session policy, organization limits (SCP for the caller's
   account, RCP for the owner's account), the thing's own policy, the endpoint's policy.
2. **Limits must say yes too.** They never give access by themselves. Each organization level needs a matching Allow.
3. **Something must say yes.**

| Same account: whom does the thing's policy name? | Own policy needed? | Does a missing Allow in the boundary stop it? |
|---|---|---|
| The role **session**, the **user**, or `*` | no | no |
| The **role** | no | yes |
| The **account** (number or `:root`) | yes | yes |

- Keys and roles are stricter. An own policy only counts if the key policy or trust policy names the account.
- **Another account:** both sides must say yes, always.
- **No sign-in at all:** only a grant to `*` counts.

4. **Rules of single services** (`special.py`):

| Service | Rule |
|---|---|
| Key (KMS) | Also a grant can let someone in. A key shared through RAM has a second policy, `AWS_RAM`. Only some actions work across accounts |
| Bucket | The public-access switch exists for the bucket, the account and the organization. The strictest counts. It never stops roles of the same account. A file that another account owns can't be opened by the bucket policy |
| Bucket, old-style permissions (ACL) | They count unless the owner rule is `BucketOwnerEnforced` or `IgnorePublicAcls` is on. `READ` on the bucket lets others list it. Single files have their own, which we don't read: a blind unknown |
| No sign-in | Keys, secrets and role changes never answer unsigned calls, also with `Principal: *` |
| Role (STS) | The trust policy must say yes. A role doesn't trust itself |
| Function | Since August 2026 a function's policy can also allow changing its code. Versions and aliases have their own policies |
| Queue | Some actions never work across accounts |
| PassRole | Only inside one account. With conditions on role tags: unknown, AWS says so itself |

5. **One call, several checks** (`calls.py`). All must pass:

| Call | Also needs |
|---|---|
| `s3:GetObject`, own key | `kms:Decrypt` on the key |
| `s3:PutObject`, own key | `kms:GenerateDataKey` |
| `secretsmanager:GetSecretValue`, own key | `kms:Decrypt` |
| `ssm:GetParameter`, encrypted | `kms:Decrypt` |
| `ssm:SendCommand` | the server **and** the document |
| `ec2:RunInstances` | image, subnet, security group, network card, volume, instance, and `iam:PassRole` with a role |
| `secretsmanager:BatchGetSecretValue` | `GetSecretValue` for each secret |
| `ssm:GetParametersByPath` | The other way round: only the **path** is checked. It returns even a parameter that is denied by name |

## 5. Built in three steps

What isn't built yet gives "unknown", never silence. Then a half-finished version is useful and never wrong.

| Step | Adds | Cases that must be right | Right of all 139 | Wrong |
|---|---|---|---|---|
| 10 | Reading policies, matching, conditions | 001 to 050 | 70 | 0 |
| 11 | Boundaries, organization limits, policies on things, role trust | 051 to 085 | 106 | 0 |
| 12 | Several checks, keys, bucket rules, other accounts | 086 to 139 | 139 | 0 |

The numbers come from the model, so we know what each step should reach. "Wrong" means a sure answer that is false. It must be
0 after every step, for all 139 cases.

## 6. Where is the attacker?

The stolen login is the same everywhere, but some conditions look at the place of the call.

| Key | On the server | On the server, through a VPC endpoint | Copied to another computer |
|---|---|---|---|
| `aws:SourceIp` | the server's or NAT's address | **absent** | the attacker's own |
| `aws:SourceVpc`, `aws:SourceVpce` | **absent** | known | absent |
| `aws:VpcSourceIp` | absent | private address | absent |
| `ec2:SourceInstanceARN`, `aws:Ec2InstanceSourceVpc` | known | known | **the same**. They say where the login was issued |

A fifth place was added in step 10: **a VPC endpoint of the attacker's own**. Anybody can make one in their own account and use a
stolen login through it. `aws:SourceIp` is then absent, `aws:SourceVpc` and `aws:SourceVpce` are the attacker's, and the private
address is their choice. So "only through some endpoint" or "only from 10.0.0.0/8" (`aws:VpcSourceIp`) stops nobody. And
`THROUGH_AWS` is for the call that a service makes for the caller, for example to the key of a bucket.

A role that sits on a reachable server is judged from all these places, one "yes" is enough, and the proof names the place
("only from the server itself"). Every other identity is judged from the two that need no server: "another computer" and the attacker's
own endpoint.

"The attacker's own address" is `192.0.2.66`, which is reserved for examples. A rule that allows a very large public range (/16 or
larger) without this address gives "unknown": an attacker can rent a server in such a range.

Values the call carries:

| Group | Examples | How it is judged |
|---|---|---|
| Known | `aws:PrincipalArn` (the role, never the session), `aws:PrincipalTag/*`, `aws:userid`, `aws:ResourceTag/*`, `iam:PassedToService` | With its value |
| Known to be absent | `aws:SourceArn`, `aws:username` for a role, `kms:ViaService` when the attacker calls KMS directly, `aws:MultiFactorAuthPresent` for keys of a user | Absent has fixed results. It is not the same as unknown |
| The attacker's choice | `sts:ExternalId`, `sts:RoleSessionName`, `aws:UserAgent`, `aws:Referer`, `s3:x-amz-*`, `aws:RequestedRegion` | One set of values that works is enough. The proof says which |
| Not knowable | A tag whose value was taken out because it held a login (03, section 8), `aws:TokenIssueTime`, `iam:ResourceTag` with PassRole, any key we have never heard of | Unknown, with the name of the key |

An unknown key gives "unknown", never "false". Otherwise each new AWS feature would make us wrong.

## 7. When something can't be read

Leaving out a policy we couldn't read would be a guess. Instead we try every content that would matter:

| Not readable | We try | |
|---|---|---|
| The thing's policy | no policy, "allow everyone", "deny everyone" | Same answer three times: sure. Otherwise unknown |
| Public-access switch | on, off | If one of the two levels is known to be on, the other doesn't matter |
| Boundary | unknown, but a Deny elsewhere still wins | |
| Organization limits | unknown for the **whole account** (`scope="account"`) | Section 9 |
| Grants on a key | "maybe" as a way in, never a yes | |

If nothing we *did* read says yes, the unknown is **blind**. A blind unknown is not shown as a possible path. It goes to "Where we
lost the trail" on the coverage page. Otherwise every refused call would produce a hundred maybes.

## 8. The questions the attack steps ask (`knowledge/questions/permissions.py`)

| Question | Means | Details |
|---|---|---|
| `can(X, action, thing)` | X may make this call, with every check from `calls.py` | Free `thing`: all things of that kind we know, plus those that a policy names exactly |
| `can_any(X, a\|b\|c, thing)` | One of several calls is enough | |
| `can_pass(X, R, service)` | X may hand role R to that service | `iam:PassRole` on R with `iam:PassedToService`, **and** R trusts the service |
| `anyone_can(action, thing)` | Without signing in | |
| `outsider_can(O, action, thing)` | A named outside account, or any AWS account | |
| `is_admin(X, account)` | X controls everything | Section 8.2 |
| `can(X, iam:Attach…Policy, thing)` | X may attach the AdministratorAccess policy to it | Always asked with `iam:PolicyARN` set to that policy. "Only these policies may be attached" then gives a no or an unknown, not a yes |
| `can(X, action, new)` | The same for a thing that doesn't exist yet | One made-up name for the whole step (06, section 2) |
| `could_assume_if_trusted(X, R)` | If R's trust policy named X, would it work? | For rewriting a trust policy |

### 8.1 We never list files

Listing a customer's files would be reading contents. To judge `s3:GetObject` we ask about made-up names: one for each pattern in
the policies (`reports/*` gives `reports/x`) and a plain `any-file`. Yes for all: "the bucket". Yes for some: "only
`reports/*`". A bucket policy that lets in one folder is then neither missed nor blown up.

`s3:GetObject` without `s3:ListBucket` still counts, with the assumption "knows or guesses a file name". That is written on the path.

### 8.2 Administrators

`is_admin` asks seven questions about things that don't exist (`cloudsentinel-made-up-name`): attach a policy to any user, write
a policy on any role, make a key for any user, add a version to any policy, read any file, read any secret, start any server.
Seven times yes means: controls the account. Then:

- The path ends there: "controls the whole account". That beats every single bucket behind it.
- **The search follows this identity no further.** Whatever it could do next adds nothing. Without this rule, the lab with an
  administrator role gave eight paths for one problem. With it, one.
- The most important things in the account are listed with the path: "this includes 3 databases and 12 buckets".
- "Everything except IAM" is not an administrator. Its data paths are followed as usual.

## 9. Organization limits

| What `DescribeOrganization` says | Then |
|---|---|
| Not in an organization, consolidated billing only, or this is the management account | No limits. Sure |
| Member account, and we may read the policies | Judged like any other policy, level by level |
| Member account, not readable (the normal case) | One account-wide unknown. **Paths stay confirmed**, and a line above all results says: "This account belongs to an organization. Its limits may block some of these steps. We couldn't read them" |
| Optional, off by default | `iam:SimulatePrincipalPolicy` for the steps of a finished path. AWS answers "allowed by organizations: yes or no" without showing the text. It doesn't cover the newer limits on things (RCPs), and the line says so |

## 10. Texts

Use AWS's own words for a refusal ("with an explicit deny in a permissions boundary", "because no identity-based policy
allows"). Then somebody can compare our answer with a real error message.

## 11. Edge cases

The trickiest ones, with their case number. All 139 are in the file, each with a link to AWS's documentation.

| Case | Situation | Answer |
|---|---|---|
| 016, 017 | A statement names a specific ARN, but the action has no resource types | It never applies, a Deny neither |
| 019 | Policy without `Version`: `${aws:username}` is plain text | |
| 025, 028 | `StringNotEquals` with a missing key is **true** | |
| 030 | `ForAllValues` with no values is **true**. Dangerous in an Allow | |
| 043 | A possible Deny, but nothing allows | Sure no |
| 046, 047 | Rule on `aws:SourceIp`: through an endpoint the key is missing | |
| 048, 050 | "Only from this server" doesn't stop a copied login. "Same VPC" does | |
| 054 | The boundary's text is missing from the bulk reply | Read it with `GetPolicy`, else unknown |
| 068, 069 | Bucket names the role: the boundary counts. Bucket names the session: it doesn't | |
| 071 | `Principal: *` with a condition on the role | Skips the boundary |
| 079 | Policy still points at a deleted role (`AROA…`) | A new role with the same name gets nothing |
| 081 to 084 | The trust policy decides, not the caller's own policy | |
| 087 | One part unknown, one part a sure no | Sure no |
| 090 | Key policy without the account line: own policies count for nothing | |
| 093, 095 | Grants. The one for a server's disk doesn't belong to the server's role | |
| 100 | Endpoint condition on a key, reading through S3 | No, S3's own call doesn't come through the endpoint |
| 103 | PassRole limited by role tags | Unknown. AWS calls it unreliable |
| 106 | Public-access switch and a role of the same account | Doesn't stop it |
| 114 | A parameter is denied by name, but its path is allowed | Readable |
| 123, 124 | Key shared through RAM | Second policy. A Deny in the first one wins |
| 129 | One public line shuts out the partner too, when `RestrictPublicBuckets` is on | |
| 133, 134 | An endpoint policy blocks on the server, but not once the login is copied | |
| new | `NotPrincipal` that names only the role, or only the account | Unknown. AWS asks for both, or the Deny may still hit |
| new | `Principal: *` with a condition on a role name or tag, and a stranger | A stranger picks names and tags in their own account, but not the account number |
| 139 | Two unknowns that can't both be true | Only "try all values" finds it. The normal version says unknown, which is safe |

## 12. Not sure even after reading AWS's pages

These give "unknown" until the owner tests them in a real account: a grant on a key together with a boundary, a trust policy that
names a user whose boundary lacks `sts:AssumeRole` (two AWS pages disagree), an SCP Allow with a specific resource,
`aws:SourceOwner` on topics, and a plain `Bool` MFA condition for roles.

Added while building: whether the other account must agree to a grant on a key, and `NotPrincipal` that names only half (section 11).

## 13. Tests

1. **The 139 cases**, split by step.
2. **Same as the model:** 20,000 random requests, product and model side by side. The model's slow `exact` mode tries every
   value for everything unknown and is the judge.
3. **Rules that hold for all policies** (Hypothesis): order never matters, a Deny on everything gives no, a sure answer never
   changes when something unknown becomes known, removing one side across accounts gives no, unreadable limits never give yes.
4. **Broken on purpose:** `tools/break_iam.py` breaks 56 rules one at a time. Each time a case must fail. This is the test of the
   tests, and it found six holes the first time.
5. **AWS as the judge**, owner only: 20 questions to the policy simulator for the lab account.

Open-source evaluators under AGPL (iam-simulate, PMapper) may be compared with, but nothing is copied from them.

## 14. Speed

Each policy is read once. Statements are sorted by service, so a question about S3 never looks at EC2 statements. Answers are
remembered per (identity, action, thing). Only identities the attacker can reach are asked about, not every role with every
bucket.
