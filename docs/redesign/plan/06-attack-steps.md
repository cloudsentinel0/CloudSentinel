# 06. The attack steps we know

Read this before steps 16 and 22 to 27 of `../PLAN.md`. Working models: `../reference/steps.yaml` (all 55 steps),
`check_steps.py` (checks the file), `account.py` (the first ten questions). Research with sources:
`../research/03-attack-steps.md`.

## 1. The idea

This is our knowledge base. One entry is **one thing an attacker can do**: who does it, what must be true, what they have
afterwards. There are 55 entries. They ask 49 different questions about the account.

- No entry says "server to bucket". It says "whoever holds a role that may read a bucket, reads it". The engine (07) joins the
  entries. That's why connected services turn up without a list of connections.
- Every entry names **who** does it. Then a permission of one role is never mixed up with a permission of another.
- pathfinding.cloud is **one source, not the filter**. It has 93 paths, almost all about getting stronger permissions. 58 of them
  are in our entries. 32 of our 55 entries have nothing there: mostly the network, buckets, databases, disks and logins lying
  around.
- Entries are data (YAML). Only the questions are code.

## 2. How a step is written

```yaml
- id: SSM-SEND-COMMAND
  batch: 2
  who: X
  needs:
    - holds(X)
    - can(X, ssm:SendCommand, I)
    - ssm_online(I)
  gives: runs_code(I)
  say: "{X} runs a command on {I} through Systems Manager"
  changes: true
  stop: [remove-permission]
  covers: [IN-5, ssm-002]
  learn_more: [https://docs.aws.amazon.com/systems-manager/latest/userguide/run-command-setting-up.html]
```

What happens with it: the attacker holds `ci-role`, so X is `ci-role`. Which servers can the letter I stand for? `can`
lists the candidates and answers each one. For `web-01` it's yes, and `ssm_online(web-01)` is yes too. New fact: `runs_code(web-01)`. The path shows the
sentence, both answers and the saved AWS replies behind them.

| Field | Meaning |
|---|---|
| `needs` | All must be true. The first one is something the attacker already has |
| `gives` | What they have afterwards. One fact |
| `who` | The variable that does it. Missing when nobody's permission is needed |
| `say` | The sentence on the screen |
| `assumes` | Something AWS can never show. Only two steps have it, and a path may hold one |
| `changes`, `destructive` | It changes the account, or also stops or breaks something |
| `stop` | Fixes that take one of the needs away (08) |
| `covers` | Where the idea comes from |
| `learn_more` (new) | At least one AWS page. The links are in the research file already |
| `setting` (new) | The step only runs when this setting is on. Only `KEY-LEAK`: `start_leaked_keys` |
| `batch` | Build order |

**What an attacker can have**

| Fact | Meaning |
|---|---|
| `outside(E)` | They are outside: the internet, anybody without signing in, another AWS account |
| `holds(X)` | They can act as X, a role or a user |
| `runs_code(I)` | They run commands on server I |
| `boosted(Y)` | Y was given administrator rights. Useful only once they also hold Y |
| `reads(T)`, `writes(T)` | They get at the data |
| `found(K)` | They have login K, but don't know yet what it opens |
| `admin(A)` | They control account A. The path ends here |

**Capital letters are variables.** Their kind comes from the questions they are used in, not from the letter: G is a user group in
`IAM-JOIN-GROUP` and a server group in `EC2-LAUNCH-TEMPLATE`. Two kinds are needed on top of the list in 00: `POLICY` (J) and
`SERVICE` (Q).

**`new` is a thing that doesn't exist yet.** The attacker picks its name, but it's **one name for the whole step**. A role that may
create users called `dev-*` and make keys for users called `ops-*` can't do both for one user. So the loader turns `new` into a
hidden variable, filled with one made-up name for each pattern in X's policies plus a plain one. The model doesn't do this yet.

**Stronger copies** get an ID that can't exist in AWS: `…role/app#admin`, `…user/dev-1#in:ops`. The model puts a `+` at the end, but
a real role name may end in `+`. `#` isn't allowed in IAM names.

## 3. Files and functions

| File | Holds | Build step |
|---|---|---|
| `knowledge/steps/*.yaml` | Ten files, by topic: `getting-in` 3, `server-to-role` 1, `identity-to-server` 7, `identity-to-identity` 14, `compute-with-role` 7, `buckets` 6, `secrets-and-tables` 3, `databases` 6, `disks-and-images` 4, `found-logins` 4 | 16, 22 to 27 |
| `knowledge/loader.py` | Reads and checks them | 16 |
| `knowledge/questions/base.py` | What a question is, and the list of all | 16 |
| `knowledge/questions/{topic}.py` | `network`, `servers`, `permissions`, `identities`, `data`, `outsiders`, `builders` | 16, 22 to 27 |
| `knowledge/pass_role.yaml` | Which services can act as a role, and what that takes (section 10) | 27 |

```python
# knowledge/loader.py
def load_steps(folder: Path, questions: Mapping[str, Question], batches: Collection[int]) -> tuple[Rule, ...]
class StepFileError(Exception)              # file, step, field, and what is wrong, in one sentence

# knowledge/questions/base.py
Args = tuple[str, ...]                      # all filled in
Open = tuple[str | None, ...]               # None = still open

@dataclass(frozen=True, slots=True)
class Options: rows: tuple[Args, ...]; not_read: tuple[Missing, ...] = ()

@dataclass(frozen=True, slots=True)
class Question:
    name: str; takes: tuple[str, ...]                       # kinds in order, for example ("identity", "action", "thing")
    find: Callable[["Look", Open], Options]                 # who or what could it be?
    check: Callable[..., Answer]                            # check(look, *args): is it true for this one?

def question(name: str, *takes: str) -> Callable[[type], Question]      # adds it to QUESTIONS. Same name twice = error
QUESTIONS: Mapping[str, Question]

class Look:                                 # all that a question may use, and all that the engine sees
    picture: Picture; settings: Settings; fingerprint: Callable[[str], str]      # handed in, the key itself stays outside
    def all(self, kind: str) -> Options                     # every thing of that kind we know
    def options(self, name: str, args: Open) -> Options     # picture.once(("find", name, args), …)
    def ask(self, name: str, args: Args) -> Answer          # picture.once((name, args), …), and refused data becomes "unknown"
```

`Options` and a small protocol with `options` and `ask` live in `engine/rules.py`. So the engine still imports nothing but
`answers`, and tests can hand it a made-up `Look`.

## 4. A question has two halves

In the model one function lists and answers at the same time. That's fine for a small account. In the product it's split:

| | `find(open arguments)` | `check(all arguments)` |
|---|---|---|
| Asked | "Which servers could this be?" | "Is it true for `web-01`?" |
| May be wrong? | May list too many, **never too few** | Never |
| Gives | A list, and what it couldn't read | One answer: denied, unknown or allowed, with proof |
| Its replies count as proof | No | Yes, exactly these |

Why: with one function, asking about one bucket reads the policies of all buckets. Then every path seems to depend on every reply,
and the age of a path, its proof and "why is it gone?" are all wrong.

```python
@question("ssm_online", "server")
class SsmOnline:
    def find(look, args):
        return look.all("server")                                                    # too many is fine
    def check(look, server):
        rows = look.picture.rows("ssm", "DescribeInstanceInformation")               # refused? The answer becomes "unknown"
        agent = next((r for r in rows if r["InstanceId"] == short(server)), None)
        if agent is None: return no("Systems Manager doesn't manage this server")
        if agent["PingStatus"] != "Online": return no("the Systems Manager agent isn't online")
        return yes("the Systems Manager agent is online")
```

Rules for writing one:

1. `check` changes nothing, uses no clock and no chance. Same data, same answer.
2. Never catch refused data. `ask` turns it into "unknown" with the name of the call.
3. When `find` can't read its list, it says so in `not_read`. That becomes an open end, never silence.
4. Every yes and no comes with a sentence and the place in the reply that proves it.
5. A question knows the account, never what the attacker has. That's the engine's job.
6. No names of AWS services in the engine, no attack logic in a question.

**Order.** The engine first asks what has nothing left to look up. "May X start a server at all?" is one question. "Which roles may X
hand over?" is one per role. The screen still shows the needs in the order of the file.

## 5. What the loader checks

| When | Check |
|---|---|
| Start of the app | Unknown or missing fields. An ID used twice |
| | The first need is a fact. Every other name is a fact or a question that exists, with the right number of arguments |
| | Each variable has one kind within the step |
| | `gives`, `say` and `assumes` use only variables that a need has filled |
| | `who` is the first argument of every `can…` in the step. A step without `who` has no `can…` |
| | `destructive` never without `changes`. `stop` is empty only for `USE-BOOSTED`. At least one link |
| Tests | Every AWS action exists in AWS's own list (58 actions), and fits the kind of thing |
| | Every fix in `stop` exists in 08. Every source in `covers` exists |
| | No dead steps: each fact a step needs can come from a start or another step |
| | Three ways, with made-up answers: all needs yes, the step fires. One need no, it doesn't. One need unknown, it's only "possible" |

A broken file stops the app at the start, with file, step and field. Last run on the model: 55 steps, 58 actions, 0 problems.

## 6. All 55 steps

Made from `../reference/steps.yaml` by a script. "Effect" is what the attacker's step does to the account.

### Batch 1: the lab (step 16, 4 steps)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `NET-FOOTHOLD` | Someone on the internet gets into I | `outside(E)` | `reaches(E, I)`. **Assumed:** a stolen key, a weak login or a flaw in whatever listens on I | `runs_code(I)` | only reads or uses | close-port, limit-port, vpc-block-public-access |
| `EC2-ROLE-CREDENTIALS` | I hands out the credentials of R | `runs_code(I)` | `server_role(I, R)`, `metadata_on(I)` | `holds(R)` | only reads or uses | detach-role |
| `S3-READ` | X reads files in B | `holds(X)` | `can(X, s3:GetObject, B)` | `reads(B)` | only reads or uses | remove-permission, limit-permission |
| `S3-PUBLIC-READ` | Anyone can read files in B | `outside(internet)` | `anyone_can(s3:GetObject, B)` | `reads(B)` | only reads or uses | remove-public-statement, block-public-access |

### Batch 2: other identities, secrets, Systems Manager (step 22, 7 steps)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `KEY-LEAK` | The access key of U leaks | `outside(E)` | `active_key(U)`. **Assumed:** someone finds the access key of U | `holds(U)` | only reads or uses | deactivate-key |
| `SSM-SEND-COMMAND` | X runs a command on I through Systems Manager | `holds(X)` | `can(X, ssm:SendCommand, I)`, `ssm_online(I)` | `runs_code(I)` | changes the account | remove-permission |
| `SSM-START-SESSION` | X opens a session on I through Systems Manager | `holds(X)` | `can(X, ssm:StartSession, I)`, `ssm_online(I)` | `runs_code(I)` | only reads or uses | remove-permission |
| `STS-ASSUME-ROLE` | X switches to R | `holds(X)` | `can(X, sts:AssumeRole, R)` | `holds(R)` | only reads or uses | remove-permission, remove-trust |
| `BECOME-ADMIN` | X controls the whole account | `holds(X)` | `is_admin(X, A)` | `admin(A)` | only reads or uses | remove-admin |
| `SECRET-READ` | X reads the secret S | `holds(X)` | `can(X, secretsmanager:GetSecretValue, S)` | `reads(S)` | only reads or uses | remove-permission, limit-permission |
| `PARAMETER-READ` | X reads the parameter P | `holds(X)` | `can_any(X, ssm:GetParameter\|ssm:GetParameters\|ssm:GetParameterHistory\|ssm:GetParametersByPath, P)`, `secret_parameter(P)` | `reads(P)` | only reads or uses | remove-permission, limit-permission |

### Batch 3: making yourself stronger (step 23, 15 steps)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `IAM-ATTACH-ROLE-POLICY` | X attaches an administrator policy to R | `holds(X)` | `can(X, iam:AttachRolePolicy, R)` | `boosted(R)` | changes the account | remove-permission, add-boundary |
| `IAM-PUT-ROLE-POLICY` | X writes an administrator policy into R | `holds(X)` | `can(X, iam:PutRolePolicy, R)` | `boosted(R)` | changes the account | remove-permission, add-boundary |
| `IAM-NEW-POLICY-VERSION` | X rewrites policy J, which Y uses | `holds(X)` | `can(X, iam:CreatePolicyVersion, J)`, `attached_to(J, Y)` | `boosted(Y)` | changes the account | remove-permission |
| `IAM-ATTACH-USER-POLICY` | X gives U administrator rights | `holds(X)` | `can_any(X, iam:AttachUserPolicy\|iam:PutUserPolicy, U)` | `boosted(U)` | changes the account | remove-permission, add-boundary |
| `IAM-BOOST-GROUP` | X gives group G administrator rights, and U is in it | `holds(X)` | `can_any(X, iam:AttachGroupPolicy\|iam:PutGroupPolicy, G)`, `member_of(U, G)` | `boosted(U)` | changes the account | remove-permission |
| `IAM-JOIN-GROUP` | X adds U to group G | `holds(X)`, `holds(U)` | `can(X, iam:AddUserToGroup, G)`, `copy_in_group(U, G, C)` | `holds(C)` | changes the account | remove-permission |
| `USE-BOOSTED` | Y now has administrator rights | `holds(Y)`, `boosted(Y)` | `stronger_copy(Y, C)` | `holds(C)` | only reads or uses | none, it follows from another step |
| `IAM-CHANGE-TRUST` | X makes R trust them, then switches to it | `holds(X)` | `can(X, iam:UpdateAssumeRolePolicy, R)`, `could_assume_if_trusted(X, R)` | `holds(R)` | breaks something | remove-permission |
| `IAM-CREATE-ACCESS-KEY` | X makes a new access key for U | `holds(X)` | `can(X, iam:CreateAccessKey, U)`, `key_slot_free(X, U)` | `holds(U)` | changes the account | remove-permission |
| `IAM-SET-PASSWORD` | X sets a console password for U and signs in | `holds(X)` | `can_set_password(X, U)`, `no_second_factor(U)` | `holds(U)` | breaks something | remove-permission, require-mfa |
| `IAM-NEW-ADMIN-USER` | X creates a new administrator | `holds(X)` | `can(X, iam:CreateUser, new)`, `can_any(X, iam:AttachUserPolicy\|iam:PutUserPolicy, new)`, `can(X, iam:CreateAccessKey, new)`, `new_admin(W)` | `holds(W)` | changes the account | remove-permission, add-boundary |
| `IAM-NEW-ADMIN-ROLE` | X creates a new administrator role that trusts them | `holds(X)` | `can(X, iam:CreateRole, new)`, `can_any(X, iam:AttachRolePolicy\|iam:PutRolePolicy, new)`, `new_admin(W)` | `holds(W)` | changes the account | remove-permission, add-boundary |
| `EC2-LAUNCH-WITH-ROLE` | X starts a new server that carries R | `holds(X)` | `can_pass(X, R, ec2.amazonaws.com)`, `in_profile(R)`, `can_any(X, ec2:RunInstances\|ec2:RequestSpotInstances, new)` | `holds(R)` | changes the account | limit-pass-role |
| `LAMBDA-CREATE-WITH-ROLE` | X creates a function that runs as R | `holds(X)` | `can_pass(X, R, lambda.amazonaws.com)`, `can(X, lambda:CreateFunction, new)`, `can_any(X, lambda:InvokeFunction\|lambda:AddPermission\|lambda:CreateEventSourceMapping, new)` | `holds(R)` | changes the account | limit-pass-role |
| `LAMBDA-CHANGE-CODE` | X replaces the code of F, which runs as R | `holds(X)` | `can(X, lambda:UpdateFunctionCode, F)`, `function_role(F, R)`, `gets_run(X, F)` | `holds(R)` | breaks something | remove-permission |

### Batch 4a: outsiders and buckets (step 24, 5 steps)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `TRUST-ANYONE` | E switches to R | `outside(E)` | `outsider_can(E, sts:AssumeRole, R)` | `holds(R)` | only reads or uses | remove-trust, add-trust-condition |
| `S3-OUTSIDER-READ` | E reads files in B | `outside(E)` | `outsider_can(E, s3:GetObject, B)` | `reads(B)` | only reads or uses | remove-outsider-statement |
| `S3-WRITE` | X changes or deletes files in B | `holds(X)` | `can_any(X, s3:PutObject\|s3:DeleteObject, B)` | `writes(B)` | changes the account | remove-permission, limit-permission |
| `S3-PUBLIC-WRITE` | Anyone can change or delete files in B | `outside(E)` | `anyone_can(s3:PutObject\|s3:DeleteObject, B)` | `writes(B)` | changes the account | remove-public-statement, block-public-access |
| `S3-REWRITE-POLICY` | X rewrites the policy of B so that they can read it | `holds(X)` | `can(X, s3:PutBucketPolicy, B)`, `can_decrypt(X, B)` | `reads(B)` | changes the account | remove-permission |

### Batch 4b: databases, disks, images, logins (step 25, 15 steps)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `DDB-READ` | X reads the table T | `holds(X)` | `can_any(X, dynamodb:Scan\|dynamodb:PartiQLSelect\|dynamodb:ExportTableToPointInTime, T)` | `reads(T)` | only reads or uses | remove-permission, limit-permission |
| `RDS-LOGIN-WITH-SECRET` | With the password from S, I opens D | `reads(S)`, `runs_code(I)` | `login_secret(S, D)`, `inside(I, D)` | `reads(D)` | only reads or uses | remove-permission, close-db-port |
| `RDS-LOGIN-WITH-SECRET-PUBLIC` | With the password from S, anyone on the internet opens D | `reads(S)`, `outside(E)` | `login_secret(S, D)`, `reaches_db(E, D)` | `reads(D)` | only reads or uses | remove-permission, close-db-port |
| `RDS-IAM-LOGIN` | X signs in to D without a password, from I | `holds(X)`, `runs_code(I)` | `iam_login_on(D)`, `can(X, rds-db:connect, D)`, `inside(I, D)` | `reads(D)` | only reads or uses | remove-permission, close-db-port |
| `RDS-RESET-PASSWORD` | X sets a new password on D and opens it from I | `holds(X)`, `runs_code(I)` | `can(X, rds:ModifyDBInstance, D)`, `inside(I, D)` | `reads(D)` | breaks something | remove-permission |
| `RDS-SHARE-SNAPSHOT` | X copies D and shares the copy with another account | `holds(X)` | `can(X, rds:CreateDBSnapshot, D)`, `can(X, rds:ModifyDBSnapshotAttribute, new)`, `db_key_can_leave(X, D)` | `reads(D)` | changes the account | remove-permission |
| `RDS-SHARED-SNAPSHOT` | E restores N, a copy of D | `outside(E)` | `db_snapshot_shared(N, E)`, `db_snapshot_of(N, D)` | `reads(D)` | only reads or uses | unshare-snapshot |
| `DISK-READ-SNAPSHOT` | X reads N, a copy of disk V, block by block | `holds(X)` | `snapshot_of(N, V)`, `can(X, ebs:ListSnapshotBlocks, N)`, `can(X, ebs:GetSnapshotBlock, N)` | `reads(V)` | only reads or uses | remove-permission |
| `DISK-COPY` | X makes a copy of disk V and reads it | `holds(X)` | `disk_in_use(V)`, `can(X, ec2:CreateSnapshot, V)`, `can_open_new_snapshot(X, V)` | `reads(V)` | changes the account | remove-permission |
| `DISK-SHARED-SNAPSHOT` | E copies N, which holds disk V | `outside(E)` | `snapshot_shared(N, E)`, `snapshot_of(N, V)` | `reads(V)` | only reads or uses | unshare-snapshot |
| `IMAGE-SHARED` | E starts a server from your image M and reads its disk | `outside(E)` | `image_shared(M, E)` | `reads(M)` | only reads or uses | unshare-image |
| `USER-DATA-FROM-SERVER` | The start script of I contains K | `runs_code(I)` | `metadata_on(I)`, `user_data_login(I, K)` | `found(K)` | only reads or uses | move-login-to-secret |
| `USER-DATA-BY-API` | X reads the start script of I, which contains K | `holds(X)` | `can(X, ec2:DescribeInstanceAttribute, I)`, `user_data_login(I, K)` | `found(K)` | only reads or uses | move-login-to-secret, remove-permission |
| `LAMBDA-SETTINGS` | X reads the settings of F, which contain K | `holds(X)` | `can_any(X, lambda:GetFunction\|lambda:GetFunctionConfiguration, F)`, `settings_login(F, K)` | `found(K)` | only reads or uses | move-login-to-secret, remove-permission |
| `USE-FOUND-KEY` | K is a working access key of U | `found(K)` | `key_belongs_to(K, U)` | `holds(U)` | only reads or uses | deactivate-key |

### Batch 5: more doors, templates, stacks (step 26, 8 steps)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `EC2-CONNECT-PUSH-KEY` | X pushes a short-lived SSH key to I | `holds(X)` | `can(X, ec2-instance-connect:SendSSHPublicKey, I)`, `ssh_open_for(X, I)`, `connect_installed(I)` | `runs_code(I)` | changes the account | remove-permission, close-port |
| `EC2-REPLACE-USER-DATA` | X stops I, changes its start script and starts it again | `holds(X)` | `can(X, ec2:ModifyInstanceAttribute, I)`, `can(X, ec2:StopInstances, I)`, `can(X, ec2:StartInstances, I)`, `root_on_ebs(I)` | `runs_code(I)` | breaks something | remove-permission |
| `EC2-REPLACE-ROOT-DISK` | X swaps the system disk of I for a prepared one | `holds(X)` | `can(X, ec2:CreateReplaceRootVolumeTask, I)`, `running(I)`, `root_on_ebs(I)` | `runs_code(I)` | breaks something | remove-permission |
| `EC2-SWAP-PROFILE` | X puts R on I, a server they already control | `holds(X)`, `runs_code(I)` | `can_any(X, ec2:AssociateIamInstanceProfile\|ec2:ReplaceIamInstanceProfileAssociation, I)`, `can_pass(X, R, ec2.amazonaws.com)`, `in_profile(R)` | `holds(R)` | changes the account | remove-permission, limit-pass-role |
| `EC2-LAUNCH-TEMPLATE` | X changes L; the next server that G starts runs their code as R | `holds(X)` | `can(X, ec2:CreateLaunchTemplateVersion, L)`, `group_follows(X, G, L)`, `template_role(L, R)` | `holds(R)` | changes the account | remove-permission, pin-template-version |
| `CFN-CREATE-WITH-ROLE` | X creates a stack that acts as R | `holds(X)` | `can_pass(X, R, cloudformation.amazonaws.com)`, `can(X, cloudformation:CreateStack, new)` | `holds(R)` | changes the account | limit-pass-role |
| `CFN-UPDATE-STACK` | X updates stack Z, which acts as R | `holds(X)` | `can(X, cloudformation:UpdateStack, Z)`, `stack_role(Z, R)` | `holds(R)` | breaks something | remove-permission |
| `ECS-RUN-WITH-ROLE` | X starts a container that runs as R | `holds(X)` | `can_pass(X, R, ecs-tasks.amazonaws.com)`, `can(X, ecs:RegisterTaskDefinition, new)`, `can_any(X, ecs:RunTask\|ecs:StartTask\|ecs:CreateService, new)`, `cluster_ready(X)` | `holds(R)` | changes the account | limit-pass-role |

### Batch 6: any service (step 27, 1 step)

| Step | On the screen | The attacker has | Must be true | Then has | Effect | Fixes |
|---|---|---|---|---|---|---|
| `ANY-SERVICE-WITH-ROLE` | X makes the service Q act as R | `holds(X)` | `can_pass_to_service(X, R, Q)` | `holds(R)` | changes the account | limit-pass-role |

## 7. All 49 questions

"The network record" is the set of replies that part 05 works on. "Batch" is the first one that needs the question.

### `questions/network.py`: from where to where (4)

| Question | Means | Data | Batch |
|---|---|---|---|
| `reaches(E, I)` | Traffic from E gets to at least one port of server I, through any door (05) | the network record (05) | 1 |
| `inside(I, D)` | Server I can open a connection to the port of database D over private addresses | the network record (05), `rds:DescribeDBInstances`, `rds:DescribeDBClusters` | 4b |
| `reaches_db(E, D)` | D itself can be opened from the internet: public setting, route, security group | the network record (05), `rds:DescribeDBInstances`, `rds:DescribeDBClusters` | 4b |
| `ssh_open_for(X, I)` | Port 22 of I can be reached by X: from the internet, or through an Instance Connect Endpoint that X may open | the network record (05), `ec2:DescribeInstanceConnectEndpoints` | 5 |

### `questions/servers.py`: facts about one server (9)

| Question | Means | Data | Batch |
|---|---|---|---|
| `server_role(I, R)` | I has an instance profile, and R is the role in it | `ec2:DescribeInstances`, `iam:GetAccountAuthorizationDetails` | 1 |
| `metadata_on(I)` | The metadata service of I is switched on. IMDSv1 or v2 is only written down as a note | `ec2:DescribeInstances` | 1 |
| `ssm_online(I)` | The Systems Manager agent on I is online | `ssm:DescribeInstanceInformation` | 2 |
| `in_profile(R)` | R already sits in an instance profile | `iam:GetAccountAuthorizationDetails` | 3 |
| `user_data_login(I, K)` | The start script of I holds login K. A pointer to a secret store is not a login | `ec2:DescribeInstanceAttribute` after logins are taken out (03) | 4b |
| `disk_in_use(V)` | Disk V is attached to a server | `ec2:DescribeVolumes` | 4b |
| `running(I)` | I is running now | `ec2:DescribeInstances` | 5 |
| `root_on_ebs(I)` | The system disk of I is an EBS disk | `ec2:DescribeInstances` | 5 |
| `connect_installed(I)` | The Instance Connect package is on I. AWS never says so. Yes only for AWS images that bring it along, no for Windows, else unknown | `ec2:DescribeImages` | 5 |

### `questions/permissions.py`: who may do what (10)

| Question | Means | Data | Batch |
|---|---|---|---|
| `can(X, action, thing)` | X may do this, with every check that AWS makes for it (04) | `iam:GetAccountAuthorizationDetails` and the policies on the thing and its key | 1 |
| `can_any(X, a\|b\|c, thing)` | One of these actions is enough | same as `can` | 2 |
| `is_admin(X, A)` | X controls the whole account (04, section 8.2) | `iam:GetAccountAuthorizationDetails` | 2 |
| `can_pass(X, R, service)` | X may hand role R to that service, and R trusts the service | `iam:GetAccountAuthorizationDetails` | 3 |
| `new_admin(W)` | W is the new administrator that the step creates. Always yes, it only gives the new identity a name | none | 3 |
| `could_assume_if_trusted(X, R)` | If the trust policy of R named X, the switch would work: nothing on the side of X forbids it | `iam:GetAccountAuthorizationDetails` | 3 |
| `stronger_copy(Y, C)` | C is Y plus administrator rights. A boundary and the organization's limits stay in force | `iam:GetAccountAuthorizationDetails` | 3 |
| `can_decrypt(X, B)` | X could open the files in B if the bucket policy let them in | `s3:GetBucketEncryption`, `kms:GetKeyPolicy`, `kms:ListGrants` | 4a |
| `can_open_new_snapshot(X, V)` | X could open a fresh copy of disk V: read its blocks, turn it into a disk on a server they control, or share it. The key must allow it too | `ec2:DescribeVolumes`, `kms:GetKeyPolicy`, `kms:ListGrants` and `can` | 4b |
| `can_pass_to_service(X, R, Q)` | X may hand role R to service Q from section 10, R trusts it, and X may do everything that makes Q act | `iam:GetAccountAuthorizationDetails` and `pass_role.yaml` | 6 |

### `questions/identities.py`: users, groups, keys (8)

| Question | Means | Data | Batch |
|---|---|---|---|
| `active_key(U)` | User U has an access key that is switched on | `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, last use is only a note | 2 |
| `attached_to(J, Y)` | J is one of the account's own policies and gives rights to Y | `iam:GetAccountAuthorizationDetails` | 3 |
| `member_of(U, G)` | U is in user group G | `iam:GetAccountAuthorizationDetails` | 3 |
| `copy_in_group(U, G, C)` | C is U plus the rights of group G | `iam:GetAccountAuthorizationDetails` | 3 |
| `key_slot_free(X, U)` | U has fewer than two access keys, or X may delete one | `iam:ListAccessKeys` | 3 |
| `can_set_password(X, U)` | X may create a password if U has none, or change it if there is one | `iam:GetLoginProfile` and `can` | 3 |
| `no_second_factor(U)` | U has no MFA device | `iam:ListMFADevices` | 3 |
| `key_belongs_to(K, U)` | K is an access key of U, and it is still switched on. Compared by fingerprint, never by the key itself | `iam:ListAccessKeys` | 4b |

### `questions/data.py`: databases, copies, secrets (7)

| Question | Means | Data | Batch |
|---|---|---|---|
| `secret_parameter(P)` | P is a `SecureString`, or its name hints at a login | `ssm:DescribeParameters` | 2 |
| `login_secret(S, D)` | S holds the login of D. Sure when the database itself names S. A name or tag that only hints at it gives unknown | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `secretsmanager:ListSecrets` | 4b |
| `iam_login_on(D)` | D accepts sign-in with an AWS identity. Off: no. On: unknown, see the traps | `rds:DescribeDBInstances`, `rds:DescribeDBClusters` | 4b |
| `db_key_can_leave(X, D)` | A copy of D could be opened in another account: not encrypted, or a customer key that X may share | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `kms:DescribeKey`, `kms:GetKeyPolicy` | 4b |
| `db_snapshot_of(N, D)` | N is a copy of database D | `rds:DescribeDBSnapshots`, `rds:DescribeDBClusterSnapshots` | 4b |
| `snapshot_of(N, V)` | N is a copy of disk V | `ec2:DescribeSnapshots` | 4b |
| `settings_login(F, K)` | The settings of function F hold login K | `lambda:ListFunctions` after logins are taken out (03) | 4b |

### `questions/outsiders.py`: open to people outside (5)

| Question | Means | Data | Batch |
|---|---|---|---|
| `anyone_can(action, B)` | Works without signing in | `s3:GetBucketPolicy`, `s3:GetPublicAccessBlock`, `s3control:GetPublicAccessBlock`, `s3:GetBucketOwnershipControls`, `s3:GetBucketAcl` | 1 |
| `outsider_can(E, action, thing)` | E, an account outside or any AWS account, may do this | `iam:GetAccountAuthorizationDetails`, `s3:GetBucketPolicy`, `s3control:GetAccessPointPolicy`, `iam:ListOpenIDConnectProviders` | 4a |
| `snapshot_shared(N, E)` | Disk copy N is shared with E or public | `ec2:DescribeSnapshotAttribute`, `ec2:GetSnapshotBlockPublicAccessState` | 4b |
| `db_snapshot_shared(N, E)` | Database copy N is shared with E or public | `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshotAttributes` | 4b |
| `image_shared(M, E)` | Image M is shared with E or public | `ec2:DescribeImages`, `ec2:DescribeImageAttribute`, `ec2:GetImageBlockPublicAccessState` | 4b |

### `questions/builders.py`: things that start other things with a role (6)

| Question | Means | Data | Batch |
|---|---|---|---|
| `function_role(F, R)` | Function F runs as role R | `lambda:ListFunctions` | 3 |
| `gets_run(X, F)` | The changed code of F really runs: something triggers it, or X may call it or add a trigger | `lambda:GetPolicy`, `lambda:ListEventSourceMappings`, `lambda:ListAliases` and `can` | 3 |
| `template_role(L, R)` | Launch template L carries role R | `ec2:DescribeLaunchTemplateVersions`, `iam:GetAccountAuthorizationDetails` | 5 |
| `group_follows(X, G, L)` | Server group G starts servers from the newest version of L, or from the default version and X may change that | `autoscaling:DescribeAutoScalingGroups`, `ec2:DescribeLaunchTemplates` and `can` | 5 |
| `stack_role(Z, R)` | Stack Z acts as role R | `cloudformation:DescribeStacks` | 5 |
| `cluster_ready(X)` | There is a container cluster, or X may create one | `ecs:ListClusters` and `can` | 5 |

## 8. Traps

What a simple tool gets wrong. Each line becomes a near miss in the tests. Everything about policies in general is in 04, everything
about the network in 05.

| Step | A simple tool says | What is true |
|---|---|---|
| `NET-FOOTHOLD` | Public address and open port: hacked | Reachable only. The route table of its own subnet, the subnet filter and the region-wide block count too. A login or a flaw is assumed, and the path says so |
| `NET-FOOTHOLD` | It has a key pair, so SSH is safe | `KeyName` only shows which key was picked at launch. Not who has it, not whether passwords work |
| `KEY-LEAK` | Every user with a key is a path | It's a "what if". Off by default. Keys that are switched off don't count |
| `TRUST-ANYONE` | `Principal: *` is open to all | Not with a condition on the organization or the account. The other way round: a trust for GitHub without a limit on the repository is open to every repository |
| `EC2-ROLE-CREDENTIALS` | IMDSv2 is on, so the role is safe | Code on the server gets the token too. IMDSv2 only makes theft through a web flaw harder. That's a note, not a stop |
| `SSM-SEND-COMMAND` | The action is allowed, so it works | It needs the server **and** the document. Only one of them: no path. Rules on tags are common here |
| `SSM-SEND-COMMAND`, `SSM-START-SESSION` | No instance profile, so no Systems Manager | Default Host Management works without one. Then code runs, but there's no role to take |
| `SSM-START-SESSION` | No open port, so no way in | It needs none. But a policy that only allows port forwarding gives no shell |
| `EC2-CONNECT-PUSH-KEY` | May open a tunnel, so is inside | The tunnel is a way through the network, not a login. The package on the server is never visible, so mostly "possible" |
| `EC2-REPLACE-USER-DATA` | Start scripts run only once | A prepared one runs at later starts too. All three rights are needed, and an EBS system disk |
| `EC2-REPLACE-ROOT-DISK` | No right to stop servers, so safe | It works without stop and start |
| `EC2-SWAP-PROFILE` | A way in | No. It makes a server stronger that the attacker already controls |
| `EC2-LAUNCH-TEMPLATE` | May change the template, so has the role | Only if a group follows the newest or the default version, and only for new servers |
| `STS-ASSUME-ROLE` | Both sides must allow it | In the same account it's enough when the trust policy names the caller. A rule on MFA makes it a near miss. Roles that belong to an AWS service can't be used |
| `IAM-ATTACH-ROLE-POLICY`, `IAM-PUT-ROLE-POLICY` | Now an administrator | A boundary stays in force. "Only these policies may be attached" stops it |
| `IAM-ATTACH-USER-POLICY`, `IAM-BOOST-GROUP` | The caller is stronger now | The user is. It helps only once the attacker also holds that user |
| `IAM-NEW-POLICY-VERSION` | Any policy | Only the account's own, not AWS's. A policy that is only used as a boundary gives no rights. With five versions already, one must be deleted first (`iam:DeletePolicyVersion`) |
| `IAM-JOIN-GROUP` | A role joins a group | Only users can |
| `IAM-CREATE-ACCESS-KEY` | Always works | Two keys at most |
| `IAM-SET-PASSWORD` | One right is enough | Creating and changing a password are two different rights. An MFA device stops the sign-in |
| `IAM-NEW-ADMIN-USER`, `IAM-NEW-ADMIN-ROLE` | Three rights, so yes | They must fit one and the same name. "Only with this boundary" makes the new one weak |
| `BECOME-ADMIN` | `Action: *` somewhere | Boundary and Deny count. "Everything except IAM" is no administrator |
| `EC2-LAUNCH-WITH-ROLE` | `iam:PassRole` on a strong role | The role must trust EC2 **and** sit in an instance profile. Handing over a role alone does nothing |
| `LAMBDA-CREATE-WITH-ROLE` | May create a function | It also has to run |
| `LAMBDA-CHANGE-CODE` | May call the function, so has its role | Calling gives nothing. The change hits the newest code only: a trigger on a fixed version still runs the old one |
| `CFN-UPDATE-STACK` | No `iam:PassRole`, so safe | Once a stack has a role, whoever may update the stack uses that role |
| `ECS-RUN-WITH-ROLE` | Needs a second role | Only for private images, logs or secrets. A public image needs none |
| `ANY-SERVICE-WITH-ROLE` | May hand over the role to "a service" | The role must trust exactly the service that runs the code. For some services that's EC2 |
| `S3-READ` | Public access is blocked, so safe | That switch is for strangers, not for the account's own role. Files under a customer key also need `kms:Decrypt` |
| `S3-PUBLIC-READ` | The policy says everybody | The switch of the account or the bucket closes it. The old "read" right on a bucket only lists names. Files under a KMS key can't be read without signing in |
| `S3-WRITE` | Can't read, so harmless | Not for audit logs or a website |
| `S3-REWRITE-POLICY` | Public access is blocked, so useless | The new policy names the attacker's own role. The switch doesn't stop that |
| `SECRET-READ` | `GetSecretValue` is allowed | With a customer key its policy decides too. With AWS's own key no extra right is needed |
| `PARAMETER-READ` | `GetParameter` is denied, so safe | Four actions can read it. A Deny on the name doesn't stop reading its whole path. The default key lets in everybody in the account |
| `DDB-READ` | `GetItem` reads the table | `GetItem` and `Query` need a known key value. They don't count in version 1. Limits on single rows mean "only part" |
| `RDS-LOGIN-WITH-SECRET` | Has the password, so has the data | Also needs a way to the port. And the password must belong to this database |
| `RDS-IAM-LOGIN` | The right and the setting are there | AWS never shows which database users may sign in like this. So this step is **at most "possible"** |
| `RDS-RESET-PASSWORD` | Secrets Manager looks after the password | The same call switches that off |
| `RDS-SHARE-SNAPSHOT`, `RDS-SHARED-SNAPSHOT` | Every copy can be shared | Not under the default key. Encrypted copies can't be public |
| `DISK-READ-SNAPSHOT` | Copying is denied, so safe | Reading blocks uses other rights (`ebs:…`) |
| `DISK-COPY` | Sharing is blocked, so safe | That only stops public sharing. And a disk holds files, not memory: no role login from it |
| `DISK-SHARED-SNAPSHOT` | Default key, so can't be shared | Since 2026 a customer key can be added (`AssociatedKmsKeys`) |
| `snapshot_of` | The disk ID leads back to the disk | A copied snapshot carries a made-up disk ID. Then the snapshot itself is the target |
| `IMAGE-SHARED` | The block is on, so nothing is public | It stops new sharing. Look at each image. Read AWS's page again in step 25 |
| `USER-DATA-BY-API` | A read-only policy is harmless | `ec2:Describe*` reads start scripts |
| `LAMBDA-SETTINGS` | Settings are encrypted | AWS's own key needs no extra right. A customer key does |
| `USE-FOUND-KEY` | A key was found: hacked | It may be switched off, deleted or from another account. Temporary keys (`ASIA…`) have run out |

## 9. What is built when

| Build step | Batch | Attack steps | New questions | New calls | What the owner sees afterwards |
|---|---|---|---|---|---|
| 16 | 1, the lab | 4 | 5 | 50 | The three real paths of the lab account, printed by a test. On the screen from step 18: a server that reads a bucket, with proof for every arrow |
| 22 | 2, other identities, secrets, Systems Manager | 7 | 5 | 9 | A server's role switches to another role, runs commands on other servers, reads secrets and parameters. "This server controls the whole account." The switch "what if an access key leaks?" |
| 23 | 3, making yourself stronger | 15 | 13 | 8 | "This role is no administrator, but can make itself one", with the exact step. New servers and functions that carry a stronger role |
| 24 | 4a, outsiders and buckets | 5 | 2 | 7 | Roles and buckets that other accounts or everybody can use. Who may change or delete files. Marks for audit logs and websites |
| 25 | 4b, databases, disks, images, logins | 15 | 15 | 17 | Databases, tables, disks, copies shared with others, and logins lying in start scripts and function settings |
| 26 | 5, more doors, templates, stacks | 8 | 8 | 23 | More ways into a server that don't need an open port. Paths through launch templates, stacks and containers |
| 27 | 6, any service | 1 | 1 | 0 | 17 more AWS services that can be made to act as a role |

After each step all saved accounts are run again. Old paths must stay, and each new one is looked at by hand. A question that isn't
built yet never means "no": its steps simply aren't loaded, and the coverage page lists them as "not checked yet".

## 10. Batch 6: services that act as a role

`ANY-SERVICE-WITH-ROLE` is one step with a table behind it. R must trust the service, X may hand over R to it (`iam:PassedToService`),
and X may do **all** actions of one way. The table has 17 services and 27 ways. 10 of these ways aren't in the model
yet. The actions come from pathfinding.cloud (Apache-2.0, name it as the source). Check each line against AWS's page in step 27.

| Service | R must trust | X needs, besides handing over R | From | Note |
|---|---|---|---|---|
| App Runner | `tasks.apprunner.amazonaws.com` | `apprunner:CreateService` | apprunner-001 |  |
| Batch | `ecs-tasks.amazonaws.com` | `batch:RegisterJobDefinition` + `batch:SubmitJob`<br>or `batch:CreateComputeEnvironment` + `batch:CreateJobQueue` + `batch:RegisterJobDefinition` + `batch:SubmitJob` | batch-001, batch-003 | The first way needs a job queue that exists. `batch-001` names `batch.amazonaws.com`, `batch-003` names this one. Settle it with AWS's page first |
| Bedrock AgentCore | `bedrock-agentcore.amazonaws.com` | `bedrock-agentcore:CreateCodeInterpreter` + `bedrock-agentcore:StartCodeInterpreterSession` + `bedrock-agentcore:InvokeCodeInterpreter`<br>or `bedrock-agentcore:CreateAgentRuntime` + `bedrock-agentcore:CreateAgentRuntimeEndpoint` + `bedrock-agentcore:CreateWorkloadIdentity` + `bedrock-agentcore:InvokeAgentRuntimeCommand`<br>or `bedrock-agentcore:CreateHarness` + `bedrock-agentcore:CreateAgentRuntime` + `bedrock-agentcore:CreateAgentRuntimeEndpoint` + `bedrock-agentcore:CreateWorkloadIdentity` + `bedrock-agentcore:GetAgentRuntime` + `bedrock-agentcore:GetHarness` + `bedrock-agentcore:InvokeAgentRuntimeCommand`<br>or `bedrock-agentcore:CreateBrowser` + `bedrock-agentcore:StartBrowserSession` + `bedrock-agentcore:ConnectBrowserAutomationStream` | bedrock-001, bedrock-003, bedrock-005, bedrock-006 |  |
| Braket | `braket.amazonaws.com` | `braket:CreateJob` | braket-001 | Needs a bucket for results |
| CodeBuild | `codebuild.amazonaws.com` | `codebuild:CreateProject` + `codebuild:StartBuild`<br>or `codebuild:CreateProject` + `codebuild:StartBuildBatch` | codebuild-001, codebuild-004 |  |
| Data Pipeline | `ec2.amazonaws.com` | `datapipeline:CreatePipeline` + `datapipeline:PutPipelineDefinition` + `datapipeline:ActivatePipeline` | datapipeline-001 | Role in an instance profile, plus a second role for the service. The source is vague here |
| EMR | `ec2.amazonaws.com` | `elasticmapreduce:RunJobFlow` | emr-001 | Role in an instance profile, plus a second role that trusts `elasticmapreduce.amazonaws.com` |
| EMR Serverless | `emr-serverless.amazonaws.com` | `emr-serverless:CreateApplication` + `emr-serverless:StartJobRun` | emrserverless-001 | Needs a bucket for the script |
| GameLift | `ec2.amazonaws.com` | `gamelift:CreateBuild` + `gamelift:CreateFleet` + `gamelift:RequestUploadCredentials` | gamelift-001 | The source says the role trusts EC2. Check AWS's page |
| Glue | `glue.amazonaws.com` | `glue:CreateDevEndpoint`<br>or `glue:CreateJob` + `glue:StartJobRun`<br>or `glue:CreateJob` + `glue:CreateTrigger`<br>or `glue:CreateSession` + `glue:RunStatement` | glue-001, glue-003, glue-004, glue-007 |  |
| Image Builder | `ec2.amazonaws.com` | `imagebuilder:CreateComponent` + `imagebuilder:CreateImageRecipe` + `imagebuilder:CreateInfrastructureConfiguration` + `imagebuilder:CreateImage` | imagebuilder-001 | Role in an instance profile |
| Managed Flink | `kinesisanalytics.amazonaws.com` | `kinesisanalytics:CreateApplication` + `kinesisanalytics:StartApplication` | kinesisanalytics-001 | Needs a bucket for the code |
| HealthOmics | `omics.amazonaws.com` | `omics:CreateWorkflow` + `omics:StartRun` + `s3:GetObject` | omics-001 | Needs a private container image |
| SageMaker | `sagemaker.amazonaws.com` | `sagemaker:CreateNotebookInstance`<br>or `sagemaker:CreateTrainingJob`<br>or `sagemaker:CreateProcessingJob` | sagemaker-001, sagemaker-002, sagemaker-003 |  |
| EventBridge Scheduler | `scheduler.amazonaws.com` | `scheduler:CreateSchedule` | scheduler-001 | Calls one AWS action as the role |
| Systems Manager Automation | `ssm.amazonaws.com` | `ssm:CreateDocument` + `ssm:StartAutomationExecution` | ssm-003 |  |
| Step Functions | `states.amazonaws.com` | `states:CreateStateMachine` + `states:StartExecution` | stepfunctions-001 |  |

A role that trusts a service outside this table isn't silently fine. The service goes on the list "services not covered".

## 11. Not in version 1, and why

| Idea | Why not |
|---|---|
| IN-7 other Systems Manager routes | Nobody has checked them on AWS's own pages yet |
| IN-10 serial console | Off by default, and on Linux it needs a password that AWS never shows |
| IN-17 Windows password from AWS | Useless without the private key file |
| IN-19 opening the network first | Turns a shut door into an open one, but a login or a flaw is still needed. First in line for later |
| IN-20 build servers | Who may change the pipeline isn't visible in AWS |
| IN-21 container to server role | We don't see how the container's network is set |
| OUT-5 keys | Not a step. It's a condition inside `can` |
| OUT-10 container images | Would mean looking into images. Planting one depends on who starts it |
| OUT-12 Kubernetes | Rights inside the cluster aren't visible from outside |
| OUT-17 other servers through AWS | Works already: the same steps, asked with the first server's role |
| OUT-18 other servers over the network | Needs a second assumption (a login or a flaw on that server too). `inside` is there when we want it |
| Peering, transit gateways | Later. The calls are in the catalogue, marked `later` |
| Disks shared with another account (new in 2026) | Later. Needs a call that isn't in the catalogue yet |
| A launch template with a **new**, stronger role | AWS writes that it "could potentially" work without `iam:PassRole`. First a test in the lab |
| Older policy version made active, boundary removed, role put into a profile | Three more ways to get stronger (`iam:SetDefaultPolicyVersion`, `iam:DeleteRolePermissionsBoundary`, `iam:AddRoleToInstanceProfile`). Add them once the rest stands |
| Making a database public with `rds:ModifyDBInstance` | Then no server is needed. Add after batch 4 |
| 17 paths that take over an existing job, notebook or build project | They need lists of these things, so new calls: apprunner-002, batch-002, bedrock-002, bedrock-004, bedrock-007, bedrock-008, codebuild-002, codebuild-003, codedeploy-001, ecs-006, glue-002, glue-005, glue-006, sagemaker-004, sagemaker-005, sagemaker-006, stepfunctions-002 |
| 4 special ones | Stack sets (cloudformation-003, -004), sign-in pools (cognitoidentity-001), joining a cluster with an own server (ecs-007) |

**Three small holes in the model.** Close them in the step that builds the entry:

| Entry | Hole | Step |
|---|---|---|
| `LAMBDA-SETTINGS` | `lambda:ListFunctions` returns the same settings. Add it as a third action | 25 |
| `ECS-RUN-WITH-ROLE` | Starting an existing task with another role needs no new task definition (ecs-008, ecs-009). ecs-005 works already, only `covers` misses it | 26 |
| `CFN-UPDATE-STACK` | A change set does the same as an update (cloudformation-005) | 26 |

## 12. The 80 ideas from the old skill files

Every idea has a new home, so the skill files can go in step 30. "Finding" and "note" are explained in 07. "Later" is section 11.

| Old | Idea | Now |
|---|---|---|
| s3 01 | Public bucket with sensitive data | `S3-PUBLIC-READ` |
| s3 02 | Anyone may write: ransom, planted files | `S3-PUBLIC-WRITE` |
| s3 03 | Another account reads the bucket | `S3-OUTSIDER-READ` |
| s3 04 | Server role reads the bucket | `S3-READ` |
| s3 05 | Function role reads the bucket | `LAMBDA-CHANGE-CODE`, then `S3-READ`. Being allowed to call the function isn't enough |
| s3 06 | Website bucket, planted content | `S3-WRITE`, `S3-PUBLIC-WRITE`, with the mark "this is a website" |
| s3 07 | Public bucket without a log | Note on the path |
| s3 08 | Wide write access, no old versions kept | `S3-WRITE`, with the note "can't be undone" |
| s3 09 | Bucket policy can be rewritten | `S3-REWRITE-POLICY` |
| s3 10 | Account switch off, several open buckets | Several `S3-PUBLIC-READ`, one shared fix, note about the switch |
| s3 11 | Role with too many rights reads the bucket | `S3-READ` |
| s3 12 | Audit log bucket can be changed | `S3-WRITE` on a bucket that receives CloudTrail logs |
| iam 01 | Phishing of a console user | Finding: users without MFA |
| iam 02 | Old key leaks | `KEY-LEAK` |
| iam 03 | PassRole with new compute | `EC2-LAUNCH-WITH-ROLE`, `LAMBDA-CREATE-WITH-ROLE`, `ANY-SERVICE-WITH-ROLE` |
| iam 04 | New policy version | `IAM-NEW-POLICY-VERSION` |
| iam 05 | AssumeRole on everything | `STS-ASSUME-ROLE` |
| iam 06 | Chain of trust into other accounts | `TRUST-ANYONE` |
| iam 07 | Role that anyone may use | `TRUST-ANYONE` |
| iam 08 | Forgotten administrator | `KEY-LEAK`, with the note "last used" |
| iam 09 | Secret leads on | `SECRET-READ`, `RDS-LOGIN-WITH-SECRET`, `USE-FOUND-KEY` |
| iam 10 | Attaches a policy to itself | `IAM-ATTACH-ROLE-POLICY`, `IAM-ATTACH-USER-POLICY` |
| iam 11 | Server role takes over the account | `EC2-ROLE-CREDENTIALS`, then the `IAM-…` steps |
| iam 12 | Weak password rules | Finding |
| ec2 01 | IMDSv1 gives up the role | `EC2-ROLE-CREDENTIALS`, with a note |
| ec2 02 | SSH or RDP, then the cloud | `NET-FOOTHOLD` |
| ec2 03 | Public server to bucket | `S3-READ` |
| ec2 04 | Public server to secrets | `SECRET-READ`, `PARAMETER-READ` |
| ec2 05 | Calling a function gives its role | **Dropped. It isn't true** |
| ec2 06 | Public server takes over the account | The `IAM-…` steps |
| ec2 07 | Public disk copy | `DISK-SHARED-SNAPSHOT` |
| ec2 08 | Public image | `IMAGE-SHARED` |
| ec2 09 | From server to server with Systems Manager | `SSM-SEND-COMMAND`, `SSM-START-SESSION` |
| ec2 10 | Default security group connects everything | `inside`. From server to server is later |
| ec2 11 | Logins in start scripts | `USER-DATA-FROM-SERVER`, `USER-DATA-BY-API` |
| ec2 12 | Outgoing traffic is unlimited | Note |
| ebs 01 | Public disk copy | `DISK-SHARED-SNAPSHOT` |
| ebs 02 | Copy shared with another account | `DISK-SHARED-SNAPSHOT` |
| ebs 03 | Public and not encrypted | `DISK-SHARED-SNAPSHOT` |
| ebs 04 | Shared copy behind an image | `IMAGE-SHARED` |
| ebs 05 | Disk in use, copied and read | `DISK-COPY` |
| ebs 06 | Sharing block is off and a copy is public | Part of the question `snapshot_shared` |
| ebs 07 | New disks aren't encrypted | Finding |
| ami 01 | Public copy of an internal image | `IMAGE-SHARED` |
| ami 02 | Image shared with another account | `IMAGE-SHARED` |
| ami 03 | Public image and public disk copy | `IMAGE-SHARED`, `DISK-SHARED-SNAPSHOT` |
| ami 04 | Shared image, not encrypted | `IMAGE-SHARED` |
| ami 05 | Base image without IMDSv2 | Finding on the launch template |
| ami 06 | Public image is in use | `IMAGE-SHARED` |
| ami 07 | Shared image feeds a server group | Later: planted images |
| elb 01 | Load balancer opens a sensitive port | Load balancer door in `reaches` |
| elb 02 | Load balancer opens a database | Later, a finding until then |
| elb 03 | Load balancer, server, role | Load balancer door, then `EC2-ROLE-CREDENTIALS` |
| elb 04 | Admin page is public | Note: the listener rule is shown |
| elb 05 | No access log | Note |
| elb 06 | No web firewall | Note |
| elb 07 | Network balancer in front of a private server | Load balancer door in `reaches` |
| elb 08 | Load balancer, server, bucket or secret | Load balancer door, then `S3-READ`, `SECRET-READ` |
| rds 01 | Database open to the internet | Finding. A path with `RDS-LOGIN-WITH-SECRET-PUBLIC` |
| rds 02 | Public and TLS not forced | Finding |
| rds 03 | Public database copy | `RDS-SHARED-SNAPSHOT` |
| rds 04 | Copy shared with another account | `RDS-SHARED-SNAPSHOT` |
| rds 05 | Public server to database | The `RDS-LOGIN-…` steps, `RDS-IAM-LOGIN` |
| rds 06 | Public subnets make it reachable | Part of the question `reaches_db` |
| rds 07 | No log exports | Note |
| rds 08 | Public copy, not encrypted | `RDS-SHARED-SNAPSHOT` |
| rds 09 | Public cluster address | Part of the question `reaches_db` |
| rds 10 | Weak backups, no delete protection | Finding |
| vpc 01 | Private subnet that isn't private | Part of the question `reaches` |
| vpc 02 | Public subnet with automatic addresses | Part of the question `reaches` |
| vpc 03 | No flow logs | Note |
| vpc 04 | Peering with another account | Later |
| vpc 05 | Production in the default network | Finding |
| vpc 06 | Web and database aren't separated | The question `inside` |
| vpc 07 | Transit hub without filters | Later |
| vpc 08 | IPv6 forgotten | Part of the question `reaches` |
| vpc 09 | Database in a public subnet | Part of the question `reaches_db` |
| vpc 10 | Endpoint policy too wide | Endpoint policies are one layer of `can` |
| vpc 11 | NAT is the only control | Note |
| vpc 12 | Old peering to sensitive networks | Later |

From `common_patterns.md`, these exceptions are kept as rules for findings: ports 80 and 443 on a web front end, a default security
group that only names itself, private address ranges inside the app, wide outgoing traffic of a harmless server, images that are
meant to be public.

## 13. Adding a step later

- [ ] Read AWS's page for every action. Only a blog post says so? Then it's a lead, not a step.
- [ ] Write the entry. One thing the attacker does, one fact they gain.
- [ ] What can AWS never show? If it's a flaw or a stolen login: `assumes`. If somebody could look it up: the question says "unknown".
- [ ] Is a question missing? Write `find` and `check`. A new call goes into the catalogue, and the scanner's policy is built again (03).
- [ ] Which fix takes a need away? Link the template, or write one (08).
- [ ] Build the account where it works, and one near miss for each condition.
- [ ] Run `tools/check.py`, then all saved accounts. Look at every path that is new, changed or gone.
- [ ] The next comparison says "because of a new rule", not "new in your account" (`rule_change`).
- [ ] Add a line to `NOTES.md`.

## 14. Sources and licences

| Source | Licence | We may |
|---|---|---|
| pathfinding.cloud, Prowler, Stratus Red Team, Cartography | Apache-2.0 | Use data and rules. Name the source and version in `NOTICE` |
| iam-dataset, CloudFox, Cleave | MIT | The same |
| AWS Threat Technique Catalog | MIT-0, with a MITRE notice | Use, keep the notice |
| HackTricks Cloud, Hacking the Cloud | Non-commercial | Learn facts, write our own words, link to them |
| iam-simulate, PMapper | AGPL | Compare results. Copy nothing |

Prowler's checks are good ideas, but not to be copied blindly: one calls a server exposed because it has a public address and a
profile, without looking at the security group or the route.

## 15. Tests

| Test | What it proves |
|---|---|
| One working account per step (55) | The step fires on data that looks like real AWS replies |
| One near miss per condition (109) | Take away one condition, and the step doesn't fire |
| The traps from section 8 | Each line is a near miss of its own |
| One call refused, for each of these accounts | Never a sure yes that wasn't there before. Always "possible" or an open end |
| `find` against `check` | For every possible argument in the test accounts: what `check` doesn't deny, `find` has listed |
| Order | Shuffled needs, shuffled replies: same result |
| `tools/break_steps.py` | Removes one need from one step at a time (109 times). A near miss must fail each time |
| The lab account | Exactly 3 paths after batch 1. After every later batch the new ones are written down and explained |

A made-up account is a few lines on top of a small base. The test hands the attacker the first fact, so each step is tested alone:

```python
@case("SSM-SEND-COMMAND", start="holds(ci-role)", gives="runs_code(web-01)")
def _(a):
    a.server("web-01", agent="Online"); a.role("ci-role", allow("ssm:SendCommand", "*"))
    yield near("ssm_online", a.but(agent="ConnectionLost"))
    yield near("can", a.but(role=allow("ssm:SendCommand", "arn:aws:ssm:*:*:document/*")))        # the document, but no server
```

## 16. What step 16 changed

- `S3-PUBLIC-READ` starts from the fixed word `internet`. With a variable, "somebody with an AWS account" gave every public bucket a second,
  equal path. `S3-PUBLIC-WRITE` must do the same in its batch.
- `reaches` only lists `internet`, because an AWS account opens no more doors to a server.
- **Encryption is a maybe, not a no.** The setting of a bucket is for new files. If the attacker can't use that key, older files or files that
  were saved with another key can still be open. So the path is "possible", and the gap says which setting to look at. A key we can't read does
  the same: the bucket itself already said yes.
- What works for a role is asked from every place it can be used: anywhere, inside its own network, from its server, and through a VPC endpoint.
  The policies of endpoints come with step 22. Until then that place alone never gives a yes.
- One refused call rarely matters to a "yes" that stands without it. `test_batch1.py` lists the calls that can't close a step.

## 17. Done when

Step 16:

- [x] The loader reads batch 1 and refuses 21 broken files (planned: 15), each with a sentence that names file, step and field.
- [x] The lab account gives exactly its 3 paths, and the twin accounts of the model give the same result as the model.
- [x] Each path lists only the replies it really needs. A test counts them.
- [x] No question touches AWS, the database or the clock. `tests/test_imports.py` watches this.

Each of steps 22 to 27:

- [ ] All entries of the batch are in, with a link, a fix, a working account and one near miss per condition.
- [ ] `break_steps.py`: every removed need is noticed.
- [ ] All saved accounts were run again, and the owner saw what changed.

After step 27:

- [ ] All 55 steps and 49 questions are in, and the three holes from section 11 are closed.
- [ ] The three-way check runs over all steps with 0 problems.
- [ ] The coverage page names every service that isn't covered.
