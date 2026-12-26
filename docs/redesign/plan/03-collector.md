# 03. Reading AWS

Read this before steps 4 to 7 of `../PLAN.md`. Working models: `../reference/catalogue.yaml`, `follow.py`, `redact.py`,
`make_policy.py`. Research with sources: `../research/01-ec2-data.md` (what to read) and `05-scale.md` sections 1 and 2.

## 1. The idea

The collector reads and saves. It never decides anything.

It also doesn't know which services are "connected to EC2". It gets told. The rules run on what we have. Whenever a rule
touches something nobody has read yet, that call is written down. The collector makes those calls, and the rules run again.
When nobody asks for anything new, the scan is done. For the lab this went (measured with the product in step 16):

| Round | Calls | Why |
|---|---|---|
| 1 | 18 | "Can the internet reach a server, and what is its role?" Servers, network, load balancers, IAM, the bucket list |
| 2 | 16 | "Can this role read those buckets?" Policy and owner rule of each bucket. And what hangs on the load balancer |
| 3 | 1 | The public-access switch of the one bucket whose policy could let strangers in |
| | 36 | with "who am I". IAM is read once more at the end. 3 paths, the same as when everything was read up front |

So the depth is not a number we choose. A bucket is read because a rule asked about it. `MAX_ROUNDS = 6` is only a safety
stop. When it is hit, the result says "stopped after 6 rounds, there may be more".

## 2. Signing in

No key fields in the browser, ever. The app uses the sign-ins that the AWS CLI already knows.

| The person has | They do | What we see |
|---|---|---|
| An AWS account and the CLI | `aws login --profile lab` | Lasts up to 12 hours, renews itself |
| Identity Center | `aws sso login --profile work` | |
| Keys with read access (a lab user) | `aws configure --profile lab` | The keys stay in `~/.aws/credentials`. The browser and our database never see them |
| A read-only role | A profile with `role_arn` and `source_profile` | Best choice, see section 3 |

```python
# aws/session.py
@dataclass(frozen=True, slots=True)
class Profile: name: str; kind: Literal["login", "sso", "keys", "role", "process", "environment"]; region: str | None
def profiles() -> list[Profile]                      # names and kinds only, never the value of a key. "" = the keys of this terminal
class AwsSession:
    @classmethod
    def open(cls, profile: str, calls: Collection[str]) -> "AwsSession"
    def client(self, service: str, region: str) -> BaseClient      # one per service and region. Refuses calls that aren't in `calls`
    def regions(self, now) -> list[Region] | None                   # name, on or off. None: this sign-in may not list them
    def problem(self, error, now, *, first=True) -> UserProblem | None     # texts from aws/problems.py

# aws/caller.py
@dataclass(frozen=True, slots=True)
class Caller: account: str; partition: str; arn: str; kind: Literal["user", "role", "federated"]; name: str; hint: str | None
def who_am_i(session, now) -> Caller     # the root user is a UserProblem
```

Client settings: `Config(retries={"mode": "standard", "max_attempts": 8}, connect_timeout=5, read_timeout=60,
max_pool_connections=16, ignore_configured_endpoint_urls=True, user_agent_extra="cloudsentinel/<version>")`.

- `ignore_configured_endpoint_urls`: a profile that points at a local fake AWS must not be mistaken for the real one.
- The user agent makes our calls easy to find in CloudTrail.
- `standard` retries. AWS advises against `adaptive` as a general default.

- boto3 would ask for a code in the terminal and wait there for ever. We answer "needs a code" instead, and read the sign-ins that the
  AWS CLI saved (`~/.aws/cli/cache`), so typing the code once in the terminal is enough. We never write there.
- A profile without a sign-in never falls back to the role of the machine it runs on.
- An old key in `~/.aws/credentials` wins over `aws login` in boto3. The list then says "keys", because that is what will be used.
- An ended sign-in can show while a client is being made, before any call.

**Before a scan starts** the screen shows "Account 1111…, as role X, in us-east-1" and one button. The scan stops with a clear
text when:

| Situation | How we notice | What we say |
|---|---|---|
| Root user | ARN ends in `:root` | "This is the root user. Please use a read-only role" with the link to section 3 |
| Sign-in expired | `LoginRefreshRequired`, `UnauthorizedSSOTokenError`, `SSOTokenLoadError`, `TokenRetrievalError`, `ExpiredToken`, `ExpiredTokenException`, `RequestExpired` | The exact command to sign in again |
| No such profile, half a key | `ProfileNotFound`, `PartialCredentialsError`, `NoCredentialsError` | Which profile, and what is missing |
| Wrong key | `InvalidClientTokenId`, `SignatureDoesNotMatch` | "AWS doesn't accept this key" |
| MFA needed | `RefreshWithMFAUnsupportedError`, a profile with `mfa_serial` | "Sign in once in the terminal", with the command |
| Clock is wrong | `RequestTimeTooSkewed`, `SignatureDoesNotMatch` with a time in the text | "Your computer's clock is off by N minutes" |
| No internet | `EndpointConnectionError`, `ConnectTimeoutError` on the first call | "Can't reach AWS". A proxy and a company certificate have their own text |
| May not take its role | `AssumeRole` or `GetRoleCredentials` refused | "AWS didn't let lab take its role" |
| AWS files make no sense | `ConfigParseError`, `InvalidConfigError`, `InfiniteLoopConfigError` | Which files to look at |

## 3. The scanner's own permissions

`tools/make_policy.py` builds `src/cloudsentinel/collect/scanner-policy.json` from the catalogue: **115 read permissions, nothing else**, plus a Deny on
24 kinds of contents (files, secret values, parameter values, decrypting, table items, logs, queue messages, function code,
console output, becoming another role). A Deny wins even if somebody later adds more rights. It takes 4,152 of the 6,144
characters that one policy may have, and the tool refuses to build a policy whose Deny would block a call we need.

- Shown in the app under "Set up read access", with copy buttons for: policy, role, and the profile lines.
- `SecurityAudit` from AWS works too, for people who don't want an own policy. It reads more than we need.
- Never `ReadOnlyAccess`. That one can read the files themselves.
- A test builds the policy again and fails if the saved file differs, so the policy can't fall behind the catalogue.

## 4. The catalogue

`collect/catalogue.yaml` lists every call the app can make. **A call that isn't in it can't be made**: every AWS client
checks the list before it sends anything. 128 calls: 50 for
batch 1, then 9, 8, 24 and 23 for the later batches, 3 only for fix texts, 1 optional, 10 kept for after version 1.

```yaml
s3:GetBucketPolicy: {batch: 1, about: "policy of {Bucket}", page: one, takes: [Bucket], none: [NoSuchBucketPolicy], where: item}
```

| Field | Meaning |
|---|---|
| `about` | Plain words for the screen |
| `page` | `auto` (boto3 knows how), a token name (we follow it by hand), `all`, `one` |
| `rows` | The list in the reply |
| `send`, `takes` | Fixed parameters, and parameters that come from the rule |
| `none` | Error codes that mean "there is none". That is knowledge, not a refusal |
| `may` | The permission, when its name differs from the call |
| `where` | `region`, `global` (one fixed region), `item` (the region where the thing lives) |
| `batch` | Which attack steps first need it |
| `born` (new) | For names that can be used again: which list, its name field, its creation time, and the parameter that other calls use. See 02, section 5 |
| `size` (new) | Page size. 1,000 for most EC2 calls. AWS asks for pages, unpaged calls get slowed down sooner |
| `lane` (new) | Which speed limit it belongs to |

```python
# collect/catalogue.py
@dataclass(frozen=True, slots=True)
class Call: service: str; operation: str; about: str; page: str; rows: str | None; send: Mapping; takes: tuple[str, ...]; none: frozenset[str]; permission: str | None; where: str; batch: int | str; ...
def load() -> Mapping[str, Call]                     # checks the file while reading it
def lists() -> tuple[ListOf, ...]                    # every `born`, for the store
Call.ask(region, **params) -> Ask                    # refuses missing, unknown and empty parameters
def call(service, operation) -> Call                 # KeyError text: "s3:PutObject is not in the catalogue"
```

`tools/check_catalogue.py` (from `checks/catalog_check.py`) runs in the tests: every call, parameter, list and paging rule
exists in boto3, and every operation name starts with a word that only reads. With `--actions FOLDER` (AWS's service reference) it also checks
that every permission exists and only reads. `tools/known_fields.json` holds the fields of every reply we use, so new ones are noticed.

## 5. One call, from start to end

```python
# collect/reader.py
class AwsReader(Protocol):
    def read(self, ask: Ask, stop: Event) -> Reply: ...
class LiveReader:   def __init__(self, session, lanes, redactor, clock, *, regions: Mapping[str, bool] | None = None, most=200_000): ...
# collect/replay.py
class ReplayReader: def __init__(self, replies: Iterable[Reply], unknown: Literal["fail", "denied"] = "fail"): ...
# collect/together.py: many asks side by side, with the second chance after 30 seconds
def read_all(reader, asks, *, workers, stop, done) -> None      # `done(reply)` always comes from the calling thread
```

`LiveReader.read` does: look up the call → wait for its lane → call AWS page by page → sort the outcome → **take logins out**
→ return a `Reply`. It never raises for something AWS said. It does raise when the sign-in ends (section 6).

`ReplayReader` gives saved replies to tests. When a rule asks for something that isn't saved, the test fails. If it answered
"denied" by itself, a new rule could quietly get "unknown" forever.

### Pages (`collect/pages.py`)

| Case | What to do |
|---|---|
| `page: auto` | boto3's paginator, page by page. Join every list it names (`GetAccountAuthorizationDetails` has four). Other fields come from the first page |
| `page: NextToken` or another name | Our own loop: call, take the token, call again |
| An empty page with a token | Keep going. That is normal |
| The same token twice | Stop. Status `partial`, "AWS repeated a page" |
| `page: one` or `all`, but the reply still has a token | Status `partial`. AWS changed something, and we must not call the list complete |
| A later page fails | Status `partial`. Keep what came |
| More than 200,000 rows | Status `partial`, "stopped at 200,000". A setting |
| An empty list as a filter | Never sent. EC2 would read it as "everything" |

### Errors (`collect/errors.py`)

`classify(error, call, *, region_on, in_region, signing_in) -> Outcome(status, code, text)`, in this order:

| Status | Codes |
|---|---|
| none | What the catalogue lists for this call. Only there. `ResourceNotFoundException` on `lambda:GetPolicy` means "no policy", on another call it can mean "gone" |
| sign-in ended | See section 2. Stops the scan, never becomes "denied" |
| throttled | `Throttling`, `ThrottlingException`, `ThrottledException`, `RequestThrottledException`, `RequestThrottled`, `TooManyRequestsException`, `RequestLimitExceeded`, `BandwidthLimitExceeded`, `SlowDown`, `PriorRequestNotComplete`, `EC2ThrottledException`, `ProvisionedThroughputExceededException`, `LimitExceededException` |
| denied | `AccessDenied`, `AccessDeniedException`, `UnauthorizedOperation`, `AuthorizationError`, `UnauthorizedException`, `Forbidden`, HTTP 403 |
| region off | `OptInRequired`. Also `AuthFailure`, `InvalidClientTokenId`, `UnrecognizedClientException` in a region that `DescribeRegions` calls "not opted in". If we couldn't list the regions, such a code is `failed`: the key or the region, we can't tell |
| unsupported | `ServiceNotInRegionError`, `EndpointProviderError`, or both together: no such address, and the service isn't in boto3's list for this region. The list alone has gaps |
| timeout | `ReadTimeoutError`, `ConnectTimeoutError`, `EndpointConnectionError`, `ConnectionClosedError`, HTTP 5xx after all retries |
| failed | Everything else. Keep code and text |

- From a "denied" text we also keep **who** refused, when AWS says so: "with an explicit deny in a service control policy".
  Then the screen can say "your organization blocks this" and not "add this permission".
- EC2 adds a long encoded message. It is cut off.
- boto3 sends a call nine times when the sign-in has expired, which keeps a person waiting for most of a minute. We let it try once
  more, because it may have got a new sign-in, and then stop.
- The time of a reply is the moment before its first page was asked for.
- A bucket in another region: the client for `where: item` uses `BucketRegion` from the bucket list, else
  `GetBucketLocation` (an empty answer means `us-east-1`, `EU` means `eu-west-1`).
- A service that doesn't exist in a region is not a hole. It is "nothing there", and coverage says so.

### Speed (`collect/lanes.py`)

AWS counts calls per account, and the owner's own tools use the same budget. So we stay at about a quarter of it.

| Lane | Calls per second | Side by side |
|---|---|---|
| EC2, per region | 5 | 4 |
| Load balancers, per region | 2.5 | 2 |
| IAM | 1 | 1. AWS publishes no limit, and this is the first one people hit |
| Organizations | 1 | 1 |
| CloudTrail events | 0.5 | 1 |
| S3 settings, KMS and everything else | 5 | 4 |

`Lanes.place(lane, region, stop)` is one of the places side by side, `Lanes.wait(lane, region, stop)` blocks until it is our turn for a
page. boto3 tries again by itself and tells nobody, so we listen to every single answer it gets. After a "too many calls" the lane halves its speed and grows back after a
quiet minute. When all retries are used up, the ask goes to the end of the queue and gets one more chance after 30 seconds.
At most 8 worker threads in total.

A thousand servers with one start script each take about 3 to 4 minutes at this speed. That is fine: accuracy matters more
than time.

## 6. The scan job

```python
# scan.py
def run_scan(store, reader, *, caller, service, region, settings, progress, stop, clock, name=None, think=no_rules) -> str     # the scan id
# think(picture) -> Look(wanted, behind_paths). The rules, from step 16 on
# collect/follow.py
class Follower:                       # one per scan, because settling goes on with the same limit and the same "already asked"
    def __init__(self, look, read, *, limit: int, stop: Event, progress): ...
    def go(self, asks, why: str) -> None                             # until nobody wants anything new. Then: rounds, hit_limit
```

1. Start a row in `scan`. Only one scan runs at a time. A second click shows the running one. Then ask "who am I" once more: if the
   sign-in leads to another account by now, the scan is `failed` and not one reply is saved.
2. **First list.** What the chosen service shows on its own page, read completely even if no rule asks. For EC2: servers,
   network cards, security groups, networks, subnets, route tables, subnet filters, gateways, address lists, load balancers,
   the region-wide blocks, IAM, the bucket list, the organization.
3. **Rounds.** Look (rules on the newest picture) → collect `picture.wanted` → read them side by side → save each reply as it
   comes → again. Each ask is made once per scan. A refused one is not tried again.
4. **Settle** (section 7).
5. Until step 16 there are no rules, so nobody asks for more than the first list.
6. Save the result, compare with the last one, end the row.

`collect/` never imports the rules. `scan.py` hands the function `look` to the `Follower`.

**Order inside a round:** account-wide limits first, then IAM, then servers and network, then single things. If the person
stops early, the most useful half is there.

**Stopping.** The stop button sets an event. It is checked before each call, between pages and while waiting for a lane. Calls
in flight may finish. Then the rules run once on what is there, and the result carries "stopped early, not complete". Status
`stopped`. The old app had trouble here, so there is a test that stops a scan at 50 random moments.

**The sign-in ends halfway.** The scan stops reading, status `partial`, last event `stopped` with a `problem` that says how to sign in
again. A scan that starts within an hour goes on from there (02, section 6). Not one call is recorded as "denied" because of it.

**The app is killed.** At the next start the scan becomes `interrupted`. What was saved stays usable.

### Progress (`collect/progress.py`)

| Event | Fields | Screen |
|---|---|---|
| `started` | scan, account, service, region | |
| `round` | number, how many calls, why in words | "Round 2. The role can read 2 buckets, so we look at them" |
| `reply` | about, status, rows, ms | One line in the list |
| `picture` | `things`: id, kind, name, and `of`, all the things on the map that it belongs to. At most 6 servers, 6 roles and 6 buckets, those that lead far first. `seen`: how many of each kind there are, networks and load balancers too. `more`: how many belong on the map and don't fit | The map grows |
| `waiting` | lane, seconds | "AWS asked us to slow down" |
| `settling` | | "Checking everything behind a path once more" |
| `done`, `stopped`, `failed` | analysis id or problem | Go to the result |

Events have a number and stay in memory until the next scan, so a reload of the page continues where it was. Paths are only
shown at the end. Halfway, a path could still be wrong.

## 7. A result that holds together

A scan takes minutes, and AWS changes while we read. AWS offers no "everything as of 10:00". So, before we show anything:

1. **Read IAM twice.** Once at the start, once at the end. If the contents differ, use the second and look again.
2. **Loose ends.** A server names a security group that isn't in the list, a profile names a role we don't have. Wait 5 seconds,
   read that list once more. Still missing: "mentioned, but not found". That is unknown, never "nothing there". The same the other way
   round: when AWS says that a bucket doesn't exist, the list of buckets is read once more. If it is gone there too, what we knew about it goes.
3. **Confirm.** Everything behind a path of the last result is read again from the start, however new it is. At the end, every reply behind
   a path of this result that is older than 10 minutes is read once more. If something changed, look again. At
   most two times, then the result says "things changed while we were reading".

## 8. Taking logins out

`collect/logins.py` knows what a login looks like, `collect/redact.py` knows where to look. Proven with logins planted in 20 shapes and in
every field where people can type. `LiveReader` cleans each reply before anyone else sees it.

**Free text is never saved.** Start scripts, function variables and start commands, stack parameters and outputs, the header values that
CloudFront adds and that a load balancer checks, fixed answers and sign-in settings of a load balancer, new database passwords: a login we don't recognise would
be saved with the rest. What stays:

```json
{ "taken_out": true, "characters": 1840, "fingerprint": "9f…",
  "found": [ { "kind": "aws_key", "line": 12, "hint": "AKIA…WXYZ", "fingerprint": "51…" },
             { "kind": "url_with_password", "line": 14, "name": "DATABASE_URL", "hint": "postgres://admin@db.internal:5432/app", "fingerprint": "c0…" },
             { "kind": "pointer", "line": 16, "hint": "arn:aws:secretsmanager:…:secret:prod/db", "fingerprint": "77…" } ] }
```

- Kinds: `aws_key`, `aws_secret`, `url_with_password`, `password`, `token`, `private_key`, `pointer`.
- Read as base64, zip, mail with several parts, UTF-16 (Windows). At most 1 MB, so a zip bomb does nothing.
- The **fingerprint** is an HMAC with the key in `hash.key`. The same login has the same fingerprint, so "this key belongs to user
  X" can be found without ever saving the key.
- A **pointer** (a link to a secret store) is not a login. It is a useful connection.
- Names of function variables stay, no value does.
- Descriptions, comments, reasons, messages and tags: replaced by "[a login was taken out]" when they hold a login. A rule that needs such
  a tag gets "unknown".
- An event of CloudTrail holds the whole request. Only time, name, program and "from the console" stay.
- Error texts: every login is cut out, and only then the text is shortened. Half a token is not recognised any more.
- A test compares our list of places with AWS's own description of each reply: a new field that AWS calls sensitive makes it fail.
- Everywhere else only things that can't be anything but a login are cut: private keys, known token shapes, passwords in web
  addresses. **Policies are never changed.** A test checks that.
- Logins are in memory for a moment. We can't prevent that, and the README says so.
- `redactor_version` is saved with each scan. When the finder gets better, those calls are read again (`may_reuse` in `store/replies.py`).
- What we can't find: a login without any sign of one, in a name or a tag ("team = hunter2"). Policies keep whatever stands in them.

## 9. What to read first, and last

| Batch | New calls | Adds |
|---|---|---|
| 1 | 50 | Servers, network, load balancers, IAM, buckets, keys, organization limits |
| 2 | 9 | Access keys and last use, secrets, parameters, Systems Manager, endpoints |
| 3 | 8 | Functions, sign-in settings of users |
| 4 | 24 | Databases, tables, disks, snapshots, images, start scripts, access points, web sign-in providers |
| 5 | 23 | Accelerators, CloudFront, API Gateway, Lattice, network firewalls, launch templates, groups, stacks, clusters |
| fix | 3 | Rule IDs for exact commands, who made this (CloudFormation, CloudTrail) |
| optional | 1 | `iam:SimulatePrincipalPolicy`: asks AWS whether the organization blocks a step. Off until you switch it on |

`DescribeInstances` and `DescribeNetworkInterfaces` are always sent with `IncludeManagedResources`, or servers that AWS manages
would be missing.

## 10. Edge cases

| # | Case | What we do |
|---|---|---|
| 1 | Refused call | Closes only the questions that need it. Everything else goes on |
| 2 | A refusal that an organization causes | Say so. Adding a permission won't help |
| 3 | A region that is switched off | "Not visible", never "empty" |
| 4 | A newer AWS field that our boto3 doesn't know | boto3 drops unknown fields silently. Save its version, update every month, and `tools/check_catalogue.py` warns when a new version has new fields in calls we use |
| 5 | Deleted while we read | "Gone" for this scan |
| 6 | Created while we read | Found by "loose ends" |
| 7 | Thousands of buckets | One policy call each, about 5 per second. Public-access switches and owner rules only when a policy could let someone in |
| 8 | IAM reply without a boundary's policy | `GetAccountAuthorizationDetails` can leave out policies that are only used as a boundary. Read them with `GetPolicy` and `GetPolicyVersion` |
| 9 | A policy that isn't valid JSON | "Unknown", with the name of the policy |
| 10 | The scanner's own role shows up in results | Fine. It is an identity like any other |
| 11 | GovCloud, China | Partition comes from the ARN. Links, regions and ARNs use it. Not tested |
| 12 | Company proxy, own certificate | boto3 reads `HTTPS_PROXY` and `AWS_CA_BUNDLE`. `SSLError` gets its own text |
| 13 | Computer sleeps during a scan | Calls time out, are retried once, the rest becomes `timeout`. The next scan fills the holes |
| 14 | Disk full | Stop with a clear text. The database stays usable |

## 11. Done when

- [ ] The live reader against botocore's `Stubber`: every row of the page table and the error table has a test.
- [ ] Step 7: the lab from replay. Round 1 makes the calls of the first list, each once, and every reply is saved.
- [ ] Step 16, when there are rules that ask: 31 calls (1, then 15, 14 and 1), 3 rounds, same paths as with everything read up front.
- [ ] Stop at 50 random moments: always ends within one call, always a usable result.
- [ ] Every planted login is gone from replies, log, results and progress events.
- [ ] The first real scan of the lab by the owner works, and its replies replace the made-up ones in `tests/accounts/lab1/`
      (account number and names changed).
