# 00. Names and shapes that every part shares

If another file of the plan disagrees with this one, this one is right.

## 1. Words

| Word | Meaning |
|---|---|
| Ask, reply | One AWS call, and what came back (02) |
| Answer | denied, unknown, allowed (04) |
| Picture | Everything we know about one account at one moment (02) |
| Door | One way in to a server: an address, a load balancer, an accelerator … (05) |
| Fact | Something the attacker has: `holds(role)`, `runs_code(server)`, `reads(bucket)` (07) |
| Attack step | A rule: if these things are true, the attacker gains this fact (06) |
| Question | Something a step asks about the account: `reaches`, `can`, `metadata_on` (06) |
| Path | Steps from a start to a target, with at least one proven gain after the last assumption (07) |
| Finding | Worth fixing, but not a path: an open door with nothing behind it (07) |
| Open end | A place where we lost the trail because something couldn't be read (07) |
| Fix, trial | A change that takes a step away, and trying it on a copy of the saved data (08) |

## 2. Things

```python
class Kind(StrEnum):
    INTERNET; ANYONE; OUTSIDER                                         # where an attacker starts
    SERVER; ROLE; USER; USER_GROUP; POLICY; ACCESS_KEY; LOGIN; ACCOUNT
    BUCKET; SECRET; PARAMETER; DATABASE; TABLE; DISK; SNAPSHOT; IMAGE; KEY
    FUNCTION; TEMPLATE; SERVER_GROUP; STACK; CLUSTER; SERVICE          # SERVER_GROUP: Auto Scaling group. SERVICE: one of AWS's own
    SECURITY_GROUP; NETWORK; LOAD_BALANCER                             # never on a path, only in fixes and findings

class Thing: id: str; kind: Kind; name: str; account: str; region: str | None; stable_id: str
```

`id` is the ARN where AWS has one. `stable_id` survives a replacement: for a server in an Auto Scaling group it is the group, else
the launch template, else the server itself.

## 3. The result

One analysis gives one `Result`. The database, the API, the screens, the export and the tests all use this shape. Defined once, in
`engine/result.py`, as pydantic models. The frontend's types are generated from it.

```python
class Result:
    schema_version: int = 1              # not "schema": pydantic uses that name itself
    account: str; region: str; service: str; scan_id: str; as_of: datetime
    complete: bool                       # False: stopped early, sign-in ended, or the round limit was hit
    notices: list[Notice]                # lines above everything: organization limits, stopped early, old facts, region off
    servers: list[ServerView]; paths: list[Path]; findings: list[Finding]; open_ends: list[OpenEnd]
    buckets: list[BucketView] = []; identities: list[IdentityView] = []      # steps 28 and 29. Older results still open
    fixes: list[Fix]; comparison: Comparison | None; coverage: Coverage; versions: Versions      # fixes: step 19, comparison: step 20
    marks: list[MarkView]                # what the person told us, also about things that are gone

class Path:
    variant_key: str; path_key: str; pair_key: str
    title: str                           # "Through the server to customer records"
    start: Thing; target: Thing
    status: Literal["confirmed", "possible"]
    severity: Severity                   # level, likelihood, impact, reasons
    steps: list[Step]
    assumptions: list[str]               # AWS can never show these
    unknowns: list[Missing]              # we couldn't read these
    also: list[Thing]                    # what else this gives, for an administrator
    through_server: str | None           # None = "Also found, not through a server"
    fixes: list[str]                     # ids, best first
    oldest_fact: datetime | None; change: Change
    accepted: Accepted | None            # the person said yes to it

class Step:
    rule: str; say: str; source: Thing; target: Thing; gives: str
    things: dict[str, Thing]             # every variable of the rule, filled in: {"I": server, "R": role}
    checks: list[Check]; assumes: str | None; changes: bool; destructive: bool; learn_more: list[str]
class Check: question: str; say: str; answer: Literal["allowed", "unknown", "denied"]; proofs: list[Proof]; missing: list[Missing]
class Proof: text: str; ask: str; pointer: str; reply_id: int | None; read_at: datetime | None
class Missing: what: str; cause: str; scope: Literal["step", "account"]; settle_by: str
class Severity: level: Literal["critical", "high", "medium", "low"]; likelihood: str; impact: str; reasons: list[str]

class ServerView:
    thing: Thing; state: Literal["path", "possible", "open", "closed", "quiet"]; title: str; say: str
    running: bool; doors: list[DoorView]; role: Thing | None; behind: list[Behind]; paths: list[str]; findings: list[str]; next: str
class DoorView: kind: str; address: str; ports: list[PortView]; maybe: list[PortView]; answer: str; shut_by: str | None; checks: list[Check]
class PortView: ports: str; sources: str                      # "22", "everyone". One per stretch of ports, because each can have other sources
class Behind: thing: Thing; how: str; important: bool
class BucketView: thing: Thing; state: ...; title: str; say: str; who: list[Behind]; paths: list[str]; findings: list[str]; next: str
class IdentityView: thing: Thing; state: ...; title: str; say: str; ways_in: list[Check]; reaches: list[Behind]; paths: list[str]; findings: list[str]; next: str
class Finding: key: str; kind: str; thing: Thing; title: str; say: str; severity: Severity; checks: list[Check]; fixes: list[str]; change: Change; accepted: Accepted | None
class Accepted: on: datetime; note: str; holds: bool; say: str      # holds: the evidence is still the same. Else `say` tells what changed
class MarkView: subject: str; kind: MarkKind; name: str; note: str; created_at: datetime
class OpenEnd: where: str; cause: str; permission: str | None
class Notice: kind: str; text: str; settle_by: str
class Coverage: calls: list[CallLine]; not_read: list[Gap]; missing_permissions: list[str]      # since step 17 also regions_not_looked, services_not_covered: list[str]
class CallLine: group: str; say: str; answered: int; missed: int      # missed: refused, no answer, or only half of one
class Gap: what: str; refused: bool; count: int; cause: str; permission: str | None      # what, how many of them, why, how to fix it. Since step 17 also `means: str`, what it does to the result
Change = Literal["first", "new", "same", "changed", "came_back", "newly_visible", "rule_change"]        # gone paths are in Comparison
class Comparison: before: str | None; new: list[str]; gone: list[GonePath]; changed: list[str]; not_checked: list[str]
class GonePath: path_key: str; title: str; why: Literal["changed", "rule_change"]; say: str; proofs: list[Proof]
```

| Key | Made from | Used for |
|---|---|---|
| `pair_key` | start, what is gained (read, write, control), target | "Is this data reachable at all?" Accuracy is counted here |
| `path_key` | rule names and stable IDs, in order | The same path in the next scan |
| `variant_key` | rule names and real IDs, in order | One exact way, now |

No key contains a time, a text or a severity.

## 4. Fix

```python
class Fix:
    id: str; template: str; title: str; note: str
    kind: Literal["stops it now", "fixes the cause", "lowers the risk"]
    thing: Thing; params: dict[str, str]
    closes: list[str]; leaves: list[str]; opens: list[str]        # variant_keys, or keys of findings. From the trial
    also_changes: list[str]                                       # what else uses the same setting
    commands: Commands | None                                     # look, fix, undo, confirm
    terraform: str | None; links: list[Link]; ticket: str
    managed_by: ManagedBy; use_seen: str
class Trial:
    fixes: list[str]; closed: list[str]; left: list[str]; opened: list[str]; servers: list[ServerView]
    stops: dict[str, int]                                         # closed way (variant_key) -> its first step that no longer works, counted from 0
```

`Commands`, `Link` and `ManagedBy` are described in 08, section 2.

## 5. Settings

| Name | Default | Meaning |
|---|---|---|
| `max_rounds` | 6 | Safety stop, not a search depth |
| `max_age_minutes` | 0 | 0: every scan reads again whatever it needs. Higher: facts of other services younger than this are used as they are, and the result says so (02, section 6) |
| `confirm_after_minutes` | 10 | Facts behind a path that are older than this are read once more before it is shown |
| `workers` | 8 | Calls side by side |
| `max_rows` | 200,000 | Per call |
| `assumed_steps` | 1 | How many assumptions one path may hold |
| `start_internet`, `start_anyone`, `start_outsiders` | on | Where attackers start |
| `start_leaked_keys` | off | "What if an access key leaks?" |
| `other_regions` | `named` | Only regions that a policy names. `all` reads every region that is switched on |
| `organization_check` | off | Ask AWS's simulator about organization limits |
| `own_accounts`, `own_addresses` | empty | Yours, so not "outside" |
| `important_words` | prod, production, live, payment, api, db, auth, customer, critical, pci, pii | Hints that something matters |
| `ai_text`, `ai_model` | off, `claude-opus-5-6` | AI text. Off until the person switches it on, because it sends facts to Claude |
| `ai_real_names` | off | Send real names to Claude too. Off: stand-ins like `server-1` |
| `keep_scans` | 30 | Per account and region |

## 6. API

`{account}` is the full ID, `aws:111122223333`. A server's `{id}` is its instance ID. Everything needs the session cookie except
the first line. Requests, replies and errors in full: `10-api.md`.

| Call | Gives | Step |
|---|---|---|
| `POST /api/session` | Swaps the one-time code for a cookie | 8 |
| `GET /api/profiles` | Sign-ins that the AWS CLI knows | 8 |
| `POST /api/check` `{profile, region}` | Who am I, which regions, or a problem with its next step | 8 |
| `POST /api/scans` `{profile, service, region}` | Starts a scan | 8 |
| `GET /api/scans?account=`, `GET /api/scans/{id}` | Past scans, one scan | 8 |
| `GET /api/scans/{id}/events` | Live progress | 8 |
| `POST /api/scans/{id}/stop` | Stops it | 8 |
| `GET /api/accounts` | Accounts that were scanned | 9 |
| `GET /api/accounts/{account}/coverage?region=` | What we read | 9 |
| `GET /api/accounts/{account}/result?region=&as_of=` | Servers, paths in short, findings, notices, comparison | 17 |
| `GET /api/accounts/{account}/servers/{id}` | One server with its paths and fixes | 17 |
| `GET /api/accounts/{account}/paths/{path_key}` | One path with all proof | 17 |
| `GET /api/replies/{id}?pointer=` | The piece of a saved reply behind a proof | 17 |
| `PUT`, `DELETE /api/accounts/{account}/marks` | Important, accepted, "I fixed it" | 17 |
| `GET /api/accounts/{account}/export?format=json\|md` | A file | 17 |
| `POST /api/accounts/{account}/try` `{region, fixes}` | A trial | 19 |
| `POST /api/accounts/{account}/paths/{path_key}/explain` `{write}` | The standard text, or AI text. Only `write: true` ever asks Claude | 21 |
| `GET`, `PUT /api/settings` | Settings | 21 |
| `DELETE /api/accounts/{account}` `{confirm}` | Forget this account | 21 |

## 7. Build steps

| Part | Steps |
|---|---|
| **A. A base that runs** | 1 clean workspace. 2 three answers, address sets, shared names. 3 storage |
| **B. First real scan** | 4 call catalogue and sign-in. 5 reader. 6 taking logins out. 7 scan job. 8 local API. 9 web base with Start, Scan and "What we read" |
| **C. First real path** | 10, 11, 12 permissions. 13 direct doors. 14 load balancers and "inside". 15 path engine. 16 account picture, questions, batch 1. 17 results. 18 server pages |
| **D. Fix, compare, explain** | 19 fixes. 20 comparing scans. 21 AI text and settings |
| **E. More attack steps** | 22 batch 2. 23 batch 3. 24 batch 4a outsiders and buckets. 25 batch 4b databases, disks, images, logins. 26 batch 5 more doors, templates, stacks. 27 batch 6 any service |
| **F. More starts, tidy up** | 28 S3 as a start. 29 IAM as a start. 30 delete the old app. 31 ready for others |
