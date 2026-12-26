# 07. The path engine

Read this before steps 15, 16, 17, 20, 28 and 29 of `../PLAN.md`. Working models: `../reference/engine.py` (the search, 265 lines),
`run_lab.py` (the example below), `twins.py` (44 variants of it), `toy_check.py` (brute force). Names and shapes are in
`00-shapes.md`, doors in 05, the attack steps in 06, fixes in 08. The reasons, with sources: `../research/04-path-model.md`.

## 1. The idea

An attacker starts with almost nothing: "I am on the internet". Every attack step says: if these things are true, you gain one
more thing. We apply the steps again and again until nothing new comes out. Then we look which valuable things the attacker
holds, and walk back to see how they got there. That is the whole engine. It knows nothing about AWS.

The lab is one server with three open ports, one role and three buckets. It has three paths:

| | Path | Status | Level |
|---|---|---|---|
| 1 | internet → server → role → customer records | confirmed, assumes one thing | critical |
| 2 | internet → payment backups | confirmed, assumes nothing | critical |
| 3 | internet → server → role → payment backups | confirmed, assumes one thing | critical |

Path 1, step by step:

| Step | In words | What we ask | Proof |
|---|---|---|---|
| `NET-FOOTHOLD` | Someone on the internet gets into `acme-payments-api-prod` | Can the internet reach it? Yes | Public address 203.0.113.10. The network has an internet gateway, Block Public Access is off, the route table sends replies out, the subnet filter lets them pass, the security group opens tcp 22, 3306 and 8080 to everyone. **Assumed:** a stolen key, a weak login or a flaw in whatever listens there |
| `EC2-ROLE-CREDENTIALS` | The server hands out the credentials of its role | Which role? Is the metadata service on? Yes | The instance profile holds `acme-payments-api-prod-role`. The metadata service is on |
| `S3-READ` | The role reads files in customer records | May the role do `s3:GetObject` there? Yes | The role's policy allows it. No boundary and no bucket policy says no |

What this shows:

- All three steps are **choke points**: take one away and path 1 is gone.
- Path 2 needs no server. Closing the ports doesn't touch it.
- Paths 2 and 3 end at the same bucket but need different fixes. So they are two paths and one **pair** (internet, backups).
- The load balancer is no way in, because no security group lets port 80 through. The screen says so instead of staying silent.
- "Metadata version 2 required" doesn't close path 1. Someone who runs commands on the server can still ask for credentials.

## 2. No fixed number of hops

The first idea was to follow 3 or 4 connections. We don't:

1. **It would miss paths without saying so.** Internet, server, role and bucket are four things already. A role that may switch to
   a second role makes five. A missed path looks exactly like a safe account.
2. **We don't need it to stop.** Each fact is handled once, and an account has only so many servers, roles and buckets.
3. **We don't need it to choose what to read.** A bucket is read because a step asks about it, not because it is "connected".

`max_rounds` = 6 is about reading, not about the length of a path. One round: run the steps on what we have, then make the calls
they asked for. The lab needs 3 rounds, the worst of the 44 variants 4. A long path costs no extra round if its data is there.

When round 6 still asks for something: `complete = False`, the notice "Stopped after 6 rounds of reading. There may be more", and
everything that was asked for but not read becomes an open end. Never "nothing found".

The screen stays calm in another way: certain and short paths first, similar paths folded (section 10).

## 3. Facts, steps, questions

| Fact | The attacker … | |
|---|---|---|
| `outside(E)` | is out there: on the internet, with any AWS account, or in one named outside account | start |
| `holds(X)` | can act as this role or user | on the way |
| `runs_code(I)` | can run commands on this server | on the way |
| `boosted(X)` | has given this identity more rights | on the way |
| `reads(T)`, `writes(T)` | can read or change a bucket, secret, parameter, database, table, disk or image | target |
| `found(K)` | finds a login in a place where logins don't belong | target |
| `admin(A)` | controls the whole account | target |

Every other name in a step is a question about the account. A step looks like this (`knowledge/steps/*.yaml`, file 06):

```yaml
- id: EC2-ROLE-CREDENTIALS
  needs: ["runs_code(I)", "server_role(I, R)", "metadata_on(I)"]
  gives: holds(R)
  say: "{I} hands out the credentials of {R}"
```

- Words with a capital letter are variables. The same letter is the same thing everywhere in one step.
- Needs with nothing left to look up are asked first: "may X start a server at all?" before "which roles may X hand over?". One "no"
  ends the line. The screen shows them in the order of the file.
- `who` is the identity that acts. `assumes` is what AWS can never show. `changes` and `destructive` warn about side effects.
- `Rule.read` refuses a step that gives something none of its needs names. The loader also refuses unknown questions and double
  ids. An id is never renamed and never used again, because the keys contain it.

The engine sees the account only through two calls (06, sections 3 and 4):

```python
# engine/rules.py. The real one is in knowledge/questions/base.py, tests hand in a made-up one
class Look(Protocol):
    def options(self, name: str, args: Open) -> Options: ...    # what could it be about? None in args = open
    def ask(self, name: str, args: Args) -> Answer: ...         # judges exactly one
```

`options` may list too many, never too few, and says what it couldn't read. `ask` is remembered with the exact replies it used. The
model does both in one function. The product splits them, so every answer knows what it rests on.

## 4. The engine, function by function

| Function | Gives |
|---|---|
| `discover(rules, look, start, *, note_blocked=False, master="admin") -> Found` | Every step that is possible, every "no" (`blocked`), and what we couldn't look at (`open_ends`) |
| `rank(steps, start, banned=frozenset()) -> dict[Fact, Best]` | The best proof of every fact: its cost and its last step |
| `route(best, target) -> list[Step]` | That proof as a list, in order. A step used twice is listed once |
| `ways(found, target, *, limit=25, tries=500, keep=...) -> Ways` | Different ways, best first (`shown`), `more` if there may be others, `left_out`: how many `keep` didn't want |
| `others(found, step) -> list[Step]` | The same move with other things |
| `status(steps) -> Status` | confirmed or possible, the gaps, the account-wide gaps, the assumptions |
| `is_path(steps) -> bool` | Not empty, and the last step is not an assumed one |
| `at_most(assumed) -> keep` | For `ways`: leaves out what needs more lucky breaks than that. They don't use up the limit |
| `choke_points(found, target) -> list[Step]` | Steps that every way needs |

**`discover`**

1. The start facts go into a queue. Take one out. Handled before? Skip it.
2. For every step, and every need of it that this fact fits: fill in the variables and satisfy the other needs. Needs that are facts
   are matched with everything found so far. For needs that are questions, `options` lists the candidates and `ask` judges each one.
   What `options` couldn't read becomes an open end.
3. "No" ends this line. With `note_blocked` it is remembered: which step, which question, which answer.
4. "Unknown" goes on, and the gap travels with the step. Exception: a *blind* unknown, where nothing says yes and we only failed to
   look. It ends the line and is an open end.
5. All needs hold: save the step with its gain, the facts used, every answer and every gap. The gain goes into the queue. A step
   that gains something it already needed is dropped.

A step with two facts fires when the second one arrives, whichever that is. So the order of the steps never matters.

**`rank`** is Dijkstra's shortest path, extended to steps that need several things (Knuth 1977). The cost is (gaps, assumptions,
destructive steps, number of steps), compared from left to right. A proof without a gap always beats one with a gap, however long
it is. A proof is only built from facts that were finished earlier, so it can't prove itself.

**`ways`** takes the best route, leaves out one of its steps, ranks again, and so on. Doubles are dropped. What led to a **new** way is
followed first, the cheapest of them before the others. Plain round after round, as planned first, needs a thousand tries for the
eleventh way. It stops at 25 ways or 500 tries, and says so.

**`choke_points`** tries each step of the best route once: is the target still reachable without it? What every way needs is also in
the best way, so those few are enough. Ways that we don't show (two assumptions) count here too. That is the careful side.

### An administrator is followed no further

Whoever controls the account can do everything else too. Listing all of it only hides the point. So the step that gives `admin(A)`
is tried first, and no other step is tried with that identity as the one acting. The lab with an administrator role gave 7 paths for
one problem. Now it gives 2: one to the account, one to the public bucket.

- The step that gives `admin` may need only one fact. Else it would depend on the order of things who counts as an administrator.
- Only when it is certain, or when only account-wide gaps are left. If "administrator" is just possible, we go on. Otherwise a gap
  would hide proven paths.
- `is_admin` asks about made-up things (04), so "administrator, but a boundary keeps it to S3" and "everything except IAM" are not
  administrators. Both keep their 4 separate paths.
- `Path.also` names up to 10 important things the person loses with it.

### Two rules that are easy to get wrong

The first version of the model had both wrong. Writing this plan found it. `checks/order_check.py` guards them now: the old engine fails it,
the new one doesn't. Take that check over in step 15 (`engine/test_order.py`, `engine/test_more.py`).

**1. One move, several ways to do it.** A role may change the code of functions F1 and F2, and both carry role R. If a step is known
only by (step, gain, facts used), the engine keeps the one it met first. If F1 is uncertain and F2 certain, the path wrongly
says "possible", and F2 is never named. 12 of the 55 steps have such a thing in the middle (functions, groups, stacks, copies). So:

- `Step.key()` = step and all its variables. Both are kept.
- `Step.move()` = step, gain, facts used. `rank` takes the cheapest of a move. `ways` and `choke_points` leave out whole moves.
- The others appear as extra checks under the step: "The same works with F2". A fix has to close all of them (the trial shows it).

**2. The same order every time.** Python shuffles sets of text at each start. Facts live in a dict, and steps are sorted by id and
variables before ranking. At equal cost the step ids decide, then the real IDs. Same input, same bytes.

## 5. What holds it shut

A safe server is only useful news if we can say why it is safe. Two sources:

- **Doors.** The network part names the gate that says no (05). It goes into `DoorView.shut_by`.
- **Steps.** `discover(note_blocked=True)` keeps every "no". The product then also asks the needs after it, to count the "no"s.

Exactly one "no" means one change away: "Only the missing route to the internet keeps people out". With more: "Two things keep
people out: no public address, and no open port". Doors always show this. Steps show it on the server's page under "What else we
checked", at most 10, important things first.

## 6. What counts as a path

1. It ends in a target: `reads`, `writes`, `found` or `admin`.
2. Its last step is proven, not assumed. An open door alone is a finding.
3. It holds at most `assumed_steps` (1) assumptions. Count them on the finished list, not from the cost: a shared step counts twice
   in the cost. Ways with more are one line: "2 more ways would need two lucky breaks. Not shown."
4. The attacker didn't have the target at the start.
5. A `found` login that leads further is a stop on the way. It is a path of its own only if nothing follows.
6. Reading a bucket that the person marked as a website is not a path.

## 7. Certain or not

| Word | When | On the screen |
|---|---|---|
| confirmed | Every check was read and passes | "Confirmed. Assumes someone finds a way to log in" |
| possible | Something says yes, and at least one check couldn't be settled | "Possible. We couldn't read the boundary of this role", with what would settle it |
| open end | Nothing says yes, we only couldn't look | Not a path. One line, with the permission that is missing |
| no | A check says no | No path. Section 5 says why |

**Account-wide gaps** (organization limits) don't make a path "possible". Otherwise every path in every member account would be, and
the word would mean nothing. One notice on top says it once.

**Old facts.** Each proof has a time. If a reply is from an earlier scan because AWS refused to repeat it today (02, section 6):

- a "yes" from it becomes a gap: the path is possible, "last read on 23 December, today's check was refused"
- a "no" from it becomes a blind unknown: an open end. We don't call something shut because of old data

Both happen in one place, in `Look.ask`, never inside a question.

## 8. Starts, targets, and what matters

| Setting | Start | Default |
|---|---|---|
| `start_internet` | Anybody on the internet | on |
| `start_anyone` | Anybody with an AWS account | on |
| `start_outsiders` | Each outside account a policy names, except `own_accounts` | on |
| `start_leaked_keys` | Switches the step `KEY-LEAK` on | off |

A named outsider is also on the internet and has an AWS account. So there is one search with internet and anyone together, then one
per outsider on top, from which we keep only the ways that use that outsider. A path's `start` is the most specific one it uses.

**What matters** (`importance(thing, tags, marks, words) -> (level, reason)`), the first line that fits wins:

| | Source | High when |
|---|---|---|
| 1 | The person's mark | `important`. The mark `not_important` makes it low |
| 2 | Tags | environment is prod, production or live; classification is sensitive, confidential, restricted, pii or pci |
| 3 | Name | One whole piece is in `important_words` |
| 4 | Kind | Account: high. Secret, encrypted parameter, database, table, bucket, disk, login: medium. The rest: low |

Names are split at `- _ . /` and at capital letters, and a final "s" is ignored. So "acme-payments-api-prod" matches "payment" and
"prod", and "product-images" doesn't match "prod". Tags and names can only raise the level. Only the person can lower it: a wrong
guess upward costs a look, a wrong guess downward hides something. Lists live in `knowledge/targets.yaml`.

Other marks: `accepted` moves a path or finding to "Accepted by you" and out of the counts. If its evidence changes, it comes back
with "You accepted this on …, since then … changed". `website` means "public on purpose". `audit_log` means that *changing* this bucket
counts as high, because someone could hide their traces. `i_fixed_it` asks the next scan for a clear answer (section 14).

## 9. Keys (`engine/keys.py`)

First 16 characters of a SHA-256 over plain text, one line per step:

| Key | Text |
|---|---|
| `pair_key` | start, name of the gained fact, stable ID of the target. Reading and writing a bucket are two pairs |
| `path_key` | per step: id, stable IDs of the facts used and gained. F1 or F2 in the middle doesn't change it |
| `variant_key` | per step: id, real IDs of all variables |

Ports, addresses and doors are not in any key. They are evidence. So three open ports are one path, and closing one of them is
"changed", not "one gone, one new".

## 10. Level, order, groups

| Likelihood | When |
|---|---|
| very high | Nothing to break: no assumption, and the start is the internet or anyone. A public bucket, a role anyone may take |
| high | The assumed step uses a port for logins, admin tools or databases that is open to the whole internet. Or a named outside account gets in without any limit |
| moderate | The assumed step uses another open port, such as a website. Or a leaked key |
| low | Only some outside addresses can reach the door |

| Likelihood | Matters: high | medium | low |
|---|---|---|---|
| very high | critical | critical | high |
| high | critical | high | medium |
| moderate | high | medium | low |
| low | medium | low | low |

The table is AWS Security Hub's. It says "informational" in the last corner, we say low. `admin` always counts as high. "Possible"
never lowers a level, the word stands next to it. `reasons` always names both halves: "Port 22 is open to the whole internet", "The
name says prod". No points, no decimals.

**Order:** level, confirmed first, fewer assumptions, the path whose best fix closes most, fewer steps, title, `path_key`.

**Groups** (`engine/group.py`, worked out from the paths and sent as `group` in the short list of the API, not saved):

- Same `path_key`: one row, "on 3 servers of the group acme-web".
- Same start and same steps except the last thing: one row, "Through the server to 12 buckets". Open it to see all, important first.

## 11. Findings that are not paths (`knowledge/findings.py`)

One small function per kind. It gets the `Look` and what the finished paths say already. It isn't in `engine/`, as first planned: it
has to know what a port and a bucket are, and the engine doesn't.
If a path already tells the same thing about the same resource, there is no finding.

| Kind | When | Level | From step |
|---|---|---|---|
| `open-door` | The whole internet reaches a port, and no path goes through it. 80 and 443 are only listed as doors | medium for logins, admin tools, databases. Others low | 17 |
| `metadata-v1` | The server still accepts version 1 requests | low. Medium if reachable and it has a role | 17 |
| `stopped-but-open` | A stopped server would be open after a start | low. Medium if something is behind it | 17 |
| `unused-open-group` | A security group is open to everyone and attached to nothing | low | 17 |
| `policy-points-nowhere` | A policy still names a deleted role or user | low | 17 |
| `aws-says-otherwise` | AWS's own "public" flag differs from our answer | low. A check on ourselves | 17 |
| `old-key` | An active access key older than 90 days | low. Medium for an administrator | 22 |
| `root-key` | The root user has an access key | critical | 23 |
| `root-no-second-factor` | The root user has no second factor | high | 23 |
| `no-second-factor` | A user with a console password has none | medium. High for an administrator | 23 |
| `open-role` | Someone outside may take a role that reaches nothing | medium | 24 |
| `no-versions`, `no-logs` | A bucket that matters keeps no old versions or no access log | low | 24 |
| `open-database` | The internet reaches a database, and we know no login | high | 25 |
| `database-public-switch` | "Publicly accessible" is on, the network blocks it | low | 25 |
| `load-balancer-to-database` | A load balancer passes traffic to a database port | high from the internet, else low | 25 |
| `login-in-settings` | A login in a start script, function or stack, and nobody outside gets there | high for an active AWS key or a private key, else medium | 25 |
| `not-encrypted` | A disk, copy or database without encryption | low | 25 |
| `next-server-exposed` | The launch template is more open than the servers that run now | medium | 26 |

Not findings: missing tags, cost, traffic going out, a default group that names itself, a website on 80 or 443.
The key is made from kind and stable ID. `likelihood` and `impact` stay empty, `reasons` explains the level.

## 12. The server's state

Two questions make four results. A fifth is for "we aren't sure".

| | Something behind it | Nothing behind it |
|---|---|---|
| **There is a way in** | `path`, or `possible` if none is confirmed | `open` |
| **No way in** | `closed` | `quiet` |

| State | Title | Example |
|---|---|---|
| `path` | "Two ways to your data". Or "to your whole account", "to a login" | "Open to the internet on three ports. Its role reads customer records and payment backups." |
| `possible` | "One way, if we're missing something" | "The way in is open. We couldn't read the key policy that protects the secret behind it." |
| `open` | "Open, nothing behind it" | "Open to the internet on port 443. It has no role." From step 25 also "and holds no logins": before that nobody looked |
| `closed` | "Shut, with data behind it", "Shut, with admin rights behind it" | "Its role reads the sales database. Only the missing route to the internet keeps people out." |
| `quiet` | "Nothing found" | "No way in, and its role reaches one queue." |

- The first sentence is the way in, the second what is behind it. At most two names, then "and 3 more".
- Only ways through this server are counted. The lab's public bucket is listed under "Also found, not through a server".
- **An open end changes the title.** "Nothing behind it" and "Nothing found" are only allowed if no open end belongs to this server.
  Otherwise: "Open. We couldn't see everything behind it", "Nothing found so far".
- A stopped server is `closed`: "Stopped since March. Starting it again would open a way to the whole account."
- Accepted paths don't count for the state. One line says how many there are.

**What to scan next** (`next`), the first that fits:

1. A refused permission that blocks a question about this server: "Allow `kms:GetKeyPolicy` and scan again. It settles the possible
   path."
2. From step 28, when a scan can start there: a service its role names that we can scan and haven't: "Scan S3 to see who else gets to these
   buckets."
3. A region that a policy names and we haven't read.
4. A service we don't cover: "Its role reaches one queue. CloudSentinel doesn't read SQS yet."
5. "Nothing more to look at from here."

## 13. From replies to a result (`analyse.py`)

```python
@dataclass(frozen=True)
class Analysis: result: Result | None; wanted: frozenset[Ask]; behind_paths: frozenset[Ask]

def analyse(known, *, account, region, service, scan_id, settings, marks, now, steps, final: bool) -> Analysis
```

No AWS, no database, no clock. The same input gives the same bytes.

1. **Picture** from `known` (02), and the `Look` on top of it (06).
2. **Starts** (section 8).
3. **Look from outside:** `discover` with those starts, `note_blocked=True`.
4. **Look from each server:** `discover` again, starting with `runs_code(server)`. This tells what is behind a server nobody can
   reach, and makes the scan read it. Without this, a shut server would always look empty.
5. **Ways** to every target, filtered by section 6.
6. `final=False` stops here and returns what the steps still want to read, and the replies behind the paths.
7. **Paths:** facts become things, answers become checks with proof, reply and time. Status, importance, level, keys, title.
8. **Findings, server views, open ends, notices.** Open ends with the same cause become one line.
9. **Fixes** and their trials (08, from step 19).
10. **Order, coverage, versions.**

| Title of a path | When |
|---|---|
| "Through the server to customer records" | A server is on the way. With several servers: its name |
| "Straight to the payment backups" | One step from outside |
| "Through the role acme-deploy to the whole account" | No server, first a role or user |

`through_server` is the first server on the way. A server further along lists the path on its page too.

### Checking everything behind a path once more

`scan.py` does this after the last round, with `final=False`:

1. Take every reply in `behind_paths` that is older than `confirm_after_minutes`, and read it again.
2. Contents the same: done, only the time is newer. Different: look again, including new rounds if the steps want more.
3. At most two times. Still changing? Notice: "Things changed while we were reading".
4. Then `final=True`, once.

**After a fix.** Someone scans at 10:00, closes the port at 10:03 and scans again at 10:05. A normal scan reads everything again anyway. But
two kinds of scan use newer facts as they are: one that finishes a scan that was cut off, and one with `max_age_minutes` above 0. There the
path would still be shown. So everything behind a path of the *last* result is read again in every scan, whatever its age. `fresh_after`
gives the start of this scan for those asks.

## 14. Comparing two scans (`engine/compare.py`, step 20)

A path can appear because the account changed, because we can see more, or because our steps got better. We always say which.

```python
def compare(new: Result, old: Result | None, again: Result | None, seen_before: Set[str], look: Look) -> Comparison
```

`old` is the last result of the same account and region, whatever service it started from. `again` is the old replies looked at with
today's steps, settings and marks. If none of those changed, `again` is `old`.

| In `old` | In `again` | In `new` | We say |
|---|---|---|---|
| no old result | | yes | `first` |
| yes | yes | yes | `same`. Other evidence: `changed`, and what |
| yes | no | yes | `changed` |
| no | yes | yes | `rule_change`: "It was there before. We didn't know this step yet" |
| no | no | yes | A reply it rests on had no contents last time: `newly_visible`. Else, seen in an older result: `came_back`. Else `new` |
| yes | no | no | Gone, "our rules changed" |
| yes | yes | no | A reply it rested on wasn't read this time, or the scan stopped early: **not checked again, stays open**. Else gone, with the reason |
| no | yes | no | Nothing. It was never shown |

- **Same evidence** means the same questions, answers and proof texts, compared between `again` and `new`. Whole replies are not
  compared: one new server in a list would mark every path as changed. For servers of a group, whose IDs and addresses change with
  every replacement, only questions, answers and ports count.
- **The reason:** walk along the old path and `ask` each check again today. The first "no" is the reason, with its proof.
  `GonePath{path_key, title, why: "changed" | "rule_change", say, proofs}`.
- We say "Closed since 23 December. Port 22 is no longer open." Never "fixed by you", we don't know who did it. With the mark
  `i_fixed_it`: "Confirmed closed", or "Still open. This is what we still see: …".
- A path that rests on an old reply is in `not_checked` too, as "possible" (section 7).
- Findings use the same table with their own key.

## 15. S3 and IAM as a start (steps 28 and 29)

Same steps, same search, same paths. Only the first list and the view differ. Scanning S3 after EC2 uses what is saved, so both
pages always agree.

| | EC2 | S3 (28) | IAM (29) |
|---|---|---|---|
| First list | Servers and network | All buckets, their policies, public access switches | All identities and policies, keys and when they were used |
| Extra look | From each server | None: the same paths, sorted by target | From each role and user, `holds(X)`, as if someone took it over |
| The page asks | Can someone get in, and what is behind it? | Who can get to this bucket? | Who can become this, and what does it reach? |
| `path`, `possible` | A way through it | A way that ends here | A way through it |
| `open` | Open, nothing behind | Public, but marked as a website or not important | Someone outside can take it, it reaches nothing |
| `closed` | Shut, data behind it | One switch keeps a public policy shut | Nobody outside gets it, but it reaches things that matter |
| `quiet` | Neither | Private | Neither |

- `Result` gets two lists with an empty default, so old results still open: `buckets: list[BucketView]` and
  `identities: list[IdentityView]`. Both have `thing, state, title, say, paths, findings, next`. A bucket adds `who: list[Behind]`,
  an identity adds `ways_in: list[Check]` and `reaches: list[Behind]`.
- Everybody *inside* the account who can read a bucket is worked out when its page is opened. For all buckets and all identities at
  once it would be hundreds of thousands of questions.
- The IAM page has the switch "What if an access key leaks?" (`start_leaked_keys`).
- Buckets from every region are in the list. The chosen region only decides which servers are looked at.

## 16. Limits and speed

| Limit | When it is hit |
|---|---|
| 6 rounds of reading | Notice, open ends, `complete = False` |
| 25 ways or 500 tries per target | "25 ways shown, there are more" |

No limit ever turns into "no path". Whether a target is reachable is decided before any limit on what we show.

Facts are found by name through an index. Answers are remembered. Only identities the attacker can hold are asked about. Measured
with the model: the lab in 0.1 seconds, 2,048 toy accounts in 0.1 to 0.4 seconds. Step 17 tried a
made-up account with 1,000 servers, 1,500 roles and 300 buckets (`many`, see 12): over two minutes at first, now 3.7 seconds for one look and 4.5
for the finished result. Nearly every pair of role and bucket is a plain no, so that no has a short way now (`_Asked.nothing_could_allow`).
It may only be used if the role's own policies were all read and the bucket has no policy. `tests/knowledge/test_shortcut.py` compares both ways.
Servers that are equal need not be handled as one.

## 17. Edge cases

| Case | What happens |
|---|---|
| Roles A and B trust each other | Each is handled once, the search ends |
| Two steps give the same fact | Two ways, the better one first |
| A step needs two facts | Fires when the second arrives, in any order |
| Two servers share a role | One path per server, folded. Both must be closed |
| A server is replaced by its group | Same `path_key`, new `variant_key` |
| Administrator at the first step | One path to the account, not one per bucket |
| Public bucket, no server at all | A path, `through_server` is empty |
| Stopped server | Judged as if it ran. State `closed`, "stopped" is what holds it shut |
| One check unknown, another a sure no | No path. The no wins |
| Two assumptions | Counted in one line, not shown |
| Bucket deleted and made again under the same name | Same key, `changed` |
| Role deleted and made again under the same name | Policies that name the old one don't fit any more (04) |
| A step deletes or changes something | Marked in the step, ranked after a gentle one |
| Organization limits unreadable | Paths stay confirmed, one notice |
| A mark says important, a tag says dev | The mark wins |
| A role marked "not important" leads to an important bucket | The target decides, not the stops |
| Server without a role, with a login in its start script | From step 25: the login is a target of its own |
| No servers in this region | "No servers in us-east-1", which regions have some, and paths that need no server |
| Every call refused | No states at all, only what is missing. Never "nothing found" |

## 18. Tests

| File | What |
|---|---|
| `tests/engine/test_toy.py` | A tiny account with 11 switches, 2,048 settings, against a second program that simply plays the attacker. 316 have a real path. 0 false, 0 missed |
| `tests/engine/test_order.py` | Steps, starts and candidates shuffled: same result. Two functions, one certain: confirmed, in both orders |
| `tests/engine/test_more.py` | Hypothesis: one more start never removes a step. A "no" that becomes "yes" never loses a target, unless the account itself is reached |
| `tests/lab/test_variants.py` | The 44 variants with their expected numbers |
| `tests/lab/test_refused.py` | Each of the 33 calls refused once. Never a certain path that rests on it. Every lost path leaves a possible path or an open end that names the permission |
| `tests/lab/test_same_bytes.py` | Twice, and in a new process with another hash seed |
| `tests/engine/test_severity.py`, `test_compare.py`, `tests/knowledge/test_findings.py` | Every cell, every row, and for each finding one near miss |
| `tests/lab/test_states.py` | One small account per state, exact title and sentences |

Accuracy is counted per pair (start, target): false alarms, silent misses, and how often we said "possible". A silent miss is the
worst of the three.

## 19. Build steps

**Step 15, the engine.** `rules.py`, `discover.py`, `rank.py`, `ways.py`, `status.py`, `choke.py`. No AWS words anywhere.

- [x] The toy test: 316 found, 0 false, 0 missed
- [x] Same result with everything shuffled, 100 times
- [x] Two functions with one role: the certain one wins, the other is named
- [x] `choke_points` agrees with leaving out every step, on random small accounts
- [x] `ways` with a limit of 2 on a target with 3 ways says there are more
- [x] `engine` imports only `answers`

**Step 16, the account picture, questions, batch 1.** `account/*` for servers, identities, buckets and keys, `knowledge/loader.py`,
`questions/`, four attack steps, `analyse.py` points 1 to 7.

- [x] The lab gives the three paths of section 1, each proof with its reply
- [x] 41 of the 44 variants have their final numbers. The other three wait for later steps: administrator (4 now, 2 from step 22),
      "may start servers" and "may give itself rights" (3 now, 4 from step 23)
- [x] Each of the 38 calls refused once: nothing lost in silence
- [x] Starting with nothing but "who am I": done after 3 rounds, same result as with everything read up front
- [ ] The owner's own saved scan gives paths the owner agrees with. Only the owner starts scans

**Step 17, results.** `keys.py`, `severity.py`, `group.py`, `result.py`, `onward.py`, `knowledge/findings.py`, `targets.yaml`, `report/`, `outcome.py`,
`store/results.py`, `marks.py`, the API calls marked 17.

- [x] Every cell of the level table. The lab: three times critical
- [x] All five states with their exact sentences. No "nothing" while an open end belongs to the server
- [x] The six findings of step 17, each with a near miss
- [x] Marks: important, not important, website, accepted, and accepted with changed evidence
- [x] Same bytes twice, and after a restart. Saved and loaded gives the same
- [x] The time for 1,000 made-up servers is written down in `../NOTES.md`

**Step 20, comparing.** `compare.py`, the second look at old replies.

- [ ] Every row of the table in section 14
- [ ] A refused call never makes a path "gone"
- [ ] A new version of a step never makes a path "new"
- [ ] A port closed two minutes after the last scan is noticed by the next one
- [ ] A replaced server of a group is "same"

**Step 28, S3 as a start.**

- [ ] The same account scanned from EC2 and from S3 gives the same paths and keys
- [ ] Five bucket states. A public policy behind the public access switch is `closed`
- [ ] Old results still open

**Step 29, IAM as a start.**

- [ ] For each identity: who can become it, what it reaches
- [ ] The leaked-key switch adds paths and changes no other
- [ ] An administrator shows one line, not every resource
