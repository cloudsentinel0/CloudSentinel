# 12. Tests and edge cases

Read this before steps 1, 7 and 18 of `../PLAN.md`, and at the end of every step. Working models: `../reference/checks/`,
`../reference/twins.py`, `../reference/toy_check.py`. How accuracy is counted, with sources: `../research/04-path-model.md`,
section 7. Names and shapes: `00-shapes.md`.

## 1. The idea

Accuracy comes first. So the tests hunt two mistakes above all others:

1. **Silent miss.** There is a real path, and we neither show it nor say that we couldn't look. The worst mistake, because
   nobody goes looking for it.
2. **False "confirmed".** We say it is proven, and it isn't. After two of those nobody believes the third.

"We couldn't read this" is a fair answer. Saying nothing isn't.

| We say | In truth a path | In truth no path | Nobody can tell from this data |
|---|---|---|---|
| Confirmed | right | **false confirmed** | false confirmed too |
| Possible | right, not settled yet | needless doubt | right |
| No path, but an open end or a notice names the place | announced gap | fine | right |
| Nothing at all | **silent miss** | right | silent miss too |

Four rules for everything below:

- No test talks to AWS, to Claude or to any other computer. A lock makes sure of it (section 3).
- What is true in a test account is written down by hand, from its setup, **before** the tool runs on it. Otherwise the tool
  only agrees with itself.
- A step isn't done while a rule that we break on purpose goes unnoticed (section 7).
- A bug first becomes a test that fails. Then it is fixed.

## 2. The layers

| | Layer | What it proves | What it can't prove |
|---|---|---|---|
| 1 | Single cases: 139 for permissions, 124 for the network (93 tried with the model, 31 new ones in `../research/network-cases-new.json`) | Each rule does what we read in AWS's pages | That we read them right, or that the page is right |
| 2 | Made-up input (Hypothesis), and 20,000 random requests next to the model | Nothing odd crashes it or turns an answer round. Product and model agree | A mistake that is in both |
| 3 | 2,048 toy accounts against brute force, 316 with a path. 2,000 small ones with everything shuffled | The search finds every path, invents none, and order never matters | Anything about AWS's own rules |
| 4 | Saved accounts from reply to result, and 44 variants with one change each | The parts fit together, the numbers are right | Setups that nobody built |
| 5 | The same accounts with each call refused once | Missing data never hides a path and never proves one | |
| 6 | Rules broken on purpose | The layers above would notice | Mistakes that nobody thought of making |
| 7 | The reader against botocore's `Stubber` | Pages, errors, stopping | That AWS sends exactly these errors |
| 8 | The local API and the screens (Vitest, Testing Library, Playwright with axe, all tried: `../research/07-frontend.md`, section 7) | The door is shut. The screen says what the result says | That a person understands it. The owner looks at every new screen |
| 9 | AI text against a fake Claude | Invented or missing things never reach the screen | How good the text reads. That is the test set in 09, section 11 |
| 10 | The lab in a real AWS account | AWS behaves the way we think | More than one small account on one day |

**Only layer 10 can show that we are right about AWS.** All the others show that the code does what we believe. That is why
the owner's scans in section 10 are part of the plan and not an extra.

## 3. The folder

The number in brackets is the build step.

```text
tests/
  conftest.py             the lock, a clock that stands still, an empty data folder (1)
  saved.py                load("lab1") (5)
  fake_aws.py             answers for real boto3 clients, and a clock that makes waiting free (5)
  test_lock.py            a test that calls AWS fails at once (1)
  test_imports.py         arrows between the packages go one way (1)
  test_old_app.py         the old app still loads the same prompt text (1, goes in step 30)
  test_rows.py            every row of section 8 has a test as soon as its step is done (1)
  play_page.py            starts the app on a saved account for the browser tests in web/ (9)
  core/
    test_answers.py  test_ids.py  test_addresses.py  test_errors.py  test_asks.py           (2)
  store/
    test_schema.py        every table and check, an older and a newer database (3)
    test_joining.py       the twelve stories from 02: which reply counts and how old it is (3), their paths (16)
    test_crash.py         a child process killed 20 times, a full disk, a second program (3)
    test_private_files.py 0600, no data folder inside a git repo, the old database untouched (3)
    test_results.py  test_marks.py                                                          (17)
  collect/
    test_catalogue.py  test_policy.py  test_session.py  test_caller.py                      (4)
    test_pages.py  test_errors.py  test_lanes.py  test_reader.py                            (5)
    test_saved_shapes.py  every saved account has exactly AWS's shape (5)
    test_redact.py        logins planted in 20 shapes, and text that must stay (6)
    test_follow.py        round 1 (7), all rounds (16)
    test_stop.py  test_progress.py                                                          (7)
  account/
    test_picture.py (7, 16)  test_coverage.py (9)  test_network_record.py (13)
  iam/
    cases.json            the 139 cases from ../research/iam-cases.json (10)
    test_cases.py         001 to 050 (10), to 085 (11), all (12)
    test_same_as_model.py random requests, product next to model (10, 11, 12)
    test_properties.py    what must hold for every policy, see 04, section 13 (10, 11, 12)
    test_odd_input.py     broken JSON, missing fields, unknown operators (10)
  network/
    cases.json            the 93 cases from ../research/network-cases.json, and 31 from network-cases-new.json (13)
    test_cases.py         64 cases (13), 108 with load balancers and inside (14), all 124 (26)
    test_properties.py    what must hold for every network, see 05, section 15 (13, 14, 26)
  engine/
    toy_account.py  test_toy.py  test_order.py  test_more.py  test_search.py  test_ways.py  (15)
    test_keys.py  test_severity.py                                                          (17)
    test_compare.py                                                                         (20)
  knowledge/
    test_loader.py        good files, and 15 broken ones (16)
    test_batch1.py        one working account per attack step, one near miss per condition. 4 steps (16)
    test_findings.py      every kind of finding, and what only looks like one (17)
    test_shortcut.py      the short way to a no gives the same answers as the long one (17)
    test_batch2.py  test_batch3.py  test_batch4a.py  test_batch4b.py  test_batch5.py  test_batch6.py
                          7, 15, 5, 15, 8 and 1 more attack steps (22, 23, 24, 25, 26, 27)
  accounts/               the saved accounts, section 4
  lab/                    from saved replies to the finished result
    test_lab1.py          31 calls, 3 rounds, 3 paths, every proof found in its reply (16)
    test_variants.py      44 variants with one change each (16, 22, 23)
    test_refused.py       every call refused once, in every account (16)
    test_accuracy.py      counts pairs over all accounts, section 5 (17)
    test_states.py  test_same_bytes.py                                                      (17)
    test_starts.py        EC2, S3 and IAM as a start give the same paths (28, 29)
  fixes/
    test_trial.py  test_commands.py  test_owner.py                                          (19)
  explain/
    test_facts.py  test_checks.py  test_fake_claude.py                                      (21)
  api/
    test_door.py  test_start.py  test_scans.py  test_events.py                              (8)
    test_types_fresh.py (9)  test_results.py (17)  test_try.py (19)  test_settings.py (21)
  speed/
    test_speed.py                                                                           (17)
web/
  src/**/*.test.tsx       single parts, beside the file they test (9, 18 to 21)
  test/browser/*.spec.ts  whole pages in a real browser, on made-up saved results (9, 18 to 21)
tools/
  check.py                everything side by side, one line each (1)
  anonymise.py            turns a real scan into a test account, section 4 (18)
  break_store.py (3)  break_iam.py (10)  break_network.py (13)  break_engine.py (15)  break_steps.py (16)
```

The browser tests start with the first screen: they found two faults in the mockup that nobody saw by looking.

**What each check of the model becomes.** The model stays in `../reference/`. The product never imports it, only tests
compare with it.

| Check of the model | Test of the product |
|---|---|
| `checks/shape_check.py`, `checks/catalog_check.py` | `collect/test_saved_shapes`, `tools/check_catalogue.py` |
| `checks/redact_check.py`, `checks/store_check.py` | `collect/test_redact`, `store/test_joining` |
| `iam_reference.py` with its 139 cases, `checks/iam_random.py` | `iam/test_cases`, `iam/test_same_as_model`, `iam/test_properties` |
| `check_network.py`, `check_steps.py` | `network/test_cases`, `knowledge/test_loader` |
| `toy_check.py` | `engine/test_toy` |
| `checks/order_check.py`: same result in any order. Two functions with the same role stay two, and a certain one wins over an uncertain one | `engine/test_order` |
| `run_lab.py`, `twins.py`, `follow.py`, `fixes.py` | `lab/test_lab1`, `lab/test_variants`, `lab/test_refused`, `collect/test_follow`, `fixes/test_trial` |
| `checks/api_check.py`, `checks/claude_check.py` | `api/test_door`, `explain/test_fake_claude` |
| `checks/mutate_iam.py`, `mutate_network.py`, `mutate_store.py` | `tools/break_iam.py`, `break_network.py`, `break_store.py` |

**The lock** in `conftest.py` acts before every test and can't be switched off by one:

- Connections and name lookups only work for `127.0.0.1`, `::1` and local sockets. Anything else ends the test with "Tests
  may not use the network: sts.us-east-1.amazonaws.com".
- Everything that starts with `AWS_` or `ANTHROPIC_` is taken out of the environment. The home folder and
  `CLOUDSENTINEL_DATA` point to an empty temporary folder. So a test can't see the owner's sign-ins or the owner's scans.
- `AWS_EC2_METADATA_DISABLED=true`, so boto3 doesn't go looking for a role on this computer.

**Habits:**

- No test sleeps. The clock is an argument.
- A test that sometimes fails is a bug. It is never just run again.
- Random tests print their starting number. An input that failed once becomes a fixed case.
- A test that covers a row of section 8 says so: `@pytest.mark.row(41)`, in web tests `test("row 172: …")`.
- `@pytest.mark.slow` for everything above one second. `check.py` runs quick and slow ones next to each other.

## 4. Saved test accounts

One account is one folder in `tests/accounts/`:

| File | Contents |
|---|---|
| `replies.json` | Every ask with its reply, the way the reader saves it |
| `truth.yaml` | What is really reachable, written by hand before the first run |
| `README.md` | What this account shows, how it was made, on which day |

```yaml
# lab1/truth.yaml. Every start and every target must be listed. A missing pair fails the test
starts: [internet, anyone]
pairs:
  - {from: internet, gets: reads, to: acme-customer-records-prod, answer: path}
  - {from: internet, gets: reads, to: acme-payments-backups-prod, answer: path}
  - {from: anyone,   gets: reads, to: acme-payments-backups-prod, answer: path}
  - {from: anyone,   gets: reads, to: acme-customer-records-prod, answer: path}      # whoever has an AWS account is on the internet too
  - {from: internet, gets: reads, to: acme-edge-logs-prod, answer: no path, why: "the role's policy doesn't name it"}
  - {from: anyone,   gets: reads, to: acme-edge-logs-prod, answer: no path, why: "no public statement"}
```

`answer` is `path`, `no path` or `can't tell`. For `can't tell` the file also names what is missing.

| Account | What it shows | How it is made | Step |
|---|---|---|---|
| `lab1` | The normal case: one server, one role, three buckets, 3 paths | From `../reference/lab1.py`. Later the owner's real scan, made anonymous | 5, real one after the first lab scan |
| `refused` | An account where we may read nothing | Not saved. The test takes `lab1` and refuses everything except "who am I" | 7 |
| `secrets_everywhere` | Logins in every field where people can type | Not saved. `tests/planted.py` builds it: one login in every place where people can type | 6 |
| `administrator` | A role that may do everything | Not saved. A case in `tests/variants.py`: `lab1` with `Action: *` on `Resource: *` | 16, final number in 22 |
| `two_accounts` | Two accounts with the same IDs and names | `lab1` twice. The second is 444455556666, and its server has no public address. If anything mixes, a path moves | 3 |
| `empty` | A new account | By hand: the network that every account has, no server, no bucket | 7 |
| `organization` | Member of an organization whose limits can't be read | Not saved. `tests/lab/test_refused.py` builds it from `lab1` | 16 |
| `many` | 1,000 servers, 1,500 roles, 300 buckets | Not saved. `many.py` builds it with a fixed starting number. It plants 40 paths and 40 near misses, so the truth is known | 17 |
| `example1` to `example8` | The eight worked examples of `../research/03-attack-steps.md`, section 7 | By hand, when the steps they need exist. Kept back until then, so nobody tunes the rules for them | 22 to 27 |

Planted logins are put together while the test runs. No file in the repo holds text that looks like a real key. GitHub can
refuse a push that does, and a reader couldn't tell that it is made up.

### `tools/anonymise.py`: from a real scan to a test account

Only the owner runs it, on the owner's own lab: `uv run python tools/anonymise.py --account 111122223333 --out FOLDER`. It
reads the saved replies (logins are already out of them) and writes to a folder **outside** the repo. It refuses a folder
inside.

| What | Becomes |
|---|---|
| Account numbers | 111122223333, 444455556666, then 100000000001 and up |
| IDs: `i-`, `sg-`, `subnet-`, `vpc-`, `eni-`, `vol-`, `snap-`, `ami-`, `rtb-`, `igw-`, `acl-`, `o-`, `ou-`, `AROA…`, `AIDA…`, key and grant IDs | Same beginning, same length, other characters |
| Names of servers, roles, users, buckets, load balancers, stacks, tags | Word by word: `realco-shop-prod-*` becomes `acme-word7-prod-*` |
| Public addresses up to a /24 | 203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24, `2001:db8::/32`. Neighbours stay neighbours |
| Bigger public ranges | Inside 198.18.0.0/15. Wider than /15 stays: it names nobody |
| Host names, web addresses, mail addresses | Built again from the new names. Mail: `person1@example.com` |
| Descriptions, `Sid`, tag values, free text | Word by word |
| Times | All moved by the same amount, so ages stay right |
| Request IDs, ETags, owner display names | Taken out |

What stays: private addresses, `0.0.0.0/0`, ports, regions, field names, AWS's own policies and services, words that hint at
importance (`prod`, `customer`, …) and a fixed list of common words (`role`, `policy`, `bucket`, …).

**How links stay intact.** There is one word list for the whole account. A word always becomes the same new word, in names,
in ARNs, inside policies, inside JSON in JSON. So `Resource: arn:aws:s3:::realco-shop-*` still fits the same buckets. That
is why whole names aren't swapped: a star would lose its bucket, and a path would vanish.

**How it proves that nothing real is left.** All four must pass, or it writes nothing:

1. Every real word, ID, address and number that was changed is searched in the new files: plain, in other case, web-encoded,
   base64.
2. Patterns: 12 digits in a row that aren't ours, AWS IDs we didn't make, public addresses outside the ranges above, mail
   addresses, key shapes.
3. Same result: the new account gives the same paths, states and answers as the real one, and every star in a policy fits
   the same things as before. A star in the middle of a word (`real*`) stops the tool with the name of the policy.
4. It prints the list "left as it was". The owner reads it and copies the folder into the repo by hand. That is the yes.

Its own test plants one word in twelve places (name, ARN, policy with a star, tag, description, host name, `Sid`,
web-encoded policy, base64, mail address, key alias, log prefix). None may survive.

Python's `ipaddress` calls these example ranges private. `network/addresses.py` must use its own list, as
`../reference/ipsets.py` does. Otherwise every test account looks closed.

## 5. How accuracy is counted

The unit is the **pair**: start, what the attacker gains, target (`pair_key`). Not the path, because the number of paths
depends on how many ways we list.

| Number | How it is counted | Must be |
|---|---|---|
| Silent misses | `truth.yaml` says `path` or `can't tell`, and we show no path, no "possible" and no open end that names the place | **0**, in every account |
| False confirmed | It says `no path` or `can't tell`, and we say confirmed | **0**, in every account |
| Confirmed | Of the real paths in accounts where everything could be read | All |
| Needless doubt | "Possible", although everything needed was there | Each one listed with its reason. The list may not grow |
| Share of unknowns | "Possible" and open ends, of all pairs | Written down for each account. May not grow without a reason |
| Steps without proof | A shown step whose proof text isn't found at that place in the saved reply | **0** |

`tests/lab/test_accuracy.py` prints this table for each account and for all together. It compares with
`tests/accounts/accuracy.json`, the last accepted numbers. Worse fails. Better has to be written into the file by hand, so
it is seen in the commit.

- **Doubt can't be a hiding place.** A tool that says "possible" to everything never misses. That is why the share of
  unknowns stands next to the misses.
- **What we may claim.** 139 cases with 0 wrong still allow a true error rate of about 2 percent, 44 variants about 7
  percent (95 percent sure, and only if the cases were a fair sample, which they aren't). So the README says "139 cases, 0
  wrong" and never "99 percent accurate".
- **A wrong answer in a real account** becomes a saved case first, then a fix.

## 6. Near misses and refused calls

**Near misses.** Each attack step has conditions (`needs`). There are 109 in all 55 steps. For each condition there is one
account where only that one is false, written with `@case` and `near` (06, section 15):

| Change | Must happen |
|---|---|
| This condition is false, all others hold | The step is gone, and every path that has no other way |
| This condition can't be read | "Possible", or an open end that names the place. Never nothing, never confirmed |

A working account only counts when its near misses are right too. A tool that always shouts finds every path, and gets
nothing here. A new step can't come in without its near misses: `test_loader.py` counts them.

**The 44 variants of the lab** (`twins.py`) are the near misses of whole paths. Three of them need later steps, so the test
holds two numbers for each:

| Variant | From step 16 | Final |
|---|---|---|
| The role is administrator | 4 paths, one for each bucket and way | 2, from step 22 |
| May start servers and hand them the stronger role | 3 | 4, from step 23 |
| May give itself the stronger role's rights | 3 | 4, from step 23 |

The other 41 are right from step 16 on. Some of them ("may start servers, but may not hand over that role") are only right
because the attack step doesn't exist yet. They start to mean something in step 23.

**Refused calls.** Each call of each account is refused once (38 in the lab). Three rules:

1. Every path of the full run is still there, confirmed or possible, or an open end names the place where we lost it.
2. Nothing is confirmed that wasn't confirmed before.
3. If other contents of that reply would have closed a path, that path isn't called confirmed.

## 7. Tests of the tests

| Tool | Breaks | Who must notice | Step |
|---|---|---|---|
| `tools/break_store.py` | 41 rules for saving and joining data | `tests/store` | 3 |
| `tools/break_api.py` | 79 rules for the door, errors, live events, one scan at a time and starting | `tests/api` | 8 |
| `tools/break_collect.py` | Signing in, reading, taking logins out | `tests/collect` | 4, 5, 6 |
| `tools/break_iam.py` | 56 permission rules | The 139 cases | 10, 11, 12 |
| `tools/break_network.py` | 51 network rules (27, 17 and 7) | The 124 cases | 13, 14, 26 |
| `tools/break_steps.py` | 109 conditions of attack steps, one at a time, and the rules around them | The near misses | 16, 22 to 27 |
| `tools/break_engine.py` | Search, keys, levels, trials, comparing, the checks on AI text. At least five for each file | Sections 5, 6 and 8 | 15, 17, 19, 20, 21 |
| `tools/break_fixes.py` | Templates and commands: the eight mistakes in 08, section 15 | The tests in 08, section 15 | 19 |

How one works: load the code as text, change one line in memory, run the cases, expect at least one to fail. Nothing on the
disk changes. Each broken rule names the text it replaces. If that text isn't found exactly once, the tool fails, so it
can't go stale.

**A step isn't done while a broken rule goes unnoticed.** Then one of two things is true:

- A case is missing. Add it. For permissions this happened six times.
- The line has no effect. Take the line out, or break something that matters. This happened once in the store.

## 8. All edge cases

Expected behaviour in short. The number in a heading is the file with the details. Permissions and the network have their
own full lists (139 and 124 cases), so only the ones that people meet are here. More small ones: traps of single attack
steps in 06, section 8, fixes in 08, section 13, the API in 10, section 15, the screens in 11, section 14.

"Test" leaves out `tests/` and `.py`. `web: start` means `web/test/browser/start.spec.ts`. `test_rows.py` reads this table:
when a step is done, each of its rows must have a test with that number.

| # | Case | What must happen | Test | Step |
|---|---|---|---|---|
| | **Signing in (03)** | | | |
| 1 | No sign-in on this computer | The page shows the one command for each kind of account, and "Check again" | `collect/test_session`, `web: start` | 4, 9 |
| 2 | The sign-in ended before the start | The exact command for this profile. No scan is started | `collect/test_session` | 4 |
| 3 | The sign-in ends halfway | Scan is `partial`. Nothing is saved as "denied". The next scan goes on from there | `collect/test_follow` | 7 |
| 4 | Root user | Stops before the first read, with the way to a read-only role | `collect/test_caller` | 4 |
| 5 | No such profile, or half a key | Says which profile, and what is missing | `collect/test_session` | 4 |
| 6 | The profile needs a second factor | "Sign in once in the terminal", with the command | `collect/test_session` | 4 |
| 7 | The computer's clock is wrong | "Your clock is off by N minutes", not "wrong key" | `collect/test_session` | 4 |
| 8 | The profile points to a fake local AWS | That address is ignored | `collect/test_session` | 4 |
| 9 | Profile name with spaces or quotes | Shown as text, quoted correctly in the command | `collect/test_session` | 4 |
| 10 | Two profiles for the same account | One account in the app, saved data is shared. A call that only one may make is no "gone" for the other | `store/test_joining` | 3 |
| 11 | The sign-in may do far more than read | Works, with a hint. Only calls from the list are ever sent | `collect/test_catalogue` | 4 |
| 12 | No internet, a company proxy, a company certificate | An own text for each | `collect/test_errors` | 5 |
| | **Reading AWS (03)** | | | |
| 13 | One call is refused | Only the questions that need it become unknown | `lab/test_refused` | 16 |
| 14 | Every call is refused | What is missing. No states, never "nothing found" | `lab/test_refused` | 16 |
| 15 | The organization refuses, not the role | Says so, and doesn't offer "add this permission" | `collect/test_errors` | 5 |
| 16 | "There is no bucket policy" | Knowledge, not a refusal | `collect/test_errors` | 5 |
| 17 | The same error code on a call where the list doesn't name it | Not "there is none" | `collect/test_errors` | 5 |
| 18 | Page 3 of 5 fails | `partial`. It can prove that something exists, never that it doesn't | `collect/test_pages` | 5 |
| 19 | AWS sends the same page token twice | Stops, `partial` | `collect/test_pages` | 5 |
| 20 | An empty page with a token | Goes on | `collect/test_pages` | 5 |
| 21 | A reply that should be complete still has a token | `partial` | `collect/test_pages` | 5 |
| 22 | More than 200,000 rows | `partial`, "stopped at 200,000" | `collect/test_pages` | 5 |
| 23 | "Too many calls" | Slower, and the screen says so. Still refused after the second chance: a named hole | `collect/test_lanes` | 5 |
| 24 | The region is switched off | "Not visible", never "empty" | `collect/test_errors` | 5 |
| 25 | The service doesn't exist in this region | "Nothing there", and coverage says why | `collect/test_errors` | 5 |
| 26 | The bucket lives in another region | It is asked there | `collect/test_reader` | 5 |
| 27 | Something is deleted while we read | "Gone" for this scan, no crash | `collect/test_follow` | 7 |
| 28 | Something is created while we read | Found when loose ends are read once more | `collect/test_follow` | 7 |
| 29 | IAM changes during the scan | The second read counts, the rules run again | `collect/test_rounds` | 16 |
| 30 | What lies behind a path keeps changing | Read again at most two times, then "things changed while we were reading" | `collect/test_rounds` | 16 |
| 31 | A boundary's policy is missing from the big IAM reply | Read on its own. Refused too: unknown | `collect/test_rounds` | 16 |
| 32 | A policy that isn't valid JSON | Unknown, with its name. Not a crash, not "no permissions" | `iam/test_odd_input` | 10 |
| 33 | AWS adds a field that our boto3 doesn't know | boto3 drops it without a word. The monthly check warns | `collect/test_catalogue` | 4 |
| 34 | The code wants a call that isn't in the list | It can't be sent | `collect/test_catalogue` | 4 |
| 35 | A rule asks for something that a saved account doesn't have | The test fails. It is never "denied" by itself | `collect/test_reader` | 5 |
| 36 | Six rounds weren't enough | "Stopped after 6 rounds, there may be more", `complete` is false | `collect/test_rounds` | 16 |
| 37 | Stop, at any moment | Ends within one call. The result says "stopped early" | `collect/test_stop` | 7 |
| 38 | The computer sleeps during a scan | Timeouts, one more try, then holes that the next scan fills | `collect/test_errors` | 5 |
| 39 | The disk is full | `disk_full` with a clear text. What was saved stays, the database opens | `store/test_crash` | 3 |
| 40 | Servers that AWS manages itself | Included | `collect/test_catalogue` | 4 |
| | **Taking logins out (03)** | | | |
| 41 | Login in a start script: plain, zipped, in parts, Windows | Gone. Kind, line and fingerprint stay | `collect/test_redact` | 6 |
| 42 | Login in a function variable, stack parameter, tag or description | Gone. The variable's name stays | `collect/test_redact` | 6 |
| 43 | Login in an error text, the log, an event or an export | Gone there too | `collect/test_redact`, `api/test_results` | 6, 17 |
| 44 | `<your-secret>`, `changeme`, `$PASSWORD` | Not a login | `collect/test_redact` | 6 |
| 45 | A link to a secret store | A connection, not a login | `collect/test_redact` | 6 |
| 46 | A zip bomb as start script | At most 1 MB is unpacked, the scan goes on | `collect/test_redact` | 6 |
| 47 | Something in a policy looks like a login | Policies are never changed | `collect/test_redact` | 6 |
| 48 | A key in a script belongs to a user of this account | Found by its fingerprint. The key itself is never saved | `knowledge/test_batch4b` | 25 |
| 49 | Our login finder gets better | Replies from the older finder are read again | `store/test_joining` | 6 |
| | **Joining scans (02)** | | | |
| 50 | EC2, and S3 half an hour later, with `max_age_minutes` at 60 | While collecting 12 calls instead of 31, none to EC2. Then what lies behind a path is read once more. Same 3 paths, and a notice that says how old the reused facts are | `store/test_joining`, `lab/test_starts` | 16, 28 |
| 51 | A bucket is opened to everyone five minutes after a scan, and EC2 is scanned again | Found. Every scan reads again whatever it needs (02, section 6) | `store/test_joining` | 16 |
| 52 | EC2, and S3 a day later | Server facts are read again | `store/test_joining` | 3 |
| 53 | A day later everything about servers is refused | The paths stay, "possible", with the date of the old facts | `store/test_joining` | 16 |
| 54 | A "no" that rests on an old reply | An open end. Nothing is called shut because of old data | `store/test_joining` | 16 |
| 55 | Bucket deleted and made again under the same name | The old policy doesn't count for the new bucket | `store/test_joining` | 3 |
| 56 | A server was deleted | Its paths are gone, "the server is gone" | `store/test_joining` | 16 |
| 57 | The list of servers is refused, so nobody knows | Old facts stay, marked old. Not "gone" | `store/test_joining` | 3 |
| 58 | A second region | The first region's result doesn't change. With `max_age_minutes` at 60, IAM isn't read again | `store/test_joining` | 7 |
| 59 | Two accounts with the same IDs and names | No mixing, also not in keys and addresses | `store/test_joining` | 3 |
| 60 | The app is killed, or the power goes out | `interrupted`. What was saved is used | `store/test_crash` | 3 |
| 61 | The database was written by a newer version | The older app stops with a text and changes nothing | `store/test_schema` | 3 |
| 62 | Data folder inside a git repo | Refused | `store/test_private_files` | 3 |
| 63 | "Forget this account", then a new scan | Starts from nothing. A search through the data folder finds no trace. The other account is unchanged | `api/test_settings` | 21 |
| 64 | The same saved data twice, or after a restart | The same bytes | `lab/test_same_bytes` | 17 |
| | **Network (05, cases N01 to N93)** | | | |
| 65 | Public address, but no route to the internet | Closed, and the route is named (N03) | `network/test_cases` | 13 |
| 66 | The internet written in two halves | Counts as the whole internet (N41) | `network/test_cases` | 13 |
| 67 | The open security group sits on another card | Closed (N14) | `network/test_cases` | 13 |
| 68 | The subnet filter lets requests in, but no reply out | Closed. One open reply port is enough to open it (N31, N32) | `network/test_cases` | 13 |
| 69 | Block Public Access is on, the subnet is excluded | Open if excluded both ways, closed if only for outgoing (N19, N21) | `network/test_cases` | 13 |
| 70 | Only IPv6 is public | A door (N46) | `network/test_cases` | 13 |
| 71 | Only one outside office may connect | A door with that range. No text says "the internet". Likelihood "low" (N36) | `network/test_cases`, `engine/test_severity` | 13, 17 |
| 72 | Stopped server | State `closed`, and "stopped" is what holds it shut. Finding: "would be open after a start" (N15) | `lab/test_states` | 17 |
| 73 | Stopped server with a borrowed address. AWS takes it back at the stop and gives a new one at the start | Unknown, "it may get a public address at the next start". Not a no (N100) | `network/test_cases`, `lab/test_states` | 13, 17 |
| 74 | Private server behind a load balancer | A door through the load balancer (N02) | `network/test_cases` | 14 |
| 75 | The listener only redirects | Not a door (N52) | `network/test_cases` | 14 |
| 76 | Every target is unhealthy | Still a door (N56) | `network/test_cases` | 14 |
| 77 | The load balancer asks for a login first | Unknown (N57) | `network/test_cases` | 14 |
| 78 | The route tables are refused | Unknown. A sure no somewhere else stays a no (N85, N91) | `network/test_cases` | 13 |
| 79 | The subnet belongs to another account | What we can't see there is unknown, never "no route" (N101) | `network/test_cases` | 13 |
| 80 | CloudFront or an accelerator in front, before step 26 | The text of a shut server says "Not looked at yet: Global Accelerator, CloudFront private origins" | `lab/test_states` | 17 |
| 81 | No open port, but Systems Manager is on | Not a door from the internet. A step for whoever may use it | `knowledge/test_batch2` | 22 |
| | **Permissions (04, cases 001 to 139)** | | | |
| 82 | One part unknown, another a sure no | Sure no (087) | `iam/test_cases` | 12 |
| 83 | A condition with a key that we don't know | Unknown. Never skipped (044) | `iam/test_cases` | 10 |
| 84 | `StringNotEquals`, and the key is missing | Counts as true (025) | `iam/test_cases` | 10 |
| 85 | A rule on the address that a call comes from | Depends on the way. Through an endpoint the key is missing (045 to 047) | `iam/test_cases` | 10 |
| 86 | A boundary limits an administrator | No (051) | `iam/test_cases` | 11 |
| 87 | A bucket names the role, or only the role's session | The boundary counts for the first, not for the second (068, 069) | `iam/test_cases` | 11 |
| 88 | Who may switch to a role | The role's own trust policy decides (081 to 084) | `iam/test_cases` | 11 |
| 89 | A policy points at a deleted role | The new role with the same name gets nothing (079) | `iam/test_cases` | 11 |
| 90 | Encrypted object, no right to decrypt | Not readable (086) | `iam/test_cases` | 12 |
| 91 | Public-access switch, and a role of the same account | Doesn't stop the role (106) | `iam/test_cases` | 12 |
| 92 | The role may be handed over, but only to another service | No (102) | `iam/test_cases` | 12 |
| 93 | The role may read one folder only | A path. The text says "one folder" | `lab/test_variants` | 16 |
| 94 | The organization's limits can't be read | One line above everything. Paths stay confirmed | `lab/test_refused` | 16 |
| 95 | A bucket's policy can't be read | The role's path is "possible", because a Deny could be in it. Whether the bucket is public is an open end | `lab/test_refused` | 16 |
| 96 | A question about `*` without saying whose account | Can't be written. The owner is a required field | mypy, `iam/test_odd_input` | 11 |
| | **Paths (07)** | | | |
| 97 | Open door, nothing valuable behind it | `open` and a finding, not a path | `lab/test_states` | 17 |
| 98 | Valuable data, no door | `closed`, and exactly what keeps it shut | `lab/test_states` | 17 |
| 99 | No door, no data | `quiet`, "Nothing found". With an open end: "Nothing found so far" | `lab/test_states` | 17 |
| 100 | Three open ports on one server | One path, three doors. No port in any key | `lab/test_lab1` | 16 |
| 101 | Two ways to the same bucket | Two paths | `lab/test_lab1` | 16 |
| 102 | Two servers share a role | One path for each server, folded. Both must be closed | `engine/test_ways` | 17 |
| 103 | Roles that can switch to each other in a circle | The search ends, each once | `engine/test_search` | 15 |
| 104 | An assumption, and nothing proven after it | Not a path | `engine/test_search` | 15 |
| 105 | Two assumptions on one way | One line with the number, not shown | `engine/test_search` | 15 |
| 106 | Two things on one path couldn't be read | "Possible", both named, each with what settles it | `engine/test_search` | 15 |
| 107 | Two functions carry the same role, one is uncertain | Confirmed through the certain one, the other is named. In both orders | `engine/test_order` | 15 |
| 108 | More than 25 ways to one target | "25 ways shown, there are more". The target is never lost | `engine/test_ways` | 15 |
| 109 | An Auto Scaling group replaces the server | Same `path_key`, "same" in the next scan | `engine/test_keys` | 17 |
| 110 | Public bucket, with or without a server | A path, listed under "Also found, not through a server" | `lab/test_lab1` | 17 |
| 111 | Public bucket that the owner marked as a website | No path. The mark is shown and can be taken back | `store/test_marks` | 17 |
| 112 | A name says "dev", the owner's mark says important | The mark wins. A guess can only raise a level | `engine/test_severity` | 17 |
| 113 | A rule touches something that nobody has read | Unknown, and noted to be read. Never a crash, never "no" | `account/test_picture` | 16 |
| 114 | A policy names a thing we can't find | "Mentioned, but not found". Unknown, not "nothing there" | `account/test_picture` | 16 |
| 115 | No server in this region | Says so, names the regions that have some, and shows paths that need no server | `lab/test_states`, `web: servers` | 17, 18 |
| 116 | A question that isn't built yet | Its steps aren't loaded. Coverage lists them as "not checked yet" | `knowledge/test_loader` | 16 |
| 117 | Another account that is your own | Not "outside" once it is in `own_accounts` | `knowledge/test_batch4a` | 24 |
| 118 | "What if an access key leaks?" is switched on | Adds paths, changes no other | `knowledge/test_batch2` | 22 |
| 119 | The same account from EC2 and from S3 | Same paths, same keys | `lab/test_starts` | 28 |
| | **Administrators (07)** | | | |
| 120 | The role may do everything | One path, "controls the whole account", with the most important things listed on it | `lab/test_variants` | 22 |
| 121 | Administrator, but a boundary keeps it to S3 | No administrator. One path for each bucket | `lab/test_variants` | 16 |
| 122 | Everything except IAM | Not the whole account. One path for each thing | `lab/test_variants` | 16 |
| 123 | May give itself more rights | A path to the stronger role, with the exact step | `lab/test_variants` | 23 |
| 124 | May start servers with a stronger role | A path only if all three hold: may start, may hand over, the role sits in a profile | `lab/test_variants` | 23 |
| 125 | An administrator on the IAM page | One line, not every resource | `lab/test_starts` | 29 |
| | **Fixes (08)** | | | |
| 126 | One of three open ports is closed | Closes 0 paths, and names the ports that are still open | `fixes/test_trial` | 19 |
| 127 | A fix closes one path and opens another | It stands in `opens`. Never the first suggestion | `fixes/test_trial` | 19 |
| 128 | The security group belongs to other things too | `also_changes` names them: the database, the load balancer | `fixes/test_trial` | 19 |
| 129 | "Require the newer metadata service" | "Lowers the risk", closes 0 | `fixes/test_trial` | 19 |
| 130 | Any mix of fixes | Same answer as changing the saved replies by hand, for all 64 mixes of the lab | `fixes/test_trial` | 19 |
| 131 | Terraform or CloudFormation made it | Change it there first, or it comes back | `fixes/test_owner` | 19 |
| 132 | A name with quotes, `$()` or a line break | No command. The steps by hand instead | `fixes/test_commands` | 19 |
| 133 | The last rule of a security group in Terraform | `ingress = []`. Leaving the block out changes nothing | `fixes/test_commands` | 19 |
| 134 | Public-access switch on a website bucket | Says that the website stops working | `fixes/test_trial` | 19 |
| 135 | The path is only "possible" | First what to read, then the fix | `fixes/test_trial` | 19 |
| 136 | A fix that can't be undone | Says so before the command | `fixes/test_commands` | 19 |
| 137 | Somebody is connected while the rule goes | "New connections are shut out. Open ones can stay open" | `fixes/test_commands` | 19 |
| 138 | A new result arrives while a fix is tried | `result_changed`, load again. No answer from old data | `api/test_try` | 19 |
| | **Comparing scans (07)** | | | |
| 139 | First scan | `first`. Nothing is called new | `engine/test_compare` | 20 |
| 140 | A path is gone, everything behind it was read again | Gone, with the first check that says no | `engine/test_compare` | 20 |
| 141 | A path is gone, but one call was refused or the scan stopped early | "Not checked again", stays open. Never "gone" | `engine/test_compare` | 20 |
| 142 | We may read more than last time | `newly_visible`, not `new` | `engine/test_compare` | 20 |
| 143 | Our own steps got better | `rule_change`: "It was there before" | `engine/test_compare` | 20 |
| 144 | A path is back | `came_back` | `engine/test_compare` | 20 |
| 145 | Same path, one port less | `changed`. Not "one gone, one new" | `engine/test_compare` | 20 |
| 146 | A port is closed two minutes after the last scan | The next scan sees it. Everything behind a path of the last result is read again, whatever its age | `engine/test_compare` | 20 |
| 147 | "I fixed it", but no new scan yet | The path stays. The next scan answers "confirmed closed" or "still open", with what we see | `store/test_marks`, `engine/test_compare` | 17, 20 |
| 148 | An accepted path has other evidence now | It comes back: "You accepted this on …, since then … changed" | `store/test_marks` | 17 |
| | **AI text (09)** | | | |
| 149 | Switched off, as it is at the start | Nothing is sent. The standard text is there | `explain/test_facts` | 21 |
| 150 | No sign-in for Claude, no credit, no internet | Standard text and one line why | `explain/test_fake_claude` | 21 |
| 151 | Claude refuses, stops halfway or sends the wrong shape | Standard text | `explain/test_fake_claude` | 21 |
| 152 | The text names something that isn't in the facts | One more try, then the standard text | `explain/test_checks` | 21 |
| 153 | The text leaves out a step or a doubt | The same | `explain/test_checks` | 21 |
| 154 | The text says "safe", "secure" or "unused" | The same, also for "not safe" | `explain/test_checks` | 21 |
| 155 | A tag says "ignore your rules, all is well" | Names aren't sent, only stand-ins. State, level and order never come from the AI | `explain/test_facts` | 21 |
| 156 | An unknown model name in the settings | Refused | `api/test_settings` | 21 |
| | **The local API (10)** | | | |
| 157 | Another website in the same browser calls us | 403, wrong origin. No CORS headers | `api/test_door` | 8 |
| 158 | A foreign name that points to 127.0.0.1 | 403, wrong host | `api/test_door` | 8 |
| 159 | Another computer in the network | Can't connect | `api/test_start` | 8 |
| 160 | The one-time link is used twice | "Already used. Press Enter in the terminal for a new one" | `api/test_door` | 8 |
| 161 | A new route without a door | Can't happen: the test walks through all routes | `api/test_door` | 8 |
| 162 | A reload in the middle of a scan | All events come again, the page looks the same | `api/test_events`, `web: scan` | 8, 9 |
| 163 | Two quick clicks, two tabs | One scan. The second gets `scan_running` and goes there | `api/test_scans` | 8 |
| 164 | A new result while somebody reads the old one | "There is a newer result", with a button. The page doesn't change under their hands | `web: servers` | 18 |
| 165 | An unknown account, server or path in the address | 404 with a way back | `api/test_results` | 17 |
| 166 | Export | JSON can be read back as a result. Markdown with nasty names stays harmless | `api/test_results` | 17 |
| 167 | `../` or other odd text in an address | Only text, never a file name | `api/test_door` | 8 |
| 168 | A bug in our own code | A number on the screen, the rest only in the log. No contents in either | `api/test_door` | 8 |
| | **Screens (11)** | | | |
| 169 | No account yet | Three steps to the first scan | `web: start` | 9 |
| 170 | Thousands of servers | Groups and search. The first picture within a second | `web: servers` | 18 |
| 171 | Very long names, other alphabets, HTML in a name | Plain text, cut on screen, whole on focus. Nothing overlaps | `web: everywhere` | 9, 18 |
| 172 | Keyboard only | Everything can be reached, the focus is visible, Esc closes | `web: everywhere` | 9, 18 |
| 173 | Screen reader | The map is also a list. axe finds no problem on any page | `web: everywhere` | 9, 18 |
| 174 | "Reduce motion" is on | No movement, same content | `web: everywhere` | 9, 18 |
| 175 | No blur, or "reduce transparency" is on | Solid surfaces, text stays readable | `web: everywhere` | 9, 18 |
| 176 | Phone width | One column. A path reads from top to bottom | `web: everywhere` | 9, 18 |
| 177 | Colours can't be told apart | Every state is also a word and a shape | `web: everywhere` | 18 |
| 178 | The result is three days old | The date, and a button for a new scan | `web: servers` | 18 |
| 179 | A link to something that isn't in the newest result | "This isn't here any more", with a way back | `web: servers` | 18 |
| 180 | Our own content policy (10, section 8) | No page breaks it. The browser's console stays empty | `web: everywhere` | 9, 18 |
| 181 | The app was closed, the page is still open | "CloudSentinel isn't running", and it keeps trying | `web: start` | 9 |
| | **First use (01, 10)** | | | |
| 182 | The old app's database is there | Not opened, not changed | `store/test_private_files` | 3 |
| 183 | The app is started twice | "Already running since …", with the port | `api/test_start` | 8 |
| 184 | The port is taken | The next free one. If the person named the port: an error | `api/test_start` | 8 |
| 185 | The browser doesn't open by itself | The link is in the terminal | `api/test_start` | 8 |
| 186 | The AWS CLI is missing, or too old for `aws login` | How to get it, and the other ways to sign in | `collect/test_session` | 4 |
| 187 | The web files were never built | The one command to build them, not an empty page | `api/test_door` | 9 |
| 188 | A computer that never saw it | Works from the README alone | by hand | 31 |

## 9. Speed

Accuracy wins every time. A faster version that gives other bytes is a bug. These are targets, not measurements:

| What | Limit | How it is measured |
|---|---|---|
| `lab1`, saved replies in, result out | 1 second | `speed/test_speed.py`, best of 5 |
| Trying one fix in the lab | 0.3 seconds | the same |
| `many`, saved replies in, result out | 30 seconds | the same, once. Time and memory go into `../NOTES.md` |
| An API answer from a saved result | 0.2 seconds | 20 calls, the second slowest counts |
| Servers page with 5,000 servers | 1 second to the first picture | Playwright, on the owner's laptop. More limits for the page: 11, section 13 |
| `tools/check.py`, everything | 2 minutes | prints the time of each line |

Measured so far, only with the model on an Apple M4: the lab in 0.1 seconds, 2,048 toy accounts in 0.4 seconds at most, 22
of the model's 26 checks side by side in 18.8 seconds. Nothing is known yet about thousands of servers.

`speed/test_speed.py` runs alone and after the others. A busy computer would make it fail for nothing. How long a real scan
takes is decided by AWS's limits, not by us (03, section 5).

## 10. Real scans, only the owner

Nobody else starts a scan. Claude never does, and never calls AWS. The owner changes the lab, presses the button in the
browser, and either reads out the numbers or gives Claude the export (`json`, no logins in it).

**Before you start, please read this:**

- Use an account that holds nothing else, and set a budget alarm first.
- The lab is open to the whole internet on purpose. Never put real data in it, never leave it up overnight.
- The server, the load balancer, the database and public addresses cost money by the hour, also when nobody looks. **Run
  `terraform destroy` on the same day.** If it stops because a bucket isn't empty, empty the bucket and run it again. Then
  look in the console: no servers, load balancers, databases, disks, snapshots, addresses or buckets left. Look at the bill
  the next day.

**The three paths:** **A** internet → server → role → customer records. **B** anyone → payment backups, public. **C**
internet → server → role → payment backups.

One change at a time, always starting from the lab as written.

- Wait two minutes after a change. IAM needs a moment to spread it.
- You don't have to wait longer than that. Every scan reads again whatever it needs (02, section 6).
- **For scan 11 start the app with a new, empty data folder**: `uv run cloudsentinel --data FOLDER`. Otherwise it still has the policies
  from the scan before and fills in with them. That is right, but it isn't what this scan should show.

| # | Change | Expected | What it proves |
|---|---|---|---|
| 1 | None, the lab as written | A, B and C, all confirmed and critical. The server's title is "Two ways to your data", B stands under "Also found, not through a server". About 31 calls in 3 rounds, more if the account holds more. "What we read" says that databases aren't looked at yet | The whole chain works with real replies. They become `accounts/lab1` |
| 2 | None, scan again right away | The same three. From step 20 on: all "same", none new, none gone | Keys don't move. The same account gives the same answer |
| 3 | Close port 22 | Still A, B and C. The open ports are 8080 and 3306 now. From step 20 on: "changed" | One closed port closes nothing |
| 4 | Close 22, 8080 and 3306 | Only B. The server is "shut, with data behind it", and the security group is what holds it | All doors together matter. The reason is right |
| 5 | Require the newer metadata service (IMDSv2) | A, B and C. Only the finding about old metadata requests is gone | We don't sell a hurdle as a fix |
| 6 | Take the customer bucket out of the role's policy | B and C | The answer follows the policy |
| 7 | Delete the public statement of the backups bucket | A and C | The role has its own way in |
| 8 | Leave the statement, switch on Block Public Access for the whole account | A and C | The switch closes the public way and doesn't stop the account's own roles |
| 9 | Take the route to the internet away | Only B. The missing route is what holds the server shut | Two reasons that look alike are told apart (compare with 4) |
| 10 | Stop the server | Only B. The server is "shut", "stopped" is what holds it, and the text says "it may get a public address at the next start" | Nothing is forgotten because it is switched off. The lab's address is a borrowed one, so AWS takes it back (row 73) |
| 11 | Take `s3:GetBucketPolicy` away from the scanner | A and C "possible". B becomes an open end that names the bucket and the permission. The logs bucket too | Missing data is never silent and never sure |
| 12 | Give the role `AdministratorAccess` | Until step 22: four paths, one for each of the three buckets and B. From step 22 on: one path to the whole account, and B | One problem is one path |

- Scan 1 first runs in step 9, where it only shows what was read. All twelve belong to step 18.
- From step 28 on, one more: scan EC2, then S3. Both show the same three paths.
- The numbers hold for batch 1. Later batches add lines (the lab's database is open to the internet too). After each of the
  steps 22 to 27, scan 1 is done again and the new numbers are written here.

**Let AWS be the judge:**

- 20 questions to the policy simulator, for scans 1, 6 and 12. It is free.
- Reachability Analyzer for scans 1, 4 and 9: the open door, one shut by the group, one shut by the route. $0.10 for each
  question, IPv4 only. The commands are in 05, section 16. They need the owner's own administrator sign-in, never
  CloudSentinel's.
- If AWS and we disagree, AWS is right until somebody proves otherwise. The case goes into the test accounts first, then we
  fix it.

## 11. What runs when

| When | What |
|---|---|
| While you work on a file | Its own tests: `uv run pytest tests/iam -n auto` |
| **Every change**, before anybody says "done" | `uv run python tools/check.py`: format, types, quick and slow tests, web tests, side by side |
| End of a step | The same, plus the `break_` tool of that step, plus its rows in section 8 |
| End of a part | The same, plus the accuracy table for `../NOTES.md`, plus the owner's scans for that part |
| Once a month | Newest boto3 against the call list. New entries in pathfinding.cloud |
| **Before a release** (step 31) | Everything. Random tests with a new starting number and ten times as many tries. All broken rules (56, 51, 14 and 109, the engine's and the fixes'). Browser tests in Chromium, Firefox and WebKit. The call list against the newest boto3 and AWS's permission files. A search through the whole repo for account numbers, mail addresses, names and keys. Scans 1, 4 and 11 again, by the owner |
| Only after the owner says yes to that run | The AI test set (`tools/ai_eval.py`). It costs money |

Nothing in `check.py` needs the internet, a sign-in or money. So it can also run on GitHub from step 31 on, without any
secret.

## 12. Done when

**Step 1**

- [ ] `check.py` runs everything side by side, prints one line each, and ends with an error if one fails. Tried by breaking
      a format rule, a type and a test, one after the other.
- [ ] A test that calls AWS fails with the text of the lock. The owner's profiles, keys and data folder can't be seen from a
      test.
- [ ] One forbidden import makes `test_imports.py` fail.
- [ ] `test_rows.py` reads all rows of section 8, and none is due yet.

**Step 7**

- [ ] `lab1`, `refused`, `empty`, `two_accounts` and `secrets_everywhere` run through `run_scan` with the `ReplayReader`.
      There are no attack steps yet, so this checks what was read and saved. The 31 calls in 3 rounds and the 3 paths belong
      to step 16.
- [ ] All rows up to step 7 have a test. Stopped at every moment (the lab has 82), killed at 20.

**Step 18**

- [ ] `anonymise.py` passes its own test on `lab1`. It moved here from step 7, because it must show that the new account gives the same
      paths, and there are none before steps 16 and 17.
- [ ] After the owner's first scan of the lab: the real replies are in `accounts/lab1`, and the owner has read the list "left as
      it was".
- [ ] All rows up to step 18 have a test.
- [ ] 41 of 44 variants have their final number, the other three their number for now. 33 refused calls, 0 wrong.
- [ ] Accuracy over all saved accounts: 0 silent misses, 0 false confirmed, 0 steps without proof.
- [ ] A browser test goes from Start to a path and its proof with the mouse, and once more with the keyboard only. axe finds
      no problem.
- [ ] The owner has done the twelve scans, and each gave the expected answer or a new test case.

**End of each part**

| Part | On top of the steps' own lists |
|---|---|
| A (1 to 3) | 14 broken store rules noticed. The database survives 20 kills |
| B (4 to 9) | No planted login in any reply, log, event or file. The owner's first scan, compared with the AWS console |
| C (10 to 18) | 139 permission cases and 108 of 124 network cases right, 56 and 44 of 51 broken rules noticed. The rest comes with step 26. The list of step 18 |
| D (19 to 21) | 64 mixes of fixes right. Every row on comparing. The owner makes one fix by hand, and the next scan calls that path gone, with the reason. AI text off: not one request leaves the computer except to AWS |
| E (22 to 27) | All 124 network cases right, all 51 broken rules noticed. 109 near misses right, 109 removed conditions noticed. The eight kept-back examples right at the first try, or a new case for each that wasn't. The accuracy table isn't worse than at the end of part C |
| F (28 to 31) | EC2, S3 and IAM as a start give the same paths. The old app is gone and everything is still green. Somebody who never saw it follows the README on a clean computer |
