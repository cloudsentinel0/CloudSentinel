# The working model

Small programs that prove the risky ideas before the product is built. **This is not product code.** It is the answer book:
when the product's version of a part is written, it must give the same answers.

Nothing here talks to AWS, uses the network or needs a key. The account in it is made up.

## Run every check

From this folder (about 20 seconds on an Apple M4, parts run side by side):

```sh
uv run --no-project --with pyyaml --with boto3 --with "fastapi[standard]" --with httpx python -B checks/run_all.py
```

Every line must say `ok`. State on 2026-12-25: 26 of 26.

## What each file is, and where it goes

"Goes to" is the place in the product. **Move** = the file is close to final: tidy it, split it and give it types.
**Rewrite** = keep the idea and the tests, write it properly.

| File | What it does | Goes to |
|---|---|---|
| `answers.py` | The three answers, how they join, and data that was refused | Move to `answers.py` |
| `ipsets.py` | Sets of IP ranges: union, overlap, difference | Move to `network/addresses.py` |
| `network.py` | Every way traffic can get to a server, and what stops it | Move to `network/`, split by topic |
| `iam_reference.py` | The permission decision for one question | Rewrite as `iam/`. Short on purpose here, hard to read |
| `engine.py` | Finds every step, the best proof, the different ways, the choke points | Move to `engine/` |
| `account.py` | Turns saved AWS answers into questions the rules can ask | Rewrite as `account/` and `knowledge/questions/` |
| `catalogue.yaml` | Every AWS call we may make | Copy to `collect/catalogue.yaml` |
| `follow.py` | Shows that the rules can ask for the data they need | Rewrite as `collect/follow.py` |
| `schema.sql` | The database tables | Copy to `store/schema.sql` |
| `store.py` | Saves AWS's replies and joins scans: what do we know right now, and what is too old? Also notes which replies every answer rests on | Rewrite as `store/replies.py` and `account/picture.py` |
| `make_policy.py`, `scanner-policy.json` | The read-only policy for the scanner, made from the catalogue | Move to `tools/` |
| `redact.py` | Takes logins out of replies before anything is saved. Keeps their kind, name, line and a fingerprint | Move to `collect/redact.py` |
| `steps.yaml` | The 55 attack steps of version 1 | Copy to `knowledge/steps/`, one file per topic |
| `rules.yaml` | The 12 steps the lab needs, an early version | Stays here |
| `fixes.py` | Tries a fix on a copy of the data and looks again | Rewrite as `fixes/` |
| `local_api.py` | The door of the local API: one-time code, cookie, origin check | Move to `api/door.py` |
| `lab1.py`, `lab1.json` | The first Terraform lab as AWS would describe it | Move to `tests/accounts/lab1/` |
| `run_lab.py`, `twins.py` | The lab from start to end, 44 one-change variants, every call refused once | Rewrite as tests |
| `toy_account.py`, `toy_check.py` | 2,048 small accounts where the right answer is known by brute force | Move to `tests/` |
| `check_network.py`, `check_steps.py` | Run the network cases, check the rule file. With a second case file it shows what `network.py` still gets wrong | Move to `tests/` and `tools/` |

| In `checks/` | What it does |
|---|---|
| `run_all.py` | Runs everything side by side |
| `catalog_check.py` | Every call, parameter, list and paging rule against boto3. With AWS's permission files: every permission exists, only reads, and matches AWS's own table |
| `shape_check.py` | The lab's answers have exactly AWS's shape |
| `iam_random.py [how many] [seed]` | Random policies: rules that must hold for all of them |
| `order_check.py [accounts]` | Shuffles everything: same paths, same certainty, same choke points. Two functions with one role stay two |
| `redact_check.py` | Plants logins in every place where AWS lets people type text, in 18 shapes. None may survive |
| `store_check.py` | Twelve stories about joining scans: EC2 today and S3 tomorrow, something that changed five minutes ago, refused calls, a bucket made again under the same name, two accounts, a crash |
| `mutate_iam.py`, `mutate_network.py`, `mutate_store.py` | Break one rule on purpose (56, 51 and 14 times). At least one case must notice |
| `api_check.py` | The local door: wrong host, wrong origin, used code, no cookie |
| `claude_check.py` | The exact request to Claude, sent to a fake local server. Needs `anthropic` |
| `make_network_cases.py <output>` | Writes `research/network-cases.json` again |

To run `catalog_check.py` with AWS's permission files, download them first (public, no key):
`https://servicereference.us-east-1.amazonaws.com/v1/<service>/<service>.json`, all into one folder, then
`python checks/catalog_check.py <folder> <SecurityAudit policy as JSON>`.

## What it proved

- The lab has exactly 3 paths, and the model finds exactly 3.
- 44 variants with one change each give the expected number of paths. Refusing any single call never loses a path in silence
  and never makes a false one certain.
- Letting the rules ask for data gives the same result as reading everything first, for all 44 variants and all 33 refused
  calls, in at most 4 rounds.
- A scan reads again whatever it needs, so a bucket that was opened five minutes after the last scan is found. If facts of the last
  hour may be used as they are, an S3 scan after an EC2 scan makes 12 calls instead of 31 and finds the same paths. When AWS refuses
  to repeat a call, the paths stay visible but are no longer called confirmed.
- Logins planted in start scripts (plain, zipped, in several parts, Windows), function variables, stack parameters, tags and
  descriptions never reach the saved data. Placeholders and pointers to a secret store are not mistaken for logins.
- An identity that controls the whole account is followed no further. That gives one path to the account, not one per bucket.
- In 2,048 toy accounts, 316 have a real path: 0 false paths, 0 missed.
- 139 permission cases and 93 network cases, 0 wrong. Every deliberately broken rule is noticed.

## What it gets wrong

`network.py` judges 30 rare setups wrong: address lists we couldn't read, IPv6 only, rules of a load balancer, a server's second card
and more. They were found while the plan was written. See them with

```sh
python -B check_network.py ../research/network-cases.json ../research/network-cases-new.json
```

It must print `31 cases, wrong: 30`. The right answers are in the case file and in `../plan/05-network.md`, section 12. Steps 13, 14 and 26
write the rules. The model stays as it is. Other small differences: `../NOTES.md`, "Where the model and the plan differ".

## What it did not prove

- Nothing here has met a real AWS account. The first real scan will show things nobody thought of.
- `follow.py` and `store.py` were tried with the 12 lab steps, not with all 55.
- Speed with thousands of servers.
