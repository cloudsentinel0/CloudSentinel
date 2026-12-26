# 01. Repo, tools and rules for the code

Read this before step 1 of `../PLAN.md`.

## 1. What happens to the old code

Nothing old is deleted at the start. New code goes into new folders. When the new app does more than the old one, one
separate, approved step deletes the old parts.

| Old | What happens | When |
|---|---|---|
| `backend/`, `frontend/` | Stay as they are and keep working. No new features | Deleted in step 30 |
| `backend/scanners/*.py` | Not reused. They cut fields away with `--query` and turn a refused call into an empty list | Step 30 |
| `backend/skills/*` (8), `backend/agents/*` (4), `backend/checks/*` (8), `common_patterns.md`, `SKILLS_GUIDE.md` | Not needed any more. They told the AI what to look for in raw output. Code does that now. Their 80 ideas are mapped to the new attack steps in `06-attack-steps.md`, so nothing is lost | Step 30 |
| `CLAUDE.md`, `AGENTS.md` | Today they are the prompt of the old analyst. They become normal project instructions | Step 1 |
| `requirements.txt` | Replaced by `pyproject.toml` and `uv.lock` | Step 30 |
| `cloudsentinel.db` (on your disk, not in git) | Old scan history. It holds only AI output, no raw data, so nothing can be taken over | Asked about in step 30 |

**Why step 1 touches the old app.** `backend/analysis_bridge.py` and `backend/cloudsentinel.py` load `CLAUDE.md` and
`AGENTS.md` as the analyst's prompt. If we only rewrote those files, the old app would break, and if we left them, every
Claude Code session would keep reading "respond with valid JSON only". So step 1 moves the old text to
`backend/analyst_prompt.md` and changes three lines:

| File | Today | After |
|---|---|---|
| `backend/analysis_bridge.py:16-17` | `AGENTS_PATH`, `CLAUDE_PATH` in the project root | both point to `BASE_DIR / "analyst_prompt.md"` |
| `backend/cloudsentinel.py:273` | `PROJECT_ROOT / "CLAUDE.md"` | `Path(__file__).parent / "analyst_prompt.md"` |

Known side effect: the old app's Codex mode reads `AGENTS.md` by itself, so in that mode it reads the new text and has lost its
analyst instructions. The old screen preselects Codex, but the Codex program isn't installed on the owner's computer, so that mode
stops with an error there, before and after step 1. With Claude selected, nothing changed.

## 2. The new layout

```text
pyproject.toml            project, dependencies, tool settings
uv.lock                   exact versions of everything
README.md                 what it is, how to start it, what it can and can't see
CLAUDE.md                 rules for anyone (or any AI) who works on the code. AGENTS.md says "read CLAUDE.md"
src/cloudsentinel/        the backend, one Python package
web/                      the frontend
tests/                    all backend tests and saved test accounts
tools/                    small helper programs, never part of the app
docs/redesign/            research, plan, notes, mockup, working model
```

### Backend, file by file

One job per file. Aim for under 300 lines. The number in brackets is the build step that creates it.

```text
src/cloudsentinel/
  py.typed                empty, tells mypy that the package has types (1)
  __main__.py             the `cloudsentinel` command: start the app, open the browser (8)
  answers.py              three answers, how they join, refused data (2)
  ids.py                  ARNs, account numbers, partitions, stable names (2)
  errors.py               errors a person can act on: what happened, what to do (2)
  settings.py             every setting, its default and its meaning (3)
  scan.py                 one scan from start to end: collect, analyse, save, tell the screen (7)
  analyse.py              saved replies in, result out. No AWS, no database (16)

  aws/
    session.py            sign-in: profiles, regions, one client per service and region (4)
    caller.py             who are we, is it root, which account (4)
    problems.py           what went wrong while signing in, and what to do (4)

  collect/
    catalogue.yaml        every AWS call we may make (4)
    catalogue.py          reads and checks that file (4)
    scanner-policy.json   the read-only policy, made from it (4)
    asks.py               Ask, Reply, Status: what we ask and what came back (2)
    reader.py             AwsReader, LiveReader (5)
    replay.py             saved replies in place of AWS, for tests (5)
    together.py           many calls side by side, and a second chance (5)
    pages.py              follow pages until the end (5)
    errors.py             which AWS error means what (5)
    refusals.py           who refused, and what helps. Without the AWS library, so account/ may use it (9)
    lanes.py              speed limits per service (5)
    logins.py             what a login looks like (6)
    redact.py             where to look, and what stays in its place (6)
    follow.py             asks for what the rules want, round by round (7, 16)
    progress.py           events for the screen (7)

  store/
    schema.sql            all tables (3)
    db.py                 open, migrate, back up (3)
    replies.py            save and find AWS replies (3)
    key.py                the random key behind the fingerprints of logins (6)
    results.py            save and find results (17)
    marks.py              what the user marked: importance, own accounts, accepted risks (17)

  account/                turns replies into things: servers, roles, buckets
    picture.py            the newest usable replies of one account. Notes what is still missing (7, 16)
    first_look.py         things for the map while we read, and names that lead nowhere (7)
    network.py            builds the network record for `network/` (13)
    servers.py            servers, profiles, metadata, agent, start scripts (16)
    identities.py         users, groups, roles, policies, limits (16)
    buckets.py            buckets and their policies (16)
    secrets.py            secrets and parameters (22)
    keys.py               encryption keys, grants (16)
    functions.py          Lambda (23)
    databases.py          RDS and DynamoDB (25)
    disks.py              disks, snapshots, images (25)
    builders.py           launch templates, groups, stacks, clusters (26)
    outsiders.py          everybody outside the account that a policy names (24)
    coverage.py           what was read, refused, never tried, and what that affects (9)

  iam/                    "may X do A on R?" Knows nothing about AWS calls or the database
    document.py  match.py  conditions.py                       (10)
    request.py   principals.py  decide.py                      (11)
    calls.py     special.py     public.py                      (12)

  network/                "can traffic get from here to there?" Same: pure logic
    addresses.py          sets of IP ranges (2)
    net.py  gates.py  direct.py  ways.py                       (13)
    balancer.py  inside.py                                     (14)
    relays.py                                                  (26)

  knowledge/
    steps/*.yaml          the attack steps (16, 22 to 27)
    loader.py             reads and checks them (16)
    questions/            what the steps may ask: base, network, servers, permissions, identities, data, outsiders, builders (16, 22 to 27)
    pass_role.yaml        which service takes which role, and how (27)
    targets.yaml          what counts as valuable, and the words that hint at it (17). `targets.py` reads it
    findings.py           things worth fixing that are not a path (17)

  engine/                 finds and orders paths. Knows nothing about AWS
    rules.py  discover.py  rank.py  ways.py                    (15)
    status.py  choke.py                                        (15)
    keys.py  severity.py  group.py                             (17)
    compare.py            what changed since the last scan (20)
    result.py             the shape of everything that leaves the backend (17)
    onward.py             what somebody gets to from one server (17)

  outcome.py              from what is saved to a saved result. A scan ends with it, a mark repeats it (17)

  report/                 the finished result, in sentences (17)
    conclude.py           puts it together. The same input always gives the same bytes
    paths.py  servers.py  doors.py  things.py  checks.py
    gaps.py  notices.py   what we couldn't read, and what makes a result smaller than it could be
    accepted.py           is what the person said yes to still the same?
    words.py

  fixes/
    base.py               what a fix is (19)
    templates/            network, server, identity, bucket, sharing, login: one file per topic (19, 22 to 26)
    trial.py              try a fix on a copy, look again (19)
    policy.py             the smallest change to a policy's text (19)
    commands.py           build commands that are safe to paste (19)
    links.py  owner.py  ticket.py                              (19)

  explain/                AI text. Optional (21)
    facts.py  template.py  model.py  checks.py  prompt.md

  api/
    app.py                puts the API together, serves the built web files (8)
    context.py            what the routes work with (8)
    log.py                the log file: what was called and what broke, never what was in it (8)
    door.py               one-time link, cookie, host and origin checks (8)
    shell.py              wraps the app: headers, size limit, errors without details (8)
    runner.py             one scan at a time, in its own thread (8)
    routes/               session, scans, accounts, replies, export, fixes, explain, settings (8, 9, 17, 19, 21)
    events.py             live progress (8)
    schemas.py            shapes that only the API uses (8)
```

### Who may import whom

Arrows go one way. A test (`tests/test_imports.py`) fails when someone breaks this.

```text
answers, ids, errors, settings  <- everyone may use these, except as said here
iam, network                 -> answers, ids               nothing else. No AWS, no files, no database
engine                       -> answers                    nothing else
fixes                        -> answers, ids, iam, network.addresses, account, engine.result, collect.asks
                                                           never store or analyse: the analysis is handed in as a function
account                      -> answers, ids, iam, network, collect.asks, collect.catalogue, collect.refusals
knowledge                    -> answers, account, iam, network, engine.rules, collect.asks (the shape of a call)
analyse                      -> account, knowledge, engine, fixes, collect.asks
collect                      -> answers, ids, aws, store   never engine or knowledge
scan                         -> account, analyse, aws.caller, collect, store
store                        -> answers, ids, collect.asks, engine.result
explain                      -> answers, engine.result, engine.rules    never store, account or collect
__main__                     -> api, store, settings, collect.live
api                          -> scan, store, analyse, explain, settings, aws, collect.reader, collect.progress, fixes.trial, engine.result
```

Why it matters: the parts that decide (`iam`, `network`, `engine`) can be tested thousands of times a second without AWS,
and nobody can sneak a "quick AWS call" into a rule.

### Frontend

See `11-screens.md`, section 3.

### `tools/`, small helpers that are never part of the app

| File | What it does | Step |
|---|---|---|
| `check.py` | All checks side by side | 1 |
| `break_store.py`, `break_collect.py`, `break_scan.py`, `break_api.py`, `break_iam.py`, `break_network.py`, `break_engine.py`, `break_steps.py`, `break_fixes.py` | Break one rule at a time. A test must notice each (12, section 7) | 3, 4, 7, 8, 10, 13, 15, 16, 19 |
| `breaking.py` | What the break tools share: copy, break, run the tests | 3 |
| `make_policy.py` | Builds `scanner-policy.json` from the catalogue | 4 |
| `check_catalogue.py` | Does every call, parameter and list exist in boto3? | 4 |
| `anonymise.py` | Turns the owner's saved scan of the lab into a test account | 18 |
| `make_types.py` | Writes the frontend's types from the backend's shapes | 9 |
| `ai_eval.py` | The test set for AI text. Costs money, so only after a yes | 21 |

## 3. Tools and versions

Checked on 2026-12-24. All of these were installed together and work on Python 3.13.

| Job | Tool | Version | Why this one |
|---|---|---|---|
| Python | CPython | 3.13 | 3.14 is on the machine too, but 3.13 is what everything was tested on |
| Packages, virtual environment | uv | 0.11.7 | One fast tool, exact lock file |
| AWS calls | boto3 with `awscrt` | 1.45.8, 0.38.3 | Exact error codes, paging, no subprocess. `awscrt` lets it use `aws login` sessions |
| Web server | fastapi, uvicorn | 0.168.4, 0.58.0 | Types become the API description, live events are built in |
| Shapes | pydantic | 2.14.4 | Comes with FastAPI |
| YAML | pyyaml | 6.0.5 | Knowledge files |
| AI text | anthropic | 2.25.0 | Optional extra, only needed for AI text |
| Database | sqlite3 (built in) | 3.54 | No server to install. One account is a few megabytes |
| Tests | pytest, hypothesis, httpx | 9.2.0, 6.179.0, 0.29.0 | Hypothesis invents nasty inputs |
| Lint, format | ruff | 0.17.8 | One tool for both |
| Types | mypy (strict) | 2.5.0 | Catches "forgot the unknown case" |

**Why boto3 and not the AWS CLI any more:** the CLI gives one text error for many situations, starts a process per call, and
the old code cut fields away. boto3 gives the exact error code, so "refused" and "not set" can be told apart.

**Not used, on purpose:** Neo4j or any graph database (one account has about 1,500 things; accuracy comes from the rules, not
the database), an ORM (seven small tables), Celery or Redis (one scan at a time on one computer), moto (it knows only part
of our calls, so tests would test moto), LangChain (one request per explanation).

### `pyproject.toml`

```toml
[project]
name = "cloudsentinel"
version = "0.1.0"
description = "Finds real attack paths in an AWS account, with proof for every step. Read-only."
requires-python = ">=3.13"
dependencies = [
  "boto3==1.45.8",
  "awscrt==0.38.3",
  "fastapi==0.168.4",
  "uvicorn==0.58.0",
  "pydantic==2.14.4",
  "pyyaml==6.0.5",
]

[project.optional-dependencies]
ai = ["anthropic==2.25.0"]

[project.scripts]                                 # added in step 8, together with the program it starts
cloudsentinel = "cloudsentinel.__main__:main"

[dependency-groups]
dev = [
  "pytest==9.2.0",
  "pytest-xdist==3.9.0",
  "hypothesis==6.179.0",
  "httpx==0.29.0",
  "ruff==0.17.8",
  "mypy==2.5.0",
  "types-pyyaml==6.0.12.20261223",
  "boto3-stubs-lite[essential]==1.45.8",
]

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build]
artifacts = ["src/cloudsentinel/web_dist/**"]     # built pages are not in git, so they must be named here

[tool.hatch.build.targets.wheel]
packages = ["src/cloudsentinel"]

[tool.pytest.ini_options]
testpaths = ["tests"]
# importlib: two folders may both have a test_errors.py
addopts = "-q --strict-markers --import-mode=importlib"
markers = [
  "slow: takes more than a second",
  "row(number): covers this row of the edge-case table in docs/redesign/plan/12-tests.md, section 8",
]

[tool.ruff]
line-length = 110
target-version = "py313"
extend-exclude = ["backend", "frontend", "docs"]     # the old app and the working model keep their own style

[tool.ruff.lint]
select = ["E", "F", "I", "B", "UP", "SIM", "RUF", "S", "PTH", "TID"]

[tool.ruff.lint.pycodestyle]
max-line-length = 120     # code is wrapped at 110 by the formatter. This is for comments

[tool.ruff.lint.per-file-ignores]
"tests/*" = ["S101"]
"tools/*" = ["S603"]     # these start our own checks, never a command from outside

[tool.mypy]
strict = true
packages = ["cloudsentinel"]
```

Tried on 2026-12-25 in an empty folder: it installs, and ruff, mypy, `pytest -n auto` and the `cloudsentinel` command are all
green. Three things are easy to miss:

- `.python-version` holds `3.13`, or uv takes the newest Python it finds.
- Without an empty file `src/cloudsentinel/py.typed`, mypy refuses to check the package.
- `boto3-stubs-lite` can't tell what `session.client("ec2")` returns. Where one fixed client is used, write its type
  (`client: EC2Client = ...`, imported under `if TYPE_CHECKING:`). The reader picks calls by name, so there it is `Any` at the edge.

### Commands

| What | Command |
|---|---|
| Install | `uv sync --all-extras` |
| All checks, side by side | `uv run python tools/check.py` |
| Tests only | `uv run pytest -n auto` |
| Start the app | `uv run cloudsentinel` |
| Start with the live web server | `uv run cloudsentinel --dev` and `npm run dev` in `web/` |

`tools/check.py` runs ruff, mypy, the fast tests and the slow tests at the same time and prints one line for each, like
`reference/checks/run_all.py` does today.

## 4. `CLAUDE.md`, the new text

`AGENTS.md` gets one line: `Read CLAUDE.md. It holds the project rules.`

```markdown
# CloudSentinel

Finds real attack paths in an AWS account and proves every step. It only reads AWS.

Start here: `docs/redesign/NOTES.md` (where we are), then `docs/redesign/PLAN.md` (what to do next).

## How we work
- One step of the plan at a time. Ask before each one. A yes to one step is not a yes to the next.
- Never run a scan or any AWS call. Only the owner does that, from the browser. Tests use saved or made-up accounts.
- When a step is done and its checks pass, commit and push it to the branch `redesign`, before the next step starts. Never to `main`
  unless the owner says so. The repo is public: search for private data first.
- New UI needs an approved mockup.
- At the end of each step: run `uv run python tools/check.py`, update `docs/redesign/NOTES.md`, and show what changed.
- Explain new ideas in plain words. The project is also for learning.

## What must always be true
- Three answers: denied, unknown, allowed. Something we could not read is never "not there".
- Code decides. AI only writes text about decisions that are already made.
- Every yes carries its proof: which saved reply, which place in it.
- Every AWS call is in `collect/catalogue.yaml` and only reads. No contents are ever read: no files, secret values, parameter values.
- Logins are taken out before anything is saved. AWS keys are never saved, logged or shown.
- `iam/`, `network/` and `engine/` stay pure: no AWS, no files, no database.
- We never say "safe", "secure" or "unused". We say what we checked and what we didn't.

## Code
- Python 3.13, typed, ruff and mypy clean. TypeScript strict, Biome clean.
- Small files with one job. Names in plain words: server, door, identity, step, path, reply.
- A comment says why, not what.
- A bug gets a test that fails first.
- No real account numbers, names or scan output in the repo. Test accounts use 111122223333 and `acme`.
```

## 5. Rules for the code

1. **Types first.** Every function that crosses a file has types. `Any` only at the edge where AWS JSON comes in.
2. **Data that doesn't change.** Dataclasses are `frozen=True, slots=True`. An analysis never edits its input.
3. **Errors.** Three kinds only: `UserProblem` (sign-in expired, wrong region: shown as text with a next step), `NotRead`
   (data was refused, handled by `guarded`), and everything else (a bug: logged with a number, shown as "Something broke").
   Never `except Exception: pass`.
4. **Time.** Always UTC, always with a time zone, always passed in as an argument. Pure code never asks for the current time.
5. **Order.** Everything that is shown or saved is sorted by a fixed rule, so the same input gives the same bytes.
6. **Texts for people** live next to the thing they describe (a step's sentence is in its YAML, an error's text in its class).
7. **Logging** goes to a file in the data folder: call name, status, time. Never contents, never keys, never policy text.

## 6. `.gitignore`, added lines

```text
# The scanner's data must never end up in git, wherever someone puts it
*.sqlite
*.sqlite-wal
*.sqlite-shm
raw/
hash.key
# Built web files
src/cloudsentinel/web_dist/
.hypothesis/
.mypy_cache/
.ruff_cache/
.pytest_cache/
```

## 7. Automatic checks on GitHub

Small and optional: one workflow that runs `tools/check.py` and the web checks on each push. Actions are pinned by commit
hash. It holds no secrets and never touches AWS. It only starts to matter once something is pushed, so it is part of step 1
only if the owner says yes to it.
