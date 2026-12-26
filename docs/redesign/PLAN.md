# CloudSentinel: the build plan

This file says what we build, why, and in which order. The details live in `plan/00` to `plan/12`. Read `NOTES.md` first:
it says which step is next.

**Status:** waiting for the owner's yes to the look (`mockup/index.html`) and to step 1. No product code has been changed.

## 1. What we build

You pick a service (EC2 first) and a region. CloudSentinel reads what is there with read-only access, follows what it is really
connected to, and shows how an attacker could get from the internet to your data. Every arrow has proof. Every path has a fix
that was tried on a copy first.

```text
internet  ──port 8080──►  server  ──its credentials──►  role  ──s3:GetObject──►  bucket with customer data
           security group          instance profile             role policy
```

- **Code finds the paths.** The same account always gives the same answer.
- **AI only writes text**, and only if you switch it on. More can come later, once we can measure it.
- **Accuracy before speed.** A slow scan is fine. A wrong answer isn't.
- **"I couldn't read it" is an answer of its own.** It never looks like "it's not there".

## 2. How a scan works

Your idea, step by step, with the numbers from the test lab (one server, one role, three buckets):

| | What happens | In the lab |
|---|---|---|
| 1 | You pick a sign-in, a region and EC2 | |
| 2 | We ask AWS who we are and which regions are on | |
| 3 | **Read EC2 and everything around it**: servers, addresses, security groups, networks, load balancers, and all roles with their permissions | Round 1: 15 calls |
| 4 | Our rules look at what we have. Each rule that needs more says exactly what: "this role may read bucket X, so I need X's policy" | |
| 5 | **Read only that**: bucket policies, the load balancer's targets, never a whole service "just in case" | Round 2: 14 calls |
| 6 | Look again. New things found? Read again. Nothing new? Done | Round 3: 1 call |
| 7 | **Compare with our knowledge base** of 55 attack steps. Steps that fit together become a path | 3 paths |
| 8 | Read the facts behind each path once more, so we never show something that was just fixed | |
| 9 | Save it all, show paths, proof and fixes | |

**How deep do we go?** No fixed number was ever agreed. The whiteboard shows 3 to 4 levels, and most paths are that long. But a
hard stop at 4 would quietly miss real ones: internet, server, role, bucket is already 4, and one role that switches to another
makes it 5. So we **follow connections until nothing new turns up**. The lab needs 3 rounds, its worst variant 4. A safety stop
at 6 rounds exists (it is a setting), and if it is ever hit, the screen says so.

**Which services are "connected"?** That is a result, not a list we write by hand. A bucket is read because a role can reach it,
a database because a server can connect to it.

**One addition to your idea.** You said: if the server is connected to one bucket, read that bucket. The connection has two ends,
though. A bucket's own policy can let the role in, or the whole world, without a word about it on the role's side. So we read the
policy of every bucket (one small call each) and go deeper only where something lets somebody in. We never open the files.

**EC2 today, S3 next week.** Every reply is saved with its time, and all scans of an account work on one picture. A new scan reads again
whatever it needs, also from other services, so nothing that changed in between is missed. What earlier scans saved fills in when AWS
refuses a call, lets a scan go on that was cut off, and shows what is new and what is gone. If big accounts take too long, a setting
lets a scan use recent facts as they are, and the result then says so. Details: `plan/02`.

## 3. What a result can look like

| Way in? | Something behind it? | We show |
|---|---|---|
| Yes | Yes | **An attack path** |
| Yes | No | **An open door**: worth closing, not a path |
| No | Yes | **Closed**: what holds it shut, and what would be reachable if it opened |
| No | No | **Quiet**, and what to scan next |

If a step couldn't be checked, the path is "possible" and says what is missing.

## 4. The parts

```text
 browser                web/        Start, Scan, Servers, one server, What we read
    │  this computer only, no AWS keys
 api/                               one-time link, cookie, live progress
    │
 scan.py ─────────── one scan from start to end
    │                                                     ┌─────────────────────────────┐
 collect/   read ──► take logins out ──► store/  SQLite ──┤ account/  turns replies into │
    ▲                                                     │           servers, roles ... │
    │                                                     │ iam/      may X do A on R?   │
    │   "I still need the policy of bucket X"             │ network/  can traffic get in?│
    └─────────────────────────────────────────────────────┤ knowledge/ the 55 steps      │
                                                          │ engine/   joins them to paths│
                                                          └──────────────┬──────────────┘
                                        fixes/  try it on a copy ◄───────┤
                                        explain/  AI text, optional ◄────┘
```

| File | What it holds | Needed in step |
|---|---|---|
| `plan/00-shapes.md` | Names, shapes, settings, API list. **Wins if two files disagree** | all |
| `plan/01-repo-and-tools.md` | Old code, new folders, versions, rules for the code | 1 |
| `plan/02-data-and-storage.md` | What we save, how scans join | 3, 7 |
| `plan/03-collector.md` | Signing in, reading, errors, speed, taking logins out | 4 to 7 |
| `plan/04-permissions.md` | "May X do A on R?" | 2, 10 to 12 |
| `plan/05-network.md` | "Can traffic get from here to there?" | 13, 14, 26 |
| `plan/06-attack-steps.md` | The knowledge base: 55 steps, 49 questions | 16, 22 to 27 |
| `plan/07-path-engine.md` | Finding, ordering, rating and comparing paths | 15 to 17, 20, 28, 29 |
| `plan/08-fixes.md` | Fixes and how they are tried | 19, 22 to 27 |
| `plan/09-ai-text.md` | AI text, its checks and its limits | 21 |
| `plan/10-api.md` | The local API | 8, 9, 17, 19, 21 |
| `plan/11-screens.md` | Look, parts, every screen | 9, 18 to 21 |
| `plan/12-tests.md` | Tests, all edge cases, the owner's lab scans | all |
| `reference/` | A small working model of the hard parts. Not product code. Its network part still gets 30 rare cases wrong, all listed in `plan/05`, section 12 | |
| `research/` | Why, with sources. 139 permission cases, 93 network cases and 31 new ones | |

## 5. Decisions

| Decision | Why |
|---|---|
| New code in new folders. The old app keeps working until step 30 deletes it | You always have something that runs |
| **The old skill files, agent prompts and check lists go.** Their 80 ideas are mapped in `plan/06` | They told an AI what to look for. Code does that now |
| Python 3.13 with FastAPI and **boto3** instead of the AWS CLI | boto3 gives exact error codes, so "refused" and "not set" can be told apart |
| **SQLite, no Neo4j.** The graph is built in memory | One account is small. Accuracy comes from the rules, not from the database |
| React with Vite and TypeScript, a new look built from proven parts | Frontend is a solved problem. See `plan/11` for each part and its licence |
| The attack steps are data files, the questions they ask are code | A new step is a few lines, and it is checked when it is loaded |
| pathfinding.cloud is one source of steps, not the filter | The lab's role matches none of its 93 AWS entries, yet the lab has 3 paths |
| An identity that controls the whole account ends the path | Otherwise one problem gives a hundred paths |
| Read-only. We never change your account | A scanner that can write is a much bigger risk |
| Only this computer can open the app, and AWS keys are never typed into it | The old API let any website call it and took keys in headers |
| This replaces the earlier roadmap idea of a second AI that joins the results of several scans | The rules join them now, with proof |

## 6. How to work through the steps

**The owner says "do step N".** One step at a time. A yes to one step is not a yes to the next. The big steps come in pieces, and each
piece counts as a step of its own: own yes, own check, own stop.

| Step | Pieces |
|---|---|
| 9 | **a** folder, colours, types, session. **b** Start and "Set up read access". **c** Scan. **d** "What we read" |
| 16 | **a** servers, identities, buckets and keys from saved replies. **b** the loader, 4 attack steps and their questions. **c** the analysis, and rules that ask for data |
| 18 | **a** the map's logic, no screen. **b** the servers page. **c** one server with map and proof. **d** the other states, marks, many servers |
| 19 | **a** trying fixes on a copy, with switches. **b** the fix itself: commands, undo, who manages it. **c** the five states of a fix |
| 20 | **a** "Since your last scan". **b** past scans |
| 21 | **a** settings and "Forget this account". **b** AI text |
| 23 | **a** giving yourself more rights. **b** starting something with a stronger role |
| 25 | **a** databases and tables. **b** disks, snapshots and images. **c** logins found in scripts and settings |
| 26 | **a** more doors. **b** templates, stacks and containers |

At the start of a step:
1. Read `NOTES.md`, the step below, `plan/00-shapes.md` and the files the step names. Not more.
2. Say in three lines what will be built, and ask if anything in the step is unclear or looks wrong.

While building:
3. Look at `reference/` for how it was solved, then write it properly: types, names, proof for every answer.
4. Write the tests with the code. A bug gets a test that fails first.
5. If the plan turns out to be wrong, stop and say so. Don't quietly do something else.

At the end:
6. Run `uv run python tools/check.py` and show the result, also when something fails.
7. Go through "Done when" in the plan file, point by point.
8. Update `NOTES.md`: what was done, what was decided, what surprised us, which step is next.
9. Commit and push the step to the branch `redesign`.
10. Explain the one idea of the step in plain words. Then stop.

Never: run a scan or an AWS call (only the owner does, from the browser), push to `main` without being asked, add a package
that isn't in the plan without asking.

## 7. The steps

Size: S, M or L compares the steps with each other. "You" is the owner.

### Part A. A base that runs

**1. Clean workspace** (S, `plan/01`)
- Build: `pyproject.toml`, `uv.lock`, `src/cloudsentinel/`, `tests/`, `tools/check.py`, `.gitignore`, the new `CLAUDE.md` and
  `AGENTS.md`. Move the old analyst text to `backend/analyst_prompt.md` and point three lines of the old app to it.
- Tests: import rules, `check.py` runs, the old app loads exactly the same prompt text as before.
- Done when: `uv run python tools/check.py` is green in an almost empty project.
- Ask: may the 22 cache files under `frontend/.vite/` leave git? They were added by mistake.

**2. Three answers and address sets** (S, `plan/04` section 2, `plan/05`)
- Build: `answers.py`, `ids.py`, `errors.py`, `network/addresses.py`, `collect/asks.py`.
- Tests: every pair of answers, unread data can't be used by accident, 10,000 random address sets against Python's own library.
- You learn: why "unknown" needs its own value, and why a sure no beats it.

**3. Storage** (M, `plan/02`)
- Build: `settings.py`, `store/schema.sql`, `store/db.py`, `store/replies.py`.
- Tests: the twelve storage stories (which reply counts), a crash in the middle, a second program at the same time, a newer database file.

### Part B. The first real scan

**4. Call list and sign-in** (M, `plan/03` sections 2 to 4)
- Build: `collect/catalogue.yaml` (128 calls), `collect/catalogue.py`, `aws/session.py`, `aws/caller.py`,
  `tools/check_catalogue.py`, `tools/make_policy.py`.
- Tests: every call exists in boto3 and only reads, every sign-in problem has a text with a next step.

**5. The reader** (M, `plan/03` section 5)
- Build: `collect/reader.py`, `pages.py`, `errors.py`, `lanes.py`.
- Tests: paging, refused in the middle of paging, slowed down by AWS, stopped, a call that the test account doesn't know fails the test.

**6. Taking logins out** (S, `plan/03` section 8)
- Build: `collect/redact.py`.
- Tests: 18 kinds of logins in every place they can sit, and ordinary text that must stay.

**7. The scan job** (M, `plan/03` sections 6 and 7, `plan/02` section 5)
- Build: `account/picture.py`, `collect/follow.py` (round 1), `collect/progress.py`, `scan.py`, the saved lab account.
- Tests: the lab is scanned from saved replies, stop at every point, two regions, an account that refuses everything.

**8. The local API** (M, `plan/10`)
- Build: `api/app.py`, `shell.py`, `door.py`, `runner.py`, `events.py`, `schemas.py`, `routes/`, `__main__.py`.
- Tests: a foreign website, a wrong host, a used one-time link and a missing cookie are all turned away. Live progress survives a reload.

**9. Web base with Start, Scan and "What we read"** (L, `plan/11`)
- Needs: your yes to the look. Build: `web/`, `tools/make_types.py`, `account/coverage.py` and its route.
- Tests: every state of the three screens, keyboard, phone width.
- **You run the first real scan from the browser.** We compare "What we read" with your AWS console.

### Part C. The first real path

**10. Permissions, part 1** (M, `plan/04`): `iam/document.py`, `match.py`, `conditions.py`. 70 of 139 cases right, 0 wrong.

**11. Permissions, part 2** (M): `iam/request.py`, `principals.py`, `decide.py`. 106 of 139 right, 0 wrong.

**12. Permissions, part 3** (M): `iam/calls.py`, `special.py`, `public.py`. 139 of 139. All 56 rules that we break on purpose are noticed.
- You learn (10 to 12): how AWS really decides, which is the most useful thing in this project.

**13. Doors from the internet** (M, `plan/05`): `network/net.py`, `gates.py`, `direct.py`, `ways.py`, `account/network.py`. 64 of 124 cases
right, 0 wrong. Nine of them are new: the working model still gets them wrong.

**14. Load balancers, and from server to server** (M, `plan/05`): `network/balancer.py`, `inside.py`. 108 of 124, 0 wrong. The other 16 come
with step 26.

**15. The path engine** (M, `plan/07`): `engine/rules.py`, `discover.py`, `rank.py`, `ways.py`, `status.py`, `choke.py`.
- Tests: 2,048 toy accounts against brute force. No false path, no missed path.

**16. Rules meet the account** (L, `plan/06`, `plan/07`)
- Build: `account/servers.py`, `identities.py`, `buckets.py`, `keys.py`, `knowledge/loader.py`, the first 4 attack steps and their
  questions, `analyse.py`, `collect/follow.py` complete (rules ask for data).
- Done when: the saved lab gives exactly its 3 paths, 41 of its 44 variants have their final numbers (the other three wait for steps 22
  and 23), and reading in rounds gives the same as reading everything.

**17. Results** (M, `plan/07`, `plan/10`)
- Build: `engine/result.py`, `keys.py`, `severity.py`, `group.py`, `knowledge/findings.py`, `targets.yaml`, `report/`, `outcome.py`,
  `store/results.py`, `store/marks.py`, the result routes and the export.

**18. Servers, one server, and the proof** (L, `plan/11`)
- Build: the servers page, the light map, ways in, what is behind it, the proof sheet.
- **You put up the lab and scan it.** It must show exactly 3 paths. Then we change one thing at a time (`plan/12` lists 12 scans)
  and see if the answer changes the way it should.

*From here on it is a useful tool. Everything after this makes it wider.*

### Part D. Fix, compare, explain

**19. Fixes** (L, `plan/08`): `fixes/`, the first templates, "Try a fix before you make it" on the server page.

**20. What changed since last time** (M, `plan/07`): `engine/compare.py`, "since your last scan" on the screens. A path only counts as
gone if everything behind it was read again.

**21. AI text and settings** (M, `plan/09`, `plan/11`): `explain/`, the settings page, "forget this account".
- Needs: your yes before the test set is run, because it costs a little money.

### Part E. More attack steps

Each of these adds attack steps, their questions, their fixes and one test account per step (`plan/06`, `plan/08`).

| Build step | Adds | Attack steps |
|---|---|---|
| **22** (M) | Leaked keys (off by default), Systems Manager, switching roles, administrators, secrets, parameters | 7 |
| **23** (L) | Giving yourself more rights, starting a server or function with a stronger role | 15 |
| **24** (M) | Outside accounts and buckets: who else is let in, writing, public writing, rewriting a bucket's policy | 5 |
| **25** (L) | Databases, tables, disks, snapshots, images, logins found in start scripts and settings | 15 |
| **26** (L) | More doors (Global Accelerator, CloudFront), start templates, stacks, containers | 8 |
| **27** (M) | Any other service that can carry a role | 1 |

### Part F. More starting points, and tidy up

**28. S3 as a start** (M, `plan/07`): who can reach this bucket, from where. Same rules, other view.

**29. IAM as a start** (M, `plan/07`): what can this identity do in the end.

**30. Delete the old app** (S, `plan/01`): `backend/`, `frontend/`, `requirements.txt`. We look at the old scan history on your disk
together before anything of it goes.

**31. Ready for others** (M): README, licence, install by one command, signed releases, a run on a computer that never saw it.

## 8. Bigger scale

Built in from day one, because it is expensive to add later: every record carries account, region and time, accounts never mix,
rules don't know where data comes from, results can be rebuilt from saved replies.

| Size | What changes | What stays |
|---|---|---|
| One person, one laptop (this plan) | | |
| A company with many accounts | One read-only role per account, scans run side by side, PostgreSQL instead of SQLite, users and rights | Rules, engine, screens |
| A service for many companies | The reading part runs at the customer, separate storage per customer, an own security review | Rules, engine |

`research/05-scale.md` has the details. Neo4j would only make sense if people should write their own graph questions.

## 9. After version 1

In this order of value: more services as a start (Lambda, RDS, secrets), server to server movement, checking Terraform files before
they are applied (same rules, other input), scheduled scans, a pull request with the fix, a risk number over time, reports for CIS
or SOC 2, AI that answers questions about a result. Each needs its own small plan.

## 10. What is proven, and what isn't

| Proven with the working model, without AWS | Not proven until you scan for real |
|---|---|
| 139 permission cases, 93 network cases, 44 lab variants, 2,048 toy accounts: no wrong sure answer | Real replies look like AWS's documentation says |
| Broken rules are noticed: 56 permission, 51 network, 14 storage | Real refusals, slow replies and limits |
| Reading in rounds gives the same as reading everything, also with 33 refused calls | All 55 steps together in a real account |
| Joining scans, taking logins out, the local API's door | Speed with thousands of servers |
| Every fix of the lab was tried on a copy | The glass look in Safari and Firefox, and on slower computers |
| The same data in any order gives the same paths | The 31 new network cases against AWS's own pages |

**Writing the plan found three mistakes in the model,** which is what a model is for. The search treated two functions with one role as one
(fixed). A server that is stopped still had paths (fixed). And 30 rare network setups were judged wrong: those are now test cases, and steps
13, 14 and 26 write the rules for them.

## 11. What only you can do

| What | When |
|---|---|
| Open `mockup/index.html` and say yes or what should change | before step 9 |
| Say "do step 1" | now |
| Run the scans, from the browser | after steps 9, 18, and at the end of each later part |
| Put up the lab and **take it down again** afterwards. It is open to the internet on purpose, and it costs money | step 18 |
| Say yes or no to a small test bill for AI text | step 21 |
| Choose a licence | before step 31 |
