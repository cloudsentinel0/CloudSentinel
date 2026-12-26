# CloudSentinel redesign: running notes

Read this file first, before any work on the redesign. Update it at the end of every step.
It must never hold AWS keys, real scan output, real account numbers or personal details.

| File | What it holds |
|---|---|
| `NOTES.md` | This file: where we are, what was decided and why, what is still open, a dated log |
| `PLAN.md` | What we build, in which order, and the rules for each step. Start here after this file |
| `plan/00` to `plan/12` | The details: shapes, tools, storage, reading, permissions, network, attack steps, engine, fixes, AI text, API, screens, tests |
| `research/` | Seven research reports with sources, 139 permission cases, 93 network cases, and 31 new network cases that the model still gets wrong |
| `reference/` | A small working model that proves the hard ideas. Not product code. Its `README.md` says how to run it |
| `mockup/` | The new look. Open `mockup/index.html`. Accepted on 2026-12-25, changes are still possible |

## Where we are

- **Stage:** the owner approved the plan on 2026-12-25. Steps 1 to 17 are built, and all checks pass. Of step 9 only the owner's
  first real scan is open.
- **Next step:** 18, the pages for servers and proof. It needs its own yes. Steps 10 to 17 were approved in one go on 2026-12-25.
  The owner said "later" on 2026-12-25.
- **`main`:** steps 1 to 17 were merged into it on 2026-12-25, with every commit. Each further merge needs its own yes.
- **Later:** the owner has no AWS account at hand now. The first real scan waits for one. Only then does 9 go into `STEPS_DONE`.

## The idea in five lines

1. The user picks a service (EC2 first) and a region, with read-only access.
2. We read that service, then follow its real connections: server to role, role to the exact bucket it can read, and so on until nothing new turns up.
3. Code compares what we read with our knowledge base of attack steps, and joins the steps that really fit together into a path.
4. Every arrow in a path carries the setting that proves it. What we could not check is shown as "unknown", never guessed.
5. The screen shows the path, the proof and a tested fix. AI only writes the explanation.

## How we work

- One small step at a time. Each step is approved before it starts. Approval of one step is not approval of the next.
- Only the owner runs scans against AWS, from the browser. Tests run on saved or made-up data.
- Mockups are approved before new UI is built.
- Every finished step is committed and pushed to the branch `redesign` before the next one starts, so each step can be undone.
- Accuracy comes before speed. A slow scan is fine, a wrong answer is not.
- The project is a way to learn. When something is worth understanding, explain it.

## Decisions

"Owner" means the owner said it. "Plan" means it was proposed in the plan, which the owner approved on 2026-12-25.

| Date | Who | Decision | Why |
|---|---|---|---|
| 2026-12-24 | Owner | Code finds the paths. AI writes text only in version 1 | Same input must give the same answer, with proof. AI can do more later, once we can test it |
| 2026-12-24 | Owner | It is a full redesign. Any backend or frontend file may be replaced | The old pipeline sends raw output to a model and hopes. The old screens were not good enough |
| 2026-12-24 | Owner | Accuracy is the main thing, time doesn't matter | |
| 2026-12-24 | Owner | Earlier scans must still be there when another service is scanned later | EC2 today and S3 tomorrow must connect |
| 2026-12-24 | Owner | The old skill files aren't needed in the new design | They only told the AI what to look for in raw output. Code does that now. They go in step 30, because the old app still loads them |
| 2026-12-24 | Owner | The look must be of today: glass, like the newest products, built from things that exist | Frontend is a solved problem |
| 2026-12-24 | Plan | Three answers everywhere: denied, unknown, allowed | "Could not read" must never look like "not there" |
| 2026-12-24 | Plan | SQLite for storage, the graph is built in memory. No Neo4j | One account is small. Accuracy comes from the rules, not from the database |
| 2026-12-24 | Plan | Read-only access. We hand over a tested fix, the owner applies it | A scanner that can write is a much bigger risk |
| 2026-12-24 | Plan | boto3 instead of the AWS CLI | Exact error codes, so "refused" and "not set" can be told apart |
| 2026-12-24 | Plan | New code in new folders (`src/`, `web/`, `tests/`). The old app stays until step 30 | There is always something that runs |
| 2026-12-24 | Plan | The rules ask for the data. No list of connected services, no fixed depth, a safety stop at 6 rounds | A hard stop at 4 hops misses real paths without saying so |
| 2026-12-24 | Plan | An identity that controls the whole account is followed no further | One problem gave eight paths in the lab, now it gives one |
| 2026-12-24 | Plan | Every fact is saved with its time and joined by fixed rules (`plan/02`) | A deleted and re-created bucket must never look public because the old one was |
| 2026-12-25 | Plan | Every scan reads again whatever it needs. Using recent facts as they are is a setting, off by default | With one hour as the limit, a bucket opened five minutes after a scan would have been missed without a word |
| 2026-12-25 | Owner | Each step gets its own commit and push | To see the history and to go back at any time |
| 2026-12-25 | Owner | Three design skills may be installed before step 9: `emilkowalski/skills`, `vercel-labs/agent-skills@web-design-guidelines`, `shadcn-ui/ui@shadcn` | They help while building the screens |
| 2026-12-25 | Owner | The look of the mockup is fine to build with. More comments may come | |
| 2026-12-25 | Plan | At most two fixes stand in front of a path: the best that stops it now, the best that fixes the cause | A long list of fixes helps nobody |

## Open questions

- Licence for the project, and open or closed source (before step 31).
- Whose AI account pays for the explanations when other people use the tool.

## What the research taught us

- **01 EC2 data:** 54 kinds of calls describe an instance and everything around it. The internet can come in through more doors than "public IP plus open port": load balancers, CloudFront private origins, Global Accelerator, IPv6, SSM.
- **02 IAM decisions:** AWS permission checks can be written as one small function with three answers. 139 worked cases test it.
- **03 Attack steps:** 21 ways into a server and 20 ways out, each with its exact conditions and look-alikes that are not real.
- **04 Path model:** attackers collect things (a server, a role, a key). A path is a chain of steps where each step names who does it. One arrow per permission gives hundreds of false paths.
- **05 Scale:** one account fits on a laptop. What matters on day one is saving full identity, time and coverage with every record.
- **06 Fixes:** test each fix on a copy of the saved data. Never call something "safe" or "unused".
- **07 Frontend:** glass works in a browser if only floating things are glass and long text sits on a plain plate. The parts we use, with version and licence, are listed there.

## What the working model taught us

- **Lab:** exactly 3 paths. Closing port 22 alone, or 8080 alone, or 3306 alone closes none of them. All three together close 2 of 3. The third needs the public bucket statement gone.
- **Refused calls:** at first a refused call silently removed paths. Now unread data raises an error when it is used, and that becomes "unknown" with the name of the call.
- **Several ways:** listing only the best proof hid 1 of 3 paths. Now all different ways are listed, up to 25, and it says when it stopped.
- **Made-up names:** the probe for "is this an administrator" must use a name that exists nowhere, or it hides a real refusal.
- **ARNs without an account number** (buckets): whoever asks must say who owns the thing. Guessing gave wrong answers.
- **Tests need tests:** breaking rules on purpose found holes in the permission, network and storage tests.
- **Order matters until you prove it doesn't:** two functions with the same role counted as one step, so the same account in another order could say "possible" instead of "confirmed". Fixed, and `order_check.py` shuffles everything now.
- **Writing down edge cases finds mistakes:** 30 rare network setups were judged wrong, a stopped server still had paths, and old bucket facts could hide a new hole.

## Where the model and the plan differ

The plan is right in all of these.

- **Network:** cases N94 to N124 (N95 is a guard). `research/network-cases-new.json`, `plan/05`, section 12.
- **Made-up names:** in the plan `new` is one name for a whole step, and stronger copies end in `#admin` or `#in:group`. The model still writes `+` (`plan/06`).
- **Database login with IAM** (`RDS-IAM-LOGIN`) gives at most "possible". `steps.yaml` doesn't mark that yet (step 25).
- **Three gaps in `steps.yaml`:** listing functions also shows their settings (step 25), a running ECS task can get another role, and a change set can start a stack with a role (both step 26).

## What building taught us

- **Step 1:** the old app preselects Codex, which the plan had wrong (`plan/01`, section 1). With Claude selected it works as before.
- **Step 1:** a test lock must also write down what it blocked. Code in a thread can swallow the error, and the test would pass.
- **Step 1:** the lock can't see connections made in C (`awscrt`) or by programs a test starts. They find no keys, but keep it in mind
  in step 4.

- **Step 2:** `NOT` of a blind unknown must not stay blind, or a possible path vanishes when a Deny couldn't be read. The model keeps it blind.
- **Step 2:** the model calls `10.0.0.0/8` "a large part of the internet". Only public addresses count now.
- **Step 2:** `match x: case {...}` quietly skips data we don't have. Everything else raises, even `isinstance(x, dict)`.
- **Step 3:** "keep the last 30 scans" alone would have thrown away the only S3 scan after thirty EC2 scans. What counts right now is always kept,
  refusals too, or "we couldn't check it again" would turn into "nothing happened since".
- **Step 3:** SQLite keeps the comments of `schema.sql` in the database file. Harmless, but a search for `111122223333` finds one.

- **Step 4:** an ended `aws login` already fails while the client is being made, before any call. Every `client()` stands inside the `try`.
- **Step 4:** boto3 asks for a second-factor code in the terminal and waits. In an app with a browser that looks like a freeze.
- **Step 4:** users and roles can be made again under the same name too, not only buckets.
- **Step 5:** boto3 repeats a call nine times when the sign-in has expired. That looks like a freeze, so we stop it after one repeat.
- **Step 5:** boto3's list of services per region has gaps. "Not in the list" alone never means "doesn't exist here".
- **Step 5:** answering boto3 at the last moment before sending tests more than botocore's `Stubber`: reading the reply, and its own
  repeats, stay real. The `Stubber`'s check of shapes is used for the saved accounts.
- **Step 6:** the working model missed whole places: the secret header between CloudFront and a load balancer, start commands of functions,
  new database passwords. Comparing with AWS's own list of sensitive fields found them, not thinking harder.
- **Step 6:** the test that plants a login in every field found one that all single tests had missed (`pwd: ...` in a description).
- **Step 6:** a text that is shortened before it is cleaned can keep half a token.
- **Step 7:** the made-up lab had buckets that were younger than the replies about them. Storage drops such replies, rightly. Without a new
  test for the dates, the bucket policies would have been missing in step 16 without a word.
- **Step 7:** a bucket that is deleted while we read needs its list read again. Otherwise the policy we knew from yesterday stays.
- **Step 7:** the account must be checked again at the start of a scan, before the first reply is saved. A profile can lead somewhere else
  than when the person clicked "check".
- **Step 7:** counted in calls, events and looks at the clock, a scan of the lab has 82 moments. So Stop is tested at every one, which is
  better than 50 random ones.
- **Step 8:** tests that start the real program must be told where the code is. Mine ran the installed copy, so 8 broken rules went
  unnoticed until I looked at why.
- **Step 8:** a test that fails now and then makes a broken rule look noticed. One race in a test hid three holes. So when a test turns out to be
  shaky, all broken rules of that part must run again after the repair.
- **Step 8:** a web server has many ways to repeat an error: its own log, Python's log when the disk is full, the 500 page, the text for wrong
  input. Each one needed its own test with a planted key.
- **Step 8:** uvicorn sends Ctrl+C once more to the program when it is done. Without care, that ends us before the scan is saved.
- **Step 8:** on a Mac, two programs can share a port: one on all addresses, one on `127.0.0.1`. So we knock before we open ours.
- **Step 9a:** a refusal can answer a call from before a new link was opened. If the page believes it, it throws out a good connection. So it
  asks once more before it says "not connected". A test for something else found this.
- **Step 9a:** Vitest gives a test that reads a CSS file an empty text, and an empty text passes every rule. The rule tests now check that they
  read something.
- **Step 9a:** a brand-new package version is the most likely one to be harmful. `web/.npmrc` refuses versions younger than 7 days when something
  is added, and never runs the install scripts of packages.
- **Step 9b:** the router and the icons in the plan were younger than 7 days, so npm refused them. We took the newest versions that are old enough.
- **Step 9b:** a rule that two lines guard can lose either one, and no test notices. One of the two lines went.
- **Step 9c:** a scan asks some questions twice. "We read 141 settings" counts questions with their last answer, not calls.
- **Step 9c:** "No servers" is only said when the page got the whole list. The event names at most 60 things and a number for the rest.
- **Step 9c:** mypy doesn't notice when a text is handed to a pydantic field that allows fewer values. So two lists that must be equal need a test.
- **Not built, no picture yet:** the list behind "Show every call" on the Scan page.
- **Step 9d:** "What we read" shows the newest scan that read something, together with the cut-off one that it finished. A sign-in that fails
  must not hide the good scan before it.
- **Step 9d:** 1,500 buckets refused for the same reason are one gap with a number, not 1,500 lines.
- **Step 9d:** with "reduce transparency" on, the surfaces were solid but still blurred what is behind them, for nothing. A test of the
  computed style found it.
- **Step 9d:** a bar that floats doesn't make the page wider. On a phone a button hung outside the window, and the width test was green. A look at
  the picture found it. The test now measures each element.
- **Step 10:** what an attacker picks and what we don't know are opposites. For the first, one value that works is enough. For the second, every
  value must give the same answer. The working model had only a list of keys for this; the product tries the values that the rules name.
- **Step 10:** picked values must fit together. A call can't carry the tag `team` and say that it carries only `env`.
- **Step 10:** an attacker can use a stolen login through a VPC endpoint of their own. The plan had left out this place (`plan/04`, section 6).
- **Step 10:** six broken rules went unnoticed at first, among them "a statement we can't read may also deny". All 139 cases were right all the
  time, so right cases alone don't prove that every rule has a test.
- **Step 10:** on a busy computer the checks failed because tests waited too long. `tools/check.py` ran three test runs that each took every core.
  They share the cores now.
- **Step 11:** a stranger can name a role in their own account whatever they like, so `aws:PrincipalArn` like `*:role/admin` stops nobody. The
  model had no strangers with their own account at all.
- **Step 11:** Hypothesis checks what the cases can't: whatever an unread policy says, a sure answer was right without it.
- **Step 12:** the model said a sure "no" for files in a bucket with old-style permissions (ACLs). A single file can be open by itself, and we don't
  read that. It is a blind unknown now.
- **Step 12:** `Principal: *` on a key doesn't mean the internet. Keys, secrets and role changes only answer callers with some AWS account.
- **Step 13:** a missing security group doesn't make a server's whole answer unknown. Groups add up, so what the others open stays open.
- **Step 13:** AWS gives a stopped server a new public address only if it has a single network card. The model said "maybe" for all.
- **Step 13:** for a subnet that another account shares with us, the best answer is "unknown" for now. We can't see whether an appliance
  stands in front of it.
- **Step 14:** two gates can each be open for somebody and shut together: the balancer's group lets in one office, its rule only another one. The
  sources have to be carried through every gate, and counted at the end.
- **Step 14:** a list of cards with a page missing made the second card look like the first. "The first of what we have" is not "the first".
- **Step 14:** a network balancer hides the client's address when it turns IPv6 into IPv4, and keeps it for UDP even if the setting says no.
  AWS's pages say so, the plan didn't.
- **Step 14:** all 108 cases were right, and still 40 of about 100 broken rules went unnoticed. The cases show what must be right, the broken rules
  show what nobody looks at.
- **Step 15:** to find the different ways to one target, the model left out one step, then two, then three. With 30 roles that all reach a bucket, it
  had found 9 ways after 500 tries. Following what led to something new finds 25 in about 50 tries.
- **Step 15:** `sorted` and a shuffled test are not enough for "same input, same answer". Two equally good ways need a rule for who comes first. The
  names decide.
- **Step 16:** a key that the attacker can't use looked like a "no". But a bucket's setting only counts for new files. "No" would have hidden older files.
- **Step 16:** the first test copies of an account forgot every change but the last one, and 43 of 44 cases still looked right. Helpers need tests too:
  the one wrong number was the only sign.
- **Step 16:** the model had 31 calls for the lab, the product has 36. It also reads the settings of the load balancer, which the model left out.
- **Step 16, for step 22:** a role that is taken over without its server is still judged as if it could also be used from that server. That can only
  matter to policies with a condition on the network. The policies of VPC endpoints aren't read yet.
- **Step 17:** a made-up account with 1,000 servers took over two minutes. Nearly every pair of role and bucket is a plain no, and each went through the
  whole sum of policies. A short way to that no, and not working out the same thing twice, brought it to 4.5 seconds. Both ways are compared on 86
  accounts, because a quick wrong "no" would be the worst mistake of all.
- **Step 17:** the tool that breaks rules on purpose said "96 of 96 noticed" at the first try. That was too good: one test always failed in the copy,
  because a file it reads wasn't copied. So a rule that nobody checked looked noticed too. The lists for the API (step 8 on) and for attack steps
  (step 16) had the same flaw. Now the tool first runs the tests with nothing broken, and stops if one fails.
- **Step 17:** the honest count was 84 of 96, and 37 of 46 for step 16. Three of those nine had a test in another folder. For the rest there were no
  tests: half a list of grants, a policy without its text, a bucket of somebody else, an older version of a policy. The code was right each time, but
  nothing would have told us if it broke. One rule turned out to be code that could never run, and is gone.
- **Step 17:** "accepted" can't be a simple tick. The person says yes to what they see now. If the proof changes later, the path comes back and says what
  is different.
- **Step 17:** whoever has an AWS account is on the internet too. The list of what is really reachable had left that out, not the program.
- **Step 9, the rest:** a second profile with the same name makes the whole AWS config file unreadable, for every AWS tool. The lines we hand out
  look for a free name first.
- **Step 9, the rest:** the root user can't take a role. Lines with the root sign-in as the source would have looked right and never worked.
- **Step 9, the rest:** "the first 60 things" was a poor choice for the map. In a big account those are 60 servers and nothing they lead to. Now the
  ones that lead to data come first, and every number is still said.
- **Step 7, still open:** a scan goes on from the one before it, but not from the one before that. If a sign-in ends twice in one scan of a
  very big account, the first part is read again.

## Log

- **2026-12-24** Research finished and saved here. Prototype on the Terraform lab finds exactly its 3 real paths. Full redesign agreed.
- **2026-12-24** Owner asked if the skill files are still needed: no. Their 80 path ideas were compared with the new attack steps. Each one is either covered, a finding, a note, or left for later with a reason (`plan/06-attack-steps.md`).
- **2026-12-24** The call list is final: 128 AWS calls, all exist in boto3 1.45.8, all only read. The scanner's own policy allows 115 permissions and denies 24 that would open contents (`reference/scanner-policy.json`).
- **2026-12-24** Working model grew to 55 attack steps, 43 lab variants, refused calls, joining scans over days, taking logins out, and the local API's door.
- **2026-12-24** Modern frontend parts researched (`research/07-frontend.md`) and the mockup built with them.
- **2026-12-25** Plan written: `PLAN.md` and `plan/00` to `plan/12`, 188 numbered edge cases, 12 lab scans for the owner.
- **2026-12-25** While writing it, three mistakes in the working model were found. Two are fixed (order of the search, stopped servers). 30 rare network setups became test cases for steps 13, 14 and 26. All 26 checks pass.
- **2026-12-25** Reuse of facts for up to an hour was taken out as the default: it could miss something new.
- **2026-12-25** Owner approved the plan. **Step 1 done:** project files, `CLAUDE.md` as project rules, the old prompt moved unchanged to
  `backend/analyst_prompt.md`, test lock, import rules, edge-case table check, `tools/check.py`. 27 tests. A broken format rule, type, test,
  import and old prompt were each noticed.
- **2026-12-25** **Step 2 done:** `answers.py`, `ids.py`, `errors.py`, `network/addresses.py`, `collect/asks.py`. 156 tests in all, 10,000 random
  address sets agree with Python's own library. Of 35 rules broken by hand 32 were noticed, the other three change nothing.
- **2026-12-25** **Step 3 done:** `settings.py`, `store/` (tables, data folder, saving, joining, clean-up, forget), `tools/break_store.py`. 252 tests in all.
  A program killed while saving left a good database 20 times out of 20. 41 rules broken on purpose, all noticed. Two of them only after two more tests.
- **2026-12-25** **Step 4 done:** the list of 128 calls, a guard that refuses every other call before it is sent, the read-only policy (115
  permissions, checked again against AWS's own list), sign-in with the profiles of the AWS CLI, and a text for each sign-in problem. 354 tests.
  27 rules broken on purpose, all noticed.
- **2026-12-25** **Step 5 done:** the reader. Every page until the end, every AWS error sorted into one of nine outcomes, speed limits per
  service, a second chance after 30 seconds, and the first saved account (`tests/accounts/lab1`, made up). 545 tests. 70 rules for
  signing in and reading broken on purpose, all noticed.
- **2026-12-25** **Step 6 done:** logins are taken out of every reply before it is saved. 7 kinds, 20 shapes, 13 kinds of replies with
  a planted login each, and then every byte of the data folder is searched. 621 tests. 150 rules broken on purpose in all, all noticed.
- **2026-12-25** The GitHub repo moved to `cloudsentinel0/CloudSentinel`. Pushes go there now.
- **2026-12-25** **Step 7 done:** a whole scan from start to end, still without rules: the first list for EC2, rounds, reading twice what matters,
  stopping, going on after a sign-in ended, and the events for the page. New saved account `empty`. `anonymise.py` moved to step 18.
  808 tests. 209 rules broken on purpose in all, all noticed.
- **2026-12-25** **Step 8 done:** the local API and the `cloudsentinel` command. A link that works once, then a cookie. Host and origin checked on
  every route, one shape for every error, live events that survive a reload, one scan at a time, Stop and Ctrl+C. All tried with a saved
  account, nothing with AWS yet. 898 tests. 288 rules broken on purpose in all, all noticed.
- **2026-12-25** The three design skills were read before installing. Only what we need went in: three about motion, the page checklist, and
  shadcn without the lines that run a program from the internet by themselves. They live in `.claude/skills`, not in git.
- **2026-12-25** **Step 9a done:** `web/` with the colours and fonts of the mockup, types made from the backend, the one-time link, and a first page that
  says whether it is connected. 900 Python tests, 123 web tests, 14 tests in a real Chrome (wide and phone). 28 rules of the page broken on purpose,
  all noticed. `tools/check.py` checks the page too. Needs `npm ci --ignore-scripts` in `web/` once.
- **2026-12-25** **Step 9b done, as far as the mockup shows it:** the Start page. Nothing is chosen for the person, AWS is asked only after a profile
  was picked, a grey button says what is missing, names from strangers stay text. A scan opens a simple page with its state and Stop; the real Scan
  page is 9c. 900 Python tests, 172 web tests, 22 tests in a real Chrome. 47 rules of the page broken on purpose, all noticed.
- **2026-12-25** **Step 9c done, without the map:** the Scan page. Rounds, counters, slowing down, Stop, a lost connection, and every way a scan can
  end. It is built only from the live events, so a reload shows the same. 207 web tests, 28 tests in a real Chrome, 70 rules of the page broken on
  purpose, all noticed.
- **2026-12-25** **Step 9d done, up to the owner's scan:** "What we read" with every gap, its reason and the missing permission, one button that
  copies them all as a policy, the bar with links and times, and tests that visit every page: strange names, keyboard only, axe, no motion, no
  see-through surfaces, 320 px, content policy. Nothing was tried with AWS yet.
  930 Python tests, 254 web tests, 48 tests in a real Chrome. 90 rules of the page and 19 of its backend broken on purpose, all noticed.
- **2026-12-25** **Step 10 done: permissions, part 1.** `iam/` reads policies, matches actions and things, and judges conditions with three answers.
  70 of the 139 cases right, 0 wrong; what isn't built yet says "unknown". 20,000 random requests give no sure answer that the working model
  denies. The broken rules in `tools/break_iam.py` are all noticed.
- **2026-12-25** **Step 11 done: permissions, part 2.** Whom a policy names, boundaries, session policies, organization limits, endpoint policies,
  other accounts, and a "no" in AWS's own words. 114 of 139 cases right (planned: 106), 0 wrong. Seven rules that hold for all policies are checked with
  random ones. All broken rules are noticed.
- **2026-12-25** **Step 12 done: permissions, part 3.** Keys and their grants, buckets, queues, calls that need several checks, AWS's meaning of
  "public". **139 of 139 cases right, 0 wrong.** 131 rules broken on purpose (planned: 56), all noticed. The question "may X do A on R?" is complete.
- **2026-12-25** **Step 13 done: doors from the internet.** Ten gates, each with its proof, for every public address of a server. All 64
  network cases of this step right, the other 60 "unknown" or right, 0 wrong. For every case each list was made unreadable, and each record
  was put on a missing page: never an opposite answer. 70 rules broken on purpose (planned: 27), all noticed.
- **2026-12-25** **Step 14 done: load balancers, and from server to server.** Listener rules, target states, who really arrives at the server, a
  balancer behind a balancer, IPv6 fronts, UDP. All 108 network cases due by now right, the other 16 never wrong. The balancer of the saved lab is shut
  by its security group, as it should be. 165 rules of the network broken on purpose in all (planned: 44), all noticed.
- **2026-12-25** **Step 15 done: the path engine.** It knows nothing about AWS. 2,048 toy accounts against a program that plays the attacker: 316 with a
  real path, all found, none invented. Everything shuffled 100 times: the same answer. Choke points agree with leaving out every step.
  56 rules broken on purpose, all noticed.
- **2026-12-25** **Step 16 done: rules meet the account.** The first four attack steps, their five questions, and the analysis. From nothing but "who am
  I" a scan of the saved lab asks for what the rules need, in three rounds, and finds exactly the 3 paths, each with its proof. All 44 variants as
  planned, 41 with their final number. Each of the 38 calls refused once: nothing lost silently, nothing new confirmed. 46 rules broken
  on purpose, all noticed. Tested on saved and made-up accounts only, not on real AWS.
  **Corrected in step 17:** "all noticed" was wrong. The tool had a flaw, and only 37 of the 46 were really noticed near their code.
- **2026-12-25** **Step 17 done: results.** From the paths to what a person reads: how bad each one is and why, one row for paths that are alike, the state
  of every server, single findings, what we couldn't read and what to allow, marks ("accepted", "I fixed it", "website", "important"), and the whole
  result as one file with its proof. A mark works the last result out again without asking AWS. The same account gives the same bytes. 1,000 made-up
  servers take 4.5 seconds. 2,308 Python tests and 48 in a real Chrome. 96 new rules broken on purpose, all noticed in the end, 12 of them only after
  more tests. The other lists of the backend ran again with the corrected tool. Saved and made-up accounts only, not real AWS.
- **2026-12-25** **Steps 1 to 17 merged into `main`**, with a normal merge, so every commit stays visible. The owner said yes to this one.
- **2026-12-25** **Step 9, the rest, done up to the owner's scan:** the owner accepted the five pictures, and they are built. The first visit in three steps, sign-in
  problems with the command to copy, "Set up read access" as a sheet that slides up, and the map while a scan runs, as a list on a phone. The
  policy in the sheet is the very file that our tests check. The commands were tested as text only, nobody has run them in AWS yet.
  2,312 Python tests, 286 web tests, 52 in a real Chrome. 110 rules of the page and 67 of the scan broken on purpose: all but two noticed at once,
  those two after their tests grew. Made-up accounts only, not tried in Safari or Firefox.
