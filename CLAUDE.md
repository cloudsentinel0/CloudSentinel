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
