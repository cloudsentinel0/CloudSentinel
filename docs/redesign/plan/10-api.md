# 10. The local API

Read this before steps 8, 9, 17, 19 and 21 of `../PLAN.md`. Shared names and shapes are in `00-shapes.md`. A small working
version of the door is in `../reference/local_api.py`, its checks are in `../reference/checks/api_check.py`.

## 1. The idea

CloudSentinel is a small web server on your own computer, and a page in your browser. Three rules:

- **Only this computer.** It listens on `127.0.0.1`. Other computers can't reach it, and there is no option to change that.
- **Only our own page.** Another website in the next tab gets nothing.
- **No AWS keys over HTTP.** The page sends the *name* of a sign-in, like `lab`. Keys stay where the AWS CLI keeps them.

And it only reads. No route changes anything in AWS.

Why so strict: a result is a list of working ways into an account. For an attacker that is worth more than the raw settings.

| The old API | Why that was bad | Now |
|---|---|---|
| Listened on every network (`0.0.0.0`) | Anyone on the same Wi-Fi could start a scan or read results | `127.0.0.1` only |
| Allowed every website (CORS `*`) | A page in another tab may read the answers | No CORS headers at all. Page and API share one address |
| No sign-in | Whoever could reach it could use it | A link that works once, then a cookie |
| AWS keys in `X-AWS-*` headers | They sit in the browser, in developer tools, maybe in logs | Names of sign-ins |

## 2. Starting it

`cloudsentinel` starts the server and opens the browser.

| Option | Default | Meaning |
|---|---|---|
| `--data FOLDER` | see 02, section 3 | Where everything is saved. Also `CLOUDSENTINEL_DATA` |
| `--port N` | 8750, or the next free one up to 8759 | When you name a port and it is taken, that is an error |
| `--dev` | off | For working on the page. The link goes to Vite on port 5173 (section 9) |
| `--no-browser` | off | Only print the link |
| `--version` | | |

```text
CloudSentinel 0.1.0
Open http://127.0.0.1:8750/#code=Vq3...
The link works once. Press Enter for a new one, Ctrl+C to stop.
```

Order at the start: options, data folder, lock, database (with its own upgrade, 02), port, door, browser, server.

| Case | What happens |
|---|---|
| Another program uses the port | The next free one. The link shows it. We also try to connect first: a program that listens on all addresses would not stop us from opening ours beside it |
| CloudSentinel already runs with this data folder | "CloudSentinel is already running with this data folder since 10:15, process 4711, on port 8750. Press Enter in its terminal for a new link, or choose another folder with --data FOLDER." Exit code 1 |
| Second start with another data folder | Allowed. Other port, other cookie |
| Lock file left behind by a crash | The lock itself ended with the process, so the start goes on |
| Link used, too old, browser closed, or another browser | Press Enter in the terminal. The old session ends when the new link is used |
| Started without a terminal, so there is no Enter key | It works, but a new link needs a restart. The text says so |
| Terminal window closed | The app ends at once. The scan becomes `interrupted` at the next start, what was saved stays |
| It runs on a computer you reach over SSH | `--no-browser` there, `ssh -L 8750:127.0.0.1:8750 host` here, open the link here |

- The lock file is `app.lock` in the data folder. It holds process number, port and start time, for the text above.
- We open the port ourselves and hand the socket to uvicorn (`Server.run(sockets=[...])`). Then nobody can take it between the check
  and the start.
- The browser is opened through a private file (`open.html` in the data folder, mode 0600, deleted after 30 seconds) that
  forwards to the link. A link on a command line would show up in the process list, where other users of the computer can
  read it. If a browser may not read that folder (some packaged browsers on Linux), the printed link still works.
- uvicorn settings: `access_log=False`, `server_header=False`, `proxy_headers=False`, `timeout_graceful_shutdown=2`.

## 3. The door

1. At the start we make a random code (`secrets.token_urlsafe(32)`) and put it after the `#` of the link. Browsers never send
   that part to a server. The code is valid for 10 minutes and works once.
2. The page takes the code, removes it from the address bar (`history.replaceState`) and sends it: `POST /api/session`.
3. We compare in constant time (`hmac.compare_digest`), throw the code away and set a cookie: `cs_session_8750`, HttpOnly,
   SameSite=Strict, Path=/api. It holds a second random value. That value lives in memory only, so a restart ends the session.
4. Every later call must pass: the right host, the right origin, the cookie.

| Part | What it stops |
|---|---|
| Listening on `127.0.0.1` | Other computers |
| Host must be `127.0.0.1:port` or `localhost:port` | A website that points its own name at your computer (DNS rebinding) |
| Origin must be exactly ours on everything except GET and HEAD. Missing or `null` is refused | Another site, or another local server, that sends a request in your name |
| `Sec-Fetch-Site`, when the browser sends it, must be `same-origin` or `none` | The same, also for GET |
| No CORS headers | Another page reading our replies |
| HttpOnly | A script in the page copying the cookie |
| SameSite=Strict | The cookie going along when another site starts the request |
| Path=/api | The cookie going along with pictures and fonts |
| Code after the `#`, once, 10 minutes | A link in a terminal log or in the browser history |
| Content policy (section 8) | A server name or tag with code in it running in the page |

- Cookies don't know ports. Two apps on two ports would overwrite each other's cookie, so the port is part of its name.
- For the same reason a page on another local port counts as "the same site". SameSite doesn't stop it. The origin check does.
- No `Secure` flag: there is no HTTPS on `127.0.0.1`.
- What this can't stop: a program that runs as you (it can read the data folder anyway), and a browser extension that may read
  all pages.

The check sits on the router and not on single routes, so a new route can't forget it:
`APIRouter(prefix="/api", dependencies=[Depends(door)])`. Only `POST /api/session` is outside. It checks host and origin itself.

```python
# api/door.py
class Door:
    def __init__(self, port: int, clock: Clock, dev_port: int | None = None): ...
    def new_link(self) -> str                              # with a new code. Throws the old one away
    def enter(self, code: str) -> str                      # the session value, or UserProblem("used_link")
    def check_host(self, request: Request) -> None         # for the page itself: a link from elsewhere may open it
    def check_address(self, request: Request) -> None      # host, origin, Sec-Fetch-Site
    def __call__(self, request: Request) -> None           # check_address, then the cookie
```

## 4. One shape for every error

```python
class Problem(BaseModel):
    code: str                    # for the page, never shown
    what: str                    # what happened
    do: str                      # what to do now
    command: str | None = None   # something to copy
    scan: str | None = None      # the running scan, only for scan_running
    ref: str | None = None       # number in the log, only for bug
```

```json
{ "code": "signed_out", "what": "Your AWS sign-in has ended.",
  "do": "Sign in again in the terminal, then start the scan again. What we already read is kept.",
  "command": "aws sso login --profile work", "scan": null, "ref": null }
```

| HTTP | `code` | When |
|---|---|---|
| 400 | `bad_input` | A field is missing or wrong. Names the field, never repeats what was sent |
| 401 | `locked` | No cookie, or the app was restarted. "Press Enter in the terminal and open the new link" |
| 401 | `used_link` | The code was used or is too old |
| 403 | `wrong_address` | Host or origin is not ours |
| 404 | `not_found`, `no_result` | `no_result`: "Nothing was scanned here yet. Start a scan" |
| 409 | `scan_running` | With the ID of that scan, so the page can go there |
| 409 | `root_user`, `signed_out`, `no_profile`, `half_key`, `wrong_key`, `mfa_needed`, `wrong_clock`, `role_refused`, `broken_config` | Sign-in problems, texts in 03, section 2 |
| 409 | `result_changed` | There is a newer result. Load the page again |
| 413 | `bad_input` | More than 64 KB sent, or no length given |
| 500 | `bug` | "Something broke on our side. Number ab12cd34, the details are in the log." Never the text of the exception |
| 502 | `offline` | AWS can't be reached |
| 507 | `disk_full` | |

`UserProblem` (`errors.py`, step 2) carries `code`, `what`, `do`, `command` and `scan` and knows nothing about HTTP. `Problem` stands beside it, because live
events and saved scans use the same shape. One table in `api/app.py`
turns the code into the number. Three handlers cover all routes: `UserProblem`, FastAPI's own input errors (they normally repeat the
input, so we rewrite them), and everything else.

## 5. The routes

### Step 8: connect and scan

| Route | Request | Reply | Own errors |
|---|---|---|---|
| `POST /api/session` | `{"code": "..."}` | 204 and the cookie | `used_link` |
| `GET /api/profiles` | | `[{"name": "lab", "kind": "login", "region": "us-east-1"}]`. An empty list means: show "Set up read access" | |
| `POST /api/check` | `{"profile": "lab", "region": "us-east-1"}` | Who am I, see below. Two AWS calls, nothing is saved | all sign-in problems |
| `POST /api/scans` | `{"profile": "lab", "service": "ec2", "region": "us-east-1"}` | 202 and the scan line. Checks the sign-in again first | `scan_running`, sign-in problems |
| `GET /api/scans?account=` | | Scan lines, newest first | |
| `GET /api/scans/{id}` | | One scan line, with `problem` when it ended badly | `not_found` |
| `GET /api/scans/{id}/events` | header `Last-Event-ID` | Live events, section 6 | `not_found` |
| `POST /api/scans/{id}/stop` | | 202 and the scan line. A finished scan: 200, nothing happens | `not_found` |

`profile` must be one of the names from `GET /api/profiles`, and `region` must look like a region. Nothing else is handed to the AWS library.

Reply of `POST /api/check`. `regions` is null when this sign-in may not list them. Then the person types one. `hint` has a text when the
sign-in can probably do much more than read (03, section 2).

```json
{ "account": "aws:111122223333", "number": "111122223333", "name": "lab", "who": "role/CloudSentinelRead", "kind": "role",
  "hint": null, "region": "us-east-1",
  "regions": [ { "name": "us-east-1", "on": true }, { "name": "me-south-1", "on": false } ],
  "services": [ { "id": "ec2", "ready": true }, { "id": "s3", "ready": false }, { "id": "iam", "ready": false } ],
  "last_scan": null }
```

A scan line. `status` is one of the six in `schema.sql`. `calls` counts by the statuses in 02, section 2, and only names those that
occurred. `problem` is saved whole in `scan.error`, so an old scan can still say what went wrong.

```json
{ "id": "20261224T101500Z-7f3a", "account": "aws:111122223333", "service": "ec2", "region": "us-east-1", "status": "running",
  "started_at": "2026-12-24T10:15:00Z", "ended_at": null, "rounds": 2,
  "calls": { "ok": 24, "none": 5, "denied": 1 }, "paths": null, "problem": null }
```

### Step 9: what we read

| Route | Reply |
|---|---|
| `GET /api/accounts` | Every scanned account with its regions, the last scan of each, and how many paths |
| `GET /api/accounts/{account}/coverage?region=` | `Coverage`. In step 9 only the list of calls, from step 17 also what that means for the result |

### Step 17: results

| Route | Reply | Notes |
|---|---|---|
| `GET /api/accounts/{account}/result?region=&as_of=` | `ResultView` | The newest finished result, or the one of an earlier moment. `no_result` if there is none |
| `GET /api/accounts/{account}/servers/{id}` | `ServerPage`: the `ServerView`, its paths in full, its findings, its fixes | `{id}` is `i-0a1b...`. An ARN has a slash in it and doesn't fit. `?region=` is optional |
| `GET /api/accounts/{account}/paths/{path_key}` | `PathPage`: the path with all proof, its fixes, its text, its history | A path that is gone still answers, with `gone` filled in. A saved link then says what happened |
| `GET /api/replies/{id}?pointer=` | The piece of the saved reply behind one proof | `pointer` is a JSON pointer. At most 200 KB, then "too long to show". Logins were taken out before saving (03, section 8) |
| `PUT /api/accounts/{account}/marks` | `{"result_changed": true}` | `{"subject", "kind", "note"}`. Kinds: important, not_important, accepted, i_fixed_it, website, audit_log. What was seen when a path was accepted is worked out here, the page can't say it. Doesn't fit: 400. Unknown: 404 |
| `DELETE /api/accounts/{account}/marks?subject=&kind=` | the same | |
| `GET /api/accounts/{account}/export?region=&format=` | A file, section 11 | `json` or `md` |

`ResultView` is `Result` with servers and paths in short, so the overview stays small with thousands of servers. Findings are complete,
because they have no route of their own. `groups` puts paths that are alike into one row: a title and their `variant_key`s (07, section 10). There is one result per scan: a mark works out
the last one of each region again, for the same moment. Things are cut short in the examples: they also have `account`, `region` and `stable_id`.

```json
{ "account": "aws:111122223333", "region": "us-east-1", "service": "ec2", "scan_id": "20261224T101500Z-7f3a",
  "as_of": "2026-12-24T10:17:42Z", "complete": true,
  "notices": [ { "kind": "organization",
                 "text": "This account belongs to an organization. Its limits may block some of these steps. We couldn't read them.",
                 "settle_by": "Switch on the organization check in Settings" } ],
  "servers": [ { "id": "i-0a1b2c3d4e5f60001", "thing": { "kind": "server", "name": "acme-payments-api-prod" }, "running": true,
                 "state": "path", "title": "Two ways to your data",
                 "say": "Open to the internet on three ports. Its role reads customer records and payment backups.",
                 "paths": ["5f0c...", "a91e..."], "findings": [] } ],
  "paths": [ { "path_key": "5f0c...", "variant_key": "c41b...", "title": "Through the server to customer records",
               "target": { "kind": "bucket", "name": "acme-payments-customers-prod" }, "status": "confirmed", "severity": "critical",
               "assumptions": 1, "steps": 3, "through_server": "i-0a1b2c3d4e5f60001", "change": "new", "accepted": null } ],
  "groups": [],
  "buckets": [], "identities": [],
  "findings": [], "open_ends": [],
  "comparison": { "before": "20261223T091200Z-11c0", "new": ["5f0c..."], "gone": [], "changed": [], "not_checked": [] } }
```

One step inside a `PathPage`:

```json
{ "rule": "S3-READ", "say": "acme-payments-api-prod-role reads acme-payments-customers-prod", "gives": "reads",
  "source": { "kind": "role", "name": "acme-payments-api-prod-role" },
  "target": { "kind": "bucket", "name": "acme-payments-customers-prod" },
  "assumes": null, "changes": false, "destructive": false, "learn_more": [],
  "checks": [ { "question": "can", "say": "The role may read files in this bucket", "answer": "allowed", "missing": [],
                "proofs": [ { "text": "role policy 'app', statement 2 allows s3:GetObject",
                              "ask": "iam GetAccountAuthorizationDetails global",
                              "pointer": "/RoleDetailList/3/RolePolicyList/0/PolicyDocument/Statement/1",
                              "reply_id": 18, "read_at": "2026-12-24T10:15:09Z" } ] } ] }
```

A mark that changes how important something is runs the analysis again on the saved data, for the moment of the last result. No AWS call.
The page then loads the result again.

### Step 19: try a fix

`POST /api/accounts/{account}/try` with `{"region": "us-east-1", "fixes": ["close-port:sg-01ab:22"]}` gives a `Trial`. It works on a copy of
the saved data, saves nothing and calls nothing. At most 20 fixes at once. An ID from an old result gives `result_changed`.

### Step 21: text, settings, forget

| Route | Notes |
|---|---|
| `POST /api/accounts/{account}/paths/{path_key}/explain` | `{"write": false}` when the page opens: a saved AI text or the standard text, nothing is sent. `{"write": true}` when the person presses the button. The reply is `Written` (09, section 2): `by` says who wrote it, `why_standard` says why it isn't AI text |
| `GET /api/settings` | Every setting with value, default and meaning, the app's version, and `ai_signed_in: true` or `false`. Never a key |
| `PUT /api/settings` | Only what changes: `{"max_age_minutes": 30}`. Unknown names are `bad_input`. Settings that change results run the analysis again |
| `DELETE /api/accounts/{account}` | Section 12 |

There is no field for a Claude key either. That sign-in also happens in the terminal (09-ai-text.md).

## 6. Live events

```text
event: reply
data: {"n": 17, "kind": "reply", "call": "s3:GetBucketPolicy", "about": "policy of acme-payments-backups-prod", "status": "ok", "rows": null, "ms": 84}
id: 17
```

Names and fields are in 03, section 6: `started`, `round`, `reply`, `picture`, `waiting`, `settling`, and one last event: `done`, `stopped`
or `failed`. When the AWS sign-in ends halfway, the last one is `stopped` with a `problem`. `started` also carries `scan`, the ID.
No event may be called `error`, `open` or `message`: the browser uses these names itself.

| Situation | What happens |
|---|---|
| Numbering | From 1, no gaps. The number is the event's `id` |
| Connection breaks (sleep, Wi-Fi) | The browser connects again by itself and sends `Last-Event-ID`. We go on with the next number |
| Page is reloaded | No number is sent, so all events come again from 1. The page builds its state only from events, so it looks the same as before |
| The browser gives up on the stream | The page asks for the scan line. If the scan still runs, it opens a new stream |
| Page or browser closed | The scan goes on. The Start page shows "A scan is running" |
| Two tabs | Both get everything |
| After the last event | We end the stream and the page closes its side. A browser that still connects again gets 204, which tells it to stop |
| A scan from last week | Not in memory any more. One last event, made from the database. Also when the browser sends a higher number from the time it was live |
| Nothing happens for a while | FastAPI sends a comment line every 15 seconds by itself |

Events stay in memory until the next scan starts. 20,000 calls are about 3 MB, so nothing is dropped. The scan thread only appends to a
list, so a slow browser can never slow down a scan. The stream looks every 0.1 seconds whether the list has grown. That is simpler than
waking it from another thread, and nobody sees the difference.

```python
# api/events.py. The shapes of the events are in collect/progress.py (step 7)
class EventLog:                                                   # the scan gets this as `progress`
    def add(self, event: Event) -> None                           # called by the scan thread, and by the lanes for `waiting`
    async def follow(self, after: int) -> AsyncIterator[ServerSentEvent]
    def over(self, after: int) -> bool                            # nothing more to say: the route's dependency answers 204
```

The 204 comes from a dependency (`raise HTTPException(204)`), because a route that yields events can't change its status any more.

## 7. One scan at a time, next to the web server

The web server and the scan run in one process. The scan has its own thread, and that thread has its own workers (03, section 5).

```python
# api/runner.py
class Runner:
    def __init__(self, store, aws, settings, clock, log): ...                  # aws: `Aws`, below
    def start(self, profile: str, service: str, region: str) -> ScanLine       # UserProblem("scan_running")
    def stop(self, scan_id: str) -> tuple[ScanLine, bool]                       # was there something to stop?
    def line(self, scan_id: str) -> ScanLine                                    # UserProblem("not_found")
    def lines(self, account: str | None = None) -> list[ScanLine]
    def events(self, scan_id: str) -> EventLog
    def close(self) -> None                                                     # at Ctrl+C
    def wait(self, seconds: float) -> None

class Aws(Protocol):                                                            # the real one is `LiveAws` in collect/live.py
    def profiles(self) -> list[Profile]
    def look(self, profile: str) -> tuple[Caller, list[Region] | None]          # for `check`
    def open(self, profile: str, progress: Progress) -> tuple[Caller, AwsReader]  # `progress` hears about long waits
```

- **Start.** A lock around it: two quick clicks give one scan and one `scan_running`. It checks the sign-in, starts the thread, waits for the
  `started` event and answers with its ID.
- **While it runs**, the result pages show the last finished result and say so. The new one appears in one piece when it is saved.
- **Stop.** The scan ends as in 03, section 6: calls in flight may finish, the rules run once on what is there, the result says "stopped
  early". The page shows "Stopping" until the last event comes.
- **Errors.** An exception in the scan thread ends the scan with `failed` and a number for the log. The web server keeps running.
- **Ctrl+C.** `Server.handle_exit` of uvicorn is extended by one line: it ends the live streams and presses stop. The scan gets 3 seconds. Then
  we close the database and leave with `os._exit`. Python would otherwise wait for calls in flight, up to a minute. That scan is
  `interrupted` at the next start.
- **Threads.** Routes that read the database or run the rules are plain `def`, so FastAPI gives them their own thread. Only the live stream is
  `async`.

Tests pass a `SavedAws` (`tests/served.py`) that gives a `ReplayReader`. So the whole API runs without AWS.

## 8. Headers and content policy

On every reply, also on errors and files:

```text
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
                         font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Cache-Control: no-store
```

| Part | Why |
|---|---|
| `script-src 'self'` | No scripts inside the HTML, no `eval`. This is the line that matters most |
| `style-src 'unsafe-inline'` | The glass, the map and the motion set styles on elements while the page runs, and one library adds a style tag. Styles can't run code |
| `img-src data:` | The glass bends light with a small picture that is made in the browser |
| `font-src 'self'` | Both fonts are part of the package. Nothing comes from another host, so the page also works offline |
| `frame-ancestors 'none'` | Nobody can put our page into theirs and trick you into a click |
| `no-referrer` | Our addresses hold account numbers. A link to AWS must not take them along |
| `no-store` | Results don't stay in the browser's cache. Only files with a hash in their name may be kept (`max-age=31536000, immutable`) |

Tried on 2026-12-25: the mockup, built as real files, was served with exactly these headers and opened in Chrome. On all six pages nothing
was blocked, both fonts loaded and the glass bent the light. If a glass effect needs more in some other browser, the effect goes and the
rule stays.

**`Shell`, a small wrapper around the finished app**, does three things: it adds the headers, refuses bodies over 64 KB, and catches what is
left. It must be around the app and not added with `add_middleware`. Tried out: FastAPI answers a crash *outside* of added middleware, so
that reply would have no headers, and it raises the exception again, so uvicorn would print its text. `Shell` logs the place in the code
and a number, and swallows it. It is written as plain ASGI, because `@app.middleware("http")` gets in the way of live streams.

## 9. The page's files

- `npm run build` in `web/` writes to `src/cloudsentinel/web_dist/`. The app serves that folder. Users never need Node.
- `/assets/...` are files. Every other address outside `/api` gives `index.html`, so a reload on `/servers/i-0a1b` works. No part of the address
  is ever used as a file name there. An unknown address under `/api` gives `not_found`, never the page.
- There is no `public/` folder. The icon is linked from `index.html`, so Vite puts it into `/assets/` too.
- `localhost:8750` is sent on to `127.0.0.1:8750`, because the cookie belongs to that name.
- No built files: a plain page says "Run `npm run build` in `web/`, or start with `--dev`".
- `web_dist` is not in git. The build tool leaves out ignored files, so `pyproject.toml` must name it:
  `[tool.hatch.build] artifacts = ["src/cloudsentinel/web_dist/**"]`. Tried both ways: without this line the package has no page. Looked
  at again by hand in step 9a. The automatic test comes in step 31, because building a package may need the internet.

While working on the page there are two terminals:

```sh
uv run cloudsentinel --dev      # API on 8750, prints a link to port 5173
npm run dev                     # in web/
```

```ts
// web/vite.config.ts, the parts that matter here
build: { outDir: "../src/cloudsentinel/web_dist", emptyOutDir: true, assetsInlineLimit: 0 },
server: { host: "127.0.0.1", port: 5173, strictPort: true, proxy: { "/api": { target: "http://127.0.0.1:8750" } } },
```

- `assetsInlineLimit: 0`: otherwise Vite writes small font files into the CSS as `data:`, and our own policy blocks them.
- Only with `--dev` is port 5173 an allowed address. A taken port 8750 is an error then, because Vite looks for it there.
- Vite serves the page in this mode, so our content policy only applies to the built page. Test 9 looks at that one.

## 10. Types for the frontend

The shapes are written once, in Python.

1. `tools/make_types.py` calls `build_routes(...).openapi()`, adds the shapes of the live events, and writes `web/src/api/openapi.json` with
   sorted keys.
2. `openapi-typescript` 7.13.0 turns that into `web/src/api/types.ts`. It only accepts TypeScript 5, which is why the frontend stays on 5.9.3.
3. Both files are in git, so a changed shape shows up in the review.

- The router has `responses={"default": {"model": Problem}}`. Then `Problem` is the only error shape in the description. Tried out: FastAPI's
  own error shape is gone.
- Live events are one union with `kind` as the switch, so TypeScript knows the fields of each.
- Two tests keep the files fresh: Python makes `openapi.json` again and compares, `npm run types:check` makes `types.ts` again and compares.
- The app itself doesn't serve this description, nor FastAPI's docs page (`openapi_url=None, docs_url=None, redoc_url=None`).

## 11. Export

| Format | For | Contents |
|---|---|---|
| `json` | Programs, comparing, a bug report with a made-up account | The whole `Result` with proof and versions. It can be read back in |
| `md` | People, a ticket, a pull request | Summary, each path with steps, proof and fixes, what we couldn't read |

- Name: `cloudsentinel-111122223333-us-east-1-20261224.json`, sent as a download.
- It starts with: "This file shows ways into account 111122223333. Keep it as safe as a password." In JSON that is the field `warning`.
- Names and tags come from AWS and can hold anything. In Markdown they are escaped, so a tag can't become a link or a picture.

## 12. Forget this account

`DELETE /api/accounts/{account}` with `{"confirm": "111122223333"}`. The person types the number, so a slip deletes nothing.

- Goes: scans, replies, results, marks, AI texts, and the files behind them. Also the copies in `backup/`, because they hold the same data.
- Stays: settings, other accounts, files that another account uses too.
- Then `VACUUM` and `PRAGMA wal_checkpoint(TRUNCATE)`. Without them the old rows stay readable inside the database files. Not enough free space
  for that: the rows are gone, and the reply says that the file still has to be cleaned.
- While a scan of this account runs: `scan_running`.
- Reply: `{"scans": 12, "files": 340, "cleaned": true}`. The page says what is gone, and that nothing in AWS was touched.

## 13. Never in a log, an error or an address

The one-time code, the cookie, AWS keys and tokens, Claude keys, contents of replies, policy text, account numbers, the text of an exception.

- uvicorn's own access log is off. It writes whole addresses, and ours hold account numbers. We write the pattern instead:
  `GET /api/accounts/{account}/result 200 41ms`.
- Input errors name the field, never the value.
- A bug is logged with its number, the kind of exception, and file, line and function of each step. Not its text: it may repeat a policy or a key.
- The one-time code is only printed in the terminal, never written to the log file.
- Libraries print whole errors to the terminal. `Log.catch_others()` sends theirs through the same filter.
- FastAPI reads the body before it asks the door. So a body that isn't JSON gives 400, also without a cookie. It says nothing and does nothing.

## 14. Files and functions

| File | Step | Holds |
|---|---|---|
| `__main__.py` | 8 | `main(argv) -> int`, `parse_args`, `take_port(wanted) -> socket`, `open_browser(link, folder)`, `wait_for_enter(door)` |
| `api/context.py` | 8 | `Context` (store, aws, runner, door, settings, clock, log, pages) |
| `api/app.py` | 8 | `build_routes(context) -> FastAPI`, `build_app(context) -> Shell`, `add_page(app, context)`, the table from `code` to HTTP number |
| `api/shell.py` | 8 | `Shell` (section 8) |
| `api/log.py` | 8 | `Log`: `line(text)`, `bug(error) -> str` (the number), `catch_others()`. Section 13 |
| `api/door.py` | 8 | `Door` |
| `api/runner.py` | 8 | `Runner` |
| `api/events.py` | 8 | `EventLog` |
| `api/schemas.py` | 8, 17, 19, 21 | `ProfileLine`, `CheckIn`, `CheckOut`, `ScanIn`, `ScanLine`, `ResultView`, `ServerLine`, `PathLine`, `ServerPage`, `PathPage`, `ReplyPiece`, `MarkIn`, `TryIn`, `SettingsView`, `ForgetIn` |
| `api/routes/session.py` | 8 | session, profiles, check |
| `collect/live.py` | 8 | `LiveAws`: from the name of a sign-in to a reader |
| `store/scans.py` | 8 | `scans(store, account=, scan=)`: which scans were made |
| `api/routes/scans.py` | 8 | start, list, one, events, stop |
| `api/routes/accounts.py` | 9, 21 | accounts, coverage, forget |
| `api/routes/results.py` | 17 | result, servers, paths, marks |
| `api/routes/replies.py` | 17 | the piece behind a proof |
| `api/routes/export.py` | 17 | `as_json(result)`, `as_markdown(result)` |
| `api/routes/fixes.py` | 19 | try |
| `api/routes/explain.py`, `settings.py` | 21 | text, settings |
| `tools/make_types.py` | 9 | section 10 |

- Routes hold no logic. They read input, call `scan`, `store`, `analyse` or `explain`, and shape the reply.
- Besides those four, `api` imports `aws.session` and `aws.caller` (who am I), `collect.reader` and `collect.progress` (handed to the scan),
  `fixes.trial`, `settings`, and the shapes in `engine/result.py`. The import test in 01 needs these names.

## 15. Edge cases

| # | Case | What happens |
|---|---|---|
| 1 | Link opened twice | The second time: "This link was already used. Press Enter in the terminal for a new one" |
| 2 | App restarted, page still open | 401. The page covers itself with that text. Nothing on it was unsaved |
| 3 | App stopped, page still open | "CloudSentinel isn't running", and it tries again every few seconds |
| 4 | Browser blocks cookies | The call after the sign-in gives 401 at once. Own text: "Your browser blocks cookies for this page" |
| 5 | Six or more tabs on the scan page | Browsers allow about six connections per address, and each live stream takes one. A page that isn't visible closes its stream |
| 6 | A scan ends while somebody looks at the old result | A quiet line: "There is a newer result", with a button. The page never changes under your hands |
| 7 | Trying a fix while a new result arrives | `result_changed` |
| 8 | Setting a mark while a scan runs | Saved at once, counts for the last result now and for the new one when it comes |
| 9 | Thousands of servers | `ResultView` has no proof for servers and paths. Proof comes per server or path |
| 10 | A server name with HTML or a script in it | Shown as text. The content policy is the second net |
| 11 | GovCloud, China | `aws-cn:111122223333` fits every route |
| 12 | A second person on the same computer | Needs the code. The data folder is closed to them too |
| 13 | The profile was removed from the AWS files after the page loaded | `no_profile`, and the list loads again |
| 14 | Disk full during a scan | The scan ends with `failed` and `disk_full`. What was saved stays |
| 15 | Computer sleeps during a scan | Calls in flight fail and are tried again (03). The page connects again and gets what it missed |

## 16. Tests

All with `ReplayReader`, no AWS.

1. Everything from `api_check.py`: no cookie, wrong code, other site, no origin, code used twice, wrong host, events after a reload.
2. **Every route is behind the door.** The test walks through all routes of the app and calls each without a cookie (401), with a wrong host
   (403), and each changing one without an origin (403). A new route is covered by itself.
3. No route takes a key: no field or header in the description has key, secret, password or token in its name.
4. Every `UserProblem` has both texts. An exception with a made-up key in its text leaves no trace in the reply, the log or the terminal.
5. Events: no gaps, going on after number n, 204 after the end, two listeners, a listener that leaves doesn't stop the scan.
6. Two starts at the same moment give one scan.
7. Start: port taken, second start, Ctrl+C with an open stream and a running scan ends within 5 seconds.
8. The headers are on every reply, also 204, 404, 500 and files.
9. The built page in a real browser has no content policy error in the console (from step 9, with Playwright).
10. JSON export can be read back as a `Result`. Markdown with nasty names stays harmless.
11. Forget: after it, a search through the whole data folder finds no trace of the account. The other account is unchanged.
12. The generated types are fresh.

## 17. Build steps and done when

**Step 8, the door, scans and events**
- [x] `cloudsentinel` opens the browser, and the link connects once. (The page itself comes in step 9. Until then the browser shows a line of text.)
- [x] A replayed lab scan runs from start to end over the API. Reloading in the middle loses nothing. Stop works.
- [x] Tests 1 to 8 pass.

**Step 9, first pages**
- [ ] The built page comes from the app, also from an installed package on a computer without Node.
- [ ] Accounts and "What we read" show the real calls, refused ones too. Tests 9 and 12 pass.
- [ ] The owner runs the first real scan from the browser.

**Step 17, results**
- [x] The lab gives exactly 3 paths over the API. Every proof opens the right piece of a saved reply.
- [x] Marks change the result without an AWS call. Test 10 passes.

**Step 19, trying fixes**
- [ ] The trial gives the same answers as `reference/fixes.py` for all combinations of the lab's fixes, and saves nothing.

**Step 21, text, settings, forget**
- [ ] With AI text off, no request leaves the computer except to AWS. Settings are checked and explained. Test 11 passes.
