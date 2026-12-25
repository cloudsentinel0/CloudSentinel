# 02. What we save, and how scans join up

Read this before steps 2, 3 and 7 of `../PLAN.md`. A small working version is in `../reference/store.py` and
`../reference/schema.sql`, with twelve tested stories in `../reference/checks/store_check.py`.

## 1. The idea

You scan EC2 today and S3 tomorrow. The S3 scan must know what the EC2 scan saw. So:

- **Every reply from AWS is saved**, also a refusal, with the time it was read.
- **Those replies are the only truth.** Servers, roles, the connections and the paths are worked out from them in memory
  every time. They are never saved as a second truth that can go stale.
- **Before anything is worked out, one question is asked:** what do we know about this account right now? That is the newest
  usable reply for every call, whichever scan it came from.

A scan reads everything it needs again, so nothing that changed in between is missed (section 6). What is saved from earlier scans is
still worth a lot: it fills in when AWS refuses a call today, it lets a scan go on that was cut off, it tells what is new and what is
gone, it lets us try fixes without AWS, and old results can be opened again.

No Neo4j. One account has about 1,500 things. They fit in memory in well under a second, and the hard part (is this
permission really allowed?) is not something a graph database can answer. If this ever serves thousands of accounts, SQLite
becomes PostgreSQL. Only `store/` changes then.

## 2. Words

| Word | Meaning |
|---|---|
| **Ask** | One AWS call with its parameters: `s3 GetBucketPolicy Bucket=x`, in one region |
| **Reply** | What came back: contents, "there is none", or a refusal |
| **Answer** | denied, unknown or allowed: what *we* conclude from replies |
| **Picture** | Everything we know about one account at one moment |

```python
# collect/asks.py
class Status(StrEnum):
    OK = "ok"                    # complete contents
    NONE = "none"                # AWS says: there is none (for example "this bucket has no policy")
    PARTIAL = "partial"          # some pages came, a later one failed
    DENIED = "denied"
    THROTTLED = "throttled"      # too many calls, also after all retries
    TIMEOUT = "timeout"
    REGION_OFF = "region_off"    # the account hasn't switched this region on
    UNSUPPORTED = "unsupported"  # the service doesn't exist in this region
    FAILED = "failed"            # anything else

@dataclass(frozen=True, slots=True)
class Ask:
    service: str; operation: str; region: str; params: tuple[tuple[str, str | tuple[str, ...]], ...]
    @classmethod
    def make(cls, service, operation, region, **params) -> "Ask": ...   # sorts, turns lists into sorted tuples

@dataclass(frozen=True, slots=True)
class Reply:
    ask: Ask; status: Status; content: dict | None; read_at: datetime
    error_code: str | None = None; error_text: str | None = None
    pages: int = 1; rows: int | None = None; took_ms: int = 0
```

"Not tried" is not saved. It is simply an ask without a reply.

## 3. Where it lives

| | |
|---|---|
| macOS | `~/Library/Application Support/CloudSentinel` |
| Linux | `$XDG_DATA_HOME/cloudsentinel`, else `~/.local/share/cloudsentinel` |
| Somewhere else | `cloudsentinel --data FOLDER` or `CLOUDSENTINEL_DATA` |

```text
cloudsentinel.sqlite        tables
raw/ab/ab12….json.gz        AWS replies. The file name is the fingerprint (SHA-256) of the contents
results/<id>.json.gz        finished results
hash.key                    random key, to compare logins without saving them (03-collector.md, section 8)
log/cloudsentinel.log       call names, status, times. No contents
backup/                     copy made before each database change
app.lock                    who is using this folder: process, port, start time
open.html                   opens the browser at the start, deleted after 30 seconds (10-api.md, section 2)
```

- The folder has mode 0700, files 0600 (`os.umask(0o077)` at start).
- **It is never inside the repo.** The app refuses a data folder that lies in a git working tree and says why: one careless
  `git add .` would publish a map of the account.
- The contents are not encrypted by us. FileVault does that on a Mac. The README says so plainly.
- One app per data folder: a lock file (`fcntl.flock`). A second start says "CloudSentinel is already running" and where.

**Why raw replies are files and not table rows:** they are written once and never changed, the same reply from ten scans is
one file, and the database stays small and quick.

## 4. Tables

The full SQL is in `../reference/schema.sql` and was loaded and used in the tests. In short:

| Table | One row is | Notes |
|---|---|---|
| `account` | one AWS account | `aws:111122223333`, so China and GovCloud can't collide. `tenant` is there for a hosted version later |
| `scan` | one press of "Scan" | service, region, status, rounds, who ran it, versions of the app, boto3 and the redactor |
| `reply` | one AWS call and its outcome | refusals too. Contents are in the file |
| `analysis` | one time the rules ran | which replies, which rules, which settings, as of when |
| `analysis_reply` | one reply that an analysis used | keeps clean-up from deleting something still needed |
| `path`, `finding` | one result | can be thrown away and worked out again |
| `mark` | something the person told us | important, accepted, "I fixed it". Never deleted by a scan |
| `setting` | one setting | |
| `explanation` | one AI text | safe to delete. Belongs to no account, because equal facts share one text |

Rules for the database:

1. `STRICT` tables, foreign keys on, WAL mode, 5 second busy timeout.
2. Ordinary tables with a unique index. `WITHOUT ROWID` doubled the size in our test.
3. Times are UTC text in one format (`2026-12-24T10:15:00.000Z`), so sorting text sorts time. Thousandths, because many replies come within
   one second.
4. Version number in `PRAGMA user_version`. A newer app copies the database to `backup/`, then runs `002.sql`, `003.sql` and
   so on, each in one transaction. An older app that meets a newer database stops with a clear message.
5. Contents first, then the row: write `….part`, flush, rename, then insert. A crash leaves at worst an unused file.
6. All writes go through one connection with a lock. Readers have their own.

## 5. "What do we know right now?"

```python
# store/replies.py
def newest(store, account_id: str, region: str, as_of: datetime | None = None) -> dict[Ask, Known]: ...

@dataclass(frozen=True, slots=True)
class Known:
    reply: Reply                         # the newest one with usable contents, else the newest refusal
    reply_id: int
    refused_at: datetime | None          # a later try that failed
    refusal_id: int | None               # that try, so clean-up keeps it
```

The rules, each one tested by a story and by breaking it on purpose:

| # | Rule | Why |
|---|---|---|
| 1 | The newest `ok` or `none` reply wins | |
| 2 | A later refusal, timeout or failure never removes the older contents. It sets `refused_at` | Otherwise one missing permission makes servers "disappear". Real scanners had exactly this bug (05-scale.md, section 4.5) |
| 3 | `partial` is only used when there is no complete reply. It can prove that something exists, never that it doesn't | |
| 4 | A reply about one thing counts only while that thing is still in the newest list, and only if the thing was made before the reply was read | A bucket that was deleted and made again under the same name is another bucket |
| 5 | Accounts never mix. Regions never mix. Replies of global services (IAM, Organizations, the bucket list) have region `global` and are shared | |
| 6 | `as_of` gives the picture of an earlier moment | Comparing scans, and repeating an old result exactly |

A list that was refused, that has missing pages or that comes without its list field never says that something is gone.

For rule 4 the catalogue has one more field on lists, `born`, which names the field with the creation time. Users and roles are in it too: an
older reply about the access keys of a user doesn't count for a new user with the same name.

| Thing | Known by | `born` |
|---|---|---|
| Bucket | name | `CreationDate`. AWS also moves this date when the bucket's policy is edited. That is fine: then our reply is out of date anyway |
| Function | name | `LastModified` |
| Database | `DbiResourceId`, not its name | `InstanceCreateTime` |
| Table | name | `CreationDateTime` |
| Role, user | `RoleId`, `UserId`. Trust policies show the ID when a role was made again | bulk reply, always of one moment |
| Server, group, subnet, key, secret, snapshot | its own ID, never reused | not needed |

## 6. How old may a fact be?

| Situation | What happens |
|---|---|
| A normal scan | Whatever a rule needs is read again in this scan, at the moment the rule asks for it. An S3 scan repeats the EC2 calls that its paths need, and no others |
| Reading again was refused | The old fact is still used, but every path that rests on it is **possible**, with "last read on 23 December, today's check was refused" |
| The last scan here was cut off less than an hour ago (sign-in ended, app closed) | This scan finishes it: what it read counts as read now. Otherwise a scan that takes longer than a sign-in lasts could never end |
| `max_age_minutes` is above 0 | Facts of the *other* services that are younger are used as they are, and a notice says so: "Bucket facts are from 10:00". Only for big accounts that are scanned many times a day |
| Fact behind a path or finding of the last result | Read again in the last two cases too. Someone who closes a port and scans again two minutes later must see it closed (07, section 13) |
| Before a path is shown | If a fact behind it is older than 10 minutes, it is read once more (03-collector.md, section 7) |

**Why 0 is the default.** With one hour, a bucket that was opened five minutes after an EC2 scan would be missed by the next EC2 scan, without
a word. That was in the first version of this plan, and writing down the edge cases found it. The price of 0 is time: in the lab 31 calls
instead of 12, in a big account some minutes. Accuracy matters more.

This needs to know exactly which replies a path rests on. Nobody lists them by hand, because that list would be wrong one
day. The picture notes them by itself:

```python
# account/picture.py
class Picture:
    """What we know about one account. Notes what was looked at and what is missing."""
    def __init__(self, known: Mapping[Ask, Known], *, region: str, is_fresh: Callable[[Known], bool]): ...    # scan.py knows how old is too old
    def get(self, service, operation, /, **params) -> dict | None | Unread    # contents, None = "there is none", Unread = we don't know
    def rows(self, service, operation, /, **params) -> list[dict] | Unread    # the list named in the catalogue
    def seen(self, service, operation) -> list                                # only for the map: as much as we have, wants nothing
    def complete(self, service, operation, /, **params) -> bool               # may something that isn't in it count as "not there"?
    def once(self, key: Hashable, fn: Callable[[], T]) -> T                   # work out once, remember which replies it used
    def trace(self) -> ContextManager[set[Ask]]                               # collects every ask that is touched inside
    @property
    def wanted(self) -> frozenset[Ask]                                        # asked for, but missing or too old
```

How it works: every `get` writes the ask into the open trace. `once` stores a value together with its trace, and adds that
trace to whoever uses the value later. So each answer ends up with its own exact list of replies. That list does four jobs:

1. proof on the screen ("this comes from DescribeSecurityGroups, read at 10:15"),
2. the age of a path,
3. "which permission is missing for this?",
4. "why is this path gone?" (which reply changed since last time).

## 7. Stories the code must pass

From `store_check.py`. They become `tests/store/test_joining.py`.

| Story | Expected |
|---|---|
| EC2, then S3 half an hour later, with `max_age_minutes` at 60 | Same 3 paths. 12 calls instead of 31, none to EC2 |
| EC2, then S3 a day later | Same 3 paths. The server facts are read again |
| A day later all server calls are refused | 3 paths still shown. The two through the server are "possible", the public bucket stays confirmed |
| One bucket's policy is refused the next day | Only the path to that bucket gets weaker |
| Public bucket deleted and made again, policy refused | Never called public. Shown as an open end |
| Server deleted | Its paths are gone |
| Two accounts with the same IDs and bucket names | No mixing |
| Second region, with `max_age_minutes` at 60 | IAM is not read again, the first region's result doesn't change |
| Power goes out after round 2 | That scan is "interrupted". The next one goes on from there and repeats none of its calls |
| A bucket is opened to everyone five minutes after an EC2 scan, then EC2 again | Found |
| The ports are closed five minutes after an EC2 scan, then S3 | The two paths through the server are gone |
| Same data again, after a restart, or as of yesterday | The same bytes |

## 8. Keeping and deleting

- Keep the last 30 scans of each account and region, every reply that a kept result uses, and every reply and refusal that counts right now.
  Without the last part, thirty EC2 scans would push out the one S3 scan from last month. `clean_up()` runs after a scan.
- "Forget this account" in Settings deletes its rows and files, all AI texts and the copies in `backup/`, then runs `VACUUM` and empties the
  WAL file. Files shared with another account stay.
- `account.name` is the name of the sign-in that was used last, so the page can say "lab, 111122223333".
- Marks survive clean-up. They only go with "forget".
- Exporting a result writes a file that the person chooses. The app never sends data anywhere, except to Claude when AI text
  is on (09-ai-text.md says exactly what).

## 9. Functions

| File | Functions |
|---|---|
| `store/db.py` | `data_folder(override) -> Path`, `open_store(folder, now) -> Store` (also marks scans that were cut off), `migrate(db, backup, now)`, `Store.write()` (transaction), `Store.read()`, `Store.alone()` (files and rows together), `Store.close()` |
| `store/replies.py` | each takes the store first: `start_scan(...)`, `save_reply(scan, reply) -> int`, `end_scan(...)`, `cut_off(account, region, now) -> datetime | None`, `newest(...)`, `tried(scan) -> set[Ask]`, `may_reuse(known, since, redactor_version) -> bool`, `clean_up(keep=30)`, `forget(account) -> (scans, files)`. And `load(folder, hash) -> dict | None`, None when the file is missing or damaged |
| `store/results.py` | `save_result(result) -> str`, `result(analysis_id)`, `last_result(account, region, before=None)`, `paths(...)`, `path(key)`, `saved_text(key)`, `save_text(key, body)` |
| `store/marks.py` | `set_mark(...)`, `remove_mark(...)`, `marks(account_id) -> Marks` |
| `account/picture.py` | `Picture` as above. A reply that came without its list is `Unread`, not an empty list |

## 10. Done when

- [ ] All twelve stories pass, and all broken versions in `tools/break_store.py` are noticed. In step 3 the stories check which replies count,
      in step 16 also their paths, because that needs attack steps.
- [ ] `SIGKILL` in the middle of a scan leaves a database that opens, 20 times out of 20 (a test starts a child process and kills it at random moments).
- [ ] Refuses a data folder inside a git repo. Files are 0600.
- [ ] A test greps the whole data folder after a scan of the "secrets everywhere" account for 12 planted logins and finds none.
