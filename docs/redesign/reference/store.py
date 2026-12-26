"""Everything AWS ever told us, and one question: what do we know about this account right now?

Every scan reads again whatever a rule needs, so nothing that changed since the last scan is missed. What earlier scans saved is
used where AWS refuses to repeat it, to finish a scan that was cut off, to compare, and to save calls if the person asks for that.
Four rules keep old facts honest:
  1. The newest complete reply wins. A refusal never wipes out what we knew, it only marks it "couldn't check again".
  2. A reply about one thing counts only while that very thing still exists. A bucket deleted and made again under
     the same name is a new bucket, and what we knew about the old one is dropped.
  3. Accounts never mix. Regions never mix. Only truly global replies (IAM, the bucket list) are shared between regions.
  4. A path that rests on an old fact nobody could read again is "possible", never "confirmed"."""
import gzip, hashlib, json, sqlite3
from pathlib import Path
import run_lab
from account import NOT_SET, Questions
from engine import discover, is_path, status, ways
from follow import Asking, MAX_ROUNDS

HOUR = 3600
OWN = {"ec2": {"ec2", "elbv2"}, "s3": {"s3", "s3control"}, "iam": {"iam"}}      # what you scan is always read again
GLOBAL = {"iam", "sts", "organizations", "s3", "s3control"}
canon = lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), default=str)


class Store:
    def __init__(self, folder=None):
        self.folder = Path(folder) if folder else None
        self.db = sqlite3.connect(self.folder / "cloudsentinel.sqlite" if folder else ":memory:", isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;")
        if not self.db.execute("PRAGMA user_version").fetchone()[0]:
            self.db.executescript(Path(__file__).with_name("schema.sql").read_text() + "PRAGMA user_version = 1;")
        self.db.execute("UPDATE scan SET status = 'interrupted' WHERE status = 'running'")      # nobody is left who could finish it
        self.files = {}

    # ---- contents are kept once, under their own fingerprint
    def _put(self, content):
        raw = canon(content).encode(); h = hashlib.sha256(raw).hexdigest()
        if self.folder:
            p = self.folder / "raw" / h[:2] / f"{h}.json.gz"
            if not p.exists():
                p.parent.mkdir(parents=True, exist_ok=True); t = p.with_suffix(".part"); t.write_bytes(gzip.compress(raw, mtime=0)); t.replace(p)
        else: self.files[h] = raw
        return h

    def _get(self, h):
        return json.loads(gzip.decompress((self.folder / "raw" / h[:2] / f"{h}.json.gz").read_bytes()) if self.folder else self.files[h])

    # ---- writing
    def start(self, account, service, region, now):
        self.db.execute("INSERT OR IGNORE INTO account (id, number, first_seen) VALUES (?, ?, ?)", (account, account.split(":")[1], str(now)))
        n = self.db.execute("SELECT count(*) FROM scan").fetchone()[0]; sid = f"scan-{n + 1:04d}"
        self.db.execute("INSERT INTO scan (id, account_id, service, region, status, started_at, caller_arn, app_version, botocore_version, redactor_version)"
                        " VALUES (?, ?, ?, ?, 'running', ?, 'arn', '0', '0', 1)", (sid, account, service, region, f"{now:012d}"))
        return sid

    def save(self, sid, region, service, operation, params, response, now):
        code = response.get("_error") if isinstance(response, dict) else None
        state = "ok" if code is None else "none" if code in NOT_SET else "denied"
        account = self.db.execute("SELECT account_id FROM scan WHERE id = ?", (sid,)).fetchone()[0]
        self.db.execute("INSERT INTO reply (account_id, scan_id, region, service, operation, params, status, error_code, read_at, content_hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (account, sid, "global" if service in GLOBAL else region, service, operation, canon(dict(params)), state, code, f"{now:012d}", self._put(response) if state == "ok" else None))

    def end(self, sid, state, rounds, now):
        self.db.execute("UPDATE scan SET status = ?, rounds = ?, ended_at = ? WHERE id = ?", (state, rounds, f"{now:012d}", sid))

    # ---- reading
    def cut_off(self, account, region, now):
        """When the last scan here started, if it was cut off less than an hour ago. Then what it read still counts."""
        r = self.db.execute("SELECT s.started_at, s.status, max(r.read_at) AS last FROM scan s LEFT JOIN reply r ON r.scan_id = s.id WHERE s.account_id = ? AND s.region = ? GROUP BY s.id ORDER BY s.id DESC", (account, region)).fetchone()
        return int(r["started_at"]) if r and r["status"] in ("interrupted", "partial") and r["last"] and now - int(r["last"]) < HOUR else None

    def newest(self, account, region, as_of=10**11):
        """{(service, operation, params): dict(response, read_at, refused_at)}: the newest complete reply for every call."""
        out = {}
        for r in self.db.execute("SELECT * FROM reply WHERE account_id = ? AND region IN (?, 'global') AND read_at <= ? ORDER BY read_at, id", (account, region, f"{as_of:012d}")):
            key = (r["service"], r["operation"], tuple(sorted(json.loads(r["params"]).items()))); old = out.get(key)
            if r["status"] in ("ok", "none") or old is None or old["status"] == "denied":
                out[key] = dict(status=r["status"], read_at=int(r["read_at"]), refused_at=None, response=self._get(r["content_hash"]) if r["status"] == "ok" else {"_error": r["error_code"]})
            else: old["refused_at"] = int(r["read_at"])
        # rule 2: is it still the same bucket?
        lst = out.get(("s3", "ListBuckets", ()))
        if lst and lst["status"] == "ok":
            born = {b["Name"]: b["CreationDate"] for b in lst["response"]["Buckets"]}
            for key in [k for k in out if k[0] == "s3" and k[2] and k[2][0][0] == "Bucket"]:
                b = key[2][0][1]
                if (b not in born and lst["read_at"] >= out[key]["read_at"]) or (b in born and seconds(born[b]) > out[key]["read_at"]): del out[key]
        return out

    def tried(self, sid):
        return {(r[0], r[1], tuple(sorted(json.loads(r[2]).items()))) for r in self.db.execute("SELECT service, operation, params FROM reply WHERE scan_id = ?", (sid,))}


def seconds(t):                                  # the lab writes dates as text, the tests write numbers
    return t if isinstance(t, int) else 0


class Known(Asking):
    """The picture of one account. Asks for what is missing or too old, and remembers which replies every answer used."""

    def __init__(self, known, tried=frozenset(), fresh_after=lambda service: 0):
        self.known, self.tried, self.fresh_after, self.trace, self.made = known, tried, fresh_after, set(), {}
        super().__init__([dict(service=k[0], operation=k[1], params=dict(k[2]), response=v["response"]) for k, v in known.items()])

    def answers(self, service, operation, **params):
        key = (service, operation, tuple(sorted(params.items()))); row = self.known.get(key); self.trace.add(key)
        if key not in self.tried and (row is None or row["read_at"] < self.fresh_after(service)): self.asked.add(key)
        return super().answers(service, operation, **params)

    def once(self, name, fn):
        """Work something out once, and hand its list of replies to everyone who uses it."""
        if name not in self.made:
            outer, self.trace = self.trace, set(); value = fn(); self.made[name] = (value, self.trace); self.trace = outer
        value, used = self.made[name]; self.trace |= used
        return value


def kept(name, fn):
    return property(lambda s: s.a.once(name, lambda: fn(s.a)), lambda s, v: None)


class Traced(Questions):
    net, scp = kept("net", lambda a: a.net()), kept("scp", lambda a: a.scps())
    who, iam_read = kept("who", lambda a: a.identities() or {}), kept("iam", lambda a: a.identities() is not None)

    def used(self, step):
        """Exactly the replies one step rests on: ask its questions again, one by one, and watch what they touch."""
        self.memo, self.a.trace = {}, set(); t = run_lab.table(self)
        for text, _ in step.proof:
            name, args = text.split("(", 1); args = args[:-1].split(", ")
            if name in t: list(t[name](*args))
        return set(self.a.trace)


def look(known, tried=frozenset(), fresh_after=lambda service: 0):
    acct = Known(known, tried, fresh_after); q = Traced(acct)
    found = discover(run_lab.RULES, run_lab.table(q), [run_lab.NET]); asked = set(acct.asked)
    ps = [(f, r) for f in sorted((f for f in found.facts if f.name in ("reads", "admin")), key=str) for r in ways(found, f)[0] if is_path(r)]
    out = []
    for f, r in ps:
        used = set().union(*[q.used(s) for s in r])
        old = sorted(k[:2] for k in used if k in known and known[k]["read_at"] < fresh_after(k[0]))
        out.append(dict(target=str(f), steps=[(s.rule.id, s.fact.args) for s in r], status="possible" if old else status(r)[0], old=old, used=len(used)))
    return out, asked, dict(q.open_ends)


def scan(store, aws, account, service, region, now, stop_after=None, reuse=0):
    """aws(service, operation, params) -> the reply. Returns the paths and the calls that were really made.
    reuse: how many seconds old the facts of other services may be. 0 means that everything is read again."""
    since = store.cut_off(account, region, now); since = now if since is None else since
    sid = store.start(account, service, region, now); start, made = now, []
    fresh = lambda s: since if s in OWN[service] or s == "sts" else min(since, start - reuse)
    for number in range(1, MAX_ROUNDS + 2):
        paths, asked, ends = look(store.newest(account, region), store.tried(sid), fresh) if made else ([], {("sts", "GetCallerIdentity", ())}, {})
        if not asked or number > MAX_ROUNDS: break
        for svc, op, params in sorted(asked):
            now += 1; store.save(sid, region, svc, op, params, aws(svc, op, dict(params)), now); made.append(f"{svc}:{op}")
        if stop_after == number: return paths, made, ends          # the power goes out
    store.end(sid, "done", number - 1, now)
    return paths, made, ends
