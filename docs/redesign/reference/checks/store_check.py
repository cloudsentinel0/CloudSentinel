"""EC2 today, S3 tomorrow: does the saved data join up the right way? Twelve stories, each with its expected ending."""
import copy, json, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab1, run_lab, store, twins

MIN, HOUR, DAY = 60, 3600, 86400
A, B = "aws:111122223333", "aws:444455556666"
wrong = 0


def cloud(*changes, refuse=()):
    """A play AWS account: the lab, changed. refuse = calls that say no."""
    a = copy.deepcopy(run_lab.saved())
    for c in changes: c(a)
    def call(svc, op, params):
        if (svc, op) in refuse: return {"_error": "AccessDenied"}
        hit = [x for x in a if x["service"] == svc and x["operation"] == op and x["params"] == params]
        return hit[0]["response"] if hit else {"_error": "AccessDenied"}
    return call


def check(story, ok, note=""):
    global wrong; wrong += not ok; print("ok   " if ok else "WRONG", story, "|", note)


def brief(ps): return sorted(("customer" if "customer" in p["target"] else "backups", p["steps"][0][0], p["status"]) for p in ps)


LAB = cloud(); T = 10 * DAY

# 1 and 2. EC2 now, S3 half an hour later (with facts of the last hour allowed), S3 the next day
s = store.Store(); first, made1, _ = store.scan(s, LAB, A, "ec2", "us-east-1", T)
second, made2, _ = store.scan(s, LAB, A, "s3", "us-east-1", T + 30 * MIN, reuse=HOUR)
n = lambda made, svc: sum(m.startswith(svc + ":") for m in made)
check("S3 half an hour after EC2, facts of the last hour allowed: the saved server data is used", brief(first) == brief(second) and len(first) == 3 and n(made2, "ec2") == 0 and n(made2, "s3") > 0, f"first {len(made1)} calls, then {len(made2)}: ec2 {n(made2, 'ec2')}, iam {n(made2, 'iam')}, s3 {n(made2, 's3')}")
third, made3, _ = store.scan(s, LAB, A, "s3", "us-east-1", T + DAY)
check("S3 the next day reads the server data again", brief(third) == brief(first) and n(made3, "ec2") > 0, f"{len(made3)} calls, ec2 {n(made3, 'ec2')}")

# 3. The next day AWS refuses the server calls: old facts stay visible, but nothing that rests on them is confirmed
no_ec2 = [("ec2", x["operation"]) for x in run_lab.saved() if x["service"] == "ec2"]
s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, _, _ = store.scan(s, cloud(refuse=no_ec2), A, "ec2", "us-east-1", T + DAY)
check("server calls refused the next day", len(ps) == 3 and all((p["status"] == "possible") == (p["steps"][0][0] == "NET-FOOTHOLD") for p in ps), str(brief(ps)))

# 4. Only one bucket policy is refused the next day: only the paths through that bucket get weaker
one = cloud(); weak = lambda svc, op, p: {"_error": "AccessDenied"} if op == "GetBucketPolicy" and p.get("Bucket") == lab1.CUST.split(":::")[-1] else one(svc, op, p)
s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, _, _ = store.scan(s, weak, A, "s3", "us-east-1", T + DAY)
check("one bucket policy refused the next day", [p["status"] for p in ps if "customer" in p["target"]] == ["possible"] and all(p["status"] == "confirmed" for p in ps if "customer" not in p["target"]), str(brief(ps)))

# 5. The public bucket is deleted and made again under the same name, and its policy can't be read: the old "public" must not survive
back = lab1.BACK.split(":::")[-1]
def reborn(a):
    for b in run_lab.find(a, "s3", "ListBuckets")["Buckets"]:
        if b["Name"] == back: b["CreationDate"] = T + 5 * HOUR
new = cloud(reborn); hidden = lambda svc, op, p: {"_error": "AccessDenied"} if op == "GetBucketPolicy" and p.get("Bucket") == back else new(svc, op, p)
s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, _, ends = store.scan(s, hidden, A, "s3", "us-east-1", T + DAY)
check("same bucket name, new bucket, policy refused", not any(p["steps"][0][0] == "S3-PUBLIC-READ" for p in ps) and any(back in e for e in ends), f"{brief(ps)}, open end: {[e for e in ends if back in e]}")

# 6. The server is gone: its paths go. The list is refused instead: they stay
def gone(a): run_lab.find(a, "ec2", "DescribeInstances")["Reservations"] = []
s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, _, _ = store.scan(s, cloud(gone), A, "ec2", "us-east-1", T + DAY)
check("server deleted: only the public bucket is left", [p["steps"][0][0] for p in ps] == ["S3-PUBLIC-READ"], str(brief(ps)))

# 7. Two accounts in one database, with the same IDs and bucket names
shut = next(c for name, c, _ in twins.CASES if name == "all three ports closed")
s = store.Store(); a1, _, _ = store.scan(s, LAB, A, "ec2", "us-east-1", T); b1, made, _ = store.scan(s, cloud(shut), B, "ec2", "us-east-1", T + MIN); saved = store.look(s.newest(A, "us-east-1"))[0]; a2, _, _ = store.scan(s, LAB, A, "s3", "us-east-1", T + 2 * MIN)
check("two accounts never mix", len(a1) == 3 and len(b1) == 1 and brief(a1) == brief(saved) == brief(a2) and n(made, "ec2") > 0, f"account A {len(a1)}, account B {len(b1)}, account A again {len(a2)}")

# 8. Another region of the same account: IAM and the buckets are shared, servers are not
empty = cloud(gone); s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, made, _ = store.scan(s, empty, A, "ec2", "eu-west-1", T + MIN, reuse=HOUR); again = store.look(s.newest(A, "us-east-1"))
check("another region does not touch the first one", len(ps) == 1 and n(made, "iam") == 0 and n(made, "ec2") > 0 and len(again[0]) == 3, f"eu-west-1 {len(ps)}, us-east-1 still {len(again[0])}, iam calls {n(made, 'iam')}")

# 9. The power goes out after the second round. The next scan finishes with what was saved
with tempfile.TemporaryDirectory() as d:
    s = store.Store(d); _, made, _ = store.scan(s, LAB, A, "ec2", "us-east-1", T, stop_after=2); s.db.close()
    s = store.Store(d); state = s.db.execute("SELECT status FROM scan").fetchone()[0]; ps, more, _ = store.scan(s, LAB, A, "s3", "us-east-1", T + 5 * MIN)
    check("stopped halfway, finished by the next scan", state == "interrupted" and len(ps) == 3 and n(more, "ec2") == 0, f"first scan is '{state}' with {len(made)} calls, the next made {len(more)}")
    # 10. The same saved replies always give the same bytes, also for an earlier day and after a restart
    one = json.dumps(store.look(s.newest(A, "us-east-1"))[0], sort_keys=True, default=str); s.db.close(); s = store.Store(d)
    two = json.dumps(store.look(s.newest(A, "us-east-1"))[0], sort_keys=True, default=str)
    store.scan(s, cloud(shut), A, "ec2", "us-east-1", T + DAY); now = store.look(s.newest(A, "us-east-1"))[0]; then = json.dumps(store.look(s.newest(A, "us-east-1", as_of=T + HOUR))[0], sort_keys=True, default=str)
    check("same data, same result, and yesterday can be looked at again", one == two == then and len(now) == 1, f"today {len(now)} path, yesterday {len(json.loads(then))}")

# 11 and 12. Something changes five minutes after a scan. The next scan sees it, whatever it starts from
cust = lab1.CUST.split(":::")[-1]
def opened(a):
    """The customer bucket gets a policy for everyone, and its switches are gone."""
    for x in a:
        if x["params"].get("Bucket") != cust: continue
        if x["operation"] == "GetPublicAccessBlock": x["response"] = {"_error": "NoSuchPublicAccessBlockConfiguration"}
        if x["operation"] == "GetBucketPolicy": x["response"] = {"Policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{cust}/*"}]})}
s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, _, _ = store.scan(s, cloud(opened), A, "ec2", "us-east-1", T + 5 * MIN)
check("a bucket opened five minutes after an EC2 scan is found by the next EC2 scan", ("customer", "S3-PUBLIC-READ", "confirmed") in brief(ps), f"{len(ps)} paths")
s = store.Store(); store.scan(s, LAB, A, "ec2", "us-east-1", T); ps, _, _ = store.scan(s, cloud(shut), A, "s3", "us-east-1", T + 5 * MIN)
check("ports closed five minutes after an EC2 scan are seen by an S3 scan", [p["steps"][0][0] for p in ps] == ["S3-PUBLIC-READ"], str(brief(ps)))
print(f"stories 12, wrong {wrong}")
sys.exit(wrong > 0)
