"""Toy account that compares four ways to model attack paths with a brute-force simulation.
Made-up data only. No AWS access. Standard library only.  python3 -I worked_example.py"""
import itertools
from collections import deque

FLAGS = ["port_open", "send_cmd", "attach", "deny_attach", "ci_assume", "web_assume",
         "boundary", "web_pass", "web_run", "ci_run", "cycle"]
ROLE_OF = {"web-01": "web-role", "ci-01": "ci-role"}
TARGET = ("can_read", "customer-data")

def allowed(c, who, action, res, attached=frozenset()):
    """Same policy evaluation for every method, so only the path model differs."""
    if action == "ssm:SendCommand": return who == "web-role" and c["send_cmd"]
    if action == "iam:AttachRolePolicy":
        return who == "web-role" and res == "batch-role" and c["attach"] and not c["deny_attach"]
    if action == "sts:AssumeRole":
        return ((who, res) == ("ci-role", "batch-role") and c["ci_assume"]) or \
               ((who, res) == ("web-role", "batch-role") and c["web_assume"]) or \
               ((who, res) == ("batch-role", "ci-role") and c["cycle"])
    if action == "iam:PassRole": return who == "web-role" and res == "admin-ec2-role" and c["web_pass"]
    if action == "ec2:RunInstances":
        return (who == "web-role" and c["web_run"]) or (who == "ci-role" and c["ci_run"])
    if action == "s3:GetObject":
        return who == "admin-ec2-role" or (who == "batch-role" and who in attached and not c["boundary"])
    return False

ROLES = ["web-role", "ci-role", "batch-role", "admin-ec2-role"]

def fixed_point(c, same_caller=True, without=None):
    """Growing attacker state. Returns {fact: (rule, inputs)} with the first proof found."""
    f = {}
    def add(fact, rule, *inputs):
        if fact not in f and fact != without:
            f[fact] = (rule, inputs); return True
        return False
    while True:
        new = False
        if c["port_open"]: new |= add(("can_reach", "web-01"), "NET-REACH")
        if ("can_reach", "web-01") in f: new |= add(("runs_code_on", "web-01"), "FOOTHOLD (assumed)", ("can_reach", "web-01"))
        for h, r in ROLE_OF.items():
            if ("runs_code_on", h) in f: new |= add(("controls", r), "EC2-ROLE-CREDENTIALS", ("runs_code_on", h))
        held = [r for r in ROLES if ("controls", r) in f]
        att = frozenset(x[1] for x in f if x[0] == "policy_attached")
        for x in held:
            if allowed(c, x, "ssm:SendCommand", "ci-01"): new |= add(("runs_code_on", "ci-01"), "SSM-SENDCOMMAND", ("controls", x))
            for r in ROLES:
                if allowed(c, x, "iam:AttachRolePolicy", r): new |= add(("policy_attached", r), "IAM-ATTACH-ROLE-POLICY", ("controls", x))
                if allowed(c, x, "sts:AssumeRole", r): new |= add(("controls", r), "STS-ASSUME-ROLE", ("controls", x))
                if allowed(c, x, "iam:PassRole", r):
                    for z in held:
                        if (z == x or not same_caller) and allowed(c, z, "ec2:RunInstances", "*"):
                            new |= add(("controls", r), "EC2-LAUNCH-WITH-ROLE", ("controls", x), ("controls", z))
            if allowed(c, x, "s3:GetObject", "customer-data", att):
                extra = [("policy_attached", x)] if x in att else []
                new |= add(TARGET, "S3-READ", ("controls", x), *extra)
        if not new: return f

def bfs(edges, start, goal):
    seen, q = {start}, deque([start])
    while q:
        n = q.popleft()
        for a, b in edges:
            if a == n and b not in seen: seen.add(b); q.append(b)
    return goal in seen

def base_edges(c):
    e = [("web-01", "web-role"), ("ci-01", "ci-role"), ("admin-ec2-role", "data")]
    if c["port_open"]: e.append(("internet", "web-01"))
    if c["send_cmd"]: e.append(("web-role", "ci-01"))
    e += [(x, r) for x in ROLES for r in ROLES if allowed(c, x, "sts:AssumeRole", r)]
    return e

def naive(c):
    """One walkable edge per permission, plus the usual 'can change it, so treat it as admin' shortcut."""
    e = base_edges(c)
    for x in ROLES:
        for r in ROLES:
            if allowed(c, x, "iam:AttachRolePolicy", r): e += [(x, r), (r, "data")]
            if allowed(c, x, "iam:PassRole", r): e.append((x, r))
    return bfs(e, "internet", "data")

def composite(c):
    """Multi-permission techniques become one edge, checked on one principal. Bounded roles are skipped."""
    e = base_edges(c)
    for x in ROLES:
        for r in ROLES:
            if allowed(c, x, "iam:PassRole", r) and allowed(c, x, "ec2:RunInstances", "*"): e.append((x, r))
            if allowed(c, x, "iam:AttachRolePolicy", r) and allowed(c, x, "sts:AssumeRole", r) and not c["boundary"]: e.append((x, "data"))
    return bfs(e, "internet", "data")

def simulate(c):
    """Independent check: try every order of single API calls, each made by one identity, on a live copy of the account."""
    if not c["port_open"]: return False
    start = (frozenset(["web-role"]), frozenset())
    seen, q = {start}, deque([start])
    while q:
        ids, att = q.popleft()
        for me in ids:
            if me == "admin-ec2-role": return True
            if me == "batch-role" and "batch-role" in att and not c["boundary"]: return True
            nxt = []
            if me == "web-role":
                if c["send_cmd"]: nxt.append((ids | {"ci-role"}, att))
                if c["attach"] and not c["deny_attach"]: nxt.append((ids, att | {"batch-role"}))
                if c["web_assume"]: nxt.append((ids | {"batch-role"}, att))
                if c["web_pass"] and c["web_run"]: nxt.append((ids | {"admin-ec2-role"}, att))
            if me == "ci-role" and c["ci_assume"]: nxt.append((ids | {"batch-role"}, att))
            if me == "batch-role" and c["cycle"]: nxt.append((ids | {"ci-role"}, att))
            for s in nxt:
                if s not in seen: seen.add(s); q.append(s)
    return False

if __name__ == "__main__":
    methods = {"plain graph, one edge per permission": naive, "composite edges, one principal": composite,
               "fixed point, caller not tracked": lambda c: TARGET in fixed_point(c, False),
               "fixed point, caller named": lambda c: TARGET in fixed_point(c, True)}
    combos = [dict(zip(FLAGS, v)) for v in itertools.product([False, True], repeat=len(FLAGS))]
    truth = [simulate(c) for c in combos]
    print("settings combinations:", len(combos), "| with a real path:", sum(truth))
    for name, fn in methods.items():
        got = [fn(c) for c in combos]
        print("  %-40s false paths %4d | missed paths %4d" % (name, sum(g and not t for g, t in zip(got, truth)), sum(t and not g for g, t in zip(got, truth))))

    pairs = set()
    for c, real in zip(combos, truth):
        if real and not composite(c):
            f = fixed_point(c)
            pairs.add((f[("policy_attached", "batch-role")][1][0][1], f[("controls", "batch-role")][1][0][1]))
    print("  paths the composite model misses, as (who attaches, who assumes):", pairs)

    base = dict.fromkeys(FLAGS, False); base.update(port_open=True, send_cmd=True, attach=True, ci_assume=True)
    print("\nnamed cases:")
    cases = {"base case (attach by web-role, assume by ci-role)": {}, "attacker cannot reach ci-01": {"send_cmd": False},
             "batch-role has a boundary that blocks S3": {"boundary": True}, "explicit Deny on the attach": {"deny_attach": True},
             "PassRole on web-role, RunInstances on ci-role": {"attach": False, "web_pass": True, "ci_run": True}, "roles assume each other (cycle)": {"cycle": True}}
    print("  %-50s %-7s" % ("case", "truth"), " ".join("%-10s" % n for n in ["plain", "composite", "no caller", "named"]))
    for n, ch in cases.items():
        c = dict(base, **ch)
        print("  %-50s %-7s" % (n, simulate(c)), " ".join("%-10s" % fn(c) for fn in methods.values()))

    print("\nproof for the base case:")
    f = fixed_point(base)
    for fact, (rule, inp) in f.items(): print("  %-32s <- %-24s %s" % (" ".join(fact), rule, " + ".join(" ".join(i) for i in inp)))
    chokes = [x for x in f if x != TARGET and TARGET not in fixed_point(base, without=x)]
    print("  facts that every proof needs:", ["%s(%s)" % x for x in chokes])

    # Unknown settings: exact answer (try every way to fill in the unknowns) against two runs.
    unk = ["send_cmd", "attach", "deny_attach", "ci_assume", "boundary", "web_assume"]
    hurts = {"deny_attach", "boundary"}
    wrong = contagious_wrong = total = 0
    for vals in itertools.product([False, True, None], repeat=len(unk)):
        c = dict(base, **dict(zip(unk, vals)))
        holes = [k for k in unk if c[k] is None]
        res = [simulate(dict(c, **dict(zip(holes, v)))) for v in itertools.product([False, True], repeat=len(holes))]
        exact = "confirmed" if all(res) else "possible" if any(res) else "no path"
        strict = TARGET in fixed_point(dict(c, **{k: k in hurts for k in holes}))
        loose = TARGET in fixed_point(dict(c, **{k: k not in hurts for k in holes}))
        two = "confirmed" if strict else "possible" if loose else "no path"
        lazy = "possible" if holes else exact        # the mistake: any unknown makes the whole answer unknown
        total += 1; wrong += two != exact; contagious_wrong += lazy != exact
    print("\nunknown settings: %d combinations | two runs wrong: %d | 'any unknown means possible' wrong: %d" % (total, wrong, contagious_wrong))

    # One unknown x used in two places. Each occurrence is judged on its own by the two runs.
    def judge(make):
        res = [simulate(dict(base, **make(x, x))) for x in (False, True)]
        exact = "confirmed" if all(res) else "possible" if any(res) else "no path"
        runs = [TARGET in fixed_point(dict(base, **make(p, q))) for p in (False, True) for q in (False, True)]
        return exact, "confirmed" if all(runs) else "possible" if any(runs) else "no path"
    print("same unknown helps and hurts (exact, two runs):", judge(lambda p, q: {"attach": p, "boundary": q}))
    print("either value opens one of two routes (exact, two runs):", judge(lambda p, q: {"ci_assume": p, "web_assume": not q}))

    # Grouping: blank out the ID and compare everything the rules read.
    inst = [{"id": "i-%03d" % i, "role": "web-role", "open": (443,), "public": True} for i in range(100)] + [{"id": "i-100", "role": "web-role", "open": (), "public": True}]
    groups = {}
    for x in inst: groups.setdefault((x["role"], x["open"], x["public"]), []).append(x["id"])
    print("instances:", len(inst), "| groups:", len(groups), "| sizes:", sorted(map(len, groups.values()), reverse=True))
