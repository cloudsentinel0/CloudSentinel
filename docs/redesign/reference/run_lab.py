"""End to end on the lab: saved answers -> doors, permissions, rules -> paths. Then change one thing and look again."""
import copy, json, sys, yaml
from account import Account, Questions
from answers import yes, no, unknown, NAMES
from engine import Rule, Fact, discover, rank, route, ways, status, is_path, choke_points
from network import ways_in
import lab1

RULES = [Rule.read(r) for r in yaml.safe_load(open("rules.yaml"))]
NET = Fact("outside", ("internet",))


def saved():
    return [dict(zip(("service", "operation", "params", "response"), c)) for c in lab1.calls()]


def table(q):
    t = q.table()
    acct = q.a.id
    def server_of(arn, i): yield (arn, arn.split("/")[-1]), yes()
    def secret_key(s, k):
        for x in q.a.rows("secretsmanager", "ListSecrets", "SecretList") or []:
            if s in (None, x["ARN"]): yield (x["ARN"], x.get("KmsKeyId", "aws-managed")), yes(f"encrypted with {x.get('KmsKeyId', 'the AWS managed key')}")
    def can_use_key(x, k):
        yield (x, k), yes("the AWS managed key is open to everyone who may read the secret") if k == "aws-managed" else q.decide(x, "kms:Decrypt", k)
    t.update(server_of=server_of, secret_key=secret_key, can_use_key=can_use_key)
    return t


def paths(answers, start=(NET,), note=False, rules=None):
    """Every different way to every target. An open door on its own is not a path."""
    q = Questions(Account(answers)); found = discover(rules or RULES, table(q), list(start), note)
    out = [(f, r) for f in sorted((f for f in found.facts if f.name in ("reads", "admin")), key=str) for r in ways(found, f)[0] if is_path(r)]
    return q, found, out


def short(x):
    x = str(x)
    for a, b in ((lab1.INST, "server"), (lab1.CUST, "CUSTOMER"), (lab1.BACK, "BACKUPS"), (lab1.LOGS, "LOGS"), ("arn:aws:s3:::", ""), (f"arn:aws:iam::{lab1.ACCT}:role/", ""), (f"arn:aws:iam::{lab1.ACCT}:user/", "")):
        x = x.replace(a, b)
    return x.split(":secret:")[-1]


def line(f, r):
    st, hard, wide, assumed = status(r)
    return " > ".join([str(r[0].before[0].args[0]).split("/")[-1]] + [short(s.fact.args[0]) for s in r]) + f"  [{st}{', org limits not checked' if wide else ''}{', assumes 1 thing' if assumed else ''}{', unknown: ' + hard[0].what if hard else ''}]"


def find(ans, svc, op, **p):
    return next(a for a in ans if a["service"] == svc and a["operation"] == op and all(a["params"].get(k) == v for k, v in p.items()))["response"]


if __name__ == "__main__":
    q, found, ps = paths(saved())
    print("LAB AS WRITTEN:", len(ps), "paths")
    for f, r in ps: print("  ", line(f, r))
    doors, _ = ways_in(q.net, lab1.INST)
    for d in doors: print(f"   door: {d.kind:14s} {d.answer.name:8s} {'; '.join(d.answer.because)[:170]}")
    f, r = next(x for x in ps if len(x[1]) > 1 and "customer" in str(x[0]))
    print("\nPROOF of", short(f))
    for s in r:
        print("  *", s.rule.id, "|", short(s.rule.say.format(**s.env)), "| assumes:" if s.rule.assumes else "", short(s.rule.assumes.format(**s.env)) if s.rule.assumes else "")
        for qn, a in s.proof: print("       ", a.name, "-", "; ".join(short(b) for b in a.because)[:230])
    print("  steps that every way needs:", [s.rule.id for s in choke_points(found, f)])
