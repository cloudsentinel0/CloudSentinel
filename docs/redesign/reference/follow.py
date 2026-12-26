"""How far does a scan follow connections? As far as the rules keep asking.

The rules run on what we have. Whenever they touch something nobody has read yet, that call is written down.
We make those calls, and run the rules again. When nobody asks for anything new, the scan is done.
So no list of "connected services" and no fixed depth is needed: a bucket is read because a rule asked about it.

This file plays AWS with the lab's saved answers and proves two things:
  1. the result is the same as with every answer read up front, for each lab variant and each refused call
  2. it stops, and only the calls that some rule needs are made"""
import copy, json
import lab1, run_lab, twins
from account import Account, Questions
from engine import discover, ways, is_path, status

MAX_ROUNDS = 6                  # a safety stop, never a search depth. When it is hit, the result says so


class Asking(Account):
    """An account picture that writes down which calls the rules wanted and nobody has made yet."""

    def __init__(self, saved):
        self.asked = set()
        super().__init__(saved)

    def get(self, service, operation, **params):
        if not self.answers(service, operation, **params):
            self.asked.add((service, operation, tuple(sorted(params.items()))))
        return super().get(service, operation, **params)

    def scps(self):
        if not self.answers("organizations", "DescribeOrganization"):
            self.asked.add(("organizations", "DescribeOrganization", ()))
        return super().scps()


def look(saved):
    """The normal analysis. Returns the paths and what it still wanted to know."""
    acct = Asking(saved); q = Questions(acct); found = discover(run_lab.RULES, run_lab.table(q), [run_lab.NET])
    ps = [(f, r) for f in sorted((f for f in found.facts if f.name in ("reads", "admin")), key=str) for r in ways(found, f)[0] if is_path(r)]
    return q, ps, acct.asked


def scan(aws, log=None):
    """aws: every answer AWS would give. Returns what was read, the paths, the rounds and whether we had to stop early."""
    def read(ask):
        svc, op, params = ask
        hit = [x for x in aws if x["service"] == svc and x["operation"] == op and x["params"] == dict(params)]
        return hit[0] if hit else {"service": svc, "operation": op, "params": dict(params), "response": {"_error": "AccessDenied"}}
    have = [read(("sts", "GetCallerIdentity", ()))]
    for number in range(1, MAX_ROUNDS + 1):
        q, ps, asked = look(have)
        if not asked: return have, q, ps, number - 1, False
        if log: log(number, sorted(asked))
        have += [read(a) for a in sorted(asked)]
    q, ps, asked = look(have)
    return have, q, ps, MAX_ROUNDS, bool(asked)


def seen(q, ps):
    return {(str(f), tuple(s.rule.id for s in r), status(r)[0]) for f, r in ps}, set(q.open_ends)


def same(aws):
    full = run_lab.paths(aws); _, q, ps, rounds, cut = scan(aws)
    return seen(full[0], full[2]) == seen(q, ps) and not cut, rounds


if __name__ == "__main__":
    def show(number, asked):
        print(f"  round {number}: {len(asked)} calls")
        for svc, op, p in asked: print(f"      {svc}:{op}" + (f"  {run_lab.short(p[0][1])}" if p else ""))
    aws = run_lab.saved(); print("THE LAB, STARTING WITH NOTHING BUT 'WHO AM I'")
    have, q, ps, rounds, cut = scan(aws, show)
    print(f"  done after {rounds} rounds, {len(have)} calls. Paths: {len(ps)}")
    for f, r in ps: print("    ", run_lab.line(f, r))
    never = [x for x in aws if x not in have]
    print("  known to AWS but never asked for:", ", ".join(sorted({f"{x['service']}:{x['operation']}" for x in never})) or "nothing")

    wrong, deepest = 0, 0
    for name, change, _ in twins.CASES:
        a = copy.deepcopy(run_lab.saved()); change(a); ok, n = same(a); wrong += not ok; deepest = max(deepest, n)
        if not ok: print("  DIFFERENT:", name)
    refused = 0
    for x in run_lab.saved():
        if x["service"] == "sts": continue
        a = copy.deepcopy(run_lab.saved()); twins.refuse(x["service"], x["operation"], **x["params"])(a); ok, n = same(a); wrong += not ok; refused += 1; deepest = max(deepest, n)
        if not ok: print("  DIFFERENT when refused:", x["service"], x["operation"], x["params"])
    print(f"same result as with everything read up front: {len(twins.CASES)} variants and {refused} refused calls, {wrong} different, at most {deepest} rounds")
    raise SystemExit(wrong > 0)
