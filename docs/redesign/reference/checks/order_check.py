"""Does the search give the same answer in any order, and does it keep two things in the middle of a step apart?
1. Two functions carry the same role, one is certain and one isn't. The path must be confirmed and name the certain one.
2. Small random accounts, each with everything shuffled: same targets, same ways, same certainty, same choke points.
Usage: python checks/order_check.py [accounts]"""
import pathlib, random, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from answers import Missing, no, unknown, yes
from engine import Fact, Rule, choke_points, discover, others, rank, route, status, ways

RULES = [Rule.read(r) for r in [
    dict(id="ENTER", needs=["outside(E)", "reaches(E, I)"], gives="runs_code(I)", assumes="a login on {I}"),
    dict(id="SERVER-ROLE", needs=["runs_code(I)", "carries(I, R)"], gives="holds(R)"),
    dict(id="SWITCH", who="X", needs=["holds(X)", "may_switch(X, R)"], gives="holds(R)"),
    dict(id="CHANGE-CODE", who="X", needs=["holds(X)", "may_change(X, F)", "runs_as(F, R)"], gives="holds(R)", destructive=True),
    dict(id="LOGIN", who="X", needs=["holds(X)", "runs_code(I)", "may_login(X, D)", "way_to(I, D)"], gives="reads(D)"),
    dict(id="READ", who="X", needs=["holds(X)", "may_read(X, B)"], gives="reads(B)"),
]]
START = [Fact("outside", ("internet",))]
GAP = lambda what: unknown(Missing("gap", what, "nothing", "here", f"could not read {what}"))


def questions(table, shuffle=None):
    """table: question -> {arguments: answer}. Lists its rows in any order it likes."""
    def make(rows):
        def ask(*bound):
            items = list(rows.items())
            if shuffle: shuffle.shuffle(items)
            for args, answer in items:
                if all(b is None or b == a for b, a in zip(bound, args)): yield args, answer
        return ask
    return {name: make(rows) for name, rows in table.items()}


def picture(table, rules=RULES, start=START, shuffle=None):
    """Everything a person would see, in a form that can be compared."""
    found = discover(rules, questions(table, shuffle), start); out = {}
    for target in sorted((f for f in found.facts if f.name == "reads"), key=str):
        all_ways, more = ways(found, target)
        out[str(target)] = ([[(s.key(), sorted(str(o.key()) for o in others(found, s))) for s in w] + [status(w)] for w in all_ways], more,
                            [s.key() for s in choke_points(found, target)])
    return out


def account(rnd):
    servers, roles, functions, stores = ["s1", "s2"], ["r1", "r2", "r3"], ["f1", "f2", "f3"], ["b1", "b2"]
    def rows(share, *kinds):
        out = {}
        def fill(done, left):
            if not left:
                if rnd.random() < share: out[done] = rnd.choice([yes(), yes(), GAP("/".join(done)), no("closed")])
                return
            for x in left[0]: fill(done + (x,), left[1:])
        fill((), kinds); return out
    return dict(reaches=rows(.6, ["internet"], servers), carries=rows(.4, servers, roles), may_switch=rows(.25, roles, roles),
                may_change=rows(.4, roles, functions), runs_as=rows(.4, functions, roles), may_login=rows(.3, roles, stores),
                way_to=rows(.5, servers, stores), may_read=rows(.3, roles, stores))


def main(accounts):
    wrong = 0
    for order in (["f1", "f2"], ["f2", "f1"]):
        table = dict(reaches={("internet", "s1"): yes()}, carries={("s1", "r1"): yes()}, may_switch={}, may_login={}, way_to={},
                     may_change={("r1", f): yes() if f == "f2" else GAP(f) for f in order}, runs_as={(f, "r2"): yes() for f in order},
                     may_read={("r2", "b1"): yes()})
        found = discover(RULES, questions(table), START); best = route(rank(found.steps, found.start), Fact("reads", ("b1",)))
        change = next(s for s in best if s.rule.id == "CHANGE-CODE")
        ok = status(best)[0] == "confirmed" and change.env["F"] == "f2" and [o.env["F"] for o in others(found, change)] == ["f1"]
        wrong += not ok
        if not ok: print("two functions, order", order, "gives", status(best)[0], "through", change.env["F"])
    seen = 0
    for seed in range(accounts):
        rnd = random.Random(seed); table = account(rnd); first = picture(table); seen += bool(first)
        for _ in range(3):
            rules = RULES[:]; rnd.shuffle(rules)
            if picture(table, rules, START, rnd) != first:
                wrong += 1; print("account", seed, "depends on the order"); break
    print(f"two functions with one role: both orders. {accounts} random accounts, {seen} with a way in, each looked at in 4 orders: {wrong} wrong")
    return 1 if wrong else 0


if __name__ == "__main__": sys.exit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 400))
