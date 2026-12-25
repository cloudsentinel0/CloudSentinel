"""Checks the rule file itself. Usage: python check_steps.py steps.yaml [folder with AWS's service reference files]
1. every rule is well formed   2. every AWS action really exists
3. with every need true the step fires; with any single need false it does not; with any single need unknown it is only possible"""
import collections, json, pathlib, sys, yaml
from answers import yes, no, unknown
from engine import Rule, Fact, discover, rank, route, status, is_var, STATES

raw = yaml.safe_load(open(sys.argv[1])); rules = [Rule.read(r) for r in raw]; bad = []
say = lambda r, t: bad.append(f"{r.id}: {t}")

seen = collections.Counter(r.id for r in rules)
bad += [f"{i}: used twice" for i, n in seen.items() if n > 1]
questions = collections.Counter(); actions = set()
for r, d in zip(rules, raw):
    if r.needs[0].name not in STATES: say(r, "the first need must be something the attacker has")
    known = {a for n in r.needs for a in n.args if is_var(a)}
    if not {a for a in r.gives.args if is_var(a)} <= known: say(r, "gives something it never looked up")
    try: d["say"].format(**{k: "" for k in known}); d.get("assumes", "").format(**{k: "" for k in known})
    except KeyError as e: say(r, f"the text uses unknown {e}")
    for n in r.needs:
        if n.name not in STATES: questions[n.name] += 1
        if n.name in ("can", "can_any"): actions |= set(n.args[1].split("|"))
        if n.name == "anyone_can": actions |= set(n.args[0].split("|"))
        if n.name == "outsider_can": actions.add(n.args[1])
if len(sys.argv) > 2:
    have = collections.defaultdict(set)
    for f in pathlib.Path(sys.argv[2]).glob("*.json"):
        j = json.load(open(f))
        if isinstance(j, dict) and "Actions" in j: have[j["Name"]] |= {a["Name"] for a in j["Actions"]}
    for a in sorted(actions):
        s, n = a.split(":")
        if s not in have: print("no reference file for", a)
        elif n not in have[s]: bad.append(f"{a}: AWS has no such action")

for r in rules:
    env = {a: f"{a.lower()}-1" for n in r.needs for a in n.args if is_var(a)}
    start = [Fact(n.name, n.fill(env)) for n in r.needs if n.name in STATES]
    goal = Fact(r.gives.name, r.gives.fill(env))
    asks = [n for n in r.needs if n.name not in STATES]

    def table(broken=None, how=None):
        t = {}
        for i, n in enumerate(asks):
            def q(*args, _name=n.name):
                for j, m in enumerate(asks):
                    if m.name != _name: continue
                    full = tuple(str(x) for x in m.fill(env))
                    if all(a is None or str(a) == b for a, b in zip(args, full)):
                        yield full, (how if j == broken else yes(m.name))
            t[n.name] = q
        return t
    f = discover([r], table(), start)
    if goal not in f.facts: say(r, "does not fire with every need true"); continue
    for s in start:
        if goal in discover([r], table(), [x for x in start if x != s]).facts and s != goal: say(r, f"fires without {s}")
    for i, n in enumerate(asks):
        if goal in discover([r], table(i, no("x")), start).facts: say(r, f"fires although {n.name} is false")
        g = discover([r], table(i, unknown(n.name)), start)
        if goal not in g.facts or status(route(rank(g.steps, start), goal))[0] != "possible": say(r, f"unknown {n.name} is not shown as possible")
print(len(rules), "rules,", len(actions), "AWS actions,", sum(questions.values()), "needs to ask,", len(questions), "different questions")
print("per batch:", dict(sorted(collections.Counter(d["batch"] for d in raw).items())))
print("questions:", ", ".join(f"{k} {v}" for k, v in questions.most_common()))
cov = {c for d in raw for c in d["covers"]}
print("IN/OUT not covered:", [x for x in [f"IN-{i}" for i in range(1, 22)] + [f"OUT-{i}" for i in range(1, 21)] if x not in cov])
print("problems:", len(bad), *bad, sep="\n  ")
