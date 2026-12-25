"""The path search: cheapest proof first.

Facts are things the attacker has, for example runs_code(i-0abc) or holds(role arn).
A rule says: if all `needs` are true, the attacker gains `gives`.
Needs are read left to right and share variables (words that start with a capital letter).
A need is either a fact the attacker must already have, or a question to the account (a predicate).

Three small parts:
  discover  finds every step that is possible, until nothing new appears. No depth limit.
  rank      picks the best proof for every fact. This is Dijkstra's shortest path, extended to steps that
            need several things at once (Knuth, 1977). Circular proofs cannot happen.
  ways      lists the different ways to one target, by leaving out one step at a time and ranking again."""
from __future__ import annotations
import heapq, itertools, re
from collections import deque
from dataclasses import dataclass, field
from answers import Answer, Missing, DENIED


@dataclass(frozen=True)
class Fact:
    name: str
    args: tuple

    def __str__(self):
        return f"{self.name}({', '.join(map(str, self.args))})"


@dataclass(frozen=True)
class Atom:                       # fact pattern inside a rule: name + variables or fixed words
    name: str
    args: tuple

    def fill(self, env):
        return tuple(env.get(a) if is_var(a) else a for a in self.args)


def is_var(a):
    return isinstance(a, str) and re.fullmatch(r"[A-Z][A-Za-z0-9_]*", a) is not None


def parse_atom(text: str) -> Atom:
    m = re.fullmatch(r"\s*(\w+)\((.*)\)\s*", text)
    if not m:
        raise ValueError(f"cannot read rule part: {text!r}")
    return Atom(m.group(1), tuple(a.strip() for a in m.group(2).split(",") if a.strip()))


@dataclass
class Rule:
    id: str
    needs: list[Atom]
    gives: Atom
    who: str = ""                 # variable that holds the caller
    say: str = ""                 # one sentence, filled with the variables
    assumes: str = ""             # what no scan can see; empty = nothing assumed
    destructive: bool = False
    changes: bool = False

    @classmethod
    def read(cls, d):
        r = cls(d["id"], [parse_atom(n) for n in d["needs"]], parse_atom(d["gives"]), d.get("who", ""), d.get("say", ""),
                d.get("assumes", ""), d.get("destructive", False), d.get("changes", False))
        known = {a for n in r.needs for a in n.args if is_var(a)}
        loose = [a for a in r.gives.args if is_var(a) and a not in known]
        if loose:
            raise ValueError(f"{r.id}: {loose} is given but never needed")
        return r


@dataclass
class Step:
    """One way to gain one fact."""
    rule: Rule
    fact: Fact
    env: dict
    before: tuple[Fact, ...]                 # facts used
    proof: tuple[tuple[str, Answer], ...]    # every question asked, with its answer
    missing: tuple[Missing, ...]

    def key(self):
        """The step with everything it touches. Two functions that carry the same role are two steps."""
        return (self.rule.id, tuple(sorted(self.env.items())))

    def move(self):
        """What is gained from what. The same move may work with several things: function 1 or function 2.
        Leaving out a move leaves out all of them, so "close function 1" never looks like the end of it."""
        return (self.rule.id, self.fact, frozenset(self.before))

    def cost(self):
        hard = sum(1 for m in self.missing if m.scope != "account")
        return (hard, 1 if self.rule.assumes else 0, 1 if self.rule.destructive else 0, 1)


# Everything an attacker can have. All other names in a rule are questions about the account.
STATES = {"outside", "holds", "runs_code", "boosted", "reads", "writes", "found", "admin"}


@dataclass
class Found:
    start: list
    steps: list = field(default_factory=list)
    facts: dict = field(default_factory=dict)      # used as a set that remembers its order
    blocked: list = field(default_factory=list)    # (rule id, variables, question, Answer): one answer was "denied"


def discover(rules, questions, start, note_blocked=False, master="admin") -> Found:
    """rules: list of Rule. questions: name -> function(args) yielding (args, Answer).
    start: facts the attacker begins with. More facts can only add steps, never remove one.
    An identity that controls the whole account is followed no further: whatever it could do next adds nothing.
    So the rule that gives `master` is tried first, and no other rule is tried with that identity as the one acting."""
    rules = sorted(rules, key=lambda r: r.gives.name != master)
    found, masters = Found(list(start)), set()
    states = STATES | {r.gives.name for r in rules} | {f.name for f in start}
    todo, seen = deque(start), set()
    while todo:
        fact = todo.popleft()
        if fact in found.facts:
            continue
        found.facts[fact] = True
        for rule in rules:
            for i, need in enumerate(rule.needs):
                if need.name != fact.name or (env := unify(need, fact.args, {})) is None:
                    continue
                done = masters if rule.gives.name != master else set()
                if env.get(rule.who) in done:
                    continue
                for step in solve(rule, i, fact, env, found, states, questions, note_blocked, done):
                    if rule.gives.name == master and all(m.scope == "account" for m in step.missing):
                        masters.add(step.env[rule.who])
                    if step.key() not in seen:
                        seen.add(step.key())
                        found.steps.append(step)
                        todo.append(step.fact)
    found.steps.sort(key=lambda s: tuple(map(str, s.key())))      # same account, same order, whatever came first
    return found


def add(*costs):
    return tuple(map(sum, zip(*costs)))


def rank(steps, start, banned=frozenset()):
    """fact -> (cost, best step). Unknown things cost most, then assumptions, then damage, then length.
    `banned` holds moves. Of one move the cheapest step wins."""
    waiting, users, tick, heap, best = {}, {}, itertools.count(), [], {}
    for s in steps:
        if s.move() in banned:
            continue
        waiting[id(s)] = len(set(s.before))
        for b in set(s.before):
            users.setdefault(b, []).append(s)
    for f in start:
        heapq.heappush(heap, ((0, 0, 0, 0), next(tick), f, None))
    while heap:
        cost, _, fact, step = heapq.heappop(heap)
        if fact in best:
            continue
        best[fact] = (cost, step)
        for s in users.get(fact, []):
            waiting[id(s)] -= 1
            if waiting[id(s)] == 0:
                heapq.heappush(heap, (add(s.cost(), *[best[b][0] for b in set(s.before)]), next(tick), s.fact, s))
    return best


def route(best, target):
    """The best proof as an ordered list of steps. A step used twice is listed once."""
    out, seen = [], set()

    def walk(f):
        if f in seen:
            return
        seen.add(f)
        step = best[f][1]
        if step is not None:
            for b in step.before:
                walk(b)
            out.append(step)
    walk(target)
    return out


def ways(found: Found, target, limit=25):
    """Different ways to the target, best first. Returns (routes, True if we stopped at the limit)."""
    out, have, tried, todo = [], set(), set(), deque([frozenset()])
    while todo:
        if len(out) >= limit:
            return sorted(out, key=total), True
        banned = todo.popleft()
        if banned in tried:
            continue
        tried.add(banned)
        best = rank(found.steps, found.start, banned)
        if target not in best:
            continue
        r = route(best, target)
        k = frozenset(s.move() for s in r)
        if k not in have:
            have.add(k)
            out.append(r)
        todo.extend(banned | {s.move()} for s in r)
    return sorted(out, key=total), False


def total(steps):
    return add((0, 0, 0, 0), *[s.cost() for s in steps])


def unify(atom, args, env):
    if len(atom.args) != len(args):
        return None
    env = dict(env)
    for a, v in zip(atom.args, args):
        if is_var(a):
            if env.setdefault(a, v) != v:
                return None
        elif a != v:
            return None
    return env


def solve(rule, trigger, fact, env, found, states, questions, note_blocked, done=frozenset()):
    """All ways to satisfy the other needs, left to right."""
    todo = [(env, (fact,), (), ())]
    for i, need in enumerate(rule.needs):
        if i == trigger:
            continue
        nxt = []
        for env, before, proof, missing in todo:
            if need.name in states:
                for f in list(found.facts):
                    if f.name == need.name and (e := unify(need, f.args, env)) is not None and e.get(rule.who) not in done:
                        nxt.append((e, before + (f,), proof, missing))
                continue
            if need.name not in questions:
                raise KeyError(f"{rule.id}: nobody answers {need.name}")
            for args, ans in questions[need.name](*need.fill(env)):
                e = unify(need, args, env)
                if e is None:
                    continue
                if ans.value == DENIED or any(m.blind for m in ans.missing):
                    if note_blocked and ans.value == DENIED:
                        found.blocked.append((rule.id, e, need, ans))
                    continue                 # a "possible" step needs a yes somewhere; pure ignorance is an open end
                nxt.append((e, before, proof + ((f"{need.name}({', '.join(map(str, args))})", ans),), missing + ans.missing))
        todo = nxt
        if not todo:
            return
    for env, before, proof, missing in todo:
        gained = Fact(rule.gives.name, rule.gives.fill(env))
        if gained not in before:
            yield Step(rule, gained, env, before, proof, tuple(dict.fromkeys(missing)))


def status(steps):
    """confirmed / possible, plus what is unknown here, unknown for the whole account, and assumed."""
    hard = [m for s in steps for m in s.missing if m.scope != "account"]
    wide = [m for s in steps for m in s.missing if m.scope == "account"]
    return ("possible" if hard else "confirmed", tuple(dict.fromkeys(hard)), tuple(dict.fromkeys(wide)),
            tuple(s.rule.assumes.format(**s.env) for s in steps if s.rule.assumes))


def is_path(steps):
    """An open door alone is a finding. A path needs a proven gain after its last assumption."""
    return bool(steps) and not steps[-1].rule.assumes


def choke_points(found: Found, target):
    """Steps that every way to the target needs."""
    r = route(rank(found.steps, found.start), target)
    return [s for s in r if target not in rank(found.steps, found.start, frozenset([s.move()]))]


def others(found: Found, step):
    """The same move with other things: "the same works with function 2"."""
    return [s for s in found.steps if s.move() == step.move() and s.key() != step.key()]
