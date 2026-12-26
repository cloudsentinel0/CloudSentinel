"""Breaks the rules of the engine, one at a time: `uv run python tools/break_engine.py`."""

import sys

from breaking import Break, run

R, D, K, W, C, S = (f"engine/{name}.py" for name in ("rules", "discover", "rank", "ways", "choke", "status"))
NEAR = {K: "tests/engine/test_ways.py", W: "tests/engine/test_ways.py", D: "tests/engine/test_search.py"}

BREAKS = [
    # Reading a step
    Break("a gain that no need names", R, "if loose := sorted(rule.gives.variables - known):", "if loose := []:"),
    Break("done by somebody no need names", R, "if rule.who and rule.who not in known:", "if False:"),
    Break("an empty place is fine", R, "if not all(words):", "if False:"),
    Break("one letter is two things", R, "if more.setdefault(word, value) != value if is_variable(word) else word != value:", "if not is_variable(word) and word != value:"),
    Break("fixed words don't matter", R, "if more.setdefault(word, value) != value if is_variable(word) else word != value:", "if is_variable(word) and more.setdefault(word, value) != value:"),
    Break("facts of any length fit", R, "        if len(args) != len(self.args):\n            return None\n", "        args = (*args, *self.args)[: len(self.args)]\n"),
    # The search
    Break("a no goes on", D, "if answer.value is Value.DENIED:", "if False:"),
    Break("a no is forgotten", D, "self._stop(self.found.blocked, Stop(rule, env, need, answer))", "pass"),
    Break("each no is noted, asked or not", D, "                if self.note:\n", "                if True:\n"),
    Break("pure ignorance goes on", D, "elif any(m.blind for m in answer.missing):", "elif False:"),
    Break("pure ignorance is silent", D, "self._stop(self.found.open_ends, Stop(rule, env, need, answer))", "pass"),
    Break("an unread list is silent", D, "if options.not_read:", "if False:"),
    Break("only the first use of a fact", D, "                yield from self._finish(rule, _Line(env, every - {n}, ((n, fact),)))", "                yield from self._finish(rule, _Line(env, every - {n}, ((n, fact),)))\n                return"),
    Break("only the first fact is matched", D, "fits = ((f, need.fit(f.args, line.env)) for f in self.by_name.get(need.name, []))", "fits = ((f, need.fit(f.args, line.env)) for f in self.by_name.get(need.name, [])[:1])"),
    Break("only the first candidate", D, "return [e for e in fits if e is not None]", "return [e for e in fits if e is not None][:1]"),
    Break("a gain it has already is a step", D, "elif (step := _step(rule, line)).fact not in step.before:", "elif step := _step(rule, line):"),
    Break("the middle of a step is forgotten", D, "return self.rule.id, tuple(sorted(self.env.items()))", "return self.rule.id, tuple(sorted((k, v) for k, v in self.env.items() if v in self.fact.args or any(v in b.args for b in self.before)))"),
    Break("each thing in the middle is a move", D, "return self.rule.id, self.fact, frozenset(self.before)", "return self.rule.id + str(sorted(self.env.items())), self.fact, frozenset(self.before)"),
    Break("steps come as they were found", D, "found.steps.sort(key=Step.key)", "pass"),
    Break("noes come as they were found", D, "stops.sort(key=_stop_key)", "pass"),
    Break("a stop is noted twice", D, "if key not in self.stopped:", "if True:"),
    Break("what is settled is asked last", D, "return (0 if need.variables <= line.env.keys() else 2), n", "return 0, n"),
    Break("checks stand as they were asked", D, "in sorted(line.checks, key=lambda c: c[0]))", "in line.checks)"),
    Break("facts stand as they came", D, "before=tuple(f for _, f in sorted(line.used, key=lambda u: u[0])),", "before=tuple(f for _, f in line.used),"),
    # Somebody who controls the account
    Break("an administrator is followed", D, "return rule.gives.name != self.master and env.get(rule.who) in self.masters", "return False"),
    Break("a possible administrator ends it", D, "and rule.who and not step.cost()[0]:", "and rule.who:"),
    Break("administrator is asked last", D, "key=lambda r: (r.gives.name != master, r.id)", "key=lambda r: (r.gives.name == master, r.id)"),
    Break("administrator by two facts", D, "if rule.gives.name == master and facts > 1:", "if False:"),
    Break("a step without a fact is fine", D, "            if not facts:\n", "            if False:\n"),
    # Cost and order
    Break("a gap everywhere costs", D, 'gaps = sum(m.scope != "account" for m in self.missing)', "gaps = len(self.missing)"),
    Break("gaps cost nothing", D, "return gaps, int(bool(self.rule.assumes))", "return 0, int(bool(self.rule.assumes))"),
    Break("assumptions cost nothing", D, "return gaps, int(bool(self.rule.assumes))", "return gaps, 0"),
    Break("damage costs nothing", D, "int(self.rule.destructive), 1", "0, 1"),
    Break("one fact is enough", K, "if waiting[n] == 0:", "if waiting[n] >= 0:"),
    Break("the cost of what came before is forgotten", K, "total = add(step.cost(), *(best[b].cost for b in set(step.before)))", "total = step.cost()"),
    Break("at equal cost the order decides", K, "(total, step.key(), n, step.fact, step)", "(total, (), n, step.fact, step)"),
    Break("nothing can be left out", K, "if step.move() in banned:", "if False:"),
    Break("a way in any order", K, "todo.append((fact, True))\n                todo += [(b, False) for b in reversed(step.before)]", "todo += [(b, False) for b in reversed(step.before)]\n                todo.append((fact, True))"),
    # Ways
    Break("the limit is silent", W, "            return False\n", "            return True\n"),
    Break("the tries are silent", W, "return result(more=True)", "return result(more=False)"),
    Break("no limit on tries", W, "len(tried) >= tries or", ""),
    Break("ways that aren't wanted count", W, "        if not keep(way):", "        if False:"),
    Break("they aren't counted", W, "left_out += 1", "left_out += 0"),
    Break("a double is shown", W, "        if old:\n            return True\n", ""),
    Break("doubles are followed first", W, "(old, total(way), len(tried), banned, way)", "(False, total(way), len(tried), banned, way)"),
    Break("ways as they were found", W, "tuple(sorted(shown, key=lambda w: (total(w), [s.key() for s in w])))", "tuple(reversed(shown))"),
    Break("only one step is left out at a time", W, "without = banned | {step.move()}", "without = frozenset({step.move()})"),
    Break("only the last step leads there", W, "                    todo.append(fact)\n", ""),
    Break("others are all steps with this gain", W, "if s.move() == step.move() and", "if s.fact == step.fact and"),
    Break("others include itself", W, "and s.key() != step.key()]", "]"),
    # Choke points, certainty
    Break("every step is a choke point", C, "if target not in rank(steps, found.start, {s.move()})]", "]"),
    Break("a gap doesn't matter", S, '"possible" if gaps else "confirmed"', '"confirmed"'),
    Break("a gap everywhere makes it possible", S, '"possible" if gaps else "confirmed"', '"possible" if missing else "confirmed"'),
    Break("a gap everywhere is silent", S, 'tuple(m for m in missing if m.scope == "account")', "()"),
    Break("an open door is a path", S, "return bool(steps) and not steps[-1].rule.assumes", "return bool(steps)"),
    Break("assumptions aren't counted", S, "for s in steps) <= assumed", "for s in steps) <= 99"),
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/engine", NEAR))
