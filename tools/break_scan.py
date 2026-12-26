"""Breaks the rules for a whole scan, one at a time: `uv run python tools/break_scan.py`."""

import sys

from breaking import Break, run

S, F, P, E = "scan.py", "collect/follow.py", "account/picture.py", "outcome.py"
L, Y, G = "account/first_look.py", "collect/replay.py", "collect/progress.py"

NEAR = {
    **{
        S: "tests/collect/test_follow.py",
        E: "tests/collect/test_rounds.py",
        F: "tests/collect/test_follow.py",
        Y: "tests/collect/test_follow.py",
    },
    **{
        P: "tests/account/test_picture.py",
        L: "tests/account/test_first_look.py",
        G: "tests/collect/test_progress.py",
    },
}

BREAKS = [
    # What we know
    Break("what nobody read is just None", P, '        if known is None:\n            return Unread(str(ask), call(service, operation).words(ask))', "        if known is None:\n            return None"),
    Break("a refused list is empty", P, "if known and known.reply.status is Status.NONE\n                else self.get(service, operation, region=None, **params)", ""),
    Break("'there is none' is not known", P, "        if known.reply.status is Status.NONE:\n            return None\n", ""),
    Break("a missing list is an empty one", P, 'return [] if content.get("Quantity") == 0 else', "return [] if True else"),
    Break("CloudFront without sites is a riddle", P, 'return [] if content.get("Quantity") == 0 else', "return"),
    Break("a cut list counts as whole", P, "known.reply.status in COMPLETE and", "known.reply.status in WITH_CONTENT and"),
    Break("a list that was refused since counts as whole", P, "and known.refused_at is None", ""),
    Break("old facts are good enough", P, "if known is None or not self._is_fresh(known):", "if known is None:"),
    Break("missing facts aren't wanted", P, "if known is None or not self._is_fresh(known):", "if known and not self._is_fresh(known):"),
    Break("the map makes a scan longer", P, "known = self._known.get(about.ask(self._region))", "_, known = self._look(service, operation, {})"),
    Break("proof isn't noted", P, "self._traces[-1].add(ask)", "pass"),
    Break("the outer trace misses the inner", P, "self._traces[-1] |= inside", "pass"),
    Break("a saved value has no proof", P, "self._traces[-1] |= rests_on", "pass"),
    Break("works everything out again", P, "if key not in self._once:", "if True:"),
    # The first look
    Break("deleted servers are on the map", L, '.get("Name") != "terminated"', '.get("Name") != "x"'),
    Break("a server of another account is missing", L, 'and _ours(c, a)', ""),
    Break("reads a refused list again", L, "if picture.complete(*where) and mentioned - listed", "if mentioned - listed"),
    Break("an unknown group is no riddle", L, '{g["GroupId"] for s in servers for g in s.get("SecurityGroups", [])}', "set()"),
    Break("an unknown card is no riddle", L, '{n["NetworkInterfaceId"] for s in servers for n in s.get("NetworkInterfaces", [])}', "set()"),
    # Rounds
    Break("asks the same again", F, "self._tried |= set(new)", "pass"),
    Break("no limit", F, "if self.rounds >= self._limit:", "if False:"),
    Break("doesn't say that it hit the limit", F, "self.hit_limit = True", "pass"),
    Break("single things come first", F, "return (3 if ask.params else 2), str(ask)", "return (0 if ask.params else 2), str(ask)"),
    Break("limits come last", F, "return 0, str(ask)", "return 9, str(ask)"),
    Break("starts a round after Stop", F, " and not self._stop.is_set()", ""),
    Break("doesn't look again", F, "asks, why = self._look(), LED_TO", "asks, why = (), LED_TO"),
    Break("a deleted thing is just an error", F, "if reply.status is not Status.FAILED or", "if reply.status or"),
    Break("every error means deleted", F, 'or not NOT_THERE.search(reply.error_code or "")', ""),
    Break("a deleted server is just an error", F, 'if "InstanceId" in params else None', "if False else None"),
    # The scan
    Break("the wrong account is scanned", S, 'if came[0].content["Account"] != split_account_id(self._account)[1]:', "if False:"),
    Break("saved under the wrong account", S, "done=came.append)", "done=lambda r: (came.append(r), self._save(r)))"),
    Break("never goes on from a scan that was cut off", E, "goes_on_from or started, timedelta", "started, timedelta"),
    Break("a refused call counts as old", E, "if (known.refused_at or known.reply.read_at) >= self.started:", "if known.reply.read_at >= self.started:"),
    Break("facts of the chosen service may be old", E, "if known.reply.ask.service not in OWN[self.service]:", "if True:"),
    Break("facts of other services may never be old", E, "if known.reply.ask.service not in OWN[self.service]:", "if False:"),
    Break("reads everything again after a cut", S, "if a not in known or not self._fresh(known[a])]", "]"),
    Break("doesn't wait for AWS", S, "self._stop.wait(LET_IT_SETTLE)", "pass"),
    Break("riddles stay riddles", S, "loose_ends(self._picture(), self._region) | self._doubtful", "self._doubtful"),
    Break("a deleted bucket stays", S, "loose_ends(self._picture(), self._region) | self._doubtful", "loose_ends(self._picture(), self._region)"),
    Break("IAM is read once", S, "if iam not in loose and self._was_read(iam):", "if False:"),
    Break("a refused IAM is read twice", S, "            and known.reply.status in WITH_CONTENT\n", ""),
    Break("IAM of an earlier scan is read all the same", S, "            and known.reply.read_at >= self._fresh.since\n", ""),
    Break("a change isn't looked at", S, "contents() != before\n", "False\n"),
    Break("looks again without a change", S, "contents() != before\n", "True\n"),
    Break("old facts behind a path stay", S, "return [a for a in behind if a in known and (known[a].refused_at or known[a].reply.read_at) < limit]", "return []"),
    Break("confirms for ever", S, "MOST_CONFIRMS = 2", "MOST_CONFIRMS = 5"),
    Break("Stop looks like a normal end", S, '"stopped" if stop.is_set() else "done"', '"done"'),
    Break("an ended sign-in looks like a failure", S, "if problem.code in CANT_GO_ON:", "if True:"),
    Break("a full disk looks like an ended sign-in", S, "if problem.code in CANT_GO_ON:", "if False:"),
    Break("the page isn't told about a bug", S, "        progress(Failed(problem=said))\n        raise", "        raise"),
    Break("a bug is hidden", S, "        progress(Failed(problem=said))\n        raise", "        progress(Failed(problem=said))\n        return scan"),
    Break("the text of a bug is saved", S, "Problem.bug(note(error))", "Problem.bug(str(error))"),
    Break("trouble while tidying up spoils the scan", S, "with suppress(UserProblem):  # the scan itself", "with suppress(ZeroDivisionError):  # the scan itself"),
    Break("nothing is ever deleted", S, "clean_up(store, settings.keep_scans)", "pass"),
    Break("the name of the sign-in is lost", S, "        name=name,\n", ""),
    Break("everything is on the map", L, "key=last)[:MOST]", "key=last)"),
    Break("nobody hears that there are more", S, "more=shown.more", "more={}"),
    Break("the first servers, whether they lead anywhere or not", L, "sorted(things, key=last)", "list(things)"),
    Break("a server that leads to data counts like any with a role", L, "(s.id not in leads_far, s.id not in has_role)", "s.id not in has_role"),
    Break("things jump when one more turns up", L, "return [t for t in things if t.id in chosen]", "return sorted(things, key=last)[:MOST]"),
    Break("a line that begins nowhere", L, "(of := tuple(o for o in t.of if o in ids))", "(of := t.of)"),
    Break("buckets that nobody opens are on the map", L, 'of_kind("bucket") if b.of]', 'of_kind("bucket")]'),
    Break("only one of the servers has the role", L, 'behind.setdefault(i["IamInstanceProfile"]["Arn"], []).append(i["InstanceId"])', 'behind[i["IamInstanceProfile"]["Arn"]] = [i["InstanceId"]]'),
    Break("nobody hears what a role opens", S, "things_seen(picture, look.leads)", "things_seen(picture)"),
    Break("what a role reads is not on the map", "analyse.py", 'step.fact.name in {"reads", "writes"}', 'step.fact.name in {"writes"}'),
    Break("the command to sign in isn't told", "errors.py", "command=problem.command, scan", "command=None, scan"),
    # Saved accounts
    Break("a saved account doesn't stop", Y, "        if stop.is_set():\n            raise Stopped\n", ""),
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/collect tests/account", NEAR))
