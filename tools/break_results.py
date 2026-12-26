"""Breaks the rules for results, marks and files, one at a time: `uv run python tools/break_results.py`."""

import sys

from breaking import Break, run

V, K, G, N = "engine/severity.py", "engine/keys.py", "engine/group.py", "engine/onward.py"
F, T = "knowledge/findings.py", "knowledge/targets.py"
C, D, S, A = "report/conclude.py", "report/doors.py", "report/servers.py", "report/accepted.py"
P, W, B = "report/paths.py", "report/notices.py", "report/gaps.py"
E, R, M = "outcome.py", "store/results.py", "store/marks.py"
X, U, Y = "api/routes/export.py", "api/routes/results.py", "api/routes/replies.py"
Q = "knowledge/questions/permissions.py"

STATES, MARKS, API = "tests/lab/test_states.py", "tests/store/test_marks.py", "tests/api/test_results.py"
FOUND = "tests/knowledge/test_findings.py"
NEAR = {
    **{V: "tests/engine/test_severity.py", K: "tests/engine/test_keys.py", G: "tests/engine/test_keys.py"},
    **{N: STATES, F: FOUND, T: STATES, C: STATES, D: STATES, S: STATES, P: STATES, W: STATES, B: STATES},
    **{A: MARKS, E: MARKS, M: MARKS, R: "tests/store/test_results.py", X: API, U: API, Y: API},
    Q: "tests/knowledge/test_shortcut.py",
}

BREAKS = [
    # How bad
    Break("an assumption costs nothing", V, "if openings is None:", "if not openings:"),
    Break("doubt lowers the level", V, 'return "high", "We couldn\'t read which', 'return "low", "We couldn\'t read which'),
    Break("an office counts as the internet", V, "wide = [o for o in found if o.wide]", "wide = found"),
    Break("ports for logins are like others", V, "if one.first <= port <= one.last:", "if False:"),
    Break("a perhaps is said as a fact", V, '"is" if one.sure else "may be"', '"is"'),
    Break("a name can lower it", V, 'return "high", f"The name says', 'return "low", f"The name says'),
    Break("tags don't count", V, "value.strip().lower() in values", "False"),
    Break("the mark doesn't beat the name", V, 'if mark == "not_important":', "if False:"),
    Break("a word inside a word counts", V, "if _one(p) in wanted", "if any(w in _one(p) for w in wanted)"),
    # Names of paths
    Break("a replaced server is a new path", K, "return [fact.name, *map(stable, fact.args)]", "return [fact.name, *fact.args]"),
    Break("two ways are one", K, "return _key([[s.rule.id, *sorted(s.env.items())] for s in steps])", "return _key([[s.rule.id] for s in steps])"),
    Break("the kind of a finding isn't in its name", K, "return _key([[kind, stable_id]])", "return _key([[kind + stable_id]])"),
    # Rows on the screen
    Break("two buckets become one row", G, "TARGETS = 3", "TARGETS = 2"),
    Break("two servers stay two rows", G, "SERVERS = 2", "SERVERS = 3"),
    Break("a path is in two rows", G, "left = [p for p in left if p.variant_key not in gone]", "pass"),
    # Findings
    Break("a door with a path is told twice", F, "if arn in about.on_a_path or one.state", "if one.state"),
    Break("a website is a finding", F, "if o.wide and not _is_website(o.first, o.last)]", "if o.wide]"),
    Break("an office is everyone", F, "crowd(sources) in WIDE, describe", "True, describe"),
    Break("a stopped server isn't mentioned", F, "if one.state not in SWITCHED_OFF:", "if True:"),
    Break("what is behind it doesn't matter", F, "behind = arn in about.something_behind", "behind = False"),
    Break("a metadata service that is off counts", F, 'options.get("HttpEndpoint") != "enabled" or ', ""),
    Break("version 2 counts too", F, ' or options.get("HttpTokens") != "optional"', ""),
    Break("no way in is as bad", F, "if role and way_in else", "if role else"),
    Break("a group in use is called unattached", F, "if name in used or group.get", "if group.get"),
    Break("a group of another account is ours", F, ' or group.get("OwnerId", number) != number', ""),
    Break("servers we couldn't read use no group", F, '    net.whole("enis")\n', ""),
    Break("our own roles are nobody", F, "and name not in ids", ""),
    Break("always believes AWS", F, "        if differs:", "        if False:"),
    Break("argues about a bucket that the switch shuts", F, "listing=False).restrict_public is not False:", "listing=False).restrict_public is None:"),
    Break("public means only reading", F, "ours += [look.ask(\"anyone_can\", (action, arn)) for action in _FOR_STRANGERS[1:]]", "pass"),
    # What matters, and what we don't cover
    Break("other services aren't mentioned", T, "named - about.covered - {\"*\"}", "set()"),
    Break("everything looks like nothing", T, 'if statement.not_actions or "*" in named:', "if False:"),
    # Doors
    Break("a stopped server is open", D, "if self.off and answer is not Value.DENIED:", "if False:"),
    Break("a stopped server sounds shut", D, "if any(d.answer.value is Value.ALLOWED for d in self._doors):", "if False:"),
    Break("a new address at the start isn't mentioned", D, "is Value.UNKNOWN and not d.address for d", "is None and not d.address for d"),
    Break("doesn't say what we didn't look at", D, 'if later := [m.what for m in self.answer.missing if m.scope == "account"]:', "if later := []:"),
    Break("only one of two things is named", D, "if len(things) == 1:", "if things:"),
    Break("an office is called the internet", D, "'the internet' if wide else self.who} on", "'the internet'} on"),
    Break("perhaps open sounds open", D, "return self.sure or self.all", "return self.all"),
    # Servers
    Break("a perhaps counts as a path", S, 'if any(p.status == "confirmed" for p in counted) else "possible"', 'if counted else "possible"'),
    Break("a stopped server is a quiet one", S, '        if doors.off:\n            return "closed"\n', ""),
    Break("an open door is quiet", S, "if self.way_in(arn):", "if False:"),
    Break("data behind a shut door is quiet", S, 'return "closed" if inside.goals else "quiet"', 'return "quiet"'),
    Break("'nothing' although we didn't see it all", S, "return bool(self.gaps or self.beyond.services)", "return False"),
    Break("missing permissions don't make it unsure", S, "return bool(self.gaps or self.beyond.services)", "return bool(self.beyond.services)"),
    Break("'shut' although we couldn't read it", S, 'if doors.gaps:  # not "shut"', 'if False:  # not "shut"'),
    Break("a maybe is said as a fact", S, 'yield f"{does if sure else could} {some(names)}"', 'yield f"{does} {some(names)}"'),
    Break("quiet servers come first", S, "return STATES.index(view.state), worst", "return -STATES.index(view.state), worst"),
    Break("no word on how to settle it", S, "if gap.settle_by.startswith(\"Allow \"):", "if False:"),
    # Paths
    Break("an office path starts at the internet", P, "if who and name == INTERNET else thing", "if False else thing"),
    Break("an office path speaks of the internet", P, "        if who:\n            words |=", "        if False:\n            words |="),
    Break("'the server' although there are two", P, "if self.things.one_server else", "if True else"),
    Break("a mark for important does nothing", P, 'mark = "important"', "mark = None"),
    Break("small paths come first", P, "        LEVELS.index(path.severity.level),\n        path.status", "        -LEVELS.index(path.severity.level),\n        path.status"),
    # Notices
    Break("a stopped scan looks whole", W, 'return self.word == "done" and not self.hit_limit', "return True"),
    Break("doesn't say that it was stopped", W, 'if ended.word == "stopped":', "if False:"),
    Break("a mark forgets that a scan was cut", W, '"limit" in kinds, "unsettled" in kinds', "False, False"),
    Break("'no servers' although we couldn't read them", W, 'elif not listed and look.picture.complete("ec2", "DescribeInstances"):', "elif True:"),
    Break("other regions aren't named", W, "for region, n in facts.servers_elsewhere.items() if n]", "for region, n in ()]"),
    Break("regions without a server are named", W, "in facts.servers_elsewhere.items() if n]", "in facts.servers_elsewhere.items()]"),
    # Accepted
    Break("a yes is for ever", A, "if then == now:", "if True:"),
    Break("a yes never lasts", A, "if then == now:", "if False:"),
    Break("less sure is no news", A, 'found.setdefault("how sure we are", set()).add(f"it is {path.status}")', "pass"),
    Break("another port is no news", A, 'if check.question == "reaches":', "if False:"),
    # The whole result
    Break("a website still is a path", C, 'if kind == "website"]', "if False]"),
    Break("an accepted path isn't marked", C, '{"accepted": said.get(p.path_key)}', '{"accepted": None}'),
    Break("a mark disappears from the page", C, "for _, m in sorted(marks.items())]", "for _, m in ()]"),
    # Marks and their results
    Break("a mark for anything", E, "    if told.subject not in fits.get(told.kind, things):", "    if False:"),
    Break("a mark that doesn't fit is 'not found'", E, "if told.subject in ways | things:", "if False:"),
    Break("only one region hears of a mark", E, "for region in regions(store, account):", "for region in regions(store, account)[:1]:"),
    Break("saves a result of nothing", E, "if any(a.ask.service not in ONLY_WHO for a in answers_of(store, scan)):", "if True:"),
    Break("a yes without what was seen", E, '_evidence(known, told.subject) if told.kind == "accepted" else ""', '""'),
    Break("a mark makes a result look newer", E, "HowItEnded.read_from(old.notices), settings, old.as_of)", "HowItEnded.read_from(old.notices), settings, now)"),
    Break("important and unimportant at once", M, "if other := INSTEAD_OF.get(mark.kind):", "if other := None:"),
    Break("another account's marks count", M, '"SELECT * FROM mark WHERE account_id = ? ORDER', '"SELECT * FROM mark WHERE account_id != ? ORDER'),
    # Results on the disk
    Break("an accepted path is still counted", R, "IS NOT 1", "IS NOT 2"),
    Break("the oldest result is the last one", R, "ORDER BY as_of DESC, scan.rowid DESC LIMIT 1", "ORDER BY as_of LIMIT 1"),
    Break("yesterday sees today", R, "AND as_of <= ? ORDER", "AND as_of != ? ORDER"),
    Break("a damaged result is no result", R, "if raw is None:  #", "if raw is None:\n        return None\n    if raw is None:  #"),
    Break("replies behind a result may be deleted", R, '            db.executemany("INSERT INTO analysis_reply VALUES (?, ?)", [(found.scan_id, i) for i in ids])\n', ""),
    Break("another account's history", R, "WHERE analysis.account_id = ? AND path_key = ?", "WHERE analysis.account_id != '' || ? AND path_key = ?"),
    # Pages and files
    Break("a path that is gone looks alive", U, "gone = now is None or now.scan_id != last.scan", "gone = False"),
    Break("no warning in the file", X, '{"warning": _warning(found), **found', "{**found"),
    Break("a name can be a link", X, "signs = _SIGNS.sub(", "signs = (lambda _, text: text)("),
    Break("a name can be HTML", X, '.replace("<", "&lt;")', ""),
    Break("an address becomes a link by itself", X, "|://|www", "|www"),
    Break("a name can start a list", X, 'return _AT_THE_START.sub(r"\\1\\\\\\2", signs)', "return signs"),
    Break("signs that nobody sees stay", X, 'c if c.isprintable() else " "', "c"),
    Break("a huge piece freezes the page", Y, "found=None if too_long else there", "found=there"),
    Break("a policy inside a text can't be opened", Y, "if type(place) is str:", "if False:"),
    Break("counts from the end", Y, "if not (name.isascii() and name.isdigit()):", "if False:"),
    # The short way to a no
    Break("only the start of the action counts", Q, 'if s.effect != "Allow" or not about(s, action):', 'if s.effect != "Allow" or not about(s, "s3:PutObject"):'),
    Break("NotResource is overlooked", Q, "if s.odd or not s.resources:", "if s.odd:"),
    Break("a variable is taken as it is written", Q, 're.split(r"[*?$]", r, maxsplit=1)', 're.split(r"[*?]", r, maxsplit=1)'),
    Break("a policy that we couldn't read says no", Q, "        if type(policy) is Unread:\n            return None\n", "        if type(policy) is Unread:\n            continue\n"),
    Break("the bucket's own policy is overlooked", Q, "if who is None or type(self.policy) is Unread or self.policy:", "if who is None:"),
]  # fmt: skip

if __name__ == "__main__":
    sys.exit(
        run(
            BREAKS,
            "tests/lab tests/knowledge tests/engine tests/store/test_results.py tests/store/test_marks.py",
            NEAR,
        )
    )
