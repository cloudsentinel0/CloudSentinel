"""Breaks the rules for permissions, one at a time: `uv run python tools/break_iam.py`."""

import sys

from breaking import Break, run

D, M, R, C, J = (f"iam/{name}.py" for name in ("document", "match", "request", "conditions", "decide"))
P, X, U, K = "iam/principals.py", "iam/special.py", "iam/public.py", "iam/calls.py"
NEAR = {
    **{D: "tests/iam/test_odd_input.py", M: "tests/iam/test_values.py", R: "tests/iam/test_values.py"},
    **{
        C: "tests/iam/test_values.py",
        J: "tests/iam/test_limits.py",
        P: "tests/iam/test_limits.py",
        X: "tests/iam/test_services.py",
        U: "tests/iam/test_services.py",
        K: "tests/iam/test_services.py",
    },
}

BREAKS = [
    # Reading a policy
    Break(
        "broken JSON is an empty policy",
        D,
        "return Policy(name, ask, False, _anything(at, 1, str(odd)))",
        "return Policy(name, ask, False, ())",
    ),
    Break("the second of two equal names wins", D, "if len(dict(pairs)) != len(pairs):", "if False:"),
    Break(
        "a statement we can't read only allows",
        D,
        'for effect in ("Allow", "Deny")',
        'for effect in ("Allow",)',
    ),
    Break(
        "an unknown part is skipped", D, "if unheard := sorted(set(raw) - _ELEMENTS):", "if unheard := []:"
    ),
    Break(
        "an unknown comparison is skipped",
        D,
        'strange = f"we don\'t know the comparison {written!r}"',
        "pass",
    ),
    Break("Action and NotAction together are fine", D, "if bool(actions) == bool(not_actions):", "if False:"),
    Break(
        "a statement without a resource is fine",
        D,
        "if not resources and not not_resources and",
        "if False and",
    ),
    Break("a short ARN isn't filled up", D, '":*" * (5 - a.count(":"))', '""'),
    Break(
        "a short ARN is filled up everywhere", D, "whole = _whole if identity else tuple", "whole = _whole"
    ),
    Break("variables also in the old version", D, 'document.get("Version") == "2012-10-17"', "True"),
    Break("true is written True", D, '"true" if one else "false"', "str(one)"),
    Break("the proof points one statement too far", D, 'f"{at}/Statement/{i}"', 'f"{at}/Statement/{i + 1}"'),
    # Matching
    Break("actions mind capitals", M, "ignore_case=True)", "ignore_case=False)"),
    Break(
        "ARNs ignore capitals",
        M,
        "_regex(filled, False).fullmatch(arn)",
        "_regex(filled, True).fullmatch(arn)",
    ),
    Break("a star stops at a slash", M, '".*" if wild and c == "*"', '"[^/]*" if wild and c == "*"'),
    Break("a question mark is a plain one", M, '"." if wild and c == "?"', '"[?]" if wild and c == "?"'),
    Break(
        "a star from a value is a wildcard",
        M,
        "pieces.append((value.values[0], False))",
        "pieces.append((value.values[0], True))",
    ),
    Break(
        "a variable without a value matches",
        M,
        "            if not default:\n                return None\n",
        "",
    ),
    Break("${*} is a wildcard", M, "pieces.append((variable, False))", "pieces.append((variable, True))"),
    Break("a line break ends the text", M, "re.DOTALL |", "0 |"),
    # What a call carries
    Break(
        "an unknown key counts as absent",
        R,
        'return Unclear("nothing we read gives its value")',
        "return ABSENT",
    ),
    Break("key names mind capitals", R, "name = key.lower()", "name = key"),
    Break(
        "the caller's own calls carry a source",
        R,
        "        if name in _ONLY_FROM_SERVICES:\n            return ABSENT\n",
        "",
    ),
    Break(
        "nothing is picked by the caller",
        R,
        "        if name in _PICKED or name.startswith(_PICKED_FAMILIES):\n            return CHOSEN\n",
        "",
    ),
    Break("tag names mind capitals", R, "if tag.lower() == name]", "if tag == name]"),
    Break("the first of two equal tags wins", R, "if len(found) > 1:", "if False:"),
    Break(
        "unknown tags are no tags",
        R,
        "    if tags is None:\n        return Unclear(why)",
        "    if tags is None:\n        return ABSENT",
    ),
    Break("a file has its bucket's tags", R, "if self.service in _NO_TAGS_FROM_THERE:", "if False:"),
    Break("role tags work with PassRole", R, 'if self.action.lower() == "iam:passrole" and', "if False and"),
    Break(
        "an address also through the endpoint",
        R,
        "            case Place.ENDPOINT if address:\n                return ABSENT\n",
        "",
    ),
    Break(
        "a copied login keeps the server's endpoint",
        R,
        "return Known((STRANGERS_ADDRESS,)) if address else ABSENT",
        'return Known((STRANGERS_ADDRESS,)) if address else Unclear("?")',
    ),
    Break(
        "the attacker can't pick a private address",
        R,
        "return CHOSEN  # the attacker's own network can use any private address",
        "return ABSENT",
    ),
    Break(
        "a key of a user carries MFA",
        R,
        "return ABSENT  # access keys never carry it",
        'return Known(("true",))',
    ),
    Break(
        "a role's MFA is surely absent",
        R,
        'case "aws:multifactorauthpresent" if who.kind == "user":',
        'case "aws:multifactorauthpresent":',
    ),
    Break("iam calls have no region", R, "if self.service in _ONE_REGION:", "if False:"),
    # Conditions
    Break("an unknown value makes it true", C, "return unknown(c.key, value.why)", "return yes()"),
    Break(
        "only one condition must be true",
        C,
        "return ALL(*(_one(c, request, variables) for c in conditions))",
        "return ANY(*(_one(c, request, variables) for c in conditions)) if conditions else yes()",
    ),
    Break(
        "two possible values: the first is taken",
        C,
        "if len({r.value for r in results}) == 1:",
        "if results:",
    ),
    Break(
        "without the key, 'is not' is false",
        C,
        'return "Not" in c.operator and c.of_set != "ForAnyValue"',
        "return False",
    ),
    Break(
        "without the key, ForAllValues is false",
        C,
        'if c.if_exists or c.of_set == "ForAllValues":',
        "if c.if_exists:",
    ),
    Break(
        "IfExists is ignored",
        C,
        'if c.if_exists or c.of_set == "ForAllValues":',
        'if c.of_set == "ForAllValues":',
    ),
    Break("'is not' any of them", C, "hits = [NOT(h) for h in hits]", "hits = hits"),
    Break(
        "Null is turned round",
        C,
        '(value is ABSENT) == (wanted == "true")',
        '(value is ABSENT) != (wanted == "true")',
    ),
    Break(
        "ForAnyValue wants all",
        C,
        'if c.of_set == "ForAnyValue" else ALL(*hits)',
        'if c.of_set == "x" else ALL(*hits)',
    ),
    Break(
        "a star stands for several parts of an ARN",
        C,
        "len(a) == len(b) == 6 and all(",
        "matches(((written, True),), carried) or all(",
    ),
    Break(
        "a large range is surely not the attacker's",
        C,
        "if carried == STRANGERS_ADDRESS and wide:",
        "if False:",
    ),
    Break(
        "a value that isn't a number is a no",
        C,
        'results.append(unknown(c.key, f"{written!r} can\'t be compared with {c.operator}"))',
        "results.append(no())",
    ),
    Break(
        "less than is turned round",
        C,
        '"NumericLessThan": _numbers(lambda a, b: a < b)',
        '"NumericLessThan": _numbers(lambda a, b: a > b)',
    ),
    Break(
        "a date without a zone is local",
        C,
        "found if found.tzinfo else found.replace(tzinfo=UTC)",
        "found.astimezone()",
    ),
    # The decision
    Break(
        "NotAction is read as Action",
        J,
        "return not any(action_matches(a, action) for a in statement.not_actions)",
        "return any(action_matches(a, action) for a in statement.not_actions)",
    ),
    Break(
        "NotResource is read as Resource", J, "else NOT(ANY(*where)) if where", "else ANY(*where) if where"
    ),
    Break("what is odd is ignored", J, "if s.odd else yes()", "if False else yes()"),
    Break(
        "what the caller picks isn't told",
        J,
        "return yes(*answer.because, *sent)",
        "return yes(*answer.because)",
    ),
    Break(
        "too many picks end in a sure no",
        J,
        "        if i == MOST_PICKS:\n            yield None\n            return\n",
        "        if i == MOST_PICKS:\n            return\n",
    ),
    Break("tags and tag names needn't agree", J, "if _fit_together(picks):", "if True:"),
    # Whom a policy names
    Break(
        "a boundary doesn't matter for NotPrincipal",
        P,
        "if bounded:",
        "if False:",
    ),
    Break(
        "NotPrincipal is read as Principal",
        P,
        "return NOT(_spared(statement.not_principals, caller))",
        "return _spared(statement.not_principals, caller)",
    ),
    Break(
        "naming the caller alone spares them",
        P,
        "    if itself.value == account.value:\n        return itself\n",
        "    return itself\n",
    ),
    Break(
        "a policy that names nobody names all",
        P,
        "    if statement.principals is None:\n        return no()",
        "    if statement.principals is None:\n        return yes()",
    ),
    Break(
        "everybody means everybody with a sign-in",
        P,
        "    if named.everyone and Grant.DIRECT in how:\n        return yes()\n    if caller",
        "    if named.everyone and Grant.DIRECT in how and caller.arn:\n        return yes()\n    if caller",
    ),
    Break("a canonical ID is skipped", P, "if named.canonical else []", "if False else []"),
    Break(
        "a deleted role lives on in its name",
        P,
        'return _known(caller.id, name, "the caller\'s unique ID")',
        "return yes()",
    ),
    Break("other accounts count too", P, "if not account or account != caller.account:", "if not account:"),
    Break(
        "the partner must have the exact name",
        P,
        "return yes() if Grant.DIRECT in how else no()\n    if name.isdecimal()",
        "return yes() if Grant.DIRECT in how and name == caller.arn else no()\n    if name.isdecimal()",
    ),
    Break(
        "any session of the role",
        P,
        'return _known(mine and mine.rpartition("/")[2], session, "the name of the caller\'s session")',
        "return yes()",
    ),
    Break("the session of any role", P, 'or role != caller.arn.rpartition("/")[2]', ""),
    Break(
        "a role is named directly",
        P,
        'way = Grant.ROLE if caller.kind == "role" else Grant.DIRECT\n    return',
        "way = Grant.DIRECT\n    return",
    ),
    Break(
        "what we don't know isn't so",
        P,
        '    if mine is None:\n        return unknown(what, "we don\'t know it")\n',
        "",
    ),
    Break(
        "a stranger can't pick names",
        R,
        "return CHOSEN  # they name and tag the roles of their own account",
        "return ABSENT",
    ),
    # Limits
    Break(
        "a deny in the own policies is ignored",
        J,
        "own = (p.identity, p.boundary, p.session)",
        "own = (p.boundary, p.session)",
    ),
    Break(
        "what we couldn't read isn't blind", J, "return _blind_if(only_gaps(source), whole)", "return whole"
    ),
    Break(
        "a deny in the boundary is ignored",
        J,
        "own = (p.identity, p.boundary, p.session)",
        "own = (p.identity, p.session)",
    ),
    Break(
        "a deny in the session policy is ignored",
        J,
        "own = (p.identity, p.boundary, p.session)",
        "own = (p.identity, p.boundary)",
    ),
    Break(
        "a deny on the thing is ignored",
        J,
        'NOT(_look(p.resource, "Deny", q, ANYHOW, bounded=bounded))',
        "yes()",
    ),
    Break(
        "a boundary gives access",
        J,
        "return ANY(direct, ALL(ways[Grant.ROLE], boundary, session), own, grant)",
        "return ANY(direct, ALL(ways[Grant.ROLE], boundary, session), own, grant, boundary if p.boundary else no())",
    ),
    Break(
        "one level of the organization is enough",
        J,
        "return ALL(NOT(_forbidden(all_, q)), *(",
        "return ALL(NOT(_forbidden(all_, q)), ANY(*(",
    ),
    Break(
        "limits bind the first account too",
        J,
        'if p.scps is not None and who.kind in ("role", "user") and not (who.management or who.service_linked):',
        'if p.scps is not None and who.kind in ("role", "user") and not who.service_linked:',
    ),
    Break("limits bind the roles of services", J, "(who.management or who.service_linked)", "who.management"),
    Break("our limits bind outsiders", J, 'who.kind in ("role", "user") and not', "not"),
    Break("limits on things are ignored", J, "if p.rcps is not None and", "if False and"),
    Break(
        "limits on things cover every service",
        J,
        "answers.append(bound if known else",
        "answers.append(bound if True else",
    ),
    Break(
        "unread limits are a gap of one step", J, 'replace(m, scope="account")', 'replace(m, scope="step")'
    ),
    Break(
        "a limit may surely allow single things",
        J,
        'scan(level.policies, "Allow", q, scoped=False)',
        'scan(level.policies, "Allow", q)',
    ),
    Break(
        "the endpoint counts everywhere",
        J,
        "if p.endpoint is None or q.place not in (Place.ENDPOINT, None):",
        "if p.endpoint is None:",
    ),
    Break("a gateway lets the account in", J, "ways = DIRECT if p.gateway else ANYHOW", "ways = ANYHOW"),
    Break(
        "a deny of the endpoint is ignored",
        J,
        'through = ALL(NOT(_look(p.endpoint, "Deny", q, ways)), allow)',
        "through = allow",
    ),
    # What says yes
    Break(
        "another account needs one side only",
        J,
        "ANY(ALL(own, _or_say(by_thing",
        "ANY(ANY(own, _or_say(by_thing",
    ),
    Break(
        "the boundary counts for the session too",
        J,
        "return ANY(direct, ALL(ways",
        "return ANY(ALL(direct, boundary), ALL(ways",
    ),
    Break(
        "the boundary doesn't count for the role",
        J,
        "ALL(ways[Grant.ROLE], boundary, session)",
        "ways[Grant.ROLE]",
    ),
    Break(
        "naming the account is enough",
        J,
        "return ANY(direct, ALL(ways",
        "return ANY(direct, ways[Grant.ACCOUNT], ALL(ways",
    ),
    Break("a key needn't name the account", J, "if _guards_itself(q):", "if _assumes_role(q):"),
    Break("a role needn't name the account", J, "return _assumes_role(q) or (q.service", "return (q.service"),
    Break("AWS's pages agree", J, 'if _assumes_role(q) and who.kind == "user" and', "if False and"),
    Break(
        "an unread boundary counts as blind",
        J,
        'q, blind=False), q, "permissions boundary")',
        'q), q, "permissions boundary")',
    ),
    # Single services
    Break(
        "a grant counts for every call",
        X,
        "if operation not in (o.lower() for o in g.operations):",
        "if False:",
    ),
    Break(
        "a grant to the account is enough",
        X,
        "account = ALL(named_as(g.grantee, q.caller, frozenset({Grant.ACCOUNT})), identity)",
        "account = named_as(g.grantee, q.caller, frozenset({Grant.ACCOUNT}))",
    ),
    Break("a limited grant is a full one", X, "if g.limited:", "if False:"),
    Break(
        "a boundary surely doesn't limit a grant", X, "if boundary.value is not Value.ALLOWED:", "if False:"
    ),
    Break(
        "a grant across accounts is surely enough",
        X,
        "if q.caller.account != q.owner and identity.value",
        "if False and identity.value",
    ),
    Break("grants are ignored", J, "boundary, session), own, grant)", "boundary, session), own)"),
    Break(
        "unread grants aren't blind", J, "grant = _blind_if(type(p.grants) is Unread, given)", "grant = given"
    ),
    Break(
        "every call to a key works from outside", X, 'if outside and q.service == "kms" and', "if False and"
    ),
    Break(
        "every call to a queue works from outside", X, 'if outside and q.service == "sqs" and', "if False and"
    ),
    Break(
        "a role can be handed to another account", X, 'if outside and action == "iam:passrole":', "if False:"
    ),
    Break(
        "keys answer without a sign-in",
        X,
        'if q.caller.kind == "anonymous" and q.service in _ONLY_SIGNED:',
        "if False:",
    ),
    Break("the writer of the file doesn't matter", X, "guarded(_file_owner, q, bucket)", "yes()"),
    Break("the writer matters for the bucket too", X, 'if "/" not in q.resource or owner', "if owner"),
    Break(
        "the public switch stops nobody", X, "_not_shut(q, bucket, resource) if outside else yes()", "yes()"
    ),
    Break(
        "the public switch stops our own roles",
        X,
        "_not_shut(q, bucket, resource) if outside else yes()",
        "_not_shut(q, bucket, resource)",
    ),
    Break(
        "an unread switch is off",
        X,
        "guarded(_is_on, bucket.restrict_public)",
        "yes() if type(bucket.restrict_public) is not Unread and bucket.restrict_public else no()",
    ),
    Break(
        "old permissions count even when off",
        X,
        "or not bucket.acls or bucket.ignore_acls",
        "or bucket.ignore_acls",
    ),
    Break(
        "old permissions count even when ignored",
        X,
        "or not bucket.acls or bucket.ignore_acls",
        "or not bucket.acls",
    ),
    Break("files surely have none of their own", X, 'if action.startswith("s3:getobject"):', "if False:"),
    Break(
        "signed in means everybody",
        X,
        'groups = ("everyone",) if q.caller.kind == "anonymous" else ("everyone", "signed in")',
        'groups = ("everyone", "signed in")',
    ),
    # AWS's meaning of public
    Break(
        "a tie with a star still ties",
        U,
        'return not set(value) & {"*", "?"} and "${" not in value',
        "return True",
    ),
    Break("a variable is a fixed value", U, ' and "${" not in value', ""),
    Break(
        "half the internet isn't public",
        U,
        "return net.prefixlen >= (_BROAD_V4 if net.version == 4 else _BROAD_V6)",
        "return True",
    ),
    Break(
        "one fixed value is enough",
        U,
        "if all(_fixed(c, value) for value in c.values):",
        "if any(_fixed(c, value) for value in c.values):",
    ),
    Break("any condition makes it private", U, "if c.key.lower() not in _TIES:", "if False:"),
    Break("IfExists ties too", U, "and not c.of_set and not c.if_exists", "and not c.of_set"),
    Break(
        "everybody but one isn't public",
        U,
        "if not everyone and statement.not_principals is None:",
        "if not everyone:",
    ),
    Break("a Deny for everybody is public", U, 'if statement.effect != "Allow":', "if False:"),
    # One call, several checks
    Break("only the first check counts", K, "for q in questions))", "for q in questions[:1]))"),
    Break("the key is asked the caller's way", K, "place=Place.THROUGH_AWS,", "place=q.place,"),
    Break("the key isn't told the service", K, 'extra={"kms:ViaService": via},', ""),
    Break(
        "a batch needs no single permission",
        K,
        'if action == "secretsmanager:batchgetsecretvalue":',
        "if False:",
    ),
    Break(
        "a function's address needs one permission",
        K,
        'if action == "lambda:invokefunctionurl":',
        "if False:",
    ),
    Break("a command needs no document", K, 'if action == "ssm:sendcommand" and', "if False and"),
    Break(
        "a server's type counts for the image too",
        K,
        "others = dict.fromkeys(of_server, ABSENT)",
        "others = of_server",
    ),
    Break("handing over the role isn't asked", K, "    if role:\n", "    if False:\n"),
    Break("a parameter is judged by its name only", K, "for path in above", "for path in ()"),
]

if __name__ == "__main__":
    sys.exit(run(BREAKS, "tests/iam", NEAR))
